// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package predicate

import (
	"fmt"
	"sort"
	"time"

	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// Record is what matching reads of an OSV record
// (https://ossf.github.io/osv-schema/), as the schema's own Go bindings
// (github.com/ossf/osv-schema/bindings/go) parse it.
type Record struct {
	ID       string
	Modified time.Time // zero when the record has none
	Aliases  []string
	Upstream []string
	Affected []Affected
}

// Affected is one "affected" entry. A record written for shirudo names
// the package by purl alone and may ask for properties in
// ecosystem_specific; a published one has ecosystem and name.
type Affected struct {
	Package struct {
		Ecosystem string
		Name      string
		PURL      string
	}
	Ranges []struct {
		Type   string
		Events []Event
	}
	Versions          []string
	EcosystemSpecific struct {
		Properties map[string][]string
	}
}

// ParseRecord reads an OSV record with the schema's bindings; fields the
// bindings do not know (a newer schema) are skipped.
func ParseRecord(b []byte) (*Record, error) {
	var v osvschema.Vulnerability
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, &v); err != nil {
		return nil, err
	}
	r := &Record{ID: v.GetId(), Aliases: v.GetAliases(), Upstream: v.GetUpstream()}
	if v.GetModified() != nil {
		r.Modified = v.GetModified().AsTime()
	}
	for _, a := range v.GetAffected() {
		var out Affected
		out.Package.Ecosystem, out.Package.Name, out.Package.PURL = a.GetPackage().GetEcosystem(), a.GetPackage().GetName(), a.GetPackage().GetPurl()
		for _, rg := range a.GetRanges() {
			var x struct {
				Type   string
				Events []Event
			}
			x.Type = rg.GetType().String()
			for _, e := range rg.GetEvents() {
				x.Events = append(x.Events, Event{Introduced: e.GetIntroduced(), Fixed: e.GetFixed(), LastAffected: e.GetLastAffected(), Limit: e.GetLimit()})
			}
			out.Ranges = append(out.Ranges, x)
		}
		out.Versions = a.GetVersions()
		if props := a.GetEcosystemSpecific().GetFields()["properties"].GetStructValue(); props != nil {
			out.EcosystemSpecific.Properties = map[string][]string{}
			for k, val := range props.GetFields() {
				for _, item := range val.GetListValue().GetValues() {
					if s, ok := item.GetKind().(*structpb.Value_StringValue); ok {
						out.EcosystemSpecific.Properties[k] = append(out.EcosystemSpecific.Properties[k], s.StringValue)
					}
				}
			}
		}
		r.Affected = append(r.Affected, out)
	}
	return r, nil
}

// Event is one OSV event: one of introduced, fixed, last_affected and
// limit is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// The kinds of an event, in the order events at one version take
// effect: a fix ends what was open before the version is introduced
// again, and a last_affected at the version it was introduced at keeps
// that version in.
const (
	evFixed = iota
	evIntroduced
	evLastAffected
)

type placed struct {
	kind int
	v    string
}

// place sorts the introduced, fixed and last_affected events under an
// ordering, "0" before every version. The schema does not order the
// events of a range; the reader has to.
func place(o version.Ordering, events []Event) []placed {
	var out []placed
	for _, e := range events {
		switch {
		case e.Introduced != "":
			out = append(out, placed{evIntroduced, e.Introduced})
		case e.Fixed != "":
			out = append(out, placed{evFixed, e.Fixed})
		case e.LastAffected != "":
			out = append(out, placed{evLastAffected, e.LastAffected})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if c := compareEvent(o, out[i].v, out[j].v); c != 0 {
			return c < 0
		}
		return out[i].kind < out[j].kind
	})
	return out
}

// compareEvent orders two event versions; "0" is before every version.
func compareEvent(o version.Ordering, a, b string) int {
	switch {
	case a == "0" && b == "0":
		return 0
	case a == "0":
		return -1
	case b == "0":
		return 1
	}
	return version.Compare(o, a, b)
}

// intervals turns the events of one OSV range into intervals, as the
// schema's evaluation does: the events sorted under the ordering, an
// introduced opens an interval unless one is open, a fixed or a
// last_affected closes the open one. "introduced 0, fixed 0" stays the
// empty interval that says "not affected". A limit cuts everything from
// the highest limit on.
func intervals(o version.Ordering, events []Event) []Range {
	sorted := place(o, events)
	if len(sorted) == 2 && sorted[0] == (placed{evFixed, "0"}) && sorted[1] == (placed{evIntroduced, "0"}) {
		return []Range{{Introduced: "0", Fixed: "0"}}
	}
	var out []Range
	open := false
	for _, e := range sorted {
		switch {
		case e.kind == evIntroduced && !open:
			out = append(out, Range{Introduced: e.v})
			open = true
		case e.kind == evFixed && open:
			out[len(out)-1].Fixed = e.v
			open = false
		case e.kind == evLastAffected && open:
			out[len(out)-1].LastAffected = e.v
			open = false
		}
	}
	limit := ""
	for _, e := range events {
		if e.Limit != "" && e.Limit != "*" && (limit == "" || version.Compare(o, e.Limit, limit) > 0) {
			limit = e.Limit
		}
	}
	if limit == "" {
		return out
	}
	kept := out[:0]
	for _, r := range out {
		if r.Introduced != "" && compareEvent(o, r.Introduced, limit) >= 0 {
			continue
		}
		switch {
		case r.Fixed != "" && version.Compare(o, r.Fixed, limit) > 0,
			r.LastAffected != "" && version.Compare(o, r.LastAffected, limit) >= 0,
			r.Fixed == "" && r.LastAffected == "":
			r.Fixed, r.LastAffected = limit, ""
		}
		kept = append(kept, r)
	}
	return kept
}

// CheckEvents holds the events of one range of a record that is being
// written to what a reader need not repair: every event is one of
// introduced, fixed and last_affected; they come as pairs in ascending
// order under the ordering of the purl type, the first event an
// introduced, the last pair alone allowed to stay open; no interval is
// empty and none overlaps the one before it. "introduced 0, fixed 0"
// alone is the range that says "not affected".
func CheckEvents(purlType string, events []Range) error {
	o := version.ForType(purlType)
	if len(events) == 0 {
		return fmt.Errorf("a range without events")
	}
	if len(events) == 2 && events[0] == (Range{Introduced: "0"}) && events[1] == (Range{Fixed: "0"}) {
		return nil
	}
	last := "" // the end of the interval before, "" at the start
	lastInclusive := false
	for i := 0; i < len(events); i += 2 {
		in := events[i]
		if in.Introduced == "" || in.Fixed != "" || in.LastAffected != "" {
			return fmt.Errorf("event %d (%s): want an introduced event; events come in pairs, introduced then fixed or last_affected, in ascending order", i+1, eventText(in))
		}
		if last != "" {
			c := compareEvent(o, in.Introduced, last)
			if c < 0 || (c == 0 && lastInclusive) {
				return fmt.Errorf("event %d: introduced %s is not after the end of the range before it (%s): ranges overlap or are not sorted", i+1, in.Introduced, last)
			}
		}
		if i+1 == len(events) {
			return nil
		}
		end := events[i+1]
		v := end.Fixed + end.LastAffected
		if end.Introduced != "" || (end.Fixed == "") == (end.LastAffected == "") {
			if end.Introduced != "" {
				return fmt.Errorf("event %d: introduced %s follows introduced %s with no fixed or last_affected between them", i+2, end.Introduced, in.Introduced)
			}
			return fmt.Errorf("event %d (%s): want one of fixed and last_affected", i+2, eventText(end))
		}
		c := compareEvent(o, v, in.Introduced)
		if c < 0 || (c == 0 && end.Fixed != "") {
			return fmt.Errorf("event %d: %s is not after introduced %s: the range is empty or not sorted", i+2, eventText(end), in.Introduced)
		}
		last, lastInclusive = v, end.LastAffected != ""
	}
	return nil
}

func eventText(e Range) string {
	s := ""
	for _, kv := range [][2]string{{"introduced", e.Introduced}, {"fixed", e.Fixed}, {"last_affected", e.LastAffected}} {
		if kv[1] != "" {
			if s != "" {
				s += ", "
			}
			s += kv[0] + " " + kv[1]
		}
	}
	if s == "" {
		return "empty"
	}
	return s
}

// Predicates are the record's entries as predicates: each package under
// the purl the inventory writes for it, ECOSYSTEM ranges as intervals.
// An entry with versions but no range holds exactly those. Entries of
// ecosystems matching does not read, and GIT ranges, are left out.
func (r *Record) Predicates() []Predicate {
	var out []Predicate
	for _, a := range r.Affected {
		var purl component.PURL
		ok := false
		if a.Package.Ecosystem != "" {
			purl, ok = component.FromOSV(a.Package.Ecosystem, a.Package.Name)
		} else if a.Package.PURL != "" {
			p, err := component.ParsePURL(a.Package.PURL)
			purl, ok = p, err == nil
			purl.Version = ""
		}
		if !ok {
			continue
		}
		p := Predicate{PURL: purl, Properties: a.EcosystemSpecific.Properties}
		ranged := false
		for _, rg := range a.Ranges {
			if rg.Type == "ECOSYSTEM" || rg.Type == "SEMVER" {
				ranged = true
				p.Ranges = append(p.Ranges, intervals(version.ForType(purl.Type), rg.Events)...)
			}
		}
		if !ranged {
			for _, v := range a.Versions {
				p.Ranges = append(p.Ranges, Range{Introduced: v, LastAffected: v})
			}
		}
		// No range to compare with (GIT ranges only, or events that open
		// nothing) is no statement; only a record written for shirudo
		// may leave ranges out to mean every version.
		if len(p.Ranges) == 0 && (len(a.Ranges) > 0 || a.Package.Ecosystem != "") {
			continue
		}
		out = append(out, p)
	}
	return out
}

// CVEs are the ids a record is known under: its own, its aliases and
// the upstream ids a distribution's record names.
func (r *Record) CVEs() []string {
	return append(append([]string{r.ID}, r.Aliases...), r.Upstream...)
}
