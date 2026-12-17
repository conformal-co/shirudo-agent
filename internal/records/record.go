// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package records generates shirudo's vulnerability records: one
// document in OSV format per CVE, built from the public feeds (OSV.dev,
// Ubuntu's OpenVEX, Debian's security tracker, Red Hat's CSAF VEX) and
// from entries written by hand, with every package under the purl the
// inventory writes for it.
package records

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// SchemaVersion is the OSV schema the records are written in.
const SchemaVersion = "1.6.0"

// Shirudo is the source of an entry written by hand.
const Shirudo = "shirudo"

// Record is one CVE as the agent reads it.
type Record struct {
	SchemaVersion    string     `json:"schema_version"`
	ID               string     `json:"id"`
	Modified         string     `json:"modified,omitempty"`
	Aliases          []string   `json:"aliases,omitempty"`
	Summary          string     `json:"summary,omitempty"`
	Affected         []Affected `json:"affected"`
	DatabaseSpecific *Origin    `json:"database_specific,omitempty"`
}

// Origin says what a record was built from.
type Origin struct {
	Sources []Source `json:"sources,omitempty"`
	// UnderInvestigation are the packages Red Hat has not decided on:
	// no entry is written for them.
	UnderInvestigation []string `json:"under_investigation,omitempty"`
}

// Source is one document that was read.
type Source struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Modified string `json:"modified,omitempty"`
}

// Affected is one "affected" entry: a package by purl alone, and the
// versions as OSV events. No ranges: every version.
type Affected struct {
	Package           Package            `json:"package"`
	Ranges            []Range            `json:"ranges,omitempty"`
	EcosystemSpecific *EcosystemSpecific `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  *EntryOrigin       `json:"database_specific,omitempty"`
}

// Package names a package by a purl without a version.
type Package struct {
	PURL string `json:"purl"`
}

// Range is a list of OSV events of type ECOSYSTEM.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Event is one OSV event: exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// EcosystemSpecific carries the properties a component must have for
// the entry to hold, each one of the listed values.
type EcosystemSpecific struct {
	Properties map[string][]string `json:"properties,omitempty"`
}

// EntryOrigin names the source an entry was taken from: the id of a
// record that was read, or "shirudo" for one written by hand, which
// carries the URLs of what it was written from.
type EntryOrigin struct {
	Source string   `json:"source"`
	URLs   []string `json:"urls,omitempty"`
}

func events(evs ...Event) []Range { return []Range{{Type: "ECOSYSTEM", Events: evs}} }

// entry is an entry for a purl from one source.
func entry(purl component.PURL, source string, ranges []Range) Affected {
	purl.Version = ""
	return Affected{Package: Package{PURL: purl.String()}, Ranges: ranges,
		DatabaseSpecific: &EntryOrigin{Source: source}}
}

// fromPredicates are the entries of a published record, which
// Predicates has passed through the distro table.
func fromPredicates(ps []predicate.Predicate, source string) []Affected {
	var out []Affected
	for _, p := range ps {
		var evs []Event
		for _, r := range p.Ranges {
			in := r.Introduced
			if in == "" {
				in = "0"
			}
			evs = append(evs, Event{Introduced: in})
			switch {
			case r.Fixed != "":
				evs = append(evs, Event{Fixed: r.Fixed})
			case r.LastAffected != "":
				evs = append(evs, Event{LastAffected: r.LastAffected})
			}
		}
		var ranges []Range
		if len(evs) > 0 {
			ranges = events(evs...)
		}
		e := entry(p.PURL, source, ranges)
		if len(p.Properties) > 0 {
			e.EcosystemSpecific = &EcosystemSpecific{Properties: p.Properties}
		}
		out = append(out, e)
	}
	return out
}

func (a *Affected) source() string {
	if a.DatabaseSpecific == nil {
		return ""
	}
	return a.DatabaseSpecific.Source
}

// checkEvents holds the ranges of an entry to the order a reader pairs
// them in, under the ordering of the purl's type: introduced and its
// end in pairs, each range after the one before it.
func (a *Affected) checkEvents() error {
	p, err := component.ParsePURL(a.Package.PURL)
	if err != nil {
		return err
	}
	for i, r := range a.Ranges {
		evs := make([]predicate.Range, len(r.Events))
		for j, e := range r.Events {
			evs[j] = predicate.Range{Introduced: e.Introduced, Fixed: e.Fixed, LastAffected: e.LastAffected}
		}
		if err := predicate.CheckEvents(p.Type, evs); err != nil {
			return fmt.Errorf("%s: ranges[%d]: %v", a.Package.PURL, i, err)
		}
	}
	return nil
}

// statement is what an entry says, without who says it.
func (a *Affected) statement() string {
	var props map[string][]string
	if a.EcosystemSpecific != nil {
		props = a.EcosystemSpecific.Properties
	}
	r, _ := json.Marshal(a.Ranges)
	p, _ := json.Marshal(props)
	return string(r) + "\x00" + string(p)
}

// normalise sorts entries by purl, then by what they say, then by
// source, and drops an entry that repeats the one before it.
func normalise(in []Affected) []Affected {
	type keyed struct {
		a    Affected
		what string
	}
	ks := make([]keyed, len(in))
	for i := range in {
		ks[i] = keyed{in[i], in[i].statement()}
	}
	sort.SliceStable(ks, func(i, j int) bool {
		a, b := &ks[i], &ks[j]
		if a.a.Package.PURL != b.a.Package.PURL {
			return a.a.Package.PURL < b.a.Package.PURL
		}
		if a.what != b.what {
			return a.what < b.what
		}
		return a.a.source() < b.a.source()
	})
	out := []Affected{}
	for i, k := range ks {
		if i > 0 && k.a.Package.PURL == ks[i-1].a.Package.PURL && k.what == ks[i-1].what {
			continue
		}
		out = append(out, k.a)
	}
	return out
}

// Predicates are the record's entries as the agent's reader sees them.
func (r *Record) Predicates() ([]predicate.Predicate, error) {
	b, err := r.Marshal()
	if err != nil {
		return nil, err
	}
	p, err := predicate.ParseRecord(b)
	if err != nil {
		return nil, fmt.Errorf("record %s: %v", r.ID, err)
	}
	return p.Predicates(), nil
}

// Marshal is the record as it is written to a file: indented by one
// space, with a trailing newline, the same bytes for the same record.
func (r *Record) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("record %s: %v", r.ID, err)
	}
	return buf.Bytes(), nil
}

var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Write writes each record to <dir>/<CVE-ID>.json, replacing a file
// atomically. Files of other CVEs in dir are left alone.
func Write(dir string, recs []*Record) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, r := range recs {
		if r == nil || !cveID.MatchString(r.ID) {
			return fmt.Errorf("write records to %s: a record without a CVE id", dir)
		}
		b, err := r.Marshal()
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(dir, r.ID+".json"), b); err != nil {
			return err
		}
	}
	return nil
}

// Shrunk compares the records with the ones dir holds from the build
// before and returns an error that names every package (purl) a record
// had there and no longer has. A source that changed its shape, or an
// advisory that was taken down, shows as entries gone: hosts would go
// from an answer to "nothing is known". A record dir does not hold, or
// cannot be read as one, has nothing to compare with.
func Shrunk(dir string, recs []*Record) error {
	var gone []string
	for _, r := range recs {
		if r == nil || !cveID.MatchString(r.ID) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, r.ID+".json"))
		if err != nil {
			continue
		}
		var old Record
		if json.Unmarshal(b, &old) != nil {
			continue
		}
		have := map[string]bool{}
		for _, a := range r.Affected {
			have[a.Package.PURL] = true
		}
		seen := map[string]bool{}
		for _, a := range old.Affected {
			if p := a.Package.PURL; !have[p] && !seen[p] {
				seen[p] = true
				gone = append(gone, r.ID+" "+p)
			}
		}
	}
	if len(gone) == 0 {
		return nil
	}
	sort.Strings(gone)
	return fmt.Errorf("%d packages the records in %s have are gone from the new ones: %s", len(gone), dir,
		strings.Join(gone, ", "))
}

// Backwards names each record whose modified time is before that of
// the record dir holds from the build before: a host that has that one
// refuses the new one until that one expires.
func Backwards(dir string, recs []*Record) []string {
	var out []string
	for _, r := range recs {
		if r == nil || !cveID.MatchString(r.ID) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, r.ID+".json"))
		if err != nil {
			continue
		}
		var old Record
		if json.Unmarshal(b, &old) != nil {
			continue
		}
		was, err1 := time.Parse(time.RFC3339, old.Modified)
		is, err2 := time.Parse(time.RFC3339, r.Modified)
		if err1 == nil && err2 == nil && is.Before(was) {
			out = append(out, fmt.Sprintf("%s: modified %s goes back before %s of the record in %s: hosts that have "+
				"that one refuse this one until it expires", r.ID, r.Modified, old.Modified, dir))
		}
	}
	return out
}

func writeFile(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
