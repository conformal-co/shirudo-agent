// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package predicate holds the one verb of matching. A predicate says
// which components something is about: a vulnerability record's
// "affected" entry, or the binds_to of a signed build. Three questions
// are the same call:
//
//	needed?   Resolve(record's predicates, component)
//	usable?   Resolve(a package's builds' predicates, component)
//	applied?  Match(the build's predicate, what the loader sees)
package predicate

import (
	"slices"
	"sort"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// Range is one interval of versions, in OSV's event names: from
// Introduced on ("" or "0": from the first), up to but not Fixed, or up
// to and with LastAffected; neither: no end.
type Range struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

// Predicate has the shape of an OSV "affected" entry.
//
// PURL names the component: type, namespace, name, and qualifiers the
// component must have with the same values. It has no version.
// Ranges are the versions, in the order of the purl's type; none: all.
// Properties are facts the component must have, each one of the listed
// values: build_id, bpf_lsm, symtab.
type Predicate struct {
	PURL       component.PURL      `json:"purl"`
	Ranges     []Range             `json:"ranges,omitempty"`
	Properties map[string][]string `json:"properties,omitempty"`
}

// Names is whether the predicate is about the thing id names, whatever
// its version.
func (p Predicate) Names(id component.PURL) bool {
	if p.PURL.Type != id.Type || p.PURL.Namespace != id.Namespace || p.PURL.Name != id.Name {
		return false
	}
	for k, v := range p.PURL.Qualifiers {
		if id.Qualifiers[k] != v {
			return false
		}
	}
	return true
}

// Contains is whether the range holds v under an ordering.
func (r Range) Contains(o version.Ordering, v string) bool {
	if r.Introduced != "" && r.Introduced != "0" && version.Compare(o, v, r.Introduced) < 0 {
		return false
	}
	if r.Fixed != "" && version.Compare(o, v, r.Fixed) >= 0 {
		return false
	}
	if r.LastAffected != "" && version.Compare(o, v, r.LastAffected) > 0 {
		return false
	}
	return true
}

// Answer is what one predicate says of one identity.
type Answer int

const (
	// No: the predicate names the identity and does not hold for it:
	// the version is outside every range, or a property has a value
	// the predicate does not allow.
	No Answer = iota
	// Yes: it holds.
	Yes
	// Unknown: it names the identity, and whether it holds cannot be
	// told: the component's version is not known, or a property the
	// predicate asks for was not observed. Not knowing is not No.
	Unknown
)

// Decide asks one predicate about a component named id with the given
// properties; named is false when the predicate is about something
// else. missing says what an Unknown lacks: "version", or the property.
func Decide(p Predicate, id component.PURL, props map[string]string) (a Answer, named bool, missing string) {
	if !p.Names(id) {
		return No, false, ""
	}
	a = Yes
	keys := make([]string, 0, len(p.Properties))
	for k := range p.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		have, ok := props[k]
		switch {
		case ok && !slices.Contains(p.Properties[k], have):
			return No, true, ""
		case !ok && a == Yes:
			a, missing = Unknown, k
		}
	}
	if len(p.Ranges) == 0 {
		return a, true, missing
	}
	if id.Version == "" {
		return Unknown, true, "version"
	}
	o := version.ForType(id.Type)
	for _, r := range p.Ranges {
		if r.Contains(o, id.Version) {
			return a, true, missing
		}
	}
	return No, true, ""
}

// Match is whether the predicate holds for a component named id with
// the given properties: it names it, the version is in a range, and
// every property asked for has one of its values.
func Match(p Predicate, id component.PURL, props map[string]string) bool {
	a, named, _ := Decide(p, id, props)
	return named && a == Yes
}

// Result is what a set of predicates says about a component.
type Result struct {
	// Identity is the index of the component's identity the predicates
	// name, -1 when they name none: no statement about this component.
	Identity int `json:"identity"`
	// Matched are the indexes of the predicates that hold, in order.
	Matched []int `json:"matched"`
	// Unknown are the indexes of the predicates that name the identity
	// and cannot be decided, in order, and Missing what the first of
	// them lacks.
	Unknown []int  `json:"unknown,omitempty"`
	Missing string `json:"missing,omitempty"`
}

// Named is whether any predicate is about the component.
func (r Result) Named() bool { return r.Identity >= 0 }

// Holds is whether a predicate holds.
func (r Result) Holds() bool { return len(r.Matched) > 0 }

// Answer is the predicates' answer as one: Yes when one holds; No when
// they name the component and every one of them says no; Unknown when
// none names it, or when none holds and one cannot be decided.
func (r Result) Answer() Answer {
	switch {
	case r.Holds():
		return Yes
	case !r.Named() || len(r.Unknown) > 0:
		return Unknown
	}
	return No
}

// Resolve asks a set of predicates about a component. The identities
// are taken most specific first, and the first that any predicate names
// decides: a distribution's statement about its own package stands
// above a statement about the upstream it was built from, and a build
// written for one distribution's package above a build for upstream.
// The answer has three values, Result.Answer: the predicates that hold,
// the ones that cannot be decided, and by their absence the ones that
// say no.
func Resolve(ps []Predicate, c component.Component) Result {
	for i, id := range c.IDs {
		r := Result{Identity: i, Matched: []int{}}
		named := false
		for j, p := range ps {
			if !p.Names(id) {
				continue
			}
			named = true
			switch a, _, missing := Decide(p, id, c.Properties); a {
			case Yes:
				r.Matched = append(r.Matched, j)
			case Unknown:
				if len(r.Unknown) == 0 {
					r.Missing = missing
				}
				r.Unknown = append(r.Unknown, j)
			}
		}
		if named {
			return r
		}
	}
	return Result{Identity: -1, Matched: []int{}}
}
