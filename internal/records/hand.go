// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// HandCases are releases at which the entries a spec writes in record
// format are checked, by CVE id and purl: releases their sources call
// affected, and releases they call fixed or never affected, among them
// the first patched and the last unpatched release of each branch.
//
//	{"CVE-2024-7347": {"pkg:generic/nginx": {"affected": ["1.26.1"], "not_affected": ["1.26.2"]}}}
type HandCases map[string]map[string]ReleaseCases

// ReleaseCases are the releases of one entry. An entry whose sources
// call every published release affected has no not_affected release:
// EveryReleaseAffected names, instead, the list of the package's
// releases that shows it.
type ReleaseCases struct {
	Affected             []string `json:"affected"`
	NotAffected          []string `json:"not_affected,omitempty"`
	EveryReleaseAffected string   `json:"every_release_affected,omitempty"`
}

// LoadHandCases reads a cases file.
func LoadHandCases(path string) (HandCases, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cases HandCases
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cases); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: text after the document", path)
	}
	return cases, nil
}

// CheckHandCases checks each entry of s written in record format
// against its cases and returns what is wrong, nothing when all holds.
// An entry needs source URLs and cases on both sides, or affected
// releases and the release list that has no other. Cases of no entry
// of s are wrong too.
func CheckHandCases(s *Spec, cases HandCases) ([]string, error) {
	var bad []string
	used := map[string]bool{}
	for _, c := range s.CVEs {
		for _, a := range c.Affected {
			key := c.ID + " " + a.Package.PURL
			used[key] = true
			if a.DatabaseSpecific == nil || len(a.DatabaseSpecific.URLs) == 0 {
				bad = append(bad, key+": no source URLs")
			}
			cs := cases[c.ID][a.Package.PURL]
			every := cs.EveryReleaseAffected
			if every != "" && (len(cs.NotAffected) > 0 || !strings.HasPrefix(every, "https://")) {
				bad = append(bad, key+": every_release_affected is the https URL of the release list, without not_affected releases")
				continue
			}
			if len(cs.Affected) == 0 || (len(cs.NotAffected) == 0 && every == "") {
				bad = append(bad, key+": needs affected and not_affected releases in the cases")
				continue
			}
			r := &Record{SchemaVersion: SchemaVersion, ID: c.ID, Modified: c.Modified, Affected: []Affected{a}}
			ps, err := r.Predicates()
			if err != nil {
				return nil, err
			}
			id, err := component.ParsePURL(a.Package.PURL)
			if err != nil {
				return nil, err
			}
			check := func(versions []string, want bool) {
				for _, v := range versions {
					id.Version = v
					res := predicate.Resolve(ps, component.Component{IDs: []component.PURL{id}})
					if !res.Named() || res.Holds() != want {
						bad = append(bad, fmt.Sprintf("%s at %s: affected %v, want %v", key, v, res.Holds(), want))
					}
				}
			}
			check(cs.Affected, true)
			check(cs.NotAffected, false)
		}
	}
	var stray []string
	for id, purls := range cases {
		for purl := range purls {
			if !used[id+" "+purl] {
				stray = append(stray, id+" "+purl+": cases of no entry of the spec")
			}
		}
	}
	sort.Strings(stray)
	return append(bad, stray...), nil
}
