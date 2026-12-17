// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package predicate

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

type resolveCase struct {
	Name       string              `json:"name"`
	Predicates []Predicate         `json:"predicates"`
	Component  component.Component `json:"component"`
	Identity   int                 `json:"identity"`
	Matched    []int               `json:"matched"`
}

func loadCases(t testing.TB) []resolveCase {
	b, err := os.ReadFile("../../testdata/match-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Resolve []resolveCase `json:"resolve"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Resolve
}

// The scenarios of the design, one or more cases each.
func TestResolveCases(t *testing.T) {
	cases := loadCases(t)
	if len(cases) < 50 {
		t.Fatalf("%d cases", len(cases))
	}
	for _, c := range cases {
		got := Resolve(c.Predicates, c.Component)
		if got.Identity != c.Identity || !reflect.DeepEqual(got.Matched, c.Matched) {
			t.Errorf("%s: identity %d matched %v, want %d %v", c.Name, got.Identity, got.Matched, c.Identity, c.Matched)
		}
		// Resolve is Match on the deciding identity, and nothing else.
		if got.Named() {
			id := c.Component.IDs[got.Identity]
			for j, p := range c.Predicates {
				in := false
				for _, m := range got.Matched {
					in = in || m == j
				}
				if Match(p, id, c.Component.Properties) != in {
					t.Errorf("%s: predicate %d: Match disagrees with Resolve", c.Name, j)
				}
			}
		}
	}
}

func TestRange(t *testing.T) {
	for _, c := range []struct {
		r    Range
		v    string
		want bool
	}{
		{Range{}, "1.0", true},
		{Range{Introduced: "0"}, "0.0.1", true},
		{Range{Introduced: "0", Fixed: "0"}, "0.0.1", false}, // named, never affected
		{Range{Introduced: "1.0", Fixed: "2.0"}, "1.0", true},
		{Range{Introduced: "1.0", Fixed: "2.0"}, "2.0", false},
		{Range{Introduced: "1.0", Fixed: "2.0"}, "0.9", false},
		{Range{Introduced: "0", LastAffected: "1.4"}, "1.4", true},
		{Range{Introduced: "0", LastAffected: "1.4"}, "1.4.1", false},
		{Range{Introduced: "1.4", LastAffected: "1.4"}, "1.4", true},
	} {
		if got := c.r.Contains("generic", c.v); got != c.want {
			t.Errorf("%+v contains %q = %v, want %v", c.r, c.v, got, c.want)
		}
	}
}

// Ranges under the ordering of each purl type: the bounds as intervals,
// the version from the component's purl.
func TestRangesByType(t *testing.T) {
	rack := []Range{{Introduced: "0", Fixed: "2.2.25"}, {Introduced: "3.0.0.beta1", Fixed: "3.1.23"}}
	drupal := []Range{{Introduced: "0", Fixed: "10.50.4"}, {Introduced: "11.0.0", Fixed: "11.56.1"}}
	for _, c := range []struct {
		purl   string
		ranges []Range
		want   bool
	}{
		{"pkg:gem/rack@2.2.6", rack, true},
		{"pkg:gem/rack@3.1.23", rack, false},
		{"pkg:pypi/urllib3@1.26.5", []Range{{Introduced: "1.10.3", Fixed: "2.8.0"}}, true},
		{"pkg:npm/follow-redirects@1.16.1", []Range{{Introduced: "1.16.0", Fixed: "1.16.2"}}, true},
		{"pkg:npm/follow-redirects@1.16.2", []Range{{Introduced: "1.16.0", Fixed: "1.16.2"}}, false},
		{"pkg:nuget/Microsoft.OpenApi.YamlReader@2.0.0-preview.12", []Range{{Introduced: "2.0.0-preview.11", Fixed: "2.12.0"}}, true},
		{"pkg:gem/nokogiri@1.15.4", []Range{{Introduced: "1.15.0", Fixed: "1.16"}}, true},  // ~> 1.15.0
		{"pkg:gem/nokogiri@1.16.0", []Range{{Introduced: "1.15.0", Fixed: "1.16"}}, false}, // ~> 1.15.0
		{"pkg:npm/lodash@4.17.20", []Range{{Introduced: "4.17.0", Fixed: "5.0.0"}}, true},  // ^4.17.0
		{"pkg:composer/drupal/core@10.50.3", drupal, true},
		{"pkg:composer/drupal/core@11.56.1", drupal, false},
	} {
		id := component.MustPURL(c.purl)
		p := Predicate{PURL: id, Ranges: c.ranges}
		p.PURL.Version = ""
		if got := Match(p, id, nil); got != c.want {
			t.Errorf("%s in %+v = %v, want %v", c.purl, c.ranges, got, c.want)
		}
	}
}

// Any predicate against any component: no panic; a predicate that
// matches names; a predicate with a version in its purl still only
// names; Resolve's matches are within what it was given.
func FuzzMatch(f *testing.F) {
	f.Add("pkg:pypi/pyjwt", "0", "2.14.0", "", "pkg:pypi/pyjwt@2.7.0", "pkg:deb/debian/pyjwt@2.7.0-1?distro=debian-12", "bpf_lsm", "active")
	f.Add("pkg:generic/linux?distro=ubuntu-24.04", "6.8", "6.9", "", "pkg:generic/linux@6.8.0-149?distro=ubuntu-24.04&arch=x86_64", "", "", "")
	f.Add("pkg:maven/axis/axis", "0", "", "1.4", "pkg:maven/axis/axis@1.4", "", "build_id", "aa")
	f.Fuzz(func(t *testing.T, purl, intro, fixed, last, id1, id2, key, val string) {
		pp, err := component.ParsePURL(purl)
		if err != nil {
			return
		}
		p := Predicate{PURL: pp, Ranges: []Range{{Introduced: intro, Fixed: fixed, LastAffected: last}}}
		if key != "" {
			p.Properties = map[string][]string{key: {val}}
		}
		var c component.Component
		for _, s := range []string{id1, id2} {
			if id, err := component.ParsePURL(s); err == nil {
				c.IDs = append(c.IDs, id)
			}
		}
		c.Properties = map[string]string{key: val}
		r := Resolve([]Predicate{p, p}, c)
		if r.Identity >= len(c.IDs) || len(r.Matched) > 2 {
			t.Fatalf("result %+v for %d identities", r, len(c.IDs))
		}
		if len(r.Matched) == 1 {
			t.Fatalf("the same predicate twice matched once: %+v", r)
		}
		for _, id := range c.IDs {
			if Match(p, id, c.Properties) && !p.Names(id) {
				t.Fatalf("%v matches %v without naming it", p, id)
			}
		}
		if r.Holds() && !Match(p, c.IDs[r.Identity], c.Properties) {
			t.Fatalf("Resolve holds where Match does not: %+v", r)
		}
	})
}

// Any bytes as an OSV record: no panic, and every predicate is one a
// component could be named by.
func FuzzRecord(f *testing.F) {
	for _, name := range []string{"UBUNTU-CVE-2026-101917", "GHSA-2gx3-rcp4-g85q", "DEBIAN-CVE-2024-14040", "CVE-2024-14040"} {
		b, err := os.ReadFile("../../testdata/e2e/records/" + name + ".json")
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRecord(b)
		if err != nil {
			return
		}
		for _, p := range r.Predicates() {
			if p.PURL.Type == "" || p.PURL.Name == "" || p.PURL.Version != "" {
				t.Fatalf("predicate %+v", p)
			}
			if len(p.Ranges) == 0 && len(r.Affected) > 0 && r.Affected[0].Package.Ecosystem != "" && len(r.Affected) == 1 {
				t.Fatalf("a published entry without a range became every version: %+v", p)
			}
		}
	})
}
