// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"strings"
	"testing"
)

// Every entry written by hand in records/cves.json has cases in
// testdata/hand-cases.json (CheckHandCases).
func TestHandWrittenCases(t *testing.T) {
	s, err := LoadSpec("../../records/cves.json")
	if err != nil {
		t.Fatal(err)
	}
	cases, err := LoadHandCases("testdata/hand-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	bad, err := CheckHandCases(s, cases)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range bad {
		t.Error(b)
	}
}

// The check fails an entry without cases or with one side missing, a
// release on the wrong side, and cases of no entry; an entry whose
// release list has no unaffected release names that list instead.
func TestCheckHandCases(t *testing.T) {
	s, err := ParseSpec([]byte(`{"cves": [
	 {"id": "CVE-2024-7347", "modified": "2026-11-29T00:00:00Z", "affected": [
	  {"package": {"purl": "pkg:generic/nginx"},
	   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5.13"}, {"fixed": "1.26.2"}]}],
	   "database_specific": {"urls": ["https://nginx.org/en/security_advisories.html"]}},
	  {"package": {"purl": "pkg:maven/axis/axis"},
	   "database_specific": {"urls": ["https://example.org/axis"]}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	good := HandCases{"CVE-2024-7347": {
		"pkg:generic/nginx":   {Affected: []string{"1.5.13", "1.26.1"}, NotAffected: []string{"1.5.12", "1.26.2"}},
		"pkg:maven/axis/axis": {Affected: []string{"1.4"}, EveryReleaseAffected: "https://example.org/axis/releases"},
	}}
	bad, err := CheckHandCases(s, good)
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) != 0 {
		t.Errorf("cases that hold: %q", bad)
	}

	bad, err = CheckHandCases(s, HandCases{"CVE-2024-7347": {
		"pkg:generic/nginx":   {Affected: []string{"1.26.1"}},
		"pkg:maven/axis/axis": {Affected: []string{"1.4"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"CVE-2024-7347 pkg:generic/nginx: needs affected and not_affected releases in the cases",
		"CVE-2024-7347 pkg:maven/axis/axis: needs affected and not_affected releases in the cases",
	}
	if strings.Join(bad, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(bad, "\n"), strings.Join(want, "\n"))
	}

	wrong := HandCases{
		"CVE-2024-7347": {
			"pkg:generic/nginx":   {Affected: []string{"1.26.2"}, NotAffected: []string{"1.26.1"}},
			"pkg:maven/axis/axis": {Affected: []string{"1.4"}, NotAffected: []string{"1.5"}, EveryReleaseAffected: "https://example.org/axis/releases"},
		},
		"CVE-2024-0001": {"pkg:generic/nginx": {Affected: []string{"1"}, NotAffected: []string{"2"}}},
	}
	bad, err = CheckHandCases(s, wrong)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{
		"CVE-2024-7347 pkg:generic/nginx at 1.26.2: affected false, want true",
		"CVE-2024-7347 pkg:generic/nginx at 1.26.1: affected true, want false",
		"CVE-2024-7347 pkg:maven/axis/axis: every_release_affected is the https URL of the release list, without not_affected releases",
		"CVE-2024-0001 pkg:generic/nginx: cases of no entry of the spec",
	} {
		if !strings.Contains(strings.Join(bad, "\n"), w) {
			t.Errorf("missing %q in\n%s", w, strings.Join(bad, "\n"))
		}
	}
}
