// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"context"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

const copyFail = `{"cves": [{"id": "CVE-2026-31431"}]}`

// Ubuntu's 7.0 kernels are not affected by copy-fail, which Ubuntu's OSV
// record leaves out and its VEX document says; no entry is written by
// hand.
func TestUbuntuNotAffected(t *testing.T) {
	r := build(t, &files{t: t}, copyFail)[0]
	has(t, r,
		"pkg:deb/ubuntu/linux?distro=ubuntu-26.04 introduced=0 fixed=0 [UBUNTU-VEX-CVE-2026-31431]",
		"pkg:deb/ubuntu/linux-aws?distro=ubuntu-26.04 introduced=0 fixed=0 [UBUNTU-VEX-CVE-2026-31431]",
		"pkg:deb/ubuntu/linux-hwe-7.0?distro=ubuntu-24.04 introduced=0 fixed=0 [UBUNTU-VEX-CVE-2026-31431]",
		"pkg:deb/ubuntu/linux-aws-7.0?distro=ubuntu-24.04 introduced=0 fixed=0 [UBUNTU-VEX-CVE-2026-31431]",
		// Fixed and affected come from the OSV record alone.
		"pkg:deb/ubuntu/linux?distro=ubuntu-24.04 introduced=0 fixed=6.8.0-117.117 [UBUNTU-CVE-2026-31431]",
		"pkg:deb/ubuntu/linux-nvidia?distro=ubuntu-26.04 introduced=0 fixed=7.0.0-1006.6 [UBUNTU-CVE-2026-31431]",
	)
	// Binary packages, Ubuntu Pro, releases the table does not have, and
	// the VEX document's fixed and affected products: no entry.
	hasNot(t, r, "bpftool", "linux-headers", "esm", "fips", "jammy", "ubuntu-22.04", "ubuntu-25.10",
		"fixed=6.8.0-151.151", "linux-nvidia?distro=ubuntu-26.04 introduced=0 fixed=0",
		"linux?distro=ubuntu-24.04 introduced=0 fixed=0")
	for _, l := range lines(r) {
		if strings.Contains(l, "UBUNTU-VEX") && !strings.Contains(l, "introduced=0 fixed=0") {
			t.Errorf("an entry of the VEX document other than not affected: %s", l)
		}
	}
	var src *Source
	for i, s := range r.DatabaseSpecific.Sources {
		if s.ID == "UBUNTU-VEX-CVE-2026-31431" {
			src = &r.DatabaseSpecific.Sources[i]
		}
	}
	if src == nil || src.URL != UbuntuVEXURL("CVE-2026-31431") || src.Modified != "2026-11-24T18:33:32Z" {
		t.Errorf("sources %+v", r.DatabaseSpecific.Sources)
	}
	if r.Modified != "2026-11-24T18:33:32Z" {
		t.Errorf("modified %s", r.Modified)
	}
}

// What the record decides for hosts: 7.0 kernels not needed, 24.04's
// 6.8 below the fix needed.
func TestUbuntuResolve(t *testing.T) {
	r := build(t, &files{t: t}, copyFail)[0]
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id     string
		needed bool
	}{
		{"pkg:deb/ubuntu/linux@7.0.0-43.43?distro=ubuntu-26.04", false},
		{"pkg:deb/ubuntu/linux@7.0.0-14.14?distro=ubuntu-26.04", false},
		{"pkg:deb/ubuntu/linux-hwe-7.0@7.0.0-43.43~24.04.1?distro=ubuntu-24.04", false},
		{"pkg:deb/ubuntu/linux@6.8.0-110.110?distro=ubuntu-24.04", true},
		{"pkg:deb/ubuntu/linux@6.8.0-117.117?distro=ubuntu-24.04", false},
		{"pkg:deb/ubuntu/linux-nvidia@7.0.0-1005.5?distro=ubuntu-26.04", true},
	} {
		res := predicate.Resolve(ps, component.Component{IDs: []component.PURL{component.MustPURL(c.id)}})
		if !res.Named() || res.Holds() != c.needed {
			t.Errorf("%s: named %v, needed %v, want %v", c.id, res.Named(), res.Holds(), c.needed)
		}
	}
}

// The document's not_affected never takes away what another source
// says: a package it also names with another status, or that is "not
// in release", gets no entry, and an OSV entry that says affected
// still holds beside one that does not.
func TestUbuntuVEXRules(t *testing.T) {
	doc := `{"timestamp": "2026-01-02T03:04:05.123456", "statements": [
	 {"vulnerability": {"name": "CVE-2026-0001"}, "status": "not_affected", "justification": "vulnerable_code_not_present",
	  "products": [{"@id": "pkg:deb/ubuntu/a@1?arch=source&distro=noble"}, {"@id": "pkg:deb/ubuntu/b@1?arch=source&distro=noble"},
	   {"@id": "pkg:deb/ubuntu/c@1?arch=source&distro=resolute"}, {"@id": "pkg:deb/debian/d@1?arch=source&distro=noble"},
	   {"@id": "not a purl"}]},
	 {"vulnerability": {"name": "CVE-2026-0001"}, "status": "not_affected", "justification": "component_not_present",
	  "products": [{"@id": "pkg:deb/ubuntu/e@1?arch=source&distro=noble"}]},
	 {"vulnerability": {"name": "CVE-2026-0001"}, "status": "fixed",
	  "products": [{"@id": "pkg:deb/ubuntu/b@1?arch=source&distro=noble"}]}]}`
	osv := `{"id": "UBUNTU-CVE-2026-0001", "modified": "2026-01-01T00:00:00Z", "upstream": ["CVE-2026-0001"],
	 "affected": [{"package": {"ecosystem": "Ubuntu:26.04:LTS", "name": "c"},
	  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}`
	f := &files{t: t, over: map[string]answer{
		UbuntuVEXURL("CVE-2026-0001"):     {body: doc, status: 200},
		osvVulns + "UBUNTU-CVE-2026-0001": {body: osv, status: 200},
	}}
	r := build(t, f, `{"cves": [{"id": "CVE-2026-0001"}]}`)[0]
	got := strings.Join(lines(r), "\n")
	want := strings.Join([]string{
		"pkg:deb/ubuntu/a?distro=ubuntu-24.04 introduced=0 fixed=0 [UBUNTU-VEX-CVE-2026-0001]",
		"pkg:deb/ubuntu/c?distro=ubuntu-26.04 introduced=0 fixed=0 [UBUNTU-VEX-CVE-2026-0001]",
		"pkg:deb/ubuntu/c?distro=ubuntu-26.04 introduced=0 [UBUNTU-CVE-2026-0001]",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if r.Modified != "2026-01-02T03:04:05Z" {
		t.Errorf("modified %s", r.Modified)
	}
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	res := predicate.Resolve(ps, component.Component{IDs: []component.PURL{
		component.MustPURL("pkg:deb/ubuntu/c@1?distro=ubuntu-26.04")}})
	if !res.Holds() {
		t.Error("an OSV entry that says affected does not hold beside the VEX document's not_affected")
	}
}

// The document is looked for with every CVE; not there is no error, a
// document that cannot be read fails the build.
func TestUbuntuVEXErrors(t *testing.T) {
	u := UbuntuVEXURL("CVE-2026-31431")
	if u != "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/2026/CVE-2026-31431.json" {
		t.Error(u)
	}
	for _, c := range []struct {
		name string
		a    answer
		want string
	}{
		{"status", answer{body: "busy", status: 503}, "status 503"},
		{"network", answer{status: 0, err: context.DeadlineExceeded}, "deadline"},
		{"json", answer{body: `{"statements": 7}`, status: 200}, "VEX document"},
		{"another CVE", answer{body: `{"statements": [{"vulnerability": {"name": "CVE-2026-0001"}}]}`, status: 200}, "CVE-2026-0001"},
	} {
		s, _ := ParseSpec([]byte(copyFail))
		recs, err := Build(context.Background(), &files{t: t, over: map[string]answer{u: c.a}}, s, nil)
		if err == nil || recs != nil {
			t.Errorf("%s: built", c.name)
			continue
		}
		for _, part := range []string{"CVE-2026-31431: ", u, c.want} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("%s: error %q does not say %q", c.name, err, part)
			}
		}
	}
	f := &files{t: t, over: map[string]answer{u: {status: 404}}}
	r := build(t, f, copyFail)[0]
	hasNot(t, r, "UBUNTU-VEX")
}
