// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// hostCase is a package on a host: its identities without the version,
// the version, and whether the document's entries call it affected.
type hostCase struct {
	what    string
	ids     []string
	version string
	needed  bool
}

func resolveVEX(t *testing.T, fixture string, components []string, cases []hostCase) []string {
	t.Helper()
	as, err := ConvertVEX(vexFixture(t, fixture), components)
	if err != nil {
		t.Fatal(err)
	}
	r := &Record{SchemaVersion: SchemaVersion, ID: "CVE-2026-0001", Modified: "2026-01-01T00:00:00Z", Affected: as}
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		var comp component.Component
		for _, id := range c.ids {
			p := component.MustPURL(id)
			p.Version = c.version
			comp.IDs = append(comp.IDs, p)
		}
		res := predicate.Resolve(ps, comp)
		if !res.Named() || res.Holds() != c.needed {
			t.Errorf("%s %s: named %v, needed %v, want %v", c.what, c.version, res.Named(), res.Holds(), c.needed)
		}
	}
	got := lines(r)
	if t.Failed() {
		t.Logf("entries:\n%s", strings.Join(got, "\n"))
	}
	return got
}

var (
	rhel96  = []string{"pkg:rpm/redhat/NAME?distro=rhel-9.6", "pkg:rpm/redhat/NAME?distro=rhel-9"}
	rhel97  = []string{"pkg:rpm/redhat/NAME?distro=rhel-9.7", "pkg:rpm/redhat/NAME?distro=rhel-9"}
	rhel98  = []string{"pkg:rpm/redhat/NAME?distro=rhel-9.8", "pkg:rpm/redhat/NAME?distro=rhel-9"}
	alma9   = []string{"pkg:rpm/almalinux/NAME?distro=almalinux-9", "pkg:rpm/redhat/NAME?distro=rhel-9"}
	rhel100 = []string{"pkg:rpm/redhat/NAME?distro=rhel-10.0", "pkg:rpm/redhat/NAME?distro=rhel-10"}
	rhel101 = []string{"pkg:rpm/redhat/NAME?distro=rhel-10.1", "pkg:rpm/redhat/NAME?distro=rhel-10"}
	rhel102 = []string{"pkg:rpm/redhat/NAME?distro=rhel-10.2", "pkg:rpm/redhat/NAME?distro=rhel-10"}
	alma10  = []string{"pkg:rpm/almalinux/NAME?distro=almalinux-10", "pkg:rpm/redhat/NAME?distro=rhel-10"}
)

func named(ids []string, name string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strings.Replace(id, "NAME", name, 1)
	}
	return out
}

// Red Hat's document of CVE-2024-7347: RHEL 9's AppStream has nginx
// itself (epoch 1 up to 9.5, epoch 2 from 9.6) and the module streams
// 1.22 and 1.24, each with a fix of its own.
func TestVEXModuleStreams(t *testing.T) {
	const (
		fix122 = "1:1.22.1-8.module+el9.5.0+22953+b175c265.1"
		fix124 = "1:1.24.0-4.module+el9.5.0+22954+e2d70a1c.1"
	)
	var cases []hostCase
	for _, h := range []struct {
		what string
		ids  []string
	}{{"RHEL 9.6", rhel96}, {"RHEL 9.8", rhel98}, {"AlmaLinux 9", alma9}} {
		ids := named(h.ids, "nginx")
		cases = append(cases,
			hostCase{h.what + " nginx", ids, "2:1.20.1-22.el9", true},
			hostCase{h.what + " nginx", ids, "2:1.20.1-22.el9_6.1", true},
			hostCase{h.what + " nginx", ids, "2:1.20.1-22.el9_6.2", false},
			hostCase{h.what + " nginx", ids, "2:1.20.1-24.el9_7", false},
			hostCase{h.what + " nginx of 9.5", ids, "1:1.20.1-20.el9", true},
			hostCase{h.what + " nginx:1.22", ids, "1:1.22.1-4.module+el9.2.0+17617+2f289c6c", true},
			hostCase{h.what + " nginx:1.22", ids, fix122, false},
			hostCase{h.what + " nginx:1.22", ids, "1:1.22.1-9.module+el9.6.0+23000+aaaaaaaa", false},
			hostCase{h.what + " nginx:1.24", ids, "1:1.24.0-1.module+el9.4.0+21950+8ebc21e2", true},
			hostCase{h.what + " nginx:1.24", ids, fix124, false},
			hostCase{h.what + " nginx:1.24", ids, "1:1.24.0-5.module+el9.6.0+23000+aaaaaaaa", false},
		)
	}
	cases = append(cases, hostCase{"RHEL 10 nginx", named(rhel100, "nginx"), "2:1.26.3-1.el10", false})
	got := resolveVEX(t, "cve-2024-7347.json", []string{"nginx"}, cases)
	ranges := " introduced=0 fixed=" + fix122 + " introduced=1:1.24 fixed=" + fix124 +
		" introduced=2:0 fixed=2:1.20.1-22.el9_6.2 [REDHAT-CVE-2024-7347]"
	want := []string{
		"pkg:rpm/redhat/nginx?distro=rhel-10 introduced=0 fixed=0 [REDHAT-CVE-2024-7347]",
		"pkg:rpm/redhat/nginx?distro=rhel-9" + ranges,
		"pkg:rpm/redhat/nginx?distro=rhel-9.6" + ranges,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Red Hat's document of CVE-2025-39702: RHEL 9's product lists a fix in
// 9.6 and one in 9.7, and RHEL 10 is two products named by minor.
func TestVEXMinors(t *testing.T) {
	k := func(ids []string) []string { return named(ids, "kernel") }
	got := resolveVEX(t, "cve-2025-39702.json", []string{"kernel"}, []hostCase{
		{"RHEL 9.6", k(rhel96), "5.14.0-570.58.1.el9_6", true},
		{"RHEL 9.6", k(rhel96), "5.14.0-570.60.1.el9_6", false},
		// Past the fix of 9.6 and before its own.
		{"RHEL 9.7", k(rhel97), "5.14.0-611.5.1.el9_7", true},
		{"RHEL 9.7", k(rhel97), "5.14.0-611.7.1.el9_7", false},
		{"RHEL 9.8", k(rhel98), "5.14.0-700.1.1.el9_8", false},
		{"AlmaLinux 9", k(alma9), "5.14.0-611.5.1.el9_7", true},
		{"AlmaLinux 9", k(alma9), "5.14.0-611.7.1.el9_7", false},
		// A rebuild has no minor of its own: the later fix decides.
		{"AlmaLinux 9", k(alma9), "5.14.0-570.60.1.el9_6", true},
		{"RHEL 10.0", k(rhel100), "6.12.0-55.41.1.el10_0", true},
		{"RHEL 10.0", k(rhel100), "6.12.0-55.42.1.el10_0", false},
		{"RHEL 10.1", k(rhel101), "6.12.0-124.8.1.el10_1", true},
		{"RHEL 10.1", k(rhel101), "6.12.0-124.9.1.el10_1", false},
		{"RHEL 10.2", k(rhel102), "6.12.0-200.1.1.el10_2", false},
		{"AlmaLinux 10", k(alma10), "6.12.0-124.8.1.el10_1", true},
		{"AlmaLinux 10", k(alma10), "6.12.0-124.9.1.el10_1", false},
	})
	want := []string{
		"pkg:rpm/redhat/kernel?distro=rhel-10 introduced=0 fixed=6.12.0-124.9.1.el10_1 [REDHAT-CVE-2025-39702]",
		"pkg:rpm/redhat/kernel?distro=rhel-10.0 introduced=0 fixed=6.12.0-55.42.1.el10_0 [REDHAT-CVE-2025-39702]",
		"pkg:rpm/redhat/kernel?distro=rhel-10.1 introduced=0 fixed=6.12.0-124.9.1.el10_1 [REDHAT-CVE-2025-39702]",
		"pkg:rpm/redhat/kernel?distro=rhel-9 introduced=0 fixed=5.14.0-611.7.1.el9_7 [REDHAT-CVE-2025-39702]",
		"pkg:rpm/redhat/kernel?distro=rhel-9.6 introduced=0 fixed=5.14.0-570.60.1.el9_6 [REDHAT-CVE-2025-39702]",
		"pkg:rpm/redhat/kernel?distro=rhel-9.7 introduced=0 fixed=5.14.0-611.7.1.el9_7 [REDHAT-CVE-2025-39702]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Lines that the document does not let be told apart, and lines
// without a fix.
func TestVEXLines(t *testing.T) {
	products := map[string]string{"9": "cpe:/a:redhat:enterprise_linux:9::appstream",
		"10.0": "cpe:/o:redhat:enterprise_linux:10.0", "10.1": "cpe:/o:redhat:enterprise_linux:10.1"}
	for _, c := range []struct {
		name   string
		comps  map[string]string
		status map[string][]string
		want   []string
	}{
		{"a stream without a fix: every version",
			map[string]string{
				"a.src": "pkg:rpm/redhat/x@1.22.1-8.module%2Bel9.5.0%2B1%2Ba?arch=src&epoch=1&rpmmod=x:1.22:1:9",
				"b.src": "pkg:rpm/redhat/x?arch=src&rpmmod=x:1.24"},
			map[string][]string{"fixed": {"9:a.src"}, "known_affected": {"9:b.src"}},
			[]string{"pkg:rpm/redhat/x?distro=rhel-9 all"}},
		{"a stream that is not a version: the highest fix",
			map[string]string{
				"a.src": "pkg:rpm/redhat/x@4.2-8.module%2Bel9.5.0%2B1%2Ba?arch=src&rpmmod=x:rhel9:1:9",
				"b.src": "pkg:rpm/redhat/x@4.0-3.el9_6?arch=src"},
			map[string][]string{"fixed": {"9:a.src", "9:b.src"}},
			[]string{"pkg:rpm/redhat/x?distro=rhel-9 introduced=0 fixed=4.2-8.module+el9.5.0+1+a",
				"pkg:rpm/redhat/x?distro=rhel-9.6 introduced=0 fixed=4.2-8.module+el9.5.0+1+a"}},
		{"the release's own package among the streams' versions: the highest fix",
			map[string]string{
				"a.src": "pkg:rpm/redhat/x@1.22.1-8.module%2Bel9.5.0%2B1%2Ba?arch=src&rpmmod=x:1.22:1:9",
				"b.src": "pkg:rpm/redhat/x@1.26.0-3.el9?arch=src"},
			map[string][]string{"fixed": {"9:a.src", "9:b.src"}},
			[]string{"pkg:rpm/redhat/x?distro=rhel-9 introduced=0 fixed=1.26.0-3.el9"}},
		{"streams alone: below the first stream is the first stream",
			map[string]string{
				"a.src": "pkg:rpm/redhat/x@1.22.1-8.module%2Bel9.5.0%2B1%2Ba?arch=src&rpmmod=x:1.22:1:9",
				"b.src": "pkg:rpm/redhat/x@1.24.0-4.module%2Bel9.5.0%2B1%2Ba?arch=src&rpmmod=x:1.24:1:9"},
			map[string][]string{"fixed": {"9:a.src", "9:b.src"}},
			[]string{"pkg:rpm/redhat/x?distro=rhel-9 introduced=0 fixed=1.22.1-8.module+el9.5.0+1+a" +
				" introduced=1.24 fixed=1.24.0-4.module+el9.5.0+1+a"}},
		{"the release's own package without a fix beside a fixed stream",
			map[string]string{
				"a.src": "pkg:rpm/redhat/x@1.22.1-8.module%2Bel9.5.0%2B1%2Ba?arch=src&rpmmod=x:1.22:1:9",
				"x.src": "pkg:rpm/redhat/x?arch=src"},
			map[string][]string{"fixed": {"9:a.src"}, "known_affected": {"9:x.src"}},
			[]string{"pkg:rpm/redhat/x?distro=rhel-9 introduced=0 fixed=1.22.1-8.module+el9.5.0+1+a introduced=1:0"}},
		{"fixed in one minor, no fix yet in the next: the release has no fix",
			map[string]string{"k.src": "pkg:rpm/redhat/kernel@6.12.0-55.42.1.el10_0?arch=src",
				"kernel.src": "pkg:rpm/redhat/kernel?arch=src"},
			map[string][]string{"fixed": {"10.0:k.src"}, "known_affected": {"10.1:kernel.src"}},
			[]string{"pkg:rpm/redhat/kernel?distro=rhel-10 all",
				"pkg:rpm/redhat/kernel?distro=rhel-10.0 introduced=0 fixed=6.12.0-55.42.1.el10_0",
				"pkg:rpm/redhat/kernel?distro=rhel-10.1 all"}},
	} {
		as, err := ConvertVEX(vexDoc(products, c.comps, c.status), nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range lines(&Record{Affected: as}) {
			got = append(got, strings.TrimSuffix(l, " [REDHAT-CVE-2026-0001]"))
		}
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
			t.Errorf("%s: got:\n%s\nwant:\n%s", c.name, strings.Join(got, "\n"), strings.Join(c.want, "\n"))
		}
	}
}
