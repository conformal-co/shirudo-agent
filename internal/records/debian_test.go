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

// Debian's OSV record of CVE-2025-21632 has the fix of 13 and leaves 12
// out, which the tracker calls not affected.
func TestDebianNotAffected(t *testing.T) {
	r := build(t, &files{t: t}, `{"cves": [{"id": "CVE-2025-21632"}]}`)[0]
	got := strings.Join(lines(r), "\n")
	want := strings.Join([]string{
		"pkg:deb/debian/linux?distro=debian-12 introduced=0 fixed=0 [DEBIAN-TRACKER]",
		"pkg:deb/debian/linux?distro=debian-13 introduced=0 fixed=6.12.10-1 [DEBIAN-CVE-2025-21632]",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	var ids []string
	for _, s := range r.DatabaseSpecific.Sources {
		ids = append(ids, s.ID+" "+s.URL)
	}
	if g := strings.Join(ids, "\n"); !strings.Contains(g, "DEBIAN-TRACKER "+DebianTracker) {
		t.Errorf("sources:\n%s", g)
	}
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	for id, needed := range map[string]bool{
		"pkg:deb/debian/linux@6.1.170-1?distro=debian-12":  false,
		"pkg:deb/debian/linux@6.12.9-1?distro=debian-13":   true,
		"pkg:deb/debian/linux@6.12.117-1?distro=debian-13": false,
	} {
		res := predicate.Resolve(ps, component.Component{IDs: []component.PURL{component.MustPURL(id)}})
		if !res.Named() || res.Holds() != needed {
			t.Errorf("%s: named %v, needed %v, want %v", id, res.Named(), res.Holds(), needed)
		}
	}
}

func TestDebianTracker(t *testing.T) {
	es, err := debianNotAffected([]byte(`{
	 "linux": {"CVE-2025-0001": {"releases": {
	   "bookworm": {"status": "resolved", "fixed_version": "0"},
	   "trixie": {"status": "resolved", "fixed_version": "6.12.1-1"},
	   "forky": {"status": "resolved", "fixed_version": "0"},
	   "sid": {"status": "resolved", "fixed_version": "0"}}},
	  "TEMP-0000000-000001": {"releases": {"bookworm": {"status": "resolved", "fixed_version": "0"}}}},
	 "Glibc": {"CVE-2025-0001": {"releases": {
	   "trixie": {"status": "resolved", "fixed_version": "0"},
	   "bookworm": {"status": "open"}}}},
	 "x": {"CVE-2025-0002": {"releases": {"bookworm": {"status": "undetermined", "fixed_version": "0"}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for id, as := range es {
		for _, a := range normalise(as) {
			got = append(got, id+" "+a.Package.PURL)
		}
	}
	if g := strings.Join(got, "\n"); g != "CVE-2025-0001 pkg:deb/debian/glibc?distro=debian-13\nCVE-2025-0001 pkg:deb/debian/linux?distro=debian-12" {
		t.Errorf("got:\n%s", g)
	}
	for _, bad := range []string{``, `[]`, `{}`, `{"linux": 7}`, `{"linux": {}`} {
		if _, err := debianNotAffected([]byte(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// The tracker is read once in a build, and a tracker that cannot be
// read fails it.
func TestDebianTrackerErrors(t *testing.T) {
	spec := `{"cves": [{"id": "CVE-2026-31431"}, {"id": "CVE-2025-21632"}]}`
	f := &files{t: t}
	build(t, f, spec)
	n := 0
	for _, u := range f.gets {
		if u == DebianTracker {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the tracker was read %d times", n)
	}
	for _, c := range []struct {
		name string
		a    answer
		want string
	}{
		{"not found", answer{status: 404}, "not found"},
		{"status", answer{body: "busy", status: 503}, "status 503"},
		{"json", answer{body: `<html>`, status: 200}, "source packages"},
	} {
		s, _ := ParseSpec([]byte(spec))
		recs, err := Build(context.Background(), &files{t: t, over: map[string]answer{DebianTracker: c.a}}, s, nil)
		if err == nil || recs != nil {
			t.Errorf("%s: built", c.name)
			continue
		}
		for _, part := range []string{"CVE-2026-31431: ", DebianTracker, c.want} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("%s: error %q does not say %q", c.name, err, part)
			}
		}
	}
}
