// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

func kernelUpdate(purl, advisory, fix string) Affected {
	return Affected{Package: Package{PURL: purl}, DatabaseSpecific: &EntryOrigin{Source: advisory},
		Ranges: events(Event{Introduced: "0"}, Event{Fixed: fix})}
}

func TestKernelReleaseLines(t *testing.T) {
	const alma = "pkg:rpm/almalinux/kernel-core?distro=almalinux-9"
	const rocky = "pkg:rpm/rocky/kernel?distro=rocky-9"
	const el10 = "pkg:rpm/almalinux/kernel?distro=almalinux-10"
	const rockFix = "0:5.14.0-611.54.1.el9_7"
	in := []Affected{
		kernelUpdate(alma, "ALSA-2026:19225", "5.14.0-687.5.3.el9_8"),
		kernelUpdate(rocky, "RXSA-2026:13565", rockFix+".cloud.1.0"),
		kernelUpdate(alma, "ALSA-2026:A002", "5.14.0-611.49.2.el9_7"),
		kernelUpdate(el10, "ALSA-2026:19074", "6.12.0-211.7.3.el10_2"),
		kernelUpdate(rocky, "RLSA-2026:13565", rockFix),
		kernelUpdate(alma, "ALSA-2026:13565", "5.14.0-611.54.1.el9_7"),
		kernelUpdate(el10, "ALSA-2026:13566", "6.12.0-124.55.1.el10_1"),
		kernelUpdate(el10, "ALSA-2026:A003", "6.12.0-124.52.2.el10_1"),
	}
	makeRecord := func(as []Affected) *Record {
		t.Helper()
		m := merge{cve: "CVE-2026-31431", affected: as, newest: time.Unix(1, 0), kernelAdvisories: map[string]bool{}, sources: map[string]Source{}}
		for _, a := range as {
			m.kernelAdvisories[a.source()] = true
			m.sources[a.source()] = Source{ID: a.source()}
		}
		r, err := m.record()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	before, _ := json.Marshal(in)
	r := makeRecord(in)
	after, _ := json.Marshal(in)
	if string(before) != string(after) {
		t.Fatal("mutated the source ranges")
	}
	if len(r.Affected) != 6 || len(r.DatabaseSpecific.Sources) != len(in) {
		t.Fatalf("got %d entries from %d sources", len(r.Affected), len(r.DatabaseSpecific.Sources))
	}
	slices.Reverse(in)
	if !reflect.DeepEqual(r, makeRecord(in)) {
		t.Fatal("result depends on advisory order")
	}
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, v string
		want  bool
	}{
		{alma, "5.14.0-611.49.1.el9_7", true},
		{alma, "5.14.0-611.49.2.el9_7", false},
		{alma, "5.14.0-611.51.1.el9_7", false},
		{alma, "5.14.0-611.54.1.el9_7", false},
		{alma, "5.14.0-687", true},
		{alma, "5.14.0-687.5.2.el9_8", true},
		{alma, "5.14.0-687.5.3.el9_8", false},
		{rocky, "0:5.14.0-611.54.0.el9_7", true},
		{rocky, rockFix, false},
		{rocky, rockFix + ".cloud.0.9", true},
		{rocky, rockFix + ".cloud.1.0", false},
		{el10, "6.12.0-124.52.2.el10_1", false},
		{el10, "6.12.0-211.7.2.el10_2", true},
		{el10, "6.12.0-211.7.3.el10_2", false},
	} {
		id := component.MustPURL(tc.id)
		id.Version = tc.v
		got := predicate.Resolve(ps, component.Component{IDs: []component.PURL{id}})
		if got.Answer() == predicate.Unknown || got.Holds() != tc.want {
			t.Errorf("%s at %s: %v, want affected %t", tc.id, tc.v, got, tc.want)
		}
	}
}

func TestKernelUnrecognisedRangesArePreserved(t *testing.T) {
	const p = "pkg:rpm/almalinux/kernel?distro=almalinux-9"
	const rock = "pkg:rpm/rocky/kernel?distro=rocky-9"
	a := kernelUpdate(p, "ALSA-2026:93412", "5.14.0-687.64.1.el9_8")
	b := kernelUpdate(p, "ALSA-2026:97873", "5.14.0-741.20.1.el9_9")
	props := b
	props.EcosystemSpecific = &EcosystemSpecific{Properties: map[string][]string{"arch": {"x86_64"}}}
	explicit := b
	explicit.Ranges = events(Event{Introduced: "5.14.0-740"}, Event{Fixed: "5.14.0-741.20.1.el9_9"})
	for _, in := range [][]Affected{
		{a, props}, {a, explicit}, {a, kernelUpdate(p, "ALSA-2026:97873", "unknown")},
		{a, kernelUpdate(p, "ALSA-2026:97873", "5.14.0-741.20.1.el10_9")},
		{a, kernelUpdate(p, "ALSA-2026:97873", "5.14.0-687.70.1.el9_8")},
		{kernelUpdate(p, "ALSA-2026:A001", "5.14.0-687.63.1.el9_8"), a,
			kernelUpdate(p, "ALSA-2026:97873", "5.14.0-687.70.1.el9_8")},
		{a, kernelUpdate(p, "ALSA-2026:97873", "6.12.0-741.20.1.el9_9")},
		{a, kernelUpdate(p, "ALSA-2026:97873", "5.14.0-741.20.1.el9_7")},
		{a, kernelUpdate(p, "OTHER", "5.14.0-741.20.1.el9_9")},
		{kernelUpdate(rock, "RLSA-2026:13565", "0:5.14.0-611.54.1.el9_7"), kernelUpdate(rock, "RXSA-2026:1234", "0:5.14.0-611.54.1.el9_7.cloud.1.0")},
	} {
		if !reflect.DeepEqual(in, kernelLines(in[0].Package.PURL, in)) {
			t.Errorf("rewrote unknown group from %s", in[1].source())
		}
	}
	in := []Affected{a, b}
	if !reflect.DeepEqual(in, kernelRanges(in, nil)) {
		t.Fatal("rewrote a non-kernel query")
	}
	if !reflect.DeepEqual(normalise(in), normalise(kernelRanges(in, map[string]bool{a.source(): true}))) {
		t.Fatal("rewrote an unrelated source")
	}
	if got := normalise(kernelRanges(in, map[string]bool{a.source(): true, b.source(): true})); len(got) != 2 || got[1].Ranges[0].Events[0].Introduced != "5.14.0-741" {
		t.Errorf("missing minor floor: %v", got)
	}
}
