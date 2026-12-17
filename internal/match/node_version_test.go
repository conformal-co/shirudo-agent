// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import (
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// The inventory names a Node.js interpreter pkg:generic/node at the
// release its binary carries, and a record for the interpreter itself
// is answered against that version: inside the ranges of the vendor
// advisory, including a prerelease line, and outside them before and
// after.
func TestNeededNodeInterpreter(t *testing.T) {
	const id = "CVE-2026-143945"
	rec, err := predicate.ParseRecord([]byte(`{"id":"` + id + `","affected":[{"package":{"purl":"pkg:generic/node"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"26.0.0"},{"fixed":"26.15.1"},
		{"introduced":"27.0.0-alpha.0.0"},{"fixed":"27.0.0-alpha.0.4.0"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	recs := NewRecords([]*predicate.Record{rec})
	p := &Package{Mitigates: []string{id}}
	for v, want := range map[string]Needed{
		"26.0.0": Yes, "26.15.0": Yes, "27.0.0-alpha.0.3.0": Yes,
		"26.15.1": No, "26.16.0": No, "24.11.0": No, "22.24.0": No, "27.0.0-alpha.0.4.0": No,
	} {
		c := component.Component{IDs: []component.PURL{component.MustPURL("pkg:generic/node@" + v)}}
		if got := needed(p, recs, c); got.needed != want {
			t.Errorf("node %s: %+v, want %v", v, got, want)
		}
	}
}
