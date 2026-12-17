// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

// DebianTracker is the Debian security tracker's data, every source
// package and every issue in one document (about 92 MiB in 2026-12).
const DebianTracker = "https://security-tracker.debian.org/tracker/data/json"

// DebianTrackerSource is the source id of the entries from it.
const DebianTrackerSource = "DEBIAN-TRACKER"

// debianNotAffected are, per CVE, the entries of the source packages
// the tracker calls not affected in a release the distro table has:
// "resolved" with fixed_version "0", which is how the tracker writes
// <not-affected>. Debian's OSV records, which hold the rest of what the
// tracker says, leave these out. The map is never nil.
func debianNotAffected(doc []byte) (map[string][]Affected, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not an object of source packages")
	}
	out := map[string][]Affected{}
	packages := 0
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := t.(string)
		var issues map[string]struct {
			Releases map[string]struct {
				Status       string `json:"status"`
				FixedVersion string `json:"fixed_version"`
			} `json:"releases"`
		}
		if err := dec.Decode(&issues); err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		packages++
		for id, issue := range issues {
			if !cveID.MatchString(id) {
				continue
			}
			for codename, st := range issue.Releases {
				if st.Status != "resolved" || st.FixedVersion != "0" {
					continue
				}
				v, ok := component.VendorOfCodename("debian", codename)
				if !ok {
					continue
				}
				p, err := component.ParsePURL(component.PURL{Type: v.Type, Namespace: v.Namespace, Name: name}.String())
				if err != nil {
					continue
				}
				out[id] = append(out[id], entry(p.With("distro", v.Distro), DebianTrackerSource, []Range{span("0", "0")}))
			}
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, fmt.Errorf("not an object of source packages")
	}
	if packages == 0 {
		return nil, fmt.Errorf("no source package")
	}
	return out, nil
}

// debian takes in what the tracker says of the CVE. The tracker is read
// once in a build, and must be there.
func (b *Builder) debian(ctx context.Context, m *merge) error {
	if b.tracker == nil {
		body, found, err := b.get(ctx, DebianTracker)
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("GET %s: not found", DebianTracker)
		}
		if b.tracker, err = debianNotAffected(body); err != nil {
			return fmt.Errorf("%s: %v", DebianTracker, err)
		}
	}
	es := b.tracker[m.cve]
	if len(es) > 0 {
		m.source(DebianTrackerSource, DebianTracker, "")
		m.affected = append(m.affected, es...)
	}
	b.logf("%s: %s: %d entries", m.cve, DebianTracker, len(es))
	return nil
}
