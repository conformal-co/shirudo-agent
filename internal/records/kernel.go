// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"regexp"
	"sort"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// An AlmaLinux or Rocky kernel update describes the packages of one
// kernel build. OSV gives the distribution major and starts every update
// at zero, even when two updates of the same CVE are for different kernel
// lines. The union would cover packages the vendor already fixed.
//
// Only reconcile entries returned by a query for the kernel, within one
// exact package identity. Keep the source documents (including superseded
// updates) in the record. An unfamiliar shape keeps the original ranges.
func kernelRanges(in []Affected, queried map[string]bool) []Affected {
	if len(queried) == 0 {
		return in
	}
	groups := make(map[string][]Affected)
	var out []Affected
	for _, a := range in {
		if queried[a.source()] {
			groups[a.Package.PURL] = append(groups[a.Package.PURL], a)
		} else {
			out = append(out, a)
		}
	}
	for purl, group := range groups {
		out = append(out, kernelLines(purl, group)...)
	}
	return out // normalise sorts all entries afterwards.
}

// Examples of the two published release forms are
// 5.14.0-611.49.2.el9_7 and 0:5.14.0-611.54.1.el9_7.cloud.1.0.
var kernelRelease = regexp.MustCompile(`^((?:0:)?[0-9]+\.[0-9]+\.[0-9]+-)([0-9]+)(?:\.[0-9]+)+\.el([0-9]+)_([0-9]+)(\.cloud(?:\.[0-9]+)+)?$`)

// Only the early AlmaLinux A updates followed by the standard numbered
// erratum are known to be superseded on the same line. Two arbitrary
// errata may be independent corrections and must both survive.
var almaEarly = regexp.MustCompile(`^ALSA-[0-9]{4}:A[0-9]+$`)
var almaNumbered = regexp.MustCompile(`^ALSA-[0-9]{4}:[0-9]+$`)

func kernelLines(purl string, group []Affected) []Affected {
	if len(group) < 2 {
		return group
	}
	id, err := component.ParsePURL(purl)
	if err != nil || id.Type != "rpm" || (id.Namespace != "almalinux" && id.Namespace != "rocky") {
		return group
	}
	type line struct {
		entry                     Affected
		fixed, base, minor, cloud string
	}
	var rows []line
	var prefix string
	for _, a := range group {
		if a.EcosystemSpecific != nil || len(a.Ranges) != 1 || a.Ranges[0].Type != "ECOSYSTEM" {
			return group
		}
		ev := a.Ranges[0].Events
		if len(ev) != 2 || ev[0] != (Event{Introduced: "0"}) || ev[1] != (Event{Fixed: ev[1].Fixed}) {
			return group
		}
		fixed := ev[1].Fixed
		parts := kernelRelease.FindStringSubmatch(fixed)
		if parts == nil || id.Qualifiers["distro"] != id.Namespace+"-"+parts[3] {
			return group
		}
		if prefix != "" && parts[1] != prefix {
			return group
		}
		prefix = parts[1]
		source := a.source()
		if id.Namespace == "almalinux" {
			if !(almaEarly.MatchString(source) || almaNumbered.MatchString(source)) || parts[5] != "" {
				return group
			}
		} else if (parts[5] == "" && !strings.HasPrefix(source, "RLSA-")) ||
			(parts[5] != "" && !strings.HasPrefix(source, "RXSA-")) {
			return group
		}
		rows = append(rows, line{a, fixed, prefix + parts[2], parts[4], parts[5]})
	}
	sort.Slice(rows, func(i, j int) bool {
		if c := version.Compare(version.RPM, rows[i].fixed, rows[j].fixed); c != 0 {
			return c < 0
		}
		return rows[i].entry.source() < rows[j].entry.source()
	})
	var out []Affected
	var previous line
	for i, r := range rows {
		start := "0"
		switch {
		case r.cloud != "":
			// The cloud advisory can extend exactly the corresponding base RPM.
			// Preserve the cloud versions before its own fixed build.
			if i == 0 || strings.TrimSuffix(r.fixed, r.cloud) != previous.fixed ||
				strings.TrimPrefix(r.entry.source(), "RXSA-") != strings.TrimPrefix(previous.entry.source(), "RLSA-") {
				return group
			}
			start = previous.fixed + ".cloud"
		case i == 0:
		case r.minor == previous.minor:
			// Retain the first fixed build in the same AlmaLinux series.
			if r.base != previous.base || !almaEarly.MatchString(previous.entry.source()) ||
				!almaNumbered.MatchString(r.entry.source()) {
				return group
			}
			// A third update on this line is ambiguous. Compare any
			// later row to the numbered erratum we have just consumed.
			previous = r
			continue
		default:
			// The next kernel series has its own release floor, e.g. 5.14.0-687.
			if version.Compare(version.RPM, r.minor, previous.minor) <= 0 ||
				version.Compare(version.RPM, r.base, previous.fixed) <= 0 {
				return group
			}
			start = r.base
		}
		a := r.entry
		a.Ranges = events(Event{Introduced: start}, Event{Fixed: r.fixed})
		out = append(out, a)
		previous = r
	}
	return out
}
