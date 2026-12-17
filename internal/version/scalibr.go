// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package version

import (
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/semantic"
)

// dpkg and PEP 440 are ordered by osv-scalibr's semantic package, which
// orders every case of testdata/match-cases.json and every random pair
// of test/reference/run.py as dpkg --compare-versions and
// packaging.version do. The other ecosystems keep their own orderings
// here. scalibr's rpm ordering cuts the release at the first hyphen,
// rpm at the last, so the two differ on strings with more than one
// (which rpm does not make, but a feed or a container can hold). Its
// apk, Maven, Composer and SemVer orderings differ from apk-tools,
// Maven's ComparableVersion, composer/semver and node-semver in cases
// of the file, and it has no generic ordering.

// dpkgCompare orders [epoch:]upstream[-revision]; a version whose epoch
// is no number is none.
func dpkgCompare(a, b string) int {
	x, errx := semantic.ParseDebianVersion(a)
	y, erry := semantic.ParseDebianVersion(b)
	if c, ok := unparsed(errx == nil, erry == nil, a, b); ok {
		return c
	}
	c, _ := x.Compare(y) // the error is for a version of another ecosystem
	return c
}

// The version scheme of PEP 440 with its normalisations: any case, a
// leading v, alpha/beta/c/pre/preview spelled out, optional separators.
// What it does not match is no version, which scalibr would order as a
// legacy version.
var pep440RE = regexp.MustCompile(`^v?(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?([0-9]*))?` +
	`(?:-([0-9]+)|[-_.]?(post|rev|r)[-_.]?([0-9]*))?` +
	`(?:[-_.]?(dev)[-_.]?([0-9]*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

func pep440Compare(a, b string) int {
	oka := pep440RE.MatchString(strings.ToLower(a))
	okb := pep440RE.MatchString(strings.ToLower(b))
	if c, ok := unparsed(oka, okb, a, b); ok {
		return c
	}
	// What the expression matches, scalibr reads without an error.
	x, _ := semantic.ParsePyPIVersion(a)
	y, _ := semantic.ParsePyPIVersion(b)
	c, _ := x.Compare(y)
	return c
}
