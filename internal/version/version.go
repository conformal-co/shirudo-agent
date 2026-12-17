// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package version orders version strings the way each package ecosystem
// does. Compare is total and transitive for every ordering and any two
// strings, so a range never fails to evaluate: a string that is no
// version of the ecosystem is before every version of it, and two such
// strings order by the generic rules.
package version

import (
	"slices"
	"strings"
)

// Ordering names one way of ordering versions.
type Ordering string

const (
	Generic  Ordering = "generic"
	Dpkg     Ordering = "dpkg"
	RPM      Ordering = "rpm"
	APK      Ordering = "apk"
	SemVer   Ordering = "semver"
	PEP440   Ordering = "pep440"
	Maven    Ordering = "maven"
	Composer Ordering = "composer"
)

// Orderings are all the orderings.
var Orderings = []Ordering{Generic, Dpkg, RPM, APK, SemVer, PEP440, Maven, Composer}

// byType is the ordering of each purl type; a type not listed is generic.
var byType = map[string]Ordering{
	"deb": Dpkg, "rpm": RPM, "apk": APK,
	"npm": SemVer, "golang": SemVer, "cargo": SemVer,
	"pypi": PEP440, "maven": Maven, "composer": Composer,
	"generic": Generic,
}

// ForType is the ordering of a purl type.
func ForType(purlType string) Ordering {
	if o, ok := byType[purlType]; ok {
		return o
	}
	return Generic
}

// Known is whether name is an ordering.
func Known(name Ordering) bool {
	return slices.Contains(Orderings, name)
}

// Compare is -1, 0 or 1 as a orders before, with or after b.
func Compare(o Ordering, a, b string) int {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	switch o {
	case Dpkg:
		return dpkgCompare(a, b)
	case RPM:
		return rpmCompare(a, b)
	case APK:
		return apkCompare(a, b)
	case SemVer:
		return semverCompare(a, b)
	case PEP440:
		return pep440Compare(a, b)
	case Maven:
		return mavenCompare(a, b)
	case Composer:
		return composerCompare(a, b)
	}
	return genericCompare(a, b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func sign(v int) int {
	switch {
	case v < 0:
		return -1
	case v > 0:
		return 1
	}
	return 0
}

// run is the end of the run of bytes ok accepts that starts at i.
func run(s string, i int, ok func(byte) bool) int {
	for i < len(s) && ok(s[i]) {
		i++
	}
	return i
}

// numCompare orders two runs of digits of any length as numbers.
func numCompare(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func allDigits(s string) bool { return s != "" && run(s, 0, isDigit) == len(s) }

// ---------------------------------------------------------------- generic

// The generic ordering, of pkg:generic and of every type without an
// ordering of its own, and of the kernel release.
//
// A version is cut into tokens: runs of digits (numbers) and runs of
// letters (words), lowered. A leading v before a digit and everything
// from a + on are left out; any other byte only separates.
//
// The numbers a version starts with are its release, with zeros at the
// end left out: 1.0 is 1.0.0. Releases order number by number, a
// missing number as 0. Versions of one release order by what follows
// it, the suffix, token by token, where a version that has ended goes on
// with nothing for ever. Suffix tokens are of four kinds, in this order:
//
//	pre-release words   dev, alpha, beta, rc, ... and any word not known;
//	                    by rank, then by spelling
//	nothing             the end, the number 0, the words final, ga, release
//	post-release words  post, p, pl, patch, sp, r, rev, and a letter on
//	                    its own (the w of 1.1.1w); by spelling
//	numbers above 0     by value
//
// A single letter a, b, c or m is alpha, beta, rc or milestone only
// where a digit follows it at once (1.0a1, 2.0b2); elsewhere it is a
// letter on its own, so 1.1.1 < 1.1.1a < 1.1.1m < 1.1.1w < 1.1.2.
//
// The ordering is total and transitive: it compares two keys element by
// element under one order of elements.
//
//	6.8 < 6.8.0-149 < 6.8.0-1070 < 6.9         a kernel's numbers
//	3.0.0.beta1 < 3.0.0.rc1 < 3.0.0 = 3.0      pre-releases
//	9.6 = 9.6.0 < 9.6p1 = 9.6.0p1 < 9.6.1      post-releases
//	1.0.2 < 1.0.2p < 1.0.2q < 1.0.3            letters

// Ranks of the words that mark a pre-release (below 0), nothing (0) or
// a post-release (above); a word not listed is a pre-release just below
// the release.
var wordRank = map[string]int{
	"dev": -10, "snapshot": -10, "alpha": -8, "a": -8, "beta": -6, "b": -6,
	"milestone": -4, "m": -4, "rc": -2, "c": -2, "cr": -2, "pre": -2, "preview": -2,
	"final": 0, "ga": 0, "release": 0,
	"post": 2, "p": 2, "pl": 2, "patch": 2, "sp": 2, "r": 2, "rev": 2,
}

type token struct {
	s      string
	number bool
	glued  bool // a word with a digit right after it
}

// tokens are the runs of digits and of letters of a version, lowered, a
// leading v and anything from a + on left out. Other bytes only separate.
func tokens(v string) []token {
	s := strings.ToLower(v)
	if len(s) >= 2 && s[0] == 'v' && isDigit(s[1]) {
		s = s[1:]
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var out []token
	for i := 0; i < len(s); {
		switch {
		case isDigit(s[i]):
			j := run(s, i, isDigit)
			out = append(out, token{s: s[i:j], number: true})
			i = j
		case isAlpha(s[i]):
			j := run(s, i, isAlpha)
			out = append(out, token{s: s[i:j], glued: j < len(s) && isDigit(s[j])})
			i = j
		default:
			i++
		}
	}
	return out
}

// The kinds of a suffix token, in order.
const (
	kindPre = iota
	kindNothing
	kindPost
	kindNumber
)

// element is a suffix token as it orders: its kind, within pre-release
// words the rank, then the spelling or the number.
type element struct {
	kind, rank int
	s          string
}

var nothing = element{kind: kindNothing}

func elementOf(t token) element {
	if t.number {
		if strings.Trim(t.s, "0") == "" {
			return nothing
		}
		return element{kind: kindNumber, s: t.s}
	}
	rank, known := wordRank[t.s]
	if len(t.s) == 1 && (!known || (rank < 0 && !t.glued)) {
		return element{kind: kindPost, s: t.s} // a letter on its own
	}
	switch {
	case !known:
		return element{kind: kindPre, rank: -1, s: t.s}
	case rank < 0:
		return element{kind: kindPre, rank: rank, s: t.s}
	case rank == 0:
		return nothing
	}
	return element{kind: kindPost, s: t.s}
}

func elementCompare(x, y element) int {
	switch {
	case x.kind != y.kind:
		return sign(x.kind - y.kind)
	case x.kind == kindNumber:
		return numCompare(x.s, y.s)
	case x.rank != y.rank:
		return sign(x.rank - y.rank)
	}
	return strings.Compare(x.s, y.s)
}

// release is how many of the tokens are the numbers the version starts
// with, zeros at their end not counted.
func release(ts []token) (n, end int) {
	for end < len(ts) && ts[end].number {
		end++
	}
	n = end
	for n > 0 && strings.Trim(ts[n-1].s, "0") == "" {
		n--
	}
	return n, end
}

// genericCompare orders two versions as the generic ordering says.
func genericCompare(a, b string) int {
	ta, tb := tokens(a), tokens(b)
	na, ea := release(ta)
	nb, eb := release(tb)
	for i := 0; i < na || i < nb; i++ {
		switch {
		case i >= na:
			return -1
		case i >= nb:
			return 1
		}
		if c := numCompare(ta[i].s, tb[i].s); c != 0 {
			return c
		}
	}
	ta, tb = ta[ea:], tb[eb:]
	for i := 0; i < len(ta) || i < len(tb); i++ {
		x, y := nothing, nothing
		if i < len(ta) {
			x = elementOf(ta[i])
		}
		if i < len(tb) {
			y = elementOf(tb[i])
		}
		if c := elementCompare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// unparsed orders two versions of which at least one is none of its
// ecosystem: such a version is before every one that is, and two of
// them order by the generic rules. ok is false when both are versions.
func unparsed(oka, okb bool, a, b string) (c int, ok bool) {
	switch {
	case oka && okb:
		return 0, false
	case oka:
		return 1, true
	case okb:
		return -1, true
	}
	return genericCompare(a, b), true
}

// ----------------------------------------------------------------- semver

type semver struct {
	core [4]string
	pre  string
}

// parseSemver reads [v]MAJOR[.MINOR[.PATCH]][-PRE][+BUILD]; npm and Go
// write versions this way. A fourth number is read as well; a fifth
// makes it something else.
func parseSemver(v string) (semver, bool) {
	var out semver
	if len(v) >= 2 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	core := v
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core, out.pre = v[:i], v[i+1:]
		if out.pre == "" {
			return out, false
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) > len(out.core) {
		return out, false
	}
	for i := range out.core {
		out.core[i] = "0"
		if i < len(parts) {
			if !allDigits(parts[i]) {
				return out, false
			}
			out.core[i] = parts[i]
		}
	}
	for i := 0; i < len(out.pre); i++ {
		c := out.pre[i]
		if !isDigit(c) && !isAlpha(c) && c != '.' && c != '-' {
			return out, false
		}
	}
	return out, true
}

// A pre-release is before its release; its identifiers order one by one,
// a number before a word, the shorter list first.
func semverPreCompare(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, y := pa[i], pb[i]
		nx, ny := allDigits(x), allDigits(y)
		var c int
		switch {
		case nx && ny:
			c = numCompare(x, y)
		case nx:
			c = -1
		case ny:
			c = 1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return sign(len(pa) - len(pb))
}

func semverCompare(a, b string) int {
	sa, oka := parseSemver(a)
	sb, okb := parseSemver(b)
	if c, ok := unparsed(oka, okb, a, b); ok {
		return c
	}
	for i := range sa.core {
		if c := numCompare(sa.core[i], sb.core[i]); c != 0 {
			return c
		}
	}
	return semverPreCompare(sa.pre, sb.pre)
}
