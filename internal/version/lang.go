// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package version

import (
	"regexp"
	"strings"
)

// ------------------------------------------------------------------ Maven

// Maven's ComparableVersion: items separated by dots, hyphens and
// changes between digits and letters; a hyphen or such a change opens a
// sub-list, and so does a word that ends the version or runs into a
// digit, so 1.0.rc1 is 1.0-rc1; trailing zeros and release words fall
// away.
type mavenItem struct {
	kind int // 0 number, 1 word, 2 list
	s    string
	list []mavenItem
}

var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

// mavenWord is a word as Maven ranks it: a known qualifier by its place,
// anything else after them all in its own order.
func mavenWord(w string, beforeDigit bool) string {
	if beforeDigit && len(w) == 1 {
		switch w {
		case "a":
			w = "alpha"
		case "b":
			w = "beta"
		case "m":
			w = "milestone"
		}
	}
	switch w {
	case "ga", "final", "release":
		w = ""
	case "cr":
		w = "rc"
	}
	for i, q := range mavenQualifiers {
		if q == w {
			return string(rune('0' + i))
		}
	}
	return "7-" + w
}

const mavenRelease = "5"

func (m mavenItem) null() bool {
	switch m.kind {
	case 0:
		return strings.Trim(m.s, "0") == ""
	case 1:
		return m.s == mavenRelease
	}
	return len(m.list) == 0
}

func mavenTrim(l []mavenItem) []mavenItem {
	for i := len(l) - 1; i >= 0; i-- {
		if l[i].null() {
			l = append(l[:i], l[i+1:]...)
		} else if l[i].kind != 2 {
			break
		}
	}
	return l
}

// parseMaven builds the item tree. path is the list being filled: the
// root, or the last item of its parent, and so on down.
func parseMaven(v string) []mavenItem {
	v = strings.ToLower(v)
	root := &mavenItem{kind: 2}
	path := []*mavenItem{root}
	cur := func() *mavenItem { return path[len(path)-1] }
	add := func(it mavenItem) { cur().list = append(cur().list, it) }
	open := func() {
		add(mavenItem{kind: 2})
		path = append(path, &cur().list[len(cur().list)-1])
	}
	item := func(digits bool, s string, beforeDigit bool) mavenItem {
		if digits {
			return mavenItem{kind: 0, s: s}
		}
		return mavenItem{kind: 1, s: mavenWord(s, beforeDigit)}
	}
	start, digits := 0, false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '.' || c == '-':
			if i == start {
				add(mavenItem{kind: 0, s: "0"})
			} else {
				add(item(digits, v[start:i], false))
			}
			start = i + 1
			if c == '-' {
				open()
			}
		case isDigit(c):
			if !digits && i > start {
				if len(cur().list) > 0 {
					open()
				}
				add(item(false, v[start:i], true))
				start = i
				open()
			}
			digits = true
		default:
			if digits && i > start {
				add(item(true, v[start:i], false))
				start = i
				open()
			}
			digits = false
		}
	}
	if len(v) > start {
		if !digits && len(cur().list) > 0 {
			open()
		}
		add(item(digits, v[start:], false))
	}
	for i := len(path) - 1; i >= 0; i-- {
		path[i].list = mavenTrim(path[i].list)
	}
	return root.list
}

func mavenItemCompare(a, b *mavenItem) int {
	if b == nil {
		switch a.kind {
		case 0:
			if a.null() {
				return 0
			}
			return 1
		case 1:
			return strings.Compare(a.s, mavenRelease)
		}
		for i := range a.list {
			if c := mavenItemCompare(&a.list[i], nil); c != 0 {
				return c
			}
		}
		return 0
	}
	switch {
	case a.kind == 0 && b.kind == 0:
		return numCompare(a.s, b.s)
	case a.kind == 0:
		return 1
	case b.kind == 0:
		return -1
	case a.kind == 1 && b.kind == 1:
		return strings.Compare(a.s, b.s)
	case a.kind == 1:
		return -1
	case b.kind == 1:
		return 1
	}
	return mavenListCompare(a.list, b.list)
}

func mavenListCompare(a, b []mavenItem) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var c int
		switch {
		case i >= len(a):
			c = -mavenItemCompare(&b[i], nil)
		case i >= len(b):
			c = mavenItemCompare(&a[i], nil)
		default:
			c = mavenItemCompare(&a[i], &b[i])
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

func mavenCompare(a, b string) int {
	return mavenListCompare(parseMaven(a), parseMaven(b))
}

// --------------------------------------------------------------- Composer

// Composer normalises a version as composer/semver's VersionParser does
// and orders the result with PHP's version_compare.
const composerModifier = `[._-]?(?:(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?[0-9]+)*))?([.-]?dev)?$`

var (
	composerFlagRE   = regexp.MustCompile(`(?i)@(?:stable|rc|beta|alpha|dev)$`)
	composerPlainRE  = regexp.MustCompile(`(?i)^v?([0-9]{1,5})(\.[0-9]+)?(\.[0-9]+)?(\.[0-9]+)?` + composerModifier)
	composerDateRE   = regexp.MustCompile(`(?i)^v?([0-9]{4}(?:[.:-]?[0-9]{2}){1,6}(?:[.:-]?[0-9]{1,3}){0,2})` + composerModifier)
	composerDevRE    = regexp.MustCompile(`(?i)^(.*?)[.-]?dev$`)
	composerBranchRE = regexp.MustCompile(`(?i)^v?([0-9]+)(\.(?:[0-9]+|[x*]))?(\.(?:[0-9]+|[x*]))?(\.(?:[0-9]+|[x*]))?$`)
)

const composerSpace = " \t\n\v\f\r"

// composerNormalize is VersionParser::normalize: 1.0-RC1 is 1.0.0.0-RC1,
// 2024-01-15 is 2024.01.15, 1.x-dev is 1.9999999.9999999.9999999-dev and
// dev-main stays a branch. An alias ("1.0 as 2.0") is not read.
func composerNormalize(v string) (string, bool) {
	v = v[:len(v)-len(composerFlagRE.FindString(v))]
	switch v {
	case "master", "trunk", "default":
		v = "dev-" + v
	}
	if len(v) >= 4 && strings.EqualFold(v[:4], "dev-") {
		return "dev-" + v[4:], true
	}
	// build metadata
	if i := strings.IndexByte(v, '+'); i > 0 && i+1 < len(v) &&
		!strings.ContainsAny(v[:i], ","+composerSpace) && !strings.ContainsAny(v[i:], composerSpace) {
		v = v[:i]
	}
	var out string
	at := 5
	m := composerPlainRE.FindStringSubmatch(v)
	if m != nil {
		out = m[1]
		for _, part := range m[2:5] {
			if part == "" {
				part = ".0"
			}
			out += part
		}
	} else if m = composerDateRE.FindStringSubmatch(v); m != nil {
		at = 2
		out = strings.Map(func(r rune) rune {
			if r < '0' || r > '9' {
				return '.'
			}
			return r
		}, m[1])
	}
	if m != nil {
		if m[at] == "stable" {
			return out, true
		}
		if m[at] != "" {
			word := strings.ToLower(m[at])
			switch word {
			case "a":
				word = "alpha"
			case "b":
				word = "beta"
			case "p", "pl":
				word = "patch"
			case "rc":
				word = "RC"
			}
			out += "-" + word + strings.TrimLeft(m[at+1], ".-")
		}
		if m[at+2] != "" {
			out += "-dev"
		}
		return out, true
	}
	// 1.x-dev, a branch of versions
	if m = composerDevRE.FindStringSubmatch(v); m != nil {
		if m = composerBranchRE.FindStringSubmatch(strings.Trim(m[1], composerSpace+"\x00")); m != nil {
			out = m[1]
			for _, part := range m[2:5] {
				if part == "" || part == ".*" || part == ".X" {
					part = ".x"
				}
				out += part
			}
			return strings.ReplaceAll(out, "x", "9999999") + "-dev", true
		}
	}
	return "", false
}

// phpWordRank is the place PHP's version_compare gives a word, by its
// start: dev, alpha, beta, RC, a number, patch; any other word is before
// them all.
func phpWordRank(t token) int {
	if t.number {
		return 4
	}
	for _, f := range []struct {
		start string
		rank  int
	}{{"dev", 0}, {"alpha", 1}, {"a", 1}, {"beta", 2}, {"b", 2}, {"rc", 3}, {"pl", 5}, {"p", 5}} {
		if strings.HasPrefix(t.s, f.start) {
			return f.rank
		}
	}
	return -1
}

// phpVersionCompare is PHP's version_compare for a normalised version:
// numbers as numbers, words by rank, and where one version ends the
// other is newer if it goes on with a number or patch.
func phpVersionCompare(a, b string) int {
	ta, tb := tokens(a), tokens(b)
	for i := 0; i < len(ta) && i < len(tb); i++ {
		x, y := ta[i], tb[i]
		var c int
		if x.number && y.number {
			c = numCompare(x.s, y.s)
		} else {
			c = sign(phpWordRank(x) - phpWordRank(y))
		}
		if c != 0 {
			return c
		}
	}
	switch {
	case len(ta) > len(tb):
		return phpTail(ta[len(tb)])
	case len(tb) > len(ta):
		return -phpTail(tb[len(ta)])
	}
	return 0
}

// phpTail orders a version that goes on with t after one that ended.
func phpTail(t token) int {
	if t.number || phpWordRank(t) > 4 {
		return 1
	}
	return -1
}

func composerCompare(a, b string) int {
	na, oka := composerNormalize(a)
	nb, okb := composerNormalize(b)
	if c, ok := unparsed(oka, okb, a, b); ok {
		return c
	}
	// Composer does not order two branches: by name.
	if strings.HasPrefix(na, "dev-") && strings.HasPrefix(nb, "dev-") {
		return strings.Compare(na, nb)
	}
	return phpVersionCompare(na, nb)
}
