// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package version

import "strings"

// splitEpoch cuts "E:rest"; an epoch that is no number is part of the
// version, and no epoch or an empty one is epoch 0.
func splitEpoch(v string) (epoch, rest string) {
	if i := strings.IndexByte(v, ':'); i >= 0 && run(v, 0, isDigit) == i {
		return v[:i], v[i+1:]
	}
	return "0", v
}

// -------------------------------------------------------------------- rpm

func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }

// rpmVercmp is rpm's rpmvercmp(): segments of digits or of letters,
// separated by anything else; ~ sorts before the end, ^ after it.
func rpmVercmp(a, b string) int {
	for len(a) > 0 || len(b) > 0 {
		sep := func(c byte) bool { return !isAlnum(c) && c != '~' && c != '^' }
		a, b = a[run(a, 0, sep):], b[run(b, 0, sep):]
		ta, tb := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ca, cb := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ca || cb {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ca:
				return 1
			case !cb:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		kind := isAlpha
		number := isDigit(a[0])
		if number {
			kind = isDigit
		}
		i, j := run(a, 0, kind), run(b, 0, kind)
		if j == 0 { // different kinds: a number is newer than letters
			if number {
				return 1
			}
			return -1
		}
		var c int
		if number {
			c = numCompare(a[:i], b[:j])
		} else {
			c = strings.Compare(a[:i], b[:j])
		}
		if c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	}
	return 1
}

// cutRelease cuts version-release at the last hyphen, as rpm does.
func cutRelease(s string) (version, release string, found bool) {
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// rpmCompare orders [epoch:]version[-release] as rpm's rpmverCmp does:
// a version without a release is before the same version with one.
func rpmCompare(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if c := numCompare(ea, eb); c != 0 {
		return c
	}
	va, la, hasA := cutRelease(ra)
	vb, lb, hasB := cutRelease(rb)
	if c := rpmVercmp(va, vb); c != 0 {
		return c
	}
	switch {
	case hasA && hasB:
		return rpmVercmp(la, lb)
	case hasA:
		return 1
	case hasB:
		return -1
	}
	return 0
}

// -------------------------------------------------------------------- apk

// apk suffixes in apk-tools' order; a version without one sits between
// rc and cvs.
var apkSuffix = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1,
	"cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

// The kinds of an apk token in apk-tools' order: where two versions
// part ways, the one whose next token is of the earlier kind is newer.
const (
	apkNumber = iota
	apkLetter
	apkSuffixName
	apkSuffixNumber
	apkHash
	apkRevision
	apkEnd
)

type apkToken struct {
	kind int
	s    string
}

func isLower(c byte) bool    { return c >= 'a' && c <= 'z' }
func isLowerHex(c byte) bool { return isDigit(c) || (c >= 'a' && c <= 'f') }

// parseAPK reads number(.number)*[letter](_suffix[number])*[~hash][-rN],
// the form apk-tools accepts, into its tokens.
func parseAPK(v string) ([]apkToken, bool) {
	i := run(v, 0, isDigit)
	if i == 0 {
		return nil, false
	}
	out := []apkToken{{apkNumber, v[:i]}}
	for i < len(v) {
		last := out[len(out)-1].kind
		var t apkToken
		c := v[i]
		switch {
		case c == '.' && last == apkNumber:
			t = apkToken{apkNumber, v[i+1 : run(v, i+1, isDigit)]}
			i += 1 + len(t.s)
		case isLower(c) && last == apkNumber:
			t = apkToken{apkLetter, v[i : i+1]}
			i++
		case isDigit(c) && last == apkSuffixName:
			t = apkToken{apkSuffixNumber, v[i:run(v, i, isDigit)]}
			i += len(t.s)
		case c == '_' && last <= apkSuffixNumber:
			t = apkToken{apkSuffixName, v[i+1 : run(v, i+1, isLower)]}
			if _, ok := apkSuffix[t.s]; !ok {
				return nil, false
			}
			i += 1 + len(t.s)
		case c == '~' && last < apkHash:
			t = apkToken{apkHash, v[i+1 : run(v, i+1, isLowerHex)]}
			i += 1 + len(t.s)
		case strings.HasPrefix(v[i:], "-r") && last < apkRevision:
			t = apkToken{apkRevision, v[i+2 : run(v, i+2, isDigit)]}
			i += 2 + len(t.s)
		default:
			return nil, false
		}
		if t.s == "" {
			return nil, false
		}
		out = append(out, t)
	}
	return out, true
}

// apkTokenCompare orders two tokens of one kind; first is whether they
// are the first number of their versions.
func apkTokenCompare(x, y apkToken, first bool) int {
	switch x.kind {
	case apkNumber:
		// Past the first, a number with a leading zero orders as text,
		// as in apk-tools and Gentoo: 1.01 is before 1.1 and 1.010.
		if !first && (x.s[0] == '0' || y.s[0] == '0') {
			return strings.Compare(x.s, y.s)
		}
		return numCompare(x.s, y.s)
	case apkSuffixNumber, apkRevision:
		return numCompare(x.s, y.s)
	case apkSuffixName:
		return sign(apkSuffix[x.s] - apkSuffix[y.s])
	}
	return strings.Compare(x.s, y.s)
}

// apkCompare is apk-tools' apk_version_compare: tokens in turn while
// their kinds agree; after that a pre-release suffix is older than
// anything, and otherwise the earlier kind is newer, so 1.2 is before
// 1.2-r0, which is before 1.2_p1, 1.2a and 1.2.1.
func apkCompare(a, b string) int {
	ta, oka := parseAPK(a)
	tb, okb := parseAPK(b)
	if c, ok := unparsed(oka, okb, a, b); ok {
		return c
	}
	end := apkToken{kind: apkEnd}
	for i := 0; ; i++ {
		x, y := end, end
		if i < len(ta) {
			x = ta[i]
		}
		if i < len(tb) {
			y = tb[i]
		}
		switch {
		case x.kind != y.kind:
			if x.kind == apkSuffixName && apkSuffix[x.s] < 0 {
				return -1
			}
			if y.kind == apkSuffixName && apkSuffix[y.s] < 0 {
				return 1
			}
			return sign(y.kind - x.kind)
		case x.kind == apkEnd:
			return 0
		}
		if c := apkTokenCompare(x, y, i == 0); c != 0 {
			return c
		}
	}
}
