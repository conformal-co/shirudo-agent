// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

// The string operations names, locations and keys are made with. Their
// results are part of the document (a bom-ref is a hash over a key), so
// each is spelled out here: which characters end a line, what counts as
// white space, how a path is normalised, how bytes that are not UTF-8
// are decoded, and how a key is quoted.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/package-url/packageurl-go"
)

// DecodeUTF8 is bytes.decode("utf-8", "replace"): each invalid byte
// becomes U+FFFD.
func DecodeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b) + 16)
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		if r == utf8.RuneError && n == 1 {
			sb.WriteRune(utf8.RuneError)
		} else {
			sb.Write(b[:n])
		}
		b = b[n:]
	}
	return sb.String()
}

func isLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
		return true
	}
	return false
}

// SplitLines is str.splitlines().
func SplitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if isLineBreak(r) {
			out = append(out, s[start:i])
			i += n
			if r == '\r' && i < len(s) && s[i] == '\n' {
				i++
			}
			start = i
			continue
		}
		i += n
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func isPySpace(r rune) bool {
	switch r {
	case 0x1c, 0x1d, 0x1e, 0x1f:
		return true
	}
	return unicode.IsSpace(r)
}

// Strip is str.strip() without arguments.
func Strip(s string) string { return strings.TrimFunc(s, isPySpace) }

// Dirname is a path without its last component, as dirname(1) of an
// absolute path gives it.
func Dirname(p string) string {
	i := strings.LastIndexByte(p, '/') + 1
	head := p[:i]
	if head != "" && strings.Trim(head, "/") != "" {
		head = strings.TrimRight(head, "/")
	}
	return head
}

// Basename is a path's last component; "" for a path that ends in a slash.
func Basename(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }

// normPath is posixpath.normpath.
func normPath(p string) string {
	if p == "" {
		return "."
	}
	initial := 0
	if strings.HasPrefix(p, "/") {
		initial = 1
		if strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///") {
			initial = 2
		}
	}
	var comps []string
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." {
			continue
		}
		if c != ".." || (initial == 0 && len(comps) == 0) || (len(comps) > 0 && comps[len(comps)-1] == "..") {
			comps = append(comps, c)
		} else if len(comps) > 0 {
			comps = comps[:len(comps)-1]
		}
	}
	s := strings.Repeat("/", initial) + strings.Join(comps, "/")
	if s == "" {
		return "."
	}
	return s
}

// rpartition("/") -> (head, tail).
func rpartSlash(s string) (string, string) {
	i := strings.LastIndexByte(s, '/')
	if i < 0 {
		return "", s
	}
	return s[:i], s[i+1:]
}

func firstRunes(s string, n int) string {
	i := 0
	for j := range s {
		if i == n {
			return s[:j]
		}
		i++
	}
	return s
}

// quoteStr is repr() of a str.
func quoteStr(s string) string {
	q := byte('\'')
	if strings.IndexByte(s, '\'') >= 0 && strings.IndexByte(s, '"') < 0 {
		q = '"'
	}
	var sb strings.Builder
	sb.WriteByte(q)
	for _, r := range s {
		switch {
		case r == rune(q) || r == '\\':
			sb.WriteByte('\\')
			sb.WriteRune(r)
		case r == '\t':
			sb.WriteString(`\t`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&sb, `\x%02x`, r)
		case r < 0x7f:
			sb.WriteRune(r)
		case !unicode.IsPrint(r):
			if r <= 0xff {
				fmt.Fprintf(&sb, `\x%02x`, r)
			} else if r <= 0xffff {
				fmt.Fprintf(&sb, `\u%04x`, r)
			} else {
				fmt.Fprintf(&sb, `\U%08x`, r)
			}
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte(q)
	return sb.String()
}

// bomRef is a component's bom-ref: "c-" and the first 20 hex digits of
// the SHA-256 of its key, written as a tuple of quoted strings.
func bomRef(k ckey) string {
	s := "(" + quoteStr(k.scope) + ", " + quoteStr(k.id) + ", " + quoteStr(k.extra) + ")"
	h := sha256.Sum256([]byte(s))
	return "c-" + hex.EncodeToString(h[:])[:20]
}

// Purl is a package URL of its parts, written by packageurl-go; empty
// strings are "not given", and so is a qualifier without a value.
func Purl(ptype, name, version, namespace string, qual map[string]string) string {
	var q packageurl.Qualifiers
	for k, v := range qual {
		if v != "" {
			q = append(q, packageurl.Qualifier{Key: k, Value: v})
		}
	}
	slices.SortFunc(q, func(a, b packageurl.Qualifier) int { return strings.Compare(a.Key, b.Key) })
	return packageurl.NewPackageURL(ptype, namespace, name, version, q, "").ToString()
}

// normPypi is re.sub(r"[-_.]+", "-", name).lower().
func normPypi(name string) string {
	var sb strings.Builder
	run := false
	for _, r := range name {
		if r == '-' || r == '_' || r == '.' {
			if !run {
				sb.WriteByte('-')
			}
			run = true
			continue
		}
		run = false
		sb.WriteRune(r)
	}
	return strings.ToLower(sb.String())
}
