// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"encoding/json"
	"regexp"
	"strings"
)

// ReadText reads a text file through the root: ok false when it cannot
// be read, "" for an empty one.
func (r *Root) ReadText(inner string, limit int64) (string, bool) {
	b, err := r.ReadFile(inner, limit)
	if err != nil {
		return "", false
	}
	return DecodeUTF8(b), true
}

// ReadJSON reads a JSON file through the root; a file that exists but
// does not parse is recorded as an error.
func (h *Helper) ReadJSON(r *Root, inner string, limit int64) (json.RawMessage, bool) {
	b, err := r.ReadFile(inner, limit)
	if err != nil {
		if err == errBudget {
			h.Errorf(r.scope, inner, err)
		}
		return nil, false
	}
	raw, err := ParseJSON(b)
	if err != nil {
		h.Errorf(r.scope, inner, err)
		return nil, false
	}
	return raw, true
}

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, "*?[") }

// globRe is the pattern of one path component: '*' and '?' only, '['
// literal.
func globRe(comp string) *regexp.Regexp {
	var sb strings.Builder
	sb.WriteString(`\A(?:`)
	for _, ch := range comp {
		switch ch {
		case '*':
			sb.WriteString(`[^/]*`)
		case '?':
			sb.WriteString(`[^/]`)
		default:
			sb.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	sb.WriteString(`)\z`)
	return regexp.MustCompile(sb.String())
}

// Glob expands a pattern inside the root: '*' within one component,
// results that exist (following symlinks inside the root).
func (r *Root) Glob(pattern string) []string {
	out := []string{""}
	for _, comp := range strings.Split(pattern, "/") {
		if comp == "" {
			continue
		}
		var nxt []string
		if hasGlobMeta(comp) {
			rx := globRe(comp)
			for _, d := range out {
				dd := d
				if dd == "" {
					dd = "/"
				}
				for _, n := range r.ListDir(dd) {
					if rx.MatchString(n) {
						nxt = append(nxt, d+"/"+n)
					}
				}
			}
		} else {
			for _, d := range out {
				nxt = append(nxt, d+"/"+comp)
			}
		}
		out = nxt
	}
	var res []string
	for _, p := range out {
		if r.Exists(p) {
			res = append(res, p)
		}
	}
	return res
}
