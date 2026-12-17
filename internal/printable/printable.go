// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package printable keeps text the agent did not write off the
// operator's terminal and out of the journal's line structure. A
// container chooses its package names and versions, its image name and
// its paths; a catalog chooses its summaries. Such a string is passed
// through Text where it enters, and every writer of the plan, of the
// apply log and of the report is wrapped in Writer as a second line.
package printable

import (
	"io"
	"strings"
	"unicode/utf8"
)

// keeps is whether a rune is printed as it is: no C0 or C1 control
// code, no DEL, and none of the characters that reorder or hide the
// text around them (bidirectional controls, line and paragraph
// separators, zero-width marks, the byte order mark).
func keeps(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0:
		return false
	case r >= 0x200b && r <= 0x200f, r >= 0x2028 && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0xfeff:
		return false
	case r == utf8.RuneError:
		return false
	}
	return true
}

// Text is s on one line: every character that is not printed as it is,
// newline and tab among them, and every byte that is not UTF-8, becomes
// a question mark.
func Text(s string) string {
	clean := true
	for _, r := range s {
		if !keeps(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if keeps(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

// Is is whether Text would leave s as it is.
func Is(s string) bool { return Text(s) == s }

type writer struct{ w io.Writer }

// Writer passes lines through to w: what Text replaces is replaced,
// newlines stay. It is for text the agent composed out of strings that
// went through Text already.
func Writer(w io.Writer) io.Writer { return writer{w} }

func (p writer) Write(b []byte) (int, error) {
	lines := strings.SplitAfter(string(b), "\n")
	for i, l := range lines {
		body, nl := strings.CutSuffix(l, "\n")
		lines[i] = Text(body)
		if nl {
			lines[i] += "\n"
		}
	}
	if _, err := io.WriteString(p.w, strings.Join(lines, "")); err != nil {
		return 0, err
	}
	return len(b), nil
}
