// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package printable

import (
	"bytes"
	"fmt"
	"testing"
)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"pyjwt 2.7.0":                     "pyjwt 2.7.0",
		"1.0\x1b[2J":                      "1.0?[2J",
		"1.0\n  shirudo apply: x install": "1.0?  shirudo apply: x install",
		"a\tb\rc\x00d\x7fe":               "a?b?c?d?e",
		"café 日本":                         "café 日本",
		"evil‮gnp.exe":                    "evil?gnp.exe",
		"a b\u0085c\u009bd":               "a?b?c?d",
		"bad\xff\xfeutf8":                 "bad??utf8",
		"":                                "",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
		if Is(in) != (in == want) {
			t.Errorf("Is(%q)", in)
		}
	}
}

func TestWriter(t *testing.T) {
	var b bytes.Buffer
	w := Writer(&b)
	n, err := fmt.Fprintf(w, "one\x1b[0m\ntwo\r\n\nthree")
	if err != nil || n != len("one\x1b[0m\ntwo\r\n\nthree") {
		t.Fatal(n, err)
	}
	if got := b.String(); got != "one?[0m\ntwo?\n\nthree" {
		t.Errorf("%q", got)
	}
}

func FuzzText(f *testing.F) {
	f.Add("a\x1bb\nc")
	f.Fuzz(func(t *testing.T, s string) {
		out := Text(s)
		for _, r := range out {
			if !keeps(r) {
				t.Fatalf("%q kept %U", out, r)
			}
		}
		if Text(out) != out {
			t.Fatalf("not idempotent: %q", out)
		}
	})
}
