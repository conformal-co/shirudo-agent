// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"reflect"
	"testing"
)

// Expected values computed with CPython 3.12.
func TestBomRef(t *testing.T) {
	for _, c := range []struct {
		k    ckey
		want string
	}{
		{ckey{"host", "pkg:pypi/a@1", "/x"}, "c-0213ddaa4178f2fd3b8e"},
		{ckey{"c1", "it's", ""}, "c-585f3b1e9d94cafe79d8"},
		{ckey{"h", "a\"b'c", "\t\x01é "}, "c-526db72da22d1246440f"},
	} {
		if got := bomRef(c.k); got != c.want {
			t.Errorf("bomRef(%q) = %s, want %s", c.k, got, c.want)
		}
	}
}

func TestPurl(t *testing.T) {
	cases := []struct{ got, want string }{
		{Purl("npm", "core", "7.0.0", "@babel", nil), "pkg:npm/%40babel/core@7.0.0"},
		{Purl("gem", "nokogiri", "1.15.0", "", map[string]string{"platform": "x86_64-linux"}),
			"pkg:gem/nokogiri@1.15.0?platform=x86_64-linux"},
		{Purl("maven", "log4j-core", "2.14.1", "org.apache.logging.log4j", nil),
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{Purl("generic", "x", "", "a/b", nil), "pkg:generic/a/b/x"},
		{Purl("generic", "x", "1", "", map[string]string{"b": "", "a": "1"}), "pkg:generic/x@1?a=1"},
		{Purl("generic", "a b/é@1", "1.0-1+b1", "", nil), "pkg:generic/a%20b%2F%C3%A9%401@1.0-1%2Bb1"},
		{Purl("deb", "libc6", "2.36-9+deb12u10", "debian", map[string]string{"distro": "debian-12", "arch": "amd64"}),
			"pkg:deb/debian/libc6@2.36-9%2Bdeb12u10?arch=amd64&distro=debian-12"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %s, want %s", c.got, c.want)
		}
	}
	if normPypi("Zope.Interface__x") != "zope-interface-x" {
		t.Error(normPypi("Zope.Interface__x"))
	}
}

func TestPathOps(t *testing.T) {
	norm := map[string]string{"": ".", "//a//b/": "//a/b", "///a": "/a", "a/../..": "..", "../a/./b/..": "../a",
		"/..": "/", "a/b/../../..": ".."}
	for in, want := range norm {
		if got := normPath(in); got != want {
			t.Errorf("normpath(%q) = %q, want %q", in, got, want)
		}
	}
	dir := map[string]string{"a": "", "/a": "/", "//a": "//", "a/b//c": "a/b", "/": "/", "a/": "a"}
	for in, want := range dir {
		if got := Dirname(in); got != want {
			t.Errorf("dirname(%q) = %q, want %q", in, got, want)
		}
	}
	if got := SplitLines("a\x1cb\r\nc\u0085d\u2028e\n"); !reflect.DeepEqual(got, []string{"a", "b", "c", "d", "e"}) {
		t.Errorf("SplitLines = %q", got)
	}
	if got := SplitLines("a\n\nb"); !reflect.DeepEqual(got, []string{"a", "", "b"}) {
		t.Errorf("SplitLines = %q", got)
	}
	if DecodeUTF8([]byte("a\xff\xfeb")) != "a��b" {
		t.Error("DecodeUTF8")
	}
}
