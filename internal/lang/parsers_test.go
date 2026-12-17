// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestDistributionMetadata(t *testing.T) {
	d := t.TempDir()
	writeFile(t, d+"/METADATA", "Metadata-Version: 2.1\r\nName: Flask\nVersion: 2.2.0\nName: other\n  cont: x\n\nBody: no\n")
	writeFile(t, d+"/PKG-INFO", "Metadata-Version: 1.0\nName: noversion\n")
	r, err := openRootDir(d)
	if err != nil {
		t.Fatal(err)
	}
	if n, v, ok := distribution(r, "/METADATA"); !ok || n != "Flask" || v != "2.2.0" {
		t.Errorf("%q %q %v", n, v, ok)
	}
	if _, _, ok := distribution(r, "/PKG-INFO"); ok {
		t.Error("a distribution without a version")
	}
	if _, _, ok := distribution(r, "/missing"); ok {
		t.Error("a file that is not there")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestWPHeader(t *testing.T) {
	h := wpHeader("<?php\n/**\n * Plugin Name: Akismet Anti-spam\n * Version: 5.3 */\n * Version: 9\n")
	if h["plugin name"] != "Akismet Anti-spam" || h["version"] != "5.3" {
		t.Errorf("%v", h)
	}
	h = wpHeader("/*\nTheme Name: Twenty Twenty-Four\r\nVersion: 1.0\r\n*/")
	if h["version"] != "1.0" {
		t.Errorf("%q", h["version"])
	}
}

func TestManifest(t *testing.T) {
	m := parseManifest("Manifest-Version: 1.0\r\nImplementation-Title: very long titl\r\n e continued\r\nBundle-SymbolicName: org.x.y;singleton:=true\r\n")
	if m["Implementation-Title"] != "very long title continued" || m["Bundle-SymbolicName"] != "org.x.y;singleton:=true" {
		t.Errorf("%v", m)
	}
	// A continuation of a key written with a blank before the colon ends
	// the parse.
	m = parseManifest("A : 1\r\n x\r\nB: 2\r\n")
	if m["A"] != "1" || m["B"] != "" {
		t.Errorf("%v", m)
	}
}

func TestComposer(t *testing.T) {
	v1 := composerPackages(json.RawMessage(`[{"name":"monolog/monolog","version":"v2.9.1"},{"name":3},{"version":"1"}]`))
	v2 := composerPackages(json.RawMessage(`{"packages":[{"name":"guzzlehttp/guzzle","version":"7.4.0"}],"dev":true}`))
	if !reflect.DeepEqual(v1, []composerPkg{{"monolog/monolog", "2.9.1"}}) || !reflect.DeepEqual(v2, []composerPkg{{"guzzlehttp/guzzle", "7.4.0"}}) {
		t.Errorf("%v %v", v1, v2)
	}
}

func TestJSONDepthAndOrder(t *testing.T) {
	if _, err := ParseJSON([]byte(strings.Repeat("[", 300) + strings.Repeat("]", 300))); err != errJSONDepth {
		t.Error("depth not refused")
	}
	if _, err := ParseJSON([]byte(`"[[[[` + strings.Repeat("[", 300) + `"`)); err != nil {
		t.Error("brackets in a string counted", err)
	}
	if _, err := ParseJSON([]byte("\xef\xbb\xbf{\"a\":1}")); err != nil {
		t.Error("BOM refused")
	}
	if _, err := ParseJSON([]byte("{\"a\":\"\xff\"}")); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
	kvs, ok := objectKVs(json.RawMessage(`{"b":1,"a":2,"b":3}`))
	if !ok || len(kvs) != 2 || kvs[0].k != "b" || string(kvs[0].v) != "3" || kvs[1].k != "a" {
		t.Errorf("%v", kvs)
	}
	for raw, want := range map[string]bool{`0`: false, `0.0`: false, `""`: false, `[ ]`: false, `{}`: false, `null`: false,
		`"x"`: true, `[0]`: true, `1`: true, `true`: true} {
		if truthy(json.RawMessage(raw)) != want {
			t.Errorf("truthy(%s)", raw)
		}
	}
}

func TestInstalledPackage(t *testing.T) {
	d := t.TempDir()
	for f, c := range map[string]string{"a.json": `{"name":"@babel/core","version":"7.0.0"}`, "b.json": `{"name":1}`,
		"c.json": `{"name":"x"}`, "d.json": `{"name":`} {
		writeFile(t, d+"/"+f, c)
	}
	r, _ := openRootDir(d)
	h := NewHelper()
	if n, v, ok := h.installedPackage(r, "/a.json"); !ok || n != "@babel/core" || v != "7.0.0" {
		t.Error(n, v)
	}
	for _, f := range []string{"/b.json", "/c.json", "/d.json", "/none.json"} {
		if _, _, ok := h.installedPackage(r, f); ok {
			t.Error(f)
		}
	}
	if len(h.Errors()) != 2 { // b.json and d.json do not parse
		t.Errorf("%v", h.Errors())
	}
}
