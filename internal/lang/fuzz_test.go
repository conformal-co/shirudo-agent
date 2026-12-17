// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

// Native Go fuzz targets, one per parser of container-controlled input.
// Each holds the parser to: no panic, no output it could not have read,
// and the caps (JSON depth, inflate budget, jar nesting).
//
//	go test -run XXX -fuzz FuzzJar -fuzztime 5m

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzWPHeader(f *testing.F) {
	f.Add("<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3 */\n")
	f.Add("/*\r\nTheme Name: T\r\nVersion: 1.0\r\n*/")
	f.Fuzz(func(t *testing.T, s string) {
		for k, v := range wpHeader(s) {
			if k != strings.ToLower(k) || strings.Contains(v, "\n") {
				t.Fatalf("%q: %q", k, v)
			}
		}
	})
}

func FuzzManifestProperties(f *testing.F) {
	f.Add("Manifest-Version: 1.0\r\nImplementation-Title: long\r\n  continued\r\nBundle-SymbolicName: a.b;x=y\r\n")
	f.Add("A : 1\r\n x\r\n")
	f.Add("groupId=a\nartifactId=b\nversion=1\n#c=d\n")
	f.Fuzz(func(t *testing.T, s string) {
		parseManifest(s)
		parseProperties(s)
	})
}

// jsonSeeds are shared by the JSON fuzz targets.
var jsonSeeds = []string{
	`{"packages":[{"name":"monolog/monolog","version":"v2.9.1"}]}`,
	`[{"name":"guzzlehttp/guzzle","version":"7.4.0"},{"name":3}]`,
	`{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/a":{"version":"1"},"node_modules/b/node_modules/@s/c":{"name":"d","version":"2"}}}`,
	`{"targets":{"t":{"a/1":{"runtime":{"lib/a.dll":{}}},"b/2":{"runtime":["x.dll"]}}},"libraries":{"a/1":{"type":"project"},"b/2":{"type":"package"}}}`,
	`{"name":"@babel/core","version":"7.0.0"}`,
	"\xef\xbb\xbf{\"a\":[1,2,{\"b\":null}]}",
	`[[[[[[[[[[]]]]]]]]]]`,
}

func FuzzJSON(f *testing.F) {
	for _, s := range jsonSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		raw, err := ParseJSON(b)
		if err != nil {
			return
		}
		if !utf8.Valid(raw) {
			t.Fatal("invalid UTF-8 accepted")
		}
		var v interface{}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber() // 1E1000 is valid JSON (inf in Python), not a float64
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("ParseJSON accepted what json rejects: %v", err)
		}
		if kvs, ok := objectKVs(raw); ok {
			m, _ := object(raw)
			if len(kvs) != len(m) {
				t.Fatalf("ordered %d keys, map %d", len(kvs), len(m))
			}
			for _, e := range kvs {
				if !bytes.Equal(bytes.TrimSpace(e.v), bytes.TrimSpace(m[e.k])) {
					t.Fatalf("key %q: %s vs %s", e.k, e.v, m[e.k])
				}
			}
		}
		truthy(raw)
	})
}

func FuzzComposer(f *testing.F) {
	for _, s := range jsonSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		raw, err := ParseJSON(b)
		if err != nil {
			return
		}
		for _, p := range composerPackages(raw) {
			if strings.HasPrefix(p.version, "v") {
				t.Fatalf("version keeps its v: %q", p.version)
			}
			ns, nm := rpartSlash(p.name)
			Purl("composer", nm, p.version, ns, nil)
		}
	})
}

func FuzzNodeJSON(f *testing.F) {
	for _, s := range jsonSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		raw, err := ParseJSON(b)
		if err != nil {
			return
		}
		h := NewHelper()
		ResetBudget(0, nil, 0)
		h.nodeLock(&Root{fd: -1, scope: "s"}, "/app", raw, nil)
		for _, c := range h.inv.comps {
			if c.version == "" {
				t.Fatalf("lock component without identity %+v", c)
			}
		}
	})
}

func FuzzJar(f *testing.F) {
	inner := makeZip(f, zent{"META-INF/maven/g/a/pom.properties", pom("g", "a", "1")})
	f.Add(makeZip(f, zent{"META-INF/MANIFEST.MF", []byte("Spring-Boot-Version: 3.1.0\r\nImplementation-Title: x\r\n")},
		zent{"META-INF/maven/g/app/pom.properties", pom("g", "app", "1")}, zent{"BOOT-INF/lib/a-1.jar", inner}))
	f.Add(makeZip(f, zent{"META-INF/MANIFEST.MF", []byte("Bundle-SymbolicName: org.x.y\r\nBundle-Version: 1\r\n")}))
	f.Add(makeZip(f, zent{"WEB-INF/lib/b.jar", makeZip(f, zent{"lib/c.jar", inner})}))
	f.Add([]byte("PK\x05\x06\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		h := NewHelper()
		ResetBudget(0, nil, 0)
		budget.cur.unzipLeft = 64 << 20
		stats = Stats{}
		h.recordJar(&Root{fd: -1, scope: "s"}, bytes.NewReader(b), int64(len(b)), "/x/app-1.jar", Loaded, 1, 0, nil)
		if stats.BytesInflat > 64<<20 {
			t.Fatalf("inflated %d over the budget", stats.BytesInflat)
		}
		for _, c := range h.inv.comps {
			if c.version == "" || c.ecosystem != "maven" {
				t.Fatalf("component without version %+v", c)
			}
			if strings.Count(c.key.extra, "!/") > maxJarDepth {
				t.Fatalf("nested deeper than %d: %s", maxJarDepth, c.key.extra)
			}
		}
	})
}

func FuzzPathOps(f *testing.F) {
	for _, s := range []string{"", "/", "//a//b/", "a/../..", "/usr/lib/../x/./y", "\xff/\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := normPath(s)
		if normPath(n) != n {
			t.Fatalf("normpath not idempotent: %q -> %q -> %q", s, n, normPath(n))
		}
		d := Dirname(s)
		if len(d) > len(s) || Basename(s) != s[strings.LastIndexByte(s, '/')+1:] {
			t.Fatalf("dirname %q", s)
		}
		for _, l := range SplitLines(s) {
			for _, r := range l {
				if isLineBreak(r) {
					t.Fatalf("line break in line %q", l)
				}
			}
		}

		quoteStr(s)
	})
}

// FuzzJarStructured builds valid jars from fuzzed entries, so the
// manifest, pom.properties, shading and nesting logic get explored past
// the zip container that FuzzJar mostly bounces off.
func FuzzJarStructured(f *testing.F) {
	f.Add("app-1.jar", "Spring-Boot-Version: 3\r\nImplementation-Title: t\r\n", "groupId=g\nartifactId=app\nversion=1\n",
		"BOOT-INF/lib/x-2.jar", "groupId=h\nartifactId=x\nversion=2\n", true)
	f.Add("commons.jar", "Bundle-SymbolicName: org.a.b;x\r\nBundle-Version: 3\r\n", "", "lib/y.jar", "", false)
	f.Fuzz(func(t *testing.T, base, manifest, pomTxt, nestedName, nestedPom string, deep bool) {
		inner := makeZip(t, zent{"META-INF/maven/n/n/pom.properties", []byte(nestedPom)}, zent{"META-INF/MANIFEST.MF", []byte(manifest)})
		if deep {
			inner = makeZip(t, zent{nestedName, inner}, zent{"META-INF/maven/m/m/pom.properties", []byte(pomTxt)})
		}
		outer := makeZip(t, zent{"META-INF/MANIFEST.MF", []byte(manifest)}, zent{"META-INF/maven/a/a/pom.properties", []byte(pomTxt)},
			zent{nestedName, inner}, zent{"META-INF/maven/b/b/pom.properties", []byte(nestedPom)})
		h := NewHelper()
		ResetBudget(0, nil, 0)
		stats = Stats{}
		h.recordJar(&Root{fd: -1, scope: "s"}, bytes.NewReader(outer), int64(len(outer)), "/x/"+base, Loaded, 1, 0, nil)
		comps, _ := h.inv.toCycloneDX()
		for _, c := range comps {
			if c.Version == "" || !strings.HasPrefix(c.PackageURL, "pkg:maven/") {
				t.Fatalf("bad component %+v", c)
			}
			if _, err := json.Marshal(c); err != nil {
				t.Fatal(err)
			}
		}
	})
}
