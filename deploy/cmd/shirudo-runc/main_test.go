// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/deploy/internal/inject"
)

func TestMain(m *testing.M) {
	// Never the host's log.
	dir, err := os.MkdirTemp("", "shirudo-runc-test")
	if err != nil {
		panic(err)
	}
	logFile = filepath.Join(dir, "log")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// host makes a host root with the three loaders and one Java agent
// loaded, and one agent whose jar is missing.
func host(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(p, s string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(inject.EnvFile, "PYTHONPATH=/run/shirudo-runtime/python\n"+
		"NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js\n"+
		"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d\n")
	write(inject.PythonDir+"/sitecustomize.py", "")
	write(inject.NodeLoader, "")
	write(inject.PHPScanDir+"/shirudo.ini", "")
	write(inject.JavaDir+"/a.jar", "")
	write(inject.JavaEnvFile, `JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/a.jar -javaagent:/run/shirudo-java/gone.jar"`+"\n")
	return root
}

func bundle(t *testing.T, fixture string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCreate(t *testing.T) {
	const allLangs = "python,node,php,java"
	cases := []struct {
		fixture string
		policy  func(*runcConfig)
		langs   string // the annotation, "" for a bundle left as it was
		env     []string
		mounts  []string // destinations added, in order
		fails   bool
	}{
		{fixture: "docker.json", langs: allLangs,
			env: []string{"PATH=/usr/local/bin:/usr/bin",
				"PYTHONPATH=/run/shirudo-runtime/python:/app",
				"NODE_OPTIONS=--max-old-space-size=512 --require=/run/shirudo-runtime/node/loader.js",
				"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d",
				"JAVA_TOOL_OPTIONS=-javaagent:/run/shirudo-java/a.jar"},
			mounts: []string{"/run/shirudo-runtime", "/run/shirudo-java"}},
		// The runtime directory is mounted already (the webhook's
		// volume): only the Java one is added.
		{fixture: "cri.json", langs: allLangs,
			env: []string{"PATH=/usr/bin", "PYTHONPATH=/run/shirudo-runtime/python",
				"NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js",
				"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d",
				"JAVA_TOOL_OPTIONS=-javaagent:/run/shirudo-java/a.jar"},
			mounts: []string{"/run/shirudo-java"}},
		{fixture: "docker.json", policy: func(c *runcConfig) { c.Languages = []string{"php"} }, langs: "php",
			env: []string{"PATH=/usr/local/bin:/usr/bin", "PYTHONPATH=/app", "NODE_OPTIONS=--max-old-space-size=512",
				"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d"},
			mounts: []string{"/run/shirudo-runtime"}},
		{fixture: "docker.json", policy: func(c *runcConfig) { c.Mode = "detect" }, langs: "python",
			env: []string{"PATH=/usr/local/bin:/usr/bin", "PYTHONPATH=/run/shirudo-runtime/python:/app",
				"NODE_OPTIONS=--max-old-space-size=512"},
			mounts: []string{"/run/shirudo-runtime"}},
		{fixture: "docker.json", policy: func(c *runcConfig) { c.Mode = "opt-in" }},
		{fixture: "docker.json", policy: func(c *runcConfig) { c.HostRoot = "/nonexistent" }},
		{fixture: "sandbox.json"},
		{fixture: "cri-kube-system.json"},
		{fixture: "privileged.json"},
		{fixture: "hostnet.json"},
		{fixture: "optout.json"},
		{fixture: "noprocess.json", fails: true},
	}
	root := host(t)
	for _, tc := range cases {
		c := runcConfig{Config: inject.Defaults()}
		c.HostRoot = root
		if tc.policy != nil {
			tc.policy(&c)
		}
		dir := bundle(t, tc.fixture)
		cfg := filepath.Join(dir, "config.json")
		before, _ := os.ReadFile(cfg)
		if err := create(c, dir); (err != nil) != tc.fails {
			t.Errorf("%s: err %v", tc.fixture, err)
		}
		after, _ := os.ReadFile(cfg)
		if tc.langs == "" {
			if !bytes.Equal(before, after) {
				t.Errorf("%s: bundle changed: %s", tc.fixture, after)
			}
			continue
		}
		old, _ := readJSON(filepath.Join("testdata", tc.fixture))
		spec, err := readJSON(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := obj(spec, "annotations")[annInjected]; got != tc.langs {
			t.Errorf("%s: annotation %v, want %s", tc.fixture, got, tc.langs)
		}
		if got := strs(obj(spec, "process")["env"]); !reflect.DeepEqual(got, tc.env) {
			t.Errorf("%s: env\n got  %q\n want %q", tc.fixture, got, tc.env)
		}
		var added []string
		oldMounts, _ := old["mounts"].([]any)
		for _, m := range spec["mounts"].([]any)[len(oldMounts):] {
			o := m.(map[string]any)
			added = append(added, o["destination"].(string))
			if o["source"] != o["destination"] || o["type"] != "bind" || !strings.Contains(strings.Join(strs(o["options"]), ","), "ro,") {
				t.Errorf("%s: mount %v", tc.fixture, o)
			}
		}
		if !reflect.DeepEqual(added, tc.mounts) {
			t.Errorf("%s: mounts added %v, want %v", tc.fixture, added, tc.mounts)
		}
		// What create does not know it leaves as written: a 64-bit limit
		// does not go through a float.
		if tc.fixture == "docker.json" && !bytes.Contains(after, []byte(`"limit":9223372036854771712`)) {
			t.Errorf("memory limit rewritten: %s", after)
		}
		if fi, _ := os.Stat(cfg); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", tc.fixture, fi.Mode())
		}
		// A second create of the same bundle adds nothing.
		if err := create(c, dir); err != nil {
			t.Fatal(err)
		}
		if again, _ := os.ReadFile(cfg); !bytes.Equal(after, again) {
			t.Errorf("%s: not idempotent:\n%s\n%s", tc.fixture, after, again)
		}
	}
}

// A policy that cannot be read passes everything through (S7).
func TestLoadConfig(t *testing.T) {
	old := logFile
	logFile = filepath.Join(t.TempDir(), "log")
	defer func() { logFile = old }()
	cases := []struct {
		json     string
		disabled bool
	}{
		{`{"runtime":"/usr/bin/runc","mode":"detect"}`, false},
		{`{"disabled":true}`, true},
		{`{"mode":"optin"}`, true},
		{`{"mode":"all",}`, true},
		{`{"runtim":"/usr/bin/runc"}`, true},
	}
	for _, tc := range cases {
		f := filepath.Join(t.TempDir(), "runc.json")
		os.WriteFile(f, []byte(tc.json), 0o644)
		if c := loadConfig(f); c.Disabled != tc.disabled {
			t.Errorf("%s: disabled %v", tc.json, c.Disabled)
		}
	}
	if c := loadConfig(filepath.Join(t.TempDir(), "missing")); c.Disabled || c.Mode != "all" {
		t.Errorf("missing file: %+v", c)
	}
	if log, _ := os.ReadFile(logFile); strings.Count(string(log), "injecting nothing") != 3 {
		t.Errorf("log %q", log)
	}
}

func TestSplit(t *testing.T) {
	cases := []struct {
		args []string
		cmd  string
	}{
		{[]string{"--root", "/run/docker/runtime-runc/moby", "--log", "/x/log.json", "--log-format", "json", "create", "--bundle", "/b", "id"}, "create"},
		{[]string{"--systemd-cgroup", "exec", "--process", "/p.json", "id"}, "exec"},
		{[]string{"--version"}, ""},
	}
	for _, tc := range cases {
		i := split(tc.args)
		got := ""
		if i >= 0 {
			got = tc.args[i]
		}
		if got != tc.cmd {
			t.Errorf("%v: %q", tc.args, got)
		}
	}
	if v, ok := flagValue([]string{"--bundle=/b", "id"}, "--bundle", "-b"); !ok || v != "/b" {
		t.Errorf("flagValue %q %v", v, ok)
	}
}
