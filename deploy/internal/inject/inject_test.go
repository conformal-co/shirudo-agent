// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package inject

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const envAll = `PYTHONPATH=/run/shirudo-runtime/python
NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js
PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d
`

func host(t *testing.T, env string, files ...string) string {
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
	write(EnvFile, env)
	for _, f := range files {
		write(f, "x")
	}
	return root
}

func TestLoadDropsVarWithoutFile(t *testing.T) {
	root := host(t, envAll,
		RuntimeDir+"/python/sitecustomize.py",
		RuntimeDir+"/php/loader/conf.d/shirudo.ini")
	p, err := Load(Source{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Langs(); !reflect.DeepEqual(got, []string{"python", "php"}) {
		t.Fatalf("langs %v: node has no file and must be dropped", got)
	}
	if !reflect.DeepEqual(p.Mounts, []string{RuntimeDir}) {
		t.Fatalf("mounts %v", p.Mounts)
	}
}

func TestLoadNoEnvFile(t *testing.T) {
	p, err := Load(Source{Root: t.TempDir()})
	if err != nil || !p.Empty() || len(p.Mounts) != 0 {
		t.Fatalf("p=%+v err=%v", p, err)
	}
}

func TestJava(t *testing.T) {
	root := host(t, "", JavaDir+"/fix.jar")
	conf := `JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/fix.jar"` + "\n"
	if err := os.MkdirAll(filepath.Join(root, "/run/environment.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, JavaEnvFile), []byte(conf), 0o644)
	p, _ := Load(Source{Root: root})
	if len(p.Vars) != 1 || p.Vars[0].Value != "-javaagent:/run/shirudo-java/fix.jar" ||
		!reflect.DeepEqual(p.Mounts, []string{JavaDir}) {
		t.Fatalf("%+v", p)
	}
}

func TestApplyMerges(t *testing.T) {
	root := host(t, envAll,
		RuntimeDir+"/python/sitecustomize.py",
		RuntimeDir+"/node/loader.js",
		RuntimeDir+"/php/loader/conf.d/shirudo.ini")
	p, _ := Load(Source{Root: root})
	in := []string{
		"PATH=/usr/bin",
		"PYTHONPATH=/app",
		"NODE_OPTIONS=--max-old-space-size=512",
		"PHP_INI_SCAN_DIR=/usr/local/etc/php/conf.d",
	}
	out, changed := Apply(p, in)
	want := []string{
		"PATH=/usr/bin",
		"PYTHONPATH=/run/shirudo-runtime/python:/app",
		"NODE_OPTIONS=--max-old-space-size=512 --require=/run/shirudo-runtime/node/loader.js",
		"PHP_INI_SCAN_DIR=/usr/local/etc/php/conf.d:/run/shirudo-runtime/php/loader/conf.d",
	}
	if !reflect.DeepEqual(out, want) {
		t.Fatalf("got\n%q\nwant\n%q", out, want)
	}
	if len(changed) != 3 {
		t.Fatalf("changed %v", changed)
	}
	again, changed := Apply(p, out)
	if !reflect.DeepEqual(again, out) || len(changed) != 0 {
		t.Fatalf("not idempotent: %q %v", again, changed)
	}
	// The environment.d form names the loader with a blank.
	out, changed = Apply(p, []string{"NODE_OPTIONS=--require /run/shirudo-runtime/node/loader.js"})
	if out[0] != "NODE_OPTIONS=--require /run/shirudo-runtime/node/loader.js" || len(changed) != 2 {
		t.Fatalf("%q %v", out, changed)
	}
	// An empty PHP_INI_SCAN_DIR keeps the built-in directory.
	out, _ = Apply(p, []string{"PHP_INI_SCAN_DIR="})
	if out[0] != "PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d" {
		t.Fatalf("%q", out)
	}
}

func TestDecide(t *testing.T) {
	c := Defaults()
	cases := []struct {
		w    Workload
		want []string
	}{
		{Workload{Namespace: "default", Container: "app"}, Langs},
		{Workload{Namespace: "kube-system", Container: "app"}, nil},
		{Workload{Namespace: "kube-system", Annotations: map[string]string{KeyInject: "true"}}, Langs},
		{Workload{Namespace: "default", Annotations: map[string]string{KeyInject: "false"}}, nil},
		{Workload{Namespace: "default", Privileged: true}, nil},
		{Workload{Namespace: "default", HostNetwork: true}, nil},
		{Workload{Namespace: "default", Env: []string{"SHIRUDO_INJECT=0"}}, nil},
		{Workload{Namespace: "default", Container: "side", Annotations: map[string]string{KeyExclude: "side,x"}}, nil},
		{Workload{Namespace: "default", Annotations: map[string]string{KeyLangs: "python, php"}}, []string{"python", "php"}},
		{Workload{Namespace: "default", Image: "registry.example/team/app:1"}, nil},
		{Workload{Namespace: "default", Image: "registry.example/team/sub/app:1"}, Langs}, // "*" stops at "/"
	}
	c.ExcludeImages = []string{"registry.example/team/*"}
	for i, tc := range cases {
		d := c.Decide(&tc.w)
		var got []string
		for _, l := range Langs {
			if d.Langs[l] {
				got = append(got, l)
			}
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("case %d: got %v (%s), want %v", i, got, d.Reason, tc.want)
		}
	}
	c.Mode = "detect"
	d := c.Decide(&Workload{Namespace: "default", Image: "docker.io/library/python:3.12-slim", Args: []string{"python3", "app.py"}})
	if !d.Langs["python"] || d.Langs["php"] || d.Langs["node"] {
		t.Fatalf("detect: %v", d.Langs)
	}
	d = c.Decide(&Workload{Namespace: "default", Image: "example/app", Env: []string{"PHP_VERSION=8.3.14"}})
	if !d.Langs["php"] || d.Langs["python"] {
		t.Fatalf("detect env: %v", d.Langs)
	}
}

func writeJavaConf(t *testing.T, root, line string) {
	t.Helper()
	f := filepath.Join(root, JavaEnvFile)
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f, []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A JVM stops on a -javaagent it cannot open: every jar is checked, not
// the first alone.
func TestJavaDropsMissingAgents(t *testing.T) {
	const line = `JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/a.jar -javaagent:/run/shirudo-java/b.jar -javaagent:/run/shirudo-java/c.jar"`
	cases := []struct {
		jars []string
		want string
	}{
		{[]string{"a", "b", "c"}, "-javaagent:/run/shirudo-java/a.jar -javaagent:/run/shirudo-java/b.jar -javaagent:/run/shirudo-java/c.jar"},
		{[]string{"a", "c"}, "-javaagent:/run/shirudo-java/a.jar -javaagent:/run/shirudo-java/c.jar"},
		{[]string{"b"}, "-javaagent:/run/shirudo-java/b.jar"},
		{nil, ""},
	}
	for _, tc := range cases {
		var files []string
		for _, j := range tc.jars {
			files = append(files, JavaDir+"/"+j+".jar")
		}
		root := host(t, "", files...)
		writeJavaConf(t, root, line)
		p, err := Load(Source{Root: root})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if len(p.Vars) > 0 {
			got = p.Vars[0].Value
			if p.Vars[0].Entry != strings.TrimPrefix(strings.Fields(tc.want)[0], "-javaagent:") {
				t.Errorf("jars %v: entry %q", tc.jars, p.Vars[0].Entry)
			}
		}
		if got != tc.want || (tc.want == "") != (len(p.Mounts) == 0) {
			t.Errorf("jars %v: got %q mounts %v, want %q", tc.jars, got, p.Mounts, tc.want)
		}
	}
}

// One line that is no KEY=VALUE does not cost the other loaders.
func TestLoadSkipsMalformedLine(t *testing.T) {
	env := "garbage without a sign\n=novalue\n# comment\nLUA_INIT=@/x\n" + envAll
	root := host(t, env,
		RuntimeDir+"/python/sitecustomize.py",
		RuntimeDir+"/node/loader.js",
		RuntimeDir+"/php/loader/conf.d/shirudo.ini")
	p, err := Load(Source{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Langs(); !reflect.DeepEqual(got, []string{"python", "node", "php"}) {
		t.Fatalf("langs %v", got)
	}
}

// The webhook's static variables are the ones a node's env file gives.
func TestStaticMatchesEnvFile(t *testing.T) {
	byLang := map[string]Var{}
	for _, v := range parsePlain([]byte(envAll)) {
		byLang[v.Lang] = v
	}
	for _, l := range Langs {
		v, ok := Static(l)
		if l == "java" {
			if ok {
				t.Errorf("java has no static variable")
			}
			continue
		}
		if !ok || v != byLang[l] {
			t.Errorf("%s: static %+v, env file %+v", l, v, byLang[l])
		}
	}
	php, _ := Static("php")
	py, _ := Static("python")
	node, _ := Static("node")
	if !php.Optional() || !php.KeepsDefault() || !py.Optional() || py.KeepsDefault() || node.Optional() || node.KeepsDefault() {
		t.Errorf("php %v/%v python %v/%v node %v/%v", php.Optional(), php.KeepsDefault(),
			py.Optional(), py.KeepsDefault(), node.Optional(), node.KeepsDefault())
	}
}

// A policy that is broken or mistyped is an error, never the defaults:
// the caller then injects nothing.
func TestReadConfig(t *testing.T) {
	cases := []struct {
		name, json string
		ok         bool
	}{
		{"empty object", `{}`, true},
		{"opt-in", `{"mode":"opt-in","languages":["python","java"]}`, true},
		{"mistyped mode", `{"mode":"optin"}`, false},
		{"empty mode", `{"mode":""}`, false},
		{"unknown language", `{"languages":["perl"]}`, false},
		{"mistyped key", `{"excludeNamespace":["a"]}`, false},
		{"syntax error", `{"mode":"all",}`, false},
		{"truncated", `{"mode":"all"`, false},
		{"trailing data", `{"mode":"all"} {"mode":"detect"}`, false},
		{"wrong type", `{"skipPrivileged":"yes"}`, false},
		{"bad pattern", `{"excludeImages":["[a"]}`, false},
	}
	for _, tc := range cases {
		f := filepath.Join(t.TempDir(), "c.json")
		if err := os.WriteFile(f, []byte(tc.json), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(f)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
	c, err := LoadConfig(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil || !reflect.DeepEqual(c, Defaults()) {
		t.Errorf("missing file: %+v %v", c, err)
	}
}
