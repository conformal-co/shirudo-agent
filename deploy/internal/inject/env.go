// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package inject computes what a container needs to load the runtime
// patches the host has loaded: the read-only bind mount of
// /run/shirudo-runtime (and /run/shirudo-java for Java agents) and the
// environment variables that point each runtime at its loader, merged
// with the values the container already sets.
//
// shirudo writes, for each runtime whose loader is loaded, one plain
// KEY=VALUE line to /run/shirudo-runtime/env, and JAVA_TOOL_OPTIONS for
// the loaded Java agents to /run/environment.d/shirudo.conf
// (Documentation/upatches/write/runtime-patches.rst). Everything here
// is derived from those two files, so a runtime whose loader is not
// loaded gets no variable.
package inject

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The node's paths, as shirudo writes them (util/paths.h,
// util/runtime_agent.c). Everything the integration knows of the node's
// layout is here. The NRI plugin and shirudo-runc take the loaders'
// paths from the values of EnvFile and only add the file names
// (pythonEntry, phpEntry); the webhook cannot read a node and uses
// PythonDir, NodeLoader and PHPScanDir as they are.
const (
	RuntimeDir  = "/run/shirudo-runtime"
	JavaDir     = "/run/shirudo-java"
	EnvFile     = RuntimeDir + "/env"
	JavaEnvFile = "/run/environment.d/shirudo.conf"

	PythonDir   = RuntimeDir + "/python"
	pythonEntry = "sitecustomize.py"
	NodeLoader  = RuntimeDir + "/node/loader.js"
	PHPScanDir  = RuntimeDir + "/php/loader/conf.d"
	phpEntry    = "shirudo.ini"
)

// A Var is one variable a runtime reads its loader from.
type Var struct {
	Key   string
	Value string // shirudo's plain value, e.g. "/run/shirudo-runtime/python"
	Lang  string // python, node, php, java
	// Entry is the file the variable names. It must be present beside
	// the variable: Node.js and a JVM refuse to start when
	// the file the variable names is missing.
	Entry string
}

// How each variable composes with a value the container already has,
// the way shirudo's environment.d lines compose them.
type rule struct {
	lang    string
	sep     string // separator between the container's value and ours
	prepend bool   // ours first (PYTHONPATH: our sitecustomize must win)
	// The runtime starts as usual when the path the variable names is
	// missing: Python skips a PYTHONPATH entry that does not exist, PHP
	// a scan directory. Node.js and a JVM stop.
	optional bool
	// shirudo's plain value extends the runtime's built-in default
	// instead of replacing it: a PHP_INI_SCAN_DIR that starts with the
	// separator also scans the directory PHP was built with. No other
	// variable here has such a form.
	keepsDefault bool
}

var rules = map[string]rule{
	"PYTHONPATH":        {lang: "python", sep: ":", prepend: true, optional: true},
	"NODE_OPTIONS":      {lang: "node", sep: " "},
	"PHP_INI_SCAN_DIR":  {lang: "php", sep: "", optional: true, keepsDefault: true}, // shirudo's value starts with ':'
	"JAVA_TOOL_OPTIONS": {lang: "java", sep: " "},
}

// Optional reports whether the runtime ignores v when the path it names
// is missing.
func (v Var) Optional() bool { return rules[v.Key].optional }

// KeepsDefault reports whether v's plain value keeps what the runtime
// does without the variable, so that it can be set where the value the
// image gives the variable is not known.
func (v Var) KeepsDefault() bool { return rules[v.Key].keepsDefault }

// Static returns the variable shirudo writes for a language's loader,
// for an integration that cannot read a node's EnvFile. Java has none:
// its value lists the agents loaded.
func Static(lang string) (Var, bool) {
	switch lang {
	case "python":
		return Var{Key: "PYTHONPATH", Value: PythonDir, Lang: lang, Entry: PythonDir + "/" + pythonEntry}, true
	case "node":
		return Var{Key: "NODE_OPTIONS", Value: "--require=" + NodeLoader, Lang: lang, Entry: NodeLoader}, true
	case "php":
		return Var{Key: "PHP_INI_SCAN_DIR", Value: ":" + PHPScanDir, Lang: lang, Entry: PHPScanDir + "/" + phpEntry}, true
	}
	return Var{}, false
}

// Langs lists the languages the integration knows, in a stable order.
var Langs = []string{"python", "node", "php", "java"}

// Plan is what the host has loaded: the variables to give a container
// and the host directories to bind into it.
type Plan struct {
	Vars   []Var
	Mounts []string // host paths, mounted at the same path, read-only
}

// Langs returns the languages of the plan's variables.
func (p *Plan) Langs() []string {
	var l []string
	for _, v := range p.Vars {
		l = append(l, v.Lang)
	}
	return l
}

// Empty reports whether the plan gives a container nothing.
func (p *Plan) Empty() bool { return p == nil || len(p.Vars) == 0 }

// Filter keeps only the variables of the given languages; nil keeps all.
func (p *Plan) Filter(langs map[string]bool) *Plan {
	if langs == nil {
		return p
	}
	out := &Plan{}
	needJava := false
	for _, v := range p.Vars {
		if langs[v.Lang] {
			out.Vars = append(out.Vars, v)
			needJava = needJava || v.Lang == "java"
		}
	}
	for _, m := range p.Mounts {
		if m != JavaDir || needJava {
			out.Mounts = append(out.Mounts, m)
		}
	}
	return out
}

// Source names where the host's files are read from. Root is a prefix
// for a process that sees the host's /run elsewhere (a DaemonSet that
// mounts it under /host); the paths given to containers stay the
// host's.
type Source struct {
	Root        string
	EnvFile     string
	JavaEnvFile string
}

func (s Source) path(p string) string { return filepath.Join(s.Root, p) }

// Load reads the host's environment files and returns the plan. A
// variable whose file is missing on the host is dropped, so that a
// container never gets a variable without the file it names. A missing
// env file is no error: it means no runtime loader is loaded. A line
// that is no KEY=VALUE is skipped and the others are kept.
func Load(s Source) (*Plan, error) {
	if s.EnvFile == "" {
		s.EnvFile = EnvFile
	}
	if s.JavaEnvFile == "" {
		s.JavaEnvFile = JavaEnvFile
	}
	p := &Plan{}
	data, err := os.ReadFile(s.path(s.EnvFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	isFile := func(f string) bool {
		fi, err := os.Stat(s.path(f))
		return err == nil && fi.Mode().IsRegular()
	}
	for _, v := range parsePlain(data) {
		if v.Entry != "" && isFile(v.Entry) {
			p.Vars = append(p.Vars, v)
		}
	}
	if j, err := os.ReadFile(s.path(s.JavaEnvFile)); err == nil {
		if v, ok := javaOptions(j, isFile); ok {
			p.Vars = append(p.Vars, v)
		}
	}
	sort.SliceStable(p.Vars, func(i, j int) bool { return langIdx(p.Vars[i].Lang) < langIdx(p.Vars[j].Lang) })
	java, other := false, false
	for _, v := range p.Vars {
		if v.Lang == "java" {
			java = true
		} else {
			other = true
		}
	}
	if other {
		p.Mounts = append(p.Mounts, RuntimeDir)
	}
	if java {
		p.Mounts = append(p.Mounts, JavaDir)
	}
	return p, nil
}

func langIdx(l string) int {
	for i, x := range Langs {
		if x == l {
			return i
		}
	}
	return len(Langs)
}

// parsePlain reads /run/shirudo-runtime/env: KEY=VALUE lines without
// blanks or quotes. Unknown keys are kept out: what reaches a container
// is limited to the variables this package knows how to merge.
func parsePlain(data []byte) []Var {
	var out []Var
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		r, known := rules[k]
		if !ok || !known || r.lang == "java" {
			continue
		}
		out = append(out, Var{Key: k, Value: v, Lang: r.lang, Entry: entryOf(k, v)})
	}
	return out
}

// entryOf names the file a variable makes the runtime open.
func entryOf(k, v string) string {
	switch k {
	case "PYTHONPATH":
		return filepath.Join(v, pythonEntry)
	case "NODE_OPTIONS":
		return strings.TrimPrefix(strings.TrimPrefix(v, "--require="), "--require ")
	case "PHP_INI_SCAN_DIR":
		return filepath.Join(strings.TrimPrefix(v, ":"), phpEntry)
	default:
		return v
	}
}

var javaAgentRe = regexp.MustCompile(`-javaagent:` + regexp.QuoteMeta(JavaDir) + `/[A-Za-z0-9._+-]+\.jar`)

// javaOptions takes the -javaagent options out of the JAVA_TOOL_OPTIONS
// line of shirudo.conf:
//
//	JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-javaagent:/run/shirudo-java/a.jar ..."
//
// An agent whose jar is missing is left out: a JVM stops on a
// -javaagent it cannot open. Entry is the first agent kept.
func javaOptions(data []byte, isFile func(string) bool) (Var, bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "JAVA_TOOL_OPTIONS=") {
			continue
		}
		var agents []string
		for _, a := range javaAgentRe.FindAllString(line, -1) {
			if isFile(strings.TrimPrefix(a, "-javaagent:")) {
				agents = append(agents, a)
			}
		}
		if len(agents) == 0 {
			return Var{}, false
		}
		return Var{Key: "JAVA_TOOL_OPTIONS", Value: strings.Join(agents, " "), Lang: "java",
			Entry: strings.TrimPrefix(agents[0], "-javaagent:")}, true
	}
	return Var{}, false
}

// Merge returns the value a container gets for v given the value it
// already has (and whether it had one). It is idempotent: a value that
// already holds ours comes back unchanged, so the webhook and the NRI
// plugin, or two runs of either, do not stack.
func Merge(v Var, old string, had bool) string {
	if !had || old == "" {
		return v.Value
	}
	if strings.Contains(old, v.Entry) || strings.Contains(old, v.Value) {
		return old
	}
	r := rules[v.Key]
	if r.prepend {
		return v.Value + r.sep + old
	}
	return old + r.sep + v.Value
}

// Apply merges the plan's variables into env (KEY=VALUE strings, as in
// an OCI spec), returning the new list and the keys it changed.
func Apply(p *Plan, env []string) ([]string, []string) {
	idx := map[string]int{}
	for i, e := range env {
		k, _, _ := strings.Cut(e, "=")
		idx[k] = i
	}
	out := append([]string(nil), env...)
	var changed []string
	for _, v := range p.Vars {
		i, had := idx[v.Key]
		old := ""
		if had {
			_, old, _ = strings.Cut(out[i], "=")
		}
		nv := Merge(v, old, had)
		if had && nv == old {
			continue
		}
		if had {
			out[i] = v.Key + "=" + nv
		} else {
			idx[v.Key] = len(out)
			out = append(out, v.Key+"="+nv)
		}
		changed = append(changed, v.Key)
	}
	return out, changed
}
