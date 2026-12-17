// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
)

// absol resolves a relative path against the cwd.
func absol(cwd, x string) string {
	if strings.HasPrefix(x, "/") {
		return x
	}
	return normPath(cwd + "/" + x)
}

// firstScript is the first argument that is
// not an option, if it has one of exts (any, when exts is nil).
func firstScript(argv []string, exts []string) string {
	if len(argv) < 2 {
		return ""
	}
	for _, a := range argv[1:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if exts == nil {
			return a
		}
		for _, e := range exts {
			if strings.HasSuffix(a, e) {
				return a
			}
		}
		return ""
	}
	return ""
}

// walkUp is the nearest directory, start or up
// to five above it, that holds marker.
func walkUp(r *Root, start, marker string) string {
	d := start
	for i := 0; i < 6; i++ {
		if d == "" || d == "/" {
			break
		}
		if r.Exists(d + "/" + marker) {
			return d
		}
		d = Dirname(d)
	}
	return ""
}

func anyMatch(paths []string, f func(string) bool) bool {
	for _, x := range paths {
		if f(x) {
			return true
		}
	}
	return false
}

// AnalyseProcess records the language software a process runs; its
// native files (ELF, build ids, package owners) are the worker's.
func (h *Helper) AnalyseProcess(p *Process, r *Root) {
	defer func() {
		if e := recover(); e != nil {
			// One odd process never stops the scan; the panic is a
			// bug all the same, and is counted.
			panics++
			h.Gap(r.scope, fmt.Sprintf("pid %d: panic: %v", p.PID, e))
			fmt.Fprintf(os.Stderr, "shirudo-agent lang-worker: pid %d: panic: %v\n%s", p.PID, e, debug.Stack())
		}
	}()
	cwd := p.Cwd
	if cwd == "" {
		cwd = "/"
	}
	paths := make([]string, 0, len(p.Mapped)+1)
	have := map[string]bool{}
	for _, x := range p.Mapped {
		if have[x] {
			continue
		}
		have[x] = true
		paths = append(paths, x)
	}
	if !have[p.Exe] {
		paths = append(paths, p.Exe)
	}
	if anyMatch(paths, rePyBin.MatchString) {
		h.pythonProcess(p, r, paths, p.Mapped)
	}
	if anyMatch(paths, reNodeBin.MatchString) {
		h.nodeProcess(p, r, cwd)
	}
	if anyMatch(paths, rePHPBin.MatchString) {
		h.phpProcess(p, r, cwd)
	}
	h.javaProcess(p, r, cwd, paths)
}

// panics counts the panics caught in this process: none is expected.
var panics int

// CountPanic notes a panic caught elsewhere in the scan.
func CountPanic() { panics++ }

// Panics is the number of panics caught while processes were analysed.
func Panics() int { return panics }
