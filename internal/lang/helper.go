// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package lang is the part of the inventory that is the same for every
// kind of component: the component model and its CycloneDX form (model.go),
// access to a scope's files through its root fd (sysroot.go, rootio.go),
// the budgets of a scan (this file), and on top of them the language
// ecosystems: Python, Node, PHP and Java, from what a process runs
// (process.go) and from what a walk of the file system finds (walk.go).
// Ruby and .NET are roadmap: their gems and assemblies are not read.
//
// It runs in the sandboxed worker of internal/collect, which adds the
// native side (package databases, ELF files, containers, the kernel) to
// the same inventory through the exported names here. Nothing in this
// package opens /proc, leaves a root fd, writes a file or talks to the
// network.
package lang

import (
	"errors"
	"time"
)

// Size caps per kind of file read.
const (
	capMeta      = 1 << 20  // METADATA, PKG-INFO
	capText      = 8 << 20  // pyvenv.cfg, release, version.php
	capRecord    = 8 << 20  // RECORD
	capJSON      = 64 << 20 // installed.json, package-lock.json
	capPkgJSON   = 64 << 20 // package.json
	capWPHeader  = 64 << 10 // plugin and theme headers
	capNestedJar = 128 << 20

	maxNodePkgs = 60000
	maxWalk     = 400000
	maxErrors   = 1000
)

type Process struct {
	PID    int               `json:"pid"`
	RootFD int               `json:"root_fd"`
	Exe    string            `json:"exe"`
	Cwd    string            `json:"cwd"`
	Argv   []string          `json:"argv"`
	Env    map[string]string `json:"env"`
	Mapped []string          `json:"mapped"`
	Open   []string          `json:"open"`
}

type ErrorEntry struct {
	Scope string `json:"scope"`
	Path  string `json:"path"`
	Error string `json:"error"`
	Kind  string `json:"kind,omitempty"` // "gap": a scope-level gap (shirudo:gap)
	// Walk is set for what the file-system walk met: it is about what
	// is installed, not about what runs.
	Walk bool `json:"walk,omitempty"`
}

type Stats struct {
	FilesRead   int     `json:"files_read"`
	DirsWalked  int     `json:"dirs_walked"`
	JarsRead    int     `json:"jars_read"`
	Seconds     float64 `json:"seconds"`
	Errors      int     `json:"errors"`
	Truncated   bool    `json:"truncated"`
	BytesRead   int64   `json:"bytes_read"`
	BytesInflat int64   `json:"bytes_inflated"`
}

var stats Stats

// Budgets are per scope: the host and each container have their own
// allowance of time, bytes read and bytes inflated, so that one
// container cannot use up what another, or the host, needs. A scope
// that runs out is cut short and says so (gaps); the next scope starts
// with its own.
//
// Time is one total for the scan, of which every scope is guaranteed a
// floor. A scope past its floor goes on only while the time left is
// more than what the scopes that have not used their floors are still
// owed.
type scopeBudget struct {
	used      time.Duration // time charged so far
	floor     time.Duration // time it is guaranteed
	readLeft  int64
	unzipLeft int64
	expiredAt string // why the scope's scan stopped, "" while it runs
	gaps      map[string]bool
}

func (s *scopeBudget) note(msg string) {
	if s.gaps == nil {
		s.gaps = map[string]bool{}
	}
	s.gaps[msg] = true
}

type budgetT struct {
	total     time.Duration // 0: no limit
	scopes    map[string]*scopeBudget
	cur       *scopeBudget
	since     time.Time // when cur was last charged
	readBytes int64     // what a scope may read
	ops       int64
}

const (
	scopeReadBytes  = 4 << 30
	scopeUnzipBytes = 2 << 30
)

var budget = newBudget(0, nil)

var errBudget = errors.New("scan budget exhausted")

func newBudget(total time.Duration, floors map[string]time.Duration) *budgetT {
	b := &budgetT{total: total, scopes: map[string]*scopeBudget{}, since: time.Now(), readBytes: scopeReadBytes}
	for name, f := range floors {
		b.scope(name).floor = f
	}
	b.cur = b.scope("")
	return b
}

func (b *budgetT) scope(name string) *scopeBudget {
	s := b.scopes[name]
	if s == nil {
		s = &scopeBudget{readLeft: b.readBytes, unzipLeft: scopeUnzipBytes}
		b.scopes[name] = s
	}
	return s
}

// charge books the time since the last charge to the current scope.
func (b *budgetT) charge() {
	now := time.Now()
	b.cur.used += now.Sub(b.since)
	b.since = now
}

// use makes scope the one that pays from here on.
func (b *budgetT) use(scope string) {
	b.charge()
	b.cur = b.scope(scope)
}

func (b *budgetT) take(n int64) error {
	if b.cur.readLeft < n {
		b.cur.note("read budget exhausted")
		return errBudget
	}
	b.cur.readLeft -= n
	stats.BytesRead += n
	return nil
}

func (b *budgetT) takeUnzip(n int64) error {
	if b.cur.unzipLeft < n {
		b.cur.note("inflate budget exhausted")
		return errBudget
	}
	b.cur.unzipLeft -= n
	stats.BytesInflat += n
	return nil
}

// expired is whether the current scope's time is up. Once it is, it
// stays so.
func (b *budgetT) expired() bool {
	c := b.cur
	if c.expiredAt != "" {
		return true
	}
	if b.total <= 0 {
		return false
	}
	b.charge()
	if c.used < c.floor {
		return false
	}
	left := b.total
	for _, s := range b.scopes {
		left -= s.used
		if s != c && s.expiredAt == "" && s.used < s.floor {
			left -= s.floor - s.used
		}
	}
	if left > 0 {
		return false
	}
	c.expiredAt = "time budget exhausted"
	c.note(c.expiredAt)
	return true
}

// why is why the current scope's scan stopped.
func (b *budgetT) why() string { return b.cur.expiredAt }

// truncated is whether any scope ran out of a budget.
func (b *budgetT) truncated() bool {
	for _, s := range b.scopes {
		if len(s.gaps) > 0 {
			return true
		}
	}
	return false
}

// ResetBudget starts a scan's budgets: total seconds for all scopes (0:
// no limit), the time each named scope is guaranteed of it, and the bytes
// one scope may read (0: the default).
func ResetBudget(seconds float64, floors map[string]time.Duration, readBytes int64) {
	budget = newBudget(time.Duration(seconds*float64(time.Second)), floors)
	if readBytes > 0 {
		budget.readBytes = readBytes
		for _, s := range budget.scopes {
			s.readLeft = readBytes
		}
	}
	stats = Stats{}
	devPseudo = map[uint64]error{}
}

// UseScope charges what is read from here on to a scope's budget.
func UseScope(scope string) { budget.use(scope) }

// Expired is whether the current scope's time is up, and why.
func Expired() (bool, string) { e := budget.expired(); return e, budget.why() }

// TakeRead charges n bytes read to the current scope.
func TakeRead(n int64) error { return budget.take(n) }

// GetStats are the scan's counters.
func GetStats() *Stats { stats.Truncated = budget.truncated(); return &stats }

// BudgetGaps are the budgets a scope ran out of, sorted.
func BudgetGaps(scope string) []string {
	s := budget.scopes[scope]
	if s == nil {
		return nil
	}
	return sortedSet(s.gaps)
}

// Helper holds one scan's state.
type Helper struct {
	inv      *Inventory
	roots    map[int]*Root
	errs     []ErrorEntry
	siteIdx  map[[2]string]map[string]*Component
	scanned  map[[3]string][]*Component
	jarsSeen map[string]map[string]bool
	gaps     map[string]bool
	walking  bool
	// Owner, when set, names the distro package that owns a path (the
	// native collector's file index); pypi components get shirudo:package.
	Owner func(scope, path string) *Component
}

func NewHelper() *Helper {
	return &Helper{inv: newInventory(), roots: map[int]*Root{}, siteIdx: map[[2]string]map[string]*Component{},
		scanned: map[[3]string][]*Component{}, jarsSeen: map[string]map[string]bool{}, gaps: map[string]bool{}}
}

func (h *Helper) Errorf(scope, path string, err error) {
	stats.Errors++
	if len(h.errs) < maxErrors {
		h.errs = append(h.errs, ErrorEntry{Scope: scope, Path: path, Error: err.Error(), Walk: h.walking})
	}
}

func (h *Helper) Gap(scope, msg string) {
	if h.gaps[scope+"\x00"+msg] {
		return
	}
	h.gaps[scope+"\x00"+msg] = true
	h.errs = append(h.errs, ErrorEntry{Scope: scope, Error: msg, Kind: "gap", Walk: h.walking})
}

// Walking marks the rest of the scan as the file-system walk: the
// processes have been read, and what is met from here on is installed.
func (h *Helper) Walking() { h.walking = true }

// Inv is the inventory the scan adds to.
func (h *Helper) Inv() *Inventory { return h.inv }

// AddRoot registers a root under its fd for the processes that name it.
func (h *Helper) AddRoot(r *Root) { h.roots[r.fd] = r }

// Errors are the files that could not be read or parsed, and the gaps,
// so far.
func (h *Helper) Errors() []ErrorEntry { return h.errs }
