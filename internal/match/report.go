// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import (
	"cmp"
	"fmt"
	"sort"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

// Schema names the JSON report.
const Schema = "shirudo-match/2"

// Report is what the catalog and the records say about an inventory.
type Report struct {
	Schema string         `json:"schema"`
	Host   map[string]any `json:"host"`
	// Kernel has one result per package that is about the kernel.
	Kernel []Result `json:"kernel"`
	// Components has one per package and place, running ones first.
	Components []Result `json:"components"`
	Applies    Applies  `json:"applies"`
	Records    int      `json:"records"`
	// Unnamed counts the components no purl names: nothing can be said
	// about them.
	Unnamed int `json:"unnamed"`
	// Incomplete are the scopes the inventory did not read to the end.
	// What a package was loaded for there, and is not seen now, is not
	// known to be gone.
	Incomplete []Gap `json:"incomplete"`
	// NoKernel is set when the inventory has no kernel component:
	// nothing is known of the kernel.
	NoKernel bool `json:"no_kernel,omitempty"`
	// Stale says why the records were not used, when they were not.
	Stale string `json:"records_not_used,omitempty"`
	// Outside is what the inventory does not cover at all.
	Outside []string `json:"not_covered,omitempty"`

	host map[string]string
	inv  *component.Inventory
	// seen has every answer about a component, listed or not, by
	// package, scope and target.
	seen map[string][]Result
	// present has every component of the inventory, by scope and target.
	present map[string]bool
}

// Gap is a scope that was not read to the end.
type Gap struct {
	Scope string   `json:"scope"`
	Where string   `json:"where"`
	Gaps  []string `json:"gaps"`
	// Running: what runs there was read to the end all the same; only
	// what is installed and does not run may be missing.
	Running bool `json:"running_read"`
}

func seenKey(pkg, scope, target string) string { return pkg + "\x00" + scope + "\x00" + target }

// Seen are the answers of this report about one component a package
// was loaded for: every result of the package in the scope whose
// Target is target. None means the inventory does not have the
// component; Reading says whether that is known.
func (r *Report) Seen(pkg, scope, target string) []Result {
	return r.seen[seenKey(pkg, scope, target)]
}

// Present is whether the inventory has a component under a target in a
// scope, whether or not a record or a build names it.
func (r *Report) Present(scope, target string) bool { return r.present[scope+"\x00"+target] }

// Reading is how much the inventory knows of a scope
// (component.Inventory.Reading), with the gaps as one line.
func (r *Report) Reading(scope string) (state int, gaps string) {
	if r.inv == nil {
		return component.Partial, "no inventory"
	}
	if scope == component.HostScope && r.NoKernel {
		// The kernel is the host's: a host without one was not read.
		return component.Partial, "the inventory has no kernel"
	}
	state, list := r.inv.Reading(scope)
	return state, strings.Join(list, "; ")
}

// NewReport is a report made of results as given, for the tests of
// what reads one; inv says how much of each scope was read.
func NewReport(inv *component.Inventory, kernel, components []Result) *Report {
	r := &Report{Schema: Schema, Kernel: kernel, Components: components, Incomplete: []Gap{}, inv: inv,
		NoKernel: len(inv.Kernel.IDs) == 0, seen: map[string][]Result{}, present: map[string]bool{}}
	for _, x := range append(append([]Result{}, kernel...), components...) {
		k := seenKey(x.Package, x.Scope, x.Target)
		r.seen[k] = append(r.seen[k], x)
		r.present[x.Scope+"\x00"+x.Target] = true
	}
	return r
}

// Applies: the packages the host should have, kernel first.
type Applies struct {
	Count    int      `json:"count"`
	Packages []string `json:"packages"`
}

// Match asks every package of the catalog about the kernel and about
// every component of the inventory, at its newest version that is not
// withdrawn. A loader is not asked: it mitigates nothing, and binds to
// the language's interpreter only to say which build of it to load,
// so it would be taken for hardening of every interpreter. The plan
// loads it with the builds that require it.
func Match(inv *component.Inventory, c *Catalog, recs *Records) *Report {
	if c == nil {
		c = &Catalog{}
	}
	r := &Report{Schema: Schema, host: inv.Host, Host: map[string]any{}, Kernel: []Result{}, Records: recs.Len(),
		Unnamed: inv.Unnamed, Incomplete: []Gap{}, NoKernel: len(inv.Kernel.IDs) == 0, Stale: recs.Stale(),
		Outside: inv.Outside, inv: inv, seen: map[string][]Result{}, present: map[string]bool{}}
	if !r.NoKernel {
		r.present[component.HostScope+"\x00"+target(inv.Kernel)] = true
	}
	for i := range inv.Components {
		r.present[inv.Components[i].Scope+"\x00"+target(inv.Components[i].Component)] = true
	}
	for _, k := range []string{"release", "machine", "bpf_lsm_active", "os:PRETTY_NAME", "kernel_package_version"} {
		if v, ok := inv.Host[k]; ok {
			r.Host[k] = v
		} else {
			r.Host[k] = nil
		}
	}
	m := &matcher{inv: inv, recs: recs}
	for _, id := range inv.Incomplete() {
		g := Gap{Scope: id, Where: "host", Gaps: inv.Scopes[id].Gaps, Running: inv.Scopes[id].Running}
		if id != component.HostScope {
			var at Result
			m.place(&at, &component.Located{Scope: id})
			g.Where = at.Where
		}
		if len(g.Gaps) == 0 {
			g.Gaps = []string{"the inventory does not say that it read all of it"}
		}
		r.Incomplete = append(r.Incomplete, g)
	}
	note := func(x Result) {
		k := seenKey(x.Package, x.Scope, x.Target)
		r.seen[k] = append(r.seen[k], x)
	}
	var found []Result
	eco := map[int]string{}
	for i := range c.Packages {
		p := &c.Packages[i]
		v := p.Newest()
		if v == nil || c.Loader(p) {
			continue
		}
		host := m.hostNeed(p, recs)
		if k, ok := m.kernel(p, v, recs, host); ok {
			r.Kernel = append(r.Kernel, k)
			note(k)
		}
		var mine []Result
		var ecos []string
		applied := false
		for j := range inv.Components {
			x, listed, ok := m.component(p, v, &inv.Components[j], recs, host)
			if !ok {
				continue
			}
			note(x)
			if listed {
				mine = append(mine, x)
				ecos = append(ecos, inv.Components[j].Ecosystem)
				applied = applied || (x.Via != "" && x.Build != nil)
			}
		}
		for j, x := range mine {
			// What the records call needed is not left without a
			// build when the package is applied through another
			// component (Via).
			if applied && x.Via == "" && x.Build == nil {
				continue
			}
			eco[len(found)] = ecos[j]
			found = append(found, x)
		}
	}
	r.Components = mostLive(found, eco)
	if r.Components == nil {
		r.Components = []Result{}
	}
	r.Applies.Packages = []string{}
	seen := map[string]bool{}
	add := func(x *Result) {
		if x.Wanted() && x.Live() && !seen[x.Package] {
			seen[x.Package] = true
			r.Applies.Packages = append(r.Applies.Packages, x.Package)
		}
	}
	for i := range r.Kernel {
		add(&r.Kernel[i])
	}
	for i := range r.Components {
		add(&r.Components[i])
	}
	r.Applies.Count = len(r.Applies.Packages)
	return r
}

// flag is a result's state in a word.
func (r *Result) flag() string {
	switch {
	case r.Needed == Yes && r.Build == nil:
		return "NEEDED, NO BUILD"
	case r.Needed == Yes:
		return "NEEDED"
	case r.Needed == No:
		return "not needed"
	case r.Needed == Unknown:
		return "unknown"
	case r.Build != nil:
		return r.Category
	}
	return r.Category + ", no build"
}

func (r *Result) order() int {
	switch r.flag() {
	case "NEEDED":
		return 0
	case "NEEDED, NO BUILD":
		return 1
	case CatHardening, CatSupport:
		return 2
	case "unknown":
		return 4
	}
	return 3
}

// detail is why, and with what: the deciding entry, then the build.
func (r *Result) detail() string {
	var parts []string
	if r.By != "" {
		parts = append(parts, r.By)
	} else if r.Needed == Unknown {
		parts = append(parts, cmp.Or(r.Why, "no record names it"))
	}
	switch {
	case r.Build != nil:
		parts = append(parts, "build "+cmp.Or(r.Build.Name, cmp.Or(r.Build.Digest, r.Build.BindsTo)))
	case strings.HasPrefix(r.NoBuild, "no build"):
		parts = append(parts, r.NoBuild)
	case r.NoBuild != "":
		parts = append(parts, "no build for this setup: "+r.NoBuild)
	}
	return strings.Join(parts, "; ")
}

// Text is the report for a terminal.
func (r *Report) Text() string {
	var b strings.Builder
	h := r.host
	get := func(k, def string) string {
		if v, ok := h[k]; ok && v != "" {
			return v
		}
		return def
	}
	lsm := "not active"
	if h["bpf_lsm_active"] == "true" {
		lsm = "active"
	}
	fmt.Fprintf(&b, "Host: %s, kernel %s (%s), BPF LSM %s\n", get("os:PRETTY_NAME", "?"), get("release", "?"),
		get("machine", "?"), lsm)
	kernel := append([]Result(nil), r.Kernel...)
	sort.SliceStable(kernel, func(i, j int) bool {
		if a, c := kernel[i].order(), kernel[j].order(); a != c {
			return a < c
		}
		return kernel[i].Package < kernel[j].Package
	})
	fmt.Fprintf(&b, "\nKernel (%d packages are about it):\n", len(kernel))
	for i := range kernel {
		k := &kernel[i]
		fmt.Fprintf(&b, "  [%s] %s %s: %s\n", k.flag(), k.Display, k.Version, k.detail())
	}
	names := map[string]bool{}
	for i := range r.Components {
		names[r.Components[i].Package] = true
	}
	fmt.Fprintf(&b, "\nComponents (%d packages, %d places; running first):\n", len(names), len(r.Components))
	for i := range r.Components {
		x := &r.Components[i]
		extra := ""
		if x.PIDs != "" {
			extra = " pids " + x.PIDs
		}
		fmt.Fprintf(&b, "  [%s] [%s] %s %s -> %s %s at %s%s: %s\n", x.flag(), x.Runtime, x.Display, x.Version,
			x.Component, x.ComponentVersion, x.Where, extra, x.detail())
	}
	if r.Stale != "" {
		fmt.Fprintf(&b, "\nThe records are not used: %s. Nothing is called needed, and nothing not needed.\n", r.Stale)
	}
	for _, g := range r.Incomplete {
		what := "What is not listed there is not known to be absent."
		if g.Running {
			what = "What runs there was read; what is only installed may be missing."
		}
		fmt.Fprintf(&b, "\nNot read to the end: %s (%s). %s\n", g.Where, strings.Join(g.Gaps, "; "), what)
	}
	for _, o := range r.Outside {
		fmt.Fprintf(&b, "\nNot in the inventory: %s.\n", o)
	}
	if r.NoKernel {
		fmt.Fprintf(&b, "\nThe inventory has no kernel: nothing is known of it.\n")
	}
	if r.Unnamed > 0 {
		fmt.Fprintf(&b, "\n%d components have no name a record or a build could use.\n", r.Unnamed)
	}
	fmt.Fprintf(&b, "\n=> %d package(s) apply to this host: %s\n", r.Applies.Count, strings.Join(r.Applies.Packages, ", "))
	return b.String()
}
