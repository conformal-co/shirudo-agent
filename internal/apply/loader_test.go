// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// A WordPress container runs php-fpm. example-hardening (hardening) requires the
// loader php-runtime, which binds to the same interpreter. The loader
// follows example-hardening under every policy: it is planned with it, never
// waits for approval of its own, and is never [hardening] itself.
func TestLoaderFollowsWhatRequiresIt(t *testing.T) {
	php := predicate.Predicate{PURL: component.MustPURL("pkg:generic/php")}
	b := func(v, name, mode, requires string) match.Build {
		return match.Build{Name: name, Tag: v + "-" + name, Digest: digestOf(v + "-" + name), Mode: mode, BindsTo: php,
			Requires: requires, Runtime: map[bool]string{true: "php"}[requires != ""]}
	}
	c := &match.Catalog{Packages: []match.Package{
		{Name: "example-hardening", Kind: "hardening", Versions: []match.Version{{Version: "1.2.0",
			Builds: []match.Build{b("1.2.0", "php", match.Enforce, "php-runtime"), b("1.2.0", "php-audit", match.Audit, "php-runtime")}}}},
		{Name: "php-runtime", Kind: match.KindLoader, Versions: []match.Version{{Version: "1.0.0",
			Builds: []match.Build{b("1.0.0", "any", match.Enforce, "")}}}},
	}}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	inv := &component.Inventory{Listed: true, Scopes: map[string]component.Scope{"host": {Complete: true}, web: {Complete: true}},
		Containers: map[string]component.Container{web: {ID: web, Name: "wp", Image: "wordpress:6"}},
		Components: []component.Located{{Component: component.Component{IDs: []component.PURL{component.MustPURL("pkg:generic/php@8.3.14")}},
			Name: "php-fpm", Version: "8.3.14", Scope: web, Runtime: "loaded"}}}
	plan := func(hardening policy.Mode, st *State) *Plan {
		pol := policy.Default()
		pol.Hardening = hardening
		return Make(&Input{Report: match.Match(inv, c, match.NewRecords(nil)), Catalog: c, Policy: pol, State: st,
			Now: time.Now(), Boot: "boot-1"})
	}
	check := func(name string, p *Plan, patch bool) {
		t.Helper()
		for _, list := range [][]Item{p.Pending, p.Excluded, p.Held, p.Unknown} {
			if items(list, "php-runtime") {
				t.Errorf("%s: the loader is listed for itself: %+v", name, p)
			}
		}
		l := find(p, "php-runtime")
		switch {
		case !patch && (l != nil || action(p, "php-runtime") != ""):
			t.Errorf("%s: the loader is planned without the patch: %+v", name, p.Actions)
		case patch && (l == nil || !l.Loader || l.Mode != match.Enforce || l.Tag != "1.0.0-any" || action(p, "php-runtime") != ActInstall):
			t.Errorf("%s: the loader is not planned with the patch: %+v %+v", name, l, p.Actions)
		}
		if (find(p, "example-hardening") != nil) != patch {
			t.Errorf("%s: example-hardening planned %v", name, find(p, "example-hardening") != nil)
		}
	}
	for _, mode := range []policy.Mode{policy.On, policy.Audit} {
		p := plan(mode, &State{Packages: map[string]*PackageState{}})
		check("hardening = "+string(mode), p, true)
		if len(p.Pending) != 0 {
			t.Errorf("hardening = %s: pending %+v", mode, p.Pending)
		}
	}
	st := &State{Packages: map[string]*PackageState{}}
	p := plan(policy.Ask, st)
	check("hardening = ask", p, false)
	if !items(p.Pending, "example-hardening") {
		t.Errorf("hardening = ask: example-hardening does not wait for approval: %+v", p.Pending)
	}
	st.Get("example-hardening").Approved = true
	check("hardening = ask, approved", plan(policy.Ask, st), true)
	check("hardening = off", plan(policy.Off, &State{Packages: map[string]*PackageState{}}), false)

	// Installed by an agent that took it for hardening: recorded as
	// managed for php-fpm, not as a loader. It goes with what requires
	// it, as a loader, and is not held for its old target.
	stale := func() *State {
		return &State{Packages: map[string]*PackageState{"php-runtime": {Managed: true, Mode: match.Enforce, Tag: "1.0.0-any",
			Targets: []Target{{Scope: web, ID: "pkg:generic/php", Build: "1.0.0-any"}}}}}
	}
	installed := []Installed{ours("php-runtime", "1.0.0-any")}
	pol := policy.Default()
	pol.Hardening = policy.Ask
	p = Make(&Input{Report: match.Match(inv, c, match.NewRecords(nil)), Catalog: c, Policy: pol, State: stale(),
		Installed: installed, Now: time.Now(), Boot: "boot-1"})
	if len(p.Actions) != 1 || p.Actions[0].Package != "php-runtime" || p.Actions[0].Action != ActUnload || !p.Actions[0].Loader ||
		items(p.Unknown, "php-runtime") || items(p.Pending, "php-runtime") {
		t.Errorf("a loader recorded as hardening, with nothing that requires it: %+v %+v", p.Actions, p.Unknown)
	}
	pol.Hardening = policy.On
	p = Make(&Input{Report: match.Match(inv, c, match.NewRecords(nil)), Catalog: c, Policy: pol, State: stale(),
		Installed: installed, Now: time.Now(), Boot: "boot-1"})
	if l := find(p, "php-runtime"); l == nil || !l.Loader || action(p, "php-runtime") != "" || action(p, "example-hardening") != ActInstall {
		t.Errorf("a loader recorded as hardening, with example-hardening: %+v %+v", l, p.Actions)
	}
}
