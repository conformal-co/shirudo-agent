// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/policy"
)

// build is a build by its tag, with an audit counterpart.
func build(tag, requires string) *match.BuildRef {
	return &match.BuildRef{Name: tag, Tag: tag, Digest: digestOf(tag), Requires: requires,
		AuditTag: tag + "-audit", AuditDigest: digestOf(tag + "-audit")}
}

func digestOf(s string) string { return "sha256:" + fmt.Sprintf("%064x", len(s)) + "" }

const (
	web     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	linux   = "pkg:generic/linux?arch=x86_64&distro=ubuntu-24.04"
	urllib3 = "pkg:pypi/urllib3"
)

// read is an inventory that read the host and the container web to the
// end, and knows that these are all there is.
func read() *component.Inventory {
	return &component.Inventory{Kernel: component.Component{IDs: []component.PURL{component.MustPURL(linux)}}, Listed: true,
		Scopes: map[string]component.Scope{"host": {Complete: true}, web: {Complete: true}}}
}

func kernelResults() []match.Result {
	k := func(r match.Result) match.Result {
		r.Scope, r.Target, r.Where = "host", linux, "host (kernel 6.8.0-149-generic)"
		return r
	}
	return []match.Result{
		k(match.Result{Package: "copy-fail", Version: "2.0.0", Category: CatCVE, CVEs: []string{"CVE-2026-31431"}, Needed: match.Yes,
			PerCVE: map[string]match.Needed{"CVE-2026-31431": match.Yes},
			By:     "CVE-2026-31431: pkg:deb/ubuntu/linux?distro=ubuntu-24.04 no fix", Build: build("2.0.0-c0", "")}),
		k(match.Result{Package: "lsm-only", Version: "1.0.0", Category: CatCVE, CVEs: []string{"CVE-1"}, Needed: match.Yes,
			NoBuild: "BPF LSM not active"}),
		k(match.Result{Package: "fixed-one", Version: "1.0.0", Category: CatCVE, CVEs: []string{"CVE-2"}, Needed: match.No,
			PerCVE: map[string]match.Needed{"CVE-2": match.No}, By: "CVE-2: fixed 6.8.0-100.100", Build: build("1.0.0-f1", "")}),
		k(match.Result{Package: "unknown-one", Version: "1.0.0", Category: CatCVE, CVEs: []string{"CVE-3"}, Needed: match.Unknown,
			Why: "no record of CVE-3", Build: build("1.0.0-u1", "")}),
		k(match.Result{Package: "example-hardening", Version: "1.2.0", Category: CatHardening, Build: build("1.2.0-p2", "")}),
	}
}

func componentResults() []match.Result {
	u := map[string]match.Needed{"CVE-U": match.Yes}
	return []match.Result{
		{Package: "urllib3-chunk-line-length", Version: "1.0.0", Category: CatRuntime, Needed: match.Yes, Runtime: "in-use", Rank: 1,
			CVEs: []string{"CVE-U"}, PerCVE: u, Scope: web, Target: urllib3,
			Build: build("1.0.0-u3", "python-runtime"), Component: "urllib3", ComponentVersion: "1.26.5",
			Where: "container aaaaaaaaaaaa web (python:3.11)"},
		{Package: "urllib3-chunk-line-length", Version: "1.0.0", Category: CatRuntime, Needed: match.Yes, Runtime: "loaded", Rank: 0,
			CVEs: []string{"CVE-U"}, PerCVE: u, Scope: "host", Target: urllib3,
			Build: build("1.0.0-u3deb", "python-runtime"), Component: "urllib3", ComponentVersion: "2.0.7", Where: "host"},
		{Package: "rack-x", Version: "1.0.0", Category: CatRuntime, Needed: match.Yes, Runtime: "installed", Rank: 2,
			Scope: "host", Target: "pkg:gem/rack", Build: build("1.0.0-r1", "ruby-runtime"), Where: "host"},
		{Package: "sshole", Version: "1.0.0", Category: CatRuntime, Needed: match.Yes, Runtime: "loaded", Rank: 0,
			Scope: "host", Target: "pkg:generic/openssh", NoBuild: "no build for this sshd (build id ffff)", Component: "sshd", Where: "host"},
		{Package: "backported", Version: "1.0.0", Category: CatRuntime, Needed: match.No, Runtime: "in-use", Rank: 1,
			Scope: "host", Target: "pkg:pypi/pyjwt", Build: build("1.0.0-b1", "python-runtime"), Where: "host"},
	}
}

func report() *match.Report { return match.NewReport(read(), kernelResults(), componentResults()) }

func catalog() *match.Catalog {
	c := &match.Catalog{}
	// Every package has the build b; the others are those the report's
	// results choose, each with its audit build.
	add := func(name, v string, variants ...string) {
		builds := []match.Build{{Name: "b", Tag: v + "-b", Digest: digestOf(v + "-b"), Mode: match.Enforce}}
		for _, x := range variants {
			builds = append(builds, match.Build{Name: x, Tag: v + "-" + x, Digest: digestOf(v + "-" + x), Mode: match.Enforce},
				match.Build{Name: x + "-audit", Tag: v + "-" + x + "-audit", Digest: digestOf(v + "-" + x + "-audit"), Mode: match.Audit})
		}
		c.Packages = append(c.Packages, match.Package{Name: name, Versions: []match.Version{{Version: v, Builds: builds}}})
	}
	add("copy-fail", "2.0.0", "c0", "c1")
	c.Packages[0].Aliases = []string{"cve-2026-31431-alias"}
	add("example-hardening", "1.2.0", "p2")
	add("urllib3-chunk-line-length", "1.0.0", "u3", "u3deb", "u3old")
	add("fixed-one", "1.0.0", "f1")
	add("unknown-one", "1.0.0", "u1")
	add("gone", "1.0.0")
	add("python-runtime", "1.0.0")
	c.Packages[len(c.Packages)-1].Versions[0].Builds[0].Name, c.Packages[len(c.Packages)-1].Versions[0].Builds[0].Tag = "any", "1.0.0-any"
	c.Packages[1].Mitigates = nil
	for i := range c.Packages {
		if c.Packages[i].Name != "example-hardening" && c.Packages[i].Name != "python-runtime" {
			c.Packages[i].Mitigates = []string{"CVE-X"}
		}
	}
	return c
}

func find(p *Plan, name string) *DesiredPackage {
	for i := range p.Desired.Packages {
		if p.Desired.Packages[i].Name == name {
			return &p.Desired.Packages[i]
		}
	}
	return nil
}

func items(list []Item, name string) bool {
	for _, i := range list {
		if i.Package == name {
			return true
		}
	}
	return false
}

func action(p *Plan, name string) string {
	for _, a := range p.Actions {
		if a.Package == name {
			return a.Action
		}
	}
	return ""
}

// ours is a package the agent installed, by reference.
func ours(name, tag string) Installed { return Installed{Name: name, Version: tag, Source: Direct} }

func input(pol policy.Policy, st *State, installed []Installed, counters Counters, have bool, now time.Time) *Input {
	return &Input{Report: report(), Catalog: catalog(), Policy: pol, Installed: installed, State: st, Now: now, Boot: "boot-1",
		Counters: func(string, string) (Counters, bool, error) { return counters, have, nil }}
}

func TestCategoriesAndPolicy(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{}}
	p := Make(input(policy.Default(), st, nil, Counters{}, false, time.Now()))
	if d := find(p, "copy-fail"); d == nil || d.Tag != "2.0.0-c0" || d.Version != "2.0.0" || d.Mode != "enforce" {
		t.Errorf("copy-fail: %+v", d)
	}
	if find(p, "lsm-only") != nil || !items(p.Excluded, "lsm-only") {
		t.Error("a shield the kernel cannot load is planned")
	}
	if find(p, "fixed-one") != nil || find(p, "unknown-one") != nil || find(p, "backported") != nil {
		t.Error("a package that is not needed, or that no record names the kernel for, is planned")
	}
	if find(p, "sshole") != nil || !items(p.Excluded, "sshole") {
		t.Error("needed with no build is not said")
	}
	if a := action(p, "copy-fail"); a != ActInstall {
		t.Errorf("copy-fail: %s", a)
	}
	if d := find(p, "example-hardening"); d == nil || d.Mode != "audit" || d.Tag != "1.2.0-p2-audit" {
		t.Errorf("hardening under audit: %+v", d)
	}
	if find(p, "urllib3-chunk-line-length") != nil || !items(p.Pending, "urllib3-chunk-line-length") {
		t.Error("runtime = ask did not wait for approval")
	}
	if find(p, "python-runtime") != nil {
		t.Error("a loader without a patch is planned")
	}
	if !items(p.Excluded, "rack-x") {
		t.Error("an installed-only target is not excluded")
	}
	st.Get("urllib3-chunk-line-length").Approved = true
	p = Make(input(policy.Default(), st, nil, Counters{}, false, time.Now()))
	if find(p, "urllib3-chunk-line-length") == nil || find(p, "python-runtime") == nil {
		t.Error("an approved patch or its loader is missing")
	}
	// bpm installs a package once: pip's build is taken, and the
	// distribution's component is said to need another.
	if d := find(p, "urllib3-chunk-line-length"); d.Tag != "1.0.0-u3" || len(d.Targets) != 2 {
		t.Errorf("build: %+v", d)
	}
	if !items(p.Excluded, "urllib3-chunk-line-length") {
		t.Error("the component that needs the other build is not said")
	}
	if l := find(p, "python-runtime"); l.Tag != "1.0.0-any" || !l.Loader || action(p, "python-runtime") != ActInstall {
		t.Errorf("loader: %+v", l)
	}
	pol := policy.Default()
	pol.Exclude = []string{"copy-fail"}
	if find(Make(input(pol, st, nil, Counters{}, false, time.Now())), "copy-fail") != nil {
		t.Error("an excluded shield is planned")
	}
	pol.Exclude = []string{"cve-2026-31431-alias"}
	if find(Make(input(pol, st, nil, Counters{}, false, time.Now())), "copy-fail") != nil {
		t.Error("a shield excluded under its alias is planned")
	}
}

// A package with a build for the kernel and one for a component is one
// package of the desired state, with the kernel's build: bpm installs a
// package once.
func TestKernelAndComponentBuilds(t *testing.T) {
	both := append(kernelResults()[:1:1], match.Result{Package: "copy-fail", Version: "2.0.0", Category: CatRuntime,
		Needed: match.Yes, Runtime: "loaded", Scope: "host", Target: "pkg:generic/kmod", Build: build("2.0.0-c1", ""), Where: "host"})
	in := input(policy.Default(), &State{Packages: map[string]*PackageState{}}, nil, Counters{}, false, time.Now())
	in.Report = match.NewReport(read(), both[:1], both[1:])
	p := Make(in)
	if d := find(p, "copy-fail"); d == nil || d.Tag != "2.0.0-c0" || len(d.Targets) != 2 || !items(p.Excluded, "copy-fail") {
		t.Fatalf("copy-fail: %+v, excluded %+v", d, p.Excluded)
	}
	if n := len(p.Desired.Packages); n != 1 {
		t.Errorf("%d packages", n)
	}
}

// The audit period ends in enforce on one ground: counters that were
// read, over the whole period, and counted nothing.
func TestAuditPromotion(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	pol := policy.Default()
	inst := []Installed{ours("example-hardening", "1.2.0-p2-audit")}
	start := func() *State {
		st := &State{Packages: map[string]*PackageState{}}
		Commit(st, Make(input(pol, st, nil, Counters{}, true, t0)), t0, "boot-1", nil)
		if s := st.Packages["example-hardening"]; s.Mode != "audit" || !s.Since.Equal(t0) || s.LastAudited == nil {
			t.Fatalf("the audit period did not start: %+v", s)
		}
		return st
	}
	pass := func(st *State, at time.Duration, boot string, c Counters, known bool, err error) *Plan {
		in := input(pol, st, inst, c, known, t0.Add(at))
		in.Boot = boot
		in.Counters = func(pkg, tag string) (Counters, bool, error) {
			if tag != "1.2.0-p2-audit" {
				t.Fatalf("counters read of %s %s", pkg, tag)
			}
			return c, known, err
		}
		return Make(in)
	}
	mode := func(p *Plan) string { return find(p, "example-hardening").Mode }

	// Read every day, nothing counted: promoted once seven days were
	// observed, not before.
	st := start()
	for d := 1; d <= 6; d++ {
		if p := pass(st, time.Duration(d)*day, "boot-1", Counters{}, true, nil); mode(p) != "audit" || items(p.Held, "example-hardening") {
			t.Fatalf("day %d: %s", d, mode(p))
		}
	}
	p := pass(st, 7*day, "boot-1", Counters{}, true, nil)
	if mode(p) != "enforce" || !items(p.Promotions, "example-hardening") {
		t.Fatal("not promoted after seven observed days without a hit")
	}
	// The promotion is the enforce build in the place of the audit build.
	if d := find(p, "example-hardening"); d.Tag != "1.2.0-p2" || action(p, "example-hardening") != ActReplace {
		t.Fatalf("promotion: %+v, %+v", d, p.Actions)
	}
	Commit(st, p, t0.Add(7*day), "boot-1", nil)
	if st.Packages["example-hardening"].Promoted.IsZero() {
		t.Fatal("promotion not recorded")
	}
	if mode(pass(st, 9*day, "boot-1", Counters{Audited: 99}, true, nil)) != "enforce" {
		t.Fatal("demoted after promotion")
	}

	// A hit on day 1 is remembered on day 8, though the counter started
	// again at zero with the reboot on day 2.
	st = start()
	pass(st, 1*day, "boot-1", Counters{Audited: 2}, true, nil)
	pass(st, 3*day, "boot-2", Counters{}, true, nil)
	if p := pass(st, 8*day, "boot-2", Counters{}, true, nil); mode(p) != "audit" || !items(p.Held, "example-hardening") {
		t.Fatal("hits from before a reboot are forgotten")
	}
	if st.Packages["example-hardening"].Hits != 2 {
		t.Fatalf("hits: %d", st.Packages["example-hardening"].Hits)
	}

	// A reading that fails is not a reading of zero: on the day the
	// period ends, and on every day before it.
	st = start()
	failed := errors.New("shirudo upatch map: timeout")
	for d := 1; d <= 9; d++ {
		if p := pass(st, time.Duration(d)*day, "boot-1", Counters{}, false, failed); mode(p) != "audit" || !items(p.Held, "example-hardening") {
			t.Fatalf("day %d: promoted on counters that could not be read", d)
		}
	}
	// And once they are read again, the days they were not read on were
	// not observed: one reading does not stand for nine days.
	if p := pass(st, 10*day, "boot-1", Counters{}, true, nil); mode(p) != "enforce" {
		// The reading at t0 and this one are of one boot and the counter
		// did not go back: the ten days between them were counted.
		t.Fatal("ten days between two readings of one boot were not observed")
	}
	st = start()
	for d := 1; d <= 9; d++ {
		pass(st, time.Duration(d)*day, "boot-1", Counters{}, false, failed)
	}
	if p := pass(st, 10*day, "boot-2", Counters{}, true, nil); mode(p) != "audit" {
		t.Fatal("promoted on the first reading after a reboot nobody watched")
	}

	// A package without an audit counter shows nothing.
	st = start()
	if p := pass(st, 8*day, "boot-1", Counters{}, false, nil); mode(p) != "audit" || !items(p.Held, "example-hardening") {
		t.Fatal("promoted a package that has no audit counter")
	}
	// The operator may still say so.
	st.Packages["example-hardening"].Enforce = true
	if mode(pass(st, 8*day, "boot-1", Counters{}, false, nil)) != "enforce" {
		t.Fatal("approve --enforce is not taken")
	}

	// Each reboot loses the time since the last reading, not the period:
	// boots on day 1, 3 and 6.
	st = start()
	for d := 1; d <= 8; d++ {
		boot := "boot-" + string(rune('a'+d/3))
		pass(st, time.Duration(d)*day, boot, Counters{}, true, nil)
	}
	if o := st.Packages["example-hardening"].Observed; o != 5*day {
		t.Fatalf("observed %s over eight days with three reboots", o)
	}
}

func managed(targets ...Target) *PackageState {
	return &PackageState{Managed: true, Mode: "enforce", Targets: targets}
}

func TestMajorsAndUnmanaged(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{"copy-fail": {Managed: true}, "gone": {Managed: true}}}
	inst := []Installed{ours("copy-fail", "1.4.0-x"), ours("gone", "1.0.0-b"), {Name: "theirs", Version: "3.1.0", Source: "conformal"}}
	p := Make(input(policy.Default(), st, inst, Counters{}, false, time.Now()))
	// A newer major the policy does not allow: the build installed stays.
	if d := find(p, "copy-fail"); d.Tag != "1.4.0-x" || d.Version != "1.4.0" || !items(p.Pending, "copy-fail") || action(p, "copy-fail") != "" {
		t.Errorf("majors = ask: %+v", d)
	}
	if find(p, "theirs") != nil || len(p.Kept) != 1 || action(p, "theirs") != "" {
		t.Error("a package the agent did not install is not left as it is")
	}
	// Everything was read and nothing needs it.
	if find(p, "gone") != nil || action(p, "gone") != "unload" {
		t.Error("a managed package no longer needed stays")
	}
	st.Packages["copy-fail"].ApprovedMajor = 2
	if p := Make(input(policy.Default(), st, inst, Counters{}, false, time.Now())); find(p, "copy-fail").Tag != "2.0.0-c0" ||
		action(p, "copy-fail") != ActReplace {
		t.Error("an approved major is not taken")
	}
	pol := policy.Default()
	pol.Majors = policy.On
	st.Packages["copy-fail"].ApprovedMajor = 0
	if find(Make(input(pol, st, inst, Counters{}, false, time.Now())), "copy-fail").Tag != "2.0.0-c0" {
		t.Error("majors = on keeps the old major")
	}
}

// What somebody else installed stays as it is, also where the agent
// would load it itself: it is not taken over, and not turned to audit.
func TestInstalledByHand(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{}}
	inst := []Installed{ours("example-hardening", "1.2.0-p2")}
	p := Make(input(policy.Default(), st, inst, Counters{}, true, time.Now()))
	d := find(p, "example-hardening")
	if d != nil || len(p.Kept) != 1 || action(p, "example-hardening") != "" {
		t.Fatalf("example-hardening installed by hand: %+v, kept %v, actions %v", d, p.Kept, p.Actions)
	}
	Commit(st, p, time.Now(), "boot-1", nil)
	if st.Get("example-hardening").Managed {
		t.Error("the agent took over a package it did not install")
	}
	// A package the agent was about to install when its pass died is its own.
	st.Get("example-hardening").Installing = true
	p = Make(input(policy.Default(), st, inst, Counters{}, true, time.Now()))
	if d := find(p, "example-hardening"); d.Mode != "audit" || len(p.Kept) != 0 || action(p, "example-hardening") != ActReplace {
		t.Errorf("a package the agent began to install is not taken up: %+v", d)
	}
	Commit(st, p, time.Now(), "boot-1", nil)
	if s := st.Get("example-hardening"); !s.Managed || s.Installing {
		t.Errorf("state: %+v", s)
	}
}

// Missing knowledge never unloads. One loaded package per way of not
// knowing, and beside each the same package where it is known.
func TestUnknownNeverUnloads(t *testing.T) {
	pol := policy.Default()
	pol.Runtime = policy.On
	atWeb := Target{Scope: web, ID: "pkg:pypi/flask", Where: "flask at web", Build: "1.0.0-b", Requires: "python-runtime", CVEs: []string{"CVE-F"}}
	kernel := Target{Scope: "host", ID: linux, Where: "host (kernel)", Build: "1.0.0-b", CVEs: []string{"CVE-2"}}
	for _, tc := range []struct {
		name    string
		pkg     string
		target  Target
		change  func(in *Input)
		stays   bool
		because string // in the unknown item, or in the unload's reason
	}{
		{"the component is gone from a container read to the end", "gone", atWeb, nil, false, "gone"},
		{"not seen in a container that was not read to the end", "gone", atWeb, func(in *Input) {
			inv := read()
			inv.Scopes[web] = component.Scope{Gaps: []string{"time budget exhausted"}}
			in.Report = match.NewReport(inv, kernelResults(), nil)
		}, true, "time budget exhausted"},
		{"the inventory says nothing about how much it read", "gone", atWeb, func(in *Input) {
			inv := read()
			inv.Scopes[web] = component.Scope{}
			in.Report = match.NewReport(inv, kernelResults(), nil)
		}, true, "not read to the end"},
		{"the container stopped", "gone", atWeb, func(in *Input) {
			inv := read()
			delete(inv.Scopes, web)
			in.Report = match.NewReport(inv, kernelResults(), nil)
		}, false, "the container is gone"},
		{"the container is not listed and the list is not complete", "gone", atWeb, func(in *Input) {
			inv := read()
			delete(inv.Scopes, web)
			inv.Listed = false
			in.Report = match.NewReport(inv, kernelResults(), nil)
		}, true, "not in this inventory"},
		{"the records say fixed", "fixed-one", kernel, nil, false, "CVE-2: fixed 6.8.0-100.100"},
		{"fixed by one record, and the one that called it needed is silent", "fixed-one",
			Target{Scope: "host", ID: linux, CVEs: []string{"CVE-2", "CVE-9"}}, nil, true, "CVE-9 called it needed"},
		{"no record names the kernel any more", "unknown-one",
			Target{Scope: "host", ID: linux, Build: "1.0.0-b", CVEs: []string{"CVE-3"}}, nil, true, "no record of CVE-3"},
		{"the inventory has no kernel", "fixed-one", kernel, func(in *Input) {
			inv := read()
			inv.Kernel = component.Component{}
			in.Report = match.NewReport(inv, nil, nil)
		}, true, "the inventory has no kernel"},
		{"installed, not running, in a scope read to the end", "rack-x",
			Target{Scope: "host", ID: "pkg:gem/rack", Build: "1.0.0-b"}, nil, false, "installed, not running"},
		{"not seen running in a scope that was not read to the end", "rack-x",
			Target{Scope: "host", ID: "pkg:gem/rack", Build: "1.0.0-b"}, func(in *Input) {
				inv := read()
				inv.Scopes["host"] = component.Scope{Gaps: []string{"worker: timed out after 60s"}}
				in.Report = match.NewReport(inv, kernelResults(), componentResults())
			}, true, "worker: timed out"},
		{"the catalog has no build for it any more", "sshole",
			Target{Scope: "host", ID: "pkg:generic/openssh", Build: "1.0.0-b"}, nil, false, "no build for it any more"},
		{"the catalog does not have the package", "not-in-catalog", atWeb, nil, true, "not a withdrawal"},
		{"every version is withdrawn", "gone", atWeb, func(in *Input) {
			in.Catalog.Find("gone").Versions[0].Builds = nil
		}, false, "withdrawn"},
		{"the policy excludes it, whatever is not known", "unknown-one",
			Target{Scope: "host", ID: linux, CVEs: []string{"CVE-3"}}, func(in *Input) {
				in.Policy.Exclude = []string{"unknown-one"}
			}, false, "excluded by policy"},
	} {
		st := &State{Packages: map[string]*PackageState{tc.pkg: managed(tc.target)}}
		in := input(pol, st, []Installed{ours(tc.pkg, "1.0.0-b")}, Counters{}, false, time.Now())
		for _, extra := range []string{"rack-x", "sshole"} {
			in.Catalog.Packages = append(in.Catalog.Packages, match.Package{Name: extra, Mitigates: []string{"CVE-X"},
				Versions: []match.Version{{Version: "1.0.0", Builds: []match.Build{{Name: "b", Tag: "1.0.0-b", Mode: match.Enforce}}}}})
		}
		if tc.change != nil {
			tc.change(in)
		}
		p := Make(in)
		d := find(p, tc.pkg)
		if tc.stays {
			if d == nil || action(p, tc.pkg) != "" || !items(p.Unknown, tc.pkg) {
				t.Errorf("%s: unloaded on what is not known: %+v, actions %+v", tc.name, d, p.Actions)
				continue
			}
			var why string
			for _, i := range p.Unknown {
				if i.Package == tc.pkg {
					why = strings.Join(i.Where, "; ")
				}
			}
			if !strings.Contains(why, tc.because) {
				t.Errorf("%s: the plan says %q, want %q in it", tc.name, why, tc.because)
			}
			// It stays as it is: the build it has, the mode it has.
			if d.Mode != "enforce" || d.Tag != "1.0.0-b" {
				t.Errorf("%s: kept, but not as it was: %+v", tc.name, d)
			}
			if len(d.Targets) != 1 || d.Targets[0].ID != tc.target.ID {
				t.Errorf("%s: what it was loaded for is forgotten: %+v", tc.name, d.Targets)
			}
			continue
		}
		if d != nil || action(p, tc.pkg) != "unload" || items(p.Unknown, tc.pkg) {
			t.Errorf("%s: not unloaded: %+v, actions %+v, unknown %+v", tc.name, d, p.Actions, p.Unknown)
			continue
		}
		for _, a := range p.Actions {
			if a.Package == tc.pkg && !strings.Contains(a.Reason, tc.because) {
				t.Errorf("%s: unloaded because %q, want %q in it", tc.name, a.Reason, tc.because)
			}
		}
	}
}

// A package that stays for one container it does not know about keeps
// that container's build and its loader, beside what it knows.
func TestUnknownKeepsBuildAndLoader(t *testing.T) {
	pol := policy.Default()
	pol.Runtime = policy.On
	other := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	st := &State{Packages: map[string]*PackageState{
		"urllib3-chunk-line-length": managed(
			Target{Scope: other, ID: urllib3, Where: "urllib3 at other", Build: "1.0.0-u3old", Requires: "python-runtime", CVEs: []string{"CVE-U"}},
			Target{Scope: "host", ID: urllib3, Build: "1.0.0-u3deb", Requires: "python-runtime", CVEs: []string{"CVE-U"}}),
		"python-runtime": {Managed: true, Loader: true}}}
	inst := []Installed{ours("urllib3-chunk-line-length", "1.0.0-u3"), ours("python-runtime", "1.0.0-any")}
	in := input(pol, st, inst, Counters{}, false, time.Now())
	inv := read()
	inv.Scopes[other] = component.Scope{Gaps: []string{"container root not readable"}}
	in.Report = match.NewReport(inv, kernelResults(), componentResults())
	p := Make(in)
	d := find(p, "urllib3-chunk-line-length")
	if d == nil || d.Tag != "1.0.0-u3" || len(d.Targets) != 3 {
		t.Fatalf("build %+v", d)
	}
	if find(p, "python-runtime") == nil || action(p, "python-runtime") != "" || action(p, "urllib3-chunk-line-length") != "" ||
		!items(p.Unknown, "urllib3-chunk-line-length") {
		t.Errorf("actions %+v, unknown %+v", p.Actions, p.Unknown)
	}
	// With that container read to the end and urllib3 gone from all
	// three places, the package and then its loader go.
	in = input(pol, st, inst, Counters{}, false, time.Now())
	inv = read()
	inv.Scopes[other] = component.Scope{Complete: true}
	in.Report = match.NewReport(inv, kernelResults(), nil)
	p = Make(in)
	if action(p, "urllib3-chunk-line-length") != "unload" || action(p, "python-runtime") != "unload" {
		t.Errorf("actions %+v", p.Actions)
	}
}

// One package that fails does not hold back the state of the others.
func TestCommitPerPackage(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{}}
	now := time.Now()
	p := Make(input(policy.Default(), st, nil, Counters{}, true, now))
	Begin(st, p)
	if !st.Get("copy-fail").Installing || !st.Get("example-hardening").Installing {
		t.Fatal("what is about to be installed is not marked")
	}
	Commit(st, p, now, "boot-1", map[string]bool{"copy-fail": true})
	if s := st.Get("example-hardening"); !s.Managed || s.Installing || s.Mode != "audit" || s.Since.IsZero() || len(s.Targets) != 1 {
		t.Errorf("example-hardening reached its state and is not recorded: %+v", s)
	}
	if s := st.Get("copy-fail"); s.Managed || !s.Installing || s.Mode != "" {
		t.Errorf("copy-fail failed and is recorded as loaded: %+v", s)
	}
}

// Nothing can be decided: nothing is planned.
func TestFrozen(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{"gone": managed()}}
	in := input(policy.Default(), st, []Installed{ours("gone", "1.0.0-b")}, Counters{}, false, time.Now())
	in.Frozen = "the catalog is 45 days old"
	if p := Make(in); p.Frozen == "" || len(p.Actions) != 0 || len(p.Desired.Packages) != 0 {
		t.Errorf("%+v", p)
	}
}

// Audit is a build of its own: a package without one is not loaded under
// policy audit until the operator says enforce; a withdrawn build is
// replaced, and one that nothing replaces is unloaded.
func TestAuditBuildsAndWithdrawal(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{}}
	in := input(policy.Default(), st, nil, Counters{}, false, time.Now())
	rs := kernelResults()
	rs[4].Build.AuditTag, rs[4].Build.AuditDigest = "", ""
	in.Report = match.NewReport(read(), rs, nil)
	p := Make(in)
	if find(p, "example-hardening") != nil || !items(p.Pending, "example-hardening") {
		t.Errorf("a package without an audit build is loaded under audit: %+v", p.Pending)
	}
	st.Get("example-hardening").Enforce = true
	if d := find(Make(in), "example-hardening"); d == nil || d.Tag != "1.2.0-p2" || d.Mode != "enforce" {
		t.Errorf("approve --enforce: %+v", d)
	}

	// copy-fail installed at a build the signed index of 2.0.0 no longer lists.
	st = &State{Packages: map[string]*PackageState{"copy-fail": managed(Target{Scope: "host", ID: linux, Build: "2.0.0-old"})}}
	in = input(policy.Default(), st, []Installed{ours("copy-fail", "2.0.0-old")}, Counters{}, false, time.Now())
	p = Make(in)
	var a Action
	for _, x := range p.Actions {
		if x.Package == "copy-fail" {
			a = x
		}
	}
	if a.Action != ActReplace || a.From != "2.0.0-old" || a.To != "2.0.0-c0" || !a.Withdrawn || !strings.Contains(a.Reason, "withdrawn") {
		t.Errorf("withdrawn build: %+v", a)
	}
	// Held for what is not known, at a build that is withdrawn: unloaded.
	st = &State{Packages: map[string]*PackageState{"unknown-one": managed(Target{Scope: "host", ID: linux, Build: "1.0.0-old", CVEs: []string{"CVE-3"}})}}
	in = input(policy.Default(), st, []Installed{ours("unknown-one", "1.0.0-old")}, Counters{}, false, time.Now())
	if p := Make(in); action(p, "unknown-one") != ActUnload {
		t.Errorf("a withdrawn build is kept for what is not known: %+v", p.Actions)
	}
}

func TestDecisions(t *testing.T) {
	s := &State{Packages: map[string]*PackageState{}}
	none := s.Decisions()
	s.Get("example-hardening").Managed = true
	s.Get("example-hardening").Mode = "audit"
	if s.Decisions() != none {
		t.Error("a package the agent loaded counts as a decision of the operator")
	}
	s.Get("example-hardening").Enforce = true
	withEnforce := s.Decisions()
	if withEnforce == none {
		t.Error("an enforcement by hand is no decision")
	}
	s.Get("cve-2026-31431").Denied = true
	if d := s.Decisions(); d == withEnforce || d == none {
		t.Error("a denial is no decision")
	}
}

// Of the registry only signed documents are knowledge. An index that is
// not in the view (not fetched, expired, not readable) withdraws
// nothing, a version older than the one installed replaces nothing, and
// a newer major the policy does not take says nothing of the major
// installed. A signed index of the installed version that drops the
// build, and a signed entry point that drops the package, are
// knowledge.
func TestRegistryKnowledge(t *testing.T) {
	pol := policy.Default()
	pol.Runtime = policy.On
	kernel := Target{Scope: "host", ID: linux, Where: "host (kernel)", Build: "2.1.0-c0", CVEs: []string{"CVE-2026-31431"}}
	sshd := Target{Scope: "host", ID: "pkg:generic/openssh", Where: "sshd at host", Build: "1.1.0-b"}
	atWeb := Target{Scope: web, ID: "pkg:pypi/flask", Where: "flask at web", Build: "1.0.0-b", CVEs: []string{"CVE-F"}}
	listed := func(in *Input, also ...string) {
		in.Catalog.Listed = map[string]bool{}
		for _, p := range in.Catalog.Packages {
			in.Catalog.Listed[p.Name] = true
		}
		for _, n := range also {
			in.Catalog.Listed[n] = true
		}
	}
	for _, tc := range []struct {
		name, pkg, tag string
		target         Target
		change         func(in *Input)
		action         string // "": stays as installed
		because        string
	}{
		{"installed at a newer version than the view has: not replaced by an older one", "copy-fail", "2.1.0-c0",
			kernel, nil, "", "older than 2.1.0 installed"},
		{"the version installed withdrew the build: the older version replaces it", "copy-fail", "2.1.0-c0",
			kernel, func(in *Input) {
				p := in.Catalog.Find("copy-fail")
				p.Versions = append(p.Versions, match.Version{Version: "2.1.0", Builds: []match.Build{}})
			}, ActReplace, "withdrawn"},
		{"an older version without a build for it is no withdrawal", "sshole", "1.1.0-b", sshd, nil, "", "no build of version 1.0.0"},
		{"the version installed has no build for it any more", "sshole", "1.0.0-b",
			Target{Scope: "host", ID: "pkg:generic/openssh", Build: "1.0.0-b"}, nil, ActUnload, "no build for it any more"},
		{"a newer major the policy does not take, without a build for it", "sshole", "1.0.0-b",
			Target{Scope: "host", ID: "pkg:generic/openssh", Build: "1.0.0-b"}, func(in *Input) {
				rs := componentResults()
				rs[3].Version = "2.0.0"
				in.Report = match.NewReport(read(), kernelResults(), rs)
				in.Catalog.Find("sshole").Versions = append(in.Catalog.Find("sshole").Versions,
					match.Version{Version: "2.0.0", Builds: []match.Build{{Name: "x", Tag: "2.0.0-x", Mode: match.Enforce}}})
			}, "", "policy majors = ask does not take"},
		{"no index of the package is in the view", "gone", "1.0.0-b", atWeb, func(in *Input) {
			in.Catalog.Find("gone").Versions = nil
		}, "", "not a withdrawal"},
		{"every index the view has lists no build, the installed version's is not there", "gone", "1.1.0-b", atWeb, func(in *Input) {
			in.Catalog.Find("gone").Versions[0].Builds = []match.Build{}
		}, "", "not a withdrawal"},
		{"the signed entry point lists it and the view has none of its indexes", "not-in-catalog", "1.0.0-b", atWeb, func(in *Input) {
			listed(in, "not-in-catalog")
		}, "", "not a withdrawal"},
		{"the signed entry point no longer lists it", "not-in-catalog", "1.0.0-b", atWeb, func(in *Input) {
			listed(in)
		}, ActUnload, "no longer lists it"},
		{"what it was loaded for is not recorded, and the host was not read to the end", "gone", "1.0.0-b", Target{}, func(in *Input) {
			inv := read()
			inv.Scopes["host"] = component.Scope{Gaps: []string{"worker: timed out after 60s"}}
			in.Report = match.NewReport(inv, kernelResults(), componentResults())
		}, "", "not recorded"},
	} {
		st := &State{Packages: map[string]*PackageState{tc.pkg: managed(tc.target)}}
		if tc.target.ID == "" {
			st.Packages[tc.pkg].Targets = nil
		}
		in := input(pol, st, []Installed{ours(tc.pkg, tc.tag)}, Counters{}, false, time.Now())
		in.Catalog.Packages = append(in.Catalog.Packages, match.Package{Name: "sshole", Mitigates: []string{"CVE-X"},
			Versions: []match.Version{{Version: "1.0.0", Builds: []match.Build{{Name: "b", Tag: "1.0.0-b", Mode: match.Enforce}}}}})
		if tc.change != nil {
			tc.change(in)
		}
		p := Make(in)
		got, why := "", ""
		for _, a := range p.Actions {
			if a.Package == tc.pkg {
				got, why = a.Action, a.Reason
			}
		}
		for _, i := range p.Unknown {
			if i.Package == tc.pkg {
				why += " " + i.Reason + " " + strings.Join(i.Where, "; ")
			}
		}
		if got != tc.action || !strings.Contains(why, tc.because) {
			t.Errorf("%s: %q because %q, want %q because %q", tc.name, got, why, tc.action, tc.because)
			continue
		}
		if d := find(p, tc.pkg); tc.action == "" && (d == nil || d.Tag != tc.tag) {
			t.Errorf("%s: not kept as installed: %+v", tc.name, d)
		}
	}
}

// A loader newer than the one the view has stays: an older version
// replaces nothing.
func TestLoaderNotDowngraded(t *testing.T) {
	pol := policy.Default()
	pol.Runtime = policy.On
	st := &State{Packages: map[string]*PackageState{"python-runtime": {Managed: true, Loader: true}}}
	in := input(pol, st, []Installed{ours("python-runtime", "1.1.0-any")}, Counters{}, false, time.Now())
	p := Make(in)
	if find(p, "urllib3-chunk-line-length") == nil {
		t.Fatalf("nothing requires the loader: %+v", p.Desired)
	}
	if d := find(p, "python-runtime"); d == nil || d.Tag != "1.1.0-any" || action(p, "python-runtime") != "" {
		t.Errorf("the loader: %+v, actions %+v", d, p.Actions)
	}
}

// A support package (inventory-live) refuses nothing: it is shown as
// support, and waiting for approval it says so. The hardening key
// decides it as before.
func TestSupportPackage(t *testing.T) {
	live := match.Result{Package: "inventory-live", Version: "1.0.0", Category: CatSupport, Scope: "host", Target: linux,
		Component: "linux", Where: "host (kernel 7.0.0-44-generic)",
		Build: &match.BuildRef{Name: "ubuntu-24.04", Tag: "1.0.0-ubuntu-24.04", Digest: digestOf("1.0.0-ubuntu-24.04")}}
	cat := &match.Catalog{Packages: []match.Package{{Name: "inventory-live", Kind: match.KindSupport, Versions: []match.Version{{
		Version: "1.0.0", Builds: []match.Build{{Name: "ubuntu-24.04", Tag: "1.0.0-ubuntu-24.04", Digest: digestOf("1.0.0-ubuntu-24.04"),
			Mode: match.Enforce}}}}}}}
	plan := func(mode policy.Mode) *Plan {
		pol := policy.Default()
		pol.Hardening = mode
		return Make(&Input{Report: match.NewReport(read(), []match.Result{live}, nil), Catalog: cat, Policy: pol,
			State: &State{Packages: map[string]*PackageState{}}, Now: time.Now()})
	}
	p := plan(policy.Audit)
	if len(p.Pending) != 1 || find(p, "inventory-live") != nil {
		t.Fatalf("hardening = audit: pending %+v, desired %+v", p.Pending, p.Desired.Packages)
	}
	i := p.Pending[0]
	if i.Category != CatSupport || i.Short != "refuses nothing" || i.Run != "shirudo-agent approve --enforce inventory-live" ||
		!strings.Contains(i.Reason, "refuses nothing") || strings.Contains(i.Reason, "what enforce would refuse") {
		t.Errorf("pending: %+v", i)
	}
	if d := find(plan(policy.On), "inventory-live"); d == nil || d.Mode != match.Enforce {
		t.Errorf("hardening = on: %+v", d)
	}
	if p := plan(policy.Off); find(p, "inventory-live") != nil || len(p.Excluded) != 1 || p.Excluded[0].Reason != "policy hardening = off" {
		t.Errorf("hardening = off: %+v", p.Excluded)
	}
}
