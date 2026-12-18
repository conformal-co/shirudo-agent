// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/feed"
)

// Missing knowledge never unloads and never enforces: the passes of
// the agent over the fixture host, with one thing not known at a time.

// sbom rewrites the fixture's inventory.
func sbom(t *testing.T, o *options, change func(doc map[string]any)) {
	t.Helper()
	b, err := os.ReadFile(e2e + "/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	change(doc)
	if b, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.sbom, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func props(c any) map[string]string {
	out := map[string]string{}
	list, _ := c.(map[string]any)["properties"].([]any)
	for _, p := range list {
		p := p.(map[string]any)
		out[p["name"].(string)] = p["value"].(string)
	}
	return out
}

func setProp(c any, name, value string) {
	m := c.(map[string]any)
	list, _ := m["properties"].([]any)
	for _, p := range list {
		if p := p.(map[string]any); p["name"] == name {
			p["value"] = value
			return
		}
	}
	m["properties"] = append(list, map[string]any{"name": name, "value": value})
}

func host(doc map[string]any) any { return doc["metadata"].(map[string]any)["component"] }

// drop removes the components keep says no to.
func drop(doc map[string]any, gone func(c map[string]any, p map[string]string) bool) {
	var kept []any
	for _, c := range doc["components"].([]any) {
		if !gone(c.(map[string]any), props(c)) {
			kept = append(kept, c)
		}
	}
	doc["components"] = kept
}

// pass is one pass, with the summary --verbose: what the tests ask is why.
func pass(t *testing.T, o *options, sh *stub) (string, error) {
	t.Helper()
	o.verbose = true
	var b bytes.Buffer
	err := o.applyOnce(context.Background(), sh, false, &b)
	return b.String(), err
}

func names(list []apply.Installed) string {
	var out []string
	for _, i := range list {
		out = append(out, i.Name)
	}
	return strings.Join(out, " ")
}

const loaded = "cve-2024-14040 exec-guard"

// desired is the desired state the last pass kept for reading.
func desired(t *testing.T, o *options) []apply.DesiredPackage {
	t.Helper()
	var d apply.Desired
	b, err := os.ReadFile(filepath.Join(filepath.Dir(o.state), "desired.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d.Packages
}

func modeOf(t *testing.T, o *options, name string) string {
	for _, d := range desired(t, o) {
		if d.Name == name {
			return d.Mode
		}
	}
	return ""
}

// An inventory whose worker was killed lists the host as not read and
// has no kernel. What was loaded for the kernel stays, as it was.
func TestInventoryGapUnloadsNothing(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	if _, err := pass(t, o, sh); err != nil || names(sh.installed) != loaded {
		t.Fatalf("first pass: %v, installed %q", err, names(sh.installed))
	}
	first := desired(t, o)
	for name, change := range map[string]func(doc map[string]any){
		"the worker was killed": func(doc map[string]any) {
			setProp(host(doc), "shirudo:complete", "no")
			setProp(host(doc), "shirudo:gap", "worker: timed out after 1m0s")
			doc["components"] = []any{}
		},
		"an inventory that says nothing about what it read": func(doc map[string]any) {
			drop(doc, func(c map[string]any, p map[string]string) bool { return true })
			h := host(doc).(map[string]any)
			h["properties"] = []any{}
		},
		"no kernel in an inventory that calls itself complete": func(doc map[string]any) {
			drop(doc, func(c map[string]any, p map[string]string) bool { return c["type"] == "operating-system" })
		},
	} {
		sbom(t, o, change)
		out, err := pass(t, o, sh)
		if err != nil || names(sh.installed) != loaded {
			t.Fatalf("%s: %v, installed %q\n%s", name, err, names(sh.installed), out)
		}
		if strings.Contains(out, "\n  remove ") || !strings.Contains(out, ", kept, may still be needed") {
			t.Errorf("%s: the plan does not say what it does not know:\n%s", name, out)
		}
		// The same builds and the same modes as before: nothing changes
		// for what is not known.
		is := desired(t, o)
		if len(is) != 2 || is[0].Tag != first[0].Tag || is[1].Tag != first[1].Tag || is[0].Mode != first[0].Mode || is[1].Mode != first[1].Mode {
			t.Errorf("%s: the desired state changed: %+v", name, is)
		}
	}
	if !strings.Contains(func() string {
		sbom(t, o, func(doc map[string]any) {
			setProp(host(doc), "shirudo:complete", "no")
			setProp(host(doc), "shirudo:gap", "worker: timed out after 1m0s")
			doc["components"] = []any{}
		})
		out, _ := pass(t, o, sh)
		return out
	}(), "host: worker: timed out after 1m0s") {
		t.Error("the plan does not name the scope that was not read, and why")
	}
	// The kernel is updated past the fix, in an inventory read to the
	// end: now the records say so, and the package goes. The hardening
	// package stays: it is wanted wherever its build holds.
	sbom(t, o, func(doc map[string]any) {
		for _, c := range doc["components"].([]any) {
			c := c.(map[string]any)
			if c["type"] == "operating-system" {
				c["purl"] = strings.Replace(c["purl"].(string), "6.8.0-149.149", "6.8.0-151.151", 1)
			}
		}
	})
	out, err := pass(t, o, sh)
	if err != nil || names(sh.installed) != "exec-guard" || !strings.Contains(out, "\n  remove cve-2024-14040 1.1.0 (fixed): ok\n") ||
		!strings.Contains(out, "fixed 6.8.0-151.151") {
		t.Errorf("fixed, and not unloaded: %v, installed %q\n%s", err, names(sh.installed), out)
	}
}

// One container's gap is that container's: what is loaded for it
// stays, and what a container that was read no longer has goes.
func TestContainerGap(t *testing.T) {
	o := fixture(t)
	if err := os.WriteFile(o.policy, []byte("[auto]\nruntime = \"on\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Two of the fixture's containers run an old pyjwt.
	var ids []string
	old := func(doc map[string]any) {
		ids = nil
		for _, c := range doc["components"].([]any) {
			c := c.(map[string]any)
			if p := props(c); c["name"] == "PyJWT" && p["shirudo:scope"] != "host" && len(ids) < 2 {
				c["version"] = "2.7.0"
				c["purl"] = "pkg:pypi/pyjwt@2.7.0"
				ids = append(ids, p["shirudo:scope"])
			}
		}
	}
	sbom(t, o, old)
	if len(ids) != 2 || ids[0] == ids[1] {
		t.Fatalf("the fixture has no two containers with PyJWT: %v", ids)
	}
	sh := &stub{}
	out, err := pass(t, o, sh)
	if err != nil || !strings.Contains(names(sh.installed), "cve-2026-101917") || !strings.Contains(names(sh.installed), "python-runtime") {
		t.Fatalf("first pass: %v, installed %q\n%s", err, names(sh.installed), out)
	}
	gone := func(scope string) func(c map[string]any, p map[string]string) bool {
		return func(c map[string]any, p map[string]string) bool {
			return c["name"] == "PyJWT" && p["shirudo:scope"] == scope
		}
	}
	// The first container ran out of its budget, and its pyjwt is not in
	// the inventory; the second was read and still has its own.
	sbom(t, o, func(doc map[string]any) {
		old(doc)
		drop(doc, gone(ids[0]))
		for _, c := range doc["components"].([]any) {
			if c := c.(map[string]any); c["type"] == "container" && props(c)["shirudo:container-id"] == ids[0] {
				setProp(c, "shirudo:complete", "no")
				setProp(c, "shirudo:gap", "time budget exhausted")
			}
		}
	})
	out, err = pass(t, o, sh)
	if err != nil || strings.Contains(out, "\n  remove ") || !strings.Contains(out, "time budget exhausted") {
		t.Fatalf("a container that was cut short: %v\n%s", err, out)
	}
	st, _ := apply.LoadState(o.state)
	if n := len(st.Packages["cve-2026-101917"].Targets); n != 2 {
		t.Errorf("%d targets remembered, want both containers", n)
	}
	// Both are gone from containers read to the end: the package and
	// its loader go.
	sbom(t, o, func(doc map[string]any) {
		drop(doc, gone(ids[0]))
		drop(doc, gone(ids[1]))
	})
	out, err = pass(t, o, sh)
	if err != nil || strings.Contains(names(sh.installed), "cve-2026-101917") || strings.Contains(names(sh.installed), "python-runtime") {
		t.Errorf("gone from containers that were read: %v, installed %q\n%s", err, names(sh.installed), out)
	}
}

// Records that are gone, too old or rolled back, and a vulnerability
// whose record lost the kernel's entry, unload nothing.
func TestRecordsNotKnown(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	if _, err := pass(t, o, sh); err != nil {
		t.Fatal(err)
	}
	// The record of the kernel CVE no longer names Ubuntu's kernel.
	all := e2eRecords(t)
	var fewer [][]byte
	for _, r := range all {
		if !strings.Contains(string(r), `"id": "UBUNTU-CVE-2024-14040"`) {
			fewer = append(fewer, r)
		}
	}
	if len(fewer) != len(all)-1 {
		t.Fatalf("%d of %d records", len(fewer), len(all))
	}
	writeView(t, o, e2eCatalog(t), fewer)
	out, err := pass(t, o, sh)
	if err != nil || names(sh.installed) != loaded || !strings.Contains(out, ", kept, may still be needed") {
		t.Fatalf("a record that lost its entry: %v, installed %q\n%s", err, names(sh.installed), out)
	}
	// No records at all.
	writeView(t, o, e2eCatalog(t), nil)
	if out, err = pass(t, o, sh); err != nil || names(sh.installed) != loaded || !strings.Contains(out, "no record of CVE-2024-14040") {
		t.Fatalf("no records: %v, installed %q\n%s", err, names(sh.installed), out)
	}
	// Nothing new is loaded on no records either: a host that never had
	// the package does not get it, and hardening needs no record.
	fresh := &stub{}
	other := fixture(t)
	writeView(t, other, e2eCatalog(t), nil)
	if _, err = pass(t, other, fresh); err != nil || names(fresh.installed) != "exec-guard" {
		t.Errorf("a new host without records: %v, installed %q", err, names(fresh.installed))
	}
}

// The registry's documents expire: an entry point past its expiry
// decides nothing, and a view of another registry than the policy's
// neither.
func TestExpired(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	if _, err := pass(t, o, sh); err != nil {
		t.Fatal(err)
	}
	day := o.now()
	o.now = func() time.Time { return day.Add(40 * 24 * time.Hour) }
	calls := len(sh.calls)
	out, err := pass(t, o, sh)
	if err == nil || !strings.Contains(err.Error(), "expired") || len(sh.calls) != calls ||
		!strings.Contains(out, "The registry data has expired. Retry: sudo systemctl restart shirudo-agent\n") || names(sh.installed) != loaded {
		t.Fatalf("an expired entry point: %v, shirudo asked %v\n%s", err, sh.calls[calls:], out)
	}
	o.now = func() time.Time { return day }
	os.WriteFile(o.policy, []byte("[registry]\nurl = \"oci://mirror.example/other\"\n"), 0o644)
	if _, err := pass(t, o, sh); err == nil || !strings.Contains(err.Error(), "the policy names oci://mirror.example/other") {
		t.Errorf("a view of another registry: %v", err)
	}
}

// The audit period ends in enforce only on counters that were read.
func TestCountersNotRead(t *testing.T) {
	o := fixture(t)
	sh := &stub{hasCounters: true}
	if _, err := pass(t, o, sh); err != nil {
		t.Fatal(err)
	}
	mode := func() string { return modeOf(t, o, "exec-guard") }
	if mode() != "audit" {
		t.Fatalf("hardening starts in %q", mode())
	}
	day := o.now()
	at := func(days int) { o.now = func() time.Time { return day.Add(time.Duration(days) * 24 * time.Hour) } }
	// The period is over and the counters cannot be read: a failed read
	// is not a read of zero.
	at(8)
	sh.countersErr = errors.New("shirudo upatch map exec-guard: exit status 1")
	out, err := pass(t, o, sh)
	if err != nil || mode() != "audit" || !strings.Contains(out, "could not be read") || strings.Contains(out, "no audit hits") {
		t.Fatalf("promoted on counters that could not be read: %v, mode %s\n%s", err, mode(), out)
	}
	// A package without an audit counter shows nothing either.
	sh.countersErr, sh.hasCounters = nil, false
	if out, err = pass(t, o, sh); err != nil || mode() != "audit" || !strings.Contains(out, "has no audit counter") {
		t.Fatalf("promoted without an audit counter: %v, mode %s\n%s", err, mode(), out)
	}
	// Read, and a hit: held.
	sh.hasCounters, sh.counters = true, apply.Counters{Audited: 3}
	if out, err = pass(t, o, sh); err != nil || mode() != "audit" || !strings.Contains(out, "3 audit hits") {
		t.Fatalf("promoted despite audit hits: %v, mode %s\n%s", err, mode(), out)
	}
	// The hits are in the state: they outlive a reboot's zeroed counter.
	st, _ := apply.LoadState(o.state)
	if s := st.Packages["exec-guard"]; s.Hits != 3 || s.Observed == 0 {
		t.Errorf("state: %+v", s)
	}
}

// One package that fails to load: the other is recorded as loaded, and
// the pass is a failed one.
func TestPartialApply(t *testing.T) {
	o := fixture(t)
	sh := &stub{fail: map[string]bool{"exec-guard": true}}
	out, err := pass(t, o, sh)
	if err == nil || !strings.Contains(out, "\n  install exec-guard 2.0.1 (audit): load failed\n") {
		t.Fatalf("a failed package: %v\n%s", err, out)
	}
	st, _ := apply.LoadState(o.state)
	if s := st.Packages["cve-2024-14040"]; s == nil || !s.Managed || len(s.Targets) != 1 {
		t.Errorf("the package that loaded is not recorded: %+v", s)
	}
	if s := st.Packages["exec-guard"]; s == nil || s.Managed || !s.Installing || s.Mode != "" {
		t.Errorf("the package that failed: %+v", s)
	}
	if st.LastError == "" {
		t.Error("the state does not say that the pass failed")
	}
	// The next pass loads it and starts its audit period then.
	sh.fail = nil
	if _, err := pass(t, o, sh); err != nil {
		t.Fatal(err)
	}
	st, _ = apply.LoadState(o.state)
	if s := st.Packages["exec-guard"]; !s.Managed || s.Installing || s.Mode != "audit" || s.Since.IsZero() {
		t.Errorf("after the retry: %+v", s)
	}
}

// What a container writes into its package's name and version is text,
// on the terminal and in the journal.
func TestContainerTextIsPrintedAsText(t *testing.T) {
	o := fixture(t)
	sbom(t, o, func(doc map[string]any) {
		for _, c := range doc["components"].([]any) {
			c := c.(map[string]any)
			if c["name"] == "sshd" {
				c["name"] = "sshd\x1b[2J"
				c["version"] = "9.6p1\n  shirudo apply: cve-2024-14040 install\r\x1b]0;owned\x07"
			}
			if c["type"] == "container" {
				c["name"] = "example/app:1\n=> 9 package(s) apply"
			}
		}
	})
	p, text := planText(t, o)
	js, _ := json.Marshal(p)
	for name, out := range map[string]string{"plan": text, "plan --json": string(js)} {
		if strings.ContainsAny(out, "\x1b\r\x07") || strings.Contains(out, "\n  shirudo apply: cve-2024-14040 install") ||
			strings.Contains(out, `\u001b`) || strings.Contains(out, `\n  shirudo apply`) {
			t.Errorf("%s carries a container's control characters:\n%q", name, out)
		}
	}
	if !strings.Contains(text, "sshd?[2J 9.6p1?  shirudo apply: cve-2024-14040 install??]0;owned?") {
		t.Errorf("the plan does not show the text as text:\n%s", text)
	}
	out, err := pass(t, o, &stub{})
	if err != nil || strings.ContainsAny(out, "\x1b\r\x07") {
		t.Errorf("apply: %v\n%q", err, out)
	}
	r, err := loadMatch(o.sbom, o.view)
	if err != nil || strings.ContainsAny(r.Text(), "\x1b\r\x07") || strings.Contains(r.Text(), "\n=> 9 package(s) apply") {
		t.Errorf("match: %v\n%q", err, r.Text())
	}
}

// The policy and the state decide what is loaded: a file that somebody
// else can write is not read.
func TestPolicyAndStateAreTheOperators(t *testing.T) {
	o := fixture(t)
	if err := os.WriteFile(o.policy, []byte("[auto]\ncve = \"on\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chmod(o.policy, 0o666)
	if _, _, _, err := o.decide(context.Background(), &stub{}); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("a world-writable policy: %v", err)
	}
	os.Chmod(o.policy, 0o644)
	if _, err := pass(t, o, &stub{}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(o.state); fi.Mode().Perm() != 0o600 {
		t.Errorf("the state has mode %o", fi.Mode().Perm())
	}
	os.Chmod(o.state, 0o666)
	if _, _, _, err := o.decide(context.Background(), &stub{}); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("a world-writable state: %v", err)
	}
}

// Of the registry only signed documents unload: indexes that expired
// while the entry point did not unload nothing; the signed entry point
// that no longer lists a package does.
func TestIndexesNotKnown(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	if _, err := pass(t, o, sh); err != nil || names(sh.installed) != loaded {
		t.Fatalf("%v, installed %q", err, names(sh.installed))
	}
	v, err := feed.Load(o.view)
	if err != nil {
		t.Fatal(err)
	}
	for _, idx := range v.Indexes {
		idx.Expires = o.now().Add(-time.Minute)
	}
	if err := v.Save(o.view); err != nil {
		t.Fatal(err)
	}
	out, err := pass(t, o, sh)
	if err != nil || names(sh.installed) != loaded || !strings.Contains(out, "not a withdrawal") {
		t.Fatalf("every index expired: %v, installed %q\n%s", err, names(sh.installed), out)
	}
	// The entry point, signed, lists exec-guard no more.
	writeView(t, o, e2eCatalog(t), e2eRecords(t))
	v, _ = feed.Load(o.view)
	v.Entry.Packages = slices.DeleteFunc(v.Entry.Packages, func(p feed.EntryPackage) bool { return p.Package == "exec-guard" })
	if err := v.Save(o.view); err != nil {
		t.Fatal(err)
	}
	out, err = pass(t, o, sh)
	if err != nil || names(sh.installed) != "cve-2024-14040" || !strings.Contains(out, "no longer lists it") {
		t.Errorf("the entry point dropped exec-guard: %v, installed %q\n%s", err, names(sh.installed), out)
	}
}

// The state holds the operator's denials and approvals: without it
// they are not known, and nothing is installed, replaced or uninstalled
// until the operator has looked. A damaged state is set aside; a missing
// one on a host where bpm lists packages installed by reference holds
// the same way. A new host starts.
func TestStateNotKnown(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	if _, err := pass(t, o, sh); err != nil || names(sh.installed) != loaded {
		t.Fatal(err, names(sh.installed))
	}
	// cve-2024-14040 denied, then a crash leaves the state empty.
	if err := apply.Update(o.state, func(st *apply.State) { st.Get("cve-2024-14040").Denied = true }); err != nil {
		t.Fatal(err)
	}
	if _, err := pass(t, o, sh); err != nil || names(sh.installed) != "exec-guard" {
		t.Fatalf("denied: %v, installed %q", err, names(sh.installed))
	}
	if err := os.WriteFile(o.state, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	calls := len(sh.calls)
	for i := 0; i < 2; i++ {
		out, err := pass(t, o, sh)
		if err == nil || !strings.Contains(out, "; nothing changes until it is reset.\nFix: sudo shirudo-agent state reset\n") ||
			!strings.Contains(out, "shirudo-agent state reset") || len(sh.calls) != calls {
			t.Fatalf("pass %d on a damaged state: %v, shirudo asked %v\n%s", i, err, sh.calls[calls:], out)
		}
	}
	if _, err := os.Stat(o.state + apply.DamagedSuffix); err != nil {
		t.Errorf("the damaged state is not set aside: %v", err)
	}
	if p, out := planText(t, o); p.Hold == "" || len(p.Actions) != 0 || !strings.Contains(out, "set aside") {
		t.Errorf("plan: %+v\n%s", p.Actions, out)
	}
	if err := apply.Update(o.state, func(*apply.State) {}); !errors.Is(err, apply.ErrStateDamaged) {
		t.Errorf("approve over a state set aside: %v", err)
	}
	// The operator resets it, and the agent goes on and leaves what it
	// had installed as installed ...
	if err := stateReset(o.state); err != nil {
		t.Fatal(err)
	}
	if err := stateReset(o.state); err == nil {
		t.Error("a state that can be read was reset")
	}
	// ... and makes the denial again, as the step says.
	if err := apply.Update(o.state, func(st *apply.State) { st.Get("cve-2024-14040").Denied = true }); err != nil {
		t.Fatal(err)
	}
	if out, err := pass(t, o, sh); err != nil || names(sh.installed) != "exec-guard" || !strings.Contains(out, "Installed by someone else, left alone: exec-guard\n") {
		t.Errorf("after the reset: %v, installed %q\n%s", err, names(sh.installed), out)
	}

	// No state at all, and bpm lists a package installed by reference.
	o = fixture(t)
	sh = &stub{installed: []apply.Installed{{Name: "exec-guard", Version: "2.0.1-kprobe-audit", Source: apply.Direct}}}
	if out, err := pass(t, o, sh); err == nil || !strings.Contains(out, "no state") || len(sh.calls) != 0 {
		t.Errorf("a lost state: %v, shirudo asked %v\n%s", err, sh.calls, out)
	}
	// A new host: no state, nothing installed by reference.
	o = fixture(t)
	sh = &stub{installed: []apply.Installed{{Name: "theirs", Version: "1.0.0", Source: "conformal"}}}
	if _, err := pass(t, o, sh); err != nil || !strings.Contains(names(sh.installed), "exec-guard") {
		t.Errorf("a new host: %v, installed %q", err, names(sh.installed))
	}
}

// passStub is a stub whose List is answered as a pass running beside
// the plan has it: the state saved (apply.Begin), then the package
// installed by reference.
type passStub struct {
	stub
	state string
}

func (s *passStub) List(ctx context.Context) ([]apply.Installed, error) {
	if err := (&apply.State{Packages: map[string]*apply.PackageState{}}).Save(s.state); err != nil {
		return nil, err
	}
	return []apply.Installed{{Name: "exec-guard", Version: "2.0.1-kprobe-audit", Source: apply.Direct}}, nil
}

// A plan made while the first pass installs (shirudo-setup shows one)
// does not take the pass's first package for one of a lost state.
func TestPlanBesideTheFirstPass(t *testing.T) {
	o := fixture(t)
	p, _, _, err := o.decide(context.Background(), &passStub{state: o.state})
	if err != nil {
		t.Fatal(err)
	}
	if p.Hold != "" {
		t.Errorf("a plan beside the first pass holds: %s", p.Hold)
	}
}
