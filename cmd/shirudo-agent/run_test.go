// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/registry/registrytest"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

// loop is a runner on the fixture with a registry that gives the
// fixture's documents, a clock, and no host to look at. The registry's
// own side, OCI and signatures, is internal/feed's and internal/registry's
// to test, against a registry.
type loop struct {
	*runner
	sh  *stub
	log *bytes.Buffer
	// mu guards requests, which the registry appends to: one "sync" per
	// time it is asked.
	mu       sync.Mutex
	requests []string
	// onRequest runs inside each request to the registry; down makes
	// the registry fail.
	onRequest func(path string)
	down      bool
	clock     time.Time
	scans     [][]string
}

func newLoop(t *testing.T) *loop {
	t.Helper()
	o := fixture(t)
	l := &loop{sh: &stub{}, log: &bytes.Buffer{}, clock: o.now()}
	full, err := feed.Load(o.view)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(o.view)
	o.now = func() time.Time { return l.clock }
	o.scan = func(_ context.Context, args ...string) error {
		l.scans = append(l.scans, args)
		// The inventory the scan would write: the fixture's.
		for i, a := range args {
			if a == "-o" {
				copyFile(t, e2e+"/sbom.json", args[i+1])
			}
		}
		return nil
	}
	l.runner = newRunner(o, l.sh, log.New(l.log, "", 0))
	l.source = func(pol policy.Policy) (*feed.Source, error) {
		ns, err := registry.ParseNamespace(pol.Registry)
		if err != nil {
			return nil, err
		}
		return &feed.Source{NS: ns, Interval: pol.Interval, Now: o.now, Jitter: func() float64 { return 0.5 },
			Fetch: func(ctx context.Context, v *feed.View) (bool, error) {
				l.mu.Lock()
				l.requests = append(l.requests, "sync")
				l.mu.Unlock()
				if l.onRequest != nil {
					l.onRequest("sync")
				}
				if l.down {
					return false, errors.New("502 Bad Gateway")
				}
				changed := v.Entry == nil
				v.Entry, v.Indexes, v.Records, v.Generation = full.Entry, full.Indexes, full.Records, full.Generation
				return changed, nil
			}}, nil
	}
	l.seenDigest = func(context.Context) string { return "" }
	l.listContainers = func() string { return "" }
	return l
}

func (l *loop) step(t *testing.T) (bool, error) {
	t.Helper()
	return l.runner.step(context.Background())
}

// asked are the requests the registry got since the last forget.
func (l *loop) asked() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.requests...)
}

func (l *loop) forget() {
	l.mu.Lock()
	l.requests = nil
	l.mu.Unlock()
}

func TestRunLoop(t *testing.T) {
	l := newLoop(t)
	ran, err := l.step(t)
	if !ran || err != nil || names(l.sh.installed) != loaded {
		t.Fatalf("the first pass: ran %v, %v, installed %q\n%s", ran, err, names(l.sh.installed), l.log)
	}
	if got := strings.Join(l.asked(), " "); got != "sync" {
		t.Errorf("the registry was asked for %q", got)
	}
	if !strings.Contains(l.log.String(), "run (new records)") && !strings.Contains(l.log.String(), "run (start)") {
		t.Errorf("log:\n%s", l.log)
	}
	// A look a minute later: nothing to do, and the registry is left alone.
	l.forget()
	l.clock = l.clock.Add(time.Minute)
	if ran, err = l.step(t); ran || err != nil || len(l.asked()) != 0 {
		t.Errorf("an idle look: ran %v, %v, requests %v", ran, err, l.asked())
	}
	// After the interval the registry is asked again and the timer runs.
	l.clock = l.clock.Add(time.Hour)
	if ran, err = l.step(t); !ran || err != nil || len(l.asked()) != 1 {
		t.Errorf("after the interval: ran %v, %v, requests %v", ran, err, l.asked())
	}
	// A container starts ten seconds after a pass. The floor holds the
	// pass back, and the reason is not lost: it runs once the minute is over.
	l.clock = l.clock.Add(10 * time.Second)
	l.listContainers = func() string { return "c1" }
	if ran, _ = l.step(t); ran {
		t.Fatal("a pass ten seconds after the last one")
	}
	l.clock = l.clock.Add(30 * time.Second)
	if ran, _ = l.step(t); ran {
		t.Fatal("a pass forty seconds after the last one")
	}
	l.log.Reset()
	l.clock = l.clock.Add(30 * time.Second)
	if ran, err = l.step(t); !ran || err != nil || !strings.Contains(l.log.String(), "run (containers changed)") {
		t.Errorf("the pass a container's start asked for did not run: %v %v\n%s", ran, err, l.log)
	}
	// What the operator asks for does not wait for the floor.
	l.clock = l.clock.Add(time.Second)
	if code := cmdDeny([]string{"--state", l.o.state, "--view", l.o.view, "exec-guard"}); code != 0 {
		t.Fatal("deny failed")
	}
	l.log.Reset()
	if ran, err = l.step(t); !ran || err != nil || names(l.sh.installed) != "cve-2024-14040" {
		t.Errorf("a denial: ran %v, %v, installed %q\n%s", ran, err, names(l.sh.installed), l.log)
	}
	// The live inventory is asked for only while its upatch is loaded.
	if last := strings.Join(l.scans[len(l.scans)-1], " "); strings.Contains(last, "--live") {
		t.Errorf("inventory %s without the inventory-live upatch", last)
	}
	l.seenDigest = func(context.Context) string { return "abc" }
	l.clock = l.clock.Add(2 * time.Minute)
	if ran, _ = l.step(t); !ran || !strings.Contains(strings.Join(l.scans[len(l.scans)-1], " "), "--live --shirudo") {
		t.Errorf("new executables seen: ran %v, inventory %v", ran, l.scans[len(l.scans)-1])
	}
}

// A container that starts has shirudo attach its waiting uprobes right
// away, without waiting for a pass; one that stops does not. A failed
// reconcile is logged once and changes nothing else.
func TestRunReconcile(t *testing.T) {
	l := newLoop(t)
	if _, err := l.step(t); err != nil {
		t.Fatal(err)
	}
	reconciles := func() int { return strings.Count(strings.Join(l.sh.calls, ","), "reconcile") }
	if n := reconciles(); n != 0 {
		t.Fatalf("reconcile without a container: %v", l.sh.calls)
	}
	l.clock = l.clock.Add(10 * time.Second)
	l.listContainers = func() string { return "c1" }
	if ran, _ := l.step(t); ran || reconciles() != 1 {
		t.Fatalf("a container started: ran %v, calls %v", ran, l.sh.calls)
	}
	l.listContainers = func() string { return "" }
	l.step(t)
	if reconciles() != 1 {
		t.Errorf("a container stopped: calls %v", l.sh.calls)
	}
	l.sh.reconcileErr = fmt.Errorf("shirudo upatch reconcile: exit status 2: unknown command")
	for _, c := range []string{"c2", "c2 c3"} {
		l.listContainers = func() string { return c }
		l.step(t)
	}
	if reconciles() != 3 || strings.Count(l.log.String(), "unknown command") != 1 {
		t.Errorf("a failing reconcile: calls %v\n%s", l.sh.calls, l.log)
	}
}

// A denial written while the loop is talking to the registry is still
// there when the loop has put away what it fetched.
func TestDenialDuringFetch(t *testing.T) {
	l := newLoop(t)
	if _, err := l.step(t); err != nil {
		t.Fatal(err)
	}
	denied := false
	l.onRequest = func(path string) {
		if !denied {
			denied = true
			if code := cmdDeny([]string{"--state", l.o.state, "--view", l.o.view, "cve-2024-14040"}); code != 0 {
				t.Error("deny failed")
			}
		}
	}
	l.clock = l.clock.Add(2 * time.Hour)
	if _, err := l.step(t); err != nil || !denied {
		t.Fatalf("%v, denied %v\n%s", err, denied, l.log)
	}
	st, err := apply.LoadState(l.o.state)
	if err != nil {
		t.Fatal(err)
	}
	if s := st.Packages["cve-2024-14040"]; s == nil || !s.Denied {
		t.Fatalf("the denial was written over: %+v", s)
	}
	if v, _ := feed.Load(l.o.view); v.NotBefore.IsZero() || v.Entry == nil {
		t.Errorf("what was fetched is not remembered: %+v", v)
	}
	// And the same look acts on it.
	if names(l.sh.installed) != "exec-guard" {
		t.Errorf("installed after the denial: %q\n%s", names(l.sh.installed), l.log)
	}
}

// With a policy that cannot be read, nothing is asked of any registry
// and nothing is decided: the defaults would name a registry the
// operator may have replaced.
func TestRunBrokenPolicy(t *testing.T) {
	l := newLoop(t)
	if err := os.WriteFile(l.o.policy, []byte("[registry]\nurl = \"https://mirror.example/ns\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ran, err := l.step(t)
	if ran || err == nil || len(l.asked()) != 0 || len(l.sh.calls) != 0 {
		t.Errorf("ran %v, %v, requests %v, shirudo %v", ran, err, l.asked(), l.sh.calls)
	}
}

// A pass that fails is a failed step, which `run --once` exits with,
// and it is tried again.
func TestRunFailedPass(t *testing.T) {
	l := newLoop(t)
	l.sh.fail = map[string]bool{"exec-guard": true}
	ran, err := l.step(t)
	if !ran || err == nil {
		t.Fatalf("ran %v, %v", ran, err)
	}
	l.sh.fail = nil
	l.clock = l.clock.Add(30 * time.Second)
	if ran, _ = l.step(t); ran {
		t.Error("retried within the minute")
	}
	l.log.Reset()
	l.clock = l.clock.Add(31 * time.Second)
	if ran, err = l.step(t); !ran || err != nil || !strings.Contains(l.log.String(), "run (retry)") {
		t.Errorf("the retry: ran %v, %v\n%s", ran, err, l.log)
	}
}

// A registry that is out of reach: the copy that is there decides, and
// the registry is asked again after a minute, not at every look.
func TestRunRegistryOutOfReach(t *testing.T) {
	l := newLoop(t)
	if _, err := l.step(t); err != nil {
		t.Fatal(err)
	}
	l.down = true
	l.forget()
	l.clock = l.clock.Add(2 * time.Hour)
	ran, err := l.step(t)
	if !ran || err != nil || names(l.sh.installed) != loaded || len(l.asked()) != 1 {
		t.Fatalf("ran %v, %v, installed %q, requests %v\n%s", ran, err, names(l.sh.installed), l.asked(), l.log)
	}
	l.clock = l.clock.Add(30 * time.Second)
	l.step(t)
	if len(l.asked()) != 1 {
		t.Errorf("asked again %s after a failure: %v", 30*time.Second, l.asked())
	}
	l.clock = l.clock.Add(31 * time.Second)
	l.step(t)
	if len(l.asked()) != 2 {
		t.Errorf("not asked again a minute after a failure: %v", l.asked())
	}
}

// A restart of the service asks the registry in its first pass, also
// within the interval of the last answer, and that pass runs.
func TestRunStartAsksRegistry(t *testing.T) {
	l := newLoop(t)
	if _, err := l.step(t); err != nil {
		t.Fatal(err)
	}
	if v, _ := feed.Load(l.o.view); !l.clock.Add(5 * time.Minute).Before(v.NotBefore) {
		t.Fatalf("the view's wait is not past the restart: %v", v.NotBefore)
	}
	l.forget()
	l.clock = l.clock.Add(5 * time.Minute)
	source := l.source
	l.runner = newRunner(l.o, l.sh, log.New(l.log, "", 0))
	l.source = source
	l.seenDigest = func(context.Context) string { return "" }
	l.listContainers = func() string { return "" }
	l.log.Reset()
	ran, err := l.step(t)
	if !ran || err != nil || len(l.asked()) != 1 || !strings.Contains(l.log.String(), "run (start)") {
		t.Fatalf("after a restart: ran %v, %v, requests %v\n%s", ran, err, l.asked(), l.log)
	}
	// The next look keeps to the wait.
	l.forget()
	l.clock = l.clock.Add(2 * time.Minute)
	if l.step(t); len(l.asked()) != 0 {
		t.Errorf("asked again within the interval: %v", l.asked())
	}
}

// A view that a crash left empty is fetched again and the pass runs; a
// damaged rollback state stops the fetching, says what to do once, and
// the passes go on from the view there is.
func TestRunDamagedView(t *testing.T) {
	l := newLoop(t)
	if _, err := l.step(t); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.o.view, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l.forget()
	l.clock = l.clock.Add(2 * time.Hour)
	ran, err := l.step(t)
	if !ran || err != nil || len(l.asked()) != 1 || names(l.sh.installed) != loaded {
		t.Fatalf("a damaged view: ran %v, %v, asked %v, installed %q\n%s", ran, err, l.asked(), names(l.sh.installed), l.log)
	}
	if err := os.WriteFile(feed.RollbackPath(l.o.view), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.forget()
	l.log.Reset()
	l.clock = l.clock.Add(2 * time.Hour)
	ran, err = l.step(t)
	if !ran || err != nil || len(l.asked()) != 0 || !strings.Contains(l.log.String(), "remove the file") {
		t.Fatalf("a damaged rollback state: ran %v, %v, asked %v\n%s", ran, err, l.asked(), l.log)
	}
	l.log.Reset()
	l.clock = l.clock.Add(2 * time.Hour)
	if l.step(t); strings.Contains(l.log.String(), "remove the file") {
		t.Errorf("said again:\n%s", l.log)
	}
}

// The whole way: run against a registry in the test's process, signed
// by a data key of the policy. What the registry does not sign (a tag
// list emptied, an index served under another tag) unloads nothing;
// the signed entry point that drops a package unloads it.
func TestRunAgainstRegistry(t *testing.T) {
	o := fixture(t)
	srv := registrytest.New(t, true)
	dir := filepath.Dir(o.state)
	signer, pemKey, err := sig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/keys.pem", pemKey, 0o644); err != nil {
		t.Fatal(err)
	}
	url := "oci://" + srv.Host + "/conformal"
	if err := os.WriteFile(o.policy, []byte("[registry]\nurl = \""+url+"\"\nkeys = \""+dir+"/keys.pem\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Remove(o.view)
	os.Remove(feed.RollbackPath(o.view))
	ns, _ := registry.ParseNamespace(url)
	client := &registry.Client{}
	ctx := context.Background()
	clock := time.Now().UTC().Truncate(time.Second)
	o.now = func() time.Time { return clock }
	cat := e2eCatalog(t)
	if err := feed.Publish(ctx, client, ns, cat, e2eRecords(t), nil, signer, 1, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	sh := &stub{}
	logs := &bytes.Buffer{}
	r := newRunner(o, sh, log.New(logs, "", 0))
	r.seenDigest = func(context.Context) string { return "" }
	r.listContainers = func() string { return "" }
	o.scan = func(_ context.Context, args ...string) error {
		for i, a := range args {
			if a == "-o" {
				copyFile(t, e2e+"/sbom.json", args[i+1])
			}
		}
		return nil
	}
	step := func(what string) {
		t.Helper()
		clock = clock.Add(2 * time.Hour)
		r.force = true
		logs.Reset()
		if _, err := r.step(ctx); err != nil {
			t.Fatalf("%s: %v\n%s", what, err, logs)
		}
	}
	step("first")
	// The fixture's distribution records are under their own ids, which
	// records build merges into the CVE's; the registry has the CVEs'
	// own: the kernel's need is not known, and exec-guard is loaded.
	const loaded = "exec-guard"
	if names(sh.installed) != loaded {
		t.Fatalf("installed %q\n%s", names(sh.installed), logs)
	}
	// Every tag list empty, and exec-guard's index of 2.0.1 served as
	// 2.1.0 as well: nothing is unloaded.
	srv.Hook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/tags/list") {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"tags":[]}`))
			return true
		}
		return false
	})
	repo, _ := client.Repo(ns.Ref("exec-guard"))
	d, _ := repo.Resolve(ctx, "2.0.1")
	repo.Tag(ctx, d, "2.1.0")
	step("empty tag lists")
	if names(sh.installed) != loaded || !strings.Contains(logs.String(), "names no release") {
		t.Errorf("empty tag lists: installed %q\n%s", names(sh.installed), logs)
	}
	srv.Hook(nil)
	step("an index under another tag")
	if names(sh.installed) != loaded || !strings.Contains(logs.String(), "exec-guard:2.1.0") {
		t.Errorf("an index under another tag: installed %q\n%s", names(sh.installed), logs)
	}
	// The signed entry point no longer lists exec-guard.
	fewer := *cat
	fewer.Packages = slices.DeleteFunc(slices.Clone(cat.Packages), func(p match.Package) bool { return p.Name == "exec-guard" })
	if err := feed.PublishEntry(ctx, client, ns, &fewer, signer, 2, clock, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	step("the entry point without exec-guard")
	if names(sh.installed) != "" || !strings.Contains(logs.String(), "exec-guard 2.0.1 (no longer offered): ok") {
		t.Errorf("dropped from the entry point: installed %q\n%s", names(sh.installed), logs)
	}
}

// run holds on a damaged state, says why once, and does not count the
// held passes as failures.
func TestRunStateDamaged(t *testing.T) {
	l := newLoop(t)
	if _, err := l.step(t); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.o.state, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := len(l.sh.calls)
	for i := 0; i < 3; i++ {
		l.log.Reset()
		l.clock = l.clock.Add(2 * time.Hour)
		ran, err := l.step(t)
		said := strings.Contains(l.log.String(), "shirudo-agent state reset")
		if !ran || err != nil || said != (i == 0) || len(l.sh.calls) != calls {
			t.Errorf("pass %d: ran %v, %v, said %v, shirudo %v\n%s", i, ran, err, said, l.sh.calls[calls:], l.log)
		}
	}
}
