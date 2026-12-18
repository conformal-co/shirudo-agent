// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/policy"
)

const e2e = "../../testdata/e2e"

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// fixture is a state directory with the inventory of testdata/e2e and a
// view of the registry as a sync leaves it with the catalog and the
// records of testdata/e2e, files only the test's user can write.
func fixture(t *testing.T) *options {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil { // whatever the umask
			t.Fatal(err)
		}
	}
	copyFile(t, e2e+"/sbom.json", dir+"/sbom.json")
	o := newOptions("test")
	o.sbom, o.view = dir+"/sbom.json", dir+"/registry.json"
	o.policy, o.state = dir+"/policy.toml", dir+"/state.json"
	o.now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	o.prefetch = func(context.Context, string, string, string) error { return nil }
	writeView(t, o, e2eCatalog(t), e2eRecords(t))
	return o
}

func e2eCatalog(t *testing.T) *match.Catalog {
	t.Helper()
	data, err := os.ReadFile(e2e + "/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var c match.Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	return &c
}

func e2eRecords(t *testing.T) [][]byte {
	t.Helper()
	names, _ := filepath.Glob(e2e + "/records/*.json")
	var out [][]byte
	for _, n := range names {
		data, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, data)
	}
	return out
}

func writeView(t *testing.T, o *options, cat *match.Catalog, recs [][]byte) {
	t.Helper()
	v, err := feed.ViewFrom(policy.DefaultRegistry, cat, recs, o.now(), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save(o.view); err != nil {
		t.Fatal(err)
	}
}

// stub is bpm: what is installed, and what it was asked.
type stub struct {
	installed []apply.Installed
	calls     []string
	// fail names packages whose install fails.
	fail map[string]bool
	// counters, and the error of reading them.
	counters    apply.Counters
	hasCounters bool
	countersErr error
	// reconcileErr is what upatch reconcile answers.
	reconcileErr error
}

func (s *stub) List(context.Context) ([]apply.Installed, error) {
	return slices.Clone(s.installed), nil
}
func (s *stub) Install(_ context.Context, ref string) error {
	s.calls = append(s.calls, "install "+ref)
	name, tag, _ := strings.Cut(ref[strings.LastIndex(ref, "/")+1:], ":")
	if s.fail[name] {
		return errors.New("load failed")
	}
	for _, i := range s.installed {
		if i.Name == name {
			return nil
		}
	}
	s.installed = append(s.installed, apply.Installed{Name: name, Version: tag, Source: apply.Direct})
	return nil
}
func (s *stub) Uninstall(_ context.Context, name string) error {
	s.calls = append(s.calls, "uninstall "+name)
	s.installed = slices.DeleteFunc(s.installed, func(i apply.Installed) bool { return i.Name == name })
	return nil
}
func (s *stub) Reconcile(context.Context) error {
	s.calls = append(s.calls, "reconcile")
	return s.reconcileErr
}
func (s *stub) Counters(context.Context, string, string) (apply.Counters, bool, error) {
	return s.counters, s.hasCounters, s.countersErr
}

func planText(t *testing.T, o *options) (*apply.Plan, string) {
	t.Helper()
	p, _, cat, err := o.decide(context.Background(), &stub{})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	printPlan(p, cat, &b, o.verbose)
	return p, b.String()
}

func stdout(t *testing.T, f func() int) (string, int) {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	code := f()
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	return string(out), code
}

// The fixture host: Ubuntu 24.04, kernel 6.8.0-149 without the BPF LSM,
// Ubuntu's python3-jwt, an sshd whose build no package knows.
func TestPlan(t *testing.T) {
	o := fixture(t)
	p, text := planText(t, o)
	t.Log("\n" + text)
	for _, want := range []string{
		// The kernel CVE: needed, and the build that needs no BPF LSM.
		"  CVE-2024-14040           example-kernel-bug  install 1.1.0\n",
		// Hardening goes in in audit: its audit build.
		"  exec-guard               hardening           install 2.0.1 audit\n",
		"  cve-2024-14040-lsm-only                      kernel: needed, no build (needs BPF LSM)\n",
		"  CVE-2026-123158          sshole              sshd 9.6p1: needed, no build\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the plan lacks %q", want)
		}
	}
	// --verbose says why, and which build.
	o.verbose = true
	_, text = planText(t, o)
	for _, want := range []string{
		"install 1.1.0-ubuntu-24.04-kprobe: enforce",
		"install 2.0.1-kprobe-audit: audit",
		"needed, no build for this setup: BPF LSM not active",
		"needed, no build for this sshd (build id ",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the verbose plan lacks %q:\n%s", want, text)
		}
	}
	// Ubuntu's backport: not needed, so not planned, not pending.
	if strings.Contains(text, "cve-2026-101917") {
		t.Error("the package Ubuntu's record clears is in the plan")
	}
	if len(p.Desired.Packages) != 2 || p.Desired.Packages[1].Mode != "audit" || p.Desired.Packages[0].Digest == "" {
		t.Errorf("desired state: %+v", p.Desired.Packages)
	}
}

// A package is denied, excluded and approved under its alias, and shown
// under its name with the alias.
func TestAliases(t *testing.T) {
	o := fixture(t)
	out, code := stdout(t, func() int { return cmdDeny([]string{"--state", o.state, "--view", o.view, "example-kernel-bug"}) })
	if code != 0 || out != "Denied CVE-2024-14040. The agent applies this within a minute.\n" {
		t.Fatalf("deny by alias: %d %q", code, out)
	}
	st, _ := apply.LoadState(o.state)
	if s := st.Packages["cve-2024-14040"]; s == nil || !s.Denied || st.Packages["example-kernel-bug"] != nil {
		t.Fatalf("the denial is not kept under the package's name: %+v", st.Packages)
	}
	_, text := planText(t, o)
	if !strings.Contains(text, "  CVE-2024-14040           example-kernel-bug  denied or excluded by policy\n") {
		t.Errorf("a package denied by its alias is planned:\n%s", text)
	}
	if out, code = stdout(t, func() int { return cmdApprove([]string{"--state", o.state, "--view", o.view, "cve-2024-14040"}) }); code != 0 ||
		out != "Approved CVE-2024-14040. The agent applies this within a minute.\n" {
		t.Fatalf("approve by name: %d %q", code, out)
	}
	if _, text = planText(t, o); !strings.Contains(text, "  CVE-2024-14040           example-kernel-bug  install 1.1.0\n") {
		t.Errorf("approved again, not planned:\n%s", text)
	}
	if err := os.WriteFile(o.policy, []byte("[auto]\nexclude = [\"example-kernel-bug\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, text = planText(t, o); !strings.Contains(text, "  CVE-2024-14040           example-kernel-bug  denied or excluded by policy\n") {
		t.Errorf("a package the policy excludes by its alias is planned:\n%s", text)
	}
	if _, code = stdout(t, func() int { return cmdApprove([]string{"--state", o.state, "--view", o.view, "no-such"}) }); code == 0 {
		t.Error("a name the catalog does not have was approved")
	}
}

func TestApplyOnce(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	var b bytes.Buffer
	if err := o.applyOnce(context.Background(), sh, false, &b); err != nil {
		t.Fatal(err, b.String())
	}
	want := "install oci://registry.conformal.co/conformal/cve-2024-14040:1.1.0-ubuntu-24.04-kprobe, " +
		"install oci://registry.conformal.co/conformal/exec-guard:2.0.1-kprobe-audit"
	if got := strings.Join(sh.calls, ", "); got != want {
		t.Errorf("bpm was asked for %q", got)
	}
	if !strings.Contains(b.String(), "\n  install exec-guard 2.0.1 (audit): ok\n") {
		t.Errorf("no journal line:\n%s", b.String())
	}
	st, _ := apply.LoadState(o.state)
	if s := st.Packages["exec-guard"]; s == nil || !s.Managed || s.Mode != "audit" || s.Tag != "2.0.1-kprobe-audit" {
		t.Errorf("state after apply: %+v", st.Packages)
	}
	// A dry run asks nothing.
	calls := len(sh.calls)
	if err := o.applyOnce(context.Background(), sh, true, &b); err != nil || len(sh.calls) != calls {
		t.Errorf("a dry run asked bpm for %q: %v", sh.calls[calls:], err)
	}
	// A second pass changes nothing.
	b.Reset()
	if err := o.applyOnce(context.Background(), sh, false, &b); err != nil || len(sh.calls) != calls {
		t.Errorf("a second pass asked bpm for %q: %v", sh.calls[calls:], err)
	}
	// A build the registry cannot give removes nothing and fails the pass.
	o.prefetch = func(context.Context, string, string, string) error { return errors.New("registry out of reach") }
	st, _ = apply.LoadState(o.state)
	st.Get("exec-guard").Enforce = true
	st.Save(o.state)
	if err := o.applyOnce(context.Background(), sh, false, &b); err == nil || len(sh.calls) != calls {
		t.Errorf("a build that could not be fetched: %v, %q", err, sh.calls[calls:])
	}
}

func TestReorder(t *testing.T) {
	o := newOptions("plan")
	o.fs.Bool("text", false, "")
	got := strings.Join(reorder(o.fs, []string{"sbom.json", "--text", "--view", "v.json", "--state=s.json"}), " ")
	if want := "--text --view v.json --state=s.json sbom.json"; got != want {
		t.Errorf("reorder = %q, want %q", got, want)
	}
}

func TestUpatchLoaded(t *testing.T) {
	list := []byte(`{"schema":1,"upatches":[{"name":"example-hardening","type":"load","loaded":true,"archived":true},` +
		`{"name":"inventory-live","type":"load","loaded":false,"archived":true}]}`)
	if !upatchLoaded(list, "example-hardening") {
		t.Error("a loaded upatch is not loaded")
	}
	if upatchLoaded(list, "inventory-live") || upatchLoaded(list, "other") || upatchLoaded([]byte("upatch list: no"), "example-hardening") {
		t.Error("an archived, an unknown or an unreadable upatch is loaded")
	}
}

func TestRetryAfter(t *testing.T) {
	for _, c := range []struct {
		failed   int
		interval time.Duration
		want     time.Duration
	}{
		{1, time.Hour, time.Minute},
		{2, time.Hour, 2 * time.Minute},
		{4, time.Hour, 8 * time.Minute},
		{5, time.Hour, 15 * time.Minute},
		{50, time.Hour, 15 * time.Minute},
		{4, 5 * time.Minute, 5 * time.Minute},
	} {
		if got := retryAfter(c.failed, c.interval); got != c.want {
			t.Errorf("retryAfter(%d, %v) = %v, want %v", c.failed, c.interval, got, c.want)
		}
	}
}

// A trailing slash in [registry] url names the namespace the view is of.
func TestRegistryTrailingSlash(t *testing.T) {
	o := fixture(t)
	if err := os.WriteFile(o.policy, []byte("[registry]\nurl = \""+policy.DefaultRegistry+"/\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, out := planText(t, o); p.Frozen != "" || len(p.Desired.Packages) == 0 {
		t.Errorf("frozen: %q\n%s", p.Frozen, out)
	}
}
