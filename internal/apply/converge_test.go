// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/policy"
)

// bpm is upstream bpm as the agent sees it: a name is installed once,
// by reference, and an install of a name it has answers 0 and changes
// nothing.
type bpm struct {
	installed []Installed
	calls     []string
	fail      map[string]bool // refs whose install fails
}

func (b *bpm) List(context.Context) ([]Installed, error) { return slices.Clone(b.installed), nil }
func (b *bpm) Install(_ context.Context, ref string) error {
	b.calls = append(b.calls, "install "+ref)
	if b.fail[ref] {
		return errors.New("bpm install: the package's signature does not verify")
	}
	name, tag, _ := strings.Cut(ref[strings.LastIndex(ref, "/")+1:], ":")
	for _, i := range b.installed {
		if i.Name == name {
			return nil
		}
	}
	b.installed = append(b.installed, Installed{Name: name, Version: tag, Source: Direct})
	return nil
}
func (b *bpm) Uninstall(_ context.Context, name string) error {
	b.calls = append(b.calls, "uninstall "+name)
	b.installed = slices.DeleteFunc(b.installed, func(i Installed) bool { return i.Name == name })
	return nil
}
func (b *bpm) Counters(context.Context, string, string) (Counters, bool, error) {
	return Counters{}, false, nil
}
func (b *bpm) Reconcile(context.Context) error { return nil }

func converger(b *bpm, prefetch func(string) error) (*Converger, *[]string) {
	var lines []string
	return &Converger{Shirudo: b, Ref: func(pkg, tag string) string { return "oci://r/ns/" + pkg + ":" + tag },
		Prefetch: func(_ context.Context, pkg, tag, digest string) error {
			if prefetch != nil {
				return prefetch(pkg + ":" + tag)
			}
			return nil
		},
		Log: func(l string) { lines = append(lines, l) }}, &lines
}

func TestConverge(t *testing.T) {
	ctx := context.Background()
	b := &bpm{installed: []Installed{ours("old", "1.0.0-a"), ours("cf", "1.0.0-lsm-audit"), {Name: "theirs", Version: "2.0.0", Source: "conformal"}}}
	p := &Plan{Actions: []Action{
		{Package: "cf", Action: ActReplace, From: "1.0.0-lsm-audit", To: "1.0.0-lsm", Reason: "audit -> enforce"},
		{Package: "old", Action: ActUnload, From: "1.0.0-a"},
		{Package: "pyfix", Action: ActInstall, To: "1.0.0-py"},
		{Package: "python-runtime", Action: ActInstall, To: "1.3.0-any", Loader: true},
	}}
	c, lines := converger(b, nil)
	_, failed := c.Run(ctx, p)
	if len(failed) != 0 {
		t.Fatalf("failed %v: %v", failed, *lines)
	}
	want := []string{"install oci://r/ns/python-runtime:1.3.0-any", "uninstall cf", "install oci://r/ns/cf:1.0.0-lsm",
		"install oci://r/ns/pyfix:1.0.0-py", "uninstall old"}
	if !slices.Equal(b.calls, want) {
		t.Errorf("calls %v\nwant %v", b.calls, want)
	}
	if len(*lines) != 4 || (*lines)[1] != "replace cf 1.0.0 (audit -> enforce): ok" {
		t.Errorf("journal: %q", *lines)
	}
	if !slices.ContainsFunc(b.installed, func(i Installed) bool { return i.Name == "theirs" }) {
		t.Error("what the agent did not install was touched")
	}
}

// A build that cannot be fetched removes nothing; one that does not
// load puts back what it replaced, unless that was withdrawn.
func TestConvergeFailures(t *testing.T) {
	ctx := context.Background()
	b := &bpm{installed: []Installed{ours("cf", "1.0.0-a")}}
	c, lines := converger(b, func(ref string) error { return errors.New("registry out of reach") })
	_, failed := c.Run(ctx, &Plan{Actions: []Action{{Package: "cf", Action: ActReplace, From: "1.0.0-a", To: "1.1.0-a"}}})
	if !failed["cf"] || len(b.calls) != 0 || !strings.Contains((*lines)[0], "not fetched, nothing changed") {
		t.Errorf("prefetch failure: %v %v %q", failed, b.calls, *lines)
	}

	b = &bpm{installed: []Installed{ours("cf", "1.0.0-a")}, fail: map[string]bool{"oci://r/ns/cf:1.1.0-a": true}}
	c, lines = converger(b, nil)
	_, failed = c.Run(ctx, &Plan{Actions: []Action{{Package: "cf", Action: ActReplace, From: "1.0.0-a", To: "1.1.0-a"}}})
	if !failed["cf"] || len(b.installed) != 1 || b.installed[0].Version != "1.0.0-a" || (*lines)[0] != "upgrade cf 1.0.0 -> 1.1.0: bpm install: the package's signature does not verify; 1.0.0 is back" {
		t.Errorf("restore: %v %+v %q", failed, b.installed, *lines)
	}

	b = &bpm{installed: []Installed{ours("cf", "1.0.0-a")}, fail: map[string]bool{"oci://r/ns/cf:1.1.0-a": true}}
	c, _ = converger(b, nil)
	_, failed = c.Run(ctx, &Plan{Actions: []Action{{Package: "cf", Action: ActReplace, From: "1.0.0-a", To: "1.1.0-a", Withdrawn: true}}})
	if !failed["cf"] || len(b.installed) != 0 {
		t.Errorf("a withdrawn build was put back: %+v", b.installed)
	}

	// bpm answers 0 for a name it has, whatever the build: the install
	// is checked in the list.
	b = &bpm{installed: []Installed{{Name: "cf", Version: "0.9.0", Source: "conformal"}}}
	c, lines = converger(b, nil)
	if _, failed = c.Run(ctx, &Plan{Actions: []Action{{Package: "cf", Action: ActInstall, To: "1.0.0-a"}}}); !failed["cf"] ||
		!strings.Contains((*lines)[0], "not 1.0.0-a") {
		t.Errorf("an install bpm did not do is taken: %q", *lines)
	}
}

// A second pass over what the first made changes nothing.
func TestConvergeIdempotent(t *testing.T) {
	st := &State{Packages: map[string]*PackageState{}}
	b := &bpm{}
	in := input(policy0(), st, nil, Counters{}, false, timeNow())
	p := Make(in)
	c, _ := converger(b, nil)
	_, failed := c.Run(context.Background(), p)
	Commit(st, p, timeNow(), "boot-1", failed)
	if len(b.installed) == 0 {
		t.Fatal("nothing installed")
	}
	in = input(policy0(), st, b.installed, Counters{}, false, timeNow())
	if p := Make(in); len(p.Actions) != 0 {
		t.Errorf("the second pass changes %+v", p.Actions)
	}
}

func policy0() policy.Policy { return policy.Default() }
func timeNow() time.Time     { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }

// Once ctx is done no change begins; one that has begun (a replace's
// install after its uninstall, the check of bpm's list) runs to its end.
func TestConvergeStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := &bpm{installed: []Installed{ours("cf", "1.0.0-a")}}
	c, lines := converger(b, nil)
	// The uninstall of the replace is where the agent is told to stop.
	stopping := &stopAfterUninstall{bpm: b, cancel: cancel}
	c.Shirudo = stopping
	_, failed := c.Run(ctx, &Plan{Actions: []Action{
		{Package: "cf", Action: ActReplace, From: "1.0.0-a", To: "1.1.0-a"},
		{Package: "pyfix", Action: ActInstall, To: "1.0.0-py"},
	}})
	if failed["cf"] || !failed["pyfix"] || len(*lines) != 1 {
		t.Errorf("failed %v, journal %q", failed, *lines)
	}
	want := []string{"uninstall cf", "install oci://r/ns/cf:1.1.0-a"}
	if !slices.Equal(b.calls, want) {
		t.Errorf("calls %v, want %v", b.calls, want)
	}
	if len(b.installed) != 1 || b.installed[0].Version != "1.1.0-a" {
		t.Errorf("installed %+v", b.installed)
	}
}

// stopAfterUninstall is bpm whose uninstall is when the agent is told
// to stop, and whose list fails once that is so, as a command run under
// a cancelled ctx would.
type stopAfterUninstall struct {
	*bpm
	cancel func()
}

func (s *stopAfterUninstall) Uninstall(ctx context.Context, name string) error {
	err := s.bpm.Uninstall(ctx, name)
	s.cancel()
	return err
}

func (s *stopAfterUninstall) List(ctx context.Context) ([]Installed, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return s.bpm.List(ctx)
}
