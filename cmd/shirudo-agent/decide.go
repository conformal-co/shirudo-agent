// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/collect"
	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/printable"
	"github.com/conformal-co/shirudo-agent/internal/registry"
)

func init() {
	commands["plan"] = command{cmdPlan, "print the desired state and what it changes"}
	commands["apply"] = command{cmdApply, "plan, then converge shirudo to it once (bpm install, uninstall)"}
}

// options every deciding command takes.
type options struct {
	sbom, view, policy, state, shirudo string
	inventory                          bool
	// live has the inventory read what the inventory-live upatch saw.
	live bool
	// now is the clock and scan the inventory command; the tests set them.
	now  func() time.Time
	scan func(ctx context.Context, args ...string) error
	// prefetch fetches a build before anything is removed for it; nil:
	// from the policy's registry.
	prefetch func(ctx context.Context, pkg, tag, digest string) error
	fs       *flag.FlagSet
	// holding is set while the passes hold for want of the state and
	// have said why; quietHold (run) says it once.
	holding, quietHold bool
}

// heldError: the pass changed nothing for want of the state.
type heldError struct{ why string }

func (e *heldError) Error() string { return "nothing is changed: " + e.why }

func newOptions(name string) *options {
	o := &options{fs: flag.NewFlagSet(name, flag.ContinueOnError), now: time.Now, scan: runSelf}
	o.fs.StringVar(&o.sbom, "sbom", defaultSBOMPath, "the SBOM of `shirudo-agent inventory`")
	o.fs.StringVar(&o.view, "view", defaultViewPath, "what was last fetched and verified of the registry")
	o.fs.StringVar(&o.policy, "policy", defaultPolicyPath, "the policy file")
	o.fs.StringVar(&o.state, "state", defaultStatePath, "the agent's state file")
	o.fs.StringVar(&o.shirudo, "shirudo", "", "the shirudo binary (default: beside shirudo-agent, or in the system's directories)")
	o.fs.BoolVar(&o.inventory, "inventory", false, "take a new inventory before deciding")
	return o
}

func (o *options) parse(args []string) error {
	if err := o.fs.Parse(reorder(o.fs, args)); err != nil {
		return err
	}
	if o.fs.NArg() == 1 {
		o.sbom = o.fs.Arg(0)
	} else if o.fs.NArg() > 1 {
		return errors.New("one SBOM at most")
	}
	o.shirudo = findShirudo(o.shirudo)
	return nil
}

// findShirudo is the shirudo binary by an absolute path. The agent
// runs as root, so a name is not looked up in whatever PATH it was
// started with: shirudo is the one installed beside the agent, or else
// the one in the system's directories.
func findShirudo(given string) string {
	if strings.Contains(given, "/") {
		return given
	}
	name := "shirudo"
	if given != "" {
		name = given
	}
	var dirs []string
	if self, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(self))
	}
	dirs = append(dirs, "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p
		}
	}
	return filepath.Join("/usr/local/bin", name)
}

// inventoryTimeout bounds the inventory command: its worker has a
// minute, the root side reads /proc before it.
const inventoryTimeout = 5 * time.Minute

// runSelf runs a command of this binary.
func runSelf(ctx context.Context, args ...string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// takeInventory runs `shirudo-agent inventory`, when the command asked
// for a new one, and replaces the SBOM. It runs before the state is
// locked: an approval does not wait for the scan.
func (o *options) takeInventory(ctx context.Context) error {
	if !o.inventory {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, inventoryTimeout)
	defer cancel()
	tmp := o.sbom + ".new"
	args := []string{"inventory", "--no-hash", "-o", tmp}
	if files := o.appFiles(); len(files) > 0 {
		list := filepath.Join(filepath.Dir(o.state), "files.txt")
		if err := feed.WriteFile(list, []byte(strings.Join(files, "\n")+"\n")); err != nil {
			return fmt.Errorf("inventory: the files to hash: %w", err)
		}
		args = append(args, "--files", list)
	}
	if o.live {
		args = append(args, "--live", "--shirudo", o.shirudo, "--state-dir", filepath.Dir(o.state))
	}
	if err := o.scan(ctx, args...); err != nil {
		os.Remove(tmp)
		if ctx.Err() != nil {
			return fmt.Errorf("inventory: not done after %s", inventoryTimeout)
		}
		return fmt.Errorf("inventory: %w", err)
	}
	return os.Rename(tmp, o.sbom)
}

// decide makes the plan: SBOM, the registry's view, policy, installed
// packages, state.
func (o *options) decide(ctx context.Context, sh apply.Shirudo) (*apply.Plan, *apply.State, *match.Catalog, error) {
	pol, err := policy.Load(o.policy)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("policy %s: %w", o.policy, err)
	}
	// What bpm lists is read before the state: a pass saves the state
	// before it installs (apply.Begin), so a package the list shows was
	// either in the state already or is not the agent's. Read the other
	// way round, a plan made while the first pass installs (shirudo-setup
	// shows one) finds no state and the pass's first package, and holds.
	installed, err := sh.List(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	st, stateErr := apply.LoadState(o.state)
	switch {
	case errors.Is(stateErr, apply.ErrStateDamaged):
		st = &apply.State{Packages: map[string]*apply.PackageState{}}
	case stateErr != nil:
		return nil, nil, nil, fmt.Errorf("state %s: %w", o.state, stateErr)
	}
	view, err := o.loadView()
	if err != nil {
		return nil, nil, nil, err
	}
	now := o.now()
	cat, frozen, skipped := view.Catalog(runtime.GOARCH, now)
	if view.From != "" && view.From != pol.Registry {
		frozen = fmt.Sprintf("what was fetched is of %s, and the policy names %s: shirudo-agent run fetches it", view.From, pol.Registry)
	}
	for _, s := range skipped {
		fmt.Fprintf(os.Stderr, "shirudo-agent: left out of the catalog: %s\n", printable.Text(s))
	}
	recs := view.RecordSet(now)
	data, err := os.ReadFile(o.sbom)
	if err != nil {
		return nil, nil, nil, err
	}
	inv, err := component.ReadCycloneDX(data)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%s: %w", o.sbom, err)
	}
	in := &apply.Input{Report: match.Match(inv, cat, recs), Catalog: cat, Policy: pol, Installed: installed, State: st,
		Now: now, Boot: apply.BootID(), By: "shirudo-agent " + Version, Frozen: frozen,
		Hold:     apply.Holds(o.state, st, stateErr, installed),
		Counters: func(pkg, tag string) (apply.Counters, bool, error) { return sh.Counters(ctx, pkg, tag) }}
	return apply.Make(in), st, cat, nil
}

// appFiles are the application files the inventory hashes: those the
// registry's builds bind to by content, and those packages the agent
// loaded were loaded for, so that a file is read again for as long as
// something is loaded for it, whether or not its index is still in the
// view.
func (o *options) appFiles() []string {
	seen := map[string]bool{}
	var out []string
	add := func(id component.PURL) {
		if p, ok := component.FilePath(id); ok && !seen[p] && len(out) < collect.MaxAppFiles {
			seen[p] = true
			out = append(out, p)
		}
	}
	if st, err := apply.LoadState(o.state); err == nil {
		for _, ps := range st.Packages {
			for _, t := range ps.Targets {
				if id, err := component.ParsePURL(t.ID); err == nil {
					add(id)
				}
			}
		}
	}
	if view, err := feed.LoadView(o.view); err == nil {
		cat, _, _ := view.Catalog(runtime.GOARCH, o.now())
		for _, p := range cat.Packages {
			for _, v := range p.Versions {
				for _, b := range v.Builds {
					if _, ok := b.BindsTo.Properties[component.FileSHA256]; ok {
						add(b.BindsTo.PURL)
					}
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// loadView is what was last fetched and verified of the registry.
func (o *options) loadView() (*feed.View, error) {
	view, err := feed.LoadView(o.view)
	if err != nil {
		return nil, fmt.Errorf("registry view: %w", err)
	}
	if view.Rebuilt != "" {
		fmt.Fprintf(os.Stderr, "shirudo-agent: %s\n", printable.Text(view.Rebuilt))
	}
	return view, nil
}

// printPlan prints the plan; a package is shown under its name with
// its alias, "cve-... (alias)".
func printPlan(p *apply.Plan, cat *match.Catalog, w io.Writer) {
	w = printable.Writer(w)
	if p.Frozen != "" {
		fmt.Fprintf(w, "Nothing is decided and nothing is changed: %s.\n", p.Frozen)
		return
	}
	if p.Hold != "" {
		fmt.Fprintf(w, "Nothing is changed, and what is loaded stays: %s.\n", p.Hold)
		return
	}
	fmt.Fprintln(w, "Desired state:")
	for _, d := range p.Desired.Packages {
		mode := ""
		if d.Mode != "" {
			mode = " (" + d.Mode + ")"
		}
		why := ""
		if d.Why != "" {
			why = ": " + d.Why
		}
		fmt.Fprintf(w, "  %s %s%s%s\n", cat.Display(d.Name), d.Tag, mode, why)
	}
	if len(p.Desired.Packages) == 0 {
		fmt.Fprintln(w, "  nothing")
	}
	fmt.Fprintln(w, "Changes:")
	for _, a := range p.Actions {
		why := ""
		if a.Reason != "" {
			why = ": " + a.Reason
		}
		fmt.Fprintf(w, "  %-7s %s %s%s%s%s\n", a.Action, cat.Display(a.Package), a.From, arrow(a.From, a.To), a.To, why)
	}
	if len(p.Actions) == 0 {
		fmt.Fprintln(w, "  none")
	}
	section := func(title string, items []apply.Item) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintln(w, title)
		for _, i := range items {
			fmt.Fprintf(w, "  %s [%s]: %s\n", cat.Display(i.Package), i.Category, i.Reason)
			for _, where := range i.Where {
				fmt.Fprintf(w, "      %s\n", where)
			}
		}
	}
	section("Promoted to enforce:", p.Promotions)
	section("Held in audit:", p.Held)
	section("Not known, so left as it is:", p.Unknown)
	if len(p.Incomplete) > 0 {
		fmt.Fprintln(w, "Not read to the end by the inventory:")
		for _, g := range p.Incomplete {
			what := "nothing is unloaded for what is not seen there"
			if g.Running {
				what = "what runs there was read"
			}
			fmt.Fprintf(w, "  %s: %s (%s)\n", g.Where, strings.Join(g.Gaps, "; "), what)
		}
	}
	section("Waiting for approval:", p.Pending)
	section("Not loaded:", p.Excluded)
	if len(p.Kept) > 0 {
		kept := make([]string, len(p.Kept))
		for i, k := range p.Kept {
			kept[i] = cat.Display(k)
		}
		fmt.Fprintf(w, "Left as installed (not the agent's): %s\n", strings.Join(kept, ", "))
	}
}

func arrow(from, to string) string {
	if from != "" && to != "" {
		return " -> "
	}
	return ""
}

func cmdPlan(args []string) int {
	o := newOptions("plan")
	asJSON := o.fs.Bool("json", false, "print the plan as JSON")
	textOnly := o.fs.Bool("text", false, "print the summary alone, without the desired state's JSON")
	if err := o.parse(args); err != nil {
		return 2
	}
	err := o.takeInventory(context.Background())
	var p *apply.Plan
	var cat *match.Catalog
	if err == nil {
		p, _, cat, err = o.decide(context.Background(), shirudoExec(o))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent plan:", printable.Text(err.Error()))
		return 1
	}
	if *asJSON {
		if err := writeJSON("-", p); err != nil {
			return 1
		}
		return 0
	}
	if !*textOnly {
		desired, err := p.Desired.JSON()
		if err != nil {
			fmt.Fprintln(os.Stderr, "shirudo-agent plan:", err)
			return 1
		}
		os.Stdout.Write(desired)
	}
	printPlan(p, cat, os.Stdout)
	return 0
}

// applyOnce plans and converges shirudo to the plan. It holds the
// state's lock from before the state is read until it is written, so an
// approval or a denial is either seen by the pass or written after it,
// never lost.
func (o *options) applyOnce(ctx context.Context, sh apply.Shirudo, dryRun bool, w io.Writer) error {
	w = printable.Writer(w)
	if err := o.takeInventory(ctx); err != nil {
		return err
	}
	if !dryRun {
		unlock, err := apply.Lock(o.state)
		if err != nil {
			return err
		}
		defer unlock()
	}
	p, st, cat, err := o.decide(ctx, sh)
	if err != nil {
		return err
	}
	if p.Hold != "" {
		// A damaged state is set aside, so that it is kept as it was
		// for the operator to look at; nothing else is written.
		if _, err := apply.LoadState(o.state); !dryRun && errors.Is(err, apply.ErrStateDamaged) {
			if err := os.Rename(o.state, o.state+apply.DamagedSuffix); err != nil {
				return err
			}
		}
		if !o.holding {
			printPlan(p, cat, w)
		}
		o.holding = o.quietHold
		return &heldError{p.Hold}
	}
	o.holding = false
	printPlan(p, cat, w)
	if p.Frozen != "" {
		if dryRun {
			return nil
		}
		return errors.New("nothing is changed: " + p.Frozen)
	}
	if dryRun {
		return nil
	}
	pol, err := policy.Load(o.policy)
	if err != nil {
		return err
	}
	ns, err := registry.ParseNamespace(pol.Registry)
	if err != nil {
		return err
	}
	desired, err := p.Desired.JSON()
	if err != nil {
		return err
	}
	if err := feed.WriteFile(filepath.Join(filepath.Dir(o.state), "desired.json"), desired); err != nil {
		fmt.Fprintf(w, "  the desired state is not kept for reading: %v\n", err)
	}
	// What is about to be installed is the agent's from here on, also
	// when this pass does not live to record that it was.
	apply.Begin(st, p)
	if err := st.Save(o.state); err != nil {
		return fmt.Errorf("state %s: %w", o.state, err)
	}
	prefetch := o.prefetch
	if prefetch == nil {
		prefetch = func(ctx context.Context, pkg, tag, digest string) error {
			if digest == "" {
				return fmt.Errorf("%s:%s: no signed index names its digest", pkg, tag)
			}
			client, err := registryClient(pol)
			if err != nil {
				return err
			}
			return registry.Prefetch(ctx, client, ns.Ref(pkg), tag, digest)
		}
	}
	c := &apply.Converger{Shirudo: sh, Prefetch: prefetch,
		Ref: func(pkg, tag string) string { return "oci://" + ns.Ref(pkg) + ":" + tag },
		Log: func(line string) { fmt.Fprintln(w, "  "+line) }}
	_, failed := c.Run(ctx, p)
	apply.Commit(st, p, o.now(), apply.BootID(), failed)
	st.LastError = ""
	if len(failed) > 0 {
		names := make([]string, 0, len(failed))
		for n := range failed {
			names = append(names, n)
		}
		sort.Strings(names)
		st.LastError = "not every package reached its state: " + strings.Join(names, ", ")
	}
	if err := st.Save(o.state); err != nil {
		return fmt.Errorf("state %s: %w", o.state, err)
	}
	if st.LastError != "" {
		return errors.New(st.LastError)
	}
	return nil
}

func cmdApply(args []string) int {
	o := newOptions("apply")
	dry := o.fs.Bool("dry-run", false, "print the plan, change nothing")
	if err := o.parse(args); err != nil {
		return 2
	}
	if err := o.applyOnce(context.Background(), shirudoExec(o), *dry, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent apply:", printable.Text(err.Error()))
		return 1
	}
	return 0
}
