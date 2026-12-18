// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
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
	commands["plan"] = command{cmdPlan, "show what is loaded, what changes and what needs approval"}
	commands["apply"] = command{cmdApply, "plan, then make the changes once"}
}

// options every deciding command takes.
type options struct {
	sbom, view, policy, state, shirudo string
	inventory                          bool
	// verbose has the summary say why, where and which build.
	verbose bool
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
	// have said why; quietHold (run) says it once, and says a summary
	// only when it is not the one said last (said).
	holding, quietHold bool
	said               string
}

// heldError: the pass changed nothing for want of the state.
type heldError struct{ why string }

func (e *heldError) Error() string { return "nothing is changed: " + e.why }

// saidError is an error the summary has said already.
type saidError struct{ error }

func (e *saidError) Unwrap() error { return e.error }

// said is whether the summary said err already.
func said(err error) bool {
	var h *heldError
	var s *saidError
	return errors.As(err, &h) || errors.As(err, &s)
}

func newOptions(name string) *options {
	o := &options{fs: flag.NewFlagSet(name, flag.ContinueOnError), now: time.Now, scan: runSelf}
	o.fs.StringVar(&o.sbom, "sbom", defaultSBOMPath, "the SBOM of `shirudo-agent inventory`")
	o.fs.StringVar(&o.view, "view", defaultViewPath, "what was last fetched and verified of the registry")
	o.fs.StringVar(&o.policy, "policy", defaultPolicyPath, "the policy file")
	o.fs.StringVar(&o.state, "state", defaultStatePath, "the agent's state file")
	o.fs.StringVar(&o.shirudo, "shirudo", "", "the shirudo binary (default: beside shirudo-agent, or in the system's directories)")
	o.fs.BoolVar(&o.inventory, "inventory", false, "take a new inventory before deciding")
	o.fs.BoolVar(&o.verbose, "verbose", false, "say why, where and which build")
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

// printPlan prints the plan for a person: what needs the operator
// first, then what is loaded, then what changes now; one line a
// package, and the command to run under it. verbose adds why, where
// and the builds' tags under each line, and the inventory's gaps.
func printPlan(p *apply.Plan, cat *match.Catalog, w io.Writer, verbose bool) {
	w = printable.Writer(w)
	if p.Frozen != "" {
		fmt.Fprintln(w, frozenLine(p.Frozen)+" Retry: sudo systemctl restart shirudo-agent")
		if verbose {
			fmt.Fprintln(w, "  "+p.Frozen)
		}
		return
	}
	if p.Hold != "" {
		fmt.Fprintln(w, holdLine(p.Hold))
		fmt.Fprintln(w, "Fix: sudo shirudo-agent state reset")
		if verbose {
			fmt.Fprintln(w, "  "+p.Hold)
		}
		return
	}
	newRow := func(name, detail string) row {
		return row{id: match.Label(name), title: cat.Title(name), detail: detail}
	}
	// What the audit and the unknown say of a package is said on its line.
	notes := map[string][]string{}
	runs := map[string]string{}
	more := map[string][]string{}
	for _, d := range p.Desired.Packages {
		if d.Why != "" {
			more[d.Name] = append(more[d.Name], d.Why)
		}
	}
	for _, list := range [][]apply.Item{p.Promotions, p.Held, p.Unknown} {
		for _, i := range list {
			notes[i.Package] = append(notes[i.Package], cmp.Or(i.Short, i.Reason))
			runs[i.Package] = cmp.Or(runs[i.Package], i.Run)
			more[i.Package] = append(more[i.Package], itemLines(i)...)
		}
	}
	withNotes := func(name, detail string) row {
		r := newRow(name, strings.Join(append([]string{detail}, notes[name]...), ", "))
		r.run, r.more = runs[name], more[name]
		return r
	}
	var approve, loaded, changing, excluded []row
	for _, i := range p.Pending {
		r := newRow(i.Package, cmp.Or(i.Short, i.Reason))
		r.run, r.more = i.Run, itemLines(i)
		approve = append(approve, r)
	}
	acted := map[string]bool{}
	for _, a := range p.Actions {
		acted[a.Package] = true
		r := withNotes(a.Package, change(a))
		r.more = append([]string{fmt.Sprintf("%s %s: %s", a.Action, strings.TrimPrefix(a.From+" -> "+a.To, " -> "),
			cmp.Or(a.Reason, "-"))}, r.more...)
		changing = append(changing, r)
	}
	for _, d := range p.Desired.Packages {
		if acted[d.Name] {
			continue
		}
		v := apply.ShortVersion(d.Tag)
		if d.Mode == match.Audit {
			v += " audit"
		}
		r := withNotes(d.Name, v)
		r.more = append([]string{"build " + d.Tag}, r.more...)
		loaded = append(loaded, r)
	}
	for _, i := range p.Excluded {
		r := newRow(i.Package, cmp.Or(i.Short, i.Reason))
		r.more = itemLines(i)
		excluded = append(excluded, r)
	}
	sections := []section{{"Needs approval", approve}, {"Loaded", loaded}, {"Changing now", changing}, {"Not loaded", excluded}}
	idW, titleW := 0, 0
	for _, s := range sections {
		for _, r := range s.rows {
			idW, titleW = max(idW, len(r.id)), max(titleW, len(r.title))
		}
	}
	var blocks []string
	for _, s := range sections {
		if len(s.rows) == 0 {
			continue
		}
		sort.SliceStable(s.rows, func(i, j int) bool { return s.rows[i].id < s.rows[j].id })
		var b strings.Builder
		b.WriteString(s.title + "\n")
		pad := strings.Repeat(" ", 2+idW+2)
		for _, r := range s.rows {
			line := fmt.Sprintf("  %-*s  %s", idW, r.id, r.detail)
			if titleW > 0 {
				line = fmt.Sprintf("  %-*s  %-*s  %s", idW, r.id, titleW, r.title, r.detail)
			}
			b.WriteString(strings.TrimRight(line, " ") + "\n")
			if r.run != "" {
				b.WriteString(pad + "sudo " + r.run + "\n")
			}
			if verbose {
				for _, m := range r.more {
					b.WriteString(pad + m + "\n")
				}
			}
		}
		blocks = append(blocks, b.String())
	}
	if len(p.Kept) > 0 {
		kept := make([]string, len(p.Kept))
		for i, k := range p.Kept {
			kept[i] = match.Label(k)
		}
		blocks = append(blocks, "Installed by someone else, left alone: "+strings.Join(kept, ", ")+"\n")
	}
	if len(p.Incomplete) > 0 {
		line := "Inventory: " + gapSummary(p.Incomplete)
		if !verbose {
			line += " (--verbose)"
		}
		line += "\n"
		if verbose {
			for _, g := range p.Incomplete {
				for _, gap := range g.Gaps {
					line += "  " + g.Where + ": " + gap + "\n"
				}
			}
		}
		blocks = append(blocks, line)
	}
	if len(blocks) == 0 {
		blocks = []string{"No shield applies to this host.\n"}
	}
	fmt.Fprint(w, strings.Join(blocks, "\n"))
}

// row is one package of the summary: its ID, title, what is done or
// seen, the command to run, and what --verbose adds.
type row struct {
	id, title, detail, run string
	more                   []string
}

type section struct {
	title string
	rows  []row
}

// itemLines are an item's reason and places, for --verbose.
func itemLines(i apply.Item) []string {
	out := []string{i.Reason}
	out = append(out, i.Where...)
	return out
}

// change is what an action does, in a few words: "install 1.0.2",
// "upgrade 1.0.1 -> 1.0.2", "remove 1.0.2 (fixed)".
func change(a apply.Action) string {
	from, to := apply.ShortVersion(a.From), apply.ShortVersion(a.To)
	why := ""
	if a.Short != "" {
		why = " (" + a.Short + ")"
	}
	switch {
	case a.Action == apply.ActInstall && a.Short == match.Audit:
		return "install " + to + " audit"
	case a.Action == apply.ActInstall:
		return "install " + to
	case a.Action == apply.ActUnload:
		return "remove " + from + why
	case from != to:
		return "upgrade " + from + " -> " + to
	}
	return "replace " + to + why
}

// frozenLine is why nothing is decided, in a few words.
func frozenLine(frozen string) string {
	switch {
	case strings.HasPrefix(frozen, "nothing has been fetched"):
		return "Not fetched from the registry yet."
	case strings.HasPrefix(frozen, "what was fetched is of"):
		return "Fetched from another registry than the policy names."
	case strings.Contains(frozen, "expired"):
		return "The registry data has expired."
	}
	return "The registry data cannot be used."
}

// holdLine is why nothing is changed for want of the state, in a few
// words.
func holdLine(hold string) string {
	switch {
	case strings.Contains(hold, "cannot be read"):
		return "The agent's state file is damaged; nothing changes until it is reset."
	case strings.Contains(hold, "set aside"):
		return "The agent's state file was set aside as damaged; nothing changes until it is reset."
	}
	return "The agent's state file is missing; nothing changes until it is reset."
}

// filesSkipped reads the count of the inventory's gap "<n> files not
// read or not parsed, the first ...".
var filesSkipped = regexp.MustCompile(`^([0-9]+) files not read or not parsed`)

// gapSummary is the inventory's gaps in one line: "1 file skipped, scan
// budget reached".
func gapSummary(gaps []match.Gap) string {
	files, other := 0, 0
	var said []string
	say := func(s string) {
		if !slices.Contains(said, s) {
			said = append(said, s)
		}
	}
	containers, blind := 0, false
	for _, g := range gaps {
		if g.Scope != component.HostScope {
			containers++
		}
		blind = blind || !g.Running
		for _, gap := range g.Gaps {
			if m := filesSkipped.FindStringSubmatch(gap); m != nil {
				n, _ := strconv.Atoi(m[1])
				files += n
				continue
			}
			switch {
			case strings.Contains(gap, "scan budget exhausted"):
				say("scan budget reached")
			case strings.Contains(gap, "time budget exhausted"):
				say("time limit reached")
			case strings.Contains(gap, "budget exhausted"):
				say("read limit reached")
			case strings.Contains(gap, "network or FUSE"):
				say("network file systems skipped")
			case strings.Contains(gap, "not readable"):
				say("container not readable")
			case strings.Contains(gap, "kernel not identified"):
				say("kernel not identified")
			default:
				other++
			}
		}
	}
	var parts []string
	if files > 0 {
		parts = append(parts, apply.Plural(files, "file")+" skipped")
	}
	parts = append(parts, said...)
	if other > 0 {
		parts = append(parts, apply.Plural(other, "other gap"))
	}
	s := strings.Join(parts, ", ")
	if containers > 0 {
		s += " (" + apply.Plural(containers, "container") + ")"
	}
	if blind {
		s += "; nothing is removed for what was not seen"
	}
	return s
}

func cmdPlan(args []string) int {
	o := newOptions("plan")
	asJSON := o.fs.Bool("json", false, "print the plan as JSON")
	o.fs.Bool("text", false, "print the summary (the default; kept for scripts)")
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
	printPlan(p, cat, os.Stdout, o.verbose)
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
			printPlan(p, cat, w, o.verbose)
		}
		o.holding, o.said = o.quietHold, ""
		return &heldError{p.Hold}
	}
	o.holding = false
	// run says a summary when it differs from the one it said last.
	var summary strings.Builder
	printPlan(p, cat, &summary, o.verbose)
	if !o.quietHold || summary.String() != o.said {
		// One write a line: in the journal, one entry a line.
		for _, line := range strings.SplitAfter(summary.String(), "\n") {
			if line != "" && (line != "\n" || !o.quietHold) {
				io.WriteString(w, line)
			}
		}
	}
	if o.quietHold {
		o.said = summary.String()
	}
	if p.Frozen != "" {
		if dryRun {
			return nil
		}
		return &saidError{errors.New("nothing is changed: " + p.Frozen)}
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
		st.LastError = "failed: " + strings.Join(names, ", ") + " (tried again at the next pass)"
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
		if !said(err) {
			fmt.Fprintln(os.Stderr, "shirudo-agent apply:", printable.Text(err.Error()))
		}
		return 1
	}
	return 0
}
