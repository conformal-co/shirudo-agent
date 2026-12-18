// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// DesiredPackage is one package of the desired state: the build of it
// to have installed.
type DesiredPackage struct {
	Name string `json:"name"`
	// Version is the release the build is of.
	Version string `json:"version"`
	// Build is the variant, Tag what bpm installs it by, Digest the
	// build manifest the signed index names.
	Build  string `json:"build"`
	Tag    string `json:"tag"`
	Digest string `json:"digest,omitempty"`
	// Mode is enforce or audit: which of a build and its audit
	// counterpart Tag names.
	Mode string `json:"mode,omitempty"`
	// Why is said of a package applied through another component than
	// the one the records call needed: "needed for sudo ..., applied as
	// a kernel shield".
	Why string `json:"why,omitempty"`
	// Targets are the components it is loaded for, which Commit puts in
	// the state; Loader is set for a package a build requires.
	Targets []Target `json:"-"`
	Loader  bool     `json:"-"`
}

// Desired is the desired state: what the agent has installed once it
// has converged. It is kept in the state directory for reading.
type Desired struct {
	Generated string           `json:"generated"`
	By        string           `json:"by"`
	Packages  []DesiredPackage `json:"packages"`
}

// Item is a package the plan names with why.
type Item struct {
	Package  string   `json:"package"`
	Category string   `json:"category"`
	Reason   string   `json:"reason"`
	Where    []string `json:"where,omitempty"`
	// Short is the reason, or where the package is wanted, in a few
	// words; Run is the command that acts on it. Both are for the
	// summary, which shows Reason and Where with --verbose.
	Short string `json:"-"`
	Run   string `json:"-"`
}

// Action is one change the desired state makes to what is installed.
type Action struct {
	Package string `json:"package"`
	Action  string `json:"action"` // install, replace, unload
	// From and To are the tags installed before and after.
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Digest string `json:"digest,omitempty"` // of To
	Loader bool   `json:"loader,omitempty"`
	// Withdrawn: From is withdrawn, and is not installed again when To fails.
	Withdrawn bool   `json:"withdrawn,omitempty"`
	Reason    string `json:"reason,omitempty"`
	// Short is Reason in a few words, for the summary.
	Short string `json:"-"`
}

// Kinds of Action.
const (
	ActInstall = "install"
	ActReplace = "replace"
	ActUnload  = "unload"
)

// Plan is what the agent will ask shirudo for, and what it will not do.
//
// The plan is made of three kinds of answer, and it keeps them apart.
// What is known to be needed is loaded. What is known to be needed no
// more is unloaded: the component is gone from a scope that was read to
// the end, the records say it is fixed, a signed index withdrew the
// build, the signed entry point no longer lists the package, or the
// policy says so. What is not known changes nothing: a package stays
// loaded as it is, in the mode it is in, and Unknown says why. Of the
// registry only signed documents are knowledge: an index that is not in
// the view (not fetched, expired, not readable) withdraws nothing, and
// a version older than the one installed replaces nothing.
type Plan struct {
	Desired    Desired  `json:"desired"`
	Actions    []Action `json:"actions"`
	Pending    []Item   `json:"pending"`  // policy ask: waits for `shirudo-agent approve`
	Excluded   []Item   `json:"excluded"` // policy off, exclude, a blocker, installed only
	Promotions []Item   `json:"promotions"`
	Held       []Item   `json:"held"` // stays in audit: hits, or counters that were not read
	// Unknown are the packages that stay loaded because it is not known
	// that what they were loaded for is gone or fixed.
	Unknown []Item `json:"unknown"`
	// Incomplete are the scopes the inventory did not read to the end.
	Incomplete []match.Gap `json:"incomplete"`
	Kept       []string    `json:"kept"` // installed by someone else: left as it is
	// Frozen is set when nothing can be decided at all (the catalog is
	// too old): the plan then changes nothing and is not applied.
	Frozen string `json:"frozen,omitempty"`
	// Hold is set when the agent's state, with the operator's denials
	// and approvals, is not known (Holds): the plan installs, replaces
	// and uninstalls nothing until the operator has acted.
	Hold string `json:"hold,omitempty"`
}

// Input is everything a plan is made of.
type Input struct {
	Report    *match.Report
	Catalog   *match.Catalog
	Policy    policy.Policy
	Installed []Installed
	State     *State
	// Counters reads the audit counters of a package installed under a
	// tag: known is false for a package that has none, an error is a
	// read that failed.
	Counters func(pkg, tag string) (c Counters, known bool, err error)
	// Boot names the running boot (BootID).
	Boot string
	Now  time.Time
	By   string
	// Frozen, when set, says why nothing can be decided.
	Frozen string
	// Hold, when set, says why nothing may be changed (Holds).
	Hold string
}

type candidate struct {
	name, category, reason string
	// via is set when the package is applied through another component
	// than the one the records call needed.
	via     bool
	version string // the catalog version the builds are of
	where   []string
	// short is where, each in a few words: "node 26.15.0 in container
	// ab064be5bb86".
	short   []string
	targets []Target
	// held is set when nothing calls for the package now and it stays
	// for what is not known: it keeps its mode.
	held bool
}

// Category names a package's policy category.
const (
	CatCVE       = match.CatCVE
	CatRuntime   = match.CatRuntime
	CatHardening = match.CatHardening
	CatSupport   = match.CatSupport
	CatLoader    = "loader"
)

// policyKey is the policy key that decides a category: support is
// decided by the hardening key, as it was before it had a category of
// its own.
func policyKey(category string) string {
	if category == CatSupport {
		return CatHardening
	}
	return category
}

// reason is why a package is unloaded, in full and in a few words.
type reason struct{ long, short string }

// ShortVersion is the release of a build's tag, without the variant:
// "1.0.2" of "1.0.2-ubuntu-24.04".
func ShortVersion(tag string) string {
	v, _, _ := strings.Cut(tag, "-")
	return v
}

// shortPlace is where a component is, in a few words: "kernel",
// "sshd 9.6p1", "node 26.15.0 in container ab064be5bb86".
func shortPlace(name, ver, scope string) string {
	if name == "linux" && scope == component.HostScope {
		return "kernel"
	}
	s := strings.TrimSpace(name + " " + ver)
	if scope != component.HostScope && scope != "" {
		s += " in container " + scope[:min(len(scope), 12)]
	}
	return s
}

// targetPlace is shortPlace of a target the agent loaded a package for.
func targetPlace(t Target) string {
	name := t.ID
	if id, err := component.ParsePURL(t.ID); err == nil {
		name = id.Name
	}
	return shortPlace(name, "", t.Scope)
}

// places is a list of short places as one: the first two, and how many
// more there are.
func places(short []string) string {
	var out []string
	for _, s := range short {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > 2 {
		return fmt.Sprintf("%s, %s, +%d more", out[0], out[1], len(out)-2)
	}
	return strings.Join(out, ", ")
}

// noBuild is "needed, no build" in a few words, with what the build
// lacks when that is the BPF LSM.
func noBuild(place, why string, needed bool) string {
	s := "no build"
	if needed {
		s = "needed, no build"
	}
	if strings.Contains(why, "BPF LSM not active") {
		s += " (needs BPF LSM)"
	}
	if place == "" {
		return s
	}
	return place + ": " + s
}

// build is the one build of the package to install: bpm installs a
// package once by its name, so where its components call for different
// builds the first target's is taken, and the others are returned with
// the build each needs.
func (c *candidate) build() (Target, []Target) {
	var first Target
	var others []Target
	for _, t := range c.targets {
		switch {
		case t.Build == "":
		case first.Build == "":
			first = t
		case t.Build != first.Build:
			others = append(others, t)
		}
	}
	return first, others
}

// yes are the vulnerabilities whose records call a component needed.
func yes(r *match.Result) []string {
	var out []string
	for _, cve := range r.CVEs {
		if r.PerCVE[cve] == match.Yes {
			out = append(out, cve)
		}
	}
	return out
}

// candidates: packages the kernel or a running component needs, or
// that harden it, with a usable build, one candidate per package
// whatever its builds are for. Needed with no build, and needed by
// what is installed only, goes to excluded with the reason.
func (in *Input) candidates(p *Plan) []candidate {
	var out []candidate
	byName := map[string]int{}
	take := func(r *match.Result, place string) {
		i, seen := byName[r.Package]
		if !seen {
			i = len(out)
			byName[r.Package] = i
			out = append(out, candidate{name: r.Package, category: r.Category, version: r.Version})
		}
		c := &out[i]
		c.where = append(c.where, place)
		c.short = append(c.short, shortPlace(r.Component, r.ComponentVersion, r.Scope))
		if !r.Live() {
			return
		}
		if c.reason == "" {
			c.reason = cmp.Or(r.By, r.Category)
			c.via = r.Via != ""
		}
		c.targets = append(c.targets, Target{Scope: r.Scope, ID: r.Target, Where: place, CVEs: yes(r)}.with(r.Build))
	}
	for i := range in.Report.Kernel {
		k := &in.Report.Kernel[i]
		if k.Needed != match.Yes && !k.Offered() {
			continue
		}
		if k.Build == nil {
			why := k.NoBuild
			if !strings.HasPrefix(why, "no build") {
				why = "no build for this setup: " + why
			}
			if k.Needed == match.Yes {
				why = "needed, " + why
			}
			p.Excluded = append(p.Excluded, Item{Package: k.Package, Category: k.Category, Reason: why, Where: []string{k.Where},
				Short: noBuild("kernel", k.NoBuild, k.Needed == match.Yes)})
			continue
		}
		take(k, k.Where)
	}
	for i := range in.Report.Components {
		r := &in.Report.Components[i]
		if r.Needed != match.Yes && !r.Offered() {
			continue
		}
		place := fmt.Sprintf("%s %s %s at %s", r.Runtime, r.Component, r.ComponentVersion, r.Where)
		if r.Build == nil {
			if r.Live() {
				p.Excluded = append(p.Excluded, Item{Package: r.Package, Category: r.Category, Reason: "needed, " + r.NoBuild,
					Where: []string{place}, Short: noBuild(shortPlace(r.Component, r.ComponentVersion, r.Scope), r.NoBuild, true)})
			}
			continue
		}
		take(r, place)
	}
	return out
}

// cleared says whether the report knows that a component a package was
// loaded for needs it no more, and how it knows, in full and in a few
// words; ok is false when it does not know, and why then says what is
// missing.
func (in *Input) cleared(pkg string, inst Installed, t Target) (ok bool, why, short string) {
	at := cmp.Or(t.Where, t.ID+" at "+t.Scope)
	seen := in.Report.Seen(pkg, t.Scope, t.ID)
	if len(seen) == 0 {
		if in.Report.Present(t.Scope, t.ID) {
			return false, at + ": neither a record nor a build of the catalog names it any more", ""
		}
		switch state, gaps := in.Report.Reading(t.Scope); state {
		case component.Read:
			return true, at + ": gone", "gone"
		case component.Gone:
			return true, at + ": the container is gone", "container gone"
		default:
			return false, fmt.Sprintf("%s: not seen, and its scope was not read to the end (%s)", at, gaps), ""
		}
	}
	read, gaps := in.Report.Reading(t.Scope)
	for i := range seen {
		r := &seen[i]
		switch {
		case r.Offered() || r.Needed == match.Yes:
			// Wanted, and yet not a candidate: no build, or not running.
			switch {
			case r.Build == nil && r.BuildUnknown:
				return false, at + ": " + r.NoBuild, ""
			case r.Build == nil:
				// The version matched is knowledge about the build
				// installed only when it is that version or a newer one
				// the policy takes.
				if behind := in.behind(pkg, inst, r.Version); behind != "" {
					return false, at + ": no build of version " + r.Version + " holds for it, and " + behind, ""
				}
				why, short = at+": the catalog has no build for it any more", "no build any more"
				if r.NoBuild != "" {
					why += ": " + r.NoBuild
				}
			case read != component.Read:
				return false, fmt.Sprintf("%s: not seen running, and its scope was not read to the end (%s)", at, gaps), ""
			default:
				why, short = at+": installed, not running", "not running"
			}
		case r.Needed == match.No:
			// Fixed: by the records of every vulnerability that called
			// it needed, not by the silence of one of them.
			for _, cve := range t.CVEs {
				if r.PerCVE[cve] != match.No {
					return false, fmt.Sprintf("%s: %s called it needed and its record does not name it any more", at, cve), ""
				}
			}
			why, short = at+": "+cmp.Or(r.By, "not needed"), "fixed"
		default:
			return false, at + ": " + cmp.Or(r.Why, "not known"), ""
		}
	}
	return true, why, short
}

// blind says why the report does not know everything about the host;
// "" when it does.
func (in *Input) blind() string {
	switch {
	case in.Report.Stale != "":
		return "the records are not used: " + in.Report.Stale
	}
	for _, g := range in.Report.Incomplete {
		if !g.Running {
			return "the inventory did not read " + g.Where + " to the end"
		}
	}
	if state, gaps := in.Report.Reading(component.HostScope); state != component.Read {
		return "the inventory did not read the host to the end (" + gaps + ")"
	}
	return ""
}

// behind says why the catalog's version ver of a package is no
// knowledge about the build installed: ver is older than the installed
// version, whose own signed index is not there to withdraw the build,
// or ver is a newer major the policy does not take. "" when it is
// knowledge.
func (in *Input) behind(name string, inst Installed, ver string) string {
	cur, _, _ := strings.Cut(inst.Version, "-")
	if ver == "" || cur == "" {
		return ""
	}
	if version.Compare(version.SemVer, ver, cur) < 0 && !in.Catalog.Withdrawn(name, inst.Version) {
		return fmt.Sprintf("the newest version with builds the view has is %s, older than %s installed, "+
			"whose index is not in the view (not fetched, expired or not readable)", ver, cur)
	}
	newM, ok1 := major(ver)
	curM, ok2 := major(cur)
	if ok1 && ok2 && newM > curM {
		st := in.State.Packages[name]
		if in.Policy.Majors != policy.On && (in.Policy.Majors != policy.Ask || st == nil || st.ApprovedMajor < newM) {
			return fmt.Sprintf("%s is a newer major than %s installed, which policy majors = %s does not take",
				ver, cur, in.Policy.Majors)
		}
	}
	return ""
}

// hold adds to the candidates what is loaded and not known to be
// needed no more, and returns why each package it does not hold may be
// unloaded. This is the one place that decides an unload of something
// the policy still allows, and it takes knowledge for it: of every
// component the package was loaded for, that it is gone from a scope
// read to the end or that the records clear it; that the signed index
// of the installed version withdrew its build and no version has
// builds; or that the signed entry point no longer lists the package.
func (in *Input) hold(p *Plan, cands []candidate, installed map[string]Installed) ([]candidate, map[string]reason) {
	gone := map[string]reason{}
	at := map[string]int{}
	for i := range cands {
		at[cands[i].name] = i
	}
	names := make([]string, 0, len(installed))
	for n := range installed {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		st := in.State.Packages[name]
		if st == nil || !st.Managed || in.isLoader(name) {
			continue
		}
		// Wanted: something that runs calls for it now. A candidate
		// without that is one whose component is installed only.
		i, listed := at[name]
		wanted := listed && len(cands[i].targets) > 0
		pk := in.Catalog.Find(name)
		inst := installed[name]
		var unknown, reasons, shorts []string
		var kept []Target
		blindPkg := false
		switch why := in.Catalog.Gone(name); {
		case pk == nil && why != "":
			gone[name] = reason{why, "no longer offered"}
			continue
		case pk == nil:
			unknown, kept, blindPkg = []string{"the catalog has none of its indexes (not fetched, expired or not readable), " +
				"which is not a withdrawal"}, st.Targets, true
		case pk.Newest() == nil && in.Catalog.Withdrawn(name, inst.Version):
			gone[name] = reason{"build " + inst.Version + " is withdrawn" + in.withdrawnWhy(name, inst.Version) +
				", and no version of the package has builds", "withdrawn"}
			continue
		case pk.Newest() == nil:
			unknown, kept, blindPkg = []string{"the catalog has no index of it with builds, and none that withdraws build " +
				inst.Version + " (not fetched, expired or not readable), which is not a withdrawal"}, st.Targets, true
		case len(st.Targets) == 0 && !wanted:
			if why := in.blind(); why != "" {
				unknown = []string{"what it was loaded for is not recorded, and " + why}
			} else {
				reasons, shorts = []string{"nothing here needs it"}, []string{"not needed"}
			}
		}
		for _, t := range st.Targets {
			if blindPkg {
				break
			}
			if wanted && slices.ContainsFunc(cands[i].targets, func(c Target) bool { return c.Scope == t.Scope && c.ID == t.ID }) {
				continue
			}
			ok, why, short := in.cleared(name, inst, t)
			if ok {
				reasons = append(reasons, why)
				if !slices.Contains(shorts, short) {
					shorts = append(shorts, short)
				}
				continue
			}
			unknown = append(unknown, why)
			// The build that holds for it now, where one does; else the
			// one that was loaded.
			for _, r := range in.Report.Seen(name, t.Scope, t.ID) {
				if r.Build != nil {
					t = t.with(r.Build)
					break
				}
			}
			kept = append(kept, t)
		}
		if len(unknown) == 0 {
			if !wanted {
				gone[name] = reason{strings.Join(reasons, "; "), strings.Join(shorts, ", ")}
			}
			continue
		}
		if !listed {
			c := candidate{name: name, category: CatRuntime}
			if pk != nil {
				if v := pk.Newest(); v != nil {
					c.version = v.Version
				}
				if len(pk.Mitigates) == 0 {
					c.category = CatHardening
					if pk.Kind == match.KindSupport {
						c.category = CatSupport
					}
				}
			}
			if c.category == CatRuntime && slices.ContainsFunc(kept, func(t Target) bool { return strings.HasPrefix(t.ID, "pkg:generic/linux") }) {
				c.category = CatCVE
			}
			i = len(cands)
			at[name] = i
			cands = append(cands, c)
		}
		if !wanted {
			cands[i].held, cands[i].reason = true, "loaded, and not known to be needed no more"
		}
		c := &cands[i]
		c.targets = append(c.targets, kept...)
		for _, t := range kept {
			c.where = append(c.where, cmp.Or(t.Where, t.ID+" at "+t.Scope))
			c.short = append(c.short, targetPlace(t))
		}
		p.Unknown = append(p.Unknown, Item{Package: name, Category: c.category, Reason: "stays loaded: not known to be needed no more",
			Where: unknown, Short: "kept, may still be needed"})
	}
	return cands, gone
}

func major(v string) (int, bool) {
	v = strings.TrimPrefix(v, "v")
	end := 0
	for end < len(v) && v[end] >= '0' && v[end] <= '9' {
		end++
	}
	n, err := strconv.Atoi(v[:end])
	return n, err == nil
}

func (in *Input) mode(category string) policy.Mode {
	switch category {
	case CatCVE:
		return in.Policy.CVE
	case CatRuntime:
		return in.Policy.Runtime
	}
	return in.Policy.Hardening
}

func (in *Input) newestMajor(name string) (int, bool) {
	if pk := in.Catalog.Find(name); pk != nil {
		if v := pk.Newest(); v != nil {
			return major(v.Version)
		}
	}
	return 0, false
}

// stayAt is the release a package stays at when a newer major is out
// and the policy's majors does not allow it: the installed one, whose
// build stays as it is. "" when the package goes to the catalog's newest.
func (in *Input) stayAt(p *Plan, name, category string, installed map[string]Installed) string {
	newest, hasNewest := in.newestMajor(name)
	cur, isInstalled := installed[name]
	curMajor, okCur := major(cur.Version)
	if !isInstalled || !okCur || !hasNewest || newest <= curMajor {
		return ""
	}
	st := in.State.Get(name)
	if in.Policy.Majors == policy.On || (in.Policy.Majors == policy.Ask && st.ApprovedMajor >= newest) {
		return ""
	}
	why := fmt.Sprintf("version %d is out (%s installed); policy majors = %s", newest, cur.Version, in.Policy.Majors)
	if in.Policy.Majors == policy.Ask {
		why += ": shirudo-agent approve --major " + name
		p.Pending = append(p.Pending, Item{Package: name, Category: category, Reason: why,
			Short: fmt.Sprintf("version %d is out", newest), Run: "shirudo-agent approve --major " + name})
	}
	return cur.Version
}

func (in *Input) excluded(name string) bool {
	for _, e := range in.Policy.Exclude {
		if e == name || in.Catalog.Canonical(e) == name { // the policy may use an alias
			return true
		}
	}
	return in.State.Packages[name] != nil && in.State.Packages[name].Denied
}

// read takes a reading of a package's audit counters into its state.
// The counters start at zero with every boot and every reload, so what
// they counted is added up here, together with how long they were
// watched: the time from one reading to the next counts as observed
// only when both are of the same boot and the counter did not go back.
func (in *Input) read(st *PackageState, c Counters) {
	if st.LastAudited != nil && st.Boot == in.Boot && in.Boot != "" && c.Audited >= *st.LastAudited {
		st.Hits += c.Audited - *st.LastAudited
		if d := in.Now.Sub(st.LastRead); d > 0 && !st.LastRead.IsZero() {
			st.Observed += d
		}
	} else {
		// A new boot, or the counters started again: what they hold was
		// counted since, and the time before this reading was not watched.
		st.Hits += c.Audited
	}
	audited := c.Audited
	st.LastAudited, st.LastRead, st.Boot = &audited, in.Now, in.Boot
}

// auditMode decides audit or enforce for a package under policy audit.
// It promotes on one ground only: the counters were read, and over
// promote_after of observed time they counted no audit hit. A reading
// that fails, and a package that has no audit counter, show nothing,
// and the package stays in audit.
func (in *Input) auditMode(p *Plan, c candidate, loaded bool, tag string) string {
	st := in.State.Get(c.name)
	if st.Enforce || !st.Promoted.IsZero() {
		return "enforce"
	}
	if st.Mode != "audit" || st.Since.IsZero() || !loaded {
		return "audit"
	}
	hold := func(why, short string) string {
		p.Held = append(p.Held, Item{Package: c.name, Category: c.category, Reason: why + "; shirudo-agent approve --enforce " + c.name,
			Where: c.where, Short: short, Run: "shirudo-agent approve --enforce " + c.name})
		return "audit"
	}
	if in.Counters == nil {
		return hold("the audit counters are not read: stays in audit", "counters not read")
	}
	counters, known, err := in.Counters(c.name, tag)
	switch {
	case err != nil:
		return hold(fmt.Sprintf("the audit counters could not be read (%v): stays in audit", err), "counters not readable")
	case !known:
		return hold("the package has no audit counter, so nothing shows what enforce would refuse: stays in audit", "no audit counter")
	}
	in.read(st, counters)
	if st.Hits > 0 {
		return hold(fmt.Sprintf("%d audit hits since %s: stays in audit", st.Hits, st.Since.Format(time.RFC3339)),
			Plural(int(st.Hits), "audit hit"))
	}
	if st.Observed < in.Policy.PromoteAfter {
		return "audit"
	}
	p.Promotions = append(p.Promotions, Item{Package: c.name, Category: c.category,
		Reason: fmt.Sprintf("%s observed in audit without an audit hit", in.Policy.PromoteAfter), Where: c.where,
		Short: "no audit hits"})
	return "enforce"
}

// Make plans the desired state. It takes the readings of the audit
// counters into in.State; what the plan starts (audit periods, managed
// packages) Commit records after the changes.
func Make(in *Input) *Plan {
	p := &Plan{Actions: []Action{}, Pending: []Item{}, Excluded: []Item{}, Promotions: []Item{}, Held: []Item{},
		Unknown: []Item{}, Incomplete: in.Report.Incomplete, Kept: []string{}, Frozen: in.Frozen, Hold: in.Hold}
	if p.Incomplete == nil {
		p.Incomplete = []match.Gap{}
	}
	p.Desired = Desired{Generated: in.Now.UTC().Format(time.RFC3339), By: in.By, Packages: []DesiredPackage{}}
	if p.Frozen != "" || p.Hold != "" {
		return p
	}
	installed := map[string]Installed{}
	for _, i := range in.Installed {
		installed[i.Name] = i
	}
	want := map[string]DesiredPackage{}
	loaders := map[string]bool{}
	blindLoaders := false
	cands := in.candidates(p)
	cands, gone := in.hold(p, cands, installed)
	for _, c := range cands {
		mode := in.mode(c.category)
		st := in.State.Get(c.name)
		inst, loaded := installed[c.name]
		switch {
		case len(c.targets) == 0 && !(c.held && loaded):
			p.Excluded = append(p.Excluded, Item{Package: c.name, Category: c.category, Reason: "target installed only, not running",
				Where: c.where, Short: places(c.short) + ": installed, not running"})
			continue
		case in.excluded(c.name):
			p.Excluded = append(p.Excluded, Item{Package: c.name, Category: c.category, Reason: "excluded by policy or denied",
				Where: c.where, Short: "denied or excluded by policy"})
			gone[c.name] = reason{"excluded by policy or denied", "denied or excluded"}
			continue
		case mode == policy.Off:
			off := "policy " + policyKey(c.category) + " = off"
			p.Excluded = append(p.Excluded, Item{Package: c.name, Category: c.category, Reason: off, Where: c.where, Short: off})
			gone[c.name] = reason{off, off}
			continue
		case loaded && !in.ours(inst):
			// Somebody else installed it: it stays as it is, in its mode.
			continue
		case mode == policy.Ask && !st.Approved && !c.held:
			p.Pending = append(p.Pending, Item{Package: c.name, Category: c.category, Reason: c.reason + "; shirudo-agent approve " + c.name,
				Where: c.where, Short: places(c.short), Run: "shirudo-agent approve " + c.name})
			if loaded {
				gone[c.name] = reason{"policy " + policyKey(c.category) + " = ask, and it is not approved", "not approved"}
			}
			continue
		}
		d := DesiredPackage{Name: c.name, Version: c.version, Mode: match.Enforce, Targets: c.targets}
		if c.via {
			d.Why = c.reason
		}
		switch {
		case c.held:
			// Nothing is known to call for it: it stays in the mode it has.
			d.Mode = cmp.Or(st.Mode, match.Enforce)
		case mode == policy.Audit:
			d.Mode = in.auditMode(p, c, loaded, inst.Version)
		}
		t, others := c.build()
		for _, o := range others {
			p.Excluded = append(p.Excluded, Item{Package: c.name, Category: c.category, Reason: fmt.Sprintf(
				"needs build %s, and %s is the one installed for %s: bpm installs one build of a package",
				o.Build, t.Build, cmp.Or(t.Where, t.ID)), Where: []string{cmp.Or(o.Where, o.ID)},
				Short: targetPlace(o) + ": needs another build than the one loaded"})
		}
		d.Build, d.Tag, d.Digest = t.variant(c.version), t.Build, t.Digest
		if d.Mode == match.Audit {
			d.Tag, d.Digest = t.Audit, t.AuditDigest
		}
		requires := t.Requires
		keep := func() {
			d.Tag, d.Version = inst.Version, strings.SplitN(inst.Version, "-", 2)[0]
			d.Build = strings.TrimPrefix(inst.Version, d.Version+"-")
			d.Digest, d.Mode = "", cmp.Or(st.Mode, d.Mode)
			if b := in.Catalog.Build(c.name, inst.Version); b != nil {
				d.Digest, requires = b.Digest, cmp.Or(b.Requires, requires)
			} else if requires == "" {
				// What the build installed requires is not known: the
				// loaders installed stay for it.
				blindLoaders = true
			}
		}
		withdrawn := loaded && in.Catalog.Withdrawn(c.name, inst.Version)
		switch {
		case loaded && in.stayAt(p, c.name, c.category, installed) != "":
			keep()
		case c.held && loaded:
			keep()
		case d.Tag == "" && d.Mode == match.Audit:
			why := "the package has no audit build, so nothing shows what enforce would refuse: "
			short := places(c.short) + ", no audit build"
			if c.category == CatSupport {
				// It refuses nothing: there is nothing for audit to show.
				why, short = "the package refuses nothing, and has no audit build: ", "refuses nothing"
			}
			run := "shirudo-agent approve --enforce " + c.name
			why += run + " loads it"
			if !loaded {
				p.Pending = append(p.Pending, Item{Package: c.name, Category: c.category, Reason: why, Where: c.where, Short: short, Run: run})
				continue
			}
			p.Held = append(p.Held, Item{Package: c.name, Category: c.category, Reason: why, Where: c.where, Short: short, Run: run})
			keep()
		case d.Tag == "" && loaded:
			// Nothing tells which build it should have: it stays as it is.
			keep()
			p.Unknown = append(p.Unknown, Item{Package: c.name, Category: c.category,
				Reason: "stays as installed: no build of the catalog's version is known for it", Where: c.where, Short: "kept as installed"})
		case d.Tag == "":
			p.Excluded = append(p.Excluded, Item{Package: c.name, Category: c.category, Reason: "no build of the catalog's version for it",
				Where: c.where, Short: "no build of the current version"})
			continue
		case loaded && d.Tag != inst.Version:
			// Replaced only for a signed index of the installed version
			// or of a newer one.
			if why := in.behind(c.name, inst, d.Version); why != "" {
				keep()
				p.Unknown = append(p.Unknown, Item{Package: c.name, Category: c.category, Reason: "stays at " + inst.Version + ": not known to be replaced",
					Where: []string{why}, Short: "kept at " + ShortVersion(inst.Version)})
			}
		}
		if withdrawn && d.Tag == inst.Version {
			// What it has is withdrawn and nothing replaces it.
			gone[c.name] = reason{"build " + inst.Version + " is withdrawn" + in.withdrawnWhy(c.name, inst.Version), "withdrawn"}
			continue
		}
		want[c.name] = d
		if requires != "" {
			loaders[requires] = true
		}
	}
	if blindLoaders {
		for _, i := range in.Installed {
			if in.isLoader(i.Name) {
				loaders[i.Name] = true
			}
		}
	}
	for l := range loaders {
		if _, ok := want[l]; ok {
			continue
		}
		if d, ok := in.loader(p, l, installed); ok {
			want[l] = d
		}
	}
	for _, i := range in.Installed {
		if _, ok := want[i.Name]; ok {
			continue
		}
		if !in.ours(i) {
			p.Kept = append(p.Kept, i.Name)
			continue
		}
		why := gone[i.Name]
		loader := in.isLoader(i.Name)
		if loader {
			why = reason{"no build that is loaded requires it", "no longer required"}
		}
		p.Actions = append(p.Actions, Action{Package: i.Name, Action: ActUnload, From: i.Version,
			Loader: loader, Reason: cmp.Or(why.long, "nothing here needs it"), Short: cmp.Or(why.short, "not needed")})
	}
	// What the policy takes away does not stay for what is not known.
	p.Unknown = slices.DeleteFunc(p.Unknown, func(i Item) bool { _, stays := want[i.Package]; return !stays })
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		d := want[n]
		p.Desired.Packages = append(p.Desired.Packages, d)
		in.diff(p, d, installed)
	}
	sort.SliceStable(p.Actions, func(i, j int) bool { return p.Actions[i].Package < p.Actions[j].Package })
	return p
}

// ours is whether an installed package is the agent's to change: one it
// installed by reference (bpm's source "direct") and keeps in its state.
// A package of the same name from a registered source, or one somebody
// installed by hand, is not.
func (in *Input) ours(i Installed) bool {
	st := in.State.Packages[i.Name]
	return i.Source == Direct && st != nil && (st.Managed || st.Installing)
}

// isLoader is whether an installed package is a loader: the agent
// installed it as one, or the catalog says it is one (installed before
// the agent told loaders apart, it may be recorded as hardening).
func (in *Input) isLoader(name string) bool {
	if st := in.State.Packages[name]; st != nil && st.Loader {
		return true
	}
	pk := in.Catalog.Find(name)
	return pk != nil && in.Catalog.Loader(pk)
}

// loader is the desired state of a loader a build requires: the first
// enforce build of its newest version, or the build it has.
func (in *Input) loader(p *Plan, name string, installed map[string]Installed) (DesiredPackage, bool) {
	d := DesiredPackage{Name: name, Loader: true, Mode: match.Enforce}
	inst, loaded := installed[name]
	if loaded && !in.ours(inst) {
		return d, false
	}
	pk := in.Catalog.Find(name)
	var v *match.Version
	if pk != nil {
		v = pk.Newest()
	}
	if v != nil && loaded && in.behind(name, inst, v.Version) != "" {
		v = nil
	}
	if stay := in.stayAt(p, name, CatLoader, installed); stay != "" || v == nil {
		if !loaded {
			p.Excluded = append(p.Excluded, Item{Package: name, Category: CatLoader, Reason: "a build requires it, and the catalog has no build of it",
				Short: "required, no build"})
			return d, false
		}
		d.Tag, d.Version = inst.Version, strings.SplitN(inst.Version, "-", 2)[0]
		d.Build = strings.TrimPrefix(inst.Version, d.Version+"-")
		return d, true
	}
	for _, b := range v.Builds {
		if b.Mode != match.Audit {
			d.Version, d.Build, d.Tag, d.Digest = v.Version, b.Name, b.Tag, b.Digest
			return d, true
		}
	}
	return d, false
}

func (in *Input) diff(p *Plan, d DesiredPackage, installed map[string]Installed) {
	i, ok := installed[d.Name]
	switch {
	case !ok:
		p.Actions = append(p.Actions, Action{Package: d.Name, Action: ActInstall, To: d.Tag, Digest: d.Digest,
			Loader: d.Loader, Reason: d.Mode, Short: d.Mode})
	case i.Version != d.Tag:
		why, short := "another build", "another build"
		st := in.State.Packages[d.Name]
		switch {
		case st != nil && st.Mode != "" && d.Mode != "" && st.Mode != d.Mode:
			why = st.Mode + " -> " + d.Mode
			short = why
		case in.Catalog.Withdrawn(d.Name, i.Version):
			why, short = "build "+i.Version+" is withdrawn"+in.withdrawnWhy(d.Name, i.Version), "withdrawn"
		case !strings.HasPrefix(i.Version, d.Version+"-"):
			why, short = "version "+d.Version, ""
		}
		p.Actions = append(p.Actions, Action{Package: d.Name, Action: ActReplace, From: i.Version, To: d.Tag,
			Digest: d.Digest, Loader: d.Loader, Withdrawn: in.Catalog.Withdrawn(d.Name, i.Version), Reason: why, Short: short})
	}
}

// withdrawnWhy is why the signed index of the version of tag says its
// builds were withdrawn, as ": <reason>", or "".
func (in *Input) withdrawnWhy(name, tag string) string {
	pk := in.Catalog.Find(name)
	if pk == nil {
		return ""
	}
	ver, _, _ := strings.Cut(tag, "-")
	if v := pk.Version(ver); v != nil && v.Withdrawn != "" {
		return " (" + v.Withdrawn + ")"
	}
	return ""
}

// Begin marks in the state what the plan is about to install, before
// shirudo is asked: a pass that dies before Commit leaves packages the
// next pass must know for its own.
func Begin(s *State, p *Plan) {
	for _, a := range p.Actions {
		if a.Action == ActInstall {
			s.Get(a.Package).Installing = true
		}
	}
}

// Commit records in the state what a converged plan started, for every
// package but the failed ones: those keep the state they had, and the
// next pass tries them again.
func Commit(s *State, p *Plan, now time.Time, boot string, failed map[string]bool) {
	for _, d := range p.Desired.Packages {
		if failed[d.Name] {
			continue
		}
		st := s.Get(d.Name)
		st.Managed, st.Installing, st.Loader, st.Targets, st.Tag = true, false, d.Loader, d.Targets, d.Tag
		if d.Loader {
			continue
		}
		if d.Mode == match.Audit && st.Mode != match.Audit {
			// Loaded now, its counters at zero: the period is watched
			// from here.
			zero := uint64(0)
			st.Since, st.Observed, st.Hits, st.LastAudited, st.LastRead, st.Boot = now, 0, 0, &zero, now, boot
		}
		if d.Mode == match.Enforce && st.Mode == match.Audit && st.Promoted.IsZero() {
			st.Promoted = now
		}
		st.Mode = d.Mode
	}
	for _, a := range p.Actions {
		if st := s.Packages[a.Package]; a.Action == ActUnload && st != nil && !failed[a.Package] {
			// What the operator decided (approved, denied) stays.
			*st = PackageState{Approved: st.Approved, ApprovedMajor: st.ApprovedMajor, Enforce: st.Enforce, Denied: st.Denied}
		}
	}
	s.LastRun = now
}

// JSON is the desired state as it is kept for reading.
func (d Desired) JSON() ([]byte, error) {
	b, err := json.MarshalIndent(d, "", " ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Plural is a count and a noun, "1 file", "3 files".
func Plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}
