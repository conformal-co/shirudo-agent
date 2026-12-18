// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// Needed is whether a component needs a package. It has three values,
// and the third is not the second: what is not known is never a reason
// to unload.
type Needed string

const (
	// Yes: an entry of a record holds for the component.
	Yes Needed = "yes"
	// No: the records name the component and no entry holds for it:
	// fixed, not affected, not reachable.
	No Needed = "no"
	// Unknown: no record of what the package mitigates is there, none
	// names the component, or the one that does cannot be decided (the
	// component's version, or a property the entry asks for, is not
	// known). Result.Why says which.
	Unknown Needed = "unknown"
)

// Category names a package's policy category.
const (
	CatCVE       = "cve"       // refuses a vulnerability of the kernel
	CatRuntime   = "runtime"   // refuses one in a language package or a binary
	CatHardening = "hardening" // mitigates no vulnerability
	// CatSupport refuses nothing: it serves the agent (inventory-live).
	// The policy's hardening key decides it, as it did before it had a
	// category of its own.
	CatSupport = "support"
)

// KindSupport is the kind of a package that refuses nothing and serves
// the agent.
const KindSupport = "support"

// category is the policy category of a package that mitigates no
// vulnerability.
func (p *Package) category() string {
	if p.Kind == KindSupport {
		return CatSupport
	}
	return CatHardening
}

// BuildRef is the build chosen for a component, and its audit
// counterpart when the version has one.
type BuildRef struct {
	Name     string `json:"name,omitempty"`
	Digest   string `json:"digest,omitempty"`
	Tag      string `json:"tag,omitempty"`
	BindsTo  string `json:"binds_to"`
	Requires string `json:"requires,omitempty"`
	Runtime  string `json:"runtime,omitempty"`
	// AuditTag and AuditDigest are the audit build of the same binds-to;
	// empty when there is none.
	AuditTag    string `json:"audit_tag,omitempty"`
	AuditDigest string `json:"audit_digest,omitempty"`
}

// Result is one package against one component: the kernel, or a
// package, file or application of the host or of a container.
type Result struct {
	Package  string   `json:"package"`
	Display  string   `json:"display"` // the name with its alias
	Version  string   `json:"version"`
	CVEs     []string `json:"cves"`
	Category string   `json:"category"`

	Component        string `json:"component"`
	ComponentVersion string `json:"component_version,omitempty"`
	// Identity is the identity of the component that decided: the one
	// the records name, or else the one the build binds.
	Identity string `json:"identity,omitempty"`
	Where    string `json:"where"`
	Scope    string `json:"scope"`
	Runtime  string `json:"runtime"` // loaded, in-use, installed
	PIDs     string `json:"pids,omitempty"`
	Location string `json:"location,omitempty"`

	// Target names the component whatever its version and whatever the
	// records say today: its last identity, what it is at run time,
	// without the version. The agent remembers what it loaded a package
	// for under it.
	Target string `json:"target,omitempty"`

	// Needed is yes, no or unknown; empty for a package that mitigates
	// no vulnerability (hardening).
	Needed Needed `json:"needed,omitempty"`
	// Via is the component the records called needed when it is not
	// the one the build binds to: a kernel shield for a bug in sudo
	// ("sudo 1.9.15p5-1ubuntu1 at host"). AppliedAs then says what the
	// build is: "a kernel shield".
	Via       string `json:"via,omitempty"`
	AppliedAs string `json:"applied_as,omitempty"`
	// By is the entry that decided Needed: the vulnerability, the purl
	// it names and its range.
	By string `json:"by,omitempty"`
	// Why says what an unknown lacks.
	Why string `json:"why,omitempty"`
	// PerCVE is the answer of each vulnerability the package mitigates
	// whose records name the component.
	PerCVE map[string]Needed `json:"per_cve,omitempty"`
	// Build is the first build whose binds_to holds; nil when none
	// does, and NoBuild says why.
	Build   *BuildRef `json:"build"`
	NoBuild string    `json:"no_build,omitempty"`
	// BuildUnknown: no build holds, and for one of them that cannot be
	// told: a property it asks for was not observed.
	BuildUnknown bool `json:"build_unknown,omitempty"`

	ContainerName string  `json:"container_name,omitempty"`
	Image         string  `json:"image,omitempty"`
	Pod           string  `json:"pod,omitempty"`
	Namespace     string  `json:"namespace,omitempty"`
	Access        *Access `json:"access,omitempty"`

	Rank int `json:"-"`
	key  string
}

// Live is whether the component is loaded or in use, not only installed.
func (r *Result) Live() bool { return r.Rank <= 1 }

// Offered is whether the package is offered wherever a build is
// usable: it mitigates no vulnerability, so no record decides.
func (r *Result) Offered() bool { return r.Needed == "" }

// Wanted is whether the host should have the package for this
// component: it is needed, or offered, and a build is usable.
func (r *Result) Wanted() bool {
	return r.Build != nil && (r.Needed == Yes || r.Offered())
}

func isKernel(p component.PURL) bool {
	return p.Type == "generic" && p.Namespace == "" && p.Name == "linux"
}

// describe is a predicate in words: the purl, each range by its end,
// the properties asked for.
func describe(p predicate.Predicate) string {
	s := p.PURL.String()
	if len(p.Ranges) == 0 {
		s += " every version"
	}
	for i, r := range p.Ranges {
		if i == 4 {
			s += " ..."
			break
		}
		from := ""
		if r.Introduced != "" && r.Introduced != "0" {
			from = " from " + r.Introduced
		}
		switch {
		case r.Fixed == "0":
			s += " not affected"
		case r.Fixed != "":
			s += from + " fixed " + r.Fixed
		case r.LastAffected != "":
			s += from + " last affected " + r.LastAffected
		default:
			s += from + " no fix"
		}
	}
	keys := make([]string, 0, len(p.Properties))
	for k := range p.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s += fmt.Sprintf(", %s %s", k, strings.Join(p.Properties[k], "|"))
	}
	return s
}

// verdict is what the records say of one component for one package.
type verdict struct {
	needed   Needed
	by, why  string
	via      string            // the component, when the verdict is the host's
	identity int               // of the component, the one the records name; -1: none
	per      map[string]Needed // by vulnerability, where its records name the component
}

// needed asks the records of what the package mitigates about a
// component, one vulnerability at a time. Needed for one is needed.
// Not needed takes a record that names the component, and none that
// names it without an answer: a vulnerability that has no record at
// all, or whose entry cannot be decided, leaves the whole unknown.
func needed(p *Package, recs *Records, c component.Component) verdict {
	v := verdict{needed: Unknown, identity: -1, per: map[string]Needed{}}
	var missing []string
	undecided := ""
	for _, cve := range p.Mitigates {
		if !recs.Has(cve) {
			missing = append(missing, cve)
			continue
		}
		affected := recs.Affected(cve)
		r := predicate.Resolve(affected, c)
		if !r.Named() {
			continue
		}
		switch r.Answer() {
		case predicate.Yes:
			v.per[cve] = Yes
			// Keep the first reason and identity, but collect every
			// record's answer for the report and the installation plan.
			if v.needed != Yes {
				v.needed, v.identity = Yes, r.Identity
				v.by = cve + ": " + describe(affected[r.Matched[0]])
			}
		case predicate.Unknown:
			v.per[cve] = Unknown
			if undecided == "" {
				undecided = fmt.Sprintf("%s: %s, and its %s is not known", cve, describe(affected[r.Unknown[0]]), r.Missing)
			}
		default:
			v.per[cve] = No
			if v.by == "" {
				v.identity = r.Identity
				for _, a := range affected {
					if a.Names(c.IDs[r.Identity]) {
						v.by = cve + ": " + describe(a)
						break
					}
				}
			}
		}
	}
	if v.needed == Yes {
		return v
	}
	switch {
	case undecided != "":
		v.why = undecided
	case len(missing) > 0:
		v.why = recs.whyMissing(missing)
	case v.by != "":
		v.needed = No
	default:
		v.why = "no record names it"
	}
	if v.needed != No {
		v.by = ""
	}
	return v
}

// miss says why a build that names a component does not hold for it.
func miss(b predicate.Predicate, id component.PURL, props map[string]string) string {
	if len(b.Ranges) > 0 && !predicate.Match(predicate.Predicate{PURL: b.PURL, Ranges: b.Ranges}, id, nil) {
		var spans []string
		for _, r := range b.Ranges {
			switch {
			case r.Fixed != "":
				spans = append(spans, orZero(r.Introduced)+" to "+r.Fixed)
			case r.LastAffected != "":
				spans = append(spans, orZero(r.Introduced)+" up to "+r.LastAffected)
			default:
				spans = append(spans, orZero(r.Introduced)+" on")
			}
		}
		return fmt.Sprintf("version %s (builds cover %s)", id.Version, strings.Join(spans, ", "))
	}
	keys := make([]string, 0, len(b.Properties))
	for k := range b.Properties {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		have, ok := props[k]
		if ok && slices.Contains(b.Properties[k], have) {
			continue
		}
		switch {
		case k == "bpf_lsm":
			return "BPF LSM not active"
		case k == "build_id" && ok:
			return "build id " + have
		case k == "build_id":
			return "no build id"
		case !ok:
			return k + " not known"
		}
		return fmt.Sprintf("%s is %s", k, have)
	}
	return ""
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

// usable is the first build of a version whose binds_to holds for a
// component; without one, named says whether any build is about the
// component at all, and why says what the nearest one lacks: a build
// that only lacks a property before one for other versions.
func usable(v *Version, c component.Component) (b *Build, identity int, named bool, why string, unknown bool) {
	builds := v.enforcing()
	binds := make([]predicate.Predicate, len(builds))
	for i, b := range builds {
		binds[i] = b.BindsTo
	}
	r := predicate.Resolve(binds, c)
	if r.Holds() {
		return builds[r.Matched[0]], r.Identity, true, "", false
	}
	if !r.Named() {
		return nil, -1, false, "", false
	}
	unknown = r.Answer() == predicate.Unknown
	id := c.IDs[r.Identity]
	for _, bind := range binds {
		if !bind.Names(id) {
			continue
		}
		m := miss(bind, id, c.Properties)
		if why == "" || (strings.HasPrefix(why, "version ") && !strings.HasPrefix(m, "version ")) {
			why = m
		}
	}
	return nil, r.Identity, true, why, unknown
}

func buildRef(v *Version, b *Build) *BuildRef {
	r := &BuildRef{Name: b.Name, Digest: b.Digest, Tag: b.Tag, BindsTo: describe(b.BindsTo), Requires: b.Requires,
		Runtime: b.Runtime}
	if a := v.Counterpart(b); a != nil {
		r.AuditTag, r.AuditDigest = a.Tag, a.Digest
	}
	return r
}

// forKernel is whether a version has a build for some kernel.
func forKernel(v *Version) bool {
	for _, b := range v.Builds {
		if isKernel(b.BindsTo.PURL) {
			return true
		}
	}
	return false
}

// kernelOnly is whether every build of a version is for a kernel: its
// records' entries for other packages built from the kernel source
// (headers in a container) are not its subject.
func kernelOnly(v *Version) bool {
	for _, b := range v.Builds {
		if !isKernel(b.BindsTo.PURL) {
			return false
		}
	}
	return len(v.Builds) > 0
}

// kernelGap says why no build names this kernel.
func kernelGap(v *Version, k component.Component) string {
	run := k.IDs[len(k.IDs)-1]
	if run.Qualifiers["distro"] == "" {
		return "this distribution, or a kernel that is not its package, is not supported"
	}
	for _, b := range v.Builds {
		if isKernel(b.BindsTo.PURL) && b.BindsTo.PURL.Qualifiers["distro"] == run.Qualifiers["distro"] {
			return "no build for " + run.Qualifiers["arch"]
		}
	}
	return "no build for " + run.Qualifiers["distro"]
}

// target names a component whatever its version: its last identity.
func target(c component.Component) string {
	id := c.IDs[len(c.IDs)-1]
	id.Version = ""
	return id.String()
}

// kernel is one package against the running kernel; ok is false for a
// package that is not about the kernel. An inventory without a kernel
// gives no result: nothing is known of it.
func (m *matcher) kernel(p *Package, v *Version, recs *Records, host verdict) (Result, bool) {
	k := m.inv.Kernel
	if len(k.IDs) == 0 {
		return Result{}, false
	}
	n := needed(p, recs, k)
	if !forKernel(v) && len(n.per) == 0 {
		return Result{}, false
	}
	r := Result{Package: p.Name, Display: p.Display(), Version: v.Version, CVEs: append([]string{}, p.Mitigates...),
		Category: CatCVE, Component: "linux", ComponentVersion: k.Properties["release"], Target: target(k),
		Where: "host (kernel " + k.Properties["release"] + ")", Scope: component.HostScope, Runtime: "loaded"}
	if len(n.per) == 0 && forKernel(v) && host.via != "" {
		// The records name a program, the builds the kernel: needed is
		// the program's, usable the kernel's.
		n = host
		r.Via, r.AppliedAs = host.via, "a kernel shield"
		if n.by != "" {
			n.by += ", applied as a kernel shield"
		}
	}
	switch {
	case len(p.Mitigates) == 0:
		r.Category = p.category()
	default:
		r.Needed, r.By, r.Why, r.PerCVE = n.needed, n.by, n.why, n.per
	}
	b, bid, named, why, unknown := usable(v, k)
	r.BuildUnknown = unknown
	switch {
	case b != nil:
		r.Build = buildRef(v, b)
	case !forKernel(v):
		r.NoBuild = "the package has no kernel build"
	case !named:
		r.NoBuild = kernelGap(v, k)
	default:
		r.NoBuild = cmp.Or(why, "no build holds")
	}
	nid := n.identity
	if nid < 0 || r.Via != "" {
		nid = bid
	}
	if nid >= 0 {
		r.Identity = k.IDs[nid].String()
	}
	return r, true
}

type matcher struct {
	inv  *component.Inventory
	recs *Records
}

// hostNeed is what the records of what a package mitigates say of the
// whole host: needed when they call any component of it needed, the
// kernel or a package of the host or of a container, installed or
// running; not needed when they name components and call none of them
// needed or unknown. It decides for a build that binds to something
// else than what the records name: a kernel shield, or a uprobe on a
// binary, for a vulnerability of a program. via names the component.
func (m *matcher) hostNeed(p *Package, recs *Records) verdict {
	out := verdict{needed: Unknown, identity: -1, per: map[string]Needed{}}
	if len(p.Mitigates) == 0 {
		return out
	}
	no, unknown := "", ""
	var noBy string
	ask := func(c component.Component, what string) bool {
		n := needed(p, recs, c)
		if len(n.per) == 0 {
			return false
		}
		switch n.needed {
		case Yes:
			out = verdict{needed: Yes, by: "needed for " + what + " (" + n.by + ")", via: what, identity: -1, per: n.per}
			return true
		case No:
			if no == "" {
				no, noBy = what, n.by
			}
			for k, v := range n.per {
				if out.per[k] == "" {
					out.per[k] = v
				}
			}
		default:
			if unknown == "" {
				unknown = what + ": " + n.why
			}
		}
		return false
	}
	if len(m.inv.Kernel.IDs) > 0 && ask(m.inv.Kernel, "linux "+m.inv.Kernel.Properties["release"]) {
		return out
	}
	for i := range m.inv.Components {
		l := &m.inv.Components[i]
		var at Result
		m.place(&at, l)
		if ask(l.Component, strings.TrimSpace(l.Name+" "+l.Version)+" at "+at.Where) {
			return out
		}
	}
	switch {
	case unknown != "":
		out.why, out.via = unknown, unknown
	case no != "":
		out.needed, out.by, out.via = No, "not needed for "+no+" ("+noBy+")", no
	}
	return out
}

// place fills in where a component is.
func (m *matcher) place(r *Result, l *component.Located) {
	r.Scope, r.Runtime, r.PIDs, r.Location, r.Rank = l.Scope, l.Runtime, l.PIDs, l.Location, l.Rank()
	if l.Scope == component.HostScope {
		r.Where = "host"
		return
	}
	k := m.inv.Containers[l.Scope]
	id := l.Scope
	if len(id) > 12 {
		id = id[:12]
	}
	// What is not known of a container is left out, not printed as "?".
	r.Where = strings.TrimSpace("container " + id + " " + k.Name)
	if k.Image != "" && k.Image != "unknown" {
		r.Where += " (" + k.Image + ")"
	}
	r.ContainerName, r.Image, r.Pod, r.Namespace = k.Name, k.Image, k.Pod, k.Namespace
}

// component is one package against one component; ok is false when
// neither a record of the package nor one of its builds is about it.
// listed is whether the report shows the result: where the package is
// needed, with its build or with "no build", and where a build holds
// though the records clear the component (the distribution's backport)
// or do not know it. What is not listed is still an answer about the
// component, and the plan asks for it before it unloads.
func (m *matcher) component(p *Package, v *Version, l *component.Located, recs *Records, host verdict) (r Result, listed, ok bool) {
	b, bid, named, why, unknown := usable(v, l.Component)
	if !named && (len(p.Mitigates) == 0 || kernelOnly(v)) {
		return Result{}, false, false
	}
	n := verdict{needed: Unknown, identity: -1}
	if len(p.Mitigates) > 0 {
		n = needed(p, recs, l.Component)
	}
	if !named && len(n.per) == 0 {
		return Result{}, false, false
	}
	r = Result{Package: p.Name, Display: p.Display(), Version: v.Version, CVEs: append([]string{}, p.Mitigates...),
		Category: CatRuntime, Component: l.Name, ComponentVersion: l.Version, Target: target(l.Component)}
	if named && len(n.per) == 0 && len(p.Mitigates) > 0 && host.via != "" {
		// The build binds this component and the records name another
		// one: a uprobe on a binary for a bug its package's records name.
		n = host
		r.Via, r.AppliedAs = host.via, "a patch of "+l.Name
		if n.by != "" {
			n.by += ", applied as " + r.AppliedAs
		}
	}
	if len(p.Mitigates) == 0 {
		r.Category = p.category()
	} else {
		r.Needed, r.By, r.Why, r.PerCVE = n.needed, n.by, n.why, n.per
	}
	m.place(&r, l)
	r.BuildUnknown = unknown
	switch {
	case b != nil:
		r.Build = buildRef(v, b)
		if l.Scope != component.HostScope && b.Runtime != "" {
			r.Access = access(p.Name, b.Runtime)
		}
	case !named:
		r.NoBuild = "no build for this " + l.Name
	default:
		r.NoBuild = "no build for this " + l.Name + " (" + cmp.Or(why, "no build holds") + ")"
	}
	nid := n.identity
	if nid < 0 || r.Via != "" {
		nid = bid
	}
	if nid >= 0 {
		r.Identity = l.IDs[nid].String()
		if upstream := l.IDs[len(l.IDs)-1]; upstream.Version != "" && r.ComponentVersion == "" {
			r.ComponentVersion = upstream.Version
		}
	}
	r.key = r.Package + "\x00" + r.Scope + "\x00" + r.Identity
	return r, b != nil || r.Needed == Yes, true
}

// distroPackage: the component is the package database's entry, not
// the file or the distribution found on disk.
func distroPackage(eco string) bool {
	return eco == "deb" || eco == "rpm" || eco == "apk"
}

// mostLive keeps one result per package, place and deciding identity:
// a distribution's package and what it ships are one thing, and the
// one that runs is the one shown. Running ones come first.
func mostLive(in []Result, eco map[int]string) []Result {
	at := map[string]int{}
	var out []Result
	var kept []int
	for i, r := range in {
		j, seen := at[r.key]
		if !seen {
			at[r.key] = len(out)
			out = append(out, r)
			kept = append(kept, i)
			continue
		}
		better := r.Rank < out[j].Rank ||
			(r.Rank == out[j].Rank && distroPackage(eco[kept[j]]) && !distroPackage(eco[i]))
		if better {
			out[j], kept[j] = r, i
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := &out[a], &out[b]
		if x.Rank != y.Rank {
			return x.Rank < y.Rank
		}
		if x.Package != y.Package {
			return x.Package < y.Package
		}
		return x.Where < y.Where
	})
	return out
}
