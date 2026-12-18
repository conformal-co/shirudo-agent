// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package match answers, for an inventoried host, which packages of the
// catalog are needed and which of their builds is usable. Both are
// predicate.Resolve: needed against the "affected" entries of the
// vulnerability records a package mitigates, usable against the
// binds_to of its builds, in order.
package match

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
	"github.com/conformal-co/shirudo-agent/internal/printable"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// Catalog is what the registry offers, as the agent read it from the
// signed OCI indexes (package feed): packages, the versions it fetched,
// and for each version the builds with what each binds to.
type Catalog struct {
	// Generation is the entry point's, for messages.
	Generation int64     `json:"generation,omitempty"`
	Packages   []Package `json:"packages"`
	// Listed are the names and aliases the registry's signed entry point
	// lists; nil when the catalog is not read from one. A package the
	// entry point no longer lists is known to be gone from the registry;
	// one it lists that the catalog lacks (its indexes not fetched,
	// expired or not readable) is not known.
	Listed map[string]bool `json:"-"`
}

// Unlisted is whether the registry's signed entry point is known not to
// list a package name.
func (c *Catalog) Unlisted(name string) bool {
	return c != nil && c.Listed != nil && !c.Listed[name]
}

// Gone says how it is known that the registry no longer offers a
// package: its signed entry point does not list it. "" when that is not
// known.
func (c *Catalog) Gone(name string) string {
	if c.Unlisted(name) {
		return fmt.Sprintf("the registry's signed entry point (generation %d) no longer lists it", c.Generation)
	}
	return ""
}

// Package is one mitigation under its name.
type Package struct {
	Name string `json:"name"`
	// Aliases are other names the operator may use for it in the policy
	// and with approve and deny: the bug's nickname beside the CVE id.
	Aliases []string `json:"aliases,omitempty"`
	Summary string   `json:"summary,omitempty"`
	// Title is the entry point's display name, "" when it has none.
	Title string `json:"title,omitempty"`
	// Kind is the index's dev.shirudo.package.kind: cve, hardening,
	// runtime-loader or support.
	Kind string `json:"kind,omitempty"`
	// Mitigates are the vulnerabilities it refuses; none for hardening,
	// which is offered wherever a build is usable.
	Mitigates []string  `json:"mitigates,omitempty"`
	Versions  []Version `json:"versions"`
}

// Version is one release of a package: its signed index.
type Version struct {
	Version string `json:"version"`
	// Builds are tried in order; the first whose binds_to holds for a
	// component is the one for it. A version without builds is
	// withdrawn.
	Builds []Build `json:"builds"`
	// Withdrawn is why builds left the signed index
	// (dev.shirudo.withdrawn): "superseded-by-fix", for one.
	Withdrawn string `json:"withdrawn,omitempty"`
}

// Modes of a build.
const (
	Enforce = "enforce"
	Audit   = "audit"
)

// Build is one signed build of a version: one manifest of the index,
// an upstream bpm package as it is.
type Build struct {
	// Name is the variant (dev.shirudo.build.variant), a label for
	// messages and part of Tag.
	Name   string `json:"name"`
	Digest string `json:"digest"` // the build manifest's
	// Tag is <version>-<variant>, by which `shirudo bpm install` takes
	// it: upstream bpm takes no digest reference.
	Tag string `json:"tag"`
	// Mode is enforce, or audit for the build that only counts what it
	// would refuse (dev.shirudo.build.mode).
	Mode string `json:"mode,omitempty"`
	Arch string `json:"arch,omitempty"`
	// BindsTo is what the build was written and tested for.
	BindsTo predicate.Predicate `json:"binds_to"`
	// Requires is a package that must be loaded with it: the loader of
	// its language.
	Requires string `json:"requires,omitempty"`
	// Runtime is the language whose loader applies it (python, node,
	// php, java); empty for BPF.
	Runtime string `json:"runtime,omitempty"`
}

// The shapes a catalog's strings are held to before they are printed,
// compared or handed to shirudo as arguments. A name never starts with
// a hyphen, so it is never taken for an option.
var (
	nameShape   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	idShape     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$`)
	digestShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// A release: major.minor.patch, nothing after it, since a build's
	// tag is the release with -<variant>.
	semverShape = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	// A variant goes into a tag, and upstream bpm takes the tag as the
	// installed version: letters, digits, . _ -.
	variantShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// IsRelease is whether a tag is a release version, not a build's tag.
func IsRelease(tag string) bool { return semverShape.MatchString(tag) }

// runtimes are the languages a loader applies builds of. Ruby and .NET
// are roadmap: a build for them is refused, as any other runtime is.
var runtimes = []string{"", "python", "node", "php", "java"}

// kinds are the package kinds of the index annotation. A package of
// any other kind is refused (Check): what the agent does not know it
// does not take for one of these.
var kinds = []string{"", "cve", "hardening", KindLoader, KindSupport}

// line is whether a string is one line of text of at most max bytes
// that is printed as it is.
func line(s string, max int) bool { return len(s) <= max && printable.Is(s) }

func (b *Build) check(version string) error {
	switch {
	case b.BindsTo.PURL.Type == "" || b.BindsTo.PURL.Version != "":
		return fmt.Errorf("build %q: binds-to needs a purl without a version", printable.Text(b.Name))
	case !variantShape.MatchString(b.Name):
		return fmt.Errorf("build %q: the variant is not letters, digits and . _ -", printable.Text(b.Name))
	case b.Tag != version+"-"+b.Name:
		return fmt.Errorf("build %s: tag %q, want %s-%s", b.Name, printable.Text(b.Tag), version, b.Name)
	case !digestShape.MatchString(b.Digest):
		return fmt.Errorf("build %s: digest %q is not sha256: and 64 hex digits", b.Name, printable.Text(b.Digest))
	case b.Mode != Enforce && b.Mode != Audit:
		return fmt.Errorf("build %s: mode %q, not enforce or audit", b.Name, printable.Text(b.Mode))
	case b.Requires != "" && !nameShape.MatchString(b.Requires):
		return fmt.Errorf("build %s: requires %q is not a package name", b.Name, printable.Text(b.Requires))
	case !slices.Contains(runtimes, b.Runtime):
		return fmt.Errorf("build %s: runtime %q", b.Name, printable.Text(b.Runtime))
	case !line(b.Arch, 32):
		return fmt.Errorf("build %s: an architecture that is not one line", b.Name)
	}
	if _, byContent := b.BindsTo.Properties[component.FileSHA256]; byContent {
		if _, ok := component.FilePath(b.BindsTo.PURL); !ok {
			return fmt.Errorf("build %s: binds to %s by content: that needs pkg:generic/<base name>?path=<absolute path>",
				b.Name, component.FileSHA256)
		}
	}
	for k, vs := range b.BindsTo.Properties {
		if !line(k, 128) || len(vs) == 0 {
			return fmt.Errorf("build %s: binds-to property %q needs a name and values", b.Name, printable.Text(k))
		}
		for _, v := range vs {
			if !line(v, 256) {
				return fmt.Errorf("build %s: binds-to property %q: a value is not one line of text", b.Name, printable.Text(k))
			}
		}
	}
	for _, r := range b.BindsTo.Ranges {
		if !line(r.Introduced, 128) || !line(r.Fixed, 128) || !line(r.LastAffected, 128) {
			return fmt.Errorf("build %s: a range is not one line of text", b.Name)
		}
	}
	return nil
}

func (v *Version) check() error {
	if !semverShape.MatchString(v.Version) {
		return fmt.Errorf("version %q is not major.minor.patch", printable.Text(v.Version))
	}
	seen := map[string]bool{}
	for i := range v.Builds {
		if err := v.Builds[i].check(v.Version); err != nil {
			return fmt.Errorf("%s: %w", v.Version, err)
		}
		if seen[v.Builds[i].Tag] {
			return fmt.Errorf("%s: variant %s is there twice", v.Version, v.Builds[i].Name)
		}
		seen[v.Builds[i].Tag] = true
	}
	return nil
}

// Check holds a catalog to its shapes. A name or alias may stand for
// one package only; names, aliases, vulnerability ids, versions,
// variants and digests have their shape; a version is there once;
// every binds-to names something; and every string is one line of text
// that is printed as it is. What the registry signed is checked all the
// same: nothing in it is to be taken for an option of shirudo or for a
// line of the agent's own output.
func (c *Catalog) Check() error {
	names := map[string]string{}
	claim := func(name, pkg string) error {
		if !nameShape.MatchString(name) {
			return fmt.Errorf("catalog: package %q: %q is not a name: letters, digits and . _ + -, not starting with one of those",
				printable.Text(pkg), printable.Text(name))
		}
		if other, taken := names[name]; taken {
			return fmt.Errorf("catalog: %q names both %s and %s", name, other, pkg)
		}
		names[name] = pkg
		return nil
	}
	for i := range c.Packages {
		p := &c.Packages[i]
		if err := claim(p.Name, p.Name); err != nil {
			return err
		}
		for _, a := range p.Aliases {
			if err := claim(a, p.Name); err != nil {
				return err
			}
		}
		if !line(p.Summary, 1024) || !line(p.Title, 64) {
			return fmt.Errorf("catalog: package %s: the summary or the title is not one line of text", p.Name)
		}
		if !slices.Contains(kinds, p.Kind) {
			return fmt.Errorf("catalog: package %s: kind %q", p.Name, printable.Text(p.Kind))
		}
		for _, id := range p.Mitigates {
			if !idShape.MatchString(id) {
				return fmt.Errorf("catalog: package %s: mitigates %q is not a vulnerability id", p.Name, printable.Text(id))
			}
		}
		seen := map[string]bool{}
		for j := range p.Versions {
			v := &p.Versions[j]
			if err := v.check(); err != nil {
				return fmt.Errorf("catalog: package %s: %w", p.Name, err)
			}
			if seen[v.Version] {
				return fmt.Errorf("catalog: package %s: version %s is there twice", p.Name, v.Version)
			}
			seen[v.Version] = true
		}
	}
	return nil
}

// Withdrawn is whether the build installed under tag is known to be
// withdrawn: the signed index of its version is there and does not
// list it. A version the agent has no index of says nothing.
func (c *Catalog) Withdrawn(name, tag string) bool {
	p := c.Find(name)
	if p == nil {
		return false
	}
	for i := range p.Versions {
		v := &p.Versions[i]
		if !strings.HasPrefix(tag, v.Version+"-") {
			continue
		}
		return !slices.ContainsFunc(v.Builds, func(b Build) bool { return b.Tag == tag })
	}
	return false
}

// Build is the build of a package under a tag, nil when no index the
// agent has lists it.
func (c *Catalog) Build(name, tag string) *Build {
	p := c.Find(name)
	if p == nil {
		return nil
	}
	for i := range p.Versions {
		for j := range p.Versions[i].Builds {
			if b := &p.Versions[i].Builds[j]; b.Tag == tag {
				return b
			}
		}
	}
	return nil
}

// Version is the version of a package, nil when the agent has no index
// of it.
func (p *Package) Version(v string) *Version {
	for i := range p.Versions {
		if p.Versions[i].Version == v {
			return &p.Versions[i]
		}
	}
	return nil
}

// Find is the package a name or an alias stands for.
func (c *Catalog) Find(name string) *Package {
	if c == nil {
		return nil
	}
	for i := range c.Packages {
		p := &c.Packages[i]
		if p.Name == name {
			return p
		}
		for _, a := range p.Aliases {
			if a == name {
				return p
			}
		}
	}
	return nil
}

// KindLoader is the kind of a language's loader (python-runtime,
// php-runtime): it refuses nothing by itself and is loaded with the
// builds that require it, never for itself.
const KindLoader = "runtime-loader"

// Loader is whether a package is a loader: its kind says so, or a
// build of the catalog requires it.
func (c *Catalog) Loader(p *Package) bool {
	if p.Kind == KindLoader {
		return true
	}
	for i := range c.Packages {
		for _, v := range c.Packages[i].Versions {
			for _, b := range v.Builds {
				if b.Requires == p.Name {
					return true
				}
			}
		}
	}
	return false
}

// Canonical is the package name a name or alias stands for; a name the
// catalog does not have is returned as it is.
func (c *Catalog) Canonical(name string) string {
	if p := c.Find(name); p != nil {
		return p.Name
	}
	return name
}

// Display is how a package is printed: its name, and its first alias
// in brackets, "cve-2026-31431 (copy-fail)".
func (c *Catalog) Display(name string) string {
	if p := c.Find(name); p != nil {
		return p.Display()
	}
	return name
}

// Display is the name with the first alias.
func (p *Package) Display() string {
	if len(p.Aliases) > 0 {
		return p.Name + " (" + p.Aliases[0] + ")"
	}
	return p.Name
}

// Newest is the highest version that has builds, nil without one.
func (p *Package) Newest() *Version {
	var best *Version
	for i := range p.Versions {
		v := &p.Versions[i]
		if len(v.Builds) == 0 {
			continue
		}
		if best == nil || version.Compare(version.SemVer, v.Version, best.Version) > 0 {
			best = v
		}
	}
	return best
}

// NewestIn is the highest version of a major that has builds.
func (p *Package) NewestIn(major string) *Version {
	var best *Version
	for i := range p.Versions {
		v := &p.Versions[i]
		if len(v.Builds) == 0 || !strings.HasPrefix(v.Version, major+".") {
			continue
		}
		if best == nil || version.Compare(version.SemVer, v.Version, best.Version) > 0 {
			best = v
		}
	}
	return best
}

// enforcing are the builds a component is matched against, in order:
// the enforce builds of the host's architecture. An audit build is the
// counterpart of one of them (Counterpart), never chosen for itself.
func (v *Version) enforcing() []*Build {
	var out []*Build
	for i := range v.Builds {
		if v.Builds[i].Mode != Audit {
			out = append(out, &v.Builds[i])
		}
	}
	return out
}

// Counterpart is the audit build of an enforce build: the one of the
// same architecture that binds to the same.
func (v *Version) Counterpart(b *Build) *Build {
	want, _ := json.Marshal(b.BindsTo)
	for i := range v.Builds {
		a := &v.Builds[i]
		if a.Mode != Audit || a.Arch != b.Arch {
			continue
		}
		if got, _ := json.Marshal(a.BindsTo); string(got) == string(want) {
			return a
		}
	}
	return nil
}

// Records are the vulnerability records by the ids they are known under.
type Records struct {
	byID     map[string][]*predicate.Record
	affected map[string][]predicate.Predicate
	n        int
	stale    string
}

// NewRecords indexes records by id, alias and upstream id.
func NewRecords(recs []*predicate.Record) *Records {
	r := &Records{byID: map[string][]*predicate.Record{}, affected: map[string][]predicate.Predicate{}, n: len(recs)}
	for _, rec := range recs {
		seen := map[string]bool{}
		for _, id := range rec.CVEs() {
			if id = strings.ToUpper(id); id != "" && !seen[id] {
				seen[id] = true
				r.byID[id] = append(r.byID[id], rec)
			}
		}
	}
	return r
}

// NoRecords are records that cannot be used, with the reason: not
// there, too old, not the operator's. Every question to them is
// unknown, and the reason is given with each answer.
func NoRecords(why string) *Records {
	r := NewRecords(nil)
	r.stale = why
	return r
}

// Stale is why the records are not used; "" when they are.
func (r *Records) Stale() string {
	if r == nil {
		return "there are none"
	}
	return r.stale
}

// Len is the number of records.
func (r *Records) Len() int {
	if r == nil {
		return 0
	}
	return r.n
}

// Has is whether there is a record of a vulnerability.
func (r *Records) Has(id string) bool {
	return r != nil && len(r.byID[strings.ToUpper(id)]) > 0
}

// whyMissing says why vulnerabilities have no record.
func (r *Records) whyMissing(ids []string) string {
	if why := r.Stale(); why != "" {
		return "the records are not used: " + why
	}
	return "no record of " + strings.Join(ids, ", ")
}

// Affected are the entries of every record of a vulnerability.
func (r *Records) Affected(id string) []predicate.Predicate {
	if r == nil {
		return nil
	}
	id = strings.ToUpper(id)
	out, done := r.affected[id]
	if !done {
		for _, rec := range r.byID[id] {
			out = append(out, rec.Predicates()...)
		}
		r.affected[id] = out
	}
	return out
}

// cveName is a package named after the CVE it refuses.
var cveName = regexp.MustCompile(`^cve-[0-9]{4}-[0-9]+$`)

// Label is the name people know a package by: the CVE id of a package
// named after one, "CVE-2026-143945", else the package's name.
func Label(name string) string {
	if cveName.MatchString(name) {
		return strings.ToUpper(name)
	}
	return name
}

// Title is a few words on a package: the entry point's display name,
// else its first alias, else the start of its summary; "" for a package
// the catalog does not have.
func (c *Catalog) Title(name string) string {
	p := c.Find(name)
	switch {
	case p == nil:
		return ""
	case p.Title != "":
		return p.Title
	case len(p.Aliases) > 0:
		return p.Aliases[0]
	}
	s := p.Summary
	for _, sep := range []string{" (", ", ", "; ", ": ", " - "} {
		s, _, _ = strings.Cut(s, sep)
	}
	const max = 28
	if len(s) <= max {
		return s
	}
	if i := strings.LastIndexByte(s[:max+1], ' '); i > 0 {
		return s[:i]
	}
	return strings.ToValidUTF8(s[:max], "")
}
