// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

const (
	Installed = 0
	InUse     = 1
	Loaded    = 2
)

var rtName = [...]string{"installed", "in-use", "loaded"}

// ckey is a component's key: its scope, its purl or eco/name@version,
// and what else tells two of them apart.
type ckey struct{ scope, id, extra string }

type Component struct {
	key       ckey
	ctype     string
	ecosystem string
	name      string
	version   string // "" = none
	purl      string // "" = none
	runtime   int
	hasParent bool
	// Small sets as slices: most components have one location, one
	// source, a few PIDs and props; 60k npm packages stay compact.
	locations []string
	sources   []string
	pids      []int
	props     []Prop
	children  []ckey
	// ids are the identities written for the component, most specific
	// first, when they are not its purl alone: a distribution's source
	// package before what it ships.
	ids      []string
	childSet map[ckey]bool // once children grow past a few
}

func addStr(s []string, x string) ([]string, bool) {
	for _, v := range s {
		if v == x {
			return s, false
		}
	}
	return append(s, x), true
}

func (c *Component) Prop(k string) (string, bool) {
	for _, p := range c.props {
		if p.k == k {
			return p.v, true
		}
	}
	return "", false
}

// SetProp sets a property, over one that is there.
func (c *Component) SetProp(k, v string) {
	for i := range c.props {
		if c.props[i].k == k {
			c.props[i].v = v
			return
		}
	}
	c.props = append(c.props, Prop{k, v})
}

type Inventory struct {
	comps []*Component
	byKey map[ckey]*Component
	// (scope, location) -> components with that location, for the
	// "mark everything at this path loaded" lookups.
	byLoc map[[2]string][]*Component
}

func newInventory() *Inventory {
	return &Inventory{byKey: map[ckey]*Component{}, byLoc: map[[2]string][]*Component{}}
}

type Prop struct{ k, v string }

// Add adds a component, or to the one with the same key: a location, a
// source, a higher run state, a pid. version and purl "" mean none. Of
// two values for one property the first stays; one with an empty value
// is kept but not written.
func (inv *Inventory) Add(scope, ctype, eco, name, version, purl, location, source string,
	runtime int, pid int, extra string, props ...Prop) *Component {
	id := purl
	if id == "" {
		v := version
		if v == "" {
			v = "None"
		}
		id = eco + "/" + name + "@" + v
	}
	k := ckey{scope, id, extra}
	c := inv.byKey[k]
	if c == nil {
		c = &Component{key: k, ctype: ctype, ecosystem: eco, name: name, version: version, purl: purl}
		inv.byKey[k] = c
		inv.comps = append(inv.comps, c)
	}
	if location != "" {
		var added bool
		if c.locations, added = addStr(c.locations, location); added {
			lk := [2]string{scope, location}
			inv.byLoc[lk] = append(inv.byLoc[lk], c)
		}
	}
	if source != "" {
		c.sources, _ = addStr(c.sources, source)
	}
	inv.Mark(c, runtime, pid)
	for _, p := range props {
		if _, ok := c.Prop(p.k); !ok {
			c.props = append(c.props, p)
		}
	}
	return c
}

// pid 0 = none.
func (inv *Inventory) Mark(c *Component, runtime int, pid int) {
	if runtime > c.runtime {
		c.runtime = runtime
	}
	if pid != 0 && runtime != Installed {
		for _, p := range c.pids {
			if p == pid {
				return
			}
		}
		c.pids = append(c.pids, pid)
	}
}

func (inv *Inventory) Link(parent, child *Component) {
	if parent == nil || child == nil {
		return
	}
	child.hasParent = true
	if parent.childSet == nil {
		for _, k := range parent.children {
			if k == child.key {
				return
			}
		}
		if len(parent.children) >= 16 {
			parent.childSet = make(map[ckey]bool, 32)
			for _, k := range parent.children {
				parent.childSet[k] = true
			}
		}
	} else if parent.childSet[child.key] {
		return
	}
	if parent.childSet != nil {
		parent.childSet[child.key] = true
	}
	parent.children = append(parent.children, child.key)
}

// ---- output ----------------------------------------------------------

// The document is written in cyclonedx-go's types.
type (
	JProp = cdx.Property
	JComp = cdx.Component
	JDep  = cdx.Dependency
)

// ancestor is a later identity as the CycloneDX component it has to be.
func ancestor(ctype, purl string) cdx.Component {
	a := cdx.Component{Type: cdx.ComponentType(ctype), Name: purl, PackageURL: purl}
	if p, err := component.ParsePURL(purl); err == nil {
		a.Name, a.Version = p.Name, p.Version
		if p.Namespace != "" && p.Type != "deb" && p.Type != "rpm" && p.Type != "apk" {
			a.Name = p.Namespace + "/" + p.Name
		}
	}
	return a
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

// toCycloneDX renders the components and their dependencies.
func (inv *Inventory) toCycloneDX() ([]JComp, []JDep) {
	comps := make([]JComp, 0, len(inv.comps))
	var deps []JDep
	for _, c := range inv.comps {
		if c.ecosystem == "file" && c.runtime == Installed {
			if b, _ := c.Prop("shirudo:build-id"); b == "" {
				continue
			}
		}
		e := JComp{BOMRef: bomRef(c.key), Type: cdx.ComponentType(c.ctype), Name: c.name, Version: c.version, PackageURL: c.purl}
		if len(c.ids) > 0 {
			e.PackageURL = c.ids[0]
			if len(c.ids) > 1 {
				var anc []cdx.Component
				for _, id := range c.ids[1:] {
					anc = append(anc, ancestor(c.ctype, id))
				}
				e.Pedigree = &cdx.Pedigree{Ancestors: &anc}
			}
		}
		if h, _ := c.Prop("shirudo:sha256"); h != "" {
			e.Hashes = &[]cdx.Hash{{Algorithm: cdx.HashAlgoSHA256, Value: h}}
		}
		props := []JProp{{Name: "shirudo:scope", Value: c.key.scope}, {Name: "shirudo:runtime", Value: rtName[c.runtime]},
			{Name: "shirudo:ecosystem", Value: c.ecosystem}}
		if len(c.pids) > 0 {
			ps := append([]int(nil), c.pids...)
			sort.Ints(ps)
			if len(ps) > 64 {
				ps = ps[:64]
			}
			ss := make([]string, len(ps))
			for i, p := range ps {
				ss[i] = strconv.Itoa(p)
			}
			props = append(props, JProp{Name: "shirudo:pids", Value: strings.Join(ss, ",")})
		}
		if len(c.sources) > 0 {
			props = append(props, JProp{Name: "shirudo:source", Value: strings.Join(sortedCopy(c.sources), ",")})
		}
		pk := append([]Prop(nil), c.props...)
		sort.Slice(pk, func(i, j int) bool { return pk[i].k < pk[j].k })
		for _, p := range pk {
			if p.v != "" && p.k != "shirudo:sha256" {
				props = append(props, JProp{Name: p.k, Value: p.v})
			}
		}
		e.Properties = &props
		if len(c.locations) > 0 {
			ls := sortedCopy(c.locations)
			if len(ls) > 16 {
				ls = ls[:16]
			}
			var occ []cdx.EvidenceOccurrence
			for _, l := range ls {
				occ = append(occ, cdx.EvidenceOccurrence{Location: l})
			}
			e.Evidence = &cdx.Evidence{Occurrences: &occ}
		}
		comps = append(comps, e)
		if len(c.children) > 0 {
			var d []string
			seen := map[string]bool{}
			for _, k := range c.children {
				if _, ok := inv.byKey[k]; ok {
					r := bomRef(k)
					if !seen[r] {
						seen[r] = true
						d = append(d, r)
					}
				}
			}
			sort.Strings(d)
			if len(d) > 0 {
				deps = append(deps, JDep{Ref: e.BOMRef, Dependencies: &d})
			}
		}
	}
	return comps, deps
}

// P is a property for Inventory.Add.
func P(k, v string) Prop { return Prop{k, v} }

// What a component is, for whoever adds to the inventory beside the
// language scan.
func (c *Component) Scope() string     { return c.key.scope }
func (c *Component) Ecosystem() string { return c.ecosystem }
func (c *Component) Name() string      { return c.name }
func (c *Component) Version() string   { return c.version }
func (c *Component) Purl() string      { return c.purl }
func (c *Component) Runtime() int      { return c.runtime }

// IDs are the identities written for the component: those set, or its
// purl; none for a component without a name.
func (c *Component) IDs() []string {
	if len(c.ids) > 0 || c.purl == "" {
		return c.ids
	}
	return []string{c.purl}
}

// SetIDs sets the identities, most specific first.
func (c *Component) SetIDs(ids []string) { c.ids = ids }

// Locations are where the component was found.
func (c *Component) Locations() []string { return c.locations }

// Location is the component's first location, "" without one.
func (c *Component) Location() string {
	if len(c.locations) == 0 {
		return ""
	}
	return c.locations[0]
}

// Components are the components so far, in the order they were added.
func (inv *Inventory) Components() []*Component { return inv.comps }

// CycloneDX renders every component. containerRef maps a container
// scope to its component's bom-ref: the components of that scope nobody
// depends on hang off it, the containers in the given order.
func (inv *Inventory) CycloneDX(containerRef map[string]string, order []string) ([]JComp, []JDep) {
	comps, deps := inv.toCycloneDX()
	top := map[string][]string{}
	out := map[string]bool{}
	for _, c := range comps {
		out[c.BOMRef] = true
	}
	for _, c := range inv.comps {
		if ref, ok := containerRef[c.key.scope]; ok && !c.hasParent {
			if r := bomRef(c.key); out[r] {
				top[ref] = append(top[ref], r)
			}
		}
	}
	var cdeps []JDep
	for _, sid := range order {
		ref := containerRef[sid]
		if d := top[ref]; len(d) > 0 {
			sort.Strings(d)
			d = slices.Compact(d)
			cdeps = append(cdeps, JDep{Ref: ref, Dependencies: &d})
		}
	}
	return comps, append(cdeps, deps...)
}
