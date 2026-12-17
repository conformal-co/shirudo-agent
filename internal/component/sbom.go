// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package component

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/conformal-co/shirudo-agent/internal/printable"
)

// Located is a component of an inventory with where it was found.
type Located struct {
	Component
	Name      string // as the inventory shows it: the binary package, the file
	Version   string
	Ecosystem string
	Scope     string // "host" or a container id
	Runtime   string // loaded, in-use, installed
	PIDs      string
	Location  string
}

// Rank orders run states: 0 loaded, 1 in use, 2 installed only.
func (l *Located) Rank() int {
	switch l.Runtime {
	case "loaded":
		return 0
	case "in-use":
		return 1
	case "installed":
		return 2
	}
	return 3
}

// Container is a container the inventory saw.
type Container struct {
	ID, Image, Name, Pod, Namespace string
}

// Scope is how much of the host, or of one container, the inventory
// read.
type Scope struct {
	// Complete is whether everything was read: the package databases,
	// every process, the whole walk. The inventory has to say so; a
	// scope it says nothing about is not complete.
	Complete bool
	// Running is whether what runs was read to the end: the package
	// databases and every process. The walk that finds what is only
	// installed may still have been cut short. Complete implies it.
	Running bool
	// Gaps say what was not read, in the collector's words.
	Gaps []string
}

// HostScope is the scope of what is not in a container.
const HostScope = "host"

// Inventory is what matching reads of an inventory SBOM.
type Inventory struct {
	Host       map[string]string // the host's facts, for reports
	Kernel     Component         // no identities: the SBOM has no kernel
	Containers map[string]Container
	Components []Located
	Unnamed    int // components left out: no purl, or one that cannot be read
	// Scopes are the host and every container the inventory looked at.
	Scopes map[string]Scope
	// Listed is whether Scopes holds every container there is: false
	// for an inventory of one container, or one that says nothing.
	Listed bool
	// Outside is what the inventory does not cover at all, in the
	// collector's words: processes with a root of their own that are
	// in no container.
	Outside []string
}

// Whether the inventory knows that nothing runs in a scope but what it
// lists as running.
const (
	Read    = iota // what runs in the scope was read to the end
	Gone           // the scope is not there any more: the container stopped
	Partial        // part of it was not read, or nobody can say
)

// Reading is how much the inventory knows of what runs in a scope,
// which is what the agent acts on. A container that a complete list of
// containers does not have is gone; one that an incomplete list does
// not have may still be there.
func (inv *Inventory) Reading(scope string) (state int, gaps []string) {
	s, ok := inv.Scopes[scope]
	switch {
	case ok && (s.Complete || s.Running):
		return Read, nil
	case ok && len(s.Gaps) > 0:
		return Partial, s.Gaps
	case ok:
		return Partial, []string{"the inventory does not say that it read all of it"}
	case scope != HostScope && inv.Listed:
		return Gone, nil
	}
	return Partial, []string{"not in this inventory"}
}

// Incomplete are the scopes that were not read to the end, in order.
func (inv *Inventory) Incomplete() []string {
	var out []string
	for id, s := range inv.Scopes {
		if !s.Complete {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// PropertyPrefix marks, among a CycloneDX component's properties, the
// ones matching reads: "shirudo:property:<name>" is property <name>.
const PropertyPrefix = "shirudo:property:"

// cdxComponent is a component of the document, cyclonedx-go's type.
type cdxComponent struct{ *cdx.Component }

func (c cdxComponent) properties() []cdx.Property {
	if c.Properties == nil {
		return nil
	}
	return *c.Properties
}

// props are the properties under a prefix, the first value of each.
func (c cdxComponent) props(prefix string) map[string]string {
	m := map[string]string{}
	for _, p := range c.properties() {
		if k, ok := strings.CutPrefix(p.Name, prefix); ok {
			if _, dup := m[k]; !dup {
				m[printable.Text(k)] = printable.Text(p.Value)
			}
		}
	}
	return m
}

// scope is what a scope's properties say of how much was read:
// shirudo:complete is "yes" for a scope read to the end,
// shirudo:running-complete for one whose package databases and
// processes were, and each shirudo:gap says what was not.
func (c cdxComponent) scope() Scope {
	var s Scope
	for _, p := range c.properties() {
		switch p.Name {
		case "shirudo:complete":
			s.Complete = p.Value == "yes"
		case "shirudo:running-complete":
			s.Running = p.Value == "yes"
		case "shirudo:gap":
			s.Gaps = append(s.Gaps, printable.Text(p.Value))
		}
	}
	return s
}

// readPURL is ParsePURL for a purl a container may have chosen: one
// with a character that is not printed as it is names nothing.
func readPURL(s string) (PURL, bool) {
	p, err := ParsePURL(s)
	if err != nil || !printable.Is(p.Namespace) || !printable.Is(p.Name) || !printable.Is(p.Version) {
		return p, false
	}
	for k, v := range p.Qualifiers {
		if !printable.Is(k) || !printable.Is(v) {
			return p, false
		}
	}
	return p, true
}

// component is the identities and properties as written: the purl, then
// pedigree.ancestors in order. An identity that cannot be read is left
// out.
func (c cdxComponent) component() Component {
	var out Component
	if p, ok := readPURL(c.PackageURL); ok {
		out.IDs = append(out.IDs, p)
	}
	if c.Pedigree != nil && c.Pedigree.Ancestors != nil {
		for _, a := range *c.Pedigree.Ancestors {
			if p, ok := readPURL(a.PackageURL); ok {
				out.IDs = append(out.IDs, p)
			}
		}
	}
	out.Properties = c.props(PropertyPrefix)
	return out
}

func (c cdxComponent) container() Container {
	p := c.props("shirudo:")
	k := Container{ID: p["container-id"], Image: printable.Text(c.Name), Name: p["name"],
		Pod: p["io.kubernetes.pod.name"], Namespace: p["io.kubernetes.pod.namespace"]}
	if k.Name == "" {
		var parts []string
		for _, v := range []string{k.Namespace, k.Pod, p["io.kubernetes.container.name"]} {
			if v != "" {
				parts = append(parts, v)
			}
		}
		k.Name = strings.Join(parts, "/")
	}
	return k
}

// samePackage: two identities name one package, whatever its version.
func samePackage(a, b PURL) bool {
	return a.Type == b.Type && a.Namespace == b.Namespace && a.Name == b.Name
}

// ReadCycloneDX reads an inventory SBOM as `shirudo-agent inventory`
// writes it. A component's identities are its purl and then its
// pedigree.ancestors, in order; its properties are those named
// shirudo:property:<name>. The kernel is the component of type
// operating-system. The reader derives nothing: what a distribution
// package is called upstream, and which release it belongs to, the
// collector wrote.
//
// How much was read is said per scope: shirudo:complete,
// shirudo:running-complete and shirudo:gap on the document's own
// component for the host and on each container, and
// shirudo:scopes-complete on the document's component for the list of
// containers. What the document does not say is not known.
//
// Every string of the document may be a container's: names, versions,
// locations and property values pass through printable.Text, and a purl
// that would need it is no identity.
//
// The host's other kernel packages (headers, modules, kernels installed
// but not booted) share the kernel's source package and are left out:
// the running kernel is the one that is judged.
//
// A document another tool wrote (Syft, Trivy) has none of the shirudo:
// properties: its components are taken as the host's and installed, of
// the ecosystem their purl's type names, components nested in others
// included, and nothing is said of how much was read.
func ReadCycloneDX(b []byte) (*Inventory, error) {
	var doc cdx.BOM
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("SBOM: %w", err)
	}
	if doc.BOMFormat != cdx.BOMFormat {
		return nil, fmt.Errorf("SBOM: not a CycloneDX document")
	}
	meta := cdxComponent{&cdx.Component{}}
	if doc.Metadata != nil && doc.Metadata.Component != nil {
		meta = cdxComponent{doc.Metadata.Component}
	}
	inv := &Inventory{Host: meta.props("shirudo:host:"), Containers: map[string]Container{},
		Scopes: map[string]Scope{HostScope: meta.scope()},
		Listed: meta.props("shirudo:")["scopes-complete"] == "yes"}
	for _, p := range meta.properties() {
		if p.Name == "shirudo:not-covered" {
			inv.Outside = append(inv.Outside, printable.Text(p.Value))
		}
	}
	for _, c := range flatten(doc.Components) {
		if c.Type == "container" {
			k := c.container()
			inv.Containers[k.ID] = k
			inv.Scopes[k.ID] = c.scope()
			continue
		}
		sp := c.props("shirudo:")
		l := Located{Component: c.component(), Name: printable.Text(c.Name), Version: printable.Text(c.Version),
			Ecosystem: sp["ecosystem"], Scope: sp["scope"], Runtime: sp["runtime"], PIDs: sp["pids"]}
		if _, ours := sp["scope"]; !ours {
			l.Scope, l.Runtime = HostScope, "installed"
			if len(l.IDs) > 0 {
				l.Ecosystem = l.IDs[0].Type
			}
		}
		if c.Type == "operating-system" && l.Scope == "host" {
			inv.Kernel = l.Component
			continue
		}
		if len(l.IDs) == 0 {
			inv.Unnamed++
			continue
		}
		if c.Evidence != nil && c.Evidence.Occurrences != nil && len(*c.Evidence.Occurrences) > 0 {
			l.Location = printable.Text((*c.Evidence.Occurrences)[0].Location)
			if _, ok := l.Properties["location"]; !ok {
				l.Properties["location"] = l.Location
			}
		}
		inv.Components = append(inv.Components, l)
	}
	if len(inv.Kernel.IDs) > 1 {
		kept := inv.Components[:0]
		for _, l := range inv.Components {
			if l.Scope != "host" || !samePackage(l.IDs[0], inv.Kernel.IDs[0]) {
				kept = append(kept, l)
			}
		}
		inv.Components = kept
	}
	return inv, nil
}

// flatten is the components of a document and those nested in them,
// depth first.
func flatten(cs *[]cdx.Component) []cdxComponent {
	if cs == nil {
		return nil
	}
	var out []cdxComponent
	for i := range *cs {
		c := &(*cs)[i]
		out = append(out, cdxComponent{c})
		out = append(out, flatten(c.Components)...)
	}
	return out
}
