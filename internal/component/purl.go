// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package component holds the one noun of matching: a component, named
// by one or more package URLs and described by properties.
package component

import (
	"fmt"
	"strings"

	"github.com/package-url/packageurl-go"
)

// PURL is a package URL (https://github.com/package-url/purl-spec). The
// subpath is not kept: nothing matches on it.
type PURL struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
}

// lowerNames are the types whose namespace and name are not case
// sensitive, or are written in lower case by the purl specification
// (golang), and are lowered: NuGet ids compare without case, and OSV
// spells them as published (Newtonsoft.Json) while a .deps.json may not.
var lowerNames = map[string]bool{"deb": true, "apk": true, "composer": true, "npm": true,
	"pypi": true, "generic": true, "nuget": true, "golang": true}

// ParsePURL reads a package URL with packageurl-go, which decodes it and
// normalises what the specification says (the type and the qualifier
// keys lowered, the names of some types), and then as matching needs it:
// for the types that say so the namespace and name lowered, and a PyPI
// name normalised as PEP 503 says, every run of hyphens, underscores and
// dots to one hyphen. The subpath is dropped.
func ParsePURL(s string) (PURL, error) {
	if len(s) < 4 || !strings.EqualFold(s[:4], "pkg:") {
		return PURL{}, fmt.Errorf("purl %q: no pkg: scheme", s)
	}
	u, err := packageurl.FromString(s)
	if err != nil {
		return PURL{}, fmt.Errorf("purl %q: %v", s, err)
	}
	if strings.Contains(u.Name, "/") {
		return PURL{}, fmt.Errorf("purl %q: a name with a slash", s)
	}
	p := PURL{Type: u.Type, Namespace: u.Namespace, Name: u.Name, Version: u.Version}
	if lowerNames[p.Type] || p.Type == "rpm" {
		p.Namespace = strings.ToLower(p.Namespace)
	}
	if lowerNames[p.Type] {
		p.Name = strings.ToLower(p.Name)
	}
	if p.Type == "pypi" {
		p.Name = pep503(p.Name)
	}
	if len(u.Qualifiers) > 0 {
		p.Qualifiers = u.Qualifiers.Map()
	}
	return p, nil
}

// pep503 turns every run of hyphens, underscores and dots into one
// hyphen.
func pep503(name string) string {
	var b strings.Builder
	run := false
	for i := 0; i < len(name); i++ {
		switch c := name[i]; c {
		case '-', '_', '.':
			if !run {
				b.WriteByte('-')
			}
			run = true
		default:
			b.WriteByte(c)
			run = false
		}
	}
	return b.String()
}

// MustPURL is ParsePURL for a purl written in the source.
func MustPURL(s string) PURL {
	p, err := ParsePURL(s)
	if err != nil {
		panic(err)
	}
	return p
}

// String is the canonical form, qualifiers in key order (packageurl-go).
func (p PURL) String() string {
	return packageurl.NewPackageURL(p.Type, p.Namespace, p.Name, p.Version,
		packageurl.QualifiersFromMap(p.Qualifiers), "").ToString()
}

func (p PURL) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

func (p *PURL) UnmarshalText(b []byte) error {
	q, err := ParsePURL(string(b))
	if err == nil {
		*p = q
	}
	return err
}

// With is p with one qualifier set.
func (p PURL) With(key, value string) PURL {
	q := map[string]string{key: value}
	for k, v := range p.Qualifiers {
		if k != key {
			q[k] = v
		}
	}
	p.Qualifiers = q
	return p
}

// Component is one thing a mitigation can apply to: a package, a
// binary, the running kernel.
//
// IDs name it, most specific first: how it was distributed (the
// distribution's source package, which the distribution's advisories
// name), then what it is at run time (the upstream package a loader
// sees, the kernel release shirudo sees). In a CycloneDX document the
// first is the component's purl and the rest are pedigree.ancestors.
//
// Properties are facts observed on this host: build_id, bpf_lsm, btf,
// symtab, location, module.<name>, kconfig.<NAME>.
type Component struct {
	IDs        []PURL            `json:"ids"`
	Properties map[string]string `json:"properties,omitempty"`
}
