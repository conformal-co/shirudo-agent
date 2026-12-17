// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

// Spec is the list of CVEs to build records for, a JSON file
// (records/cves.json). Unknown keys are errors.
//
//	{"cves": [
//	  {"id": "CVE-2024-14040",
//	   "osv": ["GHSA-..."],
//	   "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}],
//	   "redhat": {"components": ["kernel"]},
//	   "summary": "...", "modified": "2026-11-29T00:00:00Z",
//	   "affected": [{"package": {"purl": "pkg:generic/nginx"},
//	                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.5.13"}, {"fixed": "1.26.2"}]}],
//	                 "database_specific": {"source": "shirudo", "urls": ["https://nginx.org/en/security_advisories.html"]}}]}
//	]}
type Spec struct {
	CVEs []CVE `json:"cves"`
}

// CVE says where one CVE's record comes from. OSV.dev is always asked
// for the CVE itself and for Ubuntu's and Debian's record of it, and
// for the language advisories those name.
type CVE struct {
	ID string `json:"id"`
	// OSV are further OSV record ids to read.
	OSV []string `json:"osv,omitempty"`
	// Advisories are packages of distributions that publish advisories
	// only (AlmaLinux, Rocky Linux): the advisories of each package
	// that name the CVE are read.
	Advisories []Advisory `json:"advisories,omitempty"`
	// RedHat, when present, has Red Hat's CSAF VEX document read.
	RedHat *RedHat `json:"redhat,omitempty"`
	// Summary stands in when no source has one.
	Summary string `json:"summary,omitempty"`
	// Modified is when Affected last changed (RFC 3339); it is needed
	// with Affected.
	Modified string `json:"modified,omitempty"`
	// Affected are entries written by hand, in the format of a record,
	// for what no feed has. Their source is "shirudo", and each names
	// the URLs it was written from in database_specific.urls; the cases
	// of testdata/hand-cases.json check it at releases of each branch.
	Affected []Affected `json:"affected,omitempty"`
}

// Advisory is a package in an OSV ecosystem.
type Advisory struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// RedHat picks from Red Hat's VEX document.
type RedHat struct {
	// Components are the source packages to keep; none: all.
	Components []string `json:"components,omitempty"`
}

// osvID is the shape of an id that may be put in a URL.
var osvID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$`)

// LoadSpec reads and checks a spec file.
func LoadSpec(path string) (*Spec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := ParseSpec(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return s, nil
}

// ParseSpec reads and checks a spec.
func ParseSpec(b []byte) (*Spec, error) {
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("text after the document")
	}
	seen := map[string]bool{}
	for i := range s.CVEs {
		c := &s.CVEs[i]
		if !cveID.MatchString(c.ID) {
			return nil, fmt.Errorf("cves[%d]: id %q is not a CVE id", i, c.ID)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("%s: listed twice", c.ID)
		}
		seen[c.ID] = true
		if err := c.check(); err != nil {
			return nil, fmt.Errorf("%s: %v", c.ID, err)
		}
	}
	return &s, nil
}

func (c *CVE) check() error {
	for _, id := range c.OSV {
		if !osvID.MatchString(id) {
			return fmt.Errorf("osv: %q is not a record id", id)
		}
	}
	for _, a := range c.Advisories {
		if a.Ecosystem == "" || a.Name == "" {
			return fmt.Errorf("advisories: an entry needs ecosystem and name")
		}
		if _, ok := component.FromOSV(a.Ecosystem, a.Name); !ok {
			return fmt.Errorf("advisories: ecosystem %q is not one matching reads", a.Ecosystem)
		}
	}
	if c.Modified != "" {
		if _, err := time.Parse(time.RFC3339, c.Modified); err != nil {
			return fmt.Errorf("modified %q is not an RFC 3339 time", c.Modified)
		}
	}
	if len(c.Affected) > 0 && c.Modified == "" {
		return fmt.Errorf("affected entries need \"modified\", the time they last changed")
	}
	for i := range c.Affected {
		if err := c.Affected[i].check(); err != nil {
			return fmt.Errorf("affected[%d]: %v", i, err)
		}
	}
	return nil
}

// check holds an entry written by hand to the format, and puts its
// purl in canonical form and "shirudo" as its source.
func (a *Affected) check() error {
	p, err := component.ParsePURL(a.Package.PURL)
	if err != nil {
		return err
	}
	if p.Version != "" {
		return fmt.Errorf("purl %q has a version: versions go in ranges", a.Package.PURL)
	}
	a.Package.PURL = p.String()
	for i := range a.Ranges {
		r := &a.Ranges[i]
		if r.Type == "" {
			r.Type = "ECOSYSTEM"
		}
		if r.Type != "ECOSYSTEM" {
			return fmt.Errorf("%s: range type %q, want ECOSYSTEM", a.Package.PURL, r.Type)
		}
		if len(r.Events) == 0 || r.Events[0].Introduced == "" {
			return fmt.Errorf("%s: a range starts with an introduced event", a.Package.PURL)
		}
		for _, e := range r.Events {
			n := 0
			for _, v := range []string{e.Introduced, e.Fixed, e.LastAffected} {
				if v != "" {
					n++
				}
			}
			if n != 1 {
				return fmt.Errorf("%s: an event is one of introduced, fixed, last_affected", a.Package.PURL)
			}
		}
	}
	if err := a.checkEvents(); err != nil {
		return err
	}
	if a.EcosystemSpecific != nil {
		if len(a.EcosystemSpecific.Properties) == 0 {
			a.EcosystemSpecific = nil
		} else {
			for k, vs := range a.EcosystemSpecific.Properties {
				if k == "" || len(vs) == 0 {
					return fmt.Errorf("%s: property %q needs a name and values", a.Package.PURL, k)
				}
			}
		}
	}
	if s := a.source(); s != "" && s != Shirudo {
		return fmt.Errorf("%s: source %q, want %q or none", a.Package.PURL, s, Shirudo)
	}
	// An entry nobody can check against what it was written from is not
	// knowledge: it names its sources.
	var urls []string
	if a.DatabaseSpecific != nil {
		urls = a.DatabaseSpecific.URLs
	}
	if len(urls) == 0 {
		return fmt.Errorf("%s: an entry written by hand names its sources: database_specific.urls", a.Package.PURL)
	}
	for _, u := range urls {
		if p, err := url.Parse(u); err != nil || p.Scheme != "https" || p.Host == "" {
			return fmt.Errorf("%s: database_specific.urls: %q is not an https URL", a.Package.PURL, u)
		}
	}
	a.DatabaseSpecific = &EntryOrigin{Source: Shirudo, URLs: urls}
	return nil
}
