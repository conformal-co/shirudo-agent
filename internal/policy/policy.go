// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package policy reads /etc/shirudo/policy.toml: what the agent may load
// by itself, what it loads in audit first, and what it asks for.
//
//	[auto]
//	cve = "on"            # kernel CVE shields
//	runtime = "ask"       # runtime patches (Python, Node.js, PHP, Java)
//	hardening = "audit"   # shields that fix no CVE
//	promote_after = "7d"  # audit -> enforce once this long without an audit hit
//	majors = "ask"        # a new major version of a loaded shield
//	exclude = ["name"]    # never loaded, whatever the category says
//
//	[registry]
//	url = "oci://registry.conformal.co/conformal"  # the namespace (docs/registry.md)
//	keys = "/etc/shirudo/data-keys.pem"  # the data keys its documents are signed with
//	credentials = "/etc/shirudo/registry-credentials"  # user:password, for a mirror that asks
//	interval = "1h"         # how often the registry is asked
//
// Any other table or key is an error (Parse).
//
// Audit and enforce are two signed builds of a package; [auto] chooses
// between them. Packages have no parameters.
//
// The policy says what is loaded and whether signatures count, so the
// file is read only when nobody but root, or the agent's user, can
// write it or a directory above it.
package policy

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/trusted"
)

// Mode is what the agent does with a shield of a category.
type Mode string

const (
	On    Mode = "on"    // load, enforcing
	Ask   Mode = "ask"   // list it; load once approved
	Audit Mode = "audit" // load in audit, promote to enforce after PromoteAfter
	Off   Mode = "off"   // never load
)

// Policy is the operator's answers.
type Policy struct {
	CVE, Runtime, Hardening Mode
	PromoteAfter            time.Duration
	Majors                  Mode // on, ask or off
	Exclude                 []string
	// Registry is the namespace, oci://<registry>/<path>.
	Registry string
	// Keys is the PEM file of the data keys the registry's documents
	// are signed with; Credentials a file "user:password", or "".
	Keys        string
	Credentials string
	Interval    time.Duration
}

// The installer's defaults.
const (
	DefaultRegistry = "oci://registry.conformal.co/conformal"
	DefaultKeys     = "/etc/shirudo/data-keys.pem"
)

// Default is the installer's defaults.
func Default() Policy {
	return Policy{CVE: On, Runtime: Ask, Hardening: Audit, PromoteAfter: 7 * 24 * time.Hour, Majors: Ask,
		Registry: DefaultRegistry, Keys: DefaultKeys, Interval: time.Hour}
}

// Load reads path; a missing file is the default policy.
func Load(path string) (Policy, error) {
	data, err := trusted.ReadFile(path)
	if os.IsNotExist(err) {
		return Default(), nil
	}
	if err != nil {
		return Policy{}, err
	}
	return Parse(data)
}

// ParseDuration takes Go durations and a day suffix: "7d", "36h", "90m".
func ParseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(s, "d"), 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("duration %q", s)
		}
		return time.Duration(n * 24 * float64(time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("duration %q", s)
	}
	return d, nil
}

func parseMode(key, v string, allowed ...Mode) (Mode, error) {
	for _, m := range allowed {
		if Mode(v) == m {
			return m, nil
		}
	}
	return "", fmt.Errorf("%s = %q: not one of %v", key, v, allowed)
}

// file is the policy file as the agent reads it: these keys and no
// others. A key that is not there (nil) keeps its default.
type file struct {
	Auto struct {
		CVE          *string   `toml:"cve"`
		Runtime      *string   `toml:"runtime"`
		Hardening    *string   `toml:"hardening"`
		PromoteAfter *string   `toml:"promote_after"`
		Majors       *string   `toml:"majors"`
		Exclude      *[]string `toml:"exclude"`
	} `toml:"auto"`
	Registry struct {
		URL         *string `toml:"url"`
		Keys        *string `toml:"keys"`
		Credentials *string `toml:"credentials"`
		Interval    *string `toml:"interval"`
	} `toml:"registry"`
}

// goneRegistryKeys are keys of [registry] that earlier versions read.
var goneRegistryKeys = []string{"catalog", "records", "signatures", "max_age"}

// Parse reads the policy, TOML (BurntSushi/toml): the tables [auto] and
// [registry], string values, exclude a list of strings. A table or key
// the agent does not read is an error that names it, so that a typo, or
// a key this agent does not have, neither leaves a default in force
// unseen nor has the policy used in part.
func Parse(data []byte) (Policy, error) {
	p := Default()
	var f file
	md, err := toml.Decode(string(data), &f)
	if err != nil {
		return p, fmt.Errorf("policy: %w", err)
	}
	if err := unknown(md.Undecoded()); err != nil {
		return p, err
	}
	all := []Mode{On, Ask, Audit, Off}
	mode := func(m *Mode, key string, allowed ...Mode) func(string) error {
		return func(v string) (err error) {
			*m, err = parseMode(key, v, allowed...)
			return err
		}
	}
	a, r := &f.Auto, &f.Registry
	for _, k := range []struct {
		section string
		v       *string
		set     func(string) error
	}{
		{"auto", a.CVE, mode(&p.CVE, "cve", all...)},
		{"auto", a.Runtime, mode(&p.Runtime, "runtime", all...)},
		{"auto", a.Hardening, mode(&p.Hardening, "hardening", all...)},
		{"auto", a.Majors, mode(&p.Majors, "majors", On, Ask, Off)},
		{"auto", a.PromoteAfter, func(v string) (err error) {
			p.PromoteAfter, err = ParseDuration(v)
			return err
		}},
		{"registry", r.URL, func(v string) error {
			// As the view names it: oci://host/ns/ is oci://host/ns.
			ns, err := registry.ParseNamespace(v)
			if err != nil {
				return fmt.Errorf("url = %q: oci://<registry>/<namespace>", v)
			}
			p.Registry = ns.String()
			return nil
		}},
		{"registry", r.Keys, func(v string) error {
			if !strings.HasPrefix(v, "/") {
				return fmt.Errorf("keys = %q: an absolute path", v)
			}
			p.Keys = v
			return nil
		}},
		{"registry", r.Credentials, func(v string) error {
			if v != "" && !strings.HasPrefix(v, "/") {
				return fmt.Errorf("credentials = %q: an absolute path", v)
			}
			p.Credentials = v
			return nil
		}},
		{"registry", r.Interval, func(v string) (err error) {
			p.Interval, err = ParseDuration(v)
			if err == nil && p.Interval < time.Minute {
				err = fmt.Errorf("interval = %q: at least 1m", v)
			}
			return err
		}},
	} {
		if k.v == nil {
			continue
		}
		if err := k.set(*k.v); err != nil {
			return p, fmt.Errorf("policy [%s]: %w", k.section, err)
		}
	}
	if a.Exclude != nil {
		p.Exclude = append([]string{}, *a.Exclude...)
	}
	return p, nil
}

// unknown is the error for the keys the decoder did not read (its
// undecoded keys), each named; a key below one already named is not
// named again. nil when there are none.
func unknown(keys []toml.Key) error {
	var names []string
	for _, k := range keys {
		switch {
		case k[0] == "parameters":
			return fmt.Errorf("policy: [parameters.*]: packages have no parameters any more; " +
				"audit or enforce is chosen by [auto]")
		case len(k) == 2 && k[0] == "registry" && slices.Contains(goneRegistryKeys, k[1]):
			return fmt.Errorf("policy [registry]: %s in [registry] is gone: the registry is an OCI namespace (url), "+
				"its documents always signed (keys), and they expire by themselves", k[1])
		}
		name := k.String()
		if !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(name, n+".") }) {
			names = append(names, name)
		}
	}
	switch len(names) {
	case 0:
		return nil
	case 1:
		return fmt.Errorf("policy: unknown key %s: not a key of this agent's policy, "+
			"and a policy is refused rather than read in part", names[0])
	}
	return fmt.Errorf("policy: unknown keys %s: not keys of this agent's policy, "+
		"and a policy is refused rather than read in part", strings.Join(names, ", "))
}

// String is the policy as the file spells it.
func (p Policy) String() string {
	q := strconv.Quote
	ex := make([]string, len(p.Exclude))
	for i, e := range p.Exclude {
		ex[i] = q(e)
	}
	return fmt.Sprintf("[auto]\ncve = %s\nruntime = %s\nhardening = %s\npromote_after = %s\nmajors = %s\nexclude = [%s]\n\n"+
		"[registry]\nurl = %s\nkeys = %s\ncredentials = %s\ninterval = %s\n",
		q(string(p.CVE)), q(string(p.Runtime)), q(string(p.Hardening)), q(p.PromoteAfter.String()), q(string(p.Majors)),
		strings.Join(ex, ", "), q(p.Registry), q(p.Keys), q(p.Credentials), q(p.Interval.String()))
}
