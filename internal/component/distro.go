// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package component

import (
	"slices"
	"strings"
)

// distro is one row of the distribution table: how a distribution
// names itself in os-release, in OSV ecosystems and in package URLs.
type distro struct {
	osID      string   // os-release ID
	typ, ns   string   // purl type and namespace of its packages
	name      string   // the distro qualifier is name-<release>
	parts     int      // parts of VERSION_ID that make a release
	minor     bool     // major.minor is an update stream of its own
	supported []string // releases, or major.minor from which on; none: all
	rebuildOf string   // osID of the distribution it rebuilds
	// kernels are the source packages of the kernels the distribution
	// ships under its name; none: every kernel package of its is one.
	kernels []string
	osv     []osvName
	// codenames are the releases by the names the distribution's own
	// security data uses (Ubuntu's VEX, Debian's security tracker).
	codenames map[string]string
}

// osvName is an OSV ecosystem prefix; stream is set where the
// ecosystem is a minor release's own update stream.
type osvName struct {
	prefix string
	stream bool
}

// The one table. Releases not listed get no distro qualifier, so no
// record and no build names their packages or their kernel.
var distros = []distro{
	{osID: "ubuntu", typ: "deb", ns: "ubuntu", name: "ubuntu", parts: 2,
		supported: []string{"24.04", "26.04"}, osv: []osvName{{"Ubuntu:", false}},
		codenames: map[string]string{"noble": "24.04", "resolute": "26.04"}},
	{osID: "debian", typ: "deb", ns: "debian", name: "debian", parts: 1,
		supported: []string{"12", "13"}, osv: []osvName{{"Debian:", false}},
		codenames: map[string]string{"bookworm": "12", "trixie": "13"}},
	{osID: "rhel", typ: "rpm", ns: "redhat", name: "rhel", parts: 1, minor: true,
		supported: []string{"9.6", "10.0"}, kernels: []string{"kernel", "kernel-rt"},
		osv: []osvName{{"Red Hat:enterprise_linux:", false}, {"Red Hat:rhel_eus:", true},
			{"Red Hat:rhel_e4s:", true}, {"Red Hat:rhel_aus:", true}, {"Red Hat:rhel_tus:", true},
			{"Red Hat:enterprise_linux_eus:", true}}},
	{osID: "almalinux", typ: "rpm", ns: "almalinux", name: "almalinux", parts: 1,
		supported: []string{"9.6", "10.0"}, rebuildOf: "rhel", kernels: []string{"kernel", "kernel-rt"},
		osv: []osvName{{"AlmaLinux:", false}}},
	{osID: "rocky", typ: "rpm", ns: "rocky", name: "rocky", parts: 1,
		supported: []string{"9.6", "10.0"}, rebuildOf: "rhel", kernels: []string{"kernel", "kernel-rt"},
		osv: []osvName{{"Rocky Linux:", false}}},
	// Oracle ships two kernels: its rebuild of Red Hat's (kernel) and its
	// own (kernel-uek), which is no kernel of RHEL.
	{osID: "ol", typ: "rpm", ns: "oracle", name: "ol", parts: 1,
		supported: []string{"9.6", "10.0"}, rebuildOf: "rhel", kernels: []string{"kernel", "kernel-uek"}},
	{osID: "alpine", typ: "apk", ns: "alpine", name: "alpine", parts: 2,
		osv: []osvName{{"Alpine:v", false}}}, // containers only, any release
}

// Vendor is a distribution release as package URLs name it.
type Vendor struct {
	Type      string // deb, rpm, apk
	Namespace string // ubuntu, redhat, almalinux
	Distro    string // the distro qualifier: ubuntu-24.04, rhel-9
}

func row(osID string) *distro {
	for i := range distros {
		if distros[i].osID == osID {
			return &distros[i]
		}
	}
	return nil
}

func numbers(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ".") {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			break
		}
		out = append(out, p)
	}
	return out
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
		if n > 1<<20 {
			break
		}
	}
	return n
}

// supports: a release is listed as itself, or as major.minor from which
// on the major is supported.
func (d *distro) supports(v []string) bool {
	if len(d.supported) == 0 {
		return true
	}
	for _, s := range d.supported {
		w := numbers(s)
		if len(w) == d.parts {
			if strings.Join(v[:d.parts], ".") == s {
				return true
			}
			continue
		}
		if len(v) >= 1 && len(w) == 2 && v[0] == w[0] && (len(v) < 2 || atoi(v[1]) >= atoi(w[1])) {
			return true
		}
	}
	return false
}

// Vendors are the distribution identities of a root file system from
// its os-release ID and VERSION_ID, most specific first: the minor
// stream where the distribution has such, the release, then the same
// for the distribution it rebuilds. Empty for an unsupported one.
//
//	rhel 9.6       rhel-9.6, rhel-9
//	almalinux 9.6  almalinux-9, rhel-9
//	ubuntu 24.04   ubuntu-24.04
func Vendors(osID, versionID string) []Vendor {
	d := row(strings.ToLower(osID))
	v := numbers(versionID)
	if d == nil || len(v) < d.parts || !d.supports(v) {
		return nil
	}
	var out []Vendor
	if d.minor && len(v) > d.parts {
		out = append(out, Vendor{d.typ, d.ns, d.name + "-" + strings.Join(v[:d.parts+1], ".")})
	}
	out = append(out, Vendor{d.typ, d.ns, d.name + "-" + strings.Join(v[:d.parts], ".")})
	if up := row(d.rebuildOf); up != nil {
		out = append(out, Vendor{up.typ, up.ns, up.name + "-" + strings.Join(v[:up.parts], ".")})
	}
	return out
}

// VendorOf is the distribution release an OSV ecosystem name stands
// for. Red Hat's rolling streams, which RHEL 10 names by minor, are the
// major release; its extended streams are their minor.
//
//	Ubuntu:24.04:LTS                    ubuntu-24.04
//	Red Hat:enterprise_linux:9::baseos  rhel-9
//	Red Hat:enterprise_linux:10.1       rhel-10
//	Red Hat:rhel_eus:9.6::baseos        rhel-9.6
//
// false for an ecosystem the table does not hold, Ubuntu:Pro among
// them, and for a release it does not support: no inventory writes its
// distro, so its entries would only be carried.
func VendorOf(ecosystem string) (Vendor, bool) {
	for i := range distros {
		d := &distros[i]
		for _, o := range d.osv {
			rest, ok := strings.CutPrefix(ecosystem, o.prefix)
			if !ok {
				continue
			}
			rest, _, _ = strings.Cut(rest, ":")
			v := numbers(rest)
			n := d.parts
			if o.stream {
				n++
			}
			if len(v) < n || strings.Join(v, ".") != rest || !d.supports(v) {
				continue
			}
			return Vendor{d.typ, d.ns, d.name + "-" + strings.Join(v[:n], ".")}, true
		}
	}
	return Vendor{}, false
}

// VendorOfCodename is the release a codename stands for in the
// security data of the distribution whose packages have the purl
// namespace ns; false for one the table does not hold or support.
//
//	ubuntu resolute  ubuntu-26.04
//	debian trixie    debian-13
func VendorOfCodename(ns, codename string) (Vendor, bool) {
	for i := range distros {
		d := &distros[i]
		if d.ns != ns {
			continue
		}
		if r, ok := d.codenames[codename]; ok && d.supports(numbers(r)) {
			return Vendor{d.typ, d.ns, d.name + "-" + r}, true
		}
	}
	return Vendor{}, false
}

// ecosystems are the OSV names of the language ecosystems and their
// purl types.
var ecosystems = map[string]string{"PyPI": "pypi", "npm": "npm", "Maven": "maven",
	"Packagist": "composer", "Go": "golang", "crates.io": "cargo"}

// FromOSV is the package URL of an OSV package: its ecosystem and name
// turned into the form the inventory writes. false for an ecosystem
// matching does not read.
func FromOSV(ecosystem, name string) (PURL, bool) {
	if v, ok := VendorOf(ecosystem); ok {
		p, err := ParsePURL(PURL{Type: v.Type, Namespace: v.Namespace, Name: name}.String())
		return p.With("distro", v.Distro), err == nil
	}
	typ, ok := ecosystems[ecosystem]
	if !ok || name == "" {
		return PURL{}, false
	}
	if typ == "maven" {
		name = strings.Replace(name, ":", "/", 1)
	}
	ns, nm := "", name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		ns, nm = name[:i], name[i+1:]
	}
	p, err := ParsePURL(PURL{Type: typ, Namespace: ns, Name: nm}.String())
	return p, err == nil
}

// Package is an operating system package: the distribution's source
// package under each of its vendors, then what it is upstream, if known.
func Package(vendors []Vendor, source, version string, upstream ...PURL) Component {
	var c Component
	for _, v := range vendors {
		p := PURL{Type: v.Type, Namespace: v.Namespace, Name: source, Version: version}
		c.IDs = append(c.IDs, p.With("distro", v.Distro))
	}
	c.IDs = append(c.IDs, upstream...)
	return c
}

// KernelVersion is the numbers a kernel release starts with: the flavour
// and architecture after them say nothing about order.
//
//	6.8.0-149-generic             6.8.0-149
//	5.14.0-570.12.1.el9_6.x86_64  5.14.0-570.12.1
func KernelVersion(release string) string {
	i := 0
	for i < len(release) && (release[i] >= '0' && release[i] <= '9' || release[i] == '.' || release[i] == '-') {
		i++
	}
	return strings.TrimRight(release[:i], ".-")
}

// ships is whether a kernel built from a source package is one the
// vendor's distribution ships under its name.
func (v Vendor) ships(source string) bool {
	for i := range distros {
		if d := &distros[i]; d.typ == v.Type && d.ns == v.Namespace {
			return len(d.kernels) == 0 || slices.Contains(d.kernels, source)
		}
	}
	return false
}

// Kernel is the running kernel: the distribution's kernel source
// package (linux-hwe-6.14, kernel), which its advisories name, then
// pkg:generic/linux at the numbers of the release uname reports, for
// the distribution release and architecture, which builds bind to and
// shirudo itself can tell.
//
// A vendor names the kernel only where its table row has the source
// package as one of its kernels. Oracle's UEK is Oracle's package and no
// rebuild of Red Hat's: it has Oracle's identity, none of Red Hat's, and
// no distro on the last one, so no record of RHEL and no build for RHEL
// is about it. The same goes for a kernel from elsewhere (ELRepo's
// kernel-ml) on any of the family. A kernel no package owns has the
// last identity only, and one of an unsupported distribution has no
// distro on it. props gains "release", the release in full.
func Kernel(vendors []Vendor, source, sourceVersion, release, arch string, props map[string]string) Component {
	var c Component
	distro := ""
	if source != "" && sourceVersion != "" {
		var named []Vendor
		for i, v := range vendors {
			if !v.ships(source) {
				continue
			}
			named = append(named, v)
			if i == len(vendors)-1 {
				distro = v.Distro
			}
		}
		c = Package(named, source, sourceVersion)
	}
	run := PURL{Type: "generic", Name: "linux", Version: KernelVersion(release)}
	if arch != "" {
		run = run.With("arch", arch)
	}
	if distro != "" {
		run = run.With("distro", distro)
	}
	c.IDs = append(c.IDs, run)
	c.Properties = map[string]string{"release": release}
	for k, v := range props {
		c.Properties[k] = v
	}
	return c
}
