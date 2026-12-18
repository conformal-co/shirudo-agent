// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

const e2e = "../../testdata/e2e"

func load(t testing.TB) (*component.Inventory, *Catalog, *Records) {
	t.Helper()
	b, err := os.ReadFile(e2e + "/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(b)
	if err != nil {
		t.Fatal(err)
	}
	if b, err = os.ReadFile(e2e + "/catalog.json"); err != nil {
		t.Fatal(err)
	}
	c, err := parseCatalog(b)
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(e2e + "/records/*.json")
	var recs []*predicate.Record
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		r, err := predicate.ParseRecord(b)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		recs = append(recs, r)
	}
	if len(recs) != 6 {
		t.Fatalf("%d records", len(recs))
	}
	return inv, c, NewRecords(recs)
}

// parseCatalog reads the test fixtures' catalogs: the agent's model of
// the signed indexes, held to the same checks.
func parseCatalog(b []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	return &c, nil
}

func kernelOf(r *Report, pkg string) *Result {
	for i := range r.Kernel {
		if r.Kernel[i].Package == pkg {
			return &r.Kernel[i]
		}
	}
	return nil
}

func componentsOf(r *Report, pkg, scope string) []*Result {
	var out []*Result
	for i := range r.Components {
		x := &r.Components[i]
		if x.Package == pkg && (scope == "" || x.Scope == scope) {
			out = append(out, x)
		}
	}
	return out
}

// Real records and a real inventory of an Ubuntu 24.04 host, kernel
// 6.8.0-149 without the BPF LSM.
func TestHost(t *testing.T) {
	inv, c, recs := load(t)
	r := Match(inv, c, recs)
	t.Log("\n" + r.Text())

	// Needed by Ubuntu's entry for its linux source package; the LSM
	// build does not hold, the one after it does. The withdrawn 1.2.0
	// is not looked at.
	k := kernelOf(r, "cve-2024-14040")
	if k == nil || k.Needed != Yes || k.Version != "1.1.0" || k.Build == nil || k.Build.Name != "ubuntu-24.04-kprobe" ||
		k.By != "CVE-2024-14040: pkg:deb/ubuntu/linux?distro=ubuntu-24.04 fixed 6.8.0-151.151" ||
		k.Identity != "pkg:deb/ubuntu/linux@6.8.0-149.149?distro=ubuntu-24.04" || k.Display != "cve-2024-14040 (example-kernel-bug)" {
		t.Errorf("cve-2024-14040: %+v", k)
	}
	// The same need, and no build without the BPF LSM.
	k = kernelOf(r, "cve-2024-14040-lsm-only")
	if k == nil || k.Needed != Yes || k.Build != nil || k.NoBuild != "BPF LSM not active" || k.Wanted() {
		t.Errorf("lsm-only: %+v", k)
	}
	// Hardening: offered where a build is usable.
	k = kernelOf(r, "exec-guard")
	if k == nil || k.Category != CatHardening || k.Needed != "" || k.Build == nil || k.Build.Name != "kprobe" || !k.Wanted() {
		t.Errorf("exec-guard: %+v", k)
	}
	// A support package mitigates nothing either, and has a category
	// of its own.
	for i := range c.Packages {
		if c.Packages[i].Name == "exec-guard" {
			c.Packages[i].Kind = KindSupport
		}
	}
	if k := kernelOf(Match(inv, c, recs), "exec-guard"); k == nil || k.Category != CatSupport || k.flag() != "support" || !k.Wanted() {
		t.Errorf("exec-guard as support: %+v", k)
	}
	// A package for a language is not about the kernel.
	if kernelOf(r, "cve-2026-101917") != nil || kernelOf(r, "python-runtime") != nil {
		t.Error("a runtime package is listed for the kernel")
	}

	// Ubuntu's python3-jwt 2.7.0-1ubuntu0.6 carries the backport:
	// Ubuntu's record decides, though PyPI's calls 2.7.0 affected and
	// the build fits. The package and the distribution it ships are one
	// result, the one that runs.
	host := componentsOf(r, "cve-2026-101917", "host")
	if len(host) != 1 || host[0].Needed != No || host[0].Runtime != "in-use" || host[0].Component != "PyJWT" ||
		host[0].By != "CVE-2026-101917: pkg:deb/ubuntu/pyjwt?distro=ubuntu-24.04 fixed 2.7.0-1ubuntu0.4" ||
		host[0].Build == nil || host[0].Wanted() {
		t.Errorf("python3-jwt on the host: %+v", host)
	}
	// The containers' pyjwt 2.15.1 is past the fix and past the build.
	if all := componentsOf(r, "cve-2026-101917", ""); len(all) != 1 {
		t.Errorf("%d places for cve-2026-101917, want the host's alone", len(all))
	}
	// sshd: needed by the entry written by hand; the builds name the
	// package and know other build ids.
	ssh := componentsOf(r, "cve-2026-123158", "host")
	if len(ssh) != 1 || ssh[0].Needed != Yes || ssh[0].Build != nil || ssh[0].Component != "sshd" ||
		!strings.HasPrefix(ssh[0].NoBuild, "no build for this sshd (build id ") {
		t.Errorf("sshd: %+v", ssh)
	}
	if got := strings.Join(r.Applies.Packages, " "); got != "cve-2024-14040 exec-guard" {
		t.Errorf("applies: %s", got)
	}
	if _, err := json.Marshal(r); err != nil {
		t.Fatal(err)
	}
}

func located(scope, runtime, name string, props map[string]string, ids ...string) component.Located {
	l := component.Located{Scope: scope, Runtime: runtime, Name: name, Component: component.Component{Properties: props}}
	for _, id := range ids {
		l.IDs = append(l.IDs, component.MustPURL(id))
	}
	return l
}

// Components the host does not have.
func TestPlaces(t *testing.T) {
	inv, c, recs := load(t)
	inv.Containers["c1"] = component.Container{ID: "c1", Name: "web", Image: "python:3.12"}
	inv.Components = []component.Located{
		// pip's pyjwt in a container: PyPI's record, and the build.
		located("c1", "in-use", "PyJWT", nil, "pkg:pypi/pyjwt@2.7.0"),
		// The same, installed only.
		located("host", "installed", "PyJWT", nil, "pkg:pypi/pyjwt@2.8.0"),
		// Before the build's range: needed by the record, no build.
		located("c1", "in-use", "PyJWT", nil, "pkg:pypi/pyjwt@1.7.1"),
		// Alpine's sshd, a build id the package knows; then one it does not.
		located("c1", "loaded", "sshd", map[string]string{"build_id": "d864aa77d864aa77d864aa77d864aa77d864aa77"},
			"pkg:apk/alpine/openssh@9.9_p2-r0?distro=alpine-3.22", "pkg:generic/openssh@9.9p2"),
		located("c1", "loaded", "sshd", map[string]string{"build_id": "ffff"},
			"pkg:apk/alpine/openssh@9.7_p1-r5?distro=alpine-3.20", "pkg:generic/openssh@9.7p1"),
	}
	r := Match(inv, c, recs)
	t.Log("\n" + r.Text())
	py := componentsOf(r, "cve-2026-101917", "")
	if len(py) != 3 {
		t.Fatalf("%d places for pyjwt", len(py))
	}
	for _, x := range py {
		switch x.ComponentVersion {
		case "2.7.0":
			if x.Needed != Yes || x.Build == nil || x.Build.Requires != "python-runtime" || x.Access == nil || !x.Live() ||
				x.By != "CVE-2026-101917: pkg:pypi/pyjwt fixed 2.14.0" || x.Where != "container c1 web (python:3.12)" {
				t.Errorf("pip in a container: %+v", x)
			}
		case "2.8.0":
			if x.Needed != Yes || x.Build == nil || x.Live() {
				t.Errorf("installed only: %+v", x)
			}
		case "1.7.1":
			if x.Needed != Yes || x.Build != nil || x.NoBuild != "no build for this PyJWT (version 1.7.1 (builds cover 2.0.0 to 2.14.0))" {
				t.Errorf("before the build's range: %+v", x)
			}
		}
	}
	ssh := componentsOf(r, "cve-2026-123158", "c1")
	if len(ssh) != 2 {
		t.Fatalf("%d places for sshd", len(ssh))
	}
	for _, x := range ssh {
		switch x.ComponentVersion {
		case "9.9p2": // 9.9 is fixed upstream; the known build is still usable
			if x.Needed != No || x.Build == nil {
				t.Errorf("known build: %+v", x)
			}
		case "9.7p1":
			if x.Needed != Yes || x.Build != nil || x.NoBuild != "no build for this sshd (build id ffff)" {
				t.Errorf("unknown build: %+v", x)
			}
		}
	}
}

// Other kernels, by their identities alone.
func TestKernels(t *testing.T) {
	_, c, recs := load(t)
	for _, tc := range []struct {
		name    string
		k       component.Component
		needed  Needed
		build   string
		noBuild string
	}{
		{"HWE 6.14: its own entry (no fix); no build covers 6.14",
			component.Kernel(component.Vendors("ubuntu", "24.04"), "linux-hwe-6.14", "6.14.0-37.37~24.04.1", "6.14.0-37-generic", "x86_64",
				map[string]string{"bpf_lsm": "active", "btf": "yes"}),
			Yes, "", "version 6.14.0-37 (builds cover 6.8 to 6.9)"},
		{"aws: its own entry, the 6.8 builds",
			component.Kernel(component.Vendors("ubuntu", "24.04"), "linux-aws", "6.8.0-1050.53", "6.8.0-1050-aws", "x86_64",
				map[string]string{"bpf_lsm": "active", "btf": "yes"}),
			Yes, "ubuntu-24.04-lsm", ""},
		{"a fixed Ubuntu kernel",
			component.Kernel(component.Vendors("ubuntu", "24.04"), "linux", "6.8.0-151.151", "6.8.0-151-generic", "x86_64",
				map[string]string{"bpf_lsm": "active", "btf": "yes"}),
			No, "ubuntu-24.04-lsm", ""},
		{"Debian 12: Debian's entry, no build for the distribution",
			component.Kernel(component.Vendors("debian", "12"), "linux", "6.1.133-1", "6.1.0-32-amd64", "x86_64", nil),
			Yes, "", "no build for debian-12"},
		{"arm64 Ubuntu",
			component.Kernel(component.Vendors("ubuntu", "24.04"), "linux", "6.8.0-149.149", "6.8.0-149-generic", "aarch64", nil),
			Yes, "", "no build for aarch64"},
		{"Arch: no table row, so nothing names it",
			component.Kernel(component.Vendors("arch", ""), "linux", "6.17.1.arch1-1", "6.17.1-arch1-1", "x86_64", nil),
			Unknown, "", "this distribution, or a kernel that is not its package, is not supported"},
		{"Oracle's own kernel on Oracle Linux 9: no kernel of RHEL's, so no RHEL build and no RHEL record",
			component.Kernel(component.Vendors("ol", "9.6"), "kernel-uek", "5.15.0-308.179.6.el9uek", "5.15.0-308.179.6.el9uek.x86_64", "x86_64",
				map[string]string{"bpf_lsm": "active", "btf": "yes"}),
			Unknown, "", "this distribution, or a kernel that is not its package, is not supported"},
		{"the kernel Oracle rebuilds from RHEL's: RHEL's build; the fixture has no record of Red Hat's",
			component.Kernel(component.Vendors("ol", "9.6"), "kernel", "5.14.0-570.12.1.el9_6", "5.14.0-570.12.1.el9_6.x86_64", "x86_64",
				map[string]string{"bpf_lsm": "active", "btf": "yes"}),
			Unknown, "rhel-9-lsm", ""},
		{"a self-built kernel on Ubuntu",
			component.Kernel(component.Vendors("ubuntu", "24.04"), "", "", "6.8.12", "x86_64", nil),
			Unknown, "", "this distribution, or a kernel that is not its package, is not supported"},
	} {
		inv := &component.Inventory{Kernel: tc.k, Host: map[string]string{}}
		r := Match(inv, c, recs)
		k := kernelOf(r, "cve-2024-14040")
		if k == nil {
			t.Errorf("%s: no result", tc.name)
			continue
		}
		build := ""
		if k.Build != nil {
			build = k.Build.Name
		}
		if k.Needed != tc.needed || build != tc.build || k.NoBuild != tc.noBuild {
			t.Errorf("%s: needed %q (%s), build %q, no build %q", tc.name, k.Needed, k.By, build, k.NoBuild)
		}
	}
}

func TestCatalog(t *testing.T) {
	_, c, _ := load(t)
	for name, want := range map[string]string{"cve-2024-14040": "cve-2024-14040", "example-kernel-bug": "cve-2024-14040",
		"sshole": "cve-2026-123158", "unknown": "unknown"} {
		if got := c.Canonical(name); got != want {
			t.Errorf("Canonical(%s) = %s", name, got)
		}
	}
	if got := c.Display("sshole"); got != "cve-2026-123158 (sshole)" {
		t.Errorf("Display = %q", got)
	}
	if got := c.Display("python-runtime"); got != "python-runtime" {
		t.Errorf("Display = %q", got)
	}
	for _, bad := range []string{
		`{"packages":[{"name":"a","versions":[]},{"name":"b","aliases":["a"],"versions":[]}]}`,
		`{"packages":[{"name":"a","versions":[{"version":"1.0.0","builds":[{"name":"x","tag":"1.0.0-x","mode":"enforce","digest":"sha256:1000000000000000000000000000000000000000000000000000000000000001","binds_to":{"purl":"pkg:pypi/x@1"}}]}]}]}`,
		`{"packages":[{"name":"a","versions":[{"version":"1.0.0","builds":[{"name":"x","tag":"1.0.0-x","mode":"enforce","digest":"sha256:1000000000000000000000000000000000000000000000000000000000000001","binds_to":{}}]}]}]}`,
		`{"packages":[{"name":"","versions":[]}]}`,
		`[`,
	} {
		if _, err := parseCatalog([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// A catalog's strings have their shape before they are printed or
// handed to shirudo as arguments.
func TestCatalogShapes(t *testing.T) {
	const digest = "sha256:1000000000000000000000000000000000000000000000000000000000000001"
	doc := func(name, alias, mitigates, version, summary, build string) string {
		build = strings.ReplaceAll(build, "VERSION", version)
		return `{"packages":[{"name":"` + name + `","aliases":["` + alias +
			`"],"mitigates":["` + mitigates + `"],"summary":"` + summary + `","versions":[{"version":"` + version + `","builds":[` + build + `]}]}]}`
	}
	build := func(digest, extra string) string {
		return `{"name":"b","tag":"VERSION-b","mode":"enforce","digest":"` + digest + `","binds_to":{"purl":"pkg:generic/linux"}` + extra + `}`
	}
	if _, err := parseCatalog([]byte(doc("cve-2026-1", "copy-fail", "CVE-2026-1", "1.2.3", "one line", build(digest, `,"requires":"python-runtime","runtime":"python"`)))); err != nil {
		t.Fatalf("a well-formed catalog: %v", err)
	}
	for what, bad := range map[string]string{
		"a name that is an option":      doc("--json", "a", "CVE-1", "1.0.0", "", build(digest, "")),
		"an alias that is an option":    doc("a", "-x", "CVE-1", "1.0.0", "", build(digest, "")),
		"a name with a space":           doc("a b", "c", "CVE-1", "1.0.0", "", build(digest, "")),
		"a name with an escape":         doc(`a\u001b[2J`, "c", "CVE-1", "1.0.0", "", build(digest, "")),
		"a summary of two lines":        doc("a", "c", "CVE-1", "1.0.0", `one\ntwo`, build(digest, "")),
		"a vulnerability id with a nul": doc("a", "c", `CVE\u0000`, "1.0.0", "", build(digest, "")),
		"a version that is no SemVer":   doc("a", "c", "CVE-1", "1.0", "", build(digest, "")),
		"a version with a leading v":    doc("a", "c", "CVE-1", "v1.0.0", "", build(digest, "")),
		"a digest that is short":        doc("a", "c", "CVE-1", "1.0.0", "", build("sha256:abc", "")),
		"a build without a digest":      doc("a", "c", "CVE-1", "1.0.0", "", build("", "")),
		"a digest in upper case":        doc("a", "c", "CVE-1", "1.0.0", "", build(strings.ToUpper(digest), "")),
		"a loader that is an option":    doc("a", "c", "CVE-1", "1.0.0", "", build(digest, `,"requires":"--force"`)),
		"an unknown runtime":            doc("a", "c", "CVE-1", "1.0.0", "", build(digest, `,"runtime":"perl"`)),
		"a ruby build (roadmap)":        doc("a", "c", "CVE-1", "1.0.0", "", build(digest, `,"runtime":"ruby"`)),
		"a .NET build (roadmap)":        doc("a", "c", "CVE-1", "1.0.0", "", build(digest, `,"runtime":"dotnet"`)),
		"a prerelease version":          doc("a", "c", "CVE-1", "1.0.0-rc1", "", build(digest, "")),
		"a mode that is neither":        doc("a", "c", "CVE-1", "1.0.0", "", strings.Replace(build(digest, ""), `"enforce"`, `"warn"`, 1)),
		"a tag that is not the variant": doc("a", "c", "CVE-1", "1.0.0", "", strings.Replace(build(digest, ""), `VERSION-b`, `latest`, 1)),
		"a variant with a slash":        doc("a", "c", "CVE-1", "1.0.0", "", strings.ReplaceAll(build(digest, ""), `-b"`, `-b/c"`)),
		"a version listed twice": `{"packages":[{"name":"a","versions":[{"version":"1.0.0","builds":[]},` +
			`{"version":"1.0.0","builds":[]}]}]}`,
	} {
		if _, err := parseCatalog([]byte(bad)); err == nil {
			t.Errorf("accepted %s", what)
		} else if strings.ContainsAny(err.Error(), "\x1b\x00\n") {
			t.Errorf("%s: the error carries the catalog's control characters: %q", what, err)
		}
	}
}

// Three answers, and the third is not the second.
func TestNeededIsThreeValued(t *testing.T) {
	inv, c, recs := load(t)
	pyjwt := func(version string, ids ...string) component.Located {
		return located("host", "in-use", "PyJWT", nil, append(ids, "pkg:pypi/pyjwt"+version)...)
	}
	one := func(inv *component.Inventory, recs *Records) *Result {
		t.Helper()
		got := Match(inv, c, recs).Seen("cve-2026-101917", "host", "pkg:pypi/pyjwt")
		if len(got) != 1 {
			t.Fatalf("%d answers about pyjwt on the host", len(got))
		}
		return &got[0]
	}
	// Needed, and not needed: both by a record that names it.
	inv.Components = []component.Located{pyjwt("@2.7.0")}
	if x := one(inv, recs); x.Needed != Yes || x.PerCVE["CVE-2026-101917"] != Yes || x.Target != "pkg:pypi/pyjwt" {
		t.Errorf("needed: %+v", x)
	}
	inv.Components = []component.Located{pyjwt("@2.15.1")}
	if x := one(inv, recs); x.Needed != No || x.PerCVE["CVE-2026-101917"] != No || x.By == "" {
		t.Errorf("not needed: %+v", x)
	}
	// A version nobody could read is in no range, and out of none.
	inv.Components = []component.Located{pyjwt("")}
	if x := one(inv, recs); x.Needed != Unknown || !strings.Contains(x.Why, "its version is not known") || x.Wanted() {
		t.Errorf("unknown version: %+v", x)
	}
	// No record of the vulnerability at all; and records that cannot be used.
	inv.Components = []component.Located{pyjwt("@2.15.1")}
	if x := one(inv, NewRecords(nil)); x.Needed != Unknown || x.Why != "no record of CVE-2026-101917" {
		t.Errorf("no record: %+v", x)
	}
	if x := one(inv, NoRecords("the records bundle is 45 days old")); x.Needed != Unknown ||
		x.Why != "the records are not used: the records bundle is 45 days old" {
		t.Errorf("stale records: %+v", x)
	}
	// A record that asks for a property nobody observed.
	rec, err := predicate.ParseRecord([]byte(`{"id":"CVE-2026-101917","affected":[{"package":{"purl":"pkg:pypi/pyjwt"},
		"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.14.0"}]}],
		"ecosystem_specific":{"properties":{"module.x":["loaded"]}}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	inv.Components = []component.Located{pyjwt("@2.7.0")}
	if x := one(inv, NewRecords([]*predicate.Record{rec})); x.Needed != Unknown || !strings.Contains(x.Why, "its module.x is not known") {
		t.Errorf("unknown property: %+v", x)
	}
	// Out of the range, the property does not matter: that is a no.
	inv.Components = []component.Located{pyjwt("@2.15.1")}
	if x := one(inv, NewRecords([]*predicate.Record{rec})); x.Needed != No {
		t.Errorf("out of range, property unknown: %+v", x)
	}
	// A report without records says so, and calls nothing needed.
	r := Match(inv, c, NoRecords("there are none at /var/lib/shirudo-agent/records.json"))
	if !strings.Contains(r.Text(), "The records are not used: there are none at") || strings.Contains(r.Text(), "[NEEDED]") {
		t.Errorf("report:\n%s", r.Text())
	}
}

// What the inventory did not read is said, per scope.
func TestIncompleteScopes(t *testing.T) {
	inv, c, recs := load(t)
	if r := Match(inv, c, recs); len(r.Incomplete) != 0 || r.NoKernel {
		t.Fatalf("the fixture is read to the end: %+v", r.Incomplete)
	}
	if state, _ := Match(inv, c, recs).Reading("host"); state != component.Read {
		t.Error("the host of the fixture is not read")
	}
	var id string
	for id = range inv.Containers {
		break
	}
	inv.Scopes[id] = component.Scope{Gaps: []string{"time budget exhausted"}}
	r := Match(inv, c, recs)
	if len(r.Incomplete) != 1 || r.Incomplete[0].Scope != id || !strings.HasPrefix(r.Incomplete[0].Where, "container ") ||
		!strings.Contains(r.Text(), "time budget exhausted") {
		t.Errorf("incomplete: %+v", r.Incomplete)
	}
	if state, gaps := r.Reading(id); state != component.Partial || gaps != "time budget exhausted" {
		t.Errorf("reading: %d %q", state, gaps)
	}
	// A container that is not listed is gone only when the list is whole.
	if state, _ := r.Reading("no-such-container"); state != component.Gone {
		t.Error("a container a complete list does not have is not gone")
	}
	inv.Listed = false
	if state, _ := Match(inv, c, recs).Reading("no-such-container"); state != component.Partial {
		t.Error("a container an incomplete list does not have is gone")
	}
	if !Match(inv, c, recs).Present("host", "pkg:generic/openssh") || Match(inv, c, recs).Present("host", "pkg:pypi/nothing") {
		t.Error("Present")
	}
}

// Any catalog bytes: no panic, and what parses can be matched.
func FuzzCatalog(f *testing.F) {
	b, _ := os.ReadFile(e2e + "/catalog.json")
	f.Add(b)
	f.Add([]byte(`{"packages":[{"name":"a","versions":[{"version":"1.0.0","builds":[{"name":"x","tag":"1.0.0-x","mode":"enforce","digest":"sha256:1000000000000000000000000000000000000000000000000000000000000001","binds_to":{"purl":"pkg:generic/linux"}}]}]}]}`))
	inv, _, recs := load(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := parseCatalog(data)
		if err != nil {
			return
		}
		Match(inv, c, recs).Text()
	})
}

// One build may address several advisories. The plan needs the full list
// of answers even when the first record already calls for the build.
func TestNeededSharedPackage(t *testing.T) {
	const (
		first  = "CVE-2026-119192"
		second = "CVE-2026-85393"
		other  = "CVE-2026-100001"
		absent = "CVE-2026-100002"
	)
	record := func(id, fix string) *predicate.Record {
		t.Helper()
		rec, err := predicate.ParseRecord([]byte(`{"id":"` + id + `","affected":[{"package":{"purl":"pkg:npm/node-forge"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fix + `"}]}]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	recs := NewRecords([]*predicate.Record{record(first, "1.4.1"), record(second, "1.4.1"), record(other, "1.4.0")})
	c := component.Component{IDs: []component.PURL{component.MustPURL("pkg:npm/node-forge@1.4.0")}}
	for _, ids := range [][]string{{first, second, other}, {other, second, first}, {absent, first, second, other}} {
		v := needed(&Package{Mitigates: ids}, recs, c)
		want := first
		if ids[0] == other {
			want = second
		}
		if v.needed != Yes || v.why != "" || !strings.HasPrefix(v.by, want+": ") || v.identity != 0 ||
			len(v.per) != 3 || v.per[first] != Yes || v.per[second] != Yes || v.per[other] != No {
			t.Errorf("%v at 1.4.0: %+v", ids, v)
		}
	}

	c.IDs[0].Version = "1.4.1"
	p := &Package{Mitigates: []string{first, second}}
	if v := needed(p, recs, c); v.needed != No || v.per[first] != No || v.per[second] != No {
		t.Errorf("fixed: %+v", v)
	}
	p.Mitigates = append(p.Mitigates, absent)
	if v := needed(p, recs, c); v.needed != Unknown || v.by != "" || !strings.Contains(v.why, absent) {
		t.Errorf("missing record: %+v", v)
	}
}
