// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package component

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type cases struct {
	PURL []struct {
		In  string `json:"in"`
		Out string `json:"out"`
	} `json:"purl"`
	Vendors []struct {
		OSID      string   `json:"os_id"`
		VersionID string   `json:"version_id"`
		Distros   []string `json:"distros"`
	} `json:"vendors"`
	OSV []struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		PURL      string `json:"purl"`
	} `json:"osv"`
}

func load(t testing.TB) cases {
	b, err := os.ReadFile("../../testdata/match-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var c cases
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPURLCases(t *testing.T) {
	for _, c := range load(t).PURL {
		p, err := ParsePURL(c.In)
		if err != nil {
			t.Errorf("ParsePURL(%q): %v", c.In, err)
			continue
		}
		if got := p.String(); got != c.Out {
			t.Errorf("ParsePURL(%q) = %q, want %q", c.In, got, c.Out)
		}
	}
	for _, bad := range []string{"", "pypi/pyjwt", "pkg:", "pkg:pypi", "pkg:pypi/", "pkg:pypi/a@%zz"} {
		if _, err := ParsePURL(bad); err == nil {
			t.Errorf("ParsePURL(%q): no error", bad)
		}
	}
}

func TestVendorCases(t *testing.T) {
	for _, c := range load(t).Vendors {
		got := []string{}
		for _, v := range Vendors(c.OSID, c.VersionID) {
			got = append(got, v.Distro)
		}
		if !reflect.DeepEqual(got, c.Distros) {
			t.Errorf("Vendors(%q, %q) = %v, want %v", c.OSID, c.VersionID, got, c.Distros)
		}
	}
}

func TestOSVCases(t *testing.T) {
	for _, c := range load(t).OSV {
		p, ok := FromOSV(c.Ecosystem, c.Name)
		got := ""
		if ok {
			got = p.String()
		}
		if got != c.PURL {
			t.Errorf("FromOSV(%q, %q) = %q, want %q", c.Ecosystem, c.Name, got, c.PURL)
		}
	}
}

func TestCodenames(t *testing.T) {
	for _, c := range []struct{ ns, codename, distro string }{
		{"ubuntu", "noble", "ubuntu-24.04"}, {"ubuntu", "resolute", "ubuntu-26.04"},
		{"debian", "bookworm", "debian-12"}, {"debian", "trixie", "debian-13"},
		{"ubuntu", "jammy", ""}, {"ubuntu", "esm-infra/noble", ""}, {"debian", "sid", ""},
		{"debian", "noble", ""}, {"redhat", "noble", ""},
	} {
		v, ok := VendorOfCodename(c.ns, c.codename)
		if ok != (c.distro != "") || v.Distro != c.distro {
			t.Errorf("VendorOfCodename(%q, %q) = %q %v, want %q", c.ns, c.codename, v.Distro, ok, c.distro)
		}
	}
}

func TestKernel(t *testing.T) {
	for _, c := range []struct {
		osID, ver, src, srcVer, release, arch string
		want                                  []string
	}{
		{"ubuntu", "24.04", "linux-hwe-6.14", "6.14.0-37.37~24.04.1", "6.14.0-37-generic", "x86_64", []string{
			"pkg:deb/ubuntu/linux-hwe-6.14@6.14.0-37.37~24.04.1?distro=ubuntu-24.04",
			"pkg:generic/linux@6.14.0-37?arch=x86_64&distro=ubuntu-24.04"}},
		{"rhel", "9.6", "kernel", "5.14.0-570.12.1.el9_6", "5.14.0-570.12.1.el9_6.x86_64", "x86_64", []string{
			"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9.6",
			"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9",
			"pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9"}},
		{"almalinux", "9.6", "kernel", "5.14.0-570.12.1.el9_6", "5.14.0-570.12.1.el9_6.x86_64", "x86_64", []string{
			"pkg:rpm/almalinux/kernel@5.14.0-570.12.1.el9_6?distro=almalinux-9",
			"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9",
			"pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9"}},
		{"debian", "12", "linux", "6.1.133-1", "6.1.0-32-amd64", "x86_64", []string{
			"pkg:deb/debian/linux@6.1.133-1?distro=debian-12",
			"pkg:generic/linux@6.1.0-32?arch=x86_64&distro=debian-12"}},
		// Oracle's rebuild of Red Hat's kernel is a RHEL kernel; its UEK is
		// Oracle's own, and no kernel of RHEL.
		{"ol", "9.6", "kernel", "5.14.0-570.12.1.el9_6", "5.14.0-570.12.1.el9_6.x86_64", "x86_64", []string{
			"pkg:rpm/oracle/kernel@5.14.0-570.12.1.el9_6?distro=ol-9",
			"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9",
			"pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9"}},
		{"ol", "10.0", "kernel-uek", "6.12.0-100.28.2.el10uek", "6.12.0-100.28.2.el10uek.x86_64", "x86_64", []string{
			"pkg:rpm/oracle/kernel-uek@6.12.0-100.28.2.el10uek?distro=ol-10",
			"pkg:generic/linux@6.12.0-100.28.2?arch=x86_64"}},
		{"almalinux", "9.6", "kernel-ml", "6.17.1-1.el9.elrepo", "6.17.1-1.el9.elrepo.x86_64", "x86_64", []string{
			"pkg:generic/linux@6.17.1-1?arch=x86_64"}},
		{"rhel", "9.6", "kernel-rt", "5.14.0-570.12.1.rt14.297.el9_6", "5.14.0-570.12.1.rt14.297.el9_6.x86_64", "x86_64", []string{
			"pkg:rpm/redhat/kernel-rt@5.14.0-570.12.1.rt14.297.el9_6?distro=rhel-9.6",
			"pkg:rpm/redhat/kernel-rt@5.14.0-570.12.1.rt14.297.el9_6?distro=rhel-9",
			"pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9"}},
		{"arch", "", "linux", "6.17.1.arch1-1", "6.17.1-arch1-1", "x86_64", []string{"pkg:generic/linux@6.17.1?arch=x86_64"}},
		{"ubuntu", "24.04", "", "", "6.8.12", "x86_64", []string{"pkg:generic/linux@6.8.12?arch=x86_64"}},
	} {
		k := Kernel(Vendors(c.osID, c.ver), c.src, c.srcVer, c.release, c.arch, nil)
		got := []string{}
		for _, id := range k.IDs {
			got = append(got, id.String())
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Kernel(%s %s) = %v, want %v", c.osID, c.ver, got, c.want)
		}
		if k.Properties["release"] != c.release {
			t.Errorf("release = %q", k.Properties["release"])
		}
	}
}

func TestReadCycloneDX(t *testing.T) {
	b, err := os.ReadFile("../../testdata/e2e/sbom.json")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := ReadCycloneDX(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:deb/ubuntu/linux@6.8.0-149.149?distro=ubuntu-24.04", "pkg:generic/linux@6.8.0-149?arch=x86_64&distro=ubuntu-24.04"}
	got := []string{}
	for _, id := range inv.Kernel.IDs {
		got = append(got, id.String())
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("kernel = %v, want %v", got, want)
	}
	if p := inv.Kernel.Properties; p["bpf_lsm"] != "inactive" || p["btf"] != "yes" || p["kconfig.CONFIG_BPF_LSM"] == "" {
		t.Errorf("kernel properties: bpf_lsm=%q btf=%q CONFIG_BPF_LSM=%q", p["bpf_lsm"], p["btf"], p["kconfig.CONFIG_BPF_LSM"])
	}
	found := false
	for _, c := range inv.Components {
		if c.IDs[0].Name == "pyjwt" && c.IDs[0].Type == "deb" {
			found = true
			if len(c.IDs) != 2 || c.IDs[0].String() != "pkg:deb/ubuntu/pyjwt@2.7.0-1ubuntu0.6?distro=ubuntu-24.04" ||
				c.IDs[1].String() != "pkg:pypi/pyjwt@2.7.0" {
				t.Errorf("python3-jwt = %v", c.IDs)
			}
		}
	}
	if !found {
		t.Error("no python3-jwt")
	}
}

// Any string: no panic, and what parses writes back to something that
// parses to the same.
func FuzzParsePURL(f *testing.F) {
	for _, c := range load(f).PURL {
		f.Add(c.In)
	}
	f.Add("pkg:a/b@c?d=e#f")
	f.Add("pkg:generic/%2F@%40?x=%26")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePURL(s)
		if err != nil {
			return
		}
		out := p.String()
		q, err := ParsePURL(out)
		if err != nil {
			t.Fatalf("%q wrote %q, which does not parse: %v", s, out, err)
		}
		if q.String() != out {
			t.Fatalf("%q wrote %q, read back as %q", s, out, q.String())
		}
	})
}

// Any os-release and ecosystem: no panic.
func FuzzDistro(f *testing.F) {
	f.Add("rhel", "9.6", "Red Hat:rhel_eus:9.6::baseos", "kernel")
	f.Add("ubuntu", "24.04", "Ubuntu:24.04:LTS", "linux")
	f.Fuzz(func(t *testing.T, id, ver, eco, name string) {
		vs := Vendors(id, ver)
		Kernel(vs, name, ver, ver, id, nil)
		FromOSV(eco, name)
	})
}

// How much was read is what the document says, per scope; what it does
// not say is not known. And nothing of a container's text reaches a
// name, a version or an identity with a control character in it.
func TestReadCycloneDXScopes(t *testing.T) {
	doc := func(host, containers string) []byte {
		return []byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"properties":[` + host + `]}},"components":[` + containers + `]}`)
	}
	prop := func(name, value string) string { return `{"name":"` + name + `","value":"` + value + `"}` }
	container := func(id string, props ...string) string {
		return `{"type":"container","name":"img","properties":[` + strings.Join(append(props, prop("shirudo:container-id", id)), ",") + `]}`
	}
	inv, err := ReadCycloneDX(doc(prop("shirudo:complete", "yes")+","+prop("shirudo:scopes-complete", "yes"),
		container("c1", prop("shirudo:complete", "yes"))+","+
			container("c2", prop("shirudo:complete", "no"), prop("shirudo:gap", "time budget exhausted"), prop("shirudo:gap", "walk\\u001b[2J"))+","+
			container("c3")))
	if err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string]int{"host": Read, "c1": Read, "c2": Partial, "c3": Partial, "c4": Gone} {
		if got, _ := inv.Reading(scope); got != want {
			t.Errorf("Reading(%s) = %d, want %d", scope, got, want)
		}
	}
	if _, gaps := inv.Reading("c2"); len(gaps) != 2 || gaps[0] != "time budget exhausted" || gaps[1] != "walk?[2J" {
		t.Errorf("gaps: %q", gaps)
	}
	if got := strings.Join(inv.Incomplete(), " "); got != "c2 c3" {
		t.Errorf("incomplete: %s", got)
	}
	// A scope whose walk was cut short, with what runs read to the end:
	// the agent acts on what runs.
	inv, err = ReadCycloneDX(doc(prop("shirudo:complete", "no")+","+prop("shirudo:running-complete", "yes")+","+
		prop("shirudo:gap", "filesystem scan budget exhausted")+","+prop("shirudo:not-covered", "3 processes with a root of their own"), ""))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := inv.Reading("host"); got != Read || len(inv.Incomplete()) != 1 || len(inv.Outside) != 1 {
		t.Errorf("walk cut short: Reading %d, incomplete %v, outside %v", got, inv.Incomplete(), inv.Outside)
	}
	// An inventory that says nothing read nothing to the end, and does
	// not know which containers there are.
	inv, err = ReadCycloneDX(doc("", container("c1")))
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"host", "c1", "c9"} {
		if got, _ := inv.Reading(scope); got != Partial {
			t.Errorf("an inventory that says nothing: Reading(%s) = %d", scope, got)
		}
	}
	// Of one container only: the others are not known to be gone.
	inv, _ = ReadCycloneDX(doc(prop("shirudo:complete", "no")+","+prop("shirudo:scopes-complete", "no"), container("c1", prop("shirudo:complete", "yes"))))
	if got, _ := inv.Reading("c2"); got != Partial {
		t.Error("a container outside an inventory of one container is gone")
	}

	inv, err = ReadCycloneDX([]byte(`{"bomFormat":"CycloneDX","components":[
		{"type":"library","name":"a\u001b[31m","version":"1.0\n2","purl":"pkg:npm/a@1.0","properties":[{"name":"shirudo:scope","value":"host"}],
		 "evidence":{"occurrences":[{"location":"/app/\u0007x"}]}},
		{"type":"library","name":"b","version":"1","purl":"pkg:npm/b@1.0%0Ainjected","properties":[{"name":"shirudo:scope","value":"host"}]},
		{"type":"library","name":"c","version":"1","purl":"pkg:npm/c%1B@1.0","properties":[{"name":"shirudo:scope","value":"host"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Components) != 1 || inv.Unnamed != 2 {
		t.Fatalf("%d components, %d unnamed", len(inv.Components), inv.Unnamed)
	}
	if c := inv.Components[0]; c.Name != "a?[31m" || c.Version != "1.0?2" || c.Location != "/app/?x" || c.Properties["location"] != "/app/?x" {
		t.Errorf("%+v", c)
	}
}

// Another tool's SBOM (Syft, Trivy) has no shirudo: properties: its
// components are the host's, installed, of their purl's ecosystem,
// nested ones included, and the host is not known to be read.
func TestReadThirdPartyCycloneDX(t *testing.T) {
	inv, err := ReadCycloneDX([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
		"metadata":{"component":{"type":"container","name":"nginx:1.27-alpine"},"tools":{"components":[{"type":"application","name":"syft"}]}},
		"components":[
		 {"bom-ref":"a","type":"library","name":"musl","version":"1.2.5-r0","purl":"pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.21.3",
		  "properties":[{"name":"syft:package:foundBy","value":"apk-db-cataloger"}]},
		 {"bom-ref":"b","type":"application","name":"app","components":[
		   {"type":"library","name":"Newtonsoft.Json","version":"12.0.1","purl":"pkg:nuget/Newtonsoft.Json@12.0.1"}]},
		 {"type":"file","name":"/etc/passwd"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range inv.Components {
		got = append(got, c.Scope+" "+c.Runtime+" "+c.Ecosystem+" "+c.IDs[0].String())
	}
	want := []string{"host installed apk pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.21.3",
		"host installed nuget pkg:nuget/newtonsoft.json@12.0.1"}
	if !reflect.DeepEqual(got, want) || inv.Unnamed != 2 {
		t.Errorf("got %q, %d unnamed", got, inv.Unnamed)
	}
	if st, _ := inv.Reading("host"); st != Partial {
		t.Errorf("Reading(host) = %d", st)
	}
}
