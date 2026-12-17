// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
)

func TestSourceFields(t *testing.T) {
	for in, want := range map[string][2]string{
		"":                             {"", ""},
		"pyjwt":                        {"pyjwt", ""},
		"linux-signed (6.8.0-149.149)": {"linux-signed", "6.8.0-149.149"},
		"gcc-defaults (1.220)":         {"gcc-defaults", "1.220"},
	} {
		if n, v := dpkgSource(in); n != want[0] || v != want[1] {
			t.Errorf("dpkgSource(%q) = %q %q", in, n, v)
		}
	}
	for in, want := range map[string][2]string{
		"kernel-5.14.0-570.12.1.el9_6.src.rpm": {"kernel", "5.14.0-570.12.1.el9_6"},
		"python-jwt-2.4.0-1.el9.src.rpm":       {"python-jwt", "2.4.0-1.el9"},
		"(none)":                               {"", ""},
		"":                                     {"", ""},
	} {
		if n, v := rpmSource(in); n != want[0] || v != want[1] {
			t.Errorf("rpmSource(%q) = %q %q", in, n, v)
		}
	}
}

func TestDistroIDs(t *testing.T) {
	os9 := func(id, ver string) *osRelease {
		return &osRelease{m: map[string]string{"ID": id, "VERSION_ID": ver}}
	}
	for _, c := range []struct {
		o               *osRelease
		typ, ns, src, v string
		want            []string
	}{
		{os9("ubuntu", "24.04"), "deb", "ubuntu", "pyjwt", "2.7.0-1ubuntu0.6", []string{"pkg:deb/ubuntu/pyjwt@2.7.0-1ubuntu0.6?distro=ubuntu-24.04"}},
		{os9("rhel", "9.6"), "rpm", "rhel", "kernel", "5.14.0-570.12.1.el9_6", []string{
			"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9.6", "pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9"}},
		{os9("almalinux", "9.6"), "rpm", "almalinux", "kernel", "5.14.0-570.12.1.el9_6", []string{
			"pkg:rpm/almalinux/kernel@5.14.0-570.12.1.el9_6?distro=almalinux-9", "pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9"}},
		{os9("alpine", "3.20.3"), "apk", "alpine", "openssh", "9.7_p1-r5", []string{"pkg:apk/alpine/openssh@9.7_p1-r5?distro=alpine-3.20"}},
		// A release the table does not have: the name, and no distro.
		{os9("ubuntu", "22.04"), "deb", "ubuntu", "openssl", "3.0.2-0ubuntu1.20", []string{"pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.20"}},
		{os9("arch", ""), "alpm", "arch", "linux", "6.17.1.arch1-1", []string{"pkg:alpm/arch/linux@6.17.1.arch1-1"}},
	} {
		if got := distroIDs(c.o, c.typ, c.ns, c.src, c.v); !reflect.DeepEqual(got, c.want) {
			t.Errorf("distroIDs(%s %s) = %v, want %v", c.o.m["ID"], c.src, got, c.want)
		}
	}
}

func write(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func openDir(t *testing.T, dir string) int {
	t.Helper()
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

func ids(c component.Component) []string {
	out := []string{}
	for _, id := range c.IDs {
		out = append(out, id.String())
	}
	return out
}

// A Debian 12 host with python3-jwt from the distribution and an Alpine
// container with pip's: the document carries the identities in order,
// and the reader gets them back without deriving anything.
func TestIdentities(t *testing.T) {
	host := t.TempDir()
	write(t, host, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n")
	write(t, host, "var/lib/dpkg/status", `Package: python3-jwt
Status: install ok installed
Architecture: all
Source: pyjwt
Version: 2.6.0-1+deb12u1

Package: linux-image-6.1.0-32-amd64
Status: install ok installed
Architecture: amd64
Source: linux-signed-amd64 (6.1.129+1)
Version: 6.1.129-1

Package: linux-headers-6.1.0-32-amd64
Status: install ok installed
Architecture: amd64
Source: linux
Version: 6.1.129-1
`)
	write(t, host, "var/lib/dpkg/info/python3-jwt.list",
		"/usr/lib/python3/dist-packages/PyJWT-2.6.0.dist-info/METADATA\n/usr/lib/python3/dist-packages/jwt/__init__.py\n")
	write(t, host, "usr/lib/python3/dist-packages/PyJWT-2.6.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: PyJWT\nVersion: 2.6.0\n")
	box := t.TempDir()
	write(t, box, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
	write(t, box, "lib/apk/db/installed", "P:openssh-server\nV:9.7_p1-r5\nA:x86_64\no:openssh\nF:usr/sbin\nR:sshd\n\n")
	write(t, box, "usr/local/lib/python3.12/site-packages/PyJWT-2.7.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: PyJWT\nVersion: 2.7.0\n")

	buildID := "0123456789abcdef0123456789abcdef01234567"
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), ScanFS: true, NoHash: true,
		Host: &HostFacts{Release: "6.1.0-32-amd64", Machine: "x86_64", BPFLSMActive: true, BTFVmlinux: true,
			KernelBuildID: &buildID, Kconfig: map[string]string{"CONFIG_BPF_LSM": "y"},
			ModulesLoaded: []string{"nf_tables"}, ModulesAvailable: []string{"nf_tables", "sctp"}, ModulesDisabled: []string{"dccp"}},
		Scopes: []ScopeReq{{ID: "host"}, {ID: "c0ffee", RootFD: openDir(t, box), Runtime: "docker"}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	// Debian's image comes from linux-signed-amd64; its source is linux.
	if got, want := ids(inv.Kernel), []string{"pkg:deb/debian/linux@6.1.129-1?distro=debian-12",
		"pkg:generic/linux@6.1.0-32?arch=x86_64&distro=debian-12"}; !reflect.DeepEqual(got, want) {
		t.Errorf("kernel = %v, want %v", got, want)
	}
	for k, want := range map[string]string{"bpf_lsm": "active", "btf": "yes", "build_id": buildID, "release": "6.1.0-32-amd64",
		"kconfig.CONFIG_BPF_LSM": "y", "module.nf_tables": "loaded", "module.sctp": "available", "module.dccp": "blocked"} {
		if got := inv.Kernel.Properties[k]; got != want {
			t.Errorf("kernel property %s = %q, want %q", k, got, want)
		}
	}
	got := map[string][]string{}
	for _, c := range inv.Components {
		got[c.Scope+" "+c.Ecosystem+" "+c.Name] = ids(c.Component)
	}
	want := map[string][]string{
		// What a distribution package ships has the package's identity first.
		"host pypi PyJWT":      {"pkg:deb/debian/pyjwt@2.6.0-1%2Bdeb12u1?distro=debian-12", "pkg:pypi/pyjwt@2.6.0"},
		"host deb python3-jwt": {"pkg:deb/debian/pyjwt@2.6.0-1%2Bdeb12u1?distro=debian-12", "pkg:pypi/pyjwt@2.6.0"},
		// pip's own has its own alone.
		"c0ffee pypi PyJWT":         {"pkg:pypi/pyjwt@2.7.0"},
		"c0ffee apk openssh-server": {"pkg:apk/alpine/openssh@9.7_p1-r5?distro=alpine-3.20"},
	}
	for k, w := range want {
		if !reflect.DeepEqual(got[k], w) {
			t.Errorf("%s = %v, want %v", k, got[k], w)
		}
	}
	// The kernel's own packages are the kernel, not components beside it.
	for k := range got {
		if k == "host deb linux-image-6.1.0-32-amd64" || k == "host deb linux-headers-6.1.0-32-amd64" {
			t.Errorf("%s is listed beside the kernel", k)
		}
	}
}

// scopeProps are the properties of the host ("host") or of a container.
func scopeProps(t *testing.T, doc []byte, scope string) map[string][]string {
	t.Helper()
	var bom struct {
		Metadata struct {
			Component struct {
				Properties []struct{ Name, Value string }
			}
		}
		Components []struct {
			Type       string
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(doc, &bom); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	if scope == "host" {
		for _, p := range bom.Metadata.Component.Properties {
			out[p.Name] = append(out[p.Name], p.Value)
		}
		return out
	}
	for _, c := range bom.Components {
		if c.Type != "container" {
			continue
		}
		m := map[string][]string{}
		for _, p := range c.Properties {
			m[p.Name] = append(m[p.Name], p.Value)
		}
		if len(m["shirudo:container-id"]) == 1 && m["shirudo:container-id"][0] == scope {
			return m
		}
	}
	t.Fatalf("no container %s", scope)
	return nil
}

// A container that reads its budget up is cut short and says so; the
// container after it has a budget of its own and is read to the end.
func TestBudgetPerScope(t *testing.T) {
	host := t.TempDir()
	write(t, host, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	greedy := t.TempDir()
	write(t, greedy, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
	for i := 0; i < 8; i++ {
		write(t, greedy, fmt.Sprintf("usr/local/lib/python3.12/site-packages/big%d-1.0.dist-info/METADATA", i),
			fmt.Sprintf("Metadata-Version: 2.1\nName: big%d\nVersion: 1.0\n", i)+strings.Repeat("x", 4000))
	}
	modest := t.TempDir()
	write(t, modest, "etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n")
	write(t, modest, "usr/local/lib/python3.12/site-packages/PyJWT-2.7.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: PyJWT\nVersion: 2.7.0\n")
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), ScanFS: true, NoHash: true, ReadBudget: 10000,
		Host:   &HostFacts{Release: "6.1.0-32-amd64", Machine: "x86_64"},
		Scopes: []ScopeReq{{ID: "host"}, {ID: "aaaa", RootFD: openDir(t, greedy)}, {ID: "bbbb", RootFD: openDir(t, modest)}}})
	if err != nil {
		t.Fatal(err)
	}
	a, b, h := scopeProps(t, out, "aaaa"), scopeProps(t, out, "bbbb"), scopeProps(t, out, "host")
	if got := a["shirudo:complete"]; len(got) != 1 || got[0] != "no" {
		t.Errorf("the container that ran out: shirudo:complete = %v, want no", got)
	}
	if !slices.Contains(a["shirudo:gap"], "read budget exhausted") {
		t.Errorf("the container that ran out: gaps %v", a["shirudo:gap"])
	}
	// It ran out in the walk, which finds what is installed: what runs
	// there (nothing) was read to the end.
	if got := a["shirudo:running-complete"]; len(got) != 1 || got[0] != "yes" {
		t.Errorf("the container that ran out in its walk: shirudo:running-complete = %v, want yes", got)
	}
	if got := b["shirudo:complete"]; len(got) != 1 || got[0] != "yes" || len(b["shirudo:gap"]) != 0 {
		t.Errorf("the container after it: shirudo:complete = %v, gaps %v", got, b["shirudo:gap"])
	}
	if got := h["shirudo:complete"]; len(got) != 1 || got[0] != "yes" {
		t.Errorf("host: shirudo:complete = %v, gaps %v", got, h["shirudo:gap"])
	}
	if got := h["shirudo:scopes-complete"]; len(got) != 1 || got[0] != "yes" {
		t.Errorf("host: shirudo:scopes-complete = %v", got)
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range inv.Components {
		found = found || (c.Scope == "bbbb" && c.Name == "PyJWT")
	}
	if !found {
		t.Error("the container after the one that ran out lost its component")
	}
}

// With --only-container the host is not scanned and the other
// containers are not listed: neither the host nor the list is complete.
func TestOnlyContainerIsIncomplete(t *testing.T) {
	host := t.TempDir()
	write(t, host, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), OnlyContainer: "abc",
		Host: &HostFacts{Release: "6.1.0-32-amd64", Machine: "x86_64"}, Scopes: []ScopeReq{{ID: "host"}}})
	if err != nil {
		t.Fatal(err)
	}
	h := scopeProps(t, out, "host")
	if h["shirudo:complete"][0] != "no" || h["shirudo:scopes-complete"][0] != "no" ||
		!slices.Contains(h["shirudo:gap"], "not scanned (--only-container)") {
		t.Errorf("host with --only-container: %v", h)
	}
}

// A network or FUSE mount is not touched: what is below it is not read,
// the scope says so, and a mount nothing looks into is no gap.
func TestRemoteMountsAreNotRead(t *testing.T) {
	mounts := remoteMounts(`36 25 0:32 / /srv/nfs\040share rw,relatime shared:1 - nfs4 server:/export rw,vers=4.2
40 25 0:40 / /run/user/1000/doc rw,nosuid - fuse.portal portal rw,user_id=1000
41 25 8:1 / /home rw - ext4 /dev/sda1 rw
42 25 0:41 / /opt/remote rw - cifs //server/share rw
`)
	if want := []string{"/opt/remote", "/run/user/1000/doc", "/srv/nfs share"}; !reflect.DeepEqual(mounts, want) {
		t.Fatalf("remote mounts = %q, want %q", mounts, want)
	}
	host := t.TempDir()
	write(t, host, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	write(t, host, "srv/nfs share/app/lib/python3.12/site-packages/PyJWT-2.6.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: PyJWT\nVersion: 2.6.0\n")
	write(t, host, "srv/local/lib/python3.12/site-packages/Flask-2.2.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: Flask\nVersion: 2.2.0\n")
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), ScanFS: true, NoHash: true,
		Host: &HostFacts{Release: "6.1.0-32-amd64", Machine: "x86_64"}, Scopes: []ScopeReq{{ID: "host", SkipMounts: mounts}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, c := range inv.Components {
		names[c.Name] = true
	}
	if names["PyJWT"] || !names["Flask"] {
		t.Errorf("components %v: want Flask, and nothing from the mount", names)
	}
	h := scopeProps(t, out, "host")
	if want := []string{"network or FUSE file system at /opt/remote not read", "network or FUSE file system at /srv/nfs share not read"}; h["shirudo:complete"][0] != "no" || !reflect.DeepEqual(h["shirudo:gap"], want) {
		t.Errorf("host: complete %v, gaps %q, want %q", h["shirudo:complete"], h["shirudo:gap"], want)
	}
	if got := h["shirudo:running-complete"]; len(got) != 1 || got[0] != "yes" {
		t.Errorf("a mount the walk left out: shirudo:running-complete = %v, want yes", got)
	}
}

// What runs is read before the walk: a gap from before it (a root that
// could not be opened, a gap of the root side) is a gap in what runs,
// and what the inventory does not cover at all is said apart.
func TestRunningComplete(t *testing.T) {
	host := t.TempDir()
	write(t, host, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), ScanFS: true, NoHash: true,
		Host:    &HostFacts{Release: "6.1.0-32-amd64", Machine: "x86_64"},
		Outside: []string{"2 processes with a root of their own (chroot, snap, sandbox), the first pid 77"},
		Scopes: []ScopeReq{{ID: "host"}, {ID: "aaaa", RootFD: -1},
			{ID: "bbbb", RootFD: openDir(t, host), Gaps: []string{"too many files to hand to the worker; some are not inspected"}}}})
	if err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string]string{"host": "yes", "aaaa": "no", "bbbb": "no"} {
		p := scopeProps(t, out, scope)
		if got := p["shirudo:running-complete"]; len(got) != 1 || got[0] != want {
			t.Errorf("%s: shirudo:running-complete = %v, want %s (gaps %q)", scope, got, want, p["shirudo:gap"])
		}
	}
	h := scopeProps(t, out, "host")
	if got := h["shirudo:not-covered"]; len(got) != 1 || !strings.Contains(got[0], "root of their own") || h["shirudo:complete"][0] != "yes" {
		t.Errorf("host: not-covered %q, complete %v", got, h["shirudo:complete"])
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := inv.Reading("host"); st != component.Read || len(inv.Outside) != 1 {
		t.Errorf("reader: host %d, outside %q", st, inv.Outside)
	}
	if st, _ := inv.Reading("aaaa"); st != component.Partial {
		t.Errorf("reader: a container whose root was not opened reads as %d", st)
	}
}

// Two containers of one image have the same dpkg status file. The file
// lists of one do not say who owns a path in the other: a pip copy in
// the second container that the first container's lists claim for the
// distribution's package keeps its own identity alone.
func TestDpkgListsAreNotShared(t *testing.T) {
	host := t.TempDir()
	write(t, host, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	status := "Package: python3-jwt\nStatus: install ok installed\nArchitecture: all\nSource: pyjwt\nVersion: 2.6.0-1+deb12u1\n"
	meta := "app/venv/lib/python3.11/site-packages/PyJWT-2.6.0.dist-info/METADATA"
	box := func(list string) string {
		d := t.TempDir()
		write(t, d, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		write(t, d, "var/lib/dpkg/status", status)
		write(t, d, "var/lib/dpkg/info/python3-jwt.list", list)
		write(t, d, meta, "Metadata-Version: 2.1\nName: PyJWT\nVersion: 2.6.0\n")
		return d
	}
	first := box("/" + meta + "\n") // claims the venv's copy for Debian's package
	second := box("/usr/lib/python3/dist-packages/jwt/__init__.py\n")
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), ScanFS: true, NoHash: true,
		Host:   &HostFacts{Release: "6.1.0-32-amd64", Machine: "x86_64"},
		Scopes: []ScopeReq{{ID: "host"}, {ID: "aaaa", RootFD: openDir(t, first)}, {ID: "bbbb", RootFD: openDir(t, second)}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, c := range inv.Components {
		if c.Ecosystem == "pypi" {
			got[c.Scope] = ids(c.Component)
		}
	}
	if want := []string{"pkg:deb/debian/pyjwt@2.6.0-1%2Bdeb12u1?distro=debian-12", "pkg:pypi/pyjwt@2.6.0"}; !reflect.DeepEqual(got["aaaa"], want) {
		t.Errorf("first container: %v, want %v", got["aaaa"], want)
	}
	if want := []string{"pkg:pypi/pyjwt@2.6.0"}; !reflect.DeepEqual(got["bbbb"], want) {
		t.Errorf("second container: %v, want %v: the first container's file lists decided", got["bbbb"], want)
	}
}
