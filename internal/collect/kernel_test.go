// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/lang"
)

// dpkgKernel is the status paragraphs of a Ubuntu kernel as the
// distribution installs it: the image from linux-signed-<flavour>, the
// modules from the source package the advisories name.
func dpkgKernel(rel, ver, signed, source string) string {
	return "Package: linux-image-" + rel + "\nStatus: install ok installed\nPriority: optional\nSection: kernel\n" +
		"Installed-Size: 14782\nMaintainer: Canonical Kernel Team <kernel-team@lists.ubuntu.com>\nArchitecture: amd64\n" +
		"Source: " + signed + "\nVersion: " + ver + "\n" +
		"Depends: kmod, linux-base (>= 4.5ubuntu1~16.04.1), linux-modules-" + rel + "\n" +
		"Description: Signed kernel image\n A kernel image.  This version of it is signed with\n Canonical's signing key.\n" +
		"Built-Using: " + source + " (= " + ver + ")\n\n" +
		"Package: linux-modules-" + rel + "\nStatus: install ok installed\nPriority: optional\nSection: kernel\n" +
		"Installed-Size: 38725\nMaintainer: Ubuntu Kernel Team <kernel-team@lists.ubuntu.com>\nArchitecture: amd64\n" +
		"Source: " + source + "\nVersion: " + ver + "\n" +
		"Description: Linux kernel extra modules\n Contains the modules.\n .\n Supports Generic processors.\n\n"
}

// The running kernel's identities, as docs/matching.md says them, from
// the package databases and os-release of the distributions shirudo
// supports: the distribution's kernel source package under each of its
// releases, then pkg:generic/linux at the numbers of the release with
// the arch and the distro qualifier builds bind to.
func TestKernelIdentities(t *testing.T) {
	ubuntu := func(v string) string {
		return "PRETTY_NAME=\"Ubuntu " + v + " LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"" + v + "\"\nID=ubuntu\nID_LIKE=debian\n"
	}
	el := func(id, name, v string) string {
		return "NAME=\"" + name + "\"\nVERSION=\"" + v + "\"\nID=\"" + id + "\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"" + v + "\"\n"
	}
	for _, c := range []struct {
		name, osRelease, release string
		status, rpmdb            string // dpkg status; testdata directory of an rpm database
		want                     []string
	}{
		{name: "ubuntu-24.04-generic", osRelease: ubuntu("24.04"), release: "6.8.0-149-generic",
			status: dpkgKernel("6.8.0-149-generic", "6.8.0-149.149", "linux-signed", "linux"),
			want: []string{"pkg:deb/ubuntu/linux@6.8.0-149.149?distro=ubuntu-24.04",
				"pkg:generic/linux@6.8.0-149?arch=x86_64&distro=ubuntu-24.04"}},
		{name: "ubuntu-24.04-hwe", osRelease: ubuntu("24.04"), release: "6.14.0-37-generic",
			status: dpkgKernel("6.14.0-37-generic", "6.14.0-37.37~24.04.1", "linux-signed-hwe-6.14", "linux-hwe-6.14"),
			want: []string{"pkg:deb/ubuntu/linux-hwe-6.14@6.14.0-37.37~24.04.1?distro=ubuntu-24.04",
				"pkg:generic/linux@6.14.0-37?arch=x86_64&distro=ubuntu-24.04"}},
		{name: "ubuntu-24.04-aws", osRelease: ubuntu("24.04"), release: "6.8.0-1030-aws",
			status: dpkgKernel("6.8.0-1030-aws", "6.8.0-1030.32", "linux-signed-aws", "linux-aws"),
			want: []string{"pkg:deb/ubuntu/linux-aws@6.8.0-1030.32?distro=ubuntu-24.04",
				"pkg:generic/linux@6.8.0-1030?arch=x86_64&distro=ubuntu-24.04"}},
		{name: "ubuntu-26.04-generic", osRelease: ubuntu("26.04"), release: "7.0.0-14-generic",
			status: dpkgKernel("7.0.0-14-generic", "7.0.0-14.14", "linux-signed", "linux"),
			want: []string{"pkg:deb/ubuntu/linux@7.0.0-14.14?distro=ubuntu-26.04",
				"pkg:generic/linux@7.0.0-14?arch=x86_64&distro=ubuntu-26.04"}},
		// Debian's image is built from linux-signed-amd64, whose source
		// is linux at the image's version.
		{name: "debian-12-cloud", osRelease: "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nVERSION_CODENAME=bookworm\nID=debian\n",
			release: "6.1.0-41-cloud-amd64",
			status: "Package: linux-image-6.1.0-41-cloud-amd64\nStatus: install ok installed\nPriority: optional\nSection: kernel\n" +
				"Installed-Size: 61302\nMaintainer: Debian Kernel Team <debian-kernel@lists.debian.org>\nArchitecture: amd64\n" +
				"Source: linux-signed-amd64 (6.1.158+1)\nVersion: 6.1.158-1\nDepends: kmod, linux-base (>= 4.3~), initramfs-tools (>= 0.120+deb8u2) | linux-initramfs-tool\n" +
				"Description: Linux 6.1 for x86-64 cloud (signed)\n The Linux kernel 6.1 and modules for use on x86-64 cloud.\n" +
				"Built-Using: linux (= 6.1.158-1)\n\n",
			want: []string{"pkg:deb/debian/linux@6.1.158-1?distro=debian-12",
				"pkg:generic/linux@6.1.0-41?arch=x86_64&distro=debian-12"}},
		// An rpm kernel names its source package in SOURCERPM: the
		// rebuild's own release, then the one of RHEL it rebuilds.
		{name: "almalinux-9.6", osRelease: el("almalinux", "AlmaLinux", "9.6"), release: "5.14.0-570.12.1.el9_6.x86_64",
			rpmdb: "rpm-kernel-el9",
			want: []string{"pkg:rpm/almalinux/kernel@5.14.0-570.12.1.el9_6?distro=almalinux-9",
				"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9",
				"pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9"}},
		{name: "rocky-9.6", osRelease: el("rocky", "Rocky Linux", "9.6"), release: "5.14.0-570.12.1.el9_6.x86_64",
			rpmdb: "rpm-kernel-el9",
			want: []string{"pkg:rpm/rocky/kernel@5.14.0-570.12.1.el9_6?distro=rocky-9",
				"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9",
				"pkg:generic/linux@5.14.0-570.12.1?arch=x86_64&distro=rhel-9"}},
		{name: "almalinux-10.0", osRelease: el("almalinux", "AlmaLinux", "10.0"), release: "6.12.0-55.9.1.el10_0.x86_64",
			rpmdb: "rpm-kernel-el10",
			want: []string{"pkg:rpm/almalinux/kernel@6.12.0-55.9.1.el10_0?distro=almalinux-10",
				"pkg:rpm/redhat/kernel@6.12.0-55.9.1.el10_0?distro=rhel-10",
				"pkg:generic/linux@6.12.0-55.9.1?arch=x86_64&distro=rhel-10"}},
		{name: "rocky-10.0", osRelease: el("rocky", "Rocky Linux", "10.0"), release: "6.12.0-55.9.1.el10_0.x86_64",
			rpmdb: "rpm-kernel-el10",
			want: []string{"pkg:rpm/rocky/kernel@6.12.0-55.9.1.el10_0?distro=rocky-10",
				"pkg:rpm/redhat/kernel@6.12.0-55.9.1.el10_0?distro=rhel-10",
				"pkg:generic/linux@6.12.0-55.9.1?arch=x86_64&distro=rhel-10"}},
	} {
		// Each also as where openat2 is refused (systemd's
		// RestrictSUIDSGID=yes answers it with ENOSYS): the root is then
		// walked by names, and must give the same identities.
		for _, mode := range []string{"openat2", "no-openat2"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				lang.DisableOpenat2(mode == "no-openat2")
				defer lang.DisableOpenat2(false)
				kernelCase(t, c.osRelease, c.release, c.status, c.rpmdb, c.want)
			})
		}
	}
}

// kernelCase inventories a host of an os-release, a dpkg status or an
// rpm database and the running release, and compares the kernel's
// identities.
func kernelCase(t *testing.T, osRelease, release, status, rpmdb string, want []string) {
	t.Helper()
	host := t.TempDir()
	// os-release as the distributions lay it out, a link into /usr/lib.
	write(t, host, "usr/lib/os-release", osRelease)
	if err := os.Mkdir(host+"/etc", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../usr/lib/os-release", host+"/etc/os-release"); err != nil {
		t.Fatal(err)
	}
	if status != "" {
		write(t, host, "var/lib/dpkg/status", status)
	}
	if rpmdb != "" {
		write(t, host, "var/lib/rpm/rpmdb.sqlite", gunzip(t, "testdata/"+rpmdb+"/rpmdb.sqlite.gz"))
	}
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), NoHash: true,
		Host: &HostFacts{Release: release, Machine: "x86_64"}, Scopes: []ScopeReq{{ID: "host"}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(inv.Kernel); !reflect.DeepEqual(got, want) {
		t.Errorf("kernel = %v\nwant     %v\nhost: %v", got, want, inv.Scopes[component.HostScope])
	}
	if got := inv.Kernel.Properties["release"]; got != release {
		t.Errorf("kernel release = %q, want %q", got, release)
	}
}

// A host whose os-release is there but cannot be read is not taken for
// a distribution the table does not have: the kernel would then have no
// distro and every build would be "not supported". The host is not read
// to its end and the kernel is left out, which reads as unknown.
func TestUnreadOSReleaseIsAGap(t *testing.T) {
	host := t.TempDir()
	write(t, host, "var/lib/dpkg/status", dpkgKernel("6.8.0-149-generic", "6.8.0-149.149", "linux-signed", "linux"))
	os.MkdirAll(host+"/etc", 0o755)
	os.MkdirAll(host+"/usr/lib", 0o755)
	os.Symlink("os-release", host+"/etc/os-release") // a loop: ELOOP
	os.Symlink("os-release", host+"/usr/lib/os-release")
	out, err := Run(&WorkerRequest{Version: protoVersion, HostRootFD: openDir(t, host), NoHash: true,
		Host: &HostFacts{Release: "6.8.0-149-generic", Machine: "x86_64"}, Scopes: []ScopeReq{{ID: "host"}}})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Kernel.IDs) != 0 {
		t.Errorf("kernel = %v, want none", ids(inv.Kernel))
	}
	h := inv.Scopes[component.HostScope]
	if h.Complete || !slices.ContainsFunc(h.Gaps, func(g string) bool { return strings.HasPrefix(g, "os-release not read: /etc/os-release: ") }) {
		t.Errorf("host: complete %v, gaps %q", h.Complete, h.Gaps)
	}
}

func gunzip(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}
