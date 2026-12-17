// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// withoutOpenat2 runs f as on a host whose seccomp filter refuses
// openat2 with ENOSYS (systemd's RestrictSUIDSGID=yes).
func withoutOpenat2(t *testing.T, f func()) {
	t.Helper()
	noOpenat2 = true
	defer func() { noOpenat2 = false }()
	f()
}

// resolveAt gives what openat2 gives, file or error, for every path and
// flag shirudo resolves with, on a tree of the links a container may
// hold: absolute, climbing, looping, dangling, to directories.
func TestResolveAtAsOpenat2(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("host"), 0o644)
	dir := t.TempDir()
	for _, d := range []string{"etc", "usr/lib", "a/b/c", "var/lib/dpkg"} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	os.WriteFile(filepath.Join(dir, "usr/lib/os-release"), []byte("ID=ubuntu\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "var/lib/dpkg/status"), []byte("Package: a\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "a/b/c/f"), []byte("f"), 0o644)
	for link, target := range map[string]string{
		"etc/os-release": "../usr/lib/os-release",
		"abs":            "/usr/lib",
		"absfile":        "/usr/lib/os-release",
		"climb":          "../../../../../../" + outside + "/secret",
		"host":           filepath.Join(outside, "secret"),
		"loop1":          "loop2",
		"loop2":          "loop1",
		"dangling":       "nowhere",
		"a/b/up":         "../..",
		"a/b/c/top":      "/",
		"a/b/c/chain":    "../../b/up/abs",
		"procself":       "/proc/self/environ",
		"dotdot":         "..",
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	root, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(root)
	paths := []string{"", "/", ".", "..", "/..", "/../../..", "etc/os-release", "/etc/os-release", "abs", "abs/os-release",
		"absfile", "climb", "host", "loop1", "dangling", "a/b/up", "a/b/up/usr/lib/os-release", "a/b/c/top/etc/os-release",
		"a/b/c/chain", "a/b/c/chain/os-release", "procself", "dotdot", "dotdot/dotdot/etc", "a/b/c/f", "a/b/c/f/x",
		"a/b/../b/c/./f", "var/lib/dpkg/status", "nothing/here", "usr/lib/", "a//b///c"}
	flagSets := []struct {
		flags, resolve uint64
	}{
		{oPath, resolveInRoot | resolveNoMagiclinks},
		{syscall.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY, resolveInRoot | resolveNoMagiclinks},
		{syscall.O_RDONLY | syscall.O_DIRECTORY, resolveInRoot | resolveNoMagiclinks},
		{oPath | syscall.O_NOFOLLOW, resolveBeneath | resolveNoSymlinks | resolveNoMagiclinks},
		{syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW, resolveBeneath | resolveNoSymlinks | resolveNoMagiclinks},
		{oPath | syscall.O_NOFOLLOW, resolveBeneath | resolveNoMagiclinks},
	}
	same := func(a, b int) bool {
		var sa, sb syscall.Stat_t
		syscall.Fstat(a, &sa)
		syscall.Fstat(b, &sb)
		return sa.Dev == sb.Dev && sa.Ino == sb.Ino
	}
	for _, fs := range flagSets {
		for _, p := range paths {
			want, werr := sysOpenat2Call(root, p, fs.flags, fs.resolve)
			if werr == syscall.ENOSYS {
				t.Skip("openat2 is refused here: nothing to compare with")
			}
			got, gerr := resolveAt(root, p, fs.flags, fs.resolve)
			switch {
			case werr != nil && gerr != nil:
				// Both refuse; the kernel says ELOOP or EXDEV where a
				// walk by names may say ENOENT first, or the other way.
			case werr != nil || gerr != nil:
				t.Errorf("%q flags %#x resolve %#x: openat2 %v, resolveAt %v", p, fs.flags, fs.resolve, werr, gerr)
			case !same(want, got):
				t.Errorf("%q flags %#x resolve %#x: another file than openat2's", p, fs.flags, fs.resolve)
			}
			if werr == nil {
				syscall.Close(want)
			}
			if gerr == nil {
				syscall.Close(got)
			}
		}
	}
}

// Without openat2 the root confines as it does with it.
func TestRootConfinementWithoutOpenat2(t *testing.T) {
	withoutOpenat2(t, func() { TestRootConfinement(t) })
}
