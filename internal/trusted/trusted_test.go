// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package trusted

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// private is a directory of the test nobody else can write, whatever
// the umask: t.TempDir is made with the umask's bits, and so is the
// directory it is in.
func private(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCheck(t *testing.T) {
	dir := private(t)
	file := filepath.Join(dir, "policy.toml")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Check(file); err != nil {
		t.Fatalf("a private file in a private directory: %v", err)
	}
	if b, err := ReadFile(file); err != nil || string(b) != "x" {
		t.Fatal(b, err)
	}
	if _, err := ReadFile(filepath.Join(dir, "none")); !os.IsNotExist(err) {
		t.Fatalf("a missing file: %v", err)
	}
	for _, mode := range []os.FileMode{0o620, 0o602, 0o666, 0o666 | os.ModeSticky} {
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
		if err := Check(file); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Errorf("mode %v: %v", mode, err)
		}
	}
	os.Chmod(file, 0o644)

	// A directory above that others can write, unless it is sticky.
	sub := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(sub, "catalog.json")
	os.WriteFile(deep, []byte("{}"), 0o644)
	if err := Check(deep); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(dir, "a"), 0o777)
	if err := Check(deep); err == nil || !strings.Contains(err.Error(), filepath.Join(dir, "a")+":") {
		t.Errorf("a world-writable ancestor: %v", err)
	}
	os.Chmod(filepath.Join(dir, "a"), 0o777|os.ModeSticky)
	if err := Check(deep); err != nil {
		t.Errorf("a sticky ancestor: %v", err)
	}
	os.Chmod(filepath.Join(dir, "a"), 0o755)

	// A link is judged by what it leads to.
	os.Chmod(file, 0o666)
	link := filepath.Join(sub, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := Check(link); err == nil {
		t.Error("a link to a world-writable file passes")
	}
}

func TestOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root owns /proc/self too")
	}
	// A root-owned file passes; one of another user does not. The only
	// such files a test can count on are the system's.
	if err := Check("/etc/passwd"); err != nil {
		t.Errorf("/etc/passwd: %v", err)
	}
}

// WriteFile replaces a file whole, with its mode, and leaves nothing
// beside it.
func TestWriteFile(t *testing.T) {
	dir := private(t)
	path := filepath.Join(dir, "sub", "state.json")
	for _, data := range []string{"first", "second, longer"} {
		if err := WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != data {
			t.Fatalf("%q %v", b, err)
		}
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", fi.Mode(), err)
	}
	if di, err := os.Stat(filepath.Dir(path)); err != nil || di.Mode().Perm() != 0o700 {
		t.Errorf("directory %v %v", di.Mode(), err)
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("left beside it: %v", entries)
	}
	// A directory it cannot write to: the file stays as it was.
	os.Chmod(filepath.Dir(path), 0o500)
	defer os.Chmod(filepath.Dir(path), 0o700)
	if os.Geteuid() != 0 {
		if err := WriteFile(path, []byte("third"), 0o600); err == nil {
			t.Error("written into a directory without write permission")
		}
		if b, _ := os.ReadFile(path); string(b) != "second, longer" {
			t.Errorf("the old file is gone: %q", b)
		}
	}
}
