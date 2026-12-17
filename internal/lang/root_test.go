// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRootConfinement(t *testing.T) {
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("host secret"), 0o644)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "etc"), 0o755)
	os.WriteFile(filepath.Join(dir, "etc/secret"), []byte("root's own"), 0o644)
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "abs"))       // absolute, to the host
	os.Symlink("/etc/secret", filepath.Join(dir, "abs2"))                         // absolute, inside
	os.Symlink("../../../../../../"+outside+"/secret", filepath.Join(dir, "rel")) // climbs out
	os.Symlink("/proc/self/environ", filepath.Join(dir, "procself"))
	syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o644)
	r, err := openRootDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(r.fd)
	ResetBudget(10, nil, 0)
	if b, err := r.ReadFile("/abs", 1<<20); err == nil {
		t.Errorf("absolute symlink left the root: %q", b)
	}
	if b, err := r.ReadFile("/abs2", 1<<20); err != nil || string(b) != "root's own" {
		t.Errorf("absolute symlink inside the root: %q %v", b, err)
	}
	if b, err := r.ReadFile("/rel", 1<<20); err == nil && strings.Contains(string(b), "host secret") {
		t.Error("relative symlink left the root")
	}
	if b, err := r.ReadFile("/../../../../"+outside+"/secret", 1<<20); err == nil && strings.Contains(string(b), "host secret") {
		t.Error(".. left the root")
	}
	if _, err := r.ReadFile("/procself", 1<<20); err == nil {
		t.Error("read through a /proc symlink")
	}
	if _, err := r.ReadFile("/fifo", 1<<20); err != errNotRegular {
		t.Errorf("fifo: %v", err)
	}
	if _, err := r.ReadFile("/etc", 1<<20); err != errNotRegular {
		t.Errorf("dir: %v", err)
	}
	if b, err := r.ReadFile("/etc/secret", 4); err != nil || string(b) != "root" {
		t.Errorf("cap: %q %v", b, err)
	}
	if got := r.ListDir("/"); strings.Join(got, ",") != "abs,abs2,etc,fifo,procself,rel" {
		t.Errorf("listdir: %v", got)
	}
	if r.ListDir("/etc/secret") != nil || !r.IsDir("/etc") || r.IsDir("/fifo") || !r.Exists("/fifo") || r.Exists("/nope") {
		t.Error("stat helpers")
	}
}

// Pseudo file systems are refused even when the root is "/".
func TestPseudoFSRefused(t *testing.T) {
	r, err := openRootDir("/")
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(r.fd)
	ResetBudget(10, nil, 0)
	for _, p := range []string{"/proc/self/status", "/proc/version", "/sys/kernel/notes"} {
		if _, err := r.ReadFile(p, 1<<20); err == nil {
			t.Errorf("%s read", p)
		}
	}
	if r.ListDir("/proc") != nil || r.ListDir("/sys") != nil {
		t.Error("pseudo fs listed")
	}
	w := &walker{h: NewHelper(), r: r, f: newFound(), budget: new(int)}
	*w.budget = 100
	if fd, err := openDirAt(r.fd, "proc"); err == nil {
		syscall.Close(fd)
		t.Error("walk would enter /proc")
	}
	_ = w
}

func TestReadBudget(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "f"), bytes.Repeat([]byte("x"), 1000), 0o644)
	r, _ := openRootDir(dir)
	defer syscall.Close(r.fd)
	ResetBudget(10, nil, 0)
	budget.cur.readLeft = 1500
	if _, err := r.ReadFile("/f", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadFile("/f", 1<<20); err != errBudget {
		t.Errorf("budget: %v", err)
	}
}

// eocd builds an end of central directory record claiming n entries.
func eocd(n uint16, dirSize uint32) []byte {
	b := make([]byte, 22)
	copy(b, "PK\x05\x06")
	binary.LittleEndian.PutUint16(b[8:], n)
	binary.LittleEndian.PutUint16(b[10:], n)
	binary.LittleEndian.PutUint32(b[12:], dirSize)
	return b
}

func TestZipCaps(t *testing.T) {
	// A zip64 directory claiming 2^40 entries is refused before parsing.
	z64 := make([]byte, 56)
	copy(z64, "PK\x06\x06")
	binary.LittleEndian.PutUint64(z64[32:], 1<<40)
	binary.LittleEndian.PutUint64(z64[40:], 1<<40)
	loc := make([]byte, 20)
	copy(loc, "PK\x06\x07")
	binary.LittleEndian.PutUint64(loc[8:], 0)
	data := append(append(z64, loc...), eocd(0xffff, 0xffffffff)...)
	if err := zipPrecheck(bytes.NewReader(data), int64(len(data))); err != errZipCaps {
		t.Errorf("zip64 caps: %v", err)
	}
	data = append(make([]byte, 100), eocd(1000, maxZipDir+1)...)
	if err := zipPrecheck(bytes.NewReader(data), int64(len(data))); err != errZipCaps {
		t.Errorf("dir size cap: %v", err)
	}
	ok := makeZip(t, zent{"a", []byte("b")})
	if err := zipPrecheck(bytes.NewReader(ok), int64(len(ok))); err != nil {
		t.Errorf("good zip: %v", err)
	}
}

// Nested jars are read two levels deep, no more, and inflating stops at
// the scan's budget.
func TestJarNesting(t *testing.T) {
	j := makeZip(t, zent{"META-INF/maven/x/l4/pom.properties", pom("x", "l4", "4")})
	for _, n := range []string{"l3", "l2", "l1"} {
		j = makeZip(t, zent{"META-INF/maven/x/" + n + "/pom.properties", pom("x", n, "1")}, zent{"lib/inner.jar", j})
	}
	h := NewHelper()
	ResetBudget(10, nil, 0)
	r := &Root{fd: -1, scope: "s"}
	h.recordJar(r, bytes.NewReader(j), int64(len(j)), "/a.jar", Installed, 0, 0, nil)
	names := map[string]bool{}
	for _, c := range h.inv.comps {
		names[c.name] = true
	}
	if !names["l1"] || !names["l2"] || !names["l3"] || names["l4"] {
		t.Errorf("nesting: %v", names)
	}
	h = NewHelper()
	ResetBudget(10, nil, 0)
	budget.cur.unzipLeft = 300
	h.recordJar(r, bytes.NewReader(j), int64(len(j)), "/a.jar", Installed, 0, 0, nil)
	if len(h.errs) == 0 {
		t.Error("inflate budget not enforced")
	}
}

// A deflate bomb nested in a jar is not inflated past its declared size.
func TestNestedBomb(t *testing.T) {
	big := bytes.Repeat([]byte{0}, 200<<20)
	bomb := makeZip(t, zent{"BOOT-INF/lib/bomb.jar", big})
	stats = Stats{}
	h := NewHelper()
	ResetBudget(10, nil, 0)
	r := &Root{fd: -1, scope: "s"}
	h.recordJar(r, bytes.NewReader(bomb), int64(len(bomb)), "/b.jar", Installed, 0, 0, nil)
	if stats.BytesInflat > 1<<20 {
		t.Errorf("inflated %d bytes of a 200 MiB entry over the cap", stats.BytesInflat)
	}
}

// Time is one total with a floor for every scope: a scope that has used
// more than its floor stops when the rest is owed to the others, and the
// others still have theirs.
func TestTimeFloors(t *testing.T) {
	b := newBudget(50*time.Second, map[string]time.Duration{"host": 25 * time.Second, "a": 5 * time.Second, "b": 5 * time.Second})
	b.use("a")
	b.cur.used = 19 * time.Second
	if b.expired() {
		t.Fatal("a stopped while more than the others' floors was left")
	}
	b.cur.used = 21 * time.Second // 29 s left, 30 s owed to the host and b
	b.since = time.Now()
	if !b.expired() || b.why() != "time budget exhausted" {
		t.Fatal("a went on into the time the others are owed")
	}
	b.use("b")
	if b.expired() {
		t.Fatal("b has no time though it used none of its floor")
	}
	b.use("host")
	if b.expired() {
		t.Fatal("the host has no time though it used none of its floor")
	}
	b.use("b")
	b.cur.used = 6 * time.Second // past its floor, and the rest is owed to the host
	b.since = time.Now()
	if !b.expired() {
		t.Fatal("b went on into the time the host is owed")
	}
	if got := sortedSet(b.scopes["a"].gaps); len(got) != 1 || got[0] != "time budget exhausted" {
		t.Errorf("a's gaps: %v", got)
	}
	if len(b.scopes["host"].gaps) != 0 {
		t.Errorf("the host has gaps: %v", b.scopes["host"].gaps)
	}
}
