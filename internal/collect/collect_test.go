// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/lang"
)

// The three formats of an rpm database, each a copy of a real one cut to
// three packages with rpm --justdb, against what rpm -qa says of it
// (testdata/rpm-*/rpm-qa.txt).
func TestRPMDatabases(t *testing.T) {
	for _, c := range []struct{ dir, file, at string }{
		{"rpm-sqlite", "rpmdb.sqlite", "var/lib/rpm/rpmdb.sqlite"},     // Rocky 9
		{"rpm-ndb", "Packages.db", "usr/lib/sysimage/rpm/Packages.db"}, // openSUSE Leap 15
		{"rpm-bdb", "Packages", "var/lib/rpm/Packages"},                // CentOS 7
	} {
		t.Run(c.dir, func(t *testing.T) {
			root := t.TempDir()
			db, err := os.ReadFile("testdata/" + c.dir + "/" + c.file)
			if err != nil {
				t.Fatal(err)
			}
			write(t, root, c.at, string(db))
			r, err := lang.NewRoot(openDir(t, root), "host")
			if err != nil {
				t.Fatal(err)
			}
			w := newWorker(&WorkerRequest{})
			if n := w.scanRPM(r, &osRelease{m: map[string]string{}}); n != 3 {
				t.Fatalf("%d packages, %v", n, w.h.Errors())
			}
			var got []string
			for _, p := range w.inv.Components() {
				arch, _ := p.Prop("shirudo:package-arch")
				src, _ := p.Prop("shirudo:source-package")
				evr := p.Version()
				if !strings.Contains(evr, ":") {
					evr = "(none):" + evr
				}
				got = append(got, fmt.Sprintf("%s %s %s %s", p.Name(), evr, arch, src))
			}
			sort.Strings(got)
			want, _ := os.ReadFile("testdata/" + c.dir + "/rpm-qa.txt")
			var exp []string
			for _, l := range strings.Split(strings.TrimSpace(string(want)), "\n") {
				f := strings.Fields(l)
				src, _ := rpmSource(f[3])
				exp = append(exp, strings.Join(append(f[:3], src), " "))
			}
			if !reflect.DeepEqual(got, exp) {
				t.Errorf("packages\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(exp, "\n"))
			}
			if o := w.owner[[2]string{"host", "/usr/bin/bash"}]; o == nil || o.Name() != "bash" {
				t.Errorf("owner of /usr/bin/bash: %v", o)
			}
		})
	}
	// A file that is no rpm database is an error of its scope, not a panic.
	root := t.TempDir()
	write(t, root, "var/lib/rpm/Packages", strings.Repeat("\x00", 8192))
	r, _ := lang.NewRoot(openDir(t, root), "host")
	w := newWorker(&WorkerRequest{})
	if n := w.scanRPM(r, &osRelease{m: map[string]string{}}); n != 0 || len(w.h.Errors()) == 0 {
		t.Errorf("%d packages, errors %v", n, w.h.Errors())
	}
}

// The dpkg and apk databases of a root: their packages, and the files
// that say who owns what, distroless status.d included.
func TestDpkgAPK(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/dpkg/status", "Package: a\nStatus: install ok installed\nArchitecture: amd64\nSource: srca (1.0-1)\nVersion: 1.0-1+b1\nDescription: x\n more\n\n"+
		"Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: b\nStatus: install ok installed\nVersion: 2\n")
	write(t, root, "var/lib/dpkg/info/a:amd64.list", "/usr/lib/x86_64-linux-gnu/liba.so.1\n/usr/share/doc/a\n")
	write(t, root, "var/lib/dpkg/status.d/c", "Package: c\nVersion: 3\nArchitecture: all\n")
	write(t, root, "var/lib/dpkg/status.d/c.md5sums", "0123  usr/bin/c\n")
	write(t, root, "lib/apk/db/installed", "P:musl\nV:1.2.5-r0\nA:x86_64\no:musl\nF:lib\nR:ld-musl-x86_64.so.1\nR:libc.musl-x86_64.so.1\n\nP:busybox\nV:1.36\nR:x\n")
	r, _ := lang.NewRoot(openDir(t, root), "host")
	w := newWorker(&WorkerRequest{})
	o := &osRelease{m: map[string]string{"ID": "debian", "VERSION_ID": "12"}}
	if n := w.scanDpkg(r, o); n != 3 {
		t.Fatalf("dpkg: %d packages, %v", n, w.h.Errors())
	}
	if n := w.scanAPK(r, &osRelease{m: map[string]string{"ID": "alpine"}}); n != 2 {
		t.Fatalf("apk: %d packages, %v", n, w.h.Errors())
	}
	var got []string
	for _, c := range w.inv.Components() {
		src, _ := c.Prop("shirudo:source-package")
		got = append(got, c.Ecosystem()+" "+c.Name()+" "+c.Version()+" "+src+" "+c.IDs()[0])
	}
	want := []string{
		"deb a 1.0-1+b1 srca pkg:deb/debian/srca@1.0-1?distro=debian-12",
		"deb b 2  pkg:deb/debian/b@2?distro=debian-12",
		"deb c 3  pkg:deb/debian/c@3?distro=debian-12",
		"apk musl 1.2.5-r0 musl pkg:apk/alpine/musl@1.2.5-r0",
		"apk busybox 1.36  pkg:apk/alpine/busybox@1.36",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for path, owner := range map[string]string{"/usr/lib/x86_64-linux-gnu/liba.so.1": "a", "/usr/bin/c": "c",
		"/usr/lib/ld-musl-x86_64.so.1": "musl", "/x": "busybox"} {
		if o := w.owner[[2]string{"host", path}]; o == nil || o.Name() != owner {
			t.Errorf("owner of %s: %v, want %s", path, o, owner)
		}
	}
}

// Arch is not supported: its pacman database is not read.
func TestNoPacman(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/pacman/local/linux-6.12.1.arch1-1/desc", "%NAME%\nlinux\n\n%VERSION%\n6.12.1.arch1-1\n")
	write(t, root, "var/lib/pacman/local/linux-6.12.1.arch1-1/files", "%FILES%\nusr/lib/modules/\n")
	r, _ := lang.NewRoot(openDir(t, root), "host")
	w := newWorker(&WorkerRequest{})
	if n := w.scanPackages(r, &osRelease{m: map[string]string{"ID": "arch"}}); n != 0 || len(w.inv.Components()) != 0 {
		t.Errorf("%d packages of a pacman database", n)
	}
}

func TestOSRelease(t *testing.T) {
	o := parseOSRelease("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID='24.04'\n# c\nbad line\n")
	if o.m["ID"] != "ubuntu" || o.m["VERSION_ID"] != "24.04" || distroQual(o) != "ubuntu-24.04" || o.keys[0] != "NAME" {
		t.Errorf("%+v", o)
	}
}

func TestMapsAndCgroup(t *testing.T) {
	maps := `55d0 r--p 0 fd:01 1234 /usr/bin/x
55d1 r-xp 1 fd:01 1234 /usr/bin/x
7f00 r-xp 0 08:02 99 /opt/a b/lib c.so (deleted)
7f01 rw-p 0 00:00 0 [heap]
7f02 r--p 0 00:05 0 /dev/zero`
	ms := parseMaps([]byte(maps))
	if len(ms) != 2 || !ms[0].x || ms[0].rng != "55d0" || ms[1].path != "/opt/a b/lib c.so" || !ms[1].deleted {
		t.Errorf("%+v %+v", ms[0], ms[1])
	}
	if devOfMaps("fd:01") != mkdev(0xfd, 1) || mkdev(8, 2) != 0x802 {
		t.Error("dev")
	}
	id, rt, pod := containerOf("0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1234abcd_1234_1234_1234_123456789abc.slice/cri-containerd-" + strings.Repeat("ab", 32) + ".scope\n")
	if id != strings.Repeat("ab", 32) || rt != "containerd" || pod != "1234abcd-1234-1234-1234-123456789abc" {
		t.Error(id, rt, pod)
	}
	if id, _, _ := containerOf("0::/system.slice/docker-" + strings.Repeat("0f", 32) + ".scope"); id != strings.Repeat("0f", 32) {
		t.Error(id)
	}
	// The outermost id below kubepods is the container: a sub-cgroup the
	// container made, named like another container, is not.
	outer, inner := strings.Repeat("1a", 32), strings.Repeat("2b", 32)
	if id, _, _ := containerOf("0::/kubepods/burstable/pod1234abcd-1234-1234-1234-123456789abc/" + outer + "/" + inner); id != outer {
		t.Errorf("kubepods with a sub-cgroup: %s, want the outer id", id)
	}
	if id, _, _ := containerOf("0::/kubepods/besteffort/pod1234abcd-1234-1234-1234-123456789abc/" + outer); id != outer {
		t.Errorf("kubepods: %s", id)
	}
}

func TestLiveParse(t *testing.T) {
	out := []byte(`{"name":"inv_seen","type":"lru_hash","entries":[
		{"key":"{ dev=2049, ino=77, cgroup_id=5 }","value":"{ first_ns=10, last_ns=20, count=3, kind=3, last_pid=42, pad=0 }"},
		{"key":"0x` + strings.Repeat("01000000000000000200000000000000", 1)[:32] + `0300000000000000","value":"0x0a000000000000001400000000000000030000000100000007000000"}]}`)
	es, err := parseLiveJSON(out)
	if err != nil || len(es) != 2 {
		t.Fatal(es, err)
	}
	if es[0] != (LiveEntry{2049, 77, 5, 10, 20, 3, 3, 42}) {
		t.Errorf("%+v", es[0])
	}
	if es[1].Dev != 1 || es[1].Ino != 2 || es[1].CgroupID != 3 || es[1].LastNS != 20 || es[1].Kind != 1 || es[1].LastPID != 7 {
		t.Errorf("%+v", es[1])
	}
	if mountDev([]MountReq{{1, "/"}, {2, "/var/lib/x"}, {3, "/var/lib/xy"}}, "/var/lib/x/a") != 2 {
		t.Error("mountDev")
	}
}

func TestPyJSON(t *testing.T) {
	got := jsonStrMap([]string{"-buildmode", "vcs.time"}, map[string]string{"-buildmode": "exe", "vcs.time": "é\"\n☃𝄞"})
	want := "{\"-buildmode\": \"exe\", \"vcs.time\": \"\\u00e9\\\"\\n\\u2603\\ud834\\udd1e\"}"
	if got != want {
		t.Errorf("%s", got)
	}
}

// The test binary itself is a Go ELF with buildinfo and a GNU build ID
// only when linked externally; the Go build ID note is always there.
func TestElfOnGoBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	f, err := os.Open(self)
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	e, err := parseElf(f)
	if err != nil {
		t.Fatal(err)
	}
	bi, ok := e.goBuildinfo()
	if !ok || !strings.HasPrefix(bi.GoVersion, "go1.") || !strings.Contains(bi.Path, "github.com/conformal-co/shirudo-agent") {
		t.Errorf("buildinfo %+v %v", bi, ok)
	}
	if e.goBuildID() == "" {
		t.Error("no Go build ID")
	}
}

func TestElfOnSystemBinary(t *testing.T) {
	for _, p := range []string{"/bin/ls", "/usr/bin/ls"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		e, err := parseElf(f)
		if err != nil {
			t.Fatal(err)
		}
		id := e.buildID()
		if out, err := exec.Command("file", "-L", p).Output(); err == nil && bytes.Contains(out, []byte("BuildID[sha1]=")) {
			if !bytes.Contains(out, []byte(id)) || id == "" {
				t.Errorf("build id %s not in %s", id, out)
			}
		}
		return
	}
	t.Skip("no /bin/ls")
}

func TestCargoAuditable(t *testing.T) {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	json.NewEncoder(zw).Encode(map[string]interface{}{"packages": []map[string]interface{}{
		{"name": "app", "version": "0.1.0", "source": "local", "root": true},
		{"name": "serde", "version": "1.0.0", "kind": "runtime"},
		{"name": "cc", "version": "1.0.0", "kind": "build"}}})
	zw.Close()
	elf := buildELF64(t, map[string][]byte{".dep-v0": z.Bytes(), ".rodata": []byte("\x00OpenSSL 3.0.2 15 Mar 2022\x00\x003.12.3\x00")})
	e, err := parseElf(bytes.NewReader(elf))
	if err != nil {
		t.Fatal(err)
	}
	pk, ok := e.cargoAuditable()
	if !ok || len(pk) != 3 || !pk[0].Root || pk[1].Kind != "runtime" || pk[2].Kind != "build" {
		t.Fatalf("%+v %v", pk, ok)
	}
	ro := e.section(".rodata", 1<<20)
	fp := rodataFingerprints(map[string]bool{"openssl": true}, ro)
	if len(fp) != 1 || fp[0].version != "3.0.2" || pythonVersionFromRodata(ro, "3.12") != "3.12.3" {
		t.Errorf("%v", fp)
	}
	// A section larger than the cap is not inflated: the file has one,
	// and nothing is read of it.
	big := buildELF64(t, map[string][]byte{".dep-v0": make([]byte, maxCargoSection+1)})
	if e, err = parseElf(bytes.NewReader(big)); err != nil {
		t.Fatal(err)
	}
	if pk, ok := e.cargoAuditable(); !ok || pk != nil {
		t.Errorf("over the cap: %v %v", pk, ok)
	}
}

// A section is read into one buffer of its size: the .rodata of a large
// Go binary is tens of MiB, and io.ReadAll's growing copies of it were
// the worker's largest allocations. A header that claims more than the
// file holds gets what the file holds, not a buffer of the claim.
func TestELFSection(t *testing.T) {
	ro := bytes.Repeat([]byte("rodata.."), 2<<20) // 16 MiB
	file := buildELF64(t, map[string][]byte{".rodata": ro})
	e, err := parseElf(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b := e.section(".rodata", 64<<20)
	runtime.ReadMemStats(&after)
	if !bytes.Equal(b, ro) {
		t.Fatalf("%d bytes read of %d", len(b), len(ro))
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > uint64(len(ro))+(1<<20) {
		t.Errorf("%d MiB allocated to read a 16 MiB section", got>>20)
	}
	if b := e.section(".rodata", 1000); !bytes.Equal(b, ro[:1000]) {
		t.Errorf("under the cap: %d bytes", len(b))
	}
	// The section header (the first after the null one) says 1 GiB.
	shoff := binary.LittleEndian.Uint64(file[40:])
	binary.LittleEndian.PutUint64(file[shoff+64+32:], 1<<30)
	if e, err = parseElf(bytes.NewReader(file)); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&before)
	b = e.section(".rodata", 64<<20)
	runtime.ReadMemStats(&after)
	if len(b) != len(file)-64 || !bytes.Equal(b[:len(ro)], ro) {
		t.Errorf("a section longer than the file: %d bytes", len(b))
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > uint64(len(file))+(1<<20) {
		t.Errorf("%d MiB allocated for a section the file holds %d MiB of", got>>20, len(file)>>20)
	}
}

// buildELF64 writes a minimal little-endian ELF64 with the given sections.
func buildELF64(t testing.TB, secs map[string][]byte) []byte {
	names := []string{""}
	for n := range secs {
		names = append(names, n)
	}
	names = append(names, ".shstrtab")
	var strtab bytes.Buffer
	off := map[string]int{}
	for _, n := range names {
		off[n] = strtab.Len()
		strtab.WriteString(n)
		strtab.WriteByte(0)
	}
	var body bytes.Buffer
	body.Write(make([]byte, 64))
	type sh struct {
		name      string
		off, size int
	}
	var shs []sh
	for _, n := range names[1 : len(names)-1] {
		shs = append(shs, sh{n, body.Len(), len(secs[n])})
		body.Write(secs[n])
	}
	shs = append(shs, sh{".shstrtab", body.Len(), strtab.Len()})
	body.Write(strtab.Bytes())
	shoff := body.Len()
	le := binary.LittleEndian
	body.Write(make([]byte, 64)) // null section
	for _, s := range shs {
		b := make([]byte, 64)
		le.PutUint32(b, uint32(off[s.name]))
		le.PutUint32(b[4:], 1) // SHT_PROGBITS
		if s.name == ".shstrtab" {
			le.PutUint32(b[4:], 3) // SHT_STRTAB
		}
		le.PutUint64(b[24:], uint64(s.off))
		le.PutUint64(b[32:], uint64(s.size))
		body.Write(b)
	}
	out := body.Bytes()
	copy(out, "\x7fELF\x02\x01\x01")
	le.PutUint16(out[16:], 3)
	le.PutUint16(out[18:], 62)
	le.PutUint32(out[20:], 1) // EV_CURRENT
	le.PutUint16(out[52:], 64)
	le.PutUint64(out[40:], uint64(shoff))
	le.PutUint16(out[58:], 64)
	le.PutUint16(out[60:], uint16(len(shs)+1))
	le.PutUint16(out[62:], uint16(len(shs)))
	return out
}

func TestContainersIn(t *testing.T) {
	proc := t.TempDir()
	a, b := strings.Repeat("0f", 32), strings.Repeat("ab", 32)
	for pid, cg := range map[string]string{
		"1":    "0::/init.scope\n",
		"200":  "0::/system.slice/docker-" + b + ".scope\n",
		"201":  "0::/system.slice/docker-" + b + ".scope\n",
		"300":  "0::/machine.slice/libpod-" + a + ".scope/container\n",
		"self": "0::/system.slice/docker-" + strings.Repeat("cd", 32) + ".scope\n",
	} {
		if err := os.MkdirAll(proc+"/"+pid, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(proc+"/"+pid+"/cgroup", []byte(cg), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(containersIn(proc), " "); got != a+" "+b {
		t.Errorf("containersIn = %q, want the two containers, each once, sorted", got)
	}
}

// go-rpmdb reads the database by the descriptor opened in the root, not
// by a path resolved again: a file that is gone from its directory is
// still read.
func TestRPMDatabaseByDescriptor(t *testing.T) {
	for _, c := range []struct{ dir, file string }{{"rpm-sqlite", "rpmdb.sqlite"}, {"rpm-ndb", "Packages.db"}, {"rpm-bdb", "Packages"}} {
		root := t.TempDir()
		db, _ := os.ReadFile("testdata/" + c.dir + "/" + c.file)
		write(t, root, c.file, string(db))
		r, _ := lang.NewRoot(openDir(t, root), "host")
		f, err := r.OpenFile("/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(filepath.Join(root, c.file))
		pkgs, err := rpmPackages(f, time.Minute)
		f.Close()
		if err != nil || len(pkgs) != 3 {
			t.Errorf("%s: %d packages, %v", c.dir, len(pkgs), err)
		}
	}
}

// The files a patch binds to by content are hashed where they are, in
// the host and in a container's root; one that is not there is not
// there, one that is there and cannot be read is a gap.
func TestAppFiles(t *testing.T) {
	host, ctr := t.TempDir(), t.TempDir()
	write(t, ctr, "srv/app/routes/users.py", "def users(): pass\n")
	write(t, host, "srv/app/routes/users.py", "def users(): return 1\n")
	write(t, ctr, "srv/app/secret.py", "x")
	os.Chmod(filepath.Join(ctr, "srv/app/secret.py"), 0)
	w := newWorker(&WorkerRequest{Files: []string{"/srv/app/routes/users.py", "/srv/app/missing.py", "/srv/app/secret.py"}})
	hr, _ := lang.NewRoot(openDir(t, host), "host")
	cr, _ := lang.NewRoot(openDir(t, ctr), "abc")
	w.appFiles(hr, 3)
	w.appFiles(cr, 0)
	got := map[string]string{}
	for _, c := range w.inv.Components() {
		h, _ := c.Prop(propPrefix + "file_sha256")
		got[c.Scope()+" "+c.Purl()] = h + " " + map[int]string{lang.Installed: "installed", lang.InUse: "in-use"}[c.Runtime()]
	}
	purl := "pkg:generic/users.py?path=%2Fsrv%2Fapp%2Froutes%2Fusers.py"
	if len(got) != 2 || !strings.HasSuffix(got["host "+purl], " in-use") || !strings.HasSuffix(got["abc "+purl], " installed") ||
		got["host "+purl] == got["abc "+purl] {
		t.Errorf("%v", got)
	}
	if len(strings.Fields(got["abc "+purl])[0]) != 64 {
		t.Errorf("hash %v", got)
	}
	var gaps []string
	for _, e := range w.h.Errors() {
		gaps = append(gaps, e.Scope+": "+e.Error)
	}
	if os.Geteuid() != 0 && (len(gaps) != 1 || !strings.Contains(gaps[0], "abc: file /srv/app/secret.py asked for by a patch not read")) {
		t.Errorf("gaps %v", gaps)
	}
	if CheckFiles([]string{"relative/x.py"}) == nil || CheckFiles([]string{"/a/../b"}) == nil || CheckFiles([]string{"/a/b.py"}) != nil {
		t.Errorf("CheckFiles")
	}
}

// A Node.js binary names the release it was built from in its headers
// URL, a prerelease line included: both are the interpreter's version.
func TestNodeFingerprint(t *testing.T) {
	for ro, want := range map[string]string{
		"\x00https://nodejs.org/download/release/v26.15.0/node-v26.15.0-headers.tar.gz\x00":               "26.15.0",
		"\x00https://nodejs.org/download/release/v27.0.0-alpha.0.3.0/node-v27.0.0-alpha.0.3.0.tar.gz\x00": "27.0.0-alpha.0.3.0",
	} {
		fp := rodataFingerprints(map[string]bool{"node": true}, []byte(ro))
		if len(fp) != 1 || fp[0].version != want || fp[0].purl != "pkg:generic/node@"+want {
			t.Errorf("%q: %+v", ro, fp)
		}
	}
}
