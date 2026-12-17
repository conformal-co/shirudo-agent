// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// The distro package databases: dpkg status (and distroless status.d)
// with osv-scalibr's dpkg extractor and the info/*.list file lists, rpm
// headers of the rpm database (go-rpmdb), apk installed (scalibr's
// record scanner). The file lists give the owner of every loaded ELF.
// Arch's pacman is not read: Arch is not supported.

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/os/apk/apkutil"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmdb "github.com/knqyf263/go-rpmdb/pkg"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	_ "modernc.org/sqlite" // go-rpmdb's SQLite driver, pure Go

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/lang"
)

type osRelease struct {
	keys []string
	m    map[string]string
}

func (o *osRelease) get(k, def string) string {
	if v, ok := o.m[k]; ok {
		return v
	}
	return def
}

func (o *osRelease) set(k, v string) {
	if _, ok := o.m[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

var reOSRelease = regexp.MustCompile(`^([A-Z_]+)=(.*)$`)

func parseOSRelease(txt string) *osRelease {
	o := &osRelease{m: map[string]string{}}
	for _, line := range lang.SplitLines(txt) {
		if m := reOSRelease.FindStringSubmatch(lang.Strip(line)); m != nil {
			v := lang.Strip(m[2])
			if len(v) >= 2 && v[0] == v[len(v)-1] && (v[0] == '"' || v[0] == '\'') {
				v = v[1 : len(v)-1]
			}
			o.set(m[1], v)
		}
	}
	return o
}

// osReleaseOf reads a root's os-release, or what stands in for it. A
// root that has none is a distribution no table knows; one whose files
// could not be read is not: err says why, and the caller makes it a gap
// of the scope, so that what the identities lack for want of a release
// is not taken for an unsupported distribution.
func osReleaseOf(r *lang.Root) (o *osRelease, err error) {
	read := func(inner string) string {
		b, e := r.ReadFile(inner, capText)
		if e != nil {
			if err == nil && !errors.Is(e, syscall.ENOENT) && !errors.Is(e, syscall.ENOTDIR) {
				err = fmt.Errorf("%s: %w", inner, e)
			}
			return ""
		}
		return lang.DecodeUTF8(b)
	}
	txt := read("/etc/os-release")
	if txt == "" {
		txt = read("/usr/lib/os-release")
	}
	o = parseOSRelease(txt)
	if len(o.m) == 0 {
		if a := read("/etc/alpine-release"); a != "" {
			o.set("ID", "alpine")
			o.set("VERSION_ID", lang.Strip(a))
		} else if d := read("/etc/debian_version"); d != "" {
			o.set("ID", "debian")
			o.set("VERSION_ID", lang.Strip(d))
		}
	}
	if len(o.m) > 0 {
		err = nil
	}
	return o, err
}

func distroQual(o *osRelease) string {
	id := o.m["ID"]
	if id == "" {
		return ""
	}
	if v := o.m["VERSION_ID"]; v != "" {
		return id + "-" + v
	}
	return id
}

func normUsrmerge(p string) string {
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/"} {
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return p
}

func (w *worker) indexOwner(scope, path string, c *lang.Component) {
	w.owner[[2]string{scope, normUsrmerge(path)}] = c
}

// distroIDs are the identities of a distribution's package: its source
// package under each release the distribution table has for the root's
// os-release, most specific first. A release the table does not have
// gets the name alone, with no distro on it, which no record names.
func distroIDs(o *osRelease, typ, ns, source, version string) []string {
	var vendors []component.Vendor
	for _, v := range component.Vendors(o.m["ID"], o.m["VERSION_ID"]) {
		if v.Type == typ {
			vendors = append(vendors, v)
		}
	}
	var out []string
	for _, id := range component.Package(vendors, source, version).IDs {
		out = append(out, id.String())
	}
	if len(out) == 0 {
		out = []string{component.PURL{Type: typ, Namespace: strings.ToLower(ns), Name: source, Version: version}.String()}
	}
	return out
}

// dpkgSource reads a Source field: "name", or "name (version)" where
// the source package's version is not the binary package's.
func dpkgSource(f string) (name, version string) {
	name, rest, _ := strings.Cut(lang.Strip(f), " ")
	if i := strings.IndexByte(rest, '('); i >= 0 {
		if j := strings.IndexByte(rest[i:], ')'); j > 0 {
			version = lang.Strip(rest[i+1 : i+j])
		}
	}
	return name, version
}

// rpmSource reads SOURCERPM, name-version-release.src.rpm.
func rpmSource(f string) (name, vr string) {
	f = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(f, ".rpm"), ".src"), ".nosrc")
	i := strings.LastIndexByte(f, '-')
	if i <= 0 {
		return "", ""
	}
	j := strings.LastIndexByte(f[:i], '-')
	if j <= 0 {
		return "", ""
	}
	return f[:j], f[j+1:]
}

// shipsMarker: a file by which a language package or an application a
// distribution package ships is found again (identify, worker.go).
func shipsMarker(path string) bool {
	for _, suf := range shipMarkers {
		if strings.HasSuffix(path, suf) {
			return true
		}
	}
	return strings.HasSuffix(path, ".egg-info") || strings.HasSuffix(path, ".jar")
}

var shipMarkers = []string{"/METADATA", "/PKG-INFO", "/package.json", "/wp-includes/version.php",
	"/core/lib/Drupal.php", "/composer/installed.json"}

// scanDpkg reads a root's dpkg database: the status file and, for each
// package, its list of files. Every root is read for itself. Two
// containers of one image have the same status file, but the lists are
// what says which package owns a path, and a container can write its
// own: one container's lists never decide for another.
//
// The status file (and distroless status.d) is osv-scalibr's dpkg
// extractor's; the file lists, which say who owns what a process loads,
// are ours.
func (w *worker) scanDpkg(r *lang.Root, o *osRelease) int {
	scope := r.Scope()
	dq := distroQual(o)
	ns := o.get("ID", "debian")
	n := 0
	sources := []string{}
	if w.dbReadable(r, "/var/lib/dpkg/status", 64<<20) {
		sources = append(sources, "/var/lib/dpkg/status")
	}
	for _, f := range r.ListDir("/var/lib/dpkg/status.d") { // distroless
		if !strings.HasSuffix(f, ".md5sums") {
			sources = append(sources, "/var/lib/dpkg/status.d/"+f)
		}
	}
	for _, src := range sources {
		pkgs, ok, err := lang.Extract(dpkgExtractor, r, src)
		if !ok {
			if src == "/var/lib/dpkg/status" {
				w.h.Gap(scope, "package database "+src+" not read to its end")
			}
			continue
		}
		if err != nil {
			w.h.Errorf(scope, src, err)
		}
		for _, p := range pkgs {
			m, _ := p.Metadata.(*dpkgmeta.Metadata)
			if m == nil || p.Name == "" || p.Version == "" {
				continue
			}
			name, ver, arch := p.Name, p.Version, m.Architecture
			q := map[string]string{"arch": arch, "distro": dq}
			var props []lang.Prop
			if arch != "" {
				props = append(props, lang.P("shirudo:package-arch", arch))
			}
			if m.SourceName != "" {
				props = append(props, lang.P("shirudo:source-package", m.SourceName))
			}
			pu := lang.Purl("deb", name, ver, ns, q)
			c := w.inv.Add(scope, "library", "deb", name, ver, pu, "", "dpkg", lang.Installed, 0, "", props...)
			c.SetIDs(distroIDs(o, "deb", ns, cmp.Or(m.SourceName, name), cmp.Or(m.SourceVersion, ver)))
			n++
			for _, path := range lang.SplitLines(w.dpkgList(r, src, name, arch)) {
				if dpkgOwns(path) {
					w.indexOwner(scope, path, c)
				}
			}
		}
	}
	return n
}

var (
	dpkgExtractor = mustExtractor(dpkg.New(&cpb.PluginConfig{}))
)

func mustExtractor(e filesystem.Extractor, err error) filesystem.Extractor {
	if err != nil {
		panic(err)
	}
	return e
}

func dpkgOwns(path string) bool {
	return shipsMarker(path) || strings.HasSuffix(path, ".so") || strings.HasSuffix(path, ".jar") || strings.HasSuffix(path, ".dll") ||
		strings.Contains(path, ".so.") || strings.Contains(path, "/bin/") || strings.Contains(path, "/sbin/") ||
		strings.Contains(path, "/libexec/") || strings.Contains(path, "/lib/")
}

// dpkgList is a package's list of files: info/<name>:<arch>.list or
// info/<name>.list, or for a distroless status.d entry its md5sums.
func (w *worker) dpkgList(r *lang.Root, src, name, arch string) string {
	archS := arch
	if archS == "" {
		archS = "None"
	}
	lst, found := "", false
	for _, cand := range []string{"/var/lib/dpkg/info/" + name + ":" + archS + ".list", "/var/lib/dpkg/info/" + name + ".list"} {
		t, ok := r.ReadText(cand, 32<<20)
		if ok {
			lst, found = t, true
		}
		if t != "" {
			break
		}
	}
	if found {
		return lst
	}
	if d, f, _ := strings.Cut(strings.TrimPrefix(src, "/var/lib/dpkg/"), "/"); d == "status.d" {
		md5, _ := r.ReadText("/var/lib/dpkg/status.d/"+f+".md5sums", capText)
		var ls []string
		for _, l := range lang.SplitLines(md5) {
			if i := strings.IndexByte(l, ' '); i >= 0 {
				ls = append(ls, "/"+strings.TrimLeft(l[i:], " \t\n\r\v\f"))
			}
		}
		return strings.Join(ls, "\n")
	}
	return ""
}

// rpmDBs are where an rpm database is, in the order rpm itself prefers
// its backends: SQLite (RHEL 9, Fedora), NDB (SUSE), Berkeley DB (RHEL 7
// and 8, Amazon Linux 2). /var/lib/rpm is a link to the second directory on
// SUSE; the first that is there is read.
var rpmDBs = []string{
	"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
	"/var/lib/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages.db",
	"/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/Packages",
}

// rpmPackages lists the packages of an rpm database, in whichever of the
// three formats it is, with go-rpmdb. The file is opened through the root
// and handed to go-rpmdb by its descriptor, so what is read is what was
// resolved inside the root (SQLite through rpmvfs.go). Of SQLite what is
// committed to the main file is read, not a write-ahead log: rpm
// checkpoints it when it closes the database.
//
// go-rpmdb reads in a goroutine of its own, and a corrupt Berkeley DB can
// keep it there: the list is given up on after timeout, as an error.
func rpmPackages(f *lang.File, timeout time.Duration) ([]*rpmdb.PackageInfo, error) {
	type result struct {
		pkgs []*rpmdb.PackageInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		defer func() {
			if e := recover(); e != nil {
				done <- result{err: fmt.Errorf("go-rpmdb: panic: %v", e)}
			}
		}()
		if err := useFdVFS(); err != nil {
			done <- result{err: err}
			return
		}
		name := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
		rpmFS.add(name, f)
		defer rpmFS.remove(name)
		db, err := rpmdb.Open(name)
		if err != nil {
			done <- result{err: err}
			return
		}
		defer db.Close()
		pkgs, err := db.ListPackages()
		done <- result{pkgs, err}
	}()
	select {
	case r := <-done:
		return r.pkgs, r.err
	case <-time.After(timeout):
		return nil, errors.New("rpm database not read within " + timeout.String())
	}
}

func (w *worker) scanRPM(r *lang.Root, o *osRelease) int {
	scope := r.Scope()
	db := ""
	for _, cand := range rpmDBs {
		if r.IsRegular(cand) {
			db = cand
			break
		}
	}
	if db == "" {
		return 0
	}
	f, err := r.OpenFile(db)
	if err != nil || f.Size() > capRPMDB || lang.TakeRead(f.Size()) != nil {
		if f != nil {
			f.Close()
		}
		w.h.Gap(scope, "package database "+db+" not read to its end")
		return 0
	}
	pkgs, err := rpmPackages(f, rpmTimeout)
	if err == nil {
		f.Close() // else go-rpmdb may still read it
	}
	if err != nil {
		w.h.Errorf(scope, db, err)
		return 0
	}
	ns := o.get("ID", "redhat")
	dq := distroQual(o)
	n := 0
	for _, p := range pkgs {
		if p.Name == "" {
			continue
		}
		evr := p.Version + "-" + p.Release
		epoch := ""
		if e := p.EpochNum(); e != 0 {
			epoch = strconv.Itoa(e)
			evr = epoch + ":" + evr
		}
		var props []lang.Prop
		if p.Arch != "" {
			props = append(props, lang.P("shirudo:package-arch", p.Arch))
		}
		src, srcvr := rpmSource(p.SourceRpm)
		if src != "" {
			props = append(props, lang.P("shirudo:source-package", src))
		}
		c := w.inv.Add(scope, "library", "rpm", p.Name, evr,
			lang.Purl("rpm", p.Name, evr, ns, map[string]string{"arch": p.Arch, "distro": dq, "epoch": epoch}),
			"", "rpmdb", lang.Installed, 0, "", props...)
		// The source package first, which Red Hat's statements before an
		// advisory name; then the binary package, which the advisories of
		// Red Hat and its rebuilds list.
		srcevr := evr
		if srcvr != "" && srcvr != p.Version+"-"+p.Release {
			srcevr = srcvr
			if epoch != "" {
				srcevr = epoch + ":" + srcvr
			}
		}
		ids := distroIDs(o, "rpm", ns, cmp.Or(src, p.Name), srcevr)
		if src != "" && src != p.Name {
			ids = append(ids, distroIDs(o, "rpm", ns, p.Name, evr)...)
		}
		c.SetIDs(ids)
		n++
		for i, base := range p.BaseNames {
			if i >= len(p.DirIndexes) {
				break
			}
			if d := p.DirIndexes[i]; d >= 0 && int(d) < len(p.DirNames) {
				path := p.DirNames[d] + base
				if shipsMarker(path) || strings.Contains(path, ".so") || strings.Contains(path, "/bin/") || strings.Contains(path, "/sbin/") || strings.Contains(path, "/lib") {
					w.indexOwner(scope, path, c)
				}
			}
		}
	}
	return n
}

// rpmTimeout bounds the read of one rpm database.
const rpmTimeout = 60 * time.Second

// scanAPK reads lib/apk/db/installed with osv-scalibr's apk record
// scanner: each package and the files it owns (F: a directory, R: a
// file in it).
func (w *worker) scanAPK(r *lang.Root, o *osRelease) int {
	const db = "/lib/apk/db/installed"
	if !w.dbReadable(r, db, 64<<20) {
		return 0
	}
	f, err := r.OpenFile(db)
	if err != nil || lang.TakeRead(f.Size()) != nil {
		if f != nil {
			f.Close()
		}
		w.h.Gap(r.Scope(), "package database "+db+" not read to its end")
		return 0
	}
	defer f.Close()
	scope := r.Scope()
	dq := distroQual(o)
	ns := o.get("ID", "alpine")
	n := 0
	sc := apkutil.NewScanner(io.NewSectionReader(f, 0, f.Size()))
	sc.DiscardLongLines()
	for sc.Scan() {
		p := map[string]string{}
		var files []string
		d := ""
		for _, kv := range sc.FullRecord() {
			switch kv.Key {
			case "F":
				d = kv.Value
			case "R":
				files = append(files, path.Join("/", d, kv.Value))
			default:
				if _, ok := p[kv.Key]; !ok {
					p[kv.Key] = kv.Value
				}
			}
		}
		name, ok := p["P"]
		if !ok {
			continue
		}
		var props []lang.Prop
		if src, ok := p["o"]; ok {
			props = append(props, lang.P("shirudo:source-package", src))
		}
		c := w.inv.Add(scope, "library", "apk", name, p["V"],
			lang.Purl("apk", name, p["V"], ns, map[string]string{"arch": p["A"], "distro": dq}),
			"", "apk", lang.Installed, 0, "", props...)
		c.SetIDs(distroIDs(o, "apk", ns, cmp.Or(p["o"], name), p["V"]))
		n++
		for _, f := range files {
			w.indexOwner(scope, f, c)
		}
	}
	if err := sc.Err(); err != nil {
		w.h.Errorf(scope, db, err)
	}
	return n
}

// dbReadable is whether a package database kept as one file is there to
// be read. One that is there and cannot be read, or is larger than the
// limit, is a gap of its scope: its packages are not known.
func (w *worker) dbReadable(r *lang.Root, path string, limit int64) bool {
	_, _, size, mode, ok := r.Stat(path)
	if !ok {
		return false
	}
	if mode&syscall.S_IFMT != syscall.S_IFREG || size >= limit {
		w.h.Gap(r.Scope(), "package database "+path+" not read to its end")
		return false
	}
	return true
}

func (w *worker) scanPackages(r *lang.Root, o *osRelease) int {
	return w.scanDpkg(r, o) + w.scanRPM(r, o) + w.scanAPK(r, o)
}
