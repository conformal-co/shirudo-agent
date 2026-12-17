// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

// The bounded filesystem walk for installed-but-not-running language
// software: the markers of each language are found first, then read. The
// executables it finds are for the native scan (Go and Rust module lists). The walk descends one
// name at a time from an open directory fd, never through a symlink.

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
)

var appTops = []string{"/app", "/apps", "/usr/src", "/srv", "/opt", "/var/www", "/home", "/root", "/usr/share/nginx",
	"/var/lib/tomcat*", "/usr/local/tomcat", "/usr/share/java", "/usr/lib/jvm", "/usr/local/lib",
	"/usr/lib/node_modules", "/usr/local/share", "/workspace", "/code", "/data/www", "/usr/local/go"}

var skipDirs = map[string]bool{"proc": true, "sys": true, "dev": true, ".git": true, ".cache": true,
	"__pycache__": true, ".npm": true, ".m2": true, ".gradle": true, ".cargo": true, ".rustup": true, "snap": true}

var sitePatterns = []string{"/usr/lib/python3*/site-packages", "/usr/lib/python3*/dist-packages", "/usr/lib/python3/dist-packages",
	"/usr/local/lib/python3*/site-packages", "/usr/local/lib/python3*/dist-packages",
	"/usr/lib64/python3*/site-packages", "/usr/lib/python2*/site-packages"}

type Found struct {
	site, node, composer, wp, drupal, jar map[string]bool
	// Unowned executables in bin dirs and app trees, for the native
	// scan's Go and Rust module lists.
	elf map[string]bool
}

func newFound() *Found {
	return &Found{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{},
		map[string]bool{}, map[string]bool{}}
}

// openDirAt opens one directory entry of dirfd (a single name, no
// symlink), after checking through an O_PATH fd that it is a directory on
// a real file system.
func openDirAt(dirfd int, name string) (int, error) {
	const res = resolveBeneath | resolveNoSymlinks | resolveNoMagiclinks
	pfd, err := openat2(dirfd, name, oPath|syscall.O_NOFOLLOW, res)
	if err != nil {
		return -1, err
	}
	pst, err := fstatOK(pfd)
	syscall.Close(pfd)
	if err != nil {
		return -1, err
	}
	if !isDir(&pst) {
		return -1, syscall.ENOTDIR
	}
	fd, err := openat2(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, res)
	if err != nil {
		return -1, err
	}
	st, err := fstatOK(fd)
	if err == nil && (st.Ino != pst.Ino || st.Dev != pst.Dev) {
		err = errChanged
	}
	if err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

// lstatAt stats one entry of dirfd without following it.
func lstatAt(dirfd int, name string, st *syscall.Stat_t) error {
	fd, err := openat2(dirfd, name, oPath|syscall.O_NOFOLLOW, resolveBeneath|resolveNoMagiclinks)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	return syscall.Fstat(fd, st)
}

type walker struct {
	h      *Helper
	r      *Root
	f      *Found
	budget *int
	done   bool
}

// classify splits a directory's entries in two: entries
// that are directories, symlinks to directories included, and the rest.
func (w *walker) classify(dirfd int, inner string, ents []dirent) (dns []string, fns []string, real map[string]bool) {
	real = map[string]bool{}
	for _, e := range ents {
		typ := e.typ
		if typ == syscall.DT_UNKNOWN {
			var st syscall.Stat_t
			if lstatAt(dirfd, e.name, &st) == nil {
				switch st.Mode & syscall.S_IFMT {
				case syscall.S_IFDIR:
					typ = syscall.DT_DIR
				case syscall.S_IFLNK:
					typ = syscall.DT_LNK
				default:
					typ = syscall.DT_REG
				}
			}
		}
		switch typ {
		case syscall.DT_DIR:
			dns = append(dns, e.name)
			real[e.name] = true
		case syscall.DT_LNK:
			// A symlink to a directory is listed with the directories
			// (resolved inside the root) but never descended into.
			if w.r.IsDir(inner + "/" + e.name) {
				dns = append(dns, e.name)
			} else {
				fns = append(fns, e.name)
			}
		default:
			fns = append(fns, e.name)
		}
	}
	return
}

func removeFirst(s []string, x string) ([]string, bool) {
	for i, v := range s {
		if v == x {
			return append(s[:i:i], s[i+1:]...), true
		}
	}
	return s, false
}

func (w *walker) walk(dirfd int, inner string) {
	if w.done {
		return
	}
	if budget.expired() {
		w.h.Gap(w.r.scope, budget.why())
		w.done = true
		return
	}
	ents, err := readDirFD(dirfd)
	if err != nil {
		return
	}
	dns, fns, real := w.classify(dirfd, inner, ents)
	*w.budget -= len(dns) + len(fns)
	stats.DirsWalked++
	if *w.budget < 0 {
		w.h.Gap(w.r.scope, "filesystem scan budget exhausted")
		w.done = true
		return
	}
	f := w.f
	depth := strings.Count(inner, "/")
	fset := map[string]bool{}
	for _, n := range fns {
		fset[n] = true
	}
	var ok bool
	if dns, ok = removeFirst(dns, "node_modules"); ok {
		f.node[inner] = true
	}
	if strings.HasSuffix(inner, "/site-packages") || strings.HasSuffix(inner, "/dist-packages") {
		f.site[inner] = true
		return
	}
	if fset["installed.json"] && strings.HasSuffix(inner, "/vendor/composer") {
		f.composer[inner[:len(inner)-len("/composer")]] = true
	}
	if fset["version.php"] && strings.HasSuffix(inner, "/wp-includes") {
		f.wp[inner[:len(inner)-len("/wp-includes")]] = true
	}
	if strings.HasSuffix(inner, "/core/lib") && fset["Drupal.php"] {
		f.drupal[inner[:len(inner)-len("/core/lib")]] = true
	}
	elfDir := (strings.HasSuffix(inner, "/bin") || strings.HasSuffix(inner, "/sbin") ||
		strings.HasPrefix(inner, "/app") || strings.HasPrefix(inner, "/opt") || strings.HasPrefix(inner, "/srv")) &&
		(w.r.scope != "host" || !(strings.HasPrefix(inner, "/home") || strings.HasPrefix(inner, "/root") ||
			strings.HasPrefix(inner, "/srv")))
	for _, n := range fns {
		if elfDir && !strings.Contains(n, ".") {
			f.elf[inner+"/"+n] = true
		}
		if strings.HasSuffix(n, ".jar") || strings.HasSuffix(n, ".war") || strings.HasSuffix(n, ".ear") {
			f.jar[inner+"/"+n] = true
		}
	}
	keep := dns[:0:0]
	for _, d := range dns {
		if strings.HasSuffix(inner, "/wp-content") && (d == "uploads" || d == "cache") {
			continue
		}
		if strings.HasPrefix(d, "io.containerd") || d == "overlay2" || d == "snapshots" {
			continue
		}
		if !skipDirs[d] && !strings.HasPrefix(d, ".") && depth < 12 && d != "vendor" ||
			d == "vendor" && slices.Contains(w.r.ListDir(inner+"/vendor"), "composer") {
			keep = append(keep, d)
		}
	}
	if keep, ok = removeFirst(keep, "vendor"); ok {
		f.composer[inner+"/vendor"] = true
	}
	for _, d := range keep {
		if w.done {
			return
		}
		if !real[d] {
			continue // a symlink to a directory is listed, not entered
		}
		if w.r.Skipped(inner+"/"+d) != "" {
			continue
		}
		fd, err := openDirAt(dirfd, d)
		if err != nil {
			if err == errRemoteFS {
				w.h.Gap(w.r.scope, "network or FUSE file system at "+inner+"/"+d+" not read")
			}
			continue
		}
		w.walk(fd, inner+"/"+d)
		syscall.Close(fd)
	}
}

// FSDiscover walks a root for the markers of language software, within
// a budget of directory entries.
func (h *Helper) FSDiscover(r *Root, entries int) *Found {
	fsBudget := &entries
	f := newFound()
	var tops []string
	for _, t := range appTops {
		if strings.Contains(t, "*") {
			tops = append(tops, r.Glob(t)...)
		} else if r.IsDir(t) {
			tops = append(tops, t)
		}
	}
	for _, p := range sitePatterns {
		for _, s := range r.Glob(p) {
			f.site[s] = true
		}
	}
	w := &walker{h: h, r: r, f: f, budget: fsBudget}
	for _, top := range tops {
		if w.done {
			break
		}
		if r.Skipped(top) != "" {
			continue
		}
		fd, err := openat2(r.fd, top, oPath, resolveInRoot|resolveNoMagiclinks)
		if err != nil {
			continue
		}
		st, err := fstatOK(fd)
		syscall.Close(fd)
		if err != nil || !isDir(&st) {
			continue
		}
		dfd, err := openat2(r.fd, top, syscall.O_RDONLY|syscall.O_DIRECTORY, resolveInRoot|resolveNoMagiclinks)
		if err != nil {
			continue
		}
		if st2, err := fstatOK(dfd); err == nil && st2.Ino == st.Ino && st2.Dev == st.Dev {
			w.walk(dfd, top)
		}
		syscall.Close(dfd)
	}
	return f
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var reJDKJar = regexp.MustCompile(`/(jdk|jre)[^/]*/lib/`)

// ScanScopeFS reads the language software the walk found.
func (h *Helper) ScanScopeFS(r *Root, f *Found) {
	for _, s := range sortedSet(f.site) {
		h.scanSitePackages(r, s, Installed, 0)
	}
	for _, d := range sortedSet(f.node) {
		h.scanNodeApp(r, d, Installed, 0)
	}
	for _, v := range sortedSet(f.composer) {
		h.scanComposer(r, v, Installed, 0)
	}
	for _, w := range sortedSet(f.wp) {
		h.scanWordPress(r, w, Installed, 0)
	}
	for _, d := range sortedSet(f.drupal) {
		h.scanDrupal(r, d, Installed, 0)
	}
	for _, j := range sortedSet(f.jar) {
		if strings.Contains(j, "/jvm/") || strings.Contains(j, "/openjdk/") || reJDKJar.MatchString(j) {
			continue // the JDK's own jars: the JDK is the component
		}
		if budget.expired() {
			h.Gap(r.scope, budget.why())
			return
		}
		if !h.jarsSeen[r.scope][j] && r.Exists(j) {
			h.recordJarFile(r, j, j, Installed, 0)
		}
	}
}

// Executables are the walk's executable candidates, sorted.
func (f *Found) Executables() []string { return sortedSet(f.elf) }

// AddExecutable adds a candidate.
func (f *Found) AddExecutable(p string) { f.elf[p] = true }
