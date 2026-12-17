// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// The worker side: everything parsed from files a container, a package or
// a process controls. It runs sandboxed (sandbox.go), in this order:
// host packages and kernel, each scope's identity and
// packages, each process (native files, then languages), the filesystem
// walk, and the CycloneDX document.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/rust-secure-code/go-rustaudit"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/lang"
)

const (
	capText  = 8 << 20
	capRPMDB = 256 << 20
	maxHash  = 512 << 20
)

type elfInfo struct {
	buildID, soname, goBuildID, goVersion, sha256 string
	haveSoname, symtab                            bool
	gobi                                          *debug.BuildInfo
	cargo                                         []rustaudit.Package
	haveCargo                                     bool
	fps                                           []fpMatch
	pyVersion                                     string
}

type scopeMeta struct {
	id, runtime, podUID string
	os                  *osRelease
	pids                []int
	gaps                []string
	// runGaps are the gaps in what runs: everything but what the
	// file-system walk, which finds what is installed, did not read.
	runGaps     []string
	m           map[string]string // name, image, image_id, ...
	repoDigests []string
	root        *lang.Root
}

type worker struct {
	req       *WorkerRequest
	h         *lang.Helper
	inv       *lang.Inventory
	owner     map[[2]string]*lang.Component
	filesSeen map[[2]string]bool
	elfCache  map[string]*elfInfo
	elfParsed int
	scopes    map[string]*scopeMeta
	order     []string
	hostRoot  *lang.Root
	repoDig   map[string][]string
	hostOS    *osRelease
	fileDev   map[*lang.Component][][2]uint64 // (dev, ino) keys of file components, for live
	pkgIDs    map[*lang.Component][]string    // a distribution package's own identities
	shipped   map[*lang.Component][]string    // upstream identities of what it ships
	// liveNotes say what of inventory-live's sightings could not be
	// used. They are no gap: the scan of what is there now is whole
	// without them.
	liveNotes []string
}

func newWorker(req *WorkerRequest) *worker {
	w := &worker{req: req, h: lang.NewHelper(), owner: map[[2]string]*lang.Component{},
		filesSeen: map[[2]string]bool{}, elfCache: map[string]*elfInfo{},
		scopes: map[string]*scopeMeta{}, fileDev: map[*lang.Component][][2]uint64{},
		pkgIDs: map[*lang.Component][]string{}, shipped: map[*lang.Component][]string{}}
	w.inv = w.h.Inv()
	w.h.Owner = func(scope, path string) *lang.Component { return w.owner[[2]string{scope, normUsrmerge(path)}] }
	return w
}

// timeFloors is the time each scope is guaranteed of the scan's total:
// the host half of it, at most 25 s, and each container 5 s, or an
// equal part of a quarter of the total when there are too many for
// that.
func timeFloors(req *WorkerRequest) map[string]time.Duration {
	total := time.Duration(req.TimeBudget * float64(time.Second))
	floors := map[string]time.Duration{"host": min(total/2, 25*time.Second)}
	n := 0
	for _, s := range req.Scopes {
		if s.ID != "host" {
			n++
		}
	}
	if n == 0 {
		return floors
	}
	each := min(5*time.Second, total/4/time.Duration(n))
	for _, s := range req.Scopes {
		if s.ID != "host" {
			floors[s.ID] = each
		}
	}
	return floors
}

// Run does the worker's scan and returns the CycloneDX document.
func Run(req *WorkerRequest) ([]byte, error) {
	lang.ResetBudget(req.TimeBudget, timeFloors(req), req.ReadBudget)
	lang.UseScope("host")
	w := newWorker(req)
	hr, err := lang.NewRoot(req.HostRootFD, "host")
	if err != nil {
		return nil, fmt.Errorf("host root: %v", err)
	}
	w.hostRoot = hr
	w.h.AddRoot(hr)
	for _, s := range req.Scopes {
		if s.ID == "host" {
			hr.SetSkip(s.SkipMounts)
		}
	}
	// Host: os-release (these keys of it), packages, kernel.
	full, osErr := osReleaseOf(hr)
	w.hostOS = &osRelease{m: map[string]string{}}
	for _, k := range full.keys {
		switch k {
		case "ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "VARIANT_ID", "PRETTY_NAME", "NAME":
			w.hostOS.set(k, full.m[k])
		}
	}
	hs := &scopeMeta{id: "host", os: w.hostOS, root: hr, m: map[string]string{}}
	w.scopes["host"] = hs
	w.order = append(w.order, "host")
	hs.gaps = append(hs.gaps, req.Gaps...)
	if req.OnlyContainer != "" {
		hs.gaps = append(hs.gaps, "not scanned (--only-container)")
	}
	if osErr != nil {
		w.h.Gap("host", "os-release not read: "+osErr.Error())
	}
	w.scanPackages(hr, w.hostOS)
	// The kernel's identities come from its package. Where the host's
	// package database was not read to its end the kernel would look
	// like one no package owns: it is left out, which reads as unknown.
	var kpkg *lang.Component
	pkgver := ""
	if len(w.h.Errors()) == 0 && len(lang.BudgetGaps("host")) == 0 {
		kpkg, pkgver = w.kernelComponent()
	} else {
		hs.gaps = append(hs.gaps, "kernel not identified: the host's os-release or package database was not read to its end")
	}
	// Containers, in the order of the request.
	for _, s := range req.Scopes {
		if s.ID == "host" {
			hs.pids = s.Pids
			hs.gaps = append(hs.gaps, s.Gaps...)
			continue
		}
		m := &scopeMeta{id: s.ID, runtime: s.Runtime, podUID: s.PodUID, pids: s.Pids, m: map[string]string{},
			gaps: append([]string(nil), s.Gaps...)}
		lang.UseScope(s.ID)
		w.containerMeta(m)
		w.scopes[s.ID] = m
		w.order = append(w.order, s.ID)
		if s.RootFD >= 0 {
			r, err := lang.NewRoot(s.RootFD, s.ID)
			if err == nil {
				r.SetSkip(s.SkipMounts)
				m.root = r
				w.h.AddRoot(r)
			}
		}
		if m.root == nil {
			m.gaps = append(m.gaps, "container root not readable")
			m.os = &osRelease{m: map[string]string{}}
			continue
		}
		var osErr error
		if m.os, osErr = osReleaseOf(m.root); osErr != nil {
			w.h.Gap(s.ID, "os-release not read: "+osErr.Error())
		}
		w.scanPackages(m.root, m.os)
	}
	procs := append([]ProcReq(nil), req.Processes...)
	sort.SliceStable(procs, func(i, j int) bool { return procs[i].PID < procs[j].PID })
	for i := range procs {
		p := &procs[i]
		s := w.scopes[p.Scope]
		if !p.Analyse || s == nil || s.root == nil {
			continue
		}
		// A scope whose time is up loses its remaining processes, and
		// says so; the others go on with their own.
		lang.UseScope(p.Scope)
		if exp, why := lang.Expired(); exp {
			w.h.Gap(p.Scope, why)
			continue
		}
		w.analyseProcess(p, s.root)
	}
	// The files builds bind to by content, by path.
	if len(req.Files) > 0 {
		for _, sid := range w.order {
			s := w.scopes[sid]
			if s.root == nil || (req.OnlyContainer != "" && sid == "host") {
				continue
			}
			lang.UseScope(sid)
			w.appFiles(s.root, len(s.pids))
		}
	}
	// What runs has been read: the package databases and every process.
	// The gaps so far are gaps in that; the walk that follows finds what
	// is installed, and its gaps are its own.
	for _, sid := range w.order {
		s := w.scopes[sid]
		s.runGaps = append(append([]string(nil), s.gaps...), lang.BudgetGaps(sid)...)
		if s.root != nil {
			for _, m := range s.root.Refused() {
				s.runGaps = append(s.runGaps, "network or FUSE file system at "+m+" not read")
			}
		}
	}
	w.h.Walking()
	if req.ScanFS {
		for _, sid := range w.order {
			s := w.scopes[sid]
			if s.root == nil || (req.OnlyContainer != "" && sid == "host") {
				continue
			}
			lang.UseScope(sid)
			if exp, why := lang.Expired(); exp {
				w.h.Gap(sid, why)
				continue
			}
			w.scanScopeFS(s.root)
		}
	}
	lang.UseScope("")
	if req.Live != nil {
		w.mergeLive(req.Live)
	}
	w.identify()
	return w.render(kpkg, pkgver)
}

// ---- native files -----------------------------------------------------

var nativeHints = []struct {
	rx    *regexp.Regexp
	names []string
}{
	{regexp.MustCompile(`/libssl\.so|/libcrypto\.so`), []string{"openssl"}},
	{regexp.MustCompile(`/libc\.so\.6$|/libc-2\.\d+\.so$`), []string{"glibc"}},
	{regexp.MustCompile(`/libz\.so`), []string{"zlib"}},
	{regexp.MustCompile(`/nginx$`), []string{"nginx"}},
	{regexp.MustCompile(`/(apache2|httpd)$`), []string{"httpd"}},
	{regexp.MustCompile(`/php[\d.]*$|/php-fpm[\d.]*$|/libphp[\d.]*\.so$|/php[\d.]*-fpm$`), []string{"php"}},
	{regexp.MustCompile(`/libruby[\w.\-]*\.so|/ruby[\d.]*$`), []string{"ruby"}},
	{regexp.MustCompile(`/node(js)?$|/libnode\.so`), []string{"node"}},
	{regexp.MustCompile(`/sshd?$`), []string{"openssh"}},
	{regexp.MustCompile(`/libsqlite3\.so`), []string{"sqlite"}},
	{regexp.MustCompile(`/libxml2\.so`), []string{"libxml2"}},
	{regexp.MustCompile(`/redis-server$`), []string{"redis"}},
	{regexp.MustCompile(`/postgres$`), []string{"postgresql"}},
}

var rePyBin = regexp.MustCompile(`/(?:python|libpython)(\d\.\d+)[a-z]*(?:\.so[\d.]*)?$`)

// hints returns the rodata patterns for a path and the Python X.Y, if any.
func hintsOf(path string) (map[string]bool, string) {
	h := map[string]bool{}
	for _, n := range nativeHints {
		if n.rx.MatchString(path) {
			for _, x := range n.names {
				h[x] = true
			}
		}
	}
	xy := ""
	if m := rePyBin.FindStringSubmatch(path); m != nil {
		h["python"] = true
		xy = m[1]
	}
	return h, xy
}

type readerAtSize interface {
	io.ReaderAt
	Size() int64
}

// inspectELF reads what identifies an ELF file, cached by key; the first
// call decides whether the rodata strings and the hash are taken. A panic
// of the ELF readers on a hostile file is caught: the file is one that
// did not parse, and the panic is counted.
func (w *worker) inspectELF(f readerAtSize, key string, hints map[string]bool, xy string, doHash bool) (info *elfInfo) {
	if info, ok := w.elfCache[key]; ok {
		return info
	}
	defer func() {
		if e := recover(); e != nil {
			lang.CountPanic()
			fmt.Fprintf(os.Stderr, "shirudo-agent lang-worker: ELF %s: panic: %v\n%s", key, e, debug.Stack())
			info = nil
		}
		w.elfCache[key] = info
	}()
	if f == nil {
		return nil
	}
	e, err := parseElf(f)
	if err != nil {
		return nil
	}
	w.elfParsed++
	info = &elfInfo{buildID: e.buildID()}
	info.symtab = e.f.Section(".symtab") != nil
	info.soname, info.haveSoname = e.soname()
	if bi, ok := e.goBuildinfo(); ok {
		info.gobi = bi
		info.goVersion = bi.GoVersion
		info.goBuildID = e.goBuildID()
	}
	info.cargo, info.haveCargo = e.cargoAuditable()
	if len(hints) > 0 {
		ro := e.section(".rodata", 64<<20)
		info.fps = rodataFingerprints(hints, ro)
		if hints["python"] && xy != "" && len(ro) > 0 {
			info.pyVersion = pythonVersionFromRodata(ro, xy)
		}
	}
	if !w.req.NoHash && doHash {
		info.sha256 = sha256Of(f)
	}
	return info
}

func sha256Of(f readerAtSize) string {
	if f.Size() > maxHash {
		return ""
	}
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var off int64
	for {
		n, err := f.ReadAt(buf, off)
		h.Write(buf[:n])
		off += int64(n)
		if off > maxHash {
			return ""
		}
		if err != nil || n == 0 {
			break
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func fdFile(fd int) readerAtSize {
	if fd < 0 {
		return nil
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil
	}
	return lang.NewFileFD(fd, st.Size)
}

func nz(k, v string) []lang.Prop {
	if v == "" {
		return nil
	}
	return []lang.Prop{lang.P(k, v)}
}

// jsonStrMap is json.dumps of a str->str dict (ensure_ascii, ", ", ": ").
func jsonStrMap(keys []string, m map[string]string) string {
	var sb strings.Builder
	sb.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			sb.WriteString(", ")
		}
		jsonStr(&sb, k)
		sb.WriteString(": ")
		jsonStr(&sb, m[k])
	}
	sb.WriteByte('}')
	return sb.String()
}

func jsonStr(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\r':
			sb.WriteString(`\r`)
		case r == '\t':
			sb.WriteString(`\t`)
		case r == '\b':
			sb.WriteString(`\b`)
		case r == '\f':
			sb.WriteString(`\f`)
		case r < 0x20 || r > 0x7e:
			if r > 0xffff {
				r -= 0x10000
				fmt.Fprintf(sb, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			} else {
				fmt.Fprintf(sb, `\u%04x`, r)
			}
		default:
			sb.WriteRune(r)
		}
	}
	sb.WriteByte('"')
}

var goBuildKeys = map[string]bool{"-buildmode": true, "-compiler": true, "CGO_ENABLED": true, "GOARCH": true,
	"GOOS": true, "GOAMD64": true, "vcs.revision": true, "vcs.time": true, "-trimpath": true}

// recordNative records a native file, executable or library, and what
// its contents say it is: the package that owns it, the upstream its
// version string names, the Go or Rust modules built into it.
func (w *worker) recordNative(scope, path string, f readerAtSize, key string, pid int, runtime int, source string, devino [][2]uint64) *lang.Component {
	hints, xy := hintsOf(path)
	info := w.inspectELF(f, key, hints, xy, true)
	if info == nil {
		return nil
	}
	owner := w.owner[[2]string{scope, normUsrmerge(path)}]
	w.filesSeen[[2]string{scope, "file:" + path}] = true
	var props []lang.Prop
	props = append(props, nz("shirudo:build-id", info.buildID)...)
	props = append(props, nz("shirudo:sha256", info.sha256)...)
	if info.haveSoname {
		props = append(props, lang.P("shirudo:soname", info.soname))
	}
	props = append(props, nz("shirudo:go-build-id", info.goBuildID)...)
	facts := append(nz(propPrefix+"build_id", info.buildID), lang.P(propPrefix+"symtab", yesNo(info.symtab)))
	props = append(props, facts...)
	fc := w.inv.Add(scope, "file", "file", lang.Basename(path), "", "", path, source, runtime, pid, "file:"+path, props...)
	if len(devino) > 0 {
		w.fileDev[fc] = append(w.fileDev[fc], devino...)
	}
	if owner != nil {
		w.inv.Mark(owner, runtime, pid)
		w.inv.Link(owner, fc)
		fc.SetProp("shirudo:package", owner.Purl())
		// The file is the package's: the distribution's name for it,
		// then the upstream one its version string gives.
		ids := w.distroIDsOf(owner)
		for _, fp := range info.fps {
			ids = append(ids, fp.purl)
			w.ships(owner, fp.purl)
		}
		fc.SetIDs(ids)
	} else {
		for _, fp := range info.fps {
			c := w.inv.Add(scope, "library", "generic", fp.name, fp.version, fp.purl, path, "rodata-version-string", runtime, pid, "", facts...)
			w.inv.Link(c, fc)
		}
	}
	if info.pyVersion != "" {
		c := w.inv.Add(scope, "framework", "runtime", "python", info.pyVersion,
			lang.Purl("generic", "cpython", info.pyVersion, "python", nil), path, "libpython-version-string", runtime, pid, "")
		w.inv.Link(c, fc)
	}
	if g := info.gobi; g != nil {
		mp, mv := g.Main.Path, g.Main.Version
		if mp == "" {
			mp = g.Path
		}
		if mp == "" {
			mp = lang.Basename(path)
		}
		if mv == "(devel)" {
			mv = ""
		}
		var keys []string
		build := map[string]string{}
		for _, b := range g.Settings {
			if !goBuildKeys[b.Key] {
				continue
			}
			if _, dup := build[b.Key]; !dup {
				keys = append(keys, b.Key)
			}
			build[b.Key] = b.Value
		}
		parts := strings.Split(mp, "/")
		app := w.inv.Add(scope, "application", "golang", mp, mv,
			lang.Purl("golang", parts[len(parts)-1], mv, strings.Join(parts[:len(parts)-1], "/"), nil), path, "go-buildinfo",
			runtime, pid, path, append(nz("shirudo:go-version", info.goVersion), lang.P("shirudo:go-build-settings", jsonStrMap(keys, build)))...)
		w.inv.Link(app, fc)
		gv := strings.TrimPrefix(info.goVersion, "go")
		std := w.inv.Add(scope, "library", "golang", "stdlib", gv, lang.Purl("golang", "stdlib", gv, "", nil), path, "go-buildinfo",
			runtime, pid, path)
		w.inv.Link(app, std)
		for _, d := range g.Deps {
			p, v, sum := d.Path, d.Version, d.Sum
			if d.Replace != nil {
				p, v, sum = d.Replace.Path, d.Replace.Version, ""
			}
			ns, nm := "", p
			if i := strings.LastIndexByte(p, '/'); i >= 0 {
				ns, nm = p[:i], p[i+1:]
			}
			c := w.inv.Add(scope, "library", "golang", p, v, lang.Purl("golang", nm, v, ns, nil), path, "go-buildinfo",
				runtime, pid, path, nz("shirudo:go-sum", sum)...)
			w.inv.Link(app, c)
		}
	}
	for _, p := range info.cargo {
		if p.Kind != rustaudit.Runtime || p.Name == "" {
			continue
		}
		ctype := "library"
		if p.Root {
			ctype = "application"
		}
		c := w.inv.Add(scope, ctype, "cargo", p.Name, p.Version, lang.Purl("cargo", p.Name, p.Version, "", nil), path, "cargo-auditable",
			runtime, pid, path)
		w.inv.Link(fc, c)
	}
	return fc
}

func (w *worker) analyseProcess(p *ProcReq, r *lang.Root) {
	// A hostile file must not end the scan of everything else, so a
	// panic is caught here. It is still a bug of the agent: it is
	// counted, written with its stack, and its scope is not complete.
	defer func() {
		if e := recover(); e != nil {
			lang.CountPanic()
			w.h.Gap(p.Scope, fmt.Sprintf("pid %d: panic: %v", p.PID, e))
			fmt.Fprintf(os.Stderr, "shirudo-agent lang-worker: pid %d: panic: %v\n%s", p.PID, e, debug.Stack())
		}
	}()
	var exeDI [][2]uint64
	if p.ExeIno != 0 {
		exeDI = [][2]uint64{{p.ExeDev, p.ExeIno}}
	}
	// What runs from a mount that is not read is noted as such.
	r.Skipped(p.Exe)
	r.Skipped(p.Cwd)
	w.recordNative(p.Scope, p.Exe, fdFile(p.ExeFD), p.ExeKey, p.PID, lang.Loaded, "proc exe", exeDI)
	lp := &lang.Process{PID: p.PID, RootFD: p.RootFD, Exe: p.Exe, Cwd: p.Cwd, Argv: p.Argv, Env: p.Env, Open: p.Fds}
	if lp.Env == nil {
		lp.Env = map[string]string{}
	}
	for _, m := range p.Maps {
		lp.Mapped = append(lp.Mapped, m.Path)
		if m.Path == p.Exe {
			continue
		}
		low := strings.ToLower(m.Path)
		if strings.HasSuffix(low, ".dll") {
			continue
		}
		if m.X || strings.Contains(low, ".so") || strings.HasSuffix(low, ".node") {
			key := fmt.Sprintf("ino:%s:%d", m.Dev, m.Ino)
			w.recordNative(p.Scope, m.Path, fdFile(m.FD), key, p.PID, lang.Loaded, "proc maps",
				[][2]uint64{{devOfMaps(m.Dev), m.Ino}})
		}
	}
	w.h.AnalyseProcess(lp, r)
}

// scanScopeFS walks a scope's file system: the language markers, then
// unowned executables for their Go and Rust module lists.
func (w *worker) scanScopeFS(r *lang.Root) {
	budget := w.req.FSBudget
	if budget <= 0 {
		budget = 400000
	}
	f := w.h.FSDiscover(r, budget)
	w.h.ScanScopeFS(r, f)
	for _, top := range []string{"/usr/local/bin", "/usr/local/sbin", "/"} {
		for _, n := range r.ListDir(top) {
			f.AddExecutable(strings.TrimRight(top, "/") + "/" + n)
		}
	}
	scope := r.Scope()
	for _, path := range f.Executables() {
		if w.owner[[2]string{scope, normUsrmerge(path)}] != nil || w.filesSeen[[2]string{scope, "file:" + path}] {
			continue
		}
		dev, ino, size, mode, ok := r.Stat(path)
		if !ok || mode&syscall.S_IFMT != syscall.S_IFREG || mode&0o111 == 0 {
			continue
		}
		if size < 4096 || size > maxHash {
			continue
		}
		key := fmt.Sprintf("ino:%d:%d", dev, ino)
		var file readerAtSize
		if _, cached := w.elfCache[key]; !cached {
			fh, err := r.OpenFile(path)
			if err != nil {
				w.elfCache[key] = nil
				continue
			}
			file = fh
			w.inspectELF(file, key, nil, "", false)
			fh.Close()
		}
		info := w.elfCache[key]
		if info != nil && (info.gobi != nil || info.haveCargo) {
			w.recordNative(scope, path, nil, key, 0, lang.Installed, "fs executable", [][2]uint64{{dev, ino}})
		}
	}
}

// kernelComponent adds the running kernel, with its package where the
// host has one.
func (w *worker) kernelComponent() (*lang.Component, string) {
	h := w.req.Host
	rel := h.Release
	var kpkg *lang.Component
	pkgver := ""
	for _, c := range w.inv.Components() {
		if c.Scope() != "host" {
			continue
		}
		switch {
		case c.Ecosystem() == "deb" && (c.Name() == "linux-image-"+rel || c.Name() == "linux-image-unsigned-"+rel):
			pkgver, kpkg = c.Version(), c
		case c.Ecosystem() == "rpm" && slices.Contains([]string{"kernel-core", "kernel", "kernel-default", "kernel-uek-core", "kernel-uek"}, c.Name()) &&
			strings.HasPrefix(rel, lastAfterColon(c.Version())):
			pkgver, kpkg = c.Version(), c
		}
	}
	if pkgver == "" && h.VersionSignature != nil {
		if f := strings.Fields(*h.VersionSignature); len(f) >= 2 {
			pkgver = reVSig.ReplaceAllString(f[1], "")
		}
	}
	props := append(nz("shirudo:kernel-build-id", deref(h.KernelBuildID)), nz("shirudo:kernel-package-version", pkgver)...)
	props = append(props, nz("shirudo:distro", distroQual(w.hostOS))...)
	source, sourceVer := w.kernelSource(kpkg, rel)
	k := component.Kernel(component.Vendors(w.hostOS.m["ID"], w.hostOS.m["VERSION_ID"]), source, sourceVer, rel, h.Machine,
		kernelProperties(h))
	var names []string
	for name := range k.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		props = append(props, lang.P(propPrefix+name, k.Properties[name]))
	}
	c := w.inv.Add("host", "operating-system", "kernel", "linux", rel,
		"", "", "uname", lang.Loaded, 0, "", props...)
	var ids []string
	for _, id := range k.IDs {
		ids = append(ids, id.String())
	}
	c.SetIDs(ids)
	if kpkg != nil && len(ids) > 1 {
		// The image package is the kernel, whatever source built it
		// (linux-signed): it carries the kernel's source identities.
		w.pkgIDs[kpkg] = ids[:len(ids)-1]
		kpkg.SetIDs(w.pkgIDs[kpkg])
	}
	if kpkg != nil {
		w.inv.Mark(kpkg, lang.Loaded, 0)
		w.inv.Link(c, kpkg)
	}
	return kpkg, pkgver
}

var reVSig = regexp.MustCompile(`-[a-z].*$`)

// propPrefix marks the properties matching reads: a component's
// "shirudo:property:<name>" is its property <name>.
const propPrefix = "shirudo:property:"

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// kernelProperties are the host's facts as properties of the kernel.
func kernelProperties(h *HostFacts) map[string]string {
	p := map[string]string{"bpf_lsm": "inactive", "btf": yesNo(h.BTFVmlinux)}
	if h.BPFLSMActive {
		p["bpf_lsm"] = "active"
	}
	if id := deref(h.KernelBuildID); id != "" {
		p["build_id"] = id
	}
	for k, v := range h.Kconfig {
		p["kconfig."+k] = v
	}
	// Later lists win: a module that is loaded is also available.
	for _, l := range []struct {
		names []string
		state string
	}{{h.ModulesAvailable, "available"}, {h.ModulesDisabled, "blocked"}, {h.ModulesLoaded, "loaded"}, {h.ModulesBuiltin, "builtin"}} {
		for _, m := range l.names {
			if !strings.Contains(m, ":") {
				p["module."+strings.ReplaceAll(m, "-", "_")] = l.state
			}
		}
	}
	return p
}

// kernelSource is the kernel's source package and its version, which
// the distribution's advisories name. On Ubuntu the image comes from
// linux-signed and the modules package says the real one (linux,
// linux-hwe-6.14, linux-aws); Debian's image is built from
// linux-signed-<arch>, whose source is linux at the image's version; an
// rpm kernel names it in SOURCERPM.
func (w *worker) kernelSource(kpkg *lang.Component, rel string) (string, string) {
	if kpkg == nil {
		return "", ""
	}
	if kpkg.Ecosystem() == "deb" {
		for _, c := range w.inv.Components() {
			if c.Scope() == "host" && c.Ecosystem() == "deb" && c.Name() == "linux-modules-"+rel {
				kpkg = c
				break
			}
		}
	}
	ids := w.distroIDsOf(kpkg)
	if len(ids) == 0 {
		return "", ""
	}
	p, err := component.ParsePURL(ids[0])
	if err != nil {
		return "", ""
	}
	if kpkg.Ecosystem() == "deb" && strings.HasPrefix(p.Name, "linux-signed") {
		p.Version = kpkg.Version()
		if p.Namespace == "debian" {
			p.Name = "linux"
		} else {
			p.Name = "linux" + strings.TrimPrefix(p.Name, "linux-signed")
		}
	}
	return p.Name, p.Version
}

// distroIDsOf are a distribution package's own identities, without
// what identify found it to ship.
func (w *worker) distroIDsOf(pkg *lang.Component) []string {
	if ids, ok := w.pkgIDs[pkg]; ok {
		return ids
	}
	ids := append([]string(nil), pkg.IDs()...)
	w.pkgIDs[pkg] = ids
	return ids
}

// ships notes an upstream identity of something a distribution package
// ships.
func (w *worker) ships(pkg *lang.Component, purl string) {
	w.distroIDsOf(pkg)
	for _, have := range w.shipped[pkg] {
		if have == purl {
			return
		}
	}
	if len(w.shipped[pkg]) < maxShipped {
		w.shipped[pkg] = append(w.shipped[pkg], purl)
	}
}

const maxShipped = 32

// ownerOf is the distribution package that owns what a component was
// found in: the file itself, the jar around it, or the metadata file of
// its directory.
func (w *worker) ownerOf(c *lang.Component) *lang.Component {
	scope := c.Scope()
	for i, loc := range c.Locations() {
		if i == 4 {
			break
		}
		if j := strings.IndexByte(loc, '!'); j >= 0 {
			loc = loc[:j]
		}
		if o := w.owner[[2]string{scope, normUsrmerge(loc)}]; o != nil {
			return o
		}
		for _, m := range shipMarkers {
			if o := w.owner[[2]string{scope, normUsrmerge(loc + m)}]; o != nil {
				return o
			}
		}
	}
	return nil
}

// identify gives everything a distribution package ships the package's
// identities before its own: Debian's python3-jwt is judged by Debian's
// record of pyjwt before PyPI's. The package in turn lists what it
// ships after its own identities.
func (w *worker) identify() {
	for _, c := range w.inv.Components() {
		switch c.Ecosystem() {
		case "deb", "rpm", "apk", "kernel", "file":
			continue
		}
		if c.Purl() == "" {
			continue
		}
		owner := w.ownerOf(c)
		if owner == nil {
			continue
		}
		c.SetIDs(append(append([]string(nil), w.distroIDsOf(owner)...), c.Purl()))
		c.SetProp("shirudo:package", owner.Purl())
		if c.Ecosystem() != "golang" && c.Ecosystem() != "cargo" { // modules built into a binary
			w.ships(owner, c.Purl())
		}
	}
	for pkg, up := range w.shipped {
		pkg.SetIDs(append(append([]string(nil), w.pkgIDs[pkg]...), up...))
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func lastAfterColon(s string) string {
	return s[strings.LastIndexByte(s, ':')+1:]
}

// ---- output -----------------------------------------------------------

// newBOM is the document's frame: CycloneDX 1.5, its serial number and
// time, the agent as its tool and the host as its component.
func newBOM(req *WorkerRequest) *cdx.BOM {
	return &cdx.BOM{BOMFormat: cdx.BOMFormat, SpecVersion: cdx.SpecVersion1_5, SerialNumber: req.Serial, Version: 1,
		Metadata: &cdx.Metadata{Timestamp: req.Timestamp,
			Tools:     &cdx.ToolsChoice{Components: &[]cdx.Component{{Type: cdx.ComponentTypeApplication, Name: "shirudo-agent", Version: req.AgentVersion}}},
			Component: &cdx.Component{BOMRef: "host", Type: cdx.ComponentTypeDevice, Name: "linux host"}},
		Components: &[]cdx.Component{}, Dependencies: &[]cdx.Dependency{}}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func (w *worker) render(kpkg *lang.Component, pkgver string) ([]byte, error) {
	nerr := w.collectGaps()
	comps, refs, corder := w.containerComponents()
	lc, deps := w.inv.CycloneDX(refs, corder)
	comps = append(comps, lc...)
	hp := w.hostProperties(kpkg, pkgver, nerr)
	bom := newBOM(w.req)
	bom.Metadata.Component.Name = w.hostOS.get("PRETTY_NAME", "linux host")
	bom.Metadata.Component.Properties = &hp
	if len(comps) > 0 {
		bom.Components = &comps
	}
	if len(deps) > 0 {
		bom.Dependencies = &deps
	}
	return marshalNoEscape(bom)
}

// containerComponents are the components of type container, one per
// scope other than the host, in scan order, with their bom-refs.
func (w *worker) containerComponents() (comps []cdx.Component, refs map[string]string, corder []string) {
	refs = map[string]string{}
	for _, sid := range w.order {
		if sid == "host" {
			continue
		}
		s := w.scopes[sid]
		img := s.m["image"]
		if img == "" {
			img = "unknown"
		}
		digest := ""
		if len(s.repoDigests) > 0 {
			digest = s.repoDigests[0]
		}
		ref := "container-" + sid[:min(16, len(sid))]
		refs[sid] = ref
		corder = append(corder, sid)
		props := []lang.JProp{{Name: "shirudo:container-id", Value: sid}, {Name: "shirudo:container-runtime", Value: s.runtime}}
		for _, k := range []string{"name", "image_id", "image_manifest_digest", "io.kubernetes.pod.name", "io.kubernetes.pod.namespace",
			"io.kubernetes.container.name", "com.docker.compose.project", "com.docker.compose.service"} {
			if v := s.m[k]; v != "" {
				props = append(props, lang.JProp{Name: "shirudo:" + k, Value: v})
			}
		}
		if s.os != nil && len(s.os.m) > 0 {
			props = append(props, lang.JProp{Name: "shirudo:container-os", Value: distroQual(s.os)})
		}
		props = append(props, lang.JProp{Name: "shirudo:pids", Value: joinInts(s.pids)})
		props = append(props, completeness(s.gaps, s.runGaps)...)
		c := cdx.Component{BOMRef: ref, Type: cdx.ComponentTypeContainer, Name: img, Properties: &props}
		ver := digest
		if ver == "" {
			ver = s.m["image_id"]
		}
		c.Version = ver[strings.LastIndexByte(ver, '@')+1:]
		if i := strings.IndexByte(digest, '@'); i >= 0 {
			repo, dg := digest[:i], digest[i+1:]
			parts := strings.Split(repo, "/")
			c.PackageURL = lang.Purl("oci", parts[len(parts)-1], dg, "", map[string]string{"repository_url": repo})
		}
		comps = append(comps, c)
	}
	return comps, refs, corder
}

// hostProperties are the properties of the document's own component:
// the host, its kernel, the scan's counts and how much was read.
func (w *worker) hostProperties(kpkg *lang.Component, pkgver string, nerr int) []lang.JProp {
	h := w.req.Host
	var hp []lang.JProp
	add := func(k, v string) { hp = append(hp, lang.JProp{Name: "shirudo:host:" + k, Value: v}) }
	add("release", h.Release)
	add("machine", h.Machine)
	add("bpf_lsm_active", boolStr(h.BPFLSMActive))
	if h.CmdlineLSM != nil {
		add("cmdline_lsm", *h.CmdlineLSM)
	}
	add("btf_vmlinux", boolStr(h.BTFVmlinux))
	if h.KernelBuildID != nil {
		add("kernel_build_id", *h.KernelBuildID)
	}
	if h.Lockdown != nil {
		add("lockdown", *h.Lockdown)
	}
	if h.SecureBoot != nil {
		add("secure_boot", boolStr(*h.SecureBoot))
	}
	add("efi", boolStr(h.EFI))
	if kpkg != nil {
		add("kernel_package", kpkg.Name())
	}
	if pkgver != "" {
		add("kernel_package_version", pkgver)
	}
	if h.VersionSignature != nil {
		add("version_signature", *h.VersionSignature)
	}
	add("lsm_readable", boolStr(h.LSMReadable))
	add("kconfig_found", boolStr(h.KconfigFound))
	add("hostname_hash", h.HostnameHash)
	add("lsm", strings.Join(h.LSM, ","))
	for _, k := range w.hostOS.keys {
		add("os:"+k, w.hostOS.m[k])
	}
	var kk, kc []string
	for k := range h.Kconfig {
		kk = append(kk, k)
	}
	sort.Strings(kk)
	for _, k := range kk {
		kc = append(kc, k+"="+h.Kconfig[k])
	}
	add("kconfig", strings.Join(kc, " "))
	add("modules_loaded", strings.Join(h.ModulesLoaded, " "))
	add("modules_builtin", strings.Join(h.ModulesBuiltin, " "))
	add("modules_disabled", strings.Join(h.ModulesDisabled, " "))
	add("modules_available", strings.Join(h.ModulesAvailable, " "))
	st := lang.GetStats()
	hp = append(hp, lang.JProp{Name: "shirudo:scan:seconds", Value: fmt.Sprintf("%.2f", float64(time.Now().UnixNano()-w.req.StartedNS)/1e9)})
	hp = append(hp, lang.JProp{Name: "shirudo:scan:errors", Value: strconv.Itoa(nerr + st.Errors)},
		lang.JProp{Name: "shirudo:scan:files_read", Value: strconv.Itoa(st.FilesRead)},
		lang.JProp{Name: "shirudo:scan:elf_parsed", Value: strconv.Itoa(w.elfParsed)},
		lang.JProp{Name: "shirudo:scan:dirs_walked", Value: strconv.Itoa(st.DirsWalked)},
		lang.JProp{Name: "shirudo:scan:panics", Value: strconv.Itoa(lang.Panics())})
	hp = append(hp, completeness(w.scopes["host"].gaps, w.scopes["host"].runGaps)...)
	for _, o := range w.req.Outside {
		hp = append(hp, lang.JProp{Name: "shirudo:not-covered", Value: plain(o)})
	}
	for _, n := range uniqSorted(w.liveNotes) {
		hp = append(hp, lang.JProp{Name: "shirudo:live:note", Value: plain(n)})
	}
	hp = append(hp, lang.JProp{Name: "shirudo:scopes-complete", Value: yesNo(w.req.OnlyContainer == "" && !w.req.ScopesCut)})
	return hp
}

// collectGaps gives every scope the gaps of its scan: what the scan
// itself noted, the budgets it ran out of, and the files that could not
// be read or parsed, which may have held a component. It returns the
// number of such files.
func (w *worker) collectGaps() int {
	nerr := 0
	lost, lostRun := map[string]int{}, map[string]int{}
	first, firstRun := map[string]string{}, map[string]string{}
	for _, e := range w.h.Errors() {
		s := w.scopes[e.Scope]
		if s == nil {
			s = w.scopes["host"]
		}
		if e.Kind == "gap" {
			s.gaps = append(s.gaps, e.Error)
			if !e.Walk {
				s.runGaps = append(s.runGaps, e.Error)
			}
			continue
		}
		nerr++
		if lost[s.id]++; first[s.id] == "" {
			first[s.id] = e.Path + ": " + e.Error
		}
		if !e.Walk {
			if lostRun[s.id]++; firstRun[s.id] == "" {
				firstRun[s.id] = e.Path + ": " + e.Error
			}
		}
	}
	for _, sid := range w.order {
		s := w.scopes[sid]
		s.gaps = append(s.gaps, lang.BudgetGaps(sid)...)
		if s.root != nil {
			for _, m := range s.root.Unread() {
				s.gaps = append(s.gaps, "network or FUSE file system at "+m+" not read")
			}
		}
		if n := lost[sid]; n > 0 {
			s.gaps = append(s.gaps, fmt.Sprintf("%d files not read or not parsed, the first %s", n, first[sid]))
		}
		if n := lostRun[sid]; n > 0 {
			s.runGaps = append(s.runGaps, fmt.Sprintf("%d files not read or not parsed, the first %s", n, firstRun[sid]))
		}
	}
	return nerr
}

// completeness says how much of a scope was read. shirudo:complete is
// yes only without a gap, and each gap is a shirudo:gap.
// shirudo:running-complete is yes when what runs was read to the end:
// the package databases and every process, whatever became of the walk
// that finds what is only installed. Whoever decides from the
// inventory must not take what is missing from a scope as gone unless
// the scope says that it was read.
func completeness(gaps, runGaps []string) []lang.JProp {
	gaps = uniqSorted(gaps)
	props := []lang.JProp{{Name: "shirudo:complete", Value: yesNo(len(gaps) == 0)},
		{Name: "shirudo:running-complete", Value: yesNo(len(runGaps) == 0)}}
	for i, g := range gaps {
		if i == maxGaps {
			props = append(props, lang.JProp{Name: "shirudo:gap", Value: fmt.Sprintf("and %d more", len(gaps)-i)})
			break
		}
		props = append(props, lang.JProp{Name: "shirudo:gap", Value: plain(g)})
	}
	return props
}

const maxGaps = 32

// plain is a gap's text for a property: one line of at most 300
// characters without control characters, whatever a path or an error
// carried.
func plain(s string) string {
	b := []rune(s)
	if len(b) > 300 {
		b = append(b[:300], []rune("...")...)
	}
	for i, c := range b {
		if c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) || c == 0x2028 || c == 0x2029 {
			b[i] = '?'
		}
	}
	return string(b)
}

func marshalNoEscape(v interface{}) ([]byte, error) {
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(sb.String(), "\n")), nil
}

func uniqSorted(s []string) []string {
	m := map[string]bool{}
	var out []string
	for _, x := range s {
		if !m[x] {
			m[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
