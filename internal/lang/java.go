// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Zip caps: a jar comes from a container and is read by a helper with
// 1 GiB of memory.
const (
	maxZipEntries = 200000
	maxZipDir     = 64 << 20 // central directory bytes
	maxJarDepth   = 2        // nested jars read
	capPom        = 64 << 10
	capManifest   = 256 << 10
)

var errZipCaps = errors.New("zip central directory over the caps")

// zipPrecheck reads the end of central directory record (and its zip64
// locator) and refuses archives whose directory is larger than the caps,
// before archive/zip allocates anything for it.
func zipPrecheck(ra io.ReaderAt, size int64) error {
	if size < 22 {
		return zip.ErrFormat
	}
	n := int64(65535 + 22)
	if n > size {
		n = size
	}
	buf := make([]byte, n)
	if _, err := ra.ReadAt(buf, size-n); err != nil && err != io.EOF {
		return err
	}
	i := bytes.LastIndex(buf, []byte("PK\x05\x06"))
	if i < 0 || len(buf)-i < 22 {
		return zip.ErrFormat
	}
	eocd := buf[i:]
	entries := uint64(binary.LittleEndian.Uint16(eocd[10:]))
	dirSize := uint64(binary.LittleEndian.Uint32(eocd[12:]))
	if entries == 0xffff || dirSize == 0xffffffff {
		// zip64: the locator sits right before the EOCD.
		loc := size - n + int64(i) - 20
		if loc < 0 {
			return zip.ErrFormat
		}
		lb := make([]byte, 20)
		if _, err := ra.ReadAt(lb, loc); err != nil {
			return err
		}
		if string(lb[:4]) != "PK\x06\x07" {
			return zip.ErrFormat
		}
		off := int64(binary.LittleEndian.Uint64(lb[8:]))
		if off < 0 || off+56 > size {
			return zip.ErrFormat
		}
		rb := make([]byte, 56)
		if _, err := ra.ReadAt(rb, off); err != nil {
			return err
		}
		if string(rb[:4]) != "PK\x06\x06" {
			return zip.ErrFormat
		}
		entries = binary.LittleEndian.Uint64(rb[32:])
		dirSize = binary.LittleEndian.Uint64(rb[40:])
	}
	if entries > maxZipEntries || dirSize > maxZipDir {
		return errZipCaps
	}
	return nil
}

func openZip(ra io.ReaderAt, size int64) (*zip.Reader, error) {
	if err := zipPrecheck(ra, size); err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(ra, size)
	if err == zip.ErrInsecurePath {
		err = nil // names are only read, never used as paths
	}
	return zr, err
}

// readEntry reads at most limit bytes of an entry, counted against the
// scan's inflate budget.
func readEntry(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	want := limit
	if int64(f.UncompressedSize64) < want && f.UncompressedSize64 < 1<<62 {
		want = int64(f.UncompressedSize64)
	}
	if err := budget.takeUnzip(want); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(rc, limit))
	return b, err
}

type pomProps struct {
	m map[string]string
}

func (p pomProps) equal(o pomProps) bool {
	if len(p.m) != len(o.m) {
		return false
	}
	for k, v := range p.m {
		if w, ok := o.m[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func parseProperties(txt string) map[string]string {
	p := map[string]string{}
	for _, line := range SplitLines(txt) {
		if strings.Contains(line, "=") && !strings.HasPrefix(line, "#") {
			i := strings.IndexByte(line, '=')
			p[Strip(line[:i])] = Strip(line[i+1:])
		}
	}
	return p
}

// parseManifest reads the main section of a MANIFEST.MF. A continuation
// line of a key that was written with blanks around it ends the parse.
func parseManifest(mf string) map[string]string {
	m := map[string]string{}
	key := ""
	for _, line := range SplitLines(mf) {
		if strings.HasPrefix(line, " ") && key != "" {
			if _, ok := m[key]; !ok {
				return m
			}
			m[key] += line[1:]
		} else if i := strings.IndexByte(line, ':'); i >= 0 {
			key = line[:i]
			m[Strip(key)] = Strip(line[i+1:])
		}
	}
	return m
}

var nestedPrefixes = []string{"BOOT-INF/lib/", "WEB-INF/lib/", "lib/", "META-INF/lib/"}

// jarIdentity is what names a jar: its pom.properties, its manifest and
// the jars nested in it.
func jarIdentity(zr *zip.Reader) (poms []pomProps, manifest map[string]string, nested []string) {
	manifest = map[string]string{}
	var mfFile *zip.File
	for _, f := range zr.File {
		n := f.Name
		if strings.HasPrefix(n, "META-INF/maven/") && strings.HasSuffix(n, "/pom.properties") {
			b, err := readEntry(f, capPom)
			if err != nil {
				continue
			}
			p := parseProperties(DecodeUTF8(b))
			if p["artifactId"] != "" && p["version"] != "" {
				poms = append(poms, pomProps{p})
			}
		}
		if n == "META-INF/MANIFEST.MF" {
			mfFile = f // the last one, as zipfile's NameToInfo
		}
		if strings.HasSuffix(n, ".jar") {
			for _, pre := range nestedPrefixes {
				if strings.HasPrefix(n, pre) {
					nested = append(nested, n)
					break
				}
			}
		}
	}
	if mfFile != nil {
		if b, err := readEntry(mfFile, capManifest); err == nil {
			manifest = parseManifest(DecodeUTF8(b))
		}
	}
	return
}

var reJarFile = regexp.MustCompile(`^(.+?)-(\d[\w.\-]*?)(?:\.RELEASE|\.Final)?\.jar$`)

// groupIds of jars that carry no pom.properties, by artifactId prefix.
var mavenGroups = []struct{ pre, group string }{
	{"spring-boot", "org.springframework.boot"}, {"spring-security-", "org.springframework.security"},
	{"spring-data-", "org.springframework.data"}, {"spring-", "org.springframework"},
	{"tomcat-embed-", "org.apache.tomcat.embed"}, {"micrometer-", "io.micrometer"},
	{"netty-", "io.netty"}, {"hibernate-", "org.hibernate.orm"}, {"jakarta.", ""},
}

func mavenGroupGuess(name, bsn, amn string) string {
	for _, g := range mavenGroups {
		if strings.HasPrefix(name, g.pre) {
			return g.group
		}
	}
	for _, cand := range []string{bsn, amn} {
		if strings.Contains(cand, ".") {
			return cand[:strings.LastIndexByte(cand, '.')]
		}
	}
	return ""
}

// recordJar records the jar's own components and,
// two levels deep, those of the jars nested in it.
func (h *Helper) recordJar(r *Root, ra io.ReaderAt, size int64, location string, runtime, pid, depth int, parent *Component) {
	zr, err := openZip(ra, size)
	if err != nil {
		h.Errorf(r.scope, location, err)
		return
	}
	stats.JarsRead++
	poms, mf, nested := jarIdentity(zr)
	base := Basename(location)
	var comps []*Component
	if len(poms) > 0 {
		var own []pomProps
		for _, p := range poms {
			if strings.HasPrefix(base, p.m["artifactId"]+"-") {
				own = append(own, p)
			}
		}
		if len(own) == 0 && len(poms) == 1 {
			own = poms
		}
		for _, p := range poms {
			shaded := true
			for _, o := range own {
				if p.equal(o) {
					shaded = false
					break
				}
			}
			src := "pom.properties"
			if shaded {
				src += " (shaded)"
			}
			comps = append(comps, h.inv.Add(r.scope, "library", "maven", p.m["artifactId"], p.m["version"],
				Purl("maven", p.m["artifactId"], p.m["version"], p.m["groupId"], nil), location, src,
				runtime, pid, location))
		}
	}
	if len(comps) == 0 {
		bsn := Strip(strings.SplitN(mf["Bundle-SymbolicName"], ";", 2)[0])
		title := mf["Implementation-Title"]
		if title == "" {
			title = bsn
		}
		var name, ver string
		// The file name's version first: Implementation-Version is often a
		// specification's (tomcat-embed-core-10.1.8.jar says 6.0, Servlet's).
		if fm := reJarFile.FindStringSubmatch(base); fm != nil {
			name, ver = fm[1], fm[2]
		} else {
			name = title
			if name == "" {
				name = base[:max(0, len(base)-4)]
			}
			ver = mf["Implementation-Version"]
			if ver == "" {
				ver = mf["Bundle-Version"]
			}
		}
		group := mf["Implementation-Vendor-Id"]
		if group == "" {
			group = mavenGroupGuess(name, bsn, mf["Automatic-Module-Name"])
		}
		if ver != "" {
			var props []Prop
			if title != "" {
				props = append(props, Prop{"shirudo:implementation-title", title})
			}
			comps = append(comps, h.inv.Add(r.scope, "library", "maven", name, ver, Purl("maven", name, ver, group, nil),
				location, "jar manifest/filename", runtime, pid, location, props...))
		}
	}
	if sb := mf["Spring-Boot-Version"]; sb != "" && len(comps) > 0 {
		comps[0].SetProp("shirudo:spring-boot-version", sb)
	}
	if parent != nil {
		for _, c := range comps {
			h.inv.Link(parent, c)
		}
	}
	holder := parent
	if len(comps) > 0 {
		holder = comps[0]
	}
	if depth >= maxJarDepth {
		return
	}
	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		byName[f.Name] = f // the last one, as zipfile.getinfo
	}
	for _, n := range nested {
		if budget.expired() {
			h.Gap(r.scope, budget.why())
			return
		}
		f := byName[n]
		if f.UncompressedSize64 > capNestedJar {
			continue
		}
		data, err := readEntry(f, int64(f.UncompressedSize64)+1)
		if err == nil && uint64(len(data)) != f.UncompressedSize64 {
			err = fmt.Errorf("size mismatch")
		}
		if err != nil {
			h.Errorf(r.scope, location+"!/"+n, err)
			continue
		}
		h.recordJar(r, bytes.NewReader(data), int64(len(data)), location+"!/"+n, runtime, pid, depth+1, holder)
	}
}

// recordJarFile opens a jar through the root and records it (depth 0).
func (h *Helper) recordJarFile(r *Root, path, location string, runtime, pid int) {
	if h.jarsSeen[r.scope] == nil {
		h.jarsSeen[r.scope] = map[string]bool{}
	}
	h.jarsSeen[r.scope][location] = true
	f, err := r.OpenFile(path)
	if err != nil {
		h.Errorf(r.scope, location, err)
		return
	}
	defer f.Close()
	h.recordJar(r, f, f.size, location, runtime, pid, 0, nil)
}

func javaHomeOf(path string) string {
	for _, marker := range []string{"/lib/server/libjvm.so", "/lib/client/libjvm.so", "/jre/lib/amd64/server/libjvm.so", "/bin/java"} {
		if strings.HasSuffix(path, marker) {
			h := path[:len(path)-len(marker)]
			if strings.HasSuffix(h, "/jre") {
				return h[:len(h)-4]
			}
			return h
		}
	}
	return ""
}

var reJavaRelease = regexp.MustCompile(`(?m)^([A-Z_]+)="?([^"\n]*)"?$`)

func (h *Helper) recordJDK(r *Root, home string, runtime, pid int) *Component {
	rel, _ := r.ReadText(home+"/release", capText)
	if rel == "" {
		rel, _ = r.ReadText(home+"/jre/release", capText)
	}
	kv := map[string]string{}
	for _, m := range reJavaRelease.FindAllStringSubmatch(rel, -1) {
		kv[m[1]] = m[2]
	}
	ver := kv["JAVA_RUNTIME_VERSION"]
	if ver == "" {
		ver = kv["JAVA_VERSION"]
	}
	if ver == "" {
		return nil
	}
	props := []Prop{{"shirudo:java-implementor", kv["IMPLEMENTOR"]}}
	if v, ok := kv["JAVA_VERSION"]; ok {
		props = append(props, Prop{"shirudo:java-version", v})
	}
	if v, ok := kv["OS_ARCH"]; ok {
		props = append(props, Prop{"shirudo:java-arch", v})
	}
	return h.inv.Add(r.scope, "framework", "runtime", "openjdk", ver, Purl("generic", "openjdk", ver, "java", nil),
		home, "java release file", runtime, pid, home, props...)
}

func (h *Helper) javaProcess(p *Process, r *Root, cwd string, paths []string) {
	lj := ""
	for _, x := range paths {
		if strings.HasSuffix(x, "/libjvm.so") {
			lj = x
			break
		}
	}
	if lj == "" {
		return
	}
	home := javaHomeOf(lj)
	if home == "" {
		home = javaHomeOf(p.Exe)
	}
	if home != "" {
		h.recordJDK(r, home, Loaded, p.PID)
	}
	var cp []string
	a := p.Argv
	for i, x := range a {
		switch {
		case (x == "-cp" || x == "-classpath" || x == "--class-path") && i+1 < len(a):
			cp = append(cp, strings.Split(a[i+1], ":")...)
		case x == "-jar" && i+1 < len(a):
			cp = append(cp, a[i+1])
		case strings.HasPrefix(x, "-javaagent:"):
			v := strings.SplitN(x, ":", 2)[1]
			cp = append(cp, strings.SplitN(v, "=", 2)[0])
		}
	}
	cp = append(cp, strings.Split(p.Env["CLASSPATH"], ":")...)
	var order []string
	jars := map[string]bool{} // path -> open in the process
	put := func(j string, opened bool) {
		if _, ok := jars[j]; !ok {
			order = append(order, j)
		}
		jars[j] = opened
	}
	for _, x := range cp {
		if x == "" {
			continue
		}
		x = absol(cwd, x)
		if strings.HasSuffix(x, "/*") {
			for _, n := range r.ListDir(x[:len(x)-2]) {
				if strings.HasSuffix(n, ".jar") {
					put(x[:len(x)-1]+n, false)
				}
			}
		} else if strings.HasSuffix(x, ".jar") || strings.HasSuffix(x, ".war") {
			put(x, false)
		}
	}
	for _, t := range p.Open {
		if strings.HasSuffix(t, ".jar") || strings.HasSuffix(t, ".war") || strings.HasSuffix(t, ".ear") || strings.HasSuffix(t, ".zip") {
			put(t, true)
		}
	}
	for _, j := range order {
		if budget.expired() {
			h.Gap(r.scope, budget.why())
			return
		}
		if jars[j] {
			// An open jar is read by its path through the process's root.
			h.recordJarFile(r, j, j, Loaded, p.PID)
		} else if r.Exists(j) {
			h.recordJarFile(r, j, j, InUse, p.PID)
		}
	}
}
