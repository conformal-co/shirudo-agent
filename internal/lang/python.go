// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"regexp"
	"strings"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
)

// pyMeta is osv-scalibr's wheel and egg extractor, for the METADATA of a
// .dist-info and the PKG-INFO of an .egg-info.
var pyMeta = mustExtractor(wheelegg.New(&cpb.PluginConfig{}))

// distribution is the name and version a metadata file gives, through
// pyMeta.
func distribution(r *Root, meta string) (name, version string, ok bool) {
	pkgs, _, _ := Extract(pyMeta, r, meta)
	if len(pkgs) == 0 || pkgs[0].Name == "" || pkgs[0].Version == "" {
		return "", "", false
	}
	return pkgs[0].Name, pkgs[0].Version, true
}

func isSharedObject(f string) bool {
	return strings.HasSuffix(f, ".so") || strings.Contains(f, ".so.") || strings.HasSuffix(f, ".pyd")
}

// scanSitePackages reads *.dist-info and *.egg-info in one site directory.
// The returned index maps a RECORD file of a native extension (or
// "top:<module>") to its distribution.
func (h *Helper) scanSitePackages(r *Root, site string, runtime int, pid int) map[string]*Component {
	key := [2]string{r.scope, site}
	if idx, ok := h.siteIdx[key]; ok {
		if runtime != Installed {
			// Only the distributions in the index are marked again, each once.
			seen := map[*Component]bool{}
			for _, c := range idx {
				if !seen[c] {
					seen[c] = true
					h.inv.Mark(c, runtime, pid)
				}
			}
		}
		return idx
	}
	idx := map[string]*Component{}
	h.siteIdx[key] = idx
	for _, n := range r.ListDir(site) {
		var meta string
		switch {
		case strings.HasSuffix(n, ".dist-info"):
			meta = site + "/" + n + "/METADATA"
		case strings.HasSuffix(n, ".egg-info"):
			if r.IsDir(site + "/" + n) {
				meta = site + "/" + n + "/PKG-INFO"
			} else {
				meta = site + "/" + n
			}
		default:
			continue
		}
		name, ver, ok := distribution(r, meta)
		if !ok {
			continue
		}
		c := h.inv.Add(r.scope, "library", "pypi", name, ver, Purl("pypi", normPypi(name), ver, "", nil),
			site+"/"+n, "python-metadata", runtime, pid, site)
		if h.Owner != nil {
			if o := h.Owner(r.scope, site+"/"+n); o != nil {
				c.SetProp("shirudo:package", o.purl)
			}
		}
		rec := ""
		if strings.HasSuffix(n, ".dist-info") {
			rec, _ = r.ReadText(site+"/"+n+"/RECORD", capRecord)
		}
		if rec != "" {
			for _, line := range SplitLines(rec) {
				f := line
				if i := strings.IndexByte(line, ','); i >= 0 {
					f = line[:i]
				}
				if isSharedObject(f) {
					idx[normPath(f)] = c
				}
			}
		} else {
			tl := ""
			if r.IsDir(site + "/" + n) {
				tl, _ = r.ReadText(site+"/"+n+"/top_level.txt", capText)
			}
			for _, t := range strings.FieldsFunc(tl, isPySpace) {
				idx["top:"+t] = c
			}
			idx["top:"+strings.ReplaceAll(normPypi(name), "-", "_")] = c
		}
	}
	return idx
}

var (
	rePyXY       = regexp.MustCompile(`python(\d\.\d+)`)
	reSystemSite = regexp.MustCompile(`include-system-site-packages\s*=\s*true`)
	rePyvenvHome = regexp.MustCompile(`(?m)^home\s*=\s*(.+)$`)
	rePyBin      = regexp.MustCompile(`/(?:python|libpython)(\d\.\d+)[a-z]*(?:\.so[\d.]*)?$`)
)

// pythonSites are the site directories an
// interpreter at exe uses, best effort.
func (h *Helper) pythonSites(r *Root, exe string, env map[string]string, argv []string) []string {
	var sites []string
	xy := ""
	if m := rePyXY.FindStringSubmatch(exe); m != nil {
		xy = m[1]
	}
	bindir := Dirname(exe)
	prefix := Dirname(bindir)
	hasPrefix := true
	venv := ""
	for _, cand := range []string{prefix, env["VIRTUAL_ENV"]} {
		if cand != "" {
			if t, _ := r.ReadText(cand+"/pyvenv.cfg", capText); t != "" {
				venv = cand
			}
		}
	}
	if xy == "" && len(argv) > 0 {
		if m := rePyXY.FindStringSubmatch(argv[0]); m != nil {
			xy = m[1]
		}
	}
	var pats []string
	if venv != "" {
		pats = append(pats, venv+"/lib/python*/site-packages", venv+"/lib64/python*/site-packages")
		cfg, _ := r.ReadText(venv+"/pyvenv.cfg", capText)
		if reSystemSite.MatchString(cfg) {
			if hm := rePyvenvHome.FindStringSubmatch(cfg); hm != nil {
				prefix = Dirname(Strip(hm[1]))
			} else {
				prefix = "/usr"
			}
		} else {
			hasPrefix = false
		}
	}
	if hasPrefix && prefix != "" {
		v := "python3*"
		if xy != "" {
			v = "python" + xy
		}
		pats = append(pats, prefix+"/lib/"+v+"/site-packages", prefix+"/lib64/"+v+"/site-packages",
			prefix+"/lib/"+v+"/dist-packages", prefix+"/local/lib/"+v+"/dist-packages",
			prefix+"/lib/python3/dist-packages", prefix+"/local/lib/"+v+"/site-packages")
	}
	for _, p := range strings.Split(env["PYTHONPATH"], ":") {
		if p != "" {
			pats = append(pats, p)
		}
	}
	pats = append(pats, "/root/.local/lib/python*/site-packages", "/home/*/.local/lib/python*/site-packages")
	have := map[string]bool{}
	for _, p := range pats {
		for _, s := range r.Glob(p) {
			if !have[s] && r.IsDir(s) {
				have[s] = true
				sites = append(sites, s)
			}
		}
	}
	return sites
}

// pythonProcess records what a Python process runs.
func (h *Helper) pythonProcess(p *Process, r *Root, paths []string, mapped []string) {
	interp := ""
	if rePyBin.MatchString(p.Exe) {
		interp = p.Exe
	} else {
		for _, x := range paths {
			if rePyBin.MatchString(x) {
				interp = x
				break
			}
		}
	}
	if interp == "" {
		return
	}
	for _, s := range h.pythonSites(r, interp, p.Env, p.Argv) {
		idx := h.scanSitePackages(r, s, InUse, p.PID)
		for _, path := range mapped {
			if !strings.HasPrefix(path, s+"/") {
				continue
			}
			rel := normPath(path[len(s)+1:])
			first := strings.SplitN(rel, "/", 2)[0]
			c := idx[rel]
			if c == nil {
				c = idx["top:"+strings.SplitN(first, ".", 2)[0]]
			}
			if c == nil && strings.HasSuffix(first, ".libs") {
				c = idx["top:"+strings.ReplaceAll(first[:len(first)-5], "-", "_")]
			}
			if c != nil {
				h.inv.Mark(c, Loaded, p.PID)
			}
		}
	}
}
