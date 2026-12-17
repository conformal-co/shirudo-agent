// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"encoding/json"
	"regexp"
	"strings"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson"
)

// npmPackage is osv-scalibr's package.json extractor.
var npmPackage = mustExtractor(packagejson.New(&cpb.PluginConfig{}))

// installedPackage is the name and version of an installed package's
// package.json; ok false when it has none of either, or it is no npm
// package (a VS Code extension, a Unity package). A file that is there
// and does not parse is an error of the scan.
func (h *Helper) installedPackage(r *Root, pj string) (name, version string, ok bool) {
	pkgs, opened, err := Extract(npmPackage, r, pj)
	if opened && err != nil {
		h.Errorf(r.scope, pj, err)
	}
	if len(pkgs) == 0 {
		return "", "", false
	}
	return pkgs[0].Name, pkgs[0].Version, true
}

// nodePackages records every package.json under
// a node_modules directory, scoped and nested, capped per app.
func (h *Helper) nodePackages(r *Root, nmDir string, runtime, pid int, app *Component, seen map[string]bool, depth int) {
	if depth > 12 || len(seen) > maxNodePkgs {
		return
	}
	if budget.expired() {
		h.Gap(r.scope, budget.why())
		return
	}
	for _, n := range r.ListDir(nmDir) {
		if strings.HasPrefix(n, ".") {
			continue
		}
		var dirs []string
		if strings.HasPrefix(n, "@") {
			for _, s := range r.ListDir(nmDir + "/" + n) {
				dirs = append(dirs, n+"/"+s)
			}
		} else {
			dirs = []string{n}
		}
		for _, d := range dirs {
			if len(seen) > maxNodePkgs {
				// The cap also holds inside one flat node_modules.
				h.Gap(r.scope, "node_modules capped at 60000 packages: "+nmDir)
				return
			}
			pd := nmDir + "/" + d
			if seen[pd] {
				continue
			}
			seen[pd] = true
			name, ver, ok := h.installedPackage(r, pd+"/package.json")
			if !ok {
				continue
			}
			ns, nm := rpartSlash(name)
			var props []Prop
			if d != name {
				props = append(props, Prop{"shirudo:npm-alias", d})
			}
			c := h.inv.Add(r.scope, "library", "npm", name, ver, Purl("npm", nm, ver, ns, nil), pd,
				"package.json", runtime, pid, pd, props...)
			if app != nil {
				h.inv.Link(app, c)
			}
			if r.IsDir(pd + "/node_modules") {
				h.nodePackages(r, pd+"/node_modules", runtime, pid, app, seen, depth+1)
			}
		}
	}
}

// scanNodeApp records a Node application: the directory's
// package.json, its node_modules or, when nothing is installed, its
// package-lock.json.
func (h *Helper) scanNodeApp(r *Root, appdir string, runtime, pid int) {
	key := [3]string{r.scope, "node", appdir}
	if cs, ok := h.scanned[key]; ok {
		if runtime != Installed {
			for _, c := range cs {
				h.inv.Mark(c, runtime, pid)
			}
		}
		return
	}
	before := len(h.inv.comps)
	var app *Component
	if raw, ok := h.ReadJSON(r, appdir+"/package.json", capPkgJSON); ok {
		if m, isObj := object(raw); isObj {
			name, _ := str(m, "name")
			if !truthy(m["name"]) || name == "" {
				name = Basename(appdir)
			}
			ver, _ := str(m, "version")
			ns, nm := rpartSlash(name)
			app = h.inv.Add(r.scope, "application", "npm", name, ver, Purl("npm", nm, ver, ns, nil), appdir,
				"package.json", runtime, pid, appdir)
		}
	}
	seen := map[string]bool{}
	if r.IsDir(appdir + "/node_modules") {
		h.nodePackages(r, appdir+"/node_modules", runtime, pid, app, seen, 0)
	} else if raw, ok := h.ReadJSON(r, appdir+"/package-lock.json", capJSON); ok {
		h.nodeLock(r, appdir, raw, app)
	}
	h.scanned[key] = append([]*Component(nil), h.inv.comps[before:]...)
}

func (h *Helper) nodeLock(r *Root, appdir string, raw json.RawMessage, app *Component) {
	lock, ok := object(raw)
	if !ok {
		return
	}
	pk, ok := objectKVs(lock["packages"])
	if !ok {
		return
	}
	for _, e := range pk {
		if e.k == "" {
			continue
		}
		v, ok := object(e.v)
		if !ok || !truthy(v["version"]) {
			continue
		}
		ver, ok := str(v, "version")
		if !ok {
			continue
		}
		name, _ := str(v, "name")
		if !truthy(v["name"]) || name == "" {
			parts := strings.Split(e.k, "node_modules/")
			name = parts[len(parts)-1]
		}
		ns, nm := rpartSlash(name)
		c := h.inv.Add(r.scope, "library", "npm", name, ver, Purl("npm", nm, ver, ns, nil),
			appdir+"/package-lock.json", "package-lock(not installed)", Installed, 0, appdir)
		if app != nil {
			h.inv.Link(app, c)
		}
	}
}

var (
	reNodeBin = regexp.MustCompile(`/(node|nodejs)$|/libnode\.so`)
	reNodeMod = regexp.MustCompile(`^(.*/node_modules/(?:@[^/]+/)?[^/]+)/`)
)

func (h *Helper) nodeProcess(p *Process, r *Root, cwd string) {
	var cand []string
	if s := firstScript(p.Argv, nil); s != "" {
		cand = append(cand, Dirname(absol(cwd, s)))
	}
	cand = append(cand, cwd)
	for _, c := range cand {
		d := walkUp(r, c, "node_modules")
		if d == "" {
			d = walkUp(r, c, "package.json")
		}
		if d != "" {
			h.scanNodeApp(r, d, InUse, p.PID)
			break
		}
	}
	for _, np := range strings.Split(p.Env["NODE_PATH"], ":") {
		if np != "" && r.IsDir(np) {
			h.nodePackages(r, np, InUse, p.PID, nil, map[string]bool{}, 0)
		}
	}
	for _, path := range p.Mapped {
		if m := reNodeMod.FindStringSubmatch(path); m != nil {
			for _, c := range h.inv.byLoc[[2]string{r.scope, m[1]}] {
				if c.ecosystem == "npm" {
					h.inv.Mark(c, Loaded, p.PID)
				}
			}
		}
	}
}
