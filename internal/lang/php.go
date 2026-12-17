// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"encoding/json"
	"regexp"
	"strings"
)

type composerPkg struct{ name, version string }

// composerPackages reads vendor/composer/installed.json, v1 (a list) or
// v2 ({"packages": [...]}).
func composerPackages(raw json.RawMessage) []composerPkg {
	var list []json.RawMessage
	if m, ok := object(raw); ok {
		list, ok = array(m["packages"])
		if !ok {
			return nil
		}
	} else if a, ok := array(raw); ok {
		list = a
	} else {
		return nil
	}
	var out []composerPkg
	for _, e := range list {
		m, ok := object(e)
		if !ok {
			continue
		}
		name, ok := str(m, "name")
		if !ok {
			continue
		}
		ver, _ := str(m, "version")
		out = append(out, composerPkg{name, strings.TrimLeft(ver, "v")})
	}
	return out
}

func (h *Helper) scanComposer(r *Root, vendorDir string, runtime, pid int) {
	raw, ok := h.ReadJSON(r, vendorDir+"/composer/installed.json", capJSON)
	if !ok {
		return
	}
	for _, p := range composerPackages(raw) {
		ns, nm := rpartSlash(p.name)
		h.inv.Add(r.scope, "library", "composer", p.name, p.version, Purl("composer", nm, p.version, ns, nil),
			vendorDir, "composer installed.json", runtime, pid, vendorDir)
	}
}

var reWPHeader = regexp.MustCompile(`(?m)^[ \t/*#@]*([A-Za-z ]+):[ \t]*(.+?)[ \t]*(?:\*/)?$`)

// wpHeader is a plugin's or theme's header: "Key: value" lines in the first
// 8192 characters, keys lower-cased, first value wins.
func wpHeader(txt string) map[string]string {
	out := map[string]string{}
	for _, m := range reWPHeader.FindAllStringSubmatch(firstRunes(txt, 8192), -1) {
		k := strings.ToLower(Strip(m[1]))
		if _, ok := out[k]; !ok {
			out[k] = Strip(m[2])
		}
	}
	return out
}

var (
	reWPVersion     = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)
	reDrupalVersion = regexp.MustCompile(`const VERSION = '([^']+)'`)
)

func (h *Helper) scanWordPress(r *Root, wpdir string, runtime, pid int) {
	txt, _ := r.ReadText(wpdir+"/wp-includes/version.php", capText)
	m := reWPVersion.FindStringSubmatch(txt)
	if m == nil {
		return
	}
	wp := h.inv.Add(r.scope, "application", "wordpress", "wordpress", m[1], Purl("generic", "wordpress", m[1], "", nil),
		wpdir, "wp-includes/version.php", runtime, pid, wpdir)
	for _, k := range []struct{ kind, sub, mainfile, marker string }{
		{"plugin", "wp-content/plugins", "", "Plugin Name:"},
		{"theme", "wp-content/themes", "style.css", "Theme Name:"},
	} {
		for _, slug := range r.ListDir(wpdir + "/" + k.sub) {
			d := wpdir + "/" + k.sub + "/" + slug
			if !r.IsDir(d) {
				continue
			}
			var files []string
			if k.mainfile != "" {
				files = []string{k.mainfile}
			} else {
				for _, f := range r.ListDir(d) {
					if strings.HasSuffix(f, ".php") {
						files = append(files, f)
					}
				}
			}
			var hdr map[string]string
			for _, f := range files {
				t, _ := r.ReadText(d+"/"+f, capWPHeader)
				if t != "" && strings.Contains(t, k.marker) {
					hdr = wpHeader(t)
					break
				}
			}
			if len(hdr) == 0 {
				continue
			}
			ver := hdr["version"]
			c := h.inv.Add(r.scope, "library", "wordpress-"+k.kind, slug, ver,
				Purl("generic", slug, ver, "wordpress-"+k.kind, nil), d, "wordpress header", runtime, pid, d)
			h.inv.Link(wp, c)
		}
	}
	for _, f := range r.ListDir(wpdir + "/wp-content/plugins") { // single-file plugins (hello.php)
		if !strings.HasSuffix(f, ".php") {
			continue
		}
		t, _ := r.ReadText(wpdir+"/wp-content/plugins/"+f, capWPHeader)
		if strings.Contains(t, "Plugin Name:") {
			hd := wpHeader(t)
			slug := f[:len(f)-4]
			c := h.inv.Add(r.scope, "library", "wordpress-plugin", slug, hd["version"],
				Purl("generic", slug, hd["version"], "wordpress-plugin", nil),
				wpdir+"/wp-content/plugins/"+f, "wordpress header", runtime, pid, wpdir)
			h.inv.Link(wp, c)
		}
	}
	if r.IsDir(wpdir + "/vendor") {
		h.scanComposer(r, wpdir+"/vendor", runtime, pid)
	}
}

func (h *Helper) scanDrupal(r *Root, d string, runtime, pid int) {
	t, _ := r.ReadText(d+"/core/lib/Drupal.php", capText)
	if m := reDrupalVersion.FindStringSubmatch(t); m != nil {
		h.inv.Add(r.scope, "application", "composer", "drupal/core", m[1], Purl("composer", "core", m[1], "drupal", nil),
			d, "core/lib/Drupal.php", runtime, pid, d)
	}
}

var rePHPBin = regexp.MustCompile(`/php[\d.]*(-fpm[\d.]*)?$|/php-fpm[\d.]*$|/libphp[\d.]*\.so$`)

func (h *Helper) phpProcess(p *Process, r *Root, cwd string) {
	seen := map[string]bool{}
	for _, d := range []string{cwd, "/var/www/html", "/var/www", "/app", "/srv"} {
		if seen[d] {
			continue
		}
		seen[d] = true
		if !r.IsDir(d) {
			continue
		}
		if r.Exists(d + "/wp-includes/version.php") {
			h.scanWordPress(r, d, InUse, p.PID)
		}
		if r.Exists(d + "/vendor/composer/installed.json") {
			h.scanComposer(r, d+"/vendor", InUse, p.PID)
		}
		if r.Exists(d + "/core/lib/Drupal.php") {
			h.scanDrupal(r, d, InUse, p.PID)
		}
	}
}
