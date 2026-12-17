// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// --live: what the inventory-live upatch saw since it was loaded. The root
// side reads inv_seen through `shirudo upatch map inventory-live inv_seen
// --json --show-full` (shirudo cannot read the inv_new ring buffer; inv_seen
// is the truth, inv_new only a hint) and resolves cgroup ids to scopes,
// from this scan, from /sys/fs/cgroup and from a cache of earlier scans
// (a stopped container's cgroup is gone). The worker merges the entries:
// a file of the scan with the same (dev, ino) gets shirudo:seen-first and
// shirudo:seen-last and is loaded; an entry for a file no live process
// maps any more is looked up among the package-owned files and the known
// interpreters of its scope; an interpreter that ran gets its scope's
// language trees marked in use, since what it read() never shows up in
// the map.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/conformal-co/shirudo-agent/internal/lang"
	"github.com/conformal-co/shirudo-agent/internal/trusted"
)

var reCell = regexp.MustCompile(`(\w+)=(0x[0-9a-fA-F]+|-?\d+)`)

func cellFields(s string) map[string]uint64 {
	s = strings.TrimSpace(s)
	out := map[string]uint64{}
	if strings.HasPrefix(s, "{") {
		for _, m := range reCell.FindAllStringSubmatch(s, -1) {
			v, err := strconv.ParseUint(strings.TrimPrefix(m[2], "0x"), map[bool]int{true: 16, false: 10}[strings.HasPrefix(m[2], "0x")], 64)
			if err == nil {
				out[m[1]] = v
			}
		}
		return out
	}
	return nil
}

// hexCell decodes the "0x..." fallback of a map cell without BTF.
func hexCell(s string) []byte {
	s = strings.TrimSuffix(strings.TrimSpace(s), "...")
	if !strings.HasPrefix(s, "0x") {
		return nil
	}
	b, err := hex.DecodeString(s[2:])
	if err != nil {
		return nil
	}
	return b
}

// parseLiveEntry reads one inv_seen entry, BTF-formatted or raw.
func parseLiveEntry(key, val string) (LiveEntry, bool) {
	var e LiveEntry
	if k := cellFields(key); k != nil {
		e.Dev, e.Ino, e.CgroupID = k["dev"], k["ino"], k["cgroup_id"]
	} else if b := hexCell(key); len(b) >= 24 {
		e.Dev, e.Ino, e.CgroupID = binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:]), binary.LittleEndian.Uint64(b[16:])
	} else {
		return e, false
	}
	if v := cellFields(val); v != nil {
		e.FirstNS, e.LastNS = v["first_ns"], v["last_ns"]
		e.Count, e.Kind, e.LastPID = uint32(v["count"]), uint32(v["kind"]), uint32(v["last_pid"])
	} else if b := hexCell(val); len(b) >= 28 {
		e.FirstNS, e.LastNS = binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint64(b[8:])
		e.Count, e.Kind, e.LastPID = binary.LittleEndian.Uint32(b[16:]), binary.LittleEndian.Uint32(b[20:]), binary.LittleEndian.Uint32(b[24:])
	} else {
		return e, false
	}
	return e, e.Ino != 0
}

// parseLiveJSON finds the inv_seen entries in `upatch map --json` output
// (an object, an array of them, or one object per line).
func parseLiveJSON(out []byte) ([]LiveEntry, error) {
	var entries []LiveEntry
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch x := v.(type) {
		case map[string]interface{}:
			if es, ok := x["entries"].([]interface{}); ok {
				if n, _ := x["name"].(string); n == "" || n == "inv_seen" {
					for _, e := range es {
						m, _ := e.(map[string]interface{})
						k, _ := m["key"].(string)
						val, _ := m["value"].(string)
						if le, ok := parseLiveEntry(k, val); ok {
							entries = append(entries, le)
						}
					}
					return
				}
			}
			for _, y := range x {
				walk(y)
			}
		case []interface{}:
			for _, y := range x {
				walk(y)
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	n := 0
	for {
		var v interface{}
		if err := dec.Decode(&v); err != nil {
			if n == 0 {
				return nil, fmt.Errorf("upatch map output: %v", err)
			}
			break
		}
		n++
		walk(v)
	}
	return entries, nil
}

func bootWallNS() int64 {
	var ts syscall.Timespec
	// CLOCK_BOOTTIME = 7
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 7, uintptr(unsafe.Pointer(&ts)), 0)
	return time.Now().UnixNano() - ts.Nano()
}

type cgEntry struct {
	Scope string `json:"scope"`
	Path  string `json:"path"`
	Seen  int64  `json:"seen"`
}

const liveTimeout = time.Minute

// readLive runs shirudo and resolves the cgroup ids it reports.
func readLive(bin, stateDir string, procs []*procInfo, onlyContainer string) *LiveData {
	ld := &LiveData{Cgroups: map[string]string{}}
	if bin == "" {
		bin = "shirudo"
	}
	// shirudo is not waited for longer than a minute.
	ctx, cancel := context.WithTimeout(context.Background(), liveTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "upatch", "map", "inventory-live", "inv_seen", "--json", "--show-full")
	var stderr bytes.Buffer
	cmd.Stderr = &limitWriter{w: &stderr, n: 64 << 10}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		err = fmt.Errorf("no answer after %s", liveTimeout)
	}
	if err != nil {
		ld.Error = fmt.Sprintf("%s upatch map inventory-live inv_seen: %v: %s", bin, err, strings.TrimSpace(stderr.String()))
		return ld
	}
	ld.Entries, err = parseLiveJSON(out)
	if err != nil {
		ld.Error = err.Error()
	}
	ld.BootWallNS = bootWallNS()
	// cgroup id -> scope: this scan, then the cache, then /sys/fs/cgroup.
	cache := map[string]cgEntry{}
	cachePath := ""
	if stateDir != "" {
		cachePath = filepath.Join(stateDir, "cgroup-ids.json")
		// A cache that does not parse is begun again; this scan's
		// cgroups are in it either way.
		if b, err := os.ReadFile(cachePath); err == nil && json.Unmarshal(b, &cache) != nil {
			cache = map[string]cgEntry{}
		}
	}
	now := time.Now().Unix()
	for _, p := range procs {
		if p.cgroupPath == "" {
			continue
		}
		if id := cgroupIno(p.cgroupPath); id != 0 {
			sid := p.container
			if sid == "" {
				sid = "host"
			}
			cache[strconv.FormatUint(id, 10)] = cgEntry{sid, p.cgroupPath, now}
		}
	}
	missing := false
	for _, e := range ld.Entries {
		if _, ok := cache[strconv.FormatUint(e.CgroupID, 10)]; !ok {
			missing = true
			break
		}
	}
	if missing {
		filepath.WalkDir("/sys/fs/cgroup", func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			var st syscall.Stat_t
			if syscall.Stat(p, &st) != nil {
				return nil
			}
			k := strconv.FormatUint(st.Ino, 10)
			if _, ok := cache[k]; !ok {
				rel := strings.TrimPrefix(p, "/sys/fs/cgroup")
				sid, _, _ := containerOf("0::" + rel)
				if sid == "" {
					sid = "host"
				}
				cache[k] = cgEntry{sid, rel, now}
			}
			return nil
		})
	}
	for k, v := range cache {
		if now-v.Seen > 30*86400 {
			delete(cache, k)
			continue
		}
		ld.Cgroups[k] = v.Scope
	}
	if cachePath != "" {
		if b, err := json.Marshal(cache); err == nil {
			trusted.WriteFile(cachePath, b, 0o600)
		}
	}
	return ld
}

var interpreterGlobs = []string{"/usr/bin/python3*", "/usr/local/bin/python3*", "/usr/bin/python2*", "/usr/bin/node",
	"/usr/local/bin/node", "/usr/bin/nodejs", "/usr/bin/php*", "/usr/local/bin/php*",
	"/usr/sbin/php-fpm*", "/usr/local/sbin/php-fpm", "/usr/lib/jvm/*/bin/java", "/opt/java/openjdk/bin/java",
	"/usr/local/openjdk-*/bin/java"}

var reInterp = regexp.MustCompile(`/(python[\d.]*|node|nodejs|php[\d.]*|php-fpm[\d.]*|java)$`)

func nsTime(boot int64, ns uint64) string {
	return time.Unix(0, boot+int64(ns)).UTC().Format("2006-01-02T15:04:05Z")
}

type liveHit struct{ first, last uint64 }

// mountDev is the mountinfo device of the mount a path is on.
func mountDev(mounts []MountReq, path string) uint64 {
	best, dev := -1, uint64(0)
	for _, m := range mounts {
		p := m.Point
		if path == p || strings.HasPrefix(path, strings.TrimRight(p, "/")+"/") {
			if len(p) > best {
				best, dev = len(p), m.Dev
			}
		}
	}
	return dev
}

func (w *worker) mergeLive(ld *LiveData) {
	if ld.Error != "" {
		w.liveNotes = append(w.liveNotes, "live: "+ld.Error)
	}
	mounts := map[string][]MountReq{}
	for _, s := range w.req.Scopes {
		mounts[s.ID] = s.Mounts
	}
	idx := map[[2]uint64][]*lang.Component{}
	for c, keys := range w.fileDev {
		seen := map[[2]uint64]bool{}
		for _, k := range keys {
			if !seen[k] {
				seen[k] = true
				idx[k] = append(idx[k], c)
			}
		}
		// Overlay layers on other file systems with xino=off: the map has
		// the overlay's mountinfo dev, stat a per-layer pseudo dev.
		for _, loc := range []string{c.Location()} {
			if md := mountDev(mounts[c.Scope()], loc); md != 0 && len(keys) > 0 {
				k := [2]uint64{md, keys[0][1]}
				if !seen[k] {
					seen[k] = true
					idx[k] = append(idx[k], c)
				}
			}
		}
	}
	hits := map[*lang.Component]*liveHit{}
	var unresolved []LiveEntry
	for _, e := range ld.Entries {
		scope := ld.Cgroups[strconv.FormatUint(e.CgroupID, 10)]
		cands := idx[[2]uint64{e.Dev, e.Ino}]
		var pick []*lang.Component
		for _, c := range cands {
			if scope == "" || c.Scope() == scope {
				pick = append(pick, c)
			}
		}
		if len(pick) == 0 {
			unresolved = append(unresolved, e)
			continue
		}
		for _, c := range pick {
			w.hit(hits, c, e)
		}
	}
	// Entries no live process explains: package-owned files and known
	// interpreters of their scope, statted once per scope.
	byScope := map[string][]LiveEntry{}
	for _, e := range unresolved {
		s := ld.Cgroups[strconv.FormatUint(e.CgroupID, 10)]
		if s == "" {
			s = "?"
		}
		byScope[s] = append(byScope[s], e)
	}
	left := 0
	running := map[string]map[string]bool{}
	for _, p := range w.req.Processes {
		if running[p.Scope] == nil {
			running[p.Scope] = map[string]bool{}
		}
		running[p.Scope][p.Exe] = true
	}
	for sid, es := range byScope {
		sm := w.scopes[sid]
		if sm == nil || sm.root == nil {
			left += len(es)
			continue
		}
		pathOf := w.statIndex(sm.root, mounts[sid])
		for _, e := range es {
			path, ok := pathOf[[2]uint64{e.Dev, e.Ino}]
			if !ok {
				left++
				continue
			}
			key := fmt.Sprintf("ino:%d:%d", e.Dev, e.Ino)
			var fh *lang.File
			var f readerAtSize
			if _, cached := w.elfCache[key]; !cached {
				if x, err := sm.root.OpenFile(path); err == nil {
					fh, f = x, x
				}
			}
			fc := w.recordNative(sid, path, f, key, 0, lang.Loaded, "inventory-live", [][2]uint64{{e.Dev, e.Ino}})
			if fh != nil {
				fh.Close()
			}
			if fc != nil {
				w.hit(hits, fc, e)
			} else {
				left++
			}
			if reInterp.MatchString(path) && e.Kind&1 != 0 && !running[sid][path] {
				// An interpreter ran here: its trees are in use.
				w.h.AnalyseProcess(&lang.Process{PID: 0, RootFD: sm.root.FD(), Exe: path, Cwd: "/", Argv: []string{path},
					Mapped: []string{path}, Env: map[string]string{}}, sm.root)
			}
		}
	}
	for c, h := range hits {
		c.SetProp("shirudo:seen-first", nsTime(ld.BootWallNS, h.first))
		c.SetProp("shirudo:seen-last", nsTime(ld.BootWallNS, h.last))
	}
	if left > 0 {
		w.liveNotes = append(w.liveNotes, fmt.Sprintf("live: %d inv_seen entries not resolved to a file", left))
	}
}

func (w *worker) hit(hits map[*lang.Component]*liveHit, c *lang.Component, e LiveEntry) {
	h := hits[c]
	if h == nil {
		h = &liveHit{e.FirstNS, e.LastNS}
		hits[c] = h
	}
	h.first = min(h.first, e.FirstNS)
	h.last = max(h.last, e.LastNS)
	w.inv.Mark(c, lang.Loaded, 0)
	if p, ok := c.Prop("shirudo:package"); ok {
		for _, o := range w.inv.Components() {
			if o.Purl() == p && o.Scope() == c.Scope() {
				w.inv.Mark(o, lang.Loaded, 0)
			}
		}
	}
}

// statIndex maps (dev, ino) of a scope's package-owned files and known
// interpreters to their path (stat's dev and the mountinfo dev).
func (w *worker) statIndex(r *lang.Root, mounts []MountReq) map[[2]uint64]string {
	out := map[[2]uint64]string{}
	add := func(p string) {
		dev, ino, _, mode, ok := r.Stat(p)
		if !ok || mode&syscall.S_IFMT != syscall.S_IFREG {
			return
		}
		out[[2]uint64{dev, ino}] = p
		if md := mountDev(mounts, p); md != 0 {
			out[[2]uint64{md, ino}] = p
		}
	}
	n := 0
	for k := range w.owner {
		if k[0] != r.Scope() {
			continue
		}
		if n++; n > 300000 {
			break
		}
		add(k[1])
	}
	for _, g := range interpreterGlobs {
		for _, p := range r.Glob(g) {
			add(p)
		}
	}
	return out
}
