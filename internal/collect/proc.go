// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// The root side: /proc, and the fds the worker needs (each scope's /proc/<pid>/root, each
// process's exe, the first mapping of every native file through
// map_files). Only kernel-generated text is parsed here; file contents
// are the worker's.

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/conformal-co/shirudo-agent/internal/lang"
)

var envKeys = map[string]bool{"CLASSPATH": true, "PYTHONPATH": true, "VIRTUAL_ENV": true, "NODE_PATH": true,
	"JAVA_HOME": true, "PYTHONHOME": true, "PHP_INI_DIR": true, "APP_HOME": true}

var cgroupID = []struct {
	rx *regexp.Regexp
	rt string
}{
	{regexp.MustCompile(`docker-([0-9a-f]{64})\.scope`), "docker"},
	{regexp.MustCompile(`/docker/([0-9a-f]{64})`), "docker"},
	{regexp.MustCompile(`cri-containerd-([0-9a-f]{64})\.scope`), "containerd"},
	{regexp.MustCompile(`crio-([0-9a-f]{64})\.scope`), "cri-o"},
	{regexp.MustCompile(`libpod-([0-9a-f]{64})\.scope`), "podman"},
	// The outermost id below kubepods: a container that may write its
	// cgroup subtree can name a sub-cgroup like another container.
	{regexp.MustCompile(`/kubepods(?:/[^/\s]+)*?/([0-9a-f]{64})(?:/|$)`), "containerd"},
	{regexp.MustCompile(`/lxc(?:\.payload)?[./]([^/\s]+)`), "lxc"},
}

var podUID = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)

// containerOf is the container a cgroup path names: (id, runtime, pod uid).
func containerOf(cgroup string) (string, string, string) {
	for _, line := range strings.Split(cgroup, "\n") {
		parts := strings.SplitN(line, ":", 3)
		path := parts[len(parts)-1]
		for _, c := range cgroupID {
			if m := c.rx.FindStringSubmatch(path); m != nil {
				pod := ""
				if p := podUID.FindStringSubmatch(path); p != nil {
					pod = strings.ReplaceAll(p[1], "_", "-")
				}
				return m[1], c.rt, pod
			}
		}
	}
	return "", "", ""
}

// Containers is the ids of the containers that have a process now,
// sorted, from the cgroup of every process: a few reads a process, cheap
// enough to ask for once a poll.
func Containers() []string {
	return containersIn("/proc")
}

func containersIn(proc string) []string {
	seen := map[string]bool{}
	ents, _ := os.ReadDir(proc)
	for _, e := range ents {
		if n := e.Name(); n == "" || n[0] < '0' || n[0] > '9' {
			continue
		}
		if id, _, _ := containerOf(string(readProc(proc+"/"+e.Name()+"/cgroup", 1<<16))); id != "" {
			seen[id] = true
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func readProc(path string, limit int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, 0, 4096)
	buf := make([]byte, 64<<10)
	for len(b) < limit {
		n, err := f.Read(buf)
		b = append(b, buf[:n]...)
		if err != nil || n == 0 {
			break
		}
	}
	if len(b) > limit {
		b = b[:limit]
	}
	return b
}

type mapping struct {
	path, dev, rng string
	ino            uint64
	x, deleted     bool
}

// parseMaps reads /proc/<pid>/maps: file-backed mappings, first
// range of each path, executable if any of its mappings is.
func parseMaps(txt []byte) []*mapping {
	var out []*mapping
	idx := map[string]*mapping{}
	for _, line := range strings.Split(string(txt), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		// The path is everything after the fifth field, blanks included.
		path := line
		for i := 0; i < 5; i++ {
			path = strings.TrimLeft(path, " \t")
			j := strings.IndexAny(path, " \t")
			if j < 0 {
				path = ""
				break
			}
			path = path[j:]
		}
		path = strings.TrimLeft(path, " \t")
		if !strings.HasPrefix(path, "/") {
			continue
		}
		ino, err := strconv.ParseUint(f[4], 10, 64)
		if err != nil || ino == 0 {
			continue
		}
		deleted := strings.HasSuffix(path, " (deleted)")
		if deleted {
			path = path[:len(path)-10]
		}
		x := strings.Contains(f[1], "x")
		if m := idx[path]; m != nil {
			if x {
				m.x = true
			}
			continue
		}
		m := &mapping{path: path, dev: f[3], rng: f[0], ino: ino, x: x, deleted: deleted}
		idx[path] = m
		out = append(out, m)
	}
	return out
}

// devOfMaps turns maps' "fd:01" into stat's st_dev encoding.
func devOfMaps(s string) uint64 {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return 0
	}
	ma, err1 := strconv.ParseUint(s[:i], 16, 32)
	mi, err2 := strconv.ParseUint(s[i+1:], 16, 32)
	if err1 != nil || err2 != nil {
		return 0
	}
	return mkdev(ma, mi)
}

func mkdev(ma, mi uint64) uint64 {
	return (mi & 0xff) | ((ma & 0xfff) << 8) | ((mi &^ 0xff) << 12) | ((ma &^ 0xfff) << 32)
}

func isNativeCandidate(m *mapping, exe string) bool {
	if m.path == exe {
		return false
	}
	low := strings.ToLower(m.path)
	if strings.HasSuffix(low, ".dll") {
		return false
	}
	return m.x || strings.Contains(low, ".so") || strings.HasSuffix(low, ".node")
}

var fdExt = []string{".jar", ".war", ".ear", ".dll", ".so", ".node", ".zip"}

// fdSet collects the files handed to the worker; fd numbers are 3 + index.
type fdSet struct {
	files []*os.File
	max   int
}

func (s *fdSet) add(f *os.File) int {
	s.files = append(s.files, f)
	return 2 + len(s.files)
}

func (s *fdSet) openPath(path string, flags int) int {
	if len(s.files) >= s.max {
		return -1
	}
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC|syscall.O_NOCTTY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return -1
	}
	return s.add(os.NewFile(uintptr(fd), path))
}

func (s *fdSet) close() {
	for _, f := range s.files {
		f.Close()
	}
}

type procInfo struct {
	pid, ppid      int
	exe            string
	exeStat        *syscall.Stat_t
	argv           []string
	cwd            string
	container, crt string
	pod            string
	maps           []*mapping
	env            map[string]string
	fds            []string
	cgroupPath     string
	// otherRoot: its root directory is not the host's, though no
	// container runtime's cgroup names it (chroot, nspawn, a snap, a
	// sandbox).
	otherRoot bool
}

func listPids() []int {
	ents, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

func collectProcesses() []*procInfo {
	var out []*procInfo
	var hostRoot syscall.Stat_t
	haveHost := syscall.Stat("/", &hostRoot) == nil
	for _, pid := range listPids() {
		base := "/proc/" + strconv.Itoa(pid)
		exe, err := os.Readlink(base + "/exe")
		if err != nil {
			continue // kernel thread or gone
		}
		p := &procInfo{pid: pid, exe: strings.ReplaceAll(exe, " (deleted)", "")}
		var st syscall.Stat_t
		// The same directory as the host's root, whatever mount namespace
		// the process is in: a unit with a private /tmp still sees the
		// host's files. Another directory is another file system tree.
		if syscall.Stat(base+"/root", &st) != nil {
			continue // gone since its exe was read
		}
		p.otherRoot = !haveHost || st.Dev != hostRoot.Dev || st.Ino != hostRoot.Ino
		if syscall.Stat(base+"/exe", &st) == nil {
			p.exeStat = &st
		}
		for _, a := range bytes.Split(readProc(base+"/cmdline", 1<<16), []byte{0}) {
			if len(a) > 0 {
				p.argv = append(p.argv, decode(a))
			}
		}
		if cwd, err := os.Readlink(base + "/cwd"); err == nil {
			p.cwd = cwd
		}
		status := string(readProc(base+"/status", 1<<16))
		if m := rePPid.FindStringSubmatch(status); m != nil {
			p.ppid, _ = strconv.Atoi(m[1])
		}
		cg := string(readProc(base+"/cgroup", 1<<16))
		p.container, p.crt, p.pod = containerOf(cg)
		for _, line := range strings.Split(cg, "\n") {
			if strings.HasPrefix(line, "0::") {
				p.cgroupPath = line[3:]
			}
		}
		p.maps = parseMaps(readProc(base+"/maps", 64<<20))
		p.env = map[string]string{}
		for _, kv := range bytes.Split(readProc(base+"/environ", 1<<20), []byte{0}) {
			k, v, _ := bytes.Cut(kv, []byte("="))
			if envKeys[decode(k)] {
				p.env[decode(k)] = decode(v)
			}
		}
		if ents, err := os.ReadDir(base + "/fd"); err == nil {
			for _, e := range ents {
				t, err := os.Readlink(base + "/fd/" + e.Name())
				if err != nil || !strings.HasPrefix(t, "/") {
					continue
				}
				low := strings.ToLower(t)
				for _, x := range fdExt {
					if strings.HasSuffix(low, x) {
						p.fds = append(p.fds, strings.ReplaceAll(t, " (deleted)", ""))
						break
					}
				}
			}
		}
		out = append(out, p)
	}
	return out
}

var rePPid = regexp.MustCompile(`(?m)^PPid:\s+(\d+)`)

func decode(b []byte) string { return lang.DecodeUTF8(b) }

// mountsOf reads a process's mountinfo: (dev, mount point) per mount.
func mountsOf(pid int) []MountReq {
	var out []MountReq
	for _, line := range strings.Split(string(readProc(fmt.Sprintf("/proc/%d/mountinfo", pid), 4<<20)), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		out = append(out, MountReq{Dev: devOfDecimal(f[2]), Point: unescapeMount(f[4])})
	}
	return out
}

// remoteMounts are the mount points of a process's mount table whose
// file system another machine or a user's process answers for, as paths
// in the process's root. The table is the kernel's text: reading it
// touches no mount.
func remoteMounts(mountinfo string) []string {
	var out []string
	for _, line := range strings.Split(mountinfo, "\n") {
		left, right, ok := strings.Cut(line, " - ")
		f, t := strings.Fields(left), strings.Fields(right)
		if !ok || len(f) < 5 || len(t) < 1 {
			continue
		}
		if lang.RemoteFSType(t[0]) {
			out = append(out, unescapeMount(f[4]))
		}
	}
	sort.Strings(out)
	return out
}

// under is whether a path is at or below one of the mount points.
func under(path string, mounts []string) bool {
	for _, m := range mounts {
		if m == "/" || path == m || strings.HasPrefix(path, m+"/") {
			return true
		}
	}
	return false
}

func devOfDecimal(s string) uint64 {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return 0
	}
	ma, _ := strconv.ParseUint(s[:i], 10, 32)
	mi, _ := strconv.ParseUint(s[i+1:], 10, 32)
	return mkdev(ma, mi)
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b = append(b, byte(v))
				i += 3
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

func cgroupIno(path string) uint64 {
	var st syscall.Stat_t
	if syscall.Stat("/sys/fs/cgroup"+path, &st) != nil {
		return 0
	}
	return st.Ino
}

// BuildOptions are the inventory command's options.
type BuildOptions struct {
	Version       string // the agent's release
	NoHash        bool
	NoScanFS      bool
	FSBudget      int
	OnlyContainer string
	Live          bool
	ShirudoBin    string
	StateDir      string
	// Files are application files to hash in every scope (WorkerRequest.Files).
	Files []string
}

// buildRequest reads /proc and opens the fds: the request, the files to
// hand down (fd 3 + index) and the processes it read.
func buildRequest(o BuildOptions) (*WorkerRequest, *fdSet, []*procInfo, error) {
	fs := &fdSet{max: 60000}
	req := &WorkerRequest{Version: protoVersion, NoHash: o.NoHash, ScanFS: !o.NoScanFS, FSBudget: o.FSBudget,
		OnlyContainer: o.OnlyContainer, AgentVersion: o.Version, Files: o.Files}
	req.Host = collectHost()
	hfd := fs.openPath("/", oPath|syscall.O_DIRECTORY)
	if hfd < 0 {
		return nil, nil, nil, fmt.Errorf("cannot open /")
	}
	req.HostRootFD = hfd
	scopes := map[string]*ScopeReq{"host": {ID: "host", RootFD: hfd,
		SkipMounts: remoteMounts(string(readProc("/proc/self/mountinfo", 4<<20)))}}
	order := []string{"host"}
	opened := map[string]bool{}
	cgIDs := map[string]map[uint64]bool{}
	procs := collectProcesses()
	var otherRoot []int
	for _, p := range procs {
		if p.container != "" && o.OnlyContainer != "" && !strings.HasPrefix(p.container, o.OnlyContainer) {
			continue
		}
		sid := p.container
		if sid == "" {
			sid = "host"
		}
		s := scopes[sid]
		if s == nil {
			rfd := fs.openPath(fmt.Sprintf("/proc/%d/root", p.pid), oPath|syscall.O_DIRECTORY)
			s = &ScopeReq{ID: sid, RootFD: rfd, Runtime: p.crt, PodUID: p.pod,
				SkipMounts: remoteMounts(string(readProc(fmt.Sprintf("/proc/%d/mountinfo", p.pid), 4<<20)))}
			if o.Live {
				s.Mounts = mountsOf(p.pid)
			}
			scopes[sid] = s
			order = append(order, sid)
		}
		s.Pids = append(s.Pids, p.pid)
		if o.Live && p.cgroupPath != "" {
			if cgIDs[sid] == nil {
				cgIDs[sid] = map[uint64]bool{}
			}
			if id := cgroupIno(p.cgroupPath); id != 0 {
				cgIDs[sid][id] = true
			}
		}
		analyse := s.RootFD >= 0 && !(o.OnlyContainer != "" && sid == "host")
		// A process of the host's cgroups with another root is not read
		// against the host's: its paths name other files there.
		if sid == "host" && p.otherRoot {
			analyse = false
			otherRoot = append(otherRoot, p.pid)
		}
		pr := ProcReq{PID: p.pid, Scope: sid, RootFD: s.RootFD, Exe: p.exe, ExeFD: -1, Argv: p.argv, Cwd: p.cwd,
			Env: p.env, Fds: p.fds, Analyse: analyse}
		if p.exeStat != nil {
			pr.ExeKey = fmt.Sprintf("ino:%d:%d", p.exeStat.Dev, p.exeStat.Ino)
			pr.ExeDev, pr.ExeIno = p.exeStat.Dev, p.exeStat.Ino
		} else {
			pr.ExeKey = fmt.Sprintf("ino:%d:%s", p.pid, p.exe)
		}
		for _, m := range p.maps {
			mr := MapReq{Path: m.path, Dev: m.dev, Ino: m.ino, X: m.x, Deleted: m.deleted, FD: -1}
			key := fmt.Sprintf("ino:%s:%d", m.dev, m.ino)
			// A file on a network or FUSE mount is not opened: the open
			// may never return.
			if analyse && isNativeCandidate(m, p.exe) && !opened[key] && !under(m.path, s.SkipMounts) {
				opened[key] = true
				mr.FD = fs.openPath(fmt.Sprintf("/proc/%d/map_files/%s", p.pid, m.rng), syscall.O_RDONLY)
			}
			pr.Maps = append(pr.Maps, mr)
		}
		if analyse && !opened[pr.ExeKey] && !under(p.exe, s.SkipMounts) {
			opened[pr.ExeKey] = true
			pr.ExeFD = fs.openPath(fmt.Sprintf("/proc/%d/exe", p.pid), syscall.O_RDONLY)
		}
		req.Processes = append(req.Processes, pr)
	}
	if n := len(otherRoot); n > 0 && o.OnlyContainer == "" {
		// They are no part of the host's scope, whose root they do not
		// have, and of no container: the inventory does not speak for
		// them, and says so.
		req.Outside = append(req.Outside, fmt.Sprintf(
			"%d processes with a root of their own (chroot, snap, sandbox), the first pid %d", n, otherRoot[0]))
	}
	for _, sid := range order {
		s := scopes[sid]
		for id := range cgIDs[sid] {
			s.CgroupIDs = append(s.CgroupIDs, id)
		}
		sort.Slice(s.CgroupIDs, func(i, j int) bool { return s.CgroupIDs[i] < s.CgroupIDs[j] })
		// The files that did not fit may be any scope's.
		if len(fs.files) >= fs.max {
			s.Gaps = append(s.Gaps, "too many files to hand to the worker; some are not inspected")
		}
		req.Scopes = append(req.Scopes, *s)
	}
	req.TimeBudget = timeBudget(len(req.Scopes) - 1)
	return req, fs, procs, nil
}

// timeBudget is the seconds a scan of the host and n containers may
// take: 50 for the host, 5 more for each container, ten minutes at most.
// Every scope is guaranteed its part of it (timeFloors).
func timeBudget(containers int) float64 {
	return float64(min(50+5*containers, 600))
}

const oPath = 0x200000
