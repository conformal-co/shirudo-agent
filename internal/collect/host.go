// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// Kernel facts, without os-release (the worker reads that through the
// host root). These come from the running
// kernel (/proc, /sys) and the host's root-owned /boot, /lib/modules and
// modprobe.d, not from anything a container writes.

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/conformal-co/shirudo-agent/internal/lang"
)

var kconfigPrefixes = []string{"CONFIG_BPF", "CONFIG_LSM", "CONFIG_SECURITY", "CONFIG_CGROUP_BPF", "CONFIG_UPROBE",
	"CONFIG_KPROBE", "CONFIG_FTRACE", "CONFIG_FUNCTION_TRACER", "CONFIG_DYNAMIC_FTRACE",
	"CONFIG_DEBUG_INFO_BTF", "CONFIG_MODULE_SIG", "CONFIG_IMA", "CONFIG_PREEMPT",
	"CONFIG_CRYPTO_USER_API", "CONFIG_NET_SCH", "CONFIG_KEYS", "CONFIG_USER_NS",
	"CONFIG_IO_URING", "CONFIG_NETFILTER", "CONFIG_NF_TABLES", "CONFIG_INET", "CONFIG_IPV6",
	"CONFIG_E1000", "CONFIG_RPL", "CONFIG_XFS", "CONFIG_ARCH"}

func readText(path string, limit int) (string, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)))
	if err != nil {
		return "", false
	}
	return lang.DecodeUTF8(b), true
}

func parseKconfig(txt string) map[string]string {
	out := map[string]string{}
	for _, line := range lang.SplitLines(txt) {
		if strings.HasPrefix(line, "CONFIG_") && strings.Contains(line, "=") {
			i := strings.IndexByte(line, '=')
			out[line[:i]] = strings.Trim(line[i+1:], `"`)
		}
	}
	return out
}

func readKconfig(release string) map[string]string {
	txt, have := "", false
	if f, err := os.Open("/proc/config.gz"); err == nil {
		if zr, err := gzip.NewReader(f); err == nil {
			if b, err := io.ReadAll(io.LimitReader(zr, 64<<20)); err == nil {
				txt, have = lang.DecodeUTF8(b), true
			}
		}
		f.Close()
	}
	if !have {
		for _, p := range []string{"/boot/config-" + release, "/lib/modules/" + release + "/build/.config",
			"/lib/modules/" + release + "/config"} {
			if txt, _ = readText(p, 16<<20); txt != "" {
				break
			}
		}
	}
	return parseKconfig(txt)
}

// parseNotesBuildID is the GNU build id in the kernel's notes.
func parseNotesBuildID(b []byte) string {
	if d, ok := noteDesc(b, binary.LittleEndian, "GNU", 3); ok {
		return hex.EncodeToString(d)
	}
	return ""
}

func strp(s string) *string { return &s }

func utsString(a [65]int8) string {
	b := make([]byte, 0, 65)
	for _, c := range a {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

var reLockdown = regexp.MustCompile(`\[(\w+)\]`)

func modName(p string) string {
	b := filepath.Base(p)
	if i := strings.Index(b, ".ko"); i >= 0 {
		b = b[:i]
	}
	return strings.ReplaceAll(b, "-", "_")
}

func collectHost() *HostFacts {
	var u syscall.Utsname
	syscall.Uname(&u)
	h := &HostFacts{Release: utsString(u.Release), Machine: utsString(u.Machine)}
	sum := sha256.Sum256([]byte(utsString(u.Nodename)))
	h.HostnameHash = hex.EncodeToString(sum[:])[:16]
	lsm, _ := readText("/sys/kernel/security/lsm", 1<<16)
	lsm = lang.Strip(lsm)
	h.LSM = []string{}
	if lsm != "" {
		h.LSM = strings.Split(lsm, ",")
	}
	h.LSMReadable = lsm != ""
	for _, l := range h.LSM {
		if l == "bpf" {
			h.BPFLSMActive = true
		}
	}
	cmd, _ := readText("/proc/cmdline", 1<<16)
	for _, a := range strings.Fields(cmd) {
		if strings.HasPrefix(a, "lsm=") {
			h.CmdlineLSM = strp(a[4:])
			break
		}
	}
	kc := readKconfig(h.Release)
	h.KconfigFound = len(kc) > 0
	h.Kconfig = map[string]string{}
	for k, v := range kc {
		for _, p := range kconfigPrefixes {
			if strings.HasPrefix(k, p) {
				h.Kconfig[k] = v
				break
			}
		}
	}
	_, err := os.Stat("/sys/kernel/btf/vmlinux")
	h.BTFVmlinux = err == nil
	if f, err := os.Open("/sys/kernel/notes"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(f, 1<<16))
		f.Close()
		if id := parseNotesBuildID(b); id != "" {
			h.KernelBuildID = strp(id)
		}
	}
	if ld, _ := readText("/sys/kernel/security/lockdown", 4096); ld != "" {
		if m := reLockdown.FindStringSubmatch(ld); m != nil {
			h.Lockdown = strp(m[1])
		}
	}
	if ents, err := os.ReadDir("/sys/firmware/efi/efivars"); err == nil {
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), "SecureBoot-") {
				if f, err := os.Open("/sys/firmware/efi/efivars/" + e.Name()); err == nil {
					v := make([]byte, 64)
					n, _ := f.Read(v)
					f.Close()
					if n >= 5 {
						sb := v[4] == 1
						h.SecureBoot = &sb
					}
				}
			}
		}
	}
	if st, err := os.Stat("/sys/firmware/efi"); err == nil && st.IsDir() {
		h.EFI = true
	}
	if vs, _ := readText("/proc/version_signature", 4096); len(strings.Fields(vs)) > 0 {
		h.VersionSignature = strp(strings.Join(strings.Fields(vs), " "))
	}
	mods, _ := readText("/proc/modules", 4<<20)
	h.ModulesLoaded = []string{}
	for _, l := range lang.SplitLines(mods) {
		if f := strings.Fields(l); l != "" && len(f) > 0 {
			h.ModulesLoaded = append(h.ModulesLoaded, f[0])
		}
	}
	sort.Strings(h.ModulesLoaded)
	set := func(txt string, f func(string) (string, bool)) []string {
		m := map[string]bool{}
		for _, l := range lang.SplitLines(txt) {
			if s, ok := f(l); ok {
				m[s] = true
			}
		}
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	mb, _ := readText("/lib/modules/"+h.Release+"/modules.builtin", 4<<20)
	h.ModulesBuiltin = set(mb, func(l string) (string, bool) { return modName(l), l != "" })
	md, _ := readText("/lib/modules/"+h.Release+"/modules.dep", 16<<20)
	h.ModulesAvailable = set(md, func(l string) (string, bool) {
		i := strings.IndexByte(l, ':')
		if i < 0 {
			return "", false
		}
		return modName(l[:i]), true
	})
	disabled := map[string]bool{}
	for _, d := range []string{"/etc/modprobe.d", "/usr/lib/modprobe.d", "/lib/modprobe.d", "/run/modprobe.d"} {
		ents, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range ents {
			txt, _ := readText(filepath.Join(d, e.Name()), 1<<20)
			for _, line := range lang.SplitLines(txt) {
				f := strings.Fields(line)
				if len(f) >= 3 && f[0] == "install" && (f[2] == "/bin/false" || f[2] == "/bin/true" || f[2] == "/usr/bin/false" || f[2] == "/usr/bin/true") {
					disabled[strings.ReplaceAll(f[1], "-", "_")] = true
				} else if len(f) >= 2 && f[0] == "blacklist" {
					disabled[strings.ReplaceAll(f[1], "-", "_")+":blacklist"] = true
				}
			}
		}
	}
	h.ModulesDisabled = []string{}
	for k := range disabled {
		h.ModulesDisabled = append(h.ModulesDisabled, k)
	}
	sort.Strings(h.ModulesDisabled)
	return h
}
