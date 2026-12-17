// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/conformal-co/shirudo-agent/internal/component"

	"github.com/conformal-co/shirudo-agent/internal/lang"
)

// TestSandbox runs the test binary as a child that locks itself down the
// way the worker does and checks what it can still do. As root it also
// runs with the worker's uid, capability, namespaces and session.
func TestSandbox(t *testing.T) {
	if os.Getenv("SANDBOX_CHILD") == "1" {
		sandboxChild()
		return
	}
	run := func(t *testing.T, attr *syscall.SysProcAttr) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "in"), []byte("readable"), 0o644)
		outside := t.TempDir()
		os.WriteFile(filepath.Join(outside, "secret"), []byte("x"), 0o644)
		os.Chmod(dir, 0o755)
		os.Chmod(outside, 0o755)
		fd, err := syscall.Open(dir, oPath|syscall.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestSandbox$")
		cmd.Env = append(os.Environ(), "SANDBOX_CHILD=1", "SANDBOX_OUTSIDE="+outside, "SANDBOX_PARENT="+strconv.Itoa(os.Getpid()))
		cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(fd), dir)}
		cmd.SysProcAttr = attr
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		if strings.Contains(string(out), "note:") {
			t.Errorf("the lock-down was not applied in full:\n%s", out)
		}
		for _, want := range []string{"read-beneath-root: ok", "read-outside: denied", "read-outside-other-threads: denied", "write: denied", "socket: denied",
			"exec: denied", "fork: denied", "thread: ok", "ioctl: denied", "tty: denied", "open_by_handle_at: denied",
			"kill: denied", "tgkill-other: denied", "prlimit: denied", "session: own"} {
			if !strings.Contains(string(out), want) {
				t.Errorf("missing %q in\n%s", want, out)
			}
		}
	}
	t.Run("lock-down", func(t *testing.T) { run(t, &syscall.SysProcAttr{Setsid: true}) })
	t.Run("as the worker", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root for the uid switch and the ambient capability")
		}
		run(t, workerAttr())
	})
}

func sandboxChild() {
	lang.ResetBudget(10, nil, 0)
	// Asked before the lock-down: getsid is not among the worker's calls.
	sid, _, _ := syscall.RawSyscall(syscall.SYS_GETSID, 0, 0, 0)
	notes := LockDown([]int{3}, 60)
	for _, n := range notes {
		println("note:", n)
	}
	r, err := lang.NewRoot(3, "t")
	if err != nil {
		println("root:", err.Error())
		os.Exit(1)
	}
	if b, err := r.ReadFile("/in", 100); err == nil && string(b) == "readable" {
		println("read-beneath-root: ok")
	}
	if _, err := os.ReadFile(os.Getenv("SANDBOX_OUTSIDE") + "/secret"); err != nil {
		println("read-outside: denied")
	}
	// Landlock holds on every thread of the runtime, not only on the one
	// that locked itself down.
	other := make(chan error)
	for i := 0; i < 8; i++ {
		go func() {
			runtime.LockOSThread() // a thread of its own, kept by the runtime
			_, err := os.ReadFile(os.Getenv("SANDBOX_OUTSIDE") + "/secret")
			other <- err
		}()
	}
	denied := true
	for i := 0; i < 8; i++ {
		if <-other == nil {
			denied = false
		}
	}
	if denied {
		println("read-outside-other-threads: denied")
	}
	if err := os.WriteFile(os.Getenv("SANDBOX_OUTSIDE")+"/new", []byte("x"), 0o644); err != nil {
		println("write: denied")
	}
	if _, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); err != nil {
		println("socket: denied")
	}
	if err := syscall.Exec("/bin/true", []string{"true"}, nil); err != nil {
		println("exec: denied")
	}
	// A process, not a thread: clone without CLONE_THREAD.
	if _, _, e := syscall.RawSyscall(syscall.SYS_CLONE, uintptr(syscall.SIGCHLD), 0, 0); e != 0 {
		println("fork: denied")
	}
	// ioctl on anything: the terminal's size, and typing into it.
	var ws [8]byte
	_, _, e1 := syscall.RawSyscall(syscall.SYS_IOCTL, 0, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws[0])))
	c := byte('x')
	_, _, e2 := syscall.RawSyscall(syscall.SYS_IOCTL, 0, syscall.TIOCSTI, uintptr(unsafe.Pointer(&c)))
	if e1 == syscall.EPERM && e2 == syscall.EPERM {
		println("ioctl: denied")
	}
	if fd, err := syscall.Open("/dev/tty", syscall.O_RDWR, 0); err != nil {
		println("tty: denied")
	} else {
		syscall.Close(fd)
	}
	var handle [64]byte
	if _, _, e := syscall.RawSyscall(sysOpenByHandleAt, 3, uintptr(unsafe.Pointer(&handle[0])), 0); e == syscall.EPERM {
		println("open_by_handle_at: denied")
	}
	parent, _ := strconv.Atoi(os.Getenv("SANDBOX_PARENT"))
	if err := syscall.Kill(parent, 0); err == syscall.EPERM {
		println("kill: denied")
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_TGKILL, uintptr(parent), uintptr(parent), 0); e == syscall.EPERM {
		println("tgkill-other: denied")
	}
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRLIMIT64, uintptr(parent), syscall.RLIMIT_NOFILE, 0, 0, 0, 0); e == syscall.EPERM {
		println("prlimit: denied")
	}
	if int(sid) == os.Getpid() {
		println("session: own")
	}
	done := make(chan bool)
	for i := 0; i < 8; i++ {
		go func() {
			b := make([]byte, 1<<20)
			_ = b
			done <- true
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	println("thread: ok")
}

// A worker that cannot lock itself in parses nothing: it ends with an
// error before it reads its roots.
func TestLockDownIsFatal(t *testing.T) {
	if os.Getenv("LOCKDOWN_CHILD") == "1" {
		// Root fd 99 is not open: Landlock has no rule to make of it.
		req, _ := json.Marshal(&WorkerRequest{Version: protoVersion, HostRootFD: 99, Host: &HostFacts{}})
		err := WorkerMain([]string{"--limited"}, bytes.NewReader(req), os.Stdout)
		if err == nil {
			os.Exit(0)
		}
		println(err.Error())
		os.Exit(3)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockDownIsFatal$")
	cmd.Env = append(os.Environ(), "LOCKDOWN_CHILD=1", "SHIRUDO_AGENT_SANDBOX=1")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || !strings.Contains(string(out), "sandbox: landlock") {
		t.Fatalf("the worker went on without its sandbox: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "bomFormat") {
		t.Fatalf("the worker wrote a document without its sandbox:\n%s", out)
	}
}

// A worker that gave nothing leaves a document in which no scope is
// read, not one in which the host is empty.
func TestUnreadDocument(t *testing.T) {
	req := &WorkerRequest{Version: protoVersion, Serial: "urn:uuid:0", Timestamp: "2026-11-30T00:00:00Z",
		Host:   &HostFacts{Release: "6.8.0-1-generic", Machine: "x86_64"},
		Scopes: []ScopeReq{{ID: "host"}, {ID: "c0ffee", Runtime: "docker", Pids: []int{7, 3}}}}
	doc, err := unreadDocument(req, "worker timed out after 1m0s\x1b[2J")
	if err != nil {
		t.Fatal(err)
	}
	inv, err := component.ReadCycloneDX(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Components) != 0 || len(inv.Kernel.IDs) != 0 || len(inv.Containers) != 1 {
		t.Errorf("components %d, kernel %v, containers %d", len(inv.Components), inv.Kernel.IDs, len(inv.Containers))
	}
	for _, scope := range []string{"host", "c0ffee"} {
		p := scopeProps(t, doc, scope)
		if got := p["shirudo:complete"]; len(got) != 1 || got[0] != "no" {
			t.Errorf("%s: shirudo:complete = %v", scope, got)
		}
		if got := p["shirudo:gap"]; len(got) != 1 || got[0] != "worker timed out after 1m0s?[2J" {
			t.Errorf("%s: shirudo:gap = %q", scope, got)
		}
	}
	if got := scopeProps(t, doc, "host")["shirudo:scopes-complete"]; len(got) != 1 || got[0] != "yes" {
		t.Errorf("shirudo:scopes-complete = %v", got)
	}
}

// seccompRun interprets a filter on one call, as the kernel does.
func seccompRun(t *testing.T, prog []sockFilter, arch, nr, arg0 uint32) uint32 {
	t.Helper()
	data := map[uint32]uint32{seccompNr: nr, seccompArc: arch, seccompArg0: arg0}
	var a uint32
	for pc := 0; pc < len(prog); pc++ {
		f := prog[pc]
		switch f.code {
		case bpfLD | bpfW | bpfABS:
			v, ok := data[f.k]
			if !ok {
				t.Fatalf("instruction %d loads offset %d", pc, f.k)
			}
			a = v
		case bpfJMP | bpfJEQ | bpfK:
			if a == f.k {
				pc += int(f.jt)
			} else {
				pc += int(f.jf)
			}
		case bpfJMP | bpfJSET | bpfK:
			if a&f.k != 0 {
				pc += int(f.jt)
			} else {
				pc += int(f.jf)
			}
		case bpfRET | bpfK:
			return f.k
		default:
			t.Fatalf("instruction %d: code %#x", pc, f.code)
		}
	}
	t.Fatal("the filter ran off its end")
	return 0
}

// The filters of both architectures come from one table and decide the
// same way.
func TestSeccompPrograms(t *testing.T) {
	const pid = 4242
	eperm, enosys := uint32(seccompRetErrno|uint32(syscall.EPERM)), uint32(seccompRetErrno|uint32(syscall.ENOSYS))
	for goarch, nrs := range map[string]map[string]uint32{
		"amd64": {"read": 0, "openat2": 437, "ioctl": 16, "socket": 41, "kill": 62, "tkill": 200, "prlimit64": 302,
			"execve": 59, "ptrace": 101, "open_by_handle_at": 304, "bpf": 321, "mount": 165, "write": 1, "futex": 202},
		"arm64": {"read": 63, "openat2": 437, "ioctl": 29, "socket": 198, "kill": 129, "tkill": 130, "prlimit64": 261,
			"execve": 221, "ptrace": 117, "open_by_handle_at": 265, "bpf": 280, "mount": 40, "write": 64, "futex": 98},
	} {
		prog, err := seccompProgram(goarch, pid)
		if err != nil {
			t.Fatal(err)
		}
		arch := seccompArchs[goarch]
		if len(prog) > 4096 {
			t.Errorf("%s: %d instructions", goarch, len(prog))
		}
		for i, f := range prog {
			if f.code&0x07 == bpfJMP && (i+1+int(f.jt) >= len(prog) || i+1+int(f.jf) >= len(prog)) {
				t.Errorf("%s: instruction %d jumps past the end", goarch, i)
			}
		}
		if last := prog[len(prog)-1]; last.code != bpfRET|bpfK || last.k != eperm {
			t.Errorf("%s: the filter does not end in EPERM", goarch)
		}
		for _, name := range []string{"read", "write", "openat2", "futex"} {
			if got := seccompRun(t, prog, arch.audit, nrs[name], 0); got != seccompRetAllow {
				t.Errorf("%s: %s = %#x, want allowed", goarch, name, got)
			}
		}
		for _, name := range []string{"ioctl", "socket", "kill", "tkill", "prlimit64", "execve", "ptrace", "open_by_handle_at", "bpf", "mount"} {
			if got := seccompRun(t, prog, arch.audit, nrs[name], 0); got != eperm {
				t.Errorf("%s: %s = %#x, want EPERM", goarch, name, got)
			}
		}
		for _, c := range []struct {
			what     string
			nr, arg0 uint32
			want     uint32
		}{
			{"clone of a thread", arch.clone, cloneThread | 0x100, seccompRetAllow},
			{"clone of a process", arch.clone, uint32(syscall.SIGCHLD), eperm},
			{"clone3", arch.clone3, 0, enosys},
			{"tgkill of itself", arch.tgkill, pid, seccompRetAllow},
			{"tgkill of another", arch.tgkill, 1, eperm},
			{"a call nobody has", 9999, 0, eperm},
		} {
			if got := seccompRun(t, prog, arch.audit, c.nr, c.arg0); got != c.want {
				t.Errorf("%s: %s = %#x, want %#x", goarch, c.what, got, c.want)
			}
		}
		other := seccompArchs["arm64"].audit
		if goarch == "arm64" {
			other = seccompArchs["amd64"].audit
		}
		if got := seccompRun(t, prog, other, nrs["read"], 0); got != seccompRetKill {
			t.Errorf("%s: a call of another architecture = %#x, want the process killed", goarch, got)
		}
	}
	if got := seccompRun(t, must(seccompProgram("amd64", pid)), seccompArchs["amd64"].audit, 0x40000000, 0); got != eperm {
		t.Errorf("amd64: an x32 call = %#x, want EPERM", got)
	}
	if _, err := seccompProgram("riscv64", pid); err == nil {
		t.Error("a filter for an architecture without a table")
	}
	// Every call of the table has a number on each architecture or is
	// one arm64 does not have.
	for _, c := range allowedSyscalls {
		if c.amd64 < 0 && c.arm64 < 0 {
			t.Errorf("%s: no number", c.name)
		}
	}
}

func must(p []sockFilter, err error) []sockFilter {
	if err != nil {
		panic(err)
	}
	return p
}
