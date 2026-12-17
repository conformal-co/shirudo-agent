// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// The process split. `shirudo-agent inventory` runs as root, reads /proc,
// opens the fds and re-executes itself as `shirudo-agent lang-worker`:
// uid/gid 65534, no supplementary groups, CAP_DAC_READ_SEARCH as its only
// capability (ambient, so it survives the exec), a new network namespace
// with nothing in it. The worker then locks itself in before it reads a
// byte of input: rlimits (1 GiB of memory, CPU time for its time
// budget, no file writes,
// new processes refused by seccomp), no_new_privs, Landlock (go-landlock:
// read-only, and only beneath the root fds it was handed), and a seccomp allowlist of the syscalls a
// Go program that reads files needs (no socket, connect, execve, ptrace,
// mount, bpf, ioctl, kill, ...: they fail with EPERM). It is the leader
// of a session of its own and has no controlling terminal. A lock-down
// that cannot be applied in full ends the worker before it has parsed
// anything.
//
// What the sandbox is for: the worker cannot write, execute, signal or
// reach a network or a terminal. It is not kept from reading: Landlock
// is given the host's root, and with CAP_DAC_READ_SEARCH the worker may
// read every file of the host and of the containers.
//
// Every parser of a file a container, a package or a process controls runs
// in the worker: package databases, ELF, jars, JSON, lockfiles, docker and
// containerd state. The root side parses only what the kernel generates
// (/proc text, /sys, the host's /boot config and modprobe.d).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"
	"unsafe"

	ll "github.com/landlock-lsm/go-landlock/landlock"
	llsys "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

const (
	capDacReadSearch = 2

	prSetNoNewPrivs = 38
	prSetSeccomp    = 22
	seccompFilter   = 2
)

// SpawnWorker runs the worker on req with the files, sandboxed, and
// returns its stdout.
func SpawnWorker(req *WorkerRequest, files []*os.File, timeout time.Duration, sandbox bool) ([]byte, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "lang-worker")
	cmd.Stdin = bytes.NewReader(body)
	var out, stderr bytes.Buffer
	cmd.Stdout = &capWriter{w: &out, left: maxWorkerOutput}
	cmd.Stderr = &limitWriter{w: &stderr, n: 64 << 10}
	cmd.ExtraFiles = files
	cmd.Env = []string{"GOTRACEBACK=single"}
	if sandbox {
		cmd.Env = append(cmd.Env, "SHIRUDO_AGENT_SANDBOX=1")
		cmd.SysProcAttr = workerAttr()
	}
	if err := cmd.Run(); err != nil {
		msg := bytes.TrimSpace(stderr.Bytes())
		if ctx.Err() != nil {
			return nil, fmt.Errorf("worker timed out after %s", timeout)
		}
		return nil, fmt.Errorf("worker: %v: %s", err, msg)
	}
	if stderr.Len() > 0 {
		os.Stderr.Write(stderr.Bytes())
	}
	return out.Bytes(), nil
}

// maxWorkerOutput is the largest document taken from the worker: it
// is held in the root side's memory.
const maxWorkerOutput = 512 << 20

// capWriter fails once more than left bytes were written.
type capWriter struct {
	w    io.Writer
	left int
}

func (c *capWriter) Write(p []byte) (int, error) {
	if len(p) > c.left {
		return 0, fmt.Errorf("output larger than %d MiB", maxWorkerOutput>>20)
	}
	c.left -= len(p)
	return c.w.Write(p)
}

// workerAttr is how the worker is started: as nobody, with
// CAP_DAC_READ_SEARCH alone, in namespaces with no network, and as the
// leader of a session of its own, which has no controlling terminal:
// the worker cannot reach the terminal the agent was started from.
func workerAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}},
		AmbientCaps: []uintptr{capDacReadSearch},
		Cloneflags:  syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Pdeathsig:   syscall.SIGKILL,
		Setsid:      true,
	}
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	q := p
	if len(q) > l.n {
		q = q[:l.n]
	}
	l.n -= len(q)
	l.w.Write(q)
	return len(p), nil
}

// The worker's memory is bounded by RLIMIT_DATA, which counts what it
// can write to: the Go heap, the C heap of modernc's SQLite, the
// runtime's metadata, the data and bss of the binary. Not by
// RLIMIT_AS alone: that counts address space the runtime reserves
// and never touches, PROT_NONE (the page allocator's summaries, 584
// MiB on amd64, the scavenger's and the heap's indexes). Under a 1 GiB
// RLIMIT_AS the worker started at 750 MiB of address space and its
// heap, which grows in 64 MiB arenas, had about 250 MiB: a scan whose
// heap peaked there died with "out of memory" while it used 200 MiB.
//
// RLIMIT_AS stays as a backstop for what RLIMIT_DATA does not count
// (shared and read-only mappings, which the worker does not make). The
// runtime reserves about 1.2 GiB when it may; with the 1 GiB of data
// that is well under 4 GiB.
const (
	workerData = 1 << 30
	workerAS   = 4 << 30
)

// ReexecLimited sets RLIMIT_DATA and RLIMIT_AS and executes the worker
// again (fds, uid and ambient capability carry over), so its runtime
// starts under them: it sizes its reservations at start-up to the
// address space it may have.
//
// The runtime of this image reserved its address space without a limit:
// once the limits are set, an allocation that needs a new mapping may
// be refused, which is a fatal error. So everything the exec needs is
// made before, and between the limits and the exec there are raw system
// calls and nothing else that runs Go code.
func ReexecLimited(self string, args []string) error {
	argv0, err := syscall.BytePtrFromString(self)
	if err != nil {
		return err
	}
	argv, err := syscall.SlicePtrFromStrings(args)
	if err != nil {
		return err
	}
	envv, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
	}
	data := syscall.Rlimit{Cur: workerData, Max: workerData}
	as := syscall.Rlimit{Cur: workerAS, Max: workerAS}
	// No collection, and no second processor on which another goroutine
	// or a runtime worker could allocate meanwhile: a raw system call
	// does not give this one up.
	debug.SetGCPercent(-1)
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	if _, _, e := syscall.RawSyscall(syscall.SYS_SETRLIMIT, syscall.RLIMIT_DATA, uintptr(unsafe.Pointer(&data)), 0); e != 0 {
		return e
	}
	if _, _, e := syscall.RawSyscall(syscall.SYS_SETRLIMIT, syscall.RLIMIT_AS, uintptr(unsafe.Pointer(&as)), 0); e != 0 {
		return e
	}
	_, _, e := syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(argv0)), uintptr(unsafe.Pointer(&argv[0])),
		uintptr(unsafe.Pointer(&envv[0])))
	return e
}

// LockDown is the worker's first act (RLIMIT_DATA and RLIMIT_AS are
// already set, before the exec): rlimits, of which the CPU time is
// cpuSeconds, no_new_privs, Landlock beneath rootFDs, seccomp. It
// reports what it could not apply.
func LockDown(rootFDs []int, cpuSeconds uint64) []string {
	var notes []string
	runtime.LockOSThread() // prctl and Landlock apply per thread; seccomp gets TSYNC
	for _, l := range []struct {
		res int
		v   uint64
	}{
		{syscall.RLIMIT_CPU, cpuSeconds},
		{syscall.RLIMIT_FSIZE, 0},
		{syscall.RLIMIT_CORE, 0},
	} {
		rl := syscall.Rlimit{Cur: l.v, Max: l.v}
		if err := syscall.Setrlimit(l.res, &rl); err != nil {
			notes = append(notes, fmt.Sprintf("rlimit %d: %v", l.res, err))
		}
	}
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		notes = append(notes, "no_new_privs: "+e.Error())
	}
	if err := landlock(rootFDs); err != nil {
		notes = append(notes, "landlock: "+err.Error())
	}
	if err := seccomp(runtime.GOARCH); err != nil {
		notes = append(notes, "seccomp: "+err.Error())
	}
	return notes
}

// landlock confines the worker, every thread of it, to reading beneath
// its root fds, with go-landlock: no write, no execute, no device
// ioctl, no TCP bind or connect, no signal to and no abstract unix
// socket of a process outside, as far as the kernel's Landlock ABI goes.
func landlock(rootFDs []int) error {
	paths := make([]string, len(rootFDs))
	for i, fd := range rootFDs {
		paths[i] = fmt.Sprintf("/proc/self/fd/%d", fd)
	}
	return ll.V11.BestEffort().Restrict(ll.PathAccess(llsys.AccessFSReadFile|llsys.AccessFSReadDir, paths...))
}

type sockFilter struct {
	code uint16
	jt   uint8
	jf   uint8
	k    uint32
}

type sockFprog struct {
	len    uint16
	filter *sockFilter
}

// allowedSyscalls is what the worker (the Go runtime, file reads, the
// document on stdout) calls, with the number of each on amd64 and on
// arm64; -1 where the architecture does not have the call (arm64 has
// only the *at and p* forms). The filters of both are generated from
// this one table.
//
// flock is go-rpmdb's: it takes a shared lock on an NDB rpm database.
//
// Not in it, among others: ioctl (the runtime needs none, and TIOCSTI
// types into a terminal), kill and tkill, prlimit64, socket, connect,
// execve, ptrace, mount, bpf, open_by_handle_at. tgkill and clone are
// allowed with conditions, see seccompProgram.
var allowedSyscalls = []struct {
	name         string
	amd64, arm64 int
}{
	{"read", 0, 63}, {"write", 1, 64}, {"open", 2, -1}, {"close", 3, 57}, {"stat", 4, -1}, {"fstat", 5, 80},
	{"lstat", 6, -1}, {"poll", 7, -1}, {"lseek", 8, 62}, {"mmap", 9, 222}, {"mprotect", 10, 226},
	{"munmap", 11, 215}, {"brk", 12, 214}, {"rt_sigaction", 13, 134}, {"rt_sigprocmask", 14, 135},
	{"rt_sigreturn", 15, 139}, {"pread64", 17, 67}, {"readv", 19, 65}, {"writev", 20, 66}, {"access", 21, -1},
	{"pipe", 22, -1}, {"select", 23, -1}, {"sched_yield", 24, 124}, {"mremap", 25, 216}, {"madvise", 28, 233},
	{"dup", 32, 23}, {"dup2", 33, -1}, {"nanosleep", 35, 101}, {"getitimer", 36, 102}, {"setitimer", 38, 103},
	{"getpid", 39, 172}, {"exit", 60, 93}, {"uname", 63, 160}, {"fcntl", 72, 25}, {"flock", 73, 32}, {"getdents", 78, -1},
	{"getcwd", 79, 17}, {"readlink", 89, -1}, {"gettimeofday", 96, 169}, {"getrusage", 98, 165},
	{"getuid", 102, 174}, {"getgid", 104, 176}, {"geteuid", 107, 175}, {"getegid", 108, 177},
	{"getppid", 110, 173}, {"rt_sigsuspend", 130, 133}, {"sigaltstack", 131, 132}, {"statfs", 137, 43},
	{"fstatfs", 138, 44}, {"prctl", 157, 167}, {"arch_prctl", 158, -1}, {"gettid", 186, 178}, {"time", 201, -1},
	{"futex", 202, 98}, {"sched_getaffinity", 204, 123}, {"getdents64", 217, 61}, {"set_tid_address", 218, 96},
	{"restart_syscall", 219, 128}, {"clock_gettime", 228, 113}, {"clock_getres", 229, 114},
	{"clock_nanosleep", 230, 115}, {"exit_group", 231, 94}, {"epoll_wait", 232, -1}, {"epoll_ctl", 233, 21},
	{"openat", 257, 56}, {"newfstatat", 262, 79}, {"readlinkat", 267, 78}, {"faccessat", 269, 48},
	{"pselect6", 270, 72}, {"ppoll", 271, 73}, {"set_robust_list", 273, 99}, {"epoll_pwait", 281, 22},
	{"eventfd2", 290, 19}, {"epoll_create1", 291, 20}, {"dup3", 292, 24}, {"pipe2", 293, 59},
	{"getrandom", 318, 278}, {"statx", 332, 291}, {"rseq", 334, 293}, {"openat2", 437, 437},
	{"faccessat2", 439, 439},
}

// seccompArch is what the filter of an architecture needs beside the
// table: the audit value of the architecture, and the numbers of the
// calls it treats by their arguments.
type seccompArch struct {
	audit                 uint32
	clone, clone3, tgkill uint32
	seccomp               uintptr
}

var seccompArchs = map[string]seccompArch{
	"amd64": {audit: 0xc000003e, clone: 56, clone3: 435, tgkill: 234, seccomp: 317},
	"arm64": {audit: 0xc00000b7, clone: 220, clone3: 435, tgkill: 131, seccomp: 277},
}

const (
	bpfLD   = 0x00
	bpfW    = 0x00
	bpfABS  = 0x20
	bpfJMP  = 0x05
	bpfJEQ  = 0x10
	bpfJSET = 0x40
	bpfK    = 0x00
	bpfRET  = 0x06

	seccompRetAllow = 0x7fff0000
	seccompRetErrno = 0x00050000
	seccompRetKill  = 0x80000000 // KILL_PROCESS
	cloneThread     = 0x00010000

	// Offsets in struct seccomp_data; arguments by their low word, which
	// comes first on both architectures.
	seccompNr   = 0
	seccompArc  = 4
	seccompArg0 = 16
)

// seccompProgram is the worker's filter for an architecture. pid is the
// worker's own: tgkill, with which the Go runtime preempts its threads,
// is allowed to it alone.
//
//	another architecture                  the process is killed
//	x32 calls (amd64)                     EPERM
//	clone                                 threads only (CLONE_THREAD), else EPERM
//	tgkill                                to the worker's own pid, else EPERM
//	a call of the table                   allowed
//	clone3                                ENOSYS: the runtime falls back to clone
//	anything else                         EPERM
func seccompProgram(goarch string, pid uint32) ([]sockFilter, error) {
	arch, ok := seccompArchs[goarch]
	if !ok {
		return nil, fmt.Errorf("no syscall table for %s", goarch)
	}
	stmt := func(code uint16, k uint32) sockFilter { return sockFilter{code: code, k: k} }
	jump := func(code uint16, k uint32, jt, jf uint8) sockFilter {
		return sockFilter{code: code, jt: jt, jf: jf, k: k}
	}
	allow, deny := stmt(bpfRET|bpfK, seccompRetAllow), stmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.EPERM))
	loadNr := stmt(bpfLD|bpfW|bpfABS, seccompNr)
	prog := []sockFilter{stmt(bpfLD|bpfW|bpfABS, seccompArc), jump(bpfJMP|bpfJEQ|bpfK, arch.audit, 1, 0),
		stmt(bpfRET|bpfK, seccompRetKill), loadNr}
	if goarch == "amd64" {
		prog = append(prog, jump(bpfJMP|bpfJSET|bpfK, 0x40000000, 0, 1), deny)
	}
	prog = append(prog, jump(bpfJMP|bpfJEQ|bpfK, arch.clone, 0, 4),
		stmt(bpfLD|bpfW|bpfABS, seccompArg0), jump(bpfJMP|bpfJSET|bpfK, cloneThread, 0, 1), allow, deny)
	prog = append(prog, jump(bpfJMP|bpfJEQ|bpfK, arch.tgkill, 0, 4),
		stmt(bpfLD|bpfW|bpfABS, seccompArg0), jump(bpfJMP|bpfJEQ|bpfK, pid, 0, 1), allow, deny)
	seen := map[int]bool{}
	for _, c := range allowedSyscalls {
		n := c.amd64
		if goarch == "arm64" {
			n = c.arm64
		}
		if n < 0 || seen[n] {
			continue
		}
		seen[n] = true
		prog = append(prog, jump(bpfJMP|bpfJEQ|bpfK, uint32(n), 0, 1), allow)
	}
	prog = append(prog, jump(bpfJMP|bpfJEQ|bpfK, arch.clone3, 0, 1), stmt(bpfRET|bpfK, seccompRetErrno|uint32(syscall.ENOSYS)))
	return append(prog, deny), nil
}

func seccomp(goarch string) error {
	prog, err := seccompProgram(goarch, uint32(os.Getpid()))
	if err != nil {
		return err
	}
	fp := sockFprog{len: uint16(len(prog)), filter: &prog[0]}
	// SECCOMP_SET_MODE_FILTER with TSYNC, so every runtime thread gets it.
	if _, _, e := syscall.RawSyscall(seccompArchs[goarch].seccomp, 1, 1 /* TSYNC */, uintptr(unsafe.Pointer(&fp))); e != 0 {
		return e
	}
	return nil
}
