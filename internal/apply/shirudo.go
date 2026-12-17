// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package apply plans the desired state from the inventory, the catalog,
// the policy and what is installed now, and converges shirudo to it with
// upstream's own commands: `shirudo bpm install`, `bpm uninstall` and
// `bpm list`, one package at a time (Converge).
package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/registry"
)

// Installed is a package bpm has installed: Version is the tag it was
// installed by, Source "direct" for an oci:// reference.
type Installed struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
}

// Direct is bpm's source of a package installed by an oci:// reference,
// which is how the agent installs.
const Direct = "direct"

// Counters are what an audit-capable package counted.
type Counters struct {
	Audited, Refused uint64
}

// RuntimeCounters is where the language runtime loaders (python-runtime,
// node-runtime, php-runtime and the Java agents of the shields) count the
// hits of runtime patches, beside /run/shirudo-runtime: a process appends
// one byte to <package>.<euid>.audited for each call an audit build lets
// run that its enforce build would refuse, and to <package>.<euid>.refused
// for each refusal. A loader creates the file of its patch's mode, empty,
// when it reads the patch, so the file of an audit build is there, at 0,
// once a process has the patch, hit or not. The agent makes the directory
// root's, mode 1733: any user creates files in it, none lists it, and the
// sticky bit keeps each user's files from the others.
const RuntimeCounters = "/run/shirudo-runtime-counters"

// Shirudo is what the agent asks of shirudo.
type Shirudo interface {
	List(ctx context.Context) ([]Installed, error)
	// Install has bpm fetch, verify and load a package by reference,
	// oci://<registry>/<repository>:<tag>. bpm installs by name once:
	// a package of the same name already installed is left as it is.
	Install(ctx context.Context, ref string) error
	// Uninstall unloads and removes a package by name.
	Uninstall(ctx context.Context, name string) error
	// Counters reads what a package installed under tag counted. known
	// is false when it was read and has no audit counter; an error is a
	// read that failed, which says nothing about the counters.
	Counters(ctx context.Context, pkg, tag string) (c Counters, known bool, err error)
	// Reconcile has shirudo attach its loaded upatches to what appeared
	// since they were loaded: the files of a container that started, for
	// a uprobe bound to a file's content. Only the full profile has a
	// timer of shirudo's own for it; on a stock kernel this is the pass.
	Reconcile(ctx context.Context) error
}

// Exec runs the shirudo binary.
type Exec struct {
	Bin     string
	Timeout time.Duration
	// Packages is bpm's directory of installed packages; "" for
	// /var/lib/shirudo/bpm/packages.
	Packages string
	// Credentials are the registry credentials for a reference, which
	// bpm install is given in upstream's BPM_OCI_USERNAME and
	// BPM_OCI_PASSWORD: those of the policy's registry, for a mirror
	// that asks for them. nil, or "" for the user: none.
	Credentials func(ref string) (user, password string, err error)
	// RuntimeCounters is the runtime loaders' counter directory; "" for
	// RuntimeCounters.
	RuntimeCounters string
}

func (e Exec) runtimeCounters() string {
	if e.RuntimeCounters != "" {
		return e.RuntimeCounters
	}
	return RuntimeCounters
}

// EnsureRuntimeCounters makes the runtime loaders' counter directory, or
// checks the one there: a directory of the agent's user, mode 1733. A
// directory of another owner or mode is an error, and its counts are not
// taken: whoever could write it could also have removed what was counted.
func EnsureRuntimeCounters(dir string) error {
	if err := os.Mkdir(dir, 0o700); err == nil {
		if err := os.Chmod(dir, 0o733|fs.ModeSticky); err != nil {
			return fmt.Errorf("runtime counters %s: %w", dir, err)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("runtime counters %s: %w", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("runtime counters %s: %w", dir, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode()&(fs.ModePerm|fs.ModeSticky) != 0o733|fs.ModeSticky {
		return fmt.Errorf("runtime counters %s: not a directory of uid %d with mode 1733 (%v)", dir, os.Geteuid(), fi.Mode())
	}
	return nil
}

// readRuntimeCounters sums the counter files of pkg in dir. known is
// whether an audited file is there: a process has loaded the package's
// audit build. A file whose owner is not the user its name gives was put
// there by another user, which an error says: the count of that user
// cannot be trusted.
func readRuntimeCounters(dir, pkg string) (Counters, bool, error) {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		// Gone with /run since the last install: made now, for the
		// processes that start from now on. Nothing is counted yet, so
		// an audit build shows nothing and stays in audit.
		_ = EnsureRuntimeCounters(dir)
		return Counters{}, false, nil
	}
	if err := EnsureRuntimeCounters(dir); err != nil {
		return Counters{}, false, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return Counters{}, false, fmt.Errorf("runtime counters %s: %w", dir, err)
	}
	var c Counters
	known := false
	for _, de := range ents {
		rest, ok := strings.CutPrefix(de.Name(), pkg+".")
		if !ok {
			continue
		}
		uid, kind, ok := strings.Cut(rest, ".")
		n, err := strconv.ParseUint(uid, 10, 32)
		if !ok || err != nil || strconv.FormatUint(n, 10) != uid || (kind != "audited" && kind != "refused") {
			continue // another package's, whose name pkg begins
		}
		fi, err := os.Lstat(filepath.Join(dir, de.Name()))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return Counters{}, false, fmt.Errorf("runtime counters %s: %w", de.Name(), err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !fi.Mode().IsRegular() || !ok || uint64(st.Uid) != n {
			return Counters{}, false, fmt.Errorf("runtime counters %s: not a file of uid %d: the hits of that user are not known", de.Name(), n)
		}
		if kind == "audited" {
			known = true
			c.Audited += uint64(fi.Size())
		} else {
			c.Refused += uint64(fi.Size())
		}
	}
	return c, known, nil
}

func (e Exec) run(ctx context.Context, stdin []byte, args ...string) ([]byte, []byte, error) {
	return e.runEnv(ctx, nil, stdin, args...)
}

// runEnv runs shirudo with env, or with the agent's own environment
// when env is nil.
func (e Exec) runEnv(ctx context.Context, env []string, stdin []byte, args ...string) ([]byte, []byte, error) {
	t := e.Timeout
	if t == 0 {
		t = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.Bin, args...)
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	err := cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

func (e Exec) List(ctx context.Context) ([]Installed, error) {
	out, errb, err := e.run(ctx, nil, "bpm", "list", "--json")
	if err != nil {
		return nil, fmt.Errorf("shirudo bpm list: %v: %s", err, strings.TrimSpace(string(errb)))
	}
	var doc struct {
		Packages []Installed `json:"packages"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("shirudo bpm list --json: %w", err)
	}
	return doc.Packages, nil
}

// A change runs to its end once it has begun. bpm install and uninstall
// load or unload upatches before they record the package; one killed in
// between (the agent told to stop, which cancels ctx and so would kill
// its child) leaves an upatch loaded that bpm does not list, which no
// later install or uninstall clears. So their commands run under ctx's
// values without its cancellation, within Exec's timeout; the
// converger starts no new change once ctx is done.

func (e Exec) Install(ctx context.Context, ref string) error {
	if !strings.HasPrefix(ref, "oci://") {
		return fmt.Errorf("shirudo bpm install: %q is not an oci:// reference", ref)
	}
	// Before a runtime patch can count its hits: the loaders write
	// nothing when the directory is not there. A directory that is not
	// as it should be is for Counters to report: it holds an audit build
	// in audit, and keeps no other package from being installed.
	_ = EnsureRuntimeCounters(e.runtimeCounters())
	env := installEnv(os.Environ(), ref)
	if e.Credentials != nil {
		user, pass, err := e.Credentials(ref)
		if err != nil {
			return fmt.Errorf("shirudo bpm install %s: registry credentials: %v", ref, err)
		}
		if user != "" {
			env = append(env, "BPM_OCI_USERNAME="+user, "BPM_OCI_PASSWORD="+pass)
		}
	}
	if _, errb, err := e.runEnv(context.WithoutCancel(ctx), env, nil, "bpm", "install", ref); err != nil {
		return fmt.Errorf("shirudo bpm install %s: %v: %s", ref, err, strings.TrimSpace(string(errb)))
	}
	return nil
}

// installEnv is the environment bpm install of ref runs in: env with
// BPM_OCI_SCHEME, upstream's choice between https and plain http,
// set to what the agent itself speaks to ref's registry. That is plain
// http to the loopback address and https everywhere else
// (registry.Loopback). A BPM_OCI_SCHEME of the agent's own environment
// is not passed on: it would take TLS off for every registry. bpm
// install of a reference reaches only that reference's registry, and bpm
// never fetches a package installed so again, so the scheme reaches
// nothing else.
func installEnv(env []string, ref string) []string {
	host, _, _ := strings.Cut(strings.TrimPrefix(ref, "oci://"), "/")
	scheme := "https"
	if registry.Loopback(host) {
		scheme = "http"
	}
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		// Neither the scheme nor credentials of the agent's own
		// environment reach bpm: the ones for ref are set by Install.
		if !strings.HasPrefix(kv, "BPM_OCI_SCHEME=") && !strings.HasPrefix(kv, "BPM_OCI_USERNAME=") &&
			!strings.HasPrefix(kv, "BPM_OCI_PASSWORD=") && !strings.HasPrefix(kv, "BPM_OCI_BEARER_TOKEN=") {
			out = append(out, kv)
		}
	}
	return append(out, "BPM_OCI_SCHEME="+scheme)
}

func (e Exec) Uninstall(ctx context.Context, name string) error {
	if strings.HasPrefix(name, "-") || name == "" {
		return fmt.Errorf("shirudo bpm uninstall: %q is not a package name", name)
	}
	if _, errb, err := e.run(context.WithoutCancel(ctx), nil, "bpm", "uninstall", name); err != nil {
		return fmt.Errorf("shirudo bpm uninstall %s: %v: %s", name, err, strings.TrimSpace(string(errb)))
	}
	return nil
}

func (e Exec) Reconcile(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if _, errb, err := e.run(ctx, nil, "upatch", "reconcile"); err != nil {
		return fmt.Errorf("shirudo upatch reconcile: %v: %s", err, strings.TrimSpace(string(errb)))
	}
	return nil
}

// Counters sums the audited and refused fields of the maps of the
// package's upatches, `shirudo upatch map <upatch> --json` for each: an
// audit build counts what it would have refused as audited. The
// upatches are those of the package as bpm installed it, the load
// members of <packages>/<name>/<tag>/upatches; where that cannot be
// read, the package's name is asked for as an upatch's. A runtime patch
// has no map: its hits are what the runtime loaders counted in
// RuntimeCounters (readRuntimeCounters), added to the sum.
func (e Exec) Counters(ctx context.Context, pkg, tag string) (Counters, bool, error) {
	if strings.HasPrefix(pkg, "-") || strings.ContainsAny(pkg+tag, "/") {
		return Counters{}, false, fmt.Errorf("shirudo upatch map: %q is not a package name", pkg)
	}
	dir := e.Packages
	if dir == "" {
		dir = "/var/lib/shirudo/bpm/packages"
	}
	names := []string{pkg}
	if ents, err := os.ReadDir(filepath.Join(dir, pkg, tag, "upatches")); err == nil {
		var ups []string
		for _, de := range ents {
			n := de.Name()
			if strings.HasSuffix(n, ".upatch") && !strings.HasSuffix(n, ".unload.upatch") && !strings.HasPrefix(n, "-") {
				ups = append(ups, strings.TrimSuffix(n, ".upatch"))
			}
		}
		if len(ups) > 0 {
			names = ups
		}
	}
	var sum Counters
	known := false
	for _, name := range names {
		// Reading a map is quick or stuck: it does not get the time a load does.
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		out, errb, err := e.run(c, nil, "upatch", "map", name, "--json")
		cancel()
		if err != nil {
			return Counters{}, false, fmt.Errorf("shirudo upatch map %s: %v: %s", name, err, strings.TrimSpace(string(errb)))
		}
		got, ok, err := parseCounters(out)
		if err != nil {
			return Counters{}, false, err
		}
		sum.Audited += got.Audited
		sum.Refused += got.Refused
		known = known || ok
	}
	rt, ok, err := readRuntimeCounters(e.runtimeCounters(), pkg)
	if err != nil {
		return Counters{}, false, err
	}
	sum.Audited += rt.Audited
	sum.Refused += rt.Refused
	return sum, known || ok, nil
}

func parseCounters(out []byte) (Counters, bool, error) {
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		return Counters{}, false, fmt.Errorf("shirudo upatch map --json: %w", err)
	}
	var c Counters
	found := false
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				if n, ok := val.(float64); ok && n >= 0 && (k == "audited" || k == "refused") {
					if k == "audited" {
						found = true
						c.Audited += uint64(n)
					} else {
						c.Refused += uint64(n)
					}
					continue
				}
				walk(val)
			}
		case []any:
			for _, val := range t {
				walk(val)
			}
		}
	}
	walk(v)
	return c, found, nil
}

// BootID names the running boot: the counters of one boot say nothing
// of the one before. "" when it cannot be read.
func BootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
