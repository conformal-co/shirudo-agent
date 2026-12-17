// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// shirudo-runc is an OCI runtime that adds the host's runtime patches
// to a container and then runs runc: on "create" and "run" it adds the
// read-only bind mount of /run/shirudo-runtime and merges the variables
// of /run/shirudo-runtime/env into the bundle's config.json; on "exec"
// it merges them into the process of a container it injected, so that
// "docker exec <c> python" loads the patches too. Every other command
// goes to runc untouched.
//
// Register it with dockerd (or as a containerd runc shim's BinaryName):
//
//	/etc/docker/daemon.json
//	{ "runtimes": { "shirudo": { "path": "/usr/local/bin/shirudo-runc" } },
//	  "default-runtime": "shirudo" }
//
// It fails open: whatever goes wrong before runc runs, it logs and runs
// runc with the arguments and the bundle as they were.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/conformal-co/shirudo-agent/deploy/internal/inject"
)

const (
	configFile = "/etc/shirudo/runc.json"
	logMax     = 1 << 20
	// Recorded in config.json so that exec knows what create added.
	annInjected = "dev.shirudo.injected"
)

// runcConfig is /etc/shirudo/runc.json; the policy keys are those of
// inject.Config.
type runcConfig struct {
	inject.Config
	Runtime  string `json:"runtime"`  // the runc to run; default: first runc on the usual paths
	Disabled bool   `json:"disabled"` // pass everything through
}

// loadConfig reads file over the defaults. A policy that cannot be read
// selects nothing: everything is passed through, to the runc found
// without it.
func loadConfig(file string) runcConfig {
	c := runcConfig{Config: inject.Defaults()}
	// Outside Kubernetes no namespace is known; the namespace lists apply
	// only when the containerd CRI annotations name one.
	if err := inject.ReadConfig(file, &c); err != nil {
		logf("%s: %v; injecting nothing", file, err)
		return runcConfig{Disabled: true}
	}
	return c
}

var logFile = "/var/log/shirudo-runc.log"

func logf(format string, a ...any) {
	if fi, err := os.Stat(logFile); err == nil && fi.Size() > logMax {
		os.Rename(logFile, logFile+".1")
	}
	f, err := os.OpenFile(logFile, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s shirudo-runc[%d]: %s\n", time.Now().UTC().Format(time.RFC3339), os.Getpid(), fmt.Sprintf(format, a...))
}

// realRuntime finds the runc to run, never this binary itself.
func realRuntime(c runcConfig) (string, error) {
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	cands := []string{c.Runtime, "/usr/bin/runc", "/usr/sbin/runc", "/usr/local/bin/runc", "/usr/local/sbin/runc", "/usr/libexec/docker/runc"}
	if p, err := exec.LookPath("runc"); err == nil {
		cands = append(cands, p)
	}
	for _, p := range cands {
		if p == "" {
			continue
		}
		r, err := filepath.EvalSymlinks(p)
		if err != nil || r == self {
			continue
		}
		if fi, err := os.Stat(r); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("no runc found (set \"runtime\" in " + configFile + ")")
}

// Global runc flags that take a value.
var valueFlags = map[string]bool{"--root": true, "--log": true, "--log-format": true, "--criu": true, "--rootless": true}

// split finds the subcommand: args[:i] are global flags, args[i] the
// command, args[i+1:] its arguments.
func split(args []string) int {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			return i
		}
		if valueFlags[a] {
			i++
		}
	}
	return -1
}

// flagValue returns the value of a command flag given as "-x v",
// "--xx v" or "--xx=v".
func flagValue(args []string, names ...string) (string, bool) {
	for i, a := range args {
		for _, n := range names {
			if a == n && i+1 < len(args) {
				return args[i+1], true
			}
			if v, ok := strings.CutPrefix(a, n+"="); ok {
				return v, true
			}
		}
	}
	return "", false
}

// readJSON decodes a JSON object keeping numbers as written, so that a
// round trip does not round a 64-bit limit through a float.
func readJSON(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func writeJSON(path string, m map[string]any) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp := path + ".shirudo"
	if err := os.WriteFile(tmp, data, fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func strs(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func anys(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

func obj(m map[string]any, k string) map[string]any {
	o, _ := m[k].(map[string]any)
	return o
}

// workload describes the container of an OCI spec for the policy.
func workload(spec map[string]any) *inject.Workload {
	w := &inject.Workload{Annotations: map[string]string{}}
	for k, v := range obj(spec, "annotations") {
		if s, ok := v.(string); ok {
			w.Annotations[k] = s
		}
	}
	// Under containerd's CRI the annotations name the pod.
	w.Namespace = w.Annotations["io.kubernetes.cri.sandbox-namespace"]
	w.Container = w.Annotations["io.kubernetes.cri.container-name"]
	w.Image = w.Annotations["io.kubernetes.cri.image-name"]
	proc := obj(spec, "process")
	w.Args = strs(proc["args"])
	w.Env = strs(proc["env"])
	for _, c := range strs(obj(proc, "capabilities")["bounding"]) {
		if c == "CAP_SYS_ADMIN" {
			w.Privileged = true
		}
	}
	w.HostNetwork = true
	if nss, ok := obj(spec, "linux")["namespaces"].([]any); ok {
		for _, n := range nss {
			if o, _ := n.(map[string]any); o["type"] == "network" {
				w.HostNetwork = false
			}
		}
	}
	return w
}

// create edits the bundle's config.json.
func create(c runcConfig, bundle string) error {
	cfgPath := filepath.Join(bundle, "config.json")
	spec, err := readJSON(cfgPath)
	if err != nil {
		return err
	}
	w := workload(spec)
	if w.Annotations["io.kubernetes.cri.container-type"] == "sandbox" {
		return nil
	}
	d := c.Decide(w)
	if d.Langs == nil {
		return nil
	}
	plan, err := inject.Load(inject.Source{Root: c.HostRoot})
	if err != nil {
		return err
	}
	plan = plan.Filter(d.Langs)
	if plan.Empty() {
		return nil
	}
	mounts, _ := spec["mounts"].([]any)
	have := map[string]bool{}
	for _, m := range mounts {
		if o, ok := m.(map[string]any); ok {
			if dst, ok := o["destination"].(string); ok {
				have[strings.TrimRight(dst, "/")] = true
			}
		}
	}
	for _, m := range plan.Mounts {
		if have[m] {
			continue
		}
		// Last, so that it lands on a tmpfs the container mounts on /run.
		mounts = append(mounts, map[string]any{
			"destination": m, "type": "bind", "source": m,
			"options": anys([]string{"rbind", "ro", "nosuid", "nodev", "rslave"}),
		})
	}
	spec["mounts"] = mounts
	proc := obj(spec, "process")
	if proc == nil {
		return errors.New("config.json has no process")
	}
	env, changed := inject.Apply(plan, strs(proc["env"]))
	proc["env"] = anys(env)
	ann := obj(spec, "annotations")
	if ann == nil {
		ann = map[string]any{}
		spec["annotations"] = ann
	}
	ann[annInjected] = strings.Join(plan.Langs(), ",")
	if err := writeJSON(cfgPath, spec); err != nil {
		return err
	}
	logf("injected %s (%s) into %s", ann[annInjected], strings.Join(changed, ","), filepath.Base(bundle))
	return nil
}

// execProcess merges the variables into the process "runc exec" runs
// in a container that create injected; global holds runc's global
// flags, to ask it for the container's bundle.
func execProcess(c runcConfig, real string, global []string, procFile, id string) error {
	// Before asking runc: with nothing loaded, which is the usual case
	// on a host without runtime patches, an exec costs no second runc.
	plan, err := inject.Load(inject.Source{Root: c.HostRoot})
	if err != nil || plan.Empty() {
		return err
	}
	out, err := exec.Command(real, append(append([]string{}, global...), "state", id)...).Output()
	if err != nil {
		return fmt.Errorf("runc state %s: %w", id, err)
	}
	var st struct {
		Bundle string `json:"bundle"`
	}
	if err := json.Unmarshal(out, &st); err != nil || st.Bundle == "" {
		return fmt.Errorf("runc state %s: no bundle", id)
	}
	spec, err := readJSON(filepath.Join(st.Bundle, "config.json"))
	if err != nil {
		return err
	}
	langs, _ := obj(spec, "annotations")[annInjected].(string)
	if langs == "" {
		return nil
	}
	want := map[string]bool{}
	for _, l := range strings.Split(langs, ",") {
		want[l] = true
	}
	// Only what the container's mounts hold: a loader loaded since it
	// started is not under its mount if the mount was not there.
	plan = plan.Filter(want)
	if plan.Empty() {
		return nil
	}
	proc, err := readJSON(procFile)
	if err != nil {
		return err
	}
	env, changed := inject.Apply(plan, strs(proc["env"]))
	if len(changed) == 0 {
		return nil
	}
	proc["env"] = anys(env)
	return writeJSON(procFile, proc)
}

func main() {
	args := os.Args[1:]
	c := loadConfig(configFile)
	real, err := realRuntime(c)
	if err != nil {
		logf("%v", err)
		fmt.Fprintln(os.Stderr, "shirudo-runc:", err)
		os.Exit(127)
	}
	if !c.Disabled {
		func() {
			defer func() {
				if r := recover(); r != nil {
					logf("panic: %v; passing through", r)
				}
			}()
			i := split(args)
			if i < 0 {
				return
			}
			cmd, rest := args[i], args[i+1:]
			switch cmd {
			case "create", "run":
				bundle, ok := flagValue(rest, "--bundle", "-b")
				if !ok {
					bundle, _ = os.Getwd()
				}
				if err := create(c, bundle); err != nil {
					logf("%s %s: %v; container left unchanged", cmd, bundle, err)
				}
			case "exec":
				p, ok := flagValue(rest, "--process", "-p")
				if !ok || len(rest) == 0 {
					return
				}
				if err := execProcess(c, real, args[:i], p, rest[len(rest)-1]); err != nil {
					logf("exec: %v; process left unchanged", err)
				}
			}
		}()
	}
	if err := syscall.Exec(real, append([]string{real}, args...), os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "shirudo-runc: exec %s: %v\n", real, err)
		os.Exit(127)
	}
}
