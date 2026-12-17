// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// shirudo-nri is an NRI plugin (containerd >= 1.7 with NRI enabled,
// CRI-O >= 1.26) that gives each container created on the node the
// host's runtime patches: a read-only bind mount of /run/shirudo-runtime
// and the variables of /run/shirudo-runtime/env merged into the
// container's own. It sees the container's full environment, the
// image's included, so a PYTHONPATH or NODE_OPTIONS the image sets is
// kept.
//
// It fails open: it never returns an error to the runtime (which would
// fail the container), and a runtime that loses it, or times it out,
// creates containers unchanged.
//
// It runs either as a DaemonSet that connects to the runtime's NRI
// socket, or pre-installed under /opt/nri/plugins, started by the
// runtime itself (no daemon of its own).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"

	"google.golang.org/protobuf/proto"

	"github.com/conformal-co/shirudo-agent/deploy/internal/inject"
)

type plugin struct {
	cfg     inject.Config
	src     inject.Source
	verbose bool
	dump    bool
	// Docker's NRI (29.2+) refuses an adjustment that sets annotations
	// and fails the container, so annotations are only added where the
	// runtime takes them.
	annotate bool
	// Docker's NRI takes fewer mount options than runc does.
	mountOpts []string
	// How a host-network pod is recognised, which depends on what the
	// runtime passes.
	hostNet func(*api.PodSandbox, *api.Container) bool
}

// Docker 29.10 refuses every bind option but "ro" ("rbind", "nosuid",
// "nodev", "rslave": "mount option is not supported") and fails the
// container; it makes the mount a recursive bind itself.
var dockerMountOpts = []string{"ro"}

func (p *plugin) Configure(_ context.Context, _, runtime, version string) (api.EventMask, error) {
	p.annotate = runtime == "containerd" || runtime == "cri-o"
	p.mountOpts = []string{"rbind", "ro", "nosuid", "nodev", "rslave"}
	if runtime == "docker" {
		p.mountOpts = dockerMountOpts
	}
	var how string
	p.hostNet, how = hostNetworkBy(runtime, version)
	log.Printf("runtime %s %s (annotations %v; host network: %s)", runtime, version, p.annotate, how)
	return api.MustParseEventMask("CreateContainer"), nil
}

// atLeast reports whether version ("v2.1.5-k3s1", "1.32.0") is major.minor
// or later; a version it cannot read is not.
func atLeast(version string, major, minor int) bool {
	f := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(f) < 2 {
		return false
	}
	ma, err1 := strconv.Atoi(f[0])
	mi, err2 := strconv.Atoi(f[1])
	return err1 == nil && err2 == nil && (ma > major || (ma == major && mi >= minor))
}

// hostNetworkBy picks the sign of a host-network pod the runtime
// gives. NRI has no field for it, and a container of such a pod joins
// the network namespace of the pod's pause process like any other.
//
//   - containerd from 2.1 and CRI-O from 1.32 pass the pod's IPs, and
//     a host-network pod has none.
//   - An older containerd does not pass them, so that every pod would
//     look like one; it does pass the namespaces of the pod's sandbox,
//     which have no network namespace for a host-network pod.
//   - An older CRI-O and Docker give neither: the pod is not
//     recognised and is treated like any other.
func hostNetworkBy(runtime, version string) (func(*api.PodSandbox, *api.Container) bool, string) {
	switch {
	case (runtime == "containerd" && atLeast(version, 2, 1)) || (runtime == "cri-o" && atLeast(version, 1, 32)):
		return func(pod *api.PodSandbox, _ *api.Container) bool { return len(pod.GetIps()) == 0 }, "a pod without IPs"
	case runtime == "containerd":
		return func(pod *api.PodSandbox, _ *api.Container) bool {
			return noNetworkNamespace(pod.GetLinux().GetNamespaces())
		}, "a sandbox without a network namespace"
	}
	return func(_ *api.PodSandbox, c *api.Container) bool {
		return noNetworkNamespace(c.GetLinux().GetNamespaces())
	}, "a container without a network namespace; this runtime does not show a pod's"
}

// Privileged containers get every host device; NRI does not pass the
// CRI privileged flag, so count devices and look for ones only a
// privileged container is given.
func privileged(c *api.Container) bool {
	if c.Linux == nil {
		return false
	}
	for _, d := range c.Linux.Devices {
		switch d.Path {
		case "/dev/mem", "/dev/kmsg", "/dev/port":
			return true
		}
	}
	return len(c.Linux.Devices) > 32
}

// noNetworkNamespace reports whether a namespace list is known and has
// no network namespace: its owner runs in the host's.
func noNetworkNamespace(nss []*api.LinuxNamespace) bool {
	for _, n := range nss {
		if n.Type == "network" {
			return false
		}
	}
	return len(nss) > 0
}

// redacted returns c without the values of its environment, which hold
// the workload's secrets.
func redacted(c *api.Container) *api.Container {
	r := proto.Clone(c).(*api.Container)
	for i, e := range r.Env {
		r.Env[i], _, _ = strings.Cut(e, "=")
	}
	return r
}

// merged returns the pod's keys overlaid with the container's: Docker
// passes a container's labels on the container, Kubernetes a pod's on
// the pod.
func merged(pod, ctr map[string]string) map[string]string {
	if len(ctr) == 0 {
		return pod
	}
	m := make(map[string]string, len(pod)+len(ctr))
	for k, v := range pod {
		m[k] = v
	}
	for k, v := range ctr {
		m[k] = v
	}
	return m
}

func hasMount(c *api.Container, dst string) bool {
	for _, m := range c.Mounts {
		if strings.TrimRight(m.Destination, "/") == dst {
			return true
		}
	}
	return false
}

func (p *plugin) CreateContainer(_ context.Context, pod *api.PodSandbox, c *api.Container) (adj *api.ContainerAdjustment, upd []*api.ContainerUpdate, err error) {
	start := time.Now()
	defer func() {
		// Fail open: whatever went wrong, the container is created as asked.
		if r := recover(); r != nil {
			log.Printf("%s/%s/%s: panic %v, container left unchanged", pod.GetNamespace(), pod.GetName(), c.GetName(), r)
			adj, upd, err = nil, nil, nil
		}
	}()
	w := &inject.Workload{
		Namespace:   pod.GetNamespace(),
		Container:   c.GetName(),
		Labels:      merged(pod.GetLabels(), c.GetLabels()),
		Annotations: merged(pod.GetAnnotations(), c.GetAnnotations()),
		Args:        c.GetArgs(),
		Env:         c.GetEnv(),
		Privileged:  privileged(c),
		HostNetwork: p.hostNet != nil && p.hostNet(pod, c),
	}
	// containerd's CRI and CRI-O name the image in the annotations.
	for _, k := range []string{"io.kubernetes.cri.image-name", "io.kubernetes.cri-o.ImageName"} {
		if v := c.GetAnnotations()[k]; v != "" {
			w.Image = v
		}
	}
	if p.dump {
		log.Printf("pod %s\ncontainer %s", pod.String(), redacted(c).String())
	}
	id := fmt.Sprintf("%s/%s/%s", pod.GetNamespace(), pod.GetName(), c.GetName())
	d := p.cfg.Decide(w)
	if d.Langs == nil {
		if p.verbose {
			log.Printf("%s: skip, %s", id, d.Reason)
		}
		return nil, nil, nil
	}
	plan, lerr := inject.Load(p.src)
	if lerr != nil {
		log.Printf("%s: skip, reading the host's runtime env: %v", id, lerr)
		return nil, nil, nil
	}
	plan = plan.Filter(d.Langs)
	if plan.Empty() {
		if p.verbose {
			log.Printf("%s: skip, no selected runtime loaded on this host", id)
		}
		return nil, nil, nil
	}
	env, changed := inject.Apply(plan, c.GetEnv())
	if len(changed) == 0 {
		// Another instance (a DaemonSet beside a pre-installed copy) or
		// the webhook did it already. Adding the mount again would make
		// the runtime refuse the conflicting adjustment and fail the
		// container.
		if p.verbose {
			log.Printf("%s: skip, already injected", id)
		}
		return nil, nil, nil
	}
	adj = &api.ContainerAdjustment{}
	// The mounts first: a variable without the file it names stops a
	// Node.js or Java process, so both go in one adjustment.
	for _, m := range plan.Mounts {
		if hasMount(c, m) {
			continue
		}
		adj.AddMount(&api.Mount{
			Destination: m,
			Source:      m,
			Type:        "bind",
			Options:     p.mountOpts,
		})
	}
	vals := map[string]string{}
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		vals[k] = v
	}
	for _, k := range changed {
		adj.AddEnv(k, vals[k])
	}
	if p.annotate {
		adj.AddAnnotation(inject.KeyInjected, strings.Join(plan.Langs(), ","))
	}
	log.Printf("%s: injected %s (%s) in %s", id, strings.Join(plan.Langs(), ","), strings.Join(changed, ","), time.Since(start).Round(time.Microsecond))
	return adj, nil, nil
}

func main() {
	var (
		cfgFile  = flag.String("config", "/etc/shirudo/nri.json", "policy file (JSON); missing: defaults")
		hostRoot = flag.String("host-root", "", "where the host's / is mounted (DaemonSet: /host)")
		name     = flag.String("name", "shirudo", "plugin name")
		idx      = flag.String("idx", "", "plugin index (two digits; default from the runtime or 10)")
		socket   = flag.String("socket", "", "NRI socket (default /var/run/nri/nri.sock)")
		verbose  = flag.Bool("v", false, "log skipped containers too")
		dump     = flag.Bool("dump", false, "log each pod and container the runtime passes, without the values of the environment (debugging)")
	)
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("shirudo-nri: ")

	cfg, err := inject.LoadConfig(*cfgFile)
	if err != nil {
		// A policy that cannot be read selects nothing: exit, which the
		// runtime takes as no plugin and a DaemonSet shows as a pod
		// that does not start.
		log.Fatalf("config %s: %v; injecting nothing", *cfgFile, err)
	}
	if *hostRoot != "" {
		cfg.HostRoot = *hostRoot
	}
	p := &plugin{cfg: cfg, src: inject.Source{Root: cfg.HostRoot}, verbose: *verbose, dump: *dump}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	opts := []stub.Option{stub.WithPluginName(*name), stub.WithOnClose(func() { log.Printf("connection to the runtime closed") })}
	// A pre-installed plugin is started by the runtime with its
	// connection in NRI_PLUGIN_SOCKET and its index in NRI_PLUGIN_IDX.
	preinstalled := os.Getenv(api.PluginSocketEnvVar) != ""
	if *idx != "" {
		opts = append(opts, stub.WithPluginIdx(*idx))
	} else if os.Getenv(api.PluginIdxEnvVar) == "" {
		opts = append(opts, stub.WithPluginIdx("10"))
	}
	if *socket != "" {
		opts = append(opts, stub.WithSocketPath(*socket))
	}
	// Reconnect when the runtime restarts; a pre-installed plugin is
	// restarted by the runtime instead.
	for backoff := time.Second; ; backoff = min(backoff*2, 30*time.Second) {
		s, err := stub.New(p, opts...)
		if err != nil {
			log.Fatalf("creating the NRI stub: %v", err)
		}
		t0 := time.Now()
		// stub.Run does not return on a cancelled context by itself.
		stop := context.AfterFunc(ctx, s.Stop)
		err = s.Run(ctx)
		stop()
		if ctx.Err() != nil || preinstalled {
			if err != nil {
				log.Printf("stopped: %v", err)
			}
			return
		}
		if time.Since(t0) > time.Minute {
			backoff = time.Second
		}
		log.Printf("NRI connection ended (%v); retrying in %s", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}
