// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/containerd/nri/pkg/api"

	"github.com/conformal-co/shirudo-agent/deploy/internal/inject"
)

func host(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	write := func(p, s string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(inject.EnvFile, "PYTHONPATH=/run/shirudo-runtime/python\n"+
		"NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js\n"+
		"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d\n")
	for _, f := range files {
		write(f, "")
	}
	return root
}

func newPlugin(t *testing.T, runtime, version string, root string) *plugin {
	t.Helper()
	p := &plugin{cfg: inject.Defaults(), src: inject.Source{Root: root}}
	if _, err := p.Configure(context.Background(), "", runtime, version); err != nil {
		t.Fatal(err)
	}
	return p
}

func netns(types ...string) *api.LinuxContainer {
	l := &api.LinuxContainer{}
	for _, t := range types {
		l.Namespaces = append(l.Namespaces, &api.LinuxNamespace{Type: t})
	}
	return l
}

func podNS(types ...string) *api.LinuxPodSandbox {
	l := &api.LinuxPodSandbox{}
	for _, t := range types {
		l.Namespaces = append(l.Namespaces, &api.LinuxNamespace{Type: t})
	}
	return l
}

func envOf(adj *api.ContainerAdjustment) map[string]string {
	out := map[string]string{}
	for _, e := range adj.GetEnv() {
		out[e.Key] = e.Value
	}
	return out
}

var allFiles = []string{inject.PythonDir + "/sitecustomize.py", inject.NodeLoader, inject.PHPScanDir + "/shirudo.ini"}

// The plugin sees the image's environment and the node's files: it
// merges into the first and sets a variable only with the second.
func TestCreateContainer(t *testing.T) {
	pod := &api.PodSandbox{Name: "p", Namespace: "apps", Ips: []string{"10.0.0.7"}}
	ctr := func(env ...string) *api.Container {
		return &api.Container{Name: "app", Env: env, Linux: netns("pid", "network")}
	}
	cases := []struct {
		name   string
		files  []string
		pod    *api.PodSandbox
		ctr    *api.Container
		env    map[string]string // nil: no adjustment
		mounts int
	}{
		{"image values are merged", allFiles, pod,
			ctr("PATH=/bin", "PYTHONPATH=/app", "NODE_OPTIONS=--max-old-space-size=512"),
			map[string]string{
				"PYTHONPATH":       "/run/shirudo-runtime/python:/app",
				"NODE_OPTIONS":     "--max-old-space-size=512 --require=/run/shirudo-runtime/node/loader.js",
				"PHP_INI_SCAN_DIR": ":/run/shirudo-runtime/php/loader/conf.d"}, 1},
		{"no loader file, no variable", []string{inject.PythonDir + "/sitecustomize.py"}, pod, ctr("PATH=/bin"),
			map[string]string{"PYTHONPATH": "/run/shirudo-runtime/python"}, 1},
		{"nothing loaded", nil, pod, ctr("PATH=/bin"), nil, 0},
		{"the webhook's mount and PHP variable are there: the rest is added", allFiles, pod,
			&api.Container{Name: "app", Env: []string{"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d"},
				Mounts: []*api.Mount{{Destination: "/run/shirudo-runtime", Source: "/var/lib/kubelet/x"}}},
			map[string]string{"PYTHONPATH": "/run/shirudo-runtime/python",
				"NODE_OPTIONS": "--require=/run/shirudo-runtime/node/loader.js"}, 0},
		{"a second instance of the plugin adds nothing", allFiles, pod,
			ctr("PYTHONPATH=/run/shirudo-runtime/python:/app", "NODE_OPTIONS=--require=/run/shirudo-runtime/node/loader.js",
				"PHP_INI_SCAN_DIR=:/run/shirudo-runtime/php/loader/conf.d"), nil, 0},
		{"opted out", allFiles,
			&api.PodSandbox{Name: "p", Namespace: "apps", Ips: []string{"10.0.0.7"}, Annotations: map[string]string{inject.KeyInject: "false"}},
			ctr(), nil, 0},
		{"excluded namespace", allFiles, &api.PodSandbox{Name: "p", Namespace: "kube-system", Ips: []string{"10.0.0.7"}}, ctr(), nil, 0},
		{"host network", allFiles, &api.PodSandbox{Name: "p", Namespace: "apps"}, ctr(), nil, 0},
		{"privileged", allFiles, pod,
			&api.Container{Name: "app", Linux: &api.LinuxContainer{Devices: []*api.LinuxDevice{{Path: "/dev/kmsg"}}}}, nil, 0},
	}
	for _, tc := range cases {
		p := newPlugin(t, "containerd", "v2.1.4", host(t, tc.files...))
		adj, upd, err := p.CreateContainer(context.Background(), tc.pod, tc.ctr)
		if err != nil || upd != nil {
			t.Errorf("%s: err %v upd %v: the plugin never fails a container", tc.name, err, upd)
		}
		if tc.env == nil {
			if adj != nil {
				t.Errorf("%s: adjustment %v", tc.name, adj)
			}
			continue
		}
		if got := envOf(adj); !reflect.DeepEqual(got, tc.env) {
			t.Errorf("%s:\n got  %v\n want %v", tc.name, got, tc.env)
		}
		if len(adj.GetMounts()) != tc.mounts {
			t.Errorf("%s: mounts %v", tc.name, adj.GetMounts())
		}
		for _, m := range adj.GetMounts() {
			if m.Source != inject.RuntimeDir || m.Destination != inject.RuntimeDir || m.Type != "bind" ||
				!reflect.DeepEqual(m.Options, []string{"rbind", "ro", "nosuid", "nodev", "rslave"}) {
				t.Errorf("%s: mount %v", tc.name, m)
			}
		}
		if adj.GetAnnotations()[inject.KeyInjected] == "" {
			t.Errorf("%s: no annotation", tc.name)
		}
	}
}

// Docker takes neither an annotation nor a bind option but "ro".
func TestCreateContainerDocker(t *testing.T) {
	p := newPlugin(t, "docker", "29.2.0", host(t, allFiles...))
	adj, _, _ := p.CreateContainer(context.Background(), &api.PodSandbox{}, &api.Container{Name: "c"})
	if adj == nil || len(adj.GetAnnotations()) != 0 || !reflect.DeepEqual(adj.GetMounts()[0].Options, []string{"ro"}) {
		t.Fatalf("adjustment %v", adj)
	}
}

// A panic leaves the container as it was asked for.
func TestCreateContainerPanic(t *testing.T) {
	p := newPlugin(t, "containerd", "v2.1.4", host(t, allFiles...))
	p.hostNet = func(*api.PodSandbox, *api.Container) bool { panic("boom") }
	adj, upd, err := p.CreateContainer(context.Background(), &api.PodSandbox{}, &api.Container{})
	if adj != nil || upd != nil || err != nil {
		t.Fatalf("%v %v %v", adj, upd, err)
	}
}

// A runtime that does not pass pod IPs must not make every pod look
// like a host-network one (S9).
func TestHostNetwork(t *testing.T) {
	withIP := &api.PodSandbox{Ips: []string{"10.0.0.7"}, Linux: podNS("ipc", "network", "uts")}
	hostNet := &api.PodSandbox{Linux: podNS("ipc", "uts")}
	noIPs := &api.PodSandbox{Linux: podNS("ipc", "network", "uts")} // a pod network, IPs not passed
	unknown := &api.PodSandbox{}
	joined := &api.Container{Linux: netns("pid", "network")}
	cases := []struct {
		runtime, version string
		pod              *api.PodSandbox
		ctr              *api.Container
		want             bool
	}{
		{"containerd", "v2.1.0", withIP, joined, false},
		{"containerd", "v2.1.5-k3s1", hostNet, joined, true},
		{"containerd", "3.0.0", hostNet, joined, true},
		{"cri-o", "1.32.0", withIP, joined, false},
		{"cri-o", "1.33.1", hostNet, joined, true},
		{"containerd", "v2.0.5", noIPs, joined, false},
		{"containerd", "v1.7.27", noIPs, joined, false},
		{"containerd", "1.7.27", hostNet, joined, true},
		{"containerd", "v1.7.27", unknown, joined, false},
		{"containerd", "garbage", noIPs, joined, false},
		{"cri-o", "1.31.2", noIPs, joined, false},
		{"cri-o", "1.31.2", hostNet, joined, false}, // not recognised there
		{"docker", "29.2.0", unknown, &api.Container{}, false},
		{"docker", "29.2.0", unknown, &api.Container{Linux: netns("pid")}, true},
	}
	for _, tc := range cases {
		f, how := hostNetworkBy(tc.runtime, tc.version)
		if got := f(tc.pod, tc.ctr); got != tc.want {
			t.Errorf("%s %s (%s): %v, want %v", tc.runtime, tc.version, how, got, tc.want)
		}
	}
}

// -dump shows which variables a container has, not what they hold.
func TestRedacted(t *testing.T) {
	c := &api.Container{Name: "c", Env: []string{"DB_PASSWORD=hunter2", "EMPTY=", "PATH=/bin"}}
	out := redacted(c).String()
	if strings.Contains(out, "hunter2") || !strings.Contains(out, "DB_PASSWORD") || c.Env[0] != "DB_PASSWORD=hunter2" {
		t.Errorf("%s / %v", out, c.Env)
	}
}
