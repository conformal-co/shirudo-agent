// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/deploy/internal/inject"
)

func newServer(volume string, enforce map[string]string) *server {
	s := &server{cfg: webhookConfig{Config: inject.Defaults(), Volume: volume, CSIDriver: "runtime.shirudo.dev",
		InitImage: "example/runtime:1", InitLanguages: []string{"python", "node", "php"}}}
	if enforce != nil {
		s.enforce = func(ns string) (string, error) {
			l, ok := enforce[ns]
			if !ok {
				return "", errors.New("forbidden")
			}
			return l, nil
		}
	}
	return s
}

// apply applies a patch of "add" operations as RFC 6902 has it: the
// parent of every path must exist, an array takes an index or "-".
func apply(t *testing.T, doc any, ops []patchOp) any {
	t.Helper()
	var add func(n any, path []string, v any) (any, error)
	add = func(n any, path []string, v any) (any, error) {
		key := strings.NewReplacer("~1", "/", "~0", "~").Replace(path[0])
		switch n := n.(type) {
		case map[string]any:
			if len(path) == 1 {
				n[key] = v
				return n, nil
			}
			child, ok := n[key]
			if !ok {
				return nil, fmt.Errorf("no member %q", key)
			}
			c, err := add(child, path[1:], v)
			n[key] = c
			return n, err
		case []any:
			if len(path) == 1 && key == "-" {
				return append(n, v), nil
			}
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i > len(n) || (i == len(n) && len(path) > 1) {
				return nil, fmt.Errorf("bad index %q", key)
			}
			if len(path) == 1 {
				return append(n[:i], append([]any{v}, n[i:]...)...), nil
			}
			c, err := add(n[i], path[1:], v)
			n[i] = c
			return n, err
		}
		return nil, fmt.Errorf("%q in a scalar", key)
	}
	for _, op := range ops {
		if op.Op != "add" {
			t.Fatalf("op %q: the patch uses add alone", op.Op)
		}
		raw, _ := json.Marshal(op.Value)
		var v any
		json.Unmarshal(raw, &v)
		var err error
		if doc, err = add(doc, strings.Split(op.Path, "/")[1:], v); err != nil {
			t.Fatalf("%s %s: %v", op.Op, op.Path, err)
		}
	}
	return doc
}

// run mutates podJSON as the pod of namespace "apps" and returns the
// patched pod, nil when the pod is admitted unchanged.
func run(t *testing.T, s *server, podJSON string) map[string]any {
	t.Helper()
	var p pod
	if err := json.Unmarshal([]byte(podJSON), &p); err != nil {
		t.Fatal(err)
	}
	ops, _ := s.mutate(&p, "apps")
	if ops == nil {
		return nil
	}
	var doc any
	json.Unmarshal([]byte(podJSON), &doc)
	return apply(t, doc, ops).(map[string]any)
}

func dig(n any, path ...any) any {
	for _, k := range path {
		switch k := k.(type) {
		case string:
			m, _ := n.(map[string]any)
			n = m[k]
		case int:
			l, _ := n.([]any)
			if k >= len(l) {
				return nil
			}
			n = l[k]
		}
	}
	return n
}

// env returns container i's environment after the patch, "<valueFrom>"
// for an entry that has one.
func env(doc map[string]any, i int) map[string]string {
	out := map[string]string{}
	l, _ := dig(doc, "spec", "containers", i, "env").([]any)
	for _, e := range l {
		m := e.(map[string]any)
		v, _ := m["value"].(string)
		if m["valueFrom"] != nil {
			v = "<valueFrom>"
		}
		out[m["name"].(string)] = v
	}
	return out
}

func mounts(doc map[string]any, i int) []any {
	l, _ := dig(doc, "spec", "containers", i, "volumeMounts").([]any)
	return l
}

func pod1(env string) string {
	return `{"metadata":{"name":"p"},"spec":{"containers":[{"name":"app","image":"example/app"` + env + `}]}}`
}

const (
	phpDir  = ":/run/shirudo-runtime/php/loader/conf.d"
	pyDir   = "/run/shirudo-runtime/python"
	nodeOpt = "--require=/run/shirudo-runtime/node/loader.js"
)

// What the webhook sets, per variable and volume mode. It sees neither
// the image's environment nor the node's files, so a variable the image
// may set is never added (M1), and one whose runtime stops on a missing
// file only where the file is certain (M2).
func TestMutateEnv(t *testing.T) {
	cases := []struct {
		name   string
		volume string
		env    string // the container's env member, "" for none
		want   map[string]string
	}{
		{"nothing in the pod spec: PHP's appending form alone", "csi", ``,
			map[string]string{"PHP_INI_SCAN_DIR": phpDir}},
		{"empty env list", "csi", `,"env":[]`,
			map[string]string{"PHP_INI_SCAN_DIR": phpDir}},
		{"PYTHONPATH of the pod is merged, ours first", "csi", `,"env":[{"name":"PYTHONPATH","value":"/app"}]`,
			map[string]string{"PYTHONPATH": pyDir + ":/app", "PHP_INI_SCAN_DIR": phpDir}},
		{"entry without a value, as the API server stores an empty one", "csi", `,"env":[{"name":"PYTHONPATH"}]`,
			map[string]string{"PYTHONPATH": pyDir, "PHP_INI_SCAN_DIR": phpDir}},
		{"empty value", "csi", `,"env":[{"name":"PYTHONPATH","value":""},{"name":"PHP_INI_SCAN_DIR","value":""}]`,
			map[string]string{"PYTHONPATH": pyDir, "PHP_INI_SCAN_DIR": phpDir}},
		{"valueFrom is left alone", "csi", `,"env":[{"name":"PYTHONPATH","valueFrom":{"configMapKeyRef":{"name":"x","key":"y"}}},{"name":"PHP_INI_SCAN_DIR","valueFrom":{"fieldRef":{"fieldPath":"metadata.name"}}}]`,
			nil},
		{"PHP_INI_SCAN_DIR of the pod is extended", "csi", `,"env":[{"name":"PHP_INI_SCAN_DIR","value":"/etc/php/conf.d"}]`,
			map[string]string{"PHP_INI_SCAN_DIR": "/etc/php/conf.d" + phpDir}},
		{"NODE_OPTIONS is not touched on a node's directory (csi)", "csi", `,"env":[{"name":"NODE_OPTIONS","value":"--max-old-space-size=512"}]`,
			map[string]string{"NODE_OPTIONS": "--max-old-space-size=512", "PHP_INI_SCAN_DIR": phpDir}},
		{"NODE_OPTIONS is not touched on a node's directory (hostPath)", "hostPath", `,"env":[{"name":"NODE_OPTIONS","value":"--max-old-space-size=512"}]`,
			map[string]string{"NODE_OPTIONS": "--max-old-space-size=512", "PHP_INI_SCAN_DIR": phpDir}},
		{"NODE_OPTIONS of the pod is merged with the bundle", "init", `,"env":[{"name":"NODE_OPTIONS","value":"--max-old-space-size=512"}]`,
			map[string]string{"NODE_OPTIONS": "--max-old-space-size=512 " + nodeOpt, "PHP_INI_SCAN_DIR": phpDir}},
		{"NODE_OPTIONS is never added, the image may set it", "init", ``,
			map[string]string{"PHP_INI_SCAN_DIR": phpDir}},
		{"already ours: nothing to do", "csi", `,"env":[{"name":"PHP_INI_SCAN_DIR","value":"` + phpDir + `"}],"volumeMounts":[{"name":"shirudo-runtime","mountPath":"/run/shirudo-runtime"}]`,
			nil},
		{"the last of two entries of a name is the one in force", "csi", `,"env":[{"name":"PYTHONPATH","value":"/a"},{"name":"PYTHONPATH","value":"/b"}]`,
			map[string]string{"PYTHONPATH": pyDir + ":/b", "PHP_INI_SCAN_DIR": phpDir}},
	}
	for _, tc := range cases {
		doc := run(t, newServer(tc.volume, map[string]string{"apps": ""}), pod1(tc.env))
		if tc.want == nil {
			if doc != nil {
				t.Errorf("%s: pod changed: %v", tc.name, doc)
			}
			continue
		}
		if doc == nil {
			t.Errorf("%s: pod unchanged", tc.name)
			continue
		}
		if got := env(doc, 0); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got  %v\n want %v", tc.name, got, tc.want)
		}
		if m := mounts(doc, 0); len(m) != 1 || dig(m[0], "mountPath") != inject.RuntimeDir || dig(m[0], "readOnly") != true {
			t.Errorf("%s: mounts %v", tc.name, m)
		}
		if a := dig(doc, "metadata", "annotations", inject.KeyInjected); a == nil || !strings.HasPrefix(a.(string), "app=") {
			t.Errorf("%s: annotation %v", tc.name, a)
		}
	}
}

// The bundle's languages bound what "init" sets.
func TestMutateInitLanguages(t *testing.T) {
	s := newServer("init", nil)
	s.cfg.InitLanguages = []string{"python"}
	podJSON := pod1(`,"env":[{"name":"PYTHONPATH","value":"/app"},{"name":"NODE_OPTIONS","value":"-x"}]`)
	doc := run(t, s, podJSON)
	if got, want := env(doc, 0), map[string]string{"PYTHONPATH": pyDir + ":/app", "NODE_OPTIONS": "-x"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
	s.cfg.InitLanguages = nil
	if doc := run(t, s, podJSON); doc != nil {
		t.Errorf("no language in the bundle, pod changed: %v", doc)
	}
}

// How the files reach the pod: "auto" never picks hostPath (M3).
func TestMutateVolume(t *testing.T) {
	csi := map[string]any{"driver": "runtime.shirudo.dev", "readOnly": true}
	hostPath := map[string]any{"path": "/run/shirudo-runtime", "type": "DirectoryOrCreate"}
	cases := []struct {
		name    string
		volume  string
		csi     bool
		init    bool
		enforce map[string]string
		kind    string // the volume source expected, "" for a pod left alone
		want    any
	}{
		{"auto with the driver", "auto", true, true, nil, "csi", csi},
		{"auto with the driver, namespace privileged", "auto", true, false, map[string]string{"apps": "privileged"}, "csi", csi},
		{"auto with a bundle alone", "auto", false, true, nil, "emptyDir", map[string]any{}},
		{"auto with neither", "auto", false, false, map[string]string{"apps": "privileged"}, "", nil},
		{"csi", "csi", true, false, nil, "csi", csi},
		{"init", "init", false, true, nil, "emptyDir", map[string]any{}},
		{"hostPath, namespace without a label", "hostPath", true, true, map[string]string{"apps": ""}, "hostPath", hostPath},
		{"hostPath, namespace privileged", "hostPath", false, false, map[string]string{"apps": "privileged"}, "hostPath", hostPath},
		{"hostPath, namespace baseline", "hostPath", true, true, map[string]string{"apps": "baseline"}, "", nil},
		{"hostPath, namespace restricted", "hostPath", true, true, map[string]string{"apps": "restricted"}, "", nil},
		{"hostPath, namespace unreadable", "hostPath", true, true, map[string]string{}, "", nil},
		{"hostPath, no cluster", "hostPath", true, true, nil, "", nil},
	}
	for _, tc := range cases {
		s := newServer(tc.volume, tc.enforce)
		if !tc.csi {
			s.cfg.CSIDriver = ""
		}
		if !tc.init {
			s.cfg.InitImage = ""
		}
		doc := run(t, s, pod1(``))
		if tc.kind == "" {
			if doc != nil {
				t.Errorf("%s: pod changed: %v", tc.name, doc)
			}
			continue
		}
		if doc == nil {
			t.Errorf("%s: pod unchanged", tc.name)
			continue
		}
		vols, _ := dig(doc, "spec", "volumes").([]any)
		if len(vols) != 1 || !reflect.DeepEqual(vols[0], map[string]any{"name": "shirudo-runtime", tc.kind: tc.want}) {
			t.Errorf("%s: volumes %v", tc.name, vols)
		}
		_, hasInit := dig(doc, "spec", "initContainers").([]any)
		if hasInit != (tc.kind == "emptyDir") {
			t.Errorf("%s: init container %v", tc.name, hasInit)
		}
		prop := dig(mounts(doc, 0)[0], "mountPropagation")
		if (prop == "HostToContainer") != (tc.kind == "hostPath") {
			t.Errorf("%s: mountPropagation %v", tc.name, prop)
		}
	}
}

func TestMutateHostPathDefaultLevel(t *testing.T) {
	s := newServer("hostPath", map[string]string{"apps": ""})
	s.cfg.DefaultPSALevel = "baseline"
	if doc := run(t, s, pod1(``)); doc != nil {
		t.Errorf("unlabelled namespace under a baseline default: %v", doc)
	}
}

// The init container runs before the pod's own, under the restricted
// standard, with no UID of its own (S13), and cannot fail.
func TestMutateInitContainer(t *testing.T) {
	doc := run(t, newServer("init", nil), `{"metadata":{"name":"p"},"spec":{
		"initContainers":[{"name":"first","image":"example/init"}],
		"containers":[{"name":"app","image":"example/app"}]}}`)
	ic := dig(doc, "spec", "initContainers", 0)
	if dig(ic, "name") != "shirudo-runtime" || dig(ic, "image") != "example/runtime:1" || dig(doc, "spec", "initContainers", 1, "name") != "first" {
		t.Fatalf("init containers %v", dig(doc, "spec", "initContainers"))
	}
	sc := dig(ic, "securityContext").(map[string]any)
	if _, set := sc["runAsUser"]; set || sc["runAsNonRoot"] != true || sc["allowPrivilegeEscalation"] != false {
		t.Errorf("securityContext %v", sc)
	}
	script := dig(ic, "command", 2).(string)
	if !strings.HasSuffix(script, "exit 0\n") || !strings.Contains(script, inject.NodeLoader) {
		t.Errorf("script %q", script)
	}
	// The pod's own init container is injected too, at its index before
	// ours goes in front.
	if got := dig(doc, "spec", "initContainers", 1, "env", 0, "name"); got != "PHP_INI_SCAN_DIR" {
		t.Errorf("first's env %v", dig(doc, "spec", "initContainers", 1))
	}
}

func TestMutateSkips(t *testing.T) {
	cases := []struct{ name, pod string }{
		{"opted out", `{"metadata":{"annotations":{"shirudo.dev/inject":"false"}},"spec":{"containers":[{"name":"a"}]}}`},
		{"excluded namespace", `{"metadata":{"namespace":"kube-system"},"spec":{"containers":[{"name":"a"}]}}`},
		{"host network", `{"spec":{"hostNetwork":true,"containers":[{"name":"a"}]}}`},
		{"privileged", `{"spec":{"containers":[{"name":"a","securityContext":{"privileged":true}}]}}`},
		{"Windows by spec.os", `{"spec":{"os":{"name":"windows"},"containers":[{"name":"a"}]}}`},
		{"Windows by node selector", `{"spec":{"nodeSelector":{"kubernetes.io/os":"windows"},"containers":[{"name":"a"}]}}`},
		{"only Node.js asked for", `{"metadata":{"annotations":{"shirudo.dev/languages":"node"}},"spec":{"containers":[{"name":"a"}]}}`},
	}
	for _, tc := range cases {
		if doc := run(t, newServer("csi", nil), tc.pod); doc != nil {
			t.Errorf("%s: pod changed: %v", tc.name, doc)
		}
	}
}

// Two containers, one excluded: one volume, the annotation names what
// was done, and a second call changes nothing.
func TestMutateTwice(t *testing.T) {
	const podJSON = `{"metadata":{"name":"p","annotations":{"shirudo.dev/exclude-containers":"side"}},
	 "spec":{"volumes":[{"name":"data","emptyDir":{}}],"containers":[
	  {"name":"app","image":"python:3.12","env":[{"name":"PYTHONPATH","value":"/app"}],"volumeMounts":[{"name":"data","mountPath":"/data"}]},
	  {"name":"side","image":"busybox"},
	  {"name":"web","image":"php:8.3"}]}}`
	s := newServer("csi", nil)
	doc := run(t, s, podJSON)
	if got := dig(doc, "metadata", "annotations", inject.KeyInjected); got != "app=python+php,web=php" {
		t.Errorf("annotation %v", got)
	}
	if v, _ := dig(doc, "spec", "volumes").([]any); len(v) != 2 {
		t.Errorf("volumes %v", v)
	}
	if len(mounts(doc, 0)) != 2 || len(mounts(doc, 1)) != 0 || len(mounts(doc, 2)) != 1 || len(env(doc, 1)) != 0 {
		t.Errorf("containers %v", dig(doc, "spec", "containers"))
	}
	again, _ := json.Marshal(doc)
	if doc := run(t, s, string(again)); doc != nil {
		t.Errorf("second call changed the pod")
	}
}

// A configuration that is broken or mistyped is an error, and the
// webhook then does not serve (S7).
func TestConfig(t *testing.T) {
	cases := []struct {
		json string
		ok   bool
	}{
		{`{}`, true},
		{`{"volume":"csi","csiDriver":"runtime.shirudo.dev"}`, true},
		{`{"volume":"init","initImage":"x","initLanguages":["python","node"]}`, true},
		{`{"volume":"hostPath","defaultPodSecurityLevel":"baseline"}`, true},
		{`{"volume":"csi"}`, false},
		{`{"volume":"init"}`, false},
		{`{"volume":"hostpath"}`, false},
		{`{"volume":""}`, false},
		{`{"mode":"optin"}`, false},
		{`{"initLanguages":["java"]}`, false},
		{`{"defaultPodSecurityLevel":"Privileged"}`, false},
		{`{"volume":"auto",}`, false},
		{`{"csiDrivr":"x"}`, false},
	}
	for _, tc := range cases {
		f := filepath.Join(t.TempDir(), "webhook.json")
		if err := os.WriteFile(f, []byte(tc.json), 0o644); err != nil {
			t.Fatal(err)
		}
		c := defaultConfig()
		if err := inject.ReadConfig(f, &c); (err == nil) != tc.ok {
			t.Errorf("%s: err %v, want ok=%v", tc.json, err, tc.ok)
		}
	}
}

// Without a mode in its file the webhook changes only pods that opt in:
// a PHP_INI_SCAN_DIR it adds replaces one the image sets (M1).
func TestDefaultModeOptIn(t *testing.T) {
	s := &server{cfg: defaultConfig()}
	s.cfg.CSIDriver = "runtime.shirudo.dev"
	if doc := run(t, s, pod1(``)); doc != nil {
		t.Errorf("pod without the annotation changed: %v", doc)
	}
	in := `{"metadata":{"name":"p","annotations":{"shirudo.dev/inject":"true"}},"spec":{"containers":[{"name":"app","image":"example/app"}]}}`
	doc := run(t, s, in)
	if got, want := env(doc, 0), map[string]string{"PHP_INI_SCAN_DIR": phpDir}; !reflect.DeepEqual(got, want) {
		t.Errorf("opted-in pod: got %v want %v", got, want)
	}
}
