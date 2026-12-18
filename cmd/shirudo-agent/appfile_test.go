// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/registry/registrytest"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

const (
	usersPath = "/srv/app/routes/users.py"
	usersHash = "5f0e1d9c8b7a69584736251403f2e1d0c9b8a79685746352413f2e1d0c9b8a7a"
	sudoCVE   = `{"id":"CVE-2026-200001","modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS",
"name":"sudo","purl":"pkg:deb/ubuntu/sudo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.9.15p5-3ubuntu5.1"}]}]}]}`
)

// appSBOM is an inventory of an Ubuntu 24.04 host with the BPF LSM,
// sudo installed, and an API in a container, its users.py of hash.
func appSBOM(hash string) string {
	prop := func(k, v string) string { return fmt.Sprintf(`{"name":%q,"value":%q}`, k, v) }
	return `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"bom-ref":"host","type":"device","name":"h",
"properties":[` + prop("shirudo:complete", "yes") + `,` + prop("shirudo:scopes-complete", "yes") + `]}},"components":[
{"type":"operating-system","name":"linux","version":"6.8.0-49-generic","purl":"pkg:deb/ubuntu/linux@6.8.0-49.49?distro=ubuntu-24.04",
 "pedigree":{"ancestors":[{"type":"operating-system","name":"linux","purl":"pkg:generic/linux@6.8.0-49?arch=x86_64&distro=ubuntu-24.04"}]},
 "properties":[` + prop("shirudo:scope", "host") + `,` + prop("shirudo:runtime", "loaded") + `,` +
		prop("shirudo:property:release", "6.8.0-49-generic") + `,` + prop("shirudo:property:bpf_lsm", "active") + `]},
{"type":"application","name":"sudo","version":"1.9.15p5-3ubuntu5","purl":"pkg:deb/ubuntu/sudo@1.9.15p5-3ubuntu5?distro=ubuntu-24.04",
 "properties":[` + prop("shirudo:scope", "host") + `,` + prop("shirudo:runtime", "installed") + `,` + prop("shirudo:ecosystem", "deb") + `]},
{"type":"container","name":"example/api:7","properties":[` + prop("shirudo:container-id", "abc123") + `,` + prop("shirudo:name", "api") + `,` +
		prop("shirudo:complete", "yes") + `]},
{"type":"file","name":"users.py","purl":"` + component.FilePURL(usersPath).String() + `",
 "properties":[` + prop("shirudo:scope", "abc123") + `,` + prop("shirudo:runtime", "in-use") + `,` + prop("shirudo:ecosystem", "app-file") + `,` +
		prop("shirudo:property:file_sha256", hash) + `]}]}`
}

// appShields: a kernel shield for a bug of sudo, the Python loader, and
// a patch of users.py bound to the file by content, enforce and audit;
// withdrawn, the patch's version has no builds.
func appShields(withdrawn string) *match.Catalog {
	bind := predicate.Predicate{PURL: component.FilePURL(usersPath), Properties: map[string][]string{component.FileSHA256: {usersHash}}}
	v := match.Version{Version: "1.0.0", Withdrawn: withdrawn, Builds: []match.Build{
		{Name: "app", Tag: "1.0.0-app", Mode: match.Enforce, Runtime: "python", Requires: "python-runtime", BindsTo: bind},
		{Name: "app-audit", Tag: "1.0.0-app-audit", Mode: match.Audit, Runtime: "python", Requires: "python-runtime", BindsTo: bind}}}
	if withdrawn != "" {
		v.Builds = []match.Build{}
	}
	return &match.Catalog{Packages: []match.Package{
		{Name: "cve-2026-200001", Kind: "cve", Mitigates: []string{"CVE-2026-200001"}, Versions: []match.Version{{
			Version: "1.0.0", Builds: []match.Build{{Name: "ubuntu-24.04-lsm", Tag: "1.0.0-ubuntu-24.04-lsm", Mode: match.Enforce,
				BindsTo: predicate.Predicate{PURL: component.MustPURL("pkg:generic/linux?distro=ubuntu-24.04&arch=x86_64"),
					Properties: map[string][]string{"bpf_lsm": {"active"}}}}}}}},
		{Name: "python-runtime", Kind: match.KindLoader, Versions: []match.Version{{Version: "1.3.0", Builds: []match.Build{{
			Name: "any", Tag: "1.3.0-any", Mode: match.Enforce, BindsTo: predicate.Predicate{PURL: component.MustPURL("pkg:generic/python")}}}}}},
		{Name: "app-users-sqli", Kind: "hardening", Versions: []match.Version{v}},
	}}
}

// A patch bound to an application file by content, from publish to
// unloaded: the inventory is asked to hash the file the build names; the
// tested hash loads it, in audit as the policy says; a new hash of the
// code takes it away and the tested one brings it back; a signed index
// that withdraws it unloads it, and its loader with it.
func TestFilePatchEndToEnd(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		os.Chmod(d, 0o755)
	}
	srv := registrytest.New(t, true)
	client := &registry.Client{UserAgent: "test"}
	ns := registry.Namespace{Host: srv.Host, Path: "conformal"}
	clock := time.Now().UTC().Truncate(time.Second)
	signer, pem, err := sig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(dir+"/keys.pem", pem, 0o644)
	publish := func(withdrawn string, gen int64) {
		t.Helper()
		if err := feed.Publish(context.Background(), client, ns, appShields(withdrawn), [][]byte{[]byte(sudoCVE)}, nil, signer,
			gen, clock, 30*24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	publish("", 1)
	o := newOptions("test")
	o.sbom, o.view, o.policy, o.state = dir+"/sbom.json", dir+"/registry.json", dir+"/policy.toml", dir+"/state.json"
	o.now = func() time.Time { return clock }
	o.prefetch = func(context.Context, string, string, string) error { return nil }
	pol := fmt.Sprintf("[auto]\ncve = \"on\"\nhardening = \"audit\"\n\n[registry]\nurl = \"oci://%s/conformal\"\nkeys = \"%s/keys.pem\"\n",
		srv.Host, dir)
	if err := os.WriteFile(o.policy, []byte(pol), 0o644); err != nil {
		t.Fatal(err)
	}
	hash := usersHash
	var scans [][]string
	o.scan = func(_ context.Context, args ...string) error {
		scans = append(scans, args)
		for i, a := range args {
			if a == "-o" {
				os.WriteFile(args[i+1], []byte(appSBOM(hash)), 0o600)
			}
		}
		return nil
	}
	sh, logs := &stub{}, &bytes.Buffer{}
	o.verbose = true // the journal says why
	r := newRunner(o, sh, log.New(logs, "", 0))
	r.seenDigest = func(context.Context) string { return "" }
	r.listContainers = func() string { return "abc123" }
	step := func(why string) {
		t.Helper()
		logs.Reset()
		clock = clock.Add(61 * time.Second)
		r.want(why, true)
		if _, err := r.step(context.Background()); err != nil {
			t.Fatalf("%s: %v\n%s", why, err, logs)
		}
	}
	installed := func() string {
		var out []string
		for _, i := range sh.installed {
			out = append(out, i.Name+":"+i.Version)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}

	step("start")
	const first = "app-users-sqli:1.0.0-app-audit cve-2026-200001:1.0.0-ubuntu-24.04-lsm python-runtime:1.3.0-any"
	if got := installed(); got != first {
		t.Fatalf("installed %q\n%s", got, logs)
	}
	if !slices.Contains(sh.calls, "install oci://"+srv.Host+"/conformal/app-users-sqli:1.0.0-app-audit") {
		t.Errorf("calls %v", sh.calls)
	}
	if !strings.Contains(logs.String(), "  CVE-2026-200001  install 1.0.0\n") ||
		!strings.Contains(logs.String(), "install 1.0.0-ubuntu-24.04-lsm: enforce\n") ||
		!strings.Contains(logs.String(), " needed for sudo 1.9.15p5-3ubuntu5 at host (") ||
		!strings.Contains(logs.String(), "applied as a kernel shield") {
		t.Errorf("the plan does not say why the kernel shield is there:\n%s", logs)
	}
	// The inventory was asked for the file the build binds to.
	files, _ := os.ReadFile(filepath.Join(dir, "files.txt"))
	if len(scans) == 0 || !slices.Contains(scans[0], "--files") || strings.TrimSpace(string(files)) != usersPath {
		t.Errorf("inventory %v, files %q", scans, files)
	}

	// The code changed: the file has a new hash, which no build binds.
	hash = strings.Repeat("2", 64)
	step("new hash")
	if got := installed(); strings.Contains(got, "app-users-sqli") || strings.Contains(got, "python-runtime") {
		t.Errorf("a patch of code that changed stays: %q\n%s", got, logs)
	}
	if !strings.Contains(logs.String(), "file_sha256 is 2222") {
		t.Errorf("the plan does not say why:\n%s", logs)
	}
	// The file is back as tested: the patch is loaded again.
	hash = usersHash
	step("tested hash")
	if got := installed(); got != first {
		t.Fatalf("again: %q\n%s", got, logs)
	}

	// The publisher withdraws the version: a signed index without the
	// build is knowledge, so it is unloaded, and the plan says why. The
	// registry is asked at once, as on SIGHUP.
	publish("superseded-by-fix", 2)
	r.force = true
	step("SIGHUP")
	if got := installed(); got != "cve-2026-200001:1.0.0-ubuntu-24.04-lsm" {
		t.Errorf("after the withdrawal: %q\n%s", got, logs)
	}
	if !strings.Contains(logs.String(), "withdrawn (superseded-by-fix)") {
		t.Errorf("the plan does not say why:\n%s", logs)
	}
}
