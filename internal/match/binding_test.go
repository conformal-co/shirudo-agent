// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import (
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

const sudoRecord = `{"id":"CVE-2026-200001","modified":"2026-12-01T00:00:00Z","affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS",
"name":"sudo","purl":"pkg:deb/ubuntu/sudo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.9.15p5-3ubuntu5.1"}]}]}]}`

const usersHash = "1111111111111111111111111111111111111111111111111111111111111111"

func sudoInventory(sudo string, hash string) *component.Inventory {
	inv := &component.Inventory{Host: map[string]string{}, Containers: map[string]component.Container{
		"abc123": {ID: "abc123", Image: "example/api:7", Name: "api"}},
		Scopes: map[string]component.Scope{component.HostScope: {Complete: true}, "abc123": {Complete: true}}, Listed: true,
		Kernel: component.Component{IDs: []component.PURL{
			component.MustPURL("pkg:deb/ubuntu/linux@6.8.0-49.49?distro=ubuntu-24.04"),
			component.MustPURL("pkg:generic/linux@6.8.0-49?distro=ubuntu-24.04&arch=x86_64")},
			Properties: map[string]string{"release": "6.8.0-49-generic", "bpf_lsm": "active"}}}
	inv.Components = append(inv.Components, component.Located{Component: component.Component{IDs: []component.PURL{
		component.MustPURL("pkg:deb/ubuntu/sudo@" + sudo + "?distro=ubuntu-24.04")}},
		Name: "sudo", Version: sudo, Ecosystem: "deb", Scope: component.HostScope, Runtime: "installed"})
	if hash != "" {
		inv.Components = append(inv.Components, component.Located{Component: component.Component{
			IDs:        []component.PURL{component.FilePURL("/srv/app/routes/users.py")},
			Properties: map[string]string{component.FileSHA256: hash}},
			Name: "users.py", Ecosystem: "app-file", Scope: "abc123", Runtime: "in-use", Location: "/srv/app/routes/users.py"})
	}
	return inv
}

func kernelShield(name string) Package {
	return Package{Name: name, Kind: "cve", Mitigates: []string{"CVE-2026-200001"},
		Versions: []Version{{Version: "1.0.0", Builds: []Build{{Name: "lsm", Tag: "1.0.0-lsm", Mode: Enforce,
			Digest: "sha256:" + strings.Repeat("a", 64),
			BindsTo: predicate.Predicate{PURL: component.MustPURL("pkg:generic/linux?distro=ubuntu-24.04&arch=x86_64"),
				Properties: map[string][]string{"bpf_lsm": {"active"}}}}}}}}
}

func filePatch() Package {
	return Package{Name: "app-users-sqli", Kind: "hardening",
		Versions: []Version{{Version: "1.0.0", Builds: []Build{{Name: "app", Tag: "1.0.0-app", Mode: Enforce, Runtime: "python",
			Digest: "sha256:" + strings.Repeat("b", 64),
			BindsTo: predicate.Predicate{PURL: component.FilePURL("/srv/app/routes/users.py"),
				Properties: map[string][]string{component.FileSHA256: {usersHash}}}}}}}}
}

func sudoRecords(t *testing.T) *Records {
	rec, err := predicate.ParseRecord([]byte(sudoRecord))
	if err != nil {
		t.Fatal(err)
	}
	return NewRecords([]*predicate.Record{rec})
}

// A kernel shield for a bug of sudo: needed is sudo's, from its
// package's record; usable is the kernel's, from the build. Nothing
// assumes the record and the build share an ecosystem.
func TestKernelShieldForAProgram(t *testing.T) {
	recs := sudoRecords(t)
	cat := &Catalog{Packages: []Package{kernelShield("cve-2026-200001")}}
	r := Match(sudoInventory("1.9.15p5-3ubuntu5", ""), cat, recs)
	if len(r.Kernel) != 1 {
		t.Fatalf("kernel results %+v", r.Kernel)
	}
	k := r.Kernel[0]
	if k.Needed != Yes || k.Build == nil || !k.Wanted() || !strings.HasPrefix(k.Via, "sudo 1.9.15p5-3ubuntu5 at host") {
		t.Fatalf("needed %s, via %q, build %v", k.Needed, k.Via, k.Build)
	}
	if !strings.HasPrefix(k.By, "needed for sudo 1.9.15p5-3ubuntu5 at host (CVE-2026-200001: pkg:deb/ubuntu/sudo") ||
		!strings.HasSuffix(k.By, "applied as a kernel shield") {
		t.Errorf("by %q", k.By)
	}
	if r.Applies.Count != 1 {
		t.Errorf("applies %+v", r.Applies)
	}
	// The fixed sudo: not needed, by sudo's record; knowledge to unload.
	r = Match(sudoInventory("1.9.15p5-3ubuntu5.1", ""), cat, recs)
	if k := r.Kernel[0]; k.Needed != No || k.PerCVE["CVE-2026-200001"] != No {
		t.Errorf("fixed sudo: %s %v", k.Needed, k.PerCVE)
	}
	// No record at all: unknown, which loads nothing and unloads nothing.
	r = Match(sudoInventory("1.9.15p5-3ubuntu5", ""), cat, NewRecords(nil))
	if k := r.Kernel[0]; k.Needed != Unknown || k.Wanted() {
		t.Errorf("no record: %s", k.Needed)
	}
}

// A patch of an application's own file binds to it by content: the
// hash it was tested on binds, any other does not, and no hash is not
// known.
func TestFileBinding(t *testing.T) {
	cat := &Catalog{Packages: []Package{filePatch()}}
	if err := cat.Check(); err != nil {
		t.Fatal(err)
	}
	r := Match(sudoInventory("1.9.15p5-3ubuntu5", usersHash), cat, NewRecords(nil))
	if len(r.Components) != 1 {
		t.Fatalf("components %+v", r.Components)
	}
	x := r.Components[0]
	if x.Build == nil || !x.Wanted() || x.Category != CatHardening || x.Scope != "abc123" || !x.Live() {
		t.Fatalf("the tested file: %+v", x)
	}
	if x.Target != "pkg:generic/users.py?path=%2Fsrv%2Fapp%2Froutes%2Fusers.py" {
		t.Errorf("target %s", x.Target)
	}
	// The code changed: a new hash binds to no build.
	r = Match(sudoInventory("1.9.15p5-3ubuntu5", strings.Repeat("2", 64)), cat, NewRecords(nil))
	seen := r.Seen("app-users-sqli", "abc123", x.Target)
	if len(r.Components) != 0 || len(seen) != 1 || seen[0].Build != nil || seen[0].BuildUnknown ||
		!strings.Contains(seen[0].NoBuild, "file_sha256 is 2222") {
		t.Errorf("a changed file: listed %d, seen %+v", len(r.Components), seen)
	}
	// The hash not known: not known, never usable.
	inv := sudoInventory("1.9.15p5-3ubuntu5", usersHash)
	delete(inv.Components[1].Properties, component.FileSHA256)
	r = Match(inv, cat, NewRecords(nil))
	seen = r.Seen("app-users-sqli", "abc123", x.Target)
	if len(seen) != 1 || seen[0].Build != nil || !seen[0].BuildUnknown {
		t.Errorf("no hash: %+v", seen)
	}
	// A build that binds by content to something that is no file is refused.
	bad := filePatch()
	bad.Versions[0].Builds[0].BindsTo.PURL = component.MustPURL("pkg:pypi/example-api")
	if err := (&Catalog{Packages: []Package{bad}}).Check(); err == nil {
		t.Errorf("a content binding without a path was taken")
	}
}

// A package of a kind the agent does not know is refused, not taken for
// a package of a kind it knows.
func TestUnknownKind(t *testing.T) {
	for _, kind := range []string{"private", "CVE", "hardening "} {
		p := filePatch()
		p.Kind = kind
		err := (&Catalog{Packages: []Package{kernelShield("cve-2026-200001"), p}}).Check()
		if err == nil || !strings.Contains(err.Error(), "package app-users-sqli: kind") {
			t.Errorf("kind %q: %v", kind, err)
		}
	}
	for _, kind := range kinds {
		p := filePatch()
		p.Kind = kind
		if err := (&Catalog{Packages: []Package{p}}).Check(); err != nil {
			t.Errorf("kind %q: %v", kind, err)
		}
	}
}
