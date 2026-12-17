// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import (
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// loaderCatalog is the e2e catalog with a loader for each language: by
// its kind (python-runtime, php-runtime, node-runtime), or only because
// a build requires it (java-runtime has no kind). Each binds to its
// interpreter, as the loaders of the registry do.
func loaderCatalog(t *testing.T) (*component.Inventory, *Catalog, *Records) {
	t.Helper()
	inv, c, recs := load(t)
	loader := func(name, kind, purl string) {
		c.Packages = append(c.Packages, Package{Name: name, Kind: kind, Versions: []Version{{Version: "1.0.0", Builds: []Build{{
			Name: "any", Tag: "1.0.0-any", Digest: "sha256:" + digest(name), Mode: Enforce,
			BindsTo: predicate.Predicate{PURL: component.MustPURL(purl)}}}}}})
	}
	loader("php-runtime", KindLoader, "pkg:generic/php")
	loader("node-runtime", KindLoader, "pkg:generic/node")
	loader("java-runtime", "", "pkg:generic/java")
	c.Packages = append(c.Packages, Package{Name: "log4shell", Kind: "cve", Mitigates: []string{"CVE-2021-44228"},
		Versions: []Version{{Version: "1.0.0", Builds: []Build{{Name: "java", Tag: "1.0.0-java", Digest: "sha256:" + digest("log4shell"),
			Mode: Enforce, Runtime: "java", Requires: "java-runtime",
			BindsTo: predicate.Predicate{PURL: component.MustPURL("pkg:maven/org.apache.logging.log4j/log4j-core")}}}}}})
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	inv.Containers["c1"] = component.Container{ID: "c1", Name: "web", Image: "wordpress:6"}
	inv.Components = []component.Located{
		located("c1", "in-use", "pyjwt", nil, "pkg:pypi/pyjwt@2.7.0"),
		located("c1", "loaded", "python3", nil, "pkg:generic/python@3.12.3"),
		located("c1", "loaded", "php-fpm", nil, "pkg:generic/php@8.3.14"),
		located("host", "loaded", "node", nil, "pkg:generic/node@22.11.0"),
		located("host", "loaded", "java", nil, "pkg:generic/java@21.0.5"),
	}
	return inv, c, recs
}

func digest(s string) string {
	b := []byte("0000000000000000000000000000000000000000000000000000000000000000")
	copy(b, []byte(s)[:min(len(s), 8)])
	for i := range b[:8] {
		b[i] = "0123456789abcdef"[b[i]%16]
	}
	return string(b)
}

// A loader is not matched for itself: with its interpreter running, it
// is neither hardening nor anything else of the report, and the patch
// that requires it still names it.
func TestLoaderIsNotMatched(t *testing.T) {
	inv, c, recs := loaderCatalog(t)
	r := Match(inv, c, recs)
	t.Log("\n" + r.Text())
	for _, l := range []string{"python-runtime", "php-runtime", "node-runtime", "java-runtime"} {
		if !c.Loader(c.Find(l)) {
			t.Errorf("%s is not taken for a loader", l)
		}
		for _, x := range append(append([]Result{}, r.Kernel...), r.Components...) {
			if x.Package == l {
				t.Errorf("the loader %s is matched for itself: %+v", l, x)
			}
		}
		for _, scope := range []string{"c1", "host"} {
			for _, id := range []string{"python", "php", "node", "java"} {
				if seen := r.Seen(l, scope, "pkg:generic/"+id); len(seen) > 0 {
					t.Errorf("the loader %s is seen for %s at %s: %+v", l, id, scope, seen)
				}
			}
		}
	}
	for _, p := range r.Applies.Packages {
		if c.Loader(c.Find(p)) {
			t.Errorf("applies lists the loader %s", p)
		}
	}
	for _, p := range []string{"cve-2024-14040", "exec-guard", "cve-2026-101917"} {
		if c.Loader(c.Find(p)) {
			t.Errorf("%s is taken for a loader", p)
		}
	}
	py := componentsOf(r, "cve-2026-101917", "c1")
	if len(py) != 1 || py[0].Needed != Yes || py[0].Build == nil || py[0].Build.Requires != "python-runtime" {
		t.Errorf("the patch that requires the loader: %+v", py)
	}
}
