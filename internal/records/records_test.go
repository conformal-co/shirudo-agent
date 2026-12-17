// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// tinyTracker is a Debian tracker without a word on any CVE.
const tinyTracker = `{"hello": {"TEMP-0000000-000000": {"releases": {}}}}`

// shared are the published records kept with the end-to-end fixtures.
const shared = "../../testdata/e2e/records"

var sharedIDs = map[string]bool{"CVE-2024-14040": true, "UBUNTU-CVE-2024-14040": true,
	"DEBIAN-CVE-2024-14040": true, "GHSA-2gx3-rcp4-g85q": true, "UBUNTU-CVE-2026-101917": true}

// files is a Fetcher that answers from the saved responses, and with
// 404 for what was not saved. over replaces the answer of a URL.
type files struct {
	t    *testing.T
	over map[string]answer
	gets []string
}

type answer struct {
	body   string
	status int
	err    error
}

func (f *files) read(paths ...string) ([]byte, int, error) {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err == nil {
			return b, 200, nil
		}
		if !os.IsNotExist(err) {
			f.t.Fatal(err)
		}
	}
	return []byte(`{"code":5,"message":"Vulnerability not found"}`), 404, nil
}

func (f *files) Get(_ context.Context, u string) ([]byte, int, error) {
	f.gets = append(f.gets, u)
	if a, ok := f.over[u]; ok {
		return []byte(a.body), a.status, a.err
	}
	if id, ok := strings.CutPrefix(u, osvVulns); ok {
		paths := []string{filepath.Join("testdata/osv/vulns", id+".json")}
		if sharedIDs[id] {
			paths = append(paths, filepath.Join(shared, id+".json"))
		}
		return f.read(paths...)
	}
	if rest, ok := strings.CutPrefix(u, vexBase); ok {
		return f.read(filepath.Join("testdata/redhat/vex", filepath.Base(rest)))
	}
	if u == DebianTracker {
		return f.read("testdata/debian/tracker.json")
	}
	if rest, ok := strings.CutPrefix(u, ubuntuVEXBase); ok {
		return f.read(filepath.Join("testdata/ubuntu/vex", filepath.Base(rest)))
	}
	f.t.Errorf("GET %s: not a source", u)
	return nil, 0, fmt.Errorf("not a source")
}

func (f *files) Post(_ context.Context, u string, body []byte) ([]byte, int, error) {
	if a, ok := f.over[u]; ok {
		return []byte(a.body), a.status, a.err
	}
	var q struct {
		Package   Advisory `json:"package"`
		PageToken string   `json:"page_token"`
	}
	if u != osvQuery || json.Unmarshal(body, &q) != nil || q.PageToken != "" {
		f.t.Errorf("POST %s %s: not a query", u, body)
		return nil, 0, fmt.Errorf("not a query")
	}
	name := strings.NewReplacer(":", "-", " ", "-").Replace(q.Package.Ecosystem) + "_" + q.Package.Name + ".json"
	b, status, err := f.read(filepath.Join("testdata/osv/query", name))
	if status == 404 {
		return []byte("{}"), 200, nil
	}
	return b, status, err
}

func build(t *testing.T, f Fetcher, spec string) []*Record {
	t.Helper()
	s, err := ParseSpec([]byte(spec))
	if err != nil {
		t.Fatal(err)
	}
	recs, err := Build(context.Background(), f, s, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

// lines are a record's entries, one each: purl, events, properties,
// source.
func lines(r *Record) []string {
	var out []string
	for _, a := range r.Affected {
		s := a.Package.PURL
		if len(a.Ranges) == 0 {
			s += " all"
		}
		for _, rg := range a.Ranges {
			for _, e := range rg.Events {
				switch {
				case e.Introduced != "":
					s += " introduced=" + e.Introduced
				case e.Fixed != "":
					s += " fixed=" + e.Fixed
				default:
					s += " last_affected=" + e.LastAffected
				}
			}
		}
		if a.EcosystemSpecific != nil {
			b, _ := json.Marshal(a.EcosystemSpecific.Properties)
			s += " " + string(b)
		}
		out = append(out, s+" ["+a.source()+"]")
	}
	return out
}

func has(t *testing.T, r *Record, want ...string) {
	t.Helper()
	got := lines(r)
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("%s: no entry %q", r.ID, w)
		}
	}
	if t.Failed() {
		t.Logf("entries:\n%s", strings.Join(got, "\n"))
	}
}

func hasNot(t *testing.T, r *Record, parts ...string) {
	t.Helper()
	for _, l := range lines(r) {
		for _, p := range parts {
			if strings.Contains(l, p) {
				t.Errorf("%s: entry %q", r.ID, l)
			}
		}
	}
}

const kernelSpec = `{"cves": [{"id": "CVE-2024-14040",
 "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}, {"ecosystem": "Rocky Linux:9", "name": "kernel"}],
 "redhat": {"components": ["kernel"]}}]}`

func TestKernel(t *testing.T) {
	r := build(t, &files{t: t}, kernelSpec)[0]
	has(t, r,
		"pkg:deb/ubuntu/linux?distro=ubuntu-24.04 introduced=0 fixed=6.8.0-151.151 [UBUNTU-CVE-2024-14040]",
		"pkg:deb/ubuntu/linux-hwe-6.14?distro=ubuntu-24.04 introduced=0 [UBUNTU-CVE-2024-14040]",
		"pkg:rpm/redhat/kernel?distro=rhel-9 all [REDHAT-CVE-2024-14040]",
		"pkg:rpm/redhat/kernel?distro=rhel-10 introduced=0 fixed=0 [REDHAT-CVE-2024-14040]",
	)
	// Releases the distro table does not support have no entry.
	hasNot(t, r, "Pro", "noble", "arch=", "kernel-rt", "rhel-6", "rhel-7", "rhel-8", "ubuntu-22.04", "debian-14",
		"almalinux", "rocky")
	debian := 0
	for _, l := range lines(r) {
		if strings.HasPrefix(l, "pkg:deb/debian/linux?distro=debian-12 introduced=0 fixed=") {
			debian++
		}
	}
	if debian != 1 {
		t.Errorf("%d entries of Debian 12's linux, want 1:\n%s", debian, strings.Join(lines(r), "\n"))
	}
	if r.SchemaVersion != "1.6.0" || r.ID != "CVE-2024-14040" || r.Summary != "net: nexthop: Increase weight to u16" {
		t.Errorf("head: %+v", r)
	}
	// The newest source is Red Hat's document, 2026-11-26T03:43:33+00:00.
	if r.Modified != "2026-11-26T03:43:33Z" {
		t.Errorf("modified %s", r.Modified)
	}
	if len(r.Aliases) != 0 {
		t.Errorf("aliases %v", r.Aliases)
	}
	var ids []string
	for _, s := range r.DatabaseSpecific.Sources {
		ids = append(ids, s.ID)
		if s.Modified == "" || !strings.HasPrefix(s.URL, "https://") {
			t.Errorf("source %+v", s)
		}
	}
	if got := strings.Join(ids, " "); got != "CVE-2024-14040 DEBIAN-CVE-2024-14040 REDHAT-CVE-2024-14040 UBUNTU-CVE-2024-14040" {
		t.Errorf("sources %s", got)
	}
}

// What the kernel record decides for hosts, through the agent's reader.
func TestKernelResolve(t *testing.T) {
	r := build(t, &files{t: t}, kernelSpec)[0]
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ids    []string
		needed bool
	}{
		{[]string{"pkg:deb/ubuntu/linux@6.8.0-149.149?distro=ubuntu-24.04"}, true},
		{[]string{"pkg:deb/ubuntu/linux@6.8.0-151.151?distro=ubuntu-24.04"}, false},
		{[]string{"pkg:deb/ubuntu/linux-hwe-6.14@6.14.0-37.37~24.04.1?distro=ubuntu-24.04"}, true},
		{[]string{"pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9.6", "pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9"}, true},
		{[]string{"pkg:rpm/almalinux/kernel@5.14.0-570.12.1.el9_6?distro=almalinux-9", "pkg:rpm/redhat/kernel@5.14.0-570.12.1.el9_6?distro=rhel-9"}, true},
		{[]string{"pkg:rpm/redhat/kernel@6.12.0-55.9.1.el10_0?distro=rhel-10"}, false},
	} {
		var comp component.Component
		for _, id := range c.ids {
			comp.IDs = append(comp.IDs, component.MustPURL(id))
		}
		res := predicate.Resolve(ps, comp)
		if !res.Named() || res.Holds() != c.needed {
			t.Errorf("%s: named %v, needed %v, want %v", c.ids[0], res.Named(), res.Holds(), c.needed)
		}
	}
}

func vexFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata/redhat/vex", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVEXFixed(t *testing.T) {
	as, err := ConvertVEX(vexFixture(t, "cve-2024-1086.json"), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &Record{Affected: as}
	got := strings.Join(lines(r), "\n")
	// The document has fixes in the streams of RHEL 7, 8, 9.0 and 9.2
	// too, which the distro table does not support, and kernel-rt of
	// RHEL 9.4 is built from the kernel source package.
	want := "pkg:rpm/redhat/kernel?distro=rhel-9 introduced=0 fixed=5.14.0-427.13.1.el9_4 [REDHAT-CVE-2024-1086]"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}

	as, err = ConvertVEX(vexFixture(t, "cve-2024-1086.json"), []string{"kernel-rt"})
	if err != nil || len(as) != 0 {
		t.Errorf("kernel-rt alone: %v %v", lines(&Record{Affected: as}), err)
	}
}

// vexDoc is a small VEX document: products by CPE, components by purl,
// and the product ids of each status as "product:component".
func vexDoc(products, comps map[string]string, status map[string][]string) []byte {
	type m = map[string]any
	var branches, rels []m
	for id, cpe := range products {
		branches = append(branches, m{"category": "product_name",
			"product": m{"product_id": id, "product_identification_helper": m{"cpe": cpe}}})
	}
	var inner []m
	for id, purl := range comps {
		inner = append(inner, m{"category": "product_version",
			"product": m{"product_id": id, "product_identification_helper": m{"purl": purl}}})
	}
	branches = append(branches, m{"category": "architecture", "branches": inner})
	for _, ids := range status {
		for _, id := range ids {
			p, c, _ := strings.Cut(id, ":")
			rels = append(rels, m{"category": "default_component_of", "full_product_name": m{"product_id": id},
				"product_reference": c, "relates_to_product_reference": p})
		}
	}
	b, _ := json.Marshal(m{
		"document":        m{"title": "t", "tracking": m{"current_release_date": "2026-01-02T03:04:05+00:00"}},
		"product_tree":    m{"branches": []m{{"category": "vendor", "branches": branches}}, "relationships": rels},
		"vulnerabilities": []m{{"cve": "CVE-2026-0001", "product_status": status}},
	})
	return b
}

func TestVEXRules(t *testing.T) {
	doc := vexDoc(
		map[string]string{
			"9":     "cpe:/o:redhat:enterprise_linux:9::baseos",
			"9app":  "cpe:/a:redhat:enterprise_linux:9::appstream",
			"9.6":   "cpe:/o:redhat:rhel_eus:9.6::baseos",
			"9.6s":  "cpe:/o:redhat:rhel_e4s:9.6::baseos",
			"9.4":   "cpe:/o:redhat:rhel_e4s:9.4::baseos",
			"10":    "cpe:/o:redhat:enterprise_linux:10.1",
			"10app": "cpe:/a:redhat:enterprise_linux:10.1::appstream",
			"10.0":  "cpe:/o:redhat:enterprise_linux_eus:10.0",
			"8":     "cpe:/o:redhat:enterprise_linux:8",
			"6":     "cpe:/o:redhat:rhel_els:6",
			"ocp":   "cpe:/a:redhat:openshift:4.16::el9",
			"other": "cpe:/a:example:enterprise_linux:9",
		},
		map[string]string{
			"k-611.src":  "pkg:rpm/redhat/kernel@5.14.0-611.5.1.el9_7?arch=src",
			"k-570.src":  "pkg:rpm/redhat/kernel@5.14.0-570.62.1.el9_6?arch=src",
			"k-570.x86":  "pkg:rpm/redhat/kernel@5.14.0-570.1.1.el9_6?arch=x86_64",
			"k-427.src":  "pkg:rpm/redhat/kernel@5.14.0-427.99.1.el9_4?arch=src",
			"k-570b.src": "pkg:rpm/redhat/kernel@5.14.0-570.70.1.el9_6?arch=src",
			"kpatch.src": "pkg:rpm/redhat/kpatch-patch-5_14_0-570_12_1@1-1.el9_6?arch=src",
			"ssl.src":    "pkg:rpm/redhat/openssl@3.2.2-6.el9_5.1?arch=src&epoch=1",
			"image":      "pkg:oci/ubi9@sha256:00?arch=amd64",
			"kernel.src": "pkg:rpm/redhat/kernel?arch=src",
			"kernel":     "pkg:rpm/redhat/kernel",
			"kernel-rt":  "pkg:rpm/redhat/kernel-rt",
			"core":       "pkg:rpm/redhat/kernel-core",
			"glibc":      "pkg:rpm/redhat/glibc",
			"bash.src":   "pkg:rpm/redhat/bash?arch=src",
		},
		map[string][]string{
			"fixed": {"9:k-611.src", "9app:k-570.src", "9:k-570.x86", "9.6s:k-570b.src", "9.6:k-570.src", "9.4:k-427.src",
				"9:kpatch.src", "9app:ssl.src", "9:image", "ocp:k-611.src", "other:k-611.src", "nowhere"},
			// kernel is fixed in 9: this does not undo it. Product 9
			// lists a source package, so its bare names are binaries;
			// product 10app lists none. RHEL 6, 8 and the 9.4 stream
			// are not in the distro table.
			"known_affected": {"9:kernel.src", "9:kernel", "9:core", "10:kernel.src", "10app:glibc",
				"8:kernel.src", "6:kernel.src"},
			"known_not_affected":  {"10.0:kernel.src", "10.0:core", "10:bash.src", "9.6:k-570.x86", "8:bash.src"},
			"under_investigation": {"10:kernel-rt", "9:bash.src"},
		})
	v, err := convertVEX(doc, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(lines(&Record{Affected: v.affected}), "\n")
	want := strings.Join([]string{
		// A product named by minor is an entry for the minor and counts
		// for the major release's.
		"pkg:rpm/redhat/bash?distro=rhel-10 introduced=0 fixed=0 [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/bash?distro=rhel-10.1 introduced=0 fixed=0 [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/glibc?distro=rhel-10 all [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/glibc?distro=rhel-10.1 all [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/kernel?distro=rhel-10 all [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/kernel?distro=rhel-10.0 introduced=0 fixed=0 [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/kernel?distro=rhel-10.1 all [REDHAT-CVE-2026-0001]",
		// RHEL 9 lists a fix in 9.6 and one in 9.7: each minor has its
		// own, the release has the later one. The first fixed build of
		// 9.6 is its fix, whichever stream it was shipped in.
		"pkg:rpm/redhat/kernel?distro=rhel-9 introduced=0 fixed=5.14.0-611.5.1.el9_7 [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/kernel?distro=rhel-9.6 introduced=0 fixed=5.14.0-570.62.1.el9_6 [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/kernel?distro=rhel-9.7 introduced=0 fixed=5.14.0-611.5.1.el9_7 [REDHAT-CVE-2026-0001]",
		"pkg:rpm/redhat/openssl?distro=rhel-9 introduced=0 fixed=1:3.2.2-6.el9_5.1 [REDHAT-CVE-2026-0001]",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if g := strings.Join(v.investigating, " "); g != "pkg:rpm/redhat/bash?distro=rhel-9 pkg:rpm/redhat/kernel-rt?distro=rhel-10 pkg:rpm/redhat/kernel-rt?distro=rhel-10.1" {
		t.Errorf("under investigation: %s", g)
	}
	if v.cve != "CVE-2026-0001" || v.title != "t" || v.modified != "2026-01-02T03:04:05+00:00" {
		t.Errorf("head: %+v", v)
	}
}

func TestVEXMalformed(t *testing.T) {
	for _, doc := range []string{"", "[]", `{"vulnerabilities": []}`, `{"document": 1}`, `{"product_tree": {"branches": {}}}`} {
		if _, err := ConvertVEX([]byte(doc), nil); err == nil {
			t.Errorf("%q: no error", doc)
		}
	}
	// A document that names nothing known converts to nothing.
	as, err := ConvertVEX([]byte(`{"vulnerabilities": [{"cve": "CVE-2026-0001", "product_status": {"fixed": ["a:b"]}}]}`), nil)
	if err != nil || len(as) != 0 {
		t.Errorf("%v %v", as, err)
	}
}

func FuzzConvertVEX(f *testing.F) {
	f.Add(vexFixture(f, "cve-2024-14040.json"))
	f.Add(vexFixture(f, "cve-2024-1086.json"))
	f.Add(vexFixture(f, "cve-2024-7347.json"))
	f.Add(vexFixture(f, "cve-2025-39702.json"))
	f.Add(vexDoc(map[string]string{"9": "cpe:/o:redhat:enterprise_linux:9"},
		map[string]string{"k.src": "pkg:rpm/redhat/kernel@1-1?arch=src", "kernel": "pkg:rpm/redhat/kernel"},
		map[string][]string{"fixed": {"9:k.src"}, "known_affected": {"9:kernel"}}))
	f.Add([]byte(`{"vulnerabilities":[{}]}`))
	f.Fuzz(func(t *testing.T, doc []byte) {
		as, err := ConvertVEX(doc, nil)
		if err != nil {
			return
		}
		r := &Record{SchemaVersion: SchemaVersion, ID: "CVE-2026-0001", Affected: as}
		ps, err := r.Predicates()
		if err != nil {
			t.Fatal(err)
		}
		if len(ps) != len(as) {
			t.Fatalf("%d entries read back as %d predicates", len(as), len(ps))
		}
		for _, p := range ps {
			if p.PURL.Type != "rpm" || p.PURL.Namespace != "redhat" || !strings.HasPrefix(p.PURL.Qualifiers["distro"], "rhel-") {
				t.Fatalf("entry for %s", p.PURL)
			}
		}
	})
}

func TestVEXWithFixesBuild(t *testing.T) {
	f := &files{t: t}
	r := build(t, f, `{"cves": [{"id": "CVE-2024-1086",
	 "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}, {"ecosystem": "Rocky Linux:9", "name": "kernel"}],
	 "redhat": {"components": ["kernel"]}}]}`)[0]
	has(t, r,
		"pkg:rpm/redhat/kernel?distro=rhel-9 introduced=0 fixed=5.14.0-427.13.1.el9_4 [REDHAT-CVE-2024-1086]",
		// AlmaLinux's advisory names binary packages; "kernel" is one.
		"pkg:rpm/almalinux/kernel?distro=almalinux-9 introduced=0 fixed=5.14.0-427.13.1.el9_4 [ALSA-2024:2394]",
		"pkg:rpm/almalinux/kernel-core?distro=almalinux-9 introduced=0 fixed=5.14.0-427.13.1.el9_4 [ALSA-2024:2394]",
		"pkg:rpm/almalinux/bpftool?distro=almalinux-9 introduced=0 fixed=7.3.0-427.13.1.el9_4 [ALSA-2024:2394]",
		"pkg:deb/debian/linux?distro=debian-12 introduced=0 fixed=6.1.76-1 [DEBIAN-CVE-2024-1086]",
	)
	// ALSA-2024:3619 and Rocky's advisories do not name the CVE.
	hasNot(t, r, "ALSA-2024:3619", "rocky", "427.20.1", "rhel-9.2", "rhel-8", "debian-14")
	var alma Source
	for _, s := range r.DatabaseSpecific.Sources {
		if s.ID == "ALSA-2024:2394" {
			alma = s
		}
	}
	if alma.URL != "https://api.osv.dev/v1/vulns/ALSA-2024:2394" || alma.Modified != "2026-10-29T11:42:21Z" {
		t.Errorf("source %+v", alma)
	}
	// The CVE's and Ubuntu's records are not saved: 404, and the rest stands.
	if !slices.Contains(f.gets, osvVulns+"UBUNTU-CVE-2024-1086") {
		t.Errorf("fetched %v", f.gets)
	}
	if r.Summary != "kernel: nf_tables: use-after-free vulnerability in the nft_verdict_init() function" {
		t.Errorf("summary %q", r.Summary)
	}
}

func TestRocky(t *testing.T) {
	r := build(t, &files{t: t}, `{"cves": [{"id": "CVE-2024-26735",
	 "advisories": [{"ecosystem": "Rocky Linux:9", "name": "kernel"}, {"ecosystem": "Rocky Linux:9", "name": "kernel"}]}]}`)[0]
	got := strings.Join(lines(r), "\n")
	// Rocky names the source package and writes the epoch.
	if want := "pkg:rpm/rocky/kernel?distro=rocky-9 introduced=0 fixed=0:5.14.0-427.20.1.el9_4 [RLSA-2024:3619]"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	ps, err := r.Predicates()
	if err != nil {
		t.Fatal(err)
	}
	host := component.Component{IDs: []component.PURL{
		component.MustPURL("pkg:rpm/rocky/kernel@5.14.0-427.18.1.el9_4?distro=rocky-9")}}
	if !predicate.Resolve(ps, host).Holds() {
		t.Error("a kernel before the fix is not matched")
	}
	host.IDs[0].Version = "5.14.0-427.20.1.el9_4"
	if predicate.Resolve(ps, host).Holds() {
		t.Error("the fixed kernel is matched")
	}
}

func TestPyPI(t *testing.T) {
	f := &files{t: t}
	r := build(t, f, `{"cves": [{"id": "CVE-2026-101917"}]}`)[0]
	has(t, r,
		"pkg:pypi/pyjwt introduced=0 fixed=2.14.0 [GHSA-2gx3-rcp4-g85q]",
		"pkg:deb/ubuntu/pyjwt?distro=ubuntu-24.04 introduced=0 fixed=2.7.0-1ubuntu0.4 [UBUNTU-CVE-2026-101917]",
	)
	hasNot(t, r, "noble", "arch=")
	if got := strings.Join(r.Aliases, " "); got != "GHSA-2gx3-rcp4-g85q PYSEC-2026-4140" {
		t.Errorf("aliases %s", got)
	}
	n := 0
	for _, l := range lines(r) {
		if strings.HasPrefix(l, "pkg:pypi/pyjwt ") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d entries for pkg:pypi/pyjwt, want GHSA's and PYSEC's as one:\n%s", n, strings.Join(lines(r), "\n"))
	}
	for _, id := range []string{"GHSA-2gx3-rcp4-g85q", "PYSEC-2026-4140"} {
		if !slices.Contains(f.gets, osvVulns+id) {
			t.Errorf("%s was not read", id)
		}
	}
	for _, u := range f.gets {
		if strings.Contains(u, "SUSE") {
			t.Errorf("read %s", u)
		}
	}
}

const handSpec = `{"cves": [{"id": "CVE-2022-21661", "summary": "WordPress: SQL injection through WP_Query",
 "modified": "2026-11-29T01:00:00+01:00",
 "affected": [
  {"package": {"purl": "pkg:generic/WordPress"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.8.3"}]}],
   "ecosystem_specific": {"properties": {"module.x": ["loaded", "builtin"]}},
   "database_specific": {"urls": ["https://example.org/advisory"]}},
  {"package": {"purl": "pkg:generic/wordpress"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.8.3"}]}],
   "ecosystem_specific": {"properties": {"module.x": ["loaded", "builtin"]}},
   "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}},
  {"package": {"purl": "pkg:generic/nginx"}, "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}}]}]}`

func TestHandWritten(t *testing.T) {
	r := build(t, &files{t: t}, handSpec)[0]
	got := strings.Join(lines(r), "\n")
	want := "pkg:generic/nginx all [shirudo]\n" +
		`pkg:generic/wordpress introduced=0 fixed=5.8.3 {"module.x":["loaded","builtin"]} [shirudo]`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if r.Modified != "2026-11-29T00:00:00Z" || r.Summary != "WordPress: SQL injection through WP_Query" || r.DatabaseSpecific != nil {
		t.Errorf("head: %+v", r)
	}
}

// allSpec is every kind of source in one build.
const allSpec = `{"cves": [
 {"id": "CVE-2024-14040", "redhat": {"components": ["kernel"]},
  "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}]},
 {"id": "CVE-2024-1086", "redhat": {},
  "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}]},
 {"id": "CVE-2026-101917"},
 {"id": "CVE-2024-26735", "advisories": [{"ecosystem": "Rocky Linux:9", "name": "kernel"}]},
 {"id": "CVE-2022-21661", "modified": "2026-11-29T00:00:00Z", "affected": [
  {"package": {"purl": "pkg:generic/wordpress"},
   "ranges": [{"events": [{"introduced": "0"}, {"fixed": "5.8.3"}]}], "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}},
  {"package": {"purl": "pkg:generic/nginx"},
   "ranges": [{"events": [{"introduced": "1.5.13"}, {"fixed": "1.26.2"}, {"introduced": "1.27.0"}, {"last_affected": "1.27.0"}]}],
   "ecosystem_specific": {"properties": {"symtab": ["yes"]}}, "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}}]}]}`

func TestDeterministic(t *testing.T) {
	var dirs [2]string
	for i := range dirs {
		dirs[i] = t.TempDir()
		if err := Write(dirs[i], build(t, &files{t: t}, allSpec)); err != nil {
			t.Fatal(err)
		}
	}
	names, err := os.ReadDir(dirs[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 5 {
		t.Fatalf("%d files, want 5", len(names))
	}
	for _, n := range names {
		a, _ := os.ReadFile(filepath.Join(dirs[0], n.Name()))
		b, err := os.ReadFile(filepath.Join(dirs[1], n.Name()))
		if err != nil || !bytes.Equal(a, b) {
			t.Errorf("%s differs between two builds (%v)", n.Name(), err)
		}
		if !bytes.HasPrefix(a, []byte("{\n \"schema_version\": \"1.6.0\",\n \"id\": \"")) || !bytes.HasSuffix(a, []byte("\n}\n")) {
			t.Errorf("%s: not indented by one space with a trailing newline", n.Name())
		}
		var r Record
		dec := json.NewDecoder(bytes.NewReader(a))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil || r.ID+".json" != n.Name() {
			t.Errorf("%s: %v", n.Name(), err)
		}
		for i := 1; i < len(r.Affected); i++ {
			if r.Affected[i-1].Package.PURL > r.Affected[i].Package.PURL {
				t.Errorf("%s: %s before %s", n.Name(), r.Affected[i-1].Package.PURL, r.Affected[i].Package.PURL)
			}
		}
	}
	// Writing again replaces the files and leaves nothing else behind.
	if err := Write(dirs[0], build(t, &files{t: t}, allSpec)); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadDir(dirs[0]); len(again) != 5 {
		t.Errorf("%d files after a second write", len(again))
	}
	if err := Write(dirs[0], []*Record{{ID: "../x"}}); err == nil {
		t.Error("a record with a path for an id was written")
	}
}

// Every entry written is read back by the agent's reader as the
// predicate it was meant to be.
func TestRoundTrip(t *testing.T) {
	for _, r := range build(t, &files{t: t}, allSpec) {
		ps, err := r.Predicates()
		if err != nil {
			t.Fatal(err)
		}
		if len(ps) != len(r.Affected) {
			t.Errorf("%s: %d entries read back as %d predicates", r.ID, len(r.Affected), len(ps))
			continue
		}
		for i, a := range r.Affected {
			want := predicate.Predicate{PURL: component.MustPURL(a.Package.PURL)}
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					switch {
					case e.Introduced != "":
						want.Ranges = append(want.Ranges, predicate.Range{Introduced: e.Introduced})
					default:
						last := &want.Ranges[len(want.Ranges)-1]
						last.Fixed, last.LastAffected = e.Fixed, e.LastAffected
					}
				}
			}
			if a.EcosystemSpecific != nil {
				want.Properties = a.EcosystemSpecific.Properties
			}
			g, _ := json.Marshal(ps[i])
			w, _ := json.Marshal(want)
			if !bytes.Equal(g, w) {
				t.Errorf("%s: entry %d read back as %s, want %s", r.ID, i, g, w)
			}
			if ps[i].PURL.String() != a.Package.PURL {
				t.Errorf("%s: purl %s is not in the form it is read as, %s", r.ID, a.Package.PURL, ps[i].PURL)
			}
		}
	}
	// The three kinds of statement, as matching takes them.
	r := &Record{SchemaVersion: SchemaVersion, ID: "CVE-2026-0001", Affected: []Affected{
		entry(component.MustPURL("pkg:rpm/redhat/a?distro=rhel-9"), "x", nil),
		entry(component.MustPURL("pkg:rpm/redhat/b?distro=rhel-9"), "x", events(Event{Introduced: "0"}, Event{Fixed: "0"})),
		entry(component.MustPURL("pkg:rpm/redhat/c?distro=rhel-9"), "x", events(Event{Introduced: "0"})),
	}}
	ps, err := r.Predicates()
	if err != nil || len(ps) != 3 {
		t.Fatalf("%v %v", ps, err)
	}
	for name, needed := range map[string]bool{"a": true, "b": false, "c": true} {
		id := component.MustPURL("pkg:rpm/redhat/" + name + "@1.0-1.el9?distro=rhel-9")
		res := predicate.Resolve(ps, component.Component{IDs: []component.PURL{id}})
		if !res.Named() || res.Holds() != needed {
			t.Errorf("%s: named %v, needed %v, want %v", name, res.Named(), res.Holds(), needed)
		}
	}
}

func TestSourceErrors(t *testing.T) {
	vexURL := VEXURL("CVE-2024-14040")
	ubuntu := osvVulns + "UBUNTU-CVE-2024-14040"
	for _, c := range []struct {
		name string
		url  string
		a    answer
		want string
	}{
		{"network", ubuntu, answer{err: errors.New("connection refused")}, "connection refused"},
		{"status", ubuntu, answer{body: "busy", status: 503}, "status 503"},
		{"json", ubuntu, answer{body: `{"id": "UBUNTU-CVE-2024-14040", "affected": 7}`, status: 200}, "not an OSV record"},
		{"other record", ubuntu, answer{body: `{"id": "UBUNTU-CVE-2024-0001"}`, status: 200}, "UBUNTU-CVE-2024-0001"},
		{"vex json", vexURL, answer{body: `{"document":`, status: 200}, "VEX document"},
		{"vex of another", vexURL, answer{body: `{"vulnerabilities": [{"cve": "CVE-2024-0001"}]}`, status: 200}, "CVE-2024-0001"},
		{"vex status", vexURL, answer{status: 403}, "status 403"},
		{"query", osvQuery, answer{body: `{"vulns": [{"id": 3}]}`, status: 200}, "AlmaLinux:9 kernel"},
		{"query status", osvQuery, answer{body: `{"code": 3}`, status: 400}, "status 400"},
	} {
		s, err := ParseSpec([]byte(kernelSpec + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		f := &files{t: t, over: map[string]answer{c.url: c.a}}
		recs, err := Build(context.Background(), f, s, nil)
		if err == nil || recs != nil {
			t.Errorf("%s: built", c.name)
			continue
		}
		for _, part := range []string{"CVE-2024-14040: ", c.url, c.want} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("%s: error %q does not say %q", c.name, err, part)
			}
		}
	}
}

// notThere answers every GET with 404 and every query with no advisory;
// the Debian tracker, which is always there, has no issue.
type notThere struct{}

func (notThere) Get(_ context.Context, u string) ([]byte, int, error) {
	if u == DebianTracker {
		return []byte(tinyTracker), 200, nil
	}
	return nil, 404, nil
}
func (notThere) Post(context.Context, string, []byte) ([]byte, int, error) {
	return []byte(`{}`), 200, nil
}

// A source the list names that is not there, or has nothing about the
// CVE, fails the record: one written by hand, or the sources that are
// left, do not stand in for it.
func TestNamedSourceMissing(t *testing.T) {
	hand := `"modified": "2026-11-29T00:00:00Z", "affected": [{"package": {"purl": "pkg:generic/x"},
	 "ranges": [{"events": [{"introduced": "0"}]}], "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}}]`
	for _, c := range []struct {
		name, spec string
		f          Fetcher
		want       string
	}{
		{"every feed 404", `{"id": "CVE-2024-1086", "redhat": {"components": ["kernel"]},
		  "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}], ` + hand + `}`, notThere{}, "AlmaLinux:9 kernel: no advisory at all"},
		{"no VEX document", `{"id": "CVE-2024-1086", "redhat": {"components": ["kernel"]}, ` + hand + `}`, notThere{},
			VEXURL("CVE-2024-1086") + ": not found"},
		{"no listed record", `{"id": "CVE-2024-1086", "osv": ["GHSA-aaaa-bbbb-cccc"], ` + hand + `}`, notThere{},
			osvVulns + "GHSA-aaaa-bbbb-cccc: not found"},
		{"a listed record without an entry", `{"id": "CVE-2024-1086", "osv": ["GHSA-aaaa-bbbb-cccc"], ` + hand + `}`,
			&files{t: t, over: map[string]answer{osvVulns + "GHSA-aaaa-bbbb-cccc": {
				body: `{"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2024-1086"]}`, status: 200}}},
			"GHSA-aaaa-bbbb-cccc: no entry"},
		{"a VEX document without the package", `{"id": "CVE-2024-1086", "redhat": {"components": ["glibc"]}, ` + hand + `}`,
			&files{t: t}, "nothing about glibc"},
		{"a VEX document without CPEs", `{"id": "CVE-2026-0001", "redhat": {}, ` + hand + `}`,
			&files{t: t, over: map[string]answer{VEXURL("CVE-2026-0001"): {status: 200, body: string(vexDoc(nil,
				map[string]string{"k.src": "pkg:rpm/redhat/kernel@1-1.el9_6?arch=src"}, map[string][]string{"fixed": {"9:k.src"}}))}}},
			"no product of the document has a CPE"},
	} {
		s, err := ParseSpec([]byte(`{"cves": [` + c.spec + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		recs, err := Build(context.Background(), c.f, s, nil)
		if err == nil || len(recs) != 0 {
			t.Errorf("%s: built %d records, error %v", c.name, len(recs), err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not say %q", c.name, err, c.want)
		}
	}
	// A package whose advisories do not name the CVE yet is no error: the
	// distribution has not published one.
	r := build(t, &files{t: t}, `{"cves": [{"id": "CVE-2024-14040", "redhat": {"components": ["kernel"]},
	 "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}]}]}`)[0]
	hasNot(t, r, "almalinux")
}

func TestKeepGoing(t *testing.T) {
	s, err := ParseSpec([]byte(allSpec))
	if err != nil {
		t.Fatal(err)
	}
	f := &files{t: t, over: map[string]answer{VEXURL("CVE-2024-1086"): {body: "<html>", status: 200}}}
	var logged []string
	b := &Builder{Fetcher: f, KeepGoing: true, Log: func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	}}
	recs, err := b.Build(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), VEXURL("CVE-2024-1086")) {
		t.Errorf("error %v", err)
	}
	if len(recs) != 4 {
		t.Errorf("%d records, want the other 4", len(recs))
	}
	for _, r := range recs {
		if r.ID == "CVE-2024-1086" {
			t.Error("the failed CVE has a record")
		}
	}
	if !strings.Contains(strings.Join(logged, "\n"), "left out") {
		t.Errorf("log:\n%s", strings.Join(logged, "\n"))
	}
}

func TestNotFound(t *testing.T) {
	// Nothing is published about the CVE: no record of nothing.
	s, _ := ParseSpec([]byte(`{"cves": [{"id": "CVE-2099-0001"}]}`))
	var logged []string
	_, err := Build(context.Background(), &files{t: t}, s, func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	})
	if err == nil || !strings.Contains(err.Error(), "CVE-2099-0001: no source") {
		t.Errorf("error %v", err)
	}
	all := strings.Join(logged, "\n")
	for _, u := range []string{osvVulns + "CVE-2099-0001", osvVulns + "UBUNTU-CVE-2099-0001",
		osvVulns + "DEBIAN-CVE-2099-0001"} {
		if !strings.Contains(all, u+": not found") {
			t.Errorf("log does not say %s was not found:\n%s", u, all)
		}
	}
	if VEXURL("CVE-2099-0001") != "https://security.access.redhat.com/data/csaf/v2/vex/2099/cve-2099-0001.json" {
		t.Error(VEXURL("CVE-2099-0001"))
	}
}

// pages is a Fetcher whose query answers come in pages, and whose
// records link to others.
type pages struct {
	t      *testing.T
	tokens []string
	gets   []string
}

func (p *pages) Get(_ context.Context, u string) ([]byte, int, error) {
	p.gets = append(p.gets, u)
	switch strings.TrimPrefix(u, osvVulns) {
	case "CVE-2026-0002":
		return []byte(`{"id": "CVE-2026-0002", "modified": "2026-01-01T00:00:00Z", "aliases": ["GHSA-aaaa-bbbb-cccc"],
		 "related": ["GHSA-dddd-eeee-ffff", "MAL-2026-1", "SUSE-SU-2026:1-1", "GO-2026-0001", "GHSA-../x"]}`), 200, nil
	case "GHSA-aaaa-bbbb-cccc":
		return []byte(`{"id": "GHSA-aaaa-bbbb-cccc", "modified": "2026-01-02T00:00:00Z", "aliases": ["CVE-2026-0002"],
		 "related": ["GHSA-gggg-hhhh-iiii"], "summary": "from GHSA",
		 "affected": [{"package": {"ecosystem": "npm", "name": "@scope/pkg"},
		  "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}]},
		  {"package": {"ecosystem": "Maven", "name": "org.example:lib"},
		  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.4"}]}]}]}`), 200, nil
	case "GHSA-dddd-eeee-ffff":
		return []byte(`{"id": "GHSA-dddd-eeee-ffff", "modified": "2026-06-01T00:00:00Z", "aliases": ["CVE-2026-9999"],
		 "affected": [{"package": {"ecosystem": "PyPI", "name": "other"},
		  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}`), 200, nil
	}
	if u == DebianTracker {
		return []byte(tinyTracker), 200, nil
	}
	return nil, 404, nil
}

func (p *pages) Post(_ context.Context, u string, body []byte) ([]byte, int, error) {
	var q struct {
		PageToken string `json:"page_token"`
	}
	if err := json.Unmarshal(body, &q); err != nil {
		p.t.Fatal(err)
	}
	p.tokens = append(p.tokens, q.PageToken)
	adv := func(id, cve, fixed string) string {
		return `{"id": "` + id + `", "modified": "2026-03-01T00:00:00Z", "upstream": ["` + cve + `"],
		 "affected": [{"package": {"ecosystem": "AlmaLinux:9", "name": "kernel"},
		 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "` + fixed + `"}]}]}]}`
	}
	switch q.PageToken {
	case "":
		return []byte(`{"vulns": [` + adv("ALSA-2026:0001", "CVE-2026-0001", "1-1.el9") + `], "next_page_token": "two"}`), 200, nil
	case "two":
		return []byte(`{"vulns": [` + adv("ALSA-2026:0002", "CVE-2026-0002", "2-1.el9") + `], "next_page_token": "three"}`), 200, nil
	}
	return []byte(`{"vulns": [` + adv("ALSA-2026:0003", "CVE-2026-0003", "3-1.el9") + `]}`), 200, nil
}

func TestPagesAndLinks(t *testing.T) {
	p := &pages{t: t}
	r := build(t, p, `{"cves": [{"id": "CVE-2026-0002", "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}]}]}`)[0]
	got := strings.Join(lines(r), "\n")
	want := strings.Join([]string{
		"pkg:maven/org.example/lib introduced=0 last_affected=1.4 [GHSA-aaaa-bbbb-cccc]",
		"pkg:npm/%40scope/pkg introduced=1.0.0 fixed=1.2.3 [GHSA-aaaa-bbbb-cccc]",
		"pkg:rpm/almalinux/kernel?distro=almalinux-9 introduced=0 fixed=2-1.el9 [ALSA-2026:0002]",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if strings.Join(p.tokens, ",") != ",two,three" {
		t.Errorf("page tokens %q", p.tokens)
	}
	// One level of links, language advisories only; a linked record
	// about another CVE is read and left out.
	var ids []string
	for _, u := range p.gets {
		ids = append(ids, strings.TrimPrefix(u, osvVulns))
	}
	if g := strings.Join(ids, " "); g != "CVE-2026-0002 UBUNTU-CVE-2026-0002 DEBIAN-CVE-2026-0002 GHSA-aaaa-bbbb-cccc GHSA-dddd-eeee-ffff GO-2026-0001 "+UbuntuVEXURL("CVE-2026-0002")+" "+DebianTracker {
		t.Errorf("read %s", g)
	}
	if r.Modified != "2026-03-01T00:00:00Z" || r.Summary != "from GHSA" || strings.Join(r.Aliases, " ") != "GHSA-aaaa-bbbb-cccc" {
		t.Errorf("head: %+v", r)
	}
}

func TestSpec(t *testing.T) {
	s, err := LoadSpec("../../records/cves.json")
	if err != nil {
		t.Fatal(err)
	}
	hand := 0
	for _, c := range s.CVEs {
		for _, a := range c.Affected {
			hand++
			if a.source() != Shirudo || !strings.HasPrefix(a.Package.PURL, "pkg:generic/") {
				t.Errorf("%s: %+v", c.ID, a)
			}
		}
	}
	if len(s.CVEs) < 4 || hand < 2 {
		t.Errorf("the sample has %d CVEs and %d entries written by hand", len(s.CVEs), hand)
	}
	if _, err := LoadSpec(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Error("a missing file loads")
	}

	entry := func(e string) string {
		return `{"cves": [{"id": "CVE-2026-0001", "modified": "2026-01-01T00:00:00Z", "affected": [` + e + `]}]}`
	}
	for _, c := range []struct{ spec, want string }{
		{``, "EOF"},
		{`{"cves": [{"id": "CVE-2026-0001"}]} x`, "after the document"},
		{`{"cves": [{"id": "CVE-2026-0001", "osvs": []}]}`, "unknown field"},
		{`{"cves": [{"id": "CVE-2026-0001", "redhat": {"component": []}}]}`, "unknown field"},
		{`{"cves": [{"id": "cve-2026-0001"}]}`, "not a CVE id"},
		{`{"cves": [{"id": "CVE-2026-0001/../x"}]}`, "not a CVE id"},
		{`{"cves": [{"id": "CVE-2026-0001"}, {"id": "CVE-2026-0001"}]}`, "twice"},
		{`{"cves": [{"id": "CVE-2026-0001", "osv": ["GHSA-x/../y"]}]}`, "not a record id"},
		{`{"cves": [{"id": "CVE-2026-0001", "advisories": [{"ecosystem": "SUSE:15", "name": "kernel"}]}]}`, "SUSE:15"},
		{`{"cves": [{"id": "CVE-2026-0001", "advisories": [{"ecosystem": "AlmaLinux:9"}]}]}`, "ecosystem and name"},
		{`{"cves": [{"id": "CVE-2026-0001", "modified": "yesterday"}]}`, "RFC 3339"},
		{`{"cves": [{"id": "CVE-2026-0001", "affected": [{"package": {"purl": "pkg:generic/nginx"}}]}]}`, "modified"},
		{entry(`{"package": {"purl": "nginx"}}`), "pkg:"},
		{entry(`{"package": {"purl": "pkg:generic/nginx@1.2"}}`), "version"},
		{entry(`{"package": {"ecosystem": "PyPI", "name": "x"}}`), "unknown field"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "versions": ["1"]}`), "unknown field"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}`), "GIT"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"introduced": "1.27.0"}, {"fixed": "1.27.1"}, {"introduced": "1.5.13"}, {"fixed": "1.26.2"}]}]}`), "pkg:generic/nginx: ranges[0]: "},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"introduced": "1.5"}, {"fixed": "1.26.2"}, {"introduced": "1.26.0"}, {"fixed": "1.27.1"}]}]}`), "pkg:generic/nginx: ranges[0]: "},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"introduced": "1.5"}, {"introduced": "1.7"}, {"fixed": "1.27.1"}]}]}`), "pkg:generic/nginx: ranges[0]: "},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"introduced": "1.5"}, {"fixed": "1.4"}]}]}`), "pkg:generic/nginx: ranges[0]: "},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.4"}, {"fixed": "1.5"}]}]}`), "pkg:generic/nginx: ranges[0]: "},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"fixed": "1"}]}]}`), "introduced"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ranges": [{"events": [{"introduced": "0", "fixed": "1"}]}]}`), "one of"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "ecosystem_specific": {"properties": {"symtab": []}}}`), "symtab"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "database_specific": {"source": "GHSA-1"}}`), "source"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}}`), "names its sources"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "database_specific": {"source": "shirudo"}}`), "names its sources"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "database_specific": {"urls": ["http://nginx.org/"]}}`), "not an https URL"},
		{entry(`{"package": {"purl": "pkg:generic/nginx"}, "database_specific": {"urls": ["nginx.org"]}}`), "not an https URL"},
	} {
		_, err := ParseSpec([]byte(c.spec))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want one saying %q", c.spec, err, c.want)
		}
	}
}

func TestHTTP(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.UserAgent() != "records-test" {
			t.Errorf("User-Agent %q", r.UserAgent())
		}
		switch r.URL.Path {
		case "/flaky":
			if n < 3 {
				w.WriteHeader([]int{503, 429}[n-1])
				return
			}
			fmt.Fprint(w, "ok")
		case "/later":
			if n < 2 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(429)
				return
			}
			fmt.Fprint(w, "ok")
		case "/down":
			w.WriteHeader(502)
		case "/none":
			w.WriteHeader(404)
		case "/echo":
			var b bytes.Buffer
			b.ReadFrom(r.Body)
			fmt.Fprint(w, r.Method+" "+r.Header.Get("Content-Type")+" "+b.String())
		}
	}))
	defer srv.Close()
	f := HTTP("records-test").(*httpFetcher)
	f.backoff = time.Millisecond
	ctx := context.Background()

	if b, status, err := f.Get(ctx, srv.URL+"/flaky"); err != nil || status != 200 || string(b) != "ok" || calls.Load() != 3 {
		t.Errorf("flaky: %q %d %v after %d calls", b, status, err, calls.Load())
	}
	// The server's Retry-After is followed where it asks for more than
	// the backoff, and only as far as maxWait.
	calls.Store(0)
	start := time.Now()
	if _, status, err := f.Get(ctx, srv.URL+"/later"); err != nil || status != 200 || time.Since(start) < time.Second {
		t.Errorf("later: %d %v after %s", status, err, time.Since(start))
	}
	f.maxWait = 5 * time.Millisecond
	calls.Store(0)
	start = time.Now()
	if _, status, err := f.Get(ctx, srv.URL+"/later"); err != nil || status != 200 || time.Since(start) > time.Second/2 {
		t.Errorf("later, capped: %d %v after %s", status, err, time.Since(start))
	}
	for v, want := range map[string]time.Duration{"120": 2 * time.Minute, "0": 0,
		"Mon, 30 Nov 2026 10:00:30 GMT": 30 * time.Second, "Mon, 30 Nov 2026 09:00:00 GMT": 0} {
		if d, ok := retryAfter(v, time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)); !ok || d != want {
			t.Errorf("Retry-After %q: %s %v, want %s", v, d, ok, want)
		}
	}
	if _, ok := retryAfter("soon", time.Now()); ok {
		t.Error("Retry-After soon is read")
	}
	// A request that cannot be made is not tried again.
	if _, _, err := f.Get(ctx, "http://[::1"); err == nil {
		t.Error("a bad URL is fetched")
	}
	calls.Store(0)
	if _, status, err := f.Get(ctx, srv.URL+"/down"); err != nil || status != 502 || calls.Load() != 4 {
		t.Errorf("down: %d %v after %d calls", status, err, calls.Load())
	}
	calls.Store(0)
	if _, status, err := f.Get(ctx, srv.URL+"/none"); err != nil || status != 404 || calls.Load() != 1 {
		t.Errorf("none: %d %v after %d calls", status, err, calls.Load())
	}
	if b, _, err := f.Post(ctx, srv.URL+"/echo", []byte(`{}`)); err != nil || string(b) != "POST application/json {}" {
		t.Errorf("echo: %q %v", b, err)
	}
	srv.Close()
	if _, _, err := f.Get(ctx, srv.URL+"/flaky"); err == nil || !strings.Contains(err.Error(), srv.URL) {
		t.Errorf("closed: %v", err)
	}
	done, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := f.Get(done, srv.URL+"/flaky"); err == nil {
		t.Error("a cancelled request succeeds")
	}
}

// TestLive builds the sample spec from the network into RECORDS_LIVE,
// a directory; it is skipped without it.
func TestLive(t *testing.T) {
	dir := os.Getenv("RECORDS_LIVE")
	if dir == "" {
		t.Skip("RECORDS_LIVE is not set")
	}
	s, err := LoadSpec("../../records/cves.json")
	if err != nil {
		t.Fatal(err)
	}
	recs, err := Build(context.Background(), HTTP(""), s, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, recs); err != nil {
		t.Fatal(err)
	}
}

// counted counts the queries a build makes.
type counted struct {
	*files
	posts int
}

func (c *counted) Post(ctx context.Context, u string, body []byte) ([]byte, int, error) {
	c.posts++
	return c.files.Post(ctx, u, body)
}

// A package's advisories are asked for once in a build, however many
// CVEs of the list name the package.
func TestAdvisoriesAskedOnce(t *testing.T) {
	f := &counted{files: &files{t: t}}
	recs := build(t, f, `{"cves": [
	 {"id": "CVE-2024-1086", "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"}]},
	 {"id": "CVE-2024-14040", "advisories": [{"ecosystem": "AlmaLinux:9", "name": "kernel"},
	  {"ecosystem": "Rocky Linux:9", "name": "kernel"}]}]}`)
	if len(recs) != 2 || f.posts != 2 {
		t.Errorf("%d records after %d queries, want 2 after 2", len(recs), f.posts)
	}
	has(t, recs[0], "pkg:rpm/almalinux/kernel?distro=almalinux-9 introduced=0 fixed=5.14.0-427.13.1.el9_4 [ALSA-2024:2394]")
}

// A record in shirudo's own format read as a source keeps the
// properties of its entries.
func TestPropertiesKept(t *testing.T) {
	const id = "GHSA-aaaa-bbbb-cccc"
	f := &files{t: t, over: map[string]answer{osvVulns + id: {status: 200, body: `{"id": "` + id + `",
	 "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2026-0001"], "affected": [
	 {"package": {"purl": "pkg:rpm/redhat/kernel?distro=rhel-9"},
	  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.14.0-611.5.1.el9_7"}]}],
	  "ecosystem_specific": {"properties": {"module.nf_tables": ["loaded", "builtin"]}}}]}`}}}
	r := build(t, f, `{"cves": [{"id": "CVE-2026-0001", "osv": ["`+id+`"]}]}`)[0]
	has(t, r, `pkg:rpm/redhat/kernel?distro=rhel-9 introduced=0 fixed=5.14.0-611.5.1.el9_7 {"module.nf_tables":["loaded","builtin"]} [`+id+`]`)
}
