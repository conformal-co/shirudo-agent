// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package feed

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/registry/registrytest"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

const e2e = "../../testdata/e2e"

func e2eCatalog(t *testing.T) *match.Catalog {
	t.Helper()
	data, err := os.ReadFile(e2e + "/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var c match.Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

func e2eRecords(t *testing.T) [][]byte {
	t.Helper()
	names, _ := filepath.Glob(e2e + "/records/*.json")
	var out [][]byte
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

var t0 = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func TestParseEntry(t *testing.T) {
	e, err := ParseEntry([]byte(`{"schema":2,"generation":7,"expires":"2027-01-01T00:00:00Z","packages":[{"package":"cve-1","aliases":["x"],"display_name":"X"}]}`))
	if err != nil || e.Generation != 7 || len(e.Packages) != 1 || e.Packages[0].Aliases[0] != "x" || e.Packages[0].DisplayName != "X" {
		t.Fatalf("%+v %v", e, err)
	}
	for _, bad := range []string{
		`{"generation":0,"expires":"2027-01-01T00:00:00Z","packages":[]}`,
		`{"generation":1,"packages":[]}`,
		`{"generation":1,"expires":"2027-01-01T00:00:00Z","packages":[{"package":"--all"}]}`,
		`{"generation":1,"expires":"2027-01-01T00:00:00Z","packages":[{"package":"a"},{"package":"b","aliases":["a"]}]}`,
		`{"generation":1,"expires":"2027-01-01T00:00:00Z","packages":[{"package":"records"}]}`,
		`{"generation":1,"expires":"2027-01-01T00:00:00Z","packages":[{"package":"shield-catalog"}]}`,
	} {
		if _, err := ParseEntry([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// The index annotations are the model; builds of another architecture
// are left out.
func TestParseIndex(t *testing.T) {
	c := e2eCatalog(t)
	p := c.Packages[0]
	v := p.Versions[1]
	v.Builds[0].Arch = "arm64"
	body, err := IndexDocument(&p, &v, t0, t0.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	gp, gv, err := ParseIndex(p.Name, v.Version, body, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gp.Mitigates, p.Mitigates) || !slices.Equal(gp.Aliases, p.Aliases) || gp.Kind != "cve" {
		t.Errorf("package %+v", gp)
	}
	if len(gv.Builds) != len(v.Builds)-1 || gv.Builds[0].Tag != v.Builds[1].Tag || gv.Builds[0].BindsTo.PURL.String() != v.Builds[1].BindsTo.PURL.String() {
		t.Errorf("builds %+v", gv.Builds)
	}
	// The index names its package and version, and counts only as those.
	if _, _, err := ParseIndex("other", v.Version, body, ""); err == nil || !strings.Contains(err.Error(), "found as other") {
		t.Errorf("another package: %v", err)
	}
	if _, _, err := ParseIndex(p.Name, "9.9.9", body, ""); err == nil || !strings.Contains(err.Error(), "found as") {
		t.Errorf("another version: %v", err)
	}
	for _, key := range []string{AnnName, AnnVersion} {
		var idx map[string]any
		json.Unmarshal(body, &idx)
		delete(idx["annotations"].(map[string]any), key)
		b, _ := json.Marshal(idx)
		if _, _, err := ParseIndex(p.Name, v.Version, b, ""); err == nil || !strings.Contains(err.Error(), "does not say") {
			t.Errorf("without %s: %v", key, err)
		}
	}
	// A variant that does not make a tag is refused.
	bad := strings.Replace(string(body), `"dev.shirudo.build.variant":"ubuntu-24.04-lsm"`, `"dev.shirudo.build.variant":"a/b"`, 1)
	if _, _, err := ParseIndex(p.Name, v.Version, []byte(bad), ""); err == nil {
		t.Error("a variant with a slash was taken")
	}
}

func TestWanted(t *testing.T) {
	tags := []string{"1.0.0", "1.0.0-lsm", "1.2.0", "1.2.0-lsm", "2.1.0", "2.0.0", "2.1.0-lsm", "latest"}
	str := func(g [][]string) string {
		var out []string
		for _, x := range g {
			out = append(out, strings.Join(x, " "))
		}
		return strings.Join(out, " | ")
	}
	if got := str(wanted(tags, nil)); got != "2.1.0 2.0.0 1.2.0 1.0.0" {
		t.Errorf("nothing installed: %v", got)
	}
	if got := str(wanted(tags, []string{"1.0.0-lsm"})); got != "2.1.0 2.0.0 1.2.0 1.0.0 | 1.2.0 1.0.0 | 1.0.0" {
		t.Errorf("1.0.0 installed: %v", got)
	}
}

// What the matcher reads of a view: nothing once the entry point expired,
// an index that expired left out.
func TestViewCatalog(t *testing.T) {
	c := e2eCatalog(t)
	v, err := ViewFrom("oci://r/ns", c, e2eRecords(t), t0, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, frozen, skipped := v.Catalog("amd64", t0.Add(time.Hour))
	if frozen != "" || len(skipped) != 0 || len(got.Packages) != len(c.Packages) {
		t.Fatalf("%q %v %d", frozen, skipped, len(got.Packages))
	}
	if n := got.Find("cve-2024-14040").Newest(); n == nil || n.Version != "1.1.0" {
		t.Errorf("newest %+v", n)
	}
	if !got.Withdrawn("cve-2024-14040", "1.2.0-ubuntu-24.04-lsm") || got.Withdrawn("cve-2024-14040", "1.1.0-ubuntu-24.04-lsm") ||
		got.Withdrawn("cve-2024-14040", "0.9.0-x") {
		t.Error("Withdrawn")
	}
	if r := v.RecordSet(t0.Add(time.Hour)); r.Len() != 6 || r.Stale() != "" {
		t.Errorf("records %d %q", r.Len(), r.Stale())
	}
	v.Indexes["exec-guard:2.0.1"].Expires = t0.Add(time.Minute)
	if got, _, _ := v.Catalog("amd64", t0.Add(time.Hour)); got.Find("exec-guard").Newest() != nil {
		t.Error("an expired index is used")
	}
	if _, frozen, _ := v.Catalog("amd64", t0.Add(25*time.Hour)); !strings.Contains(frozen, "expired") {
		t.Errorf("an expired entry point: %q", frozen)
	}
	if r := v.RecordSet(t0.Add(25 * time.Hour)); r.Stale() == "" {
		t.Error("records are used past the entry point's expiry")
	}
}

// The whole way through a registry: what the publisher pushes, signed,
// is what a sync reads; what it changes is seen; what is rolled back,
// expired or signed by another key is not taken.
func TestSyncRegistry(t *testing.T) {
	host := registrytest.Host(t, "SHIRUDO_TEST_REGISTRY", true)
	ctx := context.Background()
	ns := registry.Namespace{Host: host, Path: "sync" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")}
	client := &registry.Client{UserAgent: "test"}
	s, pemKey, err := sig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := sig.ParsePublicKeys(pemKey)
	now := time.Now().UTC().Truncate(time.Second)
	clock := now
	cat := e2eCatalog(t)
	if err := Publish(ctx, client, ns, cat, e2eRecords(t), nil, s, 1, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	src := &Source{NS: ns, Keys: keys, Client: client, Now: func() time.Time { return clock }}
	v := &View{}
	installed := map[string][]string{"cve-2024-14040": {"1.0.0-ubuntu-24.04-lsm"}}
	changed, err := src.Sync(ctx, v, installed)
	if err != nil || !changed {
		t.Fatalf("first sync: %v %v", changed, err)
	}
	got, frozen, skipped := v.Catalog("amd64", clock)
	if frozen != "" || len(skipped) != 0 {
		t.Fatalf("%q %v", frozen, skipped)
	}
	k := got.Find("cve-2024-14040")
	// The newest release (withdrawn: no builds), the newest with builds,
	// and the version installed, for the withdrawal of its build.
	if k == nil || len(k.Versions) != 3 || k.Newest().Version != "1.1.0" || k.Version("1.0.0") == nil {
		t.Fatalf("cve-2024-14040: %+v", k)
	}
	b := got.Build("exec-guard", "2.0.1-kprobe-audit")
	if b == nil || b.Mode != match.Audit || !strings.HasPrefix(b.Digest, "sha256:") {
		t.Errorf("audit build %+v", b)
	}
	// The records of what the packages mitigate, by those ids: the
	// fixture's distribution records (UBUNTU-..., GHSA-...) are under
	// other ids, which `records build` merges into the CVE's own.
	if r := v.RecordSet(clock); r.Len() != 2 || !r.Has("CVE-2024-14040") || !r.Has("CVE-2026-123158") {
		t.Errorf("%d records", r.Len())
	}
	// The build the index names can be fetched ahead of its install.
	if err := registry.Prefetch(ctx, client, ns.Ref("exec-guard"), b.Tag, b.Digest); err != nil {
		t.Errorf("prefetch: %v", err)
	}
	if err := registry.Prefetch(ctx, client, ns.Ref("exec-guard"), b.Tag, got.Build("exec-guard", "2.0.1-kprobe").Digest); err == nil {
		t.Error("prefetch of a tag that points elsewhere")
	}

	// Nothing changed: nothing is fetched again.
	if changed, err := src.Sync(ctx, v, installed); err != nil || changed {
		t.Errorf("a second sync: %v %v", changed, err)
	}

	// A build withdrawn: the index pushed again without it.
	clock = clock.Add(time.Minute)
	gone := *cat
	gone.Packages = slices.Clone(cat.Packages)
	eg := &gone.Packages[5]
	eg.Versions = []match.Version{{Version: "2.0.1", Builds: slices.DeleteFunc(slices.Clone(eg.Versions[0].Builds),
		func(b match.Build) bool { return b.Name == "kprobe" })}}
	if err := Publish(ctx, client, ns, &gone, nil, nil, s, 2, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if changed, err := src.Sync(ctx, v, nil); err != nil || !changed {
		t.Fatalf("after a withdrawal: %v %v", changed, err)
	}
	got, _, _ = v.Catalog("amd64", clock)
	if !got.Withdrawn("exec-guard", "2.0.1-kprobe") || got.Withdrawn("exec-guard", "2.0.1-lsm") {
		t.Error("the withdrawal is not seen")
	}

	// The entry point rolled back to generation 1: refused, the view stays.
	if err := PublishEntry(ctx, client, ns, cat, s, 1, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "older than generation 2") || v.Generation != 2 {
		t.Errorf("a rolled back entry point: %v, generation %d", err, v.Generation)
	}
	// An older index of the same version: refused.
	if err := Publish(ctx, client, ns, cat, nil, nil, s, 3, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "older than the one") {
		t.Errorf("an older index: %v", err)
	}
	if got, _, _ = v.Catalog("amd64", clock); !got.Withdrawn("exec-guard", "2.0.1-kprobe") {
		t.Error("the rolled back index was taken")
	}
	// Signed by another key: refused.
	other, _, _ := sig.GenerateKey()
	if err := PublishEntry(ctx, client, ns, cat, other, 9, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "no signature of the data key") || v.Generation == 9 {
		t.Errorf("another key: %v", err)
	}
	// An expired entry point: refused.
	if err := PublishEntry(ctx, client, ns, cat, s, 10, clock.Add(-48*time.Hour), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired: %v", err)
	}
	if v.Failures == 0 || !v.NotBefore.After(clock) || src.Due(v) {
		t.Errorf("backoff: %d failures, not before %s", v.Failures, v.NotBefore)
	}
}

// publishTo pushes the e2e catalog and records to a registry in the
// test's process, and returns a source that reads them.
func publishTo(t *testing.T, srv *registrytest.Server, clock *time.Time) (*Source, *match.Catalog, sig.KeySigner) {
	t.Helper()
	ns := registry.Namespace{Host: srv.Host, Path: "conformal"}
	client := &registry.Client{UserAgent: "test"}
	s, pemKey, err := sig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := sig.ParsePublicKeys(pemKey)
	cat := e2eCatalog(t)
	if err := Publish(context.Background(), client, ns, cat, e2eRecords(t), nil, s, 1, *clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	return &Source{NS: ns, Keys: keys, Client: client, Now: func() time.Time { return *clock }}, cat, s
}

func indexKeys(v *View, pkg string) string {
	var out []string
	for k := range v.Indexes {
		if strings.HasPrefix(k, pkg+":") {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// The tag list is not signed, and a fetch that fails knows nothing: what
// the view has of a package stays. Only the signed entry point takes a
// package's indexes out of the view.
func TestSyncKeepsWhatIsNotKnown(t *testing.T) {
	srv := registrytest.New(t, true)
	clock := time.Now().UTC().Truncate(time.Second)
	src, cat, signer := publishTo(t, srv, &clock)
	ctx := context.Background()
	v := &View{}
	installed := map[string][]string{"cve-2024-14040": {"1.0.0-ubuntu-24.04-lsm"}}
	if _, err := src.Sync(ctx, v, installed); err != nil {
		t.Fatal(err)
	}
	const all = "cve-2024-14040:1.0.0 cve-2024-14040:1.1.0 cve-2024-14040:1.2.0"
	if got := indexKeys(v, "cve-2024-14040"); got != all {
		t.Fatalf("indexes %q", got)
	}
	tags := func(list ...string) {
		srv.Hook(func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/cve-2024-14040/tags/list") {
				return false
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"name": "conformal/cve-2024-14040", "tags": list})
			return true
		})
	}
	// A tag list without a release.
	tags("latest")
	if _, err := src.Sync(ctx, v, installed); err == nil || !strings.Contains(err.Error(), "names no release") {
		t.Errorf("an empty tag list: %v", err)
	}
	if got := indexKeys(v, "cve-2024-14040"); got != all {
		t.Errorf("an empty tag list took out %q", got)
	}
	// A tag list without the version installed and the newest.
	tags("1.1.0", "1.1.0-ubuntu-24.04-lsm")
	if _, err := src.Sync(ctx, v, installed); err != nil {
		t.Errorf("a tag list without 1.0.0: %v", err)
	}
	if got := indexKeys(v, "cve-2024-14040"); got != all {
		t.Errorf("a tag list without 1.0.0 and 1.2.0 took out %q", got)
	}
	// The tag list fails.
	srv.Hook(func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/tags/list") {
			http.Error(w, "denied", http.StatusForbidden)
			return true
		}
		return false
	})
	if _, err := src.Sync(ctx, v, installed); err == nil || indexKeys(v, "cve-2024-14040") != all {
		t.Errorf("tags that fail: %v, %q", err, indexKeys(v, "cve-2024-14040"))
	}
	srv.Hook(nil)
	// A newer release whose index does not verify: what the view has of
	// the package stays, the newest with builds among it.
	clock = clock.Add(time.Minute)
	other, _, _ := sig.GenerateKey()
	newer := *cat
	newer.Packages = []match.Package{cat.Packages[0]}
	newer.Packages[0].Versions = []match.Version{cat.Packages[0].Versions[1]}
	newer.Packages[0].Versions[0].Version = "1.3.0"
	for i := range newer.Packages[0].Versions[0].Builds {
		b := &newer.Packages[0].Versions[0].Builds[i]
		b.Tag = "1.3.0-" + b.Name
	}
	if err := Publish(ctx, src.Client, src.NS, &newer, nil, nil, other, 2, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := PublishEntry(ctx, src.Client, src.NS, cat, signer, 2, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, installed); err == nil || !strings.Contains(err.Error(), "1.3.0") {
		t.Errorf("an index that does not verify: %v", err)
	}
	if got := indexKeys(v, "cve-2024-14040"); got != all {
		t.Errorf("an index that does not verify took out %q", got)
	}
	if got, _, _ := v.Catalog("amd64", clock); got.Find("cve-2024-14040").Newest().Version != "1.1.0" {
		t.Error("the newest with builds is not the view's")
	}
	// The signed entry point no longer lists the package: its indexes go.
	fewer := *cat
	fewer.Packages = cat.Packages[1:]
	if err := PublishEntry(ctx, src.Client, src.NS, &fewer, signer, 3, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	src.Sync(ctx, v, installed)
	if got := indexKeys(v, "cve-2024-14040"); got != "" {
		t.Errorf("a package the entry point dropped keeps %q", got)
	}
	if c, _, _ := v.Catalog("amd64", clock); !c.Unlisted("cve-2024-14040") || c.Unlisted("exec-guard") {
		t.Error("Unlisted")
	}
}

// A signed index counts only under the repository and the tag it names:
// a mirror that serves it under another version, or in another
// package's repository, with its signature, is refused. A record counts
// only under its own id, and the entry point is read from
// <ns>/shield-catalog:stable alone.
func TestDocumentsBoundToTheirNames(t *testing.T) {
	srv := registrytest.New(t, true)
	clock := time.Now().UTC().Truncate(time.Second)
	src, _, _ := publishTo(t, srv, &clock)
	ctx := context.Background()
	repo := func(name string) *remote.Repository {
		r, err := src.Client.Repo(src.NS.Ref(name))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	// cve-2024-14040's index of 1.1.0 again as 1.9.9.
	kernel := repo("cve-2024-14040")
	d, err := kernel.Resolve(ctx, "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.Tag(ctx, d, "1.9.9"); err != nil {
		t.Fatal(err)
	}
	// exec-guard's index, signature and builds copied into another
	// package's repository, as a mirror copies them.
	if _, err := oras.ExtendedCopy(ctx, repo("exec-guard"), "2.0.1", repo("cve-2026-123158"), "9.0.0", oras.DefaultExtendedCopyOptions); err != nil {
		t.Fatal(err)
	}
	// The record of CVE-2024-14040 under the tag of another.
	rd, err := repo(RecordsRepository).Resolve(ctx, "cve-2024-14040")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo(RecordsRepository).Tag(ctx, rd, "cve-2026-123158"); err != nil {
		t.Fatal(err)
	}
	srv.Reset()
	v := &View{}
	_, err = src.Sync(ctx, v, nil)
	for _, want := range []string{"cve-2024-14040:1.9.9", "cve-2026-123158:9.0.0", "record CVE-2026-123158"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s is not refused: %v", want, err)
		}
	}
	for _, k := range []string{"cve-2024-14040:1.9.9", "cve-2026-123158:9.0.0"} {
		if v.Indexes[k] != nil {
			t.Errorf("%s is in the view", k)
		}
	}
	if v.Records["CVE-2026-123158"] != nil {
		t.Error("a record under another id is in the view")
	}
	c, _, _ := v.Catalog("amd64", clock)
	if n := c.Find("cve-2024-14040").Newest(); n == nil || n.Version != "1.1.0" {
		t.Errorf("newest %+v", n)
	}
	if c.Find("cve-2026-123158").Version("9.0.0") != nil || c.Find("exec-guard").Newest() == nil {
		t.Error("the copied index counts")
	}
	// The entry point: <ns>/shield-catalog:stable, and nothing else of
	// that repository.
	for _, r := range srv.Requests() {
		if strings.Contains(r, "/shield-catalog/") && strings.Contains(r, "/manifests/") &&
			!strings.HasSuffix(r, "/shield-catalog/manifests/stable") && !strings.Contains(r, "/manifests/sha256:") {
			t.Errorf("the entry point is read from %s", r)
		}
	}
}

// A registry that answers every request just in time, request after
// request, does not hold a Sync past its bound.
func TestSyncTimeout(t *testing.T) {
	srv := registrytest.New(t, true)
	clock := time.Now().UTC().Truncate(time.Second)
	src, _, _ := publishTo(t, srv, &clock)
	srv.Hook(func(w http.ResponseWriter, r *http.Request) bool {
		select {
		case <-r.Context().Done():
			return true
		case <-time.After(150 * time.Millisecond):
		}
		return false
	})
	src.Timeout = 500 * time.Millisecond
	start := time.Now()
	_, err := src.Sync(context.Background(), &View{}, nil)
	if err == nil || !strings.Contains(err.Error(), "deadline") || time.Since(start) > 3*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

// The view is a cache: a damaged file of it is fetched again, and the
// rollback state, in a file of its own, still refuses what is older. A
// damaged rollback state is not made anew: nothing is fetched until it
// is removed.
func TestDamagedViewAndRollback(t *testing.T) {
	srv := registrytest.New(t, true)
	clock := time.Now().UTC().Truncate(time.Second)
	src, cat, signer := publishTo(t, srv, &clock)
	ctx := context.Background()
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "registry.json")
	v, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(time.Minute)
	if err := PublishEntry(ctx, src.Client, src.NS, cat, signer, 2, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err != nil || v.Generation != 2 {
		t.Fatal(err, v.Generation)
	}
	if err := v.Save(path); err != nil {
		t.Fatal(err)
	}
	// A crash left the view empty.
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	v, err = Load(path)
	if err != nil || v.Rebuilt == "" || v.Entry != nil || v.Generation != 2 || v.From != src.NS.String() || len(v.Newest) == 0 {
		t.Fatalf("a damaged view: %v %+v", err, v)
	}
	if lv, err := LoadView(path); err != nil || lv.Rebuilt == "" || lv.Entry != nil {
		t.Errorf("LoadView of a damaged view: %v %+v", err, lv)
	}
	// Generation 1 again, signed: still refused.
	if err := PublishEntry(ctx, src.Client, src.NS, cat, signer, 1, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "older than generation 2") {
		t.Errorf("a rolled back entry point after the view was lost: %v", err)
	}
	// Generation 2 with other bytes: refused too.
	if err := PublishEntry(ctx, src.Client, src.NS, cat, signer, 2, clock.Add(time.Second), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err == nil || !strings.Contains(err.Error(), "accepted as") {
		t.Errorf("generation 2 with other bytes after the view was lost: %v", err)
	}
	clock = clock.Add(time.Minute)
	if err := PublishEntry(ctx, src.Client, src.NS, cat, signer, 3, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Sync(ctx, v, nil); err != nil || v.Entry == nil || len(v.Indexes) == 0 {
		t.Fatalf("fetched again: %v", err)
	}
	if err := v.Save(path); err != nil {
		t.Fatal(err)
	}
	// The rollback state damaged: refused, and said what to do.
	if err := os.WriteFile(RollbackPath(path), []byte(`{"from":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); !errors.Is(err, ErrRollback) || !strings.Contains(err.Error(), "remove the file") {
		t.Errorf("a damaged rollback state: %v", err)
	}
	if lv, err := LoadView(path); err != nil || lv.Entry == nil {
		t.Errorf("the view is read without the rollback state: %v", err)
	}
	os.Remove(RollbackPath(path))
	if v, err := Load(path); err != nil || v.Entry == nil {
		t.Errorf("after the operator removed it: %v", err)
	}
}

// A view of before the rollback state had a file of its own keeps it.
func TestLegacyRollback(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	path := filepath.Join(dir, "registry.json")
	old := `{"from":"oci://r/ns","entry":{"digest":"sha256:aa","generation":7,"expires":"2027-01-01T00:00:00Z"},` +
		`"newest":{"index a:1.0.0":"2026-11-30T12:00:00Z"},"generation":7}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := Load(path)
	if err != nil || v.Generation != 7 || v.EntryDigest != "sha256:aa" || v.Newest["index a:1.0.0"].IsZero() {
		t.Fatalf("%v %+v", err, v)
	}
	if err := v.Save(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(RollbackPath(path)); !strings.Contains(string(b), `"generation":7`) {
		t.Errorf("rollback.json: %s", b)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), "newest") {
		t.Errorf("the view still holds the rollback state: %s", b)
	}
}

// A record whose modified time goes back is refused with a line that
// says so, and the host keeps the one it has.
func TestRecordModifiedBackwards(t *testing.T) {
	srv := registrytest.New(t, true)
	clock := time.Now().UTC().Truncate(time.Second)
	src, _, signer := publishTo(t, srv, &clock)
	ctx := context.Background()
	v := &View{}
	if _, err := src.Sync(ctx, v, nil); err != nil {
		t.Fatal(err)
	}
	had := v.Records["CVE-2024-14040"]
	if had == nil {
		t.Fatal("no record")
	}
	var rec map[string]any
	json.Unmarshal(had.Body, &rec)
	rec["modified"] = had.Time.Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	rec["summary"] = "changed"
	body, _ := json.Marshal(rec)
	repo, err := src.Client.Repo(src.NS.Ref(RecordsRepository))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Push(ctx, repo, "cve-2024-14040", RecordType, body, map[string]string{
		AnnExpires: clock.Add(24 * time.Hour).Format(time.RFC3339)}, signer, clock); err != nil {
		t.Fatal(err)
	}
	_, err = src.Sync(ctx, v, nil)
	if err == nil || !strings.Contains(err.Error(), "record CVE-2024-14040: refused") ||
		!strings.Contains(err.Error(), "must not go back") || !strings.Contains(err.Error(), had.Digest) {
		t.Errorf("%v", err)
	}
	if v.Records["CVE-2024-14040"].Digest != had.Digest {
		t.Error("the older record replaced the newer")
	}
}

// A package of a kind the agent does not know is not taken for one it
// knows: its signed index is refused at the fetch, and an index of it a
// view already holds is left out of the catalog. The package then has
// no build to install.
func TestUnknownKindRefused(t *testing.T) {
	srv := registrytest.New(t, true)
	clock := time.Now().UTC().Truncate(time.Second)
	src, cat, signer := publishTo(t, srv, &clock)
	bind := predicate.Predicate{PURL: component.FilePURL("/srv/app/routes/users.py"),
		Properties: map[string][]string{component.FileSHA256: {strings.Repeat("5", 64)}}}
	odd := match.Package{Name: "app-users-sqli", Kind: "private", Versions: []match.Version{{Version: "1.0.0",
		Builds: []match.Build{{Name: "app", Tag: "1.0.0-app", Mode: match.Enforce, Runtime: "python", BindsTo: bind,
			Digest: "sha256:" + strings.Repeat("6", 64)}}}}}
	cat.Packages = append(cat.Packages, odd)
	ctx := context.Background()
	if err := Publish(ctx, src.Client, src.NS, cat, e2eRecords(t), nil, signer, 2, clock, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	v := &View{}
	_, err := src.Sync(ctx, v, nil)
	if err == nil || !strings.Contains(err.Error(), `app-users-sqli:1.0.0`) || !strings.Contains(err.Error(), `kind "private"`) {
		t.Errorf("the index of an unknown kind: %v", err)
	}
	if v.Indexes["app-users-sqli:1.0.0"] != nil {
		t.Error("the index of an unknown kind is in the view")
	}
	c, frozen, _ := v.Catalog("amd64", clock)
	if p := c.Find("app-users-sqli"); frozen != "" || p == nil || p.Newest() != nil || p.Kind != "" {
		t.Errorf("fetched: frozen %q, %+v", frozen, p)
	}
	if c.Find("exec-guard").Newest() == nil {
		t.Error("the other packages are not used")
	}
	// A view that holds such an index already.
	held, err := ViewFrom(src.NS.String(), &match.Catalog{Packages: []match.Package{odd}}, nil, clock, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, _, skipped := held.Catalog("amd64", clock)
	if p := c.Find("app-users-sqli"); p == nil || p.Newest() != nil || len(skipped) != 1 ||
		!strings.Contains(skipped[0], `kind "private"`) {
		t.Errorf("held: %+v, skipped %v", p, skipped)
	}
}
