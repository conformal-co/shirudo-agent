// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package registry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/conformal-co/shirudo-agent/internal/registry/registrytest"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

// testRegistry is the registry the tests push to and read from: the
// one env names (zot, and distribution 3 without the referrers API, as
// test/registry.sh starts them), else one in the test's process.
func testRegistry(t *testing.T, env string, referrers bool) string {
	t.Helper()
	return registrytest.Host(t, env, referrers)
}

func keys(t *testing.T) (sig.KeySigner, []*sig.PublicKey) {
	t.Helper()
	s, pemKey, err := sig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	k, err := sig.ParsePublicKeys(pemKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, k
}

const kind = "application/vnd.shirudo.test.v1+json"

func TestSigned(t *testing.T) {
	host := testRegistry(t, "SHIRUDO_TEST_REGISTRY", true)
	ctx := context.Background()
	c := &Client{UserAgent: "shirudo-agent-test"}
	name := "test-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-")) + "-" + time.Now().Format("150405.000000")
	repo, err := c.Repo(host + "/agent/" + strings.ReplaceAll(name, ".", "-"))
	if err != nil {
		t.Fatal(err)
	}
	s, k := keys(t)
	_, other := keys(t)
	desc, err := Push(ctx, repo, "stable", kind, []byte(`{"a":1}`), map[string]string{"x": "y"}, s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Signed(ctx, repo, "stable", "", kind, k)
	if err != nil {
		t.Fatalf("Signed: %v", err)
	}
	if string(doc.Layer) != `{"a":1}` || doc.Digest != desc.Digest.String() || doc.Parsed.Annotations["x"] != "y" {
		t.Errorf("document: %+v", doc)
	}
	// What the caller has is not fetched again.
	if again, err := Signed(ctx, repo, "stable", doc.Digest, kind, k); err != nil || again != nil {
		t.Errorf("known digest: %v, %v", again, err)
	}
	if _, err := Signed(ctx, repo, "stable", "", kind, other); !errors.Is(err, ErrUnsigned) {
		t.Errorf("another key: %v", err)
	}
	if _, err := Signed(ctx, repo, "stable", "", "application/other", k); err == nil {
		t.Error("another artifact type was taken")
	}
	// A manifest without a signature, and one signed by another key.
	ld, _ := oras.PushBytes(ctx, repo, kind, []byte(`{"a":2}`))
	m, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, kind, oras.PackManifestOptions{Layers: []ocispecDescriptor{ld}})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Tag(ctx, m, "unsigned"); err != nil {
		t.Fatal(err)
	}
	if _, err := Signed(ctx, repo, "unsigned", "", kind, k); !errors.Is(err, ErrUnsigned) {
		t.Errorf("unsigned: %v", err)
	}
	so, _ := keys(t)
	if err := Sign(ctx, repo, m, so, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Signed(ctx, repo, "unsigned", "", kind, k); !errors.Is(err, ErrUnsigned) {
		t.Errorf("signed by another key: %v", err)
	}
	if err := Sign(ctx, repo, m, s, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Signed(ctx, repo, "unsigned", "", kind, k); err != nil {
		t.Errorf("signed by the data key beside another: %v", err)
	}
	if _, err := Signed(ctx, repo, "missing", "", kind, k); !NotFound(err) {
		t.Errorf("a missing tag: %v", err)
	}
	tags, err := Tags(ctx, repo)
	if err != nil || len(tags) != 2 {
		t.Errorf("tags %v, %v", tags, err)
	}
}

// A registry without the referrers API is refused, and says so.
func TestNoReferrers(t *testing.T) {
	host := testRegistry(t, "SHIRUDO_TEST_REGISTRY_NO_REFERRERS", false)
	ctx := context.Background()
	repo, err := (&Client{}).Repo(host + "/agent/noref")
	if err != nil {
		t.Fatal(err)
	}
	ld, err := oras.PushBytes(ctx, repo, kind, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	m, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, kind, oras.PackManifestOptions{Layers: []ocispecDescriptor{ld}})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Tag(ctx, m, "stable"); err != nil {
		t.Fatal(err)
	}
	_, k := keys(t)
	if _, err := Signed(ctx, repo, "stable", "", kind, k); !errors.Is(err, ErrNoReferrers) {
		t.Errorf("got %v, want ErrNoReferrers", err)
	}
}

func TestParseNamespace(t *testing.T) {
	n, err := ParseNamespace("oci://registry.conformal.co/conformal")
	if err != nil || n.Ref("records") != "registry.conformal.co/conformal/records" {
		t.Errorf("%+v %v", n, err)
	}
	for _, bad := range []string{"https://x/y", "oci://x", "oci:///y", "oci://x/Y", "oci://x@y/z", "oci://x/y?z"} {
		if _, err := ParseNamespace(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if !Loopback("127.0.0.1:5000") || !Loopback("[::1]:5000") || !Loopback("localhost") || Loopback("registry.conformal.co") {
		t.Error("Loopback")
	}
}

type ocispecDescriptor = ocispec.Descriptor

// stall holds a request until the client gives up, or for 5 seconds;
// with header set it sends the response's header first and then holds
// the body.
func stall(header bool) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if header {
			w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
		return true
	}
}

// A registry that takes the connection and says nothing, or sends a
// header and then nothing, does not hold a request past its bounds.
func TestStalledRegistry(t *testing.T) {
	srv := registrytest.New(t, true)
	c := &Client{HeaderTimeout: 100 * time.Millisecond, RequestTimeout: time.Second}
	repo, err := c.Repo(srv.Host + "/agent/stalled")
	if err != nil {
		t.Fatal(err)
	}
	_, k := keys(t)
	for _, header := range []bool{false, true} {
		srv.Hook(stall(header))
		start := time.Now()
		_, err := Tags(context.Background(), repo)
		if err == nil || time.Since(start) > 3*time.Second {
			t.Errorf("tags (header %v): %v after %s", header, err, time.Since(start))
		}
		start = time.Now()
		_, err = Signed(context.Background(), repo, "stable", "", kind, k)
		if err == nil || time.Since(start) > 3*time.Second {
			t.Errorf("a manifest (header %v): %v after %s", header, err, time.Since(start))
		}
	}
	srv.Hook(nil)
	// The defaults are there without the fields.
	d := (&Client{}).httpClient()
	if d.Timeout != RequestTimeout {
		t.Errorf("request timeout %s", d.Timeout)
	}
}

// pushBuild pushes a bpm package manifest with layer as its package and
// tags it.
func pushBuild(t *testing.T, repo *remote.Repository, tag string, layer []byte, media string) ocispec.Descriptor {
	t.Helper()
	ctx := context.Background()
	ld, err := oras.PushBytes(ctx, repo, media, layer)
	if err != nil {
		t.Fatal(err)
	}
	m, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, "application/vnd.shirudo.bpm.package.v1",
		oras.PackManifestOptions{Layers: []ocispec.Descriptor{ld}})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Tag(ctx, m, tag); err != nil {
		t.Fatal(err)
	}
	return m
}

// Prefetch takes a build only at the digest the signed index names, with
// a package layer whose digest holds.
func TestPrefetch(t *testing.T) {
	srv := registrytest.New(t, true)
	c := &Client{}
	ref := srv.Host + "/agent/cve-1"
	repo, err := c.Repo(ref)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	good := pushBuild(t, repo, "1.0.0-a", []byte("package a"), PackageMedia)
	other := pushBuild(t, repo, "1.0.0-b", []byte("package b"), PackageMedia)
	notPkg := pushBuild(t, repo, "1.0.0-c", []byte("not a package"), "application/octet-stream")
	if err := Prefetch(ctx, c, ref, "1.0.0-a", good.Digest.String()); err != nil {
		t.Errorf("a build at its digest: %v", err)
	}
	if err := Prefetch(ctx, c, ref, "1.0.0-a", other.Digest.String()); err == nil || !strings.Contains(err.Error(), "the signed index names") {
		t.Errorf("a tag that points elsewhere: %v", err)
	}
	if err := Prefetch(ctx, c, ref, "1.0.0-c", notPkg.Digest.String()); err == nil || !strings.Contains(err.Error(), "not a bpm package") {
		t.Errorf("no package layer: %v", err)
	}
	if err := Prefetch(ctx, c, ref, "9.9.9-x", good.Digest.String()); !NotFound(err) {
		t.Errorf("a missing tag: %v", err)
	}
	// The package layer is not what its digest says.
	srv.Hook(func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/") {
			w.Header().Set("Content-Length", "9")
			w.Write([]byte("package x"))
			return true
		}
		return false
	})
	if err := Prefetch(ctx, c, ref, "1.0.0-a", good.Digest.String()); err == nil {
		t.Error("a layer that is not its digest was taken")
	}
	srv.Hook(nil)
	if err := Prefetch(ctx, c, "not a reference", "1.0.0-a", good.Digest.String()); err == nil {
		t.Error("a bad reference")
	}
}

// Credentials go to the policy's registry host alone, as its challenge
// asks for them.
func TestCredentials(t *testing.T) {
	srv := registrytest.New(t, true)
	srv.Hook(func(w http.ResponseWriter, r *http.Request) bool {
		if u, p, ok := r.BasicAuth(); ok && u == "agent" && p == "secret" {
			return false
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
		w.WriteHeader(http.StatusUnauthorized)
		return true
	})
	ctx := context.Background()
	s, k := keys(t)
	for _, tc := range []struct {
		creds func(string) (string, string)
		ok    bool
	}{
		{func(h string) (string, string) {
			if h == srv.Host {
				return "agent", "secret"
			}
			return "", ""
		}, true},
		{func(string) (string, string) { return "", "" }, false},
		{nil, false},
	} {
		repo, err := (&Client{Credentials: tc.creds}).Repo(srv.Host + "/agent/private")
		if err != nil {
			t.Fatal(err)
		}
		_, perr := Push(ctx, repo, "stable", kind, []byte(`{}`), nil, s, time.Now())
		_, serr := Signed(ctx, repo, "stable", "", kind, k)
		if (perr == nil && serr == nil) != tc.ok {
			t.Errorf("credentials %v: push %v, fetch %v", tc.ok, perr, serr)
		}
	}
}

// What Signed takes: the artifact type asked for, one layer of it,
// an index only where an index is asked for; and of the referrers,
// signatures of the manifest alone.
func TestSignedShapes(t *testing.T) {
	srv := registrytest.New(t, true)
	c := &Client{}
	repo, err := c.Repo(srv.Host + "/agent/shapes")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	s, k := keys(t)
	// An index, signed.
	idx := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	d, err := oras.PushBytes(ctx, repo, ocispec.MediaTypeImageIndex, idx)
	if err != nil {
		t.Fatal(err)
	}
	if err := Sign(ctx, repo, d, s, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.Tag(ctx, d, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	if doc, err := Signed(ctx, repo, "1.0.0", "", ocispec.MediaTypeImageIndex, k); err != nil || doc.Index.MediaType != ocispec.MediaTypeImageIndex {
		t.Errorf("an index: %v", err)
	}
	if _, err := Signed(ctx, repo, "1.0.0", "", kind, k); err == nil || !strings.Contains(err.Error(), "an image index, want") {
		t.Errorf("an index where a manifest is asked for: %v", err)
	}
	// A manifest of two layers.
	l1, _ := oras.PushBytes(ctx, repo, kind, []byte(`{"a":1}`))
	l2, _ := oras.PushBytes(ctx, repo, kind, []byte(`{"a":2}`))
	m, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, kind, oras.PackManifestOptions{Layers: []ocispec.Descriptor{l1, l2}})
	if err != nil {
		t.Fatal(err)
	}
	Sign(ctx, repo, m, s, time.Now())
	repo.Tag(ctx, m, "two")
	if _, err := Signed(ctx, repo, "two", "", kind, k); err == nil || !strings.Contains(err.Error(), "not one layer") {
		t.Errorf("two layers: %v", err)
	}
	// A referrer of the signature's type that is no signature of it: the
	// real one beside it still counts.
	desc, err := Push(ctx, repo, "junk", kind, []byte(`{"b":1}`), nil, s, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ld, _ := oras.PushBytes(ctx, repo, sig.MediaType, []byte("not CMS"))
	subject := ocispec.Descriptor{MediaType: desc.MediaType, Digest: desc.Digest, Size: desc.Size}
	if _, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, sig.MediaType,
		oras.PackManifestOptions{Subject: &subject, Layers: []ocispec.Descriptor{ld}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Signed(ctx, repo, "junk", "", kind, k); err != nil {
		t.Errorf("a junk referrer beside the signature: %v", err)
	}
	// More referrers than are ever read.
	for i := 0; i < 4*maxSignatures+1; i++ {
		ld, _ := oras.PushBytes(ctx, repo, sig.MediaType, []byte(fmt.Sprintf("junk %d", i)))
		oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, sig.MediaType,
			oras.PackManifestOptions{Subject: &subject, Layers: []ocispec.Descriptor{ld}})
	}
	if _, err := Signed(ctx, repo, "junk", "", kind, k); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("too many referrers: %v", err)
	}
	// A layer larger than a document may be.
	big := ocispec.Descriptor{MediaType: kind, Digest: l1.Digest, Size: MaxDocument + 1}
	if _, err := content(ctx, repo, big, MaxDocument); err == nil {
		t.Error("an oversized blob was read")
	}
	if n := (Namespace{Host: "h", Path: "p"}); n.String() != "oci://h/p" {
		t.Error(n.String())
	}
}
