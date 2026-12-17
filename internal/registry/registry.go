// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package registry is how the agent reaches an OCI registry: oras-go
// (oras.land/oras-go/v2) for the distribution API, its authentication
// and the referrers API, and on top of it the one thing that is the
// agent's own: a manifest counts only with a detached signature of the
// registry's data key among its referrers (package sig).
//
// Registries without the OCI 1.1 referrers API are refused: oras-go is
// told the API is there, so it never falls back to the referrers tag
// schema, and a registry that does not answer the API fails with
// ErrNoReferrers.
package registry

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"
	orascontent "oras.land/oras-go/v2/content"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"

	"github.com/conformal-co/shirudo-agent/internal/sig"
)

// Limits on what is read.
const (
	MaxManifest = 4 << 20
	MaxDocument = 16 << 20
	// maxSignatures is how many signature referrers of one manifest are
	// tried: a registry anyone can push referrers to may hold junk.
	maxSignatures = 16
)

// ErrNoReferrers: the registry does not implement the referrers API.
var ErrNoReferrers = errors.New("the registry does not implement the OCI 1.1 referrers API " +
	"(GET /v2/<name>/referrers/<digest>), where the agent finds signatures; " +
	"registries and mirrors without it are not supported")

// ErrUnsigned: no signature among a manifest's referrers verifies.
var ErrUnsigned = errors.New("no signature of the data key")

// Namespace is a registry and a path below it, from oci://host/ns.
type Namespace struct {
	Host string
	Path string
}

func (n Namespace) String() string { return "oci://" + n.Host + "/" + n.Path }

// Ref is the reference of a repository below the namespace.
func (n Namespace) Ref(name string) string { return n.Host + "/" + n.Path + "/" + name }

var pathShape = regexp.MustCompile(`^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$`)

// ParseNamespace reads oci://host[:port]/path.
func ParseNamespace(s string) (Namespace, error) {
	rest, ok := strings.CutPrefix(s, "oci://")
	host, path, ok2 := strings.Cut(rest, "/")
	path = strings.TrimSuffix(path, "/")
	if !ok || !ok2 || host == "" || !pathShape.MatchString(path) || strings.ContainsAny(host, "@?#/ \t") {
		return Namespace{}, fmt.Errorf("%q: not oci://<registry>/<namespace>", s)
	}
	return Namespace{Host: host, Path: path}, nil
}

// Loopback is whether host (with or without a port) is the loopback
// address: the one place plain http is spoken, to a test registry or a
// mirror on the host itself.
func Loopback(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// How long a request to a registry may take. A registry, proxy or
// mirror that takes the connection and then says nothing must not hold
// the agent: each step of a request has its own bound, and the whole
// request, with oras-go's retries, one more.
const (
	DialTimeout = 30 * time.Second
	TLSTimeout  = 15 * time.Second
	// HeaderTimeout is how long a request waits for the response's
	// header once it is sent.
	HeaderTimeout = 30 * time.Second
	// RequestTimeout bounds a request from the dial to the last byte of
	// its body, retries included: a package of MaxPackage at 1 MB/s.
	RequestTimeout = 5 * time.Minute
	// PrefetchTimeout bounds a Prefetch: its requests together.
	PrefetchTimeout = 10 * time.Minute
)

// Client opens repositories with one authentication cache and one
// connection pool.
type Client struct {
	UserAgent string
	// Credentials for a registry host; nil or empty: anonymous.
	Credentials func(host string) (user, password string)
	// HeaderTimeout and RequestTimeout replace the defaults of the same
	// names when set (the tests).
	HeaderTimeout, RequestTimeout time.Duration
	cache                         auth.Cache
	once                          sync.Once
	http                          *http.Client
}

// httpClient is oras-go's retrying transport over a transport whose
// every step has a deadline, under a deadline per request.
func (c *Client) httpClient() *http.Client {
	c.once.Do(func() {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.DialContext = (&net.Dialer{Timeout: DialTimeout, KeepAlive: 30 * time.Second}).DialContext
		t.TLSHandshakeTimeout = TLSTimeout
		t.ResponseHeaderTimeout = cmp.Or(c.HeaderTimeout, HeaderTimeout)
		t.ExpectContinueTimeout = time.Second
		t.IdleConnTimeout = 90 * time.Second
		c.http = &http.Client{Transport: retry.NewTransport(t), Timeout: cmp.Or(c.RequestTimeout, RequestTimeout)}
	})
	return c.http
}

// Repo opens a repository by its reference host/path.
func (c *Client) Repo(ref string) (*remote.Repository, error) {
	r, err := remote.NewRepository(ref)
	if err != nil {
		return nil, err
	}
	if c.cache == nil {
		c.cache = auth.NewCache()
	}
	r.PlainHTTP = Loopback(r.Reference.Registry)
	client := &auth.Client{Client: c.httpClient(), Cache: c.cache, Header: map[string][]string{}}
	if c.UserAgent != "" {
		client.SetUserAgent(c.UserAgent)
	}
	if c.Credentials != nil {
		client.Credential = func(_ context.Context, host string) (auth.Credential, error) {
			u, p := c.Credentials(host)
			return auth.Credential{Username: u, Password: p}, nil
		}
	}
	r.Client = client
	r.MaxMetadataBytes = MaxManifest
	// The referrers API, never the tag schema.
	if err := r.SetReferrersCapability(true); err != nil {
		return nil, err
	}
	return r, nil
}

// NotFound is whether err says the tag, manifest or blob is not there.
func NotFound(err error) bool { return errors.Is(err, errdef.ErrNotFound) }

// Document is a manifest whose signature verified, and its one layer
// when it has one.
type Document struct {
	Digest   string
	Manifest []byte
	Parsed   ocispec.Manifest
	Index    ocispec.Index
	Layer    []byte
}

// Signed fetches a manifest or index by tag and verifies a signature
// over its bytes before anything in it is read. known is the digest the
// caller already has verified: when the tag still points at it (a HEAD
// request) nothing more is fetched and the returned document is nil.
// For an image manifest of artifactType wantType, the one layer of that
// media type is fetched too, which its digest in the signed manifest
// covers.
func Signed(ctx context.Context, repo *remote.Repository, tag, known, wantType string, keys []*sig.PublicKey) (*Document, error) {
	if known != "" {
		if d, err := repo.Resolve(ctx, tag); err == nil && d.Digest.String() == known {
			return nil, nil
		}
	}
	desc, body, err := oras.FetchBytes(ctx, repo, tag, oras.FetchBytesOptions{MaxBytes: MaxManifest})
	if err != nil {
		return nil, err
	}
	doc := &Document{Digest: desc.Digest.String(), Manifest: body}
	if err := verify(ctx, repo, desc, body, keys); err != nil {
		return nil, fmt.Errorf("%s:%s (%s): %w", repo.Reference.Repository, tag, desc.Digest, err)
	}
	switch desc.MediaType {
	case ocispec.MediaTypeImageIndex:
		if err := decode(body, &doc.Index); err != nil || doc.Index.MediaType != ocispec.MediaTypeImageIndex {
			return nil, fmt.Errorf("%s:%s: not an image index: %v", repo.Reference.Repository, tag, err)
		}
		if wantType != ocispec.MediaTypeImageIndex {
			return nil, fmt.Errorf("%s:%s: an image index, want %s", repo.Reference.Repository, tag, wantType)
		}
		return doc, nil
	case ocispec.MediaTypeImageManifest:
	default:
		return nil, fmt.Errorf("%s:%s: media type %q", repo.Reference.Repository, tag, desc.MediaType)
	}
	if err := decode(body, &doc.Parsed); err != nil {
		return nil, fmt.Errorf("%s:%s: %w", repo.Reference.Repository, tag, err)
	}
	if doc.Parsed.ArtifactType != wantType || len(doc.Parsed.Layers) != 1 || doc.Parsed.Layers[0].MediaType != wantType {
		return nil, fmt.Errorf("%s:%s: not one layer of %s", repo.Reference.Repository, tag, wantType)
	}
	layer, err := content(ctx, repo, doc.Parsed.Layers[0], MaxDocument)
	if err != nil {
		return nil, fmt.Errorf("%s:%s: %w", repo.Reference.Repository, tag, err)
	}
	doc.Layer = layer
	return doc, nil
}

// verify: one of the manifest's signature referrers is a signature of
// a data key over its bytes.
func verify(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor, body []byte, keys []*sig.PublicKey) error {
	var refs []ocispec.Descriptor
	err := repo.Referrers(ctx, desc, sig.MediaType, func(page []ocispec.Descriptor) error {
		refs = append(refs, page...)
		if len(refs) > 4*maxSignatures {
			return errors.New("too many signature referrers")
		}
		return nil
	})
	if errors.Is(err, errdef.ErrUnsupported) {
		return ErrNoReferrers
	}
	if err != nil {
		return fmt.Errorf("referrers: %w", err)
	}
	var why []string
	for i, r := range refs {
		if i == maxSignatures {
			break
		}
		err := verifyOne(ctx, repo, desc, r, body, keys)
		if err == nil {
			return nil
		}
		why = append(why, err.Error())
	}
	if len(why) == 0 {
		return fmt.Errorf("%w: the manifest has no signature referrer", ErrUnsigned)
	}
	return fmt.Errorf("%w: %s", ErrUnsigned, strings.Join(why, "; "))
}

func verifyOne(ctx context.Context, repo *remote.Repository, subject, r ocispec.Descriptor, body []byte, keys []*sig.PublicKey) error {
	_, mb, err := oras.FetchBytes(ctx, repo, r.Digest.String(), oras.FetchBytesOptions{MaxBytes: 64 << 10})
	if err != nil {
		return err
	}
	var m ocispec.Manifest
	if err := decode(mb, &m); err != nil {
		return err
	}
	if m.Subject == nil || m.Subject.Digest != subject.Digest || m.ArtifactType != sig.MediaType ||
		len(m.Layers) != 1 || m.Layers[0].MediaType != sig.MediaType {
		return fmt.Errorf("referrer %s is not a signature of the manifest", r.Digest)
	}
	s, err := content(ctx, repo, m.Layers[0], sig.MaxSize)
	if err != nil {
		return err
	}
	return sig.Verify(body, s, keys)
}

// content fetches a blob of at most max bytes; oras-go checks its size
// and digest against the descriptor.
func content(ctx context.Context, repo *remote.Repository, d ocispec.Descriptor, max int64) ([]byte, error) {
	if d.Size < 0 || d.Size > max {
		return nil, fmt.Errorf("a blob of %d bytes, more than %d", d.Size, max)
	}
	return orasFetch(ctx, repo, d)
}

// Tags lists a repository's tags.
func Tags(ctx context.Context, repo *remote.Repository) ([]string, error) {
	var out []string
	err := repo.Tags(ctx, "", func(page []string) error {
		out = append(out, page...)
		if len(out) > 100000 {
			return errors.New("more than 100000 tags")
		}
		return nil
	})
	return out, err
}

// Push puts a manifest with one layer of media type kind under tag, and
// its signature as a referrer, signed by s. It returns the manifest's
// descriptor.
func Push(ctx context.Context, repo *remote.Repository, tag, kind string, layer []byte, annotations map[string]string,
	s sig.Signer, now time.Time) (ocispec.Descriptor, error) {
	ld, err := oras.PushBytes(ctx, repo, kind, layer)
	if err != nil {
		return ld, err
	}
	desc, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, kind, oras.PackManifestOptions{
		Layers: []ocispec.Descriptor{ld}, ManifestAnnotations: annotations})
	if err != nil {
		return desc, err
	}
	if err := Sign(ctx, repo, desc, s, now); err != nil {
		return desc, err
	}
	// Tagged once signed: a host that sees the tag finds the signature.
	if err := repo.Tag(ctx, desc, tag); err != nil {
		return desc, err
	}
	return desc, nil
}

// Sign signs a manifest already in the repository and pushes the
// signature as a referrer of it.
func Sign(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor, s sig.Signer, now time.Time) error {
	_, body, err := oras.FetchBytes(ctx, repo, desc.Digest.String(), oras.FetchBytesOptions{MaxBytes: MaxManifest})
	if err != nil {
		return err
	}
	signature, err := sig.Sign(body, s, now)
	if err != nil {
		return err
	}
	sd, err := oras.PushBytes(ctx, repo, sig.MediaType, signature)
	if err != nil {
		return err
	}
	subject := ocispec.Descriptor{MediaType: desc.MediaType, Digest: desc.Digest, Size: desc.Size}
	_, err = oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, sig.MediaType, oras.PackManifestOptions{
		Subject: &subject, Layers: []ocispec.Descriptor{sd},
		ManifestAnnotations: map[string]string{ocispec.AnnotationCreated: now.UTC().Format(time.RFC3339)}})
	return err
}

func orasFetch(ctx context.Context, repo *remote.Repository, d ocispec.Descriptor) ([]byte, error) {
	rc, err := repo.Blobs().Fetch(ctx, d)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return orascontent.ReadAll(rc, d)
}

func decode(b []byte, v any) error {
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("not a manifest: %w", err)
	}
	return nil
}

// PackageMedia is the media type of an upstream bpm package layer.
const PackageMedia = "application/vnd.shirudo.bpm.package.v1+gzip"

// MaxPackage bounds a package fetched ahead of its install.
const MaxPackage = 256 << 20

// Prefetch makes sure that a build can be installed before anything is
// removed for it: the tag still points at the digest the signed index
// names, and the build manifest and its package layer can be fetched
// and have their digests. shirudo fetches the package again when it
// installs, and verifies the package's own signature then; this is so
// that a registry out of reach, or a tag moved since the index was
// signed, leaves what is loaded as it is.
func Prefetch(ctx context.Context, c *Client, repoRef, tag, digest string) error {
	ctx, cancel := context.WithTimeout(ctx, PrefetchTimeout)
	defer cancel()
	repo, err := c.Repo(repoRef)
	if err != nil {
		return err
	}
	d, err := repo.Resolve(ctx, tag)
	if err != nil {
		return fmt.Errorf("%s:%s: %w", repoRef, tag, err)
	}
	if d.Digest.String() != digest {
		return fmt.Errorf("%s:%s points at %s, and the signed index names %s", repoRef, tag, d.Digest, digest)
	}
	_, body, err := oras.FetchBytes(ctx, repo, digest, oras.FetchBytesOptions{MaxBytes: MaxManifest})
	if err != nil {
		return fmt.Errorf("%s@%s: %w", repoRef, digest, err)
	}
	var m ocispec.Manifest
	if err := decode(body, &m); err != nil {
		return err
	}
	found := false
	for _, l := range m.Layers {
		if l.MediaType != PackageMedia {
			continue
		}
		found = true
		if l.Size < 0 || l.Size > MaxPackage {
			return fmt.Errorf("%s@%s: a package of %d bytes", repoRef, digest, l.Size)
		}
		rc, err := repo.Blobs().Fetch(ctx, l)
		if err != nil {
			return fmt.Errorf("%s@%s: %w", repoRef, l.Digest, err)
		}
		vr := orascontent.NewVerifyReader(rc, l)
		_, err = io.Copy(io.Discard, vr)
		if err == nil {
			err = vr.Verify()
		}
		rc.Close()
		if err != nil {
			return fmt.Errorf("%s@%s: %w", repoRef, l.Digest, err)
		}
	}
	if !found {
		return fmt.Errorf("%s@%s: no layer of %s: not a bpm package", repoRef, digest, PackageMedia)
	}
	return nil
}
