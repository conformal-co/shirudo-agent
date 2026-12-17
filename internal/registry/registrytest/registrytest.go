// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package registrytest is an OCI registry in the test's own process, on
// the loopback address: go-containerregistry's in-memory registry
// (pkg/registry) with its OCI 1.1 referrers API, behind an httptest
// server. The tests of the registry client, the feed and the agent's
// commands push to it and read from it as from zot, and a test can put
// itself before it to answer a request in its place: a stalled
// registry, a tag list somebody changed, an error.
package registrytest

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	ggcr "github.com/google/go-containerregistry/pkg/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Server is a registry for one test.
type Server struct {
	// Host is host:port, what a reference starts with.
	Host string
	srv  *httptest.Server
	reg  http.Handler

	mu       sync.Mutex
	hook     func(w http.ResponseWriter, r *http.Request) bool
	requests []string
}

// New starts a registry with the referrers API, or without it, for the
// test; it stops with the test.
func New(t testing.TB, referrers bool) *Server {
	t.Helper()
	s := &Server{reg: ggcr.New(ggcr.WithReferrersSupport(referrers), ggcr.Logger(log.New(io.Discard, "", 0)))}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	s.Host = strings.TrimPrefix(s.srv.URL, "http://")
	t.Cleanup(s.srv.Close)
	return s
}

// Host is the registry of env (zot, as test/registry.sh starts it) when
// that is set, else one in the test's process.
func Host(t testing.TB, env string, referrers bool) string {
	t.Helper()
	if h := os.Getenv(env); h != "" {
		return h
	}
	return New(t, referrers).Host
}

// Hook puts h before the registry: it sees every request first, and
// answers it itself by returning true. nil takes it away.
func (s *Server) Hook(h func(w http.ResponseWriter, r *http.Request) bool) {
	s.mu.Lock()
	s.hook = h
	s.mu.Unlock()
}

// Requests are the requests so far, "METHOD /v2/...", and Reset forgets them.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *Server) Reset() {
	s.mu.Lock()
	s.requests = nil
	s.mu.Unlock()
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	h := s.hook
	s.mu.Unlock()
	if h != nil && h(w, r) {
		return
	}
	if isReferrers(r) {
		s.referrers(w, r)
		return
	}
	s.reg.ServeHTTP(w, r)
}

func isReferrers(r *http.Request) bool {
	parts := strings.Split(r.URL.Path, "/")
	return r.Method == http.MethodGet && len(parts) >= 5 && parts[len(parts)-2] == "referrers"
}

// referrers answers the referrers API with the artifactType of each
// referrer, as the specification has it: the manifest's artifactType,
// else its config's media type. go-containerregistry's registry gives
// the config's media type alone and does not filter by artifactType (a
// TODO of its own), so oras-go, which filters on the client when the
// registry did not, would drop every OCI 1.1 artifact.
func (s *Server) referrers(w http.ResponseWriter, r *http.Request) {
	rec := httptest.NewRecorder()
	s.reg.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK {
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
		return
	}
	var idx ocispec.Index
	if err := json.Unmarshal(rec.Body.Bytes(), &idx); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	repo := strings.TrimPrefix(r.URL.Path[:strings.LastIndex(r.URL.Path, "/referrers/")], "/v2/")
	want := r.URL.Query().Get("artifactType")
	kept := []ocispec.Descriptor{}
	for _, d := range idx.Manifests {
		get := httptest.NewRequest(http.MethodGet, "/v2/"+repo+"/manifests/"+d.Digest.String(), nil)
		mrec := httptest.NewRecorder()
		s.reg.ServeHTTP(mrec, get)
		var m ocispec.Manifest
		if json.Unmarshal(mrec.Body.Bytes(), &m) == nil {
			d.ArtifactType = m.ArtifactType
			if d.ArtifactType == "" {
				d.ArtifactType = m.Config.MediaType
			}
			d.Annotations = m.Annotations
		}
		if want == "" || d.ArtifactType == want {
			kept = append(kept, d)
		}
	}
	idx.Manifests = kept
	body, _ := json.Marshal(idx)
	w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
	if want != "" {
		w.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	w.WriteHeader(http.StatusOK)
	io.Copy(w, bytes.NewReader(body))
}
