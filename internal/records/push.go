// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

// Push puts every OSV record of dir (one <ID>.json each, as Write makes
// them) into the namespace's records repository, tagged by its id in
// lower case, with an expiry of now+life, and signs each manifest with
// s. A record is pushed whole, every time: pushing again is how its
// expiry is renewed.
func Push(ctx context.Context, c *registry.Client, ns registry.Namespace, dir string, s sig.Signer, now time.Time,
	life time.Duration, log func(string)) (int, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return 0, err
	}
	sort.Strings(names)
	repo, err := c.Repo(ns.Ref(feed.RecordsRepository))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return n, err
		}
		r, err := predicate.ParseRecord(data)
		if err != nil || r.ID == "" || r.Modified.IsZero() {
			return n, fmt.Errorf("%s: not an OSV record with an id and a modified time", name)
		}
		tag := strings.ToLower(r.ID)
		ann := map[string]string{
			ocispec.AnnotationCreated: now.UTC().Format(time.RFC3339),
			feed.AnnExpires:           now.Add(life).UTC().Format(time.RFC3339),
			ocispec.AnnotationTitle:   r.ID,
		}
		desc, err := registry.Push(ctx, repo, tag, feed.RecordType, data, ann, s, now)
		if err != nil {
			return n, fmt.Errorf("%s: %w", r.ID, err)
		}
		log(fmt.Sprintf("%s:%s %s", ns.Ref(feed.RecordsRepository), tag, desc.Digest))
		n++
	}
	return n, nil
}
