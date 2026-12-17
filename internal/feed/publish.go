// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2"

	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

// This file writes what the publisher of the shields repository
// (tools/publish) writes, for the tests: the documents of
// docs/registry.md made from the agent's model. Publishing for hosts is
// the publisher's; the agent has no command for it.

// IndexDocument is the image index of a package version: the package's
// annotations, and one manifest per build with the build's.
func IndexDocument(p *match.Package, v *match.Version, created, expires time.Time) ([]byte, error) {
	idx := ocispec.Index{Versioned: specs.Versioned{SchemaVersion: 2}, MediaType: ocispec.MediaTypeImageIndex,
		Annotations: map[string]string{
			AnnName:                   p.Name,
			AnnVersion:                v.Version,
			AnnKind:                   p.Kind,
			ocispec.AnnotationCreated: created.UTC().Format(time.RFC3339),
			AnnExpires:                expires.UTC().Format(time.RFC3339),
		}}
	if len(p.Mitigates) > 0 {
		idx.Annotations[AnnMitigates] = strings.Join(p.Mitigates, ",")
	}
	if len(p.Aliases) > 0 {
		idx.Annotations[AnnAliases] = strings.Join(p.Aliases, ",")
	}
	if p.Summary != "" {
		idx.Annotations[ocispec.AnnotationTitle] = p.Summary
	}
	if v.Withdrawn != "" {
		idx.Annotations[AnnWithdrawn] = v.Withdrawn
	}
	idx.Manifests = []ocispec.Descriptor{}
	for _, b := range v.Builds {
		binds, err := json.Marshal(b.BindsTo)
		if err != nil {
			return nil, err
		}
		d := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.Digest(b.Digest), Size: 512,
			Annotations: map[string]string{AnnVariant: b.Name, AnnMode: b.Mode, AnnBindsTo: string(binds)}}
		if b.Runtime != "" {
			d.Annotations[AnnRuntime] = b.Runtime
		}
		if b.Requires != "" {
			d.Annotations[AnnRequires] = b.Requires
		}
		if b.Arch != "" {
			d.Platform = &ocispec.Platform{OS: "linux", Architecture: b.Arch}
		}
		idx.Manifests = append(idx.Manifests, d)
	}
	return json.Marshal(idx)
}

// ViewFrom is a view as a sync would leave it after fetching cat and
// records, for tests that decide without a registry.
func ViewFrom(from string, cat *match.Catalog, records [][]byte, now time.Time, life time.Duration) (*View, error) {
	v := &View{From: from, Entry: &Entry{Digest: "sha256:" + strings.Repeat("0", 64), Generation: 1, Expires: now.Add(life)},
		Indexes: map[string]*Signed{}, Records: map[string]*Signed{}, Newest: map[string]time.Time{}, Generation: 1, Synced: now}
	for i := range cat.Packages {
		p := &cat.Packages[i]
		v.Entry.Packages = append(v.Entry.Packages, EntryPackage{Package: p.Name, Aliases: p.Aliases})
		for j := range p.Versions {
			body, err := IndexDocument(p, &p.Versions[j], now, now.Add(life))
			if err != nil {
				return nil, err
			}
			v.Indexes[p.Name+":"+p.Versions[j].Version] = &Signed{Digest: string(digest.FromBytes(body)), Body: body,
				Time: now, Expires: now.Add(life)}
		}
	}
	for _, r := range records {
		rec, err := predicate.ParseRecord(r)
		if err != nil {
			return nil, err
		}
		v.Records[strings.ToUpper(rec.ID)] = &Signed{Digest: string(digest.FromBytes(r)), Body: r, Time: rec.Modified,
			Expires: now.Add(life)}
	}
	return v, nil
}

// Publish pushes cat and records to a namespace as the publisher would,
// signed by s: per build a bpm package manifest (its layer the bytes
// packages gives for the tag, or a placeholder) tagged
// <version>-<variant>, per version the index tagged <version>, per
// record <ns>/records:<id>, and the entry point at generation gen.
// The digests of cat's builds are set to what was pushed.
func Publish(ctx context.Context, c *registry.Client, ns registry.Namespace, cat *match.Catalog, records [][]byte,
	packages map[string][]byte, s sig.Signer, gen int64, now time.Time, life time.Duration) error {
	for i := range cat.Packages {
		p := &cat.Packages[i]
		repo, err := c.Repo(ns.Ref(p.Name))
		if err != nil {
			return err
		}
		for j := range p.Versions {
			v := &p.Versions[j]
			for k := range v.Builds {
				b := &v.Builds[k]
				body := packages[p.Name+":"+b.Tag]
				if body == nil {
					body = []byte("bpm package " + p.Name + " " + b.Tag)
				}
				ld, err := oras.PushBytes(ctx, repo, registry.PackageMedia, body)
				if err != nil {
					return err
				}
				m, err := oras.PackManifest(ctx, repo, oras.PackManifestVersion1_1, "application/vnd.shirudo.bpm.package.v1",
					oras.PackManifestOptions{Layers: []ocispec.Descriptor{ld}, ManifestAnnotations: map[string]string{
						"dev.shirudo.bpm.package.name": p.Name, ocispec.AnnotationCreated: now.UTC().Format(time.RFC3339)}})
				if err != nil {
					return err
				}
				if err := repo.Tag(ctx, m, b.Tag); err != nil {
					return err
				}
				b.Digest = m.Digest.String()
			}
			body, err := IndexDocument(p, v, now, now.Add(life))
			if err != nil {
				return err
			}
			// The index's entries name the build manifests by their size too.
			var idx ocispec.Index
			_ = json.Unmarshal(body, &idx)
			for k := range idx.Manifests {
				d, err := repo.Resolve(ctx, v.Builds[k].Tag)
				if err != nil {
					return err
				}
				idx.Manifests[k].Size = d.Size
			}
			body, _ = json.Marshal(idx)
			d, err := oras.PushBytes(ctx, repo, ocispec.MediaTypeImageIndex, body)
			if err != nil {
				return err
			}
			if err := registry.Sign(ctx, repo, d, s, now); err != nil {
				return err
			}
			if err := repo.Tag(ctx, d, v.Version); err != nil {
				return err
			}
		}
	}
	rrepo, err := c.Repo(ns.Ref(RecordsRepository))
	if err != nil {
		return err
	}
	for _, r := range records {
		rec, err := predicate.ParseRecord(r)
		if err != nil {
			return err
		}
		if _, err := registry.Push(ctx, rrepo, strings.ToLower(rec.ID), RecordType, r, map[string]string{
			ocispec.AnnotationCreated: now.UTC().Format(time.RFC3339), AnnExpires: now.Add(life).UTC().Format(time.RFC3339)},
			s, now); err != nil {
			return fmt.Errorf("record %s: %w", rec.ID, err)
		}
	}
	return PublishEntry(ctx, c, ns, cat, s, gen, now, life)
}

// PublishEntry pushes the entry point alone.
func PublishEntry(ctx context.Context, c *registry.Client, ns registry.Namespace, cat *match.Catalog, s sig.Signer,
	gen int64, now time.Time, life time.Duration) error {
	entry := struct {
		Schema     int            `json:"schema"`
		Generation int64          `json:"generation"`
		Expires    string         `json:"expires"`
		Packages   []EntryPackage `json:"packages"`
	}{2, gen, now.Add(life).UTC().Format(time.RFC3339), nil}
	for _, p := range cat.Packages {
		entry.Packages = append(entry.Packages, EntryPackage{Package: p.Name, Aliases: p.Aliases})
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	repo, err := c.Repo(ns.Ref(CatalogRepository))
	if err != nil {
		return err
	}
	ann := map[string]string{ocispec.AnnotationCreated: now.UTC().Format(time.RFC3339)}
	_, err = registry.Push(ctx, repo, CatalogTag, CatalogType, body, ann, s, now)
	return err
}
