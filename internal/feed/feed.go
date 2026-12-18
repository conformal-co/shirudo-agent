// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package feed is where the agent's knowledge of the registry comes
// from: the entry point, the package indexes and the vulnerability
// records, as standard OCI artifacts in a namespace of a registry
// (docs/registry.md), each manifest signed by the registry's data key
// with the signature as an OCI 1.1 referrer.
//
// Sync brings a View up to date: what was fetched and verified, kept in
// the agent's state directory, so that plan and apply decide without the
// network. A document counts only once its signature verifies, only
// while it has not expired, and only when it is not older than what was
// accepted before (the entry point's generation, an index's created
// time, a record's modified time): a mirror cannot serve last month's
// documents again.
package feed

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/predicate"
	"github.com/conformal-co/shirudo-agent/internal/printable"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/sig"
	"github.com/conformal-co/shirudo-agent/internal/trusted"
	"github.com/conformal-co/shirudo-agent/internal/version"
)

// The layout of a namespace (docs/registry.md).
const (
	CatalogRepository = "shield-catalog"
	CatalogTag        = "stable"
	CatalogType       = "application/vnd.conformal.shield-catalog.v1+json"
	RecordsRepository = "records"
	RecordType        = "application/vnd.osv+json"

	// AnnName and AnnVersion bind a signed index to the repository and
	// the tag it is published under: the package's name and the release.
	// An index is read only under the very name and version it names.
	AnnName      = "dev.shirudo.package.name"
	AnnVersion   = "dev.shirudo.package.version"
	AnnKind      = "dev.shirudo.package.kind"
	AnnMitigates = "dev.shirudo.package.mitigates"
	AnnAliases   = "dev.shirudo.package.aliases"
	AnnBindsTo   = "dev.shirudo.build.binds-to"
	AnnVariant   = "dev.shirudo.build.variant"
	AnnMode      = "dev.shirudo.build.mode"
	AnnRuntime   = "dev.shirudo.build.runtime"
	AnnRequires  = "dev.shirudo.build.requires"
	// AnnExpires is on every signed index and record manifest: after it
	// the document is not used.
	AnnExpires = "dev.shirudo.expires"
	// AnnWithdrawn says why builds left a signed index:
	// "superseded-by-fix", for one, when the fix it stood in for has
	// shipped.
	AnnWithdrawn = "dev.shirudo.withdrawn"
)

// Signed is one verified document the view keeps.
type Signed struct {
	Digest string `json:"digest"`
	// Body is the index's manifest bytes, or the record's OSV document.
	Body    []byte    `json:"body"`
	Time    time.Time `json:"time"` // an index's created, a record's modified
	Expires time.Time `json:"expires"`
}

// Entry is the entry point: the packages of the namespace.
type Entry struct {
	Digest     string         `json:"digest"`
	Generation int64          `json:"generation"`
	Expires    time.Time      `json:"expires"`
	Packages   []EntryPackage `json:"packages"`
}

// EntryPackage is a package the entry point names.
type EntryPackage struct {
	Package string   `json:"package"`
	Aliases []string `json:"aliases,omitempty"`
	// DisplayName is the short name people know the package by ("Copy
	// Fail"), for the agent's summary; one that is not one short line
	// is not used.
	DisplayName string `json:"display_name,omitempty"`
}

// View is what the agent has fetched and verified of a namespace.
type View struct {
	From  string `json:"from"`
	Entry *Entry `json:"entry,omitempty"`
	// Indexes by package:version.
	Indexes map[string]*Signed `json:"indexes,omitempty"`
	// Records by id, upper case.
	Records map[string]*Signed `json:"records,omitempty"`
	// The rollback state: what was accepted of each document, kept also
	// after the document is dropped. Newest by "index <pkg>:<version>"
	// and "record <ID>"; Generation and EntryDigest of the entry point.
	// It is kept in a file of its own beside the view (RollbackPath):
	// the view is a cache, which a damaged file of is fetched again;
	// the rollback state is not.
	Newest      map[string]time.Time `json:"-"`
	Generation  int64                `json:"-"`
	EntryDigest string               `json:"-"`

	Synced    time.Time `json:"synced,omitzero"`
	Failures  int       `json:"failures,omitempty"`
	NotBefore time.Time `json:"not_before,omitzero"`
	LastError string    `json:"last_error,omitempty"`

	// Rebuilt says why the view's file was not read: the view starts
	// empty and is fetched again.
	Rebuilt string `json:"-"`
}

// rollback is the rollback state's file.
type rollback struct {
	From        string               `json:"from"`
	Generation  int64                `json:"generation"`
	EntryDigest string               `json:"entry_digest,omitempty"`
	Newest      map[string]time.Time `json:"newest,omitempty"`
}

// RollbackPath is the file of the rollback state of the view at path.
func RollbackPath(path string) string { return filepath.Join(filepath.Dir(path), "rollback.json") }

// ErrRollback: the rollback state cannot be read. Nothing is fetched
// until an operator has looked at it (docs/registry.md).
var ErrRollback = errors.New("the rollback state cannot be read, so nothing is fetched from the registry: " +
	"it holds the newest entry point and documents this host accepted, which keep a mirror from serving older ones again. " +
	"Check that the policy names the registry meant, then remove the file; the next fetch takes what the registry " +
	"serves, as on a first start (docs/registry.md)")

// LoadView reads the view alone, which plan and apply decide from; a
// missing file is an empty view. The view decides what is loaded, so a
// file somebody else could have written is refused. A file that cannot
// be parsed (a crash, a disk) is a view that starts empty, with Rebuilt
// saying so: the view is a cache of what the registry has.
func LoadView(path string) (*View, error) {
	v := &View{}
	data, err := trusted.ReadFile(path)
	if os.IsNotExist(err) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return &View{Rebuilt: fmt.Sprintf("the registry view %s is damaged (%v): it is fetched again", path, err)}, nil
	}
	return v, nil
}

// Load reads the view and its rollback state, for fetching. A rollback
// state that cannot be read is ErrRollback: it is not made anew from
// what a registry serves.
func Load(path string) (*View, error) {
	v, err := LoadView(path)
	if err != nil {
		return nil, err
	}
	rpath := RollbackPath(path)
	data, err := trusted.ReadFile(rpath)
	if os.IsNotExist(err) {
		// None yet, or a view of before it had a file of its own.
		v.Newest, v.Generation = legacyRollback(path)
		if v.Entry != nil && v.Entry.Generation == v.Generation {
			v.EntryDigest = v.Entry.Digest
		}
		return v, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rpath, err)
	}
	var rb rollback
	if err := json.Unmarshal(data, &rb); err != nil || rb.From == "" {
		if err == nil {
			err = errors.New("no namespace")
		}
		return nil, fmt.Errorf("%s: %v: %w", rpath, err, ErrRollback)
	}
	if v.From != rb.From {
		// The view is of another namespace than the rollback state, or
		// was rebuilt: it starts again under the rollback state's.
		if v.From != "" && v.Rebuilt == "" {
			v.Rebuilt = fmt.Sprintf("the registry view %s is of %s and its rollback state of %s: it is fetched again", path, v.From, rb.From)
		}
		*v = View{From: rb.From, Rebuilt: v.Rebuilt}
	}
	v.Newest, v.Generation, v.EntryDigest = rb.Newest, rb.Generation, rb.EntryDigest
	return v, nil
}

// legacyRollback is the rollback state as the view's file kept it before
// it had a file of its own.
func legacyRollback(path string) (map[string]time.Time, int64) {
	var old struct {
		Newest     map[string]time.Time `json:"newest"`
		Generation int64                `json:"generation"`
	}
	if data, err := trusted.ReadFile(path); err == nil {
		json.Unmarshal(data, &old)
	}
	return old.Newest, old.Generation
}

// Save writes the rollback state and then the view, each so that a
// crash leaves the old file or the new one whole.
func (v *View) Save(path string) error {
	if v.From != "" {
		rb, err := json.Marshal(rollback{From: v.From, Generation: v.Generation, EntryDigest: v.EntryDigest, Newest: v.Newest})
		if err != nil {
			return err
		}
		if err := trusted.WriteFile(RollbackPath(path), append(rb, '\n'), 0o600); err != nil {
			return err
		}
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFile(path, data)
}

// WriteFile writes a file of the agent's state directory: the
// directory for root alone, the file too, written whole or not at all
// (trusted.WriteFile).
func WriteFile(path string, data []byte) error {
	return trusted.WriteFile(path, data, 0o600)
}

// Source is a namespace of a registry and the keys its documents are
// signed with.
type Source struct {
	NS     registry.Namespace
	Keys   []*sig.PublicKey
	Client *registry.Client
	// Interval is how long a registry that answered is left alone, and
	// the longest wait after one that did not.
	Interval time.Duration
	// Timeout bounds a Sync, its requests together; zero: SyncTimeout.
	Timeout time.Duration
	Now     func() time.Time // nil: time.Now
	Jitter  func() float64   // nil: random, in [0, 1)
	// Fetch replaces the registry, for the tests of the loop around
	// Sync: it brings the view's documents up to date. nil: the registry.
	Fetch func(ctx context.Context, v *View) (changed bool, err error)
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Due is whether the registry may be asked now.
func (s *Source) Due(v *View) bool {
	return v.From != s.NS.String() || !s.now().Before(v.NotBefore)
}

// wait: the interval, give or take a tenth, after an answer; after the
// n-th failure in a row a minute, two, four, up to the interval, give
// or take a fifth. The spread keeps a fleet from asking in step.
func (s *Source) wait(failures int) time.Duration {
	j := rand.Float64()
	if s.Jitter != nil {
		j = s.Jitter()
	}
	interval := s.Interval
	if interval <= 0 {
		interval = time.Hour
	}
	if failures == 0 {
		return time.Duration(float64(interval) * (0.9 + 0.2*j))
	}
	d := time.Minute
	for i := 1; i < failures && d < interval; i++ {
		d *= 2
	}
	return time.Duration(float64(min(d, interval)) * (0.8 + 0.4*j))
}

// SyncTimeout bounds one Sync: a registry that answers each request
// just in time, request after request, does not hold the agent either.
// What was not fetched by then is fetched at the next one.
const SyncTimeout = 10 * time.Minute

// Sync brings the view up to date from the registry. installed are the
// tags of the builds installed now, by package name: the indexes of
// their versions are fetched too, so that a withdrawn build is known.
// changed is whether any document the view keeps changed. The view is
// to be saved whatever the error: it holds the failure count and when
// to ask again. What could not be fetched stays as it was.
func (s *Source) Sync(ctx context.Context, v *View, installed map[string][]string) (changed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(s.Timeout, SyncTimeout))
	defer cancel()
	if v.From != s.NS.String() {
		*v = View{From: s.NS.String()}
		changed = true
	}
	if v.Indexes == nil {
		v.Indexes = map[string]*Signed{}
	}
	if v.Records == nil {
		v.Records = map[string]*Signed{}
	}
	if v.Newest == nil {
		v.Newest = map[string]time.Time{}
	}
	var errs []error
	if s.Fetch != nil {
		c, err := s.Fetch(ctx, v)
		changed = changed || c
		errs = append(errs, err)
	} else if c, err := s.entry(ctx, v); true {
		changed = changed || c
		errs = append(errs, err)
	}
	if v.Entry != nil && s.Fetch == nil {
		c, err := s.packages(ctx, v, installed)
		changed = changed || c
		errs = append(errs, err)
		c, err = s.records(ctx, v)
		changed = changed || c
		errs = append(errs, err)
	}
	err = errors.Join(errs...)
	v.Synced = s.now()
	if err != nil {
		v.Failures++
		v.LastError = printable.Text(err.Error())
	} else {
		v.Failures, v.LastError = 0, ""
	}
	v.NotBefore = s.now().Add(s.wait(v.Failures))
	return changed, err
}

func (s *Source) entry(ctx context.Context, v *View) (bool, error) {
	repo, err := s.Client.Repo(s.NS.Ref(CatalogRepository))
	if err != nil {
		return false, err
	}
	known := ""
	if v.Entry != nil {
		known = v.Entry.Digest
	}
	doc, err := registry.Signed(ctx, repo, CatalogTag, known, CatalogType, s.Keys)
	if err != nil {
		return false, fmt.Errorf("the entry point: %w", err)
	}
	if doc == nil {
		return false, nil
	}
	e, err := ParseEntry(doc.Layer)
	if err != nil {
		return false, fmt.Errorf("the entry point %s: %w", doc.Digest, err)
	}
	e.Digest = doc.Digest
	switch {
	case e.Generation < v.Generation:
		return false, fmt.Errorf("the entry point %s is generation %d, older than generation %d this host has accepted",
			doc.Digest, e.Generation, v.Generation)
	case e.Generation == v.Generation && v.EntryDigest != "" && v.EntryDigest != doc.Digest:
		return false, fmt.Errorf("the entry point %s is generation %d, which this host has accepted as %s",
			doc.Digest, e.Generation, v.EntryDigest)
	case !s.now().Before(e.Expires):
		return false, fmt.Errorf("the entry point %s expired %s", doc.Digest, e.Expires.Format(time.RFC3339))
	}
	v.Entry, v.Generation, v.EntryDigest = e, e.Generation, e.Digest
	return true, nil
}

// ParseEntry reads the entry point's document: its generation, when it
// expires, and the packages with their display names. Other keys
// (what the website shows) are not read.
func ParseEntry(data []byte) (*Entry, error) {
	var doc struct {
		Generation int64          `json:"generation"`
		Expires    string         `json:"expires"`
		Packages   []EntryPackage `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	exp, err := time.Parse(time.RFC3339, doc.Expires)
	if err != nil || doc.Generation <= 0 {
		return nil, errors.New("it needs a generation above 0 and expires, an RFC 3339 time")
	}
	c := match.Catalog{}
	for _, p := range doc.Packages {
		if p.Package == CatalogRepository || p.Package == RecordsRepository {
			return nil, fmt.Errorf("a package named %s: that repository of the namespace is not a package's", p.Package)
		}
		c.Packages = append(c.Packages, match.Package{Name: p.Package, Aliases: p.Aliases})
	}
	if err := c.Check(); err != nil {
		return nil, err
	}
	return &Entry{Generation: doc.Generation, Expires: exp, Packages: doc.Packages}, nil
}

// maxWithdrawn is how many withdrawn releases in a row are walked past
// to find the newest one with builds.
const maxWithdrawn = 8

// wanted are the versions of a package whose indexes the agent keeps, in
// groups, each newest first: the releases, and the releases of each
// major a build is installed at. Of a group the agent fetches down to
// the first release that has builds; a withdrawn release has none. The
// versions installed come last, each a group of its own, so that the
// withdrawal of an installed build is seen.
func wanted(tags, installed []string) [][]string {
	var releases []string
	for _, t := range tags {
		if match.IsRelease(t) {
			releases = append(releases, t)
		}
	}
	sort.Slice(releases, func(i, j int) bool { return version.Compare(version.SemVer, releases[i], releases[j]) > 0 })
	if len(releases) == 0 {
		return nil
	}
	out := [][]string{releases}
	var majors, exact []string
	for _, tag := range installed {
		ver, _, _ := strings.Cut(tag, "-")
		major, _, _ := strings.Cut(ver, ".")
		if !slices.Contains(majors, major) {
			majors = append(majors, major)
			var group []string
			for _, r := range releases {
				if strings.HasPrefix(r, major+".") {
					group = append(group, r)
				}
			}
			out = append(out, group)
		}
		if slices.Contains(releases, ver) && !slices.Contains(exact, ver) {
			exact = append(exact, ver)
			out = append(out, []string{ver})
		}
	}
	return out
}

// packages brings the indexes of the entry point's packages up to date.
// A package's indexes leave the view when the signed entry point no
// longer lists it, and an index the walk no longer needs leaves it when
// the tag list still names its version. Nothing else of a package is
// taken out: the tag list is not signed, so a tag list without
// releases, or without a version the view has, says nothing, and a
// fetch that failed leaves the package as the view has it. An index the
// view keeps counts until it expires; what is not known after that
// unloads nothing (package apply).
func (s *Source) packages(ctx context.Context, v *View, installed map[string][]string) (bool, error) {
	changed := false
	var errs []error
	keep := map[string]bool{}
	for _, p := range v.Entry.Packages {
		var had []string
		for k := range v.Indexes {
			if strings.HasPrefix(k, p.Package+":") {
				had = append(had, k)
			}
		}
		keepAll := func() {
			for _, k := range had {
				keep[k] = true
			}
		}
		repo, err := s.Client.Repo(s.NS.Ref(p.Package))
		if err != nil {
			keepAll()
			errs = append(errs, err)
			continue
		}
		tags, err := registry.Tags(ctx, repo)
		if err != nil {
			keepAll()
			errs = append(errs, fmt.Errorf("%s: tags: %w", p.Package, err))
			continue
		}
		groups := wanted(tags, installed[p.Package])
		if len(groups) == 0 {
			keepAll()
			errs = append(errs, fmt.Errorf("%s: the tag list names no release (%d tags): what the view has of it stays",
				p.Package, len(tags)))
			continue
		}
		failed := false
		done := map[string]error{}
		for _, group := range groups {
			for i, ver := range group {
				if i > maxWithdrawn {
					break
				}
				key := p.Package + ":" + ver
				keep[key] = true
				// A version in more than one group is asked for once.
				err, asked := done[key]
				if !asked {
					var c bool
					c, err = s.index(ctx, v, repo, p.Package, ver)
					changed = changed || c
					done[key] = err
				}
				if err != nil {
					// Refused or not fetched: the walk goes on to the
					// older releases, so that one bad tag does not keep
					// the package from the host.
					failed = true
					if !asked {
						errs = append(errs, err)
					}
					continue
				}
				if idx := v.Indexes[key]; idx != nil && hasBuilds(idx.Body) {
					break
				}
			}
		}
		if failed {
			keepAll()
			continue
		}
		for _, k := range had {
			_, ver, _ := strings.Cut(k, ":")
			if !slices.Contains(tags, ver) {
				keep[k] = true
			}
		}
		for _, tag := range installed[p.Package] {
			ver, _, _ := strings.Cut(tag, "-")
			if _, ok := v.Indexes[p.Package+":"+ver]; ok {
				keep[p.Package+":"+ver] = true
			}
		}
	}
	for k := range v.Indexes {
		if !keep[k] {
			delete(v.Indexes, k)
			changed = true
		}
	}
	return changed, errors.Join(errs...)
}

func (s *Source) index(ctx context.Context, v *View, repo *remote.Repository, pkg, ver string) (bool, error) {
	key := pkg + ":" + ver
	known := ""
	if old := v.Indexes[key]; old != nil {
		known = old.Digest
	}
	doc, err := registry.Signed(ctx, repo, ver, known, ocispec.MediaTypeImageIndex, s.Keys)
	if err != nil {
		return false, fmt.Errorf("%s: %w", key, err)
	}
	if doc == nil {
		return false, nil
	}
	created, expires, err := times(doc.Index.Annotations)
	if err != nil {
		return false, fmt.Errorf("%s (%s): %w", key, doc.Digest, err)
	}
	if _, _, err := ParseIndex(pkg, ver, doc.Manifest, ""); err != nil {
		return false, fmt.Errorf("%s (%s): %w", key, doc.Digest, err)
	}
	if err := s.fresh(v, "index "+key, created, expires); err != nil {
		return false, fmt.Errorf("%s (%s): %w", key, doc.Digest, err)
	}
	v.Indexes[key] = &Signed{Digest: doc.Digest, Body: doc.Manifest, Time: created, Expires: expires}
	return true, nil
}

func hasBuilds(index []byte) bool {
	var idx ocispec.Index
	return json.Unmarshal(index, &idx) == nil && len(idx.Manifests) > 0
}

// fresh: not older than what was accepted under the key, and not expired.
func (s *Source) fresh(v *View, key string, t, expires time.Time) error {
	if last, ok := v.Newest[key]; ok && t.Before(last) {
		return fmt.Errorf("of %s, older than the one of %s this host has accepted",
			t.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339))
	}
	if !s.now().Before(expires) {
		return fmt.Errorf("expired %s", expires.UTC().Format(time.RFC3339))
	}
	v.Newest[key] = t
	return nil
}

func times(ann map[string]string) (created, expires time.Time, err error) {
	created, err = time.Parse(time.RFC3339, ann[ocispec.AnnotationCreated])
	if err != nil {
		return created, expires, fmt.Errorf("no %s", ocispec.AnnotationCreated)
	}
	expires, err = time.Parse(time.RFC3339, ann[AnnExpires])
	if err != nil {
		return created, expires, fmt.Errorf("no %s", AnnExpires)
	}
	return created, expires, nil
}

// split is a comma-separated annotation.
func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ParseIndex reads a package's signed index into the package's
// annotations and the version's builds. arch, when set, keeps the
// builds of that architecture alone. An index whose package is of a
// kind the agent does not know is refused (match.Catalog.Check).
func ParseIndex(pkg, ver string, body []byte, arch string) (*match.Package, *match.Version, error) {
	var idx ocispec.Index
	if err := json.Unmarshal(body, &idx); err != nil || idx.MediaType != ocispec.MediaTypeImageIndex {
		return nil, nil, errors.New("not an image index")
	}
	a := idx.Annotations
	switch {
	case a[AnnName] == "" || a[AnnVersion] == "":
		return nil, nil, fmt.Errorf("the index has no %s and %s: it does not say what it is the index of", AnnName, AnnVersion)
	case a[AnnName] != pkg || a[AnnVersion] != ver:
		return nil, nil, fmt.Errorf("the index is of %s %s, and was found as %s %s: an index counts only as what it was signed for",
			printable.Text(a[AnnName]), printable.Text(a[AnnVersion]), pkg, ver)
	}
	p := &match.Package{Name: pkg, Kind: a[AnnKind], Aliases: split(a[AnnAliases]), Mitigates: split(a[AnnMitigates]),
		Summary: a[ocispec.AnnotationTitle]}
	v := &match.Version{Version: ver, Builds: []match.Build{}, Withdrawn: printable.Text(a[AnnWithdrawn])}
	for _, m := range idx.Manifests {
		if m.MediaType != ocispec.MediaTypeImageManifest {
			return nil, nil, fmt.Errorf("a manifest of media type %q", printable.Text(m.MediaType))
		}
		b := match.Build{Name: m.Annotations[AnnVariant], Digest: m.Digest.String(), Mode: m.Annotations[AnnMode],
			Runtime: m.Annotations[AnnRuntime], Requires: m.Annotations[AnnRequires]}
		b.Tag = ver + "-" + b.Name
		if b.Mode == "" {
			b.Mode = match.Enforce
		}
		if m.Platform != nil {
			if m.Platform.OS != "linux" {
				continue
			}
			b.Arch = m.Platform.Architecture
		}
		if err := json.Unmarshal([]byte(m.Annotations[AnnBindsTo]), &b.BindsTo); err != nil {
			return nil, nil, fmt.Errorf("build %q: %s is no predicate", printable.Text(b.Name), AnnBindsTo)
		}
		if arch != "" && b.Arch != "" && b.Arch != arch {
			continue
		}
		v.Builds = append(v.Builds, b)
	}
	c := match.Catalog{Packages: []match.Package{*p}}
	c.Packages[0].Versions = []match.Version{*v}
	if err := c.Check(); err != nil {
		return nil, nil, err
	}
	return p, v, nil
}

func (s *Source) records(ctx context.Context, v *View) (bool, error) {
	ids := map[string]bool{}
	for key, idx := range v.Indexes {
		pkg, ver, _ := strings.Cut(key, ":")
		p, _, err := ParseIndex(pkg, ver, idx.Body, "")
		if err != nil {
			continue
		}
		for _, id := range p.Mitigates {
			ids[strings.ToUpper(id)] = true
		}
	}
	repo, err := s.Client.Repo(s.NS.Ref(RecordsRepository))
	if err != nil {
		return false, err
	}
	changed := false
	var errs []error
	for id := range ids {
		known := ""
		if old := v.Records[id]; old != nil {
			known = old.Digest
		}
		doc, err := registry.Signed(ctx, repo, strings.ToLower(id), known, RecordType, s.Keys)
		if registry.NotFound(err) {
			// Not there is no record: the package's need is unknown.
			if v.Records[id] != nil {
				delete(v.Records, id)
				changed = true
			}
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("record %s: %w", id, err))
			continue
		}
		if doc == nil {
			continue
		}
		r, err := predicate.ParseRecord(doc.Layer)
		if err != nil || !strings.EqualFold(r.ID, id) {
			errs = append(errs, fmt.Errorf("record %s (%s): not an OSV record of %s", id, doc.Digest, id))
			continue
		}
		modified := r.Modified
		if modified.IsZero() {
			errs = append(errs, fmt.Errorf("record %s (%s): no modified time", id, doc.Digest))
			continue
		}
		expires, err := time.Parse(time.RFC3339, doc.Parsed.Annotations[AnnExpires])
		if err != nil {
			errs = append(errs, fmt.Errorf("record %s (%s): no %s", id, doc.Digest, AnnExpires))
			continue
		}
		if last, ok := v.Newest["record "+id]; ok && modified.Before(last) {
			// Not a fetch that failed: the publisher set modified back.
			// Hosts that have the newer one refuse this one, so say so
			// plainly.
			kept := "this host has no record of it now"
			if old := v.Records[id]; old != nil {
				kept = "this host keeps using the record it has (" + old.Digest + ") until it expires " +
					old.Expires.UTC().Format(time.RFC3339)
			}
			errs = append(errs, fmt.Errorf("record %s: refused: the registry's record (%s) is modified %s, before %s "+
				"of the record this host accepted; %s. A record's modified must not go back: the publisher has to "+
				"publish it again with a modified time after %s", id, doc.Digest, modified.UTC().Format(time.RFC3339),
				last.UTC().Format(time.RFC3339), kept, last.UTC().Format(time.RFC3339)))
			continue
		}
		if err := s.fresh(v, "record "+id, modified, expires); err != nil {
			errs = append(errs, fmt.Errorf("record %s (%s): %w", id, doc.Digest, err))
			continue
		}
		v.Records[id] = &Signed{Digest: doc.Digest, Body: doc.Layer, Time: modified, Expires: expires}
		changed = true
	}
	for id := range v.Records {
		if !ids[id] {
			delete(v.Records, id)
			changed = true
		}
	}
	return changed, errors.Join(errs...)
}

// Catalog is the view as the matcher reads it, for the host's
// architecture: every package the entry point names, with the versions
// whose indexes have not expired. frozen says why nothing can be
// decided: no entry point, or one that expired. A package whose index
// does not hold to the catalog's shapes is left out, and said in skipped.
func (v *View) Catalog(arch string, now time.Time) (c *match.Catalog, frozen string, skipped []string) {
	c = &match.Catalog{}
	switch {
	case v.Entry == nil:
		return c, "nothing has been fetched from the registry yet", nil
	case !now.Before(v.Entry.Expires):
		return c, fmt.Sprintf("the registry's entry point (generation %d) expired %s", v.Entry.Generation,
			v.Entry.Expires.UTC().Format(time.RFC3339)), nil
	}
	c.Generation = v.Entry.Generation
	c.Listed = map[string]bool{}
	for _, ep := range v.Entry.Packages {
		c.Listed[ep.Package] = true
		for _, a := range ep.Aliases {
			c.Listed[a] = true
		}
	}
	for _, ep := range v.Entry.Packages {
		pk := match.Package{Name: ep.Package, Aliases: ep.Aliases}
		if len(ep.DisplayName) <= 64 && printable.Is(ep.DisplayName) {
			pk.Title = ep.DisplayName
		}
		var newest string
		for key, idx := range v.Indexes {
			pkg, ver, _ := strings.Cut(key, ":")
			if pkg != ep.Package || !now.Before(idx.Expires) {
				continue
			}
			p, ver2, err := ParseIndex(pkg, ver, idx.Body, arch)
			if err != nil {
				skipped = append(skipped, key+": "+err.Error())
				continue
			}
			pk.Versions = append(pk.Versions, *ver2)
			if newest == "" || version.Compare(version.SemVer, ver, newest) > 0 {
				newest = ver
				pk.Kind, pk.Mitigates, pk.Summary = p.Kind, p.Mitigates, p.Summary
				if len(p.Aliases) > 0 {
					pk.Aliases = p.Aliases
				}
			}
		}
		sort.Slice(pk.Versions, func(i, j int) bool {
			return version.Compare(version.SemVer, pk.Versions[i].Version, pk.Versions[j].Version) > 0
		})
		try := &match.Catalog{Packages: append(slices.Clone(c.Packages), pk)}
		if err := try.Check(); err != nil {
			skipped = append(skipped, ep.Package+": "+err.Error())
			continue
		}
		c.Packages = try.Packages
	}
	return c, "", skipped
}

// Records are the view's records that have not expired. Without a
// usable entry point, none are used.
func (v *View) RecordSet(now time.Time) *match.Records {
	if v.Entry == nil || !now.Before(v.Entry.Expires) {
		return match.NoRecords("the registry's entry point is not there or expired")
	}
	var recs []*predicate.Record
	for id, r := range v.Records {
		if !now.Before(r.Expires) {
			continue
		}
		if rec, err := predicate.ParseRecord(r.Body); err == nil && strings.EqualFold(rec.ID, id) {
			recs = append(recs, rec)
		}
	}
	return match.NewRecords(recs)
}
