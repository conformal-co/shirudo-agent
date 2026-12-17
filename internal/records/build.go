// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package records

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/predicate"
)

// Where the sources are read from.
const (
	osvVulns = "https://api.osv.dev/v1/vulns/"
	osvQuery = "https://api.osv.dev/v1/query"
	vexBase  = "https://security.access.redhat.com/data/csaf/v2/vex/"
)

// maxPages bounds the pages read of one advisory query.
const maxPages = 200

// VEXURL is where Red Hat publishes the VEX document of a CVE.
func VEXURL(cve string) string {
	year := strings.Split(cve, "-")[1]
	return vexBase + year + "/" + strings.ToLower(cve) + ".json"
}

// Builder builds records.
type Builder struct {
	Fetcher Fetcher
	// Log is told what was read, skipped and left out; nil: nothing.
	Log func(format string, args ...any)
	// KeepGoing leaves out a CVE that fails and builds the rest; Build
	// then returns the records together with the errors.
	KeepGoing bool

	// queried are the advisories of the packages asked for so far: a
	// kernel has hundreds, and every CVE of the list that names the
	// package would download them again.
	queried map[Advisory][]*osvRecord
	// tracker is what the Debian security tracker says is not affected,
	// read once in a build: it holds every package and every issue.
	tracker map[string][]Affected
}

// Build builds the record of each CVE of the spec, in the spec's
// order. A source that fails, fails the build with an error naming its
// URL. So does a source the spec names that is not there or has
// nothing to say: an id under "osv" without a record or without an
// entry, a package under "advisories" without any advisory, "redhat"
// without a document or without an entry for the CVE. A record that
// silently lacks a source reads, on a host, as "nothing is known", and
// nobody would notice. The Debian security tracker, read once, must be
// there. The lookups made for every CVE (its own id, Ubuntu's and
// Debian's record, Ubuntu's VEX document) may come back empty-handed,
// and so may a package whose advisories do not name the CVE yet; a
// record needs one source with an entry.
func Build(ctx context.Context, f Fetcher, spec *Spec, log func(format string, args ...any)) ([]*Record, error) {
	return (&Builder{Fetcher: f, Log: log}).Build(ctx, spec)
}

// Build is Build with the builder's options.
func (b *Builder) Build(ctx context.Context, spec *Spec) ([]*Record, error) {
	var recs []*Record
	var errs []error
	for i := range spec.CVEs {
		r, err := b.cve(ctx, &spec.CVEs[i])
		if err != nil {
			err = fmt.Errorf("%s: %w", spec.CVEs[i].ID, err)
			if !b.KeepGoing || ctx.Err() != nil {
				return nil, err
			}
			b.logf("%v: left out", err)
			errs = append(errs, err)
			continue
		}
		recs = append(recs, r)
	}
	return recs, errors.Join(errs...)
}

func (b *Builder) logf(format string, args ...any) {
	if b.Log != nil {
		b.Log(format, args...)
	}
}

// get reads a document; found is false for a 404.
func (b *Builder) get(ctx context.Context, u string) (body []byte, found bool, err error) {
	body, status, err := b.Fetcher.Get(ctx, u)
	switch {
	case err != nil:
		return nil, false, fmt.Errorf("GET %s: %w", u, err)
	case status == http.StatusNotFound:
		return nil, false, nil
	case status != http.StatusOK:
		return nil, false, fmt.Errorf("GET %s: status %d", u, status)
	}
	return body, true, nil
}

// osvRecord is a published OSV record: what links it to others, and
// its entries as predicates.
type osvRecord struct {
	ID       string   `json:"id"`
	Modified string   `json:"modified"`
	Summary  string   `json:"summary"`
	Aliases  []string `json:"aliases"`
	Related  []string `json:"related"`
	Upstream []string `json:"upstream"`

	predicates []predicate.Predicate
}

func parseOSV(raw []byte) (*osvRecord, error) {
	var r osvRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.ID == "" {
		return nil, fmt.Errorf("a record without an id")
	}
	p, err := predicate.ParseRecord(raw)
	if err != nil {
		return nil, fmt.Errorf("not an OSV record: %w", err)
	}
	r.predicates = p.Predicates()
	return &r, nil
}

// names is whether the record is the CVE's or says it is about it.
func (r *osvRecord) names(cve string, related bool) bool {
	if r.ID == cve || slices.Contains(r.Aliases, cve) || slices.Contains(r.Upstream, cve) {
		return true
	}
	return related && slices.Contains(r.Related, cve)
}

// languageAdvisory is whether an id is a language ecosystem's advisory,
// which is read when a fetched record links to it.
func languageAdvisory(id string) bool {
	for _, pre := range []string{"GHSA-", "PYSEC-", "RUSTSEC-", "GO-"} {
		if strings.HasPrefix(id, pre) {
			return osvID.MatchString(id)
		}
	}
	return false
}

// stamp is a time as records carry it: RFC 3339, UTC, whole seconds.
func stamp(s string) (time.Time, string, bool) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, "", false
	}
	t = t.UTC().Truncate(time.Second)
	return t, t.Format("2006-01-02T15:04:05Z"), true
}

// merge collects one CVE's record from its sources.
type merge struct {
	b                *Builder
	cve              string
	affected         []Affected
	kernelAdvisories map[string]bool
	sources          map[string]Source
	aliases          map[string]bool
	summaries        []string
	newest           time.Time
	origin           Origin
}

func (m *merge) source(id, u, modified string) {
	s := Source{ID: id, URL: u}
	if t, text, ok := stamp(modified); ok {
		s.Modified = text
		if t.After(m.newest) {
			m.newest = t
		}
	} else if modified != "" {
		m.b.logf("%s: %s: modified %q is not a time", m.cve, u, modified)
	}
	m.sources[id] = s
}

// osv takes a published record in and returns the number of its entries.
func (m *merge) osv(r *osvRecord) int {
	u := osvVulns + url.PathEscape(r.ID)
	m.source(r.ID, u, r.Modified)
	es := fromPredicates(r.predicates, r.ID)
	m.affected = append(m.affected, es...)
	// A record of the CVE alone speaks for it; a distribution's
	// advisory covers many CVEs under one summary.
	if r.ID == m.cve || slices.Contains(r.Aliases, m.cve) {
		m.summaries = append(m.summaries, r.Summary)
		for _, a := range append([]string{r.ID}, r.Aliases...) {
			if a != m.cve && osvID.MatchString(a) {
				m.aliases[a] = true
			}
		}
	}
	m.b.logf("%s: %s: %d entries", m.cve, u, len(es))
	return len(es)
}

// fetchOSV reads the record of an id; nil when OSV.dev has none.
func (b *Builder) fetchOSV(ctx context.Context, cve, id string) (*osvRecord, error) {
	u := osvVulns + url.PathEscape(id)
	body, found, err := b.get(ctx, u)
	if err != nil {
		return nil, err
	}
	if !found {
		b.logf("%s: %s: not found", cve, u)
		return nil, nil
	}
	r, err := parseOSV(body)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", u, err)
	}
	if r.ID != id {
		return nil, fmt.Errorf("%s: the record is %q", u, r.ID)
	}
	return r, nil
}

// advisories are the advisories of a package that name the CVE. A
// package without any advisory is an error: the feed, or the package's
// name in it, is not what the list takes it for. A package none of
// whose advisories names the CVE has no advisory for it yet.
func (b *Builder) advisories(ctx context.Context, cve string, a Advisory) ([]*osvRecord, error) {
	all, asked := b.queried[a]
	if !asked {
		var err error
		if all, err = b.query(ctx, a); err != nil {
			return nil, err
		}
		if b.queried == nil {
			b.queried = map[Advisory][]*osvRecord{}
		}
		b.queried[a] = all
	}
	var out []*osvRecord
	for _, r := range all {
		if r.names(cve, true) {
			out = append(out, r)
		}
	}
	b.logf("%s: %s %s: %d of %d advisories name it", cve, a.Ecosystem, a.Name, len(out), len(all))
	return out, nil
}

// query reads every advisory of a package, page by page.
func (b *Builder) query(ctx context.Context, a Advisory) ([]*osvRecord, error) {
	var out []*osvRecord
	what := fmt.Sprintf("POST %s for %s %s", osvQuery, a.Ecosystem, a.Name)
	token := ""
	for page := 0; ; page++ {
		if page == maxPages {
			return nil, fmt.Errorf("%s: more than %d pages", what, maxPages)
		}
		q := map[string]any{"package": map[string]string{"ecosystem": a.Ecosystem, "name": a.Name}}
		if token != "" {
			q["page_token"] = token
		}
		req, _ := json.Marshal(q)
		body, status, err := b.Fetcher.Post(ctx, osvQuery, req)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("%s: status %d", what, status)
		}
		var resp struct {
			Vulns []json.RawMessage `json:"vulns"`
			Next  string            `json:"next_page_token"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("%s: %v", what, err)
		}
		for _, raw := range resp.Vulns {
			r, err := parseOSV(raw)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", what, err)
			}
			out = append(out, r)
		}
		if resp.Next == "" {
			if len(out) == 0 {
				return nil, fmt.Errorf("%s: no advisory at all, and \"advisories\" lists the package", what)
			}
			return out, nil
		}
		token = resp.Next
	}
}

func (b *Builder) cve(ctx context.Context, c *CVE) (*Record, error) {
	if b.Fetcher == nil {
		return nil, fmt.Errorf("no fetcher")
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	m := &merge{b: b, cve: c.ID, sources: map[string]Source{}, aliases: map[string]bool{}}
	if t, _, ok := stamp(c.Modified); ok {
		m.newest = t
	}

	// OSV.dev by id, then the language advisories those records name.
	seen := map[string]bool{}
	var first []*osvRecord
	implicit := []string{c.ID, "UBUNTU-" + c.ID, "DEBIAN-" + c.ID}
	for i, id := range append(implicit, c.OSV...) {
		if seen[id] {
			continue
		}
		seen[id] = true
		listed := i >= len(implicit)
		r, err := b.fetchOSV(ctx, c.ID, id)
		if err != nil {
			return nil, err
		}
		if r == nil {
			if listed {
				return nil, fmt.Errorf("%s: not found, and \"osv\" names it", osvVulns+url.PathEscape(id))
			}
			continue
		}
		if !r.names(c.ID, true) {
			b.logf("%s: %s does not name it", c.ID, id)
		}
		first = append(first, r)
		if n := m.osv(r); n == 0 && listed {
			return nil, fmt.Errorf("%s: no entry matching reads, and \"osv\" names it", osvVulns+url.PathEscape(id))
		}
	}
	for _, r := range first {
		for _, id := range append(append(append([]string{}, r.Aliases...), r.Related...), r.Upstream...) {
			if seen[id] || !languageAdvisory(id) {
				continue
			}
			seen[id] = true
			l, err := b.fetchOSV(ctx, c.ID, id)
			if err != nil {
				return nil, err
			}
			if l == nil {
				continue
			}
			if !l.names(c.ID, false) {
				b.logf("%s: %s, linked from %s, is about something else: left out", c.ID, id, r.ID)
				continue
			}
			m.osv(l)
		}
	}

	for _, a := range c.Advisories {
		rs, err := b.advisories(ctx, c.ID, a)
		if err != nil {
			return nil, err
		}
		for _, r := range rs {
			if a.Name == "kernel" {
				if m.kernelAdvisories == nil {
					m.kernelAdvisories = make(map[string]bool)
				}
				m.kernelAdvisories[r.ID] = true
			}
			if !seen[r.ID] {
				seen[r.ID] = true
				m.osv(r)
			}
		}
	}

	if err := b.ubuntu(ctx, m); err != nil {
		return nil, err
	}

	if c.RedHat != nil {
		u := VEXURL(c.ID)
		body, found, err := b.get(ctx, u)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("GET %s: not found, and \"redhat\" asks for it", u)
		}
		v, err := convertVEX(body, c.RedHat.Components)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", u, err)
		}
		if !strings.EqualFold(v.cve, c.ID) {
			return nil, fmt.Errorf("%s: the document is about %q", u, v.cve)
		}
		if v.products == 0 {
			return nil, fmt.Errorf("%s: no product of the document has a CPE", u)
		}
		if len(v.affected) == 0 && len(v.investigating) == 0 {
			return nil, fmt.Errorf("%s: nothing about %s in a release the distro table has", u,
				orAll(strings.Join(c.RedHat.Components, ", ")))
		}
		m.source(VEXSource(c.ID), u, v.modified)
		m.affected = append(m.affected, v.affected...)
		m.origin.UnderInvestigation = v.investigating
		m.summaries = append(m.summaries, v.title)
		b.logf("%s: %s: %d entries, %d under investigation", c.ID, u, len(v.affected), len(v.investigating))
	}

	if err := b.debian(ctx, m); err != nil {
		return nil, err
	}

	m.affected = append(m.affected, c.Affected...)
	m.summaries = append(m.summaries, c.Summary)
	return m.record()
}

// ubuntu reads Ubuntu's VEX document of the CVE, which may not be there:
// Ubuntu has no word on a CVE of nothing it ships.
func (b *Builder) ubuntu(ctx context.Context, m *merge) error {
	u := UbuntuVEXURL(m.cve)
	body, found, err := b.get(ctx, u)
	if err != nil {
		return err
	}
	if !found {
		b.logf("%s: %s: not found", m.cve, u)
		return nil
	}
	v, err := convertUbuntuVEX(body, m.cve)
	if err != nil {
		return fmt.Errorf("%s: %v", u, err)
	}
	m.source(UbuntuVEXSource(m.cve), u, v.modified)
	m.affected = append(m.affected, v.affected...)
	b.logf("%s: %s: %d entries", m.cve, u, len(v.affected))
	return nil
}

func orAll(s string) string {
	if s == "" {
		return "any package"
	}
	return s
}

func (m *merge) record() (*Record, error) {
	r := &Record{SchemaVersion: SchemaVersion, ID: m.cve, Affected: normalise(kernelRanges(m.affected, m.kernelAdvisories))}
	if len(r.Affected) == 0 && len(m.origin.UnderInvestigation) == 0 {
		return nil, fmt.Errorf("no source has an entry matching reads")
	}
	for i := range r.Affected {
		if err := r.Affected[i].checkEvents(); err != nil {
			return nil, fmt.Errorf("from %s: %v", r.Affected[i].source(), err)
		}
	}
	if m.newest.IsZero() {
		return nil, fmt.Errorf("no source gives a modified time")
	}
	r.Modified = m.newest.Format("2006-01-02T15:04:05Z")
	for a := range m.aliases {
		r.Aliases = append(r.Aliases, a)
	}
	sort.Strings(r.Aliases)
	for _, s := range m.summaries {
		if s = strings.TrimSpace(s); s != "" {
			r.Summary = s
			break
		}
	}
	for _, s := range m.sources {
		m.origin.Sources = append(m.origin.Sources, s)
	}
	sort.Slice(m.origin.Sources, func(i, j int) bool { return m.origin.Sources[i].ID < m.origin.Sources[j].ID })
	if len(m.origin.Sources) > 0 || len(m.origin.UnderInvestigation) > 0 {
		o := m.origin
		r.DatabaseSpecific = &o
	}
	return r, nil
}
