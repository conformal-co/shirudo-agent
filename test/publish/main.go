// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// publish puts the test fixtures into a test registry as the shields
// repository's publisher puts packages into the real one
// (docs/registry.md), signed with a throwaway ML-DSA-87 key whose public
// key it writes out. It is for test/stub-e2e.sh and other tests, never
// for a registry hosts use.
//
//	go run ./test/publish -registry oci://127.0.0.1:PORT/lab -keys KEYS.pem \
//	    [-catalog testdata/e2e/catalog.json] [-records testdata/e2e/records] [-generation N]
//
// The records of the fixture are merged into one record per id a package
// mitigates, as `shirudo-agent records build` writes them.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

func main() {
	reg := flag.String("registry", "", "oci://<registry>/<namespace>")
	keys := flag.String("keys", "", "where the throwaway public key is written (PEM)")
	catPath := flag.String("catalog", "testdata/e2e/catalog.json", "the packages")
	recDir := flag.String("records", "testdata/e2e/records", "OSV records, merged per id a package mitigates")
	gen := flag.Int64("generation", time.Now().Unix(), "the entry point's generation")
	flag.Parse()
	if err := run(*reg, *keys, *catPath, *recDir, *gen); err != nil {
		fmt.Fprintln(os.Stderr, "publish:", err)
		os.Exit(1)
	}
}

func run(reg, keys, catPath, recDir string, gen int64) error {
	ns, err := registry.ParseNamespace(reg)
	if err != nil {
		return err
	}
	if keys == "" {
		return fmt.Errorf("-keys is missing")
	}
	data, err := os.ReadFile(catPath)
	if err != nil {
		return err
	}
	var cat match.Catalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return err
	}
	if err := cat.Check(); err != nil {
		return err
	}
	recs, err := merged(&cat, recDir)
	if err != nil {
		return err
	}
	s, pemKey, err := sig.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.WriteFile(keys, pemKey, 0o644); err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := feed.Publish(context.Background(), &registry.Client{UserAgent: "shirudo-agent-test"}, ns, &cat, recs, nil, s,
		gen, now, 30*24*time.Hour); err != nil {
		return err
	}
	fmt.Printf("published %d packages and %d records to %s, generation %d\n", len(cat.Packages), len(recs), ns, gen)
	return nil
}

// merged is one record per id the packages mitigate: the affected
// entries of every record of the directory that is that id or names it.
func merged(cat *match.Catalog, dir string) ([][]byte, error) {
	names, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	type rec struct {
		ID       string            `json:"id"`
		Modified string            `json:"modified"`
		Aliases  []string          `json:"aliases"`
		Upstream []string          `json:"upstream"`
		Affected []json.RawMessage `json:"affected"`
	}
	var all []rec
	for _, n := range names {
		data, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		var r rec
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		all = append(all, r)
	}
	var ids []string
	for _, p := range cat.Packages {
		for _, id := range p.Mitigates {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	var out [][]byte
	for _, id := range ids {
		m := rec{ID: id}
		found := false
		for _, r := range all {
			if !strings.EqualFold(r.ID, id) && !slices.ContainsFunc(append(r.Aliases, r.Upstream...),
				func(a string) bool { return strings.EqualFold(a, id) }) {
				continue
			}
			found = true
			m.Affected = append(m.Affected, r.Affected...)
			if r.Modified > m.Modified {
				m.Modified = r.Modified
			}
		}
		if !found {
			continue
		}
		doc, err := json.Marshal(map[string]any{"schema_version": "1.6.0", "id": m.ID, "modified": m.Modified, "affected": m.Affected})
		if err != nil {
			return nil, err
		}
		out = append(out, doc)
	}
	return out, nil
}
