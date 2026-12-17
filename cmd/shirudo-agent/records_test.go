// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/records"
)

// noFeeds answers every lookup with "not there", and has the Debian
// tracker, which is always there, without a word on any CVE.
type noFeeds struct{}

func (noFeeds) Get(_ context.Context, u string) ([]byte, int, error) {
	if u == records.DebianTracker {
		return []byte(`{"hello": {}}`), 200, nil
	}
	return nil, 404, nil
}
func (noFeeds) Post(context.Context, string, []byte) ([]byte, int, error) {
	return []byte("{}"), 200, nil
}

const handSpec = `{"cves": [{"id": "CVE-2026-0001", "modified": "2026-11-29T00:00:00Z", "affected": [
 {"package": {"purl": "pkg:generic/example"},
  "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}],
  "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}}]}]}`

func withFeeds(t *testing.T, f records.Fetcher) {
	old := recordsFetcher
	recordsFetcher = func(string) records.Fetcher { return f }
	t.Cleanup(func() { recordsFetcher = old })
}

func writeSpec(t *testing.T, dir, spec string) string {
	t.Helper()
	path := filepath.Join(dir, "cves.json")
	if err := os.WriteFile(path, []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRecordsBuild(t *testing.T) {
	withFeeds(t, noFeeds{})
	dir := t.TempDir()
	spec := writeSpec(t, dir, handSpec)
	out := filepath.Join(dir, "out")
	if rc := recordsBuild([]string{"--spec", spec, "--quiet", "-o", out}); rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	for _, f := range []string{filepath.Join(out, "CVE-2026-0001.json")} {
		if _, err := os.Stat(f); err != nil {
			t.Error(err)
		}
	}
}

// A write that fails is a build that failed: no "N records in DIR".
func TestRecordsBuildWriteFails(t *testing.T) {
	withFeeds(t, noFeeds{})
	for _, c := range []struct {
		name string
		prep func(t *testing.T, out string)
	}{
		// Not by permission bits: the tests may run as root.
		{"the output directory is a file", func(t *testing.T, out string) {
			if err := os.WriteFile(out, nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"a record cannot be replaced", func(t *testing.T, out string) {
			if err := os.MkdirAll(filepath.Join(out, "CVE-2026-0001.json", "x"), 0o755); err != nil {
				t.Fatal(err)
			}
			stale := `{"schema_version": "1.6.0", "id": "CVE-2025-0001", "modified": "2026-01-01T00:00:00Z", "affected": []}`
			if err := os.WriteFile(filepath.Join(out, "CVE-2025-0001.json"), []byte(stale), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		dir := t.TempDir()
		spec := writeSpec(t, dir, handSpec)
		out := filepath.Join(dir, "out")
		c.prep(t, out)
		if rc := recordsBuild([]string{"--spec", spec, "--quiet", "-o", out}); rc == 0 {
			t.Errorf("%s: exit 0", c.name)
		}
	}
}

// With a source the list names gone, the build fails; --keep-going
// builds the rest, and still fails.
func TestRecordsBuildSourceGone(t *testing.T) {
	withFeeds(t, noFeeds{})
	two := `{"cves": [{"id": "CVE-2026-0002", "redhat": {"components": ["kernel"]}},` +
		handSpec[len(`{"cves": [`):]
	for _, keep := range []bool{false, true} {
		dir := t.TempDir()
		spec := writeSpec(t, dir, two)
		out := filepath.Join(dir, "out")
		args := []string{"--spec", spec, "--quiet", "-o", out}
		if keep {
			args = append(args, "--keep-going")
		}
		if rc := recordsBuild(args); rc != 1 {
			t.Errorf("keep-going %v: exit %d, want 1", keep, rc)
		}
		_, err := os.Stat(filepath.Join(out, "CVE-2026-0001.json"))
		if keep != (err == nil) {
			t.Errorf("keep-going %v: the record that built: %v", keep, err)
		}
	}
}

// A record that has lost a package the directory's record has is not
// written, unless told.
func TestRecordsBuildShrink(t *testing.T) {
	withFeeds(t, noFeeds{})
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	both := `{"cves": [{"id": "CVE-2026-0001", "modified": "2026-11-29T00:00:00Z", "affected": [
	 {"package": {"purl": "pkg:generic/example"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2"}]}],
  "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}},
	 {"package": {"purl": "pkg:generic/other"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3"}]}], "database_specific": {"source": "shirudo", "urls": ["https://example.org/advisory"]}}]}]}`
	if rc := recordsBuild([]string{"--spec", writeSpec(t, dir, both), "--quiet", "-o", out}); rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	before, err := os.ReadFile(filepath.Join(out, "CVE-2026-0001.json"))
	if err != nil {
		t.Fatal(err)
	}
	spec := writeSpec(t, dir, handSpec)
	if rc := recordsBuild([]string{"--spec", spec, "--quiet", "-o", out}); rc != 1 {
		t.Errorf("a record without pkg:generic/other: exit %d, want 1", rc)
	}
	after, _ := os.ReadFile(filepath.Join(out, "CVE-2026-0001.json"))
	if string(after) != string(before) {
		t.Error("the record was replaced")
	}
	if rc := recordsBuild([]string{"--spec", spec, "--quiet", "--allow-shrink", "-o", out}); rc != 0 {
		t.Errorf("--allow-shrink: exit %d", rc)
	}
	if after, _ = os.ReadFile(filepath.Join(out, "CVE-2026-0001.json")); string(after) == string(before) {
		t.Error("--allow-shrink: the record was not replaced")
	}
}

// A record built with an earlier modified time than the one in DIR is
// written with a warning: hosts that have that one refuse it.
func TestRecordsBuildBackwards(t *testing.T) {
	withFeeds(t, noFeeds{})
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if rc := recordsBuild([]string{"--spec", writeSpec(t, dir, handSpec), "--quiet", "-o", out}); rc != 0 {
		t.Fatalf("exit %d", rc)
	}
	older := strings.Replace(handSpec, "2026-11-29T00:00:00Z", "2026-11-01T00:00:00Z", 1)
	var rc int
	msg := stderr(t, func() { rc = recordsBuild([]string{"--spec", writeSpec(t, dir, older), "--quiet", "-o", out}) })
	if rc != 0 || !strings.Contains(msg, "CVE-2026-0001: modified 2026-11-01T00:00:00Z goes back") {
		t.Errorf("exit %d, %q", rc, msg)
	}
}

func stderr(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stderr
	r, w, _ := os.Pipe()
	os.Stderr = w
	f()
	w.Close()
	os.Stderr = old
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestRecordsCheck(t *testing.T) {
	dir := t.TempDir()
	spec := writeSpec(t, dir, handSpec)
	cases := filepath.Join(dir, "hand-cases.json")
	write := func(s string) {
		if err := os.WriteFile(cases, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"CVE-2026-0001": {"pkg:generic/example": {"affected": ["1.1"], "not_affected": ["1.2"]}}}`)
	if rc := recordsCheck([]string{"--spec", spec, "--cases", cases}); rc != 0 {
		t.Fatalf("cases that hold: exit %d", rc)
	}
	write(`{"CVE-2026-0001": {"pkg:generic/example": {"affected": ["1.2"], "not_affected": ["1.1"]}}}`)
	if rc := recordsCheck([]string{"--spec", spec, "--cases", cases}); rc != 1 {
		t.Fatalf("cases on the wrong side: exit %d", rc)
	}
	write(`{}`)
	if rc := recordsCheck([]string{"--spec", spec, "--cases", cases}); rc != 1 {
		t.Fatalf("no cases: exit %d", rc)
	}
	if rc := recordsCheck([]string{"--spec", spec}); rc != 2 {
		t.Fatalf("without --cases: exit %d", rc)
	}
}
