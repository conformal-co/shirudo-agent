// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseInstallerFile(t *testing.T) {
	p, err := Parse([]byte("[auto]\ncve = \"on\"\nruntime = \"ask\"\nhardening = \"audit\"\npromote_after = \"7d\"\nmajors = \"ask\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.CVE != On || p.Runtime != Ask || p.Hardening != Audit || p.PromoteAfter != 7*24*time.Hour || p.Majors != Ask {
		t.Fatalf("%+v", p)
	}
	q, err := Parse([]byte(p.String()))
	if err != nil || q.String() != p.String() {
		t.Fatalf("round trip: %v\n%s", err, q.String())
	}
}

func TestParseRefuses(t *testing.T) {
	for _, s := range []string{"[auto]\ncve = \"maybe\"", "[auto]\ncev = \"on\"", "[x]\n", "[auto]\nmajors = \"audit\"",
		"[auto]\npromote_after = \"soon\"", "[registry]\ncatalog = \"http://x\"", "[auto]\ncve = on"} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("took %q", s)
		}
	}
}

func TestParseOptional(t *testing.T) {
	p, err := Parse([]byte("# all defaults but one\n[auto]\nexclude = [\"example-hardening\", 'app-sandbox'] # never\n[registry]\ninterval = \"30m\"\n"))
	if err != nil || len(p.Exclude) != 2 || p.Interval != 30*time.Minute || p.CVE != On {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestRegistry(t *testing.T) {
	p := Default()
	if p.Registry != "oci://registry.conformal.co/conformal" || p.Keys != "/etc/shirudo/data-keys.pem" {
		t.Fatalf("defaults: %+v", p)
	}
	p, err := Parse([]byte("[registry]\nurl = \"oci://127.0.0.1:5000/lab\"\nkeys = \"/etc/k.pem\"\ncredentials = \"/etc/c\"\n"))
	if err != nil || p.Registry != "oci://127.0.0.1:5000/lab" || p.Keys != "/etc/k.pem" || p.Credentials != "/etc/c" {
		t.Fatalf("%v %+v", err, p)
	}
	q, err := Parse([]byte(p.String()))
	if err != nil || q.String() != p.String() {
		t.Fatalf("round trip: %v\n%s", err, q.String())
	}
	// A trailing slash names the same namespace, as the view does.
	if p, err := Parse([]byte("[registry]\nurl = \"oci://mirror.example/ns/\"\n")); err != nil || p.Registry != "oci://mirror.example/ns" {
		t.Errorf("a trailing slash: %v %q", err, p.Registry)
	}
	for _, s := range []string{"[registry]\nurl = \"https://x/y\"", "[registry]\nurl = \"oci://x/Y\"", "[registry]\nkeys = \"k.pem\"",
		"[registry]\ncatalog = \"https://x/catalog.json\"", "[registry]\nsignatures = \"off\"",
		"[registry]\nmax_age = \"0\"", "[parameters.example-hardening]\nx = \"1\""} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("took %q", s)
		}
	}
}

// The policy names the registry and the keys its documents are checked
// with: it is read only when it is the operator's.
func TestLoadIsTheOperators(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{dir, filepath.Dir(dir)} {
		os.Chmod(d, 0o755) // whatever the umask
	}
	path := filepath.Join(dir, "policy.toml")
	if p, err := Load(path); err != nil || p.String() != Default().String() {
		t.Fatalf("a missing policy is the default: %v", err)
	}
	if err := os.WriteFile(path, []byte("[registry]\nkeys = \"/srv/k.pem\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if p, err := Load(path); err != nil || p.Keys != "/srv/k.pem" {
		t.Fatalf("%v %+v", err, p)
	}
	os.Chmod(path, 0o664)
	if _, err := Load(path); err == nil {
		t.Error("a policy its group can write was read")
	}
	os.Chmod(path, 0o644)
	os.Chmod(dir, 0o777)
	if _, err := Load(path); err == nil {
		t.Error("a policy in a directory anybody can write was read")
	}
}

// A table or key the agent does not read is refused, and the error
// names it: a policy is not used in part.
func TestParseUnknownKeys(t *testing.T) {
	for doc, want := range map[string]string{
		"[auto]\ncve = \"on\"\n[mirrors.eu]\nurl = \"oci://mirror.example/ns\"\n": "unknown key mirrors.eu:",
		"[auto]\ncve = \"on\"\nlegacy = \"audit\"\n":                              "unknown key auto.legacy:",
		"[registry]\nurl = \"oci://r/ns\"\nmirror = \"x\"\n":                      "unknown key registry.mirror:",
		"verbose = true\n": "unknown key verbose:",
		"[auto]\nlegacy = \"on\"\n[mirrors.eu]\nkeys = \"/k\"\n[mirrors.us]\n": "unknown keys auto.legacy, mirrors.eu, mirrors.us:",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", doc, err, want)
		}
	}
}
