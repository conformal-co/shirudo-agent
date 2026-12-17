// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

// A read of the counters that fails is an error, not "no counters",
// and "no counters" is an answer of its own.
func TestCounters(t *testing.T) {
	for name, tc := range map[string]struct {
		out     string
		audited uint64
		known   bool
		fails   bool
	}{
		"counters":         {`{"maps":[{"entries":[{"value":{"audited":3,"refused":1}},{"value":{"audited":4}}]}]}`, 7, true, false},
		"zero":             {`{"maps":[{"entries":[{"value":{"audited":0,"refused":0}}]}]}`, 0, true, false},
		"no audit field":   {`{"maps":[{"entries":[{"value":{"refused":9}}]}]}`, 0, false, false},
		"no maps":          {`{"maps":[]}`, 0, false, false},
		"not JSON":         {`shirudo: map busy`, 0, false, true},
		"empty":            {``, 0, false, true},
		"a negative count": {`{"audited":-1}`, 0, false, false},
	} {
		c, known, err := parseCounters([]byte(tc.out))
		if c.Audited != tc.audited || known != tc.known || (err != nil) != tc.fails {
			t.Errorf("%s: %+v, known %v, %v", name, c, known, err)
		}
	}
	dir := t.TempDir()
	script := func(name, body string) Exec {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return Exec{Bin: p}
	}
	ctx := context.Background()
	none := Exec{Packages: filepath.Join(dir, "packages")}
	with := func(e Exec) Exec { e.Packages = none.Packages; return e }
	if _, _, err := with(script("fails", `echo '{"audited":0}'; exit 1`)).Counters(ctx, "p", "1.0.0-a"); err == nil {
		t.Error("a shirudo that exits 1 gave counters")
	}
	// Without the package's directory, the package's name is asked.
	if c, known, err := with(script("works", `[ "$1 $2 $3 $4" = "upatch map p --json" ] && echo '{"audited":2}'`)).Counters(ctx, "p", "1.0.0-a"); err != nil || !known || c.Audited != 2 {
		t.Errorf("%+v %v %v", c, known, err)
	}
	// With it, each upatch the package loads, summed.
	up := filepath.Join(none.Packages, "p", "1.0.0-a", "upatches")
	os.MkdirAll(up, 0o755)
	for _, f := range []string{"one.upatch", "two.upatch", "one.unload.upatch"} {
		os.WriteFile(filepath.Join(up, f), nil, 0o644)
	}
	each := with(script("each", `case "$3" in one) echo '{"audited":2}';; two) echo '{"audited":5}';; *) exit 1;; esac`))
	if c, known, err := each.Counters(ctx, "p", "1.0.0-a"); err != nil || !known || c.Audited != 7 {
		t.Errorf("per upatch: %+v %v %v", c, known, err)
	}
	if _, _, err := (Exec{Bin: filepath.Join(dir, "absent"), Packages: none.Packages}).Counters(ctx, "q", "1.0.0-a"); err == nil {
		t.Error("a shirudo that is not there gave counters")
	}
	if _, _, err := script("option", `echo '{"audited":0}'`).Counters(ctx, "--all", "1.0.0-a"); err == nil {
		t.Error("a package name that is an option was passed on")
	}
}

// A runtime patch has no map: its hits are what the runtime loaders
// counted, one byte per hit in <package>.<euid>.audited or .refused. The
// audited file says that a process has the audit build, even at 0.
func TestRuntimeCounters(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "shirudo")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho '{\"schema\":1,\"maps\":[]}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rc := filepath.Join(dir, "shirudo-runtime-counters")
	e := Exec{Bin: bin, Packages: filepath.Join(dir, "packages"), RuntimeCounters: rc}
	ctx := context.Background()
	// No directory: made, nothing known yet.
	if c, known, err := e.Counters(ctx, "cve-1", "1.0.0-x-audit"); err != nil || known || c != (Counters{}) {
		t.Fatalf("no directory: %+v %v %v", c, known, err)
	}
	if fi, err := os.Stat(rc); err != nil || fi.Mode()&(os.ModePerm|os.ModeSticky) != 0o733|os.ModeSticky {
		t.Fatalf("directory: %v %v", fi, err)
	}
	uid := strconv.Itoa(os.Geteuid())
	put := func(name string, n int) {
		if err := os.WriteFile(filepath.Join(rc, name), bytes.Repeat([]byte("\n"), n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The audit build loaded, no hit yet: known, at 0.
	put("cve-1."+uid+".audited", 0)
	if c, known, err := e.Counters(ctx, "cve-1", "1.0.0-x-audit"); err != nil || !known || c != (Counters{}) {
		t.Errorf("loaded: %+v %v %v", c, known, err)
	}
	// Hits, refusals, and the files of other packages, one of whose
	// names begins with this one's.
	put("cve-1."+uid+".audited", 3)
	put("cve-1."+uid+".refused", 2)
	put("cve-1.extra."+uid+".audited", 7)
	put("cve-10."+uid+".audited", 5)
	put("cve-1."+uid+".audited.tmp", 9)
	if c, known, err := e.Counters(ctx, "cve-1", "1.0.0-x-audit"); err != nil || !known || c != (Counters{Audited: 3, Refused: 2}) {
		t.Errorf("hits: %+v %v %v", c, known, err)
	}
	// Only refusals (an enforce build): no audit counter.
	if c, known, err := e.Counters(ctx, "cve-10", "1.0.0-x"); err != nil || !known || c.Audited != 5 {
		t.Errorf("other package: %+v %v %v", c, known, err)
	}
	os.Remove(filepath.Join(rc, "cve-10."+uid+".audited"))
	put("cve-10."+uid+".refused", 1)
	if c, known, err := e.Counters(ctx, "cve-10", "1.0.0-x"); err != nil || known || c.Refused != 1 {
		t.Errorf("refusals only: %+v %v %v", c, known, err)
	}
	// A file named for another user than its owner, or not a file: the
	// count of that user is not known, which is an error.
	other := strconv.Itoa(os.Geteuid() + 1)
	put("cve-1."+other+".audited", 0)
	if _, _, err := e.Counters(ctx, "cve-1", "1.0.0-x-audit"); err == nil {
		t.Error("a file of another owner than its name says was counted")
	}
	os.Remove(filepath.Join(rc, "cve-1."+other+".audited"))
	os.Remove(filepath.Join(rc, "cve-1."+uid+".refused"))
	if err := os.Symlink("/dev/null", filepath.Join(rc, "cve-1."+uid+".refused")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Counters(ctx, "cve-1", "1.0.0-x-audit"); err == nil {
		t.Error("a symbolic link was counted")
	}
	// A directory anyone may list or remove from is not taken.
	if err := os.Chmod(rc, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Counters(ctx, "cve-1", "1.0.0-x-audit"); err == nil {
		t.Error("a directory of mode 0777 was taken")
	}
}

// bpm install reaches a registry as the agent does: plain http to the
// loopback address, https everywhere else, whatever BPM_OCI_SCHEME the
// agent itself was started with.
func TestInstallScheme(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "shirudo")
	// Fails as upstream does when the scheme is not the registry's: the
	// stand-in registry speaks plain http on the loopback address only.
	body := `#!/bin/sh
echo "$BPM_OCI_SCHEME $*" >> "` + filepath.Join(dir, "calls") + `"
case "$3" in
oci://127.0.0.1:*|oci://localhost:*|oci://\[::1\]:*) [ "$BPM_OCI_SCHEME" = http ] ;;
*) [ "$BPM_OCI_SCHEME" = https ] ;;
esac
`
	if err := os.WriteFile(bin, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	e := Exec{Bin: bin}
	ctx := context.Background()
	for _, inherited := range []string{"", "http", "https"} {
		t.Setenv("BPM_OCI_SCHEME", inherited)
		for _, ref := range []string{
			"oci://127.0.0.1:5000/lab/exec-guard:2.0.1-a",
			"oci://localhost:5000/lab/exec-guard:2.0.1-a",
			"oci://[::1]:5000/lab/exec-guard:2.0.1-a",
			"oci://registry.lab/lab/exec-guard:2.0.1-a",
			"oci://127.0.0.1.example.com/lab/exec-guard:2.0.1-a",
		} {
			if err := e.Install(ctx, ref); err != nil {
				t.Errorf("inherited %q: %v", inherited, err)
			}
		}
	}
	for name, tc := range map[string]struct {
		env  []string
		ref  string
		want []string
	}{
		"loopback": {[]string{"A=1"}, "oci://127.0.0.1:5000/ns/p:1.0.0-a", []string{"A=1", "BPM_OCI_SCHEME=http"}},
		"name":     {[]string{"A=1"}, "oci://registry.lab/ns/p:1.0.0-a", []string{"A=1", "BPM_OCI_SCHEME=https"}},
		"replaced": {[]string{"BPM_OCI_SCHEME=http", "A=1", "BPM_OCI_SCHEME="}, "oci://registry.lab:443/ns/p:1.0.0-a", []string{"A=1", "BPM_OCI_SCHEME=https"}},
		"no port":  {nil, "oci://localhost/ns/p:1.0.0-a", []string{"BPM_OCI_SCHEME=http"}},
	} {
		if got := installEnv(tc.env, tc.ref); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	// The other commands reach no registry and keep the agent's environment.
	t.Setenv("BPM_OCI_SCHEME", "http")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n[ \"$BPM_OCI_SCHEME\" = http ]\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := e.Uninstall(ctx, "p"); err != nil {
		t.Errorf("uninstall: %v", err)
	}
}

// A change runs to its end once it has begun: the agent told to stop
// cancels ctx, and a bpm install or uninstall killed halfway would leave
// an upatch loaded that bpm does not list.
func TestChangeOutlivesCancel(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "shirudo")
	done := filepath.Join(dir, "done")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nsleep 1\necho \"$2\" >> "+done+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e := Exec{Bin: bin}
	for _, change := range []func(context.Context) error{
		func(ctx context.Context) error { return e.Install(ctx, "oci://registry.lab/ns/p:1.0.0-a") },
		func(ctx context.Context) error { return e.Uninstall(ctx, "p") },
	} {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		if err := change(ctx); err != nil {
			t.Errorf("cancelled while it ran: %v", err)
		}
		cancel()
	}
	if b, _ := os.ReadFile(done); string(b) != "install\nuninstall\n" {
		t.Errorf("what ran to its end: %q", b)
	}
	// A timeout still ends a change that hangs.
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := (Exec{Bin: bin, Timeout: 200 * time.Millisecond}).Uninstall(context.Background(), "p"); err == nil {
		t.Error("a change past the timeout answered nil")
	}
}
