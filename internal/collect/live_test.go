// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// An interpreter that inventory-live saw run, with no process left, marks
// the language trees it uses in use: what it read() never shows up in
// inv_seen.
func TestLiveInterpreterRescan(t *testing.T) {
	dir := t.TempDir()
	w := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755)
		os.WriteFile(filepath.Join(dir, p), []byte(s), 0o755)
	}
	w("usr/bin/python3.12", "not an ELF, just the interpreter's path")
	w("usr/lib/python3.12/site-packages/Flask-2.2.0.dist-info/METADATA", "Name: Flask\nVersion: 2.2.0\n")
	w("usr/lib/x/libgone.so", "x")
	var st syscall.Stat_t
	syscall.Stat(filepath.Join(dir, "usr/bin/python3.12"), &st)
	fd, err := syscall.Open(dir, oPath|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	req := &WorkerRequest{Version: 1, Host: &HostFacts{Release: "6.8.0", Machine: "x86_64", Kconfig: map[string]string{}},
		HostRootFD: fd, Scopes: []ScopeReq{{ID: "host", RootFD: fd}}, TimeBudget: 10,
		Live: &LiveData{Entries: []LiveEntry{{Dev: st.Dev, Ino: st.Ino, CgroupID: 7, FirstNS: 1, LastNS: 2, Kind: 3},
			{Dev: 1, Ino: 99, CgroupID: 7, Kind: 2}}, Cgroups: map[string]string{"7": "host"}}}
	out, err := Run(req)
	if err != nil {
		t.Fatal(err)
	}
	var bom struct {
		Components []struct {
			Name       string
			Properties []struct{ Name, Value string }
		}
		Metadata struct {
			Component struct {
				Properties []struct{ Name, Value string }
			}
		}
	}
	json.Unmarshal(out, &bom)
	found := false
	for _, c := range bom.Components {
		if c.Name == "Flask" {
			for _, p := range c.Properties {
				if p.Name == "shirudo:runtime" && p.Value == "in-use" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Errorf("Flask not in use after the live interpreter:\n%s", out)
	}
	if !strings.Contains(string(out), "live: 2 inv_seen entries not resolved to a file") {
		t.Errorf("unresolved entries not reported")
	}
}
