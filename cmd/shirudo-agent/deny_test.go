// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"strings"
	"testing"
)

// A denial uninstalls; an approval after it installs again.
func TestDenyThenApprove(t *testing.T) {
	o := fixture(t)
	sh := &stub{}
	if _, err := pass(t, o, sh); err != nil || names(sh.installed) != loaded {
		t.Fatalf("first pass: %v %q", err, names(sh.installed))
	}
	if code := cmdApprove([]string{"--state", o.state, "--view", o.view, "--enforce", "exec-guard"}); code != 0 {
		t.Fatal("approve --enforce")
	}
	if out, err := pass(t, o, sh); err != nil || !strings.Contains(out, "\n  replace exec-guard 2.0.1 (audit -> enforce): ok\n") {
		t.Fatalf("enforce: %v\n%s", err, out)
	}
	if code := cmdDeny([]string{"--state", o.state, "--view", o.view, "exec-guard"}); code != 0 {
		t.Fatal("deny")
	}
	if out, err := pass(t, o, sh); err != nil || names(sh.installed) != "cve-2024-14040" {
		t.Fatalf("deny: %v %q\n%s", err, names(sh.installed), out)
	}
	if code := cmdApprove([]string{"--state", o.state, "--view", o.view, "exec-guard"}); code != 0 {
		t.Fatal("approve")
	}
	if out, err := pass(t, o, sh); err != nil || names(sh.installed) != loaded {
		t.Fatalf("approved again: %v %q\n%s", err, names(sh.installed), out)
	}
}
