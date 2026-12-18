// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"bytes"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/match"
)

func summaryCatalog() *match.Catalog {
	return &match.Catalog{Packages: []match.Package{
		{Name: "cve-2026-99567", Title: "assoc_array keyring", Kind: "cve", Mitigates: []string{"CVE-2026-99567"},
			Summary: "Refuses keyring insertions that could chain an assoc_array shortcut onto another"},
		{Name: "cve-2026-143945", Aliases: []string{"node-json-parse"}, Kind: "cve", Mitigates: []string{"CVE-2026-143945"},
			Summary: "Refuses the malformed nested JSON.parse() input that corrupts memory in Node.js 26.x before 26.15.1"},
		{Name: "inventory-live", Kind: "support",
			Summary: "Records each file executed or mapped for execution, per cgroup, for shirudo inventory"},
		{Name: "cve-2024-14040", Aliases: []string{"example-kernel-bug"}, Kind: "cve", Mitigates: []string{"CVE-2024-14040"}},
		{Name: "exec-guard", Kind: "hardening", Summary: "Hardening: refuses exec from writable mounts"},
	}}
}

// laptop is the plan of a laptop: one kernel shield loaded, a Node.js
// shield and inventory-live waiting for approval, and an inventory that
// skipped a file it could not parse.
func laptop() *apply.Plan {
	return &apply.Plan{
		Desired: apply.Desired{Packages: []apply.DesiredPackage{{Name: "cve-2026-99567", Version: "1.0.2", Build: "ubuntu-24.04",
			Tag: "1.0.2-ubuntu-24.04", Mode: "enforce"}}},
		Pending: []apply.Item{
			{Package: "inventory-live", Category: "support",
				Reason: "the package refuses nothing, and has no audit build: shirudo-agent approve --enforce inventory-live loads it",
				Where:  []string{"host (kernel 7.0.0-44-generic)"}, Short: "refuses nothing", Run: "shirudo-agent approve --enforce inventory-live"},
			{Package: "cve-2026-143945", Category: "runtime",
				Reason: "CVE-2026-143945: pkg:generic/node from 26.0.0 fixed 26.15.1 from 27.0.0-alpha.0.0 fixed 27.0.0-alpha.0.4.0; " +
					"shirudo-agent approve cve-2026-143945",
				Where: []string{"loaded node 26.15.0 at container ab064be5bb86"},
				Short: "node 26.15.0 in container ab064be5bb86", Run: "shirudo-agent approve cve-2026-143945"},
		},
		Incomplete: []match.Gap{{Scope: "host", Where: "host", Running: true, Gaps: []string{
			"1 files not read or not parsed, the first /home/user/app/node_modules/parse5/package.json: packagejson.parse: " +
				"failed to parse package.json file",
			"filesystem scan budget exhausted"}}},
	}
}

func summary(p *apply.Plan, verbose bool) string {
	var b bytes.Buffer
	printPlan(p, summaryCatalog(), &b, verbose)
	return b.String()
}

func golden(t *testing.T, name, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s:\n--- got\n%s--- want\n%s", name, got, want)
	}
}

func TestSummary(t *testing.T) {
	golden(t, "laptop", summary(laptop(), false), `Needs approval
  CVE-2026-143945  node-json-parse             node 26.15.0 in container ab064be5bb86
                   sudo shirudo-agent approve cve-2026-143945
  inventory-live   Records each file executed  refuses nothing
                   sudo shirudo-agent approve --enforce inventory-live

Loaded
  CVE-2026-99567   assoc_array keyring         1.0.2

Inventory: 1 file skipped, scan budget reached (--verbose)
`)

	golden(t, "laptop --verbose", summary(laptop(), true), `Needs approval
  CVE-2026-143945  node-json-parse             node 26.15.0 in container ab064be5bb86
                   sudo shirudo-agent approve cve-2026-143945
                   CVE-2026-143945: pkg:generic/node from 26.0.0 fixed 26.15.1 from 27.0.0-alpha.0.0 fixed 27.0.0-alpha.0.4.0; shirudo-agent approve cve-2026-143945
                   loaded node 26.15.0 at container ab064be5bb86
  inventory-live   Records each file executed  refuses nothing
                   sudo shirudo-agent approve --enforce inventory-live
                   the package refuses nothing, and has no audit build: shirudo-agent approve --enforce inventory-live loads it
                   host (kernel 7.0.0-44-generic)

Loaded
  CVE-2026-99567   assoc_array keyring         1.0.2
                   build 1.0.2-ubuntu-24.04

Inventory: 1 file skipped, scan budget reached
  host: 1 files not read or not parsed, the first /home/user/app/node_modules/parse5/package.json: packagejson.parse: failed to parse package.json file
  host: filesystem scan budget exhausted
`)

	// Changes: an install, a promotion to enforce, an upgrade and a
	// removal, below what is loaded and stays.
	changes := &apply.Plan{
		Desired: apply.Desired{Packages: []apply.DesiredPackage{
			{Name: "cve-2024-14040", Version: "1.1.0", Tag: "1.1.0-ubuntu-24.04-kprobe", Mode: "enforce"},
			{Name: "cve-2026-99567", Version: "1.0.2", Tag: "1.0.2-ubuntu-24.04", Mode: "enforce"},
			{Name: "exec-guard", Version: "2.0.1", Tag: "2.0.1-kprobe", Mode: "enforce"},
			{Name: "cve-2026-143945", Version: "1.0.0", Tag: "1.0.0-node26-audit", Mode: "audit"},
		}},
		Actions: []apply.Action{
			{Package: "cve-2024-14040", Action: apply.ActReplace, From: "1.0.0-ubuntu-24.04-kprobe", To: "1.1.0-ubuntu-24.04-kprobe",
				Reason: "version 1.1.0"},
			{Package: "cve-2026-99567", Action: apply.ActInstall, To: "1.0.2-ubuntu-24.04", Reason: "enforce", Short: "enforce"},
			{Package: "exec-guard", Action: apply.ActReplace, From: "2.0.1-kprobe-audit", To: "2.0.1-kprobe",
				Reason: "audit -> enforce", Short: "audit -> enforce"},
			{Package: "old-shield", Action: apply.ActUnload, From: "1.0.0-x",
				Reason: "host (kernel 6.8.0-151-generic): CVE-2026-1: fixed 6.8.0-151.151", Short: "fixed"},
		},
		Promotions: []apply.Item{{Package: "exec-guard", Category: "hardening", Reason: "168h0m0s observed in audit without an audit hit",
			Short: "no audit hits"}},
		Held: []apply.Item{{Package: "cve-2026-143945", Category: "runtime",
			Reason: "3 audit hits since 2026-12-01T00:00:00Z: stays in audit; shirudo-agent approve --enforce cve-2026-143945",
			Short:  "3 audit hits", Run: "shirudo-agent approve --enforce cve-2026-143945"}},
		Excluded: []apply.Item{{Package: "cve-2026-123158", Category: "runtime", Reason: "needed, no build for this sshd (build id 51)",
			Short: "sshd 9.6p1: needed, no build"}},
		Kept: []string{"theirs"},
	}
	golden(t, "changes", summary(changes, false), `Loaded
  CVE-2026-143945  node-json-parse      1.0.0 audit, 3 audit hits
                   sudo shirudo-agent approve --enforce cve-2026-143945

Changing now
  CVE-2024-14040   example-kernel-bug   upgrade 1.0.0 -> 1.1.0
  CVE-2026-99567   assoc_array keyring  install 1.0.2
  exec-guard       Hardening            replace 2.0.1 (audit -> enforce), no audit hits
  old-shield                            remove 1.0.0 (fixed)

Not loaded
  CVE-2026-123158                       sshd 9.6p1: needed, no build

Installed by someone else, left alone: theirs
`)

	// Nothing to do: what is loaded, and nothing else.
	golden(t, "nothing to do", summary(&apply.Plan{Desired: apply.Desired{Packages: []apply.DesiredPackage{
		{Name: "cve-2026-99567", Tag: "1.0.2-ubuntu-24.04", Mode: "enforce"}}}}, false), `Loaded
  CVE-2026-99567  assoc_array keyring  1.0.2
`)
	golden(t, "nothing at all", summary(&apply.Plan{}, false), "No shield applies to this host.\n")

	golden(t, "frozen", summary(&apply.Plan{Frozen: "nothing has been fetched from the registry yet"}, false),
		"Not fetched from the registry yet. Retry: sudo systemctl restart shirudo-agent\n")
	golden(t, "frozen --verbose", summary(&apply.Plan{Frozen: "the registry's entry point (generation 3) expired 2026-12-30T12:00:00Z"}, true),
		"The registry data has expired. Retry: sudo systemctl restart shirudo-agent\n"+
			"  the registry's entry point (generation 3) expired 2026-12-30T12:00:00Z\n")

	hold := &apply.Plan{Hold: "the state /var/lib/shirudo-agent/state.json cannot be read (unexpected end of JSON input), " +
		"and it is set aside as /var/lib/shirudo-agent/state.json.damaged: check the denials and approvals it held"}
	golden(t, "hold", summary(hold, false), "The agent's state file is damaged; nothing changes until it is reset.\n"+
		"Fix: sudo shirudo-agent state reset\n")
	golden(t, "hold --verbose", summary(hold, true), "The agent's state file is damaged; nothing changes until it is reset.\n"+
		"Fix: sudo shirudo-agent state reset\n  "+hold.Hold+"\n")
}

// The inventory's gaps in one line, counted, with what they mean for
// what is loaded when it matters.
func TestGapSummary(t *testing.T) {
	for _, c := range []struct {
		gaps []match.Gap
		want string
	}{
		{[]match.Gap{{Scope: "host", Running: true, Gaps: []string{"3 files not read or not parsed, the first /a: x"}}},
			"3 files skipped"},
		{[]match.Gap{{Scope: "host", Running: true, Gaps: []string{"1 files not read or not parsed, the first /a: x"}},
			{Scope: "abc", Running: false, Gaps: []string{"2 files not read or not parsed, the first /b: y", "time budget exhausted"}}},
			"3 files skipped, time limit reached (1 container); nothing is removed for what was not seen"},
		{[]match.Gap{{Scope: "host", Gaps: []string{"worker: timed out after 1m0s"}}},
			"1 other gap; nothing is removed for what was not seen"},
	} {
		if got := gapSummary(c.gaps); got != c.want {
			t.Errorf("gapSummary(%+v) = %q, want %q", c.gaps, got, c.want)
		}
	}
}
