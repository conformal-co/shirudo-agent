// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/policy"
)

const packaging = "../../packaging"

// The package's unit starts the agent with flags it has, its example
// policy is the defaults it says it is, and its text speaks of what
// the agent does now: no `shirudo apply`, no catalog.
func TestPackaging(t *testing.T) {
	unit, err := os.ReadFile(packaging + "/shirudo-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ExecStart=/usr/bin/shirudo-agent (.*)$`).FindSubmatch(unit)
	if m == nil {
		t.Fatal("no ExecStart of /usr/bin/shirudo-agent")
	}
	args := strings.Fields(string(m[1]))
	if len(args) == 0 || args[0] != "run" {
		t.Fatalf("ExecStart %q: not the run command", args)
	}
	// SIGHUP asks the registry now (docs/registry.md). The unit sends
	// it to the agent alone: a `shirudo bpm install` the agent runs must
	// not get it (systemctl kill would signal every process of the unit).
	if !regexp.MustCompile(`(?m)^ExecReload=/bin/kill -HUP \$MAINPID$`).Match(unit) {
		t.Error("no ExecReload=/bin/kill -HUP $MAINPID: systemctl reload cannot ask the registry without signalling shirudo")
	}
	// A stop's SIGTERM goes to the agent alone, which ends its pass after
	// the change it is making (apply.Exec), not to the shirudo it runs.
	if !regexp.MustCompile(`(?m)^KillMode=mixed$`).Match(unit) {
		t.Error("no KillMode=mixed: a stop would signal a running bpm install")
	}
	o, _, _ := runOptions()
	o.fs.SetOutput(new(strings.Builder))
	if err := o.parse(args[1:]); err != nil {
		t.Errorf("ExecStart: %v", err)
	}
	example, err := os.ReadFile(packaging + "/policy.toml.example")
	if err != nil {
		t.Fatal(err)
	}
	if p, err := policy.Parse(example); err != nil || p.String() != policy.Default().String() {
		t.Errorf("policy.toml.example is not the defaults: %v\n%s", err, p.String())
	}
	nfpm, err := os.ReadFile(packaging + "/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string][]byte{"shirudo-agent.service": unit, "nfpm.yaml": nfpm, "policy.toml.example": example} {
		for _, gone := range []string{"shirudo apply", "catalog"} {
			if strings.Contains(string(text), gone) {
				t.Errorf("%s still speaks of %s", name, gone)
			}
		}
	}
}
