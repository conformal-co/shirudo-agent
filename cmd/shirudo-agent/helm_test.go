// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"os"
	"strings"
	"testing"

	"github.com/conformal-co/shirudo-agent/internal/policy"
)

const chart = "../../deploy/helm/shirudo"

// agentArgs are the chart's agent.args, a flow list in values.yaml.
func agentArgs(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile(chart + "/values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	inAgent := false
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, " ") && line != "" && !strings.HasPrefix(line, "#") {
			inAgent = strings.HasPrefix(line, "agent:")
		}
		list, ok := strings.CutPrefix(line, "  args: [")
		if !inAgent || !ok {
			continue
		}
		var out []string
		for _, a := range strings.Split(strings.TrimSuffix(strings.TrimSpace(list), "]"), ",") {
			out = append(out, strings.Trim(strings.TrimSpace(a), `"'`))
		}
		return out
	}
	t.Fatal("values.yaml has no agent.args")
	return nil
}

// The Helm chart starts shirudo-agent with a command line its flag
// parser takes, and mounts the files that command line and the policy's
// defaults read.
func TestHelmAgentArgs(t *testing.T) {
	args := agentArgs(t)
	if len(args) == 0 || args[0] != "run" {
		t.Fatalf("agent.args %q: not the run command", args)
	}
	o, _, _ := runOptions()
	o.fs.SetOutput(new(strings.Builder))
	if err := o.parse(args[1:]); err != nil {
		t.Fatalf("shirudo-agent %s: %v", strings.Join(args, " "), err)
	}
	b, err := os.ReadFile(chart + "/templates/node-install.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tpl := string(b)
	for _, path := range []string{o.policy, policy.DefaultKeys, stateDir} {
		if !strings.Contains(tpl, "mountPath: "+path) {
			t.Errorf("the agent's container does not mount %s", path)
		}
	}
	if strings.Contains(tpl, "shirudo apply") {
		t.Error("the chart still speaks of shirudo apply")
	}
}
