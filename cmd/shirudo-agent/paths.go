// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

// Where the agent keeps what it fetched and decided.
const (
	stateDir          = "/var/lib/shirudo-agent"
	defaultViewPath   = stateDir + "/registry.json"
	defaultSBOMPath   = stateDir + "/sbom.json"
	defaultPolicyPath = "/etc/shirudo/policy.toml"
	defaultStatePath  = stateDir + "/state.json"
)
