// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package match

import "fmt"

const (
	runtimeDir = "/run/shirudo-runtime"
	javaDir    = "/run/shirudo-java"
)

// Access is what a container needs for a runtime patch to reach its
// processes: the host's directory mounted read-only and the variables.
type Access struct {
	Mount      string `json:"mount"`
	EnvFile    string `json:"env_file,omitempty"`
	Docker     string `json:"docker"`
	Kubernetes string `json:"kubernetes"`
}

func access(pkg, runtime string) *Access {
	if runtime == "java" {
		return &Access{Mount: javaDir + ":" + javaDir + ":ro",
			Docker: fmt.Sprintf("-v %s:%s:ro -e JAVA_TOOL_OPTIONS=-javaagent:%s/%s.jar", javaDir, javaDir, javaDir, pkg),
			Kubernetes: "hostPath volume " + javaDir + ", mounted read-only at " + javaDir +
				", and the -javaagent in JAVA_TOOL_OPTIONS of the pod's env"}
	}
	return &Access{Mount: runtimeDir + ":" + runtimeDir + ":ro", EnvFile: runtimeDir + "/env",
		Docker: "-v " + runtimeDir + ":" + runtimeDir + ":ro --env-file " + runtimeDir + "/env",
		Kubernetes: "hostPath volume " + runtimeDir + ", mounted read-only at " + runtimeDir +
			", and the variables of " + runtimeDir + "/env in the pod's env"}
}
