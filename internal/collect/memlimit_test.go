// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//go:build !race

// The race detector maps terabytes of writable shadow memory, which
// RLIMIT_DATA counts: this test runs without it.

package collect

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// TestWorkerMemoryLimit runs the test binary through ReexecLimited, as
// the worker is run, and allocates there. The heap may grow to 512 MiB,
// twice what the address space limit of before left it; past 1 GiB it
// is refused and the process ends with "out of memory".
func TestWorkerMemoryLimit(t *testing.T) {
	switch os.Getenv("MEMLIMIT_CHILD") {
	case "reexec":
		os.Setenv("MEMLIMIT_CHILD", "limited")
		err := ReexecLimited(os.Args[0], []string{os.Args[0], "-test.run=^TestWorkerMemoryLimit$"})
		println("reexec:", err.Error())
		os.Exit(1)
	case "limited":
		memlimitChild()
		return
	}
	run := func(mib int) (string, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestWorkerMemoryLimit$")
		cmd.Env = append(os.Environ(), "MEMLIMIT_CHILD=reexec", "MEMLIMIT_MIB="+strconv.Itoa(mib), "GOTRACEBACK=single")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(512)
	if err != nil || !strings.Contains(out, "allocated: 512") {
		t.Fatalf("512 MiB under the worker's limits: %v\n%s", err, out)
	}
	for _, want := range []string{"data: " + strconv.Itoa(workerData), "as: " + strconv.Itoa(workerAS)} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	out, err = run(2048)
	if err == nil || !strings.Contains(out, "out of memory") || strings.Contains(out, "allocated: 2048") {
		t.Fatalf("2 GiB under the worker's limits was not refused: %v\n%s", err, out)
	}
}

func memlimitChild() {
	for _, l := range []struct {
		name, key string
	}{{"data", "Max data size"}, {"as", "Max address space"}} {
		b, _ := os.ReadFile("/proc/self/limits")
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, l.key) {
				println(l.name+":", strings.Fields(strings.TrimPrefix(line, l.key))[0])
			}
		}
	}
	mib, _ := strconv.Atoi(os.Getenv("MEMLIMIT_MIB"))
	var keep [][]byte
	for i := 0; i < mib/32; i++ {
		b := make([]byte, 32<<20)
		b[len(b)-1] = 1
		keep = append(keep, b)
	}
	println("allocated:", len(keep)*32)
}
