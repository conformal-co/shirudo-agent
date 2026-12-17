// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

import (
	"fmt"
	"os"
	"testing"
)

// A panic while a process is analysed is caught, so that a hostile file
// does not end a scan. In the tests it is a bug that must not hide
// behind that: any one fails the suite.
func TestMain(m *testing.M) {
	code := m.Run()
	if n := panics; n > 0 && code == 0 {
		fmt.Fprintf(os.Stderr, "%d panics were caught while processes were analysed\n", n)
		code = 1
	}
	os.Exit(code)
}
