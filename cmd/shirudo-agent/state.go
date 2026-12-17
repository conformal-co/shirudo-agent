// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/conformal-co/shirudo-agent/internal/apply"
)

func init() {
	commands["state"] = command{cmdState, "state reset: start again from an empty state, after a damaged or lost one"}
}

// cmdState is the operator's step when the state is damaged or lost
// and the passes hold (apply.Holds): an empty state, written on
// purpose. A state that can be read is not reset.
func cmdState(args []string) int {
	if len(args) == 0 || args[0] != "reset" {
		fmt.Fprintln(os.Stderr, "usage: shirudo-agent state reset [--state FILE]")
		return 2
	}
	fs := flag.NewFlagSet("state reset", flag.ContinueOnError)
	path := fs.String("state", defaultStatePath, "the agent's state file")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return 2
	}
	if err := stateReset(*path); err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent state reset:", err)
		return 1
	}
	fmt.Printf("%s is an empty state. Packages installed before are left as installed and are not the agent's: "+
		"uninstall them with shirudo bpm uninstall to have the agent manage them again. Make the denials and "+
		"approvals again (shirudo-agent deny, approve), then restart shirudo-agent.\n", *path)
	return 0
}

func stateReset(path string) error {
	unlock, err := apply.Lock(path)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := apply.LoadState(path)
	switch {
	case errors.Is(err, apply.ErrStateDamaged):
		if err := os.Rename(path, path+apply.DamagedSuffix); err != nil {
			return err
		}
	case err != nil:
		return err
	case !st.Missing:
		return fmt.Errorf("%s can be read: there is nothing to reset", path)
	}
	return (&apply.State{Packages: map[string]*apply.PackageState{}}).Save(path)
}
