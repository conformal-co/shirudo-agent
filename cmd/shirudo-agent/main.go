// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// shirudo-agent inventories the host, asks the catalog and the
// vulnerability records which packages it needs and which of their
// builds it can use, applies the operator's policy and converges
// shirudo to it.
package main

import (
	"fmt"
	"os"
	"sort"

	"github.com/conformal-co/shirudo-agent/internal/trusted"
)

// Version is the agent's release.
var Version = "0.1.1"

type command struct {
	run     func(args []string) int
	summary string
}

// commands holds every subcommand; each file of the package adds its own.
var commands = map[string]command{}

// hidden are the commands the agent runs itself.
var hidden = map[string]func(args []string) int{}

// writeFileAtomic replaces a file whole or not at all.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return trusted.WriteFile(path, data, mode)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: shirudo-agent <command> [<args>]")
	var names []string
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(os.Stderr, "  %-11s  %s\n", n, commands[n].summary)
	}
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "-h", "--help", "help":
		usage()
		return
	case "version", "--version":
		fmt.Println("shirudo-agent", Version)
		return
	}
	if run, ok := hidden[os.Args[1]]; ok {
		os.Exit(run(os.Args[2:]))
	}
	c, ok := commands[os.Args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "shirudo-agent: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	os.Exit(c.run(os.Args[2:]))
}
