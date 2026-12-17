// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/collect"
)

func init() {
	commands["inventory"] = command{cmdInventory, "write a CycloneDX SBOM of the host, its processes and containers"}
	// Internal: the sandboxed half of inventory.
	hidden["lang-worker"] = func(args []string) int {
		if err := collect.WorkerMain(args, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "shirudo-agent lang-worker:", err)
			return 1
		}
		return 0
	}
}

func cmdInventory(args []string) int {
	fs := flag.NewFlagSet("inventory", flag.ExitOnError)
	out := fs.String("o", "-", "write the SBOM here")
	noHash := fs.Bool("no-hash", false, "do not SHA-256 loaded files (build IDs only)")
	noScan := fs.Bool("no-scan-fs", false, "only what processes load and use, no directory walk")
	format := fs.String("format", "cyclonedx", "cyclonedx | compact")
	live := fs.Bool("live", false, "merge what the inventory-live upatch saw (inv_seen)")
	budget := fs.Int("fs-budget", 400000, "directory entries visited per filesystem")
	only := fs.String("only-container", "", "limit to the container with this ID prefix (and the host's facts)")
	shirudo := fs.String("shirudo", "shirudo", "the shirudo binary, for --live")
	state := fs.String("state-dir", "/var/lib/shirudo-agent", "where --live caches cgroup ids")
	noSandbox := fs.Bool("no-sandbox", false, "run the worker without its sandbox (debugging only)")
	filesFrom := fs.String("files", "", "a file of absolute paths, one a line, to hash in the host and every container: "+
		"the files builds bind to by content")
	fs.Parse(args)
	var files []string
	if *filesFrom != "" {
		var err error
		if files, err = readFileList(*filesFrom); err != nil {
			fmt.Fprintln(os.Stderr, "shirudo-agent inventory: --files:", err)
			return 2
		}
	}
	if *format != "cyclonedx" && *format != "compact" {
		fmt.Fprintln(os.Stderr, "shirudo-agent inventory: --format is cyclonedx or compact")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "shirudo-agent inventory: needs root (other users' processes and containers are not visible)")
		return 1
	}
	doc, err := collect.Inventory(collect.BuildOptions{Version: Version, NoHash: *noHash, NoScanFS: *noScan, FSBudget: *budget,
		OnlyContainer: *only, Live: *live, ShirudoBin: *shirudo, StateDir: *state, Files: files}, !*noSandbox)
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent inventory:", err)
		return 1
	}
	if *format == "compact" {
		if doc, err = collect.Compact(doc); err != nil {
			fmt.Fprintln(os.Stderr, "shirudo-agent inventory:", err)
			return 1
		}
	} else {
		doc = append(doc, '\n')
	}
	if *out == "-" {
		_, err = os.Stdout.Write(doc)
	} else {
		err = os.WriteFile(*out, doc, 0o600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent inventory:", err)
		return 1
	}
	return 0
}

// readFileList reads paths, one a line, held to collect.CheckFiles.
func readFileList(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, collect.CheckFiles(out)
}
