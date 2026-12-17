// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/printable"
)

func init() {
	commands["approve"] = command{cmdApprove, "approve a package the policy asks for, by name or alias (--major, --enforce)"}
	commands["deny"] = command{cmdDeny, "never load a package on this host, by name or alias"}
}

// setApproval records an approval or a denial. The package may be
// named by an alias; the state is kept under its name.
func setApproval(args []string, deny bool) int {
	name := "approve"
	if deny {
		name = "deny"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	statePath := fs.String("state", defaultStatePath, "the agent's state file")
	majorV := fs.Int("major", 0, "approve this major version")
	newest := fs.Bool("major-newest", false, "approve the newest major version the catalog has")
	enforce := fs.Bool("enforce", false, "enforce now, whatever the audit period showed")
	viewPath := fs.String("view", defaultViewPath, "what was last fetched of the registry")
	if fs.Parse(reorder(fs, args)) != nil || fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "usage: shirudo-agent %s [--major N | --major-newest] [--enforce] PACKAGE\n", name)
		return 2
	}
	// Without a catalog the name is taken as given: a denial must be
	// possible before the first fetch.
	var cat *match.Catalog
	if _, err := os.Stat(*viewPath); err == nil {
		view, err := feed.LoadView(*viewPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "shirudo-agent %s: %v\n", name, err)
			return 1
		}
		if c, frozen, _ := view.Catalog(runtime.GOARCH, time.Now()); frozen == "" {
			cat = c
		}
	}
	pkg := fs.Arg(0)
	if cat != nil {
		found := cat.Find(pkg)
		if found == nil {
			fmt.Fprintf(os.Stderr, "shirudo-agent %s: the catalog has no package or alias %q\n", name, pkg)
			return 1
		}
		pkg = found.Name
	} else if !printable.Is(pkg) || strings.HasPrefix(pkg, "-") {
		fmt.Fprintf(os.Stderr, "shirudo-agent %s: %q is not a package name\n", name, pkg)
		return 1
	}
	err := apply.Update(*statePath, func(st *apply.State) {
		p := st.Get(pkg)
		switch {
		case deny:
			p.Denied, p.Approved = true, false
		case *enforce:
			p.Enforce = true
		case *majorV > 0 || *newest:
			p.ApprovedMajor = *majorV
			if p.ApprovedMajor == 0 {
				p.ApprovedMajor = newestMajor(cat, pkg)
			}
		default:
			p.Approved, p.Denied = true, false
		}
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "shirudo-agent %s: %v\n", name, err)
		return 1
	}
	fmt.Printf("%s %s: shirudo-agent run takes it at its next pass, within a poll interval\n", name, cat.Display(pkg))
	return 0
}

func newestMajor(cat *match.Catalog, name string) int {
	if p := cat.Find(name); p != nil {
		if v := p.Newest(); v != nil {
			var n int
			fmt.Sscanf(strings.TrimPrefix(v.Version, "v"), "%d", &n)
			return n
		}
	}
	return 0
}

func cmdApprove(args []string) int { return setApproval(args, false) }
func cmdDeny(args []string) int    { return setApproval(args, true) }
