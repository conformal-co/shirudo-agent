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
	commands["approve"] = command{cmdApprove, "approve a package the policy asks about (--enforce, --major)"}
	commands["deny"] = command{cmdDeny, "never load a package on this host"}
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
			fmt.Fprintf(os.Stderr, "shirudo-agent %s: no package or alias %q in the catalog\n", name, pkg)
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
	what := "Approved " + match.Label(pkg)
	switch {
	case deny:
		what = "Denied " + match.Label(pkg)
	case *enforce:
		what = "Enforce approved for " + match.Label(pkg)
	case *majorV > 0 || *newest:
		what = fmt.Sprintf("Major %d approved for %s", newestOr(*majorV, cat, pkg), match.Label(pkg))
	}
	fmt.Printf("%s. The agent applies this within a minute.\n", what)
	return 0
}

// newestOr is the major approved: n, or the catalog's newest.
func newestOr(n int, cat *match.Catalog, name string) int {
	if n > 0 {
		return n
	}
	return newestMajor(cat, name)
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
