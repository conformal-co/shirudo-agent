// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/printable"
)

func init() {
	commands["match"] = command{cmdMatch, "which packages an inventoried host needs, and which builds it can use"}
}

// loadMatch reads an SBOM and the registry's view and matches them.
func loadMatch(sbomPath, viewPath string) (*match.Report, error) {
	data, err := os.ReadFile(sbomPath)
	if err != nil {
		return nil, err
	}
	inv, err := component.ReadCycloneDX(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", sbomPath, err)
	}
	view, err := feed.LoadView(viewPath)
	if err != nil {
		return nil, err
	}
	c, frozen, _ := view.Catalog(runtime.GOARCH, time.Now())
	if frozen != "" {
		return nil, errors.New(frozen)
	}
	return match.Match(inv, c, view.RecordSet(time.Now())), nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if path == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return writeFileAtomic(path, data, 0o644)
}

func cmdMatch(args []string) int {
	fs := flag.NewFlagSet("match", flag.ContinueOnError)
	view := fs.String("view", defaultViewPath, "what was last fetched and verified of the registry")
	jsonOut := fs.String("json", "", "write the report as JSON to `file` as well (- for stdout alone)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: shirudo-agent match [--view FILE] [--json FILE] SBOM")
		fs.PrintDefaults()
	}
	if err := fs.Parse(reorder(fs, args)); err != nil || fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	r, err := loadMatch(fs.Arg(0), *view)
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent match:", err)
		return 1
	}
	if *jsonOut != "-" {
		fmt.Fprint(printable.Writer(os.Stdout), r.Text())
	}
	if *jsonOut != "" {
		if err := writeJSON(*jsonOut, r); err != nil {
			fmt.Fprintln(os.Stderr, "shirudo-agent match:", err)
			return 1
		}
	}
	return 0
}

// reorder puts flags before the arguments, so that "match SBOM --json x"
// works. A flag that is not a switch takes the next argument as its value.
func reorder(fs *flag.FlagSet, args []string) []string {
	var flags, rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && !isSwitch(fs, a) && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		rest = append(rest, a)
	}
	return append(flags, rest...)
}

func isSwitch(fs *flag.FlagSet, arg string) bool {
	f := fs.Lookup(strings.TrimLeft(arg, "-"))
	if f == nil {
		return false
	}
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}
