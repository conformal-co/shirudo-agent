// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

// Images that run without a host agent (docs/matching.md, "Application
// files"). At image build the files the registry's builds bind to by
// content are hashed in the image (image-files), and the selection a
// host agent would make is made against them (plan --sbom on that
// inventory). The runtime bundle that would carry the chosen builds
// into such an image is a stub: it awaits the decision whether that is
// a supported mode. Its interface is Bundler.

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/conformal-co/shirudo-agent/internal/collect"
)

func init() {
	commands["image-files"] = command{cmdImageFiles, "hash, in an image's root, the files builds bind to by content (image build)"}
	commands["bundle"] = command{cmdBundle, "the runtime bundle for an image without a host agent (not available)"}
}

func cmdImageFiles(args []string) int {
	o := newOptions("image-files")
	root := o.fs.String("root", "/", "the image's root: an unpacked image, or / in a build stage")
	filesFrom := o.fs.String("files", "", "a file of absolute paths, one a line; default: those the registry's builds bind to by content")
	out := o.fs.String("o", "-", "write the SBOM here")
	if err := o.parse(args); err != nil {
		return 2
	}
	files := o.appFiles()
	if *filesFrom != "" {
		var err error
		if files, err = readFileList(*filesFrom); err != nil {
			fmt.Fprintln(os.Stderr, "shirudo-agent image-files: --files:", err)
			return 2
		}
	}
	doc, err := collect.ImageFiles(*root, files, Version)
	if err == nil {
		doc = append(doc, '\n')
		if *out == "-" {
			_, err = os.Stdout.Write(doc)
		} else {
			err = os.WriteFile(*out, doc, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent image-files:", err)
		return 1
	}
	return 0
}

// BundleRequest is what a runtime bundle is made for: an image's root
// and its architecture.
type BundleRequest struct {
	Root string
	Arch string
	// SBOM is image-files' inventory of Root.
	SBOM []byte
	// Out is the directory the bundle is written to: the builds chosen,
	// each verified against its signed index as Prefetch does, the
	// loaders they require, and a manifest naming each by digest, for
	// the image's entry point to load without network and without a
	// host agent.
	Out string
}

// Bundler makes a runtime bundle. None is implemented.
type Bundler interface {
	Bundle(req BundleRequest) error
}

// ErrNoBundle: the runtime bundle is not a supported mode yet.
var ErrNoBundle = errors.New("the runtime bundle for images without a host agent is not available: whether it is a " +
	"supported mode is not decided. image-files and plan --sbom show what a host agent would choose for the image")

func cmdBundle(args []string) int {
	fs := flag.NewFlagSet("bundle", flag.ContinueOnError)
	fs.String("root", "/", "the image's root")
	fs.String("o", "", "the directory to write the bundle to")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fmt.Fprintln(os.Stderr, "shirudo-agent bundle:", ErrNoBundle)
	return 1
}
