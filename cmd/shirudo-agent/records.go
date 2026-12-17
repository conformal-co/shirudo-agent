// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/records"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/sig"
)

func init() {
	commands["records"] = command{cmdRecords, "build the vulnerability records from the public feeds (build), push them signed to a registry (push), check the entries written in record format (check)"}
}

func recordsUsage() int {
	fmt.Fprintln(os.Stderr, `usage: shirudo-agent records build [--spec FILE] [--keep-going] [--allow-shrink] -o DIR
       shirudo-agent records push --registry oci://HOST/NS --signer CMD --key FILE [--expires 30d] DIR
       shirudo-agent records check [--spec FILE] --cases FILE

build reads the CVE list (records/cves.json) and writes one OSV record
per CVE to DIR, from OSV.dev (the CVE's own record, Ubuntu's, Debian's,
the language advisories, AlmaLinux's and Rocky Linux's advisories),
Ubuntu's OpenVEX and Debian's security tracker (what is not affected),
Red Hat's CSAF VEX and the entries written by hand in the list. It is the
only command that reads the public feeds, and it is run where the
records are published, not on the hosts. A source the list names that
fails, is not there or has nothing about the CVE fails the build, and
so does a record that has lost a package the record already in DIR has,
unless --allow-shrink says that is right.

push puts each record of DIR into the registry as <NS>/records:<id>, an
OSV document (artifactType application/vnd.osv+json) that expires after
--expires, signed by the data key: --signer is a command that reads the
bytes to sign on its standard input and writes the raw ML-DSA-87
signature (as SHIRUDO_SIGNER does for packages), --key the data key's public key (PEM), which every signature is
checked against before it is pushed. Credentials, where the registry
asks: SHIRUDO_REGISTRY_USERNAME, SHIRUDO_REGISTRY_PASSWORD.

check reads no feed: it checks each entry the list writes in record
format against --cases, releases its sources call affected and releases
they call fixed or never affected, per CVE and purl:
{"CVE-...": {"pkg:...": {"affected": [...], "not_affected": [...]}}}.
An entry whose every published release is affected names the release
list instead of not_affected: "every_release_affected": "https://...".
An entry without cases, a release on the wrong side, an entry without
source URLs and cases of no entry fail it.`)
	return 2
}

func cmdRecords(args []string) int {
	if len(args) == 0 {
		return recordsUsage()
	}
	switch args[0] {
	case "build":
		return recordsBuild(args[1:])
	case "push":
		return recordsPush(args[1:])
	case "check":
		return recordsCheck(args[1:])
	}
	return recordsUsage()
}

// recordsFetcher is how records build reads the feeds.
var recordsFetcher = records.HTTP

func recordsBuild(args []string) int {
	fs := flag.NewFlagSet("records build", flag.ContinueOnError)
	spec := fs.String("spec", "records/cves.json", "the CVE list")
	out := fs.String("o", "", "the directory the records are written to")
	keep := fs.Bool("keep-going", false, "build the other CVEs when one fails, to see every failure; the exit status stays 1")
	shrink := fs.Bool("allow-shrink", false, "write a record that has lost a package the record in DIR has")
	quiet := fs.Bool("quiet", false, "do not print what is read")
	if fs.Parse(reorder(fs, args)) != nil || fs.NArg() != 0 || *out == "" {
		return recordsUsage()
	}
	s, err := records.LoadSpec(*spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent records build:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	b := &records.Builder{Fetcher: recordsFetcher(""), KeepGoing: *keep}
	if !*quiet {
		b.Log = func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	}
	recs, buildErr := b.Build(ctx, s)
	if buildErr != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent records build:", buildErr)
		if !*keep || len(recs) == 0 {
			return 1
		}
	}
	// One err from here on: a write that fails must not be taken for a
	// build that worked.
	err = os.MkdirAll(*out, 0o755)
	if err == nil && !*shrink {
		if err = records.Shrunk(*out, recs); err != nil {
			err = fmt.Errorf("%w; nothing is written (--allow-shrink if that is right)", err)
		}
	}
	if err == nil {
		for _, w := range records.Backwards(*out, recs) {
			fmt.Fprintln(os.Stderr, "shirudo-agent records build: warning:", w)
		}
		err = records.Write(*out, recs)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "shirudo-agent records build:", err)
		return 1
	}
	fmt.Printf("%d records in %s\n", len(recs), *out)
	if buildErr != nil {
		return 1
	}
	return 0
}

func recordsCheck(args []string) int {
	fs := flag.NewFlagSet("records check", flag.ContinueOnError)
	spec := fs.String("spec", "records/cves.json", "the CVE list")
	casesFile := fs.String("cases", "", "the releases each entry is checked at")
	if fs.Parse(reorder(fs, args)) != nil || fs.NArg() != 0 || *casesFile == "" {
		return recordsUsage()
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "shirudo-agent records check:", err)
		return 1
	}
	s, err := records.LoadSpec(*spec)
	if err != nil {
		return fail(err)
	}
	cases, err := records.LoadHandCases(*casesFile)
	if err != nil {
		return fail(err)
	}
	bad, err := records.CheckHandCases(s, cases)
	if err != nil {
		return fail(err)
	}
	for _, b := range bad {
		fmt.Fprintln(os.Stderr, "shirudo-agent records check:", b)
	}
	if len(bad) > 0 {
		return 1
	}
	n := 0
	for _, c := range s.CVEs {
		n += len(c.Affected)
	}
	fmt.Printf("%d entries hold at their cases\n", n)
	return 0
}

func recordsPush(args []string) int {
	fs := flag.NewFlagSet("records push", flag.ContinueOnError)
	reg := fs.String("registry", "", "the namespace, oci://<registry>/<namespace>")
	signer := fs.String("signer", "", "the command that signs with the data key")
	keyFile := fs.String("key", "", "the data key's public key, PEM")
	expires := fs.String("expires", "30d", "how long hosts use a record: push again before it ends")
	if fs.Parse(reorder(fs, args)) != nil || fs.NArg() != 1 || *reg == "" || *signer == "" || *keyFile == "" {
		return recordsUsage()
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "shirudo-agent records push:", err)
		return 1
	}
	ns, err := registry.ParseNamespace(*reg)
	if err != nil {
		return fail(err)
	}
	life, err := policy.ParseDuration(*expires)
	if err != nil || life <= 0 {
		return fail(fmt.Errorf("--expires %q", *expires))
	}
	keys, err := sig.LoadPublicKeys(*keyFile)
	if err != nil || len(keys) != 1 {
		return fail(fmt.Errorf("--key: one public key: %v", err))
	}
	client := &registry.Client{UserAgent: "shirudo-agent/" + Version}
	if u := os.Getenv("SHIRUDO_REGISTRY_USERNAME"); u != "" {
		p := os.Getenv("SHIRUDO_REGISTRY_PASSWORD")
		client.Credentials = func(host string) (string, string) {
			if host == ns.Host {
				return u, p
			}
			return "", ""
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	n, err := records.Push(ctx, client, ns, fs.Arg(0), sig.CommandSigner{Command: *signer, Key: keys[0].Bytes()},
		time.Now(), life, func(line string) { fmt.Println(line) })
	if err != nil {
		return fail(err)
	}
	fmt.Printf("%d records pushed to %s/%s\n", n, ns, feed.RecordsRepository)
	return 0
}
