// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"fmt"
	"strings"

	"github.com/conformal-co/shirudo-agent/internal/apply"
	"github.com/conformal-co/shirudo-agent/internal/feed"
	"github.com/conformal-co/shirudo-agent/internal/policy"
	"github.com/conformal-co/shirudo-agent/internal/registry"
	"github.com/conformal-co/shirudo-agent/internal/sig"
	"github.com/conformal-co/shirudo-agent/internal/trusted"
)

// readCredentials reads a credentials file, "user:password" on one
// line, the operator's file; "" is none.
func readCredentials(path string) (user, pass string, err error) {
	if path == "" {
		return "", "", nil
	}
	data, err := trusted.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("registry credentials: %w", err)
	}
	user, pass, ok := strings.Cut(strings.TrimSpace(string(data)), ":")
	if !ok || user == "" {
		return "", "", fmt.Errorf("registry credentials %s: not user:password", path)
	}
	return user, pass, nil
}

// clientFor is the client of a namespace, with the credentials file
// when one is named: given to that namespace's registry alone.
func clientFor(url, credentials string) (*registry.Client, error) {
	c := &registry.Client{UserAgent: "shirudo-agent/" + Version}
	user, pass, err := readCredentials(credentials)
	if err != nil || user == "" {
		return c, err
	}
	ns, err := registry.ParseNamespace(url)
	if err != nil {
		return nil, err
	}
	c.Credentials = func(host string) (string, string) {
		if host == ns.Host {
			return user, pass
		}
		return "", ""
	}
	return c, nil
}

// registryClient is the client of the policy's namespace.
func registryClient(pol policy.Policy) (*registry.Client, error) {
	return clientFor(pol.Registry, pol.Credentials)
}

// newSource is a namespace as the feed reads it: the namespace, its
// data keys (the operator's file) and a client of its own.
func newSource(url, keysPath, credentials string) (*feed.Source, error) {
	ns, err := registry.ParseNamespace(url)
	if err != nil {
		return nil, err
	}
	if err := trusted.Check(keysPath); err != nil {
		return nil, fmt.Errorf("data keys: %w", err)
	}
	keys, err := sig.LoadPublicKeys(keysPath)
	if err != nil {
		return nil, fmt.Errorf("data keys: %w", err)
	}
	client, err := clientFor(url, credentials)
	if err != nil {
		return nil, err
	}
	return &feed.Source{NS: ns, Keys: keys, Client: client}, nil
}

// source is the policy's namespace.
func source(pol policy.Policy) (*feed.Source, error) {
	s, err := newSource(pol.Registry, pol.Keys, pol.Credentials)
	if err != nil {
		return nil, err
	}
	s.Interval = pol.Interval
	return s, nil
}

// bpmCredentials are the credentials bpm install is given for a
// reference: the policy's registry credentials for a reference below
// its namespace, none for any other.
func bpmCredentials(policyPath string) func(ref string) (string, string, error) {
	return func(ref string) (string, string, error) {
		pol, err := policy.Load(policyPath)
		if err != nil {
			return "", "", err
		}
		ns, err := registry.ParseNamespace(pol.Registry)
		if err != nil || !strings.HasPrefix(strings.TrimPrefix(ref, "oci://"), ns.Host+"/"+ns.Path+"/") {
			return "", "", nil
		}
		return readCredentials(pol.Credentials)
	}
}

// shirudoExec is how the agent runs shirudo.
func shirudoExec(o *options) apply.Exec {
	return apply.Exec{Bin: o.shirudo, Credentials: bpmCredentials(o.policy)}
}
