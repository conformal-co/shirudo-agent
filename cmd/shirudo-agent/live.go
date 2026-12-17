// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"time"
)

// seenDigest is a digest of what the inventory-live upatch has seen,
// "" when it is not loaded: a new executable or library changes it.
func seenDigest(ctx context.Context, bin string) string {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Only while the upatch is loaded: shirudo logs a map it cannot read,
	// once a poll, into the service's journal.
	list, err := exec.CommandContext(ctx, bin, "upatch", "list", "--json").Output()
	if err != nil || !upatchLoaded(list, "inventory-live") {
		return ""
	}
	out, err := exec.CommandContext(ctx, bin, "upatch", "map", "inventory-live", "inv_seen", "--json").Output()
	if err != nil {
		return ""
	}
	var doc any
	if json.Unmarshal(out, &doc) != nil {
		return ""
	}
	keys := []string{}
	collectKeys(doc, &keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// upatchLoaded reads `shirudo upatch list --json`.
func upatchLoaded(list []byte, name string) bool {
	var doc struct {
		Upatches []struct {
			Name   string `json:"name"`
			Loaded bool   `json:"loaded"`
		} `json:"upatches"`
	}
	if json.Unmarshal(list, &doc) != nil {
		return false
	}
	for _, u := range doc.Upatches {
		if u.Name == name && u.Loaded {
			return true
		}
	}
	return false
}

// collectKeys takes the entries' keys, not their counters and times,
// which change with every sighting of a file already seen.
func collectKeys(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		if k, ok := t["key"]; ok {
			b, _ := json.Marshal(k)
			*out = append(*out, string(b))
			return
		}
		for _, x := range t {
			collectKeys(x, out)
		}
	case []any:
		for _, x := range t {
			collectKeys(x, out)
		}
	}
}
