// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package component

import (
	"path"
	"strings"
)

// A file of an application that has no package of its own, the source
// of the application's own code above all, is a component of its own
// when a build binds to it: its identity is
//
//	pkg:generic/<base name>?path=<absolute path>
//
// and its property FileSHA256 is the SHA-256 of its content, in lower
// case hex. A build binds to it with that purl and the hashes it was
// written and tested for, so that the patch holds for that exact file
// and nothing else: a new deploy of the code is a new hash, which no
// build names. The path is the one the file has in its scope: the host,
// or a container's root.
const (
	FileSHA256 = "file_sha256"
	// PathQualifier is the qualifier of the file's absolute path.
	PathQualifier = "path"
)

// FilePath is the file a purl names as an application file, its path,
// and whether it names one: a generic purl with a path qualifier that
// is an absolute, clean path and ends in the purl's name.
func FilePath(p PURL) (string, bool) {
	f := p.Qualifiers[PathQualifier]
	if p.Type != "generic" || !ValidFilePath(f) {
		return "", false
	}
	return f, strings.EqualFold(path.Base(f), p.Name)
}

// ValidFilePath is whether a path can be asked of the inventory: an
// absolute path, clean, of printable characters, at most 4096 bytes.
func ValidFilePath(f string) bool {
	if len(f) < 2 || len(f) > 4096 || !strings.HasPrefix(f, "/") || path.Clean(f) != f {
		return false
	}
	for _, r := range f {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// FilePURL is the identity of an application file at a path.
func FilePURL(p string) PURL {
	return PURL{Type: "generic", Name: strings.ToLower(path.Base(p)), Qualifiers: map[string]string{PathQualifier: p}}
}
