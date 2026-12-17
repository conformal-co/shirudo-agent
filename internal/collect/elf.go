// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// ELF identity: build id, soname, Go build information, cargo-auditable
// data and the version strings in .rodata. The file format is Go's own
// debug/elf and debug/buildinfo, cargo-auditable's is go-rustaudit; what
// is ours is which notes and sections are read, the caps on them, and the
// version strings of well-known native components (fingerprints).

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"runtime/debug"
	"strings"

	"github.com/rust-secure-code/go-rustaudit"
)

type elfFile struct {
	f *elf.File
	r io.ReaderAt
}

func parseElf(r io.ReaderAt) (*elfFile, error) {
	f, err := elf.NewFile(r)
	if err != nil {
		return nil, err
	}
	return &elfFile{f: f, r: r}, nil
}

// section is at most limit bytes of a section's contents; nil when the
// file has no such section or it takes no room in the file.
func (e *elfFile) section(name string, limit int64) []byte {
	s := e.f.Section(name)
	if s == nil || s.Type == elf.SHT_NOBITS {
		return nil
	}
	if s.Flags&elf.SHF_COMPRESSED != 0 {
		b, err := io.ReadAll(io.LimitReader(s.Open(), limit))
		if err != nil {
			return nil
		}
		return b
	}
	// One buffer of the section's size, as much of it as the file holds,
	// not io.ReadAll's: that grows by copies, and the copies of the
	// .rodata of a large Go binary (tens of MiB) were the worker's
	// largest allocations.
	n := min(int64(s.FileSize), limit)
	if f, ok := e.r.(interface{ Size() int64 }); ok {
		n = min(n, max(f.Size()-int64(s.Offset), 0))
	}
	b := make([]byte, max(n, 0))
	m, err := io.ReadFull(s.Open(), b)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil
	}
	return b[:m]
}

// noteDesc is the descriptor of the first note of a name and type in a
// note segment or section.
func noteDesc(b []byte, bo binary.ByteOrder, name string, typ uint32) ([]byte, bool) {
	for off := 0; off+12 <= len(b); {
		namesz, descsz, t := int(bo.Uint32(b[off:])), int(bo.Uint32(b[off+4:])), bo.Uint32(b[off+8:])
		off += 12
		if namesz < 0 || descsz < 0 || namesz > len(b) || descsz > len(b) {
			return nil, false
		}
		n := bytes.TrimRight(b[min(off, len(b)):min(off+namesz, len(b))], "\x00")
		off += (namesz + 3) &^ 3
		desc := b[min(off, len(b)):min(off+descsz, len(b))]
		off += (descsz + 3) &^ 3
		if string(n) == name && t == typ {
			return desc, true
		}
	}
	return nil, false
}

const maxNote = 1 << 20

// buildID is the GNU build id, from the note segments, else from the
// note sections.
func (e *elfFile) buildID() string {
	for _, p := range e.f.Progs {
		if p.Type != elf.PT_NOTE || p.Filesz >= maxNote {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(p.Open(), maxNote))
		if err != nil {
			continue
		}
		if d, ok := noteDesc(b, e.f.ByteOrder, "GNU", 3); ok {
			return hex.EncodeToString(d)
		}
	}
	for _, s := range e.f.Sections {
		if !strings.HasPrefix(s.Name, ".note") || s.Size >= maxNote {
			continue
		}
		if d, ok := noteDesc(e.section(s.Name, maxNote), e.f.ByteOrder, "GNU", 3); ok {
			return hex.EncodeToString(d)
		}
	}
	return ""
}

// goBuildID is the Go toolchain's build id.
func (e *elfFile) goBuildID() string {
	if d, ok := noteDesc(e.section(".note.go.buildid", 4096), e.f.ByteOrder, "Go", 4); ok {
		return string(d)
	}
	return ""
}

// soname is DT_SONAME; ok false when there is none.
func (e *elfFile) soname() (string, bool) {
	so, err := e.f.DynString(elf.DT_SONAME)
	if err != nil || len(so) == 0 {
		return "", false
	}
	return so[len(so)-1], true
}

// goBuildinfo is the Go build information of the file.
func (e *elfFile) goBuildinfo() (*debug.BuildInfo, bool) {
	bi, err := buildinfo.Read(e.r)
	if err != nil {
		return nil, false
	}
	return bi, true
}

// maxCargoSection caps the zlib stream cargo-auditable embeds, and so
// what go-rustaudit inflates (zlib's ratio is at most about 1:1000). A
// real one is a few KiB.
const maxCargoSection = 128 << 10

// cargoAuditable is the dependency list cargo-auditable embeds; ok when
// the file has one.
func (e *elfFile) cargoAuditable() ([]rustaudit.Package, bool) {
	s := e.f.Section(".dep-v0")
	if s == nil {
		s = e.f.Section(".rust-deps-v0")
	}
	if s == nil || s.Type == elf.SHT_NOBITS || s.Size == 0 {
		return nil, false
	}
	if s.Size > maxCargoSection {
		return nil, true
	}
	vi, err := rustaudit.GetDependencyInfo(e.r)
	if err != nil {
		return nil, !errors.Is(err, rustaudit.ErrNoRustDepInfo)
	}
	return vi.Packages, true
}

type fingerprint struct {
	name, purlTmpl string
	rx             *regexp.Regexp
}

// Version strings in .rodata that name well-known native components a
// uprobe patch could target, when no package database owns the file.
var fingerprints = []fingerprint{
	{"openssl", "pkg:generic/openssl@{v}", regexp.MustCompile(`OpenSSL (\d+\.\d+\.\d+[a-z]?)(?:-[a-z]+)? +\d+ \w{3} \d{4}`)},
	{"glibc", "pkg:generic/glibc@{v}", regexp.MustCompile(`GNU C Library \([^)]*\) (?:stable )?release version (\d+\.\d+(?:\.\d+)?)`)},
	{"zlib", "pkg:generic/zlib@{v}", regexp.MustCompile(`(?:de|in)flate (\d+\.\d+\.\d+(?:\.\d+)?) Copyright`)},
	{"nginx", "pkg:generic/nginx@{v}", regexp.MustCompile(`nginx version: nginx/(\d+\.\d+\.\d+)`)},
	{"httpd", "pkg:generic/apache/httpd@{v}", regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)},
	{"php", "pkg:generic/php@{v}", regexp.MustCompile(`X-Powered-By: PHP/(\d+\.\d+\.\d+)`)},
	{"ruby", "pkg:generic/ruby@{v}", regexp.MustCompile(`ruby (\d+\.\d+\.\d+)(?:p\d+)? \(\d{4}-\d\d-\d\d`)},
	{"node", "pkg:generic/node@{v}", regexp.MustCompile(`https://nodejs\.org/download/release/v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)/`)},
	{"openssh", "pkg:generic/openssh@{v}", regexp.MustCompile(`OpenSSH_(\d+\.\d+(?:p\d+)?)`)},
	{"sqlite", "pkg:generic/sqlite@{v}", regexp.MustCompile(`\x00(3\.\d{1,2}\.\d{1,2})\x00\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [0-9a-f]{20}`)},
	{"libxml2", "pkg:generic/libxml2@{v}", regexp.MustCompile(`libxml2-(\d+\.\d+\.\d+)`)},
	{"redis", "pkg:generic/redis@{v}", regexp.MustCompile(`redis_version:(\d+\.\d+\.\d+)`)},
	{"postgresql", "pkg:generic/postgresql@{v}", regexp.MustCompile(`PostgreSQL (\d+(?:\.\d+)?) on x86_64`)},
}

type fpMatch struct{ name, version, purl string }

// rodataFingerprints runs the patterns named in hints (all when nil).
func rodataFingerprints(hints map[string]bool, data []byte) []fpMatch {
	var out []fpMatch
	for _, f := range fingerprints {
		if hints != nil && !hints[f.name] {
			continue
		}
		if m := f.rx.FindSubmatch(data); m != nil {
			v := string(m[1])
			out = append(out, fpMatch{f.name, v, strings.ReplaceAll(f.purlTmpl, "{v}", v)})
		}
	}
	return out
}

func pythonVersionFromRodata(data []byte, xy string) string {
	rx := regexp.MustCompile(`\x00(` + regexp.QuoteMeta(xy) + `\.\d{1,2}(?:(?:a|b|rc)\d+)?\+?)\x00`)
	if m := rx.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}
