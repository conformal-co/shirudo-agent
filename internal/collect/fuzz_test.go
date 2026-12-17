// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// Native Go fuzz targets for every parser of input from a container, a
// package database, a binary or shirudo's output.
//
//	go test -run XXX -fuzz FuzzSQLite -fuzztime 5m ./internal/collect

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func FuzzPackageText(f *testing.F) {
	f.Add("NAME=\"x\"\nID=y\n")
	f.Add("CONFIG_BPF=y\nCONFIG_X=\"m\"\n")
	f.Fuzz(func(t *testing.T, s string) {
		parseOSRelease(s)
		parseKconfig(s)
	})
}

// FuzzELFNotes is what of the ELF reading is ours: the notes and the
// version strings. The file format itself is debug/elf's.
func FuzzELFNotes(f *testing.F) {
	f.Add([]byte("\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00abcdefghijklmnopqrst"))
	f.Add([]byte("\x00OpenSSL 3.0.2 15 Mar 2022\x00\x003.12.3\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		noteDesc(b, binary.LittleEndian, "GNU", 3)
		noteDesc(b, binary.BigEndian, "Go", 4)
		rodataFingerprints(nil, b)
		pythonVersionFromRodata(b, "3.12")
		if e, err := parseElf(bytes.NewReader(b)); err == nil {
			e.buildID()
			e.goBuildID()
			e.cargoAuditable()
		}
	})
}

func FuzzProcText(f *testing.F) {
	f.Add([]byte("55d0 r-xp 0 fd:01 1234 /usr/bin/x\n7f00 r-xp 0 08:02 99 /a b (deleted)\n"), "0::/system.slice/docker-0123.scope")
	f.Fuzz(func(t *testing.T, maps []byte, cg string) {
		for _, m := range parseMaps(maps) {
			if m.path == "" || m.path[0] != '/' || m.ino == 0 {
				t.Fatalf("%+v", m)
			}
			devOfMaps(m.dev)
		}
		containerOf(cg)
		parseNotesBuildID(maps)
		unescapeMount(cg)
	})
}

func FuzzLiveJSON(f *testing.F) {
	f.Add([]byte(`{"name":"inv_seen","entries":[{"key":"{ dev=1, ino=2, cgroup_id=3 }","value":"{ first_ns=1, last_ns=2, count=1, kind=3, last_pid=4, pad=0 }"}]}`))
	f.Add([]byte(`[{"entries":[{"key":"0x010000000000000002000000000000000300000000000000","value":"0x0a"}]}]` + "\n{}"))
	f.Fuzz(func(t *testing.T, b []byte) {
		es, _ := parseLiveJSON(b)
		for _, e := range es {
			if e.Ino == 0 {
				t.Fatal("entry without inode")
			}
		}
	})
}
