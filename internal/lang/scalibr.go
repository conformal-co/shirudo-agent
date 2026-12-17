// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

// osv-scalibr's extractors read the files whose format they know: package
// databases and the metadata of the language ecosystems. They are handed
// one file at a time, the one the scan found where a process or a walk
// led it, through a scalibr file system over the scope's root: every
// open resolves inside the root (sysroot.go), is charged to the scope's
// read budget, and never leaves it. What the extractors give back is
// mapped into the component model by the callers.

import (
	"context"
	"io"
	"io/fs"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/log"
)

func init() {
	// The extractors' notes about files they skip are no gaps: what
	// matters is reported through the scan's own errors.
	log.SetLogger(quietLog{})
}

type quietLog struct{}

func (quietLog) Errorf(string, ...any) {}
func (quietLog) Warnf(string, ...any)  {}
func (quietLog) Infof(string, ...any)  {}
func (quietLog) Debugf(string, ...any) {}
func (quietLog) Error(...any)          {}
func (quietLog) Warn(...any)           {}
func (quietLog) Info(...any)           {}
func (quietLog) Debug(...any)          {}

// rootFS is a root as a scalibr file system; its names are relative to
// the root.
type rootFS struct{ r *Root }

var _ scalibrfs.FS = rootFS{}

func (f rootFS) inner(name string) string { return "/" + strings.TrimPrefix(path.Clean("/"+name), "/") }

func (f rootFS) Open(name string) (fs.File, error) {
	inner := f.inner(name)
	fh, err := f.r.OpenFile(inner)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	if err := budget.take(fh.size); err != nil {
		fh.Close()
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	stats.FilesRead++
	return &rootFile{File: fh, name: path.Base(inner)}, nil
}

func (f rootFS) Stat(name string) (fs.FileInfo, error) {
	st, err := f.r.stat(f.inner(name))
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return statInfo{path.Base(f.inner(name)), st}, nil
}

func (f rootFS) ReadDir(name string) ([]fs.DirEntry, error) {
	inner := f.inner(name)
	if !f.r.IsDir(inner) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	var out []fs.DirEntry
	for _, n := range f.r.ListDir(inner) {
		if st, err := f.r.stat(path.Join(inner, n)); err == nil {
			out = append(out, fs.FileInfoToDirEntry(statInfo{n, st}))
		}
	}
	return out, nil
}

// rootFile is an open regular file of a root, read from its start or at
// an offset.
type rootFile struct {
	*File
	name string
	off  int64
}

func (f *rootFile) Read(p []byte) (int, error) {
	if f.off >= f.size {
		return 0, io.EOF
	}
	if int64(len(p)) > f.size-f.off {
		p = p[:f.size-f.off]
	}
	n, err := f.ReadAt(p, f.off)
	f.off += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

func (f *rootFile) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		off += f.off
	case io.SeekEnd:
		off += f.size
	}
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	f.off = off
	return off, nil
}

func (f *rootFile) Stat() (fs.FileInfo, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(f.fd, &st); err != nil {
		return nil, err
	}
	return statInfo{f.name, st}, nil
}

type statInfo struct {
	name string
	st   syscall.Stat_t
}

func (i statInfo) Name() string { return i.name }
func (i statInfo) Size() int64  { return i.st.Size }
func (i statInfo) Mode() fs.FileMode {
	m := fs.FileMode(i.st.Mode & 0o777)
	switch i.st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		m |= fs.ModeDir
	case syscall.S_IFLNK:
		m |= fs.ModeSymlink
	case syscall.S_IFREG:
	default:
		m |= fs.ModeIrregular
	}
	return m
}
func (i statInfo) ModTime() time.Time { return time.Unix(i.st.Mtim.Sec, i.st.Mtim.Nsec) }
func (i statInfo) IsDir() bool        { return i.Mode().IsDir() }
func (i statInfo) Sys() any           { return nil }

func mustExtractor(e filesystem.Extractor, err error) filesystem.Extractor {
	if err != nil {
		panic(err)
	}
	return e
}

// Extract runs a scalibr extractor on one file of a root, inner being its
// path inside the root. ok is false when the file could not be opened,
// err is the extractor's own; with both, the packages it got before the
// error are returned.
func Extract(ext filesystem.Extractor, r *Root, inner string) (pkgs []*extractor.Package, ok bool, err error) {
	fsys := rootFS{r}
	rel := strings.TrimPrefix(fsys.inner(inner), "/")
	f, err := fsys.Open(rel)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	inv, err := ext.Extract(context.Background(), &filesystem.ScanInput{FS: fsys, Path: rel, Info: info, Reader: f})
	return inv.Packages, true, err
}
