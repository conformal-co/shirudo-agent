// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// go-rpmdb opens a SQLite rpm database by its path. SQLite's own unix VFS
// resolves a /proc/self/fd/N link to the path behind it and opens that
// again, outside the root the file was resolved in. So the worker's
// default VFS is modernc's read-only fs.FS one, over the descriptors the
// worker hands out here and nothing else: SQLite reads the very file
// that was opened through the root, never opens a path, locks nothing and
// writes nothing.

import (
	"errors"
	"io"
	"io/fs"
	"sync"
	"time"

	"modernc.org/libc"
	sqlite3 "modernc.org/sqlite/lib"
	"modernc.org/sqlite/vfs"

	"github.com/conformal-co/shirudo-agent/internal/lang"
)

// fdFS serves the files registered in it by their /proc/self/fd name.
type fdFS struct {
	mu    sync.Mutex
	files map[string]*lang.File
}

var (
	rpmFS     = &fdFS{files: map[string]*lang.File{}}
	rpmVFS    sync.Once
	rpmVFSErr error
)

func (s *fdFS) Open(name string) (fs.File, error) {
	s.mu.Lock()
	f := s.files[name]
	s.mu.Unlock()
	if f == nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return &vfsFile{f: f, name: name}, nil
}

func (s *fdFS) add(name string, f *lang.File) {
	s.mu.Lock()
	s.files[name] = f
	s.mu.Unlock()
}

func (s *fdFS) remove(name string) {
	s.mu.Lock()
	delete(s.files, name)
	s.mu.Unlock()
}

// vfsFile is one opening of a registered file; closing it leaves the
// descriptor to its owner.
type vfsFile struct {
	f    *lang.File
	name string
	off  int64
}

func (f *vfsFile) Read(p []byte) (int, error) {
	n, err := f.f.ReadAt(p, f.off)
	f.off += int64(n)
	return n, err
}

func (f *vfsFile) Seek(off int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		off += f.off
	case io.SeekEnd:
		off += f.f.Size()
	}
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	f.off = off
	return off, nil
}

func (f *vfsFile) Stat() (fs.FileInfo, error) { return vfsInfo{f}, nil }
func (f *vfsFile) Close() error               { return nil }

type vfsInfo struct{ f *vfsFile }

func (i vfsInfo) Name() string       { return i.f.name }
func (i vfsInfo) Size() int64        { return i.f.f.Size() }
func (i vfsInfo) Mode() fs.FileMode  { return 0o444 }
func (i vfsInfo) ModTime() time.Time { return time.Time{} }
func (i vfsInfo) IsDir() bool        { return false }
func (i vfsInfo) Sys() any           { return nil }

// useFdVFS makes the fs.FS VFS over rpmFS SQLite's default, once.
func useFdVFS() error {
	rpmVFS.Do(func() {
		name, _, err := vfs.New(rpmFS)
		if err != nil {
			rpmVFSErr = err
			return
		}
		tls := libc.NewTLS()
		defer tls.Close()
		cname, err := libc.CString(name)
		if err != nil {
			rpmVFSErr = err
			return
		}
		defer libc.Xfree(tls, cname)
		// A VFS registered again with makeDflt becomes the default.
		p := sqlite3.Xsqlite3_vfs_find(tls, cname)
		if p == 0 || sqlite3.Xsqlite3_vfs_register(tls, p, 1) != sqlite3.SQLITE_OK {
			rpmVFSErr = errors.New("sqlite: the read-only VFS could not be made the default")
		}
	})
	return rpmVFSErr
}
