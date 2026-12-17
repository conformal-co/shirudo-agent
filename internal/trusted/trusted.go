// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// Package trusted says whether a local file is the operator's: one
// rule for everything the agent decides from without a signature, which
// is the policy, the state, and a catalog or records the policy names
// by path.
package trusted

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func owner(fi os.FileInfo, path string) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no owner to check", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s: owned by uid %d, not by root or the agent's user", path, st.Uid)
	}
	return nil
}

// Check is nil when nobody but root, or the user the agent runs as,
// can change what path holds: the file or directory itself is theirs
// and not writable by its group or by others, and so is every
// directory above it, where the sticky bit excuses the write bits (in
// /tmp nobody else can replace what is ours). The sticky bit excuses
// nothing on path itself. Symbolic links are followed first, so the
// chain that is checked is the one that is read.
func Check(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if real, err = filepath.Abs(real); err != nil {
		return err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return err
	}
	if err := owner(fi, real); err != nil {
		return err
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: writable by its group or by others (mode %04o)", real, fi.Mode().Perm())
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		di, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if err := owner(di, dir); err != nil {
			return err
		}
		if di.Mode().Perm()&0o022 != 0 && di.Mode()&os.ModeSticky == 0 {
			return fmt.Errorf("%s: writable by its group or by others (mode %04o)", dir, di.Mode().Perm())
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// ReadFile reads a file that passes Check. A file that is not there is
// the os.IsNotExist error of os.ReadFile, unchecked: there is nothing
// to trust.
func ReadFile(path string) ([]byte, error) {
	if _, err := os.Lstat(path); err != nil {
		return nil, err
	}
	if err := Check(path); err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

// WriteFile replaces path with data so that a crash, a power loss
// included, leaves either the old file or the new one whole: the data
// goes to a new file in the same directory, which is synced to disk
// and renamed over path, and then the directory is synced so that the
// rename is on disk too. The directory is made for the agent alone when
// it is missing.
func WriteFile(path string, data []byte, mode os.FileMode) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err = f.Chmod(mode); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
