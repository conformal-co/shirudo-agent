// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// Application files: the files a build binds to by content
// (component.FileSHA256). The inventory does not search for them: the
// agent names them (WorkerRequest.Files), and the worker opens each one
// at its path in the host and in every container's root, as the uprobe
// search of shirudo does, and hashes what it finds. A file that is not
// there is not there; one that is there and cannot be read is a gap of
// its scope, so that nothing loaded for it is unloaded for want of
// reading it.

import (
	"errors"
	"fmt"
	"io/fs"
	"syscall"

	"github.com/conformal-co/shirudo-agent/internal/component"
	"github.com/conformal-co/shirudo-agent/internal/lang"
)

// Limits on what is asked.
const (
	MaxAppFiles    = 256
	maxAppFileSize = 64 << 20
)

// CheckFiles holds the files asked for to their shape: absolute, clean
// paths, at most MaxAppFiles.
func CheckFiles(files []string) error {
	if len(files) > MaxAppFiles {
		return fmt.Errorf("%d files asked for, at most %d", len(files), MaxAppFiles)
	}
	for _, f := range files {
		if !component.ValidFilePath(f) {
			return fmt.Errorf("%q is not an absolute, clean path", plain(f))
		}
	}
	return nil
}

// appFiles adds the files asked for that a scope's root has, each a
// component named by component.FilePURL with its hash. In a scope where
// processes run a file counts as in use: an interpreter reads a source
// file and does not map it, so no process can be told to have it open.
func (w *worker) appFiles(r *lang.Root, pids int) {
	if CheckFiles(w.req.Files) != nil {
		w.h.Gap(r.Scope(), "the files asked for are not absolute, clean paths: none was read")
		return
	}
	scope := r.Scope()
	runtime := lang.Installed
	if pids > 0 {
		runtime = lang.InUse
	}
	for _, p := range w.req.Files {
		f, err := r.OpenFile(p)
		if err != nil {
			var errno syscall.Errno
			if errors.Is(err, fs.ErrNotExist) || (errors.As(err, &errno) && (errno == syscall.ENOENT || errno == syscall.ENOTDIR)) {
				continue
			}
			w.h.Gap(scope, fmt.Sprintf("file %s asked for by a patch not read: %v", plain(p), err))
			continue
		}
		var sum string
		if f.Size() <= maxAppFileSize {
			sum = sha256Of(f)
		}
		f.Close()
		if sum == "" {
			w.h.Gap(scope, fmt.Sprintf("file %s asked for by a patch not hashed: more than %d bytes", plain(p), maxAppFileSize))
			continue
		}
		id := component.FilePURL(p)
		purl := lang.Purl(id.Type, id.Name, "", "", id.Qualifiers)
		w.inv.Add(scope, "file", "app-file", id.Name, "", purl, p, "file asked for by a patch", runtime, 0, "app:"+p,
			lang.P(propPrefix+component.FileSHA256, sum), lang.P("shirudo:sha256", sum))
	}
}

// ImageFiles is the inventory of an image at build time, for an image
// that runs without a host agent: the application files asked for,
// hashed under root (an unpacked image, or / in a build stage), as the
// host's components, in use. It says nothing else of the image, and
// does not say that it read it to the end.
func ImageFiles(root string, files []string, agentVersion string) ([]byte, error) {
	if err := CheckFiles(files); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(root, oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", root, err)
	}
	defer syscall.Close(fd)
	r, err := lang.NewRoot(fd, "host")
	if err != nil {
		return nil, err
	}
	req := &WorkerRequest{Files: files, AgentVersion: agentVersion}
	if req.Serial, err = serial(); err != nil {
		return nil, err
	}
	w := newWorker(req)
	lang.UseScope("host")
	w.appFiles(r, 1)
	lc, _ := w.inv.CycloneDX(nil, nil)
	bom := newBOM(req)
	bom.Metadata.Component.Name = "image " + root
	props := []lang.JProp{}
	for _, e := range w.h.Errors() {
		props = append(props, lang.JProp{Name: "shirudo:gap", Value: plain(e.Error)})
	}
	bom.Metadata.Component.Properties = &props
	if len(lc) > 0 {
		bom.Components = &lc
	}
	return marshalNoEscape(bom)
}
