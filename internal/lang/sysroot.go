// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package lang

// Every file the scan reads is opened relative to a root fd the root
// side passed in, with openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS): an
// absolute symlink in a container resolves inside the container, ".."
// stops at its root, and /proc/<pid>/fd style jumps are refused.
// RESOLVE_NO_XDEV is not set: volumes and bind mounts inside a container
// (an app tree on a volume, a vendor dir bind-mounted in development)
// are part of what the container runs and must be read. Where openat2
// is refused with ENOSYS (a seccomp filter such as systemd's
// RestrictSUIDSGID=, which cannot look into its arguments) resolveAt
// walks the path the same way by names.
//
// A path is first resolved to an O_PATH fd, which never runs a file
// system's open handler; the pseudo file systems (proc, sysfs, ...) and
// anything but a regular file or directory are refused there, before
// the path is opened for reading. The second open must land on the same
// inode, or the read is refused.

import (
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	sysOpenat2 = 437 // the same number on every Linux architecture

	oPath = 0x200000

	resolveNoXdev       = 0x01
	resolveNoMagiclinks = 0x02
	resolveNoSymlinks   = 0x04
	resolveBeneath      = 0x08
	resolveInRoot       = 0x10
)

type openHow struct {
	flags   uint64
	mode    uint64
	resolve uint64
}

var (
	errNotRegular = errors.New("not a regular file")
	errPseudoFS   = errors.New("on a pseudo file system")
	errTooLarge   = errors.New("file too large")
	errChanged    = errors.New("file changed while opened")
	errRemoteFS   = errors.New("on a network or FUSE file system")
)

// Pseudo file systems nothing is read from.
var pseudoFS = map[int64]bool{
	0x9fa0:     true, // proc
	0x62656572: true, // sysfs
	0x64626720: true, // debugfs
	0x74726163: true, // tracefs
	0x73636673: true, // securityfs
	0xcafe4a11: true, // bpf
	0x63677270: true, // cgroup2
	0x27e0eb:   true, // cgroup
	0x1cd1:     true, // devpts
	0x62656570: true, // configfs
	0xde5e81e4: true, // efivarfs
	0x42494e4d: true, // binfmt_misc
	0x6e736673: true, // nsfs
	0x50495045: true, // pipefs
	0x534f434b: true, // sockfs
}

// File systems another machine or a user's process answers for: a dead
// server or a stalled daemon blocks a read for good, and the time budget
// is only looked at between calls. They are not read. Where the root
// side found such a mount in the scope's mount table the worker does
// not go near its path (Root.skip); the type check is for what is
// reached another way, through a symlink.
var remoteFS = map[int64]bool{
	0x6969:     true, // nfs
	0x517b:     true, // smb
	0xff534d42: true, // cifs
	0xfe534d42: true, // smb2
	0x01021997: true, // 9p
	0x65735546: true, // fuse
	0x0187:     true, // autofs
	0x00c36400: true, // ceph
	0x5346414f: true, // afs
	0x0bd00bd0: true, // lustre
	0x01161970: true, // gfs2
	0x7461636f: true, // ocfs2
	0x73757245: true, // coda
	0x564c:     true, // ncpfs
}

// RemoteFSType is whether a file system type of a mount table is one
// that is not read: the names of remoteFS.
func RemoteFSType(t string) bool {
	switch t {
	case "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "fuse", "fuseblk", "autofs", "ceph", "afs", "lustre", "gfs2",
		"ocfs2", "coda", "ncpfs", "ncp":
		return true
	}
	return strings.HasPrefix(t, "fuse.")
}

// noOpenat2 is set once openat2 answered ENOSYS: a kernel before 5.6,
// or a seccomp filter that refuses it because it cannot look into its
// arguments (systemd's RestrictSUIDSGID=, older container runtimes'
// default profiles). From then on paths are resolved by resolveAt.
var noOpenat2 bool

// DisableOpenat2 resolves every path as where openat2 is refused, or
// again with openat2; for the tests of what reads through a Root.
func DisableOpenat2(off bool) { noOpenat2 = off }

func openat2(dirfd int, path string, flags uint64, resolve uint64) (int, error) {
	if noOpenat2 {
		return resolveAt(dirfd, path, flags, resolve)
	}
	fd, err := sysOpenat2Call(dirfd, path, flags, resolve)
	if err == syscall.ENOSYS {
		noOpenat2 = true
		return resolveAt(dirfd, path, flags, resolve)
	}
	return fd, err
}

func sysOpenat2Call(dirfd int, path string, flags uint64, resolve uint64) (int, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return -1, err
	}
	how := openHow{flags: flags | syscall.O_CLOEXEC, resolve: resolve}
	for try := 0; ; try++ {
		fd, _, e := syscall.Syscall6(sysOpenat2, uintptr(dirfd), uintptr(unsafe.Pointer(p)),
			uintptr(unsafe.Pointer(&how)), unsafe.Sizeof(how), 0, 0)
		if e == 0 {
			return int(fd), nil
		}
		// EAGAIN: a rename or mount raced the RESOLVE_IN_ROOT walk.
		if (e == syscall.EINTR || e == syscall.EAGAIN) && try < 8 {
			continue
		}
		return -1, e
	}
}

// maxSymlinks is the kernel's limit on the links of one resolution.
const maxSymlinks = 40

// resolveAt does what openat2 does with the resolve flags shirudo uses,
// where openat2 is refused: it walks the path one name at a time with
// openat(O_PATH|O_NOFOLLOW) from dirfd, and reads each symlink it meets
// with readlinkat and continues with its text itself. With
// RESOLVE_IN_ROOT an absolute path or link starts again at dirfd and
// ".." stops there; with RESOLVE_BENEATH either is EXDEV;
// RESOLVE_NO_SYMLINKS makes a link ELOOP. ".." goes back to the
// directory the walk came from, which it holds open, never to the
// parent the file system names: the walk cannot leave dirfd's tree by a
// name. A magic link (/proc/<pid>/fd/N) is never jumped through: its
// text is resolved like any other link's, inside the root. A trailing
// link is followed unless flags has O_NOFOLLOW, as openat2 does.
func resolveAt(dirfd int, path string, flags uint64, resolve uint64) (int, error) {
	inRoot := resolve&resolveInRoot != 0
	beneath := resolve&resolveBeneath != 0
	var stack []int // the directories walked into below dirfd
	cur := func() int {
		if len(stack) == 0 {
			return dirfd
		}
		return stack[len(stack)-1]
	}
	reset := func() {
		for _, fd := range stack {
			syscall.Close(fd)
		}
		stack = stack[:0]
	}
	defer reset()
	if path == "" {
		return -1, syscall.ENOENT
	}
	if strings.HasPrefix(path, "/") && beneath {
		return -1, syscall.EXDEV
	}
	rest := strings.Split(path, "/")
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		last := true
		for _, n := range rest {
			if n != "" && n != "." {
				last = false
				break
			}
		}
		switch name {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				if beneath || !inRoot {
					return -1, syscall.EXDEV
				}
				continue
			}
			syscall.Close(stack[len(stack)-1])
			stack = stack[:len(stack)-1]
			continue
		}
		fd, err := openatRetry(cur(), name, oPath|syscall.O_NOFOLLOW)
		if err != nil {
			return -1, err
		}
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			syscall.Close(fd)
			return -1, err
		}
		if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
			if last && flags&syscall.O_NOFOLLOW != 0 {
				if flags&oPath == 0 {
					syscall.Close(fd)
					return -1, syscall.ELOOP
				}
				return fd, nil
			}
			target, err := readlinkFD(fd)
			syscall.Close(fd)
			if err != nil {
				return -1, err
			}
			if links++; links > maxSymlinks || resolve&resolveNoSymlinks != 0 {
				return -1, syscall.ELOOP
			}
			if strings.HasPrefix(target, "/") {
				if beneath || !inRoot {
					return -1, syscall.EXDEV
				}
				reset()
			}
			rest = append(strings.Split(target, "/"), rest...)
			continue
		}
		if !last {
			if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				syscall.Close(fd)
				return -1, syscall.ENOTDIR
			}
			stack = append(stack, fd)
			continue
		}
		if flags&oPath != 0 {
			if flags&syscall.O_DIRECTORY != 0 && st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
				syscall.Close(fd)
				return -1, syscall.ENOTDIR
			}
			return fd, nil
		}
		syscall.Close(fd)
		// The name was a file, not a link, a moment ago; O_NOFOLLOW
		// refuses it if it became one since.
		return openatRetry(cur(), name, flags|syscall.O_NOFOLLOW)
	}
	// The path ends at a directory the walk is in: dirfd itself, or
	// one it went into.
	return openatRetry(cur(), ".", flags)
}

func openatRetry(dirfd int, name string, flags uint64) (int, error) {
	for {
		fd, err := syscall.Openat(dirfd, name, int(flags|syscall.O_CLOEXEC), 0)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

// readlinkFD is the text of the symlink an O_PATH|O_NOFOLLOW fd stands
// for.
func readlinkFD(fd int) (string, error) {
	for size := 256; size <= 1<<16; size *= 4 {
		buf := make([]byte, size)
		n, err := readlinkat(fd, "", buf)
		if err != nil {
			return "", err
		}
		if n < size {
			return string(buf[:n]), nil
		}
	}
	return "", syscall.ENAMETOOLONG
}

func readlinkat(dirfd int, path string, buf []byte) (int, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	n, _, e := syscall.Syscall6(syscall.SYS_READLINKAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

func fstatOK(fd int) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return st, err
	}
	refused, known := devPseudo[st.Dev]
	if !known {
		var sf syscall.Statfs_t
		if err := syscall.Fstatfs(fd, &sf); err != nil {
			return st, err
		}
		// The type is 32 bits wide; it is signed on some architectures.
		switch t := int64(uint32(sf.Type)); {
		case pseudoFS[t]:
			refused = errPseudoFS
		case remoteFS[t]:
			refused = errRemoteFS
		}
		devPseudo[st.Dev] = refused
	}
	return st, refused
}

// devPseudo caches, per device, why its file system is not read (nil:
// it is read); one fstatfs per device and scan.
var devPseudo = map[uint64]error{}

func isReg(st *syscall.Stat_t) bool { return st.Mode&syscall.S_IFMT == syscall.S_IFREG }
func isDir(st *syscall.Stat_t) bool { return st.Mode&syscall.S_IFMT == syscall.S_IFDIR }

// Root is one filesystem as a process sees it.
type Root struct {
	fd    int
	scope string
	// skip are the mount points, as paths inside the root, of the
	// network and FUSE file systems the root side found in the scope's
	// mount table. Nothing at or below them is opened, so that a mount
	// that hangs is not touched; refused are those something was asked
	// of.
	skip    []string
	refused map[string]bool
}

// SetSkip sets the mount points that are not read.
func (r *Root) SetSkip(mounts []string) {
	r.skip = nil
	for _, m := range mounts {
		r.skip = append(r.skip, path.Clean("/"+m))
	}
}

// Skipped is the mount point at or above inner that is not read, ""
// for a path that is read. It notes that the mount was asked for.
func (r *Root) Skipped(inner string) string {
	if len(r.skip) == 0 {
		return ""
	}
	p := path.Clean("/" + inner)
	for _, m := range r.skip {
		if p == m || m == "/" || strings.HasPrefix(p, m+"/") {
			if r.refused == nil {
				r.refused = map[string]bool{}
			}
			r.refused[m] = true
			return m
		}
	}
	return ""
}

// Refused are the mount points something was asked of and that were
// not read, sorted.
func (r *Root) Refused() []string {
	out := make([]string, 0, len(r.refused))
	for m := range r.refused {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// Unread are the mount points that are not read and that hold, or may
// hold, what the scan looks for: those something was asked of, and
// those in a tree the file-system walk starts from.
func (r *Root) Unread() []string {
	out := map[string]bool{}
	for m := range r.refused {
		out[m] = true
	}
	for _, m := range r.skip {
		for _, top := range appTops {
			top = strings.TrimSuffix(top, "*")
			if m == "/" || m == top || strings.HasPrefix(m, top+"/") || strings.HasPrefix(top, m+"/") ||
				(strings.HasSuffix(top, "tomcat") && strings.HasPrefix(m, top)) {
				out[m] = true
			}
		}
	}
	return sortedSet(out)
}

func (r *Root) rel(inner string) string {
	if inner == "" {
		return "/"
	}
	return inner
}

// stat resolves inner (following symlinks inside the root) and stats it.
func (r *Root) stat(inner string) (syscall.Stat_t, error) {
	budget.ops++
	if r.Skipped(inner) != "" {
		return syscall.Stat_t{}, errRemoteFS
	}
	fd, err := openat2(r.fd, r.rel(inner), oPath, resolveInRoot|resolveNoMagiclinks)
	if err != nil {
		return syscall.Stat_t{}, err
	}
	defer syscall.Close(fd)
	return fstatOK(fd)
}

// Exists is whether inner resolves inside the root.
func (r *Root) Exists(inner string) bool {
	_, err := r.stat(inner)
	return err == nil
}

func (r *Root) IsDir(inner string) bool {
	st, err := r.stat(inner)
	return err == nil && isDir(&st)
}

// open opens a regular file read-only and non-blocking.
func (r *Root) OpenFile(inner string) (*File, error) {
	budget.ops++
	if r.Skipped(inner) != "" {
		return nil, errRemoteFS
	}
	pfd, err := openat2(r.fd, r.rel(inner), oPath, resolveInRoot|resolveNoMagiclinks)
	if err != nil {
		return nil, err
	}
	pst, err := fstatOK(pfd)
	syscall.Close(pfd)
	if err != nil {
		return nil, err
	}
	if !isReg(&pst) {
		return nil, errNotRegular
	}
	fd, err := openat2(r.fd, r.rel(inner), syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY,
		resolveInRoot|resolveNoMagiclinks)
	if err != nil {
		return nil, err
	}
	st, err := fstatOK(fd)
	if err == nil && (!isReg(&st) || st.Dev != pst.Dev || st.Ino != pst.Ino) {
		err = errChanged
	}
	if err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return &File{fd: fd, size: st.Size}, nil
}

// ReadFile reads at most limit bytes:
// a longer file is truncated, which makes a JSON document fail to parse.
func (r *Root) ReadFile(inner string, limit int64) ([]byte, error) {
	f, err := r.OpenFile(inner)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	n := f.size
	if n > limit {
		n = limit
	}
	if n < 0 {
		n = 0
	}
	if err := budget.take(n); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, n+1)
	for int64(len(buf)) < limit {
		if len(buf) == cap(buf) {
			if int64(cap(buf)) >= limit {
				break
			}
			nb := make([]byte, len(buf), min(limit, int64(2*cap(buf)+4096)))
			copy(nb, buf)
			buf = nb
		}
		end := int64(cap(buf))
		if end > limit {
			end = limit
		}
		m, err := syscall.Read(f.fd, buf[len(buf):end])
		if err == syscall.EINTR || err == syscall.EAGAIN {
			continue
		}
		if err != nil {
			return nil, err
		}
		if m == 0 {
			break
		}
		buf = buf[:len(buf)+m]
	}
	stats.FilesRead++
	return buf, nil
}

// ListDir is a directory's names, sorted, through the root;
// nil when it is not a readable directory.
func (r *Root) ListDir(inner string) []string {
	budget.ops++
	if r.Skipped(inner) != "" {
		return nil
	}
	pfd, err := openat2(r.fd, r.rel(inner), oPath, resolveInRoot|resolveNoMagiclinks)
	if err != nil {
		return nil
	}
	pst, err := fstatOK(pfd)
	syscall.Close(pfd)
	if err != nil || !isDir(&pst) {
		return nil
	}
	fd, err := openat2(r.fd, r.rel(inner), syscall.O_RDONLY|syscall.O_DIRECTORY, resolveInRoot|resolveNoMagiclinks)
	if err != nil {
		return nil
	}
	st, err := fstatOK(fd)
	if err != nil || st.Ino != pst.Ino || st.Dev != pst.Dev {
		syscall.Close(fd)
		return nil
	}
	ents, err := readDirFD(fd)
	syscall.Close(fd)
	if err != nil {
		return nil
	}
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.name
	}
	sort.Strings(names)
	return names
}

type dirent struct {
	name string
	typ  uint8
}

const maxDirEntries = 1 << 20

// readDirFD reads a directory fd with getdents64; it closes nothing.
func readDirFD(fd int) ([]dirent, error) {
	var out []dirent
	buf := make([]byte, 32<<10)
	for {
		n, err := syscall.ReadDirent(fd, buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return out, err
		}
		if n <= 0 {
			return out, nil
		}
		b := buf[:n]
		for len(b) >= 19 {
			reclen := int(*(*uint16)(unsafe.Pointer(&b[16])))
			if reclen < 19 || reclen > len(b) {
				return out, syscall.EINVAL
			}
			typ := b[18]
			nm := b[19:reclen]
			for i, c := range nm {
				if c == 0 {
					nm = nm[:i]
					break
				}
			}
			s := string(nm)
			if s != "." && s != ".." {
				out = append(out, dirent{s, typ})
			}
			b = b[reclen:]
		}
		if len(out) > maxDirEntries {
			return out, errors.New("directory too large")
		}
	}
}

// File is an open regular file; it reads with pread so the zip reader
// can use it as an io.ReaderAt.
type File struct {
	fd   int
	size int64
}

func (f *File) ReadAt(p []byte, off int64) (int, error) {
	done := 0
	for done < len(p) {
		n, err := syscall.Pread(f.fd, p[done:], off+int64(done))
		if err == syscall.EINTR || err == syscall.EAGAIN {
			continue
		}
		if err != nil {
			return done, err
		}
		if n == 0 {
			return done, io.EOF
		}
		done += n
	}
	return done, nil
}

func (f *File) Close() error {
	if f.fd >= 0 {
		syscall.Close(f.fd)
		f.fd = -1
	}
	return nil
}

// openRootFD checks an inherited fd is a directory before it is used as a root.
func openRootFD(fd int) (*Root, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if !isDir(&st) {
		return nil, errors.New("root fd is not a directory")
	}
	syscall.CloseOnExec(fd)
	return &Root{fd: fd}, nil
}

// For tests: a root on a host directory.
func openRootDir(path string) (*Root, error) {
	fd, err := syscall.Open(path, oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return &Root{fd: fd}, nil
}

// NewRoot makes the root of a scope from the directory fd the worker
// inherited for it.
func NewRoot(fd int, scope string) (*Root, error) {
	r, err := openRootFD(fd)
	if err != nil {
		return nil, err
	}
	r.scope = scope
	return r, nil
}

// Scope is the scope the root belongs to.
func (r *Root) Scope() string { return r.scope }

// FD is the root's directory fd.
func (r *Root) FD() int { return r.fd }

// IsRegular is whether inner resolves, inside the root, to a regular file.
func (r *Root) IsRegular(inner string) bool {
	st, err := r.stat(inner)
	return err == nil && isReg(&st)
}

// Stat resolves inner inside the root and returns its (dev, ino, size,
// mode); ok false when it does not resolve.
func (r *Root) Stat(inner string) (dev, ino uint64, size int64, mode uint32, ok bool) {
	st, err := r.stat(inner)
	if err != nil {
		return 0, 0, 0, 0, false
	}
	return st.Dev, st.Ino, st.Size, st.Mode, true
}

func (f *File) Size() int64 { return f.size }
func (f *File) Fd() int     { return f.fd }

// NewFileFD wraps an inherited fd of a regular file: an executable or a
// mapped file the root side opened.
func NewFileFD(fd int, size int64) *File { return &File{fd: fd, size: size} }
