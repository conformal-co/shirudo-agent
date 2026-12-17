// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// table is a mount table in memory: what is mounted where, with which
// flags, and the calls that failed on purpose.
type table struct {
	mounts      map[string][]uintptr
	calls       []string
	failRemount bool
}

func (m *table) driver(source string) *driver {
	m.mounts = map[string][]uintptr{}
	return &driver{nodeID: "n1", source: source,
		mounted: func(p string) bool { return len(m.mounts[p]) > 0 },
		mount: func(src, dst string, flags uintptr) error {
			if flags&unix.MS_REMOUNT != 0 {
				m.calls = append(m.calls, "remount "+dst)
				if m.failRemount {
					return errors.New("EPERM")
				}
			} else {
				m.calls = append(m.calls, "bind "+src+" "+dst)
			}
			m.mounts[dst] = append(m.mounts[dst], flags)
			return nil
		},
		unmount: func(dst string) error {
			m.calls = append(m.calls, "unmount "+dst)
			delete(m.mounts, dst)
			return nil
		}}
}

func TestNodePublish(t *testing.T) {
	ctx := context.Background()
	var m table
	d := m.driver("/run/shirudo-runtime")
	target := filepath.Join(t.TempDir(), "pods", "uid", "volumes", "mount")

	for _, bad := range []string{"", "relative/path"} {
		_, err := d.NodePublishVolume(ctx, &csi.NodePublishVolumeRequest{TargetPath: bad})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("target %q: %v", bad, err)
		}
	}
	// What the pod asks for is not read: writable, another path.
	req := &csi.NodePublishVolumeRequest{TargetPath: target, Readonly: false,
		VolumeContext: map[string]string{"source": "/etc", "path": "/"}}
	if _, err := d.NodePublishVolume(ctx, req); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(target); err != nil || !fi.IsDir() {
		t.Fatalf("target not made: %v", err)
	}
	want := []string{"bind /run/shirudo-runtime " + target, "remount " + target}
	if !reflect.DeepEqual(m.calls, want) {
		t.Fatalf("calls %v, want %v", m.calls, want)
	}
	flags := m.mounts[target]
	if flags[0] != unix.MS_BIND|unix.MS_REC {
		t.Errorf("bind flags %#x", flags[0])
	}
	if ro := uintptr(unix.MS_BIND | unix.MS_REMOUNT | unix.MS_RDONLY | unix.MS_NOSUID | unix.MS_NODEV); flags[1] != ro {
		t.Errorf("remount flags %#x, want %#x", flags[1], ro)
	}
	// Kubelet repeats the call: nothing is mounted twice.
	if _, err := d.NodePublishVolume(ctx, req); err != nil || len(m.calls) != 2 {
		t.Errorf("second publish: %v, calls %v", err, m.calls)
	}

	if _, err := d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{TargetPath: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) || d.mounted(target) {
		t.Errorf("target left behind: %v", err)
	}
	// And unpublishing what is gone is no error.
	if _, err := d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{TargetPath: target}); err != nil {
		t.Errorf("second unpublish: %v", err)
	}
	if _, err := d.NodeUnpublishVolume(ctx, &csi.NodeUnpublishVolumeRequest{}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("unpublish without a target: %v", err)
	}
}

// A volume that cannot be made read-only is not left writable in the pod.
func TestNodePublishRemountFails(t *testing.T) {
	m := table{failRemount: true}
	d := m.driver("/run/shirudo-runtime")
	target := filepath.Join(t.TempDir(), "mount")
	_, err := d.NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{TargetPath: target})
	if status.Code(err) != codes.Internal {
		t.Fatalf("err %v", err)
	}
	if d.mounted(target) || m.calls[len(m.calls)-1] != "unmount "+target {
		t.Errorf("writable bind left: %v", m.calls)
	}
}

func TestMounted(t *testing.T) {
	if !mounted("/proc") || mounted("/proc/self") || mounted("/no/such/mount") {
		t.Errorf("mounted: /proc %v, /proc/self %v", mounted("/proc"), mounted("/proc/self"))
	}
}
