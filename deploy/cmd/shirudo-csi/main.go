// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

// shirudo-csi is a CSI node driver for inline ephemeral volumes that
// serves the node's /run/shirudo-runtime read-only to a pod:
//
//	volumes:
//	- name: shirudo-runtime
//	  csi: { driver: runtime.shirudo.dev, readOnly: true }
//
// A csi volume is allowed under the restricted Pod Security Standard,
// where a hostPath volume is not (it is refused from baseline up), so
// the webhook injects this in place of hostPath in such namespaces.
// The driver itself runs privileged, in the DaemonSet's namespace.
//
// The DaemonSet's hostPath volume makes the node's directory when it is
// missing, so a node without runtime patches publishes an empty
// directory and the pod starts. A pod with the volume does wait for
// this driver: without it on the node the pod stays in
// ContainerCreating.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const driverName = "runtime.shirudo.dev"

var version = "0.1.0"

type driver struct {
	csi.UnimplementedIdentityServer
	csi.UnimplementedNodeServer
	nodeID string
	source string // the node's /run/shirudo-runtime as this container sees it
	// The mount table, behind functions for the tests.
	mounted func(path string) bool
	mount   func(source, target string, flags uintptr) error
	unmount func(target string) error
}

func (d *driver) GetPluginInfo(context.Context, *csi.GetPluginInfoRequest) (*csi.GetPluginInfoResponse, error) {
	return &csi.GetPluginInfoResponse{Name: driverName, VendorVersion: version}, nil
}

func (d *driver) GetPluginCapabilities(context.Context, *csi.GetPluginCapabilitiesRequest) (*csi.GetPluginCapabilitiesResponse, error) {
	return &csi.GetPluginCapabilitiesResponse{}, nil
}

func (d *driver) Probe(context.Context, *csi.ProbeRequest) (*csi.ProbeResponse, error) {
	return &csi.ProbeResponse{}, nil
}

func (d *driver) NodeGetCapabilities(context.Context, *csi.NodeGetCapabilitiesRequest) (*csi.NodeGetCapabilitiesResponse, error) {
	return &csi.NodeGetCapabilitiesResponse{}, nil
}

func (d *driver) NodeGetInfo(context.Context, *csi.NodeGetInfoRequest) (*csi.NodeGetInfoResponse, error) {
	return &csi.NodeGetInfoResponse{NodeId: d.nodeID}, nil
}

func mounted(path string) bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Fields(l)
		if len(f) > 4 && f[4] == path {
			return true
		}
	}
	return false
}

func (d *driver) NodePublishVolume(_ context.Context, r *csi.NodePublishVolumeRequest) (*csi.NodePublishVolumeResponse, error) {
	target := r.GetTargetPath()
	if target == "" || !filepath.IsAbs(target) {
		return nil, status.Error(codes.InvalidArgument, "target path")
	}
	if d.mounted(target) {
		return &csi.NodePublishVolumeResponse{}, nil
	}
	if err := os.MkdirAll(target, 0o750); err != nil {
		return nil, status.Errorf(codes.Internal, "mkdir %s: %v", target, err)
	}
	if err := d.mount(d.source, target, unix.MS_BIND|unix.MS_REC); err != nil {
		return nil, status.Errorf(codes.Internal, "bind %s: %v", target, err)
	}
	// Read-only whatever the pod asks: the files are the node's.
	if err := d.mount("", target, unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV); err != nil {
		if uerr := d.unmount(target); uerr != nil {
			log.Printf("unmount %s: %v", target, uerr)
		}
		return nil, status.Errorf(codes.Internal, "remount ro %s: %v", target, err)
	}
	log.Printf("published %s for pod %s/%s", target,
		r.GetVolumeContext()["csi.storage.k8s.io/pod.namespace"], r.GetVolumeContext()["csi.storage.k8s.io/pod.name"])
	return &csi.NodePublishVolumeResponse{}, nil
}

func (d *driver) NodeUnpublishVolume(_ context.Context, r *csi.NodeUnpublishVolumeRequest) (*csi.NodeUnpublishVolumeResponse, error) {
	target := r.GetTargetPath()
	if target == "" {
		return nil, status.Error(codes.InvalidArgument, "target path")
	}
	for d.mounted(target) {
		if err := d.unmount(target); err != nil {
			return nil, status.Errorf(codes.Internal, "unmount %s: %v", target, err)
		}
	}
	if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
		return nil, status.Errorf(codes.Internal, "remove %s: %v", target, err)
	}
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

func main() {
	endpoint := flag.String("endpoint", "/csi/csi.sock", "CSI socket")
	source := flag.String("source", "/run/shirudo-runtime", "the node's runtime directory as mounted in this container")
	nodeID := flag.String("node-id", os.Getenv("NODE_NAME"), "node name")
	flag.Parse()
	log.SetFlags(0)
	log.SetPrefix("shirudo-csi: ")
	os.Remove(*endpoint)
	l, err := net.Listen("unix", *endpoint)
	if err != nil {
		log.Fatal(err)
	}
	d := &driver{nodeID: *nodeID, source: *source, mounted: mounted,
		mount:   func(src, dst string, flags uintptr) error { return unix.Mount(src, dst, "", flags, "") },
		unmount: func(dst string) error { return unix.Unmount(dst, unix.MNT_DETACH) }}
	s := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		resp, err := h(ctx, req)
		if err != nil {
			log.Printf("%s: %v", info.FullMethod, err)
		}
		return resp, err
	}))
	csi.RegisterIdentityServer(s, d)
	csi.RegisterNodeServer(s, d)
	fmt.Fprintf(os.Stderr, "shirudo-csi: %s %s serving %s on %s\n", driverName, version, *source, *endpoint)
	log.Fatal(s.Serve(l))
}
