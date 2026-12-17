// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/conformal-co/shirudo-agent/internal/lang"
)

// Inventory runs a scan: /proc and the fds here (root), every parser in
// the sandboxed worker. It returns the CycloneDX document. Where the
// worker fails, the document says that no scope was read; an error is
// what the root side itself could not do.
func Inventory(o BuildOptions, sandbox bool) ([]byte, error) {
	t0 := time.Now()
	req, fs, procs, err := buildRequest(o)
	if err != nil {
		return nil, err
	}
	defer fs.close()
	req.StartedNS = t0.UnixNano()
	req.Timestamp = t0.UTC().Format("2006-01-02T15:04:05Z")
	if req.Serial, err = serial(); err != nil {
		return nil, err
	}
	if o.Live {
		req.Live = readLive(o.ShirudoBin, o.StateDir, procs, o.OnlyContainer)
	}
	// The worker stops by itself at its time budget; ten seconds past it,
	// it is killed.
	out, err := SpawnWorker(req, fs.files, time.Duration(req.TimeBudget+10)*time.Second, sandbox)
	if err == nil {
		// The worker's output is data from the sandbox: it must be one JSON
		// document of the expected shape before it is written anywhere.
		var check struct {
			BomFormat  string            `json:"bomFormat"`
			Components []json.RawMessage `json:"components"`
		}
		if json.Unmarshal(out, &check) != nil || check.BomFormat != "CycloneDX" {
			err = fmt.Errorf("worker: its output is not a CycloneDX document")
		}
	}
	if err != nil {
		// A worker that was killed, died or could not lock itself in has
		// read nothing that can be used. That is an inventory in which no
		// scope is complete, not an inventory in which nothing is there.
		fmt.Fprintf(os.Stderr, "shirudo-agent inventory: %s: no scope was read\n", plain(err.Error()))
		return unreadDocument(req, err.Error())
	}
	return []byte(strings.TrimRight(string(out), "\n")), nil
}

// unreadDocument is the document of a scan whose worker gave nothing:
// the host and every container the root side found, each marked as not
// read, with the reason. It has no components and no kernel.
func unreadDocument(req *WorkerRequest, reason string) ([]byte, error) {
	bom := newBOM(req)
	hp := []lang.JProp{}
	if req.Host != nil {
		hp = append(hp, lang.JProp{Name: "shirudo:host:release", Value: req.Host.Release},
			lang.JProp{Name: "shirudo:host:machine", Value: req.Host.Machine})
	}
	hp = append(hp, completeness([]string{reason}, []string{reason})...)
	for _, o := range req.Outside {
		hp = append(hp, lang.JProp{Name: "shirudo:not-covered", Value: plain(o)})
	}
	hp = append(hp, lang.JProp{Name: "shirudo:scopes-complete", Value: yesNo(req.OnlyContainer == "")})
	bom.Metadata.Component.Properties = &hp
	for _, s := range req.Scopes {
		if s.ID == "host" {
			continue
		}
		props := append([]lang.JProp{{Name: "shirudo:container-id", Value: s.ID}, {Name: "shirudo:container-runtime", Value: s.Runtime},
			{Name: "shirudo:pids", Value: joinInts(s.Pids)}}, completeness([]string{reason}, []string{reason})...)
		*bom.Components = append(*bom.Components, cdx.Component{BOMRef: "container-" + s.ID[:min(16, len(s.ID))],
			Type: cdx.ComponentTypeContainer, Name: "unknown", Properties: &props})
	}
	return marshalNoEscape(bom)
}

func joinInts(ns []int) string {
	ns = append([]int(nil), ns...)
	sort.Ints(ns)
	ss := make([]string, len(ns))
	for i, n := range ns {
		ss[i] = strconv.Itoa(n)
	}
	return strings.Join(ss, ",")
}

// serial is the document's serial number, a random UUID.
func serial() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("serial number: %v", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

// WorkerMain is `shirudo-agent lang-worker`: lock down, read the request,
// scan, write the document.
func WorkerMain(args []string, stdin io.Reader, stdout io.Writer) error {
	if os.Getenv("SHIRUDO_AGENT_SANDBOX") == "1" && (len(args) == 0 || args[0] != "--limited") {
		return ReexecLimited(os.Args[0], []string{os.Args[0], "lang-worker", "--limited"})
	}
	body, err := io.ReadAll(io.LimitReader(stdin, 256<<20))
	if err != nil {
		return err
	}
	var req WorkerRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return fmt.Errorf("request: %v", err)
	}
	if req.Version != protoVersion {
		return fmt.Errorf("request version %d", req.Version)
	}
	if os.Getenv("SHIRUDO_AGENT_SANDBOX") == "1" {
		roots := []int{req.HostRootFD}
		for _, s := range req.Scopes {
			if s.RootFD >= 0 {
				roots = append(roots, s.RootFD)
			}
		}
		// Nothing is parsed outside the sandbox: a lock-down that could
		// not be applied in full ends the worker.
		if notes := LockDown(roots, uint64(req.TimeBudget)+10); len(notes) > 0 {
			return fmt.Errorf("sandbox: %s", strings.Join(notes, "; "))
		}
	}
	// A soft heap target well under RLIMIT_DATA: the GC runs before large
	// transient buffers (rodata, jars, rpmdb) pile up.
	debug.SetMemoryLimit(192 << 20)
	debug.SetGCPercent(50)
	out, err := Run(&req)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(stdout, 1<<20)
	w.Write(out)
	w.WriteByte('\n')
	return w.Flush()
}

// Compact turns the document into one JSON object per line:
// {"purl","version","runtime","scope","pids","build_id"}.
func Compact(doc []byte) ([]byte, error) {
	var bom struct {
		Components []struct {
			Name       string `json:"name"`
			Version    string `json:"version"`
			Purl       string `json:"purl"`
			Type       string `json:"type"`
			Properties []struct{ Name, Value string }
		} `json:"components"`
	}
	if err := json.Unmarshal(doc, &bom); err != nil {
		return nil, err
	}
	var sb strings.Builder
	for _, c := range bom.Components {
		p := map[string]string{}
		for _, x := range c.Properties {
			p[x.Name] = x.Value
		}
		if c.Purl == "" && p["shirudo:build-id"] == "" {
			continue
		}
		var pids []int
		for _, s := range strings.Split(p["shirudo:pids"], ",") {
			var n int
			if _, err := fmt.Sscan(s, &n); err == nil {
				pids = append(pids, n)
			}
		}
		if pids == nil {
			pids = []int{}
		}
		scope := p["shirudo:scope"]
		if c.Type == "container" {
			scope = p["shirudo:container-id"]
		}
		b, _ := json.Marshal(map[string]interface{}{"purl": c.Purl, "version": c.Version, "runtime": p["shirudo:runtime"],
			"scope": scope, "pids": pids, "build_id": p["shirudo:build-id"]})
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return []byte(sb.String()), nil
}
