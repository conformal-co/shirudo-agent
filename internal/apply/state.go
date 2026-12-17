// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/conformal-co/shirudo-agent/internal/match"
	"github.com/conformal-co/shirudo-agent/internal/trusted"
)

// Target is one component a package was loaded for. The agent unloads
// a package only when it knows of every one of them that it is gone
// or needs the package no more.
type Target struct {
	Scope string `json:"scope"`           // "host" or a container id
	ID    string `json:"id"`              // match.Result.Target
	Where string `json:"where,omitempty"` // for messages
	// Build is the tag of the enforce build for it and Digest its
	// manifest's; Audit and AuditDigest its audit counterpart, where the
	// version has one. Requires is the loader the build needs.
	Build       string `json:"build,omitempty"`
	Digest      string `json:"digest,omitempty"`
	Audit       string `json:"audit,omitempty"`
	AuditDigest string `json:"audit_digest,omitempty"`
	Requires    string `json:"requires,omitempty"`
	// CVEs are the vulnerabilities whose records called it needed.
	CVEs []string `json:"cves,omitempty"`
}

// with is the target with the build the matcher chose for it.
func (t Target) with(b *match.BuildRef) Target {
	t.Build, t.Digest, t.Audit, t.AuditDigest, t.Requires = b.Tag, b.Digest, b.AuditTag, b.AuditDigest, b.Requires
	return t
}

// variant is the variant of the build's tag at a version.
func (t Target) variant(version string) string { return strings.TrimPrefix(t.Build, version+"-") }

// PackageState is what the agent remembers of a package it manages.
type PackageState struct {
	Managed bool `json:"managed"`
	// Installing is set before shirudo is asked to load the package and
	// cleared once it is: a package found installed with it set was put
	// there by the agent, whose pass did not get to record it.
	Installing bool `json:"installing,omitempty"`
	// Loader is set for a package loaded because a build requires it.
	Loader  bool     `json:"loader,omitempty"`
	Targets []Target `json:"targets,omitempty"`
	// Tag is the build the agent installed, by its tag.
	Tag string `json:"tag,omitempty"`

	Mode string `json:"mode,omitempty"`
	// The audit period. Since is when it began. Observed is how much of
	// it the audit counters were read over, and Hits what they counted
	// in that time: both are kept here, because the counters themselves
	// start again at zero with every boot and every reload. LastAudited
	// is the counter at LastRead, in the boot Boot.
	Since       time.Time     `json:"since,omitzero"`
	Observed    time.Duration `json:"observed,omitempty"`
	Hits        uint64        `json:"audit_hits,omitempty"`
	LastAudited *uint64       `json:"last_audited,omitempty"`
	LastRead    time.Time     `json:"last_read,omitzero"`
	Boot        string        `json:"boot,omitempty"`
	Promoted    time.Time     `json:"promoted,omitzero"`

	Approved      bool `json:"approved,omitempty"`
	ApprovedMajor int  `json:"approved_major,omitempty"`
	Enforce       bool `json:"enforce,omitempty"` // promoted by hand despite audit hits
	Denied        bool `json:"denied,omitempty"`
}

// State is the agent's state file: what it manages and why, the audit
// periods and the approvals. What it fetched is the feed's view, a file
// of its own.
type State struct {
	Packages  map[string]*PackageState `json:"packages"`
	LastRun   time.Time                `json:"last_run,omitzero"`
	LastError string                   `json:"last_error,omitempty"`
	// Missing is set when there was no state file to read.
	Missing bool `json:"-"`
}

// DamagedSuffix is what a state file that could not be read is set
// aside as.
const DamagedSuffix = ".damaged"

// ErrStateDamaged: the state file cannot be read. It holds the
// operator's denials and approvals, which are knowledge the agent
// cannot make anew, so nothing is changed until the operator has looked
// (Holds, docs/apply.md).
var ErrStateDamaged = errors.New("the state cannot be read")

// LoadState reads path; a missing file is an empty state with Missing
// set. The state decides what is unloaded and what is enforced, so a
// file that somebody other than root, or the agent's user, could have
// written is refused. A file that cannot be parsed (a crash, a disk) is
// ErrStateDamaged.
func LoadState(path string) (*State, error) {
	s := &State{Packages: map[string]*PackageState{}}
	data, err := trusted.ReadFile(path)
	if os.IsNotExist(err) {
		s.Missing = true
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %v: %w", path, err, ErrStateDamaged)
	}
	if s.Packages == nil {
		s.Packages = map[string]*PackageState{}
	}
	for name, p := range s.Packages {
		if p == nil {
			delete(s.Packages, name)
		}
	}
	return s, nil
}

// Holds says why nothing may be changed for want of the state, "" when
// the state is there: a state file that is damaged (ErrStateDamaged) or
// was set aside as damaged and not replaced, or a state file that is
// missing while bpm lists packages installed by reference, which may
// be the agent's. Without the state the operator's denials and
// approvals are not known, and missing knowledge neither loads nor
// unloads. A host without the state and without such packages is a new
// one and starts as such.
func Holds(path string, st *State, loadErr error, installed []Installed) string {
	const step = "check the denials and approvals it held (shirudo-agent approve, deny), then run " +
		"`shirudo-agent state reset` (or put a good state file back) and restart shirudo-agent; " +
		"until then nothing is installed, replaced or uninstalled, and what is loaded stays (docs/apply.md)"
	switch {
	case errors.Is(loadErr, ErrStateDamaged):
		return fmt.Sprintf("the state %s cannot be read (%v), and it is set aside as %s%s: %s", path, loadErr, path,
			DamagedSuffix, step)
	case st == nil || !st.Missing:
		return ""
	}
	if _, err := os.Stat(path + DamagedSuffix); err == nil {
		return fmt.Sprintf("the state %s was set aside as %s%s, damaged, and is not replaced: %s", path, path, DamagedSuffix, step)
	}
	var direct []string
	for _, i := range installed {
		if i.Source == Direct {
			direct = append(direct, i.Name)
		}
	}
	if len(direct) == 0 {
		return ""
	}
	sort.Strings(direct)
	return fmt.Sprintf("there is no state %s, and bpm lists packages installed by reference (%s), which may be the "+
		"agent's: %s", path, strings.Join(direct, ", "), step)
}

// Save writes the state whole or not at all, so a crash leaves the old
// one or the new one. The caller holds the lock.
func (s *State) Save(path string) error {
	data, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return trusted.WriteFile(path, append(data, '\n'), 0o600)
}

// Update changes the state file under its lock: it is read, handed to
// change and written back, so that nothing another command wrote in
// between is lost. A command that holds the state for longer than
// that (a pass) takes Lock itself. A state that is damaged, or was set
// aside as damaged, is not written over: `shirudo-agent state reset`
// is the operator's step for that.
func Update(path string, change func(*State)) error {
	unlock, err := Lock(path)
	if err != nil {
		return err
	}
	defer unlock()
	s, err := LoadState(path)
	if err != nil {
		return err
	}
	if _, err := os.Stat(path + DamagedSuffix); s.Missing && err == nil {
		return fmt.Errorf("the state %s was set aside as %s%s, damaged: %w; shirudo-agent state reset first",
			path, path, DamagedSuffix, ErrStateDamaged)
	}
	change(s)
	return s.Save(path)
}

// Get is the package's entry, made when missing.
func (s *State) Get(name string) *PackageState {
	p := s.Packages[name]
	if p == nil {
		p = &PackageState{}
		s.Packages[name] = p
	}
	return p
}

// Lock takes the state's lock, so that `shirudo-agent approve` and a run
// do not write over each other; the returned function releases it.
// Whoever writes the state holds it from before reading the state to
// after writing it.
func Lock(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// Decisions is a digest of what the operator decided by hand: approvals,
// denials, majors, enforcements. A run that sees it change runs again.
func (s *State) Decisions() string {
	names := make([]string, 0, len(s.Packages))
	for n := range s.Packages {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		p := s.Packages[n]
		// A package the agent merely tracks carries no decision: its
		// arrival in the state is not one.
		if !p.Approved && !p.Denied && p.ApprovedMajor == 0 && !p.Enforce {
			continue
		}
		fmt.Fprintf(h, "%s %v %v %d %v\n", n, p.Approved, p.Denied, p.ApprovedMajor, p.Enforce)
	}
	return hex.EncodeToString(h.Sum(nil))
}
