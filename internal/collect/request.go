// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

package collect

// The protocol between `shirudo-agent inventory` (root, reads /proc and
// opens fds) and `shirudo-agent lang-worker` (sandboxed, parses every file
// a container or package controls). The worker gets this request on stdin
// and the fds it names inherited; it writes the CycloneDX document on
// stdout.

const protoVersion = 1

type WorkerRequest struct {
	Version int `json:"version"`
	// AgentVersion is the agent's release, for the document's tools.
	AgentVersion  string     `json:"agent_version"`
	Serial        string     `json:"serial"`
	Timestamp     string     `json:"timestamp"`
	StartedNS     int64      `json:"started_ns"`
	Host          *HostFacts `json:"host"`
	HostRootFD    int        `json:"host_root_fd"`
	Scopes        []ScopeReq `json:"scopes"`
	Processes     []ProcReq  `json:"processes"`
	NoHash        bool       `json:"no_hash"`
	ScanFS        bool       `json:"scan_fs"`
	FSBudget      int        `json:"fs_budget"`
	OnlyContainer string     `json:"only_container,omitempty"`
	TimeBudget    float64    `json:"time_budget"`
	// ReadBudget is the bytes one scope may read; 0: the default.
	ReadBudget int64     `json:"read_budget,omitempty"`
	Live       *LiveData `json:"live,omitempty"`
	Gaps       []string  `json:"gaps,omitempty"` // host gaps found by the root side
	// Outside is what the inventory does not cover at all, in words:
	// processes that have a root of their own and are in no container.
	Outside []string `json:"outside,omitempty"`
	// ScopesCut: the root side could not name every scope.
	ScopesCut bool `json:"scopes_cut,omitempty"`
	// Files are the absolute paths of application files the agent's
	// builds bind to by content, looked for in every scope's root.
	Files []string `json:"files,omitempty"`
}

// ScopeReq is the host or one container, host first, then in the order of
// their lowest PID.
type ScopeReq struct {
	ID      string `json:"id"`
	RootFD  int    `json:"root_fd"`
	Runtime string `json:"runtime,omitempty"`
	PodUID  string `json:"pod_uid,omitempty"`
	Pids    []int  `json:"pids"`
	// Mount table of the scope's root process, for live keys on overlays
	// whose layers sit on other file systems (mountinfo dev, not stat's).
	Mounts []MountReq `json:"mounts,omitempty"`
	// SkipMounts are the mount points, as the scope sees them, of network
	// and FUSE file systems: the worker does not touch them.
	SkipMounts []string `json:"skip_mounts,omitempty"`
	// Gaps the root side found for the scope.
	Gaps []string `json:"gaps,omitempty"`
	// Cgroup ids of the scope's processes, for live keys.
	CgroupIDs []uint64 `json:"cgroup_ids,omitempty"`
}

type MountReq struct {
	Dev   uint64 `json:"dev"`
	Point string `json:"point"`
}

type ProcReq struct {
	PID     int               `json:"pid"`
	Scope   string            `json:"scope"`
	RootFD  int               `json:"root_fd"`
	Exe     string            `json:"exe"`
	ExeFD   int               `json:"exe_fd"`
	ExeKey  string            `json:"exe_key"`
	ExeDev  uint64            `json:"exe_dev"`
	ExeIno  uint64            `json:"exe_ino"`
	Argv    []string          `json:"argv"`
	Cwd     string            `json:"cwd"`
	Env     map[string]string `json:"env"`
	Maps    []MapReq          `json:"maps"`
	Fds     []string          `json:"fds"`
	Analyse bool              `json:"analyse"`
}

type MapReq struct {
	Path    string `json:"path"`
	Dev     string `json:"dev"` // "fd:01" as in maps
	Ino     uint64 `json:"ino"`
	X       bool   `json:"x"`
	Deleted bool   `json:"deleted,omitempty"`
	FD      int    `json:"fd"` // -1: not opened (seen before, or not a native candidate)
}

// HostFacts are the kernel's facts, read by the root side from /proc,
// /sys and /boot; the worker adds os-release and the kernel package.
type HostFacts struct {
	Release          string            `json:"release"`
	Machine          string            `json:"machine"`
	HostnameHash     string            `json:"hostname_hash"`
	LSM              []string          `json:"lsm"`
	LSMReadable      bool              `json:"lsm_readable"`
	BPFLSMActive     bool              `json:"bpf_lsm_active"`
	CmdlineLSM       *string           `json:"cmdline_lsm"`
	KconfigFound     bool              `json:"kconfig_found"`
	Kconfig          map[string]string `json:"kconfig"`
	BTFVmlinux       bool              `json:"btf_vmlinux"`
	KernelBuildID    *string           `json:"kernel_build_id"`
	Lockdown         *string           `json:"lockdown"`
	SecureBoot       *bool             `json:"secure_boot"`
	EFI              bool              `json:"efi"`
	VersionSignature *string           `json:"version_signature"`
	ModulesLoaded    []string          `json:"modules_loaded"`
	ModulesBuiltin   []string          `json:"modules_builtin"`
	ModulesAvailable []string          `json:"modules_available"`
	ModulesDisabled  []string          `json:"modules_disabled"`
}

// LiveData is inv_seen of the inventory-live upatch, read by the root
// side through `shirudo upatch map`.
type LiveData struct {
	Entries []LiveEntry       `json:"entries"`
	Cgroups map[string]string `json:"cgroups"` // cgroup id -> scope, current and cached
	Error   string            `json:"error,omitempty"`
	// Wall clock ns at boot: first_ns/last_ns are CLOCK_BOOTTIME.
	BootWallNS int64 `json:"boot_wall_ns"`
}

type LiveEntry struct {
	Dev      uint64 `json:"dev"`
	Ino      uint64 `json:"ino"`
	CgroupID uint64 `json:"cgroup_id"`
	FirstNS  uint64 `json:"first_ns"`
	LastNS   uint64 `json:"last_ns"`
	Count    uint32 `json:"count"`
	Kind     uint32 `json:"kind"`
	LastPID  uint32 `json:"last_pid"`
}
