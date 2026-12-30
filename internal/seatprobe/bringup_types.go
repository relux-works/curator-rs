package seatprobe

import (
	"context"
	"io"
	"net/http"
	"time"
)

// ProxyCheckResult captures non-secret host proxy readiness metadata and health.
type ProxyCheckResult struct {
	ReadyFile  string `json:"ready_file"`
	ListenAddr string `json:"listen_addr,omitempty"`
	Port       uint16 `json:"port,omitempty"`
	Healthy    bool   `json:"healthy"`
	Detail     string `json:"detail,omitempty"`
}

// PFCheckResult captures legacy macOS PF sub-anchor cleanup state.
// Per DIR-101, curator-seat NEVER loads PF user/group rules on macOS (XNU
// tcbinfo.ipi_lock AB-BA deadlock); this struct reports purge/absence status.
type PFCheckResult struct {
	Anchor    string `json:"anchor"`
	Status    string `json:"status"` // clean | purged | legacy_pf_present | planned | skipped | failed
	RuleCount int    `json:"rule_count,omitempty"`
	TokenFile string `json:"token_file,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// SandboxCheckResult captures macOS Seatbelt (SBPL) egress-isolation state.
type SandboxCheckResult struct {
	Backend                    string   `json:"backend"`
	ProfilePath                string   `json:"profile_path"`
	Status                     string   `json:"status"` // planned | active | unsandboxed | unverified_non_root | removed | missing | failed
	ProcessSandboxed           bool     `json:"process_sandboxed"`
	NetworkRestricted          bool     `json:"network_restricted"`
	AllowedLoopbackPort        uint16   `json:"allowed_loopback_port,omitempty"`
	AllowLocalTCPListen        bool     `json:"allow_local_tcp_listen,omitempty"`
	AllowedUnixSocketDirs      []string `json:"allowed_unix_socket_dirs,omitempty"`
	AllowedUnixSocketEndpoints []string `json:"allowed_unix_socket_endpoints,omitempty"`
	Detail                     string   `json:"detail,omitempty"`
}

// SanctuaryCheckResult captures cross-UID Sanctuary host liveness and metadata.
type SanctuaryCheckResult struct {
	Socket        string `json:"socket"`
	Execution     string `json:"execution"`
	SocketExists  bool   `json:"socket_exists"`
	Alive         bool   `json:"alive"`
	HostPID       int    `json:"host_pid,omitempty"`
	RunnerPID     int    `json:"runner_pid,omitempty"`
	InputState    string `json:"input_state,omitempty"`
	StopRequested bool   `json:"stop_requested,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// VerifyCheckResult captures non-destructive post-up verification checks.
type VerifyCheckResult struct {
	Passed             bool   `json:"passed"`
	HostSockAlive      bool   `json:"host_sock_alive"`
	SandboxEnforced    bool   `json:"sandbox_enforced"`
	LegacyPFClean      bool   `json:"legacy_pf_clean"`
	ZeroSymlinksHome   bool   `json:"zero_symlinks_home"`
	ZeroSymlinksShared bool   `json:"zero_symlinks_shared"`
	Detail             string `json:"detail,omitempty"`
}

// ProcessIdentity holds kernel-authenticated PID ownership, parent lineage,
// and start time (defeating PID reuse across launch state comparisons).
type ProcessIdentity struct {
	PID       int    `json:"pid"`
	PPID      int    `json:"ppid,omitempty"`
	UID       uint32 `json:"uid"`
	RUID      uint32 `json:"ruid"`
	SVUID     uint32 `json:"svuid"`
	StartSec  uint64 `json:"start_sec"`
	StartUsec uint64 `json:"start_usec"`
}

// SeatUpOptions configures `curator-seat up [<seat>|--all]`.
type SeatUpOptions struct {
	Seat                   string
	All                    bool
	ConfigPath             string
	RegistryDir            string
	SandboxDir             string
	LockDir                string
	OpsDir                 string
	ClaimsDir              string
	PFTokenDir             string
	LegacyPFTokenDir       string
	SharedBinDir           string
	DryRun                 bool
	Verify                 bool
	SkipVerifyPromote      bool
	AllowedOperatorUID     int
	ResolvedEnv            map[string]string
	ActiveGenerationDigest string
	VerifyLockedHook       func(ctx context.Context) error
	Timeout                time.Duration
	Progress               io.Writer
	Runner                 Runner
	HTTPClient             *http.Client
	Safety                 *SafetyContext
	GetEUID                func() int
	LookupGroups           func(username string) ([]uint32, error)
	SandboxCheck           func(pid int) (sandboxed bool, netRestricted bool, err error)
	PeerIdentity           func(ctx context.Context, path string, expectedUID uint32) (int, error)
	ListUIDPIDs            func(uid uint32) ([]int, error)
	ProcessInfo            func(pid int) (ProcessIdentity, error)
}

// SeatUpResult reports bring-up outcome for a single OS-isolated seat.
type SeatUpResult struct {
	Seat           string                  `json:"seat"`
	User           string                  `json:"user"`
	UID            int                     `json:"uid,omitempty"`
	Home           string                  `json:"home"`
	ManifestPath   string                  `json:"manifest_path,omitempty"`
	DryRun         bool                    `json:"dry_run"`
	OK             bool                    `json:"ok"`
	ResourcePolicy *ResolvedResourcePolicy `json:"resource_policy,omitempty"`
	Proxy          ProxyCheckResult        `json:"proxy"`
	Sandbox        SandboxCheckResult      `json:"sandbox"`
	PF             PFCheckResult           `json:"pf"`
	Sanctuary      SanctuaryCheckResult    `json:"sanctuary"`
	Verify         *VerifyCheckResult      `json:"verify,omitempty"`
	Steps          []LifecycleStep         `json:"steps"`
	Error          string                  `json:"error,omitempty"`
}

// SeatUpBatchResult aggregates bring-up outcomes across one or more seats.
type SeatUpBatchResult struct {
	DryRun bool           `json:"dry_run"`
	OK     bool           `json:"ok"`
	Seats  []SeatUpResult `json:"seats"`
	Error  string         `json:"error,omitempty"`
}

// SeatDownOptions configures `curator-seat down [<seat>|--all]`.
type SeatDownOptions struct {
	Seat             string
	All              bool
	ConfigPath       string
	RegistryDir      string
	SandboxDir       string
	LockDir          string
	ClaimsDir        string
	PFTokenDir       string
	LegacyPFTokenDir string
	SharedBinDir     string
	DryRun           bool
	Timeout          time.Duration
	Progress         io.Writer
	Runner           Runner
	Safety           *SafetyContext
	GetEUID          func() int
	LookupGroups     func(username string) ([]uint32, error)
	SandboxCheck     func(pid int) (sandboxed bool, netRestricted bool, err error)
	ListUIDPIDs      func(uid uint32) ([]int, error)
}

// SeatDownResult reports teardown outcome for a single OS-isolated seat.
type SeatDownResult struct {
	Seat         string               `json:"seat"`
	User         string               `json:"user"`
	UID          int                  `json:"uid,omitempty"`
	Home         string               `json:"home"`
	ManifestPath string               `json:"manifest_path,omitempty"`
	DryRun       bool                 `json:"dry_run"`
	OK           bool                 `json:"ok"`
	Sandbox      SandboxCheckResult   `json:"sandbox"`
	PF           PFCheckResult        `json:"pf"`
	Sanctuary    SanctuaryCheckResult `json:"sanctuary"`
	Steps        []LifecycleStep      `json:"steps"`
	Error        string               `json:"error,omitempty"`
}

// SeatDownBatchResult aggregates teardown outcomes across one or more seats.
type SeatDownBatchResult struct {
	DryRun bool             `json:"dry_run"`
	OK     bool             `json:"ok"`
	Seats  []SeatDownResult `json:"seats"`
	Error  string           `json:"error,omitempty"`
}

// SeatStatusOptions configures read-only `curator-seat status [<seat>|--all]`.
type SeatStatusOptions struct {
	Seat               string
	All                bool
	ConfigPath         string
	RegistryDir        string
	SandboxDir         string
	LockDir            string
	ClaimsDir          string
	PFTokenDir         string
	LegacyPFTokenDir   string
	SharedBinDir       string
	AllowedOperatorUID int
	Timeout            time.Duration
	Runner             Runner
	HTTPClient         *http.Client
	Safety             *SafetyContext
	GetEUID            func() int
	LookupGroups       func(username string) ([]uint32, error)
	SandboxCheck       func(pid int) (sandboxed bool, netRestricted bool, err error)
	PeerIdentity       func(ctx context.Context, path string, expectedUID uint32) (int, error)
	ListUIDPIDs        func(uid uint32) ([]int, error)
	ProcessInfo        func(pid int) (ProcessIdentity, error)
}

// SeatStatusResult reports read-only runtime health for one OS-isolated seat.
type SeatStatusResult struct {
	Seat                     string               `json:"seat"`
	User                     string               `json:"user"`
	UID                      int                  `json:"uid,omitempty"`
	Home                     string               `json:"home"`
	ManifestPath             string               `json:"manifest_path,omitempty"`
	OK                       bool                 `json:"ok"`
	SandboxUnverifiedNonRoot bool                 `json:"sandbox_unverified_non_root,omitempty"`
	PFUnverifiedNonRoot      bool                 `json:"pf_unverified_non_root,omitempty"`
	Proxy                    ProxyCheckResult     `json:"proxy"`
	Sandbox                  SandboxCheckResult   `json:"sandbox"`
	PF                       PFCheckResult        `json:"pf"`
	Sanctuary                SanctuaryCheckResult `json:"sanctuary"`
	Error                    string               `json:"error,omitempty"`
}

// SeatStatusBatchResult aggregates read-only status across one or more seats.
type SeatStatusBatchResult struct {
	OK    bool               `json:"ok"`
	Seats []SeatStatusResult `json:"seats"`
	Error string             `json:"error,omitempty"`
}

// RegisterOptions configures `curator-seat register` (explicit or --discover).
type RegisterOptions struct {
	Discover     bool
	SeatsRoot    string
	RunDir       string
	RegistryDir  string
	LockDir      string
	ClaimsDir    string
	SharedBinDir string
	ConfigPath   string
	Seat         string
	User         string
	Home         string
	Group        string
	Runtime      SeatRuntimeConfig
	RootOnly     bool
	Force        bool
	DryRun       bool
	Safety       *SafetyContext
	GetEUID      func() int
}

// RegisterResult reports one registered or discovered seat manifest.
type RegisterResult struct {
	Seat         string     `json:"seat"`
	User         string     `json:"user"`
	Home         string     `json:"home"`
	ManifestPath string     `json:"manifest_path"`
	Status       string     `json:"status"` // planned | registered | updated | skipped | failed
	Config       SeatConfig `json:"config"`
	Detail       string     `json:"detail,omitempty"`
	Error        string     `json:"error,omitempty"`
}

// RegisterBatchResult aggregates one or more seat registrations.
type RegisterBatchResult struct {
	DryRun      bool             `json:"dry_run"`
	OK          bool             `json:"ok"`
	RegistryDir string           `json:"registry_dir"`
	Seats       []RegisterResult `json:"seats"`
	Error       string           `json:"error,omitempty"`
}
