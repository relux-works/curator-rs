package seatprobe

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// ResourceQoSUtility clamps seat threads/children to Utility QoS via
	// `/usr/sbin/taskpolicy -c utility` (default on macOS).
	ResourceQoSUtility = "utility"
	// ResourceQoSBackground pins seat processes to strict E-cores and
	// background disk/network I/O via `/usr/sbin/taskpolicy -b`.
	ResourceQoSBackground = "background"
	// ResourceQoSDefault opts out of taskpolicy QoS clamping.
	ResourceQoSDefault = "default"

	DefaultResourceQoS           = ResourceQoSUtility
	DefaultResourceNice          = 15
	DefaultResourceMaxProcs      = 128
	DefaultResourceMaxOpenFiles  = 2048
	DefaultResourceMaxFileSizeMB = 512

	MinResourceNice          = 0
	MaxResourceNice          = 20
	MinResourceMaxProcs      = 32
	MaxResourceMaxProcs      = 1024
	MinResourceMaxOpenFiles  = 256
	MaxResourceMaxOpenFiles  = 16384
	MinResourceMaxFileSizeMB = 64
	MaxResourceMaxFileSizeMB = 16384
)

var (
	rlimitShellBinary = "/bin/sh"
	taskpolicyBinary  = "/usr/sbin/taskpolicy"
	niceBinary        = "/usr/bin/nice"
	envBinary         = "/usr/bin/env"
)

func isShellInjectionEnvKey(key string) bool {
	u := strings.ToUpper(strings.TrimSpace(key))
	switch u {
	case "SHELLOPTS", "BASHOPTS", "BASH_ENV", "ENV", "PS4", "IFS", "CDPATH", "GLOBIGNORE", "FPATH", "ZDOTDIR":
		return true
	}
	return strings.HasPrefix(u, "BASH_") || strings.HasPrefix(u, "LD_") || strings.HasPrefix(u, "DYLD_")
}

// rlimitExecScript is a compile-time constant POSIX shell wrapper with zero
// string interpolation. Positional arguments ($1=max_procs, $2=max_open_files,
// $3=max_file_size_mb, $4..=target argv) are lowered on soft first then hard
// (after SysProcAttr.Credential has already dropped privileges to the seat UID)
// so limits are irreversible and inherited across exec into taskpolicy, nice,
// sandbox-exec, curator-host, and all seat descendants.
//
// macOS /bin/sh (GNU bash 3.2) interprets `ulimit -f` in 1024-byte blocks even
// in sh mode, while dash/zsh use POSIX 512-byte blocks; inspecting BASH_VERSION
// yields exact MiB bytes on every system shell.
const rlimitExecScript = `if [ -n "${BASH_VERSION:-}" ]; then f=$(($3 * 1024)); else f=$(($3 * 2048)); fi; ulimit -S -u "$1" && ulimit -H -u "$1" && ulimit -S -n "$2" && ulimit -H -n "$2" && ulimit -S -f "$f" && ulimit -H -f "$f" && shift 3 && exec "$@"`

// SeatResourcePolicy declares optional per-seat kernel resource limits stored
// in `/opt/curator/etc/seats/<seat>.json`. Pointer fields distinguish
// omitted keys (which inherit safe macOS defaults) from explicit zero or
// out-of-range values (which fail closed during validation).
type SeatResourcePolicy struct {
	QoS           string `json:"qos,omitempty"`
	Nice          *int   `json:"nice,omitempty"`
	MaxProcs      *int   `json:"max_procs,omitempty"`
	MaxOpenFiles  *int   `json:"max_open_files,omitempty"`
	MaxFileSizeMB *int   `json:"max_file_size_mb,omitempty"`
}

// ResolvedResourcePolicy holds the validated, concrete kernel resource policy
// enforced for a seat launch.
type ResolvedResourcePolicy struct {
	QoS           string `json:"qos"`
	Nice          int    `json:"nice"`
	MaxProcs      int    `json:"max_procs"`
	MaxOpenFiles  int    `json:"max_open_files"`
	MaxFileSizeMB int    `json:"max_file_size_mb"`
}

// DefaultResourcePolicy returns the backward-compatible macOS defaults applied
// when `resource_policy` (or any individual field) is omitted from seat JSON.
func DefaultResourcePolicy() ResolvedResourcePolicy {
	return ResolvedResourcePolicy{
		QoS:           DefaultResourceQoS,
		Nice:          DefaultResourceNice,
		MaxProcs:      DefaultResourceMaxProcs,
		MaxOpenFiles:  DefaultResourceMaxOpenFiles,
		MaxFileSizeMB: DefaultResourceMaxFileSizeMB,
	}
}

// ValidateResourcePolicy validates optional overrides fail-closed and returns
// the fully-resolved policy with defaults applied to omitted fields.
func ValidateResourcePolicy(p *SeatResourcePolicy) (ResolvedResourcePolicy, error) {
	resolved := DefaultResourcePolicy()
	if p == nil {
		return resolved, nil
	}
	if p.QoS != "" {
		if p.QoS != strings.TrimSpace(p.QoS) {
			return ResolvedResourcePolicy{}, fmt.Errorf("seatprobe: invalid resource_policy.qos %q (want %q, %q, or %q)", p.QoS, ResourceQoSUtility, ResourceQoSBackground, ResourceQoSDefault)
		}
		switch p.QoS {
		case ResourceQoSUtility, ResourceQoSBackground, ResourceQoSDefault:
			resolved.QoS = p.QoS
		default:
			return ResolvedResourcePolicy{}, fmt.Errorf("seatprobe: invalid resource_policy.qos %q (want %q, %q, or %q)", p.QoS, ResourceQoSUtility, ResourceQoSBackground, ResourceQoSDefault)
		}
	}
	if p.Nice != nil {
		v := *p.Nice
		if v < MinResourceNice || v > MaxResourceNice {
			return ResolvedResourcePolicy{}, fmt.Errorf("seatprobe: invalid resource_policy.nice %d (must be %d..%d)", v, MinResourceNice, MaxResourceNice)
		}
		resolved.Nice = v
	}
	if p.MaxProcs != nil {
		v := *p.MaxProcs
		if v < MinResourceMaxProcs || v > MaxResourceMaxProcs {
			return ResolvedResourcePolicy{}, fmt.Errorf("seatprobe: invalid resource_policy.max_procs %d (must be %d..%d)", v, MinResourceMaxProcs, MaxResourceMaxProcs)
		}
		resolved.MaxProcs = v
	}
	if p.MaxOpenFiles != nil {
		v := *p.MaxOpenFiles
		if v < MinResourceMaxOpenFiles || v > MaxResourceMaxOpenFiles {
			return ResolvedResourcePolicy{}, fmt.Errorf("seatprobe: invalid resource_policy.max_open_files %d (must be %d..%d)", v, MinResourceMaxOpenFiles, MaxResourceMaxOpenFiles)
		}
		resolved.MaxOpenFiles = v
	}
	if p.MaxFileSizeMB != nil {
		v := *p.MaxFileSizeMB
		if v < MinResourceMaxFileSizeMB || v > MaxResourceMaxFileSizeMB {
			return ResolvedResourcePolicy{}, fmt.Errorf("seatprobe: invalid resource_policy.max_file_size_mb %d (must be %d..%d)", v, MinResourceMaxFileSizeMB, MaxResourceMaxFileSizeMB)
		}
		resolved.MaxFileSizeMB = v
	}
	return resolved, nil
}

// Summary formats a concise human-readable line for `curator-seat up --dry-run`.
func (rp ResolvedResourcePolicy) Summary() string {
	return fmt.Sprintf(
		"qos=%s nice=%d max_procs=%d max_open_files=%d max_file_size_mb=%d",
		rp.QoS, rp.Nice, rp.MaxProcs, rp.MaxOpenFiles, rp.MaxFileSizeMB,
	)
}

func checkResourcePolicyBinaries(rp ResolvedResourcePolicy) error {
	if err := checkNode(rlimitShellBinary, 0, 0, 0022, true); err != nil {
		return err
	}
	if err := checkNode(envBinary, 0, 0, 0022, true); err != nil {
		return err
	}
	if rp.QoS != ResourceQoSDefault {
		if err := checkNode(taskpolicyBinary, 0, 0, 0022, true); err != nil {
			return err
		}
	}
	if rp.Nice > 0 {
		if err := checkNode(niceBinary, 0, 0, 0022, true); err != nil {
			return err
		}
	}
	return nil
}

// wrapWithResourcePolicy wraps a pre-credential-dropped ExecSpec (typically
// `/usr/bin/sandbox-exec -f <profile.sb> ...`) with hard+soft kernel rlimits,
// macOS taskpolicy QoS clamping, and nice priority before exec-ing into the
// Seatbelt-confined process.
//
// Security invariant: outer `/bin/sh` runs with a hardcoded minimal environment
// (`PATH=/usr/bin:/bin`) so seat/profile env vars (e.g. `SHELLOPTS`/`PS4`) can
// NEVER execute code outside Seatbelt; seat env vars are injected only inside
// `sandbox-exec` via `/usr/bin/env -i`.
func wrapWithResourcePolicy(spec ExecSpec, rp ResolvedResourcePolicy) ExecSpec {
	args := make([]string, 0, len(spec.Args)+len(spec.Env)+16)
	args = append(args,
		"-c", rlimitExecScript, "curator-seat-rlimit",
		strconv.Itoa(rp.MaxProcs),
		strconv.Itoa(rp.MaxOpenFiles),
		strconv.Itoa(rp.MaxFileSizeMB),
	)
	switch rp.QoS {
	case ResourceQoSUtility:
		args = append(args, taskpolicyBinary, "-c", "utility")
	case ResourceQoSBackground:
		args = append(args, taskpolicyBinary, "-b")
	}
	if rp.Nice > 0 {
		args = append(args, niceBinary, "-n", strconv.Itoa(rp.Nice))
	}
	if spec.Binary == sandboxExecBinary && len(spec.Args) >= 3 && spec.Args[0] == "-f" && len(spec.Env) > 0 {
		args = append(args, sandboxExecBinary, "-f", spec.Args[1], envBinary, "-i")
		for _, kv := range spec.Env {
			k, _, ok := strings.Cut(kv, "=")
			if !ok || isShellInjectionEnvKey(k) {
				continue
			}
			args = append(args, kv)
		}
		args = append(args, spec.Args[2:]...)
		spec.Env = []string{"PATH=/usr/bin:/bin"}
	} else {
		args = append(args, spec.Binary)
		args = append(args, spec.Args...)
		if len(spec.Env) > 0 {
			filtered := make([]string, 0, len(spec.Env))
			for _, kv := range spec.Env {
				k, _, ok := strings.Cut(kv, "=")
				if !ok || isShellInjectionEnvKey(k) {
					continue
				}
				filtered = append(filtered, kv)
			}
			spec.Env = filtered
		}
	}
	spec.Binary = rlimitShellBinary
	spec.Args = args
	return spec
}

// isSandboxStartInvocation returns true when spec invokes sandbox-exec to start
// Sanctuary (either directly or wrapped via wrapWithResourcePolicy).
func isSandboxStartInvocation(spec ExecSpec) bool {
	if spec.Binary == sandboxExecBinary {
		return len(spec.Args) >= 4 && spec.Args[0] == "-f" && spec.Args[2] != "/usr/bin/true"
	}
	if spec.Binary != rlimitShellBinary {
		return false
	}
	for i := 0; i+3 < len(spec.Args); i++ {
		if spec.Args[i] == sandboxExecBinary && spec.Args[i+1] == "-f" {
			return true
		}
	}
	return false
}
