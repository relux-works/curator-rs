// Package seatplugins implements the pluggable SeatPlugin layer for
// cmd/curator-seat (cleanly separable into a standalone plugins module).
//
// Plugins NEVER copy operator SSH keys into seats. Each git-host plugin
// generates a dedicated per-seat ED25519 keypair inside <seatHome>/.ssh,
// registers scoped Deploy Keys via the operator's authenticated CLI, writes
// an isolated seat ~/.ssh/config (IdentitiesOnly yes), and revokes registered
// Deploy Keys cleanly on seat deletion.
package seatplugins

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"github.com/relux-works/curator-rs/internal/seatprobe"
)

const (
	PluginStateSchemaVersion = "seat-plugin-state/v1"
	PluginStateFilename      = ".curator-seat-plugins.json"
	DefaultPluginStateDir    = "/opt/curator/etc/seat-plugins"
	maxPluginStateBytes      = 256 * 1024
)

// PluginStateDir holds root-owned per-seat plugin state outside seat-writable
// home directories (overridable in non-root unit tests).
var PluginStateDir = DefaultPluginStateDir

var (
	validDeployHostRe  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	validDeployRepoRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+$`)
	validDeployKeyIDRe = regexp.MustCompile(`^[0-9]{1,20}$`)
)

func validateDeployKeyRecord(rec DeployKeyRecord) error {
	if !validDeployHostRe.MatchString(rec.Host) || strings.Contains(rec.Host, "..") {
		return fmt.Errorf("seatplugins: invalid deploy key host %q", rec.Host)
	}
	if !validDeployRepoRe.MatchString(rec.Repo) || strings.Contains(rec.Repo, "..") {
		return fmt.Errorf("seatplugins: invalid deploy key repo %q", rec.Repo)
	}
	if !validDeployKeyIDRe.MatchString(rec.KeyID) {
		return fmt.Errorf("seatplugins: invalid deploy key id %q (must be numeric)", rec.KeyID)
	}
	return nil
}

// SeatPlugin defines the lifecycle contract for a pluggable seat integration.
type SeatPlugin interface {
	Name() string
	Enabled(cfg seatprobe.SeatConfig) bool
	Plan(cfg seatprobe.SeatConfig) PluginReport
	Provision(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error)
	Verify(ctx context.Context, cfg seatprobe.SeatConfig) (PluginReport, error)
	Revoke(ctx context.Context, cfg seatprobe.SeatConfig, apply bool) (PluginReport, error)
}

// Runtime supplies injectable execution seams so all plugins stay testable
// hermetically without live sudo, SSH, GitHub, or GitLab access.
type Runtime struct {
	Runner          seatprobe.Runner
	Timeout         time.Duration
	InteractiveSudo bool
	SudoUser        string
	GetEUID         func() int
	ReadFile        func(string) ([]byte, error)
	WriteFile       func(path string, data []byte, perm os.FileMode) error
	TempPubFile     func(pubKey []byte) (path string, cleanup func(), err error)
	SandboxDir      string
	RegistryDir     string
	ResolveSandbox  func(seat string, seatUID uint32, sandboxDir, registryDir string) (string, []string, error)
}

func (r Runtime) normalized() Runtime {
	if r.Runner == nil {
		r.Runner = seatprobe.OSRunner{}
	}
	if r.Timeout <= 0 {
		r.Timeout = 30 * time.Second
	}
	if r.GetEUID == nil {
		r.GetEUID = os.Geteuid
	}
	if r.SudoUser == "" {
		r.SudoUser = strings.TrimSpace(os.Getenv("SUDO_USER"))
	}
	if r.TempPubFile == nil {
		r.TempPubFile = defaultTempPubFile
	}
	return r
}

func defaultTempPubFile(pubKey []byte) (string, func(), error) {
	f, err := os.CreateTemp("/tmp", "curator-seat-pub-*.pub")
	if err != nil {
		return "", nil, err
	}
	p := f.Name()
	if _, err := f.Write(pubKey); err != nil {
		_ = f.Close()
		_ = os.Remove(p)
		return "", nil, err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		_ = os.Remove(p)
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(p)
		return "", nil, err
	}
	return p, func() { _ = os.Remove(p) }, nil
}

// RunAsOperator executes binary+args under the operator's account (dropping
// privileges to SUDO_USER via sudo -u <op> -H when running as root so gh/glab
// read the operator's authenticated config rather than /var/root).
func (r Runtime) RunAsOperator(ctx context.Context, binary string, args ...string) (seatprobe.ExecSpec, seatprobe.ExecResult) {
	rt := r.normalized()
	var spec seatprobe.ExecSpec
	if rt.GetEUID() == 0 && rt.SudoUser != "" && rt.SudoUser != "root" {
		sargs := []string{"-u", rt.SudoUser, "-H", "--", binary}
		sargs = append(sargs, args...)
		spec = seatprobe.ExecSpec{Binary: "sudo", Args: sargs}
	} else {
		spec = seatprobe.ExecSpec{Binary: binary, Args: args}
	}
	cctx, cancel := context.WithTimeout(ctx, rt.Timeout)
	res := rt.Runner.Run(cctx, spec)
	cancel()
	return spec, res
}

// RunAsSeat executes binary+args strictly under the unprivileged seat user
// with env -i isolated HOME/PATH and mandatory macOS Seatbelt confinement.
func (r Runtime) RunAsSeat(ctx context.Context, cfg seatprobe.SeatConfig, extraEnv []string, binary string, args ...string) (seatprobe.ExecSpec, seatprobe.ExecResult, error) {
	rt := r.normalized()
	execBin, execArgs := binary, args
	mergedEnv := append([]string(nil), extraEnv...)
	var admission *seatprobe.SeatSandboxAdmission
	if runtime.GOOS == "darwin" {
		seatName, _, _ := seatprobe.NormalizeSeatIdentity(cfg.Seat, cfg.User, cfg.Home, "")
		var seatUID uint32
		if u, uerr := user.Lookup(cfg.User); uerr == nil {
			if parsed, perr := strconv.ParseUint(u.Uid, 10, 32); perr == nil {
				seatUID = uint32(parsed)
			}
		}
		var (
			profilePath string
			proxyEnv    []string
			serr        error
		)
		if rt.ResolveSandbox != nil {
			profilePath, proxyEnv, serr = rt.ResolveSandbox(seatName, seatUID, rt.SandboxDir, rt.RegistryDir)
		} else {
			if seatUID < seatprobe.MinSeatUID {
				return seatprobe.ExecSpec{}, seatprobe.ExecResult{}, fmt.Errorf("seatplugins: unable to resolve valid seat UID for %q", cfg.User)
			}
			adm, aerr := seatprobe.AcquireSeatSandboxLaunch(seatName, seatUID, rt.SandboxDir, rt.RegistryDir)
			if aerr != nil {
				serr = aerr
			} else if adm != nil {
				admission = adm
				defer admission.Close()
				profilePath, proxyEnv = adm.ProfilePath, adm.ProxyEnv
			}
		}
		if serr != nil {
			return seatprobe.ExecSpec{}, seatprobe.ExecResult{}, serr
		}
		if profilePath != "" {
			wrapped := make([]string, 0, len(execArgs)+3)
			wrapped = append(wrapped, "-f", profilePath, execBin)
			wrapped = append(wrapped, execArgs...)
			execBin = seatfirewall.SandboxExecBinary
			execArgs = wrapped
		}
		mergedEnv = append(mergedEnv, proxyEnv...)
	}
	spec, err := seatprobe.BuildUserExecSpec(seatprobe.ExecModeSudo, cfg.User, "", cfg.Home, mergedEnv, execBin, execArgs, rt.InteractiveSudo)
	if err != nil {
		return seatprobe.ExecSpec{}, seatprobe.ExecResult{}, err
	}
	if admission != nil {
		spec.OnStart = func(pid int) (func(), error) {
			return admission.RegisterPID(ctx, pid)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, rt.Timeout)
	res := rt.Runner.Run(cctx, spec)
	cancel()
	return spec, res, nil
}

// PluginStep captures one planned, applied, verified, or revoked action.
type PluginStep struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // planned | applied | skipped | pass | fail | revoked | error
	Command []string `json:"command,omitempty"`
	Detail  string   `json:"detail,omitempty"`
}

// PluginReport summarizes one SeatPlugin invocation.
type PluginReport struct {
	Plugin  string       `json:"plugin"`
	Action  string       `json:"action"` // plan | provision | verify | revoke
	Applied bool         `json:"applied"`
	OK      bool         `json:"ok"`
	Steps   []PluginStep `json:"steps"`
	Error   string       `json:"error,omitempty"`
}

// DeployKeyRecord persists one registered deploy key ID for clean revocation.
type DeployKeyRecord struct {
	Host   string `json:"host"`
	Repo   string `json:"repo"`
	KeyID  string `json:"key_id"`
	Access string `json:"access"`
	Title  string `json:"title"`
}

// PluginEntryState holds durable per-plugin metadata stored in
// <seatHome>/.curator-seat-plugins.json (root-owned 0644).
type PluginEntryState struct {
	KeyPath    string            `json:"key_path,omitempty"`
	DeployKeys []DeployKeyRecord `json:"deploy_keys,omitempty"`
}

// PluginState is persisted beside .curator-seat.json inside the seat home.
type PluginState struct {
	Version string                      `json:"version"`
	User    string                      `json:"user"`
	Plugins map[string]PluginEntryState `json:"plugins"`
}

func pluginStateFileName(seatHome, seatUser string) string {
	id := strings.TrimSpace(seatUser)
	if id == "" {
		id = filepath.Base(filepath.Clean(seatHome))
	}
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	safe := strings.Trim(b.String(), ".")
	if safe == "" {
		safe = "seat"
	}
	return safe + ".json"
}

// PluginStatePath returns the root-private plugin state file path under
// PluginStateDir (never inside seat-writable <seatHome>).
func PluginStatePath(seatHome string) string {
	return filepath.Join(filepath.Clean(PluginStateDir), pluginStateFileName(seatHome, ""))
}

func pluginStatePathFor(seatHome, seatUser string) string {
	return filepath.Join(filepath.Clean(PluginStateDir), pluginStateFileName(seatHome, seatUser))
}

func readRegularNoFollowBounded(path string, maxBytes int64, requireRoot bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
		return nil, fmt.Errorf("seatplugins: refusing non-regular or hardlinked file %s", path)
	}
	if st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("seatplugins: refusing group/world-writable file %s (mode %04o)", path, st.Mode&0o7777)
	}
	if requireRoot && st.Uid != 0 {
		return nil, fmt.Errorf("seatplugins: refusing non-root plugin state %s (uid=%d)", path, st.Uid)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("seatplugins: file %s exceeds %d bytes", path, maxBytes)
	}
	return raw, nil
}

func atomicWriteAtDirFD(dirFD int, leaf string, data []byte, mode os.FileMode, chownRoot bool) error {
	var rb [12]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return err
	}
	tmpName := fmt.Sprintf(".%s.tmp-%s", leaf, hex.EncodeToString(rb[:]))
	fd, err := unix.Openat(dirFD, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmpName)
	closed := false
	cleanup := true
	defer func() {
		if cleanup {
			if !closed {
				_ = f.Close()
			}
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if chownRoot && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, 0); err != nil {
			return err
		}
	}
	if err := unix.Fchmod(fd, uint32(mode)); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(dirFD, tmpName, dirFD, leaf); err != nil {
		return err
	}
	_ = unix.Fsync(dirFD)
	cleanup = false
	return nil
}

// LoadPluginState reads root-private plugin state from PluginStateDir (never
// trusting seat-writable <seatHome>), returning an initialized empty state when absent.
func LoadPluginState(seatHome, seatUser string, readFn func(string) ([]byte, error)) (PluginState, error) {
	st := PluginState{
		Version: PluginStateSchemaVersion,
		User:    seatUser,
		Plugins: map[string]PluginEntryState{},
	}
	p := pluginStatePathFor(seatHome, seatUser)
	var (
		raw []byte
		err error
	)
	if readFn != nil {
		raw, err = readFn(p)
	} else {
		raw, err = readRegularNoFollowBounded(p, maxPluginStateBytes, os.Geteuid() == 0)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
			return st, nil
		}
		return st, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return PluginState{}, fmt.Errorf("seatplugins: plugin state %s must be a JSON object", p)
	}
	var decoded PluginState
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		return PluginState{}, fmt.Errorf("seatplugins: decoding plugin state: %w", err)
	}
	if terr := dec.Decode(&struct{}{}); !errors.Is(terr, io.EOF) {
		return PluginState{}, fmt.Errorf("seatplugins: plugin state %s contains trailing data", p)
	}
	if decoded.Version != PluginStateSchemaVersion {
		return PluginState{}, fmt.Errorf("seatplugins: unsupported plugin state schema version %q (want %q)", decoded.Version, PluginStateSchemaVersion)
	}
	if strings.TrimSpace(seatUser) != "" && decoded.User != strings.TrimSpace(seatUser) {
		return PluginState{}, fmt.Errorf("seatplugins: plugin state user %q does not match seat user %q", decoded.User, seatUser)
	}
	if decoded.Plugins == nil {
		decoded.Plugins = map[string]PluginEntryState{}
	}
	for pname, entry := range decoded.Plugins {
		for _, rec := range entry.DeployKeys {
			if verr := validateDeployKeyRecord(rec); verr != nil {
				return PluginState{}, fmt.Errorf("seatplugins: plugin %s: %w", pname, verr)
			}
		}
	}
	return decoded, nil
}

// SavePluginState writes per-seat plugin state atomically inside root-private
// PluginStateDir (0700 dir, 0600 file, O_CREAT|O_EXCL|O_NOFOLLOW random temp + Renameat).
func SavePluginState(seatHome string, st PluginState) error {
	return SavePluginStateFor(seatHome, st.User, st)
}

// SavePluginStateFor writes per-seat plugin state deriving the destination filename
// strictly from the validated caller seat identity (expectedUser).
func SavePluginStateFor(seatHome, expectedUser string, st PluginState) error {
	if st.Version == "" {
		st.Version = PluginStateSchemaVersion
	}
	if st.Version != PluginStateSchemaVersion {
		return fmt.Errorf("seatplugins: unsupported plugin state schema version %q", st.Version)
	}
	exp := strings.TrimSpace(expectedUser)
	if exp != "" {
		if st.User != "" && st.User != exp {
			return fmt.Errorf("seatplugins: refusing state save for mismatched user %q (want %q)", st.User, exp)
		}
		st.User = exp
	}
	if st.Plugins == nil {
		st.Plugins = map[string]PluginEntryState{}
	}
	for pname, entry := range st.Plugins {
		for _, rec := range entry.DeployKeys {
			if verr := validateDeployKeyRecord(rec); verr != nil {
				return fmt.Errorf("seatplugins: plugin %s: %w", pname, verr)
			}
		}
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > maxPluginStateBytes {
		return fmt.Errorf("seatplugins: serialized plugin state exceeds %d byte limit", maxPluginStateBytes)
	}
	dir := filepath.Clean(PluginStateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	var dst syscall.Stat_t
	if err := syscall.Fstat(dirFD, &dst); err != nil {
		return err
	}
	if os.Geteuid() == 0 && dst.Uid != 0 {
		return fmt.Errorf("seatplugins: refusing non-root plugin state dir %s (uid=%d)", dir, dst.Uid)
	}
	if err := unix.Fchmod(dirFD, 0o700); err != nil {
		return err
	}
	return atomicWriteAtDirFD(dirFD, pluginStateFileName(seatHome, exp), raw, 0o600, true)
}

func sshKeyPath(seatHome, pluginName string) string {
	return filepath.Join(filepath.Clean(seatHome), ".ssh", fmt.Sprintf("curator_%s_ed25519", pluginName))
}

func sshConfigPath(seatHome string) string {
	return filepath.Join(filepath.Clean(seatHome), ".ssh", "config")
}

func deployKeyTitle(seatUser, pluginName string) string {
	return fmt.Sprintf("curator-seat:%s:%s", seatUser, pluginName)
}

// UpsertSeatSSHConfig idempotently inserts or updates a dedicated host stanza
// (IdentitiesOnly yes, IdentityFile <keyPath>) inside <seatHome>/.ssh/config
// using pinned O_DIRECTORY|O_NOFOLLOW descriptors and unpredictable O_EXCL temp writes.
func UpsertSeatSSHConfig(seatHome, pluginName, host, keyPath string) (string, error) {
	if !validDeployHostRe.MatchString(host) || strings.Contains(host, "..") {
		return "", fmt.Errorf("seatplugins: invalid ssh config host %q", host)
	}
	cleanHome := filepath.Clean(seatHome)
	cfgPath := sshConfigPath(cleanHome)
	homeFD, err := unix.Open(cleanHome, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return cfgPath, err
	}
	defer unix.Close(homeFD)
	if merr := unix.Mkdirat(homeFD, ".ssh", 0o700); merr != nil && !errors.Is(merr, syscall.EEXIST) {
		return cfgPath, merr
	}
	sshFD, err := unix.Openat(homeFD, ".ssh", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return cfgPath, err
	}
	defer unix.Close(sshFD)

	beginMarker := fmt.Sprintf("# >>> curator-seat plugin:%s >>>", pluginName)
	endMarker := fmt.Sprintf("# <<< curator-seat plugin:%s <<<", pluginName)
	block := strings.Join([]string{
		beginMarker,
		fmt.Sprintf("Host %s", host),
		fmt.Sprintf("  HostName %s", host),
		"  User git",
		fmt.Sprintf("  IdentityFile %s", keyPath),
		"  IdentitiesOnly yes",
		"  StrictHostKeyChecking accept-new",
		endMarker,
		"",
	}, "\n")

	var content string
	if cfd, oerr := unix.Openat(sshFD, "config", unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); oerr == nil {
		cf := os.NewFile(uintptr(cfd), cfgPath)
		var st syscall.Stat_t
		if ferr := syscall.Fstat(cfd, &st); ferr != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			_ = cf.Close()
			return cfgPath, fmt.Errorf("seatplugins: refusing non-regular ssh config %s", cfgPath)
		}
		raw, rerr := io.ReadAll(io.LimitReader(cf, maxPluginStateBytes+1))
		_ = cf.Close()
		if rerr != nil {
			return cfgPath, rerr
		}
		if int64(len(raw)) > maxPluginStateBytes {
			return cfgPath, fmt.Errorf("seatplugins: ssh config %s exceeds %d bytes", cfgPath, maxPluginStateBytes)
		}
		existing := string(raw)
		startIdx := strings.Index(existing, beginMarker)
		endIdx := strings.Index(existing, endMarker)
		if startIdx >= 0 && endIdx > startIdx {
			afterEnd := endIdx + len(endMarker)
			if afterEnd < len(existing) && existing[afterEnd] == '\n' {
				afterEnd++
			}
			content = existing[:startIdx] + block + existing[afterEnd:]
		} else {
			if existing != "" && !strings.HasSuffix(existing, "\n") {
				existing += "\n"
			}
			content = existing + block
		}
	} else if errors.Is(oerr, os.ErrNotExist) || errors.Is(oerr, syscall.ENOENT) {
		content = block
	} else {
		return cfgPath, oerr
	}

	if err := atomicWriteAtDirFD(sshFD, "config", []byte(content), 0o600, false); err != nil {
		return cfgPath, err
	}
	return cfgPath, nil
}

// DefaultRegistry returns the built-in SeatPlugin registry.
func DefaultRegistry(rt Runtime) []SeatPlugin {
	return []SeatPlugin{
		NewGitHubPlugin(rt),
		NewGitLabPlugin(rt),
	}
}

// ProvisionAll runs Plan (when !apply) or Provision (when apply) across every
// enabled plugin in registry.
func ProvisionAll(ctx context.Context, cfg seatprobe.SeatConfig, apply bool, plugins []SeatPlugin) ([]PluginReport, error) {
	var reports []PluginReport
	for _, p := range plugins {
		if !p.Enabled(cfg) {
			continue
		}
		rep, err := p.Provision(ctx, cfg, apply)
		reports = append(reports, rep)
		if err != nil {
			return reports, err
		}
	}
	return reports, nil
}

// VerifyAll runs Verify across every enabled plugin in registry.
func VerifyAll(ctx context.Context, cfg seatprobe.SeatConfig, plugins []SeatPlugin) ([]PluginReport, bool) {
	var reports []PluginReport
	allOK := true
	for _, p := range plugins {
		if !p.Enabled(cfg) {
			continue
		}
		rep, err := p.Verify(ctx, cfg)
		if err != nil || !rep.OK {
			allOK = false
		}
		reports = append(reports, rep)
	}
	return reports, allOK
}

type stateAwareRevoker interface {
	revokeWithState(ctx context.Context, cfg seatprobe.SeatConfig, apply bool, state *PluginState) (PluginReport, error)
}

// checkLegacyUnmigratedPluginState refuses silent abandonment of a pre-migration
// root-created <seatHome>/.curator-seat-plugins.json when authoritative state in
// PluginStateDir is absent, WITHOUT ever consuming seat-home records into CLI calls.
func checkLegacyUnmigratedPluginState(seatHome, seatUser string) error {
	authPath := pluginStatePathFor(seatHome, seatUser)
	if _, err := os.Lstat(authPath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if strings.TrimSpace(seatHome) == "" {
		return nil
	}
	legacyPath := filepath.Join(filepath.Clean(seatHome), PluginStateFilename)
	info, err := os.Lstat(legacyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("seatplugins: inspecting legacy plugin state %s: %w", legacyPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if euid == 0 && st.Uid != 0 {
			// Seat-owned file inside seatHome cannot be an authentic root-created legacy state.
			return nil
		}
		if euid != 0 && st.Uid != euid && st.Uid != 0 {
			return nil
		}
	}
	return fmt.Errorf("seatplugins: unmigrated legacy plugin state %s exists while authoritative root-private state %s is absent; inspect/reconcile deploy keys or remove legacy file explicitly before teardown", legacyPath, authPath)
}

// RevokeAll runs Revoke across every enabled plugin (or any plugin present in
// root-private persisted plugin state) before seat teardown using one validated
// state snapshot.
func RevokeAll(ctx context.Context, cfg seatprobe.SeatConfig, apply bool, plugins []SeatPlugin) ([]PluginReport, error) {
	cfg = cfg.WithDefaults()
	if err := checkLegacyUnmigratedPluginState(cfg.Home, cfg.User); err != nil {
		return nil, err
	}
	state, serr := LoadPluginState(cfg.Home, cfg.User, nil)
	if serr != nil {
		return nil, serr
	}
	var reports []PluginReport
	var firstErr error
	for _, p := range plugins {
		_, hasState := state.Plugins[p.Name()]
		if !p.Enabled(cfg) && !hasState {
			continue
		}
		var (
			rep PluginReport
			err error
		)
		if sr, ok := p.(stateAwareRevoker); ok {
			rep, err = sr.revokeWithState(ctx, cfg, apply, &state)
		} else {
			rep, err = p.Revoke(ctx, cfg, apply)
		}
		reports = append(reports, rep)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return reports, firstErr
}

// RenderPluginReports formats plugin reports concisely for operators.
func RenderPluginReports(reports []PluginReport) string {
	if len(reports) == 0 {
		return ""
	}
	var b strings.Builder
	for _, rep := range reports {
		status := "OK"
		if !rep.OK {
			status = "FAIL"
		} else if !rep.Applied && (rep.Action == "plan" || rep.Action == "provision" || rep.Action == "revoke") {
			status = "DRY-RUN"
		}
		fmt.Fprintf(&b, "Seat Plugin [%s] (%s): %s\n", rep.Plugin, rep.Action, status)
		for _, s := range rep.Steps {
			if len(s.Command) > 0 {
				fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, seatprobe.RedactSecrets(strings.Join(s.Command, " ")))
			} else {
				fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, seatprobe.RedactSecrets(s.Detail))
			}
		}
		if rep.Error != "" {
			fmt.Fprintf(&b, "  ERROR: %s\n", seatprobe.RedactSecrets(rep.Error))
		}
	}
	return b.String()
}
