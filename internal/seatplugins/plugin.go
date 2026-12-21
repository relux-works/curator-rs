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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"github.com/relux-works/curator-rs/internal/seatprobe"
)

const (
	PluginStateSchemaVersion = "seat-plugin-state/v1"
	PluginStateFilename      = ".curator-seat-plugins.json"
)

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
	if r.ReadFile == nil {
		r.ReadFile = os.ReadFile
	}
	if r.WriteFile == nil {
		r.WriteFile = func(path string, data []byte, perm os.FileMode) error {
			return os.WriteFile(path, data, perm)
		}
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

// PluginStatePath returns <seatHome>/.curator-seat-plugins.json.
func PluginStatePath(seatHome string) string {
	return filepath.Join(filepath.Clean(seatHome), PluginStateFilename)
}

// LoadPluginState reads .curator-seat-plugins.json, returning an initialized
// empty state when absent.
func LoadPluginState(seatHome, seatUser string, readFn func(string) ([]byte, error)) (PluginState, error) {
	if readFn == nil {
		readFn = os.ReadFile
	}
	st := PluginState{
		Version: PluginStateSchemaVersion,
		User:    seatUser,
		Plugins: map[string]PluginEntryState{},
	}
	raw, err := readFn(PluginStatePath(seatHome))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return st, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return st, fmt.Errorf("seatplugins: decoding plugin state: %w", err)
	}
	if st.Plugins == nil {
		st.Plugins = map[string]PluginEntryState{}
	}
	return st, nil
}

// SavePluginState writes .curator-seat-plugins.json atomically (0644,
// root:wheel when euid==0 so the unprivileged seat cannot tamper with key IDs).
func SavePluginState(seatHome string, st PluginState) error {
	if st.Version == "" {
		st.Version = PluginStateSchemaVersion
	}
	if st.Plugins == nil {
		st.Plugins = map[string]PluginEntryState{}
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	p := PluginStatePath(seatHome)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(tmp, 0, 0)
	}
	return os.Rename(tmp, p)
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
// (IdentitiesOnly yes, IdentityFile <keyPath>) inside <seatHome>/.ssh/config.
func UpsertSeatSSHConfig(seatHome, pluginName, host, keyPath string) (string, error) {
	sshDir := filepath.Join(filepath.Clean(seatHome), ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return "", err
	}
	cfgPath := sshConfigPath(seatHome)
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
	if raw, err := os.ReadFile(cfgPath); err == nil {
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
	} else if errors.Is(err, os.ErrNotExist) {
		content = block
	} else {
		return cfgPath, err
	}

	tmp := cfgPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return cfgPath, err
	}
	if err := os.Rename(tmp, cfgPath); err != nil {
		_ = os.Remove(tmp)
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

// RevokeAll runs Revoke across every enabled plugin (or any plugin present in
// persisted .curator-seat-plugins.json state) before seat teardown.
func RevokeAll(ctx context.Context, cfg seatprobe.SeatConfig, apply bool, plugins []SeatPlugin) ([]PluginReport, error) {
	state, _ := LoadPluginState(cfg.Home, cfg.User, nil)
	var reports []PluginReport
	var firstErr error
	for _, p := range plugins {
		_, hasState := state.Plugins[p.Name()]
		if !p.Enabled(cfg) && !hasState {
			continue
		}
		rep, err := p.Revoke(ctx, cfg, apply)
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
