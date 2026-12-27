package seatprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatfirewall"
)

const (
	ProbeReportSchemaVersion   = "seat-probe-report/v1"
	StatusInaccessibleOpBinary = "inaccessible_operator_bin"
)

// ProbeOptions configures Step-0 credential & headless execution probes under
// an unprivileged seat account.
type ProbeOptions struct {
	Seat                  string
	User                  string
	ConfigPath            string
	SeatHome              string
	OperatorHome          string
	Harnesses             []string
	OutDir                string
	ExecMode              string
	InteractiveSudo       bool
	DryRun                bool
	SkipCall              bool
	ForceUnauthProbe      bool
	Timeout               time.Duration
	CallTimeout           time.Duration
	Progress              io.Writer
	PrewarmSudo           func(ctx context.Context) error
	Runner                Runner
	LookupUser            func(string) UserAccount
	LookupUID             func(string) (string, error)
	OperatorLookPath      func(binary string) string
	SandboxDir            string
	RegistryDir           string
	ResolveSandboxProfile func(seat string, seatUID uint32, sandboxDir string) (string, []string, error)
}

// CommandProbe captures one redacted sub-probe execution.
type CommandProbe struct {
	Command    []string `json:"command"`
	ExitCode   int      `json:"exit_code"`
	DurationMS int64    `json:"duration_ms"`
	TimedOut   bool     `json:"timed_out,omitempty"`
	Excerpt    string   `json:"excerpt,omitempty"`
}

// HarnessProbeReport captures observed isolation, auth, and Keychain/GUI block
// evidence for one agent CLI harness.
type HarnessProbeReport struct {
	Name               string            `json:"name"`
	EnvID              string            `json:"env_id"`
	Status             string            `json:"status"` // ok | blocked | unauthenticated | inaccessible_operator_bin | missing | dry-run | error
	BinaryPath         string            `json:"binary_path,omitempty"`
	OperatorBinaryPath string            `json:"operator_binary_path,omitempty"`
	Note               string            `json:"note,omitempty"`
	Version            string            `json:"version,omitempty"`
	IsolatedHome       string            `json:"isolated_home"`
	AppDataDir         string            `json:"app_data_dir,omitempty"`
	IsolatedEnv        map[string]string `json:"isolated_env"`
	CredentialStorage  string            `json:"credential_storage"`
	FoundCredFiles     []string          `json:"found_credential_files,omitempty"`
	KeychainBlocks     []string          `json:"keychain_blocks,omitempty"`
	AuthProbe          *CommandProbe     `json:"auth_probe,omitempty"`
	CallProbe          *CommandProbe     `json:"call_probe,omitempty"`
	TotalLatencyMS     int64             `json:"total_latency_ms"`
}

// DevToolProbeReport captures git/gh/glab availability and auth status under
// the seat UID.
type DevToolProbeReport struct {
	Tool               string        `json:"tool"`
	Status             string        `json:"status"` // ok | unauthenticated | inaccessible_operator_bin | missing | dry-run
	BinaryPath         string        `json:"binary_path,omitempty"`
	OperatorBinaryPath string        `json:"operator_binary_path,omitempty"`
	Note               string        `json:"note,omitempty"`
	Version            string        `json:"version,omitempty"`
	AuthProbe          *CommandProbe `json:"auth_probe,omitempty"`
}

// ProbeReport is the redacted structured artifact written to report.json.
type ProbeReport struct {
	SchemaVersion string               `json:"schema_version"`
	GeneratedAt   string               `json:"generated_at"`
	User          string               `json:"user"`
	SeatHome      string               `json:"seat_home"`
	ExecMode      string               `json:"exec_mode"`
	DryRun        bool                 `json:"dry_run"`
	OutDir        string               `json:"out_dir,omitempty"`
	Harnesses     []HarnessProbeReport `json:"harnesses"`
	DevTools      []DevToolProbeReport `json:"dev_tools"`
}

// RunProbe runs reproducible Step-0 credential and dev-tool probes under
// opts.User, redacting all secrets before returning or writing artifacts.
func RunProbe(ctx context.Context, opts ProbeOptions) (ProbeReport, error) {
	if err := ValidateUserName(opts.User); err != nil {
		return ProbeReport{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mode := strings.ToLower(strings.TrimSpace(opts.ExecMode))
	if mode == "" {
		mode = ExecModeSudo
	}
	if mode != ExecModeSudo && mode != ExecModeAsUser {
		return ProbeReport{}, fmt.Errorf("seatprobe: unsupported --exec-mode %q (want %s or %s)", mode, ExecModeSudo, ExecModeAsUser)
	}
	targets, err := resolveTargets(opts.Harnesses)
	if err != nil {
		return ProbeReport{}, err
	}

	lookupUser := opts.LookupUser
	if lookupUser == nil {
		lookupUser = defaultLookupUser
	}
	var seatAcct UserAccount
	if !opts.DryRun {
		seatAcct = lookupUser(opts.User)
		if !seatAcct.Exists {
			return ProbeReport{}, seatUserNotFoundError(opts.User, opts.ConfigPath)
		}
		if seatAcct.UID < MinSeatUID {
			return ProbeReport{}, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", opts.User, seatAcct.UID, MinSeatUID)
		}
	}

	seatHome := strings.TrimSpace(opts.SeatHome)
	if seatHome == "" {
		if seatAcct.Exists && seatAcct.HomeDir != "" {
			seatHome = seatAcct.HomeDir
		} else if u, uerr := user.Lookup(opts.User); uerr == nil && u.HomeDir != "" {
			seatHome = u.HomeDir
		} else {
			seatHome = filepath.Join("/Users", opts.User)
		}
	}
	seatHome = filepath.Clean(seatHome)

	operatorHome := strings.TrimSpace(opts.OperatorHome)
	if operatorHome == "" {
		operatorHome = defaultSafetyContext().OperatorHome
	}
	if operatorHome != "" {
		operatorHome = filepath.Clean(operatorHome)
	}
	opLookPath := opts.OperatorLookPath
	if opLookPath == nil {
		opLookPath = func(binary string) string {
			return findOperatorBinary(binary, operatorHome)
		}
	}

	var seatUID string
	if mode == ExecModeAsUser {
		lookup := opts.LookupUID
		if lookup == nil {
			lookup = func(name string) (string, error) {
				u, err := user.Lookup(name)
				if err != nil {
					return "", err
				}
				return u.Uid, nil
			}
		}
		if opts.DryRun {
			if uid, uerr := lookup(opts.User); uerr == nil {
				seatUID = uid
			} else {
				seatUID = "<seat-uid>"
			}
		} else {
			uid, uerr := lookup(opts.User)
			if uerr != nil {
				return ProbeReport{}, fmt.Errorf("seatprobe: resolving uid for %q: %w", opts.User, uerr)
			}
			seatUID = uid
		}
	}

	runner := opts.Runner
	usingOSRunner := false
	if runner == nil {
		runner = OSRunner{}
		usingOSRunner = true
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	callTimeout := opts.CallTimeout
	if callTimeout <= 0 {
		callTimeout = 25 * time.Second
	}
	prog := newProgressLogger(opts.Progress, "probe")
	probeStart := time.Now()

	childInteractiveSudo := opts.InteractiveSudo
	if opts.InteractiveSudo && !opts.DryRun {
		prewarm := opts.PrewarmSudo
		if prewarm == nil && usingOSRunner {
			prewarm = func(pctx context.Context) error {
				return prewarmSudoInteractive(pctx, opts.Progress)
			}
		}
		if prewarm != nil {
			prog.printf("sudo -v: warming credentials...")
			pstart := time.Now()
			if err := prewarm(ctx); err != nil {
				prog.printf("sudo -v -> failed (%s, %s)", err.Error(), formatProgressDuration(time.Since(pstart).Milliseconds()))
				return ProbeReport{}, err
			}
			prog.printf("sudo -v -> ok (%s)", formatProgressDuration(time.Since(pstart).Milliseconds()))
			childInteractiveSudo = false
		}
	}

	outDir := strings.TrimSpace(opts.OutDir)
	if outDir == "" && !opts.DryRun {
		tmpDir, merr := os.MkdirTemp("", "curator-seat-probe-*")
		if merr != nil {
			return ProbeReport{}, fmt.Errorf("seatprobe: creating probe output dir: %w", merr)
		}
		outDir = tmpDir
	}

	if !opts.DryRun {
		prog.printf("starting seat probe (user=%s, mode=%s, timeout=%s, call-timeout=%s)", opts.User, mode, formatTimeoutLabel(timeout), formatTimeoutLabel(callTimeout))
	}

	rep := ProbeReport{
		SchemaVersion: ProbeReportSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		User:          opts.User,
		SeatHome:      seatHome,
		ExecMode:      mode,
		DryRun:        opts.DryRun,
		OutDir:        outDir,
		Harnesses:     make([]HarnessProbeReport, 0, len(targets)),
		DevTools:      make([]DevToolProbeReport, 0, 3),
	}

	var sandboxProfile string
	var proxyEnv []string
	var admission *SeatSandboxAdmission
	if runtime.GOOS == "darwin" {
		normSeat, _, _ := NormalizeSeatIdentity(opts.Seat, opts.User, seatHome, "")
		if opts.DryRun {
			p, perr := seatfirewall.SandboxProfilePath(fallback(opts.SandboxDir, DefaultSandboxDir), normSeat)
			if perr != nil {
				return ProbeReport{}, perr
			}
			sandboxProfile = p
		} else if opts.ResolveSandboxProfile != nil {
			p, penv, perr := opts.ResolveSandboxProfile(normSeat, uint32(seatAcct.UID), opts.SandboxDir)
			if perr != nil {
				return ProbeReport{}, perr
			}
			sandboxProfile = p
			proxyEnv = penv
		} else {
			adm, perr := AcquireSeatSandboxLaunch(normSeat, uint32(seatAcct.UID), opts.SandboxDir, opts.RegistryDir)
			if perr != nil {
				return ProbeReport{}, perr
			}
			admission = adm
			defer admission.Close()
			sandboxProfile = adm.ProfilePath
			proxyEnv = adm.ProxyEnv
		}
	}

	runAsSeatWithTimeout := func(stepTimeout time.Duration, extraEnv []string, binary string, args []string) (ExecSpec, ExecResult, error) {
		execBin, execArgs := binary, args
		if sandboxProfile != "" {
			wrapped := make([]string, 0, len(args)+3)
			wrapped = append(wrapped, "-f", sandboxProfile, binary)
			wrapped = append(wrapped, args...)
			execBin = sandboxExecBinary
			execArgs = wrapped
		}
		mergedEnv := append(append([]string(nil), extraEnv...), proxyEnv...)
		spec, serr := BuildUserExecSpec(mode, opts.User, seatUID, seatHome, mergedEnv, execBin, execArgs, childInteractiveSudo)
		if serr != nil {
			return ExecSpec{}, ExecResult{}, serr
		}
		if opts.DryRun {
			return spec, ExecResult{}, nil
		}
		if admission != nil {
			spec.OnStart = func(pid int) (func(), error) {
				return admission.RegisterPID(ctx, pid)
			}
		}
		pctx, cancel := context.WithTimeout(ctx, stepTimeout)
		res := runner.Run(pctx, spec)
		cancel()
		return spec, res, nil
	}
	runAsSeat := func(extraEnv []string, binary string, args []string) (ExecSpec, ExecResult, error) {
		return runAsSeatWithTimeout(timeout, extraEnv, binary, args)
	}

	for _, t := range targets {
		start := time.Now()
		isoHome := filepath.Join(seatHome, ".curator-seat", t.Name)
		isoEnv := map[string]string{
			"HOME":       seatHome,
			"BROWSER":    "/usr/bin/false",
			"NO_BROWSER": "1",
		}
		extraEnv := []string{
			"BROWSER=/usr/bin/false",
			"NO_BROWSER=1",
		}
		if t.HomeEnvVar != "" {
			isoEnv[t.HomeEnvVar] = isoHome
			extraEnv = append(extraEnv, t.HomeEnvVar+"="+isoHome)
		}
		appDataDir := ""
		if t.AppDataEnvVar != "" {
			appDataDir = filepath.Join(seatHome, ".curator-seat", t.Name+"-app-data")
			isoEnv[t.AppDataEnvVar] = appDataDir
			extraEnv = append(extraEnv, t.AppDataEnvVar+"="+appDataDir)
		}
		for k, v := range t.ExtraEnv {
			isoEnv[k] = v
			extraEnv = append(extraEnv, k+"="+v)
		}
		sort.Strings(extraEnv)

		prefixArgs := []string{}
		if t.HomeFlag != "" {
			prefixArgs = append(prefixArgs, t.HomeFlag, isoHome)
		}

		hr := HarnessProbeReport{
			Name:         t.Name,
			EnvID:        t.EnvID,
			IsolatedHome: isoHome,
			AppDataDir:   appDataDir,
			IsolatedEnv:  isoEnv,
		}

		authArgs := append(append([]string{}, prefixArgs...), t.AuthStatusArgs...)
		callArgs := append(append([]string{}, prefixArgs...), t.MinimalCallArgs...)

		if opts.DryRun {
			hr.Status = "dry-run"
			hr.CredentialStorage = "dry-run"
			if spec, _, err := runAsSeat(extraEnv, t.Binary, authArgs); err == nil {
				hr.AuthProbe = &CommandProbe{Command: append([]string{spec.Binary}, spec.Args...)}
			}
			if !opts.SkipCall && len(t.MinimalCallArgs) > 0 {
				if spec, _, err := runAsSeat(extraEnv, t.Binary, callArgs); err == nil {
					hr.CallProbe = &CommandProbe{Command: append([]string{spec.Binary}, spec.Args...)}
				}
			}
			rep.Harnesses = append(rep.Harnesses, hr)
			continue
		}

		// 1. Resolve binary path under seat UID.
		prog.printf("%s: lookup binary...", t.Name)
		_, whichRes, _ := runAsSeat(extraEnv, "/bin/sh", []string{"-c", `command -v "$1"`, "_", t.Binary})
		if whichRes.TimedOut || whichRes.ExitCode != 0 || strings.TrimSpace(whichRes.Stdout) == "" {
			if whichRes.TimedOut {
				prog.printf("%s: lookup -> TIMEOUT (%s)", t.Name, formatTimeoutLabel(timeout))
				hr.Status = "error"
				hr.Note = fmt.Sprintf("binary lookup timed out after %s", formatTimeoutLabel(timeout))
			} else if opBin := opLookPath(t.Binary); isUnderDir(opBin, operatorHome) {
				hr.Status = StatusInaccessibleOpBinary
				hr.OperatorBinaryPath = opBin
				hr.Note = fmt.Sprintf("installed in operator's 0700 home (%s); run: sudo curator-seat sync-bins --apply (stages into %s)", opBin, SharedBinDir)
				prog.printf("%s: lookup -> %s (%s, %s)", t.Name, hr.Status, opBin, formatProgressDuration(whichRes.DurationMS))
			} else {
				hr.Status = "missing"
				prog.printf("%s: lookup -> missing (%s)", t.Name, formatProgressDuration(whichRes.DurationMS))
			}
			hr.CredentialStorage = "unauthenticated"
			hr.TotalLatencyMS = time.Since(start).Milliseconds()
			rep.Harnesses = append(rep.Harnesses, hr)
			continue
		}
		hr.BinaryPath = strings.TrimSpace(whichRes.Stdout)
		prog.printf("%s: lookup -> ok (%s, %s)", t.Name, hr.BinaryPath, formatProgressDuration(whichRes.DurationMS))

		// 1b. Pre-create 0700 isolated harness directories as the seat user so
		// CLIs expecting an existing config/home directory never fail with ENOENT.
		dirsToEnsure := []string{filepath.Dir(isoHome), isoHome}
		if appDataDir != "" {
			dirsToEnsure = append(dirsToEnsure, appDataDir)
		}
		_ = ensureSeatDirsAsUser(runAsSeat, dirsToEnsure...)

		// 2. Version check.
		prog.printf("%s: version...", t.Name)
		_, verRes, _ := runAsSeat(extraEnv, hr.BinaryPath, t.VersionArgs)
		if verRes.TimedOut {
			hr.Version = "TIMEOUT (" + formatTimeoutLabel(timeout) + ")"
			prog.printf("%s: version -> TIMEOUT (%s)", t.Name, formatTimeoutLabel(timeout))
		} else if verRes.ExitCode == 0 {
			hr.Version = firstLine(RedactSecrets(verRes.Stdout))
			prog.printf("%s: version -> ok (%s, %s)", t.Name, hr.Version, formatProgressDuration(verRes.DurationMS))
		} else {
			hr.Version = TruncateExcerpt(verRes.Stderr+verRes.Stdout, 120)
			prog.printf("%s: version -> exit=%d (%s)", t.Name, verRes.ExitCode, formatProgressDuration(verRes.DurationMS))
		}

		// 3. Check read-only credential file presence inside isolated home/app-data.
		var foundFiles []string
		for _, rel := range t.CredentialFiles {
			candidates := []string{filepath.Join(isoHome, rel)}
			if appDataDir != "" {
				candidates = append(candidates, filepath.Join(appDataDir, rel))
			}
			for _, cand := range candidates {
				_, fRes, _ := runAsSeat(extraEnv, "/bin/sh", []string{"-c", `test -s "$1"`, "_", cand})
				if fRes.ExitCode == 0 {
					foundFiles = append(foundFiles, cand)
				}
			}
		}
		hr.FoundCredFiles = foundFiles

		// 3b. Guard against headless OAuth browser popups when no credential
		// file exists in the isolated seat home yet.
		if t.BrowserPopupOnUnauth && len(foundFiles) == 0 && !opts.ForceUnauthProbe {
			hr.Status = "unauthenticated"
			hr.CredentialStorage = "unauthenticated"
			loginCmd := fmt.Sprintf("curator-seat login --user %s --harness %s", opts.User, t.Name)
			if strings.TrimSpace(opts.ConfigPath) != "" {
				loginCmd = fmt.Sprintf("curator-seat login --config %s --harness %s", strings.TrimSpace(opts.ConfigPath), t.Name)
			}
			hr.Note = fmt.Sprintf("no OAuth credential file found in isolated seat home; skipped auth/call probe to avoid browser popup — run: %s (or pass --force-unauth-probe)", loginCmd)
			prog.printf("%s: auth/call -> skipped (unauthenticated; avoiding browser popup)", t.Name)
			hr.TotalLatencyMS = time.Since(start).Milliseconds()
			rep.Harnesses = append(rep.Harnesses, hr)
			continue
		}

		// 4. Auth/status probe (if a 0600 seat token file is present, export its
		// token inside the seat shell without ever exposing secret bytes in argv).
		seatTokenFile := ""
		if t.AuthSync.SeatTokenRelPath != "" && t.AuthSync.TokenEnvVar != "" {
			wantTok := filepath.Join(isoHome, filepath.FromSlash(t.AuthSync.SeatTokenRelPath))
			for _, found := range foundFiles {
				if found == wantTok {
					seatTokenFile = wantTok
					hr.IsolatedEnv[t.AuthSync.TokenEnvVar] = "<file:" + wantTok + ">"
					break
				}
			}
		}
		runHarnessCmd := func(stepTimeout time.Duration, args []string) (ExecSpec, ExecResult, error) {
			if seatTokenFile != "" {
				wrapArgs := append([]string{
					"-c",
					`tf="$1"; ev="$2"; shift 2; if [ -s "$tf" ]; then tok="$(tr -d '\r\n' < "$tf")"; export "$ev=$tok"; fi; exec "$@"`,
					"_",
					seatTokenFile,
					t.AuthSync.TokenEnvVar,
					hr.BinaryPath,
				}, args...)
				return runAsSeatWithTimeout(stepTimeout, extraEnv, "/bin/sh", wrapArgs)
			}
			return runAsSeatWithTimeout(stepTimeout, extraEnv, hr.BinaryPath, args)
		}

		prog.printf("%s: auth (timeout %s)...", t.Name, formatTimeoutLabel(timeout))
		authSpec, authRes, _ := runHarnessCmd(timeout, authArgs)
		authCombined := strings.TrimSpace(authRes.Stdout + "\n" + authRes.Stderr)
		authExcerpt := TruncateExcerpt(authCombined, 400)
		if authRes.TimedOut {
			prog.printf("%s: auth -> TIMEOUT (%s)", t.Name, formatTimeoutLabel(timeout))
			if authExcerpt == "" {
				authExcerpt = "command timed out after " + formatTimeoutLabel(timeout)
			}
		} else if authRes.ExitCode == 0 {
			prog.printf("%s: auth -> ok (exit=0, %s)", t.Name, formatProgressDuration(authRes.DurationMS))
		} else {
			prog.printf("%s: auth -> exit=%d (%s)", t.Name, authRes.ExitCode, formatProgressDuration(authRes.DurationMS))
		}
		hr.AuthProbe = &CommandProbe{
			Command:    append([]string{authSpec.Binary}, authSpec.Args...),
			ExitCode:   authRes.ExitCode,
			DurationMS: authRes.DurationMS,
			TimedOut:   authRes.TimedOut,
			Excerpt:    authExcerpt,
		}

		// 5. Minimal headless call probe (unless skipped).
		combinedAll := authCombined
		callExit := authRes.ExitCode
		if !opts.SkipCall && len(t.MinimalCallArgs) > 0 {
			prog.printf("%s: call (timeout %s)...", t.Name, formatTimeoutLabel(callTimeout))
			callSpec, callRes, _ := runHarnessCmd(callTimeout, callArgs)
			callCombined := strings.TrimSpace(callRes.Stdout + "\n" + callRes.Stderr)
			combinedAll += "\n" + callCombined
			callExit = callRes.ExitCode
			callExcerpt := TruncateExcerpt(callCombined, 400)
			if callRes.TimedOut {
				prog.printf("%s: call -> TIMEOUT (%s)", t.Name, formatTimeoutLabel(callTimeout))
				if callExcerpt == "" {
					callExcerpt = "command timed out after " + formatTimeoutLabel(callTimeout)
				}
			} else if callRes.ExitCode == 0 {
				prog.printf("%s: call -> ok (exit=0, %s)", t.Name, formatProgressDuration(callRes.DurationMS))
			} else {
				prog.printf("%s: call -> exit=%d (%s)", t.Name, callRes.ExitCode, formatProgressDuration(callRes.DurationMS))
			}
			hr.CallProbe = &CommandProbe{
				Command:    append([]string{callSpec.Binary}, callSpec.Args...),
				ExitCode:   callRes.ExitCode,
				DurationMS: callRes.DurationMS,
				TimedOut:   callRes.TimedOut,
				Excerpt:    callExcerpt,
			}
		}

		blocks := DetectKeychainBlocks(combinedAll)
		hr.KeychainBlocks = blocks
		effectiveExit := authRes.ExitCode
		if hr.CallProbe != nil && effectiveExit == 0 {
			effectiveExit = callExit
		}
		hr.CredentialStorage = ClassifyCredentialStorage(effectiveExit, combinedAll, foundFiles, nil, blocks)
		switch {
		case authRes.TimedOut || (hr.CallProbe != nil && hr.CallProbe.TimedOut):
			hr.Status = "error"
		case hr.CredentialStorage == "blocked":
			hr.Status = "blocked"
		case hr.CredentialStorage == "unauthenticated":
			hr.Status = "unauthenticated"
		case effectiveExit == 0:
			hr.Status = "ok"
		default:
			hr.Status = "error"
		}
		hr.TotalLatencyMS = time.Since(start).Milliseconds()
		prog.printf("%s: done -> status=%s storage=%s (%s)", t.Name, hr.Status, hr.CredentialStorage, formatProgressDuration(hr.TotalLatencyMS))
		rep.Harnesses = append(rep.Harnesses, hr)
	}

	// Probe dev tools: git, gh, glab.
	devSpecs := []struct {
		tool     string
		verArgs  []string
		authArgs []string
	}{
		{"git", []string{"--version"}, []string{"config", "--list"}},
		{"gh", []string{"--version"}, []string{"auth", "status"}},
		{"glab", []string{"--version"}, []string{"auth", "status"}},
	}
	for _, ds := range devSpecs {
		dr := DevToolProbeReport{Tool: ds.tool}
		if opts.DryRun {
			dr.Status = "dry-run"
			if spec, _, err := runAsSeat(nil, ds.tool, ds.authArgs); err == nil {
				dr.AuthProbe = &CommandProbe{Command: append([]string{spec.Binary}, spec.Args...)}
			}
			rep.DevTools = append(rep.DevTools, dr)
			continue
		}
		prog.printf("%s: lookup binary...", ds.tool)
		_, whichRes, _ := runAsSeat(nil, "/bin/sh", []string{"-c", `command -v "$1"`, "_", ds.tool})
		if whichRes.TimedOut || whichRes.ExitCode != 0 || strings.TrimSpace(whichRes.Stdout) == "" {
			if whichRes.TimedOut {
				prog.printf("%s: lookup -> TIMEOUT (%s)", ds.tool, formatTimeoutLabel(timeout))
				dr.Status = "missing"
				dr.Note = "binary lookup timed out after " + formatTimeoutLabel(timeout)
			} else if opBin := opLookPath(ds.tool); isUnderDir(opBin, operatorHome) {
				dr.Status = StatusInaccessibleOpBinary
				dr.OperatorBinaryPath = opBin
				dr.Note = fmt.Sprintf("installed in operator's 0700 home (%s); install in /usr/local/bin or /opt/homebrew/bin", opBin)
				prog.printf("%s: lookup -> %s (%s, %s)", ds.tool, dr.Status, opBin, formatProgressDuration(whichRes.DurationMS))
			} else {
				dr.Status = "missing"
				prog.printf("%s: lookup -> missing (%s)", ds.tool, formatProgressDuration(whichRes.DurationMS))
			}
			rep.DevTools = append(rep.DevTools, dr)
			continue
		}
		dr.BinaryPath = strings.TrimSpace(whichRes.Stdout)
		prog.printf("%s: version...", ds.tool)
		_, verRes, _ := runAsSeat(nil, dr.BinaryPath, ds.verArgs)
		if verRes.TimedOut {
			dr.Version = "TIMEOUT (" + formatTimeoutLabel(timeout) + ")"
			prog.printf("%s: version -> TIMEOUT (%s)", ds.tool, formatTimeoutLabel(timeout))
		} else if verRes.ExitCode == 0 {
			dr.Version = firstLine(RedactSecrets(verRes.Stdout))
			prog.printf("%s: version -> ok (%s, %s)", ds.tool, dr.Version, formatProgressDuration(verRes.DurationMS))
		} else {
			prog.printf("%s: version -> exit=%d (%s)", ds.tool, verRes.ExitCode, formatProgressDuration(verRes.DurationMS))
		}
		prog.printf("%s: auth (timeout %s)...", ds.tool, formatTimeoutLabel(timeout))
		authSpec, authRes, _ := runAsSeat(nil, dr.BinaryPath, ds.authArgs)
		combined := strings.TrimSpace(authRes.Stdout + "\n" + authRes.Stderr)
		excerpt := TruncateExcerpt(combined, 300)
		if authRes.TimedOut {
			prog.printf("%s: auth -> TIMEOUT (%s)", ds.tool, formatTimeoutLabel(timeout))
			if excerpt == "" {
				excerpt = "command timed out after " + formatTimeoutLabel(timeout)
			}
		} else if authRes.ExitCode == 0 {
			prog.printf("%s: auth -> ok (exit=0, %s)", ds.tool, formatProgressDuration(authRes.DurationMS))
		} else {
			prog.printf("%s: auth -> exit=%d (%s)", ds.tool, authRes.ExitCode, formatProgressDuration(authRes.DurationMS))
		}
		dr.AuthProbe = &CommandProbe{
			Command:    append([]string{authSpec.Binary}, authSpec.Args...),
			ExitCode:   authRes.ExitCode,
			DurationMS: authRes.DurationMS,
			TimedOut:   authRes.TimedOut,
			Excerpt:    excerpt,
		}
		if authRes.ExitCode == 0 && !authRes.TimedOut {
			dr.Status = "ok"
		} else {
			dr.Status = "unauthenticated"
		}
		rep.DevTools = append(rep.DevTools, dr)
	}

	if outDir != "" {
		if err := WriteArtifacts(outDir, rep); err != nil {
			return rep, err
		}
	}
	if !opts.DryRun {
		prog.printf("complete (harnesses=%d, dev_tools=%d, total=%s)", len(rep.Harnesses), len(rep.DevTools), formatProgressDuration(time.Since(probeStart).Milliseconds()))
	}
	return rep, nil
}

// SeatHarnessDirs returns the per-seat 0700 isolated harness directory paths
// (<seatHome>/.curator-seat/<name> and any companion app-data directory) for
// the requested harnesses (defaulting to the registered Step-0 matrix).
func SeatHarnessDirs(seatHome string, harnesses []string) ([]string, error) {
	targets, err := resolveTargets(harnesses)
	if err != nil {
		return nil, err
	}
	root := filepath.Join(filepath.Clean(seatHome), ".curator-seat")
	dirs := []string{root}
	for _, t := range targets {
		dirs = append(dirs, filepath.Join(root, t.Name))
		if t.AppDataEnvVar != "" {
			dirs = append(dirs, filepath.Join(root, t.Name+"-app-data"))
		}
	}
	return dirs, nil
}

func ensureSeatDirsAsUser(run func(extraEnv []string, binary string, args []string) (ExecSpec, ExecResult, error), dirs ...string) ExecResult {
	var clean []string
	for _, d := range dirs {
		if t := strings.TrimSpace(d); t != "" {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return ExecResult{ExitCode: 0}
	}
	shArgs := append([]string{"-c", `for d in "$@"; do mkdir -p "$d" && chmod 0700 "$d" || exit 1; done`, "_"}, clean...)
	_, res, _ := run(nil, "/bin/sh", shArgs)
	return res
}

func resolveExplicitTargets(requested []string) ([]harnessregistry.SeatProbeTarget, error) {
	seen := map[string]bool{}
	var out []harnessregistry.SeatProbeTarget
	for _, raw := range requested {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.TrimSpace(tok)
			if name == "" {
				continue
			}
			t, ok := harnessregistry.ResolveSeatProbeTarget(name)
			if !ok {
				return nil, newSeatError("unknown_harness", ErrorKindUsage, fmt.Sprintf("seatprobe: unknown harness %q", name), nil)
			}
			if !seen[t.Name] {
				seen[t.Name] = true
				out = append(out, t)
			}
		}
	}
	return out, nil
}

func resolveTargets(requested []string) ([]harnessregistry.SeatProbeTarget, error) {
	if len(requested) == 0 {
		return harnessregistry.DefaultSeatProbeTargets(), nil
	}
	out, err := resolveExplicitTargets(requested)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return harnessregistry.DefaultSeatProbeTargets(), nil
	}
	return out, nil
}

// validateLocalTCPListenHarnesses enforces that allow_local_tcp_listen=true is
// paired with an explicitly declared harness requiring a local TCP listener
// (e.g. agy/antigravity), never falling back to DefaultSeatProbeTargets().
func validateLocalTCPListenHarnesses(requested []string) error {
	targets, err := resolveExplicitTargets(requested)
	if err != nil {
		return err
	}
	for _, t := range targets {
		if t.RequiresLocalTCPListen {
			return nil
		}
	}
	return newSeatError(
		ErrCodeLocalTCPListenRequiresHarness,
		ErrorKindUsage,
		"allow_local_tcp_listen requires an explicit eligible harness (e.g. agy) in harnesses",
		nil,
	)
}

func findOperatorBinary(binary, operatorHome string) string {
	if operatorHome != "" {
		cand := filepath.Join(operatorHome, ".local", "bin", binary)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	if p, err := exec.LookPath(binary); err == nil {
		return p
	}
	return ""
}

func isUnderDir(path, root string) bool {
	if path == "" || root == "" {
		return false
	}
	hasPrefix := func(p, r string) bool {
		cp := filepath.Clean(p)
		cr := filepath.Clean(r)
		return cp == cr || strings.HasPrefix(cp, cr+string(filepath.Separator))
	}
	if hasPrefix(path, root) {
		return true
	}
	realPath := path
	if rp, err := filepath.EvalSymlinks(path); err == nil {
		realPath = rp
	}
	realRoot := root
	if rr, err := filepath.EvalSymlinks(root); err == nil {
		realRoot = rr
	}
	return hasPrefix(realPath, realRoot)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

// WriteArtifacts persists redacted report.json and SUMMARY.md with 0600 mode
// strictly via pinned O_DIRECTORY|O_NOFOLLOW descriptors and atomic Renameat.
func WriteArtifacts(outDir string, rep ProbeReport) error {
	clean := filepath.Clean(outDir)
	if err := checkNoSymlinkAncestors(clean); err != nil {
		return err
	}
	parent := filepath.Dir(clean)
	if parent != "" && parent != clean {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
	}
	parentFD, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(parentFD)

	base := filepath.Base(clean)
	created := false
	if base != "." && base != "/" {
		if merr := unix.Mkdirat(parentFD, base, 0o700); merr == nil {
			created = true
		} else if !errors.Is(merr, syscall.EEXIST) {
			return merr
		}
	}
	var dirFD int
	if base == "." || base == "/" {
		dirFD, err = unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	} else {
		dirFD, err = unix.Openat(parentFD, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirFD)
	var st syscall.Stat_t
	if err := syscall.Fstat(dirFD, &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("seatprobe: refusing probe output dir %s owned by uid %d (want %d)", clean, st.Uid, os.Geteuid())
	}
	if created {
		if err := unix.Fchmod(dirFD, 0o700); err != nil {
			return err
		}
	}
	rawJSON, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	rawJSON = append(rawJSON, '\n')
	if err := atomicWriteFileAt(dirFD, "report.json", rawJSON, 0o600, 0, 0, false); err != nil {
		return err
	}
	summary := RenderSummaryMarkdown(rep)
	return atomicWriteFileAt(dirFD, "SUMMARY.md", []byte(summary), 0o600, 0, 0, false)
}

// RenderSummaryMarkdown formats a concise human-readable Step-0 probe matrix.
func RenderSummaryMarkdown(rep ProbeReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Curator Step-0 Seat Probe Summary\n\n")
	fmt.Fprintf(&b, "- **User:** `%s` | **Seat Home:** `%s` | **Exec Mode:** `%s` | **Dry Run:** `%v`\n", rep.User, rep.SeatHome, rep.ExecMode, rep.DryRun)
	fmt.Fprintf(&b, "- **Generated At:** `%s`\n\n", rep.GeneratedAt)

	b.WriteString("## Agent Harnesses\n\n")
	b.WriteString("| Harness | Status | Version | Credential Storage | Keychain/GUI Blocks | Auth Exit | Call Exit | Latency |\n")
	b.WriteString("|---------|--------|---------|--------------------|---------------------|-----------|-----------|---------|\n")
	for _, h := range rep.Harnesses {
		blocks := "-"
		if len(h.KeychainBlocks) > 0 {
			blocks = strings.Join(h.KeychainBlocks, ", ")
		}
		authExit := "-"
		if h.AuthProbe != nil {
			if h.AuthProbe.TimedOut {
				authExit = "TIMEOUT"
			} else {
				authExit = fmt.Sprintf("%d", h.AuthProbe.ExitCode)
			}
		}
		callExit := "-"
		if h.CallProbe != nil {
			if h.CallProbe.TimedOut {
				callExit = "TIMEOUT"
			} else {
				callExit = fmt.Sprintf("%d", h.CallProbe.ExitCode)
			}
		}
		ver := h.Version
		if ver == "" {
			ver = "-"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | %s | %s | %s | %dms |\n",
			h.Name, h.Status, ver, h.CredentialStorage, blocks, authExit, callExit, h.TotalLatencyMS)
	}

	b.WriteString("\n## Developer Tools (`git`, `gh`, `glab`)\n\n")
	b.WriteString("| Tool | Status | Version | Auth/Config Exit |\n")
	b.WriteString("|------|--------|---------|------------------|\n")
	for _, d := range rep.DevTools {
		ver := d.Version
		if ver == "" {
			ver = "-"
		}
		exitStr := "-"
		if d.AuthProbe != nil {
			if d.AuthProbe.TimedOut {
				exitStr = "TIMEOUT"
			} else {
				exitStr = fmt.Sprintf("%d", d.AuthProbe.ExitCode)
			}
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n", d.Tool, d.Status, ver, exitStr)
	}

	var pathNotes []string
	var harnessNotes []string
	for _, h := range rep.Harnesses {
		if h.Note == "" {
			continue
		}
		if h.Status == StatusInaccessibleOpBinary {
			pathNotes = append(pathNotes, fmt.Sprintf("- `%s`: %s", h.Name, h.Note))
		} else {
			harnessNotes = append(harnessNotes, fmt.Sprintf("- `%s`: %s", h.Name, h.Note))
		}
	}
	for _, d := range rep.DevTools {
		if d.Status == StatusInaccessibleOpBinary && d.Note != "" {
			pathNotes = append(pathNotes, fmt.Sprintf("- `%s`: %s", d.Tool, d.Note))
		}
	}
	if len(pathNotes) > 0 {
		b.WriteString("\n## PATH Accessibility Notes\n\n")
		b.WriteString("Shared CLI binaries MUST live in `/opt/curator/bin`, `/opt/homebrew/bin`, or `/usr/local/bin` (NOT the operator's `0700` `~/.local/bin`). Stage them in one command with `sudo curator-seat sync-bins --apply`:\n\n")
		for _, note := range pathNotes {
			b.WriteString(note + "\n")
		}
	}
	if len(harnessNotes) > 0 {
		b.WriteString("\n## Harness Notes\n\n")
		for _, note := range harnessNotes {
			b.WriteString(note + "\n")
		}
	}
	return b.String()
}
