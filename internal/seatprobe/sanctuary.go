package seatprobe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/providers"
	"github.com/relux-works/curator-rs/internal/seatfirewall"
)

// SanctuaryStartOptions configures launching a zero-root per-seat Sanctuary
// daemon running as the unprivileged seat UID (Gate 2) exposing ONLY its 0660
// group-scoped host.sock in /opt/curator/run/<execution>/host.sock (Gate 3).
type SanctuaryStartOptions struct {
	User                  string
	Seat                  string
	ConfigPath            string
	SeatHome              string
	SanctuaryHome         string
	Execution             string
	Harness               string
	Command               string
	RunDir                string
	Socket                string
	SocketGroup           string
	SocketMode            string
	Supervisor            string
	SupervisorSocket      string
	Fresh                 bool
	InteractiveSudo       bool
	DryRun                bool
	Timeout               time.Duration
	Progress              io.Writer
	PrewarmSudo           func(ctx context.Context) error
	Runner                Runner
	LookupUser            func(string) UserAccount
	SandboxDir            string
	RegistryDir           string
	ResolveSandboxProfile func(seat string, seatUID uint32, sandboxDir string) (string, []string, error)
}

// SanctuaryStartResult captures the planned or live seat Sanctuary launch.
type SanctuaryStartResult struct {
	DryRun        bool              `json:"dry_run"`
	OK            bool              `json:"ok"`
	User          string            `json:"user"`
	SeatHome      string            `json:"seat_home"`
	Execution     string            `json:"execution"`
	SanctuaryHome string            `json:"sanctuary_home"`
	Socket        string            `json:"socket"`
	SocketGroup   string            `json:"socket_group"`
	SocketMode    string            `json:"socket_mode"`
	Command       string            `json:"command"`
	LaunchArgv    []string          `json:"launch_argv"`
	IsolatedEnv   map[string]string `json:"isolated_env"`
	HostPID       int               `json:"host_pid,omitempty"`
	Detail        string            `json:"detail,omitempty"`
	Error         string            `json:"error,omitempty"`
}

// ResolveSeatSanctuarySocket computes the canonical cross-UID host.sock path
// (/opt/curator/run/<execution>/host.sock) and execution ID for a seat.
func ResolveSeatSanctuarySocket(seat, user, execution, runDir, explicitSocket string) (string, string) {
	execID := strings.TrimSpace(execution)
	if execID == "" {
		if s := strings.TrimSpace(seat); s != "" {
			execID = s
		} else if u := strings.TrimSpace(user); u != "" {
			execID = strings.TrimPrefix(u, DefaultUserPrefix)
			if execID == "" {
				execID = u
			}
		}
	}
	if sock := strings.TrimSpace(explicitSocket); sock != "" {
		return execID, filepath.Clean(sock)
	}
	rdir := strings.TrimSpace(runDir)
	if rdir == "" {
		rdir = DefaultRunDir
	}
	if execID == "" {
		return "", ""
	}
	return execID, filepath.Join(filepath.Clean(rdir), execID, "host.sock")
}

// SanctuaryStart starts (or dry-runs) a detached per-seat curator-host
// session under opts.User with strictly private 0700 state inside SeatHome and
// a 0660 group-scoped host.sock under /opt/curator/run/<execution>/host.sock.
func SanctuaryStart(ctx context.Context, opts SanctuaryStartOptions) (SanctuaryStartResult, error) {
	normSeat, normUser, normHome := NormalizeSeatIdentity(opts.Seat, opts.User, opts.SeatHome, "")
	if err := ValidateUserName(normUser); err != nil {
		return SanctuaryStartResult{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Validate ALL effective Unix socket paths (<= 100B, P1-04 / HW-SEAT2-003)
	// BEFORE account lookup or sandbox admission so invalid overrides always fail
	// closed with typed unix_socket_path_too_long (exit 2).
	execID, socketPath := ResolveSeatSanctuarySocket(normSeat, normUser, opts.Execution, opts.RunDir, opts.Socket)
	if execID == "" || socketPath == "" {
		return SanctuaryStartResult{}, errors.New("seatprobe: unable to resolve execution ID or socket path")
	}
	if err := ValidateUnixSocketPathLength("runtime.socket", socketPath); err != nil {
		return SanctuaryStartResult{}, err
	}
	if supSock := strings.TrimSpace(opts.SupervisorSocket); supSock != "" {
		if err := ValidateUnixSocketPathLength("supervisor_socket", supSock); err != nil {
			return SanctuaryStartResult{}, err
		}
	}
	sockGroup := strings.TrimSpace(opts.SocketGroup)
	if sockGroup == "" {
		sockGroup = DefaultIPCGroup
	}
	if err := ValidateGroupName(sockGroup); err != nil {
		return SanctuaryStartResult{}, err
	}
	sockMode := strings.TrimSpace(opts.SocketMode)
	if sockMode == "" {
		sockMode = "0660"
	}
	if sockMode != "0600" && sockMode != "0660" {
		return SanctuaryStartResult{}, fmt.Errorf("seatprobe: invalid --socket-mode %q (want 0600 or 0660)", sockMode)
	}
	sanctuaryHome := strings.TrimSpace(opts.SanctuaryHome)
	if sanctuaryHome == "" {
		sanctuaryHome = filepath.Join(normHome, ".curator", "host")
	} else {
		sanctuaryHome = filepath.Clean(sanctuaryHome)
	}
	if err := ValidateUnixSocketPathLength("runner.sock", filepath.Join(sanctuaryHome, "sessions", execID, "runner.sock")); err != nil {
		return SanctuaryStartResult{}, err
	}

	lookupUser := opts.LookupUser
	if lookupUser == nil {
		lookupUser = defaultLookupUser
	}
	var acct UserAccount
	if !opts.DryRun {
		acct = lookupUser(normUser)
		if !acct.Exists {
			return SanctuaryStartResult{}, seatUserNotFoundError(normUser, opts.ConfigPath)
		}
		if acct.UID < MinSeatUID {
			return SanctuaryStartResult{}, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", normUser, acct.UID, MinSeatUID)
		}
		if strings.TrimSpace(opts.SeatHome) == "" && acct.HomeDir != "" {
			normHome = filepath.Clean(acct.HomeDir)
			if strings.TrimSpace(opts.SanctuaryHome) == "" {
				sanctuaryHome = filepath.Join(normHome, ".curator", "host")
				if err := ValidateUnixSocketPathLength("runner.sock", filepath.Join(sanctuaryHome, "sessions", execID, "runner.sock")); err != nil {
					return SanctuaryStartResult{}, err
				}
			}
		}
	}

	var sandboxProfile string
	var proxyEnv []string
	var adm *SeatSandboxAdmission
	if runtime.GOOS == "darwin" {
		if opts.DryRun {
			p, perr := seatfirewall.SandboxProfilePath(fallback(opts.SandboxDir, DefaultSandboxDir), normSeat)
			if perr != nil {
				return SanctuaryStartResult{}, perr
			}
			sandboxProfile = p
		} else if opts.ResolveSandboxProfile != nil {
			p, penv, perr := opts.ResolveSandboxProfile(normSeat, uint32(acct.UID), opts.SandboxDir)
			if perr != nil {
				return SanctuaryStartResult{}, perr
			}
			sandboxProfile = p
			proxyEnv = penv
		} else {
			var perr error
			adm, perr = AcquireSeatSandboxLaunch(normSeat, uint32(acct.UID), opts.SandboxDir, opts.RegistryDir)
			if perr != nil {
				return SanctuaryStartResult{}, perr
			}
			defer adm.Close()
			sandboxProfile = adm.ProfilePath
			proxyEnv = adm.ProxyEnv
		}
	}

	// Build isolated per-seat harness environment dynamically from harnessregistry.
	isoEnv := map[string]string{
		"HOME": normHome,
	}
	var extraEnv []string
	type tokenLoader struct {
		path   string
		envVar string
	}
	var tokenLoaders []tokenLoader
	for _, t := range harnessregistry.DefaultSeatProbeTargets() {
		hHome := filepath.Join(normHome, ".curator-seat", t.Name)
		if t.HomeEnvVar != "" {
			isoEnv[t.HomeEnvVar] = hHome
			extraEnv = append(extraEnv, t.HomeEnvVar+"="+hHome)
		}
		if t.AppDataEnvVar != "" {
			appDir := filepath.Join(normHome, ".curator-seat", t.Name+"-app-data")
			isoEnv[t.AppDataEnvVar] = appDir
			extraEnv = append(extraEnv, t.AppDataEnvVar+"="+appDir)
		}
		for k, v := range t.ExtraEnv {
			isoEnv[k] = v
			extraEnv = append(extraEnv, k+"="+v)
		}
		if t.AuthSync.SeatTokenRelPath != "" && t.AuthSync.TokenEnvVar != "" {
			tokPath := filepath.Join(hHome, filepath.FromSlash(t.AuthSync.SeatTokenRelPath))
			tokenLoaders = append(tokenLoaders, tokenLoader{path: tokPath, envVar: t.AuthSync.TokenEnvVar})
			isoEnv[t.AuthSync.TokenEnvVar] = "<file-if-present:" + tokPath + ">"
		}
	}
	sort.Strings(extraEnv)

	interactiveCmd := strings.TrimSpace(opts.Command)
	if interactiveCmd == "" {
		if strings.TrimSpace(opts.Harness) != "" {
			t, ok := harnessregistry.ResolveSeatProbeTarget(opts.Harness)
			if !ok {
				return SanctuaryStartResult{}, fmt.Errorf("seatprobe: unknown harness %q", opts.Harness)
			}
			hHome := filepath.Join(normHome, ".curator-seat", t.Name)
			if t.HomeFlag != "" {
				interactiveCmd = fmt.Sprintf("%s %s %s", t.Binary, t.HomeFlag, hHome)
			} else {
				interactiveCmd = t.Binary
			}
		} else {
			interactiveCmd = "/bin/zsh"
		}
	}

	sessionHostName := "curator-host"
	resolver := providers.DefaultResolver()
	if resolver.LoadErr != nil {
		return SanctuaryStartResult{}, fmt.Errorf("seatprobe: %w", resolver.LoadErr)
	}
	if resolved, rerr := resolver.Resolve(config.ProviderRoleSessionHost); rerr == nil && resolved.Executable != "" {
		sessionHostName = filepath.Base(resolved.Executable)
	} else if rerr != nil {
		var pe *providers.Error
		if errors.As(rerr, &pe) && (pe.Code == "config_invalid" || pe.Code == "provider_disabled" || pe.Code == "invalid_provider_executable") {
			return SanctuaryStartResult{}, fmt.Errorf("seatprobe: %w", rerr)
		}
		if envExe := strings.TrimSpace(os.Getenv("CURATOR_SESSION_HOST")); envExe != "" {
			if err := config.ValidateProviderExecutable(envExe); err != nil {
				return SanctuaryStartResult{}, fmt.Errorf("seatprobe: invalid_provider_executable (session_host): %w", err)
			}
			sessionHostName = filepath.Base(envExe)
		} else if resolver.Config != nil {
			if pc, ok := resolver.Config.Providers[config.ProviderRoleSessionHost]; ok && pc.Executable != "" {
				sessionHostName = filepath.Base(pc.Executable)
			}
		}
	}
	sanctuaryBin := filepath.Join(SharedBinDir, sessionHostName)

	runner := opts.Runner
	usingOSRunner := false
	if runner == nil {
		runner = OSRunner{}
		usingOSRunner = true
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	prog := newProgressLogger(opts.Progress, "sanctuary")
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
			if err := prewarm(ctx); err != nil {
				return SanctuaryStartResult{}, err
			}
			prog.printf("sudo -v -> ok")
			childInteractiveSudo = false
		}
	}

	runAsSeat := func(env []string, binary string, args []string) (ExecSpec, ExecResult, error) {
		execBin, execArgs := binary, args
		if sandboxProfile != "" {
			wrapped := make([]string, 0, len(args)+3)
			wrapped = append(wrapped, "-f", sandboxProfile, binary)
			wrapped = append(wrapped, args...)
			execBin = sandboxExecBinary
			execArgs = wrapped
		}
		mergedEnv := append(append([]string(nil), env...), proxyEnv...)
		spec, serr := BuildUserExecSpec(ExecModeSudo, normUser, "", normHome, mergedEnv, execBin, execArgs, childInteractiveSudo)
		if serr != nil {
			return ExecSpec{}, ExecResult{}, serr
		}
		if opts.DryRun {
			return spec, ExecResult{}, nil
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, spec)
		cancel()
		return spec, res, nil
	}

	if !opts.DryRun {
		// Resolve configured session_host binary in seat PATH.
		_, whichRes, werr := runAsSeat(extraEnv, "/bin/sh", []string{"-c", `command -v "$1"`, "_", sessionHostName})
		if werr != nil {
			return SanctuaryStartResult{}, werr
		}
		if whichRes.ExitCode != 0 || strings.TrimSpace(whichRes.Stdout) == "" {
			return SanctuaryStartResult{}, fmt.Errorf("seatprobe: %s not found in seat PATH for %s; run: sudo curator-seat sync-bins --apply", sessionHostName, normUser)
		}
		sanctuaryBin = strings.TrimSpace(whichRes.Stdout)

		// Ensure private 0700 sanctuary home exists inside seat home.
		if dirRes := ensureSeatDirsAsUser(runAsSeat, filepath.Dir(sanctuaryHome), sanctuaryHome); dirRes.ExitCode != 0 {
			return SanctuaryStartResult{}, fmt.Errorf("seatprobe: failed creating 0700 sanctuary home %s: %s", sanctuaryHome, TruncateExcerpt(dirRes.Stderr+dirRes.Stdout, 240))
		}
	}

	startArgs := []string{
		"start",
		"--execution", execID,
		"--home", sanctuaryHome,
		"--socket", socketPath,
		"--socket-group", sockGroup,
		"--socket-mode", sockMode,
		"--mode", "interactive",
		"--interactive-backend", "native",
		"--workspace", normHome,
		"--cmd", interactiveCmd,
		"--detach",
	}
	if opts.Fresh {
		startArgs = append(startArgs, "--fresh")
	}
	if sup := strings.TrimSpace(opts.Supervisor); sup != "" {
		startArgs = append(startArgs, "--supervisor", sup)
	}
	if supSock := strings.TrimSpace(opts.SupervisorSocket); supSock != "" {
		startArgs = append(startArgs, "--supervisor-socket", supSock)
	}

	// Build seat-side launcher: if any seat token files exist, export them
	// inside the seat shell without ever exposing secret bytes in argv.
	var launchBinary string
	var launchArgs []string
	if len(tokenLoaders) > 0 {
		var loadSnippets []string
		var posArgs []string
		for _, tl := range tokenLoaders {
			loadSnippets = append(loadSnippets, `if [ -s "$1" ]; then tok="$(tr -d '\r\n' < "$1")"; export "$2=$tok"; fi; shift 2`)
			posArgs = append(posArgs, tl.path, tl.envVar)
		}
		script := strings.Join(loadSnippets, "; ") + `; exec "$@"`
		launchBinary = "/bin/sh"
		launchArgs = append([]string{"-c", script, "_"}, posArgs...)
		launchArgs = append(launchArgs, sanctuaryBin)
		launchArgs = append(launchArgs, startArgs...)
	} else {
		launchBinary = sanctuaryBin
		launchArgs = startArgs
	}

	if sandboxProfile != "" {
		wrapped := make([]string, 0, len(launchArgs)+3)
		wrapped = append(wrapped, "-f", sandboxProfile, launchBinary)
		wrapped = append(wrapped, launchArgs...)
		launchBinary = sandboxExecBinary
		launchArgs = wrapped
	}

	mergedLaunchEnv := append(append([]string(nil), extraEnv...), proxyEnv...)
	spec, err := BuildUserExecSpec(ExecModeSudo, normUser, "", normHome, mergedLaunchEnv, launchBinary, launchArgs, childInteractiveSudo)
	if err != nil {
		return SanctuaryStartResult{}, err
	}

	res := SanctuaryStartResult{
		DryRun:        opts.DryRun,
		OK:            true,
		User:          normUser,
		SeatHome:      normHome,
		Execution:     execID,
		SanctuaryHome: sanctuaryHome,
		Socket:        socketPath,
		SocketGroup:   sockGroup,
		SocketMode:    sockMode,
		Command:       interactiveCmd,
		LaunchArgv:    append([]string{spec.Binary}, spec.Args...),
		IsolatedEnv:   isoEnv,
	}
	if opts.DryRun {
		res.Detail = "planned zero-root per-seat curator-host daemon"
		return res, nil
	}

	prog.printf("starting seat daemon (user=%s execution=%s socket=%s)...", normUser, execID, socketPath)
	if adm != nil {
		spec.OnStart = func(pid int) (func(), error) {
			return adm.RegisterPID(ctx, pid)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	execRes := runner.Run(cctx, spec)
	cancel()
	rollbackDetached := func(cleanupReg func()) error {
		if cleanupReg != nil {
			cleanupReg()
		}
		// Use a bounded cancellation-independent context so rollback still runs
		// when the launch context timed out or was cancelled.
		rctx, rcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer rcancel()
		execBin, execArgs := sanctuaryBin, []string{"stop", "--socket", socketPath}
		if sandboxProfile != "" {
			wrapped := make([]string, 0, len(execArgs)+3)
			wrapped = append(wrapped, "-f", sandboxProfile, sanctuaryBin)
			wrapped = append(wrapped, execArgs...)
			execBin = sandboxExecBinary
			execArgs = wrapped
		}
		mergedStopEnv := append(append([]string(nil), extraEnv...), proxyEnv...)
		var stopErr error
		if stopSpec, serr := BuildUserExecSpec(ExecModeSudo, normUser, "", normHome, mergedStopEnv, execBin, execArgs, childInteractiveSudo); serr != nil {
			stopErr = serr
		} else if stopRes := runner.Run(rctx, stopSpec); stopRes.ExitCode != 0 {
			stopErr = fmt.Errorf("stop exited %d: %s", stopRes.ExitCode, TruncateExcerpt(stopRes.Stderr+stopRes.Stdout, 160))
		}
		// Only terminate a process after authenticating its socket peer PID and seat UID.
		if adm != nil && adm.euid == 0 && adm.seatUID != 0 {
			if peerPID, perr := socketPeerIdentity(rctx, socketPath, adm.seatUID); perr == nil && peerPID > 0 {
				if id, ierr := queryProcessIdentity(peerPID); ierr == nil && pidMatchesUID(id, adm.seatUID) {
					adm.KillSeatDescendants(peerPID)
				}
				if stillPID, stillErr := socketPeerIdentity(rctx, socketPath, adm.seatUID); stillErr == nil && stillPID > 0 {
					return fmt.Errorf("rollback failed: daemon pid %d still listening on %s", stillPID, socketPath)
				}
			}
		}
		return stopErr
	}
	if execRes.ExitCode != 0 {
		rbErr := rollbackDetached(nil)
		res.OK = false
		res.Error = fmt.Sprintf("sanctuary start failed (exit=%d): %s", execRes.ExitCode, TruncateExcerpt(execRes.Stderr+execRes.Stdout, 300))
		if rbErr != nil {
			res.Error += fmt.Sprintf(" (rollback: %v)", rbErr)
		}
		prog.printf("start -> failed (%s)", res.Error)
		return res, errors.New(res.Error)
	}
	var parsed struct {
		Code    string `json:"code"`
		HostPID int    `json:"host_pid"`
	}
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(execRes.Stdout)), &parsed); jerr != nil {
		rbErr := rollbackDetached(nil)
		res.OK = false
		res.Error = fmt.Sprintf("decoding sanctuary start output: %v", jerr)
		if rbErr != nil {
			res.Error += fmt.Sprintf(" (rollback: %v)", rbErr)
		}
		return res, errors.New(res.Error)
	}
	if parsed.HostPID <= 0 {
		rbErr := rollbackDetached(nil)
		res.OK = false
		res.Error = fmt.Sprintf("sanctuary start output missing positive host_pid (got %d)", parsed.HostPID)
		if rbErr != nil {
			res.Error += fmt.Sprintf(" (rollback: %v)", rbErr)
		}
		return res, errors.New(res.Error)
	}
	res.HostPID = parsed.HostPID
	if adm != nil {
		verifiedID, werr := adm.WaitUntilLiveSandboxed(ctx, socketPath, parsed.HostPID, 5*time.Second)
		if werr != nil {
			rbErr := rollbackDetached(nil)
			res.OK = false
			res.Error = fmt.Sprintf("sanctuary daemon pid %d failed Seatbelt confinement verification: %v", parsed.HostPID, werr)
			if rbErr != nil {
				res.Error += fmt.Sprintf(" (rollback: %v)", rbErr)
			}
			return res, errors.New(res.Error)
		}
		cleanupReg, rerr := adm.RegisterDetachedPID(ctx, parsed.HostPID, verifiedID)
		if rerr != nil {
			rbErr := rollbackDetached(cleanupReg)
			res.OK = false
			res.Error = fmt.Sprintf("registering sanctuary daemon pid %d: %v", parsed.HostPID, rerr)
			if rbErr != nil {
				res.Error += fmt.Sprintf(" (rollback: %v)", rbErr)
			}
			return res, errors.New(res.Error)
		}
	}
	res.Detail = fmt.Sprintf("running detached under %s (host_pid=%d)", normUser, res.HostPID)
	prog.printf("start -> ok (host_pid=%d, socket=%s)", res.HostPID, socketPath)
	return res, nil
}

// FindOperatorSanctuaryBinary locates the configured session_host provider
// (default curator-host; override via CURATOR_SESSION_HOST or
// config.json providers.session_host) for operator-side cross-UID invocations.
func FindOperatorSanctuaryBinary() (string, error) {
	// 1. Honor explicit provider configuration/disablement (CURATOR_SESSION_HOST or config.json providers.session_host).
	r := providers.DefaultResolver()
	if r.LoadErr != nil {
		return "", fmt.Errorf("seatprobe: %w", r.LoadErr)
	}
	if r.Config != nil {
		if pc, configured := r.Config.Providers[config.ProviderRoleSessionHost]; configured && !pc.IsEnabled() {
			return "", errors.New("seatprobe: provider_disabled (session_host): provider is disabled in machine configuration")
		}
	}
	if strings.TrimSpace(os.Getenv("CURATOR_SESSION_HOST")) != "" || (r.Config != nil && r.Config.Providers[config.ProviderRoleSessionHost].Executable != "") {
		resolved, err := r.Resolve(config.ProviderRoleSessionHost)
		if err != nil {
			return "", fmt.Errorf("seatprobe: %w", err)
		}
		return resolved.Executable, nil
	}
	// 2. Default lookup: /opt/curator/bin -> providers.Resolver (PATH -> ~/.local/bin).
	cand := filepath.Join(SharedBinDir, "curator-host")
	if info, err := os.Stat(cand); err == nil && !info.IsDir() {
		return cand, nil
	}
	if resolved, err := r.Resolve(config.ProviderRoleSessionHost); err == nil {
		return resolved.Executable, nil
	} else {
		var pe *providers.Error
		if errors.As(err, &pe) && pe.Code != "provider_not_found" {
			return "", fmt.Errorf("seatprobe: %w", err)
		}
	}
	return "", errors.New("seatprobe: session_host binary (curator-host) not found in /opt/curator/bin, PATH, or ~/.local/bin")
}

// SanctuaryControl runs an operator-side cross-UID control command ("status" or
// "stop") directly against socketPath over the shared 0660 IPC socket.
func SanctuaryControl(ctx context.Context, op, socketPath string, runner Runner, timeout time.Duration) (ExecResult, error) {
	if op != "status" && op != "stop" {
		return ExecResult{}, fmt.Errorf("seatprobe: unsupported sanctuary control op %q", op)
	}
	if strings.TrimSpace(socketPath) == "" {
		return ExecResult{}, errors.New("seatprobe: sanctuary socket path is required")
	}
	bin, err := FindOperatorSanctuaryBinary()
	if err != nil {
		return ExecResult{}, err
	}
	if runner == nil {
		runner = OSRunner{}
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	res := runner.Run(cctx, ExecSpec{
		Binary: bin,
		Args:   []string{op, "--socket", socketPath},
	})
	if res.ExitCode != 0 {
		return res, fmt.Errorf("seatprobe: curator-host %s --socket %s failed (exit=%d): %s", op, socketPath, res.ExitCode, TruncateExcerpt(res.Stderr+res.Stdout, 240))
	}
	return res, nil
}

// SanctuaryAttach interactively attaches the operator terminal to a running
// seat Sanctuary PTY session across UIDs over socketPath.
func SanctuaryAttach(ctx context.Context, socketPath string, stdin io.Reader, stdout, stderr io.Writer, execFn InteractiveExecFunc) (int, error) {
	if strings.TrimSpace(socketPath) == "" {
		return 2, errors.New("seatprobe: sanctuary socket path is required")
	}
	bin, err := FindOperatorSanctuaryBinary()
	if err != nil {
		return 1, err
	}
	if execFn == nil {
		execFn = defaultInteractiveExec
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	return execFn(ctx, ExecSpec{
		Binary: bin,
		Args:   []string{"attach", "--socket", socketPath},
	}, stdin, stdout, stderr)
}

// RenderSanctuaryStartResult formats SanctuaryStartResult cleanly for operators.
func RenderSanctuaryStartResult(r SanctuaryStartResult) string {
	var b strings.Builder
	mode := "STARTED"
	if r.DryRun {
		mode = "DRY-RUN"
	} else if !r.OK {
		mode = "FAILED"
	}
	fmt.Fprintf(&b, "Curator Seat Host (%s): user=%s execution=%s\n", mode, r.User, r.Execution)
	fmt.Fprintf(&b, "  Seat Home (0700):      %s\n", r.SeatHome)
	fmt.Fprintf(&b, "  Sanctuary Home (0700): %s\n", r.SanctuaryHome)
	fmt.Fprintf(&b, "  Shared Socket (%s):  %s (group=%s)\n", r.SocketMode, r.Socket, r.SocketGroup)
	fmt.Fprintf(&b, "  Command:               %s\n", r.Command)
	if r.HostPID > 0 {
		fmt.Fprintf(&b, "  Host PID:              %d\n", r.HostPID)
	}
	if r.DryRun {
		fmt.Fprintf(&b, "  Launch Argv:           %s\n", strings.Join(r.LaunchArgv, " "))
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", r.Error)
	}
	return b.String()
}
