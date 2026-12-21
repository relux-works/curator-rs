package seatprobe

import (
	"context"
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

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatfirewall"
)

// InteractiveExecFunc executes an interactive subprocess with caller-provided
// stdin/stdout/stderr attached and returns the child's exit code.
type InteractiveExecFunc func(ctx context.Context, spec ExecSpec, stdin io.Reader, stdout, stderr io.Writer) (int, error)

// LoginOptions configures interactive harness authentication under a seat UID.
type LoginOptions struct {
	Seat                  string
	User                  string
	ConfigPath            string
	SeatHome              string
	OperatorHome          string
	Harness               string
	ExecMode              string
	InteractiveSudo       bool
	DryRun                bool
	Term                  string
	PrepTimeout           time.Duration
	Runner                Runner
	ExecInteractive       InteractiveExecFunc
	LookupUser            func(string) UserAccount
	LookupUID             func(string) (string, error)
	OperatorLookPath      func(binary string) string
	Stdin                 io.Reader
	Stdout                io.Writer
	Stderr                io.Writer
	SandboxDir            string
	RegistryDir           string
	ResolveSandboxProfile func(seat string, seatUID uint32, sandboxDir string) (string, []string, error)
}

// LoginPlan describes the exact isolated command prepared by `curator-seat login`.
type LoginPlan struct {
	DryRun       bool              `json:"dry_run"`
	User         string            `json:"user"`
	SeatHome     string            `json:"seat_home"`
	ExecMode     string            `json:"exec_mode"`
	Harness      string            `json:"harness"`
	EnvID        string            `json:"env_id"`
	BinaryPath   string            `json:"binary_path"`
	IsolatedHome string            `json:"isolated_home"`
	AppDataDir   string            `json:"app_data_dir,omitempty"`
	IsolatedEnv  map[string]string `json:"isolated_env"`
	Command      []string          `json:"command"`
}

// RunLogin prepares per-seat 0700 isolated harness directories and executes
// the harness's interactive login command as opts.User with stdin/stdout/stderr
// attached (or returns the planned command without executing when DryRun=true).
func RunLogin(ctx context.Context, opts LoginOptions) (LoginPlan, int, error) {
	if err := ValidateUserName(opts.User); err != nil {
		return LoginPlan{}, 2, err
	}
	if strings.TrimSpace(opts.Harness) == "" {
		return LoginPlan{}, 2, errors.New("seatprobe: --harness is required for login")
	}
	target, ok := harnessregistry.ResolveSeatProbeTarget(opts.Harness)
	if !ok {
		return LoginPlan{}, 2, fmt.Errorf("seatprobe: unknown harness %q", opts.Harness)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	mode := strings.ToLower(strings.TrimSpace(opts.ExecMode))
	if mode == "" {
		mode = ExecModeSudo
	}
	if mode != ExecModeSudo && mode != ExecModeAsUser {
		return LoginPlan{}, 2, fmt.Errorf("seatprobe: unsupported --exec-mode %q (want %s or %s)", mode, ExecModeSudo, ExecModeAsUser)
	}

	lookupUser := opts.LookupUser
	if lookupUser == nil {
		lookupUser = defaultLookupUser
	}
	var seatAcct UserAccount
	if !opts.DryRun {
		seatAcct = lookupUser(opts.User)
		if !seatAcct.Exists {
			return LoginPlan{}, 1, seatUserNotFoundError(opts.User, opts.ConfigPath)
		}
		if seatAcct.UID < MinSeatUID {
			return LoginPlan{}, 2, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", opts.User, seatAcct.UID, MinSeatUID)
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
				return LoginPlan{}, 1, fmt.Errorf("seatprobe: resolving uid for %q: %w", opts.User, uerr)
			}
			seatUID = uid
		}
	}

	termVal := strings.TrimSpace(opts.Term)
	if termVal == "" {
		termVal = strings.TrimSpace(os.Getenv("TERM"))
	}
	if termVal == "" {
		termVal = "xterm-256color"
	}

	isoHome := filepath.Join(seatHome, ".curator-seat", target.Name)
	isoEnv := map[string]string{
		"HOME": seatHome,
		"TERM": termVal,
	}
	extraEnv := []string{"TERM=" + termVal}
	if target.HomeEnvVar != "" {
		isoEnv[target.HomeEnvVar] = isoHome
		extraEnv = append(extraEnv, target.HomeEnvVar+"="+isoHome)
	}
	appDataDir := ""
	if target.AppDataEnvVar != "" {
		appDataDir = filepath.Join(seatHome, ".curator-seat", target.Name+"-app-data")
		isoEnv[target.AppDataEnvVar] = appDataDir
		extraEnv = append(extraEnv, target.AppDataEnvVar+"="+appDataDir)
	}
	for k, v := range target.ExtraEnv {
		isoEnv[k] = v
		extraEnv = append(extraEnv, k+"="+v)
	}
	sort.Strings(extraEnv)

	loginArgs := []string{}
	if target.HomeFlag != "" {
		loginArgs = append(loginArgs, target.HomeFlag, isoHome)
	}
	loginArgs = append(loginArgs, target.LoginArgs...)

	var sandboxProfile string
	var proxyEnv []string
	var admission *SeatSandboxAdmission
	if runtime.GOOS == "darwin" {
		normSeat, _, _ := NormalizeSeatIdentity(opts.Seat, opts.User, seatHome, "")
		if opts.DryRun {
			p, perr := seatfirewall.SandboxProfilePath(fallback(opts.SandboxDir, DefaultSandboxDir), normSeat)
			if perr != nil {
				return LoginPlan{}, 2, perr
			}
			sandboxProfile = p
		} else if opts.ResolveSandboxProfile != nil {
			p, penv, perr := opts.ResolveSandboxProfile(normSeat, uint32(seatAcct.UID), opts.SandboxDir)
			if perr != nil {
				return LoginPlan{}, 1, perr
			}
			sandboxProfile = p
			proxyEnv = penv
		} else {
			adm, perr := AcquireSeatSandboxLaunch(normSeat, uint32(seatAcct.UID), opts.SandboxDir, opts.RegistryDir)
			if perr != nil {
				return LoginPlan{}, 1, perr
			}
			admission = adm
			defer admission.Close()
			sandboxProfile = adm.ProfilePath
			proxyEnv = adm.ProxyEnv
		}
	}

	binName := target.Binary
	if !opts.DryRun {
		runner := opts.Runner
		if runner == nil {
			runner = OSRunner{}
		}
		prepTimeout := opts.PrepTimeout
		if prepTimeout <= 0 {
			prepTimeout = 15 * time.Second
		}
		runPrep := func(env []string, binary string, args []string) (ExecSpec, ExecResult, error) {
			execBin, execArgs := binary, args
			if sandboxProfile != "" {
				wrapped := make([]string, 0, len(args)+3)
				wrapped = append(wrapped, "-f", sandboxProfile, binary)
				wrapped = append(wrapped, args...)
				execBin = sandboxExecBinary
				execArgs = wrapped
			}
			mergedEnv := append(append([]string(nil), env...), proxyEnv...)
			spec, serr := BuildUserExecSpec(mode, opts.User, seatUID, seatHome, mergedEnv, execBin, execArgs, opts.InteractiveSudo)
			if serr != nil {
				return ExecSpec{}, ExecResult{}, serr
			}
			if admission != nil {
				spec.OnStart = func(pid int) (func(), error) {
					return admission.RegisterPID(ctx, pid)
				}
			}
			pctx, cancel := context.WithTimeout(ctx, prepTimeout)
			res := runner.Run(pctx, spec)
			cancel()
			return spec, res, nil
		}

		// 1. Resolve binary inside seat PATH before entering interactive TUI.
		_, whichRes, werr := runPrep(extraEnv, "/bin/sh", []string{"-c", `command -v "$1"`, "_", target.Binary})
		if werr != nil {
			return LoginPlan{}, 1, werr
		}
		if whichRes.ExitCode != 0 || strings.TrimSpace(whichRes.Stdout) == "" {
			if opBin := opLookPath(target.Binary); isUnderDir(opBin, operatorHome) {
				return LoginPlan{}, 1, fmt.Errorf("seatprobe: binary %q is in operator's 0700 home (%s) and inaccessible to %s; run: sudo curator-seat sync-bins --apply", target.Binary, opBin, opts.User)
			}
			return LoginPlan{}, 1, fmt.Errorf("seatprobe: binary %q not found in seat PATH for %s", target.Binary, opts.User)
		}
		binName = strings.TrimSpace(whichRes.Stdout)

		// 2. Ensure 0700 per-seat isolated harness directories exist as the seat user.
		dirsToEnsure := []string{filepath.Dir(isoHome), isoHome}
		if appDataDir != "" {
			dirsToEnsure = append(dirsToEnsure, appDataDir)
		}
		if dirRes := ensureSeatDirsAsUser(runPrep, dirsToEnsure...); dirRes.ExitCode != 0 {
			return LoginPlan{}, 1, fmt.Errorf("seatprobe: failed to pre-create 0700 harness dirs for %s (exit=%d): %s", opts.User, dirRes.ExitCode, TruncateExcerpt(dirRes.Stderr+dirRes.Stdout, 240))
		}
	}

	launchBin, launchArgs := binName, loginArgs
	if sandboxProfile != "" {
		wrapped := make([]string, 0, len(launchArgs)+3)
		wrapped = append(wrapped, "-f", sandboxProfile, launchBin)
		wrapped = append(wrapped, launchArgs...)
		launchBin = sandboxExecBinary
		launchArgs = wrapped
	}

	mergedEnv := append(append([]string(nil), extraEnv...), proxyEnv...)
	spec, err := BuildUserExecSpec(mode, opts.User, seatUID, seatHome, mergedEnv, launchBin, launchArgs, opts.InteractiveSudo)
	if err != nil {
		return LoginPlan{}, 2, err
	}
	plan := LoginPlan{
		DryRun:       opts.DryRun,
		User:         opts.User,
		SeatHome:     seatHome,
		ExecMode:     mode,
		Harness:      target.Name,
		EnvID:        target.EnvID,
		BinaryPath:   binName,
		IsolatedHome: isoHome,
		AppDataDir:   appDataDir,
		IsolatedEnv:  isoEnv,
		Command:      append([]string{spec.Binary}, spec.Args...),
	}
	if opts.DryRun {
		return plan, 0, nil
	}

	execFn := opts.ExecInteractive
	if execFn == nil {
		execFn = func(ictx context.Context, ispec ExecSpec, in io.Reader, out, errW io.Writer) (int, error) {
			return runInteractiveWithAdmission(ictx, ispec, in, out, errW, admission)
		}
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	code, err := execFn(ctx, spec, stdin, stdout, stderr)
	if err != nil {
		return plan, 1, err
	}
	return plan, code, nil
}

func defaultInteractiveExec(ctx context.Context, spec ExecSpec, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	return runInteractiveWithAdmission(ctx, spec, stdin, stdout, stderr, nil)
}

func runInteractiveWithAdmission(ctx context.Context, spec ExecSpec, stdin io.Reader, stdout, stderr io.Writer, adm *SeatSandboxAdmission) (int, error) {
	cmd := exec.CommandContext(ctx, spec.Binary, spec.Args...) // #nosec G204 -- explicit validated argv without shell interpolation
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	} else if spec.Binary == "sudo" || spec.Binary == "launchctl" {
		cmd.Dir = neutralSeatExecDir
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return -1, err
	}
	abortInteractive := func(cause error) (int, error) {
		// Freeze wrapper and terminate all seatUID descendants BEFORE killing
		// and reaping cmd.Process.Pid (never signal a reaped PID).
		adm.KillSeatDescendants(cmd.Process.Pid)
		_ = syscall.Kill(cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		return -1, cause
	}
	unregister, regErr := adm.RegisterPID(ctx, cmd.Process.Pid)
	if regErr != nil {
		return abortInteractive(fmt.Errorf("seatprobe: registering admitted login pid=%d: %w", cmd.Process.Pid, regErr))
	}
	defer unregister()
	// Hold the shared admission lock until the child has consumed <seat>.sb
	// and entered kernel Seatbelt (or exited); refuse to unlock while alive
	// and unverified so concurrent up/down cannot swap the profile beforehand.
	if !adm.WaitUntilSandboxed(ctx, cmd.Process.Pid, 2*time.Second) {
		return abortInteractive(fmt.Errorf("seatprobe: admitted login pid=%d did not enter kernel Seatbelt within admission window", cmd.Process.Pid))
	}
	adm.Close()
	err := cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return -1, err
}

// RenderLoginPlan formats LoginPlan concisely for human operators.
func RenderLoginPlan(p LoginPlan) string {
	var b strings.Builder
	mode := "INTERACTIVE"
	if p.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Fprintf(&b, "Curator Seat Login (%s): user=%s harness=%s env_id=%s\n", mode, p.User, p.Harness, p.EnvID)
	fmt.Fprintf(&b, "  Seat Home:     %s\n", p.SeatHome)
	fmt.Fprintf(&b, "  Isolated Home: %s\n", p.IsolatedHome)
	if p.AppDataDir != "" {
		fmt.Fprintf(&b, "  App Data Dir:  %s\n", p.AppDataDir)
	}
	fmt.Fprintf(&b, "  Command:       %s\n", strings.Join(p.Command, " "))
	return b.String()
}
