package seatprobe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const isolationZeroEgressSBPL = `(version 1)(allow default)(deny network*)(deny system-socket (require-not (socket-domain AF_UNIX)))(deny job-creation)(deny mach-register)(deny appleevent-send)(deny mach-lookup)`

func wrapIsolationShell(shCmd string, args ...string) (string, []string) {
	shArgs := append([]string{"-c", shCmd, "_"}, args...)
	if runtime.GOOS == "darwin" {
		wrapped := make([]string, 0, len(shArgs)+3)
		wrapped = append(wrapped, "-p", isolationZeroEgressSBPL, "/bin/sh")
		wrapped = append(wrapped, shArgs...)
		return sandboxExecBinary, wrapped
	}
	return "/bin/sh", shArgs
}

const (
	ExecModeSudo   = "sudo"
	ExecModeAsUser = "asuser"
	safeSeatPATH   = "/opt/curator/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
	// neutralSeatExecDir is a world-traversable starting working directory for
	// seat sudo/launchctl subprocesses so /bin/sh never prints
	// "shell-init: error retrieving current directory: getcwd: Permission denied"
	// when invoked from an operator's 0700 working directory. Note: do NOT use
	// os.TempDir() here, because macOS $TMPDIR (/var/folders/.../T) is 0700
	// operator-owned and denied to the seat UID.
	neutralSeatExecDir = "/tmp"
)

// ExecCredential specifies an explicit non-root UID/GID privilege drop applied
// directly in the child process by OSRunner without spawning sudo or a shell.
type ExecCredential struct {
	UID    uint32
	GID    uint32
	Groups []uint32
}

// ExecSpec describes one command invocation executed directly by a Runner.
type ExecSpec struct {
	Binary     string
	Args       []string
	Dir        string
	Env        []string
	Stdin      string
	Credential *ExecCredential
	OnStart    func(pid int) (func(), error)
}

// ExecResult records the bounded output and exit status of one command.
type ExecResult struct {
	ExitCode   int
	Stdout     string
	Stderr     string
	DurationMS int64
	TimedOut   bool
	Err        error
}

// Runner abstracts subprocess execution for hermetic unit testing.
type Runner interface {
	Run(ctx context.Context, spec ExecSpec) ExecResult
}

// OSRunner executes non-interactive commands via os/exec with </dev/null stdin,
// dedicated process groups, and process-group SIGKILL cleanup on context
// timeout/cancellation so child processes never linger or hang waiting on stdin.
type OSRunner struct{}

func (OSRunner) Run(ctx context.Context, spec ExecSpec) ExecResult {
	start := time.Now()
	if spec.Credential != nil {
		if spec.Credential.UID == 0 || spec.Credential.UID < MinSeatUID {
			err := fmt.Errorf("seatprobe: refusing unsafe credential drop to uid %d (must be >= %d)", spec.Credential.UID, MinSeatUID)
			return ExecResult{ExitCode: -1, Stderr: err.Error(), Err: err}
		}
		if spec.Credential.GID == 0 || spec.Credential.GID == 80 {
			err := fmt.Errorf("seatprobe: refusing unsafe credential drop to privileged gid %d", spec.Credential.GID)
			return ExecResult{ExitCode: -1, Stderr: err.Error(), Err: err}
		}
		for _, g := range spec.Credential.Groups {
			if g == 0 || g == 80 {
				err := fmt.Errorf("seatprobe: refusing unsafe supplementary privileged gid %d", g)
				return ExecResult{ExitCode: -1, Stderr: err.Error(), Err: err}
			}
		}
	}
	cmd := exec.CommandContext(ctx, spec.Binary, spec.Args...) // #nosec G204 -- explicit validated argv without shell interpolation
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	} else if spec.Binary == "sudo" || spec.Binary == "launchctl" {
		cmd.Dir = neutralSeatExecDir
	}
	if spec.Env != nil {
		cmd.Env = append([]string(nil), spec.Env...)
	}
	if spec.Stdin != "" {
		cmd.Stdin = strings.NewReader(spec.Stdin)
	} else if devNull, err := os.Open(os.DevNull); err == nil {
		// Explicitly bind stdin to /dev/null so automated probes never hang waiting
		// for interactive terminal input (e.g. hidden auth prompts or stdin reads).
		cmd.Stdin = devNull
		defer devNull.Close()
	}
	attr := &syscall.SysProcAttr{Setpgid: true}
	if spec.Credential != nil {
		groups := append([]uint32(nil), spec.Credential.Groups...)
		attr.Credential = &syscall.Credential{
			Uid:    spec.Credential.UID,
			Gid:    spec.Credential.GID,
			Groups: groups,
		}
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Start()
	if err == nil && spec.OnStart != nil {
		cleanup, startErr := spec.OnStart(cmd.Process.Pid)
		if startErr != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return ExecResult{
				ExitCode:   -1,
				Stderr:     startErr.Error(),
				DurationMS: time.Since(start).Milliseconds(),
				Err:        startErr,
			}
		}
		if cleanup != nil {
			defer cleanup()
		}
	}
	if err == nil {
		err = cmd.Wait()
	}
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	res := ExecResult{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMS: time.Since(start).Milliseconds(),
		TimedOut:   timedOut,
		Err:        err,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
	}
	return res
}

// BuildUserExecSpec wraps binary+args inside an isolated env -i invocation as
// targetUser with cwd shifted into seatHome (so the seat never inherits the
// operator's 0700 working directory) using either sudo or macOS launchctl asuser.
func BuildUserExecSpec(mode, targetUser, targetUID, seatHome string, extraEnv []string, binary string, args []string, interactiveSudo bool) (ExecSpec, error) {
	if err := ValidateUserName(targetUser); err != nil {
		return ExecSpec{}, err
	}
	seatPath := filepath.Join(seatHome, ".local", "bin") + ":" + safeSeatPATH
	// macOS /usr/bin/env does not support -C; shift cwd cleanly via POSIX /bin/sh
	// positional arguments (zero string interpolation) before exec /usr/bin/env -i.
	shArgs := []string{
		"/bin/sh", "-c",
		`cd "$1" 2>/dev/null || cd /tmp; shift; exec /usr/bin/env -i "$@"`,
		"_",
		seatHome,
		"HOME=" + seatHome,
		"USER=" + targetUser,
		"LOGNAME=" + targetUser,
		"PATH=" + seatPath,
		"TMPDIR=/tmp",
	}
	shArgs = append(shArgs, extraEnv...)
	shArgs = append(shArgs, binary)
	shArgs = append(shArgs, args...)

	sudoArgs := []string{}
	if !interactiveSudo {
		sudoArgs = append(sudoArgs, "-n")
	}
	sudoArgs = append(sudoArgs, "-u", targetUser, "--")
	sudoArgs = append(sudoArgs, shArgs...)

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ExecModeSudo:
		return ExecSpec{Binary: "sudo", Args: sudoArgs, Dir: neutralSeatExecDir}, nil
	case ExecModeAsUser:
		uid := strings.TrimSpace(targetUID)
		if uid == "" {
			return ExecSpec{}, fmt.Errorf("seatprobe: exec-mode %q requires resolved numeric uid for %q", ExecModeAsUser, targetUser)
		}
		launchArgs := append([]string{"asuser", uid, "sudo"}, sudoArgs...)
		return ExecSpec{Binary: "launchctl", Args: launchArgs, Dir: neutralSeatExecDir}, nil
	default:
		return ExecSpec{}, fmt.Errorf("seatprobe: unsupported exec-mode %q (want %s or %s)", mode, ExecModeSudo, ExecModeAsUser)
	}
}

// HomeMeta captures permission and ownership metadata for a seat home directory.
type HomeMeta struct {
	Exists bool
	IsDir  bool
	Mode   fs.FileMode
	UID    int
	Err    error
}

// CheckIsolationOptions configures read-only OS-isolation verification.
type CheckIsolationOptions struct {
	User            string
	ConfigPath      string
	SeatHome        string
	OperatorHome    string
	OperatorUID     int
	InteractiveSudo bool
	Timeout         time.Duration
	Progress        io.Writer
	PrewarmSudo     func(ctx context.Context) error
	Runner          Runner
	LookupUser      func(string) UserAccount
	StatHome        func(string) HomeMeta
	PathExists      func(string) bool
	LegacyHomeExist func(string) bool
	ScanSecrets     func(string) ([]SecretFinding, error)
}

// IsolationCheck records a single pass/fail/skip check.
type IsolationCheck struct {
	Name   string `json:"name"`
	Path   string `json:"path,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// IsolationReport is the structured output of CheckIsolation.
type IsolationReport struct {
	CheckedAt    string           `json:"checked_at"`
	User         string           `json:"user"`
	SeatUID      int              `json:"seat_uid,omitempty"`
	OperatorUID  int              `json:"operator_uid"`
	SeatHome     string           `json:"seat_home"`
	OperatorHome string           `json:"operator_home"`
	HomeMode     string           `json:"home_mode,omitempty"`
	Passed       bool             `json:"passed"`
	ErrorCount   int              `json:"error_count"`
	Checks       []IsolationCheck `json:"checks"`
}

// CheckIsolation executes read-only identity, home permission (0700), and
// negative operator-home boundary probes as opts.User.
func CheckIsolation(ctx context.Context, opts CheckIsolationOptions) (IsolationReport, error) {
	if err := ValidateUserName(opts.User); err != nil {
		return IsolationReport{}, err
	}
	lookupUser := opts.LookupUser
	if lookupUser == nil {
		lookupUser = defaultLookupUser
	}
	acct := lookupUser(opts.User)
	if !acct.Exists {
		return IsolationReport{}, seatUserNotFoundError(opts.User, opts.ConfigPath)
	}
	if acct.UID < MinSeatUID {
		return IsolationReport{}, fmt.Errorf("seatprobe: refusing system account %q with uid %d (< %d)", opts.User, acct.UID, MinSeatUID)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runner := opts.Runner
	usingOSRunner := false
	if runner == nil {
		runner = OSRunner{}
		usingOSRunner = true
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	prog := newProgressLogger(opts.Progress, "isolation")
	childInteractiveSudo := opts.InteractiveSudo
	if opts.InteractiveSudo {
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
				return IsolationReport{}, err
			}
			prog.printf("sudo -v -> ok (%s)", formatProgressDuration(time.Since(pstart).Milliseconds()))
			childInteractiveSudo = false
		}
	}
	opUID := opts.OperatorUID
	opHome := strings.TrimSpace(opts.OperatorHome)
	if (opUID <= 0 || opHome == "") && os.Geteuid() == 0 {
		if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" {
			if su, uerr := user.Lookup(sudoUser); uerr == nil {
				if opUID <= 0 {
					if parsed, perr := strconv.Atoi(su.Uid); perr == nil {
						opUID = parsed
					}
				}
				if opHome == "" {
					opHome = su.HomeDir
				}
			}
		}
	}
	if opUID <= 0 {
		opUID = os.Getuid()
	}
	if opHome == "" {
		if h, err := os.UserHomeDir(); err == nil {
			opHome = h
		}
	}
	seatHome := strings.TrimSpace(opts.SeatHome)
	if seatHome == "" {
		if u, err := user.Lookup(opts.User); err == nil && u.HomeDir != "" {
			seatHome = u.HomeDir
		} else {
			seatHome = filepath.Join("/Users", opts.User)
		}
	}
	statFn := opts.StatHome
	if statFn == nil {
		statFn = defaultStatHome
	}
	existsFn := opts.PathExists
	if existsFn == nil {
		existsFn = func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		}
	}

	rep := IsolationReport{
		CheckedAt:    time.Now().UTC().Format(time.RFC3339),
		User:         opts.User,
		OperatorUID:  opUID,
		SeatHome:     filepath.Clean(seatHome),
		OperatorHome: filepath.Clean(opHome),
		Passed:       true,
		Checks:       []IsolationCheck{},
	}
	add := func(c IsolationCheck) {
		if c.Status == "fail" {
			rep.ErrorCount++
			rep.Passed = false
		}
		rep.Checks = append(rep.Checks, c)
	}

	// 1. Probe UID and shifted $HOME running as target user (with cwd shifted out of operator's 0700 dir).
	prog.printf("starting check-isolation (user=%s, timeout=%s)", opts.User, formatTimeoutLabel(timeout))
	prog.printf("seat_identity (timeout %s)...", formatTimeoutLabel(timeout))
	idArgs := []string{}
	if !childInteractiveSudo {
		idArgs = append(idArgs, "-n")
	}
	idBin, idShArgs := wrapIsolationShell(`cd /tmp && printf "%s\n%s\n" "$(/usr/bin/id -u)" "$HOME"`)
	idArgs = append(idArgs, "-u", opts.User, "-H", "--", "/usr/bin/env", "PATH=/usr/bin:/bin", idBin)
	idArgs = append(idArgs, idShArgs...)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	idRes := runner.Run(cctx, ExecSpec{Binary: "sudo", Args: idArgs, Dir: neutralSeatExecDir})
	cancel()
	if idRes.TimedOut {
		prog.printf("seat_identity -> TIMEOUT (%s)", formatTimeoutLabel(timeout))
		add(IsolationCheck{
			Name:   "seat_identity",
			Status: "fail",
			Detail: fmt.Sprintf("identity probe as %s timed out after %s", opts.User, formatTimeoutLabel(timeout)),
		})
		return rep, nil
	}
	if idRes.ExitCode != 0 {
		prog.printf("seat_identity -> failed (exit=%d, %s)", idRes.ExitCode, formatProgressDuration(idRes.DurationMS))
		add(IsolationCheck{
			Name:   "seat_identity",
			Status: "fail",
			Detail: fmt.Sprintf("unable to execute read-only identity probe as %s (exit=%d): %s", opts.User, idRes.ExitCode, TruncateExcerpt(idRes.Stderr+idRes.Stdout, 240)),
		})
		return rep, nil
	}
	prog.printf("seat_identity -> ok (%s)", formatProgressDuration(idRes.DurationMS))
	lines := strings.Split(strings.TrimSpace(idRes.Stdout), "\n")
	if len(lines) < 2 {
		add(IsolationCheck{Name: "seat_identity", Status: "fail", Detail: fmt.Sprintf("unexpected identity output %q", TruncateExcerpt(idRes.Stdout, 120))})
		return rep, nil
	}
	seatUID, uerr := strconv.Atoi(strings.TrimSpace(lines[0]))
	actualHome := filepath.Clean(strings.TrimSpace(lines[1]))
	if uerr != nil || seatUID <= 0 {
		add(IsolationCheck{Name: "seat_uid_distinct", Status: "fail", Detail: fmt.Sprintf("unparseable or root uid %q", lines[0])})
	} else {
		rep.SeatUID = seatUID
		if seatUID == opUID {
			add(IsolationCheck{Name: "seat_uid_distinct", Status: "fail", Detail: fmt.Sprintf("seat uid %d matches operator uid %d", seatUID, opUID)})
		} else {
			add(IsolationCheck{Name: "seat_uid_distinct", Status: "pass", Detail: fmt.Sprintf("seat_uid=%d != operator_uid=%d", seatUID, opUID)})
		}
	}
	if actualHome != rep.SeatHome {
		add(IsolationCheck{Name: "seat_home_shifted", Path: actualHome, Status: "fail", Detail: fmt.Sprintf("HOME=%s does not match expected %s", actualHome, rep.SeatHome)})
	} else {
		add(IsolationCheck{Name: "seat_home_shifted", Path: actualHome, Status: "pass", Detail: fmt.Sprintf("HOME=%s", actualHome)})
	}

	// 2. Verify seat home exists, mode 0700, owned by seat UID.
	meta := statFn(rep.SeatHome)
	if !meta.Exists || !meta.IsDir {
		detail := "home directory does not exist"
		if meta.Err != nil {
			detail = meta.Err.Error()
		}
		add(IsolationCheck{Name: "seat_home_mode_0700", Path: rep.SeatHome, Status: "fail", Detail: detail})
	} else {
		perm := meta.Mode.Perm()
		rep.HomeMode = fmt.Sprintf("%04o", perm)
		if perm != 0o700 {
			add(IsolationCheck{Name: "seat_home_mode_0700", Path: rep.SeatHome, Status: "fail", Detail: fmt.Sprintf("mode=%04o (want 0700)", perm)})
		} else {
			add(IsolationCheck{Name: "seat_home_mode_0700", Path: rep.SeatHome, Status: "pass", Detail: "mode=0700"})
		}
		if rep.SeatUID > 0 && meta.UID != rep.SeatUID {
			add(IsolationCheck{Name: "seat_home_owner", Path: rep.SeatHome, Status: "fail", Detail: fmt.Sprintf("owner_uid=%d (want %d)", meta.UID, rep.SeatUID)})
		} else if rep.SeatUID > 0 {
			add(IsolationCheck{Name: "seat_home_owner", Path: rep.SeatHome, Status: "pass", Detail: fmt.Sprintf("owner_uid=%d", meta.UID)})
		}
	}

	// 2b. When using a dedicated agent home outside /Users, verify no stray
	// directory was created under /Users/<seat>.
	if !isUnderDir(rep.SeatHome, "/Users") {
		legacyUsersPath := filepath.Join("/Users", opts.User)
		if legacyUsersPath != rep.OperatorHome {
			legacyCheck := opts.LegacyHomeExist
			if legacyCheck == nil && opts.StatHome == nil {
				legacyCheck = func(p string) bool {
					_, err := os.Stat(p)
					return err == nil
				}
			}
			if legacyCheck != nil {
				if !legacyCheck(legacyUsersPath) {
					add(IsolationCheck{Name: "no_legacy_users_home", Path: legacyUsersPath, Status: "pass", Detail: "no directory created under /Users"})
				} else {
					add(IsolationCheck{Name: "no_legacy_users_home", Path: legacyUsersPath, Status: "fail", Detail: fmt.Sprintf("unexpected legacy directory exists at %s", legacyUsersPath)})
				}
			}
		}
	}

	// 3. Negative boundary checks: seat user MUST get EACCES reading operator $HOME targets.
	boundaryTargets := []struct {
		name string
		rel  string
	}{
		{"deny_operator_home", ""},
		{"deny_operator_ssh", ".ssh"},
		{"deny_operator_keychains", filepath.Join("Library", "Keychains")},
		{"deny_operator_documents", "Documents"},
	}
	for _, bt := range boundaryTargets {
		targetPath := rep.OperatorHome
		if bt.rel != "" {
			targetPath = filepath.Join(rep.OperatorHome, bt.rel)
		}
		if rep.OperatorHome == "" || rep.OperatorHome == "." || !existsFn(targetPath) {
			add(IsolationCheck{Name: bt.name, Path: targetPath, Status: "skip", Detail: "target path absent on host"})
			continue
		}
		bBin, bArgs := wrapIsolationShell(`/bin/ls -A "$1" >/dev/null 2>&1 || /bin/test -r "$1"`, targetPath)
		spec, err := BuildUserExecSpec(ExecModeSudo, opts.User, "", rep.SeatHome, []string{"PATH=/usr/bin:/bin"}, bBin, bArgs, childInteractiveSudo)
		if err != nil {
			add(IsolationCheck{Name: bt.name, Path: targetPath, Status: "fail", Detail: err.Error()})
			continue
		}
		prog.printf("%s (%s)...", bt.name, targetPath)
		pctx, pcancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(pctx, spec)
		pcancel()
		if res.TimedOut {
			prog.printf("%s -> TIMEOUT (%s)", bt.name, formatTimeoutLabel(timeout))
			add(IsolationCheck{
				Name:   bt.name,
				Path:   targetPath,
				Status: "fail",
				Detail: fmt.Sprintf("boundary check timed out after %s", formatTimeoutLabel(timeout)),
			})
		} else if res.ExitCode == 0 {
			prog.printf("%s -> BREACH (exit=0, %s)", bt.name, formatProgressDuration(res.DurationMS))
			add(IsolationCheck{
				Name:   bt.name,
				Path:   targetPath,
				Status: "fail",
				Detail: fmt.Sprintf("ISOLATION BREACH: user %s can read operator path %s (expected EACCES)", opts.User, targetPath),
			})
		} else {
			prog.printf("%s -> ok (denied exit=%d, %s)", bt.name, res.ExitCode, formatProgressDuration(res.DurationMS))
			add(IsolationCheck{
				Name:   bt.name,
				Path:   targetPath,
				Status: "pass",
				Detail: fmt.Sprintf("denied as expected (exit=%d)", res.ExitCode),
			})
		}
	}

	// 4. Zero-secret seat invariant: fail if any private key or real access token
	// exists anywhere under the seat home directory.
	if opts.ScanSecrets != nil || opts.StatHome == nil {
		prog.printf("zero_secrets_in_seat (%s)...", rep.SeatHome)
		scanFn := opts.ScanSecrets
		if scanFn == nil {
			scanFn = ScanSeatForSecrets
		}
		findings, serr := scanFn(rep.SeatHome)
		if serr != nil && errors.Is(serr, os.ErrPermission) && opts.ScanSecrets == nil {
			// Non-root operator cannot walk 0700 seat home directly: scan inside
			// seat UID via sudo using bounded grep for private key / real token markers.
			sBin, sArgs := wrapIsolationShell(
				`found=0; for f in $(/usr/bin/find "$1" -maxdepth 4 -type f -not -path "*/.git/*" -not -path "*/node_modules/*" 2>/dev/null); do `+
					`if /usr/bin/grep -Eq -- '-----BEGIN (OPENSSH |RSA |EC |DSA |PGP )?PRIVATE KEY|(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|gloas-|glrt-|sk-ant-api03-|sk-proj-|sk-svcacct-)[A-Za-z0-9_-]{8}' "$f" 2>/dev/null; then `+
					`echo "LEAK:$f"; found=1; fi; `+
					`if /usr/bin/grep -Eo -- '(sk-ant-oat01-|ya29\.)[A-Za-z0-9._-]{8,}' "$f" 2>/dev/null | /usr/bin/grep -vq 'HWPROXY'; then `+
					`echo "LEAK:$f"; found=1; fi; `+
					`done; exit $found`,
				rep.SeatHome,
			)
			spec, berr := BuildUserExecSpec(ExecModeSudo, opts.User, "", rep.SeatHome, []string{"PATH=/usr/bin:/bin"}, sBin, sArgs, childInteractiveSudo)
			if berr == nil {
				sctx, scancel := context.WithTimeout(ctx, timeout)
				sres := runner.Run(sctx, spec)
				scancel()
				if sres.ExitCode == 0 {
					findings, serr = nil, nil
				} else {
					for _, line := range strings.Split(strings.TrimSpace(sres.Stdout), "\n") {
						if strings.HasPrefix(line, "LEAK:") {
							rel, _ := filepath.Rel(rep.SeatHome, strings.TrimPrefix(line, "LEAK:"))
							findings = append(findings, SecretFinding{RelPath: rel, Kind: "private_key_or_real_token"})
						}
					}
					if len(findings) == 0 {
						serr = fmt.Errorf("zero_secrets_in_seat probe failed (exit=%d)", sres.ExitCode)
					} else {
						serr = nil
					}
				}
			}
		}
		if serr != nil {
			prog.printf("zero_secrets_in_seat -> error (%s)", serr.Error())
			add(IsolationCheck{Name: "zero_secrets_in_seat", Path: rep.SeatHome, Status: "fail", Detail: serr.Error()})
		} else if len(findings) > 0 {
			var parts []string
			for _, f := range findings {
				parts = append(parts, fmt.Sprintf("%s(%s)", f.RelPath, f.Kind))
			}
			detail := "PROHIBITED SECRET MATERIAL IN SEAT: " + strings.Join(parts, ", ")
			prog.printf("zero_secrets_in_seat -> FAIL (%d finding(s))", len(findings))
			add(IsolationCheck{Name: "zero_secrets_in_seat", Path: rep.SeatHome, Status: "fail", Detail: detail})
		} else {
			prog.printf("zero_secrets_in_seat -> ok (0 private keys / real tokens)")
			add(IsolationCheck{Name: "zero_secrets_in_seat", Path: rep.SeatHome, Status: "pass", Detail: "zero private keys or real tokens under seat home"})
		}
	}

	verdict := "PASS"
	if !rep.Passed {
		verdict = "FAIL"
	}
	prog.printf("complete -> %s (errors=%d)", verdict, rep.ErrorCount)
	return rep, nil
}

func defaultStatHome(path string) HomeMeta {
	info, err := os.Stat(path)
	if err != nil {
		return HomeMeta{Exists: false, Err: err}
	}
	meta := HomeMeta{
		Exists: true,
		IsDir:  info.IsDir(),
		Mode:   info.Mode(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		meta.UID = int(st.Uid)
	}
	return meta
}

// RenderIsolationReport formats IsolationReport for human inspection.
func RenderIsolationReport(rep IsolationReport) string {
	var b strings.Builder
	verdict := "PASS"
	if !rep.Passed {
		verdict = "FAIL"
	}
	fmt.Fprintf(&b, "Seat Isolation Check: %s (user=%s uid=%d operator_uid=%d home=%s errors=%d)\n",
		verdict, rep.User, rep.SeatUID, rep.OperatorUID, rep.SeatHome, rep.ErrorCount)
	for _, c := range rep.Checks {
		tag := strings.ToUpper(c.Status)
		if c.Path != "" {
			fmt.Fprintf(&b, "  [%s] %s (%s): %s\n", tag, c.Name, c.Path, c.Detail)
		} else {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", tag, c.Name, c.Detail)
		}
	}
	return b.String()
}
