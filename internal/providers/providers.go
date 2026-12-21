// Package providers implements Curator's config-driven 5-role pluggable
// provider registry (SPEC-007):
//   - runtime_provider  (default: curator-runtime)
//   - session_host      (default: curator-host)
//   - seat_provider     (default: curator-seat)
//   - capability_proxy  (default: curator-proxy)
//   - egress_firewall   (default: curator-firewall)
//
// Resolution strictly follows:
//
//	explicit flag > role env var > config.json providers.<role> > default binary
//
// Every invocation uses exec.CommandContext with explicit argv slices, bounded
// output buffers, and deterministic fail-closed error codes — never sh -c.
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/relux-works/curator-rs/internal/config"
)

const (
	RuntimeProviderProtocol = "runtime-provider/v1"
	maxResponseBytes        = 1024 * 1024 // 1 MiB bounded stdout/stderr cap
)

// Error is a typed fail-closed provider boundary refusal (SPEC-007).
type Error struct {
	Code    string
	Role    string
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Role != "" {
		return fmt.Sprintf("%s (%s): %s", e.Code, e.Role, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

func (e *Error) Unwrap() error { return e.Err }

// Resolved captures a fully resolved executable invocation for one role.
type Resolved struct {
	Role       string
	Executable string
	Args       []string
	Timeout    time.Duration
	Env        map[string]string
}

// Resolver resolves and invokes configured providers for a machine config.
type Resolver struct {
	Config      *config.Config
	LoadErr     error // non-nil when an existing or explicitly selected config failed to load
	FlagMap     map[string]string // optional explicit CLI overrides by role
	Getenv      func(string) string
	LookPath    func(string) (string, error)
	FallbackDir string // defaults to ~/.local/bin
}

// DefaultResolver loads the user's machine config (failing closed via LoadErr
// when an existing or explicitly selected config is invalid) and returns a
// Resolver backed by os.Getenv and exec.LookPath.
func DefaultResolver() *Resolver {
	var cfg *config.Config
	var loadErr error
	if p := config.UserPath(); p != "" {
		loaded, err := config.Load(p, nil)
		if err == nil {
			cfg = loaded
		} else if config.UserPathSource() != "default" || !errors.Is(err, os.ErrNotExist) {
			loadErr = fmt.Errorf("loading machine config %s: %w", p, err)
		}
	}
	return &Resolver{Config: cfg, LoadErr: loadErr}
}

func (r *Resolver) getenv(k string) string {
	if r != nil && r.Getenv != nil {
		return r.Getenv(k)
	}
	return os.Getenv(k)
}

func (r *Resolver) lookPath(file string) (string, error) {
	if r != nil && r.LookPath != nil {
		return r.LookPath(file)
	}
	return exec.LookPath(file)
}

// Resolve resolves the executable, prefix args, timeout, and static env for role.
func (r *Resolver) Resolve(role string) (Resolved, error) {
	if r != nil && r.LoadErr != nil {
		return Resolved{}, &Error{Code: "config_invalid", Role: role, Message: r.LoadErr.Error(), Err: r.LoadErr}
	}
	spec, ok := config.LookupProviderRole(role)
	if !ok {
		return Resolved{}, &Error{Code: "unknown_provider_role", Role: role, Message: fmt.Sprintf("unsupported provider role %q", role)}
	}
	exe := spec.DefaultExecutable
	timeout := time.Duration(config.DefaultProviderTimeoutSeconds) * time.Second
	var prefixArgs []string
	var envMap map[string]string

	if r != nil && r.Config != nil {
		if pc, configured := r.Config.Providers[spec.Role]; configured {
			if !pc.IsEnabled() {
				return Resolved{}, &Error{Code: "provider_disabled", Role: spec.Role, Message: "provider is disabled in machine configuration"}
			}
			if pc.Executable != "" {
				exe = pc.Executable
			}
			prefixArgs = append([]string(nil), pc.Args...)
			timeout = time.Duration(pc.EffectiveTimeoutSeconds()) * time.Second
			if len(pc.Env) > 0 {
				envMap = make(map[string]string, len(pc.Env))
				for k, v := range pc.Env {
					envMap[k] = v
				}
			}
		}
	}
	if envOverride := strings.TrimSpace(r.getenv(spec.EnvVar)); envOverride != "" {
		exe = envOverride
	}
	if r != nil && r.FlagMap != nil {
		if flagOverride := strings.TrimSpace(r.FlagMap[spec.Role]); flagOverride != "" {
			exe = flagOverride
		}
	}
	if err := config.ValidateProviderExecutable(exe); err != nil {
		return Resolved{}, &Error{Code: "invalid_provider_executable", Role: spec.Role, Message: err.Error(), Err: err}
	}

	resolvedPath, err := r.resolveExecutablePath(exe)
	if err != nil {
		return Resolved{}, &Error{Code: "provider_not_found", Role: spec.Role, Message: fmt.Sprintf("executable %q not found", exe), Err: err}
	}
	return Resolved{
		Role:       spec.Role,
		Executable: resolvedPath,
		Args:       prefixArgs,
		Timeout:    timeout,
		Env:        envMap,
	}, nil
}

func (r *Resolver) resolveExecutablePath(exe string) (string, error) {
	if strings.ContainsRune(exe, os.PathSeparator) || filepath.IsAbs(exe) {
		info, err := os.Stat(exe)
		if err != nil {
			return "", err
		}
		if info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%s is not executable", exe)
		}
		return exe, nil
	}
	if p, err := r.lookPath(exe); err == nil {
		return p, nil
	}
	var fallbackDirs []string
	if r != nil && r.FallbackDir != "" {
		fallbackDirs = append(fallbackDirs, r.FallbackDir)
	} else {
		if self, err := os.Executable(); err == nil && self != "" {
			fallbackDirs = append(fallbackDirs, filepath.Dir(self))
		}
		fallbackDirs = append(fallbackDirs, "/opt/curator/bin")
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			fallbackDirs = append(fallbackDirs, filepath.Join(home, ".local", "bin"))
		}
		if cur, err := user.Current(); err == nil && cur != nil && cur.HomeDir != "" {
			fallbackDirs = append(fallbackDirs, filepath.Join(cur.HomeDir, ".local", "bin"))
		}
	}
	for _, dir := range fallbackDirs {
		if dir == "" {
			continue
		}
		cand := filepath.Join(dir, exe)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", exec.ErrNotFound
}

// ExecResult captures raw bounded stdout/stderr and exit status from a provider command.
type ExecResult struct {
	Executable string
	Stdout     []byte
	Stderr     []byte
	ExitCode   int
}

// Run executes a configured provider role directly via exec.CommandContext
// (zero shell interpolation) with bounded output buffers and deadline.
func (r *Resolver) Run(ctx context.Context, role string, subArgs []string, stdin []byte, extraEnv []string) (ExecResult, error) {
	res, err := r.Resolve(role)
	if err != nil {
		return ExecResult{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithTimeout(ctx, res.Timeout)
	defer cancel()

	argv := make([]string, 0, len(res.Args)+len(subArgs))
	argv = append(argv, res.Args...)
	argv = append(argv, subArgs...)

	env := os.Environ()
	for k, v := range res.Env {
		env = append(env, k+"="+v)
	}
	env = append(env, extraEnv...)
	return runResolved(cctx, role, res.Executable, argv, stdin, env, res.Timeout)
}

func runResolved(cctx context.Context, role, executable string, argv []string, stdin []byte, env []string, timeout time.Duration) (ExecResult, error) {
	cmd := exec.CommandContext(cctx, executable, argv...) // #nosec G204 -- explicit validated argv without shell
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = env

	var outBuf, errBuf limitedBuffer
	outBuf.limit = maxResponseBytes
	errBuf.limit = maxResponseBytes
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	runErr := cmd.Run()
	result := ExecResult{
		Executable: executable,
		Stdout:     outBuf.Bytes(),
		Stderr:     errBuf.Bytes(),
	}
	if runErr != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return result, &Error{Code: "provider_timeout", Role: role, Message: fmt.Sprintf("timed out after %s", timeout), Err: runErr}
		}
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		} else {
			result.ExitCode = 1
		}
		msg := strings.TrimSpace(string(result.Stderr))
		if msg == "" {
			msg = strings.TrimSpace(string(result.Stdout))
		}
		if msg == "" {
			msg = runErr.Error()
		}
		return result, &Error{Code: "provider_exec_failed", Role: role, Message: msg, Err: runErr}
	}
	return result, nil
}

// RunJSON invokes a provider role and decodes its JSON stdout into dst.
// When expectProtocol is non-empty, the envelope's "protocol" field must match.
func (r *Resolver) RunJSON(ctx context.Context, role string, subArgs []string, reqPayload any, expectProtocol string, dst any) error {
	var stdin []byte
	if reqPayload != nil {
		var err error
		stdin, err = json.Marshal(reqPayload)
		if err != nil {
			return err
		}
	}
	res, runErr := r.Run(ctx, role, subArgs, stdin, nil)
	if runErr != nil {
		// Extract structured provider error code if emitted on stdout.
		var envErr struct {
			Protocol string `json:"protocol"`
			Error    *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if len(res.Stdout) > 0 && json.Unmarshal(res.Stdout, &envErr) == nil && envErr.Error != nil && envErr.Error.Code != "" {
			return &Error{Code: envErr.Error.Code, Role: role, Message: envErr.Error.Message, Err: runErr}
		}
		return runErr
	}
	if len(bytes.TrimSpace(res.Stdout)) == 0 {
		return &Error{Code: "provider_invalid_response", Role: role, Message: "empty JSON stdout"}
	}
	if expectProtocol != "" {
		var header struct {
			Protocol string `json:"protocol"`
		}
		if err := json.Unmarshal(res.Stdout, &header); err != nil {
			return &Error{Code: "provider_invalid_response", Role: role, Message: fmt.Sprintf("malformed JSON: %v", err), Err: err}
		}
		if header.Protocol != expectProtocol {
			return &Error{Code: "provider_invalid_response", Role: role, Message: fmt.Sprintf("unexpected protocol %q (want %q)", header.Protocol, expectProtocol)}
		}
	}
	if dst != nil {
		if err := json.Unmarshal(res.Stdout, dst); err != nil {
			return &Error{Code: "provider_invalid_response", Role: role, Message: fmt.Sprintf("decode failed: %v", err), Err: err}
		}
	}
	return nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) Bytes() []byte { return l.buf.Bytes() }

// CopyLimited reads at most maxResponseBytes from r.
func CopyLimited(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxResponseBytes))
}
