package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/relux-works/curator-rs/internal/capabilitydrift"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/launchspec"
)

// LaunchCompileRequest is the closed JSON stdin payload for
// `<runtime_provider> launch-compile` (SPEC-007).
type LaunchCompileRequest struct {
	Spec           *launchspec.LaunchSpec      `json:"spec,omitempty"`
	Runtime        *launchspec.RuntimeSnapshot `json:"runtime,omitempty"`
	EnvID          string                      `json:"env_id,omitempty"`
	Home           string                      `json:"home,omitempty"`
	WorkDir        string                      `json:"work_dir,omitempty"`
	FallbackCwd    string                      `json:"fallback_cwd,omitempty"`
	Model          string                      `json:"model,omitempty"`
	Effort         string                      `json:"effort,omitempty"`
	PermissionMode string                      `json:"permission_mode,omitempty"`
	Continue       bool                        `json:"continue,omitempty"`
	ResumeID       string                      `json:"resume_id,omitempty"`
	NativeArgs     []string                    `json:"native_args,omitempty"`
	Context        json.RawMessage             `json:"context,omitempty"`
	Env            []string                    `json:"env,omitempty"`
	ToolRelease    string                      `json:"tool_release,omitempty"`
	BannerMode     string                      `json:"banner_mode,omitempty"`
}

// LaunchCompileResult is the closed JSON stdout payload from
// `<runtime_provider> launch-compile`.
type LaunchCompileResult struct {
	Protocol       string            `json:"protocol"`
	Provider       string            `json:"provider,omitempty"`
	System         string            `json:"system"`
	Binary         string            `json:"binary"`
	Argv           []string          `json:"argv"`
	Env            []string          `json:"env"`
	EnvOverlay     map[string]string `json:"env_overlay,omitempty"`
	Home           string            `json:"home,omitempty"`
	ToolRelease    string            `json:"tool_release,omitempty"`
	PermissionMode string            `json:"permission_mode,omitempty"`
	Banner         string            `json:"banner,omitempty"`
}

// LaunchFragmentMeta extracts minimal non-secret fields Haligward inspects
// directly from its own envprofile.Resolve document without importing any
// runtime-provider Go module.
type LaunchFragmentMeta struct {
	Fragment    string `json:"fragment"`
	Environment string `json:"environment"`
	Profile     struct {
		LockSHA256 string `json:"lock_sha256"`
	} `json:"profile"`
	Home *struct {
		Transport string `json:"transport"`
		Path      string `json:"path"`
	} `json:"home"`
	Env          map[string]string `json:"env"`
	SystemPrompt *struct {
		Path     string `json:"path"`
		Channels []struct {
			Kind string `json:"kind"`
			Flag string `json:"flag"`
		} `json:"channels"`
	} `json:"system_prompt"`
	MCP *struct {
		Path     string `json:"path"`
		Channels []struct {
			Kind string `json:"kind"`
			Flag string `json:"flag"`
		} `json:"channels"`
	} `json:"mcp"`
}

// DecodeFragmentMeta decodes non-secret metadata from a launch fragment JSON doc.
func DecodeFragmentMeta(doc []byte) (*LaunchFragmentMeta, error) {
	var m LaunchFragmentMeta
	if err := json.Unmarshal(doc, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// Drift invokes `<providers.runtime_provider> drift [--harness <id>] [--strict]`
// passing childEnv cleanly so PATH-controlled probes work deterministically.
func (r *Resolver) Drift(ctx context.Context, harness string, strict bool, childEnv []string) (capabilitydrift.Report, error) {
	args := []string{"drift"}
	if h := strings.TrimSpace(harness); h != "" {
		args = append(args, "--harness", h)
	}
	if strict {
		args = append(args, "--strict")
	}
	res, runErr := r.RunWithEnv(ctx, config.ProviderRoleRuntimeProvider, args, nil, childEnv)
	var env struct {
		Protocol string                  `json:"protocol"`
		Provider string                  `json:"provider"`
		Report   *capabilitydrift.Report `json:"report"`
		Error    *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if len(res.Stdout) > 0 && json.Unmarshal(res.Stdout, &env) == nil {
		if env.Protocol != RuntimeProviderProtocol {
			return capabilitydrift.Report{}, &Error{
				Code:    "provider_invalid_response",
				Role:    config.ProviderRoleRuntimeProvider,
				Message: fmt.Sprintf("unexpected protocol %q (want %q)", env.Protocol, RuntimeProviderProtocol),
			}
		}
		if env.Error != nil && env.Error.Code != "" {
			return capabilitydrift.Report{}, &Error{
				Code:    env.Error.Code,
				Role:    config.ProviderRoleRuntimeProvider,
				Message: env.Error.Message,
				Err:     runErr,
			}
		}
		if env.Report != nil {
			return *env.Report, nil
		}
	}
	if runErr != nil {
		return capabilitydrift.Report{}, runErr
	}
	return capabilitydrift.Report{}, &Error{
		Code:    "provider_invalid_response",
		Role:    config.ProviderRoleRuntimeProvider,
		Message: "drift response missing report",
	}
}

// LaunchCompile invokes `<providers.runtime_provider> launch-compile`.
func (r *Resolver) LaunchCompile(ctx context.Context, req LaunchCompileRequest) (LaunchCompileResult, error) {
	var out LaunchCompileResult
	if err := r.RunJSON(ctx, config.ProviderRoleRuntimeProvider, []string{"launch-compile"}, req, RuntimeProviderProtocol, &out); err != nil {
		return LaunchCompileResult{}, err
	}
	if out.Binary == "" {
		return LaunchCompileResult{}, &Error{
			Code:    "provider_invalid_response",
			Role:    config.ProviderRoleRuntimeProvider,
			Message: "launch-compile response missing binary",
		}
	}
	return out, nil
}

// Capabilities invokes `<providers.runtime_provider> capabilities [--harness <id>]`.
func (r *Resolver) Capabilities(ctx context.Context, harness string) (map[string]any, error) {
	args := []string{"capabilities"}
	if h := strings.TrimSpace(harness); h != "" {
		args = append(args, "--harness", h)
	}
	var out map[string]any
	if err := r.RunJSON(ctx, config.ProviderRoleRuntimeProvider, args, nil, RuntimeProviderProtocol, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RunWithEnv runs a configured provider role using an explicit base environment
// slice when non-empty (falling back to os.Environ when nil).
func (r *Resolver) RunWithEnv(ctx context.Context, role string, subArgs []string, stdin []byte, baseEnv []string) (ExecResult, error) {
	if len(baseEnv) == 0 {
		return r.Run(ctx, role, subArgs, stdin, nil)
	}
	// Resolve using custom PATH inside baseEnv when LookPath is unset.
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

	env := append([]string(nil), baseEnv...)
	for k, v := range res.Env {
		env = append(env, k+"="+v)
	}
	return runResolved(cctx, role, res.Executable, argv, stdin, env, res.Timeout)
}

// IsUnknownSystem reports whether err is a runtime_provider unknown_system refusal.
func IsUnknownSystem(err error) bool {
	var pe *Error
	return errors.As(err, &pe) && pe.Code == "unknown_system"
}
