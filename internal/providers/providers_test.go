package providers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/config"
)

func writeMockScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolverPrecedenceAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	cfgExe := writeMockScript(t, dir, "figantheon-cfg", `printf '{"protocol":"runtime-provider/v1","provider":"figantheon-cfg"}\n'`)
	envExe := writeMockScript(t, dir, "figantheon-env", `printf '{"protocol":"runtime-provider/v1","provider":"figantheon-env"}\n'`)
	flagExe := writeMockScript(t, dir, "figantheon-flag", `printf '{"protocol":"runtime-provider/v1","provider":"figantheon-flag"}\n'`)

	enabled := true
	disabled := false
	cfg := &config.Config{
		Providers: map[string]config.ProviderConfig{
			config.ProviderRoleRuntimeProvider: {Executable: cfgExe, Enabled: &enabled},
			config.ProviderRoleSeatProvider:    {Executable: cfgExe, Enabled: &disabled},
		},
	}

	// 1. Config wins over default
	r := &Resolver{Config: cfg, Getenv: func(string) string { return "" }}
	var resp struct {
		Provider string `json:"provider"`
	}
	if err := r.RunJSON(context.Background(), config.ProviderRoleRuntimeProvider, []string{"capabilities"}, nil, RuntimeProviderProtocol, &resp); err != nil {
		t.Fatalf("config provider failed: %v", err)
	}
	if resp.Provider != "figantheon-cfg" {
		t.Fatalf("got %q want figantheon-cfg", resp.Provider)
	}

	// 2. Env overrides config
	r.Getenv = func(k string) string {
		if k == "CURATOR_RUNTIME_PROVIDER" {
			return envExe
		}
		return ""
	}
	if err := r.RunJSON(context.Background(), config.ProviderRoleRuntimeProvider, []string{"capabilities"}, nil, RuntimeProviderProtocol, &resp); err != nil {
		t.Fatalf("env provider failed: %v", err)
	}
	if resp.Provider != "figantheon-env" {
		t.Fatalf("got %q want figantheon-env", resp.Provider)
	}

	// 3. Explicit flag overrides env and config
	r.FlagMap = map[string]string{config.ProviderRoleRuntimeProvider: flagExe}
	if err := r.RunJSON(context.Background(), config.ProviderRoleRuntimeProvider, []string{"capabilities"}, nil, RuntimeProviderProtocol, &resp); err != nil {
		t.Fatalf("flag provider failed: %v", err)
	}
	if resp.Provider != "figantheon-flag" {
		t.Fatalf("got %q want figantheon-flag", resp.Provider)
	}

	// 4. Disabled role fails closed with provider_disabled
	_, err := r.Resolve(config.ProviderRoleSeatProvider)
	var pe *Error
	if !errors.As(err, &pe) || pe.Code != "provider_disabled" {
		t.Fatalf("expected provider_disabled, got %v", err)
	}

	// 5. Unknown role fails closed
	_, err = r.Resolve("unknown_xyz")
	if !errors.As(err, &pe) || pe.Code != "unknown_provider_role" {
		t.Fatalf("expected unknown_provider_role, got %v", err)
	}

	// 6. Wrong protocol header fails closed
	badProto := writeMockScript(t, dir, "bad-proto", `printf '{"protocol":"wrong/v9"}\n'`)
	rBad := &Resolver{FlagMap: map[string]string{config.ProviderRoleRuntimeProvider: badProto}}
	err = rBad.RunJSON(context.Background(), config.ProviderRoleRuntimeProvider, []string{"capabilities"}, nil, RuntimeProviderProtocol, &resp)
	if !errors.As(err, &pe) || pe.Code != "provider_invalid_response" {
		t.Fatalf("expected provider_invalid_response, got %v", err)
	}

	// 7. Structured provider error code propagates verbatim
	errMock := writeMockScript(t, dir, "err-mock", `printf '{"protocol":"runtime-provider/v1","error":{"code":"permission_locked","message":"locked"}}\n'; exit 1`)
	rErr := &Resolver{FlagMap: map[string]string{config.ProviderRoleRuntimeProvider: errMock}}
	err = rErr.RunJSON(context.Background(), config.ProviderRoleRuntimeProvider, []string{"launch-compile"}, map[string]any{"x": 1}, RuntimeProviderProtocol, &resp)
	if !errors.As(err, &pe) || pe.Code != "permission_locked" || !strings.Contains(pe.Message, "locked") {
		t.Fatalf("expected structured permission_locked error, got %v", err)
	}
}

func TestDefaultResolverHonorsCuratorPrecedenceAndPropagatesInvalidConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"CURATOR_CONFIG", "CURATOR_HOME", "HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_SYSTEM_CONFIG", "HALIGWARD_SYSTEM_CONFIG", "ARCHON_SYSTEM_CONFIG", "CURATOR_SESSION_HOST"} {
		t.Setenv(k, "")
	}
	curExe := writeMockScript(t, home, "curator-host-cur", "echo cur")
	legExe := writeMockScript(t, home, "curator-host-leg", "echo leg")
	curDir := filepath.Join(home, ".curator")
	legDir := filepath.Join(home, ".haligward")
	_ = os.MkdirAll(curDir, 0o700)
	_ = os.MkdirAll(legDir, 0o700)
	_ = os.WriteFile(filepath.Join(curDir, "config.json"), []byte(`{"schema_version":5,"skills_root":"/tmp/s","projects":{},"providers":{"session_host":{"executable":"`+curExe+`"}}}`), 0o600)
	_ = os.WriteFile(filepath.Join(legDir, "config.json"), []byte(`{"schema_version":5,"skills_root":"/tmp/s","projects":{},"providers":{"session_host":{"executable":"`+legExe+`"}}}`), 0o600)

	r := DefaultResolver()
	if r.LoadErr != nil {
		t.Fatalf("DefaultResolver unexpected LoadErr: %v", r.LoadErr)
	}
	res, err := r.Resolve(config.ProviderRoleSessionHost)
	if err != nil || res.Executable != curExe {
		t.Fatalf("expected .curator/config.json to win over .haligward/config.json, got exe=%q err=%v", res.Executable, err)
	}

	// Invalid selected config MUST propagate fail-closed instead of silently falling back.
	_ = os.WriteFile(filepath.Join(curDir, "config.json"), []byte(`{not valid json`), 0o600)
	rBad := DefaultResolver()
	if rBad.LoadErr == nil {
		t.Fatalf("expected LoadErr on corrupt selected .curator/config.json")
	}
	var pe *Error
	if _, err := rBad.Resolve(config.ProviderRoleSessionHost); !errors.As(err, &pe) || pe.Code != "config_invalid" {
		t.Fatalf("expected config_invalid from Resolve, got %v", err)
	}
}

func TestDefaultResolverUnconfiguredHomeAndSchema12PresetsAndExplicitMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"CURATOR_CONFIG", "CURATOR_HOME", "HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_SYSTEM_CONFIG", "HALIGWARD_SYSTEM_CONFIG", "ARCHON_SYSTEM_CONFIG", "CURATOR_SESSION_HOST"} {
		t.Setenv(k, "")
	}

	// 1. Unconfigured HOME (no config.json) MUST succeed with LoadErr == nil and resolve default host binary.
	rEmpty := DefaultResolver()
	if rEmpty.LoadErr != nil {
		t.Fatalf("unconfigured HOME should not fail DefaultResolver, got %v", rEmpty.LoadErr)
	}
	binDir := t.TempDir()
	hostBin := writeMockScript(t, binDir, "curator-host", "echo ok")
	rEmpty.LookPath = func(file string) (string, error) {
		if file == "curator-host" {
			return hostBin, nil
		}
		return "", os.ErrNotExist
	}
	res, err := rEmpty.Resolve(config.ProviderRoleSessionHost)
	if err != nil || res.Executable != hostBin {
		t.Fatalf("expected default curator-host on unconfigured HOME, got exe=%q err=%v", res.Executable, err)
	}

	// 2. Explicit CURATOR_CONFIG pointing to absent file MUST still fail closed!
	t.Setenv("CURATOR_CONFIG", filepath.Join(home, "absent-explicit.json"))
	rMissingExplicit := DefaultResolver()
	if rMissingExplicit.LoadErr == nil {
		t.Fatalf("expected LoadErr when explicit CURATOR_CONFIG does not exist")
	}
	t.Setenv("CURATOR_CONFIG", "")

	// 3. Valid schema-12 Rust config containing presets & attachments MUST load cleanly!
	curDir := filepath.Join(home, ".curator")
	_ = os.MkdirAll(curDir, 0o700)
	schema12 := `{
		"schema_version": 12,
		"skills_root": "` + filepath.Join(curDir, "skills") + `",
		"projects": {},
		"presets": {"core": {"seats": ["alpha", "beta"], "description": "Core fleet"}},
		"attachments": {"chat": {"executable": "` + hostBin + `", "timeout_seconds": 5}},
		"providers": {"session_host": {"executable": "` + hostBin + `"}}
	}`
	if err := os.WriteFile(filepath.Join(curDir, "config.json"), []byte(schema12), 0o600); err != nil {
		t.Fatal(err)
	}
	rS12 := DefaultResolver()
	if rS12.LoadErr != nil {
		t.Fatalf("valid schema-12 config with presets/attachments failed DefaultResolver: %v", rS12.LoadErr)
	}
	res, err = rS12.Resolve(config.ProviderRoleSessionHost)
	if err != nil || res.Executable != hostBin {
		t.Fatalf("schema-12 provider resolution failed: exe=%q err=%v", res.Executable, err)
	}
}
