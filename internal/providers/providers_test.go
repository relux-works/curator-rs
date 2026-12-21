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
