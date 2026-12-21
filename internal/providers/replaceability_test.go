package providers_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/launchspec"
	"github.com/relux-works/curator-rs/internal/providers"
	"github.com/relux-works/curator-rs/internal/seatprobe"
)

func writeMockBin(t *testing.T, dir, name, script string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestDropInMockProviderReplaceability proves SPEC-007 (HW-PROV-009): all 5
// pluggable provider roles (figantheon, figantuary, figaseat, figaproxy,
// figafw) replace default haligward-* executables cleanly via machine config
// or env overrides without modifying Haligward code.
func TestDropInMockProviderReplaceability(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX shell mock executables")
	}
	dir := t.TempDir()

	figantheon := writeMockBin(t, dir, "figantheon", `
cmd="$1"; shift
case "$cmd" in
  capabilities)
    printf '{"protocol":"runtime-provider/v1","provider":"figantheon","default_id":"codex_cli","harnesses":[{"id":"codex_cli"}]}\n'
    ;;
  drift)
    printf '{"protocol":"runtime-provider/v1","provider":"figantheon","report":{"checked_at":"2026-12-03T00:00:00Z","healthy":true,"error_count":0,"warn_count":0,"harnesses":[{"system":"codex","installed":true,"binary":"/mock/codex","detected_release":"0.172.0","status":"ok","findings":[]}]}}\n'
    ;;
  launch-compile)
    cat >/dev/null
    printf '{"protocol":"runtime-provider/v1","provider":"figantheon","system":"codex","binary":"/mock/fig-codex","argv":["-m","fig-model"],"env":["FIGANTHEON=1"],"env_overlay":{"FIGANTHEON":"1"},"home":"/tmp/fig-home","tool_release":"0.172.0","permission_mode":"native","banner":"seat=mock harness=codex_cli model=fig-model [figantheon]"}\n'
    ;;
  *)
    printf '{"protocol":"runtime-provider/v1","error":{"code":"unknown_subcommand","message":"bad cmd"}}\n'
    exit 1
    ;;
esac
`)

	figantuary := writeMockBin(t, dir, "figantuary", `
printf '{"code":"ok","provider":"figantuary","args":"%s"}\n' "$*"
`)

	figaseat := writeMockBin(t, dir, "figaseat", `
printf '{"ok":true,"provider":"figaseat","op":"%s"}\n' "$1"
`)

	figaproxy := writeMockBin(t, dir, "figaproxy", `
printf '{"ok":true,"provider":"figaproxy","op":"%s"}\n' "$1"
`)

	figafw := writeMockBin(t, dir, "figafw", `
printf '{"ok":true,"provider":"figafw","dry_run":true,"op":"%s"}\n' "$1"
`)

	// Write a real config.json using schema_version 12 with all 5 mock providers.
	cfgPath := filepath.Join(dir, "config.json")
	cfgPayload := map[string]any{
		"schema_version": config.SchemaVersion12,
		"skills_root":    filepath.Join(dir, "skills"),
		"projects":       map[string]any{},
		"providers": map[string]any{
			config.ProviderRoleRuntimeProvider: map[string]any{"executable": figantheon, "enabled": true},
			config.ProviderRoleSessionHost:     map[string]any{"executable": figantuary, "enabled": true},
			config.ProviderRoleSeatProvider:    map[string]any{"executable": figaseat, "enabled": true},
			config.ProviderRoleCapabilityProxy: map[string]any{"executable": figaproxy, "enabled": true},
			config.ProviderRoleEgressFirewall:  map[string]any{"executable": figafw, "enabled": true},
		},
	}
	rawCfg, _ := json.Marshal(cfgPayload)
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath, nil)
	if err != nil {
		t.Fatalf("config.Load v12 providers: %v", err)
	}

	res := &providers.Resolver{Config: cfg, Getenv: func(string) string { return "" }}
	ctx := context.Background()

	// 1. figantheon replaces runtime_provider across capabilities, drift, launch-compile.
	caps, err := res.Capabilities(ctx, "")
	if err != nil || caps["provider"] != "figantheon" {
		t.Fatalf("figantheon capabilities failed: %v %+v", err, caps)
	}
	rep, err := res.Drift(ctx, "codex", false, nil)
	if err != nil || !rep.Healthy || len(rep.Harnesses) != 1 || rep.Harnesses[0].Binary != "/mock/codex" {
		t.Fatalf("figantheon drift failed: %v %+v", err, rep)
	}
	spec := launchspec.LaunchSpec{Version: launchspec.CurrentVersion, Seat: "mock", Harness: "codex"}
	plan, err := res.LaunchCompile(ctx, providers.LaunchCompileRequest{Spec: &spec})
	if err != nil || plan.Provider != "figantheon" || plan.Binary != "/mock/fig-codex" || !strings.Contains(plan.Banner, "[figantheon]") {
		t.Fatalf("figantheon launch-compile failed: %v %+v", err, plan)
	}

	// 2. figantuary replaces session_host (both via Resolver and seatprobe.FindOperatorSanctuaryBinary).
	var shOut map[string]any
	if err := res.RunJSON(ctx, config.ProviderRoleSessionHost, []string{"status", "--socket", "/tmp/x.sock"}, nil, "", &shOut); err != nil || shOut["provider"] != "figantuary" {
		t.Fatalf("figantuary session_host failed: %v %+v", err, shOut)
	}
	t.Setenv("CURATOR_SESSION_HOST", figantuary)
	foundHost, err := seatprobe.FindOperatorSanctuaryBinary()
	if err != nil || foundHost != figantuary {
		t.Fatalf("seatprobe.FindOperatorSanctuaryBinary ignored CURATOR_SESSION_HOST: got %q err=%v", foundHost, err)
	}

	// 3. figaseat replaces seat_provider.
	var seatOut map[string]any
	if err := res.RunJSON(ctx, config.ProviderRoleSeatProvider, []string{"status"}, nil, "", &seatOut); err != nil || seatOut["provider"] != "figaseat" {
		t.Fatalf("figaseat seat_provider failed: %v %+v", err, seatOut)
	}

	// 4. figaproxy replaces capability_proxy.
	var proxyOut map[string]any
	if err := res.RunJSON(ctx, config.ProviderRoleCapabilityProxy, []string{"health"}, nil, "", &proxyOut); err != nil || proxyOut["provider"] != "figaproxy" {
		t.Fatalf("figaproxy capability_proxy failed: %v %+v", err, proxyOut)
	}

	// 5. figafw replaces egress_firewall.
	var fwOut map[string]any
	if err := res.RunJSON(ctx, config.ProviderRoleEgressFirewall, []string{"plan"}, nil, "", &fwOut); err != nil || fwOut["provider"] != "figafw" {
		t.Fatalf("figafw egress_firewall failed: %v %+v", err, fwOut)
	}
}
