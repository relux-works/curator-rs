package machineconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/config"
)

func sample(t *testing.T) (string, *config.Config) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "machine.json")
	raw := []byte(`{"schema_version":1,"skills_root":"./skills","projects":{}}`)
	if e := os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := config.Load(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	return p, c
}

func mustLoad(t *testing.T, p string) *config.Config {
	t.Helper()
	c, e := config.Load(p, nil)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestMachineConfigOperationsAndPromotion(t *testing.T) {
	p, c := sample(t)
	if _, e := SetEnv(c, "credential_store.codex", "file"); e != nil {
		t.Fatalf("2-segment shorthand SetEnv failed: %v", e)
	}
	raw, e := config.ReadRaw(p)
	if e != nil {
		t.Fatal(e)
	}
	if raw["schema_version"] != float64(config.SchemaVersion5) {
		t.Fatalf("schema=%v, want 5", raw["schema_version"])
	}
	v, e := ShowEnv(mustLoad(t, p), "credential_store.*.codex_cli")
	if e != nil || fmt.Sprint(v) != "file" {
		t.Fatalf("show=(%v,%v)", v, e)
	}
	if _, e = SetEnv(mustLoad(t, p), "isolation.team.codex", "isolated"); e != nil {
		t.Fatalf("isolation SetEnv: %v", e)
	}
	if _, e = SetEnv(mustLoad(t, p), "mcp_package_allowlist", `["pkg-a"]`); e != nil {
		t.Fatalf("mcp_package_allowlist SetEnv: %v", e)
	}
	if _, e = UnsetEnv(mustLoad(t, p), "credential_store.codex"); e != nil {
		t.Fatal(e)
	}
}

func TestTopLevelSecretRefusalSchemaPromotionAndAtomicFailure(t *testing.T) {
	p, c := sample(t)
	for _, secret := range []string{"build_ssh", "build_https"} {
		if _, e := ShowTop(c, secret); e == nil || !IsUsageError(e) {
			t.Fatalf("ShowTop(%q) should refuse secret with UsageError: %v", secret, e)
		}
		if _, e := SetTop(c, secret, `{}`); e == nil || !IsUsageError(e) {
			t.Fatalf("SetTop(%q) should refuse secret with UsageError: %v", secret, e)
		}
		if e := UnsetTop(c, secret); e == nil || !IsUsageError(e) {
			t.Fatalf("UnsetTop(%q) should refuse secret with UsageError: %v", secret, e)
		}
	}
	before, _ := os.ReadFile(p)
	if _, e := SetTop(c, "security_posture", "invalid-posture"); e == nil {
		t.Fatal("invalid security_posture accepted")
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("failed SetTop mutated config file on disk")
	}

	got, e := SetTop(c, "security_posture", "hardened")
	if e != nil {
		t.Fatalf("SetTop security_posture: %v", e)
	}
	if got != config.SecurityPostureHardened {
		t.Fatalf("SetTop returned %#v, want hardened", got)
	}
	raw, e := config.ReadRaw(p)
	if e != nil {
		t.Fatal(e)
	}
	if raw["schema_version"] != float64(config.SchemaVersion2) {
		t.Fatalf("schema=%v, want 2", raw["schema_version"])
	}
	got, e = SetTop(mustLoad(t, p), "adapter_mode", "copy")
	if e != nil || got != "copy" {
		t.Fatalf("SetTop adapter_mode = (%v, %v)", got, e)
	}
	if e = UnsetTop(mustLoad(t, p), "adapter_mode"); e != nil {
		t.Fatalf("UnsetTop adapter_mode: %v", e)
	}
	if e = UnsetTop(mustLoad(t, p), "skills_root"); e == nil || !IsUsageError(e) {
		t.Fatalf("UnsetTop required key should fail with UsageError: %v", e)
	}
}

func TestLockedKeysRefusedForTopAndEnv(t *testing.T) {
	p, c := sample(t)
	c.SystemConfigPath = "/etc/haligward/system.json"
	c.Locked = map[string]bool{
		"security_posture":       true,
		"environments.isolation": true,
	}
	if _, e := SetTop(c, "security_posture", "permissive"); e == nil || !strings.Contains(e.Error(), "locked by") {
		t.Fatalf("expected locked error for security_posture, got %v", e)
	}
	if _, e := SetEnv(c, "isolation.*.codex_cli", "shared"); e == nil || !strings.Contains(e.Error(), "locked by") {
		t.Fatalf("expected locked error for isolation, got %v", e)
	}
	_ = p
}

func TestRuntimeOptionsSyncAndEmptyCleanup(t *testing.T) {
	p, c := sample(t)
	enabled := true
	model, err := config.ParseRuntimeModelSpec("model-lead:lead,flagship:xhigh")
	if err != nil {
		t.Fatal(err)
	}
	rt, id, e := SetRuntime(c, "codex", SetRuntimeOptions{
		Enabled:         &enabled,
		CredentialStore: "file",
		Models:          []config.RuntimeModel{model},
		Notes:           "host runtime note",
	})
	if e != nil || id != "codex_cli" || !rt.Enabled || len(rt.AllowedModels) != 1 {
		t.Fatalf("SetRuntime = (%#v, %q, %v)", rt, id, e)
	}
	c = mustLoad(t, p)
	if v, e := ShowEnv(c, "credential_store.*.codex_cli"); e != nil || fmt.Sprint(v) != "file" {
		t.Fatalf("synced credential_store = (%v, %v)", v, e)
	}
	if _, _, e := SetRuntime(c, "codex", SetRuntimeOptions{}); e == nil || !IsUsageError(e) {
		t.Fatalf("empty SetRuntime should fail with UsageError, got %v", e)
	}
	if _, _, e := SetRuntime(c, "codex", SetRuntimeOptions{ClearModels: true, ClearNotes: true}); e != nil {
		t.Fatalf("ClearModels/ClearNotes failed: %v", e)
	}
	c = mustLoad(t, p)
	if len(c.Runtimes["codex_cli"].AllowedModels) != 0 || c.Runtimes["codex_cli"].Notes != "" {
		t.Fatalf("clear did not persist: %#v", c.Runtimes["codex_cli"])
	}
	if _, e := UnsetRuntime(c, "codex"); e != nil {
		t.Fatal(e)
	}
	raw, e := config.ReadRaw(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := raw["runtimes"]; ok {
		t.Fatal("empty runtimes remained on disk")
	}
}

func TestConfiguratorGuideZeroConfigAndConfigured(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	g := BuildConfiguratorGuide(nil, missing, nil)
	if g.Schema != "haligward-configurator-guide/v1" || g.Config.Exists {
		t.Fatalf("unexpected zero-config guide: %+v", g.Config)
	}
	if len(g.Vocabularies.TransitiveSystemModules) != 2 || len(g.Vocabularies.Harnesses) == 0 {
		t.Fatalf("incomplete vocabularies: %+v", g.Vocabularies)
	}
	if _, e := os.Stat(missing); !os.IsNotExist(e) {
		t.Fatalf("guide touched missing config: %v", e)
	}
	md := FormatConfiguratorGuideMarkdown(g)
	if strings.Contains(md, "```json") || !strings.Contains(md, "## Registered Harnesses & Closed Vocabularies") {
		t.Fatalf("guide markdown should be structured markdown, not raw json dump:\n%s", md)
	}

	p, c := sample(t)
	enabled := true
	if _, _, e := SetRuntime(c, "codex", SetRuntimeOptions{Enabled: &enabled, CredentialStore: "file"}); e != nil {
		t.Fatal(e)
	}
	g2 := BuildConfiguratorGuide(mustLoad(t, p), p, nil)
	if !g2.Config.Exists || g2.Summary.Runtimes.EnabledCount != 1 {
		t.Fatalf("configured guide summary mismatch: %+v", g2.Summary.Runtimes)
	}
	encoded, err := json.Marshal(g2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "build_ssh") || strings.Contains(string(encoded), "build_https") {
		t.Fatalf("guide JSON must never leak secret keys: %s", string(encoded))
	}
}
