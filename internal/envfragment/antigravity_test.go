package envfragment

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/envregistry"
)

func TestAntigravityFragmentV7(t *testing.T) {
	adapter, err := envregistry.ByID(envregistry.Antigravity)
	if err != nil {
		t.Fatal(err)
	}
	envRoot := filepath.Join(t.TempDir(), "environments")
	home := filepath.Join(envRoot, "team", "antigravity")
	mcpPath := filepath.Join(home, "config", "mcp_config.json")
	f := &Fragment{
		Environment: envregistry.Antigravity,
		Profile:     "team",
		LockSHA256:  strings.Repeat("a", 64),
		Permissions: Permissions{Mode: "native", Locked: false, Source: "default"},
		Winner:      "higher-weight",
		Placement:   "winner-last",
		Home:        &HomeBinding{Path: home, Transport: envregistry.HomeTransportFlag},
		Env:         map[string]string{"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "true"},
		CredentialStore: &CredentialStore{
			Selection: envregistry.CredentialStoreFile,
		},
		MCP: &MCP{
			Path:     mcpPath,
			EnvNames: []string{"GITHUB_TOKEN"},
			Channels: []envregistry.Channel{*adapter.MCP},
		},
	}
	if err := CheckBoundary(adapter, envRoot, f); err != nil {
		t.Fatalf("CheckBoundary valid v7: %v", err)
	}
	raw, err := f.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc["fragment"] != VersionV7 {
		t.Fatalf("fragment = %v, want %s", doc["fragment"], VersionV7)
	}
	homeObj, ok := doc["home"].(map[string]any)
	if !ok || homeObj["path"] != home || homeObj["transport"] != "flag" {
		t.Fatalf("unexpected home object: %v", doc["home"])
	}

	// Fail closed for env and shell formats with zero bytes.
	if out, err := f.RenderEnvFormat(adapter); err == nil || len(out) != 0 || !strings.Contains(err.Error(), envregistry.DiagFlagHomeUnsupported) {
		t.Fatalf("RenderEnvFormat = (%q, %v), want %s with 0 bytes", string(out), err, envregistry.DiagFlagHomeUnsupported)
	}
	if out, err := f.RenderShellFormat(adapter); err == nil || len(out) != 0 || !strings.Contains(err.Error(), envregistry.DiagFlagHomeUnsupported) {
		t.Fatalf("RenderShellFormat = (%q, %v), want %s with 0 bytes", string(out), err, envregistry.DiagFlagHomeUnsupported)
	}

	// Negative boundary cases.
	badDotGemini := *f
	badDotGemini.Home = &HomeBinding{Path: filepath.Join(envRoot, "team", ".gemini"), Transport: envregistry.HomeTransportFlag}
	badDotGemini.MCP = nil
	if err := CheckBoundary(adapter, envRoot, &badDotGemini); err == nil {
		t.Fatal("accepted .gemini managed home basename")
	}

	badEnv := *f
	badEnv.Env = map[string]string{"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "false"}
	if err := CheckBoundary(adapter, envRoot, &badEnv); err == nil {
		t.Fatal("accepted false force-file env")
	}

	keychain := *f
	keychain.Env = map[string]string{}
	keychain.CredentialStore = &CredentialStore{Selection: envregistry.CredentialStoreKeychain}
	if err := CheckBoundary(adapter, envRoot, &keychain); err != nil {
		t.Fatalf("rejected keychain with empty env: %v", err)
	}
	keychainWithForceFile := keychain
	keychainWithForceFile.Env = map[string]string{"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "true"}
	if err := CheckBoundary(adapter, envRoot, &keychainWithForceFile); err == nil || !strings.Contains(err.Error(), envregistry.DiagCredentialStoreUnsupported) {
		t.Fatalf("accepted keychain with force-file env: %v", err)
	}
	fileWithoutForce := *f
	fileWithoutForce.Env = map[string]string{}
	if err := CheckBoundary(adapter, envRoot, &fileWithoutForce); err == nil || !strings.Contains(err.Error(), envregistry.DiagCredentialStoreUnsupported) {
		t.Fatalf("accepted file without force-file env: %v", err)
	}
	native := *f
	native.CredentialStore = &CredentialStore{Selection: envregistry.CredentialStoreNative}
	if err := CheckBoundary(adapter, envRoot, &native); err == nil || !strings.Contains(err.Error(), envregistry.DiagCredentialStoreUnsupported) {
		t.Fatalf("accepted native credential store in flag-home fragment: %v", err)
	}

	badPrompt := *f
	badPrompt.SystemPrompt = &SystemPrompt{Path: filepath.Join(home, ".agent-context", "system-prompt.md")}
	if err := CheckBoundary(adapter, envRoot, &badPrompt); err == nil {
		t.Fatal("accepted system_prompt on antigravity")
	}

	badMCP := *f
	badMCP.MCP = &MCP{Path: filepath.Join(home, "wrong.json"), EnvNames: []string{}, Channels: []envregistry.Channel{*adapter.MCP}}
	if err := CheckBoundary(adapter, envRoot, &badMCP); err == nil {
		t.Fatal("accepted mismatched mcp.path")
	}
}
