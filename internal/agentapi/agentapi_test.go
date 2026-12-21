package agentapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/agentquery"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/machineconfig"
)

func setupTestConfig(t *testing.T) (string, *config.Config) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"schema_version":5,"skills_root":"./skills","projects":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p, cfg
}

func TestClientSchemaQueryProjectionBatchingAndSessions(t *testing.T) {
	p, cfg := setupTestConfig(t)
	enabled := true
	mLead, _ := config.ParseRuntimeModelSpec("model-lead:lead,flagship:xhigh")
	mFast, _ := config.ParseRuntimeModelSpec("model-fast:fast:low")
	if _, _, err := machineconfig.SetRuntime(cfg, "codex", machineconfig.SetRuntimeOptions{
		Enabled:         &enabled,
		Binary:          "tool-bin",
		CredentialStore: "file",
		Models:          []config.RuntimeModel{mLead, mFast},
		Notes:           "host runtime note",
	}); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "tool-bin"), []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	sessDir := t.TempDir()
	leadDir := filepath.Join(sessDir, "sample-lead")
	if err := os.MkdirAll(leadDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Include a huge records array to prove sessions() never leaks raw transcripts.
	if err := os.WriteFile(filepath.Join(leadDir, "state.json"), []byte(`{"execution":"sample-lead","adapter":"json-fixture","mode":"headless","input_state":"idle","selection":{"vendor":"google","model":"model-lead","reasoning":"xhigh"},"goal":{"state":"active"},"records":[{"notice":{"prompt":"SECRET_PROMPT_SHOULD_NOT_LEAK"}}]}`), 0600); err != nil {
		t.Fatal(err)
	}

	reloaded, err := config.Load(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := NewClientSchema(ClientOptions{
		Config:               reloaded,
		ConfigPath:           p,
		PathOverride:         &binDir,
		SanctuarySessionsDir: sessDir,
	})

	// 1. schema() includes operations, fields, presets, mutations, guides TOC
	schemaOut, err := ExecuteQuery(s, "schema()", agentquery.HumanReadable)
	if err != nil {
		t.Fatalf("schema(): %v", err)
	}
	var intro map[string]any
	if err := json.Unmarshal(schemaOut, &intro); err != nil {
		t.Fatalf("schema json: %v", err)
	}
	if _, ok := intro["guides"]; !ok {
		t.Fatalf("schema() missing guides TOC: %s", string(schemaOut))
	}

	// 2. Field projection + preset + compact CSV formatting
	compact, err := ExecuteQuery(s, `runtimes(tier=lead) { id binary_available models }`, agentquery.LLMReadable)
	if err != nil {
		t.Fatalf("runtimes compact: %v", err)
	}
	if !strings.HasPrefix(string(compact), "id,binary_available,models\n") || !strings.Contains(string(compact), "codex_cli,true,") {
		t.Fatalf("unexpected compact runtimes:\n%s", string(compact))
	}

	minimal, err := ExecuteQuery(s, `runtimes() { minimal }`, agentquery.LLMReadable)
	if err != nil {
		t.Fatalf("runtimes minimal: %v", err)
	}
	if !strings.HasPrefix(string(minimal), "id,enabled,binary_available,models\n") {
		t.Fatalf("preset minimal failed:\n%s", string(minimal))
	}

	// 3. Semicolon batching across multiple entities
	batch, err := ExecuteQuery(s, `runtimes() { id }; tiers(tier=lead); sessions(active=true); summary()`, agentquery.HumanReadable)
	if err != nil {
		t.Fatalf("batch query: %v", err)
	}
	if strings.Contains(string(batch), "SECRET_PROMPT_SHOULD_NOT_LEAK") {
		t.Fatalf("sessions() leaked raw transcript records:\n%s", string(batch))
	}
	if !strings.Contains(string(batch), `"sample-lead"`) || !strings.Contains(string(batch), `"codex_cli:model-lead"`) {
		t.Fatalf("batch query missing expected entities:\n%s", string(batch))
	}

	// 4. Read/write boundary enforcement
	if _, err := ExecuteQuery(s, `use_profile(profile="default")`, agentquery.LLMReadable); err == nil {
		t.Fatal("q allowed mutation operation")
	}
	if _, _, usageErr, _ := ExecuteMutation(s, `runtimes()`, agentquery.LLMReadable, false, false); usageErr == nil {
		t.Fatal("m allowed read-only operation")
	}

	// 5. Guide rendering (Markdown & JSON)
	md, err := RenderGuide(s, "Haligward Agent Guide", ClientGuideOverview(ClientOptions{Config: reloaded, ConfigPath: p, PathOverride: &binDir}), "", agentquery.LLMReadable)
	if err != nil || !strings.Contains(string(md), "## runtimes") {
		t.Fatalf("RenderGuide markdown: err=%v out=%s", err, string(md))
	}
}

func TestSanctuarySessionsFallsBackToArchonHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	legacy := filepath.Join(home, ".archon", "sanctuary", "sessions", "legacy-session")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "state.json"), []byte(`{"execution":"legacy-session","goal":{"state":"active"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	rows, err := readSanctuarySessions("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["execution"] != "legacy-session" {
		t.Fatalf("legacy sessions = %#v", rows)
	}
}

func TestConfiguratorSchemaQueriesMutationsDryRunConfirmAndEnumHints(t *testing.T) {
	p, cfg := setupTestConfig(t)
	s := NewConfiguratorSchema(ConfiguratorOptions{Config: cfg, ConfigPath: p})

	// 1. Read queries: status, vocabularies, knobs, validate
	out, err := ExecuteQuery(s, `status(); knobs(group=environments) { name lockable }`, agentquery.HumanReadable)
	if err != nil || !strings.Contains(string(out), `"credential_store.<harness>"`) {
		t.Fatalf("configurator batch query: err=%v out=%s", err, string(out))
	}

	// 2. Secret refusal on top()
	out, err = ExecuteQuery(s, `top(key="build_ssh")`, agentquery.HumanReadable)
	if err != nil || !strings.Contains(string(out), "refusing secret key") {
		t.Fatalf("top(build_ssh) should return structured refusal: err=%v out=%s", err, string(out))
	}

	// 3. Layer-1 enum validation returns AllowedValues & Hint recovery
	mOut, ok, usageErr, err := ExecuteMutation(s, `set_credential_store(harness="codex", store="bogus")`, agentquery.HumanReadable, false, false)
	if usageErr != nil || err != nil || ok {
		t.Fatalf("expected structured Ok=false enum failure: ok=%v usageErr=%v err=%v out=%s", ok, usageErr, err, string(mOut))
	}
	if !strings.Contains(string(mOut), `"allowed_values"`) || !strings.Contains(string(mOut), `"keychain"`) {
		t.Fatalf("missing structured enum recovery hints:\n%s", string(mOut))
	}

	// 4. --dry-run does not modify disk
	before, _ := os.ReadFile(p)
	mOut, ok, usageErr, err = ExecuteMutation(s, `set_credential_store(harness="codex", store="file")`, agentquery.HumanReadable, true, false)
	if usageErr != nil || err != nil || !ok || !strings.Contains(string(mOut), `"dry_run": true`) {
		t.Fatalf("dry-run failed: ok=%v usageErr=%v err=%v out=%s", ok, usageErr, err, string(mOut))
	}
	after, _ := os.ReadFile(p)
	if !bytes.Equal(before, after) {
		t.Fatal("--dry-run mutated config on disk")
	}

	// 5. Semicolon-batched mutations reload fresh config between statements!
	mOut, ok, usageErr, err = ExecuteMutation(s,
		`set_top(key="security_posture", value="hardened"); set_runtime(harness="codex", enabled="true", credential_store="file", models="m1:lead:xhigh|m2:fast:low", notes="batch note")`,
		agentquery.HumanReadable, false, false)
	if usageErr != nil || err != nil || !ok {
		t.Fatalf("batch mutation failed: ok=%v usageErr=%v err=%v out=%s", ok, usageErr, err, string(mOut))
	}
	reloaded, err := config.Load(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.EffectiveSecurityPosture() != config.SecurityPostureHardened || len(reloaded.Runtimes["codex_cli"].AllowedModels) != 2 {
		t.Fatalf("batch mutation did not persist both writes: posture=%s runtimes=%#v", reloaded.EffectiveSecurityPosture(), reloaded.Runtimes)
	}

	// 6. Destructive mutation requires --confirm
	_, _, usageErr, _ = ExecuteMutation(s, `unset_runtime(harness="codex")`, agentquery.LLMReadable, false, false)
	if usageErr == nil || !strings.Contains(usageErr.Error(), "--confirm") {
		t.Fatalf("destructive unset_runtime without --confirm should return usageErr, got %v", usageErr)
	}
	mOut, ok, usageErr, err = ExecuteMutation(s, `unset_runtime(harness="codex")`, agentquery.HumanReadable, false, true)
	if usageErr != nil || err != nil || !ok {
		t.Fatalf("confirmed unset_runtime failed: ok=%v usageErr=%v err=%v out=%s", ok, usageErr, err, string(mOut))
	}
}

func TestConfiguratorZeroConfigGuideAndStatus(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.json")
	s := NewConfiguratorSchema(ConfiguratorOptions{Config: nil, ConfigPath: missing})
	out, err := ExecuteQuery(s, `status()`, agentquery.HumanReadable)
	if err != nil || !strings.Contains(string(out), `"exists": false`) {
		t.Fatalf("zero-config status(): err=%v out=%s", err, string(out))
	}
	md, err := RenderGuide(s, "Haligward Configurator Guide", ConfiguratorGuideOverview(ConfiguratorOptions{ConfigPath: missing}), "credential_store", agentquery.LLMReadable)
	if err != nil || !strings.Contains(string(md), "## credential_store") {
		t.Fatalf("zero-config guide(topic=credential_store): err=%v out=%s", err, string(md))
	}
	if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
		t.Fatalf("zero-config queries created config file: %v", statErr)
	}
}

func TestConfiguratorSetEnvDottedSourceSigners(t *testing.T) {
	for _, source := range []string{"github.com/example-org/repo", "gitlab.example.net/a/b/c"} {
		t.Run(source, func(t *testing.T) {
			p, cfg := setupTestConfig(t)
			s := NewConfiguratorSchema(ConfiguratorOptions{Config: cfg, ConfigPath: p})
			knob := "source_signers." + source
			signers := `[{"type":"gpg","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"}]`
			mutation := func(value string, wantOK bool) {
				t.Helper()
				query := fmt.Sprintf("set_env(knob=%q, value=%q)", knob, value)
				out, ok, usageErr, err := ExecuteMutation(s, query, agentquery.HumanReadable, false, false)
				if err != nil || usageErr != nil || ok != wantOK {
					t.Fatalf("set_env ok=%t usage=%v err=%v out=%s", ok, usageErr, err, out)
				}
			}
			mutation(signers, true)
			loaded, err := config.Load(p, nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := machineconfig.ShowEnv(loaded, knob)
			if err != nil || got == nil {
				t.Fatalf("ShowEnv: %v %v", got, err)
			}
			before, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			mutation(`[{"type":"gpg","fingerprint":"invalid"}]`, false)
			after, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("invalid set_env wrote configuration")
			}
			if _, err := machineconfig.UnsetEnv(loaded, knob); err != nil {
				t.Fatal(err)
			}
			loaded, err = config.Load(p, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := machineconfig.ShowEnv(loaded, knob); err != nil || got != nil {
				t.Fatalf("ShowEnv after unset: %v %v", got, err)
			}
		})
	}
}
