package seatprobe_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

func TestSyncAuthDryRunApplyIdempotencySafetyAndZeroLeak(t *testing.T) {
	base := t.TempDir()
	opHome := filepath.Join(base, "operator")
	seatHome := filepath.Join(base, "fleettest")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}

	// Populate operator file-backed credentials (including a symlinked codex auth.json
	// to verify sync-auth dereferences symlinks and writes standalone 0600 files).
	realCodexAuth := filepath.Join(base, "real-codex-auth.json")
	codexSecret := `{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.CODEXSECRET99999"}`
	if err := os.WriteFile(realCodexAuth, []byte(codexSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(opHome, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCodexAuth, filepath.Join(opHome, ".codex", "auth.json")); err != nil {
		t.Fatal(err)
	}

	agyDir := filepath.Join(opHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(filepath.Join(agyDir, "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	agySecret := `{"refresh_token":"AGY_SUPER_SECRET_REFRESH_TOKEN_123456"}`
	if err := os.WriteFile(filepath.Join(agyDir, "antigravity-oauth-token"), []byte(agySecret), 0o600); err != nil {
		t.Fatal(err)
	}
	onboardJSON := `{"onboardingComplete":true,"consumerOnboardingComplete":true}`
	if err := os.WriteFile(filepath.Join(agyDir, "cache", "onboarding.json"), []byte(onboardJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	safety := &seatprobe.SafetyContext{
		CurrentUser:  "root",
		SudoUser:     "realop",
		OperatorHome: opHome,
		LookupUser: func(name string) seatprobe.UserAccount {
			if name == "fleettest" {
				return seatprobe.UserAccount{Exists: true, Username: "fleettest", UID: 505, GID: 20, HomeDir: seatHome}
			}
			return seatprobe.UserAccount{Exists: false, Username: name}
		},
	}

	// 1. Dry-run requires no root, writes nothing, plans codex+agy, prints claude setup-token hint.
	dryRep, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:      "fleettest",
		SeatHome:  seatHome,
		Apply:     false,
		Safety:    safety,
		GetEUID:   func() int { return 501 },
		LookupEnv: func(string) string { return "" },
	})
	if err != nil || !dryRep.OK || dryRep.Applied {
		t.Fatalf("dry-run SyncAuth failed: err=%v rep=%+v", err, dryRep)
	}
	if len(dryRep.Harnesses) != 3 {
		t.Fatalf("expected 3 harnesses, got %d", len(dryRep.Harnesses))
	}
	if dryRep.Harnesses[0].Status != "planned" || dryRep.Harnesses[1].Status != "hint" || dryRep.Harnesses[2].Status != "planned" {
		t.Fatalf("unexpected dry-run statuses: %+v", dryRep.Harnesses)
	}
	if !strings.Contains(dryRep.Harnesses[1].Hint, "claude setup-token") || !strings.Contains(dryRep.Harnesses[1].Hint, "--claude-token-file") {
		t.Fatalf("expected actionable claude setup-token hint, got %q", dryRep.Harnesses[1].Hint)
	}
	if _, statErr := os.Stat(filepath.Join(seatHome, ".curator-seat")); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run must not write files into seatHome")
	}

	// 2. --apply refuses non-root and refuses non-existent seat user.
	if _, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:     "fleettest",
		SeatHome: seatHome,
		Apply:    true,
		Safety:   safety,
		GetEUID:  func() int { return 501 },
	}); err == nil || !strings.Contains(err.Error(), "requires root") {
		t.Fatalf("expected non-root refusal, got %v", err)
	}
	if _, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:     "nosuchseat",
		SeatHome: filepath.Join(base, "nosuchseat"),
		Apply:    true,
		Safety:   safety,
		GetEUID:  func() int { return 0 },
	}); !errors.Is(err, seatprobe.ErrSeatUserNotFound) {
		t.Fatalf("expected ErrSeatUserNotFound, got %v", err)
	}

	// 3. Negative checks on --claude-token-file: refuse overly permissive 0644 and symlink token files.
	badPermTok := filepath.Join(base, "world-readable.tok")
	if err := os.WriteFile(badPermTok, []byte("sk-ant-oat01-TESTTOKEN0123456789\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:       "fleettest",
		SeatHome:   seatHome,
		Harnesses:  []string{"claude"},
		TokenFiles: map[string]string{"claude": badPermTok},
		Apply:      false,
		Safety:     safety,
		LookupEnv:  func(string) string { return "" },
	}); err == nil || !strings.Contains(err.Error(), "chmod 0600") {
		t.Fatalf("expected 0644 token file refusal with chmod 0600 hint, got %v", err)
	}

	goodTokFile := filepath.Join(base, "claude-oauth.tok")
	claudeSecret := "sk-ant-oat01-SUPERSECRETCLAUDEOAUTHTOKEN999999"
	if err := os.WriteFile(goodTokFile, []byte(claudeSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTokFile := filepath.Join(base, "sym.tok")
	_ = os.Symlink(goodTokFile, symTokFile)
	if _, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:       "fleettest",
		SeatHome:   seatHome,
		Harnesses:  []string{"claude"},
		TokenFiles: map[string]string{"claude": symTokFile},
		Apply:      false,
		Safety:     safety,
		LookupEnv:  func(string) string { return "" },
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink token file refusal, got %v", err)
	}

	// Pre-populate an existing claude settings.json key to verify merge preserves existing keys.
	claudeDir := filepath.Join(seatHome, ".curator-seat", "claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{"theme":"dark"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Plant a symlink at codex destination to verify --apply replaces symlinks with real 0600 files.
	codexDir := filepath.Join(seatHome, ".curator-seat", "codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/nonexistent/link", filepath.Join(codexDir, "auth.json"))

	// 4. --apply copies codex, agy (+ onboarding.json to both app-data & gemini_dir), and claude token+settings.
	chowned := map[string][2]int{}
	chownStub := func(path string, uid, gid int) error {
		chowned[path] = [2]int{uid, gid}
		return nil
	}
	applyRep, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:       "fleettest",
		SeatHome:   seatHome,
		TokenFiles: map[string]string{"claude": goodTokFile},
		Apply:      true,
		Safety:     safety,
		GetEUID:    func() int { return 0 },
		LookupEnv:  func(string) string { return "" },
		Chown:      chownStub,
	})
	if err != nil || !applyRep.OK || !applyRep.Applied {
		t.Fatalf("SyncAuth --apply failed: err=%v rep=%+v", err, applyRep)
	}
	for _, h := range applyRep.Harnesses {
		if h.Status != "synced" {
			t.Fatalf("expected harness %s synced, got %+v", h.Name, h)
		}
	}

	// Verify every destination file is a standalone regular 0600 file (zero symlinks!).
	wantFiles := []string{
		filepath.Join(seatHome, ".curator-seat", "codex", "auth.json"),
		filepath.Join(seatHome, ".curator-seat", "claude", ".oauth-token"),
		filepath.Join(seatHome, ".curator-seat", "claude", "settings.json"),
		filepath.Join(seatHome, ".curator-seat", "agy-app-data", "antigravity-oauth-token"),
		filepath.Join(seatHome, ".curator-seat", "agy-app-data", "cache", "onboarding.json"),
		filepath.Join(seatHome, ".curator-seat", "agy", "antigravity-cli", "antigravity-oauth-token"),
		filepath.Join(seatHome, ".curator-seat", "agy", "antigravity-cli", "cache", "onboarding.json"),
	}
	for _, p := range wantFiles {
		info, lerr := os.Lstat(p)
		if lerr != nil {
			t.Fatalf("expected synced file %s, err=%v", p, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			t.Fatalf("synced file %s must be a standalone regular file, mode=%v", p, info.Mode())
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("synced file %s perm = %04o, want 0600", p, info.Mode().Perm())
		}
	}
	// Verify chown was invoked with seat uid=505 gid=20.
	if len(chowned) == 0 {
		t.Fatalf("expected Chown calls for seat-owned dirs/files")
	}
	for p, pair := range chowned {
		if pair != [2]int{505, 20} {
			t.Fatalf("Chown(%s) = %v, want [505 20]", p, pair)
		}
	}

	// Verify claude settings.json preserved "theme":"dark" AND wired env.CLAUDE_CODE_OAUTH_TOKEN.
	rawSettings, err := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsedSettings map[string]any
	if err := json.Unmarshal(rawSettings, &parsedSettings); err != nil {
		t.Fatalf("invalid settings.json: %v", err)
	}
	envMap, _ := parsedSettings["env"].(map[string]any)
	if parsedSettings["theme"] != "dark" || envMap["CLAUDE_CODE_OAUTH_TOKEN"] != claudeSecret {
		t.Fatalf("unexpected merged claude settings.json: %+v", parsedSettings)
	}

	// Verify ZERO secret bytes leak into JSON report or human-rendered stdout.
	rawJSON, _ := json.Marshal(applyRep)
	rendered := seatprobe.RenderSyncAuthReport(applyRep)
	for _, secret := range []string{"CODEXSECRET99999", "AGY_SUPER_SECRET_REFRESH_TOKEN_123456", claudeSecret} {
		if strings.Contains(string(rawJSON), secret) || strings.Contains(rendered, secret) {
			t.Fatalf("secret %q leaked into sync-auth output!", secret)
		}
	}

	// 5. Idempotent second --apply skips every unchanged file via SHA-256!
	rep2, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:       "fleettest",
		SeatHome:   seatHome,
		TokenFiles: map[string]string{"claude": goodTokFile},
		Apply:      true,
		Safety:     safety,
		GetEUID:    func() int { return 0 },
		LookupEnv:  func(string) string { return "" },
		Chown:      chownStub,
	})
	if err != nil || !rep2.OK {
		t.Fatalf("second idempotent SyncAuth failed: err=%v rep=%+v", err, rep2)
	}
	for _, h := range rep2.Harnesses {
		if h.Status != "up_to_date" {
			t.Fatalf("expected harness %s up_to_date on second apply, got %+v", h.Name, h)
		}
	}

	// 6. Env fallback works for claude when --claude-token-file is omitted.
	envRep, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:      "fleettest",
		SeatHome:  seatHome,
		Harnesses: []string{"claude"},
		Apply:     false,
		Safety:    safety,
		LookupEnv: func(k string) string {
			if k == "CLAUDE_CODE_OAUTH_TOKEN" {
				return claudeSecret
			}
			return ""
		},
	})
	if err != nil || !envRep.OK || envRep.Harnesses[0].Status != "up_to_date" {
		t.Fatalf("expected CLAUDE_CODE_OAUTH_TOKEN env fallback to match up_to_date, err=%v rep=%+v", err, envRep)
	}
	if strings.Contains(seatprobe.RenderSyncAuthReport(envRep), claudeSecret) {
		t.Fatalf("env fallback leaked secret token!")
	}
}
