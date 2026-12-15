package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatprobe"
)

func TestCLIInitProvisionDestroyPlanAndProbeConfig(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "seat.json")
	var out, errBuf bytes.Buffer

	// 1. init writes starter SeatConfig JSON (defaults home to /opt/haligward/seats/<seat>).
	if code := run([]string{"init", "--user", "fleettest", "--out", cfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("init exit=%d stderr=%s", code, errBuf.String())
	}
	loaded, err := seatprobe.LoadSeatConfig(cfgPath)
	if err != nil || loaded.User != "fleettest" || loaded.Home != "/opt/haligward/seats/fleettest" {
		t.Fatalf("loaded config err=%v cfg=%+v", err, loaded)
	}

	// 1b. init --seat defaults user=hw-<seat> and home=/opt/haligward/seats/<seat> (plus --seats-root override).
	seatCfgPath := filepath.Join(t.TempDir(), "hw-seat.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", "--seat", "fleettest", "--out", seatCfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("init --seat exit=%d stderr=%s", code, errBuf.String())
	}
	seatLoaded, err := seatprobe.LoadSeatConfig(seatCfgPath)
	if err != nil || seatLoaded.Seat != "fleettest" || seatLoaded.User != "hw-fleettest" || seatLoaded.Home != "/opt/haligward/seats/fleettest" {
		t.Fatalf("loaded --seat config err=%v cfg=%+v", err, seatLoaded)
	}
	customSeatCfgPath := filepath.Join(t.TempDir(), "custom-seat.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", "--seat", "lab", "--seats-root", "/srv/haligward/seats", "--out", customSeatCfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("init --seat --seats-root exit=%d stderr=%s", code, errBuf.String())
	}
	customLoaded, err := seatprobe.LoadSeatConfig(customSeatCfgPath)
	if err != nil || customLoaded.User != "hw-lab" || customLoaded.Home != "/srv/haligward/seats/lab" {
		t.Fatalf("loaded custom --seats-root config err=%v cfg=%+v", err, customLoaded)
	}

	// 2. create (primary) + provision (alias) --config (dry-run by default).
	for _, sub := range []string{"create", "provision"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{sub, "--config", cfgPath}, &out, &errBuf); code != 0 {
			t.Fatalf("%s dry-run exit=%d stderr=%s", sub, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "DRY-RUN") || !strings.Contains(out.String(), "sysadminctl -addUser fleettest") || !strings.Contains(out.String(), "ensure_harness_dirs") || !strings.Contains(out.String(), "sync_bins") || !strings.Contains(out.String(), "write_zshenv") {
			t.Fatalf("unexpected %s dry-run output:\n%s", sub, out.String())
		}
	}

	// 2b. sync-bins --config (dry-run by default) --json.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync-bins", "--config", cfgPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync-bins dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	var syncRep seatprobe.SyncBinsReport
	if err := json.Unmarshal(out.Bytes(), &syncRep); err != nil {
		t.Fatalf("sync-bins dry-run invalid JSON: %v\n%s", err, out.String())
	}
	if syncRep.Applied || syncRep.DestDir != seatprobe.SharedBinDir || len(syncRep.Items) != 7 {
		t.Fatalf("unexpected sync-bins report: %+v", syncRep)
	}

	// 3. delete (primary) + destroy (alias) --config (dry-run by default; warns about missing marker).
	for _, sub := range []string{"delete", "destroy"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{sub, "--config", cfgPath}, &out, &errBuf); code != 0 {
			t.Fatalf("%s dry-run exit=%d stderr=%s", sub, code, errBuf.String())
		}
		if !strings.Contains(out.String(), "DRY-RUN") || !strings.Contains(out.String(), "HARD-REFUSE") {
			t.Fatalf("unexpected %s dry-run output:\n%s", sub, out.String())
		}
	}

	// 4. delete --config --apply refuses cleanly without marker.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"delete", "--config", cfgPath, "--apply"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected delete --apply without marker to exit 1, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// 5. plan --config + flag override.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"plan", "--config", cfgPath, "--user", "fleetoverride"}, &out, &errBuf); code != 0 {
		t.Fatalf("plan --config exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "sysadminctl -addUser fleetoverride") {
		t.Fatalf("expected flag override user=fleetoverride in plan output:\n%s", out.String())
	}

	// 6. probe --config --call-timeout --quiet --dry-run --json (pure stdout JSON, zero stderr noise).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"probe", "--config", cfgPath, "--call-timeout", "10s", "--quiet", "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("probe dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr with --quiet --dry-run, got %q", errBuf.String())
	}
	var rep seatprobe.ProbeReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("probe dry-run invalid JSON: %v\n%s", err, out.String())
	}
	if !rep.DryRun || rep.User != "fleettest" || len(rep.Harnesses) != 3 || len(rep.DevTools) != 3 {
		t.Fatalf("unexpected probe report: %+v", rep)
	}

	// 7. Negative checks: reserved users & unknown subcommand.
	for _, badUser := range []string{"root", "daemon", "nobody", "_svc"} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"provision", "--user", badUser}, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for provision --user %s, got %d", badUser, code)
		}
		if code := run([]string{"destroy", "--user", badUser}, &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for destroy --user %s, got %d", badUser, code)
		}
	}
	if code := run([]string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}

	// 8. Plugins config dry-run on create & delete, plus fail-closed verify on missing seat user.
	plugCfgPath := filepath.Join(t.TempDir(), "seat-plugins.json")
	plugCfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		User:    "nonexistseat",
		Home:    "/Users/nonexistseat",
		Plugins: &seatprobe.SeatPluginsConfig{
			GitHub: &seatprobe.GitHostPluginConfig{Repos: []string{"example-org/sample-repo"}, Clone: true},
			GitLab: &seatprobe.GitHostPluginConfig{Host: "git.example.test", Repos: []string{"corp-a/sub/repo"}},
		},
	}.WithDefaults()
	if err := seatprobe.SaveSeatConfig(plugCfgPath, plugCfg, true); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"create", "--config", plugCfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("create with plugins dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Seat Plugin [github]") || !strings.Contains(out.String(), "Seat Plugin [gitlab]") || !strings.Contains(out.String(), "hwproxy_dummy_git") || strings.Contains(out.String(), "deploy-key add") {
		t.Fatalf("expected zero-secret github + gitlab plugin plans in create dry-run:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"delete", "--config", plugCfgPath}, &out, &errBuf); code != 0 {
		t.Fatalf("delete with plugins dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "zero_secret_revoke") {
		t.Fatalf("expected zero-secret revoke notice in delete dry-run:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify", "--config", plugCfgPath}, &out, &errBuf); code != 1 {
		t.Fatalf("expected verify on nonexistent seat to fail closed (exit 1), got %d", code)
	}

	// 9. login subcommand: dry-run JSON/text for all 3 harnesses + validation + fail-closed missing seat.
	for _, tc := range []struct {
		harness  string
		wantText string
	}{
		{"codex", "login --device-auth"},
		{"claude", "auth login"},
		{"agy", "--gemini_dir /opt/haligward/seats/fleettest/.haligward-seat/agy"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"login", "--config", cfgPath, "--harness", tc.harness, "--dry-run"}, &out, &errBuf); code != 0 {
			t.Fatalf("login --dry-run %s exit=%d stderr=%s", tc.harness, code, errBuf.String())
		}
		if !strings.Contains(out.String(), tc.wantText) || !strings.Contains(out.String(), "DRY-RUN") {
			t.Fatalf("unexpected login dry-run output for %s:\n%s", tc.harness, out.String())
		}
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"login", "--config", cfgPath, "--harness", "codex", "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("login --dry-run --json exit=%d stderr=%s", code, errBuf.String())
	}
	var loginPlan seatprobe.LoginPlan
	if err := json.Unmarshal(out.Bytes(), &loginPlan); err != nil || !loginPlan.DryRun || loginPlan.Harness != "codex" {
		t.Fatalf("invalid login JSON plan: err=%v plan=%+v raw=%s", err, loginPlan, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"login", "--config", cfgPath}, &out, &errBuf); code != 2 {
		t.Fatalf("expected login without --harness to exit 2, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"login", "--config", plugCfgPath, "--harness", "codex"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected live login on nonexistent seat to fail closed (exit 1), got %d (err=%s)", code, errBuf.String())
	}

	// 10. sync-auth subcommand: dry-run JSON/text with --claude-token-file + hint when absent.
	opHome := filepath.Join(t.TempDir(), "op")
	_ = os.MkdirAll(filepath.Join(opHome, ".codex"), 0o700)
	_ = os.WriteFile(filepath.Join(opHome, ".codex", "auth.json"), []byte(`{"token":"secret"}`), 0o600)
	tokPath := filepath.Join(t.TempDir(), "claude.tok")
	_ = os.WriteFile(tokPath, []byte("sk-ant-oat01-CLITESTSECRETTOKEN123456\n"), 0o600)

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync-auth", "--config", cfgPath, "--operator-home", opHome, "--claude-token-file", tokPath, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sync-auth dry-run --json exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "sk-ant-oat01-CLITESTSECRETTOKEN123456") {
		t.Fatalf("sync-auth CLI leaked token into JSON stdout!")
	}
	var syncAuthRep seatprobe.SyncAuthReport
	if err := json.Unmarshal(out.Bytes(), &syncAuthRep); err != nil || syncAuthRep.Applied || !syncAuthRep.OK || len(syncAuthRep.Harnesses) != 3 {
		t.Fatalf("unexpected sync-auth report: err=%v rep=%+v raw=%s", err, syncAuthRep, out.String())
	}
	if syncAuthRep.Harnesses[1].Status != "planned" {
		t.Fatalf("expected claude planned with --claude-token-file, got %+v", syncAuthRep.Harnesses[1])
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync-auth", "--config", cfgPath, "--operator-home", opHome}, &out, &errBuf); code != 0 {
		t.Fatalf("sync-auth dry-run without token exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "claude setup-token") || !strings.Contains(out.String(), "--claude-token-file") {
		t.Fatalf("expected setup-token hint in sync-auth text output:\n%s", out.String())
	}

	// 11. sanctuary start --config --dry-run --json + legacy /Users/fleettest delete dry-run compatibility.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sanctuary", "start", "--config", seatCfgPath, "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sanctuary start --dry-run --json exit=%d stderr=%s", code, errBuf.String())
	}
	var sancRes seatprobe.SanctuaryStartResult
	if err := json.Unmarshal(out.Bytes(), &sancRes); err != nil || !sancRes.DryRun || sancRes.User != "hw-fleettest" || sancRes.Socket != "/opt/haligward/run/fleettest/host.sock" {
		t.Fatalf("unexpected sanctuary dry-run result: err=%v res=%+v raw=%s", err, sancRes, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"delete", "--user", "fleettest", "--home", "/Users/fleettest"}, &out, &errBuf); code != 0 {
		t.Fatalf("legacy delete dry-run exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "home=/Users/fleettest") {
		t.Fatalf("expected legacy /Users/fleettest preserved on delete:\n%s", out.String())
	}
}

// HW-SEAT2-010: CLI contract tests for apply, remove, proxy-apply, proxy-remove, and exit codes 0|2.
func TestApplyCLIV2Contracts(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "v2.json")
	raw := `{
  "version": "seat-config/v2",
  "seat": "clidemo",
  "user": "hw-clidemo",
  "home": "/opt/haligward/seats/clidemo",
  "runtime": {
    "command": ["/opt/haligward/bin/haligward", "status"]
  },
  "proxy": {
    "listen_port": 18555,
    "block_unknown": true
  }
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	// 1. remove without --confirm exits 2 (confirmation_required).
	if code := run([]string{"remove", "--seat", "clidemo", "--json"}, &out, &errBuf); code != 2 {
		t.Fatalf("remove without --confirm exit=%d want 2 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var remRep seatprobe.RemoveReport
	if err := json.Unmarshal(out.Bytes(), &remRep); err != nil || remRep.OK {
		t.Fatalf("invalid remove refusal JSON: err=%v rep=%+v", err, remRep)
	}

	// 2. remove --dry-run exits 0 with zero host writes.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"remove", "--seat", "clidemo", "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("remove --dry-run exit=%d want 0 (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// 3. proxy-remove without --confirm exits 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"proxy-remove", "--seat", "clidemo", "--json"}, &out, &errBuf); code != 2 {
		t.Fatalf("proxy-remove without --confirm exit=%d want 2 (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// 4. proxy-apply --dry-run exits 0 (when run as non-root) and prints gui/<uid>.
	if os.Geteuid() != 0 {
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"proxy-apply", "--config", cfgPath, "--dry-run", "--json"}, &out, &errBuf); code != 0 {
			t.Fatalf("proxy-apply --dry-run exit=%d want 0 (out=%s err=%s)", code, out.String(), errBuf.String())
		}
		var pRep seatprobe.ProxyApplyReport
		if err := json.Unmarshal(out.Bytes(), &pRep); err != nil || !pRep.OK || pRep.Status != "dry_run" || !strings.HasPrefix(pRep.LaunchDomain, "gui/") {
			t.Fatalf("unexpected proxy-apply dry-run report: err=%v rep=%+v", err, pRep)
		}
	}

	// 5. apply without --config exits 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"apply", "--json"}, &out, &errBuf); code != 2 {
		t.Fatalf("apply without --config exit=%d want 2 (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// 6. Help text documents apply, remove, proxy-apply, proxy-remove.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit=%d", code)
	}
	for _, cmd := range []string{"apply", "remove", "proxy-apply", "proxy-remove"} {
		if !strings.Contains(out.String(), "haligward-seat "+cmd) {
			t.Fatalf("--help missing subcommand %q", cmd)
		}
	}

	// 7. P1-6 & P1-7: Legacy zero-secret and create reject seat-config/v2 cleanly (exit 2).
	for _, sub := range [][]string{
		{"zero-secret", "--config", cfgPath},
		{"create", "--config", cfgPath},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(sub, &out, &errBuf); code != 2 {
			t.Fatalf("%v on v2 config exit=%d want 2 (out=%s err=%s)", sub, code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), seatprobe.ErrCodeV1V2Mismatch) {
			t.Fatalf("%v expected %s in stderr, got %q", sub, seatprobe.ErrCodeV1V2Mismatch, errBuf.String())
		}
	}

	// 8. NEW-04 & NEW-05: sync-bins rejects v2 configs (exit 2 v1_v2_field_mismatch) AND
	//    preserves legacy exit 2 on invalid harness in v1 dry-run!
	emptyDest := filepath.Join(tmp, "empty-dest")
	if err := os.MkdirAll(emptyDest, 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync-bins", "--config", cfgPath, "--dest", emptyDest, "--json"}, &out, &errBuf); code != 2 {
		t.Fatalf("sync-bins v2 exit=%d want 2 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), seatprobe.ErrCodeV1V2Mismatch) {
		t.Fatalf("sync-bins v2 expected %s, got out=%q err=%q", seatprobe.ErrCodeV1V2Mismatch, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync-bins", "--harnesses", "bogus-unknown-harness", "--dest", emptyDest}, &out, &errBuf); code != 2 {
		t.Fatalf("sync-bins invalid harness dry-run exit=%d want 2 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	// R3-04 & R4-03: legacy v1 sync-bins --apply with invalid harness preserves exit 1
	// while v2 apply/proxy-apply unknown harness preserves typed usage exit 2!
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync-bins", "--apply", "--harnesses", "bogus-unknown-harness", "--dest", emptyDest}, &out, &errBuf); code != 1 {
		t.Fatalf("sync-bins invalid harness --apply exit=%d want 1 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	badHarnessCfgPath := filepath.Join(tmp, "v2-badharness.json")
	badHarnessRaw := strings.Replace(raw, `"seat": "clidemo",`, `"seat": "clidemo", "harnesses": ["bogus-unknown-harness"],`, 1)
	if err := os.WriteFile(badHarnessCfgPath, []byte(badHarnessRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range [][]string{
		{"apply", "--config", badHarnessCfgPath, "--dry-run", "--json"},
		{"proxy-apply", "--config", badHarnessCfgPath, "--dry-run", "--json"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(sub, &out, &errBuf); code != 2 {
			t.Fatalf("R4-03 %v unknown harness exit=%d want 2 (out=%s err=%s)", sub, code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String()+errBuf.String(), "unknown harness") {
			t.Fatalf("R4-03 %v expected unknown harness message, got out=%q err=%q", sub, out.String(), errBuf.String())
		}
	}

	// R4-06: CLI apply --dry-run reports claim-first execution step order!
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"apply", "--config", cfgPath, "--dry-run", "--json", "--registry-dir", "/opt/haligward/etc/seats-dry-test-nonexistent", "--claims-dir", "/opt/haligward/etc/claims-dry-test-nonexistent"}, &out, &errBuf); code != 0 {
		t.Fatalf("R4-06 apply --dry-run exit=%d want 0 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var dryApplyRep seatprobe.ApplyReport
	if err := json.Unmarshal(out.Bytes(), &dryApplyRep); err != nil || !dryApplyRep.OK || len(dryApplyRep.Steps) < 4 {
		t.Fatalf("R4-06 invalid apply --dry-run JSON: err=%v rep=%+v raw=%s", err, dryApplyRep, out.String())
	}
	if dryApplyRep.Steps[0].Name != "preflight" || dryApplyRep.Steps[1].Name != "publish_claim" || dryApplyRep.Steps[2].Name != "sync_bins" || dryApplyRep.Steps[3].Name != "reconcile_identity_v2" {
		t.Fatalf("R4-06 dry-run step order mismatch: %+v", dryApplyRep.Steps)
	}

	// 9. P1-4: sanctuary start/status/stop preserve typed exit 2 on sun_path > 100B!
	longSockCfgPath := filepath.Join(tmp, "v2-longsock.json")
	longSock := "/opt/haligward/r/" + strings.Repeat("a", 85) + ".sock"
	longRaw := strings.Replace(raw, `"command": ["/opt/haligward/bin/haligward", "status"]`,
		`"socket": "`+longSock+`", "command": ["/opt/haligward/bin/haligward", "status"]`, 1)
	if err := os.WriteFile(longSockCfgPath, []byte(longRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, sub := range [][]string{
		{"sanctuary", "start", "--config", longSockCfgPath},
		{"sanctuary", "status", "--socket", longSock},
		{"sanctuary", "stop", "--socket", longSock},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(sub, &out, &errBuf); code != 2 {
			t.Fatalf("%v >100B socket exit=%d want 2 (out=%s err=%s)", sub, code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), seatprobe.ErrCodeUnixSocketPathTooLong) {
			t.Fatalf("%v expected %s, got %q", sub, seatprobe.ErrCodeUnixSocketPathTooLong, errBuf.String())
		}
	}

	// 10. P1-16, NEW-03 & P2-1: Registered-seat v2 dispatch via trusted registry reader (0700/0600),
	//     preserving custom registered user/home, blocking seat-name-only zero-secret/create on registered v2,
	//     propagating lookup errors on unsafe/corrupt manifests, PLUS CLI JSON exit 1 & exit 3.
	regDir := filepath.Join(tmp, "seats")
	if err := os.MkdirAll(regDir, 0o700); err != nil {
		t.Fatal(err)
	}
	customRaw := strings.Replace(raw, `"user": "hw-clidemo"`, `"user": "hw-customuser"`, 1)
	customRaw = strings.Replace(customRaw, `"home": "/opt/haligward/seats/clidemo"`, `"home": "/opt/haligward/seats/customhome"`, 1)
	if err := os.WriteFile(filepath.Join(regDir, "clidemo.json"), []byte(customRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	// sanctuary start --seat clidemo --registry-dir <regDir> --dry-run --json preserves custom user & v2 defaults!
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sanctuary", "start", "--seat", "clidemo", "--registry-dir", regDir, "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sanctuary start registered v2 exit=%d want 0 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var regSanc seatprobe.SanctuaryStartResult
	if err := json.Unmarshal(out.Bytes(), &regSanc); err != nil || regSanc.User != "hw-customuser" || !strings.HasSuffix(regSanc.Socket, "/sanctuary/host.sock") || !strings.HasSuffix(regSanc.SanctuaryHome, "/customhome/.sanctuary") {
		t.Fatalf("expected registered v2 custom identity + sanctuary defaults, err=%v res=%+v raw=%s", err, regSanc, out.String())
	}

	// NEW-03 & P1-16: Seat-name-only AND normalized alias (--seat hw-clidemo, --user hw-clidemo)
	// against registered v2 seat MUST fail closed on legacy writers and dispatch to v2 on sanctuary!
	for _, sub := range [][]string{
		{"zero-secret", "--seat", "clidemo", "--registry-dir", regDir},
		{"zero-secret", "--seat", "hw-clidemo", "--registry-dir", regDir},
		{"zero-secret", "--user", "hw-clidemo", "--registry-dir", regDir},
		{"create", "--seat", "clidemo", "--registry-dir", regDir},
		{"create", "--seat", "hw-clidemo", "--registry-dir", regDir},
		{"create", "--user", "hw-clidemo", "--registry-dir", regDir},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(sub, &out, &errBuf); code != 2 {
			t.Fatalf("normalized %v on registered v2 exit=%d want 2 (out=%s err=%s)", sub, code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), seatprobe.ErrCodeV1V2Mismatch) {
			t.Fatalf("normalized %v expected %s, got %q", sub, seatprobe.ErrCodeV1V2Mismatch, errBuf.String())
		}
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sanctuary", "start", "--user", "hw-clidemo", "--registry-dir", regDir, "--dry-run", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("sanctuary start --user hw-clidemo registered v2 exit=%d want 0 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var aliasSanc seatprobe.SanctuaryStartResult
	if err := json.Unmarshal(out.Bytes(), &aliasSanc); err != nil || !strings.HasSuffix(aliasSanc.SanctuaryHome, "/customhome/.sanctuary") {
		t.Fatalf("expected --user hw-clidemo to resolve registered v2 seat, err=%v res=%+v", err, aliasSanc)
	}

	// R3-03: Explicit --seats-root override on registered v1 seat is preserved!
	v1RegRaw := `{"version":"seat-config/v1","seat":"legseat","user":"hw-legseat","home":"/opt/haligward/seats/legseat"}`
	if err := os.WriteFile(filepath.Join(regDir, "legseat.json"), []byte(v1RegRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"create", "--seat", "legseat", "--registry-dir", regDir, "--seats-root", "/opt/customroot", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("v1 create --seats-root override exit=%d want 0 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "/opt/customroot/legseat") {
		t.Fatalf("expected explicit --seats-root preserved on registered v1 seat, got:\n%s", out.String())
	}

	// P1-16: Corrupt registered manifest propagates error (never silently falls back to v1 defaults!).
	if err := os.WriteFile(filepath.Join(regDir, "broken.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sanctuary", "start", "--seat", "broken", "--registry-dir", regDir, "--dry-run"}, &out, &errBuf); code != 2 {
		t.Fatalf("corrupt registered manifest exit=%d want 2 (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	// verify --seat clidemo --registry-dir <regDir> --json -> dispatches to v2 VerifySeat (exit 1 on missing OS user, version=seat-config/v2)!
	if os.Geteuid() != 0 {
		out.Reset()
		errBuf.Reset()
		code := run([]string{"verify", "--seat", "clidemo", "--registry-dir", regDir, "--json"}, &out, &errBuf)
		if code != 1 {
			t.Fatalf("verify registered v2 missing user exit=%d want 1 (out=%s err=%s)", code, out.String(), errBuf.String())
		}
		var vRep seatprobe.VerifySeatReport
		if err := json.Unmarshal(out.Bytes(), &vRep); err != nil || vRep.OK || vRep.Version != seatprobe.SeatConfigSchemaVersionV2 {
			t.Fatalf("expected v2 VerifySeatReport JSON on exit 1, err=%v rep=%+v raw=%s", err, vRep, out.String())
		}
	}

	// CLI exit 3 (WaitingError) and exit 1 (runtime failure) JSON envelopes via runApply seam.
	origApply := applySeatV2Func
	t.Cleanup(func() { applySeatV2Func = origApply })
	applySeatV2Func = func(context.Context, seatprobe.ApplyOptions) (seatprobe.ApplyReport, error) {
		we := &seatprobe.WaitingError{Code: seatprobe.ErrCodeAwaitingDependency, Status: "awaiting_dependency", Seat: "clidemo", Detail: "socket absent"}
		return seatprobe.ApplyReport{OK: false, Seat: "clidemo", Status: "awaiting_dependency", Error: we.Error()}, we
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"apply", "--config", cfgPath, "--json"}, &out, &errBuf); code != 3 {
		t.Fatalf("apply waiting exit=%d want 3 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var waitRep seatprobe.ApplyReport
	if err := json.Unmarshal(out.Bytes(), &waitRep); err != nil || waitRep.OK || waitRep.Status != "awaiting_dependency" {
		t.Fatalf("invalid exit 3 apply JSON: err=%v rep=%+v", err, waitRep)
	}
	applySeatV2Func = func(context.Context, seatprobe.ApplyOptions) (seatprobe.ApplyReport, error) {
		return seatprobe.ApplyReport{OK: false, Seat: "clidemo", Status: "failed", Error: "runtime boom"}, errors.New("runtime boom")
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"apply", "--config", cfgPath, "--json"}, &out, &errBuf); code != 1 {
		t.Fatalf("apply runtime err exit=%d want 1 (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var failRep seatprobe.ApplyReport
	if err := json.Unmarshal(out.Bytes(), &failRep); err != nil || failRep.OK || failRep.Status != "failed" {
		t.Fatalf("invalid exit 1 apply JSON: err=%v rep=%+v", err, failRep)
	}
}
