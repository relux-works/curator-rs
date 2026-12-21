package seatprobe_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

func TestSafetyGuardsRefuseInvalidReservedOperatorAndLowUID(t *testing.T) {
	baseSafety := seatprobe.SafetyContext{
		CurrentUser:  "opuser",
		SudoUser:     "realop",
		OperatorHome: "/Users/realop",
		LookupUser: func(name string) seatprobe.UserAccount {
			if name == "lowuid" {
				return seatprobe.UserAccount{Exists: true, Username: "lowuid", UID: 499, HomeDir: "/var/empty"}
			}
			if name == "okseat" {
				return seatprobe.UserAccount{Exists: true, Username: "okseat", UID: 505, HomeDir: "/Users/okseat"}
			}
			return seatprobe.UserAccount{Exists: false, Username: name}
		},
	}

	// Valid new seat & existing UID >= 500 seat pass.
	if _, err := seatprobe.ValidateSafety("fleettest", "/Users/fleettest", baseSafety); err != nil {
		t.Fatalf("expected valid new seat to pass, got %v", err)
	}
	if _, err := seatprobe.ValidateSafety("okseat", "/Users/okseat", baseSafety); err != nil {
		t.Fatalf("expected valid UID 505 seat to pass, got %v", err)
	}

	// Hard-refuse invalid regex, reserved accounts, operator, SUDO_USER, UID < 500, unsafe homes.
	badCases := []struct {
		name string
		user string
		home string
	}{
		{"empty", "", "/Users/x"},
		{"single-char", "a", "/Users/a"},
		{"leading-underscore", "_spotlight", "/Users/_spotlight"},
		{"uppercase", "FleetTest", "/Users/FleetTest"},
		{"dot-in-name", "fleet.test", "/Users/fleet.test"},
		{"root", "root", "/var/root"},
		{"daemon", "daemon", "/var/root"},
		{"nobody", "nobody", "/var/empty"},
		{"current-operator", "opuser", "/Users/opuser"},
		{"sudo-user", "realop", "/Users/fleettest"},
		{"uid-below-500", "lowuid", "/Users/lowuid"},
		{"operator-home", "fleettest", "/Users/realop"},
		{"root-slash-home", "fleettest", "/"},
		{"users-parent-home", "fleettest", "/Users"},
		{"opt-root-home", "fleettest", "/opt"},
		{"opt-haligward-home", "fleettest", "/opt/curator"},
		{"opt-seats-root-home", "fleettest", "/opt/curator/seats"},
		{"opt-bin-root-home", "fleettest", "/opt/curator/bin"},
		{"opt-run-root-home", "fleettest", "/opt/curator/run"},
		{"tmp-home", "fleettest", "/tmp"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := seatprobe.ValidateSafety(tc.user, tc.home, baseSafety); err == nil {
				t.Fatalf("ValidateSafety(%q, %q) unexpectedly succeeded", tc.user, tc.home)
			}
		})
	}
}

func TestSeatConfigSaveLoadAndStrictSchema(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "seat.json")

	cfg, err := seatprobe.NewStarterSeatConfig("fleettest", "", "", "", true, nil)
	if err != nil {
		t.Fatalf("NewStarterSeatConfig err = %v", err)
	}
	if err := seatprobe.SaveSeatConfig(path, cfg, false); err != nil {
		t.Fatalf("SaveSeatConfig err = %v", err)
	}
	// Refuses overwrite without --force.
	if err := seatprobe.SaveSeatConfig(path, cfg, false); err == nil {
		t.Fatalf("expected overwrite refusal without force")
	}
	loaded, err := seatprobe.LoadSeatConfig(path)
	if err != nil {
		t.Fatalf("LoadSeatConfig err = %v", err)
	}
	if loaded.User != "fleettest" || loaded.Home != "/opt/curator/seats/fleettest" || !loaded.Hidden || len(loaded.Harnesses) != 3 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}

	// Logical --seat defaults OS user to hw-<seat> and home to /opt/curator/seats/<seat>.
	seatCfg, err := seatprobe.NewStarterSeatConfigWithSeat("fleettest", "", "", "", "", "", true, nil)
	if err != nil {
		t.Fatalf("NewStarterSeatConfigWithSeat err = %v", err)
	}
	if seatCfg.Seat != "fleettest" || seatCfg.User != "hw-fleettest" || seatCfg.Home != "/opt/curator/seats/fleettest" {
		t.Fatalf("unexpected seat config defaults: %+v", seatCfg)
	}
	// Explicit legacy --home /Users/fleettest is preserved cleanly for backward-compatible delete/probe.
	legacyCfg, err := seatprobe.NewStarterSeatConfig("fleettest", "/Users/fleettest", "", "", true, nil)
	if err != nil || legacyCfg.User != "fleettest" || legacyCfg.Home != "/Users/fleettest" {
		t.Fatalf("legacy explicit home not preserved: err=%v cfg=%+v", err, legacyCfg)
	}

	// Unknown JSON field rejected.
	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"version":"seat-config/v1","user":"fleettest","raw_cmd":"rm -rf /"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := seatprobe.LoadSeatConfig(badPath); err == nil {
		t.Fatalf("expected LoadSeatConfig to reject unknown field")
	}
}

func TestProvisionDryRunApplyIdempotencyAndMarkerGuard(t *testing.T) {
	seatHome := filepath.Join(t.TempDir(), "fleettest")
	userExists := false
	safety := &seatprobe.SafetyContext{
		CurrentUser:  "root",
		SudoUser:     "realop",
		OperatorHome: "/Users/realop",
		LookupUser: func(name string) seatprobe.UserAccount {
			if name == "fleettest" && userExists {
				return seatprobe.UserAccount{Exists: true, Username: "fleettest", UID: 505, HomeDir: seatHome}
			}
			return seatprobe.UserAccount{Exists: false, Username: name}
		},
	}
	cfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		User:    "fleettest",
		Home:    seatHome,
		Group:   "curator-ipc",
		Hidden:  true,
	}

	// 1. Dry-run executes zero commands and requires no root.
	dryRunner := &fakeRunner{}
	dryRep, err := seatprobe.Provision(context.Background(), seatprobe.ProvisionOptions{
		Config:  cfg,
		Apply:   false,
		Runner:  dryRunner,
		Safety:  safety,
		GetEUID: func() int { return 501 },
	})
	if err != nil {
		t.Fatalf("Provision dry-run err = %v", err)
	}
	if dryRep.Applied || len(dryRunner.calls) != 0 || len(dryRep.Steps) < 6 {
		t.Fatalf("unexpected dry-run report: %+v calls=%d", dryRep, len(dryRunner.calls))
	}

	// 2. --apply refuses non-root.
	if _, err := seatprobe.Provision(context.Background(), seatprobe.ProvisionOptions{
		Config:  cfg,
		Apply:   true,
		Runner:  dryRunner,
		Safety:  safety,
		GetEUID: func() int { return 501 },
	}); err == nil {
		t.Fatalf("expected provision --apply to refuse non-root")
	}

	// 3. --apply executes full idempotent sequence, writes marker, never leaks password, runs CheckIsolation.
	groupExists := false
	applyRunner := &fakeRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := spec.Binary + " " + strings.Join(spec.Args, " ")
			switch {
			case strings.HasPrefix(joined, "dseditgroup -o read"):
				if groupExists {
					return seatprobe.ExecResult{ExitCode: 0}
				}
				return seatprobe.ExecResult{ExitCode: 64}
			case strings.HasPrefix(joined, "dseditgroup -o create"):
				groupExists = true
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.HasPrefix(joined, "sysadminctl -addUser"):
				userExists = true
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, `id -u`):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "505\n" + seatHome + "\n"}
			case strings.Contains(joined, "/Users/realop"):
				return seatprobe.ExecResult{ExitCode: 1, Stderr: "Permission denied"}
			default:
				return seatprobe.ExecResult{ExitCode: 0}
			}
		},
	}

	sharedDir := t.TempDir()
	runDir := filepath.Join(t.TempDir(), "run")
	opBin := filepath.Join(t.TempDir(), "op-bin")
	_ = os.MkdirAll(opBin, 0o755)
	for _, bin := range []string{"codex", "claude", "agy", "curator", "curator-host"} {
		_ = os.WriteFile(filepath.Join(opBin, bin), []byte("#!/bin/sh\necho "+bin+"\n"), 0o755)
	}
	opLook := func(bin string) string { return filepath.Join(opBin, bin) }

	rep, err := seatprobe.Provision(context.Background(), seatprobe.ProvisionOptions{
		Config:           cfg,
		Apply:            true,
		SharedBinDir:     sharedDir,
		RunDir:           runDir,
		SharedSystemDirs: []string{filepath.Join(t.TempDir(), "empty-sys")},
		Runner:           applyRunner,
		Safety:           safety,
		GetEUID:          func() int { return 0 },
		OperatorUID:      501,
		OperatorLookPath: opLook,
		StatHome: func(string) seatprobe.HomeMeta {
			return seatprobe.HomeMeta{Exists: true, IsDir: true, Mode: os.ModeDir | 0o700, UID: 505}
		},
		PathExists: func(string) bool { return true },
	})
	if err != nil {
		t.Fatalf("Provision --apply err = %v", err)
	}
	if !rep.Applied || !rep.OK || rep.Isolation == nil || !rep.Isolation.Passed || rep.SyncBins == nil || !rep.SyncBins.OK {
		t.Fatalf("expected successful provision with passing sync-bins & isolation, got %+v", rep)
	}
	if rinfo, rerr := os.Stat(runDir); rerr != nil || !rinfo.IsDir() || rinfo.Mode().Perm() != 0o770 {
		t.Fatalf("expected runDir %s mode 0770 (with setgid), err=%v info=%v", runDir, rerr, rinfo)
	}
	// Verify 0700 isolated harness directories were created during create --apply.
	for _, rel := range []string{
		".curator-seat",
		filepath.Join(".curator-seat", "codex"),
		filepath.Join(".curator-seat", "claude"),
		filepath.Join(".curator-seat", "agy"),
		filepath.Join(".curator-seat", "agy-app-data"),
	} {
		dirPath := filepath.Join(seatHome, rel)
		info, serr := os.Stat(dirPath)
		if serr != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("expected 0700 harness dir %s, err=%v info=%v", dirPath, serr, info)
		}
	}
	// Verify .zshenv was created with /opt/curator/bin on PATH.
	zshenvRaw, zerr := os.ReadFile(filepath.Join(seatHome, ".zshenv"))
	if zerr != nil || !strings.Contains(string(zshenvRaw), "/opt/curator/bin:/opt/homebrew/bin:/usr/local/bin") {
		t.Fatalf("expected seat .zshenv with /opt/curator/bin PATH, err=%v content=%q", zerr, string(zshenvRaw))
	}
	// Verify valid marker written on disk.
	marker, merr := seatprobe.VerifySeatMarker("fleettest", seatHome)
	if merr != nil {
		t.Fatalf("VerifySeatMarker failed after provision: %v", merr)
	}
	if marker.CreatedBy != "realop" {
		t.Fatalf("marker.CreatedBy = %q, want realop", marker.CreatedBy)
	}
	// Verify ephemeral password never appears in rendered report or JSON.
	renderedRep := seatprobe.RenderProvisionReport(rep)
	if !strings.Contains(renderedRep, "<ephemeral-locked>") {
		t.Fatalf("expected sanitized <ephemeral-locked> in provision report:\n%s", renderedRep)
	}
	rawRep, _ := json.Marshal(rep)
	for _, call := range applyRunner.calls {
		if call.Binary == "sysadminctl" && len(call.Args) >= 2 && call.Args[0] == "-addUser" {
			ephemeralPw := call.Args[len(call.Args)-1]
			if len(ephemeralPw) < 32 {
				t.Fatalf("expected high-entropy ephemeral password, got len=%d", len(ephemeralPw))
			}
			if strings.Contains(string(rawRep), ephemeralPw) || strings.Contains(renderedRep, ephemeralPw) {
				t.Fatalf("ephemeral password leaked into provision report!")
			}
		}
	}

	// 4. Idempotent second --apply skips group & user creation cleanly and reports up_to_date binaries.
	rep2, err := seatprobe.Provision(context.Background(), seatprobe.ProvisionOptions{
		Config:           cfg,
		Apply:            true,
		SharedBinDir:     sharedDir,
		RunDir:           runDir,
		SharedSystemDirs: []string{filepath.Join(t.TempDir(), "empty-sys")},
		Runner:           applyRunner,
		Safety:           safety,
		GetEUID:          func() int { return 0 },
		OperatorUID:      501,
		OperatorLookPath: opLook,
		StatHome: func(string) seatprobe.HomeMeta {
			return seatprobe.HomeMeta{Exists: true, IsDir: true, Mode: os.ModeDir | 0o700, UID: 505}
		},
		PathExists: func(string) bool { return true },
	})
	if err != nil || !rep2.OK {
		t.Fatalf("idempotent re-provision failed: err=%v rep=%+v", err, rep2)
	}
	sawGroupSkip, sawUserSkip := false, false
	for _, st := range rep2.Steps {
		if st.Name == "ensure_group" && st.Status == "skipped" {
			sawGroupSkip = true
		}
		if st.Name == "ensure_user" && st.Status == "skipped" {
			sawUserSkip = true
		}
	}
	if !sawGroupSkip || !sawUserSkip {
		t.Fatalf("expected ensure_group and ensure_user to skip on re-run, got %+v", rep2.Steps)
	}
}

func TestDestroyHardRefusesWithoutValidMarkerAndSucceedsWithMarker(t *testing.T) {
	baseDir := t.TempDir()
	seatHome := filepath.Join(baseDir, "fleettest")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}
	safety := &seatprobe.SafetyContext{
		CurrentUser:  "root",
		SudoUser:     "realop",
		OperatorHome: "/Users/realop",
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 505, HomeDir: seatHome}
		},
	}
	cfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		User:    "fleettest",
		Home:    seatHome,
		Group:   "curator-ipc",
	}

	// 1. Dry-run with missing marker executes zero commands and reports marker_present=false.
	runner := &fakeRunner{}
	dryRep, err := seatprobe.Destroy(context.Background(), seatprobe.DestroyOptions{
		Config: cfg,
		Apply:  false,
		Runner: runner,
		Safety: safety,
	})
	if err != nil {
		t.Fatalf("Destroy dry-run err = %v", err)
	}
	if dryRep.MarkerPresent || len(runner.calls) != 0 {
		t.Fatalf("expected marker_present=false and 0 calls, got %+v", dryRep)
	}

	// 2. --apply HARD-REFUSES when marker is missing (zero commands executed!).
	if _, err := seatprobe.Destroy(context.Background(), seatprobe.DestroyOptions{
		Config:  cfg,
		Apply:   true,
		Runner:  runner,
		Safety:  safety,
		GetEUID: func() int { return 0 },
	}); err == nil || !strings.Contains(err.Error(), "seat_marker_missing") {
		t.Fatalf("expected seat_marker_missing refusal, got %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("refused destroy must execute zero commands, got %d", len(runner.calls))
	}

	// 3. --apply HARD-REFUSES when marker is a symlink!
	targetFile := filepath.Join(baseDir, "forged.json")
	validMarkerBytes, _ := json.Marshal(seatprobe.SeatMarker{
		Version:   seatprobe.SeatMarkerSchemaVersion,
		User:      "fleettest",
		Home:      seatHome,
		CreatedAt: "2026-12-01T00:00:00Z",
	})
	_ = os.WriteFile(targetFile, validMarkerBytes, 0o644)
	_ = os.Symlink(targetFile, seatprobe.MarkerPath(seatHome))
	if _, err := seatprobe.Destroy(context.Background(), seatprobe.DestroyOptions{
		Config:  cfg,
		Apply:   true,
		Runner:  runner,
		Safety:  safety,
		GetEUID: func() int { return 0 },
	}); err == nil || !strings.Contains(err.Error(), "seat_marker_invalid") {
		t.Fatalf("expected symlink marker refusal, got %v", err)
	}
	_ = os.Remove(seatprobe.MarkerPath(seatHome))

	// 4. --apply HARD-REFUSES when marker user mismatches!
	wrongMarkerBytes, _ := json.Marshal(seatprobe.SeatMarker{
		Version:   seatprobe.SeatMarkerSchemaVersion,
		User:      "otherseat",
		Home:      seatHome,
		CreatedAt: "2026-12-01T00:00:00Z",
	})
	_ = os.WriteFile(seatprobe.MarkerPath(seatHome), wrongMarkerBytes, 0o644)
	if _, err := seatprobe.Destroy(context.Background(), seatprobe.DestroyOptions{
		Config:  cfg,
		Apply:   true,
		Runner:  runner,
		Safety:  safety,
		GetEUID: func() int { return 0 },
	}); err == nil || !strings.Contains(err.Error(), "seat_marker_mismatch") {
		t.Fatalf("expected mismatched user marker refusal, got %v", err)
	}

	// 5. With valid regular marker + root, --apply removes user & home cleanly!
	_ = os.WriteFile(seatprobe.MarkerPath(seatHome), validMarkerBytes, 0o644)
	rep, err := seatprobe.Destroy(context.Background(), seatprobe.DestroyOptions{
		Config:  cfg,
		Apply:   true,
		Runner:  runner,
		Safety:  safety,
		GetEUID: func() int { return 0 },
	})
	if err != nil || !rep.OK || !rep.Applied {
		t.Fatalf("Destroy --apply with valid marker failed: err=%v rep=%+v", err, rep)
	}
	if _, err := os.Stat(seatHome); !os.IsNotExist(err) {
		t.Fatalf("expected seatHome %s to be deleted, stat err=%v", seatHome, err)
	}
}
