package seatprobe_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

func TestSyncBinsSymlinkResolutionSHA256IdempotencyAndDryRun(t *testing.T) {
	root := t.TempDir()
	opHome := filepath.Join(root, "operator")
	opLocalBin := filepath.Join(opHome, ".local", "bin")
	opShareVer := filepath.Join(opHome, ".local", "share", "claude", "versions")
	sharedSysBin := filepath.Join(root, "homebrew-bin")
	destDir := filepath.Join(root, "opt-haligward-bin")
	for _, d := range []string{opLocalBin, opShareVer, sharedSysBin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. codex is already genuinely shared in /opt/homebrew/bin (not pointing into operator home).
	if err := os.WriteFile(filepath.Join(sharedSysBin, "codex"), []byte("#!/bin/sh\necho codex\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// 2. claude is a symlink inside operator home -> versioned binary inside operator home.
	claudeReal := filepath.Join(opShareVer, "2.1.333")
	if err := os.WriteFile(claudeReal, []byte("#!/bin/sh\necho claude-2.1.333\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	claudeLink := filepath.Join(opLocalBin, "claude")
	if err := os.Symlink(claudeReal, claudeLink); err != nil {
		t.Fatal(err)
	}
	// Even if a symlink exists in sharedSysBin pointing into operator's 0700 home,
	// SyncBins MUST NOT treat it as accessible and MUST stage a standalone copy!
	if err := os.Symlink(claudeReal, filepath.Join(sharedSysBin, "claude")); err != nil {
		t.Fatal(err)
	}
	// 3. agy, curator, curator-host are standalone files in operator ~/.local/bin.
	for _, name := range []string{"agy", "curator", "curator-host"} {
		if err := os.WriteFile(filepath.Join(opLocalBin, name), []byte("#!/bin/sh\necho "+name+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	opLook := func(bin string) string {
		p := filepath.Join(opLocalBin, bin)
		if _, err := os.Stat(p); err == nil {
			return p
		}
		return ""
	}

	// Dry-run reports planned items and creates zero files in destDir.
	dryRep, err := seatprobe.SyncBins(seatprobe.SyncBinsOptions{
		DestDir:          destDir,
		SharedSystemDirs: []string{sharedSysBin},
		OperatorHome:     opHome,
		Apply:            false,
		GetEUID:          func() int { return 501 },
		OperatorLookPath: opLook,
	})
	if err != nil || !dryRep.OK || dryRep.Applied {
		t.Fatalf("dry-run SyncBins failed: err=%v rep=%+v", err, dryRep)
	}
	if _, statErr := os.Stat(destDir); !os.IsNotExist(statErr) {
		t.Fatalf("dry-run must not create destDir %s", destDir)
	}
	byName := map[string]seatprobe.SyncBinItem{}
	for _, it := range dryRep.Items {
		byName[it.Name] = it
	}
	if byName["codex"].Status != "already_shared" {
		t.Fatalf("expected codex already_shared, got %+v", byName["codex"])
	}
	if byName["claude"].Status != "planned" || !strings.HasSuffix(byName["claude"].ResolvedPath, "2.1.333") {
		t.Fatalf("expected claude planned with resolved versioned path, got %+v", byName["claude"])
	}
	if byName["agy"].Status != "planned" || byName["curator"].Status != "planned" || byName["curator-host"].Status != "planned" {
		t.Fatalf("expected agy/curator/curator-host planned, got %+v", dryRep.Items)
	}

	// Non-root --apply refuses closed.
	if _, err := seatprobe.SyncBins(seatprobe.SyncBinsOptions{
		DestDir:          destDir,
		SharedSystemDirs: []string{sharedSysBin},
		OperatorHome:     opHome,
		Apply:            true,
		GetEUID:          func() int { return 501 },
		OperatorLookPath: opLook,
	}); err == nil {
		t.Fatalf("expected sync-bins --apply to refuse non-root")
	}

	// Apply stages standalone 0755 regular files (zero symlinks!).
	applyRep, err := seatprobe.SyncBins(seatprobe.SyncBinsOptions{
		DestDir:          destDir,
		SharedSystemDirs: []string{sharedSysBin},
		OperatorHome:     opHome,
		Apply:            true,
		GetEUID:          func() int { return 0 },
		OperatorLookPath: opLook,
	})
	if err != nil || !applyRep.OK || !applyRep.Applied {
		t.Fatalf("apply SyncBins failed: err=%v rep=%+v", err, applyRep)
	}
	for _, name := range []string{"claude", "agy", "curator", "curator-host"} {
		dst := filepath.Join(destDir, name)
		info, lerr := os.Lstat(dst)
		if lerr != nil {
			t.Fatalf("staged binary %s missing: %v", dst, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			t.Fatalf("staged binary %s must be a standalone regular file, not symlink", dst)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("staged binary %s perm=%04o, want 0755", dst, info.Mode().Perm())
		}
	}
	claudeStat1, _ := os.Stat(filepath.Join(destDir, "claude"))

	// Second apply is SHA-256 idempotent (status=up_to_date, mtime untouched).
	time.Sleep(15 * time.Millisecond)
	applyRep2, err := seatprobe.SyncBins(seatprobe.SyncBinsOptions{
		DestDir:          destDir,
		SharedSystemDirs: []string{sharedSysBin},
		OperatorHome:     opHome,
		Apply:            true,
		GetEUID:          func() int { return 0 },
		OperatorLookPath: opLook,
	})
	if err != nil || !applyRep2.OK {
		t.Fatalf("second apply failed: err=%v", err)
	}
	for _, it := range applyRep2.Items {
		if it.Name == "claude" && it.Status != "up_to_date" {
			t.Fatalf("expected claude up_to_date on idempotent re-run, got %+v", it)
		}
	}
	claudeStat2, _ := os.Stat(filepath.Join(destDir, "claude"))
	if !claudeStat1.ModTime().Equal(claudeStat2.ModTime()) {
		t.Fatalf("expected idempotent re-run not to rewrite unchanged claude binary")
	}

	// Updating source content triggers atomic re-stage with new SHA-256.
	if err := os.WriteFile(claudeReal, []byte("#!/bin/sh\necho claude-2.1.334\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	applyRep3, err := seatprobe.SyncBins(seatprobe.SyncBinsOptions{
		DestDir:          destDir,
		SharedSystemDirs: []string{sharedSysBin},
		OperatorHome:     opHome,
		Apply:            true,
		GetEUID:          func() int { return 0 },
		OperatorLookPath: opLook,
	})
	if err != nil || !applyRep3.OK {
		t.Fatalf("third apply failed: err=%v", err)
	}
	stagedUpdated := false
	for _, it := range applyRep3.Items {
		if it.Name == "claude" && it.Status == "staged" {
			stagedUpdated = true
		}
	}
	if !stagedUpdated {
		t.Fatalf("expected claude to re-stage after content update, got %+v", applyRep3.Items)
	}
}

func TestUpsertSeatZshenvIdempotentAndPreservesExistingLines(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".zshenv")
	if err := os.WriteFile(path, []byte("export FOO=bar\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := seatprobe.UpsertSeatZshenv(home); err != nil {
		t.Fatalf("first UpsertSeatZshenv err = %v", err)
	}
	if _, err := seatprobe.UpsertSeatZshenv(home); err != nil {
		t.Fatalf("second UpsertSeatZshenv err = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "export FOO=bar") {
		t.Fatalf("existing .zshenv line lost:\n%s", text)
	}
	if count := strings.Count(text, "# >>> curator-seat PATH >>>"); count != 1 {
		t.Fatalf("expected exactly 1 managed PATH block, got %d:\n%s", count, text)
	}
	if !strings.Contains(text, "/opt/curator/bin:/opt/homebrew/bin:/usr/local/bin") {
		t.Fatalf("managed PATH missing /opt/curator/bin:\n%s", text)
	}
}
