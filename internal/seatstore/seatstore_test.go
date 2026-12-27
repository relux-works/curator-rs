package seatstore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/relux-works/curator-rs/internal/launchspec"
)

func TestResolveSanctuaryHomePrecedenceMatchesRust(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"CURATOR_HOST_HOME", "CURATOR_SESSION_HOST_HOME", "HALIGWARD_SANCTUARY_HOME", "ARCHON_SANCTUARY_HOME"} {
		t.Setenv(k, "")
	}

	// 1. Fresh home defaults to ~/.curator/host.
	wantDefault := filepath.Join(home, ".curator", "host")
	if got := ResolveSanctuaryHome(""); got != wantDefault {
		t.Fatalf("fresh ResolveSanctuaryHome = %q, want %q", got, wantDefault)
	}

	// 2. Tier order: .curator/host > .curator/session-host > .curator/sanctuary > .haligward/sanctuary > .archon/sanctuary.
	tiers := []string{
		filepath.Join(home, ".archon", "sanctuary"),
		filepath.Join(home, ".haligward", "sanctuary"),
		filepath.Join(home, ".curator", "sanctuary"),
		filepath.Join(home, ".curator", "session-host"),
		filepath.Join(home, ".curator", "host"),
	}
	for _, tier := range tiers {
		if err := os.MkdirAll(tier, 0o700); err != nil {
			t.Fatal(err)
		}
		if got := ResolveSanctuaryHome(filepath.Join(home, ".curator")); got != tier {
			t.Fatalf("after creating %q, ResolveSanctuaryHome = %q, want %q", tier, got, tier)
		}
	}

	// 3. Env precedence: CURATOR_HOST_HOME > CURATOR_SESSION_HOST_HOME > HALIGWARD_SANCTUARY_HOME > ARCHON_SANCTUARY_HOME.
	t.Setenv("ARCHON_SANCTUARY_HOME", "/tmp/a")
	if got := ResolveSanctuaryHome(""); got != "/tmp/a" {
		t.Fatalf("got %q want /tmp/a", got)
	}
	t.Setenv("HALIGWARD_SANCTUARY_HOME", "/tmp/h")
	if got := ResolveSanctuaryHome(""); got != "/tmp/h" {
		t.Fatalf("got %q want /tmp/h", got)
	}
	t.Setenv("CURATOR_SESSION_HOST_HOME", "/tmp/sh")
	if got := ResolveSanctuaryHome(""); got != "/tmp/sh" {
		t.Fatalf("got %q want /tmp/sh", got)
	}
	t.Setenv("CURATOR_HOST_HOME", "/tmp/ch")
	if got := ResolveSanctuaryHome(""); got != "/tmp/ch" {
		t.Fatalf("got %q want /tmp/ch", got)
	}
}

func TestSaveSpecAndRuntimeDecoupledFromLegacyReadDiscovery(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, k := range []string{"CURATOR_HOST_HOME", "CURATOR_SESSION_HOST_HOME", "HALIGWARD_SANCTUARY_HOME", "ARCHON_SANCTUARY_HOME"} {
		t.Setenv(k, "")
	}

	// Only legacy ~/.haligward/sanctuary exists initially with a saved spec.
	legacyDir := filepath.Join(home, ".haligward", "sanctuary")
	legacySpecPath := filepath.Join(legacyDir, "sessions", "alpha", launchspec.SpecFilename)
	if err := launchspec.SaveSpec(legacySpecPath, launchspec.LaunchSpec{
		Version: launchspec.CurrentVersion,
		Seat:    "alpha",
		Harness: "codex_cli",
	}); err != nil {
		t.Fatal(err)
	}

	// Read discovery still finds legacy ~/.haligward/sanctuary.
	if got := ResolveSanctuaryHome(""); got != legacyDir {
		t.Fatalf("ResolveSanctuaryHome = %q, want legacy %q", got, legacyDir)
	}
	loaded, err := LoadSpec("", "alpha")
	if err != nil || loaded.Seat != "alpha" {
		t.Fatalf("LoadSpec from legacy failed: loaded=%+v err=%v", loaded, err)
	}

	// SaveSpec and SaveRuntime MUST write to primary ~/.curator/host (never legacy ~/.haligward/sanctuary)!
	wantPrimary := filepath.Join(home, ".curator", "host")
	if got := ResolveWriteSanctuaryHome(""); got != wantPrimary {
		t.Fatalf("ResolveWriteSanctuaryHome = %q, want primary %q", got, wantPrimary)
	}
	if err := SaveSpec("", launchspec.LaunchSpec{
		Version: launchspec.CurrentVersion,
		Seat:    "beta",
		Harness: "codex_cli",
	}); err != nil {
		t.Fatalf("SaveSpec failed: %v", err)
	}
	if err := SaveRuntime("", launchspec.RuntimeSnapshot{
		Version: launchspec.CurrentRuntimeVersion,
		Seat:    "beta",
	}); err != nil {
		t.Fatalf("SaveRuntime failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wantPrimary, "sessions", "beta", launchspec.SpecFilename)); err != nil {
		t.Fatalf("expected beta launch.json under primary root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wantPrimary, "sessions", "beta", launchspec.RuntimeFilename)); err != nil {
		t.Fatalf("expected beta runtime.json under primary root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "sessions", "beta", launchspec.SpecFilename)); !os.IsNotExist(err) {
		t.Fatalf("SaveSpec unexpectedly wrote into legacy directory: %v", err)
	}

	// Gate-2 R1 P2-5: SeatDir and ListSpecs fail closed when no private home can be resolved.
	t.Setenv("HOME", "")
	t.Setenv("CURATOR_HOST_HOME", "")
	t.Setenv("CURATOR_SESSION_HOST_HOME", "")
	t.Setenv("HALIGWARD_SANCTUARY_HOME", "")
	t.Setenv("ARCHON_SANCTUARY_HOME", "")
	if _, err := SeatDir("", "alpha"); err == nil {
		t.Fatal("SeatDir succeeded with empty resolved sanctuary root")
	}
	if _, err := ListSpecs(""); err == nil {
		t.Fatal("ListSpecs succeeded with empty resolved sanctuary root")
	}
}
