package seatstore

import (
	"os"
	"path/filepath"
	"testing"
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
