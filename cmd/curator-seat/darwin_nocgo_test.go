//go:build darwin && !cgo

package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

// TestDarwinNoCGOFailsClosedOnSandboxAndACL verifies that building curator-seat
// on Darwin without CGO refuses both kernel Seatbelt verification and extended
// macOS ACL tooling custody checks rather than silently passing unverified.
func TestDarwinNoCGOFailsClosedOnSandboxAndACL(t *testing.T) {
	rawRoot := t.TempDir()
	root, err := filepath.EvalSymlinks(rawRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("acl-custody-refuses-without-cgo", func(t *testing.T) {
		skillRoot := filepath.Join(root, "skills")
		skillDir := filepath.Join(skillRoot, "demo")
		if err := os.MkdirAll(skillDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# demo\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := seatprobe.SeatConfig{
			Version: seatprobe.SeatConfigSchemaVersion,
			Seat:    "nocgo-demo",
			User:    "hw-nocgo",
			Home:    "/Users/hw-nocgo",
			Tooling: &seatprobe.SeatToolingConfig{
				SkillRoots: []string{skillRoot},
				Skills: []seatprobe.ManagedSkillSpec{
					{Name: "demo", Source: skillDir},
				},
			},
		}.WithDefaults()
		_, err := seatprobe.PrepareToolingPlan(cfg, seatprobe.OperatorIdentity{
			UID:     os.Geteuid(),
			HomeDir: root,
		}, 599)
		if err == nil || !strings.Contains(err.Error(), "requires a CGO-enabled darwin build") {
			t.Fatalf("PrepareToolingPlan on darwin/!cgo err = %v, want CGO-required refusal", err)
		}
	})

	t.Run("sandbox-verifier-refuses-without-cgo", func(t *testing.T) {
		t.Setenv("SUDO_UID", strconv.Itoa(os.Geteuid()))
		regDir := filepath.Join(root, "registry")
		if err := os.MkdirAll(regDir, 0o700); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(root, "seat.json")
		cfg := seatprobe.SeatConfig{
			Version: seatprobe.SeatConfigSchemaVersion,
			Seat:    "nocgo-demo",
			User:    "hw-nocgo",
			Home:    "/Users/hw-nocgo",
		}.WithDefaults()
		if err := seatprobe.SaveSeatConfig(manifestPath, cfg, true); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(manifestPath, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := seatprobe.SeatUp(context.Background(), seatprobe.SeatUpOptions{
			ConfigPath:  manifestPath,
			RegistryDir: regDir,
			SandboxDir:  filepath.Join(root, "sandbox"),
			LockDir:     filepath.Join(root, "locks"),
			ClaimsDir:   filepath.Join(root, "claims"),
			GetEUID:     func() int { return 0 },
		})
		if err != nil {
			if !strings.Contains(err.Error(), "requires a darwin build with CGO_ENABLED=1") {
				t.Fatalf("SeatUp on darwin/!cgo err = %v, want CGO_ENABLED=1 sandbox refusal", err)
			}
			return
		}
		if res.OK || len(res.Seats) != 1 || res.Seats[0].OK || !strings.Contains(res.Seats[0].Error, "requires a darwin build with CGO_ENABLED=1") {
			t.Fatalf("SeatUp on darwin/!cgo res = %+v, want OK=false and CGO_ENABLED=1 sandbox refusal", res)
		}
	})
}
