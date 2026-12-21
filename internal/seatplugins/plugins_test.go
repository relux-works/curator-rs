package seatplugins_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/seatplugins"
	"github.com/relux-works/curator-rs/internal/seatprobe"
)

type mockRunner struct {
	calls []seatprobe.ExecSpec
	fn    func(spec seatprobe.ExecSpec) seatprobe.ExecResult
}

func (m *mockRunner) Run(_ context.Context, spec seatprobe.ExecSpec) seatprobe.ExecResult {
	m.calls = append(m.calls, spec)
	if m.fn != nil {
		return m.fn(spec)
	}
	return seatprobe.ExecResult{ExitCode: 0}
}

func TestGitHubPluginZeroSecretPlanProvisionVerifyRevoke(t *testing.T) {
	seatHome := filepath.Join(t.TempDir(), "fleettest")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		Seat:    "fleettest",
		User:    "hw-fleettest",
		Home:    seatHome,
		ZeroSecret: &seatprobe.SeatZeroSecretConfig{
			ProxyURL:      "http://127.0.0.1:41234",
			CABundlePath:  "/opt/curator/run/fleettest/ca-bundle.pem",
			SignSocket:    "/opt/curator/run/fleettest/sign.sock",
			SigningPubKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestSeatPubOnly haligward-test",
		},
		Plugins: &seatprobe.SeatPluginsConfig{
			GitHub: &seatprobe.GitHostPluginConfig{
				Repos:  []string{"example-org/sample-repo"},
				Access: seatprobe.PluginAccessReadOnly,
				Clone:  true,
			},
		},
	}.WithDefaults()

	// 1. Dry-run executes zero commands and plans zero-secret HTTPS proxy setup (NO deploy-key add, NO ssh-keygen!).
	dryRunner := &mockRunner{}
	ghDry := seatplugins.NewGitHubPlugin(seatplugins.Runtime{Runner: dryRunner})
	dryRep, err := ghDry.Provision(context.Background(), cfg, false)
	if err != nil || !dryRep.OK || dryRep.Applied {
		t.Fatalf("dry-run failed: err=%v rep=%+v", err, dryRep)
	}
	if len(dryRunner.calls) != 0 {
		t.Fatalf("dry-run must execute 0 commands, got %d", len(dryRunner.calls))
	}
	renderedDry := seatplugins.RenderPluginReports([]seatplugins.PluginReport{dryRep})
	if strings.Contains(renderedDry, "deploy-key add") || strings.Contains(renderedDry, "ssh-keygen") {
		t.Fatalf("zero-secret plan must NOT include deploy keys or ssh-keygen:\n%s", renderedDry)
	}
	if !strings.Contains(renderedDry, "https://github.com/example-org/sample-repo.git") {
		t.Fatalf("expected HTTPS clone URL in zero-secret plan:\n%s", renderedDry)
	}

	// 2. Apply writes read-only *.pub (0444), .gitconfig (insteadOf + hwproxy_dummy_git), .zshenv, ZERO private keys, and clones via HTTPS.
	cloned := false
	runner := &mockRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := spec.Binary + " " + strings.Join(spec.Args, " ")
			switch {
			case strings.Contains(joined, "ssh-keygen") || strings.Contains(joined, "deploy-key add"):
				t.Fatalf("prohibited legacy SSH/deploy-key command invoked: %s", joined)
				return seatprobe.ExecResult{ExitCode: 1}
			case strings.Contains(joined, `test -d "$1/.git"`):
				if cloned {
					return seatprobe.ExecResult{ExitCode: 0}
				}
				return seatprobe.ExecResult{ExitCode: 1}
			case strings.Contains(joined, "git clone https://github.com/example-org/sample-repo.git"):
				cloned = true
				return seatprobe.ExecResult{ExitCode: 0}
			case strings.Contains(joined, "git ls-remote https://github.com/example-org/sample-repo.git"):
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "deadbeef\tHEAD\n"}
			default:
				return seatprobe.ExecResult{ExitCode: 0}
			}
		},
	}

	rt := seatplugins.Runtime{
		Runner:   runner,
		SudoUser: "realop",
		GetEUID:  func() int { return 501 },
		ResolveSandbox: func(seat string, _ uint32, _, _ string) (string, []string, error) {
			return "/opt/curator/etc/sandbox/" + seat + ".sb", []string{"HTTPS_PROXY=http://127.0.0.1:41234"}, nil
		},
	}
	gh := seatplugins.NewGitHubPlugin(rt)
	provRep, err := gh.Provision(context.Background(), cfg, true)
	if err != nil || !provRep.OK {
		t.Fatalf("provision failed: err=%v rep=%+v", err, provRep)
	}

	// Verify ZERO secrets / private keys inside seatHome!
	findings, err := seatprobe.ScanSeatForSecrets(seatHome)
	if err != nil || len(findings) != 0 {
		t.Fatalf("expected 0 secrets in seatHome, got err=%v findings=%+v", err, findings)
	}

	// Verify passes cleanly.
	verRep, err := gh.Verify(context.Background(), cfg)
	if err != nil || !verRep.OK {
		t.Fatalf("verify failed: err=%v rep=%+v", err, verRep)
	}

	// Revoke is a clean no-op when no legacy deploy keys exist.
	revRep, err := gh.Revoke(context.Background(), cfg, true)
	if err != nil || !revRep.OK {
		t.Fatalf("revoke failed: err=%v rep=%+v", err, revRep)
	}
}

func TestGitLabPluginZeroSecretAndLegacyRevoke(t *testing.T) {
	seatHome := filepath.Join(t.TempDir(), "glseat")
	if err := os.MkdirAll(seatHome, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := seatprobe.SeatConfig{
		Version: seatprobe.SeatConfigSchemaVersion,
		Seat:    "glseat",
		User:    "hw-glseat",
		Home:    seatHome,
		Plugins: &seatprobe.SeatPluginsConfig{
			GitLab: &seatprobe.GitHostPluginConfig{
				Host:   "gitlab.example.test",
				Repos:  []string{"group-a/proj-1"},
				Access: seatprobe.PluginAccessReadWrite,
			},
		},
	}.WithDefaults()

	deletedLegacy := false
	runner := &mockRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			joined := spec.Binary + " " + strings.Join(spec.Args, " ")
			if strings.Contains(joined, "--method DELETE projects/group-a%2Fproj-1/deploy_keys/444") {
				deletedLegacy = true
			}
			return seatprobe.ExecResult{ExitCode: 0}
		},
	}
	rt := seatplugins.Runtime{
		Runner:  runner,
		GetEUID: func() int { return 501 },
		ResolveSandbox: func(seat string, _ uint32, _, _ string) (string, []string, error) {
			return "/opt/curator/etc/sandbox/" + seat + ".sb", nil, nil
		},
	}
	gl := seatplugins.NewGitLabPlugin(rt)

	provRep, err := gl.Provision(context.Background(), cfg, true)
	if err != nil || !provRep.OK {
		t.Fatalf("gitlab zero-secret provision failed: err=%v rep=%+v", err, provRep)
	}
	gitCfg, err := os.ReadFile(filepath.Join(seatHome, ".gitconfig"))
	if err != nil || !strings.Contains(string(gitCfg), `https://gitlab.example.test/`) {
		t.Fatalf("missing gitlab insteadOf in .gitconfig: err=%v\n%s", err, string(gitCfg))
	}

	// Seed a legacy deploy key record and confirm Revoke still cleans it up cleanly.
	_ = seatplugins.SavePluginState(seatHome, seatplugins.PluginState{
		Version: seatplugins.PluginStateSchemaVersion,
		User:    cfg.User,
		Plugins: map[string]seatplugins.PluginEntryState{
			seatplugins.GitLabPluginName: {
				DeployKeys: []seatplugins.DeployKeyRecord{{Host: "gitlab.example.test", Repo: "group-a/proj-1", KeyID: "444"}},
			},
		},
	})
	revRep, err := gl.Revoke(context.Background(), cfg, true)
	if err != nil || !revRep.OK || !deletedLegacy {
		t.Fatalf("legacy gitlab deploy key revoke failed: err=%v deleted=%v rep=%+v", err, deletedLegacy, revRep)
	}
}
