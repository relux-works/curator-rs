package seatprobe_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/seatprobe"
)

func TestSanctuaryStartDryRunLiveAndFailClosed(t *testing.T) {
	// 1. Dry-run plans zero-root per-seat daemon under /opt/curator/seats/fleettest
	// exposing ONLY 0660 host.sock in /opt/curator/run/fleettest/host.sock.
	dryRunner := &fakeRunner{}
	dryRes, err := seatprobe.SanctuaryStart(context.Background(), seatprobe.SanctuaryStartOptions{
		Seat:             "fleettest",
		Supervisor:       "cto",
		SupervisorSocket: "/opt/curator/run/cto/host.sock",
		Fresh:            true,
		DryRun:           true,
		Runner:           dryRunner,
	})
	if err != nil || !dryRes.OK || !dryRes.DryRun {
		t.Fatalf("SanctuaryStart dry-run failed: err=%v res=%+v", err, dryRes)
	}
	if len(dryRunner.calls) != 0 {
		t.Fatalf("dry-run must invoke 0 commands, got %d", len(dryRunner.calls))
	}
	if dryRes.User != "hw-fleettest" || dryRes.SeatHome != "/opt/curator/seats/fleettest" ||
		dryRes.SanctuaryHome != "/opt/curator/seats/fleettest/.curator/host" ||
		dryRes.Socket != "/opt/curator/run/fleettest/host.sock" ||
		dryRes.SocketGroup != "curator-ipc" || dryRes.SocketMode != "0660" {
		t.Fatalf("unexpected dry-run SanctuaryStart fields: %+v", dryRes)
	}
	joined := strings.Join(dryRes.LaunchArgv, " ")
	for _, want := range []string{
		"hw-fleettest",
		"CODEX_HOME=/opt/curator/seats/fleettest/.curator-seat/codex",
		"CLAUDE_CONFIG_DIR=/opt/curator/seats/fleettest/.curator-seat/claude",
		"ANTIGRAVITY_APP_DATA_DIR=/opt/curator/seats/fleettest/.curator-seat/agy-app-data",
		"AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true",
		"--socket /opt/curator/run/fleettest/host.sock",
		"--socket-group curator-ipc",
		"--socket-mode 0660",
		"--supervisor cto",
		"--supervisor-socket /opt/curator/run/cto/host.sock",
		"--fresh",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("launch argv missing %q:\n%s", want, joined)
		}
	}

	// 2. Refuse unsafe world-accessible --socket-mode 0666.
	if _, err := seatprobe.SanctuaryStart(context.Background(), seatprobe.SanctuaryStartOptions{
		Seat:       "fleettest",
		SocketMode: "0666",
		DryRun:     true,
	}); err == nil {
		t.Fatalf("expected --socket-mode 0666 refusal")
	}

	// 3. Fail-closed ErrSeatUserNotFound when seat user does not exist in live mode.
	if _, err := seatprobe.SanctuaryStart(context.Background(), seatprobe.SanctuaryStartOptions{
		Seat:       "missingseat",
		DryRun:     false,
		Runner:     dryRunner,
		LookupUser: func(name string) seatprobe.UserAccount { return seatprobe.UserAccount{Exists: false, Username: name} },
	}); !errors.Is(err, seatprobe.ErrSeatUserNotFound) {
		t.Fatalf("expected ErrSeatUserNotFound, got %v", err)
	}

	// 4. Fail-closed when Seatbelt profile is missing on macOS.
	if _, err := seatprobe.SanctuaryStart(context.Background(), seatprobe.SanctuaryStartOptions{
		Seat:       "fleettest",
		SandboxDir: t.TempDir(),
		DryRun:     false,
		Runner:     dryRunner,
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 505, GID: 20, HomeDir: "/opt/curator/seats/fleettest"}
		},
	}); err == nil || !strings.Contains(err.Error(), "Seatbelt profile") {
		t.Fatalf("expected missing Seatbelt profile refusal, got %v", err)
	}

	// 5. Live mock run pre-warms sudo once, wraps in sandbox-exec, runs subsequent steps with sudo -n, parses host_pid.
	prewarmed := 0
	liveRunner := &fakeRunner{
		fn: func(spec seatprobe.ExecSpec) seatprobe.ExecResult {
			if spec.Binary == "sudo" && (len(spec.Args) == 0 || spec.Args[0] != "-n") {
				t.Errorf("expected sudo -n after PrewarmSudo, got %v", spec.Args)
			}
			j := strings.Join(spec.Args, " ")
			if strings.Contains(j, `command -v "$1"`) {
				return seatprobe.ExecResult{ExitCode: 0, Stdout: "/opt/curator/bin/curator-host\n"}
			}
			if strings.Contains(j, "curator-host start") {
				if !strings.Contains(j, "/usr/bin/sandbox-exec -f /opt/curator/etc/sandbox/fleettest.sb") {
					t.Errorf("expected sandbox-exec wrapper in launch argv, got %q", j)
				}
				return seatprobe.ExecResult{ExitCode: 0, Stdout: `{"code":"ok","execution":"fleettest","host_pid":42424,"detached":true}` + "\n"}
			}
			return seatprobe.ExecResult{ExitCode: 0}
		},
	}
	liveRes, err := seatprobe.SanctuaryStart(context.Background(), seatprobe.SanctuaryStartOptions{
		Seat:            "fleettest",
		Harness:         "agy",
		InteractiveSudo: true,
		DryRun:          false,
		PrewarmSudo: func(context.Context) error {
			prewarmed++
			return nil
		},
		Runner: liveRunner,
		LookupUser: func(name string) seatprobe.UserAccount {
			return seatprobe.UserAccount{Exists: true, Username: name, UID: 505, GID: 20, HomeDir: "/opt/curator/seats/fleettest"}
		},
		ResolveSandboxProfile: func(seat string, _ uint32, _ string) (string, []string, error) {
			return "/opt/curator/etc/sandbox/" + seat + ".sb", []string{"HTTPS_PROXY=http://127.0.0.1:41234"}, nil
		},
	})
	if err != nil || !liveRes.OK || liveRes.HostPID != 42424 || prewarmed != 1 {
		t.Fatalf("live SanctuaryStart failed: err=%v res=%+v prewarmed=%d", err, liveRes, prewarmed)
	}
	if !strings.Contains(liveRes.Command, "agy --gemini_dir /opt/curator/seats/fleettest/.curator-seat/agy") {
		t.Fatalf("expected resolved harness command for agy, got %q", liveRes.Command)
	}
}
