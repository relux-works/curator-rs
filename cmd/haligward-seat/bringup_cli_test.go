package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/haligward/internal/seatprobe"
)

func restoreBringupHooks(t *testing.T) {
	t.Helper()
	up, down, status, register := seatUpFn, seatDownFn, seatStatusFn, registerSeatsFn
	t.Cleanup(func() {
		seatUpFn, seatDownFn, seatStatusFn, registerSeatsFn = up, down, status, register
	})
}

func TestBringupCLIFlags(t *testing.T) {
	restoreBringupHooks(t)
	var got any
	seatUpFn = func(_ context.Context, opts seatprobe.SeatUpOptions) (seatprobe.SeatUpBatchResult, error) {
		got = opts
		return seatprobe.SeatUpBatchResult{OK: true}, nil
	}
	seatDownFn = func(_ context.Context, opts seatprobe.SeatDownOptions) (seatprobe.SeatDownBatchResult, error) {
		got = opts
		return seatprobe.SeatDownBatchResult{OK: true}, nil
	}
	seatStatusFn = func(_ context.Context, opts seatprobe.SeatStatusOptions) (seatprobe.SeatStatusBatchResult, error) {
		got = opts
		return seatprobe.SeatStatusBatchResult{OK: opts.Seat != "offline"}, nil
	}
	registerSeatsFn = func(opts seatprobe.RegisterOptions) (seatprobe.RegisterBatchResult, error) {
		got = opts
		return seatprobe.RegisterBatchResult{OK: true}, nil
	}

	var stdout, stderr bytes.Buffer
	up := seatprobe.SeatUpOptions{
		Seat: "demo", Verify: true, DryRun: true, Timeout: 30 * time.Second, Progress: &stderr,
		RegistryDir: seatprobe.DefaultRegistryDir, SandboxDir: seatprobe.DefaultSandboxDir, PFTokenDir: seatprobe.DefaultPFTokenDir, SharedBinDir: "",
	}
	upNoVerify := up
	upNoVerify.Verify = false
	upAll := up
	upAll.Seat, upAll.All, upAll.DryRun = "", true, false
	upExplicit := up
	upExplicit.Timeout, upExplicit.Progress = 5*time.Second, nil
	upExplicit.RegistryDir, upExplicit.SandboxDir, upExplicit.PFTokenDir, upExplicit.SharedBinDir = "/registry", "/sandbox", "/tokens", "/shared-bin"
	down := seatprobe.SeatDownOptions{
		All: true, DryRun: true, Timeout: 30 * time.Second, Progress: &stderr,
		RegistryDir: seatprobe.DefaultRegistryDir, SandboxDir: seatprobe.DefaultSandboxDir, PFTokenDir: seatprobe.DefaultPFTokenDir, SharedBinDir: "",
	}
	downConfig := down
	downConfig.All, downConfig.ConfigPath, downConfig.Progress = false, "seat.json", nil
	status := seatprobe.SeatStatusOptions{
		Seat: "demo", Timeout: 15 * time.Second, RegistryDir: seatprobe.DefaultRegistryDir, SandboxDir: seatprobe.DefaultSandboxDir, SharedBinDir: "",
	}
	statusTerminated := status
	statusTerminated.Seat = "--demo"
	statusOffline := status
	statusOffline.Seat = "offline"
	discover := seatprobe.RegisterOptions{
		Discover: true, DryRun: true, SeatsRoot: seatprobe.DefaultSeatsRoot, RunDir: seatprobe.DefaultRunDir,
		RegistryDir: seatprobe.DefaultRegistryDir, SharedBinDir: "",
	}
	register := discover
	register.Discover, register.Seat, register.Runtime.ProxyPort = false, "demo", 41235
	registerConfig := seatprobe.RegisterOptions{
		ConfigPath: "seat.json", SeatsRoot: "/seats", RunDir: "/run", RegistryDir: "/registry",
		SharedBinDir: "/shared-bin", Home: "/seats/demo", Group: "ipc", RootOnly: true, Force: true, DryRun: true,
		Runtime: seatprobe.SeatRuntimeConfig{
			Execution: "demo", Workspace: "/workspace", ProxyPort: 65535, ProxyReadyFile: "/run/proxy.json",
			Socket: "/run/host.sock", SocketGroup: "ipc", SocketMode: "0660", SanctuaryHome: "/state",
			PlanFile: "/plan.json", Adapter: "shell", Mode: "pty", Vendor: "example", Model: "example-model",
			Reasoning: "low", Supervisor: "supervisor", AxiloomHome: "/axiloom", AxiloomHost: "localhost",
		},
	}
	for _, tc := range []struct {
		name     string
		args     []string
		want     any
		json     bool
		exitCode int
	}{
		{"up flags after seat", []string{"up", "demo", "--dry-run", "--json"}, up, true, 0},
		{"up flags before and after seat", []string{"up", "--dry-run", "demo", "--verify=false"}, upNoVerify, false, 0},
		{"up flags before seat", []string{"up", "--dry-run", "--json", "demo"}, up, true, 0},
		{"up all", []string{"up", "--all", "--json"}, upAll, true, 0},
		{"up explicit options", []string{"up", "-seat", "demo", "--registry-dir", "/registry", "--sandbox-dir", "/sandbox", "--pf-token-dir=/tokens", "--shared-bin-dir", "/shared-bin", "--timeout", "5s", "--dry-run", "--quiet"}, upExplicit, false, 0},
		{"down all", []string{"down", "--all", "--dry-run"}, down, false, 0},
		{"down config", []string{"down", "--config", "seat.json", "--dry-run", "--quiet", "--json"}, downConfig, true, 0},
		{"status positional", []string{"status", "demo", "--json"}, status, true, 0},
		{"status terminated flags", []string{"status", "--json", "--", "--demo"}, statusTerminated, true, 0},
		{"status unhealthy", []string{"status", "offline", "--json"}, statusOffline, true, 1},
		{"register discover", []string{"register", "--discover", "--dry-run", "--json"}, discover, true, 0},
		{"register positional", []string{"register", "demo", "--proxy-port", "41235", "--dry-run"}, register, false, 0},
		{"register config and runtime options", []string{
			"register", "--config", "seat.json", "--seats-root", "/seats", "--run-dir", "/run",
			"--registry-dir", "/registry", "--shared-bin-dir", "/shared-bin", "--home", "/seats/demo", "--group", "ipc",
			"--execution", "demo", "--workspace", "/workspace", "--proxy-port=65535", "--proxy-ready-file", "/run/proxy.json",
			"--socket", "/run/host.sock", "--socket-group", "ipc", "--socket-mode", "0660", "--sanctuary-home", "/state",
			"--plan-file", "/plan.json", "--adapter", "shell", "--mode", "pty", "--vendor", "example", "--model", "example-model",
			"--reasoning", "low", "--supervisor", "supervisor", "--axiloom-home", "/axiloom", "--axiloom-host", "localhost",
			"--root-only", "--force", "--dry-run", "--json",
		}, registerConfig, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			got = nil
			if code := run(tc.args, &stdout, &stderr); code != tc.exitCode || stderr.Len() != 0 {
				t.Fatalf("run(%v) exit=%d, want %d, stderr=%q", tc.args, code, tc.exitCode, stderr.String())
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("runner options = %+v, want %+v", got, tc.want)
			}
			if tc.json {
				var report struct{ OK bool }
				if err := json.Unmarshal(stdout.Bytes(), &report); err != nil || report.OK != (tc.exitCode == 0) {
					t.Errorf("unexpected JSON report %q, error=%v", stdout.String(), err)
				}
			}
		})
	}
}

func TestBringupCLIUsageErrors(t *testing.T) {
	restoreBringupHooks(t)
	called := false
	seatUpFn = func(context.Context, seatprobe.SeatUpOptions) (seatprobe.SeatUpBatchResult, error) {
		called = true
		return seatprobe.SeatUpBatchResult{}, nil
	}
	seatDownFn = func(context.Context, seatprobe.SeatDownOptions) (seatprobe.SeatDownBatchResult, error) {
		called = true
		return seatprobe.SeatDownBatchResult{}, nil
	}
	seatStatusFn = func(context.Context, seatprobe.SeatStatusOptions) (seatprobe.SeatStatusBatchResult, error) {
		called = true
		return seatprobe.SeatStatusBatchResult{}, nil
	}
	registerSeatsFn = func(seatprobe.RegisterOptions) (seatprobe.RegisterBatchResult, error) {
		called = true
		return seatprobe.RegisterBatchResult{}, nil
	}
	check := func(args []string, wantError string) {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			called = false
			var stdout, stderr bytes.Buffer
			code := run(args, &stdout, &stderr)
			if code != 2 || called || stdout.Len() != 0 || !strings.Contains(stderr.String(), wantError) {
				t.Fatalf("exit=%d runnerCalled=%t stdout=%q stderr=%q, want exit 2 and error containing %q", code, called, stdout.String(), stderr.String(), wantError)
			}
		})
	}
	for _, cmd := range []string{"up", "down", "status"} {
		check([]string{cmd}, "specify a seat")
		check([]string{cmd, "demo", "--all"}, "--all cannot be combined")
		check([]string{cmd, "--all", "--seat", "demo"}, "--all cannot be combined")
		check([]string{cmd, "--all", "--config", "seat.json"}, "--all cannot be combined")
		check([]string{cmd, "demo", "--config", "seat.json"}, "--config cannot be combined")
		check([]string{cmd, "--seat", "demo", "--config", "seat.json"}, "--config cannot be combined")
		check([]string{cmd, "demo", "--seat", "other"}, "positional seat with --seat")
		check([]string{cmd, "demo", "other"}, "at most one positional seat")
		check([]string{cmd, "demo", "--config"}, "flag needs an argument")
		check([]string{cmd, "demo", "--", "--json"}, "at most one positional seat")
		check([]string{cmd, "demo", "--invalid"}, "flag provided but not defined")
	}
	check([]string{"register"}, "specify --discover")
	check([]string{"register", "--discover", "--seat", "demo"}, "--discover cannot be combined")
	check([]string{"register", "--discover", "--user="}, "--discover cannot be combined")
	check([]string{"register", "--discover", "--config", "seat.json"}, "--discover cannot be combined")
	check([]string{"register", "--discover", "demo"}, "--discover cannot be combined")
	check([]string{"register", "demo", "other"}, "at most one positional seat")
	check([]string{"register", "demo", "--proxy-port", "70000"}, "65535")
}

func TestBringupCLIReports(t *testing.T) {
	restoreBringupHooks(t)
	failed := errors.New("bring-up failed")
	for _, tc := range []struct {
		name  string
		ok    bool
		seats []seatprobe.SeatUpResult
		err   error
		code  int
	}{
		{"success", true, []seatprobe.SeatUpResult{{Seat: "demo", OK: true}}, nil, 0},
		{"unhealthy", false, []seatprobe.SeatUpResult{{Seat: "demo"}}, nil, 1},
		{"partial error", true, []seatprobe.SeatUpResult{{Seat: "demo", Error: failed.Error()}}, failed, 1},
		{"error without seats", false, nil, failed, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := seatprobe.SeatUpBatchResult{OK: tc.ok, Seats: tc.seats}
			if tc.err != nil {
				rep.Error = tc.err.Error()
			}
			seatUpFn = func(context.Context, seatprobe.SeatUpOptions) (seatprobe.SeatUpBatchResult, error) {
				return rep, tc.err
			}
			for _, jsonOut := range []bool{false, true} {
				var stdout, stderr bytes.Buffer
				args := []string{"up", "demo"}
				if jsonOut {
					args = append(args, "--json")
				}
				if code := run(args, &stdout, &stderr); code != tc.code {
					t.Errorf("run(%v) exit=%d, want %d", args, code, tc.code)
				}
				var wantStderr string
				switch {
				case tc.err != nil && len(tc.seats) == 0:
					wantStderr = tc.err.Error() + "\n"
					if stdout.Len() != 0 {
						t.Errorf("run(%v) unexpected stdout=%q", args, stdout.String())
					}
				case jsonOut:
					var decoded seatprobe.SeatUpBatchResult
					if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil || !reflect.DeepEqual(decoded, rep) {
						t.Errorf("run(%v) unexpected JSON %q, error=%v", args, stdout.String(), err)
					}
				default:
					if tc.err != nil {
						wantStderr = tc.err.Error() + "\n"
					}
					if want := seatprobe.RenderSeatUpBatch(rep); stdout.String() != want {
						t.Errorf("run(%v) stdout=%q, want %q", args, stdout.String(), want)
					}
				}
				if stderr.String() != wantStderr {
					t.Errorf("run(%v) stderr=%q, want %q", args, stderr.String(), wantStderr)
				}
			}
		})
	}
}

func TestBringupCLIHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"help"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("help exit=%d stderr=%q", code, stderr.String())
	}
	for _, cmd := range []string{"up", "down", "status", "register"} {
		if !strings.Contains(stdout.String(), "haligward-seat "+cmd+" ") {
			t.Errorf("help missing %q", cmd)
		}
		var subOut, subErr bytes.Buffer
		if code := run([]string{cmd, "-h"}, &subOut, &subErr); code != 0 {
			t.Errorf("%s -h exit=%d, want 0", cmd, code)
		}
	}
}

func TestBringupCLILockAndClaimsDirFlags(t *testing.T) {
	restoreBringupHooks(t)
	var gotUp seatprobe.SeatUpOptions
	var gotDown seatprobe.SeatDownOptions
	var gotStatus seatprobe.SeatStatusOptions
	seatUpFn = func(_ context.Context, opts seatprobe.SeatUpOptions) (seatprobe.SeatUpBatchResult, error) {
		gotUp = opts
		return seatprobe.SeatUpBatchResult{OK: true}, nil
	}
	seatDownFn = func(_ context.Context, opts seatprobe.SeatDownOptions) (seatprobe.SeatDownBatchResult, error) {
		gotDown = opts
		return seatprobe.SeatDownBatchResult{OK: true}, nil
	}
	seatStatusFn = func(_ context.Context, opts seatprobe.SeatStatusOptions) (seatprobe.SeatStatusBatchResult, error) {
		gotStatus = opts
		return seatprobe.SeatStatusBatchResult{OK: true}, nil
	}
	for _, tc := range []struct {
		args []string
	}{
		{[]string{"up", "demo", "--lock-dir", "/tmp/lck", "--claims-dir", "/tmp/clm"}},
		{[]string{"down", "demo", "--lock-dir", "/tmp/lck", "--claims-dir", "/tmp/clm"}},
		{[]string{"status", "--all", "--lock-dir", "/tmp/lck", "--claims-dir", "/tmp/clm"}},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(tc.args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) exit=%d stderr=%q", tc.args, code, stderr.String())
		}
	}
	if gotUp.LockDir != "/tmp/lck" || gotUp.ClaimsDir != "/tmp/clm" {
		t.Fatalf("up flags not propagated: %+v", gotUp)
	}
	if gotDown.LockDir != "/tmp/lck" || gotDown.ClaimsDir != "/tmp/clm" {
		t.Fatalf("down flags not propagated: %+v", gotDown)
	}
	if gotStatus.LockDir != "/tmp/lck" || gotStatus.ClaimsDir != "/tmp/clm" {
		t.Fatalf("status flags not propagated: %+v", gotStatus)
	}
}
