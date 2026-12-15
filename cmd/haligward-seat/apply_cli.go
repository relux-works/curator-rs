package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/seatplugins"
	"github.com/relux-works/haligward/internal/seatprobe"
)

var applySeatV2Func = seatprobe.ApplySeatV2

func addEffectiveDirFlags(fs *flag.FlagSet, dirs *seatprobe.EffectiveDirs) {
	fs.StringVar(&dirs.RegistryDir, "registry-dir", "", "seat registry directory (default /opt/haligward/etc/seats)")
	fs.StringVar(&dirs.SandboxDir, "sandbox-dir", "", "Seatbelt profile directory (default /opt/haligward/etc/sandbox)")
	fs.StringVar(&dirs.SharedBinDir, "shared-bin-dir", "", "shared read-only binary directory (default /opt/haligward/bin)")
	fs.StringVar(&dirs.RunDir, "run-dir", "", "shared IPC run root directory (default /opt/haligward/run)")
	fs.StringVar(&dirs.LockDir, "lock-dir", "", "root-private seat lock/state directory (default /opt/haligward/etc/.sandbox-locks)")
	fs.StringVar(&dirs.OpsDir, "ops-dir", "", "root-private operation records directory (default /opt/haligward/etc/.ops)")
	fs.StringVar(&dirs.ClaimsDir, "claims-dir", "", "operator-readable pending claims directory (default /opt/haligward/etc/claims)")
}

func runApply(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath string
	var dirs seatprobe.EffectiveDirs
	var dryRun, skipVerify, liveSmoke, rootOnly, quiet, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat-config/v2 manifest JSON (required)")
	addEffectiveDirFlags(fs, &dirs)
	fs.BoolVar(&dryRun, "dry-run", false, "validate preflight and print plan with zero host mutations")
	fs.BoolVar(&skipVerify, "skip-verify", false, "skip extended verification (marks seat applied_unverified)")
	fs.BoolVar(&liveSmoke, "live-smoke", false, "also run generic proxy and endpoint live connectivity smoke during verify")
	fs.BoolVar(&rootOnly, "root-only", false, "publish registry manifest as root-only even under sudo")
	fs.BoolVar(&quiet, "quiet", false, "suppress progress logging")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per-step timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: apply accepts flags only")
		return 2
	}
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	rep, err := applySeatV2Func(context.Background(), seatprobe.ApplyOptions{
		ConfigPath: configPath,
		Dirs:       dirs,
		DryRun:     dryRun,
		SkipVerify: skipVerify,
		LiveSmoke:  liveSmoke,
		RootOnly:   rootOnly,
		Timeout:    timeout,
		Progress:   progress,
		PluginVerify: func(ctx context.Context, cfg seatprobe.SeatConfig, adm *seatprobe.SeatSandboxAdmission) error {
			reg := seatplugins.DefaultRegistry(seatplugins.Runtime{
				Timeout:     timeout,
				SandboxDir:  dirs.SandboxDir,
				RegistryDir: dirs.RegistryDir,
			})
			_, ok := seatplugins.VerifyAll(ctx, cfg, reg)
			if !ok {
				return fmt.Errorf("seat plugins verification failed")
			}
			_ = adm
			return nil
		},
	})
	if jsonOut {
		_ = writeJSON(stdout, stderr, rep)
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderApplyReport(rep))
	}
	if err != nil {
		return seatprobe.ExitCodeForError(err)
	}
	return 0
}

func runRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var seat string
	var dirs seatprobe.EffectiveDirs
	var confirm, dryRun, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&seat, "seat", "", "logical seat name to remove (required)")
	addEffectiveDirFlags(fs, &dirs)
	fs.BoolVar(&confirm, "confirm", false, "confirm destructive seat removal (required)")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned 2-phase teardown without mutating host")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per-step timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: remove accepts at most one positional seat name")
		return 2
	}
	if strings.TrimSpace(seat) == "" && fs.NArg() == 1 {
		seat = strings.TrimSpace(fs.Arg(0))
	}
	rep, err := seatprobe.RemoveSeatV2(context.Background(), seatprobe.RemoveOptions{
		Seat:    seat,
		Confirm: confirm,
		DryRun:  dryRun,
		Dirs:    dirs,
		Timeout: timeout,
	})
	if jsonOut {
		_ = writeJSON(stdout, stderr, rep)
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderRemoveReport(rep))
	}
	if err != nil {
		return seatprobe.ExitCodeForError(err)
	}
	return 0
}

func runProxyApply(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy-apply", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, proxyBin string
	var dirs seatprobe.EffectiveDirs
	var dryRun, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat-config/v2 manifest JSON (required)")
	fs.StringVar(&proxyBin, "proxy-bin", "", "optional explicit path to haligward-proxy binary")
	addEffectiveDirFlags(fs, &dirs)
	fs.BoolVar(&dryRun, "dry-run", false, "validate config and print planned proxy LaunchAgent without mutating")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 15*time.Second, "convergence wait timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: proxy-apply accepts flags only")
		return 2
	}
	rep, err := seatprobe.ProxyApply(context.Background(), seatprobe.ProxyApplyOptions{
		ConfigPath:  configPath,
		Dirs:        dirs,
		ProxyBinary: proxyBin,
		DryRun:      dryRun,
		WaitTimeout: timeout,
	})
	if jsonOut {
		_ = writeJSON(stdout, stderr, rep)
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderProxyApplyReport(rep))
	}
	if err != nil {
		return seatprobe.ExitCodeForError(err)
	}
	return 0
}

func runProxyRemove(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy-remove", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var seat, opID string
	var dirs seatprobe.EffectiveDirs
	var confirm, dryRun, jsonOut bool
	fs.StringVar(&seat, "seat", "", "logical seat name (required)")
	fs.StringVar(&opID, "operation-id", "", "retirement operation ID from `sudo haligward-seat remove`")
	addEffectiveDirFlags(fs, &dirs)
	fs.BoolVar(&confirm, "confirm", false, "confirm destructive proxy LaunchAgent retirement (required)")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned proxy retirement without mutating")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: proxy-remove accepts at most one positional seat name")
		return 2
	}
	if strings.TrimSpace(seat) == "" && fs.NArg() == 1 {
		seat = strings.TrimSpace(fs.Arg(0))
	}
	rep, err := seatprobe.ProxyRemove(context.Background(), seatprobe.ProxyRemoveOptions{
		Seat:        seat,
		OperationID: opID,
		Confirm:     confirm,
		DryRun:      dryRun,
		Dirs:        dirs,
	})
	if jsonOut {
		_ = writeJSON(stdout, stderr, rep)
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderProxyRemoveReport(rep))
	}
	if err != nil {
		return seatprobe.ExitCodeForError(err)
	}
	return 0
}
