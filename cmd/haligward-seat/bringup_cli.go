package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/seatprobe"
)

var (
	seatUpFn        = seatprobe.SeatUp
	seatDownFn      = seatprobe.SeatDown
	seatStatusFn    = seatprobe.SeatStatus
	registerSeatsFn = seatprobe.RegisterSeats
)

// reorderFlagArgs puts flags and their values before positional arguments for flag.FlagSet.
func reorderFlagArgs(args []string, boolFlags map[string]bool) []string {
	flags := make([]string, 0, len(args))
	var positional []string
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" {
			flags = append(flags, arg)
			flags = append(flags, positional...)
			return append(flags, args...)
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		flags = append(flags, arg)
		name := strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-")
		if strings.Contains(name, "=") || boolFlags[name] {
			continue
		}
		if len(args) == 0 || args[0] == "--" {
			// Leave the flag last so Parse reports the missing value.
			return flags
		}
		flags = append(flags, args[0])
		args = args[1:]
	}
	return append(flags, positional...)
}

func parseBringupFlags(fs *flag.FlagSet, args []string) error {
	boolFlags := map[string]bool{"h": true, "help": true}
	fs.VisitAll(func(f *flag.Flag) {
		if value, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && value.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})
	return fs.Parse(reorderFlagArgs(args, boolFlags))
}

func bindSeatTargetFlags(fs *flag.FlagSet, seat *string, all *bool, configPath, registryDir, sharedBinDir *string) {
	fs.StringVar(seat, "seat", "", "logical seat name")
	fs.BoolVar(all, "all", false, "target all registered seats")
	fs.StringVar(configPath, "config", "", "path to seat config")
	fs.StringVar(registryDir, "registry-dir", seatprobe.DefaultRegistryDir, "seat registry directory")
	fs.StringVar(sharedBinDir, "shared-bin-dir", "", "override manifest shared binary directory (default: manifest or /opt/haligward/bin)")
}

func hasExplicitFlag(fs *flag.FlagSet, names ...string) bool {
	var found bool
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(names, f.Name) {
			found = true
		}
	})
	return found
}

func resolveSeatTarget(fs *flag.FlagSet, seat *string, all bool, configPath string) error {
	if fs.NArg() > 1 {
		return fmt.Errorf("expected at most one positional seat")
	}
	if fs.NArg() == 1 && hasExplicitFlag(fs, "seat") {
		return fmt.Errorf("cannot combine a positional seat with --seat")
	}
	if all && (fs.NArg() == 1 || hasExplicitFlag(fs, "seat", "config")) {
		return fmt.Errorf("--all cannot be combined with a seat or --config")
	}
	if hasExplicitFlag(fs, "config") && (fs.NArg() == 1 || hasExplicitFlag(fs, "seat")) {
		return fmt.Errorf("--config cannot be combined with a seat")
	}
	if fs.NArg() == 1 {
		*seat = fs.Arg(0)
	}
	if !all && strings.TrimSpace(*seat) == "" && strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("specify a seat, --all, or --config")
	}
	return nil
}

func flagParseExitCode(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}

func runUp(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts seatprobe.SeatUpOptions
	var quiet, jsonOut bool
	bindSeatTargetFlags(fs, &opts.Seat, &opts.All, &opts.ConfigPath, &opts.RegistryDir, &opts.SharedBinDir)
	fs.StringVar(&opts.SandboxDir, "sandbox-dir", seatprobe.DefaultSandboxDir, "Seatbelt SBPL profile directory")
	fs.StringVar(&opts.LockDir, "lock-dir", "", "root-private seat lock/state directory")
	fs.StringVar(&opts.ClaimsDir, "claims-dir", "", "operator-readable pending claims directory")
	fs.StringVar(&opts.PFTokenDir, "pf-token-dir", seatprobe.DefaultPFTokenDir, "legacy PF token directory to purge if present")
	fs.BoolVar(&opts.Verify, "verify", true, "verify seat health after bring-up")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "show planned bring-up without applying changes")
	fs.BoolVar(&quiet, "quiet", false, "suppress progress logging on stderr")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&opts.Timeout, "timeout", 30*time.Second, "per-command timeout")
	if err := parseBringupFlags(fs, args); err != nil {
		return flagParseExitCode(err)
	}
	if err := resolveSeatTarget(fs, &opts.Seat, opts.All, opts.ConfigPath); err != nil {
		_, _ = fmt.Fprintln(stderr, "haligward-seat up:", err)
		return 2
	}
	if !quiet {
		opts.Progress = stderr
	}
	rep, err := seatUpFn(context.Background(), opts)
	return writeSeatBatch(stdout, stderr, rep, seatprobe.RenderSeatUpBatch, jsonOut, rep.OK, len(rep.Seats), err)
}

func runDown(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts seatprobe.SeatDownOptions
	var quiet, jsonOut bool
	bindSeatTargetFlags(fs, &opts.Seat, &opts.All, &opts.ConfigPath, &opts.RegistryDir, &opts.SharedBinDir)
	fs.StringVar(&opts.SandboxDir, "sandbox-dir", seatprobe.DefaultSandboxDir, "Seatbelt SBPL profile directory")
	fs.StringVar(&opts.LockDir, "lock-dir", "", "root-private seat lock/state directory")
	fs.StringVar(&opts.ClaimsDir, "claims-dir", "", "operator-readable pending claims directory")
	fs.StringVar(&opts.PFTokenDir, "pf-token-dir", seatprobe.DefaultPFTokenDir, "legacy PF token directory to purge if present")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "show planned teardown without applying changes")
	fs.BoolVar(&quiet, "quiet", false, "suppress progress logging on stderr")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&opts.Timeout, "timeout", 30*time.Second, "per-command timeout")
	if err := parseBringupFlags(fs, args); err != nil {
		return flagParseExitCode(err)
	}
	if err := resolveSeatTarget(fs, &opts.Seat, opts.All, opts.ConfigPath); err != nil {
		_, _ = fmt.Fprintln(stderr, "haligward-seat down:", err)
		return 2
	}
	if !quiet {
		opts.Progress = stderr
	}
	rep, err := seatDownFn(context.Background(), opts)
	return writeSeatBatch(stdout, stderr, rep, seatprobe.RenderSeatDownBatch, jsonOut, rep.OK, len(rep.Seats), err)
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts seatprobe.SeatStatusOptions
	var jsonOut bool
	bindSeatTargetFlags(fs, &opts.Seat, &opts.All, &opts.ConfigPath, &opts.RegistryDir, &opts.SharedBinDir)
	fs.StringVar(&opts.SandboxDir, "sandbox-dir", seatprobe.DefaultSandboxDir, "Seatbelt SBPL profile directory")
	fs.StringVar(&opts.LockDir, "lock-dir", "", "root-private seat lock/state directory")
	fs.StringVar(&opts.ClaimsDir, "claims-dir", "", "operator-readable pending claims directory")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&opts.Timeout, "timeout", 15*time.Second, "per-command timeout")
	if err := parseBringupFlags(fs, args); err != nil {
		return flagParseExitCode(err)
	}
	if err := resolveSeatTarget(fs, &opts.Seat, opts.All, opts.ConfigPath); err != nil {
		_, _ = fmt.Fprintln(stderr, "haligward-seat status:", err)
		return 2
	}
	rep, err := seatStatusFn(context.Background(), opts)
	return writeSeatBatch(stdout, stderr, rep, seatprobe.RenderSeatStatusBatch, jsonOut, rep.OK, len(rep.Seats), err)
}

func runRegister(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("register", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts seatprobe.RegisterOptions
	var proxyPort uint
	var jsonOut bool
	fs.BoolVar(&opts.Discover, "discover", false, "discover seats under the seats root")
	fs.StringVar(&opts.SeatsRoot, "seats-root", seatprobe.DefaultSeatsRoot, "dedicated seat homes root directory")
	fs.StringVar(&opts.RunDir, "run-dir", seatprobe.DefaultRunDir, "seat runtime directory")
	fs.StringVar(&opts.RegistryDir, "registry-dir", seatprobe.DefaultRegistryDir, "seat registry directory")
	fs.StringVar(&opts.SharedBinDir, "shared-bin-dir", "", "override manifest shared binary directory (default: manifest or /opt/haligward/bin)")
	fs.StringVar(&opts.ConfigPath, "config", "", "path to seat config")
	fs.StringVar(&opts.Seat, "seat", "", "logical seat name")
	fs.StringVar(&opts.User, "user", "", "unprivileged seat username")
	fs.StringVar(&opts.Home, "home", "", "seat home directory")
	fs.StringVar(&opts.Group, "group", "", "shared IPC group")
	fs.StringVar(&opts.Runtime.Execution, "execution", "", "Sanctuary execution ID")
	fs.StringVar(&opts.Runtime.Workspace, "workspace", "", "seat workspace path")
	fs.UintVar(&proxyPort, "proxy-port", 0, "host proxy port")
	fs.StringVar(&opts.Runtime.ProxyReadyFile, "proxy-ready-file", "", "host proxy readiness file")
	fs.StringVar(&opts.Runtime.Socket, "socket", "", "Sanctuary host socket path")
	fs.StringVar(&opts.Runtime.SocketGroup, "socket-group", "", "Sanctuary socket group")
	fs.StringVar(&opts.Runtime.SocketMode, "socket-mode", "", "Sanctuary socket mode")
	fs.StringVar(&opts.Runtime.SanctuaryHome, "sanctuary-home", "", "Sanctuary state directory")
	fs.StringVar(&opts.Runtime.PlanFile, "plan-file", "", "Sanctuary plan file")
	fs.StringVar(&opts.Runtime.Adapter, "adapter", "", "Sanctuary adapter")
	fs.StringVar(&opts.Runtime.Mode, "mode", "", "Sanctuary execution mode")
	fs.StringVar(&opts.Runtime.Vendor, "vendor", "", "model vendor")
	fs.StringVar(&opts.Runtime.Model, "model", "", "model identifier")
	fs.StringVar(&opts.Runtime.Reasoning, "reasoning", "", "model reasoning level")
	fs.StringVar(&opts.Runtime.Supervisor, "supervisor", "", "supervisor execution ID")
	fs.StringVar(&opts.Runtime.AxiloomHome, "axiloom-home", "", "Axiloom state directory")
	fs.StringVar(&opts.Runtime.AxiloomHost, "axiloom-host", "", "Axiloom host")
	fs.BoolVar(&opts.RootOnly, "root-only", false, "require root for registry writes")
	fs.BoolVar(&opts.Force, "force", false, "overwrite existing registry manifests")
	fs.BoolVar(&opts.DryRun, "dry-run", false, "show planned registrations without writing manifests")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	if err := parseBringupFlags(fs, args); err != nil {
		return flagParseExitCode(err)
	}
	if opts.Discover && (fs.NArg() != 0 || hasExplicitFlag(fs, "seat", "user", "config")) {
		_, _ = fmt.Fprintln(stderr, "haligward-seat register: --discover cannot be combined with a seat, --user, or --config")
		return 2
	}
	if fs.NArg() > 1 || (fs.NArg() == 1 && opts.Seat != "") {
		_, _ = fmt.Fprintln(stderr, "haligward-seat register: expected at most one positional seat, used without --seat")
		return 2
	}
	if fs.NArg() == 1 {
		opts.Seat = fs.Arg(0)
	}
	if proxyPort > 65535 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat register: --proxy-port must be between 0 and 65535")
		return 2
	}
	opts.Runtime.ProxyPort = uint16(proxyPort)
	if !opts.Discover && strings.TrimSpace(opts.ConfigPath) == "" && strings.TrimSpace(opts.Seat) == "" && strings.TrimSpace(opts.User) == "" {
		_, _ = fmt.Fprintln(stderr, "haligward-seat register: specify --discover, --config, a seat, or --user")
		return 2
	}
	rep, err := registerSeatsFn(opts)
	return writeSeatBatch(stdout, stderr, rep, seatprobe.RenderRegisterBatch, jsonOut, rep.OK, len(rep.Seats), err)
}

func writeSeatBatch[T any](stdout, stderr io.Writer, rep T, render func(T) string, jsonOut, ok bool, seatCount int, err error) int {
	if jsonOut && (err == nil || seatCount > 0) {
		if code := writeJSON(stdout, stderr, rep); code != 0 {
			return code
		}
	} else {
		if err == nil || seatCount > 0 {
			_, _ = fmt.Fprint(stdout, render(rep))
		}
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
		}
	}
	if err != nil || !ok {
		return 1
	}
	return 0
}
