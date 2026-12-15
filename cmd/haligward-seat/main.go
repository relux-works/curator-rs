// Command haligward-seat is the Step-0 OS-isolation, seat lifecycle, and
// credential probe CLI for unprivileged macOS seat experiments.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/relux-works/haligward/internal/harnessregistry"
	"github.com/relux-works/haligward/internal/seatplugins"
	"github.com/relux-works/haligward/internal/seatprobe"
)

const usageText = `haligward-seat: Step-0 OS-isolation, seat lifecycle, plugins, Sanctuary launcher, and credential probe CLI

Usage:
  haligward-seat apply --config <seat.json> [--dry-run] [--skip-verify] [--live-smoke] [--json]
  haligward-seat remove --seat <name> --confirm [--dry-run] [--json]
  haligward-seat proxy-apply --config <seat.json> [--dry-run] [--json]
  haligward-seat proxy-remove --seat <name> [--operation-id <id>] --confirm [--dry-run] [--json]
  haligward-seat init (--seat <name> | --user <name>) [--seats-root /opt/haligward/seats] [--home <path>] [--group haligward-ipc] [--full-name <name>] [--hidden=true] [--harnesses <csv>] [--shared-bin-dir /opt/haligward/bin] [--out seat.json] [--force]
  haligward-seat register (--discover [--seats-root /opt/haligward/seats] [--run-dir /opt/haligward/run] | --seat <name> [--user <name>] [--home <path>] [--proxy-port <port>] ...) [--registry-dir /opt/haligward/etc/seats] [--force] [--dry-run] [--json]
  haligward-seat up [<seat> | --all | --config <path>] [--registry-dir /opt/haligward/etc/seats] [--sandbox-dir /opt/haligward/etc/sandbox] [--pf-token-dir /var/db/haligward-seat-pf] [--shared-bin-dir /opt/haligward/bin] [--verify=true] [--dry-run] [--quiet] [--json]
  haligward-seat down [<seat> | --all | --config <path>] [--registry-dir /opt/haligward/etc/seats] [--sandbox-dir /opt/haligward/etc/sandbox] [--pf-token-dir /var/db/haligward-seat-pf] [--shared-bin-dir /opt/haligward/bin] [--dry-run] [--quiet] [--json]
  haligward-seat status [<seat> | --all | --config <path>] [--registry-dir /opt/haligward/etc/seats] [--sandbox-dir /opt/haligward/etc/sandbox] [--shared-bin-dir /opt/haligward/bin] [--json]
  haligward-seat create (--config seat.json | --seat <name> | --user <name>) [--seats-root /opt/haligward/seats] [--home <path>] [--group <name>] [--apply] [--skip-sync-bins] [--skip-plugins] [--skip-isolation-check] [--json]   (alias: provision)
  haligward-seat zero-secret (--config seat.json | --seat <name> | --user <name>) [--home <path>] [--proxy-url <url>] [--ca-bundle <path>] [--sign-sock <path>] [--signing-pub-key <line> | --signing-pub-key-file <path>] [--git-hosts github.com] [--apply] [--json]
  haligward-seat verify (--config seat.json | --seat <name> | --user <name>) [--home <path>] [--operator-home <path>] [--interactive-sudo] [--quiet] [--json]
  haligward-seat sync-bins [--config seat.json] [--harnesses <csv>] [--dest /opt/haligward/bin] [--apply] [--json]
  haligward-seat sync-auth (--config seat.json | --seat <name> | --user <name>) [--home <path>] [--harnesses <csv>] [--<harness>-token-file <0600-path>] [--apply] [--json]
  haligward-seat sanctuary start|status|stop|attach (--config seat.json | --seat <name> | --user <name>) [--execution <id>] [--harness <name> | --cmd <cmd>] [--socket <path>] [--socket-group haligward-ipc] [--socket-mode 0660] [--supervisor <exec>] [--supervisor-socket <path>] [--fresh] [--interactive-sudo] [--dry-run] [--json]
  haligward-seat delete (--config seat.json | --seat <name> | --user <name>) [--home <path>] [--group <name>] [--remove-group] [--skip-plugins] [--apply] [--json]                              (alias: destroy)
  haligward-seat check-isolation (--config seat.json | --seat <name> | --user <name>) [--home <path>] [--operator-home <path>] [--interactive-sudo] [--quiet] [--json]
  haligward-seat login (--config seat.json | --seat <name> | --user <name>) --harness <name> [--home <path>] [--exec-mode sudo|asuser] [--interactive-sudo] [--dry-run] [--json]
  haligward-seat probe (--config seat.json | --seat <name> | --user <name>) [--home <path>] [--harnesses <csv>] [--out <dir>] [--exec-mode sudo|asuser] [--interactive-sudo] [--skip-call] [--force-unauth-probe] [--call-timeout 25s] [--quiet] [--dry-run] [--json]
  haligward-seat plan (--config seat.json | --seat <name> | --user <name>) [--seats-root /opt/haligward/seats] [--home <path>] [--group haligward-ipc] [--json]
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprint(stdout, usageText)
		return 0
	case "apply":
		return runApply(args[1:], stdout, stderr)
	case "remove":
		return runRemove(args[1:], stdout, stderr)
	case "proxy-apply":
		return runProxyApply(args[1:], stdout, stderr)
	case "proxy-remove":
		return runProxyRemove(args[1:], stdout, stderr)
	case "init":
		return runInit(args[1:], stdout, stderr)
	case "register":
		return runRegister(args[1:], stdout, stderr)
	case "up":
		return runUp(args[1:], stdout, stderr)
	case "down":
		return runDown(args[1:], stdout, stderr)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "create", "provision":
		return runProvision(args[1:], stdout, stderr)
	case "zero-secret":
		return runZeroSecret(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr)
	case "sync-bins":
		return runSyncBins(args[1:], stdout, stderr)
	case "sync-auth":
		return runSyncAuth(args[1:], stdout, stderr)
	case "sanctuary":
		return runSanctuary(args[1:], stdout, stderr)
	case "delete", "destroy":
		return runDestroy(args[1:], stdout, stderr)
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "check-isolation":
		return runCheckIsolation(args[1:], stdout, stderr)
	case "login":
		return runLogin(args[1:], stdout, stderr)
	case "probe":
		return runProbe(args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "haligward-seat: unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func splitCSV(csv string) []string {
	var out []string
	for _, tok := range strings.Split(csv, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func loadAndMergeSeatConfig(fs *flag.FlagSet, configPath, seat, user, home, seatsRoot, group, fullName string, hidden bool, harnessesCSV string) (seatprobe.SeatConfig, error) {
	return loadSeatConfigWithRegistry(fs, configPath, "", false, seat, user, home, seatsRoot, group, fullName, hidden, harnessesCSV)
}

func loadSeatConfigWithRegistry(fs *flag.FlagSet, configPath, registryDir string, lookupRegistry bool, seat, user, home, seatsRoot, group, fullName string, hidden bool, harnessesCSV string) (seatprobe.SeatConfig, error) {
	var cfg seatprobe.SeatConfig
	loadedFromRegistry := false
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if strings.TrimSpace(configPath) != "" {
		loaded, err := seatprobe.LoadSeatConfig(strings.TrimSpace(configPath))
		if err != nil {
			return seatprobe.SeatConfig{}, err
		}
		cfg = loaded
	} else if lookupRegistry && (strings.TrimSpace(seat) != "" || strings.TrimSpace(user) != "") {
		// Normalize to the canonical logical seat identifier FIRST so aliases such as
		// --seat hw-<name> or --user hw-<name> resolve the registered seat accurately (P1-16, NEW-03).
		candSeat, _, _ := seatprobe.NormalizeSeatIdentity(strings.TrimSpace(seat), strings.TrimSpace(user), "", seatsRoot)
		if candSeat != "" {
			regCfg, _, found, rerr := seatprobe.LoadRegisteredSeatConfig(registryDir, candSeat)
			if rerr != nil {
				return seatprobe.SeatConfig{}, rerr
			}
			if found {
				cfg = regCfg
				loadedFromRegistry = true
			}
		}
		if !loadedFromRegistry {
			cfg.Version = seatprobe.SeatConfigSchemaVersion
			cfg.Hidden = true
		}
	} else {
		cfg.Version = seatprobe.SeatConfigSchemaVersion
		cfg.Hidden = true
	}

	if setFlags["seat"] && !loadedFromRegistry {
		cfg.Seat = strings.TrimSpace(seat)
		if !setFlags["user"] {
			cfg.User = ""
		}
		if !setFlags["home"] {
			cfg.Home = ""
		}
	}
	if setFlags["user"] && (!loadedFromRegistry || !cfg.IsV2()) {
		cfg.User = strings.TrimSpace(user)
		if !setFlags["seat"] && !loadedFromRegistry {
			cfg.Seat = ""
		}
	}
	if setFlags["home"] {
		cfg.Home = strings.TrimSpace(home)
	}
	if setFlags["group"] {
		cfg.Group = strings.TrimSpace(group)
	}
	if setFlags["full-name"] {
		cfg.FullName = strings.TrimSpace(fullName)
	}
	if setFlags["hidden"] {
		cfg.Hidden = hidden
	}
	if setFlags["harnesses"] {
		cfg.Harnesses = splitCSV(harnessesCSV)
	}
	if !loadedFromRegistry {
		if strings.TrimSpace(seatsRoot) != "" && !setFlags["home"] && strings.TrimSpace(configPath) == "" {
			cfg.Seat, cfg.User, cfg.Home = seatprobe.NormalizeSeatIdentity(cfg.Seat, cfg.User, "", seatsRoot)
		} else if strings.TrimSpace(seatsRoot) != "" && setFlags["seats-root"] && !setFlags["home"] {
			cfg.Seat, cfg.User, cfg.Home = seatprobe.NormalizeSeatIdentity(cfg.Seat, cfg.User, "", seatsRoot)
		}
	} else if !cfg.IsV2() && strings.TrimSpace(seatsRoot) != "" && setFlags["seats-root"] && !setFlags["home"] {
		// Preserve explicit --seats-root override on registered v1 seats (R3-03) and
		// clear home-derived runtime defaults so Validate re-derives under the new home.
		cfg.Seat, cfg.User, cfg.Home = seatprobe.NormalizeSeatIdentity(cfg.Seat, cfg.User, "", seatsRoot)
		cfg.Runtime = nil
	}
	return cfg.WithDefaults(), nil
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var seat, user, home, seatsRoot, group, fullName, harnessesCSV, sharedBinDir, outPath string
	var hidden, force bool
	fs.StringVar(&seat, "seat", "", "logical seat name (defaults OS user to hw-<seat> and home to <seats-root>/<seat>)")
	fs.StringVar(&user, "user", "", "explicit OS seat username (backward-compatible alternative to --seat)")
	fs.StringVar(&seatsRoot, "seats-root", seatprobe.DefaultSeatsRoot, "dedicated agent homes root directory")
	fs.StringVar(&home, "home", "", "shifted home directory (defaults to <seats-root>/<seat>)")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "shared IPC group")
	fs.StringVar(&fullName, "full-name", "", "account display name")
	fs.BoolVar(&hidden, "hidden", true, "hide account from macOS login window (IsHidden=1)")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to registered Step-0 matrix)")
	fs.StringVar(&sharedBinDir, "shared-bin-dir", seatprobe.SharedBinDir, "shared read-only binary directory for git-cow staging")
	fs.StringVar(&outPath, "out", "seat.json", "output config path ('-' prints to stdout)")
	fs.BoolVar(&force, "force", false, "overwrite existing output file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: init accepts flags only")
		return 2
	}
	cfg, err := seatprobe.NewStarterSeatConfigWithSeat(seat, user, home, seatsRoot, group, fullName, hidden, splitCSV(harnessesCSV))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if strings.TrimSpace(outPath) == "-" {
		return writeJSON(stdout, stderr, cfg)
	}
	if err := seatprobe.SaveSeatConfig(outPath, cfg, force); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	gitCow := seatprobe.StageGitCowIfInstalled(sharedBinDir, "", nil)
	_, _ = fmt.Fprintf(stdout, "Wrote starter SeatConfig to %s (seat=%s user=%s home=%s group=%s)\n", outPath, cfg.Seat, cfg.User, cfg.Home, cfg.Group)
	if gitCow.Status == "staged" || gitCow.Status == "up_to_date" || gitCow.Status == "already_shared" {
		_, _ = fmt.Fprintf(stdout, "git-cow: [%s] %s\n", strings.ToUpper(gitCow.Status), gitCow.Detail)
	} else if gitCow.Status == "planned" {
		_, _ = fmt.Fprintf(stdout, "git-cow: detected (%s); run 'sudo haligward-seat sync-bins --apply' to stage into %s/git-cow\n", gitCow.SourcePath, sharedBinDir)
	}
	return 0
}

func runZeroSecret(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("zero-secret", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, registryDir, seat, user, home, seatsRoot, proxyURL, caBundle, signSock, pubKey, pubKeyFile, gitHostsCSV, gitName, gitEmail string
	var apply, jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&seatsRoot, "seats-root", seatprobe.DefaultSeatsRoot, "dedicated agent homes root directory")
	fs.StringVar(&home, "home", "", "shifted home directory")
	fs.StringVar(&proxyURL, "proxy-url", "", "host haligward-proxy URL (e.g. http://127.0.0.1:41234)")
	fs.StringVar(&caBundle, "ca-bundle", "", "combined CA bundle path for seat HTTPS/git")
	fs.StringVar(&signSock, "sign-sock", "", "host sign.sock path (default /opt/haligward/run/<seat>/sign.sock)")
	fs.StringVar(&pubKey, "signing-pub-key", "", "read-only ssh-ed25519 public key line")
	fs.StringVar(&pubKeyFile, "signing-pub-key-file", "", "path to read-only *.pub file to copy into seat (0444)")
	fs.StringVar(&gitHostsCSV, "git-hosts", "github.com", "comma-separated git hosts to rewrite via insteadOf https://")
	fs.StringVar(&gitName, "git-user-name", "", "git user.name inside seat .gitconfig")
	fs.StringVar(&gitEmail, "git-user-email", "", "git user.email inside seat .gitconfig")
	fs.BoolVar(&apply, "apply", false, "apply zero-secret files (dry-run by default)")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadSeatConfigWithRegistry(fs, configPath, registryDir, true, seat, user, home, seatsRoot, "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if cfg.IsV2() {
		_, _ = fmt.Fprintln(stderr, "v1_v2_field_mismatch: zero-secret is a legacy seat-config/v1 command; use `sudo haligward-seat apply --config ...` for seat-config/v2")
		return 2
	}
	if strings.TrimSpace(pubKey) == "" && strings.TrimSpace(pubKeyFile) != "" {
		raw, rerr := os.ReadFile(strings.TrimSpace(pubKeyFile))
		if rerr != nil {
			_, _ = fmt.Fprintf(stderr, "haligward-seat zero-secret: reading pubkey file: %v\n", rerr)
			return 1
		}
		pubKey = strings.TrimSpace(string(raw))
	}
	if cfg.ZeroSecret != nil {
		if proxyURL == "" {
			proxyURL = cfg.ZeroSecret.ProxyURL
		}
		if caBundle == "" {
			caBundle = cfg.ZeroSecret.CABundlePath
		}
		if signSock == "" {
			signSock = cfg.ZeroSecret.SignSocket
		}
		if pubKey == "" {
			pubKey = cfg.ZeroSecret.SigningPubKey
		}
		if gitName == "" {
			gitName = cfg.ZeroSecret.GitUserName
		}
		if gitEmail == "" {
			gitEmail = cfg.ZeroSecret.GitUserEmail
		}
	}
	rep, err := seatprobe.ProvisionZeroSecret(seatprobe.ZeroSecretOptions{
		SeatName:      cfg.Seat,
		SeatUser:      cfg.User,
		SeatHome:      cfg.Home,
		ProxyURL:      proxyURL,
		CABundlePath:  caBundle,
		SignSocket:    signSock,
		SigningPubKey: pubKey,
		GitHosts:      splitCSV(gitHostsCSV),
		GitUserName:   gitName,
		GitUserEmail:  gitEmail,
		Apply:         apply,
	})
	if jsonOut {
		_ = writeJSON(stdout, stderr, rep)
		if err != nil || !rep.OK {
			return 1
		}
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	mode := "DRY-RUN"
	if rep.Applied {
		mode = "APPLIED OK"
	}
	_, _ = fmt.Fprintf(stdout, "Haligward Seat Zero-Secret (%s): user=%s home=%s sign_sock=%s\n", mode, rep.User, rep.Home, rep.SignSocket)
	for _, st := range rep.Steps {
		_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(st.Status), st.Name, st.Detail)
	}
	return 0
}

type createCLIReport struct {
	seatprobe.ProvisionReport
	Plugins []seatplugins.PluginReport `json:"plugins,omitempty"`
}

type deleteCLIReport struct {
	seatprobe.DestroyReport
	Plugins []seatplugins.PluginReport `json:"plugins,omitempty"`
}

type verifyCLIReport struct {
	OK        bool                       `json:"ok"`
	Isolation seatprobe.IsolationReport  `json:"isolation"`
	Plugins   []seatplugins.PluginReport `json:"plugins,omitempty"`
}

func runProvision(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, seatsRoot, group, fullName, sharedBinDir, sandboxDir, registryDir string
	var hidden, apply, skipSync, skipPlugins, skipIso, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name (defaults user=hw-<seat>, home=<seats-root>/<seat>)")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&seatsRoot, "seats-root", seatprobe.DefaultSeatsRoot, "dedicated agent homes root directory")
	fs.StringVar(&home, "home", "", "shifted home directory")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "shared IPC group")
	fs.StringVar(&fullName, "full-name", "", "account display name")
	fs.StringVar(&sharedBinDir, "shared-bin-dir", seatprobe.SharedBinDir, "shared read-only binary staging directory")
	fs.StringVar(&sandboxDir, "sandbox-dir", "", "Seatbelt profile directory (defaults to /opt/haligward/etc/sandbox)")
	fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
	fs.BoolVar(&hidden, "hidden", true, "hide account from macOS login window")
	fs.BoolVar(&apply, "apply", false, "apply OS changes (dry-run by default; requires sudo/root)")
	fs.BoolVar(&skipSync, "skip-sync-bins", false, "skip shared binary staging into /opt/haligward/bin")
	fs.BoolVar(&skipPlugins, "skip-plugins", false, "skip configured SeatPlugins provisioning")
	fs.BoolVar(&skipIso, "skip-isolation-check", false, "skip automatic post-create check-isolation")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per-command timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: create accepts flags only")
		return 2
	}
	cfg, err := loadSeatConfigWithRegistry(fs, configPath, registryDir, true, seat, user, home, seatsRoot, group, fullName, hidden, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if cfg.IsV2() {
		_, _ = fmt.Fprintln(stderr, "v1_v2_field_mismatch: create/provision is for seat-config/v1; use `sudo haligward-seat apply --config ...` for seat-config/v2")
		return 2
	}
	ctx := context.Background()
	rep, err := seatprobe.Provision(ctx, seatprobe.ProvisionOptions{
		Config:             cfg,
		Apply:              apply,
		SkipSyncBins:       skipSync,
		SkipIsolationCheck: skipIso,
		SharedBinDir:       sharedBinDir,
		Timeout:            timeout,
	})
	outRep := createCLIReport{ProvisionReport: rep}
	if err != nil {
		if len(rep.Steps) > 0 {
			if jsonOut {
				_ = writeJSON(stdout, stderr, outRep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderProvisionReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		if apply {
			return 1
		}
		return 2
	}
	if !skipPlugins && rep.OK {
		plugins := seatplugins.DefaultRegistry(seatplugins.Runtime{
			Timeout:     timeout,
			SandboxDir:  sandboxDir,
			RegistryDir: registryDir,
		})
		plugReps, perr := seatplugins.ProvisionAll(ctx, cfg, apply, plugins)
		outRep.Plugins = plugReps
		if perr != nil {
			outRep.OK = false
			outRep.Error = perr.Error()
		}
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, outRep); code != 0 {
			return code
		}
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderProvisionReport(rep))
		if len(outRep.Plugins) > 0 {
			_, _ = fmt.Fprint(stdout, "\n"+seatplugins.RenderPluginReports(outRep.Plugins))
		}
	}
	if !outRep.OK {
		return 1
	}
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, operatorHome, sandboxDir, registryDir, lockDir, opsDir, claimsDir, runDir, sharedBinDir string
	var interactiveSudo, liveSmoke, quiet, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory to verify EACCES against")
	fs.StringVar(&sandboxDir, "sandbox-dir", "", "Seatbelt profile directory (defaults to /opt/haligward/etc/sandbox)")
	fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
	fs.StringVar(&lockDir, "lock-dir", "", "root-private seat lock directory")
	fs.StringVar(&opsDir, "ops-dir", "", "root-private operation records directory")
	fs.StringVar(&claimsDir, "claims-dir", "", "operator-readable pending claims directory")
	fs.StringVar(&runDir, "run-dir", "", "shared IPC run directory")
	fs.StringVar(&sharedBinDir, "shared-bin-dir", "", "shared binary directory")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then run checks with sudo -n")
	fs.BoolVar(&liveSmoke, "live-smoke", false, "run generic proxy /healthz and declared Unix endpoint live connectivity smoke")
	fs.BoolVar(&quiet, "quiet", false, "suppress real-time progress logging on stderr")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 25*time.Second, "per-check timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: verify accepts flags only")
		return 2
	}
	cfg, err := loadSeatConfigWithRegistry(fs, configPath, registryDir, true, seat, user, home, "", "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	ctx := context.Background()
	if cfg.IsV2() || liveSmoke {
		dirs := seatprobe.EffectiveDirs{
			RegistryDir:  registryDir,
			SandboxDir:   sandboxDir,
			SharedBinDir: sharedBinDir,
			RunDir:       runDir,
			LockDir:      lockDir,
			OpsDir:       opsDir,
			ClaimsDir:    claimsDir,
		}
		vrep, verr := seatprobe.VerifySeat(ctx, seatprobe.VerifySeatOptions{
			Seat:       cfg.Seat,
			ConfigPath: configPath,
			Dirs:       dirs,
			LiveSmoke:  liveSmoke,
			Timeout:    timeout,
			PluginVerify: func(vctx context.Context, vcfg seatprobe.SeatConfig, adm *seatprobe.SeatSandboxAdmission) error {
				reg := seatplugins.DefaultRegistry(seatplugins.Runtime{
					Timeout:         timeout,
					InteractiveSudo: interactiveSudo,
					SandboxDir:      sandboxDir,
					RegistryDir:     registryDir,
				})
				_, ok := seatplugins.VerifyAll(vctx, vcfg, reg)
				if !ok {
					return errors.New("seat plugins verification failed")
				}
				_ = adm
				return nil
			},
		})
		if jsonOut {
			_ = writeJSON(stdout, stderr, vrep)
		} else {
			_, _ = fmt.Fprint(stdout, seatprobe.RenderVerifySeatReport(vrep))
		}
		if verr != nil {
			return seatprobe.ExitCodeForError(verr)
		}
		return 0
	}
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	isoRep, err := seatprobe.CheckIsolation(ctx, seatprobe.CheckIsolationOptions{
		User:            cfg.User,
		ConfigPath:      configPath,
		SeatHome:        cfg.Home,
		OperatorHome:    operatorHome,
		InteractiveSudo: interactiveSudo,
		Timeout:         timeout,
		Progress:        progress,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
		return 2
	}
	plugins := seatplugins.DefaultRegistry(seatplugins.Runtime{
		Timeout:         timeout,
		InteractiveSudo: interactiveSudo,
		SandboxDir:      sandboxDir,
		RegistryDir:     registryDir,
	})
	plugReps, plugsOK := seatplugins.VerifyAll(ctx, cfg, plugins)
	outRep := verifyCLIReport{
		OK:        isoRep.Passed && plugsOK,
		Isolation: isoRep,
		Plugins:   plugReps,
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, outRep); code != 0 {
			return code
		}
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderIsolationReport(isoRep))
		if len(plugReps) > 0 {
			_, _ = fmt.Fprint(stdout, "\n"+seatplugins.RenderPluginReports(plugReps))
		}
	}
	if !outRep.OK {
		return 1
	}
	return 0
}

func runSyncBins(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync-bins", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, harnessesCSV, destDir string
	var apply, jsonOut bool
	fs.StringVar(&configPath, "config", "", "optional path to seat.json config")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to config or registered Step-0 matrix)")
	fs.StringVar(&destDir, "dest", seatprobe.SharedBinDir, "shared read-only binary staging directory")
	fs.BoolVar(&apply, "apply", false, "copy binaries into shared staging dir (dry-run by default; requires sudo/root)")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: sync-bins accepts flags only")
		return 2
	}
	var harnesses []string
	var syncOpts seatprobe.SyncBinsOptions
	if strings.TrimSpace(configPath) != "" {
		loaded, err := seatprobe.LoadSeatConfig(strings.TrimSpace(configPath))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 2
		}
		if loaded.IsV2() {
			// Standalone sync-bins does not enforce cross-seat v2 release pin
			// reconciliation across registry/claims; restrict to v1 (NEW-04).
			_, _ = fmt.Fprintln(stderr, "v1_v2_field_mismatch: standalone sync-bins is for seat-config/v1; use `sudo haligward-seat apply --config ...` for seat-config/v2")
			return 2
		}
		harnesses = loaded.Harnesses
	}
	if strings.TrimSpace(harnessesCSV) != "" {
		harnesses = splitCSV(harnessesCSV)
	}
	syncOpts.Harnesses = harnesses
	syncOpts.DestDir = destDir
	syncOpts.Apply = apply
	rep, err := seatprobe.SyncBins(syncOpts)
	if err != nil {
		if len(rep.Items) > 0 {
			if jsonOut {
				_ = writeJSON(stdout, stderr, rep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncBinsReport(rep))
			}
			if apply {
				return 1
			}
			return seatprobe.ExitCodeForError(err)
		}
		_, _ = fmt.Fprintln(stderr, err)
		// Preserve legacy v1 sync-bins CLI exit mapping (apply -> 1, dry-run -> 2)
		// while keeping probe.go harness errors typed as usage exit 2 for v2 (R4-03).
		if apply {
			return 1
		}
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, rep)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncBinsReport(rep))
	return 0
}

func runSyncAuth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync-auth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, operatorHome, harnessesCSV string
	var apply, jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory (defaults to SUDO_USER or current home)")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to config or registered Step-0 matrix)")
	fs.BoolVar(&apply, "apply", false, "write 0600 seat-owned auth files (dry-run by default; requires sudo/root)")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")

	// Register per-harness optional 0600 token-file flags dynamically from
	// harnessregistry so harness identifiers stay inside the registry owner.
	tokenFlagPtrs := map[string]*string{}
	for _, t := range harnessregistry.DefaultSeatProbeTargets() {
		if t.AuthSync.TokenFileFlag != "" {
			var v string
			fs.StringVar(&v, t.AuthSync.TokenFileFlag, "", fmt.Sprintf("optional 0600 token file for %s (never reads Keychain)", t.Name))
			tokenFlagPtrs[t.Name] = &v
		}
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: sync-auth accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, seat, user, home, "", "", "", true, harnessesCSV)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	tokenFiles := map[string]string{}
	for name, ptr := range tokenFlagPtrs {
		if p := strings.TrimSpace(*ptr); p != "" {
			tokenFiles[name] = p
		}
	}
	rep, err := seatprobe.SyncAuth(seatprobe.SyncAuthOptions{
		User:         cfg.User,
		ConfigPath:   configPath,
		SeatHome:     cfg.Home,
		OperatorHome: operatorHome,
		Harnesses:    cfg.Harnesses,
		TokenFiles:   tokenFiles,
		Apply:        apply,
	})
	if err != nil {
		if len(rep.Harnesses) > 0 {
			if jsonOut {
				_ = writeJSON(stdout, stderr, rep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncAuthReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) || apply {
			return 1
		}
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, rep)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderSyncAuthReport(rep))
	return 0
}

func runSanctuary(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: sanctuary requires an action: start | status | stop | attach")
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("sanctuary "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, execution, harness, cmdStr, socket, socketGroup, socketMode, supervisor, supervisorSocket, sandboxDir, registryDir string
	var fresh, interactiveSudo, dryRun, quiet, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&execution, "execution", "", "sanctuary execution ID (defaults to logical seat name)")
	fs.StringVar(&socket, "socket", "", "shared cross-UID host.sock path (defaults to /opt/haligward/run/<execution>/host.sock)")
	fs.DurationVar(&timeout, "timeout", 20*time.Second, "command timeout")
	if action == "start" {
		fs.StringVar(&harness, "harness", "", "optional registered harness to run inside native PTY (alternative to --cmd)")
		fs.StringVar(&cmdStr, "cmd", "", "interactive command line to run in native PTY (defaults to /bin/zsh or --harness)")
		fs.StringVar(&socketGroup, "socket-group", "", "shared IPC group for host.sock (defaults to config group, haligward-ipc)")
		fs.StringVar(&socketMode, "socket-mode", "0660", "Unix socket mode: 0660 (shared IPC group) or 0600")
		fs.StringVar(&supervisor, "supervisor", "", "optional supervisor execution ID for auto WakeHook")
		fs.StringVar(&supervisorSocket, "supervisor-socket", "", "optional supervisor host.sock path for cross-UID auto WakeHook")
		fs.StringVar(&sandboxDir, "sandbox-dir", "", "Seatbelt profile directory (defaults to /opt/haligward/etc/sandbox)")
		fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
		fs.BoolVar(&fresh, "fresh", false, "clear stale session state/socket before starting")
		fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then launch with sudo -n")
		fs.BoolVar(&dryRun, "dry-run", false, "print planned zero-root per-seat Sanctuary launch without executing")
		fs.BoolVar(&quiet, "quiet", false, "suppress progress logging on stderr")
		fs.BoolVar(&jsonOut, "json", false, "emit structured JSON result")
	} else if action == "status" || action == "stop" {
		fs.BoolVar(&jsonOut, "json", false, "emit raw JSON response")
	} else if action != "attach" {
		_, _ = fmt.Fprintf(stderr, "haligward-seat: unknown sanctuary action %q (want start, status, stop, or attach)\n", action)
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: sanctuary accepts flags only")
		return 2
	}
	cfg, err := loadSeatConfigWithRegistry(fs, configPath, registryDir, true, seat, user, home, "", "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	var resolvedSanctuaryHome string
	if cfg.IsV2() {
		sh, ex, sk, rerr := seatprobe.ResolveSeatSanctuaryRuntime(cfg, seatprobe.EffectiveDirs{RegistryDir: registryDir, SandboxDir: sandboxDir})
		if rerr != nil {
			_, _ = fmt.Fprintln(stderr, rerr)
			return seatprobe.ExitCodeForError(rerr)
		}
		resolvedSanctuaryHome = sh
		if strings.TrimSpace(execution) == "" {
			execution = ex
		}
		if strings.TrimSpace(socket) == "" {
			socket = sk
		}
	}
	if strings.TrimSpace(socket) != "" {
		if verr := seatprobe.ValidateUnixSocketPathLength("runtime.socket", socket); verr != nil {
			_, _ = fmt.Fprintln(stderr, verr)
			return seatprobe.ExitCodeForError(verr)
		}
	}
	if strings.TrimSpace(supervisorSocket) != "" {
		if verr := seatprobe.ValidateUnixSocketPathLength("supervisor_socket", supervisorSocket); verr != nil {
			_, _ = fmt.Fprintln(stderr, verr)
			return seatprobe.ExitCodeForError(verr)
		}
	}
	ctx := context.Background()
	switch action {
	case "start":
		if strings.TrimSpace(socketGroup) == "" {
			socketGroup = cfg.Group
		}
		var progress io.Writer
		if !quiet && !dryRun {
			progress = stderr
		}
		res, serr := seatprobe.SanctuaryStart(ctx, seatprobe.SanctuaryStartOptions{
			User:             cfg.User,
			Seat:             cfg.Seat,
			ConfigPath:       configPath,
			SeatHome:         cfg.Home,
			SanctuaryHome:    resolvedSanctuaryHome,
			Execution:        execution,
			Harness:          harness,
			Command:          cmdStr,
			Socket:           socket,
			SocketGroup:      socketGroup,
			SocketMode:       socketMode,
			Supervisor:       supervisor,
			SupervisorSocket: supervisorSocket,
			Fresh:            fresh,
			SandboxDir:       sandboxDir,
			RegistryDir:      registryDir,
			InteractiveSudo:  interactiveSudo,
			DryRun:           dryRun,
			Timeout:          timeout,
			Progress:         progress,
		})
		if serr != nil {
			code := seatprobe.ExitCodeForError(serr)
			if code == 1 && !errors.Is(serr, seatprobe.ErrSeatUserNotFound) && dryRun {
				code = 2
			}
			if res.Execution != "" && jsonOut {
				_ = writeJSON(stdout, stderr, res)
				return code
			}
			_, _ = fmt.Fprintln(stderr, serr)
			return code
		}
		if jsonOut {
			return writeJSON(stdout, stderr, res)
		}
		_, _ = fmt.Fprint(stdout, seatprobe.RenderSanctuaryStartResult(res))
		return 0
	case "status", "stop":
		_, sockPath := seatprobe.ResolveSeatSanctuarySocket(cfg.Seat, cfg.User, execution, "", socket)
		if verr := seatprobe.ValidateUnixSocketPathLength("runtime.socket", sockPath); verr != nil {
			_, _ = fmt.Fprintln(stderr, verr)
			return seatprobe.ExitCodeForError(verr)
		}
		res, cerr := seatprobe.SanctuaryControl(ctx, action, sockPath, nil, timeout)
		if cerr != nil {
			_, _ = fmt.Fprintln(stderr, cerr)
			return 1
		}
		_, _ = fmt.Fprint(stdout, res.Stdout)
		return 0
	case "attach":
		_, sockPath := seatprobe.ResolveSeatSanctuarySocket(cfg.Seat, cfg.User, execution, "", socket)
		if verr := seatprobe.ValidateUnixSocketPathLength("runtime.socket", sockPath); verr != nil {
			_, _ = fmt.Fprintln(stderr, verr)
			return seatprobe.ExitCodeForError(verr)
		}
		code, aerr := seatprobe.SanctuaryAttach(ctx, sockPath, os.Stdin, stdout, stderr, nil)
		if aerr != nil {
			_, _ = fmt.Fprintln(stderr, aerr)
			if code != 0 {
				return code
			}
			return 1
		}
		return code
	}
	return 2
}

func runDestroy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, group, sandboxDir, registryDir string
	var apply, removeGroup, skipPlugins, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "seat home directory")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "shared IPC group")
	fs.StringVar(&sandboxDir, "sandbox-dir", "", "Seatbelt profile directory (defaults to /opt/haligward/etc/sandbox)")
	fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
	fs.BoolVar(&apply, "apply", false, "apply deletion (dry-run by default; requires sudo/root and valid seat marker)")
	fs.BoolVar(&removeGroup, "remove-group", false, "also delete the shared IPC group")
	fs.BoolVar(&skipPlugins, "skip-plugins", false, "skip revoking registered SeatPlugin Deploy Keys before deletion")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 30*time.Second, "per-command timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: delete accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, seat, user, home, "", group, "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	ctx := context.Background()
	plugins := seatplugins.DefaultRegistry(seatplugins.Runtime{
		Timeout:     timeout,
		SandboxDir:  sandboxDir,
		RegistryDir: registryDir,
	})

	// Safety ordering: on --apply, verify marker + root BEFORE revoking any
	// remote plugin keys so refused deletes on non-seat accounts are 100% no-ops.
	var plugReps []seatplugins.PluginReport
	if !skipPlugins && apply {
		if _, merr := seatprobe.VerifySeatMarker(cfg.User, cfg.Home); merr == nil && os.Geteuid() == 0 {
			var perr error
			plugReps, perr = seatplugins.RevokeAll(ctx, cfg, true, plugins)
			if perr != nil {
				outRep := deleteCLIReport{
					DestroyReport: seatprobe.DestroyReport{
						Applied:       true,
						OK:            false,
						User:          cfg.User,
						Home:          cfg.Home,
						Group:         cfg.Group,
						MarkerPath:    seatprobe.MarkerPath(cfg.Home),
						MarkerPresent: true,
						Error:         "plugin revoke failed (aborting seat deletion so state is preserved): " + perr.Error(),
					},
					Plugins: plugReps,
				}
				if jsonOut {
					_ = writeJSON(stdout, stderr, outRep)
				} else {
					_, _ = fmt.Fprint(stdout, seatplugins.RenderPluginReports(plugReps))
					_, _ = fmt.Fprintln(stderr, outRep.Error)
				}
				return 1
			}
		}
	}

	rep, err := seatprobe.Destroy(ctx, seatprobe.DestroyOptions{
		Config:      cfg,
		Apply:       apply,
		RemoveGroup: removeGroup,
		Timeout:     timeout,
	})
	if !skipPlugins && !apply && err == nil {
		plugReps, _ = seatplugins.RevokeAll(ctx, cfg, false, plugins)
	}
	outRep := deleteCLIReport{DestroyReport: rep, Plugins: plugReps}
	if err != nil {
		if rep.User != "" {
			if jsonOut {
				_ = writeJSON(stdout, stderr, outRep)
			} else {
				_, _ = fmt.Fprint(stdout, seatprobe.RenderDestroyReport(rep))
			}
			return 1
		}
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, outRep); code != 0 {
			return code
		}
	} else {
		if len(plugReps) > 0 {
			_, _ = fmt.Fprint(stdout, seatplugins.RenderPluginReports(plugReps)+"\n")
		}
		_, _ = fmt.Fprint(stdout, seatprobe.RenderDestroyReport(rep))
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func runPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, seatsRoot, group string
	var jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name (defaults user=hw-<seat>, home=<seats-root>/<seat>)")
	fs.StringVar(&user, "user", "", "unprivileged macOS seat username")
	fs.StringVar(&seatsRoot, "seats-root", seatprobe.DefaultSeatsRoot, "dedicated agent homes root directory")
	fs.StringVar(&home, "home", "", "shifted home directory (defaults to <seats-root>/<seat>)")
	fs.StringVar(&group, "group", seatprobe.DefaultIPCGroup, "optional shared IPC group")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON plan")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: plan accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, seat, user, home, seatsRoot, group, "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	res, err := seatprobe.BuildPlan(seatprobe.PlanOptions{
		Seat:      cfg.Seat,
		User:      cfg.User,
		Home:      cfg.Home,
		SeatsRoot: seatsRoot,
		Group:     cfg.Group,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, res)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderPlan(res))
	return 0
}

func runCheckIsolation(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-isolation", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, operatorHome string
	var interactiveSudo, quiet, jsonOut bool
	var timeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&operatorHome, "operator-home", "", "operator home directory to verify EACCES against")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then run checks with sudo -n")
	fs.BoolVar(&quiet, "quiet", false, "suppress real-time progress logging on stderr")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "per-check timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: check-isolation accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, seat, user, home, "", "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	rep, err := seatprobe.CheckIsolation(context.Background(), seatprobe.CheckIsolationOptions{
		User:            cfg.User,
		ConfigPath:      configPath,
		SeatHome:        cfg.Home,
		OperatorHome:    operatorHome,
		InteractiveSudo: interactiveSudo,
		Timeout:         timeout,
		Progress:        progress,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
		return 2
	}
	if jsonOut {
		if code := writeJSON(stdout, stderr, rep); code != 0 {
			return code
		}
	} else {
		_, _ = fmt.Fprint(stdout, seatprobe.RenderIsolationReport(rep))
	}
	if !rep.Passed {
		return 1
	}
	return 0
}

func runLogin(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, harness, execMode, sandboxDir, registryDir string
	var interactiveSudo, dryRun, jsonOut bool
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&harness, "harness", "", "registered harness name to authenticate (required)")
	fs.StringVar(&execMode, "exec-mode", seatprobe.ExecModeSudo, "execution wrapper: sudo or asuser")
	fs.StringVar(&sandboxDir, "sandbox-dir", "", "Seatbelt profile directory (defaults to /opt/haligward/etc/sandbox)")
	fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", true, "allow interactive sudo password prompts (set false for sudo -n)")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned interactive login command without executing")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON plan (with --dry-run)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: login accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, seat, user, home, "", "", "", true, "")
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	plan, code, err := seatprobe.RunLogin(context.Background(), seatprobe.LoginOptions{
		Seat:            cfg.Seat,
		User:            cfg.User,
		ConfigPath:      configPath,
		SeatHome:        cfg.Home,
		SandboxDir:      sandboxDir,
		RegistryDir:     registryDir,
		Harness:         harness,
		ExecMode:        execMode,
		InteractiveSudo: interactiveSudo,
		DryRun:          dryRun,
		Stdin:           os.Stdin,
		Stdout:          stdout,
		Stderr:          stderr,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if code != 0 {
			return code
		}
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
		return 2
	}
	if dryRun {
		if jsonOut {
			return writeJSON(stdout, stderr, plan)
		}
		_, _ = fmt.Fprint(stdout, seatprobe.RenderLoginPlan(plan))
	}
	return code
}

func runProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var configPath, seat, user, home, harnessesCSV, outDir, execMode, sandboxDir, registryDir string
	var interactiveSudo, dryRun, skipCall, forceUnauth, quiet, jsonOut bool
	var timeout, callTimeout time.Duration
	fs.StringVar(&configPath, "config", "", "path to seat.json config")
	fs.StringVar(&seat, "seat", "", "logical seat name")
	fs.StringVar(&user, "user", "", "unprivileged seat username")
	fs.StringVar(&home, "home", "", "expected seat home directory")
	fs.StringVar(&harnessesCSV, "harnesses", "", "comma-separated harness list (defaults to config or registered Step-0 matrix)")
	fs.StringVar(&outDir, "out", "", "artifact output directory (defaults to /tmp/haligward-seat-probe-<timestamp>)")
	fs.StringVar(&execMode, "exec-mode", seatprobe.ExecModeSudo, "execution wrapper: sudo or asuser")
	fs.StringVar(&sandboxDir, "sandbox-dir", "", "Seatbelt profile directory (defaults to /opt/haligward/etc/sandbox)")
	fs.StringVar(&registryDir, "registry-dir", "", "seat registry directory (defaults to /opt/haligward/etc/seats)")
	fs.BoolVar(&interactiveSudo, "interactive-sudo", false, "pre-warm sudo -v interactively once, then run sub-probes with sudo -n")
	fs.BoolVar(&skipCall, "skip-call", false, "skip minimal headless call probe after auth/status probe")
	fs.BoolVar(&forceUnauth, "force-unauth-probe", false, "run auth/call probes even for browser-popup harnesses without local OAuth files")
	fs.BoolVar(&quiet, "quiet", false, "suppress real-time progress logging on stderr")
	fs.BoolVar(&dryRun, "dry-run", false, "print planned commands and isolated env without executing")
	fs.BoolVar(&jsonOut, "json", false, "emit structured JSON report")
	fs.DurationVar(&timeout, "timeout", 25*time.Second, "per-command probe timeout (lookup/version/auth/dev-tools)")
	fs.DurationVar(&callTimeout, "call-timeout", 25*time.Second, "timeout for each live harness call probe")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, "haligward-seat: probe accepts flags only")
		return 2
	}
	cfg, err := loadAndMergeSeatConfig(fs, configPath, seat, user, home, "", "", "", true, harnessesCSV)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	var progress io.Writer
	if !quiet {
		progress = stderr
	}
	rep, err := seatprobe.RunProbe(context.Background(), seatprobe.ProbeOptions{
		Seat:             cfg.Seat,
		User:             cfg.User,
		ConfigPath:       configPath,
		SeatHome:         cfg.Home,
		SandboxDir:       sandboxDir,
		RegistryDir:      registryDir,
		Harnesses:        cfg.Harnesses,
		OutDir:           outDir,
		ExecMode:         execMode,
		InteractiveSudo:  interactiveSudo,
		DryRun:           dryRun,
		SkipCall:         skipCall,
		ForceUnauthProbe: forceUnauth,
		Timeout:          timeout,
		CallTimeout:      callTimeout,
		Progress:         progress,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, seatprobe.ErrSeatUserNotFound) {
			return 1
		}
		return 2
	}
	if jsonOut {
		return writeJSON(stdout, stderr, rep)
	}
	_, _ = fmt.Fprint(stdout, seatprobe.RenderSummaryMarkdown(rep))
	if rep.OutDir != "" {
		_, _ = fmt.Fprintf(stdout, "\nArtifacts written to: %s/report.json and %s/SUMMARY.md\n", rep.OutDir, rep.OutDir)
	}
	return 0
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_, _ = fmt.Fprintln(stderr, "haligward-seat:", err)
		return 1
	}
	return 0
}
