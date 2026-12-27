// Command curator-proxy runs the host-side zero-secret credential-injecting
// proxy for isolated Curator seats (Mode A BASE_URL + Mode B selective HTTPS
// MITM with ephemeral CA and pure TCP passthrough on non-allowlisted hosts).
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatproxy"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "exec":
		return cmdExec(args[1:], stdout, stderr)
	case "self-test":
		return cmdSelfTest(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "curator-proxy: unknown subcommand %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	var names []string
	for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
		names = append(names, p.Name)
	}
	fmt.Fprintf(w, `Usage:
  curator-proxy run       [flags]            Start zero-secret broker daemon
  curator-proxy exec      [flags] -- <cmd>   Run command inside zero-secret proxy env
  curator-proxy self-test [--json]           Run hermetic Mode A/B + zero-leak self-test

Supported profiles: %s
`, strings.Join(names, ", "))
}

func cmdSelfTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("self-test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rep := seatproxy.RunSelfTest()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		for _, c := range rep.Checks {
			status := "PASS"
			if !c.Passed {
				status = "FAIL"
			}
			fmt.Fprintf(stdout, "[%s] %s: %s\n", status, c.Name, c.Detail)
		}
	}
	if !rep.Passed {
		return 1
	}
	return 0
}

type runSummary struct {
	Capabilities    map[string]capabilitySummary `json:"capabilities,omitempty"`
	CapabilityEnv   map[string]string            `json:"capability_env,omitempty"`
	SeatID          string                       `json:"seat_id,omitempty"`
	ListenAddr      string                       `json:"listen_addr"`
	UnixSocket      string                       `json:"unix_socket,omitempty"`
	SignSocket      string                       `json:"sign_socket,omitempty"`
	SignPublicKey   string                       `json:"sign_public_key,omitempty"`
	CABundlePath    string                       `json:"ca_bundle_path,omitempty"`
	SeatEnvDir      string                       `json:"seat_env_dir,omitempty"`
	CapabilityRules int                          `json:"capability_rules,omitempty"`
	Profiles        map[string]profileSummary    `json:"profiles"`

	PID                   int               `json:"pid,omitempty"`
	StartedAt             string            `json:"started_at,omitempty"`
	InstanceID            string            `json:"instance_id,omitempty"`
	PolicySHA256          string            `json:"policy_sha256,omitempty"`
	BlockUnknown          bool              `json:"block_unknown,omitempty"`
	PassthroughPorts      []int             `json:"passthrough_ports,omitempty"`
	RequestedHarnesses    []string          `json:"requested_harnesses,omitempty"`
	LoadedHarnesses       []string          `json:"loaded_harnesses,omitempty"`
	CABundleSHA256        string            `json:"ca_bundle_sha256,omitempty"`
	EnvDigest             string            `json:"env_digest,omitempty"`
	Artifacts             map[string]string `json:"artifacts,omitempty"`
	EffectiveConfigSHA256 string            `json:"effective_config_sha256,omitempty"`
	ArtifactsSHA256       string            `json:"artifacts_sha256,omitempty"`
}

// capabilitySummary is seat-visible. Keep host token sources out of ready metadata.
type capabilitySummary struct {
	Host     string `json:"host,omitempty"`
	Mount    string `json:"mount,omitempty"`
	ModeAURL string `json:"mode_a_url,omitempty"`
	Macro    string `json:"macro,omitempty"`
}

type profileSummary struct {
	Loaded      bool              `json:"loaded"`
	ModeAURL    string            `json:"mode_a_url,omitempty"`
	MissingHint string            `json:"missing_hint,omitempty"`
	SeatEnv     map[string]string `json:"seat_env,omitempty"`
}

func registerTokenFileFlags(fs *flag.FlagSet) map[string]*string {
	out := map[string]*string{}
	for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
		if p.TokenFileFlag != "" {
			out[p.Name] = fs.String(p.TokenFileFlag, "", "optional 0600 operator token file for "+p.Name)
		}
	}
	return out
}

func resolveTokenFiles(flagPtrs map[string]*string) map[string]string {
	out := map[string]string{}
	for k, ptr := range flagPtrs {
		if ptr != nil && strings.TrimSpace(*ptr) != "" {
			out[k] = strings.TrimSpace(*ptr)
		}
	}
	return out
}

func registerBrokerFlags(fs *flag.FlagSet) (*time.Duration, *string) {
	ttl := fs.Duration("ca-ttl", seatproxy.DefaultCATTL, "lifetime of the ephemeral proxy CA")
	ports := fs.String("passthrough-ports", "443", "comma-separated ports allowed for CONNECT passthrough")
	return ttl, ports
}

func parseBrokerFlags(ttl time.Duration, ports string) ([]int, error) {
	if err := seatproxy.ValidateCATTL(ttl); err != nil {
		return nil, err
	}
	return seatproxy.ParsePassthroughPorts(ports)
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	startedAt := time.Now().UTC().Format(time.RFC3339Nano)
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seatID := fs.String("seat-id", "", "dedicated seat identifier bound to this broker instance")
	policyPath := fs.String("policy", "", "optional declarative capability policy JSON file (curator-proxy-policy/v1)")
	listenAddr := fs.String("listen", "127.0.0.1:0", "loopback TCP listen address")
	unixSocket := fs.String("unix-socket", "", "optional per-seat Unix socket path")
	allowUID := fs.Int("allow-uid", -1, "required peer UID when --unix-socket is set")
	signSocket := fs.String("sign-sock", "", "optional host-side sign.sock (SSH_AUTH_SOCK) Unix socket path")
	signUID := fs.Int("sign-uid", -1, "required peer UID for --sign-sock (defaults to --allow-uid when set)")
	signingKeyFile := fs.String("signing-key-file", "", "explicit 0600 Ed25519 signing key file for --sign-sock (never auto-scrapes ~/.ssh or Keychain)")
	signNamespaces := fs.String("sign-namespaces", "git", "comma-separated allowed SSHSIG namespaces for --sign-sock (Phase-1 default: git)")
	harnessesCSV := fs.String("harnesses", "", "comma-separated profile names (default: all; pass 'none' to disable LLM profiles)")
	seatEnvGroup := fs.String("seat-env-group", "", "optional group allowed to read seat artifacts")
	seatEnvDir := fs.String("seat-env-dir", "", "optional directory to write CA bundle and dummy seat macro files")
	operatorHome := fs.String("operator-home", "", "operator home directory for file-backed credentials (never reads Keychain)")
	blockUnknown := fs.Bool("block-unknown", false, "return 403 on CONNECT to non-allowlisted hosts instead of pure TCP passthrough")
	readyFile := fs.String("ready-file", "", "optional path to write ready JSON metadata (contains zero real secrets)")
	auditStderr := fs.Bool("audit-stderr", false, "log sanitized proxy audit events to stderr")
	auditLog := fs.String("audit-log", "", "optional 0600 JSONL host audit log file path (contains zero real secrets)")
	caTTL, passthroughPorts := registerBrokerFlags(fs)
	tokFlags := registerTokenFileFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}

	ports, err := parseBrokerFlags(*caTTL, *passthroughPorts)
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
		return 2
	}
	seatPerms, err := seatproxy.LookupSeatEnvGroup(*seatEnvGroup)
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
		return 2
	}
	resolvedSeatID := strings.TrimSpace(*seatID)
	var capRules []seatproxy.CredentialRule
	var policySHA256 string
	if path := strings.TrimSpace(*policyPath); path != "" {
		raw, err := seatproxy.ReadBoundedRegularFile(path, 1<<20, false)
		if err != nil {
			fmt.Fprintf(stderr, "curator-proxy: read policy: %v\n", err)
			return 1
		}
		policySHA256 = seatproxy.BytesSHA256(raw)
		pcfg, perr := seatproxy.LoadPolicyConfigBytes(raw)
		if perr != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", perr)
			return 1
		}
		if resolvedSeatID == "" {
			resolvedSeatID = pcfg.SeatID
		}
		rules, berr := pcfg.BuildCapabilityRules(os.Getenv)
		if berr != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", berr)
			return 1
		}
		capRules = rules
	}

	var profiles []harnessregistry.SeatProxyProfile
	if !strings.EqualFold(strings.TrimSpace(*harnessesCSV), "none") {
		var err error
		profiles, err = selectProfiles(*harnessesCSV)
		if err != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
			return 2
		}
	}
	opHome := strings.TrimSpace(*operatorHome)
	if opHome == "" {
		opHome, _ = os.UserHomeDir()
	}
	loadOpts := seatproxy.LoadOptions{
		OperatorHome: opHome,
		TokenFiles:   resolveTokenFiles(tokFlags),
	}

	var instance [16]byte
	if _, err := rand.Read(instance[:]); err != nil {
		fmt.Fprintf(stderr, "curator-proxy: generate instance ID: %v\n", err)
		return 1
	}
	var bindings []*seatproxy.SecretBinding
	summary := runSummary{
		PID:              os.Getpid(),
		StartedAt:        startedAt,
		InstanceID:       hex.EncodeToString(instance[:]),
		PolicySHA256:     policySHA256,
		BlockUnknown:     *blockUnknown,
		PassthroughPorts: ports,
		SeatID:           resolvedSeatID,
		CapabilityRules:  len(capRules),
		Profiles:         map[string]profileSummary{},
	}
	for _, p := range profiles {
		summary.RequestedHarnesses = append(summary.RequestedHarnesses, p.Name)
		bind, found, lerr := seatproxy.LoadBindingForProfile(p, loadOpts)
		if lerr != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", lerr)
			return 1
		}
		if !found {
			summary.Profiles[p.Name] = profileSummary{Loaded: false, MissingHint: p.MissingCredHint}
			continue
		}
		bindings = append(bindings, bind)
		summary.LoadedHarnesses = append(summary.LoadedHarnesses, p.Name)
		summary.Profiles[p.Name] = profileSummary{Loaded: true}
	}
	sort.Strings(summary.RequestedHarnesses)
	sort.Strings(summary.LoadedHarnesses)

	auditLogClean := strings.TrimSpace(*auditLog)
	if auditLogClean != "" && strings.TrimSpace(*seatEnvDir) != "" {
		absLog, err1 := filepath.Abs(auditLogClean)
		absSeat, err2 := filepath.Abs(strings.TrimSpace(*seatEnvDir))
		if err1 == nil && err2 == nil {
			if rel, rerr := filepath.Rel(absSeat, absLog); rerr == nil && filepath.IsLocal(rel) {
				fmt.Fprintln(stderr, "curator-proxy: refusing --audit-log inside --seat-env-dir")
				return 2
			}
		}
	}
	auditSink, closeAudit, aerr := makeAuditSink(*auditStderr, auditLogClean, stderr)
	if aerr != nil {
		fmt.Fprintf(stderr, "curator-proxy: %v\n", aerr)
		return 1
	}
	defer closeAudit()

	var warnSink io.Writer
	if !*auditStderr {
		warnSink = stderr
	}
	broker, err := seatproxy.NewBroker(seatproxy.BrokerConfig{
		SeatID:              resolvedSeatID,
		Bindings:            bindings,
		CapabilityRules:     capRules,
		BlockNonAllowlisted: *blockUnknown,
		CATTL:               *caTTL,
		PassthroughPorts:    ports,
		AuditSink:           auditSink,
		WarningSink:         warnSink,
	})
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
		return 1
	}
	defer broker.Close()

	boundAddr, err := broker.StartTCP(*listenAddr)
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
		return 1
	}
	summary.ListenAddr = boundAddr
	summary.CapabilityEnv = seatproxy.BuildCapabilitySeatEnv(boundAddr, capRules)
	summary.Capabilities = make(map[string]capabilitySummary, len(capRules))
	for _, rule := range capRules {
		entry := capabilitySummary{Host: rule.MatchHost, Mount: rule.ModeAMount, Macro: rule.Macro}
		if rule.ModeAMount != "" {
			entry.ModeAURL = "http://" + boundAddr + rule.ModeAMount
		}
		summary.Capabilities[rule.Provider] = entry
	}

	if strings.TrimSpace(*unixSocket) != "" {
		if *allowUID < 0 || *allowUID > math.MaxUint32 {
			fmt.Fprintln(stderr, "curator-proxy: --allow-uid must be in 0..4294967295 when --unix-socket is set")
			return 2
		}
		if err := broker.StartUnix(*unixSocket, uint32(*allowUID), 0o660); err != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
			return 1
		}
		summary.UnixSocket = *unixSocket
	}

	if strings.TrimSpace(*signSocket) != "" {
		effSignUID := *signUID
		if effSignUID < 0 {
			effSignUID = *allowUID
		}
		if effSignUID < 0 || effSignUID > math.MaxUint32 {
			fmt.Fprintln(stderr, "curator-proxy: --sign-uid (or --allow-uid) must be in 0..4294967295 when --sign-sock is set")
			return 2
		}
		if strings.TrimSpace(*signingKeyFile) == "" {
			fmt.Fprintln(stderr, "curator-proxy: --signing-key-file is required when --sign-sock is set (explicit 0600 key file; never auto-scrapes ~/.ssh or Keychain)")
			return 2
		}
		signer, serr := seatproxy.LoadEd25519PrivateKeyFile(strings.TrimSpace(*signingKeyFile))
		if serr != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", serr)
			return 1
		}
		var ns []string
		for _, tok := range strings.Split(*signNamespaces, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				ns = append(ns, t)
			}
		}
		signSrv, sErr := seatproxy.StartSignAgent(seatproxy.SignAgentConfig{
			SeatID:            resolvedSeatID,
			SocketPath:        strings.TrimSpace(*signSocket),
			SocketMode:        0o660,
			AllowedUID:        uint32(effSignUID),
			Backend:           signer,
			AllowedNamespaces: ns,
			AuditSink:         auditSink,
		})
		if sErr != nil {
			fmt.Fprintf(stderr, "curator-proxy: %v\n", sErr)
			return 1
		}
		defer signSrv.Close()
		summary.SignSocket = strings.TrimSpace(*signSocket)
		summary.SignPublicKey = signer.AuthorizedKeyLine()
	}

	var profileEnv map[string]map[string]string
	if strings.TrimSpace(*seatEnvDir) != "" {
		caPath := filepath.Join(*seatEnvDir, "ca-bundle.pem")
		profileEnv, summary.Artifacts, err = broker.PublishSeatArtifacts(*seatEnvDir, opHome, seatPerms)
		if err != nil {
			fmt.Fprintf(stderr, "curator-proxy: publish seat artifacts: %v\n", err)
			return 1
		}
		summary.CABundlePath = caPath
		summary.CABundleSHA256 = summary.Artifacts["ca-bundle.pem"]
		summary.SeatEnvDir = *seatEnvDir
		for _, bind := range bindings {
			envMap := profileEnv[bind.Profile.Name]
			for k, v := range seatproxy.BuildSeatProxyEnvWithCapabilities("mitm", boundAddr, caPath, bind, capRules) {
				envMap[k] = v
			}
			ps := summary.Profiles[bind.Profile.Name]
			ps.SeatEnv = envMap
			if bind.Profile.ModeASupported && bind.Profile.ModeAMount != "" {
				ps.ModeAURL = "http://" + boundAddr + bind.Profile.ModeAMount
			}
			summary.Profiles[bind.Profile.Name] = ps
		}
	}

	summary.EnvDigest = seatproxy.ComputeEnvDigest(profileEnv, summary.CapabilityEnv)
	summary.EffectiveConfigSHA256 = seatproxy.ComputeEffectiveConfigSHA256(
		summary.SeatID, summary.ListenAddr, summary.BlockUnknown, summary.PassthroughPorts,
		summary.RequestedHarnesses, summary.LoadedHarnesses, summary.PolicySHA256,
	)
	summary.ArtifactsSHA256 = seatproxy.ComputeArtifactsSHA256(summary.Artifacts, summary.EnvDigest)
	broker.SetHealthIdentity(summary.InstanceID, summary.EffectiveConfigSHA256, summary.ArtifactsSHA256)

	metaJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy: encode readiness: %v\n", err)
		return 1
	}
	metaJSON = append(metaJSON, '\n')
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	if strings.TrimSpace(*readyFile) != "" {
		if err := seatproxy.WriteSeatArtifactFile(*readyFile, metaJSON, seatPerms); err != nil {
			fmt.Fprintf(stderr, "curator-proxy: write ready file: %v\n", err)
			return 1
		}
	}
	_, _ = stdout.Write(metaJSON)

	<-sigCh
	return 0
}

func cmdExec(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	harnessName := fs.String("harness", "", "target profile name")
	mode := fs.String("mode", "auto", "proxy mode: auto | mitm | base-url")
	operatorHome := fs.String("operator-home", "", "operator home directory for file-backed credentials (never reads Keychain)")
	blockUnknown := fs.Bool("block-unknown", false, "return 403 on CONNECT to non-allowlisted hosts instead of pure TCP passthrough")
	auditStderr := fs.Bool("audit-stderr", false, "log sanitized proxy audit events to stderr")
	keepSeatDir := fs.Bool("keep-seat-dir", false, "preserve ephemeral dummy seat directory after exit")
	caTTL, passthroughPorts := registerBrokerFlags(fs)
	tokFlags := registerTokenFileFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ports, err := parseBrokerFlags(*caTTL, *passthroughPorts)
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy: %v\n", err)
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "curator-proxy exec: missing command after --")
		return 2
	}
	prof, ok := harnessregistry.ResolveSeatProxyProfile(*harnessName)
	if !ok {
		fmt.Fprintf(stderr, "curator-proxy exec: unknown --harness %q\n", *harnessName)
		return 2
	}
	if strings.EqualFold(strings.TrimSpace(*mode), "base-url") && !prof.ModeASupported {
		fmt.Fprintf(stderr, "curator-proxy exec: profile %s does not support --mode base-url; use --mode mitm\n", prof.Name)
		return 2
	}
	opHome := strings.TrimSpace(*operatorHome)
	if opHome == "" {
		opHome, _ = os.UserHomeDir()
	}

	bind, found, err := seatproxy.LoadBindingForProfile(prof, seatproxy.LoadOptions{
		OperatorHome: opHome,
		TokenFiles:   resolveTokenFiles(tokFlags),
	})
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy exec: %v\n", err)
		return 1
	}
	if !found {
		fmt.Fprintf(stderr, "curator-proxy exec: no credentials available for %s (%s)\n", prof.Name, prof.MissingCredHint)
		return 1
	}

	var auditSink func(seatproxy.AuditEvent)
	if *auditStderr {
		auditSink = func(ev seatproxy.AuditEvent) {
			if ev.Error != "" {
				fmt.Fprintf(stderr, "[curator-proxy] %s %s harness=%s host=%s path=%s injected=%v status=%d err=%q\n",
					ev.Mode, ev.Action, ev.Harness, ev.Host, ev.Path, ev.Injected, ev.Status, ev.Error)
				return
			}
			fmt.Fprintf(stderr, "[curator-proxy] %s %s harness=%s host=%s path=%s injected=%v status=%d\n",
				ev.Mode, ev.Action, ev.Harness, ev.Host, ev.Path, ev.Injected, ev.Status)
		}
	}

	var execWarnSink io.Writer
	if !*auditStderr {
		execWarnSink = stderr
	}
	broker, err := seatproxy.NewBroker(seatproxy.BrokerConfig{
		Bindings:            []*seatproxy.SecretBinding{bind},
		BlockNonAllowlisted: *blockUnknown,
		CATTL:               *caTTL,
		PassthroughPorts:    ports,
		AuditSink:           auditSink,
		WarningSink:         execWarnSink,
	})
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy exec: %v\n", err)
		return 1
	}
	defer broker.Close()

	boundAddr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy exec: %v\n", err)
		return 1
	}

	seatDir, err := os.MkdirTemp("", "curator-proxy-seat-*")
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy exec: mktemp: %v\n", err)
		return 1
	}
	if !*keepSeatDir {
		defer os.RemoveAll(seatDir)
	}
	caPath := filepath.Join(seatDir, "ca-bundle.pem")
	if err := broker.CA().WriteCombinedCABundle(caPath); err != nil {
		fmt.Fprintf(stderr, "curator-proxy exec: write CA bundle: %v\n", err)
		return 1
	}
	seatEnv, err := seatproxy.MaterializeSeatMacroFiles(seatDir, opHome, bind)
	if err != nil {
		fmt.Fprintf(stderr, "curator-proxy exec: materialize seat macros: %v\n", err)
		return 1
	}
	for k, v := range seatproxy.BuildSeatProxyEnv(*mode, boundAddr, caPath, bind) {
		seatEnv[k] = v
	}
	harnessDir := filepath.Join(seatDir, prof.Name)
	seatEnv["CURATOR_PROXY_ADDR"] = boundAddr
	seatEnv["CURATOR_SEAT_CA_BUNDLE"] = caPath
	seatEnv["CURATOR_SEAT_HARNESS_DIR"] = harnessDir

	// Auto-inject HomeFlag or ModeAConfigFlag when executing the target profile
	// binary directly so operators get clean 1-line invocations without touching
	// operator home directories.
	finalArgs := append([]string(nil), cmdArgs[1:]...)
	if filepath.Base(cmdArgs[0]) == prof.Binary {
		if prof.HomeFlag != "" && !containsFlag(finalArgs, prof.HomeFlag) {
			finalArgs = append([]string{prof.HomeFlag, harnessDir}, finalArgs...)
		}
		if strings.EqualFold(*mode, "base-url") && prof.ModeASupported && prof.ModeAConfigFlag != "" && prof.ModeAMount != "" {
			cfgArg := fmt.Sprintf("%s=http://%s%s", prof.ModeAConfigFlag, boundAddr, prof.ModeAMount)
			finalArgs = append([]string{"-c", cfgArg}, finalArgs...)
		}
	}

	childEnv := buildChildEnv(os.Environ(), seatEnv, prof.TokenEnvVar)
	cmd := exec.Command(cmdArgs[0], finalArgs...)
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(stderr, "curator-proxy exec: %v\n", err)
		return 1
	}
	return 0
}

func selectProfiles(csv string) ([]harnessregistry.SeatProxyProfile, error) {
	if strings.TrimSpace(csv) == "" {
		return harnessregistry.DefaultSeatProxyProfiles(), nil
	}
	var out []harnessregistry.SeatProxyProfile
	seen := map[string]bool{}
	for _, raw := range strings.Split(csv, ",") {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		p, ok := harnessregistry.ResolveSeatProxyProfile(name)
		if !ok {
			return nil, fmt.Errorf("unknown profile %q", name)
		}
		if !seen[p.Name] {
			seen[p.Name] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no profiles selected")
	}
	return out, nil
}

func containsFlag(args []string, flagName string) bool {
	for _, a := range args {
		if a == flagName || strings.HasPrefix(a, flagName+"=") {
			return true
		}
	}
	return false
}

func hasReservedManagerPrefix(key string) bool {
	upper := strings.ToUpper(key)
	return strings.HasPrefix(upper, "CURATOR_") ||
		strings.HasPrefix(upper, "HALIGWARD_") ||
		strings.HasPrefix(upper, "ARCHON_")
}

func isSensitiveChildEnvKey(key, scrubKey string) bool {
	if (scrubKey != "" && key == scrubKey) || hasReservedManagerPrefix(key) {
		return true
	}
	if strings.EqualFold(key, "VAULTWARD_BROKER_SOCK") {
		return true
	}
	for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
		if p.TokenEnvVar != "" && strings.EqualFold(key, p.TokenEnvVar) {
			return true
		}
	}
	return false
}

func buildChildEnv(base []string, overrides map[string]string, scrubKey string) []string {
	merged := map[string]string{}
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if isSensitiveChildEnvKey(k, scrubKey) {
			continue
		}
		merged[k] = v
	}
	for k, v := range overrides {
		merged[k] = v
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

func makeAuditSink(toStderr bool, logPath string, stderr io.Writer) (func(seatproxy.AuditEvent), func(), error) {
	var logFile *os.File
	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
			return nil, func() {}, err
		}
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, func() {}, err
		}
		info, serr := f.Stat()
		if serr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			_ = f.Close()
			if serr != nil {
				return nil, func() {}, serr
			}
			return nil, func() {}, fmt.Errorf("curator-proxy: refusing audit log %s with unsafe mode %04o (want 0600 regular file)", logPath, info.Mode().Perm())
		}
		logFile = f
	}
	cleanup := func() {
		if logFile != nil {
			_ = logFile.Close()
		}
	}
	if !toStderr && logFile == nil {
		return nil, cleanup, nil
	}
	var mu sync.Mutex
	sink := func(ev seatproxy.AuditEvent) {
		mu.Lock()
		defer mu.Unlock()
		if toStderr {
			prov := ev.Provider
			if prov == "" {
				prov = ev.Harness
			}
			if ev.Error != "" {
				fmt.Fprintf(stderr, "[curator-proxy] seat=%s %s %s provider=%s method=%s host=%s path=%s decision=%s injected=%v status=%d err=%q\n",
					ev.SeatID, ev.Mode, ev.Action, prov, ev.Method, ev.Host, ev.Path, ev.Decision, ev.Injected, ev.Status, ev.Error)
			} else {
				fmt.Fprintf(stderr, "[curator-proxy] seat=%s %s %s provider=%s method=%s host=%s path=%s decision=%s injected=%v status=%d\n",
					ev.SeatID, ev.Mode, ev.Action, prov, ev.Method, ev.Host, ev.Path, ev.Decision, ev.Injected, ev.Status)
			}
		}
		if logFile != nil {
			if raw, err := json.Marshal(ev); err == nil {
				_, _ = logFile.Write(append(raw, '\n'))
			}
		}
	}
	return sink, cleanup, nil
}
