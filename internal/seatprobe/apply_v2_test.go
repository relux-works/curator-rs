package seatprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/haligward/internal/seatfirewall"
	"github.com/relux-works/haligward/internal/seatproxy"
)

func boolPtr(b bool) *bool { return &b }

func sha256OfBytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func assertSeatErrCode(t *testing.T, err error, wantCode string, wantExit int) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q (exit %d), got nil", wantCode, wantExit)
	}
	var se *SeatError
	var we *WaitingError
	var gotCode string
	switch {
	case errors.As(err, &se):
		gotCode = se.Code
	case errors.As(err, &we):
		gotCode = we.Code
	default:
		t.Fatalf("expected *SeatError or *WaitingError with code %q, got %T: %v", wantCode, err, err)
	}
	if gotCode != wantCode {
		t.Fatalf("error code = %q, want %q (err=%v)", gotCode, wantCode, err)
	}
	if gotExit := ExitCodeForError(err); gotExit != wantExit {
		t.Fatalf("ExitCodeForError(%q) = %d, want %d", wantCode, gotExit, wantExit)
	}
}

// v2TestEnv builds an isolated temp filesystem + mock OS accounts + mock proxy
// server for end-to-end seat-config/v2 testing without touching host /opt/haligward.
type v2TestEnv struct {
	t         *testing.T
	root      string // short /tmp/hwseat-... root for <100B sun_path
	skillRoot string // /var/folders/... root (outside /tmp so isForbiddenSkillRoot passes)
	opHome    string
	opID      OperatorIdentity
	seatUID   int
	seatGID   int
	dirs      EffectiveDirs
	cfg       SeatConfig
	cfgPath   string
	proxySrv  *httptest.Server
	proxyPort uint16
	proxyUp   bool
	receipt   ProxyReadyReceipt
	caBytes   []byte
	dummyByte []byte
	hostSock  string
	epSock    string
	epLn      net.Listener
	userExist bool
	hostPID   int
	livePIDs  []int
}

func setupV2TestEnv(t *testing.T, seat string) *v2TestEnv {
	t.Helper()
	t.Setenv("SUDO_UID", "")
	t.Setenv("SUDO_USER", "")

	root := nativeTemp(t)
	skillBase := t.TempDir()
	opHome := filepath.Join(skillBase, "op-home")
	skillRoot := filepath.Join(skillBase, "skills-src")
	for _, d := range []string{
		opHome,
		skillRoot,
		filepath.Join(opHome, ".local", "bin"),
		filepath.Join(opHome, "tokens"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Create dummy token file strictly inside opHome.
	tokFile := filepath.Join(opHome, "tokens", "api.tok")
	if err := os.WriteFile(tokFile, []byte("placeholder-not-a-real-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	opID := OperatorIdentity{
		Username:     "testop",
		UID:          777, // deliberately != 501 to prove zero gui/501 hardcoding
		GID:          20,
		HomeDir:      opHome,
		LaunchDomain: "gui/777",
	}

	dirs := EffectiveDirs{
		RegistryDir:  filepath.Join(root, "etc", "seats"),
		SandboxDir:   filepath.Join(root, "etc", "sandbox"),
		SharedBinDir: filepath.Join(root, "bin"),
		RunDir:       filepath.Join(root, "run"),
		LockDir:      filepath.Join(root, "etc", ".locks"),
		OpsDir:       filepath.Join(root, "etc", ".ops"),
		ClaimsDir:    filepath.Join(root, "etc", "claims"),
	}
	if err := os.MkdirAll(dirs.SharedBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-install verified 0755 platform binaries in SharedBinDir.
	for _, bin := range []string{"haligward", "haligward-pantheon", "haligward-sanctuary", "codex", "echo-worker"} {
		p := filepath.Join(dirs.SharedBinDir, bin)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Override package owner/chown hooks so root-mode paths run cleanly as non-root in tests.
	origOwner := effectiveOwnerUID
	origChown := chownPrivateFile
	effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
		if strings.Contains(path, "/proxy/") || strings.HasPrefix(path, opHome) || strings.HasPrefix(path, skillRoot) {
			return uint32(opID.UID)
		}
		if !strings.Contains(path, "/etc/seats/") && strings.Contains(path, "/seats/"+seat) && !strings.HasSuffix(path, SeatMarkerFilename) && !strings.Contains(path, managedInventoryRelDir) {
			return 64100
		}
		if strings.Contains(path, "/sanctuary/") {
			return 64100
		}
		return 0
	}
	chownPrivateFile = func(*os.File, int) error { return nil }
	t.Cleanup(func() {
		effectiveOwnerUID = origOwner
		chownPrivateFile = origChown
	})

	env := &v2TestEnv{
		t:         t,
		root:      root,
		skillRoot: skillRoot,
		opHome:    opHome,
		opID:      opID,
		seatUID:   64100,
		seatGID:   20,
		dirs:      dirs,
		caBytes:   []byte("-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n"),
		dummyByte: []byte("dummy-macro-file\n"),
		userExist: false,
		hostPID:   42424,
	}

	env.proxySrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !env.proxyUp {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/healthz" {
			w.Header().Set(seatproxy.HealthHeaderInstance, env.receipt.InstanceID)
			w.Header().Set(seatproxy.HealthHeaderConfigSHA256, env.receipt.EffectiveConfigSHA256)
			w.Header().Set(seatproxy.HealthHeaderArtifactsSHA256, env.receipt.ArtifactsSHA256)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(env.proxySrv.Close)
	env.proxyPort = uint16(env.proxySrv.Listener.Addr().(*net.TCPAddr).Port)

	// Skill source & AGENTS.md template inside skillRoot.
	skFile := filepath.Join(skillRoot, "demo-skill.md")
	if err := os.WriteFile(skFile, []byte("# Demo Skill\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	agentsSrc := filepath.Join(skillRoot, "AGENTS.tmpl.md")
	if err := os.WriteFile(agentsSrc, []byte("Seat={{SEAT_LABEL}} Role={{ROLE_NAME}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	epDir := filepath.Join(root, "ep")
	if err := os.MkdirAll(epDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env.epSock = filepath.Join(epDir, "svc.sock")

	seatHome := filepath.Join(root, "seats", seat)
	workerBin := filepath.Join(dirs.SharedBinDir, "echo-worker")
	workerBytes, _ := os.ReadFile(workerBin)
	workerSHA := sha256OfBytes(workerBytes)

	env.cfg = SeatConfig{
		Version:   SeatConfigSchemaVersionV2,
		Seat:      seat,
		User:      DefaultUserPrefix + seat,
		Home:      seatHome,
		Group:     DefaultIPCGroup,
		Hidden:    true,
		Harnesses: []string{"codex_cli"},
		Runtime: &SeatRuntimeConfig{
			Command: []string{"/opt/haligward/bin/haligward", "status"},
		},
		Proxy: &SeatProxyConfig{
			ListenPort:   env.proxyPort,
			BlockUnknown: boolPtr(true),
			OperatorUser: opID.Username,
			OperatorHome: opHome,
			APIs: []SeatProxyAPIMountSpec{
				{
					Provider:    "svcapi",
					Mount:       "/svcapi",
					Upstream:    "https://api.example.com",
					MacroEnvVar: "SVCAPI_MACRO",
					URLEnvVar:   "SVCAPI_URL",
					TokenFile:   tokFile,
				},
			},
		},
		UnixSocketEndpoints: []UnixSocketEndpointSpec{
			{Name: "svc", Path: env.epSock, EnvVar: "SVC_SOCK"},
		},
		Tooling: &SeatToolingConfig{
			SharedBins: []SharedBinSpec{
				{Name: "echo-worker", SHA256: workerSHA},
			},
			SkillRoots:     []string{skillRoot},
			Skills:         []ManagedSkillSpec{{Name: "demo", Source: skFile, SHA256: sha256OfBytes([]byte("# Demo Skill\n"))}},
			AgentsMDSource: agentsSrc,
			TemplateVars:   map[string]string{"SEAT_LABEL": seat, "ROLE_NAME": "worker"},
			EnvAllowlist:   map[string]string{"APP_REGION": "eu-central"},
		},
	}
	env.writeConfig()
	return env
}

func (e *v2TestEnv) writeConfig() {
	e.t.Helper()
	raw, err := json.MarshalIndent(e.cfg, "", "  ")
	if err != nil {
		e.t.Fatal(err)
	}
	raw = append(raw, '\n')
	e.cfgPath = filepath.Join(e.root, e.cfg.Seat+"-v2.json")
	if err := os.WriteFile(e.cfgPath, raw, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *v2TestEnv) startEndpointSocket() {
	e.t.Helper()
	_ = os.Remove(e.epSock)
	ln, err := net.Listen("unix", e.epSock)
	if err != nil {
		e.t.Fatal(err)
	}
	e.epLn = ln
	e.t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

func (e *v2TestEnv) convergeMockProxy(instanceID string) {
	e.t.Helper()
	pol, err := resolveSeatPolicy(e.cfg, e.dirs, &e.opID)
	if err != nil {
		e.t.Fatal(err)
	}
	_, _, desiredPolicySHA, err := BuildDesiredProxyPolicy(pol.Config, e.opHome)
	if err != nil {
		e.t.Fatal(err)
	}
	readyDir := filepath.Dir(pol.Runtime.ProxyReadyFile)
	envDir := filepath.Join(readyDir, "env")
	if err := os.MkdirAll(envDir, 0o750); err != nil {
		e.t.Fatal(err)
	}
	caPath := filepath.Join(envDir, "ca-bundle.pem")
	if err := os.WriteFile(caPath, e.caBytes, 0o644); err != nil {
		e.t.Fatal(err)
	}
	artifacts := map[string]string{
		"ca-bundle.pem": seatproxy.BytesSHA256(e.caBytes),
	}
	capEnv := map[string]string{}
	capRules := 0
	if len(e.cfg.Proxy.APIs) > 0 {
		dummyPath := filepath.Join(envDir, "svcapi-macro.txt")
		if err := os.WriteFile(dummyPath, e.dummyByte, 0o644); err != nil {
			e.t.Fatal(err)
		}
		artifacts["svcapi-macro.txt"] = seatproxy.BytesSHA256(e.dummyByte)
		capEnv["SVCAPI_MACRO"] = "HW_DUMMY_SVCAPI"
		capEnv["SVCAPI_URL"] = fmt.Sprintf("http://127.0.0.1:%d/svcapi", e.proxyPort)
		capRules = len(e.cfg.Proxy.APIs)
	} else {
		_ = os.Remove(filepath.Join(envDir, "svcapi-macro.txt"))
	}
	profileEnv := map[string]map[string]string{
		"codex": {"OPENAI_API_KEY": "HW_DUMMY_CODEX"},
	}
	harnesses := ExpectedProxyHarnesses(e.cfg.Harnesses)
	ports := normalizedPassthroughPorts(e.cfg.Proxy.PassthroughPorts)
	listenAddr := fmt.Sprintf("127.0.0.1:%d", e.proxyPort)
	envDigest := seatproxy.ComputeEnvDigest(profileEnv, capEnv)
	effConfigSHA := seatproxy.ComputeEffectiveConfigSHA256(e.cfg.Seat, listenAddr, true, ports, harnesses, harnesses, desiredPolicySHA)
	artSHA := seatproxy.ComputeArtifactsSHA256(artifacts, envDigest)

	e.receipt = ProxyReadyReceipt{
		SeatID:                e.cfg.Seat,
		ListenAddr:            listenAddr,
		CABundlePath:          caPath,
		SeatEnvDir:            envDir,
		CapabilityRules:       capRules,
		CapabilityEnv:         capEnv,
		Profiles:              map[string]ProxyProfileSummary{"codex": {Loaded: true, SeatEnv: profileEnv["codex"]}},
		PID:                   9999,
		StartedAt:             time.Now().UTC().Format(time.RFC3339),
		InstanceID:            instanceID,
		PolicySHA256:          desiredPolicySHA,
		BlockUnknown:          true,
		PassthroughPorts:      ports,
		RequestedHarnesses:    harnesses,
		LoadedHarnesses:       harnesses,
		CABundleSHA256:        artifacts["ca-bundle.pem"],
		EnvDigest:             envDigest,
		Artifacts:             artifacts,
		EffectiveConfigSHA256: effConfigSHA,
		ArtifactsSHA256:       artSHA,
	}
	raw, err := json.MarshalIndent(e.receipt, "", "  ")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(pol.Runtime.ProxyReadyFile, raw, 0o644); err != nil {
		e.t.Fatal(err)
	}
	e.proxyUp = true
}

func (e *v2TestEnv) applyOptions(mockRunning *bool) ApplyOptions {
	pol, _ := resolveSeatPolicy(e.cfg, e.dirs, &e.opID)
	e.hostSock = pol.ResolvedHostSocket
	return ApplyOptions{
		ConfigPath:          e.cfgPath,
		Dirs:                e.dirs,
		AllowedRootPrefixes: []string{e.root},
		GetEUID:             func() int { return 0 },
		LookupUserByID: func(uid int) UserAccount {
			if uid == e.opID.UID {
				return UserAccount{Exists: true, Username: e.opID.Username, UID: e.opID.UID, GID: e.opID.GID, HomeDir: e.opHome}
			}
			return UserAccount{}
		},
		Safety: &SafetyContext{
			CurrentUser:  "root",
			SudoUser:     e.opID.Username,
			OperatorHome: e.opHome,
			LookupUser: func(name string) UserAccount {
				if name == e.opID.Username {
					return UserAccount{Exists: true, Username: e.opID.Username, UID: e.opID.UID, GID: e.opID.GID, HomeDir: e.opHome}
				}
				if name == e.cfg.User && e.userExist {
					return UserAccount{Exists: true, Username: e.cfg.User, UID: e.seatUID, GID: e.seatGID, HomeDir: e.cfg.Home}
				}
				return UserAccount{}
			},
		},
		LookupGroups:       func(string) ([]uint32, error) { return []uint32{uint32(e.seatGID)}, nil },
		VerifyAccountAttrs: func(context.Context, SeatConfig, UserAccount) error { return nil },
		StatHome: func(string) HomeMeta {
			return HomeMeta{Exists: true, IsDir: true, Mode: 0o700, UID: e.seatUID}
		},
		PathExists:         func(string) bool { return true },
		SkipNegativeProbes: true,
		SandboxCheck:       func(pid int) (bool, bool, error) { return pid == e.hostPID, pid == e.hostPID, nil },
		PeerIdentity: func(context.Context, string, uint32) (int, error) {
			if *mockRunning {
				return e.hostPID, nil
			}
			return 0, errors.New("not listening")
		},
		ListUIDPIDs: func(uid uint32) ([]int, error) {
			if *mockRunning && int(uid) == e.seatUID {
				return []int{e.hostPID}, nil
			}
			return nil, nil
		},
		ProcessInfo: func(pid int) (ProcessIdentity, error) {
			if *mockRunning && pid == e.hostPID {
				return ProcessIdentity{PID: e.hostPID, PPID: 1, UID: uint32(e.seatUID), RUID: uint32(e.seatUID), SVUID: uint32(e.seatUID), StartSec: 1700000000, StartUsec: 1}, nil
			}
			return ProcessIdentity{}, os.ErrNotExist
		},
		Runner: nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			base := filepath.Base(spec.Binary)
			joined := strings.Join(spec.Args, " ")
			switch {
			case base == "pfctl":
				return ExecResult{ExitCode: 0}
			case base == "dseditgroup" || base == "dscl":
				return ExecResult{ExitCode: 0}
			case base == "sysadminctl":
				e.userExist = true
				return ExecResult{ExitCode: 0}
			case base == "sh" || base == "sandbox-exec" || base == "taskpolicy" || base == "nice":
				if strings.Contains(joined, "/usr/bin/true") {
					return ExecResult{ExitCode: 0}
				}
				if strings.Contains(joined, " start ") || strings.Contains(joined, "haligward-sanctuary") {
					_ = os.MkdirAll(filepath.Dir(e.hostSock), 0o770)
					_ = os.Remove(e.hostSock)
					nativeSocket(e.t, e.hostSock)
					*mockRunning = true
					return ExecResult{ExitCode: 0, Stdout: fmt.Sprintf(`{"host_pid":%d}`, e.hostPID)}
				}
				return ExecResult{ExitCode: 0}
			case base == "haligward-sanctuary":
				if len(spec.Args) > 0 && spec.Args[0] == "status" {
					if *mockRunning {
						return ExecResult{ExitCode: 0, Stdout: fmt.Sprintf(`{"host_pid":%d,"input_state":"idle","stop_requested":false}`, e.hostPID)}
					}
					return ExecResult{ExitCode: 1, Stderr: "not running"}
				}
				if len(spec.Args) > 0 && spec.Args[0] == "stop" {
					*mockRunning = false
					_ = os.Remove(e.hostSock)
					return ExecResult{ExitCode: 0}
				}
				return ExecResult{ExitCode: 0}
			case base == "sudo":
				// CheckIsolation probes: operator home EACCES check expects non-zero exit with Permission denied.
				if strings.Contains(joined, e.opHome) {
					return ExecResult{ExitCode: 1, Stderr: "Permission denied"}
				}
				if strings.Contains(joined, "id -u") {
					return ExecResult{ExitCode: 0, Stdout: fmt.Sprintf("%d\n%s\n", e.seatUID, e.cfg.Home)}
				}
				if strings.Contains(joined, "printf '%s'") || strings.Contains(joined, "$HOME") {
					return ExecResult{ExitCode: 0, Stdout: e.cfg.Home + "\n"}
				}
				return ExecResult{ExitCode: 0}
			default:
				return ExecResult{ExitCode: 0}
			}
		}),
	}
}

// HW-SEAT2-001: Shared version-dispatch decoder, null/empty field gating, uncapped standalone v1 vs 64KiB v2,
// distinct runtime dirs, runtime.command plan.json + workspace materialization, zero legacy AXILOOM_* on v2.
func TestSeatConfigV2DecodeAndV1Compat(t *testing.T) {
	// 1. Absent/empty/v1 version defaults to seat-config/v1; invalid version fails closed.
	v1Raw := []byte(`{"seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha"}`)
	cfg, err := DecodeSeatConfig(v1Raw, 0)
	if err != nil || cfg.Version != SeatConfigSchemaVersion {
		t.Fatalf("v1 implicit decode failed: cfg=%+v err=%v", cfg, err)
	}
	_, err = DecodeSeatConfig([]byte(`{"version":"seat-config/v99","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha"}`), 0)
	assertSeatErrCode(t, err, ErrCodeUnsupportedVersion, 2)

	// 2. Explicit null & empty v2 fields refused on v1!
	for _, raw := range []string{
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","proxy":null}`,
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","unix_socket_endpoints":[]}`,
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","tooling":{}}`,
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","runtime":{"command":null}}`,
	} {
		_, err := DecodeSeatConfig([]byte(raw), 0)
		assertSeatErrCode(t, err, ErrCodeV1V2Mismatch, 2)
	}

	// 3. Legacy plugins and runtime.axiloom_* (including explicit null) refused on v2!
	for _, raw := range []string{
		`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","plugins":null,"proxy":{"listen_port":18080,"block_unknown":true}}`,
		`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","runtime":{"axiloom_home":null},"proxy":{"listen_port":18080,"block_unknown":true}}`,
		`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","runtime":{"axiloom_host":"x"},"proxy":{"listen_port":18080,"block_unknown":true}}`,
	} {
		_, err := DecodeSeatConfig([]byte(raw), 0)
		assertSeatErrCode(t, err, ErrCodeV1V2Mismatch, 2)
	}

	// 4. Missing proxy in v2 refused; trailing JSON refused.
	v2NoProxy, err := DecodeSeatConfig([]byte(`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha"}`), 0)
	if err != nil {
		t.Fatalf("decode v2 no proxy unexpected error: %v", err)
	}
	assertSeatErrCode(t, v2NoProxy.Validate(SafetyContext{}), ErrCodeProxyRequiredV2, 2)
	if _, err := DecodeSeatConfig([]byte(`{"seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha"}{"extra":1}`), 0); err == nil {
		t.Fatal("expected trailing JSON refusal")
	}

	// 5. Uncapped standalone v1 (>65536B) passes with maxBytes==0; v2 >65536B fails closed!
	pad := strings.Repeat(" ", 70000)
	bigV1 := []byte(`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha"}` + pad)
	if _, err := DecodeSeatConfig(bigV1, 0); err != nil {
		t.Fatalf("expected uncapped standalone v1 >64KiB to succeed, got %v", err)
	}
	_, err = DecodeSeatConfig(bigV1, MaxRegistryManifestBytes)
	assertSeatErrCode(t, err, ErrCodeManifestTooLarge, 2)
	bigV2 := []byte(`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/haligward/seats/alpha","proxy":{"listen_port":18080,"block_unknown":true}}` + pad)
	_, err = DecodeSeatConfig(bigV2, 0)
	assertSeatErrCode(t, err, ErrCodeManifestTooLarge, 2)

	// 6. Distinct proxy vs sanctuary runtime dirs & collision refusal.
	root := nativeTemp(t)
	v2Cfg := SeatConfig{
		Version: SeatConfigSchemaVersionV2,
		Seat:    "alpha",
		User:    "hw-alpha",
		Home:    filepath.Join(root, "seats", "alpha"),
		Proxy:   &SeatProxyConfig{ListenPort: 18111, BlockUnknown: boolPtr(true)},
		Runtime: &SeatRuntimeConfig{
			Command: []string{"/opt/haligward/bin/haligward", "status"},
		},
	}
	pol, err := resolveSeatPolicy(v2Cfg, EffectiveDirs{RunDir: filepath.Join(root, "run")}, nil)
	if err != nil {
		t.Fatalf("resolveSeatPolicy v2 failed: %v", err)
	}
	if !strings.HasSuffix(pol.ResolvedSanctuaryHome, "/.sanctuary") {
		t.Fatalf("expected v2 sanctuary_home /.sanctuary, got %s", pol.ResolvedSanctuaryHome)
	}
	if filepath.Dir(pol.Runtime.ProxyReadyFile) == filepath.Dir(pol.ResolvedHostSocket) {
		t.Fatalf("proxy dir and sanctuary socket dir collided: %s", filepath.Dir(pol.ResolvedHostSocket))
	}
	// Colliding proxy & socket dir fails closed.
	collCfg := v2Cfg
	collCfg.Runtime = &SeatRuntimeConfig{
		ProxyReadyFile: filepath.Join(root, "run", "alpha", "same", "proxy-ready.json"),
		Socket:         filepath.Join(root, "run", "alpha", "same", "host.sock"),
	}
	_, err = resolveSeatPolicy(collCfg, EffectiveDirs{RunDir: filepath.Join(root, "run")}, nil)
	assertSeatErrCode(t, err, ErrCodeRuntimeDirCollision, 2)

	// Conflicting plan_file + command fails closed.
	confPlan := v2Cfg
	confPlan.Runtime = &SeatRuntimeConfig{
		Command:  []string{"/opt/haligward/bin/haligward", "status"},
		PlanFile: filepath.Join(v2Cfg.Home, "other-plan.json"),
	}
	_, err = resolveSeatPolicy(confPlan, EffectiveDirs{RunDir: filepath.Join(root, "run")}, nil)
	assertSeatErrCode(t, err, ErrCodeConflictingPlanConfig, 2)

	// Empty-home materialization of workspace + plan.json via runtime.command.
	if err := os.MkdirAll(v2Cfg.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	planSHA, err := EnsureSeatWorkspaceAndPlan(pol, 64100, 20, map[string]string{"APP_ENV": "test"}, false)
	if err != nil || !strings.HasPrefix(planSHA, "sha256:") {
		t.Fatalf("EnsureSeatWorkspaceAndPlan failed: sha=%q err=%v", planSHA, err)
	}
	if info, err := os.Stat(pol.Runtime.Workspace); err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("workspace not 0700 dir: info=%v err=%v", info, err)
	}
	if _, err := os.Stat(pol.ResolvedPlanFile); err != nil {
		t.Fatalf("plan.json not written at %s: %v", pol.ResolvedPlanFile, err)
	}
	// Without runtime.command and missing plan.json -> missing_session_plan.
	noCmdPol := pol
	noCmdPol.Runtime.Command = nil
	noCmdPol.ResolvedPlanFile = filepath.Join(v2Cfg.Home, "absent-plan.json")
	_, err = EnsureSeatWorkspaceAndPlan(noCmdPol, 64100, 20, nil, false)
	assertSeatErrCode(t, err, ErrCodeMissingSessionPlan, 2)

	// Zero legacy AXILOOM_* env injected on v2 sanctuarySpec.
	spec := sanctuarySpec(pol.Config, &ExecCredential{UID: 64100, GID: 20}, "status")
	for _, kv := range spec.Env {
		if strings.HasPrefix(kv, "AXILOOM_") {
			t.Fatalf("v2 sanctuarySpec leaked legacy env %q", kv)
		}
	}
}

// HW-SEAT2-002: Single-writer custody matrix, OS-resolved gui/<opUID>, durable OperatorIdentity &
// EffectiveDirs, operator-home subtree refusal, and dedicated v2 identity recovery (R1:10, R1:11, R1:12).
func TestCustodyMatrixOperatorResolutionAndRootDestinations(t *testing.T) {
	env := setupV2TestEnv(t, "custody")
	ctx := context.Background()

	// 1. ProxyApply & ProxyRemove MUST refuse root (euid == 0).
	_, err := ProxyApply(ctx, ProxyApplyOptions{ConfigPath: env.cfgPath, Dirs: env.dirs, GetEUID: func() int { return 0 }})
	assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)
	_, err = ProxyRemove(ctx, ProxyRemoveOptions{Seat: env.cfg.Seat, Confirm: true, Dirs: env.dirs, GetEUID: func() int { return 0 }})
	assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)

	// 2. ApplySeatV2 & RemoveSeatV2 MUST refuse non-root.
	_, err = ApplySeatV2(ctx, ApplyOptions{ConfigPath: env.cfgPath, Dirs: env.dirs, GetEUID: func() int { return 777 }})
	assertSeatErrCode(t, err, ErrCodeRootRequired, 2)
	_, err = RemoveSeatV2(ctx, RemoveOptions{Seat: env.cfg.Seat, Confirm: true, Dirs: env.dirs, GetEUID: func() int { return 777 }})
	assertSeatErrCode(t, err, ErrCodeRootRequired, 2)

	// 3. OS-resolved gui/<opUID> (UID=777 -> gui/777, NEVER hardcoded gui/501).
	op, err := ResolveOperatorIdentityForOperator(env.cfg, 777, func(uid int) UserAccount {
		return UserAccount{Exists: true, Username: "testop", UID: uid, GID: 20, HomeDir: env.opHome}
	})
	if err != nil || op.LaunchDomain != "gui/777" {
		t.Fatalf("expected gui/777, got %+v err=%v", op, err)
	}
	// Mismatching proxy.operator_user fails closed.
	badCfg := env.cfg
	badProxy := *env.cfg.Proxy
	badProxy.OperatorUser = "otherop"
	badCfg.Proxy = &badProxy
	_, err = ResolveOperatorIdentityForOperator(badCfg, 777, func(uid int) UserAccount {
		return UserAccount{Exists: true, Username: "testop", UID: uid, GID: 20, HomeDir: env.opHome}
	})
	assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)

	// 4. Root destination inside operator_home (case-insensitive) refused!
	err = ValidateRootDestinationPath("seat.home", filepath.Join(strings.ToUpper(env.opHome), "sub"), env.opHome, []string{filepath.Dir(env.opHome)})
	assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)

	// 5. Dedicated v2 identity recovery (R1:12):
	//    (a) Interrupted in creating_account before created_uid -> MUST refuse ambiguous_seat_account_ownership!
	env.userExist = true
	pol, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
	if err != nil {
		t.Fatal(err)
	}
	mockRunning := false
	opts := env.applyOptions(&mockRunning)
	var steps []LifecycleStep
	creatingRec := SeatOperationRecord{
		SchemaVersion:     seatOpRecordSchema,
		OperationID:       "op-create-1",
		Seat:              env.cfg.Seat,
		Operator:          env.opID,
		Dirs:              env.dirs,
		LastVerifiedPhase: "creating_account",
		AccountPreexisted: false,
		CreatedUID:        0,
		TargetUser:        env.cfg.User,
		TargetHome:        env.cfg.Home,
	}
	_, err = reconcileSeatIdentityV2(ctx, pol, env.opID, &creatingRec, true, opts, *opts.Safety, &steps)
	assertSeatErrCode(t, err, ErrCodeAmbiguousAccountOwner, 2)

	//    (b) Interrupted in account_created WITH matching created_uid -> cleanly resumes and writes marker!
	createdRec := creatingRec
	createdRec.LastVerifiedPhase = "account_created"
	createdRec.CreatedUID = env.seatUID
	acct, err := reconcileSeatIdentityV2(ctx, pol, env.opID, &createdRec, true, opts, *opts.Safety, &steps)
	if err != nil || acct.UID != env.seatUID || createdRec.LastVerifiedPhase != "identity_ready" {
		t.Fatalf("expected account_created resume to succeed, got acct=%+v phase=%q err=%v", acct, createdRec.LastVerifiedPhase, err)
	}
	if _, err := VerifySeatMarker(env.cfg.User, env.cfg.Home); err != nil {
		t.Fatalf("expected valid seat marker after identity_ready: %v", err)
	}

	// 6. Persisted OperatorIdentity & EffectiveDirs drift refused on subsequent Apply!
	driftOpts := env.applyOptions(&mockRunning)
	driftOpts.Dirs.SandboxDir = filepath.Join(env.root, "etc", "sandbox-other")
	_, err = ApplySeatV2(ctx, driftOpts)
	assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
}

// HW-SEAT2-003: Exact 99B/100B/101B Darwin canonicalized sun_path boundary tests across all socket types.
func TestUnixSocketPathLengthBoundaries(t *testing.T) {
	mkPathOfCanonLen := func(targetLen int) string {
		prefix := "/opt/haligward/r/"
		need := targetLen - len(prefix)
		if need <= 0 {
			t.Fatalf("bad targetLen %d", targetLen)
		}
		return prefix + strings.Repeat("a", need-5) + ".sock"
	}
	p99 := mkPathOfCanonLen(99)
	p100 := mkPathOfCanonLen(100)
	p101 := mkPathOfCanonLen(101)
	if len(p99) != 99 || len(p100) != 100 || len(p101) != 101 {
		t.Fatalf("path lengths %d %d %d", len(p99), len(p100), len(p101))
	}
	if err := ValidateUnixSocketPathLength("test99", p99); err != nil {
		t.Fatalf("99B should pass: %v", err)
	}
	if err := ValidateUnixSocketPathLength("test100", p100); err != nil {
		t.Fatalf("100B should pass: %v", err)
	}
	assertSeatErrCode(t, ValidateUnixSocketPathLength("test101", p101), ErrCodeUnixSocketPathTooLong, 2)

	// Endpoint, host.sock, runner.sock, sign.sock, and vault_socket >100B all fail closed.
	base := SeatConfig{
		Version: SeatConfigSchemaVersionV2,
		Seat:    "lenchk",
		User:    "hw-lenchk",
		Home:    "/opt/haligward/seats/lenchk",
		Proxy:   &SeatProxyConfig{ListenPort: 18200, BlockUnknown: boolPtr(true)},
	}
	// 1. Long host.sock.
	cHost := base
	cHost.Runtime = &SeatRuntimeConfig{Socket: p101}
	_, err := resolveSeatPolicy(cHost, EffectiveDirs{}, nil)
	assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
	// 2. Long runner.sock via deep sanctuary_home.
	cRunner := base
	cRunner.Runtime = &SeatRuntimeConfig{SanctuaryHome: "/opt/haligward/seats/lenchk/" + strings.Repeat("d", 55)}
	_, err = resolveSeatPolicy(cRunner, EffectiveDirs{}, nil)
	assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
	// 3. Long endpoint.
	cEP := base
	cEP.UnixSocketEndpoints = []UnixSocketEndpointSpec{{Name: "ep", Path: p101}}
	_, err = resolveSeatPolicy(cEP, EffectiveDirs{}, nil)
	assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
	// 4. Long sign.sock.
	cSign := base
	cSign.ZeroSecret = &SeatZeroSecretConfig{SignSocket: p101}
	_, err = resolveSeatPolicy(cSign, EffectiveDirs{}, nil)
	assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
	// 5. Default v2 sign.sock lands inside operator-writable proxy dir (<run>/<seat>/proxy/sign.sock)!
	cSignDef := base
	cSignDef.ZeroSecret = &SeatZeroSecretConfig{}
	polSign, err := resolveSeatPolicy(cSignDef, EffectiveDirs{}, nil)
	if err != nil {
		t.Fatalf("default v2 sign.sock failed: %v", err)
	}
	if !strings.HasSuffix(polSign.ResolvedSignSocket, "/proxy/sign.sock") {
		t.Fatalf("expected v2 sign.sock inside proxy dir, got %s", polSign.ResolvedSignSocket)
	}
	// 6. Long implicit vault_socket when opHome is long.
	cVault := base
	pCopy := *base.Proxy
	pCopy.APIs = []SeatProxyAPIMountSpec{{Provider: "v", Mount: "/v", Upstream: "https://api.example.com", VaultRef: "vault:item/key"}}
	cVault.Proxy = &pCopy
	longOp := OperatorIdentity{HomeDir: "/Users/" + strings.Repeat("o", 75)}
	_, err = resolveSeatPolicy(cVault, EffectiveDirs{}, &longOp)
	assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)

	// 7. ResolveSeatSanctuaryRuntime uses v2 defaults.
	sh, ex, sk, err := ResolveSeatSanctuaryRuntime(base, EffectiveDirs{})
	if err != nil || !strings.HasSuffix(sh, "/.sanctuary") || ex != "lenchk" || !strings.HasSuffix(sk, "/sanctuary/host.sock") {
		t.Fatalf("ResolveSeatSanctuaryRuntime got sh=%q ex=%q sk=%q err=%v", sh, ex, sk, err)
	}
}

// HW-SEAT2-004: Mandatory block_unknown, convergence digest recomputation + 3 /healthz headers,
// ProxyApply policy write & empty-mount capability retirement.
func TestProxyConvergenceAndEmptyMountRetirement(t *testing.T) {
	env := setupV2TestEnv(t, "prxconv")
	ctx := context.Background()

	// 1. block_unknown=false refused.
	noBU := env.cfg
	pNoBU := *env.cfg.Proxy
	pNoBU.BlockUnknown = boolPtr(false)
	noBU.Proxy = &pNoBU
	assertSeatErrCode(t, noBU.Validate(SafetyContext{OperatorHome: env.opHome}), ErrCodeProxyBlockUnknownReq, 2)

	// 2. Converge mock proxy & verify ReadAndVerifyProxyConvergence passes.
	pol, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
	if err != nil {
		t.Fatal(err)
	}
	_, _, desiredPolicySHA, err := BuildDesiredProxyPolicy(pol.Config, env.opHome)
	if err != nil || desiredPolicySHA == "" {
		t.Fatalf("BuildDesiredProxyPolicy failed: sha=%q err=%v", desiredPolicySHA, err)
	}
	env.convergeMockProxy("0123456789abcdef0123456789abcdef")
	if _, _, err := ReadAndVerifyProxyConvergence(ctx, pol, env.opID, env.seatUID, desiredPolicySHA, nil); err != nil {
		t.Fatalf("expected converged proxy to verify: %v", err)
	}

	// 3. Tampered /healthz header or tampered env_digest fails closed!
	tamperedProbe := func(context.Context, uint16) (ProxyHealthProbe, error) {
		return ProxyHealthProbe{
			OK:              true,
			StatusCode:      200,
			Body:            "ok\n",
			InstanceID:      "ffffffffffffffffffffffffffffffff",
			ConfigSHA256:    env.receipt.EffectiveConfigSHA256,
			ArtifactsSHA256: env.receipt.ArtifactsSHA256,
		}, nil
	}
	_, _, err = ReadAndVerifyProxyConvergence(ctx, pol, env.opID, env.seatUID, desiredPolicySHA, tamperedProbe)
	assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)

	// 4. ProxyApply writes policy.json & plist, then empty proxy.apis[] retires policy.json + dummy artifact!
	var launchCalls []string
	opRunner := nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
		launchCalls = append(launchCalls, strings.Join(append([]string{spec.Binary}, spec.Args...), " "))
		return ExecResult{ExitCode: 0}
	})
	rep, err := ProxyApply(ctx, ProxyApplyOptions{
		ConfigPath:  env.cfgPath,
		Dirs:        env.dirs,
		ProxyBinary: filepath.Join(env.dirs.SharedBinDir, "haligward"),
		WaitTimeout: 2 * time.Second,
		GetEUID:     func() int { return env.opID.UID },
		LookupUserByID: func(uid int) UserAccount {
			return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
		},
		Runner: opRunner,
	})
	if err != nil || !rep.OK || rep.Status != "converged" || rep.PolicyPath == "" {
		t.Fatalf("ProxyApply non-empty failed: rep=%+v err=%v", rep, err)
	}
	if _, err := os.Stat(rep.PolicyPath); err != nil {
		t.Fatalf("policy.json not written: %v", err)
	}
	// Sync artifacts into seat home (creates ca-bundle.pem + svcapi-macro.txt).
	if err := os.MkdirAll(env.cfg.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	sourceEnvDir := filepath.Join(filepath.Dir(pol.Runtime.ProxyReadyFile), "env")
	if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, env.receipt.Artifacts, env.receipt.CABundleSHA256, false); err != nil {
		t.Fatalf("SyncSeatProxyArtifacts non-empty failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(env.cfg.Home, seatProxyArtifactsRelDir, "svcapi-macro.txt")); err != nil {
		t.Fatalf("expected dummy macro copied to seat home: %v", err)
	}

	// Now empty proxy.apis[] -> ProxyApply removes policy.json & omits --policy; SyncSeatProxyArtifacts removes svcapi-macro.txt!
	env.cfg.Proxy.APIs = nil
	env.writeConfig()
	env.convergeMockProxy("abcdef0123456789abcdef0123456789")
	rep2, err := ProxyApply(ctx, ProxyApplyOptions{
		ConfigPath:  env.cfgPath,
		Dirs:        env.dirs,
		ProxyBinary: filepath.Join(env.dirs.SharedBinDir, "haligward"),
		WaitTimeout: 2 * time.Second,
		GetEUID:     func() int { return env.opID.UID },
		LookupUserByID: func(uid int) UserAccount {
			return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
		},
		Runner: opRunner,
	})
	if err != nil || !rep2.OK || rep2.PolicySHA256 != "" {
		t.Fatalf("ProxyApply empty-mount failed: rep=%+v err=%v", rep2, err)
	}
	if _, err := os.Lstat(rep.PolicyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected obsolete policy.json removed on empty mounts, err=%v", err)
	}
	plistRaw, _ := os.ReadFile(rep2.PlistPath)
	if strings.Contains(string(plistRaw), "--policy") {
		t.Fatalf("expected --policy omitted from plist when proxy.apis empty:\n%s", string(plistRaw))
	}
	if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, env.receipt.Artifacts, env.receipt.CABundleSHA256, false); err != nil {
		t.Fatalf("SyncSeatProxyArtifacts empty-mount failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(env.cfg.Home, seatProxyArtifactsRelDir, "svcapi-macro.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected obsolete dummy macro removed from seat home, err=%v", err)
	}
}

// HW-SEAT2-005: Complete symmetric mixed v1/v2 cross-seat overlap matrix (including ReservedProxyDir <-> ReservedProxyDir)
// and ValidateProfileForPolicy verification.
func TestMixedV1V2SymmetricOverlapMatrix(t *testing.T) {
	a := seatCollisionEntry{
		Seat:       "seata",
		IsV2:       true,
		Port:       18300,
		ProxyDir:   "/opt/haligward/run/seata/proxy",
		Dirs:       []string{"/opt/haligward/seats/seata", "/opt/haligward/run/seata/sanctuary"},
		Endpoints:  []string{"/opt/haligward/shared/ep-a.sock"},
		SharedBins: map[string]string{"toolx": strings.Repeat("a", 64)},
	}
	// Clean disjoint peer passes.
	clean := seatCollisionEntry{
		Seat:       "seatb",
		IsV2:       true,
		Port:       18301,
		ProxyDir:   "/opt/haligward/run/seatb/proxy",
		Dirs:       []string{"/opt/haligward/seats/seatb", "/opt/haligward/run/seatb/sanctuary"},
		Endpoints:  []string{"/opt/haligward/shared/ep-b.sock"},
		SharedBins: map[string]string{"toolx": strings.Repeat("a", 64)},
	}
	if err := compareSeatCollisionEntries(a, clean); err != nil {
		t.Fatalf("disjoint seats should pass: %v", err)
	}

	cases := []struct {
		name     string
		mutate   func(*seatCollisionEntry)
		wantCode string
	}{
		{"port_collision", func(b *seatCollisionEntry) { b.Port = 18300 }, ErrCodeProxyPortCollision},
		{"proxy_dir_vs_proxy_dir", func(b *seatCollisionEntry) { b.ProxyDir = "/opt/haligward/run/SEATA/proxy" }, ErrCodeRuntimeDirCollision},
		{"dir_vs_dir", func(b *seatCollisionEntry) { b.Dirs = append(b.Dirs, "/opt/haligward/run/seata/sanctuary/sub") }, ErrCodeUnixSocketOverlap},
		{"dir_vs_endpoint_parent", func(b *seatCollisionEntry) { b.Dirs = append(b.Dirs, "/opt/haligward/shared") }, ErrCodeUnixSocketOverlap},
		{"endpoint_vs_endpoint", func(b *seatCollisionEntry) { b.Endpoints = []string{"/opt/haligward/shared/EP-A.sock"} }, ErrCodeUnixSocketOverlap},
		{"proxy_dir_vs_dir", func(b *seatCollisionEntry) { b.ProxyDir = "/opt/haligward/run/seata/sanctuary" }, ErrCodeRuntimeDirCollision},
		{"proxy_dir_vs_endpoint", func(b *seatCollisionEntry) { b.Endpoints = []string{"/opt/haligward/run/seata/proxy/s.sock"} }, ErrCodeUnixSocketOverlap},
		{"shared_bin_conflict", func(b *seatCollisionEntry) { b.SharedBins = map[string]string{"toolx": strings.Repeat("b", 64)} }, ErrCodeSharedBinConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := clean
			b.Dirs = append([]string(nil), clean.Dirs...)
			b.Endpoints = append([]string(nil), clean.Endpoints...)
			b.SharedBins = map[string]string{"toolx": strings.Repeat("a", 64)}
			tc.mutate(&b)
			assertSeatErrCode(t, compareSeatCollisionEntries(a, b), tc.wantCode, 2)
			// Symmetric reverse check!
			assertSeatErrCode(t, compareSeatCollisionEntries(b, a), tc.wantCode, 2)
		})
	}

	// ValidateProfileForPolicy enforces exact client-only endpoint grants.
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	fwPol := seatfirewall.Policy{
		SeatName:            "seata",
		SeatUID:             64100,
		ProxyPort:           18300,
		ProxyLoopbackFamily: "ipv4",
		UnixSocketDirs:      []string{"/opt/haligward/seats/seata"},
		UnixSocketEndpoints: []string{"/opt/haligward/ep/svc.sock"},
	}
	plan, err := fw.Plan(fwPol)
	if err != nil {
		t.Fatalf("fw.Plan failed: %v", err)
	}
	if err := fw.ValidateProfileForPolicy(fwPol, plan.Rules); err != nil {
		t.Fatalf("ValidateProfileForPolicy valid failed: %v", err)
	}
	tampered := plan.Rules + "\n(allow network-bind (local unix-socket (literal \"/opt/haligward/ep/svc.sock\")))\n"
	if err := fw.ValidateProfileForPolicy(fwPol, tampered); err == nil {
		t.Fatal("expected ValidateProfileForPolicy to reject extra network-bind grant on client endpoint")
	}
}

// HW-SEAT2-006: Pinned shared_bins, host-only denylist, RequireDestOnly, directory skills canonical tree hash,
// symlink refusal, unmanaged-dest refusal, .inventory.pending crash recovery, pure {{VAR}}, and unified env.
func TestToolingProvenanceInventoryAndUnifiedEnv(t *testing.T) {
	base := t.TempDir()
	opBin := filepath.Join(base, "op-bin")
	destBin := filepath.Join(base, "dest-bin")
	skillRoot := filepath.Join(base, "skill-root")
	seatHome := filepath.Join(base, "seat-home")
	for _, d := range []string{opBin, destBin, skillRoot, seatHome} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	toolBytes := []byte("#!/bin/sh\necho ok\n")
	toolSHA := sha256OfBytes(toolBytes)
	if err := os.WriteFile(filepath.Join(opBin, "mytool"), toolBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. SyncBins RequireDestOnly: forbidden host binary refused, digest mismatch refused, unpinned platform refused, pinned succeeds!
	_, err := SyncBins(SyncBinsOptions{
		DestDir:         destBin,
		RequireDestOnly: true,
		RequiredBins:    []SharedBinSpec{{Name: "sudo", SHA256: toolSHA}},
	})
	assertSeatErrCode(t, err, ErrCodeForbiddenSharedBin, 2)

	// Unpinned missing platform binary fails closed (R1:25).
	emptyDestBin := filepath.Join(base, "empty-dest-bin")
	_ = os.MkdirAll(emptyDestBin, 0o755)
	_, err = SyncBins(SyncBinsOptions{
		Harnesses:       []string{"codex_cli"},
		DestDir:         emptyDestBin,
		RequireDestOnly: true,
		Apply:           false,
		GetEUID:         func() int { return 0 },
	})
	assertSeatErrCode(t, err, ErrCodeUnpinnedSharedBin, 2)

	// Pre-install platform binaries in destBin, then verify digest mismatch fails closed and pinned staging succeeds.
	for _, core := range append([]string{"codex"}, corePlatformBinaries...) {
		if err := os.WriteFile(filepath.Join(destBin, core), []byte("ok"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, err = SyncBins(SyncBinsOptions{
		Harnesses:       []string{"codex_cli"},
		DestDir:         destBin,
		RequireDestOnly: true,
		RequiredBins:    []SharedBinSpec{{Name: "mytool", SHA256: strings.Repeat("0", 64)}},
		OperatorLookPath: func(name string) string {
			if name == "mytool" {
				return filepath.Join(opBin, "mytool")
			}
			return ""
		},
	})
	assertSeatErrCode(t, err, ErrCodeBinaryDigestMismatch, 2)
	srep, err := SyncBins(SyncBinsOptions{
		Harnesses:       []string{"codex_cli"},
		DestDir:         destBin,
		RequireDestOnly: true,
		Apply:           true,
		GetEUID:         func() int { return 0 },
		RequiredBins:    []SharedBinSpec{{Name: "mytool", SHA256: toolSHA}},
		OperatorLookPath: func(name string) string {
			if name == "mytool" {
				return filepath.Join(opBin, "mytool")
			}
			return ""
		},
	})
	if err != nil || !srep.OK {
		t.Fatalf("pinned SyncBins RequireDestOnly failed: rep=%+v err=%v", srep, err)
	}

	// 2. Directory skill canonical tree digest + symlink refusal + unmanaged dest refusal + .inventory.pending recovery.
	dirSkill := filepath.Join(skillRoot, "pkgskill")
	if err := os.MkdirAll(filepath.Join(dirSkill, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := []byte("file one\n")
	f2 := []byte("file two\n")
	_ = os.WriteFile(filepath.Join(dirSkill, "a.md"), f1, 0o644)
	_ = os.WriteFile(filepath.Join(dirSkill, "sub", "b.md"), f2, 0o644)
	treeHash := computeSkillTreeSHA256([]struct {
		rel  string
		data []byte
		hash string
	}{
		{rel: "a.md", data: f1, hash: sha256OfBytes(f1)},
		{rel: "sub/b.md", data: f2, hash: sha256OfBytes(f2)},
	})
	agentsTmpl := filepath.Join(skillRoot, "AGENTS.md")
	_ = os.WriteFile(agentsTmpl, []byte("Hello {{NAME}}\n"), 0o644)

	opID := OperatorIdentity{UID: os.Getuid(), Username: "tester", HomeDir: base}
	cfg := SeatConfig{
		Version: SeatConfigSchemaVersionV2,
		Seat:    "tooltest",
		User:    "hw-tooltest",
		Home:    seatHome,
		Proxy:   &SeatProxyConfig{ListenPort: 18400, BlockUnknown: boolPtr(true)},
		Tooling: &SeatToolingConfig{
			SkillRoots:     []string{skillRoot},
			Skills:         []ManagedSkillSpec{{Name: "pkg", Source: dirSkill, SHA256: treeHash}},
			AgentsMDSource: agentsTmpl,
			TemplateVars:   map[string]string{"NAME": "agent"},
		},
	}
	plan, err := PrepareToolingPlan(cfg, opID, 64999)
	if err != nil || len(plan.Files) != 3 {
		t.Fatalf("PrepareToolingPlan failed: len=%d err=%v", len(plan.Files), err)
	}

	// Unmanaged destination conflict refused!
	_ = os.WriteFile(filepath.Join(seatHome, "AGENTS.md"), []byte("user unmanaged file\n"), 0o644)
	_, err = ApplyToolingPlan(seatHome, 64999, 20, plan, false)
	assertSeatErrCode(t, err, ErrCodeUnmanagedDestConflict, 2)
	_ = os.Remove(filepath.Join(seatHome, "AGENTS.md"))

	// Clean materialization succeeds & VerifyManagedInventory passes.
	if _, err := ApplyToolingPlan(seatHome, 64999, 20, plan, false); err != nil {
		t.Fatalf("ApplyToolingPlan clean failed: %v", err)
	}
	if err := VerifyManagedInventory(seatHome, plan); err != nil {
		t.Fatalf("VerifyManagedInventory failed: %v", err)
	}

	// Simulate crash mid-update with .inventory.pending: recovery succeeds cleanly!
	pendingPath := filepath.Join(seatHome, managedInventoryRelDir, managedInventoryPendingFile)
	pendingRaw, _ := json.Marshal(PendingInventory{
		SchemaVersion:  managedPendingSchema,
		PreviousHashes: map[string]string{"AGENTS.md": sha256OfBytes([]byte("Hello agent\n"))},
		IntendedHashes: map[string]string{"AGENTS.md": sha256OfBytes([]byte("Hello agent-v2\n"))},
	})
	_ = os.WriteFile(pendingPath, pendingRaw, 0o644)
	_ = os.WriteFile(filepath.Join(seatHome, "AGENTS.md"), []byte("Hello agent-v2\n"), 0o644)
	cfg.Tooling.TemplateVars["NAME"] = "agent-v2"
	plan2, err := PrepareToolingPlan(cfg, opID, 64999)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyToolingPlan(seatHome, 64999, 20, plan2, false); err != nil {
		t.Fatalf("expected .inventory.pending dual-hash recovery to succeed: %v", err)
	}
	if _, err := os.Lstat(pendingPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .inventory.pending removed after recovery, err=%v", err)
	}

	// Local edit on managed file fails closed on update, and is preserved on retirement!
	_ = os.WriteFile(filepath.Join(seatHome, "AGENTS.md"), []byte("local seat edit\n"), 0o644)
	cfg.Tooling.TemplateVars["NAME"] = "agent-v3"
	plan3, _ := PrepareToolingPlan(cfg, opID, 64999)
	_, err = ApplyToolingPlan(seatHome, 64999, 20, plan3, false)
	assertSeatErrCode(t, err, ErrCodeManagedFileModified, 2)

	// Retiring AGENTS.md preserves locally modified file with warning.
	cfg.Tooling.AgentsMDSource = ""
	planRetire, _ := PrepareToolingPlan(cfg, opID, 64999)
	resRetire, err := ApplyToolingPlan(seatHome, 64999, 20, planRetire, false)
	if err != nil || len(resRetire.Warnings) == 0 {
		t.Fatalf("expected warning preserving locally modified AGENTS.md, res=%+v err=%v", resRetire, err)
	}
	if got, _ := os.ReadFile(filepath.Join(seatHome, "AGENTS.md")); string(got) != "local seat edit\n" {
		t.Fatalf("locally modified file was clobbered: %q", string(got))
	}

	// Pure template strict checks: undefined var & secret pattern rejected.
	_, err = RenderStrictTemplate([]byte("Hi {{MISSING_VAR}}"), map[string]string{})
	assertSeatErrCode(t, err, ErrCodeUndefinedTemplateVar, 2)
	_, err = RenderStrictTemplate([]byte("Key={{VAL}}"), map[string]string{"VAL": "ghp_abcdefghijklmnopqrstuvwxyz123456"})
	assertSeatErrCode(t, err, ErrCodeSecretPatternRejected, 2)

	// 3. Pre-map derived env collision (two providers normalizing to same FOO_BAR_DUMMY_MACRO) refused!
	dupCfg := SeatConfig{
		Version: SeatConfigSchemaVersionV2,
		Seat:    "envdup",
		User:    "hw-envdup",
		Home:    seatHome,
		Proxy: &SeatProxyConfig{
			ListenPort:   18401,
			BlockUnknown: boolPtr(true),
			APIs: []SeatProxyAPIMountSpec{
				{Provider: "foo-bar", Mount: "/a", Upstream: "https://a.example.com", TokenFile: filepath.Join(base, "t1")},
				{Provider: "foo_bar", Mount: "/b", Upstream: "https://b.example.com", TokenFile: filepath.Join(base, "t2")},
			},
		},
	}
	assertSeatErrCode(t, dupCfg.Validate(SafetyContext{OperatorHome: base}), ErrCodeEnvVarCollision, 2)

	// UpsertSeatZshenvEnv POSIX single-quoting, idempotent skip, and empty removal.
	changed, err := UpsertSeatZshenvEnv(seatHome, map[string]string{"QUOTED": "a'b $HOME"}, 64999, 20, false)
	if err != nil || !changed {
		t.Fatalf("UpsertSeatZshenvEnv first write failed: changed=%t err=%v", changed, err)
	}
	rawZ, _ := os.ReadFile(filepath.Join(seatHome, ".zshenv"))
	if !strings.Contains(string(rawZ), `export QUOTED='a'\''b $HOME'`) {
		t.Fatalf("unexpected POSIX quoting in .zshenv:\n%s", string(rawZ))
	}
	changed2, err := UpsertSeatZshenvEnv(seatHome, map[string]string{"QUOTED": "a'b $HOME"}, 64999, 20, false)
	if err != nil || changed2 {
		t.Fatalf("expected idempotent skip on unchanged .zshenv env: changed=%t err=%v", changed2, err)
	}
	changed3, err := UpsertSeatZshenvEnv(seatHome, nil, 64999, 20, false)
	if err != nil || !changed3 {
		t.Fatalf("expected managed env block removal when empty: changed=%t err=%v", changed3, err)
	}
}
