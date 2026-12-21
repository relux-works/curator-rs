package seatprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"github.com/relux-works/curator-rs/internal/seatproxy"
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
// server for end-to-end seat-config/v2 testing without touching host /opt/curator.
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
	for _, bin := range []string{"curator", "curator-runtime", "curator-host", "codex", "echo-worker"} {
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
	t.Cleanup(func() {
		if env.proxySrv != nil {
			env.proxySrv.Close()
		}
	})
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
			Command: []string{"/opt/curator/bin/curator", "status"},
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

func (e *v2TestEnv) stopProxyListener() {
	e.t.Helper()
	e.proxyUp = false
	if e.proxySrv != nil {
		e.proxySrv.Close()
		e.proxySrv = nil
	}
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
		LookupGroupGID:     func(string) (int, error) { return e.seatGID, nil },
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
				if strings.Contains(joined, " start ") || strings.Contains(joined, "curator-host") {
					_ = os.MkdirAll(filepath.Dir(e.hostSock), 0o770)
					_ = os.Remove(e.hostSock)
					nativeSocket(e.t, e.hostSock)
					*mockRunning = true
					return ExecResult{ExitCode: 0, Stdout: fmt.Sprintf(`{"host_pid":%d}`, e.hostPID)}
				}
				return ExecResult{ExitCode: 0}
			case base == "curator-host":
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
	v1Raw := []byte(`{"seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha"}`)
	cfg, err := DecodeSeatConfig(v1Raw, 0)
	if err != nil || cfg.Version != SeatConfigSchemaVersion {
		t.Fatalf("v1 implicit decode failed: cfg=%+v err=%v", cfg, err)
	}
	_, err = DecodeSeatConfig([]byte(`{"version":"seat-config/v99","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha"}`), 0)
	assertSeatErrCode(t, err, ErrCodeUnsupportedVersion, 2)

	// 2. Explicit null & empty v2 fields refused on v1!
	for _, raw := range []string{
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","proxy":null}`,
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","unix_socket_endpoints":[]}`,
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","tooling":{}}`,
		`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","runtime":{"command":null}}`,
	} {
		_, err := DecodeSeatConfig([]byte(raw), 0)
		assertSeatErrCode(t, err, ErrCodeV1V2Mismatch, 2)
	}

	// 3. Legacy plugins and runtime.axiloom_* (including explicit null) refused on v2!
	for _, raw := range []string{
		`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","plugins":null,"proxy":{"listen_port":18080,"block_unknown":true}}`,
		`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","runtime":{"axiloom_home":null},"proxy":{"listen_port":18080,"block_unknown":true}}`,
		`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","runtime":{"axiloom_host":"x"},"proxy":{"listen_port":18080,"block_unknown":true}}`,
	} {
		_, err := DecodeSeatConfig([]byte(raw), 0)
		assertSeatErrCode(t, err, ErrCodeV1V2Mismatch, 2)
	}

	// 4. Missing proxy in v2 refused; trailing JSON refused.
	v2NoProxy, err := DecodeSeatConfig([]byte(`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha"}`), 0)
	if err != nil {
		t.Fatalf("decode v2 no proxy unexpected error: %v", err)
	}
	assertSeatErrCode(t, v2NoProxy.Validate(SafetyContext{}), ErrCodeProxyRequiredV2, 2)
	if _, err := DecodeSeatConfig([]byte(`{"seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha"}{"extra":1}`), 0); err == nil {
		t.Fatal("expected trailing JSON refusal")
	}

	// 5. Uncapped standalone v1 (>65536B) passes with maxBytes==0; v2 >65536B fails closed!
	pad := strings.Repeat(" ", 70000)
	bigV1 := []byte(`{"version":"seat-config/v1","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha"}` + pad)
	if _, err := DecodeSeatConfig(bigV1, 0); err != nil {
		t.Fatalf("expected uncapped standalone v1 >64KiB to succeed, got %v", err)
	}
	_, err = DecodeSeatConfig(bigV1, MaxRegistryManifestBytes)
	assertSeatErrCode(t, err, ErrCodeManifestTooLarge, 2)
	bigV2 := []byte(`{"version":"seat-config/v2","seat":"alpha","user":"hw-alpha","home":"/opt/curator/seats/alpha","proxy":{"listen_port":18080,"block_unknown":true}}` + pad)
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
			Command: []string{"/opt/curator/bin/curator", "status"},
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
		Command:  []string{"/opt/curator/bin/curator", "status"},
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
		prefix := "/opt/curator/r/"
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
		Home:    "/opt/curator/seats/lenchk",
		Proxy:   &SeatProxyConfig{ListenPort: 18200, BlockUnknown: boolPtr(true)},
	}
	// 1. Exact 99B/100B PASS and 101B FAIL for EVERY socket category (P1-4 / R1:20):
	//    (a) host.sock (supervisor socket)
	//    (b) runner.sock (via sanctuary_home)
	//    (c) unix_socket_endpoints[]
	//    (d) zero_secret.sign_socket
	//    (e) explicit proxy.vault_socket + implicit default vault_socket
	mkDirWithSuffixLen := func(targetLen int, suffix string) string {
		prefix := "/opt/curator/r/"
		need := targetLen - len(prefix) - len(suffix)
		if need <= 0 {
			t.Fatalf("bad targetLen %d for suffix %q", targetLen, suffix)
		}
		return prefix + strings.Repeat("d", need)
	}
	// (a) host.sock 99/100/101B
	for _, tc := range []struct {
		p      string
		expect bool
	}{{p99, true}, {p100, true}, {p101, false}} {
		c := base
		c.Runtime = &SeatRuntimeConfig{Socket: tc.p}
		_, err := resolveSeatPolicy(c, EffectiveDirs{}, nil)
		if tc.expect && err != nil {
			t.Fatalf("host.sock %dB should pass: %v", len(tc.p), err)
		}
		if !tc.expect {
			assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
		}
	}
	// (b) runner.sock (<sanctuary_home>/sessions/<exec>/runner.sock) 99/100/101B
	runnerSuffix := "/sessions/lenchk/runner.sock"
	for _, wantLen := range []int{99, 100, 101} {
		c := base
		sh := mkDirWithSuffixLen(wantLen, runnerSuffix)
		if gotLen := len(sh + runnerSuffix); gotLen != wantLen {
			t.Fatalf("runner.sock path len = %d want %d", gotLen, wantLen)
		}
		c.Runtime = &SeatRuntimeConfig{SanctuaryHome: sh}
		_, err := resolveSeatPolicy(c, EffectiveDirs{}, nil)
		if wantLen <= 100 && err != nil {
			t.Fatalf("runner.sock %dB should pass: %v", wantLen, err)
		}
		if wantLen > 100 {
			assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
		}
	}
	// (c) unix_socket_endpoints[] 99/100/101B
	for _, tc := range []struct {
		p      string
		expect bool
	}{{p99, true}, {p100, true}, {p101, false}} {
		c := base
		c.UnixSocketEndpoints = []UnixSocketEndpointSpec{{Name: "ep", Path: tc.p}}
		_, err := resolveSeatPolicy(c, EffectiveDirs{}, nil)
		if tc.expect && err != nil {
			t.Fatalf("endpoint %dB should pass: %v", len(tc.p), err)
		}
		if !tc.expect {
			assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
		}
	}
	// (d) sign.sock 99/100/101B
	for _, tc := range []struct {
		p      string
		expect bool
	}{{p99, true}, {p100, true}, {p101, false}} {
		c := base
		c.ZeroSecret = &SeatZeroSecretConfig{SignSocket: tc.p}
		_, err := resolveSeatPolicy(c, EffectiveDirs{}, nil)
		if tc.expect && err != nil {
			t.Fatalf("sign.sock %dB should pass: %v", len(tc.p), err)
		}
		if !tc.expect {
			assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
		}
	}
	// (e) explicit proxy.apis[].vault_socket 99/100/101B
	for _, tc := range []struct {
		p      string
		expect bool
	}{{p99, true}, {p100, true}, {p101, false}} {
		c := base
		pCopy := *base.Proxy
		pCopy.APIs = []SeatProxyAPIMountSpec{{Provider: "v", Mount: "/v", Upstream: "https://api.example.com", VaultRef: "vault:item/key", VaultSocket: tc.p}}
		c.Proxy = &pCopy
		_, err := resolveSeatPolicy(c, EffectiveDirs{}, nil)
		if tc.expect && err != nil {
			t.Fatalf("explicit vault_socket %dB should pass: %v", len(tc.p), err)
		}
		if !tc.expect {
			assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
		}
	}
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
	// 6. Complete 99B/100B PASS and 101B FAIL for (f) supervisor_socket and (g) implicit default vault_socket (P1-04).
	for _, tc := range []struct {
		p      string
		expect bool
	}{{p99, true}, {p100, true}, {p101, false}} {
		_, serr := SanctuaryStart(context.Background(), SanctuaryStartOptions{
			Seat:             "lenchk",
			User:             "hw-lenchk",
			SeatHome:         "/opt/curator/seats/lenchk",
			SanctuaryHome:    "/opt/curator/seats/lenchk/.sanctuary",
			Socket:           "/opt/curator/run/lenchk/sanctuary/host.sock",
			SupervisorSocket: tc.p,
			DryRun:           true,
		})
		if tc.expect && serr != nil {
			t.Fatalf("supervisor_socket %dB should pass: %v", len(tc.p), serr)
		}
		if !tc.expect {
			assertSeatErrCode(t, serr, ErrCodeUnixSocketPathTooLong, 2)
		}
	}
	vaultSuffix := "/.vaultward-pq/broker.sock"
	for _, wantLen := range []int{99, 100, 101} {
		cVault := base
		pCopy := *base.Proxy
		pCopy.APIs = []SeatProxyAPIMountSpec{{Provider: "v", Mount: "/v", Upstream: "https://api.example.com", VaultRef: "vault:item/key"}}
		cVault.Proxy = &pCopy
		opPrefix := "/Users/"
		need := wantLen - len(opPrefix) - len(vaultSuffix)
		opHome := opPrefix + strings.Repeat("o", need)
		if gotLen := len(opHome + vaultSuffix); gotLen != wantLen {
			t.Fatalf("implicit vault_socket len=%d want %d", gotLen, wantLen)
		}
		op := OperatorIdentity{HomeDir: opHome}
		_, err = resolveSeatPolicy(cVault, EffectiveDirs{}, &op)
		if wantLen <= 100 && err != nil {
			t.Fatalf("implicit vault_socket %dB should pass: %v", wantLen, err)
		}
		if wantLen > 100 {
			assertSeatErrCode(t, err, ErrCodeUnixSocketPathTooLong, 2)
		}
	}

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
		ProxyBinary: filepath.Join(env.dirs.SharedBinDir, "curator"),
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
		ProxyBinary: filepath.Join(env.dirs.SharedBinDir, "curator"),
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
		ProxyDir:   "/opt/curator/run/seata/proxy",
		Dirs:       []string{"/opt/curator/seats/seata", "/opt/curator/run/seata/sanctuary"},
		Endpoints:  []string{"/opt/curator/shared/ep-a.sock"},
		SharedBins: map[string]string{"toolx": strings.Repeat("a", 64)},
	}
	// Clean disjoint peer passes.
	clean := seatCollisionEntry{
		Seat:       "seatb",
		IsV2:       true,
		Port:       18301,
		ProxyDir:   "/opt/curator/run/seatb/proxy",
		Dirs:       []string{"/opt/curator/seats/seatb", "/opt/curator/run/seatb/sanctuary"},
		Endpoints:  []string{"/opt/curator/shared/ep-b.sock"},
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
		{"proxy_dir_vs_proxy_dir", func(b *seatCollisionEntry) { b.ProxyDir = "/opt/curator/run/SEATA/proxy" }, ErrCodeRuntimeDirCollision},
		{"dir_vs_dir", func(b *seatCollisionEntry) { b.Dirs = append(b.Dirs, "/opt/curator/run/seata/sanctuary/sub") }, ErrCodeUnixSocketOverlap},
		{"dir_vs_endpoint_parent", func(b *seatCollisionEntry) { b.Dirs = append(b.Dirs, "/opt/curator/shared") }, ErrCodeUnixSocketOverlap},
		{"endpoint_vs_endpoint", func(b *seatCollisionEntry) { b.Endpoints = []string{"/opt/curator/shared/EP-A.sock"} }, ErrCodeUnixSocketOverlap},
		{"proxy_dir_vs_dir", func(b *seatCollisionEntry) { b.ProxyDir = "/opt/curator/run/seata/sanctuary" }, ErrCodeRuntimeDirCollision},
		{"proxy_dir_vs_endpoint", func(b *seatCollisionEntry) { b.Endpoints = []string{"/opt/curator/run/seata/proxy/s.sock"} }, ErrCodeUnixSocketOverlap},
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
		UnixSocketDirs:      []string{"/opt/curator/seats/seata"},
		UnixSocketEndpoints: []string{"/opt/curator/ep/svc.sock"},
	}
	plan, err := fw.Plan(fwPol)
	if err != nil {
		t.Fatalf("fw.Plan failed: %v", err)
	}
	if err := fw.ValidateProfileForPolicy(fwPol, plan.Rules); err != nil {
		t.Fatalf("ValidateProfileForPolicy valid failed: %v", err)
	}
	tampered := plan.Rules + "\n(allow network-bind (local unix-socket (literal \"/opt/curator/ep/svc.sock\")))\n"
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

// TestGate2R1ProxyAndIdentityRemediations covers Gate-2 R1 P0-1..P0-5 and P1-2, P1-3, P1-5, P1-8.
func TestGate2R1ProxyAndIdentityRemediations(t *testing.T) {
	ctx := context.Background()

	// P0-1 & P0-2: Exercise REAL seatproxy.Broker.PublishSeatArtifacts (nested codex/auth.json) +
	// BuildSeatProxyEnvWithCapabilities + BuildCapabilitySeatEnv through SyncSeatProxyArtifacts,
	// VerifySeatProxyArtifacts, ResolveSeatEnvV2 (rebased CODEX_HOME, zero collision), and retirement!
	t.Run("p0_1_p0_2_real_broker_nested_artifacts_and_canonical_env", func(t *testing.T) {
		env := setupV2TestEnv(t, "realbrk")
		pol, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		if err != nil {
			t.Fatal(err)
		}
		var codexProf harnessregistry.SeatProxyProfile
		foundCodex := false
		for _, p := range harnessregistry.DefaultSeatProxyProfiles() {
			if p.Name == "codex" {
				codexProf = p
				foundCodex = true
				break
			}
		}
		if !foundCodex {
			t.Fatal("missing codex profile in harnessregistry")
		}
		bind := &seatproxy.SecretBinding{
			Profile:        codexProf,
			AccessMacro:    "HW_DUMMY_CODEX_ACCESS",
			RefreshMacro:   "HW_DUMMY_CODEX_REFRESH",
			AccountIDMacro: "HW_DUMMY_CODEX_ACCT",
			RealAccess:     "real-access-ram-only",
			RealRefresh:    "real-refresh-ram-only",
		}
		tokSrc, err := seatproxy.NewStaticTokenSource("svcapi", "real-svcapi-ram-only")
		if err != nil {
			t.Fatal(err)
		}
		capRule, err := seatproxy.NewBearerAPIRuleWithMount(
			"svcapi", "api.example.com", nil, []string{"GET", "POST"}, nil,
			"Authorization", "HW_DUMMY_SVCAPI_TOK", tokSrc,
			"/svcapi", "https://api.example.com", "SVCAPI_MACRO", "SVCAPI_URL",
		)
		if err != nil {
			t.Fatal(err)
		}
		capRules := []seatproxy.CredentialRule{capRule}
		broker, err := seatproxy.NewBroker(seatproxy.BrokerConfig{
			SeatID:              env.cfg.Seat,
			Bindings:            []*seatproxy.SecretBinding{bind},
			CapabilityRules:     capRules,
			BlockNonAllowlisted: true,
		})
		if err != nil {
			t.Fatalf("NewBroker failed: %v", err)
		}
		defer broker.Close()

		sourceEnvDir := filepath.Join(filepath.Dir(pol.Runtime.ProxyReadyFile), "env")
		perms := seatproxy.SeatArtifactPerms{GID: -1, DirMode: 0o755, FileMode: 0o644}
		profEnv, artifacts, err := broker.PublishSeatArtifacts(sourceEnvDir, env.opHome, perms)
		if err != nil {
			t.Fatalf("PublishSeatArtifacts failed: %v", err)
		}
		if _, hasNested := artifacts["codex/auth.json"]; !hasNested {
			t.Fatalf("expected nested codex/auth.json from real Broker, got %v", artifacts)
		}
		caPath := filepath.Join(sourceEnvDir, "ca-bundle.pem")
		listenAddr := fmt.Sprintf("127.0.0.1:%d", env.proxyPort)
		// Mirror cmd/curator-proxy/main.go:331 & 408 verbatim!
		capEnv := seatproxy.BuildCapabilitySeatEnv(listenAddr, capRules)
		for k, v := range seatproxy.BuildSeatProxyEnvWithCapabilities("mitm", listenAddr, caPath, bind, capRules) {
			profEnv["codex"][k] = v
		}

		// Sync & Verify nested artifacts into seat home.
		if err := os.MkdirAll(env.cfg.Home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, artifacts, artifacts["ca-bundle.pem"], false); err != nil {
			t.Fatalf("SyncSeatProxyArtifacts failed on nested codex/auth.json: %v", err)
		}
		if err := VerifySeatProxyArtifacts(env.cfg.Home, artifacts, artifacts["ca-bundle.pem"]); err != nil {
			t.Fatalf("VerifySeatProxyArtifacts failed on nested codex/auth.json: %v", err)
		}
		seatProxyDir := filepath.Join(env.cfg.Home, seatProxyArtifactsRelDir)
		if _, err := os.Stat(filepath.Join(seatProxyDir, "codex", "auth.json")); err != nil {
			t.Fatalf("expected synced nested codex/auth.json: %v", err)
		}

		// ResolveSeatEnvV2 MUST succeed with zero collision and rebase CODEX_HOME & GIT_SSL_CAINFO!
		resolved, err := ResolveSeatEnvV2(pol, seatProxyDir, capEnv, profEnv)
		if err != nil {
			t.Fatalf("ResolveSeatEnvV2 failed on real Broker output: %v", err)
		}
		wantCodexHome := filepath.Join(seatProxyDir, "codex")
		if resolved["CODEX_HOME"] != wantCodexHome {
			t.Fatalf("CODEX_HOME = %q want %q", resolved["CODEX_HOME"], wantCodexHome)
		}
		if resolved["SVCAPI_MACRO"] != "HW_DUMMY_SVCAPI_TOK" || resolved["SVCAPI_URL"] != "http://"+listenAddr+"/svcapi" {
			t.Fatalf("missing capability env in resolved map: %+v", resolved)
		}
		if resolved["GIT_SSL_CAINFO"] != filepath.Join(seatProxyDir, "ca-bundle.pem") {
			t.Fatalf("GIT_SSL_CAINFO = %q", resolved["GIT_SSL_CAINFO"])
		}

		// Disagreement between profileEnv and capEnv on a capability key MUST still fail closed!
		badProf := map[string]map[string]string{"codex": {"SVCAPI_MACRO": "TAMPERED"}}
		_, err = ResolveSeatEnvV2(pol, seatProxyDir, capEnv, badProf)
		assertSeatErrCode(t, err, ErrCodeEnvVarCollision, 2)

		// NEW-01 (P0): Harness runtime files created inside CODEX_HOME (.curator-proxy/codex/)
		// MUST survive SyncSeatProxyArtifacts updates AND VerifySeatProxyArtifacts AND retirement!
		harnessCfg := filepath.Join(seatProxyDir, "codex", "config.toml")
		harnessSessDir := filepath.Join(seatProxyDir, "codex", "sessions")
		harnessSess := filepath.Join(harnessSessDir, "session-1.jsonl")
		if err := os.MkdirAll(harnessSessDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(harnessCfg, []byte("model = \"gpt-6.3-astra\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(harnessSess, []byte("{\"msg\":\"keep\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, artifacts, artifacts["ca-bundle.pem"], false); err != nil {
			t.Fatalf("re-sync with harness state present failed: %v", err)
		}
		if err := VerifySeatProxyArtifacts(env.cfg.Home, artifacts, artifacts["ca-bundle.pem"]); err != nil {
			t.Fatalf("VerifySeatProxyArtifacts falsely rejected harness files under CODEX_HOME: %v", err)
		}
		if got, err := os.ReadFile(harnessCfg); err != nil || string(got) != "model = \"gpt-6.3-astra\"\n" {
			t.Fatalf("harness config.toml wiped or corrupted: err=%v got=%q", err, string(got))
		}
		if got, err := os.ReadFile(harnessSess); err != nil || string(got) != "{\"msg\":\"keep\"}\n" {
			t.Fatalf("harness session file wiped or corrupted: err=%v got=%q", err, string(got))
		}

		// Retiring codex/auth.json removes ONLY the managed auth.json while preserving harness config.toml & sessions/!
		onlyCA := map[string]string{"ca-bundle.pem": artifacts["ca-bundle.pem"]}
		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, onlyCA, onlyCA["ca-bundle.pem"], false); err != nil {
			t.Fatalf("retirement sync failed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(seatProxyDir, "codex", "auth.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected retired managed codex/auth.json removed, err=%v", err)
		}
		if _, err := os.Stat(harnessCfg); err != nil {
			t.Fatalf("expected harness config.toml preserved after auth.json retirement: %v", err)
		}
		if _, err := os.Stat(harnessSess); err != nil {
			t.Fatalf("expected harness session preserved after auth.json retirement: %v", err)
		}
	})

	// P0-3 & P0-4: Full 5-field OperatorIdentity reconciliation across apply/verify/remove + EffectiveDirs drift.
	t.Run("p0_3_p0_4_operator_identity_and_dirs_reconciliation", func(t *testing.T) {
		base := OperatorIdentity{Username: "op", UID: 777, GID: 20, HomeDir: "/Users/op", LaunchDomain: "gui/777"}
		if err := ReconcileOperatorIdentity(base, base); err != nil {
			t.Fatalf("identical identity should pass: %v", err)
		}
		for _, mut := range []OperatorIdentity{
			{Username: "op2", UID: 777, GID: 20, HomeDir: "/Users/op", LaunchDomain: "gui/777"},
			{Username: "op", UID: 778, GID: 20, HomeDir: "/Users/op", LaunchDomain: "gui/777"},
			{Username: "op", UID: 777, GID: 21, HomeDir: "/Users/op", LaunchDomain: "gui/777"},
			{Username: "op", UID: 777, GID: 20, HomeDir: "/Users/op2", LaunchDomain: "gui/777"},
			{Username: "op", UID: 777, GID: 20, HomeDir: "/Users/op", LaunchDomain: "gui/778"},
		} {
			assertSeatErrCode(t, ReconcileOperatorIdentity(base, mut), ErrCodeCustodyViolation, 2)
		}

		// Setup an applied seat, then test VerifySeat & RemoveSeatV2 disagreeing on OperatorIdentity or EffectiveDirs!
		env := setupV2TestEnv(t, "idrec")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("44444444444444444444444444444444")
		aOpts := env.applyOptions(&mockRunning)
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("apply setup failed: rep=%+v err=%v", rep, err)
		}

		// VerifySeat MUST NOT swallow custody_violation by falling back to .ops!
		otherSafety := *aOpts.Safety
		otherSafety.SudoUser = "intruderop"
		origLookup := otherSafety.LookupUser
		otherSafety.LookupUser = func(name string) UserAccount {
			if name == "intruderop" {
				return UserAccount{Exists: true, Username: "intruderop", UID: 888, GID: 20, HomeDir: "/tmp/intruder"}
			}
			return origLookup(name)
		}
		_, err := VerifySeat(ctx, VerifySeatOptions{
			Seat:           env.cfg.Seat,
			Dirs:           env.dirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			Safety:         &otherSafety,
		})
		assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)

		// VerifySeat MUST reject explicit drifted EffectiveDirs override!
		driftDirs := env.dirs
		driftDirs.SandboxDir = filepath.Join(env.root, "etc", "sandbox-drift")
		_, err = VerifySeat(ctx, VerifySeatOptions{
			Seat:           env.cfg.Seat,
			Dirs:           driftDirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			Safety:         aOpts.Safety,
		})
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)

		// RemoveSeatV2 MUST reject explicit drifted EffectiveDirs override AND OperatorIdentity drift!
		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           driftDirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			Safety:         aOpts.Safety,
		})
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			Safety:         &otherSafety,
		})
		assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)
	})

	// P0-5: Real defaultVerifyAccountAttrs positive + 4 negative checks (incl. Password: ******** vs *)
	// + ensureOwnedDirNoFollow symlink refusal!
	t.Run("p0_5_default_verify_account_attrs_and_dir_nofollow", func(t *testing.T) {
		cfg := SeatConfig{User: "hw-attr", Home: "/opt/curator/seats/attr", Group: DefaultIPCGroup}
		acct := UserAccount{Exists: true, Username: "hw-attr", UID: 64123, GID: 20, HomeDir: cfg.Home}
		mkRunner := func(shell, hidden, pass string, grpExit int) Runner {
			return nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
				if spec.Binary == "dscl" && len(spec.Args) >= 4 {
					switch spec.Args[3] {
					case "UserShell":
						return ExecResult{ExitCode: 0, Stdout: "UserShell: " + shell + "\n"}
					case "IsHidden":
						return ExecResult{ExitCode: 0, Stdout: "IsHidden: " + hidden + "\n"}
					case "Password":
						return ExecResult{ExitCode: 0, Stdout: "Password: " + pass + "\n"}
					}
				}
				if spec.Binary == "dseditgroup" {
					return ExecResult{ExitCode: grpExit}
				}
				return ExecResult{ExitCode: 1}
			})
		}
		if err := defaultVerifyAccountAttrs(ctx, mkRunner("/usr/bin/false", "1", "*", 0), time.Second, cfg, acct); err != nil {
			t.Fatalf("valid account attrs failed: %v", err)
		}
		assertSeatErrCode(t, defaultVerifyAccountAttrs(ctx, mkRunner("/bin/zsh", "1", "*", 0), time.Second, cfg, acct), ErrCodeCustodyViolation, 1)
		assertSeatErrCode(t, defaultVerifyAccountAttrs(ctx, mkRunner("/usr/bin/false", "0", "*", 0), time.Second, cfg, acct), ErrCodeCustodyViolation, 1)
		assertSeatErrCode(t, defaultVerifyAccountAttrs(ctx, mkRunner("/usr/bin/false", "1", "********", 0), time.Second, cfg, acct), ErrCodeCustodyViolation, 1)
		assertSeatErrCode(t, defaultVerifyAccountAttrs(ctx, mkRunner("/usr/bin/false", "1", "*", 1), time.Second, cfg, acct), ErrCodeCustodyViolation, 1)

		// ensureOwnedDirNoFollow rejects symlink at target path!
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real")
		linkDir := filepath.Join(tmp, "link")
		_ = os.MkdirAll(realDir, 0o700)
		_ = os.Symlink(realDir, linkDir)
		assertSeatErrCode(t, ensureOwnedDirNoFollow(linkDir, 0o700, 0, 0), ErrCodeCustodyViolation, 2)
	})
}

// TestGate2R1LifecycleAndPolicyRemediations covers Gate-2 R1 P1-2, P1-3, P1-5, P1-8, P1-9,
// P1-10, P1-12, P1-13, P1-14, and P2-2 (concurrent .registry.lock serialization).
func TestGate2R1LifecycleAndPolicyRemediations(t *testing.T) {
	ctx := context.Background()

	// P1-2: Mixed v1 manifest vs v2 manifest AND v1 manifest vs v2 pending claim in BOTH directions!
	t.Run("p1_2_mixed_v1_v2_manifest_and_claim_collisions", func(t *testing.T) {
		dirs := EffectiveDirs{RunDir: "/opt/curator/run"}
		v1Cfg := SeatConfig{
			Version: SeatConfigSchemaVersion,
			Seat:    "legv1",
			User:    "hw-legv1",
			Home:    "/opt/curator/seats/legv1",
			Runtime: &SeatRuntimeConfig{
				ProxyPort: 18600,
				Socket:    "/opt/curator/run/shared-sock/host.sock",
			},
		}
		v2Cfg := SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "modv2",
			User:    "hw-modv2",
			Home:    "/opt/curator/seats/modv2",
			Proxy:   &SeatProxyConfig{ListenPort: 18600, BlockUnknown: boolPtr(true)},
		}
		v1Pol, err := resolveSeatPolicy(v1Cfg, dirs, nil)
		if err != nil {
			t.Fatal(err)
		}
		v2Pol, err := resolveSeatPolicy(v2Cfg, dirs, nil)
		if err != nil {
			t.Fatal(err)
		}
		v1Entry := collisionEntryFromPolicy(v1Pol)
		v2Entry := collisionEntryFromPolicy(v2Pol)
		if v1Entry.IsV2 || !v2Entry.IsV2 {
			t.Fatalf("expected mixed v1/v2 flags, got v1=%t v2=%t", v1Entry.IsV2, v2Entry.IsV2)
		}
		assertSeatErrCode(t, compareSeatCollisionEntries(v1Entry, v2Entry), ErrCodeProxyPortCollision, 2)
		assertSeatErrCode(t, compareSeatCollisionEntries(v2Entry, v1Entry), ErrCodeProxyPortCollision, 2)

		// Now distinct port, colliding via v2 pending claim socket dir!
		v2Claim := PendingSeatClaim{
			SchemaVersion:    pendingClaimSchema,
			Seat:             "modv2",
			ListenPort:       18601,
			ReservedProxyDir: "/opt/curator/run/modv2/proxy",
			UnixSocketDirs:   []string{"/opt/curator/seats/modv2", "/opt/curator/run/shared-sock"},
		}
		claimEntry := collisionEntryFromClaim(v2Claim)
		if len(claimEntry.ClaimedSegs) == 0 {
			t.Fatal("expected collisionEntryFromClaim to derive ClaimedSegs")
		}
		assertSeatErrCode(t, compareSeatCollisionEntries(v1Entry, claimEntry), ErrCodeUnixSocketOverlap, 2)
		assertSeatErrCode(t, compareSeatCollisionEntries(claimEntry, v1Entry), ErrCodeUnixSocketOverlap, 2)
	})

	// P1-3: Non-canonical plan_file without runtime.command AND invalid JSON plan.json refused in zero-write preflight!
	t.Run("p1_3_canonical_valid_session_plan_preflight", func(t *testing.T) {
		env := setupV2TestEnv(t, "planpref")
		env.cfg.Runtime = &SeatRuntimeConfig{
			PlanFile: filepath.Join(env.cfg.Home, "noncanonical-plan.json"),
		}
		_, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		assertSeatErrCode(t, err, ErrCodeConflictingPlanConfig, 2)

		// Canonical path with invalid JSON -> ApplySeatV2 fails in zero-write preflight!
		env.cfg.Runtime = &SeatRuntimeConfig{}
		pol, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(pol.ResolvedPlanFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pol.ResolvedPlanFile, []byte("not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		env.writeConfig()
		mockRunning := false
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeMissingSessionPlan, 2)
		for _, d := range []string{env.dirs.LockDir, env.dirs.OpsDir, env.dirs.ClaimsDir, env.dirs.RegistryDir} {
			if _, serr := os.Lstat(d); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("invalid plan.json preflight must NOT create %s", d)
			}
		}
		// Non-object JSON array [] also rejected!
		_ = os.WriteFile(pol.ResolvedPlanFile, []byte("[]\n"), 0o600)
		_, err = ValidateExistingSessionPlan(pol.ResolvedPlanFile)
		assertSeatErrCode(t, err, ErrCodeMissingSessionPlan, 2)
	})

	// P1-5: RequestedHarnesses subset check + fresh convergence check on lock-held verify!
	t.Run("p1_5_requested_harnesses_and_final_verify_convergence", func(t *testing.T) {
		env := setupV2TestEnv(t, "harnsub")
		env.cfg.Harnesses = []string{"codex_cli", "claude_code"}
		env.writeConfig()
		pol, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		if err != nil {
			t.Fatal(err)
		}
		_, _, desiredPolicySHA, err := BuildDesiredProxyPolicy(pol.Config, env.opHome)
		if err != nil {
			t.Fatal(err)
		}
		env.convergeMockProxy("55555555555555555555555555555555")
		// Craft receipt with LoadedHarnesses missing "claude" while EffectiveConfigSHA256 matches!
		env.receipt.RequestedHarnesses = []string{"claude", "codex"}
		env.receipt.LoadedHarnesses = []string{"codex"}
		env.receipt.EffectiveConfigSHA256 = seatproxy.ComputeEffectiveConfigSHA256(
			env.cfg.Seat, env.receipt.ListenAddr, true, env.receipt.PassthroughPorts,
			env.receipt.RequestedHarnesses, env.receipt.LoadedHarnesses, desiredPolicySHA,
		)
		raw, _ := json.MarshalIndent(env.receipt, "", "  ")
		_ = os.WriteFile(pol.Runtime.ProxyReadyFile, raw, 0o644)
		_, _, err = ReadAndVerifyProxyConvergence(ctx, pol, env.opID, env.seatUID, desiredPolicySHA, nil)
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)

		// Lock-held verifySeatLocked MUST repeat fresh convergence check (failing if proxy rotated)!
		env2 := setupV2TestEnv(t, "verrot")
		env2.startEndpointSocket()
		env2.convergeMockProxy("66666666666666666666666666666666")
		pol2, _ := resolveSeatPolicy(env2.cfg, env2.dirs, &env2.opID)
		oldReceipt := env2.receipt
		// Simulate proxy rotating to a new InstanceID after receipt snapshot was passed into verifySeatLocked!
		env2.receipt.InstanceID = "77777777777777777777777777777777"
		mockRunning := true
		aOpts := env2.applyOptions(&mockRunning)
		vrep, verr := verifySeatLocked(ctx, pol2, env2.opID, UserAccount{Exists: true, Username: env2.cfg.User, UID: env2.seatUID, GID: env2.seatGID, HomeDir: env2.cfg.Home}, nil, VerifySeatOptions{
			Seat:               env2.cfg.Seat,
			Dirs:               env2.dirs,
			Runner:             aOpts.Runner,
			Safety:             aOpts.Safety,
			GetEUID:            aOpts.GetEUID,
			LookupUserByID:     aOpts.LookupUserByID,
			LookupGroups:       aOpts.LookupGroups,
			SandboxCheck:       aOpts.SandboxCheck,
			PeerIdentity:       aOpts.PeerIdentity,
			ListUIDPIDs:        aOpts.ListUIDPIDs,
			ProcessInfo:        aOpts.ProcessInfo,
			StatHome:           aOpts.StatHome,
			PathExists:         aOpts.PathExists,
			SkipNegativeProbes: true,
		}, nil, &oldReceipt)
		if verr == nil || vrep.OK {
			t.Fatalf("expected verifySeatLocked to catch rotated proxy instance via fresh convergence check, rep=%+v err=%v", vrep, verr)
		}
	})

	// P1-8: Repeated interrupted .inventory.pending reconciliation with changed desired content (A -> crash mid B -> C -> crash mid C -> D)!
	t.Run("p1_8_repeated_interrupted_inventory_pending", func(t *testing.T) {
		base := t.TempDir()
		skillRoot := filepath.Join(base, "skills")
		seatHome := filepath.Join(base, "home")
		_ = os.MkdirAll(skillRoot, 0o755)
		_ = os.MkdirAll(seatHome, 0o700)
		tmpl := filepath.Join(skillRoot, "AGENTS.md")
		_ = os.WriteFile(tmpl, []byte("Version={{VER}}\n"), 0o644)
		opID := OperatorIdentity{UID: os.Getuid(), Username: "tester", HomeDir: base}
		mkPlan := func(ver string) ToolingMaterializationPlan {
			cfg := SeatConfig{
				Version: SeatConfigSchemaVersionV2,
				Seat:    "invrep",
				User:    "hw-invrep",
				Home:    seatHome,
				Proxy:   &SeatProxyConfig{ListenPort: 18610, BlockUnknown: boolPtr(true)},
				Tooling: &SeatToolingConfig{
					SkillRoots:     []string{skillRoot},
					AgentsMDSource: tmpl,
					TemplateVars:   map[string]string{"VER": ver},
				},
			}
			p, err := PrepareToolingPlan(cfg, opID, 64999)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		// Materialize A cleanly.
		if _, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan("A"), false); err != nil {
			t.Fatal(err)
		}
		// Simulate crash mid-B: committed=A, pending=(prev=A, intended=B), on-disk=B; now apply desired C!
		pendingPath := filepath.Join(seatHome, managedInventoryRelDir, managedInventoryPendingFile)
		pend1, _ := json.Marshal(PendingInventory{
			SchemaVersion:  managedPendingSchema,
			PreviousHashes: map[string]string{"AGENTS.md": sha256OfBytes([]byte("Version=A\n"))},
			IntendedHashes: map[string]string{"AGENTS.md": sha256OfBytes([]byte("Version=B\n"))},
		})
		_ = os.WriteFile(pendingPath, pend1, 0o644)
		_ = os.WriteFile(filepath.Join(seatHome, "AGENTS.md"), []byte("Version=B\n"), 0o644)
		if _, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan("C"), false); err != nil {
			t.Fatalf("repeated interruption A->B->C failed: %v", err)
		}
		if got, _ := os.ReadFile(filepath.Join(seatHome, "AGENTS.md")); string(got) != "Version=C\n" {
			t.Fatalf("expected Version=C, got %q", string(got))
		}
	})

	// P1-9: Unified ResolvedEnv delivery via resolveV2EnvFromReadyFile (includes allowlist + endpoints + capability)!
	t.Run("p1_9_unified_v2_env_delivery", func(t *testing.T) {
		env := setupV2TestEnv(t, "unienv")
		env.convergeMockProxy("88888888888888888888888888888888")
		pol, err := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		if err != nil {
			t.Fatal(err)
		}
		got, err := resolveV2EnvFromReadyFile(pol, env.opID.UID, env.seatUID)
		if err != nil {
			t.Fatalf("resolveV2EnvFromReadyFile failed: %v", err)
		}
		if got["APP_REGION"] != "eu-central" || got["SVC_SOCK"] == "" || got["SVCAPI_MACRO"] != "HW_DUMMY_SVCAPI" {
			t.Fatalf("expected full unified env (allowlist + endpoint + capability), got %+v", got)
		}
	})

	// P1-10: DefaultEffectiveDirs derives identical ClaimsDir for non-default RegistryDir across ALL consumers!
	t.Run("p1_10_authoritative_claims_dir_defaulting", func(t *testing.T) {
		tmp := nativeTemp(t)
		customReg := filepath.Join(tmp, "custom-base", "seats")
		wantClaims := filepath.Join(tmp, "custom-base", "claims")
		eff := DefaultEffectiveDirs(EffectiveDirs{RegistryDir: customReg})
		if eff.ClaimsDir != wantClaims {
			t.Fatalf("DefaultEffectiveDirs.ClaimsDir = %q want %q", eff.ClaimsDir, wantClaims)
		}
		// Write a v2 pending claim at wantClaims; non-root v1 RegisterSeats with ONLY RegistryDir set
		// (omitting ClaimsDir!) MUST discover wantClaims and fail closed with v2_requires_root!
		if err := writePendingClaim(wantClaims, PendingSeatClaim{
			SchemaVersion:    pendingClaimSchema,
			Seat:             "claimdirchk",
			OperationID:      "op-cd-1",
			OperatorUID:      777,
			ListenPort:       18619,
			ReservedProxyDir: filepath.Join(tmp, "run", "claimdirchk", "proxy"),
		}, false); err != nil {
			t.Fatal(err)
		}
		sctx := SafetyContext{
			CurrentUser: "tester",
			LookupUser: func(name string) UserAccount {
				return UserAccount{Exists: true, Username: name, UID: 64221, GID: 20, HomeDir: filepath.Join(tmp, "seats", "claimdirchk")}
			},
		}
		batch, _ := RegisterSeats(RegisterOptions{
			Seat:        "claimdirchk",
			User:        "hw-claimdirchk",
			Home:        filepath.Join(tmp, "seats", "claimdirchk"),
			RegistryDir: customReg,
			// ClaimsDir deliberately omitted!
			Runtime: SeatRuntimeConfig{ProxyPort: 18619},
			Force:   true,
			GetEUID: func() int { return os.Getuid() },
			Safety:  &sctx,
		})
		if batch.OK || len(batch.Seats) != 1 || !strings.Contains(batch.Seats[0].Error, ErrCodeV2RequiresRoot) {
			t.Fatalf("expected RegisterSeats to derive identical ClaimsDir=%q from custom RegistryDir, got %+v", wantClaims, batch)
		}
	})

	// P1-12: Standalone SeatUp without VerifyLockedHook MUST NOT promote v2 Verified=true!
	t.Run("p1_12_standalone_up_no_v2_verified_promotion", func(t *testing.T) {
		env := setupV2TestEnv(t, "noverify")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("99999999999999999999999999999999")
		aOpts := env.applyOptions(&mockRunning)
		// Run Apply with --skip-verify first so seat is registered & materialized cleanly.
		aOpts.SkipVerify = true
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
		}
		// Now run standalone SeatUp (no VerifyLockedHook, no ActiveGenerationDigest) -> Verified MUST stay false!
		upRep, _ := SeatUp(ctx, SeatUpOptions{
			Seat:               env.cfg.Seat,
			RegistryDir:        env.dirs.RegistryDir,
			SandboxDir:         env.dirs.SandboxDir,
			LockDir:            env.dirs.LockDir,
			ClaimsDir:          env.dirs.ClaimsDir,
			SharedBinDir:       env.dirs.SharedBinDir,
			AllowedOperatorUID: env.opID.UID,
			Runner:             aOpts.Runner,
			Safety:             aOpts.Safety,
			GetEUID:            aOpts.GetEUID,
			LookupGroups:       aOpts.LookupGroups,
			SandboxCheck:       aOpts.SandboxCheck,
			PeerIdentity:       aOpts.PeerIdentity,
			ListUIDPIDs:        aOpts.ListUIDPIDs,
			ProcessInfo:        aOpts.ProcessInfo,
		})
		if !upRep.OK {
			t.Fatalf("standalone SeatUp failed: %+v", upRep)
		}
		ld, _ := openSeatLockDir(ctx, env.dirs.LockDir, false)
		st, err := readSeatLaunchState(ld, env.cfg.Seat)
		_ = ld.Close()
		if err != nil || st.Verified {
			t.Fatalf("standalone SeatUp MUST NOT promote v2 Verified=true, got st=%+v err=%v", st, err)
		}
	})

	// P1-13: v1 custom runtime.shared_bin_dir survives RegisterSeats readback!
	t.Run("p1_13_v1_custom_shared_bin_dir_preserved", func(t *testing.T) {
		tmp := nativeTemp(t)
		regDir := filepath.Join(tmp, "etc", "seats")
		cfgPath := filepath.Join(tmp, "v1-custom.json")
		customBin := "/opt/custom/bin"
		v1 := SeatConfig{
			Version: SeatConfigSchemaVersion,
			Seat:    "v1keep",
			User:    "hw-v1keep",
			Home:    filepath.Join(tmp, "seats", "v1keep"),
			Runtime: &SeatRuntimeConfig{
				ProxyPort:    18620,
				SharedBinDir: customBin,
			},
		}
		raw, _ := json.MarshalIndent(v1, "", "  ")
		_ = os.WriteFile(cfgPath, raw, 0o600)
		sctx := SafetyContext{
			CurrentUser: "tester",
			LookupUser: func(name string) UserAccount {
				return UserAccount{Exists: true, Username: name, UID: 64222, GID: 20, HomeDir: v1.Home}
			},
		}
		batch, err := RegisterSeats(RegisterOptions{
			ConfigPath:  cfgPath,
			RegistryDir: regDir,
			Force:       true,
			GetEUID:     func() int { return os.Getuid() },
			Safety:      &sctx,
		})
		if err != nil || !batch.OK {
			t.Fatalf("v1 RegisterSeats failed: batch=%+v err=%v", batch, err)
		}
		saved, err := LoadSeatConfig(filepath.Join(regDir, "v1keep.json"))
		if err != nil || saved.Runtime == nil || saved.Runtime.SharedBinDir != customBin {
			t.Fatalf("v1 custom shared_bin_dir overwritten: err=%v saved=%+v", err, saved.Runtime)
		}
	})

	// P1-14: Post-lock standalone --config SHA-256 preimage verification fails closed on tampering!
	t.Run("p1_14_post_lock_standalone_config_preimage_check", func(t *testing.T) {
		tmp := nativeTemp(t)
		cfgPath := filepath.Join(tmp, "standalone.json")
		if err := os.WriteFile(cfgPath, []byte(`{"version":"seat-config/v1","seat":"preimg"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		m := registeredManifest{path: cfgPath, sourceSHA256: sha256Hex("different-preimage")}
		if err := verifyStandaloneManifestPreimage(m, "up"); err == nil {
			t.Fatal("expected verifyStandaloneManifestPreimage to refuse modified standalone config on up")
		}
		if err := verifyStandaloneManifestPreimage(m, "down"); err == nil {
			t.Fatal("expected verifyStandaloneManifestPreimage to refuse modified standalone config on down")
		}
	})

	// P2-2: Concurrent .registry.lock goroutine mutual exclusion under -race!
	t.Run("p2_2_concurrent_registry_lock_serialization", func(t *testing.T) {
		regDir := filepath.Join(nativeTemp(t), "seats")
		sctx := SafetyContext{CurrentUser: "tester"}
		acc := newManifestAccess(os.Getuid(), &sctx)
		var inCrit atomic.Int32
		var overlap atomic.Int32
		var wg sync.WaitGroup
		const workers = 6
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				lk, err := lockRegistryDir(ctx, regDir, acc, true, os.Getuid(), 5*time.Second)
				if err != nil {
					t.Errorf("lockRegistryDir failed: %v", err)
					return
				}
				if inCrit.Add(1) > 1 {
					overlap.Add(1)
				}
				time.Sleep(5 * time.Millisecond)
				inCrit.Add(-1)
				lk.Close()
			}()
		}
		wg.Wait()
		if overlap.Load() != 0 {
			t.Fatalf("detected %d overlapping critical sections under .registry.lock", overlap.Load())
		}
	})
}

// TestGate2R2Remediations covers all Gate-2 R2 findings (P0-03..P0-06, NEW-01..06,
// P1-01..P1-04, P1-08, P1-09, P1-12, P1-15, P1-17, and P2-02 competing writers).
func TestGate2R2Remediations(t *testing.T) {
	ctx := context.Background()

	// P0-03: Direct-root VerifySeat & RemoveSeatV2 reconcile persisted OperatorIdentity
	// against live OS lookup (all 5 fields) and refuse drifted/unresolved identity!
	t.Run("p0_03_direct_root_persisted_os_reconcile", func(t *testing.T) {
		env := setupV2TestEnv(t, "p03dir")
		env.cfg.Proxy.OperatorUser = ""
		env.cfg.Proxy.OperatorHome = ""
		env.writeConfig()
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("a1111111111111111111111111111111")
		aOpts := env.applyOptions(&mockRunning)
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
		}
		// Direct root (no SUDO_USER/SUDO_UID, no proxy.operator_user), but live OS account GID drifted!
		driftedSafety := *aOpts.Safety
		driftedSafety.SudoUser = ""
		origLookup := driftedSafety.LookupUser
		driftedSafety.LookupUser = func(name string) UserAccount {
			u := origLookup(name)
			if name == env.opID.Username {
				u.GID = 999
			}
			return u
		}
		driftedByID := func(uid int) UserAccount {
			u := aOpts.LookupUserByID(uid)
			if uid == env.opID.UID {
				u.GID = 999
			}
			return u
		}
		_, err := VerifySeat(ctx, VerifySeatOptions{
			Seat:           env.cfg.Seat,
			Dirs:           env.dirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: driftedByID,
			Safety:         &driftedSafety,
		})
		assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)

		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: driftedByID,
			Safety:         &driftedSafety,
		})
		assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)
	})

	// P0-04: RemoveSeatV2 resolves persisted custom LockDir BEFORE locking!
	t.Run("p0_04_remove_prelock_persisted_lockdir", func(t *testing.T) {
		env := setupV2TestEnv(t, "p04lock")
		mockRunning := false
		// Stop in awaiting_dependency (publishes .ops with custom LockDir + claim).
		_, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)
		env.stopProxyListener()

		// Pass ONLY OpsDir (omitting LockDir/ClaimsDir/RegistryDir!) -> RemoveSeatV2 MUST
		// resolve persisted custom LockDir from .ops BEFORE locking and succeed cleanly!
		aOpts := env.applyOptions(&mockRunning)
		r, err := RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           EffectiveDirs{OpsDir: env.dirs.OpsDir},
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
		})
		if err != nil || !r.OK || r.Status != "removed" {
			t.Fatalf("RemoveSeatV2 with OpsDir-only pre-lock resolution failed: rep=%+v err=%v", r, err)
		}
	})

	// P0-05: Missing Attr: prefix rejected AND socket-group lookup failure fails closed!
	t.Run("p0_05_strict_attr_header_and_socket_group_fail_closed", func(t *testing.T) {
		cfg := SeatConfig{User: "hw-p05", Home: "/opt/curator/seats/p05", Group: DefaultIPCGroup}
		acct := UserAccount{Exists: true, Username: "hw-p05", UID: 64155, GID: 20, HomeDir: cfg.Home}
		bareRunner := nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
			if spec.Binary == "dscl" && len(spec.Args) >= 4 {
				switch spec.Args[3] {
				case "UserShell":
					return ExecResult{ExitCode: 0, Stdout: "/usr/bin/false\n"} // missing "UserShell:" header!
				case "IsHidden":
					return ExecResult{ExitCode: 0, Stdout: "IsHidden: 1\n"}
				case "Password":
					return ExecResult{ExitCode: 0, Stdout: "Password: *\n"}
				}
			}
			return ExecResult{ExitCode: 0}
		})
		assertSeatErrCode(t, defaultVerifyAccountAttrs(ctx, bareRunner, time.Second, cfg, acct), ErrCodeCustodyViolation, 1)

		// resolveSocketGroupGID fails closed when lookup fails!
		if _, err := resolveSocketGroupGID("curator-ipc", 20, func(string) (int, error) {
			return 0, errors.New("group not found")
		}); err == nil {
			t.Fatal("expected resolveSocketGroupGID to fail closed on missing group")
		}
	})

	// P0-06: Indeterminate probe error (context.DeadlineExceeded) refused by ProxyRemove!
	t.Run("p0_06_indeterminate_timeout_refused_by_proxy_remove", func(t *testing.T) {
		env := setupV2TestEnv(t, "p06tout")
		env.convergeMockProxy("b2222222222222222222222222222222")
		_, err := ProxyRemove(ctx, ProxyRemoveOptions{
			Seat:        env.cfg.Seat,
			OperationID: "op-timeout-1",
			Confirm:     true,
			Dirs:        env.dirs,
			GetEUID:     func() int { return env.opID.UID },
			LookupUserByID: func(uid int) UserAccount {
				return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
			},
			Runner: nativeRunner(func(context.Context, ExecSpec) ExecResult { return ExecResult{ExitCode: 0} }),
			HealthProbe: func(context.Context, uint16) (ProxyHealthProbe, error) {
				return ProxyHealthProbe{Reachable: false, ConfirmedUnreachable: false, OK: false}, context.DeadlineExceeded
			},
		})
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)
	})

	// P1-01: finalizeRetirementLocked retains .op.json if claim deletion fails!
	t.Run("p1_01_finalize_retirement_retains_ops_on_claim_failure", func(t *testing.T) {
		tmp := nativeTemp(t)
		dirs := EffectiveDirs{
			RegistryDir: filepath.Join(tmp, "seats"),
			ClaimsDir:   filepath.Join(tmp, "claims"),
			OpsDir:      filepath.Join(tmp, "ops"),
		}
		if err := writeOpRecord(dirs.OpsDir, SeatOperationRecord{
			SchemaVersion:     seatOpRecordSchema,
			OperationID:       "op-p101",
			Seat:              "p101",
			LastVerifiedPhase: "retiring",
		}, false); err != nil {
			t.Fatal(err)
		}
		// Place a non-empty directory at claimPath so os.Remove(claimPath) fails with ENOTEMPTY!
		badClaimDir := claimPath(dirs.ClaimsDir, "p101")
		if err := os.MkdirAll(filepath.Join(badClaimDir, "nested"), 0o755); err != nil {
			t.Fatal(err)
		}
		sctx := SafetyContext{CurrentUser: "tester"}
		err := finalizeRetirementLocked(ctx, "p101", dirs, newManifestAccess(os.Getuid(), &sctx))
		if err == nil {
			t.Fatal("expected finalizeRetirementLocked to fail when claim removal fails")
		}
		if _, ok, _ := readOpRecord(dirs.OpsDir, "p101"); !ok {
			t.Fatal("expected .op.json retained for recovery when claim removal fails")
		}
	})

	// P1-02: Identical ClaimedSegs between resolved manifest policy and pending claim!
	t.Run("p1_02_equal_policy_and_claim_exec_segments", func(t *testing.T) {
		cfg := SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "segchk",
			User:    "hw-segchk",
			Home:    "/opt/curator/seats/segchk",
			Proxy:   &SeatProxyConfig{ListenPort: 18650, BlockUnknown: boolPtr(true)},
			Runtime: &SeatRuntimeConfig{
				ProxyReadyFile: "/opt/curator/run/custom-proxy-seg/proxy-ready.json",
			},
		}
		pol, err := resolveSeatPolicy(cfg, EffectiveDirs{RunDir: "/opt/curator/run"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		polEntry := collisionEntryFromPolicy(pol)
		claimEntry := collisionEntryFromClaim(PendingSeatClaim{
			SchemaVersion:       pendingClaimSchema,
			Seat:                pol.Config.Seat,
			ListenPort:          pol.EffectiveProxyPort,
			ReservedProxyDir:    pol.ReservedProxyDir,
			UnixSocketDirs:      pol.SeatUnixSocketDirs,
			UnixSocketEndpoints: pol.ExternalUnixEndpoints,
			Execution:           pol.Runtime.Execution,
		})
		if !maps.Equal(polEntry.ClaimedSegs, claimEntry.ClaimedSegs) {
			t.Fatalf("manifest ClaimedSegs=%v != claim ClaimedSegs=%v", polEntry.ClaimedSegs, claimEntry.ClaimedSegs)
		}
	})

	// P1-03: Arbitrary object {"example":true} and trailing JSON rejected in ValidateExistingSessionPlan & readJSONFileNoFollow!
	t.Run("p1_03_plan_json_structure_and_eof", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "plan.json")
		_ = os.WriteFile(p, []byte(`{"example":true}`+"\n"), 0o600)
		_, err := ValidateExistingSessionPlan(p)
		assertSeatErrCode(t, err, ErrCodeMissingSessionPlan, 2)

		_ = os.WriteFile(p, []byte(`{"binary":"/usr/bin/true","cwd":"/tmp"}{"extra":1}`), 0o600)
		_, err = ValidateExistingSessionPlan(p)
		assertSeatErrCode(t, err, ErrCodeMissingSessionPlan, 2)

		// readJSONFileNoFollow also rejects trailing tokens!
		var inv ManagedInventory
		if _, err := readJSONFileNoFollow(p, 1<<20, &inv); err == nil {
			t.Fatal("expected readJSONFileNoFollow to reject trailing JSON")
		}

		// Valid structured generated plan passes!
		_ = os.WriteFile(p, []byte(`{"binary":"/usr/bin/true","cwd":"/tmp"}`+"\n"), 0o600)
		if sha, err := ValidateExistingSessionPlan(p); err != nil || !strings.HasPrefix(sha, "sha256:") {
			t.Fatalf("valid generated plan failed: sha=%q err=%v", sha, err)
		}
	})

	// P1-08: Second interruption after journal renewal + failed retirement inspection preserves .inventory.pending!
	t.Run("p1_08_second_interruption_and_failed_retirement_preserves_pending", func(t *testing.T) {
		base := t.TempDir()
		skillRoot := filepath.Join(base, "skills")
		seatHome := filepath.Join(base, "home")
		_ = os.MkdirAll(skillRoot, 0o755)
		_ = os.MkdirAll(seatHome, 0o700)
		tmpl := filepath.Join(skillRoot, "AGENTS.md")
		_ = os.WriteFile(tmpl, []byte("V={{VER}}\n"), 0o644)
		opID := OperatorIdentity{UID: os.Getuid(), Username: "tester", HomeDir: base}
		mkPlan := func(ver string, includeAgents bool) ToolingMaterializationPlan {
			src := ""
			if includeAgents {
				src = tmpl
			}
			cfg := SeatConfig{
				Version: SeatConfigSchemaVersionV2,
				Seat:    "inv2",
				User:    "hw-inv2",
				Home:    seatHome,
				Proxy:   &SeatProxyConfig{ListenPort: 18655, BlockUnknown: boolPtr(true)},
				Tooling: &SeatToolingConfig{
					SkillRoots:     []string{skillRoot},
					AgentsMDSource: src,
					TemplateVars:   map[string]string{"VER": ver},
				},
			}
			p, err := PrepareToolingPlan(cfg, opID, 64999)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		if _, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan("A", true), false); err != nil {
			t.Fatal(err)
		}
		pendingPath := filepath.Join(seatHome, managedInventoryRelDir, managedInventoryPendingFile)
		// Crash 1 mid-B -> journal renewed for C -> Crash 2 mid-C (on-disk C, committed still A!) -> apply D succeeds!
		pend2, _ := json.Marshal(PendingInventory{
			SchemaVersion:  managedPendingSchema,
			PreviousHashes: map[string]string{"AGENTS.md": sha256OfBytes([]byte("V=B\n"))},
			IntendedHashes: map[string]string{"AGENTS.md": sha256OfBytes([]byte("V=C\n"))},
		})
		_ = os.WriteFile(pendingPath, pend2, 0o644)
		_ = os.WriteFile(filepath.Join(seatHome, "AGENTS.md"), []byte("V=C\n"), 0o644)
		if _, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan("D", true), false); err != nil {
			t.Fatalf("second interruption A->B->C->D recovery failed: %v", err)
		}
		if got, _ := os.ReadFile(filepath.Join(seatHome, "AGENTS.md")); string(got) != "V=D\n" {
			t.Fatalf("expected V=D, got %q", string(got))
		}
		// Failed retirement inspection (symlink at retired managed path) aborts BEFORE
		// renewing journal or modifying committed inventory.json (retaining AGENTS.md!).
		agentsPath := filepath.Join(seatHome, "AGENTS.md")
		_ = os.Remove(agentsPath)
		_ = os.Symlink(filepath.Join(base, "elsewhere"), agentsPath)
		if _, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan("D", false), false); err == nil {
			t.Fatal("expected retirement inspection error on symlinked managed file")
		}
		var stillInv ManagedInventory
		if ok, ierr := readJSONFileNoFollow(filepath.Join(seatHome, managedInventoryRelDir, managedInventoryFile), 1<<20, &stillInv); ierr != nil || !ok || stillInv.Files["AGENTS.md"] == "" {
			t.Fatalf("expected committed inventory.json to retain AGENTS.md after failed inspection, ok=%t inv=%+v err=%v", ok, stillInv, ierr)
		}
	})

	// P1-09: Non-root invoking euid with omitted operator_user/operator_home resolves unified v2 env!
	t.Run("p1_09_public_admission_omitted_operator_fields", func(t *testing.T) {
		env := setupV2TestEnv(t, "p109op")
		env.cfg.Proxy.OperatorUser = ""
		env.cfg.Proxy.OperatorHome = ""
		env.writeConfig()
		env.convergeMockProxy("c3333333333333333333333333333333")
		pol, err := resolveSeatPolicy(env.cfg, env.dirs, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Invoke with allowedOperatorUID=-1 and non-root invoking euid == env.opID.UID (omitted operator fields!).
		got, err := resolveV2EnvFromReadyFileWithContext(pol, -1, env.opID.UID, env.seatUID)
		if err != nil {
			t.Fatalf("resolveV2EnvFromReadyFileWithContext failed with omitted operator fields: %v", err)
		}
		if got["APP_REGION"] != "eu-central" || got["SVCAPI_MACRO"] != "HW_DUMMY_SVCAPI" {
			t.Fatalf("unexpected resolved env: %+v", got)
		}
	})

	// P1-12: Existing-running upLocked preserves recorded digest and refuses promoting mismatched generation!
	t.Run("p1_12_existing_running_mismatched_gen_no_promote", func(t *testing.T) {
		env := setupV2TestEnv(t, "p112gen")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("d4444444444444444444444444444444")
		aOpts := env.applyOptions(&mockRunning)
		aOpts.SkipVerify = true
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
		}
		// Seat is now running with Verified=false and RecordedDigest=genA.
		// Call SeatUp with a DIFFERENT ActiveGenerationDigest ("other-gen") AND VerifyLockedHook ->
		// MUST NOT overwrite recorded digest before comparing, so Verified stays false!
		upRep, _ := SeatUp(ctx, SeatUpOptions{
			Seat:                   env.cfg.Seat,
			RegistryDir:            env.dirs.RegistryDir,
			SandboxDir:             env.dirs.SandboxDir,
			LockDir:                env.dirs.LockDir,
			ClaimsDir:              env.dirs.ClaimsDir,
			SharedBinDir:           env.dirs.SharedBinDir,
			AllowedOperatorUID:     env.opID.UID,
			ActiveGenerationDigest: "sha256:other-mismatched-generation",
			VerifyLockedHook:       func(context.Context) error { return nil },
			Runner:                 aOpts.Runner,
			Safety:                 aOpts.Safety,
			GetEUID:                aOpts.GetEUID,
			LookupGroups:           aOpts.LookupGroups,
			SandboxCheck:           aOpts.SandboxCheck,
			PeerIdentity:           aOpts.PeerIdentity,
			ListUIDPIDs:            aOpts.ListUIDPIDs,
			ProcessInfo:            aOpts.ProcessInfo,
		})
		if !upRep.OK {
			t.Fatalf("SeatUp existing-running failed: %+v", upRep)
		}
		ld, _ := openSeatLockDir(ctx, env.dirs.LockDir, false)
		st, err := readSeatLaunchState(ld, env.cfg.Seat)
		_ = ld.Close()
		if err != nil || st.Verified {
			t.Fatalf("mismatched existing-running generation MUST NOT promote Verified=true, got st=%+v err=%v", st, err)
		}
	})

	// P1-15 & NEW-06: Corrupt launch state fails closed; missing/divergent published manifest breaks unchanged!
	t.Run("p1_15_and_new_06_corrupt_state_and_registry_unchanged", func(t *testing.T) {
		env := setupV2TestEnv(t, "p115reg")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("e5555555555555555555555555555555")
		if rep, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning)); err != nil || !rep.OK {
			t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
		}
		// NEW-06: Delete published registry manifest -> next Apply MUST NOT take unchanged fast-path!
		regPath := filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json")
		if err := os.Remove(regPath); err != nil {
			t.Fatal(err)
		}
		repReReg, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !repReReg.OK || repReReg.Status != "applied" {
			t.Fatalf("expected missing registry manifest to break unchanged and re-register, got rep=%+v err=%v", repReReg, err)
		}
		// P1-15: Corrupt .state.json -> Apply MUST fail closed instead of skipping controlled shutdown!
		statePath := filepath.Join(env.dirs.LockDir, env.cfg.Seat+".state.json")
		if err := os.WriteFile(statePath, []byte("{corrupt-state"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning)); err == nil {
			t.Fatal("expected corrupt seatLaunchState to fail closed in ApplySeatV2")
		}
	})

	// NEW-02: GIT_SSL_CAINFO reserved in preflight + SanitizeEnvIdent parity for leading digits & trailing punctuation!
	t.Run("new_02_reserved_git_ssl_cainfo_and_provider_ident_parity", func(t *testing.T) {
		cfg := SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "envpar",
			User:    "hw-envpar",
			Home:    "/opt/curator/seats/envpar",
			Proxy:   &SeatProxyConfig{ListenPort: 18660, BlockUnknown: boolPtr(true)},
			Tooling: &SeatToolingConfig{EnvAllowlist: map[string]string{"GIT_SSL_CAINFO": "/tmp/evil.pem"}},
		}
		assertSeatErrCode(t, cfg.Validate(SafetyContext{}), ErrCodeReservedEnvForbidden, 2)

		for _, prov := range []string{"9api-", "foo-bar-", "007_svc"} {
			derived := DerivedAPIEnvKeys([]SeatProxyAPIMountSpec{{Provider: prov, Mount: "/m"}})
			pubEnv := seatproxy.BuildCapabilitySeatEnv("127.0.0.1:18660", []seatproxy.CredentialRule{{
				Provider:   prov,
				ModeAMount: "/m",
				Macro:      "HW_DUMMY_X",
			}})
			if len(derived) != 1 {
				t.Fatalf("provider %q derived=%v", prov, derived)
			}
			if _, ok := pubEnv[derived[0]]; !ok {
				t.Fatalf("preflight key %q disagrees with published capability env %v for provider %q", derived[0], pubEnv, prov)
			}
		}
	})

	// P2-02: Competing RegisterSeats writers racing on the same registry dir under -race!
	t.Run("p2_02_competing_register_writers_race", func(t *testing.T) {
		tmp := nativeTemp(t)
		regDir := filepath.Join(tmp, "etc", "seats")
		var wg sync.WaitGroup
		errCh := make(chan error, 4)
		for i := 0; i < 4; i++ {
			idx := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				seat := fmt.Sprintf("race%d", idx)
				home := filepath.Join(tmp, "seats", seat)
				sctx := SafetyContext{
					CurrentUser: "tester",
					LookupUser: func(name string) UserAccount {
						return UserAccount{Exists: true, Username: name, UID: 64300 + idx, GID: 20, HomeDir: home}
					},
				}
				batch, err := RegisterSeats(RegisterOptions{
					Seat:        seat,
					User:        "hw-" + seat,
					Home:        home,
					RegistryDir: regDir,
					Runtime:     SeatRuntimeConfig{ProxyPort: uint16(18700 + idx)},
					Force:       true,
					GetEUID:     func() int { return os.Getuid() },
					Safety:      &sctx,
				})
				if err != nil || !batch.OK {
					errCh <- fmt.Errorf("seat %s failed: batch=%+v err=%v", seat, batch, err)
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}
	})
}

// TestGate2R3Closure provides mechanical regression coverage for every Gate-2 R3
// finding (P0-03, P0-04, P0-06, P1-03, P1-08, P1-09, P1-15, R3-01, R3-02, R1:25/P2-02).
func TestGate2R3Closure(t *testing.T) {
	ctx := context.Background()

	// P0-03: Direct-root VerifySeat checks home-only proxy.operator_home against live OS HomeDir!
	t.Run("p0_03_verify_home_only_operator_mismatch", func(t *testing.T) {
		env := setupV2TestEnv(t, "p03home")
		env.cfg.Proxy.OperatorUser = ""
		env.cfg.Proxy.OperatorHome = ""
		env.writeConfig()
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("f1111111111111111111111111111111")
		aOpts := env.applyOptions(&mockRunning)
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
		}
		// Write a config declaring ONLY proxy.operator_home with a mismatching home and no SUDO env!
		badCfg := env.cfg
		pCopy := *env.cfg.Proxy
		pCopy.OperatorUser = ""
		pCopy.OperatorHome = filepath.Join(env.root, "wrong-op-home")
		badCfg.Proxy = &pCopy
		badPath := filepath.Join(env.root, "p03-bad-home.json")
		raw, _ := json.MarshalIndent(badCfg, "", "  ")
		_ = os.WriteFile(badPath, raw, 0o600)

		noSudoSafety := *aOpts.Safety
		noSudoSafety.SudoUser = ""
		_, err := VerifySeat(ctx, VerifySeatOptions{
			ConfigPath:     badPath,
			Dirs:           env.dirs,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			Safety:         &noSudoSafety,
		})
		assertSeatErrCode(t, err, ErrCodeCustodyViolation, 2)
	})

	// P0-04: Apply rejects TargetWorkspace/ResolvedPlanFile drift; Remove rejects claim/manifest proxy dir drift!
	t.Run("p0_04_full_destination_reconciliation_apply_and_remove", func(t *testing.T) {
		env := setupV2TestEnv(t, "p04dest")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("f2222222222222222222222222222222")
		aOpts := env.applyOptions(&mockRunning)
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
		}
		// Change runtime.workspace -> Apply MUST refuse inconsistent_runtime_override!
		env.cfg.Runtime.Workspace = filepath.Join(env.cfg.Home, "workspace-drifted")
		env.writeConfig()
		_, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)

		// Tamper claim reserved_proxy_dir to disagree with persisted opRec -> Remove MUST refuse!
		_ = writePendingClaim(env.dirs.ClaimsDir, PendingSeatClaim{
			SchemaVersion:    pendingClaimSchema,
			OperationID:      "op-drift",
			Seat:             env.cfg.Seat,
			OperatorUID:      env.opID.UID,
			ListenPort:       env.proxyPort,
			ReservedProxyDir: filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy-drifted"),
		}, false)
		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
		})
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
	})

	// P0-06: ProxyRemove retains proxy-ready.json across indeterminate/503 retries until confirmed ECONNREFUSED!
	t.Run("p0_06_proxy_remove_retains_port_across_retries", func(t *testing.T) {
		env := setupV2TestEnv(t, "p06retry")
		env.convergeMockProxy("f3333333333333333333333333333333")
		pol, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		readyPath := pol.Runtime.ProxyReadyFile

		baseOpts := ProxyRemoveOptions{
			Seat:        env.cfg.Seat,
			OperationID: "op-retry-1",
			Confirm:     true,
			Dirs:        env.dirs,
			GetEUID:     func() int { return env.opID.UID },
			LookupUserByID: func(uid int) UserAccount {
				return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
			},
			Runner: nativeRunner(func(context.Context, ExecSpec) ExecResult { return ExecResult{ExitCode: 0} }),
		}
		// Attempt 1: indeterminate timeout -> fails closed AND preserves proxy-ready.json!
		opts1 := baseOpts
		opts1.HealthProbe = func(context.Context, uint16) (ProxyHealthProbe, error) {
			return ProxyHealthProbe{Reachable: false, ConfirmedUnreachable: false}, context.DeadlineExceeded
		}
		_, err := ProxyRemove(ctx, opts1)
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)
		if _, serr := os.Stat(readyPath); serr != nil {
			t.Fatalf("proxy-ready.json must be retained across indeterminate retry: %v", serr)
		}
		// Attempt 2: retry still discovers port from proxy-ready.json and rejects HTTP 503!
		opts2 := baseOpts
		opts2.HealthProbe = func(context.Context, uint16) (ProxyHealthProbe, error) {
			return ProxyHealthProbe{Reachable: true, ConfirmedUnreachable: false, StatusCode: 503}, nil
		}
		_, err = ProxyRemove(ctx, opts2)
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)
		// Attempt 3: confirmed ECONNREFUSED succeeds, deletes proxy-ready.json, writes retired.json!
		env.stopProxyListener()
		rep, err := ProxyRemove(ctx, baseOpts)
		if err != nil || !rep.OK || rep.Status != "retired" {
			t.Fatalf("expected retry with confirmed ECONNREFUSED to succeed, rep=%+v err=%v", rep, err)
		}
		if _, serr := os.Lstat(readyPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected proxy-ready.json removed after confirmed retirement, err=%v", serr)
		}
	})

	// P1-03: Reject empty/relative command[0] in ValidateExistingSessionPlan!
	t.Run("p1_03_reject_unusable_plan_command", func(t *testing.T) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "plan.json")
		for _, bad := range []string{
			`{"execution":"x","workspace":"/tmp","command":[""]}`,
			`{"execution":"x","workspace":"/tmp","command":["relative-bin"]}`,
			`{"execution":"x","workspace":"relative","adapter":"a"}`,
		} {
			_ = os.WriteFile(p, []byte(bad+"\n"), 0o600)
			_, err := ValidateExistingSessionPlan(p)
			assertSeatErrCode(t, err, ErrCodeMissingSessionPlan, 2)
		}
		_ = os.WriteFile(p, []byte(`{"execution":"x","workspace":"/tmp","command":["/usr/bin/true"]}`+"\n"), 0o600)
		if _, err := ValidateExistingSessionPlan(p); err != nil {
			t.Fatalf("valid abs command plan failed: %v", err)
		}
	})

	// P1-08: Indeterminate inspection aborts BEFORE overwriting .inventory.pending; exact journal bytes preserved & subsequent run recovers!
	t.Run("p1_08_indeterminate_aborts_renewal_and_recovers", func(t *testing.T) {
		base := t.TempDir()
		skillRoot := filepath.Join(base, "skills")
		seatHome := filepath.Join(base, "home")
		_ = os.MkdirAll(skillRoot, 0o755)
		_ = os.MkdirAll(seatHome, 0o700)
		tmpl := filepath.Join(skillRoot, "AGENTS.md")
		_ = os.WriteFile(tmpl, []byte("V=1\n"), 0o644)
		opID := OperatorIdentity{UID: os.Getuid(), Username: "tester", HomeDir: base}
		mkPlan := func(include bool) ToolingMaterializationPlan {
			src := ""
			if include {
				src = tmpl
			}
			cfg := SeatConfig{
				Version: SeatConfigSchemaVersionV2,
				Seat:    "p108r",
				User:    "hw-p108r",
				Home:    seatHome,
				Proxy:   &SeatProxyConfig{ListenPort: 18670, BlockUnknown: boolPtr(true)},
				Tooling: &SeatToolingConfig{SkillRoots: []string{skillRoot}, AgentsMDSource: src},
			}
			p, err := PrepareToolingPlan(cfg, opID, 64999)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		invDir := filepath.Join(seatHome, managedInventoryRelDir)
		_ = os.MkdirAll(invDir, 0o755)
		pendingPath := filepath.Join(invDir, managedInventoryPendingFile)
		origHash := sha256OfBytes([]byte("pending-only-bytes\n"))
		origPendRaw, _ := json.MarshalIndent(PendingInventory{
			SchemaVersion:  managedPendingSchema,
			PreviousHashes: map[string]string{},
			IntendedHashes: map[string]string{"AGENTS.md": origHash},
		}, "", "  ")
		_ = os.WriteFile(pendingPath, origPendRaw, 0o644)

		// Put a symlink at AGENTS.md so Phase-2 inspection fails indeterminately BEFORE renewal!
		agentsPath := filepath.Join(seatHome, "AGENTS.md")
		_ = os.Symlink(filepath.Join(base, "nowhere"), agentsPath)
		if _, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan(false), false); err == nil {
			t.Fatal("expected Phase-2 inspection failure on symlink")
		}
		// Exact .inventory.pending bytes MUST be preserved untouched!
		afterRaw, err := os.ReadFile(pendingPath)
		if err != nil || string(afterRaw) != string(origPendRaw) {
			t.Fatalf("expected .inventory.pending untouched on indeterminate error; got=%q want=%q err=%v", string(afterRaw), string(origPendRaw), err)
		}
		// Repair symlink -> put exact pending-only file back -> subsequent ApplyToolingPlan retires & cleans pending!
		_ = os.Remove(agentsPath)
		_ = os.WriteFile(agentsPath, []byte("pending-only-bytes\n"), 0o644)
		res, err := ApplyToolingPlan(seatHome, 64999, 20, mkPlan(false), false)
		if err != nil || len(res.Removed) != 1 || res.Removed[0] != "AGENTS.md" {
			t.Fatalf("expected subsequent recovery to retire pending-only AGENTS.md, res=%+v err=%v", res, err)
		}
		if _, serr := os.Lstat(pendingPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected .inventory.pending cleared after recovery, err=%v", serr)
		}
	})

	// P1-09: Direct-root public admission (acquireSeatSandboxLaunchWithLock with euid=0, allowedOpUID=-1,
	// empty SUDO_*, omitted proxy.operator_user/home) resolves persisted operator UID from .ops
	// BEFORE the first proxyMetadata readiness check AND returns unified v2 ProxyEnv!
	t.Run("p1_09_direct_root_admission_resolves_ops_before_proxy", func(t *testing.T) {
		env := setupV2TestEnv(t, "p109adm")
		// Use the real current non-root OS account so ReconcilePersistedOperatorAgainstOS
		// succeeds against the real OS user database with zero mocked lookups!
		realAcct := defaultLookupUserByID(os.Getuid())
		if !realAcct.Exists || realAcct.UID < MinSeatUID {
			t.Skip("requires non-root OS user >= 500")
		}
		env.opID = OperatorIdentity{
			Username:     realAcct.Username,
			UID:          realAcct.UID,
			GID:          realAcct.GID,
			HomeDir:      filepath.Clean(realAcct.HomeDir),
			LaunchDomain: fmt.Sprintf("gui/%d", realAcct.UID),
		}
		// Override effectiveOwnerUID so proxy-ready.json reports realAcct.UID and registry/lock report root(0).
		origOwner := effectiveOwnerUID
		effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
			if strings.Contains(path, "/proxy/") {
				return uint32(realAcct.UID)
			}
			return 0
		}
		t.Cleanup(func() { effectiveOwnerUID = origOwner })

		env.cfg.Proxy.OperatorUser = ""
		env.cfg.Proxy.OperatorHome = ""
		env.cfg.Proxy.APIs = nil // no token_file dependency on realAcct.HomeDir
		env.writeConfig()
		env.convergeMockProxy("f4444444444444444444444444444444")

		pol, err := resolveSeatPolicy(env.cfg, env.dirs, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Persist .ops/<seat>.op.json, registered <seat>.json (0700/0600), and exact compiled .sb profile!
		if err := writeOpRecord(env.dirs.OpsDir, SeatOperationRecord{
			SchemaVersion:     seatOpRecordSchema,
			OperationID:       "op-adm-1",
			Seat:              env.cfg.Seat,
			Operator:          env.opID,
			Dirs:              env.dirs,
			LastVerifiedPhase: "active",
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.RegistryDir, 0o700); err != nil {
			t.Fatal(err)
		}
		manBytes, err := ValidateSerializedManifestSize(pol.Config)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json"), manBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		fw := seatfirewall.NewMacOSSeatbeltBackend()
		fwPol := seatfirewall.Policy{
			SeatName:            pol.Config.Seat,
			Execution:           pol.Runtime.Execution,
			SeatUID:             uint32(env.seatUID),
			OperatorUID:         0,
			ProxyPort:           pol.EffectiveProxyPort,
			ProxyLoopbackFamily: "ipv4",
			UnixSocketDirs:      pol.SeatUnixSocketDirs,
			UnixSocketEndpoints: pol.ExternalUnixEndpoints,
		}
		sbPlan, err := fw.Plan(fwPol)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.SandboxDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.dirs.SandboxDir, env.cfg.Seat+".sb"), []byte(sbPlan.Rules), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.LockDir, 0o700); err != nil {
			t.Fatal(err)
		}

		// Exercise the ACTUAL direct-root public admission entry point (euid=0, allowedOpUID=-1)!
		adm, err := acquireSeatSandboxLaunchWithLock(env.cfg.Seat, uint32(env.seatUID), env.dirs.SandboxDir, env.dirs.RegistryDir, 0, env.dirs.LockDir, nil)
		if err != nil {
			t.Fatalf("acquireSeatSandboxLaunchWithLock direct-root failed: %v", err)
		}
		defer adm.Close()
		joinedEnv := strings.Join(adm.ProxyEnv, "\n")
		if !strings.Contains(joinedEnv, "APP_REGION=eu-central") || !strings.Contains(joinedEnv, "SVC_SOCK=") {
			t.Fatalf("expected unified v2 ProxyEnv from public admission, got:\n%s", joinedEnv)
		}
	})

	// P1-15: Running launch state with missing registry manifest & incomplete .ops refuses blind replacement!
	t.Run("p1_15_missing_manifest_incomplete_ops_refuses_replacement", func(t *testing.T) {
		env := setupV2TestEnv(t, "p115ops")
		mockRunning := true
		env.userExist = true
		env.startEndpointSocket()
		env.convergeMockProxy("f5555555555555555555555555555555")
		// Seed running launch state (HostPID > 0) + valid home marker + incomplete .ops (empty SanctuaryRunDir) + NO registry manifest!
		_ = os.MkdirAll(env.cfg.Home, 0o700)
		_ = writeSeatMarkerFile(MarkerPath(env.cfg.Home), SeatMarker{
			Version: SeatMarkerSchemaVersion, User: env.cfg.User, Home: env.cfg.Home, Group: env.cfg.Group,
		})
		ld, err := openSeatLockDir(ctx, env.dirs.LockDir, true)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeSeatLaunchState(ld, seatLaunchState{
			Seat:                 env.cfg.Seat,
			UID:                  uint32(env.seatUID),
			HostPID:              env.hostPID,
			ActivationGeneration: "prior-gen",
			LaunchAttempted:      true,
			Verified:             false,
		})
		_ = ld.Close()
		// Run ApplySeatV2 with NO prior .ops (hasOpRec == false) and NO registry manifest while HostPID > 0!
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 1)
	})

	// R3-01: .proxy-artifacts.pending journal fails verify when present & retires interrupted copy on next sync while preserving harness state!
	t.Run("r3_01_proxy_artifacts_pending_journal_recovery", func(t *testing.T) {
		env := setupV2TestEnv(t, "r301art")
		env.convergeMockProxy("f6666666666666666666666666666666")
		pol, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		sourceEnvDir := filepath.Join(filepath.Dir(pol.Runtime.ProxyReadyFile), "env")
		_ = os.MkdirAll(env.cfg.Home, 0o700)

		// Initial clean sync of ca-bundle.pem + svcapi-macro.txt.
		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, env.receipt.Artifacts, env.receipt.CABundleSHA256, false); err != nil {
			t.Fatal(err)
		}
		// Harness creates config.toml in .curator-proxy/codex/.
		seatProxyDir := filepath.Join(env.cfg.Home, seatProxyArtifactsRelDir)
		_ = os.MkdirAll(filepath.Join(seatProxyDir, "codex"), 0o755)
		harnessCfg := filepath.Join(seatProxyDir, "codex", "config.toml")
		_ = os.WriteFile(harnessCfg, []byte("keep=1\n"), 0o600)

		// Simulate crash mid-copy: interrupted file "orphan-macro.txt" written on disk AND recorded in .proxy-artifacts.pending (NOT in proxy-artifacts.json)!
		orphanPath := filepath.Join(seatProxyDir, "orphan-macro.txt")
		_ = os.WriteFile(orphanPath, []byte("interrupted"), 0o644)
		artPendPath := filepath.Join(env.cfg.Home, managedInventoryRelDir, managedProxyPendingFile)
		pendRaw, _ := json.MarshalIndent(PendingInventory{
			SchemaVersion:  managedPendingSchema,
			PreviousHashes: env.receipt.Artifacts,
			IntendedHashes: map[string]string{
				"ca-bundle.pem":    env.receipt.CABundleSHA256,
				"orphan-macro.txt": "sha256:" + sha256OfBytes([]byte("interrupted")),
			},
		}, "", "  ")
		_ = os.WriteFile(artPendPath, pendRaw, 0o644)

		// VerifySeatProxyArtifacts MUST reject interrupted pending journal!
		assertSeatErrCode(t, VerifySeatProxyArtifacts(env.cfg.Home, env.receipt.Artifacts, env.receipt.CABundleSHA256), ErrCodeProxyNotConverged, 1)

		// Subsequent SyncSeatProxyArtifacts with smaller set {ca-bundle.pem} retires BOTH svcapi-macro.txt AND orphan-macro.txt,
		// removes .proxy-artifacts.pending, AND preserves harness codex/config.toml!
		onlyCA := map[string]string{"ca-bundle.pem": env.receipt.CABundleSHA256}
		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, onlyCA, env.receipt.CABundleSHA256, false); err != nil {
			t.Fatalf("recovery sync failed: %v", err)
		}
		if _, serr := os.Lstat(orphanPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected interrupted orphan-macro.txt retired, err=%v", serr)
		}
		if _, serr := os.Lstat(artPendPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected .proxy-artifacts.pending removed after recovery, err=%v", serr)
		}
		if _, serr := os.Stat(harnessCfg); serr != nil {
			t.Fatalf("expected harness config.toml preserved across recovery: %v", serr)
		}
		if err := VerifySeatProxyArtifacts(env.cfg.Home, onlyCA, env.receipt.CABundleSHA256); err != nil {
			t.Fatalf("VerifySeatProxyArtifacts after recovery failed: %v", err)
		}
	})

	// R3-02: finalizeRetirementLocked on absent RegistryDir does NOT create RegistryDir!
	t.Run("r3_02_empty_retirement_leaves_absent_registry_uncreated", func(t *testing.T) {
		tmp := nativeTemp(t)
		dirs := EffectiveDirs{
			RegistryDir: filepath.Join(tmp, "etc", "seats"),
			ClaimsDir:   filepath.Join(tmp, "etc", "claims"),
			OpsDir:      filepath.Join(tmp, "etc", ".ops"),
		}
		_ = writePendingClaim(dirs.ClaimsDir, PendingSeatClaim{SchemaVersion: pendingClaimSchema, OperationID: "op-r302", Seat: "r302", ListenPort: 18677, ReservedProxyDir: "/opt/curator/run/r302/proxy"}, false)
		_ = writeOpRecord(dirs.OpsDir, SeatOperationRecord{SchemaVersion: seatOpRecordSchema, OperationID: "op-r302", Seat: "r302", LastVerifiedPhase: "retiring"}, false)

		sctx := SafetyContext{CurrentUser: "tester"}
		if err := finalizeRetirementLocked(ctx, "r302", dirs, newManifestAccess(os.Getuid(), &sctx)); err != nil {
			t.Fatalf("finalizeRetirementLocked on absent registry failed: %v", err)
		}
		if _, serr := os.Lstat(dirs.RegistryDir); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("empty retirement must NOT create absent RegistryDir %s (err=%v)", dirs.RegistryDir, serr)
		}
	})

	// R1:25 & P2-02: Two competing ApplySeatV2 writers with conflicting shared_bins pins race under -race;
	// PublishClaimLocked runs BEFORE SyncBins so exactly ONE wins and the loser fails closed WITHOUT clobbering the binary!
	t.Run("r1_25_and_p2_02_competing_apply_shared_bin_conflict", func(t *testing.T) {
		envA := setupV2TestEnv(t, "compa")
		// Create two distinct versions of "sharedtool" in opHome/.local/bin/v1 and v2.
		binDirA := filepath.Join(envA.opHome, "binA")
		binDirB := filepath.Join(envA.opHome, "binB")
		_ = os.MkdirAll(binDirA, 0o755)
		_ = os.MkdirAll(binDirB, 0o755)
		bytesA := []byte("#!/bin/sh\necho version-A\n")
		bytesB := []byte("#!/bin/sh\necho version-B\n")
		shaA := sha256OfBytes(bytesA)
		shaB := sha256OfBytes(bytesB)
		_ = os.WriteFile(filepath.Join(binDirA, "sharedtool"), bytesA, 0o755)
		_ = os.WriteFile(filepath.Join(binDirB, "sharedtool"), bytesB, 0o755)

		envA.cfg.Tooling.SharedBins = []SharedBinSpec{{Name: "sharedtool", SHA256: shaA}}
		envA.writeConfig()

		// Seat B shares the EXACT same EffectiveDirs (RegistryDir, ClaimsDir, SharedBinDir, LockDir, OpsDir, RunDir)!
		cfgB := envA.cfg
		cfgB.Seat = "compb"
		cfgB.User = DefaultUserPrefix + "compb"
		cfgB.Home = filepath.Join(envA.root, "seats", "compb")
		pCopy := *envA.cfg.Proxy
		pCopy.ListenPort = envA.proxyPort + 1
		cfgB.Proxy = &pCopy
		epB := filepath.Join(envA.root, "ep", "svc-b.sock")
		cfgB.UnixSocketEndpoints = []UnixSocketEndpointSpec{{Name: "svc", Path: epB, EnvVar: "SVC_SOCK"}}
		tCopy := *envA.cfg.Tooling
		tCopy.SharedBins = []SharedBinSpec{{Name: "sharedtool", SHA256: shaB}}
		cfgB.Tooling = &tCopy
		cfgBPath := filepath.Join(envA.root, "compb-v2.json")
		rawB, _ := json.MarshalIndent(cfgB, "", "  ")
		_ = os.WriteFile(cfgBPath, rawB, 0o600)

		mockRunA, mockRunB := false, false
		optsA := envA.applyOptions(&mockRunA)
		optsA.OperatorLookPath = func(name string) string {
			if name == "sharedtool" {
				return filepath.Join(binDirA, "sharedtool")
			}
			return ""
		}
		optsB := envA.applyOptions(&mockRunB)
		optsB.ConfigPath = cfgBPath
		optsB.OperatorLookPath = func(name string) string {
			if name == "sharedtool" {
				return filepath.Join(binDirB, "sharedtool")
			}
			return ""
		}
		// Allow B's user lookup cleanly too.
		origSafetyB := *optsB.Safety
		origLookupB := origSafetyB.LookupUser
		origSafetyB.LookupUser = func(name string) UserAccount {
			if name == cfgB.User {
				return UserAccount{Exists: true, Username: cfgB.User, UID: 64101, GID: 20, HomeDir: cfgB.Home}
			}
			return origLookupB(name)
		}
		optsB.Safety = &origSafetyB
		optsB.StatHome = func(string) HomeMeta { return HomeMeta{Exists: true, IsDir: true, Mode: 0o700, UID: 64101} }
		envA.userExist = true

		// Pre-create valid markers for both seats so identity setup is clean for both concurrent goroutines.
		_ = os.MkdirAll(envA.cfg.Home, 0o700)
		_ = writeSeatMarkerFile(MarkerPath(envA.cfg.Home), SeatMarker{Version: SeatMarkerSchemaVersion, User: envA.cfg.User, Home: envA.cfg.Home, Group: envA.cfg.Group})
		_ = os.MkdirAll(cfgB.Home, 0o700)
		_ = writeSeatMarkerFile(MarkerPath(cfgB.Home), SeatMarker{Version: SeatMarkerSchemaVersion, User: cfgB.User, Home: cfgB.Home, Group: cfgB.Group})

		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _, errA = ApplySeatV2(ctx, optsA) }()
		go func() { defer wg.Done(); _, errB = ApplySeatV2(ctx, optsB) }()
		wg.Wait()

		isAwait := func(err error) bool {
			var we *WaitingError
			return errors.As(err, &we) && we.Code == ErrCodeAwaitingDependency
		}
		isConflict := func(err error) bool {
			var se *SeatError
			return errors.As(err, &se) && se.Code == ErrCodeSharedBinConflict
		}
		aWon := isAwait(errA) && isConflict(errB)
		bWon := isAwait(errB) && isConflict(errA)
		if !aWon && !bWon {
			t.Fatalf("expected exactly one competing Apply to win (awaiting_dependency) and one to fail (%s); errA=%v errB=%v", ErrCodeSharedBinConflict, errA, errB)
		}
		stagedBytes, rerr := os.ReadFile(filepath.Join(envA.dirs.SharedBinDir, "sharedtool"))
		if rerr != nil {
			t.Fatalf("expected winner binary staged: %v", rerr)
		}
		wantSHA := shaA
		if bWon {
			wantSHA = shaB
		}
		if gotSHA := sha256OfBytes(stagedBytes); gotSHA != wantSHA {
			t.Fatalf("staged sharedtool SHA=%s disagrees with winner SHA=%s (loser clobbered binary!)", gotSHA, wantSHA)
		}
	})
}

// TestGate2R4OptionAClosure provides dedicated positive + negative regression coverage
// for ALL 7 items in the DIR-158 Gate-2 R4 Option A closure scope:
// P0-04, P0-06, R4-01, R4-04, R4-05, R4-06 (R4-03 CLI exit parity lives in cmd/curator-seat/main_test.go).
func TestGate2R4OptionAClosure(t *testing.T) {
	ctx := context.Background()

	// P0-04: Persist and compare exact canonical filenames (ResolvedHostSocket, ResolvedProxyReadyFile)
	// plus full registered destinations (Home, Workspace, PlanFile, Socket, ProxyReadyFile) across Apply & Remove.
	t.Run("p0_04_exact_destination_filenames_and_remove_reconciliation", func(t *testing.T) {
		env := setupV2TestEnv(t, "p04r5")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("a1111111111111111111111111111111")
		aOpts := env.applyOptions(&mockRunning)
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("initial apply failed: rep=%+v err=%v", rep, err)
		}
		opRec, hasOp, err := readOpRecord(env.dirs.OpsDir, env.cfg.Seat)
		if err != nil || !hasOp || opRec.ResolvedHostSocket == "" || opRec.ResolvedProxyReadyFile == "" || opRec.ActiveListenPort != env.proxyPort {
			t.Fatalf("expected persisted exact filenames and active port in opRec: has=%t err=%v rec=%+v", hasOp, err, opRec)
		}

		// Apply negative 1: change ONLY socket filename inside same SanctuaryRunDir!
		origCfg := env.cfg
		origRT := *env.cfg.Runtime
		polOrig, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		rtSockDrift := origRT
		rtSockDrift.Socket = filepath.Join(filepath.Dir(polOrig.ResolvedHostSocket), "host-alt.sock")
		env.cfg.Runtime = &rtSockDrift
		env.writeConfig()
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)

		// Apply negative 2: change ONLY proxy_ready_file filename inside same ReservedProxyDir!
		rtReadyDrift := origRT
		rtReadyDrift.ProxyReadyFile = filepath.Join(filepath.Dir(polOrig.Runtime.ProxyReadyFile), "ready-alt.json")
		env.cfg.Runtime = &rtReadyDrift
		env.writeConfig()
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
		env.cfg = origCfg
		env.cfg.Runtime = &origRT

		// Remove negatives: drift registered manifest Home, Workspace, Socket filename, and ProxyReadyFile filename one by one!
		regPath := filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json")
		origRegRaw, rerr := os.ReadFile(regPath)
		if rerr != nil {
			t.Fatalf("read registered manifest: %v", rerr)
		}
		var baseMan SeatConfig
		if err := json.Unmarshal(origRegRaw, &baseMan); err != nil {
			t.Fatal(err)
		}
		mutations := []struct {
			name   string
			mutate func(*SeatConfig)
		}{
			{"home", func(c *SeatConfig) {
				c.Home = filepath.Join(env.root, "seats", "p04r5-drifted")
				c.Runtime.Workspace = ""
				c.Runtime.SanctuaryHome = ""
				c.Runtime.PlanFile = ""
			}},
			{"workspace", func(c *SeatConfig) { c.Runtime.Workspace = filepath.Join(c.Home, "ws-drifted") }},
			{"plan_file", func(c *SeatConfig) {
				c.Runtime.SanctuaryHome = filepath.Join(c.Home, ".sanctuary-alt")
				c.Runtime.PlanFile = ""
			}},
			{"socket_filename", func(c *SeatConfig) {
				c.Runtime.Socket = filepath.Join(filepath.Dir(opRec.ResolvedHostSocket), "drifted.sock")
			}},
			{"proxy_ready_filename", func(c *SeatConfig) {
				c.Runtime.ProxyReadyFile = filepath.Join(filepath.Dir(opRec.ResolvedProxyReadyFile), "drifted-ready.json")
			}},
		}
		for _, tc := range mutations {
			t.Run("remove_drift_"+tc.name, func(t *testing.T) {
				mutCfg := baseMan
				rtCopy := *baseMan.Runtime
				mutCfg.Runtime = &rtCopy
				tc.mutate(&mutCfg)
				raw, _ := json.MarshalIndent(mutCfg, "", "  ")
				if err := os.WriteFile(regPath, raw, 0o600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.WriteFile(regPath, origRegRaw, 0o600) })
				_, err := RemoveSeatV2(ctx, RemoveOptions{
					Seat:           env.cfg.Seat,
					Confirm:        true,
					Dirs:           env.dirs,
					Runner:         aOpts.Runner,
					Safety:         aOpts.Safety,
					GetEUID:        aOpts.GetEUID,
					LookupUserByID: aOpts.LookupUserByID,
				})
				assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
			})
		}
	})

	// P0-06: ProxyRemove NEVER publishes a new retired.json when listenPort == 0;
	// short-circuits ONLY on an already-verified prior retired.json for exact (opID, seat, opUID).
	t.Run("p0_06_proxy_remove_refuses_unresolved_port_unconditionally", func(t *testing.T) {
		env := setupV2TestEnv(t, "p06noport")
		proxyRunDir := filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy")
		if err := os.MkdirAll(proxyRunDir, 0o755); err != nil {
			t.Fatal(err)
		}
		retiredPath := filepath.Join(proxyRunDir, "retired.json")
		opts := ProxyRemoveOptions{
			Seat:        env.cfg.Seat,
			OperationID: "op-noport-1",
			Confirm:     true,
			Dirs:        env.dirs,
			GetEUID:     func() int { return env.opID.UID },
			LookupUserByID: func(uid int) UserAccount {
				return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
			},
			Runner: nativeRunner(func(context.Context, ExecSpec) ExecResult { return ExecResult{ExitCode: 0} }),
		}
		// Negative 1: no claim, no manifest, no proxy-ready.json, no prior retired.json -> MUST fail closed and NOT write retired.json!
		_, err := ProxyRemove(ctx, opts)
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)
		if _, serr := os.Lstat(retiredPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("retired.json MUST NOT be written when no bound port was resolved (err=%v)", serr)
		}

		// Positive: an already-verified prior retired.json for exact (opID, seat, opUID) with absent ready/plist short-circuits idempotently!
		prior := ProxyRetiredReceipt{
			SchemaVersion: proxyRetiredSchema,
			OperationID:   "op-noport-1",
			Seat:          env.cfg.Seat,
			OperatorUID:   env.opID.UID,
			RetiredAt:     "2026-01-01T00:00:00Z",
			PlistRemoved:  true,
		}
		priorRaw, _ := json.MarshalIndent(prior, "", "  ")
		if err := os.WriteFile(retiredPath, append(priorRaw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := ProxyRemove(ctx, opts)
		if err != nil || !rep.OK || rep.Status != "retired" {
			t.Fatalf("expected idempotent short-circuit on verified prior retired.json: rep=%+v err=%v", rep, err)
		}
		afterRaw, _ := os.ReadFile(retiredPath)
		if !strings.Contains(string(afterRaw), "2026-01-01T00:00:00Z") {
			t.Fatalf("expected prior retired.json left untouched on short-circuit, got:\n%s", string(afterRaw))
		}

		// Negative 2: mismatched operation_id without bound port STILL fails closed!
		optsMismatch := opts
		optsMismatch.OperationID = "op-noport-other"
		_, err = ProxyRemove(ctx, optsMismatch)
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)
	})

	// R4-01: SyncSeatProxyArtifacts retires ONLY pending-only files whose exact on-disk SHA-256
	// matches the pending intended hash, strictly preserving unmatched pre-existing files!
	t.Run("r4_01_pending_only_proxy_artifact_hash_reconciliation", func(t *testing.T) {
		env := setupV2TestEnv(t, "r401art")
		env.convergeMockProxy("a2222222222222222222222222222222")
		pol, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		sourceEnvDir := filepath.Join(filepath.Dir(pol.Runtime.ProxyReadyFile), "env")
		_ = os.MkdirAll(env.cfg.Home, 0o700)

		onlyCA := map[string]string{"ca-bundle.pem": env.receipt.CABundleSHA256}
		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, onlyCA, env.receipt.CABundleSHA256, false); err != nil {
			t.Fatal(err)
		}
		seatProxyDir := filepath.Join(env.cfg.Home, seatProxyArtifactsRelDir)
		unrelatedPath := filepath.Join(seatProxyDir, "user-unrelated.txt")
		matchedOrphanPath := filepath.Join(seatProxyDir, "interrupted-orphan.txt")
		if err := os.WriteFile(unrelatedPath, []byte("keep-unrelated-content"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(matchedOrphanPath, []byte("interrupted-copy-bytes"), 0o644); err != nil {
			t.Fatal(err)
		}
		artPendPath := filepath.Join(env.cfg.Home, managedInventoryRelDir, managedProxyPendingFile)
		pendRaw, _ := json.MarshalIndent(PendingInventory{
			SchemaVersion:  managedPendingSchema,
			PreviousHashes: onlyCA,
			IntendedHashes: map[string]string{
				"ca-bundle.pem":          env.receipt.CABundleSHA256,
				"user-unrelated.txt":     "sha256:" + sha256OfBytes([]byte("never-written-pending-bytes")),
				"interrupted-orphan.txt": "sha256:" + sha256OfBytes([]byte("interrupted-copy-bytes")),
			},
		}, "", "  ")
		if err := os.WriteFile(artPendPath, pendRaw, 0o644); err != nil {
			t.Fatal(err)
		}

		if err := SyncSeatProxyArtifacts(env.cfg.Home, sourceEnvDir, env.opID.UID, env.seatUID, env.seatGID, onlyCA, env.receipt.CABundleSHA256, false); err != nil {
			t.Fatalf("recovery sync failed: %v", err)
		}
		// Hash-matched pending-only file MUST be retired.
		if _, serr := os.Lstat(matchedOrphanPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected hash-matched pending orphan retired, err=%v", serr)
		}
		// Unmatched pre-existing file MUST be preserved untouched!
		got, rerr := os.ReadFile(unrelatedPath)
		if rerr != nil || string(got) != "keep-unrelated-content" {
			t.Fatalf("expected unmatched unrelated file preserved untouched, err=%v content=%q", rerr, string(got))
		}
		if err := VerifySeatProxyArtifacts(env.cfg.Home, onlyCA, env.receipt.CABundleSHA256); err != nil {
			t.Fatalf("VerifySeatProxyArtifacts failed after R4-01 recovery: %v", err)
		}
	})

	// R4-04: Conflicting shared_bins vs approved_platform_digests for same binary is rejected in pure preflight BEFORE locking/claims!
	t.Run("r4_04_preflight_rejects_shared_bin_vs_platform_digest_conflict", func(t *testing.T) {
		env := setupV2TestEnv(t, "r404bin")
		env.cfg.Tooling.SharedBins = []SharedBinSpec{{Name: "echo-worker", SHA256: strings.Repeat("a", 64)}}
		env.cfg.Tooling.ApprovedPlatformDigests = map[string]string{"echo-worker": strings.Repeat("b", 64)}
		env.writeConfig()
		mockRunning := false
		_, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeSharedBinConflict, 2)
		for _, dir := range []string{env.dirs.LockDir, env.dirs.OpsDir, env.dirs.ClaimsDir, env.dirs.RegistryDir} {
			if _, serr := os.Lstat(dir); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("pure preflight conflict MUST NOT create %s (err=%v)", dir, serr)
			}
		}
	})

	// R4-05: Port-migration intermediate state (active P1 -> pending P2 in awaiting_proxy) can be cleanly cancelled
	// via RemoveSeatV2 + ProxyRemove with confirmed ECONNREFUSED required on BOTH P1 and P2, while rejecting unrelated P3!
	t.Run("r4_05_port_migration_cancellation_and_dual_port_confirm", func(t *testing.T) {
		env := setupV2TestEnv(t, "r405mig")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("a3333333333333333333333333333333")
		aOpts := env.applyOptions(&mockRunning)
		if rep, err := ApplySeatV2(ctx, aOpts); err != nil || !rep.OK {
			t.Fatalf("initial apply on P1 failed: rep=%+v err=%v", rep, err)
		}
		p1 := env.proxyPort
		p2 := p1 + 1
		p3 := p1 + 2

		// Start port-changing Apply to P2 without converging P2 proxy -> stops in awaiting_proxy!
		env.cfg.Proxy.ListenPort = p2
		env.cfg.Runtime.ProxyPort = p2
		env.writeConfig()
		_, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		var we *WaitingError
		if !errors.As(err, &we) || we.Code != ErrCodeAwaitingProxy {
			t.Fatalf("expected awaiting_proxy on port migration to P2, got %v", err)
		}
		opRec, hasOp, _ := readOpRecord(env.dirs.OpsDir, env.cfg.Seat)
		if !hasOp || opRec.ActiveListenPort != p1 || opRec.ListenPort != p2 {
			t.Fatalf("expected opRec active=%d pending=%d, got %+v", p1, p2, opRec)
		}
		claim, hasClaim, _ := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
		if !hasClaim || claim.ListenPort != p2 || claim.ActiveListenPort != p1 {
			t.Fatalf("expected claim pending=%d active=%d, got %+v", p2, p1, claim)
		}

		// Phase A cancellation MUST accept legitimate P1/P2 port-migration state (NO inconsistent_runtime_override)
		// and stop cleanly in awaiting_proxy_retirement!
		remOpts := RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
			HealthProbe: func(_ context.Context, port uint16) (ProxyHealthProbe, error) {
				if port == p1 {
					return ProxyHealthProbe{Reachable: true, OK: true, StatusCode: 200}, nil
				}
				return ProxyHealthProbe{ConfirmedUnreachable: true}, nil
			},
		}
		remRep, rerr := RemoveSeatV2(ctx, remOpts)
		if !errors.As(rerr, &we) || we.Code != ErrCodeAwaitingProxyRetire {
			t.Fatalf("expected awaiting_proxy_retirement on port-migration cancel, got rep=%+v err=%v", remRep, rerr)
		}
		retOpID := we.OperationID

		// ProxyRemove MUST refuse if EITHER P1 OR P2 is still reachable!
		prBase := ProxyRemoveOptions{
			Seat:        env.cfg.Seat,
			OperationID: retOpID,
			Confirm:     true,
			Dirs:        env.dirs,
			GetEUID:     func() int { return env.opID.UID },
			LookupUserByID: func(uid int) UserAccount {
				return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
			},
			Runner: nativeRunner(func(context.Context, ExecSpec) ExecResult { return ExecResult{ExitCode: 0} }),
		}
		// Only P1 unreachable, P2 still reachable -> refuse!
		prP2Alive := prBase
		prP2Alive.HealthProbe = func(_ context.Context, port uint16) (ProxyHealthProbe, error) {
			if port == p2 {
				return ProxyHealthProbe{Reachable: true, StatusCode: 503}, nil
			}
			return ProxyHealthProbe{ConfirmedUnreachable: true}, nil
		}
		_, err = ProxyRemove(ctx, prP2Alive)
		assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)

		// Both P1 & P2 confirmed ECONNREFUSED -> ProxyRemove succeeds and writes retired.json!
		probed := map[uint16]bool{}
		prBothGone := prBase
		prBothGone.HealthProbe = func(_ context.Context, port uint16) (ProxyHealthProbe, error) {
			probed[port] = true
			return ProxyHealthProbe{ConfirmedUnreachable: true}, nil
		}
		prRep, err := ProxyRemove(ctx, prBothGone)
		if err != nil || !prRep.OK || prRep.Status != "retired" || !probed[p1] || !probed[p2] {
			t.Fatalf("expected ProxyRemove to probe BOTH P1=%d & P2=%d and succeed: probed=%v rep=%+v err=%v", p1, p2, probed, prRep, err)
		}

		// Phase B refuses if P2 is still reachable even with valid retired.json, then succeeds when BOTH P1 and P2 confirm ECONNREFUSED!
		remP2StillUp := remOpts
		remP2StillUp.HealthProbe = prP2Alive.HealthProbe
		_, rerr = RemoveSeatV2(ctx, remP2StillUp)
		if !errors.As(rerr, &we) || we.Code != ErrCodeAwaitingProxyRetire {
			t.Fatalf("expected Phase B to wait when P2 is not confirmed ECONNREFUSED, got %v", rerr)
		}

		// Tampered manifest with unrelated port P3 MUST STILL be rejected with inconsistent_runtime_override!
		regPath := filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json")
		origRegRaw, _ := os.ReadFile(regPath)
		var badMan SeatConfig
		_ = json.Unmarshal(origRegRaw, &badMan)
		badMan.Proxy.ListenPort = p3
		badMan.Runtime.ProxyPort = p3
		badRaw, _ := json.MarshalIndent(badMan, "", "  ")
		_ = os.WriteFile(regPath, badRaw, 0o600)
		_, rerr = RemoveSeatV2(ctx, remOpts)
		assertSeatErrCode(t, rerr, ErrCodeInconsistentOverride, 2)
		_ = os.WriteFile(regPath, origRegRaw, 0o600)

		// Restore good manifest and confirm BOTH P1 and P2 unreachable -> Phase B completes!
		phaseBProbed := map[uint16]bool{}
		remDone := remOpts
		remDone.HealthProbe = func(_ context.Context, port uint16) (ProxyHealthProbe, error) {
			phaseBProbed[port] = true
			return ProxyHealthProbe{ConfirmedUnreachable: true}, nil
		}
		finRep, rerr := RemoveSeatV2(ctx, remDone)
		if rerr != nil || !finRep.OK || finRep.Status != "removed" || !phaseBProbed[p1] || !phaseBProbed[p2] {
			t.Fatalf("expected Phase B to confirm BOTH P1=%d & P2=%d and complete removal: probed=%v rep=%+v err=%v", p1, p2, phaseBProbed, finRep, rerr)
		}
	})

	// R4-06: ApplySeatV2 --dry-run reports steps in actual claim-first execution order.
	t.Run("r4_06_dry_run_step_order_matches_claim_first_execution", func(t *testing.T) {
		env := setupV2TestEnv(t, "r406dry")
		mockRunning := false
		aOpts := env.applyOptions(&mockRunning)
		aOpts.DryRun = true
		rep, err := ApplySeatV2(ctx, aOpts)
		if err != nil || !rep.OK || rep.Status != "dry_run" {
			t.Fatalf("dry-run apply failed: rep=%+v err=%v", rep, err)
		}
		want := []string{
			"preflight",
			"publish_claim",
			"sync_bins",
			"reconcile_identity_v2",
			"verify_proxy_convergence",
			"materialize_tooling_and_plan",
			"register_and_up",
		}
		if len(rep.Steps) != len(want) {
			t.Fatalf("unexpected dry-run step count: got %d want %d (%+v)", len(rep.Steps), len(want), rep.Steps)
		}
		for i, w := range want {
			if rep.Steps[i].Name != w {
				t.Fatalf("dry-run step[%d]=%q want %q (all=%+v)", i, rep.Steps[i].Name, w, rep.Steps)
			}
		}
	})
}

// TestGate2R5MicroEdgeClosures adds dedicated positive + negative assertions for
// the 3 remaining R5 micro-edges: P0-04 claim-only ResolvedHostSocket persistence/reconciliation,
// P0-06 zero-port Phase B refusal retaining durable records, and R4-05 operator-side P3 refusal.
func TestGate2R5MicroEdgeClosures(t *testing.T) {
	ctx := context.Background()

	// P0-04: Persist canonical ResolvedHostSocket in BOTH Apply & Remove claim publication paths
	// and reconcile both filenames on claim-only Apply resume and claim-only Remove!
	t.Run("p0_04_claim_only_resolved_host_socket_and_drift", func(t *testing.T) {
		env := setupV2TestEnv(t, "p04clm")
		env.cfg.Runtime.Socket = filepath.Join(env.dirs.RunDir, env.cfg.Seat, "sanctuary", "custom-host.sock")
		env.cfg.Runtime.ProxyReadyFile = filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy", "custom-ready.json")
		env.writeConfig()

		mockRunning := false
		aOpts := env.applyOptions(&mockRunning)
		_, err := ApplySeatV2(ctx, aOpts)
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)

		polOrig, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
		wantSock := canonicalizeDarwinPrefix(filepath.Clean(polOrig.ResolvedHostSocket))
		wantReady := canonicalizeDarwinPrefix(filepath.Clean(polOrig.Runtime.ProxyReadyFile))
		claim, hasClaim, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
		if cerr != nil || !hasClaim || claim.ResolvedHostSocket != wantSock || claim.ResolvedProxyReadyFile != wantReady {
			t.Fatalf("expected claim to persist exact canonical filenames: has=%t err=%v gotSock=%q wantSock=%q gotReady=%q wantReady=%q",
				hasClaim, cerr, claim.ResolvedHostSocket, wantSock, claim.ResolvedProxyReadyFile, wantReady)
		}

		// Delete .ops record so ONLY the pending claim exists (claim-only resume / retirement)!
		if err := os.Remove(opRecordPath(env.dirs.OpsDir, env.cfg.Seat)); err != nil {
			t.Fatal(err)
		}

		// Claim-only Apply negative 1: drift host socket filename -> refused WITHOUT overwriting claim!
		origRT := *env.cfg.Runtime
		rtSockDrift := origRT
		rtSockDrift.Socket = filepath.Join(filepath.Dir(polOrig.ResolvedHostSocket), "other-host.sock")
		env.cfg.Runtime = &rtSockDrift
		env.writeConfig()
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
		if after, ok, _ := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat); !ok || after.ResolvedHostSocket != wantSock {
			t.Fatalf("expected claim ResolvedHostSocket preserved on drift refusal, got %+v", after)
		}

		// Claim-only Apply negative 2: drift proxy_ready_file filename -> refused WITHOUT overwriting claim!
		rtReadyDrift := origRT
		rtReadyDrift.ProxyReadyFile = filepath.Join(filepath.Dir(polOrig.Runtime.ProxyReadyFile), "other-ready.json")
		env.cfg.Runtime = &rtReadyDrift
		env.writeConfig()
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
		env.cfg.Runtime = &origRT
		env.writeConfig()

		// Claim-only Remove negative: registered manifest with drifted host socket filename disagrees with claim!
		if err := os.MkdirAll(env.dirs.RegistryDir, 0o700); err != nil {
			t.Fatal(err)
		}
		badMan := env.cfg
		badRT := origRT
		badRT.Socket = filepath.Join(filepath.Dir(polOrig.ResolvedHostSocket), "manifest-drift.sock")
		badMan.Runtime = &badRT
		badRaw, _ := json.MarshalIndent(badMan, "", "  ")
		regPath := filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json")
		if err := os.WriteFile(regPath, badRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
		})
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
		_ = os.Remove(regPath)

		// Retirement claim publication path MUST preserve exact ResolvedHostSocket & ResolvedProxyReadyFile!
		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
			HealthProbe: func(context.Context, uint16) (ProxyHealthProbe, error) {
				return ProxyHealthProbe{Reachable: true, StatusCode: 503}, nil
			},
		})
		assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)
		retClaim, ok, rerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
		if rerr != nil || !ok || !retClaim.PendingRetirement || retClaim.ResolvedHostSocket != wantSock || retClaim.ResolvedProxyReadyFile != wantReady {
			t.Fatalf("expected retirement claim to preserve exact filenames: ok=%t err=%v claim=%+v", ok, rerr, retClaim)
		}
	})

	// P0-06: Durable v2 retirement with zero resolved ports, absent manifest, and absent readiness file
	// MUST refuse finalization and retain both claim and .ops records!
	t.Run("p0_06_phase_b_zero_port_refusal_retains_records", func(t *testing.T) {
		env := setupV2TestEnv(t, "p06zerob")
		mockRunning := false
		aOpts := env.applyOptions(&mockRunning)

		if err := writeOpRecord(env.dirs.OpsDir, SeatOperationRecord{
			SchemaVersion:     seatOpRecordSchema,
			OperationID:       "retire-zeroport-1",
			Seat:              env.cfg.Seat,
			Operator:          env.opID,
			Dirs:              env.dirs,
			LastVerifiedPhase: "retiring",
			TargetUser:        env.cfg.User,
			TargetHome:        env.cfg.Home,
			ListenPort:        0,
			ActiveListenPort:  0,
			ReservedProxyDir:  filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy"),
			SanctuaryRunDir:   filepath.Join(env.dirs.RunDir, env.cfg.Seat, "sanctuary"),
			PendingRetirement: true,
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := writePendingClaim(env.dirs.ClaimsDir, PendingSeatClaim{
			SchemaVersion:     pendingClaimSchema,
			OperationID:       "retire-zeroport-1",
			Seat:              env.cfg.Seat,
			OperatorUID:       env.opID.UID,
			ListenPort:        0,
			ActiveListenPort:  0,
			ReservedProxyDir:  filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy"),
			PendingRetirement: true,
		}, false); err != nil {
			t.Fatal(err)
		}

		// Manifest and proxy-ready.json are BOTH absent; RemoveSeatV2 MUST still refuse zero-port finalization!
		_, err := RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
		})
		assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)

		// Durable claim and .ops records MUST be retained!
		if _, ok, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat); cerr != nil || !ok {
			t.Fatalf("expected pending claim retained on zero-port Phase B refusal: ok=%t err=%v", ok, cerr)
		}
		if _, ok, oerr := readOpRecord(env.dirs.OpsDir, env.cfg.Seat); oerr != nil || !ok {
			t.Fatalf("expected .ops record retained on zero-port Phase B refusal: ok=%t err=%v", ok, oerr)
		}
	})

	// R4-05: Operator ProxyRemove refuses a readable registered manifest declaring unrelated port P3
	// alongside a P1/P2 migration claim (does NOT probe P3 or write retired.json)!
	t.Run("r4_05_operator_proxy_remove_refuses_unrelated_manifest_port", func(t *testing.T) {
		env := setupV2TestEnv(t, "r405op3")
		p1 := env.proxyPort
		p2 := p1 + 1
		p3 := p1 + 2

		proxyDir := filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy")
		if err := os.MkdirAll(proxyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writePendingClaim(env.dirs.ClaimsDir, PendingSeatClaim{
			SchemaVersion:     pendingClaimSchema,
			OperationID:       "retire-p3-check",
			Seat:              env.cfg.Seat,
			OperatorUID:       env.opID.UID,
			ListenPort:        p2,
			ActiveListenPort:  p1,
			ReservedProxyDir:  proxyDir,
			PendingRetirement: true,
		}, false); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.RegistryDir, 0o755); err != nil {
			t.Fatal(err)
		}
		badMan := env.cfg
		pCopy := *env.cfg.Proxy
		pCopy.ListenPort = p3
		badMan.Proxy = &pCopy
		rtCopy := *env.cfg.Runtime
		rtCopy.ProxyPort = p3
		badMan.Runtime = &rtCopy
		badRaw, _ := json.MarshalIndent(badMan, "", "  ")
		if err := os.WriteFile(filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json"), badRaw, 0o644); err != nil {
			t.Fatal(err)
		}

		probed := false
		_, err := ProxyRemove(ctx, ProxyRemoveOptions{
			Seat:        env.cfg.Seat,
			OperationID: "retire-p3-check",
			Confirm:     true,
			Dirs:        env.dirs,
			GetEUID:     func() int { return env.opID.UID },
			LookupUserByID: func(uid int) UserAccount {
				return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
			},
			Runner: nativeRunner(func(context.Context, ExecSpec) ExecResult { return ExecResult{ExitCode: 0} }),
			HealthProbe: func(context.Context, uint16) (ProxyHealthProbe, error) {
				probed = true
				return ProxyHealthProbe{ConfirmedUnreachable: true}, nil
			},
		})
		assertSeatErrCode(t, err, ErrCodeInconsistentOverride, 2)
		if probed {
			t.Fatal("ProxyRemove MUST refuse manifest/claim port disagreement BEFORE probing")
		}
		if _, serr := os.Lstat(filepath.Join(proxyDir, "retired.json")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("ProxyRemove MUST NOT publish retired.json on manifest/claim port disagreement (err=%v)", serr)
		}
	})
}

// TestGate2R6WorkspaceCleanupSafety verifies R6-01: claim-only cancellation with a custom
// runtime.socket inside an existing workspace NEVER recursively deletes workspace files,
// removes ONLY an actual S_IFSOCK socket file, preserves non-socket files, and still cleans
// the dedicated <RunDir>/<seat>/sanctuary directory on default layouts.
func TestGate2R6WorkspaceCleanupSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("r6_01_claim_only_workspace_socket_preserves_unrelated_files", func(t *testing.T) {
		env := setupV2TestEnv(t, "r601ws")
		wsDir := filepath.Join(env.cfg.Home, "workspace")
		if err := os.MkdirAll(filepath.Join(wsDir, "subdir"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writeSeatMarkerFile(MarkerPath(env.cfg.Home), SeatMarker{
			Version:   SeatMarkerSchemaVersion,
			User:      env.cfg.User,
			Home:      env.cfg.Home,
			Group:     env.cfg.Group,
			CreatedAt: "2026-12-01T00:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
		keepFile := filepath.Join(wsDir, "notes.txt")
		keepNested := filepath.Join(wsDir, "subdir", "data.bin")
		if err := os.WriteFile(keepFile, []byte("keep-workspace-notes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keepNested, []byte("keep-nested-data\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		// Place a valid custom runtime.socket inside the existing workspace (<=100B).
		customSock := filepath.Join(wsDir, "custom.sock")
		if len(customSock) > MaxUnixSocketPathBytes {
			t.Fatalf("fixture socket path too long (%dB): %s", len(customSock), customSock)
		}
		env.cfg.Runtime.Workspace = wsDir
		env.cfg.Runtime.Socket = customSock
		env.writeConfig()

		mockRunning := false
		aOpts := env.applyOptions(&mockRunning)
		// Run Apply until awaiting_dependency so pending claim is published.
		_, err := ApplySeatV2(ctx, aOpts)
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)

		// Delete .ops to simulate interrupted Apply after claim publication before .ops write.
		if err := os.Remove(opRecordPath(env.dirs.OpsDir, env.cfg.Seat)); err != nil {
			t.Fatal(err)
		}
		// Create a real S_IFSOCK at customSock (closed immediately so listener isn't holding fd, leaving socket inode on disk).
		ln, lerr := net.Listen("unix", customSock)
		if lerr != nil {
			t.Fatalf("create unix socket fixture: %v", lerr)
		}
		// Close without unlink so the S_IFSOCK inode stays on disk for cleanup verification.
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		_ = ln.Close()
		if info, serr := os.Lstat(customSock); serr != nil || info.Mode()&os.ModeSocket == 0 {
			t.Fatalf("expected S_IFSOCK fixture at %s, info=%v err=%v", customSock, info, serr)
		}

		// Cancel unpublished claim with proxy listener confirmed unreachable.
		env.stopProxyListener()
		rep, rerr := RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
		})
		if rerr != nil || !rep.OK || rep.Status != "removed" {
			t.Fatalf("claim-only cancellation failed: rep=%+v err=%v", rep, rerr)
		}
		// Pre-existing workspace files MUST survive untouched!
		if got, err := os.ReadFile(keepFile); err != nil || string(got) != "keep-workspace-notes\n" {
			t.Fatalf("workspace file %s was damaged or deleted: err=%v got=%q", keepFile, err, string(got))
		}
		if got, err := os.ReadFile(keepNested); err != nil || string(got) != "keep-nested-data\n" {
			t.Fatalf("nested workspace file %s was damaged or deleted: err=%v got=%q", keepNested, err, string(got))
		}
		// The S_IFSOCK file itself MUST be removed and claim cleared!
		if _, serr := os.Lstat(customSock); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected custom S_IFSOCK %s removed, err=%v", customSock, serr)
		}
		if _, ok, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat); cerr != nil || ok {
			t.Fatalf("expected pending claim removed: ok=%t err=%v", ok, cerr)
		}
	})

	t.Run("r6_01_custom_non_socket_file_not_unlinked_and_dedicated_dir_cleaned", func(t *testing.T) {
		env := setupV2TestEnv(t, "r601reg")
		wsDir := filepath.Join(env.cfg.Home, "workspace")
		if err := os.MkdirAll(wsDir, 0o755); err != nil {
			t.Fatal(err)
		}
		nonSock := filepath.Join(wsDir, "not-a-socket.dat")
		if err := os.WriteFile(nonSock, []byte("regular-file-untouched\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writePendingClaim(env.dirs.ClaimsDir, PendingSeatClaim{
			SchemaVersion:      pendingClaimSchema,
			OperationID:        "op-r601-reg",
			Seat:               env.cfg.Seat,
			OperatorUID:        env.opID.UID,
			ListenPort:         env.proxyPort,
			ReservedProxyDir:   filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy"),
			ResolvedHostSocket: canonicalizeDarwinPrefix(nonSock),
		}, false); err != nil {
			t.Fatal(err)
		}
		env.stopProxyListener()
		mockRunning := false
		aOpts := env.applyOptions(&mockRunning)
		rep, err := RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
		})
		if err != nil || !rep.OK || rep.Status != "removed" {
			t.Fatalf("cancel with non-socket custom path failed: rep=%+v err=%v", rep, err)
		}
		if got, rerr := os.ReadFile(nonSock); rerr != nil || string(got) != "regular-file-untouched\n" {
			t.Fatalf("regular file at custom socket path MUST NOT be unlinked: err=%v got=%q", rerr, string(got))
		}

		// Claim-only cancellation (no .ops, no manifest -> unknown targetHome/targetWorkspace):
		// MUST NOT recursively delete <RunDir>/<seat>/sanctuary; preserves pre-existing files inside it!
		dedDir := filepath.Join(env.dirs.RunDir, env.cfg.Seat, "sanctuary")
		if err := os.MkdirAll(dedDir, 0o755); err != nil {
			t.Fatal(err)
		}
		stalePath := filepath.Join(dedDir, "stale.tmp")
		if err := os.WriteFile(stalePath, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := writePendingClaim(env.dirs.ClaimsDir, PendingSeatClaim{
			SchemaVersion:      pendingClaimSchema,
			OperationID:        "op-r601-claimonly-ded",
			Seat:               env.cfg.Seat,
			OperatorUID:        env.opID.UID,
			ListenPort:         env.proxyPort,
			ReservedProxyDir:   filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy"),
			ResolvedHostSocket: canonicalizeDarwinPrefix(filepath.Join(dedDir, "host.sock")),
		}, false); err != nil {
			t.Fatal(err)
		}
		rep, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
		})
		if err != nil || !rep.OK || rep.Status != "removed" {
			t.Fatalf("claim-only cancel on dedicated dir failed: rep=%+v err=%v", rep, err)
		}
		if got, rerr := os.ReadFile(stalePath); rerr != nil || string(got) != "stale" {
			t.Fatalf("claim-only cancel without verified non-overlapping home/workspace MUST NOT RemoveAll %s: err=%v got=%q", dedDir, rerr, string(got))
		}

		// Positive check: .ops-backed removal with verified non-overlapping TargetHome & TargetWorkspace
		// DOES recursively clean dedicated <RunDir>/<seat>/sanctuary per SPEC-029:144!
		if err := writeOpRecord(env.dirs.OpsDir, SeatOperationRecord{
			SchemaVersion:          seatOpRecordSchema,
			OperationID:            "op-r601-ded",
			Seat:                   env.cfg.Seat,
			Operator:               env.opID,
			Dirs:                   env.dirs,
			LastVerifiedPhase:      "claim_published",
			TargetUser:             env.cfg.User,
			TargetHome:             env.cfg.Home,
			TargetWorkspace:        wsDir,
			ListenPort:             env.proxyPort,
			ReservedProxyDir:       filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy"),
			ResolvedProxyReadyFile: filepath.Join(env.dirs.RunDir, env.cfg.Seat, "proxy", "proxy-ready.json"),
			SanctuaryRunDir:        dedDir,
			ResolvedHostSocket:     filepath.Join(dedDir, "host.sock"),
		}, false); err != nil {
			t.Fatal(err)
		}
		rep, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         aOpts.Runner,
			Safety:         aOpts.Safety,
			GetEUID:        aOpts.GetEUID,
			LookupUserByID: aOpts.LookupUserByID,
			LookupGroups:   aOpts.LookupGroups,
			SandboxCheck:   aOpts.SandboxCheck,
			ListUIDPIDs:    aOpts.ListUIDPIDs,
		})
		if err != nil || !rep.OK || rep.Status != "removed" {
			t.Fatalf("dedicated dir cleanup with verified .ops failed: rep=%+v err=%v", rep, err)
		}
		if _, serr := os.Lstat(dedDir); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected dedicated sanctuary dir %s removed, err=%v", dedDir, serr)
		}

		// Preflight negative: seat home overlapping dedicated <RunDir>/<seat>/sanctuary is rejected fail-closed!
		overlapCfg := env.cfg
		overlapCfg.Home = filepath.Join(dedDir, "nested-home")
		overlapRT := *env.cfg.Runtime
		overlapRT.Workspace = ""
		overlapRT.SanctuaryHome = ""
		overlapRT.PlanFile = ""
		overlapCfg.Runtime = &overlapRT
		_, perr := resolveSeatPolicy(overlapCfg, env.dirs, &env.opID)
		assertSeatErrCode(t, perr, ErrCodeRuntimeDirCollision, 2)
	})
}
