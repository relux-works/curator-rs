package seatprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"github.com/relux-works/curator-rs/internal/seatproxy"
)

func boolPtrDir213(b bool) *bool { return &b }

func TestGate2Dir213_P0_1_UnsafeLegacyRootsAndPreexistingDirRefused(t *testing.T) {
	for _, bad := range []string{
		"/opt/haligward",
		"/opt/haligward/seats",
		"/opt/haligward/bin",
		"/opt/haligward/run",
		"/opt/haligward/etc",
		"/opt/haligward/voxloom",
		"/OPT/HALIGWARD/SEATS",
		"/opt/curator/etc",
		"/opt/curator/voxloom",
		"/opt/haligward/run/other",
	} {
		if err := ValidateSeatHome(bad, "/Users/op"); err == nil {
			t.Fatalf("ValidateSeatHome(%q) unexpectedly succeeded", bad)
		}
	}

	// Pre-existing directory without marker MUST fail closed even when OS user does not exist yet!
	dir := filepath.Join(t.TempDir(), "unowned-home")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "important.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &nativeFuncRunner{}
	_, err := Provision(context.Background(), ProvisionOptions{
		Config: SeatConfig{
			Version: SeatConfigSchemaVersion,
			User:    "hw-newseat",
			Home:    dir,
			Group:   "curator-ipc",
		},
		Apply:   true,
		Runner:  runner,
		GetEUID: func() int { return 0 },
		Safety: &SafetyContext{
			CurrentUser:  "root",
			SudoUser:     "op",
			OperatorHome: "/Users/op",
			LookupUser:   func(name string) UserAccount { return UserAccount{Exists: false, Username: name} },
		},
	})
	if err == nil || !strings.Contains(err.Error(), "lacking valid seat marker") {
		t.Fatalf("expected refusal adopting pre-existing unowned dir, got %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("refused Provision must execute 0 commands, got %d", len(runner.calls))
	}
}

type nativeFuncRunner struct {
	calls []ExecSpec
	fn    func(ExecSpec) ExecResult
}

func (r *nativeFuncRunner) Run(_ context.Context, spec ExecSpec) ExecResult {
	r.calls = append(r.calls, spec)
	if r.fn != nil {
		return r.fn(spec)
	}
	return ExecResult{ExitCode: 0}
}

func TestGate2Dir213_P0_2_ZeroWritePreflightAndCrossRootRegistryScan(t *testing.T) {
	// 1. Seat alpha targeting foreign legacy runtime socket /opt/haligward/run/beta/sanctuary/host.sock
	//    MUST fail closed in pure zero-write preflight before any MkdirAll/Chmod/Chown!
	root := t.TempDir()
	pol := ResolvedSeatPolicy{
		Config: SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "alpha",
			User:    "hw-alpha",
			Home:    "/opt/curator/seats/alpha",
		},
		Runtime: SeatRuntimeConfig{
			Execution:      "alpha-lead",
			Workspace:      "/opt/curator/seats/alpha/ws",
			Socket:         "/opt/haligward/run/beta/sanctuary/host.sock",
			ProxyReadyFile: "/opt/curator/run/alpha/proxy/proxy-ready.json",
		},
		ResolvedHostSocket:    "/opt/haligward/run/beta/sanctuary/host.sock",
		ResolvedSanctuaryHome: "/opt/curator/seats/alpha/.curator/host",
		Dirs: EffectiveDirs{
			RegistryDir:  filepath.Join(root, "etc/seats"),
			SandboxDir:   filepath.Join(root, "etc/sandbox"),
			SharedBinDir: filepath.Join(root, "bin"),
			RunDir:       filepath.Join(root, "run"),
			LockDir:      filepath.Join(root, "etc/.locks"),
			OpsDir:       filepath.Join(root, "etc/.ops"),
			ClaimsDir:    filepath.Join(root, "etc/claims"),
		},
	}
	err := validateAllRootDestinations(pol, OperatorIdentity{UID: 501, HomeDir: "/Users/op"}, []string{root, "/opt/curator", "/opt/haligward"})
	if err == nil || !strings.Contains(err.Error(), "belongs to another seat") {
		t.Fatalf("expected zero-write preflight ownership refusal for foreign legacy run dir, got %v", err)
	}

	// 2. Cross-root registry scan: seat beta registered ONLY in sibling legacy registry
	//    MUST block seat alpha claiming the same listen port!
	curEtc := filepath.Join(root, "curator-etc")
	legEtc := filepath.Join(root, "haligward-etc")
	curReg := filepath.Join(curEtc, "seats")
	curClaims := filepath.Join(curEtc, "claims")
	legReg := filepath.Join(legEtc, "seats")
	legClaims := filepath.Join(legEtc, "claims")
	for _, d := range []string{curReg, curClaims, legReg, legClaims} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	origPairs := siblingRegistryRootPairs
	siblingRegistryRootPairs = [][2]siblingRootBinding{
		{
			{RegistryDir: curReg, ClaimsDir: curClaims},
			{RegistryDir: legReg, ClaimsDir: legClaims},
		},
	}
	t.Cleanup(func() { siblingRegistryRootPairs = origPairs })

	betaCfg := SeatConfig{
		Version: SeatConfigSchemaVersion,
		Seat:    "beta",
		User:    "hw-beta",
		Home:    filepath.Join(root, "seats", "beta"),
		Runtime: &SeatRuntimeConfig{
			Execution:      "beta-lead",
			ProxyPort:      42199,
			ProxyReadyFile: filepath.Join(root, "run", "beta", "proxy-ready.json"),
			Socket:         filepath.Join(root, "run", "beta-lead", "host.sock"),
		},
	}
	betaRaw, _ := json.Marshal(betaCfg)
	if err := os.WriteFile(filepath.Join(legReg, "beta.json"), betaRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	dirs := DefaultEffectiveDirs(EffectiveDirs{
		RegistryDir: curReg,
		ClaimsDir:   curClaims,
		RunDir:      filepath.Join(root, "run"),
	})
	alphaPol := ResolvedSeatPolicy{
		Config: SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "alpha",
			User:    "hw-alpha",
			Home:    filepath.Join(root, "seats", "alpha"),
			Proxy:   &SeatProxyConfig{ListenPort: 42199, BlockUnknown: boolPtrDir213(true)},
		},
		EffectiveProxyPort: 42199,
		ReservedProxyDir:   filepath.Join(root, "run", "alpha", "proxy"),
		Runtime: SeatRuntimeConfig{
			Execution:      "alpha-lead",
			ProxyPort:      42199,
			ProxyReadyFile: filepath.Join(root, "run", "alpha", "proxy", "proxy-ready.json"),
			Socket:         filepath.Join(root, "run", "alpha", "sanctuary", "host.sock"),
		},
	}
	a := newManifestAccess(os.Geteuid(), nil)
	if err := checkPolicyCrossSeatCollisions(alphaPol, dirs, a, true); err == nil || !strings.Contains(err.Error(), "42199") {
		t.Fatalf("expected cross-root port collision against legacy sibling beta, got %v", err)
	}
}

func TestGate2Dir213_P1_2_ExistingAccountHomeMismatchRefused(t *testing.T) {
	root := t.TempDir()
	legHome := filepath.Join(root, "haligward-seats", "alpha")
	curHome := filepath.Join(root, "curator-seats", "alpha")
	if err := os.MkdirAll(legHome, 0o700); err != nil {
		t.Fatal(err)
	}
	safety := &SafetyContext{
		CurrentUser:  "root",
		SudoUser:     "op",
		OperatorHome: "/Users/op",
		LookupUser: func(name string) UserAccount {
			return UserAccount{Exists: true, Username: name, UID: 512, HomeDir: legHome}
		},
	}
	runner := &nativeFuncRunner{}
	_, err := Provision(context.Background(), ProvisionOptions{
		Config:  SeatConfig{Version: SeatConfigSchemaVersion, User: "hw-alpha", Home: curHome, Group: "curator-ipc"},
		Apply:   true,
		Runner:  runner,
		GetEUID: func() int { return 0 },
		Safety:  safety,
	})
	if err == nil || !strings.Contains(err.Error(), "disagrees with requested home") {
		t.Fatalf("expected Provision refusal on OS home mismatch, got %v", err)
	}
	if _, statErr := os.Lstat(curHome); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Provision must not create second home %s on mismatch", curHome)
	}

	// Destroy must also refuse if marker is at curHome but OS account home is legHome!
	if err := os.MkdirAll(curHome, 0o700); err != nil {
		t.Fatal(err)
	}
	mRaw, _ := json.Marshal(SeatMarker{Version: SeatMarkerSchemaVersion, User: "hw-alpha", Home: curHome, CreatedAt: "2026-12-01T00:00:00Z"})
	if err := os.WriteFile(MarkerPath(curHome), mRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = Destroy(context.Background(), DestroyOptions{
		Config:  SeatConfig{Version: SeatConfigSchemaVersion, User: "hw-alpha", Home: curHome},
		Apply:   true,
		Runner:  runner,
		GetEUID: func() int { return 0 },
		Safety:  safety,
	})
	if err == nil || !strings.Contains(err.Error(), "disagrees with target home") {
		t.Fatalf("expected Destroy refusal on OS home mismatch, got %v", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("refused Destroy must execute 0 commands, got %d", len(runner.calls))
	}
}

func TestGate2Dir213_P1_8_LegacyHostToolsForbiddenAndLegacyBinRootAdmitted(t *testing.T) {
	for _, bin := range []string{"haligward-proxy", "haligward-seat", "haligward-firewall", "curator-proxy", "curator-seat", "curator-firewall"} {
		if err := validateV2Command([]string{"/usr/local/bin/" + bin}); err == nil {
			t.Fatalf("validateV2Command unexpectedly admitted host-only binary %s", bin)
		}
		err := validateV2Tooling(SeatToolingConfig{
			SharedBins: []SharedBinSpec{{Name: bin, SHA256: strings.Repeat("a", 64)}},
		}, "/opt/curator/seats/alpha", "/Users/op")
		if err == nil {
			t.Fatalf("validateV2Tooling unexpectedly admitted forbidden shared binary %s", bin)
		}
	}
	if err := validateV2Command([]string{"/opt/haligward/bin/curator-host", "start"}); err != nil {
		t.Fatalf("expected transitional /opt/haligward/bin command admission, got %v", err)
	}
}

func TestGate2Dir213_P1_9_LegacySeatMarkerDiscoveryAndConflictRefusal(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alpha")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	legM := SeatMarker{Version: SeatMarkerSchemaVersion, User: "hw-alpha", Home: home, Group: "curator-ipc", CreatedAt: "2026-12-01T00:00:00Z"}
	raw, _ := json.Marshal(legM)
	if err := os.WriteFile(LegacyMarkerPath(home), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := VerifySeatMarker("hw-alpha", home)
	if err != nil || got.User != "hw-alpha" {
		t.Fatalf("VerifySeatMarker failed on valid legacy marker: got=%+v err=%v", got, err)
	}

	// Conflicting current + legacy markers MUST fail closed!
	curM := SeatMarker{Version: SeatMarkerSchemaVersion, User: "hw-alpha", Home: home, Group: "other-group", CreatedAt: "2026-12-02T00:00:00Z"}
	curRaw, _ := json.Marshal(curM)
	if err := os.WriteFile(MarkerPath(home), curRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySeatMarker("hw-alpha", home); err == nil || !strings.Contains(err.Error(), "seat_marker_conflict") {
		t.Fatalf("expected seat_marker_conflict on disagreeing dual markers, got %v", err)
	}
}

func TestGate2Dir213_P1_10_LegacyPFAnchorAndTokenDirCheckedAndPurged(t *testing.T) {
	curAnchor, _ := seatfirewall.SubAnchorForSeat("alpha")
	legAnchor, _ := seatfirewall.LegacySubAnchorForSeat("alpha")
	root := nativeTemp(t)
	curTokDir := filepath.Join(root, "cur-tokens")
	legTokDir := filepath.Join(root, "leg-tokens")
	nativeDir(t, curTokDir)
	nativeDir(t, legTokDir)
	if err := os.WriteFile(filepath.Join(legTokDir, "alpha.token"), []byte("123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prevOwner := effectiveOwnerUID
	t.Cleanup(func() { effectiveOwnerUID = prevOwner })
	normRoot := normalizeTestPath(root)
	effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
		np := normalizeTestPath(path)
		if np == normRoot || strings.HasPrefix(np, normRoot+"/") {
			return 0
		}
		return st.Uid
	}

	legacyRulesPresent := true
	runner := &nativeFuncRunner{
		fn: func(spec ExecSpec) ExecResult {
			joined := strings.Join(spec.Args, " ")
			if strings.Contains(joined, "-a "+legAnchor+" -sr") && legacyRulesPresent {
				return ExecResult{ExitCode: 0, Stdout: "block return out quick proto tcp all user 512\n"}
			}
			if strings.Contains(joined, "-a "+legAnchor+" -F all") {
				legacyRulesPresent = false
				return ExecResult{ExitCode: 0}
			}
			return ExecResult{ExitCode: 0}
		},
	}
	eng := seatEngine{runner: runner, timeout: 5 * time.Second}

	// verifyLegacyPFClean MUST fail closed when rules remain in legacy haligward anchor!
	pf := PFCheckResult{Anchor: curAnchor}
	if err := eng.verifyLegacyPFClean(context.Background(), "alpha", curTokDir, legTokDir, &pf); err == nil || pf.Status != "legacy_pf_present" {
		t.Fatalf("expected legacy_pf_present for rules in %s, got err=%v pf=%+v", legAnchor, err, pf)
	}

	// purgeLegacyPF MUST flush legacy anchor AND release+unlink token in legacy token dir!
	var steps []LifecycleStep
	pf = PFCheckResult{Anchor: curAnchor}
	if err := eng.purgeLegacyPF(context.Background(), "alpha", curAnchor, curTokDir, legTokDir, &steps, &pf, false); err != nil {
		t.Fatalf("purgeLegacyPF failed: %v", err)
	}
	if pf.Status != "purged" {
		t.Fatalf("expected pf.Status=purged, got %+v", pf)
	}
	if _, err := os.Lstat(filepath.Join(legTokDir, "alpha.token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy token file unlinked, stat err=%v", err)
	}
	if err := eng.verifyLegacyPFClean(context.Background(), "alpha", curTokDir, legTokDir, &pf); err != nil {
		t.Fatalf("verifyLegacyPFClean after purge failed: %v", err)
	}

	// Row 20: With BOTH anchors empty, a surviving legacy seat token MUST still fail verifyLegacyPFClean!
	if err := os.WriteFile(filepath.Join(legTokDir, "alpha.token"), []byte("987654321\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pf = PFCheckResult{Anchor: curAnchor}
	if err := eng.verifyLegacyPFClean(context.Background(), "alpha", curTokDir, legTokDir, &pf); err == nil || pf.Status != "legacy_pf_present" {
		t.Fatalf("expected legacy_pf_present when anchors are empty but legacy token remains, got err=%v pf=%+v", err, pf)
	}
}

func TestGate2Dir213_P1_11_LegacyProxyPolicyDigestAcceptedDuringTransition(t *testing.T) {
	root := t.TempDir()
	opHome := filepath.Join(root, "op")
	readyDir := filepath.Join(root, "run", "alpha", "proxy")
	if err := os.MkdirAll(readyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(readyDir, "ca-bundle.pem")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	caSHA := seatproxy.BytesSHA256([]byte("-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----\n"))
	cfg := SeatConfig{
		Version:   SeatConfigSchemaVersionV2,
		Seat:      "alpha",
		User:      "hw-alpha",
		Home:      filepath.Join(root, "seats", "alpha"),
		Harnesses: []string{"codex"},
		Proxy: &SeatProxyConfig{
			ListenPort:       43111,
			BlockUnknown:     boolPtrDir213(true),
			PassthroughPorts: []int{443},
			APIs: []SeatProxyAPIMountSpec{
				{
					Provider:    "board",
					Host:        "board.example.test",
					Mount:       "/board",
					Upstream:    "https://board.example.test",
					MacroEnvVar: "BOARD_TOKEN",
					Header:      "Authorization",
					TokenFile:   filepath.Join(opHome, "tok"),
				},
			},
		},
		Runtime: &SeatRuntimeConfig{
			ProxyReadyFile: filepath.Join(readyDir, "proxy-ready.json"),
			Socket:         filepath.Join(root, "run", "alpha", "sanctuary", "host.sock"),
		},
	}
	_, _, desiredSHA, err := BuildDesiredProxyPolicy(cfg, opHome)
	if err != nil {
		t.Fatal(err)
	}
	legacySHA, err := BuildDesiredLegacyProxyPolicySHA256(cfg, opHome)
	if err != nil || legacySHA == "" || legacySHA == desiredSHA {
		t.Fatalf("unexpected legacySHA=%q desiredSHA=%q err=%v", legacySHA, desiredSHA, err)
	}
	pol := ResolvedSeatPolicy{
		Config:             cfg,
		EffectiveProxyPort: 43111,
		Runtime:            *cfg.Runtime,
	}
	receipt := ProxyReadyReceipt{
		SeatID:             "alpha",
		ListenAddr:         "127.0.0.1:43111",
		CABundlePath:       caPath,
		CABundleSHA256:     caSHA,
		InstanceID:         strings.Repeat("a", 32),
		PolicySHA256:       legacySHA,
		BlockUnknown:       true,
		PassthroughPorts:   []int{443},
		RequestedHarnesses: []string{"codex"},
		LoadedHarnesses:    []string{"codex"},
		CapabilityRules:    1,
		Profiles:           map[string]ProxyProfileSummary{"codex": {Loaded: true}},
		Artifacts:          map[string]string{"ca-bundle.pem": caSHA},
	}
	receipt.EnvDigest = seatproxy.ComputeEnvDigest(map[string]map[string]string{}, receipt.CapabilityEnv)
	receipt.ArtifactsSHA256 = seatproxy.ComputeArtifactsSHA256(receipt.Artifacts, receipt.EnvDigest)
	receipt.EffectiveConfigSHA256 = seatproxy.ComputeEffectiveConfigSHA256(
		receipt.SeatID,
		receipt.ListenAddr,
		receipt.BlockUnknown,
		receipt.PassthroughPorts,
		receipt.RequestedHarnesses,
		receipt.LoadedHarnesses,
		receipt.PolicySHA256,
	)
	raw, _ := json.Marshal(receipt)
	if err := os.WriteFile(cfg.Runtime.ProxyReadyFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	probeFn := func(_ context.Context, _ uint16) (ProxyHealthProbe, error) {
		return ProxyHealthProbe{
			OK:              true,
			Reachable:       true,
			StatusCode:      200,
			Body:            "ok\n",
			InstanceID:      receipt.InstanceID,
			ConfigSHA256:    receipt.EffectiveConfigSHA256,
			ArtifactsSHA256: receipt.ArtifactsSHA256,
		}, nil
	}
	opID := OperatorIdentity{UID: os.Geteuid(), HomeDir: opHome}
	if _, _, err := ReadAndVerifyProxyConvergence(context.Background(), pol, opID, 99999, desiredSHA, probeFn); err != nil {
		t.Fatalf("expected transitional legacy proxy policy digest to converge, got %v", err)
	}

	// Tampered policy digest MUST still be refused!
	receipt.PolicySHA256 = strings.Repeat("0", 64)
	badRaw, _ := json.Marshal(receipt)
	if err := os.WriteFile(cfg.Runtime.ProxyReadyFile, badRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadAndVerifyProxyConvergence(context.Background(), pol, opID, 99999, desiredSHA, probeFn); err == nil {
		t.Fatalf("expected tampered policy_sha256 to be refused")
	}
}

func TestGate2Dir213_P1_12_ProxyApplyMigratesLegacyLaunchAgent(t *testing.T) {
	root := nativeTemp(t)
	opHome := filepath.Join(root, "op")
	plistDir := filepath.Join(opHome, "Library", "LaunchAgents")
	readyDir := filepath.Join(root, "run", "alpha", "proxy")
	if err := os.MkdirAll(plistDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(readyDir, 0o750); err != nil {
		t.Fatal(err)
	}
	legacyPlist := filepath.Join(plistDir, legacyProxyLaunchLabelPrefix+"alpha.plist")
	if err := os.WriteFile(legacyPlist, []byte("<plist>legacy</plist>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	proxyBin := filepath.Join(opHome, ".local", "bin", "curator-proxy")
	_ = os.MkdirAll(filepath.Dir(proxyBin), 0o755)
	_ = os.WriteFile(proxyBin, []byte("#!/bin/sh\n"), 0o755)
	caPath := filepath.Join(readyDir, "ca-bundle.pem")
	_ = os.WriteFile(caPath, []byte("ca"), 0o644)
	caSHA := seatproxy.BytesSHA256([]byte("ca"))

	cfg := SeatConfig{
		Version:   SeatConfigSchemaVersionV2,
		Seat:      "alpha",
		User:      "hw-alpha",
		Home:      filepath.Join(root, "seats", "alpha"),
		Harnesses: []string{"codex"},
		Proxy:     &SeatProxyConfig{ListenPort: 43112, BlockUnknown: boolPtrDir213(true), OperatorHome: opHome},
		Runtime: &SeatRuntimeConfig{
			ProxyReadyFile: filepath.Join(readyDir, "proxy-ready.json"),
			Socket:         filepath.Join(root, "run", "alpha", "sanctuary", "host.sock"),
		},
	}

	legacyStopped := false
	bootstrapped := false
	var bootoutTargets []string
	runner := &nativeFuncRunner{
		fn: func(spec ExecSpec) ExecResult {
			if spec.Binary == "/bin/launchctl" && len(spec.Args) >= 2 {
				if spec.Args[0] == "bootout" {
					bootoutTargets = append(bootoutTargets, spec.Args[1])
					if strings.HasSuffix(spec.Args[1], legacyProxyLaunchLabelPrefix+"alpha") {
						legacyStopped = true
					}
				}
				if spec.Args[0] == "bootstrap" {
					bootstrapped = true
					receipt := ProxyReadyReceipt{
						SeatID:             "alpha",
						ListenAddr:         "127.0.0.1:43112",
						CABundlePath:       caPath,
						CABundleSHA256:     caSHA,
						InstanceID:         strings.Repeat("b", 32),
						BlockUnknown:       true,
						PassthroughPorts:   []int{443},
						RequestedHarnesses: []string{"codex"},
						LoadedHarnesses:    []string{"codex"},
						Profiles:           map[string]ProxyProfileSummary{"codex": {Loaded: true}},
						Artifacts:          map[string]string{"ca-bundle.pem": caSHA},
					}
					receipt.EnvDigest = seatproxy.ComputeEnvDigest(map[string]map[string]string{}, nil)
					receipt.ArtifactsSHA256 = seatproxy.ComputeArtifactsSHA256(receipt.Artifacts, receipt.EnvDigest)
					receipt.EffectiveConfigSHA256 = seatproxy.ComputeEffectiveConfigSHA256(
						receipt.SeatID,
						receipt.ListenAddr,
						true,
						receipt.PassthroughPorts,
						receipt.RequestedHarnesses,
						receipt.LoadedHarnesses,
						receipt.PolicySHA256,
					)
					raw, _ := json.Marshal(receipt)
					_ = os.WriteFile(cfg.Runtime.ProxyReadyFile, raw, 0o600)
				}
			}
			return ExecResult{ExitCode: 0}
		},
	}
	probeFn := func(_ context.Context, _ uint16) (ProxyHealthProbe, error) {
		if !bootstrapped {
			if legacyStopped {
				return ProxyHealthProbe{ConfirmedUnreachable: true}, errors.New("connection refused")
			}
			return ProxyHealthProbe{Reachable: true, OK: true, StatusCode: 200}, nil
		}
		raw, _ := os.ReadFile(cfg.Runtime.ProxyReadyFile)
		var rec ProxyReadyReceipt
		_ = json.Unmarshal(raw, &rec)
		return ProxyHealthProbe{
			OK:              true,
			Reachable:       true,
			StatusCode:      200,
			Body:            "ok\n",
			InstanceID:      rec.InstanceID,
			ConfigSHA256:    rec.EffectiveConfigSHA256,
			ArtifactsSHA256: rec.ArtifactsSHA256,
		}, nil
	}

	rep, err := ProxyApply(context.Background(), ProxyApplyOptions{
		Config:      &cfg,
		ProxyBinary: proxyBin,
		Dirs:        EffectiveDirs{RegistryDir: filepath.Join(root, "etc/seats"), ClaimsDir: filepath.Join(root, "etc/claims"), RunDir: filepath.Join(root, "run")},
		GetEUID:     func() int { return os.Geteuid() },
		LookupUserByID: func(uid int) UserAccount {
			return UserAccount{Exists: true, Username: "op", UID: uid, GID: os.Getegid(), HomeDir: opHome}
		},
		Runner:      runner,
		HealthProbe: probeFn,
		WaitTimeout: 3 * time.Second,
	})
	if err != nil || rep.Status != "converged" {
		t.Fatalf("ProxyApply legacy migration failed: rep=%+v err=%v", rep, err)
	}
	if _, err := os.Lstat(legacyPlist); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy plist must be removed after handover, stat err=%v", err)
	}
	sawLegacyBootout := false
	for _, tgt := range bootoutTargets {
		if strings.HasSuffix(tgt, legacyProxyLaunchLabelPrefix+"alpha") {
			sawLegacyBootout = true
		}
	}
	if !sawLegacyBootout {
		t.Fatalf("expected launchctl bootout for legacy label, got %v", bootoutTargets)
	}
}

func TestGate2Dir213_P1_13_LegacyManagedInventoryMigratesAndPreservesLocalEditGuard(t *testing.T) {
	home := t.TempDir()
	agentsContent := []byte("# Managed AGENTS\n")
	agentsPath := filepath.Join(home, "AGENTS.md")
	if err := os.WriteFile(agentsPath, agentsContent, 0o644); err != nil {
		t.Fatal(err)
	}
	origHash := strings.TrimPrefix(seatproxy.BytesSHA256(agentsContent), "sha256:")
	legDir := filepath.Join(home, legacyManagedInventoryRelDir)
	if err := os.MkdirAll(legDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legInvRaw, _ := json.Marshal(ManagedInventory{
		SchemaVersion: managedInventorySchema,
		Files:         map[string]string{"AGENTS.md": origHash},
	})
	if err := os.WriteFile(filepath.Join(legDir, managedInventoryFile), legInvRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Applying updated AGENTS.md succeeds by importing .haligward-managed inventory and migrating to .curator-managed!
	newContent := []byte("# Updated AGENTS\n")
	plan := ToolingMaterializationPlan{
		Files: []PlannedManagedFile{{
			RelPath: "AGENTS.md",
			Content: newContent,
			SHA256:  strings.TrimPrefix(seatproxy.BytesSHA256(newContent), "sha256:"),
			Mode:    0o644,
		}},
	}
	res, err := ApplyToolingPlan(home, 0, 0, plan, false)
	if err != nil {
		t.Fatalf("ApplyToolingPlan legacy migration failed: %v", err)
	}
	if len(res.Written) != 1 || res.Written[0] != "AGENTS.md" {
		t.Fatalf("unexpected written files: %+v", res)
	}
	if _, err := os.Lstat(legDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy %s cleaned up after migration, err=%v", legDir, err)
	}
	if _, err := os.Stat(filepath.Join(home, managedInventoryRelDir, managedInventoryFile)); err != nil {
		t.Fatalf("expected committed .curator-managed/inventory.json, err=%v", err)
	}

	// 2. Local edit over a legacy-managed file MUST still fail closed with managed_file_modified!
	home2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(home2, "AGENTS.md"), []byte("locally edited\n"), 0o644)
	legDir2 := filepath.Join(home2, legacyManagedInventoryRelDir)
	_ = os.MkdirAll(legDir2, 0o755)
	_ = os.WriteFile(filepath.Join(legDir2, managedInventoryFile), legInvRaw, 0o644)
	if _, err := ApplyToolingPlan(home2, 0, 0, plan, false); err == nil || !strings.Contains(err.Error(), "modified locally") {
		t.Fatalf("expected managed_file_modified on locally edited legacy-managed file, got %v", err)
	}
}

func TestGate2Dir213_P1_14_LegacyZshenvBlocksReplacedAndRemoved(t *testing.T) {
	home := t.TempDir()
	zshenv := filepath.Join(home, ".zshenv")
	initial := strings.Join([]string{
		"# user line",
		legacyZshenvBeginMarker,
		`export PATH="/opt/haligward/bin:$PATH"`,
		legacyZshenvEndMarker,
		legacyZeroSecretEnvBegin,
		`export HTTPS_PROXY="http://127.0.0.1:9999"`,
		`export SSL_CERT_FILE="/old/ca.pem"`,
		legacyZeroSecretEnvEnd,
		legacyZshenvEnvBeginMarker,
		`export OLD_MANAGED_VAR='stale'`,
		legacyZshenvEnvEndMarker,
		"",
	}, "\n")
	if err := os.WriteFile(zshenv, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := UpsertSeatZshenv(home); err != nil {
		t.Fatalf("UpsertSeatZshenv failed: %v", err)
	}
	if err := upsertZeroSecretZshenv(zshenv, "/opt/curator/run/alpha/sign.sock", "", ""); err != nil {
		t.Fatalf("upsertZeroSecretZshenv failed: %v", err)
	}
	if _, err := UpsertSeatZshenvEnv(home, nil, 0, 0, false); err != nil {
		t.Fatalf("UpsertSeatZshenvEnv empty removal failed: %v", err)
	}

	raw, err := os.ReadFile(zshenv)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, stale := range []string{"haligward-seat", "HTTPS_PROXY", "SSL_CERT_FILE", "OLD_MANAGED_VAR", "/opt/haligward/bin"} {
		if strings.Contains(got, stale) {
			t.Fatalf("stale legacy content %q survived .zshenv reconciliation:\n%s", stale, got)
		}
	}
	if !strings.Contains(got, "# user line") || !strings.Contains(got, zshenvBeginMarker) || !strings.Contains(got, zeroSecretEnvBegin) {
		t.Fatalf("expected user line and new curator-seat blocks preserved:\n%s", got)
	}

	// Malformed unpaired legacy block MUST fail closed!
	if err := os.WriteFile(zshenv, []byte(legacyZeroSecretEnvBegin+"\nexport FOO=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := upsertZeroSecretZshenv(zshenv, "/opt/curator/run/alpha/sign.sock", "", ""); err == nil {
		t.Fatalf("expected malformed unpaired legacy marker block to fail closed")
	}
}

func TestGate2Dir213_R3_Rows5To8_NestedHomeEffectiveDirSharedRootAndExecutionPreflight(t *testing.T) {
	// Row 5 (P0-1): Nested foreign seat subtree MUST be rejected by ValidateSeatHome and Provision!
	for _, nested := range []string{
		"/opt/curator/seats/beta/alpha",
		"/opt/haligward/seats/beta/alpha",
		"/opt/curator/seats/beta/sub/alpha",
	} {
		if err := ValidateSeatHome(nested, "/Users/op"); err == nil {
			t.Fatalf("ValidateSeatHome unexpectedly allowed nested seat subtree %q", nested)
		}
	}
	// Row 5: Provision with absent home beneath an existing sibling seat dir holding a marker MUST refuse without mutating parent!
	root := nativeTemp(t)
	betaHome := filepath.Join(root, "beta")
	if err := os.MkdirAll(betaHome, 0o700); err != nil {
		t.Fatal(err)
	}
	betaMarker, _ := json.Marshal(SeatMarker{Version: SeatMarkerSchemaVersion, User: "hw-beta", Home: betaHome, CreatedAt: "2026-12-01T00:00:00Z"})
	if err := os.WriteFile(MarkerPath(betaHome), betaMarker, 0o644); err != nil {
		t.Fatal(err)
	}
	alphaNested := filepath.Join(betaHome, "alpha")
	runner := &nativeFuncRunner{}
	_, err := Provision(context.Background(), ProvisionOptions{
		Config:  SeatConfig{Version: SeatConfigSchemaVersion, User: "hw-alpha", Home: alphaNested, Group: "curator-ipc"},
		Apply:   true,
		Runner:  runner,
		GetEUID: func() int { return 0 },
		Safety: &SafetyContext{
			CurrentUser:  "root",
			SudoUser:     "op",
			OperatorHome: "/Users/op",
			LookupUser:   func(name string) UserAccount { return UserAccount{Exists: false, Username: name} },
		},
	})
	if err == nil {
		t.Fatalf("expected Provision refusal for absent home beneath marked sibling seat dir %s", betaHome)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("refused Provision executed %d commands", len(runner.calls))
	}

	// Row 6 (P0-2): EffectiveDirs override resolving to another seat's home MUST fail preflight!
	pol := ResolvedSeatPolicy{
		Config: SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "alpha",
			User:    "hw-alpha",
			Home:    "/opt/curator/seats/alpha",
		},
		Runtime: SeatRuntimeConfig{
			Execution:      "alpha-lead",
			Workspace:      "/opt/curator/seats/alpha/ws",
			Socket:         "/opt/curator/run/alpha/sanctuary/host.sock",
			ProxyReadyFile: "/opt/curator/run/alpha/proxy/proxy-ready.json",
		},
		ResolvedHostSocket:    "/opt/curator/run/alpha/sanctuary/host.sock",
		ResolvedSanctuaryHome: "/opt/curator/seats/alpha/.curator/host",
		Dirs: EffectiveDirs{
			RegistryDir:  filepath.Join(root, "etc/seats"),
			SandboxDir:   filepath.Join(root, "etc/sandbox"),
			SharedBinDir: filepath.Join(root, "bin"),
			RunDir:       filepath.Join(root, "run"),
			LockDir:      filepath.Join(root, "etc/.locks"),
			OpsDir:       filepath.Join(root, "etc/.ops"),
			ClaimsDir:    "/opt/curator/seats/beta",
		},
	}
	if err := validateAllRootDestinations(pol, OperatorIdentity{UID: 501, HomeDir: "/Users/op"}, []string{root, "/opt/curator", "/opt/haligward"}); err == nil {
		t.Fatalf("expected validateAllRootDestinations to reject ClaimsDir overlapping seat home /opt/curator/seats/beta")
	}

	// Row 7 (P0-2): Shared installation root /opt/haligward as derived proxy-ready parent MUST fail preflight!
	polShared := pol
	polShared.Dirs.ClaimsDir = filepath.Join(root, "etc/claims")
	polShared.Runtime.ProxyReadyFile = "/opt/haligward/proxy-ready.json"
	if err := validateAllRootDestinations(polShared, OperatorIdentity{UID: 501, HomeDir: "/Users/op"}, []string{root, "/opt/curator", "/opt/haligward"}); err == nil {
		t.Fatalf("expected validateAllRootDestinations to reject proxy-ready file directly beneath /opt/haligward")
	}

	// Row 8 (P0-2): Foreign execution identity in socket path MUST fail in shared zero-write preflight!
	polExec := pol
	polExec.Dirs.ClaimsDir = filepath.Join(root, "etc/claims")
	polExec.Runtime.Execution = "beta"
	polExec.Runtime.Socket = "/opt/haligward/run/beta/host.sock"
	polExec.ResolvedHostSocket = "/opt/haligward/run/beta/host.sock"
	if err := validateAllRootDestinations(polExec, OperatorIdentity{UID: 501, HomeDir: "/Users/op"}, []string{root, "/opt/curator", "/opt/haligward"}); err == nil {
		t.Fatalf("expected shared preflight to reject foreign execution-to-seat membership for alpha with execution beta")
	}
}

func TestGate2Dir213_R3_Rows9And22_InventoryConfinementCustodyAndStaleLegacyAuthority(t *testing.T) {
	// Row 9 (P0): Legacy inventory containing an escaping relative path MUST be refused before unlinking!
	root := nativeTemp(t)
	home := filepath.Join(root, "seat-alpha")
	outside := filepath.Join(root, "precious.txt")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	secretData := []byte("do not touch\n")
	if err := os.WriteFile(outside, secretData, 0o600); err != nil {
		t.Fatal(err)
	}
	outsideHash := strings.TrimPrefix(seatproxy.BytesSHA256(secretData), "sha256:")
	legDir := filepath.Join(home, legacyManagedInventoryRelDir)
	if err := os.MkdirAll(legDir, 0o755); err != nil {
		t.Fatal(err)
	}
	badInv, _ := json.Marshal(ManagedInventory{
		SchemaVersion: managedInventorySchema,
		Files:         map[string]string{"../precious.txt": outsideHash},
	})
	if err := os.WriteFile(filepath.Join(legDir, managedInventoryFile), badInv, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyToolingPlan(home, 0, 0, ToolingMaterializationPlan{}, false); err == nil {
		t.Fatalf("expected escaping legacy inventory path to be rejected")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside file must remain untouched after rejected inventory: %v", err)
	}

	// Row 22 (P1-13): Once current .curator-managed/inventory.json exists (hash B),
	// a stale surviving .haligward-managed/inventory.json (hash A) MUST NOT bypass local-edit protection when disk has A!
	home2 := filepath.Join(root, "seat-beta")
	if err := os.MkdirAll(home2, 0o700); err != nil {
		t.Fatal(err)
	}
	contentA := []byte("# Version A\n")
	contentB := []byte("# Version B\n")
	contentC := []byte("# Version C\n")
	hashA := strings.TrimPrefix(seatproxy.BytesSHA256(contentA), "sha256:")
	hashB := strings.TrimPrefix(seatproxy.BytesSHA256(contentB), "sha256:")
	hashC := strings.TrimPrefix(seatproxy.BytesSHA256(contentC), "sha256:")
	_ = os.WriteFile(filepath.Join(home2, "AGENTS.md"), contentA, 0o644)
	curInvDir := filepath.Join(home2, managedInventoryRelDir)
	legInvDir := filepath.Join(home2, legacyManagedInventoryRelDir)
	_ = os.MkdirAll(curInvDir, 0o755)
	_ = os.MkdirAll(legInvDir, 0o755)
	curRaw, _ := json.Marshal(ManagedInventory{SchemaVersion: managedInventorySchema, Files: map[string]string{"AGENTS.md": hashB}})
	legRaw, _ := json.Marshal(ManagedInventory{SchemaVersion: managedInventorySchema, Files: map[string]string{"AGENTS.md": hashA}})
	_ = os.WriteFile(filepath.Join(curInvDir, managedInventoryFile), curRaw, 0o644)
	_ = os.WriteFile(filepath.Join(legInvDir, managedInventoryFile), legRaw, 0o644)
	planC := ToolingMaterializationPlan{
		Files: []PlannedManagedFile{{RelPath: "AGENTS.md", Content: contentC, SHA256: hashC, Mode: 0o644}},
	}
	if _, err := ApplyToolingPlan(home2, 0, 0, planC, false); err == nil || !strings.Contains(err.Error(), "modified locally") {
		t.Fatalf("stale legacy inventory hash A bypassed authoritative current inventory hash B: err=%v", err)
	}
}

func TestGate2Dir213_R3_Rows10And12And14And17To23_RemainingSecurityClosures(t *testing.T) {
	root := nativeTemp(t)

	// Row 10: Sibling pending-retirement claim for the SAME seat MUST be observed by inspectSiblingSameSeat!
	curEtc := filepath.Join(root, "cur-etc")
	legEtc := filepath.Join(root, "leg-etc")
	curReg, curClaims := filepath.Join(curEtc, "seats"), filepath.Join(curEtc, "claims")
	legReg, legClaims := filepath.Join(legEtc, "seats"), filepath.Join(legEtc, "claims")
	for _, d := range []string{curReg, curClaims, legReg, legClaims} {
		_ = os.MkdirAll(d, 0o700)
	}
	origPairs := siblingRegistryRootPairs
	siblingRegistryRootPairs = [][2]siblingRootBinding{
		{{RegistryDir: curReg, ClaimsDir: curClaims}, {RegistryDir: legReg, ClaimsDir: legClaims}},
	}
	t.Cleanup(func() { siblingRegistryRootPairs = origPairs })
	pendingRetire := PendingSeatClaim{
		SchemaVersion:     pendingClaimSchema,
		Seat:              "alpha",
		PendingRetirement: true,
		ListenPort:        43200,
	}
	cRaw, _ := json.Marshal(pendingRetire)
	_ = os.WriteFile(filepath.Join(legClaims, "alpha.claim.json"), cRaw, 0o600)
	dirs := DefaultEffectiveDirs(EffectiveDirs{RegistryDir: curReg, ClaimsDir: curClaims, RunDir: filepath.Join(root, "run")})
	sibClaim, hasSibClaim, _, _, err := inspectSiblingSameSeat("alpha", dirs, newManifestAccess(os.Geteuid(), nil))
	if err != nil || !hasSibClaim || !sibClaim.PendingRetirement {
		t.Fatalf("expected sibling same-seat pending_retirement claim detected, got has=%v pending=%v err=%v", hasSibClaim, sibClaim.PendingRetirement, err)
	}

	// Row 12: Empty OS account HomeDir MUST be rejected by Provision and Destroy!
	emptyHomeSafety := &SafetyContext{
		CurrentUser:  "root",
		SudoUser:     "op",
		OperatorHome: "/Users/op",
		LookupUser:   func(name string) UserAccount { return UserAccount{Exists: true, Username: name, UID: 515, HomeDir: ""} },
	}
	if _, err := Provision(context.Background(), ProvisionOptions{
		Config:  SeatConfig{Version: SeatConfigSchemaVersion, User: "hw-alpha", Home: filepath.Join(root, "seats", "alpha"), Group: "curator-ipc"},
		Apply:   true,
		Runner:  &nativeFuncRunner{},
		GetEUID: func() int { return 0 },
		Safety:  emptyHomeSafety,
	}); err == nil {
		t.Fatalf("expected Provision refusal when existing OS account has empty HomeDir")
	}

	// Row 14: StartSanctuary MUST propagate config_invalid / provider_disabled before runner invocation!
	cfgHome := t.TempDir()
	t.Setenv("HOME", cfgHome)
	for _, k := range []string{"CURATOR_CONFIG", "CURATOR_HOME", "HALIGWARD_CONFIG", "HALIGWARD_HOME", "ARCHON_CONFIG", "ARCHON_HOME", "CURATOR_SYSTEM_CONFIG", "HALIGWARD_SYSTEM_CONFIG", "ARCHON_SYSTEM_CONFIG", "CURATOR_SESSION_HOST"} {
		t.Setenv(k, "")
	}
	_ = os.MkdirAll(filepath.Join(cfgHome, ".curator"), 0o700)
	_ = os.WriteFile(filepath.Join(cfgHome, ".curator", "config.json"), []byte(`{corrupt`), 0o600)
	sanctRunner := &nativeFuncRunner{}
	_, sErr := SanctuaryStart(context.Background(), SanctuaryStartOptions{
		Seat:      "alpha",
		User:      "hw-alpha",
		SeatHome:  filepath.Join(root, "seats", "alpha"),
		Execution: "alpha-lead",
		DryRun:    true,
		Runner:    sanctRunner,
	})
	if sErr == nil || !strings.Contains(sErr.Error(), "malformed JSON") {
		t.Fatalf("expected SanctuaryStart to propagate config_invalid, got %v", sErr)
	}
	_ = os.WriteFile(filepath.Join(cfgHome, ".curator", "config.json"), []byte(`{"schema_version":5,"skills_root":"/tmp/s","projects":{},"providers":{"session_host":{"executable":"curator-host","enabled":false}}}`), 0o600)
	if _, sErr := SanctuaryStart(context.Background(), SanctuaryStartOptions{
		Seat:      "alpha",
		User:      "hw-alpha",
		SeatHome:  filepath.Join(root, "seats", "alpha"),
		Execution: "alpha-lead",
		DryRun:    true,
		Runner:    sanctRunner,
	}); sErr == nil || !strings.Contains(sErr.Error(), "provider_disabled") {
		t.Fatalf("expected SanctuaryStart to propagate provider_disabled, got %v", sErr)
	}
	if _, opErr := FindOperatorSanctuaryBinary(); opErr == nil || !strings.Contains(opErr.Error(), "provider_disabled") {
		t.Fatalf("expected FindOperatorSanctuaryBinary to refuse disabled session_host, got %v", opErr)
	}

	// Row 17: Mixed-case legacy host tools MUST be rejected!
	for _, mixed := range []string{"Haligward-Proxy", "CURATOR-SEAT", "Curator-Firewall"} {
		if err := validateV2Command([]string{"/usr/local/bin/" + mixed}); err == nil {
			t.Fatalf("validateV2Command admitted mixed-case host tool %q", mixed)
		}
		if err := validateV2Tooling(SeatToolingConfig{
			SharedBins: []SharedBinSpec{{Name: mixed, SHA256: strings.Repeat("a", 64)}},
		}, "/opt/curator/seats/alpha", "/Users/op"); err == nil {
			t.Fatalf("validateV2Tooling admitted mixed-case forbidden shared bin %q", mixed)
		}
	}

	// Row 18: Seat marker custody verification (root ownership + non-group-writable)!
	markerHome := filepath.Join(root, "marker-custody")
	_ = os.MkdirAll(markerHome, 0o700)
	mRaw, _ := json.Marshal(SeatMarker{Version: SeatMarkerSchemaVersion, User: "hw-alpha", Home: markerHome, CreatedAt: "2026-12-01T00:00:00Z"})
	_ = os.WriteFile(MarkerPath(markerHome), mRaw, 0o644)
	_ = os.Chmod(MarkerPath(markerHome), 0o664)
	if _, err := VerifySeatMarker("hw-alpha", markerHome); err == nil || !strings.Contains(err.Error(), "unsafe writable mode") {
		t.Fatalf("expected VerifySeatMarker to refuse group-writable marker, got %v", err)
	}
	_ = os.Chmod(MarkerPath(markerHome), 0o644)
	origReqRoot := verifyMarkerRequireRoot
	verifyMarkerRequireRoot = func() bool { return true }
	t.Cleanup(func() { verifyMarkerRequireRoot = origReqRoot })
	if os.Geteuid() != 0 {
		if _, err := VerifySeatMarker("hw-alpha", markerHome); err == nil || !strings.Contains(err.Error(), "must be root-owned") {
			t.Fatalf("expected VerifySeatMarker to refuse non-root marker when root custody enforced, got %v", err)
		}
	}
	verifyMarkerRequireRoot = origReqRoot

	// Row 19: Legacy session discovery MUST preserve SanctuaryHome consistently!
	legSeatHome := filepath.Join(root, "leg-session-seat")
	legSessionDir := filepath.Join(legSeatHome, ".haligward", "sanctuary", "sessions", "alpha-lead")
	_ = os.MkdirAll(legSessionDir, 0o700)
	_ = os.WriteFile(filepath.Join(legSessionDir, "launch.json"), []byte(`{"version":"launch-spec/v1","seat":"alpha-lead"}`), 0o600)
	_ = os.WriteFile(filepath.Join(legSessionDir, "plan.json"), []byte(`{"seat":"alpha"}`), 0o600)
	legMarkRaw, _ := json.Marshal(SeatMarker{Version: SeatMarkerSchemaVersion, User: "hw-alpha", Home: legSeatHome, Group: "curator-ipc", CreatedAt: "2026-12-01T00:00:00Z"})
	_ = os.WriteFile(LegacyMarkerPath(legSeatHome), legMarkRaw, 0o644)
	discRunDir := filepath.Join(root, "disc-run")
	_ = os.MkdirAll(filepath.Join(discRunDir, "alpha"), 0o750)
	_ = os.WriteFile(filepath.Join(discRunDir, "alpha", "proxy-ready.json"), []byte(`{"seat_id":"alpha","listen_addr":"127.0.0.1:43201"}`), 0o600)
	discAccess := newManifestAccess(os.Geteuid(), &SafetyContext{
		CurrentUser:  "op",
		OperatorHome: "/Users/op",
		LookupUser: func(name string) UserAccount {
			return UserAccount{Exists: true, Username: name, UID: 515, HomeDir: legSeatHome}
		},
	})
	disc, err := discoverManifest("alpha", legSeatHome, RegisterOptions{RunDir: discRunDir}, discAccess)
	if err != nil {
		t.Fatalf("discoverManifest failed: %v", err)
	}
	wantSancHome := filepath.Join(legSeatHome, ".haligward", "sanctuary")
	if disc.Runtime == nil || disc.Runtime.SanctuaryHome != wantSancHome {
		t.Fatalf("discoverManifest lost legacy SanctuaryHome: got %+v want %q", disc.Runtime, wantSancHome)
	}

	// Row 21: extractListenPortsFromPlist parses legacy port AND ProxyApply fails on unexpected bootout error!
	plistPath := filepath.Join(root, "legacy.plist")
	plistXML := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>ProgramArguments</key><array><string>/opt/haligward/bin/haligward-proxy</string><string>--listen</string><string>127.0.0.1:43199</string></array></dict></plist>`
	_ = os.WriteFile(plistPath, []byte(plistXML), 0o644)
	ports := extractListenPortsFromPlist(plistPath)
	if len(ports) != 1 || ports[0] != 43199 {
		t.Fatalf("extractListenPortsFromPlist got ports=%v, want [43199]", ports)
	}
	if !bootoutFailedUnexpectedly(ExecResult{ExitCode: 1, Stderr: "Operation not permitted"}) {
		t.Fatalf("expected EPERM bootout failure to be treated as unexpected error")
	}
	if bootoutFailedUnexpectedly(ExecResult{ExitCode: 3, Stderr: "Could not find service"}) {
		t.Fatalf("expected not-loaded bootout exit 3 to be treated as benign absence")
	}

	// Row 23: RemoveZeroSecretZshenv removes legacy ZERO-SECRET block while preserving user content!
	zHome := filepath.Join(root, "zhome")
	_ = os.MkdirAll(zHome, 0o700)
	zPath := filepath.Join(zHome, ".zshenv")
	zInitial := "# keep me\n" + legacyZeroSecretEnvBegin + "\nexport HTTPS_PROXY=http://127.0.0.1:9999\n" + legacyZeroSecretEnvEnd + "\n"
	_ = os.WriteFile(zPath, []byte(zInitial), 0o644)
	if err := RemoveZeroSecretZshenv(zHome, 0, 0, false); err != nil {
		t.Fatalf("RemoveZeroSecretZshenv failed: %v", err)
	}
	zAfter, _ := os.ReadFile(zPath)
	if strings.Contains(string(zAfter), "HTTPS_PROXY") || !strings.Contains(string(zAfter), "# keep me") {
		t.Fatalf("RemoveZeroSecretZshenv did not cleanly remove legacy block:\n%s", string(zAfter))
	}
}

func TestGate2Dir213_R4_P0_1_NonRootSeatParentRefusedBeforeLocksOrMutation(t *testing.T) {
	root := nativeTemp(t)
	customParent := filepath.Join(root, "custom")
	if err := os.MkdirAll(customParent, 0o755); err != nil {
		t.Fatal(err)
	}
	normCustom := normalizeTestPath(customParent)
	prevOwner := effectiveOwnerUID
	t.Cleanup(func() { effectiveOwnerUID = prevOwner })
	effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
		if normalizeTestPath(path) == normCustom {
			return 502 // distinct non-root owner
		}
		return st.Uid
	}

	// 1. Direct descriptor-relative helper refuses adopting non-root directory.
	if err := ensureOwnedDirNoFollow(customParent, 0o755, 0, 0); err == nil || !strings.Contains(err.Error(), "non-root") {
		t.Fatalf("ensureOwnedDirNoFollow unexpectedly adopted non-root parent: %v", err)
	}

	// 2. Full V2 ApplySeatV2 refuses in Stage 0 BEFORE creating locks, claims, or ops dirs!
	lockDir := filepath.Join(root, "etc", ".locks")
	claimsDir := filepath.Join(root, "etc", "claims")
	opsDir := filepath.Join(root, "etc", ".ops")
	cfg := SeatConfig{
		Version:   SeatConfigSchemaVersionV2,
		Seat:      "alpha",
		User:      "hw-alpha",
		Home:      filepath.Join(customParent, "alpha"),
		Harnesses: []string{"codex"},
		Proxy:     &SeatProxyConfig{ListenPort: 43221, BlockUnknown: boolPtrDir213(true)},
		Runtime: &SeatRuntimeConfig{
			Execution:      "alpha-lead",
			Workspace:      filepath.Join(customParent, "alpha", "ws"),
			ProxyReadyFile: filepath.Join(root, "run", "alpha", "proxy", "proxy-ready.json"),
			Socket:         filepath.Join(root, "run", "alpha", "sanctuary", "host.sock"),
			Command:        []string{"/opt/curator/bin/curator-host", "serve"},
		},
	}
	_, err := ApplySeatV2(context.Background(), ApplyOptions{
		Config:              &cfg,
		AllowedRootPrefixes: []string{root, "/opt/curator", "/opt/haligward"},
		Dirs: EffectiveDirs{
			RegistryDir:  filepath.Join(root, "etc", "seats"),
			SandboxDir:   filepath.Join(root, "etc", "sandbox"),
			SharedBinDir: filepath.Join(root, "bin"),
			RunDir:       filepath.Join(root, "run"),
			LockDir:      lockDir,
			OpsDir:       opsDir,
			ClaimsDir:    claimsDir,
		},
		GetEUID: func() int { return 0 },
		Safety: &SafetyContext{
			CurrentUser:  "root",
			SudoUser:     "op",
			OperatorHome: "/Users/op",
			LookupUser: func(name string) UserAccount {
				if name == "op" {
					return UserAccount{Exists: true, Username: "op", UID: 501, GID: 20, HomeDir: "/Users/op"}
				}
				return UserAccount{Exists: false, Username: name}
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "non-root") {
		t.Fatalf("ApplySeatV2 must refuse unmarked non-root seat parent in Stage 0, got %v", err)
	}
	for _, untouched := range []string{lockDir, claimsDir, opsDir} {
		if _, serr := os.Lstat(untouched); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("Stage 0 refusal must not create %s (stat err=%v)", untouched, serr)
		}
	}

	// 3. Group-writable seat parent is also refused even when owner matches.
	effectiveOwnerUID = prevOwner
	writableParent := filepath.Join(root, "writable-parent")
	if err := os.MkdirAll(writableParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableParent, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := validateExistingRootDirCustody("seat.home parent", writableParent, false); err == nil || !strings.Contains(err.Error(), "unsafe group-writable") {
		t.Fatalf("expected group-writable seat parent refusal, got %v", err)
	}

	// Positive control: clean 0755 parent passes custody check.
	cleanParent := filepath.Join(root, "clean-parent")
	if err := os.MkdirAll(cleanParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateExistingRootDirCustody("seat.home parent", cleanParent, false); err != nil {
		t.Fatalf("expected clean parent to pass custody check, got %v", err)
	}
}

func TestGate2Dir213_R4_P0_2_ForeignRunDirOverrideRefusedInStage0(t *testing.T) {
	root := nativeTemp(t)
	basePol := ResolvedSeatPolicy{
		Config: SeatConfig{
			Version: SeatConfigSchemaVersionV2,
			Seat:    "alpha",
			User:    "hw-alpha",
			Home:    "/opt/curator/seats/alpha",
		},
		ReservedProxyDir: "/opt/curator/run/alpha/proxy",
		Runtime: SeatRuntimeConfig{
			Execution:      "alpha-lead",
			Workspace:      "/opt/curator/seats/alpha/ws",
			Socket:         "/opt/curator/run/alpha/sanctuary/host.sock",
			ProxyReadyFile: "/opt/curator/run/alpha/proxy/proxy-ready.json",
		},
		ResolvedHostSocket:    "/opt/curator/run/alpha/sanctuary/host.sock",
		ResolvedSanctuaryHome: "/opt/curator/seats/alpha/.curator/host",
		Dirs: EffectiveDirs{
			RegistryDir:  filepath.Join(root, "etc/seats"),
			SandboxDir:   filepath.Join(root, "etc/sandbox"),
			SharedBinDir: filepath.Join(root, "bin"),
			RunDir:       "/opt/curator/run",
			LockDir:      filepath.Join(root, "etc/.locks"),
			OpsDir:       filepath.Join(root, "etc/.ops"),
			ClaimsDir:    filepath.Join(root, "etc/claims"),
		},
	}

	// Positive control: exact shared /opt/curator/run passes.
	if err := validateAllRootDestinations(basePol, OperatorIdentity{UID: 501, HomeDir: "/Users/op"}, []string{root, "/opt/curator", "/opt/haligward"}); err != nil {
		t.Fatalf("expected valid shared /opt/curator/run to pass Stage 0, got %v", err)
	}

	// Negative: foreign seat runtime dirs under /opt/{curator,haligward}/run or voxloom MUST fail Stage 0!
	for _, badRunDir := range []string{
		"/opt/curator/run/beta",
		"/opt/haligward/run/beta",
		"/opt/curator/run/alpha",
		"/opt/curator/voxloom/beta",
	} {
		pol := basePol
		pol.Dirs.RunDir = badRunDir
		if err := validateAllRootDestinations(pol, OperatorIdentity{UID: 501, HomeDir: "/Users/op"}, []string{root, "/opt/curator", "/opt/haligward"}); err == nil {
			t.Fatalf("validateAllRootDestinations unexpectedly admitted RunDir=%q", badRunDir)
		}
	}
}

func TestGate2Dir213_R4_P0_3_PinnedInventoryDirFDRejectsUntrustedSymlinkAndSubstitution(t *testing.T) {
	root := nativeTemp(t)
	home := filepath.Join(root, "seat-p03")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	plan := ToolingMaterializationPlan{
		Files: []PlannedManagedFile{{
			RelPath: "AGENTS.md",
			Content: []byte("# Managed\n"),
			SHA256:  strings.TrimPrefix(seatproxy.BytesSHA256([]byte("# Managed\n")), "sha256:"),
			Mode:    0o644,
		}},
	}

	// 1. Symlinked .curator-managed directory MUST fail closed.
	decoyDir := filepath.Join(root, "decoy-inv")
	_ = os.MkdirAll(decoyDir, 0o755)
	invLink := filepath.Join(home, managedInventoryRelDir)
	if err := os.Symlink(decoyDir, invLink); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyToolingPlan(home, 0, 0, plan, false); err == nil {
		t.Fatalf("ApplyToolingPlan must refuse symlinked %s", managedInventoryRelDir)
	}
	_ = os.Remove(invLink)

	// 2. Group-writable .curator-managed directory MUST fail closed without silently chmod-ing.
	if err := os.MkdirAll(invLink, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(invLink, 0o775); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyToolingPlan(home, 0, 0, plan, false); err == nil || !strings.Contains(err.Error(), "unsafe writable mode") {
		t.Fatalf("ApplyToolingPlan must refuse group-writable %s, got %v", managedInventoryRelDir, err)
	}
	_ = os.Chmod(invLink, 0o755)

	// 3. Untrusted non-root owner on .curator-managed MUST fail closed.
	normInv := normalizeTestPath(invLink)
	prevOwner := effectiveOwnerUID
	t.Cleanup(func() { effectiveOwnerUID = prevOwner })
	effectiveOwnerUID = func(path string, st syscall.Stat_t) uint32 {
		if normalizeTestPath(path) == normInv {
			return 502
		}
		return st.Uid
	}
	if _, err := ApplyToolingPlan(home, 0, 0, plan, true); err == nil || !strings.Contains(err.Error(), "must be root-owned") {
		t.Fatalf("ApplyToolingPlan must refuse untrusted non-root %s, got %v", managedInventoryRelDir, err)
	}
	effectiveOwnerUID = prevOwner

	// 4. Directory substitution before cleanup is caught by removePinnedEmptyDirAt (Dev/Ino check).
	homeFD, err := openPinnedSeatHomeFD(home)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(homeFD)
	legDir := filepath.Join(home, legacyManagedInventoryRelDir)
	_ = os.MkdirAll(legDir, 0o755)
	legFD, legStat, exists, err := openExistingTrustedInventoryDirFD(homeFD, home, legacyManagedInventoryRelDir, false)
	if err != nil || !exists {
		t.Fatalf("openExistingTrustedInventoryDirFD failed: exists=%v err=%v", exists, err)
	}
	defer syscall.Close(legFD)
	// Simulate attacker swapping .haligward-managed with a different empty directory.
	_ = os.Rename(legDir, filepath.Join(home, "moved-away"))
	_ = os.Mkdir(legDir, 0o755)
	if err := removePinnedEmptyDirAt(homeFD, legacyManagedInventoryRelDir, legStat); err == nil || !strings.Contains(err.Error(), "substituted") {
		t.Fatalf("removePinnedEmptyDirAt must detect substituted directory, got %v", err)
	}
	if _, serr := os.Stat(legDir); serr != nil {
		t.Fatalf("substituted directory should not have been unlinked: %v", serr)
	}
}

func TestGate2Dir213_R4_P0_4_ZshenvSymlinkHardlinkFifoAndPredictableTmpRefused(t *testing.T) {
	root := nativeTemp(t)
	secretFile := filepath.Join(root, "root-secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP_SECRET_VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked .zshenv MUST be refused by ALL 4 managed .zshenv writers (zero secret disclosure!).
	homeSym := filepath.Join(root, "seat-sym")
	_ = os.MkdirAll(homeSym, 0o700)
	symZshenv := filepath.Join(homeSym, ".zshenv")
	if err := os.Symlink(secretFile, symZshenv); err != nil {
		t.Fatal(err)
	}
	if err := upsertZeroSecretZshenv(symZshenv, "/opt/curator/run/alpha/sign.sock", "", ""); err == nil {
		t.Fatalf("upsertZeroSecretZshenv followed symlink .zshenv")
	}
	if err := RemoveZeroSecretZshenv(homeSym, 0, 0, false); err == nil {
		t.Fatalf("RemoveZeroSecretZshenv followed symlink .zshenv")
	}
	if _, err := UpsertSeatZshenv(homeSym); err == nil {
		t.Fatalf("UpsertSeatZshenv followed symlink .zshenv")
	}
	if _, err := UpsertSeatZshenvEnv(homeSym, map[string]string{"FOO": "bar"}, 0, 0, false); err == nil {
		t.Fatalf("UpsertSeatZshenvEnv followed symlink .zshenv")
	}
	info, err := os.Lstat(symZshenv)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink .zshenv should remain untouched after refusal, info=%v err=%v", info, err)
	}

	// 2. Hardlinked .zshenv (Nlink == 2) MUST be refused.
	homeHard := filepath.Join(root, "seat-hard")
	_ = os.MkdirAll(homeHard, 0o700)
	if err := os.Link(secretFile, filepath.Join(homeHard, ".zshenv")); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertSeatZshenv(homeHard); err == nil || !strings.Contains(err.Error(), "hard-linked") {
		t.Fatalf("UpsertSeatZshenv must refuse hard-linked .zshenv, got %v", err)
	}

	// 3. FIFO at .zshenv MUST fail immediately without blocking (O_NONBLOCK + S_IFREG check).
	homeFIFO := filepath.Join(root, "seat-fifo")
	_ = os.MkdirAll(homeFIFO, 0o700)
	fifoPath := filepath.Join(homeFIFO, ".zshenv")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := upsertZeroSecretZshenv(fifoPath, "/opt/curator/run/alpha/sign.sock", "", ""); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("upsertZeroSecretZshenv must refuse FIFO .zshenv without blocking, got %v", err)
	}

	// 4. Oversized .zshenv (> 256 KiB) MUST fail closed.
	homeBig := filepath.Join(root, "seat-big")
	_ = os.MkdirAll(homeBig, 0o700)
	_ = os.WriteFile(filepath.Join(homeBig, ".zshenv"), bytes.Repeat([]byte("a"), maxSeatZshenvBytes+16), 0o644)
	if _, err := UpsertSeatZshenv(homeBig); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("UpsertSeatZshenv must refuse oversized .zshenv, got %v", err)
	}

	// 5. Pre-planted symlink at predictable .zshenv.tmp MUST NOT be touched by UpsertSeatZshenv!
	homeTmp := filepath.Join(root, "seat-tmp")
	_ = os.MkdirAll(homeTmp, 0o700)
	victim := filepath.Join(root, "victim.txt")
	_ = os.WriteFile(victim, []byte("untouched\n"), 0o600)
	if err := os.Symlink(victim, filepath.Join(homeTmp, ".zshenv.tmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertSeatZshenv(homeTmp); err != nil {
		t.Fatalf("UpsertSeatZshenv failed with pre-planted .zshenv.tmp symlink: %v", err)
	}
	gotVictim, _ := os.ReadFile(victim)
	if string(gotVictim) != "untouched\n" {
		t.Fatalf("UpsertSeatZshenv clobbered symlink target via predictable .zshenv.tmp: %q", string(gotVictim))
	}
	gotZshenv, err := os.ReadFile(filepath.Join(homeTmp, ".zshenv"))
	if err != nil || !strings.Contains(string(gotZshenv), zshenvBeginMarker) {
		t.Fatalf("UpsertSeatZshenv did not publish managed block cleanly: %v %q", err, string(gotZshenv))
	}
}

func TestGate2Dir213_R5_P0_4_UpsertSeatZshenvOwnedPreRenameOwnershipAndNoPostChown(t *testing.T) {
	root := nativeTemp(t)
	home := filepath.Join(root, "seat-owned")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Positive: UpsertSeatZshenvOwned atomically publishes .zshenv with Fchown before Renameat.
	zPath, err := UpsertSeatZshenvOwned(home, os.Geteuid(), os.Getegid(), true)
	if err != nil {
		t.Fatalf("UpsertSeatZshenvOwned failed: %v", err)
	}
	info, err := os.Lstat(zPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
		t.Fatalf("unexpected .zshenv metadata: info=%v err=%v", info, err)
	}
	raw, err := os.ReadFile(zPath)
	if err != nil || !strings.Contains(string(raw), zshenvBeginMarker) {
		t.Fatalf("unexpected .zshenv content: err=%v raw=%q", err, string(raw))
	}

	// 2. Negative: Symlinked .zshenv is rejected by UpsertSeatZshenvOwned even with asRoot=true,
	//    ensuring target ownership is never modified via symlink traversal.
	target := filepath.Join(root, "root-target.txt")
	if err := os.WriteFile(target, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	homeSym := filepath.Join(root, "seat-owned-sym")
	_ = os.MkdirAll(homeSym, 0o700)
	if err := os.Symlink(target, filepath.Join(homeSym, ".zshenv")); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertSeatZshenvOwned(homeSym, 555, 555, true); err == nil {
		t.Fatalf("UpsertSeatZshenvOwned followed symlink .zshenv")
	}
	if _, err := os.Lstat(filepath.Join(homeSym, ".zshenv")); err != nil {
		t.Fatalf("symlink fixture disappeared unexpectedly: %v", err)
	}
	if gotTarget, _ := os.ReadFile(target); string(gotTarget) != "keep\n" {
		t.Fatalf("target content modified after symlink refusal: %q", string(gotTarget))
	}

	// 3. Structural guard: apply.go must use UpsertSeatZshenvOwned and never issue a
	//    post-publish pathname os.Chown on <seatHome>/.zshenv.
	applySrc, err := os.ReadFile("apply.go")
	if err != nil {
		t.Fatalf("reading apply.go: %v", err)
	}
	if !strings.Contains(string(applySrc), "UpsertSeatZshenvOwned(pol.Config.Home, acct.UID, acct.GID, true)") {
		t.Fatalf("apply.go missing UpsertSeatZshenvOwned call")
	}
	if strings.Contains(string(applySrc), `os.Chown(filepath.Join(pol.Config.Home, ".zshenv")`) {
		t.Fatalf("apply.go still contains unsafe post-publish pathname os.Chown on .zshenv")
	}
}
