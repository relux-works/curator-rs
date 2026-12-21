package seatprobe

import (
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
	if err := eng.verifyLegacyPFClean(context.Background(), "alpha", &pf); err == nil || pf.Status != "legacy_pf_present" {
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
	if err := eng.verifyLegacyPFClean(context.Background(), "alpha", &pf); err != nil {
		t.Fatalf("verifyLegacyPFClean after purge failed: %v", err)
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
