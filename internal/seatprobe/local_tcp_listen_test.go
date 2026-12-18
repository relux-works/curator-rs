package seatprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/relux-works/haligward/internal/seatfirewall"
)

func TestAllowLocalTCPListenConfigValidationAndNormalization(t *testing.T) {
	sctx := SafetyContext{
		CurrentUser:  "operator",
		OperatorHome: "/Users/operator",
		LookupUser:   func(string) UserAccount { return UserAccount{} },
	}
	base := map[string]any{
		"version": SeatConfigSchemaVersion,
		"seat":    "tcptest",
		"user":    "hw-tcptest",
		"home":    "/opt/haligward/seats/tcptest",
		"group":   DefaultIPCGroup,
		"hidden":  true,
	}

	// Default-off: omitted allow_local_tcp_listen stays false even when harnesses omitted or includes agy.
	for _, tc := range []struct {
		name      string
		harnesses any
	}{
		{"omitted_harnesses", nil},
		{"explicit_agy_no_optin", []string{"agy"}},
		{"explicit_codex_no_optin", []string{"codex"}},
	} {
		t.Run("default_off/"+tc.name, func(t *testing.T) {
			doc := map[string]any{}
			for k, v := range base {
				doc[k] = v
			}
			if tc.harnesses != nil {
				doc["harnesses"] = tc.harnesses
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := DecodeSeatConfig(raw, 0)
			if err != nil {
				t.Fatalf("DecodeSeatConfig failed: %v", err)
			}
			cfg = cfg.WithDefaults()
			if cfg.AllowLocalTCPListen {
				t.Fatal("expected AllowLocalTCPListen=false by default")
			}
			if err := cfg.Validate(sctx); err != nil {
				t.Fatalf("Validate failed: %v", err)
			}
		})
	}

	// Negative: allow_local_tcp_listen=true MUST fail closed when harnesses is omitted, null, empty, or lacks an eligible harness.
	for _, tc := range []struct {
		name      string
		harnesses any
		present   bool
	}{
		{"omitted_harnesses", nil, false},
		{"null_harnesses", nil, true},
		{"empty_harnesses", []string{}, true},
		{"whitespace_csv_harnesses", []string{" , "}, true},
		{"codex_only", []string{"codex"}, true},
		{"claude_only", []string{"claude"}, true},
		{"codex_and_claude_csv", []string{"codex, claude"}, true},
	} {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			doc := map[string]any{"allow_local_tcp_listen": true}
			for k, v := range base {
				doc[k] = v
			}
			if tc.present {
				doc["harnesses"] = tc.harnesses
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			_, err = DecodeSeatConfig(raw, 0)
			assertSeatErrCode(t, err, ErrCodeLocalTCPListenRequiresHarness, 2)
		})
	}

	// Programmatic struct validation bypassing DecodeSeatConfig MUST also fail closed.
	progBad := SeatConfig{
		Version:             SeatConfigSchemaVersion,
		Seat:                "tcptest",
		User:                "hw-tcptest",
		Home:                "/opt/haligward/seats/tcptest",
		Group:               DefaultIPCGroup,
		Harnesses:           []string{"codex"},
		AllowLocalTCPListen: true,
	}
	assertSeatErrCode(t, progBad.Validate(sctx), ErrCodeLocalTCPListenRequiresHarness, 2)

	// Positive: explicit allow_local_tcp_listen=true + normalized eligible harness (case, whitespace, CSV, canonical ID).
	for _, harnesses := range [][]string{
		{"agy"},
		{" AGY "},
		{"antigravity"},
		{"codex, agy"},
		{"claude", " AntiGravity "},
	} {
		t.Run("accept/"+strings.Join(harnesses, "_"), func(t *testing.T) {
			doc := map[string]any{
				"allow_local_tcp_listen": true,
				"harnesses":              harnesses,
			}
			for k, v := range base {
				doc[k] = v
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := DecodeSeatConfig(raw, 0)
			if err != nil {
				t.Fatalf("DecodeSeatConfig(%v) failed: %v", harnesses, err)
			}
			cfg = cfg.WithDefaults()
			if !cfg.AllowLocalTCPListen {
				t.Fatal("expected AllowLocalTCPListen=true")
			}
			if err := cfg.Validate(sctx); err != nil {
				t.Fatalf("Validate(%v) failed: %v", harnesses, err)
			}
		})
	}
}

func TestV1OptedInLocalTCPListenUpAdmissionStatusAndPendingRevocationBlock(t *testing.T) {
	f := newNativeFixture(t)
	o := f.liveOptions()
	manifestPath := filepath.Join(f.registry, f.seat+".json")
	cfg, err := LoadSeatConfig(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Harnesses = []string{"agy"}
	cfg.AllowLocalTCPListen = true
	nativeJSON(t, manifestPath, cfg)

	claimsDir := filepath.Join(filepath.Dir(f.registry), "claims")
	started := false
	o.ClaimsDir = claimsDir
	o.SharedBinDir = f.bin
	o.ListUIDPIDs = func(uint32) ([]int, error) {
		if !started {
			return nil, nil
		}
		return []int{31, 32}, nil
	}
	o.Runner = nativeRunner(func(_ context.Context, s ExecSpec) ExecResult {
		if s.Binary == "pfctl" || strings.HasSuffix(s.Binary, "/pfctl") || s.Binary == seatfirewall.SandboxExecBinary {
			return ExecResult{ExitCode: 0}
		}
		for _, a := range s.Args {
			if a == seatfirewall.SandboxExecBinary {
				started = true
				nativeSocket(t, f.socket)
				return ExecResult{Stdout: `{"host_pid":31}`}
			}
		}
		if !started {
			return ExecResult{ExitCode: 1, Stderr: "not running"}
		}
		return ExecResult{Stdout: `{"code":"ok","state":{"runner_pid":32,"input_state":"idle"}}`}
	})

	ctx := context.Background()
	b, err := SeatUp(ctx, o)
	if err != nil || !b.OK || len(b.Seats) != 1 || !b.Seats[0].Sandbox.AllowLocalTCPListen {
		t.Fatalf("expected opted-in SeatUp success with AllowLocalTCPListen=true, got %+v err=%v", b, err)
	}
	if !strings.Contains(RenderSeatUpBatch(b), "local_tcp_listen=true") {
		t.Fatalf("RenderSeatUpBatch missing local_tcp_listen=true:\n%s", RenderSeatUpBatch(b))
	}

	profilePath := filepath.Join(f.sandbox, f.seat+".sb")
	rawSB, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawSB), `(allow network-bind (local tcp4 "localhost:*"))`) ||
		!strings.Contains(string(rawSB), `(allow network-inbound (local tcp4 "localhost:*"))`) {
		t.Fatalf("published opted-in .sb missing local tcp4 listen pair:\n%s", string(rawSB))
	}
	// Legacy ValidateRules MUST fail closed on opted-in profile.
	if err := seatfirewall.NewMacOSSeatbeltBackend().ValidateRules(uint32(f.uid), string(rawSB)); err == nil {
		t.Fatal("ValidateRules unexpectedly accepted opted-in local tcp4 listen profile")
	}

	// Authenticated launch state MUST bind AllowLocalTCPListen=true.
	ld, err := openSeatLockDir(ctx, f.lock, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := readSeatLaunchState(ld, f.seat)
	_ = ld.Close()
	if err != nil || !st.AllowLocalTCPListen {
		t.Fatalf("expected seatLaunchState.AllowLocalTCPListen=true, got %+v err=%v", st, err)
	}

	// Registered v1 SeatAdmission MUST pass without tripping legacy ValidateRules (Gate-1 P1-3).
	if runtime.GOOS == "darwin" {
		adm, aerr := acquireSeatSandboxLaunchCore(f.seat, uint32(f.uid), f.sandbox, f.registry, claimsDir, 0, f.lock, nil, false, 0, &http.Client{})
		if aerr != nil {
			t.Fatalf("opted-in v1 SeatAdmission failed: %v", aerr)
		}
		adm.Close()
	}

	// SeatStatus MUST report AllowLocalTCPListen=true and surface it in human rendering.
	stBatch, err := SeatStatus(ctx, SeatStatusOptions{
		Seat:         f.seat,
		RegistryDir:  f.registry,
		SandboxDir:   f.sandbox,
		LockDir:      f.lock,
		ClaimsDir:    claimsDir,
		SharedBinDir: f.bin,
		Safety:       o.Safety,
		Runner:       o.Runner,
		GetEUID:      o.GetEUID,
		LookupGroups: o.LookupGroups,
		SandboxCheck: o.SandboxCheck,
		PeerIdentity: o.PeerIdentity,
		ListUIDPIDs:  o.ListUIDPIDs,
		ProcessInfo:  o.ProcessInfo,
	})
	if err != nil || !stBatch.OK || !stBatch.Seats[0].Sandbox.AllowLocalTCPListen {
		t.Fatalf("SeatStatus failed: %+v err=%v", stBatch, err)
	}
	if !strings.Contains(RenderSeatStatusBatch(stBatch), "local_tcp_listen=true") {
		t.Fatalf("RenderSeatStatusBatch missing local_tcp_listen=true:\n%s", RenderSeatStatusBatch(stBatch))
	}

	// Durable pending revocation claim MUST block stale reactivation via SeatUp AND SeatAdmission (Gate-1 P1-6).
	if err := writePendingClaim(claimsDir, PendingSeatClaim{
		SchemaVersion:          pendingClaimSchema,
		OperationID:            "op-revoke-test",
		Seat:                   f.seat,
		OperatorUID:            501,
		ListenPort:             f.port,
		ReservedProxyDir:       filepath.Dir(f.ready),
		RevokingLocalTCPListen: true,
	}, true); err != nil {
		t.Fatal(err)
	}
	blockedUp, _ := SeatUp(ctx, o)
	if blockedUp.OK || !strings.Contains(blockedUp.Seats[0].Error, ErrCodeLocalTCPListenRevocationPending) {
		t.Fatalf("expected SeatUp blocked by RevokingLocalTCPListen claim, got %+v", blockedUp)
	}
	if runtime.GOOS == "darwin" {
		if adm, aerr := acquireSeatSandboxLaunchCore(f.seat, uint32(f.uid), f.sandbox, f.registry, claimsDir, 0, f.lock, nil, false, 0, &http.Client{}); aerr == nil {
			adm.Close()
			t.Fatal("expected SeatAdmission blocked by RevokingLocalTCPListen claim")
		} else if !strings.Contains(aerr.Error(), ErrCodeLocalTCPListenRevocationPending) {
			t.Fatalf("unexpected SeatAdmission revocation error: %v", aerr)
		}
	}
}

func TestV2ApplyTimelyLocalTCPListenRevocationOnWaitingStates(t *testing.T) {
	ctx := context.Background()

	installMockAgy := func(env *v2TestEnv) {
		if err := os.WriteFile(filepath.Join(env.dirs.SharedBinDir, "agy"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("revoke_stops_prior_generation_before_awaiting_dependency", func(t *testing.T) {
		env := setupV2TestEnv(t, "revdep")
		installMockAgy(env)
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = true
		env.writeConfig()
		env.startEndpointSocket()
		env.convergeMockProxy("22222222222222222222222222222222")

		mockRunning := false
		// Dry-run MUST display allow_local_tcp_listen=true.
		dryOpts := env.applyOptions(&mockRunning)
		dryOpts.DryRun = true
		dryRep, err := ApplySeatV2(ctx, dryOpts)
		if err != nil || !dryRep.OK || len(dryRep.Steps) == 0 || !strings.Contains(dryRep.Steps[0].Detail, "allow_local_tcp_listen=true") {
			t.Fatalf("expected dry-run allow_local_tcp_listen=true, got rep=%+v err=%v", dryRep, err)
		}

		// Converge initial generation with allow_local_tcp_listen=true.
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK || !mockRunning {
			t.Fatalf("initial apply failed: rep=%+v err=%v running=%t", rep1, err, mockRunning)
		}

		// Remove external endpoint socket AND revoke allow_local_tcp_listen=false.
		if env.epLn != nil {
			_ = env.epLn.Close()
		}
		_ = os.Remove(env.epSock)
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()

		rep2, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)
		if mockRunning {
			t.Fatal("expected prior allow_local_tcp_listen=true generation stopped BEFORE awaiting_dependency")
		}
		if !strings.Contains(err.Error(), "effective_allow_local_tcp_listen=false pending_allow_local_tcp_listen=false") {
			t.Fatalf("missing effective/pending revocation detail in WaitingError: %v", err)
		}
		// Durable claim MUST record RevokingLocalTCPListen=true while waiting.
		claim, cexists, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
		if cerr != nil || !cexists || !claim.RevokingLocalTCPListen {
			t.Fatalf("expected durable RevokingLocalTCPListen=true claim, exists=%t claim=%+v err=%v", cexists, claim, cerr)
		}
		// Old .sb profile and launch state MUST have been cleared by verified teardown.
		if _, statErr := os.Lstat(filepath.Join(env.dirs.SandboxDir, env.cfg.Seat+".sb")); !os.IsNotExist(statErr) {
			t.Fatalf("expected old .sb profile removed on revocation teardown, err=%v", statErr)
		}
		if rep2.Status != "awaiting_dependency" {
			t.Fatalf("unexpected report status: %+v", rep2)
		}
	})

	t.Run("revoke_stops_prior_generation_before_awaiting_proxy", func(t *testing.T) {
		env := setupV2TestEnv(t, "revprx")
		installMockAgy(env)
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = true
		env.writeConfig()
		env.startEndpointSocket()
		env.convergeMockProxy("33333333333333333333333333333333")

		mockRunning := false
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK || !mockRunning {
			t.Fatalf("initial apply failed: rep=%+v err=%v", rep1, err)
		}

		// Make proxy unconverged AND revoke allow_local_tcp_listen=false.
		env.proxyUp = false
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()

		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeAwaitingProxy, 3)
		if mockRunning {
			t.Fatal("expected prior allow_local_tcp_listen=true generation stopped BEFORE awaiting_proxy")
		}
		if !strings.Contains(err.Error(), "effective_allow_local_tcp_listen=false pending_allow_local_tcp_listen=false") {
			t.Fatalf("missing effective/pending revocation detail: %v", err)
		}
		claim, cexists, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
		if cerr != nil || !cexists || !claim.RevokingLocalTCPListen {
			t.Fatalf("expected durable RevokingLocalTCPListen=true claim, exists=%t claim=%+v err=%v", cexists, claim, cerr)
		}
	})

	t.Run("expand_false_to_true_keeps_effective_false_while_waiting", func(t *testing.T) {
		env := setupV2TestEnv(t, "expdep")
		installMockAgy(env)
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()
		env.startEndpointSocket()
		env.convergeMockProxy("44444444444444444444444444444444")

		mockRunning := false
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK || !mockRunning {
			t.Fatalf("initial apply failed: rep=%+v err=%v", rep1, err)
		}

		if env.epLn != nil {
			_ = env.epLn.Close()
		}
		_ = os.Remove(env.epSock)
		env.cfg.AllowLocalTCPListen = true
		env.writeConfig()

		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)
		if !mockRunning {
			t.Fatal("expected prior default-off generation left running when awaiting expansion dependency")
		}
		if !strings.Contains(err.Error(), "effective_allow_local_tcp_listen=false pending_allow_local_tcp_listen=true") {
			t.Fatalf("missing effective/pending expansion detail: %v", err)
		}
		claim, cexists, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
		if cerr != nil || !cexists || claim.RevokingLocalTCPListen {
			t.Fatalf("expected RevokingLocalTCPListen=false on expansion, exists=%t claim=%+v err=%v", cexists, claim, cerr)
		}
	})

	t.Run("revoke_without_launch_state_enforces_zero_pids_before_stage3", func(t *testing.T) {
		env := setupV2TestEnv(t, "revnost")
		installMockAgy(env)
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = true
		env.writeConfig()
		env.startEndpointSocket()
		env.convergeMockProxy("55555555555555555555555555555555")

		mockRunning := false
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK {
			t.Fatalf("initial apply failed: rep=%+v err=%v", rep1, err)
		}
		// Simulate missing launch state while an opted-in registered manifest remains on disk.
		if err := os.Remove(filepath.Join(env.dirs.LockDir, env.cfg.Seat+".state.json")); err != nil {
			t.Fatalf("removing launch state: %v", err)
		}
		// Revoke allow_local_tcp_listen AND make Stage 3 SyncBins impossible to prove zero-PID check runs BEFORE Stage 3!
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()

		// Remove preinstalled mock agy binary so Stage 3 SyncBins MUST invoke OperatorLookPath if entered!
		if err := os.Remove(filepath.Join(env.dirs.SharedBinDir, "agy")); err != nil {
			t.Fatalf("removing mock agy: %v", err)
		}
		opts := env.applyOptions(&mockRunning)
		opts.ListUIDPIDs = func(uid uint32) ([]int, error) {
			return []int{424242}, nil
		}
		stage3Lookups := 0
		origLook := opts.OperatorLookPath
		opts.OperatorLookPath = func(binary string) string {
			stage3Lookups++
			if origLook != nil {
				return origLook(binary)
			}
			return ""
		}
		repFail, err := ApplySeatV2(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "revoking allow_local_tcp_listen") || !strings.Contains(err.Error(), "424242") {
			t.Fatalf("expected pre-Stage-3 zero-PID refusal when launch state absent, got: %v", err)
		}
		if stage3Lookups != 0 {
			t.Fatalf("expected Stage 3 SyncBins not to execute before zero-PID check passed, got %d lookups", stage3Lookups)
		}
		for _, st := range repFail.Steps {
			if st.Name == "sync_bins" || st.Name == "revoked_local_tcp_listen_zero_pids" {
				t.Fatalf("unexpected step %q recorded on pre-Stage-3 zero-PID refusal: %+v", st.Name, repFail.Steps)
			}
		}

		// Restore mock agy and confirm 0 PIDs: pre-Stage-3 zero-PID verification step MUST precede sync_bins!
		installMockAgy(env)
		if env.epLn != nil {
			_ = env.epLn.Close()
		}
		_ = os.Remove(env.epSock)
		opts2 := env.applyOptions(&mockRunning)
		opts2.ListUIDPIDs = func(uid uint32) ([]int, error) { return nil, nil }
		rep2, err := ApplySeatV2(ctx, opts2)
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)
		zeroIdx, syncIdx := -1, -1
		for idx, st := range rep2.Steps {
			if st.Name == "revoked_local_tcp_listen_zero_pids" && st.Status == "verified" {
				zeroIdx = idx
			}
			if st.Name == "sync_bins" {
				syncIdx = idx
			}
		}
		if zeroIdx < 0 || syncIdx < 0 || zeroIdx >= syncIdx {
			t.Fatalf("expected revoked_local_tcp_listen_zero_pids (idx=%d) strictly before sync_bins (idx=%d), steps=%+v", zeroIdx, syncIdx, rep2.Steps)
		}
	})

	t.Run("revoke_without_resolvable_uid_refuses_before_stage3", func(t *testing.T) {
		env := setupV2TestEnv(t, "revnouid")
		installMockAgy(env)
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = true
		env.writeConfig()
		env.startEndpointSocket()
		env.convergeMockProxy("77777777777777777777777777777777")

		mockRunning := false
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK {
			t.Fatalf("initial apply failed: rep=%+v err=%v", rep1, err)
		}
		// Remove launch state and clear CreatedUID in opRec, then simulate unresolved OS account lookup!
		if err := os.Remove(filepath.Join(env.dirs.LockDir, env.cfg.Seat+".state.json")); err != nil {
			t.Fatal(err)
		}
		opRec, hasOp, opErr := readOpRecord(env.dirs.OpsDir, env.cfg.Seat)
		if opErr != nil || !hasOp {
			t.Fatalf("readOpRecord: hasOp=%t err=%v", hasOp, opErr)
		}
		opRec.CreatedUID = 0
		if err := writeOpRecord(env.dirs.OpsDir, opRec, true); err != nil {
			t.Fatal(err)
		}
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()

		opts := env.applyOptions(&mockRunning)
		origLookup := opts.Safety.LookupUser
		opts.Safety.LookupUser = func(name string) UserAccount {
			if name == env.cfg.User {
				return UserAccount{Exists: false, Username: name}
			}
			return origLookup(name)
		}
		repFail, err := ApplySeatV2(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "did not resolve to a valid OS UID") {
			t.Fatalf("expected fail-closed refusal on unresolvable prior UID during revocation, got rep=%+v err=%v", repFail, err)
		}
		for _, st := range repFail.Steps {
			if st.Name == "sync_bins" || st.Name == "revoked_local_tcp_listen_zero_pids" {
				t.Fatalf("unexpected step %q recorded when UID set was empty: %+v", st.Name, repFail.Steps)
			}
		}
	})

	t.Run("custom_claims_dir_revocation_blocks_standalone_up_and_admission", func(t *testing.T) {
		env := setupV2TestEnv(t, "revcust")
		// Customize BOTH OpsDir AND ClaimsDir to completely nonstandard paths (neither sibling to RegistryDir!).
		customOps := filepath.Join(env.root, "nonstandard-ops-dir")
		customClaims := filepath.Join(env.root, "nonstandard-claims-dir")
		if err := os.MkdirAll(customOps, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(customClaims, 0o755); err != nil {
			t.Fatal(err)
		}
		env.dirs.OpsDir = customOps
		env.dirs.ClaimsDir = customClaims
		env.userExist = true
		installMockAgy(env)
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = true
		env.writeConfig()
		env.startEndpointSocket()
		env.convergeMockProxy("66666666666666666666666666666666")

		mockRunning := false
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK {
			t.Fatalf("initial apply with custom ops+claims dirs failed: rep=%+v err=%v", rep1, err)
		}

		// Trigger revocation -> awaiting_dependency: teardown deletes <seat>.state.json while
		// <seat>.dirs.json remains root-private in LockDir, pointing to nonstandard ops + claims dirs!
		if env.epLn != nil {
			_ = env.epLn.Close()
		}
		_ = os.Remove(env.epSock)
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)

		// Confirm launch state was removed by teardown, default sibling dirs have NO records,
		// and only nonstandard customOps/customClaims hold the durable op record + claim.
		if _, stErr := os.Lstat(filepath.Join(env.dirs.LockDir, env.cfg.Seat+".state.json")); !os.IsNotExist(stErr) {
			t.Fatalf("expected launch state removed after revocation teardown, err=%v", stErr)
		}
		defaultSiblingOps := filepath.Join(filepath.Dir(env.dirs.RegistryDir), ".ops")
		if _, ok, _ := readOpRecord(defaultSiblingOps, env.cfg.Seat); ok {
			t.Fatalf("expected no op record in default sibling dir %s", defaultSiblingOps)
		}
		defaultSiblingClaims := filepath.Join(filepath.Dir(env.dirs.RegistryDir), "claims")
		if _, ok, _ := readPendingClaim(defaultSiblingClaims, env.cfg.Seat); ok {
			t.Fatalf("expected no claim in default sibling dir %s", defaultSiblingClaims)
		}
		if c, ok, cerr := readPendingClaim(customClaims, env.cfg.Seat); cerr != nil || !ok || !c.RevokingLocalTCPListen {
			t.Fatalf("expected revocation claim in customClaims %s, ok=%t err=%v", customClaims, ok, cerr)
		}

		// Standalone SeatUp WITHOUT passing OpsDir or ClaimsDir MUST reconcile via <LockDir>/<seat>.dirs.json and fail closed!
		upSafety := env.applyOptions(&mockRunning).Safety
		blockedUp, _ := SeatUp(ctx, SeatUpOptions{
			Seat:         env.cfg.Seat,
			RegistryDir:  env.dirs.RegistryDir,
			SandboxDir:   env.dirs.SandboxDir,
			LockDir:      env.dirs.LockDir,
			SharedBinDir: env.dirs.SharedBinDir,
			Verify:       false,
			Safety:       upSafety,
			GetEUID:      func() int { return 0 },
		})
		if blockedUp.OK || len(blockedUp.Seats) == 0 || !strings.Contains(blockedUp.Seats[0].Error, ErrCodeLocalTCPListenRevocationPending) {
			t.Fatalf("expected standalone SeatUp blocked via reconciled custom claims dir, got %+v", blockedUp)
		}

		// Standalone SeatAdmission WITHOUT passing ClaimsDir MUST ALSO reconcile and fail closed!
		if runtime.GOOS == "darwin" {
			sbPath := filepath.Join(env.dirs.SandboxDir, env.cfg.Seat+".sb")
			if err := os.WriteFile(sbPath, []byte("(version 1)\n(deny default)\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			adm, admitErr := acquireSeatSandboxLaunchWithLock(env.cfg.Seat, uint32(env.seatUID), env.dirs.SandboxDir, env.dirs.RegistryDir, 0, env.dirs.LockDir, nil)
			if adm != nil {
				adm.Close()
			}
			assertSeatErrCode(t, admitErr, ErrCodeLocalTCPListenRevocationPending, 2)
		}
	})

	t.Run("interrupted_initial_publication_persists_dir_binding_before_claim", func(t *testing.T) {
		env := setupV2TestEnv(t, "revinit")
		customOps := filepath.Join(env.root, "init-custom-ops")
		customClaims := filepath.Join(env.root, "init-custom-claims")
		if err := os.MkdirAll(customOps, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(customClaims, 0o755); err != nil {
			t.Fatal(err)
		}
		env.dirs.OpsDir = customOps
		env.dirs.ClaimsDir = customClaims
		env.userExist = true
		installMockAgy(env)
		// Seed a prior opted-in registered manifest on disk WITHOUT any prior Apply run
		// (so NO .dirs.json, NO .state.json, and NO .op.json exist yet!).
		priorCfg := env.cfg
		priorCfg.Harnesses = []string{"agy"}
		priorCfg.AllowLocalTCPListen = true
		priorRaw, err := json.MarshalIndent(priorCfg, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.RegistryDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.SandboxDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json"), append(priorRaw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		// Revoke allow_local_tcp_listen=false on first Apply, and block right after Stage 2 via live PID!
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()
		mockRunning := false
		opts := env.applyOptions(&mockRunning)
		opts.ListUIDPIDs = func(uid uint32) ([]int, error) { return []int{77777}, nil }
		_, err = ApplySeatV2(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "77777") {
			t.Fatalf("expected revocation blocked on live PID after Stage 2, got: %v", err)
		}
		// Simulate crash before .op.json was written by removing .op.json while keeping .dirs.json + claim!
		_ = os.Remove(filepath.Join(customOps, env.cfg.Seat+".op.json"))
		// Verify <LockDir>/<seat>.dirs.json was persisted BEFORE claim publication and still blocks standalone SeatUp + admission!
		upSafety := env.applyOptions(&mockRunning).Safety
		blockedUp, _ := SeatUp(ctx, SeatUpOptions{
			Seat:         env.cfg.Seat,
			RegistryDir:  env.dirs.RegistryDir,
			SandboxDir:   env.dirs.SandboxDir,
			LockDir:      env.dirs.LockDir,
			SharedBinDir: env.dirs.SharedBinDir,
			Verify:       false,
			Safety:       upSafety,
			GetEUID:      func() int { return 0 },
		})
		if blockedUp.OK || len(blockedUp.Seats) == 0 || !strings.Contains(blockedUp.Seats[0].Error, ErrCodeLocalTCPListenRevocationPending) {
			t.Fatalf("expected SeatUp blocked after interrupted initial publication, got %+v", blockedUp)
		}
		if runtime.GOOS == "darwin" {
			sbPath := filepath.Join(env.dirs.SandboxDir, env.cfg.Seat+".sb")
			if err := os.WriteFile(sbPath, []byte("(version 1)\n(deny default)\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			adm, admitErr := acquireSeatSandboxLaunchWithLock(env.cfg.Seat, uint32(env.seatUID), env.dirs.SandboxDir, env.dirs.RegistryDir, 0, env.dirs.LockDir, nil)
			if adm != nil {
				adm.Close()
			}
			assertSeatErrCode(t, admitErr, ErrCodeLocalTCPListenRevocationPending, 2)
		}
	})

	t.Run("distinct_unresolved_prior_manifest_user_refuses_even_when_replacement_user_resolves", func(t *testing.T) {
		env := setupV2TestEnv(t, "revdiffu")
		installMockAgy(env)
		// Seed a prior opted-in registered manifest with a DIFFERENT user that does NOT resolve!
		priorCfg := env.cfg
		priorCfg.User = "hw-prior-gone"
		priorCfg.Harnesses = []string{"agy"}
		priorCfg.AllowLocalTCPListen = true
		priorRaw, err := json.MarshalIndent(priorCfg, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(env.dirs.RegistryDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json"), append(priorRaw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		// Desired replacement config revokes allow_local_tcp_listen with env.cfg.User (which DOES resolve!).
		env.cfg.Harnesses = []string{"agy"}
		env.cfg.AllowLocalTCPListen = false
		env.writeConfig()

		mockRunning := false
		opts := env.applyOptions(&mockRunning)
		origLookup := opts.Safety.LookupUser
		opts.Safety.LookupUser = func(name string) UserAccount {
			if name == "hw-prior-gone" {
				return UserAccount{Exists: false, Username: name}
			}
			return origLookup(name)
		}
		repFail, err := ApplySeatV2(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "hw-prior-gone") {
			t.Fatalf("expected refusal when distinct prior manifest user is unresolvable, got rep=%+v err=%v", repFail, err)
		}
		for _, st := range repFail.Steps {
			if st.Name == "sync_bins" || st.Name == "revoked_local_tcp_listen_zero_pids" {
				t.Fatalf("unexpected step %q recorded when prior user was unresolvable: %+v", st.Name, repFail.Steps)
			}
		}
	})
}

func TestProgrammaticResolveSeatPolicyRejectsOmittedHarnessesForLocalTCPListen(t *testing.T) {
	sctx := SafetyContext{
		CurrentUser:  "operator",
		OperatorHome: "/Users/operator",
		LookupUser: func(name string) UserAccount {
			return UserAccount{Exists: true, Username: name, UID: 599, GID: 20, HomeDir: "/opt/haligward/seats/progdemo"}
		},
	}
	cfg := SeatConfig{
		Version:             SeatConfigSchemaVersionV2,
		Seat:                "progdemo",
		User:                "progdemo",
		Home:                "/opt/haligward/seats/progdemo",
		AllowLocalTCPListen: true,
		// Harnesses intentionally omitted!
	}
	// WithDefaults MUST NOT silently inject DefaultHarnessNames() when AllowLocalTCPListen is true.
	withDef := cfg.WithDefaults()
	if len(withDef.Harnesses) != 0 {
		t.Fatalf("WithDefaults silently expanded Harnesses=%v for AllowLocalTCPListen=true", withDef.Harnesses)
	}
	if err := withDef.Validate(sctx); err == nil {
		t.Fatal("expected Validate to reject AllowLocalTCPListen=true with omitted harnesses")
	} else {
		assertSeatErrCode(t, err, ErrCodeLocalTCPListenRequiresHarness, 2)
	}
	// Programmatic resolveSeatPolicy MUST ALSO reject omitted/ineligible harnesses fail-closed.
	if _, err := resolveSeatPolicy(cfg, EffectiveDirs{}, nil); err == nil {
		t.Fatal("expected resolveSeatPolicy to reject AllowLocalTCPListen=true with omitted harnesses")
	} else {
		assertSeatErrCode(t, err, ErrCodeLocalTCPListenRequiresHarness, 2)
	}
	cfgCodex := cfg
	cfgCodex.Harnesses = []string{"codex"}
	if _, err := resolveSeatPolicy(cfgCodex, EffectiveDirs{}, nil); err == nil {
		t.Fatal("expected resolveSeatPolicy to reject AllowLocalTCPListen=true with codex-only harness")
	} else {
		assertSeatErrCode(t, err, ErrCodeLocalTCPListenRequiresHarness, 2)
	}
}
