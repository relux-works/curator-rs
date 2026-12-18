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
}
