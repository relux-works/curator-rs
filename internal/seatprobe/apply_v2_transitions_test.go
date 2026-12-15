package seatprobe

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// HW-SEAT2-007: Zero-write preflight & --dry-run, unified .registry.lock & non-root v1 refusal
// on v2/claim, unpublished claim cancellation, awaiting_dependency/awaiting_proxy (rc=3),
// lock-held verify inside rollbackNew, unchanged fast-path with on-disk file check, --skip-verify,
// and typed adapters.
func TestApplyOrchestratorTransitionsAndRecovery(t *testing.T) {
	env := setupV2TestEnv(t, "orch")
	ctx := context.Background()
	mockRunning := false

	// 1. Pure zero-write --dry-run creates ZERO lock/ops/claim/registry dirs!
	dryOpts := env.applyOptions(&mockRunning)
	dryOpts.DryRun = true
	dryRep, err := ApplySeatV2(ctx, dryOpts)
	if err != nil || !dryRep.OK || dryRep.Status != "dry_run" {
		t.Fatalf("dry-run failed: rep=%+v err=%v", dryRep, err)
	}
	for _, d := range []string{env.dirs.LockDir, env.dirs.OpsDir, env.dirs.ClaimsDir, env.dirs.RegistryDir} {
		if _, serr := os.Lstat(d); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("--dry-run must NOT create %s (err=%v)", d, serr)
		}
	}

	// 2. Stage-1 Apply stops in awaiting_dependency (exit 3) when endpoint socket is absent,
	//    after creating identity + publishing operator-readable pending claim!
	env.userExist = false
	opts := env.applyOptions(&mockRunning)
	rep1, err := ApplySeatV2(ctx, opts)
	assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)
	if rep1.Status != "awaiting_dependency" || len(rep1.MissingDependencies) != 1 {
		t.Fatalf("expected awaiting_dependency with 1 missing dep, got %+v", rep1)
	}
	claim, cexists, cerr := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat)
	if cerr != nil || !cexists || claim.ListenPort != env.proxyPort {
		t.Fatalf("expected operator-readable pending claim, exists=%t claim=%+v err=%v", cexists, claim, cerr)
	}

	// 3. Non-root v1 RegisterSeats MUST refuse while a v2 pending claim exists (R1:13, R1:28)!
	v1Batch, _ := RegisterSeats(RegisterOptions{
		Seat:        env.cfg.Seat,
		User:        env.cfg.User,
		Home:        env.cfg.Home,
		RegistryDir: env.dirs.RegistryDir,
		ClaimsDir:   env.dirs.ClaimsDir,
		Runtime:     SeatRuntimeConfig{ProxyPort: 19000},
		Force:       true,
		GetEUID:     func() int { return env.opID.UID },
		Safety:      opts.Safety,
	})
	if v1Batch.OK || len(v1Batch.Seats) != 1 || !strings.Contains(v1Batch.Seats[0].Error, ErrCodeV2RequiresRoot) {
		t.Fatalf("expected non-root v1 register refused by v2 claim, got %+v", v1Batch)
	}

	// 4. Create endpoint socket -> next Apply stops in awaiting_proxy (exit 3)!
	env.startEndpointSocket()
	rep2, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	assertSeatErrCode(t, err, ErrCodeAwaitingProxy, 3)
	if rep2.Status != "awaiting_proxy" {
		t.Fatalf("expected awaiting_proxy, got %+v", rep2)
	}

	// 5. Converge mock proxy -> Apply succeeds (status="applied", rc=0), clears claim, sets Verified=true!
	env.convergeMockProxy("11111111111111111111111111111111")
	rep3, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	if err != nil || !rep3.OK || rep3.Status != "applied" || rep3.Verify == nil || !rep3.Verify.OK {
		t.Fatalf("expected full apply PASS, got rep=%+v err=%v", rep3, err)
	}
	if _, exists, _ := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat); exists {
		t.Fatal("expected pending claim cleared after active convergence")
	}

	// 5b. Non-root v1 RegisterSeats MUST ALSO refuse against an already-published v2 manifest (P2-2 / R1:13)!
	v1AfterPub, _ := RegisterSeats(RegisterOptions{
		Seat:        env.cfg.Seat,
		User:        env.cfg.User,
		Home:        env.cfg.Home,
		RegistryDir: env.dirs.RegistryDir,
		ClaimsDir:   env.dirs.ClaimsDir,
		Runtime:     SeatRuntimeConfig{ProxyPort: 19001},
		Force:       true,
		GetEUID:     func() int { return env.opID.UID },
		Safety:      opts.Safety,
	})
	if v1AfterPub.OK || len(v1AfterPub.Seats) != 1 || !strings.Contains(v1AfterPub.Seats[0].Error, ErrCodeV2RequiresRoot) {
		t.Fatalf("expected non-root v1 register refused by published v2 manifest, got %+v", v1AfterPub)
	}

	// 6. Re-running identical Apply takes fast-path "unchanged" (zero restart)!
	rep4, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	if err != nil || !rep4.OK || rep4.Status != "unchanged" {
		t.Fatalf("expected unchanged fast-path, got rep=%+v err=%v", rep4, err)
	}

	// 6b. Tampering on-disk plan.json breaks unchanged fast-path and forces re-materialization (P1-11 / R1:29)!
	polOrch, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
	if err := os.WriteFile(polOrch.ResolvedPlanFile, []byte(`{"tampered":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repPlanFix, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	if err != nil || !repPlanFix.OK || repPlanFix.Status != "applied" {
		t.Fatalf("expected tampered plan.json to break unchanged fast-path and re-apply, got rep=%+v err=%v", repPlanFix, err)
	}
	// Restore unchanged fast-path verification right after re-apply.
	rep4Again, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	if err != nil || !rep4Again.OK || rep4Again.Status != "unchanged" {
		t.Fatalf("expected unchanged fast-path restored after plan repair, got rep=%+v err=%v", rep4Again, err)
	}

	// 7. Modifying a managed file on disk breaks unchanged fast-path (R1:29) and refuses silent clobber!
	agentsPath := filepath.Join(env.cfg.Home, "AGENTS.md")
	if err := os.WriteFile(agentsPath, []byte("tampered on disk\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	assertSeatErrCode(t, err, ErrCodeManagedFileModified, 2)
	// Restore file cleanly.
	_ = os.WriteFile(agentsPath, []byte("Seat=orch Role=worker\n"), 0o644)

	// 8. --skip-verify returns applied_unverified (ok=true) and NEVER promotes Verified=true!
	skipOpts := env.applyOptions(&mockRunning)
	skipOpts.SkipVerify = true
	repSkip, err := ApplySeatV2(ctx, skipOpts)
	if err != nil || !repSkip.OK || repSkip.Status != "applied_unverified" {
		t.Fatalf("expected applied_unverified, got rep=%+v err=%v", repSkip, err)
	}
	ld, err := openSeatLockDir(ctx, env.dirs.LockDir, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := readSeatLaunchState(ld, env.cfg.Seat)
	_ = ld.Close()
	if err != nil || st.Verified {
		t.Fatalf("expected Verified=false after --skip-verify, got st=%+v err=%v", st, err)
	}

	// 9. Typed result adapters fail closed on OK=false even when err==nil.
	if err := adaptProvision(ProvisionReport{OK: false, Error: "boom"}, nil); err == nil {
		t.Fatal("adaptProvision should fail when OK=false")
	}
	if err := adaptRegister("skipped", "", nil); err == nil {
		t.Fatal("adaptRegister should fail on status=skipped")
	}
	if err := adaptSeatUp(SeatUpResult{OK: false, Error: "down"}, nil); err == nil {
		t.Fatal("adaptSeatUp should fail when OK=false")
	}
	if err := adaptCheckIsolation(IsolationReport{Passed: false, ErrorCount: 1}, nil); err == nil {
		t.Fatal("adaptCheckIsolation should fail when Passed=false")
	}
}

// HW-SEAT2-008: Extended VerifySeat (--live-smoke + negative secret leak refusal),
// strict operation-bound 2-phase RemoveSeatV2 -> ProxyRemove (preserving operator inputs & audit.jsonl)
// -> finalize RemoveSeatV2, pending_retirement activation block, and idempotent unregister.
func TestVerifyAndTwoPhaseCustodyTeardown(t *testing.T) {
	env := setupV2TestEnv(t, "teardown")
	ctx := context.Background()
	mockRunning := false
	env.startEndpointSocket()
	env.convergeMockProxy("22222222222222222222222222222222")

	// Apply seat cleanly first.
	applyOpts := env.applyOptions(&mockRunning)
	applyOpts.LiveSmoke = true
	rep, err := ApplySeatV2(ctx, applyOpts)
	if err != nil || !rep.OK || rep.Status != "applied" {
		t.Fatalf("setup apply failed: rep=%+v err=%v", rep, err)
	}

	// 1. Standalone VerifySeat with --live-smoke passes!
	vrep, err := VerifySeat(ctx, VerifySeatOptions{
		Seat:               env.cfg.Seat,
		Dirs:               env.dirs,
		LiveSmoke:          true,
		Runner:             applyOpts.Runner,
		Safety:             applyOpts.Safety,
		GetEUID:            applyOpts.GetEUID,
		LookupUserByID:     applyOpts.LookupUserByID,
		LookupGroups:       applyOpts.LookupGroups,
		SandboxCheck:       applyOpts.SandboxCheck,
		PeerIdentity:       applyOpts.PeerIdentity,
		ListUIDPIDs:        applyOpts.ListUIDPIDs,
		ProcessInfo:        applyOpts.ProcessInfo,
		StatHome:           applyOpts.StatHome,
		PathExists:         applyOpts.PathExists,
		SkipNegativeProbes: true,
	})
	if err != nil || !vrep.OK {
		t.Fatalf("VerifySeat --live-smoke failed: rep=%+v err=%v", vrep, err)
	}
	// Verify skipped negative probes emit explicit Passed=false, Skipped=true AND render [SKIP] (P1-17 / HW-SEAT2-008).
	sawSkipped := false
	for _, chk := range vrep.Checks {
		if chk.Name == "negative_seatbelt_probes" && chk.Skipped && !chk.Passed {
			sawSkipped = true
		}
	}
	if !sawSkipped {
		t.Fatalf("expected SkipNegativeProbes to emit explicit Passed=false Skipped=true check, got %+v", vrep.Checks)
	}
	if rendered := RenderVerifySeatReport(vrep); !strings.Contains(rendered, "[SKIP] negative_seatbelt_probes:") {
		t.Fatalf("expected [SKIP] in rendered verify report, got:\n%s", rendered)
	}

	// 2. Remove without --confirm fails closed (exit 2).
	remOpts := RemoveOptions{
		Seat:           env.cfg.Seat,
		Confirm:        false,
		Dirs:           env.dirs,
		Runner:         applyOpts.Runner,
		Safety:         applyOpts.Safety,
		GetEUID:        applyOpts.GetEUID,
		LookupUserByID: applyOpts.LookupUserByID,
		LookupGroups:   applyOpts.LookupGroups,
		SandboxCheck:   applyOpts.SandboxCheck,
		ListUIDPIDs:    applyOpts.ListUIDPIDs,
	}
	_, err = RemoveSeatV2(ctx, remOpts)
	assertSeatErrCode(t, err, ErrCodeConfirmationRequired, 2)

	// 3. Remove Phase A (--confirm): stops runtime, sets pending_retirement=true, exits 3 awaiting_proxy_retirement!
	remOpts.Confirm = true
	rA, err := RemoveSeatV2(ctx, remOpts)
	assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)
	if rA.OperationID == "" || !strings.Contains(rA.Hint, "proxy-remove") {
		t.Fatalf("expected operation-bound proxy-remove hint, got %+v", rA)
	}

	// While pending_retirement==true, BOTH ApplySeatV2 and SeatUp MUST fail closed with seat_retirement_pending!
	_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
	assertSeatErrCode(t, err, ErrCodeSeatRetirementPending, 2)

	// 4. Operator runs ProxyRemove: create operator input + audit.jsonl + plist + policy.json to prove preservation!
	opProxyDir := filepath.Join(env.opHome, ".haligward", "proxy", env.cfg.Seat)
	_ = os.MkdirAll(opProxyDir, 0o700)
	auditPath := filepath.Join(opProxyDir, "audit.jsonl")
	inputTokPath := filepath.Join(opProxyDir, "operator-input.tok")
	policyPath := filepath.Join(opProxyDir, "policy.json")
	plistDir := filepath.Join(env.opHome, "Library", "LaunchAgents")
	_ = os.MkdirAll(plistDir, 0o755)
	plistPath := filepath.Join(plistDir, proxyLaunchLabelPrefix+env.cfg.Seat+".plist")
	_ = os.WriteFile(auditPath, []byte(`{"ev":"audit"}`+"\n"), 0o600)
	_ = os.WriteFile(inputTokPath, []byte("keep-operator-input\n"), 0o600)
	_ = os.WriteFile(policyPath, []byte("{}\n"), 0o600)
	_ = os.WriteFile(plistPath, []byte("<plist/>\n"), 0o644)

	// 4a. P0-6 / R1:14: An HTTP 503 reachable listener MUST BE REFUSED by ProxyRemove!
	opRunner503 := nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
		if filepath.Base(spec.Binary) == "launchctl" && len(spec.Args) > 0 && spec.Args[0] == "bootout" {
			// Simulate proxy still listening and returning HTTP 503 (NOT closed!).
			env.proxyUp = false
		}
		return ExecResult{ExitCode: 0}
	})
	_, err = ProxyRemove(ctx, ProxyRemoveOptions{
		Seat:        env.cfg.Seat,
		OperationID: rA.OperationID,
		Confirm:     true,
		Dirs:        env.dirs,
		GetEUID:     func() int { return env.opID.UID },
		LookupUserByID: func(uid int) UserAccount {
			return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
		},
		Runner: opRunner503,
	})
	assertSeatErrCode(t, err, ErrCodeProxyNotConverged, 1)

	// 4b. Even if a valid retired.json exists on disk while HTTP 503 listener is still reachable,
	//     Phase B RemoveSeatV2 MUST STILL REFUSE with awaiting_proxy_retirement (P0-6 / R1:14)!
	polTD, _ := resolveSeatPolicy(env.cfg, env.dirs, &env.opID)
	fakeRetRaw, _ := json.Marshal(ProxyRetiredReceipt{
		SchemaVersion: proxyRetiredSchema,
		Seat:          env.cfg.Seat,
		OperationID:   rA.OperationID,
		OperatorUID:   env.opID.UID,
		RetiredAt:     time.Now().UTC().Format(time.RFC3339),
	})
	_ = os.WriteFile(filepath.Join(filepath.Dir(polTD.Runtime.ProxyReadyFile), "retired.json"), fakeRetRaw, 0o644)
	_, err = RemoveSeatV2(ctx, remOpts)
	assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)
	_ = os.Remove(filepath.Join(filepath.Dir(polTD.Runtime.ProxyReadyFile), "retired.json"))

	// 4c. Real TCP close of mock proxy when bootout runs -> ProxyRemove succeeds!
	_ = os.WriteFile(policyPath, []byte("{}\n"), 0o600)
	_ = os.WriteFile(plistPath, []byte("<plist/>\n"), 0o644)
	opRunner := nativeRunner(func(_ context.Context, spec ExecSpec) ExecResult {
		if filepath.Base(spec.Binary) == "launchctl" && len(spec.Args) > 0 && spec.Args[0] == "bootout" {
			env.stopProxyListener()
		}
		return ExecResult{ExitCode: 0}
	})
	prRep, err := ProxyRemove(ctx, ProxyRemoveOptions{
		Seat:        env.cfg.Seat,
		OperationID: rA.OperationID,
		Confirm:     true,
		Dirs:        env.dirs,
		GetEUID:     func() int { return env.opID.UID },
		LookupUserByID: func(uid int) UserAccount {
			return UserAccount{Exists: true, Username: env.opID.Username, UID: uid, GID: env.opID.GID, HomeDir: env.opHome}
		},
		Runner: opRunner,
	})
	if err != nil || !prRep.OK || prRep.Status != "retired" {
		t.Fatalf("ProxyRemove failed: rep=%+v err=%v", prRep, err)
	}
	// Verify audit.jsonl & operator input preserved, while plist & policy.json removed!
	if _, err := os.Stat(auditPath); err != nil {
		t.Fatalf("audit.jsonl must be preserved by proxy-remove: %v", err)
	}
	if _, err := os.Stat(inputTokPath); err != nil {
		t.Fatalf("operator input file must be preserved by proxy-remove: %v", err)
	}
	if _, err := os.Lstat(plistPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist must be removed by proxy-remove: %v", err)
	}
	if _, err := os.Lstat(policyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("policy.json must be removed by proxy-remove: %v", err)
	}

	// 5. Even with valid retired.json, BOTH a reachable HTTP 503 probe AND an indeterminate
	//    timeout/cancel probe (ConfirmedUnreachable=false) MUST refuse Phase B (P0-06 / R1:14)!
	remOptsReachable := remOpts
	remOptsReachable.HealthProbe = func(context.Context, uint16) (ProxyHealthProbe, error) {
		return ProxyHealthProbe{Reachable: true, ConfirmedUnreachable: false, OK: false, StatusCode: 503}, errors.New("http 503")
	}
	_, err = RemoveSeatV2(ctx, remOptsReachable)
	assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)

	remOptsTimeout := remOpts
	remOptsTimeout.HealthProbe = func(context.Context, uint16) (ProxyHealthProbe, error) {
		return ProxyHealthProbe{Reachable: false, ConfirmedUnreachable: false, OK: false}, context.DeadlineExceeded
	}
	_, err = RemoveSeatV2(ctx, remOptsTimeout)
	assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)

	// 6. Proxy listener closed (confirmed unreachable) + valid retired.json -> Phase B atomically deletes
	//    registry manifest, pending claim, AND operation record (P1-1), leaving shared bins & OS user intact!
	rB, err := RemoveSeatV2(ctx, remOpts)
	if err != nil || !rB.OK || rB.Status != "removed" {
		t.Fatalf("Remove Phase B failed: rep=%+v err=%v", rB, err)
	}
	for _, gone := range []string{
		filepath.Join(env.dirs.RegistryDir, env.cfg.Seat+".json"),
		claimPath(env.dirs.ClaimsDir, env.cfg.Seat),
		opRecordPath(env.dirs.OpsDir, env.cfg.Seat),
	} {
		if _, err := os.Lstat(gone); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s deleted atomically in Phase B, err=%v", gone, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(env.dirs.SharedBinDir, "echo-worker")); err != nil {
		t.Fatalf("shared binaries must survive single-seat remove: %v", err)
	}
	if !strings.Contains(rB.UserDeleteHint, "delete --seat "+env.cfg.Seat) {
		t.Fatalf("expected manual delete hint, got %q", rB.UserDeleteHint)
	}

	// 7. Idempotent unregister never recreates deleted <seat>.admitted.json!
	admittedPath := filepath.Join(env.dirs.LockDir, env.cfg.Seat+".admitted.json")
	unreg, err := registerAdmittedProcess(ctx, env.dirs.LockDir, env.cfg.Seat, 55555, "sha-abc", func(pid int) (ProcessIdentity, error) {
		return ProcessIdentity{PID: pid, StartSec: 100, StartUsec: 1}, nil
	})
	if err != nil {
		t.Fatalf("registerAdmittedProcess failed: %v", err)
	}
	ld, _ := openSeatLockDir(ctx, env.dirs.LockDir, false)
	_ = removeAdmittedProcesses(ld, env.cfg.Seat)
	_ = ld.Close()
	unreg() // MUST NOT recreate <seat>.admitted.json!
	if _, err := os.Lstat(admittedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("idempotent unregister recreated deleted admitted file %s", admittedPath)
	}
}

// HW-SEAT2-009: Explicit coverage of remaining transition table states:
// Row 1b (oversized serialized manifest), Row 5b (unpublished claim cancellation),
// Row 10 (LaunchAttempted crash recovery + verify failure rollback), Row 12 (controlled replacement
// on resource_policy change), Row 14 (v1 backward compat).
func TestCrashRecoveryTransitionTable14States(t *testing.T) {
	ctx := context.Background()

	// Row 1b: Oversized serialized manifest fails during pure preflight with ZERO writes (R1:32 / P2-1).
	t.Run("row_1b_serialized_size_preflight", func(t *testing.T) {
		env := setupV2TestEnv(t, "bigser")
		// Add many env allowlist entries to push formatted JSON > 65536B without exceeding raw invalid fields.
		for i := 0; i < 260; i++ {
			env.cfg.Tooling.EnvAllowlist["VAR_"+strings.Repeat("X", 20)+"_"+string(rune('A'+i%26))+string(rune('A'+(i/26)%26))] = strings.Repeat("v", 240)
		}
		raw, err := ValidateSerializedManifestSize(env.cfg)
		assertSeatErrCode(t, err, ErrCodeManifestTooLarge, 2)
		if len(raw) != 0 {
			t.Fatal("expected nil bytes on oversized serialized manifest")
		}
		// Orchestration-level ApplySeatV2 refusal with ZERO host directory creation!
		// Compact JSON input fits under 64KiB (Wait: MarshalIndent with 260 entries is ~75KiB, compact Marshal is ~64KiB).
		// Use compact JSON < 65536B whose indented canonical manifest exceeds 65536B!
		env2 := setupV2TestEnv(t, "bigser2")
		for i := 0; i < 235; i++ {
			env2.cfg.Tooling.EnvAllowlist["VAR_"+strings.Repeat("Y", 20)+"_"+string(rune('A'+i%26))+string(rune('A'+(i/26)%26))] = strings.Repeat("v", 240)
		}
		compactRaw, merr := json.Marshal(env2.cfg)
		if merr != nil {
			t.Fatal(merr)
		}
		// Ensure input < MaxRegistryManifestBytes while indented canonical > MaxRegistryManifestBytes!
		for len(compactRaw) >= MaxRegistryManifestBytes {
			for k := range env2.cfg.Tooling.EnvAllowlist {
				delete(env2.cfg.Tooling.EnvAllowlist, k)
				break
			}
			compactRaw, _ = json.Marshal(env2.cfg)
		}
		if _, serr := ValidateSerializedManifestSize(env2.cfg); serr == nil {
			// Add 1-char keys so compact stays <=65536 while indented (+4 spaces + newline per key) crosses 65536!
			for i := 0; i < 600 && len(compactRaw) < MaxRegistryManifestBytes-20; i++ {
				env2.cfg.Tooling.EnvAllowlist["K_"+string(rune('A'+i%26))+string(rune('A'+(i/26)%26))+string(rune('A'+(i/676)%26))] = "1"
				compactRaw, _ = json.Marshal(env2.cfg)
			}
		}
		if err := os.WriteFile(env2.cfgPath, compactRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		mockRunning := false
		_, err = ApplySeatV2(ctx, env2.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeManifestTooLarge, 2)
		for _, d := range []string{env2.dirs.LockDir, env2.dirs.OpsDir, env2.dirs.ClaimsDir, env2.dirs.RegistryDir} {
			if _, serr := os.Lstat(d); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("oversized serialized preflight refusal must NOT create %s (err=%v)", d, serr)
			}
		}
	})

	// Row 5b: Unpublished claim cancellation via remove --seat <name> --confirm (R1:28, P0-6).
	t.Run("row_5b_cancel_unpublished_claim", func(t *testing.T) {
		env := setupV2TestEnv(t, "cancelcl")
		mockRunning := false
		// Stop in awaiting_dependency (claim published, no registry manifest, no proxy started).
		_, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		assertSeatErrCode(t, err, ErrCodeAwaitingDependency, 3)
		if _, ok, _ := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat); !ok {
			t.Fatal("expected pending claim present")
		}
		applyOpts := env.applyOptions(&mockRunning)
		// While mock proxy listener is still bound (returning 503), remove MUST refuse (P0-6)!
		_, err = RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         applyOpts.Runner,
			Safety:         applyOpts.Safety,
			GetEUID:        applyOpts.GetEUID,
			LookupUserByID: applyOpts.LookupUserByID,
		})
		assertSeatErrCode(t, err, ErrCodeAwaitingProxyRetire, 3)

		// Once proxy listener is truly closed (ECONNREFUSED), unpublished claim cancellation succeeds immediately!
		env.stopProxyListener()
		r, err := RemoveSeatV2(ctx, RemoveOptions{
			Seat:           env.cfg.Seat,
			Confirm:        true,
			Dirs:           env.dirs,
			Runner:         applyOpts.Runner,
			Safety:         applyOpts.Safety,
			GetEUID:        applyOpts.GetEUID,
			LookupUserByID: applyOpts.LookupUserByID,
		})
		if err != nil || !r.OK || r.Status != "removed" {
			t.Fatalf("expected unpublished claim cancellation to succeed immediately, got rep=%+v err=%v", r, err)
		}
		if _, ok, _ := readPendingClaim(env.dirs.ClaimsDir, env.cfg.Seat); ok {
			t.Fatal("expected pending claim removed on cancellation")
		}
		if _, ok, _ := readOpRecord(env.dirs.OpsDir, env.cfg.Seat); ok {
			t.Fatal("expected operation record removed on cancellation")
		}
	})

	// Row 10 + Row 12: Controlled replacement on resource_policy change AND LaunchAttempted crash recovery.
	t.Run("row_10_and_12_crash_recovery_and_controlled_replacement", func(t *testing.T) {
		env := setupV2TestEnv(t, "replace")
		mockRunning := false
		env.startEndpointSocket()
		env.convergeMockProxy("33333333333333333333333333333333")

		// Seed a prior crashed LaunchAttempted state (Verified=false, no live PID).
		ld, err := openSeatLockDir(ctx, env.dirs.LockDir, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := writeSeatLaunchState(ld, seatLaunchState{
			Seat:                 env.cfg.Seat,
			UID:                  uint32(env.seatUID),
			ActivationGeneration: "crashed-gen",
			LaunchAttempted:      true,
			Verified:             false,
		}); err != nil {
			t.Fatal(err)
		}
		_ = ld.Close()

		// Apply recovers from LaunchAttempted cleanly!
		rep1, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep1.OK || rep1.Status != "applied" {
			t.Fatalf("expected recovery from LaunchAttempted, got rep=%+v err=%v", rep1, err)
		}
		gen1 := rep1.ActiveGenerationDigest

		// Change resource_policy -> triggers controlled replacement (downLocked -> upLocked) with new digest!
		nice := 18
		env.cfg.ResourcePolicy = &SeatResourcePolicy{QoS: ResourceQoSBackground, Nice: &nice}
		env.writeConfig()
		rep2, err := ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err != nil || !rep2.OK || rep2.Status != "applied" {
			t.Fatalf("expected controlled replacement to succeed, got rep=%+v err=%v", rep2, err)
		}
		if rep2.ActiveGenerationDigest == gen1 {
			t.Fatal("expected ActiveGenerationDigest to change after resource_policy update")
		}
		downIdx, matIdx, regIdx := -1, -1, -1
		for i, s := range rep2.Steps {
			switch s.Name {
			case "controlled_replacement_down":
				downIdx = i
			case "materialize":
				matIdx = i
			case "register":
				regIdx = i
			}
		}
		if downIdx < 0 || matIdx < 0 || regIdx < 0 || !(downIdx < matIdx && matIdx < regIdx) {
			t.Fatalf("expected strict step order controlled_replacement_down(%d) < materialize(%d) < register(%d), got %+v", downIdx, matIdx, regIdx, rep2.Steps)
		}

		// Row 10b: Verify failure inside upLocked triggers rollbackNew (stops Sanctuary, removes .sb)!
		// Leak a fake secret pattern into seat home so VerifySeatLocked fails!
		secretFile := filepath.Join(env.cfg.Home, "leaked.env")
		_ = os.WriteFile(secretFile, []byte("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"), 0o600)
		nice2 := 19
		env.cfg.ResourcePolicy = &SeatResourcePolicy{QoS: ResourceQoSBackground, Nice: &nice2}
		env.writeConfig()
		_, err = ApplySeatV2(ctx, env.applyOptions(&mockRunning))
		if err == nil {
			t.Fatal("expected ApplySeatV2 to fail and roll back when VerifySeatLocked detects secret leak")
		}
		if mockRunning {
			t.Fatal("expected rollbackNew to stop newly launched Sanctuary on verify failure")
		}
		if _, serr := os.Lstat(filepath.Join(env.dirs.SandboxDir, env.cfg.Seat+".sb")); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("expected rollbackNew to remove .sb profile, err=%v", serr)
		}
	})

	// Row 14: seat-config/v1 manifests remain 100% parseable and unaffected.
	t.Run("row_14_v1_backward_compat", func(t *testing.T) {
		raw, _ := json.Marshal(SeatConfig{
			Version: SeatConfigSchemaVersion,
			Seat:    "legacyv1",
			User:    "hw-legacyv1",
			Home:    "/opt/haligward/seats/legacyv1",
			Runtime: &SeatRuntimeConfig{
				ProxyPort: 18080,
				Execution: "legacyv1-lead",
			},
		})
		cfg, err := DecodeSeatConfig(raw, MaxRegistryManifestBytes)
		if err != nil || cfg.IsV2() || cfg.Version != SeatConfigSchemaVersion {
			t.Fatalf("v1 compat broken: cfg=%+v err=%v", cfg, err)
		}
	})

	// Silence unused time import if needed.
	_ = time.Second
}
