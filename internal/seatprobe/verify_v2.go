package seatprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
)

// VerifySeatOptions configures extended `curator-seat verify [--live-smoke]`.
type VerifySeatOptions struct {
	Seat               string
	ConfigPath         string
	Dirs               EffectiveDirs
	LiveSmoke          bool
	Timeout            time.Duration
	Runner             Runner
	HTTPClient         *http.Client
	HealthProbe        ProxyHealthProbeFunc
	Safety             *SafetyContext
	GetEUID            func() int
	LookupUserByID     LookupUserByIDFunc
	LookupGroups       func(username string) ([]uint32, error)
	SandboxCheck       func(pid int) (bool, bool, error)
	PeerIdentity       func(ctx context.Context, path string, expectedUID uint32) (int, error)
	ListUIDPIDs        func(uid uint32) ([]int, error)
	ProcessInfo        func(pid int) (ProcessIdentity, error)
	StatHome           func(string) HomeMeta
	PathExists         func(string) bool
	PluginVerify       PluginVerifyFunc
	SkipNegativeProbes bool
}

// VerifyCheckItem records one structured verification check result.
type VerifyCheckItem struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Skipped bool   `json:"skipped,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// VerifySeatReport is the structured result of VerifySeat / verifySeatLocked.
type VerifySeatReport struct {
	OK        bool              `json:"ok"`
	Seat      string            `json:"seat"`
	Version   string            `json:"version"`
	LiveSmoke bool              `json:"live_smoke,omitempty"`
	Checks    []VerifyCheckItem `json:"checks"`
	Isolation *IsolationReport  `json:"isolation,omitempty"`
	Status    *SeatStatusResult `json:"status,omitempty"`
	Error     string            `json:"error,omitempty"`
}

// VerifySeat executes standalone extended verification for a v1 or v2 seat.
func VerifySeat(ctx context.Context, opts VerifySeatOptions) (VerifySeatReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	dirs := DefaultEffectiveDirs(opts.Dirs)
	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	if sctx.LookupUser == nil {
		sctx.LookupUser = defaultLookupUser
	}
	a := newManifestAccess(euid, &sctx)

	var cfg SeatConfig
	if strings.TrimSpace(opts.ConfigPath) != "" {
		var err error
		cfg, err = LoadSeatConfig(opts.ConfigPath)
		if err != nil {
			return VerifySeatReport{OK: false, Error: err.Error()}, err
		}
		cfg = cfg.WithDefaults()
	} else {
		manifests, err := resolveTargetManifests(opts.Seat, false, "", dirs.RegistryDir, dirs.SharedBinDir, a)
		if err != nil {
			return VerifySeatReport{OK: false, Seat: opts.Seat, Error: err.Error()}, err
		}
		cfg = manifests[0].cfg
	}

	var opID OperatorIdentity
	if cfg.IsV2() {
		var opRec SeatOperationRecord
		var hasOpRec bool
		if euid == 0 {
			var oerr error
			opRec, hasOpRec, oerr = readOpRecord(dirs.OpsDir, cfg.Seat)
			if oerr != nil {
				return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: oerr.Error()}, oerr
			}
			if hasOpRec && opRec.Dirs != (EffectiveDirs{}) {
				reconciled, rerr := reconcileEffectiveDirsOverride(opts.Dirs, opRec.Dirs)
				if rerr != nil {
					return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: rerr.Error()}, rerr
				}
				dirs = reconciled
			}
		}
		var err error
		if euid == 0 {
			opID, err = ResolveOperatorIdentityForRoot(cfg, os.Getenv("SUDO_UID"), fallback(sctx.SudoUser, os.Getenv("SUDO_USER")), sctx.LookupUser, opts.LookupUserByID)
		} else {
			opID, err = ResolveOperatorIdentityForOperator(cfg, euid, opts.LookupUserByID)
		}
		if err != nil {
			// NEVER swallow custody_violation! When direct root invocation had no
			// SUDO_UID / proxy.operator_user context, reconcile the persisted .ops
			// operator identity against the live OS account database (5 fields, P0-03).
			var se *SeatError
			if errors.As(err, &se) && se.Code == ErrCodeOperatorIdentityReq && hasOpRec {
				liveOp, oserr := ReconcilePersistedOperatorAgainstOS(opRec.Operator, sctx.LookupUser, opts.LookupUserByID)
				if oserr != nil {
					return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: oserr.Error()}, oserr
				}
				if cerr := ValidateOperatorAgainstConfig(cfg, liveOp); cerr != nil {
					return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: cerr.Error()}, cerr
				}
				opID = liveOp
			} else {
				return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: err.Error()}, err
			}
		} else if hasOpRec {
			if rerr := ReconcileOperatorIdentity(opRec.Operator, opID); rerr != nil {
				return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: rerr.Error()}, rerr
			}
			if cerr := ValidateOperatorAgainstConfig(cfg, opID); cerr != nil {
				return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: cerr.Error()}, cerr
			}
		}
		sctx.OperatorHome = opID.HomeDir
	}
	pol, err := resolveSeatPolicy(cfg, dirs, &opID)
	if err != nil {
		return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: err.Error()}, err
	}
	acct := sctx.LookupUser(cfg.User)
	if !acct.Exists {
		err := seatUserNotFoundError(cfg.User, opts.ConfigPath)
		return VerifySeatReport{OK: false, Seat: cfg.Seat, Version: cfg.Version, Error: err.Error()}, err
	}
	return verifySeatCore(ctx, pol, opID, acct, nil, false, opts, nil, nil)
}

// verifySeatLocked executes extended verification while the caller ALREADY holds
// Level-1 <seat>.lock (LOCK_EX) inside Apply's upLocked rollback boundary.
func verifySeatLocked(
	ctx context.Context,
	pol ResolvedSeatPolicy,
	opID OperatorIdentity,
	acct UserAccount,
	lockDirFile *os.File,
	opts VerifySeatOptions,
	toolingPlan *ToolingMaterializationPlan,
	receipt *ProxyReadyReceipt,
) (VerifySeatReport, error) {
	return verifySeatCore(ctx, pol, opID, acct, lockDirFile, true, opts, toolingPlan, receipt)
}

func verifySeatCore(
	ctx context.Context,
	pol ResolvedSeatPolicy,
	opID OperatorIdentity,
	acct UserAccount,
	lockDirFile *os.File,
	alreadyLocked bool,
	opts VerifySeatOptions,
	toolingPlan *ToolingMaterializationPlan,
	receipt *ProxyReadyReceipt,
) (VerifySeatReport, error) {
	cfg := pol.Config
	dirs := pol.Dirs
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	if sctx.LookupUser == nil {
		sctx.LookupUser = defaultLookupUser
	}
	if opID.HomeDir != "" {
		sctx.OperatorHome = opID.HomeDir
	}
	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	rep := VerifySeatReport{
		OK:        true,
		Seat:      cfg.Seat,
		Version:   cfg.Version,
		LiveSmoke: opts.LiveSmoke,
	}
	record := func(name string, err error, okDetail string) {
		if err != nil {
			rep.OK = false
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("%s: %v", name, err)
			}
			rep.Checks = append(rep.Checks, VerifyCheckItem{Name: name, Passed: false, Detail: err.Error()})
			return
		}
		rep.Checks = append(rep.Checks, VerifyCheckItem{Name: name, Passed: true, Detail: okDetail})
	}

	// 1. OS / POSIX isolation check (distinct UID, 0700 home, operator EACCES).
	isoRep, isoErr := CheckIsolation(ctx, CheckIsolationOptions{
		User:         cfg.User,
		SeatHome:     cfg.Home,
		OperatorHome: sctx.OperatorHome,
		OperatorUID:  opID.UID,
		Timeout:      timeout,
		Runner:       runner,
		LookupUser:   sctx.LookupUser,
		StatHome:     opts.StatHome,
		PathExists:   opts.PathExists,
	})
	rep.Isolation = &isoRep
	record("isolation", adaptCheckIsolation(isoRep, isoErr), "distinct UID, 0700 home, operator EACCES verified")

	// 2. Zero-secret scan inside seat home.
	secretFindings, scanErr := ScanSeatForSecrets(cfg.Home)
	if scanErr != nil {
		record("zero_secrets", scanErr, "")
	} else if len(secretFindings) > 0 {
		record("zero_secrets", fmt.Errorf("found %d secret finding(s) under %s", len(secretFindings), cfg.Home), "")
	} else {
		record("zero_secrets", nil, "0 secret findings in seat home")
	}

	// 3. Runtime status check (when standalone; when locked, upLocked already verified
	//    Sanctuary + Seatbelt kernel enforcement + legacy PF cleanliness).
	if !alreadyLocked {
		stBatch, stErr := SeatStatus(ctx, SeatStatusOptions{
			Seat:               cfg.Seat,
			RegistryDir:        dirs.RegistryDir,
			SandboxDir:         dirs.SandboxDir,
			LockDir:            dirs.LockDir,
			ClaimsDir:          dirs.ClaimsDir,
			SharedBinDir:       dirs.SharedBinDir,
			AllowedOperatorUID: opID.UID,
			Timeout:            timeout,
			Runner:             runner,
			HTTPClient:         opts.HTTPClient,
			Safety:             &sctx,
			GetEUID:            euidFn,
			LookupGroups:       opts.LookupGroups,
			SandboxCheck:       opts.SandboxCheck,
			PeerIdentity:       opts.PeerIdentity,
			ListUIDPIDs:        opts.ListUIDPIDs,
			ProcessInfo:        opts.ProcessInfo,
		})
		if stErr != nil {
			record("runtime_status", stErr, "")
		} else if len(stBatch.Seats) == 1 {
			st := stBatch.Seats[0]
			rep.Status = &st
			if !st.OK {
				record("runtime_status", errors.New(fallback(st.Error, "seat status unhealthy")), "")
			} else {
				record("runtime_status", nil, "proxy, Sanctuary, Seatbelt, and legacy PF clean")
			}
		}
	}

	// 4. Optional v1 plugin verification via injected callback (holding lock-safe admission).
	if opts.PluginVerify != nil && cfg.Plugins != nil {
		var adm *SeatSandboxAdmission
		var aerr error
		if alreadyLocked {
			adm, aerr = acquireSeatSandboxLaunchLocked(cfg.Seat, uint32(acct.UID), dirs.SandboxDir, dirs.RegistryDir, dirs.ClaimsDir, euid, dirs.LockDir, lockDirFile, opID.UID, opts.HTTPClient)
		} else {
			adm, aerr = acquireSeatSandboxLaunchCore(cfg.Seat, uint32(acct.UID), dirs.SandboxDir, dirs.RegistryDir, dirs.ClaimsDir, euid, dirs.LockDir, nil, false, opID.UID, opts.HTTPClient)
		}
		if aerr != nil {
			record("plugins", aerr, "")
		} else {
			defer adm.Close()
			record("plugins", opts.PluginVerify(ctx, cfg, adm), "plugins verified under Seatbelt admission")
		}
	}

	// 5. v2-specific convergence, artifacts, managed inventory, endpoints, and negative probes.
	if cfg.IsV2() {
		_, _, desiredPolicySHA256, perr := BuildDesiredProxyPolicy(cfg, opID.HomeDir)
		if perr != nil {
			record("proxy_policy", perr, "")
		} else {
			probeFn := opts.HealthProbe
			if probeFn == nil {
				probeFn = DefaultProxyHealthProbe
			}
			// Always repeat live receipt + /healthz convergence at the final verification boundary (R1:22).
			curReceipt, _, cerr := ReadAndVerifyProxyConvergence(ctx, pol, opID, acct.UID, desiredPolicySHA256, probeFn)
			if cerr == nil && receipt != nil && curReceipt.InstanceID != receipt.InstanceID {
				cerr = newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
					fmt.Sprintf("proxy instance changed between materialization (%s) and final verify (%s)", receipt.InstanceID, curReceipt.InstanceID), nil)
			}
			record("proxy_convergence", cerr, "proxy-ready.json recomputed digests and 3 /healthz headers match")
			if curReceipt != nil {
				artErr := VerifySeatProxyArtifacts(cfg.Home, curReceipt.Artifacts, curReceipt.CABundleSHA256)
				record("seat_proxy_artifacts", artErr, "ca-bundle.pem and dummy macros match proxy receipt")
			}
		}

		// Managed tooling inventory verification.
		plan := toolingPlan
		if plan == nil {
			p, terr := PrepareToolingPlan(cfg, opID, acct.UID)
			if terr != nil {
				record("managed_tooling", terr, "")
			} else {
				plan = &p
			}
		}
		if plan != nil {
			record("managed_tooling", VerifyManagedInventory(cfg.Home, *plan), "managed skills and AGENTS.md match inventory.json")
		}

		// Unix socket endpoint static + S_IFSOCK + active SBPL checks.
		var epErrs []error
		for _, ep := range cfg.UnixSocketEndpoints {
			if err := ValidateUnixSocketPathLength("unix_socket_endpoints."+ep.Name, ep.Path); err != nil {
				epErrs = append(epErrs, err)
				continue
			}
			canon := canonicalizeDarwinPrefix(filepath.Clean(ep.Path))
			info, lerr := os.Lstat(canon)
			if lerr != nil {
				epErrs = append(epErrs, fmt.Errorf("endpoint %s (%s): %w", ep.Name, canon, lerr))
				continue
			}
			if info.Mode().Type() != os.ModeSocket {
				epErrs = append(epErrs, fmt.Errorf("endpoint %s (%s) is not a Unix socket", ep.Name, canon))
				continue
			}
			// Verify parent dir is non-world-writable.
			if pinfo, perr := os.Lstat(filepath.Dir(canon)); perr == nil {
				if pinfo.Mode().Perm()&0o002 != 0 && pinfo.Mode()&os.ModeSticky == 0 {
					epErrs = append(epErrs, fmt.Errorf("endpoint %s parent dir %s is world-writable", ep.Name, filepath.Dir(canon)))
				}
			}
		}
		record("unix_socket_endpoints", errors.Join(epErrs...), fmt.Sprintf("%d endpoint(s) <=100B S_IFSOCK verified", len(cfg.UnixSocketEndpoints)))

		// Negative Darwin Seatbelt egress & parent-readdir probes (when root on real Darwin host).
		if runtime.GOOS == "darwin" && euid == 0 && os.Geteuid() == 0 && !opts.SkipNegativeProbes {
			profilePath, perr := seatfirewall.SandboxProfilePath(dirs.SandboxDir, cfg.Seat)
			if perr != nil {
				record("negative_seatbelt_probes", perr, "")
			} else {
				cred := &ExecCredential{UID: uint32(acct.UID), GID: uint32(acct.GID)}
				if opts.LookupGroups != nil {
					if grps, gerr := opts.LookupGroups(cfg.User); gerr == nil {
						cred.Groups = grps
					}
				} else if grps, gerr := seatGroups(cfg.User); gerr == nil {
					cred.Groups = grps
				}
				var negErrs []error
				// Negative network probe: assert kernel EPERM (not mere timeout on an unroutable IP)
				// when attempting a non-loopback TCP connect under Seatbelt.
				pyNetProbe := `import errno, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("192.0.2.1", 443))
    sys.exit(2)
except OSError as e:
    if e.errno == errno.EPERM:
        sys.exit(0)
    sys.stderr.write(f"expected EPERM got errno={e.errno} ({e})\n")
    sys.exit(3)
finally:
    s.close()
`
				netProbe := runner.Run(ctx, ExecSpec{
					Binary:     sandboxExecBinary,
					Args:       []string{"-f", profilePath, "/usr/bin/python3", "-I", "-B", "-c", pyNetProbe},
					Credential: cred,
					Dir:        neutralSeatExecDir,
					Env:        []string{"PATH=/usr/bin:/bin"},
				})
				if netProbe.ExitCode != 0 {
					negErrs = append(negErrs, fmt.Errorf("negative network Seatbelt EPERM probe failed (exit=%d): %s", netProbe.ExitCode, TruncateExcerpt(netProbe.Stderr+netProbe.Stdout, 200)))
				}
				// Negative parent-readdir + positive O_SEARCH stat probe on each declared endpoint.
				for _, ep := range cfg.UnixSocketEndpoints {
					canon := canonicalizeDarwinPrefix(filepath.Clean(ep.Path))
					parent := filepath.Dir(canon)
					lsRes := runner.Run(ctx, ExecSpec{
						Binary:     sandboxExecBinary,
						Args:       []string{"-f", profilePath, "/bin/ls", parent},
						Credential: cred,
						Dir:        neutralSeatExecDir,
						Env:        []string{"PATH=/usr/bin:/bin"},
					})
					if lsRes.ExitCode == 0 {
						negErrs = append(negErrs, fmt.Errorf("seat unexpectedly listed endpoint parent directory %s under Seatbelt", parent))
					} else if lsRes.ExitCode < 0 {
						negErrs = append(negErrs, fmt.Errorf("negative parent-readdir probe failed to execute (exit=%d): %v", lsRes.ExitCode, lsRes.Err))
					}
					// Verify actual Darwin O_SEARCH (O_EXEC|O_DIRECTORY = 0x40000000|O_DIRECTORY)
					// traversal + S_IFSOCK lookup without parent readdir (P1-17 / HW-SEAT2-008).
					pyProbe := `import os, stat, sys
parent, leaf = sys.argv[1], sys.argv[2]
search = getattr(os, "O_SEARCH", 0x40000000 | os.O_DIRECTORY)
fd = os.open(parent, search)
try:
    st = os.lstat(os.path.join(parent, leaf))
    if not stat.S_ISSOCK(st.st_mode):
        raise SystemExit("not a socket")
finally:
    os.close(fd)
`
					travRes := runner.Run(ctx, ExecSpec{
						Binary:     sandboxExecBinary,
						Args:       []string{"-f", profilePath, "/usr/bin/python3", "-I", "-B", "-c", pyProbe, parent, filepath.Base(canon)},
						Credential: cred,
						Dir:        neutralSeatExecDir,
						Env:        []string{"PATH=/usr/bin:/bin"},
					})
					if travRes.ExitCode != 0 {
						negErrs = append(negErrs, fmt.Errorf("seat could not traverse parent via O_SEARCH to declared endpoint %s under Seatbelt: %s", canon, TruncateExcerpt(travRes.Stderr, 200)))
					}
				}
				record("negative_seatbelt_probes", errors.Join(negErrs...), "non-loopback egress denied, endpoint parent readdir denied, endpoint O_SEARCH traversal allowed")
			}
		} else {
			reason := "skipped (requires root on Darwin host)"
			if opts.SkipNegativeProbes {
				reason = "skipped (SkipNegativeProbes enabled by test harness)"
			}
			rep.Checks = append(rep.Checks, VerifyCheckItem{Name: "negative_seatbelt_probes", Passed: false, Skipped: true, Detail: reason})
		}

		// Optional generic --live-smoke (proxy /healthz + endpoint AF_UNIX connect).
		if opts.LiveSmoke {
			var smokeErrs []error
			probeFn := opts.HealthProbe
			if probeFn == nil {
				probeFn = DefaultProxyHealthProbe
			}
			if pr, perr := probeFn(ctx, pol.EffectiveProxyPort); perr != nil || !pr.OK {
				smokeErrs = append(smokeErrs, fmt.Errorf("live-smoke proxy /healthz failed on 127.0.0.1:%d: %v", pol.EffectiveProxyPort, perr))
			}
			for _, ep := range cfg.UnixSocketEndpoints {
				canon := canonicalizeDarwinPrefix(filepath.Clean(ep.Path))
				d := net.Dialer{Timeout: 2 * time.Second}
				conn, derr := d.DialContext(ctx, "unix", canon)
				if derr != nil {
					smokeErrs = append(smokeErrs, fmt.Errorf("live-smoke connect unix %s failed: %w", canon, derr))
				} else {
					_ = conn.Close()
				}
			}
			record("live_smoke", errors.Join(smokeErrs...), "proxy /healthz and declared Unix socket endpoints accepted live connection")
		}
	}

	// Keep unused syscall import guarded if needed.
	_ = syscall.EPERM
	if !rep.OK {
		return rep, newSeatError("verify_failed", ErrorKindRuntime, rep.Error, nil)
	}
	return rep, nil
}

// RenderApplyReport formats ApplyReport cleanly for terminal output.
func RenderApplyReport(r ApplyReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Haligward Seat Apply: seat=%s status=%s ok=%t\n", r.Seat, r.Status, r.OK)
	if r.OperationID != "" {
		fmt.Fprintf(&b, "  operation_id=%s operator=%s(uid=%d) uid=%d\n", r.OperationID, r.Operator.Username, r.Operator.UID, r.UID)
	}
	if r.ActiveGenerationDigest != "" {
		fmt.Fprintf(&b, "  generation=%s\n", r.ActiveGenerationDigest)
	}
	for _, s := range r.Steps {
		fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, s.Detail)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(&b, "  [WARN] %s\n", w)
	}
	if r.Hint != "" {
		fmt.Fprintf(&b, "  NEXT: %s\n", r.Hint)
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "  ERROR: %s\n", r.Error)
	}
	return b.String()
}

// RenderRemoveReport formats RemoveReport cleanly for terminal output.
func RenderRemoveReport(r RemoveReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Haligward Seat Remove: seat=%s status=%s ok=%t\n", r.Seat, r.Status, r.OK)
	for _, s := range r.Steps {
		fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, s.Detail)
	}
	if r.Hint != "" {
		fmt.Fprintf(&b, "  NEXT: %s\n", r.Hint)
	}
	if r.Status == "removed" && r.UserDeleteHint != "" {
		fmt.Fprintf(&b, "  OS user preserved (manual delete if desired): %s\n", r.UserDeleteHint)
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "  ERROR: %s\n", r.Error)
	}
	return b.String()
}

// RenderProxyApplyReport formats ProxyApplyReport cleanly for terminal output.
func RenderProxyApplyReport(r ProxyApplyReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Haligward Seat Proxy-Apply: seat=%s status=%s ok=%t\n", r.Seat, r.Status, r.OK)
	fmt.Fprintf(&b, "  domain=%s label=%s listen=127.0.0.1:%d\n", r.LaunchDomain, r.Label, r.ListenPort)
	fmt.Fprintf(&b, "  plist=%s\n", r.PlistPath)
	if r.PolicyPath != "" {
		fmt.Fprintf(&b, "  policy=%s (%s)\n", r.PolicyPath, r.PolicySHA256)
	}
	if r.InstanceID != "" {
		fmt.Fprintf(&b, "  instance=%s config=%s artifacts=%s\n", r.InstanceID, r.EffectiveConfigSHA256, r.ArtifactsSHA256)
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "  ERROR: %s\n", r.Error)
	}
	return b.String()
}

// RenderProxyRemoveReport formats ProxyRemoveReport cleanly for terminal output.
func RenderProxyRemoveReport(r ProxyRemoveReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Haligward Seat Proxy-Remove: seat=%s status=%s ok=%t\n", r.Seat, r.Status, r.OK)
	fmt.Fprintf(&b, "  domain=%s label=%s\n", r.LaunchDomain, r.Label)
	if r.RetiredFile != "" {
		fmt.Fprintf(&b, "  retired=%s\n", r.RetiredFile)
	}
	if r.PreservedNote != "" {
		fmt.Fprintf(&b, "  %s\n", r.PreservedNote)
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "  ERROR: %s\n", r.Error)
	}
	return b.String()
}

// RenderVerifySeatReport formats VerifySeatReport cleanly for terminal output.
func RenderVerifySeatReport(r VerifySeatReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Haligward Seat Verify: seat=%s version=%s ok=%t\n", r.Seat, r.Version, r.OK)
	for _, c := range r.Checks {
		mark := "PASS"
		switch {
		case c.Skipped:
			mark = "SKIP"
		case !c.Passed:
			mark = "FAIL"
		}
		fmt.Fprintf(&b, "  [%s] %s: %s\n", mark, c.Name, c.Detail)
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "  ERROR: %s\n", r.Error)
	}
	return b.String()
}
