package seatprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/seatfirewall"
	"github.com/relux-works/curator-rs/internal/seatproxy"
	"golang.org/x/sys/unix"
)

const (
	seatOpRecordSchema = "seat-op/v1"
	maxOpRecordBytes   = 65536
)

// SeatOperationRecord is the durable non-secret operation record stored outside
// the seat home at <EffectiveDirs.OpsDir>/<seat>.op.json (0700 dir, 0600 file).
type SeatOperationRecord struct {
	SchemaVersion          string           `json:"schema_version"`
	OperationID            string           `json:"operation_id"`
	Seat                   string           `json:"seat"`
	ConfigSHA256           string           `json:"config_sha256,omitempty"`
	Operator               OperatorIdentity `json:"operator"`
	Dirs                   EffectiveDirs    `json:"effective_dirs"`
	LastVerifiedPhase      string           `json:"last_verified_phase"`
	AccountPreexisted      bool             `json:"account_preexisted"`
	CreatedUID             int              `json:"created_uid,omitempty"`
	TargetUser             string           `json:"target_user"`
	TargetHome             string           `json:"target_home"`
	TargetGroup            string           `json:"target_group,omitempty"`
	TargetWorkspace        string           `json:"target_workspace,omitempty"`
	ListenPort             uint16           `json:"listen_port,omitempty"`
	ActiveListenPort       uint16           `json:"active_listen_port,omitempty"`
	ReservedProxyDir       string           `json:"reserved_proxy_dir,omitempty"`
	ResolvedProxyReadyFile string           `json:"resolved_proxy_ready_file,omitempty"`
	SanctuaryRunDir        string           `json:"sanctuary_run_dir,omitempty"`
	ResolvedHostSocket     string           `json:"resolved_host_socket,omitempty"`
	ResolvedPlanFile       string           `json:"resolved_plan_file,omitempty"`
	PendingRetirement      bool             `json:"pending_retirement,omitempty"`
	UpdatedAt              string           `json:"updated_at"`
}

// PluginVerifyFunc allows cmd/curator-seat to inject seatplugins.VerifyAll
// without introducing a seatprobe <-> seatplugins import cycle (HW-SEAT2-007).
type PluginVerifyFunc func(ctx context.Context, cfg SeatConfig, adm *SeatSandboxAdmission) error

// AccountAttrVerifier checks macOS directory-service attributes (UserShell, IsHidden,
// locked password, home, IPC group) for a v2 seat account (injectable for tests).
type AccountAttrVerifier func(ctx context.Context, cfg SeatConfig, acct UserAccount) error

// ApplyOptions configures root `curator-seat apply --config <seat.json>`.
type ApplyOptions struct {
	ConfigPath          string
	Config              *SeatConfig
	Dirs                EffectiveDirs
	AllowedRootPrefixes []string // defaults to []string{"/opt/curator"}
	DryRun              bool
	SkipVerify          bool
	LiveSmoke           bool
	RootOnly            bool
	Timeout             time.Duration
	Progress            io.Writer
	Runner              Runner
	HTTPClient          *http.Client
	HealthProbe         ProxyHealthProbeFunc
	Safety              *SafetyContext
	GetEUID             func() int
	LookupUserByID      LookupUserByIDFunc
	LookupGroups        func(username string) ([]uint32, error)
	LookupGroupGID      func(groupName string) (int, error)
	OperatorLookPath    func(binary string) string
	SandboxCheck        func(pid int) (bool, bool, error)
	PeerIdentity        func(ctx context.Context, path string, expectedUID uint32) (int, error)
	ListUIDPIDs         func(uid uint32) ([]int, error)
	ProcessInfo         func(pid int) (ProcessIdentity, error)
	StatHome            func(string) HomeMeta
	PathExists          func(string) bool
	VerifyAccountAttrs  AccountAttrVerifier
	PluginVerify        PluginVerifyFunc
	SkipNegativeProbes  bool // tests without root sandbox-exec can skip live kernel probes
}

// ApplyReport is the structured result of ApplySeatV2.
type ApplyReport struct {
	OK                     bool              `json:"ok"`
	Status                 string            `json:"status"` // dry_run | applied | applied_unverified | unchanged | awaiting_dependency | awaiting_proxy | error
	Seat                   string            `json:"seat"`
	User                   string            `json:"user,omitempty"`
	UID                    int               `json:"uid,omitempty"`
	OperationID            string            `json:"operation_id,omitempty"`
	Operator               OperatorIdentity  `json:"operator"`
	Dirs                   EffectiveDirs     `json:"effective_dirs"`
	ActiveGenerationDigest string            `json:"active_generation_digest,omitempty"`
	MissingDependencies    []string          `json:"missing_dependencies,omitempty"`
	Warnings               []string          `json:"warnings,omitempty"`
	Hint                   string            `json:"hint,omitempty"`
	Steps                  []LifecycleStep   `json:"steps,omitempty"`
	Verify                 *VerifySeatReport `json:"verify,omitempty"`
	Error                  string            `json:"error,omitempty"`
	ErrorCode              string            `json:"error_code,omitempty"`
}

// RemoveOptions configures root 2-phase `curator-seat remove --seat <name> --confirm`.
type RemoveOptions struct {
	Seat           string
	Confirm        bool
	DryRun         bool
	Dirs           EffectiveDirs
	Timeout        time.Duration
	Runner         Runner
	HealthProbe    ProxyHealthProbeFunc
	Safety         *SafetyContext
	GetEUID        func() int
	LookupUserByID LookupUserByIDFunc
	LookupGroups   func(username string) ([]uint32, error)
	SandboxCheck   func(pid int) (bool, bool, error)
	ListUIDPIDs    func(uid uint32) ([]int, error)
}

// RemoveReport is the structured result of RemoveSeatV2.
type RemoveReport struct {
	OK             bool            `json:"ok"`
	Status         string          `json:"status"` // dry_run | awaiting_proxy_retirement | removed | error
	Seat           string          `json:"seat"`
	OperationID    string          `json:"operation_id,omitempty"`
	Hint           string          `json:"hint,omitempty"`
	UserDeleteHint string          `json:"user_delete_hint,omitempty"`
	Steps          []LifecycleStep `json:"steps,omitempty"`
	Error          string          `json:"error,omitempty"`
	ErrorCode      string          `json:"error_code,omitempty"`
}

// Typed result adapters normalizing legacy report failures into *SeatError (HW-SEAT2-007).
func adaptProvision(rep ProvisionReport, err error) error {
	if err != nil {
		return err
	}
	if !rep.OK {
		return newSeatError("provision_failed", ErrorKindRuntime, fallback(rep.Error, "seat provision failed"), nil)
	}
	return nil
}

func adaptSyncBins(rep SyncBinsReport, err error) error {
	if err != nil {
		return err
	}
	if !rep.OK {
		return newSeatError(ErrCodeRequiredBinMissing, ErrorKindRuntime, fallback(rep.Error, "sync-bins failed"), nil)
	}
	return nil
}

func adaptRegister(status, sha string, err error) error {
	if err != nil {
		return err
	}
	if status != "registered" && status != "updated" {
		return newSeatError("register_failed", ErrorKindRuntime, fmt.Sprintf("unexpected register status %q", status), nil)
	}
	if sha == "" {
		return newSeatError("register_failed", ErrorKindRuntime, "manifest readback digest missing", nil)
	}
	return nil
}

func adaptSeatUp(rep SeatUpResult, err error) error {
	if err != nil {
		return err
	}
	if !rep.OK {
		return newSeatError("seat_up_failed", ErrorKindRuntime, fallback(rep.Error, "seat up failed"), nil)
	}
	return nil
}

func adaptSeatDown(rep SeatDownResult, err error) error {
	if err != nil {
		return err
	}
	if !rep.OK {
		return newSeatError("seat_down_failed", ErrorKindRuntime, fallback(rep.Error, "seat down failed"), nil)
	}
	return nil
}

func adaptCheckIsolation(rep IsolationReport, err error) error {
	if err != nil {
		return err
	}
	if !rep.Passed {
		return newSeatError("isolation_check_failed", ErrorKindRuntime,
			fmt.Sprintf("isolation check failed with %d error(s)", rep.ErrorCount), nil)
	}
	return nil
}

func opRecordPath(opsDir, seat string) string {
	return filepath.Join(fallback(opsDir, DefaultOpsDir), seat+".op.json")
}

func readOpRecord(opsDir, seat string) (SeatOperationRecord, bool, error) {
	if err := ValidateSeatName(seat); err != nil {
		return SeatOperationRecord{}, false, err
	}
	p := opRecordPath(opsDir, seat)
	if err := checkNoSymlinkAncestors(p); err != nil {
		return SeatOperationRecord{}, false, err
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SeatOperationRecord{}, false, nil
		}
		return SeatOperationRecord{}, false, err
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return SeatOperationRecord{}, false, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 || st.Mode&0o077 != 0 {
		return SeatOperationRecord{}, false, fmt.Errorf("unsafe operation record %s", p)
	}
	if os.Geteuid() == 0 && effectiveOwnerUID(p, st) != 0 {
		return SeatOperationRecord{}, false, fmt.Errorf("untrusted non-root operation record %s (uid=%d)", p, st.Uid)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxOpRecordBytes+1))
	if err != nil {
		return SeatOperationRecord{}, false, err
	}
	if len(raw) > maxOpRecordBytes {
		return SeatOperationRecord{}, false, fmt.Errorf("operation record %s exceeds %d bytes", p, maxOpRecordBytes)
	}
	var rec SeatOperationRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return SeatOperationRecord{}, false, err
	}
	if rec.SchemaVersion != seatOpRecordSchema || rec.Seat != seat {
		return SeatOperationRecord{}, false, fmt.Errorf("invalid operation record %s", p)
	}
	return rec, true, nil
}

func writeOpRecord(opsDir string, rec SeatOperationRecord, asRoot bool) error {
	dir := fallback(opsDir, DefaultOpsDir)
	if err := checkNoSymlinkAncestors(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if asRoot && os.Geteuid() == 0 {
		_ = os.Chown(dir, 0, 0)
	}
	rec.SchemaVersion = seatOpRecordSchema
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return atomicWriteSeatFile(opRecordPath(dir, rec.Seat), raw, 0o600, 0, 0, asRoot)
}

func removeOpRecord(opsDir, seat string) error {
	err := os.Remove(opRecordPath(opsDir, seat))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ComputeActiveGenerationDigest builds the pure content-based generation hash
// (zero timestamps or random IDs) used for idempotent unchanged detection (R1:29).
func ComputeActiveGenerationDigest(
	configSHA256 string,
	rp ResolvedResourcePolicy,
	sbplSHA256 string,
	effectiveProxyConfigSHA256 string,
	proxyArtifactsSHA256 string,
	toolingContentSHA256 string,
	planSHA256 string,
) string {
	doc := struct {
		ConfigSHA256               string                 `json:"config_sha256"`
		ResourcePolicy             ResolvedResourcePolicy `json:"resource_policy"`
		SBPLSHA256                 string                 `json:"sbpl_sha256"`
		EffectiveProxyConfigSHA256 string                 `json:"effective_proxy_config_sha256"`
		ProxyArtifactsSHA256       string                 `json:"proxy_artifacts_sha256"`
		ToolingContentSHA256       string                 `json:"tooling_content_sha256"`
		PlanSHA256                 string                 `json:"plan_sha256"`
	}{
		ConfigSHA256:               configSHA256,
		ResourcePolicy:             rp,
		SBPLSHA256:                 sbplSHA256,
		EffectiveProxyConfigSHA256: effectiveProxyConfigSHA256,
		ProxyArtifactsSHA256:       proxyArtifactsSHA256,
		ToolingContentSHA256:       toolingContentSHA256,
		PlanSHA256:                 planSHA256,
	}
	raw, _ := json.Marshal(doc)
	return seatproxy.BytesSHA256(raw)
}

func defaultVerifyAccountAttrs(ctx context.Context, runner Runner, timeout time.Duration, cfg SeatConfig, acct UserAccount) error {
	if acct.UID < MinSeatUID {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("seat user %q uid %d < %d", cfg.User, acct.UID, MinSeatUID), nil)
	}
	if filepath.Clean(acct.HomeDir) != filepath.Clean(cfg.Home) {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("seat user %q home %q != %q", cfg.User, acct.HomeDir, cfg.Home), nil)
	}
	if runner == nil {
		runner = OSRunner{}
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	readAttr := func(attr string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		res := runner.Run(cctx, ExecSpec{Binary: "dscl", Args: []string{".", "-read", "/Users/" + cfg.User, attr}})
		if res.ExitCode != 0 {
			return "", fmt.Errorf("dscl read %s failed: %s", attr, TruncateExcerpt(res.Stderr+res.Stdout, 200))
		}
		return strings.TrimSpace(res.Stdout), nil
	}
	parseAttrVal := func(out, attr string) (string, bool) {
		for _, line := range strings.Split(out, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, attr+":") {
				return strings.TrimSpace(strings.TrimPrefix(trimmed, attr+":")), true
			}
		}
		return "", false
	}
	shellOut, err := readAttr("UserShell")
	if v, ok := parseAttrVal(shellOut, "UserShell"); err != nil || !ok || v != "/usr/bin/false" {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("seat user %q UserShell must be /usr/bin/false (got %q)", cfg.User, shellOut), err)
	}
	hiddenOut, err := readAttr("IsHidden")
	if v, ok := parseAttrVal(hiddenOut, "IsHidden"); err != nil || !ok || v != "1" {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("seat user %q IsHidden must be 1 (got %q)", cfg.User, hiddenOut), err)
	}
	passOut, err := readAttr("Password")
	if v, ok := parseAttrVal(passOut, "Password"); err != nil || !ok || v != "*" {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("seat user %q password must be locked (*) (got %q)", cfg.User, passOut), err)
	}
	if cfg.Group != "" {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, ExecSpec{Binary: "dseditgroup", Args: []string{"-o", "checkmember", "-m", cfg.User, cfg.Group}})
		cancel()
		if res.ExitCode != 0 {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
				fmt.Sprintf("seat user %q is not a member of IPC group %q", cfg.User, cfg.Group), nil)
		}
	}
	return nil
}

// reconcileSeatIdentityV2 executes the dedicated v2 OS identity phase (HW-SEAT2-002, R1:12):
//
//	creating_account -> account_created (created_uid persisted) -> identity_ready (marker last).
//
// Refuses blind adoption if interrupted in creating_account before created_uid was recorded.
func reconcileSeatIdentityV2(
	ctx context.Context,
	pol ResolvedSeatPolicy,
	opID OperatorIdentity,
	opRec *SeatOperationRecord,
	hasOpRec bool,
	opts ApplyOptions,
	sctx SafetyContext,
	steps *[]LifecycleStep,
) (UserAccount, error) {
	cfg := pol.Config
	dirs := pol.Dirs
	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	lookup := sctx.LookupUser
	if lookup == nil {
		lookup = defaultLookupUser
	}

	acct, err := ValidateSafety(cfg.User, cfg.Home, sctx)
	if err != nil {
		return UserAccount{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err)
	}

	runCmd := func(name, binary string, args ...string) error {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, ExecSpec{Binary: binary, Args: args})
		cancel()
		if res.ExitCode != 0 {
			detail := TruncateExcerpt(res.Stderr+res.Stdout, 300)
			*steps = append(*steps, LifecycleStep{Name: name, Status: "failed", Command: append([]string{binary}, args...), Detail: detail})
			return fmt.Errorf("%s failed (exit=%d): %s", name, res.ExitCode, detail)
		}
		*steps = append(*steps, LifecycleStep{Name: name, Status: "applied", Command: append([]string{binary}, args...)})
		return nil
	}

	// Ensure group, seats root, and shared run root.
	if cfg.Group != "" {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		chk := runner.Run(cctx, ExecSpec{Binary: "dseditgroup", Args: []string{"-o", "read", cfg.Group}})
		cancel()
		if chk.ExitCode != 0 {
			if err := runCmd("ensure_group", "dseditgroup", "-o", "create", cfg.Group); err != nil {
				return UserAccount{}, err
			}
		}
	}
	seatsParent := filepath.Dir(cfg.Home)
	if !isUnderDir(cfg.Home, "/Users") {
		if err := ensureOwnedDirNoFollow(seatsParent, 0o755, 0, 0); err != nil {
			return UserAccount{}, err
		}
	}
	if err := ensureOwnedDirNoFollow(dirs.RunDir, 0o755, 0, 0); err != nil {
		return UserAccount{}, err
	}
	if os.Geteuid() == 0 && cfg.Group != "" {
		if err := ensureSharedRunDir(dirs.RunDir, cfg.Group); err != nil {
			return UserAccount{}, fmt.Errorf("ensuring shared run dir %s: %w", dirs.RunDir, err)
		}
	}

	// Check marker / account existence recovery invariant (R1:12, P0-1, P1-2, P1-9).
	_, markerErr := VerifySeatMarker(cfg.User, cfg.Home)
	if acct.Exists {
		if strings.TrimSpace(acct.HomeDir) == "" {
			return UserAccount{}, newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindUsage,
				fmt.Sprintf("existing OS user %q (uid=%d) has empty reported OS home (cannot verify identity)", cfg.User, acct.UID), nil)
		}
		if filepath.Clean(acct.HomeDir) != filepath.Clean(cfg.Home) {
			return UserAccount{}, newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindUsage,
				fmt.Sprintf("existing OS user %q (uid=%d) has home %s which disagrees with configured home %s (migrate explicitly first)",
					cfg.User, acct.UID, acct.HomeDir, cfg.Home), nil)
		}
		if markerErr != nil {
			// Account exists without valid marker: allow deterministic resume ONLY
			// when opRec proves WE created this exact UID in account_created phase!
			canResume := hasOpRec &&
				opRec.LastVerifiedPhase == "account_created" &&
				!opRec.AccountPreexisted &&
				opRec.CreatedUID > 0 &&
				opRec.CreatedUID == acct.UID &&
				opRec.TargetUser == cfg.User &&
				filepath.Clean(opRec.TargetHome) == filepath.Clean(cfg.Home)
			if !canResume {
				return UserAccount{}, newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindUsage,
					fmt.Sprintf("OS user %q (uid=%d) exists without valid %s and cannot be safely resumed (phase=%q created_uid=%d)",
						cfg.User, acct.UID, SeatMarkerFilename, opRec.LastVerifiedPhase, opRec.CreatedUID), markerErr)
			}
		}
		if acct.UID == opID.UID || acct.UID < MinSeatUID {
			return UserAccount{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("seat user %q has unsafe uid=%d (operator uid=%d)", cfg.User, acct.UID, opID.UID), nil)
		}
	} else {
		// Refuse adopting an already-existing unowned home directory when the OS account does not exist (P0-1).
		if info, statErr := os.Lstat(cfg.Home); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return UserAccount{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("pre-existing seat home %s must be a real directory", cfg.Home), nil)
			}
			if markerErr != nil {
				return UserAccount{}, newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindUsage,
					fmt.Sprintf("refusing to adopt pre-existing directory %s lacking valid seat marker for %q", cfg.Home, cfg.User), markerErr)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return UserAccount{}, fmt.Errorf("inspecting seat home %s: %w", cfg.Home, statErr)
		}
		// Step 2: Persist creating_account BEFORE calling sysadminctl.
		opRec.AccountPreexisted = false
		opRec.LastVerifiedPhase = "creating_account"
		opRec.TargetUser = cfg.User
		opRec.TargetHome = cfg.Home
		opRec.TargetGroup = cfg.Group
		if err := writeOpRecord(dirs.OpsDir, *opRec, true); err != nil {
			return UserAccount{}, err
		}

		ephemeral, rerr := randomHexSecret(32)
		if rerr != nil {
			return UserAccount{}, rerr
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		addRes := runner.Run(cctx, ExecSpec{
			Binary: "sysadminctl",
			Args:   []string{"-addUser", cfg.User, "-fullName", cfg.FullName, "-home", cfg.Home, "-shell", "/usr/bin/false", "-password", ephemeral},
		})
		cancel()
		if addRes.ExitCode != 0 {
			detail := TruncateExcerpt(addRes.Stderr+addRes.Stdout, 300)
			*steps = append(*steps, LifecycleStep{Name: "ensure_user_v2", Status: "failed", Detail: detail})
			return UserAccount{}, fmt.Errorf("sysadminctl -addUser %s failed (exit=%d): %s", cfg.User, addRes.ExitCode, detail)
		}
		*steps = append(*steps, LifecycleStep{Name: "ensure_user_v2", Status: "applied", Detail: cfg.User})

		// Immediately capture OS-assigned UID and persist account_created!
		acct = lookup(cfg.User)
		if !acct.Exists || acct.UID < MinSeatUID || acct.UID == opID.UID {
			return UserAccount{}, newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindRuntime,
				fmt.Sprintf("newly created user %q failed UID lookup (exists=%t uid=%d)", cfg.User, acct.Exists, acct.UID), nil)
		}
		opRec.CreatedUID = acct.UID
		opRec.LastVerifiedPhase = "account_created"
		if err := writeOpRecord(dirs.OpsDir, *opRec, true); err != nil {
			return UserAccount{}, err
		}

		if err := runCmd("lock_password_v2", "dscl", ".", "-create", "/Users/"+cfg.User, "Password", "*"); err != nil {
			return UserAccount{}, err
		}
		if err := runCmd("set_shell_false_v2", "dscl", ".", "-create", "/Users/"+cfg.User, "UserShell", "/usr/bin/false"); err != nil {
			return UserAccount{}, err
		}
		if err := runCmd("hide_user_v2", "dscl", ".", "-create", "/Users/"+cfg.User, "IsHidden", "1"); err != nil {
			return UserAccount{}, err
		}
		if cfg.Group != "" {
			if err := runCmd("add_seat_to_group_v2", "dseditgroup", "-o", "edit", "-a", cfg.User, "-t", "user", cfg.Group); err != nil {
				return UserAccount{}, err
			}
			if opID.Username != "" {
				if err := runCmd("add_operator_to_group_v2", "dseditgroup", "-o", "edit", "-a", opID.Username, "-t", "user", cfg.Group); err != nil {
					return UserAccount{}, err
				}
			}
		}
	}

	// Verify locked/hidden/shell/group invariants before creating directories & marker.
	attrVerify := opts.VerifyAccountAttrs
	if attrVerify == nil {
		attrVerify = func(c context.Context, sc SeatConfig, a UserAccount) error {
			return defaultVerifyAccountAttrs(c, runner, timeout, sc, a)
		}
	}
	if err := attrVerify(ctx, cfg, acct); err != nil {
		return UserAccount{}, err
	}

	// Materialize 0700 home, .tmp, workspace, harness dirs, and distinct proxy/sanctuary run dirs.
	for _, d := range append([]string{cfg.Home, filepath.Join(cfg.Home, ".tmp"), pol.Runtime.Workspace}, mustHarnessDirs(cfg)...) {
		if err := ensureOwnedDirNoFollow(d, 0o700, acct.UID, acct.GID); err != nil {
			return UserAccount{}, err
		}
	}
	seatRunBase := filepath.Join(dirs.RunDir, cfg.Seat)
	proxyRunDir := filepath.Dir(pol.Runtime.ProxyReadyFile)
	sancRunDir := filepath.Dir(pol.Runtime.Socket)
	for _, checkDir := range []struct{ field, path string }{
		{"proxy_run_dir", proxyRunDir},
		{"sanctuary_run_dir", sancRunDir},
	} {
		if err := seatfirewall.ValidateProtectedRootOwnership(checkDir.field, checkDir.path, cfg.Seat, pol.Runtime.Execution); err != nil {
			return UserAccount{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err)
		}
		if pathsOverlapCaseInsensitive(checkDir.path, dirs.RunDir) && strings.EqualFold(filepath.Clean(checkDir.path), filepath.Clean(dirs.RunDir)) {
			return UserAccount{}, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("%s %q cannot equal shared run_dir %q", checkDir.field, checkDir.path, dirs.RunDir), nil)
		}
	}
	socketGID, gerr := resolveSocketGroupGID(pol.Runtime.SocketGroup, acct.GID, opts.LookupGroupGID)
	if gerr != nil {
		return UserAccount{}, newSeatError(ErrCodeCustodyViolation, ErrorKindRuntime,
			fmt.Sprintf("resolving socket group %q: %v", pol.Runtime.SocketGroup, gerr), gerr)
	}
	if err := ensureOwnedDirNoFollow(seatRunBase, 0o755, 0, 0); err != nil {
		return UserAccount{}, err
	}
	if err := ensureOwnedDirNoFollow(proxyRunDir, 0o750, opID.UID, socketGID); err != nil {
		return UserAccount{}, err
	}
	if err := ensureOwnedDirNoFollow(sancRunDir, 0o770, acct.UID, socketGID); err != nil {
		return UserAccount{}, err
	}

	// Publish root-owned 0644 .curator-seat.json marker LAST, converting a verified
	// legacy .haligward-seat.json cleanly once the new marker is verified on disk (P1-9).
	if _, curErr := verifySingleSeatMarkerFile(MarkerPath(cfg.Home), cfg.User, cfg.Home); curErr != nil {
		marker := SeatMarker{
			Version:   SeatMarkerSchemaVersion,
			User:      cfg.User,
			Home:      cfg.Home,
			Group:     cfg.Group,
			CreatedAt: time.Now().UTC().Format(time.RFC3339),
			CreatedBy: opID.Username,
		}
		if legM, legErr := verifySingleSeatMarkerFile(LegacyMarkerPath(cfg.Home), cfg.User, cfg.Home); legErr == nil {
			if legM.CreatedAt != "" {
				marker.CreatedAt = legM.CreatedAt
			}
			if legM.CreatedBy != "" {
				marker.CreatedBy = legM.CreatedBy
			}
		}
		if err := writeSeatMarkerFile(MarkerPath(cfg.Home), marker); err != nil {
			return UserAccount{}, err
		}
		if _, verr := verifySingleSeatMarkerFile(MarkerPath(cfg.Home), cfg.User, cfg.Home); verr != nil {
			return UserAccount{}, verr
		}
		_ = os.Remove(LegacyMarkerPath(cfg.Home))
		*steps = append(*steps, LifecycleStep{Name: "write_seat_marker_v2", Status: "applied", Detail: MarkerPath(cfg.Home)})
	}
	opRec.CreatedUID = acct.UID
	opRec.LastVerifiedPhase = "identity_ready"
	if err := writeOpRecord(dirs.OpsDir, *opRec, true); err != nil {
		return UserAccount{}, err
	}
	return acct, nil
}

func isUntrustedRootDirOwner(path string, st syscall.Stat_t) bool {
	uid := effectiveOwnerUID(path, st)
	if verifyMarkerRequireRoot() {
		return uid != 0
	}
	return uid != 0 && uid != uint32(os.Geteuid())
}

// validateExistingRootDirCustody walks existing components of dirPath strictly via
// O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK descriptors from "/" and fails closed if any
// existing ancestor or target is a symlink, owned by an untrusted non-root UID,
// or has unsafe writable permissions. Stops cleanly at the first absent segment.
func validateExistingRootDirCustody(field, dirPath string, allowStickyGroupWrite bool) error {
	clean := canonicalizeDarwinPrefix(filepath.Clean(strings.TrimSpace(dirPath)))
	if clean == "" || !filepath.IsAbs(clean) {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("%s %q must be an absolute path", field, dirPath), nil)
	}
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("opening root dir while validating %s: %v", field, err), err)
	}
	curFD := rootFD
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()
	curPath := "/"
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("%s %q contains invalid '..' segment", field, dirPath), nil)
		}
		nextPath := filepath.Join(curPath, seg)
		nextFD, oerr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ENOENT) || errors.Is(oerr, os.ErrNotExist) {
				return nil
			}
			if errors.Is(oerr, syscall.ELOOP) || errors.Is(oerr, syscall.ENOTDIR) {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("%s ancestor %s must be a real directory (not a symlink/file)", field, nextPath), oerr)
			}
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("inspecting %s ancestor %s: %v", field, nextPath, oerr), oerr)
		}
		var st syscall.Stat_t
		if ferr := syscall.Fstat(nextFD, &st); ferr != nil {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("fstat %s ancestor %s: %v", field, nextPath, ferr), ferr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("%s ancestor %s is not a directory", field, nextPath), nil)
		}
		if isUntrustedRootDirOwner(nextPath, st) {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("refusing to adopt existing non-root %s directory %s (uid=%d)", field, nextPath, effectiveOwnerUID(nextPath, st)), nil)
		}
		isFinal := i == len(parts)-1
		isSticky := st.Mode&syscall.S_ISVTX != 0
		if st.Mode&0o002 != 0 && !isSticky {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("%s directory %s has unsafe world-writable mode %04o", field, nextPath, st.Mode&0o7777), nil)
		}
		if st.Mode&0o020 != 0 && !isSticky {
			if !(isFinal && allowStickyGroupWrite && st.Mode&syscall.S_ISGID != 0) {
				_ = unix.Close(nextFD)
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("%s directory %s has unsafe group-writable mode %04o", field, nextPath, st.Mode&0o7777), nil)
			}
		}
		_ = unix.Close(curFD)
		curFD = nextFD
		curPath = nextPath
	}
	return nil
}

// ensureOwnedDirNoFollow traverses/creates path component-by-component via pinned
// O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK descriptors and applies Fchmod/Fchown strictly
// on the pinned target fd. When root ownership (uid == 0) is requested, existing
// non-root ancestors or targets fail closed instead of silently stealing ownership.
func ensureOwnedDirNoFollow(path string, mode os.FileMode, uid, gid int) error {
	clean := canonicalizeDarwinPrefix(filepath.Clean(path))
	if clean == "" || !filepath.IsAbs(clean) {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("directory path %q must be absolute", path), nil)
	}
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	curFD := rootFD
	defer func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()
	curPath := "/"
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	var nonEmpty []string
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("directory path %q contains '..'", path), nil)
		}
		nonEmpty = append(nonEmpty, seg)
	}
	if len(nonEmpty) == 0 {
		return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
			fmt.Sprintf("refusing to modify root directory %q", path), nil)
	}
	requireRoot := uid == 0
	for i, seg := range nonEmpty {
		isFinal := i == len(nonEmpty)-1
		nextPath := filepath.Join(curPath, seg)
		createMode := uint32(0o755)
		if isFinal {
			createMode = uint32(mode)
		}
		created := false
		if merr := unix.Mkdirat(curFD, seg, createMode); merr == nil {
			created = true
		} else if !errors.Is(merr, syscall.EEXIST) {
			return merr
		}
		nextFD, oerr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, syscall.ELOOP) || errors.Is(oerr, syscall.ENOTDIR) {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("directory path %s must be a real directory (not a symlink)", nextPath), oerr)
			}
			return oerr
		}
		var st syscall.Stat_t
		if ferr := syscall.Fstat(nextFD, &st); ferr != nil {
			_ = unix.Close(nextFD)
			return ferr
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("directory path %s must be a real directory (not a symlink)", nextPath), nil)
		}
		if requireRoot && isUntrustedRootDirOwner(nextPath, st) {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("refusing to adopt existing non-root directory %s (uid=%d)", nextPath, effectiveOwnerUID(nextPath, st)), nil)
		}
		if requireRoot && !isFinal && st.Mode&0o022 != 0 && st.Mode&syscall.S_ISVTX == 0 {
			_ = unix.Close(nextFD)
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("refusing unsafe writable ancestor directory %s (mode=%04o)", nextPath, st.Mode&0o7777), nil)
		}
		if isFinal {
			if err := unix.Fchmod(nextFD, uint32(mode)); err != nil {
				_ = unix.Close(nextFD)
				return err
			}
			if os.Geteuid() == 0 {
				if err := unix.Fchown(nextFD, uid, gid); err != nil {
					_ = unix.Close(nextFD)
					return err
				}
			}
		} else if created && os.Geteuid() == 0 && requireRoot {
			if err := unix.Fchown(nextFD, 0, 0); err != nil {
				_ = unix.Close(nextFD)
				return err
			}
		}
		_ = unix.Close(curFD)
		curFD = nextFD
		curPath = nextPath
	}
	return nil
}

func reconcileEffectiveDirsOverride(supplied, persisted EffectiveDirs) (EffectiveDirs, error) {
	if persisted == (EffectiveDirs{}) {
		return DefaultEffectiveDirs(supplied), nil
	}
	for _, c := range []struct {
		field, got, want string
	}{
		{"registry_dir", supplied.RegistryDir, persisted.RegistryDir},
		{"sandbox_dir", supplied.SandboxDir, persisted.SandboxDir},
		{"shared_bin_dir", supplied.SharedBinDir, persisted.SharedBinDir},
		{"run_dir", supplied.RunDir, persisted.RunDir},
		{"lock_dir", supplied.LockDir, persisted.LockDir},
		{"ops_dir", supplied.OpsDir, persisted.OpsDir},
		{"claims_dir", supplied.ClaimsDir, persisted.ClaimsDir},
	} {
		if s := strings.TrimSpace(c.got); s != "" && filepath.Clean(s) != filepath.Clean(c.want) {
			return EffectiveDirs{}, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("%s override %q disagrees with persisted %q", c.field, s, c.want), nil)
		}
	}
	return persisted, nil
}

func mustHarnessDirs(cfg SeatConfig) []string {
	dirs, err := SeatHarnessDirs(cfg.Home, cfg.Harnesses)
	if err != nil {
		return nil
	}
	return dirs
}

func defaultLookupGroupGID(name string) (int, error) {
	g, err := user.LookupGroup(strings.TrimSpace(name))
	if err != nil {
		return 0, err
	}
	id, err := strconv.Atoi(g.Gid)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// resolveSocketGroupGID fails closed whenever a non-empty socket group cannot
// be resolved (P0-05 / HW-SEAT2-002 — zero silent fallback to account GID).
func resolveSocketGroupGID(name string, fallbackGID int, lookup func(string) (int, error)) (int, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fallbackGID, nil
	}
	if lookup == nil {
		lookup = defaultLookupGroupGID
	}
	return lookup(trimmed)
}

func validateEffectiveDirRole(field, rawPath string, pol ResolvedSeatPolicy) error {
	clean := canonicalizeDarwinPrefix(filepath.Clean(strings.TrimSpace(rawPath)))
	low := strings.ToLower(clean)
	for _, root := range []string{"/", "/opt", "/opt/curator", "/opt/haligward"} {
		if low == root {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("%s %q cannot target shared root %s", field, clean, root), nil)
		}
	}
	seatAndRunForbidden := []string{
		"/opt/curator/seats", "/opt/haligward/seats",
		"/opt/curator/run", "/opt/haligward/run",
		"/opt/curator/voxloom", "/opt/haligward/voxloom",
	}
	switch field {
	case "run_dir":
		for _, bad := range []string{
			"/opt/curator/seats", "/opt/haligward/seats",
			"/opt/curator/etc", "/opt/haligward/etc",
			"/opt/curator/bin", "/opt/haligward/bin",
			"/opt/curator/voxloom", "/opt/haligward/voxloom",
		} {
			if low == bad || strings.HasPrefix(low, bad+"/") {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("run_dir %q cannot reside under %s", clean, bad), nil)
			}
		}
		// Under protected /opt/{curator,haligward}/run, ONLY the exact shared run root
		// is valid as run_dir — never a per-seat subdirectory such as /opt/curator/run/beta (P0-2).
		for _, runRoot := range []string{"/opt/curator/run", "/opt/haligward/run"} {
			if strings.HasPrefix(low, runRoot+"/") {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("run_dir %q cannot target subdirectory under protected shared runtime root %s", clean, runRoot), nil)
			}
		}
		if pathsOverlapCaseInsensitive(clean, pol.Config.Home) || pathsOverlapCaseInsensitive(clean, pol.Runtime.Workspace) {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("run_dir %q overlaps seat home/workspace", clean), nil)
		}
	case "shared_bin_dir":
		for _, bad := range append(seatAndRunForbidden, "/opt/curator/etc", "/opt/haligward/etc") {
			if low == bad || strings.HasPrefix(low, bad+"/") {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("shared_bin_dir %q cannot reside under %s", clean, bad), nil)
			}
		}
		for _, dest := range []string{pol.Config.Home, pol.Runtime.Workspace, pol.ReservedProxyDir, filepath.Dir(pol.ResolvedHostSocket), pol.ResolvedSanctuaryHome} {
			if dest != "" && pathsOverlapCaseInsensitive(clean, dest) {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("shared_bin_dir %q overlaps seat destination %q", clean, dest), nil)
			}
		}
	default:
		// registry_dir, sandbox_dir, lock_dir, ops_dir, claims_dir: metadata/control dirs ONLY!
		for _, bad := range append(seatAndRunForbidden, "/opt/curator/bin", "/opt/haligward/bin") {
			if low == bad || strings.HasPrefix(low, bad+"/") {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("%s %q cannot reside under protected seat/runtime/bin root %s", field, clean, bad), nil)
			}
		}
		if low == "/opt/curator/etc" || low == "/opt/haligward/etc" {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("%s %q must be a dedicated subdirectory under %s", field, clean, low), nil)
		}
		for _, dest := range []string{pol.Config.Home, pol.Runtime.Workspace, pol.ReservedProxyDir, filepath.Dir(pol.ResolvedHostSocket), pol.ResolvedSanctuaryHome} {
			if dest != "" && pathsOverlapCaseInsensitive(clean, dest) {
				return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("%s %q overlaps seat destination %q", field, clean, dest), nil)
			}
		}
	}
	return nil
}

func validateAllRootDestinations(pol ResolvedSeatPolicy, opID OperatorIdentity, allowedRoots []string) error {
	if len(allowedRoots) == 0 {
		allowedRoots = []string{"/opt/curator", "/opt/haligward"}
	}
	dirChecks := []struct {
		field, path string
	}{
		{"registry_dir", pol.Dirs.RegistryDir},
		{"sandbox_dir", pol.Dirs.SandboxDir},
		{"shared_bin_dir", pol.Dirs.SharedBinDir},
		{"run_dir", pol.Dirs.RunDir},
		{"lock_dir", pol.Dirs.LockDir},
		{"ops_dir", pol.Dirs.OpsDir},
		{"claims_dir", pol.Dirs.ClaimsDir},
	}
	for _, dc := range dirChecks {
		if err := ValidateRootDestinationPath(dc.field, dc.path, opID.HomeDir, allowedRoots); err != nil {
			return err
		}
		if err := validateEffectiveDirRole(dc.field, dc.path, pol); err != nil {
			return err
		}
	}
	derivedSeatRunBase := filepath.Join(filepath.Clean(pol.Dirs.RunDir), pol.Config.Seat)
	checks := []struct {
		field, path string
	}{
		{"seat.home", pol.Config.Home},
		{"run_dir.seat_base", derivedSeatRunBase},
		{"runtime.socket", pol.ResolvedHostSocket},
		{"runtime.sanctuary_home", pol.ResolvedSanctuaryHome},
		{"runtime.workspace", pol.Runtime.Workspace},
		{"runtime.proxy_ready_file", pol.Runtime.ProxyReadyFile},
	}
	for _, c := range checks {
		if err := ValidateRootDestinationPath(c.field, c.path, opID.HomeDir, allowedRoots); err != nil {
			return err
		}
	}
	// P0-2: Enforce exact seat/execution ownership under protected /opt/curator and
	// /opt/haligward roots during zero-write preflight BEFORE any MkdirAll/Chmod/Chown.
	ownedChecks := []struct {
		field, path string
	}{
		{"seat.home", pol.Config.Home},
		{"run_dir.seat_base", derivedSeatRunBase},
		{"runtime.workspace", pol.Runtime.Workspace},
		{"runtime.socket", pol.ResolvedHostSocket},
		{"runtime.socket parent", filepath.Dir(pol.ResolvedHostSocket)},
		{"runtime.sanctuary_home", pol.ResolvedSanctuaryHome},
		{"runtime.proxy_ready_file", pol.Runtime.ProxyReadyFile},
		{"runtime.proxy_ready_file parent", filepath.Dir(pol.Runtime.ProxyReadyFile)},
	}
	if strings.TrimSpace(pol.ReservedProxyDir) != "" {
		ownedChecks = append(ownedChecks, struct{ field, path string }{"runtime.reserved_proxy_dir", pol.ReservedProxyDir})
	}
	for _, d := range pol.SeatUnixSocketDirs {
		ownedChecks = append(ownedChecks, struct{ field, path string }{"runtime.unix_socket_dirs", d})
	}
	for _, ep := range pol.ExternalUnixEndpoints {
		ownedChecks = append(ownedChecks,
			struct{ field, path string }{"unix_socket_endpoints", ep},
			struct{ field, path string }{"unix_socket_endpoints parent", filepath.Dir(ep)},
		)
	}
	for _, oc := range ownedChecks {
		if err := seatfirewall.ValidateProtectedRootOwnership(oc.field, oc.path, pol.Config.Seat, pol.Runtime.Execution); err != nil {
			return newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err)
		}
	}
	return nil
}

// ApplySeatV2 executes the declarative seat-config/v2 root convergence orchestrator
// (HW-SEAT2-001..009): pure zero-write preflight -> single-lock convergence ->
// resumable awaiting_dependency / awaiting_proxy (rc=3) -> controlled replacement ->
// lock-held extended verify inside upLocked's rollback boundary.
func ApplySeatV2(ctx context.Context, opts ApplyOptions) (ApplyReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	fail := func(rep ApplyReport, err error) (ApplyReport, error) {
		rep.OK = false
		if rep.Status == "" {
			rep.Status = "error"
		}
		rep.Error = err.Error()
		var se *SeatError
		if errors.As(err, &se) {
			rep.ErrorCode = se.Code
		}
		var we *WaitingError
		if errors.As(err, &we) {
			rep.Status = we.Status
			rep.ErrorCode = we.Code
			rep.MissingDependencies = we.MissingDependencies
			rep.Hint = we.Hint
		}
		return rep, err
	}

	if !opts.DryRun && euid != 0 {
		return fail(ApplyReport{}, newSeatError(ErrCodeRootRequired, ErrorKindUsage,
			"apply requires root (run via sudo curator-seat apply --config <seat.json>)", nil))
	}

	// Stage 0: Pure zero-mutation preflight (ZERO locks, ZERO disk writes).
	var rawConfig []byte
	var cfg SeatConfig
	var err error
	if opts.Config != nil {
		cfg = *opts.Config
		rawConfig, err = json.Marshal(cfg)
		if err != nil {
			return fail(ApplyReport{}, err)
		}
	} else {
		if strings.TrimSpace(opts.ConfigPath) == "" {
			return fail(ApplyReport{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, "apply requires --config <seat.json>", nil))
		}
		rawConfig, err = os.ReadFile(opts.ConfigPath)
		if err != nil {
			return fail(ApplyReport{}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, fmt.Sprintf("reading %s: %v", opts.ConfigPath, err), err))
		}
		cfg, err = DecodeSeatConfig(rawConfig, MaxRegistryManifestBytes)
		if err != nil {
			return fail(ApplyReport{}, err)
		}
	}
	if !cfg.IsV2() {
		return fail(ApplyReport{Seat: cfg.Seat}, newSeatError(ErrCodeUnsupportedVersion, ErrorKindUsage,
			fmt.Sprintf("apply requires %s (got %q)", SeatConfigSchemaVersionV2, cfg.Version), nil))
	}
	configSHA256 := seatproxy.BytesSHA256(rawConfig)

	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	if sctx.LookupUser == nil {
		sctx.LookupUser = defaultLookupUser
	}
	var opID OperatorIdentity
	if euid == 0 {
		sudoUID := os.Getenv("SUDO_UID")
		sudoUser := sctx.SudoUser
		if sudoUser == "" {
			sudoUser = os.Getenv("SUDO_USER")
		}
		opID, err = ResolveOperatorIdentityForRoot(cfg, sudoUID, sudoUser, sctx.LookupUser, opts.LookupUserByID)
	} else {
		opID, err = ResolveOperatorIdentityForOperator(cfg, euid, opts.LookupUserByID)
	}
	if err != nil {
		return fail(ApplyReport{Seat: cfg.Seat}, err)
	}
	sctx.OperatorHome = opID.HomeDir
	if sctx.SudoUser == "" {
		sctx.SudoUser = opID.Username
	}
	if err := cfg.Validate(sctx); err != nil {
		return fail(ApplyReport{Seat: cfg.Seat, Operator: opID}, err)
	}

	dirs := DefaultEffectiveDirs(opts.Dirs)
	pol, err := resolveSeatPolicy(cfg, dirs, &opID)
	if err != nil {
		return fail(ApplyReport{Seat: cfg.Seat, Operator: opID, Dirs: dirs}, err)
	}
	if err := validateAllRootDestinations(pol, opID, opts.AllowedRootPrefixes); err != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, err)
	}
	if _, err := ValidateSerializedManifestSize(pol.Config); err != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, err)
	}
	if _, err := PrepareToolingPlan(pol.Config, opID, 0); err != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, err)
	}
	if len(pol.Runtime.Command) == 0 {
		if _, perr := ValidateExistingSessionPlan(pol.ResolvedPlanFile); perr != nil {
			return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, perr)
		}
	}

	// P1-2: Verify existing OS account home & identity agreement in zero-write Stage 0
	// preflight BEFORE acquiring locks or persisting any claim/.ops record!
	if preAcct := sctx.LookupUser(pol.Config.User); preAcct.Exists {
		if strings.TrimSpace(preAcct.HomeDir) == "" {
			return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs},
				newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindUsage,
					fmt.Sprintf("existing OS user %q (uid=%d) has empty reported OS home (cannot verify identity)", pol.Config.User, preAcct.UID), nil))
		}
		if filepath.Clean(preAcct.HomeDir) != filepath.Clean(pol.Config.Home) {
			return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs},
				newSeatError(ErrCodeAmbiguousAccountOwner, ErrorKindUsage,
					fmt.Sprintf("existing OS user %q (uid=%d) has home %s which disagrees with configured home %s (migrate explicitly first)",
						pol.Config.User, preAcct.UID, preAcct.HomeDir, pol.Config.Home), nil))
		}
	}
	if err := refuseSeatMarkerAncestor(filepath.Dir(pol.Config.Home)); err != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs},
			newSeatError(ErrCodeCustodyViolation, ErrorKindUsage, err.Error(), err))
	}
	// P0-1 & P0-2: Validate custody of existing seat home parent and shared run root
	// BEFORE acquiring any lock or publishing claims/ops records so unmarked non-root
	// directories (e.g. /opt/curator/custom) fail closed with zero mutations.
	if !isUnderDir(pol.Config.Home, "/Users") {
		if err := validateExistingRootDirCustody("seat.home parent", filepath.Dir(pol.Config.Home), false); err != nil {
			return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, err)
		}
	}
	if err := validateExistingRootDirCustody("run_dir", dirs.RunDir, true); err != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, err)
	}

	a := newManifestAccess(euid, &sctx)
	if err := checkPolicyCrossSeatCollisions(pol, dirs, a, euid == 0); err != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, err)
	}
	if claim, exists, cerr := readPendingClaim(dirs.ClaimsDir, pol.Config.Seat); cerr == nil && exists && claim.PendingRetirement {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs},
			newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
				fmt.Sprintf("seat %q has pending retirement (operation %s); complete proxy-remove and remove first", pol.Config.Seat, claim.OperationID), nil))
	}
	if sibClaim, hasSibClaim, _, _, serr := inspectSiblingSameSeat(pol.Config.Seat, dirs, a); serr != nil {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs}, serr)
	} else if hasSibClaim && sibClaim.PendingRetirement {
		return fail(ApplyReport{Seat: pol.Config.Seat, Operator: opID, Dirs: dirs},
			newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
				fmt.Sprintf("seat %q has pending retirement in sibling root (operation %s); complete proxy-remove and remove first", pol.Config.Seat, sibClaim.OperationID), nil))
	}

	rep := ApplyReport{
		OK:       true,
		Seat:     pol.Config.Seat,
		User:     pol.Config.User,
		Operator: opID,
		Dirs:     dirs,
	}

	if opts.DryRun {
		rep.Status = "dry_run"
		rep.Steps = []LifecycleStep{
			{Name: "preflight", Status: "planned", Detail: fmt.Sprintf("seat-config/v2 validated (port=%d, endpoints=%d, allow_local_tcp_listen=%t)", pol.EffectiveProxyPort, len(pol.ExternalUnixEndpoints), pol.Config.AllowLocalTCPListen)},
			{Name: "publish_claim", Status: "planned", Detail: claimPath(dirs.ClaimsDir, pol.Config.Seat)},
			{Name: "sync_bins", Status: "planned", Detail: dirs.SharedBinDir},
			{Name: "reconcile_identity_v2", Status: "planned", Detail: fmt.Sprintf("user=%s shell=/usr/bin/false hidden=1", pol.Config.User)},
			{Name: "verify_proxy_convergence", Status: "planned", Detail: pol.Runtime.ProxyReadyFile},
			{Name: "materialize_tooling_and_plan", Status: "planned", Detail: pol.ResolvedPlanFile},
			{Name: "register_and_up", Status: "planned", Detail: pol.ResolvedHostSocket},
		}
		return rep, nil
	}

	// Stage 1+: Acquire Level-1 <seat>.lock (single lock held across full convergence!).
	lifeLock, err := lockSeatLifecycle(ctx, dirs.LockDir, pol.Config.Seat, opts.Timeout)
	if err != nil {
		return fail(rep, err)
	}
	defer lifeLock.Close()

	// Re-verify --config SHA-256 preimage after acquiring lock (HW-SEAT2-007).
	if opts.ConfigPath != "" {
		rawNow, rerr := os.ReadFile(opts.ConfigPath)
		if rerr != nil {
			return fail(rep, rerr)
		}
		if seatproxy.BytesSHA256(rawNow) != configSHA256 {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("config file %s changed concurrently during apply", opts.ConfigPath), nil))
		}
	}

	// Read & validate durable .ops/<seat>.op.json AND any existing pending claim
	// BEFORE republication so claim-only resume cannot silently drift destinations (P0-04).
	existingClaim, hasExistingClaim, cerr := readPendingClaim(dirs.ClaimsDir, pol.Config.Seat)
	if cerr != nil {
		return fail(rep, cerr)
	}
	if hasExistingClaim {
		if existingClaim.PendingRetirement {
			return fail(rep, newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
				fmt.Sprintf("seat %q has pending retirement (operation %s)", pol.Config.Seat, existingClaim.OperationID), nil))
		}
		if existingClaim.OperatorUID > 0 && existingClaim.OperatorUID != opID.UID {
			return fail(rep, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("pending claim operator_uid %d disagrees with invoking operator uid %d", existingClaim.OperatorUID, opID.UID), nil))
		}
		if existingClaim.ReservedProxyDir != "" && canonicalizeDarwinPrefix(filepath.Clean(existingClaim.ReservedProxyDir)) != canonicalizeDarwinPrefix(filepath.Clean(pol.ReservedProxyDir)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("proxy run dir %q disagrees with pending claim %q", pol.ReservedProxyDir, existingClaim.ReservedProxyDir), nil))
		}
		if existingClaim.ResolvedProxyReadyFile != "" && canonicalizeDarwinPrefix(filepath.Clean(existingClaim.ResolvedProxyReadyFile)) != canonicalizeDarwinPrefix(filepath.Clean(pol.Runtime.ProxyReadyFile)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("resolved proxy ready file %q disagrees with pending claim %q", pol.Runtime.ProxyReadyFile, existingClaim.ResolvedProxyReadyFile), nil))
		}
		if existingClaim.ResolvedHostSocket != "" && canonicalizeDarwinPrefix(filepath.Clean(existingClaim.ResolvedHostSocket)) != canonicalizeDarwinPrefix(filepath.Clean(pol.ResolvedHostSocket)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("resolved host socket %q disagrees with pending claim %q", pol.ResolvedHostSocket, existingClaim.ResolvedHostSocket), nil))
		}
	}
	opRec, hasOpRec, err := readOpRecord(dirs.OpsDir, pol.Config.Seat)
	if err != nil {
		return fail(rep, err)
	}
	if hasOpRec {
		if opRec.PendingRetirement {
			return fail(rep, newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
				fmt.Sprintf("seat %q has pending retirement (operation %s)", pol.Config.Seat, opRec.OperationID), nil))
		}
		if err := ReconcileOperatorIdentity(opRec.Operator, opID); err != nil {
			return fail(rep, err)
		}
		if opRec.Dirs != dirs {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				"effective_dirs override disagrees with persisted operation record", nil))
		}
		if opRec.TargetUser != "" && opRec.TargetUser != pol.Config.User {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("target user %q disagrees with persisted %q", pol.Config.User, opRec.TargetUser), nil))
		}
		if opRec.TargetHome != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.TargetHome)) != canonicalizeDarwinPrefix(filepath.Clean(pol.Config.Home)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("target home %q disagrees with persisted %q", pol.Config.Home, opRec.TargetHome), nil))
		}
		if opRec.SanctuaryRunDir != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.SanctuaryRunDir)) != canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(pol.ResolvedHostSocket))) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("sanctuary run dir %q disagrees with persisted %q", filepath.Dir(pol.ResolvedHostSocket), opRec.SanctuaryRunDir), nil))
		}
		if opRec.ResolvedHostSocket != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.ResolvedHostSocket)) != canonicalizeDarwinPrefix(filepath.Clean(pol.ResolvedHostSocket)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("resolved host socket %q disagrees with persisted %q", pol.ResolvedHostSocket, opRec.ResolvedHostSocket), nil))
		}
		if opRec.ReservedProxyDir != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.ReservedProxyDir)) != canonicalizeDarwinPrefix(filepath.Clean(pol.ReservedProxyDir)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("proxy run dir %q disagrees with persisted %q", pol.ReservedProxyDir, opRec.ReservedProxyDir), nil))
		}
		if opRec.ResolvedProxyReadyFile != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.ResolvedProxyReadyFile)) != canonicalizeDarwinPrefix(filepath.Clean(pol.Runtime.ProxyReadyFile)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("resolved proxy ready file %q disagrees with persisted %q", pol.Runtime.ProxyReadyFile, opRec.ResolvedProxyReadyFile), nil))
		}
		if opRec.TargetWorkspace != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.TargetWorkspace)) != canonicalizeDarwinPrefix(filepath.Clean(pol.Runtime.Workspace)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("target workspace %q disagrees with persisted %q", pol.Runtime.Workspace, opRec.TargetWorkspace), nil))
		}
		if opRec.ResolvedPlanFile != "" && canonicalizeDarwinPrefix(filepath.Clean(opRec.ResolvedPlanFile)) != canonicalizeDarwinPrefix(filepath.Clean(pol.ResolvedPlanFile)) {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("resolved plan file %q disagrees with persisted %q", pol.ResolvedPlanFile, opRec.ResolvedPlanFile), nil))
		}
		// Preserve active generation listen port across a port-changing Apply so
		// cancellation in awaiting_proxy remains reconcilable (R4-05).
		if opRec.ActiveListenPort == 0 && opRec.LastVerifiedPhase == "active" && opRec.ListenPort > 0 {
			opRec.ActiveListenPort = opRec.ListenPort
		}
	} else {
		opIDHex, gerr := randomHexSecret(12)
		if gerr != nil {
			return fail(rep, gerr)
		}
		opRec = SeatOperationRecord{
			SchemaVersion:     seatOpRecordSchema,
			OperationID:       "op-" + opIDHex,
			Seat:              pol.Config.Seat,
			Operator:          opID,
			Dirs:              dirs,
			LastVerifiedPhase: "preflight",
			TargetUser:        pol.Config.User,
			TargetHome:        filepath.Clean(pol.Config.Home),
			TargetGroup:       pol.Config.Group,
			TargetWorkspace:   filepath.Clean(pol.Runtime.Workspace),
		}
	}
	opRec.ConfigSHA256 = configSHA256
	opRec.ListenPort = pol.EffectiveProxyPort
	opRec.ReservedProxyDir = filepath.Clean(pol.ReservedProxyDir)
	opRec.ResolvedProxyReadyFile = filepath.Clean(pol.Runtime.ProxyReadyFile)
	opRec.SanctuaryRunDir = filepath.Clean(filepath.Dir(pol.ResolvedHostSocket))
	opRec.ResolvedHostSocket = filepath.Clean(pol.ResolvedHostSocket)
	opRec.ResolvedPlanFile = filepath.Clean(pol.ResolvedPlanFile)
	opRec.TargetHome = filepath.Clean(pol.Config.Home)
	opRec.TargetWorkspace = filepath.Clean(pol.Runtime.Workspace)
	rep.OperationID = opRec.OperationID

	eng := newSeatEngine(&sctx, euid, opts.Runner, opts.Timeout, opts.LookupGroups, opts.SandboxCheck, opts.PeerIdentity, opts.ListUIDPIDs, opts.ProcessInfo)
	prevState, prevStateErr := readSeatLaunchState(lifeLock.dir, pol.Config.Seat)
	if prevStateErr != nil && !errors.Is(prevStateErr, os.ErrNotExist) {
		return fail(rep, fmt.Errorf("reading existing seat launch state (fail closed; P1-15): %w", prevStateErr))
	}
	priorAllowLocalTCP := prevStateErr == nil && prevState.AllowLocalTCPListen
	priorManifestUser := ""
	if priorLoaded, pErr := resolveTargetManifests(pol.Config.Seat, false, "", dirs.RegistryDir, dirs.SharedBinDir, eng.manifestAccess); pErr == nil && len(priorLoaded) == 1 {
		priorManifestUser = priorLoaded[0].cfg.User
		if priorLoaded[0].cfg.AllowLocalTCPListen {
			priorAllowLocalTCP = true
		}
	} else if pErr != nil && !errors.Is(pErr, os.ErrNotExist) {
		return fail(rep, fmt.Errorf("reading prior registered manifest for revocation check: %w", pErr))
	}
	sibClaim, hasSibClaim, sibMan, hasSibMan, sibErr := inspectSiblingSameSeat(pol.Config.Seat, dirs, a)
	if sibErr != nil {
		return fail(rep, sibErr)
	}
	if hasSibClaim && sibClaim.PendingRetirement {
		return fail(rep, newSeatError(ErrCodeSeatRetirementPending, ErrorKindUsage,
			fmt.Sprintf("seat %q has pending retirement in sibling root (operation %s)", pol.Config.Seat, sibClaim.OperationID), nil))
	}
	if hasSibMan && sibMan.AllowLocalTCPListen {
		priorAllowLocalTCP = true
	}
	priorStateUID := uint32(0)
	if prevStateErr == nil {
		priorStateUID = prevState.UID
	}
	revokingLocalTCPListen := !pol.Config.AllowLocalTCPListen && ((hasExistingClaim && existingClaim.RevokingLocalTCPListen) || (hasSibClaim && sibClaim.RevokingLocalTCPListen) || priorAllowLocalTCP)

	// Persist root-private directory binding BEFORE publishing any claim or op record
	// so even an interrupted first publication with custom --ops-dir/--claims-dir
	// remains discoverable by standalone SeatUp and SeatAdmission (Gate-2 P1-2).
	if err := writeSeatDirBinding(lifeLock.dir, seatDirBinding{
		Seat:        pol.Config.Seat,
		RegistryDir: dirs.RegistryDir,
		OpsDir:      dirs.OpsDir,
		ClaimsDir:   dirs.ClaimsDir,
	}); err != nil {
		return fail(rep, fmt.Errorf("persisting seat directory binding: %w", err))
	}

	// Stage 2 (R1:25 / HW-SEAT2-006/007): Publish operator-readable pending claim
	// and reconcile cross-seat release compatibility under Level-2 <registryDir>/.registry.lock
	// BEFORE staging shared binaries under Level-2 .bins.lock (disjoint Level-2 lock order;
	// prevents concurrent Apply runs from staging conflicting binary versions before claim checks!).
	regOwner := euid
	if euid == 0 && !opts.RootOnly && a.sudo >= MinSeatUID {
		regOwner = a.sudo
	}
	releaseRegLocks, err := lockRegistryDirsCoordinated(ctx, dirs.RegistryDir, a, true, regOwner, opts.Timeout)
	if err != nil {
		return fail(rep, err)
	}
	collErr := checkPolicyCrossSeatCollisions(pol, dirs, a, true)
	if collErr == nil {
		claim := buildClaimFromPolicy(pol, opID, opRec.OperationID, false)
		claim.RevokingLocalTCPListen = revokingLocalTCPListen
		if opRec.ActiveListenPort > 0 && opRec.ActiveListenPort != claim.ListenPort {
			claim.ActiveListenPort = opRec.ActiveListenPort
		}
		collErr = writePendingClaim(dirs.ClaimsDir, claim, true)
	}
	releaseRegLocks()
	if collErr != nil {
		return fail(rep, collErr)
	}
	// Preserve interrupted creating_account / account_created phases on resume!
	if opRec.LastVerifiedPhase == "" || opRec.LastVerifiedPhase == "preflight" {
		opRec.LastVerifiedPhase = "claim_published"
	}
	if err := writeOpRecord(dirs.OpsDir, opRec, true); err != nil {
		return fail(rep, err)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "publish_claim", Status: "applied", Detail: claimPath(dirs.ClaimsDir, pol.Config.Seat)})

	stopPriorGeneration := func(stepName, detail string) error {
		if prevStateErr != nil || (prevState.HostPID == 0 && !prevState.LaunchAttempted) {
			return nil
		}
		var prevMan registeredManifest
		loaded, lerr := resolveTargetManifests(pol.Config.Seat, false, "", dirs.RegistryDir, dirs.SharedBinDir, eng.manifestAccess)
		if lerr == nil && len(loaded) == 1 {
			prevMan = loaded[0]
		} else if errors.Is(lerr, os.ErrNotExist) {
			if prevState.HostPID > 0 && (!hasOpRec || opRec.SanctuaryRunDir == "" || opRec.TargetUser == "" || opRec.TargetHome == "") {
				return newSeatError(ErrCodeInconsistentOverride, ErrorKindRuntime,
					fmt.Sprintf("running prior state (pid=%d) has no registered manifest and incomplete .ops recovery record; run manual down first", prevState.HostPID), lerr)
			}
			priorCfg := pol.Config
			if hasOpRec {
				if opRec.TargetUser != "" {
					priorCfg.User = opRec.TargetUser
				}
				if opRec.TargetHome != "" {
					priorCfg.Home = opRec.TargetHome
				}
				if priorCfg.Runtime != nil {
					rtCopy := *priorCfg.Runtime
					if opRec.ResolvedHostSocket != "" {
						rtCopy.Socket = opRec.ResolvedHostSocket
					} else if opRec.SanctuaryRunDir != "" {
						rtCopy.Socket = filepath.Join(opRec.SanctuaryRunDir, "host.sock")
					}
					if opRec.ResolvedProxyReadyFile != "" {
						rtCopy.ProxyReadyFile = opRec.ResolvedProxyReadyFile
					} else if opRec.ReservedProxyDir != "" {
						rtCopy.ProxyReadyFile = filepath.Join(opRec.ReservedProxyDir, "proxy-ready.json")
					}
					priorCfg.Runtime = &rtCopy
				}
			}
			prevMan = registeredManifest{cfg: priorCfg, path: filepath.Join(dirs.RegistryDir, pol.Config.Seat+".json"), owner: uint32(regOwner)}
		} else {
			return fmt.Errorf("reloading prior registered manifest before controlled replacement: %w", lerr)
		}
		var downRes SeatDownResult
		downOpts := SeatDownOptions{
			Seat:         pol.Config.Seat,
			RegistryDir:  dirs.RegistryDir,
			SandboxDir:   dirs.SandboxDir,
			LockDir:      dirs.LockDir,
			ClaimsDir:    dirs.ClaimsDir,
			SharedBinDir: dirs.SharedBinDir,
			Timeout:      opts.Timeout,
			Runner:       opts.Runner,
			Safety:       &sctx,
			GetEUID:      euidFn,
			LookupGroups: opts.LookupGroups,
			SandboxCheck: opts.SandboxCheck,
			ListUIDPIDs:  opts.ListUIDPIDs,
		}
		dErr := eng.downLocked(ctx, prevMan, downOpts, lifeLock, &downRes)
		downRes.OK = dErr == nil
		if dErr != nil {
			downRes.Error = dErr.Error()
		}
		if err := adaptSeatDown(downRes, dErr); err != nil {
			return err
		}
		prevState = seatLaunchState{}
		prevStateErr = os.ErrNotExist
		rep.Steps = append(rep.Steps, LifecycleStep{Name: stepName, Status: "applied", Detail: detail})
		return nil
	}

	enforceWaitingRevocation := func(seatUID int) (bool, error) {
		if revokingLocalTCPListen {
			if err := stopPriorGeneration("revoked_local_tcp_listen_down", "stopped prior allow_local_tcp_listen generation before awaiting convergence"); err != nil {
				return true, err
			}
			if seatUID >= MinSeatUID {
				if err := eng.ensureZeroSeatPIDs(pol.Config.Seat, uint32(seatUID)); err != nil {
					return true, err
				}
			}
			return false, nil
		}
		return prevStateErr == nil && prevState.AllowLocalTCPListen, nil
	}

	// On explicit allow_local_tcp_listen revocation (true -> false), stop any
	// active prior generation AND mechanically verify zero live seat PIDs
	// IMMEDIATELY after durable claim publication (even when no seatLaunchState
	// existed on disk) so revoked listener privileges never survive Stage 3/4/5/6
	// delays or failures (P1-6).
	if revokingLocalTCPListen {
		if err := stopPriorGeneration("revoked_local_tcp_listen_down", "stopped prior allow_local_tcp_listen generation immediately upon revocation"); err != nil {
			return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen: %w", err))
		}
		lookup := sctx.LookupUser
		if lookup == nil {
			lookup = defaultLookupUser
		}
		uidSet := map[uint32]bool{}
		priorResolved := false
		if u := strings.TrimSpace(priorManifestUser); u != "" {
			if acct := lookup(u); acct.Exists && acct.UID >= MinSeatUID {
				uidSet[uint32(acct.UID)] = true
				priorResolved = true
			} else if priorStateUID < MinSeatUID && opRec.CreatedUID < MinSeatUID {
				return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen: cannot verify zero live seat PIDs before Stage 3: prior opted-in manifest user %q did not resolve to a valid OS UID", u))
			}
		}
		if u := strings.TrimSpace(opRec.TargetUser); u != "" {
			if acct := lookup(u); acct.Exists && acct.UID >= MinSeatUID {
				uidSet[uint32(acct.UID)] = true
				priorResolved = true
			} else if opRec.CreatedUID < MinSeatUID && priorStateUID < MinSeatUID && !priorResolved {
				return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen: cannot verify zero live seat PIDs before Stage 3: prior operation target user %q did not resolve to a valid OS UID", u))
			}
		}
		if u := strings.TrimSpace(pol.Config.User); u != "" {
			if acct := lookup(u); acct.Exists && acct.UID >= MinSeatUID {
				uidSet[uint32(acct.UID)] = true
			}
		}
		if opRec.CreatedUID >= MinSeatUID {
			uidSet[uint32(opRec.CreatedUID)] = true
			priorResolved = true
		}
		if priorStateUID >= MinSeatUID {
			uidSet[priorStateUID] = true
			priorResolved = true
		}
		uids := make([]uint32, 0, len(uidSet))
		for uid := range uidSet {
			uids = append(uids, uid)
		}
		slices.Sort(uids)
		if len(uids) == 0 || (priorManifestUser != "" && !priorResolved) {
			return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen: cannot verify zero live seat PIDs before Stage 3: no resolvable OS UID for prior opted-in seat %q (user=%q)", pol.Config.Seat, fallback(priorManifestUser, pol.Config.User)))
		}
		for _, uid := range uids {
			if err := eng.ensureZeroSeatPIDs(pol.Config.Seat, uid); err != nil {
				return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen: %w", err))
			}
		}
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:   "revoked_local_tcp_listen_zero_pids",
			Status: "verified",
			Detail: fmt.Sprintf("confirmed 0 live seat PIDs across %d resolved uid(s) before Stage 3", len(uids)),
		})
	}

	// Stage 3: SyncBins ONCE explicitly under Level-2 .bins.lock (never silently unpinned in v2).
	var reqBins []SharedBinSpec
	var approvedDigests map[string]string
	if pol.Config.Tooling != nil {
		reqBins = pol.Config.Tooling.SharedBins
		approvedDigests = pol.Config.Tooling.ApprovedPlatformDigests
	}
	syncRep, serr := SyncBins(SyncBinsOptions{
		Harnesses:               pol.Config.Harnesses,
		DestDir:                 dirs.SharedBinDir,
		OperatorHome:            opID.HomeDir,
		Apply:                   true,
		GetEUID:                 euidFn,
		OperatorLookPath:        opts.OperatorLookPath,
		RequiredBins:            reqBins,
		ApprovedPlatformDigests: approvedDigests,
		RequireDestOnly:         true,
		LockDir:                 dirs.LockDir,
	})
	if err := adaptSyncBins(syncRep, serr); err != nil {
		return fail(rep, err)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "sync_bins", Status: "applied", Detail: dirs.SharedBinDir})

	// Stage 4: Dedicated v2 OS identity reconciliation.
	acct, err := reconcileSeatIdentityV2(ctx, pol, opID, &opRec, hasOpRec, opts, sctx, &rep.Steps)
	if err != nil {
		return fail(rep, err)
	}
	rep.UID = acct.UID

	// Stage 5: Check external Unix socket dependencies exist as S_IFSOCK (exit 3 awaiting_dependency).
	var missingDeps []string
	for _, ep := range pol.Config.UnixSocketEndpoints {
		p := canonicalizeDarwinPrefix(filepath.Clean(ep.Path))
		info, lerr := os.Lstat(p)
		if lerr != nil || info.Mode().Type() != os.ModeSocket {
			missingDeps = append(missingDeps, fmt.Sprintf("%s (%s)", ep.Name, ep.Path))
		}
	}
	if len(missingDeps) > 0 {
		effAllow, revErr := enforceWaitingRevocation(acct.UID)
		if revErr != nil {
			return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen before awaiting_dependency: %w", revErr))
		}
		we := &WaitingError{
			Code:                ErrCodeAwaitingDependency,
			Status:              "awaiting_dependency",
			Seat:                pol.Config.Seat,
			SeatUID:             acct.UID,
			OperationID:         opRec.OperationID,
			MissingDependencies: missingDeps,
			Detail:              fmt.Sprintf("external Unix socket endpoint(s) missing: %s (effective_allow_local_tcp_listen=%t pending_allow_local_tcp_listen=%t)", strings.Join(missingDeps, ", "), effAllow, pol.Config.AllowLocalTCPListen),
			Hint:                fmt.Sprintf("start external endpoint service(s) for seat uid=%d, then re-run: sudo curator-seat apply --config %s", acct.UID, fallback(opts.ConfigPath, "<seat.json>")),
		}
		return fail(rep, we)
	}

	// Stage 6: Verify operator-owned proxy convergence (exit 3 awaiting_proxy).
	_, _, desiredPolicySHA256, err := BuildDesiredProxyPolicy(pol.Config, opID.HomeDir)
	if err != nil {
		return fail(rep, err)
	}
	probeFn := opts.HealthProbe
	if probeFn == nil {
		probeFn = DefaultProxyHealthProbe
	}
	receipt, _, perr := ReadAndVerifyProxyConvergence(ctx, pol, opID, acct.UID, desiredPolicySHA256, probeFn)
	if perr != nil {
		effAllow, revErr := enforceWaitingRevocation(acct.UID)
		if revErr != nil {
			return fail(rep, fmt.Errorf("revoking allow_local_tcp_listen before awaiting_proxy: %w", revErr))
		}
		we := &WaitingError{
			Code:        ErrCodeAwaitingProxy,
			Status:      "awaiting_proxy",
			Seat:        pol.Config.Seat,
			SeatUID:     acct.UID,
			OperationID: opRec.OperationID,
			Detail:      fmt.Sprintf("%s (effective_allow_local_tcp_listen=%t pending_allow_local_tcp_listen=%t)", perr.Error(), effAllow, pol.Config.AllowLocalTCPListen),
			Hint:        fmt.Sprintf("run as operator (%s): curator-seat proxy-apply --config %s", opID.Username, fallback(opts.ConfigPath, "<seat.json>")),
		}
		return fail(rep, we)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "proxy_converged", Status: "applied", Detail: fmt.Sprintf("instance=%s", receipt.InstanceID)})

	// Stage 7: Prepare tooling plan (now with real seatUID), ResolvedEnv, SBPL, and content digest.
	toolingPlan, err := PrepareToolingPlan(pol.Config, opID, acct.UID)
	if err != nil {
		return fail(rep, err)
	}
	seatProxyDir := filepath.Join(pol.Config.Home, seatProxyArtifactsRelDir)
	profileEnvMap := make(map[string]map[string]string, len(receipt.Profiles))
	for pname, psum := range receipt.Profiles {
		if len(psum.SeatEnv) > 0 {
			profileEnvMap[pname] = psum.SeatEnv
		}
	}
	resolvedEnv, err := ResolveSeatEnvV2(pol, seatProxyDir, receipt.CapabilityEnv, profileEnvMap)
	if err != nil {
		return fail(rep, err)
	}
	expectedPlanSHA, err := ComputeExpectedPlanSHA256(pol, resolvedEnv)
	if err != nil {
		return fail(rep, err)
	}
	fw := seatfirewall.NewMacOSSeatbeltBackend()
	family := proxyLoopbackFamily(receipt.ListenAddr)
	fwPol := seatFirewallPolicy(pol.Config, pol.Runtime, uint32(acct.UID), uint32(opID.UID), uint32(max(0, a.sudo)), pol.EffectiveProxyPort, family, pol.SeatUnixSocketDirs, pol.ExternalUnixEndpoints)
	sbPlan, err := fw.Plan(fwPol)
	if err != nil {
		return fail(rep, err)
	}
	desiredDigest := ComputeActiveGenerationDigest(
		configSHA256,
		pol.ResourcePolicy,
		sha256Hex(sbPlan.Rules),
		receipt.EffectiveConfigSHA256,
		receipt.ArtifactsSHA256,
		toolingPlan.ContentDigest,
		expectedPlanSHA,
	)
	rep.ActiveGenerationDigest = desiredDigest

	// Fast-path unchanged check (R1:29, NEW-06): requires Verified==true, matching ActiveGenerationDigest,
	// authoritative published registry manifest matching desired serialized bytes, healthy live status,
	// AND verified on-disk managed files + proxy artifacts + plan.json!
	if !opts.SkipVerify && prevStateErr == nil && prevState.Verified && prevState.ActiveGenerationDigest == desiredDigest {
		desiredManifestBytes, dmErr := ValidateSerializedManifestSize(pol.Config)
		loadedReg, lrErr := resolveTargetManifests(pol.Config.Seat, false, "", dirs.RegistryDir, dirs.SharedBinDir, eng.manifestAccess)
		regMatches := dmErr == nil && lrErr == nil && len(loadedReg) == 1 && loadedReg[0].sourceSHA256 == sha256Hex(string(desiredManifestBytes))
		invOK := VerifyManagedInventory(pol.Config.Home, toolingPlan) == nil
		artOK := VerifySeatProxyArtifacts(pol.Config.Home, receipt.Artifacts, receipt.CABundleSHA256) == nil
		diskPlanHex, diskPlanExists, diskPlanErr := sha256RegularNoFollow(filepath.Clean(pol.ResolvedPlanFile))
		planOK := diskPlanErr == nil && diskPlanExists && "sha256:"+diskPlanHex == expectedPlanSHA
		if regMatches && invOK && artOK && planOK {
			regMan := loadedReg[0]
			var stRes SeatStatusResult
			stOpts := SeatStatusOptions{
				Seat:               pol.Config.Seat,
				RegistryDir:        dirs.RegistryDir,
				SandboxDir:         dirs.SandboxDir,
				LockDir:            dirs.LockDir,
				ClaimsDir:          dirs.ClaimsDir,
				SharedBinDir:       dirs.SharedBinDir,
				AllowedOperatorUID: opID.UID,
				HTTPClient:         opts.HTTPClient,
			}
			if stErr := eng.status(ctx, regMan, stOpts, &stRes); stErr == nil && stRes.Proxy.Healthy && stRes.Sanctuary.Alive && stRes.Sandbox.Status == "active" {
				if cerr := removePendingClaim(dirs.ClaimsDir, pol.Config.Seat); cerr != nil {
					return fail(rep, cerr)
				}
				opRec.LastVerifiedPhase = "active"
				opRec.ActiveListenPort = pol.EffectiveProxyPort
				if oerr := writeOpRecord(dirs.OpsDir, opRec, true); oerr != nil {
					return fail(rep, oerr)
				}
				rep.Status = "unchanged"
				rep.Steps = append(rep.Steps, LifecycleStep{Name: "unchanged_fast_path", Status: "skipped", Detail: "verified active generation, published manifest, and on-disk files unchanged"})
				return rep, nil
			}
		}
	}

	// Stage 8: Controlled replacement BEFORE publishing new artifacts/tooling/plan/env
	// so previous generation is cleanly stopped before mutating seat runtime files (HW-SEAT2-009, P1-15).
	if err := stopPriorGeneration("controlled_replacement_down", "stopped prior generation"); err != nil {
		return fail(rep, err)
	}

	// Stage 9: Copy public proxy artifacts + post-copy /healthz recheck (closes copy TOCTOU),
	// then materialize managed skills/AGENTS.md, workspace+plan.json, and .zshenv blocks.
	sourceEnvDir := filepath.Join(filepath.Dir(pol.Runtime.ProxyReadyFile), "env")
	if err := SyncSeatProxyArtifactsWithRunDir(pol.Config.Home, sourceEnvDir, dirs.RunDir, opID.UID, acct.UID, acct.GID, receipt.Artifacts, receipt.CABundleSHA256, true); err != nil {
		return fail(rep, err)
	}
	postProbe, postErr := probeFn(ctx, pol.EffectiveProxyPort)
	if postErr != nil || !postProbe.OK || postProbe.InstanceID != receipt.InstanceID || postProbe.ArtifactsSHA256 != receipt.ArtifactsSHA256 {
		return fail(rep, newSeatError(ErrCodeProxyNotConverged, ErrorKindRuntime,
			"proxy rotated or became unhealthy during artifact copy; re-run apply", postErr))
	}

	toolRes, err := ApplyToolingPlan(pol.Config.Home, acct.UID, acct.GID, toolingPlan, true)
	if err != nil {
		return fail(rep, err)
	}
	rep.Warnings = append(rep.Warnings, toolRes.Warnings...)
	if _, err := EnsureSeatWorkspaceAndPlan(pol, acct.UID, acct.GID, resolvedEnv, true); err != nil {
		return fail(rep, err)
	}
	if _, err := UpsertSeatZshenvOwned(pol.Config.Home, acct.UID, acct.GID, true); err != nil {
		return fail(rep, err)
	}
	if _, err := UpsertSeatZshenvEnv(pol.Config.Home, resolvedEnv, acct.UID, acct.GID, true); err != nil {
		return fail(rep, err)
	}
	if pol.Config.ZeroSecret == nil {
		if err := RemoveZeroSecretZshenv(pol.Config.Home, acct.UID, acct.GID, true); err != nil {
			return fail(rep, err)
		}
	}
	opRec.LastVerifiedPhase = "materialized"
	if err := writeOpRecord(dirs.OpsDir, opRec, true); err != nil {
		return fail(rep, err)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "materialize", Status: "applied", Detail: fmt.Sprintf("written=%d removed=%d", len(toolRes.Written), len(toolRes.Removed))})

	// Stage 10: Register manifest under Level-2 .registry.lock (with readback digest verification).
	regStatus, regSHA, rerr := registerLocked(ctx, pol, dirs, RegisterOptions{
		RegistryDir:  dirs.RegistryDir,
		SharedBinDir: dirs.SharedBinDir,
		ClaimsDir:    dirs.ClaimsDir,
		Force:        true,
		RootOnly:     opts.RootOnly,
		Safety:       &sctx,
		GetEUID:      euidFn,
	}, a)
	if err := adaptRegister(regStatus, regSHA, rerr); err != nil {
		return fail(rep, err)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "register", Status: "applied", Detail: fmt.Sprintf("%s sha256=%s", regStatus, regSHA[:12])})

	// Stage 11: Activate via upLocked with extended verify INSIDE rollbackNew boundary!
	man := registeredManifest{cfg: pol.Config, path: filepath.Join(dirs.RegistryDir, pol.Config.Seat+".json"), owner: uint32(regOwner)}
	var verifyRep *VerifySeatReport
	upOpts := SeatUpOptions{
		Seat:                   pol.Config.Seat,
		RegistryDir:            dirs.RegistryDir,
		SandboxDir:             dirs.SandboxDir,
		LockDir:                dirs.LockDir,
		OpsDir:                 dirs.OpsDir,
		ClaimsDir:              dirs.ClaimsDir,
		SharedBinDir:           dirs.SharedBinDir,
		Verify:                 !opts.SkipVerify,
		SkipVerifyPromote:      opts.SkipVerify,
		AllowedOperatorUID:     opID.UID,
		ResolvedEnv:            resolvedEnv,
		ActiveGenerationDigest: desiredDigest,
		Timeout:                opts.Timeout,
		Runner:                 opts.Runner,
		HTTPClient:             opts.HTTPClient,
		Safety:                 &sctx,
		GetEUID:                euidFn,
		LookupGroups:           opts.LookupGroups,
		SandboxCheck:           opts.SandboxCheck,
		PeerIdentity:           opts.PeerIdentity,
		ListUIDPIDs:            opts.ListUIDPIDs,
		ProcessInfo:            opts.ProcessInfo,
	}
	if !opts.SkipVerify {
		upOpts.VerifyLockedHook = func(vctx context.Context) error {
			vr, verr := verifySeatLocked(vctx, pol, opID, acct, lifeLock.dir, VerifySeatOptions{
				Seat:               pol.Config.Seat,
				Dirs:               dirs,
				LiveSmoke:          opts.LiveSmoke,
				Timeout:            opts.Timeout,
				Runner:             opts.Runner,
				HTTPClient:         opts.HTTPClient,
				HealthProbe:        probeFn,
				Safety:             &sctx,
				GetEUID:            euidFn,
				LookupUserByID:     opts.LookupUserByID,
				LookupGroups:       opts.LookupGroups,
				SandboxCheck:       opts.SandboxCheck,
				PeerIdentity:       opts.PeerIdentity,
				ListUIDPIDs:        opts.ListUIDPIDs,
				ProcessInfo:        opts.ProcessInfo,
				StatHome:           opts.StatHome,
				PathExists:         opts.PathExists,
				PluginVerify:       opts.PluginVerify,
				SkipNegativeProbes: opts.SkipNegativeProbes,
			}, &toolingPlan, receipt)
			verifyRep = &vr
			return verr
		}
	}
	var upRes SeatUpResult
	uErr := eng.upLocked(ctx, man, upOpts, lifeLock, &upRes)
	upRes.OK = uErr == nil
	if uErr != nil {
		upRes.Error = uErr.Error()
	}
	rep.Verify = verifyRep
	if err := adaptSeatUp(upRes, uErr); err != nil {
		return fail(rep, err)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "up_locked", Status: "applied", Detail: pol.ResolvedHostSocket})

	// Clear pending claim and mark active.
	_ = removePendingClaim(dirs.ClaimsDir, pol.Config.Seat)
	opRec.LastVerifiedPhase = "active"
	opRec.ActiveListenPort = pol.EffectiveProxyPort
	if err := writeOpRecord(dirs.OpsDir, opRec, true); err != nil {
		return fail(rep, err)
	}
	if opts.SkipVerify {
		rep.Status = "applied_unverified"
	} else {
		rep.Status = "applied"
	}
	return rep, nil
}

// RemoveSeatV2 executes strict operation-bound 2-phase teardown (HW-SEAT2-008):
// Phase A stops runtime + marks pending_retirement + waits (exit 3) for operator
// proxy-remove retired.json + unreachable /healthz; Phase B unregisters and cleans
// claims/ops while preserving /opt/curator/bin and OS user hw-*.
func RemoveSeatV2(ctx context.Context, opts RemoveOptions) (RemoveReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	euid := euidFn()
	fail := func(rep RemoveReport, err error) (RemoveReport, error) {
		rep.OK = false
		if rep.Status == "" {
			rep.Status = "error"
		}
		rep.Error = err.Error()
		var se *SeatError
		if errors.As(err, &se) {
			rep.ErrorCode = se.Code
		}
		var we *WaitingError
		if errors.As(err, &we) {
			rep.Status = we.Status
			rep.ErrorCode = we.Code
			rep.OperationID = we.OperationID
			rep.Hint = we.Hint
		}
		return rep, err
	}

	if err := ValidateSeatName(opts.Seat); err != nil {
		return fail(RemoveReport{Seat: opts.Seat}, newSeatError(ErrCodeV1V2Mismatch, ErrorKindUsage, err.Error(), err))
	}
	if !opts.DryRun && euid != 0 {
		return fail(RemoveReport{Seat: opts.Seat}, newSeatError(ErrCodeRootRequired, ErrorKindUsage,
			"remove requires root (run via sudo curator-seat remove --seat <name> --confirm)", nil))
	}
	if !opts.DryRun && !opts.Confirm {
		return fail(RemoveReport{Seat: opts.Seat}, newSeatError(ErrCodeConfirmationRequired, ErrorKindUsage,
			"remove is destructive and requires --confirm", nil))
	}

	dirs := DefaultEffectiveDirs(opts.Dirs)
	rep := RemoveReport{
		OK:             true,
		Seat:           opts.Seat,
		UserDeleteHint: fmt.Sprintf("sudo curator-seat delete --seat %s --apply", opts.Seat),
	}
	if opts.DryRun {
		rep.Status = "dry_run"
		rep.Steps = []LifecycleStep{
			{Name: "phase_a_stop_runtime", Status: "planned", Detail: "stop Sanctuary, remove .sb, verify zero seat PIDs, mark pending_retirement"},
			{Name: "operator_proxy_remove", Status: "planned", Detail: fmt.Sprintf("curator-seat proxy-remove --seat %s --confirm", opts.Seat)},
			{Name: "phase_b_unregister", Status: "planned", Detail: "verify retired.json + unreachable /healthz, remove manifest, claim, and .ops (preserving /opt/curator/bin and OS user)"},
		}
		return rep, nil
	}

	// Resolve authoritative persisted EffectiveDirs BEFORE acquiring lifecycle lock so
	// lockSeatLifecycle targets the exact persisted LockDir (P0-04 / HW-SEAT2-002/007).
	preOpRec, hasPreOp, preErr := readOpRecord(dirs.OpsDir, opts.Seat)
	if preErr != nil {
		return fail(rep, preErr)
	}
	if hasPreOp && preOpRec.Dirs != (EffectiveDirs{}) {
		reconciled, rerr := reconcileEffectiveDirsOverride(opts.Dirs, preOpRec.Dirs)
		if rerr != nil {
			return fail(rep, rerr)
		}
		dirs = reconciled
	}

	lifeLock, err := lockSeatLifecycle(ctx, dirs.LockDir, opts.Seat, opts.Timeout)
	if err != nil {
		return fail(rep, err)
	}
	defer lifeLock.Close()

	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	if sctx.LookupUser == nil {
		sctx.LookupUser = defaultLookupUser
	}
	a := newManifestAccess(euid, &sctx)
	eng := newSeatEngine(&sctx, euid, opts.Runner, opts.Timeout, opts.LookupGroups, opts.SandboxCheck, nil, opts.ListUIDPIDs, nil)

	// Re-read .ops under lock and verify EffectiveDirs did not drift concurrently (P0-04).
	opRec, hasOpRec, err := readOpRecord(dirs.OpsDir, opts.Seat)
	if err != nil {
		return fail(rep, err)
	}
	if hasOpRec && opRec.Dirs != (EffectiveDirs{}) {
		reconciled, rerr := reconcileEffectiveDirsOverride(opts.Dirs, opRec.Dirs)
		if rerr != nil {
			return fail(rep, rerr)
		}
		if reconciled.LockDir != dirs.LockDir {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("lock_dir changed concurrently during remove (%q -> %q)", dirs.LockDir, reconciled.LockDir), nil))
		}
		dirs = reconciled
	}
	claim, hasClaim, err := readPendingClaim(dirs.ClaimsDir, opts.Seat)
	if err != nil {
		return fail(rep, err)
	}
	var regMan *registeredManifest
	if loaded, lerr := resolveTargetManifests(opts.Seat, false, "", dirs.RegistryDir, dirs.SharedBinDir, a); lerr == nil && len(loaded) == 1 {
		regMan = &loaded[0]
	} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return fail(rep, lerr)
	}

	// Canonical 5-field OperatorIdentity reconciliation against live OS account across retirement (P0-03 / R1:10).
	sudoUIDEnv := os.Getenv("SUDO_UID")
	sudoUserEnv := fallback(sctx.SudoUser, os.Getenv("SUDO_USER"))
	if hasOpRec {
		liveOp, oserr := ReconcilePersistedOperatorAgainstOS(opRec.Operator, sctx.LookupUser, opts.LookupUserByID)
		if oserr != nil {
			return fail(rep, oserr)
		}
		hasExplicitOpCtx := sudoUIDEnv != "" || sudoUserEnv != "" ||
			(regMan != nil && regMan.cfg.IsV2() && regMan.cfg.Proxy != nil && (strings.TrimSpace(regMan.cfg.Proxy.OperatorUser) != "" || strings.TrimSpace(regMan.cfg.Proxy.OperatorHome) != ""))
		if hasExplicitOpCtx {
			probeCfg := SeatConfig{Seat: opts.Seat, User: opRec.TargetUser}
			if regMan != nil && regMan.cfg.IsV2() {
				probeCfg = regMan.cfg
			}
			curOp, rerr := ResolveOperatorIdentityForRoot(probeCfg, sudoUIDEnv, sudoUserEnv, sctx.LookupUser, opts.LookupUserByID)
			if rerr != nil {
				var se *SeatError
				// Home-only manifest declaration without SUDO context: validate against liveOp directly (P0-03)!
				if errors.As(rerr, &se) && se.Code == ErrCodeOperatorIdentityReq {
					if cerr := ValidateOperatorAgainstConfig(probeCfg, liveOp); cerr != nil {
						return fail(rep, cerr)
					}
				} else {
					return fail(rep, rerr)
				}
			} else if err := ReconcileOperatorIdentity(liveOp, curOp); err != nil {
				return fail(rep, err)
			}
		}
		if regMan != nil && regMan.cfg.IsV2() {
			if cerr := ValidateOperatorAgainstConfig(regMan.cfg, liveOp); cerr != nil {
				return fail(rep, cerr)
			}
		}
	} else if regMan != nil && regMan.cfg.IsV2() {
		if _, rerr := ResolveOperatorIdentityForRoot(regMan.cfg, sudoUIDEnv, sudoUserEnv, sctx.LookupUser, opts.LookupUserByID); rerr != nil {
			return fail(rep, rerr)
		}
	}

	// Determine operation ID, operator UID, proxy port, and proxy run dir.
	opIDStr := ""
	if hasOpRec && opRec.PendingRetirement && opRec.OperationID != "" {
		opIDStr = opRec.OperationID
	} else if hasClaim && claim.PendingRetirement && claim.OperationID != "" {
		opIDStr = claim.OperationID
	} else {
		hexID, gerr := randomHexSecret(12)
		if gerr != nil {
			return fail(rep, gerr)
		}
		opIDStr = "retire-" + hexID
	}
	rep.OperationID = opIDStr

	var opUID int
	var portsToConfirm []uint16
	addConfirmPort := func(p uint16) {
		if p == 0 {
			return
		}
		for _, existing := range portsToConfirm {
			if existing == p {
				return
			}
		}
		portsToConfirm = append(portsToConfirm, p)
	}
	opAllowedPorts := map[uint16]bool{}
	claimAllowedPorts := map[uint16]bool{}
	proxyRunDir := canonicalizeDarwinPrefix(filepath.Join(dirs.RunDir, opts.Seat, "proxy"))
	proxyReadyFile := filepath.Join(proxyRunDir, "proxy-ready.json")
	sancRunDir := canonicalizeDarwinPrefix(filepath.Join(dirs.RunDir, opts.Seat, "sanctuary"))
	hostSocket := ""
	targetUser := ""
	targetHome := ""
	targetWorkspace := ""
	planFile := ""
	hasPersistedProxyDir := false
	hasPersistedProxyReadyFile := false
	hasPersistedSancDir := false
	hasPersistedHostSocket := false
	if hasOpRec {
		opUID = opRec.Operator.UID
		if opRec.ActiveListenPort > 0 {
			opAllowedPorts[opRec.ActiveListenPort] = true
			addConfirmPort(opRec.ActiveListenPort)
		}
		if opRec.ListenPort > 0 {
			opAllowedPorts[opRec.ListenPort] = true
			addConfirmPort(opRec.ListenPort)
		}
		if opRec.TargetUser != "" {
			targetUser = opRec.TargetUser
		}
		if opRec.TargetHome != "" {
			targetHome = canonicalizeDarwinPrefix(filepath.Clean(opRec.TargetHome))
		}
		if opRec.TargetWorkspace != "" {
			targetWorkspace = canonicalizeDarwinPrefix(filepath.Clean(opRec.TargetWorkspace))
		}
		if opRec.ResolvedPlanFile != "" {
			planFile = canonicalizeDarwinPrefix(filepath.Clean(opRec.ResolvedPlanFile))
		}
		if opRec.ReservedProxyDir != "" {
			proxyRunDir = canonicalizeDarwinPrefix(filepath.Clean(opRec.ReservedProxyDir))
			proxyReadyFile = filepath.Join(proxyRunDir, "proxy-ready.json")
			hasPersistedProxyDir = true
		}
		if opRec.ResolvedProxyReadyFile != "" {
			proxyReadyFile = canonicalizeDarwinPrefix(filepath.Clean(opRec.ResolvedProxyReadyFile))
			hasPersistedProxyReadyFile = true
			if !hasPersistedProxyDir {
				proxyRunDir = canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(proxyReadyFile)))
				hasPersistedProxyDir = true
			}
		}
		if opRec.SanctuaryRunDir != "" {
			sancRunDir = canonicalizeDarwinPrefix(filepath.Clean(opRec.SanctuaryRunDir))
			hasPersistedSancDir = true
		}
		if opRec.ResolvedHostSocket != "" {
			hostSocket = canonicalizeDarwinPrefix(filepath.Clean(opRec.ResolvedHostSocket))
			hasPersistedHostSocket = true
			if !hasPersistedSancDir {
				sancRunDir = canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(hostSocket)))
				hasPersistedSancDir = true
			}
		}
	}
	if hasClaim {
		if opUID > 0 && claim.OperatorUID > 0 && claim.OperatorUID != opUID {
			return fail(rep, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
				fmt.Sprintf("pending claim operator_uid %d disagrees with operation record uid %d", claim.OperatorUID, opUID), nil))
		}
		if opUID == 0 {
			opUID = claim.OperatorUID
		}
		if len(opAllowedPorts) > 0 {
			if claim.ListenPort > 0 && !opAllowedPorts[claim.ListenPort] {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim listen_port %d disagrees with persisted operation ports", claim.ListenPort), nil))
			}
			if claim.ActiveListenPort > 0 && !opAllowedPorts[claim.ActiveListenPort] {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim active_listen_port %d disagrees with persisted operation ports", claim.ActiveListenPort), nil))
			}
		}
		if claim.ListenPort > 0 {
			claimAllowedPorts[claim.ListenPort] = true
			addConfirmPort(claim.ListenPort)
		}
		if claim.ActiveListenPort > 0 {
			claimAllowedPorts[claim.ActiveListenPort] = true
			addConfirmPort(claim.ActiveListenPort)
		}
		if claim.ReservedProxyDir != "" {
			cleanClaimProxy := canonicalizeDarwinPrefix(filepath.Clean(claim.ReservedProxyDir))
			if hasPersistedProxyDir && cleanClaimProxy != proxyRunDir {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim reserved_proxy_dir %q disagrees with persisted %q", cleanClaimProxy, proxyRunDir), nil))
			}
			proxyRunDir = cleanClaimProxy
			if !hasPersistedProxyReadyFile {
				proxyReadyFile = filepath.Join(proxyRunDir, "proxy-ready.json")
			}
			hasPersistedProxyDir = true
		}
		if claim.ResolvedProxyReadyFile != "" {
			cleanClaimReady := canonicalizeDarwinPrefix(filepath.Clean(claim.ResolvedProxyReadyFile))
			if hasPersistedProxyDir && canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(cleanClaimReady))) != proxyRunDir {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim resolved_proxy_ready_file %q dir disagrees with persisted %q", cleanClaimReady, proxyRunDir), nil))
			}
			if hasPersistedProxyReadyFile && cleanClaimReady != proxyReadyFile {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim resolved_proxy_ready_file %q disagrees with persisted %q", cleanClaimReady, proxyReadyFile), nil))
			}
			proxyReadyFile = cleanClaimReady
			hasPersistedProxyReadyFile = true
			if !hasPersistedProxyDir {
				proxyRunDir = canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(cleanClaimReady)))
				hasPersistedProxyDir = true
			}
		}
		if claim.ResolvedHostSocket != "" {
			cleanClaimSock := canonicalizeDarwinPrefix(filepath.Clean(claim.ResolvedHostSocket))
			if hasPersistedSancDir && canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(cleanClaimSock))) != sancRunDir {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim resolved_host_socket %q dir disagrees with persisted %q", cleanClaimSock, sancRunDir), nil))
			}
			if hasPersistedHostSocket && cleanClaimSock != hostSocket {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("pending claim resolved_host_socket %q disagrees with persisted %q", cleanClaimSock, hostSocket), nil))
			}
			hostSocket = cleanClaimSock
			hasPersistedHostSocket = true
			if !hasPersistedSancDir {
				sancRunDir = canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(cleanClaimSock)))
				hasPersistedSancDir = true
			}
		}
	}
	if regMan != nil && regMan.cfg.IsV2() {
		regPol, perr := resolveSeatPolicy(regMan.cfg, dirs, nil)
		if perr != nil {
			return fail(rep, perr)
		}
		if targetUser != "" && regPol.Config.User != targetUser {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest user %q disagrees with persisted %q", regPol.Config.User, targetUser), nil))
		}
		regHome := canonicalizeDarwinPrefix(filepath.Clean(regPol.Config.Home))
		if targetHome != "" && regHome != targetHome {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest home %q disagrees with persisted %q", regHome, targetHome), nil))
		}
		regWorkspace := canonicalizeDarwinPrefix(filepath.Clean(regPol.Runtime.Workspace))
		if targetWorkspace != "" && regWorkspace != targetWorkspace {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest workspace %q disagrees with persisted %q", regWorkspace, targetWorkspace), nil))
		}
		regPlan := canonicalizeDarwinPrefix(filepath.Clean(regPol.ResolvedPlanFile))
		if planFile != "" && regPlan != planFile {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest plan_file %q disagrees with persisted %q", regPlan, planFile), nil))
		}
		// Reconcile registered listen_port against persisted active/pending ports
		// (accepts legitimate port-migration intermediate cancellation while rejecting
		// any unrelated port; R4-05).
		if regPol.EffectiveProxyPort > 0 {
			if len(opAllowedPorts) > 0 && !opAllowedPorts[regPol.EffectiveProxyPort] {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("registered manifest listen_port %d disagrees with persisted operation ports", regPol.EffectiveProxyPort), nil))
			}
			if len(opAllowedPorts) == 0 && len(claimAllowedPorts) > 0 && !claimAllowedPorts[regPol.EffectiveProxyPort] {
				return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
					fmt.Sprintf("registered manifest listen_port %d disagrees with pending claim ports", regPol.EffectiveProxyPort), nil))
			}
			addConfirmPort(regPol.EffectiveProxyPort)
		}
		manProxyDir := canonicalizeDarwinPrefix(filepath.Clean(regPol.ReservedProxyDir))
		if hasPersistedProxyDir && manProxyDir != proxyRunDir {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest proxy dir %q disagrees with persisted %q", manProxyDir, proxyRunDir), nil))
		}
		proxyRunDir = manProxyDir
		hasPersistedProxyDir = true

		manReadyFile := canonicalizeDarwinPrefix(filepath.Clean(regPol.Runtime.ProxyReadyFile))
		if hasPersistedProxyReadyFile && manReadyFile != proxyReadyFile {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest proxy_ready_file %q disagrees with persisted %q", manReadyFile, proxyReadyFile), nil))
		}
		proxyReadyFile = manReadyFile
		hasPersistedProxyReadyFile = true

		manSancDir := canonicalizeDarwinPrefix(filepath.Clean(filepath.Dir(regPol.ResolvedHostSocket)))
		if hasPersistedSancDir && manSancDir != sancRunDir {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest sanctuary dir %q disagrees with persisted %q", manSancDir, sancRunDir), nil))
		}
		sancRunDir = manSancDir
		hasPersistedSancDir = true

		manHostSock := canonicalizeDarwinPrefix(filepath.Clean(regPol.ResolvedHostSocket))
		if hasPersistedHostSocket && manHostSock != hostSocket {
			return fail(rep, newSeatError(ErrCodeInconsistentOverride, ErrorKindUsage,
				fmt.Sprintf("registered manifest host socket %q disagrees with persisted %q", manHostSock, hostSocket), nil))
		}
		hostSocket = manHostSock
		hasPersistedHostSocket = true

		if opUID == 0 {
			if resolvedOp, rerr := ResolveOperatorIdentityForRoot(regMan.cfg, sudoUIDEnv, sudoUserEnv, sctx.LookupUser, opts.LookupUserByID); rerr == nil {
				opUID = resolvedOp.UID
			} else {
				var se *SeatError
				if errors.As(rerr, &se) && se.Code == ErrCodeCustodyViolation {
					return fail(rep, rerr)
				}
			}
		}
	}

	// Mark pending_retirement on .ops and claim before stopping runtime (blocks concurrent Apply/SeatUp).
	if hasOpRec {
		opRec.OperationID = opIDStr
		opRec.PendingRetirement = true
		opRec.LastVerifiedPhase = "retiring"
		if err := writeOpRecord(dirs.OpsDir, opRec, true); err != nil {
			return fail(rep, err)
		}
	}
	if hasClaim || (regMan != nil && regMan.cfg.IsV2()) {
		c := claim
		c.SchemaVersion = pendingClaimSchema
		c.Seat = opts.Seat
		c.OperationID = opIDStr
		c.OperatorUID = opUID
		if hasOpRec && opRec.ListenPort > 0 {
			c.ListenPort = opRec.ListenPort
		} else if len(portsToConfirm) > 0 {
			c.ListenPort = portsToConfirm[0]
		}
		c.ActiveListenPort = 0
		for _, p := range portsToConfirm {
			if p != c.ListenPort {
				c.ActiveListenPort = p
				break
			}
		}
		c.ReservedProxyDir = proxyRunDir
		if hasPersistedProxyReadyFile {
			c.ResolvedProxyReadyFile = proxyReadyFile
		}
		if hasPersistedHostSocket {
			c.ResolvedHostSocket = hostSocket
		}
		c.PendingRetirement = true
		if err := writePendingClaim(dirs.ClaimsDir, c, true); err != nil {
			return fail(rep, err)
		}
	}

	// Phase A: Stop runtime via downLocked if manifest exists.
	if regMan != nil {
		var downRes SeatDownResult
		downOpts := SeatDownOptions{
			Seat:         opts.Seat,
			RegistryDir:  dirs.RegistryDir,
			SandboxDir:   dirs.SandboxDir,
			LockDir:      dirs.LockDir,
			ClaimsDir:    dirs.ClaimsDir,
			SharedBinDir: dirs.SharedBinDir,
			Timeout:      opts.Timeout,
			Runner:       opts.Runner,
			Safety:       &sctx,
			GetEUID:      euidFn,
			LookupGroups: opts.LookupGroups,
			SandboxCheck: opts.SandboxCheck,
			ListUIDPIDs:  opts.ListUIDPIDs,
		}
		dErr := eng.downLocked(ctx, *regMan, downOpts, lifeLock, &downRes)
		downRes.OK = dErr == nil
		if dErr != nil {
			downRes.Error = dErr.Error()
		}
		if err := adaptSeatDown(downRes, dErr); err != nil {
			return fail(rep, err)
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "down_locked", Status: "applied", Detail: "runtime stopped and Seatbelt profile removed"})
	} else {
		_ = removeSeatLaunchState(lifeLock.dir, opts.Seat)
		_ = removeAdmittedProcesses(lifeLock.dir, opts.Seat)
	}
	// R6-01 / SPEC-029:144: Restrict recursive os.RemoveAll strictly to the verified
	// dedicated Sanctuary runtime directory (<RunDir>/<seat>/sanctuary, never overlapping
	// seat home/workspace and never traversing symlinks). For any custom runtime.socket
	// outside that dedicated directory (including inside a workspace), remove ONLY the
	// socket file itself after Lstat confirms os.ModeSocket.
	dedicatedSancDir := canonicalizeDarwinPrefix(filepath.Join(dirs.RunDir, opts.Seat, "sanctuary"))
	cleanSancDir := canonicalizeDarwinPrefix(filepath.Clean(sancRunDir))
	canRecursiveClean := strings.EqualFold(cleanSancDir, dedicatedSancDir) &&
		targetHome != "" && targetWorkspace != "" &&
		!pathsOverlapCaseInsensitive(cleanSancDir, targetHome) &&
		!pathsOverlapCaseInsensitive(cleanSancDir, targetWorkspace)
	if canRecursiveClean {
		if err := checkNoSymlinkAncestors(dedicatedSancDir); err != nil {
			return fail(rep, err)
		}
		if info, lerr := os.Lstat(dedicatedSancDir); lerr == nil {
			if !info.IsDir() {
				return fail(rep, newSeatError(ErrCodeCustodyViolation, ErrorKindUsage,
					fmt.Sprintf("dedicated sanctuary path %q is not a directory", dedicatedSancDir), nil))
			}
			if err := os.RemoveAll(dedicatedSancDir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fail(rep, err)
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return fail(rep, lerr)
		}
	} else if hasPersistedHostSocket && hostSocket != "" {
		if err := checkNoSymlinkAncestors(hostSocket); err != nil {
			return fail(rep, err)
		}
		if info, lerr := os.Lstat(hostSocket); lerr == nil && info.Mode()&os.ModeSocket != 0 {
			if err := os.Remove(hostSocket); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fail(rep, err)
			}
		} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
			return fail(rep, lerr)
		}
	}

	// Determine whether operator proxy retirement is required before unregistering.
	probeFn := opts.HealthProbe
	if probeFn == nil {
		probeFn = DefaultProxyHealthProbe
	}
	proxyNeeded := false
	if regMan != nil && regMan.cfg.IsV2() {
		proxyNeeded = true
	} else if len(portsToConfirm) > 0 {
		// Unpublished claim: check if proxy-ready file exists OR any bound listener is NOT
		// confirmed unreachable (reachable HTTP 503 OR indeterminate timeout/cancel both fail closed; P0-06 / R1:14 / R4-05).
		if _, serr := os.Lstat(proxyReadyFile); serr == nil {
			proxyNeeded = true
		} else {
			for _, port := range portsToConfirm {
				if pr, _ := probeFn(ctx, port); !pr.ConfirmedUnreachable || pr.Reachable || pr.OK {
					proxyNeeded = true
					break
				}
			}
		}
	} else if hasOpRec || hasClaim {
		// Durable v2 records without any resolved bound listen port MUST NOT bypass
		// zero-port confirmation and finalize retirement (P0-06).
		proxyNeeded = true
	}

	if proxyNeeded {
		retiredPath := filepath.Join(proxyRunDir, "retired.json")
		_, retErr := readProxyRetiredReceipt(retiredPath, opIDStr, opts.Seat, opUID)
		listenerNotConfirmedGone := false
		var probeDetail string
		if len(portsToConfirm) == 0 {
			listenerNotConfirmedGone = true
			probeDetail = fmt.Sprintf("cannot confirm proxy unreachability for seat %q: no bound listen port resolved (P0-06 requires confirmed ECONNREFUSED)", opts.Seat)
		} else {
			for _, port := range portsToConfirm {
				pr, perr := probeFn(ctx, port)
				if !pr.ConfirmedUnreachable || pr.Reachable || pr.OK {
					listenerNotConfirmedGone = true
					probeDetail = fmt.Sprintf("proxy listener on 127.0.0.1:%d could not be confirmed unreachable (reachable=%t status=%d err=%v; P0-06 requires confirmed ECONNREFUSED)", port, pr.Reachable, pr.StatusCode, perr)
					break
				}
			}
		}
		if retErr != nil || listenerNotConfirmedGone {
			detail := "operator proxy retirement receipt missing or invalid"
			if retErr != nil {
				detail = retErr.Error()
			}
			if listenerNotConfirmedGone {
				detail = probeDetail
			}
			we := &WaitingError{
				Code:        ErrCodeAwaitingProxyRetire,
				Status:      "awaiting_proxy_retirement",
				Seat:        opts.Seat,
				OperationID: opIDStr,
				Detail:      detail,
				Hint:        fmt.Sprintf("run as operator: curator-seat proxy-remove --seat %s --operation-id %s --confirm, then re-run: sudo curator-seat remove --seat %s --confirm", opts.Seat, opIDStr, opts.Seat),
			}
			return fail(rep, we)
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "verify_proxy_retired", Status: "applied", Detail: retiredPath})
	}

	// Phase B: Remove root-private directory binding BEFORE finalizing unregistration so
	// cleanup failures keep retirement state retryable instead of reporting "removed" (Gate-2 P2-2).
	if err := removeSeatDirBinding(lifeLock.dir, opts.Seat); err != nil {
		return fail(rep, fmt.Errorf("removing seat directory binding: %w", err))
	}
	// Finalize unregistration + claim + operation record cleanup atomically under Level-2 .registry.lock (HW-SEAT2-008).
	if err := finalizeRetirementLocked(ctx, opts.Seat, dirs, a); err != nil {
		return fail(rep, err)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "unregister_and_cleanup", Status: "applied", Detail: "manifest, claim, and operation record removed; /opt/curator/bin and OS user preserved"})
	rep.Status = "removed"
	return rep, nil
}
