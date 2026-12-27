package seatprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// LifecycleStep describes one planned or executed provisioning/teardown step.
type LifecycleStep struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"` // planned | applied | skipped | failed
	Command []string `json:"command,omitempty"`
	Detail  string   `json:"detail,omitempty"`
}

// ProvisionOptions configures `curator-seat create` (alias `provision`).
type ProvisionOptions struct {
	Config             SeatConfig
	Apply              bool
	SkipSyncBins       bool
	SkipIsolationCheck bool
	SharedBinDir       string
	RunDir             string
	SharedSystemDirs   []string
	Timeout            time.Duration
	Runner             Runner
	Safety             *SafetyContext
	GetEUID            func() int
	WriteMarker        func(path string, marker SeatMarker) error
	MkdirHome          func(path string) error
	StatHome           func(string) HomeMeta
	PathExists         func(string) bool
	OperatorLookPath   func(binary string) string
	OperatorUID        int
}

// ProvisionReport records dry-run or applied provisioning results plus
// shared binary staging and post-provision isolation verification.
type ProvisionReport struct {
	Applied    bool             `json:"applied"`
	OK         bool             `json:"ok"`
	User       string           `json:"user"`
	Home       string           `json:"home"`
	Group      string           `json:"group,omitempty"`
	MarkerPath string           `json:"marker_path"`
	Steps      []LifecycleStep  `json:"steps"`
	SyncBins   *SyncBinsReport  `json:"sync_bins,omitempty"`
	Isolation  *IsolationReport `json:"isolation,omitempty"`
	Error      string           `json:"error,omitempty"`
}

// Provision dry-runs (default) or idempotently applies unprivileged macOS seat
// user creation, 0700 shifted home, root-owned .curator-seat.json marker,
// IPC group membership, and automatic post-provision CheckIsolation.
func Provision(ctx context.Context, opts ProvisionOptions) (ProvisionReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := opts.Config.WithDefaults()
	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	if err := cfg.Validate(sctx); err != nil {
		return ProvisionReport{}, err
	}
	acct, err := ValidateSafety(cfg.User, cfg.Home, sctx)
	if err != nil {
		return ProvisionReport{}, err
	}

	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	mkdirHome := opts.MkdirHome
	if mkdirHome == nil {
		mkdirHome = func(p string) error { return os.MkdirAll(p, 0o700) }
	}
	writeMarker := opts.WriteMarker
	if writeMarker == nil {
		writeMarker = writeSeatMarkerFile
	}

	markerPath := MarkerPath(cfg.Home)
	rep := ProvisionReport{
		Applied:    opts.Apply,
		OK:         true,
		User:       cfg.User,
		Home:       cfg.Home,
		Group:      cfg.Group,
		MarkerPath: markerPath,
		Steps:      []LifecycleStep{},
	}

	operatorMember := strings.TrimSpace(sctx.SudoUser)
	if operatorMember == "" && sctx.CurrentUser != "" && sctx.CurrentUser != "root" {
		operatorMember = sctx.CurrentUser
	}

	runDir := strings.TrimSpace(opts.RunDir)
	if runDir == "" {
		runDir = DefaultRunDir
	}
	runDir = filepath.Clean(runDir)
	seatsParent := filepath.Dir(cfg.Home)

	if !opts.Apply {
		if cfg.Group != "" {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "ensure_group",
				Status:  "planned",
				Command: []string{"dseditgroup", "-o", "create", cfg.Group},
				Detail:  "create shared IPC group if absent",
			})
		}
		if !isUnderDir(cfg.Home, "/Users") {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "ensure_seats_root",
				Status:  "planned",
				Command: []string{"mkdir", "-p", seatsParent},
				Detail:  fmt.Sprintf("ensure dedicated seats root %s (0755, root:wheel)", seatsParent),
			})
		}
		if cfg.Group != "" {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "ensure_run_dir",
				Status:  "planned",
				Command: []string{"chmod", "3770", runDir},
				Detail:  fmt.Sprintf("mkdir -p %s && chown root:%s %s && chmod 3770 %s", runDir, cfg.Group, runDir, runDir),
			})
		}
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:    "ensure_user",
			Status:  "planned",
			Command: []string{"sysadminctl", "-addUser", cfg.User, "-fullName", cfg.FullName, "-home", cfg.Home, "-shell", "/bin/zsh", "-password", "<ephemeral-locked>"},
			Detail:  "create unprivileged user non-interactively with discarded random password",
		})
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:    "lock_password",
			Status:  "planned",
			Command: []string{"dscl", ".", "-create", "/Users/" + cfg.User, "Password", "*"},
			Detail:  "lock interactive password login while keeping sudo -u / launchctl asuser functional",
		})
		if cfg.Hidden {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "hide_user",
				Status:  "planned",
				Command: []string{"dscl", ".", "-create", "/Users/" + cfg.User, "IsHidden", "1"},
			})
		}
		harnessDirs, hdErr := SeatHarnessDirs(cfg.Home, cfg.Harnesses)
		if hdErr != nil {
			return ProvisionReport{}, hdErr
		}
		rep.Steps = append(rep.Steps,
			LifecycleStep{
				Name:    "ensure_home_0700",
				Status:  "planned",
				Command: []string{"chmod", "0700", cfg.Home},
				Detail:  fmt.Sprintf("mkdir -p %s && chown -R %s:staff %s && chmod 0700 %s", cfg.Home, cfg.User, cfg.Home, cfg.Home),
			},
			LifecycleStep{
				Name:   "ensure_harness_dirs",
				Status: "planned",
				Detail: fmt.Sprintf("mkdir -p (0700, owned by %s:staff): %s", cfg.User, strings.Join(harnessDirs, ", ")),
			},
			LifecycleStep{
				Name:   "write_zshenv",
				Status: "planned",
				Detail: fmt.Sprintf("upsert %s/.zshenv (0644, owned by %s:staff) adding %s:/opt/homebrew/bin:/usr/local/bin to PATH", cfg.Home, cfg.User, SharedBinDir),
			},
			LifecycleStep{
				Name:   "write_seat_marker",
				Status: "planned",
				Detail: fmt.Sprintf("write %s (0644, root-owned)", markerPath),
			},
		)
		if cfg.Group != "" {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "add_seat_to_group",
				Status:  "planned",
				Command: []string{"dseditgroup", "-o", "edit", "-a", cfg.User, "-t", "user", cfg.Group},
			})
			if operatorMember != "" {
				rep.Steps = append(rep.Steps, LifecycleStep{
					Name:    "add_operator_to_group",
					Status:  "planned",
					Command: []string{"dseditgroup", "-o", "edit", "-a", operatorMember, "-t", "user", cfg.Group},
				})
			}
		}
		if !opts.SkipSyncBins {
			syncRep, serr := SyncBins(SyncBinsOptions{
				Harnesses:        cfg.Harnesses,
				DestDir:          opts.SharedBinDir,
				SharedSystemDirs: opts.SharedSystemDirs,
				OperatorHome:     sctx.OperatorHome,
				Apply:            false,
				GetEUID:          euidFn,
				OperatorLookPath: opts.OperatorLookPath,
			})
			if serr == nil {
				rep.SyncBins = &syncRep
				rep.Steps = append(rep.Steps, LifecycleStep{
					Name:   "sync_bins",
					Status: "planned",
					Detail: fmt.Sprintf("stage operator binaries into %s (%d binaries inspected)", syncRep.DestDir, len(syncRep.Items)),
				})
			}
		}
		if !opts.SkipIsolationCheck {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:   "check_isolation",
				Status: "planned",
				Detail: "run CheckIsolation verifying distinct UID, 0700 shifted HOME, and operator EACCES",
			})
		}
		return rep, nil
	}

	// --apply requires root privileges.
	if euidFn() != 0 {
		err := errors.New("seatprobe: create --apply requires root (run via sudo curator-seat create ... --apply)")
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}

	// Safety guard (P0-1 / P1-2):
	// 1. If the OS account already exists, its reported OS home MUST be non-empty,
	//    match cfg.Home exactly, and carry a valid matching seat marker (never create
	//    a second inconsistent seat identity under a different home path).
	// 2. Even if the OS account does not exist yet, NEVER chown -R or adopt an
	//    already-existing non-seat directory lacking a valid matching seat marker,
	//    and NEVER provision beneath an existing seat's home directory!
	if err := refuseSeatMarkerAncestor(filepath.Dir(cfg.Home)); err != nil {
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}
	if acct.Exists {
		if strings.TrimSpace(acct.HomeDir) == "" {
			err := fmt.Errorf("seatprobe: refusing existing account %q with empty reported OS home (cannot verify identity)", cfg.User)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		if filepath.Clean(acct.HomeDir) != filepath.Clean(cfg.Home) {
			err := fmt.Errorf("seatprobe: refusing existing account %q whose OS home %s disagrees with requested home %s (migrate explicitly first)", cfg.User, acct.HomeDir, cfg.Home)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		if _, statErr := os.Lstat(cfg.Home); statErr == nil {
			if _, merr := VerifySeatMarker(cfg.User, cfg.Home); merr != nil {
				err := fmt.Errorf("seatprobe: refusing to adopt existing user %q with home %s lacking valid seat marker: %w", cfg.User, cfg.Home, merr)
				rep.OK = false
				rep.Error = err.Error()
				return rep, err
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			err := fmt.Errorf("seatprobe: inspecting existing account home %s: %w", cfg.Home, statErr)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		} else {
			err := fmt.Errorf("seatprobe: refusing to adopt existing user %q with missing home %s lacking valid seat marker", cfg.User, cfg.Home)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
	} else {
		if info, statErr := os.Lstat(cfg.Home); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				err := fmt.Errorf("seatprobe: refusing non-directory/symlink existing home path %s", cfg.Home)
				rep.OK = false
				rep.Error = err.Error()
				return rep, err
			}
			if _, merr := VerifySeatMarker(cfg.User, cfg.Home); merr != nil {
				err := fmt.Errorf("seatprobe: refusing to adopt pre-existing directory %s lacking valid seat marker for %q: %w", cfg.Home, cfg.User, merr)
				rep.OK = false
				rep.Error = err.Error()
				return rep, err
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			err := fmt.Errorf("seatprobe: inspecting home path %s: %w", cfg.Home, statErr)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
	}

	runCmd := func(name string, binary string, args ...string) error {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, ExecSpec{Binary: binary, Args: args})
		cancel()
		if res.ExitCode != 0 {
			detail := TruncateExcerpt(res.Stderr+res.Stdout, 300)
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    name,
				Status:  "failed",
				Command: append([]string{binary}, args...),
				Detail:  fmt.Sprintf("exit=%d %s", res.ExitCode, detail),
			})
			rep.OK = false
			rep.Error = fmt.Sprintf("%s failed (exit=%d): %s", name, res.ExitCode, detail)
			return errors.New(rep.Error)
		}
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:    name,
			Status:  "applied",
			Command: append([]string{binary}, args...),
		})
		return nil
	}

	// 1. Idempotently ensure group exists.
	if cfg.Group != "" {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		grpCheck := runner.Run(cctx, ExecSpec{Binary: "dseditgroup", Args: []string{"-o", "read", cfg.Group}})
		cancel()
		if grpCheck.ExitCode == 0 {
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_group", Status: "skipped", Detail: fmt.Sprintf("group %s already exists", cfg.Group)})
		} else if err := runCmd("ensure_group", "dseditgroup", "-o", "create", cfg.Group); err != nil {
			return rep, err
		}
	}

	// 1b. Ensure dedicated seats root (0755, root:wheel) and shared IPC run dir (2770, root:<group>).
	if !isUnderDir(cfg.Home, "/Users") {
		if err := ensureRootOwnedDir(seatsParent, 0o755); err != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_seats_root failed: %v", err)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_seats_root", Status: "failed", Detail: err.Error()})
			return rep, err
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_seats_root", Status: "applied", Detail: seatsParent})
	}
	if cfg.Group != "" {
		if err := ensureSharedRunDir(runDir, cfg.Group); err != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_run_dir failed: %v", err)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_run_dir", Status: "failed", Detail: err.Error()})
			return rep, err
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_run_dir", Status: "applied", Detail: fmt.Sprintf("%s (2770, root:%s)", runDir, cfg.Group)})
	}

	// 2. Idempotently ensure unprivileged seat user exists (non-interactive password, then locked).
	if acct.Exists {
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_user", Status: "skipped", Detail: fmt.Sprintf("user %s already exists (uid=%d)", cfg.User, acct.UID)})
	} else {
		ephemeral, rerr := randomHexSecret(32)
		if rerr != nil {
			err := fmt.Errorf("seatprobe: generating ephemeral password: %w", rerr)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		addRes := runner.Run(cctx, ExecSpec{
			Binary: "sysadminctl",
			Args:   []string{"-addUser", cfg.User, "-fullName", cfg.FullName, "-home", cfg.Home, "-shell", "/bin/zsh", "-password", ephemeral},
		})
		cancel()
		displayCmd := []string{"sysadminctl", "-addUser", cfg.User, "-fullName", cfg.FullName, "-home", cfg.Home, "-shell", "/bin/zsh", "-password", "<ephemeral-locked>"}
		if addRes.ExitCode != 0 {
			detail := TruncateExcerpt(addRes.Stderr+addRes.Stdout, 300)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_user", Status: "failed", Command: displayCmd, Detail: fmt.Sprintf("exit=%d %s", addRes.ExitCode, detail)})
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_user failed (exit=%d): %s", addRes.ExitCode, detail)
			return rep, errors.New(rep.Error)
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_user", Status: "applied", Command: displayCmd})
		if err := runCmd("lock_password", "dscl", ".", "-create", "/Users/"+cfg.User, "Password", "*"); err != nil {
			return rep, err
		}
	}

	// 3. Hide account from macOS login window if configured.
	if cfg.Hidden {
		if err := runCmd("hide_user", "dscl", ".", "-create", "/Users/"+cfg.User, "IsHidden", "1"); err != nil {
			return rep, err
		}
	}

	// 4. Create & lock down shifted 0700 home directory, 0700 isolated harness dirs, and seat .zshenv PATH.
	if err := mkdirHome(cfg.Home); err != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("ensure_home_0700 mkdir failed: %v", err)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_home_0700", Status: "failed", Detail: err.Error()})
		return rep, err
	}
	asRootChown := os.Geteuid() == 0
	seatUID, seatGID, lerr := lookupSeatUIDGID(cfg.User)
	if lerr != nil {
		if asRootChown {
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_home_0700 lookup user %q failed: %v", cfg.User, lerr)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_home_0700", Status: "failed", Detail: lerr.Error()})
			return rep, lerr
		}
		seatUID, seatGID = 0, 0
	}
	if asRootChown && seatUID <= 0 {
		err := fmt.Errorf("refusing home ownership update for invalid seat uid %d (%s)", seatUID, cfg.User)
		rep.OK = false
		rep.Error = fmt.Sprintf("ensure_home_0700 failed: %v", err)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_home_0700", Status: "failed", Detail: err.Error()})
		return rep, err
	}
	homeFD, hfdErr := openPinnedSeatHomeFD(cfg.Home)
	if hfdErr != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("ensure_home_0700 open failed: %v", hfdErr)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_home_0700", Status: "failed", Detail: hfdErr.Error()})
		return rep, hfdErr
	}
	defer unix.Close(homeFD)
	if err := unix.Fchmod(homeFD, 0o700); err != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("ensure_home_0700 fchmod failed: %v", err)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_home_0700", Status: "failed", Detail: err.Error()})
		return rep, err
	}
	if asRootChown {
		if err := unix.Fchown(homeFD, seatUID, seatGID); err != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_home_0700 fchown failed: %v", err)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_home_0700", Status: "failed", Detail: err.Error()})
			return rep, err
		}
	}
	harnessDirs, hdErr := SeatHarnessDirs(cfg.Home, cfg.Harnesses)
	if hdErr != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("ensure_harness_dirs failed: %v", hdErr)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_harness_dirs", Status: "failed", Detail: hdErr.Error()})
		return rep, hdErr
	}
	cleanHome := filepath.Clean(cfg.Home)
	for _, dir := range harnessDirs {
		rel, rerr := filepath.Rel(cleanHome, filepath.Clean(dir))
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			err := fmt.Errorf("harness dir %s escapes seat home %s", dir, cleanHome)
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_harness_dirs failed: %v", err)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_harness_dirs", Status: "failed", Detail: err.Error()})
			return rep, err
		}
		subFD, serr := openOrCreateSeatSubdirAt(homeFD, rel, 0o700, seatUID, seatGID, asRootChown)
		if serr != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("ensure_harness_dirs %s failed: %v", dir, serr)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "ensure_harness_dirs", Status: "failed", Detail: serr.Error()})
			return rep, serr
		}
		_ = unix.Close(subFD)
	}
	rep.Steps = append(rep.Steps, LifecycleStep{
		Name:   "ensure_harness_dirs",
		Status: "applied",
		Detail: strings.Join(harnessDirs, ", "),
	})
	zshenvPath, zerr := UpsertSeatZshenvOwned(cfg.Home, seatUID, seatGID, asRootChown)
	if zerr != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("write_zshenv failed: %v", zerr)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "write_zshenv", Status: "failed", Detail: zerr.Error()})
		return rep, zerr
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "write_zshenv", Status: "applied", Detail: zshenvPath})
	// Never run `chown -R` over a seat-writable home (macOS lacks fs.protected_hardlinks):
	// when running under real root, homeFD/harnessDirs/.zshenv were already fchowned/fchmodded;
	// in non-root mock-runner unit tests, invoke non-recursive chown/chmod on cfg.Home.
	if !asRootChown {
		if err := runCmd("chown_home", "chown", cfg.User+":staff", cfg.Home); err != nil {
			return rep, err
		}
		if err := runCmd("chmod_home_0700", "chmod", "0700", cfg.Home); err != nil {
			return rep, err
		}
	} else {
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "chmod_home_0700", Status: "applied", Detail: cfg.Home})
	}

	// 5. Write Curator seat marker (.curator-seat.json, 0644, root-owned) and retire
	//    any verified legacy .haligward-seat.json so renamed default IPC groups never
	//    leave conflicting dual markers behind (P1-9).
	marker := SeatMarker{
		Version:   SeatMarkerSchemaVersion,
		User:      cfg.User,
		Home:      cfg.Home,
		Group:     cfg.Group,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		CreatedBy: operatorMember,
	}
	if legM, legErr := verifySingleSeatMarkerFile(LegacyMarkerPath(cfg.Home), cfg.User, cfg.Home); legErr == nil {
		if legM.CreatedAt != "" {
			marker.CreatedAt = legM.CreatedAt
		}
		if legM.CreatedBy != "" {
			marker.CreatedBy = legM.CreatedBy
		}
	}
	if err := writeMarker(markerPath, marker); err != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("write_seat_marker failed: %v", err)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "write_seat_marker", Status: "failed", Detail: err.Error()})
		return rep, err
	}
	if _, lerr := os.Lstat(LegacyMarkerPath(cfg.Home)); lerr == nil {
		if rerr := os.Remove(LegacyMarkerPath(cfg.Home)); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			rep.OK = false
			rep.Error = fmt.Sprintf("remove_legacy_seat_marker failed: %v", rerr)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "write_seat_marker", Status: "failed", Detail: rerr.Error()})
			return rep, rerr
		}
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "write_seat_marker", Status: "applied", Detail: markerPath})

	// 6. Add seat user & operator to shared IPC group.
	if cfg.Group != "" {
		if err := runCmd("add_seat_to_group", "dseditgroup", "-o", "edit", "-a", cfg.User, "-t", "user", cfg.Group); err != nil {
			return rep, err
		}
		if operatorMember != "" {
			if err := runCmd("add_operator_to_group", "dseditgroup", "-o", "edit", "-a", operatorMember, "-t", "user", cfg.Group); err != nil {
				return rep, err
			}
		}
	}

	// 6b. Stage shared binaries into /opt/curator/bin (idempotent SHA-256 skip).
	if !opts.SkipSyncBins {
		syncRep, serr := SyncBins(SyncBinsOptions{
			Harnesses:        cfg.Harnesses,
			DestDir:          opts.SharedBinDir,
			SharedSystemDirs: opts.SharedSystemDirs,
			OperatorHome:     sctx.OperatorHome,
			Apply:            true,
			GetEUID:          euidFn,
			OperatorLookPath: opts.OperatorLookPath,
		})
		rep.SyncBins = &syncRep
		if serr != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("sync_bins failed: %v", serr)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "sync_bins", Status: "failed", Detail: serr.Error()})
			return rep, serr
		}
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:   "sync_bins",
			Status: "applied",
			Detail: fmt.Sprintf("synced %d binaries into %s", len(syncRep.Items), syncRep.DestDir),
		})
	}

	// 7. Automatically run CheckIsolation to verify the live OS boundary.
	if !opts.SkipIsolationCheck {
		isoRep, isoErr := CheckIsolation(ctx, CheckIsolationOptions{
			User:         cfg.User,
			SeatHome:     cfg.Home,
			OperatorHome: sctx.OperatorHome,
			OperatorUID:  opts.OperatorUID,
			Timeout:      timeout,
			Runner:       runner,
			LookupUser:   sctx.LookupUser,
			StatHome:     opts.StatHome,
			PathExists:   opts.PathExists,
		})
		if isoErr != nil {
			rep.OK = false
			rep.Error = fmt.Sprintf("check_isolation error: %v", isoErr)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "check_isolation", Status: "failed", Detail: isoErr.Error()})
			return rep, isoErr
		}
		rep.Isolation = &isoRep
		if !isoRep.Passed {
			rep.OK = false
			rep.Error = fmt.Sprintf("post-provision isolation check failed with %d error(s)", isoRep.ErrorCount)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "check_isolation", Status: "failed", Detail: rep.Error})
		} else {
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "check_isolation", Status: "applied", Detail: "isolation verified PASS"})
		}
	}

	return rep, nil
}

// DestroyOptions configures `curator-seat destroy`.
type DestroyOptions struct {
	Config      SeatConfig
	Apply       bool
	RemoveGroup bool
	Timeout     time.Duration
	Runner      Runner
	Safety      *SafetyContext
	GetEUID     func() int
	RemoveHome  func(path string) error
}

// DestroyReport records dry-run or applied teardown results and marker checks.
type DestroyReport struct {
	Applied       bool            `json:"applied"`
	OK            bool            `json:"ok"`
	User          string          `json:"user"`
	Home          string          `json:"home"`
	Group         string          `json:"group,omitempty"`
	MarkerPath    string          `json:"marker_path"`
	MarkerPresent bool            `json:"marker_present"`
	MarkerError   string          `json:"marker_error,omitempty"`
	Steps         []LifecycleStep `json:"steps"`
	Error         string          `json:"error,omitempty"`
}

// Destroy dry-runs (default) or cleanly removes a Curator-provisioned seat
// user and home directory ONLY after strict safety and marker guards pass.
func Destroy(ctx context.Context, opts DestroyOptions) (DestroyReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := opts.Config.WithDefaults()
	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	acct, err := ValidateSafety(cfg.User, cfg.Home, sctx)
	if err != nil {
		return DestroyReport{}, err
	}
	if err := ValidateGroupName(cfg.Group); err != nil {
		return DestroyReport{}, err
	}

	markerPath := MarkerPath(cfg.Home)
	_, markerErr := VerifySeatMarker(cfg.User, cfg.Home)

	rep := DestroyReport{
		Applied:       opts.Apply,
		OK:            true,
		User:          cfg.User,
		Home:          cfg.Home,
		Group:         cfg.Group,
		MarkerPath:    markerPath,
		MarkerPresent: markerErr == nil,
		Steps:         []LifecycleStep{},
	}
	if markerErr != nil {
		rep.MarkerError = markerErr.Error()
	}

	if !opts.Apply {
		if cfg.Group != "" {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "remove_from_group",
				Status:  "planned",
				Command: []string{"dseditgroup", "-o", "edit", "-d", cfg.User, "-t", "user", cfg.Group},
			})
		}
		rep.Steps = append(rep.Steps,
			LifecycleStep{
				Name:    "delete_user",
				Status:  "planned",
				Command: []string{"sysadminctl", "-deleteUser", cfg.User},
			},
			LifecycleStep{
				Name:    "remove_home",
				Status:  "planned",
				Command: []string{"rm", "-rf", cfg.Home},
			},
		)
		if opts.RemoveGroup && cfg.Group != "" {
			rep.Steps = append(rep.Steps, LifecycleStep{
				Name:    "delete_group",
				Status:  "planned",
				Command: []string{"dseditgroup", "-o", "delete", cfg.Group},
			})
		}
		return rep, nil
	}

	// HARD-REFUSE destroy --apply unless the Curator seat marker is valid and
	// matches the existing OS account's home directory!
	if markerErr != nil {
		rep.OK = false
		rep.Error = markerErr.Error()
		return rep, markerErr
	}
	if acct.Exists {
		if strings.TrimSpace(acct.HomeDir) == "" {
			err := fmt.Errorf("seatprobe: refusing to delete account %q with empty reported OS home", cfg.User)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
		if filepath.Clean(acct.HomeDir) != filepath.Clean(cfg.Home) {
			err := fmt.Errorf("seatprobe: refusing to delete account %q whose OS home %s disagrees with target home %s", cfg.User, acct.HomeDir, cfg.Home)
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
	}

	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	if euidFn() != 0 {
		err := errors.New("seatprobe: delete --apply requires root (run via sudo curator-seat delete ... --apply)")
		rep.OK = false
		rep.Error = err.Error()
		return rep, err
	}

	runner := opts.Runner
	if runner == nil {
		runner = OSRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	removeHome := opts.RemoveHome
	if removeHome == nil {
		removeHome = os.RemoveAll
	}

	// 1. Best-effort remove seat user from group.
	if cfg.Group != "" {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, ExecSpec{Binary: "dseditgroup", Args: []string{"-o", "edit", "-d", cfg.User, "-t", "user", cfg.Group}})
		cancel()
		status := "applied"
		if res.ExitCode != 0 {
			status = "skipped"
		}
		rep.Steps = append(rep.Steps, LifecycleStep{
			Name:    "remove_from_group",
			Status:  status,
			Command: []string{"dseditgroup", "-o", "edit", "-d", cfg.User, "-t", "user", cfg.Group},
		})
	}

	// 2. Delete macOS account if present.
	if acct.Exists {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, ExecSpec{Binary: "sysadminctl", Args: []string{"-deleteUser", cfg.User}})
		cancel()
		if res.ExitCode != 0 {
			detail := TruncateExcerpt(res.Stderr+res.Stdout, 300)
			rep.OK = false
			rep.Error = fmt.Sprintf("delete_user failed (exit=%d): %s", res.ExitCode, detail)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "delete_user", Status: "failed", Command: []string{"sysadminctl", "-deleteUser", cfg.User}, Detail: rep.Error})
			return rep, errors.New(rep.Error)
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "delete_user", Status: "applied", Command: []string{"sysadminctl", "-deleteUser", cfg.User}})
	} else {
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "delete_user", Status: "skipped", Detail: fmt.Sprintf("user %s already absent", cfg.User)})
	}

	// 3. Remove seat home directory (marker already verified).
	if err := removeHome(cfg.Home); err != nil {
		rep.OK = false
		rep.Error = fmt.Sprintf("remove_home failed: %v", err)
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "remove_home", Status: "failed", Detail: err.Error()})
		return rep, err
	}
	rep.Steps = append(rep.Steps, LifecycleStep{Name: "remove_home", Status: "applied", Detail: cfg.Home})

	// 4. Optional group deletion.
	if opts.RemoveGroup && cfg.Group != "" {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		res := runner.Run(cctx, ExecSpec{Binary: "dseditgroup", Args: []string{"-o", "delete", cfg.Group}})
		cancel()
		if res.ExitCode != 0 {
			detail := TruncateExcerpt(res.Stderr+res.Stdout, 300)
			rep.OK = false
			rep.Error = fmt.Sprintf("delete_group failed (exit=%d): %s", res.ExitCode, detail)
			rep.Steps = append(rep.Steps, LifecycleStep{Name: "delete_group", Status: "failed", Detail: rep.Error})
			return rep, errors.New(rep.Error)
		}
		rep.Steps = append(rep.Steps, LifecycleStep{Name: "delete_group", Status: "applied", Command: []string{"dseditgroup", "-o", "delete", cfg.Group}})
	}

	return rep, nil
}

func refuseSeatMarkerAncestor(dir string) error {
	cur := filepath.Clean(dir)
	for cur != "" && cur != "." {
		for _, mpath := range []string{MarkerPath(cur), LegacyMarkerPath(cur)} {
			if _, err := os.Lstat(mpath); err == nil {
				return fmt.Errorf("seatprobe: refusing to operate inside existing seat home directory %s (contains %s)", cur, filepath.Base(mpath))
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("seatprobe: inspecting parent directory %s: %w", cur, err)
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func ensureRootOwnedDir(dir string, mode os.FileMode) error {
	clean := filepath.Clean(dir)
	if err := refuseSeatMarkerAncestor(clean); err != nil {
		return err
	}
	if filepath.Dir(clean) == "/opt/curator" {
		if err := ensureOwnedDirNoFollow("/opt/curator", 0o755, 0, 0); err != nil {
			return err
		}
	}
	return ensureOwnedDirNoFollow(clean, mode, 0, 0)
}

func ensureSharedRunDir(runDir, groupName string) error {
	if err := ensureRootOwnedDir(runDir, 0o770); err != nil {
		return err
	}
	if os.Geteuid() == 0 && strings.TrimSpace(groupName) != "" {
		if grp, err := user.LookupGroup(strings.TrimSpace(groupName)); err == nil {
			if gid, perr := strconv.Atoi(grp.Gid); perr == nil {
				if cerr := os.Chown(runDir, 0, gid); cerr != nil {
					return cerr
				}
			}
		}
	}
	return os.Chmod(runDir, os.ModeSticky|os.ModeSetgid|0o770)
}

func randomHexSecret(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeSeatMarkerFile(path string, marker SeatMarker) error {
	raw, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	dir := filepath.Dir(path)
	tf, err := os.CreateTemp(dir, ".curator-seat.json.tmp.*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := tf.Write(raw); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Chmod(0o644); err != nil {
		_ = tf.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if err := tf.Chown(0, 0); err != nil {
			_ = tf.Close()
			return err
		}
	}
	if err := tf.Sync(); err != nil {
		_ = tf.Close()
		return err
	}
	if err := tf.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// RenderProvisionReport formats ProvisionReport cleanly for operators.
func RenderProvisionReport(rep ProvisionReport) string {
	var b strings.Builder
	mode := "DRY-RUN (pass --apply under sudo to execute)"
	if rep.Applied {
		if rep.OK {
			mode = "APPLIED OK"
		} else {
			mode = "APPLIED FAILED"
		}
	}
	fmt.Fprintf(&b, "Curator Seat Create: %s (user=%s home=%s group=%s)\n", mode, rep.User, rep.Home, rep.Group)
	for _, s := range rep.Steps {
		if len(s.Command) > 0 {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, strings.Join(s.Command, " "))
		} else {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, s.Detail)
		}
	}
	if rep.SyncBins != nil {
		b.WriteByte('\n')
		b.WriteString(RenderSyncBinsReport(*rep.SyncBins))
	}
	if rep.Isolation != nil {
		b.WriteByte('\n')
		b.WriteString(RenderIsolationReport(*rep.Isolation))
	}
	if rep.Error != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", rep.Error)
	}
	return b.String()
}

// RenderDestroyReport formats DestroyReport cleanly for operators.
func RenderDestroyReport(rep DestroyReport) string {
	var b strings.Builder
	mode := "DRY-RUN (pass --apply under sudo to execute)"
	if rep.Applied {
		if rep.OK {
			mode = "DELETED OK"
		} else {
			mode = "DELETE REFUSED/FAILED"
		}
	}
	fmt.Fprintf(&b, "Curator Seat Delete: %s (user=%s home=%s marker_present=%v)\n", mode, rep.User, rep.Home, rep.MarkerPresent)
	if !rep.MarkerPresent && rep.MarkerError != "" {
		fmt.Fprintf(&b, "  [GUARD] %s (delete --apply will HARD-REFUSE until a valid marker exists)\n", rep.MarkerError)
	}
	for _, s := range rep.Steps {
		if len(s.Command) > 0 {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, strings.Join(s.Command, " "))
		} else {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(s.Status), s.Name, s.Detail)
		}
	}
	if rep.Error != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", rep.Error)
	}
	return b.String()
}
