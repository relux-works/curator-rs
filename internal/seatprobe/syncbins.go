package seatprobe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	SharedBinDir            = "/opt/curator/bin"
	zshenvBeginMarker       = "# >>> curator-seat PATH >>>"
	zshenvEndMarker         = "# <<< curator-seat PATH <<<"
	legacyZshenvBeginMarker = "# >>> haligward-seat PATH >>>"
	legacyZshenvEndMarker   = "# <<< haligward-seat PATH <<<"
	managedZshenvLine       = `export PATH="/opt/curator/bin:/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"`
)

var corePlatformBinaries = []string{"curator", "curator-runtime", "curator-host", "git-cow"}

// SyncBinsOptions configures shared binary staging into /opt/curator/bin
// (0755, root:wheel) so unprivileged seats share read-only binaries with zero
// per-seat duplication and zero symlinks pointing into the operator's 0700 home.
type SyncBinsOptions struct {
	Harnesses               []string
	DestDir                 string
	SharedSystemDirs        []string
	OperatorHome            string
	Apply                   bool
	GetEUID                 func() int
	OperatorLookPath        func(binary string) string
	RequiredBins            []SharedBinSpec
	ApprovedPlatformDigests map[string]string
	RequireDestOnly         bool
	LockDir                 string
}

// SyncBinItem records the staging verdict for one binary.
type SyncBinItem struct {
	Name         string `json:"name"`
	Status       string `json:"status"` // already_shared | up_to_date | planned | staged | missing | error
	SourcePath   string `json:"source_path,omitempty"`
	ResolvedPath string `json:"resolved_path,omitempty"`
	DestPath     string `json:"dest_path,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Bytes        int64  `json:"bytes,omitempty"`
	Detail       string `json:"detail,omitempty"`
}

// SyncBinsReport is the structured output of SyncBins.
type SyncBinsReport struct {
	Applied bool          `json:"applied"`
	OK      bool          `json:"ok"`
	DestDir string        `json:"dest_dir"`
	Items   []SyncBinItem `json:"items"`
	Error   string        `json:"error,omitempty"`
}

type syncBinPlan struct {
	name           string
	expectedSHA256 string
	required       bool
	explicit       bool
}

func lockSharedBins(ctx context.Context, lockDir string, timeout time.Duration) (*seatLifecycleLock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	lockCtx, cancel := context.WithTimeout(ctx, min(timeout, 15*time.Second))
	defer cancel()
	dir, err := openSeatLockDir(lockCtx, lockDir, true)
	if err != nil {
		return nil, err
	}
	const name = ".bins.lock"
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		dir.Close()
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		f.Close()
		dir.Close()
		return nil, err
	}
	fullPath := filepath.Join(dir.Name(), name)
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG || effectiveOwnerUID(fullPath, st) != 0 || st.Nlink != 1 {
		f.Close()
		dir.Close()
		return nil, fmt.Errorf("unsafe shared bins lock file %s", fullPath)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		dir.Close()
		return nil, err
	}
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return &seatLifecycleLock{dir: dir, file: f}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			f.Close()
			dir.Close()
			return nil, err
		}
		select {
		case <-lockCtx.Done():
			f.Close()
			dir.Close()
			return nil, fmt.Errorf("timed out waiting for shared bins lock: %w", lockCtx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// SyncBins inspects or stages configured harness binaries plus core haligward
// platform binaries (and optional v2 pinned RequiredBins) into DestDir.
func SyncBins(opts SyncBinsOptions) (SyncBinsReport, error) {
	targets, err := resolveTargets(opts.Harnesses)
	if err != nil {
		return SyncBinsReport{}, err
	}
	destDir := strings.TrimSpace(opts.DestDir)
	if destDir == "" {
		destDir = SharedBinDir
	}
	destDir = filepath.Clean(destDir)
	if !filepath.IsAbs(destDir) || destDir == "/" {
		return SyncBinsReport{}, fmt.Errorf("seatprobe: invalid sync-bins destination %q", destDir)
	}
	sharedDirs := opts.SharedSystemDirs
	if len(sharedDirs) == 0 {
		sharedDirs = []string{"/opt/homebrew/bin", "/usr/local/bin"}
	}
	operatorHome := strings.TrimSpace(opts.OperatorHome)
	if operatorHome == "" {
		operatorHome = defaultSafetyContext().OperatorHome
	}
	if operatorHome != "" {
		operatorHome = filepath.Clean(operatorHome)
	}
	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	opLookPath := opts.OperatorLookPath
	if opLookPath == nil {
		opLookPath = func(binary string) string {
			return findOperatorBinary(binary, operatorHome)
		}
	}

	if opts.Apply && euidFn() != 0 {
		return SyncBinsReport{}, newSeatError(ErrCodeRootRequired, ErrorKindUsage,
			"sync-bins --apply requires root (run via sudo curator-seat sync-bins --apply)", nil)
	}

	// Validate explicit RequiredBins and ApprovedPlatformDigests before acquiring any lock.
	pinnedDigests := map[string]string{}
	for name, digest := range opts.ApprovedPlatformDigests {
		if !validBinNameRe.MatchString(name) || strings.Contains(name, "..") || isForbiddenSharedBinary(name) {
			return SyncBinsReport{}, newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage,
				fmt.Sprintf("approved_platform_digests binary %q is invalid or forbidden", name), nil)
		}
		if !validSHA256Re.MatchString(digest) {
			return SyncBinsReport{}, newSeatError(ErrCodeUnpinnedSharedBin, ErrorKindUsage,
				fmt.Sprintf("approved_platform_digests[%q] requires 64-hex sha256", name), nil)
		}
		pinnedDigests[strings.ToLower(name)] = digest
	}
	for _, rb := range opts.RequiredBins {
		if !validBinNameRe.MatchString(rb.Name) || strings.Contains(rb.Name, "..") || isForbiddenSharedBinary(rb.Name) {
			return SyncBinsReport{}, newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage,
				fmt.Sprintf("shared_bins binary %q is invalid or host-only forbidden", rb.Name), nil)
		}
		if !validSHA256Re.MatchString(rb.SHA256) {
			return SyncBinsReport{}, newSeatError(ErrCodeUnpinnedSharedBin, ErrorKindUsage,
				fmt.Sprintf("shared_bins binary %q requires pinned 64-hex sha256", rb.Name), nil)
		}
		normName := strings.ToLower(rb.Name)
		if prev, ok := pinnedDigests[normName]; ok && prev != rb.SHA256 {
			return SyncBinsReport{}, newSeatError(ErrCodeSharedBinConflict, ErrorKindUsage,
				fmt.Sprintf("conflicting sha256 pins for shared binary %q", rb.Name), nil)
		}
		pinnedDigests[normName] = rb.SHA256
	}

	// Build deduplicated ordered list of binary plans.
	seen := map[string]int{}
	var plans []syncBinPlan
	addPlan := func(p syncBinPlan) {
		if idx, exists := seen[p.name]; exists {
			if p.expectedSHA256 != "" {
				plans[idx].expectedSHA256 = p.expectedSHA256
			}
			if p.required {
				plans[idx].required = true
			}
			if p.explicit {
				plans[idx].explicit = true
			}
			return
		}
		seen[p.name] = len(plans)
		plans = append(plans, p)
	}
	for _, t := range targets {
		if t.Binary != "" {
			addPlan(syncBinPlan{
				name:           t.Binary,
				expectedSHA256: pinnedDigests[t.Binary],
				required:       opts.RequireDestOnly,
			})
		}
	}
	for _, core := range corePlatformBinaries {
		addPlan(syncBinPlan{
			name:           core,
			expectedSHA256: pinnedDigests[core],
			required:       opts.RequireDestOnly && core != "git-cow",
		})
	}
	for _, rb := range opts.RequiredBins {
		addPlan(syncBinPlan{
			name:           rb.Name,
			expectedSHA256: rb.SHA256,
			required:       rb.IsRequired(),
			explicit:       true,
		})
	}

	if opts.Apply && strings.TrimSpace(opts.LockDir) != "" {
		binsLock, err := lockSharedBins(context.Background(), opts.LockDir, 15*time.Second)
		if err != nil {
			return SyncBinsReport{}, err
		}
		defer binsLock.Close()
	}

	rep := SyncBinsReport{
		Applied: opts.Apply,
		OK:      true,
		DestDir: destDir,
		Items:   make([]SyncBinItem, 0, len(plans)),
	}

	asRoot := euidFn() == 0
	if opts.Apply {
		if err := ensureSharedBinDir(destDir, asRoot); err != nil {
			rep.OK = false
			rep.Error = err.Error()
			return rep, err
		}
	}

	var firstErr error
	for _, plan := range plans {
		item, itemErr := syncOneBinaryPlan(plan, destDir, sharedDirs, operatorHome, opts.Apply, asRoot, opts.RequireDestOnly, opLookPath)
		if itemErr != nil || item.Status == "error" {
			rep.OK = false
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("%s: %s", item.Name, item.Detail)
			}
			if firstErr == nil {
				if itemErr != nil {
					firstErr = itemErr
				} else {
					firstErr = errors.New(rep.Error)
				}
			}
		}
		rep.Items = append(rep.Items, item)
	}

	if !rep.OK {
		return rep, firstErr
	}
	return rep, nil
}

func verifyDestExecutable(destPath string, asRoot bool) (hash string, size int64, ok bool, reason string) {
	info, err := os.Lstat(destPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, false, "not installed in dest_dir"
		}
		return "", 0, false, fmt.Sprintf("lstat failed: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", 0, false, "destination is not a standalone regular file"
	}
	st, okSys := info.Sys().(*syscall.Stat_t)
	if !okSys {
		return "", 0, false, "unable to inspect file stat metadata"
	}
	if st.Nlink != 1 {
		return "", 0, false, fmt.Sprintf("destination has unexpected hard-link count %d (want 1)", st.Nlink)
	}
	if info.Mode().Perm() != 0o755 {
		return "", 0, false, fmt.Sprintf("destination mode is %04o (want 0755)", info.Mode().Perm())
	}
	if asRoot && os.Geteuid() == 0 {
		if effectiveOwnerUID(destPath, *st) != 0 || st.Gid != 0 {
			return "", 0, false, fmt.Sprintf("destination owner uid=%d gid=%d (want root:wheel 0:0)", st.Uid, st.Gid)
		}
	}
	h, n, err := sha256File(destPath)
	if err != nil {
		return "", 0, false, fmt.Sprintf("hashing destination: %v", err)
	}
	return h, n, true, ""
}

func syncOneBinary(name, destDir string, sharedDirs []string, operatorHome string, apply, asRoot bool, opLookPath func(string) string) SyncBinItem {
	item, _ := syncOneBinaryPlan(syncBinPlan{name: name}, destDir, sharedDirs, operatorHome, apply, asRoot, false, opLookPath)
	return item
}

func syncOneBinaryPlan(plan syncBinPlan, destDir string, sharedDirs []string, operatorHome string, apply, asRoot, requireDestOnly bool, opLookPath func(string) string) (SyncBinItem, error) {
	name := plan.name
	if isForbiddenSharedBinary(name) {
		msg := fmt.Sprintf("host-only binary %q is forbidden in shared seat binaries", name)
		return SyncBinItem{Name: name, Status: "error", Detail: msg}, newSeatError(ErrCodeForbiddenSharedBin, ErrorKindUsage, msg, nil)
	}
	destPath := filepath.Join(destDir, name)

	// Strict v2 / RequireDestOnly path: verify destDir directly (never bypass via
	// /opt/homebrew/bin) and NEVER silently stage unpinned operator binaries.
	if requireDestOnly {
		dstHash, dstSize, dstOK, dstReason := verifyDestExecutable(destPath, asRoot)
		if dstOK {
			if plan.expectedSHA256 == "" || dstHash == plan.expectedSHA256 {
				return SyncBinItem{
					Name:     name,
					Status:   "up_to_date",
					DestPath: destPath,
					SHA256:   dstHash,
					Bytes:    dstSize,
					Detail:   "verified root:wheel 0755 regular binary in dest_dir",
				}, nil
			}
		}
		// Destination is missing, invalid metadata, or mismatched digest.
		if plan.expectedSHA256 == "" {
			if !plan.required {
				return SyncBinItem{
					Name:     name,
					Status:   "missing",
					DestPath: destPath,
					Detail:   "optional binary absent in dest_dir (not staged without pinned sha256)",
				}, nil
			}
			msg := fmt.Sprintf("cannot stage unpinned binary %q into %s (%s); install pre-verified root:wheel 0755 binary or pin sha256 in tooling.shared_bins / tooling.approved_platform_digests", name, destDir, dstReason)
			return SyncBinItem{Name: name, Status: "error", DestPath: destPath, Detail: msg},
				newSeatError(ErrCodeUnpinnedSharedBin, ErrorKindUsage, msg, nil)
		}
		// Pinned sha256 exists: resolve source and require exact digest match.
		src := opLookPath(name)
		if src == "" {
			if !plan.required {
				return SyncBinItem{Name: name, Status: "missing", DestPath: destPath, Detail: "optional binary not found in operator PATH"}, nil
			}
			msg := fmt.Sprintf("required binary %q not found in %s or operator PATH", name, destDir)
			return SyncBinItem{Name: name, Status: "error", DestPath: destPath, Detail: msg},
				newSeatError(ErrCodeRequiredBinMissing, ErrorKindUsage, msg, nil)
		}
		realSrc, err := filepath.EvalSymlinks(src)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && !plan.required {
				return SyncBinItem{Name: name, Status: "missing", SourcePath: src, DestPath: destPath, Detail: "optional binary source missing"}, nil
			}
			code := ErrCodeRequiredBinMissing
			if !errors.Is(err, os.ErrNotExist) {
				code = ErrCodeUnapprovedToolingSrc
			}
			msg := fmt.Sprintf("resolving source %s: %v", src, err)
			return SyncBinItem{Name: name, Status: "error", SourcePath: src, DestPath: destPath, Detail: msg},
				newSeatError(code, ErrorKindUsage, msg, err)
		}
		srcInfo, err := os.Stat(realSrc)
		if err != nil || !srcInfo.Mode().IsRegular() {
			msg := "resolved source is missing or not a regular file"
			return SyncBinItem{Name: name, Status: "error", SourcePath: src, ResolvedPath: realSrc, DestPath: destPath, Detail: msg},
				newSeatError(ErrCodeRequiredBinMissing, ErrorKindUsage, msg, err)
		}
		srcHash, srcSize, err := sha256File(realSrc)
		if err != nil {
			msg := fmt.Sprintf("hashing source: %v", err)
			return SyncBinItem{Name: name, Status: "error", SourcePath: src, ResolvedPath: realSrc, DestPath: destPath, Detail: msg},
				newSeatError(ErrCodeBinaryDigestMismatch, ErrorKindRuntime, msg, err)
		}
		if srcHash != plan.expectedSHA256 {
			msg := fmt.Sprintf("binary %q digest mismatch: source %s != pinned %s", name, srcHash, plan.expectedSHA256)
			return SyncBinItem{Name: name, Status: "error", SourcePath: src, ResolvedPath: realSrc, DestPath: destPath, SHA256: srcHash, Bytes: srcSize, Detail: msg},
				newSeatError(ErrCodeBinaryDigestMismatch, ErrorKindUsage, msg, nil)
		}
		if !apply {
			return SyncBinItem{
				Name:         name,
				Status:       "planned",
				SourcePath:   src,
				ResolvedPath: realSrc,
				DestPath:     destPath,
				SHA256:       srcHash,
				Bytes:        srcSize,
				Detail:       fmt.Sprintf("stage verified pinned binary %s -> %s (0755, root:wheel)", realSrc, destPath),
			}, nil
		}
		if err := atomicCopyExecutableVerified(realSrc, destPath, plan.expectedSHA256, asRoot); err != nil {
			return SyncBinItem{Name: name, Status: "error", SourcePath: src, ResolvedPath: realSrc, DestPath: destPath, SHA256: srcHash, Detail: err.Error()},
				newSeatError(ErrCodeBinaryDigestMismatch, ErrorKindRuntime, err.Error(), err)
		}
		postHash, postSize, postOK, postReason := verifyDestExecutable(destPath, asRoot)
		if !postOK || postHash != plan.expectedSHA256 {
			msg := fmt.Sprintf("post-stage verification failed for %s: %s (hash=%s want=%s)", destPath, postReason, postHash, plan.expectedSHA256)
			return SyncBinItem{Name: name, Status: "error", SourcePath: src, ResolvedPath: realSrc, DestPath: destPath, SHA256: postHash, Detail: msg},
				newSeatError(ErrCodeBinaryDigestMismatch, ErrorKindRuntime, msg, nil)
		}
		return SyncBinItem{
			Name:         name,
			Status:       "staged",
			SourcePath:   src,
			ResolvedPath: realSrc,
			DestPath:     destPath,
			SHA256:       postHash,
			Bytes:        postSize,
			Detail:       "staged verified pinned root:wheel 0755 binary",
		}, nil
	}

	// Legacy v1 path:
	// 1. If already accessible in /opt/homebrew/bin or /usr/local/bin AND its
	// resolved target does NOT live inside operator's 0700 home, skip staging.
	for _, dir := range sharedDirs {
		cand := filepath.Join(dir, name)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		realPath, rerr := filepath.EvalSymlinks(cand)
		if rerr != nil {
			continue
		}
		if isUnderDir(realPath, operatorHome) {
			continue
		}
		return SyncBinItem{
			Name:         name,
			Status:       "already_shared",
			SourcePath:   cand,
			ResolvedPath: realPath,
			Detail:       fmt.Sprintf("accessible to seats via %s", cand),
		}, nil
	}

	// 2. Resolve operator binary (e.g. ~/.local/bin/<name> -> real versioned binary).
	src := opLookPath(name)
	if src == "" {
		return SyncBinItem{
			Name:   name,
			Status: "missing",
			Detail: "binary not found in shared dirs or operator PATH",
		}, nil
	}
	realSrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SyncBinItem{
				Name:   name,
				Status: "missing",
				Detail: "binary not found in shared dirs or operator PATH",
			}, nil
		}
		return SyncBinItem{
			Name:       name,
			Status:     "error",
			SourcePath: src,
			Detail:     fmt.Sprintf("resolving symlinks: %v", err),
		}, err
	}
	srcInfo, err := os.Stat(realSrc)
	if err != nil || srcInfo.IsDir() {
		msg := "resolved source is missing or a directory"
		return SyncBinItem{
			Name:         name,
			Status:       "error",
			SourcePath:   src,
			ResolvedPath: realSrc,
			Detail:       msg,
		}, errors.New(msg)
	}
	srcHash, srcSize, err := sha256File(realSrc)
	if err != nil {
		return SyncBinItem{
			Name:         name,
			Status:       "error",
			SourcePath:   src,
			ResolvedPath: realSrc,
			Detail:       fmt.Sprintf("hashing source: %v", err),
		}, err
	}

	// 3. Idempotent SHA-256 skip if destPath is already a standalone regular file
	// (never a symlink!) with matching content, nlink==1, and 0755 root:wheel.
	if dstHash, _, dstOK, _ := verifyDestExecutable(destPath, asRoot); dstOK && dstHash == srcHash {
		return SyncBinItem{
			Name:         name,
			Status:       "up_to_date",
			SourcePath:   src,
			ResolvedPath: realSrc,
			DestPath:     destPath,
			SHA256:       srcHash,
			Bytes:        srcSize,
			Detail:       "SHA-256 unchanged",
		}, nil
	}

	if !apply {
		return SyncBinItem{
			Name:         name,
			Status:       "planned",
			SourcePath:   src,
			ResolvedPath: realSrc,
			DestPath:     destPath,
			SHA256:       srcHash,
			Bytes:        srcSize,
			Detail:       fmt.Sprintf("copy %s -> %s (0755, root:wheel)", realSrc, destPath),
		}, nil
	}

	if err := atomicCopyExecutable(realSrc, destPath, asRoot); err != nil {
		return SyncBinItem{
			Name:         name,
			Status:       "error",
			SourcePath:   src,
			ResolvedPath: realSrc,
			DestPath:     destPath,
			SHA256:       srcHash,
			Detail:       err.Error(),
		}, err
	}

	return SyncBinItem{
		Name:         name,
		Status:       "staged",
		SourcePath:   src,
		ResolvedPath: realSrc,
		DestPath:     destPath,
		SHA256:       srcHash,
		Bytes:        srcSize,
		Detail:       "copied standalone root:wheel 0755 binary",
	}, nil
}

func ensureSharedBinDir(destDir string, asRoot bool) error {
	clean := filepath.Clean(destDir)
	if !asRoot {
		if err := checkNoSymlinkAncestors(clean); err != nil {
			return err
		}
		if err := os.MkdirAll(clean, 0o755); err != nil {
			return err
		}
		return os.Chmod(clean, 0o755)
	}
	parent := filepath.Dir(clean)
	if parent == "/opt/curator" {
		if err := ensureOwnedDirNoFollow(parent, 0o755, 0, 0); err != nil {
			return err
		}
	}
	return ensureOwnedDirNoFollow(clean, 0o755, 0, 0)
}

func sha256File(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func atomicCopyExecutable(src, dst string, asRoot bool) error {
	return atomicCopyExecutableVerified(src, dst, "", asRoot)
}

func atomicCopyExecutableVerified(src, dst, expectedSHA256 string, asRoot bool) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	if _, err := io.Copy(tmp, io.TeeReader(in, h)); err != nil {
		return err
	}
	if expectedSHA256 != "" {
		gotHash := hex.EncodeToString(h.Sum(nil))
		if gotHash != expectedSHA256 {
			return fmt.Errorf("source changed during copy: got sha256 %s want %s", gotHash, expectedSHA256)
		}
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if asRoot && os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	if dir, derr := os.Open(filepath.Dir(dst)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	cleanup = false
	return nil
}

// UpsertSeatZshenv idempotently writes or updates the managed PATH block in
// <seatHome>/.zshenv (0644) without disturbing any existing lines, using
// descriptor-pinned O_NOFOLLOW|O_NONBLOCK reads and unpredictable O_CREAT|O_EXCL
// atomic temp publication (P0-4).
func UpsertSeatZshenv(seatHome string) (string, error) {
	return UpsertSeatZshenvOwned(seatHome, 0, 0, false)
}

// UpsertSeatZshenvOwned idempotently updates <seatHome>/.zshenv and applies
// Fchown(seatUID, seatGID) on the pinned temporary file descriptor BEFORE
// Renameat when asRoot is true, eliminating post-publish pathname os.Chown (P0-4).
func UpsertSeatZshenvOwned(seatHome string, seatUID, seatGID int, asRoot bool) (string, error) {
	block := zshenvBeginMarker + "\n" + managedZshenvLine + "\n" + zshenvEndMarker + "\n"
	path, _, err := updateSeatZshenvAt(seatHome, seatUID, seatGID, asRoot, func(existing string, existed bool) (string, bool, error) {
		if !existed {
			return block, true, nil
		}
		updated, rerr := replaceManagedZshenvBlock(existing, zshenvBeginMarker, zshenvEndMarker, legacyZshenvBeginMarker, legacyZshenvEndMarker, block)
		if rerr != nil {
			return "", false, rerr
		}
		return updated, true, nil
	})
	return path, err
}

// RenderSyncBinsReport formats SyncBinsReport cleanly for operators.
func RenderSyncBinsReport(rep SyncBinsReport) string {
	var b strings.Builder
	mode := "DRY-RUN (pass --apply under sudo to stage into " + rep.DestDir + ")"
	if rep.Applied {
		if rep.OK {
			mode = "APPLIED OK"
		} else {
			mode = "APPLIED FAILED"
		}
	}
	fmt.Fprintf(&b, "Curator Seat Sync-Bins: %s (dest=%s)\n", mode, rep.DestDir)
	for _, it := range rep.Items {
		shortHash := it.SHA256
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		if shortHash != "" {
			fmt.Fprintf(&b, "  [%s] %s: %s (sha256=%s, %d bytes)\n", strings.ToUpper(it.Status), it.Name, it.Detail, shortHash, it.Bytes)
		} else {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(it.Status), it.Name, it.Detail)
		}
	}
	if rep.Error != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", rep.Error)
	}
	return b.String()
}

// StageGitCowIfInstalled stages `git-cow` into destDir/git-cow (default
// /opt/curator/bin/git-cow, mode 0755) when git-cow is installed on the host
// and destDir is writable by the caller (e.g. during `sudo curator-seat init`).
// When git-cow is absent or destDir requires root, it returns a descriptive
// non-fatal SyncBinItem so non-root `init` succeeds cleanly.
func StageGitCowIfInstalled(destDir, operatorHome string, opLookPath func(string) string) SyncBinItem {
	dest := strings.TrimSpace(destDir)
	if dest == "" {
		dest = SharedBinDir
	}
	dest = filepath.Clean(dest)
	if strings.TrimSpace(operatorHome) == "" {
		operatorHome = defaultSafetyContext().OperatorHome
	}
	if opLookPath == nil {
		opLookPath = func(binary string) string {
			return findOperatorBinary(binary, operatorHome)
		}
	}
	asRoot := os.Geteuid() == 0
	// Check whether we can write to dest (either root or writable custom/existing dir).
	canWrite := asRoot
	if !canWrite {
		if err := os.MkdirAll(dest, 0o755); err == nil {
			if f, ferr := os.CreateTemp(dest, ".curator-write-probe-*"); ferr == nil {
				probeTmp := f.Name()
				_ = f.Close()
				_ = os.Remove(probeTmp)
				canWrite = true
			}
		}
	}
	if canWrite && asRoot {
		_ = ensureSharedBinDir(dest, true)
	}
	return syncOneBinary("git-cow", dest, []string{"/opt/homebrew/bin", "/usr/local/bin"}, operatorHome, canWrite, asRoot, opLookPath)
}
