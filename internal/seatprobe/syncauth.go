package seatprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

// SyncAuthOptions configures experimental operator-to-seat auth file syncing
// (0600, seat-owned, SHA-256 idempotent, zero symlinks, zero Keychain reads).
type SyncAuthOptions struct {
	User         string
	ConfigPath   string
	SeatHome     string
	OperatorHome string
	Harnesses    []string
	// TokenFiles maps harness short name -> path to a 0600 token file.
	TokenFiles map[string]string
	Apply      bool
	Safety     *SafetyContext
	GetEUID    func() int
	LookupEnv  func(string) string
	Chown      func(path string, uid, gid int) error
}

// SyncAuthFileItem records one planned or applied credential/companion file sync.
type SyncAuthFileItem struct {
	SourcePath string `json:"source_path,omitempty"`
	DestPath   string `json:"dest_path"`
	Status     string `json:"status"` // planned | synced | up_to_date | missing_source | skipped_optional | error
	SHA256     string `json:"sha256,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	Optional   bool   `json:"optional,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

// SyncAuthHarnessResult summarizes auth sync status for one harness.
type SyncAuthHarnessResult struct {
	Name   string             `json:"name"`
	EnvID  string             `json:"env_id"`
	Status string             `json:"status"` // planned | synced | up_to_date | hint | missing_source | error
	Files  []SyncAuthFileItem `json:"files,omitempty"`
	Hint   string             `json:"hint,omitempty"`
	Detail string             `json:"detail,omitempty"`
}

// SyncAuthReport is the redacted structured output of SyncAuth (never contains
// raw token bytes or credential payloads).
type SyncAuthReport struct {
	Applied      bool                    `json:"applied"`
	OK           bool                    `json:"ok"`
	User         string                  `json:"user"`
	SeatHome     string                  `json:"seat_home"`
	OperatorHome string                  `json:"operator_home"`
	Harnesses    []SyncAuthHarnessResult `json:"harnesses"`
	Error        string                  `json:"error,omitempty"`
}

// SyncAuth dry-runs (default) or idempotently copies file-backed credentials
// and optional token-file auth into the target seat's 0700 isolated harness
// directories with 0600 seat ownership and zero symlinks. It NEVER reads or
// queries macOS Keychain.
func SyncAuth(opts SyncAuthOptions) (SyncAuthReport, error) {
	sctx := defaultSafetyContext()
	if opts.Safety != nil {
		sctx = *opts.Safety
	}
	if strings.TrimSpace(opts.OperatorHome) != "" {
		sctx.OperatorHome = filepath.Clean(strings.TrimSpace(opts.OperatorHome))
	}
	seatHome := strings.TrimSpace(opts.SeatHome)
	if seatHome == "" && strings.TrimSpace(opts.User) != "" {
		seatHome = filepath.Join("/Users", strings.TrimSpace(opts.User))
	}
	seatHome = filepath.Clean(seatHome)

	acct, err := ValidateSafety(opts.User, seatHome, sctx)
	if err != nil {
		return SyncAuthReport{}, err
	}
	targets, err := resolveTargets(opts.Harnesses)
	if err != nil {
		return SyncAuthReport{}, err
	}

	euidFn := opts.GetEUID
	if euidFn == nil {
		euidFn = os.Geteuid
	}
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	chownFn := opts.Chown
	if chownFn == nil {
		chownFn = func(path string, uid, gid int) error {
			if os.Geteuid() == 0 {
				return os.Chown(path, uid, gid)
			}
			return nil
		}
	}

	if opts.Apply {
		if euidFn() != 0 {
			return SyncAuthReport{}, errors.New("seatprobe: sync-auth --apply requires root (run via sudo curator-seat sync-auth ... --apply)")
		}
		if !acct.Exists {
			return SyncAuthReport{}, seatUserNotFoundError(opts.User, opts.ConfigPath)
		}
	}

	operatorHome := strings.TrimSpace(sctx.OperatorHome)
	if operatorHome != "" {
		operatorHome = filepath.Clean(operatorHome)
	}

	rep := SyncAuthReport{
		Applied:      opts.Apply,
		OK:           true,
		User:         strings.TrimSpace(opts.User),
		SeatHome:     seatHome,
		OperatorHome: operatorHome,
		Harnesses:    make([]SyncAuthHarnessResult, 0, len(targets)),
	}

	for _, t := range targets {
		res := syncAuthForTarget(t, opts, operatorHome, seatHome, acct, lookupEnv, chownFn)
		if res.Status == "error" {
			rep.OK = false
			if rep.Error == "" {
				rep.Error = fmt.Sprintf("%s: %s", res.Name, res.Detail)
			}
		}
		rep.Harnesses = append(rep.Harnesses, res)
	}

	if !rep.OK {
		return rep, errors.New(rep.Error)
	}
	return rep, nil
}

func syncAuthForTarget(
	t harnessregistry.SeatProbeTarget,
	opts SyncAuthOptions,
	operatorHome, seatHome string,
	acct UserAccount,
	lookupEnv func(string) string,
	chownFn func(string, int, int) error,
) SyncAuthHarnessResult {
	res := SyncAuthHarnessResult{
		Name:  t.Name,
		EnvID: t.EnvID,
	}
	isoHome := filepath.Join(seatHome, ".curator-seat", t.Name)
	appDataDir := ""
	if t.AppDataEnvVar != "" {
		appDataDir = filepath.Join(seatHome, ".curator-seat", t.Name+"-app-data")
	}

	// Token-based sync path (explicit 0600 file or env var; zero Keychain access).
	if t.AuthSync.SeatTokenRelPath != "" {
		return syncTokenAuthTarget(t, opts, isoHome, acct, lookupEnv, chownFn)
	}

	if len(t.AuthSync.CopyFiles) == 0 {
		res.Status = "hint"
		res.Detail = "no file-backed auth sync rules defined for harness"
		return res
	}

	anySynced := false
	anyPlanned := false
	anyMissingRequired := false
	anyErr := false
	firstErr := ""

	for _, rule := range t.AuthSync.CopyFiles {
		srcPath := filepath.Join(operatorHome, filepath.FromSlash(rule.OperatorRelPath))
		var baseDir string
		switch rule.SeatTargetDir {
		case "app-data":
			baseDir = appDataDir
			if baseDir == "" {
				baseDir = isoHome
			}
		default:
			baseDir = isoHome
		}
		dstPath := filepath.Join(baseDir, filepath.FromSlash(rule.SeatRelPath))
		item := syncOneSecretFile(srcPath, dstPath, seatHome, rule.Optional, opts.Apply, acct, chownFn)
		res.Files = append(res.Files, item)

		switch item.Status {
		case "synced":
			anySynced = true
		case "planned":
			anyPlanned = true
		case "missing_source":
			if !rule.Optional {
				anyMissingRequired = true
			}
		case "error":
			anyErr = true
			if firstErr == "" {
				firstErr = item.Detail
			}
		}
	}

	switch {
	case anyErr:
		res.Status = "error"
		res.Detail = firstErr
	case anyMissingRequired:
		res.Status = "missing_source"
		res.Detail = "operator credential file absent; authenticate in operator session first or run curator-seat login"
	case anySynced:
		res.Status = "synced"
		res.Detail = "copied standalone 0600 seat-owned auth file(s)"
	case anyPlanned:
		res.Status = "planned"
		res.Detail = "ready to copy standalone 0600 seat-owned auth file(s)"
	default:
		res.Status = "up_to_date"
		res.Detail = "SHA-256 unchanged (0600 seat-owned)"
	}
	return res
}

func syncTokenAuthTarget(
	t harnessregistry.SeatProbeTarget,
	opts SyncAuthOptions,
	isoHome string,
	acct UserAccount,
	lookupEnv func(string) string,
	chownFn func(string, int, int) error,
) SyncAuthHarnessResult {
	res := SyncAuthHarnessResult{
		Name:  t.Name,
		EnvID: t.EnvID,
	}

	tokenFilePath := strings.TrimSpace(opts.TokenFiles[t.Name])
	var rawToken string
	var sourceLabel string

	if tokenFilePath != "" {
		if err := checkNoSymlinkAncestors(tokenFilePath); err != nil {
			res.Status = "error"
			res.Detail = fmt.Sprintf("refusing symlink ancestor for token file %s: %v", tokenFilePath, err)
			return res
		}
		fd, err := unix.Open(tokenFilePath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			res.Status = "error"
			if errors.Is(err, syscall.ELOOP) {
				res.Detail = fmt.Sprintf("refusing non-regular or symlink token file %s", tokenFilePath)
			} else {
				res.Detail = fmt.Sprintf("reading token file %s: %v", tokenFilePath, err)
			}
			return res
		}
		f := os.NewFile(uintptr(fd), tokenFilePath)
		var st syscall.Stat_t
		if ferr := syscall.Fstat(fd, &st); ferr != nil {
			_ = f.Close()
			res.Status = "error"
			res.Detail = fmt.Sprintf("stat token file %s: %v", tokenFilePath, ferr)
			return res
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
			_ = f.Close()
			res.Status = "error"
			res.Detail = fmt.Sprintf("refusing non-regular or hardlinked token file %s", tokenFilePath)
			return res
		}
		if perm := os.FileMode(st.Mode).Perm(); perm&0o077 != 0 {
			_ = f.Close()
			res.Status = "error"
			res.Detail = fmt.Sprintf("refusing overly permissive token file %s (mode %04o; want 0600); run: chmod 0600 %s", tokenFilePath, perm, tokenFilePath)
			return res
		}
		data, rerr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		_ = f.Close()
		if rerr != nil {
			res.Status = "error"
			res.Detail = fmt.Sprintf("reading token file %s: %v", tokenFilePath, rerr)
			return res
		}
		if len(data) > 1<<20 {
			res.Status = "error"
			res.Detail = fmt.Sprintf("token file %s exceeds 1 MiB limit", tokenFilePath)
			return res
		}
		rawToken = strings.TrimSpace(string(data))
		if rawToken == "" {
			res.Status = "error"
			res.Detail = fmt.Sprintf("token file %s is empty", tokenFilePath)
			return res
		}
		sourceLabel = tokenFilePath
	} else if t.AuthSync.TokenEnvVar != "" {
		if envVal := strings.TrimSpace(lookupEnv(t.AuthSync.TokenEnvVar)); envVal != "" {
			rawToken = envVal
			sourceLabel = "env:" + t.AuthSync.TokenEnvVar
		}
	}

	if rawToken == "" {
		res.Status = "hint"
		res.Hint = t.AuthSync.MissingTokenHint
		res.Detail = t.AuthSync.MissingTokenHint
		return res
	}

	seatHome := filepath.Dir(filepath.Dir(isoHome))
	tokenBytes := []byte(rawToken + "\n")
	tokenDest := filepath.Join(isoHome, filepath.FromSlash(t.AuthSync.SeatTokenRelPath))
	tokItem := syncSecretBytes(sourceLabel, tokenBytes, tokenDest, seatHome, opts.Apply, acct, chownFn)
	res.Files = append(res.Files, tokItem)

	if tokItem.Status == "error" {
		res.Status = "error"
		res.Detail = tokItem.Detail
		return res
	}

	// Optionally wire settings.json {"env": {<TokenEnvVar>: <token>}} preserving existing keys.
	if t.AuthSync.SettingsRelPath != "" && t.AuthSync.TokenEnvVar != "" {
		settingsDest := filepath.Join(isoHome, filepath.FromSlash(t.AuthSync.SettingsRelPath))
		settingsBytes, serr := buildSettingsWithTokenEnv(settingsDest, t.AuthSync.TokenEnvVar, rawToken)
		if serr != nil {
			res.Status = "error"
			res.Detail = fmt.Sprintf("preparing %s: %v", settingsDest, serr)
			res.Files = append(res.Files, SyncAuthFileItem{
				SourcePath: sourceLabel,
				DestPath:   settingsDest,
				Status:     "error",
				Detail:     serr.Error(),
			})
			return res
		}
		setItem := syncSecretBytes(sourceLabel, settingsBytes, settingsDest, seatHome, opts.Apply, acct, chownFn)
		res.Files = append(res.Files, setItem)
		if setItem.Status == "error" {
			res.Status = "error"
			res.Detail = setItem.Detail
			return res
		}
	}

	anySynced := false
	anyPlanned := false
	for _, f := range res.Files {
		if f.Status == "synced" {
			anySynced = true
		}
		if f.Status == "planned" {
			anyPlanned = true
		}
	}
	switch {
	case anySynced:
		res.Status = "synced"
		res.Detail = "wrote 0600 seat-owned token file and settings env"
	case anyPlanned:
		res.Status = "planned"
		res.Detail = "ready to write 0600 seat-owned token file and settings env"
	default:
		res.Status = "up_to_date"
		res.Detail = "SHA-256 unchanged (0600 seat-owned)"
	}
	return res
}

func buildSettingsWithTokenEnv(settingsPath, envKey, tokenVal string) ([]byte, error) {
	if err := checkNoSymlinkAncestors(settingsPath); err != nil {
		return nil, fmt.Errorf("unsafe settings path %s: %w", settingsPath, err)
	}
	doc := map[string]any{}
	fd, oerr := unix.Open(settingsPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if oerr != nil {
		if !errors.Is(oerr, os.ErrNotExist) && !errors.Is(oerr, syscall.ENOENT) {
			return nil, fmt.Errorf("opening existing %s: %w", settingsPath, oerr)
		}
	} else {
		f := os.NewFile(uintptr(fd), settingsPath)
		var st syscall.Stat_t
		if ferr := syscall.Fstat(fd, &st); ferr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat existing %s: %w", settingsPath, ferr)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Nlink != 1 {
			_ = f.Close()
			return nil, fmt.Errorf("refusing non-regular or hardlinked settings file %s", settingsPath)
		}
		raw, rerr := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		_ = f.Close()
		if rerr != nil {
			return nil, fmt.Errorf("reading existing %s: %w", settingsPath, rerr)
		}
		if len(raw) > 1<<20 {
			return nil, fmt.Errorf("existing %s exceeds 1 MiB limit", settingsPath)
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return nil, fmt.Errorf("existing %s is empty (expected JSON object)", settingsPath)
		}
		if jerr := json.Unmarshal(raw, &doc); jerr != nil {
			return nil, fmt.Errorf("existing %s is invalid JSON: %w", settingsPath, jerr)
		}
		if doc == nil {
			return nil, fmt.Errorf("existing %s must be a JSON object", settingsPath)
		}
	}
	var envMap map[string]any
	if existing, present := doc["env"]; present {
		m, ok := existing.(map[string]any)
		if !ok || m == nil {
			return nil, fmt.Errorf("existing %s has non-object env field", settingsPath)
		}
		envMap = m
	} else {
		envMap = map[string]any{}
	}
	envMap[envKey] = tokenVal
	doc["env"] = envMap
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > 1<<20 {
		return nil, fmt.Errorf("updated %s exceeds 1 MiB limit", settingsPath)
	}
	return encoded, nil
}

func syncOneSecretFile(srcPath, dstPath, seatHome string, optional, apply bool, acct UserAccount, chownFn func(string, int, int) error) SyncAuthFileItem {
	if _, err := os.Stat(srcPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if optional {
				return SyncAuthFileItem{
					SourcePath: srcPath,
					DestPath:   dstPath,
					Status:     "skipped_optional",
					Optional:   true,
					Detail:     "optional companion absent in operator home",
				}
			}
			return SyncAuthFileItem{
				SourcePath: srcPath,
				DestPath:   dstPath,
				Status:     "missing_source",
				Detail:     fmt.Sprintf("source file absent: %s", srcPath),
			}
		}
		return SyncAuthFileItem{
			SourcePath: srcPath,
			DestPath:   dstPath,
			Status:     "error",
			Optional:   optional,
			Detail:     fmt.Sprintf("stat %s: %v", srcPath, err),
		}
	}
	realSrc, err := filepath.EvalSymlinks(srcPath)
	if err != nil {
		return SyncAuthFileItem{
			SourcePath: srcPath,
			DestPath:   dstPath,
			Status:     "error",
			Optional:   optional,
			Detail:     fmt.Sprintf("resolving %s: %v", srcPath, err),
		}
	}
	srcInfo, err := os.Stat(realSrc)
	if err != nil || !srcInfo.Mode().IsRegular() {
		return SyncAuthFileItem{
			SourcePath: srcPath,
			DestPath:   dstPath,
			Status:     "error",
			Optional:   optional,
			Detail:     fmt.Sprintf("source %s is not a regular file", realSrc),
		}
	}
	data, err := os.ReadFile(realSrc)
	if err != nil {
		return SyncAuthFileItem{
			SourcePath: srcPath,
			DestPath:   dstPath,
			Status:     "error",
			Optional:   optional,
			Detail:     fmt.Sprintf("reading %s: %v", realSrc, err),
		}
	}
	item := syncSecretBytes(srcPath, data, dstPath, seatHome, apply, acct, chownFn)
	item.Optional = optional
	return item
}

func syncSecretBytes(sourceLabel string, data []byte, dstPath, seatHome string, apply bool, acct UserAccount, chownFn func(string, int, int) error) SyncAuthFileItem {
	sum := sha256.Sum256(data)
	srcHash := hex.EncodeToString(sum[:])
	nBytes := int64(len(data))

	if dstInfo, lerr := os.Lstat(dstPath); lerr == nil && dstInfo.Mode().IsRegular() && dstInfo.Mode()&os.ModeSymlink == 0 {
		if dstHash, _, herr := sha256File(dstPath); herr == nil && dstHash == srcHash && dstInfo.Mode().Perm() == 0o600 && matchesSeatOwner(dstInfo, acct) {
			return SyncAuthFileItem{
				SourcePath: sourceLabel,
				DestPath:   dstPath,
				Status:     "up_to_date",
				SHA256:     srcHash,
				Bytes:      nBytes,
				Detail:     "SHA-256 unchanged (0600, seat-owned)",
			}
		}
	}

	if !apply {
		return SyncAuthFileItem{
			SourcePath: sourceLabel,
			DestPath:   dstPath,
			Status:     "planned",
			SHA256:     srcHash,
			Bytes:      nBytes,
			Detail:     fmt.Sprintf("write standalone 0600 regular file %s", dstPath),
		}
	}

	dirFD, err := ensureOwnedDirChainFD(filepath.Dir(dstPath), seatHome, acct, chownFn)
	if err != nil {
		return SyncAuthFileItem{
			SourcePath: sourceLabel,
			DestPath:   dstPath,
			Status:     "error",
			SHA256:     srcHash,
			Detail:     fmt.Sprintf("creating parent dir: %v", err),
		}
	}
	defer unix.Close(dirFD)
	if err := atomicWriteSecretFileAt(dirFD, dstPath, data, acct, chownFn); err != nil {
		return SyncAuthFileItem{
			SourcePath: sourceLabel,
			DestPath:   dstPath,
			Status:     "error",
			SHA256:     srcHash,
			Detail:     err.Error(),
		}
	}
	return SyncAuthFileItem{
		SourcePath: sourceLabel,
		DestPath:   dstPath,
		Status:     "synced",
		SHA256:     srcHash,
		Bytes:      nBytes,
		Detail:     "wrote standalone 0600 seat-owned file",
	}
}

func matchesSeatOwner(info os.FileInfo, acct UserAccount) bool {
	if os.Geteuid() != 0 || !acct.Exists || acct.UID <= 0 {
		return true
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return int(st.Uid) == acct.UID
}

func ensureOwnedDirChainFD(dir, seatHome string, acct UserAccount, chownFn func(string, int, int) error) (int, error) {
	cleanDir := filepath.Clean(dir)
	cleanHome := filepath.Clean(seatHome)
	rel, err := filepath.Rel(cleanHome, cleanDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return -1, fmt.Errorf("seatprobe: refusing destination directory %s outside seat home %s", cleanDir, cleanHome)
	}
	homeFD, err := openPinnedSeatHomeFD(cleanHome)
	if err != nil {
		return -1, err
	}
	defer unix.Close(homeFD)
	doRootChown := os.Geteuid() == 0 && acct.Exists && acct.UID > 0
	dirFD, err := openOrCreateSeatSubdirAt(homeFD, rel, 0o700, acct.UID, acct.GID, doRootChown)
	if err != nil {
		return -1, err
	}
	// Preserve non-root unit-test chown mock observability without ever performing
	// pathname os.Chown as root inside a seat-writable directory.
	if !doRootChown && acct.Exists && acct.UID > 0 && chownFn != nil && rel != "." {
		cur := cleanHome
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			cur = filepath.Join(cur, part)
			if cerr := chownFn(cur, acct.UID, acct.GID); cerr != nil {
				_ = unix.Close(dirFD)
				return -1, cerr
			}
		}
	}
	return dirFD, nil
}

func atomicWriteSecretFileAt(dirFD int, dst string, data []byte, acct UserAccount, chownFn func(string, int, int) error) error {
	doRootChown := os.Geteuid() == 0 && acct.Exists && acct.UID > 0
	if err := atomicWriteFileAt(dirFD, filepath.Base(dst), data, 0o600, acct.UID, acct.GID, doRootChown); err != nil {
		return err
	}
	if !doRootChown && acct.Exists && acct.UID > 0 && chownFn != nil {
		if err := chownFn(dst, acct.UID, acct.GID); err != nil {
			return err
		}
	}
	return nil
}

// RenderSyncAuthReport formats SyncAuthReport concisely without ever printing
// raw token or credential contents.
func RenderSyncAuthReport(rep SyncAuthReport) string {
	var b strings.Builder
	mode := "DRY-RUN (pass --apply under sudo to write 0600 seat-owned auth files)"
	if rep.Applied {
		if rep.OK {
			mode = "APPLIED OK"
		} else {
			mode = "APPLIED FAILED"
		}
	}
	fmt.Fprintf(&b, "Curator Seat Sync-Auth (EXPERIMENTAL): %s (user=%s seat_home=%s)\n", mode, rep.User, rep.SeatHome)
	for _, h := range rep.Harnesses {
		fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(h.Status), h.Name, h.Detail)
		for _, f := range h.Files {
			shortHash := f.SHA256
			if len(shortHash) > 12 {
				shortHash = shortHash[:12]
			}
			if shortHash != "" {
				fmt.Fprintf(&b, "    - [%s] %s (sha256=%s, %d bytes)\n", strings.ToUpper(f.Status), f.DestPath, shortHash, f.Bytes)
			} else {
				fmt.Fprintf(&b, "    - [%s] %s: %s\n", strings.ToUpper(f.Status), f.DestPath, f.Detail)
			}
		}
	}
	if rep.Error != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", rep.Error)
	}
	return b.String()
}
