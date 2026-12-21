package seatproxy

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

// SecretBinding holds the live host-RAM mapping between worthless opaque seat
// macros and real upstream provider credentials. Real values live STRICTLY in
// host RAM and are NEVER written to seat disk, logs, or non-allowlisted hosts.
type SecretBinding struct {
	mu sync.RWMutex

	Profile harnessregistry.SeatProxyProfile

	// Seat-visible worthless macros (safe for prompt-injected seat to read).
	AccessMacro    string
	RefreshMacro   string
	AccountIDMacro string

	// Host-RAM real credentials (NEVER persisted to seat or logged).
	RealAccess    string
	RealRefresh   string
	RealAccountID string

	// Optional read-only backing file and hot-reload state (strictly host-side).
	SourcePath          string
	RefreshFunc         func(ctx context.Context) (access, refresh, accountID string, err error)
	reloadMu            sync.Mutex
	lastFingerprint     fileFingerprint
	lastForcedReload    time.Time
	forceReloadCooldown time.Duration
	clock               func() time.Time
	secretHistory       []string
	accountIDHistory    []string
}

// SnapshotReal returns the current host-RAM real secrets under read lock.
func (b *SecretBinding) SnapshotReal() (access, refresh, accountID string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.RealAccess, b.RealRefresh, b.RealAccountID
}

// UpdateReal atomically rotates host-RAM real secrets after an intercepted
// upstream OAuth token refresh (seat continues holding only dummy macros).
func (b *SecretBinding) UpdateReal(access, refresh, accountID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if strings.TrimSpace(access) != "" {
		next := strings.TrimSpace(access)
		b.secretHistory = appendSecretBounded(b.secretHistory, b.RealAccess, 8)
		b.RealAccess = next
		b.secretHistory = appendSecretBounded(b.secretHistory, next, 8)
	}
	if strings.TrimSpace(refresh) != "" {
		next := strings.TrimSpace(refresh)
		b.secretHistory = appendSecretBounded(b.secretHistory, b.RealRefresh, 8)
		b.RealRefresh = next
		b.secretHistory = appendSecretBounded(b.secretHistory, next, 8)
	}
	if strings.TrimSpace(accountID) != "" {
		next := strings.TrimSpace(accountID)
		b.accountIDHistory = appendSecretBounded(b.accountIDHistory, b.RealAccountID, 4)
		b.RealAccountID = next
		b.accountIDHistory = appendSecretBounded(b.accountIDHistory, next, 4)
	}
}

// AllRealSecrets returns all non-empty real credential strings currently held
// (plus recently rotated host-RAM values) so the response scrubber guarantees
// zero reflection back to the seat even across in-flight rotations.
func (b *SecretBinding) AllRealSecrets() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if len(s) >= 8 && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(b.RealAccess)
	add(b.RealRefresh)
	for _, s := range b.secretHistory {
		add(s)
	}
	return out
}

// AccountIDReplacePairs returns response-side replacement pairs mapping the
// real workspace/account ID (preserving lowercase/uppercase UUID forms, and
// recently rotated IDs) back to the seat's worthless AccountIDMacro so
// routing/account discovery responses match the seat's dummy identity while
// keeping real workspace IDs strictly in host RAM.
func (b *SecretBinding) AccountIDReplacePairs() []replacePair {
	b.mu.RLock()
	macroAcct := b.AccountIDMacro
	accts := make([]string, 0, 1+len(b.accountIDHistory))
	if b.RealAccountID != "" {
		accts = append(accts, b.RealAccountID)
	}
	accts = append(accts, b.accountIDHistory...)
	b.mu.RUnlock()
	if macroAcct == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []replacePair
	for _, realAcct := range accts {
		if len(realAcct) < 8 || realAcct == macroAcct {
			continue
		}
		for _, variant := range []string{realAcct, strings.ToLower(realAcct), strings.ToUpper(realAcct)} {
			if variant != "" && !seen[variant] {
				seen[variant] = true
				out = append(out, replacePair{from: []byte(variant), to: []byte(macroAcct)})
			}
		}
	}
	return out
}

// LoadOptions specifies where the host-side broker loads real credentials from
// into host RAM (explicit 0600 files or env vars; NEVER reads macOS Keychain).
type LoadOptions struct {
	OperatorHome string
	TokenFiles   map[string]string // profile.Name -> 0600 file path
	LookupEnv    func(string) string
}

// LoadBindingForProfile reads real file/env credentials into host RAM (NEVER
// touching macOS Keychain) and mints fresh per-run opaque dummy macros for the
// seat. Returns (binding, true, nil) when real credentials were found, or
// (nil, false, nil) when absent (so callers can emit a clear setup hint).
func LoadBindingForProfile(p harnessregistry.SeatProxyProfile, opts LoadOptions) (*SecretBinding, bool, error) {
	lookupEnv := opts.LookupEnv
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	opHome := strings.TrimSpace(opts.OperatorHome)
	if opHome == "" {
		if h, err := os.UserHomeDir(); err == nil {
			opHome = h
		}
	}

	switch p.MacroKind {
	case "token-env":
		tf := strings.TrimSpace(opts.TokenFiles[p.Name])
		realTok, fp, found, err := loadTokenEnvSecret(p, tf, lookupEnv)
		if err != nil || !found {
			return nil, found, err
		}
		tokHex, err := randomHex(20)
		if err != nil {
			return nil, false, err
		}
		bind := &SecretBinding{
			Profile:         p,
			AccessMacro:     p.MacroPrefix + tokHex,
			RealAccess:      realTok,
			SourcePath:      tf,
			lastFingerprint: fp,
		}
		bind.secretHistory = appendSecretBounded(bind.secretHistory, realTok, 8)
		return bind, true, nil

	case "jwt-auth-json":
		if opHome == "" || p.OperatorCredRelPath == "" {
			return nil, false, nil
		}
		srcPath := filepath.Join(opHome, filepath.FromSlash(p.OperatorCredRelPath))
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("seatproxy: reading %s: %w", srcPath, err)
		}
		var fp fileFingerprint
		if info, serr := os.Stat(srcPath); serr == nil {
			fp = fingerprintFromInfo(info)
		}
		var doc struct {
			Tokens struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				AccountID    string `json:"account_id"`
			} `json:"tokens"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, false, fmt.Errorf("seatproxy: parsing %s: %w", srcPath, err)
		}
		if strings.TrimSpace(doc.Tokens.AccessToken) == "" {
			return nil, false, nil
		}
		randNode, err := randomHex(6)
		if err != nil {
			return nil, false, err
		}
		// Valid RFC 4122 UUIDv4 with unmistakably synthetic zero prefix (contains
		// zero real workspace ID bytes while passing strict UUID parsers).
		acctMacro := "00000000-0000-4000-8000-" + randNode
		dummyJWT, err := MintDummyJWT(p, acctMacro)
		if err != nil {
			return nil, false, err
		}
		refHex, err := randomHex(16)
		if err != nil {
			return nil, false, err
		}
		realAcct := strings.TrimSpace(doc.Tokens.AccountID)
		if realAcct == "" {
			realAcct = extractJWTAccountID(doc.Tokens.AccessToken, p)
		}
		realAccess := strings.TrimSpace(doc.Tokens.AccessToken)
		realRefresh := strings.TrimSpace(doc.Tokens.RefreshToken)
		bind := &SecretBinding{
			Profile:         p,
			AccessMacro:     dummyJWT,
			RefreshMacro:    p.MacroPrefix + "refresh_" + refHex,
			AccountIDMacro:  acctMacro,
			RealAccess:      realAccess,
			RealRefresh:     realRefresh,
			RealAccountID:   realAcct,
			SourcePath:      srcPath,
			lastFingerprint: fp,
		}
		bind.secretHistory = appendSecretBounded(bind.secretHistory, realAccess, 8)
		bind.secretHistory = appendSecretBounded(bind.secretHistory, realRefresh, 8)
		bind.accountIDHistory = appendSecretBounded(bind.accountIDHistory, realAcct, 4)
		return bind, true, nil

	case "oauth-token-json":
		if opHome == "" || p.OperatorCredRelPath == "" {
			return nil, false, nil
		}
		srcPath := filepath.Join(opHome, filepath.FromSlash(p.OperatorCredRelPath))
		raw, err := os.ReadFile(srcPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("seatproxy: reading %s: %w", srcPath, err)
		}
		var fp fileFingerprint
		if info, serr := os.Stat(srcPath); serr == nil {
			fp = fingerprintFromInfo(info)
		}
		var doc struct {
			Token struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			} `json:"token"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, false, fmt.Errorf("seatproxy: parsing %s: %w", srcPath, err)
		}
		if strings.TrimSpace(doc.Token.AccessToken) == "" {
			return nil, false, nil
		}
		accHex, err := randomHex(20)
		if err != nil {
			return nil, false, err
		}
		refHex, err := randomHex(20)
		if err != nil {
			return nil, false, err
		}
		realAccess := strings.TrimSpace(doc.Token.AccessToken)
		realRefresh := strings.TrimSpace(doc.Token.RefreshToken)
		bind := &SecretBinding{
			Profile:         p,
			AccessMacro:     p.MacroPrefix + accHex,
			RefreshMacro:    "1//HWPROXY_REFRESH_" + refHex,
			RealAccess:      realAccess,
			RealRefresh:     realRefresh,
			SourcePath:      srcPath,
			lastFingerprint: fp,
		}
		bind.secretHistory = appendSecretBounded(bind.secretHistory, realAccess, 8)
		bind.secretHistory = appendSecretBounded(bind.secretHistory, realRefresh, 8)
		return bind, true, nil

	default:
		return nil, false, fmt.Errorf("seatproxy: unsupported macro kind %q", p.MacroKind)
	}
}

func loadTokenEnvSecret(p harnessregistry.SeatProxyProfile, tokenFile string, lookupEnv func(string) string) (string, fileFingerprint, bool, error) {
	tf := strings.TrimSpace(tokenFile)
	if tf != "" {
		info, err := os.Lstat(tf)
		if err != nil {
			return "", fileFingerprint{}, false, fmt.Errorf("seatproxy: stat token file %s: %w", tf, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", fileFingerprint{}, false, fmt.Errorf("seatproxy: refusing non-regular or symlink token file %s", tf)
		}
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			return "", fileFingerprint{}, false, fmt.Errorf("seatproxy: refusing overly permissive token file %s (mode %04o; want 0600); run: chmod 0600 %s", tf, perm, tf)
		}
		raw, err := os.ReadFile(tf)
		if err != nil {
			return "", fileFingerprint{}, false, err
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", fileFingerprint{}, false, fmt.Errorf("seatproxy: token file %s is empty", tf)
		}
		return tok, fingerprintFromInfo(info), true, nil
	}
	if p.TokenEnvVar != "" {
		if val := strings.TrimSpace(lookupEnv(p.TokenEnvVar)); val != "" {
			return val, fileFingerprint{}, true, nil
		}
	}
	return "", fileFingerprint{}, false, nil
}

// MintDummyJWT creates a validly structured, cryptographically worthless dummy
// JWT with exp in year 2099 so local CLI parsers do not attempt premature local
// expiry refresh. Contains ZERO real credentials.
func MintDummyJWT(p harnessregistry.SeatProxyProfile, accountIDMacro string) (string, error) {
	sigBytes, err := randomHex(24)
	if err != nil {
		return "", err
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadObj := map[string]any{
		"sub":   "hwproxy-dummy-seat",
		"email": "seat@example.invalid",
		"exp":   4070908800, // 2099-01-01T00:00:00Z
	}
	if p.JWTAuthClaimURL != "" {
		claim := map[string]any{}
		if p.JWTAccountIDField != "" {
			claim[p.JWTAccountIDField] = accountIDMacro
		}
		if p.JWTPlanTypeField != "" {
			claim[p.JWTPlanTypeField] = "pro"
		}
		payloadObj[p.JWTAuthClaimURL] = claim
	}
	payRaw, err := json.Marshal(payloadObj)
	if err != nil {
		return "", err
	}
	pay := base64.RawURLEncoding.EncodeToString(payRaw)
	sig := base64.RawURLEncoding.EncodeToString([]byte("hwproxy-invalid-sig-" + sigBytes))
	return hdr + "." + pay + "." + sig, nil
}

// SeatArtifactPerms controls access to seat-visible dummy files and directories.
type SeatArtifactPerms struct {
	DirMode  os.FileMode
	FileMode os.FileMode
	GID      int
}

func defaultSeatArtifactPerms() SeatArtifactPerms {
	return SeatArtifactPerms{DirMode: 0o700, FileMode: 0o600, GID: -1}
}

// LookupSeatEnvGroup resolves the optional reader group before any artifacts are created.
func LookupSeatEnvGroup(groupName string) (SeatArtifactPerms, error) {
	if groupName == "" {
		return defaultSeatArtifactPerms(), nil
	}
	group, err := user.LookupGroup(groupName)
	if err != nil && strings.Trim(groupName, "0123456789") == "" {
		group, err = user.LookupGroupId(groupName)
	}
	if err != nil {
		return SeatArtifactPerms{}, fmt.Errorf("seatproxy: lookup seat env group %q: %w", groupName, err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid < 0 {
		return SeatArtifactPerms{}, fmt.Errorf("seatproxy: invalid group ID %q", group.Gid)
	}
	return SeatArtifactPerms{DirMode: 0o750, FileMode: 0o640, GID: gid}, nil
}

// Check existing ancestors as well as the leaf. On Darwin the system's
// /tmp and /var aliases may enclose an artifact (including os.TempDir()).
func rejectSeatArtifactSymlinks(path string) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for p := absolute; p != filepath.Dir(p); p = filepath.Dir(p) {
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if runtime.GOOS == "darwin" && p != absolute && (p == "/var" || p == "/tmp") {
			target, err := os.Readlink(p)
			if err == nil && (target == "private"+p || target == "/private"+p) {
				continue
			}
		}
		return fmt.Errorf("seatproxy: refusing artifact symlink %s", p)
	}
	return nil
}

// EnsureSeatArtifactDir creates a seat directory and explicitly sets its
// permissions even when it already exists or the host has a restrictive umask.
func EnsureSeatArtifactDir(dir string, perms SeatArtifactPerms) error {
	if dir == "" {
		return errors.New("seatproxy: empty artifact directory")
	}
	dir = filepath.Clean(dir)
	if err := rejectSeatArtifactSymlinks(dir); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		parent := filepath.Dir(dir)
		if _, err := os.Lstat(parent); errors.Is(err, os.ErrNotExist) {
			if err := EnsureSeatArtifactDir(parent, perms); err != nil {
				return err
			}
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if !info.IsDir() {
		return fmt.Errorf("seatproxy: expected a directory at %s", dir)
	}
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr != nil {
		return statErr
	} else {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("seatproxy: refusing artifact directory %s not owned by current user", dir)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("seatproxy: refusing group/world-writable artifact directory %s (mode %04o)", dir, info.Mode().Perm())
		}
	}
	if perms.GID >= 0 {
		if err := f.Chown(-1, perms.GID); err != nil {
			return err
		}
	}
	return f.Chmod(perms.DirMode)
}

// WriteSeatArtifactFile publishes a complete dummy artifact with its final
// mode and group. The parent directory's permissions are preserved.
func WriteSeatArtifactFile(path string, data []byte, perms SeatArtifactPerms) error {
	path = filepath.Clean(path)
	if err := rejectSeatArtifactSymlinks(path); err != nil {
		return err
	}
	parent := filepath.Dir(path)
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("seatproxy: refusing non-regular artifact %s", path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.CreateTemp(parent, ".seat-artifact-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(perms.FileMode)
	}
	if err == nil && perms.GID >= 0 {
		err = f.Chown(-1, perms.GID)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

// PublishSeatArtifacts writes the CA bundle and dummy files for this run.
// Record only successful publications, using the exact bytes written and
// relative paths so nested files with the same basename remain distinct.
func (b *Broker) PublishSeatArtifacts(seatDir, operatorHome string, perms SeatArtifactPerms) (profileEnv map[string]map[string]string, artifacts map[string]string, err error) {
	if err := EnsureSeatArtifactDir(seatDir, perms); err != nil {
		return nil, nil, err
	}
	artifacts = make(map[string]string)
	write := func(path string, data []byte, mode SeatArtifactPerms) error {
		name, err := filepath.Rel(seatDir, path)
		if err != nil || !filepath.IsLocal(name) || name == "." {
			return fmt.Errorf("seatproxy: invalid seat artifact path %q", path)
		}
		name = filepath.ToSlash(name)
		if _, exists := artifacts[name]; exists {
			return fmt.Errorf("seatproxy: duplicate seat artifact %q", name)
		}
		if len(artifacts) >= 32 {
			return errors.New("seatproxy: seat artifact inventory exceeds 32 files")
		}
		if err := WriteSeatArtifactFile(path, data, mode); err != nil {
			return err
		}
		artifacts[name] = BytesSHA256(data)
		return nil
	}
	caPerms := perms
	if caPerms.GID < 0 {
		caPerms.FileMode = 0o644
	}
	if err := write(filepath.Join(seatDir, "ca-bundle.pem"), b.ca.combinedCABundle(), caPerms); err != nil {
		return nil, nil, fmt.Errorf("write CA bundle: %w", err)
	}
	profileEnv = make(map[string]map[string]string, len(b.cfg.Bindings))
	for _, bind := range b.cfg.Bindings {
		env, err := materializeSeatMacroFiles(seatDir, operatorHome, bind, perms, write)
		if err != nil {
			return nil, nil, fmt.Errorf("materialize seat macros for %s: %w", bind.Profile.Name, err)
		}
		profileEnv[bind.Profile.Name] = env
	}
	return profileEnv, artifacts, nil
}

// MaterializeSeatMacroFiles writes ONLY worthless dummy macro files (and
// optional non-secret onboarding companions) into seatDir for b. Real secrets
// are NEVER written to disk.
func MaterializeSeatMacroFiles(seatDir, operatorHome string, b *SecretBinding) (map[string]string, error) {
	return MaterializeSeatMacroFilesWithPerms(seatDir, operatorHome, b, defaultSeatArtifactPerms())
}

// MaterializeSeatMacroFilesWithPerms writes seat-visible dummy artifacts under seatDir.
func MaterializeSeatMacroFilesWithPerms(seatDir, operatorHome string, b *SecretBinding, perms SeatArtifactPerms) (map[string]string, error) {
	return materializeSeatMacroFiles(seatDir, operatorHome, b, perms, WriteSeatArtifactFile)
}

func materializeSeatMacroFiles(seatDir, operatorHome string, b *SecretBinding, perms SeatArtifactPerms, write func(string, []byte, SeatArtifactPerms) error) (map[string]string, error) {
	if err := EnsureSeatArtifactDir(seatDir, perms); err != nil {
		return nil, err
	}
	p := b.Profile
	harnessDir := filepath.Join(filepath.Clean(seatDir), p.Name)
	if err := EnsureSeatArtifactDir(harnessDir, perms); err != nil {
		return nil, err
	}
	envOut := map[string]string{}
	if p.HomeEnvVar != "" {
		envOut[p.HomeEnvVar] = harnessDir
	}
	if p.AppDataEnvVar != "" {
		appDir := filepath.Join(filepath.Clean(seatDir), p.Name+"-app-data")
		if err := EnsureSeatArtifactDir(appDir, perms); err != nil {
			return nil, err
		}
		envOut[p.AppDataEnvVar] = appDir
	}
	for k, v := range p.ExtraSeatEnv {
		envOut[k] = v
	}

	switch p.MacroKind {
	case "token-env":
		if p.TokenEnvVar != "" {
			envOut[p.TokenEnvVar] = b.AccessMacro
		}

	case "jwt-auth-json":
		if p.SeatCredRelPath != "" {
			dst := filepath.Join(harnessDir, filepath.FromSlash(p.SeatCredRelPath))
			if err := ensureMacroParents(harnessDir, filepath.Dir(dst), perms); err != nil {
				return nil, err
			}
			doc := map[string]any{
				"tokens": map[string]any{
					"id_token":      b.AccessMacro,
					"access_token":  b.AccessMacro,
					"refresh_token": b.RefreshMacro,
					"account_id":    b.AccountIDMacro,
				},
				"last_refresh": time.Now().UTC().Format(time.RFC3339),
			}
			if p.AuthModeValue != "" {
				doc["auth_mode"] = p.AuthModeValue
			}
			if p.APIKeyJSONField != "" {
				doc[p.APIKeyJSONField] = nil
			}
			raw, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return nil, err
			}
			if err := write(dst, append(raw, '\n'), perms); err != nil {
				return nil, err
			}
		}

	case "oauth-token-json":
		authMethod := p.OAuthAuthMethod
		if authMethod == "" {
			authMethod = "consumer"
		}
		doc := map[string]any{
			"token": map[string]any{
				"access_token":  b.AccessMacro,
				"token_type":    "Bearer",
				"refresh_token": b.RefreshMacro,
				"expiry":        "2099-01-01T00:00:00Z",
				"expires_in":    3599,
			},
			"auth_method":    authMethod,
			"id_token_email": "seat@example.invalid",
		}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, err
		}
		raw = append(raw, '\n')
		if p.SeatCredRelPath != "" {
			dst := filepath.Join(harnessDir, filepath.FromSlash(p.SeatCredRelPath))
			if err := ensureMacroParents(harnessDir, filepath.Dir(dst), perms); err != nil {
				return nil, err
			}
			if err := write(dst, raw, perms); err != nil {
				return nil, err
			}
		}
		if p.AppDataEnvVar != "" {
			appDst := filepath.Join(filepath.Clean(seatDir), p.Name+"-app-data", filepath.Base(p.SeatCredRelPath))
			if err := write(appDst, raw, perms); err != nil {
				return nil, err
			}
		}
		// Copy optional non-secret onboarding companion if present in operator home,
		// or synthesize minimal completed onboarding flags so seat skips TUI prompt.
		if p.SeatCompanionRel != "" {
			compBytes := []byte(`{"onboardingComplete":true,"consumerOnboardingComplete":true}` + "\n")
			if perms.GID < 0 && operatorHome != "" && p.CompanionRelPath != "" {
				if srcRaw, rerr := os.ReadFile(filepath.Join(operatorHome, filepath.FromSlash(p.CompanionRelPath))); rerr == nil && len(srcRaw) > 0 {
					compBytes = srcRaw
				}
			}
			dst := filepath.Join(harnessDir, filepath.FromSlash(p.SeatCompanionRel))
			if err := ensureMacroParents(harnessDir, filepath.Dir(dst), perms); err != nil {
				return nil, err
			}
			if err := write(dst, compBytes, perms); err != nil {
				return nil, err
			}
		}
	}

	return envOut, nil
}

// Apply the reader group to each component of nested profile paths,
// including directories left behind by a previous private run.
func ensureMacroParents(root, dir string, perms SeatArtifactPerms) error {
	if dir == root {
		return nil
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return fmt.Errorf("seatproxy: invalid macro directory %s", dir)
	}
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		root = filepath.Join(root, component)
		if err := EnsureSeatArtifactDir(root, perms); err != nil {
			return err
		}
	}
	return nil
}

func randomHex(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func extractJWTAccountID(jwt string, p harnessregistry.SeatProxyProfile) string {
	if p.JWTAuthClaimURL == "" || p.JWTAccountIDField == "" {
		return ""
	}
	parts := strings.Split(strings.TrimSpace(jwt), ".")
	if len(parts) < 2 {
		return ""
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]any
	if err := json.Unmarshal(payBytes, &claims); err != nil {
		return ""
	}
	authObj, ok := claims[p.JWTAuthClaimURL].(map[string]any)
	if !ok {
		return ""
	}
	acct, _ := authObj[p.JWTAccountIDField].(string)
	return strings.TrimSpace(acct)
}
