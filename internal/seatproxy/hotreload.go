package seatproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

const (
	defaultForceReloadCooldown = 1 * time.Second
	maxCredFileBytes           = 1 << 20 // 1 MiB safety cap on operator credential files
	maxRetryBodyBytes          = 1 << 20 // 1 MiB cap for replayable 401-retry buffering
)

// ReloadableTokenSource is optionally implemented by TokenSources backed by a
// rotatable file or external credential provider.
type ReloadableTokenSource interface {
	Reload(ctx context.Context, force bool) (changed bool, err error)
}

// fileFingerprint identifies a backing credential file version across both
// atomic rename (inode/dev change) and in-place write (mtime/size change).
type fileFingerprint struct {
	modTime int64
	size    int64
	dev     uint64
	ino     uint64
	valid   bool
}

func fingerprintFromInfo(info os.FileInfo) fileFingerprint {
	fp := fileFingerprint{
		modTime: info.ModTime().UnixNano(),
		size:    info.Size(),
		valid:   true,
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		fp.dev = uint64(st.Dev)
		fp.ino = uint64(st.Ino)
	}
	return fp
}

// reloadFailureError carries strictly a closed, non-secret reason code so
// reload diagnostics can never leak file contents or credential fragments into
// audit logs or stderr.
type reloadFailureError struct {
	code string
}

func (e *reloadFailureError) Error() string { return e.code }

func reloadReasonCode(err error) string {
	if err == nil {
		return ""
	}
	var rf *reloadFailureError
	if errors.As(err, &rf) && rf.code != "" {
		return rf.code
	}
	return "reload_error"
}

// ReadBoundedRegularFile opens path without following symlinks (O_NOFOLLOW|O_NONBLOCK),
// verifies via fstat that it is a regular file owned by euid (or root when !strictPrivate),
// enforces mode&0o077==0 when strictPrivate (else mode&0o022==0), and reads at most maxBytes.
func ReadBoundedRegularFile(path string, maxBytes int64, strictPrivate bool) ([]byte, error) {
	raw, _, err := readBoundedFileLimit(path, maxBytes, strictPrivate)
	return raw, err
}

func readBoundedFile(path string, strictPrivateNonSymlink bool) ([]byte, fileFingerprint, error) {
	return readBoundedFileLimit(path, maxCredFileBytes, strictPrivateNonSymlink)
}

func readBoundedFileLimit(path string, maxBytes int64, strictPrivateNonSymlink bool) ([]byte, fileFingerprint, error) {
	if maxBytes <= 0 {
		maxBytes = maxCredFileBytes
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fileFingerprint{}, &reloadFailureError{code: "non_regular_file"}
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, fileFingerprint{}, os.ErrNotExist
		}
		return nil, fileFingerprint{}, &reloadFailureError{code: "read_error"}
	}
	defer f.Close()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, fileFingerprint{}, &reloadFailureError{code: "stat_error"}
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, fileFingerprint{}, &reloadFailureError{code: "non_regular_file"}
	}
	if st, ok := openedInfo.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if strictPrivateNonSymlink {
			if st.Uid != euid {
				return nil, fileFingerprint{}, &reloadFailureError{code: "untrusted_owner"}
			}
		} else if st.Uid != euid && st.Uid != 0 {
			return nil, fileFingerprint{}, &reloadFailureError{code: "untrusted_owner"}
		}
	}
	if strictPrivateNonSymlink {
		if openedInfo.Mode().Perm()&0o077 != 0 {
			return nil, fileFingerprint{}, &reloadFailureError{code: "unsafe_file_mode"}
		}
	} else if openedInfo.Mode().Perm()&0o022 != 0 {
		return nil, fileFingerprint{}, &reloadFailureError{code: "unsafe_file_mode"}
	}
	if openedInfo.Size() > maxBytes {
		return nil, fileFingerprint{}, &reloadFailureError{code: "file_too_large"}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fileFingerprint{}, &reloadFailureError{code: "read_error"}
	}
	if int64(len(raw)) > maxBytes {
		return nil, fileFingerprint{}, &reloadFailureError{code: "file_too_large"}
	}
	return raw, fingerprintFromInfo(openedInfo), nil
}

func statFingerprint(path string, strictPrivateNonSymlink bool) (fileFingerprint, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return fileFingerprint{}, &reloadFailureError{code: "stat_error"}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fileFingerprint{}, &reloadFailureError{code: "non_regular_file"}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if strictPrivateNonSymlink {
			if st.Uid != euid {
				return fileFingerprint{}, &reloadFailureError{code: "untrusted_owner"}
			}
		} else if st.Uid != euid && st.Uid != 0 {
			return fileFingerprint{}, &reloadFailureError{code: "untrusted_owner"}
		}
	}
	if strictPrivateNonSymlink {
		if info.Mode().Perm()&0o077 != 0 {
			return fileFingerprint{}, &reloadFailureError{code: "unsafe_file_mode"}
		}
	} else if info.Mode().Perm()&0o022 != 0 {
		return fileFingerprint{}, &reloadFailureError{code: "unsafe_file_mode"}
	}
	return fingerprintFromInfo(info), nil
}

// ReloadIfChanged checks the backing credential source of b (read-only) and
// atomically updates host-RAM real secrets when rotated on disk (or via an
// explicit RefreshFunc on force=true). Seat dummy macros and ephemeral CA stay
// unchanged. On any read/parse/empty-token failure, last-known-good RAM secrets
// are preserved untouched and a non-secret error code is returned.
func (b *SecretBinding) ReloadIfChanged(ctx context.Context, force bool) (bool, error) {
	if b == nil {
		return false, nil
	}
	b.mu.RLock()
	srcPath := b.SourcePath
	lastFP := b.lastFingerprint
	refreshFn := b.RefreshFunc
	b.mu.RUnlock()

	if srcPath == "" && (!force || refreshFn == nil) {
		return false, nil
	}

	strictPrivate := b.Profile.MacroKind == "token-env"
	if srcPath != "" && !force {
		curFP, err := statFingerprint(srcPath, strictPrivate)
		if err != nil {
			return false, err
		}
		if lastFP.valid && curFP == lastFP {
			return false, nil
		}
	}

	b.reloadMu.Lock()
	defer b.reloadMu.Unlock()

	now := b.now()
	cooldown := b.forceReloadCooldown
	if cooldown <= 0 {
		cooldown = defaultForceReloadCooldown
	}

	// Re-check under reloadMu (single-flight) so concurrent callers don't duplicate reads.
	b.mu.RLock()
	srcPath = b.SourcePath
	lastFP = b.lastFingerprint
	refreshFn = b.RefreshFunc
	b.mu.RUnlock()

	if srcPath != "" {
		curFP, statErr := statFingerprint(srcPath, strictPrivate)
		if statErr != nil {
			return false, statErr
		}
		statChanged := !lastFP.valid || curFP != lastFP
		if !statChanged {
			if !force {
				return false, nil
			}
			if !b.lastForcedReload.IsZero() && now.Sub(b.lastForcedReload) < cooldown {
				return false, nil
			}
			b.lastForcedReload = now
		}

		raw, readFP, rerr := readBoundedFile(srcPath, strictPrivate)
		if rerr != nil {
			return false, rerr
		}
		access, refresh, acct, perr := parseProfileCredentials(b.Profile, raw)
		if perr != nil {
			return false, perr
		}
		changed := b.applyReloadedCredentials(access, refresh, acct, readFP)
		return changed, nil
	}

	if force && refreshFn != nil {
		if !b.lastForcedReload.IsZero() && now.Sub(b.lastForcedReload) < cooldown {
			return false, nil
		}
		b.lastForcedReload = now
		access, refresh, acct, rerr := refreshFn(ctx)
		if rerr != nil {
			return false, &reloadFailureError{code: "refresh_error"}
		}
		access = strings.TrimSpace(access)
		if access == "" {
			return false, &reloadFailureError{code: "empty_token"}
		}
		changed := b.applyReloadedCredentials(access, strings.TrimSpace(refresh), strings.TrimSpace(acct), fileFingerprint{})
		return changed, nil
	}
	return false, nil
}

func (b *SecretBinding) now() time.Time {
	if b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

func (b *SecretBinding) applyReloadedCredentials(access, refresh, accountID string, fp fileFingerprint) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fp.valid {
		b.lastFingerprint = fp
	}
	changed := false
	if access != "" && access != b.RealAccess {
		b.secretHistory = appendSecretBounded(b.secretHistory, b.RealAccess, 8)
		b.RealAccess = access
		b.secretHistory = appendSecretBounded(b.secretHistory, access, 8)
		changed = true
	}
	if refresh != "" && refresh != b.RealRefresh {
		b.secretHistory = appendSecretBounded(b.secretHistory, b.RealRefresh, 8)
		b.RealRefresh = refresh
		b.secretHistory = appendSecretBounded(b.secretHistory, refresh, 8)
		changed = true
	}
	if accountID != "" && accountID != b.RealAccountID {
		b.accountIDHistory = appendSecretBounded(b.accountIDHistory, b.RealAccountID, 4)
		b.RealAccountID = accountID
		b.accountIDHistory = appendSecretBounded(b.accountIDHistory, accountID, 4)
		changed = true
	}
	return changed
}

func (b *Broker) maybeReloadBinding(ctx context.Context, bind *SecretBinding, mode, host, reqPath string, force bool) bool {
	if bind == nil {
		return false
	}
	changed, err := bind.ReloadIfChanged(ctx, force)
	if err != nil {
		code := reloadReasonCode(err)
		b.recordAudit(AuditEvent{
			Mode:     mode,
			Action:   "credential_reload_failed",
			Provider: bind.Profile.Name,
			Harness:  bind.Profile.Name,
			Host:     host,
			Path:     reqPath,
			Decision: "keep_cached_secret",
			Error:    code,
		})
		b.warnNonSecret("credential reload failed for %s (%s); keeping last known good token in RAM", bind.Profile.Name, code)
		return false
	}
	if changed {
		b.recordAudit(AuditEvent{
			Mode:     mode,
			Action:   "credential_reloaded",
			Provider: bind.Profile.Name,
			Harness:  bind.Profile.Name,
			Host:     host,
			Path:     reqPath,
			Decision: "reload_applied",
		})
	}
	return changed
}

func (b *Broker) maybeReloadCapabilitySource(ctx context.Context, rule *CredentialRule, mode, host, reqPath string, force bool) bool {
	if rule == nil || rule.Source == nil {
		return false
	}
	reloader, ok := rule.Source.(ReloadableTokenSource)
	if !ok {
		return false
	}
	changed, err := reloader.Reload(ctx, force)
	if err != nil {
		code := reloadReasonCode(err)
		b.recordAudit(AuditEvent{
			Mode:     mode,
			Action:   "credential_reload_failed",
			Provider: rule.Provider,
			Host:     host,
			Path:     reqPath,
			Decision: "keep_cached_secret",
			Error:    code,
		})
		b.warnNonSecret("credential reload failed for %s (%s); keeping last known good token in RAM", rule.Provider, code)
		return false
	}
	if changed {
		b.recordAudit(AuditEvent{
			Mode:     mode,
			Action:   "credential_reloaded",
			Provider: rule.Provider,
			Host:     host,
			Path:     reqPath,
			Decision: "reload_applied",
		})
	}
	return changed
}

func (b *Broker) warnNonSecret(format string, args ...any) {
	if b.cfg.WarningSink == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, _ = fmt.Fprintf(b.cfg.WarningSink, "[curator-proxy] WARN: "+format+"\n", args...)
}

// bufferReplayableBody snapshots small known-length request bodies (<= 1 MiB)
// so an upstream 401 after credential hot-reload can safely retry once.
// Streaming/chunked (ContentLength < 0), WebSocket, gRPC, and large bodies are
// never buffered (replayable=false); on 401 they still hot-reload RAM immediately.
func bufferReplayableBody(r *http.Request) ([]byte, bool) {
	if isWebSocketRequest(r) || isGRPCRequest(r) {
		return nil, false
	}
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil, true
	}
	if r.ContentLength < 0 || r.ContentLength > maxRetryBodyBytes {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRetryBodyBytes+1))
	_ = r.Body.Close()
	if err != nil || len(raw) > maxRetryBodyBytes {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	return raw, true
}

// retryOn401RoundTripper intercepts a single upstream 401 on an injected
// request, triggers a forced credential reload, and retries at most once when
// the reloaded real token differs from what was sent and the body is replayable.
type retryOn401RoundTripper struct {
	base         http.RoundTripper
	replayable   bool
	bodyBuf      []byte
	wasInjected  func() bool
	reloadOn401  func(ctx context.Context) (shouldRetry bool)
	prepareRetry func(retryReq *http.Request) error
}

func (rt *retryOn401RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	if err != nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	if rt.wasInjected != nil && !rt.wasInjected() {
		return resp, nil
	}
	if rt.reloadOn401 == nil || !rt.reloadOn401(req.Context()) {
		return resp, nil
	}
	if !rt.replayable || rt.prepareRetry == nil {
		return resp, nil
	}
	retryReq := req.Clone(req.Context())
	if len(rt.bodyBuf) == 0 {
		retryReq.Body = http.NoBody
		retryReq.ContentLength = 0
	} else {
		retryReq.Body = io.NopCloser(bytes.NewReader(rt.bodyBuf))
		retryReq.ContentLength = int64(len(rt.bodyBuf))
		retryReq.Header.Del("Content-Length")
	}
	if err := rt.prepareRetry(retryReq); err != nil {
		return resp, nil
	}
	// Drain and close attempt 1's 401 response body so the transport can reuse connections.
	if resp.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}
	return rt.base.RoundTrip(retryReq)
}

// parseProfileCredentials extracts real credentials from raw file bytes for a
// given SeatProxyProfile without logging or mutating disk.
func parseProfileCredentials(p harnessregistry.SeatProxyProfile, raw []byte) (access, refresh, accountID string, err error) {
	switch p.MacroKind {
	case "token-env":
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", "", "", &reloadFailureError{code: "empty_token"}
		}
		return tok, "", "", nil

	case "jwt-auth-json":
		var doc struct {
			Tokens struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				AccountID    string `json:"account_id"`
			} `json:"tokens"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return "", "", "", &reloadFailureError{code: "parse_error"}
		}
		access = strings.TrimSpace(doc.Tokens.AccessToken)
		if access == "" {
			return "", "", "", &reloadFailureError{code: "empty_token"}
		}
		refresh = strings.TrimSpace(doc.Tokens.RefreshToken)
		accountID = strings.TrimSpace(doc.Tokens.AccountID)
		if accountID == "" {
			accountID = extractJWTAccountID(access, p)
		}
		return access, refresh, accountID, nil

	case "oauth-token-json":
		var doc struct {
			Token struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			} `json:"token"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return "", "", "", &reloadFailureError{code: "parse_error"}
		}
		access = strings.TrimSpace(doc.Token.AccessToken)
		if access == "" {
			return "", "", "", &reloadFailureError{code: "empty_token"}
		}
		return access, strings.TrimSpace(doc.Token.RefreshToken), "", nil

	default:
		return "", "", "", &reloadFailureError{code: "unsupported_profile"}
	}
}
