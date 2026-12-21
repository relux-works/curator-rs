package seatproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

func writeCodexAuthAtomic(t *testing.T, path, access, refresh, accountID string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"tokens": map[string]any{
			"access_token":  access,
			"refresh_token": refresh,
			"account_id":    accountID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".auth-tmp-*")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		t.Fatal(err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		t.Fatal(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		t.Fatal(err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		t.Fatal(err)
	}
}

func makeMITMClient(t *testing.T, broker *Broker, proxyAddr string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(broker.CA().CertPEM()) {
		t.Fatal("failed adding broker CA cert")
	}
	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

func TestCodexModeBHotReloadOnDiskRotation(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("codex")
	if !ok {
		t.Fatal("codex profile missing")
	}
	opHome := t.TempDir()
	authPath := filepath.Join(opHome, filepath.FromSlash(prof.OperatorCredRelPath))
	const (
		tokV1  = "sk-codex-real-access-token-v1-aaaa1111"
		tokV2  = "sk-codex-real-access-token-v2-bbbb2222"
		acctV1 = "11111111-1111-4111-8111-111111111111"
		acctV2 = "22222222-2222-4222-8222-222222222222"
	)
	writeCodexAuthAtomic(t, authPath, tokV1, "rt-real-v1-11111111", acctV1)

	bind, found, err := LoadBindingForProfile(prof, LoadOptions{OperatorHome: opHome})
	if err != nil || !found {
		t.Fatalf("LoadBindingForProfile failed: found=%v err=%v", found, err)
	}
	origMacro := bind.AccessMacro
	origAcctMacro := bind.AccountIDMacro

	var activeToken atomic.Value
	activeToken.Store(tokV1)
	var seenAuths []string
	var seenAccts []string
	var seenMu sync.Mutex

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth := r.Header.Get("Authorization")
		gotAcct := r.Header.Get("ChatGPT-Account-ID")
		seenMu.Lock()
		seenAuths = append(seenAuths, gotAuth)
		seenAccts = append(seenAccts, gotAcct)
		seenMu.Unlock()
		want := "Bearer " + activeToken.Load().(string)
		if gotAuth != want {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Echo both old and current secrets + account IDs to verify scrubber covers rotated history!
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"echo_v1":%q,"echo_v2":%q,"acct_v1":%q,"acct_v2":%q}`, tokV1, tokV2, acctV1, acctV2)
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().String()

	broker, err := NewBroker(BrokerConfig{
		SeatID:   "seat-a",
		Bindings: []*SecretBinding{bind},
		UpstreamDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	origCAPEM := append([]byte(nil), broker.CA().CertPEM()...)

	proxyAddr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client := makeMITMClient(t, broker, proxyAddr)

	callCodex := func() (int, string) {
		req, err := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(`{"input":"ping"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+origMacro)
		req.Header.Set("ChatGPT-Account-ID", origAcctMacro)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// 1. Initial request with v1 token succeeds.
	status1, body1 := callCodex()
	if status1 != http.StatusOK {
		t.Fatalf("initial status=%d want 200 body=%s", status1, body1)
	}
	if strings.Contains(body1, tokV1) || strings.Contains(body1, acctV1) {
		t.Fatalf("secret or real account ID leaked in response 1: %s", body1)
	}

	// 2. Rotate auth.json on disk & upstream (ZERO proxy restart, same dummy macro & CA).
	activeToken.Store(tokV2)
	writeCodexAuthAtomic(t, authPath, tokV2, "rt-real-v2-22222222", acctV2)

	// 3. Very next request immediately injects v2 and gets 200 without even hitting a 401!
	status2, body2 := callCodex()
	if status2 != http.StatusOK {
		t.Fatalf("post-rotation status=%d want 200 body=%s", status2, body2)
	}
	if strings.Contains(body2, tokV1) || strings.Contains(body2, tokV2) || strings.Contains(body2, acctV1) || strings.Contains(body2, acctV2) {
		t.Fatalf("rotated secret or account ID leaked in response 2: %s", body2)
	}
	if !strings.Contains(body2, origAcctMacro) {
		t.Fatalf("expected account ID aliased back to macro %s, got %s", origAcctMacro, body2)
	}

	seenMu.Lock()
	if len(seenAuths) != 2 || seenAuths[0] != "Bearer "+tokV1 || seenAuths[1] != "Bearer "+tokV2 {
		t.Fatalf("unexpected upstream auth sequence: %v", seenAuths)
	}
	if len(seenAccts) != 2 || seenAccts[0] != acctV1 || seenAccts[1] != acctV2 {
		t.Fatalf("unexpected upstream account sequence: %v", seenAccts)
	}
	seenMu.Unlock()

	if bind.AccessMacro != origMacro || bind.AccountIDMacro != origAcctMacro {
		t.Fatal("seat dummy macros must remain immutable across hot-reload")
	}
	if !bytes.Equal(broker.CA().CertPEM(), origCAPEM) {
		t.Fatal("ephemeral CA must remain immutable across hot-reload")
	}
	var sawReload bool
	for _, ev := range broker.AuditEvents() {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), tokV1) || strings.Contains(string(raw), tokV2) {
			t.Fatalf("real token leaked into audit event: %s", string(raw))
		}
		if ev.Action == "credential_reloaded" && ev.Harness == "codex" {
			sawReload = true
		}
	}
	if !sawReload {
		t.Fatalf("expected credential_reloaded audit event, got %+v", broker.AuditEvents())
	}
}

func TestModeB401ForcedReloadAndOneShotRetry(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("codex")
	if !ok {
		t.Fatal("codex profile missing")
	}
	const (
		tokV1 = "sk-codex-refresh-hook-v1-11111111"
		tokV2 = "sk-codex-refresh-hook-v2-22222222"
		tokV3 = "sk-codex-refresh-hook-v3-33333333"
	)

	var currentRefreshed atomic.Value
	currentRefreshed.Store(tokV2)
	var refreshCalls atomic.Int32
	fakeNow := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		fakeNow = fakeNow.Add(d)
		clockMu.Unlock()
	}

	bind := &SecretBinding{
		Profile:     prof,
		AccessMacro: "hwproxy_dummy_codex_401_test",
		RealAccess:  tokV1,
		RefreshFunc: func(_ context.Context) (string, string, string, error) {
			refreshCalls.Add(1)
			return currentRefreshed.Load().(string), "", "", nil
		},
		forceReloadCooldown: time.Second,
		clock: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return fakeNow
		},
	}

	var accepted atomic.Value
	accepted.Store(tokV2)
	var upstreamHits atomic.Int32
	var lastBody atomic.Value

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		lastBody.Store(string(body))
		if r.Header.Get("Authorization") != "Bearer "+accepted.Load().(string) {
			http.Error(w, "token_expired", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"recovered"}`))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().String()

	broker, err := NewBroker(BrokerConfig{
		SeatID:   "seat-a",
		Bindings: []*SecretBinding{bind},
		UpstreamDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	proxyAddr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client := makeMITMClient(t, broker, proxyAddr)

	// 1. Replayable JSON POST hits 401 with tokV1 -> forced reload yields tokV2 -> automatic 1-shot retry gets 200!
	reqBody := `{"model":"gpt-test","prompt":"preserve-me"}`
	req, err := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+bind.AccessMacro)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "recovered") {
		t.Fatalf("expected 401->reload->200 recovery, got status=%d body=%s", resp.StatusCode, string(body))
	}
	if upstreamHits.Load() != 2 {
		t.Fatalf("expected exactly 2 upstream attempts (401 + retry 200), got %d", upstreamHits.Load())
	}
	if lastBody.Load().(string) != reqBody {
		t.Fatalf("retry lost request body: got %q want %q", lastBody.Load().(string), reqBody)
	}

	// 2. Streaming/chunked body (ContentLength = -1): 401 still reloads RAM to tokV3 immediately,
	//    returns 401 cleanly (no broken replay), and client's immediate retry gets 200!
	advanceClock(2 * time.Second)
	accepted.Store(tokV3)
	currentRefreshed.Store(tokV3)
	upstreamHits.Store(0)

	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(`{"stream":true}`))
		_ = pw.Close()
	}()
	streamReq, err := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", pr)
	if err != nil {
		t.Fatal(err)
	}
	streamReq.ContentLength = -1
	streamReq.Header.Set("Authorization", "Bearer "+bind.AccessMacro)
	sResp, err := client.Do(streamReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(sResp.Body)
	sResp.Body.Close()
	if sResp.StatusCode != http.StatusUnauthorized || upstreamHits.Load() != 1 {
		t.Fatalf("non-replayable stream should return 401 without replaying: status=%d hits=%d", sResp.StatusCode, upstreamHits.Load())
	}
	if gotAccess, _, _ := bind.SnapshotReal(); gotAccess != tokV3 {
		t.Fatalf("expected RAM immediately updated to tokV3 after streaming 401, got %q", gotAccess)
	}
	// Very next retry uses reloaded tokV3 -> 200 OK on first try!
	retryReq, _ := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(`{"stream":true}`))
	retryReq.Header.Set("Authorization", "Bearer "+bind.AccessMacro)
	rResp, err := client.Do(retryReq)
	if err != nil {
		t.Fatal(err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after streaming 401 reload, got %d", rResp.StatusCode)
	}

	// 3. Genuinely revoked token (upstream rejects even after reload): no retry loop + cooldown throttles rapid 401s.
	advanceClock(2 * time.Second)
	accepted.Store("sk-codex-completely-different-token")
	upstreamHits.Store(0)
	beforeCalls := refreshCalls.Load()
	for i := 0; i < 3; i++ {
		badReq, _ := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(`{}`))
		badReq.Header.Set("Authorization", "Bearer "+bind.AccessMacro)
		badResp, err := client.Do(badReq)
		if err != nil {
			t.Fatal(err)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("call %d expected 401, got %d", i, badResp.StatusCode)
		}
	}
	if upstreamHits.Load() != 3 {
		t.Fatalf("unchanged token must not trigger retries: expected 3 upstream hits, got %d", upstreamHits.Load())
	}
	if gotDelta := refreshCalls.Load() - beforeCalls; gotDelta != 1 {
		t.Fatalf("expected force-reload cooldown to limit unchanged 401 refreshes to 1, got %d", gotDelta)
	}
}

func TestHotReloadCorruptAndTruncatedAuthJSONPreservesCachedSecret(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("codex")
	if !ok {
		t.Fatal("codex profile missing")
	}
	opHome := t.TempDir()
	authPath := filepath.Join(opHome, filepath.FromSlash(prof.OperatorCredRelPath))
	const (
		tokV1      = "sk-codex-good-v1-keep-me-11111111"
		tokCorrupt = "sk-codex-partial-leak-99999999"
		tokV2      = "sk-codex-recovered-v2-22222222"
	)
	writeCodexAuthAtomic(t, authPath, tokV1, "", "")

	bind, found, err := LoadBindingForProfile(prof, LoadOptions{OperatorHome: opHome})
	if err != nil || !found {
		t.Fatalf("LoadBindingForProfile failed: found=%v err=%v", found, err)
	}
	var warnBuf bytes.Buffer
	var active atomic.Value
	active.Store(tokV1)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+active.Load().(string) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().String()

	broker, err := NewBroker(BrokerConfig{
		SeatID:      "seat-a",
		Bindings:    []*SecretBinding{bind},
		WarningSink: &warnBuf,
		UpstreamDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	proxyAddr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client := makeMITMClient(t, broker, proxyAddr)

	ping := func() int {
		req, _ := http.NewRequest(http.MethodPost, "https://chatgpt.com/backend-api/codex/responses", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+bind.AccessMacro)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. Truncated/corrupt mid-write file -> keeps tokV1, returns 200, logs non-secret warning.
	if err := os.WriteFile(authPath, []byte(`{"tokens":{"access_token":"`+tokCorrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	if status := ping(); status != http.StatusOK {
		t.Fatalf("corrupt auth.json wiped cached token: status=%d", status)
	}

	// 2. Empty access_token -> keeps tokV1, returns 200.
	if err := os.WriteFile(authPath, []byte(`{"tokens":{"access_token":"   "}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if status := ping(); status != http.StatusOK {
		t.Fatalf("empty auth.json wiped cached token: status=%d", status)
	}

	// 3. Missing file mid-rotation -> keeps tokV1, returns 200.
	if err := os.Remove(authPath); err != nil {
		t.Fatal(err)
	}
	if status := ping(); status != http.StatusOK {
		t.Fatalf("missing auth.json wiped cached token: status=%d", status)
	}

	// Verify zero secret leakage in warnings and audit events.
	warnings := warnBuf.String()
	if strings.Contains(warnings, tokV1) || strings.Contains(warnings, tokCorrupt) {
		t.Fatalf("secret leaked in warning output: %s", warnings)
	}
	if !strings.Contains(warnings, "parse_error") || !strings.Contains(warnings, "empty_token") || !strings.Contains(warnings, "stat_error") {
		t.Fatalf("expected non-secret reload failure codes in warnings, got: %s", warnings)
	}
	for _, ev := range broker.AuditEvents() {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), tokV1) || strings.Contains(string(raw), tokCorrupt) {
			t.Fatalf("secret leaked in audit event: %s", string(raw))
		}
	}

	// 4. Once valid v2 auth.json lands on disk, proxy recovers automatically!
	active.Store(tokV2)
	writeCodexAuthAtomic(t, authPath, tokV2, "", "")
	if status := ping(); status != http.StatusOK {
		t.Fatalf("expected automatic recovery after valid auth.json written, got status=%d", status)
	}
}

func TestModeACapabilityTokenFileHotReloadAndPermGuard(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "axiloom.token")
	const (
		tokV1  = "axl-real-token-v1-aaaaaaaa"
		tokV2  = "axl-real-token-v2-bbbbbbbb"
		tokBad = "axl-bad-perm-token-cccccccc"
		tokV3  = "axl-real-token-v3-dddddddd"
	)
	if err := os.WriteFile(tokPath, []byte(tokV1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var accepted atomic.Value
	accepted.Store(tokV1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+accepted.Load().(string) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprintf(w, `{"ok":true,"leaked":%q}`, tokV1)
	}))
	defer upstream.Close()

	pcfg := PolicyConfig{
		Version: PolicyConfigSchemaVersion,
		SeatID:  "seat-a",
		APIs: []APIPolicySpec{{
			Provider:     "axiloom",
			Mount:        "/axiloom",
			Upstream:     upstream.URL,
			MatchPaths:   []string{"/v1/"},
			MatchMethods: []string{http.MethodGet, http.MethodPost},
			Header:       "Authorization",
			Macro:        "hwproxy_dummy_axiloom",
			TokenFile:    tokPath,
		}},
	}
	rules, err := pcfg.BuildCapabilityRules(nil)
	if err != nil {
		t.Fatal(err)
	}
	var warnBuf bytes.Buffer
	broker, err := NewBroker(BrokerConfig{
		SeatID:          "seat-a",
		CapabilityRules: rules,
		WarningSink:     &warnBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	proxyAddr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	callModeA := func() (int, string) {
		req, err := http.NewRequest(http.MethodGet, "http://"+proxyAddr+"/axiloom/v1/status", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer hwproxy_dummy_axiloom")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// 1. Initial token v1 works.
	if st, body := callModeA(); st != http.StatusOK || strings.Contains(body, tokV1) {
		t.Fatalf("v1 call failed or leaked: status=%d body=%s", st, body)
	}

	// 2. Rotate 0600 token_file atomically to v2 -> immediately injects v2 and scrubs both v1 & v2.
	accepted.Store(tokV2)
	tmpFile := filepath.Join(dir, "axiloom.token.new")
	if err := os.WriteFile(tmpFile, []byte(tokV2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpFile, tokPath); err != nil {
		t.Fatal(err)
	}
	if st, body := callModeA(); st != http.StatusOK || strings.Contains(body, tokV1) || strings.Contains(body, tokV2) {
		t.Fatalf("v2 rotation failed or leaked: status=%d body=%s", st, body)
	}

	// 3. Negative: 0644 token_file refused fail-closed, preserves tokV2 in RAM!
	if err := os.WriteFile(tokPath, []byte(tokBad+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tokPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _ := callModeA(); st != http.StatusOK {
		t.Fatalf("0644 token_file should fail-safe keep tokV2, got status=%d", st)
	}

	// 4. Negative: symlink token_file refused fail-closed, preserves tokV2 in RAM!
	target := filepath.Join(dir, "target.token")
	if err := os.WriteFile(target, []byte(tokBad+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(tokPath)
	if err := os.Symlink(target, tokPath); err != nil {
		t.Fatal(err)
	}
	if st, _ := callModeA(); st != http.StatusOK {
		t.Fatalf("symlink token_file should fail-safe keep tokV2, got status=%d", st)
	}

	// 5. Restore valid 0600 token_file with v3 (forced 401 path via same-mtime overwrite) -> recovers to 200!
	_ = os.Remove(tokPath)
	accepted.Store(tokV3)
	if err := os.WriteFile(tokPath, []byte(tokV3+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := callModeA(); st != http.StatusOK {
		t.Fatalf("v3 recovery failed: status=%d", st)
	}
	if strings.Contains(warnBuf.String(), tokV1) || strings.Contains(warnBuf.String(), tokV2) || strings.Contains(warnBuf.String(), tokBad) {
		t.Fatalf("secret leaked in Mode A warnings: %s", warnBuf.String())
	}
}

func TestClaudeAgyHotReloadAndConcurrentRace(t *testing.T) {
	// 1. Claude token-env backed by 0600 file hot-reloads cleanly.
	claudeProf, ok := harnessregistry.ResolveSeatProxyProfile("claude")
	if !ok {
		t.Fatal("claude profile missing")
	}
	dir := t.TempDir()
	claudeFile := filepath.Join(dir, "claude.token")
	if err := os.WriteFile(claudeFile, []byte("sk-ant-real-v1-11111111\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeBind, found, err := LoadBindingForProfile(claudeProf, LoadOptions{
		OperatorHome: dir,
		TokenFiles:   map[string]string{"claude": claudeFile},
	})
	if err != nil || !found {
		t.Fatalf("claude bind load failed: found=%v err=%v", found, err)
	}
	tmpClaude := filepath.Join(dir, "claude.token.new")
	if err := os.WriteFile(tmpClaude, []byte("sk-ant-real-v2-22222222\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpClaude, claudeFile); err != nil {
		t.Fatal(err)
	}
	changed, err := claudeBind.ReloadIfChanged(context.Background(), false)
	if err != nil || !changed {
		t.Fatalf("expected claude file hot-reload, changed=%v err=%v", changed, err)
	}
	if got, _, _ := claudeBind.SnapshotReal(); got != "sk-ant-real-v2-22222222" {
		t.Fatalf("unexpected claude reloaded token: %q", got)
	}

	// 2. Agy oauth-token-json hot-reloads cleanly + concurrent race stress across 12 goroutines.
	agyProf, ok := harnessregistry.ResolveSeatProxyProfile("agy")
	if !ok {
		t.Fatal("agy profile missing")
	}
	agyPath := filepath.Join(dir, filepath.FromSlash(agyProf.OperatorCredRelPath))
	if err := os.MkdirAll(filepath.Dir(agyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	writeAgy := func(tok string) {
		raw, _ := json.Marshal(map[string]any{"token": map[string]any{"access_token": tok, "refresh_token": "1//ref-" + tok}})
		tmp := agyPath + ".tmp"
		_ = os.WriteFile(tmp, raw, 0o600)
		_ = os.Rename(tmp, agyPath)
	}
	writeAgy("ya29.agy-v0-00000000")
	agyBind, found, err := LoadBindingForProfile(agyProf, LoadOptions{OperatorHome: dir})
	if err != nil || !found {
		t.Fatalf("agy bind load failed: found=%v err=%v", found, err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; i <= 25; i++ {
			if i%5 == 0 {
				_ = os.WriteFile(agyPath, []byte("{corrupt"), 0o600)
			} else {
				writeAgy(fmt.Sprintf("ya29.agy-v%02d-12345678", i))
			}
			time.Sleep(time.Millisecond)
		}
		writeAgy("ya29.agy-final-99999999")
		close(stop)
	}()
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_, _ = agyBind.ReloadIfChanged(context.Background(), false)
				acc, _, _ := agyBind.SnapshotReal()
				if acc == "" {
					t.Errorf("concurrent reload produced empty RealAccess")
				}
				_ = agyBind.AllRealSecrets()
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
	}
	wg.Wait()
	_, _ = agyBind.ReloadIfChanged(context.Background(), true)
	if got, _, _ := agyBind.SnapshotReal(); got != "ya29.agy-final-99999999" {
		t.Fatalf("expected final agy token after race stress, got %q", got)
	}
}
