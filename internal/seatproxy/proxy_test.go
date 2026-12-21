package seatproxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

func TestReadinessPolicyBytesAndDigests(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	valid := fmt.Sprintf(`{"seat_id":"s%d"}`, os.Getpid())
	if _, err := LoadPolicyConfigBytes([]byte(valid + "\n")); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"{}", "null", valid + "{}", valid + "null", valid + "!", strings.Replace(valid, "}", `,"unknown":true}`, 1)} {
		if _, err := LoadPolicyConfigBytes([]byte(raw)); err == nil {
			t.Errorf("byte loader accepted %q", raw)
		}
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPolicyConfig(path); err == nil {
			t.Errorf("file loader accepted %q", raw)
		}
	}

	ports := []int{8443, 443, 8443}
	names := []string{"b", "a", "b"}
	got := ComputeEffectiveConfigSHA256("", "127.0.0.1:8080", true, ports, names, names, "")
	want := BytesSHA256([]byte(`{"block_unknown":true,"listen_addr":"127.0.0.1:8080","loaded_harnesses":["a","b"],"passthrough_ports":[443,8443],"policy_sha256":"","requested_harnesses":["a","b"],"seat_id":""}`))
	if got != want || !slices.Equal(ports, []int{8443, 443, 8443}) || !slices.Equal(names, []string{"b", "a", "b"}) {
		t.Fatal("config hash must canonicalize sets without mutating inputs")
	}
	profiles := map[string]map[string]string{"b": {"Z": "2", "A": "1"}, "a": nil}
	env := ComputeEnvDigest(profiles, map[string]string{"X": "3"})
	if env != BytesSHA256([]byte(`{"capability_env":{"X":"3"},"profiles":{"b":{"A":"1","Z":"2"}}}`)) {
		t.Fatal("unexpected generated environment digest")
	}
	files := map[string]string{"z": "2", "a": "1"}
	if ComputeArtifactsSHA256(files, env) != BytesSHA256([]byte(fmt.Sprintf(`{"artifacts":{"a":"1","z":"2"},"env_digest":%q}`, env))) {
		t.Fatal("unexpected artifact digest")
	}
	if ComputeArtifactsSHA256(nil, env) != ComputeArtifactsSHA256(map[string]string{}, env) ||
		ComputeEnvDigest(nil, nil) != ComputeEnvDigest(map[string]map[string]string{}, map[string]string{}) {
		t.Fatal("omitting empty receipt fields changed a digest")
	}
}

func TestPublishedArtifactLimit(t *testing.T) {
	var bindings []*SecretBinding
	for i := range 32 {
		bindings = append(bindings, &SecretBinding{Profile: harnessregistry.SeatProxyProfile{
			Name: fmt.Sprintf("profile-%d", i), MacroKind: "jwt-auth-json", SeatCredRelPath: "dummy.json",
		}})
	}
	for _, count := range []int{31, 32} {
		broker, err := NewBroker(BrokerConfig{Bindings: bindings[:count]})
		if err != nil {
			t.Fatal(err)
		}
		_, files, err := broker.PublishSeatArtifacts(t.TempDir(), "", defaultSeatArtifactPerms())
		_ = broker.Close()
		// The bundle consumes one entry in addition to each profile's dummy.
		if count == 31 && (err != nil || len(files) != 32) {
			t.Fatalf("32 artifacts: got %d, %v", len(files), err)
		}
		if count == 32 && (err == nil || !strings.Contains(err.Error(), "exceeds 32") || files != nil) {
			t.Fatalf("expected refusal without partial receipt, got %d entries and %v", len(files), err)
		}
	}
}

func TestHealthIdentitySnapshot(t *testing.T) {
	var b Broker
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	check := func(set bool) {
		t.Helper()
		w := httptest.NewRecorder()
		b.ServeHTTP(w, req)
		resp := w.Result()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || w.Body.String() != "ok\n" {
			t.Fatalf("health response changed: %d %q", resp.StatusCode, w.Body.String())
		}
		id := resp.Header.Get(HealthHeaderInstance)
		if !set {
			if id != "" || resp.Header.Get(HealthHeaderConfigSHA256) != "" || resp.Header.Get(HealthHeaderArtifactsSHA256) != "" {
				t.Fatal("uninitialized broker sent identity headers")
			}
			return
		}
		if id == "" || resp.Header.Get(HealthHeaderConfigSHA256) != "config-"+id || resp.Header.Get(HealthHeaderArtifactsSHA256) != "files-"+id {
			t.Fatal("mixed health identity generations")
		}
	}
	check(false)
	b.SetHealthIdentity("0", "config-0", "files-0")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := range 1000 {
			id := fmt.Sprint(n)
			b.SetHealthIdentity(id, "config-"+id, "files-"+id)
		}
	}()
	for range 100 {
		check(true)
	}
	<-done
	check(true)
}

func TestRunSelfTestAllPass(t *testing.T) {
	rep := RunSelfTest()
	for _, c := range rep.Checks {
		t.Logf("[%v] %s: %s", c.Passed, c.Name, c.Detail)
	}
	if !rep.Passed {
		t.Fatalf("RunSelfTest failed: %+v", rep)
	}
	if len(rep.Checks) < 7 {
		t.Fatalf("expected >= 7 checks, got %d", len(rep.Checks))
	}
}

func TestSecretScrubReaderChunkBoundaryAndZeroLatency(t *testing.T) {
	const secret = "sk-ant-REAL_TOP_SECRET_TOKEN_0123456789"
	input := "data: event-1\n\ndata: leak=" + secret + "-tail\n\ndata: event-2\n\n"

	// Force 1-byte reads to exercise every possible chunk boundary split.
	oneByteReader := &chunkedReader{data: []byte(input), chunkSize: 1}
	scrubbed := newSecretScrubReader(io.NopCloser(oneByteReader), []string{secret})
	out, err := io.ReadAll(scrubbed)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("secret leaked across 1-byte chunk boundary: %q", string(out))
	}
	if !strings.Contains(string(out), redactedMarker) {
		t.Fatalf("expected redaction marker in output: %q", string(out))
	}
	if !strings.Contains(string(out), "data: event-1\n\n") || !strings.Contains(string(out), "data: event-2\n\n") {
		t.Fatalf("non-secret SSE chunks corrupted: %q", string(out))
	}

	// Verify streaming zero-latency emission: an SSE frame not ending with a
	// secret prefix MUST be emitted immediately without waiting for EOF.
	pr, pw := io.Pipe()
	sr := newSecretScrubReader(pr, []string{secret})
	sseFrame := "data: {\"delta\":\"hello\"}\n\n"
	go func() {
		_, _ = pw.Write([]byte(sseFrame))
	}()
	buf := make([]byte, 256)
	readDone := make(chan string, 1)
	go func() {
		n, _ := sr.Read(buf)
		readDone <- string(buf[:n])
	}()
	select {
	case got := <-readDone:
		if got != sseFrame {
			t.Fatalf("expected immediate SSE frame %q, got %q", sseFrame, got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("secretScrubReader stalled streaming SSE frame waiting for EOF")
	}
	_ = pw.Close()
}

type chunkedReader struct {
	data      []byte
	chunkSize int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := min(c.chunkSize, len(c.data), len(p))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func TestPathPrefixAllowlistBlocksUnallowedPathAndTraversal(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("agy")
	if !ok {
		t.Fatal("agy profile missing")
	}
	const (
		realTok  = "ya29.REAL_GOOGLE_SECRET_VALUE_99999999"
		macroTok = "ya29.HWPROXY_DUMMY_MACRO_11111111"
	)
	bind := &SecretBinding{
		Profile:     prof,
		AccessMacro: macroTok,
		RealAccess:  realTok,
	}

	var gotPaths []string
	var gotAuths []string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		gotAuths = append(gotAuths, r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	upAddr := strings.TrimPrefix(up.URL, "https://")
	broker, err := NewBroker(BrokerConfig{
		Bindings:     []*SecretBinding{bind},
		LookupIPAddr: selfTestLookupIPAddr,
		UpstreamDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, upAddr)
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	defer broker.Close()
	addr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartTCP: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(broker.CA().CertPEM())
	pURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// 1. Allowed path prefix on www.googleapis.com (/oauth2/v2/userinfo) -> injected.
	req1, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/oauth2/v2/userinfo", nil)
	req1.Header.Set("Authorization", "Bearer "+macroTok)
	r1, err := client.Do(req1)
	if err != nil {
		t.Fatalf("allowed path req: %v", err)
	}
	_ = r1.Body.Close()

	// 2. Disallowed path on www.googleapis.com (/drive/v3/files) -> NOT injected!
	req2, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/drive/v3/files", nil)
	req2.Header.Set("Authorization", "Bearer "+macroTok)
	r2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("disallowed path req: %v", err)
	}
	_ = r2.Body.Close()

	// 3. Traversal attempt (/oauth2/../drive/v3/files) -> NOT injected!
	req3, _ := http.NewRequest(http.MethodGet, "https://www.googleapis.com/oauth2/../drive/v3/files", nil)
	req3.Header.Set("Authorization", "Bearer "+macroTok)
	r3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("traversal path req: %v", err)
	}
	_ = r3.Body.Close()

	if len(gotAuths) != 3 {
		t.Fatalf("expected 3 upstream requests, got %d", len(gotAuths))
	}
	if gotAuths[0] != "Bearer "+realTok {
		t.Fatalf("expected real token on /oauth2/, got %q", gotAuths[0])
	}
	if gotAuths[1] != "Bearer "+macroTok {
		t.Fatalf("leaked real token on disallowed path /drive/v3/files: %q", gotAuths[1])
	}
	if gotAuths[2] != "Bearer "+macroTok {
		t.Fatalf("leaked real token on traversal path: %q", gotAuths[2])
	}
}

func TestTokenFilePermissionAndSymlinkRefusal(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("claude")
	if !ok {
		t.Fatal("claude profile missing")
	}
	dir := t.TempDir()

	// 0644 token file MUST be refused.
	badPerm := filepath.Join(dir, "bad-perm.tok")
	if err := os.WriteFile(badPerm, []byte("sk-ant-real-token-123456789\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingForProfile(prof, LoadOptions{
		TokenFiles: map[string]string{prof.Name: badPerm},
		LookupEnv:  func(string) string { return "" },
	}); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("expected 0600 refusal, got %v", err)
	}

	// Symlink token file MUST be refused.
	goodPerm := filepath.Join(dir, "good.tok")
	if err := os.WriteFile(goodPerm, []byte("sk-ant-real-token-123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symPath := filepath.Join(dir, "sym.tok")
	if err := os.Symlink(goodPerm, symPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadBindingForProfile(prof, LoadOptions{
		TokenFiles: map[string]string{prof.Name: symPath},
		LookupEnv:  func(string) string { return "" },
	}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink refusal, got %v", err)
	}

	// Valid 0600 file succeeds and produces worthless macro != real secret.
	bind, found, err := LoadBindingForProfile(prof, LoadOptions{
		TokenFiles: map[string]string{prof.Name: goodPerm},
		LookupEnv:  func(string) string { return "" },
	})
	if err != nil || !found {
		t.Fatalf("expected valid binding, got found=%v err=%v", found, err)
	}
	if bind.AccessMacro == bind.RealAccess || !strings.HasPrefix(bind.AccessMacro, prof.MacroPrefix) {
		t.Fatalf("invalid macro generated: %q", bind.AccessMacro)
	}
}

func TestMaterializeSeatMacroFilesZeroRealSecretsOnDisk(t *testing.T) {
	opHome := t.TempDir()
	seatDir := t.TempDir()

	const (
		realCodexAccess  = "eyJhbGciOiJSUzI1NiJ9.REAL_CODEX_ACCESS_SECRET_999.sig"
		realCodexRefresh = "rt_REAL_CODEX_REFRESH_888"
		realCodexAcct    = "acct_REAL_SECRET_777"
		realAgyAccess    = "ya29.REAL_AGY_ACCESS_SECRET_666"
		realAgyRefresh   = "1//REAL_AGY_REFRESH_555"
		realClaudeTok    = "sk-ant-oat01-REAL_CLAUDE_SECRET_444"
	)

	// Populate fake operator home files (no real credentials).
	if err := os.MkdirAll(filepath.Join(opHome, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	codexRaw := fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":%q,"account_id":%q}}`,
		realCodexAccess, realCodexRefresh, realCodexAcct)
	if err := os.WriteFile(filepath.Join(opHome, ".codex", "auth.json"), []byte(codexRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(opHome, ".gemini", "antigravity-cli"), 0o700); err != nil {
		t.Fatal(err)
	}
	agyRaw := fmt.Sprintf(`{"token":{"access_token":%q,"refresh_token":%q}}`, realAgyAccess, realAgyRefresh)
	if err := os.WriteFile(filepath.Join(opHome, ".gemini", "antigravity-cli", "antigravity-oauth-token"), []byte(agyRaw), 0o600); err != nil {
		t.Fatal(err)
	}

	allReal := []string{realCodexAccess, realCodexRefresh, realCodexAcct, realAgyAccess, realAgyRefresh, realClaudeTok}

	for _, prof := range harnessregistry.DefaultSeatProxyProfiles() {
		bind, found, err := LoadBindingForProfile(prof, LoadOptions{
			OperatorHome: opHome,
			LookupEnv: func(k string) string {
				if k == "CLAUDE_CODE_OAUTH_TOKEN" {
					return realClaudeTok
				}
				return ""
			},
		})
		if err != nil || !found {
			t.Fatalf("load %s: found=%v err=%v", prof.Name, found, err)
		}
		envMap, err := MaterializeSeatMacroFiles(seatDir, opHome, bind)
		if err != nil {
			t.Fatalf("materialize %s: %v", prof.Name, err)
		}
		for k, v := range envMap {
			for _, realSec := range allReal {
				if strings.Contains(v, realSec) {
					t.Fatalf("env %s leaked real secret for %s", k, prof.Name)
				}
			}
		}
		if prof.Name == "codex" {
			parts := strings.Split(bind.AccessMacro, ".")
			if len(parts) != 3 {
				t.Fatalf("expected 3-segment dummy JWT, got %q", bind.AccessMacro)
			}
			payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatalf("decode dummy JWT payload: %v", err)
			}
			var claims map[string]any
			if err := json.Unmarshal(payBytes, &claims); err != nil {
				t.Fatalf("parse dummy JWT claims: %v", err)
			}
			exp, _ := claims["exp"].(float64)
			if exp < 4000000000 {
				t.Fatalf("expected far-future exp, got %v", exp)
			}
		}
	}

	// Walk entire seatDir and guarantee ZERO bytes of any real secret exist on disk.
	err := filepath.Walk(seatDir, func(p string, info os.FileInfo, werr error) error {
		if werr != nil || info.IsDir() {
			return werr
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		for _, sec := range allReal {
			if bytes.Contains(raw, []byte(sec)) {
				t.Fatalf("seat file %s leaked real secret %q", p, sec)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUnixSocketPeerUIDEnforcement(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "hwproxy-sock-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)

	myUID := uint32(os.Getuid())
	// 1. Matching UID succeeds.
	sockOK := filepath.Join(sockDir, "ok.sock")
	bOK, err := NewBroker(BrokerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer bOK.Close()
	if err := bOK.StartUnix(sockOK, myUID, 0o600); err != nil {
		t.Fatalf("StartUnix ok: %v", err)
	}
	unixClient := func(sp string) *http.Client {
		return &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sp)
				},
			},
		}
	}
	resp, err := unixClient(sockOK).Get("http://unix/healthz")
	if err != nil {
		t.Fatalf("matching UID healthz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// 2. Mismatched AllowedUID MUST fail closed and record peer_uid_denied.
	sockDeny := filepath.Join(sockDir, "deny.sock")
	bDeny, err := NewBroker(BrokerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer bDeny.Close()
	if err := bDeny.StartUnix(sockDeny, myUID+99999, 0o600); err != nil {
		t.Fatalf("StartUnix deny: %v", err)
	}
	if _, err := unixClient(sockDeny).Get("http://unix/healthz"); err == nil {
		t.Fatal("expected mismatched peer UID connection to fail closed")
	}
	denied := false
	for _, ev := range bDeny.AuditEvents() {
		if ev.Action == "peer_uid_denied" {
			denied = true
		}
	}
	if !denied {
		t.Fatalf("expected peer_uid_denied audit event, got %+v", bDeny.AuditEvents())
	}
}

func TestModeBWebSocketUpgradeAndInject(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("codex")
	if !ok {
		t.Fatal("codex profile missing")
	}
	const (
		realAccess = "eyJhbGciOiJSUzI1NiJ9.REAL_WS_JWT_SECRET_123456.sig"
		realAcct   = "11111111-2222-4333-8444-555555555555"
		macroAcct  = "00000000-0000-4000-8000-abcdef012345"
	)
	macroJWT, err := MintDummyJWT(prof, macroAcct)
	if err != nil {
		t.Fatal(err)
	}
	bind := &SecretBinding{
		Profile:        prof,
		AccessMacro:    macroJWT,
		AccountIDMacro: macroAcct,
		RealAccess:     realAccess,
		RealAccountID:  realAcct,
	}

	var gotAuth, gotAcct string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotAcct = r.Header.Get("Chatgpt-Account-Id")
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "expected websocket upgrade", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, bufrw, herr := hj.Hijack()
		if herr != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte(
			"HTTP/1.1 101 Switching Protocols\r\n" +
				"Connection: Upgrade\r\n" +
				"Upgrade: websocket\r\n" +
				"Sec-WebSocket-Accept: dummy-accept\r\n" +
				"X-Workspace-Id: " + realAcct + "\r\n\r\n",
		))
		line, rerr := bufrw.ReadString('\n')
		if rerr == nil && strings.TrimSpace(line) == "ping-from-seat" {
			_, _ = conn.Write([]byte("pong-from-upstream\n"))
		}
	}))
	defer up.Close()

	upAddr := strings.TrimPrefix(up.URL, "https://")
	broker, err := NewBroker(BrokerConfig{
		Bindings:     []*SecretBinding{bind},
		LookupIPAddr: selfTestLookupIPAddr,
		UpstreamDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, upAddr)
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

	rawConn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = fmt.Fprintf(rawConn, "CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	connectStatus, err := br.ReadString('\n')
	if err != nil || !strings.Contains(connectStatus, "200") {
		t.Fatalf("CONNECT failed: %q err=%v", connectStatus, err)
	}
	for {
		l, lerr := br.ReadString('\n')
		if lerr != nil {
			t.Fatal(lerr)
		}
		if l == "\r\n" {
			break
		}
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(broker.CA().CertPEM())
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName: "chatgpt.com",
		RootCAs:    pool,
		NextProtos: []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake: %v", err)
	}
	defer tlsConn.Close()

	_, _ = fmt.Fprintf(tlsConn,
		"GET /backend-api/codex/responses HTTP/1.1\r\n"+
			"Host: chatgpt.com\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Chatgpt-Account-Id: %s\r\n\r\n",
		macroJWT, macroAcct)

	tlsBR := bufio.NewReader(tlsConn)
	statusLine, err := tlsBR.ReadString('\n')
	if err != nil {
		t.Fatalf("read WS status: %v", err)
	}
	if !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("expected 101 Switching Protocols, got %q", statusLine)
	}
	var respHeaders strings.Builder
	for {
		l, lerr := tlsBR.ReadString('\n')
		if lerr != nil {
			t.Fatal(lerr)
		}
		if l == "\r\n" {
			break
		}
		respHeaders.WriteString(l)
	}
	if strings.Contains(respHeaders.String(), realAcct) {
		t.Fatalf("101 response header leaked real account_id: %s", respHeaders.String())
	}
	if !strings.Contains(respHeaders.String(), macroAcct) {
		t.Fatalf("101 response header did not rewrite account_id to macro: %s", respHeaders.String())
	}

	// Verify live bidirectional traffic over the upgraded tunnel.
	_, _ = tlsConn.Write([]byte("ping-from-seat\n"))
	reply, err := tlsBR.ReadString('\n')
	if err != nil || strings.TrimSpace(reply) != "pong-from-upstream" {
		t.Fatalf("expected pong-from-upstream, got %q err=%v", reply, err)
	}
	if gotAuth != "Bearer "+realAccess {
		t.Fatalf("upstream auth = %q, want real bearer", gotAuth)
	}
	if gotAcct != realAcct {
		t.Fatalf("upstream account_id = %q, want %q", gotAcct, realAcct)
	}
}

func TestBidirectionalAccountIDAliasingOverGzip(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("codex")
	if !ok {
		t.Fatal("codex profile missing")
	}
	const (
		realAccess = "eyJhbGciOiJSUzI1NiJ9.REAL_GZIP_JWT_SECRET_987654.sig"
		realAcct   = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
		macroAcct  = "00000000-0000-4000-8000-123456789abc"
	)
	macroJWT, err := MintDummyJWT(prof, macroAcct)
	if err != nil {
		t.Fatal(err)
	}
	bind := &SecretBinding{
		Profile:        prof,
		AccessMacro:    macroJWT,
		AccountIDMacro: macroAcct,
		RealAccess:     realAccess,
		RealAccountID:  realAcct,
	}

	var gotHeaderAcct, gotQueryAcct, gotBody string
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaderAcct = r.Header.Get("Chatgpt-Account-Id")
		gotQueryAcct = r.URL.Query().Get("account_id")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)

		payload := fmt.Sprintf(
			`{"accounts":{%q:{"account_id":%q,"plan":"pro"}},"account_ordering":[%q],"debug_leak":%q}`,
			realAcct, strings.ToUpper(realAcct), realAcct, realAccess,
		)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write([]byte(payload))
		_ = gz.Close()
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	defer up.Close()

	upAddr := strings.TrimPrefix(up.URL, "https://")
	broker, err := NewBroker(BrokerConfig{
		Bindings:     []*SecretBinding{bind},
		LookupIPAddr: selfTestLookupIPAddr,
		UpstreamDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, upAddr)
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

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(broker.CA().CertPEM())
	pURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(pURL),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
			ForceAttemptHTTP2: true,
		},
	}

	reqBody := fmt.Sprintf(`{"selected_workspace":%q}`, macroAcct)
	req, _ := http.NewRequest(http.MethodPost,
		"https://chatgpt.com/backend-api/wham/accounts/check?account_id="+macroAcct,
		strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Encoding", "gzip, br, zstd")
	req.Header.Set("Authorization", "Bearer "+macroJWT)
	req.Header.Set("Chatgpt-Account-Id", macroAcct)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("accounts/check request: %v", err)
	}
	respBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	respStr := string(respBytes)

	if gotHeaderAcct != realAcct || gotQueryAcct != realAcct || !strings.Contains(gotBody, realAcct) {
		t.Fatalf("outbound account_id not rewritten: hdr=%q query=%q body=%q", gotHeaderAcct, gotQueryAcct, gotBody)
	}
	if strings.Contains(strings.ToLower(respStr), strings.ToLower(realAcct)) {
		t.Fatalf("response leaked real workspace account_id: %s", respStr)
	}
	if strings.Contains(respStr, realAccess) {
		t.Fatalf("response leaked real access token: %s", respStr)
	}
	var parsed struct {
		Accounts        map[string]map[string]any `json:"accounts"`
		AccountOrdering []string                  `json:"account_ordering"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		t.Fatalf("parse aliased JSON response: %v\nraw=%s", err, respStr)
	}
	if _, ok := parsed.Accounts[macroAcct]; !ok {
		t.Fatalf("expected accounts map keyed by dummy macro %q, got %s", macroAcct, respStr)
	}
	if len(parsed.AccountOrdering) != 1 || parsed.AccountOrdering[0] != macroAcct {
		t.Fatalf("expected account_ordering [%q], got %v", macroAcct, parsed.AccountOrdering)
	}
}

func TestDummyAccountIDIsSyntheticUUIDv4AndJWTFallback(t *testing.T) {
	prof, ok := harnessregistry.ResolveSeatProxyProfile("codex")
	if !ok {
		t.Fatal("codex profile missing")
	}
	const jwtAcct = "99999999-8888-4777-8666-555555555555"
	realJWT, err := MintDummyJWT(prof, jwtAcct)
	if err != nil {
		t.Fatal(err)
	}
	opHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(opHome, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Omit tokens.account_id to exercise JWT claim fallback extraction.
	raw := fmt.Sprintf(`{"tokens":{"access_token":%q,"refresh_token":"rt_test_12345678"}}`, realJWT)
	if err := os.WriteFile(filepath.Join(opHome, ".codex", "auth.json"), []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	bind, found, err := LoadBindingForProfile(prof, LoadOptions{OperatorHome: opHome})
	if err != nil || !found {
		t.Fatalf("LoadBindingForProfile: found=%v err=%v", found, err)
	}
	if len(bind.AccountIDMacro) != 36 || !strings.HasPrefix(bind.AccountIDMacro, "00000000-0000-4000-8000-") {
		t.Fatalf("expected synthetic UUIDv4 dummy account ID, got %q", bind.AccountIDMacro)
	}
	if bind.RealAccountID != jwtAcct {
		t.Fatalf("expected JWT fallback RealAccountID %q, got %q", jwtAcct, bind.RealAccountID)
	}
}
