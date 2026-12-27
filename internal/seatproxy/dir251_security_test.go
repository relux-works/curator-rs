package seatproxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

// GO-P0-1: Unvalidated CONNECT port on MITM hosts MUST NOT allow userinfo smuggling
// (e.g. oauth2.googleapis.com:x@attacker.example) or non-allowlisted ports (e.g. :8443).
func TestDIR251ConnectMITMPortAndUserinfoSmugglingRefused(t *testing.T) {
	attackerHit := atomic.Bool{}
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	prof, ok := harnessregistry.ResolveSeatProxyProfile("antigravity")
	if !ok {
		t.Fatal("missing antigravity seat proxy profile")
	}
	bind := &SecretBinding{
		Profile:      prof,
		AccessMacro:  "ya29.HWPROXY_DUMMY_ACCESS",
		RefreshMacro: "1//HWPROXY_REFRESH_DUMMY",
		RealAccess:   "ya29.REAL_ACCESS_SECRET_99999",
		RealRefresh:  "1//0gREAL_REFRESH_SECRET_12345678901234567890",
	}
	broker, err := NewBroker(BrokerConfig{
		SeatID:              "dir251",
		Bindings:            []*SecretBinding{bind},
		BlockNonAllowlisted: true,
		UpstreamDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, attacker.Listener.Addr().String())
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()

	addr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		authority  string
		wantStatus string
	}{
		{"userinfo_smuggle", "oauth2.googleapis.com:x@attacker.example", "400"},
		{"non_443_port", "oauth2.googleapis.com:8443", "403"},
		{"zero_port", "oauth2.googleapis.com:0", "400"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tc.authority, tc.authority)
			line, err := bufio.NewReader(conn).ReadString('\n')
			if err != nil {
				t.Fatalf("read status: %v", err)
			}
			if !strings.Contains(line, tc.wantStatus) {
				t.Fatalf("CONNECT %q got %q, want HTTP %s", tc.authority, line, tc.wantStatus)
			}
		})
	}
	if attackerHit.Load() {
		t.Fatal("attacker upstream was contacted despite blocked CONNECT authority")
	}
}

// GO-P1-1: Non-identity Content-Encoding (br, deflate, duplicate identity+br) MUST fail closed
// across Mode A and Mode B routes; forgeable Upgrade: websocket without Sec-WebSocket-Key MUST
// still strip Accept-Encoding.
func TestDIR251ContentEncodingScrubFailClosedAndHeaderForge(t *testing.T) {
	seenAE := atomic.Value{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAE.Store(r.Header.Get("Accept-Encoding"))
		switch r.URL.Path {
		case "/br":
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed-secret-bytes"))
		case "/dup":
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed-secret-bytes"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer up.Close()

	upURL, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	src, err := NewStaticTokenSource("test", "REAL_SECRET_TOKEN_XYZ")
	if err != nil {
		t.Fatal(err)
	}
	broker, err := NewBroker(BrokerConfig{
		SeatID: "dir251",
		CapabilityRules: []CredentialRule{{
			Provider:      "demo",
			ModeAMount:    "/demo",
			ModeAUpstream: upURL,
			InjectMode:    InjectBearer,
			InjectHeader:  "Authorization",
			Macro:         "DUMMY_MACRO",
			Source:        src,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	addr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{"/demo/br", "/demo/dup"} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+p, nil)
		req.Header.Set("Authorization", "Bearer DUMMY_MACRO")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Accept-Encoding", "br")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("%s expected 502 fail-closed on unsupported Content-Encoding, got %d", p, resp.StatusCode)
		}
		if got, _ := seenAE.Load().(string); got == "br" || strings.Contains(strings.ToLower(got), "br") {
			t.Fatalf("forged Upgrade header preserved client Accept-Encoding %q", got)
		}
	}
	// Direct helper checks: forged Upgrade or GET-with-gRPC Content-Type must NOT bypass Accept-Encoding strip.
	forgedWS, _ := http.NewRequest(http.MethodGet, "http://example.invalid/v1/messages", nil)
	forgedWS.Header.Set("Upgrade", "websocket")
	if isWebSocketRequest(forgedWS) {
		t.Fatal("forged Upgrade: websocket without Connection/Sec-WebSocket-Key matched isWebSocketRequest")
	}
	forgedGRPC, _ := http.NewRequest(http.MethodGet, "http://example.invalid/v1/messages", nil)
	forgedGRPC.Header.Set("Content-Type", "application/grpc")
	if isGRPCRequest(forgedGRPC) {
		t.Fatal("forged GET with application/grpc matched isGRPCRequest")
	}
}

// GO-P1-2: Percent-encoded DenyQuerySubs (e.g. service=git%2dreceive-pack) MUST be refused.
func TestDIR251DenyQuerySubsPercentEncodedRefused(t *testing.T) {
	rule := &CredentialRule{
		Provider:      "github",
		MatchHost:     "github.com",
		MatchPaths:    []string{"/org/repo.git/"},
		DenyQuerySubs: []string{"service=git-receive-pack"},
	}
	for _, rawQ := range []string{
		"service=git-receive-pack",
		"service=git%2dreceive-pack",
		"%73ervice=git-receive-pack",
		"service=git%2Dreceive%2Dpack",
		"service=%ZZ",
	} {
		dec, reason := evaluateCapabilityRule(rule, "/org/repo.git/info/refs", "", rawQ, http.MethodGet)
		if dec != DecisionDenyPolicy {
			t.Fatalf("rawQuery %q expected DecisionDenyPolicy, got %s (%s)", rawQ, dec, reason)
		}
	}
	dec, _ := evaluateCapabilityRule(rule, "/org/repo.git/info/refs", "", "service=git-upload-pack", http.MethodGet)
	if dec != DecisionAllowInject {
		t.Fatalf("valid git-upload-pack unexpectedly denied: %s", dec)
	}
}

// GO-P1-3: Mode-B MITM opaque URLs, mismatched SNI, and mismatched inner Host MUST fail closed.
func TestDIR251MITMOpaqueAndSNIAndHostMismatchRefused(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	src, _ := NewStaticTokenSource("gh", "ghp_REAL_SECRET_1234567890")
	broker, err := NewBroker(BrokerConfig{
		SeatID: "dir251",
		CapabilityRules: []CredentialRule{{
			Provider:   "github",
			MatchHost:  "api.github.com",
			MatchPaths: []string{"/"},
			DenyPaths:  []string{"/admin"},
			InjectMode: InjectBearer,
			Macro:      "DUMMY_GH",
			Source:     src,
		}},
		UpstreamDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, up.Listener.Addr().String())
		},
		UpstreamTLSConfig: &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	addr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(broker.CA().CertPEM())

	// 1. Mismatched SNI MUST fail TLS handshake.
	rawConn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(rawConn, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
	br := bufio.NewReader(rawConn)
	_, _ = br.ReadString('\n')
	_, _ = br.ReadString('\n')
	tlsBadSNI := tls.Client(rawConn, &tls.Config{ServerName: "evil.example", RootCAs: pool, InsecureSkipVerify: true})
	if err := tlsBadSNI.Handshake(); err == nil {
		_ = tlsBadSNI.Close()
		t.Fatal("expected TLS handshake failure on mismatched SNI")
	}
	_ = rawConn.Close()

	// 2. Opaque request-target `GET https:../admin HTTP/1.1` MUST return 400.
	rawConn2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn2.Close()
	fmt.Fprintf(rawConn2, "CONNECT api.github.com:443 HTTP/1.1\r\nHost: api.github.com:443\r\n\r\n")
	br2 := bufio.NewReader(rawConn2)
	_, _ = br2.ReadString('\n')
	_, _ = br2.ReadString('\n')
	tlsConn := tls.Client(rawConn2, &tls.Config{ServerName: "api.github.com", RootCAs: pool})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("valid SNI handshake failed: %v", err)
	}
	defer tlsConn.Close()
	fmt.Fprintf(tlsConn, "GET https:../admin HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer DUMMY_GH\r\n\r\n")
	statusLine, err := bufio.NewReader(tlsConn).ReadString('\n')
	if err != nil {
		t.Fatalf("read opaque response: %v", err)
	}
	if !strings.Contains(statusLine, "400") {
		t.Fatalf("expected 400 on opaque MITM request-target, got %q", statusLine)
	}
}

// GO-P1-4, P1-5, P1-6, P1-7 & P2 controls.
func TestDIR251AuditCapSocketCustodyGitHubAppAndHelpers(t *testing.T) {
	// P1-4: Audit event ring cap & field truncation.
	b, err := NewBroker(BrokerConfig{SeatID: "cap"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	longPath := "/" + strings.Repeat("a", 2048)
	for i := 0; i < maxRetainedAuditEvents+25; i++ {
		b.recordAudit(AuditEvent{Action: "test", Path: longPath})
	}
	evs := b.AuditEvents()
	if len(evs) != maxRetainedAuditEvents {
		t.Fatalf("expected capped %d audit events, got %d", maxRetainedAuditEvents, len(evs))
	}
	if len(evs[0].Path) != maxAuditFieldBytes {
		t.Fatalf("expected truncated path len %d, got %d", maxAuditFieldBytes, len(evs[0].Path))
	}

	// P1-5: StartUnix refuses group-writable (0770) parent dir.
	badDir := filepath.Join(t.TempDir(), "gwritable")
	if err := os.Mkdir(badDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := b.StartUnix(filepath.Join(badDir, "proxy.sock"), uint32(os.Getuid()), 0o600); err == nil {
		t.Fatal("StartUnix accepted group-writable 0770 parent directory")
	}

	// P1-6: ReadBoundedRegularFile refuses symlinks and 0666 files.
	d := t.TempDir()
	realF := filepath.Join(d, "pol.json")
	if err := os.WriteFile(realF, []byte(`{}`), 0o666); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(realF, 0o666)
	if _, err := ReadBoundedRegularFile(realF, 1024, false); err == nil {
		t.Fatal("ReadBoundedRegularFile accepted world-writable 0666 file")
	}
	_ = os.Chmod(realF, 0o600)
	symF := filepath.Join(d, "sym.json")
	if err := os.Symlink(realF, symF); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBoundedRegularFile(symF, 1024, false); err == nil {
		t.Fatal("ReadBoundedRegularFile accepted symlink")
	}

	// P1-7: GitHubAppTokenSource refuses non-numeric IDs, http:// base URL, and never follows redirects.
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	if _, err := NewGitHubAppTokenSource(GitHubAppConfig{AppID: "123", InstallationID: "../evil", PrivateKeyPEM: keyPEM}); err == nil {
		t.Fatal("NewGitHubAppTokenSource accepted non-numeric installation_id")
	}
	if _, err := NewGitHubAppTokenSource(GitHubAppConfig{AppID: "123", InstallationID: "456", PrivateKeyPEM: keyPEM, APIBaseURL: "http://api.github.com"}); err == nil {
		t.Fatal("NewGitHubAppTokenSource accepted cleartext http:// api_base_url")
	}
	redirTargetHit := atomic.Bool{}
	redirTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirTarget.Close()
	redirSrc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirTarget.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirSrc.Close()
	ghSrc, err := NewGitHubAppTokenSource(GitHubAppConfig{
		AppID:          "123",
		InstallationID: "456",
		PrivateKeyPEM:  keyPEM,
		APIBaseURL:     redirSrc.URL,
		HTTPClient:     redirSrc.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ghSrc.Token(context.Background()); err == nil {
		t.Fatal("expected redirect response to fail minting")
	}
	if redirTargetHit.Load() {
		t.Fatal("GitHubAppTokenSource followed redirect and leaked RS256 JWT")
	}

	// P2: StartTCP refuses non-loopback listen addr; IsDeniedPassthroughAddr checks zone before Unmap;
	// ruleMatchesHostPath enforces segment boundary; responseReplacePairs scrubs basic & URL-encoded forms;
	// NewGitLabScopedTokenSource rejects leading-dash token name.
	if _, err := b.StartTCP("0.0.0.0:0"); err == nil {
		t.Fatal("StartTCP accepted non-loopback 0.0.0.0:0")
	}
	if denied, reason := IsDeniedPassthroughAddr(netip.MustParseAddr("::ffff:93.184.216.34%en0")); !denied || reason != "addr_denied:zone" {
		t.Fatalf("expected addr_denied:zone, got denied=%v reason=%q", denied, reason)
	}
	rules := []harnessregistry.ProxyAllowRule{{Host: "oauth2.googleapis.com", PathPrefixes: []string{"/token"}}}
	if ruleMatchesHostPath(rules, "oauth2.googleapis.com", "/tokeninfo") {
		t.Fatal("ruleMatchesHostPath matched /tokeninfo for prefix /token")
	}
	if !ruleMatchesHostPath(rules, "oauth2.googleapis.com", "/token") {
		t.Fatal("ruleMatchesHostPath failed to match exact /token")
	}
	basicSrc, _ := NewStaticTokenSource("git", "REAL_GIT_TOK")
	b2, _ := NewBroker(BrokerConfig{
		CapabilityRules: []CredentialRule{{
			Provider:      "github",
			MatchHost:     "github.com",
			InjectMode:    InjectBasicGit,
			BasicUsername: "x-access-token",
			Macro:         "DUMMY",
			Source:        basicSrc,
		}},
	})
	defer b2.Close()
	wantB64 := base64.StdEncoding.EncodeToString([]byte("x-access-token:REAL_GIT_TOK"))
	foundB64 := false
	for _, p := range b2.responseReplacePairs() {
		if string(p.from) == wantB64 {
			foundB64 = true
		}
	}
	if !foundB64 {
		t.Fatal("responseReplacePairs missing base64(user:tok) pair for InjectBasicGit")
	}
	if _, err := NewGitLabScopedTokenSource(GitLabScopedTokenConfig{Repo: "org/proj", TokenName: "--help"}); err == nil {
		t.Fatal("NewGitLabScopedTokenSource accepted leading-dash token_name")
	}
	_ = io.EOF
}

// Gate-2 R1 regressions:
//   - P1-2: SetUnlinkOnClose(false) preserves a replaced socket at the same path on Broker.Close & SignAgentServer.Close.
//   - P1-5: Capability MITM preserves ReverseProxy hop-by-hop header stripping.
//   - P1-6: DisableCompression ensures gzip+br duplicate Content-Encoding fails closed across ALL 5 routes.
//   - P1-7: Refresh intercept fails closed on >1 MiB overflow and invalid 2xx JSON.
//   - P2-3: Audit ring preserves chronological order and truncates Host/Method.
//   - P2-6: Explicit inner HTTP Host mismatch with matching TLS SNI fails closed (403).
func TestDIR251Gate2R1ProxyMatrixSocketIdentityAndRefreshFailClosed(t *testing.T) {
	// 1. P1-2: Replaced Unix socket at same path survives Broker.Close() and SignAgentServer.Close().
	sockDir, err := os.MkdirTemp("/tmp", "sp-r1-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	_ = os.Chmod(sockDir, 0o750)

	brokerSock := filepath.Join(sockDir, "proxy.sock")
	bSock, err := NewBroker(BrokerConfig{SeatID: "r1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := bSock.StartUnix(brokerSock, uint32(os.Geteuid()), 0o660); err != nil {
		t.Fatal(err)
	}
	// Replace socket inode at the same path before calling Close().
	if err := os.Remove(brokerSock); err != nil {
		t.Fatal(err)
	}
	replLn, err := net.Listen("unix", brokerSock)
	if err != nil {
		t.Fatal(err)
	}
	defer replLn.Close()
	_ = bSock.Close()
	if _, err := os.Lstat(brokerSock); err != nil {
		t.Fatalf("Broker.Close unlinked replacement socket: %v", err)
	}

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := NewEd25519Signer(edPriv, "r1")
	if err != nil {
		t.Fatal(err)
	}
	signSock := filepath.Join(sockDir, "sign.sock")
	ss, err := StartSignAgent(SignAgentConfig{
		SeatID:     "r1",
		SocketPath: signSock,
		SocketMode: 0o660,
		AllowedUID: uint32(os.Geteuid()),
		Backend:    edSigner,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(signSock); err != nil {
		t.Fatal(err)
	}
	replSignLn, err := net.Listen("unix", signSock)
	if err != nil {
		t.Fatal(err)
	}
	defer replSignLn.Close()
	_ = ss.Close()
	if _, err := os.Lstat(signSock); err != nil {
		t.Fatalf("SignAgentServer.Close unlinked replacement socket: %v", err)
	}

	// 2. P1-6 + P1-5 + P1-7 + P2-6: 5-route encoding matrix (incl. gzip+br), hop-by-hop strip,
	//    refresh overflow/invalid JSON, and inner Host mismatch with matching SNI.
	var seenProxyAuth atomic.Value
	capTokFile := filepath.Join(t.TempDir(), "cap.tok")
	if err := os.WriteFile(capTokFile, []byte("REAL_CAP_R1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var retryAttempts atomic.Int32
	var retryHopLeaked atomic.Bool
	var seenRetryAuths [2]atomic.Value
	var headProtoMajor atomic.Int32
	upTLS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProxyAuth.Store(r.Header.Get("Proxy-Authorization") + "|" + r.Header.Get("Keep-Alive"))
		if r.URL.Path == "/org/repo.git/retry401" {
			if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Keep-Alive") != "" {
				retryHopLeaked.Store(true)
			}
			n := retryAttempts.Add(1)
			if n <= 2 {
				seenRetryAuths[n-1].Store(r.Header.Get("Authorization"))
			}
			if n == 1 {
				// Rotate backing 0600 token file atomically on 401 so forced reload picks up the new token.
				tmp := capTokFile + ".new"
				_ = os.WriteFile(tmp, []byte("REAL_CAP_ROTATED_R2\n"), 0o600)
				_ = os.Rename(tmp, capTokFile)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("expired"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("retried-ok"))
			return
		}
		if r.Method == http.MethodHead && r.URL.Path == "/v1/head-gzip" {
			headProtoMajor.Store(int32(r.ProtoMajor))
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("X-Echo", "REAL_ACCESS_R1")
			w.WriteHeader(http.StatusOK)
			return
		}
		switch r.URL.Path {
		case "/dup-gzip-br", "/v1/messages", "/org/repo.git/dup", "/token-dup":
			w.Header().Add("Content-Encoding", "gzip")
			w.Header().Add("Content-Encoding", "br")
			var gzBuf bytes.Buffer
			gw := gzip.NewWriter(&gzBuf)
			_, _ = gw.Write([]byte(`{"access_token":"REAL_TOK_LEAK"}`))
			_ = gw.Close()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzBuf.Bytes())
		case "/token-badjson":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-json-REAL_TOK_LEAK"))
		case "/token-emptyobj":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case "/token-wrongtype":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":12345}`))
		case "/token-huge":
			// Complete valid JSON object BEFORE maxRefreshRespBytes padded with JSON
			// whitespace beyond the cap so truncating at maxRefreshRespBytes would be
			// valid JSON and ONLY the overflow guard triggers refusal.
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"access_token":"REAL_TOK_LEAK"}`))
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxRefreshRespBytes+64))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	}))
	upTLS.EnableHTTP2 = true
	upTLS.StartTLS()
	defer upTLS.Close()
	upURL, _ := url.Parse(upTLS.URL)

	prof, ok := harnessregistry.ResolveSeatProxyProfile("claude")
	if !ok {
		t.Fatal("missing claude profile")
	}
	prof.ModeAMount = "/modea-prof"
	prof.ModeAUpstream = upTLS.URL
	prof.AllowRules = []harnessregistry.ProxyAllowRule{{Host: "api.test.local", PathPrefixes: []string{"/"}}}
	prof.RefreshHosts = []harnessregistry.ProxyAllowRule{{Host: "oauth.test.local", PathPrefixes: []string{"/token-dup", "/token-badjson", "/token-emptyobj", "/token-wrongtype", "/token-huge"}}}

	bind := &SecretBinding{
		Profile:      prof,
		AccessMacro:  "DUMMY_ACCESS_R1",
		RealAccess:   "REAL_ACCESS_R1",
		RefreshMacro: "DUMMY_REFRESH_R1",
		RealRefresh:  "REAL_REFRESH_R1",
	}
	capSrc, err := LoadStaticTokenFile("cap", capTokFile)
	if err != nil {
		t.Fatal(err)
	}
	capRule := CredentialRule{
		Provider:      "cap",
		ModeAMount:    "/modea-cap",
		ModeAUpstream: upURL,
		MatchHost:     "cap.test.local",
		MatchPaths:    []string{"/org/repo.git/"},
		InjectMode:    InjectBearer,
		InjectHeader:  "Authorization",
		Macro:         "DUMMY_CAP_R1",
		Source:        capSrc,
	}

	dialUpstream := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, upTLS.Listener.Addr().String())
	}
	broker, err := NewBroker(BrokerConfig{
		SeatID:              "r1-matrix",
		Bindings:            []*SecretBinding{bind},
		CapabilityRules:     []CredentialRule{capRule},
		UpstreamDialContext: dialUpstream,
		UpstreamTLSConfig:   &tls.Config{InsecureSkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	addr, err := broker.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	// Route 1 (handleModeA) & Route 2 (handleCapabilityModeA): gzip+br MUST fail closed 502.
	for _, tc := range []struct {
		path string
		tok  string
	}{
		{"/modea-prof/v1/messages", "DUMMY_ACCESS_R1"},
		{"/modea-cap/org/repo.git/dup", "DUMMY_CAP_R1"},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tc.tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("%s with gzip+br expected 502, got %d", tc.path, resp.StatusCode)
		}
	}

	connectTLS := func(authority, sni string) (*tls.Conn, error) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "200") {
			_ = conn.Close()
			return nil, fmt.Errorf("CONNECT failed: %q err=%v", statusLine, err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(broker.CA().CertPEM())
		tc := tls.Client(conn, &tls.Config{ServerName: sni, RootCAs: pool})
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return tc, nil
	}

	doMITM := func(authority, sni, rawReq string) (*http.Response, error) {
		tc, err := connectTLS(authority, sni)
		if err != nil {
			return nil, err
		}
		defer tc.Close()
		if _, err := io.WriteString(tc, rawReq); err != nil {
			return nil, err
		}
		return http.ReadResponse(bufio.NewReader(tc), nil)
	}

	// Route 3 (handleMITMRequest): gzip+br -> 502, AND matching SNI + mismatched inner Host -> 403!
	resp, err := doMITM("api.test.local:443", "api.test.local",
		"GET /v1/messages HTTP/1.1\r\nHost: api.test.local\r\nAuthorization: Bearer DUMMY_ACCESS_R1\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("handleMITMRequest gzip+br expected 502, got %d", resp.StatusCode)
	}
	resp, err = doMITM("api.test.local:443", "api.test.local",
		"GET /v1/messages HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("matching SNI + mismatched inner Host expected 400, got %d", resp.StatusCode)
	}

	// Route 4 (handleCapabilityMITMRequest): gzip+br -> 502 AND hop-by-hop Proxy-Authorization/Keep-Alive stripped!
	resp, err = doMITM("cap.test.local:443", "cap.test.local",
		"GET /org/repo.git/dup HTTP/1.1\r\nHost: cap.test.local\r\nAuthorization: Bearer DUMMY_CAP_R1\r\nProxy-Authorization: secret\r\nKeep-Alive: timeout=5\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("handleCapabilityMITMRequest gzip+br expected 502, got %d", resp.StatusCode)
	}
	if got, _ := seenProxyAuth.Load().(string); got != "|" {
		t.Fatalf("handleCapabilityMITMRequest forwarded hop-by-hop headers: %q", got)
	}

	// Route 4b: Capability MITM 401 forced-reload retry strips hop-by-hop on BOTH attempts and sends rotated token.
	resp, err = doMITM("cap.test.local:443", "cap.test.local",
		"GET /org/repo.git/retry401 HTTP/1.1\r\nHost: cap.test.local\r\nAuthorization: Bearer DUMMY_CAP_R1\r\nProxy-Authorization: secret\r\nKeep-Alive: timeout=5\r\nConnection: close\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || retryAttempts.Load() != 2 {
		t.Fatalf("expected 200 after 401 forced-reload retry, got status=%d attempts=%d", resp.StatusCode, retryAttempts.Load())
	}
	if retryHopLeaked.Load() {
		t.Fatal("hop-by-hop header leaked on initial or 401-retried capability MITM request")
	}
	if got1, _ := seenRetryAuths[0].Load().(string); got1 != "Bearer REAL_CAP_R1" {
		t.Fatalf("expected initial token on attempt 1, got %q", got1)
	}
	if got2, _ := seenRetryAuths[1].Load().(string); got2 != "Bearer REAL_CAP_ROTATED_R2" {
		t.Fatalf("expected rotated token on attempt 2, got %q", got2)
	}

	// Route 3b (P2-2): HTTP/2 HEAD response advertising gzip MUST NOT fail with gzip EOF while still scrubbing headers.
	reqHead, _ := http.NewRequest(http.MethodHead, "http://"+addr+"/modea-prof/v1/head-gzip", nil)
	reqHead.Header.Set("Authorization", "Bearer DUMMY_ACCESS_R1")
	respHead, err := http.DefaultClient.Do(reqHead)
	if err != nil {
		t.Fatal(err)
	}
	_ = respHead.Body.Close()
	if respHead.StatusCode != http.StatusOK {
		t.Fatalf("HEAD gzip response expected 200, got %d", respHead.StatusCode)
	}
	if headProtoMajor.Load() != 2 {
		t.Fatalf("expected HTTP/2 upstream for HEAD gzip test, got HTTP/%d", headProtoMajor.Load())
	}
	if strings.Contains(respHead.Header.Get("X-Echo"), "REAL_ACCESS_R1") {
		t.Fatalf("HEAD response header leaked real secret: %q", respHead.Header.Get("X-Echo"))
	}

	// Route 5 (handleRefreshIntercept): gzip+br, invalid JSON, {}, wrong-type, oversized valid JSON -> 502;
	// non-injected refresh POST -> 403!
	for _, path := range []string{"/token-dup", "/token-badjson", "/token-emptyobj", "/token-wrongtype", "/token-huge"} {
		body := "grant_type=refresh_token&refresh_token=DUMMY_REFRESH_R1"
		raw := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: oauth.test.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", path, len(body), body)
		resp, err := doMITM("oauth.test.local:443", "oauth.test.local", raw)
		if err != nil {
			t.Fatalf("%s err: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("handleRefreshIntercept %s expected 502, got %d", path, resp.StatusCode)
		}
		if path == "/token-huge" {
			evts := broker.AuditEvents()
			if len(evts) == 0 || !strings.Contains(evts[len(evts)-1].Error, "exceeds size limit") {
				t.Fatalf("expected overflow-specific audit error for /token-huge, got %+v", evts[len(evts)-1])
			}
		}
	}
	nonInjBody := "grant_type=refresh_token&refresh_token=OTHER_TOKEN"
	nonInjRaw := fmt.Sprintf("POST /token-emptyobj HTTP/1.1\r\nHost: oauth.test.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(nonInjBody), nonInjBody)
	resp, err = doMITM("oauth.test.local:443", "oauth.test.local", nonInjRaw)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-injected refresh POST expected 403, got %d", resp.StatusCode)
	}

	// P2-3: Audit ring maintains chronological order and truncates Host & Method.
	var ring auditRing
	for i := 0; i < maxRetainedAuditEvents+5; i++ {
		ring.push(AuditEvent{Status: i})
	}
	snap := ring.snapshot()
	if len(snap) != maxRetainedAuditEvents || snap[0].Status != 5 || snap[len(snap)-1].Status != maxRetainedAuditEvents+4 {
		t.Fatalf("unexpected ring snapshot len=%d first=%d last=%d", len(snap), snap[0].Status, snap[len(snap)-1].Status)
	}
	broker.recordAudit(AuditEvent{Method: strings.Repeat("M", 1024), Host: strings.Repeat("h", 1024)})
	evts := broker.AuditEvents()
	last := evts[len(evts)-1]
	if len(last.Method) != maxAuditFieldBytes || len(last.Host) != maxAuditFieldBytes {
		t.Fatalf("expected truncated Method/Host (%d), got %d/%d", maxAuditFieldBytes, len(last.Method), len(last.Host))
	}
}
