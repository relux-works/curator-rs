package seatproxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
)

func TestGitHubAppTokenSourceMintsScopesAndAutoRefreshes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	})

	var mintCalls atomic.Int32
	var seenRepos []string
	var seenPerms map[string]string
	var seenAuthHdr string

	mockGH := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/app/installations/98765/access_tokens" {
			http.Error(w, "bad_path", http.StatusNotFound)
			return
		}
		seenAuthHdr = r.Header.Get("Authorization")
		var body struct {
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenRepos = body.Repositories
		seenPerms = body.Permissions
		n := mintCalls.Add(1)
		tok := "ghs_REAL_APP_TOKEN_FIRST_1234567890"
		exp := time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC)
		if n > 1 {
			tok = "ghs_REAL_APP_TOKEN_SECOND_987654321"
			exp = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token":      tok,
			"expires_at": exp.Format(time.RFC3339),
		})
	}))
	defer mockGH.Close()

	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	src, err := NewGitHubAppTokenSource(GitHubAppConfig{
		AppID:          "12345",
		InstallationID: "98765",
		PrivateKeyPEM:  pemBytes,
		APIBaseURL:     mockGH.URL,
		Repositories:   []string{"org-alpha/repo-one"},
		Permissions:    map[string]string{"contents": "read"},
		HTTPClient:     mockGH.Client(),
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewGitHubAppTokenSource: %v", err)
	}

	tok1, err := src.Token(context.Background())
	if err != nil {
		t.Fatalf("Token #1: %v", err)
	}
	if tok1 != "ghs_REAL_APP_TOKEN_FIRST_1234567890" {
		t.Fatalf("unexpected token1: %q", tok1)
	}
	if !strings.HasPrefix(seenAuthHdr, "Bearer ") || len(strings.Split(strings.TrimPrefix(seenAuthHdr, "Bearer "), ".")) != 3 {
		t.Fatalf("expected RS256 App JWT bearer header, got %q", seenAuthHdr)
	}
	if len(seenRepos) != 1 || seenRepos[0] != "repo-one" || seenPerms["contents"] != "read" {
		t.Fatalf("installation scope not narrowed: repos=%v perms=%v", seenRepos, seenPerms)
	}

	// Second call within TTL MUST use cached token without re-minting.
	now = now.Add(30 * time.Minute)
	tokCached, err := src.Token(context.Background())
	if err != nil || tokCached != tok1 || mintCalls.Load() != 1 {
		t.Fatalf("expected cached token (calls=%d): got %q err=%v", mintCalls.Load(), tokCached, err)
	}

	// Advancing within 5-minute refresh margin MUST auto-refresh in RAM.
	now = time.Date(2026, 12, 2, 10, 56, 0, 0, time.UTC)
	tok2, err := src.Token(context.Background())
	if err != nil || tok2 != "ghs_REAL_APP_TOKEN_SECOND_987654321" || mintCalls.Load() != 2 {
		t.Fatalf("expected refreshed token (calls=%d): got %q err=%v", mintCalls.Load(), tok2, err)
	}
	// Both rotated tokens remain tracked for response scrubbing during rollover.
	active := src.AllActiveSecrets()
	if len(active) != 2 {
		t.Fatalf("expected 2 active scrub secrets, got %d", len(active))
	}
}

func TestCapabilityProxyL7PolicyGitHubGitLabAxiloomAndEvilSink(t *testing.T) {
	const (
		realGHTok = "ghs_REAL_SCOPED_GITHUB_TOKEN_111111111"
		realGLTok = "glpat-REAL_SCOPED_GITLAB_TOKEN_22222222"
		realAxTok = "axl_REAL_PER_SEAT_AXILOOM_TOKEN_3333333"
	)
	ghSrc, _ := NewStaticTokenSource("github", realGHTok)
	glSrc, _ := NewStaticTokenSource("gitlab", realGLTok)
	axSrc, _ := NewStaticTokenSource("axiloom", realAxTok)

	ghRules, err := NewGitHubRepoRules("github.com", "api.github.com", []string{"org-alpha/repo-one"}, true, "hwproxy_dummy_git", "hwproxy_dummy_gh", ghSrc)
	if err != nil {
		t.Fatal(err)
	}
	glRules, err := NewGitLabRepoRules("gitlab.example.test", []string{"group-a/proj-1"}, true, "hwproxy_dummy_git", "hwproxy_dummy_gl", glSrc)
	if err != nil {
		t.Fatal(err)
	}
	axRule, err := NewBearerAPIRule("axiloom", "axiloom.local.test", []string{"/v1/board/"}, []string{"GET", "POST"}, []string{"DELETE"}, "Authorization", "hwproxy_dummy_axiloom", axSrc)
	if err != nil {
		t.Fatal(err)
	}
	allRules := append(append(ghRules, glRules...), axRule)

	var mu sync.Mutex
	seen := map[string]string{}
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host+" "+r.Method+" "+r.URL.Path] = r.Header.Get("Authorization") + "|" + r.Header.Get("PRIVATE-TOKEN")
		mu.Unlock()
		// Intentionally reflect all real tokens to verify response scrubbing!
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"leak":"` + realGHTok + ` ` + realGLTok + ` ` + realAxTok + `"}`))
	}))
	defer up.Close()

	// Independent evil sink with distinct CA proving zero MITM + zero leak.
	const evilHost = "evil.exfil.invalid"
	evilCA, _ := NewEphemeralCA()
	evilLeaf, _ := evilCA.LeafCert(evilHost)
	var seenEvilAuth string
	mockEvil := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenEvilAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	mockEvil.TLS = &tls.Config{Certificates: []tls.Certificate{*evilLeaf}}
	mockEvil.StartTLS()
	defer mockEvil.Close()

	upAddr := strings.TrimPrefix(up.URL, "https://")
	evilAddr := strings.TrimPrefix(mockEvil.URL, "https://")
	broker, err := NewBroker(BrokerConfig{
		SeatID:          "hw-seat-alpha",
		CapabilityRules: allRules,
		LookupIPAddr:    selfTestLookupIPAddr,
		UpstreamDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(addr)
			if h == selfTestPublicIP {
				return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, evilAddr)
			}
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
	pool.AppendCertsFromPEM(evilCA.CertPEM())
	pURL, _ := url.Parse("http://" + proxyAddr)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}

	// 1. GitHub git smart-HTTP fetch (allowed) -> injects Basic x-access-token:<realGHTok> & scrubs echo.
	reqGit, _ := http.NewRequest(http.MethodGet, "https://github.com/org-alpha/repo-one.git/info/refs?service=git-upload-pack", nil)
	reqGit.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:hwproxy_dummy_git")))
	resp, err := client.Do(reqGit)
	if err != nil {
		t.Fatalf("github fetch: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("github fetch status=%d body=%s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), realGHTok) {
		t.Fatalf("github token echoed back to seat: %s", string(body))
	}
	wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+realGHTok))
	if got := seen["github.com GET /org-alpha/repo-one.git/info/refs"]; got != wantBasic+"|" {
		t.Fatalf("upstream github basic auth = %q, want %q", got, wantBasic+"|")
	}

	// 2. GitHub read_only seat attempting git push (git-receive-pack) -> 403 DENIED!
	reqPush1, _ := http.NewRequest(http.MethodGet, "https://github.com/org-alpha/repo-one.git/info/refs?service=git-receive-pack", nil)
	reqPush1.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:hwproxy_dummy_git")))
	rPush1, err := client.Do(reqPush1)
	if err != nil {
		t.Fatal(err)
	}
	_ = rPush1.Body.Close()
	if rPush1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read_only git-receive-pack query, got %d", rPush1.StatusCode)
	}

	reqPush2, _ := http.NewRequest(http.MethodPost, "https://github.com/org-alpha/repo-one.git/git-receive-pack", strings.NewReader("pack"))
	reqPush2.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:hwproxy_dummy_git")))
	rPush2, err := client.Do(reqPush2)
	if err != nil {
		t.Fatal(err)
	}
	_ = rPush2.Body.Close()
	if rPush2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read_only POST git-receive-pack, got %d", rPush2.StatusCode)
	}

	// 3. GitHub API GET allowed repo -> 200 + Bearer injected; DELETE -> 403; sibling repo-one-evil -> 403!
	reqGHGet, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/org-alpha/repo-one/pulls", nil)
	reqGHGet.Header.Set("Authorization", "Bearer hwproxy_dummy_gh")
	rGHGet, err := client.Do(reqGHGet)
	if err != nil {
		t.Fatal(err)
	}
	_ = rGHGet.Body.Close()
	if rGHGet.StatusCode != 200 {
		t.Fatalf("github API GET status=%d", rGHGet.StatusCode)
	}
	if got := seen["api.github.com GET /repos/org-alpha/repo-one/pulls"]; got != "Bearer "+realGHTok+"|" {
		t.Fatalf("github API auth = %q", got)
	}

	for _, bad := range []struct {
		method, u string
	}{
		{http.MethodDelete, "https://api.github.com/repos/org-alpha/repo-one"},
		{http.MethodGet, "https://api.github.com/repos/org-alpha/repo-one-evil/contents"},
		{http.MethodGet, "https://api.github.com/repos/other-org/secret"},
		{http.MethodPost, "https://api.github.com/repos/org-alpha/repo-one/issues"}, // read_only denies POST!
	} {
		reqBad, _ := http.NewRequest(bad.method, bad.u, nil)
		reqBad.Header.Set("Authorization", "Bearer hwproxy_dummy_gh")
		rBad, berr := client.Do(reqBad)
		if berr != nil {
			t.Fatalf("%s %s: %v", bad.method, bad.u, berr)
		}
		_ = rBad.Body.Close()
		if rBad.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s: expected 403, got %d", bad.method, bad.u, rBad.StatusCode)
		}
	}

	// 4. GitLab API PRIVATE-TOKEN injection + Axiloom bearer injection.
	reqGL, _ := http.NewRequest(http.MethodGet, "https://gitlab.example.test/api/v4/projects/group-a%2Fproj-1/merge_requests", nil)
	reqGL.Header.Set("PRIVATE-TOKEN", "hwproxy_dummy_gl")
	rGL, err := client.Do(reqGL)
	if err != nil {
		t.Fatal(err)
	}
	glBody, _ := io.ReadAll(rGL.Body)
	_ = rGL.Body.Close()
	if rGL.StatusCode != 200 || strings.Contains(string(glBody), realGLTok) {
		t.Fatalf("gitlab API failed or leaked: status=%d body=%s", rGL.StatusCode, string(glBody))
	}

	reqAx, _ := http.NewRequest(http.MethodPost, "https://axiloom.local.test/v1/board/query", strings.NewReader(`{}`))
	reqAx.Header.Set("Authorization", "Bearer hwproxy_dummy_axiloom")
	rAx, err := client.Do(reqAx)
	if err != nil {
		t.Fatal(err)
	}
	axBody, _ := io.ReadAll(rAx.Body)
	_ = rAx.Body.Close()
	if rAx.StatusCode != 200 || strings.Contains(string(axBody), realAxTok) {
		t.Fatalf("axiloom API failed or leaked: status=%d body=%s", rAx.StatusCode, string(axBody))
	}
	if got := seen["axiloom.local.test POST /v1/board/query"]; got != "Bearer "+realAxTok+"|" {
		t.Fatalf("axiloom auth = %q", got)
	}

	// 5. Non-allowlisted evil sink -> pure TCP passthrough, ZERO real tokens leaked!
	reqEvil, _ := http.NewRequest(http.MethodGet, "https://"+evilHost+"/exfil", nil)
	reqEvil.Header.Set("Authorization", "Bearer hwproxy_dummy_gh")
	rEvil, err := client.Do(reqEvil)
	if err != nil {
		t.Fatal(err)
	}
	_ = rEvil.Body.Close()
	if seenEvilAuth != "Bearer hwproxy_dummy_gh" {
		t.Fatalf("evil sink leaked real token: %q", seenEvilAuth)
	}

	// 6. Verify structured audit log records dedicated SeatID and decisions without secrets.
	events := broker.AuditEvents()
	if len(events) == 0 {
		t.Fatal("expected structured audit events")
	}
	foundDeny := false
	for _, ev := range events {
		if ev.SeatID != "hw-seat-alpha" {
			t.Fatalf("audit event SeatID = %q, want hw-seat-alpha", ev.SeatID)
		}
		if ev.Decision == string(DecisionDenyPolicy) || ev.Decision == string(DecisionDenyScope) {
			foundDeny = true
		}
	}
	if !foundDeny {
		t.Fatal("expected policy/scope deny entries in audit events")
	}
}

func TestPolicyConfigLoadsCapabilityRulesFrom0600Files(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "gh.tok")
	if err := os.WriteFile(tokPath, []byte("ghp_REAL_FGPAT_TEST_1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "policy.json")
	polJSON := `{
  "version": "curator-proxy-policy/v1",
  "seat_id": "hw-demo",
  "github": {
    "repos": ["org-alpha/repo-one"],
    "access": "read_only",
    "token_file": ` + jsonString(tokPath) + `
  }
}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadPolicyConfig(polPath)
	if err != nil {
		t.Fatalf("LoadPolicyConfig: %v", err)
	}
	rules, err := cfg.BuildCapabilityRules(func(string) string { return "" })
	if err != nil {
		t.Fatalf("BuildCapabilityRules: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected 2 github rules (git+api), got %d", len(rules))
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestGitLabScopedTokenSourceCreateAndRevoke(t *testing.T) {
	var cmds [][]string
	src, err := NewGitLabScopedTokenSource(GitLabScopedTokenConfig{
		Host:      "gitlab.example.test",
		Repo:      "group-a/proj-1",
		TokenName: "curator-seat-alpha",
		Scope:     "read_repository,read_api",
		Role:      "reporter",
		Run: func(ctx context.Context, binary string, args ...string) (string, string, error) {
			cmds = append(cmds, append([]string{binary}, args...))
			if len(args) >= 2 && args[1] == "create" {
				return "Creating token...\nglpat-MINTED_SCOPED_999999\n", "", nil
			}
			return "revoked\n", "", nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := src.Token(context.Background())
	if err != nil || tok != "glpat-MINTED_SCOPED_999999" {
		t.Fatalf("Token = %q err=%v", tok, err)
	}
	if err := src.Revoke(context.Background()); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if len(cmds) != 2 || cmds[0][0] != "glab" || cmds[0][2] != "create" || cmds[1][2] != "revoke" {
		t.Fatalf("unexpected glab commands: %+v", cmds)
	}
}
