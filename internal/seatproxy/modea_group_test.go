package seatproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

const (
	modeATestToken = "fx-tk42"
	modeATestMacro = "fixture-only-seat-macro"
)

func modeATestPolicy(upstream string) PolicyConfig {
	return PolicyConfig{SeatID: "test", APIs: []APIPolicySpec{{
		Provider: "axiloom", Mount: "/axiloom/", Upstream: upstream,
		Macro: modeATestMacro, URLEnvVar: "AXILOOM_URL", TokenEnv: "TEST_HOST_TOKEN",
		MatchMethods: []string{"GET"}, DenyMethods: []string{"DELETE"}, MatchPaths: []string{"/v1/hooks/"},
	}}}
}

func modeATestEnv(key string) string {
	if key == "TEST_HOST_TOKEN" {
		return modeATestToken
	}
	return ""
}

func TestCapabilityModeAStreamAndScope(t *testing.T) {
	next := make(chan struct{})
	var calls atomic.Int32
	const query = "topic=a%2Fb&topic=c"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/base/v1/hooks/stream" || r.URL.RawQuery != query || r.Host != r.Context().Value(http.LocalAddrContextKey).(net.Addr).String() {
			t.Errorf("unexpected upstream request %s %s", r.Host, r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer "+modeATestToken {
			t.Error("upstream did not receive injected bearer token")
		}
		w.Header().Set("Trailer", "X-Final-Reflection")
		w.Header().Set("X-Reflection", modeATestToken)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: %s\n\n", modeATestToken)
		w.(http.Flusher).Flush()
		select {
		case <-next:
			fmt.Fprint(w, "data: second\n\n")
			w.Header().Set("X-Final-Reflection", modeATestToken)
		case <-r.Context().Done():
		}
	}))
	defer up.Close()
	rules, err := modeATestPolicy(up.URL + "/base/").BuildCapabilityRules(modeATestEnv)
	if err != nil {
		t.Fatal(err)
	}
	rules[0].DenyPaths = []string{"/blocked"}
	rules[0].DenyQuerySubs = []string{"private=true"}
	b, err := NewBroker(BrokerConfig{CapabilityRules: rules})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	server := httptest.NewServer(b)
	defer server.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("GET", server.URL+"/axiloom/v1/hooks/stream?"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+modeATestMacro)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Reflection") != redactedMarker {
		t.Fatal("expected successful response with scrubbed header")
	}
	reader := bufio.NewReader(resp.Body)
	for _, want := range []string{"data: " + redactedMarker + "\n", "\n"} {
		got, err := reader.ReadString('\n')
		if err != nil || got != want {
			t.Fatalf("first event before upstream release: %q, %v", got, err)
		}
	}
	close(next)
	last, err := io.ReadAll(reader)
	if err != nil || string(last) != "data: second\n\n" {
		t.Fatalf("second event: %q, %v", last, err)
	}

	if resp.Trailer.Get("X-Final-Reflection") != redactedMarker {
		t.Error("expected scrubbed response trailer")
	}

	for _, tc := range []struct {
		method, route, path string
		decision            PolicyDecision
	}{
		{"GET", "/axiloom", "/", DecisionDenyScope},
		{"GET", "/axiloom/v1/other", "/v1/other", DecisionDenyScope},
		{"POST", "/axiloom/v1/hooks/action", "/v1/hooks/action", DecisionDenyPolicy},
		{"DELETE", "/axiloom/v1/hooks/action", "/v1/hooks/action", DecisionDenyPolicy},
		{"GET", "/axiloom/v1/hooks/blocked", "/v1/hooks/blocked", DecisionDenyPolicy},
		{"GET", "/axiloom/v1/hooks/stream?private=true", "/v1/hooks/stream", DecisionDenyPolicy},
		{"GET", "/axiloom/..%2fsecret", "/../secret", DecisionDenyPolicy},
		{"GET", "/axiloom/v1/hooks/%2Ehidden", "/v1/hooks/.hidden", DecisionDenyPolicy},
		{"GET", "/axiloom/v1/hooks/%5csecret", "/v1/hooks/\\secret", DecisionDenyPolicy},
	} {
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.route, nil))
		events := b.AuditEvents()
		ev := events[len(events)-1]
		if rec.Code != 403 || ev.Action != "capability_denied" || ev.Decision != string(tc.decision) ||
			ev.Mode != "mode_a" || ev.Path != tc.path || ev.Provider != "axiloom" || ev.Host != rules[0].ModeAUpstream.Host ||
			ev.Method != tc.method || ev.Status != 403 || ev.Error == "" {
			t.Errorf("%s %s: status %d, audit %+v", tc.method, tc.route, rec.Code, ev)
		}
	}
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, httptest.NewRequest("GET", "/axiloom-extra/v1/hooks/stream", nil))
	if rec.Code != 404 || calls.Load() != 1 {
		t.Fatalf("unknown route status %d, upstream calls %d", rec.Code, calls.Load())
	}
}

func TestCapabilityModeATraversalInMount(t *testing.T) {
	cfg := modeATestPolicy("http://127.0.0.1")
	cfg.APIs[0].Mount = "/api.v1"
	rules, err := cfg.BuildCapabilityRules(modeATestEnv)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBroker(BrokerConfig{CapabilityRules: rules})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, httptest.NewRequest("GET", "http://127.0.0.1/api%2Ev1/v1/hooks/stream", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("encoded dot in mount: status %d", rec.Code)
	}
}

func TestCapabilityModeATokenError(t *testing.T) {
	cfg := modeATestPolicy("http://127.0.0.1")
	rules, err := cfg.BuildCapabilityRules(modeATestEnv)
	if err != nil {
		t.Fatal(err)
	}
	rules[0].Source, err = NewDynamicTokenSource("test", func(context.Context) (string, error) {
		return "", errors.New("fixture token unavailable")
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBroker(BrokerConfig{CapabilityRules: rules})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	req := httptest.NewRequest("GET", "http://127.0.0.1/axiloom/v1/hooks/stream", nil)
	req.Header.Set("Authorization", "Bearer "+modeATestMacro)
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, req)
	events := b.AuditEvents()
	if rec.Code != 502 || len(events) != 1 || events[0].Action != "capability_token_error" || events[0].Injected {
		t.Fatalf("status %d, audit %+v", rec.Code, events)
	}
}

func TestCapabilityModeAPolicyValidation(t *testing.T) {
	for _, tc := range []struct{ mount, upstream, macroKey, urlKey string }{
		{"", "", "", ""}, {"/mount", "", "", ""}, {"", "http://localhost", "", ""},
		{"/", "http://localhost", "", ""}, {"/healthz/", "http://localhost", "", ""},
		{"mount", "http://localhost", "", ""}, {"/bad..path", "http://localhost", "", ""},
		{"/bad path", "http://localhost", "", ""}, {"/bad\x7fpath", "http://localhost", "", ""},
		{"/bad?path", "http://localhost", "", ""}, {"/bad#path", "http://localhost", "", ""},
		{"/api", "file:///tmp", "", ""}, {"/api", "http://u@localhost", "", ""},
		{"/api", "https:///missing", "", ""}, {"/api", "http://localhost?q=v", "", ""},
		{"/api", "http://localhost/#fragment", "", ""}, {"/api", "http://localhost", "9KEY", ""},
		{"/api", "http://localhost", "", "URL-KEY"},
	} {
		cfg := modeATestPolicy(tc.upstream)
		a := &cfg.APIs[0]
		a.Mount, a.MacroEnvVar, a.URLEnvVar = tc.mount, tc.macroKey, tc.urlKey
		if _, err := cfg.BuildCapabilityRules(modeATestEnv); err == nil {
			t.Errorf("accepted invalid policy %+v", tc)
		}
	}
	cfg := modeATestPolicy("http://localhost")
	rules, err := cfg.BuildCapabilityRules(modeATestEnv)
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].ModeAMount != "/axiloom" || rules[0].MatchHost != "" {
		t.Fatal("unexpected mount or Mode B host")
	}
	for _, other := range []string{"/axiloom", "/axiloom/nested"} {
		duplicate := modeATestPolicy("http://localhost")
		extra := duplicate.APIs[0]
		extra.Mount = other
		duplicate.APIs = append(duplicate.APIs, extra)
		if _, err := duplicate.BuildCapabilityRules(modeATestEnv); err == nil {
			t.Errorf("accepted policy with mount collision %s", other)
		}
		overlap := rules[0]
		overlap.ModeAMount = other
		profile := harnessregistry.SeatProxyProfile{ModeASupported: true, ModeAMount: other, ModeAUpstream: "https://example.invalid"}
		for _, bc := range []BrokerConfig{
			{CapabilityRules: []CredentialRule{rules[0], overlap}},
			{CapabilityRules: rules, Bindings: []*SecretBinding{{Profile: profile}}},
		} {
			if b, err := NewBroker(bc); err == nil {
				b.Close()
				t.Errorf("accepted overlapping mounts %s", other)
			}
		}
	}
	for _, port := range []int{-1, 0, 65536} {
		if b, err := NewBroker(BrokerConfig{PassthroughPorts: []int{443, port}}); err == nil {
			b.Close()
			t.Errorf("accepted invalid port %d", port)
		}
	}
	env := BuildCapabilitySeatEnv("localhost:1234", rules)
	if len(env) != 2 || env["AXILOOM_DUMMY_MACRO"] != modeATestMacro || env["AXILOOM_URL"] != "http://localhost:1234/axiloom" {
		t.Fatalf("capability env: %v", env)
	}
	rules[0].MacroEnvVar = "CUSTOM_MACRO"
	env = BuildSeatProxyEnvWithCapabilities("mitm", "", "", nil, rules)
	if env["CUSTOM_MACRO"] != modeATestMacro || env["AXILOOM_URL"] != "" {
		t.Fatalf("custom macro env: %v", env)
	}
}

func TestSeatArtifactSymlinksAndPrivateDefaults(t *testing.T) {
	dir := t.TempDir()
	perms, err := LookupSeatEnvGroup("")
	if err != nil || perms != (SeatArtifactPerms{0o700, 0o600, -1}) {
		t.Fatalf("default permissions: %+v %v", perms, err)
	}
	target := filepath.Join(dir, "operator-token")
	if err := os.WriteFile(target, []byte(modeATestToken), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "dummy")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteSeatArtifactFile(link, []byte(modeATestMacro), perms); err == nil {
		t.Fatal("accepted file symlink")
	}
	dirLink := filepath.Join(dir, "dummy-dir")
	if err := os.Symlink(dir, dirLink); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSeatArtifactDir(dirLink, perms); err == nil {
		t.Fatal("accepted directory symlink")
	}
	if err := EnsureSeatArtifactDir(filepath.Join(dirLink, "nested"), perms); err == nil {
		t.Fatal("created directory through symlink")
	}
	if err := WriteSeatArtifactFile(filepath.Join(dirLink, "dummy-copy"), []byte(modeATestMacro), perms); err == nil {
		t.Fatal("created file through symlink")
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != modeATestToken {
		t.Fatal("operator token changed")
	}
}

func TestRunSeatEnvGroupAndReadyFile(t *testing.T) {
	group, err := user.LookupGroupId(strconv.Itoa(os.Getgid()))
	if err != nil {
		t.Fatal(err)
	}
	perms, err := LookupSeatEnvGroup(group.Gid)
	if err != nil || perms.GID != os.Getgid() {
		t.Fatalf("numeric group lookup: %+v %v", perms, err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "curator-proxy")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/curator-proxy")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build proxy: %v\n%s", err, out)
	}
	seat := filepath.Join(dir, "seat")
	audit := filepath.Join(dir, "audit.jsonl")
	ready := filepath.Join(seat, "ready.json")
	for _, flags := range [][]string{
		{"run", "--seat-env-group", "unknown-seat-group-for-test"}, {"run", "--ca-ttl", "1h"}, {"run", "--passthrough-ports", "65536"},
		{"exec", "--ca-ttl", "0s", "--harness", "codex", "--", "true"}, {"exec", "--passthrough-ports", "0", "--harness", "codex", "--", "true"},
	} {
		if flags[0] == "run" {
			flags = append(flags, "--seat-env-dir", seat, "--audit-log", audit)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := exec.CommandContext(ctx, bin, flags...).CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Fatalf("invalid flags %v: %v %s", flags, err, out)
		}
		for _, p := range []string{seat, audit} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid flags created %s", p)
			}
		}
	}

	profile, _ := harnessregistry.ResolveSeatProxyProfile("agy")
	operator := filepath.Join(dir, "operator")
	secretPath := filepath.Join(operator, profile.OperatorCredRelPath)
	if err := os.MkdirAll(filepath.Dir(secretPath), 0o700); err != nil {
		t.Fatal(err)
	}
	secret := []byte(`{"token":{"access_token":"fixture-only-private-access","refresh_token":"fixture-only-private-refresh"}}`)
	if err := os.WriteFile(secretPath, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/hooks/ready" || r.Header.Get("Authorization") != "Bearer "+modeATestToken {
			http.Error(w, "unexpected upstream request", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, modeATestToken)
	}))
	defer up.Close()
	cfg := modeATestPolicy(up.URL)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(policyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "--ca-ttl", "48h", "--passthrough-ports", "443,8443", "--policy", policyPath, "--operator-home", operator, "--harnesses", "agy", "--seat-env-dir", seat, "--seat-env-group", group.Name, "--ready-file", ready, "--audit-log", audit)
	cmd.Env = append(os.Environ(), "TEST_HOST_TOKEN="+modeATestToken)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	var banner json.RawMessage
	if err := json.NewDecoder(stdout).Decode(&banner); err != nil {
		t.Fatalf("ready announcement: %v", err)
	}
	meta, err := os.ReadFile(ready)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(meta), banner) {
		t.Fatal("ready.json differs from stdout")
	}
	var summary struct {
		ListenAddr   string `json:"listen_addr"`
		Capabilities map[string]struct {
			ModeAURL string `json:"mode_a_url"`
		} `json:"capabilities"`
		Env map[string]string `json:"capability_env"`
	}
	if err := json.Unmarshal(meta, &summary); err != nil {
		t.Fatal(err)
	}
	wantURL := "http://" + summary.ListenAddr + "/axiloom"
	if summary.Env["AXILOOM_DUMMY_MACRO"] != modeATestMacro || summary.Env["AXILOOM_URL"] != wantURL || summary.Capabilities["axiloom"].ModeAURL != wantURL {
		t.Fatal("ready.json missing policy exports")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", summary.Env["AXILOOM_URL"]+"/v1/hooks/ready", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+summary.Env["AXILOOM_DUMMY_MACRO"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(body) != redactedMarker {
		t.Fatalf("request with ready.json exports: status %d, body %q, error %v", resp.StatusCode, body, err)
	}
	if err := filepath.Walk(seat, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		want := os.FileMode(0o640)
		if info.IsDir() {
			want = 0o750
		}
		if info.Mode().Perm() != want || int(info.Sys().(*syscall.Stat_t).Gid) != perms.GID {
			return fmt.Errorf("wrong ownership or mode at %s (%v)", p, info.Mode())
		}
		if !info.IsDir() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, secret := range []string{modeATestToken, "fixture-only-private-access", "fixture-only-private-refresh"} {
				if bytes.Contains(data, []byte(secret)) {
					return fmt.Errorf("host credential in %s", p)
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"ca-bundle.pem", filepath.Join(profile.Name, profile.SeatCredRelPath), filepath.Join(profile.Name, profile.SeatCompanionRel), filepath.Join(profile.Name+"-app-data", filepath.Base(profile.SeatCredRelPath))} {
		if _, err := os.Stat(filepath.Join(seat, p)); err != nil {
			t.Fatal(err)
		}
	}
	after, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(secretPath)
	if err != nil || !bytes.Equal(secret, contents) || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.Sys().(*syscall.Stat_t).Gid != after.Sys().(*syscall.Stat_t).Gid {
		t.Fatal("operator credential changed")
	}
	if info, err := os.Stat(audit); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("expected private audit log")
	}
}

func TestModeALoopbackCallerAndHardeningGuards(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	src, err := NewStaticTokenSource("api", "real-secret-token-for-modea-guard")
	if err != nil {
		t.Fatal(err)
	}
	// Non-loopback cleartext HTTP upstream must fail closed.
	if _, err := NewBearerAPIRuleWithMount("api", "", []string{"/v1"}, nil, nil, "Authorization", "dummy", src, "/api", "http://remote.example.com:8080", "", ""); err == nil {
		t.Fatal("expected cleartext non-loopback http upstream refusal")
	}
	// Reserved proxy env var in macro_env_var / url_env_var must fail closed.
	if _, err := NewBearerAPIRuleWithMount("api", "", []string{"/v1"}, nil, nil, "Authorization", "dummy", src, "/api", upstream.URL, "HTTPS_PROXY", ""); err == nil {
		t.Fatal("expected reserved macro_env_var refusal")
	}
	if _, err := NewBearerAPIRuleWithMount("api", "", []string{"/v1"}, nil, nil, "Authorization", "dummy", src, "/api", upstream.URL, "", "SSL_CERT_FILE"); err == nil {
		t.Fatal("expected reserved url_env_var refusal")
	}

	rule, err := NewBearerAPIRuleWithMount("api", "", []string{"/v1"}, []string{"GET"}, nil, "Authorization", "hwproxy_dummy_api", src, "/api", upstream.URL, "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBroker(BrokerConfig{CapabilityRules: []CredentialRule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	addr, err := b.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	// Cross-origin, cross-site, and DNS-rebound Host header requests MUST all return 403.
	for _, tc := range []struct {
		name   string
		host   string
		header map[string]string
	}{
		{"origin", "", map[string]string{"Origin": "https://evil.example"}},
		{"sec_fetch_cross_site", "", map[string]string{"Sec-Fetch-Site": "cross-site"}},
		{"rebound_host", "evil.example:9999", nil},
	} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/v1/ok", nil)
		req.Header.Set("Authorization", "Bearer hwproxy_dummy_api")
		if tc.host != "" {
			req.Host = tc.host
		}
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: got status %d, want 403", tc.name, resp.StatusCode)
		}
	}
}

func TestModeAAuthHeaderAbsentMatchAndMismatch(t *testing.T) {
	const realTok = "real-axiloom-token-strict-auth-999"
	const dummyMacro = "hwproxy_dummy_axiloom"

	var upstreamCalls atomic.Int32
	var lastAuth atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		lastAuth.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/healthz", "/v1/auth/methods":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("public-ok"))
		case "/v1/query":
			if r.Header.Get("Authorization") != "Bearer "+realTok {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("query-ok"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	src, err := NewStaticTokenSource("axiloom", realTok)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := NewBearerAPIRuleWithMount(
		"axiloom", "",
		[]string{"/healthz", "/v1/auth/methods", "/v1/query"},
		[]string{"GET", "POST"},
		[]string{"DELETE"},
		"Authorization", dummyMacro, src,
		"/axiloom", upstream.URL,
		"AXILOOM_DUMMY_MACRO", "AXILOOM_URL",
	)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBroker(BrokerConfig{CapabilityRules: []CredentialRule{rule}})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	addr, err := b.StartTCP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 3 * time.Second}

	// 1. Unauthenticated discovery (/healthz, /v1/auth/methods) without Authorization: forwarded WITHOUT injecting real token!
	for _, p := range []string{"/healthz", "/v1/auth/methods"} {
		resp, err := client.Get("http://" + addr + "/axiloom" + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d, want 200", p, resp.StatusCode)
		}
		if got, _ := lastAuth.Load().(string); got != "" {
			t.Fatalf("GET %s: expected empty upstream Authorization, got %q", p, got)
		}
	}

	// 2. Protected path WITHOUT Authorization: forwarded without real token -> upstream enforces 401!
	respNoAuth, err := client.Post("http://"+addr+"/axiloom/v1/query", "application/json", bytes.NewReader([]byte(`{}`)))
	if err != nil {
		t.Fatal(err)
	}
	respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /v1/query without auth: status %d, want 401", respNoAuth.StatusCode)
	}

	// 3. Matching dummy macro: swapped with real host-RAM token -> 200!
	reqMatch, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/axiloom/v1/query", bytes.NewReader([]byte(`{}`)))
	reqMatch.Header.Set("Authorization", "Bearer "+dummyMacro)
	respMatch, err := client.Do(reqMatch)
	if err != nil {
		t.Fatal(err)
	}
	respMatch.Body.Close()
	if respMatch.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/query with dummy macro: status %d, want 200", respMatch.StatusCode)
	}

	// 4. Non-matching / forged / duplicate Authorization headers: FAIL CLOSED with 403, NEVER forwarded upstream!
	callsBefore := upstreamCalls.Load()
	for _, tc := range []struct {
		name string
		vals []string
	}{
		{"wrong_bearer", []string{"Bearer wrong_token"}},
		{"suffix_smuggle", []string{"Bearer " + dummyMacro + " extra"}},
		{"basic_scheme", []string{"Basic dXNlcjpwYXNz"}},
		{"empty_bearer", []string{"Bearer "}},
		{"duplicate_header", []string{"Bearer " + dummyMacro, "Bearer other"}},
	} {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/axiloom/v1/query", bytes.NewReader([]byte(`{}`)))
		for _, v := range tc.vals {
			req.Header.Add("Authorization", v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: status %d, want 403", tc.name, resp.StatusCode)
		}
	}
	if upstreamCalls.Load() != callsBefore {
		t.Fatalf("mismatched auth headers reached upstream (%d -> %d)", callsBefore, upstreamCalls.Load())
	}
}
