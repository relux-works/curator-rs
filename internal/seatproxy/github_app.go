package seatproxy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

func isDigitsOnly(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// GitHubAppConfig configures a host-RAM GitHub App 1-hour installation token
// minter narrowed to exact repositories and permissions.
type GitHubAppConfig struct {
	AppID          string            // numeric GitHub App ID
	InstallationID string            // numeric Installation ID
	PrivateKeyPEM  []byte            // RSA private key PEM in RAM (optional if PrivateKeyFile set)
	PrivateKeyFile string            // optional 0600 non-symlink RSA key PEM file (never reads Keychain)
	APIBaseURL     string            // default "https://api.github.com"
	Repositories   []string          // repository names (without owner) to narrow installation token
	Permissions    map[string]string // e.g. {"contents":"read"} or {"contents":"write","pull_requests":"write"}
	HTTPClient     *http.Client      // optional override (defaults to standard host routing client)
	Now            func() time.Time  // optional clock hook for deterministic refresh tests
}

// GitHubAppTokenSource mints and auto-refreshes 1-hour scoped GitHub App
// installation tokens strictly in host RAM.
type GitHubAppTokenSource struct {
	appID          string
	installationID string
	key            *rsa.PrivateKey
	apiBaseURL     string
	repositories   []string
	permissions    map[string]string
	client         *http.Client
	now            func() time.Time

	mu        sync.Mutex
	token     string
	expiresAt time.Time
	history   []string
}

// NewGitHubAppTokenSource parses the RSA key and validates the config.
func NewGitHubAppTokenSource(cfg GitHubAppConfig) (*GitHubAppTokenSource, error) {
	appID := strings.TrimSpace(cfg.AppID)
	instID := strings.TrimSpace(cfg.InstallationID)
	if !isDigitsOnly(appID) || !isDigitsOnly(instID) {
		return nil, errors.New("seatproxy: github app requires numeric app_id and installation_id")
	}
	pemBytes := cfg.PrivateKeyPEM
	if len(pemBytes) == 0 && strings.TrimSpace(cfg.PrivateKeyFile) != "" {
		p := strings.TrimSpace(cfg.PrivateKeyFile)
		var rerr error
		pemBytes, _, rerr = readBoundedFile(p, true)
		if rerr != nil {
			return nil, fmt.Errorf("seatproxy: reading github app key %s: %w", p, rerr)
		}
	}
	key, err := parseRSAPrivateKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}
	apiBase := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	parsedBase, err := url.Parse(apiBase)
	if err != nil || parsedBase.Scheme != "https" || parsedBase.Host == "" || parsedBase.User != nil || parsedBase.RawQuery != "" || parsedBase.Fragment != "" {
		return nil, fmt.Errorf("seatproxy: invalid github app api_base_url %q (must be https:// without userinfo/query/fragment)", cfg.APIBaseURL)
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var client *http.Client
	if cfg.HTTPClient == nil {
		client = &http.Client{
			Timeout:       20 * time.Second,
			Transport:     &http.Transport{Proxy: nil},
			CheckRedirect: noRedirect,
		}
	} else {
		copied := *cfg.HTTPClient
		copied.CheckRedirect = noRedirect
		client = &copied
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	repos := make([]string, 0, len(cfg.Repositories))
	for _, r := range cfg.Repositories {
		r = strings.TrimSpace(r)
		if r != "" {
			// GitHub installation API accepts repository names without "owner/".
			if _, name, ok := strings.Cut(r, "/"); ok {
				r = name
			}
			repos = append(repos, strings.TrimSuffix(r, ".git"))
		}
	}
	perms := map[string]string{}
	for k, v := range cfg.Permissions {
		perms[k] = v
	}
	return &GitHubAppTokenSource{
		appID:          appID,
		installationID: instID,
		key:            key,
		apiBaseURL:     apiBase,
		repositories:   repos,
		permissions:    perms,
		client:         client,
		now:            nowFn,
	}, nil
}

func (g *GitHubAppTokenSource) Name() string {
	return "github_app:" + g.appID + ":" + g.installationID
}

// Token returns a cached scoped installation token or mints a fresh 1-hour
// token strictly in host RAM when absent or within 5 minutes of expiry.
func (g *GitHubAppTokenSource) Token(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := g.now().UTC()
	if g.token != "" && now.Add(5*time.Minute).Before(g.expiresAt) {
		return g.token, nil
	}
	jwtStr, err := signRS256AppJWT(g.key, g.appID, now)
	if err != nil {
		return "", err
	}
	reqPayload := map[string]any{}
	if len(g.repositories) > 0 {
		reqPayload["repositories"] = g.repositories
	}
	if len(g.permissions) > 0 {
		reqPayload["permissions"] = g.permissions
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/app/installations/%s/access_tokens", g.apiBaseURL, g.installationID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+jwtStr)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := g.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("seatproxy: github app mint request failed: %w", err)
	}
	defer resp.Body.Close()

	respRaw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("seatproxy: github app mint failed (status=%d)", resp.StatusCode)
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(respRaw, &out); err != nil {
		return "", fmt.Errorf("seatproxy: parsing github app token response: %w", err)
	}
	tok := strings.TrimSpace(out.Token)
	if tok == "" {
		return "", errors.New("seatproxy: github app returned empty installation token")
	}
	exp := now.Add(1 * time.Hour)
	if strings.TrimSpace(out.ExpiresAt) != "" {
		if parsed, perr := time.Parse(time.RFC3339, strings.TrimSpace(out.ExpiresAt)); perr == nil {
			exp = parsed
		}
	}
	g.token = tok
	g.expiresAt = exp
	g.history = appendSecretBounded(g.history, tok, 4)
	return tok, nil
}

func (g *GitHubAppTokenSource) AllActiveSecrets() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]string, len(g.history))
	copy(out, g.history)
	return out
}

func parseRSAPrivateKeyPEM(pemBytes []byte) (*rsa.PrivateKey, error) {
	if len(pemBytes) == 0 {
		return nil, errors.New("seatproxy: empty github app RSA private key")
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("seatproxy: invalid PEM block for github app private key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	anyKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: parsing github app RSA private key: %w", err)
	}
	rsaKey, ok := anyKey.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("seatproxy: github app private key is not RSA")
	}
	return rsaKey, nil
}

func signRS256AppJWT(key *rsa.PrivateKey, appID string, now time.Time) (string, error) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": appID,
	})
	if err != nil {
		return "", err
	}
	pay := base64.RawURLEncoding.EncodeToString(claims)
	signingInput := hdr + "." + pay
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("seatproxy: signing github app JWT: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
