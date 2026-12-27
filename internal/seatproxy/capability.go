package seatproxy

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// InjectMode defines how a CredentialRule substitutes a seat's dummy macro
// with a real host-RAM token on an allowlisted upstream request.
type InjectMode string

const (
	// InjectBearer replaces the seat macro inside Authorization: Bearer <macro>
	// (or another configured bearer header).
	InjectBearer InjectMode = "bearer"
	// InjectBasicGit decodes HTTP Basic auth on git smart-HTTP endpoints,
	// verifies the dummy password matches Macro, and re-encodes using
	// BasicUsername (e.g. "x-access-token" or "oauth2") and the real token.
	InjectBasicGit InjectMode = "basic_git"
	// InjectHeader replaces the seat macro inside InjectHeader (e.g.
	// PRIVATE-TOKEN, X-API-Key, or Authorization).
	InjectHeader InjectMode = "header"
)

// PolicyDecision is the structured L7 verdict recorded in host audit logs.
type PolicyDecision string

const (
	DecisionAllowInject PolicyDecision = "allow_inject"
	DecisionAllowNoSwap PolicyDecision = "allow_no_macro"
	DecisionDenyPolicy  PolicyDecision = "deny_policy"
	DecisionDenyScope   PolicyDecision = "deny_scope"
	DecisionPassthrough PolicyDecision = "passthrough"
)

// TokenSource supplies a real upstream credential strictly in host RAM.
type TokenSource interface {
	Name() string
	Token(ctx context.Context) (string, error)
	AllActiveSecrets() []string
}

// StaticTokenSource holds a host-RAM token (e.g., host FG-PAT fallback,
// GitLab PAT, or Axiloom per-seat RBAC token). When constructed via
// LoadStaticTokenFile, it supports thread-safe in-place hot-reload on backing
// 0600 file rotation while preserving last-known-good RAM state on disk errors.
type StaticTokenSource struct {
	name string

	mu                  sync.RWMutex
	token               string
	history             []string
	filePath            string
	reloadMu            sync.Mutex
	lastFingerprint     fileFingerprint
	lastForcedReload    time.Time
	forceReloadCooldown time.Duration
	clock               func() time.Time
}

// NewStaticTokenSource constructs a RAM-only TokenSource.
func NewStaticTokenSource(name, token string) (*StaticTokenSource, error) {
	t := strings.TrimSpace(token)
	if t == "" {
		return nil, fmt.Errorf("seatproxy: static token source %q requires non-empty token", name)
	}
	return &StaticTokenSource{name: name, token: t, history: []string{t}}, nil
}

// LoadStaticTokenFile loads a real token strictly from a regular 0600
// non-symlink file (NEVER reads macOS Keychain) and records its file path and
// stat fingerprint for zero-downtime hot-reload on rotation.
func LoadStaticTokenFile(name, path string) (*StaticTokenSource, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, fmt.Errorf("seatproxy: token file path required for %q", name)
	}
	raw, fp, err := readBoundedFile(p, true)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: reading token file %s: %w", p, err)
	}
	src, err := NewStaticTokenSource(name, string(raw))
	if err != nil {
		return nil, err
	}
	src.filePath = p
	src.lastFingerprint = fp
	return src, nil
}

func (s *StaticTokenSource) Name() string { return s.name }

func (s *StaticTokenSource) Token(ctx context.Context) (string, error) {
	_, _ = s.Reload(ctx, false)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.token, nil
}

// SnapshotToken returns the currently cached host-RAM token without touching disk.
func (s *StaticTokenSource) SnapshotToken() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.token
}

// Reload checks the backing 0600 token file (if any) and atomically swaps the
// host-RAM token when changed. On any stat/perm/symlink/empty error, the last
// known good token stays intact and a non-secret error code is returned.
func (s *StaticTokenSource) Reload(_ context.Context, force bool) (bool, error) {
	s.mu.RLock()
	path := s.filePath
	lastFP := s.lastFingerprint
	s.mu.RUnlock()
	if path == "" {
		return false, nil
	}
	if !force {
		curFP, err := statFingerprint(path, true)
		if err != nil {
			return false, err
		}
		if lastFP.valid && curFP == lastFP {
			return false, nil
		}
	}

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	now := time.Now()
	if s.clock != nil {
		now = s.clock()
	}
	cooldown := s.forceReloadCooldown
	if cooldown <= 0 {
		cooldown = defaultForceReloadCooldown
	}

	s.mu.RLock()
	path = s.filePath
	lastFP = s.lastFingerprint
	s.mu.RUnlock()
	if path == "" {
		return false, nil
	}

	curFP, statErr := statFingerprint(path, true)
	if statErr != nil {
		return false, statErr
	}
	statChanged := !lastFP.valid || curFP != lastFP
	if !statChanged {
		if !force {
			return false, nil
		}
		if !s.lastForcedReload.IsZero() && now.Sub(s.lastForcedReload) < cooldown {
			return false, nil
		}
		s.lastForcedReload = now
	}

	raw, readFP, err := readBoundedFile(path, true)
	if err != nil {
		return false, err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return false, &reloadFailureError{code: "empty_token"}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastFingerprint = readFP
	if tok == s.token {
		return false, nil
	}
	s.history = appendSecretBounded(s.history, s.token, 8)
	s.token = tok
	s.history = appendSecretBounded(s.history, tok, 8)
	return true, nil
}

func (s *StaticTokenSource) AllActiveSecrets() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.history))
	copy(out, s.history)
	return out
}

// DynamicTokenSource wraps a thread-safe provider function (e.g., GitLab
// scoped project/group token mint+revoke or external refresher) in host RAM.
type DynamicTokenSource struct {
	name   string
	mint   func(ctx context.Context) (string, error)
	revoke func(ctx context.Context, token string) error

	mu      sync.Mutex
	current string
	history []string
}

// NewDynamicTokenSource creates a lazy host-RAM token source with optional revoke.
func NewDynamicTokenSource(name string, mint func(context.Context) (string, error), revoke func(context.Context, string) error) (*DynamicTokenSource, error) {
	if mint == nil {
		return nil, fmt.Errorf("seatproxy: dynamic token source %q requires mint function", name)
	}
	return &DynamicTokenSource{name: name, mint: mint, revoke: revoke}, nil
}

func (d *DynamicTokenSource) Name() string { return d.name }

func (d *DynamicTokenSource) Token(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.current != "" {
		return d.current, nil
	}
	tok, err := d.mint(ctx)
	if err != nil {
		return "", err
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", fmt.Errorf("seatproxy: dynamic token source %q returned empty token", d.name)
	}
	d.current = tok
	d.history = appendSecretBounded(d.history, tok, 4)
	return tok, nil
}

// Revoke revokes the currently held token via the configured revoke callback.
func (d *DynamicTokenSource) Revoke(ctx context.Context) error {
	d.mu.Lock()
	tok := d.current
	d.current = ""
	d.mu.Unlock()
	if tok == "" || d.revoke == nil {
		return nil
	}
	return d.revoke(ctx, tok)
}

func (d *DynamicTokenSource) AllActiveSecrets() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.history))
	copy(out, d.history)
	return out
}

func appendSecretBounded(hist []string, sec string, maxN int) []string {
	if sec == "" {
		return hist
	}
	for _, h := range hist {
		if h == sec {
			return hist
		}
	}
	hist = append(hist, sec)
	if len(hist) > maxN {
		hist = hist[len(hist)-maxN:]
	}
	return hist
}

// CredentialRule declaratively binds a host-RAM TokenSource to an exact L7
// (host, path_prefix, method) capability boundary for one seat.
type CredentialRule struct {
	ModeAMount    string
	ModeAUpstream *url.URL
	MacroEnvVar   string
	URLEnvVar     string
	Provider      string
	MatchHost     string
	MatchPaths    []string
	MatchMethods  []string
	DenyPaths     []string
	DenyMethods   []string
	DenyQuerySubs []string
	InjectMode    InjectMode
	InjectHeader  string
	BasicUsername string
	Macro         string
	Source        TokenSource
	ReadOnly      bool
}

// NewGitHubRepoRules builds defense-in-depth L7 capability rules for GitHub
// git smart-HTTP (github.com) and REST API (api.github.com) strictly narrowed
// to repos. Always denies DELETE /repos/*; when readOnly is true, also denies
// git-receive-pack (push) and non-GET/HEAD API calls.
func NewGitHubRepoRules(gitHost, apiHost string, repos []string, readOnly bool, gitMacro, apiMacro string, src TokenSource) ([]CredentialRule, error) {
	if src == nil {
		return nil, errors.New("seatproxy: github rules require non-nil TokenSource")
	}
	if len(repos) == 0 {
		return nil, errors.New("seatproxy: github rules require at least one owner/repo")
	}
	if strings.TrimSpace(gitHost) == "" {
		gitHost = "github.com"
	}
	if strings.TrimSpace(apiHost) == "" {
		apiHost = "api.github.com"
	}
	if strings.TrimSpace(gitMacro) == "" {
		gitMacro = "hwproxy_dummy_git"
	}
	if strings.TrimSpace(apiMacro) == "" {
		apiMacro = "hwproxy_dummy_gh"
	}

	var gitPaths, apiPaths []string
	for _, raw := range repos {
		repo := strings.Trim(strings.TrimSpace(raw), "/")
		repo = strings.TrimSuffix(repo, ".git")
		if !validRepoSlug(repo) {
			return nil, fmt.Errorf("seatproxy: invalid github repo %q (want owner/repo)", raw)
		}
		gitPaths = append(gitPaths, "/"+repo+".git", "/"+repo)
		apiPaths = append(apiPaths, "/repos/"+repo)
	}

	gitRule := CredentialRule{
		Provider:      "github_git",
		MatchHost:     strings.ToLower(strings.TrimSpace(gitHost)),
		MatchPaths:    gitPaths,
		MatchMethods:  []string{http.MethodGet, http.MethodHead, http.MethodPost},
		InjectMode:    InjectBasicGit,
		InjectHeader:  "Authorization",
		BasicUsername: "x-access-token",
		Macro:         gitMacro,
		Source:        src,
		ReadOnly:      readOnly,
	}
	if readOnly {
		gitRule.DenyPaths = []string{"/git-receive-pack"}
		gitRule.DenyQuerySubs = []string{"service=git-receive-pack"}
	}

	apiMethods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch}
	if readOnly {
		apiMethods = []string{http.MethodGet, http.MethodHead}
	}
	apiRule := CredentialRule{
		Provider:     "github_api",
		MatchHost:    strings.ToLower(strings.TrimSpace(apiHost)),
		MatchPaths:   apiPaths,
		MatchMethods: apiMethods,
		DenyMethods:  []string{http.MethodDelete},
		InjectMode:   InjectBearer,
		InjectHeader: "Authorization",
		Macro:        apiMacro,
		Source:       src,
		ReadOnly:     readOnly,
	}

	return []CredentialRule{gitRule, apiRule}, nil
}

// NewGitLabRepoRules builds defense-in-depth L7 capability rules for GitLab
// git smart-HTTP and /api/v4/projects/<encoded> endpoints strictly narrowed
// to repos. Always denies DELETE; denies git-receive-pack and writes when
// readOnly is true.
func NewGitLabRepoRules(host string, repos []string, readOnly bool, gitMacro, apiMacro string, src TokenSource) ([]CredentialRule, error) {
	if src == nil {
		return nil, errors.New("seatproxy: gitlab rules require non-nil TokenSource")
	}
	if len(repos) == 0 {
		return nil, errors.New("seatproxy: gitlab rules require at least one group/project")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		host = "gitlab.com"
	}
	if strings.TrimSpace(gitMacro) == "" {
		gitMacro = "hwproxy_dummy_git"
	}
	if strings.TrimSpace(apiMacro) == "" {
		apiMacro = "hwproxy_dummy_gl"
	}

	var gitPaths, apiPaths []string
	for _, raw := range repos {
		repo := strings.Trim(strings.TrimSpace(raw), "/")
		repo = strings.TrimSuffix(repo, ".git")
		if !validRepoSlug(repo) {
			return nil, fmt.Errorf("seatproxy: invalid gitlab project %q", raw)
		}
		gitPaths = append(gitPaths, "/"+repo+".git", "/"+repo)
		apiPaths = append(apiPaths, "/api/v4/projects/"+url.PathEscape(repo), "/api/v4/projects/"+repo)
	}

	gitRule := CredentialRule{
		Provider:      "gitlab_git",
		MatchHost:     host,
		MatchPaths:    gitPaths,
		MatchMethods:  []string{http.MethodGet, http.MethodHead, http.MethodPost},
		InjectMode:    InjectBasicGit,
		InjectHeader:  "Authorization",
		BasicUsername: "oauth2",
		Macro:         gitMacro,
		Source:        src,
		ReadOnly:      readOnly,
	}
	if readOnly {
		gitRule.DenyPaths = []string{"/git-receive-pack"}
		gitRule.DenyQuerySubs = []string{"service=git-receive-pack"}
	}

	apiMethods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch}
	if readOnly {
		apiMethods = []string{http.MethodGet, http.MethodHead}
	}
	apiRule := CredentialRule{
		Provider:     "gitlab_api",
		MatchHost:    host,
		MatchPaths:   apiPaths,
		MatchMethods: apiMethods,
		DenyMethods:  []string{http.MethodDelete},
		InjectMode:   InjectHeader,
		InjectHeader: "PRIVATE-TOKEN",
		Macro:        apiMacro,
		Source:       src,
		ReadOnly:     readOnly,
	}

	return []CredentialRule{gitRule, apiRule}, nil
}

// NewBearerAPIRule constructs a declarative L7 capability rule for Axiloom or
// any generic HTTPS bearer/header API.
func NewBearerAPIRule(provider, host string, matchPaths, matchMethods, denyMethods []string, headerName, macro string, src TokenSource) (CredentialRule, error) {
	return NewBearerAPIRuleWithMount(provider, host, matchPaths, matchMethods, denyMethods, headerName, macro, src, "", "", "", "")
}

var envKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

var reservedSeatEnvKeys = map[string]struct{}{
	"HTTPS_PROXY":                      {},
	"HTTP_PROXY":                       {},
	"NO_PROXY":                         {},
	"SSL_CERT_FILE":                    {},
	"NODE_EXTRA_CA_CERTS":              {},
	"REQUESTS_CA_BUNDLE":               {},
	"CURL_CA_BUNDLE":                   {},
	"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": {},
	"PATH":                             {},
	"HOME":                             {},
	"LD_PRELOAD":                       {},
	"DYLD_INSERT_LIBRARIES":            {},
}

func isLoopbackUpstreamHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

// NewBearerAPIRuleWithMount optionally exposes the same policy on a local Mode A mount.
func NewBearerAPIRuleWithMount(provider, host string, matchPaths, matchMethods, denyMethods []string, headerName, macro string, src TokenSource, mount, upstream, macroEnvVar, urlEnvVar string) (CredentialRule, error) {
	if (mount == "") != (upstream == "") {
		return CredentialRule{}, errors.New("seatproxy: mount and upstream must be configured together")
	}
	for _, key := range []string{macroEnvVar, urlEnvVar} {
		if key != "" {
			if !envKey.MatchString(key) {
				return CredentialRule{}, fmt.Errorf("seatproxy: invalid environment key %q", key)
			}
			if _, reserved := reservedSeatEnvKeys[strings.ToUpper(key)]; reserved {
				return CredentialRule{}, fmt.Errorf("seatproxy: reserved environment key %q", key)
			}
		}
	}
	var target *url.URL
	if mount != "" {
		mount = strings.TrimRight(mount, "/")
		invalidChar := strings.IndexFunc(mount, func(r rune) bool {
			return unicode.IsSpace(r) || r < 0x20 || r == 0x7f
		})
		if !strings.HasPrefix(mount, "/") || mount == "/healthz" || capabilityPathTraversal(mount) || strings.ContainsAny(mount, "?#") || invalidChar >= 0 {
			return CredentialRule{}, fmt.Errorf("seatproxy: invalid capability mount %q", mount)
		}
		var err error
		target, err = url.Parse(upstream)
		if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil || target.RawQuery != "" || target.ForceQuery || strings.Contains(upstream, "#") {
			return CredentialRule{}, errors.New("seatproxy: invalid capability upstream")
		}
		if target.Scheme == "http" && !isLoopbackUpstreamHost(target.Hostname()) {
			return CredentialRule{}, fmt.Errorf("seatproxy: cleartext http upstream %q is restricted to loopback hosts", upstream)
		}
	}
	if src == nil {
		return CredentialRule{}, fmt.Errorf("seatproxy: %s rule requires non-nil TokenSource", provider)
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" && mount == "" {
		return CredentialRule{}, fmt.Errorf("seatproxy: %s rule requires MatchHost", provider)
	}
	mode := InjectBearer
	if strings.TrimSpace(headerName) == "" {
		headerName = "Authorization"
	} else if !strings.EqualFold(headerName, "Authorization") {
		mode = InjectHeader
	}
	if strings.TrimSpace(macro) == "" {
		macro = "hwproxy_dummy_" + strings.ToLower(strings.TrimSpace(provider))
	}
	return CredentialRule{
		Provider:      provider,
		ModeAMount:    mount,
		ModeAUpstream: target,
		MacroEnvVar:   macroEnvVar,
		URLEnvVar:     urlEnvVar,
		MatchHost:     host,
		MatchPaths:    matchPaths,
		MatchMethods:  matchMethods,
		DenyMethods:   denyMethods,
		InjectMode:    mode,
		InjectHeader:  headerName,
		Macro:         macro,
		Source:        src,
	}, nil
}

// BuildCapabilitySeatEnv exports only the dummy credentials and local URLs
// selected by the operator's policy.
func BuildCapabilitySeatEnv(proxyAddr string, rules []CredentialRule) map[string]string {
	env := make(map[string]string)
	for _, rule := range rules {
		key := rule.MacroEnvVar
		if key == "" && rule.ModeAMount != "" && rule.Provider != "" {
			key = SanitizeEnvIdent(rule.Provider) + "_DUMMY_MACRO"
		}
		if key != "" && rule.Macro != "" {
			env[key] = rule.Macro
		}
		if rule.ModeAMount != "" && proxyAddr != "" && rule.URLEnvVar != "" {
			env[rule.URLEnvVar] = "http://" + proxyAddr + rule.ModeAMount
		}
	}
	return env
}

// SanitizeEnvIdent converts a capability provider name into an uppercase POSIX
// environment identifier prefix (shared across seatproxy and seatprobe preflight).
func SanitizeEnvIdent(provider string) string {
	ident := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			return r
		default:
			return '_'
		}
	}, strings.TrimSpace(provider))
	if ident != "" && ident[0] >= '0' && ident[0] <= '9' {
		return "_" + ident
	}
	return ident
}

func sanitizeEnvIdent(provider string) string {
	return SanitizeEnvIdent(provider)
}

func validRepoSlug(repo string) bool {
	if repo == "" || strings.Contains(repo, "..") || strings.ContainsAny(repo, " \t\r\n?#@") {
		return false
	}
	parts := strings.Split(repo, "/")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}

// evaluateCapabilityHost evaluates all capability rules bound to host for req.
// Returns (matchedRule, decision, reason).
//   - If no CapabilityRule owns host, returns (nil, DecisionPassthrough, "").
//   - If host IS owned by >= 1 CapabilityRule, any request violating DenyMethods,
//     DenyPaths, DenyQuerySubs, MatchMethods, or outside all MatchPaths fails
//     closed with DecisionDenyPolicy or DecisionDenyScope (HTTP 403).
func evaluateCapabilityHost(rules []CredentialRule, host, reqPath, rawPath, rawQuery, method string) (*CredentialRule, PolicyDecision, string) {
	var matched *CredentialRule
	verdict := DecisionPassthrough
	var reason string
	for i := range rules {
		rule := &rules[i]
		if rule.MatchHost == "" || !strings.EqualFold(rule.MatchHost, host) {
			continue
		}
		decision, why := evaluateCapabilityRule(rule, reqPath, rawPath, rawQuery, method)
		if decision == DecisionAllowInject {
			return rule, decision, why
		}
		if matched == nil || decision == DecisionDenyPolicy {
			matched, verdict, reason = rule, decision, why
		}
	}
	return matched, verdict, reason
}

func capabilityPathTraversal(p string) bool {
	lower := strings.ToLower(p)
	return strings.Contains(p, "..") || strings.Contains(p, `\`) || strings.Contains(lower, "%2e") || strings.Contains(lower, "%5c")
}

func evaluateCapabilityRule(rule *CredentialRule, reqPath, rawPath, rawQuery, method string) (PolicyDecision, string) {
	if capabilityPathTraversal(reqPath) || capabilityPathTraversal(rawPath) {
		return DecisionDenyPolicy, "path_traversal_denied"
	}
	if !capabilityPathMatches(rule.MatchPaths, reqPath, rawPath) {
		return DecisionDenyScope, "path_outside_seat_scope"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if methodInList(method, rule.DenyMethods) {
		return DecisionDenyPolicy, "method_denied:" + method
	}
	for _, p := range rule.DenyPaths {
		if pathHasSegmentOrSuffix(reqPath, p) || pathHasSegmentOrSuffix(rawPath, p) || pathHasSegmentOrSuffix(path.Clean(reqPath), p) {
			return DecisionDenyPolicy, "path_denied:" + p
		}
	}
	if len(rule.DenyQuerySubs) > 0 && rawQuery != "" {
		unescaped, uerr := url.QueryUnescape(rawQuery)
		parsed, perr := url.ParseQuery(rawQuery)
		if uerr != nil || perr != nil {
			return DecisionDenyPolicy, "malformed_query_denied"
		}
		rawLow := strings.ToLower(rawQuery)
		unescLow := strings.ToLower(unescaped)
		for _, q := range rule.DenyQuerySubs {
			if q == "" {
				continue
			}
			qLow := strings.ToLower(q)
			if strings.Contains(rawLow, qLow) || strings.Contains(unescLow, qLow) {
				return DecisionDenyPolicy, "query_denied:" + q
			}
			for k, vals := range parsed {
				kLow := strings.ToLower(k)
				if strings.Contains(kLow, qLow) {
					return DecisionDenyPolicy, "query_denied:" + q
				}
				for _, v := range vals {
					if strings.Contains(kLow+"="+strings.ToLower(v), qLow) {
						return DecisionDenyPolicy, "query_denied:" + q
					}
				}
			}
		}
	}
	if len(rule.MatchMethods) > 0 && !methodInList(method, rule.MatchMethods) {
		return DecisionDenyPolicy, "method_not_allowed:" + method
	}
	return DecisionAllowInject, ""
}

func capabilityPathMatches(prefixes []string, reqPath, rawPath string) bool {
	if len(prefixes) == 0 {
		return true
	}
	cleanReq := path.Clean("/" + reqPath)
	candidates := []string{cleanReq, reqPath}
	if rawPath != "" {
		candidates = append(candidates, rawPath)
	}
	for _, p := range prefixes {
		if p == "" || p == "/" {
			return true
		}
		trimmed := strings.TrimRight(p, "/")
		for _, c := range candidates {
			if strings.HasSuffix(p, "/") {
				if strings.HasPrefix(c, p) {
					return true
				}
			} else if c == trimmed || strings.HasPrefix(c, trimmed+"/") {
				return true
			}
		}
	}
	return false
}

func pathHasSegmentOrSuffix(p, deny string) bool {
	if p == "" || deny == "" {
		return false
	}
	if strings.HasSuffix(p, deny) || strings.Contains(p, deny+"/") || strings.HasPrefix(p, deny) {
		return true
	}
	return false
}

func methodInList(method string, allowed []string) bool {
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), method) {
			return true
		}
	}
	return false
}

// validateModeAAuthHeader enforces strict fail-closed auth header handling on
// Mode A capability mounts:
//   - Absent auth header: allowed (forwarded without injecting the real token,
//     so unauthenticated discovery endpoints like /healthz or /v1/auth/methods
//     work cleanly while the upstream enforces 401 on protected paths).
//   - Present auth header matching rule.Macro: allowed (swapped with host-RAM token).
//   - Present auth header with any non-matching/forged/duplicate value: refused 403.
func validateModeAAuthHeader(h http.Header, rule *CredentialRule) (bool, string) {
	if rule == nil || rule.Macro == "" {
		return true, ""
	}
	hdrName := rule.InjectHeader
	if hdrName == "" {
		hdrName = "Authorization"
	}
	hdrCandidates := []string{hdrName}
	if !strings.EqualFold(hdrName, "Authorization") {
		hdrCandidates = append(hdrCandidates, "Authorization")
	}
	presentCount := 0
	for _, candidate := range hdrCandidates {
		vals := h.Values(candidate)
		if len(vals) == 0 {
			continue
		}
		presentCount++
		if len(vals) > 1 {
			return false, "auth_header_mismatch"
		}
		v := strings.TrimSpace(vals[0])
		if strings.EqualFold(candidate, "Authorization") && rule.InjectMode == InjectBearer {
			if len(v) < 7 || !strings.EqualFold(v[:7], "Bearer ") || strings.TrimSpace(v[7:]) != rule.Macro {
				return false, "auth_header_mismatch"
			}
			continue
		}
		if strings.EqualFold(candidate, "Authorization") {
			if v != rule.Macro && (len(v) < 7 || !strings.EqualFold(v[:7], "Bearer ") || strings.TrimSpace(v[7:]) != rule.Macro) {
				return false, "auth_header_mismatch"
			}
			continue
		}
		if v != rule.Macro {
			return false, "auth_header_mismatch"
		}
	}
	if presentCount > 1 {
		return false, "auth_header_mismatch"
	}
	return true, ""
}

// injectCapabilityHeader substitutes rule.Macro with the real host-RAM token
// from rule.Source strictly according to rule.InjectMode. Returns (injected, err).
func injectCapabilityHeader(ctx context.Context, h http.Header, rule *CredentialRule) (bool, error) {
	injected, _, err := injectCapabilityHeaderWithToken(ctx, h, rule)
	return injected, err
}

func injectCapabilityHeaderWithToken(ctx context.Context, h http.Header, rule *CredentialRule) (bool, string, error) {
	if rule == nil || rule.Source == nil || rule.Macro == "" {
		return false, "", nil
	}
	hdrName := rule.InjectHeader
	if hdrName == "" {
		hdrName = "Authorization"
	}

	switch rule.InjectMode {
	case InjectBasicGit:
		// Check incoming Authorization: Basic <base64(user:pass)> where pass == Macro.
		vals := h.Values(hdrName)
		for _, v := range vals {
			if len(v) < 6 || !strings.EqualFold(v[:6], "Basic ") {
				continue
			}
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:]))
			if err != nil {
				continue
			}
			userPart, passPart, ok := strings.Cut(string(decoded), ":")
			if !ok {
				continue
			}
			if passPart == rule.Macro || userPart == rule.Macro {
				realTok, terr := rule.Source.Token(ctx)
				if terr != nil {
					return false, "", terr
				}
				user := rule.BasicUsername
				if user == "" {
					user = userPart
				}
				encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + realTok))
				h.Set(hdrName, "Basic "+encoded)
				return true, realTok, nil
			}
		}
		return false, "", nil

	case InjectBearer, InjectHeader:
		// Also check Authorization fallback for GitLab/API clients sending Bearer macro.
		hdrCandidates := []string{hdrName}
		if !strings.EqualFold(hdrName, "Authorization") {
			hdrCandidates = append(hdrCandidates, "Authorization")
		}
		for _, candidate := range hdrCandidates {
			vals := h.Values(candidate)
			if len(vals) == 0 {
				continue
			}
			matched := false
			for _, v := range vals {
				if strings.Contains(v, rule.Macro) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			realTok, terr := rule.Source.Token(ctx)
			if terr != nil {
				return false, "", terr
			}
			updated := make([]string, len(vals))
			for i, v := range vals {
				updated[i] = strings.ReplaceAll(v, rule.Macro, realTok)
			}
			h.Del(candidate)
			for _, v := range updated {
				h.Add(candidate, v)
			}
			return true, realTok, nil
		}
		return false, "", nil

	default:
		return false, "", fmt.Errorf("seatproxy: unsupported inject mode %q", rule.InjectMode)
	}
}

func restoreHeaderKeys(dst, src http.Header, keys ...string) {
	for _, k := range keys {
		if k == "" {
			continue
		}
		dst.Del(k)
		for _, v := range src.Values(k) {
			dst.Add(k, v)
		}
	}
}
