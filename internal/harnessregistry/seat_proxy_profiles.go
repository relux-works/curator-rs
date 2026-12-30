package harnessregistry

import "strings"

// ProxyAllowRule permits host-RAM credential injection strictly for Host (and
// optionally restricted to PathPrefixes when non-empty).
type ProxyAllowRule struct {
	Host         string
	PathPrefixes []string // empty = all paths on Host
}

// SeatProxyProfile declares harness-owned zero-secret proxy routing, allowlisted
// provider hosts, Mode A (BASE_URL) support, and dummy macro formats while
// keeping all harness literals strictly inside internal/harnessregistry.
type SeatProxyProfile struct {
	Name                string
	EnvID               string
	Binary              string
	ModeASupported      bool
	ModeAMount          string // e.g. "/anthropic" or "/chatgpt"
	ModeAUpstream       string // e.g. "https://api.anthropic.com"
	ModeAEnvVar         string // e.g. "ANTHROPIC_BASE_URL"
	ModeAConfigFlag     string // e.g. "chatgpt_base_url"
	ModeBSupported      bool
	AllowRules          []ProxyAllowRule
	RefreshHosts        []ProxyAllowRule // OAuth token refresh endpoints for zero-leak host-side refresh intercept
	HeaderNames         []string         // request headers eligible for macro->real substitution
	AccountIDHeader     string           // optional secondary account-id header swapped alongside bearer JWT
	TokenFileFlag       string           // CLI flag name for optional 0600 operator token file
	TokenEnvVar         string           // env var holding macro/real token
	HomeEnvVar          string
	HomeFlag            string
	AppDataEnvVar       string
	ExtraCAEnvVars      []string // optional harness-specific CA env vars populated in Mode B
	ExtraSeatEnv        map[string]string
	OperatorCredRelPath string // relative to operator $HOME (empty if token-file/env only; NEVER reads Keychain)
	SeatCredRelPath     string // relative to seat harness home where dummy file is written
	CompanionRelPath    string // optional non-secret companion file (e.g. onboarding.json)
	SeatCompanionRel    string
	MacroKind           string // "token-env" | "jwt-auth-json" | "oauth-token-json"
	MacroPrefix         string // format-preserving dummy macro prefix
	OAuthAuthMethod     string // e.g. "consumer" for oauth-token-json
	JWTAuthClaimURL     string // optional JWT namespace claim URL for jwt-auth-json
	JWTAccountIDField   string // optional account-id field inside JWT claim object
	JWTPlanTypeField    string // optional plan-type field inside JWT claim object
	AuthModeValue       string // optional auth_mode value inside seat JSON file
	APIKeyJSONField     string // optional API key null field inside seat JSON file
	MissingCredHint     string // crisp 1-line operator hint when real credential is absent
}

// DefaultSeatProxyProfiles returns the empirically verified Gate 5 zero-secret
// proxy profiles for the Step-0 3-harness matrix.
func DefaultSeatProxyProfiles() []SeatProxyProfile {
	return []SeatProxyProfile{
		{
			Name:           "claude",
			EnvID:          "claude_code",
			Binary:         "claude",
			ModeASupported: true,
			ModeAMount:     "/anthropic",
			ModeAUpstream:  "https://api.anthropic.com",
			ModeAEnvVar:    "ANTHROPIC_BASE_URL",
			ModeBSupported: true,
			AllowRules: []ProxyAllowRule{
				{Host: "api.anthropic.com"},
			},
			HeaderNames:     []string{"Authorization", "x-api-key"},
			TokenFileFlag:   "claude-token-file",
			TokenEnvVar:     "CLAUDE_CODE_OAUTH_TOKEN",
			HomeEnvVar:      "CLAUDE_CONFIG_DIR",
			MacroKind:       "token-env",
			MacroPrefix:     "sk-ant-oat01-HWPROXY-",
			MissingCredHint: "generate an OAuth token with 'claude setup-token' and pass via --claude-token-file <0600-path> or CLAUDE_CODE_OAUTH_TOKEN (Keychain is never read)",
		},
		{
			Name:            "codex",
			EnvID:           "codex_cli",
			Binary:          "codex",
			ModeASupported:  true,
			ModeAMount:      "/chatgpt",
			ModeAUpstream:   "https://chatgpt.com",
			ModeAConfigFlag: "chatgpt_base_url",
			ModeBSupported:  true,
			AllowRules: []ProxyAllowRule{
				{Host: "chatgpt.com"},
				{Host: "api.openai.com"},
			},
			RefreshHosts: []ProxyAllowRule{
				{Host: "auth.openai.com", PathPrefixes: []string{"/oauth/token"}},
			},
			HeaderNames:         []string{"Authorization"},
			AccountIDHeader:     "Chatgpt-Account-Id",
			HomeEnvVar:          "CODEX_HOME",
			ExtraCAEnvVars:      []string{"CODEX_CA_CERTIFICATE"},
			OperatorCredRelPath: ".codex/auth.json",
			SeatCredRelPath:     "auth.json",
			MacroKind:           "jwt-auth-json",
			MacroPrefix:         "hwproxy_codex_",
			JWTAuthClaimURL:     "https://api.openai.com/auth",
			JWTAccountIDField:   "chatgpt_account_id",
			JWTPlanTypeField:    "chatgpt_plan_type",
			AuthModeValue:       "chatgpt",
			APIKeyJSONField:     "OPENAI_API_KEY",
			MissingCredHint:     "sign in once on the host so ~/.codex/auth.json exists, or set --operator-home",
		},
		{
			Name:           "agy",
			EnvID:          "antigravity",
			Binary:         "agy",
			ModeASupported: false,
			ModeBSupported: true,
			AllowRules: []ProxyAllowRule{
				{Host: "daily-cloudcode-pa.googleapis.com"},
				{Host: "cloudcode-pa.googleapis.com"},
				{Host: "aicode.googleapis.com"},
				{Host: "generativelanguage.googleapis.com"},
				{Host: "www.googleapis.com", PathPrefixes: []string{"/oauth2/"}},
				{Host: "people.googleapis.com", PathPrefixes: []string{"/v1/people/"}},
			},
			RefreshHosts: []ProxyAllowRule{
				{Host: "oauth2.googleapis.com", PathPrefixes: []string{"/token"}},
			},
			HeaderNames:   []string{"Authorization"},
			HomeFlag:      "--gemini_dir",
			AppDataEnvVar: "ANTIGRAVITY_APP_DATA_DIR",
			ExtraSeatEnv: map[string]string{
				"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "true",
				"AGY_CLI_DISABLE_AUTO_UPDATE":      "true",
			},
			OperatorCredRelPath: ".gemini/antigravity-cli/antigravity-oauth-token",
			SeatCredRelPath:     "antigravity-cli/antigravity-oauth-token",
			CompanionRelPath:    ".gemini/antigravity-cli/cache/onboarding.json",
			SeatCompanionRel:    "antigravity-cli/cache/onboarding.json",
			MacroKind:           "oauth-token-json",
			MacroPrefix:         "ya29.HWPROXY_",
			OAuthAuthMethod:     "consumer",
			MissingCredHint:     "sign in once on the host so ~/.gemini/antigravity-cli/antigravity-oauth-token exists, or set --operator-home",
		},
	}
}

// ResolveSeatProxyProfile looks up a closed SeatProxyProfile by short name,
// canonical EnvID, or binary name.
func ResolveSeatProxyProfile(name string) (SeatProxyProfile, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, p := range DefaultSeatProxyProfiles() {
		if want == p.Name || want == p.EnvID || want == p.Binary || (p.Name == "claude" && want == "claude-code") {
			return p, true
		}
	}
	return SeatProxyProfile{}, false
}
