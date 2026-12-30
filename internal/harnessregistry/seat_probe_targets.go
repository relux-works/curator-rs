package harnessregistry

import "strings"

// SeatAuthSyncFile describes one operator-to-seat credential or companion file
// copy rule (standalone 0600 regular file owned by seat, SHA-256 idempotent,
// zero symlinks).
type SeatAuthSyncFile struct {
	OperatorRelPath string // relative to operator $HOME
	SeatTargetDir   string // "home" (isolated harness home) or "app-data" (companion app-data dir)
	SeatRelPath     string // relative to SeatTargetDir
	Optional        bool   // skip quietly when absent in operator home
}

// SeatAuthSyncSpec describes experimental operator-to-seat auth synchronization
// without ever reading macOS Keychain.
type SeatAuthSyncSpec struct {
	CopyFiles        []SeatAuthSyncFile
	TokenFileFlag    string // optional CLI flag name (without leading --)
	TokenEnvVar      string // optional env var carrying a setup token
	SeatTokenRelPath string // 0600 seat-owned token file written inside isolated home
	SettingsRelPath  string // optional JSON settings file inside isolated home wiring {"env":{TokenEnvVar:...}}
	MissingTokenHint string // actionable 1-line operator hint when no token is supplied
}

// SeatProbeTarget describes the harness-owned metadata needed by
// internal/seatprobe to run zero-side-effect Step-0 OS-isolation and
// credential probes without leaking harness literals outside the registry.
type SeatProbeTarget struct {
	Name                   string
	EnvID                  string
	Binary                 string
	HomeEnvVar             string
	HomeFlag               string
	AppDataEnvVar          string
	ExtraEnv               map[string]string
	VersionArgs            []string
	AuthStatusArgs         []string
	MinimalCallArgs        []string
	LoginArgs              []string
	CredentialFiles        []string
	AuthEnvVars            []string
	BrowserPopupOnUnauth   bool
	RequiresLocalTCPListen bool
	AuthSync               SeatAuthSyncSpec
}

// DefaultSeatProbeTargets returns the canonical Step-0 3-harness probe matrix.
func DefaultSeatProbeTargets() []SeatProbeTarget {
	return []SeatProbeTarget{
		{
			Name:            "codex",
			EnvID:           "codex_cli",
			Binary:          "codex",
			HomeEnvVar:      "CODEX_HOME",
			VersionArgs:     []string{"--version"},
			AuthStatusArgs:  []string{"login", "status"},
			MinimalCallArgs: []string{"exec", "--skip-git-repo-check", "Reply with exactly OK."},
			LoginArgs:       []string{"login", "--device-auth"},
			CredentialFiles: []string{"auth.json"},
			AuthEnvVars:     []string{"OPENAI_API_KEY", "CODEX_API_KEY"},
			AuthSync: SeatAuthSyncSpec{
				CopyFiles: []SeatAuthSyncFile{
					{
						OperatorRelPath: ".codex/auth.json",
						SeatTargetDir:   "home",
						SeatRelPath:     "auth.json",
					},
				},
			},
		},
		{
			Name:            "claude",
			EnvID:           "claude_code",
			Binary:          "claude",
			HomeEnvVar:      "CLAUDE_CONFIG_DIR",
			VersionArgs:     []string{"--version"},
			AuthStatusArgs:  []string{"auth", "status"},
			MinimalCallArgs: []string{"-p", "Reply with exactly OK.", "--output-format", "text", "--no-session-persistence"},
			LoginArgs:       []string{"auth", "login"},
			CredentialFiles: []string{".oauth-token", ".credentials.json", "credentials.json"},
			AuthEnvVars:     []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"},
			AuthSync: SeatAuthSyncSpec{
				TokenFileFlag:    "claude-token-file",
				TokenEnvVar:      "CLAUDE_CODE_OAUTH_TOKEN",
				SeatTokenRelPath: ".oauth-token",
				SettingsRelPath:  "settings.json",
				MissingTokenHint: "never reads macOS Keychain; run 'claude setup-token', save to a 0600 file, and pass --claude-token-file <0600-path> (or CLAUDE_CODE_OAUTH_TOKEN env)",
			},
		},
		{
			Name:          "agy",
			EnvID:         "antigravity",
			Binary:        "agy",
			HomeFlag:      "--gemini_dir",
			AppDataEnvVar: "ANTIGRAVITY_APP_DATA_DIR",
			ExtraEnv: map[string]string{
				"AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "true",
				"AGY_CLI_DISABLE_AUTO_UPDATE":      "true",
			},
			VersionArgs:            []string{"--version"},
			AuthStatusArgs:         []string{"models"},
			MinimalCallArgs:        []string{"-p", "Reply with exactly OK.", "--output-format", "text", "--print-timeout", "20s"},
			LoginArgs:              []string{},
			CredentialFiles:        []string{"antigravity-oauth-token", "antigravity-cli/antigravity-oauth-token"},
			AuthEnvVars:            []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"},
			BrowserPopupOnUnauth:   true,
			RequiresLocalTCPListen: true,
			AuthSync: SeatAuthSyncSpec{
				CopyFiles: []SeatAuthSyncFile{
					{
						OperatorRelPath: ".gemini/antigravity-cli/antigravity-oauth-token",
						SeatTargetDir:   "app-data",
						SeatRelPath:     "antigravity-oauth-token",
					},
					{
						OperatorRelPath: ".gemini/antigravity-cli/cache/onboarding.json",
						SeatTargetDir:   "app-data",
						SeatRelPath:     "cache/onboarding.json",
						Optional:        true,
					},
					{
						OperatorRelPath: ".gemini/antigravity-cli/antigravity-oauth-token",
						SeatTargetDir:   "home",
						SeatRelPath:     "antigravity-cli/antigravity-oauth-token",
					},
					{
						OperatorRelPath: ".gemini/antigravity-cli/cache/onboarding.json",
						SeatTargetDir:   "home",
						SeatRelPath:     "antigravity-cli/cache/onboarding.json",
						Optional:        true,
					},
				},
			},
		},
	}
}

// ResolveSeatProbeTarget resolves a short name, canonical EnvID, or binary name
// to its closed SeatProbeTarget descriptor.
func ResolveSeatProbeTarget(name string) (SeatProbeTarget, bool) {
	want := strings.ToLower(strings.TrimSpace(name))
	for _, t := range DefaultSeatProbeTargets() {
		if want == t.Name || want == t.EnvID || want == t.Binary || (t.Name == "claude" && want == "claude-code") {
			return t, true
		}
	}
	return SeatProbeTarget{}, false
}
