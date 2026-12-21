// Package config loads the machine configuration (Spec §7.1) and applies the
// enforced system configuration with locked keys (Spec §7.2).
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/verr"
)

// SchemaVersion is the original machine config schema. SchemaVersion2 adds
// the environments §12.1 object and registry bootstrap members, and
// SchemaVersion3 versions state-hash waiver pins. SchemaVersion5 adds the
// machine credential-store selector; all older allocated versions stay readable.
const SchemaVersion = 1

// SchemaVersion2 is the machine config schema carrying the environments
// §12.1 knobs and registry bootstrap members.
const SchemaVersion2 = 2

// SchemaVersion3 adds hash_version to state-hash secret material waivers.
const SchemaVersion3 = 3

// SchemaVersion5 is the allocated rc.7 machine credential-store carrier.
// Version 4 is not allocated as a manager-config carrier.
const SchemaVersion5 = 5

// DefaultWorktreeAliasPattern extracts checkout aliases for git worktrees.
const DefaultWorktreeAliasPattern = `[A-Z]+-[0-9]+`

// Protocol defaults for audit requests, registry snapshots, and record cache.
const (
	DefaultMaxRequestBytes          = 1_048_576
	MaximumMaxRequestBytes          = 10_485_760
	DefaultSnapshotMaxAgeSeconds    = 604_800
	DefaultSnapshotClockSkewSeconds = 300
	DefaultCacheTTLSeconds          = 3_600
	DefaultOfflineGraceSeconds      = 604_800
	maximumDurationSeconds          = 2_147_483_647
)

// DefaultAgents applies when a project declares no agents anywhere.
var DefaultAgents = []string{"codex_cli"}

// LockableKeys are the top-level keys an organization may lock from the
// system config (Spec §7.2). Operator credential selections — build_ssh
// among them — are deliberately absent and never lockable: credential
// material is operator-owned (ratified with the spec owner 2026-08-23).
var LockableKeys = map[string]bool{
	"startup_verification":                   true,
	"audit_registries":                       true,
	"disable_builtin_registries":             true,
	"allowed_sources":                        true,
	"audit":                                  true,
	"security_posture":                       true,
	"environments.overlays_allowed":          true,
	"environments.precedence":                true,
	"environments.mcp_package_allowlist":     true,
	"environments.passable_env_names":        true,
	"environments.require_current_profile":   true,
	"environments.isolation":                 true,
	"environments.transitive_system_modules": true,
	"environments.require_source_signers":    true,
	"environments.provider_directories":      true,
	"environments.permissions":               true,
	"environments.source_signers":            true,
}

var (
	revocationHashRE  = regexp.MustCompile(`^(?:sha256:)?[A-Fa-f0-9]{64}$`)
	canonicalSHA256RE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	providerIDRE      = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$`)
	registryHostRE    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	pinnedKeyRE       = regexp.MustCompile(`^(?:ed25519:)?[A-Za-z0-9+/]{43}=$`)
)

var managerKeys = map[string]bool{
	"startup_verification": true,
	"schema_version":       true, "skills_root": true, "default_agents": true,
	"preferred_locale": true, "adapter_mode": true, "worktree_alias_pattern": true,
	"projects": true, "allowed_sources": true, "audit": true,
	"security_posture": true,
	"audit_registries": true, "disable_builtin_registries": true,
	"execution": true,
	"build_ssh": true, "build_https": true,
	"script_interpreters":    true,
	"script_diagnostics_dir": true,
	"environments":           true,
	"extensions":             true,
	"runtimes":               true,
	"providers":              true,
	"attachments":            true,
	"presets":                true,
}

// ScriptInterpreterIDs is the closed identifier set the operator may bind to
// a trusted executable. It mirrors the protocol's admitted interpreters; a
// successor identifier is a specification revision, never a configuration
// value, so an unknown key here is rejected rather than carried.
var ScriptInterpreterIDs = map[string]bool{"node-v1": true, "python3-v1": true}

// Project is a registered project entry.
type Project struct {
	Alias         string
	Path          string
	Agents        []string
	ProjectAlias  string
	CheckoutAlias string
}

// Registry is a trusted audit registry entry (Spec §7.1).
type Registry struct {
	Name                string
	URL                 string
	PublicKeys          []string
	Enabled             bool
	BootstrapCheckpoint string
	MirrorGroup         string
}

// SourcePolicyRule classifies sources for cloud audit egress (Spec §12.1).
type SourcePolicyRule struct {
	Pattern string
	Class   string
}

// Audit is the audit and registry policy configuration. Backend-specific
// validation lives with the audit gate; this layer keeps the raw backends
// object.
type Audit struct {
	Enabled                  bool
	Mode                     string // advisory | strict
	FailOn                   string // off | low | medium | high | critical
	Backend                  string
	Model                    string
	AllowCloud               bool
	Backends                 map[string]any
	Grants                   []map[string]any
	Revocations              []string
	SourcePolicyClass        string // default_class
	SourcePolicyRules        []SourcePolicyRule
	RegistryPolicy           string // advisory | strict
	MaxRequestBytes          int
	SnapshotMaxAgeSeconds    int
	SnapshotClockSkewSeconds int
	CacheTTLSeconds          int
	OfflineGraceSeconds      int
}

// Execution selects the manager assurance policy. Portable is the default;
// verified is never inferred from provider availability.
type Execution struct {
	Mode                  string
	ProviderID            string
	ProviderVersion       string
	ProviderBinarySHA256  string
	ProviderTrustEvidence string
}

// Config is the effective machine configuration.
type Config struct {
	Runtimes                  map[string]RuntimeHarness
	Providers                 map[string]ProviderConfig
	StartupVerification       StartupVerification
	StartupVerificationOrigin string
	Path                      string
	// Schema is the effective schema_version: 1, 2, 3, 5, or 7.
	Schema     int
	Extensions *LauncherExtensions
	// Env is the effective environments §12.1 machine configuration with
	// the §12.1 defaults applied. A schema-1 file carries every default.
	Env Environments
	// UserIsolation preserves the machine file's explicit isolation entries
	// before system overlays. A locked isolated direction still wins as the
	// effective setting, but the environment manager uses this snapshot to
	// refuse an explicit shared request with the isolation-lock diagnostic.
	UserIsolation map[string]map[string]string
	// Locked names the manager §1 locked keys the system file enforces,
	// including environments.<key> entries.
	Locked map[string]bool
	// SystemConfigPath is the enforced system file the effective
	// configuration merged, or "" when none was present.
	SystemConfigPath     string
	SkillsRoot           string
	PreferredLocale      string
	DefaultAgents        []string
	AdapterMode          string // auto | symlink | copy
	WorktreeAliasPattern string
	Projects             map[string]Project
	Audit                Audit
	// SecurityPosture is the effective machine profile. Schema-1 machines
	// always resolve to permissive; schema-2 machines use the shipped
	// revision default unless the machine or an enforced system config sets it.
	SecurityPosture          string
	SecurityPostureSource    string
	postureSources           map[string]string
	Execution                Execution
	AllowedSources           []string
	AuditRegistries          []Registry
	DisableBuiltinRegistries bool
	// BuildSSH maps a credential scope to the operator SSH credentials that
	// cover every external build repository below it (Spec §12.2).
	BuildSSH map[string]BuildSSHCredential
	// BuildHTTPS maps a credential scope to the operator HTTPS token
	// selection that covers every external build repository below it
	// (Spec §12.2).
	BuildHTTPS map[string]BuildHTTPSCredential
	// ScriptInterpreters maps a closed script interpreter identifier
	// (node-v1, python3-v1) to the operator-trusted absolute executable
	// path the enforced script worker launches. It is the only source
	// the manager resolves an interpreter from: repository bytes, the
	// runtime store, .agents/bin, the user PATH, and manifest values
	// never select the executable (Protocol Core §4.1.1). Absent means
	// no enforced script command can launch on this machine.
	ScriptInterpreters map[string]string
	// ScriptDiagnosticsDir is the operator-selected machine-local
	// directory that receives one result-only invocation record per
	// enforced script command (at most the most recent record per
	// command). "" disables reporting. Package data can never choose
	// it: only this operator-owned machine configuration selects the
	// destination.
	ScriptDiagnosticsDir string
}

// Home returns the directory holding the config file: the machine home for
// caches, runtime, scopes.
func (c *Config) Home() string { return filepath.Dir(c.Path) }

// TrustedRegistries returns the effective registries: built-in defaults plus
// configured entries; a configured entry with the same URL overrides a
// built-in one; disabled entries drop out (Spec §7.1, §13).
func (c *Config) TrustedRegistries() []Registry {
	byURL := map[string]Registry{}
	var order []string
	if !c.DisableBuiltinRegistries {
		for _, entry := range BuiltinRegistries {
			if _, seen := byURL[entry.URL]; !seen {
				order = append(order, entry.URL)
			}
			byURL[entry.URL] = entry
		}
	}
	for _, entry := range c.AuditRegistries {
		if _, seen := byURL[entry.URL]; !seen {
			order = append(order, entry.URL)
		}
		byURL[entry.URL] = entry
	}
	var result []Registry
	for _, url := range order {
		if entry := byURL[url]; entry.Enabled {
			result = append(result, entry)
		}
	}
	return result
}

// BuiltinRegistries ships with a release; empty until a central registry key
// is pinned.
var BuiltinRegistries = []Registry{}

// Environment variable names controlling manager home and config resolution.
// CURATOR_* variables take precedence over HALIGWARD_* and ARCHON_* fallbacks.
const (
	EnvConfig             = "CURATOR_CONFIG"
	LegacyEnvConfig       = "HALIGWARD_CONFIG"
	ArchonEnvConfig       = "ARCHON_CONFIG"
	EnvHome               = "CURATOR_HOME"
	LegacyEnvHome         = "HALIGWARD_HOME"
	ArchonEnvHome         = "ARCHON_HOME"
	EnvSystemConfig       = "CURATOR_SYSTEM_CONFIG"
	LegacyEnvSystemConfig = "HALIGWARD_SYSTEM_CONFIG"
	ArchonEnvSystemConfig = "ARCHON_SYSTEM_CONFIG"
)

// UserPathSource identifies the selected user config override, or "default".
func UserPathSource() string {
	for _, key := range []string{EnvConfig, EnvHome, LegacyEnvConfig, LegacyEnvHome, ArchonEnvConfig, ArchonEnvHome} {
		if os.Getenv(key) != "" {
			return key
		}
	}
	return "default"
}

// UserPath resolves overrides and then checks default homes in migration order.
func UserPath() string {
	if source := UserPathSource(); source != "default" {
		path := expandHome(os.Getenv(source))
		if strings.HasSuffix(source, "_HOME") {
			return filepath.Join(path, "config.json")
		}
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return defaultConfigPath(filepath.Join(home, ".curator", "config.json"), filepath.Join(home, ".haligward", "config.json"), filepath.Join(home, ".archon", "config.json"))
}

// defaultConfigPath falls back only on absence. Inspection failures fail closed.
func defaultConfigPath(paths ...string) string {
	if len(paths) == 0 {
		return ""
	}
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
			return path
		}
	}
	return paths[0]
}

// Test seams (package-internal only).
var (
	fixedSystemPathsOverride []string
	allowSystemEnvOverride   = testing.Testing
)

func fixedSystemPolicyPaths() []string {
	if len(fixedSystemPathsOverride) > 0 {
		return fixedSystemPathsOverride
	}
	if runtime.GOOS == "windows" {
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return []string{
			filepath.Join(programData, "curator", "config.json"),
			filepath.Join(programData, "haligward", "config.json"),
			filepath.Join(programData, "archon", "config.json"),
		}
	}
	return []string{
		"/etc/curator/config.json",
		"/etc/haligward/config.json",
		"/etc/archon/config.json",
	}
}

func envSystemConfigOverride() string {
	for _, key := range []string{EnvSystemConfig, LegacyEnvSystemConfig, ArchonEnvSystemConfig} {
		if override := os.Getenv(key); override != "" {
			return expandHome(override)
		}
	}
	return ""
}

// inspectFixedSystemPolicies walks the compile-time fixed system policy paths
// in migration order (/etc/curator -> /etc/haligward -> /etc/archon).
// Any non-ENOENT inspection error fails closed immediately instead of silently
// downgrading to a lower-precedence path or returning absence.
func inspectFixedSystemPolicies() (path string, present bool, err error) {
	for _, candidate := range fixedSystemPolicyPaths() {
		if _, statErr := os.Stat(candidate); statErr == nil {
			return candidate, true, nil
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return candidate, false, statErr
		}
	}
	return "", false, nil
}

// SystemPath resolves the enforced system config path. Compile-time fixed
// system policies always take precedence over environment overrides, non-ENOENT
// inspection errors stay pinned to the failing path (fail-closed), and
// production builds never select environment-overridden system policy paths.
// Returns "" only when all fixed paths are proven absent and no permitted test
// override is configured.
func SystemPath() string {
	fixedPath, fixedPresent, fixedErr := inspectFixedSystemPolicies()
	if fixedErr != nil || fixedPresent {
		return fixedPath
	}
	if override := envSystemConfigOverride(); override != "" && allowSystemEnvOverride() {
		return override
	}
	return ""
}

// SystemCandidatePath includes a currently absent default system policy.
// Transactional consumers freeze its absence as well as existing policy bytes.
// Fixed system policies and inspection failures always take precedence over
// test environment overrides.
func SystemCandidatePath() string {
	fixedPath, fixedPresent, fixedErr := inspectFixedSystemPolicies()
	if fixedErr != nil || fixedPresent {
		return fixedPath
	}
	if override := envSystemConfigOverride(); override != "" && allowSystemEnvOverride() {
		return override
	}
	paths := fixedSystemPolicyPaths()
	if len(paths) == 0 {
		return ""
	}
	return paths[0]
}

// Load reads the user config, overlays the system config, and parses the
// result. warn receives locked-key override warnings.
func Load(path string, warn func(string)) (*Config, error) {
	if path == "" {
		path = UserPath()
	}
	userData, err := readObject(path)
	if err != nil {
		return nil, err
	}
	return loadObject(path, userData, warn)
}

// LoadDefault resolves the active machine config for operator tools that must
// work on an unconfigured HOME while still enforcing system policy and failing
// closed on explicit selection errors, inspection failures, or malformed JSON.
func LoadDefault(warn func(string)) (*Config, error) {
	path := UserPath()
	userData, err := readObject(path)
	if err != nil {
		if UserPathSource() == "default" && errors.Is(err, ErrConfigNotFound) {
			minimalUser := map[string]any{
				"schema_version": float64(SchemaVersion),
				"skills_root":    filepath.Join(filepath.Dir(path), "skills"),
				"projects":       map[string]any{},
			}
			return loadObject(path, minimalUser, warn)
		}
		return nil, err
	}
	return loadObject(path, userData, warn)
}

// loadObject is the ordinary loader's shared overlay/parser path. A metadata
// transaction can validate its in-memory candidate without publishing a file.
func loadObject(path string, userData map[string]any, warn func(string)) (*Config, error) {
	machineData := userData
	userIsolation := userIsolationFromConfig(userData)
	locked := map[string]bool{}
	systemPath := ""
	var systemDataForSources map[string]any

	fixedPath, fixedPresent, fixedErr := inspectFixedSystemPolicies()
	if fixedErr != nil {
		return nil, fmt.Errorf("policy_path_untrusted: inspecting fixed system config %s: %w", fixedPath, fixedErr)
	}
	envOverride := envSystemConfigOverride()
	if envOverride != "" && !allowSystemEnvOverride() {
		return nil, verr.New("system_config", "policy_path_untrusted: environment override of system policy path is refused in production")
	}
	switch {
	case fixedPresent:
		systemPath = fixedPath
	case envOverride != "":
		systemPath = envOverride
	}
	if systemPath != "" {
		systemData, err := readObject(systemPath)
		if err != nil {
			return nil, err
		}
		systemDataForSources = systemData
		merged, mergedLocked, err := applySystem(systemData, userData, systemPath, warn)
		if err != nil {
			return nil, err
		}
		userData, locked = merged, mergedLocked
	}
	cfg, err := parseConfig(userData, path, locked, machineData, systemDataForSources)
	if err != nil {
		return nil, err
	}
	cfg.SystemConfigPath = systemPath
	cfg.UserIsolation = userIsolation
	return cfg, nil
}

// userIsolationFromConfig retains valid, explicitly configured machine
// isolation entries before applySystem replaces a locked environments knob.
// A malformed value hidden by a whole-knob system lock is not interpreted as
// an explicit mode here; the effective configuration remains subject to the
// ordinary merged-config parser below.
func userIsolationFromConfig(data map[string]any) map[string]map[string]string {
	env, ok := data["environments"].(map[string]any)
	if !ok {
		return nil
	}
	raw, present := env["isolation"]
	if !present || raw == nil {
		return nil
	}
	isolation, err := parseIsolation(raw)
	if err != nil {
		return nil
	}
	return isolation
}

// applySystem overlays the system config (Spec §7.2, manager §1): locked
// keys win over the user value with a warning naming the system file;
// unlocked keys act as defaults; a locked but unset key is a configuration
// error. An environments.<key> lock replaces the machine file's knob whole
// (manager §1 rule 2); an unlocked system environments knob is the default
// the machine knob replaces whole (rule 3). It returns the merged object
// and the locked set the caller records on the effective configuration.
func applySystem(systemData, userData map[string]any, systemPath string, warn func(string)) (map[string]any, map[string]bool, error) {
	if _, present := systemData["extensions"]; present {
		return nil, nil, fmt.Errorf("extensions: launcher selections belong only to the selected machine configuration")
	}
	if _, present := systemData["runtimes"]; present {
		return nil, nil, verr.New("runtimes", "is user-owned and cannot be set by system config")
	}
	systemSchema, ok := integerValue(systemData["schema_version"])
	if !ok || (systemSchema != SchemaVersion && systemSchema != SchemaVersion2 && systemSchema != SchemaVersion5 && systemSchema != SchemaVersion7 && systemSchema != StartupVerificationSchemaVersion && systemSchema != SchemaVersion12) {
		return nil, nil, verr.New("schema_version", "system config %s requires schema_version 1, 2, 5, 7, 11, or 12", systemPath)
	}
	if raw, present := systemData["startup_verification"]; present {
		if systemSchema != StartupVerificationSchemaVersion && systemSchema != SchemaVersion12 {
			return nil, nil, fmt.Errorf("startup_verification_schema_unsupported: system startup policy requires the new carrier")
		}
		if _, err := ParseStartupVerification(raw); err != nil {
			return nil, nil, err
		}
	}
	for key := range systemData {
		if key != "locked" && !managerKeys[key] {
			return nil, nil, verr.New(key, "system config %s has unsupported field", systemPath)
		}
	}
	if rawPosture, present := systemData["security_posture"]; present {
		if systemSchema == SchemaVersion {
			return nil, nil, verr.New("security_posture", "system config %s requires schema_version 2 for security_posture", systemPath)
		}
		if posture, ok := rawPosture.(string); !ok || posture != SecurityPostureHardened {
			return nil, nil, verr.New("security_posture", "system config %s may set security_posture only to hardened", systemPath)
		}
	}
	rawLocked, _ := systemData["locked"].([]any)
	if systemData["locked"] != nil && rawLocked == nil {
		return nil, nil, verr.New("locked", "system config %s field 'locked' must be a list of strings", systemPath)
	}
	locked := map[string]bool{}
	for _, item := range rawLocked {
		key, ok := item.(string)
		if !ok {
			return nil, nil, verr.New("locked", "system config %s field 'locked' must be a list of strings", systemPath)
		}
		if strings.HasPrefix(key, "environments.") {
			if systemSchema == SchemaVersion {
				return nil, nil, verr.New("locked", "system config %s cannot lock %q under schema_version 1", systemPath, key)
			}
		} else if strings.HasPrefix(key, "environments") {
			return nil, nil, verr.New("locked", "system config %s cannot lock %q: lock the environments.<key> knob", systemPath, key)
		}
		if key == "security_posture" && systemSchema == SchemaVersion {
			return nil, nil, verr.New("locked", "system config %s cannot lock security_posture under schema_version 1", systemPath)
		}
		if !isLockableConfigKey(key) {
			return nil, nil, verr.New("locked", "system config %s cannot lock %q", systemPath, key)
		}
		if locked[key] {
			return nil, nil, verr.New("locked", "system config %s lists %q more than once", systemPath, key)
		}
		locked[key] = true
	}
	if hasConfigKey(systemData, "security_posture") && !locked["security_posture"] {
		return nil, nil, verr.New("security_posture", "system config %s must lock security_posture", systemPath)
	}
	// A system file carries only the lockable environments subset with the
	// §12.1 value grammars; isolation is lockable in either direction (§12.2).
	if rawEnv, present := systemData["environments"]; present && rawEnv != nil {
		if systemSchema == SchemaVersion {
			return nil, nil, verr.New("environments", "system config %s carries environments under schema_version 1", systemPath)
		}
		if _, err := parseSystemEnvironments(rawEnv); err != nil {
			return nil, nil, fmt.Errorf("%v (system config %s)", err, systemPath)
		}
		if locked["environments.require_source_signers"] {
			systemEnv, _ := rawEnv.(map[string]any)
			required, ok := systemEnv["require_source_signers"].(bool)
			if !ok || !required {
				return nil, nil, verr.New("environments.require_source_signers", "a system file locks require_source_signers only toward true")
			}
		}
	}
	merged := map[string]any{}
	for key, value := range userData {
		merged[key] = value
	}
	userSchema, _ := integerValue(userData["schema_version"])
	for key, value := range systemData {
		if key == "locked" || key == "schema_version" {
			continue
		}
		if key == "environments" {
			merged["environments"] = mergeSystemEnvironments(systemData, userData, locked, systemPath, warn)
			continue
		}
		if key == "providers" || key == "attachments" || key == "presets" {
			if locked[key] {
				if userValue, present := userData[key]; present && !jsonEqual(userValue, value) && warn != nil {
					warn(fmt.Sprintf("config key %q is locked by %s; the user override is ignored", key, systemPath))
				}
				merged[key] = value
			} else {
				merged[key] = mergeSystemObjectSubkeys(key, value, userData[key], locked, systemPath, warn)
			}
			continue
		}
		if locked[key] {
			if userValue, present := userData[key]; present && !jsonEqual(userValue, value) && warn != nil {
				warn(fmt.Sprintf("config key %q is locked by %s; the user override is ignored", key, systemPath))
			}
			merged[key] = value
		} else if _, present := merged[key]; !present {
			merged[key] = value
		}
	}
	for key := range locked {
		if strings.HasPrefix(key, "environments.") {
			continue
		}
		if head, tail, ok := strings.Cut(key, "."); ok && (head == "providers" || head == "attachments" || head == "presets") {
			sub, _ := systemData[head].(map[string]any)
			if sub == nil {
				return nil, nil, verr.New("locked", "system config %s locks %q but does not set it", systemPath, key)
			}
			if _, present := sub[tail]; !present {
				return nil, nil, verr.New("locked", "system config %s locks %q but does not set it", systemPath, key)
			}
			continue
		}
		if _, present := systemData[key]; !present {
			return nil, nil, verr.New("locked", "system config %s locks %q but does not set it", systemPath, key)
		}
	}
	if err := checkLockedEnvSet(systemData, locked, systemPath); err != nil {
		return nil, nil, err
	}
	// A schema-1 user file over system environments defaults carries
	// schema-2 content in the effective configuration: the locked and
	// defaulted knobs still apply (manager §1 rule 3) under the schema-2
	// parse. The file on disk keeps its declared version.
	effSchema := userSchema
	if userSchema == SchemaVersion {
		if _, userHas := userData["environments"]; !userHas {
			if _, mergedHas := merged["environments"]; mergedHas {
				effSchema = SchemaVersion2
			}
		}
	}
	if _, hasProviders := merged["providers"]; hasProviders && effSchema < SchemaVersion5 {
		effSchema = SchemaVersion5
	}
	if _, hasAttachments := merged["attachments"]; hasAttachments && effSchema < SchemaVersion5 {
		effSchema = SchemaVersion5
	}
	if _, present := merged["startup_verification"]; present && effSchema < StartupVerificationSchemaVersion {
		effSchema = StartupVerificationSchemaVersion
	}
	if _, hasPresets := merged["presets"]; hasPresets && effSchema < SchemaVersion12 {
		effSchema = SchemaVersion12
	}
	if effSchema != userSchema {
		merged["schema_version"] = float64(effSchema)
	}
	return merged, locked, nil
}

// mergeSystemEnvironments merges one environments object per manager §1
// rules 2 and 3: a locked environments.<key> replaces the machine knob
// whole with a warning when the machine knob differs; an unlocked system
// knob is a default applied only when the machine file leaves it absent; a
// machine knob never named by the system file passes through untouched.
func mergeSystemEnvironments(systemData, userData map[string]any, locked map[string]bool, systemPath string, warn func(string)) any {
	systemEnv, _ := systemData["environments"].(map[string]any)
	userEnv, _ := userData["environments"].(map[string]any)
	merged := map[string]any{}
	for key, value := range userEnv {
		merged[key] = value
	}
	if systemEnv == nil {
		return merged
	}
	for knob, value := range systemEnv {
		full := "environments." + knob
		if locked[full] {
			if knob == "source_signers" {
				systemSigners, _ := value.(map[string]any)
				userRaw, userPresent := userEnv[knob]
				userSigners, userMap := userRaw.(map[string]any)
				if userPresent && !userMap {
					// Keep a malformed machine value visible to the effective
					// parser. Per-source policy cannot safely merge it.
					merged[knob] = userRaw
					continue
				}
				mergedSigners := map[string]any{}
				for source, allowlist := range userSigners {
					mergedSigners[source] = allowlist
				}
				for source, allowlist := range systemSigners {
					if userAllowlist, present := userSigners[source]; present && !jsonEqual(userAllowlist, allowlist) && warn != nil {
						warn(fmt.Sprintf("config key %q is locked by %s; the user override is ignored", full+"."+source, systemPath))
					}
					mergedSigners[source] = allowlist
				}
				merged[knob] = mergedSigners
				continue
			}
			if userValue, present := userEnv[knob]; present && !jsonEqual(userValue, value) && warn != nil {
				warn(fmt.Sprintf("config key %q is locked by %s; the user override is ignored", full, systemPath))
			}
			merged[knob] = value
		} else if _, present := merged[knob]; !present {
			merged[knob] = value
		}
	}
	return merged
}

// checkLockedEnvSet enforces manager §1 rule 2 for environments knobs: a
// locked environments.<key> must be set by the system file.
func checkLockedEnvSet(systemData map[string]any, locked map[string]bool, systemPath string) error {
	systemEnv, _ := systemData["environments"].(map[string]any)
	for key := range locked {
		if !strings.HasPrefix(key, "environments.") {
			continue
		}
		knob := strings.TrimPrefix(key, "environments.")
		if systemEnv == nil {
			return verr.New("locked", "system config %s locks %q but does not set it", systemPath, key)
		}
		if _, present := systemEnv[knob]; !present {
			return verr.New("locked", "system config %s locks %q but does not set it", systemPath, key)
		}
	}
	return nil
}

// Parse validates a raw config object (Spec §7.1).
func Parse(data map[string]any, path string) (*Config, error) {
	return parseConfig(data, path, nil, data, nil)
}

func parseConfig(data map[string]any, path string, locked map[string]bool, machineData, systemData map[string]any) (*Config, error) {
	for key := range data {
		if !managerKeys[key] {
			return nil, verr.New("config", "unsupported top-level configuration field")
		}
	}
	schema, ok := integerValue(data["schema_version"])
	if !ok {
		return nil, verr.New("schema_version", "must be an integer")
	}
	if schema != SchemaVersion && schema != SchemaVersion2 && schema != SchemaVersion3 && schema != SchemaVersion5 && schema != SchemaVersion7 && schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
		return nil, verr.New("schema_version", "unsupported config schema_version %d; this config requires a newer tool", schema)
	}
	var runtimes map[string]RuntimeHarness
	if raw, present := data["runtimes"]; present {
		if schema != SchemaVersion5 && schema != SchemaVersion7 && schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
			return nil, verr.New("runtimes", "requires manager-config schema_version 5")
		}
		var err error
		runtimes, err = parseRuntimes(raw)
		if err != nil {
			return nil, err
		}
	}
	var providers map[string]ProviderConfig
	if raw, present := data["providers"]; present && raw != nil {
		if schema != SchemaVersion5 && schema != SchemaVersion7 && schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
			return nil, verr.New("providers", "requires manager-config schema_version 5 or higher")
		}
		var err error
		providers, err = parseProviders(raw)
		if err != nil {
			return nil, err
		}
	}
	if raw, present := data["attachments"]; present && raw != nil {
		if schema != SchemaVersion5 && schema != SchemaVersion7 && schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
			return nil, verr.New("attachments", "requires manager-config schema_version 5 or higher")
		}
		if err := validateAttachments(raw); err != nil {
			return nil, err
		}
	}
	if raw, present := data["presets"]; present && raw != nil {
		if schema != SchemaVersion12 {
			return nil, verr.New("presets", "requires manager-config schema_version 12")
		}
		if err := validatePresets(raw); err != nil {
			return nil, err
		}
	}
	var extensions *LauncherExtensions
	if raw, present := data["extensions"]; present {
		if schema != SchemaVersion7 && schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
			return nil, fmt.Errorf("extensions: requires manager-config schema_version 7")
		}
		var err error
		extensions, err = parseLauncherExtensions(raw)
		if err != nil {
			return nil, err
		}
		if extensions.GrantService != nil && schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
			return nil, fmt.Errorf("startup_verification_schema_unsupported: grant_service requires the startup policy carrier")
		}
	}
	startup := StartupVerification{Level: 3}
	startupOrigin := "default"
	if raw, present := data["startup_verification"]; present {
		if schema != StartupVerificationSchemaVersion && schema != SchemaVersion12 {
			return nil, fmt.Errorf("startup_verification_schema_unsupported: startup_verification requires the startup policy carrier")
		}
		var err error
		startup, err = ParseStartupVerification(raw)
		if err != nil {
			return nil, err
		}
		startupOrigin = "machine"
		if _, machinePresent := machineData["startup_verification"]; !machinePresent || locked["startup_verification"] {
			if _, systemPresent := systemData["startup_verification"]; systemPresent {
				startupOrigin = "system"
			}
		}
	}
	if schema == SchemaVersion && hasConfigKey(machineData, "security_posture") {
		return nil, verr.New("security_posture", "requires schema_version 2; manager-config-v1 is frozen without this field")
	}
	posture := defaultSecurityPosture(schema)
	if schema >= SchemaVersion2 {
		if rawPosture, present := data["security_posture"]; present {
			value, ok := rawPosture.(string)
			if !ok || (value != SecurityPosturePermissive && value != SecurityPostureHardened) {
				return nil, verr.New("security_posture", "must be permissive or hardened")
			}
			posture = value
		}
	}
	// A schema-1 file declares no environments object (manager §12); one
	// that carries it is rejected rather than read with its knobs ignored
	// (manager §1 rule 4). Under schema 2 an explicit null is rejected the
	// same way: the schema type is object, so null is a malformed knob
	// block, never an empty one.
	if schema == SchemaVersion {
		if _, present := data["environments"]; present {
			return nil, verr.New("environments", "requires schema_version 2; a schema-1 file declares no environments object")
		}
	} else if rawEnv, present := data["environments"]; present && rawEnv == nil {
		return nil, verr.New("environments", "must be an object")
	}
	env, err := parseEnvironmentsVersion(data["environments"], schema)
	if err != nil {
		return nil, err
	}

	skillsRoot, ok := data["skills_root"].(string)
	if !ok || skillsRoot == "" || utf8.RuneCountInString(skillsRoot) > 4096 {
		return nil, verr.New("skills_root", "requires a non-empty string")
	}

	defaultAgents := append([]string(nil), DefaultAgents...)
	if raw, present := data["default_agents"]; present {
		list, err := identifierSet(raw, "default_agents")
		if err != nil {
			return nil, err
		}
		defaultAgents = list
	}

	preferredLocale := ""
	if raw, present := data["preferred_locale"]; present && raw != nil {
		preferredLocale, ok = raw.(string)
		if !ok || !identifiers.ValidLocale(preferredLocale) {
			return nil, verr.New("preferred_locale", "must be null or a 1-64 character ASCII locale selector")
		}
	}

	adapterMode := "auto"
	if raw, present := data["adapter_mode"]; present {
		adapterMode, _ = raw.(string)
		if adapterMode != "auto" && adapterMode != "symlink" && adapterMode != "copy" {
			return nil, verr.New("adapter_mode", "must be auto, symlink, or copy")
		}
	}

	worktreePattern := DefaultWorktreeAliasPattern
	if raw, present := data["worktree_alias_pattern"]; present {
		worktreePattern, ok = raw.(string)
		if !ok || worktreePattern == "" || utf8.RuneCountInString(worktreePattern) > 1024 {
			return nil, verr.New("worktree_alias_pattern", "must be a non-empty string")
		}
		if _, err := regexp.Compile(worktreePattern); err != nil {
			return nil, verr.New("worktree_alias_pattern", "is not a valid regex: %v", err)
		}
	}

	audit, err := parseAudit(data["audit"])
	if err != nil {
		return nil, err
	}
	execution, err := parseExecution(data["execution"])
	if err != nil {
		return nil, err
	}

	var allowedSources []string
	if raw, present := data["allowed_sources"]; present {
		allowedSources, err = stringList(raw, "allowed_sources")
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, item := range allowedSources {
			if strings.TrimSpace(item) == "" || utf8.RuneCountInString(item) > 4096 || seen[item] {
				return nil, verr.New("allowed_sources", "must be a list of non-empty strings")
			}
			seen[item] = true
		}
	}

	registries, err := parseRegistries(data["audit_registries"], schema, path)
	if err != nil {
		return nil, err
	}

	buildSSH, err := parseBuildSSH(data["build_ssh"])
	if err != nil {
		return nil, err
	}

	buildHTTPS, err := parseBuildHTTPS(data["build_https"])
	if err != nil {
		return nil, err
	}

	scriptInterpreters, err := parseScriptInterpreters(data["script_interpreters"])
	if err != nil {
		return nil, err
	}

	diagnosticsDir, err := parseScriptDiagnosticsDir(data["script_diagnostics_dir"])
	if err != nil {
		return nil, err
	}

	disableBuiltin := false
	if raw, present := data["disable_builtin_registries"]; present {
		disableBuiltin, ok = raw.(bool)
		if !ok {
			return nil, verr.New("disable_builtin_registries", "must be a boolean")
		}
	}

	rawProjects, present := data["projects"]
	if !present {
		return nil, verr.New("projects", "required field")
	}
	projectsObj, ok := rawProjects.(map[string]any)
	if !ok {
		return nil, verr.New("projects", "must be an object")
	}
	projects := map[string]Project{}
	for alias, rawEntry := range projectsObj {
		label := "projects." + alias
		if !identifiers.Valid(alias) {
			return nil, verr.New("projects", "project alias %q %s", alias, identifiers.Rule)
		}
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			return nil, verr.New(label, "must be an object")
		}
		for key := range entry {
			if key != "path" && key != "agents" && key != "project_alias" && key != "checkout_alias" {
				return nil, verr.New(label, "has unsupported field %q", key)
			}
		}
		projectPath, ok := entry["path"].(string)
		if !ok || projectPath == "" || utf8.RuneCountInString(projectPath) > 4096 {
			return nil, verr.New(label+".path", "requires a non-empty string")
		}
		var agents []string
		if raw, present := entry["agents"]; present {
			agents, err = identifierSet(raw, label+".agents")
			if err != nil {
				return nil, err
			}
		}
		projectAlias := alias
		if raw, present := entry["project_alias"]; present && raw != nil {
			projectAlias, ok = raw.(string)
			if !ok || !identifiers.Valid(projectAlias) {
				return nil, verr.New(label+".project_alias", "%s when present", identifiers.Rule)
			}
		}
		checkoutAlias := alias
		if raw, present := entry["checkout_alias"]; present && raw != nil {
			checkoutAlias, ok = raw.(string)
			if !ok || !identifiers.Valid(checkoutAlias) {
				return nil, verr.New(label+".checkout_alias", "%s when present", identifiers.Rule)
			}
		}
		projects[alias] = Project{
			Alias:         alias,
			Path:          expandHome(projectPath),
			Agents:        agents,
			ProjectAlias:  projectAlias,
			CheckoutAlias: checkoutAlias,
		}
	}

	if locked == nil {
		locked = map[string]bool{}
	}
	cfg := &Config{
		StartupVerification:       startup,
		StartupVerificationOrigin: startupOrigin,
		Path:                      path,
		Schema:                    schema,
		Runtimes:                  runtimes,
		Providers:                 providers,
		Extensions:                extensions,
		Env:                       env,
		UserIsolation:             env.Isolation,
		Locked:                    locked,
		SkillsRoot:                expandHome(skillsRoot),
		PreferredLocale:           preferredLocale,
		DefaultAgents:             defaultAgents,
		AdapterMode:               adapterMode,
		WorktreeAliasPattern:      worktreePattern,
		Projects:                  projects,
		Audit:                     audit,
		Execution:                 execution,
		AllowedSources:            allowedSources,
		AuditRegistries:           registries,
		DisableBuiltinRegistries:  disableBuiltin,
		BuildSSH:                  buildSSH,
		BuildHTTPS:                buildHTTPS,
		ScriptInterpreters:        scriptInterpreters,
		ScriptDiagnosticsDir:      diagnosticsDir,
		SecurityPosture:           posture,
	}
	cfg.SecurityPostureSource = securityPostureSource(data, machineData, systemData, locked, schema)
	cfg.postureSources = securityPostureSources(data, machineData, systemData, locked)
	applyHardenedDefaults(cfg, data)
	return cfg, nil
}

func parseExecution(raw any) (Execution, error) {
	execution := Execution{Mode: "portable"}
	if raw == nil {
		return execution, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return Execution{}, verr.New("execution", "must be an object")
	}
	for key := range obj {
		if key != "mode" && key != "provider_id" && key != "provider_version" && key != "provider_binary_sha256" && key != "provider_trust_evidence" {
			return Execution{}, verr.New("execution", "has unsupported field %q", key)
		}
	}
	if rawMode, present := obj["mode"]; present {
		var ok bool
		execution.Mode, ok = rawMode.(string)
		if !ok {
			return Execution{}, verr.New("execution.mode", "must be portable or verified")
		}
		if execution.Mode != "portable" && execution.Mode != "verified" {
			return Execution{}, verr.New("execution.mode", "must be portable or verified")
		}
	}
	if rawProvider, present := obj["provider_id"]; present {
		var ok bool
		execution.ProviderID, ok = rawProvider.(string)
		if !ok || !providerIDRE.MatchString(execution.ProviderID) {
			return Execution{}, verr.New("execution.provider_id", "must be a closed provider identifier")
		}
	}
	if rawVersion, present := obj["provider_version"]; present {
		var ok bool
		execution.ProviderVersion, ok = rawVersion.(string)
		if !ok || !validProviderText(execution.ProviderVersion, 128) {
			return Execution{}, verr.New("execution.provider_version", "must be a non-empty single-line string")
		}
	}
	if rawDigest, present := obj["provider_binary_sha256"]; present {
		var ok bool
		execution.ProviderBinarySHA256, ok = rawDigest.(string)
		if !ok || !canonicalSHA256RE.MatchString(execution.ProviderBinarySHA256) {
			return Execution{}, verr.New("execution.provider_binary_sha256", "must be a canonical SHA-256 identity")
		}
	}
	if rawTrust, present := obj["provider_trust_evidence"]; present {
		var ok bool
		execution.ProviderTrustEvidence, ok = rawTrust.(string)
		if !ok || !validProviderText(execution.ProviderTrustEvidence, 512) {
			return Execution{}, verr.New("execution.provider_trust_evidence", "must be a non-empty single-line string")
		}
	}
	if execution.Mode == "portable" && (execution.ProviderID != "" || execution.ProviderVersion != "" || execution.ProviderBinarySHA256 != "" || execution.ProviderTrustEvidence != "") {
		return Execution{}, verr.New("execution.provider_id", "is forbidden in portable mode")
	}
	if execution.Mode == "verified" {
		if execution.ProviderID == "" || execution.ProviderVersion == "" || execution.ProviderTrustEvidence == "" {
			return Execution{}, verr.New("execution", "verified mode requires provider_id, provider_version, provider_binary_sha256, and provider_trust_evidence")
		}
		if !canonicalSHA256RE.MatchString(execution.ProviderBinarySHA256) {
			return Execution{}, verr.New("execution.provider_binary_sha256", "must be a canonical SHA-256 identity")
		}
		if strings.ContainsAny(execution.ProviderVersion+execution.ProviderTrustEvidence, "\x00\r\n") {
			return Execution{}, verr.New("execution", "provider version and trust evidence must be single-line strings")
		}
	}
	return execution, nil
}

// parseScriptInterpreters reads the operator-trusted interpreter bindings.
// The mapping is optional and closed: only node-v1 and python3-v1 may be
// bound, every value must be a non-empty absolute path, and a relative path
// is rejected outright because it would resolve against a working directory
// the package controls. Existence and file identity are per-invocation
// checks at the launch boundary, not parse-time facts.
func parseScriptInterpreters(raw any) (map[string]string, error) {
	if raw == nil {
		return nil, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, verr.New("script_interpreters", "must be an object")
	}
	bindings := map[string]string{}
	for identifier, value := range obj {
		label := "script_interpreters." + identifier
		if !ScriptInterpreterIDs[identifier] {
			return nil, verr.New(label, "must be one of node-v1, python3-v1")
		}
		path, ok := value.(string)
		if !ok || path == "" || utf8.RuneCountInString(path) > 4096 {
			return nil, verr.New(label, "requires a non-empty string")
		}
		expanded := expandHome(path)
		if !filepath.IsAbs(expanded) {
			return nil, verr.New(label, "must be an absolute executable path")
		}
		bindings[identifier] = expanded
	}
	return bindings, nil
}

// parseScriptDiagnosticsDir reads the operator-selected diagnostics
// destination. It is optional; when set it must be a non-empty absolute
// path, because a relative path would resolve against a working directory
// the package controls. The directory itself is created at first use.
func parseScriptDiagnosticsDir(raw any) (string, error) {
	if raw == nil {
		return "", nil
	}
	path, ok := raw.(string)
	if !ok || path == "" || utf8.RuneCountInString(path) > 4096 {
		return "", verr.New("script_diagnostics_dir", "requires a non-empty string")
	}
	expanded := expandHome(path)
	if !filepath.IsAbs(expanded) {
		return "", verr.New("script_diagnostics_dir", "must be an absolute directory path")
	}
	return expanded, nil
}

func validProviderText(value string, maximum int) bool {
	if value == "" || len(value) > maximum || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func parseAudit(raw any) (Audit, error) {
	audit := Audit{
		Mode: "advisory", FailOn: "high", Backend: "null", RegistryPolicy: "advisory",
		SourcePolicyClass: "internal", MaxRequestBytes: DefaultMaxRequestBytes,
		SnapshotMaxAgeSeconds:    DefaultSnapshotMaxAgeSeconds,
		SnapshotClockSkewSeconds: DefaultSnapshotClockSkewSeconds,
		CacheTTLSeconds:          DefaultCacheTTLSeconds, OfflineGraceSeconds: DefaultOfflineGraceSeconds,
	}
	if raw == nil {
		return audit, nil
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return Audit{}, verr.New("audit", "must be an object")
	}
	allowed := map[string]bool{
		"enabled": true, "mode": true, "fail_on": true, "backend": true, "model": true,
		"allow_cloud": true, "max_request_bytes": true, "backends": true, "grants": true,
		"revocations": true, "source_policy": true, "registry_policy": true,
		"snapshot_max_age_seconds": true, "snapshot_clock_skew_seconds": true,
		"cache_ttl_seconds": true, "offline_grace_seconds": true,
	}
	var unknown []string
	for key := range obj {
		if !allowed[key] {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return Audit{}, verr.New("audit", "has unsupported field(s): %s", strings.Join(unknown, ", "))
	}

	if raw, present := obj["enabled"]; present {
		audit.Enabled, ok = raw.(bool)
		if !ok {
			return Audit{}, verr.New("audit.enabled", "must be a boolean")
		}
	}
	if raw, present := obj["mode"]; present {
		audit.Mode, _ = raw.(string)
		if audit.Mode != "advisory" && audit.Mode != "strict" {
			return Audit{}, verr.New("audit.mode", "must be advisory or strict")
		}
	}
	if raw, present := obj["fail_on"]; present {
		audit.FailOn, _ = raw.(string)
		switch audit.FailOn {
		case "off", "low", "medium", "high", "critical":
		default:
			return Audit{}, verr.New("audit.fail_on", "must be off, low, medium, high, or critical")
		}
	}
	if raw, present := obj["backend"]; present {
		audit.Backend, _ = raw.(string)
		if audit.Backend == "" || utf8.RuneCountInString(audit.Backend) > 128 {
			return Audit{}, verr.New("audit.backend", "must be a non-empty string")
		}
	}
	if raw, present := obj["model"]; present && raw != nil {
		audit.Model, ok = raw.(string)
		if !ok || audit.Model == "" || utf8.RuneCountInString(audit.Model) > 1024 {
			return Audit{}, verr.New("audit.model", "must be a non-empty string when present")
		}
	}
	if raw, present := obj["allow_cloud"]; present {
		audit.AllowCloud, ok = raw.(bool)
		if !ok {
			return Audit{}, verr.New("audit.allow_cloud", "must be a boolean")
		}
	}
	var settingErr error
	if raw, present := obj["max_request_bytes"]; present {
		audit.MaxRequestBytes, settingErr = boundedInteger(raw, 1, MaximumMaxRequestBytes)
		if settingErr != nil {
			return Audit{}, verr.New("audit.max_request_bytes", "must be an integer between 1 and %d", MaximumMaxRequestBytes)
		}
	}
	for key, target := range map[string]*int{
		"snapshot_max_age_seconds":    &audit.SnapshotMaxAgeSeconds,
		"snapshot_clock_skew_seconds": &audit.SnapshotClockSkewSeconds,
		"cache_ttl_seconds":           &audit.CacheTTLSeconds,
		"offline_grace_seconds":       &audit.OfflineGraceSeconds,
	} {
		raw, present := obj[key]
		if !present {
			continue
		}
		minimum := 0
		if key == "snapshot_max_age_seconds" {
			minimum = 1
		}
		*target, settingErr = boundedInteger(raw, minimum, maximumDurationSeconds)
		if settingErr != nil {
			return Audit{}, verr.New("audit."+key, "must be an integer between %d and %d", minimum, maximumDurationSeconds)
		}
	}
	if raw, present := obj["backends"]; present {
		audit.Backends, ok = raw.(map[string]any)
		if !ok {
			return Audit{}, verr.New("audit.backends", "must be an object")
		}
	}
	if raw, present := obj["grants"]; present {
		list, ok := raw.([]any)
		if !ok {
			return Audit{}, verr.New("audit.grants", "must be a list of objects")
		}
		for _, item := range list {
			grant, ok := item.(map[string]any)
			if !ok {
				return Audit{}, verr.New("audit.grants", "must be a list of objects")
			}
			audit.Grants = append(audit.Grants, grant)
		}
	}
	if raw, present := obj["revocations"]; present {
		list, err := stringList(raw, "audit.revocations")
		if err != nil {
			return Audit{}, err
		}
		for index, item := range list {
			if revocationHashRE.MatchString(item) {
				continue
			}
			if strings.HasPrefix(item, "source:") && strings.TrimSpace(strings.TrimPrefix(item, "source:")) != "" {
				continue
			}
			return Audit{}, verr.New(fmt.Sprintf("audit.revocations[%d]", index), "must be a SHA256 hash or source:<pattern>")
		}
		audit.Revocations = list
	}
	if raw, present := obj["source_policy"]; present && raw != nil {
		policy, ok := raw.(map[string]any)
		if !ok {
			return Audit{}, verr.New("audit.source_policy", "must be an object")
		}
		for key := range policy {
			if key != "default_class" && key != "rules" {
				return Audit{}, verr.New("audit.source_policy", "has unsupported field %q", key)
			}
		}
		if rawClass, present := policy["default_class"]; present {
			audit.SourcePolicyClass, _ = rawClass.(string)
			if audit.SourcePolicyClass != "internal" && audit.SourcePolicyClass != "public" {
				return Audit{}, verr.New("audit.source_policy.default_class", "must be internal or public")
			}
		}
		if rawRules, present := policy["rules"]; present {
			rules, ok := rawRules.([]any)
			if !ok {
				return Audit{}, verr.New("audit.source_policy.rules", "must be a list")
			}
			for index, item := range rules {
				rule, ok := item.(map[string]any)
				if !ok {
					return Audit{}, verr.New(fmt.Sprintf("audit.source_policy.rules[%d]", index), "must be an object")
				}
				for key := range rule {
					if key != "pattern" && key != "class" {
						return Audit{}, verr.New(fmt.Sprintf("audit.source_policy.rules[%d]", index), "has unsupported field %q", key)
					}
				}
				pattern, _ := rule["pattern"].(string)
				class, _ := rule["class"].(string)
				if pattern == "" || utf8.RuneCountInString(pattern) > 4096 || (class != "internal" && class != "public") {
					return Audit{}, verr.New(fmt.Sprintf("audit.source_policy.rules[%d]", index), "requires 'pattern' and 'class' of internal or public")
				}
				audit.SourcePolicyRules = append(audit.SourcePolicyRules, SourcePolicyRule{Pattern: pattern, Class: class})
			}
		}
	}
	if raw, present := obj["registry_policy"]; present {
		audit.RegistryPolicy, _ = raw.(string)
		if audit.RegistryPolicy != "advisory" && audit.RegistryPolicy != "strict" {
			return Audit{}, verr.New("audit.registry_policy", "must be advisory or strict")
		}
	}
	return audit, nil
}

func parseRegistries(raw any, schema int, configPath string) ([]Registry, error) {
	if raw == nil {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, verr.New("audit_registries", "must be a list")
	}
	var registries []Registry
	seen := map[string]bool{}
	for index, item := range list {
		label := fmt.Sprintf("audit_registries[%d]", index)
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, verr.New(label, "must be an object")
		}
		for key := range entry {
			known := key == "name" || key == "url" || key == "public_keys" || key == "enabled"
			if schema >= SchemaVersion2 {
				known = known || key == "bootstrap_checkpoint" || key == "mirror_group"
			}
			if !known {
				return nil, verr.New(label, "has unsupported field %q", key)
			}
		}
		name, _ := entry["name"].(string)
		if !identifiers.Valid(name) {
			return nil, verr.New(label+".name", "%s", identifiers.Rule)
		}
		rawURL, _ := entry["url"].(string)
		registryURL, err := canonicalRegistryURL(rawURL)
		if err != nil {
			return nil, verr.New(label+".url", "%v", err)
		}
		if seen[registryURL] {
			return nil, verr.New(label, "duplicates url %q", registryURL)
		}
		seen[registryURL] = true
		var keys []string
		if rawKeys, present := entry["public_keys"]; present {
			var err error
			keys, err = stringList(rawKeys, label+".public_keys")
			if err != nil {
				return nil, err
			}
			seenKeys := map[string]bool{}
			for _, key := range keys {
				if !pinnedKeyRE.MatchString(key) || seenKeys[key] {
					return nil, verr.New(label+".public_keys", "must contain unique canonical Ed25519 public keys")
				}
				seenKeys[key] = true
			}
		}
		enabled := true
		if rawEnabled, present := entry["enabled"]; present {
			enabled, ok = rawEnabled.(bool)
			if !ok {
				return nil, verr.New(label+".enabled", "must be a boolean")
			}
		}
		checkpoint := ""
		if rawCheckpoint, present := entry["bootstrap_checkpoint"]; present {
			value, ok := rawCheckpoint.(string)
			if !ok || value == "" || utf8.RuneCountInString(value) > 4096 {
				return nil, verr.New(label+".bootstrap_checkpoint", "must be a path of 1 through 4096 characters")
			}
			if filepath.IsAbs(value) {
				checkpoint = filepath.Clean(value)
			} else {
				checkpoint = filepath.Join(filepath.Dir(configPath), value)
			}
			checkpoint, err = filepath.Abs(checkpoint)
			if err != nil {
				return nil, verr.New(label+".bootstrap_checkpoint", "cannot resolve path: %v", err)
			}
		}
		mirrorGroup := ""
		if rawGroup, present := entry["mirror_group"]; present {
			mirrorGroup, ok = rawGroup.(string)
			if !ok || !identifiers.Valid(mirrorGroup) {
				return nil, verr.New(label+".mirror_group", "%s", identifiers.Rule)
			}
		}
		registries = append(registries, Registry{
			Name: name, URL: registryURL, PublicKeys: keys, Enabled: enabled,
			BootstrapCheckpoint: checkpoint, MirrorGroup: mirrorGroup,
		})
	}
	return registries, nil
}

func canonicalRegistryURL(value string) (string, error) {
	if value == "" || utf8.RuneCountInString(value) > 4096 {
		return "", fmt.Errorf("must contain at most 4096 characters")
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("requires an http(s) URL with a host")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.Hostname() == "" || (scheme != "http" && scheme != "https") {
		return "", fmt.Errorf("requires an http(s) URL with a host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || strings.Contains(value, "%") {
		return "", fmt.Errorf("must not contain credentials, a query, a fragment, or percent escapes")
	}
	host := strings.ToLower(parsed.Hostname())
	address := net.ParseIP(host)
	if address == nil && (len(host) > 253 || !registryHostRE.MatchString(host)) {
		return "", fmt.Errorf("requires a portable ASCII DNS host or IP literal")
	}
	if address != nil {
		host = address.String()
	}
	if scheme == "http" {
		if host != "localhost" && (address == nil || !address.IsLoopback()) {
			return "", fmt.Errorf("plain HTTP is permitted only for an explicitly configured loopback host")
		}
	}
	if strings.Contains(parsed.Path, "//") || strings.Contains(parsed.Path, `\`) {
		return "", fmt.Errorf("path must not contain doubled separators or backslashes")
	}
	path := strings.TrimRight(parsed.Path, "/")
	for _, character := range path {
		if character > unicode.MaxASCII || unicode.IsSpace(character) || unicode.IsControl(character) {
			return "", fmt.Errorf("path must contain only printable non-space ASCII characters")
		}
	}
	for _, component := range strings.Split(strings.Trim(path, "/"), "/") {
		if component == "." || component == ".." {
			return "", fmt.Errorf("path must not contain dot segments")
		}
	}
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "" {
		authority = net.JoinHostPort(host, port)
	}
	canonical := (&url.URL{Scheme: scheme, Host: authority, Path: path}).String()
	if utf8.RuneCountInString(canonical) > 4096 {
		return "", fmt.Errorf("canonical URL exceeds 4096 characters")
	}
	return canonical, nil
}

// ErrConfigNotFound marks an absent config file (never a failed read).
var ErrConfigNotFound = errors.New("global config not found")

func readObject(path string) (map[string]any, error) {
	payload, err := os.ReadFile(path) // #nosec G304 -- config path comes from the operator
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrConfigNotFound, path)
		}
		return nil, err
	}
	if err := protocoljson.Validate(payload); err != nil {
		return nil, fmt.Errorf("malformed JSON in config %s", path)
	}
	if err := validateStartupJSON(payload); err != nil {
		return nil, err
	}
	var raw any
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("malformed JSON in config %s: %w", path, err)
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config %s must be a JSON object", path)
	}
	return obj, nil
}

func stringList(raw any, field string) ([]string, error) {
	list, ok := raw.([]any)
	if !ok {
		return nil, verr.New(field, "must be a list of strings")
	}
	values := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			return nil, verr.New(field, "must be a list of strings")
		}
		values = append(values, text)
	}
	return values, nil
}

func identifierSet(raw any, field string) ([]string, error) {
	values, err := stringList(raw, field)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, value := range values {
		if !identifiers.Valid(value) || seen[value] {
			return nil, verr.New(field, "must contain unique portable identifiers")
		}
		seen[value] = true
	}
	return values, nil
}

func integerValue(raw any) (int, bool) {
	switch value := raw.(type) {
	case int:
		return value, true
	case int64:
		if int64(int(value)) != value {
			return 0, false
		}
		return int(value), true
	case float64:
		if value != float64(int(value)) {
			return 0, false
		}
		return int(value), true
	case json.Number:
		parsed, err := value.Int64()
		if err != nil || int64(int(parsed)) != parsed {
			return 0, false
		}
		return int(parsed), true
	default:
		return 0, false
	}
}

func boundedInteger(raw any, minimum, maximum int) (int, error) {
	value, ok := integerValue(raw)
	if !ok || value < minimum || value > maximum {
		return 0, fmt.Errorf("outside range")
	}
	return value, nil
}

func jsonEqual(a, b any) bool {
	left, errA := json.Marshal(a)
	right, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(left) == string(right)
}

func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(path, "~"), "/"))
		}
	}
	return path
}
