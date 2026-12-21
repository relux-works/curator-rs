// Package envfragment builds and renders native v2 and managed Muse v4 objects
// (environments §10.2): the closed fragment a launcher consumes, with
// profile.lock_sha256, precedence, permissions, env, system_prompt, mcp
// (path, sorted env_names union, channel descriptor), and optional
// path_prepend. Resolution launches nothing and applies no channel; the
// fragment is data about channels. The §10.3 profile-influence boundary is
// enforced at build: variable names come only from the closed adapter
// registry. Paths stay below the manager-owned environments root; managed
// Muse additionally carries the single policy-owned file-backend literal.
package envfragment

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/protocoljson"
)

// Version is the fragment version emitted by this manager release.
const Version = "launch-env-fragment-v2"

// VersionV7 is the fragment version emitted for flag-transported managed homes
// (CIP-0033).
const VersionV7 = "launch-env-fragment-v7"

// Permissions is the resolved per-profile permission policy carried by
// launch-env-fragment-v2 (environments §10.2).
type Permissions struct {
	Mode   string `json:"mode"`
	Locked bool   `json:"locked"`
	Source string `json:"source"`
}

// SystemPrompt carries the inert §5.5 file path and the adapter's §7.3
// channel descriptors. It is present exactly when the lock carries at
// least one applicable system module for the environment.
type SystemPrompt struct {
	Path     string
	Channels []envregistry.Channel
}

// MCP carries the §5.8 file path, the sorted env_names union, and the
// adapter's §7.8 channel descriptor without semantics. It is present
// exactly when the adapter's resolved MCP set is non-empty and the
// adapter declares a channel.
type MCP struct {
	Path     string
	EnvNames []string
	Channels []envregistry.Channel
}

// CredentialStore carries effective machine policy, never package settings.
// This producer enables only Muse file and optional native agreement. Codex
// overrides remain unavailable pending qualification and strict v5 consumers.
type CredentialStore struct {
	Selection envregistry.CredentialStoreSelection
}

// RootContext is the verified Muse root surface fact, not a path or argv.
type RootContext struct {
	Exclusive bool
}

// HomeBinding carries a flag-transported managed home path (CIP-0033).
type HomeBinding struct {
	Path      string
	Transport string
}

// Fragment is one typed native v2 or Muse v4 object. This resolver omits the
// optional path_prepend member (environments §10.2).
type Fragment struct {
	Environment     string
	Profile         string
	LockSHA256      string
	Permissions     Permissions
	Winner          string
	Placement       string
	Home            *HomeBinding
	Env             map[string]string
	SystemPrompt    *SystemPrompt
	MCP             *MCP
	CredentialStore *CredentialStore
	RootContext     *RootContext
}

func (f *Fragment) version() string {
	if f.Home != nil {
		return VersionV7
	}
	if f.Environment == envregistry.Muse || f.CredentialStore != nil || f.RootContext != nil {
		return "launch-env-fragment-v4"
	}
	return Version
}

// channelObject renders one descriptor in the §7.3 grammar: flag with
// flag, argument, name exactly when argument is name, and optional with;
// config-key with key; variable with variable; file with filename. A
// system-prompt descriptor carries semantics; an MCP descriptor does not.
func channelObject(channel envregistry.Channel, semantics bool) map[string]any {
	object := map[string]any{"kind": channel.Kind}
	if semantics {
		object["semantics"] = channel.Semantics
	}
	switch channel.Kind {
	case envregistry.KindFlag:
		object["flag"] = channel.Flag
		object["argument"] = channel.Argument
		if channel.Argument == envregistry.ArgumentName {
			object["name"] = channel.Name
		}
		if len(channel.With) > 0 {
			with := make([]any, 0, len(channel.With))
			for _, flag := range channel.With {
				with = append(with, flag)
			}
			object["with"] = with
		}
	case envregistry.KindConfigKey:
		object["key"] = channel.Key
	case envregistry.KindVariable:
		object["variable"] = channel.Variable
	case envregistry.KindFile:
		object["filename"] = channel.Filename
	}
	return object
}

// Object renders the fragment as a JSON-domain value for CCJ-1 encoding.
func (f *Fragment) Object() map[string]any {
	object := map[string]any{
		"fragment":    f.version(),
		"environment": f.Environment,
		"profile":     map[string]any{"name": f.Profile, "lock_sha256": f.LockSHA256},
		"permissions": map[string]any{"mode": f.Permissions.Mode, "locked": f.Permissions.Locked, "source": f.Permissions.Source},
		"precedence":  map[string]any{"winner": f.Winner, "placement": f.Placement},
	}
	env := map[string]any{}
	for name, value := range f.Env {
		env[name] = value
	}
	object["env"] = env
	if f.Home != nil {
		object["home"] = map[string]any{"path": f.Home.Path, "transport": f.Home.Transport}
	}
	if f.CredentialStore != nil {
		object["credential_store"] = map[string]any{"selection": string(f.CredentialStore.Selection)}
	}
	if f.RootContext != nil {
		object["root_context"] = map[string]any{"exclusive": f.RootContext.Exclusive}
	}
	if f.SystemPrompt != nil {
		channels := make([]any, 0, len(f.SystemPrompt.Channels))
		for _, channel := range f.SystemPrompt.Channels {
			channels = append(channels, channelObject(channel, true))
		}
		object["system_prompt"] = map[string]any{"path": f.SystemPrompt.Path, "channels": channels}
	}
	if f.MCP != nil {
		names := make([]any, 0, len(f.MCP.EnvNames))
		for _, name := range f.MCP.EnvNames {
			names = append(names, name)
		}
		channels := make([]any, 0, len(f.MCP.Channels))
		for _, channel := range f.MCP.Channels {
			channels = append(channels, channelObject(channel, false))
		}
		object["mcp"] = map[string]any{"path": f.MCP.Path, "env_names": names, "channels": channels}
	}
	return object
}

// Canonical renders the CCJ-1 bytes without the trailing LF, so that the
// works.relux.curator.fragment-digest extension key (Decision 0013 6.4) is
// sha256: over exactly these bytes (environments §10.1).
func (f *Fragment) Canonical() ([]byte, error) {
	return protocoljson.MarshalCanonical(f.Object())
}

// JSON renders --format json: the CCJ-1 bytes followed by exactly one LF.
func (f *Fragment) JSON() ([]byte, error) {
	canonical, err := f.Canonical()
	if err != nil {
		return nil, err
	}
	return append(canonical, '\n'), nil
}

// variables lists the fragment's env members in the adapter's declared
// variable order (environments §10.1): the adapter's EnvVar first, then
// any remaining names sorted. Only the env object is rendered: channel
// paths and env_names never enter these formats, so all three formats
// stay renderings of one object and resolving one activates nothing
// (§10.2, §10.3).
func (f *Fragment) variables(adapter envregistry.Adapter) [][2]string {
	var out [][2]string
	if len(adapter.HomeVariables) > 0 {
		for _, variable := range adapter.HomeVariables {
			out = append(out, [2]string{variable[0], f.Env[variable[0]]})
		}
	}
	if value, ok := f.Env[adapter.EnvVar]; ok && len(adapter.HomeVariables) == 0 {
		out = append(out, [2]string{adapter.EnvVar, value})
	}
	rest := make([]string, 0, len(f.Env))
	for name := range f.Env {
		declared := name == adapter.EnvVar
		for _, variable := range adapter.HomeVariables {
			declared = declared || name == variable[0]
		}
		if declared {
			continue
		}
		rest = append(rest, name)
	}
	sort.Strings(rest)
	for _, name := range rest {
		out = append(out, [2]string{name, f.Env[name]})
	}
	return out
}

// EnvFormat renders --format env: one NAME=value line per fragment env
// member, LF-terminated, in the adapter's declared variable order.
func (f *Fragment) EnvFormat(adapter envregistry.Adapter) []byte {
	var out strings.Builder
	for _, variable := range f.variables(adapter) {
		out.WriteString(variable[0])
		out.WriteByte('=')
		out.WriteString(variable[1])
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

// ShellFormat renders --format shell: one POSIX export NAME='value' line
// per fragment env member with single-quote escaping. POSIX-only by design;
// automation on Windows or in PowerShell consumes --format json
// (environments §10.1).
func (f *Fragment) ShellFormat(adapter envregistry.Adapter) []byte {
	var out strings.Builder
	for _, variable := range f.variables(adapter) {
		out.WriteString("export ")
		out.WriteString(variable[0])
		out.WriteString("='")
		out.WriteString(strings.ReplaceAll(variable[1], "'", `'\''`))
		out.WriteString("'\n")
	}
	return []byte(out.String())
}

// RenderEnvFormat renders --format env or fails closed for flag-transported
// managed homes (CIP-0033) with zero output bytes.
func (f *Fragment) RenderEnvFormat(adapter envregistry.Adapter) ([]byte, error) {
	if adapter.IsFlagHome() || f.Home != nil {
		return nil, fmt.Errorf("%s: %s relocates its managed home via a CLI flag and cannot be projected to --format env; use --format json", envregistry.DiagFlagHomeUnsupported, adapter.ID)
	}
	return f.EnvFormat(adapter), nil
}

// RenderShellFormat renders --format shell or fails closed for flag-transported
// managed homes (CIP-0033) with zero output bytes.
func (f *Fragment) RenderShellFormat(adapter envregistry.Adapter) ([]byte, error) {
	if adapter.IsFlagHome() || f.Home != nil {
		return nil, fmt.Errorf("%s: %s relocates its managed home via a CLI flag and cannot be projected to --format shell; use --format json", envregistry.DiagFlagHomeUnsupported, adapter.ID)
	}
	return f.ShellFormat(adapter), nil
}

// S4 passthrough diagnostics (environments §2.1, §10.4).
const (
	// DiagPassthroughUnlisted warns, under s4-warn, for each passed
	// operator variable outside an explicitly configured
	// passable_env_names list, or for each passed variable when the knob
	// is absent. It names the variables and the knob and carries the
	// migration hint.
	DiagPassthroughUnlisted = "mcp_env_passthrough_unlisted" // #nosec G101 -- diagnostic code, not a credential
	// DiagPassthroughDropped warns, under s4-enforce, for each requested
	// name dropped from the launch allowlist. It names the variables.
	DiagPassthroughDropped = "mcp_env_passthrough_dropped" // #nosec G101 -- diagnostic code, not a credential
)

// S4Profile is one §10.3 warn-first passthrough profile: the warning
// release keeps the pre-S4 unbounded default with a warning, the flip
// release bounds an absent knob to the empty list.
type S4Profile string

const (
	// S4Warn is the warning release: an absent passable_env_names knob
	// behaves as unbounded, but every resolution that passes an
	// operator variable warns mcp_env_passthrough_unlisted.
	S4Warn S4Profile = "s4-warn"
	// S4Enforce is the flip release, the revision-1 rule: an absent
	// knob is the empty list, and unlisted requested names are dropped
	// with mcp_env_passthrough_dropped.
	S4Enforce S4Profile = "s4-enforce"
)

// ActiveS4Profile is the shipped profile: s4-warn first. A manager MUST
// ship s4-warn before s4-enforce — one release MUST NOT flip the default
// and start dropping in a single step — so the flip is a later release
// that moves this one constant.
const ActiveS4Profile = S4Warn

// MigrationHint is the §10.3 migration hint the unlisted warning carries.
const MigrationHint = "list the named variables to keep passing them after the flip"

// PassthroughVerdict is one S4 resolution: the names that reach the launch
// allowlist, the requested names outside the effective list, and the
// profile warning, if any. Reserved names are excluded before the bound
// and appear in neither list: the §2.2 exclusion is silent.
type PassthroughVerdict struct {
	Passed  []string
	Dropped []string
	Warning string
}

// EffectivePassable returns the effective passable_env_names allowlist for
// the profile: the explicitly configured list when the knob carries one,
// unbounded (nil) when the knob is explicitly null, and — when the knob
// is absent — unbounded under s4-warn, the empty list under s4-enforce.
// Nil always means unbounded, matching BoundEnvNames.
func EffectivePassable(passable []string, knobSet bool, profile S4Profile) []string {
	if knobSet {
		return passable
	}
	if profile == S4Enforce {
		return []string{}
	}
	return nil
}

// ResolvePassthrough applies the S4 profile's §10.3 bound to the
// requested names: the §2.2 reserved-name exclusion first, then the
// effective passable_env_names allowlist. knobSet distinguishes an absent
// knob (the profile default applies) from an explicit null (unbounded,
// silent under both profiles). The input must already be sorted; Passed
// and Dropped keep the requested order. Warning is "" when the profile
// is silent and otherwise starts with the diagnostic code.
func ResolvePassthrough(requested []string, passable []string, knobSet bool, profile S4Profile) PassthroughVerdict {
	effective := EffectivePassable(passable, knobSet, profile)
	verdict := PassthroughVerdict{Passed: []string{}, Dropped: []string{}}
	for _, name := range requested {
		if contextpkg.ReservedEnvName(name) {
			continue
		}
		if effective == nil {
			verdict.Passed = append(verdict.Passed, name)
			continue
		}
		allowed := false
		for _, candidate := range effective {
			if candidate == name {
				allowed = true
				break
			}
		}
		if allowed {
			verdict.Passed = append(verdict.Passed, name)
		} else {
			verdict.Dropped = append(verdict.Dropped, name)
		}
	}
	switch profile {
	case S4Enforce:
		if len(verdict.Dropped) > 0 {
			verdict.Warning = DiagPassthroughDropped + ": dropping " +
				strings.Join(verdict.Dropped, ", ") + " outside passable_env_names"
		}
	default:
		// Under s4-warn an explicitly configured list bounds silently
		// (unlisted requested names never reach Passed, so there is
		// nothing to warn about); an absent knob passes unbounded and
		// warns for each passed variable.
		if !knobSet && len(verdict.Passed) > 0 {
			verdict.Warning = DiagPassthroughUnlisted + ": passing " +
				strings.Join(verdict.Passed, ", ") +
				" with passable_env_names absent; " + MigrationHint
		}
	}
	return verdict
}

// BoundEnvNames applies the two bounds of §10.3 before the composer sees a
// name: the §2.2 reserved-name exclusion, then the lockable
// passable_env_names allowlist under the active S4 profile. A nil passable
// is read as an ABSENT knob — unbounded under s4-warn, empty under
// s4-enforce — so explicit-null callers must use ResolvePassthrough with
// knobSet. The input must already be sorted; the output keeps the order.
func BoundEnvNames(names []string, passable []string) []string {
	return ResolvePassthrough(names, passable, passable != nil, ActiveS4Profile).Passed
}

// CheckBoundary enforces the §10.3 profile-influence boundary on an
// assembled fragment: variable names come only from the closed adapter
// registry (the env member plus variable-kind channel names), and every
// path value — home env values, system_prompt.path, mcp.path — is absolute,
// carries no .. segment, and stays below the manager-owned environments
// root. Only the profile-name path segment is profile-derived.
func CheckBoundary(adapter envregistry.Adapter, envRoot string, fragment *Fragment) error {
	if fragment.Environment != adapter.ID {
		return fmt.Errorf("fragment environment disagrees with adapter")
	}
	if adapter.IsFlagHome() {
		return checkFlagHomeBoundary(adapter, envRoot, fragment)
	}
	if fragment.Home != nil {
		return fmt.Errorf("fragment home is admitted only for flag-transported environments")
	}
	if fragment.RootContext != nil && (adapter.ID != envregistry.Muse || !fragment.RootContext.Exclusive) {
		return fmt.Errorf("fragment root_context is only an exclusive Muse fact")
	}
	if adapter.ID != envregistry.Muse && fragment.CredentialStore != nil && fragment.CredentialStore.Selection != envregistry.CredentialStoreNative {
		return fmt.Errorf("%s: non-native successor delivery is not qualified", envregistry.DiagCodexSettingsUnsupported)
	}
	allowed := map[string]bool{adapter.EnvVar: true}
	for _, variable := range adapter.HomeVariables {
		allowed[variable[0]] = true
	}
	if adapter.ID == envregistry.Muse {
		if fragment.CredentialStore == nil || fragment.CredentialStore.Selection != envregistry.CredentialStoreFile || fragment.Env["TBH_CREDENTIAL_BACKEND"] != "file" {
			return fmt.Errorf("%s: managed Muse requires effective file policy and TBH_CREDENTIAL_BACKEND=file", envregistry.DiagCredentialStoreUnsupported)
		}
		allowed["TBH_CREDENTIAL_BACKEND"] = true
		if fragment.SystemPrompt != nil || fragment.MCP != nil {
			return fmt.Errorf("muse channels are unverified")
		}
		config := fragment.Env["XDG_CONFIG_HOME"]
		parent := filepath.Dir(config)
		for _, variable := range adapter.HomeVariables {
			if fragment.Env[variable[0]] != filepath.Join(parent, variable[1]) {
				return fmt.Errorf("muse variable %s does not name its declared parent", variable[0])
			}
		}
	}
	collect := func(channels []envregistry.Channel) {
		for _, channel := range channels {
			if channel.Kind == envregistry.KindVariable {
				allowed[channel.Variable] = true
			}
		}
	}
	if fragment.SystemPrompt != nil {
		collect(fragment.SystemPrompt.Channels)
	}
	if fragment.MCP != nil {
		collect(fragment.MCP.Channels)
	}
	checkPath := func(label, value string) error {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("fragment %s %q is not absolute", label, value)
		}
		for _, segment := range strings.Split(filepath.ToSlash(value), "/") {
			if segment == ".." {
				return fmt.Errorf("fragment %s %q carries a .. segment", label, value)
			}
		}
		root := filepath.Clean(envRoot)
		if value != root && !strings.HasPrefix(value, root+string(filepath.Separator)) {
			return fmt.Errorf("fragment %s %q is outside the environments root", label, value)
		}
		return nil
	}
	for name, value := range fragment.Env {
		if !allowed[name] {
			return fmt.Errorf("fragment variable %q is not registry-declared for %s", name, adapter.ID)
		}
		if adapter.ID == envregistry.Muse && name == "TBH_CREDENTIAL_BACKEND" {
			continue // The single policy-owned literal; all remaining values are paths.
		}
		if err := checkPath("env "+name, value); err != nil {
			return err
		}
	}
	if fragment.SystemPrompt != nil {
		if err := checkPath("system_prompt.path", fragment.SystemPrompt.Path); err != nil {
			return err
		}
	}
	if fragment.MCP != nil {
		if err := checkPath("mcp.path", fragment.MCP.Path); err != nil {
			return err
		}
	}
	return nil
}

// checkFlagHomeBoundary enforces the CIP-0033 launch-env-fragment-v7 boundary
// for flag-transported managed homes.
func checkFlagHomeBoundary(adapter envregistry.Adapter, envRoot string, fragment *Fragment) error {
	if fragment.RootContext != nil {
		return fmt.Errorf("flag-transported fragments carry no root_context member")
	}
	if fragment.SystemPrompt != nil {
		return fmt.Errorf("flag-transported environment %s carries no system-prompt channel", adapter.ID)
	}
	if fragment.Home == nil || fragment.Home.Transport != envregistry.HomeTransportFlag {
		return fmt.Errorf("flag-transported environment %s requires home with transport flag", adapter.ID)
	}
	checkPath := func(label, value string) error {
		if !filepath.IsAbs(value) {
			return fmt.Errorf("fragment %s %q is not absolute", label, value)
		}
		for _, segment := range strings.Split(filepath.ToSlash(value), "/") {
			if segment == ".." {
				return fmt.Errorf("fragment %s %q carries a .. segment", label, value)
			}
		}
		if filepath.Clean(value) != value {
			return fmt.Errorf("fragment %s %q is not clean", label, value)
		}
		root := filepath.Clean(envRoot)
		if value != root && !strings.HasPrefix(value, root+string(filepath.Separator)) {
			return fmt.Errorf("fragment %s %q is outside the environments root", label, value)
		}
		return nil
	}
	if err := checkPath("home.path", fragment.Home.Path); err != nil {
		return err
	}
	if adapter.ForbiddenHomeBasename != "" && filepath.Base(fragment.Home.Path) == adapter.ForbiddenHomeBasename {
		return fmt.Errorf("fragment home.path basename must not be %s", adapter.ForbiddenHomeBasename)
	}
	if adapter.ForcedCredentialStore != "" {
		if fragment.CredentialStore == nil {
			return fmt.Errorf("%s: managed %s requires a credential_store selection", envregistry.DiagCredentialStoreUnsupported, adapter.ID)
		}
		switch fragment.CredentialStore.Selection {
		case adapter.ForcedCredentialStore:
			if adapter.ForcedCredentialEnvVar != "" {
				if len(fragment.Env) != 1 || fragment.Env[adapter.ForcedCredentialEnvVar] != adapter.ForcedCredentialEnvValue {
					return fmt.Errorf("%s: managed %s requires env exactly %s=%s", envregistry.DiagCredentialStoreUnsupported, adapter.ID, adapter.ForcedCredentialEnvVar, adapter.ForcedCredentialEnvValue)
				}
			} else if len(fragment.Env) != 0 {
				return fmt.Errorf("%s: managed %s declares no env variables", envregistry.DiagCredentialStoreUnsupported, adapter.ID)
			}
		case envregistry.CredentialStoreKeychain:
			if !adapter.SupportsKeychainStore || len(fragment.Env) != 0 {
				return fmt.Errorf("%s: managed %s keychain selection requires keychain support and empty env", envregistry.DiagCredentialStoreUnsupported, adapter.ID)
			}
		default:
			return fmt.Errorf("%s: managed %s does not support credential store %s", envregistry.DiagCredentialStoreUnsupported, adapter.ID, fragment.CredentialStore.Selection)
		}
	} else if len(fragment.Env) != 0 {
		return fmt.Errorf("flag-transported environment %s declares no env variables", adapter.ID)
	}
	if fragment.MCP != nil {
		if adapter.MCP == nil || adapter.MCP.Kind != envregistry.KindFile {
			return fmt.Errorf("environment %s declares no file-kind MCP channel", adapter.ID)
		}
		expectedMCP := filepath.Join(fragment.Home.Path, filepath.FromSlash(adapter.MCP.Filename))
		if fragment.MCP.Path != expectedMCP {
			return fmt.Errorf("fragment mcp.path %q must equal %q", fragment.MCP.Path, expectedMCP)
		}
		if err := checkPath("mcp.path", fragment.MCP.Path); err != nil {
			return err
		}
		if len(fragment.MCP.Channels) != 1 || fragment.MCP.Channels[0].Kind != envregistry.KindFile || fragment.MCP.Channels[0].Filename != adapter.MCP.Filename {
			return fmt.Errorf("fragment mcp channel must be file %s", adapter.MCP.Filename)
		}
		for _, envName := range fragment.MCP.EnvNames {
			if adapter.ForbidsMCPEnvName(envName) {
				return fmt.Errorf("fragment mcp.env_names forbids %q for %s", envName, adapter.ID)
			}
		}
	}
	return nil
}
