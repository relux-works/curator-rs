package config

import (
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/curator-rs/internal/verr"
)

// SchemaVersion12 is the machine config schema introducing the declarative
// providers.* subsystem registry (SPEC-007). Existing v5/v7/v11 configs MAY
// also carry providers.* seamlessly so zero-config and upgraded hosts incur
// zero friction.
const SchemaVersion12 = 12

// Closed 5-role provider identifiers (SPEC-007 HW-PROV-002).
const (
	ProviderRoleRuntimeProvider = "runtime_provider"
	ProviderRoleSessionHost     = "session_host"
	ProviderRoleSeatProvider    = "seat_provider"
	ProviderRoleCapabilityProxy = "capability_proxy"
	ProviderRoleEgressFirewall  = "egress_firewall"
)

// DefaultProviderTimeoutSeconds is the default subprocess deadline per role.
const (
	DefaultProviderTimeoutSeconds = 30
	MinProviderTimeoutSeconds     = 1
	MaxProviderTimeoutSeconds     = 300
)

// ProviderRoleSpec describes a closed provider role's defaults and env binding.
type ProviderRoleSpec struct {
	Role              string
	EnvVar            string
	DefaultExecutable string
	Description       string
}

// ProviderRoleCatalog is the authoritative closed set of 5 pluggable provider roles.
var ProviderRoleCatalog = []ProviderRoleSpec{
	{
		Role:              ProviderRoleRuntimeProvider,
		EnvVar:            "CURATOR_RUNTIME_PROVIDER",
		DefaultExecutable: "curator-runtime",
		Description:       "External runtime adapter & launch-spec compiler (runtime-provider/v1)",
	},
	{
		Role:              ProviderRoleSessionHost,
		EnvVar:            "CURATOR_SESSION_HOST",
		DefaultExecutable: "curator-host",
		Description:       "External supervised session host & runner (session-host/v1)",
	},
	{
		Role:              ProviderRoleSeatProvider,
		EnvVar:            "CURATOR_SEAT_PROVIDER",
		DefaultExecutable: "curator-seat",
		Description:       "OS-isolated zero-secret agent seat provider (seat-provider/v1)",
	},
	{
		Role:              ProviderRoleCapabilityProxy,
		EnvVar:            "CURATOR_CAPABILITY_PROXY",
		DefaultExecutable: "curator-proxy",
		Description:       "Host-side zero-secret capability proxy & sign.sock (curator-proxy-policy/v1)",
	},
	{
		Role:              ProviderRoleEgressFirewall,
		EnvVar:            "CURATOR_EGRESS_FIREWALL",
		DefaultExecutable: "curator-firewall",
		Description:       "Per-seat egress firewall planner/renderer (egress-firewall/v1)",
	},
}

// ProviderConfig is one declarative provider binding under config.json "providers".
type ProviderConfig struct {
	Executable     string            `json:"executable"`
	Args           []string          `json:"args,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Enabled        *bool             `json:"enabled,omitempty"`
}

// IsEnabled reports whether this provider entry is enabled (defaults to true when omitted).
func (p ProviderConfig) IsEnabled() bool {
	if p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

// EffectiveTimeoutSeconds returns the configured timeout or DefaultProviderTimeoutSeconds.
func (p ProviderConfig) EffectiveTimeoutSeconds() int {
	if p.TimeoutSeconds <= 0 {
		return DefaultProviderTimeoutSeconds
	}
	return p.TimeoutSeconds
}

// ProviderRoles returns all closed role identifiers in deterministic order.
func ProviderRoles() []string {
	out := make([]string, 0, len(ProviderRoleCatalog))
	for _, s := range ProviderRoleCatalog {
		out = append(out, s.Role)
	}
	return out
}

// LookupProviderRole returns the closed spec for role.
func LookupProviderRole(role string) (ProviderRoleSpec, bool) {
	role = strings.TrimSpace(role)
	for _, s := range ProviderRoleCatalog {
		if s.Role == role {
			return s, true
		}
	}
	return ProviderRoleSpec{}, false
}

// ValidateProviderExecutable checks that exe is a safe bare command name or
// normalized path without parent-directory traversal or shell metacharacters.
func ValidateProviderExecutable(exe string) error {
	if !utf8.ValidString(exe) || exe == "" || strings.TrimSpace(exe) != exe || utf8.RuneCountInString(exe) > 512 {
		return verr.New("executable", "invalid_provider_executable: must be a non-empty trimmed path or command name")
	}
	for _, r := range exe {
		if r == 0 || unicode.IsControl(r) {
			return verr.New("executable", "invalid_provider_executable: control characters are forbidden")
		}
		if strings.ContainsRune(";&|`$<>\"'*?[]{}()!\n\r", r) {
			return verr.New("executable", "invalid_provider_executable: shell metacharacters are forbidden")
		}
	}
	// Reject any parent-directory traversal component ("..") in relative or absolute paths.
	cleaned := filepath.ToSlash(exe)
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return verr.New("executable", "invalid_provider_executable: parent directory traversal (..) is forbidden")
		}
	}
	return nil
}

func parseProviders(raw any) (map[string]ProviderConfig, error) {
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil, verr.New("providers", "must be an object")
	}
	result := make(map[string]ProviderConfig, len(obj))
	for role, value := range obj {
		if _, ok := LookupProviderRole(role); !ok {
			return nil, verr.New("providers", "unknown_provider_role: unsupported provider role %q", role)
		}
		label := "providers." + role
		entry, ok := value.(map[string]any)
		if !ok || entry == nil {
			return nil, verr.New(label, "must be an object")
		}
		for key := range entry {
			if !containsString([]string{"executable", "args", "timeout_seconds", "env", "enabled"}, key) {
				return nil, verr.New(label, "has unsupported field %q", key)
			}
		}
		var pc ProviderConfig
		rawExe, hasExe := entry["executable"]
		if !hasExe {
			return nil, verr.New(label+".executable", "is required")
		}
		exe, ok := rawExe.(string)
		if !ok {
			return nil, verr.New(label+".executable", "must be a string")
		}
		if err := ValidateProviderExecutable(exe); err != nil {
			return nil, verr.New(label+".executable", "%s", err.Error())
		}
		pc.Executable = exe

		if v, present := entry["enabled"]; present {
			b, yes := v.(bool)
			if !yes {
				return nil, verr.New(label+".enabled", "must be a boolean")
			}
			pc.Enabled = &b
		}
		if v, present := entry["timeout_seconds"]; present {
			n, yes := integerValue(v)
			if !yes || n < MinProviderTimeoutSeconds || n > MaxProviderTimeoutSeconds {
				return nil, verr.New(label+".timeout_seconds", "must be an integer between %d and %d", MinProviderTimeoutSeconds, MaxProviderTimeoutSeconds)
			}
			pc.TimeoutSeconds = n
		}
		if v, present := entry["args"]; present {
			items, yes := v.([]any)
			if !yes {
				return nil, verr.New(label+".args", "must be an array of strings")
			}
			if len(items) > 64 {
				return nil, verr.New(label+".args", "exceeds maximum length of 64")
			}
			pc.Args = make([]string, 0, len(items))
			for _, item := range items {
				s, yes := item.(string)
				if !yes || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
					return nil, verr.New(label+".args", "entries must be valid non-NUL strings")
				}
				pc.Args = append(pc.Args, s)
			}
		}
		if v, present := entry["env"]; present {
			envObj, yes := v.(map[string]any)
			if !yes || envObj == nil {
				return nil, verr.New(label+".env", "must be an object of string values")
			}
			if len(envObj) > 64 {
				return nil, verr.New(label+".env", "exceeds maximum length of 64")
			}
			pc.Env = make(map[string]string, len(envObj))
			for ek, ev := range envObj {
				if ek == "" || strings.ContainsAny(ek, "=\x00\r\n") {
					return nil, verr.New(label+".env", "invalid environment variable name %q", ek)
				}
				sv, yes := ev.(string)
				if !yes || !utf8.ValidString(sv) || strings.ContainsRune(sv, 0) {
					return nil, verr.New(label+".env."+ek, "must be a valid string")
				}
				pc.Env[ek] = sv
			}
		}
		result[role] = pc
	}
	return result, nil
}

// RenderProvidersMap renders configured providers into a deterministic map for JSON serialization.
func RenderProvidersMap(providers map[string]ProviderConfig) map[string]any {
	out := make(map[string]any, len(providers))
	keys := make([]string, 0, len(providers))
	for k := range providers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = providers[k]
	}
	return out
}
