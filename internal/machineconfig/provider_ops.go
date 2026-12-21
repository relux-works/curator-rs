package machineconfig

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/relux-works/curator-rs/internal/config"
)

// ProviderRow summarizes one of the 5 closed pluggable provider roles.
type ProviderRow struct {
	Role                string            `json:"role"`
	Configured          bool              `json:"configured"`
	Enabled             bool              `json:"enabled"`
	Executable          string            `json:"executable"`
	DefaultExecutable   string            `json:"default_executable"`
	EffectiveExecutable string            `json:"effective_executable"`
	EnvVar              string            `json:"env_var"`
	EnvOverride         string            `json:"env_override,omitempty"`
	Args                []string          `json:"args,omitempty"`
	TimeoutSeconds      int               `json:"timeout_seconds"`
	Env                 map[string]string `json:"env,omitempty"`
	Available           bool              `json:"available"`
	Description         string            `json:"description"`
}

// SetProviderOptions carries mutation parameters for SetProvider.
type SetProviderOptions struct {
	Executable     string
	Args           []string
	SetArgs        bool
	TimeoutSeconds *int
	Enabled        *bool
	Env            map[string]string
	SetEnv         bool
}

// BuildProviderRows returns the closed 5-role provider table with effective resolution.
func BuildProviderRows(cfg *config.Config, pathOverride *string) []ProviderRow {
	rows := make([]ProviderRow, 0, len(config.ProviderRoleCatalog))
	for _, spec := range config.ProviderRoleCatalog {
		row := ProviderRow{
			Role:                spec.Role,
			Configured:          false,
			Enabled:             true,
			Executable:          spec.DefaultExecutable,
			DefaultExecutable:   spec.DefaultExecutable,
			EffectiveExecutable: spec.DefaultExecutable,
			EnvVar:              spec.EnvVar,
			TimeoutSeconds:      config.DefaultProviderTimeoutSeconds,
			Description:         spec.Description,
		}
		if cfg != nil {
			if pc, ok := cfg.Providers[spec.Role]; ok {
				row.Configured = true
				row.Enabled = pc.IsEnabled()
				row.Executable = pc.Executable
				row.EffectiveExecutable = pc.Executable
				row.Args = append([]string(nil), pc.Args...)
				row.TimeoutSeconds = pc.EffectiveTimeoutSeconds()
				if len(pc.Env) > 0 {
					row.Env = map[string]string{}
					for k, v := range pc.Env {
						row.Env[k] = v
					}
				}
			}
		}
		if envVal := strings.TrimSpace(os.Getenv(spec.EnvVar)); envVal != "" {
			row.EnvOverride = envVal
			row.EffectiveExecutable = envVal
		}
		row.Available = BinaryAvailable(row.EffectiveExecutable, pathOverride)
		rows = append(rows, row)
	}
	return rows
}

func providerEntryMap(pc config.ProviderConfig) map[string]any {
	raw, _ := json.Marshal(pc)
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	return m
}

// SetProvider writes or updates one closed provider role entry in config.json.
func SetProvider(cfg *config.Config, role string, opts SetProviderOptions) (config.ProviderConfig, string, error) {
	if cfg == nil {
		return config.ProviderConfig{}, "", fmt.Errorf("configuration is unavailable")
	}
	spec, ok := config.LookupProviderRole(role)
	if !ok {
		return config.ProviderConfig{}, "", usage("unknown_provider_role: unsupported provider role %q (valid: %s)", role, strings.Join(config.ProviderRoles(), ", "))
	}
	pc, existed := cfg.Providers[spec.Role]
	if !existed {
		pc = config.ProviderConfig{Executable: spec.DefaultExecutable}
	}
	if strings.TrimSpace(opts.Executable) != "" {
		if err := config.ValidateProviderExecutable(opts.Executable); err != nil {
			return config.ProviderConfig{}, "", UsageError{err}
		}
		pc.Executable = opts.Executable
	}
	if opts.Enabled != nil {
		b := *opts.Enabled
		pc.Enabled = &b
	}
	if opts.TimeoutSeconds != nil {
		if *opts.TimeoutSeconds < config.MinProviderTimeoutSeconds || *opts.TimeoutSeconds > config.MaxProviderTimeoutSeconds {
			return config.ProviderConfig{}, "", usage("timeout_seconds must be between %d and %d", config.MinProviderTimeoutSeconds, config.MaxProviderTimeoutSeconds)
		}
		pc.TimeoutSeconds = *opts.TimeoutSeconds
	}
	if opts.SetArgs {
		pc.Args = append([]string(nil), opts.Args...)
	}
	if opts.SetEnv {
		pc.Env = opts.Env
	}

	obj, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return config.ProviderConfig{}, "", err
	}
	schema, _ := obj["schema_version"].(float64)
	if schema != float64(config.SchemaVersion5) &&
		schema != float64(config.SchemaVersion7) &&
		schema != float64(config.StartupVerificationSchemaVersion) &&
		schema != float64(config.SchemaVersion12) {
		config.PromoteSchemaPreservingPosture(obj, config.SchemaVersion12, cfg.EffectiveSecurityPosture())
	}
	pm, _ := obj["providers"].(map[string]any)
	if pm == nil {
		pm = map[string]any{}
		obj["providers"] = pm
	}
	pm[spec.Role] = providerEntryMap(pc)
	updated, err := config.WriteRaw(cfg.Path, obj)
	if err != nil {
		return config.ProviderConfig{}, "", err
	}
	return updated.Providers[spec.Role], spec.Role, nil
}

// UnsetProvider removes a custom provider binding so the role reverts to its default binary.
func UnsetProvider(cfg *config.Config, role string) (string, error) {
	if cfg == nil {
		return "", fmt.Errorf("configuration is unavailable")
	}
	spec, ok := config.LookupProviderRole(role)
	if !ok {
		return "", usage("unknown_provider_role: unsupported provider role %q", role)
	}
	obj, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return "", err
	}
	pm, _ := obj["providers"].(map[string]any)
	if _, present := pm[spec.Role]; !present {
		return "", fmt.Errorf("provider %q is not configured", spec.Role)
	}
	delete(pm, spec.Role)
	if len(pm) == 0 {
		delete(obj, "providers")
	}
	if _, err := config.WriteRaw(cfg.Path, obj); err != nil {
		return "", err
	}
	return spec.Role, nil
}
