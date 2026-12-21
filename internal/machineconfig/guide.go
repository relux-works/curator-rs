package machineconfig

import (
	"runtime"
	"sort"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/envregistry"
)

// GuideHarnessSpec describes one registered harness vocabulary entry.
type GuideHarnessSpec struct {
	ID                             string `json:"id"`
	Alias                          string `json:"alias,omitempty"`
	DefaultBinary                  string `json:"default_binary,omitempty"`
	NativeEffectiveCredentialStore string `json:"native_effective_credential_store"`
}

// GuideKnobSpec describes one configurable machine or environment knob.
type GuideKnobSpec struct {
	Name        string `json:"name"`
	Values      string `json:"values"`
	Lockable    bool   `json:"lockable"`
	Description string `json:"description"`
}

// ConfiguratorGuidePayload is the structured haligward-configurator-guide/v1 schema.
type ConfiguratorGuidePayload struct {
	Schema       string                     `json:"schema"`
	Host         map[string]string          `json:"host"`
	Config       ConfiguratorGuideConfig    `json:"config"`
	Summary      ConfiguratorGuideSummary   `json:"summary"`
	Vocabularies ConfiguratorVocabularies   `json:"vocabularies"`
	Knobs        map[string][]GuideKnobSpec `json:"knobs"`
	Examples     []string                   `json:"examples"`
}

type ConfiguratorGuideConfig struct {
	Path             string   `json:"path"`
	Exists           bool     `json:"exists"`
	SchemaVersion    int      `json:"schema_version"`
	SecurityPosture  string   `json:"security_posture"`
	SystemConfigPath string   `json:"system_config_path,omitempty"`
	LockedKeys       []string `json:"locked_keys"`
}

type ConfiguratorRuntimeSummary struct {
	ConfiguredCount  int                   `json:"configured_count"`
	EnabledCount     int                   `json:"enabled_count"`
	EnabledHarnesses []RuntimeGuideHarness `json:"enabled_harnesses"`
}

type ConfiguratorEnvSummary struct {
	CurrentProfile          string   `json:"current_profile,omitempty"`
	OverlaysAllowed         bool     `json:"overlays_allowed"`
	RequireSourceSigners    bool     `json:"require_source_signers"`
	SourceSignersCount      int      `json:"source_signers_count"`
	MCPPackageAllowlistLen  int      `json:"mcp_package_allowlist_count"`
	TransitiveSystemModules string   `json:"transitive_system_modules"`
	PassableEnvNamesMode    string   `json:"passable_env_names_mode"`
	IsolationProfiles       []string `json:"isolation_profiles"`
	PermissionsProfiles     []string `json:"permissions_profiles"`
}

type ConfiguratorGuideSummary struct {
	Runtimes            ConfiguratorRuntimeSummary                                 `json:"runtimes"`
	CredentialStore     map[string]map[string]envregistry.CredentialStoreSelection `json:"credential_store"`
	Environments        ConfiguratorEnvSummary                                     `json:"environments"`
	StartupVerification any                                                        `json:"startup_verification"`
}

type ConfiguratorVocabularies struct {
	Harnesses                 []GuideHarnessSpec `json:"harnesses"`
	CredentialStores          []string           `json:"credential_stores"`
	RuntimeTiers              []string           `json:"runtime_tiers"`
	RuntimeReasoning          []string           `json:"runtime_reasoning"`
	SecurityPostures          []string           `json:"security_postures"`
	AdapterModes              []string           `json:"adapter_modes"`
	IsolationModes            []string           `json:"isolation_modes"`
	EnvForms                  []string           `json:"env_forms"`
	TransitiveSystemModules   []string           `json:"transitive_system_modules"`
	StartupVerificationLevels []int              `json:"startup_verification_levels"`
	SchemaVersions            []int              `json:"schema_versions"`
}

func BuildConfiguratorGuide(cfg *config.Config, cfgPath string, pathOverride *string) ConfiguratorGuidePayload {
	exists := cfg != nil
	cfgMeta := ConfiguratorGuideConfig{
		Path:       cfgPath,
		Exists:     exists,
		LockedKeys: []string{},
	}
	summary := ConfiguratorGuideSummary{
		Runtimes:        ConfiguratorRuntimeSummary{EnabledHarnesses: []RuntimeGuideHarness{}},
		CredentialStore: map[string]map[string]envregistry.CredentialStoreSelection{},
		Environments: ConfiguratorEnvSummary{
			OverlaysAllowed:         true,
			TransitiveSystemModules: "drop",
			PassableEnvNamesMode:    "default-empty",
			IsolationProfiles:       []string{},
			PermissionsProfiles:     []string{},
		},
	}
	if exists {
		cfgMeta.SchemaVersion = cfg.Schema
		cfgMeta.SecurityPosture = cfg.EffectiveSecurityPosture()
		cfgMeta.SystemConfigPath = cfg.SystemConfigPath
		for k, v := range cfg.Locked {
			if v {
				cfgMeta.LockedKeys = append(cfgMeta.LockedKeys, k)
			}
		}
		sort.Strings(cfgMeta.LockedKeys)
		rtGuide := BuildRuntimeGuide(cfg, false, pathOverride)
		summary.Runtimes = ConfiguratorRuntimeSummary{
			ConfiguredCount:  len(cfg.Runtimes),
			EnabledCount:     len(rtGuide.Harnesses),
			EnabledHarnesses: rtGuide.Harnesses,
		}
		for profile, entries := range cfg.Env.CredentialStore {
			cloned := map[string]envregistry.CredentialStoreSelection{}
			for id, sel := range entries {
				cloned[id] = sel
			}
			summary.CredentialStore[profile] = cloned
		}
		envSum := ConfiguratorEnvSummary{
			OverlaysAllowed:         cfg.Env.OverlaysAllowed,
			RequireSourceSigners:    cfg.Env.RequireSourceSigners,
			SourceSignersCount:      len(cfg.Env.SourceSigners),
			MCPPackageAllowlistLen:  len(cfg.Env.MCPPackageAllowlist),
			TransitiveSystemModules: cfg.Env.TransitiveSystemModules,
			PassableEnvNamesMode:    passableMode(cfg),
			IsolationProfiles:       sortedMapKeys(cfg.Env.Isolation),
			PermissionsProfiles:     sortedStringMapKeys(cfg.Env.Permissions),
		}
		if cfg.Env.CurrentProfile != nil {
			envSum.CurrentProfile = *cfg.Env.CurrentProfile
		}
		summary.Environments = envSum
		summary.StartupVerification = cfg.StartupProjection()
	}

	harnesses := buildHarnessVocab()
	return ConfiguratorGuidePayload{
		Schema:  "haligward-configurator-guide/v1",
		Host:    map[string]string{"os": runtime.GOOS, "arch": runtime.GOARCH},
		Config:  cfgMeta,
		Summary: summary,
		Vocabularies: ConfiguratorVocabularies{
			Harnesses:                 harnesses,
			CredentialStores:          []string{string(envregistry.CredentialStoreNative), string(envregistry.CredentialStoreFile), string(envregistry.CredentialStoreKeychain)},
			RuntimeTiers:              append([]string(nil), config.RuntimeModelTiers...),
			RuntimeReasoning:          append([]string(nil), config.RuntimeReasoningLevels...),
			SecurityPostures:          []string{config.SecurityPosturePermissive, config.SecurityPostureHardened},
			AdapterModes:              []string{"auto", "symlink", "copy"},
			IsolationModes:            []string{envregistry.IsolationShared, envregistry.IsolationIsolated},
			EnvForms:                  []string{envregistry.FormMonolithic, envregistry.FormReferenced},
			TransitiveSystemModules:   []string{"drop", "error"},
			StartupVerificationLevels: []int{1, 2, 3, 4},
			SchemaVersions:            []int{config.SchemaVersion, config.SchemaVersion2, config.SchemaVersion3, config.SchemaVersion5, config.SchemaVersion7, config.StartupVerificationSchemaVersion},
		},
		Knobs:    buildKnobCatalog(),
		Examples: buildGuideExamples(),
	}
}

func passableMode(cfg *config.Config) string {
	if !cfg.Env.PassableEnvNamesSet {
		return "default-empty"
	}
	if cfg.Env.PassableEnvNames == nil {
		return "unbounded"
	}
	return "allowlist"
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringMapKeys(m map[string]string) []string {
	return sortedMapKeys(m)
}

func buildHarnessVocab() []GuideHarnessSpec {
	ids := make([]string, 0, len(envregistry.Registry))
	for _, a := range envregistry.Registry {
		ids = append(ids, a.ID)
	}
	sort.Strings(ids)
	out := make([]GuideHarnessSpec, 0, len(ids))
	for _, id := range ids {
		a, _ := envregistry.ByID(id)
		bin := ""
		if len(a.Probe) > 0 {
			bin = a.Probe[0]
		}
		alias := ""
		for name, target := range envregistry.EnvAliases {
			if target == id && (alias == "" || name < alias) {
				alias = name
			}
		}
		out = append(out, GuideHarnessSpec{
			ID:                             id,
			Alias:                          alias,
			DefaultBinary:                  bin,
			NativeEffectiveCredentialStore: string(a.EffectiveCredentialStore(runtime.GOOS, envregistry.CredentialStoreNative)),
		})
	}
	return out
}
