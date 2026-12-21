package agentapi

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/relux-works/curator-rs/internal/agentquery"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/machineconfig"
)

// ConfiguratorOptions configures the haligward-configurator Agent-Facing API schema.
type ConfiguratorOptions struct {
	Config       *config.Config
	ConfigPath   string
	PathOverride *string
}

var (
	knobDefaultCols      = []string{"group", "name", "values", "lockable", "description"}
	credStoreDefaultCols = []string{"profile", "harness", "selection", "effective"}
	providerDefaultCols  = []string{"role", "enabled", "effective_executable", "available", "env_var", "timeout_seconds"}
)

func NewConfiguratorSchema(o ConfiguratorOptions) *agentquery.Schema[map[string]any] {
	s := agentquery.NewSchema[map[string]any]()
	allFields := strings.Fields(
		"id alias enabled configured binary binary_available adapter credential_store effective_credential_store models allowed_models tiers notes " +
			"group name values lockable description " +
			"profile harness selection effective " +
			"default_binary native_effective_credential_store " +
			"role executable default_executable effective_executable env_var env_override args timeout_seconds available " +
			"path exists schema_version security_posture system_config_path locked_keys runtimes_count enabled_runtimes_count valid",
	)
	for _, f := range allFields {
		key := f
		s.Field(key, func(m map[string]any) any { return m[key] })
	}
	s.Preset("minimal", "id", "enabled", "binary_available", "models")
	s.Preset("overview", runtimeDefaultCols...)
	s.Preset("full", "id", "alias", "enabled", "configured", "binary", "binary_available", "adapter", "credential_store", "effective_credential_store", "allowed_models", "tiers", "notes")

	// loadFresh reloads config from disk when available so semicolon-batched mutations
	// always observe prior writes in the same batch.
	loadFresh := func() (*config.Config, error) {
		if o.ConfigPath != "" {
			if _, err := os.Stat(o.ConfigPath); err == nil {
				return config.Load(o.ConfigPath, nil)
			} else if !os.IsNotExist(err) {
				return nil, err
			}
		}
		if o.Config != nil {
			return o.Config, nil
		}
		return nil, fmt.Errorf("machine configuration %q does not exist (run haligward init first)", o.ConfigPath)
	}
	currentCfg := func() *config.Config {
		if cfg, err := loadFresh(); err == nil {
			return cfg
		}
		return o.Config
	}

	s.OperationWithMetadata("status", func(agentquery.OperationContext[map[string]any]) (any, error) {
		p := machineconfig.BuildConfiguratorGuide(currentCfg(), o.ConfigPath, o.PathOverride)
		return map[string]any{
			"host":                   fmt.Sprintf("%s/%s", p.Host["os"], p.Host["arch"]),
			"path":                   p.Config.Path,
			"exists":                 p.Config.Exists,
			"schema_version":         p.Config.SchemaVersion,
			"security_posture":       p.Config.SecurityPosture,
			"system_config_path":     p.Config.SystemConfigPath,
			"locked_keys":            p.Config.LockedKeys,
			"runtimes_count":         p.Summary.Runtimes.ConfiguredCount,
			"enabled_runtimes_count": p.Summary.Runtimes.EnabledCount,
			"valid":                  p.Config.Exists,
		}, nil
	}, agentquery.OperationMetadata{
		Description: "Show live config path, existence, schema version, security posture, locks, and runtime counts (succeeds even before config exists).",
		Examples:    []string{`status()`},
	})

	s.OperationWithMetadata("vocabularies", func(agentquery.OperationContext[map[string]any]) (any, error) {
		return machineconfig.BuildConfiguratorGuide(currentCfg(), o.ConfigPath, o.PathOverride).Vocabularies, nil
	}, agentquery.OperationMetadata{
		Description: "Return dynamically derived closed vocabularies (harnesses, credential stores, tiers, reasoning levels, security postures, isolation modes).",
		Examples:    []string{`vocabularies()`},
	})

	s.OperationWithMetadata("knobs", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		p := machineconfig.BuildConfiguratorGuide(currentCfg(), o.ConfigPath, o.PathOverride)
		rows := []map[string]any{}
		for _, group := range []string{"top_level", "environments", "runtimes"} {
			if want, ok := argVal(ctx.Statement.Args, "group"); ok && want != group {
				continue
			}
			for _, k := range p.Knobs[group] {
				if want, ok := argVal(ctx.Statement.Args, "lockable"); ok && parseBool(want) != k.Lockable {
					continue
				}
				rows = append(rows, map[string]any{
					"group":       group,
					"name":        k.Name,
					"values":      k.Values,
					"lockable":    k.Lockable,
					"description": k.Description,
				})
			}
		}
		return projectRows(ctx, rows, knobDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "List all configurable top_level, environments, and runtimes knobs.",
		Parameters: []agentquery.ParameterDef{
			{Name: "group", Type: "string", Optional: true, Enum: []string{"top_level", "environments", "runtimes"}},
			{Name: "lockable", Type: "bool", Optional: true},
		},
		Examples: []string{`knobs()`, `knobs(group=environments) { name values lockable }`},
	})

	s.OperationWithMetadata("runtimes", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		all := true
		if raw, ok := argVal(ctx.Statement.Args, "all"); ok {
			all = parseBool(raw)
		}
		rows := buildRuntimeRows(currentCfg(), all, o.PathOverride, ctx.Statement.Args)
		return projectRows(ctx, rows, runtimeDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Inspect configured and registered host runtimes, models, tiers, and effective credential stores.",
		Parameters: []agentquery.ParameterDef{
			{Name: "enabled", Type: "bool", Optional: true},
			{Name: "harness", Type: "string", Optional: true},
			{Name: "tier", Type: "string", Optional: true},
			{Name: "available", Type: "bool", Optional: true},
			{Name: "all", Type: "bool", Optional: true, Default: "true"},
		},
		Examples: []string{`runtimes()`, `runtimes(enabled=true) { overview }`, `runtimes() { id enabled credential_store effective_credential_store }`},
	})

	s.OperationWithMetadata("credential_stores", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		cfg := currentCfg()
		rows := []map[string]any{}
		if cfg != nil {
			mc := machineconfig.MachineFromConfig(cfg)
			profiles := make([]string, 0, len(mc.CredentialStore))
			for prof := range mc.CredentialStore {
				profiles = append(profiles, prof)
			}
			sort.Strings(profiles)
			for _, profile := range profiles {
				if want, ok := argVal(ctx.Statement.Args, "profile"); ok && want != profile {
					continue
				}
				entries := mc.CredentialStore[profile]
				ids := make([]string, 0, len(entries))
				for h := range entries {
					ids = append(ids, h)
				}
				sort.Strings(ids)
				for _, h := range ids {
					if want, ok := argVal(ctx.Statement.Args, "harness"); ok && envregistry.NormalizeEnvID(want) != h {
						continue
					}
					sel := entries[h]
					adapter, _ := envregistry.ByID(h)
					rows = append(rows, map[string]any{
						"profile":   profile,
						"harness":   h,
						"selection": string(sel),
						"effective": string(adapter.EffectiveCredentialStore(runtime.GOOS, sel)),
					})
				}
			}
		}
		return projectRows(ctx, rows, credStoreDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Show machine default (*) and per-profile credential store selections with OS-effective resolution.",
		Parameters: []agentquery.ParameterDef{
			{Name: "profile", Type: "string", Optional: true},
			{Name: "harness", Type: "string", Optional: true},
		},
		Examples: []string{`credential_stores()`, `credential_stores(profile=*)`},
	})

	s.OperationWithMetadata("env", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		knob, _ := argOrPos(ctx.Statement.Args, "knob", 0)
		return machineconfig.ShowEnv(cfg, knob)
	}, agentquery.OperationMetadata{
		Description: "Read effective non-secret environment configuration (all knobs or one knob).",
		Parameters:  []agentquery.ParameterDef{{Name: "knob", Type: "string", Optional: true}},
		Examples:    []string{`env()`, `env(knob="credential_store")`},
	})

	s.OperationWithMetadata("top", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		key, ok := argOrPos(ctx.Statement.Args, "key", 0)
		if !ok || key == "" {
			out := map[string]any{}
			for _, k := range machineconfig.TopLevelKeys() {
				if v, err := machineconfig.ShowTop(cfg, k); err == nil && v != nil {
					out[k] = v
				}
			}
			return out, nil
		}
		return machineconfig.ShowTop(cfg, key)
	}, agentquery.OperationMetadata{
		Description: "Read an approved non-secret top-level machine config key (or all set keys); secret build credential keys are refused.",
		Parameters:  []agentquery.ParameterDef{{Name: "key", Type: "string", Optional: true}},
		Examples:    []string{`top()`, `top(key="security_posture")`},
	})

	s.OperationWithMetadata("providers", func(ctx agentquery.OperationContext[map[string]any]) (any, error) {
		pRows := machineconfig.BuildProviderRows(currentCfg(), o.PathOverride)
		rows := make([]map[string]any, 0, len(pRows))
		for _, r := range pRows {
			if want, ok := argVal(ctx.Statement.Args, "role"); ok && want != r.Role {
				continue
			}
			if want, ok := argVal(ctx.Statement.Args, "enabled"); ok && parseBool(want) != r.Enabled {
				continue
			}
			if want, ok := argVal(ctx.Statement.Args, "available"); ok && parseBool(want) != r.Available {
				continue
			}
			rows = append(rows, map[string]any{
				"role":                 r.Role,
				"configured":           r.Configured,
				"enabled":              r.Enabled,
				"executable":           r.Executable,
				"default_executable":   r.DefaultExecutable,
				"effective_executable": r.EffectiveExecutable,
				"env_var":              r.EnvVar,
				"env_override":         r.EnvOverride,
				"args":                 r.Args,
				"timeout_seconds":      r.TimeoutSeconds,
				"available":            r.Available,
				"description":          r.Description,
			})
		}
		return projectRows(ctx, rows, providerDefaultCols), nil
	}, agentquery.OperationMetadata{
		Description: "Inspect the closed 5-role pluggable provider registry (runtime_provider, session_host, seat_provider, capability_proxy, egress_firewall).",
		Parameters: []agentquery.ParameterDef{
			{Name: "role", Type: "string", Optional: true, Enum: config.ProviderRoles()},
			{Name: "enabled", Type: "bool", Optional: true},
			{Name: "available", Type: "bool", Optional: true},
		},
		Examples: []string{`providers()`, `providers(role="runtime_provider") { role effective_executable available }`},
	})

	s.OperationWithMetadata("validate", func(agentquery.OperationContext[map[string]any]) (any, error) {
		cfg, err := loadFresh()
		if err != nil {
			return map[string]any{"valid": false, "path": o.ConfigPath, "error": err.Error()}, nil
		}
		p := machineconfig.BuildConfiguratorGuide(cfg, o.ConfigPath, o.PathOverride)
		return map[string]any{
			"valid":            true,
			"path":             o.ConfigPath,
			"schema_version":   cfg.Schema,
			"security_posture": cfg.EffectiveSecurityPosture(),
			"locked_keys":      p.Config.LockedKeys,
			"runtimes_count":   len(cfg.Runtimes),
		}, nil
	}, agentquery.OperationMetadata{
		Description: "Validate the local machine configuration and report schema version, posture, and locks.",
		Examples:    []string{`validate()`},
	})

	registerConfiguratorMutations(s, o.ConfigPath, loadFresh)
	registerConfiguratorGuides(s, o, currentCfg)
	return s
}

func registerConfiguratorMutations(s *agentquery.Schema[map[string]any], cfgPath string, loadFresh func() (*config.Config, error)) {
	storeEnum := []string{string(envregistry.CredentialStoreNative), string(envregistry.CredentialStoreFile), string(envregistry.CredentialStoreKeychain)}

	s.MutationWithMetadata("set_credential_store", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		h := ctx.ArgMap["harness"]
		if h == "" {
			h = ctx.PositionalArg()
		}
		store := ctx.ArgMap["store"]
		profile := ctx.ArgDefault("profile", envregistry.CredentialStoreDefaultProfile)
		canon := envregistry.NormalizeEnvID(h)
		knob := "credential_store." + profile + "." + canon
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "set_credential_store", "knob": knob, "store": store}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		val, err := machineconfig.SetEnv(cfg, knob, store)
		if err != nil {
			return nil, err
		}
		return map[string]any{"knob": knob, "store": val}, nil
	}, agentquery.MutationMetadata{
		Description: "Set machine default (*) or per-profile credential store for a harness (syncs runtimes.<harness> on *).",
		Parameters: []agentquery.ParameterDef{
			{Name: "harness", Type: "string", Required: true, Description: "Canonical harness ID or CLI alias"},
			{Name: "store", Type: "string", Required: true, Enum: storeEnum, Description: "Credential store selection"},
			{Name: "profile", Type: "string", Required: false, Default: "*", Description: "Profile name or * for machine default"},
		},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`set_credential_store(harness="<harness>", store="keychain")`, `set_credential_store(harness="<harness>", profile="<profile>", store="file")`},
	})

	s.MutationWithMetadata("unset_credential_store", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		h := ctx.ArgMap["harness"]
		if h == "" {
			h = ctx.PositionalArg()
		}
		profile := ctx.ArgDefault("profile", envregistry.CredentialStoreDefaultProfile)
		canon := envregistry.NormalizeEnvID(h)
		knob := "credential_store." + profile + "." + canon
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "unset_credential_store", "knob": knob}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		removed, err := machineconfig.UnsetEnv(cfg, knob)
		if err != nil {
			return nil, err
		}
		return map[string]any{"unset": removed}, nil
	}, agentquery.MutationMetadata{
		Description: "Unset a machine default (*) or per-profile credential store selection.",
		Parameters: []agentquery.ParameterDef{
			{Name: "harness", Type: "string", Required: true},
			{Name: "profile", Type: "string", Required: false, Default: "*"},
		},
		Destructive: true,
		Idempotent:  true,
		Examples:    []string{`unset_credential_store(harness="<harness>")`},
	})

	s.MutationWithMetadata("set_runtime", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		h := ctx.ArgMap["harness"]
		if h == "" {
			h = ctx.PositionalArg()
		}
		opts := machineconfig.SetRuntimeOptions{
			Binary:          ctx.ArgMap["binary"],
			Adapter:         ctx.ArgMap["adapter"],
			CredentialStore: ctx.ArgMap["credential_store"],
			ModelsJSON:      ctx.ArgMap["models_json"],
			ClearModels:     parseBool(ctx.ArgMap["clear_models"]),
			Notes:           ctx.ArgMap["notes"],
			ClearNotes:      parseBool(ctx.ArgMap["clear_notes"]),
		}
		if raw, ok := ctx.ArgMap["enabled"]; ok {
			v := parseBool(raw)
			opts.Enabled = &v
		}
		if raw, ok := ctx.ArgMap["models"]; ok && raw != "" {
			for _, spec := range strings.FieldsFunc(raw, func(r rune) bool { return r == '|' || r == ';' }) {
				spec = strings.TrimSpace(spec)
				if spec == "" {
					continue
				}
				m, err := config.ParseRuntimeModelSpec(spec)
				if err != nil {
					return nil, err
				}
				opts.Models = append(opts.Models, m)
			}
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "set_runtime", "harness": envregistry.NormalizeEnvID(h), "options": ctx.ArgMap}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		rt, id, err := machineconfig.SetRuntime(cfg, h, opts)
		if err != nil {
			return nil, err
		}
		return map[string]any{"id": id, "runtime": rt}, nil
	}, agentquery.MutationMetadata{
		Description: "Configure a host harness runtime entry (availability, binary, credential store, allowed models, notes).",
		Parameters: []agentquery.ParameterDef{
			{Name: "harness", Type: "string", Required: true},
			{Name: "enabled", Type: "bool", Required: false},
			{Name: "binary", Type: "string", Required: false},
			{Name: "adapter", Type: "string", Required: false},
			{Name: "credential_store", Type: "string", Required: false, Enum: storeEnum},
			{Name: "models", Type: "string", Required: false, Description: "Pipe-separated specs: id[:tiers[:reasoning]]|..."},
			{Name: "models_json", Type: "string", Required: false},
			{Name: "clear_models", Type: "bool", Required: false},
			{Name: "notes", Type: "string", Required: false},
			{Name: "clear_notes", Type: "bool", Required: false},
		},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`set_runtime(harness="<harness>", enabled="true", credential_store="keychain", models="model-a:lead,flagship:xhigh|model-b:fast:low")`},
	})

	for _, toggle := range []struct {
		name    string
		enabled bool
		desc    string
	}{
		{"enable_runtime", true, "Enable a harness in the host runtime registry."},
		{"disable_runtime", false, "Disable a harness in the host runtime registry."},
	} {
		t := toggle
		s.MutationWithMetadata(t.name, func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
			h := ctx.ArgMap["harness"]
			if h == "" {
				h = ctx.PositionalArg()
			}
			if ctx.DryRun {
				return map[string]any{"dry_run": true, "operation": t.name, "harness": envregistry.NormalizeEnvID(h)}, nil
			}
			cfg, err := loadFresh()
			if err != nil {
				return nil, err
			}
			rt, id, err := machineconfig.ToggleRuntime(cfg, h, t.enabled)
			if err != nil {
				return nil, err
			}
			return map[string]any{"id": id, "runtime": rt}, nil
		}, agentquery.MutationMetadata{
			Description: t.desc,
			Parameters:  []agentquery.ParameterDef{{Name: "harness", Type: "string", Required: true}},
			Destructive: false,
			Idempotent:  true,
			Examples:    []string{fmt.Sprintf(`%s(harness="<harness>")`, t.name)},
		})
	}

	s.MutationWithMetadata("unset_runtime", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		h := ctx.ArgMap["harness"]
		if h == "" {
			h = ctx.PositionalArg()
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "unset_runtime", "harness": envregistry.NormalizeEnvID(h)}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		id, err := machineconfig.UnsetRuntime(cfg, h)
		if err != nil {
			return nil, err
		}
		return map[string]any{"unset": "runtimes." + id}, nil
	}, agentquery.MutationMetadata{
		Description: "Remove a harness entry from the host runtime registry.",
		Parameters:  []agentquery.ParameterDef{{Name: "harness", Type: "string", Required: true}},
		Destructive: true,
		Idempotent:  true,
		Examples:    []string{`unset_runtime(harness="<harness>")`},
	})

	s.MutationWithMetadata("set_env", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		knob, err := ctx.RequireArg("knob")
		if err != nil {
			return nil, err
		}
		val, err := ctx.RequireArg("value")
		if err != nil {
			return nil, err
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "set_env", "knob": knob, "value": val}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		res, err := machineconfig.SetEnv(cfg, knob, val)
		if err != nil {
			return nil, err
		}
		return map[string]any{"knob": knob, "value": res}, nil
	}, agentquery.MutationMetadata{
		Description: "Set any machine environments knob (isolation, overlays, source_signers, mcp_package_allowlist, credential_store, etc.).",
		Parameters: []agentquery.ParameterDef{
			{Name: "knob", Type: "string", Required: true},
			{Name: "value", Type: "string", Required: true},
		},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`set_env(knob="isolation.*.<harness>", value="isolated")`, `set_env(knob="require_source_signers", value="true")`},
	})

	s.MutationWithMetadata("unset_env", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		knob, err := ctx.RequireArg("knob")
		if err != nil {
			return nil, err
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "unset_env", "knob": knob}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		canon, err := machineconfig.UnsetEnv(cfg, knob)
		if err != nil {
			return nil, err
		}
		return map[string]any{"unset": canon}, nil
	}, agentquery.MutationMetadata{
		Description: "Unset a machine environments knob.",
		Parameters:  []agentquery.ParameterDef{{Name: "knob", Type: "string", Required: true}},
		Destructive: true,
		Idempotent:  true,
		Examples:    []string{`unset_env(knob="isolation.*.<harness>")`},
	})

	s.MutationWithMetadata("set_top", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		key, err := ctx.RequireArg("key")
		if err != nil {
			return nil, err
		}
		val, err := ctx.RequireArg("value")
		if err != nil {
			return nil, err
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "set_top", "key": key, "value": val}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		res, err := machineconfig.SetTop(cfg, key, val)
		if err != nil {
			return nil, err
		}
		return map[string]any{"key": key, "value": res}, nil
	}, agentquery.MutationMetadata{
		Description: "Set an approved non-secret top-level machine key (security_posture, adapter_mode, default_agents, allowed_sources, etc.).",
		Parameters: []agentquery.ParameterDef{
			{Name: "key", Type: "string", Required: true},
			{Name: "value", Type: "string", Required: true},
		},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`set_top(key="security_posture", value="hardened")`},
	})

	s.MutationWithMetadata("unset_top", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		key, err := ctx.RequireArg("key")
		if err != nil {
			return nil, err
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "unset_top", "key": key}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		if err := machineconfig.UnsetTop(cfg, key); err != nil {
			return nil, err
		}
		return map[string]any{"unset": key}, nil
	}, agentquery.MutationMetadata{
		Description: "Unset an optional top-level machine config key.",
		Parameters:  []agentquery.ParameterDef{{Name: "key", Type: "string", Required: true}},
		Destructive: true,
		Idempotent:  true,
		Examples:    []string{`unset_top(key="adapter_mode")`},
	})

	s.MutationWithMetadata("set_startup_verification", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		raw, err := ctx.RequireArg("level")
		if err != nil {
			return nil, err
		}
		level, err := strconv.Atoi(raw)
		if err != nil || level < 1 || level > 4 {
			return nil, fmt.Errorf("level must be 1, 2, 3, or 4")
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "set_startup_verification", "level": level}, nil
		}
		if _, err := loadFresh(); err != nil {
			return nil, err
		}
		if err := config.SetStartupVerification(context.Background(), cfgPath, level); err != nil {
			return nil, err
		}
		return map[string]any{"level": level}, nil
	}, agentquery.MutationMetadata{
		Description: "Set machine startup verification level (1..4).",
		Parameters:  []agentquery.ParameterDef{{Name: "level", Type: "string", Required: true, Enum: []string{"1", "2", "3", "4"}}},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`set_startup_verification(level="3")`},
	})

	s.MutationWithMetadata("set_provider", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		role := ctx.ArgMap["role"]
		if role == "" {
			role = ctx.PositionalArg()
		}
		if role == "" {
			return nil, fmt.Errorf("role is required")
		}
		opts := machineconfig.SetProviderOptions{
			Executable: ctx.ArgMap["executable"],
		}
		if raw, ok := ctx.ArgMap["enabled"]; ok {
			b := parseBool(raw)
			opts.Enabled = &b
		}
		if raw, ok := ctx.ArgMap["timeout_seconds"]; ok && raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil {
				return nil, fmt.Errorf("timeout_seconds must be an integer")
			}
			opts.TimeoutSeconds = &n
		}
		if raw, ok := ctx.ArgMap["args"]; ok {
			opts.SetArgs = true
			if raw != "" {
				for _, a := range strings.Split(raw, "|") {
					opts.Args = append(opts.Args, a)
				}
			}
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "set_provider", "role": role, "options": ctx.ArgMap}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		pc, canon, err := machineconfig.SetProvider(cfg, role, opts)
		if err != nil {
			return nil, err
		}
		return map[string]any{"role": canon, "provider": pc}, nil
	}, agentquery.MutationMetadata{
		Description: "Configure one of the 5 closed pluggable provider roles (runtime_provider, session_host, seat_provider, capability_proxy, egress_firewall).",
		Parameters: []agentquery.ParameterDef{
			{Name: "role", Type: "string", Required: true, Enum: config.ProviderRoles()},
			{Name: "executable", Type: "string", Required: false},
			{Name: "enabled", Type: "bool", Required: false},
			{Name: "timeout_seconds", Type: "int", Required: false},
			{Name: "args", Type: "string", Required: false, Description: "Pipe-separated prefix arguments"},
		},
		Destructive: false,
		Idempotent:  true,
		Examples:    []string{`set_provider(role="runtime_provider", executable="/usr/local/bin/figantheon", enabled="true")`},
	})

	s.MutationWithMetadata("unset_provider", func(ctx agentquery.MutationContext[map[string]any]) (any, error) {
		role := ctx.ArgMap["role"]
		if role == "" {
			role = ctx.PositionalArg()
		}
		if role == "" {
			return nil, fmt.Errorf("role is required")
		}
		if ctx.DryRun {
			return map[string]any{"dry_run": true, "operation": "unset_provider", "role": role}, nil
		}
		cfg, err := loadFresh()
		if err != nil {
			return nil, err
		}
		canon, err := machineconfig.UnsetProvider(cfg, role)
		if err != nil {
			return nil, err
		}
		return map[string]any{"unset": "providers." + canon}, nil
	}, agentquery.MutationMetadata{
		Description: "Remove a custom provider binding so the role reverts to its default haligward-* executable.",
		Parameters:  []agentquery.ParameterDef{{Name: "role", Type: "string", Required: true, Enum: config.ProviderRoles()}},
		Destructive: true,
		Idempotent:  true,
		Examples:    []string{`unset_provider(role="runtime_provider")`},
	})
}
