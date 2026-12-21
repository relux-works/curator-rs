package machineconfig

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/envprofile"
	"github.com/relux-works/curator-rs/internal/envregistry"
)

func NormalizeEnvKnobValue(path []string, value any) any {
	keyed := func(v any) any {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		out := map[string]any{}
		for k, x := range m {
			if envregistry.NormalizeEnvID(k) == k {
				out[k] = x
			}
		}
		for k, x := range m {
			canon := envregistry.NormalizeEnvID(k)
			if canon != k {
				if _, ok := out[canon]; !ok {
					out[canon] = x
				}
			}
		}
		return out
	}
	switch {
	case len(path) == 1 && (path[0] == "forms" || path[0] == "in_place_mode" || path[0] == "scoped_current"), len(path) == 2 && (path[0] == "isolation" || path[0] == "credential_store"):
		return keyed(value)
	case len(path) == 1 && (path[0] == "isolation" || path[0] == "credential_store"):
		m, ok := value.(map[string]any)
		if !ok {
			return value
		}
		out := map[string]any{}
		for k, v := range m {
			out[k] = keyed(v)
		}
		return out
	case len(path) == 1 && path[0] == "shadow_acknowledged":
		list, ok := value.([]any)
		if !ok {
			return value
		}
		out := make([]any, len(list))
		for i, v := range list {
			m, ok := v.(map[string]any)
			if !ok {
				out[i] = v
				continue
			}
			n := map[string]any{}
			for k, x := range m {
				n[k] = x
			}
			if id, ok := n["env"].(string); ok {
				n["env"] = envregistry.NormalizeEnvID(id)
			}
			out[i] = n
		}
		return out
	default:
		return value
	}
}

func ShowEnv(cfg *config.Config, knob string) (any, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is unavailable")
	}
	if id, handled, err := NativeHomeKnob(knob); handled {
		if err != nil {
			return nil, err
		}
		bindings, source, err := envprofile.ReadNativeHomeBindings(cfg.Path)
		if err != nil {
			return nil, err
		}
		if source == "" {
			source = "none"
		}
		if id == "" {
			return map[string]any{"bindings": bindings, "source": source}, nil
		}
		var value any
		if home, ok := bindings[id]; ok {
			value = home
		}
		return map[string]any{"value": value, "source": source}, nil
	}
	rendered := cfg.EffectiveJSON()
	env, _ := rendered["environments"].(map[string]any)
	if knob == "" {
		permissions, err := envprofile.InstalledPermissions(cfg.Home(), MachineFromConfig(cfg))
		if err != nil {
			return nil, fmt.Errorf("permissions posture unreadable: %w", err)
		}
		bindings, source, err := envprofile.ReadNativeHomeBindings(cfg.Path)
		if err != nil {
			return nil, err
		}
		if source == "" {
			source = "none"
		}
		env["native_home"], env["native_home_source"] = bindings, source
		env["permissions_posture"] = permissions
		return env, nil
	}
	if knob == "permissions" {
		profile, err := envprofile.Current(cfg.Home())
		if err != nil {
			return nil, fmt.Errorf("permissions posture unreadable: %w", err)
		}
		if profile == "" {
			return nil, fmt.Errorf("permissions posture unavailable: no current profile")
		}
		return envprofile.PermissionsForProfile(MachineFromConfig(cfg), profile), nil
	}
	segments, err := config.SplitEnvKnob(knob)
	if err != nil {
		return nil, UsageError{err}
	}
	segments = NormalizeEnvKnob(segments)
	if len(segments) == 2 && segments[0] == "credential_store" && segments[1] != envregistry.CredentialStoreDefaultProfile {
		if _, ok := LookupKnob(env, segments); !ok {
			if id := RegisteredEnvAlias(segments[1]); id != "" {
				v, e := MachineFromConfig(cfg).CredentialStoreFor(envregistry.CredentialStoreDefaultProfile, id)
				if e != nil {
					return nil, UsageError{e}
				}
				return v, nil
			}
		}
	}
	if len(segments) == 3 && segments[0] == "credential_store" {
		v, e := MachineFromConfig(cfg).CredentialStoreFor(segments[1], segments[2])
		if e != nil {
			return nil, UsageError{e}
		}
		return v, nil
	}
	v, ok := LookupKnob(env, segments)
	if !ok {
		return nil, nil
	}
	return v, nil
}

func SetEnv(cfg *config.Config, knob, raw string) (any, error) {
	if id, handled, err := NativeHomeKnob(knob); handled {
		if err != nil {
			return nil, err
		}
		if id == "" {
			return nil, usage("native_home requires an environment id")
		}
		home := raw
		if json.Valid([]byte(raw)) {
			if err := json.Unmarshal([]byte(raw), &home); err != nil {
				return nil, usage("native_home needs a string path")
			}
		}
		if err := envprofile.SetNativeHomeBinding(cfg.Path, cfg.Home(), id, home); err != nil {
			return nil, err
		}
		return ShowEnv(cfg, knob)
	}
	segments, err := config.SplitEnvKnob(knob)
	if err != nil {
		return nil, UsageError{err}
	}
	segments = NormalizeEnvKnob(segments)
	canonical := strings.Join(segments, ".")
	if lock := config.EnvLockKey(canonical); lock != "" && cfg.LockedBySystem(lock) {
		return nil, fmt.Errorf("environments knob %q is locked by %s; the system value wins", canonical, cfg.SystemConfigPath)
	}
	var value any
	if json.Unmarshal([]byte(raw), &value) != nil {
		value = raw
	}
	if len(segments) == 2 && segments[0] == "credential_store" && segments[1] != envregistry.CredentialStoreDefaultProfile {
		if _, ok := value.(map[string]any); !ok {
			if id := RegisteredEnvAlias(segments[1]); id != "" {
				segments = []string{"credential_store", "*", id}
				canonical = strings.Join(segments, ".")
			}
		}
	}
	value = NormalizeEnvKnobValue(segments, value)
	object, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return nil, err
	}
	env, _ := object["environments"].(map[string]any)
	if env == nil {
		env = map[string]any{}
		object["environments"] = env
	}
	SetKnob(env, segments, value)
	if len(segments) == 3 && segments[0] == "credential_store" && segments[1] == "*" {
		if runtimes, ok := object["runtimes"].(map[string]any); ok {
			if entry, ok := runtimes[segments[2]].(map[string]any); ok {
				entry["credential_store"] = value
			}
		}
	}
	if segments[0] == "credential_store" {
		schema, _ := object["schema_version"].(float64)
		if schema != 5 && schema != 7 && schema != config.StartupVerificationSchemaVersion && schema != config.SchemaVersion12 {
			config.PromoteSchemaPreservingPosture(object, config.SchemaVersion5, cfg.EffectiveSecurityPosture())
		}
	} else {
		schema, _ := object["schema_version"].(float64)
		if schema == 1 {
			config.PromoteSchemaPreservingPosture(object, config.SchemaVersion2, cfg.EffectiveSecurityPosture())
		}
	}
	updated, err := config.WriteRaw(cfg.Path, object)
	if err != nil {
		return nil, err
	}
	return LookupEffective(updated, segments), nil
}

func UnsetEnv(cfg *config.Config, knob string) (string, error) {
	if id, handled, err := NativeHomeKnob(knob); handled {
		if err != nil {
			return "", err
		}
		if id == "" {
			return "", usage("native_home requires an environment id")
		}
		if err := envprofile.UnsetNativeHomeBinding(cfg.Path, id); err != nil {
			return "", err
		}
		return "native_home." + id, nil
	}
	segments, err := config.SplitEnvKnob(knob)
	if err != nil {
		return "", UsageError{err}
	}
	segments = NormalizeEnvKnob(segments)
	canonical := strings.Join(segments, ".")
	if lock := config.EnvLockKey(canonical); lock != "" && cfg.LockedBySystem(lock) {
		return "", fmt.Errorf("environments knob %q is locked by %s; the system value wins", canonical, cfg.SystemConfigPath)
	}
	object, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return "", err
	}
	env, _ := object["environments"].(map[string]any)
	if env == nil {
		return "", fmt.Errorf("environments knob %q is not set", canonical)
	}
	if len(segments) == 2 && segments[0] == "credential_store" && segments[1] != "*" {
		if _, ok := LookupKnob(env, segments); !ok {
			if id := RegisteredEnvAlias(segments[1]); id != "" {
				segments = []string{"credential_store", "*", id}
				canonical = strings.Join(segments, ".")
			}
		}
	}
	if lock := config.EnvLockKey(canonical); lock != "" && cfg.LockedBySystem(lock) {
		return "", fmt.Errorf("environments knob %q is locked by %s; the system value wins", canonical, cfg.SystemConfigPath)
	}
	if !DeleteKnob(env, segments) {
		return "", fmt.Errorf("environments knob %q is not set", canonical)
	}
	if segments[0] == "credential_store" && len(segments) >= 2 && segments[1] == "*" {
		if runtimes, ok := object["runtimes"].(map[string]any); ok {
			if len(segments) == 3 {
				if e, ok := runtimes[segments[2]].(map[string]any); ok {
					delete(e, "credential_store")
				}
			} else if len(segments) == 2 {
				for _, raw := range runtimes {
					if e, ok := raw.(map[string]any); ok {
						delete(e, "credential_store")
					}
				}
			}
		}
	}
	if _, err := config.WriteRaw(cfg.Path, object); err != nil {
		return "", err
	}
	return canonical, nil
}
