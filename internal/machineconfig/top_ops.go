package machineconfig

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/relux-works/curator-rs/internal/config"
)

var topKeys = map[string]bool{
	"security_posture":           true,
	"adapter_mode":               true,
	"default_agents":             true,
	"preferred_locale":           true,
	"skills_root":                true,
	"worktree_alias_pattern":     true,
	"allowed_sources":            true,
	"disable_builtin_registries": true,
	"audit":                      true,
	"audit_registries":           true,
	"execution":                  true,
	"script_interpreters":        true,
	"script_diagnostics_dir":     true,
}

// TopLevelKeys returns the sorted list of admitted non-secret top-level machine keys.
func TopLevelKeys() []string {
	keys := make([]string, 0, len(topKeys))
	for k := range topKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func checkTop(k string) error {
	if k == "build_ssh" || k == "build_https" {
		return usage("refusing secret key %q; manage credentials via dedicated credential commands", k)
	}
	if !topKeys[k] {
		return usage("unknown or unsupported top-level key %q", k)
	}
	return nil
}

// ShowTop returns the effective non-secret value of an admitted top-level key.
func ShowTop(cfg *config.Config, key string) (any, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is unavailable")
	}
	if err := checkTop(key); err != nil {
		return nil, err
	}
	if key == "security_posture" {
		return cfg.EffectiveSecurityPosture(), nil
	}
	if v, ok := cfg.EffectiveJSON()[key]; ok {
		return v, nil
	}
	raw, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return nil, err
	}
	return raw[key], nil
}

// SetTop validates, updates, and atomically writes an admitted top-level machine key.
func SetTop(cfg *config.Config, key, rawValue string) (any, error) {
	if cfg == nil {
		return nil, fmt.Errorf("configuration is unavailable")
	}
	if err := checkTop(key); err != nil {
		return nil, err
	}
	if cfg.LockedBySystem(key) {
		return nil, fmt.Errorf("machine key %q is locked by %s; the system value wins", key, cfg.SystemConfigPath)
	}
	var value any
	if json.Unmarshal([]byte(rawValue), &value) != nil {
		value = rawValue
	}
	obj, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return nil, err
	}
	obj[key] = value
	if key == "security_posture" {
		schema, _ := obj["schema_version"].(float64)
		if schema == float64(config.SchemaVersion) {
			config.PromoteSchemaPreservingPosture(obj, config.SchemaVersion2, cfg.EffectiveSecurityPosture())
		}
	}
	updated, err := config.WriteRaw(cfg.Path, obj)
	if err != nil {
		return nil, err
	}
	return ShowTop(updated, key)
}

// UnsetTop removes an admitted optional top-level machine key atomically.
func UnsetTop(cfg *config.Config, key string) error {
	if cfg == nil {
		return fmt.Errorf("configuration is unavailable")
	}
	if key == "schema_version" || key == "skills_root" || key == "projects" {
		return usage("cannot unset required key %q", key)
	}
	if err := checkTop(key); err != nil {
		return err
	}
	if cfg.LockedBySystem(key) {
		return fmt.Errorf("machine key %q is locked by %s; the system value wins", key, cfg.SystemConfigPath)
	}
	obj, err := config.ReadRaw(cfg.Path)
	if err != nil {
		return err
	}
	if _, ok := obj[key]; !ok {
		return fmt.Errorf("machine key %q is not set", key)
	}
	delete(obj, key)
	_, err = config.WriteRaw(cfg.Path, obj)
	return err
}
