// Package machineconfig contains shared, non-secret machine configuration
// operations used by the Haligward command line tools.
package machineconfig

import (
	"errors"
	"fmt"
	"strings"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/envprofile"
	"github.com/relux-works/curator-rs/internal/envregistry"
)

// UsageError identifies invalid command operands. Other errors are operational.
type UsageError struct{ Err error }

func (e UsageError) Error() string           { return e.Err.Error() }
func (e UsageError) Unwrap() error           { return e.Err }
func IsUsageError(err error) bool            { var e UsageError; return errors.As(err, &e) }
func usage(format string, args ...any) error { return UsageError{Err: fmt.Errorf(format, args...)} }

// MachineFromConfig returns an independent environment registry view.
func MachineFromConfig(cfg *config.Config) envregistry.MachineConfig {
	m := envregistry.DefaultMachineConfig()
	if cfg == nil {
		return m
	}
	m.ClaudeSettingsMode, m.Forms = cfg.Env.ClaudeSettingsMode, cfg.Env.Forms
	m.PassableEnvNames, m.PassableEnvNamesSet = append([]string(nil), cfg.Env.PassableEnvNames...), cfg.Env.PassableEnvNamesSet
	m.Isolation, m.CredentialStore = cfg.Env.Isolation, map[string]map[string]envregistry.CredentialStoreSelection{}
	for p, entries := range cfg.Env.CredentialStore {
		m.CredentialStore[p] = map[string]envregistry.CredentialStoreSelection{}
		for id, v := range entries {
			m.CredentialStore[p][id] = v
		}
	}
	if m.CredentialStore[envregistry.CredentialStoreDefaultProfile] == nil {
		m.CredentialStore[envregistry.CredentialStoreDefaultProfile] = map[string]envregistry.CredentialStoreSelection{}
	}
	for id, rt := range cfg.Runtimes {
		if rt.CredentialStore != "" {
			if _, ok := m.CredentialStore[envregistry.CredentialStoreDefaultProfile][id]; !ok {
				m.CredentialStore[envregistry.CredentialStoreDefaultProfile][id] = rt.CredentialStore
			}
		}
	}
	m.UserIsolation, m.IsolationLocked, m.IsolationLockSource = cfg.UserIsolation, cfg.Locked["environments.isolation"], cfg.SystemConfigPath
	m.Permissions, m.PermissionsLocked = cfg.Env.Permissions, cfg.Locked["environments.permissions"]
	return m
}

func LookupKnob(node map[string]any, segments []string) (any, bool) {
	var cur any = node
	for _, s := range segments {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[s]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}
func SetKnob(node map[string]any, segments []string, value any) {
	for _, s := range segments[:len(segments)-1] {
		next, _ := node[s].(map[string]any)
		if next == nil {
			next = map[string]any{}
			node[s] = next
		}
		node = next
	}
	node[segments[len(segments)-1]] = value
}
func DeleteKnob(node map[string]any, segments []string) bool {
	for _, s := range segments[:len(segments)-1] {
		next, _ := node[s].(map[string]any)
		if next == nil {
			return false
		}
		node = next
	}
	leaf := segments[len(segments)-1]
	if _, ok := node[leaf]; !ok {
		return false
	}
	delete(node, leaf)
	return true
}
func LookupEffective(cfg *config.Config, segments []string) any {
	env, _ := cfg.EffectiveJSON()["environments"].(map[string]any)
	v, ok := LookupKnob(env, segments)
	if !ok {
		return nil
	}
	return v
}

func NormalizeEnvKnob(in []string) []string {
	s := append([]string(nil), in...)
	switch {
	case len(s) >= 2 && (s[0] == "forms" || s[0] == "in_place_mode" || s[0] == "scoped_current"):
		s[1] = envregistry.NormalizeEnvID(s[1])
	case len(s) >= 3 && (s[0] == "isolation" || s[0] == "credential_store"):
		s[2] = envregistry.NormalizeEnvID(s[2])
	}
	return s
}
func RegisteredEnvAlias(id string) string {
	id = envregistry.NormalizeEnvID(id)
	if _, err := envregistry.ByID(id); err != nil {
		return ""
	}
	return id
}
func NativeHomeKnob(knob string) (string, bool, error) {
	if knob == "native_home" {
		return "", true, nil
	}
	if !strings.HasPrefix(knob, "native_home.") {
		return "", false, nil
	}
	id := strings.TrimPrefix(knob, "native_home.")
	if _, err := envregistry.ByID(id); err != nil {
		return "", true, usage("%s: %v", envprofile.DiagNativeHomeBindingRequired, err)
	}
	return id, true, nil
}
