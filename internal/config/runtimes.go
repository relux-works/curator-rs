package config

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/verr"
)

type RuntimeModel struct {
	ID        string   `json:"id"`
	Tiers     []string `json:"tiers,omitempty"`
	Reasoning []string `json:"reasoning,omitempty"`
	Notes     string   `json:"notes,omitempty"`
}

type RuntimeHarness struct {
	Enabled         bool                                 `json:"enabled"`
	Binary          string                               `json:"binary,omitempty"`
	Adapter         string                               `json:"adapter,omitempty"`
	CredentialStore envregistry.CredentialStoreSelection `json:"credential_store,omitempty"`
	AllowedModels   []RuntimeModel                       `json:"allowed_models,omitempty"`
	Notes           string                               `json:"notes,omitempty"`
}

var RuntimeModelTiers = []string{"lead", "flagship", "heavy", "mid", "fast"}
var RuntimeReasoningLevels = []string{"none", "minimal", "low", "medium", "high", "xhigh", "max"}

func ValidRuntimeTier(s string) bool      { return containsString(RuntimeModelTiers, s) }
func ValidRuntimeReasoning(s string) bool { return containsString(RuntimeReasoningLevels, s) }

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func parseRuntimes(raw any) (map[string]RuntimeHarness, error) {
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil, verr.New("runtimes", "must be an object")
	}
	result := make(map[string]RuntimeHarness, len(obj))
	for id, value := range obj {
		if _, err := envregistry.ByID(id); err != nil {
			return nil, verr.New("runtimes", "requires a canonical registered harness id")
		}
		entry, ok := value.(map[string]any)
		label := "runtimes." + id
		if !ok || entry == nil {
			return nil, verr.New(label, "must be an object")
		}
		for key := range entry {
			if !containsString([]string{"enabled", "binary", "adapter", "credential_store", "allowed_models", "notes"}, key) {
				return nil, verr.New(label, "has unsupported field %q", key)
			}
		}
		rt := RuntimeHarness{}
		if v, present := entry["enabled"]; present {
			var yes bool
			rt.Enabled, yes = v.(bool)
			if !yes {
				return nil, verr.New(label+".enabled", "must be a boolean")
			}
		}
		if v, present := entry["binary"]; present {
			var yes bool
			rt.Binary, yes = v.(string)
			if !yes || !validRuntimeText(rt.Binary, 256, false, false) {
				return nil, verr.New(label+".binary", "must be a non-empty trimmed executable name")
			}
		}
		if v, present := entry["adapter"]; present {
			var yes bool
			rt.Adapter, yes = v.(string)
			if !yes || !validRuntimeText(rt.Adapter, 128, false, false) {
				return nil, verr.New(label+".adapter", "must be a non-empty trimmed adapter name")
			}
		}
		if v, present := entry["credential_store"]; present {
			s, yes := v.(string)
			rt.CredentialStore = envregistry.CredentialStoreSelection(s)
			if !yes || !rt.CredentialStore.Valid() {
				return nil, verr.New(label+".credential_store", "must be native, file, or keychain")
			}
		}
		if v, present := entry["notes"]; present {
			var yes bool
			rt.Notes, yes = v.(string)
			if !yes || !validRuntimeNotes(rt.Notes, 1024) {
				return nil, verr.New(label+".notes", "must be valid bounded text")
			}
		}
		if v, present := entry["allowed_models"]; present {
			items, yes := v.([]any)
			if !yes {
				return nil, verr.New(label+".allowed_models", "must be an array")
			}
			seen := map[string]bool{}
			for i, rawModel := range items {
				m, yes := rawModel.(map[string]any)
				ml := fmt.Sprintf("%s.allowed_models[%d]", label, i)
				if !yes || m == nil {
					return nil, verr.New(ml, "must be an object")
				}
				for key := range m {
					if !containsString([]string{"id", "tiers", "reasoning", "notes"}, key) {
						return nil, verr.New(ml, "has unsupported field %q", key)
					}
				}
				idValue, yes := m["id"].(string)
				if !yes || !validModelID(idValue) || seen[idValue] {
					return nil, verr.New(ml+".id", "must be a unique non-empty model id")
				}
				seen[idValue] = true
				model := RuntimeModel{ID: idValue}
				var err error
				if v, present := m["tiers"]; present {
					model.Tiers, err = parseRuntimeList(v, ValidRuntimeTier, ml+".tiers")
					if err != nil {
						return nil, err
					}
				}
				if v, present := m["reasoning"]; present {
					model.Reasoning, err = parseRuntimeList(v, ValidRuntimeReasoning, ml+".reasoning")
					if err != nil {
						return nil, err
					}
				}
				if v, present := m["notes"]; present {
					model.Notes, yes = v.(string)
					if !yes || !validRuntimeNotes(model.Notes, 512) {
						return nil, verr.New(ml+".notes", "must be valid bounded text")
					}
				}
				rt.AllowedModels = append(rt.AllowedModels, model)
			}
		}
		result[id] = rt
	}
	return result, nil
}

func validRuntimeText(s string, max int, empty, multiline bool) bool {
	if !utf8.ValidString(s) || (!empty && s == "") || strings.TrimSpace(s) != s || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if r == 0 || (unicode.IsControl(r) && !(multiline && (r == '\n' || r == '\t'))) {
			return false
		}
	}
	return true
}
func validRuntimeNotes(s string, max int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\t') {
			return false
		}
	}
	return true
}
func validModelID(s string) bool {
	if !utf8.ValidString(s) || s == "" || utf8.RuneCountInString(s) > 128 {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func parseRuntimeList(raw any, valid func(string) bool, label string) ([]string, error) {
	items, ok := raw.([]any)
	if !ok {
		return nil, verr.New(label, "must be an array of strings")
	}
	if len(items) == 0 {
		return nil, nil
	}
	result := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, rawItem := range items {
		item, yes := rawItem.(string)
		if !yes || !valid(item) || seen[item] {
			return nil, verr.New(label, "contains an unknown or duplicate value")
		}
		seen[item] = true
		result = append(result, item)
	}
	return result, nil
}

func ParseRuntimeModelSpec(spec string) (RuntimeModel, error) {
	parts := strings.Split(spec, ":")
	if len(parts) > 3 || !validModelID(parts[0]) {
		return RuntimeModel{}, verr.New("model", "invalid model specification")
	}
	if len(parts) == 2 && parts[1] == "" {
		return RuntimeModel{}, verr.New("model", "empty tiers section in model specification")
	}
	if len(parts) == 3 && parts[2] == "" {
		return RuntimeModel{}, verr.New("model", "empty reasoning section in model specification")
	}
	m := RuntimeModel{ID: parts[0]}
	if len(parts) > 1 && parts[1] != "" {
		for _, tier := range strings.Split(parts[1], ",") {
			if !ValidRuntimeTier(tier) || containsString(m.Tiers, tier) {
				return RuntimeModel{}, verr.New("model", "unknown or duplicate tier")
			}
			m.Tiers = append(m.Tiers, tier)
		}
	}
	if len(parts) > 2 && parts[2] != "" {
		for _, level := range strings.Split(parts[2], ",") {
			if !ValidRuntimeReasoning(level) || containsString(m.Reasoning, level) {
				return RuntimeModel{}, verr.New("model", "unknown or duplicate reasoning level")
			}
			m.Reasoning = append(m.Reasoning, level)
		}
	}
	return m, nil
}

func RenderRuntimesMap(runtimes map[string]RuntimeHarness) map[string]any {
	out := map[string]any{}
	for id, rt := range runtimes {
		out[id] = rt
	}
	return out
}
