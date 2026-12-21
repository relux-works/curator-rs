package config

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/relux-works/curator-rs/internal/verr"
)

const (
	maxPresets                 = 64
	maxPresetSeats             = 64
	maxPresetDescriptionBytes  = 256
	maxAttachmentSlotLen       = 32
	maxAttachmentArgs          = 64
	maxAttachmentAllowedEnv    = 64
	maxAttachmentIngressArgs   = 16
	maxAttachmentIngressArgLen = 256
	maxAttachmentTimeoutSec    = 15
)

func isLockableConfigKey(key string) bool {
	if LockableKeys[key] || key == "providers" || key == "attachments" || key == "presets" {
		return true
	}
	if role, ok := strings.CutPrefix(key, "providers."); ok {
		_, valid := LookupProviderRole(role)
		return valid
	}
	if slot, ok := strings.CutPrefix(key, "attachments."); ok {
		return isValidAttachmentSlot(slot)
	}
	if name, ok := strings.CutPrefix(key, "presets."); ok {
		return isValidPresetName(name)
	}
	return false
}

func mergeSystemObjectSubkeys(topKey string, systemRaw, userRaw any, locked map[string]bool, systemPath string, warn func(string)) any {
	systemMap, ok := systemRaw.(map[string]any)
	if !ok {
		return systemRaw
	}
	userMap, _ := userRaw.(map[string]any)
	merged := make(map[string]any, len(userMap)+len(systemMap))
	for k, v := range userMap {
		merged[k] = v
	}
	for subKey, val := range systemMap {
		full := topKey + "." + subKey
		if locked[full] {
			if userVal, present := userMap[subKey]; present && !jsonEqual(userVal, val) && warn != nil {
				warn(fmt.Sprintf("config key %q is locked by %s; the user override is ignored", full, systemPath))
			}
			merged[subKey] = val
		} else if _, present := merged[subKey]; !present {
			merged[subKey] = val
		}
	}
	return merged
}

func isHiddenDisplayRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x2028 && r <= 0x202F) ||
		(r >= 0x2060 && r <= 0x206F) ||
		r == 0xFEFF
}

func isValidSeatOrProfileComponent(s string) bool {
	if s == "" || len(s) > 64 || strings.Contains(s, "..") {
		return false
	}
	b0 := s[0]
	if !((b0 >= 'a' && b0 <= 'z') || (b0 >= 'A' && b0 <= 'Z') || (b0 >= '0' && b0 <= '9')) {
		return false
	}
	if strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	base := strings.ToUpper(strings.SplitN(s, ".", 2)[0])
	switch base {
	case "CON", "PRN", "AUX", "NUL":
		return false
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
		return false
	}
	return true
}

func isValidPresetName(s string) bool {
	if strings.Contains(s, ".") {
		return false
	}
	return isValidSeatOrProfileComponent(s)
}

func isValidAttachmentSlot(s string) bool {
	if s == "" || len(s) > maxAttachmentSlotLen {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isValidAttachmentEnvKey(s string) bool {
	if s == "" {
		return false
	}
	b0 := s[0]
	if !((b0 >= 'a' && b0 <= 'z') || (b0 >= 'A' && b0 <= 'Z') || b0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validatePresets(raw any) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return verr.New("presets", "must be an object")
	}
	if len(m) > maxPresets {
		return verr.New("presets", "exceeds maximum of %d presets", maxPresets)
	}
	for name, entryRaw := range m {
		if !isValidPresetName(name) {
			return verr.New("presets", "invalid preset name %q", name)
		}
		label := "presets." + name
		entry, ok := entryRaw.(map[string]any)
		if !ok {
			return verr.New(label, "must be an object")
		}
		for k := range entry {
			if k != "seats" && k != "description" {
				return verr.New(label, "unsupported field %q", k)
			}
		}
		rawSeats, present := entry["seats"]
		if !present {
			return verr.New(label+".seats", "is required")
		}
		seatsList, ok := rawSeats.([]any)
		if !ok || len(seatsList) == 0 || len(seatsList) > maxPresetSeats {
			return verr.New(label+".seats", "must be a non-empty list of at most %d seats", maxPresetSeats)
		}
		seen := make(map[string]bool, len(seatsList))
		for _, item := range seatsList {
			seat, ok := item.(string)
			if !ok || !isValidSeatOrProfileComponent(seat) {
				return verr.New(label+".seats", "contains invalid seat name")
			}
			lower := strings.ToLower(seat)
			if seen[lower] {
				return verr.New(label+".seats", "contains duplicate seat %q", seat)
			}
			seen[lower] = true
		}
		if rawDesc, present := entry["description"]; present && rawDesc != nil {
			desc, ok := rawDesc.(string)
			if !ok || desc == "" || len(desc) > maxPresetDescriptionBytes {
				return verr.New(label+".description", "must be a non-empty string up to %d bytes", maxPresetDescriptionBytes)
			}
			for _, r := range desc {
				if isHiddenDisplayRune(r) {
					return verr.New(label+".description", "contains forbidden control or hidden characters")
				}
			}
		}
	}
	return nil
}

func validateAttachments(raw any) error {
	m, ok := raw.(map[string]any)
	if !ok {
		return verr.New("attachments", "must be an object")
	}
	for slot, entryRaw := range m {
		if !isValidAttachmentSlot(slot) {
			return verr.New("attachments", "invalid attachment slot %q", slot)
		}
		label := "attachments." + slot
		entry, ok := entryRaw.(map[string]any)
		if !ok {
			return verr.New(label, "must be an object")
		}
		for k := range entry {
			switch k {
			case "executable", "args", "allowed_env_keys", "ingress_args", "timeout_seconds", "enabled":
			default:
				return verr.New(label, "unsupported field %q", k)
			}
		}
		exe, ok := entry["executable"].(string)
		if !ok || !strings.HasPrefix(exe, "/") || strings.TrimSpace(exe) != exe || utf8.RuneCountInString(exe) > 512 {
			return verr.New(label+".executable", "must be a normalized absolute path")
		}
		for _, r := range exe {
			if unicode.IsControl(r) || strings.ContainsRune(";&|`$<>\"'*?[]{}()!", r) {
				return verr.New(label+".executable", "contains forbidden character")
			}
		}
		for _, seg := range strings.Split(exe, "/") {
			if seg == ".." {
				return verr.New(label+".executable", "must not contain '..'")
			}
		}
		if rawArgs, present := entry["args"]; present && rawArgs != nil {
			list, ok := rawArgs.([]any)
			if !ok || len(list) > maxAttachmentArgs {
				return verr.New(label+".args", "must be a list of at most %d strings", maxAttachmentArgs)
			}
			for _, item := range list {
				s, ok := item.(string)
				if !ok || strings.ContainsRune(s, '\x00') {
					return verr.New(label+".args", "must contain NUL-free strings")
				}
			}
		}
		if rawEnvKeys, present := entry["allowed_env_keys"]; present && rawEnvKeys != nil {
			list, ok := rawEnvKeys.([]any)
			if !ok || len(list) > maxAttachmentAllowedEnv {
				return verr.New(label+".allowed_env_keys", "must be a list of at most %d env keys", maxAttachmentAllowedEnv)
			}
			seen := make(map[string]bool, len(list))
			for _, item := range list {
				k, ok := item.(string)
				if !ok || !isValidAttachmentEnvKey(k) || seen[k] {
					return verr.New(label+".allowed_env_keys", "contains invalid or duplicate env key")
				}
				seen[k] = true
			}
		}
		if rawIngress, present := entry["ingress_args"]; present && rawIngress != nil {
			list, ok := rawIngress.([]any)
			if !ok || len(list) > maxAttachmentIngressArgs {
				return verr.New(label+".ingress_args", "must be a list of at most %d strings", maxAttachmentIngressArgs)
			}
			for _, item := range list {
				s, ok := item.(string)
				if !ok || len(s) > maxAttachmentIngressArgLen || hasASCIIControl(s) {
					return verr.New(label+".ingress_args", "contains invalid ingress argument")
				}
			}
		}
		if rawTimeout, present := entry["timeout_seconds"]; present && rawTimeout != nil {
			t, ok := integerValue(rawTimeout)
			if !ok || t < 1 || t > maxAttachmentTimeoutSec {
				return verr.New(label+".timeout_seconds", "must be an integer between 1 and %d", maxAttachmentTimeoutSec)
			}
		}
		if rawEnabled, present := entry["enabled"]; present && rawEnabled != nil {
			if _, ok := rawEnabled.(bool); !ok {
				return verr.New(label+".enabled", "must be a boolean")
			}
		}
	}
	return nil
}
