package scopes

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/stateread"
	"github.com/relux-works/curator-rs/internal/verr"
)

// HybridDecl is a hybrid skill declaration with its activation targets.
type HybridDecl struct {
	Decl    manifest.Decl
	Targets []string
}

// HybridManifestPath returns the machine-level hybrid manifest location.
func HybridManifestPath(home string) string {
	return filepath.Join(home, "hybrid", "Skillfile.json")
}

// HybridSkillsRoot returns the hybrid store.
func HybridSkillsRoot(home string) string {
	return filepath.Join(home, "hybrid", "skills")
}

// LoadHybridDecls parses the hybrid manifest: standard schema 1 plus a
// required non-empty per-skill targets list (Spec §9.3).
func LoadHybridDecls(home string) ([]HybridDecl, error) {
	path := HybridManifestPath(home)
	state, err := stateread.ReadFile(path) // #nosec G304 -- machine home
	if err != nil {
		return nil, fmt.Errorf("read hybrid manifest: %w", err)
	}
	if state.Kind == stateread.KindAbsent {
		return nil, nil
	}
	decls, err := ParseHybridDecls(state.Bytes, path)
	if err != nil {
		return nil, stateread.UnusableError(path, err)
	}
	return decls, nil
}

// ParseHybridDecls parses one hybrid manifest payload that a caller already
// read. It is the byte-level entry point LoadHybridDecls itself is built from,
// so a caller that has to bind a generation digest to the exact activation bytes
// its closure was resolved from can read the file once and parse those bytes.
func ParseHybridDecls(payload []byte, path string) ([]HybridDecl, error) {
	if err := protocoljson.Validate(payload); err != nil {
		return nil, fmt.Errorf("malformed JSON in %s: %w", path, err)
	}
	var raw any
	if err := json.Unmarshal(payload, &raw); err != nil {
		return nil, fmt.Errorf("malformed JSON in %s: %w", path, err)
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must contain a JSON object", path)
	}
	if obj["schema_version"] != float64(manifest.SchemaVersion) {
		return nil, verr.New("schema_version", "unsupported hybrid Skillfile schema; this Skillfile requires a newer tool")
	}
	parsed, err := manifest.Parse(withoutHybridTargets(obj), path)
	if err != nil {
		return nil, err
	}
	targetsByName, err := hybridTargets(obj)
	if err != nil {
		return nil, err
	}
	var decls []HybridDecl
	for _, decl := range parsed.Skills {
		decls = append(decls, HybridDecl{Decl: decl, Targets: targetsByName[decl.Name]})
	}
	return decls, nil
}

func hybridTargets(obj map[string]any) (map[string][]string, error) {
	targets := map[string][]string{}
	rawSkills, _ := obj["skills"].([]any)
	for index, rawEntry := range rawSkills {
		entry, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		name, _ := entry["name"].(string)
		rawTargets, present := entry["targets"]
		if !present {
			return nil, verr.New(fmt.Sprintf("skills[%d]", index),
				"hybrid skill requires a non-empty 'targets' list (project alias, absolute path, or path glob)")
		}
		list, ok := rawTargets.([]any)
		if !ok || len(list) == 0 {
			return nil, verr.New(fmt.Sprintf("skills[%d].targets", index), "must be a non-empty list of strings")
		}
		var values []string
		for _, item := range list {
			text, ok := item.(string)
			if !ok || text == "" {
				return nil, verr.New(fmt.Sprintf("skills[%d].targets", index), "must be a non-empty list of strings")
			}
			values = append(values, text)
		}
		if name != "" {
			targets[name] = values
		}
	}
	return targets, nil
}

// AppliesToProject reports whether a hybrid declaration targets the project:
// by declared alias, exact resolved path, or path glob (Spec §9.3).
func AppliesToProject(decl HybridDecl, aliases []string, projectPath string) bool {
	resolved, err := filepath.Abs(projectPath)
	if err != nil {
		resolved = projectPath
	}
	resolved = strings.ReplaceAll(resolved, `\`, "/")
	aliasSet := map[string]bool{}
	for _, alias := range aliases {
		if alias != "" {
			aliasSet[alias] = true
		}
	}
	for _, target := range decl.Targets {
		if aliasSet[target] {
			return true
		}
		candidate := strings.ReplaceAll(target, `\`, "/")
		if candidate == resolved {
			return true
		}
		if matched, _ := filepath.Match(candidate, resolved); matched {
			return true
		}
	}
	return false
}

// AddHybridDecl adds or replaces a hybrid declaration with its targets.
func AddHybridDecl(home, name, refKind, refValue, git string, targets []string) error {
	path := HybridManifestPath(home)
	obj := map[string]any{"schema_version": float64(manifest.SchemaVersion), "skills": []any{}}
	state, err := stateread.ReadFile(path) // #nosec G304 -- the path is derived from the manager home, not user input.
	if err != nil {
		return fmt.Errorf("read hybrid manifest: %w", err)
	}
	if state.Kind == stateread.KindPresent {
		if _, err := ParseHybridDecls(state.Bytes, path); err != nil {
			return stateread.UnusableError(path, err)
		}
		var raw any
		if err := json.Unmarshal(state.Bytes, &raw); err != nil {
			return stateread.UnusableError(path, err)
		}
		existing, ok := raw.(map[string]any)
		if !ok {
			return stateread.UnusableError(path, fmt.Errorf("hybrid manifest must contain a JSON object"))
		}
		obj = existing
	}
	entry := map[string]any{"name": name, refKind: refValue, "targets": toAny(targets)}
	if git != "" {
		entry["git"] = git
	}
	skills, _ := obj["skills"].([]any)
	replaced := false
	for index, rawEntry := range skills {
		if existing, ok := rawEntry.(map[string]any); ok && existing["name"] == name {
			skills[index] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		skills = append(skills, entry)
	}
	obj["skills"] = skills
	if _, err := manifest.Parse(withoutHybridTargets(obj), path); err != nil {
		return err
	}
	if _, err := hybridTargets(obj); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(payload, '\n'), 0o644)
}

func withoutHybridTargets(object map[string]any) map[string]any {
	copyObject := make(map[string]any, len(object))
	for key, value := range object {
		copyObject[key] = value
	}
	if rawSkills, ok := object["skills"].([]any); ok {
		skills := make([]any, 0, len(rawSkills))
		for _, rawEntry := range rawSkills {
			entry, ok := rawEntry.(map[string]any)
			if !ok {
				skills = append(skills, rawEntry)
				continue
			}
			copyEntry := make(map[string]any, len(entry))
			for key, value := range entry {
				if key != "targets" {
					copyEntry[key] = value
				}
			}
			skills = append(skills, copyEntry)
		}
		copyObject["skills"] = skills
	}
	return copyObject
}

// RemoveHybridDecl removes a hybrid declaration by name.
func RemoveHybridDecl(home, name string) error {
	path := HybridManifestPath(home)
	state, err := stateread.ReadFile(path) // #nosec G304 -- machine home
	if err != nil {
		return fmt.Errorf("read hybrid manifest: %w", err)
	}
	if state.Kind == stateread.KindAbsent {
		return fmt.Errorf("skill not declared in hybrid Skillfile: %s: %w", name, stateread.AbsentError(path))
	}
	if _, err := ParseHybridDecls(state.Bytes, path); err != nil {
		return stateread.UnusableError(path, err)
	}
	var raw any
	if err := json.Unmarshal(state.Bytes, &raw); err != nil {
		return stateread.UnusableError(path, err)
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return stateread.UnusableError(path, fmt.Errorf("hybrid manifest must contain a JSON object"))
	}
	skills, _ := obj["skills"].([]any)
	kept := make([]any, 0, len(skills))
	for _, rawEntry := range skills {
		if entry, ok := rawEntry.(map[string]any); ok && entry["name"] == name {
			continue
		}
		kept = append(kept, rawEntry)
	}
	if len(kept) == len(skills) {
		return fmt.Errorf("skill not declared in hybrid Skillfile: %s", name)
	}
	obj["skills"] = kept
	out, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644)
}

func toAny(values []string) []any {
	out := make([]any, len(values))
	for index, value := range values {
		out[index] = value
	}
	return out
}
