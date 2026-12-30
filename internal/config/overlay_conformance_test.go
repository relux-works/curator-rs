package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const (
	pinnedSpecPin                = "2743676ec7706ae20042bda94424e714d65953a1"
	pinnedManifestSHA256         = "6f832d813efc768ea154a7d5076b512ab4be6aa9409d92e11469d21ea9bc69f5"
	pinnedOverlayVectorsSHA256   = "13eb8c662711cf9c3f86f4a4cc73b407b21923be435fb4c368f18c7f7fbce146"
	pinnedSourceIdentitiesSHA256 = "5a11e96878835217f5fa2bcf08f6644fa2e080df2fb7dd12c85b3a0ab5b44642"
)

type conformanceProvenance struct {
	SpecRepo           string            `json:"spec_repo"`
	SpecPin            string            `json:"spec_pin"`
	ManifestSHA256     string            `json:"manifest_sha256"`
	SourceIdentSHA256  string            `json:"source_identities_sha256"`
	ManagerV2SHA256    string            `json:"manager_config_v2_vectors_sha256"`
	OverlayVecsSHA256  string            `json:"overlay_vectors_sha256"`
	OverlaySchemaCases map[string]string `json:"overlay_schema_cases"`
}

type overlayVectorCase struct {
	Name     string         `json:"name"`
	Input    map[string]any `json:"input"`
	Expected map[string]any `json:"expected"`
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func loadVerifiedProvenance(t *testing.T) conformanceProvenance {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "conformance", "provenance.json"))
	if err != nil {
		t.Fatalf("read conformance provenance: %v", err)
	}
	var prov conformanceProvenance
	if err := json.Unmarshal(raw, &prov); err != nil {
		t.Fatalf("parse conformance provenance: %v", err)
	}
	if prov.SpecRepo != "relux-works/curator-spec" || prov.SpecPin != pinnedSpecPin || prov.ManifestSHA256 != pinnedManifestSHA256 {
		t.Fatalf("unexpected conformance provenance pin: %+v", prov)
	}
	if prov.SourceIdentSHA256 != pinnedSourceIdentitiesSHA256 || prov.OverlayVecsSHA256 != pinnedOverlayVectorsSHA256 {
		t.Fatalf("unexpected conformance vector digests: %+v", prov)
	}
	if len(prov.OverlaySchemaCases) != 14 {
		t.Fatalf("provenance overlay schema case count = %d, want 14", len(prov.OverlaySchemaCases))
	}
	return prov
}

// TestOverlayConformancePassesWithPermissionsAndSourceSigners drives all 14
// published overlay schema cases from relux-works/curator-spec@2743676e
// through Load and all 14 published overlay vectors through Parse + complete
// environments EffectiveJSON comparison with shipped-posture normalization.
func TestOverlayConformancePassesWithPermissionsAndSourceSigners(t *testing.T) {
	prov := loadVerifiedProvenance(t)

	// 14 published valid-overlay-*.json schema cases through Load.
	t.Run("schema-cases", func(t *testing.T) {
		dir := filepath.Join("testdata", "conformance", "overlay-schema-cases")
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "valid-overlay-") && strings.HasSuffix(e.Name(), ".json") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		if len(names) != 14 {
			t.Fatalf("vendored valid-overlay schema cases = %d, want 14", len(names))
		}
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				wantDigest, ok := prov.OverlaySchemaCases[name]
				if !ok {
					t.Fatalf("unpinned overlay schema case %s", name)
				}
				payload, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				if gotDigest := sha256HexBytes(payload); gotDigest != wantDigest {
					t.Fatalf("%s sha256 = %s, want %s", name, gotDigest, wantDigest)
				}
				var input map[string]any
				if err := json.Unmarshal(payload, &input); err != nil {
					t.Fatal(err)
				}
				environments, ok := input["environments"].(map[string]any)
				if !ok {
					t.Fatalf("%s has no environments object", name)
				}
				for _, field := range []string{"permissions", "source_signers", "require_source_signers"} {
					if _, exists := environments[field]; !exists {
						t.Fatalf("%s does not carry the published %q field", name, field)
					}
				}
				if _, err := Load(writeConfig(t, t.TempDir(), "config.json", string(payload)), nil); err != nil {
					t.Fatalf("Load rejects published valid overlay case %s: %v", name, err)
				}
			})
		}
	})

	// 14 published overlay vectors through Parse + complete EffectiveJSON comparison.
	t.Run("effective-json-vectors", func(t *testing.T) {
		payload, err := os.ReadFile(filepath.Join("testdata", "conformance", "overlay-vectors.json"))
		if err != nil {
			t.Fatal(err)
		}
		if gotDigest := sha256HexBytes(payload); gotDigest != pinnedOverlayVectorsSHA256 {
			t.Fatalf("overlay-vectors.json sha256 = %s, want %s", gotDigest, pinnedOverlayVectorsSHA256)
		}
		var vectors []overlayVectorCase
		if err := json.Unmarshal(payload, &vectors); err != nil {
			t.Fatal(err)
		}
		expectedNames := map[string]bool{
			"schema2-overlay-git-git-uppercase":            true,
			"schema2-overlay-git-http-uppercase":           true,
			"schema2-overlay-git-https-uppercase":          true,
			"schema2-overlay-git-scp":                      true,
			"schema2-overlay-git-scp-no-user":              true,
			"schema2-overlay-git-single-letter-host":       true,
			"schema2-overlay-git-ssh-uppercase":            true,
			"schema2-overlay-path-colon-later-segment":     true,
			"schema2-overlay-path-relative":                true,
			"schema2-overlay-path-source":                  true,
			"schema2-overlay-path-windows-backslash":       true,
			"schema2-overlay-path-windows-double-slash":    true,
			"schema2-overlay-path-windows-lowercase-drive": true,
			"schema2-overlay-path-windows-slash":           true,
		}
		seen := map[string]bool{}
		for _, tc := range vectors {
			if !expectedNames[tc.Name] {
				t.Fatalf("unexpected overlay vector %q", tc.Name)
			}
			if seen[tc.Name] {
				t.Fatalf("duplicate overlay vector %q", tc.Name)
			}
			seen[tc.Name] = true
			t.Run(tc.Name, func(t *testing.T) {
				encoded, err := json.Marshal(tc.Input)
				if err != nil {
					t.Fatal(err)
				}
				var obj map[string]any
				if err := json.Unmarshal(encoded, &obj); err != nil {
					t.Fatal(err)
				}
				cfg, err := Parse(obj, "vector.json")
				if err != nil {
					t.Fatalf("Parse rejects published valid overlay vector %s: %v", tc.Name, err)
				}
				rendered, err := json.Marshal(cfg.EffectiveJSON())
				if err != nil {
					t.Fatal(err)
				}
				var got map[string]any
				if err := json.Unmarshal(rendered, &got); err != nil {
					t.Fatal(err)
				}
				gotEnv, gotOK := got["environments"].(map[string]any)
				want := managerVectorExpectedForShippedPosture(tc.Input, tc.Expected)
				wantEnv, wantOK := want["environments"].(map[string]any)
				if !gotOK || !wantOK {
					t.Fatalf("%s lacks the environments EffectiveJSON object", tc.Name)
				}
				for _, field := range []string{"permissions", "source_signers", "require_source_signers"} {
					if _, exists := wantEnv[field]; !exists {
						t.Fatalf("%s expected EffectiveJSON omits the published %q field", tc.Name, field)
					}
				}
				if diffs := jsonDifferencePaths("environments", gotEnv, wantEnv); len(diffs) != 0 {
					t.Fatalf("%s EffectiveJSON differences = %v, want none", tc.Name, diffs)
				}
			})
		}
		if len(seen) != 14 {
			t.Fatalf("published valid overlay vectors = %d, want 14", len(seen))
		}
	})
}

func cloneStringAnyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func managerVectorExpectedForShippedPosture(input, expected map[string]any) map[string]any {
	if SecurityPostureRevision != "B" || input["schema_version"] != float64(SchemaVersion2) {
		return expected
	}
	if posture, present := input["security_posture"]; present && posture != SecurityPostureHardened {
		return expected
	}
	expectedEnv, ok := expected["environments"].(map[string]any)
	if !ok {
		return expected
	}
	result := cloneStringAnyMap(expected)
	env := cloneStringAnyMap(expectedEnv)
	inputEnv, _ := input["environments"].(map[string]any)
	for knob, value := range map[string]any{"transitive_system_modules": "error", "require_source_signers": true} {
		if _, explicit := inputEnv[knob]; !explicit {
			if _, compared := expectedEnv[knob]; compared {
				env[knob] = value
			}
		}
	}
	result["environments"] = env
	return result
}

func TestManagerVectorPostureDefaultsPreserveExplicitKnobs(t *testing.T) {
	expected := map[string]any{"environments": map[string]any{"transitive_system_modules": "drop", "require_source_signers": false, "other_knob": "unchanged"}}
	for _, tc := range []struct {
		name       string
		input      map[string]any
		transitive string
		signers    bool
	}{
		{"schema2-default", map[string]any{"schema_version": float64(2)}, "error", true},
		{"schema1", map[string]any{"schema_version": float64(1)}, "drop", false},
		{"permissive", map[string]any{"schema_version": float64(2), "security_posture": "permissive"}, "drop", false},
		{"explicit-knobs", map[string]any{"schema_version": float64(2), "environments": map[string]any{"transitive_system_modules": "drop", "require_source_signers": false}}, "drop", false},
		{"one-explicit-knob", map[string]any{"schema_version": float64(2), "environments": map[string]any{"require_source_signers": false}}, "error", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := managerVectorExpectedForShippedPosture(tc.input, expected)["environments"].(map[string]any)
			if got["transitive_system_modules"] != tc.transitive || got["require_source_signers"] != tc.signers || got["other_knob"] != "unchanged" || len(got) != 3 {
				t.Fatalf("adjusted vector = %#v", got)
			}
		})
	}
	if original := expected["environments"].(map[string]any); original["transitive_system_modules"] != "drop" || original["require_source_signers"] != false {
		t.Fatal("posture expectation selection mutated the published vector")
	}
}

func exactManagerEffectiveJSON(actual, expected map[string]any) bool {
	actualJSON, actualErr := json.Marshal(actual)
	expectedJSON, expectedErr := json.Marshal(expected)
	return actualErr == nil && expectedErr == nil && bytes.Equal(actualJSON, expectedJSON)
}

func TestManagerEffectiveJSONComparisonRejectsExtraKnobs(t *testing.T) {
	actual := map[string]any{
		"existing":                  true,
		"transitive_system_modules": "drop",
	}
	expected := map[string]any{"existing": true}
	if exactManagerEffectiveJSON(actual, expected) {
		t.Fatal("normalized output with an unexpected manager knob matched the expected vector")
	}
}

func managerEffectiveJSONMatchesVector(actual, expected map[string]any) bool {
	if len(expected) == len(actual) {
		return exactManagerEffectiveJSON(actual, expected)
	}
	if len(expected) > len(actual) {
		return false
	}
	for key, expectedValue := range expected {
		actualValue, ok := actual[key]
		if !ok {
			return false
		}
		actualJSON, actualErr := json.Marshal(actualValue)
		expectedJSON, expectedErr := json.Marshal(expectedValue)
		if actualErr != nil || expectedErr != nil || !bytes.Equal(actualJSON, expectedJSON) {
			return false
		}
	}
	return true
}

func TestProjectedManagerEffectiveJSONRejectsExtraEnvironmentKnob(t *testing.T) {
	actual := map[string]any{
		"environments": map[string]any{
			"existing":                  true,
			"transitive_system_modules": "drop",
		},
		"adapter_mode": "auto",
	}
	expected := map[string]any{"environments": map[string]any{"existing": true}}
	if managerEffectiveJSONMatchesVector(actual, expected) {
		t.Fatal("projected vector matched despite an unexpected environments knob")
	}
}

func jsonDifferencePaths(prefix string, got, want any) []string {
	gotObject, gotMap := got.(map[string]any)
	wantObject, wantMap := want.(map[string]any)
	if !gotMap || !wantMap {
		if reflect.DeepEqual(got, want) {
			return nil
		}
		return []string{prefix}
	}
	keys := make(map[string]bool, len(gotObject)+len(wantObject))
	for key := range gotObject {
		keys[key] = true
	}
	for key := range wantObject {
		keys[key] = true
	}
	var diffs []string
	for key := range keys {
		childPrefix := key
		if prefix != "" {
			childPrefix = prefix + "." + key
		}
		gotVal, gotOK := gotObject[key]
		wantVal, wantOK := wantObject[key]
		if !gotOK || !wantOK {
			diffs = append(diffs, childPrefix)
			continue
		}
		diffs = append(diffs, jsonDifferencePaths(childPrefix, gotVal, wantVal)...)
	}
	return diffs
}

// TestSystemModuleSchemaDiagnosticsSelfContained drives all 7 E2 system-module
// schema cases (5 manager + 2 system) through Load and verifies exact knob
// diagnostic attribution without requiring an external conformance checkout.
func TestSystemModuleSchemaDiagnosticsSelfContained(t *testing.T) {
	cases := []struct {
		name, doc, wantKnob string
		system              bool
	}{
		{"invalid-transitive-value", `{"schema_version":2,"skills_root":"/tmp/s","projects":{},"environments":{"transitive_system_modules":"bogus"}}`, "transitive_system_modules", false},
		{"invalid-waiver-missing-reason", `{"schema_version":2,"skills_root":"/tmp/s","projects":{},"environments":{"system_module_waivers":[{"package":"example-pkg"}]}}`, "system_module_waivers", false},
		{"invalid-waiver-package-grammar", `{"schema_version":2,"skills_root":"/tmp/s","projects":{},"environments":{"system_module_waivers":[{"package":"github.com/example/p","reason":"ok"}]}}`, "system_module_waivers", false},
		{"invalid-waiver-unknown-field", `{"schema_version":2,"skills_root":"/tmp/s","projects":{},"environments":{"system_module_waivers":[{"package":"example-pkg","reason":"ok","extra":1}]}}`, "system_module_waivers", false},
		{"system-invalid-transitive-value", `{"schema_version":2,"locked":["environments.transitive_system_modules"],"environments":{"transitive_system_modules":"bogus"}}`, "transitive_system_modules", true},
		{"system-invalid-transitive-drop-direction", `{"schema_version":2,"locked":["environments.transitive_system_modules"],"environments":{"transitive_system_modules":"drop"}}`, "transitive_system_modules", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.system {
				userPath := writeConfig(t, dir, "config.json", `{"schema_version":2,"skills_root":"/tmp/s","projects":{}}`)
				sysPath := writeConfig(t, dir, "system.json", tc.doc)
				t.Setenv("CURATOR_SYSTEM_CONFIG", sysPath)
				if _, err := Load(userPath, nil); err == nil || !strings.Contains(err.Error(), tc.wantKnob) {
					t.Fatalf("Load system E2 case %s error = %v, want %q", tc.name, err, tc.wantKnob)
				}
				return
			}
			userPath := writeConfig(t, dir, "config.json", tc.doc)
			if _, err := Load(userPath, nil); err == nil || !strings.Contains(err.Error(), tc.wantKnob) {
				t.Fatalf("Load manager E2 case %s error = %v, want %q", tc.name, err, tc.wantKnob)
			}
		})
	}
	validPath := writeConfig(t, t.TempDir(), "config.json", `{"schema_version":2,"skills_root":"/tmp/s","projects":{},"environments":{"system_module_waivers":[{"package":"example-pkg","reason":"operator approved"}]}}`)
	cfg, err := Load(validPath, nil)
	if err != nil {
		t.Fatalf("Load valid system_module_waivers failed: %v", err)
	}
	if len(cfg.Env.SystemModuleWaivers) != 1 || cfg.Env.SystemModuleWaivers[0].Package != "example-pkg" {
		t.Fatalf("parsed system_module_waivers = %+v", cfg.Env.SystemModuleWaivers)
	}
}
