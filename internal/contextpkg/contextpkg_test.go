package contextpkg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/capabilities"
	"github.com/relux-works/curator-rs/internal/whitelist"
)

// Production entry points under test: ParseManifest, ParseMCP, LoadManifest,
// ValidateModules, ValidateModuleBytes, ReservedEnvName.

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestValidManifestParses checks the happy path, including root-only
// weights and one module with a selector.
func TestValidManifestParses(t *testing.T) {
	manifest, err := ParseManifest([]byte(`{
		"schema_version": 1, "name": "acme", "version": "1.2.0",
		"weights": {"other": 7},
		"context": {"modules": [
			{"path": "a.md"},
			{"path": "b.md", "environments": ["claude_code"], "class": "system"}
		]},
		"requires": {"contexts": {"other": {"git": "https://example.com/other", "range": "^1.0.0", "weight": 7}}}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Name != "acme" || manifest.Version != "1.2.0" || !manifest.HasContext {
		t.Fatalf("manifest %+v", manifest)
	}
	if manifest.Weights["other"] != 7 {
		t.Fatalf("weights %+v", manifest.Weights)
	}
	if len(manifest.Modules) != 2 || manifest.Modules[1].Class != "system" {
		t.Fatalf("modules %+v", manifest.Modules)
	}
	if manifest.Contexts["other"].Range != "^1.0.0" || manifest.Contexts["other"].Form() != "range" {
		t.Fatalf("requirement %+v", manifest.Contexts["other"])
	}
}

// TestUnknownFieldIsRejected narrows the strict-reader gate: unknown fields
// anywhere must fail with context_manifest_invalid. A mutant that tolerates
// one extra key must fail this test.
func TestUnknownFieldIsRejected(t *testing.T) {
	payloads := []string{
		`{"schema_version": 1, "name": "a", "version": "1.0.0", "surprise": 1}`,
		`{"schema_version": 1, "name": "a", "version": "1.0.0", "context": {"modules": [{"path": "a.md", "bogus": true}]}}`,
		`{"schema_version": 1, "name": "a", "version": "1.0.0", "requires": {"contexts": {"x": {"git": "u", "range": "*", "bogus": 1}}}}`,
	}
	for _, payload := range payloads {
		_, err := ParseManifest([]byte(payload))
		if err == nil {
			t.Fatalf("payload %s must not parse", payload)
		}
		diag, ok := err.(*Diagnostic)
		if !ok || diag.Code != DiagManifestInvalid {
			t.Fatalf("payload %s error %v carries no %s", payload, err, DiagManifestInvalid)
		}
	}
}

// TestRequirementNeedsExactlyOneForm narrows the form gate: zero or two of
// range/tag/revision must fail.
func TestRequirementNeedsExactlyOneForm(t *testing.T) {
	for _, requires := range []string{
		`{"contexts": {"x": {"git": "u"}}}`,
		`{"contexts": {"x": {"git": "u", "range": "*", "tag": "v1.0.0"}}}`,
	} {
		_, err := ParseManifest([]byte(`{"schema_version": 1, "name": "a", "version": "1.0.0", "requires": ` + requires + `}`))
		if err == nil {
			t.Fatalf("requires %s must not parse", requires)
		}
	}
}

// TestProfileSkillCapabilitiesUseNativeGrammar proves schema 4 forwards every
// accepted capability form through the same parser as native skill manifests.
func TestProfileSkillCapabilitiesUseNativeGrammar(t *testing.T) {
	for _, raw := range []string{
		`{}`,
		`{"network":"none","filesystem":"none","exec":"none","secrets":"none","env_read":"none"}`,
		`{"network":["api.example.net","*.example.org"],"filesystem":"home-config","exec":["python3"],"secrets":["tracker-cli"],"env_read":["HOME","MY_VAR1"],"prompt_scope":"fetch docs"}`,
		`{"filesystem":"repo"}`,
		`{"filesystem":["~/notes","/var/data","relative/ok"]}`,
	} {
		t.Run(raw, func(t *testing.T) {
			payload := []byte(`{"schema_version":4,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"git":"https://source.example.org/guide","range":"*","capabilities":` + raw + `}}}}`)
			manifest, err := ParseManifest(payload)
			if err != nil {
				t.Fatalf("schema-4 declaration refused: %v", err)
			}
			requirement := manifest.Skills["guide"]
			var capabilityObject any
			if err := json.Unmarshal([]byte(raw), &capabilityObject); err != nil {
				t.Fatal(err)
			}
			want, err := capabilities.Parse(capabilityObject)
			if err != nil {
				t.Fatalf("native grammar fixture invalid: %v", err)
			}
			if !requirement.CapabilitiesPresent || !reflect.DeepEqual(requirement.Capabilities, want) {
				t.Fatalf("profile capabilities = %+v, want %+v (present=%v)", requirement.Capabilities, want, requirement.CapabilitiesPresent)
			}
		})
	}
}

// TestProfileSkillCapabilitiesSchemaScope proves old packages keep their
// current schema and root settings behavior when they do not use capabilities.
func TestProfileSkillCapabilitiesSchemaScope(t *testing.T) {
	for _, version := range []string{"1", "3", "4"} {
		payload := `{"schema_version":` + version + `,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"git":"https://source.example.org/guide","range":"*"}}}}`
		manifest, err := ParseManifest([]byte(payload))
		if err != nil {
			t.Fatalf("schema %s without capabilities: %v", version, err)
		}
		if manifest.Skills["guide"].CapabilitiesPresent {
			t.Fatalf("schema %s acquired an absent capability declaration", version)
		}
	}

	legacy := `{"schema_version":3,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"git":"https://source.example.org/guide","range":"*","capabilities":{}}}}}`
	if _, err := ParseManifest([]byte(legacy)); err == nil || !strings.Contains(err.Error(), DiagManifestInvalid) {
		t.Fatalf("schema 3 capability field must remain closed, got %v", err)
	}
	v4 := `{"schema_version":4,"name":"profile","version":"1.0.0","codex_settings":{},"startup_verification":{"level":3},"requires":{"skills":{"guide":{"git":"https://source.example.org/guide","range":"*","capabilities":{}}}}}`
	if manifest, err := ParseManifest([]byte(v4)); err != nil || manifest.StartupVerificationLevel == nil || *manifest.StartupVerificationLevel != 3 {
		t.Fatalf("schema 4 did not retain earlier root fields: manifest=%+v error=%v", manifest, err)
	}
}

// TestProfileSkillCapabilitiesMalformedHaveSpecificCode proves invalid v4
// capability objects fail closed before resolution or publication.
func TestProfileSkillCapabilitiesMalformedHaveSpecificCode(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"unknown":[]}`, `{"network":"all"}`, `{"network":["api.example.net","api.example.net"]}`, `{"prompt_scope":null}`} {
		payload := []byte(`{"schema_version":4,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"git":"https://source.example.org/guide","range":"*","capabilities":` + raw + `}}}}`)
		if _, err := ParseManifest(payload); err == nil || !strings.Contains(err.Error(), DiagSkillCapabilityInvalid) {
			t.Errorf("invalid capability %s: got %v", raw, err)
		}
	}
}

func TestProfileSkillFilesSelection(t *testing.T) {
	payload := `{"schema_version":5,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"git":"https://source.example.org/guide","revision":"` + strings.Repeat("a", 40) + `","files":{"include":["data/*.json"],"exclude":["references/private"]}}}}}`
	manifest, err := ParseManifest([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	want := &whitelist.FileSelection{Include: []string{"data/*.json"}, Exclude: []string{"references/private"}}
	if !reflect.DeepEqual(manifest.Skills["guide"].Files, want) {
		t.Fatalf("file selection = %+v, want %+v", manifest.Skills["guide"].Files, want)
	}

	for _, ver := range []string{"2", "3", "4"} {
		withVer := strings.Replace(payload, `"schema_version":5`, `"schema_version":`+ver, 1)
		if parsed, err := ParseManifest([]byte(withVer)); err != nil || !reflect.DeepEqual(parsed.Skills["guide"].Files, want) {
			t.Fatalf("schema %s must accept file selection, got %+v %v", ver, parsed, err)
		}
	}
	topLevel := `{"schema_version":3,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"directory":"skills/guide","include":["data/*.json"],"exclude":["references/private"]}}}}`
	topManifest, err := ParseManifest([]byte(topLevel))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(topManifest.Skills["guide"].Files, want) {
		t.Fatalf("top-level file selection = %+v, want %+v", topManifest.Skills["guide"].Files, want)
	}
	topManifest.InheritSource("https://source.example.org/repo", strings.Repeat("b", 40))
	if topManifest.Skills["guide"].Git != "https://source.example.org/repo" || topManifest.Skills["guide"].Revision != strings.Repeat("b", 40) {
		t.Fatalf("inherited skill requirement = %+v", topManifest.Skills["guide"])
	}

	legacy := strings.Replace(payload, `"schema_version":5`, `"schema_version":1`, 1)
	if _, err := ParseManifest([]byte(legacy)); err == nil || !strings.Contains(err.Error(), DiagManifestInvalid) {
		t.Fatalf("schema 1 must keep rejecting file selection, got %v", err)
	}
	absent := strings.Replace(payload, `,"files":{"include":["data/*.json"],"exclude":["references/private"]}`, "", 1)
	unchanged, err := ParseManifest([]byte(absent))
	if err != nil || unchanged.Skills["guide"].Files != nil {
		t.Fatalf("schema 5 without a selection changed legacy parsing: %+v %v", unchanged, err)
	}
	empty := strings.Replace(payload, `"files":{"include":["data/*.json"],"exclude":["references/private"]}`, `"files":{}`, 1)
	emptyRules, err := ParseManifest([]byte(empty))
	if err != nil || emptyRules.Skills["guide"].Files != nil {
		t.Fatalf("empty file selection should have no rules: %+v %v", emptyRules, err)
	}
}

func TestProfileSkillFilesSelectionRejectsInvalidPatterns(t *testing.T) {
	for _, raw := range []string{
		`null`,
		`[]`,
		`{"include":null}`,
		`{"include":["../outside.md"]}`,
		`{"include":["/outside.md"]}`,
		`{"include":["references/[broken"]}`,
		`{"exclude":["SKILL.md"]}`,
		`{"exclude":["agent-skill.json"]}`,
		`{"include":["data/guide.json"],"exclude":["data/guide.json"]}`,
		`{"include":["data/*.json"],"extra":true}`,
	} {
		payload := `{"schema_version":5,"name":"profile","version":"1.0.0","requires":{"skills":{"guide":{"git":"https://source.example.org/guide","range":"*","files":` + raw + `}}}}`
		if _, err := ParseManifest([]byte(payload)); err == nil || !strings.Contains(err.Error(), DiagSkillFilesInvalid) {
			t.Errorf("invalid file selection %s: got %v", raw, err)
		}
	}
}

// TestBadRangeInManifestIsRejected checks the manifest surfaces an
// unparsable range with the manifest diagnostic.
func TestBadRangeInManifestIsRejected(t *testing.T) {
	_, err := ParseManifest([]byte(`{"schema_version": 1, "name": "a", "version": "1.0.0",
		"requires": {"contexts": {"x": {"git": "u", "range": "1.0.0 - 2.0.0"}}}}`))
	if err == nil || !strings.Contains(err.Error(), DiagManifestInvalid) {
		t.Fatalf("hyphen range must fail as %s, got %v", DiagManifestInvalid, err)
	}
}

// TestValidMCPParses checks both transports.
func TestValidMCPParses(t *testing.T) {
	stdio, err := ParseMCP([]byte(`{"schema_version": 1, "name": "m", "version": "1.0.0",
		"server": {"transport": "stdio", "command": "serve", "args": ["--x"], "env_names": ["ACME_TOKEN"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if stdio.Server.Command != "serve" || len(stdio.Server.Args) != 1 {
		t.Fatalf("server %+v", stdio.Server)
	}
	http, err := ParseMCP([]byte(`{"schema_version": 1, "name": "m", "version": "1.0.0",
		"server": {"transport": "http", "url": "https://example.com/mcp"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if http.Server.URL != "https://example.com/mcp" {
		t.Fatalf("server %+v", http.Server)
	}
}

// TestMCPGate narrows the agent-mcp.json gate on its three named refusals:
// a pathed command, a non-https URL, and a manager-reserved env name. A
// mutant admitting exactly one of them must fail this test.
func TestMCPGate(t *testing.T) {
	payloads := []string{
		`{"schema_version": 1, "name": "m", "version": "1.0.0", "server": {"transport": "stdio", "command": "./serve", "args": []}}`,
		`{"schema_version": 1, "name": "m", "version": "1.0.0", "server": {"transport": "http", "url": "http://example.com/mcp"}}`,
		`{"schema_version": 1, "name": "m", "version": "1.0.0", "server": {"transport": "stdio", "command": "serve", "args": [], "env_names": ["PATH"]}}`,
	}
	for _, payload := range payloads {
		_, err := ParseMCP([]byte(payload))
		if err == nil {
			t.Fatalf("payload %s must not parse", payload)
		}
		diag, ok := err.(*Diagnostic)
		if !ok || diag.Code != DiagMCPInvalid {
			t.Fatalf("payload %s error %v carries no %s", payload, err, DiagMCPInvalid)
		}
	}
	if !ReservedEnvName("LD_PRELOAD") || ReservedEnvName("ACME_TOKEN") {
		t.Fatal("reserved-name classification is wrong")
	}
}

// TestModuleBytesRules pins the §3 byte rules: LF-only, valid UTF-8,
// exactly one trailing LF.
func TestModuleBytesRules(t *testing.T) {
	if err := ValidateModuleBytes([]byte("hello\n")); err != nil {
		t.Fatalf("valid module rejected: %v", err)
	}
	for _, payload := range []string{"", "no-trailing-lf", "crlf\r\n", "two\n\n", "nul\x00\n"} {
		_ = payload
	}
	if err := ValidateModuleBytes([]byte("no-trailing-lf")); err == nil {
		t.Fatal("missing trailing LF must fail")
	}
	if err := ValidateModuleBytes([]byte("crlf\r\n")); err == nil {
		t.Fatal("CRLF must fail")
	}
	if err := ValidateModuleBytes([]byte("two\n\n")); err == nil {
		t.Fatal("double trailing LF must fail")
	}
	if err := ValidateModuleBytes([]byte{0xff, 0xfe, '\n'}); err == nil {
		t.Fatal("invalid UTF-8 must fail")
	}
}

// TestMissingModuleIsReported checks LoadManifest plus ValidateModules over
// a real package root: a declared but absent module is profile_module_missing.
func TestMissingModuleIsReported(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ManifestName), `{"schema_version": 1, "name": "a",
		"version": "1.0.0", "context": {"modules": [{"path": "gone.md"}]}}`)
	writeFile(t, filepath.Join(root, ContextDir, ".keep"), "x\n")
	manifest, err := LoadManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ValidateModules(root, manifest, nil)
	if err == nil || !strings.Contains(err.Error(), DiagModuleMissing) {
		t.Fatalf("absent module must fail as %s, got %v", DiagModuleMissing, err)
	}
}

// TestUnknownEnvironmentIsAWarning checks the selector discipline: an
// unregistered environment warns with profile_selector_unknown_environment
// and selects nothing, rather than failing.
func TestUnknownEnvironmentIsAWarning(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ManifestName), `{"schema_version": 1, "name": "a",
		"version": "1.0.0", "context": {"modules": [{"path": "a.md", "environments": ["nope"]}]}}`)
	writeFile(t, filepath.Join(root, ContextDir, "a.md"), "hello\n")
	manifest, err := LoadManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	warnings, err := ValidateModules(root, manifest, map[string]bool{"claude_code": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], DiagSelectorUnknownEnvironment) {
		t.Fatalf("warnings %v", warnings)
	}
	if manifest.Modules[0].Applies("claude_code") || !manifest.Modules[0].Applies("nope") {
		t.Fatal("selector applies() is wrong")
	}
}
