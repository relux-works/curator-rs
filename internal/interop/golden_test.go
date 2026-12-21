// Package interop consumes the authoritative external Curator Protocol suite.
// It contains no implementation-owned expected values.
//
// Every case here reads an artefact the committed SPEC_PIN root publishes, and
// reads it WITHOUT a guard, so a root that drops one goes red with the open()
// error naming the file. The package is therefore deliberately absent from
// `.github/ci/root-artifacts.tsv`.
//
// The environments conformance cases are NOT here. They read families the
// pinned root does not publish, so they live in `internal/interop/environments`,
// which declares those families and is deferred as a whole against a root
// without them. Keeping them here would have forced a choice between deferring
// these pre-environments cases on every default lane and letting a candidate
// root drop an environments family unnoticed.
package interop

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/conformancecoverage"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/identity"
	"github.com/relux-works/curator-rs/internal/marker"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/registry"
	"github.com/relux-works/curator-rs/internal/skillspec"
	"github.com/relux-works/curator-rs/internal/whitelist"
)

func suiteRoot(t *testing.T) string {
	t.Helper()
	root := os.Getenv("CURATOR_CONFORMANCE_ROOT")
	if root == "" {
		t.Skip("CURATOR_CONFORMANCE_ROOT is not set")
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(absolute, "manifest.json")); err != nil {
		t.Fatalf("invalid CURATOR_CONFORMANCE_ROOT: %v", err)
	}
	return absolute
}

func TestGoldenMarkerObject(t *testing.T) {
	dir := t.TempDir()
	wantContextHash := readGolden(t, "expected/context_sha256.txt")
	wantFiles := []string{".skill_triggers/en.md", "SKILL.md", "references/notes.md"}
	wantPayload, err := os.ReadFile(golden(t, "expected/marker.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, marker.Name), wantPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	read := marker.Read(dir)
	if read == nil {
		t.Fatal("released legacy marker is no longer readable")
	}
	if read.SchemaVersion != marker.LegacySchemaVersion || read.Name != "golden-skill" ||
		read.ContentSHA256 != wantContextHash || !reflect.DeepEqual(read.Files, wantFiles) {
		t.Fatalf("released legacy marker decoded incorrectly: %#v", read)
	}
}

func golden(t *testing.T, rel string) string {
	t.Helper()
	return filepath.Join(suiteRoot(t), filepath.FromSlash(rel))
}

func readGolden(t *testing.T, rel string) string {
	t.Helper()
	payload, err := os.ReadFile(golden(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(payload))
}

func TestGoldenSnapshotHash(t *testing.T) {
	got, err := hashing.ContentSHA256(golden(t, "fixtures/skill"), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := readGolden(t, "expected/snapshot_sha256.txt")
	if got != want {
		t.Fatalf("snapshot hash diverges from golden:\n got %s\nwant %s", got, want)
	}
}

func TestGoldenContextCopy(t *testing.T) {
	fixture := golden(t, "fixtures/skill")
	spec, err := skillspec.Load(fixture)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "ctx")
	includeScripts := len(spec.Commands) == 0
	files, err := whitelist.CopyContext(fixture, dest, includeScripts, spec.RuntimeRoots)
	if err != nil {
		t.Fatal(err)
	}

	var wantFiles []string
	if err := json.Unmarshal([]byte(readGolden(t, "expected/context_files.json")), &wantFiles); err != nil {
		t.Fatal(err)
	}
	gotJSON, _ := json.Marshal(files)
	wantJSON, _ := json.Marshal(wantFiles)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("context file list diverges:\n got %s\nwant %s", gotJSON, wantJSON)
	}

	gotHash, err := hashing.ContentSHA256(dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := readGolden(t, "expected/context_sha256.txt")
	if gotHash != wantHash {
		t.Fatalf("context hash diverges from golden:\n got %s\nwant %s", gotHash, wantHash)
	}
}

func readSigned(t *testing.T, rel string) map[string]any {
	t.Helper()
	var payload map[string]any
	decoder := json.NewDecoder(bytes.NewReader([]byte(readGolden(t, rel))))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestGoldenRegistryObjects(t *testing.T) {
	pinned := readGolden(t, "expected/registry/pinned_key.txt")
	keys := []string{pinned}

	audited := readSigned(t, "expected/registry/record_audited.json")
	if !registry.VerifySigned(audited, keys) {
		t.Fatal("golden audited record must verify against the pinned key")
	}
	revoked := readSigned(t, "expected/registry/record_revoked.json")
	if !registry.VerifySigned(revoked, keys) {
		t.Fatal("golden revoked record must verify")
	}
	forged := readSigned(t, "expected/registry/record_forged.json")
	if registry.VerifySigned(forged, keys) {
		t.Fatal("forged record must not verify")
	}
	wrongKeyID := readSigned(t, "expected/registry/record_wrong_key_id.json")
	if registry.VerifySigned(wrongKeyID, keys) {
		t.Fatal("record with a wrong key id must not verify")
	}
	snapshot := readSigned(t, "expected/registry/snapshot.json")
	if !registry.VerifySigned(snapshot, keys) {
		t.Fatal("golden snapshot must verify")
	}

	// wrong key rejects everything
	other := "ed25519:" + strings.Repeat("A", 43) + "="
	if registry.VerifySigned(audited, []string{other}) {
		t.Fatal("wrong key must not verify")
	}
}

type canonicalValidVectorCase struct {
	Name      string         `json:"name"`
	Input     map[string]any `json:"input"`
	Canonical string         `json:"canonical_utf8"`
}

type canonicalInvalidVectorCase struct {
	Name      string `json:"name"`
	InputText string `json:"input_text"`
}

type sourceIdentityVectorCase struct {
	Input    string  `json:"input"`
	Identity *string `json:"identity"`
	Error    string  `json:"error"`
}

type simpleValidityVectorCase struct {
	ID    string
	Input string `json:"input"`
	Valid bool   `json:"valid"`
}

type managerConfigVectorCase struct {
	Name     string                      `json:"name"`
	Input    map[string]any              `json:"input"`
	Valid    bool                        `json:"valid"`
	Expected managerConfigVectorExpected `json:"expected"`
}

type managerConfigVectorExpected struct {
	DefaultAgents            []string `json:"default_agents"`
	AdapterMode              string   `json:"adapter_mode"`
	ProjectAlias             string   `json:"project_alias"`
	CheckoutAlias            string   `json:"checkout_alias"`
	RegistryURLs             []string `json:"registry_urls"`
	SnapshotMaxAgeSeconds    int      `json:"snapshot_max_age_seconds"`
	SnapshotClockSkewSeconds int      `json:"snapshot_clock_skew_seconds"`
	CacheTTLSeconds          int      `json:"cache_ttl_seconds"`
	OfflineGraceSeconds      int      `json:"offline_grace_seconds"`
	MaxRequestBytes          int      `json:"max_request_bytes"`
}

func TestCanonicalJSONVectors(t *testing.T) {
	payload, err := os.ReadFile(golden(t, "vectors/canonical-valid.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var cases []canonicalValidVectorCase
	if err := decoder.Decode(&cases); err != nil {
		t.Fatal(err)
	}
	conformancecoverage.Run(t, "interop/canonical-valid-vectors", cases,
		func(tc canonicalValidVectorCase) string { return tc.Name }, func(t *testing.T, testCase canonicalValidVectorCase) {
			got, err := registry.CanonicalBytesChecked(testCase.Input)
			if err != nil {
				t.Fatalf("%s: %v", testCase.Name, err)
			}
			if string(got) != testCase.Canonical {
				t.Fatalf("%s canonical bytes:\n got %s\nwant %s", testCase.Name, got, testCase.Canonical)
			}
		})

	invalidPayload, err := os.ReadFile(golden(t, "vectors/canonical-invalid.json"))
	if err != nil {
		t.Fatal(err)
	}
	var invalidCases []canonicalInvalidVectorCase
	if err := json.Unmarshal(invalidPayload, &invalidCases); err != nil {
		t.Fatal(err)
	}
	conformancecoverage.Run(t, "interop/canonical-invalid-vectors", invalidCases,
		func(tc canonicalInvalidVectorCase) string { return tc.Name }, func(t *testing.T, testCase canonicalInvalidVectorCase) {
			raw := []byte(testCase.InputText)
			if err := protocoljson.Validate(raw); err != nil {
				return
			}
			var input map[string]any
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.UseNumber()
			if err := decoder.Decode(&input); err != nil {
				t.Fatalf("protocoljson.Validate accepted input that JSON decoding rejects: %v", err)
			}
			if _, err := registry.CanonicalBytesChecked(input); err == nil {
				t.Errorf("%s CCJ-1 input was accepted, want rejection", testCase.Name)
			}
		})
}

func TestSourceIdentityVectors(t *testing.T) {
	payload, err := os.ReadFile(golden(t, "vectors/source-identities.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []sourceIdentityVectorCase
	if err := json.Unmarshal(payload, &cases); err != nil {
		t.Fatal(err)
	}
	indexed := make([]struct {
		ID   string
		Case sourceIdentityVectorCase
	}, len(cases))
	for i, testCase := range cases {
		indexed[i] = struct {
			ID   string
			Case sourceIdentityVectorCase
		}{ID: "case-" + strconv.Itoa(i+1), Case: testCase}
	}
	conformancecoverage.Run(t, "interop/source-identity-vectors", indexed,
		func(tc struct {
			ID   string
			Case sourceIdentityVectorCase
		}) string {
			return tc.ID
		}, func(t *testing.T, row struct {
			ID   string
			Case sourceIdentityVectorCase
		}) {
			testCase := row.Case
			got, err := identity.Parse(testCase.Input)
			if testCase.Error != "" {
				if err == nil {
					t.Errorf("Parse(%q) = %q, want error %s", testCase.Input, got, testCase.Error)
				}
				return
			}
			if err != nil {
				t.Errorf("Parse(%q): %v", testCase.Input, err)
				return
			}
			want := ""
			if testCase.Identity != nil {
				want = *testCase.Identity
			}
			if got != want {
				t.Errorf("Parse(%q) = %q, want %q", testCase.Input, got, want)
			}
		})
}

func TestIdentifierVectors(t *testing.T) {
	payload, err := os.ReadFile(golden(t, "vectors/identifiers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var published []simpleValidityVectorCase
	if err := json.Unmarshal(payload, &published); err != nil {
		t.Fatal(err)
	}
	cases := indexSimpleCases(published)
	conformancecoverage.Run(t, "interop/identifier-vectors", cases,
		func(tc simpleValidityVectorCase) string { return tc.ID }, func(t *testing.T, testCase simpleValidityVectorCase) {
			if got := identifiers.Valid(testCase.Input); got != testCase.Valid {
				t.Errorf("identifier %q valid=%v, want %v", testCase.Input, got, testCase.Valid)
			}
		})
}

func indexSimpleCases(published []simpleValidityVectorCase) []simpleValidityVectorCase {
	cases := make([]simpleValidityVectorCase, len(published))
	for i, testCase := range published {
		testCase.ID = "case-" + strconv.Itoa(i+1)
		cases[i] = testCase
	}
	return cases
}

func TestLocaleSelectorVectors(t *testing.T) {
	payload, err := os.ReadFile(golden(t, "vectors/locale-selectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var published []simpleValidityVectorCase
	if err := json.Unmarshal(payload, &published); err != nil {
		t.Fatal(err)
	}
	cases := indexSimpleCases(published)
	conformancecoverage.Run(t, "interop/locale-selector-vectors", cases,
		func(tc simpleValidityVectorCase) string { return tc.ID }, func(t *testing.T, testCase simpleValidityVectorCase) {
			if got := identifiers.ValidLocale(testCase.Input); got != testCase.Valid {
				t.Errorf("locale selector %q valid=%v, want %v", testCase.Input, got, testCase.Valid)
			}
		})
}

func TestManagerConfigVectors(t *testing.T) {
	payload, err := os.ReadFile(golden(t, "vectors/manager-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []managerConfigVectorCase
	if err := json.Unmarshal(payload, &cases); err != nil {
		t.Fatal(err)
	}
	conformancecoverage.Run(t, "interop/manager-config-vectors", cases,
		func(tc managerConfigVectorCase) string { return tc.Name }, func(t *testing.T, testCase managerConfigVectorCase) {
			parsed, err := config.Parse(testCase.Input, "config.json")
			if !testCase.Valid {
				if err == nil {
					t.Fatal("manager config was accepted, want rejection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(parsed.DefaultAgents, testCase.Expected.DefaultAgents) || parsed.AdapterMode != testCase.Expected.AdapterMode {
				t.Fatalf("defaults diverge: %+v", parsed)
			}
			var urls []string
			for _, item := range parsed.AuditRegistries {
				urls = append(urls, item.URL)
			}
			if urls == nil {
				urls = []string{}
			}
			if !reflect.DeepEqual(urls, testCase.Expected.RegistryURLs) {
				t.Fatalf("registry URLs = %v, want %v", urls, testCase.Expected.RegistryURLs)
			}
			if testCase.Expected.ProjectAlias != "" {
				project := parsed.Projects["app"]
				if project.ProjectAlias != testCase.Expected.ProjectAlias || project.CheckoutAlias != testCase.Expected.CheckoutAlias {
					t.Fatalf("project aliases = %+v", project)
				}
			}
			if parsed.Audit.SnapshotMaxAgeSeconds != testCase.Expected.SnapshotMaxAgeSeconds ||
				parsed.Audit.SnapshotClockSkewSeconds != testCase.Expected.SnapshotClockSkewSeconds ||
				parsed.Audit.CacheTTLSeconds != testCase.Expected.CacheTTLSeconds ||
				parsed.Audit.OfflineGraceSeconds != testCase.Expected.OfflineGraceSeconds ||
				parsed.Audit.MaxRequestBytes != testCase.Expected.MaxRequestBytes {
				t.Fatalf("audit defaults = %+v, want %+v", parsed.Audit, testCase.Expected)
			}
		})
}

func TestGoldenFederationSemantics(t *testing.T) {
	pinned := readGolden(t, "expected/registry/pinned_key.txt")
	audited := readSigned(t, "expected/registry/record_audited.json")
	revoked := readSigned(t, "expected/registry/record_revoked.json")
	snapHash := readGolden(t, "expected/snapshot_sha256.txt")

	registries := []registry.Registry{
		{Name: "golden-one", URL: "https://one", PublicKeys: []string{pinned}},
		{Name: "golden-two", URL: "https://two", PublicKeys: []string{pinned}},
	}
	fetch := func(url, _, _, _ string) ([]map[string]any, error) {
		if url == "https://one" {
			return []map[string]any{audited}, nil
		}
		return []map[string]any{revoked}, nil
	}
	resolution := registry.Resolve(registries,
		"git.example.com/skills/golden-skill",
		"0123456789abcdef0123456789abcdef01234567",
		snapHash, fetch)
	if resolution.Result != registry.ResultRevoked {
		t.Fatalf("deny-wins over golden records: %+v", resolution)
	}
}
