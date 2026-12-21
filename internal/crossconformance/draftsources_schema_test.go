package crossconformance

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/audit"
	"github.com/relux-works/curator-rs/internal/buildmeta"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/conformancecoverage"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/marker"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/sourcelock"
)

// Schema-production-entry map. Every index.json entry is driven through
// the reader the manager actually uses on that document; the vendored
// JSON schemas document the oracle but no Go JSON Schema engine is
// executed. Cases with no byte-reader production entry are explicit
// bounds (see draftSchemaBounds), never passes.
var draftSchemaDrivers = map[string]func(t *testing.T, dir string, entry draftSchemaEntry){
	"skillfile-v2.schema.json":      driveSkillfileV2Case,
	"source-policy-v1.schema.json":  driveSourcePolicyCase,
	"source-policy-v2.schema.json":  driveSourcePolicyCase,
	"skillfile-lock-v1.schema.json": driveSkillfileLockCase,
	"local-snapshot-v1.schema.json": driveLocalSnapshotBound,
	"install-marker-v5.schema.json": driveInstallMarkerV5Case,
	"build-receipt-v3.schema.json":  driveBuildReceiptV3Case,
	"source-audit-v1.schema.json":   driveSourceAuditCase,
}

var draftSchemaKnownGaps = map[string]string{
	"install-marker-v6.schema.json": "The install-marker-v6 reader and v2 content-hash behavior are owned by TASK-260917-2tx81l.",
	"skillfile-lock-v2.schema.json": "The skillfile-lock-v2 reader and v2 content-hash behavior are owned by TASK-260917-2tx81l.",
	"source-audit-v2.schema.json":   "The source-audit-v2 reader and v2 content-hash behavior are owned by TASK-260917-2tx81l.",
}

// draftSchemaBounds records every schema case that cannot be driven at
// a production entry, with the exact reason. The harness asserts this
// set exactly: a fixed gap must convert its row to a drive, never
// silently pass.
var draftSchemaBounds = map[string]string{
	// Curator never reads serialized inventory JSON; Capture/OpenLocal
	// recompute inventory from the stored tree. The snapshot vectors
	// drive those production entries.
	"schema-cases/local-snapshot-v1/valid.json":                     "Curator never reads serialized inventory JSON; inventory is recomputed from the stored tree (internal/snapshot Capture/OpenLocal)",
	"schema-cases/local-snapshot-v1/invalid-algorithm.json":         "Curator never reads serialized inventory JSON; inventory is recomputed from the stored tree (internal/snapshot Capture/OpenLocal)",
	"schema-cases/local-snapshot-v1/invalid-unknown-top-level.json": "Curator never reads serialized inventory JSON; inventory is recomputed from the stored tree (internal/snapshot Capture/OpenLocal)",
}

// TestDraftSourcesSchemaCases drives the selected corpus and records any
// published v2-only schema families as explicit owned known gaps.
func TestDraftSourcesSchemaCases(t *testing.T) {
	dir := draftCorpusDir(t)
	entries := loadDraftIndex(t)
	seenBounds := map[string]bool{}
	conformancecoverage.RunOutcomes(t, "skillfile-sources-v1/schema-cases", entries,
		func(entry draftSchemaEntry) string { return entry.Instance }, func(t *testing.T, entry draftSchemaEntry) conformancecoverage.Observation {
			if reason, isKnownGap := draftSchemaKnownGaps[entry.Schema]; isKnownGap {
				t.Logf("KNOWN GAP: %s: %s", entry.Instance, reason)
				return conformancecoverage.Observation{FailureReason: reason}
			}
			driver, ok := draftSchemaDrivers[entry.Schema]
			if !ok {
				t.Fatalf("schema %q has no production-entry driver", entry.Schema)
			}
			if reason, isBound := draftSchemaBounds[entry.Instance]; isBound {
				seenBounds[entry.Instance] = true
				driver(t, dir, entry)
				t.Logf("BOUND: %s", reason)
				return conformancecoverage.Observation{BoundReason: reason}
			}
			driver(t, dir, entry)
			return conformancecoverage.Observation{}
		})
	for instance := range draftSchemaBounds {
		if !seenBounds[instance] {
			t.Errorf("bound case %q not present in the pinned index", instance)
		}
	}
}

func driveSkillfileV2Case(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, "Skillfile.json"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := manifest.Load(project)
	if (err == nil) != entry.Valid {
		t.Fatalf("valid=%v: Load err=%v", entry.Valid, err)
	}
}

func driveSourcePolicyCase(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	_, err := config.ParseSourcePolicy(payload, entry.Instance)
	if (err == nil) != entry.Valid {
		t.Fatalf("valid=%v: ParseSourcePolicy err=%v", entry.Valid, err)
	}
	if err != nil && !strings.Contains(err.Error(), config.CodeRepositoryPolicyInvalid) {
		t.Fatalf("error %q lacks class %q", err, config.CodeRepositoryPolicyInvalid)
	}
}

func driveSkillfileLockCase(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	lock, err := sourcelock.Parse(payload)
	base := filepath.Base(entry.Instance)
	if base == "invalid-hash-version-on-frozen-lock.json" {
		controlPayload := withoutContentHashVersion(t, payload)
		if _, err := sourcelock.Parse(controlPayload); err != nil {
			t.Fatalf("frozen skillfile lock without hash_version is not a valid control: %v", err)
		}
	}
	switch base {
	case "valid.json":
		if err != nil {
			t.Fatalf("valid lock refused: %v", err)
		}
		if lock == nil || len(lock.Members) != 1 {
			t.Fatalf("valid lock parsed to %+v", lock)
		}
	case "valid-git.json", "valid-configured-git.json":
		// Schema-valid but normatively inconsistent: the member
		// directory disagrees with the package directory, which JSON
		// Schema cannot express and sourcelock.Parse refuses before
		// any integrity consult.
		if err == nil || !strings.Contains(err.Error(), "source_member_invalid") {
			t.Fatalf("git fixture err = %v, want source_member_invalid directory disagreement", err)
		}
	default:
		if entry.Valid {
			t.Fatalf("no oracle for valid lock case %q", base)
		}
		if err == nil {
			t.Fatalf("invalid lock case %q accepted", base)
		}
		if !strings.Contains(err.Error(), "source_member_invalid") && !strings.Contains(err.Error(), "source_selection_invalid") {
			t.Fatalf("invalid lock case %q err = %v, want a source diagnostic", base, err)
		}
	}
}

func driveLocalSnapshotBound(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	// Bound by design (see draftSchemaBounds): the only assertion is
	// that the fixture is still the pinned document shape, so a
	// corpus revision that adds a reader-visible field forces this
	// row to be revisited rather than silently passing.
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatalf("fixture is not JSON: %v", err)
	}
	if doc["schema_version"] != float64(1) {
		t.Fatalf("fixture schema_version = %v, want 1", doc["schema_version"])
	}
	if _, ok := draftSchemaBounds[entry.Instance]; !ok {
		t.Fatalf("local-snapshot case %q drove without a bound reason", entry.Instance)
	}
}

func driveInstallMarkerV5Case(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	installed := t.TempDir()
	if err := os.WriteFile(filepath.Join(installed, marker.Name), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	got := marker.Read(installed)
	if (got != nil) != entry.Valid {
		t.Fatalf("valid=%v: marker.Read nil=%v", entry.Valid, got == nil)
	}
	if filepath.Base(entry.Instance) == "invalid-hash-version-on-frozen-marker.json" {
		controlDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(controlDir, marker.Name), withoutContentHashVersion(t, payload), 0o600); err != nil {
			t.Fatal(err)
		}
		if marker.Read(controlDir) == nil {
			t.Fatal("frozen install marker v5 is not accepted after removing its unknown hash_version")
		}
	}
}

func driveBuildReceiptV3Case(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	// DecodeReceipt's contract is canonical CCJ-1 bytes, the exact
	// form production writers emit; the published fixtures are
	// pretty-printed JSON, so the harness applies the production
	// canonicalizer before the production reader. The seam is explicit
	// and both directions are verified below.
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("fixture is not JSON: %v", err)
	}
	canonical, err := protocoljson.MarshalCanonical(value)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	_, err = buildmeta.DecodeReceipt(canonical)
	if (err == nil) != entry.Valid {
		t.Fatalf("valid=%v: DecodeReceipt err=%v", entry.Valid, err)
	}
}

func driveSourceAuditCase(t *testing.T, dir string, entry draftSchemaEntry) {
	t.Helper()
	payload := readDraftFile(t, filepath.Join(dir, filepath.FromSlash(entry.Instance)))
	_, err := audit.ParseSourceAudit(payload)
	if (err == nil) != entry.Valid {
		t.Fatalf("valid=%v: ParseSourceAudit err=%v", entry.Valid, err)
	}
	if filepath.Base(entry.Instance) == "invalid-hash-version-on-frozen-audit.json" {
		if _, err := audit.ParseSourceAudit(withoutContentHashVersion(t, payload)); err != nil {
			t.Fatalf("frozen source audit without hash_version is not a valid control: %v", err)
		}
	}
}

func withoutContentHashVersion(t *testing.T, payload []byte) []byte {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatalf("decode frozen content-hash document: %v", err)
	}
	if _, present := raw["hash_version"]; !present {
		t.Fatal("frozen content-hash case does not contain hash_version")
	}
	delete(raw, "hash_version")
	control, err := json.Marshal(raw)
	if err != nil {
		t.Fatalf("encode frozen content-hash control: %v", err)
	}
	return control
}
