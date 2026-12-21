package registry

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/stateread"
)

func TestRegistryOutageClassificationExcludesOtherFailures(t *testing.T) {
	if !isRegistryUnavailable(registryStatusError("snapshot request", registryHTTPResult{status: http.StatusServiceUnavailable})) {
		t.Fatal("HTTP 503 must classify as registry unavailable")
	}
	if isRegistryUnavailable(registryStatusError("snapshot request", registryHTTPResult{status: http.StatusBadRequest})) {
		t.Fatal("HTTP 400 must not classify as registry unavailable")
	}

	s := newSigner(t)
	reg := Registry{Name: "trusted", URL: "https://registry.example", PublicKeys: []string{s.pinned}}
	fetchFailure := errors.New("registry response is malformed")
	resolve := func(fetch FetchFn) Resolution {
		return Resolve([]Registry{reg}, "git.example/skill", testCommit, testContentSHA256, fetch)
	}
	malformed := resolve(func(string, string, string, string) ([]map[string]any, error) {
		return nil, fetchFailure
	})
	if len(malformed.Unreachable) != 0 {
		t.Fatalf("malformed response was marked unreachable: %v", malformed.Unreachable)
	}
	outage := resolve(func(string, string, string, string) ([]map[string]any, error) {
		return nil, markRegistryUnavailable(errors.New("dial tcp: connection refused"))
	})
	if len(outage.Unreachable) != 1 || outage.Unreachable[0] != reg.URL {
		t.Fatalf("transport outage was not marked unreachable: %v", outage.Unreachable)
	}

	stateDir := t.TempDir()
	check := func(fetch SnapshotFetchFn) SnapshotCheck {
		return CheckSnapshotsWithPolicyReadOnlyDetailed(
			[]Registry{reg}, stateDir, fetch, time.Now(), DefaultSnapshotMaxAge, DefaultSnapshotClockSkew,
		)
	}
	malformedSnapshot := check(func(string) (map[string]any, error) { return nil, fetchFailure })
	if len(malformedSnapshot.Unreachable) != 0 {
		t.Fatalf("malformed snapshot was marked unreachable: %v", malformedSnapshot.Unreachable)
	}
	outageSnapshot := check(func(string) (map[string]any, error) {
		return nil, markRegistryUnavailable(errors.New("dial tcp: connection refused"))
	})
	if len(outageSnapshot.Unreachable) != 1 || outageSnapshot.Unreachable[0] != reg.URL {
		t.Fatalf("snapshot transport outage was not marked unreachable: %v", outageSnapshot.Unreachable)
	}
}

// signer builds signed registry objects for tests.
type signer struct {
	private ed25519.PrivateKey
	pinned  string
}

var (
	testCommit        = strings.Repeat("a", 40)
	testContentSHA256 = "sha256:" + strings.Repeat("d", 64)
)

func newSigner(t *testing.T) *signer {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{
		private: private,
		pinned:  "ed25519:" + base64.StdEncoding.EncodeToString(public),
	}
}

func (s *signer) sign(body map[string]any) map[string]any {
	record := map[string]any{}
	for key, value := range body {
		if key != "sig" {
			record[key] = value
		}
	}
	signature := ed25519.Sign(s.private, CanonicalBytes(record))
	publicKey, _ := ParsePublicKey(s.pinned)
	record["sig"] = map[string]any{
		"key_id":    KeyID(publicKey),
		"algorithm": "ed25519",
		"signature": base64.StdEncoding.EncodeToString(signature),
	}
	return record
}

func record(status string) map[string]any {
	return map[string]any{
		"name":            "skill-a",
		"source_identity": "git.example.com/skills/skill-a",
		"commit":          testCommit,
		"content_sha256":  testContentSHA256,
		"status":          status,
		"audit":           map[string]any{"auditor": "team"},
	}
}

// TestCanonicalBytes locks the canonical form: compact sorted JSON without
// sig, non-ASCII preserved.
func TestCanonicalBytes(t *testing.T) {
	payload := map[string]any{
		"b":   "два",
		"a":   1,
		"sig": map[string]any{"signature": "x"},
		"z":   map[string]any{"y": []any{"м", 2, "\b\f<>/&"}, "x": true},
	}
	got := string(CanonicalBytes(payload))
	want := `{"a":1,"b":"два","z":{"x":true,"y":["м",2,"\b\f<>/&"]}}`
	if got != want {
		t.Fatalf("canonical bytes:\n got %s\nwant %s", got, want)
	}
	if _, err := CanonicalBytesChecked(map[string]any{"fraction": 1.5}); err == nil {
		t.Fatal("CCJ-1 must reject non-integer numbers")
	}
}

func TestVerifySigned(t *testing.T) {
	s := newSigner(t)
	signed := s.sign(record(StatusAudited))
	if !VerifySigned(signed, []string{s.pinned}) {
		t.Fatal("valid signature must verify")
	}
	// wrong key
	other := newSigner(t)
	if VerifySigned(signed, []string{other.pinned}) {
		t.Fatal("wrong key must not verify")
	}
	// tampered body
	signed["status"] = StatusRevoked
	if VerifySigned(signed, []string{s.pinned}) {
		t.Fatal("tampered record must not verify")
	}
	// prefix optional
	bare := strings.TrimPrefix(s.pinned, "ed25519:")
	fresh := s.sign(record(StatusAudited))
	if !VerifySigned(fresh, []string{bare}) {
		t.Fatal("bare base64 pinned key must verify")
	}
	fresh["sig"].(map[string]any)["key_id"] = "0000000000000000"
	if VerifySigned(fresh, []string{s.pinned}) {
		t.Fatal("signature key id must bind the verifying key")
	}
	fresh = s.sign(record(StatusAudited))
	fresh["sig"].(map[string]any)["algorithm"] = "rsa"
	if VerifySigned(fresh, []string{s.pinned}) {
		t.Fatal("unsupported signature algorithm must fail")
	}
}

func TestParseRecordValidation(t *testing.T) {
	s := newSigner(t)
	if _, err := ParseRecord(s.sign(record(StatusAudited))); err != nil {
		t.Fatal(err)
	}
	bad := s.sign(record("blessed"))
	if _, err := ParseRecord(bad); err == nil {
		t.Fatal("unknown status must fail")
	}
	missing := s.sign(record(StatusAudited))
	delete(missing, "commit")
	if _, err := ParseRecord(missing); err == nil {
		t.Fatal("missing field must fail")
	}
	for name, mutate := range map[string]func(map[string]any){
		"unknown field": func(value map[string]any) { value["extension"] = true },
		"short commit":  func(value map[string]any) { value["commit"] = "abc123" },
		"bad hash":      func(value map[string]any) { value["content_sha256"] = "sha256:deadbeef" },
		"spaced identity": func(value map[string]any) {
			value["source_identity"] = "git.example.com/skills/a b"
		},
	} {
		t.Run(name, func(t *testing.T) {
			value := s.sign(record(StatusAudited))
			mutate(value)
			if _, err := ParseRecord(value); err == nil {
				t.Fatal("malformed record must fail")
			}
		})
	}
}

func TestParseRecordVersion2RequiresExplicitHashVersion2(t *testing.T) {
	s := newSigner(t)
	v2 := record(StatusAudited)
	v2["schema_version"] = 2
	v2["hash_version"] = 2
	parsed, err := ParseRecordVersioned(s.sign(v2))
	if err != nil {
		t.Fatalf("valid v2 record refused: %v", err)
	}
	if parsed.HashVersion != hashing.VersionV2 {
		t.Fatalf("record hash version = %d, want 2", parsed.HashVersion)
	}

	for name, mutate := range map[string]func(map[string]any){
		"missing hash version": func(value map[string]any) { delete(value, "hash_version") },
		"wrong hash version":   func(value map[string]any) { value["hash_version"] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			value := record(StatusAudited)
			value["schema_version"] = 2
			value["hash_version"] = 2
			mutate(value)
			if _, err := ParseRecordVersioned(s.sign(value)); err == nil {
				t.Fatal("invalid v2 hash-version carrier was accepted")
			}
		})
	}
}

func TestMatches(t *testing.T) {
	s := newSigner(t)
	parsed, _ := ParseRecord(s.sign(record(StatusAudited)))
	if !Matches(parsed, "git.example.com/skills/skill-a", testCommit, "sha256:other") {
		t.Fatal("identity+commit must match")
	}
	if !Matches(parsed, "other/repo", "zzz", testContentSHA256) {
		t.Fatal("content hash must match")
	}
	if Matches(parsed, "other/repo", "zzz", "sha256:other") {
		t.Fatal("nothing matching must not match")
	}
}

func TestMatchesRequiresEqualHashVersion(t *testing.T) {
	s := newSigner(t)
	parsed, err := ParseRecord(s.sign(record(StatusAudited)))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.HashVersion != hashing.VersionV1 {
		t.Fatalf("legacy record hash version = %d, want 1", parsed.HashVersion)
	}
	if MatchesVersioned(parsed, parsed.SourceIdentity, parsed.Commit, parsed.ContentSHA256, hashing.VersionV2) {
		t.Fatal("a v1 record matched a v2 artifact through equal content/source identity")
	}

	v2 := parsed
	v2.HashVersion = hashing.VersionV2
	if !MatchesVersioned(v2, v2.SourceIdentity, v2.Commit, v2.ContentSHA256, hashing.VersionV2) {
		t.Fatal("same-version record did not match")
	}
	if MatchesVersioned(v2, v2.SourceIdentity, v2.Commit, v2.ContentSHA256, hashing.VersionV1) {
		t.Fatal("a v2 record matched a v1 artifact")
	}
}

func TestResolveVersionedDoesNotAdmitV1RecordForV2Artifact(t *testing.T) {
	s := newSigner(t)
	reg := Registry{Name: "trusted", URL: "https://registry.example", PublicKeys: []string{s.pinned}}
	v1 := s.sign(record(StatusAudited))
	fetch := func(string, string, string, string, hashing.Version) ([]map[string]any, error) {
		return []map[string]any{v1}, nil
	}
	resolution := ResolveVersioned([]Registry{reg}, "git.example.com/skills/skill-a", testCommit, testContentSHA256, hashing.VersionV2, fetch)
	if resolution.Result != ResultUnknown || resolution.Attestation != nil {
		t.Fatalf("a v1 record authorized a v2 artifact: %+v", resolution)
	}

	v2 := record(StatusAudited)
	v2["schema_version"] = 2
	v2["hash_version"] = 2
	fetch = func(string, string, string, string, hashing.Version) ([]map[string]any, error) {
		return []map[string]any{s.sign(v2)}, nil
	}
	resolution = ResolveVersioned([]Registry{reg}, "git.example.com/skills/skill-a", testCommit, testContentSHA256, hashing.VersionV2, fetch)
	if resolution.Result != ResultAudited || resolution.Attestation == nil {
		t.Fatalf("same-version v2 record did not authorize: %+v", resolution)
	}
}

func TestRecordsEndpointVersionsContentHashQuery(t *testing.T) {
	for _, tc := range []struct {
		version hashing.Version
		want    string
	}{
		{version: hashing.VersionV1, want: ""},
		{version: hashing.VersionV2, want: "2"},
	} {
		endpoint, err := recordsEndpoint("https://registry.example", "git.example/skill", testCommit, testContentSHA256, tc.version)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(endpoint)
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.Query().Get("hash_version"); got != tc.want {
			t.Errorf("version %d query hash_version = %q, want %q", tc.version, got, tc.want)
		}
	}
	if _, err := recordsEndpoint("https://registry.example", "git.example/skill", testCommit, testContentSHA256, 3); err == nil {
		t.Fatal("unsupported content hash version produced a registry query")
	}
}

// TestMatchesExact locks draft §4 admission: name, canonical repository,
// commit, and context hash must ALL match. Each single-field mismatch
// refuses, including the two shapes frozen §13.3 OR-matching admits (a
// wrong name with identity+commit+content matching, and a wrong context
// hash with name+identity+commit matching).
func TestMatchesExact(t *testing.T) {
	s := newSigner(t)
	parsed, _ := ParseRecord(s.sign(record(StatusAudited)))
	const name, repository = "skill-a", "git.example.com/skills/skill-a"
	if !MatchesExact(parsed, name, repository, testCommit, testContentSHA256) {
		t.Fatal("exact record must match")
	}
	for field, mutated := range map[string]struct {
		name, repository, commit, content string
	}{
		"wrong name":       {name: "other", repository: repository, commit: testCommit, content: testContentSHA256},
		"wrong repository": {name: name, repository: "other.test/kit", commit: testCommit, content: testContentSHA256},
		"wrong commit":     {name: name, repository: repository, commit: strings.Repeat("b", 40), content: testContentSHA256},
		"wrong context":    {name: name, repository: repository, commit: testCommit, content: "sha256:" + strings.Repeat("e", 64)},
	} {
		t.Run(field, func(t *testing.T) {
			if MatchesExact(parsed, mutated.name, mutated.repository, mutated.commit, mutated.content) {
				t.Fatalf("MatchesExact admitted a %s record", field)
			}
		})
	}
}

// TestResolveExact drives the draft-lane resolution entry: an exact
// record resolves audited, every single-field mismatch resolves unknown,
// and an exact revocation still denies. It also locks the frozen legacy
// entry: Resolve keeps admitting the wrong-name and wrong-context shapes
// as audited, so the v1 lane is byte-identically unchanged.
func TestResolveExact(t *testing.T) {
	s := newSigner(t)
	registries := []Registry{{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}}
	const name, repository = "skill-a", "git.example.com/skills/skill-a"
	resolve := func(body map[string]any) (exact, legacy Resolution) {
		fetch := staticFetch(map[string][]map[string]any{"https://one": {s.sign(body)}}, nil)
		return ResolveExact(registries, name, repository, testCommit, testContentSHA256, fetch),
			Resolve(registries, repository, testCommit, testContentSHA256, fetch)
	}
	mint := func(mut func(map[string]any)) map[string]any {
		body := record(StatusAudited)
		if mut != nil {
			mut(body)
		}
		return body
	}
	exact, _ := resolve(mint(nil))
	if exact.Result != ResultAudited || exact.Attestation == nil || exact.Attestation.Registry != "one" {
		t.Fatalf("exact resolution: %+v", exact)
	}
	for field, mut := range map[string]func(map[string]any){
		"wrong-name": func(body map[string]any) {
			body["name"] = "other"
		},
		"wrong-repository": func(body map[string]any) {
			body["source_identity"] = "other.test/kit"
			body["commit"] = strings.Repeat("b", 40)
			body["content_sha256"] = "sha256:" + strings.Repeat("e", 64)
		},
		"wrong-commit": func(body map[string]any) {
			body["commit"] = strings.Repeat("b", 40)
			body["content_sha256"] = "sha256:" + strings.Repeat("e", 64)
		},
		"wrong-context": func(body map[string]any) {
			body["content_sha256"] = "sha256:" + strings.Repeat("e", 64)
		},
	} {
		t.Run(field, func(t *testing.T) {
			exact, _ := resolve(mint(mut))
			if exact.Result != ResultUnknown {
				t.Fatalf("ResolveExact(%s) = %s, want unknown", field, exact.Result)
			}
			if exact.Attestation != nil {
				t.Fatalf("ResolveExact(%s) carried an attestation: %+v", field, exact.Attestation)
			}
		})
	}
	revoked, _ := resolve(mint(func(body map[string]any) { body["status"] = StatusRevoked }))
	if revoked.Result != ResultRevoked {
		t.Fatalf("exact revocation must deny: %+v", revoked)
	}
	broadRevocation, _ := resolve(mint(func(body map[string]any) {
		body["name"] = "other"
		body["content_sha256"] = "sha256:" + strings.Repeat("e", 64)
		body["status"] = StatusRevoked
	}))
	if broadRevocation.Result != ResultRevoked {
		t.Fatalf("repository+commit revocation must deny despite name/content mismatch: %+v", broadRevocation)
	}
	// Frozen legacy entry: wrong-name and wrong-context still resolve
	// audited under §13.3 OR-matching.
	if legacy := func() Resolution {
		_, legacy := resolve(mint(func(body map[string]any) { body["name"] = "other" }))
		return legacy
	}(); legacy.Result != ResultAudited {
		t.Fatalf("legacy Resolve(wrong-name) = %s, want the frozen audited outcome", legacy.Result)
	}
	if legacy := func() Resolution {
		_, legacy := resolve(mint(func(body map[string]any) {
			body["content_sha256"] = "sha256:" + strings.Repeat("e", 64)
		}))
		return legacy
	}(); legacy.Result != ResultAudited {
		t.Fatalf("legacy Resolve(wrong-context) = %s, want the frozen audited outcome", legacy.Result)
	}
	if empty := ResolveExact(registries, name, "", "", testContentSHA256, staticFetch(nil, nil)); empty.Result != ResultUnknown {
		t.Fatalf("identity-less query must stay unknown: %+v", empty)
	}
}

func staticFetch(payloads map[string][]map[string]any, errs map[string]error) FetchFn {
	return func(url, _, _, _ string) ([]map[string]any, error) {
		if err := errs[url]; err != nil {
			return nil, err
		}
		return payloads[url], nil
	}
}

func TestResolveDenyWins(t *testing.T) {
	good := newSigner(t)
	evil := newSigner(t)
	registries := []Registry{
		{Name: "one", URL: "https://one", PublicKeys: []string{good.pinned}},
		{Name: "two", URL: "https://two", PublicKeys: []string{evil.pinned}},
	}
	fetch := staticFetch(map[string][]map[string]any{
		"https://one": {good.sign(record(StatusAudited))},
		"https://two": {evil.sign(record(StatusRevoked))},
	}, nil)
	resolution := Resolve(registries, "git.example.com/skills/skill-a", testCommit, testContentSHA256, fetch)
	if resolution.Result != ResultRevoked {
		t.Fatalf("deny must win: %+v", resolution)
	}
	if resolution.Attestation.Registry != "two" {
		t.Fatalf("attestation: %+v", resolution.Attestation)
	}
}

func TestResolveWarningTaxonomy(t *testing.T) {
	s := newSigner(t)
	registries := []Registry{
		{Name: "keyless", URL: "https://keyless"},
		{Name: "down", URL: "https://down", PublicKeys: []string{s.pinned}},
		{Name: "forged", URL: "https://forged", PublicKeys: []string{s.pinned}},
		{Name: "broken", URL: "https://broken", PublicKeys: []string{s.pinned}},
		{Name: "good", URL: "https://good", PublicKeys: []string{s.pinned}},
	}
	forged := record(StatusAudited)
	publicKey, _ := ParsePublicKey(s.pinned)
	forged["sig"] = map[string]any{
		"algorithm": "ed25519", "key_id": KeyID(publicKey),
		"signature": base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	fetch := staticFetch(map[string][]map[string]any{
		"https://forged": {forged},
		"https://broken": {{"name": "skill-a"}},
		"https://good":   {s.sign(record(StatusAudited))},
	}, map[string]error{"https://down": errFake})
	resolution := Resolve(registries, "git.example.com/skills/skill-a", testCommit, testContentSHA256, fetch)
	if resolution.Result != ResultAudited || resolution.Attestation.Registry != "good" {
		t.Fatalf("resolution: %+v", resolution)
	}
	joined := strings.Join(resolution.Warnings, "\n")
	for _, needle := range []string{"no pinned keys", "unavailable", "failed signature verification", "malformed record"} {
		if !strings.Contains(joined, needle) {
			t.Fatalf("warnings lack %q:\n%s", needle, joined)
		}
	}
}

var errFake = &fakeError{}

type fakeError struct{}

func (*fakeError) Error() string { return "connection refused" }

func TestResolveDeprecatedAndUnknown(t *testing.T) {
	s := newSigner(t)
	registries := []Registry{{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}}
	fetch := staticFetch(map[string][]map[string]any{
		"https://one": {s.sign(record(StatusDeprecated))},
	}, nil)
	resolution := Resolve(registries, "git.example.com/skills/skill-a", testCommit, testContentSHA256, fetch)
	if resolution.Result != ResultDeprecated {
		t.Fatalf("resolution: %+v", resolution)
	}
	empty := staticFetch(map[string][]map[string]any{}, nil)
	resolution = Resolve(registries, "x", "y", "z", empty)
	if resolution.Result != ResultUnknown {
		t.Fatalf("resolution: %+v", resolution)
	}
}

func snapshotBody(version int, createdAt time.Time) map[string]any {
	return map[string]any{
		"schema_version": 1, "merkle_root": strings.Repeat("a", 64), "log_size": version,
		"head": strings.Repeat("b", 64), "version": version, "created_at": createdAt.UTC().Format(time.RFC3339),
	}
}

func withoutTOFUWarnings(warnings []string) []string {
	filtered := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		if !strings.Contains(warning, "registry_bootstrap_tofu") {
			filtered = append(filtered, warning)
		}
	}
	return filtered
}

func TestSnapshotVerification(t *testing.T) {
	s := newSigner(t)
	now := time.Now()
	cacheDir := t.TempDir()
	reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}

	// valid snapshot passes and persists the version
	fetch := func(string) (map[string]any, error) { return s.sign(snapshotBody(5, now)), nil }
	tampered, warnings := CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
	if len(tampered) != 0 || len(withoutTOFUWarnings(warnings)) != 0 {
		t.Fatalf("valid snapshot rejected: %v %v", tampered, warnings)
	}

	// rollback: version below the persisted highest
	fetch = func(string) (map[string]any, error) { return s.sign(snapshotBody(3, now)), nil }
	tampered, warnings = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
	if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "rollback") {
		t.Fatalf("rollback not detected: %v %v", tampered, warnings)
	}

	// freeze: stale created_at
	fetch = func(string) (map[string]any, error) { return s.sign(snapshotBody(9, now.Add(-30*24*time.Hour))), nil }
	tampered, warnings = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
	if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "stale") {
		t.Fatalf("freeze not detected: %v %v", tampered, warnings)
	}

	// bad signature
	other := newSigner(t)
	fetch = func(string) (map[string]any, error) { return other.sign(snapshotBody(9, now)), nil }
	tampered, _ = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
	if !tampered[reg.URL] {
		t.Fatal("forged snapshot not excluded")
	}

	// unreachable warns but does not exclude
	fetch = func(string) (map[string]any, error) { return nil, errFake }
	tampered, warnings = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
	if len(tampered) != 0 || !strings.Contains(strings.Join(warnings, "\n"), "unavailable") {
		t.Fatalf("unreachable handling: %v %v", tampered, warnings)
	}
}

func TestSnapshotRequiresCompleteShapeAndRejectsEquivocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSigner(t)
		now := time.Now().UTC().Truncate(time.Second)
		cacheDir := t.TempDir()
		reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}

		valid := snapshotBody(5, now)
		fetch := func(string) (map[string]any, error) { return s.sign(valid), nil }
		tampered, _ := CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
		if len(tampered) != 0 {
			t.Fatal("valid snapshot rejected")
		}

		equivocated := snapshotBody(5, now)
		equivocated["head"] = strings.Repeat("c", 64)
		fetch = func(string) (map[string]any, error) { return s.sign(equivocated), nil }
		tampered, warnings := CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
		if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "equivocation") {
			t.Fatalf("equivocation not detected: %v %v", tampered, warnings)
		}

		incomplete := snapshotBody(6, now)
		delete(incomplete, "merkle_root")
		fetch = func(string) (map[string]any, error) { return s.sign(incomplete), nil }
		tampered, warnings = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
		if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "malformed") {
			t.Fatalf("incomplete snapshot not rejected: %v %v", tampered, warnings)
		}

		unknown := snapshotBody(6, now)
		unknown["extension"] = true
		fetch = func(string) (map[string]any, error) { return s.sign(unknown), nil }
		tampered, warnings = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
		if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "malformed") {
			t.Fatalf("snapshot unknown field not rejected: %v %v", tampered, warnings)
		}

		future := snapshotBody(7, now.Add(DefaultSnapshotClockSkew+time.Second))
		fetch = func(string) (map[string]any, error) { return s.sign(future), nil }
		tampered, warnings = CheckSnapshots([]Registry{reg}, cacheDir, fetch, now, 0)
		if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "future") {
			t.Fatalf("future snapshot not rejected: %v %v", tampered, warnings)
		}
	})
}

func TestSnapshotRollbackStateCorruptionFailsClosedAndMigrates(t *testing.T) {
	s := newSigner(t)
	now := time.Now().UTC().Truncate(time.Second)
	legacyDir := t.TempDir()
	reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}
	fetch := func(string) (map[string]any, error) { return s.sign(snapshotBody(5, now)), nil }
	tampered, warnings := CheckSnapshots([]Registry{reg}, legacyDir, fetch, now, 0)
	if len(tampered) != 0 || len(withoutTOFUWarnings(warnings)) != 0 {
		t.Fatalf("valid state setup failed: %v %v", tampered, warnings)
	}
	stateFiles, err := filepath.Glob(filepath.Join(legacyDir, "snapshot-*.json"))
	if err != nil || len(stateFiles) != 1 {
		t.Fatalf("state files=%v err=%v", stateFiles, err)
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := MigrateSnapshotStates(legacyDir, stateDir); err != nil {
		t.Fatal(err)
	}
	migrated := filepath.Join(stateDir, filepath.Base(stateFiles[0]))
	if _, err := os.Stat(migrated); err != nil {
		t.Fatalf("migrated state: %v", err)
	}
	if _, err := os.Stat(stateFiles[0]); !os.IsNotExist(err) {
		t.Fatalf("legacy state still exists: %v", err)
	}
	if err := os.WriteFile(migrated, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	fetch = func(string) (map[string]any, error) { return s.sign(snapshotBody(6, now)), nil }
	tampered, warnings = CheckSnapshots([]Registry{reg}, stateDir, fetch, now, 0)
	if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "rollback state is unreadable") {
		t.Fatalf("corrupt state did not fail closed: %v %v", tampered, warnings)
	}
}

func TestProtectedRollbackStateDistinguishesAbsentAndUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "known-registries.json")
	if _, exists, err := readProtectedStateFile(path); err != nil || exists {
		t.Fatalf("absent protected state = (exists=%v, err=%v), want absent without error", exists, err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("platform-control: POSIX mode-bit unreadability")
	}
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"states":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Skipf("this environment cannot set unreadable mode: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	if _, err := os.ReadFile(path); err == nil {
		t.Skip("this environment can read a mode-000 file; unreadability is untestable here")
	}
	if _, exists, err := readProtectedStateFile(path); err == nil || !exists || !strings.Contains(err.Error(), stateread.DiagUnreadable) || !strings.Contains(err.Error(), path) {
		t.Fatalf("unreadable protected state = (exists=%v, err=%v), want typed unreadable error for %s", exists, err, path)
	}
}

func TestHTTPFetchCacheAndOfflineGrace(t *testing.T) {
	s := newSigner(t)
	calls := 0
	current := time.Now().UTC().Truncate(time.Second)
	boundary := s.sign(snapshotBody(1, current))
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls > 1 {
			// simulate outage after the first response
			server.CloseClientConnections()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"records": []any{s.sign(record(StatusAudited))}, "next_cursor": nil, "boundary": boundary})
	}))
	defer server.Close()

	now := func() time.Time { return current }
	cacheDir, stateDir := t.TempDir(), t.TempDir()
	registries := []Registry{{Name: "one", URL: server.URL, PublicKeys: []string{s.pinned}}}
	fetch := NewHTTPFetch(cacheDir, stateDir, registries, time.Minute, time.Hour, now)

	first, err := fetch(server.URL, "id", "c", "h")
	if err != nil || len(first) != 1 {
		t.Fatalf("first fetch: %v %v", first, err)
	}
	// within TTL: served from cache, no second call
	second, err := fetch(server.URL, "id", "c", "h")
	if err != nil || len(second) != 1 || calls != 1 {
		t.Fatalf("cache miss within TTL: calls=%d err=%v", calls, err)
	}
	// past TTL but within grace: refresh fails, stale cache serves
	current = current.Add(2 * time.Minute)
	third, err := fetch(server.URL, "id", "c", "h")
	if err != nil || len(third) != 1 {
		t.Fatalf("offline grace failed: %v %v", third, err)
	}
	// past grace: registry counts as unreachable
	current = current.Add(2 * time.Hour)
	if _, err := fetch(server.URL, "id", "c", "h"); err == nil {
		t.Fatal("past grace must error")
	}
}

func TestReadOnlyHTTPFetchDoesNotCreateCache(t *testing.T) {
	s := newSigner(t)
	root := t.TempDir()
	cacheDir := filepath.Join(root, "missing-cache")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		boundary := s.sign(snapshotBody(1, time.Now().UTC().Truncate(time.Second)))
		_ = json.NewEncoder(w).Encode(map[string]any{"records": []any{}, "next_cursor": nil, "boundary": boundary})
	}))
	defer server.Close()

	registries := []Registry{{Name: "one", URL: server.URL, PublicKeys: []string{s.pinned}}}
	fetch := NewHTTPFetchWithPolicyReadOnly(cacheDir, filepath.Join(root, "missing-state"), registries, 0, 0, time.Now)
	if _, err := fetch(server.URL, "identity", testCommit, testContentSHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cacheDir); !os.IsNotExist(err) {
		t.Fatalf("read-only fetch created cache: %v", err)
	}
}

func TestReadOnlySnapshotCheckDoesNotCreateOrAdvanceState(t *testing.T) {
	s := newSigner(t)
	now := time.Now().UTC().Truncate(time.Second)
	stateDir := filepath.Join(t.TempDir(), "missing-state")
	reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}
	fetch := func(string) (map[string]any, error) { return s.sign(snapshotBody(5, now)), nil }

	tampered, warnings := CheckSnapshotsWithPolicyReadOnly(
		[]Registry{reg}, stateDir, fetch, now, DefaultSnapshotMaxAge, DefaultSnapshotClockSkew,
	)
	if len(tampered) != 0 || len(warnings) != 0 {
		t.Fatalf("valid read-only snapshot rejected: %v %v", tampered, warnings)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("read-only snapshot check created state: %v", err)
	}

	persistentState := t.TempDir()
	if tampered, warnings := CheckSnapshotsWithPolicy(
		[]Registry{reg}, persistentState, fetch, now, DefaultSnapshotMaxAge, DefaultSnapshotClockSkew,
	); len(tampered) != 0 || len(withoutTOFUWarnings(warnings)) != 0 {
		t.Fatalf("state setup failed: %v %v", tampered, warnings)
	}
	stateFiles, err := filepath.Glob(filepath.Join(persistentState, "snapshot-*.json"))
	if err != nil || len(stateFiles) != 1 {
		t.Fatalf("state files = %v, %v", stateFiles, err)
	}
	before, err := os.ReadFile(stateFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	advanced := func(string) (map[string]any, error) { return s.sign(snapshotBody(6, now)), nil }
	if tampered, warnings := CheckSnapshotsWithPolicyReadOnly(
		[]Registry{reg}, persistentState, advanced, now, DefaultSnapshotMaxAge, DefaultSnapshotClockSkew,
	); len(tampered) != 0 || len(warnings) != 0 {
		t.Fatalf("read-only advance rejected: %v %v", tampered, warnings)
	}
	after, err := os.ReadFile(stateFiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("read-only snapshot check advanced protected state:\nbefore %s\nafter %s", before, after)
	}
}

func TestHTTPFailuresUseOfflineCacheAndRejectSnapshots(t *testing.T) {
	s := newSigner(t)
	failed := false
	boundary := s.sign(snapshotBody(1, time.Now().UTC().Truncate(time.Second)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if failed {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"records":[]}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/v1/snapshot") {
			_ = json.NewEncoder(w).Encode(s.sign(snapshotBody(1, time.Now())))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": []any{s.sign(record(StatusAudited))}, "next_cursor": nil, "boundary": boundary})
	}))
	defer server.Close()

	current := time.Now()
	registries := []Registry{{Name: "one", URL: server.URL, PublicKeys: []string{s.pinned}}}
	fetch := NewHTTPFetch(t.TempDir(), t.TempDir(), registries, time.Minute, time.Hour, func() time.Time { return current })
	first, err := fetch(server.URL, "id", "commit", "hash")
	if err != nil || len(first) != 1 {
		t.Fatalf("initial records fetch: records=%v err=%v", first, err)
	}
	failed = true
	current = current.Add(2 * time.Minute)
	cached, err := fetch(server.URL, "id", "commit", "hash")
	if err != nil || len(cached) != 1 {
		t.Fatalf("HTTP 503 must use offline cache: records=%v err=%v", cached, err)
	}
	if _, err := HTTPGetSnapshot(server.URL); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("snapshot HTTP failure = %v, want 503 error", err)
	}
}

func TestHTTPFetchFollowsBoundedPagination(t *testing.T) {
	s := newSigner(t)
	calls := 0
	boundary := s.sign(snapshotBody(1, time.Now().UTC().Truncate(time.Second)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("limit") != "1000" {
			t.Errorf("limit = %q", r.URL.Query().Get("limit"))
		}
		if r.URL.Query().Get("cursor") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"records": []any{s.sign(record(StatusAudited))}, "next_cursor": "page-2", "boundary": boundary})
			return
		}
		if r.URL.Query().Get("cursor") != "page-2" {
			t.Errorf("cursor = %q", r.URL.Query().Get("cursor"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": []any{s.sign(record(StatusDeprecated))}, "next_cursor": nil, "boundary": boundary})
	}))
	defer server.Close()
	registries := []Registry{{Name: "one", URL: server.URL, PublicKeys: []string{s.pinned}}}
	fetch := NewHTTPFetch(t.TempDir(), t.TempDir(), registries, time.Minute, time.Hour, time.Now)
	records, err := fetch(server.URL, "id", "commit", "hash")
	if err != nil || len(records) != 2 || calls != 2 {
		t.Fatalf("records=%d calls=%d err=%v", len(records), calls, err)
	}
}

func TestPublish(t *testing.T) {
	s := newSigner(t)
	recordPayload, err := json.Marshal(s.sign(record(StatusAudited)))
	if err != nil {
		t.Fatal(err)
	}
	var gotAuth string
	var gotIdempotency string
	entryHash := strings.Repeat("a", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotIdempotency = r.Header.Get("Idempotency-Key")
		payload, _ := json.Marshal(map[string]any{"seq": 1, "entry_hash": entryHash})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	response, err := Publish(server.URL, "secret-token", recordPayload)
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("auth header: %q", gotAuth)
	}
	if len(gotIdempotency) != 64 {
		t.Fatalf("idempotency header: %q", gotIdempotency)
	}
	if !strings.Contains(response, "entry_hash") {
		t.Fatalf("response: %s", response)
	}
	if _, err := Publish(server.URL, "t", []byte("{broken")); err == nil {
		t.Fatal("invalid JSON must fail before the network")
	}
	reject := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "invalid auditor token", http.StatusUnauthorized)
	}))
	defer reject.Close()
	if _, err := Publish(reject.URL, "bad", recordPayload); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v, want rejection with status", err)
	}
}

// TestSnapshotFutureBoundIsExactAtEveryConfiguredSkew pins the exact edge of
// the future-timestamp gate at three sampled skews: the literal zero the e2e
// path uses, an arbitrary middle, and the shipped default. A config accepts any
// integer up to maximumDurationSeconds, so this is a sample and not the set --
// but the gate is linear in clockSkew, and two of the three are the skews that
// actually occur, so the three points fix the line. created_at is an exact UTC
// seconds timestamp by contract, so one second is the smallest future step the
// schema can express and `now + skew + 1s` is the narrowest snapshot the gate
// must still refuse.
//
// This is the narrowing-mutant target: moving the threshold one second out —
// `parsed.CreatedAt.After(now.Add(clockSkew + time.Second))` — leaves the gate
// in place, still refuses everything further out, and admits exactly that one
// class. This test fails when it does.
func TestSnapshotFutureBoundIsExactAtEveryConfiguredSkew(t *testing.T) {
	s := newSigner(t)
	// created_at round-trips as whole seconds, so anchor `now` on a whole
	// second and keep every offset below a whole second too.
	now := time.Now().UTC().Truncate(time.Second)
	cases := []struct {
		name    string
		offset  time.Duration
		refused bool
	}{
		{"one second inside the bound", -time.Second, false},
		{"exactly on the bound", 0, false},
		{"one second past the bound", time.Second, true},
		{"an hour past the bound", time.Hour, true},
	}
	for _, skew := range []time.Duration{0, 30 * time.Second, DefaultSnapshotClockSkew} {
		for _, tc := range cases {
			name := skew.String() + "/" + tc.name
			runSnapshotClockTest(t, name, func(t *testing.T) {
				body := snapshotBody(5, now.Add(skew).Add(tc.offset))
				fetch := func(string) (map[string]any, error) { return s.sign(body), nil }
				reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}
				cacheDir := t.TempDir()
				// Each row has private persistent state. In the fake-clock
				// bubble, catalog I/O cannot widen the exact one-second edge.
				if err := writeSnapshotStateCatalog(cacheDir, map[string]bool{}); err != nil {
					t.Fatal(err)
				}
				tampered, warnings := CheckSnapshotsWithPolicy(
					[]Registry{reg}, cacheDir, fetch, now, 0, skew)
				joined := strings.Join(withoutTOFUWarnings(warnings), "\n")
				if tampered[reg.URL] != tc.refused {
					t.Fatalf("skew %v offset %v: refused=%v want %v (%v)",
						skew, tc.offset, tampered[reg.URL], tc.refused, warnings)
				}
				if tc.refused && !strings.Contains(joined, "too far in the future") {
					t.Fatalf("skew %v offset %v: refusal must name the future timestamp: %v",
						skew, tc.offset, warnings)
				}
				if !tc.refused && joined != "" {
					t.Fatalf("skew %v offset %v: accepted snapshot warned: %v", skew, tc.offset, warnings)
				}
			})
		}
	}
}

// TestSnapshotZeroClockSkewIsLiteral pins the documented reading of a zero
// clock skew: zero means zero configured tolerance, not "fall back to the
// default". With an instant fetch a sub-second future timestamp is already out
// of bounds. The product additionally tolerates its own latency since it
// sampled its clock (BUG-260920-2d9gfv), so a serve-time mint that lands
// within that latency is legitimate even here; the install fixtures that stamp
// before the run are unaffected (BUG-260906-1bdotx).
func TestSnapshotZeroClockSkewIsLiteral(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newSigner(t)
		strictCache, defaultCache := t.TempDir(), t.TempDir()
		// Prepare persistent-cache state before sampling `now`: its creation and
		// sync are checker work and must not widen this injected-now boundary.
		for _, cache := range []string{strictCache, defaultCache} {
			if err := writeSnapshotStateCatalog(cache, map[string]bool{}); err != nil {
				t.Fatal(err)
			}
		}
		now := time.Now().UTC().Truncate(time.Second).Add(500 * time.Millisecond)
		// The next whole second is 500ms ahead of `now` — the shape a snapshot
		// minted during the fetch takes after RFC3339 truncation.
		body := snapshotBody(5, now.Truncate(time.Second).Add(time.Second))
		fetch := func(string) (map[string]any, error) { return s.sign(body), nil }
		reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}

		tampered, warnings := CheckSnapshotsWithPolicy([]Registry{reg}, strictCache, fetch, now, 0, 0)
		if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "too far in the future") {
			t.Fatalf("a zero skew must refuse a sub-second future timestamp: %v %v", tampered, warnings)
		}
		tampered, warnings = CheckSnapshotsWithPolicy([]Registry{reg}, defaultCache, fetch, now, 0, DefaultSnapshotClockSkew)
		if tampered[reg.URL] || len(withoutTOFUWarnings(warnings)) != 0 {
			t.Fatalf("the shipped default must absorb sub-second drift: %v %v", tampered, warnings)
		}
	})
}

// runSnapshotClockTest preserves named subtests outside the clock bubble.
// Filesystem/signing latency consumes no fake time; the existing sleeps advance
// only the intended checker latency and all original verdicts remain asserted.
func runSnapshotClockTest(t *testing.T, name string, f func(*testing.T)) {
	t.Helper()
	t.Run(name, func(t *testing.T) { synctest.Test(t, f) })
}

// TestSnapshotFutureBoundToleratesCheckerLatency pins the elapsed-time term
// of the future-timestamp bound (BUG-260920-2d9gfv) with an injected `now`:
// a snapshot minted while its own fetch is in flight is legitimate even
// under a literal zero skew; a slow sibling's latency is inside the bound
// (the wall clock simply advanced), so an instant registry behind the
// post-fetch clock is accepted while one ahead of it still refuses; and a
// timestamp genuinely ahead of the post-fetch clock (now + skew + 2s) still
// refuses. Dropping the elapsed term fails the accept rows; scoping the
// start per registry (the rev1 shape) fails the sibling accept; dropping
// the future check entirely fails the refuse rows.
func TestSnapshotFutureBoundToleratesCheckerLatency(t *testing.T) {
	// created_at round-trips as whole seconds, so each row anchors its
	// injected `now` on a whole second just before the check: every future
	// offset below is an exact whole number of seconds, and the 500 ms
	// margins against the 1.5s fake-clock sleeps do not depend on host load.
	runSnapshotClockTest(t, "mint during a slow fetch is accepted under zero skew", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		s := newSigner(t)
		fetch := func(string) (map[string]any, error) {
			time.Sleep(1500 * time.Millisecond)
			return s.sign(snapshotBody(5, now.Add(time.Second))), nil
		}
		reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}
		tampered, warnings := CheckSnapshotsWithPolicy([]Registry{reg}, t.TempDir(), fetch, now, 0, 0)
		if tampered[reg.URL] || len(withoutTOFUWarnings(warnings)) != 0 {
			t.Fatalf("a snapshot minted during its own fetch must be accepted: %v %v", tampered, warnings)
		}
	})
	t.Run("a slow sibling's latency is inside the bound", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		// After a 1.5 s sibling, an instant registry with created_at one
		// second past the injected `now` is already behind the wall clock
		// when checked and must be accepted.
		runSnapshotClockTest(t, "behind the post-fetch clock is accepted", func(t *testing.T) {
			slow, fast := newSigner(t), newSigner(t)
			slowReg := Registry{Name: "slow", URL: "https://slow", PublicKeys: []string{slow.pinned}}
			fastReg := Registry{Name: "fast", URL: "https://fast", PublicKeys: []string{fast.pinned}}
			fetch := func(url string) (map[string]any, error) {
				if url == slowReg.URL {
					time.Sleep(1500 * time.Millisecond)
					return slow.sign(snapshotBody(5, now.Add(time.Second))), nil
				}
				return fast.sign(snapshotBody(5, now.Add(time.Second))), nil
			}
			tampered, warnings := CheckSnapshotsWithPolicy(
				[]Registry{slowReg, fastReg}, t.TempDir(), fetch, now, 0, 0)
			if tampered[slowReg.URL] {
				t.Fatalf("the slow registry's own mint must be accepted: %v", warnings)
			}
			if tampered[fastReg.URL] || len(withoutTOFUWarnings(warnings)) != 0 {
				t.Fatalf("a timestamp behind the post-fetch clock must be accepted: %v %v", tampered, warnings)
			}
		})
		// The same shape with created_at ahead of the post-fetch clock
		// (now + skew + 3 s, i.e. ~1.5 s past the checker's clock after the
		// sibling's fetch) is genuinely future and must still refuse.
		synctest.Test(t, func(t *testing.T) {
			for _, skew := range []time.Duration{0, 30 * time.Second} {
				slow, fast := newSigner(t), newSigner(t)
				slowReg := Registry{Name: "slow", URL: "https://slow", PublicKeys: []string{slow.pinned}}
				fastReg := Registry{Name: "fast", URL: "https://fast", PublicKeys: []string{fast.pinned}}
				fetch := func(url string) (map[string]any, error) {
					if url == slowReg.URL {
						time.Sleep(1500 * time.Millisecond)
						return slow.sign(snapshotBody(5, now.Add(time.Second))), nil
					}
					return fast.sign(snapshotBody(5, now.Add(skew).Add(3*time.Second))), nil
				}
				tampered, warnings := CheckSnapshotsWithPolicy(
					[]Registry{slowReg, fastReg}, t.TempDir(), fetch, now, 0, skew)
				if tampered[slowReg.URL] {
					t.Fatalf("skew %v: the slow registry's own mint must be accepted: %v", skew, warnings)
				}
				if !tampered[fastReg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "fast snapshot timestamp is too far in the future") {
					t.Fatalf("skew %v: a timestamp ahead of the post-fetch clock must refuse: %v %v", skew, tampered, warnings)
				}
			}
		})
	})
	runSnapshotClockTest(t, "now plus skew plus two seconds still refuses", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		for _, skew := range []time.Duration{0, 30 * time.Second} {
			s := newSigner(t)
			fetch := func(string) (map[string]any, error) {
				return s.sign(snapshotBody(5, now.Add(skew).Add(2*time.Second))), nil
			}
			reg := Registry{Name: "one", URL: "https://one", PublicKeys: []string{s.pinned}}
			tampered, warnings := CheckSnapshotsWithPolicy([]Registry{reg}, t.TempDir(), fetch, now, 0, skew)
			if !tampered[reg.URL] || !strings.Contains(strings.Join(warnings, "\n"), "too far in the future") {
				t.Fatalf("skew %v: now+skew+2s must refuse: %v %v", skew, tampered, warnings)
			}
		}
	})
}
