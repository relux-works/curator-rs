package contextresolve

import (
	"errors"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/pkgversion"
)

// stubSource is an in-memory Source for unit tests. commits maps tag to
// commit; manifests maps commit to the package manifest.
type stubSource struct {
	commits   map[string]string
	manifests map[string]*Package
}

type signerStubSource struct {
	*stubSource
	evidence  CandidateSignatures
	verifyErr error
}

func (s *signerStubSource) VerifyCandidate(_, _, _, _, _ string, _ []Signer) (CandidateSignatures, error) {
	return s.evidence, s.verifyErr
}

func (s *stubSource) Identity(_ string, name, declared string) (string, error) {
	if declared != "" {
		return declared, nil
	}
	return "https://example.com/" + name, nil
}

func (s *stubSource) Candidates(_ string, name, _ string) ([]Candidate, error) {
	var out []Candidate
	for tag, commit := range s.commits {
		if !strings.HasPrefix(tag, name+"@") {
			continue
		}
		version, ok := pkgversion.ParseTag(tag[len(name)+1:])
		if !ok {
			continue
		}
		out = append(out, Candidate{Tag: tag[len(name)+1:], Version: version, Commit: commit})
	}
	return out, nil
}

func (s *stubSource) ResolveTag(_ string, name, _ string, tag string) (string, error) {
	commit, ok := s.commits[name+"@"+tag]
	if !ok {
		return "", &Error{Diagnostic: DiagVersionMismatch, Name: name, Tag: tag}
	}
	return commit, nil
}

func (s *stubSource) Manifest(_, name, _, _ string, commit string) (*Package, error) {
	manifest, ok := s.manifests[commit]
	if !ok {
		return nil, &Error{Diagnostic: DiagVersionMismatch, Name: name}
	}
	return manifest, nil
}

func resolveError(t *testing.T, err error) *Error {
	t.Helper()
	resolutionErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("error %v is not a *Error", err)
	}
	return resolutionErr
}

// TestMinimalResolution pins the happy path through the production Resolve:
// one root with one range dependency resolves to a sorted lock with a hash.
func TestMinimalResolution(t *testing.T) {
	source := &stubSource{
		commits: map[string]string{"root@v1.0.0": strings.Repeat("1", 40), "lib@v1.2.0": strings.Repeat("2", 40)},
		manifests: map[string]*Package{
			strings.Repeat("1", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib", Range: "^1.0.0"},
			}},
			strings.Repeat("2", 40): {Version: "1.2.0"},
		},
	}
	result, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Lock.Root != "root" || len(result.Lock.Members) != 2 {
		t.Fatalf("lock %+v", result.Lock)
	}
	if err := result.Lock.Validate(); err != nil {
		t.Fatalf("resolved lock invalid: %v", err)
	}
	if len(result.LockHash) != len("sha256:")+64 {
		t.Fatalf("lock hash %q", result.LockHash)
	}
	if len(result.Members) != 2 {
		t.Fatalf("members %+v", result.Members)
	}
}

// TestResolveRejectsValidSignatureFromUnlistedSigner narrows the resolver's
// authorization check: valid cryptographic evidence is insufficient unless
// the signer's identity appears in the source allowlist.
func TestResolveRejectsValidSignatureFromUnlistedSigner(t *testing.T) {
	commit := strings.Repeat("1", 40)
	source := &signerStubSource{
		stubSource: &stubSource{
			commits:   map[string]string{"root@v1.0.0": commit},
			manifests: map[string]*Package{commit: {Version: "1.0.0"}},
		},
		evidence: CandidateSignatures{Tag: SignatureEvidence{
			Present: true, Valid: true, Signer: Signer{Type: "ssh", Key: "ssh-ed25519 unlisted"},
		}},
	}
	_, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
		SourceSigners: map[string][]Signer{
			"https://example.com/root": {{Type: "ssh", Key: "ssh-ed25519 allowed"}},
		},
	})
	resolutionErr := resolveError(t, err)
	if resolutionErr.Diagnostic != DiagSourceSignerRejected {
		t.Fatalf("diagnostic = %q, want %q", resolutionErr.Diagnostic, DiagSourceSignerRejected)
	}
	if !strings.Contains(resolutionErr.Detail, "ssh-ed25519 SHA256:") {
		t.Fatalf("rejection does not identify claimed signer: %q", resolutionErr.Detail)
	}
}

func TestResolveAcceptsAllowedSignatureWhenOtherVerificationErrors(t *testing.T) {
	commit := strings.Repeat("1", 40)
	allowed := Signer{Type: "ssh", Key: "ssh-ed25519 second-allowed"}
	firstAllowed := Signer{Type: "ssh", Key: "ssh-ed25519 first-allowed"}
	source := &signerStubSource{
		stubSource: &stubSource{
			commits:   map[string]string{"root@v1.0.0": commit},
			manifests: map[string]*Package{commit: {Version: "1.0.0"}},
		},
		evidence:  CandidateSignatures{Commit: SignatureEvidence{Present: true, Valid: true, Signer: allowed}},
		verifyErr: errors.New("tag signature verification unavailable"),
	}
	result, err := Resolve(source, Input{
		Root:          Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
		SourceSigners: map[string][]Signer{"https://example.com/root": {firstAllowed, allowed}},
	})
	if err != nil {
		t.Fatalf("Resolve rejected an allowed commit signature after tag verification failed: %v", err)
	}
	if result == nil || result.Lock == nil {
		t.Fatal("accepted signature did not produce a resolved lock")
	}
}

func TestResolveMatchesUnpaddedAllowlistToPaddedVerifiedSSHKey(t *testing.T) {
	const material = "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2A5GK"
	commit := strings.Repeat("1", 40)
	source := &signerStubSource{
		stubSource: &stubSource{
			commits:   map[string]string{"root@v1.0.0": commit},
			manifests: map[string]*Package{commit: {Version: "1.0.0"}},
		},
		evidence: CandidateSignatures{Tag: SignatureEvidence{
			Present: true, Valid: true, Signer: Signer{Type: "ssh", Key: "ssh-ed25519 " + material + "== verified-comment"},
		}},
	}
	result, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
		SourceSigners: map[string][]Signer{
			"https://example.com/root": {{Type: "ssh", Key: "ssh-ed25519 " + material + " configured-comment"}},
		},
	})
	if err != nil {
		t.Fatalf("Resolve rejected equal SSH key material with different padding/comments: %v", err)
	}
	if result == nil || result.Lock == nil {
		t.Fatal("accepted signature did not produce a resolved lock")
	}
}

// TestRangeConflict narrows the conflict gate: disjoint ranges on one name
// must fail with context_range_conflict. A mutant that picks the higher
// candidate despite the conflict must fail this test.
func TestRangeConflict(t *testing.T) {
	source := &stubSource{
		commits: map[string]string{
			"root@v1.0.0": strings.Repeat("1", 40),
			"mid@v1.0.0":  strings.Repeat("3", 40),
			"lib@v1.0.0":  strings.Repeat("2", 40),
			"lib@v2.0.0":  strings.Repeat("4", 40),
		},
		manifests: map[string]*Package{
			strings.Repeat("1", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib", Range: "^1.0.0"},
				{Kind: contextlock.KindContext, Name: "mid", Source: "https://example.com/mid", Range: "^1.0.0"},
			}},
			strings.Repeat("3", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib", Range: "^2.0.0"},
			}},
			strings.Repeat("2", 40): {Version: "1.0.0"},
			strings.Repeat("4", 40): {Version: "2.0.0"},
		},
	}
	_, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
	})
	if err == nil {
		t.Fatal("disjoint ranges must conflict")
	}
	if resolutionErr := resolveError(t, err); resolutionErr.Diagnostic != DiagRangeConflict {
		t.Fatalf("diagnostic %q, want %s", resolutionErr.Diagnostic, DiagRangeConflict)
	}
}

// TestWeightConflict narrows the weights gate: two non-root direct
// requirers disagreeing on a member's edge weight, with the root map naming
// neither, must fail with context_weight_conflict. (A root edge of its own
// would name the member into the root map and downgrade this to a warning.)
func TestWeightConflict(t *testing.T) {
	heavy, light := int64(9), int64(1)
	source := &stubSource{
		commits: map[string]string{
			"root@v1.0.0": strings.Repeat("1", 40),
			"a@v1.0.0":    strings.Repeat("5", 40),
			"b@v1.0.0":    strings.Repeat("6", 40),
			"lib@v1.0.0":  strings.Repeat("2", 40),
		},
		manifests: map[string]*Package{
			strings.Repeat("1", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "a", Source: "https://example.com/a", Range: "^1.0.0"},
				{Kind: contextlock.KindContext, Name: "b", Source: "https://example.com/b", Range: "^1.0.0"},
			}},
			strings.Repeat("5", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib", Range: "^1.0.0", Weight: &heavy},
			}},
			strings.Repeat("6", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib", Range: "^1.0.0", Weight: &light},
			}},
			strings.Repeat("2", 40): {Version: "1.0.0"},
		},
	}
	_, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
	})
	if err == nil {
		t.Fatal("disagreeing edge weights must conflict")
	}
	if resolutionErr := resolveError(t, err); resolutionErr.Diagnostic != DiagWeightConflict {
		t.Fatalf("diagnostic %q, want %s", resolutionErr.Diagnostic, DiagWeightConflict)
	}
}

// TestNonRootWeightsAreRejected narrows the root-only weights gate: a
// non-root manifest carrying a weights map must fail with
// context_weights_not_root.
func TestNonRootWeightsAreRejected(t *testing.T) {
	source := &stubSource{
		commits: map[string]string{"root@v1.0.0": strings.Repeat("1", 40), "lib@v1.0.0": strings.Repeat("2", 40)},
		manifests: map[string]*Package{
			strings.Repeat("1", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib", Range: "^1.0.0"},
			}},
			strings.Repeat("2", 40): {Version: "1.0.0", Weights: map[string]int64{"x": 1}},
		},
	}
	_, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
	})
	if err == nil {
		t.Fatal("non-root weights must fail")
	}
	if resolutionErr := resolveError(t, err); resolutionErr.Diagnostic != DiagWeightsNotRoot {
		t.Fatalf("diagnostic %q, want %s", resolutionErr.Diagnostic, DiagWeightsNotRoot)
	}
}

// TestRootWeightsApplyToSkillMembers narrows the weights gate (review F6):
// environments §6 gives every closure member one effective weight by rules
// 1–3 whatever the kind, so a root weights entry naming a skill member lands
// in the lock. Production entry point: Resolve. A mutant that restores the
// context-only weight computation must fail this test.
func TestRootWeightsApplyToSkillMembers(t *testing.T) {
	source := &stubSource{
		commits: map[string]string{"root@v1.0.0": strings.Repeat("1", 40), "sk@v1.0.0": strings.Repeat("2", 40)},
		manifests: map[string]*Package{
			strings.Repeat("1", 40): {Version: "1.0.0", Weights: map[string]int64{"sk": 900}, Requires: []Requirement{
				{Kind: contextlock.KindSkill, Name: "sk", Source: "https://example.com/sk", Range: "*"},
			}},
			strings.Repeat("2", 40): {Version: "1.0.0"},
		},
	}
	result, err := Resolve(source, Input{
		Root: Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var weight int64 = -1
	for _, member := range result.Lock.Members {
		if member.Kind == contextlock.KindSkill && member.Name == "sk" {
			weight = member.Weight
		}
	}
	if weight != 900 {
		t.Fatalf("skill member weight %d, want 900 (lock %+v)", weight, result.Lock.Members)
	}
}

// TestDuplicateOverlayIsCompositionInvalid checks the overlay gate.
func TestDuplicateOverlayIsCompositionInvalid(t *testing.T) {
	source := &stubSource{}
	_, err := Resolve(source, Input{
		Root:     Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
		Overlays: []Overlay{{Name: "root", Tag: "v1.0.0"}},
	})
	if err == nil {
		t.Fatal("overlay repeating the root must fail")
	}
	if resolutionErr := resolveError(t, err); resolutionErr.Diagnostic != DiagCompositionInvalid {
		t.Fatalf("diagnostic %q, want %s", resolutionErr.Diagnostic, DiagCompositionInvalid)
	}
}

// TestCanonicalSourceAgreementUnifiesSpellings narrows the F8 agreement gate
// through the production Resolve: two requirers naming one repository under
// an https spelling and an scp-style spelling are one canonical identity and
// resolve; two different canonical identities stay a context_source_mismatch.
// A mutant that compares raw declared strings must fail this test.
func TestCanonicalSourceAgreementUnifiesSpellings(t *testing.T) {
	source := &stubSource{
		commits: map[string]string{
			"root@v1.0.0": strings.Repeat("1", 40),
			"lib@v1.0.0":  strings.Repeat("2", 40),
		},
		manifests: map[string]*Package{
			strings.Repeat("1", 40): {Version: "1.0.0", Requires: []Requirement{
				{Kind: contextlock.KindContext, Name: "lib", Source: "https://example.com/lib.git", Range: "^1.0.0"},
			}},
			strings.Repeat("2", 40): {Version: "1.0.0"},
		},
	}
	// Same repository under two spellings: https (with .git) on the root
	// edge, scp-style on the overlay edge. Both canonicalize to
	// example.com/lib and must not mismatch.
	_, err := Resolve(source, Input{
		Root:     Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
		Overlays: []Overlay{{Name: "lib", Source: "git@example.com:lib.git", Range: "^1.0.0"}},
	})
	if err != nil {
		t.Fatalf("spellings of one identity must agree: %v", err)
	}
	// Different canonical identities must still mismatch: the root edge
	// names example.com/lib while the overlay edge names other.example/lib.
	_, err = Resolve(source, Input{
		Root:     Requirement{Name: "root", Source: "https://example.com/root", Tag: "v1.0.0"},
		Overlays: []Overlay{{Name: "lib", Source: "https://other.example/lib", Range: "^1.0.0"}},
	})
	if err == nil {
		t.Fatal("different canonical identities must mismatch")
	}
	if resolutionErr := resolveError(t, err); resolutionErr.Diagnostic != DiagSourceMismatch {
		t.Fatalf("diagnostic %q, want %s", resolutionErr.Diagnostic, DiagSourceMismatch)
	}
}
