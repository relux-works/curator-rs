package envprofile

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/contextresolve"
	"github.com/relux-works/curator-rs/internal/contextstore"
	"github.com/relux-works/curator-rs/internal/gitops"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/identity"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/pkgversion"
	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// gitManager is the contextresolve.Source over the profile git cache and
// path snapshots. Git repositories are cloned once below the manager home
// and fetched on install and update; manifests are read from object-database
// extractions, so their bytes are a function of the commit alone
// (environments §1.2).
//
// The cache is keyed by the core §6.1 canonical source identity
// (environments §1): SSH and HTTPS spellings of one repository share one
// clone. fetchRaw remembers the raw clone URL each canonical identity was
// first seen under so ensureRepo can clone through the operator's transport
// (including git insteadOf rewrites, which hermetic tests use to serve fake
// network identities from local repositories); a canonical identity with no
// recorded raw clones through https://canonical. Transitive requirements
// retain their declared source through packageOf so Identity can record the
// transport before returning the canonical resolver/cache key.
// File:// remotes are rejected at the identity boundary (see canonicalGit)
// and never reach this cache.
type gitManager struct {
	// Nonempty only for source-bound project MCP caches; legacy profile paths
	// are never promoted into this namespace.
	sourceCacheRoot string
	home            string
	readOnlyAudit   bool
	readOnly        bool
	fetchRaw        map[string]string
	allowedSources  []string
	// Non-nil only during new-profile installation or explicit path reinstall.
	// Each missing exact pin gets at most one acquisition attempt per operation.
	missingPins map[string]bool
}

func newGitManager(home string) *gitManager {
	return &gitManager{home: home, fetchRaw: map[string]string{}}
}

// newReadOnlyGitManager consumes existing local inputs only. It cannot
// acquire sources, extract temporary snapshots or publish store entries.
func newReadOnlyGitManager(home string) *gitManager {
	manager := newGitManager(home)
	manager.readOnly = true
	manager.readOnlyAudit = true
	return manager
}

func (m *gitManager) readOnlyRefusal(action string) error {
	return fmt.Errorf("source_resolution_required: %s is unavailable during a read-only operation; acquire inputs through an explicit mutation", action)
}

// newProjectMCPGitManager isolates project MCP caches from legacy lossy keys.
func newProjectMCPGitManager(home string) *gitManager {
	manager := newGitManager(home)
	manager.sourceCacheRoot = filepath.Join(home, "project-mcp-repos")
	return manager
}

// withPolicy attaches the machine source allowlist for the operation.
// An empty allowlist permits every source (core §6.1).
func (m *gitManager) withPolicy(policy Policy) *gitManager {
	m.allowedSources = policy.AllowedSources
	return m
}

// profileReposDir holds one clone per canonical git identity.
func profileReposDir(home string) string { return filepath.Join(home, "profile-repos") }

// reposDir holds one clone per canonical git identity.
func (m *gitManager) reposDir() string {
	if m.sourceCacheRoot != "" {
		return m.sourceCacheRoot
	}
	return profileReposDir(m.home)
}

// repoDir maps a canonical identity onto its clone path.
func (m *gitManager) repoDir(identity string) string {
	if m.sourceCacheRoot != "" {
		return filepath.Join(m.reposDir(), fmt.Sprintf("%x", sha256.Sum256([]byte(identity))))
	}
	var builder strings.Builder
	for _, r := range identity {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			builder.WriteRune(r)
		} else {
			builder.WriteByte('_')
		}
	}
	name := builder.String()
	if len(name) > 120 {
		name = name[len(name)-120:]
	}
	return filepath.Join(m.reposDir(), name)
}

// ensureRepo clones the identity when absent. Network canonical identities
// clone through their recorded raw URL when one exists, else through
// https://canonical.
//
// The core §6.1 source allowlist is enforced before any network clone
// (environments §9.1, reusing closure.gateSource's shape): a git member
// whose canonical identity is outside the machine's allowed_sources is
// refused with profile_source_invalid. Empty identities (local sources)
// bypass the allowlist; an empty allowlist permits all.
func (m *gitManager) ensureRepo(canonical string) (string, error) {
	if m.readOnly {
		if err := m.gateSource(canonical); err != nil {
			return "", err
		}
		dir := m.repoDir(canonical)
		state, err := stateread.Lstat(dir)
		if err != nil {
			return "", err
		}
		if state.Kind == stateread.KindAbsent {
			return "", m.readOnlyRefusal("source acquisition")
		}
		if !state.Info.IsDir() || state.Info.Mode()&os.ModeSymlink != 0 {
			return "", stateread.UnusableError(dir, fmt.Errorf("source cache is not a regular directory"))
		}
		if m.sourceCacheRoot != "" {
			return m.checkedRepo(canonical)
		}
		return dir, nil
	}
	if err := m.gateSource(canonical); err != nil {
		return "", err
	}
	dir := m.repoDir(canonical)
	if m.sourceCacheRoot != "" {
		metadata, err := stateread.Lstat(dir)
		if err != nil {
			return "", err
		}
		if metadata.Kind == stateread.KindPresent {
			return m.checkedRepo(canonical)
		}
	} else if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return dir, nil
	}
	if err := gitops.CheckCloneDestination(dir); err != nil {
		return "", fmt.Errorf("%s: clone %s: %w", DiagSourceInvalid, canonical, err)
	}
	if err := os.MkdirAll(m.reposDir(), 0o755); err != nil {
		return "", err
	}
	cloneURL := canonical
	if raw, ok := m.fetchRaw[canonical]; ok {
		cloneURL = raw
	} else if identity.ValidCanonical(canonical) {
		cloneURL = "https://" + canonical
	}
	if err := gitops.Clone(cloneURL, dir); err != nil {
		return "", fmt.Errorf("%s: clone %s: %w", DiagSourceInvalid, canonical, err)
	}
	if m.sourceCacheRoot != "" {
		return m.checkedRepo(canonical)
	}
	return dir, nil
}

// checkedRepo is local-only: stored origin, not a rewritten transport URL,
// binds the object database to the declared identity before acquisition/replay.
func (m *gitManager) checkedRepo(canonical string) (string, error) {
	dir := m.repoDir(canonical)
	metadata, err := stateread.Lstat(dir)
	if err != nil {
		return "", err
	}
	if metadata.Kind != stateread.KindPresent || !metadata.Info.IsDir() || metadata.Info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s: source cache is unavailable", DiagSourceInvalid)
	}
	output, err := exec.Command("git", "-C", dir, "config", "--local", "--get-all", "remote.origin.url").Output() // #nosec G204 -- fixed Git argv reads local metadata from the checked cache directory without a shell.
	if err != nil {
		return "", fmt.Errorf("%s: source cache origin is unavailable", DiagSourceInvalid)
	}
	origin, err := identity.Parse(strings.TrimSpace(string(output)))
	if err != nil || origin != canonical {
		return "", fmt.Errorf("%s: source cache origin differs from declaration", DiagSourceInvalid)
	}
	return dir, nil
}

// gateSource applies the machine allowlist before any network clone. A
// file:// source is rejected here as well: it carries no network identity
// and must never reach a clone.
func (m *gitManager) gateSource(canonical string) error {
	trimmed := strings.TrimSpace(canonical)
	if trimmed == "" {
		return nil
	}
	if isFileRemote(trimmed) {
		return fmt.Errorf("%s: file:// git sources carry no network identity and are not accepted", DiagSourceInvalid)
	}
	if len(m.allowedSources) == 0 {
		return nil
	}
	if !identity.ValidCanonical(trimmed) {
		parsed, err := identity.Parse(trimmed)
		if err != nil || parsed == "" {
			return nil
		}
		trimmed = parsed
	}
	if identity.Allowed(trimmed, m.allowedSources) {
		return nil
	}
	return fmt.Errorf("%s: source %s is outside the machine's allowed sources", DiagSourceInvalid, canonical)
}

// recordRaw remembers the raw clone URL for a canonical identity so later
// clones of the same identity reuse the operator's transport. First spelling
// wins; every spelling of one repository resolves to the same bytes.
func (m *gitManager) recordRaw(canonical, raw string) {
	if m.fetchRaw == nil {
		m.fetchRaw = map[string]string{}
	}
	trimmed := strings.TrimSpace(safeGitDeclaration(raw))
	if canonical == "" || trimmed == "" || trimmed == canonical {
		return
	}
	if identity.ValidCanonical(trimmed) {
		return
	}
	if _, exists := m.fetchRaw[canonical]; !exists {
		m.fetchRaw[canonical] = trimmed
	}
}

// safeGitDeclaration removes username-only HTTP(S) credentials before a
// declaration can reach acquisition metadata or resolver diagnostics. Password
// sources remain intact so the existing identity validation still refuses them;
// SSH usernames are transport hints and remain intact as well.
func safeGitDeclaration(raw string) string {
	if _, err := canonicalGit(raw); err != nil {
		return raw
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.User == nil || (!strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https")) {
		return raw
	}
	if _, password := parsed.User.Password(); password {
		return raw
	}
	parsed.User = nil
	return parsed.String()
}

// fetch updates the cached clone. When this operation recorded the
// operator's own spelling of the identity (the requested descriptor), the
// refresh fetches from that URL rather than from the cache's stored origin.
// The stored origin is whichever spelling first created the cache; it can be
// stale or use a transport this machine cannot authenticate. The cache must
// still be bound to the same repository identity, its configuration is left
// untouched, and an identity with no recorded spelling refreshes through its
// stored remotes as before.
func (m *gitManager) fetch(canonical string) error {
	if m.readOnly {
		return m.readOnlyRefusal("source fetch")
	}
	dir, err := m.ensureRepo(canonical)
	if err != nil {
		return err
	}
	if raw, ok := m.fetchRaw[canonical]; ok {
		if err := cacheOriginBound(dir, canonical); err != nil {
			return err
		}
		if err := gitops.FetchURL(dir, raw); err != nil {
			return fmt.Errorf("fetch %s: %v", canonical, err)
		}
		return nil
	}
	if err := gitops.Fetch(dir); err != nil {
		return fmt.Errorf("fetch %s: %v", canonical, err)
	}
	return nil
}

// cacheOriginBound refuses a profile cache whose stored origin does not name
// the identity the cache path was derived from, compared after
// normalization (host, owner and repository), before the cache is fetched
// from another spelling of that identity. The stored values are read
// NUL-delimited, with repository-local includes expanded and before any
// insteadOf rewrite, so a missing, repeated (including an empty, blank or
// included extra value) or foreign origin refuses; nothing is rewritten.
func cacheOriginBound(dir, canonical string) error {
	output, err := exec.Command("git", "-C", dir, "config", "--local", "--includes", "--null", "--get-all", "remote.origin.url").Output() // #nosec G204 -- fixed Git argv reads local metadata from the manager cache without a shell.
	urls := strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00")
	if err != nil || len(urls) != 1 || strings.TrimSpace(urls[0]) == "" {
		return fmt.Errorf("%s: profile source cache %s has no single stored origin", DiagSourceInvalid, canonical)
	}
	origin, err := identity.Parse(urls[0])
	if err != nil || origin != canonical {
		return fmt.Errorf("%s: profile source cache origin differs from the requested source %s", DiagSourceInvalid, canonical)
	}
	return nil
}

// Identity returns the core §6.1 canonical source identity for a declared
// git URL. A malformed network source — and a file:// remote, which carries
// no network identity — is rejected with profile_source_invalid. Every
// successful call records the raw-to-canonical mapping so later clones reuse
// the operator's transport.
func (m *gitManager) Identity(_, _ string, declared string) (string, error) {
	if strings.TrimSpace(declared) == "" {
		return "", nil
	}
	canonical, err := canonicalGit(declared)
	if err != nil {
		return "", fmt.Errorf("%s: %v", DiagSourceInvalid, err)
	}
	m.recordRaw(canonical, declared)
	return canonical, nil
}

// Candidates lists every version tag of the source peeled to its commit.
// Tags that do not parse as strict versions are silently outside every
// range (environments §1.4).
// A git source hosts exactly one package, so every version tag is a
// candidate of the requested name.
func (m *gitManager) Candidates(_ string, name, source string) ([]contextresolve.Candidate, error) {
	if source == "" {
		return nil, fmt.Errorf("%s: member %s names no source", DiagSourceInvalid, name)
	}
	dir, err := m.ensureRepo(source)
	if err != nil {
		return nil, err
	}
	out, err := exec.Command("git", "-C", dir, "tag", "--list").Output() // #nosec G204 -- dir is the manager cache
	if err != nil {
		return nil, fmt.Errorf("%s: list tags of %s: %v", DiagSourceInvalid, source, err)
	}
	var candidates []contextresolve.Candidate
	for _, tag := range strings.Split(string(out), "\n") {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		version, ok := pkgversion.ParseTag(tag)
		if !ok {
			continue
		}
		resolved, err := gitops.Resolve(dir, "tag", tag)
		if err != nil {
			continue
		}
		candidates = append(candidates, contextresolve.Candidate{Tag: tag, Version: version, Commit: resolved.Commit})
	}
	return candidates, nil
}

// ResolveTag peels one exact tag to its commit.
func (m *gitManager) ResolveTag(_ string, name, source, tag string) (string, error) {
	dir, err := m.ensureRepo(source)
	if err != nil {
		return "", err
	}
	resolved, err := gitops.Resolve(dir, "tag", tag)
	if err != nil {
		return "", &contextresolve.Error{Diagnostic: contextresolve.DiagVersionMismatch, Name: name, Tag: tag}
	}
	return resolved.Commit, nil
}

// Manifest reads the package manifest at a commit, below directory when set.
func (m *gitManager) Manifest(kind, name, source, directory, commit string) (*contextresolve.Package, error) {
	if m.readOnly {
		return nil, m.readOnlyRefusal("manifest extraction")
	}
	if !contextpkg.ValidCommit(commit) {
		return nil, fmt.Errorf("%s: invalid exact commit for %s", DiagSourceInvalid, name)
	}
	dir, err := m.ensureRepo(source)
	if err != nil {
		return nil, err
	}
	if m.missingPins != nil {
		if err := m.acquireMissingPin(dir, source, commit); err != nil {
			return nil, fmt.Errorf("%s: acquire %s at %s: %w", DiagSourceInvalid, name, commit, err)
		}
	}
	snapshot, err := os.MkdirTemp("", "curator-profile-manifest-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(snapshot) }()
	if err := extractMemberSnapshot(dir, commit, kind, directory, snapshot); err != nil {
		return nil, fmt.Errorf("%s: extract %s at %s: %v", DiagSourceInvalid, name, commit, err)
	}
	root, err := selectedPackageRoot(snapshot, directory)
	if err != nil {
		return nil, err
	}
	switch kind {
	case contextlock.KindSkill:
		if directory == "" {
			return &contextresolve.Package{}, nil
		} // Legacy root-addressed migration is unchanged.
		skillName, spec, err := manifest.ReadSkillPackage(root)
		if err != nil {
			return nil, fmt.Errorf("manifest_invalid: %w", err)
		}
		if skillName != name {
			return nil, fmt.Errorf("manifest_invalid: SKILL.md name %s differs from required skill %s", skillName, name)
		}
		commands := map[string]bool{}
		for command := range spec.Commands {
			commands[command] = true
		}
		return &contextresolve.Package{SkillCommands: commands}, nil
	case contextlock.KindMCP:
		manifest, err := contextpkg.LoadMCP(root)
		if err != nil {
			if os.IsNotExist(err) {
				return &contextresolve.Package{}, nil
			}
			return nil, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
		return &contextresolve.Package{Version: manifest.Version}, nil
	default:
		manifest, err := contextpkg.LoadManifest(root)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
		rawSource := source
		if raw, ok := m.fetchRaw[source]; ok {
			rawSource = raw
		} else if identity.ValidCanonical(source) {
			rawSource = "https://" + source
		}
		manifest.InheritSource(rawSource, commit)
		return packageOf(manifest), nil
	}
}

// acquireMissingPin distinguishes an absent object from a failed database
// read. Only Git's explicit missing response permits acquisition; malformed
// output, corruption and non-commit objects refuse without network activity.
// The exact-object fetch retains the profile lane's configured transport, but
// does not update refs, FETCH_HEAD, submodules or unrelated repositories.
func (m *gitManager) acquireMissingPin(dir, source, commit string) error {
	if m.readOnly {
		return m.readOnlyRefusal("exact pin acquisition")
	}
	probe := exec.Command("git", "-C", dir, "cat-file", "--batch-check") // #nosec G204 -- fixed command, manager cache
	probe.Stdin = strings.NewReader(commit + "\n")
	var diagnostics strings.Builder
	probe.Stderr = &diagnostics
	out, err := probe.Output()
	if err != nil {
		return fmt.Errorf("inspect pinned object: %w", err)
	}
	// A corrupt loose object can produce both a successful exit and the
	// exact "missing" stdout response. Only a diagnostic-free probe permits
	// either local admission or acquisition; corruption is not absence.
	if diagnostics.Len() != 0 {
		return fmt.Errorf("inspect pinned object: Git reported object database diagnostics")
	}
	fields := strings.Fields(string(out))
	if len(fields) == 3 && fields[0] == commit && fields[1] == "commit" {
		return nil
	}
	if string(out) != commit+" missing\n" {
		return fmt.Errorf("pinned object is not an available commit")
	}
	key := source + "\x00" + commit
	if m.missingPins[key] {
		return fmt.Errorf("pinned object remains unavailable after acquisition")
	}
	m.missingPins[key] = true
	cmd := exec.Command("git", "-C", dir, "fetch", "--no-tags", "--no-write-fetch-head",
		"--no-auto-maintenance", "--recurse-submodules=no", "--refmap=", "origin", commit) // #nosec G204 -- validated exact commit, fixed remote
	// Preserve operator transport configuration, but apply the same protocol
	// boundary as every gitops network operation, including after rewrites.
	cmd.Env = append(os.Environ(), "GIT_ALLOW_PROTOCOL="+gitops.AllowedProtocols)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("fetch exact pin: %w: %s", err, strings.TrimSpace(string(out)))
	}
	// Re-probe, retaining the attempted key: a successful transport that did
	// not supply the object must refuse, never fetch repeatedly.
	return m.acquireMissingPin(dir, source, commit)
}

// VerifyCandidate verifies the selected tag signature and peeled commit
// signature against the configured source signer list. The resolver makes
// the authorization decision from the returned signer identity; Git's
// verification result alone never admits a candidate.
func (m *gitManager) VerifyCandidate(_, _, source, tag, commit string, allowed []contextresolve.Signer) (contextresolve.CandidateSignatures, error) {
	if !contextpkg.ValidCommit(commit) {
		return contextresolve.CandidateSignatures{}, fmt.Errorf("%s: invalid exact commit", DiagSourceInvalid)
	}
	dir, err := m.ensureRepo(source)
	if err != nil {
		return contextresolve.CandidateSignatures{}, err
	}
	// The resolver authorizes before reading Manifest. Installs and explicit
	// path reinstalls need the object here too; acquisition grants no trust.
	if m.missingPins != nil {
		if err := m.acquireMissingPin(dir, source, commit); err != nil {
			return contextresolve.CandidateSignatures{}, err
		}
	}
	return m.verifyCandidateInRepo(dir, tag, commit, allowed)
}

// VerifyCandidateLocal verifies a locked candidate only when its source is
// already cached. It never clones or fetches, so status remains read-only.
func (m *gitManager) VerifyCandidateLocal(source, tag, commit string, allowed []contextresolve.Signer) (contextresolve.CandidateSignatures, bool, error) {
	dir := m.repoDir(source)
	metadata, err := stateread.Stat(dir)
	if err != nil {
		return contextresolve.CandidateSignatures{}, false, err
	}
	switch metadata.Kind {
	case stateread.KindAbsent:
		return contextresolve.CandidateSignatures{}, false, nil
	case stateread.KindPresent:
		if metadata.Info == nil {
			return contextresolve.CandidateSignatures{}, false, stateread.UnusableError(dir, fmt.Errorf("cached source has no metadata"))
		}
		if !metadata.Info.IsDir() {
			return contextresolve.CandidateSignatures{}, false, stateread.UnusableError(dir, fmt.Errorf("cached source is not a directory"))
		}
	default:
		return contextresolve.CandidateSignatures{}, false, stateread.UnusableError(dir, fmt.Errorf("unknown cached source state %q", metadata.Kind))
	}
	evidence, err := m.verifyCandidateInRepo(dir, tag, commit, allowed)
	return evidence, true, err
}

func (m *gitManager) verifyCandidateInRepo(dir, tag, commit string, allowed []contextresolve.Signer) (contextresolve.CandidateSignatures, error) {
	var result contextresolve.CandidateSignatures
	var tagErr, commitErr error
	if tag != "" {
		result.Tag, tagErr = m.verifyObjectSignature(dir, "tag", tag, allowed)
	}
	result.Commit, commitErr = m.verifyObjectSignature(dir, "commit", commit, allowed)
	return result, errors.Join(tagErr, commitErr)
}

func (m *gitManager) verifyObjectSignature(dir, objectType, object string, allowed []contextresolve.Signer) (contextresolve.SignatureEvidence, error) {
	show := exec.Command("git", "-C", dir, "cat-file", "-p", object) // #nosec G204 -- object comes from the verified local object database
	if m.readOnly {
		show.Env = gitops.ReadOnlyEnv()
	}
	payload, err := show.Output()
	if err != nil {
		return contextresolve.SignatureEvidence{}, fmt.Errorf("read %s signature: %w", objectType, err)
	}
	if !hasGitSignature(objectType, payload) {
		return contextresolve.SignatureEvidence{}, nil
	}
	if m.readOnly {
		return verifyReadOnlyObjectSignature(objectType, payload, allowed)
	}
	evidence := contextresolve.SignatureEvidence{Present: true}
	signatureType := ""
	switch {
	case strings.Contains(string(payload), "-----BEGIN SSH SIGNATURE-----"):
		signatureType = "ssh"
	case strings.Contains(string(payload), "-----BEGIN PGP SIGNATURE-----"):
		signatureType = "gpg"
	default:
		return evidence, nil
	}
	if signatureType == "ssh" {
		if key, err := sshPublicKeyFromSignature(payload); err == nil {
			evidence.Signer = contextresolve.Signer{Type: "ssh", Key: key}
		}
		if _, err := exec.LookPath("ssh-keygen"); err != nil {
			return evidence, fmt.Errorf("SSH signature verification is unavailable: %w", err)
		}
		for _, signer := range allowed {
			if signer.Type != "ssh" {
				continue
			}
			fields := strings.Fields(signer.Key)
			if len(fields) < 2 {
				continue
			}
			tempDir, err := os.MkdirTemp("", "curator-allowed-signers-*")
			if err != nil {
				return evidence, err
			}
			allowedFile := filepath.Join(tempDir, "allowed_signers")
			principal := gitSignaturePrincipal(objectType, payload)
			if principal == "" {
				principal = "curator"
			}
			writeErr := os.WriteFile(allowedFile, []byte(principal+" "+fields[0]+" "+fields[1]+"\n"), 0o600)
			if writeErr != nil {
				_ = os.RemoveAll(tempDir)
				return evidence, writeErr
			}
			args := []string{"-C", dir, "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile=" + allowedFile}
			command := "verify-commit"
			if objectType == "tag" {
				command = "verify-tag"
			}
			args = append(args, command, "--raw", object)
			verify := exec.Command("git", args...) // #nosec G204 -- object is a selected tag or peeled commit from the local repository
			verifyOutput, verifyErr := verify.CombinedOutput()
			_ = os.RemoveAll(tempDir)
			if verifyErr == nil {
				evidence.Valid = true
				evidence.Signer = signer
				return evidence, nil
			}
			_ = verifyOutput
		}
		return evidence, nil
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		return evidence, fmt.Errorf("OpenPGP signature verification is unavailable: %w", err)
	}
	args := []string{"-C", dir, "-c", "gpg.format=openpgp"}
	command := "verify-commit"
	if objectType == "tag" {
		command = "verify-tag"
	}
	args = append(args, command, "--raw", object)
	verify := exec.Command("git", args...) // #nosec G204 -- object is a selected tag or peeled commit from the local repository
	verifyOutput, verifyErr := verify.CombinedOutput()
	for _, line := range strings.Split(string(verifyOutput), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "[GNUPG:]" {
			continue
		}
		switch fields[1] {
		case "VALIDSIG":
			evidence.Valid = verifyErr == nil
			evidence.Signer = contextresolve.Signer{Type: "gpg", Fingerprint: fields[2]}
			return evidence, nil
		case "BADSIG", "ERRSIG":
			evidence.Signer = contextresolve.Signer{Type: "gpg", Fingerprint: fields[2]}
		}
	}
	return evidence, nil
}

func sshPublicKeyFromSignature(payload []byte) (string, error) {
	const begin = "-----BEGIN SSH SIGNATURE-----"
	const end = "-----END SSH SIGNATURE-----"
	text := string(payload)
	start := strings.Index(text, begin)
	if start < 0 {
		return "", fmt.Errorf("SSH signature armor is absent")
	}
	start += len(begin)
	endAt := strings.Index(text[start:], end)
	if endAt < 0 {
		return "", fmt.Errorf("SSH signature armor is incomplete")
	}
	encoded := strings.Join(strings.Fields(text[start:start+endAt]), "")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	if len(decoded) < 6 || string(decoded[:6]) != "SSHSIG" {
		return "", fmt.Errorf("SSH signature payload has no SSHSIG header")
	}
	offset := 6
	readString := func() ([]byte, error) {
		if offset+4 > len(decoded) {
			return nil, fmt.Errorf("SSH signature string header is truncated")
		}
		length := int(binary.BigEndian.Uint32(decoded[offset : offset+4]))
		offset += 4
		if length < 0 || offset+length > len(decoded) {
			return nil, fmt.Errorf("SSH signature string length is invalid")
		}
		value := decoded[offset : offset+length]
		offset += length
		return value, nil
	}
	version, err := readString()
	if err != nil || string(version) != "1" {
		return "", fmt.Errorf("SSH signature version is unsupported")
	}
	keyBlob, err := readString()
	if err != nil {
		return "", err
	}
	if len(keyBlob) < 4 {
		return "", fmt.Errorf("SSH signature public key is truncated")
	}
	keyTypeLength := int(binary.BigEndian.Uint32(keyBlob[:4]))
	if keyTypeLength == 0 || 4+keyTypeLength > len(keyBlob) {
		return "", fmt.Errorf("SSH signature public key type is invalid")
	}
	keyType := string(keyBlob[4 : 4+keyTypeLength])
	return keyType + " " + base64.StdEncoding.EncodeToString(keyBlob), nil
}

func hasGitSignature(objectType string, payload []byte) bool {
	text := string(payload)
	if objectType == "commit" {
		header, _, _ := strings.Cut(text, "\n\n")
		for _, line := range strings.Split(header, "\n") {
			if strings.HasPrefix(line, "gpgsig ") || strings.HasPrefix(line, "gpgsig-sha256 ") {
				return true
			}
		}
		return false
	}
	return strings.Contains(text, "-----BEGIN SSH SIGNATURE-----") || strings.Contains(text, "-----BEGIN PGP SIGNATURE-----")
}

func gitSignaturePrincipal(objectType string, payload []byte) string {
	header, _, _ := strings.Cut(string(payload), "\n\n")
	prefix := "committer "
	if objectType == "tag" {
		prefix = "tagger "
	}
	for _, line := range strings.Split(header, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		open := strings.LastIndexByte(line, '<')
		closeIndex := strings.LastIndexByte(line, '>')
		if open >= 0 && closeIndex > open+1 {
			return line[open+1 : closeIndex]
		}
	}
	return ""
}

// rootInput builds the resolution input for a fresh git install: it fetches
// the source, reads the root manifest at the required ref, and declares the
// root requirement under its canonical source identity. A malformed network
// source is rejected with profile_source_invalid.
func (m *gitManager) rootInput(gitURL, directory string, requirement Requirement) (contextresolve.Input, string, error) {
	identity, err := canonicalGit(gitURL)
	if err != nil {
		return contextresolve.Input{}, "", fmt.Errorf("%s: %v", DiagSourceInvalid, err)
	}
	m.recordRaw(identity, gitURL)
	if err := m.fetch(identity); err != nil {
		return contextresolve.Input{}, "", err
	}
	dir := m.repoDir(identity)
	commit, tag, err := m.commitFor(dir, directory, requirement)
	if err != nil {
		return contextresolve.Input{}, "", err
	}
	manifest, err := m.contextManifestAt(dir, commit, directory)
	if err != nil {
		return contextresolve.Input{}, "", err
	}
	root := contextresolve.Requirement{
		Kind: contextlock.KindContext, Name: manifest.Name, Source: identity,
		Range: requirement.Range, Tag: requirement.Tag, Revision: requirement.Revision,
		Directory: directory,
	}
	_ = tag
	return contextresolve.Input{Root: root}, manifest.Name, nil
}

// inputFor rebuilds the resolution input of an installed git profile from
// its stored requirement.
func (m *gitManager) inputFor(source Source) (contextresolve.Input, error) {
	input, _, err := m.rootInput(source.Git, source.Directory, source.Req)
	return input, err
}

// commitFor maps a declared requirement onto its commit. A range takes the
// highest satisfying version tag; latest spells *.
func (m *gitManager) commitFor(dir, directory string, requirement Requirement) (string, string, error) {
	switch {
	case requirement.Revision != "":
		resolved, err := gitops.Resolve(dir, "revision", requirement.Revision)
		if err != nil {
			return "", "", &contextresolve.Error{Diagnostic: contextresolve.DiagVersionMismatch, Detail: err.Error()}
		}
		return resolved.Commit, "", nil
	case requirement.Tag != "":
		resolved, err := gitops.Resolve(dir, "tag", requirement.Tag)
		if err != nil {
			return "", "", &contextresolve.Error{Diagnostic: contextresolve.DiagVersionMismatch, Tag: requirement.Tag}
		}
		manifest, err := m.contextManifestAt(dir, resolved.Commit, directory)
		if err != nil {
			return "", "", err
		}
		if "v"+manifest.Version != requirement.Tag {
			return "", "", &contextresolve.Error{
				Diagnostic:      contextresolve.DiagVersionMismatch,
				Tag:             requirement.Tag,
				ManifestVersion: manifest.Version,
			}
		}
		return resolved.Commit, requirement.Tag, nil
	default:
		parsed, err := pkgversion.ParseRange(requirement.Range)
		if err != nil {
			return "", "", fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
		out, err := exec.Command("git", "-C", dir, "tag", "--list").Output() // #nosec G204 -- dir is the manager cache
		if err != nil {
			return "", "", fmt.Errorf("%s: list tags: %v", DiagSourceInvalid, err)
		}
		var versions []pkgversion.Version
		byVersion := map[string]string{}
		for _, tag := range strings.Split(string(out), "\n") {
			tag = strings.TrimSpace(tag)
			if tag == "" {
				continue
			}
			version, ok := pkgversion.ParseTag(tag)
			if !ok {
				continue
			}
			versions = append(versions, version)
			byVersion[version.String()] = tag
		}
		best, found := parsed.Highest(versions)
		if !found {
			return "", "", &contextresolve.Error{Diagnostic: contextresolve.DiagRangeConflict, Detail: "no version tag satisfies " + requirement.Range}
		}
		tag := byVersion[best.String()]
		resolved, err := gitops.Resolve(dir, "tag", tag)
		if err != nil {
			return "", "", fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
		return resolved.Commit, tag, nil
	}
}

// contextManifestAt reads the context manifest at a commit.
func (m *gitManager) contextManifestAt(dir, commit, directory string) (*contextpkg.Manifest, error) {
	if m.readOnly {
		return nil, m.readOnlyRefusal("manifest extraction")
	}
	snapshot, err := os.MkdirTemp("", "curator-profile-manifest-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(snapshot) }()
	if err := gitops.Extract(dir, commit, snapshot); err != nil {
		return nil, fmt.Errorf("%s: extract at %s: %v", DiagSourceInvalid, commit, err)
	}
	root, err := selectedPackageRoot(snapshot, directory)
	if err != nil {
		return nil, err
	}
	manifest, err := contextpkg.LoadManifest(root)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
	}
	return manifest, nil
}

// packageRoot joins a store entry with a member directory requirement to
// the package root every consumer of a resolved member must use: the audit
// scope, the manifest load, and the materialization load all read below the
// directory when one is declared. A third call site must reuse this helper
// rather than re-spelling the join, so directory-addressed packages cannot
// drift out of any consumer's scope (environments §9.1).
// selectedPackageRoot validates every selector component before package reads.
// Extract rejects symlink entries too; this check also protects stored snapshots.
func selectedPackageRoot(entry, directory string) (string, error) {
	if directory == "" {
		return entry, nil
	}
	if !identifiers.PortablePath(directory) {
		return "", fmt.Errorf("%s: invalid directory %q", DiagSourceInvalid, directory)
	}
	root := entry
	for _, component := range strings.Split(directory, "/") {
		root = filepath.Join(root, component)
		info, err := stateread.Lstat(root)
		if err != nil {
			return "", fmt.Errorf("%s: selected directory: %w", DiagSourceInvalid, err)
		}
		if info.Kind != stateread.KindPresent || info.Info == nil || info.Info.Mode()&os.ModeSymlink != 0 || !info.Info.IsDir() {
			return "", fmt.Errorf("%s: selected directory traverses a link or non-directory", DiagSourceInvalid)
		}
	}
	return root, nil
}

func packageRoot(entry, directory string) string {
	if directory != "" {
		return filepath.Join(entry, filepath.FromSlash(directory))
	}
	return entry
}

// entryPath returns the store entry path of a resolved member without
// creating it.
func (m *gitManager) entryPath(home string, resolved contextresolve.Resolved) string {
	if resolved.Commit != "" {
		scoped := contextstore.GitEntryDir(home, resolved.Kind, resolved.Name, resolved.Commit, skillSnapshotDirectory(resolved.Kind, resolved.Directory))
		if skillSnapshotDirectory(resolved.Kind, resolved.Directory) == "" {
			return scoped
		}
		// Prefer the scoped entry, including its read errors. A pre-existing legacy
		// whole snapshot remains usable only through the whole-tree pin verifier.
		state, err := stateread.Lstat(scoped)
		if err != nil || state.Kind != stateread.KindAbsent {
			return scoped
		}
		legacy := contextstore.EntryDir(home, resolved.Kind, resolved.Name, resolved.Commit)
		state, err = stateread.Lstat(legacy)
		if err != nil || state.Kind != stateread.KindAbsent {
			return legacy
		}
		return scoped
	}
	return contextstore.EntryDir(home, resolved.Kind, resolved.Name, resolved.StateHash)
}

// ensureEntry installs the store entry of a resolved member and returns its
// path. Selected skill snapshots bind both commit and directory in their key;
// whole snapshots retain the commit key, and state entries retain their hash.
func (m *gitManager) ensureEntry(home string, resolved contextresolve.Resolved) (string, error) {
	if m.readOnly {
		entry, cleanup, err := m.inspectEntry(home, resolved)
		cleanup()
		return entry, err
	}
	if resolved.Commit != "" {
		return contextstore.EnsureGitDirectory(home, resolved.Kind, resolved.Name, m.repoDir(resolved.Source), resolved.Commit, skillSnapshotDirectory(resolved.Kind, resolved.Directory))
	}
	return contextstore.EntryDir(home, resolved.Kind, resolved.Name, resolved.StateHash), nil
}

// inspectEntry returns an existing store entry or extracts a Git candidate to
// a temporary directory. It never creates manager-home state, so a refused
// update can audit and surface a candidate without installing its snapshot.
func (m *gitManager) inspectEntry(home string, resolved contextresolve.Resolved) (string, func(), error) {
	entry := m.entryPath(home, resolved)
	metadata, err := stateread.Stat(entry)
	if err != nil {
		return "", func() {}, err
	}
	switch metadata.Kind {
	case stateread.KindPresent:
		if metadata.Info == nil {
			return "", func() {}, stateread.UnusableError(entry, fmt.Errorf("context store entry has no metadata"))
		}
		if !metadata.Info.IsDir() {
			return "", func() {}, stateread.UnusableError(entry, fmt.Errorf("context store entry is not a directory"))
		}
		return entry, func() {}, nil
	case stateread.KindAbsent:
		if m.readOnly {
			return "", func() {}, m.readOnlyRefusal("store entry reconstruction")
		}
		// Only proven absence permits an immutable Git snapshot fallback.
	default:
		return "", func() {}, stateread.UnusableError(entry, fmt.Errorf("unknown context store state %q", metadata.Kind))
	}
	if resolved.Commit == "" {
		return entry, func() {}, nil
	}
	repo := m.repoDir(resolved.Source)
	repoMetadata, err := stateread.Stat(repo)
	if err != nil {
		return "", func() {}, fmt.Errorf("cached source for %s is unavailable: %w", resolved.Name, err)
	}
	switch repoMetadata.Kind {
	case stateread.KindAbsent:
		return "", func() {}, fmt.Errorf("cached source for %s is unavailable: %w", resolved.Name, stateread.AbsentError(repo))
	case stateread.KindPresent:
		if repoMetadata.Info == nil {
			return "", func() {}, stateread.UnusableError(repo, fmt.Errorf("cached source has no metadata"))
		}
		if !repoMetadata.Info.IsDir() {
			return "", func() {}, stateread.UnusableError(repo, fmt.Errorf("cached source is not a directory"))
		}
	default:
		return "", func() {}, stateread.UnusableError(repo, fmt.Errorf("unknown cached source state %q", repoMetadata.Kind))
	}
	snapshot, err := privatedir.TempStaging("", "curator-profile-inspect-*")
	if err != nil {
		return "", func() {}, err
	}
	if err := extractMemberSnapshot(repo, resolved.Commit, resolved.Kind, resolved.Directory, snapshot); err != nil {
		_ = os.RemoveAll(snapshot)
		return "", func() {}, err
	}
	// Qualify only this newly extracted inspection tree. Existing source and
	// store entries retain their permissions and must pass their own boundary.
	if err := privatedir.ProtectTree(snapshot); err != nil {
		_ = os.RemoveAll(snapshot)
		return "", func() {}, err
	}
	return snapshot, func() { _ = os.RemoveAll(snapshot) }, nil
}

// packageOf maps a validated context manifest onto the resolution package.
// Requirement sources retain their declared transport after HTTP(S) credential
// stripping: the resolver calls Identity to record that transport and compare
// canonical identities (environments §1).
// Malformed network and file:// sources also pass through here and are
// rejected at that Identity boundary with profile_source_invalid.
func packageOf(manifest *contextpkg.Manifest) *contextresolve.Package {
	pkg := &contextresolve.Package{SchemaVersion: manifest.SchemaVersion, Version: manifest.Version, Weight: manifest.Weight, Weights: manifest.Weights, StartupVerificationLevel: manifest.StartupVerificationLevel}
	for _, name := range contextpkg.SortedNames(manifest.Contexts) {
		requirement := manifest.Contexts[name]
		pkg.Requires = append(pkg.Requires, contextresolve.Requirement{
			Kind: contextlock.KindContext, Name: name, Source: safeGitDeclaration(requirement.Git),
			Range: requirement.Range, Tag: requirement.Tag, Revision: requirement.Revision,
			Directory: requirement.Directory, Weight: requirement.Weight,
		})
	}
	for _, name := range contextpkg.SortedNames(manifest.Skills) {
		requirement := manifest.Skills[name]
		pkg.Requires = append(pkg.Requires, contextresolve.Requirement{
			Kind: contextlock.KindSkill, Name: name, Source: safeGitDeclaration(requirement.Git),
			Range: requirement.Range, Tag: requirement.Tag, Revision: requirement.Revision,
			Directory: requirement.Directory, Mode: requirement.Mode, Commands: requirement.Commands,
			ProfileSkillRequirement: true, Capabilities: requirement.Capabilities,
			CapabilitiesPresent: requirement.CapabilitiesPresent, Files: requirement.Files,
		})
	}
	for _, name := range contextpkg.SortedNames(manifest.MCP) {
		requirement := manifest.MCP[name]
		pkg.Requires = append(pkg.Requires, contextresolve.Requirement{
			Kind: contextlock.KindMCP, Name: name, Source: safeGitDeclaration(requirement.Git),
			Range: requirement.Range, Tag: requirement.Tag, Revision: requirement.Revision,
			Directory: requirement.Directory,
		})
	}
	sort.Slice(pkg.Requires, func(i, j int) bool {
		if pkg.Requires[i].Name != pkg.Requires[j].Name {
			return pkg.Requires[i].Name < pkg.Requires[j].Name
		}
		return pkg.Requires[i].Kind < pkg.Requires[j].Kind
	})
	return pkg
}

// lookPath resolves an executable on PATH.
func lookPath(command string) (string, error) { return exec.LookPath(command) }

// Directory scoping is the schema-4 selected-skill contract; schema 5 uses
// "." for repository-root selection. Context and MCP snapshots keep their
// established whole-repository pin and extraction rules.
func skillSnapshotDirectory(kind, directory string) string {
	if kind == contextlock.KindSkill && directory != "." {
		return directory
	}
	return ""
}
func extractMemberSnapshot(repo, commit, kind, directory, destination string) error {
	return gitops.ExtractDirectory(repo, commit, skillSnapshotDirectory(kind, directory), destination)
}
func memberEntryPath(home string, member contextlock.Member) string {
	return newGitManager(home).entryPath(home, resolvedOf(member))
}

// ReadProfileSource reads the stored source descriptor for an installed profile.
func ReadProfileSource(home, profile string) (Source, error) {
	return readSource(home, profile)
}

func localGitSourceAndHead(dir string) (string, string) {
	originOut, err := exec.Command("git", "-C", dir, "config", "--get", "remote.origin.url").Output() // #nosec G204 -- read local git metadata when path package is inside a checkout
	if err != nil {
		return "", ""
	}
	headOut, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output() // #nosec G204 -- read local git HEAD commit
	if err != nil {
		return "", ""
	}
	origin := strings.TrimSpace(string(originOut))
	head := strings.TrimSpace(string(headOut))
	if origin == "" || !contextpkg.ValidCommit(head) {
		return "", ""
	}
	return origin, head
}

// ResolveRemoteHead fetches the canonical git repository for a profile and
// returns the latest commit on the remote default branch (origin/HEAD,
// origin/main, origin/master, or FETCH_HEAD).
func ResolveRemoteHead(home, profile string, policy Policy) (string, error) {
	source, err := readSource(home, profile)
	if err != nil {
		return "", err
	}
	if source.Kind != KindGit {
		return "", nil
	}
	manager := newGitManager(home).withPolicy(policy)
	if err := manager.fetch(source.Git); err != nil {
		return "", err
	}
	dir := manager.repoDir(source.Git)
	for _, ref := range []string{"refs/remotes/origin/HEAD", "refs/remotes/origin/main", "refs/remotes/origin/master", "FETCH_HEAD", "HEAD"} {
		if resolved, err := gitops.Resolve(dir, "revision", ref); err == nil && contextpkg.ValidCommit(resolved.Commit) {
			return resolved.Commit, nil
		}
	}
	return "", fmt.Errorf("%s: could not resolve remote HEAD for %s", DiagSourceInvalid, source.Git)
}
