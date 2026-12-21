// Package envprofile managed homes (environments §8.1, §7.4, §10.1): one manager-owned home
// per profile × environment below the environments root, provisioned on
// the first env resolve --repair naming it, verified lock-free on every
// resolve, and repaired under the manager-home mutation lock. Managed
// surfaces link into the immutable profile store with copies where a
// surface requires bytes (the always-copied claude_code root-context file,
// §8.1); every surface is recorded in the environment marker with its
// content hash, its form, and every copy's reason. Credential passthrough
// entries and provisioning seeds are recorded but never hashed; the tool
// owns them after provisioning.
package envprofile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/contextmaterialize"
	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/contextstore"
	"github.com/relux-works/curator-rs/internal/envauthority"
	"github.com/relux-works/curator-rs/internal/envfragment"
	"github.com/relux-works/curator-rs/internal/envmarker"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/mcpnative"
	"github.com/relux-works/curator-rs/internal/opaquescan"
	"github.com/relux-works/curator-rs/internal/pathboundary"
	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/startupverification"
	"github.com/relux-works/curator-rs/internal/stateread"
	"github.com/relux-works/curator-rs/internal/transaction"
	"github.com/relux-works/curator-rs/internal/whitelist"
)

// Diagnostics for managed homes and resolution (environments §7.7, §8.5,
// §9.7, §10.4).
const (
	DiagHomeStale                = "environment_home_stale"
	DiagRepairNeedsLockMigration = "environment_repair_needs_lock_migration"
	DiagRepairFailed             = "environment_repair_failed"
	DiagForeignManager           = "environment_foreign_manager_detected"
	DiagForeignSuspect           = "environment_foreign_manager_suspected"
	DiagProfileUnknown           = "profile_unknown"
	DiagReservedCommand          = "environment_reserved_command_name"
)

// EnvRootName is the manager-owned environments root below the manager
// home (environments §8.1).
const EnvRootName = "environments"

// Managed-home file mode table (see docs/environment-config.md):
//
//	native copy seeds: source Perm(), including transformed Codex config;
//	manager-authored home files and single-file link fallbacks: 0600;
//	tree link fallbacks: source Perm() & 0700 (retain owner executable bit);
//	transaction-published markers: 0600 (transaction's private writer);
//	takeover backups: original mode (tool-owned content, not authored state).
//
// Store documents live outside the managed home and remain 0644. Symlinks
// retain native target ownership/modes; credential bytes are never copied.
const (
	managedAuthoredFileMode  os.FileMode = 0o600
	managedFallbackFileMask  os.FileMode = 0o700
	managedStoreDocumentMode os.FileMode = 0o644
)

// EnvRoot returns the manager-owned environments root.
func EnvRoot(home string) string { return filepath.Join(home, EnvRootName) }

// ManagedParent returns the fragment env-value directory for a profile ×
// environment: the tool's home, except for opencode where the variable
// names the managed XDG parent and the tool reads the opencode child
// (environments §7.1).
func ManagedParent(home, profile, envID string) string {
	return filepath.Join(EnvRoot(home), profile, envID)
}

// ManagedHomeDir returns the tool's home directory.
func ManagedHomeDir(home, profile, envID string) string {
	if envID == envregistry.OpenCode {
		return filepath.Join(ManagedParent(home, profile, envID), "opencode")
	}
	return ManagedParent(home, profile, envID)
}

// ResolveRequest is one env resolve or repair operation.
type ResolveRequest struct {
	credentialGOOS string
	// readOnly consumes observations and never starts an implicit vendor probe.
	readOnly bool
	// Capture remains a strict evidence-producing operation at every level.
	strictStartupInput bool
	Home               string
	Profile            string
	EnvID              string
	LaunchDir          string
	Machine            envregistry.MachineConfig
	Repair             bool
	// PreserveLock refuses repair that changes the effective profile pin.
	PreserveLock bool
	// DryRun reports store rebuilds that a repair would perform without
	// publishing them. It is meaningful only together with Repair.
	DryRun bool
	Format string
	// Policy carries the machine gates (environments §12.1): the
	// precedence primitives that drive emission order and the composition
	// policy. The zero value resolves with the pair default.
	Policy Policy
	// Detect supplies an existing tool-release observation, or "unknown".
	// Without one, reads/previews report unknown; explicit mutations may probe.
	Detect func(adapter envregistry.Adapter) string
	// NativeHomeOf resolves native homes; nil means the process homes.
	// A test seam: production never sets it.
	NativeHomeOf func(id string) (string, error)
	// OperatorXDG is the operator's effective XDG config home; empty
	// means resolve it from the process environment.
	OperatorXDG string
	// codexSeedRevisionForTest exercises a retained, non-shipped seed
	// revision through Resolve without mutating the registry singleton.
	codexSeedRevisionForTest string
	// transactionOptions is a fault-injection seam for recovery tests. CLI
	// requests leave it nil and use the production transaction engine.
	transactionOptions []transaction.Option
	// borrowedOperation keeps paired global publication under its outer lock.
	borrowedOperation *operation
	// passthroughLstat and passthroughReadlink inject entry inspection errors
	// in tests. Production requests leave them nil and use the shared reader.
	passthroughLstat     func(string) (os.FileInfo, error)
	passthroughReadlink  func(string) (string, error)
	museTargetStat       func(string) (os.FileInfo, error)
	readStateFile        func(string) (stateread.File, error)
	readRegularFile      func(string) (stateread.File, error)
	boundaryOwnerLookup  pathboundary.OwnerLookup
	storeRepairAttempted bool
	nativeHomeFallback   bool
	// credentialRelease scopes policy derivation to caller-supplied evidence.
	// Nil permits vendor observation; content verification supplies unknown.
	credentialRelease *string
	credentialPolicy  *credentialPolicyResolution
	preserveLockHash  string
	// beforeRepairLock is a race-injection seam; production leaves it nil.
	beforeRepairLock func()
	// afterStoreInspection injects object disappearance between structure and
	// pin revalidation. Production leaves this race seam nil.
	afterStoreInspection func()
}

func (req *ResolveRequest) targetGOOS() string {
	if req.credentialGOOS != "" {
		return req.credentialGOOS
	}
	return runtime.GOOS
}

// ResolveResult is the outcome: exactly one of Document and StaleErr is
// set; a first provisioning additionally carries the first-resolve notice.
type ResolveResult struct {
	Document     []byte
	Notice       string
	Warnings     []string
	Provisioned  bool
	StaleReasons []string
}

// versionToken finds the first dotted-decimal token in tool output.
var versionToken = regexp.MustCompile(`\d+(?:\.\d+)+`)

// detectRelease probes the adapter's tool read-only for its release
// (environments §7.9). Any failure reports "unknown", never a match.
func detectRelease(probe []string) string {
	if len(probe) == 0 {
		return "unknown"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, probe[0], probe[1:]...).Output() // #nosec G204 -- probe argv is registry data
	if err != nil {
		return "unknown"
	}
	if token := versionToken.FindString(string(out)); token != "" {
		return token
	}
	return "unknown"
}

// nativeHome resolves the adapter's native home through the seam.
func (req *ResolveRequest) nativeHome(id string) (string, error) {
	if req.NativeHomeOf != nil {
		return req.NativeHomeOf(id)
	}
	adapter, ok := adapterByID(id)
	if id == envregistry.Muse {
		adapter, ok = museNativeAdapter(), true
	}
	if !ok {
		if regAdapter, err := envregistry.ByID(id); err == nil && regAdapter.NativeDefaultDir != "" {
			envVar := regAdapter.EnvVar
			if regAdapter.NativeHomeIgnoresEnv {
				envVar = ""
			}
			adapter, ok = Adapter{ID: regAdapter.ID, EnvVar: envVar, DefaultDir: regAdapter.NativeDefaultDir}, true
		}
	}
	if !ok {
		return "", fmt.Errorf("%s: unregistered environment %q", envregistry.DiagUnknown, id)
	}
	value := ""
	if adapter.EnvVar != "" {
		value = os.Getenv(adapter.EnvVar)
	}
	if id == envregistry.Muse && req.OperatorXDG != "" {
		value = req.OperatorXDG
	}
	native, fallback, err := nativeHomeSelection(adapter, req.Home, value)
	req.nativeHomeFallback = req.nativeHomeFallback || fallback
	return native, err
}

// detected resolves the tool release through the seam.
func (req *ResolveRequest) detected(adapter envregistry.Adapter) string {
	if req.Detect != nil {
		return req.Detect(adapter)
	}
	if req.readOnly {
		return "unknown"
	}
	return detectRelease(adapter.Probe)
}

func applyCodexSeedRevisionTestOverride(adapter envregistry.Adapter, revision string) (envregistry.Adapter, error) {
	if revision == "" {
		return adapter, nil
	}
	if adapter.ID != envregistry.CodexCLI || (revision != envregistry.CodexSeedRevisionA && revision != envregistry.CodexSeedRevisionB) {
		return envregistry.Adapter{}, fmt.Errorf("invalid Codex seed revision test override %q for %s", revision, adapter.ID)
	}
	adapter.CodexSeedRevision = revision
	return adapter, nil
}

// operatorXDG resolves the operator's effective XDG config home.
func (req *ResolveRequest) operatorXDG() string {
	if req.OperatorXDG != "" {
		return req.OperatorXDG
	}
	if value := os.Getenv("XDG_CONFIG_HOME"); value != "" {
		return value
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config")
}

func (req *ResolveRequest) externalOperatorXDG() (string, error) {
	xdg := req.operatorXDG()
	if xdg == "" {
		return "", nil
	}
	managed, err := nativePathInsideManaged(xdg, req.Home)
	if err != nil {
		return "", nativeHomeRefusal(xdg, err)
	}
	if managed {
		return "", nativeHomeRefusal(xdg, fmt.Errorf("XDG seed origin is inside managed environments"))
	}
	return xdg, nil
}

// externalXDGTarget validates each seed route as well as its parent selector.
// A symlink below an outside XDG directory can still enter managed ownership.
func (req *ResolveRequest) externalXDGTarget(xdg, name string) (string, error) {
	target := filepath.Join(xdg, name)
	managed, err := nativePathIsManaged(target, req.Home)
	if err != nil {
		return "", nativeHomeRefusal(target, err)
	}
	if managed {
		return "", nativeHomeRefusal(target, fmt.Errorf("XDG seed target is inside managed environments"))
	}
	return target, nil
}

// mcpsOf loads the lock's MCP members from the store as resolved servers.
func mcpsOf(home string, manager *gitManager, lock *contextlock.Lock) ([]contextmaterialize.MCPServer, error) {
	var servers []contextmaterialize.MCPServer
	for _, member := range lock.Members {
		if member.Kind != contextlock.KindMCP {
			continue
		}
		entry := manager.entryPath(home, resolvedOf(member))
		manifest, err := contextpkg.LoadMCP(packageRoot(entry, member.Directory))
		if err != nil {
			return nil, fmt.Errorf("%s: member %s %v", DiagRepairFailed, member.Name, err)
		}
		servers = append(servers, contextmaterialize.MCPServer{
			Name:         member.Name,
			Transport:    manifest.Server.Transport,
			Command:      manifest.Server.Command,
			Args:         manifest.Server.Args,
			URL:          manifest.Server.URL,
			EnvNames:     manifest.Server.EnvNames,
			Environments: manifest.Server.Environments,
		})
	}
	return servers, nil
}

// skillOf plans one lock skill member: a raw source, projected store target,
// projected content hash and the validated core context selection inputs.
type skillOf struct {
	name           string
	root           string
	hash           string
	source         string
	includeScripts bool
	excludeRoots   []string
	version        hashing.Version
	files          []string
	selection      *whitelist.FileSelection
}

// skillsOf plans the lock's skill members as core context projections without
// writing any store or installed state. A skill whose materialized name would collide with
// the umbrella discovery namespace is refused with
// environment_reserved_command_name (environments §9.4): profile-
// materialized files must not be able to poison the PATH the §11 dispatch
// trusts.
func skillsOf(home string, manager *gitManager, lock *contextlock.Lock) ([]skillOf, error) {
	if lock.SchemaVersion == contextlock.SchemaVersion5 {
		return nil, RefuseSkillPlanAdoption()
	}
	var skills []skillOf
	integrityIndex := 0
	for _, member := range lock.Members {
		if member.Kind != contextlock.KindSkill {
			continue
		}
		entry := manager.entryPath(home, resolvedOf(member))
		root := packageRoot(entry, member.Directory)
		if strings.HasPrefix(member.Name, "curator-") {
			skillName, spec, specErr := manifest.ReadSkillPackage(root)
			if specErr != nil || skillName != member.Name || len(spec.Commands) > 0 {
				return nil, fmt.Errorf("%s: skill %q collides with the curator-* name reservation", DiagReservedCommand, member.Name)
			}
		}
		// Spec §8 interim rule for v1 readers: refuse before
		// recomputing a lock-declared v1 member identity over NUL bytes.
		if err := opaquescan.RefuseNULV1(root, lock.ContentHashVersion()); err != nil {
			return nil, fmt.Errorf("%s: member %s %v", DiagRepairFailed, member.Name, err)
		}
		var skill skillOf
		var err error
		if lock.SchemaVersion == contextlock.SkillIntegritySchemaVersion {
			if integrityIndex >= len(lock.SkillIntegrity) {
				return nil, fmt.Errorf("skill_integrity_evidence_missing: skill evidence is incomplete")
			}
			evidence := lock.SkillIntegrity[integrityIndex]
			integrityIndex++
			if evidence.Manifest.FileSelection != nil {
				projection, projectionErr := projectSkillWithFiles(home, root, lock.ContentHashVersion(), evidence.Manifest.FileSelection)
				if projectionErr != nil {
					return nil, fmt.Errorf("%s: member %s %v", DiagRepairFailed, member.Name, projectionErr)
				}
				if !slices.Equal(projection.files, evidence.Manifest.ContextFiles) {
					return nil, fmt.Errorf("skill_integrity_mismatch: selected context file set changed")
				}
				skill = projection.skill
			} else {
				skill, err = projectSkill(home, root, lock.ContentHashVersion())
			}
		} else {
			skill, err = projectSkill(home, root, lock.ContentHashVersion())
		}
		if err != nil {
			return nil, fmt.Errorf("%s: member %s %v", DiagRepairFailed, member.Name, err)
		}
		skill.name = member.Name
		skills = append(skills, skill)
	}
	sort.Slice(skills, func(i, j int) bool { return skills[i].name < skills[j].name })
	return skills, nil
}

// storeDocPath names the deterministic store document for manager-authored
// bytes: the same inputs always name the same path, so lock-free
// verification recomputes the expected link target without writing.
func storeDocPath(home, profile, envID, rel string) string {
	return filepath.Join(ProfilesDir(home), profile, "rendered", envID, filepath.FromSlash(rel))
}

// homePlan is the fully assembled managed home: marker-owned surfaces
// plus the explicitly selected Claude settings permission invariant.
type homePlan struct {
	claudeSettings   map[string][]byte
	skillProjections []skillOf
	credentialPolicy *effectiveCredentialPolicy
	adapter          envregistry.Adapter
	hashVersion      hashing.Version
	parent           string
	homeDir          string
	storeRoot        string
	form             string
	isolation        string
	copies           map[string][]byte
	links            map[string]string
	docs             map[string][]byte
	marker           *envmarker.Marker
	fileHashes       map[string][]byte
	warnings         []string
}

// assembleHome builds the desired managed home purely from the lock, the
// store entries it names, and machine configuration: no read of the home
// itself beyond the fallback and merge inputs the caller supplies.
func assembleHome(req *ResolveRequest, source Source, lock *contextlock.Lock, hash string, precedence contextmaterialize.Precedence, order []contextlock.Member, adapter envregistry.Adapter, prior *envmarker.Marker) (*homePlan, error) {
	return assembleHomeObserved(req, source, lock, hash, precedence, order, adapter, prior, req.credentialPolicyRelease(adapter))
}

// assembleHomeObserved derives the home from supplied release evidence without a probe.
func assembleHomeObserved(req *ResolveRequest, source Source, lock *contextlock.Lock, hash string, precedence contextmaterialize.Precedence, order []contextlock.Member, adapter envregistry.Adapter, prior *envmarker.Marker, release string) (*homePlan, error) {
	if prior == nil && adapter.CodexSeedRevision == envregistry.CodexSeedRevisionC && lock.ContentHashVersion() != hashing.VersionV2 {
		return nil, fmt.Errorf("%s: Codex seed C requires hash_version 2", envregistry.DiagSeedUnreadable)
	}
	previous := req.credentialRelease
	req.credentialRelease = &release
	defer func() { req.credentialRelease = previous }()
	if err := validateProfilePathSources(req.Profile, source, req.Policy); err != nil {
		return nil, err
	}
	manager := newReadOnlyGitManager(req.Home)
	packages, err := loadMaterial(req.Home, manager, lock)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", DiagRepairFailed, err)
	}
	servers, err := mcpsOf(req.Home, manager, lock)
	if err != nil {
		return nil, err
	}
	skills, err := skillsOf(req.Home, manager, lock)
	if err != nil {
		return nil, err
	}
	form, err := req.Machine.EffectiveForm(adapter)
	if err != nil {
		return nil, err
	}
	credentialPolicy, err := req.resolveCredentialPolicy(adapter)
	if err != nil {
		return nil, err
	}
	isolation := credentialPolicy.isolation
	plan := &homePlan{
		skillProjections: skills,
		credentialPolicy: credentialPolicy,
		adapter:          adapter,
		hashVersion:      lock.ContentHashVersion(),
		parent:           ManagedParent(req.Home, req.Profile, adapter.ID),
		homeDir:          ManagedHomeDir(req.Home, req.Profile, adapter.ID),
		storeRoot:        ProfilesDir(req.Home),
		form:             form,
		isolation:        isolation,
		copies:           map[string][]byte{},
		links:            map[string]string{},
		docs:             map[string][]byte{},
		fileHashes:       map[string][]byte{},
	}
	if err := plan.prepareClaudeSettings(req); err != nil {
		return nil, err
	}
	if adapter.ID == envregistry.Muse && credentialPolicy.selection == envregistry.CredentialStoreNative {
		plan.warnings = append(plan.warnings, "managed Muse maps configured native (including unset) to effective file storage; the stored selector is unchanged; refresh remains unqualified")
	}
	if adapter.ForcedCredentialStore != "" && adapter.CredentialPolicyNote != "" && credentialPolicy.selection == envregistry.CredentialStoreNative && credentialPolicy.effectiveStore == adapter.ForcedCredentialStore {
		plan.warnings = append(plan.warnings, adapter.CredentialPolicyNote)
	}
	if form == envregistry.FormReferenced && adapter.ID == envregistry.OpenCode {
		if blocked, err := referencedBlocked(plan.homeDir, prior); err != nil {
			return nil, err
		} else if blocked {
			plan.warnings = append(plan.warnings, contextmaterialize.DiagFormUnavailable+": opencode.json exists and no marker records it; monolithic emitted")
			form = envregistry.FormMonolithic
			plan.form = form
		}
	}
	surfaces := map[string]envmarker.Surface{}
	if err := plan.rootContext(req, lock, hash, precedence, packages, surfaces); err != nil {
		return nil, err
	}
	if err := plan.systemPrompt(req, lock, precedence, packages, surfaces); err != nil {
		return nil, err
	}
	plan.skills(req, skills, surfaces)
	if err := plan.mcp(req, servers, surfaces); err != nil {
		return nil, err
	}
	markerVersion := envmarker.VersionV1
	hashVersion := 0
	if lock.ContentHashVersion() == hashing.VersionV2 {
		markerVersion = envmarker.VersionV3
		hashVersion = int(hashing.VersionV2)
	}
	marker := &envmarker.Marker{
		Version:     markerVersion,
		HashVersion: hashVersion,
		Profile: envmarker.Profile{
			Name: req.Profile, Root: lock.Root, Kind: markerKind(source),
			LockSHA256: strings.TrimPrefix(hash, "sha256:"),
			Source:     markerSource(source), Requirement: markerRequirement(source),
			Directory: source.Directory, SourcePath: markerSourcePath(source),
			ImportedFromNative: source.ImportedFromNative,
		},
		Precedence: envmarker.Precedence{Winner: precedence.Winner, Placement: precedence.Placement},
		Mode:       envmarker.ModeManagedHome,
		Surfaces:   surfaces,
	}
	for _, member := range order {
		entry := envmarker.Member{Name: member.Name, Version: member.Version, Weight: member.Weight, Overlay: member.Overlay}
		if member.Commit != "" {
			entry.Commit = member.Commit
		} else {
			entry.StateSHA256 = member.StateHash
		}
		marker.Members = append(marker.Members, entry)
	}
	plan.marker = marker
	return plan, nil
}

func (p *homePlan) surfaceHash(files map[string][]byte) string {
	digest, _ := contextmaterialize.SurfaceHashWithVersion(files, p.hashVersion)
	return digest
}

// referencedBlocked reports whether an unmanaged opencode.json blocks the
// referenced form: the file exists and the preceding marker does not
// record it, so the adapter warns environment_form_unavailable and
// materializes monolithic instead of editing the unmanaged file (§5.3).
func referencedBlocked(homeDir string, prior *envmarker.Marker) (bool, error) {
	recorded := false
	if prior != nil {
		for _, surface := range prior.Surfaces {
			for _, path := range surface.Paths {
				if path == contextmaterialize.OpenCodeConfigName || path == "opencode.json" {
					recorded = true
				}
			}
		}
	}
	if recorded {
		return false, nil
	}
	path := filepath.Join(homeDir, "opencode.json")
	metadata, err := stateread.Lstat(path)
	if err != nil {
		return false, err
	}
	if metadata.Kind == stateread.KindAbsent {
		return false, nil
	}
	if metadata.Kind != stateread.KindPresent {
		return false, stateread.UnusableError(path, fmt.Errorf("path metadata is unreadable"))
	}
	return true, nil
}

// rootContext assembles the root-context surface: monolithic bytes or the
// referenced file set, linked into the store with copies where the surface
// requires bytes. The claude_code root file is always a copied regular
// file (§8.1); referenced module files link into the immutable store
// entries so link-target identity verifies them lock-free (§10.1).
func (p *homePlan) rootContext(req *ResolveRequest, lock *contextlock.Lock, hash string, precedence contextmaterialize.Precedence, packages map[string]contextmaterialize.Package, surfaces map[string]envmarker.Surface) error {
	if p.adapter.RootTarget == "" {
		return nil
	}
	target := p.adapter.RootTarget
	if p.form == envregistry.FormReferenced {
		files, written, err := contextmaterialize.Referenced(lock, hash, precedence, p.adapter.ID, packages)
		if err != nil {
			return err
		}
		if !written {
			return nil
		}
		paths := make([]string, 0, len(files))
		for path := range files {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		copies := []envmarker.Copy{}
		for _, path := range paths {
			document := files[path]
			p.fileHashes[path] = document
			if path == target && p.adapter.ID == envregistry.ClaudeCode {
				p.copies[path] = document
				copies = append(copies, envmarker.Copy{Path: path, Reason: envmarker.ReasonClaudeCodeRootContext})
				continue
			}
			if path == target || path == contextmaterialize.OpenCodeConfigName {
				storeDoc := storeDocPath(req.Home, req.Profile, p.adapter.ID, path)
				p.docs[storeDoc] = document
				p.links[path] = storeDoc
				continue
			}
			member, module := splitModulePath(path)
			link, err := storeModuleLink(req, lock, member, module)
			if err != nil {
				return err
			}
			p.links[path] = link
		}
		ordered := append([]string{}, paths...)
		surfaces[envmarker.SurfaceRootContext] = envmarker.Surface{
			Paths:         ordered,
			Form:          p.form,
			ContentSHA256: p.surfaceHash(p.fileHashesFor(paths)),
			Copies:        &copies,
		}
		return nil
	}
	document, written, err := contextmaterialize.Monolithic(lock, hash, precedence, p.adapter.ID, packages)
	if err != nil {
		return err
	}
	if !written {
		return nil
	}
	p.fileHashes[target] = document
	copies := []envmarker.Copy{}
	if p.adapter.ID == envregistry.ClaudeCode {
		p.copies[target] = document
		copies = append(copies, envmarker.Copy{Path: target, Reason: envmarker.ReasonClaudeCodeRootContext})
	} else {
		storeDoc := storeDocPath(req.Home, req.Profile, p.adapter.ID, target)
		p.docs[storeDoc] = document
		p.links[target] = storeDoc
	}
	// The size advisory warns but changes nothing about the bytes (§5).
	if int64(len(document)) > p.adapter.SizeAdvisoryBytes {
		p.warnings = append(p.warnings, fmt.Sprintf("%s: root context %d bytes exceeds the %s advisory of %d", envregistry.DiagSizeExceeded, len(document), p.adapter.ID, p.adapter.SizeAdvisoryBytes))
	}
	surfaces[envmarker.SurfaceRootContext] = envmarker.Surface{
		Paths:         []string{target},
		Form:          p.form,
		ContentSHA256: p.surfaceHash(map[string][]byte{target: document}),
		Copies:        &copies,
	}
	return nil
}

// fileHashesFor projects the plan's known bytes onto paths.
func (p *homePlan) fileHashesFor(paths []string) map[string][]byte {
	out := map[string][]byte{}
	for _, path := range paths {
		out[path] = p.fileHashes[path]
	}
	return out
}

// splitModulePath cuts a module file path into its package and module
// segments.
func splitModulePath(path string) (string, string) {
	rest, _ := strings.CutPrefix(path, contextmaterialize.ModulesDir+"/")
	name, module, _ := strings.Cut(rest, "/")
	return name, module
}

// storeModuleLink resolves the immutable store file a referenced module
// links into.
func storeModuleLink(req *ResolveRequest, lock *contextlock.Lock, member, module string) (string, error) {
	manager := newReadOnlyGitManager(req.Home)
	found, ok := lock.Find(contextlock.KindContext, member)
	if !ok {
		return "", fmt.Errorf("%s: lock carries no context member %s", DiagRepairFailed, member)
	}
	entry := manager.entryPath(req.Home, resolvedOf(found))
	return filepath.Join(packageRoot(entry, found.Directory), contextpkg.ContextDir, filepath.FromSlash(module)), nil
}

// publishDocs publishes the plan's manager-authored store documents. It
// runs only under the mutation lock: assembly itself is pure so that
// lock-free verification recomputes expected link targets without
// writing (environments §10.1, §12).
func (p *homePlan) publishDocs(op *operation) error {
	paths := make([]string, 0, len(p.docs))
	for path := range p.docs {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if err := writeStoreDoc(p.storeRoot, path, p.docs[path]); err != nil {
			return err
		}
		if err := op.recordPostimages(path); err != nil {
			return err
		}
	}
	return nil
}

// codexCredentialStore resolves the operator's native codex credential
// store: the top-level cli_auth_credentials_store selector when the
// native config.toml carries one, else the platform default file — an
// absent file and an absent key both mean file (§7.4). The file is
// parsed as TOML, so every valid spelling of the key — double-quoted,
// single-quoted, multi-line — resolves identically, while the same key
// nested inside a table is not the top-level selector and stays absent.
// Under keyring the credential is ambient and no entry is linked; under
// file or auto the managed auth.json is a file-link. An unreadable file
// or invalid TOML refuses with a diagnostic naming the file, never
// absence, and a parsed value outside the verified file/keyring/auto
// set — any other string or any non-string TOML value — fails closed
// with environment_credential_unsupported. Sharing is defined by the
// native effective storage only: a diverged managed config.toml changes
// nothing and is never realigned.
func (req *ResolveRequest) codexCredentialStore(native string) (string, error) {
	readRegularFile := req.readRegularFile
	if readRegularFile == nil {
		readRegularFile = stateread.ReadRegularFile
	}
	return codexCredentialStoreWith(native, readRegularFile)
}

func codexCredentialStoreWith(native string, readRegularFile func(string) (stateread.File, error)) (string, error) {
	path := filepath.Join(native, "config.toml")
	state, err := readRegularFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: codex native config.toml: %w", envregistry.DiagSeedUnreadable, err)
	}
	if state.Kind == stateread.KindAbsent {
		return "file", nil
	}
	if state.Kind != stateread.KindPresent {
		return "", stateread.UnusableError(path, fmt.Errorf("unknown file state %q", state.Kind))
	}
	payload := state.Bytes
	var doc map[string]any
	if err := toml.Unmarshal(payload, &doc); err != nil {
		return "", fmt.Errorf("%s: %w", envregistry.DiagSeedUnreadable, stateread.UnusableError(path, fmt.Errorf("codex native config.toml is not valid TOML: %w", err)))
	}
	raw, ok := doc["cli_auth_credentials_store"]
	if !ok {
		return "file", nil
	}
	store, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s: codex native cli_auth_credentials_store must be one of \"file\", \"keyring\", or \"auto\", got TOML type %T", envregistry.DiagCredentialUnsupported, raw)
	}
	switch store {
	case "file", "keyring", "auto":
		return store, nil
	default:
		return "", fmt.Errorf("%s: codex native cli_auth_credentials_store %q is outside the verified file, keyring, and auto set", envregistry.DiagCredentialUnsupported, store)
	}
}

// seedBundle is the one-time provisioning class (§7.4): non-credential
// files copied from the native home exactly once, at provisioning, never
// refreshed, never hashed.
type seedFile struct {
	payload []byte
	mode    os.FileMode
}

type seedBundle struct {
	files map[string]seedFile
	// xdg maps parent-relative names to operator absolute targets.
	xdg map[string]string
	// claudeInit marks the written (not copied) Claude state/settings seeds.
	claudeInit     bool
	claudePrepared *claudeSeedPlan
	// codexSeedRecord is captured only when a codex_cli home is first
	// provisioned. Repair preserves the marker's existing record and seed.
	codexSeedRecord *envmarker.CodexSeedRecord
	warnings        []string
}

func parseCodexSeedConfig(payload []byte) (map[string]any, []string, bool, error) {
	var document map[string]any
	if err := toml.Unmarshal(payload, &document); err != nil {
		return nil, nil, false, fmt.Errorf("config.toml is not valid TOML: %w", err)
	}
	serversValue, exists := document["mcp_servers"]
	if !exists {
		return document, []string{}, false, nil
	}
	servers, ok := serversValue.(map[string]any)
	if !ok {
		return nil, nil, false, fmt.Errorf("config.toml mcp_servers is not a TOML table")
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		if name == "" {
			return nil, nil, false, fmt.Errorf("config.toml mcp_servers contains an empty server name")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return document, names, true, nil
}

// stripCodexSeedMCPServers applies the rc.13 §7.4 revision-B rule: remove
// the whole top-level mcp_servers table (including every subtable), retain
// every other TOML member, and return only the sorted server names.
func stripCodexSeedMCPServers(payload []byte) ([]byte, []string, error) {
	document, names, exists, err := parseCodexSeedConfig(payload)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return payload, names, nil
	}
	delete(document, "mcp_servers")
	var stripped bytes.Buffer
	if err := toml.NewEncoder(&stripped).Encode(document); err != nil {
		return nil, nil, fmt.Errorf("strip config.toml mcp_servers: %w", err)
	}
	return stripped.Bytes(), names, nil
}

// stripCodexSeedTrust applies revision C only at first provisioning. Filtering
// uses decoded TOML, never filesystem observations of project labels.
func stripCodexSeedTrust(payload []byte) ([]byte, []string, error) {
	document, names, hasMCP, err := parseCodexSeedConfig(payload)
	if err != nil {
		return nil, nil, err
	}
	_, hasProjects := document["projects"]
	if !hasMCP && !hasProjects {
		return payload, names, nil
	}
	delete(document, "mcp_servers")
	delete(document, "projects")
	var output bytes.Buffer
	if err := toml.NewEncoder(&output).Encode(document); err != nil {
		return nil, nil, err
	}
	return output.Bytes(), names, nil
}

// gatherSeeds reads every seed upfront so that an unreadable seed stops
// provisioning before the first write. A seed absent in the native home
// is simply not seeded; absence and unreadability stay different facts
// (§8.4.1). Copy seeds are gathered at provisioning only: repair never
// refreshes them, so an unreadable native copy must not fail a repair
// that would never read it.
func (req *ResolveRequest) gatherSeeds(adapter envregistry.Adapter, provision bool) (*seedBundle, error) {
	bundle := &seedBundle{files: map[string]seedFile{}, xdg: map[string]string{}}
	native, err := req.nativeHome(adapter.ID)
	if err != nil {
		return nil, err
	}
	if provision {
		if adapter.ID == envregistry.CodexCLI {
			if adapter.CodexSeedRevision != envregistry.CodexSeedRevisionA && adapter.CodexSeedRevision != envregistry.CodexSeedRevisionB && adapter.CodexSeedRevision != envregistry.CodexSeedRevisionC {
				return nil, fmt.Errorf("%s: unsupported codex_cli seed revision %q", envregistry.DiagSeedUnreadable, adapter.CodexSeedRevision)
			}
			bundle.codexSeedRecord = &envmarker.CodexSeedRecord{
				Revision:         adapter.CodexSeedRevision,
				NativeMCPServers: []string{},
			}
		}
		for _, seed := range adapter.Seeds {
			if adapter.SeedWritten[seed] {
				bundle.claudeInit = true
				continue
			}
			seedRoot := native
			if adapter.ID == envregistry.Muse {
				seedRoot, err = req.museSeedRoot()
				if err != nil {
					return nil, err
				}
			}
			path := filepath.Join(seedRoot, filepath.FromSlash(seed))
			readRegularFile := req.readRegularFile
			if readRegularFile == nil {
				readRegularFile = stateread.ReadRegularFile
			}
			file, err := readRegularFile(path) // #nosec G304 -- seed names are registry data
			if err != nil {
				return nil, fmt.Errorf("%s: seed %s: %v", envregistry.DiagSeedUnreadable, seed, err)
			}
			switch file.Kind {
			case stateread.KindAbsent:
				continue
			case stateread.KindPresent:
			default:
				return nil, fmt.Errorf("%s: seed %s has unusable read state %q", envregistry.DiagSeedUnreadable, seed, file.Kind)
			}
			// Read metadata only for a proven-present regular seed. Never turn a
			// failed or changed metadata read into an absent/default-mode seed.
			metadata, err := stateread.Lstat(path)
			if err != nil || metadata.Kind != stateread.KindPresent || metadata.Info == nil || !metadata.Info.Mode().IsRegular() {
				return nil, fmt.Errorf("%s: seed %s metadata is not a readable regular file: %v", envregistry.DiagSeedUnreadable, seed, err)
			}
			payload := file.Bytes
			if adapter.ID == envregistry.CodexCLI && seed == "config.toml" {
				var names []string
				switch adapter.CodexSeedRevision {
				case envregistry.CodexSeedRevisionA:
					_, names, _, err = parseCodexSeedConfig(payload)
				case envregistry.CodexSeedRevisionB:
					payload, names, err = stripCodexSeedMCPServers(payload)
				case envregistry.CodexSeedRevisionC:
					payload, names, err = stripCodexSeedTrust(payload)
				}
				if err != nil {
					return nil, fmt.Errorf("%s: seed %s: %v", envregistry.DiagSeedUnreadable, seed, err)
				}
				bundle.codexSeedRecord.NativeMCPServers = names
				if len(names) > 0 {
					switch adapter.CodexSeedRevision {
					case envregistry.CodexSeedRevisionA:
						bundle.warnings = append(bundle.warnings, fmt.Sprintf("%s: native Codex MCP servers %s were inherited into this managed home outside the profile lock and MCP allowlist; the next seed revision stops inheriting them. Declare each server in the profile's MCP set, or accept the loss.", envregistry.DiagMCPNativeServersUngoverned, strings.Join(names, ", ")))
					case envregistry.CodexSeedRevisionB, envregistry.CodexSeedRevisionC:
						bundle.warnings = append(bundle.warnings, fmt.Sprintf("%s: native Codex MCP servers %s were stripped from config.toml and are not inherited", envregistry.DiagMCPNativeServersNotInherited, strings.Join(names, ", ")))
					}
				}
			}
			bundle.files[seed] = seedFile{payload: payload, mode: metadata.Info.Mode().Perm()}
		}
	} else if adapter.ID == envregistry.ClaudeCode {
		bundle.claudeInit = true
	}
	if adapter.ID == envregistry.OpenCode {
		xdg, err := req.externalOperatorXDG()
		if err != nil {
			return nil, err
		}
		if xdg == "" {
			return bundle, nil
		}
		for _, name := range req.Machine.XDGSeedAllowlist {
			if name == "opencode" {
				continue
			}
			target, err := req.externalXDGTarget(xdg, name)
			if err != nil {
				return nil, err
			}
			metadata, err := stateread.Stat(target)
			if err != nil {
				return nil, fmt.Errorf("%s: xdg seed %s: %v", envregistry.DiagSeedUnreadable, name, err)
			}
			if metadata.Kind == stateread.KindAbsent {
				continue
			}
			bundle.xdg[name] = target
		}
	}
	return bundle, nil
}

// writeStoreDoc publishes manager-authored bytes as a store document.
func writeStoreDoc(root, path string, document []byte) error {
	rel, err := managedRelative(root, path)
	if err != nil {
		return err
	}
	return atomicManagedFile(root, rel, document, managedStoreDocumentMode)
}

// claudeSeedPlan holds validated output; nil payload preserves the existing
// configuration bytes, inode and mtime.
type claudeSeedPlan struct {
	seeded  []string
	payload []byte
	input   []byte
	present bool
}

// Refresh a validated seed before repair publication. The tool does not share
// our lock: raw input bytes and absence bind reuse, not the manager lock alone.
// This is not atomic compare-and-swap against uncoordinated external writers.
func refreshClaudeSeed(prepared *claudeSeedPlan, root, homeRel, launchDir, form string) (*claudeSeedPlan, error) {
	fresh, err := prepareClaudeSeed(root, homeRel, launchDir, form)
	if err != nil {
		return nil, err
	}
	if sameClaudeSeedInput(prepared, fresh) {
		return prepared, nil
	}
	return fresh, nil
}

func sameClaudeSeedInput(prepared, fresh *claudeSeedPlan) bool {
	return prepared != nil && prepared.present == fresh.present && bytes.Equal(prepared.input, fresh.input)
}

// publishClaudeSeed stages only validated output, then compares the exact input
// (including absence) immediately before rename. Three total checks are allowed;
// a mismatch rebuilds from that fresh input, never from the stale payload.
// On macOS, Linux and Windows, path/handle preparation precedes the final
// read; a matching input goes directly to the native rename. The tool does not hold our lock: scheduling
// between the read and rename still prevents atomic filesystem compare-and-swap.
func publishClaudeSeed(prepared *claudeSeedPlan, root, homeRel, launchDir, form string) (*claudeSeedPlan, error) {
	for attempt := 0; attempt < 3; attempt++ {
		var temp, full string
		var rename func() error
		var release func()
		if prepared.payload != nil {
			var err error
			full, err = managedPath(root, managedJoin(homeRel, ".claude.json"), true)
			if err != nil {
				return nil, err
			}
			file, err := privatedir.CreateTemp(filepath.Dir(full), ".curator-write-*.tmp")
			if err != nil {
				return nil, err
			}
			temp = file.Name()
			// Cleanup belongs to this attempt, including write/sync/close errors.
			err = file.Chmod(managedAuthoredFileMode)
			if err == nil {
				_, err = file.Write(prepared.payload)
			}
			if err == nil {
				err = file.Sync()
			}
			closeErr := file.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				_ = os.Remove(temp)
				return nil, err
			}
			// Prepare paths, native handles and error metadata before the last read.
			rename, release, err = prepareClaudeSeedRename(temp, full)
			if err != nil {
				_ = os.Remove(temp)
				return nil, err
			}
		}
		fresh, err := readClaudeSeedInput(root, homeRel)
		if err != nil {
			if temp != "" {
				release()
				_ = os.Remove(temp)
			}
			return nil, err
		}
		if !sameClaudeSeedInput(prepared, fresh) {
			if temp != "" {
				release()
				_ = os.Remove(temp)
			}
			prepared, err = prepareClaudeSeed(root, homeRel, launchDir, form)
			if err != nil {
				return nil, err
			}
			continue
		}
		if temp != "" {
			err = rename()
			release()
			_ = os.Remove(temp)
			if err != nil {
				return nil, err
			}
		}
		return prepared, nil
	}
	return nil, fmt.Errorf("%s: managed .claude.json changed during all 3 publication checks; seed not published", envregistry.DiagSeedUnreadable)
}

func readClaudeSeedInput(root, homeRel string) (*claudeSeedPlan, error) {
	path := managedJoin(homeRel, ".claude.json")
	payload, present, err := readManagedRegular(root, path)
	if err != nil {
		if strings.Contains(err.Error(), DiagWriteWouldFollowLink) {
			return nil, err
		}
		return nil, fmt.Errorf("%s: managed .claude.json: %v", envregistry.DiagSeedUnreadable, err)
	}
	if !present {
		if full, pathErr := managedPath(root, path, false); pathErr != nil {
			return nil, fmt.Errorf("%s: managed .claude.json: %v", envregistry.DiagSeedUnreadable, pathErr)
		} else if state, statErr := stateread.Lstat(full); statErr != nil {
			return nil, fmt.Errorf("%s: managed .claude.json: %v", envregistry.DiagSeedUnreadable, statErr)
		} else if state.Kind == stateread.KindPresent && !state.Info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s: managed .claude.json is not a regular file", envregistry.DiagSeedUnreadable)
		}
	}
	return &claudeSeedPlan{input: payload, present: present}, nil
}

// prepareClaudeSeed merges the .claude.json provisioning seed: the exact
// object {"hasCompletedOnboarding":true,"projects":{}} at provisioning,
// plus the launch directory's trust and referenced-includes approval.
// Tool-owned values and number lexemes survive the merge. Preparation reads
// and serializes without writes; publication uses this exact prepared value.
func prepareClaudeSeed(root, homeRel, launchDir, form string) (*claudeSeedPlan, error) {
	var seeded []string
	raw, err := readClaudeSeedInput(root, homeRel)
	if err != nil {
		return nil, err
	}
	input, present := raw.input, raw.present
	payload := input
	object := map[string]any{"hasCompletedOnboarding": true, "projects": map[string]any{}}
	if present {
		parsed, ok := decodeJSONObject(payload)
		if !ok {
			return nil, fmt.Errorf("%s: managed .claude.json is not an object", envregistry.DiagSeedUnreadable)
		}
		object = parsed
		if _, ok := object["projects"].(map[string]any); !ok {
			object["projects"] = map[string]any{}
		}
	}
	projects := object["projects"].(map[string]any)
	for name := range projects {
		seeded = append(seeded, name)
	}
	entry, _ := projects[launchDir].(map[string]any)
	if entry == nil {
		entry = map[string]any{}
	}
	trusted, _ := entry["hasTrustDialogAccepted"].(bool)
	approved, _ := entry["hasClaudeMdExternalIncludesApproved"].(bool)
	satisfied := trusted && (form != envregistry.FormReferenced || approved)
	entry["hasTrustDialogAccepted"] = true
	if form == envregistry.FormReferenced {
		entry["hasClaudeMdExternalIncludesApproved"] = true
	}
	projects[launchDir] = entry
	found := false
	for _, name := range seeded {
		if name == launchDir {
			found = true
		}
	}
	if !found {
		seeded = append(seeded, launchDir)
	}
	sort.Strings(seeded)
	if present && satisfied {
		return &claudeSeedPlan{seeded: seeded, input: input, present: present}, nil
	}
	if present {
		// Tool-owned state is ordinary JSON, not CCJ-1. UseNumber in the
		// reader keeps all number lexemes intact through this merge.
		payload, err = json.Marshal(object)
		payload = append(payload, '\n')
	} else {
		payload, err = protocoljsonMarshal(object)
	}
	if err != nil {
		return nil, err
	}
	return &claudeSeedPlan{seeded: seeded, payload: payload, input: input, present: present}, nil
}

// decodeJSONObject decodes one JSON object value without rounding numbers or
// changing their textual representation in tool-owned state. Only JSON whitespace
// may follow the object; a successful first Decode alone admits malformed tails.
func decodeJSONObject(payload []byte) (map[string]any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return object, true
}

// protocoljsonMarshal renders manager-authored JSON state as CCJ-1 plus
// one trailing LF.
func protocoljsonMarshal(object map[string]any) ([]byte, error) {
	document, err := protocoljson.MarshalCanonical(object)
	if err != nil {
		return nil, err
	}
	return append(document, '\n'), nil
}

// claudeProjects reads the managed .claude.json project entries for
// verification. It reports the external-includes approval flag per
// launch directory (§5.3): true only when the entry carries
// hasClaudeMdExternalIncludesApproved. A missing file means no entry;
// an unreadable or invalid file is reported, never treated as absence
// (§8.4).
func claudeProjects(homeDir string) (map[string]bool, error) {
	path := filepath.Join(homeDir, ".claude.json")
	state, err := stateread.ReadRegularFile(path) // #nosec G304 -- managed .claude.json below the resolved home
	if err != nil {
		return nil, fmt.Errorf("%s: managed .claude.json: %w", envregistry.DiagSeedUnreadable, err)
	}
	switch state.Kind {
	case stateread.KindAbsent:
		return map[string]bool{}, nil
	case stateread.KindUnreadable:
		return nil, fmt.Errorf("%s: managed .claude.json is unreadable", envregistry.DiagSeedUnreadable)
	case stateread.KindPresent:
	default:
		return nil, fmt.Errorf("%s: managed .claude.json has unknown read state %q", envregistry.DiagSeedUnreadable, state.Kind)
	}
	parsed, ok := decodeJSONObject(state.Bytes)
	if !ok {
		return nil, fmt.Errorf("%s: managed .claude.json is not an object", envregistry.DiagSeedUnreadable)
	}
	entries := map[string]bool{}
	if projects, ok := parsed["projects"].(map[string]any); ok {
		for name, entry := range projects {
			approved := false
			if object, ok := entry.(map[string]any); ok {
				approved, _ = object["hasClaudeMdExternalIncludesApproved"].(bool)
			}
			entries[name] = approved
		}
	}
	return entries, nil
}

// dotfileStateCell is one §9.5 table cell. The text preserves the spec's
// literal cell; the resolution fields are empty for an explicit none cell.
type dotfileStateCell struct {
	specText    string
	baseEnv     string
	defaultBase string
	leaf        string
}

type dotfileStateRow struct {
	manager string
	macOS   dotfileStateCell
	linux   dotfileStateCell
	windows dotfileStateCell
	source  string
}

func dotfilePathCell(specText, baseEnv, defaultBase, leaf string) dotfileStateCell {
	return dotfileStateCell{specText: specText, baseEnv: baseEnv, defaultBase: defaultBase, leaf: leaf}
}

func dotfileNoneCell(specText string) dotfileStateCell {
	return dotfileStateCell{specText: specText}
}

// dotfileStateTable is the closed environments §9.5 table, in spec row
// order. TestDotfileManagerTableMatchesSpecFixture pins every cell and the
// source column byte-for-byte to
// testdata/dotfile-manager-table-802caee.md, copied from
// curator-spec protocol/environments.md at 802caee548ddc8b19408746d26c7972d39b39cc2
// (fixture SHA-256 6575912115cf5b87facc0a6981e2d17bbcc1716f6ca7db3e0da5ddbf98853670).
var dotfileStateTable = [...]dotfileStateRow{
	{
		manager: "chezmoi",
		macOS: dotfilePathCell("`$XDG_DATA_HOME/chezmoi` (default `~/.local/share/chezmoi`) — verified",
			"XDG_DATA_HOME", ".local/share", "chezmoi"),
		linux: dotfilePathCell("`$XDG_DATA_HOME/chezmoi` (default `~/.local/share/chezmoi`) — verified",
			"XDG_DATA_HOME", ".local/share", "chezmoi"),
		windows: dotfilePathCell("`%XDG_DATA_HOME%\\chezmoi` (default `%USERPROFILE%\\.local\\share\\chezmoi`) — verified",
			"XDG_DATA_HOME", ".local/share", "chezmoi"),
		source: "`defaultSourceDir` over `go-xdg`: the XDG data home on every platform, no platform switch",
	},
	{
		manager: "home-manager",
		macOS: dotfilePathCell("`$XDG_CONFIG_HOME/home-manager` (default `~/.config/home-manager`) — verified",
			"XDG_CONFIG_HOME", ".config", "home-manager"),
		linux: dotfilePathCell("`$XDG_CONFIG_HOME/home-manager` (default `~/.config/home-manager`) — verified",
			"XDG_CONFIG_HOME", ".config", "home-manager"),
		windows: dotfileNoneCell("`none` — verified: Nix-only, no native Windows location"),
		source:  "launcher `setConfigFile`/`setFlakeAttribute`; install docs name only Nix platforms",
	},
	{
		manager: "yadm",
		macOS: dotfilePathCell("`$XDG_DATA_HOME/yadm` (default `~/.local/share/yadm`) — verified",
			"XDG_DATA_HOME", ".local/share", "yadm"),
		linux: dotfilePathCell("`$XDG_DATA_HOME/yadm` (default `~/.local/share/yadm`) — verified",
			"XDG_DATA_HOME", ".local/share", "yadm"),
		windows: dotfileNoneCell("`none` — verified: a bash script with no native Windows home to anchor to"),
		source:  "`set_yadm_dirs` plus FILES section; every path `$HOME`-relative",
	},
	{
		manager: "stow",
		macOS:   dotfileNoneCell("`none` — verified: keeps no state of its own"),
		linux:   dotfileNoneCell("`none` — verified: keeps no state of its own"),
		windows: dotfileNoneCell("`none` — verified: keeps no state of its own"),
		source:  "manual: \"stores no extra state between runs\"",
	},
	{
		manager: "dotbot",
		macOS:   dotfileNoneCell("`none` — verified: its config lives in the operator's own repo at any path"),
		linux:   dotfileNoneCell("`none` — verified: its config lives in the operator's own repo at any path"),
		windows: dotfileNoneCell("`none` — verified: its config lives in the operator's own repo at any path"),
		source:  "README: the dotfiles path is the operator's (\"replace with the path to your dotfiles\")",
	},
}

func (row dotfileStateRow) cell(platform string) dotfileStateCell {
	switch platform {
	case "darwin", "macos":
		return row.macOS
	case "linux":
		return row.linux
	case "windows":
		return row.windows
	default:
		return dotfileStateCell{}
	}
}

func dotfilePlatformForGOOS(goos string) (string, bool) {
	switch goos {
	case "darwin":
		return "macos", true
	case "linux", "windows":
		return goos, true
	default:
		return "", false
	}
}

// resolveDotfileStatePath applies the §9.5 XDG resolution rule. Empty,
// unset, and non-absolute XDG values use the home-relative default.
func resolveDotfileStatePath(cell dotfileStateCell, home string, getenv func(string) string) (string, bool) {
	if cell.baseEnv == "" || cell.defaultBase == "" || cell.leaf == "" || home == "" {
		return "", false
	}
	base := getenv(cell.baseEnv)
	if base == "" || !filepath.IsAbs(base) {
		base = filepath.Join(home, filepath.FromSlash(cell.defaultBase))
	}
	return filepath.Join(base, cell.leaf), true
}

// foreignManagerHintAt scans resolved §9.5 state paths in table order. The
// stateread probe distinguishes absence from an inspection failure (§8.4.1).
// Failed rows do not match, but the scan continues; the returned error keeps
// those locations unknown rather than claiming they were absent.
func foreignManagerHintAt(home, goos string, getenv func(string) string, statState func(string) (stateread.Metadata, error)) (string, error) {
	platform, ok := dotfilePlatformForGOOS(goos)
	if !ok || home == "" {
		return "", nil
	}
	var inspectionErr error
	for _, row := range dotfileStateTable {
		path, ok := resolveDotfileStatePath(row.cell(platform), home, getenv)
		if !ok {
			continue
		}
		metadata, err := statState(path)
		if err != nil {
			if inspectionErr == nil {
				inspectionErr = fmt.Errorf("lstat dotfile-manager state %s: %w", path, err)
			}
			continue
		}
		if metadata.Kind != stateread.KindPresent || metadata.Info == nil {
			continue
		}
		info := metadata.Info
		if info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
			return row.manager, inspectionErr
		}
	}
	return "", inspectionErr
}

// foreignManagerHint is best-effort: it can name a later known-present row
// after an earlier inspection failure, while suppressing the error from this
// warning-only path. It never treats a failed inspection as an absent record.
func foreignManagerHint() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	hint, _ := foreignManagerHintAt(home, runtime.GOOS, os.Getenv, stateread.Lstat)
	return hint
}

// inventoryUnmanaged walks the desired home paths before the first write:
// a managed-surface path that is already a symlink pointing outside the
// manager's store is evidence of another manager and stops the operation
// with environment_foreign_manager_detected; any other unmanaged file
// fails with environment_surface_unmanaged_conflict (§8.3, §9.5). The
// boolean reports a plain unmanaged file, which is the only case that
// elevates the dotfile-manager notice to
// environment_foreign_manager_suspected.
func inventoryUnmanaged(homeDir string, want map[string]bool, storeRoot string) (bool, error) {
	paths := make([]string, 0, len(want))
	for path := range want {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		full := filepath.Join(homeDir, filepath.FromSlash(path))
		metadata, err := stateread.Lstat(full)
		if err != nil {
			return false, fmt.Errorf("%s: inventory of %s: %v", DiagUnmanagedConflict, path, err)
		}
		if metadata.Kind == stateread.KindAbsent {
			continue
		}
		if metadata.Kind != stateread.KindPresent || metadata.Info == nil {
			return false, fmt.Errorf("%s: inventory of %s: path metadata is unreadable", DiagUnmanagedConflict, path)
		}
		info := metadata.Info
		if info.Mode()&os.ModeSymlink != 0 {
			link, err := stateread.Readlink(full)
			if err != nil || link.Kind != stateread.KindPresent {
				return false, fmt.Errorf("%s: inventory of %s: symbolic link target is unreadable: %v", DiagUnmanagedConflict, path, err)
			}
			if !sameStoreTree(link.Target, storeRoot) {
				return false, fmt.Errorf("%s: %s is a symlink outside the manager store; abort, or take over with backup", DiagForeignManager, path)
			}
		}
		return true, fmt.Errorf("%s: %s exists and no marker records it", DiagUnmanagedConflict, path)
	}
	return false, nil
}

// preflightManagedWriteTargets checks every managed-surface parent and the
// private marker destination before an operation writes store documents,
// backups, surfaces, or the marker.
func preflightManagedWriteTargets(root, homeRel string, want map[string]bool) error {
	if err := privatedir.MakeAll(root); err != nil {
		return err
	}
	if err := pathboundary.ValidateRoot(root); err != nil {
		return boundaryDiagnostic("environments root", boundaryCheck(err), err)
	}
	for path := range want {
		if _, err := managedPath(root, managedJoin(homeRel, path), false); err != nil {
			return err
		}
	}
	return checkManagedPrivateTarget(root, managedJoin(homeRel, envmarker.Name))
}

// sameStoreTree reports whether the link target lives below the store.
func sameStoreTree(target, storeRoot string) bool {
	if !filepath.IsAbs(target) {
		return false
	}
	root := filepath.Clean(storeRoot)
	return target == root || strings.HasPrefix(target, root+string(filepath.Separator))
}

// applyPlan writes the plan into the home under the held mutation lock:
// store documents, copies, links (with copy fallback for files), seed
// files, and the marker. Managed paths the plan no longer wants are
// removed; unrecorded files are preserved except the explicitly opted-in
// Claude settings files, whose bytes survive permission repair.
func applyPlan(op *operation, req *ResolveRequest, plan *homePlan, seeds *seedBundle, recorded map[string]bool, prior *envmarker.Marker, provisioned bool) (resultErr error) {
	root := EnvRoot(req.Home)
	homeRel, err := managedRelative(root, plan.homeDir)
	if err != nil {
		return err
	}
	if err := op.captureManaged(plan, seeds, recorded); err != nil {
		return err
	}
	defer func() {
		if err := op.recordHomePostimages(plan.homeDir); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	// Validate Claude state before directory protection, backups, context writes
	// or link replacement. Staging/rename I/O errors after this boundary are
	// not an all-or-nothing home transaction (see atomicManagedFile).
	if seeds.claudeInit || plan.adapter.ID == envregistry.ClaudeCode {
		if _, err := prepareClaudeAncestorSettings(req); err != nil {
			return op.recoveryRefusal(err)
		}
		seeds.claudePrepared, err = refreshClaudeSeed(op.claudePrepared, root, homeRel, req.LaunchDir, plan.form)
		if err != nil {
			return op.recoveryRefusal(err)
		}
	}
	want := map[string]bool{}
	for path := range plan.claudeSettings {
		want[path] = true
	}
	for path := range plan.copies {
		want[path] = true
	}
	for path := range plan.links {
		want[path] = true
	}
	if seeds.claudeInit {
		want[".claude.json"] = true
		want["settings.json"] = true
	}
	for seed := range seeds.files {
		want[seed] = true
	}
	// A new member can add a managed path beneath an already-provisioned
	// home. Until the marker records that path it remains unmanaged, including
	// during a repair of an otherwise managed home.
	unmanaged := unmanagedPlanTargets(plan, recorded)
	if len(unmanaged) > 0 {
		if _, err := inventoryUnmanaged(plan.homeDir, unmanaged, contextstore.Root(req.Home)); err != nil {
			if !req.Policy.Takeover {
				return err
			}
			if prior != nil {
				plan.warnings = append(plan.warnings, "taking over unmanaged files for "+plan.adapter.ID+
					": native global context files are being replaced by managed ones; backups land in "+
					filepath.Join(plan.homeDir, ".agent-environment-backup")+"/")
			}
		}
	}
	if err := preflightManagedWriteTargets(root, homeRel, want); err != nil {
		return err
	}
	if plan.adapter.ID == envregistry.Muse {
		for _, directory := range []string{"config/muse", "data/muse", "state", "cache"} {
			if _, err := managedDirectory(root, managedJoin(homeRel, directory)); err != nil {
				return err
			}
		}
	}
	if _, err := managedDirectory(root, homeRel); err != nil {
		return err
	}
	for _, skill := range plan.skillProjections {
		if err := publishSkillProjection(op, req.Home, skill); err != nil {
			return err
		}
	}
	if err := plan.publishDocs(op); err != nil {
		return err
	}
	// Versioned generations preserve replaced regular-file bytes (§8.3,
	// §9.5) before the first write. An authorized takeover also backs up a
	// replaced unmanaged symlink as a symlink, preserving its link text;
	// manager-recorded links are re-derived from the lock and are not backed
	// up. A next generation that already exists fails with
	// environment_backup_exists.
	replacing := map[string]bool{}
	for path := range want {
		full, err := managedPath(root, managedJoin(homeRel, path), false)
		if err != nil {
			return err
		}
		state, err := stateread.Lstat(full)
		if err != nil {
			return err
		}
		if state.Kind == stateread.KindAbsent {
			continue
		}
		info := state.Info
		if info.Mode()&os.ModeSymlink != 0 {
			if provisioned && req.Policy.Takeover && !recorded[path] {
				replacing[path] = true
			}
			continue
		}
		if info.Mode().IsRegular() {
			replacing[path] = true
		}
	}
	if len(replacing) > 0 {
		if _, err := openBackup(root, homeRel, replacing); err != nil {
			return err
		}
	}
	// Remove recorded files the plan no longer wants.
	for path := range recorded {
		if !want[path] && !isSeedPath(plan, path) {
			if err := removeManagedEntry(root, managedJoin(homeRel, path)); err != nil {
				return err
			}
		}
	}
	// Writes run in sorted path order: the fresh-home provisioning order
	// (§8.1) is deterministic even though the plan accumulates maps. Each
	// destination is replaced from a private same-directory entry, so the
	// existing surface path is never opened through a symlink.
	for _, path := range sortedKeysBytes(plan.claudeSettings) {
		if err := atomicManagedFile(root, managedJoin(homeRel, path), plan.claudeSettings[path], claudeReadOnlySettingsMode); err != nil {
			return err
		}
	}
	for _, path := range sortedKeysBytes(plan.copies) {
		document := plan.copies[path]
		if err := atomicManagedFile(root, managedJoin(homeRel, path), document, managedAuthoredFileMode); err != nil {
			return err
		}
	}
	for _, path := range sortedKeys(plan.links) {
		target := plan.links[path]
		rel := managedJoin(homeRel, path)
		if recordedSkillFallback(prior, path) {
			if err := publishSkillFallback(op, root, rel, target); err != nil {
				return err
			}
			recordLinkFallback(plan, path)
			continue
		}
		if err := atomicManagedLink(root, rel, target); err != nil {
			var unavailable *errSymlinkUnavailable
			if !errors.As(err, &unavailable) {
				return fmt.Errorf("link %s: %v", path, err)
			}
			// Copy fallback where the platform takes no symlink: record
			// the copy with its reason so hash drift applies to it.
			if err := copyLinkFallback(root, rel, target, path, plan); err != nil {
				return err
			}
		}
	}
	// Copy seeds are written at provisioning only: after that the tool
	// owns them, so repair never refreshes them (§7.4).
	if provisioned {
		for seed, file := range seeds.files {
			if err := atomicManagedFile(root, managedJoin(homeRel, seed), file.payload, file.mode); err != nil {
				return err
			}
		}
	}
	provenance := "repaired"
	if provisioned {
		provenance = "provisioned"
	}
	marker, err := finalizeMarker(op, req, plan, seeds, prior, provenance)
	if err != nil {
		return op.recoveryRefusal(err)
	}
	payload, err := marker.Marshal()
	if err != nil {
		return err
	}
	markerPath := filepath.Join(plan.homeDir, envmarker.Name)
	if prior != nil && prior.Version == envmarker.VersionV1 && legacyMarkerProjectionMatches(prior, marker) {
		return nil
	}
	return op.publish(map[string][]byte{markerPath: payload})
}

// isSeedPath reports whether a recorded path is seed-owned tool state the
// repair must not remove.
func isSeedPath(plan *homePlan, path string) bool {
	if plan.marker.Seeds == nil {
		return false
	}
	for _, seed := range *plan.marker.Seeds {
		if seed == path {
			return true
		}
	}
	return false
}

// finalizeMarker records the passthrough entries, provisioning seeds,
// seeded launch-directory projects, and XDG seed links on the assembled
// marker, then reconciles the opencode XDG links: newly present allowlisted
// entries are seeded and recorded, recorded seeds whose target is gone are
// removed, and unrecorded entries shadowing allowlisted operator entries
// warn environment_seed_shadowed and are never touched (§7.1, §7.4).
func finalizeMarker(op *operation, req *ResolveRequest, plan *homePlan, seeds *seedBundle, prior *envmarker.Marker, provenance string) (*envmarker.Marker, error) {
	root := EnvRoot(req.Home)
	homeRel, err := managedRelative(root, plan.homeDir)
	if err != nil {
		return nil, err
	}
	marker := plan.marker
	if plan.hashVersion == hashing.VersionV2 {
		marker.Version = envmarker.VersionV3
		marker.HashVersion = int(hashing.VersionV2)
	} else {
		marker.Version = envmarker.VersionV2
		marker.HashVersion = 0
	}
	if prior != nil && prior.CodexSeedRecord != nil {
		record := *prior.CodexSeedRecord
		record.NativeMCPServers = append([]string{}, prior.CodexSeedRecord.NativeMCPServers...)
		marker.CodexSeedRecord = &record
	}
	if seeds.codexSeedRecord != nil {
		record := *seeds.codexSeedRecord
		record.NativeMCPServers = append([]string{}, seeds.codexSeedRecord.NativeMCPServers...)
		marker.CodexSeedRecord = &record
	}
	// A new C seed requires the complete successor carrier. Existing carriers
	// stay at their adopted version unless an independent operation publishes it.
	if (prior != nil && prior.Version == envmarker.VersionV7) ||
		(seeds.codexSeedRecord != nil && seeds.codexSeedRecord.Revision == envregistry.CodexSeedRevisionC) {
		marker.Version = envmarker.VersionV7
		marker.HashVersion = 2
		marker.CodexSettings = json.RawMessage(`{}`)
		marker.CredentialSource = &envmarker.CredentialSource{Mode: "per-home"}
		if prior != nil && prior.Version == envmarker.VersionV7 {
			marker.CodexSettings = prior.CodexSettings
			marker.CredentialSource = prior.CredentialSource
		}
	}
	links, _, err := req.effectivePassthrough(plan.adapter)
	if err != nil {
		return nil, err
	}
	native, err := req.nativeHome(plan.adapter.ID)
	if err != nil {
		return nil, err
	}
	recordedLinks := map[string]bool{}
	if prior != nil && prior.Passthrough != nil {
		for _, entry := range *prior.Passthrough {
			if entry.Path != "" {
				recordedLinks[entry.Path] = true
			}
		}
	}
	if op.undo != nil {
		paths := []string{}
		for path := range links {
			paths = append(paths, filepath.Join(plan.homeDir, filepath.FromSlash(path)))
		}
		for path := range recordedLinks {
			paths = append(paths, filepath.Join(plan.homeDir, filepath.FromSlash(path)))
		}
		for name := range seeds.xdg {
			paths = append(paths, filepath.Join(plan.parent, name))
		}
		if prior != nil {
			for _, name := range prior.SeedLinks {
				paths = append(paths, filepath.Join(plan.parent, name))
			}
		}
		if err := op.capture(paths...); err != nil {
			return nil, err
		}
	}
	migrateCmd := fmt.Sprintf("curator env migrate --plan --profile %s --env %s, then curator env migrate --apply --expect <plan-hash> --profile %s --env %s", req.Profile, plan.adapter.ID, req.Profile, plan.adapter.ID)
	for _, path := range sortedKeys(links) {
		if err := ensureCredentialLink(root, homeRel, path, links[path], recordedLinks[path], migrateCmd); err != nil {
			return nil, err
		}
	}
	if err := removeStaleCredentialLinks(plan.adapter, plan.homeDir, native, prior, links, plan.credentialPolicy.effectiveStore, true, migrateCmd); err != nil {
		return nil, err
	}
	passthrough, err := req.credentialRecords(plan.adapter, provenance)
	if err != nil {
		return nil, err
	}
	marker.Passthrough = &passthrough
	// Copy-seed records survive repair: the tool owns the files, and
	// repair never refreshes them, so the record unions prior with new.
	recordedSeeds := []string{}
	seenSeeds := map[string]bool{}
	if prior != nil && prior.Seeds != nil {
		for _, seed := range *prior.Seeds {
			if !seenSeeds[seed] {
				seenSeeds[seed] = true
				recordedSeeds = append(recordedSeeds, seed)
			}
		}
	}
	for seed := range seeds.files {
		if !seenSeeds[seed] {
			seenSeeds[seed] = true
			recordedSeeds = append(recordedSeeds, seed)
		}
	}
	if seeds.claudeInit || plan.adapter.ID == envregistry.ClaudeCode {
		if err := publishClaudeAncestorSettings(op, req); err != nil {
			return nil, err
		}
		if !seenSeeds["settings.json"] {
			recordedSeeds = append(recordedSeeds, "settings.json")
		}
		prepared, err := publishClaudeSeed(seeds.claudePrepared, root, homeRel, req.LaunchDir, plan.form)
		if err != nil {
			return nil, err
		}
		marker.SeededProjects = prepared.seeded
		recordedSeeds = append(recordedSeeds, ".claude.json")
	}
	sort.Strings(recordedSeeds)
	marker.Seeds = &recordedSeeds
	seedLinks := []string{}
	if plan.adapter.ID == envregistry.OpenCode {
		for _, name := range sortedKeys(seeds.xdg) {
			full := filepath.Join(plan.parent, name)
			rel, err := managedRelative(root, full)
			if err != nil {
				return nil, err
			}
			if err := atomicManagedLink(root, rel, seeds.xdg[name]); err != nil {
				return nil, fmt.Errorf("xdg seed %s: %v", name, err)
			}
			seedLinks = append(seedLinks, name)
		}
		// A recorded seed whose target no longer exists is removed (§7.1).
		if prior != nil {
			for _, name := range prior.SeedLinks {
				if _, ok := seeds.xdg[name]; !ok {
					full := filepath.Join(plan.parent, name)
					rel, err := managedRelative(root, full)
					if err != nil {
						return nil, err
					}
					if err := removeManagedEntry(root, rel); err != nil {
						return nil, err
					}
				}
			}
		}
		plan.warnings = append(plan.warnings, shadowWarnings(req, plan, seedLinks)...)
	}
	marker.SeedLinks = seedLinks
	return marker, nil
}

// legacyMarkerProjectionMatches checks whether publishing the candidate marker
// would change any schema-1 state beyond adding credential metadata. A true
// result keeps the original schema-1 bytes untouched; any unrelated marker
// change is published as one complete replacement. The projection is a
// schema-1 document, so the candidate's hash_version is not schema-1 state
// and is excluded along with the modern credential record shape.
func legacyMarkerProjectionMatches(prior, candidate *envmarker.Marker) bool {
	if prior == nil || prior.Version != envmarker.VersionV1 || candidate == nil {
		return false
	}
	legacyEntries := []envmarker.Passthrough{}
	if candidate.Passthrough != nil {
		for _, entry := range *candidate.Passthrough {
			if entry.Path == "" {
				continue
			}
			strategy := entry.Strategy
			if strategy == envregistry.StrategyKeyringPreferred && entry.Backend == "file" {
				strategy = envregistry.StrategyFileLink
			}
			legacyEntries = append(legacyEntries, envmarker.Passthrough{Path: entry.Path, Strategy: strategy})
		}
	}
	projected := *candidate
	projected.Version = envmarker.VersionV1
	projected.HashVersion = 0
	projected.CodexSettings = nil
	projected.CredentialSource = nil
	projected.Passthrough = &legacyEntries
	// codex_seed_record is valid in schema 1 as well as schema 2. Preserve it
	// in the legacy projection so metadata-only repair does not rewrite a
	// schema-1 marker that already carries the rc.13 seed snapshot.
	priorPayload, err := prior.Marshal()
	if err != nil {
		return false
	}
	projectedPayload, err := projected.Marshal()
	if err != nil {
		return false
	}
	return bytes.Equal(priorPayload, projectedPayload)
}

// sameCredentialRecordSet compares all durable record fields except
// provenance, which describes the last successful mutation and therefore
// changes on repair and migration without changing credential identity.
func sameCredentialRecordSet(left, right []envmarker.Passthrough) bool {
	if len(left) != len(right) {
		return false
	}
	identityCounts := func(records []envmarker.Passthrough) map[string]int {
		counts := make(map[string]int, len(records))
		for _, record := range records {
			record.Provenance = ""
			payload, _ := json.Marshal(record)
			counts[string(payload)]++
		}
		return counts
	}
	a, b := identityCounts(left), identityCounts(right)
	if len(a) != len(b) {
		return false
	}
	for key, count := range a {
		if b[key] != count {
			return false
		}
	}
	return true
}

type credentialLinkAction uint8

const (
	credentialLinkKeep credentialLinkAction = iota
	credentialLinkCreate
	credentialLinkReplaceEmpty
)

// ensureCredentialLink fix-first ensures one wanted credential link (§7.4,
// §10.1): an absent link path is linked, a symlink still targeting the
// declared native store is left alone, and an empty directory is replaced
// by the link — none of which moves credential ownership. A recorded
// symlink to any other target — the mis-targeted state, including a Pi
// home still linked at the pre-0017 native root — is never re-pointed
// here: repair refuses with environment_credential_conflict naming the
// path and points at the explicit migration (migrateCmd). A regular
// file, an unrecorded symlink to an unexpected target, a non-empty
// directory, or a link whose state cannot be established refuses the
// same way, removing nothing. Native bytes are never touched.
func ensureCredentialLink(root, homeRel, path, target string, recorded bool, migrateCmd string) error {
	action, err := inspectCredentialLink(root, homeRel, path, target, recorded, migrateCmd)
	if err != nil {
		return err
	}
	if action == credentialLinkKeep {
		return nil
	}
	rel := managedJoin(homeRel, path)
	if action == credentialLinkReplaceEmpty {
		if err := removeManagedEntry(root, rel); err != nil {
			return err
		}
	}
	if err := atomicManagedLink(root, rel, target); err != nil {
		return fmt.Errorf("passthrough %s: %v", path, err)
	}
	return nil
}

// inspectCredentialLink is shared by the refusal preflight and the final
// mutation recheck. It neither creates, removes nor replaces an entry.
func inspectCredentialLink(root, homeRel, path, target string, recorded bool, migrateCmd string) (credentialLinkAction, error) {
	rel := managedJoin(homeRel, path)
	full, err := managedPath(root, rel, false)
	if err != nil {
		return credentialLinkKeep, err
	}
	metadata, err := stateread.Lstat(full)
	if err != nil {
		return credentialLinkKeep, fmt.Errorf("%s: %s cannot be inspected: %v: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full, err)
	}
	if metadata.Kind == stateread.KindAbsent {
		return credentialLinkCreate, nil
	}
	if metadata.Kind != stateread.KindPresent || metadata.Info == nil {
		return credentialLinkKeep, fmt.Errorf("%s: %s cannot be inspected: %v: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full, stateread.UnusableError(full, fmt.Errorf("unknown metadata state %q", metadata.Kind)))
	}
	info := metadata.Info
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := stateread.Readlink(full)
		if err != nil {
			return credentialLinkKeep, fmt.Errorf("%s: %s link target cannot be read: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full)
		}
		got := link.Target
		if !filepath.IsAbs(got) {
			got = filepath.Join(filepath.Dir(full), got)
		}
		if filepath.Clean(got) == filepath.Clean(target) {
			return credentialLinkKeep, nil
		}
		if !recorded {
			return credentialLinkKeep, fmt.Errorf("%s: %s links to %s, expected %s: refusing to remove or re-point it; remove the unrecorded link out of band and re-run", envregistry.DiagCredentialConflict, full, got, target)
		}
		return credentialLinkKeep, fmt.Errorf("%s: %s links to %s, expected %s: migration needed: re-point the recorded link with `%s`; refusing to re-point it here", envregistry.DiagCredentialConflict, full, got, target, migrateCmd)
	}
	if info.IsDir() {
		entries, err := os.ReadDir(full)
		if err != nil {
			return credentialLinkKeep, fmt.Errorf("%s: %s holds a directory that cannot be listed: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full)
		}
		if len(entries) != 0 {
			return credentialLinkKeep, fmt.Errorf("%s: %s holds a non-empty directory, expected a link to %s: refusing to remove it; clear the directory out of band and re-run", envregistry.DiagCredentialConflict, full, target)
		}
		return credentialLinkReplaceEmpty, nil
	}
	return credentialLinkKeep, fmt.Errorf("%s: %s holds a regular file, expected a link to %s: refusing to remove or replace it; decide which credential bytes win and move the loser aside out of band (the manager never moves credential bytes)", envregistry.DiagCredentialConflict, full, target)
}

// removeStaleCredentialLinks refuses recorded credential links the
// effective set no longer wants — the shared→isolated turn, or a native
// store gone ambient (§7.4, §10.1): a mode change that leaves a recorded
// link behind it is the explicit migration, never silent inside repair.
// A stale recorded symlink still targeting a live declared native store
// refuses with environment_credential_conflict and points at the explicit
// migration. Keychain repair may unlink only a recorded dangling symlink whose
// declared native target is confirmed absent. Every other object refuses and
// remains untouched.
func removeStaleCredentialLinks(adapter envregistry.Adapter, homeDir, native string, prior *envmarker.Marker, links map[string]string, effectiveStore envregistry.CredentialStoreSelection, unlinkDangling bool, migrateCmd string) error {
	if prior == nil || prior.Passthrough == nil {
		return nil
	}
	for _, entry := range *prior.Passthrough {
		if entry.Path == "" {
			continue
		}
		if _, wanted := links[entry.Path]; wanted {
			continue
		}
		full := filepath.Join(homeDir, filepath.FromSlash(entry.Path))
		metadata, err := stateread.Lstat(full)
		if err != nil {
			return fmt.Errorf("%s: %s cannot be inspected: %v: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full, err)
		}
		if metadata.Kind == stateread.KindAbsent {
			continue
		}
		if metadata.Kind != stateread.KindPresent || metadata.Info == nil {
			return fmt.Errorf("%s: %s cannot be inspected: %v: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full, stateread.UnusableError(full, fmt.Errorf("unknown metadata state %q", metadata.Kind)))
		}
		info := metadata.Info
		if info.Mode()&os.ModeSymlink == 0 {
			if info.IsDir() {
				return fmt.Errorf("%s: %s holds a directory where the recorded credential link %s was: refusing to remove it; clear the directory out of band and re-run", envregistry.DiagCredentialConflict, full, entry.Path)
			}
			return fmt.Errorf("%s: %s holds a regular file where the recorded credential link %s was: refusing to remove it; decide which credential bytes win and move the loser aside out of band (the manager never moves credential bytes)", envregistry.DiagCredentialConflict, full, entry.Path)
		}
		got, err := os.Readlink(full)
		if err != nil {
			return fmt.Errorf("%s: %s link target cannot be read: refusing to touch it; restore access out of band and re-run", envregistry.DiagCredentialConflict, full)
		}
		declared, ok := declaredPassthroughTarget(adapter, native, entry.Path)
		if !ok {
			return fmt.Errorf("%s: %s has no declared native store for the recorded credential link %s: refusing to remove it; remove the link out of band and re-run", envregistry.DiagCredentialConflict, full, entry.Path)
		}
		if got != declared {
			return fmt.Errorf("%s: %s links to %s, not the recorded credential target %s: refusing to remove it; remove the link out of band and re-run", envregistry.DiagCredentialConflict, full, got, declared)
		}
		if effectiveStore == envregistry.CredentialStoreKeychain {
			target, statErr := stateread.Stat(declared)
			if statErr == nil && target.Kind == stateread.KindAbsent {
				if unlinkDangling {
					if err := os.Remove(full); err != nil {
						return fmt.Errorf("%s: %s dead recorded credential link cannot be removed: %v", envregistry.DiagCredentialConflict, full, err)
					}
				}
				continue
			}
		}
		return fmt.Errorf("%s: %s is a stale recorded credential link (still targeting the declared store %s): migration needed: unlink it with `%s`; refusing to unlink it here", envregistry.DiagCredentialConflict, full, declared, migrateCmd)
	}
	return nil
}

// declaredPassthroughTarget reconstructs the native target a recorded
// credential link must still point at: the adapter entry's file target
// below the native home. It reports false where the recorded path names
// no linkable adapter entry, in which case nothing at the path can be
// proven ours and repair refuses rather than unlinks.
func declaredPassthroughTarget(adapter envregistry.Adapter, native, path string) (string, bool) {
	for _, entry := range adapter.PassthroughFor(runtime.GOOS) {
		if entry.Path != path {
			continue
		}
		switch entry.Strategy {
		case envregistry.StrategyFileLink, envregistry.StrategyKeyringPreferred:
			return filepath.Join(native, filepath.FromSlash(entry.FileLinkTarget)), true
		default:
			return "", false
		}
	}
	return "", false
}

// shadowWarnings reports unrecorded parent entries shadowing allowlisted
// operator entries as environment_seed_shadowed, left as they are (§7.1).
func shadowWarnings(req *ResolveRequest, plan *homePlan, recorded []string) []string {
	known := map[string]bool{}
	for _, name := range recorded {
		known[name] = true
	}
	xdg, err := req.externalOperatorXDG()
	if err != nil {
		return []string{err.Error()}
	}
	var warnings []string
	for _, name := range req.Machine.XDGSeedAllowlist {
		if name == "opencode" || known[name] {
			continue
		}
		if xdg == "" {
			continue
		}
		target, err := req.externalXDGTarget(xdg, name)
		if err != nil {
			warnings = append(warnings, err.Error())
			continue
		}
		if _, err := os.Stat(target); err != nil {
			continue
		}
		if _, err := os.Lstat(filepath.Join(plan.parent, name)); err == nil {
			warnings = append(warnings, fmt.Sprintf("%s: %s shadows the allowlisted operator entry and is left as it is", envregistry.DiagSeedShadowed, name))
		}
	}
	return warnings
}

func sortedKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysBytes(values map[string][]byte) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// verification is the lock-free currency verdict over exactly the surfaces
// the marker records (§10.1).
type verification struct {
	contentChecks         []startupverification.Observation
	current               bool
	reasons               []string
	warnings              []string
	passthroughReadFailed bool
	markerReadFailed      bool
	credentialSourceError error
	markerState           stateread.Kind
	// surfaceState carries the per-surface outcome for status rows: ""
	// (current), environment_surface_drift, environment_surface_missing,
	// or environment_surface_unreadable.
	surfaceState map[string]string
	plan         *homePlan
	marker       *envmarker.Marker
	hash         string
	order        []contextlock.Member
	servers      []contextmaterialize.MCPServer
}

func (v *verification) contentReason(status startupverification.Status, reason string) {
	v.reasons = append(v.reasons, reason)
	v.contentChecks = append(v.contentChecks, startupverification.Observation{Status: status, Code: "environment_surface_content"})
}

// SurfaceDiagnostics for status rows (environments §8.5).
const (
	DiagSurfaceDrift      = "environment_surface_drift"
	DiagSurfaceMissing    = "environment_surface_missing"
	DiagSurfaceUnreadable = "environment_surface_unreadable"
)

// verifyHome verifies the managed home lock-free: it reads the marker and
// covers exactly the surfaces the marker records — no more. For a symlinked
// surface into an immutable store entry, link-target identity is sufficient
// currency (§10.1); a copied surface is verified by its recorded content
// hash. Assembly errors from the store are reported as staleness reasons
// here (fail-closed, no fragment); the same error under the repair lock
// surfaces as environment_repair_failed.
func verifyHome(req *ResolveRequest, adapter envregistry.Adapter, source Source, lock *contextlock.Lock, hash string) *verification {
	verdict := verifyHomeObserved(req, adapter, source, lock, hash, req.detected(adapter))
	verdict.checkToolRelease(req, adapter)
	verdict.current = len(verdict.reasons) == 0
	return verdict
}

// verifyHomeContent uses only file and metadata evidence; unavailable release
// observations remain unknown and never trigger vendor execution.
func verifyHomeContent(req *ResolveRequest, adapter envregistry.Adapter, source Source, lock *contextlock.Lock, hash string) *verification {
	return verifyHomeObserved(req, adapter, source, lock, hash, "unknown")
}

// verifyHomeObserved shares content verification and one credential-policy path.
func verifyHomeObserved(req *ResolveRequest, adapter envregistry.Adapter, source Source, lock *contextlock.Lock, hash, release string) *verification {
	previous := req.credentialRelease
	req.credentialRelease = &release
	defer func() { req.credentialRelease = previous }()
	verdict := &verification{surfaceState: map[string]string{}}
	precedence := req.Policy.Precedence()
	order, err := contextmaterialize.EmittedOrder(lock, precedence)
	if err != nil {
		verdict.reasons = append(verdict.reasons, fmt.Sprintf("emitted order: %v", err))
		return verdict
	}
	verdict.order = order
	readStateFile := req.readStateFile
	if readStateFile == nil {
		readStateFile = stateread.ReadFile
	}
	marker, err := envmarker.ReadWith(ManagedHomeDir(req.Home, req.Profile, adapter.ID), readStateFile)
	if err != nil {
		verdict.reasons = append(verdict.reasons, fmt.Sprintf("marker invalid: %v", err))
		if strings.Contains(err.Error(), envmarker.DiagMarkerUnreadable) {
			verdict.markerReadFailed = true
		}
		return verdict
	}
	if marker == nil {
		verdict.markerState = stateread.KindAbsent
		verdict.reasons = append(verdict.reasons, "home unprovisioned")
		return verdict
	}
	verdict.markerState = stateread.KindPresent
	verdict.marker = marker
	if err := requirePerHomeCredentialSource(marker); err != nil {
		verdict.credentialSourceError = err
		verdict.reasons = append(verdict.reasons, err.Error())
		return verdict
	}
	// Directory drift is stale even if all managed bytes are current. This
	// admits repair through the normal mutation lock and keeps verify/dry-run
	// read-only. OpenCode's XDG parent is part of the private route too.
	for _, path := range []string{EnvRoot(req.Home), filepath.Dir(ManagedParent(req.Home, req.Profile, adapter.ID)), ManagedParent(req.Home, req.Profile, adapter.ID), ManagedHomeDir(req.Home, req.Profile, adapter.ID)} {
		if err := privatedir.Validate(path); err != nil {
			verdict.reasons = append(verdict.reasons, fmt.Sprintf("managed directory permissions: %v", err))
		}
	}
	manager := newReadOnlyGitManager(req.Home)
	servers, err := mcpsOf(req.Home, manager, lock)
	if err != nil {
		verdict.reasons = append(verdict.reasons, fmt.Sprintf("mcp members: %v", err))
		return verdict
	}
	verdict.servers = servers
	plan, err := assembleHomeObserved(req, source, lock, hash, precedence, order, adapter, marker, release)
	if err != nil {
		verdict.reasons = append(verdict.reasons, fmt.Sprintf("expected home: %v", err))
		return verdict
	}
	for _, skill := range plan.skillProjections {
		if err := verifySkillProjection(req.Home, skill); err != nil {
			if errors.Is(err, ErrSkillProjectionIdentity) {
				verdict.contentReason(startupverification.Failed, "skill projection: "+err.Error())
			} else {
				verdict.reasons = append(verdict.reasons, "skill projection: "+err.Error())
			}
			verdict.mark(envmarker.SurfaceSkills, DiagSurfaceDrift)
		}
	}
	verdict.plan = plan
	if marker.HashVersion != plan.marker.HashVersion {
		verdict.reasons = append(verdict.reasons, "environment marker content-hash version does not match the current plan")
	}
	verdict.hash = hash
	verdict.warnings = append(verdict.warnings, plan.warnings...)
	if marker.Profile.LockSHA256 != strings.TrimPrefix(hash, "sha256:") {
		verdict.reasons = append(verdict.reasons, fmt.Sprintf("lock %s is not the current %s", marker.Profile.LockSHA256, strings.TrimPrefix(hash, "sha256:")))
	}
	if marker.Mode != envmarker.ModeManagedHome {
		verdict.reasons = append(verdict.reasons, fmt.Sprintf("mode %s is not managed-home", marker.Mode))
	}
	if marker.Precedence.Winner != precedence.Winner || marker.Precedence.Placement != precedence.Placement {
		verdict.reasons = append(verdict.reasons, "precedence does not match the effective policy")
	}
	if len(marker.Members) != len(order) {
		verdict.reasons = append(verdict.reasons, "member list does not match the lock")
	} else {
		for i, member := range order {
			recorded := marker.Members[i]
			pin := member.Commit
			if pin == "" {
				pin = member.StateHash
			}
			have := recorded.Commit
			if have == "" {
				have = recorded.StateSHA256
			}
			if recorded.Name != member.Name || recorded.Weight != member.Weight || recorded.Overlay != member.Overlay || have != pin {
				verdict.reasons = append(verdict.reasons, fmt.Sprintf("member %s does not match the lock", member.Name))
				break
			}
		}
	}
	verdict.checkClaudeSettings(plan)
	verdict.checkSurfaces(req, plan, marker)
	verdict.checkPassthrough(req, plan, marker)
	verdict.checkClaudeProject(req, plan)
	verdict.checkXDG(req, plan, marker)
	verdict.checkShadows(plan, marker)
	verdict.current = len(verdict.reasons) == 0
	return verdict
}

// checkSurfaces covers exactly the recorded surfaces.
func (v *verification) checkSurfaces(req *ResolveRequest, plan *homePlan, marker *envmarker.Marker) {
	want := plan.marker.Surfaces
	for key, recorded := range marker.Surfaces {
		expected, ok := want[key]
		if !ok {
			v.reasons = append(v.reasons, fmt.Sprintf("surface %s is no longer materialized", key))
			v.mark(key, DiagSurfaceMissing)
			continue
		}
		if !equalStrings(recorded.Paths, expected.Paths) {
			v.reasons = append(v.reasons, fmt.Sprintf("surface %s record does not match", key))
			v.mark(key, DiagSurfaceDrift)
			continue
		}
		if recorded.ContentSHA256 != expected.ContentSHA256 {
			v.contentReason(startupverification.Failed, fmt.Sprintf("surface %s record does not match", key))
			v.mark(key, DiagSurfaceDrift)
		}
		if key == envmarker.SurfaceRootContext && recorded.Form != plan.form {
			v.reasons = append(v.reasons, fmt.Sprintf("root-context form %s is not the effective %s", recorded.Form, plan.form))
			v.mark(key, DiagSurfaceDrift)
		}
		copiedPaths := map[string]bool{}
		if recorded.Copies != nil {
			for _, copy := range *recorded.Copies {
				copiedPaths[copy.Path] = true
			}
		}
		for _, path := range recorded.Paths {
			full := filepath.Join(plan.homeDir, filepath.FromSlash(path))
			target, linked := plan.links[path]
			if linked && !copiedPaths[path] {
				metadata, err := stateread.Lstat(full)
				if err != nil || metadata.Kind == stateread.KindUnreadable {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is unreadable: %v", path, err))
					v.mark(key, DiagSurfaceUnreadable)
					continue
				}
				if metadata.Kind == stateread.KindAbsent {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is missing", path))
					v.mark(key, DiagSurfaceMissing)
					continue
				}
				info := metadata.Info
				if info == nil {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is unreadable: metadata is unavailable", path))
					v.mark(key, DiagSurfaceUnreadable)
					continue
				}
				if info.Mode()&os.ModeSymlink == 0 {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is drifted: expected a store link", path))
					v.mark(key, DiagSurfaceDrift)
					continue
				}
				link, err := stateread.Readlink(full)
				if err != nil || link.Kind == stateread.KindUnreadable {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s link target is unreadable: %v", path, err))
					v.mark(key, DiagSurfaceUnreadable)
					continue
				}
				if link.Kind == stateread.KindAbsent {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is missing", path))
					v.mark(key, DiagSurfaceMissing)
					continue
				}
				if link.Target != target {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is drifted: link target changed", path))
					v.mark(key, DiagSurfaceDrift)
					continue
				}
				// A link into the immutable profile store is verified by
				// target identity alone (the store entry's integrity is
				// the store's own invariant, §10.1). Every other link
				// targets a manager-authored rendered document published
				// through p.docs, so its bytes must still match the
				// recorded hash (§8.4): a write through the intact link
				// is drift even though the link is unchanged.
				if sameStoreTree(target, contextstore.Root(req.Home)) {
					continue
				}
				expected, ok := plan.fileHashes[path]
				if !ok {
					expected, ok = plan.docs[target]
				}
				if !ok {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is drifted: no recorded bytes for link target", path))
					v.mark(key, DiagSurfaceDrift)
					continue
				}
				state, err := stateread.ReadFile(target) // #nosec G304 -- link target recomputed from the verified plan
				if err != nil || state.Kind == stateread.KindUnreadable {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s link target is unreadable: %v", path, err))
					v.mark(key, DiagSurfaceUnreadable)
					continue
				}
				if state.Kind == stateread.KindAbsent {
					v.reasons = append(v.reasons, fmt.Sprintf("surface file %s link target is missing", path))
					v.mark(key, DiagSurfaceMissing)
					continue
				}
				if contextmaterialize.FileHash(state.Bytes) != contextmaterialize.FileHash(expected) {
					v.contentReason(startupverification.Failed, fmt.Sprintf("surface file %s is drifted: link target bytes differ", path))
					v.mark(key, DiagSurfaceDrift)
				}
				continue
			}
			// A copied surface — the claude_code root file, a pi live
			// channel, or a recorded symlink-fallback copy — is verified
			// by the content hash (§10.1), read against the plan bytes
			// or, for a fallback copy, against the store source.
			if document, ok := plan.copies[path]; ok {
				v.mark(key, v.checkCopy(path, full, document))
				continue
			}
			if linked {
				v.mark(key, v.checkFallbackCopy(path, full, target))
				continue
			}
			v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is not in the plan", path))
			v.mark(key, DiagSurfaceDrift)
		}
	}
	for key := range want {
		if _, ok := marker.Surfaces[key]; !ok {
			v.reasons = append(v.reasons, fmt.Sprintf("surface %s is missing", key))
			v.mark(key, DiagSurfaceMissing)
		}
	}
}

// checkCopy verifies one copied file by its content hash (§10.1). A
// missing file and an unreadable file are different facts (§8.4). It
// returns the surface state for the status row.
func (v *verification) checkCopy(path, full string, document []byte) string {
	state, err := stateread.ReadFile(full) // #nosec G304 -- home path from the verified plan
	if err != nil || state.Kind == stateread.KindUnreadable {
		v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is unreadable: %v", path, err))
		return DiagSurfaceUnreadable
	}
	if state.Kind == stateread.KindAbsent {
		v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is missing", path))
		return DiagSurfaceMissing
	}
	if contextmaterialize.FileHash(state.Bytes) != contextmaterialize.FileHash(document) {
		v.contentReason(startupverification.Failed, fmt.Sprintf("surface file %s is drifted: content hash differs", path))
		return DiagSurfaceDrift
	}
	return ""
}

// checkFallbackCopy verifies a recorded symlink-fallback copy against its
// store source: file bytes for files, the store content hash for trees.
func (v *verification) checkFallbackCopy(path, full, source string) string {
	metadata, err := stateread.Stat(source)
	if err != nil || metadata.Kind != stateread.KindPresent || metadata.Info == nil {
		v.reasons = append(v.reasons, fmt.Sprintf("surface file %s store source is unreadable: %v", path, err))
		return DiagSurfaceUnreadable
	}
	info := metadata.Info
	if info.IsDir() {
		want, err := contextstore.ContentHash(source)
		if err != nil {
			v.reasons = append(v.reasons, fmt.Sprintf("surface file %s store source is unreadable: %v", path, err))
			return DiagSurfaceUnreadable
		}
		got, err := contextstore.ContentHash(full)
		if err != nil {
			v.reasons = append(v.reasons, fmt.Sprintf("surface file %s is unreadable: %v", path, err))
			return DiagSurfaceUnreadable
		}
		if got != want {
			v.contentReason(startupverification.Failed, fmt.Sprintf("surface file %s is drifted: content hash differs", path))
			return DiagSurfaceDrift
		}
		return ""
	}
	payload, err := os.ReadFile(source) // #nosec G304 -- store source from the verified plan
	if err != nil {
		v.reasons = append(v.reasons, fmt.Sprintf("surface file %s store source is unreadable: %v", path, err))
		return DiagSurfaceUnreadable
	}
	return v.checkCopy(path, full, payload)
}

// mark records the per-surface outcome, keeping the worst state: missing
// beats unreadable beats drifted beats current.
func (v *verification) mark(key, state string) {
	rank := map[string]int{"": 0, DiagSurfaceDrift: 1, DiagSurfaceUnreadable: 2, DiagSurfaceMissing: 3}
	if rank[state] > rank[v.surfaceState[key]] {
		v.surfaceState[key] = state
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// checkPassthrough runs the liveness row: every recorded entry must still
// be a symlink targeting the native entry, and the recorded set must
// match the effective one (§7.4). A missing link path is plain detached
// and is re-linked by --repair; a link path holding a regular file or a
// symlink to an unexpected target — including a Pi home still linked at
// the pre-0017 native target — is detached with
// environment_credential_conflict-class wording, never silence:
// --repair refuses without touching bytes and points at the explicit
// migration where it can fix the state. A
// correctly targeted link whose native target does not exist yet is the
// distinct detached-pending state — the normal provisioning shape before
// the first login (claude_code on Linux) — reported as a warning, never
// a stale reason and never silence: provisioning, repair, and bare
// resolve all succeed loudly. A native target that cannot be inspected
// is a conflict/inspection diagnostic and stays stale, never absence
// and never silence.
func (v *verification) checkPassthrough(req *ResolveRequest, plan *homePlan, marker *envmarker.Marker) {
	links, strategies, err := req.effectivePassthrough(plan.adapter)
	if err != nil {
		v.reasons = append(v.reasons, fmt.Sprintf("passthrough: %v", err))
		return
	}
	if marker.Version != envmarker.VersionV1 {
		expected, err := req.credentialRecords(plan.adapter, "provisioned")
		if err != nil {
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough: %v", err))
			return
		}
		var recorded []envmarker.Passthrough
		if marker.Passthrough != nil {
			recorded = *marker.Passthrough
		}
		if !sameCredentialRecordSet(expected, recorded) {
			v.reasons = append(v.reasons, "passthrough credential records do not match the effective set")
			return
		}
	}
	recorded := map[string]string{}
	if marker.Passthrough != nil {
		for _, entry := range *marker.Passthrough {
			if entry.Path != "" {
				recorded[entry.Path] = entry.Strategy
			}
		}
	}
	if len(recorded) != len(links) {
		v.reasons = append(v.reasons, "passthrough entries do not match the effective set")
		return
	}
	for path, target := range links {
		strategy, ok := recorded[path]
		if !ok || (marker.Version == envmarker.VersionV1 && strategy != strategies[path]) {
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s is not recorded", path))
			continue
		}
		full := filepath.Join(plan.homeDir, filepath.FromSlash(path))
		if v.checkClaudeCredentialLink(req, plan, path, target) {
			continue
		}
		if plan.adapter.ID == envregistry.Muse {
			state := req.inspectMuseAuth(full, target)
			if !state.live && (state.err == nil || !strings.Contains(state.err.Error(), envregistry.DiagPassthroughUnreadable)) {
				v.reasons = append(v.reasons, envregistry.DiagPassthroughDetached+": "+path)
			}
			if state.err != nil {
				v.reasons = append(v.reasons, state.err.Error())
				v.passthroughReadFailed = strings.Contains(state.err.Error(), envregistry.DiagPassthroughUnreadable)
			}
			continue
		}
		if plan.adapter.RequireLiveNativeCredentialTarget {
			state := req.inspectSharedFileAuth(full, target, plan.adapter.NativeLoginHint)
			if !state.live && (state.err == nil || !strings.Contains(state.err.Error(), envregistry.DiagPassthroughUnreadable)) {
				v.reasons = append(v.reasons, envregistry.DiagPassthroughDetached+": "+path)
			}
			if state.err != nil {
				v.reasons = append(v.reasons, state.err.Error())
				v.passthroughReadFailed = strings.Contains(state.err.Error(), envregistry.DiagPassthroughUnreadable)
			}
			continue
		}
		var metadata stateread.Metadata
		if req.passthroughLstat == nil {
			metadata, err = stateread.Lstat(full)
		} else {
			metadata, err = stateread.LstatWith(full, req.passthroughLstat)
		}
		if err != nil || metadata.Kind == stateread.KindUnreadable {
			v.passthroughReadFailed = true
			if err == nil {
				err = stateread.UnusableError(full, fmt.Errorf("entry inspection returned unreadable without an error"))
			}
			v.reasons = append(v.reasons, fmt.Sprintf("%s: passthrough entry %s cannot be inspected: %v", envregistry.DiagPassthroughUnreadable, path, err))
			continue
		}
		if metadata.Kind == stateread.KindAbsent {
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s is detached", path))
			continue
		}
		info := metadata.Info
		if info == nil {
			v.passthroughReadFailed = true
			v.reasons = append(v.reasons, fmt.Sprintf("%s: passthrough entry %s has no readable metadata", envregistry.DiagPassthroughUnreadable, path))
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if !info.IsDir() {
				v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s is detached: link path holds a regular file, expected a link to %s (%s)", path, target, envregistry.DiagCredentialConflict))
				continue
			}
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s is detached", path))
			continue
		}
		var link stateread.Link
		if req.passthroughReadlink == nil {
			link, err = stateread.Readlink(full)
		} else {
			link, err = stateread.ReadlinkWith(full, req.passthroughReadlink)
		}
		if err != nil || link.Kind == stateread.KindUnreadable {
			v.passthroughReadFailed = true
			if err == nil {
				err = stateread.UnusableError(full, fmt.Errorf("link inspection returned unreadable without an error"))
			}
			v.reasons = append(v.reasons, fmt.Sprintf("%s: passthrough entry %s target cannot be read: %v", envregistry.DiagPassthroughUnreadable, path, err))
			continue
		}
		if link.Kind == stateread.KindAbsent {
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s is detached", path))
			continue
		}
		got := link.Target
		if got != target {
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s is detached: link targets %s, expected %s (%s)", path, got, target, envregistry.DiagCredentialConflict))
			continue
		}
		// The link targets the declared native store; liveness asks
		// whether the native target itself exists — a stat of the
		// target, never a read of credential bytes. An absent target
		// is detached-pending: the link is correct and the native
		// credential simply is not there yet, so the state warns
		// loudly without going stale. An inspection failure is a
		// conflict/inspection diagnostic and stays stale, never
		// absence and never silence.
		metadata, err := stateread.Stat(target)
		if err != nil {
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s target %s cannot be inspected: %v (%s)", path, target, err, envregistry.DiagCredentialConflict))
			continue
		}
		switch metadata.Kind {
		case stateread.KindAbsent:
			v.warnings = append(v.warnings, fmt.Sprintf("passthrough entry %s is detached-pending: link target %s does not exist yet — log in to %s to populate it", path, target, plan.adapter.ID))
		case stateread.KindPresent:
			if metadata.Info == nil {
				v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s target %s cannot be inspected: %v (%s)", path, target, stateread.UnusableError(target, fmt.Errorf("present target has no metadata")), envregistry.DiagCredentialConflict))
			}
		default:
			v.reasons = append(v.reasons, fmt.Sprintf("passthrough entry %s target %s cannot be inspected: %v (%s)", path, target, stateread.UnusableError(target, fmt.Errorf("unknown metadata state %q", metadata.Kind)), envregistry.DiagCredentialConflict))
		}
	}
}

// checkClaudeProject enforces the per-launch-directory project entry under
// the referenced form: a launch directory without its entry makes the home
// stale for that directory (§7.4, §10.1). Under monolithic the entry is
// still merged on repair, but its absence is not staleness.
func (v *verification) checkClaudeProject(req *ResolveRequest, plan *homePlan) {
	if plan.adapter.ID != envregistry.ClaudeCode {
		return
	}
	settings, settingsErr := prepareClaudeAncestorSettings(req)
	if settingsErr != nil {
		v.reasons = append(v.reasons, settingsErr.Error())
	} else if settings.settings.payload != nil {
		v.reasons = append(v.reasons, "managed Claude memory exclusions need reconciliation")
		v.reasons = append(v.reasons, settings.ancestorDiagnostics...)
	} else if settings.statePayload != nil {
		v.reasons = append(v.reasons, "managed Claude memory ownership needs reconciliation")
	}
	entries, err := claudeProjects(plan.homeDir)
	if err != nil {
		v.reasons = append(v.reasons, fmt.Sprintf("managed .claude.json is unreadable: %v", err))
		return
	}
	if plan.form == envregistry.FormReferenced && !entries[req.LaunchDir] {
		v.reasons = append(v.reasons, fmt.Sprintf("launch directory %s has no external-includes approval", req.LaunchDir))
	}
}

// checkXDG verifies the recorded XDG seed links and warns on shadows.
func (v *verification) checkXDG(req *ResolveRequest, plan *homePlan, marker *envmarker.Marker) {
	if plan.adapter.ID != envregistry.OpenCode {
		return
	}
	xdg, err := req.externalOperatorXDG()
	if err != nil {
		v.reasons = append(v.reasons, err.Error())
		return
	}
	expected := map[string]string{}
	if xdg != "" {
		for _, name := range req.Machine.XDGSeedAllowlist {
			if name == "opencode" {
				continue
			}
			target, err := req.externalXDGTarget(xdg, name)
			if err != nil {
				v.reasons = append(v.reasons, err.Error())
				return
			}
			if _, err := os.Stat(target); err == nil {
				expected[name] = target
			}
		}
	}
	recorded := map[string]bool{}
	for _, name := range marker.SeedLinks {
		recorded[name] = true
		target, ok := expected[name]
		if !ok {
			v.reasons = append(v.reasons, fmt.Sprintf("xdg seed %s target is gone", name))
			continue
		}
		got, err := os.Readlink(filepath.Join(plan.parent, name))
		if err != nil || got != target {
			v.reasons = append(v.reasons, fmt.Sprintf("xdg seed %s is detached", name))
		}
	}
	for name := range expected {
		if !recorded[name] {
			// A newly present allowlisted entry is reconciliation
			// input for the next repair, not staleness: the home is
			// still exactly as recorded (§7.1).
			v.warnings = append(v.warnings, fmt.Sprintf("xdg seed %s newly present: repair to seed", name))
		}
	}
	v.warnings = append(v.warnings, shadowWarnings(req, plan, marker.SeedLinks)...)
}

// checkShadows reports declared shadowing paths. The surface is genuinely
// inert so the status row is non-current by default; resolution warns and
// leaves staleness to the recorded surfaces (§7.5).
func (v *verification) checkShadows(plan *homePlan, marker *envmarker.Marker) {
	_ = marker
	for _, shadow := range plan.adapter.Shadows {
		if _, err := os.Lstat(filepath.Join(plan.homeDir, filepath.FromSlash(shadow.Path))); err != nil {
			continue
		}
		v.warnings = append(v.warnings, fmt.Sprintf("%s: %s exists and makes %s inert", envregistry.DiagShadowingPresent, shadow.Path, shadow.Surface))
	}
}

// checkToolRelease warns when the detected release differs from the
// recorded one. An undetectable tool reports unknown, never matching.
func (v *verification) checkToolRelease(req *ResolveRequest, adapter envregistry.Adapter) {
	detected := req.detected(adapter)
	if detected == "unknown" || detected == "" {
		v.warnings = append(v.warnings, fmt.Sprintf("%s: %s detected release unknown, recorded %s", envregistry.DiagToolVersionUnverifed, adapter.ID, recordedRelease(adapter)))
		return
	}
	if adapter.VerifiedRelease != "" && !adapter.ReleaseCompatible(detected) {
		v.warnings = append(v.warnings, fmt.Sprintf("%s: %s detected %s, recorded %s", envregistry.DiagToolVersionUnverifed, adapter.ID, detected, adapter.VerifiedRelease))
	}
}

func recordedRelease(adapter envregistry.Adapter) string {
	if adapter.VerifiedRelease == "" {
		return "unrecorded"
	}
	return adapter.VerifiedRelease
}

// buildFragment assembles the launch fragment from a current home (§10.2):
// profile.lock_sha256, precedence, the effective profile permission mode,
// env, the system_prompt section exactly when the home carries the inert
// file, and the mcp
// section exactly when the home carries the channel file, with the sorted
// env_names union under the §10.3 double bound. The optional path_prepend
// member is not produced by this resolver.
func buildFragment(req *ResolveRequest, adapter envregistry.Adapter, verdict *verification) (*envfragment.Fragment, error) {
	plan := verdict.plan
	// Reuse the policy verified with this plan's release observation. Resolving
	// again here would escape capture's metadata-only observation boundary.
	policy := plan.credentialPolicy
	fragment := &envfragment.Fragment{
		Environment: adapter.ID,
		Profile:     req.Profile,
		LockSHA256:  strings.TrimPrefix(verdict.hash, "sha256:"),
		Winner:      req.Policy.Precedence().Winner,
		Placement:   req.Policy.Precedence().Placement,
		Env:         map[string]string{adapter.EnvVar: plan.parent},
	}
	if len(adapter.HomeVariables) > 0 {
		fragment.Env = map[string]string{}
		for _, variable := range adapter.HomeVariables {
			fragment.Env[variable[0]] = filepath.Join(plan.parent, variable[1])
		}
	}
	if adapter.IsFlagHome() {
		fragment.Env = map[string]string{}
		fragment.Home = &envfragment.HomeBinding{
			Path:      plan.homeDir,
			Transport: envregistry.HomeTransportFlag,
		}
		if adapter.ForcedCredentialStore != "" {
			fragment.CredentialStore = &envfragment.CredentialStore{Selection: policy.effectiveStore}
		}
	}
	for name, value := range policy.launchEnv {
		fragment.Env[name] = value
	}
	if adapter.ID == envregistry.Muse {
		fragment.CredentialStore = &envfragment.CredentialStore{Selection: policy.effectiveStore}
		if _, ok := plan.marker.Surfaces[envmarker.SurfaceRootContext]; ok {
			fragment.RootContext = &envfragment.RootContext{Exclusive: true}
		}
	}
	fragment.Permissions = PermissionsForProfile(req.Machine, req.Profile)
	if _, ok := plan.marker.Surfaces[envmarker.SurfaceSystemPrompt]; ok {
		fragment.SystemPrompt = &envfragment.SystemPrompt{
			Path:     filepath.Join(plan.homeDir, ".agent-context", "system-prompt.md"),
			Channels: adapter.SystemPrompt,
		}
	}
	if surface, ok := plan.marker.Surfaces[envmarker.SurfaceMCP]; ok && len(surface.Paths) == 1 {
		set, err := contextmaterialize.MCPSet(verdict.servers, adapter.ID)
		if err != nil {
			return nil, err
		}
		if adapter.MCP == nil {
			return nil, fmt.Errorf("managed home carries an mcp surface the %s adapter declares no channel for", adapter.ID)
		}
		// The §10.3 S4 bound, once per resolution: the active profile
		// bounds the requested names and warns — unlisted under
		// s4-warn, dropped under s4-enforce — without failing.
		passthrough := envfragment.ResolvePassthrough(
			contextmaterialize.MCPEnvNames(set),
			req.Machine.PassableEnvNames, req.Machine.PassableEnvNamesSet,
			envfragment.ActiveS4Profile)
		if passthrough.Warning != "" {
			verdict.warnings = append(verdict.warnings, passthrough.Warning)
		}
		fragment.MCP = &envfragment.MCP{
			Path:     filepath.Join(plan.homeDir, filepath.FromSlash(surface.Paths[0])),
			EnvNames: passthrough.Passed,
			Channels: []envregistry.Channel{*adapter.MCP},
		}
	}
	if err := envfragment.CheckBoundary(adapter, EnvRoot(req.Home), fragment); err != nil {
		return nil, err
	}
	return fragment, nil
}

// renderFragment renders the fragment in the requested format.
func renderFragment(fragment *envfragment.Fragment, adapter envregistry.Adapter, format string) ([]byte, error) {
	switch format {
	case "", "json":
		return fragment.JSON()
	case "env":
		return fragment.RenderEnvFormat(adapter)
	case "shell":
		return fragment.RenderShellFormat(adapter)
	default:
		return nil, fmt.Errorf("format %q is not json, env, or shell", format)
	}
}

// firstResolveNotice accompanies the first provisioning and every first
// resolve of a home (§8.1): the managed-home path, the own-state-root
// statement, and the first-run steps the seeds do not cover. Informative,
// never suppressed by configuration.
func firstResolveNotice(adapter envregistry.Adapter, plan *homePlan) string {
	var steps string
	switch adapter.ID {
	case envregistry.ClaudeCode:
		steps = "Log in inside this home on first use; accept the project trust dialog on the first interactive launch; approve MCP servers when prompted."
	case envregistry.CodexCLI:
		steps = "Log in unless the native credential is shared through; pass --skip-git-repo-check outside a git repository."
	case envregistry.OpenCode:
		steps = "Apply the resolved fragment by hand (OPENCODE_CONFIG names the MCP file); skills come from the machine-current profile, split-brain by construction."
	case envregistry.Muse:
		steps = "Muse first-run seed coverage and credential refresh semantics are unverified; foreign personal context remains ambient."
	case envregistry.Pi:
		steps = "No trust wall; authentication is shared from the native home."
	default:
		steps = adapter.FirstRunSteps
	}
	return fmt.Sprintf("Managed home provisioned at %s.\nThe tool treats this home as its own state root: sessions, trust records, and approvals accrue here, not in the native home.\nFirst-run steps the seeds do not cover: %s", plan.homeDir, steps)
}

// loadResolveInputs reads the profile source and lock for resolution. A
// missing profile is profile_unknown (§10.4).
func loadResolveInputs(home, profile string) (Source, *contextlock.Lock, string, error) {
	return loadResolveInputsWith(home, profile, nil)
}

func loadResolveInputsWith(home, profile string, readRegularFile func(string) (stateread.File, error)) (Source, *contextlock.Lock, string, error) {
	return loadResolveInputsWithOwner(home, profile, readRegularFile, nil)
}

func loadResolveInputsWithOwner(home, profile string, readRegularFile func(string) (stateread.File, error), owner pathboundary.OwnerLookup) (Source, *contextlock.Lock, string, error) {
	if readRegularFile == nil {
		readRegularFile = stateread.ReadRegularFile
	}
	if err := validateLockBoundary(home, profile, owner); err != nil {
		return Source{}, nil, "", err
	}
	source, err := readSourceWith(home, profile, readRegularFile)
	if err != nil {
		if isStateAbsent(err) {
			return Source{}, nil, "", fmt.Errorf("%s: profile %q is not installed", DiagProfileUnknown, profile)
		}
		return Source{}, nil, "", fmt.Errorf("%s: profile %q source cannot be trusted: %w", envregistry.DiagStoreUntrusted, profile, err)
	}
	lock, hash, err := readLockWith(home, profile, readRegularFile)
	if err != nil {
		if isStateAbsent(err) {
			return Source{}, nil, "", fmt.Errorf("%s: profile %q is not installed", DiagProfileUnknown, profile)
		}
		return Source{}, nil, "", err
	}
	return source, lock, hash, nil
}

// currentProfileFor resolves the profile operand: the named profile, else
// the scoped current for the environment, else the machine current
// (§9.3, §10.1).
func currentProfileFor(home, envID, named string) (string, error) {
	if named != "" {
		return named, nil
	}
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return "", fmt.Errorf("%s: read scoped current profile: %w", DiagProfileUnknown, err)
	}
	if profile, ok := scoped["env:"+envID]; ok && profile != "" {
		return profile, nil
	}
	current, err := Current(home)
	if err != nil {
		return "", fmt.Errorf("%s: read machine current profile: %w", DiagProfileUnknown, err)
	}
	if current == "" {
		return "", fmt.Errorf("%s: no profile is current", DiagProfileUnknown)
	}
	return current, nil
}

// Resolve verifies the managed home lock-free and, when current, emits the
// launch fragment without touching any lock. A stale home emits no
// fragment without repair (§10.1: environment_home_stale with the
// reasons); under repair the home is provisioned or repaired from the
// store under the mutation lock and the fragment is emitted.
func Resolve(req ResolveRequest) (*ResolveResult, error) {
	return resolveVerified(req, verifyHome)
}

// resolveVerified shares source admission while choosing the verification boundary.
// Capture uses verifyHomeContent and forbids repair before entering this function.
func resolveVerified(req ResolveRequest, verify func(*ResolveRequest, envregistry.Adapter, Source, *contextlock.Lock, string) *verification) (result *ResolveResult, resultErr error) {
	defer func() {
		if !req.nativeHomeFallback {
			return
		}
		if result == nil {
			result = &ResolveResult{}
		}
		for _, warning := range result.Warnings {
			if warning == nativeHomeFallbackNotice {
				return
			}
		}
		result.Warnings = append(result.Warnings, nativeHomeFallbackNotice)
	}()
	req.readOnly = !req.Repair || req.DryRun
	if req.PreserveLock && !req.Repair {
		return nil, fmt.Errorf("usage: env resolve --preserve-lock requires --repair")
	}
	policy := req.Policy
	policy.PassableEnvNames = req.Machine.PassableEnvNames
	policy.PassableEnvNamesSet = req.Machine.PassableEnvNamesSet
	if err := policy.checkHardenedPassthrough(); err != nil {
		return nil, err
	}
	adapter, err := envregistry.ByID(req.EnvID)
	if err != nil {
		return nil, err
	}
	adapter, err = applyCodexSeedRevisionTestOverride(adapter, req.codexSeedRevisionForTest)
	if err != nil {
		return nil, err
	}
	profile, err := currentProfileFor(req.Home, req.EnvID, req.Profile)
	if err != nil {
		return nil, err
	}
	req.Profile = profile
	if !identifiers.Valid(profile) {
		return nil, fmt.Errorf("%s: profile %q is not installed", DiagProfileUnknown, profile)
	}
	roots, err := validateResolveRoots(req.Home, req.boundaryOwnerLookup)
	if err != nil {
		return nil, err
	}
	source, lock, hash, err := loadResolveInputsWithOwner(req.Home, profile, req.readRegularFile, req.boundaryOwnerLookup)
	if err != nil {
		return nil, err
	}
	if lock.SchemaVersion == contextlock.SchemaVersion5 {
		return nil, RefuseSkillPlanAdoption()
	}
	// Environments §10.1: the effective overlay declarations must agree with
	// the lock before any fragment is emitted or any home is repaired. The
	// stale lock is never treated as success and no overlay is re-resolved
	// here; only profile compose or profile update converges the two.
	if err := checkCompositionLock(profile, lock, policy); err != nil {
		return nil, err
	}
	// Admit the marker authority before store repair, identity migration or
	// native-state inspection can enter a mutation/recovery path.
	if err := req.validateActivationCredentialSource(); err != nil {
		return nil, err
	}
	if req.Repair {
		if err := req.validateRepairNativeHome(adapter); err != nil {
			return nil, err
		}
	}
	selection, err := req.Machine.CredentialStoreFor(req.Profile, adapter.ID)
	if err != nil {
		return nil, err
	}
	// Preserve native stale-home reporting through verification. Explicit
	// selectors must refuse at the activation boundary before provisioning.
	if selection != envregistry.CredentialStoreNative {
		if _, err := req.resolveCredentialPolicyObserved(adapter, "unknown"); err != nil {
			return nil, err
		}
	}
	if req.PreserveLock {
		if req.preserveLockHash == "" {
			req.preserveLockHash = hash
		} else if hash != req.preserveLockHash {
			return nil, fmt.Errorf("%s: profile lock changed during preserve-lock repair", DiagRepairFailed)
		}
		if repairWouldChangeLockHash(lock) {
			return nil, fmt.Errorf("%s: repair would change the lock hash; rerun without --preserve-lock: curator env resolve %s --profile %s --repair", DiagRepairNeedsLockMigration, req.EnvID, profile)
		}
	}
	if !roots.store {
		return nil, boundaryDiagnostic("profile store root", "boundary", fmt.Errorf("root %s is absent", contextstore.Root(req.Home)))
	}
	if err := validateProfilePathSources(profile, source, req.Policy); err != nil {
		return nil, err
	}
	absentStore, err := inspectStoreAvailability(req.Home, lock, req.boundaryOwnerLookup)
	if err != nil {
		var failure *storeEntryFailure
		if errors.As(err, &failure) && pinnedCommitObjectUnavailable(failure) {
			owned := homeOwnedDrift(&req, verifyHomeContent(&req, adapter, source, lock, hash))
			return nil, homeInputsFailure(owned, err)
		}
		return nil, err
	}
	if err := validateMarkerBoundary(req.Home, profile, req.EnvID, req.boundaryOwnerLookup); err != nil {
		if req.Repair && req.DryRun {
			return nil, wouldRebuildUntrustedStore(err)
		}
		return nil, err
	}
	managedRoot := EnvRoot(req.Home)
	homeRel, err := managedRelative(managedRoot, ManagedHomeDir(req.Home, profile, req.EnvID))
	if err != nil {
		return nil, err
	}
	if err := checkManagedPrivateTarget(managedRoot, managedJoin(homeRel, envmarker.Name)); err != nil {
		return nil, err
	}
	if err := policy.checkHardenedMCP(lock); err != nil {
		return nil, err
	}
	var floors []int
	if lock.StartupVerificationLevel != nil {
		floors = append(floors, *lock.StartupVerificationLevel)
	}
	effectiveLevel, err := startupverification.EffectiveLevel(policy.startupBaseline(), floors...)
	if err != nil {
		return nil, err
	}
	if len(absentStore) != 0 {
		failure := absentStore[0]
		if !req.Repair || effectiveLevel < 3 {
			return nil, failure
		}
		if req.DryRun {
			return nil, dryRunStoreEntryFailure(failure)
		}
		if req.storeRepairAttempted {
			return nil, absentStoreRepairRefusal(failure)
		}
		if err := rebuildUntrustedStoreEntry(&req, hash, failure); err != nil {
			return nil, err
		}
		req.storeRepairAttempted = true
		return Resolve(req)
	}
	if req.afterStoreInspection != nil {
		req.afterStoreInspection()
	}
	localChecks, localErr := startupChecks(req.Home, lock)
	if localErr != nil {
		return nil, localErr
	}
	ownedHomeDrift := false
	for _, check := range localChecks {
		if check.Status != startupverification.Passed {
			ownedHomeDrift = homeOwnedDrift(&req, verifyHomeContent(&req, adapter, source, lock, hash))
			break
		}
	}
	homeInputFailure := func(err error) error { return homeInputsFailure(ownedHomeDrift, err) }

	// Source repair remains strict at local-verification levels. Permissive
	// startup observes and warns without replacing mismatching store evidence.
	pinRequest := req
	pinRequest.Policy.StartupVerificationLevel = effectiveLevel
	if failure := validateNamedStorePinsForRepair(pinRequest, lock); failure != nil {
		if pinnedCommitObjectUnavailable(failure) {
			return nil, homeInputFailure(failure)
		}
		if req.Repair && req.DryRun {
			return nil, homeInputFailure(dryRunStoreEntryFailure(failure))
		}
		if req.Repair {
			if req.storeRepairAttempted {
				return nil, homeInputFailure(fmt.Errorf("%s: store entry remained untrusted after repair: %w", DiagRepairFailed, failure))
			}
			if err := rebuildUntrustedStoreEntry(&req, hash, failure); err != nil {
				return nil, homeInputFailure(err)
			}
			req.storeRepairAttempted = true
			return Resolve(req)
		}
		return nil, homeInputFailure(failure)
	}
	needsIdentityRepair := req.Repair && effectiveLevel >= 3 && repairWouldChangeLockHash(lock)
	// Trusted source evidence permits native-state inspection at every level.
	// Permissive mismatching evidence must retain its startup warning/refusal
	// path without entering the native skill verifier.
	trustedStartupChecks := true
	for _, check := range localChecks {
		if check.Status != startupverification.Passed {
			trustedStartupChecks = false
		}
	}
	var nativeRepairReason string
	if req.Repair && (effectiveLevel >= 3 || trustedStartupChecks) {
		row, err := nativeSkillsState(req.Home, profile, adapter.ID, req.nativeHome)
		if err != nil {
			return nil, err
		}
		if row != nil && row.State != "current" {
			nativeRepairReason = row.Detail
		}
	}
	verdict := verify(&req, adapter, source, lock, hash)
	if needsIdentityRepair {
		verdict.reasons = append(verdict.reasons, "profile content identity needs migration")
		verdict.current = false
	}
	if nativeRepairReason != "" {
		verdict.reasons = append(verdict.reasons, nativeRepairReason)
		verdict.current = false
	}
	if verdict.credentialSourceError != nil {
		return nil, verdict.credentialSourceError
	}
	if verdict.markerReadFailed {
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: %s", envmarker.DiagMarkerUnreadable, strings.Join(verdict.reasons, "; "))
	}
	if verdict.passthroughReadFailed {
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: %s", envregistry.DiagPassthroughUnreadable, strings.Join(verdict.reasons, "; "))
	}
	permissiveExistingHome := false
	{
		// Managed homes are derived output. Startup policy applies only to
		// profile/store evidence; home drift retains the stale/repair contract.
		checks := localChecks
		decision, err := startupVerdict(policy, lock, checks)
		if err != nil {
			return nil, err
		}
		if req.strictStartupInput && effectiveLevel < 3 {
			decision, err = startupverification.Decide(3, checks, startupverification.CentreAbsent)
			if err != nil {
				return nil, err
			}
		}
		verdict.warnings = append(verdict.warnings, decision.Warnings...)
		if !decision.Allow {
			details := []string{}
			for _, check := range checks {
				if check.Status != startupverification.Passed {
					details = append(details, check.Code)
				}
			}
			if len(verdict.reasons) > 0 {
				details = append(details, DiagHomeStale+": "+strings.Join(verdict.reasons, "; "))
			}
			prefix := strings.Join(decision.Refusals, "; ")
			// Pin observations own this diagnostic prefix; preserve the
			// established store refusal while retaining the new verdict codes.
			for _, check := range checks {
				if check.Status != startupverification.Passed && strings.HasPrefix(check.Code, envregistry.DiagStoreUntrusted+": ") {
					prefix = envregistry.DiagStoreUntrusted + ": " + prefix
					break
				}
			}
			// Home-owned drift, an absent home or an old-lock marker owns the
			// leading diagnostic alongside a source mismatch. Source-only drift
			// of an otherwise intact current-lock home keeps its store prefix.
			if !verdict.current && (verdict.marker == nil || verdict.marker.Profile.LockSHA256 != strings.TrimPrefix(hash, "sha256:") || ownedHomeDrift) && (!req.Repair || effectiveLevel < 3) {
				prefix = DiagHomeStale + ": " + prefix
				details = append(details, "rerun with --repair")
			}
			return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: local startup evidence refused: %s", prefix, strings.Join(details, "; "))
		}
		if req.Repair && effectiveLevel < 3 && !verdict.current {
			for _, check := range localChecks {
				if check.Status == startupverification.Failed || ownedHomeDrift && check.Status != startupverification.Passed {
					// Level 1 can keep an existing home for this exact lock;
					// it must neither rebuild mismatching source nor provision
					// a new/old-lock home from that evidence.
					if effectiveLevel == 1 && verdict.marker != nil && verdict.plan != nil && verdict.marker.Profile.LockSHA256 == strings.TrimPrefix(hash, "sha256:") && !ownedHomeDrift {
						permissiveExistingHome = true
						break
					}
					return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: required home cannot be repaired from mismatching evidence; rerun with --repair after restoring source evidence", DiagHomeStale)
				}
			}
		}
	}
	// Level 1 may launch an existing derived home with an explicit stale warning.
	// Capture still requires verified input, and missing plans cannot be rendered.
	launchStaleHome := effectiveLevel == 1 && (!req.Repair || permissiveExistingHome) && !req.strictStartupInput && !verdict.current && verdict.marker != nil && verdict.plan != nil
	if launchStaleHome {
		verdict.warnings = append([]string{fmt.Sprintf("%s: %s; rerun with --repair", DiagHomeStale, strings.Join(verdict.reasons, "; "))}, verdict.warnings...)
	}
	if verdict.current || launchStaleHome {
		fragment, err := buildFragment(&req, adapter, verdict)
		if err != nil {
			return nil, err
		}
		document, err := renderFragment(fragment, adapter, req.Format)
		if err != nil {
			return nil, err
		}
		return &ResolveResult{Document: document, Warnings: verdict.warnings, StaleReasons: verdict.reasons}, nil
	}
	if !req.Repair {
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: %s; rerun with --repair", DiagHomeStale, strings.Join(verdict.reasons, "; "))
	}
	if req.DryRun {
		if nativeRepairReason != "" {
			return &ResolveResult{Warnings: verdict.warnings, StaleReasons: []string{nativeRepairReason}}, fmt.Errorf("%s: %s", DiagHomeStale, nativeRepairReason)
		}
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: %s", DiagHomeStale, strings.Join(verdict.reasons, "; "))
	}
	if effectiveLevel < 3 && repairWouldChangeLockHash(lock) {
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: explicit profile migration is required before permissive home provisioning", DiagRepairNeedsLockMigration)
	}
	result, err = repairUnderLock(&req, adapter, source)
	if result != nil {
		result.Warnings = append(result.Warnings, verdict.warnings...)
	}
	return result, err
}

// repairWouldChangeLockHash is the preflight predicate for every lock-changing
// repair step. Identity migration is currently the only such step.
func repairWouldChangeLockHash(lock *contextlock.Lock) bool {
	return hashing.WriteVersion() == hashing.VersionV2 && lock.ContentHashVersion() == hashing.VersionV1
}

func (req *ResolveRequest) validatePreservedLock() error {
	if !req.PreserveLock {
		return nil
	}
	_, _, hash, err := loadResolveInputsWithOwner(req.Home, req.Profile, req.readRegularFile, req.boundaryOwnerLookup)
	if err != nil {
		return fmt.Errorf("%s: revalidate preserved lock: %w", DiagRepairFailed, err)
	}
	if hash != req.preserveLockHash {
		return fmt.Errorf("%s: profile lock changed before repair-lock acquisition", DiagRepairFailed)
	}
	return nil
}

func (req *ResolveRequest) beginRepairOperation() (*operation, error) {
	if req.beforeRepairLock != nil {
		req.beforeRepairLock()
	}
	var prepared *claudeSeedPlan
	validate := func() error {
		// Recheck authority under the mutation lock before journal recovery.
		if err := req.validateActivationCredentialSource(); err != nil {
			return err
		}
		if err := req.validatePreservedLock(); err != nil {
			return err
		}
		if err := req.validateRepairStoreStructure(); err != nil {
			return err
		}
		if req.EnvID == envregistry.CodexCLI {
			adapter, err := envregistry.ByID(req.EnvID)
			if err != nil {
				return err
			}
			adapter, err = applyCodexSeedRevisionTestOverride(adapter, req.codexSeedRevisionForTest)
			if err != nil {
				return err
			}
			if adapter.CodexSeedRevision == envregistry.CodexSeedRevisionC {
				read := req.readStateFile
				if read == nil {
					read = stateread.ReadFile
				}
				prior, err := envmarker.ReadWith(ManagedHomeDir(req.Home, req.Profile, req.EnvID), read)
				if err != nil {
					return err
				}
				if prior == nil {
					// Refuse malformed native input before recovery or identity migration
					// can publish any provisioning-dependent state. Existing seeds are never
					// re-read from native configuration.
					if _, err := req.gatherSeeds(adapter, true); err != nil {
						return err
					}
				}
			}
		}
		if req.EnvID != envregistry.ClaudeCode {
			return nil
		}
		adapter, err := envregistry.ByID(req.EnvID)
		if err != nil {
			return err
		}
		form, err := req.Machine.EffectiveForm(adapter)
		if err != nil {
			return err
		}
		// Preserve the settings owner's opt-in refusal before the exclusion
		// preflight, including its nonregular-file diagnostic. This plan only
		// reads; the publication plan is prepared again after recovery.
		settingsPlan := homePlan{adapter: adapter, homeDir: ManagedHomeDir(req.Home, req.Profile, req.EnvID)}
		if err := settingsPlan.prepareClaudeSettings(req); err != nil {
			return err
		}
		// The manager home exists under the acquired lock, but environments/
		// may be absent on first provisioning. Validate from the existing
		// ancestor without creating directories just to read an absent seed.
		root := req.Home
		homeRel, err := managedRelative(root, ManagedHomeDir(req.Home, req.Profile, req.EnvID))
		if err != nil {
			return err
		}
		if _, err := prepareClaudeAncestorSettings(req); err != nil {
			return err
		}
		// This callback holds the repair lock and precedes journal recovery,
		// store rebuilding and legacy identity migration. Later refreshes do
		// not replace this early refusal gate.
		prepared, err = prepareClaudeSeed(root, homeRel, req.LaunchDir, form)
		return err
	}
	op, err := req.borrowedOperation, error(nil)
	if op == nil {
		op, err = beginOperationValidated(req.Home, validate, req.transactionOptions...)
	} else {
		err = validate()
	}
	if err != nil {
		return nil, err
	}
	// Recovery may replace the marker as well as the lock. Refuse before
	// callers publish any further repair using the recovered authority.
	if err := req.validateActivationCredentialSource(); err != nil {
		if req.borrowedOperation == nil {
			_ = op.close()
		}
		return nil, op.recoveryRefusal(err)
	}
	op.claudePrepared = prepared
	// Recovery can take time while the tool changes its input. Refresh before
	// callers can migrate identities or rebuild the store, then again at the
	// applyPlan write boundary. Completed recovery is not rolled back here.
	if prepared != nil {
		adapter, _ := envregistry.ByID(req.EnvID)
		form, _ := req.Machine.EffectiveForm(adapter) // validated above
		homeRel, relErr := managedRelative(req.Home, ManagedHomeDir(req.Home, req.Profile, req.EnvID))
		if relErr != nil {
			_ = op.close()
			return nil, relErr
		}
		op.claudePrepared, err = refreshClaudeSeed(prepared, req.Home, homeRel, req.LaunchDir, form)
		if err != nil {
			_ = op.close()
			return nil, op.recoveryRefusal(err)
		}
	}
	// Recovery may itself have published a replacement lock.
	if err := req.validatePreservedLock(); err != nil {
		_ = op.close()
		return nil, err
	}
	return op, nil
}

// repairUnderLock takes the mutation lock with the bounded wait and a
// distinct lock-acquisition diagnostic, provisions or repairs the home
// from the store entries the lock names as one transaction, then emits
// the fragment (§10.1). A current home emits without touching any state;
// repair restores managed bytes from the store and never adopts candidate
// bytes found in the home.
func repairUnderLock(req *ResolveRequest, adapter envregistry.Adapter, source Source) (*ResolveResult, error) {
	op, err := req.beginRepairOperation()
	if err != nil {
		return nil, err
	}
	if req.borrowedOperation == nil {
		defer func() { _ = op.close() }()
	}
	if err := validateProfilePathSources(req.Profile, source, req.Policy); err != nil {
		return nil, err
	}
	source, lock, hash, err := loadResolveInputs(req.Home, req.Profile)
	if err != nil {
		return nil, err
	}
	if repairWouldChangeLockHash(lock) {
		migration, err := prepareIdentityMigration(op, req, []string{req.Profile}, nil)
		if err != nil {
			return nil, err
		}
		defer migration.cleanup()
		if err := migration.publish(op); err != nil {
			return nil, err
		}
		source, lock, hash, err = loadResolveInputs(req.Home, req.Profile)
		if err != nil {
			return nil, err
		}
	}
	row, err := nativeSkillsState(req.Home, req.Profile, adapter.ID, req.nativeHome)
	if err != nil {
		return nil, err
	}
	if row != nil && row.State != "current" {
		if err := preflightInPlaceScope(req.Home, req.Profile, adapter.ID, req.Policy, req.nativeHome); err != nil {
			return nil, err
		}
	}
	verdict := verifyHome(req, adapter, source, lock, hash)
	if verdict.credentialSourceError != nil {
		return nil, verdict.credentialSourceError
	}
	if verdict.markerReadFailed {
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: %s", envmarker.DiagMarkerUnreadable, strings.Join(verdict.reasons, "; "))
	}
	if verdict.passthroughReadFailed {
		return &ResolveResult{Warnings: verdict.warnings, StaleReasons: verdict.reasons}, fmt.Errorf("%s: %s", envregistry.DiagPassthroughUnreadable, strings.Join(verdict.reasons, "; "))
	}
	if verdict.current {
		if err := repairNativeSkills(op, req); err != nil {
			return nil, err
		}
		fragment, err := buildFragment(req, adapter, verdict)
		if err != nil {
			return nil, err
		}
		document, err := renderFragment(fragment, adapter, req.Format)
		if err != nil {
			return nil, err
		}
		return &ResolveResult{Document: document, Warnings: verdict.warnings}, nil
	}
	precedence := req.Policy.Precedence()
	order, err := contextmaterialize.EmittedOrder(lock, precedence)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", DiagRepairFailed, err)
	}
	provisioned := verdict.marker == nil
	if provisioned {
		if err := checkProfileCollision(req.Home, req.Profile); err != nil {
			return nil, err
		}
	}
	plan, err := assembleHome(req, source, lock, hash, precedence, order, adapter, verdict.marker)
	if err != nil {
		return nil, err
	}
	seeds, err := req.gatherSeeds(adapter, provisioned)
	if err != nil {
		return nil, err
	}
	root := EnvRoot(req.Home)
	homeRel, err := managedRelative(root, plan.homeDir)
	if err != nil {
		return nil, err
	}
	writePaths := map[string]bool{}
	for path := range plan.claudeSettings {
		writePaths[path] = true
	}
	for path := range plan.copies {
		writePaths[path] = true
	}
	for path := range plan.links {
		writePaths[path] = true
	}
	for path := range seeds.files {
		writePaths[path] = true
	}
	if seeds.claudeInit {
		writePaths[".claude.json"] = true
		writePaths["settings.json"] = true
		if err := checkManagedPrivateTarget(root, managedJoin(homeRel, "settings.json")); err != nil {
			return nil, err
		}
	}
	if seeds.claudeInit {
		if err := checkManagedPrivateTarget(root, managedJoin(homeRel, ".claude.json")); err != nil {
			return nil, err
		}
	}
	passthroughLinks, _, err := req.effectivePassthrough(adapter)
	if err != nil {
		if provisioned || isCredentialRefusal(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%s: %v", DiagRepairFailed, err)
	}
	if adapter.ID == envregistry.Muse {
		for path, target := range passthroughLinks {
			state := req.inspectMuseAuth(filepath.Join(plan.homeDir, filepath.FromSlash(path)), target)
			if state.err != nil {
				return nil, state.err
			}
		}
	}
	if adapter.RequireLiveNativeCredentialTarget {
		for path, target := range passthroughLinks {
			state := req.inspectSharedFileAuth(filepath.Join(plan.homeDir, filepath.FromSlash(path)), target, adapter.NativeLoginHint)
			if state.err != nil {
				return nil, state.err
			}
		}
	}
	for path := range passthroughLinks {
		writePaths[path] = true
	}
	if err := preflightManagedWriteTargets(root, homeRel, writePaths); err != nil {
		return nil, err
	}
	// Reuse every deterministic credential-link refusal before public plan
	// writes. Finalization rechecks; racing I/O is not an atomic home transaction.
	recordedLinks := map[string]bool{}
	if verdict.marker != nil && verdict.marker.Passthrough != nil {
		for _, entry := range *verdict.marker.Passthrough {
			recordedLinks[entry.Path] = true
		}
	}
	migrateCmd := fmt.Sprintf("curator env migrate --plan --profile %s --env %s, then curator env migrate --apply --expect <plan-hash> --profile %s --env %s", req.Profile, adapter.ID, req.Profile, adapter.ID)
	for _, path := range sortedKeys(passthroughLinks) {
		if _, err := inspectCredentialLink(root, homeRel, path, passthroughLinks[path], recordedLinks[path], migrateCmd); err != nil {
			return nil, err
		}
	}
	native, err := req.nativeHome(adapter.ID)
	if err != nil {
		return nil, err
	}
	if err := removeStaleCredentialLinks(adapter, plan.homeDir, native, verdict.marker, passthroughLinks, plan.credentialPolicy.effectiveStore, false, migrateCmd); err != nil {
		return nil, err
	}
	if adapter.ID == envregistry.OpenCode {
		for name := range seeds.xdg {
			rel, err := managedRelative(root, filepath.Join(plan.parent, name))
			if err != nil {
				return nil, err
			}
			if _, err := managedPath(root, rel, false); err != nil {
				return nil, err
			}
		}
	}
	// The credential store must be established before the first write: an
	// unknown native selector fails here, not halfway through applyPlan
	// leaving a markerless partial home behind that the §9.5 inventory
	// would then refuse to provision over.
	if provisioned {
		want := map[string]bool{}
		for path := range plan.copies {
			want[path] = true
		}
		for path := range plan.links {
			want[path] = true
		}
		// Section 9.5 onboarding inventory: unmanaged files stop the
		// repair unless the carrying operation passes --takeover, which
		// backs every replaced file up before the first write (applyPlan
		// below, subject to environment_backup_exists) and reports the
		// replace notice.
		plainUnmanaged, inventoryErr := inventoryUnmanaged(plan.homeDir, want, contextstore.Root(req.Home))
		if inventoryErr != nil {
			if !req.Policy.Takeover {
				return nil, inventoryErr
			}
			plan.warnings = append(plan.warnings, "taking over unmanaged files for "+adapter.ID+
				": native global context files are being replaced by managed ones; backups land in "+
				filepath.Join(plan.homeDir, ".agent-environment-backup")+"/")
		}
		if plainUnmanaged {
			if hint := foreignManagerHint(); hint != "" {
				plan.warnings = append(plan.warnings, fmt.Sprintf("%s: %s appears to manage this machine and will overwrite managed surfaces on its next apply", DiagForeignSuspect, hint))
			}
		}
	}
	recorded := map[string]bool{}
	if verdict.marker != nil {
		for _, surface := range verdict.marker.Surfaces {
			for _, path := range surface.Paths {
				recorded[path] = true
			}
		}
	}
	if err := applyPlan(op, req, plan, seeds, recorded, verdict.marker, provisioned); err != nil {
		if provisioned {
			return nil, err
		}
		// A credential refusal is not a store failure: the repair
		// stops with the refusal diagnostic itself (§10.4), not
		// wrapped as environment_repair_failed.
		if isCredentialRefusal(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%s: %w", DiagRepairFailed, err)
	}
	after := verifyHome(req, adapter, source, lock, hash)
	if !after.current {
		return nil, fmt.Errorf("%s: %s", DiagRepairFailed, strings.Join(after.reasons, "; "))
	}
	if err := repairNativeSkills(op, req); err != nil {
		return nil, err
	}
	fragment, err := buildFragment(req, adapter, after)
	if err != nil {
		return nil, err
	}
	document, err := renderFragment(fragment, adapter, req.Format)
	if err != nil {
		return nil, err
	}
	warnings := append([]string{}, after.warnings...)
	warnings = append(warnings, seeds.warnings...)
	result := &ResolveResult{Document: document, Warnings: warnings, Provisioned: provisioned}
	if provisioned {
		result.Notice = firstResolveNotice(adapter, plan)
	}
	return result, nil
}

// isCredentialRefusal reports whether a repair error is already a credential
// or inherited-source refusal, which surfaces as itself rather than wrapped in
// environment_repair_failed.
func isCredentialRefusal(err error) bool {
	return err != nil && (strings.Contains(err.Error(), envregistry.DiagCredentialConflict) ||
		strings.Contains(err.Error(), envregistry.DiagCredentialUnsupported) ||
		strings.Contains(err.Error(), envregistry.DiagCredentialInjectionUnavailable))
}

// checkProfileCollision fails provisioning with environment_path_collision
// when two profile names map to one platform path below the environments
// root (§5).
func checkProfileCollision(home, profile string) error {
	listing, err := stateread.ReadDir(EnvRoot(home))
	if err != nil {
		return err
	}
	if listing.Kind == stateread.KindAbsent {
		return nil
	}
	if listing.Kind != stateread.KindPresent {
		return stateread.UnusableError(EnvRoot(home), fmt.Errorf("directory listing is unreadable"))
	}
	for _, entry := range listing.Entries {
		if entry.Name() != profile && strings.EqualFold(entry.Name(), profile) {
			return fmt.Errorf("%s: profile names %q and %q map to one platform path", contextmaterialize.DiagPathCollision, entry.Name(), profile)
		}
	}
	return nil
}

// copyLinkFallback materializes a file link as a copy when the platform
// takes no symlink, recording the manager §5 fallback reason.
func copyLinkFallback(root, fullRel, target, path string, plan *homePlan) error {
	info, err := os.Stat(target)
	if err != nil {
		return fmt.Errorf("link %s: %v", path, err)
	}
	if info.IsDir() {
		if err := copyTree(target, root, fullRel); err != nil {
			return fmt.Errorf("link %s: %v", path, err)
		}
	} else {
		payload, err := os.ReadFile(target) // #nosec G304 -- link target resolved from the store plan
		if err != nil {
			return fmt.Errorf("link %s: %v", path, err)
		}
		if err := atomicManagedFile(root, fullRel, payload, managedAuthoredFileMode); err != nil {
			return err
		}
	}
	recordLinkFallback(plan, path)
	return nil
}

func recordLinkFallback(plan *homePlan, path string) {
	for key, surface := range plan.marker.Surfaces {
		for _, candidate := range surface.Paths {
			if candidate == path {
				copies := append([]envmarker.Copy{}, *surface.Copies...)
				copies = append(copies, envmarker.Copy{Path: path, Reason: envmarker.ReasonSymlinkFallback})
				surface.Copies = &copies
				plan.marker.Surfaces[key] = surface
			}
		}
	}
	delete(plan.links, path)
}

// copyTree copies a directory tree for symlink-fallback copies.
func copyTree(source, root, destination string) error {
	return filepath.Walk(source, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		outRel := destination
		if rel != "." {
			outRel = managedJoin(destination, filepath.ToSlash(rel))
		}
		if info.IsDir() {
			_, err := managedDirectory(root, outRel)
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("store tree contains a symlink at %s", path)
		}
		payload, err := os.ReadFile(path) // #nosec G304 -- store tree walked from the plan
		if err != nil {
			return err
		}
		return atomicManagedFile(root, outRel, payload, info.Mode().Perm()&managedFallbackFileMask)
	})
}

// systemPrompt assembles the system-prompt surface into managed homes only
// (§5.5): the inert .agent-context/system-prompt.md, linked from the
// store, plus the pi live channels machine configuration explicitly
// materializes (off by default, so a plain launch carries no active
// system prompt). The surface carries only admitted system modules (§3):
// under drop every skipped module warns context_system_module_dropped
// naming package and path, and under error the first skipped module
// refuses the assembly with context_system_module_transitive.
func (p *homePlan) systemPrompt(req *ResolveRequest, lock *contextlock.Lock, precedence contextmaterialize.Precedence, packages map[string]contextmaterialize.Package, surfaces map[string]envmarker.Surface) error {
	if p.adapter.ID == envregistry.Muse {
		return nil
	}
	if len(p.adapter.SystemPrompt) == 0 && p.adapter.ManagedOnly {
		return nil
	}
	document, written, dropped, err := contextmaterialize.SystemPrompt(lock, precedence, p.adapter.ID, packages, req.Policy.Admission())
	if err != nil {
		return err
	}
	for _, module := range dropped {
		p.warnings = append(p.warnings, fmt.Sprintf("%s: package %s system module %s is transitive; skipped under the drop policy",
			contextmaterialize.DiagSystemModuleDropped, module.Package, module.Path))
	}
	if !written {
		return nil
	}
	const inert = ".agent-context/system-prompt.md"
	storeDoc := storeDocPath(req.Home, req.Profile, p.adapter.ID, inert)
	p.docs[storeDoc] = document
	p.links[inert] = storeDoc
	p.fileHashes[inert] = document
	paths := []string{inert}
	if p.adapter.ID == envregistry.Pi {
		switch req.Machine.SystemPromptFiles[req.Profile] {
		case "append":
			p.copies["APPEND_SYSTEM.md"] = document
			p.fileHashes["APPEND_SYSTEM.md"] = document
			paths = append(paths, "APPEND_SYSTEM.md")
		case "replace":
			p.copies["SYSTEM.md"] = document
			p.fileHashes["SYSTEM.md"] = document
			paths = append(paths, "SYSTEM.md")
		}
	}
	copies := []envmarker.Copy{}
	surfaces[envmarker.SurfaceSystemPrompt] = envmarker.Surface{
		Paths:         paths,
		ContentSHA256: p.surfaceHash(p.fileHashesFor(paths)),
		Copies:        &copies,
	}
	return nil
}

// skills assembles the per-profile skills surface: one symlink per lock
// skill member into its shared core context projection (§7.1, §7.4 matrix).
// The surface hash binds the publication revision and projected bytes, so
// identical inputs hash identically on every machine (§5.6). opencode
// carries no skills surface: its skills target is the machine-global
// native surface, split-brain by construction (§7.1).
func (p *homePlan) skills(req *ResolveRequest, skills []skillOf, surfaces map[string]envmarker.Surface) {
	_ = req
	if p.adapter.SkillsDir == "" {
		return
	}
	hashes := map[string][]byte{}
	paths := []string{}
	copies := []envmarker.Copy{}
	for _, skill := range skills {
		path := p.adapter.SkillsDir + "/" + skill.name
		paths = append(paths, path)
		p.links[path] = skill.root
		hashes[path] = skillSurfaceIdentity(skill)
	}
	surfaces[envmarker.SurfaceSkills] = envmarker.Surface{
		Paths:         paths,
		ContentSHA256: p.surfaceHash(hashes),
		Copies:        &copies,
	}
}

// mcp assembles the §5.8 channel file surface: one inert file per
// adapter, managed homes only, with the sorted env_names union carried
// for the fragment.
func (p *homePlan) mcp(req *ResolveRequest, servers []contextmaterialize.MCPServer, surfaces map[string]envmarker.Surface) error {
	// Record ownership must never be bypassed by the legacy whole-file writer,
	// including an empty declaration set or a removed former package.
	if mcpnative.Path(p.adapter.ID) != "" {
		if err := refuseNativeMCPEnrollment(req.Home, req.Profile, p.adapter.ID); err != nil {
			return err
		}
	}

	if p.adapter.ID == envregistry.Muse {
		return nil
	}
	path, document, written, err := contextmaterialize.MCPFile(p.adapter.ID, servers)
	if err != nil {
		return err
	}
	if !written {
		return nil
	}
	storeDoc := storeDocPath(req.Home, req.Profile, p.adapter.ID, path)
	p.docs[storeDoc] = document
	p.links[path] = storeDoc
	p.fileHashes[path] = document
	copies := []envmarker.Copy{}
	surfaces[envmarker.SurfaceMCP] = envmarker.Surface{
		Paths:         []string{path},
		ContentSHA256: p.surfaceHash(map[string][]byte{path: document}),
		Copies:        &copies,
	}
	return nil
}

// validateActivationCredentialSource reads only a boundary-validated marker.
// It also runs under the repair lock before recovery; an absent marker remains
// eligible for ordinary per-home provisioning.
func (req *ResolveRequest) validateActivationCredentialSource() error {
	if _, err := validateResolveRoots(req.Home, req.boundaryOwnerLookup); err != nil {
		return err
	}
	if err := validateMarkerBoundary(req.Home, req.Profile, req.EnvID, req.boundaryOwnerLookup); err != nil {
		return err
	}
	root := EnvRoot(req.Home)
	homeRel, err := managedRelative(root, ManagedHomeDir(req.Home, req.Profile, req.EnvID))
	if err != nil {
		return err
	}
	if err := checkManagedPrivateTarget(root, managedJoin(homeRel, envmarker.Name)); err != nil {
		return err
	}
	read := req.readStateFile
	if read == nil {
		read = stateread.ReadFile
	}
	marker, err := envmarker.ReadWith(ManagedHomeDir(req.Home, req.Profile, req.EnvID), read)
	if err != nil {
		return err
	}
	return requirePerHomeCredentialSource(marker)
}

// Schema acceptance preserves node identity; it does not authorize treating a
// node-bound home as the older per-home credential policy.
func requirePerHomeCredentialSource(marker *envmarker.Marker) error {
	return envauthority.RequirePerHome(marker)
}
