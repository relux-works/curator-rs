// Package envprofile switching covers linked and copied in-place
// materialization (environments §8.1, §9.2, manager profile §12.2-§12.3).
//
// profile use re-materializes every in-place surface of the scope from the
// profile's store entries: it attempts every entry, reports per-adapter
// results, and records the new current only when the whole scope
// materialized — the M11 transactional shape. A partial scope is reported
// as profile_use_partial and the recorded current is unchanged. A
// machine-scope switch skips adapters that carry a scope record
// (environments §9.3): those homes follow their scoped profiles, not the
// machine current, so the manager never reports env:<id>=<profile> for a
// home it has just overwritten with a different profile.
//
// Serialization and durability (see lock.go): every switch holds the
// manager-home mutation lock, and the manager-home records it moves — the
// current and scope pointers — commit through the internal/transaction
// journal. The per-entry agent-home payloads are not transaction targets in
// this stage: one Plan commits all-or-nothing with rollback, while §9.2
// requires partial success persisted, and the engine's sidecar backups
// cannot produce the specified §8.3 versioned generations. Entries stay
// direct writes under the held lock; re-running profile use converges the
// scope from the lock, which is the specified recovery path.
//
// Every replaced file is backed up into a versioned generation
// .agent-environment-backup/<n>/ beside the marker (environments §8.3),
// pruned to the retention default of 5 (0 keeps every generation only via
// env backups scrub, which is out of scope for this stage). A write that
// would touch a file the preceding marker does not record fails the entry
// with environment_surface_unmanaged_conflict and never overwrites.
//
// Managed homes, seeds, passthrough, and secondary fixed-home targets are
// stage (b): this file materializes the four registered adapters' native
// in-place homes only. Root context and profile skill directories are
// recorded as separate surfaces; MCP files remain managed-home surfaces.
package envprofile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/contextmaterialize"
	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/contextresolve"
	"github.com/relux-works/curator-rs/internal/contextstore"
	"github.com/relux-works/curator-rs/internal/envmarker"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/harnessapi"
	"github.com/relux-works/curator-rs/internal/harnessregistry"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/opaquescan"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// Diagnostics for switching (environments §8.5, §9.7).
const (
	DiagUsePartial           = "profile_use_partial"
	DiagUnmanagedConflict    = "environment_surface_unmanaged_conflict"
	DiagBackupExists         = "environment_backup_exists"
	DiagUnknownEnvironment   = "environment_unknown"
	DiagWriteWouldFollowLink = "environment_write_would_follow_link"
	profileSkillsSurfaceDir  = ".agent-context/skills"
)

// BackupRetention is the number of backup generations kept (environments
// §8.3, §12.1 default 5). Manager-config schema 2 may change the knob in a
// later stage; this stage always applies the default.
const BackupRetention = 5

// Adapter is one registered environment adapter (environments §7.1).
type Adapter struct {
	ID         string
	EnvVar     string
	DefaultDir string
	Target     string
}

// Adapters is the closed revision-1 registry.
var Adapters = []Adapter{
	{ID: "codex_cli", EnvVar: "CODEX_HOME", DefaultDir: ".codex", Target: "AGENTS.md"},
	{ID: "opencode", EnvVar: "XDG_CONFIG_HOME", DefaultDir: ".config", Target: "AGENTS.md"},
	{ID: "pi", EnvVar: "PI_CODING_AGENT_DIR", DefaultDir: ".pi", Target: "AGENTS.md"},
}

func init() {
	context := harnessapi.Context{}
	for _, id := range harnessregistry.IDs() {
		contract, err := harnessregistry.Lookup(id)
		if err != nil || !contract.Capabilities().Has(harnessapi.InstructionOutput) {
			continue
		}
		home, err := contract.Home(context)
		if err != nil {
			continue
		}
		instructions, err := contract.Instructions(context, harnessapi.Monolithic)
		if err != nil {
			continue
		}
		roots := home.Roots().Paths()
		targets := instructions.Paths().Paths()
		if len(roots) == 1 && len(targets) == 1 {
			Adapters = append(Adapters, Adapter{
				ID:         string(contract.ID()),
				EnvVar:     home.EnvironmentVariable(),
				DefaultDir: roots[0].String(),
				Target:     targets[0].String(),
			})
		}
	}
	sort.Slice(Adapters, func(i, j int) bool { return Adapters[i].ID < Adapters[j].ID })
}

// adapterByID returns the adapter or false for an unregistered identifier.
func adapterByID(id string) (Adapter, bool) {
	for _, adapter := range Adapters {
		if adapter.ID == id {
			return adapter, true
		}
	}
	return Adapter{}, false
}

// NativeHome discovers the adapter home from the current process. It is not
// an admitted native binding for purge; use ResolveNativeHomeBinding there.
// The mechanism
// variable names the home, except for opencode where it names the XDG
// parent and the tool reads the opencode child (environments §7.1). The
// four defaults below the user home are implementation choices the
// specification's mechanism implies but does not spell; every test pins
// homes through the variables instead.
func NativeHome(adapter Adapter) (string, error) {
	native, fallback, err := nativeHomeAt(adapter, nativeManagerHome())
	if err == nil && fallback {
		return "", nativeHomeRefusal(os.Getenv(adapter.EnvVar), fmt.Errorf("managed caller requires an explicitly selected external native home for this operation"))
	}
	return native, err
}

func resolveNativeHome(adapter Adapter, resolver func(string) (string, error)) (string, error) {
	if resolver != nil {
		return resolver(adapter.ID)
	}
	return NativeHome(adapter)
}

// EntryResult is the per-adapter outcome of a switch. Notice carries the
// section 9.5 takeover notice for the entry; Warnings carries the
// non-blocking onboarding findings (the dotfile-manager heuristic).
type EntryResult struct {
	Adapter  string
	Home     string
	OK       bool
	Detail   string
	Notice   string
	Warnings []string
}

// Use switches the machine scope (environment and target both empty) or one
// narrowed scope to name. A machine-scope switch skips adapters that carry
// a scope record: those homes stay on their scoped profiles. A scope record
// equal to the new machine default is removed in the same journaled publish
// as the machine current. With clear, the scope record is dropped and the
// scope re-materializes from the machine default. It returns the per-entry
// results; when any entry failed the recorded current is unchanged and the
// error carries profile_use_partial.
// Use holds the manager-home mutation lock (see lock.go) and records the
// new current through the operation journal only when the whole scope
// materialized.
// The machine gates come from the process configuration (see
// loadMachinePolicy); callers operating on any other manager home must use
// UseWithPolicy.
func Use(home, name, environment, target string, clearScope bool) ([]EntryResult, error) {
	policy, err := loadMachinePolicy()
	if err != nil {
		return nil, err
	}
	return UseWithPolicy(home, name, environment, target, clearScope, policy)
}

// UseWithPolicy switches under the machine gates of policy (environments
// §9.1). The CLI passes the gates of its already-loaded configuration.
func UseWithPolicy(home, name, environment, target string, clearScope bool, policy Policy) ([]EntryResult, error) {
	if err := requireAdapterRuntimes(home, environment, target); err != nil {
		return nil, err
	}
	candidate := name
	if clearScope {
		candidate = ""
	}
	if err := refusePreparedSkillPlanAdoption(home, candidate); err != nil {
		return nil, err
	}
	op, err := beginOperationValidated(home, func() error {
		return requireAdapterRuntimes(home, environment, target)
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = op.close() }()
	return useLocked(op, home, name, environment, target, clearScope, policy)
}

// useLocked switches under the held operation lock.
func useLocked(op *operation, home, name, environment, target string, clearScope bool, policy Policy) ([]EntryResult, error) {
	profileToValidate := name
	if clearScope {
		current, err := Current(home)
		if err != nil {
			return nil, err
		}
		profileToValidate = current
		if profileToValidate == "" {
			profileToValidate = DefaultProfile
		}
	}
	if profileToValidate != "" {
		if candidate, _, err := readLock(home, profileToValidate); err == nil && candidate.SchemaVersion == contextlock.SchemaVersion5 {
			return nil, RefuseSkillPlanAdoption()
		}
		if err := preflightProfilePathSources(home, profileToValidate, policy); err != nil {
			return nil, err
		}
	}
	if err := ensureDefault(op, home, policy); err != nil {
		return nil, err
	}
	if environment != "" {
		if _, ok := adapterByID(environment); !ok {
			return nil, fmt.Errorf("%s: explicit operand names the unregistered environment %q", DiagUnknownEnvironment, environment)
		}
	}
	if target != "" {
		if environment != "" {
			if _, err := envregistry.TargetFor(environment, target); err != nil {
				return nil, err
			}
		} else if _, err := envregistry.TargetByID(target); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("secondary fixed-home target %q writes are deferred: participation, consent, and status are implemented, surface writes are not", target)
	}
	scope := ""
	if environment != "" {
		scope = "env:" + environment
	}
	effective := name
	if clearScope {
		// The CLI admits no operand beside --clear (see cmdProfileUse):
		// a positional here is an undefined form, and silently ignoring
		// it once switched the machine scope to another profile. Fail
		// rather than guess which profile the operator meant.
		if name != "" {
			return nil, fmt.Errorf("profile use --clear takes no profile operand")
		}
		machine, err := Current(home)
		if err != nil {
			return nil, err
		}
		if machine == "" {
			machine = DefaultProfile
		}
		effective = machine
	}
	// The §12.2 fleet-policy gate is the single construction point of a
	// machine-scope switch: every path that will publish the machine
	// current below — profile use (clear or not; the CLI rejects the
	// combination but the seam does not rely on it), install --use,
	// import --use, and resync — funnels
	// through this one gate before any write, not through any one CLI
	// row. It precedes the installed check, so a machine-scope switch to
	// another profile is a configuration error even when that profile is
	// not installed. A scoped switch records a scoped current and is
	// unaffected. CurrentFile has exactly one production writer, the
	// publish below, so no caller reaches the seam in machine scope
	// without passing here.
	if scope == "" {
		if err := policy.CheckMachineUse(effective); err != nil {
			return nil, err
		}
	}
	if !clearScope {
		if _, err := readSource(home, name); err != nil {
			return nil, err
		}
	}
	lock, _, err := readLock(home, effective)
	if err != nil {
		return nil, err
	}
	// Environments §10.1/§12.1: a switch materializes the lock, so the lock
	// must agree with the effective overlay declarations of the profile it
	// is about to materialize. The refusal precedes the identity migration
	// and every surface write; profile use, install --use, import --use,
	// and the update resync all reach this one seam.
	if err := checkCompositionLock(effective, lock, policy); err != nil {
		return nil, err
	}
	if hashing.WriteVersion() == hashing.VersionV2 {
		if lock.ContentHashVersion() == hashing.VersionV1 {
			req := &ResolveRequest{Home: home, Profile: effective, Machine: envregistry.DefaultMachineConfig(), Policy: policy}
			migration, err := prepareIdentityMigration(op, req, []string{effective}, nil)
			if err != nil {
				return nil, err
			}
			defer migration.cleanup()
			if err := migration.publish(op); err != nil {
				return nil, err
			}
		}
	}
	results, err := materializeScope(op, home, effective, environment, policy)
	if err != nil {
		return results, err
	}
	failed := false
	for _, result := range results {
		if !result.OK {
			failed = true
		}
	}
	if failed {
		return results, fmt.Errorf("%s: the scope is partially switched; the recorded current is unchanged", DiagUsePartial)
	}
	// The recorded current moves only after the whole scope materialized,
	// and it moves through the operation journal, so a crash here recovers
	// to either the old current (journal resumes) or the new one — never a
	// half-written pointer. A journal failure after switched entries is
	// itself a partial switch: the entries no longer match the recorded
	// current.
	if scope == "" {
		removals, err := scopeRecordsEqualToProfile(home, effective)
		if err != nil {
			return results, err
		}
		if err := op.publish(map[string][]byte{CurrentFile(home): []byte(effective + "\n")}, removals...); err != nil {
			return results, fmt.Errorf("%s: the scope is partially switched; the recorded current is unchanged", DiagUsePartial)
		}
		if err := op.recordPostimages(append([]string{CurrentFile(home)}, removals...)...); err != nil {
			return results, fmt.Errorf("%s: the scope is partially switched; record current postimage: %w", DiagUsePartial, err)
		}
	} else {
		machine, err := Current(home)
		if err != nil {
			return results, err
		}
		if clearScope || effective == machine {
			// A scope-clear is one unlink under the held lock: crash
			// before it retries the clear, crash after it has converged.
			// It is not journaled as an absence target in this stage.
			scopePath := filepath.Join(ScopedDir(home), scopeFileName(scope))
			if err := op.capture(scopePath); err != nil {
				return results, err
			}
			if err := SetScoped(home, scope, "", true); err != nil {
				return results, err
			}
			if err := op.recordPostimages(scopePath); err != nil {
				return results, fmt.Errorf("%s: record scoped-current postimage: %w", DiagUsePartial, err)
			}
		} else if err := op.publish(map[string][]byte{filepath.Join(ScopedDir(home), scopeFileName(scope)): []byte(effective + "\n")}); err != nil {
			return results, fmt.Errorf("%s: the scope is partially switched; the recorded current is unchanged", DiagUsePartial)
		} else if err := op.recordPostimages(filepath.Join(ScopedDir(home), scopeFileName(scope))); err != nil {
			return results, fmt.Errorf("%s: the scope is partially switched; record scoped-current postimage: %w", DiagUsePartial, err)
		}
	}
	return results, nil
}

// scopeRecordsEqualToProfile returns every on-disk spelling of each scope
// record whose value equals profile. The machine current and these removals
// are passed to one operation.publish call so the section 9.3 invariant is
// durable as one journaled state transition.
func scopeRecordsEqualToProfile(home, profile string) ([]string, error) {
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return nil, err
	}
	scopes := make([]string, 0, len(scoped))
	for scope, current := range scoped {
		if current == profile {
			scopes = append(scopes, scope)
		}
	}
	sort.Strings(scopes)

	var removals []string
	for _, scope := range scopes {
		paths, err := scopeRecordPaths(home, scope)
		if err != nil {
			return nil, err
		}
		removals = append(removals, paths...)
	}
	sort.Strings(removals)
	return removals, nil
}

// scopeRecordPaths lists all existing filename spellings for one decoded
// scope key, including a legacy literal spelling when present. The caller
// has already read the records through ScopedCurrents; an absent directory
// or vanished matching entry here is a changed record, not a reason to leave
// the equal-default invariant partially applied.
func scopeRecordPaths(home, scope string) ([]string, error) {
	dir := ScopedDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		if entry.IsDir() || scopeKeyName(entry.Name()) != scope {
			continue
		}
		paths = append(paths, filepath.Join(dir, entry.Name()))
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%s: scoped current %q changed while switching", DiagSourceInvalid, scope)
	}
	return paths, nil
}

// Sync re-materializes the machine scope and every scoped current from
// their profiles' locks: the stage-(a) actualization path. The machine pass
// skips adapters that carry a scope record and the scoped pass writes each
// of those homes once from its record, so no home is written twice. Managed
// homes are stage (b) and are not provisioned here. Sync holds the
// manager-home mutation lock; it moves no current pointer, so there is
// nothing to journal beyond the recovery the lock entry already performed.
// The machine gates come from the process configuration (see
// loadMachinePolicy); callers operating on any other manager home must use
// SyncWithPolicy.
func Sync(home string) ([]EntryResult, error) {
	policy, err := loadMachinePolicy()
	if err != nil {
		return nil, err
	}
	return SyncWithPolicy(home, policy)
}

// SyncWithPolicy syncs under the machine gates of policy (environments
// §9.1). The CLI passes the gates of its already-loaded configuration.
func SyncWithPolicy(home string, policy Policy) ([]EntryResult, error) {
	if err := refusePreparedSkillPlanAdoption(home, ""); err != nil {
		return nil, err
	}
	op, err := beginOperation(home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = op.close() }()
	if err := preflightCurrentPathSources(home, policy); err != nil {
		return nil, err
	}
	if err := ensureDefault(op, home, policy); err != nil {
		return nil, err
	}
	machine, err := Current(home)
	if err != nil {
		return nil, err
	}
	if machine == "" {
		machine = DefaultProfile
	}
	var results []EntryResult
	machineResults, err := materializeScope(op, home, machine, "", policy)
	if err != nil {
		return machineResults, err
	}
	results = append(results, machineResults...)
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return results, err
	}
	scopes := make([]string, 0, len(scoped))
	for scope := range scoped {
		scopes = append(scopes, scope)
	}
	sort.Strings(scopes)
	for _, scope := range scopes {
		environment, _ := splitScope(scope)
		scopeResults, err := materializeScope(op, home, scoped[scope], environment, policy)
		if err != nil {
			return append(results, scopeResults...), err
		}
		results = append(results, scopeResults...)
	}
	return results, nil
}

// materializeScope materializes profile name into every adapter home of the
// scope (one adapter when environment names it), attempting every entry.
//
// A machine-scope switch (environment empty) skips adapters that carry a
// scope record (environments §9.3): such a home follows its scoped profile,
// not the machine current, so the machine pass has no business writing it.
// SyncWithPolicy re-materializes each skipped home from its scoped record in
// its own pass, so every home is written exactly once and the recorded state
// and the bytes always agree when the command returns.
func materializeScope(op *operation, home, profile, environment string, policy Policy) ([]EntryResult, error) {
	return materializeScopeWithNativeHome(op, home, profile, environment, policy, nil)
}

func materializeScopeWithNativeHome(op *operation, home, profile, environment string, policy Policy, nativeHomeOf func(string) (string, error)) ([]EntryResult, error) {
	lock, hash, err := readLock(home, profile)
	if err != nil {
		return nil, err
	}
	if lock.SchemaVersion == contextlock.SchemaVersion5 {
		return nil, RefuseSkillPlanAdoption()
	}

	source, err := readSource(home, profile)
	if err != nil {
		return nil, err
	}
	if err := validateProfilePathSources(profile, source, policy); err != nil {
		return nil, err
	}
	var adapters []Adapter
	if environment != "" {
		adapter, _ := adapterByID(environment)
		adapters = []Adapter{adapter}
	} else {
		scoped, err := ScopedCurrents(home)
		if err != nil {
			return nil, err
		}
		for _, adapter := range Adapters {
			if _, ok := scoped["env:"+adapter.ID]; ok {
				continue
			}
			adapters = append(adapters, adapter)
		}
	}
	manager := newGitManager(home)
	packages, err := loadMaterial(home, manager, lock)
	if err != nil {
		return nil, err
	}
	skills, err := skillsOf(home, manager, lock)
	if err != nil {
		return nil, err
	}
	precedence := policy.Precedence()
	order, err := contextmaterialize.EmittedOrder(lock, precedence)
	if err != nil {
		return nil, err
	}
	var results []EntryResult
	for _, adapter := range adapters {
		results = append(results, materializeOne(op, home, source, profile, lock, hash, precedence, order, packages, skills, adapter, policy, nativeHomeOf))
	}
	return results, nil
}

// preflightInPlaceScope checks every native target a scope will materialize
// before the caller starts writing any surface. Global lock publication uses
// this while holding the manager-home lock so a static unmanaged conflict
// cannot leave earlier adapter surfaces partially updated.
func preflightInPlaceScope(home, profile, environment string, policy Policy, nativeHomeOf func(string) (string, error)) error {
	lock, hash, err := readLock(home, profile)
	if err != nil {
		return err
	}
	if lock.SchemaVersion == contextlock.SchemaVersion5 {
		return RefuseSkillPlanAdoption()
	}

	source, err := readSource(home, profile)
	if err != nil {
		return err
	}
	if err := validateProfilePathSources(profile, source, policy); err != nil {
		return err
	}
	manager := newGitManager(home)
	packages, err := loadMaterial(home, manager, lock)
	if err != nil {
		return err
	}
	skills, err := skillsOf(home, manager, lock)
	if err != nil {
		return err
	}
	precedence := policy.Precedence()
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return err
	}
	var adapters []Adapter
	if environment != "" {
		adapter, ok := adapterByID(environment)
		if !ok {
			return fmt.Errorf("%s: explicit operand names the unregistered environment %q", DiagUnknownEnvironment, environment)
		}
		adapters = []Adapter{adapter}
	} else {
		for _, adapter := range Adapters {
			if _, hasScope := scoped["env:"+adapter.ID]; !hasScope {
				adapters = append(adapters, adapter)
			}
		}
	}
	for _, adapter := range adapters {
		native, err := resolveNativeHome(adapter, nativeHomeOf)
		if err != nil {
			return err
		}
		rootState, err := stateread.Stat(native)
		if err != nil {
			return err
		}
		if rootState.Kind == stateread.KindAbsent {
			continue
		}
		if rootState.Info == nil || !rootState.Info.IsDir() {
			return fmt.Errorf("managed root %s is not a directory", native)
		}
		if err := checkManagedPrivateTarget(native, envmarker.Name); err != nil {
			return err
		}
		prior, err := envmarker.Read(native)
		if err != nil {
			return err
		}
		recorded := map[string]bool{}
		if prior != nil {
			for _, surface := range prior.Surfaces {
				for _, path := range surface.Paths {
					recorded[path] = true
				}
			}
		}
		want := map[string]bool{}
		_, written, err := contextmaterialize.Monolithic(lock, hash, precedence, adapter.ID, packages)
		if err != nil {
			return err
		}
		if written {
			want[adapter.Target] = true
		}
		for _, skill := range skills {
			want[filepath.ToSlash(filepath.Join(inPlaceSkillsDir(adapter.ID), skill.name))] = true
		}
		ledger, err := inPlaceSkillsLedger(native, adapter, skills, recorded)
		if err != nil {
			return err
		}
		for path := range recorded {
			if _, err := managedPath(native, path, false); err != nil {
				return err
			}
		}
		for path := range want {
			if _, err := managedPath(native, path, false); err != nil {
				return err
			}
			if ledgerSkillPath(adapter, path, ledger) {
				continue
			}
			if recorded[path] {
				continue
			}
			full, err := managedPath(native, path, false)
			if err != nil {
				return err
			}
			metadata, err := stateread.Lstat(full)
			if err != nil {
				return fmt.Errorf("%s: inspect %s: %w", DiagUnmanagedConflict, inPlaceConflictPath(path), err)
			}
			if metadata.Kind == stateread.KindAbsent {
				continue
			}
			if metadata.Kind != stateread.KindPresent || metadata.Info == nil {
				return fmt.Errorf("%s: inspect %s: path state is unreadable", DiagUnmanagedConflict, inPlaceConflictPath(path))
			}
			if metadata.Info.Mode()&os.ModeSymlink != 0 {
				link, err := stateread.Readlink(full)
				if err != nil || link.Kind != stateread.KindPresent {
					return fmt.Errorf("%s: inspect symlink %s: %v", DiagUnmanagedConflict, inPlaceConflictPath(path), err)
				}
				if !inPlaceLinkInStore(full, link.Target, contextstore.Root(home)) && !policy.Takeover {
					return fmt.Errorf("%s: %s is a symlink outside the manager store; abort or take over with backup", DiagForeignManager, inPlaceConflictPath(path))
				}
			}
			if !policy.Takeover {
				return fmt.Errorf("%s: %s exists and no marker records it", DiagUnmanagedConflict, inPlaceConflictPath(path))
			}
		}
	}
	return nil
}

func inPlaceConflictPath(path string) string {
	if strings.HasPrefix(path, profileSkillsSurfaceDir+"/") || strings.HasPrefix(path, "skills/") {
		return filepath.ToSlash(filepath.Join(path, "SKILL.md"))
	}
	return path
}

// loadMaterial loads the module bytes of every context member from its
// store entry, below the member directory when the lock records one.
func loadMaterial(home string, manager *gitManager, lock *contextlock.Lock) (map[string]contextmaterialize.Package, error) {
	packages := map[string]contextmaterialize.Package{}
	for _, member := range lock.Members {
		if member.Kind != contextlock.KindContext {
			continue
		}
		entry := manager.entryPath(home, resolvedOf(member))
		// Spec §8 interim rule for v1 readers: refuse before the
		// lock-declared v1 materialized identities assembled from
		// these bytes are computed or trusted downstream
		// (surfaceHash, skill hashes, marker comparisons). The scan
		// covers the full store entry — including files the module
		// projection omits — for commit-pinned and state-pinned
		// members alike.
		if err := opaquescan.RefuseNULV1(entry, lock.ContentHashVersion()); err != nil {
			return nil, fmt.Errorf("member %s: %v", member.Name, err)
		}
		root := packageRoot(entry, member.Directory)
		manifest, err := contextpkg.LoadManifest(root)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
		pkg := contextmaterialize.Package{HasContext: manifest.HasContext}
		for _, module := range manifest.Modules {
			payload, err := contextpkg.ReadModule(root, module)
			if err != nil {
				return nil, fmt.Errorf("module %s of %s: %v", module.Path, member.Name, err)
			}
			pkg.Modules = append(pkg.Modules, contextmaterialize.Module{Module: module, Bytes: payload})
		}
		packages[member.Name] = pkg
	}
	return packages, nil
}

// materializeOne writes one adapter home: backup, root-context surface,
// marker. The claude_code root-context surface is always a copied regular
// file (environments §8.1); every other surface links into the store with
// copy fallback.
// takeover carries the explicit section 9.5 takeover flag: with it the
// entry backs up and takes over the unmanaged files the switch would
// write, with the replace notice; without it the entry fails with
// environment_surface_unmanaged_conflict (or
// environment_foreign_manager_detected for a foreign-manager symlink)
// rather than overwrite.
func materializeOne(op *operation, home string, source Source, profile string, lock *contextlock.Lock, hash string, precedence contextmaterialize.Precedence, order []contextlock.Member, packages map[string]contextmaterialize.Package, skills []skillOf, adapter Adapter, policy Policy, nativeHomeOf func(string) (string, error)) (out EntryResult) {
	takeover := policy.Takeover
	native, err := resolveNativeHome(adapter, nativeHomeOf)
	if err != nil {
		return EntryResult{Adapter: adapter.ID, OK: false, Detail: err.Error()}
	}
	document, written, err := contextmaterialize.Monolithic(lock, hash, precedence, adapter.ID, packages)
	if err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
	}
	if err := op.captureNative(native, adapter, skills); err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
	}
	defer func() {
		if err := op.recordHomePostimages(native); err != nil {
			out.OK = false
			out.Detail = fmt.Sprintf("%s; record native postimage: %v", out.Detail, err)
		}
	}()
	if err := os.MkdirAll(native, 0o755); err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
	}
	if err := checkManagedPrivateTarget(native, envmarker.Name); err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
	}
	prior, err := envmarker.Read(native)
	if err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
	}
	recorded := map[string]bool{}
	if prior != nil {
		for _, surface := range prior.Surfaces {
			for _, path := range surface.Paths {
				recorded[path] = true
			}
		}
	}
	want := map[string]bool{}
	if written {
		want[adapter.Target] = true
	}
	ledger, err := inPlaceSkillsLedger(native, adapter, skills, recorded)
	if err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
	}
	for path := range recorded {
		if _, err := managedPath(native, path, false); err != nil {
			return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
		}
		if ledgerSkillPath(adapter, path, ledger) {
			delete(recorded, path)
		}
	}
	var ledgerDetails []string
	skillLinks := map[string]string{}
	skillHashes := map[string][]byte{}
	skillPaths := make([]string, 0, len(skills))
	for _, skill := range skills {
		path := filepath.ToSlash(filepath.Join(inPlaceSkillsDir(adapter.ID), skill.name))
		if ledgerSkillPath(adapter, path, ledger) {
			ledgerDetails = append(ledgerDetails, path+" belongs to legacy global scope (adapter ledger); left in place")
			continue
		}
		skillLinks[path] = skill.root
		skillHashes[path] = skillSurfaceIdentity(skill)
		skillPaths = append(skillPaths, path)
		want[path] = true
	}
	for path := range want {
		if _, err := managedPath(native, path, false); err != nil {
			return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
		}
	}
	// Section 9.5 inventory: an unrecorded surface symlink pointing outside
	// the profile store is evidence of another manager and stops with
	// environment_foreign_manager_detected unless this operation explicitly
	// authorizes takeover. Takeover backs up the exact link entry (including
	// its link text) before replacement; §8.3.1 requires that backup and each
	// managed write to avoid following the link. Other unrecorded targets
	// fail with environment_surface_unmanaged_conflict without takeover.
	result := EntryResult{Adapter: adapter.ID, Home: native, Detail: strings.Join(ledgerDetails, "; "), Warnings: append([]string{}, ledgerDetails...)}
	var taken []string
	for path := range want {
		if recorded[path] {
			continue
		}
		full, err := managedPath(native, path, false)
		if err != nil {
			result.OK = false
			result.Detail = err.Error()
			return result
		}
		state, err := stateread.Lstat(full)
		if err != nil {
			result.OK = false
			result.Detail = fmt.Sprintf("%s: inspect %s: %v", DiagUnmanagedConflict, inPlaceConflictPath(path), err)
			return result
		}
		if state.Kind == stateread.KindAbsent {
			continue
		}
		if state.Kind != stateread.KindPresent || state.Info == nil {
			result.OK = false
			result.Detail = fmt.Sprintf("%s: inspect %s: path state is unreadable", DiagUnmanagedConflict, inPlaceConflictPath(path))
			return result
		}
		info := state.Info
		if info.Mode()&os.ModeSymlink != 0 {
			link, readErr := stateread.Readlink(full)
			if readErr != nil || link.Kind != stateread.KindPresent {
				result.OK = false
				result.Detail = fmt.Sprintf("%s: inspect symlink %s: %v", DiagUnmanagedConflict, inPlaceConflictPath(path), readErr)
				return result
			}
			if !inPlaceLinkInStore(full, link.Target, contextstore.Root(home)) {
				if !takeover {
					result.OK = false
					result.Detail = DiagForeignManager + ": " + inPlaceConflictPath(path) + " is a symlink outside the manager store; abort, or take over with backup"
					return result
				}
				taken = append(taken, path+" (foreign-manager symlink)")
				continue
			}
		}
		if !takeover {
			result.OK = false
			result.Detail = DiagUnmanagedConflict + ": " + inPlaceConflictPath(path) + " exists and no marker records it"
			return result
		}
		taken = append(taken, path)
	}
	if len(taken) > 0 {
		sort.Strings(taken)
		result.Notice = "taking over unmanaged " + strings.Join(taken, ", ") + " for " + adapter.ID +
			": native global context files are being replaced by managed ones; backups land in " +
			filepath.Join(native, ".agent-environment-backup") + "/"
	}
	if hint := foreignManagerHint(); hint != "" && len(taken) > 0 {
		result.Warnings = append(result.Warnings, DiagForeignSuspect+": "+hint+" appears to manage this machine and will overwrite managed surfaces on its next apply")
	}
	generation := 0
	if len(want) > 0 {
		backupWant := map[string]bool{}
		for path := range want {
			full, err := managedPath(native, path, false)
			if err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
			state, err := stateread.Lstat(full)
			if err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
			if state.Kind == stateread.KindAbsent {
				continue
			}
			info := state.Info
			if info.Mode().IsRegular() || info.Mode().IsDir() || info.Mode()&os.ModeSymlink != 0 {
				backupWant[path] = true
			}
		}
		if len(backupWant) > 0 {
			generation, err = openBackupWithDirectoryRead(native, "", backupWant, policy.backupReadDirectory)
			if err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
		}
	}
	// Remove recorded files the new profile no longer wants.
	if prior != nil {
		for path := range recorded {
			if !want[path] {
				if err := removeManagedTree(native, path); err != nil {
					return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
				}
			}
		}
	}
	surface := envmarker.Surface{Paths: []string{}, Form: "monolithic"}
	copies := []envmarker.Copy{}
	if written {
		if adapter.ID == "claude_code" {
			if err := atomicManagedFile(native, adapter.Target, document, 0o644); err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
			copies = append(copies, envmarker.Copy{Path: adapter.Target, Reason: envmarker.ReasonClaudeCodeRootContext})
		} else {
			if err := op.capture(storeDocPath(home, profile, adapter.ID, adapter.Target)); err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
			}
			storeFile, err := writeStoreDocument(home, profile, adapter, document)
			if err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
			if err := op.recordPostimages(storeFile); err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
			}
			if err := replaceLink(native, adapter.Target, storeFile); err != nil {
				// Copy fallback uses the same atomic replacement
				// discipline as a linked surface.
				if writeErr := atomicManagedFile(native, adapter.Target, document, 0o644); writeErr != nil {
					return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: writeErr.Error()}
				}
				copies = append(copies, envmarker.Copy{Path: adapter.Target, Reason: envmarker.ReasonSymlinkFallback})
			}
		}
		surface.Paths = []string{adapter.Target}
		surface.ContentSHA256 = func() string {
			digest, _ := contextmaterialize.SurfaceHashWithVersion(map[string][]byte{adapter.Target: document}, lock.ContentHashVersion())
			return digest
		}()
	}
	surface.Copies = &copies
	marker := &envmarker.Marker{
		Version: 1,
		Profile: envmarker.Profile{
			Name: profile, Root: lock.Root, Kind: markerKind(source),
			LockSHA256: strings.TrimPrefix(hash, "sha256:"),
			Source:     markerSource(source), Requirement: markerRequirement(source),
			Directory: source.Directory, SourcePath: markerSourcePath(source),
			ImportedFromNative: source.ImportedFromNative,
		},
		Precedence: envmarker.Precedence{Winner: precedence.Winner, Placement: precedence.Placement},
		Mode:       envmarker.ModeLinked,
		Surfaces:   map[string]envmarker.Surface{},
	}
	if lock.ContentHashVersion() == 2 {
		marker.Version = envmarker.VersionV3
		marker.HashVersion = 2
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
	if written {
		marker.Surfaces[envmarker.SurfaceRootContext] = surface
	}
	for _, skill := range skills {
		if err := publishSkillProjection(op, home, skill); err != nil {
			return EntryResult{Adapter: adapter.ID, Home: native, Detail: err.Error()}
		}
	}
	sort.Strings(skillPaths)
	skillCopies := []envmarker.Copy{}
	for _, path := range skillPaths {
		full, err := managedPath(native, path, false)
		if err != nil {
			return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
		}
		state, err := stateread.Lstat(full)
		if err != nil {
			return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
		}
		if state.Kind == stateread.KindPresent && state.Info != nil && state.Info.IsDir() && state.Info.Mode()&os.ModeSymlink == 0 {
			if err := removeManagedTree(native, path); err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
		}
		if err := replaceLink(native, path, skillLinks[path]); err != nil {
			var unavailable *errSymlinkUnavailable
			if !errors.As(err, &unavailable) {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: fmt.Sprintf("link %s: %v", path, err)}
			}
			if err := removeManagedTree(native, path); err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
			}
			if err := copyTree(skillLinks[path], native, path); err != nil {
				return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: fmt.Sprintf("link %s: %v; copy fallback: %v", path, unavailable, err)}
			}
			skillCopies = append(skillCopies, envmarker.Copy{Path: path, Reason: envmarker.ReasonSymlinkFallback})
		}
	}
	if len(skillPaths) > 0 {
		marker.Surfaces[envmarker.SurfaceSkills] = envmarker.Surface{
			Paths: skillPaths, ContentSHA256: func() string {
				digest, _ := contextmaterialize.SurfaceHashWithVersion(skillHashes, lock.ContentHashVersion())
				return digest
			}(), Copies: &skillCopies,
		}
	}
	payload, err := marker.Marshal()
	if err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
	}
	// The marker is curator-owned state: never follow a link to it either.
	if err := atomicManagedFile(native, envmarker.Name, payload, 0o644); err != nil {
		return EntryResult{Adapter: adapter.ID, Home: native, OK: false, Detail: err.Error()}
	}
	_ = generation
	// Every file the entry replaced was copied into the next backup
	// generation before the first write above (openBackup fails with
	// environment_backup_exists when that generation already exists), so
	// a takeover that reaches this line always has its backup.
	result.OK = true
	return result
}

// removeManagedTree removes a managed surface path without following a
// symlink at the target or in any descendant. Directories are removed only
// after their entries have each passed the same managed-path checks.
func removeManagedTree(root, rel string) error {
	full, err := managedPath(root, rel, false)
	if err != nil {
		return err
	}
	state, err := stateread.Lstat(full)
	if err != nil {
		return err
	}
	if state.Kind == stateread.KindAbsent {
		return nil
	}
	if state.Kind != stateread.KindPresent || state.Info == nil {
		return fmt.Errorf("%s: inspect %s: path state is unreadable", DiagUnmanagedConflict, rel)
	}
	if state.Info.IsDir() && state.Info.Mode()&os.ModeSymlink == 0 {
		listing, err := stateread.ReadDir(full)
		if err != nil || listing.Kind != stateread.KindPresent {
			return fmt.Errorf("%s: inspect directory %s: %v", DiagUnmanagedConflict, rel, err)
		}
		for _, entry := range listing.Entries {
			if err := removeManagedTree(root, managedJoin(rel, entry.Name())); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// openBackup copies every file the operation will replace into the next
// versioned generation and prunes beyond the retention count. A next
// generation that already exists fails with environment_backup_exists.
func openBackup(root, homeRel string, want map[string]bool) (int, error) {
	return openBackupWithDirectoryRead(root, homeRel, want, nil)
}

func openBackupWithDirectoryRead(root, homeRel string, want map[string]bool, readDirectory func(string) (stateread.Directory, error)) (int, error) {
	if readDirectory == nil {
		readDirectory = stateread.ReadDir
	}
	baseRel := managedJoin(homeRel, ".agent-environment-backup")
	base, err := managedDirectory(root, baseRel)
	if err != nil {
		return 0, err
	}
	listing, err := readDirectory(base)
	highest := 0
	if err != nil {
		return 0, err
	}
	if listing.Kind == stateread.KindAbsent {
		return 0, stateread.AbsentError(base)
	}
	for _, entry := range listing.Entries {
		var n int
		if _, err := fmt.Sscanf(entry.Name(), "%d", &n); err == nil && n > highest {
			highest = n
		}
	}
	next := highest + 1
	generationRel := managedJoin(baseRel, fmt.Sprintf("%d", next))
	generation := filepath.Join(base, fmt.Sprintf("%d", next))
	generationState, err := stateread.Lstat(generation)
	if err != nil {
		return 0, err
	}
	if generationState.Kind == stateread.KindPresent && generationState.Info.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("%s: %s", DiagWriteWouldFollowLink, generation)
	} else if generationState.Kind == stateread.KindPresent {
		return 0, fmt.Errorf("%s: generation %d exists", DiagBackupExists, next)
	}
	if _, err := managedDirectory(root, generationRel); err != nil {
		return 0, err
	}
	paths := make([]string, 0, len(want))
	for path := range want {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		sourceRel := managedJoin(homeRel, path)
		full, err := managedPath(root, sourceRel, false)
		if err != nil {
			_ = removeManagedTree(root, generationRel)
			return 0, err
		}
		state, err := stateread.Lstat(full)
		if err != nil {
			_ = removeManagedTree(root, generationRel)
			return 0, err
		}
		if state.Kind == stateread.KindAbsent {
			continue
		}
		targetRel := managedJoin(generationRel, path)
		if state.Kind != stateread.KindPresent || state.Info == nil {
			_ = removeManagedTree(root, generationRel)
			return 0, fmt.Errorf("%s: backup source %s is unreadable", DiagUnmanagedConflict, path)
		}
		info := state.Info
		if !info.Mode().IsRegular() && !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if err := copyManagedEntry(root, sourceRel, targetRel); err != nil {
			_ = removeManagedTree(root, generationRel)
			return 0, err
		}
	}
	pruneBackups(base, highest+1)
	return next, nil
}

// copyManagedEntry backs up a surface without following links. Each source
// read and destination write is confined by managedPath; files and links are
// published through the atomic managed writers.
func copyManagedEntry(root, sourceRel, targetRel string) error {
	source, err := managedPath(root, sourceRel, false)
	if err != nil {
		return err
	}
	state, err := stateread.Lstat(source)
	if err != nil {
		return err
	}
	if state.Kind == stateread.KindAbsent {
		return nil
	}
	if state.Kind != stateread.KindPresent || state.Info == nil {
		return fmt.Errorf("%s: backup source %s is unreadable", DiagUnmanagedConflict, sourceRel)
	}
	info := state.Info
	if info.Mode()&os.ModeSymlink != 0 {
		link, err := stateread.Readlink(source)
		if err != nil || link.Kind != stateread.KindPresent {
			return fmt.Errorf("%s: backup symlink %s cannot be read: %v", DiagUnmanagedConflict, sourceRel, err)
		}
		return atomicManagedLink(root, targetRel, link.Target)
	}
	if info.IsDir() {
		if _, err := managedDirectory(root, targetRel); err != nil {
			return err
		}
		listing, err := stateread.ReadDir(source)
		if err != nil || listing.Kind != stateread.KindPresent {
			return fmt.Errorf("%s: backup directory %s cannot be read: %v", DiagUnmanagedConflict, sourceRel, err)
		}
		for _, entry := range listing.Entries {
			if err := copyManagedEntry(root, managedJoin(sourceRel, entry.Name()), managedJoin(targetRel, entry.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	payload, present, err := readManagedRegular(root, sourceRel)
	if err == nil && !present {
		err = stateread.AbsentError(source)
	}
	if err != nil {
		return err
	}
	return atomicManagedFile(root, targetRel, payload, info.Mode().Perm())
}

// pruneBackups removes the oldest generations beyond the retention count.
// Backups are otherwise never removed: never modified, never collected.
func pruneBackups(base string, newest int) {
	entries, err := os.ReadDir(base)
	if err != nil {
		return
	}
	var generations []int
	for _, entry := range entries {
		var n int
		if _, err := fmt.Sscanf(entry.Name(), "%d", &n); err == nil {
			generations = append(generations, n)
		}
	}
	sort.Ints(generations)
	for len(generations) > BackupRetention {
		oldest := generations[0]
		generations = generations[1:]
		_ = os.RemoveAll(filepath.Join(base, fmt.Sprintf("%d", oldest)))
	}
	_ = newest
}

// writeStoreDocument stores the rendered document for link targets.
func writeStoreDocument(home, profile string, adapter Adapter, document []byte) (string, error) {
	root := ProfilesDir(home)
	rel := filepath.ToSlash(filepath.Join(profile, "rendered", adapter.ID, filepath.FromSlash(adapter.Target)))
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := atomicManagedFile(root, rel, document, 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// replaceLink atomically replaces a managed surface entry with its store link.
func replaceLink(native, rel, storeFile string) error {
	return atomicManagedLink(native, rel, storeFile)
}

// purgeHomes removes the in-place surfaces, markers, and backup generations
// of every home whose marker names profile, and the profile's managed
// homes with their markers and backups after the notice (environments
// §9.2). Retained homes without a profile are orphans env status reports.
func purgeHomes(home, profile string, bindings NativeHomeBindings) error {
	return purgeHomesWithBindings(home, profile, bindings)
}

// splitScope splits a scope key into environment and target.
func splitScope(scope string) (string, string) {
	if rest, ok := strings.CutPrefix(scope, "env:"); ok {
		return rest, ""
	}
	if rest, ok := strings.CutPrefix(scope, "target:"); ok {
		return "", rest
	}
	return "", ""
}

// markerKind maps the install kind onto the marker vocabulary.
func markerKind(source Source) string {
	switch source.Kind {
	case KindGit:
		return KindGit
	case KindPath:
		return KindPath
	default:
		return KindLocal
	}
}

// markerSource renders the core §6.1 canonical source identity for git
// roots (environments §1.3, §8.2). New install records already carry the
// canonical identity; old records carrying a raw URL canonicalize on the
// fly so the next switch heals the marker. A record no boundary accepts
// anymore (such as a pre-rejection file:// remote) passes through as
// written: no valid marker shape exists for it, and such records can only
// predate the rejection.
func markerSource(source Source) string {
	if source.Kind != KindGit {
		return ""
	}
	if source.Git == "" {
		return ""
	}
	canonical, err := canonicalGit(source.Git)
	if err != nil || canonical == "" {
		return source.Git
	}
	return canonical
}

// markerRequirement renders the declared requirement as written.
func markerRequirement(source Source) *envmarker.Requirement {
	if source.Kind != KindGit {
		return nil
	}
	requirement := &envmarker.Requirement{}
	switch {
	case source.Req.Range != "":
		requirement.Range = source.Req.Range
	case source.Req.Tag != "":
		requirement.Tag = source.Req.Tag
	default:
		requirement.Revision = source.Req.Revision
	}
	return requirement
}

// markerSourcePath records a path operand exactly as supplied: informative
// provenance whose bytes never enter any identity.
func markerSourcePath(source Source) string {
	if source.Kind == KindPath {
		return source.Path
	}
	return ""
}

// resolvedOf rebuilds the store lookup of a lock member.
func resolvedOf(member contextlock.Member) contextresolve.Resolved {
	return contextresolve.Resolved{
		Kind: member.Kind, Name: member.Name, Source: member.Source,
		Directory: member.Directory, Commit: member.Commit, StateHash: member.StateHash,
	}
}

// _ keeps identifiers referenced for the scope-key grammar.
var _ = identifiers.Valid

// _ keeps contextstore referenced for entry reuse checks.
var _ = contextstore.Exists
