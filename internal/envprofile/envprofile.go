// Package envprofile manages installed context profiles (environments
// §9.2, manager profile §12.3): the profile store below the manager home,
// installation from git and path sources through joint resolution and the
// always-strict audit, lock publication, and the builtin local default
// profile that carries the migrated global scope (environments §9.4).
//
// Switching itself (linked materialization, backups, the marker, current
// pointers) lives in switch.go; the resolution source over git caches and
// path directories lives in gitsource.go.
//
// Machine overlays come from the policy's per-profile declarations
// (manager-config schema 2 via PolicyFromConfig) and join the closure
// beside the root; Direct is empty because live direct declarations
// (`global add`/`remove` writing into the lock) await the skill pipeline of
// a later stage. The §9.4 migration freezes the global
// skill set at migration time into the default lock instead — git tag and
// revision declarations only, since a skill member pins a commit with its
// source and branch-pinned or local skills have no representable pin here;
// live direct declarations (`global add`/`remove` writing into the lock)
// await the machine-config surface and skill pipeline of a later stage;
// scoped secret-material waivers (secret_material_waivers) have no
// machine-config surface yet, so the audit runs with no waivers; precedence
// is the default pair (higher-weight, winner-last).
package envprofile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/audit"
	"github.com/relux-works/curator-rs/internal/capabilities"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/contextaudit"
	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/contextmaterialize"
	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/contextresolve"
	"github.com/relux-works/curator-rs/internal/contextstore"
	"github.com/relux-works/curator-rs/internal/envauthority"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/gitops"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/identity"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/opaquescan"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/skillruntime"
	"github.com/relux-works/curator-rs/internal/skillspec"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// Diagnostics (environments §1.1, §2.1, §9.7, manager profile §12.3).
const (
	DiagNameTaken                       = "profile_name_taken"
	DiagRefConflict                     = "profile_install_ref_conflict"
	DiagSourceInvalid                   = "profile_source_invalid"
	DiagPathMissing                     = "profile_source_path_missing"
	DiagPathUnreadable                  = "profile_source_path_unreadable"
	DiagUpdateBlocked                   = "profile_update_blocked"
	DiagSystemDeltaConfirmationRequired = "profile_update_confirmation_required"
	DiagInUse                           = "profile_in_use"
	DiagNotFound                        = "profile_not_found"
	DiagImportNameTaken                 = "profile_import_name_taken"
	DiagAdapterRuntimeMissing           = "adapter_runtime_missing"
	// DiagLockUnavailable reports that the manager-home mutation lock
	// could not be acquired within the bounded wait (manager §2.5).
	DiagLockUnavailable = "environment_lock_unavailable"
	// DiagAllowlistEmpty warns that the MCP package allowlist is empty,
	// so every declaration package in the closure is admitted
	// (environments §2.1, §2.2). It never fails the operation.
	DiagAllowlistEmpty = "mcp_package_allowlist_empty"
)

// Source kinds (environments §1).
const (
	KindGit   = "git"
	KindPath  = "path"
	KindLocal = "local"
)

// DefaultProfile is the builtin local profile (environments §9.4).
const DefaultProfile = "default"

// Requirement is the declared root requirement as written.
type Requirement struct {
	Range    string `json:"range,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Revision string `json:"revision,omitempty"`
}

// Form names the requirement form: "range", "tag", or "revision".
func (r Requirement) Form() string {
	switch {
	case r.Range != "":
		return "range"
	case r.Tag != "":
		return "tag"
	default:
		return "revision"
	}
}

// Source is the install record of one profile. ImportedFromNative marks a
// path profile reassembled by the section 9.6 onboarding import; its
// environment markers record imported_from_native.
type Source struct {
	Kind               string      `json:"kind"`
	Git                string      `json:"git,omitempty"`
	Path               string      `json:"path,omitempty"`
	Directory          string      `json:"directory,omitempty"`
	Req                Requirement `json:"requirement"`
	ImportedFromNative bool        `json:"imported_from_native,omitempty"`
}

// ProfilesDir is the profile store below the manager home.
func ProfilesDir(home string) string { return filepath.Join(home, "profiles") }

// ProfileDir is one profile's directory.
func ProfileDir(home, name string) string { return filepath.Join(ProfilesDir(home), name) }

// CurrentFile records the machine current profile name.
func CurrentFile(home string) string { return filepath.Join(ProfilesDir(home), "current") }

// ScopedDir records per-scope current profiles.
func ScopedDir(home string) string { return filepath.Join(ProfilesDir(home), "scoped") }

// scopeFileName encodes a scope key (environments §9.3, e.g.
// "env:codex_cli") into a scope-record filename. The colon the key
// vocabulary mandates is a reserved filename character on Windows, so a
// literal scope key cannot name a file there and every scoped switch fails
// with profile_use_partial; the encoding keeps the key intact for every
// reader. Percent escapes first, so the mapping is one-to-one in both
// directions.
func scopeFileName(scope string) string {
	return strings.ReplaceAll(strings.ReplaceAll(scope, "%", "%25"), ":", "%3A")
}

// scopeKeyName decodes a scope-record filename back to its scope key.
// Filenames written before the encoding (a literal "env:<id>") carry no
// escape and decode to themselves, so manager homes created where a colon
// is a legal filename keep reading.
func scopeKeyName(name string) string {
	return strings.ReplaceAll(strings.ReplaceAll(name, "%3A", ":"), "%25", "%")
}

func sourcePath(home, name string) string {
	return filepath.Join(ProfileDir(home, name), "source.json")
}
func lockPath(home, name string) string { return filepath.Join(ProfileDir(home, name), "lock.json") }

// prevLockPath is the retained previous lock an update keeps beside the
// new one until garbage collection drops it (environments §9.2).
func prevLockPath(home, name string) string {
	return filepath.Join(ProfileDir(home, name), "lock.prev.json")
}

// Info is one installed or listed profile. Warnings carries the
// non-blocking audit findings of the install or update that produced it:
// context-system-module-present, mcp_command_unresolved, unmatched
// waivers, and mcp_package_allowlist_empty. Surfacing carries the §2.3
// declaration rows for the resolved MCP set, one row per line without
// the LF, computed after the audit gate passed — unless the caller
// passed a surfacing sink, in which case the rows were already printed
// at the §2.3 emission point and Surfacing is empty. Activation carries
// the per-adapter results of the §9.2 switch an install activation
// performed, if any.
type Info struct {
	Name       string
	Source     Source
	Lock       *contextlock.Lock
	LockHash   string
	Current    bool
	ScopedFor  []string
	Warnings   []string
	Delta      []string
	Surfacing  []string
	Activation []EntryResult
	// ActivationAttempted distinguishes a post-publication activation failure
	// from a preflight or install failure so the CLI can report durable state.
	ActivationAttempted bool
}

// validProfileName reports whether name may be installed.
func validProfileName(name string) bool { return identifiers.Valid(name) }

// readSource loads a profile's install record.
func readSource(home, name string) (Source, error) {
	return readSourceWith(home, name, stateread.ReadRegularFile)
}

func readSourceWith(home, name string, read func(string) (stateread.File, error)) (Source, error) {
	path := sourcePath(home, name)
	result, err := read(path) // #nosec G304 -- profile name validated by callers
	if err != nil {
		return Source{}, err
	}
	if result.Kind == stateread.KindAbsent {
		return Source{}, fmt.Errorf("%s: %w: no installed profile %q", DiagNotFound, stateread.AbsentError(path), name)
	}
	payload := result.Bytes
	if err := protocoljson.Validate(payload); err != nil {
		return Source{}, fmt.Errorf("%s: %w: profile %q source is malformed: %v", DiagSourceInvalid, stateread.UnusableError(path, err), name, err)
	}
	var source Source
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	if err := decoder.Decode(&source); err != nil {
		return Source{}, fmt.Errorf("%s: %w: profile %q source is malformed: %v", DiagSourceInvalid, stateread.UnusableError(path, err), name, err)
	}
	return source, nil
}

func isStateAbsent(err error) bool {
	var stateErr *stateread.Error
	return errors.As(err, &stateErr) && stateErr.Kind == stateread.KindAbsent
}

// marshalSource renders a profile's install record. Records reach the
// manager home only through the operation journal (op.publish), never by
// direct write.
func marshalSource(source Source) ([]byte, error) {
	payload, err := json.MarshalIndent(source, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

// readLock loads a profile's lock and hash.
func readLock(home, name string) (*contextlock.Lock, string, error) {
	return readLockWith(home, name, stateread.ReadRegularFile)
}

func readLockWith(home, name string, readRegularFile func(string) (stateread.File, error)) (*contextlock.Lock, string, error) {
	lock, hash, err := contextlock.ReadWith(lockPath(home, name), readRegularFile)
	if err != nil && !isStateAbsent(err) {
		return nil, "", fmt.Errorf("%s: profile %q lock cannot be trusted: %w", envregistry.DiagStoreUntrusted, name, err)
	}
	return lock, hash, err
}

// List returns every installed profile with its lock and currency. The
// machine gates come from the process configuration (see loadMachinePolicy);
// callers operating on any other manager home must use ListWithPolicy.
func List(home string) ([]Info, error) {
	policy, err := loadMachinePolicy()
	if err != nil {
		return nil, err
	}
	return ListWithPolicy(home, policy)
}

// ListWithPolicy reports installed profiles without initializing the builtin.
// Its policy argument is retained for the existing caller contract; listing
// does not apply source-signature policy to installed profile records.
func ListWithPolicy(home string, _ Policy) ([]Info, error) {
	// Reads neither acquire the mutation lock nor replay pending journals.
	if err := envauthority.Validate(home); err != nil {
		return nil, err
	}
	return listReadOnly(home)
}

// listReadOnly reports installed records without initializing the builtin.
func listReadOnly(home string) ([]Info, error) {
	listing, err := stateread.ReadDir(ProfilesDir(home))
	if err != nil {
		return nil, err
	}
	if listing.Kind == stateread.KindAbsent {
		return nil, nil
	}
	machine, err := Current(home)
	if err != nil {
		return nil, err
	}
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, entry := range listing.Entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !validProfileName(name) {
			continue
		}
		sourceState, err := stateread.Stat(sourcePath(home, name))
		if err != nil {
			return nil, fmt.Errorf("profile %q: %v", name, err)
		}
		if sourceState.Kind == stateread.KindAbsent {
			continue // reserved state (scoped/) is not a profile
		}
		source, err := readSource(home, name)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %v", name, err)
		}
		lock, hash, err := readLock(home, name)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %v", name, err)
		}
		info := Info{Name: name, Source: source, Lock: lock, LockHash: hash, Current: machine == name}
		for scope, current := range scoped {
			if current == name {
				info.ScopedFor = append(info.ScopedFor, scope)
			}
		}
		sort.Strings(info.ScopedFor)
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Current returns the machine current profile name, or "" when none is set.
func Current(home string) (string, error) {
	result, err := stateread.ReadFile(CurrentFile(home)) // #nosec G304 -- manager home path
	if err != nil {
		return "", err
	}
	if result.Kind == stateread.KindAbsent {
		return "", nil
	}
	return strings.TrimSpace(string(result.Bytes)), nil
}

// SetCurrent records the machine current profile.
func SetCurrent(home, name string) error {
	if err := skillruntime.RefuseUnadmitted(home); err != nil {
		return err
	}
	if err := envauthority.Validate(home); err != nil {
		return err
	}
	if err := os.MkdirAll(ProfilesDir(home), 0o755); err != nil {
		return err
	}
	return os.WriteFile(CurrentFile(home), []byte(name+"\n"), 0o644)
}

// ScopedCurrents returns the per-scope current map (scope key to profile).
// Record filenames decode through scopeKeyName; when a pre-encoding
// literal record and its encoded successor both exist, the encoded record
// wins — a new write always supersedes the stale spelling.
func ScopedCurrents(home string) (map[string]string, error) {
	out := map[string]string{}
	listing, err := stateread.ReadDir(ScopedDir(home))
	if err != nil {
		return nil, err
	}
	if listing.Kind == stateread.KindAbsent {
		return out, nil
	}
	for _, entry := range listing.Entries {
		if entry.IsDir() {
			continue
		}
		path := filepath.Join(ScopedDir(home), entry.Name())
		result, err := stateread.ReadFile(path) // #nosec G304 -- scoped key file
		if err != nil {
			return nil, err
		}
		if result.Kind == stateread.KindAbsent {
			return nil, stateread.AbsentError(path)
		}
		key := scopeKeyName(entry.Name())
		if _, seen := out[key]; seen && entry.Name() != scopeFileName(key) {
			continue
		}
		out[key] = strings.TrimSpace(string(result.Bytes))
	}
	return out, nil
}

// SetScoped records (or with clear=true, drops) a scope's current profile.
func SetScoped(home, scope, name string, clearScope bool) error {
	if err := envauthority.Validate(home); err != nil {
		return err
	}
	file := filepath.Join(ScopedDir(home), scopeFileName(scope))
	if clearScope {
		err := os.Remove(file)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		// A pre-encoding literal record superseded by the encoded one
		// must not resurrect the scope: drop it best-effort. It can only
		// exist where a colon is a legal filename, so any error here is
		// not the record's absence on this platform — but the encoded
		// record above is authoritative, and a stale scratch-home file
		// must never fail a clear.
		if legacy := filepath.Join(ScopedDir(home), scope); legacy != file {
			_ = os.Remove(legacy)
		}
		return nil
	}
	if err := os.MkdirAll(ScopedDir(home), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(name+"\n"), 0o644); err != nil {
		return err
	}
	if legacy := filepath.Join(ScopedDir(home), scope); legacy != file {
		_ = os.Remove(legacy)
	}
	return nil
}

// InUseByAnyScope reports whether name is current in any scope.
func InUseByAnyScope(home, name string) (bool, error) {
	machine, err := Current(home)
	if err != nil {
		return false, err
	}
	if machine == name {
		return true, nil
	}
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return false, err
	}
	for _, current := range scoped {
		if current == name {
			return true, nil
		}
	}
	return false, nil
}

// Policy carries the machine gates for profile operations (environments
// §9.1, §12.1): the core §6.1 source allowlist for git members, the MCP
// package allowlist for mcp members, the audit revocations, the
// overlays_allowed composition policy, the per-profile overlay declarations,
// and the precedence primitives. An empty allowlist permits every
// identity (core §6.1); revocation and the audit canary always block
// regardless of any enabled flag — an advisory profile install does not
// exist.
type Policy struct {
	// Zero retains the default local-verification baseline for API callers.
	StartupVerificationLevel int
	AllowedSources           []string
	MCPAllowlist             []string
	SourceSigners            map[string][]contextresolve.Signer
	RequireSourceSigners     bool
	Revocations              []string
	SecurityPosture          string
	PassableEnvNames         []string
	PassableEnvNamesSet      bool
	// OverlaysAllowed is the effective §12.1 composition policy: false
	// empties every overlay list at resolution (environments §12.2).
	OverlaysAllowed bool
	// Overlays are the machine overlay declarations per installed profile
	// (environments §6); they join the closure beside the root. A nil map
	// declares none.
	Overlays map[string][]OverlaySpec
	// OverlayDefaultWeight is the machine overlay_default_weight knob
	// (environments §12.1, default 1000).
	OverlayDefaultWeight int64
	// PrecedenceWinner and PrecedencePlacement are the section 6 pair of
	// independent primitives; empty means the pair default
	// (higher-weight, winner-last).
	PrecedenceWinner    string
	PrecedencePlacement string
	// RequireCurrent is the effective §12.1 require_current_profile knob:
	// nil means no requirement. RequireCurrentLocked reports whether the
	// system file locks the key (manager §1); only a locked requirement
	// refuses a machine-scope switch (environments §12.2).
	RequireCurrent       *string
	RequireCurrentLocked bool
	// TransitiveSystemModules is the effective §12.1 admission policy:
	// drop (default) or error. "" selects the drop default, so the zero
	// Policy resolves exactly like an unconfigured machine.
	TransitiveSystemModules string
	// SystemModuleWaivers admits transitive packages' system modules by
	// name (environments §3, §12.1).
	SystemModuleWaivers []SystemModuleWaiver
	// SecretWaivers are scoped to both the member pin and its state-hash
	// framing version. A legacy v1 waiver cannot clear a v2 state finding.
	SecretWaivers []contextaudit.Waiver
	// Takeover is the explicit section 9.5 takeover flag carried by a
	// mutating operation (profile install, use, update, sync, env resolve
	// --repair): with it the operation backs up and takes over the
	// unmanaged files it would write, with the replace notice; without it
	// the operation fails rather than overwrite. It is operation-scoped
	// and never set from machine configuration.
	Takeover bool
	// backupReadDirectory injects a stale backup listing for collision tests.
	// Production leaves it nil and reads the actual directory.
	backupReadDirectory func(string) (stateread.Directory, error)
}

// checkHardenedProfileMutation enforces the hardened install/update
// refusals before an operation takes its mutation lock or resolves sources.
func (p Policy) checkHardenedProfileMutation() error {
	if err := config.CheckSecurityPostureSourceAllowlist(p.SecurityPosture, p.AllowedSources); err != nil {
		return err
	}
	return p.checkHardenedPassthrough()
}

// checkHardenedPassthrough refuses only the explicit unbounded choice. An
// absent knob continues to follow the shipped S4 profile.
func (p Policy) checkHardenedPassthrough() error {
	return config.CheckSecurityPosturePassableEnv(p.SecurityPosture, p.PassableEnvNames, p.PassableEnvNamesSet)
}

func (p Policy) checkHardenedMCP(lock *contextlock.Lock) error {
	declarationsPresent := false
	for _, member := range lock.Members {
		if member.Kind == contextlock.KindMCP {
			declarationsPresent = true
			break
		}
	}
	return config.CheckSecurityPostureMCPAllowlist(p.SecurityPosture, p.MCPAllowlist, declarationsPresent)
}

// OverlaySpec is one machine overlay declaration for a profile
// (environments §6, §12.1): a git source with a range or exact form, or a
// path source with no form, an optional directory within a git snapshot,
// and an optional machine-assigned weight (nil takes the default).
type OverlaySpec struct {
	Source    string
	Range     string
	Tag       string
	Revision  string
	Directory string
	Weight    *int64
}

// SystemModuleWaiver is one effective system_module_waivers entry
// (environments §12.1): the admitted package name with the operator's
// reason.
type SystemModuleWaiver struct {
	Package string
	Reason  string
}

// ForbidsOverlays reports whether the composition policy empties every
// overlay list (environments §12.2).
func (p Policy) ForbidsOverlays() bool { return !p.OverlaysAllowed }

// EffectiveOverlays returns the overlay declarations for profile after the
// §12.2 composition policy: a forbidding policy empties every list, so
// resolution joins the root alone.
func (p Policy) EffectiveOverlays(profile string) []OverlaySpec {
	if p.ForbidsOverlays() {
		return nil
	}
	return p.Overlays[profile]
}

// Precedence returns the effective section 6 precedence pair, defaulting
// each primitive independently to the §12.1 default.
func (p Policy) Precedence() contextmaterialize.Precedence {
	precedence := contextmaterialize.DefaultPrecedence
	if p.PrecedenceWinner != "" {
		precedence.Winner = p.PrecedenceWinner
	}
	if p.PrecedencePlacement != "" {
		precedence.Placement = p.PrecedencePlacement
	}
	return precedence
}

// Admission returns the effective §3 system-module admission policy: the
// transitive_system_modules value with the waived package names.
func (p Policy) Admission() contextmaterialize.Admission {
	admission := contextmaterialize.Admission{Transitive: p.TransitiveSystemModules}
	if len(p.SystemModuleWaivers) > 0 {
		admission.Waivers = map[string]bool{}
		for _, waiver := range p.SystemModuleWaivers {
			admission.Waivers[waiver.Package] = true
		}
	}
	return admission
}

// CheckMachineUse enforces a locked require_current_profile at the §9.2
// machine-scope switch itself (environments §12.2, manager §1): with the
// key locked to a profile name, a machine-scope switch to any other
// profile is a configuration error. A scoped switch, an unlocked knob,
// and the required profile itself carry no refusal. Every path that
// reaches the machine-scope switch — profile use (clear or not), install
// --use, import --use, and resync — funnels through the single gate in
// useLocked. Install and import reach this gate only when their explicit
// --use option was supplied.
func (p Policy) CheckMachineUse(name string) error {
	if p.RequireCurrent == nil || *p.RequireCurrent == name {
		return nil
	}
	if !p.RequireCurrentLocked {
		return nil
	}
	return fmt.Errorf("environments.require_current_profile: profile use of %q is refused: the system configuration requires current profile %q", name, *p.RequireCurrent)
}

// PolicyFromConfig derives the profile machine gates from the loaded
// machine configuration (environments §9.1, §12.1): the core §6.1 source
// allowlist, the MCP package allowlist, and the audit revocations. The CLI
// calls this on its already-loaded cfg — which carries the system overlay
// with its locked keys and the CURATOR_CONFIG override — and threads the
// result into every profile operation, so the builtin default migration
// below enforces exactly the same gates as Install and Update. The
// migration path must never re-parse configuration into a weaker copy.
func PolicyFromConfig(cfg *config.Config) Policy {
	if cfg == nil {
		return Policy{OverlaysAllowed: true, OverlayDefaultWeight: config.DefaultOverlayWeight}
	}
	policy := Policy{
		StartupVerificationLevel: cfg.StartupVerification.Level,
		AllowedSources:           cfg.AllowedSources,
		MCPAllowlist:             cfg.Env.MCPPackageAllowlist,
		SourceSigners:            make(map[string][]contextresolve.Signer, len(cfg.Env.SourceSigners)),
		RequireSourceSigners:     cfg.Env.RequireSourceSigners,
		Revocations:              cfg.Audit.Revocations,
		SecurityPosture:          cfg.EffectiveSecurityPosture(),
		PassableEnvNames:         cfg.Env.PassableEnvNames,
		PassableEnvNamesSet:      cfg.Env.PassableEnvNamesSet,
		OverlaysAllowed:          cfg.Env.OverlaysAllowed,
		OverlayDefaultWeight:     int64(cfg.Env.OverlayDefaultWeight),
		PrecedenceWinner:         cfg.Env.Precedence.Winner,
		PrecedencePlacement:      cfg.Env.Precedence.Placement,
		RequireCurrent:           cfg.Env.RequireCurrent,
		RequireCurrentLocked:     cfg.Locked["environments.require_current_profile"],
		TransitiveSystemModules:  cfg.Env.TransitiveSystemModules,
	}
	for source, signers := range cfg.Env.SourceSigners {
		policy.SourceSigners[source] = make([]contextresolve.Signer, 0, len(signers))
		for _, signer := range signers {
			policy.SourceSigners[source] = append(policy.SourceSigners[source], contextresolve.Signer{
				Type: signer.Type, Key: signer.Key, Fingerprint: signer.Fingerprint,
			})
		}
	}
	for _, waiver := range cfg.Env.SystemModuleWaivers {
		policy.SystemModuleWaivers = append(policy.SystemModuleWaivers,
			SystemModuleWaiver{Package: waiver.Package, Reason: waiver.Reason})
	}
	for _, waiver := range cfg.Env.SecretWaivers {
		hashVersion := hashing.VersionV1
		if waiver.HashVersion == 2 {
			hashVersion = hashing.VersionV2
		}
		policy.SecretWaivers = append(policy.SecretWaivers, contextaudit.Waiver{
			Pin: waiver.Pin, HashVersion: hashVersion,
			File: waiver.File, Span: waiver.Span, Reason: waiver.Reason,
		})
	}
	if len(cfg.Env.Overlays) > 0 {
		policy.Overlays = map[string][]OverlaySpec{}
		for profile, list := range cfg.Env.Overlays {
			specs := make([]OverlaySpec, 0, len(list))
			for _, decl := range list {
				spec := OverlaySpec{
					Source: decl.Source, Range: decl.Range, Tag: decl.Tag,
					Revision: decl.Revision, Directory: decl.Directory,
				}
				if decl.Weight != nil {
					weight := int64(*decl.Weight)
					spec.Weight = &weight
				}
				specs = append(specs, spec)
			}
			policy.Overlays[profile] = specs
		}
	}
	return policy
}

// InstallOptions selects the source of one installation.
type InstallOptions struct {
	Operand   string
	Directory string
	Range     string
	Tag       string
	Revision  string
	As        string
	Use       bool
	Replace   bool
	Resolve   bool
	Policy    Policy
	// ConfirmSystemDelta acknowledges a trigger during reinstall of an
	// existing profile (§9.2).
	ConfirmSystemDelta bool
	// WarningSink receives operation warnings before a confirmation gate or
	// lock publication, preserving §9.2 output order.
	WarningSink io.Writer
	// Imported marks an installation reassembled by the section 9.6
	// onboarding import: the install record and the environment markers
	// carry imported_from_native. Only the import sets it.
	Imported bool
	// SurfacingSink receives the §2.3 declaration rows at the required
	// emission point: after the audit gate passes and before the lock
	// is published or any surface is (re-)materialized. A nil sink
	// keeps the rows in Info.Surfacing; a set sink prints them during
	// the operation and Info.Surfacing stays empty, so the rows print
	// exactly once. Emission never fails the operation.
	SurfacingSink io.Writer
}

// Install installs one root context package as a profile: it resolves the
// closure, audits every member always-strict, writes the lock, and installs
// every member's store entry. A git operand takes at most one requirement
// flag (default range latest); a path operand takes none and no directory.
//
// Activation on install follows explicit intent: only Use performs the
// §9.2 switch. Install attempts every entry, reports per-adapter results in
// Info.Activation, and records the new current only when the whole scope
// materialized. A failed activation rolls back adapter homes/current markers
// while keeping the installed registration and lock.
//
// Install holds the manager-home mutation lock and publishes its records
// through the operation journal (see lock.go).
func Install(home string, options InstallOptions) (Info, bool, bool, error) {
	if options.Use {
		if err := requireAdapterRuntimes(home, "", ""); err != nil {
			return Info{}, false, false, err
		}
	}
	if options.As != "" {
		if err := refusePreparedSkillPlanAdoption(home, options.As); err != nil {
			return Info{}, false, false, err
		}
	}
	if err := options.Policy.checkHardenedProfileMutation(); err != nil {
		return Info{}, false, false, err
	}
	op, err := beginOperationValidated(home, func() error {
		if !options.Use {
			return nil
		}
		return requireAdapterRuntimes(home, "", "")
	})
	if err != nil {
		return Info{}, false, false, err
	}
	defer func() { _ = op.close() }()
	return installLocked(op, home, options)
}

// installLocked installs under the held operation lock.
func installLocked(op *operation, home string, options InstallOptions) (Info, bool, bool, error) {
	kind := installOperandKind(options.Operand)
	if kind == identity.SourceInvalid {
		return Info{}, false, false, sourceKindRefusal("operand", options.Operand)
	}
	isPath := kind == identity.SourcePath
	if isPath && (options.Range != "" || options.Tag != "" || options.Revision != "" || options.Directory != "") {
		return Info{}, false, false, fmt.Errorf("%s: a path operand takes no requirement flag or --directory", DiagRefConflict)
	}
	forms := 0
	for _, flag := range []string{options.Range, options.Tag, options.Revision} {
		if flag != "" {
			forms++
		}
	}
	if !isPath && forms > 1 {
		return Info{}, false, false, fmt.Errorf("%s: at most one of --range, --tag, --revision", DiagRefConflict)
	}
	pathProfile := ""
	if isPath {
		if err := validatePathPackageDirectory(options.Operand); err != nil {
			return Info{}, false, false, err
		}
		manifest, err := contextpkg.LoadManifest(options.Operand)
		if err != nil {
			return Info{}, false, false, pathManifestDiag(options.Operand, err)
		}
		if err := refusePathMCPDeclaration(options.Operand, manifest.Name); err != nil {
			return Info{}, false, false, err
		}
		pathProfile = options.As
		if pathProfile == "" {
			pathProfile = manifest.Name
		}
		if !validProfileName(pathProfile) {
			return Info{}, false, false, fmt.Errorf("%s: profile name %q is not a portable identifier", DiagSourceInvalid, pathProfile)
		}
		if err := preflightPathOverlayDeclarations(pathProfile, options.Policy); err != nil {
			return Info{}, false, false, err
		}
	}
	if pathProfile != DefaultProfile {
		if err := preflightPathOverlayDeclarations(DefaultProfile, options.Policy); err != nil {
			return Info{}, false, false, err
		}
	}
	if err := ensureDefault(op, home, options.Policy); err != nil {
		return Info{}, false, false, err
	}
	var (
		source  Source
		input   contextresolve.Input
		manager *gitManager
		name    string
	)
	if isPath {
		if err := validatePathPackageDirectory(options.Operand); err != nil {
			return Info{}, false, false, err
		}
		manifest, err := contextpkg.LoadManifest(options.Operand)
		if err != nil {
			return Info{}, false, false, pathManifestDiag(options.Operand, err)
		}
		if err := refusePathMCPDeclaration(options.Operand, manifest.Name); err != nil {
			return Info{}, false, false, err
		}
		name = options.As
		if name == "" {
			name = manifest.Name
		}
		state, err := stateForPath(home, manifest.Name, options.Operand)
		if err != nil {
			return Info{}, false, false, err
		}
		source = Source{Kind: KindPath, Path: options.Operand, ImportedFromNative: options.Imported}
		input = contextresolve.Input{
			Root:      contextresolve.Requirement{Kind: contextlock.KindContext, Name: manifest.Name},
			RootState: state,
		}
	} else {
		manager = newGitManager(home).withPolicy(options.Policy)
		requirement := Requirement{Range: options.Range, Tag: options.Tag, Revision: options.Revision}
		if requirement.Range == "" && requirement.Tag == "" && requirement.Revision == "" {
			requirement.Range = "latest"
		}
		canonicalOperand, err := canonicalGit(options.Operand)
		if err != nil {
			return Info{}, false, false, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
		source = Source{Kind: KindGit, Git: canonicalOperand, Directory: options.Directory, Req: requirement}
		resolved, rootName, err := manager.rootInput(options.Operand, options.Directory, requirement)
		if err != nil {
			return Info{}, false, false, err
		}
		name = options.As
		if name == "" {
			name = rootName
		}
		input = resolved
	}
	if !validProfileName(name) {
		return Info{}, false, false, fmt.Errorf("%s: profile name %q is not a portable identifier", DiagSourceInvalid, name)
	}
	prior, priorErr := readSource(home, name)
	if priorErr != nil && !isStateAbsent(priorErr) {
		return Info{}, false, false, priorErr
	}
	var replacedOldLock *contextlock.Lock
	if priorErr == nil {
		// Re-installing an installed source with the same requirement
		// re-resolves and is reported as an update; a different source
		// under the same name is taken unless Replace is set.
		if prior == source {
			if isPath {
				return reinstallPathLocked(op, home, name, source, input, options)
			}
			info, moved, err := updateLocked(op, home, name, options.Policy, options.SurfacingSink, options.WarningSink, options.ConfirmSystemDelta, nil, nil, manager.fetchRaw, options.Resolve)
			if err != nil {
				return Info{}, false, false, err
			}
			if options.Use {
				return activateReinstall(op, home, name, info.Source, info.Lock, info.LockHash, info.Warnings, info.Surfacing, options.Policy)
			}
			if options.Resolve {
				_, _ = syncManagedProfileWithOperation(home, name, options.Policy, envregistry.DefaultMachineConfig(), nil, op)
			}
			info = withNoUseRuntimeWarnings(home, info, options.WarningSink)
			info = withStaleCurrentWarning(home, name, moved && !options.Resolve, info, options.WarningSink)
			return info, false, true, nil
		}
		if options.Replace && !isPath && prior.Kind == KindGit && prior.Git == source.Git && prior.Directory == source.Directory {
			req := source.Req
			info, moved, err := updateLocked(op, home, name, options.Policy, options.SurfacingSink, options.WarningSink, options.ConfirmSystemDelta, nil, &req, manager.fetchRaw, options.Resolve)
			if err != nil {
				return Info{}, false, false, err
			}
			if options.Use {
				return activateReinstall(op, home, name, info.Source, info.Lock, info.LockHash, info.Warnings, info.Surfacing, options.Policy)
			}
			if options.Resolve {
				_, _ = syncManagedProfileWithOperation(home, name, options.Policy, envregistry.DefaultMachineConfig(), nil, op)
			}
			info = withNoUseRuntimeWarnings(home, info, options.WarningSink)
			info = withStaleCurrentWarning(home, name, moved && !options.Resolve, info, options.WarningSink)
			return info, false, true, nil
		}
		if !options.Replace {
			return Info{}, false, false, fmt.Errorf("%s: profile %q is already installed", DiagNameTaken, name)
		}
		replacedOldLock, _, _ = readLock(home, name)
	}
	if manager == nil {
		manager = newGitManager(home).withPolicy(options.Policy)
	}
	// New installs acquire absent exact dependency pins. Explicit path
	// reinstalls enable the same operation-local behavior below; update and
	// pinned Resolve/repair retain their existing fetch contracts.
	// This manager is operation-local and the Install operation lock is held.
	manager.missingPins = make(map[string]bool)
	// Machine overlays join the closure beside the root and resolve jointly
	// with it (environments §6); a forbidding composition policy resolves
	// the root alone.
	overlays, err := resolveOverlays(home, manager, name, options.Policy)
	if err != nil {
		return Info{}, false, false, err
	}
	input.Overlays = overlays
	input.MCPAllowlist = options.Policy.MCPAllowlist
	input.Precedence = contextlock.Precedence{Winner: options.Policy.Precedence().Winner, Placement: options.Policy.Precedence().Placement}
	overlayInputDefaults(&input, options.Policy)
	result, err := contextresolve.Resolve(manager, input)
	if err != nil {
		return Info{}, false, false, err
	}
	if err := prepareStartupEvidence(home, manager, result, options.Policy); err != nil {
		return Info{}, false, false, err
	}
	if err := options.Policy.checkHardenedMCP(result.Lock); err != nil {
		return Info{}, false, false, err
	}
	warnings := resolutionWarnings(result)
	auditWarnings, err := auditAndStore(home, manager, result, options.Policy)
	if err != nil {
		return Info{}, false, false, err
	}
	warnings = append(warnings, auditWarnings...)
	if err := checkAdmissionPrePublish(home, manager, result, options.Policy); err != nil {
		return Info{}, false, false, err
	}
	// Environments §9.1: after the audit gate passes and before the lock
	// is published, surface the resolved MCP set (§2.3) and warn when
	// the MCP package allowlist is empty. Neither fails the install.
	surfacing, unreadable := surfacingRows(home, manager, result.Lock)
	warnings = append(warnings, unreadable...)
	if warning := AllowlistEmptyWarning(options.Policy.MCPAllowlist); warning != "" {
		warnings = append(warnings, warning)
	}
	// The §2.3 emission point: the rows print before the lock is
	// published or any surface is (re-)materialized below — even when
	// publication or activation later fails.
	surfacing = carrySurfacing(options.SurfacingSink, surfacing)
	writeUpdateWarnings(options.WarningSink, "", warnings)
	sourcePayload, err := marshalSource(source)
	if err != nil {
		return Info{}, false, false, err
	}
	canonical, err := result.Lock.Canonical()
	if err != nil {
		return Info{}, false, false, err
	}
	records := map[string][]byte{sourcePath(home, name): sourcePayload, lockPath(home, name): canonical}
	if replacedOldLock != nil {
		if oldCanonical, oldErr := replacedOldLock.Canonical(); oldErr == nil {
			records[prevLockPath(home, name)] = oldCanonical
		}
	}
	if err := op.publish(records); err != nil {
		return Info{}, false, false, err
	}
	hash := contextlock.HashBytes(canonical)
	if options.Resolve {
		_ = resyncCurrentScopes(op, home, name, options.Policy)
		_, _ = syncManagedProfileWithOperation(home, name, options.Policy, envregistry.DefaultMachineConfig(), nil, op)
	}
	machine, err := Current(home)
	if err != nil {
		return Info{}, false, false, err
	}
	if !options.Use {
		info := Info{Name: name, Source: source, Lock: result.Lock, LockHash: hash, Current: machine == name, Warnings: warnings, Surfacing: surfacing}
		info = withNoUseRuntimeWarnings(home, info, options.WarningSink)
		return info, false, replacedOldLock != nil, nil
	}
	// Explicit activation keeps the registration and lock while compensating
	// any adapter-home/current changes if the complete switch fails.
	rollback := beginInstallActivationRollback(op, home)
	results, switchErr := useLocked(op, home, name, "", "", false, options.Policy)
	info := Info{Name: name, Source: source, Lock: result.Lock, LockHash: hash, Warnings: warnings, Surfacing: surfacing, Activation: results, ActivationAttempted: true}
	if switchErr != nil {
		switchErr = rollback(switchErr)
		machine, currentErr := Current(home)
		if currentErr != nil {
			return info, false, false, errors.Join(switchErr, currentErr)
		}
		info.Current = machine == name
		return info, false, false, switchErr
	}
	_ = rollback(nil) // success: drop the undo journal; a nil cause always returns nil
	info.Current = true
	return info, true, false, nil
}

// reinstallPathLocked re-resolves a same-source path reinstall from the fresh
// snapshot the caller already computed with stateForPath (environments §1:
// later edits change nothing until the operator reinstalls). It mirrors
// updateLocked's publish-and-resync shape — the new-member blocking checks,
// the lock-hash comparison, the lock plus previous-lock publication, and the
// resync of every scope already on this profile — but resolves the root from
// the fresh input rather than from the store snapshot, which is what makes a
// reinstall move the pin while an update must not.
//
// A reinstall is still the install row (cli/curator.md): only --use activates
// the installed root. Without --use it updates registration/lock state and
// leaves every adapter home and current marker untouched. The reinstall
// always reports updated, never a fresh install.
func reinstallPathLocked(op *operation, home, name string, source Source, input contextresolve.Input, options InstallOptions) (Info, bool, bool, error) {
	policy := options.Policy
	manager := newGitManager(home).withPolicy(policy)
	oldLock, oldHash, err := readLock(home, name)
	if err != nil {
		return Info{}, false, false, err
	}
	if oldLock != nil && oldLock.SchemaVersion == contextlock.SchemaVersion5 {
		return Info{}, false, false, RefuseSkillPlanAdoption()
	}

	if err := fetchLockedSources(manager, oldLock); err != nil {
		return Info{}, false, false, err
	}
	// The fresh path snapshot may declare an exact dependency absent from a
	// warm clone outside the old accepted closure. Reuse install's bounded
	// acquisition before resolving that snapshot, under this operation lock.
	manager.missingPins = make(map[string]bool)
	overlays, err := resolveOverlays(home, manager, name, policy)
	if err != nil {
		return Info{}, false, false, err
	}
	input.Overlays = overlays
	input.MCPAllowlist = policy.MCPAllowlist
	input.Precedence = contextlock.Precedence{Winner: policy.Precedence().Winner, Placement: policy.Precedence().Placement}
	overlayInputDefaults(&input, policy)
	result, err := contextresolve.Resolve(manager, input)
	if err != nil {
		return Info{}, false, false, err
	}
	if err := prepareStartupEvidence(home, manager, result, policy); err != nil {
		return Info{}, false, false, err
	}
	if err := policy.checkHardenedMCP(result.Lock); err != nil {
		return Info{}, false, false, err
	}
	oldMembers := map[string]bool{}
	for _, member := range oldLock.Members {
		oldMembers[contextresolve.Key(member.Kind, member.Name)] = true
	}
	for key, resolved := range result.Members {
		if oldMembers[key] {
			continue
		}
		if err := auditNewUpdateMember(home, manager, key, resolved, policy); err != nil {
			return Info{}, false, false, err
		}
	}
	if err := checkAdmissionPrePublish(home, manager, result, policy); err != nil {
		return Info{}, false, false, err
	}
	if result.LockHash == oldHash {
		// The snapshot is unchanged, so there is no lock to publish — but
		// the install row's activation still runs. The §9.5 stop-and-retry
		// lands here: the stopped attempt already published the lock, so
		// the retry resolves identically and must still take over the
		// unmanaged files and switch, never report success for no work.
		// The resolved set is still surfaced: the audit gate passed and
		// the candidate is what the machine runs.
		surfacing, unreadable := surfacingRows(home, manager, result.Lock)
		warnings := append([]string{}, unreadable...)
		if warning := AllowlistEmptyWarning(policy.MCPAllowlist); warning != "" {
			warnings = append(warnings, warning)
		}
		// The §2.3 emission point: the rows print before the
		// activation below (re-)materializes any surface.
		surfacing = carrySurfacing(options.SurfacingSink, surfacing)
		writeUpdateWarnings(options.WarningSink, "", warnings)
		if options.Use {
			return activateReinstall(op, home, name, source, result.Lock, oldHash, warnings, surfacing, policy)
		}
		machine, err := Current(home)
		if err != nil {
			return Info{}, false, false, err
		}
		info := Info{Name: name, Source: source, Lock: result.Lock, LockHash: oldHash, Current: machine == name, Warnings: warnings, Surfacing: surfacing}
		info = withNoUseRuntimeWarnings(home, info, options.WarningSink)
		return info, false, true, nil
	}
	warnings := resolutionWarnings(result)
	auditWarnings, err := auditCandidates(home, manager, result, policy)
	if err != nil {
		return Info{}, false, false, err
	}
	warnings = append(warnings, auditWarnings...)
	deltaLines, triggered, deltaErr := resolvedDelta(home, manager, oldLock, result.Lock)
	for _, line := range deltaLines {
		if options.SurfacingSink != nil {
			_, _ = fmt.Fprintln(options.SurfacingSink, line)
		}
	}
	if deltaErr != nil {
		return Info{Name: name, Source: source, Lock: result.Lock, LockHash: oldHash, Delta: deltaLines}, false, false, deltaErr
	}
	// Environments §9.1: after the audit gate passes and before the lock
	// is published, surface the resolved MCP set (§2.3) and warn when
	// the MCP package allowlist is empty. Neither fails the install.
	surfacing, unreadable := surfacingRows(home, manager, result.Lock)
	warnings = append(warnings, unreadable...)
	if warning := AllowlistEmptyWarning(policy.MCPAllowlist); warning != "" {
		warnings = append(warnings, warning)
	}
	// The §2.3 emission point: the rows print before the lock is
	// published or any scope is resynced below.
	surfacing = carrySurfacing(options.SurfacingSink, surfacing)
	writeUpdateWarnings(options.WarningSink, "", warnings)
	if len(triggered) > 0 && !options.ConfirmSystemDelta {
		return Info{Name: name, Source: source, Lock: result.Lock, LockHash: oldHash, Warnings: warnings, Delta: deltaLines}, false, false,
			fmt.Errorf("%s: members %s require --confirm-system-delta; %s", DiagSystemDeltaConfirmationRequired, strings.Join(triggered, ", "), systemDeltaHint)
	}
	if err := ensureResolvedEntries(home, manager, result); err != nil {
		return Info{}, false, false, err
	}
	canonical, err := result.Lock.Canonical()
	if err != nil {
		return Info{}, false, false, err
	}
	oldCanonical, err := oldLock.Canonical()
	if err != nil {
		return Info{}, false, false, err
	}
	if err := op.publish(map[string][]byte{lockPath(home, name): canonical, prevLockPath(home, name): oldCanonical}); err != nil {
		return Info{}, false, false, err
	}
	hash := contextlock.HashBytes(canonical)
	if options.Use {
		return activateReinstall(op, home, name, source, result.Lock, hash, warnings, surfacing, policy)
	}
	machine, err := Current(home)
	if err != nil {
		return Info{}, false, false, err
	}
	info := Info{Name: name, Source: source, Lock: result.Lock, LockHash: hash, Current: machine == name, Warnings: warnings, Delta: deltaLines, Surfacing: surfacing}
	info = withNoUseRuntimeWarnings(home, info, options.WarningSink)
	info = withStaleCurrentWarning(home, name, true, info, options.WarningSink)
	return info, false, true, nil
}

// withStaleCurrentWarning warns when a registration-only reinstall moved the
// lock of a profile that is current in some scope: the install row without
// --use deliberately re-materializes no adapter home (cli/curator.md), so the
// live homes lag the new lock until an explicit profile use or profile sync.
// An unmoved lock or a profile current nowhere warns nothing.
func withStaleCurrentWarning(home, name string, moved bool, info Info, sink io.Writer) Info {
	if !moved {
		return info
	}
	inUse, err := InUseByAnyScope(home, name)
	if err != nil || !inUse {
		return info
	}
	warning := fmt.Sprintf("%s: profile %s is current and its adapter homes were not re-materialized by this reinstall; run 'curator profile use %s' or 'curator profile sync'", DiagHomeStale, name, name)
	info.Warnings = append(info.Warnings, warning)
	writeUpdateWarnings(sink, "", []string{warning})
	return info
}

// activateReinstall runs only the install row's machine-scope activation
// through useLocked — with the operation's takeover flag and under the
// locked require_current_profile gate. Environment-scoped currents are
// outside install's machine scope and remain untouched. A failed activation
// restores its adapter homes and current markers; the published registration
// and lock remain available for a later explicit use.
func activateReinstall(op *operation, home, name string, source Source, lock *contextlock.Lock, hash string, warnings, surfacing []string, policy Policy) (Info, bool, bool, error) {
	rollback := beginInstallActivationRollback(op, home)
	results, switchErr := useLocked(op, home, name, "", "", false, policy)
	info := Info{Name: name, Source: source, Lock: lock, LockHash: hash, Warnings: warnings, Surfacing: surfacing, Activation: results, ActivationAttempted: true}
	if switchErr != nil {
		switchErr = rollback(switchErr)
		machine, currentErr := Current(home)
		if currentErr != nil {
			return info, false, true, errors.Join(switchErr, currentErr)
		}
		info.Current = machine == name
		return info, false, true, switchErr
	}
	_ = rollback(nil) // success: drop the undo journal; a nil cause always returns nil
	info.Current = true
	return info, true, true, nil
}

// Update re-resolves the root (and overlays, when the machine declares any)
// from the declared requirement, fetching new candidates. A blocking
// finding on a member new to the lock leaves the old lock in place with
// profile_update_blocked. A root pinned by tag or revision stays pinned,
// but its signature is still reverified. A path root resolves from the immutable
// snapshot the store already holds under the old lock's state pin and never
// reads the source directory again (environments §1); overlays still
// re-resolve below, so a path root with git overlays is a legitimate
// update. The machine gates come from the process configuration (see
// loadMachinePolicy); callers operating on any other manager home must use
// UpdateWithPolicy.
func Update(home, name string) (Info, bool, error) {
	policy, err := loadMachinePolicy()
	if err != nil {
		return Info{}, false, err
	}
	return UpdateWithPolicy(home, name, policy)
}

// UpdateOptions selects one profile update.
type UpdateOptions struct {
	// RootRequirement replaces only the installed Git root's requirement.
	// Nil preserves the declared requirement; source and directory never change.
	RootRequirement *Requirement
	// Policy carries the machine gates (§9.1).
	Policy Policy
	// ConfirmSystemDelta is the per-run §9.2 acknowledgement for a delta
	// that introduces or changes system modules or an MCP declaration.
	ConfirmSystemDelta bool
	// WarningSink receives operation warnings before the confirmation gate
	// or lock publication.
	WarningSink io.Writer
	// SurfacingSink receives the §2.3 declaration rows at the required
	// emission point: after the audit gate passes and before the lock
	// is published or any surface is re-materialized. A nil sink keeps
	// the rows in Info.Surfacing; a set sink prints them during the
	// operation and Info.Surfacing stays empty, so the rows print
	// exactly once. Emission never fails the operation.
	SurfacingSink io.Writer
	// readRegularFile is a production-entry fault seam; callers outside this
	// package leave it nil and use stateread.ReadRegularFile.
	readRegularFile func(string) (stateread.File, error)
}

// UpdateWithPolicy re-resolves under the machine gates of policy
// (environments §9.1): the source allowlist, the MCP package allowlist, and
// the always-strict audit with revocation and the canary. The CLI passes the
// machine configuration; tests inject narrowing policies directly.
func UpdateWithPolicy(home, name string, policy Policy) (Info, bool, error) {
	return UpdateWithOptions(home, name, UpdateOptions{Policy: policy})
}

// UpdateWithOptions re-resolves like UpdateWithPolicy and prints the §2.3
// declaration rows to the options' sink at the required emission point.
func UpdateWithOptions(home, name string, options UpdateOptions) (info Info, moved bool, resultErr error) {
	if options.RootRequirement != nil {
		forms := 0
		for _, value := range []string{options.RootRequirement.Range, options.RootRequirement.Tag, options.RootRequirement.Revision} {
			if value != "" {
				forms++
			}
		}
		if name == "" || forms != 1 {
			return Info{}, false, fmt.Errorf("%s: a named Git profile requires exactly one of --range, --tag, --revision", DiagRefConflict)
		}
	}
	if err := refusePreparedSkillPlanAdoption(home, name); err != nil {
		return Info{}, false, err
	}
	if err := options.Policy.checkHardenedProfileMutation(); err != nil {
		return Info{}, false, err
	}
	op, err := beginOperation(home)
	if err != nil {
		return Info{}, false, err
	}
	defer func() { _ = op.close() }()
	// Repin refusals also compensate a later surface conflict, using the same
	// postimage-checked capture as paired profile publication.
	if options.RootRequirement != nil {
		op.undo = &globalUndo{entries: map[string]*globalImage{}, managerHome: home}
		defer func() {
			if resultErr != nil {
				resultErr = errors.Join(resultErr, op.undo.restore())
			}
		}()
	}
	return updateLocked(op, home, name, options.Policy, options.SurfacingSink, options.WarningSink, options.ConfirmSystemDelta, options.readRegularFile, options.RootRequirement, nil, true)
}

// updateLocked re-resolves under the held operation lock.
// requirement carries an in-place root repin (nil keeps the stored one).
// requested carries the operator's spellings recorded by the operation that
// delegates here (a same-source reinstall), keyed by canonical identity, so
// the locked-source refresh fetches from the descriptor the operator named.
// An update with nothing requested passes nil and refreshes through the
// caches' stored remotes. resync is false for profile install/reinstall so
// no-use registration cannot materialize adapter homes as a side effect.
func updateLocked(op *operation, home, name string, policy Policy, sink, warningSink io.Writer, confirmSystemDelta bool, readRegularFile func(string) (stateread.File, error), requirement *Requirement, requested map[string]string, resync bool) (Info, bool, error) {
	if readRegularFile == nil {
		readRegularFile = stateread.ReadRegularFile
	}
	defaultProfile := name == DefaultProfile
	if requirement != nil && defaultProfile {
		return Info{}, false, fmt.Errorf("%s: requirement flags apply only to a Git profile", DiagRefConflict)
	}
	if defaultProfile {
		// Preserve the builtin profile's established refusal ordering. The
		// default profile is local and has no source record until created;
		// ensure it before reading source.json so update reports
		// profile_update_blocked rather than profile_not_found.
		if err := ensureDefault(op, home, policy); err != nil {
			return Info{}, false, err
		}
	}
	source, err := readSource(home, name)
	if err != nil {
		if name == DefaultProfile && isStateAbsent(err) {
			if err := ensureDefault(op, home, policy); err != nil {
				return Info{}, false, err
			}
			return Info{}, false, fmt.Errorf("%s: profile %q is the builtin local profile and does not move", DiagUpdateBlocked, name)
		}
		return Info{}, false, err
	}
	storedSource := source
	if requirement != nil {
		if source.Kind != KindGit {
			return Info{}, false, fmt.Errorf("%s: requirement flags apply only to a Git profile", DiagRefConflict)
		}
		// Work on a candidate record; refusals never persist the requirement.
		source.Req = *requirement
	}
	if !defaultProfile {
		if err := validateProfilePathSources(name, source, policy); err != nil {
			return Info{}, false, err
		}
	}
	oldLock, oldHash, err := readLockWith(home, name, readRegularFile)
	if err != nil {
		return Info{}, false, err
	}
	if oldLock != nil && oldLock.SchemaVersion == contextlock.SchemaVersion5 {
		return Info{}, false, RefuseSkillPlanAdoption()
	}

	// Establish that the named profile's recorded evidence is readable before
	// ensureDefault can publish any state. An unreadable lock makes update
	// read-only: no other profile or generation is created as a side effect.
	if !defaultProfile {
		if err := ensureDefault(op, home, policy); err != nil {
			return Info{}, false, err
		}
	}
	rootMember, hasRootMember := oldLock.RootMember()
	if source.Kind == KindPath && (!hasRootMember || rootMember.StateHash == "") {
		return Info{}, false, fmt.Errorf("%s: profile %q lock carries no state pin for its path root", DiagSourceInvalid, name)
	}
	manager := newGitManager(home).withPolicy(policy)
	for canonical, raw := range requested {
		manager.recordRaw(canonical, raw)
	}
	if err := fetchLockedSources(manager, oldLock); err != nil {
		return Info{}, false, err
	}
	var input contextresolve.Input
	switch source.Kind {
	case KindGit:
		input, err = manager.inputFor(source)
		if err != nil {
			return Info{}, false, err
		}
	case KindPath:
		// Environments §1: installation copies the directory tree into
		// the profile store as an immutable snapshot and never reads
		// its bytes from the source directory again. The §4 boundary
		// check above inspects metadata only. Update resolves the root from
		// the snapshot the store already holds under the old lock's
		// state_sha256 pin — never from source.Path; the path is inspected
		// only for its protected boundary. Overlays re-resolve below the
		// switch, so a path root with Git overlays still moves on update.
		entry := contextstore.EntryDir(home, contextlock.KindContext, oldLock.Root, rootMember.StateHash)
		manifest, err := contextpkg.LoadManifest(entry)
		if err != nil {
			return Info{}, false, fmt.Errorf("%s: profile %q path snapshot cannot be read: %v", DiagSourceInvalid, name, err)
		}
		if manifest.Name != oldLock.Root {
			return Info{}, false, fmt.Errorf("%s: profile %q snapshot names %q, want lock root %q", DiagSourceInvalid, name, manifest.Name, oldLock.Root)
		}
		input = contextresolve.Input{
			Root:      contextresolve.Requirement{Kind: contextlock.KindContext, Name: oldLock.Root},
			RootState: &contextresolve.StatePackage{StateHash: rootMember.StateHash, Manifest: packageOf(manifest)},
		}
	default:
		return Info{}, false, fmt.Errorf("%s: profile %q is the builtin local profile and does not move", DiagUpdateBlocked, name)
	}
	overlays, err := resolveOverlays(home, manager, name, policy)
	if err != nil {
		return Info{}, false, err
	}
	input.Overlays = overlays
	input.MCPAllowlist = policy.MCPAllowlist
	input.Precedence = contextlock.Precedence{Winner: policy.Precedence().Winner, Placement: policy.Precedence().Placement}
	overlayInputDefaults(&input, policy)
	result, err := contextresolve.Resolve(manager, input)
	if err != nil {
		return Info{}, false, err
	}
	if err := prepareStartupEvidence(home, manager, result, policy); err != nil {
		return Info{}, false, err
	}
	if err := policy.checkHardenedMCP(result.Lock); err != nil {
		return Info{}, false, err
	}
	oldMembers := map[string]bool{}
	for _, member := range oldLock.Members {
		oldMembers[contextresolve.Key(member.Kind, member.Name)] = true
	}
	for key, resolved := range result.Members {
		if oldMembers[key] {
			continue
		}
		if err := auditNewUpdateMember(home, manager, key, resolved, policy); err != nil {
			return Info{}, false, err
		}
	}
	if err := checkAdmissionPrePublish(home, manager, result, policy); err != nil {
		return Info{}, false, err
	}
	if result.LockHash == oldHash {
		source = storedSource
		machine, err := Current(home)
		if err != nil {
			return Info{}, false, err
		}
		// The lock is unchanged and nothing is published, but the candidate
		// set is still surfaced: the audit gate passed and the candidate is
		// what the machine runs.
		surfacing, unreadable := surfacingRows(home, manager, result.Lock)
		warnings := append([]string{}, unreadable...)
		if warning := AllowlistEmptyWarning(policy.MCPAllowlist); warning != "" {
			warnings = append(warnings, warning)
		}
		// The §2.3 emission point: nothing is published on this path, but
		// the rows still print exactly once.
		surfacing = carrySurfacing(sink, surfacing)
		writeUpdateWarnings(warningSink, name, warnings)
		if resync && requirement == nil {
			if err := syncCurrentNativeSkills(op, home, name, policy); err != nil {
				return Info{}, false, err
			}
		}
		return Info{Name: name, Source: source, Lock: result.Lock, LockHash: oldHash, Current: machine == name, Warnings: warnings, Surfacing: surfacing}, false, nil
	}
	warnings := resolutionWarnings(result)
	auditWarnings, err := auditCandidates(home, manager, result, policy)
	if err != nil {
		return Info{}, false, err
	}
	warnings = append(warnings, auditWarnings...)
	deltaLines, triggered, deltaErr := resolvedDelta(home, manager, oldLock, result.Lock)
	for _, line := range deltaLines {
		if sink != nil {
			_, _ = fmt.Fprintln(sink, line)
		}
	}
	if deltaErr != nil {
		return Info{Name: name, Source: source, Lock: result.Lock, LockHash: oldHash, Delta: deltaLines}, false, deltaErr
	}
	// Environments §9.2: after the audit gate passes and before the lock
	// is published or any surface is re-materialized, surface the
	// candidate lock's MCP set (§2.3) and warn when the MCP package
	// allowlist is empty. Neither fails the update.
	surfacing, unreadable := surfacingRows(home, manager, result.Lock)
	warnings = append(warnings, unreadable...)
	if warning := AllowlistEmptyWarning(policy.MCPAllowlist); warning != "" {
		warnings = append(warnings, warning)
	}
	// The §2.3 emission point: the rows print before the lock is
	// published or any scope is resynced below — even when publication
	// or the resync later fails.
	surfacing = carrySurfacing(sink, surfacing)
	writeUpdateWarnings(warningSink, name, warnings)
	if len(triggered) > 0 && !confirmSystemDelta {
		return Info{Name: name, Source: source, Lock: result.Lock, LockHash: oldHash, Warnings: warnings, Delta: deltaLines}, false,
			fmt.Errorf("%s: members %s require --confirm-system-delta; %s", DiagSystemDeltaConfirmationRequired, strings.Join(triggered, ", "), systemDeltaHint)
	}
	if err := ensureResolvedEntries(home, manager, result); err != nil {
		return Info{}, false, err
	}
	canonical, err := result.Lock.Canonical()
	if err != nil {
		return Info{}, false, err
	}
	oldCanonical, err := oldLock.Canonical()
	if err != nil {
		return Info{}, false, err
	}
	// The old lock is retained beside the new one until the next garbage
	// collection so that a stale managed home can still be identified
	// (environments §9.2).
	records := map[string][]byte{lockPath(home, name): canonical, prevLockPath(home, name): oldCanonical}
	if requirement != nil {
		payload, err := marshalSource(source)
		if err != nil {
			return Info{}, false, err
		}
		records[sourcePath(home, name)] = payload
	}
	if err := op.publish(records); err != nil {
		return Info{}, false, err
	}
	hash := contextlock.HashBytes(canonical)
	if resync {
		if err := resyncCurrentScopes(op, home, name, policy); err != nil {
			return Info{}, false, err
		}
	}
	machine, err := Current(home)
	if err != nil {
		return Info{}, false, err
	}
	return Info{Name: name, Source: source, Lock: result.Lock, LockHash: hash, Current: machine == name, Warnings: warnings, Delta: deltaLines, Surfacing: surfacing}, true, nil
}

// fetchLockedSources refreshes every Git identity in the current closure
// before resolving an update. A profile's root manifest can remain pinned
// while one of its existing context, skill, or MCP dependencies publishes a
// newer candidate; fetching only the root would silently miss that resolved
// version delta (§9.2).
func fetchLockedSources(manager *gitManager, lock *contextlock.Lock) error {
	sources := map[string]bool{}
	for _, member := range lock.Members {
		if member.Source != "" {
			sources[member.Source] = true
		}
	}
	ordered := make([]string, 0, len(sources))
	for source := range sources {
		ordered = append(ordered, source)
	}
	sort.Strings(ordered)
	for _, source := range ordered {
		if err := manager.fetch(source); err != nil {
			return fmt.Errorf("%s: %v", DiagSourceInvalid, err)
		}
	}
	return nil
}

// Remove is the compatibility entry point without native bindings. A purge
// refuses rather than guessing homes; use RemoveWithOptions for bound native
// targets or explicit managed-only purge. It deletes a profile that is current
// in no scope and is not an overlay member of another installed profile. With
// purge, in-place surfaces recorded by its markers, the markers,
// and the backup generations are removed too. Remove holds the
// manager-home mutation lock; the profile directory goes with one RemoveAll
// under it, which is already atomic at the granularity the manager
// observes, so no journal is needed for the removal itself.
func Remove(home, name string, purge bool) error {
	return RemoveWithOptions(home, name, RemoveOptions{Purge: purge})
}

// refuseBuiltinProfileAlias keeps removal read-only until the selected path is
// known not to identify the builtin profile, including case and symlink aliases.
func refuseBuiltinProfileAlias(home, name string) error {
	selectedPath := ProfileDir(home, name)
	builtinPath := ProfileDir(home, DefaultProfile)
	forbidden := func() error {
		return fmt.Errorf("builtin_profile_remove_forbidden: profile %q is builtin", name)
	}
	if selectedPath == builtinPath {
		return forbidden()
	}
	selected, err := stateread.Lstat(selectedPath)
	if err != nil {
		return err
	}
	if selected.Kind == stateread.KindPresent && selected.Info != nil && selected.Info.Mode()&os.ModeSymlink != 0 {
		resolved, err := os.Stat(selectedPath)
		if err != nil {
			return err
		}
		selected.Info = resolved
	}
	builtin, err := stateread.Lstat(builtinPath)
	if err != nil {
		return err
	}
	if selected.Kind == stateread.KindPresent && builtin.Kind == stateread.KindPresent && selected.Info != nil && builtin.Info != nil && selected.Info.IsDir() && builtin.Info.IsDir() && os.SameFile(selected.Info, builtin.Info) {
		return forbidden()
	}
	return nil
}

// overlayOwner reports whether the root package of profile name is an
// overlay member of another installed profile's lock (environments §9.2).
// Locks are ground truth: a machine overlay declaration resolves into an
// overlay-flagged lock member, so a lock scan sees exactly what resolution
// joined.
func overlayOwner(home, name string) (string, bool, error) {
	rootLock, _, err := readLock(home, name)
	if err != nil {
		return "", false, fmt.Errorf("profile %q lock: %w", name, err)
	}
	if rootLock == nil {
		return "", false, fmt.Errorf("profile %q lock is absent", name)
	}
	listing, err := stateread.ReadDir(ProfilesDir(home))
	if err != nil {
		return "", false, err
	}
	if listing.Kind == stateread.KindAbsent {
		return "", false, stateread.AbsentError(ProfilesDir(home))
	}
	owners := []string{}
	for _, entry := range listing.Entries {
		other := entry.Name()
		if !entry.IsDir() || other == name || !validProfileName(other) {
			continue
		}
		sourceState, err := stateread.ReadFile(sourcePath(home, other))
		if err != nil {
			return "", false, fmt.Errorf("profile %q source: %w", other, err)
		}
		if sourceState.Kind == stateread.KindAbsent {
			continue
		}
		otherLock, _, err := readLock(home, other)
		if err != nil {
			return "", false, fmt.Errorf("profile %q lock: %w", other, err)
		}
		if otherLock == nil {
			return "", false, fmt.Errorf("profile %q lock is absent", other)
		}
		for _, member := range otherLock.Members {
			if member.Overlay && member.Name == rootLock.Root {
				owners = append(owners, other)
				break
			}
		}
	}
	sort.Strings(owners)
	if len(owners) == 0 {
		return "", false, nil
	}
	return owners[0], true, nil
}

// auditAndStore audits every resolved member always-strict and installs its
// store entry. A blocking finding fails the operation; system modules and
// unresolved MCP commands are reported as warnings.
//
// Every member passes the manager §7 source audit in strict mode
// (environments §9.1) via strictAuditMember: the static canary (always
// blocking), revocation, and the deterministic detectors — regardless of any
// enabled flag. An advisory profile install does not exist.
func auditAndStore(home string, manager *gitManager, result *contextresolve.Result, policy Policy) ([]string, error) {
	// Successor installs validate the entire closure before publishing stores.
	if result.Lock.SchemaVersion == contextlock.SchemaVersion4 || result.Lock.SchemaVersion == contextlock.SkillIntegritySchemaVersion {
		warnings, err := auditCandidates(home, manager, result, policy)
		if err != nil {
			return nil, err
		}
		for _, member := range result.Lock.Members {
			if _, err := manager.ensureEntry(home, result.Members[contextresolve.Key(member.Kind, member.Name)]); err != nil {
				return nil, err
			}
		}
		return warnings, nil
	}
	return auditMembers(home, manager, result, policy, true)
}

// auditCandidates performs the same strict audit without installing candidate
// entries under the manager home. Updates use it before confirmation and
// install the entries only after the gate accepts the invocation.
func auditCandidates(home string, manager *gitManager, result *contextresolve.Result, policy Policy) ([]string, error) {
	return auditMembers(home, manager, result, policy, false)
}

func auditMembers(home string, manager *gitManager, result *contextresolve.Result, policy Policy, store bool) ([]string, error) {
	var warnings []string
	keys := make([]string, 0, len(result.Members))
	for key := range result.Members {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		memberWarnings, err := auditMember(home, manager, key, result.Members[key], policy, store)
		if err != nil {
			return nil, err
		}
		warnings = append(warnings, memberWarnings...)
	}
	return warnings, nil
}

func auditMember(home string, manager *gitManager, key string, resolved contextresolve.Resolved, policy Policy, store bool) ([]string, error) {
	var entry string
	cleanup := func() {}
	var err error
	if store {
		entry, err = manager.ensureEntry(home, resolved)
	} else {
		entry, cleanup, err = manager.inspectEntry(home, resolved)
	}
	if err != nil {
		return nil, err
	}
	defer cleanup()
	root := packageRoot(entry, resolved.Directory)
	report, err := contextaudit.DetectAtVersion(root, pinOf(resolved), resolvedHashVersion(resolved), policy.SecretWaivers)
	if err != nil {
		return nil, err
	}
	if report.Blocking() {
		finding, _ := report.FirstBlocking()
		return nil, fmt.Errorf("%s: member %s carries a blocking finding (%s) in %s", DiagSourceInvalid, key, finding.Class, finding.File)
	}
	gateWarnings, err := strictAuditMember(home, manager, resolved, entry, policy)
	if err != nil {
		return nil, fmt.Errorf("%s: member %s %v", DiagSourceInvalid, key, err)
	}
	warnings := gateWarnings
	for _, unmatched := range report.Waivers {
		if unmatched.Diagnostic == contextaudit.DiagWaiverUnmatched {
			warnings = append(warnings, unmatched.Diagnostic)
		}
	}
	if resolved.Kind == contextlock.KindContext {
		if manifest, err := contextpkg.LoadManifest(root); err == nil {
			for _, system := range contextaudit.SystemModules(resolved.Name, manifest) {
				warnings = append(warnings, contextaudit.ClassSystemModulePresent+": "+system.Package+"/"+system.Path)
			}
		}
	}
	if resolved.Kind == contextlock.KindMCP {
		if warning, ok := checkMCPCommand(root); ok {
			warnings = append(warnings, warning)
		}
	}
	return warnings, nil
}

func auditNewUpdateMember(home string, manager *gitManager, key string, resolved contextresolve.Resolved, policy Policy) error {
	entry, cleanup, err := manager.inspectEntry(home, resolved)
	if err != nil {
		return err
	}
	defer cleanup()
	report, err := contextaudit.DetectAtVersion(packageRoot(entry, resolved.Directory), pinOf(resolved), resolvedHashVersion(resolved), policy.SecretWaivers)
	if err != nil {
		return err
	}
	if report.Blocking() {
		finding, _ := report.FirstBlocking()
		return fmt.Errorf("%s: new member %s carries a blocking finding (%s) in %s; the old lock stands", DiagUpdateBlocked, key, finding.Class, finding.File)
	}
	if _, err := strictAuditMember(home, manager, resolved, entry, policy); err != nil {
		return fmt.Errorf("%s: new member %s %v; the old lock stands", DiagUpdateBlocked, key, err)
	}
	return nil
}

func ensureResolvedEntries(home string, manager *gitManager, result *contextresolve.Result) error {
	keys := make([]string, 0, len(result.Members))
	for key := range result.Members {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, err := manager.ensureEntry(home, result.Members[key]); err != nil {
			return err
		}
	}
	return nil
}

// checkAdmissionPrePublish enforces the §3 error policy before a lock is
// published: the first non-admitted system module in emitted order fails
// the operation with context_system_module_transitive, so a refused
// install writes no lock and a refused update leaves the old lock in
// place. Under drop it admits everything: drop skips at materialization
// and never fails resolution, installation, or update. Every lock publish
// site — install, reinstall, update — calls this before publishing or
// before the identical-lock fast path, which must not bypass the refusal:
// a lock that violates the current error policy fails the update even
// when nothing moved. An unreadable manifest is never absence (§8.4):
// admission cannot be decided for a member whose modules are unknown, so
// resolution fails closed instead of admitting blind. The always-warn
// context-system-module-present surfacing is unaffected and reports every
// member's system modules whatever the policy.
func checkAdmissionPrePublish(home string, manager *gitManager, result *contextresolve.Result, policy Policy) error {
	admission := policy.Admission()
	if effective, err := admission.Policy(); err != nil || effective != contextmaterialize.TransitiveError {
		return err
	}
	modules := map[string][]contextpkg.Module{}
	for key, resolved := range result.Members {
		if resolved.Kind != contextlock.KindContext {
			continue
		}
		entry, cleanup, err := manager.inspectEntry(home, resolved)
		if err != nil {
			return err
		}
		manifest, err := contextpkg.LoadManifest(packageRoot(entry, resolved.Directory))
		cleanup()
		if err != nil {
			return fmt.Errorf("%s: member %s manifest cannot be read; system-module admission cannot be decided: %v", DiagSourceInvalid, key, err)
		}
		modules[resolved.Name] = manifest.Modules
	}
	first, err := contextmaterialize.FirstTransitiveSystemModule(result.Lock, policy.Precedence(), modules, admission, registryEnvIDs())
	if err != nil {
		return err
	}
	if first == nil {
		return nil
	}
	return &contextmaterialize.TransitiveSystemModuleError{Package: first.Package, Module: first.Path}
}

// registryEnvIDs lists the closed revision-1 adapter environments a system
// module selector is evaluated against at resolution.
func registryEnvIDs() []string {
	ids := make([]string, 0, len(envregistry.Registry))
	for _, adapter := range envregistry.Registry {
		ids = append(ids, adapter.ID)
	}
	return ids
}

// pinOf renders the member pin as the audit spells it.
func pinOf(resolved contextresolve.Resolved) string {
	if resolved.Commit != "" {
		return "commit " + resolved.Commit
	}
	return "state sha256:" + resolved.StateHash
}

func resolvedHashVersion(resolved contextresolve.Resolved) hashing.Version {
	if resolved.HashVersion == 0 {
		return hashing.VersionV1
	}
	return resolved.HashVersion
}

// strictAuditMember runs the manager §7 source audit in strict mode over one
// member (environments §9.1): raw-tree hashing, the static canary whose
// failure always blocks, the deterministic detectors, and revocation.
// Revocation and the canary apply regardless of any enabled flag: an
// advisory profile install does not exist. A path package has no network
// identity: its revocation identity is its state hash, and the core §6.1
// network allowlist does not apply (local sources bypass it).
//
// canaryPasses is a seam for the narrowing test that proves the canary's
// blocking role on this path: forcing it to fail must refuse the member.
var canaryPasses = audit.CanaryPasses

func strictAuditMember(home string, manager *gitManager, resolved contextresolve.Resolved, entry string, policy Policy) ([]string, error) {
	snapshot := packageRoot(entry, resolved.Directory)
	if !canaryPasses() {
		return nil, fmt.Errorf("audit blocked: audit canary failed: detectors are not producing expected findings")
	}
	// The audited identity follows the lock: the same version
	// contextaudit.DetectAtVersion enforces above, so the NUL rule and
	// the revocation/pin/cache identity agree on every member.
	version := resolvedHashVersion(resolved)
	// Spec §8 interim rule for v1 readers: refuse before hashing, so
	// this revocation identity is never a v1 digest over NUL bytes.
	if err := opaquescan.RefuseNULV1(snapshot, version); err != nil {
		return nil, fmt.Errorf("audit blocked: %v", err)
	}
	contentHash, err := hashing.ContentSHA256WithVersion(snapshot, nil, version)
	if err != nil {
		return nil, fmt.Errorf("audit blocked: %v", err)
	}
	sourceForRevocation := resolved.Source
	gitForRevocation := resolved.Source
	if raw, ok := manager.fetchRaw[resolved.Source]; ok {
		gitForRevocation = raw
	}
	if resolved.StateHash != "" {
		sourceForRevocation = resolved.StateHash
	}
	if reason := audit.RevocationFor(policy.Revocations, contentHash, sourceForRevocation, gitForRevocation); reason != "" {
		return nil, fmt.Errorf("audit blocked: %s is revoked", reason)
	}
	cfg := &config.Config{
		Path: filepath.Join(home, "config.json"),
		Audit: config.Audit{
			Enabled: true, Mode: "strict", FailOn: "high", Backend: "null",
			Revocations: policy.Revocations,
		},
	}
	declared := capabilities.ImplicitNone()
	schema := 3
	var packageIdentity audit.SourcePackage
	directory := ""
	if resolved.Kind == contextlock.KindSkill {
		spec, err := skillspec.Load(snapshot)
		if err != nil {
			return nil, fmt.Errorf("audit blocked: %v", err)
		}
		// Environments §9.1 uses the skill's own capabilities. Keep the
		// profile audit's schema floor of 3 for missing/legacy manifests:
		// §9.4 requires network-undeclared with a remedy, not require_pin.
		// Modern manifests retain their exact schema and audit semantics.
		declared = spec.Capabilities
		if resolved.ProfileCapabilitiesPresent {
			if skillspec.ManifestSourcePath(snapshot) != "" {
				return nil, fmt.Errorf("profile_skill_capability_native_manifest: skill %s already has a native capability declaration", resolved.Name)
			}
			declared = resolved.ProfileCapabilities
		}
		if spec.SchemaVersion >= 3 {
			schema = spec.SchemaVersion
		}
		// Bind the same frozen Git package as the skill pipeline. Older
		// profile verdicts stated no package and may reflect implicit-none;
		// they cannot attest an audit using the manifest's capabilities.
		packageIdentity, _ = audit.SkillPackage(resolved.Source, "", resolved.Name, resolved.Commit, resolved.Directory)
		directory = resolved.Directory
	}
	subject := audit.Subject{
		Kind:          resolved.Kind,
		Name:          resolved.Name,
		Source:        sourceForRevocation,
		Git:           gitForRevocation,
		Commit:        resolved.Commit,
		Snapshot:      snapshot,
		SchemaVersion: schema,
		Capabilities:  declared,
		HashVersion:   version,
		Package:       packageIdentity,
		Directory:     directory,
	}
	gate := audit.Gate
	if manager.readOnlyAudit {
		gate = audit.GateReadOnly
	}
	warnings, errs := gate(cfg, []audit.Subject{subject})
	if len(errs) > 0 {
		return warnings, fmt.Errorf("audit blocked: %s", strings.Join(errs, "; "))
	}
	return warnings, nil
}

// pathManifestDiag maps a manifest-load failure on a path operand onto the
// section 1.1 diagnostic: an operand naming no existing filesystem entry
// is profile_source_path_missing; an operand that exists but cannot be
// read is profile_source_path_unreadable (§8.4: a failed read is never
// absence and never invalid); every other failure is
// profile_source_invalid. A failed read below an existing tree surfaces
// from the snapshot copy as profile_source_path_unreadable.
func pathManifestDiag(operand string, err error) error {
	if _, statErr := os.Stat(operand); statErr != nil {
		if os.IsNotExist(statErr) {
			return fmt.Errorf("%s: path %q names no existing filesystem entry", DiagPathMissing, operand)
		}
		if errors.Is(statErr, fs.ErrPermission) || os.IsPermission(statErr) {
			return fmt.Errorf("%s: path %q cannot be read: %v", DiagPathUnreadable, operand, statErr)
		}
	}
	if errors.Is(err, fs.ErrPermission) || os.IsPermission(err) {
		return fmt.Errorf("%s: path %q cannot be read: %v", DiagPathUnreadable, operand, err)
	}
	return fmt.Errorf("%s: %v", DiagSourceInvalid, err)
}

// stateForPath installs the path root into the store and returns its state
// package for resolution. The store already reports the §1.1 diagnostic
// that leads — missing, unreadable, or invalid — so a store error keeps
// its leading diagnostic and is never wrapped in a second
// profile_source_invalid (§8.4: unreadable evidence is reported as
// unreadable, never as something else).
//
// Environment profile path sources follow environments §1 and §9.4. The
// project Skillfile source snapshot protocol does not apply to this scope;
// the environment context store owns the immutable profile snapshot.
func stateForPath(home, name, dir string) (*contextresolve.StatePackage, error) {
	entry, hash, err := contextstore.EnsureState(home, contextlock.KindContext, name, dir)
	if err != nil {
		return nil, preservePathDiag(err)
	}
	manifest, err := contextpkg.LoadManifest(entry)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
	}
	if origin, head := localGitSourceAndHead(dir); origin != "" && head != "" {
		manifest.InheritSource(origin, head)
	}
	return &contextresolve.StatePackage{StateHash: hash, Manifest: packageOf(manifest)}, nil
}

// preservePathDiag keeps a store error's leading §1.1 diagnostic: an
// error the store already classified (missing, unreadable, invalid) is
// returned as-is so the specific diagnostic leads; any other failure is
// an invalid source tree.
func preservePathDiag(err error) error {
	message := err.Error()
	for _, leading := range []string{DiagPathMissing, DiagPathUnreadable, DiagSourceInvalid} {
		if message == leading || strings.HasPrefix(message, leading+":") {
			return err
		}
	}
	return fmt.Errorf("%s: %v", DiagSourceInvalid, err)
}

// checkMCPCommand warns mcp_command_unresolved when a stdio server's command
// does not resolve on the operator's PATH.
func checkMCPCommand(entry string) (string, bool) {
	manifest, err := contextpkg.LoadMCP(entry)
	if err != nil {
		return "", false
	}
	if manifest.Server.Transport != "stdio" {
		return "", false
	}
	if _, err := lookPath(manifest.Server.Command); err != nil {
		return "mcp_command_unresolved: " + manifest.Name, true
	}
	return "", false
}

// sourceKindRefusal is the refusal for a spelling that is neither kind. A
// file:// remote keeps the F12 wording: it is refused because it carries no
// network identity, which is exactly why the landed discriminator refuses
// it as neither kind, and the boundary is the same one canonicalGit and
// gateSource enforce for a source that reaches them.
func sourceKindRefusal(what, spelling string) error {
	if isFileRemote(strings.TrimSpace(spelling)) {
		return fmt.Errorf("%s: file:// git sources carry no network identity and are not accepted", DiagSourceInvalid)
	}
	return fmt.Errorf("%s: %s %q is neither a git source nor a path", DiagSourceInvalid, what, spelling)
}

// installOperandKind classifies a `profile install <git-url|path>` operand
// through the one discriminator (identity.ClassifySource, the same helper
// the config reader and `profile compose add` use) and never by probing the
// filesystem: a directory in the operator's working directory must never
// shadow a git identity, because a `path` source bypasses the core §6.1
// network allowlist by design.
//
// The operand vocabulary of this row is wider than an overlay `source` in
// one place, and the difference is stated rather than silent. `canonicalGit`
// accepts an already-canonical `host/path` identity and `ensureRepo` clones
// it over https, so `curator profile install github.com/example/x` is a git
// install today. The landed manager-config-v2 discriminator classifies that
// same bare spelling as a `path` — it has to, because `packages/team-context`
// is a declarable path overlay and the two are syntactically identical.
// Following the classification here would silently turn a git install into a
// local one and hand a planted `./github.com/example/x` directory the
// allowlist bypass that F14 exists to prevent, so a spelling the
// discriminator calls `path` that is also a valid canonical network identity
// stays `git` on this row. No operand that reached the network before this
// change reaches a local path now -- `packages/team` was a git install
// operand and still is. One class does move, in the other direction: a
// colon in a later segment (`packages/team:context`) was unclassifiable and
// refused at canonicalGit before, and is a path operand now, which is what
// the landed discriminator decides it is.
//
// The operand is trimmed before classification because every downstream git
// entry point (canonicalGit, identity.Parse) already trims; the overlay
// reader does not trim, because the schema does not.
func installOperandKind(operand string) identity.SourceKind {
	trimmed := strings.TrimSpace(operand)
	kind := identity.ClassifySource(trimmed)
	if kind == identity.SourcePath && identity.ValidCanonical(trimmed) {
		return identity.SourceGit
	}
	return kind
}

// canonicalGit normalizes a git operand onto its core §6.1 canonical source
// identity (environments §1) through identity.Parse: SSH and HTTPS spellings
// of one repository yield one identity, a trailing .git is stripped, the
// host is lowercased. A malformed network source is rejected. A file://
// remote carries no network identity, has no valid lock or marker shape
// (context-lock-v1 admits no file member), and is rejected here — the same
// boundary that rejects a malformed network source — with
// profile_source_invalid. Hermetic tests use git insteadOf rewrites onto
// fake network identities instead. An already-canonical host/path passes
// through unchanged.
func canonicalGit(operand string) (string, error) {
	trimmed := strings.TrimSpace(operand)
	if trimmed == "" || identity.ValidCanonical(trimmed) {
		return trimmed, nil
	}
	if isFileRemote(trimmed) {
		return "", fmt.Errorf("file:// git sources carry no network identity and are not accepted")
	}
	canonical, err := identity.Parse(trimmed)
	if err != nil {
		return "", err
	}
	if canonical == "" {
		return trimmed, nil
	}
	return canonical, nil
}

// isFileRemote reports the file: URL prefix (any case), mirroring the local
// classification in identity.Parse so no spelling of it can pass as a local
// source. A bare local path never carries a scheme and is unaffected.
func isFileRemote(raw string) bool {
	return strings.HasPrefix(strings.ToLower(raw), "file:")
}

// defaultManifest is the synthesized local root of the builtin default
// profile (environments §9.4): name default, version 0.0.0, no context
// member, so it declares no root-context surface and materializes skills
// alone. Its store key and pin are the state hash of this exact tree.
const defaultManifest = `{"schema_version": 1, "name": "default", "version": "0.0.0"}` + "\n"

// EnsureDefault creates the builtin local default profile on first use of
// the profile surface (environments §9.4): it materializes the synthesized
// local root into the store under its state hash, pins that hash in the
// lock, and carries the machine's global skill set at migration time as
// skill lock members. A machine that never installs another profile observes
// no behavior change: default simply is the current profile.
//
// The lock is written before the install record so a failed migration
// retries on the next call instead of stranding a sourceless profile.
// EnsureDefault is the locked entry point; ensureDefault runs under the
// held operation lock.
//
// The machine gates come from the process configuration (see
// loadMachinePolicy); callers operating on any other manager home must use
// EnsureDefaultWithPolicy.
func EnsureDefault(home string) error {
	policy, err := loadMachinePolicy()
	if err != nil {
		return err
	}
	return EnsureDefaultWithPolicy(home, policy)
}

// EnsureDefaultWithPolicy creates the builtin default profile under the
// machine gates of policy (environments §9.1). The CLI passes the gates of
// its already-loaded configuration.
func EnsureDefaultWithPolicy(home string, policy Policy) error {
	op, err := beginOperation(home)
	if err != nil {
		return err
	}
	defer func() { _ = op.close() }()
	return ensureDefault(op, home, policy)
}

func ensureDefault(op *operation, home string, policy Policy) error {
	if _, err := readSource(home, DefaultProfile); err == nil {
		return nil
	} else if !isStateAbsent(err) {
		return err
	}
	staging, err := os.MkdirTemp("", "curator-default-root-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(staging) }()
	if err := os.WriteFile(filepath.Join(staging, contextpkg.ManifestName), []byte(defaultManifest), 0o644); err != nil {
		return err
	}
	_, key, err := contextstore.EnsureState(home, contextlock.KindContext, DefaultProfile, staging)
	if err != nil {
		return err
	}
	members := []contextlock.Member{
		{Kind: contextlock.KindContext, Name: DefaultProfile, StateHash: key, Version: "0.0.0"},
	}
	skills, err := migrateGlobalSkills(home, policy)
	if err != nil {
		return err
	}
	members = append(members, skills...)
	lock := &contextlock.Lock{Root: DefaultProfile, Members: members}
	lock.Sort()
	canonical, err := lock.Canonical()
	if err != nil {
		return err
	}
	sourcePayload, err := marshalSource(Source{Kind: KindLocal})
	if err != nil {
		return err
	}
	return op.publish(map[string][]byte{
		lockPath(home, DefaultProfile):   canonical,
		sourcePath(home, DefaultProfile): sourcePayload,
	})
}

// migrateGlobalSkills snapshots the machine's global skill set at migration
// time (environments §9.4) as skill lock members: every global declaration
// that names a commit — a git tag or revision — is fetched, pinned, stored,
// and audited exactly like an installed member, under the machine gates of
// policy (environments §9.1: the source allowlist, revocation, and the
// always-strict audit). A declaration the lock cannot represent — a branch
// pin, or a local skill with no source identity, since a skill member pins a
// commit with its source and a state pin admits only a context member — is
// left for the skill-pipeline stage that owns live direct declarations (see
// the stage bounds in the package doc).
func migrateGlobalSkills(home string, policy Policy) ([]contextlock.Member, error) {
	global, err := manifest.Load(filepath.Join(home, "global"))
	if err != nil {
		return nil, fmt.Errorf("%s: %v", DiagSourceInvalid, err)
	}
	if global == nil {
		return nil, nil
	}
	manager := newGitManager(home).withPolicy(policy)
	var members []contextlock.Member
	for _, decl := range global.Skills {
		if decl.Git == "" || (decl.Ref.Kind != "tag" && decl.Ref.Kind != "revision") {
			continue
		}
		identity, err := canonicalGit(decl.Git)
		if err != nil {
			return nil, fmt.Errorf("%s: migrate global skill %q: %v", DiagSourceInvalid, decl.Name, err)
		}
		manager.recordRaw(identity, decl.Git)
		if err := manager.fetch(identity); err != nil {
			return nil, fmt.Errorf("%s: migrate global skill %q: %v", DiagSourceInvalid, decl.Name, err)
		}
		dir := manager.repoDir(identity)
		resolved, err := gitops.Resolve(dir, decl.Ref.Kind, decl.Ref.Value)
		if err != nil {
			return nil, fmt.Errorf("%s: migrate global skill %q: %v", DiagSourceInvalid, decl.Name, err)
		}
		entry, err := contextstore.EnsureGit(home, contextlock.KindSkill, decl.Name, dir, resolved.Commit)
		if err != nil {
			return nil, err
		}
		if report, err := contextaudit.DetectAtVersion(entry, "commit "+resolved.Commit, hashing.WriteVersion(), policy.SecretWaivers); err != nil {
			return nil, err
		} else if report.Blocking() {
			finding, _ := report.FirstBlocking()
			return nil, fmt.Errorf("%s: migrated global skill %q carries a blocking finding (%s) in %s", DiagSourceInvalid, decl.Name, finding.Class, finding.File)
		}
		migrated := contextresolve.Resolved{
			Kind: contextlock.KindSkill, Name: decl.Name, Source: identity,
			Commit: resolved.Commit, HashVersion: hashing.WriteVersion(),
		}
		if _, err := strictAuditMember(home, manager, migrated, entry, policy); err != nil {
			// Environments §9.4 names the declaration remedy without
			// supplying capabilities on the skill's behalf or weakening audit.
			if strings.Contains(err.Error(), "audit.capability.network-undeclared") {
				return nil, fmt.Errorf("%s: migrated global skill %q %v; add a covering host glob to capabilities.network in the skill's agent-skill.json (or csk-skill.json when using the legacy alias), or leave the skill unmigrated", DiagSourceInvalid, decl.Name, err)
			}
			return nil, fmt.Errorf("%s: migrated global skill %q %v", DiagSourceInvalid, decl.Name, err)
		}
		members = append(members, contextlock.Member{
			Kind: contextlock.KindSkill, Name: decl.Name, Source: identity, Commit: resolved.Commit,
		})
	}
	return members, nil
}

// loadMachinePolicy resolves the machine gates for profile operations that
// carry no explicit Policy (the bare List, Use, Sync, Update, and
// EnsureDefault entry points, whose migration runs before any caller-held
// policy exists): allowed_sources and audit.revocations from the effective
// machine configuration. It goes through config.Load on the process
// configuration path, so the system overlay with its locked keys and the
// CURATOR_CONFIG override apply exactly as they do for the CLI's
// already-loaded Policy — the migration never re-parses configuration into
// a weaker copy. Callers that already hold a Policy (Install,
// UpdateWithPolicy, and every WithPolicy entry point) never consult it.
//
// Production always calls with home == cfg.Home(), so the loaded path is the
// home's own configuration; library callers operating on any other manager
// home must use the WithPolicy entry points.
//
// A missing configuration file yields an empty policy (permits all, no
// revocations): absence is legitimate. Any other read or parse failure fails
// the caller — a failed read is never an empty policy.
func loadMachinePolicy() (Policy, error) {
	path := config.UserPath()
	metadata, err := stateread.Lstat(path)
	if err != nil {
		return Policy{}, fmt.Errorf("%s: read the machine configuration: %w", DiagSourceInvalid, err)
	}
	if metadata.Kind == stateread.KindAbsent {
		return Policy{OverlaysAllowed: true}, nil
	}
	if metadata.Kind != stateread.KindPresent {
		return Policy{}, fmt.Errorf("%s: read the machine configuration: %w", DiagSourceInvalid,
			stateread.UnusableError(path, fmt.Errorf("unknown metadata state %q", metadata.Kind)))
	}
	cfg, err := config.Load(path, nil)
	if err != nil {
		return Policy{}, fmt.Errorf("%s: read the machine configuration: %v", DiagSourceInvalid, err)
	}
	return PolicyFromConfig(cfg), nil
}

// resyncCurrentScopes re-materializes every scope whose current profile is
// name after its lock moved, under the held operation lock.
func resyncCurrentScopes(op *operation, home, name string, policy Policy) error {
	machine, err := Current(home)
	if err != nil {
		return err
	}
	if machine == name {
		if _, err := useLocked(op, home, name, "", "", false, policy); err != nil {
			return err
		}
	}
	return resyncScopedScopes(op, home, name, policy)
}

// resyncScopedScopes re-materializes every scoped current already on profile
// name, under the held operation lock. It is the scoped half of
// resyncCurrentScopes, split out so a reinstall activation — which switches
// the machine scope itself through useLocked — still converges the scoped
// currents without re-materializing the machine scope a second time.
func resyncScopedScopes(op *operation, home, name string, policy Policy) error {
	scoped, err := ScopedCurrents(home)
	if err != nil {
		return err
	}
	for scope, current := range scoped {
		if current != name {
			continue
		}
		environment, target := splitScope(scope)
		if _, err := useLocked(op, home, name, environment, target, false, policy); err != nil {
			return err
		}
	}
	return nil
}
