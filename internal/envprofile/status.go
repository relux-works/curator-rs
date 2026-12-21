// Package envprofile status matrix (environments §12): the profile ×
// environment × surface matrix, read-only. Status recomputes and reports,
// never mutates
// — no fetch, no repair, no adoption, no channel application, no
// onboarding — and derives every row from the same lock-free verifier
// behind env resolve, so the two commands cannot disagree about currency.
// Warnings never make a row non-current (§12): size advisories, tool
// version skew, seed shadows, acknowledged shadowing paths, and the
// foreign-manager suspicion stay warnings.
package envprofile

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/contextlock"
	"github.com/relux-works/curator-rs/internal/contextmaterialize"
	"github.com/relux-works/curator-rs/internal/contextpkg"
	"github.com/relux-works/curator-rs/internal/contextresolve"
	"github.com/relux-works/curator-rs/internal/envfragment"
	"github.com/relux-works/curator-rs/internal/envmarker"
	"github.com/relux-works/curator-rs/internal/envregistry"
	"github.com/relux-works/curator-rs/internal/gitops"
	"github.com/relux-works/curator-rs/internal/hookapproval"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/pathboundary"
	"github.com/relux-works/curator-rs/internal/registry"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// SurfaceState is one recorded surface row.
type SurfaceState struct {
	Key    string   `json:"key"`
	Paths  []string `json:"paths"`
	Form   string   `json:"form"`
	State  string   `json:"state"`
	Detail string   `json:"detail"`
}

// HomeState is one profile × environment row.
type HomeState struct {
	// Marker absence is established by the verifier, never inferred from
	// Provisioned=false (which also covers failed or malformed reads).
	markerState                 stateread.Kind
	Profile                     string                     `json:"profile"`
	Environment                 string                     `json:"environment"`
	Mode                        string                     `json:"mode"`
	Form                        string                     `json:"form"`
	Home                        string                     `json:"home"`
	Provisioned                 bool                       `json:"provisioned"`
	Current                     bool                       `json:"current"`
	LockHash                    string                     `json:"lock_hash"`
	MarkerHash                  string                     `json:"marker_hash"`
	Surfaces                    []SurfaceState             `json:"surfaces"`
	Passthrough                 []string                   `json:"passthrough"`
	Seeds                       []string                   `json:"seeds"`
	SeedLinks                   []string                   `json:"seed_links"`
	SeededProjects              []string                   `json:"seeded_projects"`
	CodexSeedRecord             *envmarker.CodexSeedRecord `json:"codex_seed_record,omitempty"`
	NativeMCPServers            []string                   `json:"native_mcp_servers,omitempty"`
	NativeMCPServersDisposition string                     `json:"native_mcp_servers_disposition,omitempty"`
	BackupsKnown                bool                       `json:"backups_known"`
	Backups                     int                        `json:"backups"`
	BackupsOldest               string                     `json:"backups_oldest"`
	BackupsNewest               string                     `json:"backups_newest"`
	Findings                    []string                   `json:"findings"`
	Warnings                    []string                   `json:"warnings"`
}

// ScopeHome carries both doors of a current profile (§8.1): the native
// home and the managed home with its provisioning state.
type ScopeHome struct {
	NativeSkills     *SurfaceState    `json:"native_skills,omitempty"`
	Scope            string           `json:"scope"`
	Profile          string           `json:"profile"`
	Environment      string           `json:"environment"`
	Native           string           `json:"native"`
	Managed          string           `json:"managed"`
	Provisioned      bool             `json:"provisioned"`
	ProvisionedKnown bool             `json:"provisioned_known"`
	Diagnostic       *StateDiagnostic `json:"diagnostic,omitempty"`
}

// StateDiagnostic identifies a manager-owned read that prevented status
// from establishing a row's state.
type StateDiagnostic struct {
	Code   string `json:"code"`
	Path   string `json:"path"`
	Detail string `json:"detail,omitempty"`
}

// AdapterState carries the recorded and detected tool release per adapter
// (§7.9).
type AdapterState struct {
	ID        string   `json:"id"`
	Recorded  string   `json:"recorded"`
	Detected  string   `json:"detected"`
	Supported []string `json:"supported"`
}

// TargetState carries one secondary-target row (§7.6, §12).
type TargetState struct {
	ID            string `json:"id"`
	Adapter       string `json:"adapter"`
	Participating bool   `json:"participating"`
	Consented     bool   `json:"consented"`
	Detail        string `json:"detail"`
	Ungoverned    string `json:"ungoverned"`
}

// MemberState is one lock context member with its weight (§12).
type MemberState struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Weight int64  `json:"weight"`
}

// PrecedenceState carries the precedence primitives per activation (§12).
type PrecedenceState struct {
	Winner    string `json:"winner"`
	Placement string `json:"placement"`
}

// ProfileState carries the lock's context members with weights and the
// precedence primitives per activation (§12).
type ProfileState struct {
	Profile    string          `json:"profile"`
	LockHash   string          `json:"lock_hash"`
	Members    []MemberState   `json:"members"`
	Precedence PrecedenceState `json:"precedence"`
	// TransitiveSystemModules is the effective §12.1 admission policy.
	TransitiveSystemModules string `json:"transitive_system_modules"`
	// DroppedSystemModules names every system module the drop policy
	// skips for the profile, in emitted order (§3, §12). It is empty
	// under the error policy, where nothing is skipped.
	DroppedSystemModules []DroppedSystemModule `json:"dropped_system_modules"`
}

// DroppedSystemModule names one system module the drop policy skips, by
// package and manifest path.
type DroppedSystemModule struct {
	Package string `json:"package"`
	Path    string `json:"path"`
}

// Provider verdicts for the §11/§12 umbrella provider posture rows: the
// trust verdict of one curator-<name> executable under the active
// revision.
const (
	// ProviderTrusted resolves inside the trust roots with no warning.
	ProviderTrusted = "trusted"
	// ProviderOutsideTrustRoots resolves outside the trust roots with
	// the revision-A warning and stays current.
	ProviderOutsideTrustRoots = "outside_trust_roots"
	// ProviderRefused is refused with subcommand_provider_untrusted.
	ProviderRefused = "refused"
	// ProviderMissing is absent with subcommand_provider_missing.
	ProviderMissing = "missing"
	// ProviderUnreadable failed with
	// subcommand_provider_root_unreadable.
	ProviderUnreadable = "unreadable"
)

// ProviderState is one §12 umbrella provider row: the resolved
// absolute provider path with its trust verdict. Resolved is set when
// the revision selected the provider; RefusedPath names the refused
// path on a refusal; Diagnostic names the closed §11.1 outcome when
// the row is not a silent success.
type ProviderState struct {
	Name                string   `json:"name"`
	Executable          string   `json:"executable"`
	Resolved            *string  `json:"resolved"`
	RefusedPath         *string  `json:"refused_path,omitempty"`
	Verdict             string   `json:"verdict"`
	Diagnostic          *string  `json:"diagnostic,omitempty"`
	Current             bool     `json:"current"`
	TrustRoots          []string `json:"trust_roots_consulted"`
	UnreadableDirectory *string  `json:"unreadable_directory,omitempty"`
}

// SourceSignerPosture reports the verification state for one locked Git
// member's source (environments §12).
type SourceSignerPosture struct {
	Profile      string `json:"profile"`
	Kind         string `json:"kind"`
	Name         string `json:"name"`
	Source       string `json:"source"`
	State        string `json:"state"`
	Signer       string `json:"signer"`
	Current      bool   `json:"current"`
	Verification string `json:"verification,omitempty"`
	Diagnostic   string `json:"diagnostic,omitempty"`
	Hint         string `json:"hint,omitempty"`
}

// DeclarationScope repeats the §2.3 surfacing rows for the current
// profile of one reported scope, in row order without the LF.
type DeclarationScope struct {
	Scope   string   `json:"scope"`
	Profile string   `json:"profile"`
	Rows    []string `json:"rows"`
}

// CodexSeedRuleState reports the manager-shipped seed behavior and its
// provenance (§12). It is informational and never changes row currency.
type CodexSeedRuleState struct {
	Revision   string `json:"revision"`
	Provenance string `json:"provenance"`
}

// Status is the whole matrix.
type Status struct {
	Homes                    []HomeState       `json:"homes"`
	Scopes                   []ScopeHome       `json:"scopes"`
	Adapters                 []AdapterState    `json:"adapters"`
	Targets                  []TargetState     `json:"targets"`
	Profiles                 []ProfileState    `json:"profiles"`
	Providers                []ProviderState   `json:"providers"`
	UnregisteredEnvironments []string          `json:"unregistered_environments"`
	Orphans                  []string          `json:"orphans"`
	Diagnostics              []StateDiagnostic `json:"diagnostics,omitempty"`
	Notes                    []string          `json:"notes"`
	NonCurrent               bool              `json:"non_current"`
	// ShellHookTrust is the shell-hook trust posture (Manager profile
	// §8.6): one row per known project env file. A changed file, or a
	// recorded file whose bytes are missing or unreadable, makes the
	// matrix non-current; an unapproved file whose bytes read is a
	// warning row.
	ShellHookTrust []hookapproval.Posture `json:"shell_hook_trust"`
	// ShellHookTrustWarnings names malformed approval lines (skipped,
	// never repaired) or an unreadable approval state. The key is
	// present only when non-empty, so JSON consumers see the same read
	// failures the human output prints; an unreadable approval state
	// additionally makes the matrix non-current.
	ShellHookTrustWarnings []string `json:"shell_hook_trust_warnings,omitempty"`
	// S4Profile is the active §10.3 passthrough profile, and
	// PassableEnvNames the effective allowlist under it: nil renders
	// null and means unbounded (environments §12).
	S4Profile        string   `json:"s4_profile"`
	PassableEnvNames []string `json:"passable_env_names"`
	// Warnings carries machine-level warnings: the
	// mcp_package_allowlist_empty row when the MCP package allowlist is
	// empty, and unreadable-declaration notices. Warnings never make a
	// row non-current (§12).
	Warnings []string `json:"warnings"`
	// CodexSeedRule is the manager-wide §12 codex-seed posture row.
	CodexSeedRule CodexSeedRuleState `json:"codex_seed_rule"`
	// MCPDeclarations repeats the §2.3 surfacing rows for the current
	// profile of each scope reported.
	MCPDeclarations []DeclarationScope `json:"mcp_declarations"`
	// RequireCurrentProfile reports the locked require_current_profile
	// requirement (environments §12.2): when the system file locks the
	// key to a profile name, env status reports it. Nil means no
	// requirement.
	RequireCurrentProfile *string `json:"require_current_profile,omitempty"`
	// RequireCurrentLocked reports whether the requirement is locked.
	RequireCurrentLocked bool `json:"require_current_profile_locked,omitempty"`
	// RegistryPosture reports the persisted registry page-boundary high-water
	// and the verified-boundary posture. It is attached by the CLI because the
	// CLI owns configured registry trust anchors.
	RegistryPosture []registry.BoundaryPosture `json:"registry_posture"`
	// RequireSourceSigners reports the effective machine value (§12.1).
	RequireSourceSigners bool `json:"require_source_signers"`
	// SourceSignerPosture re-verifies locked Git pins from local source state
	// without fetching (§12).
	SourceSignerPosture []SourceSignerPosture `json:"source_signers"`
	// UpdateConfirmation reports the shipped section 9.2 behavior.
	UpdateConfirmationRevision string `json:"update_confirmation_revision"`
	UpdateConfirmationBehavior string `json:"update_confirmation_behavior"`
	// SecurityPostureRows is the manager §10 inventory. Schema 1 reports
	// no env-status posture inventory; schema 2 carries the same closed
	// rows as curator status.
	SecurityPostureRows []config.SecurityPostureRow `json:"security_posture_rows"`
}

// StatusRequest scopes one status computation. The seams mirror
// ResolveRequest so tests pin homes without touching the process.
type StatusRequest struct {
	Home         string
	Machine      envregistry.MachineConfig
	Detect       func(envregistry.Adapter) string
	NativeHomeOf func(string) (string, error)
	OperatorXDG  string
	// Policy carries the machine gates; the zero value reports the pair
	// default (environments §6, §12.1).
	Policy Policy
	// ProbeTarget reports whether a secondary target's probe path exists.
	// Nil means unprobed: auto participation finds nothing.
	ProbeTarget func(envregistry.Target) bool
	// LaunchDir is the directory project entries are reported against.
	LaunchDir string
	// passthrough inspection seams mirror ResolveRequest for deterministic
	// production-entry tests of failed lstat/readlink operations.
	passthroughLstat    func(string) (os.FileInfo, error)
	passthroughReadlink func(string) (string, error)
	museTargetStat      func(string) (os.FileInfo, error)
	readStateFile       func(string) (stateread.File, error)
	readRegularFile     func(string) (stateread.File, error)
	readStateDirectory  func(string) (stateread.Directory, error)
	// codexSeedRevisionForTest exercises retained, non-shipped posture rows
	// without mutating the registry singleton.
	codexSeedRevisionForTest string
	boundaryOwnerLookup      pathboundary.OwnerLookup
	profileStoreErrors       map[string]error
}

func (req *StatusRequest) resolve() ResolveRequest {
	return ResolveRequest{
		readOnly:                 true,
		Home:                     req.Home,
		Machine:                  req.Machine,
		Detect:                   req.Detect,
		NativeHomeOf:             req.NativeHomeOf,
		OperatorXDG:              req.OperatorXDG,
		LaunchDir:                req.LaunchDir,
		Policy:                   req.Policy,
		codexSeedRevisionForTest: req.codexSeedRevisionForTest,
		passthroughLstat:         req.passthroughLstat,
		passthroughReadlink:      req.passthroughReadlink,
		museTargetStat:           req.museTargetStat,
		readStateFile:            req.readStateFile,
		readRegularFile:          req.readRegularFile,
		boundaryOwnerLookup:      req.boundaryOwnerLookup,
	}
}

// StatusOf recomputes the profile × environment × surface matrix.
func StatusOf(req StatusRequest) (*Status, error) {
	shippedCodexSeedRevision := envregistry.CodexSeedRevision
	if req.codexSeedRevisionForTest != "" {
		if req.codexSeedRevisionForTest != envregistry.CodexSeedRevisionA && req.codexSeedRevisionForTest != envregistry.CodexSeedRevisionB {
			return nil, fmt.Errorf("invalid Codex seed revision test override %q", req.codexSeedRevisionForTest)
		}
		shippedCodexSeedRevision = req.codexSeedRevisionForTest
	}
	status := &Status{CodexSeedRule: CodexSeedRuleState{
		Revision:   shippedCodexSeedRevision,
		Provenance: "shipped",
	}}
	status.Notes = append(status.Notes, "Muse: monolithic root context delivered at config/muse/AGENTS.md (verified on 1.4.7, 1.4.7-R6101.1); native root suppresses foreign personal rules fallback, but foreign personal skills persist; managed exec requires --no-foreign-personal-context when the target is materialized; interactive requires -c context.foreign_personal_skills=false (JSON boolean) when the target is materialized; serve cannot exclude foreign personal context (foreign-personal-context isolation gap), so required serve exclusion refuses; workspace AGENTS.md prevailed in observed conflicts (recorded residual, not a general precedence guarantee); 1.4.8 on macOS 27: file backend login, subsequent file backend with zero Keychain access, and shared file link verified; 1.4.8 exclusion qualification unknown until the exact build replays P1–P4 on both forms, root present/absent, foreign rules/skills separately, each exclusion spelling, Curator link and regular-file snapshot, and workspace conflict; record loader observations separately from model-visible behavior; model-visible foreign removal, skills discovery, system-prompt discovery, refresh semantics, and state/cache internal layouts remain unverified; Linux and Windows native Muse login and refresh remain unqualified")
	status.Notes = append(status.Notes, "opencode skills come from the machine-current profile, split-brain by construction (§7.1)")
	status.Notes = append(status.Notes, envregistry.StatusNotes()...)
	if req.Policy.SecurityPosture == config.SecurityPostureHardened && len(req.Policy.AllowedSources) == 0 {
		status.NonCurrent = true
	}
	if req.Policy.SecurityPosture == config.SecurityPostureHardened && req.Machine.PassableEnvNamesSet && req.Machine.PassableEnvNames == nil {
		status.NonCurrent = true
	}
	// §12.2: env status reports the locked require_current_profile
	// requirement. The policy already carries the effective knob and its
	// locked bit from the loaded configuration.
	if req.Policy.RequireCurrent != nil {
		value := *req.Policy.RequireCurrent
		status.RequireCurrentProfile = &value
		status.RequireCurrentLocked = req.Policy.RequireCurrentLocked
	}
	status.RequireSourceSigners = req.Policy.RequireSourceSigners
	status.UpdateConfirmationRevision = "B-flip"
	status.UpdateConfirmationBehavior = "a triggered update delta refuses profile_update_confirmation_required unless --confirm-system-delta is given"
	infos, err := statusProfilesWithOwner(req.Home, req.boundaryOwnerLookup)
	if err != nil {
		return nil, err
	}
	req.profileStoreErrors = make(map[string]error, len(infos))
	for _, info := range infos {
		if err := validateProfileStoreState(req.Home, info.Name, req.readRegularFile, req.boundaryOwnerLookup); err != nil {
			req.profileStoreErrors[info.Name] = err
		}
	}
	installed := map[string]bool{}
	for _, info := range infos {
		installed[info.Name] = true
		for _, adapter := range envregistry.Registry {
			if adapter.ID == envregistry.CodexCLI {
				adapter.CodexSeedRevision = shippedCodexSeedRevision
			}
			status.Homes = append(status.Homes, homeState(req, info.Name, adapter))
		}
	}
	status.Scopes, status.Diagnostics = scopeHomes(req, installed)
	// Only rows of a profile that is current in some reported scope
	// decide currency; other profiles' rows stay informational (a
	// never-used profile's unprovisioned homes are not a finding).
	currentProfiles := map[string]bool{}
	for _, scope := range status.Scopes {
		currentProfiles[scope.Profile] = true
	}
	for _, state := range status.Homes {
		// Muse is explicitly provisioned. An absent optional home stays
		// informational; failed marker or backup reads still fail --check.
		if state.Environment == envregistry.Muse && state.markerState == stateread.KindAbsent && state.BackupsKnown {
			continue
		}
		if regAdapter, err := envregistry.ByID(state.Environment); err == nil && regAdapter.ManagedOnly && state.markerState == stateread.KindAbsent && state.BackupsKnown {
			continue
		}
		if !state.Current && currentProfiles[state.Profile] {
			status.NonCurrent = true
		}
	}
	for _, scope := range status.Scopes {
		if scope.Diagnostic != nil || (scope.NativeSkills != nil && scope.NativeSkills.State != "current") {
			status.NonCurrent = true
		}
	}
	status.Adapters = adapterStates(req)
	status.Targets = targetStates(req)
	var profileDiagnostics []StateDiagnostic
	status.Profiles, profileDiagnostics, err = profileStates(req, infos)
	if err != nil {
		return nil, err
	}
	status.Diagnostics = append(status.Diagnostics, profileDiagnostics...)
	status.SourceSignerPosture = sourceSignerPosture(req, infos)
	for _, row := range status.SourceSignerPosture {
		if row.State == "enforced" && (!row.Current || row.Verification == "failed" || row.Verification == "unavailable") {
			status.NonCurrent = true
		}
	}
	status.UnregisteredEnvironments = unregisteredEnvironments(req.Machine)
	var orphanDiagnostics []StateDiagnostic
	status.Orphans, orphanDiagnostics = orphanHomes(req.Home, installed)
	status.Diagnostics = append(status.Diagnostics, orphanDiagnostics...)
	if len(status.Diagnostics) > 0 {
		status.NonCurrent = true
	}
	// §12 posture: the active S4 profile with the effective
	// passable_env_names, the allowlist-empty warning row, and the
	// §2.3 surfacing rows for the current profile of each reported
	// scope. None of them affects currency.
	status.S4Profile = string(envfragment.ActiveS4Profile)
	status.PassableEnvNames = envfragment.EffectivePassable(
		req.Machine.PassableEnvNames, req.Machine.PassableEnvNamesSet,
		envfragment.ActiveS4Profile)
	if warning := AllowlistEmptyWarning(req.Policy.MCPAllowlist); warning != "" {
		status.Warnings = append(status.Warnings, warning)
	}
	declarations, declarationWarnings := declarationScopes(req, installed)
	status.MCPDeclarations = declarations
	status.Warnings = append(status.Warnings, declarationWarnings...)
	if req.Policy.SecurityPosture == config.SecurityPostureHardened && len(req.Policy.MCPAllowlist) == 0 {
		for _, declaration := range declarations {
			if len(declaration.Rows) > 0 {
				status.NonCurrent = true
				break
			}
		}
	}
	if len(status.Orphans) > 0 {
		status.NonCurrent = true
	}
	// Shell-hook trust posture (Manager profile §8.6): every recorded
	// path, plus the env files of the project the launch directory is
	// inside, if any. Read-only; a changed file, a recorded file whose
	// bytes are missing or unreadable, or an unreadable approval state is
	// non-current, while an unapproved file whose bytes read stays a
	// warning row.
	stateUnreadable := false
	status.ShellHookTrust, status.ShellHookTrustWarnings, stateUnreadable = hookapproval.AssessFailClosedDetailed(req.Home, trustProjectCandidates(req.LaunchDir))
	for _, row := range status.ShellHookTrust {
		if row.NonCurrent() {
			status.NonCurrent = true
			break
		}
	}
	if stateUnreadable {
		status.NonCurrent = true
	}
	sort.Slice(status.Homes, func(i, j int) bool {
		if status.Homes[i].Profile != status.Homes[j].Profile {
			return status.Homes[i].Profile < status.Homes[j].Profile
		}
		return status.Homes[i].Environment < status.Homes[j].Environment
	})
	sort.Strings(status.Orphans)
	sort.Slice(status.Diagnostics, func(i, j int) bool {
		if status.Diagnostics[i].Path != status.Diagnostics[j].Path {
			return status.Diagnostics[i].Path < status.Diagnostics[j].Path
		}
		if status.Diagnostics[i].Code != status.Diagnostics[j].Code {
			return status.Diagnostics[i].Code < status.Diagnostics[j].Code
		}
		return status.Diagnostics[i].Detail < status.Diagnostics[j].Detail
	})
	return status, nil
}

// statusProfiles enumerates profile source records without requiring their
// locks to be readable. The status row then reports environment_store_untrusted
// and unknown currency instead of dropping a profile from status entirely.
func statusProfilesWithOwner(home string, owner pathboundary.OwnerLookup) ([]Info, error) {
	listing, err := stateread.ReadDir(ProfilesDir(home))
	if err != nil {
		return nil, err
	}
	if listing.Kind == stateread.KindAbsent {
		return nil, nil
	}
	var infos []Info
	for _, entry := range listing.Entries {
		if !entry.IsDir() || !identifiers.Valid(entry.Name()) {
			continue
		}
		source, err := readSource(home, entry.Name())
		if err != nil && isStateAbsent(err) {
			continue
		}
		info := Info{Name: entry.Name()}
		if err == nil {
			info.Source = source
		}
		if boundaryErr := validateLockBoundary(home, entry.Name(), owner); boundaryErr == nil {
			if lock, _, lockErr := readLock(home, entry.Name()); lockErr == nil {
				info.Lock = lock
			}
		}
		infos = append(infos, info)
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Name < infos[j].Name })
	return infos, nil
}

func sourceSignerPosture(req StatusRequest, infos []Info) []SourceSignerPosture {
	manager := newReadOnlyGitManager(req.Home).withPolicy(req.Policy)
	var rows []SourceSignerPosture
	for _, info := range infos {
		if info.Lock == nil {
			continue
		}
		for _, member := range info.Lock.Members {
			if member.Source == "" {
				continue
			}
			row := SourceSignerPosture{
				Profile: info.Name, Kind: member.Kind, Name: member.Name,
				Source: member.Source, Signer: "unknown", Current: true,
			}
			allowed, configured := req.Policy.SourceSigners[member.Source]
			if !configured {
				if req.Policy.RequireSourceSigners {
					row.State = "required-missing"
				} else {
					row.State = "unconfigured"
				}
				rows = append(rows, row)
				continue
			}
			row.State = "enforced"
			tag := lockedMemberTag(manager.repoDir(member.Source), member)
			evidence, available, verifyErr := manager.VerifyCandidateLocal(member.Source, tag, member.Commit, allowed)
			if signer, ok := verifiedAllowedSigner(evidence, allowed); ok {
				row.Verification = "verified"
				row.Signer = contextresolve.FormatSigner(signer)
				rows = append(rows, row)
				continue
			}
			if (!available && verifyErr == nil) || errors.Is(verifyErr, errSignerVerificationUnavailable) {
				row.Verification = "unavailable"
				row.Diagnostic = "signer_verification_unavailable"
				cause := "local source objects are unavailable"
				if verifyErr != nil {
					cause = signatureDiagnostic([]byte(verifyErr.Error()))
				}
				row.Hint = cause + "; verify through an explicit mutation: curator profile update " + info.Name
				// §12 distinguishes a pin that cannot be reverified because
				// local material is absent from a pin that fails verification.
				// Unknown signer material is not evidence of drift; expose the
				// unknown posture while keeping the recorded pin current.
				rows = append(rows, row)
				continue
			}
			row.Verification = "failed"
			// Preserve the established enforced-failure currency verdict.
			row.Current = false
			rows = append(rows, row)
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Profile != rows[j].Profile {
			return rows[i].Profile < rows[j].Profile
		}
		if rows[i].Kind != rows[j].Kind {
			return rows[i].Kind < rows[j].Kind
		}
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func lockedMemberTag(repo string, member contextlock.Member) string {
	if member.Version == "" {
		return ""
	}
	tag := "v" + member.Version
	command := exec.Command("git", "-C", repo, "rev-parse", "--verify", "refs/tags/"+tag+"^{commit}") // #nosec G204 -- version is validated in the lock schema
	command.Env = gitops.ReadOnlyEnv()
	output, err := command.Output()
	if err != nil || strings.TrimSpace(string(output)) != member.Commit {
		return ""
	}
	return tag
}

func verifiedAllowedSigner(evidence contextresolve.CandidateSignatures, allowed []contextresolve.Signer) (contextresolve.Signer, bool) {
	for _, signature := range []contextresolve.SignatureEvidence{evidence.Tag, evidence.Commit} {
		if signature.Present && signature.Valid && contextresolve.IsAllowedSigner(signature.Signer, allowed) {
			return signature.Signer, true
		}
	}
	return contextresolve.Signer{}, false
}

// trustProjectCandidates returns the two hook-sourced env files of the
// project the launch directory is inside, or nothing when it is inside no
// project. An empty launch directory means the process working directory,
// matching the resolve verifier.
func trustProjectCandidates(launchDir string) []string {
	if launchDir == "" {
		var err error
		launchDir, err = os.Getwd()
		if err != nil {
			return nil
		}
	}
	root, ok := trustProjectRoot(launchDir)
	if !ok {
		return nil
	}
	return []string{
		filepath.Join(root, ".agents", "env.sh"),
		filepath.Join(root, ".agents", "env.ps1"),
	}
}

// trustProjectRoot searches upward from start for the nearest directory
// carrying Skillfile.json.
func trustProjectRoot(start string) (string, bool) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", false
	}
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, manifest.Name)); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// homeState verifies one profile × environment through the resolve
// verifier and projects the verdict onto a status row.
func homeState(req StatusRequest, profile string, adapter envregistry.Adapter) HomeState {
	resolve := req.resolve()
	resolve.Profile = profile
	resolve.EnvID = adapter.ID
	if resolve.LaunchDir == "" {
		resolve.LaunchDir, _ = os.Getwd()
	}
	state := HomeState{
		Profile:     profile,
		Environment: adapter.ID,
		Mode:        envmarker.ModeManagedHome,
		Home:        ManagedHomeDir(req.Home, profile, adapter.ID),
	}
	if adapter.ID != envregistry.CodexCLI {
		state.NativeMCPServersDisposition = "none"
	}
	if req.profileStoreErrors == nil {
		if err := validateProfileStoreState(req.Home, profile, req.readRegularFile, req.boundaryOwnerLookup); err != nil {
			state.Findings = append(state.Findings, err.Error())
			return state
		}
	} else if err := req.profileStoreErrors[profile]; err != nil {
		state.Findings = append(state.Findings, err.Error())
		return state
	}
	source, lock, hash, err := loadResolveInputsWithOwner(req.Home, profile, req.readRegularFile, req.boundaryOwnerLookup)
	if err != nil {
		state.Findings = append(state.Findings, err.Error())
		return state
	}
	if err := validateMarkerBoundary(req.Home, profile, adapter.ID, req.boundaryOwnerLookup); err != nil {
		state.Findings = append(state.Findings, err.Error())
		return state
	}
	if err := validateProfilePathSources(profile, source, req.Policy); err != nil {
		state.Findings = append(state.Findings, err.Error())
		return state
	}
	state.LockHash = hash
	if req.readStateDirectory == nil {
		state.Backups, state.BackupsOldest, state.BackupsNewest, err = backupAges(state.Home)
	} else {
		state.Backups, state.BackupsOldest, state.BackupsNewest, err = backupAgesWith(state.Home, req.readStateDirectory)
	}
	if err != nil {
		state.Findings = append(state.Findings, envregistry.DiagBackupRecordUnreadable+": "+err.Error())
	} else {
		state.BackupsKnown = true
	}
	verdict := verifyHomeContent(&resolve, adapter, source, lock, hash)
	state.markerState = verdict.markerState
	state.Warnings = append(state.Warnings, verdict.warnings...)
	if adapter.ID == envregistry.Muse && verdict.plan != nil && verdict.plan.credentialPolicy != nil {
		policy := verdict.plan.credentialPolicy
		state.Warnings = append(state.Warnings, fmt.Sprintf("Muse credential policy: effective backend=%s; isolation=%s (optimistic admission; refresh behavior unknown)", policy.effectiveStore, policy.isolation))
	}
	if adapter.ForcedCredentialStore != "" && verdict.plan != nil && verdict.plan.credentialPolicy != nil {
		policy := verdict.plan.credentialPolicy
		state.Warnings = append(state.Warnings, fmt.Sprintf("%s credential policy: effective backend=%s; isolation=%s", adapter.ID, policy.effectiveStore, policy.isolation))
	}
	if verdict.marker == nil {
		state.Findings = append(state.Findings, verdict.reasons...)
		return state
	}
	state.Provisioned = true
	marker := verdict.marker
	state.Form = markerForm(marker)
	state.MarkerHash = marker.Profile.LockSHA256
	if verdict.plan != nil {
		for _, key := range marker.SortedSurfaceKeys() {
			surface := marker.Surfaces[key]
			detail := verdict.surfaceState[key]
			if detail == "" {
				detail = "current"
			}
			state.Surfaces = append(state.Surfaces, SurfaceState{
				Key: key, Paths: surface.Paths, Form: surface.Form,
				State: detail, Detail: detail,
			})
		}
	}
	if marker.Passthrough != nil {
		for _, entry := range *marker.Passthrough {
			if entry.Path == "" {
				state.Passthrough = append(state.Passthrough, entry.Strategy)
			} else {
				state.Passthrough = append(state.Passthrough, entry.Path+" ("+entry.Strategy+")")
			}
		}
	}
	if marker.Seeds != nil {
		state.Seeds = append([]string{}, *marker.Seeds...)
	}
	state.SeedLinks = append([]string{}, marker.SeedLinks...)
	state.SeededProjects = append([]string{}, marker.SeededProjects...)
	if adapter.ID == envregistry.CodexCLI {
		state.CodexSeedRecord = cloneCodexSeedRecord(marker.CodexSeedRecord)
		state.Warnings = append(state.Warnings, codexSeedStatusWarnings(marker, &state, adapter.CodexSeedRevision)...)
	}
	for _, reason := range verdict.reasons {
		diagnostic := reason
		if strings.HasPrefix(reason, "passthrough entry") && strings.Contains(reason, "is detached") {
			diagnostic = envregistry.DiagPassthroughDetached + ": " + reason
		}
		state.Findings = append(state.Findings, diagnostic)
	}
	// A declared shadowing path that exists is non-current by default and
	// a current warning under shadow_acknowledged (§7.5).
	if verdict.plan != nil {
		for _, shadow := range verdict.plan.adapter.Shadows {
			if _, err := os.Lstat(filepath.Join(verdict.plan.homeDir, filepath.FromSlash(shadow.Path))); err != nil {
				continue
			}
			if req.Machine.ShadowAcknowledges(adapter.ID, shadow.Path) {
				state.Warnings = append(state.Warnings, fmt.Sprintf("%s: %s is acknowledged and stays a warning", envregistry.DiagShadowingPresent, shadow.Path))
			} else {
				state.Findings = append(state.Findings, fmt.Sprintf("%s: %s exists and makes %s inert", envregistry.DiagShadowingPresent, shadow.Path, shadow.Surface))
			}
		}
	}
	state.Current = len(state.Findings) == 0
	return state
}

func cloneCodexSeedRecord(record *envmarker.CodexSeedRecord) *envmarker.CodexSeedRecord {
	if record == nil {
		return nil
	}
	cloned := *record
	cloned.NativeMCPServers = append([]string{}, record.NativeMCPServers...)
	return &cloned
}

// codexSeedStatusWarnings reports the recorded seed snapshot for one managed
// Codex home. Revision-A homes retain their inherited base and stay current
// with warnings; revision-B names were stripped and are not inherited
// (§7.4, §7.7, §7.8, §8.2, §12).
func codexSeedStatusWarnings(marker *envmarker.Marker, state *HomeState, shippedRevision string) []string {
	record := marker.CodexSeedRecord
	if record == nil {
		state.NativeMCPServersDisposition = "unknown"
		return []string{fmt.Sprintf("%s: this managed Codex home predates the seed record; re-provision it to apply seed revision %s", envregistry.DiagMCPSeedUnstripped, shippedRevision)}
	}
	state.NativeMCPServers = append([]string{}, record.NativeMCPServers...)
	if len(record.NativeMCPServers) == 0 {
		state.NativeMCPServersDisposition = "none"
		return nil
	}
	switch record.Revision {
	case envregistry.CodexSeedRevisionA:
		state.NativeMCPServersDisposition = "ungoverned"
		warnings := []string{fmt.Sprintf("%s: native Codex MCP servers %s remain in this managed home outside the profile lock and MCP allowlist", envregistry.DiagMCPNativeServersUngoverned, strings.Join(record.NativeMCPServers, ", "))}
		if record.Revision == envregistry.CodexSeedRevisionA && (shippedRevision == envregistry.CodexSeedRevisionB || shippedRevision == envregistry.CodexSeedRevisionC) {
			warnings = append(warnings, fmt.Sprintf("%s: this home retains revision-A native MCP servers; re-provision it to apply seed revision %s", envregistry.DiagMCPSeedUnstripped, shippedRevision))
		}
		return warnings
	case envregistry.CodexSeedRevisionB, envregistry.CodexSeedRevisionC:
		state.NativeMCPServersDisposition = "not-inherited"
		return []string{fmt.Sprintf("%s: native Codex MCP servers %s were stripped from config.toml and are not inherited", envregistry.DiagMCPNativeServersNotInherited, strings.Join(record.NativeMCPServers, ", "))}
	default:
		// Marker validation closes the revision set to A, B and C.
		state.NativeMCPServersDisposition = "unknown"
		return []string{fmt.Sprintf("%s: this managed Codex home records unsupported seed revision %q", envregistry.DiagMCPSeedUnstripped, record.Revision)}
	}
}

func markerForm(marker *envmarker.Marker) string {
	if surface, ok := marker.Surfaces[envmarker.SurfaceRootContext]; ok {
		return surface.Form
	}
	return ""
}

// backupAges counts the versioned backup generations beside the marker
// and reports the oldest and newest ages (§8.3, §8.4.1, §12).
func backupAges(homeDir string) (int, string, string, error) {
	return backupAgesWith(homeDir, stateread.ReadDir)
}

func backupAgesWith(homeDir string, readDirectory func(string) (stateread.Directory, error)) (int, string, string, error) {
	root := filepath.Join(homeDir, ".agent-environment-backup")
	listing, err := readDirectory(root)
	if err != nil {
		return 0, "-", "-", err
	}
	if listing.Kind == stateread.KindAbsent {
		return 0, "-", "-", nil
	}
	count := 0
	var oldest, newest time.Time
	for _, entry := range listing.Entries {
		info, err := entry.Info()
		if err != nil {
			return 0, "-", "-", stateread.UnusableError(filepath.Join(root, entry.Name()), err)
		}
		if !info.IsDir() {
			continue
		}
		count++
		if oldest.IsZero() || info.ModTime().Before(oldest) {
			oldest = info.ModTime()
		}
		if newest.IsZero() || info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if count == 0 {
		return 0, "-", "-", nil
	}
	now := time.Now()
	return count, ageString(now.Sub(oldest)), ageString(now.Sub(newest)), nil
}

func ageString(duration time.Duration) string {
	if duration < time.Hour {
		return fmt.Sprintf("%dm", int(duration.Minutes()))
	}
	if duration < 24*time.Hour {
		return fmt.Sprintf("%dh", int(duration.Hours()))
	}
	return fmt.Sprintf("%dd", int(duration.Hours()/24))
}

// profileStates reports the lock's context members with weights and the
// precedence primitives per activation (§12): one row per installed
// profile. Precedence is the effective machine policy.
func profileStates(req StatusRequest, infos []Info) ([]ProfileState, []StateDiagnostic, error) {
	var out []ProfileState
	var diagnostics []StateDiagnostic
	for _, info := range infos {
		_, lock, hash, err := loadResolveInputsWithOwner(req.Home, info.Name, req.readRegularFile, req.boundaryOwnerLookup)
		if err != nil || lock == nil {
			continue
		}
		members := make([]MemberState, 0, len(lock.Members))
		for _, member := range lock.Members {
			members = append(members, MemberState{Kind: member.Kind, Name: member.Name, Weight: member.Weight})
		}
		sort.Slice(members, func(i, j int) bool {
			if members[i].Kind != members[j].Kind {
				return members[i].Kind < members[j].Kind
			}
			return members[i].Name < members[j].Name
		})
		precedence := req.Policy.Precedence()
		transitive, err := effectiveTransitivePolicy(req.Policy)
		if err != nil {
			return nil, nil, err
		}
		dropped, diagnostic, err := droppedSystemModulesOf(req.Home, lock, req.Policy)
		if err != nil {
			return nil, nil, err
		}
		if diagnostic != nil {
			diagnostics = append(diagnostics, *diagnostic)
		}
		out = append(out, ProfileState{
			Profile:  info.Name,
			LockHash: hash,
			Members:  members,
			Precedence: PrecedenceState{
				Winner:    precedence.Winner,
				Placement: precedence.Placement,
			},
			TransitiveSystemModules: transitive,
			DroppedSystemModules:    dropped,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Profile < out[j].Profile })
	return out, diagnostics, nil
}

// effectiveTransitivePolicy reports the policy value status prints: the
// configured knob, defaulting to drop exactly as resolution and
// materialization do.
func effectiveTransitivePolicy(policy Policy) (string, error) {
	return policy.Admission().Policy()
}

// droppedSystemModulesOf recomputes, read-only, the system modules the
// drop policy skips for the profile: every non-admitted system module in
// emitted order that applies to at least one registered adapter. Under
// the error policy nothing is skipped and the list is empty. When a
// transitive manifest cannot be read, the dropped set is unknown; the
// caller reports a diagnostic instead of treating that failure as absence.
func droppedSystemModulesOf(home string, lock *contextlock.Lock, policy Policy) ([]DroppedSystemModule, *StateDiagnostic, error) {
	dropped := []DroppedSystemModule{}
	admission := policy.Admission()
	effective, err := admission.Policy()
	if err != nil {
		return nil, nil, err
	}
	if effective != contextmaterialize.TransitiveDrop {
		return dropped, nil, nil
	}
	order, err := contextmaterialize.EmittedOrder(lock, policy.Precedence())
	if err != nil {
		return nil, nil, err
	}
	direct := contextmaterialize.DirectSet(lock)
	envIDs := registryEnvIDs()
	manager := newReadOnlyGitManager(home)
	for _, member := range order {
		if direct[member.Name] || admission.Waived(member.Name) {
			continue
		}
		root := packageRoot(manager.entryPath(home, resolvedOf(member)), member.Directory)
		manifestPath := filepath.Join(root, contextpkg.ManifestName)
		manifest, err := contextpkg.LoadManifest(root)
		if err != nil {
			return nil, &StateDiagnostic{
				Code:   contextpkg.DiagManifestInvalid,
				Path:   manifestPath,
				Detail: fmt.Sprintf("dropped system modules are unknown for package %q: %v", member.Name, err),
			}, nil
		}
		for _, module := range manifest.Modules {
			class := module.Class
			if class == "" {
				class = "root"
			}
			if class != "system" {
				continue
			}
			applies := false
			for _, env := range envIDs {
				if module.Applies(env) {
					applies = true
					break
				}
			}
			if !applies {
				continue
			}
			dropped = append(dropped, DroppedSystemModule{Package: member.Name, Path: module.Path})
		}
	}
	return dropped, nil, nil
}

// unregisteredEnvironments reports env-ids named in machine configuration
// that the closed registry does not declare (§12).
func unregisteredEnvironments(machine envregistry.MachineConfig) []string {
	seen := map[string]bool{}
	var ids []string
	consider := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		ids = append(ids, id)
	}
	for id := range machine.Forms {
		consider(id)
	}
	for _, perProfile := range machine.Isolation {
		for id := range perProfile {
			consider(id)
		}
	}
	for id := range machine.InPlaceMode {
		consider(id)
	}
	for _, ack := range machine.ShadowAcknowledged {
		consider(ack.Env)
	}
	registered := map[string]bool{}
	for _, adapter := range envregistry.Registry {
		registered[adapter.ID] = true
	}
	var out []string
	for _, id := range ids {
		if !registered[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// scopeHomes reports both homes of the current profile per scope.
func scopeHomes(req StatusRequest, installed map[string]bool) ([]ScopeHome, []StateDiagnostic) {
	var out []ScopeHome
	var diagnostics []StateDiagnostic
	machine, machineErr := Current(req.Home)
	if machineErr != nil {
		diagnostics = append(diagnostics, stateReadDiagnostic(machineErr))
	}
	scoped, scopedErr := ScopedCurrents(req.Home)
	if scopedErr != nil {
		diagnostics = append(diagnostics, stateReadDiagnostic(scopedErr))
		scoped = map[string]string{}
	}
	type scope struct{ name, profile string }
	scopes := []scope{{"machine", machine}}
	for key, profile := range scoped {
		scopes = append(scopes, scope{key, profile})
	}
	for _, item := range scopes {
		if item.profile == "" || !installed[item.profile] {
			continue
		}
		for _, adapter := range envregistry.Registry {
			native := ""
			if req.NativeHomeOf != nil {
				native, _ = req.NativeHomeOf(adapter.ID)
			} else if adapter.ID == envregistry.Muse {
				selector := ResolveRequest{Home: req.Home}
				native, _ = selector.nativeHome(envregistry.Muse)
			} else if legacy, ok := adapterByID(adapter.ID); ok {
				native, _ = NativeHome(legacy)
			} else if adapter.NativeDefaultDir != "" {
				selector := ResolveRequest{Home: req.Home}
				native, _ = selector.nativeHome(adapter.ID)
			}
			managed := ManagedHomeDir(req.Home, item.profile, adapter.ID)
			marker, markerErr := envmarker.Read(managed)
			scope := ScopeHome{
				Scope: item.name, Profile: item.profile,
				Environment: adapter.ID, Native: native,
				Managed: managed, ProvisionedKnown: markerErr == nil,
			}
			if markerErr != nil {
				diagnostic := markerReadDiagnostic(filepath.Join(managed, envmarker.Name), markerErr)
				scope.Diagnostic = &diagnostic
			} else if marker != nil {
				scope.Provisioned = true
			}

			// A machine row shadowed by an environment scope does not own
			// that native surface; nativeSkillsState selects the effective current.
			row, nativeErr := nativeSkillsState(req.Home, item.profile, adapter.ID, req.NativeHomeOf)
			if nativeErr != nil {
				row = &SurfaceState{Key: envmarker.SurfaceSkills, State: DiagSurfaceUnreadable, Detail: nativeErr.Error()}
			}
			scope.NativeSkills = row
			if row != nil && row.State != "current" && scope.Diagnostic == nil {
				scope.Diagnostic = &StateDiagnostic{Code: row.State, Path: native, Detail: row.Detail}
			}
			out = append(out, scope)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].Environment < out[j].Environment
	})
	return out, diagnostics
}

func stateReadDiagnostic(err error) StateDiagnostic {
	var stateErr *stateread.Error
	if errors.As(err, &stateErr) {
		code := stateread.DiagUnreadable
		if stateErr.Kind == stateread.KindAbsent {
			code = stateread.DiagAbsent
		}
		return StateDiagnostic{Code: code, Path: stateErr.Path, Detail: err.Error()}
	}
	return StateDiagnostic{Code: stateread.DiagUnreadable, Detail: err.Error()}
}

// declarationScopes repeats the §2.3 surfacing rows for the current
// profile of each scope reported (environments §12): the machine scope
// first, then every scoped current in key order. A scope whose profile
// is not installed reports nothing; a scope with an empty MCP set
// reports no rows; an installed profile whose lock or declaration
// cannot be read is reported as unreadable, never as an empty set
// (§8.4).
func declarationScopes(req StatusRequest, installed map[string]bool) ([]DeclarationScope, []string) {
	machine, _ := Current(req.Home)
	scoped, _ := ScopedCurrents(req.Home)
	type scope struct{ name, profile string }
	scopes := []scope{{"machine", machine}}
	keys := make([]string, 0, len(scoped))
	for key := range scoped {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		scopes = append(scopes, scope{key, scoped[key]})
	}
	manager := newReadOnlyGitManager(req.Home)
	var out []DeclarationScope
	var warnings []string
	for _, item := range scopes {
		if item.profile == "" || !installed[item.profile] {
			continue
		}
		lock, _, err := readLock(req.Home, item.profile)
		if err != nil || lock == nil {
			warnings = append(warnings, "profile "+item.profile+" lock cannot be read: "+readLockError(err))
			continue
		}
		rows, unreadable := surfacingRows(req.Home, manager, lock)
		for _, warning := range unreadable {
			warnings = append(warnings, item.profile+": "+warning)
		}
		if len(rows) == 0 {
			continue
		}
		out = append(out, DeclarationScope{Scope: item.name, Profile: item.profile, Rows: rows})
	}
	return out, warnings
}

// readLockError renders a lock-read failure without dereferencing nil.
func readLockError(err error) string {
	if err == nil {
		return "no lock"
	}
	return err.Error()
}

// adapterStates reports the recorded and detected tool release per
// adapter (§7.9). Status does not execute a vendor: unavailable metadata
// reports unknown, never matching. Detect may supply an existing observation.
func adapterStates(req StatusRequest) []AdapterState {
	var out []AdapterState
	for _, adapter := range envregistry.Registry {
		var detected string
		if req.Detect != nil {
			detected = req.Detect(adapter)
		}
		if detected == "" {
			detected = "unknown"
		}
		recorded := adapter.VerifiedRelease
		if recorded == "" {
			recorded = "unrecorded"
		}
		out = append(out, AdapterState{
			ID: adapter.ID, Recorded: recorded, Detected: detected,
			Supported: append([]string{}, adapter.Forms...),
		})
	}
	return out
}

// targetStates evaluates secondary-target participation with the standing
// ungoverned note (§7.6, §12).
func targetStates(req StatusRequest) []TargetState {
	var out []TargetState
	for _, target := range envregistry.Targets {
		probe := false
		if req.ProbeTarget != nil {
			probe = req.ProbeTarget(target)
		}
		participating := req.Machine.TargetParticipates(target, func(string) bool { return probe })
		detail := "auto: probe path absent, nothing materialized"
		if req.Machine.TargetParticipation[target.ID] == "enabled" {
			detail = "explicitly enabled"
		} else if probe {
			detail = "auto: probe path exists"
		} else if req.Machine.TargetParticipation[target.ID] == "off" {
			detail = "off"
		}
		out = append(out, TargetState{
			ID: target.ID, Adapter: target.Adapter, Participating: participating,
			Consented: req.Machine.TargetConsented[target.ID] || req.Machine.TargetParticipation[target.ID] == "enabled",
			Detail:    detail, Ungoverned: target.Ungoverned,
		})
	}
	return out
}

// orphanHomes reports managed homes whose profile is no longer installed
// (§9.2): retained homes without a profile, removable by a later --purge.
func orphanHomes(home string, installed map[string]bool) ([]string, []StateDiagnostic) {
	var out []string
	var diagnostics []StateDiagnostic
	root := EnvRoot(home)
	listing, err := stateread.ReadDir(root)
	if err != nil {
		return nil, []StateDiagnostic{{Code: stateread.DiagUnreadable, Path: root, Detail: err.Error()}}
	}
	if listing.Kind == stateread.KindAbsent {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, entry := range listing.Entries {
		info, err := entry.Info()
		if err != nil {
			path := filepath.Join(root, entry.Name())
			diagnostics = append(diagnostics, StateDiagnostic{Code: stateread.DiagUnreadable, Path: path, Detail: stateread.UnusableError(path, err).Error()})
			continue
		}
		if !info.IsDir() || seen[entry.Name()] {
			continue
		}
		seen[entry.Name()] = true
		for _, adapter := range envregistry.Registry {
			managed := ManagedHomeDir(home, entry.Name(), adapter.ID)
			marker, err := envmarker.Read(managed)
			if err != nil {
				diagnostics = append(diagnostics, markerReadDiagnostic(filepath.Join(managed, envmarker.Name), err))
				continue
			}
			if marker == nil {
				continue
			}
			if !installed[marker.Profile.Name] {
				out = append(out, managed)
			}
		}
	}
	return out, diagnostics
}

func markerReadDiagnostic(path string, err error) StateDiagnostic {
	code := envmarker.DiagMarkerUnreadable
	if strings.HasPrefix(err.Error(), envmarker.DiagMarkerInvalid+":") {
		code = envmarker.DiagMarkerInvalid
	}
	return StateDiagnostic{Code: code, Path: path, Detail: err.Error()}
}
