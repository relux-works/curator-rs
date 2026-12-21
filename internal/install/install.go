// Package install orchestrates a project installation in the normative
// phase order of Spec §8.1.
//
// Gates that belong to later plan phases (hybrid scope, MCP verification,
// source audit, registry resolution) plug into the marked hook points; the
// core order, materialization, and cleanup are complete here.
package install

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/relux-works/curator-rs/internal/adapters"
	"github.com/relux-works/curator-rs/internal/audit"
	"github.com/relux-works/curator-rs/internal/buildmeta"
	"github.com/relux-works/curator-rs/internal/buildsource"
	"github.com/relux-works/curator-rs/internal/closure"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/devsub"
	"github.com/relux-works/curator-rs/internal/envfiles"
	"github.com/relux-works/curator-rs/internal/envprofile"
	"github.com/relux-works/curator-rs/internal/gitignore"
	"github.com/relux-works/curator-rs/internal/godriver"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/marker"
	"github.com/relux-works/curator-rs/internal/mcp"
	"github.com/relux-works/curator-rs/internal/opaquescan"
	"github.com/relux-works/curator-rs/internal/projectmcpstate"
	"github.com/relux-works/curator-rs/internal/registry"
	"github.com/relux-works/curator-rs/internal/runtimestore"
	"github.com/relux-works/curator-rs/internal/scopes"
	"github.com/relux-works/curator-rs/internal/scriptpolicy"
	"github.com/relux-works/curator-rs/internal/skillcheck"
	"github.com/relux-works/curator-rs/internal/skillspec"
	"github.com/relux-works/curator-rs/internal/sourcelock"
)

// Options control one installation run.
type Options struct {
	// WithGlobalProfile runs the profile and legacy publishers under one held
	// manager-home lock after private staging and revalidation. The wrapper
	// compensates profile state on refusal.
	// A returned profile error stops automatic restarts, including when the
	// continuation requested one but its compensation could not finish.
	WithGlobalProfile func(HomeLock, func() Result) (Result, error)
	// GlobalAddition is staged as a prospective declaration; the profile
	// transaction publishes it only after every private build succeeds.
	GlobalAddition *envprofile.DirectSkill
	// Operation identifies the user-visible manager operation. The zero value
	// is an install for existing programmatic callers.
	Operation    Operation
	DryRun       bool
	Fetch        bool
	FixGitignore bool
	StrictTags   bool
	Verbose      bool
	Platform     string // "" resolves to the current platform
	// FetchedRepos deduplicates closure-scoped upgrades across selected
	// projects (see closure.Options.FetchedRepos). Callers may leave it nil
	// for a single installation.
	FetchedRepos map[string]string
	// Context bounds toolchain probing and compilation. Nil means background.
	Context context.Context
	// OnLockWait reports a contended operation lock once, without exposing paths.
	OnLockWait func(string)
	// Build injects the narrow toolchain, protected-cache, builder, clock, and
	// generation-read boundaries. The zero value resolves the real ones.
	Build BuildDeps
	// External injects operator-owned external repository acquisition, audit,
	// protected-store, and signer policy. Package manifests cannot populate it.
	External ExternalDeps
	// BuildSSH is the run-wide operator SSH selection this command line
	// carries. It takes precedence over every configured build_ssh scope.
	BuildSSH BuildSSHFlags
	// Commit injects the manager locks, transaction journal, cache publisher,
	// and post-commit collector of the serialized commit phase, plus the fault
	// hooks a rollback test drives. The zero value resolves the real ones.
	Commit CommitDeps
	// OnStaged observes the operation-private staging result after every build
	// succeeded and before the plan releases it. Publishing staged outputs to
	// the protected cache and to live installation targets belongs to the
	// atomic commit phase, not to this one.
	OnStaged func(Staged) error
	// Hooks for later phases. Each may be nil.
	VerifyMcp     func(nodes []*closure.Node) (map[string]map[string][]string, []string, error)
	AuditGate     func(nodes []*closure.Node) (warnings []string, errs []string)
	ResolveAttest func(nodes []*closure.Node) (map[string]*marker.Attestation, []string, error)
}

// Operation is the install surface for which registry availability is being
// checked. Status may derive a read-only install plan without representing an
// install or update operation.
type Operation string

const (
	// OperationInstall identifies a regular install operation.
	OperationInstall Operation = "install"
	// OperationUpdate identifies an install operation that fetches source updates.
	OperationUpdate Operation = "update"
	// OperationStatus identifies a read-only plan derived for status reporting.
	OperationStatus Operation = "status"
)

func (o Options) context() context.Context {
	if o.Context == nil {
		return context.Background()
	}
	return o.Context
}

// Result reports one project installation.
type Result struct {
	// MCPPlan is a read-only stage-A observation, never native ownership.
	MCPPlan     *projectmcpstate.Plan
	Alias       string
	Path        string
	Status      string // ok | skipped | failed
	Messages    []string
	Errors      []string
	Diagnostics []Diagnostic
	// Builds is the immutable build plan derived before any mutation.
	Builds []PlannedBuild
	// BuildsComplete reports whether Builds describes every compiled command the
	// closure activates. It can be true for a failed run, because a refusal is
	// itself a per-command verdict; a read-only reporting caller uses it to tell
	// a complete diagnostic from a silently partial one.
	BuildsComplete bool
	// Staged describes the operation-private outputs a real run produced. The
	// staging itself is already released when the result is returned.
	Staged []StagedBuild
	// BuildDiagnostic is the stable go-v1 boundary code when toolchain
	// selection, planning, or staging failed at a driver trust boundary, and is
	// empty otherwise. It carries no message text: the human-readable failure is
	// already in Errors, and a presentation layer branches on the code to add
	// operator guidance without parsing that text.
	BuildDiagnostic string
	// BuildCacheRetained marks a failed run that rebuilt protected cache state
	// and did not put the previous state back. There is more than one way to get
	// there — an incomplete transaction may still need what this run published,
	// a publication may have failed without being able to compensate itself, or
	// the reversal may not have completed — and the presentation layer treats
	// them alike, because they differ only in why. It is false for every run
	// that changed no cache entry and for every run that restored the ones it
	// changed, so a presentation layer can state which of the two happened
	// instead of claiming the live cache is always unchanged after a failure.
	// The warnings of the run say which case it was.
	BuildCacheRetained bool
	// Attestations is the registry evidence the effective plan selected,
	// by skill name. A read-only caller compares it against the recorded
	// marker summaries (skillfile-sources §4: changed registry, status,
	// or key is non-current); it never authorizes. Nil when resolution
	// never ran or failed.
	Attestations map[string]*marker.Attestation
	// LegacyPackages stages the legacy-lane package migration
	// (skillfile-sources §4): the expected package per migrated node.
	// LegacyLockSHA256 is the shared effective-lock digest those
	// markers bind. A read-only status caller compares the recorded
	// package and lock against them exactly like the install
	// currentness check: a changed declared ref, package, or lock is
	// non-current even when the commit matches. Both stay nil/empty
	// when no node migrates or the run never staged the migration.
	LegacyPackages   map[string]*marker.Package
	LegacyLockSHA256 string
}

// Diagnostic is a structured operation-level notice surfaced by the CLI.
// Registry-unreachable notices are deliberately kept apart from the routine
// per-query messages in Result.Messages.
type Diagnostic struct {
	Code       string
	Severity   string
	Registries []string
	Artifacts  []string
}

type registryResolution struct {
	Attestations             map[string]*marker.Attestation
	Warnings                 []string
	Unreachable              []string
	ArtifactsWithoutEvidence []string
}

func (r registryResolution) diagnostic(cfg *config.Config) *Diagnostic {
	if len(r.Unreachable) == 0 {
		return nil
	}
	severity := "warning"
	if cfg != nil && cfg.SecurityPostureHardened() {
		severity = "error"
	}
	return &Diagnostic{
		Code:       "registry_unreachable_during_install",
		Severity:   severity,
		Registries: sortedUnique(r.Unreachable),
		Artifacts:  sortedUnique(r.ArtifactsWithoutEvidence),
	}
}

func sortedUnique(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sort.Strings(values)
	unique := values[:0]
	for _, value := range values {
		if len(unique) == 0 || unique[len(unique)-1] != value {
			unique = append(unique, value)
		}
	}
	return unique
}

func addRegistryDiagnostic(result *Result, cfg *config.Config, resolution registryResolution) bool {
	diagnostic := resolution.diagnostic(cfg)
	if diagnostic == nil {
		return false
	}
	result.Diagnostics = append(result.Diagnostics, *diagnostic)
	if diagnostic.Severity == "error" {
		result.Status = "failed"
		return true
	}
	return false
}

func (r *Result) failf(format string, args ...any) {
	r.Status = "failed"
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

// failBuild records a failure of the build phase.
//
// Everything the planning and staging phases can fail on carries untrusted or
// manager-private detail: cache reasons and receipt bytes are filesystem
// controlled, compiler and driver text is toolchain controlled, and probe,
// staging, and cache locations are operation-private. The rendered message
// therefore goes through the one bounded, path-redacted rendering before it
// reaches an operator or a machine-readable field. The stable boundary code is
// carried separately in BuildDiagnostic and is never redacted.
func (r *Result) failBuild(err error) {
	r.Status = "failed"
	r.Errors = append(r.Errors, RedactDiagnostic(err.Error()))
}

// Project installs one project per Spec §8.1.
//
// A real operation holds the canonical project operation lock from before
// planning until after handoff, recovers every incomplete transaction journal
// under a brief manager-home lock before any network, audit, fingerprinting, or
// compilation work, and commits through one manager-home-locked transaction. A
// dry run acquires no lock, recovers nothing, and returns before staging.
func Project(cfg *config.Config, projectRoot, alias string, opts Options) Result {
	if opts.DryRun {
		result, _ := projectAttempt(cfg, projectRoot, alias, opts, CommitDeps{})
		return result
	}
	commit, err := opts.Commit.resolve(cfg.Home(), opts.Build.Cache)
	if err != nil {
		return failedResult(alias, projectRoot, err)
	}
	ctx := opts.context()
	finishNotice := lockWaitNotice(opts.OnLockWait, "project")
	locks, err := commit.Locks.AcquireProjects(ctx, projectRoot)
	finishNotice()
	if err != nil {
		return failedResult(alias, projectRoot, fmt.Errorf("acquire the project operation lock: %w", err))
	}
	defer func() { _ = locks.Close() }()
	if err := recoverJournals(ctx, commit); err != nil {
		return failedResult(alias, projectRoot, err)
	}
	return runWithRestarts(alias, commit, func() (Result, *restartError) {
		return projectAttempt(cfg, projectRoot, alias, opts, commit)
	})
}

// runWithRestarts re-runs one scope while revalidation keeps reporting that
// shared state moved. Restarting is always preferable to applying a stale plan;
// the bound turns a livelock into a reported failure instead of an endless loop.
func runWithRestarts(alias string, commit CommitDeps, attempt func() (Result, *restartError)) Result {
	var carried []string
	for tries := 1; ; tries++ {
		result, restart := attempt()
		if restart == nil {
			result.Messages = append(carried, result.Messages...)
			return result
		}
		if tries >= commit.MaxRestarts {
			result.Messages = append(carried, result.Messages...)
			result.failf("%v (gave up after %d attempts)", restart, tries)
			return result
		}
		carried = append(carried, fmt.Sprintf("%s: %v", alias, restart))
	}
}

func failedResult(alias, path string, err error) Result {
	result := Result{Alias: alias, Path: path, Status: "ok"}
	result.failf("%v", err)
	return result
}

func projectAttempt(cfg *config.Config, projectRoot, alias string, opts Options, commit CommitDeps) (result Result, restart *restartError) {
	result = Result{Alias: alias, Path: projectRoot, Status: "ok"}
	platform := opts.Platform
	if platform == "" {
		platform = runtimestore.Platform()
	}

	// The optimistic observation set opens here, before the first declaration
	// input is read, and stays open until build planning. Every entry is
	// re-read under the manager-home lock in the commit phase, and a difference
	// restarts instead of committing what was planned.
	//
	// Every declaration document below is read exactly once, and the generation
	// recorded for it is the generation of the bytes that read returned — the
	// same bytes the parser consumes. A write that races the read therefore
	// leaves a recorded generation that no longer matches the settled file, so
	// the recheck restarts; digesting the path as a second, separate operation
	// would let an A -> B -> A rewrite pass revalidation while the closure came
	// from the transient B (see generation.go). A spurious restart is bounded
	// and always preferable.
	observed := newObservations()

	// 1. Load the manifest; absent means skipped.
	//
	// The manifest is machine-mutable declaration state, not a stable input of
	// the locked checkout: `curator add` and `curator remove` rewrite it while
	// holding no operation lock, so it can gain, lose, or retarget a
	// declaration at any point during this run.
	projectManifest, projectManifestGeneration, projectManifestPayload, err := readProjectManifestDocument(projectRoot)
	if err != nil {
		result.MCPPlan = projectmcpstate.FailurePlan(alias, projectManifestPayload, nil, opts.DryRun, err)
		if result.MCPPlan != nil {
			result.Messages = append(result.Messages, result.MCPPlan.Lines()...)
		}
		result.failf("%v", err)
		return result, nil
	}
	observed.observeDocument(projectManifestKey, manifest.PathIn(projectRoot), projectManifestGeneration)
	if projectManifest == nil {
		result.Status = "skipped"
		result.Messages = append(result.Messages, alias+": Skillfile.json not found; skipped")
		return result, nil
	}

	// Stage-A admission precedes even optional gitignore repair. A repository
	// lock is insufficient without the manager's protected local authorization.
	if projectManifest.SchemaVersion == 3 {
		hash, hashErr := sourcelock.ManifestDigest(projectManifestPayload)
		if hashErr != nil {
			result.failf("%v", hashErr)
			return result, nil
		}
		var entries []projectmcpstate.Entry
		var lockHash *string
		if len(projectManifest.MCPServers) > 0 {
			replay := envprofile.ReplayProjectMCP
			if !opts.DryRun {
				replay = envprofile.RestoreProjectMCP
			}
			lock, warnings, replayErr := replay(cfg.Home(), projectRoot, alias, hash, projectManifest.MCPServers, envprofile.PolicyFromConfig(cfg))
			result.Messages = append(result.Messages, warnings...)
			if replayErr != nil {
				var knownEntries []projectmcpstate.Entry
				var knownHash *string
				if lock != nil {
					knownEntries, knownHash = lock.Entries, &lock.LockSHA256
				}
				result.MCPPlan, _ = projectmcpstate.NewPlan(alias, hash, projectManifest.MCPServers, knownEntries, knownHash, opts.DryRun, projectmcpstate.Refusals(projectManifest.MCPServers, replayErr))
				if result.MCPPlan != nil {
					result.Messages = append(result.Messages, result.MCPPlan.Lines()...)
				}
				result.failf("%v", replayErr)
				return result, nil
			}
			entries, lockHash = lock.Entries, &lock.LockSHA256
		}
		result.MCPPlan, err = projectmcpstate.NewPlan(alias, hash, projectManifest.MCPServers, entries, lockHash, opts.DryRun, nil)
		if err != nil {
			result.failf("%v", err)
			return result, nil
		}
		result.Messages = append(result.Messages, result.MCPPlan.Lines()...)
	}

	// 2. Effective agents.
	agents := projectManifest.Agents
	if len(agents) == 0 {
		if project, known := cfg.Projects[alias]; known && len(project.Agents) > 0 {
			agents = project.Agents
		} else {
			agents = cfg.DefaultAgents
		}
	}
	if unknown := adapters.UnknownAgents(agents); len(unknown) > 0 {
		result.Messages = append(result.Messages, fmt.Sprintf(
			"%s: warning: unknown agent(s) ignored: %s", alias, strings.Join(unknown, ", ")))
	}

	// 3. Managed .gitignore gate.
	required := adapters.RequiredGitignoreEntries(agents)
	if err := gitignore.Ensure(projectRoot, required, opts.FixGitignore && !opts.DryRun); err != nil {
		if errors.Is(err, gitignore.ErrNotRepository) {
			result.Messages = append(result.Messages, fmt.Sprintf("%s: notice: %v", alias, err))
		} else if !gitignore.IsNotIgnored(err) {
			result.failf("%v", err)
			return result, nil
		} else {
			result.Status = "skipped"
			result.Messages = append(result.Messages, fmt.Sprintf("%s: %v; skipped", alias, err))
			return result, nil
		}
	}

	// 4. Dev substitutions. No Curator command writes this file, so nothing
	// serializes it against an installation at all; it is edited by hand while
	// a run may already be resolving. It redirects a declaration at a local
	// checkout or another ref and it decides the strict-audit refusal below, so
	// it selects installed content exactly like the manifest and is observed
	// the same way.
	substitutionManifest, substitutionsGeneration, err := readSubstitutionsDocument(projectRoot)
	if err != nil {
		result.failf("%v", err)
		return result, nil
	}
	observed.observeDocument(substitutionsKey, devsub.PathIn(projectRoot), substitutionsGeneration)
	substitutions := substitutionManifest.Substitutions
	buildRepositorySubstitutions := substitutionManifest.BuildRepositorySubstitutions
	if len(substitutions) > 0 || len(buildRepositorySubstitutions) > 0 {
		if cfg.Audit.Enabled && cfg.Audit.Mode == "strict" {
			result.failf("dev substitutions are active in %s; strict audit refuses substituted installs", devsub.Name)
			return result, nil
		}
		if err := gitignore.Ensure(projectRoot, []string{devsub.Name}, opts.FixGitignore && !opts.DryRun); err != nil && !errors.Is(err, gitignore.ErrNotRepository) {
			if !gitignore.IsNotIgnored(err) {
				result.failf("%v", err)
				return result, nil
			}
			result.Status = "skipped"
			result.Messages = append(result.Messages, fmt.Sprintf("%s: %v; skipped", alias, err))
			return result, nil
		}
		var names []string
		for name := range substitutions {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			result.Messages = append(result.Messages, fmt.Sprintf(
				"%s: SUBSTITUTION %s -> %s", alias, name, substitutions[name].Describe()))
		}
		for _, skillName := range sortedBuildSubstitutionSkills(buildRepositorySubstitutions) {
			for _, repositoryName := range sortedBuildSubstitutionRepositories(buildRepositorySubstitutions[skillName]) {
				result.Messages = append(result.Messages, fmt.Sprintf(
					"%s: BUILD REPOSITORY SUBSTITUTION %s.%s", alias, skillName, repositoryName))
			}
		}
	}

	// 5. Hybrid scope: applicable machine-level declarations join the
	// manifest; a project declaration of the same name shadows the hybrid
	// entry (Spec §9.3).
	//
	// The hybrid manifest is machine-home activation state, not project state:
	// `curator hybrid add|rm` rewrites it while holding no project operation
	// lock, so a declaration can appear, disappear, or retarget while this run
	// resolves its closure and stages builds. It is therefore an optimistic
	// observation of the exact activation bytes this closure was resolved from,
	// and the commit phase restarts closure resolution when they moved.
	hybridDecls, hybridGeneration, err := readHybridDocument(cfg.Home())
	if err != nil {
		result.failf("%v", err)
		return result, nil
	}
	observed.observeDocument(hybridActivationKey, scopes.HybridManifestPath(cfg.Home()), hybridGeneration)
	projectDeclared := map[string]bool{}
	for _, decl := range projectManifest.Skills {
		projectDeclared[decl.Name] = true
	}
	aliases := []string{alias}
	if project, known := cfg.Projects[alias]; known {
		aliases = append(aliases, project.ProjectAlias)
	}
	if projectManifest.ProjectAlias != "" {
		aliases = append(aliases, projectManifest.ProjectAlias)
	}
	var hybridDirect []manifest.Decl
	for _, hd := range hybridDecls {
		if !scopes.AppliesToProject(hd, aliases, projectRoot) {
			continue
		}
		if projectDeclared[hd.Decl.Name] {
			result.Messages = append(result.Messages, fmt.Sprintf(
				"%s: hybrid skill %s is shadowed by the project declaration", alias, hd.Decl.Name))
			continue
		}
		hybridDirect = append(hybridDirect, hd.Decl)
	}
	effectiveManifest := projectManifest
	if len(hybridDirect) > 0 {
		merged := *projectManifest
		merged.Skills = append(append([]manifest.Decl{}, projectManifest.Skills...), hybridDirect...)
		effectiveManifest = &merged
	}

	// 6. Effective locale.
	effectiveLocale := projectManifest.Locale
	if effectiveLocale == "" {
		effectiveLocale = cfg.PreferredLocale
	}

	// 7. Closure resolution. One operation-private root serves the whole run:
	// the read-only closure workspace of a dry run and, later, the trusted
	// toolchain's probe or build base all live inside it. It is released last,
	// after the plan dropped the staging it owns.
	private := &privateRoot{prefix: operationPrivatePrefix}
	defer func() { releasePrivateRoot(&result, alias, private) }()
	scratchRoot := ""
	if opts.DryRun {
		scratchRoot, err = private.dir("closure-")
		if err != nil {
			result.failf("could not create the read-only dry-run workspace: %v", err)
			return result, nil
		}
	}
	if opts.FetchedRepos == nil {
		opts.FetchedRepos = map[string]string{}
	}
	fetchedBefore := copySet(opts.FetchedRepos)
	var nodes []*closure.Node
	var draftLock *sourcelock.Lock
	if effectiveManifest.SchemaVersion >= 2 {
		if len(hybridDirect) > 0 {
			result.failf("source_selection_invalid: hybrid activation is not admitted with a draft lock; resolve it explicitly")
			return result, nil
		}
		if len(substitutions) > 0 {
			result.failf("source_selection_invalid: development substitutions are not admitted with draft selectors")
			return result, nil
		}
		frozenNodes, _, lock, err := draftFrozenNodes(cfg, projectRoot, projectManifestPayload)
		if err != nil {
			result.failf("%v", err)
			return result, nil
		}
		nodes = frozenNodes
		draftLock = lock
	} else {
		built, err := closure.Build(closure.Options{
			SkillsRoot:     cfg.SkillsRoot,
			Home:           cfg.Home(),
			AllowedSources: cfg.AllowedSources,
			FetchExisting:  opts.Fetch && !opts.DryRun,
			FetchedRepos:   opts.FetchedRepos,
			ScratchRoot:    scratchRoot,
		}, effectiveManifest, substitutions)
		if err != nil {
			result.failf("%v", err)
			return result, nil
		}
		nodes = built
		for _, repo := range newSetEntries(fetchedBefore, opts.FetchedRepos) {
			result.Messages = append(result.Messages, fmt.Sprintf("%s: fetched %s", alias, filepath.Base(repo)))
		}
	}

	// 7b. Legacy-lane package migration. On the schema-1 lane, schema-9
	// installations and subdirectory-selected installations escalate to
	// package markers (skillfile-sources §4); the migration stages once
	// here — packages, source-v1 runtime leaves, receipt-3 build
	// identities, and the shared effective-lock digest — so the marker,
	// the runtime, the receipts, and the audit record bind one staged
	// identity. An unstatable package fails here, before any audit,
	// registry, or compiler work. The draft lane migrates through its
	// frozen lock instead and skips this entirely.
	var legacy *legacyLanePlan
	if draftLock == nil {
		// A status plan stages the effective lock even though it is a
		// dry run: the read-only currentness check compares the
		// recorded package and lock against this staged expectation,
		// and a changed declared ref is non-current even when the
		// commit matches (skillfile-sources §4). Staging the digest
		// is pure computation over the resolved closure and writes
		// nothing.
		plan, err := planLegacyLane(projectManifestPayload, effectiveManifest, nodes, !opts.DryRun || opts.Operation == OperationStatus)
		if err != nil {
			result.failf("%v", err)
			return result, nil
		}
		legacy = plan
		if legacy != nil {
			result.LegacyPackages = legacy.Packages
			result.LegacyLockSHA256 = legacy.LockSHA256
		}
	}

	// 8. Validate every node with the same rules as `skill check`. Manifest
	// parsing alone is insufficient because runtime-only nodes still require
	// SKILL.md and must pass locale consistency checks (Spec §4, §8.1).
	if !validateNodes(nodes, effectiveLocale, alias, &result) {
		return result, nil
	}

	// 9. Active command collisions.
	if err := closure.DetectActiveCommandCollisions(nodes); err != nil {
		result.failf("%v", err)
		return result, nil
	}

	// 10. Declared dependency checks.
	if err := checkSystemCommands(nodes); err != nil {
		result.failf("%v", err)
		return result, nil
	}
	if err := checkLegacySkillDependencies(nodes); err != nil {
		result.failf("%v", err)
		return result, nil
	}

	// 11. MCP verification (Spec §11); Options.VerifyMcp overrides for tests.
	verifyMcp := opts.VerifyMcp
	if verifyMcp == nil {
		userHome, homeErr := os.UserHomeDir()
		if homeErr != nil {
			userHome = ""
		}
		verifyMcp = mcpVerifier(mcp.Env{ProjectRoot: projectRoot, UserHome: userHome}, agents, alias)
	}
	mcpFound, mcpWarnings, mcpErr := verifyMcp(nodes)
	result.Messages = append(result.Messages, mcpWarnings...)
	if mcpErr != nil {
		result.failf("%v", mcpErr)
		return result, nil
	}

	// 12. Migration warnings.
	for _, node := range nodes {
		for _, dependency := range node.Spec.Dependencies {
			if dependency.Type == "skill" {
				result.Messages = append(result.Messages, fmt.Sprintf(
					"%s: %s uses dependencies.commands with type 'skill'; migrate to agent-skill.json schema v4 dependencies.skills",
					alias, node.Name))
				break
			}
		}
	}

	// 12b. Draft source-audit binding (skillfile-sources §4). Draft members
	// carry frozen package identities the shared gates below never see, so
	// the local-attestation refusal and the source-audit-v1 validation run
	// here, still before registry resolution and any cache or compiler
	// work. The frozen v1 lane never sets draftLock and skips this gate.
	if draftLock != nil {
		sourceWarnings, err := checkDraftSourceAudit(cfg, nodes, draftLock, opts.DryRun, time.Now())
		for _, warning := range sourceWarnings {
			result.Messages = append(result.Messages, alias+": "+warning)
		}
		if err != nil {
			result.failf("%s", err)
			return result, nil
		}
	}

	// 13. Audit gate (Spec §12); Options.AuditGate overrides for tests.
	auditGate := opts.AuditGate
	if auditGate == nil {
		auditGate = func(nodes []*closure.Node) ([]string, []string) {
			// The audit framing follows the identity this run will
			// compute and trust downstream: frozen v1 on the draft
			// lane (registry §13, marker Package), the writer
			// version everywhere else.
			auditVersion := hashing.WriteVersion()
			if draftLock != nil {
				auditVersion = hashing.VersionV1
			}
			subjects := make([]audit.Subject, 0, len(nodes))
			for _, node := range nodes {
				packageIdentity, _ := auditPackageForNode(node, draftLock)
				subjects = append(subjects, audit.Subject{
					Name: node.Name, Source: node.Decl.Source, Git: node.Decl.Git,
					Commit: node.Resolved.Commit, Snapshot: node.Snapshot,
					SchemaVersion: node.Spec.SchemaVersion, Capabilities: node.Spec.Capabilities,
					Directory: normalizedNodeDirectory(node),
					Package:   packageIdentity,
					Commands:  node.Spec.Commands, HashVersion: auditVersion,
				})
			}
			var warnings, errs []string
			if opts.DryRun {
				warnings, errs = audit.GateReadOnly(cfg, subjects)
			} else {
				warnings, errs = audit.Gate(cfg, subjects)
			}
			prefixed := make([]string, 0, len(warnings))
			for _, warning := range warnings {
				prefixed = append(prefixed, alias+": "+warning)
			}
			return prefixed, errs
		}
	}
	auditWarnings, auditErrs := auditGate(nodes)
	result.Messages = append(result.Messages, auditWarnings...)
	if len(auditErrs) > 0 {
		result.failf("%s", strings.Join(auditErrs, "; "))
		return result, nil
	}

	// 14. Registry resolution (Spec §13) and the operation-level
	// unreachable-registry gate (registry §4, manager §7.1).
	registryResult, regErr := resolveRegistryEvidence(cfg, nodes, alias, !opts.DryRun, draftLock != nil, opts)
	result.Messages = append(result.Messages, registryResult.Warnings...)
	result.Attestations = registryResult.Attestations
	registryRefused := false
	if opts.Operation != OperationStatus {
		registryRefused = addRegistryDiagnostic(&result, cfg, registryResult)
	}
	if registryRefused {
		if regErr != nil {
			result.Errors = append(result.Errors, regErr.Error())
		}
		return result, nil
	}
	if regErr != nil {
		result.failf("%v", regErr)
		return result, nil
	}

	// 15. Narrow boundaries for the remaining read-only gates. Operation-private
	// toolchain state must never land in the checkout, the runtime store, or a
	// skill repository.
	deps, err := opts.Build.resolve(cfg.Home(), private, []string{
		projectRoot, filepath.Join(cfg.Home(), "runtime"), cfg.SkillsRoot,
	})
	if err != nil {
		result.failf("%v", err)
		return result, nil
	}
	if !opts.DryRun {
		commit, err = bindCommitPublisher(deps.Assurance, commit)
		if err != nil {
			result.failf("%v", err)
			return result, nil
		}
	}

	skillsDir := filepath.Join(projectRoot, ".agents", "skills")
	binDir := filepath.Join(projectRoot, ".agents", "bin")
	hybridStore := scopes.HybridSkillsRoot(cfg.Home())
	hybridNames := hybridStoreNames(nodes, projectDeclared)
	if draftLock != nil {
		// Collection selectors carry no manifest declaration name, so
		// the manifest-seeded walk above strands every collection root
		// in the machine hybrid store. The lock names the exact root
		// set instead: members carrying a selection index are direct
		// project selections (skillfile-sources §3), transitives stay
		// reachable through their requirers like on the legacy lane.
		declared := make(map[string]bool, len(draftLock.Members))
		for _, member := range draftLock.Members {
			if member.Selection != nil {
				declared[member.Name] = true
			}
		}
		hybridNames = hybridStoreNames(nodes, declared)
	}

	// 16. Moved tags. This gate reads installed generations, so every marker it
	// consults joins the same optimistic observation set the declaration inputs
	// already entered in steps 1, 4, and 5, and all of them are revalidated
	// under the manager-home lock before the plan is allowed to commit.
	for _, node := range nodes {
		store, kind := skillsDir, "project"
		if hybridNames[node.Name] {
			store, kind = hybridStore, "hybrid"
		}
		observed.observe("marker/"+kind+"/"+node.Name, filepath.Join(store, node.Name, marker.Name))
	}
	// On the draft lane install never re-resolves refs, so a tag move is
	// observable only at explicit refresh; draft package markers never
	// match the gate below (see detectMovedTagsIn).
	movedTags, movedTagsErr := detectMovedTagsIn(skillsDir, nodes, deps.Generation, draftLock == nil, observed)
	if movedTagsErr != nil {
		result.failf("inspect installed markers for moved tags: %v", movedTagsErr)
		return result, nil
	}
	if len(movedTags) > 0 {
		if opts.StrictTags {
			result.failf("%s", strings.Join(movedTags, "; "))
			return result, nil
		}
		for _, warning := range movedTags {
			result.Messages = append(result.Messages, alias+": "+warning)
		}
	}

	// 17. Build planning. This is the last read-only phase: it resolves the
	// trusted toolchain identity and inspects protected cache state, but runs
	// no go list or go build and writes no persistent state.
	// Draft members installed under marker schema 5 record their builds
	// under the receipt-3 package wrapper on both arms, and so do
	// migrated legacy-lane nodes under their v5/v6 package markers; every
	// other member keeps the legacy receipts, keys and namespaces
	// byte-identical.
	buildPackages := draftBuildPackages(draftLock)
	if legacy != nil {
		buildPackages = legacy.BuildPackages
	}
	plan, planErr := planBuilds(opts.context(), buildPlanRequest{
		scope: alias, nodes: nodes, deps: deps, dryRun: opts.DryRun, packages: buildPackages,
	})
	defer func() { releasePlan(&result, plan) }()
	result.Messages = append(result.Messages, plan.Lines()...)
	result.Builds = plan.Builds()
	result.BuildsComplete = plan.Complete()
	if planErr != nil {
		result.BuildDiagnostic = godriver.DiagnosticCode(planErr)
		result.failBuild(planErr)
		return result, nil
	}
	externalPlan, externalPlanErr := planExternalBuilds(opts.context(), alias, alias, cfg.Home(), nodes,
		buildRepositorySubstitutions, buildPackages, deps.Toolchain, opts.External, deps.Assurance, opts.DryRun)
	if externalPlanErr != nil {
		result.failBuild(externalPlanErr)
		return result, nil
	}
	result.Messages = append(result.Messages, externalPlan.credentialReport(alias)...)
	for _, row := range externalPlan.rows {
		for _, warning := range row.result.Warnings {
			result.Messages = append(result.Messages, alias+": warning: "+warning)
		}
		result.Messages = append(result.Messages, fmt.Sprintf("%s: %s.%s external build key=%s outcome=%s",
			alias, row.node.Name, row.command.Name, row.result.CacheKey, row.result.State))
	}
	for _, build := range plan.builds {
		observed.outcomes[build.skill+"."+build.command] = build.outcome
	}

	// A status plan reports on installed trees, so it verifies them: a
	// recorded v1 identity over a NUL-bearing tree refuses here with the
	// opaque finding instead of the plan silently reporting ready. This
	// runs after build planning so the refusal still carries the complete
	// per-command verdict a read-only reporting caller needs. Plain
	// dry-run installs never consult installed state and keep that shape.
	if opts.Operation == OperationStatus {
		storeFor := func(name string) string {
			if hybridNames[name] {
				return hybridStore
			}
			return skillsDir
		}
		if err := refuseInstalledNULForStatus(nodes, storeFor); err != nil {
			result.failf("%v", err)
			return result, nil
		}
	}

	// Ownership refusal is a read-only pre-build decision, including dry-run.
	desiredProjectCommands := map[string]bool{}
	for _, node := range nodes {
		for _, name := range node.ActiveCommandNames() {
			command := node.Spec.Commands[name]
			if command.Type == "system" {
				continue
			}
			if scriptpolicy.Enforced(command) {
				destination, err := runtimestore.NewManagedEnforcedShim(runtimestore.ProjectShim, binDir, name, platform)
				if err != nil {
					result.failf("%v", err)
					return result, nil
				}
				desiredProjectCommands[destination.Path()] = true
				desiredProjectCommands[destination.SidecarPath()] = true
			} else {
				destination, err := runtimestore.NewManagedShim(runtimestore.ProjectShim, binDir, name, platform)
				if err != nil {
					result.failf("%v", err)
					return result, nil
				}
				desiredProjectCommands[destination.Path()] = true
			}
		}
	}
	projectBinPreflight, err := inspectProjectBin(cfg.Home(), binDir, platform, externalPlan.deps.StoreRoot, desiredProjectCommands)
	if err != nil {
		result.failf("%v", err)
		return result, nil
	}

	// 18. Dry run stops before any file changes.
	if opts.DryRun {
		result.Messages = append(result.Messages, projectBinPreflight.messages...)
		for _, node := range nodes {
			result.Messages = append(result.Messages, fmt.Sprintf("%s: %s (planned)", alias, nodeSummary(node)))
		}
		result.Messages = append(result.Messages, alias+": dry-run; no files modified")
		return result, nil
	}

	// 19. Stage every build miss privately, then finalize toolchain and
	// build-source trust. Nothing below has run yet, so a staging or trust
	// failure leaves the prior installation and the live build cache
	// byte-for-byte unchanged once the plan releases its private root.
	// The mixed plan orders external commands before local go-v1 commands, as
	// the receipt namespaces and publication plan do. Both arms remain private
	// until the same serialized commit below.
	externalStaged, externalStageErr := stageExternalBuilds(opts.context(), externalPlan, deps.Toolchain, deps.Builder, private)
	if externalStageErr != nil {
		result.failBuild(externalStageErr)
		return result, nil
	}
	staged, stageErr := stageBuilds(opts.context(), plan, deps)
	if stageErr != nil {
		result.BuildDiagnostic = godriver.DiagnosticCode(stageErr)
		result.failBuild(stageErr)
		return result, nil
	}
	result.Messages = append(result.Messages, staged.Lines()...)
	result.Staged = staged.Builds()
	if opts.OnStaged != nil {
		if err := opts.OnStaged(staged); err != nil {
			result.failf("%v", err)
			return result, nil
		}
	}
	// 20. Serialized publication and commit. Everything below the private build
	// staging is derived and published under one manager-home mutation lock, in
	// deterministic classes, with the machine-wide consumer ledger last.
	// The draft lane publishes script runtimes under the frozen source-v1
	// keys derived here, before any staging runs: a member whose package
	// identity cannot be hashed fails before the first live mutation. A
	// migrated legacy-lane node publishes under the source-v1 key of the
	// same staged package its marker records, so the runtime, the marker,
	// and GC agree; every other legacy node keeps the commit-keyed leaf
	// byte-identically.
	var runtimeKeys map[string]string
	if draftLock != nil {
		keys, err := draftRuntimeKeys(draftLock)
		if err != nil {
			result.failf("%v", err)
			return result, nil
		}
		runtimeKeys = keys
	} else if legacy != nil {
		runtimeKeys = legacy.RuntimeKeys
	}
	outcome, commitErr := runCommit(opts.context(), commitRequest{
		scope:       alias,
		home:        cfg.Home(),
		projectRoot: projectRoot,
		deps:        deps,
		commit:      commit,
		plan:        plan,
		staged:      staged,
		observed:    observed,
		stageTargets: func(scoped scopeCommit) (scopeTargets, error) {
			return stageProjectTargets(projectTargetRequest{
				cfg: cfg, alias: alias, projectRoot: projectRoot, platform: platform,
				nodes: nodes, hybridNames: hybridNames, agents: agents,
				effectiveLocale: effectiveLocale, mcpFound: mcpFound, attestations: registryResult.Attestations,
				skillsDir: skillsDir, binDir: binDir, hybridStore: hybridStore,
				plan: plan, deps: deps, scoped: scoped, verbose: opts.Verbose,
				external: externalStaged, externalStoreRoot: externalPlan.deps.StoreRoot,
				draftLock: draftLock, runtimeKeys: runtimeKeys, legacy: legacy,
			})
		},
	})
	result.Messages = append(result.Messages, outcome.messages...)
	result.Messages = append(result.Messages, outcome.warnings...)
	result.BuildCacheRetained = outcome.retainedBuilds
	if commitErr != nil {
		return result.failCommit(externalTransactionFailure(commitErr, externalStaged))
	}
	return result, nil
}

// failCommit records one commit-phase failure of a scope.
//
// A stale observation is not a failure at all: it restarts the attempt. A
// failure at the protected build cache boundary carries untrusted or
// manager-private detail exactly like the planning and staging phases do, so it
// goes through the same bounded, redacted rendering and carries the same stable
// boundary code. Everything else is target, journal, or ledger state, whose
// paths are the operator's own and are the actionable part of the message.
func (r *Result) failCommit(commitErr error) (Result, *restartError) {
	var restart *restartError
	if errors.As(commitErr, &restart) {
		return *r, restart
	}
	var buildFailure *buildPhaseError
	if errors.As(commitErr, &buildFailure) {
		if code := godriver.DiagnosticCode(commitErr); code != "" {
			r.BuildDiagnostic = code
		}
		r.failBuild(commitErr)
		return *r, nil
	}
	r.failf("%v", commitErr)
	return *r, nil
}

// projectTargetRequest is the scope-specific input of project target staging.
type projectTargetRequest struct {
	cfg               *config.Config
	alias             string
	projectRoot       string
	platform          string
	nodes             []*closure.Node
	hybridNames       map[string]bool
	agents            []string
	effectiveLocale   string
	mcpFound          map[string]map[string][]string
	attestations      map[string]*marker.Attestation
	skillsDir         string
	binDir            string
	hybridStore       string
	plan              BuildPlan
	deps              BuildDeps
	scoped            scopeCommit
	verbose           bool
	external          stagedExternal
	externalStoreRoot string
	// draftLock is the consumed frozen lock on the draft lane and nil on
	// the frozen v1 lane. runtimeKeys overrides the commit-keyed runtime
	// leaf per node with the frozen source-v1 key. legacy is the staged
	// package-marker migration of a legacy-lane install and nil when no
	// node migrates (or on the draft lane, which migrates through the
	// lock instead).
	draftLock   *sourcelock.Lock
	runtimeKeys map[string]string
	legacy      *legacyLanePlan
}

// stageProjectTargets derives the complete desired state of one project under
// the manager-home lock. Nothing here writes a live path: every result is a
// staged replacement or an explicit managed removal for the transaction layer.
func stageProjectTargets(request projectTargetRequest) (scopeTargets, error) {
	projectNames, hybridNames := map[string]bool{}, map[string]bool{}
	for _, node := range request.nodes {
		if request.hybridNames[node.Name] {
			hybridNames[node.Name] = true
		} else {
			projectNames[node.Name] = true
		}
	}
	if err := errors.Join(checkCanonicalStore(request.skillsDir, projectNames, true), checkCanonicalStore(request.hybridStore, hybridNames, false)); err != nil {
		return scopeTargets{}, err
	}
	var targets scopeTargets
	stageRoot := request.scoped.stageRoot

	// The node snapshots are the admitted inputs of this scope: no
	// adapter destination may overwrite them, and the publication
	// guard pins their identity for the per-write recheck. A node
	// without one cannot stage and fails before anything is derived.
	admitted, err := nodeSnapshots(request.nodes)
	if err != nil {
		return scopeTargets{}, err
	}

	// Runtime trees and canonical launchers come first: an install marker
	// records the published build identity of every compiled command, so the
	// protected cache entry must already be resolved when the marker is built.
	runtime, err := stageRuntimeAndShims(
		stageRoot, request.cfg.Home(), request.binDir, request.nodes,
		runtimestore.ProjectShim, request.platform, request.scoped, request.plan.plannedInputs(), request.external.entries, request.externalStoreRoot,
		request.runtimeKeys, request.projectRoot,
	)
	if err != nil {
		return scopeTargets{}, err
	}
	targets.projectBinPreimages = runtime.projectBinPreimages
	targets.plan.Merge(runtime.plan)
	targets.messages = append(targets.messages, runtime.messages...)
	targets.plan.Merge(request.external.transactionPlan(request.externalStoreRoot))
	targets.adoptions = request.external.adoptions(request.externalStoreRoot)
	targets.referencedKeys = runtime.referencedKeys()

	expectedSkills := map[string]bool{}
	expectedHybrid := map[string]bool{}
	var contextNames, hybridContextNames []string
	for _, node := range request.nodes {
		isHybrid := request.hybridNames[node.Name]
		store, kind := request.skillsDir, "project"
		nodeLocale, nodeAgents := request.effectiveLocale, request.agents
		if isHybrid {
			// Hybrid context renders once per machine with the machine locale;
			// per-project variance stays out of the shared marker (Spec §9.3).
			store, kind = request.hybridStore, "hybrid"
			nodeLocale, nodeAgents = request.cfg.PreferredLocale, []string{}
			expectedHybrid[node.Name] = true
		} else {
			expectedSkills[node.Name] = true
		}
		expected, err := request.buildNodeMarker(node, nodeLocale, nodeAgents,
			runtime.builds[node.Name])
		if err != nil {
			return scopeTargets{}, err
		}
		nodePlan, status, err := stageNode(stageRoot, nodeInstall{
			node: node, store: store, kind: kind, locale: nodeLocale, agents: nodeAgents, expected: expected,
		}, request.deps.Clock)
		if err != nil {
			return scopeTargets{}, fmt.Errorf("%s: %w", node.Name, err)
		}
		targets.plan.Merge(nodePlan)
		generationPlan, err := stageLegacyGeneration(stageRoot, store, kind, node.Name, request.legacy)
		if err != nil {
			return scopeTargets{}, err
		}
		targets.plan.Merge(generationPlan)
		if node.ContextActive() {
			if isHybrid {
				hybridContextNames = append(hybridContextNames, node.Name)
			} else {
				contextNames = append(contextNames, node.Name)
			}
		}
		suffix := ""
		if isHybrid {
			suffix = " (hybrid)"
		}
		targets.messages = append(targets.messages,
			fmt.Sprintf("%s: %s%s %s", request.alias, nodeSummary(node), suffix, status))
		if request.verbose {
			targets.messages = append(targets.messages,
				fmt.Sprintf("%s: %s commit %s", request.alias, node.Name, node.Resolved.Commit))
		}
	}

	staleSkills, err := stageStaleSkillRemovals(request.skillsDir, "project", expectedSkills)
	if err != nil {
		return scopeTargets{}, err
	}
	targets.plan.Merge(staleSkills)

	envPlan, err := envfiles.StageProject(stageRoot, request.projectRoot)
	if err != nil {
		return scopeTargets{}, err
	}
	targets.plan.Merge(envPlan)

	sort.Strings(contextNames)
	sort.Strings(hybridContextNames)
	mirror, err := adapters.StageProject(stageRoot, request.projectRoot, request.agents, []adapters.Group{
		{
			Root:     request.skillsDir,
			Skills:   contextNames,
			Sources:  contextSources(targets.plan, request.skillsDir, contextNames),
			Admitted: admitted,
		},
		{
			Root:     request.hybridStore,
			Skills:   hybridContextNames,
			Sources:  contextSources(targets.plan, request.hybridStore, hybridContextNames),
			Admitted: admitted,
		},
	}, request.cfg.AdapterMode)
	if err != nil {
		return scopeTargets{}, err
	}
	targets.plan.Merge(mirror.Plan())
	for _, message := range mirror.Messages {
		targets.messages = append(targets.messages, request.alias+": "+message)
	}
	if err := targets.attachBoundaries(admitted); err != nil {
		return scopeTargets{}, err
	}

	if len(runtime.commands) > 0 && !directoryOnPath(request.binDir, os.Getenv("PATH"), request.platform) {
		targets.messages = append(targets.messages, fmt.Sprintf(
			"%s: commands are installed in %s; agent skills can invoke that directory explicitly (.cmd on Windows). Optional bare commands for interactive use: curator shell-init --install",
			request.alias, request.binDir,
		))
	}
	return targets, nil
}

// hybridStoreNames returns nodes unreachable from project declarations: they
// materialize in the machine-level hybrid store (Spec §9.3).
func hybridStoreNames(nodes []*closure.Node, projectDeclared map[string]bool) map[string]bool {
	byName := map[string]*closure.Node{}
	for _, node := range nodes {
		byName[node.Name] = node
	}
	reachable := map[string]bool{}
	var stack []string
	for name := range projectDeclared {
		if _, present := byName[name]; present {
			stack = append(stack, name)
		}
	}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if reachable[current] {
			continue
		}
		reachable[current] = true
		for name := range byName[current].Spec.Requirements {
			if _, present := byName[name]; present && !reachable[name] {
				stack = append(stack, name)
			}
		}
	}
	hybrid := map[string]bool{}
	for name := range byName {
		if !reachable[name] {
			hybrid[name] = true
		}
	}
	return hybrid
}

func runtimePathEntries(node *closure.Node, binDir, platform string) ([]string, error) {
	absoluteBin, err := filepath.Abs(binDir)
	if err != nil {
		return nil, err
	}
	candidates := []string{absoluteBin}
	type systemCommand struct{ name, binary string }
	var commands []systemCommand
	for _, command := range node.Spec.Commands {
		if command.Type == "system" {
			commands = append(commands, systemCommand{command.Name, command.Command})
		}
	}
	for _, dependency := range node.Spec.Dependencies {
		if dependency.Type == "system" {
			commands = append(commands, systemCommand{dependency.Name, dependency.Command})
		}
	}
	sort.Slice(commands, func(i, j int) bool { return commands[i].name < commands[j].name })
	for _, command := range commands {
		resolved, lookErr := exec.LookPath(command.binary)
		if lookErr != nil {
			return nil, fmt.Errorf("missing system command %q for %s", command.binary, node.Name)
		}
		if absolute, absErr := filepath.Abs(resolved); absErr == nil {
			resolved = absolute
		}
		if evaluated, evalErr := filepath.EvalSymlinks(resolved); evalErr == nil {
			resolved = evaluated
		}
		candidates = append(candidates, filepath.Dir(resolved))
	}
	seen := map[string]bool{}
	entries := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		key := filepath.Clean(candidate)
		if platform == "windows" {
			key = strings.ToLower(key)
		}
		if !seen[key] {
			seen[key] = true
			entries = append(entries, candidate)
		}
	}
	return entries, nil
}

func copySet(values map[string]string) map[string]bool {
	cloned := make(map[string]bool, len(values))
	for value := range values {
		cloned[value] = true
	}
	return cloned
}

func newSetEntries(before map[string]bool, after map[string]string) []string {
	var entries []string
	for value := range after {
		if !before[value] {
			entries = append(entries, value)
		}
	}
	sort.Strings(entries)
	return entries
}

func directoryOnPath(directory, pathValue, platform string) bool {
	separator := string(os.PathListSeparator)
	if platform == "windows" {
		separator = ";"
	}
	for _, entry := range strings.Split(pathValue, separator) {
		if entry == "" {
			continue
		}
		if left, leftErr := os.Stat(directory); leftErr == nil {
			if right, rightErr := os.Stat(entry); rightErr == nil && os.SameFile(left, right) {
				return true
			}
		}
		expected, expectedErr := filepath.Abs(directory)
		actual, actualErr := filepath.Abs(entry)
		if expectedErr != nil || actualErr != nil {
			continue
		}
		if platform == "windows" {
			if strings.EqualFold(filepath.Clean(expected), filepath.Clean(actual)) {
				return true
			}
		} else if filepath.Clean(expected) == filepath.Clean(actual) {
			return true
		}
	}
	return false
}

func validateNodes(nodes []*closure.Node, localeValue, alias string, result *Result) bool {
	valid := true
	for _, node := range nodes {
		for _, issue := range skillcheck.Validate(node.Snapshot, localeValue) {
			message := fmt.Sprintf("%s: %s: %s", alias, node.Name, skillcheck.Format(issue))
			if issue.Severity == "error" {
				result.failf("%s", message)
				valid = false
			} else {
				result.Messages = append(result.Messages, message)
			}
		}
	}
	return valid
}

// buildNodeMarker stages the install marker of one project node. On the
// draft lane every locked member records marker schema 5 with its frozen
// package and binding lock (skillfile-sources §4 migration table): the
// package replaces the legacy source identity on every arm, Git members
// carry the registry attestation the effective plan selected and the
// substitution identifier they carry, and a local snapshot admits
// neither. Schema-9 members record draft marker v6 instead, on both lanes
// (skillfile-sources §4, draft-sources-v2). On the legacy lane, migrated
// nodes (every schema-9 installation, every subdirectory-selected
// installation) record the staged package and the shared effective-lock
// digest; every other node records the legacy marker byte-identically.
func (request projectTargetRequest) buildNodeMarker(
	node *closure.Node,
	nodeLocale string,
	nodeAgents []string,
	builds map[string]marker.Build,
) (*marker.Marker, error) {
	active := node.ActiveCommandNames()
	source := request.plan.sourceIdentity(node.Name)
	if request.draftLock != nil {
		member, ok := request.draftLock.Find(node.Name)
		if !ok {
			return nil, fmt.Errorf("source_member_missing: %s is not a locked member", node.Name)
		}
		return buildDraftMarker(node, member, request.draftLock.LockSHA256,
			nodeLocale, nodeAgents, active,
			request.mcpFound[node.Name], request.attestations[node.Name],
			builds, source)
	}
	return buildMarker(node, nodeLocale, nodeAgents, active,
		request.mcpFound[node.Name], request.attestations[node.Name],
		builds, source, request.legacy)
}

func buildMarker(
	node *closure.Node,
	effectiveLocale string,
	agents []string,
	activeCommands []string,
	mcp map[string][]string,
	attestation *marker.Attestation,
	builds map[string]marker.Build,
	source *buildsource.Identity,
	legacy *legacyLanePlan,
) (*marker.Marker, error) {
	// Commands lists every command the marker may carry build state for, so a
	// compiled command is exported here exactly like a script one.
	var commands []string
	for name, command := range node.Spec.Commands {
		if command.Type == "script" || command.Type == "build" {
			commands = append(commands, name)
		}
	}
	var dependencies []string
	for name := range node.Spec.Dependencies {
		dependencies = append(dependencies, name)
	}
	var requirements []string
	for name := range node.Spec.Requirements {
		requirements = append(requirements, name)
	}
	sort.Strings(commands)
	sort.Strings(dependencies)
	sort.Strings(requirements)
	// Build state is all-or-nothing: a marker either records every compiled
	// command with the frozen source they were built from, or records neither.
	// A node with no published build must not carry a build source at all.
	if builds == nil {
		builds = map[string]marker.Build{}
	}
	// No legacy schema can record manifest version 9 or a subdirectory
	// selection, so those nodes escalate to the staged package marker on
	// the schema-1 lane too: v6 exactly for schema-9 installations, v5 for
	// a subdirectory-selected installation of an earlier schema
	// (skillfile-sources §4, draft-sources-v2). The package and the
	// effective-lock digest come from the install's one staged migration,
	// the same identity the runtime leaf and the build receipts bind; a
	// migrated node without one fails closed instead of recording a
	// legacy marker no reader may accept for it.
	var migrated *marker.Package
	var lockSHA256 string
	if legacyMigrated(node) {
		if legacy == nil {
			return nil, fmt.Errorf("source_member_missing: %s migrates to a package marker but the install staged no legacy migration", node.Name)
		}
		staged, ok := legacy.Packages[node.Name]
		if !ok || staged == nil || legacy.LockSHA256 == "" {
			return nil, fmt.Errorf("source_member_missing: %s migrates to a package marker but the install staged no package identity for it", node.Name)
		}
		migrated, lockSHA256 = staged, legacy.LockSHA256
	}
	if migrated != nil {
		// Marker-5/6 build entries bind receipt version 3 and the
		// execution policy for every driver, whatever the skill schema:
		// the receipt the cache holds for this member is the package
		// wrapper, so no legacy record shape can describe it
		// (skillfile-sources §4). Core §4.4 permits build commands from
		// schema-9 providers, so a migrated node records its builds
		// instead of refusing them.
		upgraded := make(map[string]marker.Build, len(builds))
		for command, build := range builds {
			build.ReceiptSchemaVersion = buildmeta.SourceAwareSchemaVersion
			build.ExecutionPolicy = buildmeta.ExecutionPolicy
			upgraded[command] = build
		}
		builds = upgraded
	} else if hashing.WriteVersion() == hashing.VersionV2 || node.Spec.SchemaVersion >= 7 {
		// The v2 marker shape uses the marker-v4 build-record rules for every
		// manifest band. While the rc.13 write gate is off, preserve its existing
		// rule: only schema-7+ markers carry the receipt and execution-policy pair.
		upgraded := make(map[string]marker.Build, len(builds))
		for command, build := range builds {
			if build.Driver == "go-v1" {
				build.ReceiptSchemaVersion = 1
				build.ExecutionPolicy = "manager-worker-v1"
			}
			upgraded[command] = build
		}
		builds = upgraded
	}
	if len(builds) == 0 {
		source = nil
	}
	buildRoots := append([]string(nil), node.Spec.BuildRoots...)
	sort.Strings(buildRoots)
	refKind, ref := node.Resolved.Kind, node.Resolved.Ref
	if hashing.WriteVersion() == hashing.VersionV2 && refKind == "revision" && ref != node.Resolved.Commit {
		// Core marker v5 binds a revision marker immutably: ref carries the
		// resolved commit, never a symbolic spelling. A development
		// substitution resolves its checkout via HEAD; the substitution
		// provenance stays in Substituted, so the ref records the commit.
		ref = node.Resolved.Commit
	}
	expected := &marker.Marker{
		Name:               node.Name,
		Source:             node.Decl.Source,
		RefKind:            refKind,
		Ref:                ref,
		Commit:             node.Resolved.Commit,
		Locale:             effectiveLocale,
		Agents:             agents,
		Commands:           commands,
		Dependencies:       dependencies,
		SkillSchemaVersion: node.Spec.SchemaVersion,
		Manifestless:       node.Spec.SchemaVersion == 0 && node.Spec.SourceFile == "",
		RuntimeRoots:       node.Spec.RuntimeRoots,
		BuildRoots:         buildRoots,
		BuildSource:        source,
		Builds:             builds,
		Git:                node.Decl.Git,
		Requirements:       requirements,
		McpServers:         mcp,
		Attestation:        attestation,
		Activation:         &marker.Activation{Context: node.ContextActive(), Commands: activeCommands},
		Requirers:          node.Consumers(),
		Substituted:        node.Substituted,
	}
	if !node.ContextActive() {
		expected.Locale = ""
		expected.Agents = []string{}
	}
	// The staged package replaces the legacy source identity the same way
	// the draft lane replaces it.
	if migrated != nil {
		expected.Package = migrated
		expected.LockSHA256 = lockSHA256
		expected.Source = ""
		expected.RefKind = ""
		expected.Ref = ""
		expected.Commit = ""
		expected.Git = ""
	}
	return expected, nil
}

// normalizedNodeDirectory reports the selected package directory of one
// closure node, with an unset directory reading as the repository root.
func normalizedNodeDirectory(node *closure.Node) string {
	if node.Directory == "" {
		return "."
	}
	return node.Directory
}

// auditPackageForNode binds the complete package identity one audit subject
// carries (core §4.4, skillfile-sources §4 cache equality): the frozen
// lock member on the draft lane, the staged node identity on the legacy
// lane. The second result is false when no valid arm is statable; the
// subject then audits without a stated package instead of refusing.
func auditPackageForNode(node *closure.Node, lock *sourcelock.Lock) (audit.SourcePackage, bool) {
	if lock != nil {
		member, ok := lock.Find(node.Name)
		if !ok {
			return audit.SourcePackage{}, false
		}
		return toSourceAuditPackage(member.Package), true
	}
	return audit.SkillPackage(node.Identity, node.Decl.Source, node.Name, node.Resolved.Commit, normalizedNodeDirectory(node))
}

func checkSystemCommands(nodes []*closure.Node) error {
	for _, node := range nodes {
		var checks []struct{ name, binary, hint string }
		for _, command := range node.Spec.Commands {
			if command.Type == "system" {
				checks = append(checks, struct{ name, binary, hint string }{command.Name, command.Command, command.Hint})
			}
		}
		for _, dependency := range node.Spec.Dependencies {
			if dependency.Type == "system" {
				checks = append(checks, struct{ name, binary, hint string }{dependency.Name, dependency.Command, dependency.Hint})
			}
		}
		sort.Slice(checks, func(i, j int) bool { return checks[i].name < checks[j].name })
		for _, check := range checks {
			if _, err := exec.LookPath(check.binary); err != nil {
				hint := ""
				if check.hint != "" {
					hint = " Hint: " + check.hint
				}
				return fmt.Errorf("missing system command %q for %s.%s", check.binary, node.Name, hint)
			}
		}
	}
	return nil
}

func checkLegacySkillDependencies(nodes []*closure.Node) error {
	byName := map[string]*closure.Node{}
	for _, node := range nodes {
		byName[node.Name] = node
	}
	var problems []string
	for _, node := range nodes {
		var names []string
		for name := range node.Spec.Dependencies {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			dependency := node.Spec.Dependencies[name]
			if dependency.Type != "skill" {
				continue
			}
			provider, present := byName[dependency.Skill]
			if !present {
				hint := ""
				if dependency.Hint != "" {
					hint = " Hint: " + dependency.Hint
				}
				problems = append(problems, fmt.Sprintf(
					"missing skill dependency %q for %s; add %s to Skillfile.json.%s",
					dependency.Skill, node.Name, dependency.Skill, hint))
				continue
			}
			provided, exported := provider.Spec.Commands[dependency.Command]
			if !exported || provided.Type != "script" {
				problems = append(problems, fmt.Sprintf(
					"skill dependency %s requires %s.%s, but %s does not export a script command named %q",
					node.Name, dependency.Skill, dependency.Command, dependency.Skill, dependency.Command))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

// detectMovedTagsIn compares a previously installed declaration with the newly
// resolved one. Draft installs consume frozen locks and do not evaluate live
// tags here. Legacy package markers recover their prior ref from the validated
// installed-generation lock and manifest, never from arbitrary live tags.
func detectMovedTagsIn(skillsDir string, nodes []*closure.Node, generation GenerationReader, legacyLane bool, observed *observations) ([]string, error) {
	var warnings []string
	for _, node := range nodes {
		if node.Resolved.Kind != "tag" {
			continue
		}
		recorded, err := generation.InstalledMarker(filepath.Join(skillsDir, node.Name))
		if err != nil {
			var invalid *marker.InvalidError
			if errors.As(err, &invalid) {
				// Present but invalid marker bytes cannot prove a prior tag
				// generation. Treat that stale evidence as no recorded marker;
				// stageNode will re-derive it. A failed filesystem read still
				// returns below and cannot activate this fallback.
				continue
			}
			return nil, err
		}
		if recorded == nil {
			continue
		}
		if recorded.Package != nil {
			if !legacyLane {
				continue
			}
			if recorded.Package.Commit == nil || recorded.Package.Commit.Hex == node.Resolved.Commit {
				continue
			}
			current, err := legacyLockPackage(node)
			if err != nil {
				return nil, err
			}
			if !sameLegacyPackageSource(recorded.Package, draftMarkerPackage(current)) {
				continue
			}
			previous, err := previousLegacyRef(skillsDir, recorded, observed)
			if err != nil {
				return nil, fmt.Errorf("cannot establish prior declared ref for %s: %w", node.Name, err)
			}
			if previous.Kind == "tag" && previous.Value == node.Resolved.Ref {
				warnings = append(warnings, fmt.Sprintf(
					"moved tag for %s: %s %s -> %s", node.Name, node.Resolved.Ref, recorded.Package.Commit.Hex, node.Resolved.Commit))
			}
			continue
		}
		if recorded.RefKind == "tag" && recorded.Ref == node.Resolved.Ref && recorded.Commit != node.Resolved.Commit {
			warnings = append(warnings, fmt.Sprintf(
				"moved tag for %s: %s %s -> %s", node.Name, node.Resolved.Ref, recorded.Commit, node.Resolved.Commit))
		}
	}
	return warnings, nil
}

func nodeSummary(node *closure.Node) string {
	var active []string
	for name := range node.ActiveCommands() {
		active = append(active, name)
	}
	sort.Strings(active)
	summary := fmt.Sprintf("%s %s %s %s context=%s commands=[%s] via=%s",
		node.Name, node.Resolved.Kind, node.Resolved.Ref, shortCommit(node.Resolved.Commit),
		yesNo(node.ContextActive()), strings.Join(active, ","), strings.Join(node.Consumers(), ","))
	if node.Substituted != "" {
		summary += " SUBSTITUTED (" + node.Substituted + ")"
	}
	return summary
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func shortCommit(commit string) string {
	if len(commit) > 7 {
		return commit[:7]
	}
	return commit
}

// mcpVerifier is the default MCP requirement gate of one scope (Spec §11).
// env fixes the two configuration surfaces the check reads: the project-level
// one — a checkout for a project install, the global scope root for the
// machine-wide one — and the user home. Both scopes run the identical gate, so
// neither can reach build planning with an unproven MCP requirement.
func mcpVerifier(env mcp.Env, agents []string, scope string) func([]*closure.Node) (map[string]map[string][]string, []string, error) {
	return func(nodes []*closure.Node) (map[string]map[string][]string, []string, error) {
		requirements := map[string]map[string]skillspec.McpServer{}
		for _, node := range nodes {
			if len(node.Spec.McpServers) > 0 {
				requirements[node.Name] = node.Spec.McpServers
			}
		}
		findings, warnings, err := mcp.Verify(env, agents, requirements)
		found := map[string]map[string][]string{}
		for name, finding := range findings {
			found[name] = finding.FoundIn
		}
		prefixed := make([]string, 0, len(warnings))
		for _, warning := range warnings {
			prefixed = append(prefixed, scope+": "+warning)
		}
		return found, prefixed, err
	}
}

// resolveRegistries applies the audit registry gate (Spec §13.3, §13.4):
// snapshot verification excludes tampered registries (all tampered fails),
// a verified revocation denies, strict policy fails unknown artifacts, and
// the authorizing attestation lands in the marker. On the draft lane
// (draft true) network members resolve through the exact draft §4 entry:
// a record authorizes only on exact name, canonical repository, commit,
// and context hash matching. The frozen v1 lane keeps §13.3 OR-matching
// byte-identically.
func resolveRegistryEvidence(cfg *config.Config, nodes []*closure.Node, alias string, persist bool, draft bool, opts Options) (registryResolution, error) {
	if opts.ResolveAttest != nil {
		attestations, warnings, err := opts.ResolveAttest(nodes)
		return registryResolution{Attestations: attestations, Warnings: warnings}, err
	}
	return resolveRegistries(cfg, nodes, alias, persist, draft)
}

func resolveRegistries(cfg *config.Config, nodes []*closure.Node, alias string, persist bool, draft bool) (registryResolution, error) {
	trusted := cfg.TrustedRegistries()
	if len(trusted) == 0 {
		return registryResolution{Attestations: map[string]*marker.Attestation{}}, nil
	}
	registries := make([]registry.Registry, 0, len(trusted))
	for _, entry := range trusted {
		registries = append(registries, registry.Registry{
			Name: entry.Name, URL: entry.URL, PublicKeys: entry.PublicKeys,
			BootstrapCheckpoint: entry.BootstrapCheckpoint, MirrorGroup: entry.MirrorGroup,
		})
	}
	cacheDir := filepath.Join(cfg.Home(), "cache", "registry")
	stateDir := filepath.Join(cfg.Home(), "state", "registry")
	snapshotStateDir := stateDir
	if persist {
		if err := registry.MigrateSnapshotStates(cacheDir, stateDir); err != nil {
			return registryResolution{}, fmt.Errorf("audit registry rollback state migration failed: %w", err)
		}
	} else if _, err := os.Stat(stateDir); os.IsNotExist(err) {
		// A pre-migration installation may still hold protected snapshot state in
		// the legacy cache. Reading it is safer than treating the registry as a
		// first use, and the read-only checker will fail closed if its catalog is
		// incomplete.
		snapshotStateDir = cacheDir
	}
	var snapshotCheck registry.SnapshotCheck
	observer := registry.NewMirrorViewObserverWithState(cfg.Audit.RegistryPolicy, snapshotStateDir, persist, registries)
	if persist {
		snapshotCheck = registry.CheckSnapshotsWithPolicyDetailedAndObserver(
			registries, snapshotStateDir, registry.HTTPGetSnapshot, time.Now(),
			time.Duration(cfg.Audit.SnapshotMaxAgeSeconds)*time.Second,
			time.Duration(cfg.Audit.SnapshotClockSkewSeconds)*time.Second,
			observer,
		)
	} else {
		snapshotCheck = registry.CheckSnapshotsWithPolicyReadOnlyDetailedAndObserver(
			registries, snapshotStateDir, registry.HTTPGetSnapshot, time.Now(),
			time.Duration(cfg.Audit.SnapshotMaxAgeSeconds)*time.Second,
			time.Duration(cfg.Audit.SnapshotClockSkewSeconds)*time.Second,
			observer,
		)
	}
	result := registryResolution{
		Attestations: map[string]*marker.Attestation{},
		Unreachable:  append([]string(nil), snapshotCheck.Unreachable...),
	}
	for _, warning := range snapshotCheck.Warnings {
		result.Warnings = append(result.Warnings, alias+": registry: "+warning)
	}
	var usable []registry.Registry
	for _, reg := range registries {
		if !snapshotCheck.Tampered[reg.URL] {
			usable = append(usable, reg)
		}
	}
	if len(usable) == 0 {
		return result, fmt.Errorf("every trusted audit registry served a tampered snapshot")
	}
	var fetch registry.FetchVersionedFn
	if persist {
		fetch = registry.NewHTTPFetchVersionedWithPolicyAndObserver(
			cacheDir,
			snapshotStateDir,
			usable,
			time.Duration(cfg.Audit.CacheTTLSeconds)*time.Second,
			time.Duration(cfg.Audit.OfflineGraceSeconds)*time.Second,
			nil,
			registry.FetchPolicy{PersistCache: true, PersistState: true}, observer,
		)
	} else {
		fetch = registry.NewHTTPFetchVersionedWithPolicyAndObserver(
			cacheDir,
			snapshotStateDir,
			usable,
			time.Duration(cfg.Audit.CacheTTLSeconds)*time.Second,
			time.Duration(cfg.Audit.OfflineGraceSeconds)*time.Second,
			nil, registry.FetchPolicy{}, observer,
		)
	}
	strict := cfg.Audit.RegistryPolicy == "strict"
	var problems []string
	for _, node := range nodes {
		if node.Identity == "" {
			continue
		}
		hashVersion := hashing.WriteVersion()
		if draft {
			hashVersion = hashing.VersionV1
		}
		// Spec §8 interim rule for v1 readers: refuse before hashing a
		// draft-lane v1 attestation identity over NUL bytes. The source
		// audit above normally refuses first; this keeps the registry
		// check compliant on its own.
		if err := opaquescan.RefuseNULV1(node.Snapshot, hashVersion); err != nil {
			return result, err
		}
		contentHash, err := hashing.ContentSHA256WithVersion(node.Snapshot, nil, hashVersion)
		if err != nil {
			return result, err
		}
		var resolution registry.Resolution
		if draft {
			resolution = registry.ResolveExactVersioned(usable, node.Name, node.Identity, node.Resolved.Commit, contentHash, hashVersion, fetch)
		} else {
			resolution = registry.ResolveVersioned(usable, node.Identity, node.Resolved.Commit, contentHash, hashVersion, fetch)
		}
		for _, warning := range resolution.Warnings {
			result.Warnings = append(result.Warnings, alias+": registry: "+warning)
		}
		result.Unreachable = append(result.Unreachable, resolution.Unreachable...)
		if resolution.Attestation == nil {
			result.ArtifactsWithoutEvidence = append(result.ArtifactsWithoutEvidence,
				fmt.Sprintf("%s@%s", node.Name, node.Resolved.Commit))
		}
		switch resolution.Result {
		case registry.ResultRevoked:
			name := "a trusted registry"
			if resolution.Attestation != nil {
				name = resolution.Attestation.Registry
			}
			problems = append(problems, fmt.Sprintf("%s is revoked by %s", node.Name, name))
		case registry.ResultDeprecated:
			result.Warnings = append(result.Warnings, fmt.Sprintf("%s: registry: %s is marked deprecated", alias, node.Name))
		case registry.ResultUnknown:
			if strict {
				problems = append(problems, fmt.Sprintf(
					"%s is not audited by any trusted registry (registry_policy is strict)", node.Name))
			}
		}
		if resolution.Attestation != nil && resolution.Result != registry.ResultRevoked {
			result.Attestations[node.Name] = &marker.Attestation{
				Registry: resolution.Attestation.Registry,
				Status:   resolution.Attestation.Status,
				KeyID:    resolution.Attestation.KeyID,
			}
		}
	}
	for _, failure := range observer.Finalize() {
		result.Warnings = append(result.Warnings, alias+": registry: "+failure)
	}
	for _, diagnostic := range observer.Diagnostics() {
		result.Warnings = append(result.Warnings, alias+": registry: "+diagnostic)
	}
	if len(problems) > 0 {
		return result, fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return result, nil
}
