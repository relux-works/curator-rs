// Package closure resolves the transitive dependency closure of a project
// manifest (Spec §8.3, §8.4).
//
// Direct declarations enter as full-mode requirements rooted in the
// synthetic consumer "<project>". Within one closure a skill name resolves
// to exactly one commit and one canonical source identity; providers precede
// consumers in the returned order, deterministically.
package closure

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/devsub"
	"github.com/relux-works/curator-rs/internal/gitops"
	"github.com/relux-works/curator-rs/internal/identity"
	"github.com/relux-works/curator-rs/internal/manifest"
	"github.com/relux-works/curator-rs/internal/skillspec"
	"github.com/relux-works/curator-rs/internal/snapshot"
)

// ProjectEdge is the synthetic consumer name for direct Skillfile entries.
const ProjectEdge = "<project>"

// Edge is one activation edge: who requires the node and how.
type Edge struct {
	ConsumerKind string
	Ref          manifest.Ref
	Consumer     string
	Mode         string // full | runtime | context
	Commands     []string
}

// Node is one resolved closure member.
type Node struct {
	Name        string
	Decl        manifest.Decl
	Directory   string // normalized package directory ("." for repository roots)
	Resolved    gitops.ResolvedRef
	Repo        string
	Snapshot    string
	Spec        *skillspec.Spec
	Identity    string // canonical identity, "" for local sources
	Chains      []string
	Substituted string // devsub description, "" when not substituted
	Edges       []Edge
}

// ContextActive reports whether any edge activates the node's context.
func (n *Node) ContextActive() bool {
	for _, edge := range n.Edges {
		if edge.Mode == "full" || edge.Mode == "context" {
			return true
		}
	}
	return false
}

// ActiveCommands returns the active command set under the node's edges
// (Spec §8.3): full activates every exported script or build command; runtime
// edges activate their narrowing, or everything when unnarrowed. System
// commands are requirements checked on PATH and are never activated.
func (n *Node) ActiveCommands() map[string]bool {
	exported := map[string]bool{}
	for name, command := range n.Spec.Commands {
		if command.Type == "script" || command.Type == "build" {
			exported[name] = true
		}
	}
	for _, edge := range n.Edges {
		if edge.Mode == "full" {
			return exported
		}
	}
	active := map[string]bool{}
	for _, edge := range n.Edges {
		if edge.Mode != "runtime" {
			continue
		}
		if len(edge.Commands) == 0 {
			for name := range exported {
				active[name] = true
			}
			continue
		}
		for _, name := range edge.Commands {
			if exported[name] {
				active[name] = true
			}
		}
	}
	return active
}

// ActiveCommandNames returns active exported commands in bytewise lexical
// order. Closure callers process nodes in provider-first order, then use this
// order within each provider.
func (n *Node) ActiveCommandNames() []string {
	active := n.ActiveCommands()
	names := make([]string, 0, len(active))
	for name := range active {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Consumers returns the distinct consumers in first-seen order.
func (n *Node) Consumers() []string {
	var seen []string
	has := map[string]bool{}
	for _, edge := range n.Edges {
		if !has[edge.Consumer] {
			has[edge.Consumer] = true
			seen = append(seen, edge.Consumer)
		}
	}
	return seen
}

// Options carries the environment of a resolution run.
type Options struct {
	profileAcquire func(pending) (*Node, error)
	SkillsRoot     string
	Home           string // machine home for caches
	AllowedSources []string
	// FetchExisting updates only repositories reached while building this
	// closure. FetchedRepos deduplicates the fetch side effect across several
	// selected scopes: it maps the key of each checkout refreshed in this run
	// to the endpoint it was fetched from, or to "" when another lane
	// refreshed it (MarkRepoFetched) or it had no origin to fetch. Every
	// requirer of a checkout is still gated and bound to its stored origin;
	// only a fetch of the identical endpoint is skipped.
	FetchExisting bool
	FetchedRepos  map[string]string
	// FetchRepo refreshes one existing checkout from exactly one endpoint:
	// the declared URL or the stored origin URL, never the checkout's
	// remotes. It is injectable for deterministic tests. Nil uses git: the
	// operator transport for a network endpoint (refusing a redirect), the
	// isolated configuration for a local one.
	FetchRepo func(repo, endpoint string) error
	// ScratchRoot makes missing clones and snapshots ephemeral. Existing source
	// checkouts remain read-only and the persistent cache is not used.
	ScratchRoot string
	// DevRoot is where git substitutions clone (outside SkillsRoot so a
	// substitution never shadows the declared source repository).
	DevRoot string
}

type pending struct {
	name          string
	git           string
	ref           manifest.Ref
	source        string
	directory     string
	selectPackage bool
	edge          Edge
	chain         string
	selected      *Node
}

// Build expands the manifest into an ordered closure.
func Build(opts Options, projectManifest *manifest.Manifest, substitutions map[string]devsub.Substitution) ([]*Node, error) {
	var queue []pending
	for _, decl := range projectManifest.Skills {
		if decl.Selector != nil {
			return nil, fmt.Errorf("source_selection_invalid: draft selectors require expansion and frozen package acquisition before Git closure resolution")
		}
		queue = append(queue, pending{
			name:      decl.Name,
			git:       decl.Git,
			ref:       decl.Ref,
			source:    decl.Source,
			directory: ".",
			edge:      Edge{Consumer: ProjectEdge, Mode: "full"},
			chain:     ProjectEdge + " -> " + decl.Name,
		})
	}

	return buildQueue(opts, queue, substitutions, false)
}

func buildQueue(opts Options, queue []pending, substitutions map[string]devsub.Substitution, draft bool) ([]*Node, error) {
	nodes := map[string]*Node{}
	sharedRepositories := map[string]string{}
	spellings := map[string]declaredSpelling{}
	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if opts.profileAcquire == nil && item.selected == nil {
			if err := checkSpelling(spellings, item); err != nil {
				return nil, err
			}
		}
		node, exists := nodes[item.name]
		if !exists {
			resolved := item.selected
			if resolved == nil {
				var err error
				if opts.profileAcquire != nil {
					resolved, err = opts.profileAcquire(item)
				} else {
					resolved, err = resolveNode(opts, item, substitutions, sharedRepositories)
				}
				if err != nil {
					return nil, err
				}
			}
			for name := range nodes {
				if draft && name != item.name && strings.EqualFold(name, item.name) {
					return nil, fmt.Errorf("source_name_conflict: filesystem-equivalent skill names %s and %s", name, item.name)
				}
			}
			nodes[item.name] = resolved
			node = resolved
			names := make([]string, 0, len(node.Spec.Requirements))
			for name := range node.Spec.Requirements {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				requirement := node.Spec.Requirements[name]
				queue = append(queue, pending{
					name:          requirement.Name,
					git:           requirement.Git,
					ref:           manifest.Ref{Kind: requirement.RefKind, Value: requirement.RefValue},
					source:        requirement.Name,
					directory:     requirement.Directory,
					selectPackage: node.Spec.SchemaVersion >= 9,
					edge:          Edge{Consumer: item.name, ConsumerKind: "skill", Ref: manifest.Ref{Kind: requirement.RefKind, Value: requirement.RefValue}, Mode: requirement.Mode, Commands: requirement.Commands},
					chain:         item.chain + " -> " + requirement.Name,
				})
			}
		} else if opts.profileAcquire != nil {
			other, err := opts.profileAcquire(item)
			if err != nil {
				return nil, err
			}
			if err := unifyProfile(node, other); err != nil {
				return nil, err
			}
		} else if err := unify(node, item); err != nil {
			if draft {
				return nil, fmt.Errorf("source_name_conflict: %w", err)
			}
			return nil, err
		}
		node.Edges = append(node.Edges, item.edge)
		node.Chains = append(node.Chains, item.chain)
	}

	if err := validateRequirementCommands(nodes); err != nil && opts.profileAcquire == nil {
		return nil, err
	}
	return topologicalOrder(nodes)
}

// DetectActiveCommandCollisions enforces one owner per active command name
// across the closure (Spec §8.4).
func DetectActiveCommandCollisions(nodes []*Node) error {
	owners := map[string]string{}
	for _, node := range nodes {
		for _, command := range node.ActiveCommandNames() {
			if previous, taken := owners[command]; taken {
				return fmt.Errorf("command collision for %q: exported by %s and %s", command, previous, node.Name)
			}
			owners[command] = node.Name
		}
	}
	return nil
}

// unify checks that a later requirement of an existing node names the same
// repository and the same commit (Spec §8.3). A substituted node skips
// unification: the substitution replaces every requirement of that name.
func unify(node *Node, item pending) error {
	if node.Decl.Selector != nil && (node.Resolved.Commit == "" || node.Identity == "") {
		return fmt.Errorf("source_name_conflict: %s dependency cannot identify the selected local package or repository subdirectory", node.Name)
	}
	if node.Substituted != "" {
		return nil
	}
	nodeDirectory := node.Directory
	if nodeDirectory == "" {
		nodeDirectory = "."
	}
	itemDirectory := item.directory
	if itemDirectory == "" {
		itemDirectory = "."
	}
	if nodeDirectory != itemDirectory {
		return fmt.Errorf("source conflict for %s: selected directory %q (via %s) and %q (via %s) differ", node.Name, nodeDirectory, node.Chains[0], itemDirectory, item.chain)
	}
	if item.git != "" {
		id, err := identity.Parse(item.git)
		if err != nil {
			return fmt.Errorf("invalid source for %s (via %s): %w", item.name, item.chain, err)
		}
		if id != "" {
			if node.Identity == "" {
				node.Identity = id
			} else if node.Identity != id {
				return fmt.Errorf(
					"source conflict for %s: %s (via %s) and %s (via %s) name different repositories",
					node.Name, node.Identity, node.Chains[0], id, item.chain)
			}
		}
	}
	if item.ref.Kind == node.Resolved.Kind && item.ref.Value == node.Resolved.Ref {
		return nil
	}
	other, err := gitops.Resolve(node.Repo, item.ref.Kind, item.ref.Value)
	if err != nil {
		return fmt.Errorf("cannot resolve %s %q for %s (via %s): %w", item.ref.Kind, item.ref.Value, node.Name, item.chain, err)
	}
	if other.Commit != node.Resolved.Commit {
		return fmt.Errorf(
			"version conflict for %s: %s %s -> %s (via %s) and %s %s -> %s (via %s); align the requirement refs at their declarations",
			node.Name, node.Resolved.Kind, node.Resolved.Ref, short(node.Resolved.Commit), node.Chains[0],
			item.ref.Kind, item.ref.Value, short(other.Commit), item.chain)
	}
	return nil
}

func resolveNode(opts Options, item pending, substitutions map[string]devsub.Substitution, sharedRepositories map[string]string) (*Node, error) {
	var repo string
	var resolved gitops.ResolvedRef
	substituted := ""
	directory := item.directory
	if directory == "" {
		directory = "."
	}

	if substitution, present := substitutions[item.name]; present {
		if substitution.Path != "" {
			repo = substitution.Path
			if err := gitops.EnsureRepo(repo); err != nil {
				return nil, fmt.Errorf("substitution for %s points to %s, which is not a git repository", item.name, repo)
			}
			ref, err := gitops.Resolve(repo, "revision", "HEAD")
			if err != nil {
				return nil, err
			}
			resolved = ref
		} else {
			if err := gateSource(opts, item.name, substitution.Git, item.chain); err != nil {
				return nil, err
			}
			devRepo, err := ensureDevRepo(opts, item.name, substitution.Git, item.chain)
			if err != nil {
				return nil, err
			}
			repo = devRepo
			ref, err := gitops.Resolve(repo, substitution.RefKind, substitution.RefValue)
			if err != nil {
				return nil, err
			}
			resolved = ref
		}
		substituted = substitution.Describe()
	} else {
		repositoryIdentity := ""
		if item.selectPackage && directory != "." {
			var err error
			repositoryIdentity, err = identity.Parse(item.git)
			if err != nil {
				return nil, fmt.Errorf("invalid source for %s (via %s): %w", item.name, item.chain, err)
			}
			if repositoryIdentity == "" {
				return nil, fmt.Errorf("source_selection_invalid: selecting a repository subdirectory requires a canonical network repository identity")
			}
		}
		localRepo, shared := sharedRepositories[repositoryIdentity]
		if repositoryIdentity != "" && shared {
			repo = localRepo
		} else {
			localRepo, err := ensureRepo(opts, item)
			if err != nil {
				return nil, err
			}
			repo = localRepo
			if repositoryIdentity != "" {
				sharedRepositories[repositoryIdentity] = localRepo
			}
		}
		ref, err := gitops.Resolve(repo, item.ref.Kind, item.ref.Value)
		if err != nil {
			return nil, fmt.Errorf("cannot resolve %s %q for %s (via %s): %w", item.ref.Kind, item.ref.Value, item.name, item.chain, err)
		}
		resolved = ref
	}

	cacheSource := item.source
	if item.selectPackage && directory != "." {
		cacheSource = identity.Canonical(item.git)
	}
	snap, err := snapshotFor(opts, cacheSource, repo, resolved.Commit)
	if err != nil {
		var linkErr *gitops.UnsupportedLinkError
		if item.selectPackage && errors.As(err, &linkErr) && selectedPathIntersectsLink(directory, linkErr.Path) {
			return nil, fmt.Errorf("source_selection_invalid: directory %q escapes source or contains symlink %q", directory, linkErr.Path)
		}
		return nil, err
	}
	if gitops.HasSubmodules(snap) {
		return nil, fmt.Errorf("submodules are unsupported: %s", item.source)
	}
	packageSnapshot := snap
	var spec *skillspec.Spec
	if item.selectPackage {
		packageSnapshot, spec, err = manifest.SelectSkillPackage(snap, directory, item.name)
	} else {
		spec, err = skillspec.Load(snap)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid skill manifest for %s %s %s -> %s (via %s): %w",
			item.name, resolved.Kind, resolved.Ref, short(resolved.Commit), item.chain, err)
	}

	id := ""
	if item.git != "" {
		id, err = identity.Parse(item.git)
		if err != nil {
			return nil, fmt.Errorf("invalid source for %s (via %s): %w", item.name, item.chain, err)
		}
	}
	return &Node{
		Name:        item.name,
		Decl:        manifest.Decl{Name: item.name, Source: item.source, Ref: manifest.Ref{Kind: resolved.Kind, Value: resolved.Ref}, Git: item.git},
		Directory:   directory,
		Resolved:    resolved,
		Repo:        repo,
		Snapshot:    packageSnapshot,
		Spec:        spec,
		Identity:    id,
		Substituted: substituted,
	}, nil
}

func selectedPathIntersectsLink(directory, link string) bool {
	if directory == "." {
		return true
	}
	return link == directory || strings.HasPrefix(link, directory+"/") || strings.HasPrefix(directory, link+"/")
}

func ensureRepo(opts Options, item pending) (string, error) {
	repo := filepath.Join(opts.SkillsRoot, filepath.FromSlash(item.source))
	if _, err := os.Stat(repo); err == nil {
		if err := gitops.EnsureRepo(repo); err != nil {
			return "", fmt.Errorf("local skill path exists but is not a git repository: %s", repo)
		}
		if opts.FetchExisting {
			if err := refreshCheckout(opts, item.name, item.git, item.chain, repo); err != nil {
				return "", err
			}
		}
		return repo, nil
	}
	if item.git == "" {
		return "", fmt.Errorf("skill repository not found for %s: %s (via %s)", item.name, repo, item.chain)
	}
	if err := gateSource(opts, item.name, item.git, item.chain); err != nil {
		return "", err
	}
	destination := repo
	if opts.ScratchRoot != "" {
		destination = filepath.Join(opts.ScratchRoot, "repos", filepath.FromSlash(item.source))
	}
	if err := gitops.CloneRefusingRedirect(item.git, destination); err != nil {
		if diagnostic := redirectDiagnostic(item.name, item.chain, destination, err, true); diagnostic != nil {
			return "", diagnostic
		}
		return "", fmt.Errorf("failed to clone %s from %s: %w", item.name, item.git, err)
	}
	if opts.FetchExisting && opts.ScratchRoot == "" {
		markFetched(opts, destination, item.git)
	}
	return destination, nil
}

func ensureDevRepo(opts Options, name, gitURL, chain string) (string, error) {
	if opts.ScratchRoot != "" {
		repo := filepath.Join(opts.ScratchRoot, "dev", name)
		if err := cloneDevRepo(name, gitURL, chain, repo); err != nil {
			return "", err
		}
		return repo, nil
	}
	root := opts.DevRoot
	if root == "" {
		root = filepath.Join(opts.Home, "dev")
	}
	repo := filepath.Join(root, name)
	if _, err := os.Stat(filepath.Join(repo, ".git")); err == nil {
		if err := refreshCheckout(opts, name, gitURL, chain, repo); err != nil {
			return "", err
		}
		return repo, nil
	}
	if err := cloneDevRepo(name, gitURL, chain, repo); err != nil {
		return "", err
	}
	markFetched(opts, repo, gitURL)
	return repo, nil
}

// cloneDevRepo clones a git substitution, refusing a redirected clone.
func cloneDevRepo(name, gitURL, chain, repo string) error {
	err := gitops.CloneRefusingRedirect(gitURL, repo)
	if diagnostic := redirectDiagnostic(name, chain, repo, err, true); diagnostic != nil {
		return diagnostic
	}
	return err
}

func snapshotFor(opts Options, source, repo, commit string) (string, error) {
	if opts.ScratchRoot == "" {
		return snapshot.Get(opts.Home, source, repo, commit)
	}
	target := filepath.Join(opts.ScratchRoot, "snapshots", filepath.FromSlash(source), commit)
	if _, err := os.Stat(target); err == nil {
		return target, nil
	}
	// Extract into a sibling scratch directory and rename into place only
	// after extraction succeeds, so a refused or interrupted extraction never
	// leaves a partial tree at target that a later call would reuse.
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(filepath.Dir(target), commit+".extract-*")
	if err != nil {
		return "", err
	}
	if err := gitops.Extract(repo, commit, staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	if err := os.Rename(staging, target); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	return target, nil
}

// MarkRepoFetched records repo as already refreshed through another lane
// (for example a Git alias acquisition) in m, using the same key the legacy
// lane consults. The alias lane never fetches a marked tree again. The
// legacy lane records the endpoint it fetches and skips only a fetch of
// the identical endpoint, so a tree marked here with no endpoint is still
// fetched if a legacy requirer reaches it. A nil map accepts the mark by
// doing nothing.
func MarkRepoFetched(m map[string]string, repo string) {
	if m == nil {
		return
	}
	if _, seen := m[repoKey(repo)]; !seen {
		m[repoKey(repo)] = ""
	}
}

// fetchedFrom reports whether repo was already fetched from endpoint in this
// run.
func fetchedFrom(opts Options, repo, endpoint string) bool {
	if opts.FetchedRepos == nil {
		return false
	}
	previous, seen := opts.FetchedRepos[repoKey(repo)]
	return seen && previous == endpoint
}

// markFetched records that repo was refreshed from endpoint. An empty
// endpoint (nothing to fetch) never replaces a recorded one.
func markFetched(opts Options, repo, endpoint string) {
	if opts.FetchedRepos == nil {
		return
	}
	key := repoKey(repo)
	if _, seen := opts.FetchedRepos[key]; seen && endpoint == "" {
		return
	}
	opts.FetchedRepos[key] = endpoint
}

func repoKey(repo string) string {
	key := ""
	if resolved, err := filepath.EvalSymlinks(repo); err == nil {
		key = filepath.Clean(resolved)
	} else if absolute, err := filepath.Abs(repo); err == nil {
		key = filepath.Clean(absolute)
	} else {
		key = filepath.Clean(repo)
	}
	if runtime.GOOS == "windows" {
		key = strings.ToLower(key)
	}
	return key
}

// gateSource applies the machine allowlist before any network clone or
// fetch (Spec §8.2). A declared local path that begins or ends with
// whitespace is refused first (source_path_whitespace): the clone lane trims
// it while git reads those bytes as part of the path, so the declaration
// would name two different locations.
func gateSource(opts Options, name, gitURL, chain string) error {
	id, err := identity.Parse(gitURL)
	if err != nil {
		return fmt.Errorf("invalid source for %s: %s; %v; required via %s", name, gitURL, err, chain)
	}
	if id == "" && edgeWhitespace(gitURL) {
		return fmt.Errorf(
			"source_path_whitespace: %s declares local source %q, which begins or ends with whitespace; git reads it as part of the path while declarations are trimmed; nothing was cloned or fetched; remove the whitespace (via %s)",
			name, gitURL, chain)
	}
	if identity.Allowed(id, opts.AllowedSources) {
		return nil
	}
	label := id
	if label == "" {
		label = "unknown"
	}
	return fmt.Errorf(
		"source not allowed for %s: %s (identity %s); allowed prefixes: %s; required via %s",
		name, gitURL, label, joinComma(opts.AllowedSources), chain)
}

// validateRequirementCommands checks that command narrowing names script or
// build commands the provider actually exports (Spec §8.3).
func validateRequirementCommands(nodes map[string]*Node) error {
	var problems []string
	names := make([]string, 0, len(nodes))
	for name := range nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		node := nodes[name]
		reqNames := make([]string, 0, len(node.Spec.Requirements))
		for reqName := range node.Spec.Requirements {
			reqNames = append(reqNames, reqName)
		}
		sort.Strings(reqNames)
		for _, reqName := range reqNames {
			requirement := node.Spec.Requirements[reqName]
			provider, present := nodes[requirement.Name]
			if !present {
				continue
			}
			for _, command := range requirement.Commands {
				provided, exported := provider.Spec.Commands[command]
				if !exported || (provided.Type != "script" && provided.Type != "build") {
					problems = append(problems, fmt.Sprintf(
						"requirement %s -> %s names command %q, but %s does not export a script or build command named %q",
						node.Name, requirement.Name, command, requirement.Name, command))
				}
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", joinSemicolon(problems))
	}
	return nil
}

// topologicalOrder returns providers before consumers, deterministically
// (Spec §8.3). A cycle is an error naming its members.
func topologicalOrder(nodes map[string]*Node) ([]*Node, error) {
	dependents := map[string]map[string]bool{}
	indegree := map[string]int{}
	for name := range nodes {
		dependents[name] = map[string]bool{}
		indegree[name] = 0
	}
	for name, node := range nodes {
		for _, edge := range node.Edges {
			if edge.Consumer == ProjectEdge {
				continue
			}
			if _, known := nodes[edge.Consumer]; !known {
				continue
			}
			if !dependents[name][edge.Consumer] {
				dependents[name][edge.Consumer] = true
				indegree[edge.Consumer]++
			}
		}
	}
	var ready []string
	for name, degree := range indegree {
		if degree == 0 {
			ready = append(ready, name)
		}
	}
	sort.Strings(ready)
	var ordered []*Node
	for len(ready) > 0 {
		name := ready[0]
		ready = ready[1:]
		ordered = append(ordered, nodes[name])
		consumers := make([]string, 0, len(dependents[name]))
		for consumer := range dependents[name] {
			consumers = append(consumers, consumer)
		}
		sort.Strings(consumers)
		for _, consumer := range consumers {
			indegree[consumer]--
			if indegree[consumer] == 0 {
				ready = append(ready, consumer)
			}
		}
		sort.Strings(ready)
	}
	if len(ordered) != len(nodes) {
		var remaining []string
		placed := map[string]bool{}
		for _, node := range ordered {
			placed[node.Name] = true
		}
		for name := range nodes {
			if !placed[name] {
				remaining = append(remaining, name)
			}
		}
		sort.Strings(remaining)
		return nil, fmt.Errorf("dependency cycle between skills: %s", joinComma(remaining))
	}
	return ordered, nil
}

func short(commit string) string {
	if len(commit) > 12 {
		return commit[:12]
	}
	return commit
}

func joinComma(values []string) string {
	out := ""
	for index, value := range values {
		if index > 0 {
			out += ", "
		}
		out += value
	}
	return out
}

func joinSemicolon(values []string) string {
	out := ""
	for index, value := range values {
		if index > 0 {
			out += "; "
		}
		out += value
	}
	return out
}
