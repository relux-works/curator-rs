package runtimestore

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/buildcache"
	"github.com/relux-works/curator-rs/internal/buildmeta"
	"github.com/relux-works/curator-rs/internal/identifiers"
)

// TargetKind distinguishes copied script runtimes from immutable compiled
// cache artifacts. Callers must not overload a snapshot source path as an
// executable target.
type TargetKind string

// Executable target kinds. Each names how a launcher reaches its program.
const (
	ScriptRuntime TargetKind = "script-runtime"
	BuildArtifact TargetKind = "build-artifact"
	// CanonicalLauncher is an already-managed canonical shim that a safe
	// forwarding shim re-executes. It is never a snapshot or artifact path.
	CanonicalLauncher TargetKind = "canonical-launcher"
)

// RuntimeTarget is the closed set of executable sources accepted by shim
// staging. Implementations are constructed only by this package.
type RuntimeTarget interface {
	Kind() TargetKind
	ExecutablePath() string
	runtimeTarget()
}

// ScriptTarget selects one command in a validated commit-keyed runtime tree.
type ScriptTarget struct {
	runtimeDir string
	executable string
}

// Kind reports that this target is a commit-keyed script runtime.
func (target ScriptTarget) Kind() TargetKind { return ScriptRuntime }

// ExecutablePath is the script a launcher runs.
func (target ScriptTarget) ExecutablePath() string { return target.executable }

// RuntimeDir is the commit-keyed tree the script lives in.
func (target ScriptTarget) RuntimeDir() string { return target.runtimeDir }
func (target ScriptTarget) runtimeTarget()     {}

// CompiledTarget selects one immutable artifact returned by protected cache
// inspection. It never copies the artifact or its build root into runtime/.
type CompiledTarget struct {
	artifactPath string
	cacheKey     buildmeta.CacheKey
	receiptHash  buildmeta.ReceiptHash
}

// Kind reports that this target is an immutable protected build artifact.
func (target CompiledTarget) Kind() TargetKind { return BuildArtifact }

// ExecutablePath is the protected artifact a launcher runs.
func (target CompiledTarget) ExecutablePath() string { return target.artifactPath }

// CacheKey identifies the protected cache entry this target came from.
func (target CompiledTarget) CacheKey() buildmeta.CacheKey { return target.cacheKey }

// ReceiptHash is the hash of the receipt that proved the artifact.
func (target CompiledTarget) ReceiptHash() buildmeta.ReceiptHash { return target.receiptHash }
func (target CompiledTarget) runtimeTarget()                     {}

// CompiledTargetFromCache converts only an exact protected-cache hit into a
// shim target. Marker selection belongs to the caller through the expectation
// used for Store.Inspect; this constructor preserves that validated identity.
func CompiledTargetFromCache(hit buildcache.Result, platform string) (CompiledTarget, error) {
	if hit.Status != buildcache.Hit {
		return CompiledTarget{}, fmt.Errorf("compiled runtime target requires a protected cache hit")
	}
	if err := hit.Receipt.Validate(); err != nil {
		return CompiledTarget{}, fmt.Errorf("compiled runtime receipt: %w", err)
	}
	if hit.ReceiptHash == "" || hit.ArtifactPath == "" {
		return CompiledTarget{}, fmt.Errorf("compiled runtime target is missing cache identity")
	}
	if platform != "unix" && platform != "windows" {
		return CompiledTarget{}, fmt.Errorf("unsupported shim platform %q", platform)
	}
	if hit.Receipt.Input.Target.GOOS != runtime.GOOS || hit.Receipt.Input.Target.GOARCH != runtime.GOARCH {
		return CompiledTarget{}, fmt.Errorf("compiled artifact target is not native to this manager")
	}
	if (hit.Receipt.Input.Target.GOOS == "windows") != (platform == "windows") {
		return CompiledTarget{}, fmt.Errorf("compiled artifact target OS does not match shim platform")
	}
	if _, err := cleanAbsolute(hit.ArtifactPath); err != nil {
		return CompiledTarget{}, fmt.Errorf("compiled artifact path: %w", err)
	}
	info, err := os.Lstat(hit.ArtifactPath)
	if err != nil || !info.Mode().IsRegular() {
		return CompiledTarget{}, fmt.Errorf("compiled artifact is not a regular file")
	}
	if platform == "windows" && !strings.EqualFold(filepath.Ext(hit.ArtifactPath), ".exe") {
		return CompiledTarget{}, fmt.Errorf("compiled artifact for Windows must have an .exe suffix")
	}
	if platform == "unix" && info.Mode().Perm()&0o111 == 0 {
		return CompiledTarget{}, fmt.Errorf("compiled artifact is not executable")
	}
	cacheKey := hit.CacheKey
	if cacheKey == "" {
		cacheKey = hit.Receipt.CacheKey
	}
	return CompiledTarget{
		artifactPath: hit.ArtifactPath,
		cacheKey:     cacheKey,
		receiptHash:  hit.ReceiptHash,
	}, nil
}

// ExternalCompiledTarget constructs the same immutable runtime target from a
// transaction-staged receipt-v2 artifact. The launcher names only the final
// manager-derived protected-cache path; validation reads the staged bytes and
// never executes them.
func ExternalCompiledTarget(stagedArtifact, finalArtifact string, cacheKey buildmeta.CacheKey, receiptHash buildmeta.ReceiptHash, artifactSHA256, platform string) (CompiledTarget, error) {
	if _, err := cleanAbsolute(stagedArtifact); err != nil {
		return CompiledTarget{}, fmt.Errorf("staged external artifact: %w", err)
	}
	if _, err := cleanAbsolute(finalArtifact); err != nil {
		return CompiledTarget{}, fmt.Errorf("final external artifact: %w", err)
	}
	if !strings.HasPrefix(string(cacheKey), "sha256:") || !strings.HasPrefix(string(receiptHash), "sha256:") || !strings.HasPrefix(artifactSHA256, "sha256:") {
		return CompiledTarget{}, fmt.Errorf("external artifact identity is malformed")
	}
	info, err := os.Lstat(stagedArtifact)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return CompiledTarget{}, fmt.Errorf("external artifact is not a regular file")
	}
	if platform == "unix" && info.Mode().Perm()&0o111 == 0 {
		return CompiledTarget{}, fmt.Errorf("external artifact is not executable")
	}
	payload, err := os.ReadFile(stagedArtifact) // #nosec G304 -- absolute transaction-staged path was shape-validated above.
	if err != nil {
		return CompiledTarget{}, err
	}
	digest := sha256.Sum256(payload)
	if "sha256:"+hex.EncodeToString(digest[:]) != artifactSHA256 {
		return CompiledTarget{}, fmt.Errorf("external artifact hash mismatch")
	}
	return CompiledTarget{artifactPath: finalArtifact, cacheKey: cacheKey, receiptHash: receiptHash}, nil
}

// LauncherTarget selects a canonical managed shim as the executable a
// forwarding shim runs. It exists so the user-bin mirror never has to name an
// arbitrary path: the only thing it may forward to is a launcher this package
// already derived for the canonical bin directory.
type LauncherTarget struct {
	canonical string
}

// Kind reports that the executable is an already-managed canonical launcher.
func (target LauncherTarget) Kind() TargetKind { return CanonicalLauncher }

// ExecutablePath is the canonical managed shim a forwarding shim re-executes.
func (target LauncherTarget) ExecutablePath() string { return target.canonical }
func (target LauncherTarget) runtimeTarget()         {}

// ForwardingTarget converts a canonical managed shim into the executable a
// safe-forwarding shim re-executes.
func ForwardingTarget(canonical ManagedShim) (LauncherTarget, error) {
	if canonical.role != ProjectShim && canonical.role != GlobalCanonicalShim {
		return LauncherTarget{}, fmt.Errorf("forwarding requires a canonical managed shim")
	}
	if err := validateManagedShim(canonical); err != nil {
		return LauncherTarget{}, err
	}
	return LauncherTarget{canonical: canonical.path}, nil
}

// ShimRole classifies the only live launcher paths managed by this planner.
type ShimRole string

// Launcher roles. Each names the directory class a shim is published into.
const (
	ProjectShim         ShimRole = "project"
	GlobalCanonicalShim ShimRole = "global-canonical"
	SafeForwardingShim  ShimRole = "safe-forwarding"
)

// ManagedShim is a typed manager-owned launcher destination. Its path is
// derived from a validated bin directory and command name, never supplied as
// an arbitrary removal path.
type ManagedShim struct {
	role     ShimRole
	binDir   string
	command  string
	platform string
	path     string
}

// NewManagedShim derives one manager-owned launcher destination from a
// validated bin directory, command name, and platform.
func NewManagedShim(role ShimRole, binDir, command, platform string) (ManagedShim, error) {
	if role != ProjectShim && role != GlobalCanonicalShim && role != SafeForwardingShim {
		return ManagedShim{}, fmt.Errorf("unsupported managed shim role %q", role)
	}
	if !identifiers.Valid(command) {
		return ManagedShim{}, fmt.Errorf("managed shim command is not a portable identifier")
	}
	if platform != "unix" && platform != "windows" {
		return ManagedShim{}, fmt.Errorf("unsupported shim platform %q", platform)
	}
	abs, err := cleanAbsolute(binDir)
	if err != nil {
		return ManagedShim{}, fmt.Errorf("managed shim bin: %w", err)
	}
	name := command
	if platform == "windows" {
		name += ".cmd"
	}
	return ManagedShim{role: role, binDir: abs, command: command, platform: platform, path: filepath.Join(abs, name)}, nil
}

// Role reports the directory class this launcher belongs to.
func (shim ManagedShim) Role() ShimRole { return shim.role }

// BinDir is the validated directory that holds the launcher.
func (shim ManagedShim) BinDir() string { return shim.binDir }

// Command is the portable command identifier the launcher publishes.
func (shim ManagedShim) Command() string { return shim.command }

// Platform is the platform the launcher was derived for.
func (shim ManagedShim) Platform() string { return shim.platform }

// Path is the launcher's own absolute path, including any platform suffix.
func (shim ManagedShim) Path() string { return shim.path }

// ManagedShimsIn enumerates the launchers a manager-owned canonical bin
// directory currently holds, so a transition can derive its removals without
// the caller inventing removal paths. Entries whose name is not a portable
// command identifier are ignored rather than claimed. The caller must prove
// live ownership; a nil verifier never claims an entry.
func ManagedShimsIn(binDir string, role ShimRole, platform string, owns func(ManagedShim) bool) ([]ManagedShim, error) {
	entries, err := os.ReadDir(binDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var shims []ManagedShim
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if platform == "windows" {
			if !strings.EqualFold(filepath.Ext(name), ".cmd") {
				continue
			}
			name = name[:len(name)-len(".cmd")]
		}
		if !identifiers.Valid(name) {
			continue
		}
		shim, err := NewManagedShim(role, binDir, name, platform)
		if err != nil {
			continue
		}
		if owns != nil && owns(shim) {
			shims = append(shims, shim)
		}
	}
	sort.Slice(shims, func(i, j int) bool { return shimSortKey(shims[i]) < shimSortKey(shims[j]) })
	return shims, nil
}

// ShimSpec describes one desired launcher and its direct executable target.
type ShimSpec struct {
	Destination ManagedShim
	Target      RuntimeTarget
	PathEntries []string
}

// ManagedTargetKind identifies staged replacement classes for the transaction
// layer which owns live swaps.
type ManagedTargetKind string

// Staged replacement classes this package produces.
const (
	RuntimeTreeTarget ManagedTargetKind = "runtime-tree"
	ShimTarget        ManagedTargetKind = "shim"
)

// DesiredTarget maps operation-private staged bytes to an eventual live path.
// This package writes StagedPath only.
type DesiredTarget struct {
	Kind        ManagedTargetKind
	Role        ShimRole
	Command     string
	RuntimeKind TargetKind
	LivePath    string
	StagedPath  string
}

// RemovalTarget is an explicitly manager-owned live path absent from the next
// desired set. Planning does not remove it.
type RemovalTarget struct {
	Kind     ManagedTargetKind
	Role     ShimRole
	Command  string
	LivePath string
}

// TransitionPlan contains deterministic desired replacements and removals.
type TransitionPlan struct {
	Desired  []DesiredTarget
	Removals []RemovalTarget
}

// StageShimTransition materializes only operation-private launcher files.
// Live project, canonical-global, and safe-forwarding paths are returned as
// transaction targets and are never created, replaced, or removed here.
func StageShimTransition(stageRoot string, desired []ShimSpec, currentlyManaged []ManagedShim) (TransitionPlan, error) {
	stageRoot, err := cleanAbsolute(stageRoot)
	if err != nil {
		return TransitionPlan{}, fmt.Errorf("shim staging root: %w", err)
	}
	desired = append([]ShimSpec(nil), desired...)
	currentlyManaged = append([]ManagedShim(nil), currentlyManaged...)
	sort.Slice(desired, func(i, j int) bool {
		return shimSortKey(desired[i].Destination) < shimSortKey(desired[j].Destination)
	})
	plan := TransitionPlan{}
	desiredPaths := make(map[string]bool, len(desired))
	for _, spec := range desired {
		shim := spec.Destination
		if err := validateManagedShim(shim); err != nil {
			return TransitionPlan{}, err
		}
		if pathsOverlap(stageRoot, shim.binDir) {
			return TransitionPlan{}, fmt.Errorf("shim staging root overlaps live managed bin %s", shim.binDir)
		}
		if spec.Target == nil {
			return TransitionPlan{}, fmt.Errorf("managed shim %s has no runtime target", shim.path)
		}
		if err := validatePathEntries(spec.PathEntries, shim.platform); err != nil {
			return TransitionPlan{}, fmt.Errorf("managed shim %s: %w", shim.path, err)
		}
		key := platformPathKey(shim.path, shim.platform)
		if desiredPaths[key] {
			return TransitionPlan{}, fmt.Errorf("duplicate desired managed shim %s", shim.path)
		}
		desiredPaths[key] = true
		staged := stagedShimPath(stageRoot, shim)
		if err := writeStagedShim(staged, spec.Target.ExecutablePath(), shim.platform, spec.PathEntries); err != nil {
			return TransitionPlan{}, fmt.Errorf("stage managed shim %s: %w", shim.path, err)
		}
		plan.Desired = append(plan.Desired, DesiredTarget{
			Kind: ShimTarget, Role: shim.role, Command: shim.command,
			RuntimeKind: spec.Target.Kind(), LivePath: shim.path, StagedPath: staged,
		})
	}

	sort.Slice(currentlyManaged, func(i, j int) bool { return shimSortKey(currentlyManaged[i]) < shimSortKey(currentlyManaged[j]) })
	seenCurrent := map[string]bool{}
	for _, shim := range currentlyManaged {
		if err := validateManagedShim(shim); err != nil {
			return TransitionPlan{}, err
		}
		key := platformPathKey(shim.path, shim.platform)
		if seenCurrent[key] {
			continue
		}
		seenCurrent[key] = true
		if !desiredPaths[key] {
			plan.Removals = append(plan.Removals, RemovalTarget{
				Kind: ShimTarget, Role: shim.role, Command: shim.command, LivePath: shim.path,
			})
		}
	}
	return plan, nil
}

func validatePathEntries(entries []string, platform string) error {
	for _, entry := range entries {
		if _, err := cleanAbsolute(entry); err != nil {
			return fmt.Errorf("PATH entry: %w", err)
		}
		if platform == "unix" && strings.Contains(entry, ":") {
			return fmt.Errorf("PATH entry for Unix contains a separator")
		}
		if platform == "windows" && strings.Contains(entry, ";") {
			return fmt.Errorf("PATH entry for Windows contains a separator")
		}
	}
	return nil
}

func validateManagedShim(shim ManagedShim) error {
	want, err := NewManagedShim(shim.role, shim.binDir, shim.command, shim.platform)
	if err != nil {
		return err
	}
	if want.path != shim.path {
		return fmt.Errorf("managed shim path is not manager-derived")
	}
	return nil
}

func writeStagedShim(path, executable, platform string, pathEntries []string) error {
	if executable == "" || !filepath.IsAbs(executable) {
		return fmt.Errorf("runtime executable must be an absolute path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	content := UnixShimContent(executable, pathEntries)
	if platform == "windows" {
		content = WindowsShimContent(executable, pathEntries)
	}
	return os.WriteFile(path, []byte(content), 0o700)
}

func stagedShimPath(stageRoot string, shim ManagedShim) string {
	digest := sha256.Sum256([]byte(shim.path))
	return filepath.Join(stageRoot, "shims", string(shim.role), hex.EncodeToString(digest[:]), filepath.Base(shim.path))
}

func shimSortKey(shim ManagedShim) string {
	return string(shim.role) + "\x00" + shim.command + "\x00" + platformPathKey(shim.path, shim.platform)
}

func platformPathKey(path, platform string) string {
	if platform == "windows" {
		return strings.ToLower(path)
	}
	return path
}

func cleanAbsolute(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", fmt.Errorf("path must be clean and absolute")
	}
	return path, nil
}

func pathsOverlap(one, two string) bool {
	return pathWithin(one, two) || pathWithin(two, one)
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
