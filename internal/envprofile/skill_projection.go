package envprofile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/relux-works/curator-rs/internal/contextstore"
	"github.com/relux-works/curator-rs/internal/envmarker"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/opaquescan"
	"github.com/relux-works/curator-rs/internal/pathboundary"
	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/skillspec"
	"github.com/relux-works/curator-rs/internal/stateread"
	"github.com/relux-works/curator-rs/internal/transaction"
	"github.com/relux-works/curator-rs/internal/whitelist"
)

// The publication revision is independent of the audit ruleset: it versions
// the installed tree and surface identity without changing admission inputs.
const skillProjectionVersion = "core-3.1-v1"

// ErrSkillProjectionIdentity identifies a projection that differs from its pin.
var ErrSkillProjectionIdentity = errors.New("skill context projection differs from its identity")

func skillSurfaceIdentity(skill skillOf) []byte {
	return []byte(skillProjectionVersion + ":" + skill.hash)
}

type skillProjectionWithFiles struct {
	skill     skillOf
	files     []string
	selection *whitelist.FileSelection
}

// projectSkill plans without writing. Both the digest and the eventual copy
// use the same core context walker, including canonical filesystem aliases.
func projectSkill(home, source string, version hashing.Version) (skillOf, error) {
	projection, err := projectSkillWithFiles(home, source, version, nil)
	return projection.skill, err
}

func projectSkillWithFiles(home, source string, version hashing.Version, selection *whitelist.FileSelection) (skillProjectionWithFiles, error) {
	if err := opaquescan.RefuseNULV1(source, version); err != nil {
		return skillProjectionWithFiles{}, err
	}
	spec, err := skillspec.Load(source)
	if err != nil {
		return skillProjectionWithFiles{}, err
	}
	if spec.Files != nil {
		selection = whitelist.MergeFileSelections(&whitelist.FileSelection{Include: spec.Files.Include, Exclude: spec.Files.Exclude}, selection)
	}
	skill := skillOf{source: source, includeScripts: len(spec.Commands) == 0,
		excludeRoots: profileSkillExcludedRoots(spec, selection), version: version}
	files := map[string][]byte{}
	var selected []string
	if selection == nil {
		err = whitelist.WalkContext(source, skill.includeScripts, skill.excludeRoots, func(path, posix string) error {
			body, err := os.ReadFile(path) // #nosec G304 -- canonical file selected by the shared snapshot context walker
			if err != nil {
				return err
			}
			files[posix] = body
			return nil
		})
	} else {
		selected, err = whitelist.ContextFiles(source, skill.includeScripts, skill.excludeRoots, selection)
		if err == nil {
			for _, posix := range selected {
				body, readErr := os.ReadFile(filepath.Join(source, filepath.FromSlash(posix))) // #nosec G304 -- selected by the validated profile skill file set
				if readErr != nil {
					err = readErr
					break
				}
				files[posix] = body
			}
		}
	}
	if err != nil {
		return skillProjectionWithFiles{}, err
	}
	skill.files = append([]string(nil), selected...)
	if selection != nil {
		skill.selection = &whitelist.FileSelection{
			Include: append([]string(nil), selection.Include...),
			Exclude: append([]string(nil), selection.Exclude...),
		}
	}
	skill.hash, err = hashing.ContentSHA256Files(files, version)
	if err != nil {
		return skillProjectionWithFiles{}, err
	}
	skill.root = filepath.Join(contextstore.Root(home), "skill-context", skillProjectionVersion, fmt.Sprintf("v%d", version), hashing.Normalize(skill.hash))
	return skillProjectionWithFiles{skill: skill, files: selected, selection: selection}, nil
}

func profileSkillExcludedRoots(spec *skillspec.Spec, selection *whitelist.FileSelection) []string {
	var modules []string
	if selection != nil {
		for _, command := range spec.Commands {
			if command.Driver == "go-v1" {
				modules = append(modules, command.Modules...)
			}
		}
	}
	return whitelist.ContextExcludedRoots(spec.RuntimeRoots, spec.BuildRoots, modules)
}

// publishSkillProjection runs only during materialization under its mutation
// lock. A complete private staging tree is renamed into the shared store;
// raw package snapshots and command/runtime stores remain untouched.
func publishSkillProjection(op *operation, home string, skill skillOf) (resultErr error) {
	return publishSkillProjectionSelected(op, home, skill, skill.files, skill.selection)
}

func publishSkillProjectionWithFiles(op *operation, home string, projection skillProjectionWithFiles) error {
	return publishSkillProjectionSelected(op, home, projection.skill, projection.files, projection.selection)
}

func publishSkillProjectionSelected(op *operation, home string, skill skillOf, files []string, selection *whitelist.FileSelection) (resultErr error) {
	parent := filepath.Dir(skill.root)
	if err := privatedir.MakeAll(parent); err != nil {
		return err
	}
	if err := pathboundary.ValidateRouteWithOwner(contextstore.Root(home), parent, pathboundary.DefaultOwnerLookup()); err != nil {
		return err
	}
	state, err := stateread.Lstat(skill.root)
	if err != nil {
		return err
	}
	if state.Kind == stateread.KindPresent {
		if err := verifySkillProjection(home, skill); !errors.Is(err, ErrSkillProjectionIdentity) {
			return err
		}
	}
	// Capture the old complete tree before staging. The transaction rechecks
	// this preimage before replacing it; foreign routes and links were refused
	// by verification above, and a failed rebuild never touches this tree.
	preimage, err := transaction.DigestPath(skill.root)
	if err != nil {
		return err
	}
	staging, err := os.MkdirTemp(parent, ".projection-*")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(staging)) }()
	if files == nil {
		if _, err := whitelist.CopyContext(skill.source, staging, skill.includeScripts, skill.excludeRoots); err != nil {
			return err
		}
	} else if err := whitelist.CopyContextFiles(skill.source, staging, files, skill.excludeRoots, selection); err != nil {
		return err
	}
	digest, err := skillProjectionHash(staging, skill.version)
	if err != nil {
		return err
	}
	if digest != skill.hash {
		return fmt.Errorf("%w: skill context changed while projecting", ErrSkillProjectionIdentity)
	}
	if err := privatedir.ProtectTree(staging); err != nil {
		return err
	}
	kind := transaction.KindBytes
	if preimage != transaction.DigestAbsent {
		kind = skillProjectionReplacementKind
	}
	plan := transaction.Plan{TransactionID: newTransactionID(), ProjectIdentity: "profile-skill-projection", Targets: []transaction.Target{{
		Class: "skill-projection", Identifier: skill.hash, Kind: kind, LivePath: skill.root,
		StagedSource: staging, PreimageDigest: preimage,
	}}}
	if _, err := op.engine.Prepare(op.lock, plan); err != nil {
		return err
	}
	return op.engine.Commit(op.lock, plan.TransactionID)
}

func verifySkillProjection(home string, skill skillOf) error {
	if err := pathboundary.ValidateWithin(contextstore.Root(home), skill.root); err != nil {
		return err
	}
	info, err := os.Lstat(skill.root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("skill context projection is not a directory")
	}
	digest, err := skillProjectionHash(skill.root, skill.version)
	if err != nil {
		return err
	}
	if digest != skill.hash {
		return ErrSkillProjectionIdentity
	}
	return nil
}

// Only an explicitly recorded skill fallback is eligible for replacement.
// Unrecorded directories still pass through the ordinary conflict inventory.
func recordedSkillFallback(prior *envmarker.Marker, path string) bool {
	if prior == nil {
		return false
	}
	surface := prior.Surfaces[envmarker.SurfaceSkills]
	if surface.Copies == nil {
		return false
	}
	for _, copy := range *surface.Copies {
		if copy.Path == path && copy.Reason == envmarker.ReasonSymlinkFallback {
			return true
		}
	}
	return false
}

// Replace the complete copied tree through the existing recoverable entry
// transaction. Overlay-copying would retain excluded files from the old tree;
// renaming a symlink over a non-empty directory is unavailable on some hosts.
func publishSkillFallback(op *operation, root, rel, source string) (resultErr error) {
	live, err := managedPath(root, rel, true)
	if err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(live), ".curator-skill-copy-*")
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(stage)) }()
	stageRel, err := managedRelative(root, stage)
	if err != nil {
		return err
	}
	nextRel := managedJoin(stageRel, "next")
	if err := copyTree(source, root, nextRel); err != nil {
		return err
	}
	digest, err := transaction.DigestTarget(transaction.KindEntry, live)
	if err != nil {
		return err
	}
	plan := transaction.Plan{TransactionID: newTransactionID(), ProjectIdentity: "profile-skill-projection", Targets: []transaction.Target{{
		Class: "skill-context", Identifier: rel, Kind: transaction.KindEntry, LivePath: live,
		StagedSource: filepath.Join(stage, "next"), PreimageDigest: digest,
	}}}
	if _, err := op.engine.Prepare(op.lock, plan); err != nil {
		return err
	}
	return op.engine.Commit(op.lock, plan.TransactionID)
}

// Every projection-tree identity retains the legacy no-v1-hash-over-NUL
// invariant, including changed staging input and a damaged projected store.
func skillProjectionHash(root string, version hashing.Version) (string, error) {
	if err := opaquescan.RefuseNULV1(root, version); err != nil {
		return "", err
	}
	return hashing.ContentSHA256WithVersion(root, map[string]bool{}, version)
}
