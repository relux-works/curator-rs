// Package contextstore keeps the profile store of environments §4: one
// immutable regular-file tree per closure member below the manager home,
// keyed by the member's pin and, for selected Git skills, its directory.
// Whole snapshots retain the commit key; selected snapshots add a selector
// digest, so profiles share only the same immutable closure.
//
// Git entries come directly from the object database, without worktree
// conversions. State entries use their core §8 content hash.
package contextstore

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/relux-works/curator-rs/internal/gitops"
	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/opaquescan"
	"github.com/relux-works/curator-rs/internal/pathboundary"
	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// Diagnostics for state trees (environments §1.1). A missing path operand
// and an unreadable one are different facts (environments §8.4):
// profile_source_path_missing never fires on a failed read, and
// profile_source_path_unreadable never fires on absence.
const (
	// DiagSourceInvalid covers the snapshot-tree discipline violations of
	// environments §1, platform path collisions included.
	DiagSourceInvalid  = "profile_source_invalid"
	DiagPathMissing    = "profile_source_path_missing"
	DiagPathUnreadable = "profile_source_path_unreadable"
)

// Root is the store root below the manager home.
func Root(home string) string { return filepath.Join(home, "contexts") }

// EntryDir is the entry path of a member at a pin key (bare commit or hash).
func EntryDir(home, kind, name, pinKey string) string {
	return filepath.Join(Root(home), kind, name, pinKey)
}

// Exists reports whether the entry is present. Read failures stay errors so
// callers cannot mistake an unreadable store entry for absence.
func Exists(home, kind, name, pinKey string) (bool, error) {
	state, err := stateread.Stat(EntryDir(home, kind, name, pinKey))
	if err != nil {
		return false, err
	}
	return state.Kind == stateread.KindPresent && state.Info.IsDir(), nil
}

// ContentHash is the core §8 content hash of a store entry (no exclusions:
// a store entry carries no marker). Under the v1 writer it refuses NUL
// before hashing (Spec §8 interim rule for v1 readers); v2 hashes NUL
// as ordinary data.
func ContentHash(dir string) (string, error) {
	version := hashing.WriteVersion()
	if err := opaquescan.RefuseNULV1(dir, version); err != nil {
		return "", err
	}
	return hashing.ContentSHA256WithVersion(dir, map[string]bool{}, version)
}

// EnsureGit installs the snapshot of commit from repo as the entry of
// (kind, name) and returns its path. An existing entry is reused; a new one
// is extracted beside its final path and renamed into place only after the
// extraction succeeded.
func EnsureGit(home, kind, name, repo, commit string) (string, error) {
	return EnsureGitDirectory(home, kind, name, repo, commit, "")
}

// GitEntryDir gives a selected snapshot its own commit-and-directory cache
// namespace. Root snapshots retain their existing paths. The selector is hashed
// as bytes, so different selections cannot reuse a partial sibling snapshot.
func GitEntryDir(home, kind, name, commit, directory string) string {
	if directory == "" {
		return EntryDir(home, kind, name, commit)
	}
	return EntryDir(home, kind, name, fmt.Sprintf("%s.dir-%x", commit, sha256.Sum256([]byte(directory))))
}

// EnsureGitDirectory publishes only the selected immutable closure. It never
// modifies an existing whole snapshot or an entry for a different directory.
func EnsureGitDirectory(home, kind, name, repo, commit, directory string) (string, error) {
	if directory != "" && !identifiers.PortablePath(directory) {
		return "", fmt.Errorf("invalid selected directory")
	}

	if !identifiers.Valid(name) {
		return "", fmt.Errorf("store entry name %q is not a portable identifier", name)
	}
	target := GitEntryDir(home, kind, name, commit, directory)
	parent := filepath.Dir(target)
	if err := privatedir.MakeAll(parent); err != nil {
		return "", err
	}
	if err := pathboundary.ValidateRouteWithOwner(Root(home), parent, pathboundary.DefaultOwnerLookup()); err != nil {
		return "", err
	}
	state, err := stateread.Lstat(target)
	if err != nil {
		return "", err
	}
	if state.Kind == stateread.KindPresent {
		if state.Info == nil || !state.Info.IsDir() {
			return "", fmt.Errorf("store entry %s is not a directory", target)
		}
		if err := pathboundary.ValidateWithin(Root(home), target); err != nil {
			return "", err
		}
		return target, nil
	}
	staging, err := os.MkdirTemp(parent, "."+commit+".extract-*")
	if err != nil {
		return "", err
	}
	if err := gitops.ExtractDirectory(repo, commit, directory, staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	if err := privatedir.ProtectTree(staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", err
	}
	return publish(staging, target)
}

// EnsureState copies the regular-file tree at source into the store as a
// state entry of name, keyed by the tree's content hash, and returns the
// entry path and the bare 64-hex state hash. A root-level .git entry is
// excluded; a link, special file, nested .git entry, or platform path
// collision is profile_source_invalid. A source that names no existing
// entry is profile_source_path_missing; one that cannot be read is
// profile_source_path_unreadable (environments §1.1, §8.4).
func EnsureState(home, kind, name, source string) (string, string, error) {
	if !identifiers.Valid(name) {
		return "", "", fmt.Errorf("store entry name %q is not a portable identifier", name)
	}
	info, err := os.Stat(source)
	if err != nil {
		if os.IsNotExist(err) {
			return "", "", fmt.Errorf("%s: path %q names no existing filesystem entry", DiagPathMissing, source)
		}
		return "", "", fmt.Errorf("%s: path %q cannot be read: %v", DiagPathUnreadable, source, err)
	}
	if !info.IsDir() {
		return "", "", fmt.Errorf("%s: path %q names a non-directory", DiagSourceInvalid, source)
	}
	parent := filepath.Join(Root(home), kind, name)
	if err := privatedir.MakeAll(parent); err != nil {
		return "", "", err
	}
	if err := pathboundary.ValidateRouteWithOwner(Root(home), parent, pathboundary.DefaultOwnerLookup()); err != nil {
		return "", "", err
	}
	staging, err := os.MkdirTemp(parent, ".state-*")
	if err != nil {
		return "", "", err
	}
	if err := copyStateTree(source, staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", "", err
	}
	if err := privatedir.ProtectTree(staging); err != nil {
		_ = os.RemoveAll(staging)
		return "", "", err
	}
	hash, err := ContentHash(staging)
	if err != nil {
		_ = os.RemoveAll(staging)
		return "", "", err
	}
	key := hashing.Normalize(hash)
	target := filepath.Join(parent, key)
	state, err := stateread.Lstat(target)
	if err != nil {
		_ = os.RemoveAll(staging)
		return "", "", err
	}
	if state.Kind == stateread.KindPresent {
		if state.Info == nil || !state.Info.IsDir() {
			_ = os.RemoveAll(staging)
			return "", "", fmt.Errorf("store entry %s is not a directory", target)
		}
		if err := pathboundary.ValidateWithin(Root(home), target); err != nil {
			_ = os.RemoveAll(staging)
			return "", "", err
		}
		_ = os.RemoveAll(staging)
		return target, key, nil
	}
	dir, err := publish(staging, target)
	if err != nil {
		return "", "", err
	}
	return dir, key, nil
}

func publish(staging, target string) (string, error) {
	if err := os.Rename(staging, target); err != nil {
		if info, statErr := os.Stat(target); statErr == nil && info.IsDir() {
			_ = os.RemoveAll(staging)
			return target, nil
		}
		_ = os.RemoveAll(staging)
		return "", err
	}
	return target, nil
}

func copyStateTree(source, destination string) error {
	// seen folds every copied protocol path onto the platform path it
	// would occupy: two entries folding together fail the snapshot with
	// profile_source_invalid (environments §1), the snapshot analogue of
	// the section 5 materialization collision rule.
	seen := map[string]string{}
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("%s: cannot read %s: %v", DiagPathUnreadable, path, err)
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return fmt.Errorf("%s: cannot read %s: %v", DiagPathUnreadable, path, err)
		}
		if rel == "." {
			return nil
		}
		if entry.Name() == ".git" {
			if filepath.Dir(rel) == "." {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			return fmt.Errorf("%s: %s carries a .git entry below its root", DiagSourceInvalid, rel)
		}
		if prior, folded := seen[strings.ToLower(rel)]; folded {
			return fmt.Errorf("%s: %s and %s map to one platform path", DiagSourceInvalid, prior, rel)
		}
		seen[strings.ToLower(rel)] = rel
		target := filepath.Join(destination, rel)
		switch {
		case entry.IsDir():
			return os.MkdirAll(target, 0o755)
		case entry.Type().IsRegular():
			info, err := entry.Info()
			if err != nil {
				return fmt.Errorf("%s: cannot read %s: %v", DiagPathUnreadable, rel, err)
			}
			if info.Sys() != nil && hardLinked(info) {
				return fmt.Errorf("%s: %s is a hard link", DiagSourceInvalid, rel)
			}
			payload, err := os.ReadFile(path) // #nosec G304 -- walked below the source root
			if err != nil {
				return fmt.Errorf("%s: cannot read %s: %v", DiagPathUnreadable, rel, err)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.WriteFile(target, payload, 0o644)
		default:
			return fmt.Errorf("%s: %s is not a directory or a regular file", DiagSourceInvalid, rel)
		}
	})
}
