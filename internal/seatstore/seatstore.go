// Package seatstore resolves and persists declarative Haligward seat state
// (launch.json and runtime.json) under the active Sanctuary home directory
// while preserving backward compatibility with existing ~/.archon/sanctuary
// and ~/.curator/session-host live sessions.
package seatstore

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/launchspec"
)

// ResolveSanctuaryHome locates the active Sanctuary root directory without
// moving or breaking existing ~/.archon/sanctuary or ~/.curator/session-host
// directories.
func ResolveSanctuaryHome(haligwardHome string) string {
	for _, key := range []string{"HALIGWARD_SANCTUARY_HOME", "ARCHON_SANCTUARY_HOME", "CURATOR_SESSION_HOST_HOME"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	userHome, _ := os.UserHomeDir()
	cleanHome := filepath.Clean(strings.TrimSpace(haligwardHome))
	isUserRoot := false
	if userHome != "" && cleanHome != "" {
		for _, sub := range []string{".haligward", ".archon", ".curator"} {
			if cleanHome == filepath.Clean(filepath.Join(userHome, sub)) {
				isUserRoot = true
				break
			}
		}
	}
	// For isolated/sandboxed homes (e.g. tests or custom HALIGWARD_HOME), keep
	// seat state strictly under <haligwardHome>/sanctuary.
	if cleanHome != "" && cleanHome != "." && !isUserRoot {
		return filepath.Join(cleanHome, "sanctuary")
	}
	if userHome != "" {
		candidates := []string{
			filepath.Join(userHome, ".curator", "host"),
			filepath.Join(userHome, ".archon", "sanctuary"),
			filepath.Join(userHome, ".curator", "session-host"),
		}
		for _, dir := range candidates {
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				return dir
			}
		}
		return candidates[0]
	}
	if cleanHome != "" && cleanHome != "." {
		return filepath.Join(cleanHome, "sanctuary")
	}
	return filepath.Join(os.TempDir(), "curator-host")
}

// SeatDir returns the unified directory for seat (<sanctuaryHome>/sessions/<seat>).
func SeatDir(haligwardHome, seat string) (string, error) {
	if err := launchspec.ValidateSeatName(seat); err != nil {
		return "", err
	}
	return filepath.Join(ResolveSanctuaryHome(haligwardHome), "sessions", strings.TrimSpace(seat)), nil
}

// SpecPath returns <seatDir>/launch.json.
func SpecPath(haligwardHome, seat string) (string, error) {
	dir, err := SeatDir(haligwardHome, seat)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, launchspec.SpecFilename), nil
}

// RuntimePath returns <seatDir>/runtime.json.
func RuntimePath(haligwardHome, seat string) (string, error) {
	dir, err := SeatDir(haligwardHome, seat)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, launchspec.RuntimeFilename), nil
}

// LoadSpec reads seats/<seat>/launch.json if present.
func LoadSpec(haligwardHome, seat string) (launchspec.LaunchSpec, error) {
	p, err := SpecPath(haligwardHome, seat)
	if err != nil {
		return launchspec.LaunchSpec{}, err
	}
	return launchspec.LoadSpec(p)
}

// SaveSpec writes seats/<seat>/launch.json atomically with 0600 permissions.
func SaveSpec(haligwardHome string, spec launchspec.LaunchSpec) error {
	p, err := SpecPath(haligwardHome, spec.Seat)
	if err != nil {
		return err
	}
	return launchspec.SaveSpec(p, spec)
}

// LoadRuntime reads seats/<seat>/runtime.json, returning nil, nil if absent.
func LoadRuntime(haligwardHome, seat string) (*launchspec.RuntimeSnapshot, error) {
	p, err := RuntimePath(haligwardHome, seat)
	if err != nil {
		return nil, err
	}
	rt, err := launchspec.LoadRuntime(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return &rt, nil
}

// SaveRuntime writes seats/<seat>/runtime.json atomically with 0600 permissions.
func SaveRuntime(haligwardHome string, rt launchspec.RuntimeSnapshot) error {
	p, err := RuntimePath(haligwardHome, rt.Seat)
	if err != nil {
		return err
	}
	return launchspec.SaveRuntime(p, rt)
}

// ListSpecs enumerates all declarative seats with a valid launch.json under
// the active Sanctuary home directory.
func ListSpecs(haligwardHome string) ([]launchspec.LaunchSpec, error) {
	root := filepath.Join(ResolveSanctuaryHome(haligwardHome), "sessions")
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []launchspec.LaunchSpec
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		specPath := filepath.Join(root, entry.Name(), launchspec.SpecFilename)
		spec, err := launchspec.LoadSpec(specPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seat < out[j].Seat })
	return out, nil
}
