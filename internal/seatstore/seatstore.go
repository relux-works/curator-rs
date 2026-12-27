// Package seatstore resolves and persists declarative Curator seat state
// (launch.json and runtime.json) under the active session-host root directory
// while preserving read compatibility with legacy ~/.haligward/sanctuary and
// ~/.archon/sanctuary directories.
package seatstore

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/relux-works/curator-rs/internal/launchspec"
)

func validEnvSanctuaryHome(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || !filepath.IsAbs(v) {
		return "", false
	}
	if strings.ContainsAny(v, "\x00\r\n") {
		return "", false
	}
	clean := filepath.Clean(v)
	if clean == "/" || clean == "/tmp" || clean == "/private/tmp" {
		return "", false
	}
	return clean, true
}

// ResolveSanctuaryHome locates the active session-host root directory in the
// same migration order as Rust SeatStore::discover_from (~/.curator/host >
// ~/.curator/session-host > ~/.curator/sanctuary > ~/.haligward/sanctuary >
// ~/.archon/sanctuary).
func ResolveSanctuaryHome(curatorHome string) string {
	for _, key := range []string{"CURATOR_HOST_HOME", "CURATOR_SESSION_HOST_HOME", "HALIGWARD_SANCTUARY_HOME", "ARCHON_SANCTUARY_HOME"} {
		if v, ok := validEnvSanctuaryHome(os.Getenv(key)); ok {
			return v
		}
	}
	userHome, _ := os.UserHomeDir()
	cleanHome := filepath.Clean(strings.TrimSpace(curatorHome))
	isUserRoot := false
	if userHome != "" && cleanHome != "" {
		for _, sub := range []string{".curator", ".haligward", ".archon"} {
			if cleanHome == filepath.Clean(filepath.Join(userHome, sub)) {
				isUserRoot = true
				break
			}
		}
	}
	// For isolated/sandboxed homes (e.g. tests or custom CURATOR_HOME), keep
	// seat state strictly under <curatorHome>/host (falling back to legacy
	// <curatorHome>/sanctuary only when host is absent and sanctuary exists).
	if cleanHome != "" && cleanHome != "." && !isUserRoot {
		hostDir := filepath.Join(cleanHome, "host")
		if st, err := os.Stat(hostDir); err == nil && st.IsDir() {
			return hostDir
		}
		legacyDir := filepath.Join(cleanHome, "sanctuary")
		if st, err := os.Stat(legacyDir); err == nil && st.IsDir() {
			return legacyDir
		}
		return hostDir
	}
	if userHome != "" {
		candidates := []string{
			filepath.Join(userHome, ".curator", "host"),
			filepath.Join(userHome, ".curator", "session-host"),
			filepath.Join(userHome, ".curator", "sanctuary"),
			filepath.Join(userHome, ".haligward", "sanctuary"),
			filepath.Join(userHome, ".archon", "sanctuary"),
		}
		for _, dir := range candidates {
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				return dir
			}
		}
		return candidates[0]
	}
	if cleanHome != "" && cleanHome != "." {
		return filepath.Join(cleanHome, "host")
	}
	return ""
}

// ResolveWriteSanctuaryHome resolves the primary destination root for writes
// (SaveSpec / SaveRuntime), decoupled from legacy read discovery so new or
// updated state never writes into legacy ~/.haligward/sanctuary or
// ~/.archon/sanctuary directories unless explicitly overridden by environment.
func ResolveWriteSanctuaryHome(curatorHome string) string {
	for _, key := range []string{"CURATOR_HOST_HOME", "CURATOR_SESSION_HOST_HOME", "HALIGWARD_SANCTUARY_HOME", "ARCHON_SANCTUARY_HOME"} {
		if v, ok := validEnvSanctuaryHome(os.Getenv(key)); ok {
			return v
		}
	}
	userHome, _ := os.UserHomeDir()
	cleanHome := filepath.Clean(strings.TrimSpace(curatorHome))
	isUserRoot := false
	if userHome != "" && cleanHome != "" {
		for _, sub := range []string{".curator", ".haligward", ".archon"} {
			if cleanHome == filepath.Clean(filepath.Join(userHome, sub)) {
				isUserRoot = true
				break
			}
		}
	}
	if cleanHome != "" && cleanHome != "." && !isUserRoot {
		return filepath.Join(cleanHome, "host")
	}
	if userHome != "" {
		return filepath.Join(userHome, ".curator", "host")
	}
	if cleanHome != "" && cleanHome != "." {
		return filepath.Join(cleanHome, "host")
	}
	return ""
}

// WriteSeatDir returns the primary write directory for seat
// (<writeSanctuaryHome>/sessions/<seat>).
func WriteSeatDir(curatorHome, seat string) (string, error) {
	if err := launchspec.ValidateSeatName(seat); err != nil {
		return "", err
	}
	root := ResolveWriteSanctuaryHome(curatorHome)
	if root == "" {
		return "", errors.New("seatstore: unable to resolve private sanctuary home directory")
	}
	return filepath.Join(root, "sessions", strings.TrimSpace(seat)), nil
}

// WriteSpecPath returns the primary write path <writeSeatDir>/launch.json.
func WriteSpecPath(curatorHome, seat string) (string, error) {
	dir, err := WriteSeatDir(curatorHome, seat)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, launchspec.SpecFilename), nil
}

// WriteRuntimePath returns the primary write path <writeSeatDir>/runtime.json.
func WriteRuntimePath(curatorHome, seat string) (string, error) {
	dir, err := WriteSeatDir(curatorHome, seat)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, launchspec.RuntimeFilename), nil
}

// SeatDir returns the discovered directory for seat (<sanctuaryHome>/sessions/<seat>).
func SeatDir(haligwardHome, seat string) (string, error) {
	if err := launchspec.ValidateSeatName(seat); err != nil {
		return "", err
	}
	root := ResolveSanctuaryHome(haligwardHome)
	if root == "" {
		return "", errors.New("seatstore: unable to resolve private sanctuary home directory")
	}
	return filepath.Join(root, "sessions", strings.TrimSpace(seat)), nil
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

// SaveSpec writes seats/<seat>/launch.json atomically with 0600 permissions
// under the primary write root (never writing back into legacy roots).
func SaveSpec(haligwardHome string, spec launchspec.LaunchSpec) error {
	p, err := WriteSpecPath(haligwardHome, spec.Seat)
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

// SaveRuntime writes seats/<seat>/runtime.json atomically with 0600 permissions
// under the primary write root (never writing back into legacy roots).
func SaveRuntime(haligwardHome string, rt launchspec.RuntimeSnapshot) error {
	p, err := WriteRuntimePath(haligwardHome, rt.Seat)
	if err != nil {
		return err
	}
	return launchspec.SaveRuntime(p, rt)
}

// ListSpecs enumerates all declarative seats with a valid launch.json under
// the active Sanctuary home directory.
func ListSpecs(haligwardHome string) ([]launchspec.LaunchSpec, error) {
	base := ResolveSanctuaryHome(haligwardHome)
	if base == "" {
		return nil, errors.New("seatstore: unable to resolve private sanctuary home directory")
	}
	root := filepath.Join(base, "sessions")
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
