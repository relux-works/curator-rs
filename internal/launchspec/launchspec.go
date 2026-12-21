// Package launchspec defines Haligward's closed declarative LaunchSpec
// (launch.json) and RuntimeSnapshot (runtime.json) schemas (SPEC-016).
// Compilation into harness-specific flags and environment variables is
// delegated strictly across providers.runtime_provider (runtime-provider/v1).
package launchspec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/relux-works/curator-rs/internal/harnessapi"
	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

const (
	CurrentVersion        = "launch-spec/v1"
	CurrentRuntimeVersion = "seat-runtime/v1"

	ResumeLast     = "last"
	ResumeContinue = "continue"
	ResumeNew      = "new"

	BackendNative = "native"
	BackendTmux   = "tmux"

	SpecFilename    = "launch.json"
	RuntimeFilename = "runtime.json"
)

var (
	ErrInvalidSpec    = errors.New("launchspec: invalid launch specification")
	ErrInvalidSeat    = errors.New("launchspec: invalid seat identifier")
	ErrInvalidRuntime = errors.New("launchspec: invalid runtime snapshot")
)

var (
	validSeatPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	validHarnessPat  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// LaunchSpec is persisted at seats/<name>/launch.json (never raw shell strings).
type LaunchSpec struct {
	Version     string   `json:"version"`
	Seat        string   `json:"seat"`
	Environment string   `json:"environment,omitempty"`
	Harness     string   `json:"harness"`
	Model       string   `json:"model,omitempty"`
	Effort      string   `json:"effort,omitempty"`
	Permissions string   `json:"permissions,omitempty"`
	Cwd         string   `json:"cwd,omitempty"`
	Workspaces  []string `json:"workspaces,omitempty"`
	Resume      string   `json:"resume,omitempty"`
	Supervisor  string   `json:"supervisor,omitempty"`
	Backend     string   `json:"backend,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// RuntimeSnapshot records mutable seat runtime metadata at seats/<name>/runtime.json.
type RuntimeSnapshot struct {
	Version            string `json:"version"`
	Seat               string `json:"seat"`
	LastConversationID string `json:"last_conversation_id,omitempty"`
	ProfileRev         string `json:"profile_rev,omitempty"`
	StartedAt          string `json:"started_at,omitempty"`
	ExitStatus         *int   `json:"exit_status,omitempty"`
}

// Overrides carries explicit CLI override fields merged onto a base LaunchSpec.
type Overrides struct {
	Environment *string
	Harness     *string
	Model       *string
	Effort      *string
	Permissions *string
	Cwd         *string
	Workspaces  []string
	SetWorksp   bool
	Resume      *string
	Supervisor  *string
	Backend     *string
	Tags        []string
	SetTags     bool
}

// ValidateSeatName rejects empty, oversized, or path-traversing seat names.
func ValidateSeatName(seat string) error {
	s := strings.TrimSpace(seat)
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") || !validSeatPattern.MatchString(s) {
		return fmt.Errorf("%w: %q", ErrInvalidSeat, seat)
	}
	return nil
}

// Normalize canonicalizes whitespace, defaults Version, and normalizes Harness.
func (s LaunchSpec) Normalize() LaunchSpec {
	out := s
	out.Version = strings.TrimSpace(out.Version)
	if out.Version == "" {
		out.Version = CurrentVersion
	}
	out.Seat = strings.TrimSpace(out.Seat)
	out.Environment = strings.TrimSpace(out.Environment)
	out.Harness = string(harnessregistry.CanonicalID(harnessapi.ID(strings.TrimSpace(out.Harness))))
	out.Model = strings.TrimSpace(out.Model)
	out.Effort = strings.TrimSpace(out.Effort)
	out.Permissions = strings.ToLower(strings.TrimSpace(out.Permissions))
	out.Cwd = strings.TrimSpace(out.Cwd)
	out.Resume = strings.TrimSpace(out.Resume)
	out.Supervisor = strings.TrimSpace(out.Supervisor)
	out.Backend = strings.ToLower(strings.TrimSpace(out.Backend))
	if len(out.Workspaces) > 0 {
		ws := make([]string, 0, len(out.Workspaces))
		for _, w := range out.Workspaces {
			if t := strings.TrimSpace(w); t != "" {
				ws = append(ws, t)
			}
		}
		out.Workspaces = ws
	}
	if len(out.Tags) > 0 {
		tags := make([]string, 0, len(out.Tags))
		for _, t := range out.Tags {
			if c := strings.TrimSpace(t); c != "" && !slices.Contains(tags, c) {
				tags = append(tags, c)
			}
		}
		out.Tags = tags
	}
	return out
}

// EffectiveBackend returns the interactive backend, defaulting to native.
func (s LaunchSpec) EffectiveBackend() string {
	b := strings.ToLower(strings.TrimSpace(s.Backend))
	if b == "" {
		return BackendNative
	}
	return b
}

// EffectivePermissions returns the normalized permission posture ("native" or "yolo").
func (s LaunchSpec) EffectivePermissions() string {
	p := strings.ToLower(strings.TrimSpace(s.Permissions))
	if p == "" {
		return "native"
	}
	return p
}

// HasTag reports whether the seat carries tag (case-insensitive).
func (s LaunchSpec) HasTag(tag string) bool {
	want := strings.TrimSpace(tag)
	if want == "" {
		return false
	}
	for _, t := range s.Tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// Validate enforces the closed LaunchSpec contract.
func (s LaunchSpec) Validate() error {
	n := s.Normalize()
	if n.Version != CurrentVersion {
		return fmt.Errorf("%w: unsupported version %q (want %q)", ErrInvalidSpec, n.Version, CurrentVersion)
	}
	if err := ValidateSeatName(n.Seat); err != nil {
		return err
	}
	if n.Harness == "" {
		return fmt.Errorf("%w: harness is required", ErrInvalidSpec)
	}
	if !validHarnessPat.MatchString(n.Harness) {
		return fmt.Errorf("%w: invalid harness %q", ErrInvalidSpec, n.Harness)
	}
	if n.Permissions != "" && n.Permissions != "native" && n.Permissions != "yolo" {
		return fmt.Errorf("%w: invalid permissions %q (want native or yolo)", ErrInvalidSpec, n.Permissions)
	}
	if n.Backend != "" && n.Backend != BackendNative && n.Backend != BackendTmux {
		return fmt.Errorf("%w: invalid backend %q (want %s or %s)", ErrInvalidSpec, n.Backend, BackendNative, BackendTmux)
	}
	if n.Supervisor != "" {
		if err := ValidateSeatName(n.Supervisor); err != nil {
			return fmt.Errorf("%w: invalid supervisor %q", ErrInvalidSpec, n.Supervisor)
		}
	}
	if strings.ContainsAny(n.Model, "\r\n\x00") || strings.ContainsAny(n.Effort, "\r\n\x00") || strings.ContainsAny(n.Resume, "\r\n\x00") {
		return fmt.Errorf("%w: control characters are forbidden in launch spec fields", ErrInvalidSpec)
	}
	return nil
}

// DecodeSpec strictly parses JSON into a validated LaunchSpec.
func DecodeSpec(raw []byte) (LaunchSpec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var spec LaunchSpec
	if err := dec.Decode(&spec); err != nil {
		return LaunchSpec{}, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return LaunchSpec{}, fmt.Errorf("%w: trailing JSON tokens", ErrInvalidSpec)
	}
	spec = spec.Normalize()
	if err := spec.Validate(); err != nil {
		return LaunchSpec{}, err
	}
	return spec, nil
}

// LoadSpec reads and validates seats/<name>/launch.json from path.
func LoadSpec(path string) (LaunchSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return LaunchSpec{}, err
	}
	return DecodeSpec(raw)
}

// SaveSpec validates and atomically writes LaunchSpec to path with 0600 mode.
func SaveSpec(path string, spec LaunchSpec) error {
	spec = spec.Normalize()
	if err := spec.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic0600(path, data)
}

// DecodeRuntime parses a RuntimeSnapshot from JSON.
func DecodeRuntime(raw []byte) (RuntimeSnapshot, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rt RuntimeSnapshot
	if err := dec.Decode(&rt); err != nil {
		return RuntimeSnapshot{}, fmt.Errorf("%w: %v", ErrInvalidRuntime, err)
	}
	if rt.Version == "" {
		rt.Version = CurrentRuntimeVersion
	}
	if rt.Version != CurrentRuntimeVersion {
		return RuntimeSnapshot{}, fmt.Errorf("%w: unsupported version %q", ErrInvalidRuntime, rt.Version)
	}
	return rt, nil
}

// LoadRuntime reads runtime.json if present.
func LoadRuntime(path string) (RuntimeSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return RuntimeSnapshot{}, err
	}
	return DecodeRuntime(raw)
}

// SaveRuntime atomically persists RuntimeSnapshot with 0600 permissions.
func SaveRuntime(path string, rt RuntimeSnapshot) error {
	if rt.Version == "" {
		rt.Version = CurrentRuntimeVersion
	}
	if err := ValidateSeatName(rt.Seat); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rt, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeFileAtomic0600(path, data)
}

// ApplyOverrides merges explicit CLI override fields onto base.
func ApplyOverrides(base LaunchSpec, ov Overrides) (LaunchSpec, bool) {
	before := base.Normalize()
	out := before
	if ov.Environment != nil {
		out.Environment = strings.TrimSpace(*ov.Environment)
	}
	if ov.Harness != nil {
		out.Harness = string(harnessregistry.CanonicalID(harnessapi.ID(strings.TrimSpace(*ov.Harness))))
	}
	if ov.Model != nil {
		out.Model = strings.TrimSpace(*ov.Model)
	}
	if ov.Effort != nil {
		out.Effort = strings.TrimSpace(*ov.Effort)
	}
	if ov.Permissions != nil {
		out.Permissions = strings.ToLower(strings.TrimSpace(*ov.Permissions))
	}
	if ov.Cwd != nil {
		out.Cwd = strings.TrimSpace(*ov.Cwd)
	}
	if ov.SetWorksp {
		out.Workspaces = slices.Clone(ov.Workspaces)
	}
	if ov.Resume != nil {
		out.Resume = strings.TrimSpace(*ov.Resume)
	}
	if ov.Supervisor != nil {
		out.Supervisor = strings.TrimSpace(*ov.Supervisor)
	}
	if ov.Backend != nil {
		out.Backend = strings.ToLower(strings.TrimSpace(*ov.Backend))
	}
	if ov.SetTags {
		out.Tags = slices.Clone(ov.Tags)
	}
	out = out.Normalize()
	changed := out.Version != before.Version ||
		out.Seat != before.Seat ||
		out.Environment != before.Environment ||
		out.Harness != before.Harness ||
		out.Model != before.Model ||
		out.Effort != before.Effort ||
		out.Permissions != before.Permissions ||
		out.Cwd != before.Cwd ||
		out.Resume != before.Resume ||
		out.Supervisor != before.Supervisor ||
		out.Backend != before.Backend ||
		!slices.Equal(out.Workspaces, before.Workspaces) ||
		!slices.Equal(out.Tags, before.Tags)
	return out, changed
}

// ResolveResume resolves spec.Resume against an optional RuntimeSnapshot.
func ResolveResume(spec LaunchSpec, rt *RuntimeSnapshot) (bool, string, string) {
	r := strings.TrimSpace(spec.Resume)
	switch {
	case r == "", strings.EqualFold(r, ResumeNew):
		return false, "", ResumeNew
	case strings.EqualFold(r, ResumeLast), strings.EqualFold(r, ResumeContinue):
		if rt != nil && strings.TrimSpace(rt.LastConversationID) != "" {
			id := strings.TrimSpace(rt.LastConversationID)
			return false, id, id
		}
		return true, "", ResumeLast
	default:
		return false, r, r
	}
}

// FormatBanner renders the 1-line startup banner for a seat launch.
func FormatBanner(spec LaunchSpec, rt *RuntimeSnapshot, modeLabel string) string {
	spec = spec.Normalize()
	model := spec.Model
	if model == "" {
		model = "default"
	}
	effort := spec.Effort
	if effort == "" {
		effort = "default"
	}
	cwd := spec.Cwd
	if cwd == "" {
		cwd = "."
	}
	_, _, resumeLabel := ResolveResume(spec, rt)
	if modeLabel == "" {
		modeLabel = "up"
	}
	return fmt.Sprintf("seat=%s harness=%s model=%s effort=%s perms=%s backend=%s cwd=%s resume=%s [%s]",
		spec.Seat, spec.Harness, model, effort, spec.EffectivePermissions(), spec.EffectiveBackend(), cwd, resumeLabel, modeLabel)
}

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".launchspec-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
