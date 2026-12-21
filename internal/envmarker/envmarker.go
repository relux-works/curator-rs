// Package envmarker reads and writes the environment marker of environments
// §8.2, agent-environment-marker-v1, v2, v3 and v7: the
// per-home ledger of record for environment surfaces
// (.agent-environment.json). Readers reject an unsupported version and
// unknown fields; failed reads and malformed content fail closed as
// environment_marker_unreadable, while unsupported versions remain
// environment_marker_invalid.
package envmarker

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"

	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// Name is the marker file name beside the managed surfaces.
const Name = ".agent-environment.json"

// Marker schema versions adopted by the reader. New Codex C homes use v7;
// other hash-v2 writers use v3. Versions 1 and 2 keep frozen hash-v1 meaning.
const (
	VersionV1 = 1
	VersionV2 = 2
	VersionV3 = 3
	VersionV7 = 7
	// Version is the legacy writer version for marker paths outside managed
	// homes. Keep those call sites explicit until their own schema-2 work.
	Version = VersionV1
)

// Modes (environments §8.1).
const (
	ModeManagedHome = "managed-home"
	ModeLinked      = "linked"
	ModeCopied      = "copied"
)

// Surface keys (environments §8.2).
const (
	SurfaceRootContext  = "root-context"
	SurfaceSkills       = "skills"
	SurfaceSystemPrompt = "system-prompt"
	SurfaceMCP          = "mcp"
)

// Copy reasons.
const (
	ReasonSymlinkFallback       = "symlink-fallback"
	ReasonClaudeCodeRootContext = "claude-code-root-context"
)

// DiagMarkerInvalid identifies a marker version that this reader does not
// support. Parse also uses it for schema errors; Read classifies malformed
// content as DiagMarkerUnreadable under environments §8.4.1.
const DiagMarkerInvalid = "environment_marker_invalid"

// DiagMarkerUnreadable is the fail-closed diagnostic for marker content or a
// path that exists but cannot be read. Absence remains a separate outcome.
const DiagMarkerUnreadable = "environment_marker_unreadable"

// Requirement is the declared requirement of a git root, as written.
type Requirement struct {
	Range    string `json:"range,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Revision string `json:"revision,omitempty"`
}

// Profile identifies the materialized profile.
type Profile struct {
	Name               string       `json:"name"`
	Root               string       `json:"root"`
	Kind               string       `json:"kind"`
	LockSHA256         string       `json:"lock_sha256"`
	Source             string       `json:"source,omitempty"`
	Requirement        *Requirement `json:"requirement,omitempty"`
	Directory          string       `json:"directory,omitempty"`
	SourcePath         string       `json:"source_path,omitempty"`
	ImportedFromNative bool         `json:"imported_from_native,omitempty"`
	// importedSet records whether imported_from_native was present: the
	// member is valid exactly as true on a path profile (§8.2).
	importedSet bool
}

// Member is one context member in emitted order.
type Member struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Commit      string `json:"commit,omitempty"`
	StateSHA256 string `json:"state_sha256,omitempty"`
	Weight      int64  `json:"weight"`
	Overlay     bool   `json:"overlay"`
	SourcePath  string `json:"source_path,omitempty"`
}

// Precedence carries both primitives.
type Precedence struct {
	Winner    string `json:"winner"`
	Placement string `json:"placement"`
}

// Copy records one entry materialized as a copy rather than a link.
type Copy struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Surface is one managed surface entry.
type Surface struct {
	Paths         []string `json:"paths"`
	Form          string   `json:"form,omitempty"`
	ContentSHA256 string   `json:"content_sha256"`
	// Copies is present (possibly empty) in linked and managed-home modes and
	// absent in copied mode.
	Copies *[]Copy `json:"copies,omitempty"`
}

// Marker is one adopted environment carrier. The managed-home
// members (passthrough, seeds, seeded_projects, seed_links) are declared so a
// reader accepts a managed-home marker; callers decide which schema to write.
type Marker struct {
	Version          int                `json:"version"`
	HashVersion      int                `json:"hash_version,omitempty"`
	Profile          Profile            `json:"profile"`
	Members          []Member           `json:"members"`
	Precedence       Precedence         `json:"precedence"`
	Mode             string             `json:"mode"`
	Surfaces         map[string]Surface `json:"surfaces"`
	Passthrough      *[]Passthrough     `json:"passthrough,omitempty"`
	Seeds            *[]string          `json:"seeds,omitempty"`
	SeededProjects   []string           `json:"seeded_projects,omitempty"`
	SeedLinks        []string           `json:"seed_links,omitempty"`
	CodexSeedRecord  *CodexSeedRecord   `json:"codex_seed_record,omitempty"`
	CodexSettings    json.RawMessage    `json:"codex_settings,omitempty"`
	CredentialSource *CredentialSource  `json:"credential_source,omitempty"`
	// surfaceOrder is the source order of the surfaces keys, captured at
	// parse: surface keys are sorted (§8.2).
	surfaceOrder []string
}

// CredentialSource retains the complete marker-7 authority identity. A node
// carrier does not imply the per-home credential policy used by old managers.
type CredentialSource struct {
	Mode             string      `json:"mode,omitempty"`
	Source           *NodeSource `json:"source,omitempty"`
	SourceGeneration uint64      `json:"source_generation,omitempty"`
	PolicyGeneration uint64      `json:"policy_generation,omitempty"`
}

// NodeSource is the closed local node authority reference, never a credential.
type NodeSource struct {
	Mode           string `json:"mode"`
	SourceRef      string `json:"source_ref"`
	HarnessChannel string `json:"harness_channel"`
}

// Passthrough is one recorded credential passthrough entry of a managed home.
type Passthrough struct {
	Path           string `json:"path,omitempty"`
	Isolation      string `json:"isolation,omitempty"`
	Strategy       string `json:"strategy"`
	SourceRole     string `json:"source_role,omitempty"`
	Backend        string `json:"backend,omitempty"`
	BackendVersion string `json:"backend_version,omitempty"`
	Provenance     string `json:"provenance,omitempty"`
	pathSet        bool
}

// CodexSeedRecord is the native MCP server-name snapshot preserved by a
// managed Codex home. It is valid in both marker versions: the seed-rule
// record is independent of the versioned credential record (§8.2).
type CodexSeedRecord struct {
	Revision         string   `json:"revision"`
	NativeMCPServers []string `json:"native_mcp_servers"`
}

var (
	hex256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	sha256RE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

// Validate applies the schema rules.
func (m *Marker) Validate() error {
	if m.Version != VersionV1 && m.Version != VersionV2 && m.Version != VersionV3 && m.Version != VersionV7 {
		return &unsupportedMarkerVersionError{version: m.Version}
	}
	if m.Version == VersionV3 || m.Version == VersionV7 {
		if m.HashVersion != 2 {
			return fmt.Errorf("versions 3 and 7 require hash_version 2")
		}
	} else if m.HashVersion != 0 {
		return fmt.Errorf("versions 1 and 2 do not carry hash_version")
	}
	if m.Version != VersionV7 && (m.CodexSettings != nil || m.CredentialSource != nil) {
		return fmt.Errorf("legacy markers carry no marker-7 members")
	}
	if m.Version == VersionV7 {
		payload, err := json.Marshal(m)
		if err != nil {
			return err
		}
		if err := validateMarker7(payload); err != nil {
			return err
		}
	}
	if !identifiers.Valid(m.Profile.Name) || !identifiers.Valid(m.Profile.Root) {
		return fmt.Errorf("profile name or root is not a portable identifier")
	}
	if !hex256RE.MatchString(m.Profile.LockSHA256) {
		return fmt.Errorf("profile lock_sha256 is not 64 lowercase hex")
	}
	switch m.Profile.Kind {
	case "git":
		if m.Profile.Source == "" || m.Profile.Requirement == nil {
			return fmt.Errorf("a git profile records its source and requirement")
		}
		forms := 0
		for _, value := range []string{m.Profile.Requirement.Range, m.Profile.Requirement.Tag, m.Profile.Requirement.Revision} {
			if value != "" {
				forms++
			}
		}
		if forms != 1 {
			return fmt.Errorf("a git profile requirement carries exactly one form")
		}
		if m.Profile.SourcePath != "" || m.Profile.ImportedFromNative || m.Profile.importedSet {
			return fmt.Errorf("a git profile carries no source_path or imported_from_native")
		}
	case "local":
		if m.Profile.Source != "" || m.Profile.Requirement != nil || m.Profile.Directory != "" || m.Profile.SourcePath != "" || m.Profile.ImportedFromNative || m.Profile.importedSet {
			return fmt.Errorf("a local profile carries only name, root, kind, and lock_sha256")
		}
	case "path":
		if m.Profile.SourcePath == "" || m.Profile.Source != "" || m.Profile.Requirement != nil || m.Profile.Directory != "" {
			return fmt.Errorf("a path profile records source_path and no git members")
		}
		if m.Profile.importedSet && !m.Profile.ImportedFromNative {
			return fmt.Errorf("imported_from_native is valid exactly as true")
		}
	default:
		return fmt.Errorf("profile kind %q is not git, local, or path", m.Profile.Kind)
	}
	if len(m.Members) == 0 {
		return fmt.Errorf("members is empty")
	}
	names := map[string]bool{}
	rooted := false
	for _, member := range m.Members {
		if !identifiers.Valid(member.Name) {
			return fmt.Errorf("member %q is not a portable identifier", member.Name)
		}
		if names[member.Name] {
			return fmt.Errorf("member %q is recorded twice", member.Name)
		}
		names[member.Name] = true
		if member.Name == m.Profile.Root {
			rooted = true
		}
		switch {
		case member.Commit != "" && member.StateSHA256 == "" && member.SourcePath == "":
			if !commitRE.MatchString(member.Commit) {
				return fmt.Errorf("member %s commit is invalid", member.Name)
			}
		case member.Commit == "" && member.StateSHA256 != "":
			if !hex256RE.MatchString(member.StateSHA256) {
				return fmt.Errorf("member %s state_sha256 is invalid", member.Name)
			}
		default:
			return fmt.Errorf("member %s carries exactly one pin", member.Name)
		}
	}
	if !rooted {
		return fmt.Errorf("members do not record the root %q", m.Profile.Root)
	}
	if (m.Precedence.Winner != "higher-weight" && m.Precedence.Winner != "lower-weight") ||
		(m.Precedence.Placement != "winner-last" && m.Precedence.Placement != "winner-first") {
		return fmt.Errorf("precedence primitives are invalid")
	}
	switch m.Mode {
	case ModeManagedHome:
		if m.Passthrough == nil || m.Seeds == nil {
			return fmt.Errorf("a managed-home marker records passthrough and seeds")
		}
		if !sort.StringsAreSorted(m.SeededProjects) {
			return fmt.Errorf("seeded project paths are sorted")
		}
		if !sort.StringsAreSorted(m.surfaceOrder) {
			return fmt.Errorf("surface keys are sorted")
		}
		for _, entry := range *m.Passthrough {
			if m.Version == VersionV1 {
				if entry.Isolation != "" || entry.SourceRole != "" || entry.Backend != "" || entry.BackendVersion != "" || entry.Provenance != "" {
					return fmt.Errorf("schema-1 passthrough carries only path and strategy")
				}
				switch entry.Strategy {
				case "per-home-keychain", "ambient", "keyring-preferred", "file-link":
				default:
					return fmt.Errorf("passthrough strategy %q is unknown", entry.Strategy)
				}
				if entry.Path == "" || !identifiers.PortablePath(entry.Path) {
					return fmt.Errorf("schema-1 passthrough path %q is not a portable path", entry.Path)
				}
				continue
			}
			if err := validateCredentialRecord(entry); err != nil {
				return err
			}
		}
		if m.CodexSeedRecord != nil {
			if m.CodexSeedRecord.Revision != "A" && m.CodexSeedRecord.Revision != "B" && (m.Version != VersionV7 || m.CodexSeedRecord.Revision != "C") {
				return fmt.Errorf("codex_seed_record revision is unsupported by this marker version")
			}
			if m.CodexSeedRecord.NativeMCPServers == nil || !sort.StringsAreSorted(m.CodexSeedRecord.NativeMCPServers) {
				return fmt.Errorf("codex_seed_record native_mcp_servers is not a sorted array")
			}
			for index, name := range m.CodexSeedRecord.NativeMCPServers {
				if name == "" || (index > 0 && m.CodexSeedRecord.NativeMCPServers[index-1] == name) {
					return fmt.Errorf("codex_seed_record native_mcp_servers contains an empty or repeated name")
				}
			}
		}
	case ModeLinked, ModeCopied:
		if m.Passthrough != nil || m.Seeds != nil || m.SeededProjects != nil || m.SeedLinks != nil || m.CodexSeedRecord != nil {
			return fmt.Errorf("an in-place marker carries no managed-home members")
		}
	default:
		return fmt.Errorf("mode %q is not managed-home, linked, or copied", m.Mode)
	}
	if m.Surfaces == nil {
		return fmt.Errorf("surfaces is absent")
	}
	for key, surface := range m.Surfaces {
		switch key {
		case SurfaceRootContext, SurfaceSkills, SurfaceSystemPrompt, SurfaceMCP:
		default:
			return fmt.Errorf("surface key %q is unknown", key)
		}
		if key == SurfaceRootContext {
			if surface.Form != "monolithic" && surface.Form != "referenced" {
				return fmt.Errorf("root-context form %q is invalid", surface.Form)
			}
		} else if surface.Form != "" {
			return fmt.Errorf("surface %s carries a form", key)
		}
		if surface.Paths == nil {
			return fmt.Errorf("surface %s has no paths array", key)
		}
		seen := map[string]bool{}
		for _, path := range surface.Paths {
			if !identifiers.PortablePath(path) || seen[path] {
				return fmt.Errorf("surface %s path %q is not a unique portable path", key, path)
			}
			seen[path] = true
		}
		if !sha256RE.MatchString(surface.ContentSHA256) {
			return fmt.Errorf("surface %s content_sha256 is invalid", key)
		}
		if m.Mode == ModeCopied {
			if surface.Copies != nil {
				return fmt.Errorf("surface %s records copies in copied mode", key)
			}
		} else if surface.Copies == nil {
			return fmt.Errorf("surface %s lacks the copies array", key)
		} else {
			for _, copy := range *surface.Copies {
				if !seen[copy.Path] {
					return fmt.Errorf("surface %s copy %q is not one of its paths", key, copy.Path)
				}
				if copy.Reason != ReasonSymlinkFallback && copy.Reason != ReasonClaudeCodeRootContext {
					return fmt.Errorf("surface %s copy reason %q is unknown", key, copy.Reason)
				}
			}
		}
	}
	return nil
}

type unsupportedMarkerVersionError struct {
	version int
}

func (e *unsupportedMarkerVersionError) Error() string {
	return fmt.Sprintf("unsupported marker version %d", e.version)
}

// validateCredentialRecord implements the schema-v2 passthrough record
// contract. Ambient records and an isolated per-home keychain have no home
// path; every other strategy records its portable home-relative path.
func validateCredentialRecord(entry Passthrough) error {
	switch entry.Isolation {
	case "shared", "isolated":
	default:
		return fmt.Errorf("passthrough isolation %q is unknown", entry.Isolation)
	}
	switch entry.Strategy {
	case "per-home-keychain", "ambient", "keyring-preferred", "file-link", "in-place":
	default:
		return fmt.Errorf("passthrough strategy %q is unknown", entry.Strategy)
	}
	switch entry.SourceRole {
	case "native", "managed":
	default:
		return fmt.Errorf("passthrough source_role %q is unknown", entry.SourceRole)
	}
	switch entry.Backend {
	case "file", "keychain", "ambient":
	default:
		return fmt.Errorf("passthrough backend %q is unknown", entry.Backend)
	}
	if entry.BackendVersion == "" {
		return fmt.Errorf("passthrough backend_version is empty")
	}
	switch entry.Provenance {
	case "provisioned", "repaired", "migrated":
	default:
		return fmt.Errorf("passthrough provenance %q is unknown", entry.Provenance)
	}
	hasPath := entry.Path != "" || entry.pathSet
	linkless := entry.Strategy == "ambient" || entry.Backend == "ambient" ||
		(entry.Strategy == "per-home-keychain" && entry.Isolation == "isolated")
	if linkless {
		if hasPath {
			return fmt.Errorf("linkless passthrough record carries a path")
		}
	} else if !identifiers.PortablePath(entry.Path) {
		return fmt.Errorf("passthrough path %q is not a portable path", entry.Path)
	}
	return nil
}

// Marshal renders the marker bytes: indented JSON with sorted keys and one
// trailing LF.
func (m *Marker) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

// Parse reads marker bytes under the strict reader discipline.
func Parse(payload []byte) (*Marker, error) {
	if err := protocoljson.Validate(payload); err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
	}
	var header struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(payload, &header); err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
	}
	if header.Version != VersionV7 {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(payload, &members); err != nil {
			return nil, err
		}
		for _, name := range []string{"codex_settings", "credential_source"} {
			if _, present := members[name]; present {
				return nil, fmt.Errorf("%s: legacy marker carries %s", DiagMarkerInvalid, name)
			}
		}
	}
	if header.Version == VersionV7 {
		if err := validateMarker7(payload); err != nil {
			return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var marker Marker
	if err := decoder.Decode(&marker); err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
	}
	var shadow struct {
		Profile struct {
			ImportedFromNative *bool `json:"imported_from_native"`
		} `json:"profile"`
		Surfaces    json.RawMessage              `json:"surfaces"`
		Passthrough []map[string]json.RawMessage `json:"passthrough"`
	}
	if err := json.Unmarshal(payload, &shadow); err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
	}
	marker.Profile.importedSet = shadow.Profile.ImportedFromNative != nil
	if marker.Passthrough != nil && len(shadow.Passthrough) == len(*marker.Passthrough) {
		for index := range *marker.Passthrough {
			_, (*marker.Passthrough)[index].pathSet = shadow.Passthrough[index]["path"]
		}
	}
	order, err := objectKeys(shadow.Surfaces)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
	}
	marker.surfaceOrder = order
	if err := marker.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerInvalid, err)
	}
	return &marker, nil
}

// objectKeys returns the source order of an object's keys.
func objectKeys(raw json.RawMessage) ([]string, error) {
	scanner := &keyScanner{input: string(raw)}
	return scanner.keys()
}

// keyScanner is a minimal JSON object-key scanner: it walks one object,
// skipping nested values without interpreting them.
type keyScanner struct {
	input string
	pos   int
}

func (s *keyScanner) keys() ([]string, error) {
	s.skipSpace()
	if !s.consume('{') {
		return nil, fmt.Errorf("not an object")
	}
	var keys []string
	s.skipSpace()
	if s.consume('}') {
		return keys, nil
	}
	for {
		s.skipSpace()
		key, err := s.string()
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		s.skipSpace()
		if !s.consume(':') {
			return nil, fmt.Errorf("missing colon")
		}
		if err := s.skipValue(); err != nil {
			return nil, err
		}
		s.skipSpace()
		if s.consume(',') {
			continue
		}
		if s.consume('}') {
			return keys, nil
		}
		return nil, fmt.Errorf("missing comma or brace")
	}
}

func (s *keyScanner) skipSpace() {
	for s.pos < len(s.input) {
		switch s.input[s.pos] {
		case ' ', '\t', '\n', '\r':
			s.pos++
		default:
			return
		}
	}
}

func (s *keyScanner) consume(want byte) bool {
	if s.pos < len(s.input) && s.input[s.pos] == want {
		s.pos++
		return true
	}
	return false
}

func (s *keyScanner) string() (string, error) {
	if !s.consume('"') {
		return "", fmt.Errorf("missing string")
	}
	var out []byte
	for s.pos < len(s.input) {
		char := s.input[s.pos]
		switch char {
		case '"':
			s.pos++
			return string(out), nil
		case '\\':
			s.pos++
			if s.pos >= len(s.input) {
				return "", fmt.Errorf("bad escape")
			}
			escaped := s.input[s.pos]
			s.pos++
			switch escaped {
			case '"', '\\', '/':
				out = append(out, escaped)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				if s.pos+4 > len(s.input) {
					return "", fmt.Errorf("bad unicode escape")
				}
				var value rune
				for _, digit := range s.input[s.pos : s.pos+4] {
					value *= 16
					switch {
					case digit >= '0' && digit <= '9':
						value += rune(digit - '0')
					case digit >= 'a' && digit <= 'f':
						value += rune(digit-'a') + 10
					case digit >= 'A' && digit <= 'F':
						value += rune(digit-'A') + 10
					default:
						return "", fmt.Errorf("bad unicode escape")
					}
				}
				s.pos += 4
				out = append(out, string(value)...)
			default:
				return "", fmt.Errorf("bad escape")
			}
		default:
			if char < 0x20 {
				return "", fmt.Errorf("control character in string")
			}
			out = append(out, char)
			s.pos++
		}
	}
	return "", fmt.Errorf("unterminated string")
}

func (s *keyScanner) skipValue() error {
	s.skipSpace()
	if s.pos >= len(s.input) {
		return fmt.Errorf("missing value")
	}
	switch s.input[s.pos] {
	case '"':
		_, err := s.string()
		return err
	case '{':
		depth := 0
		inString := false
		for s.pos < len(s.input) {
			char := s.input[s.pos]
			if inString {
				if char == '\\' {
					s.pos += 2
					continue
				}
				if char == '"' {
					inString = false
				}
				s.pos++
				continue
			}
			switch char {
			case '"':
				inString = true
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					s.pos++
					return nil
				}
			}
			s.pos++
		}
		return fmt.Errorf("unterminated object")
	case '[':
		depth := 0
		inString := false
		for s.pos < len(s.input) {
			char := s.input[s.pos]
			if inString {
				if char == '\\' {
					s.pos += 2
					continue
				}
				if char == '"' {
					inString = false
				}
				s.pos++
				continue
			}
			switch char {
			case '"':
				inString = true
			case '[':
				depth++
			case ']':
				depth--
				if depth == 0 {
					s.pos++
					return nil
				}
			}
			s.pos++
		}
		return fmt.Errorf("unterminated array")
	default:
		for s.pos < len(s.input) {
			switch s.input[s.pos] {
			case ',', '}', ']', ' ', '\t', '\n', '\r':
				return nil
			}
			s.pos++
		}
		return nil
	}
}

// Read loads the marker of a home. It distinguishes absence (nil, nil) from a
// failed filesystem read or malformed marker document (nil, error carrying
// DiagMarkerUnreadable). Unsupported versions retain DiagMarkerInvalid.
func Read(home string) (*Marker, error) {
	return ReadWith(home, stateread.ReadFile)
}

// ReadWith reads a marker through the supplied shared state-file reader.
// The callback seam is used by the manager's production-entry fault tests;
// normal callers use Read and the stateread filesystem boundary.
func ReadWith(home string, readStateFile func(string) (stateread.File, error)) (*Marker, error) {
	path := filepath.Join(home, Name)
	result, err := readStateFile(path) // #nosec G304 -- home chosen by the caller
	if err != nil {
		return nil, fmt.Errorf("%s: %w", DiagMarkerUnreadable, err)
	}
	if result.Kind == stateread.KindAbsent {
		return nil, nil
	}
	marker, err := Parse(result.Bytes)
	if err != nil {
		var unsupported *unsupportedMarkerVersionError
		if errors.As(err, &unsupported) {
			// §8.5 keeps a valid but unsupported marker version distinct from
			// malformed or unreadable marker content (§8.4.1).
			return nil, err
		}
		return nil, fmt.Errorf("%s: %w", DiagMarkerUnreadable, stateread.UnusableError(path, err))
	}
	return marker, nil
}

// SortedSurfaceKeys returns the surface keys in bytewise order.
func (m *Marker) SortedSurfaceKeys() []string {
	keys := make([]string, 0, len(m.Surfaces))
	for key := range m.Surfaces {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
