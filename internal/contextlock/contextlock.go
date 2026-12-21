// Package contextlock is the profile lock of the agent-environments
// capability, context-lock-v1/v2/v4/v5/v6 (environments §1.3): the strict schema
// object naming the root and every closure member, its canonical CCJ-1 bytes,
// and the lock hash that is the profile's effective pin.
package contextlock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"github.com/relux-works/curator-rs/internal/hashing"
	"github.com/relux-works/curator-rs/internal/identifiers"
	"github.com/relux-works/curator-rs/internal/pkgversion"
	"github.com/relux-works/curator-rs/internal/privatedir"
	"github.com/relux-works/curator-rs/internal/protocoljson"
	"github.com/relux-works/curator-rs/internal/skillintegrity"
	"github.com/relux-works/curator-rs/internal/stateread"
)

// SchemaVersion is the frozen v1 lock schema retained for reads.
const SchemaVersion = 1

// SchemaVersion2 is the additive reader/writer shape carrying hash_version
// 2. Production writes select it only when the shared v2 writer switch is on.
const SchemaVersion2 = 2

// SchemaVersion4 is the closed rc.7 successor admitting skill directories.
const SchemaVersion4 = 4

// SchemaVersion5 binds the complete profile skill plan. It is explicit opt-in.
const SchemaVersion5 = 5

// Precedence binds the effective composition policy into a schema-4 lock.
type Precedence struct {
	Winner    string `json:"winner"`
	Placement string `json:"placement"`
}

// Member kinds, in their bytewise order.
const (
	KindContext = "context"
	KindMCP     = "mcp"
	KindSkill   = "skill"
)

// Member is one closure member.
type Member struct {
	Kind      string
	Name      string
	Source    string // canonical network identity; empty for a path or local package
	Directory string
	Version   string // empty for a skill with no version tag peeling to its commit
	Commit    string
	StateHash string // 64 lowercase hex; the state_sha256 pin
	Weight    int64
	// RequiredBy is the sorted list of direct requirers; empty for the root.
	RequiredBy []string
	Overlay    bool
}

// Pin renders the member's pin in the generation-header grammar:
// "commit <hex>" or "state sha256:<hex>".
func (m Member) Pin() string {
	if m.Commit != "" {
		return "commit " + m.Commit
	}
	return "state sha256:" + m.StateHash
}

// PinKey is the bare pin as machine configuration and the store key spell it:
// the commit, or the 64-hex state hash.
func (m Member) PinKey() string {
	if m.Commit != "" {
		return m.Commit
	}
	return m.StateHash
}

// Lock is one versioned context-lock object.
type Lock struct {
	StartupVerificationLevel *int
	SkillIntegrity           []skillintegrity.Entry
	SkillPlan                *SkillPlan
	SkillPlanSHA256          string
	Precedence               Precedence
	SchemaVersion            int
	HashVersion              int
	Root                     string
	Members                  []Member
}

// Delta is one resolved-version change between two locks. Exactly one of
// Old or New is nil for an addition or removal; both are set for a move.
type Delta struct {
	Old *Member
	New *Member
}

// ResolvedDelta compares locks by (kind, name), reporting additions,
// removals, and members whose resolved version or pin changed, in the
// protocol's bytewise member order (§9.2).
func ResolvedDelta(oldLock, newLock *Lock) []Delta {
	oldMembers := make(map[string]Member, len(oldLock.Members))
	newMembers := make(map[string]Member, len(newLock.Members))
	for _, member := range oldLock.Members {
		oldMembers[memberKey(member)] = member
	}
	for _, member := range newLock.Members {
		newMembers[memberKey(member)] = member
	}
	keys := make([]string, 0, len(oldMembers)+len(newMembers))
	for key := range oldMembers {
		keys = append(keys, key)
	}
	for key := range newMembers {
		if _, exists := oldMembers[key]; !exists {
			keys = append(keys, key)
		}
	}
	memberForKey := func(key string) Member {
		if member, exists := oldMembers[key]; exists {
			return member
		}
		return newMembers[key]
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := memberForKey(keys[i]), memberForKey(keys[j])
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
	deltas := make([]Delta, 0, len(keys))
	for _, key := range keys {
		oldMember, hadOld := oldMembers[key]
		newMember, hasNew := newMembers[key]
		switch {
		case !hadOld:
			copyMember := newMember
			deltas = append(deltas, Delta{New: &copyMember})
		case !hasNew:
			copyMember := oldMember
			deltas = append(deltas, Delta{Old: &copyMember})
		case oldMember.Directory != newMember.Directory || oldMember.Source != newMember.Source || oldMember.Version != newMember.Version || deltaMemberPin(oldMember) != deltaMemberPin(newMember) ||
			(oldMember.StateHash != "" && newMember.StateHash != "" && lockHashVersion(oldLock) != lockHashVersion(newLock)):
			oldCopy, newCopy := oldMember, newMember
			deltas = append(deltas, Delta{Old: &oldCopy, New: &newCopy})
		}
	}
	return deltas
}

// Line renders one resolved-version delta in the closed environments §9.2
// grammar.
func (delta Delta) Line() string {
	if delta.Old == nil && delta.New == nil {
		return ""
	}
	if delta.Old == nil {
		member := *delta.New
		return fmt.Sprintf("lock-delta added %s %s %s %s", member.Kind, member.Name, deltaMemberVersion(member), deltaMemberPin(member))
	}
	if delta.New == nil {
		member := *delta.Old
		return fmt.Sprintf("lock-delta removed %s %s %s %s", member.Kind, member.Name, deltaMemberVersion(member), deltaMemberPin(member))
	}
	oldMember, newMember := *delta.Old, *delta.New
	return fmt.Sprintf("lock-delta moved %s %s %s → %s %s → %s", newMember.Kind, newMember.Name,
		deltaMemberVersion(oldMember), deltaMemberVersion(newMember), deltaMemberPin(oldMember), deltaMemberPin(newMember))
}

func memberKey(member Member) string { return member.Kind + "\x00" + member.Name }

func deltaMemberVersion(member Member) string {
	if member.Version == "" {
		return "-"
	}
	return member.Version
}

func deltaMemberPin(member Member) string {
	if member.Commit != "" {
		return "commit:" + member.Commit
	}
	return "state:" + member.StateHash
}

// Find returns the member of the given kind and name.
func (lock *Lock) Find(kind, name string) (Member, bool) {
	for _, member := range lock.Members {
		if member.Kind == kind && member.Name == name {
			return member, true
		}
	}
	return Member{}, false
}

// Contexts returns the context members in lock order.
func (lock *Lock) Contexts() []Member {
	var out []Member
	for _, member := range lock.Members {
		if member.Kind == KindContext {
			out = append(out, member)
		}
	}
	return out
}

// RootMember returns the root context member.
func (lock *Lock) RootMember() (Member, bool) { return lock.Find(KindContext, lock.Root) }

// Sort orders the members by (kind, name), bytewise, and each required_by
// list bytewise.
func (lock *Lock) Sort() {
	for index := range lock.Members {
		sort.Strings(lock.Members[index].RequiredBy)
	}
	sort.SliceStable(lock.Members, func(i, j int) bool {
		a, b := lock.Members[i], lock.Members[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Name < b.Name
	})
}

var (
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
	hex256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate applies the context-lock-v1/v2/v4/v5/v6 schema rules.
func (lock *Lock) Validate() error {
	schemaVersion, hashVersion := lockVersions(lock)
	if (schemaVersion != SchemaVersion || hashVersion != 1) && (schemaVersion != SchemaVersion2 || hashVersion != 2) && (schemaVersion != SchemaVersion4 || hashVersion != 2) && (schemaVersion != SchemaVersion5 || hashVersion != 2) && (schemaVersion != SkillIntegritySchemaVersion || hashVersion != 2) {
		return fmt.Errorf("lock schema_version %d and hash_version %d are incompatible", schemaVersion, hashVersion)
	}
	if hasSettingsCarrier(schemaVersion) && ((lock.Precedence.Winner != "higher-weight" && lock.Precedence.Winner != "lower-weight") || (lock.Precedence.Placement != "winner-last" && lock.Precedence.Placement != "winner-first")) {
		return fmt.Errorf("schema-4/5/6 lock has invalid precedence")
	}
	if !identifiers.Valid(lock.Root) {
		return fmt.Errorf("lock root %q is not a portable identifier", lock.Root)
	}
	if len(lock.Members) == 0 {
		return fmt.Errorf("lock has no members")
	}
	seen := map[string]bool{}
	rootSeen := false
	for index, member := range lock.Members {
		switch member.Kind {
		case KindContext, KindMCP, KindSkill:
		default:
			return fmt.Errorf("member %d has unknown kind %q", index, member.Kind)
		}
		if !identifiers.Valid(member.Name) {
			return fmt.Errorf("member %d name %q is not a portable identifier", index, member.Name)
		}
		key := member.Kind + "\x00" + member.Name
		if seen[key] {
			return fmt.Errorf("member %s %s appears twice", member.Kind, member.Name)
		}
		seen[key] = true
		if member.Kind == KindContext && member.Name == lock.Root {
			rootSeen = true
		}
		if index > 0 {
			previous := lock.Members[index-1]
			if previous.Kind > member.Kind || (previous.Kind == member.Kind && previous.Name >= member.Name) {
				return fmt.Errorf("members are not sorted by (kind, name) at %s %s", member.Kind, member.Name)
			}
		}
		switch {
		case member.Commit != "" && member.StateHash != "":
			return fmt.Errorf("member %s carries both commit and state_sha256", member.Name)
		case member.Commit != "":
			if !commitRE.MatchString(member.Commit) {
				return fmt.Errorf("member %s commit %q is invalid", member.Name, member.Commit)
			}
			if member.Source == "" {
				return fmt.Errorf("member %s pins a commit without a source", member.Name)
			}
		case member.StateHash != "":
			if !hex256RE.MatchString(member.StateHash) {
				return fmt.Errorf("member %s state_sha256 %q is invalid", member.Name, member.StateHash)
			}
			if member.Kind != KindContext || member.Source != "" || member.Directory != "" {
				return fmt.Errorf("member %s: a state pin admits only a context member without source or directory", member.Name)
			}
		default:
			return fmt.Errorf("member %s carries no pin", member.Name)
		}
		if schemaVersion == SchemaVersion5 && member.Source != "" && !validSkillSource(member.Source) {
			return fmt.Errorf("profile_skill_plan_invalid: noncanonical member source")
		}
		if member.Directory != "" && (schemaVersion != SchemaVersion5 || member.Kind != KindSkill || member.Directory != ".") && !identifiers.PortablePath(member.Directory) {
			return fmt.Errorf("member %s directory %q is not a portable path", member.Name, member.Directory)
		}
		if member.Kind == KindSkill {
			if schemaVersion == SchemaVersion5 && member.Directory == "" {
				return fmt.Errorf("profile_skill_plan_invalid: skill directory is required")
			}
			if member.Directory != "" && schemaVersion != SchemaVersion4 && schemaVersion != SchemaVersion5 && schemaVersion != SkillIntegritySchemaVersion {
				return fmt.Errorf("skill member %s carries a directory", member.Name)
			}
		} else if member.Version == "" {
			return fmt.Errorf("member %s carries no version", member.Name)
		}
		if member.Version != "" {
			if _, err := pkgversion.ParseVersion(member.Version); err != nil {
				return fmt.Errorf("member %s version %q: %v", member.Name, member.Version, err)
			}
		}
		if member.Weight < 0 || member.Weight > 2147483647 {
			return fmt.Errorf("member %s weight %d is out of range", member.Name, member.Weight)
		}
		if member.Overlay && member.Kind != KindContext {
			return fmt.Errorf("member %s: only a context member may be an overlay", member.Name)
		}
		for i, requirer := range member.RequiredBy {
			if !identifiers.Valid(requirer) {
				return fmt.Errorf("member %s required_by %q is not a portable identifier", member.Name, requirer)
			}
			if i > 0 && member.RequiredBy[i-1] >= requirer {
				return fmt.Errorf("member %s required_by is not sorted and unique", member.Name)
			}
		}
	}
	if !rootSeen {
		return fmt.Errorf("lock root %s is not a context member", lock.Root)
	}
	if schemaVersion == SchemaVersion5 {
		if err := lock.validateIntegrity(); err != nil {
			return err
		}
		return lock.validateSkillPlan()
	}
	if lock.SkillPlan != nil || lock.SkillPlanSHA256 != "" {
		return fmt.Errorf("profile_skill_plan_invalid: successor fields on legacy lock")
	}
	return lock.validateIntegrity()
}

// Object renders the lock as the JSON-domain value CCJ-1 encodes.
func (lock *Lock) Object() map[string]any {
	schemaVersion, hashVersion := lockVersions(lock)
	members := make([]any, 0, len(lock.Members))
	for _, member := range lock.Members {
		object := map[string]any{
			"kind":    member.Kind,
			"name":    member.Name,
			"weight":  member.Weight,
			"overlay": member.Overlay,
		}
		requiredBy := make([]any, 0, len(member.RequiredBy))
		for _, requirer := range member.RequiredBy {
			requiredBy = append(requiredBy, requirer)
		}
		object["required_by"] = requiredBy
		if member.Source != "" {
			object["source"] = member.Source
		}
		if member.Directory != "" {
			object["directory"] = member.Directory
		}
		if member.Version != "" {
			object["version"] = member.Version
		}
		if member.Commit != "" {
			object["commit"] = member.Commit
		}
		if member.StateHash != "" {
			object["state_sha256"] = member.StateHash
		}
		members = append(members, object)
	}
	object := map[string]any{
		"schema_version": schemaVersion,
		"root":           lock.Root,
		"members":        members,
	}
	if schemaVersion == SchemaVersion2 || hasSettingsCarrier(schemaVersion) {
		object["hash_version"] = hashVersion
	}
	if hasSettingsCarrier(schemaVersion) {
		object["codex_settings"] = map[string]any{}
		object["codex_settings_contributions"] = []any{}
		object["precedence"] = map[string]any{"winner": lock.Precedence.Winner, "placement": lock.Precedence.Placement}
	}
	if schemaVersion == SkillIntegritySchemaVersion {
		entries := make([]any, 0, len(lock.SkillIntegrity))
		for _, entry := range lock.SkillIntegrity {
			entries = append(entries, entry.Object())
		}
		object["skill_integrity"] = entries
		if lock.StartupVerificationLevel != nil {
			object["startup_verification_level"] = *lock.StartupVerificationLevel
		}
	}
	if schemaVersion == SchemaVersion5 {
		object["skill_plan"] = lock.SkillPlan.Object()
		object["skill_plan_sha256"] = lock.SkillPlanSHA256
	}
	return object
}

func lockVersions(lock *Lock) (int, int) {
	schemaVersion := lock.SchemaVersion
	if schemaVersion == 0 {
		schemaVersion = SchemaVersion
		if hashing.WriteVersion() == hashing.VersionV2 {
			schemaVersion = SchemaVersion2
		}
	}
	hashVersion := lock.HashVersion
	if hashVersion == 0 {
		if schemaVersion == SchemaVersion {
			hashVersion = 1
		} else {
			hashVersion = 2
		}
	}
	return schemaVersion, hashVersion
}

// ContentHashVersion returns the framing declared by this lock, including v1
// for legacy carriers. It never infers a reader version from the writer switch.
func (lock *Lock) ContentHashVersion() hashing.Version {
	return hashing.Version(lockHashVersion(lock)) // #nosec G115 -- nonnegative int versions fit uint64; negative versions cannot alias v1 or v2
}

func lockHashVersion(lock *Lock) int {
	_, hashVersion := lockVersions(lock)
	return hashVersion
}

// Canonical returns the CCJ-1 bytes of the lock after validation.
func (lock *Lock) Canonical() ([]byte, error) {
	if err := lock.Validate(); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	payload, err := protocoljson.MarshalCanonical(lock.Object())
	if err != nil {
		return nil, err
	}
	if lock.SchemaVersion == SkillIntegritySchemaVersion && int64(len(payload)) > skillintegrity.MaxBytes {
		return nil, fmt.Errorf("skill_integrity_manifest_invalid: lock6 exceeds evidence budget")
	}
	return payload, nil
}

// Hash returns the lock hash, "sha256:<64 lowercase hex>" over the CCJ-1 bytes.
func (lock *Lock) Hash() (string, error) {
	canonical, err := lock.Canonical()
	if err != nil {
		return "", err
	}
	return HashBytes(canonical), nil
}

// HashBytes hashes already-canonical lock bytes.
func HashBytes(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Parse reads a lock from its bytes under the strict reader discipline.
func Parse(payload []byte) (*Lock, error) {
	if err := integrityInputBudget(payload); err != nil {
		return nil, err
	}
	if err := protocoljson.Validate(payload); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var raw struct {
		StartupVerificationLevel json.RawMessage `json:"startup_verification_level"`
		SkillIntegrity           json.RawMessage `json:"skill_integrity"`
		SkillPlan                json.RawMessage `json:"skill_plan"`
		SkillPlanSHA256          *string         `json:"skill_plan_sha256"`
		SchemaVersion            json.RawMessage `json:"schema_version"`
		HashVersion              json.RawMessage `json:"hash_version"`
		CodexSettings            json.RawMessage `json:"codex_settings"`
		Contributions            json.RawMessage `json:"codex_settings_contributions"`
		Precedence               *Precedence     `json:"precedence"`
		Root                     string          `json:"root"`
		Members                  []struct {
			Kind       string          `json:"kind"`
			Name       string          `json:"name"`
			Source     string          `json:"source"`
			Directory  json.RawMessage `json:"directory"`
			Version    string          `json:"version"`
			Commit     string          `json:"commit"`
			StateHash  string          `json:"state_sha256"`
			Weight     json.RawMessage `json:"weight"`
			RequiredBy []string        `json:"required_by"`
			Overlay    *bool           `json:"overlay"`
		} `json:"members"`
	}
	if err := validateExactJSONKeys(payload, &raw); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	// Parse the JSON token itself: json.Number also accepts quoted digits,
	// which are strings rather than numeric carrier fields in every lock schema.
	schemaVersion, err := strconv.Atoi(string(raw.SchemaVersion))
	if err != nil || (schemaVersion != SchemaVersion && schemaVersion != SchemaVersion2 && schemaVersion != SchemaVersion4 && schemaVersion != SchemaVersion5 && schemaVersion != SkillIntegritySchemaVersion) {
		return nil, fmt.Errorf("invalid lock: schema_version must be %d, %d, %d or %d", SchemaVersion, SchemaVersion2, SchemaVersion4, SchemaVersion5)
	}
	hashVersion := 1
	if schemaVersion == SchemaVersion2 || hasSettingsCarrier(schemaVersion) {
		parsed, parseErr := strconv.Atoi(string(raw.HashVersion))
		if parseErr != nil || parsed != 2 {
			return nil, fmt.Errorf("invalid lock: schema_version %d requires hash_version 2", schemaVersion)
		}
		hashVersion = parsed
	} else if raw.HashVersion != nil {
		return nil, fmt.Errorf("invalid lock: schema_version 1 does not carry hash_version")
	}
	var present map[string]json.RawMessage
	if err := json.Unmarshal(payload, &present); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	lock := &Lock{SchemaVersion: schemaVersion, HashVersion: hashVersion, Root: raw.Root}
	if hasSettingsCarrier(schemaVersion) {
		var settings map[string]any
		var contributions []any
		if json.Unmarshal(raw.CodexSettings, &settings) != nil || settings == nil || len(settings) != 0 || json.Unmarshal(raw.Contributions, &contributions) != nil || contributions == nil || len(contributions) != 0 || raw.Precedence == nil {
			return nil, fmt.Errorf("invalid lock: schema 4 requires empty settings, empty contributions and precedence")
		}
		lock.Precedence = *raw.Precedence
	} else if raw.CodexSettings != nil || raw.Contributions != nil || present["precedence"] != nil {
		return nil, fmt.Errorf("invalid lock: successor fields on legacy schema")
	}
	if schemaVersion == SchemaVersion5 {
		var shapes []map[string]json.RawMessage
		if err := json.Unmarshal(present["members"], &shapes); err != nil {
			return nil, fmt.Errorf("profile_skill_plan_invalid: member shapes: %w", err)
		}
		for _, member := range shapes {
			for _, key := range []string{"source", "commit", "state_sha256", "directory", "version"} {
				if value, ok := member[key]; ok && (bytes.Equal(bytes.TrimSpace(value), []byte("null")) || key == "version" && bytes.Equal(bytes.TrimSpace(value), []byte(`""`))) {
					return nil, fmt.Errorf("profile_skill_plan_invalid: member %s must be a non-null string", key)
				}
			}
			if _, state := member["state_sha256"]; state {
				for _, key := range []string{"source", "commit", "directory"} {
					if _, ok := member[key]; ok {
						return nil, fmt.Errorf("profile_skill_plan_invalid: state member carries %s", key)
					}
				}
			}
		}
	}
	for _, member := range raw.Members {
		weight, err := strconv.ParseInt(string(member.Weight), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid lock: member %s weight: %v", member.Name, err)
		}
		if member.RequiredBy == nil || member.Overlay == nil {
			return nil, fmt.Errorf("invalid lock: member %s lacks required_by or overlay", member.Name)
		}
		var directory string
		if member.Directory != nil {
			if err := json.Unmarshal(member.Directory, &directory); err != nil || ((schemaVersion != SchemaVersion5 || member.Kind != KindSkill || directory != ".") && !identifiers.PortablePath(directory)) {
				return nil, fmt.Errorf("invalid lock: member %s directory must be a portable path", member.Name)
			}
		}
		lock.Members = append(lock.Members, Member{
			Kind: member.Kind, Name: member.Name, Source: member.Source, Directory: directory,
			Version: member.Version, Commit: member.Commit, StateHash: member.StateHash, Weight: weight,
			RequiredBy: member.RequiredBy, Overlay: *member.Overlay,
		})
	}
	_, hasPlan := present["skill_plan"]
	_, hasPlanDigest := present["skill_plan_sha256"]
	if schemaVersion == SchemaVersion5 {
		if raw.SkillPlan == nil || raw.SkillPlanSHA256 == nil {
			return nil, fmt.Errorf("profile_skill_plan_invalid: missing skill plan")
		}
		plan, err := ParseSkillPlan(raw.SkillPlan)
		if err != nil {
			return nil, err
		}
		lock.SkillPlan = plan
		lock.SkillPlanSHA256 = *raw.SkillPlanSHA256
	} else if hasPlan || hasPlanDigest {
		return nil, fmt.Errorf("profile_skill_plan_invalid: successor fields on legacy lock")
	}
	if err := lock.parseIntegrity(raw.StartupVerificationLevel, raw.SkillIntegrity, present); err != nil {
		return nil, err
	}
	if err := lock.Validate(); err != nil {
		return nil, fmt.Errorf("invalid lock: %w", err)
	}
	return lock, nil
}

// Read loads a lock file. The file holds exactly the CCJ-1 bytes, so the
// bytes on disk hash to the lock hash.
func Read(path string) (*Lock, string, error) {
	return ReadWith(path, stateread.ReadRegularFile)
}

// ReadWith reads a lock through the supplied shared regular-file reader.
// The callback seam is used by the manager's production-entry fault tests;
// normal callers use Read and the stateread filesystem boundary.
func ReadWith(path string, readRegularFile func(string) (stateread.File, error)) (*Lock, string, error) {
	result, err := readRegularFile(path) // #nosec G304 -- manager-home path
	if err != nil {
		return nil, "", err
	}
	if result.Kind == stateread.KindAbsent {
		return nil, "", stateread.AbsentError(path)
	}
	payload := result.Bytes
	if err := protocoljson.RequireCanonical(payload); err != nil {
		return nil, "", stateread.UnusableError(path, fmt.Errorf("lock %s: %w", path, err))
	}
	lock, err := Parse(payload)
	if err != nil {
		return nil, "", stateread.UnusableError(path, fmt.Errorf("lock %s: %w", path, err))
	}
	return lock, HashBytes(payload), nil
}

// Write stores the lock's canonical bytes at path atomically and returns the
// lock hash.
func Write(path string, lock *Lock) (string, error) {
	canonical, err := lock.Canonical()
	if err != nil {
		return "", err
	}
	if err := privatedir.MakeAll(filepath.Dir(path)); err != nil {
		return "", err
	}
	tmp, err := privatedir.CreateTemp(filepath.Dir(path), ".lock-*")
	if err != nil {
		return "", err
	}
	if err := privatedir.ValidateFile(tmp.Name()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if _, err := tmp.Write(canonical); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return HashBytes(canonical), nil
}
