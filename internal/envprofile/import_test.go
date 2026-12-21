package envprofile

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/contextstore"
	"github.com/relux-works/curator-rs/internal/envmarker"
)

// Production entry points under test: Import, List. Native homes and the
// global skills surface are pinned through the import seams, so no test
// touches the operator's real homes.

// importSeams pins every detected surface below temporary directories:
// one native home per adapter id and one global skills surface.
type importSeams struct {
	native map[string]string
	global string
}

func pinImportSeams(t *testing.T) importSeams {
	t.Helper()
	seams := importSeams{native: map[string]string{}, global: filepath.Join(t.TempDir(), "global-skills")}
	for _, id := range []string{"claude_code", "codex_cli", "opencode", "pi"} {
		seams.native[id] = filepath.Join(t.TempDir(), id)
	}
	return seams
}

func (s importSeams) options(policy Policy) ImportOptions {
	return ImportOptions{
		Policy: policy,
		NativeHomeOf: func(id string) (string, error) {
			return s.native[id], nil
		},
		GlobalSkillsOf: func() (string, error) {
			return s.global, nil
		},
	}
}

func writeNativeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// seedCurrentDefault records the builtin default as machine current so an
// import installs without attempting activation: the reassembly and lock
// surface without the switch.
func seedCurrentDefault(t *testing.T, home string) {
	t.Helper()
	if err := SetCurrent(home, DefaultProfile); err != nil {
		t.Fatal(err)
	}
}

// TestImportLosslessInstallsThroughPathPipeline drives the production
// Import over one detected root-context file: the profile installs named
// imported at version 1.0.0 through the ordinary path pipeline —
// state-hash pin, strict audit, lock — and the native file is untouched.
func TestImportLosslessInstallsThroughPathPipeline(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	seedCurrentDefault(t, home)
	info, activated, _, err := Import(home, seams.options(Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	if activated {
		t.Fatal("import without --use on a machine with a current profile must not activate")
	}
	if info.Name != "imported" {
		t.Fatalf("profile %q, want imported", info.Name)
	}
	root, ok := info.Lock.RootMember()
	if !ok || root.Version != "1.0.0" {
		t.Fatalf("root %+v, want version 1.0.0", root)
	}
	if root.Name != "imported" {
		t.Fatalf("root %q, want imported", root.Name)
	}
	if len(info.Lock.Members) != 1 {
		t.Fatalf("lock members %+v, want the root alone", info.Lock.Members)
	}
	source, err := readSource(home, "imported")
	if err != nil {
		t.Fatal(err)
	}
	if source.Kind != KindPath || !source.ImportedFromNative {
		t.Fatalf("source %+v, want an imported path record", source)
	}
	if payload, _ := os.ReadFile(filepath.Join(seams.native["claude_code"], "CLAUDE.md")); string(payload) != "hello\n" {
		t.Fatal("the import writes nothing into any native home by itself")
	}
	if _, err := os.Stat(filepath.Join(seams.native["claude_code"], envmarker.Name)); !os.IsNotExist(err) {
		t.Fatal("import without activation writes no marker")
	}
}

// This proves import without --use can register a profile when no runtime is
// installed, while preserving detected native files and leaving current
// markers absent; missing runtimes are warnings only.
func TestImportWithoutUseLeavesNativeHomesAndCurrentUntouched(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "operator context\n")
	beforeHomes := snapshotActivationHomes(t, seams.native)
	beforeCurrent := snapshotActivationTree(t, CurrentFile(home))
	beforeScoped := snapshotActivationTree(t, ScopedDir(home))
	t.Setenv("PATH", t.TempDir())
	info, activated, _, err := Import(home, seams.options(Policy{}))
	if err != nil || activated {
		t.Fatalf("import without --use activated=%t, err=%v", activated, err)
	}
	if got := snapshotActivationHomes(t, seams.native); !reflect.DeepEqual(got, beforeHomes) {
		t.Fatal("import without --use changed a detected native home")
	}
	if got := snapshotActivationTree(t, CurrentFile(home)); !reflect.DeepEqual(got, beforeCurrent) {
		t.Fatal("import without --use wrote a machine current marker")
	}
	if got := snapshotActivationTree(t, ScopedDir(home)); !reflect.DeepEqual(got, beforeScoped) {
		t.Fatal("import without --use wrote scoped current markers")
	}
	if _, err := readSource(home, "imported"); err != nil {
		t.Fatalf("import registration missing: %v", err)
	}
	if _, _, err := readLock(home, "imported"); err != nil {
		t.Fatalf("import lock missing: %v", err)
	}
	if current, err := Current(home); err != nil || current != "" {
		t.Fatalf("import without --use set current=%q, err=%v", current, err)
	}
	if !strings.Contains(strings.Join(info.Warnings, "\n"), "adapter_runtime_missing") ||
		!strings.Contains(strings.Join(info.Warnings, "\n"), "claude_code") {
		t.Fatalf("missing scoped runtimes not reported as warnings: %v", info.Warnings)
	}
}

// This proves import --use refuses a missing selected runtime before it
// creates profile records or alters the detected native inventory.
func TestImportUseMissingRuntimeRefusesBeforeWrites(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "operator context\n")
	beforeHomes := snapshotActivationHomes(t, seams.native)
	beforeManager := snapshotActivationTree(t, home)
	setActivationRuntimes(t, "claude", "codex", "opencode")
	options := seams.options(Policy{})
	options.Use = true
	if _, _, _, err := Import(home, options); err == nil ||
		!strings.Contains(err.Error(), DiagAdapterRuntimeMissing) ||
		!strings.Contains(err.Error(), "adapter pi") || !strings.Contains(err.Error(), "runtime pi") {
		t.Fatalf("import --use missing-runtime error = %v", err)
	}
	if got := snapshotActivationHomes(t, seams.native); !reflect.DeepEqual(got, beforeHomes) {
		t.Fatal("refused import --use changed a detected native home")
	}
	if got := snapshotActivationTree(t, home); !reflect.DeepEqual(got, beforeManager) {
		t.Fatal("refused import --use wrote profile state")
	}
	if _, err := readSource(home, "imported"); err == nil {
		t.Fatal("refused import --use left a registration")
	}
}

// TestImportNormalizesOrdersAndPins drives Import over CRLF/CR root files
// on two adapters: reassembly normalizes to LF with exactly one trailing
// LF, lists modules in ascending environment-identifier order, and stores
// the exact bytes.
func TestImportNormalizesOrdersAndPins(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["codex_cli"], "AGENTS.md", "codex\r\nline\r\n")
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "claude\rline\n\n")
	seedCurrentDefault(t, home)
	info, _, _, err := Import(home, seams.options(Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	member, ok := lockMember(info.Lock, "imported")
	if !ok || member.StateHash == "" {
		t.Fatalf("lock members %+v carry no state pin", info.Lock.Members)
	}
	entry := contextstore.EntryDir(home, "context", "imported", member.StateHash)
	for _, tc := range []struct{ file, want string }{
		{"context/claude_code.md", "claude\nline\n"},
		{"context/codex_cli.md", "codex\nline\n"},
	} {
		payload, err := os.ReadFile(filepath.Join(entry, filepath.FromSlash(tc.file))) // #nosec G304 -- store entry file
		if err != nil || string(payload) != tc.want {
			t.Fatalf("%s = %q, err = %v; want %q", tc.file, payload, err, tc.want)
		}
	}
	manifest, err := os.ReadFile(filepath.Join(entry, "agent-context.json")) // #nosec G304 -- store entry file
	if err != nil {
		t.Fatal(err)
	}
	claude := strings.Index(string(manifest), "claude_code.md")
	codex := strings.Index(string(manifest), "codex_cli.md")
	if claude < 0 || codex < 0 || claude > codex {
		t.Fatalf("modules are not in ascending environment order:\n%s", manifest)
	}
}

// TestNormalizeImportText checks the section 9.6 normalization exactly:
// every CRLF and bare CR becomes LF and the content ends with exactly one
// trailing LF, applied only here — snapshot modules are never normalized.
func TestNormalizeImportText(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"a\r\nb\r\n", "a\nb\n"},
		{"a\rb\r", "a\nb\n"},
		{"a\nb\n\n\n", "a\nb\n"},
		{"a", "a\n"},
		{"", "\n"},
		{"a\rm\nb\r\nc", "a\nm\nb\nc\n"},
	} {
		if got := string(normalizeImportText([]byte(tc.in))); got != tc.want {
			t.Fatalf("normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestImportLossyStopsWithoutConsent drives Import over an unrecoverable
// skills entry: the lossy classification stops with
// environment_import_lossy and the loss list, installing nothing.
func TestImportLossyStopsWithoutConsent(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	skills := filepath.Join(seams.native["claude_code"], "skills", "mystery")
	if err := os.MkdirAll(skills, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skills, "SKILL.md"), []byte("# mystery\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	seedCurrentDefault(t, home)
	_, _, _, err := Import(home, seams.options(Policy{}))
	if err == nil || !strings.Contains(err.Error(), DiagImportLossy) {
		t.Fatalf("err = %v, want %s", err, DiagImportLossy)
	}
	if !strings.Contains(err.Error(), "mystery") {
		t.Fatalf("err = %v, want the loss list naming the entry", err)
	}
	if _, statErr := readSource(home, "imported"); statErr == nil {
		t.Fatal("a stopped import installs nothing")
	}
}

// TestImportLossyProceedsWithConsent drives the same classification with
// the per-operation consent flag: the import proceeds and re-reports the
// loss list as warnings under the same diagnostic.
func TestImportLossyProceedsWithConsent(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	skills := filepath.Join(seams.native["claude_code"], "skills", "mystery")
	if err := os.MkdirAll(skills, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skills, "SKILL.md"), []byte("# mystery\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	seedCurrentDefault(t, home)
	options := seams.options(Policy{})
	options.AllowLossy = true
	info, _, _, err := Import(home, options)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "imported" {
		t.Fatalf("profile %q", info.Name)
	}
	found := false
	for _, warning := range info.Warnings {
		if strings.Contains(warning, DiagImportLossy) && strings.Contains(warning, "mystery") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings %+v re-report no loss list", info.Warnings)
	}
}

// TestImportUnreadableRootIsLoss drives Import over a native root-context
// file that cannot be read: the failed read is always a loss, never an
// absence.
func TestImportUnreadableRootIsLoss(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	root := filepath.Join(seams.native["claude_code"], "CLAUDE.md")
	// The probe below decides: a host that reads through mode 000
	// (superuser, or Windows ACL semantics) skips under the classified
	// host-capability reason instead of asserting untestable behaviour.
	if err := os.Chmod(root, 0o000); err != nil {
		t.Skipf("this environment can read a mode-000 directory: chmod refused: %v", err)
	}
	defer func() { _ = os.Chmod(root, 0o644) }()
	if _, err := os.ReadFile(root); err == nil {
		t.Skip("this environment can read a mode-000 directory; unreadability is untestable here")
	}
	seedCurrentDefault(t, home)
	_, _, _, err := Import(home, seams.options(Policy{}))
	if err == nil || !strings.Contains(err.Error(), DiagImportLossy) {
		t.Fatalf("err = %v, want %s", err, DiagImportLossy)
	}
	if strings.Contains(err.Error(), "never") {
		t.Fatalf("err = %v, a failed read must never report absence", err)
	}
}

// TestImportInvalidUTF8IsLoss drives Import over a native root-context
// file that is not valid UTF-8: normalization is content-preserving, so
// the file is a loss.
func TestImportInvalidUTF8IsLoss(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\xff\n")
	seedCurrentDefault(t, home)
	_, _, _, err := Import(home, seams.options(Policy{}))
	if err == nil || !strings.Contains(err.Error(), DiagImportLossy) {
		t.Fatalf("err = %v, want %s", err, DiagImportLossy)
	}
	if !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("err = %v, want the UTF-8 reason", err)
	}
}

// TestImportPartialActivationKeepsLock drives Import --use on a fresh
// machine whose native home already carries the detected file: the ordinary
// path pipeline keeps its registration and lock, while activation preserves
// the homes the run actually uses — the detected claude home (refused by the
// unmanaged conflict) and the absent codex, opencode, and pi homes that the
// attempt created and the rollback removed again — and the current markers.
// The OK rows of codex_cli, opencode, and pi are the positive control that
// those homes were written before the rollback.
func TestImportPartialActivationKeepsLock(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	t.Setenv("CLAUDE_CONFIG_DIR", seams.native["claude_code"])
	t.Setenv("CODEX_HOME", filepath.Join(t.TempDir(), "codex"))
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(t.TempDir(), "pi"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	// Snapshot the homes the activation resolves through the variables set
	// above, after they are set: these are the homes the run writes to.
	activationHomes := map[string]string{
		"claude_code": os.Getenv("CLAUDE_CONFIG_DIR"),
		"codex_cli":   os.Getenv("CODEX_HOME"),
		"opencode":    filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "opencode"),
		"pi":          os.Getenv("PI_CODING_AGENT_DIR"),
	}
	beforeHomes := snapshotActivationHomes(t, activationHomes)
	for _, id := range []string{"codex_cli", "opencode", "pi"} {
		if beforeHomes[id] != nil {
			t.Fatalf("fixture home %s exists before the import", id)
		}
	}
	beforeCurrent := snapshotActivationTree(t, CurrentFile(home))
	beforeScoped := snapshotActivationTree(t, ScopedDir(home))
	options := seams.options(Policy{})
	options.Use = true
	info, activated, _, err := Import(home, options)
	// The activation stops per entry with the unmanaged conflict and
	// the switch reports the ordinary partial diagnostic.
	if err == nil || !strings.Contains(err.Error(), DiagUsePartial) {
		t.Fatalf("err = %v, want %s", err, DiagUsePartial)
	}
	if activated {
		t.Fatal("a conflicted activation must not report activated")
	}
	written := map[string]bool{}
	for _, result := range info.Activation {
		written[result.Adapter] = result.OK
	}
	if ok, attempted := written["claude_code"]; !attempted || ok {
		t.Fatalf("claude_code must stop on the unmanaged file: %+v", info.Activation)
	}
	for _, id := range []string{"codex_cli", "opencode", "pi"} {
		if !written[id] {
			t.Fatalf("positive control: adapter %s was not written before the rollback: %+v", id, info.Activation)
		}
	}
	if _, err := readSource(home, "imported"); err != nil {
		t.Fatalf("registration did not survive conflicted activation: %v", err)
	}
	if _, _, err := readLock(home, "imported"); err != nil {
		t.Fatalf("lock did not survive conflicted activation: %v", err)
	}
	afterHomes := snapshotActivationHomes(t, activationHomes)
	if differences := activationTreeStateDifferences(beforeHomes["claude_code"], afterHomes["claude_code"]); len(differences) != 0 {
		t.Fatalf("conflicted activation changed the detected native home: %v", differences)
	}
	for _, id := range []string{"codex_cli", "opencode", "pi"} {
		if afterHomes[id] != nil {
			t.Fatalf("rollback left the created %s home in place: %v", id, afterHomes[id])
		}
	}
	if got := snapshotActivationTree(t, CurrentFile(home)); !reflect.DeepEqual(got, beforeCurrent) {
		t.Fatal("conflicted activation changed machine current")
	}
	if got := snapshotActivationTree(t, ScopedDir(home)); !reflect.DeepEqual(got, beforeScoped) {
		t.Fatal("conflicted activation changed scoped currents")
	}
}

// TestImportNameTakenBeforeAnyWrite drives Import with a chosen name that
// is already installed: the import stops with profile_import_name_taken
// before any write, leaving the installed profile alone.
func TestImportNameTakenBeforeAnyWrite(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	source := filepath.Join(t.TempDir(), "source")
	writeManifestPackage(t, source,
		`{"schema_version": 1, "name": "legacy", "version": "1.0.0",`+
			`"context": {"modules": [{"path": "a.md"}]}}`+"\n",
		map[string]string{"a.md": "legacy\n"})
	before, _, _, err := Install(home, InstallOptions{Operand: source, As: "imported"})
	if err != nil {
		t.Fatal(err)
	}
	options := seams.options(Policy{})
	options.As = "imported"
	_, _, _, err = Import(home, options)
	if err == nil || !strings.Contains(err.Error(), DiagImportNameTaken) {
		t.Fatalf("err = %v, want %s", err, DiagImportNameTaken)
	}
	lock, hash, err := readLock(home, "imported")
	if err != nil || hash != before.LockHash || lock.Root != "legacy" {
		t.Fatal("a refused import must leave the installed profile alone")
	}
}

// gitSkillCheckout clones a served skill repository below dir as name with
// the fake network identity as its origin and a clean HEAD, returning the
// resolved commit.
func gitSkillCheckout(t *testing.T, ids *gitIdentities, dir, name, identity string) string {
	t.Helper()
	repo := gitRepo(t, map[string]string{"SKILL.md": "# " + name + "\n"}, "v1.0.0")
	operand := ids.serve(repo, identity)
	entry := filepath.Join(dir, name)
	cmd := exec.Command("git", "clone", repo, entry)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	for _, args := range [][]string{
		{"remote", "set-url", "origin", operand},
		{"config", "user.email", "t@t"},
		{"config", "user.name", "t"},
	} {
		cmd := exec.Command("git", append([]string{"-C", entry}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	out, err := exec.Command("git", "-C", entry, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// TestImportSkillForeignPinnedByRevision drives Import over a skills entry
// kept as a clean git checkout: the entry maps onto one requires.skills
// entry pinned by revision, installs through the path pipeline, and warns
// environment_import_skill_foreign.
func TestImportSkillForeignPinnedByRevision(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	ids := newGitIdentities(t)
	skills := filepath.Join(seams.native["claude_code"], "skills")
	if err := os.MkdirAll(skills, 0o755); err != nil {
		t.Fatal(err)
	}
	commit := gitSkillCheckout(t, ids, skills, "foreign", "https://example.com/skills/foreign")
	seedCurrentDefault(t, home)
	info, _, _, err := Import(home, seams.options(Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	member, ok := lockMember(info.Lock, "foreign")
	if !ok {
		t.Fatalf("lock members %+v carry no imported skill", info.Lock.Members)
	}
	if member.Kind != "skill" || member.Commit != commit || member.Source != "example.com/skills/foreign" {
		t.Fatalf("skill member %+v, want the checkout HEAD pinned", member)
	}
	found := false
	for _, warning := range info.Warnings {
		if strings.Contains(warning, DiagImportSkillForeign) && strings.Contains(warning, "foreign") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings %+v carry no %s", info.Warnings, DiagImportSkillForeign)
	}
}

// TestImportSkillMarkerRecovery drives Import over a skills entry carrying
// a valid install marker: the marker's source identity and resolved commit
// recover the exact declaration pinned by revision.
func TestImportSkillMarkerRecovery(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	ids := newGitIdentities(t)
	repo := gitRepo(t, map[string]string{"SKILL.md": "# marked\n"}, "v1.0.0")
	operand := ids.serve(repo, "https://example.com/skills/marked")
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSpace(string(out))
	entry := filepath.Join(seams.native["claude_code"], "skills", "marked")
	if err := os.MkdirAll(entry, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(entry, "SKILL.md"), []byte("# marked\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("0", 64)
	markerJSON := `{"schema_version": 1, "name": "marked", "source": "skills/marked",` +
		` "ref_kind": "tag", "ref": "v1.0.0", "commit": "` + head + `",` +
		` "content_sha256": "sha256:` + sha + `", "locale": null,` +
		` "agents": [], "commands": [], "dependencies": [], "skill_schema_version": 1,` +
		` "runtime_roots": [], "installed_at": "2026-01-02T15:04:05Z", "files": ["SKILL.md"],` +
		` "git": "` + operand + `"}` + "\n"
	if err := os.WriteFile(filepath.Join(entry, ".csk-install.json"), []byte(markerJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	seedCurrentDefault(t, home)
	info, _, _, err := Import(home, seams.options(Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	member, ok := lockMember(info.Lock, "marked")
	if !ok {
		t.Fatalf("lock members %+v carry no imported skill", info.Lock.Members)
	}
	if member.Kind != "skill" || member.Commit != head || member.Source != "example.com/skills/marked" {
		t.Fatalf("skill member %+v, want the marker's resolved commit pinned", member)
	}
}

// TestImportRecordsImportedFromNative drives Import to an installed lock
// and then takes over the switch: the environment markers record
// imported_from_native and the profile list reports the imported marker.
func TestImportRecordsImportedFromNative(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	seedCurrentDefault(t, home)
	if _, _, _, err := Import(home, seams.options(Policy{})); err != nil {
		t.Fatal(err)
	}
	// The detected file is unmanaged in the fresh native home, so only a
	// takeover switch converges it; the marker then records the import.
	t.Setenv("CLAUDE_CONFIG_DIR", seams.native["claude_code"])
	t.Setenv("CODEX_HOME", filepath.Join(t.TempDir(), "codex"))
	t.Setenv("PI_CODING_AGENT_DIR", filepath.Join(t.TempDir(), "pi"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(t.TempDir(), "xdg"))
	results, err := UseWithPolicy(home, "imported", "", "", false, Policy{Takeover: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		if !result.OK {
			t.Fatalf("%s: %s", result.Adapter, result.Detail)
		}
	}
	marker, err := envmarker.Read(seams.native["claude_code"])
	if err != nil || marker == nil {
		t.Fatalf("marker %v", err)
	}
	if !marker.Profile.ImportedFromNative {
		t.Fatalf("marker %+v records no imported_from_native", marker.Profile)
	}
	if err := marker.Validate(); err != nil {
		t.Fatalf("imported marker invalid: %v", err)
	}
	profiles, err := List(home)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, info := range profiles {
		if info.Name == "imported" {
			found = true
			if !info.Source.ImportedFromNative {
				t.Fatalf("listed source %+v carries no import record", info.Source)
			}
		}
	}
	if !found {
		t.Fatal("imported profile is not listed")
	}
}

// TestImportSkipsManagedRootContext drives the production Import on a
// machine curator already manages: the managed root-context files carry
// the §5.1 generation header and a valid marker, so they are not native
// input (§9.5 inventories unmanaged files) and must be skipped — neither
// detected nor a loss. Without the marker check the import reassembles
// modules each carrying a full generation header.
func TestImportSkipsManagedRootContext(t *testing.T) {
	home := gitFixtureHome(t)
	homes := pinHomes(t)
	installIdleProfile(t, home, "acme")
	managed, err := os.ReadFile(filepath.Join(homes["claude_code"], "CLAUDE.md"))
	if err != nil || !strings.Contains(string(managed), "curator-root-context") {
		t.Fatalf("managed surface lacks the generation header: %q %v", managed, err)
	}
	options := ImportOptions{
		Policy: Policy{},
		NativeHomeOf: func(id string) (string, error) {
			return homes[id], nil
		},
		GlobalSkillsOf: func() (string, error) {
			return t.TempDir(), nil
		},
	}
	seedCurrentDefault(t, home)
	// The managed homes carry markers, so the import must detect no roots.
	// Drive detectNative directly for the precise assertion, then Import
	// for the production path.
	roots, _, losses, detectErr := detectNative(home, options)
	if detectErr != nil {
		t.Fatal(detectErr)
	}
	if len(roots) != 0 {
		t.Fatalf("managed roots detected: %+v", roots)
	}
	for _, loss := range losses {
		if strings.Contains(loss.Path, "CLAUDE.md") || strings.Contains(loss.Path, "AGENTS.md") {
			t.Fatalf("managed surface reported as loss: %+v", loss)
		}
	}
	info, _, _, err := Import(home, options)
	if err != nil {
		t.Fatalf("import over managed homes: %v", err)
	}
	member, ok := lockMember(info.Lock, "imported")
	if !ok || member.StateHash == "" {
		t.Fatalf("lock %+v", info.Lock.Members)
	}
	entry := contextstore.EntryDir(home, "context", "imported", member.StateHash)
	manifest, err := os.ReadFile(filepath.Join(entry, "agent-context.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(manifest), "claude_code.md") || strings.Contains(string(manifest), "codex_cli.md") {
		t.Fatalf("managed surfaces reassembled as native modules:\n%s", manifest)
	}
}

// TestImportDivergentSkillsAreLoss drives the production Import over two
// adapters carrying the same skill name at different commits: the first
// by ascending environment identifier wins the requires.skills entry and
// each dropped declaration joins the loss list, making the import lossy
// (§9.6 one entry per mapping entry; a JSON object cannot hold duplicate
// keys, so the excess mapping entry is an unmappable surface, hence a
// loss). Identical repeats collapse with no loss.
func TestImportDivergentSkillsAreLoss(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	ids := newGitIdentities(t)
	repo := gitRepo(t, map[string]string{"SKILL.md": "# foo v1\n"}, "v1.0.0")
	// Second commit for the divergent checkout.
	cmd := exec.Command("git", "-C", repo, "commit", "--allow-empty", "-m", "two")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("second commit: %v\n%s", err, out)
	}
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD~1").Output()
	if err != nil {
		t.Fatal(err)
	}
	commit1 := strings.TrimSpace(string(out))
	out, err = exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	commit2 := strings.TrimSpace(string(out))
	operand := ids.serve(repo, "https://example.com/skills/foo")
	clone := func(dir, commit string) {
		t.Helper()
		entry := filepath.Join(dir, "skills", "foo")
		if out, err := exec.Command("git", "clone", repo, entry).CombinedOutput(); err != nil {
			t.Fatalf("clone: %v\n%s", err, out)
		}
		for _, args := range [][]string{
			{"remote", "set-url", "origin", operand},
			{"checkout", "-q", commit},
		} {
			if out, err := exec.Command("git", append([]string{"-C", entry}, args...)...).CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
	}
	clone(seams.native["claude_code"], commit1)
	clone(seams.native["codex_cli"], commit2)
	seedCurrentDefault(t, home)
	_, _, _, err = Import(home, seams.options(Policy{}))
	if err == nil || !strings.Contains(err.Error(), DiagImportLossy) {
		t.Fatalf("divergent skills err = %v, want %s", err, DiagImportLossy)
	}
	if !strings.Contains(err.Error(), "foo") {
		t.Fatalf("loss list names no dropped declaration: %v", err)
	}
	options := seams.options(Policy{})
	options.AllowLossy = true
	info, _, _, err := Import(home, options)
	if err != nil {
		t.Fatalf("lossy import under consent: %v", err)
	}
	member, ok := lockMember(info.Lock, "foo")
	if !ok {
		t.Fatalf("lock %+v carries no surviving skill", info.Lock.Members)
	}
	// The ascending identifier wins: claude_code sorts before codex_cli.
	if member.Commit != commit1 {
		t.Fatalf("surviving revision %q, want the first declaration %q", member.Commit, commit1)
	}
	foundLoss, foundForeign := false, false
	for _, warning := range info.Warnings {
		if strings.Contains(warning, DiagImportLossy) && strings.Contains(warning, "foo") {
			foundLoss = true
		}
		if strings.Contains(warning, DiagImportSkillForeign) && strings.Contains(warning, "foo") {
			foundForeign = true
		}
	}
	if !foundLoss {
		t.Fatalf("warnings %+v re-report no loss list", info.Warnings)
	}
	if !foundForeign {
		t.Fatalf("warnings %+v carry no %s", info.Warnings, DiagImportSkillForeign)
	}
}

// TestImportLedgerFailureIsLoss drives the production Import over a skills
// surface whose adapter ledger exists but does not decode: the ledger is
// never treated as absence (§8.4), so the surface contributes no skills
// and the ledger file itself is the loss.
func TestImportLedgerFailureIsLoss(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	skills := filepath.Join(seams.native["claude_code"], "skills", "lonely")
	if err := os.MkdirAll(skills, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skills, "SKILL.md"), []byte("# lonely\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ledger := filepath.Join(seams.native["claude_code"], "skills", ".csk-managed.json")
	if err := os.WriteFile(ledger, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	seedCurrentDefault(t, home)
	_, _, _, ledgerErr := Import(home, seams.options(Policy{}))
	if ledgerErr == nil || !strings.Contains(ledgerErr.Error(), DiagImportLossy) {
		t.Fatalf("corrupt ledger err = %v, want %s", ledgerErr, DiagImportLossy)
	}
	if !strings.Contains(ledgerErr.Error(), ".csk-managed.json") {
		t.Fatalf("loss list names no ledger: %v", ledgerErr)
	}
}

// TestImportAbsentMarkerDetectsNative drives the production Import over a
// native home with no marker file: absence is not a failed read (§8.4), so
// the root-context file is detected as native input and the lossless
// import installs it.
func TestImportAbsentMarkerDetectsNative(t *testing.T) {
	home := gitFixtureHome(t)
	pinHomes(t)
	seams := pinImportSeams(t)
	writeNativeFile(t, seams.native["claude_code"], "CLAUDE.md", "hello\n")
	seedCurrentDefault(t, home)
	roots, _, losses, detectErr := detectNative(home, seams.options(Policy{}))
	if detectErr != nil {
		t.Fatal(detectErr)
	}
	if len(losses) != 0 {
		t.Fatalf("absent marker reported losses: %+v", losses)
	}
	if len(roots) != 1 || roots[0].envID != "claude_code" {
		t.Fatalf("absent marker roots = %+v, want the one native surface", roots)
	}
	if _, _, _, err := Import(home, seams.options(Policy{})); err != nil {
		t.Fatalf("lossless import over an absent marker: %v", err)
	}
}

// TestImportCorruptMarkerIsLoss drives the production Import on a machine
// curator manages where one adapter's marker no longer decodes: the failed
// read is never absence (§8.4), so the managed root-context file — which
// carries a full §5.1 generation header — is neither detected as native
// nor silently dropped. The marker file itself joins the loss list and the
// consent gate stops the import.
func TestImportCorruptMarkerIsLoss(t *testing.T) {
	home := gitFixtureHome(t)
	homes := pinHomes(t)
	installIdleProfile(t, home, "acme")
	marker := filepath.Join(homes["claude_code"], envmarker.Name)
	if _, err := os.ReadFile(marker); err != nil {
		t.Fatalf("managed home carries no marker: %v", err)
	}
	if err := os.WriteFile(marker, []byte("not json at all"), 0o644); err != nil {
		t.Fatal(err)
	}
	options := ImportOptions{
		Policy: Policy{},
		NativeHomeOf: func(id string) (string, error) {
			return homes[id], nil
		},
		GlobalSkillsOf: func() (string, error) {
			return t.TempDir(), nil
		},
	}
	seedCurrentDefault(t, home)
	roots, _, losses, detectErr := detectNative(home, options)
	if detectErr != nil {
		t.Fatal(detectErr)
	}
	if len(roots) != 0 {
		t.Fatalf("corrupt-marker roots detected: %+v", roots)
	}
	found := false
	for _, loss := range losses {
		if loss.Path == marker {
			found = true
		}
		if strings.Contains(loss.Path, "CLAUDE.md") || strings.Contains(loss.Path, "AGENTS.md") {
			t.Fatalf("managed surface reported as a root loss: %+v", loss)
		}
	}
	if !found {
		t.Fatalf("marker file names no loss: %+v", losses)
	}
	_, _, _, err := Import(home, options)
	if err == nil || !strings.Contains(err.Error(), DiagImportLossy) {
		t.Fatalf("corrupt marker err = %v, want %s", err, DiagImportLossy)
	}
	if !strings.Contains(err.Error(), envmarker.Name) {
		t.Fatalf("loss list names no marker: %v", err)
	}
	// Under explicit consent the import proceeds, but the managed root is
	// still never reassembled as a native module.
	options.AllowLossy = true
	info, _, _, err := Import(home, options)
	if err != nil {
		t.Fatalf("lossy import under consent: %v", err)
	}
	member, ok := lockMember(info.Lock, "imported")
	if !ok || member.StateHash == "" {
		t.Fatalf("lock %+v", info.Lock.Members)
	}
	entry := contextstore.EntryDir(home, "context", "imported", member.StateHash)
	manifest, err := os.ReadFile(filepath.Join(entry, "agent-context.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(manifest), "claude_code.md") {
		t.Fatalf("corrupt-marker root reassembled as a native module:\n%s", manifest)
	}
}

// TestImportUnreadableMarkerIsLoss drives the production Import on a
// managed machine where one adapter's marker cannot be read: like the
// corrupt marker, the failed read is a loss naming the marker file, never
// absence and never a silent drop.
func TestImportUnreadableMarkerIsLoss(t *testing.T) {
	home := gitFixtureHome(t)
	homes := pinHomes(t)
	installIdleProfile(t, home, "acme")
	marker := filepath.Join(homes["claude_code"], envmarker.Name)
	if err := os.Chmod(marker, 0o000); err != nil {
		t.Skipf("this environment can read a mode-000 file: chmod refused: %v", err)
	}
	defer func() { _ = os.Chmod(marker, 0o644) }()
	if _, err := os.ReadFile(marker); err == nil {
		t.Skip("this environment can read a mode-000 file; unreadability is untestable here")
	}
	options := ImportOptions{
		Policy: Policy{},
		NativeHomeOf: func(id string) (string, error) {
			return homes[id], nil
		},
		GlobalSkillsOf: func() (string, error) {
			return t.TempDir(), nil
		},
	}
	seedCurrentDefault(t, home)
	roots, _, losses, detectErr := detectNative(home, options)
	if detectErr != nil {
		t.Fatal(detectErr)
	}
	if len(roots) != 0 {
		t.Fatalf("unreadable-marker roots detected: %+v", roots)
	}
	found := false
	for _, loss := range losses {
		if loss.Path == marker {
			found = true
		}
	}
	if !found {
		t.Fatalf("marker file names no loss: %+v", losses)
	}
	_, _, _, err := Import(home, options)
	if err == nil || !strings.Contains(err.Error(), DiagImportLossy) {
		t.Fatalf("unreadable marker err = %v, want %s", err, DiagImportLossy)
	}
	if !strings.Contains(err.Error(), envmarker.Name) {
		t.Fatalf("loss list names no marker: %v", err)
	}
}
