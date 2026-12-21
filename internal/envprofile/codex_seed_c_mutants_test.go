package envprofile

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relux-works/curator-rs/internal/testtoolchain"
)

// Bounded plants must exit 1 at the intended behavioral assertion. Compilation,
// setup failures and skipped tests do not prove that the gate detects a defect.
// The node plant disables the central authority predicate; removing only a
// redundant entry check must not count as a violation when other guards refuse.
func TestCodexSeedCNarrowingControls(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []struct{ name, file, before, after, pkg, run, fails, message string }{
		{"one-foreign-trust", "internal/envprofile/managed.go", `delete(document, "projects")`, `if projects, ok := document["projects"].(map[string]any); !ok || projects["/foreign-host/synthetic-project"] == nil { delete(document, "projects") }`, "./internal/envprofile", "^TestCodexSeedCSpecCases$/^c-strips-foreign$", "TestCodexSeedCSpecCases/c-strips-foreign", "seed decoded values differ"},
		{"one-nested-array", "internal/envprofile/managed.go", `delete(document, "projects")`, `delete(document, "projects"); if sizes,ok:=document["window_sizes"].([]any);ok&&len(sizes)>0{sizes[0]=int64(81)}`, "./internal/envprofile", "^TestCodexSeedCSpecCases$/^c-preserves-nested-tables-and-arrays$", "TestCodexSeedCSpecCases/c-preserves-nested-tables-and-arrays", "seed decoded values differ"},
		{"unfiltered-comments", "internal/envprofile/managed.go", `if !hasMCP && !hasProjects {`, `if !hasMCP && !hasProjects && !bytes.HasPrefix(payload, []byte("# exact formatting")) {`, "./internal/envprofile", "^TestCodexSeedCPathsAndDeterminism$/^0$", "TestCodexSeedCPathsAndDeterminism/0", "unfiltered bytes changed"},
		{"legacy-B-record-refresh", "internal/envprofile/managed.go", `record.NativeMCPServers = append([]string{}, prior.CodexSeedRecord.NativeMCPServers...)`, `record.NativeMCPServers = append([]string{}, prior.CodexSeedRecord.NativeMCPServers...); if record.Revision == "B" { record.NativeMCPServers = []string{"changed"} }`, "./internal/envprofile", "^TestCodexSeedCLegacyBRepair$", "TestCodexSeedCLegacyBRepair", "legacy B seed or record changed"},
		{"full-carrier-bypass", "internal/envmarker/schema_v7.go", `func validateMarker7(raw []byte) error {`, `func validateMarker7(raw []byte) error { return nil;`, "./internal/envmarker", "^TestMarker7FullCarrier$/^invalid-ref$", "TestMarker7FullCarrier/invalid-ref", "invalid carrier accepted"},
		{"legacy-null-source", "internal/envmarker/envmarker.go", `if _, present := members[name]; present {`, `if _, present := members[name]; present && name != "credential_source" {`, "./internal/envmarker", "^TestMarker7FullCarrier$", "TestMarker7FullCarrier", "invalid carrier accepted"},
		{"C-under-hash1", "internal/envprofile/managed.go", `if prior == nil && adapter.CodexSeedRevision == envregistry.CodexSeedRevisionC && lock.ContentHashVersion() != hashing.VersionV2 {`, `if false && prior == nil && adapter.CodexSeedRevision == envregistry.CodexSeedRevisionC && lock.ContentHashVersion() != hashing.VersionV2 {`, "./internal/envprofile", "^TestCodexSeedCRequiresHash2BeforePublication$", "TestCodexSeedCRequiresHash2BeforePublication", "C hash-v1 writer did not refuse before publication"},
		{"late-seed-refusal", "internal/envprofile/managed.go", `if adapter.CodexSeedRevision == envregistry.CodexSeedRevisionC {`, `if false && adapter.CodexSeedRevision == envregistry.CodexSeedRevisionC {`, "./internal/envprofile", "^TestCodexSeedCSpecCases$/^c-invalid-toml$", "TestCodexSeedCSpecCases/c-invalid-toml", "invalid TOML changed profile lock before refusal"},
		{"node-source-admission", "internal/envauthority/authority.go", `func RequirePerHome(marker *envmarker.Marker) error {`, `func RequirePerHome(marker *envmarker.Marker) error { return nil;`, "./internal/envprofile", "^TestNodeAuthorityBeforeStoreRepair$/^damaged$/^node=true$/^repair=false$", "TestNodeAuthorityBeforeStoreRepair/damaged/node=true/repair=false", "node authority diagnostic"},
		{"close-borrowed-authority-lock", "internal/envprofile/managed.go", "if req.borrowedOperation == nil {\n\t\t\t_ = op.close()\n\t\t}\n\t\treturn nil, op.recoveryRefusal(err)", "if true {\n\t\t\t_ = op.close()\n\t\t}\n\t\treturn nil, op.recoveryRefusal(err)", "./internal/envprofile", "^TestNodeAuthorityKeepsBorrowedRepairLock$/^node=true$", "TestNodeAuthorityKeepsBorrowedRepairLock/node=true", "authority refusal closed the borrowed lock"},
		{"wrapped-node-authority", "internal/envprofile/store_boundary.go", "op, err := req.beginRepairOperation()\n\tif err != nil {\n\t\tif isCredentialRefusal(err) || storeBoundaryRefusal(err) {", "op, err := req.beginRepairOperation()\n\tif err != nil {\n\t\tif storeBoundaryRefusal(err) {", "./internal/envprofile", "^TestNodeAuthorityAtStoreRepairLock$/^damaged$", "TestNodeAuthorityAtStoreRepairLock/damaged", "store lock authority diagnostic"},
		{"node-authority-diagnostic", "internal/envauthority/authority.go", `return fmt.Errorf("%s: node credential source activation is not supported", envregistry.DiagCredentialInjectionUnavailable)`, `return fmt.Errorf("%s: node credential source activation is not supported", envregistry.DiagCredentialUnsupported)`, "./internal/envprofile", "^TestCodexSeedCNodeAuthorityIsNotPerHome$", "TestCodexSeedCNodeAuthorityIsNotPerHome/repair=false", "node activation did not refuse authority"},
		{"node-authority-downgrade", "internal/envauthority/authority.go", `if marker != nil && marker.CredentialSource != nil && marker.CredentialSource.Source != nil {`, `if false && marker != nil && marker.CredentialSource != nil && marker.CredentialSource.Source != nil {`, "./internal/envprofile", "^TestCodexSeedCNodeAuthorityIsNotPerHome$", "TestCodexSeedCNodeAuthorityIsNotPerHome", "node activation did not refuse authority"},

		{"authority-before-lock", "internal/envprofile/lock.go", "// Refuse before even creating mutation-lock state in an existing node home.\n\tif err := envauthority.Validate(home); err != nil {", "// Refuse before even creating mutation-lock state in an existing node home.\n\tif err := envauthority.Validate(home); false && err != nil {", "./internal/envprofile", "^TestOperationAuthorityBeforeLock$/^node=true$", "TestOperationAuthorityBeforeLock/node=true", "node operation diagnostic"},
		{"recovered-authority-next-journal", "internal/transaction/engine.go", "// journal or the caller publishes anything under the recovered marker.\n\t\tif err := envauthority.Validate(engine.home); err != nil {", "// journal or the caller publishes anything under the recovered marker.\n\t\tif err := envauthority.Validate(engine.home); false && err != nil {", "./internal/envprofile", "^TestTransactionRecoveredAuthorityStopsNextJournal$/^node=true$", "TestTransactionRecoveredAuthorityStopsNextJournal/node=true", "recovered authority ran a later journal"},
		{"late-transaction-recovery", "internal/transaction/engine.go", "func (engine *Engine) RecoverWithOutcome(lock HomeLock) (bool, error) {\n\tif err := requireHomeLock(lock); err != nil {\n\t\treturn false, err\n\t}\n\tif err := envauthority.Validate(engine.home); err != nil {", "func (engine *Engine) RecoverWithOutcome(lock HomeLock) (bool, error) {\n\tif err := requireHomeLock(lock); err != nil {\n\t\treturn false, err\n\t}\n\tif err := envauthority.Validate(engine.home); false && err != nil {", "./internal/envprofile", "^TestCredentialAuthorityEntryPoints$/^transaction-recovery$/^node=true$", "TestCredentialAuthorityEntryPoints/transaction-recovery/node=true", "entry authority refusal mutated manager state"},
		{"node-transaction-prepare", "internal/transaction/engine.go", "func (engine *Engine) Prepare(lock HomeLock, plan Plan) (*Journal, error) {\n\tif err := requireHomeLock(lock); err != nil {\n\t\treturn nil, err\n\t}\n\tif err := envauthority.Validate(engine.home); err != nil {", "func (engine *Engine) Prepare(lock HomeLock, plan Plan) (*Journal, error) {\n\tif err := requireHomeLock(lock); err != nil {\n\t\treturn nil, err\n\t}\n\tif err := envauthority.Validate(engine.home); false && err != nil {", "./internal/envprofile", "^TestCredentialAuthorityEntryPoints$/^transaction-prepare$/^node=true$", "TestCredentialAuthorityEntryPoints/transaction-prepare/node=true", "entry authority refusal mutated manager state"},
		{"node-transaction-commit", "internal/transaction/engine.go", "func (engine *Engine) Commit(lock HomeLock, transactionID string) error {\n\tif err := requireHomeLock(lock); err != nil {\n\t\treturn err\n\t}\n\tif err := envauthority.Validate(engine.home); err != nil {", "func (engine *Engine) Commit(lock HomeLock, transactionID string) error {\n\tif err := requireHomeLock(lock); err != nil {\n\t\treturn err\n\t}\n\tif err := envauthority.Validate(engine.home); false && err != nil {", "./internal/envprofile", "^TestCredentialAuthorityEntryPoints$/^transaction-commit$/^node=true$", "TestCredentialAuthorityEntryPoints/transaction-commit/node=true", "entry authority refusal mutated manager state"},
		{"gc-authority-before-lock", "cmd/curator/main.go", "func (c cli) cmdGC() int {\n\tcfg, code := c.loadConfig()\n\tif code != exitOK {\n\t\treturn code\n\t}\n\thome := cfg.Home()\n\tif err := envauthority.Validate(home); err != nil {", "func (c cli) cmdGC() int {\n\tcfg, code := c.loadConfig()\n\tif code != exitOK {\n\t\treturn code\n\t}\n\thome := cfg.Home()\n\tif err := envauthority.Validate(home); false && err != nil {", "./cmd/curator", "^TestGlobalCredentialAuthorityEntries$/^gc-no-intent$/^node$", "TestGlobalCredentialAuthorityEntries/gc-no-intent/node", "global node refusal mutated state"},
	} {
		t.Run(m.name, func(t *testing.T) {
			original := filepath.Join(root, filepath.FromSlash(m.file))
			payload, err := os.ReadFile(original)
			if err != nil {
				t.Fatal(err)
			}
			source := strings.ReplaceAll(string(payload), "\r\n", "\n")
			if strings.Count(source, m.before) != 1 {
				t.Fatal("plant anchor is not unique")
			}
			dir := t.TempDir()
			replacement := filepath.Join(dir, "replacement.go")
			if err := os.WriteFile(replacement, []byte(strings.Replace(source, m.before, m.after, 1)), 0600); err != nil {
				t.Fatal(err)
			}
			overlay, _ := json.Marshal(map[string]any{"Replace": map[string]string{original: replacement}})
			overlayPath := filepath.Join(dir, "overlay.json")
			if err := os.WriteFile(overlayPath, overlay, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(testtoolchain.Go(t), "test", "-overlay", overlayPath, "-count=1", "-timeout=2m", "-v", "-run", m.run, m.pkg)
			cmd.Dir = root
			if m.pkg == "./cmd/curator" {
				// This fixture touches only a synthetic manager home. Reuse the
				// CLI helper contract so a parallel package does not hold its
				// unrelated host-toolchain lock across this bounded child.
				cmd.Env = append(os.Environ(), "CURATOR_TEST_CLI_HELPER=1")
			}
			testtoolchain.InheritHostGOROOTLock(t, cmd)
			output, err := cmd.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 1 || !strings.Contains(string(output), "--- FAIL: "+m.fails+" ") || !strings.Contains(string(output), m.message) {
				t.Fatalf("plant survived or failed for an unintended reason: %v\n%s", err, output)
			}
			t.Logf("expected-red exit 1: %s\n%s", m.fails, output)
		})
	}
}
