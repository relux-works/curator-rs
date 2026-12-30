package harnessboundary

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/relux-works/curator-rs/internal/harnessapi"
	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

// TestAdapterSurfaceOwnership verifies every registered harness adapter lives
// under internal/harness/<id>, advertises only valid contract capabilities,
// and that all 11 harnessapi.Capability classes map to real Adapter methods.
func TestAdapterSurfaceOwnership(t *testing.T) {
	methods := reflect.TypeOf((*harnessapi.Adapter)(nil)).Elem()
	capabilityMethods := map[harnessapi.Capability][]string{
		harnessapi.ManagedHome:          {"Home", "PlanSeed", "Preflight", "Status", "Drift"},
		harnessapi.InstructionOutput:    {"Instructions"},
		harnessapi.SkillProjection:      {"Skills"},
		harnessapi.NativeSkillDiscovery: {"Skills"},
		harnessapi.MCPInspection:        {"MCP"},
		harnessapi.NativeMCPWrite:       {"MCP", "Preflight"},
		harnessapi.ProjectContextOutput: {"ProjectContext"},
		harnessapi.HomeLease:            {"Capabilities"},
		harnessapi.CredentialMetadata:   {"Credentials"},
		harnessapi.TrustObservation:     {"Trust"},
		harnessapi.ReleaseProbing:       {"ReleaseProbe"},
	}

	if len(capabilityMethods) != 11 {
		t.Fatalf("expected all 11 contract capability classes, got %d", len(capabilityMethods))
	}
	for capKind, names := range capabilityMethods {
		if len(names) == 0 {
			t.Fatalf("unmapped capability %v", capKind)
		}
		for _, method := range names {
			if _, ok := methods.MethodByName(method); !ok {
				t.Fatalf("unknown capability method %s for %v", method, capKind)
			}
		}
	}

	// Independent active-adapter ownership inventory (removing or adding an
	// unregistered adapter in harnessregistry fails this check).
	expectedAdapters := []struct {
		id     harnessapi.ID
		owner  string
		status string
	}{
		{id: "claude_code", owner: "internal/harness/claude_code", status: "partial"},
		{id: "codex_cli", owner: "internal/harness/codex_cli", status: "staged"},
		{id: "cursor", owner: "internal/harness/cursor", status: "staged"},
		{id: "gemini", owner: "internal/harness/gemini", status: "staged"},
		{id: "muse", owner: "internal/harness/muse", status: "staged"},
		{id: "opencode", owner: "internal/harness/opencode", status: "staged"},
		{id: "pi", owner: "internal/harness/pi", status: "staged"},
		{id: "windsurf", owner: "internal/harness/windsurf", status: "staged"},
	}
	adapterOwners := make(map[harnessapi.ID]string, len(expectedAdapters))
	adapterStatuses := make(map[harnessapi.ID]string, len(expectedAdapters))
	seenPaths := map[string]bool{}
	for _, entry := range expectedAdapters {
		wantStatus := "staged"
		if entry.id == "claude_code" {
			wantStatus = "partial"
		}
		if adapterOwners[entry.id] != "" || seenPaths[entry.owner] || entry.owner != "internal/harness/"+string(entry.id) || entry.status != wantStatus {
			t.Fatalf("invalid adapter ownership row %+v", entry)
		}
		adapterOwners[entry.id] = entry.owner
		adapterStatuses[entry.id] = entry.status
		seenPaths[entry.owner] = true
		ownerDir := filepath.Join("..", "..", filepath.FromSlash(entry.owner))
		if info, err := os.Stat(ownerDir); err != nil || !info.IsDir() {
			t.Fatalf("missing adapter package directory %s: %v", ownerDir, err)
		}
	}

	ids := harnessregistry.IDs()
	if len(ids) != len(adapterOwners) {
		t.Fatalf("registered adapter count = %d (%v), want independent inventory count %d", len(ids), ids, len(adapterOwners))
	}
	seen := map[harnessapi.ID]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Fatalf("duplicate adapter ID %s", id)
		}
		seen[id] = true
		if adapterOwners[id] == "" {
			t.Fatalf("registered adapter %s missing from independent ownership inventory", id)
		}
		adapter, err := harnessregistry.Lookup(id)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", id, err)
		}
		caps := adapter.Capabilities().Values()
		if adapterStatuses[id] == "partial" && len(caps) == 0 {
			t.Fatalf("partial adapter %s advertises zero capabilities", id)
		}
		for _, capability := range caps {
			if len(capabilityMethods[capability]) == 0 {
				t.Fatalf("adapter %s advertises unmapped capability %v", id, capability)
			}
		}
	}
	for id := range adapterOwners {
		if !seen[id] {
			t.Fatalf("independent inventory adapter %s missing from harnessregistry.IDs()", id)
		}
	}
}
