package harnessboundary

import (
	"errors"
	"reflect"
	"runtime"
	"testing"

	"github.com/relux-works/curator-rs/internal/harnessapi"
	"github.com/relux-works/curator-rs/internal/harnessregistry"
)

func code(err error) string {
	var refusal harnessapi.Refusal
	if errors.As(err, &refusal) {
		return refusal.Code()
	}
	return ""
}

// Unsupported registration versions refuse before construction; a reported
// version mismatch refuses after metadata only. Correct metadata passes, while
// ID/capability mismatches never return an adapter for an operational call.

// effectSpy counts a successful operation result or a nonzero result paired
// with refusal. Staged refusals must produce neither; the source effect gate
// separately rejects direct filesystem, process, and network effects.
type effectSpy struct{ count int }

func (s *effectSpy) observe(value any, err error) error {
	if err == nil || !reflect.ValueOf(value).IsZero() {
		s.count++
	}
	return err
}

func scopedContext(t *testing.T, scope harnessapi.Scope) harnessapi.Context {
	t.Helper()
	context, err := harnessapi.NewContext(runtime.GOOS, scope, harnessapi.VerifiedRelease{})
	if err != nil {
		t.Fatal(err)
	}
	return context
}

// Every unported method is observed through the same effect spy.
func notPortedResults(t *testing.T, adapter harnessapi.Adapter, effects *effectSpy, capabilities harnessapi.CapabilitySet) []error {
	t.Helper()
	projectContext := scopedContext(t, harnessapi.ProjectScope)
	userContext := scopedContext(t, harnessapi.UserScope)
	s, r := harnessapi.Snapshot{}, harnessapi.Request{}
	var errors []error
	v, err := adapter.ParseReleaseProbe(projectContext, harnessapi.ProbeOutput{})
	errors = append(errors, effects.observe(v, err))
	vh, err := adapter.Home(projectContext)
	errors = append(errors, effects.observe(vh, err))
	vi, err := adapter.Instructions(projectContext, harnessapi.Monolithic)
	errors = append(errors, effects.observe(vi, err))
	if !capabilities.Has(harnessapi.SkillProjection) && !capabilities.Has(harnessapi.NativeSkillDiscovery) {
		vs, err := adapter.Skills(projectContext, harnessapi.ProjectScope)
		errors = append(errors, effects.observe(vs, err))
	}
	vset, err := adapter.Settings(projectContext)
	errors = append(errors, effects.observe(vset, err))
	if !capabilities.Has(harnessapi.MCPInspection) && !capabilities.Has(harnessapi.NativeMCPWrite) {
		vmcp, err := adapter.MCP(userContext, harnessapi.UserScope)
		errors = append(errors, effects.observe(vmcp, err))
	}
	vc, err := adapter.Credentials(projectContext)
	errors = append(errors, effects.observe(vc, err))
	vt, err := adapter.Trust(projectContext)
	errors = append(errors, effects.observe(vt, err))
	vr, err := adapter.Preflight(projectContext, s, r)
	errors = append(errors, effects.observe(vr, err))
	vp, err := adapter.PlanSeed(projectContext, s, r)
	errors = append(errors, effects.observe(vp, err))
	vpc, err := adapter.ProjectContext(projectContext, s, r)
	errors = append(errors, effects.observe(vpc, err))
	vstatus, err := adapter.Status(projectContext, s)
	errors = append(errors, effects.observe(vstatus, err))
	vd, err := adapter.Drift(projectContext, s)
	errors = append(errors, effects.observe(vd, err))
	return errors
}

// Staged capabilities describe implementations, rather than future native
// support. A false operational declaration fails this same conformance check.
func stagedCapabilities(t *testing.T, adapter harnessapi.Adapter) error {
	projectContext := scopedContext(t, harnessapi.ProjectScope)
	userContext := scopedContext(t, harnessapi.UserScope)
	capabilities := adapter.Capabilities()
	for _, capability := range capabilities.Values() {
		switch capability {
		case harnessapi.ReleaseProbing:
		case harnessapi.SkillProjection, harnessapi.NativeSkillDiscovery:
			discovery, err := adapter.Skills(projectContext, harnessapi.ProjectScope)
			if err != nil || discovery.Scope() != harnessapi.ProjectScope {
				return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
			}
			if capability == harnessapi.SkillProjection && (!discovery.Mirror() || discovery.NativeDiscovery()) {
				return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
			}
			if capability == harnessapi.NativeSkillDiscovery && !discovery.NativeDiscovery() {
				return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
			}
		case harnessapi.MCPInspection, harnessapi.NativeMCPWrite:
			channel, err := adapter.MCP(userContext, harnessapi.UserScope)
			if err != nil || !channel.Inspect() {
				return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
			}
			if capability == harnessapi.MCPInspection && channel.Write() {
				return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
			}
			if capability == harnessapi.NativeMCPWrite && !channel.Write() {
				return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
			}
		default:
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
	}
	effects := effectSpy{}
	for _, err := range notPortedResults(t, adapter, &effects, capabilities) {
		if code(err) != harnessapi.OperationNotPorted {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
	}
	if effects.count != 0 {
		return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
	}
	expectedEffects := 0
	if capabilities.Has(harnessapi.NativeSkillDiscovery) || capabilities.Has(harnessapi.SkillProjection) {
		value, err := adapter.Skills(projectContext, harnessapi.ProjectScope)
		if !declaredResult(value, err, true, &effects) {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
		expectedEffects++
	} else {
		value, err := adapter.Skills(projectContext, harnessapi.ProjectScope)
		if !declaredResult(value, err, false, &effects) {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
	}
	if capabilities.Has(harnessapi.MCPInspection) || capabilities.Has(harnessapi.NativeMCPWrite) {
		value, err := adapter.MCP(userContext, harnessapi.UserScope)
		if !declaredResult(value, err, true, &effects) {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
		expectedEffects++
	} else {
		value, err := adapter.MCP(userContext, harnessapi.UserScope)
		if !declaredResult(value, err, false, &effects) {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
	}
	value, err := adapter.ReleaseProbe(projectContext)
	if capabilities.Has(harnessapi.ReleaseProbing) {
		if err != nil || reflect.ValueOf(value).IsZero() {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
		if observeErr := effects.observe(value, nil); observeErr != nil {
			return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
		}
		expectedEffects++
	} else if code(err) != harnessapi.CapabilityUnsupported || !reflect.ValueOf(value).IsZero() {
		return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
	}
	if effects.count != expectedEffects {
		return harnessapi.NewRefusal(harnessapi.RegistryMismatch)
	}
	return nil
}

func declaredResult(value any, err error, declared bool, effects *effectSpy) bool {
	if declared {
		if err != nil || reflect.ValueOf(value).IsZero() {
			return false
		}
		return effects.observe(value, nil) == nil
	}
	return code(err) == harnessapi.OperationNotPorted && reflect.ValueOf(value).IsZero()
}

type falseCapability struct{ harnessapi.Adapter }

func (falseCapability) Capabilities() harnessapi.CapabilitySet {
	set, _ := harnessapi.NewCapabilitySet(harnessapi.ManagedHome)
	return set
}

func TestStagedOperationsAndCapabilities(t *testing.T) {
	var positive effectSpy
	if err := positive.observe(harnessapi.HomeLayout{}, nil); err != nil {
		t.Fatalf("positive effect observation failed: %v", err)
	}
	if positive.count != 1 {
		t.Fatal("effect spy positive control is disconnected")
	}
	for _, id := range harnessregistry.IDs() {
		t.Run(string(id), func(t *testing.T) {
			if id == "claude_code" {
				return
			}
			adapter, err := harnessregistry.Lookup(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := stagedCapabilities(t, adapter); err != nil {
				t.Fatal(err)
			}
			if err := stagedCapabilities(t, falseCapability{adapter}); code(err) != harnessapi.RegistryMismatch {
				t.Fatalf("false claim escaped: %v", err)
			}
		})
	}
}
