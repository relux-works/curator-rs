// Package harnessregistry owns Haligward's closed harness descriptor catalog.
package harnessregistry

import (
	"github.com/relux-works/curator-rs/internal/harness/antigravity"
	"github.com/relux-works/curator-rs/internal/harness/claude_code"
	"github.com/relux-works/curator-rs/internal/harness/codex_cli"
	"github.com/relux-works/curator-rs/internal/harness/cursor"
	"github.com/relux-works/curator-rs/internal/harness/gemini"
	"github.com/relux-works/curator-rs/internal/harness/kimi_code"
	"github.com/relux-works/curator-rs/internal/harness/muse"
	"github.com/relux-works/curator-rs/internal/harness/opencode"
	"github.com/relux-works/curator-rs/internal/harness/pi"
	"github.com/relux-works/curator-rs/internal/harness/windsurf"
	"github.com/relux-works/curator-rs/internal/harnessapi"
)

// DefaultID retains the canonical default harness identifier.
const DefaultID harnessapi.ID = codex_cli.ID

type registration struct {
	id           harnessapi.ID
	version      harnessapi.APIVersion
	capabilities harnessapi.CapabilitySet
	constructor  func() harnessapi.Adapter
	probe        harnessapi.ProbeSpec
	hasProbe     bool
}

func probing() harnessapi.CapabilitySet {
	set, _ := harnessapi.NewCapabilitySet(harnessapi.ReleaseProbing)
	return set
}

func skillAndMCPInspection() harnessapi.CapabilitySet {
	set, _ := harnessapi.NewCapabilitySet(harnessapi.SkillProjection, harnessapi.MCPInspection)
	return set
}

func nativeSkillsAndMCPInspection() harnessapi.CapabilitySet {
	set, _ := harnessapi.NewCapabilitySet(harnessapi.NativeSkillDiscovery, harnessapi.MCPInspection)
	return set
}

var entries = [...]registration{
	{id: claude_code.ID, version: 1, capabilities: claude_code.New().Capabilities(), constructor: claude_code.New, probe: harnessapi.NewProbeSpec("claude", []string{"--version"}, harnessapi.ProbeTimeoutV1, nil), hasProbe: true},
	{id: codex_cli.ID, version: 1, capabilities: probing(), constructor: codex_cli.New, probe: harnessapi.NewProbeSpec("codex", []string{"--version"}, harnessapi.ProbeTimeoutV1, nil), hasProbe: true},
	{id: cursor.ID, version: 1, capabilities: skillAndMCPInspection(), constructor: cursor.New, probe: harnessapi.ProbeSpec{}, hasProbe: false},
	{id: gemini.ID, version: 1, capabilities: gemini.Capabilities(), constructor: gemini.New, probe: harnessapi.ProbeSpec{}, hasProbe: false},
	{id: muse.ID, version: 1, capabilities: probing(), constructor: muse.New, probe: harnessapi.NewProbeSpec("muse", []string{"--version"}, harnessapi.ProbeTimeoutV1, nil), hasProbe: true},
	{id: opencode.ID, version: 1, capabilities: probing(), constructor: opencode.New, probe: harnessapi.NewProbeSpec("opencode", []string{"--version"}, harnessapi.ProbeTimeoutV1, nil), hasProbe: true},
	{id: pi.ID, version: 1, capabilities: probing(), constructor: pi.New, probe: harnessapi.NewProbeSpec("pi", []string{"--version"}, harnessapi.ProbeTimeoutV1, nil), hasProbe: true},
	{id: windsurf.ID, version: 1, capabilities: nativeSkillsAndMCPInspection(), constructor: windsurf.New, probe: harnessapi.ProbeSpec{}, hasProbe: false},
}

var canonicalAliases = map[harnessapi.ID]harnessapi.ID{
	"claude": claude_code.ID,
	"codex":  codex_cli.ID,
	"agy":    antigravity.ID,
	"kimi":   kimi_code.ID,
}

// CanonicalID normalizes CLI harness aliases without choosing a fallback.
func CanonicalID(id harnessapi.ID) harnessapi.ID {
	if mapped, ok := canonicalAliases[id]; ok {
		return mapped
	}
	return id
}

// IDs returns an independent list of canonical registrations in static order.
func IDs() []harnessapi.ID {
	ids := make([]harnessapi.ID, len(entries))
	for i, entry := range entries {
		ids[i] = entry.id
	}
	return ids
}

// IDsWithCapability returns the static registrations that declare a capability.
func IDsWithCapability(capability harnessapi.Capability) []harnessapi.ID {
	var ids []harnessapi.ID
	for _, entry := range entries {
		if entry.capabilities.Has(capability) {
			ids = append(ids, entry.id)
		}
	}
	return ids
}

// Lookup returns only a checked static registration or a typed refusal.
func Lookup(id harnessapi.ID) (harnessapi.Adapter, error) {
	id = CanonicalID(id)
	for _, entry := range entries {
		if entry.id == id {
			return Verify(entry.version, entry.id, entry.capabilities, entry.constructor)
		}
	}
	return nil, harnessapi.NewRefusal(harnessapi.UnknownID)
}

// Verify checks registration metadata in refusal order without adding an entry
// to the catalog.
func Verify(version harnessapi.APIVersion, id harnessapi.ID, capabilities harnessapi.CapabilitySet, constructor func() harnessapi.Adapter) (harnessapi.Adapter, error) {
	if version != harnessapi.AdapterAPIVersionV1 {
		return nil, harnessapi.NewRefusal(harnessapi.APIVersionUnsupported)
	}
	if constructor == nil {
		return nil, harnessapi.NewRefusal(harnessapi.RegistryMismatch)
	}
	adapter := constructor()
	if adapter == nil {
		return nil, harnessapi.NewRefusal(harnessapi.RegistryMismatch)
	}
	if adapter.APIVersion() != version {
		return nil, harnessapi.NewRefusal(harnessapi.APIVersionUnsupported)
	}
	if adapter.ID() != id || adapter.Capabilities() != capabilities {
		return nil, harnessapi.NewRefusal(harnessapi.RegistryMismatch)
	}
	return adapter, nil
}

// ProbePolicy returns a defensive copy of the canonical ID's closed probe tuple.
func ProbePolicy(id harnessapi.ID) (harnessapi.ProbeSpec, error) {
	id = CanonicalID(id)
	for _, entry := range entries {
		if entry.id == id {
			if !entry.hasProbe {
				return harnessapi.ProbeSpec{}, harnessapi.NewRefusal(harnessapi.CapabilityUnsupported)
			}
			return harnessapi.NewProbeSpec(entry.probe.ExecutableAlias(), entry.probe.Arguments(), entry.probe.Timeout(), entry.probe.Environment()), nil
		}
	}
	return harnessapi.ProbeSpec{}, harnessapi.NewRefusal(harnessapi.UnknownID)
}
