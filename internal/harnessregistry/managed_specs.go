package harnessregistry

import (
	"github.com/relux-works/curator-rs/internal/harness/antigravity"
	"github.com/relux-works/curator-rs/internal/harness/kimi_code"
	"github.com/relux-works/curator-rs/internal/harnessapi"
)

// ManagedHomeSpecs returns the pure adapter-owned managed-home specifications
// admitted beyond the frozen legacy parity set.
func ManagedHomeSpecs() []harnessapi.ManagedHomeSpec {
	return []harnessapi.ManagedHomeSpec{
		antigravity.ManagedHomeSpec(),
		kimi_code.ManagedHomeSpec(),
	}
}

// ManagedHomeFlag returns the CLI flag used to relocate the managed home for a
// flag-transported harness, derived from its registered ManagedHomeSpec.
func ManagedHomeFlag(id harnessapi.ID) string {
	canonical := string(CanonicalID(id))
	for _, spec := range ManagedHomeSpecs() {
		if spec.ID == canonical || (spec.Alias != "" && spec.Alias == string(id)) {
			return spec.HomeFlag
		}
	}
	return ""
}
