package machineconfig

import (
	"fmt"
	"strings"

	"github.com/relux-works/curator-rs/internal/config"
)

func buildKnobCatalog() map[string][]GuideKnobSpec {
	return map[string][]GuideKnobSpec{
		"top_level": {
			{Name: "security_posture", Values: "permissive | hardened", Lockable: config.LockableKeys["security_posture"], Description: "Machine security posture (promotes schema 1 -> 2)."},
			{Name: "adapter_mode", Values: "auto | symlink | copy", Lockable: false, Description: "Skill projection link mode."},
			{Name: "default_agents", Values: "JSON string[]", Lockable: false, Description: "Default target agents for project sync."},
			{Name: "preferred_locale", Values: "BCP-47 tag", Lockable: false, Description: "Preferred CLI locale."},
			{Name: "skills_root", Values: "directory path", Lockable: false, Description: "Root directory for managed skill checkouts."},
			{Name: "allowed_sources", Values: "JSON string[]", Lockable: config.LockableKeys["allowed_sources"], Description: "Permitted remote source allowlist."},
			{Name: "disable_builtin_registries", Values: "bool", Lockable: config.LockableKeys["disable_builtin_registries"], Description: "Disable built-in audit registries."},
			{Name: "audit", Values: "JSON object", Lockable: config.LockableKeys["audit"], Description: "Audit policy and backend settings."},
			{Name: "audit_registries", Values: "JSON array", Lockable: config.LockableKeys["audit_registries"], Description: "Additional trusted audit registries."},
			{Name: "execution", Values: "JSON object", Lockable: false, Description: "Manager assurance execution policy."},
			{Name: "script_interpreters", Values: "JSON object", Lockable: false, Description: "Pinned script interpreter executables."},
			{Name: "script_diagnostics_dir", Values: "directory path", Lockable: false, Description: "Diagnostics output path for script worker."},
			{Name: "worktree_alias_pattern", Values: "string template", Lockable: false, Description: "Alias template for worktree registration."},
		},
		"environments": {
			{Name: "credential_store.<harness>", Values: "native | file | keychain", Lockable: false, Description: "Machine default credential store (* scope); syncs runtimes.<harness>."},
			{Name: "credential_store.<profile>.<harness>", Values: "native | file | keychain", Lockable: false, Description: "Per-profile credential store override."},
			{Name: "isolation.<profile>.<harness>", Values: "shared | isolated", Lockable: config.LockableKeys["environments.isolation"], Description: "Managed home isolation mode."},
			{Name: "overlays.<profile>", Values: "JSON array", Lockable: false, Description: "Machine-assigned context overlays for a profile."},
			{Name: "overlays_allowed", Values: "bool", Lockable: config.LockableKeys["environments.overlays_allowed"], Description: "Allow machine overlays during profile composition."},
			{Name: "source_signers.<source>", Values: "JSON signer[]", Lockable: config.LockableKeys["environments.source_signers"], Description: "Trusted SSH/OpenPGP signers per canonical source."},
			{Name: "require_source_signers", Values: "bool", Lockable: config.LockableKeys["environments.require_source_signers"], Description: "Require configured signers on Git sources."},
			{Name: "mcp_package_allowlist", Values: "JSON string[]", Lockable: config.LockableKeys["environments.mcp_package_allowlist"], Description: "Permitted MCP package identifiers."},
			{Name: "passable_env_names", Values: "JSON string[] | null", Lockable: config.LockableKeys["environments.passable_env_names"], Description: "Allowlisted environment variables for pass-through."},
			{Name: "forms.<harness>", Values: "monolithic | referenced", Lockable: false, Description: "Root-context projection form."},
			{Name: "permissions.<profile>", Values: "string mode", Lockable: config.LockableKeys["environments.permissions"], Description: "Profile permission mode."},
			{Name: "transitive_system_modules", Values: "drop | error", Lockable: config.LockableKeys["environments.transitive_system_modules"], Description: "Admission policy for transitive system modules."},
			{Name: "provider_directories", Values: "JSON string[]", Lockable: config.LockableKeys["environments.provider_directories"], Description: "Additional trusted provider search directories."},
			{Name: "native_home.<harness>", Values: "absolute path", Lockable: false, Description: "Private sidecar binding to native harness home."},
		},
		"runtimes": {
			{Name: "enabled", Values: "bool (--enabled | --disabled)", Lockable: false, Description: "Whether this harness is available for delegation on this host."},
			{Name: "binary", Values: "executable name/path", Lockable: false, Description: "Override default probed binary name."},
			{Name: "adapter", Values: "adapter name", Lockable: false, Description: "Adapter identifier (defaults to harness id)."},
			{Name: "credential_store", Values: "native | file | keychain", Lockable: false, Description: "Synced machine default credential store."},
			{Name: "allowed_models", Values: "<id>[:<tiers>[:<reasoning>]]", Lockable: false, Description: "Approved models with optional tier and reasoning tags."},
			{Name: "notes", Values: "bounded text (<=1024)", Lockable: false, Description: "Host-specific operational guidance for agents."},
		},
	}
}

func buildGuideExamples() []string {
	return []string{
		"haligward-configurator guide --json",
		"haligward-configurator validate --json",
		"haligward-configurator show --json",
		"haligward-configurator env set credential_store.<harness> keychain",
		"haligward-configurator env set credential_store.<profile>.<harness> file",
		"haligward-configurator runtime set <harness> --enabled --credential-store keychain --model \"<model-id>:lead,flagship:xhigh\" --notes \"<host note>\"",
		"haligward-configurator runtime enable <harness>",
		"haligward-configurator runtime disable <harness>",
		"haligward-configurator runtime unset <harness>",
		"haligward-configurator set security_posture hardened",
		"haligward-configurator env set isolation.<profile>.<harness> isolated",
		"haligward-configurator env set require_source_signers true",
		"haligward-configurator env set mcp_package_allowlist '[\"pkg-a\"]'",
		"haligward-configurator startup-verification --level 3",
	}
}

// FormatConfiguratorGuideMarkdown renders a compact, self-describing Markdown guide.
func FormatConfiguratorGuideMarkdown(p ConfiguratorGuidePayload) string {
	var b strings.Builder
	b.WriteString("# Haligward Configurator Guide\n\n")
	fmt.Fprintf(&b, "- **Host:** `%s/%s`\n", p.Host["os"], p.Host["arch"])
	fmt.Fprintf(&b, "- **Config Path:** `%s` (exists: `%t`)\n", p.Config.Path, p.Config.Exists)
	if !p.Config.Exists {
		b.WriteString("- **Status:** No machine configuration exists yet. Initialize with `haligward init` before applying mutations.\n")
	} else {
		fmt.Fprintf(&b, "- **Schema Version:** `%d` | **Security Posture:** `%s`\n", p.Config.SchemaVersion, p.Config.SecurityPosture)
		if p.Config.SystemConfigPath != "" {
			fmt.Fprintf(&b, "- **System Config:** `%s` (locked keys: `%s`)\n", p.Config.SystemConfigPath, strings.Join(p.Config.LockedKeys, ", "))
		} else {
			b.WriteString("- **Locked Keys:** (none)\n")
		}
	}

	b.WriteString("\n## Live Machine Summary\n\n")
	fmt.Fprintf(&b, "- **Runtimes:** `%d` configured, `%d` enabled\n", p.Summary.Runtimes.ConfiguredCount, p.Summary.Runtimes.EnabledCount)
	if len(p.Summary.Runtimes.EnabledHarnesses) > 0 {
		for _, h := range p.Summary.Runtimes.EnabledHarnesses {
			mods := make([]string, 0, len(h.AllowedModels))
			for _, m := range h.AllowedModels {
				mods = append(mods, m.ID)
			}
			modStr := "(none)"
			if len(mods) > 0 {
				modStr = strings.Join(mods, ", ")
			}
			fmt.Fprintf(&b, "  - `%s`: binary=`%s` (available=`%t`), store=`%s` (effective=`%s`), models=`%s`\n", h.ID, h.Binary, h.BinaryAvailable, h.CredentialStore, h.EffectiveCredentialStore, modStr)
		}
	}
	if len(p.Summary.CredentialStore) > 0 {
		profiles := sortedMapKeys(p.Summary.CredentialStore)
		parts := []string{}
		for _, prof := range profiles {
			ids := sortedMapKeys(p.Summary.CredentialStore[prof])
			for _, id := range ids {
				parts = append(parts, fmt.Sprintf("%s.%s=%s", prof, id, p.Summary.CredentialStore[prof][id]))
			}
		}
		fmt.Fprintf(&b, "- **Credential Stores:** `%s`\n", strings.Join(parts, ", "))
	} else {
		b.WriteString("- **Credential Stores:** (default native)\n")
	}
	fmt.Fprintf(&b, "- **Environments:** overlays_allowed=`%t`, require_source_signers=`%t`, source_signers=`%d`, mcp_allowlist=`%d`, transitive_system_modules=`%s`, passable_env_names=`%s`\n",
		p.Summary.Environments.OverlaysAllowed,
		p.Summary.Environments.RequireSourceSigners,
		p.Summary.Environments.SourceSignersCount,
		p.Summary.Environments.MCPPackageAllowlistLen,
		p.Summary.Environments.TransitiveSystemModules,
		p.Summary.Environments.PassableEnvNamesMode,
	)

	b.WriteString("\n## Registered Harnesses & Closed Vocabularies\n\n")
	b.WriteString("| Harness | Alias | Default Binary | Native Effective Store (this OS) |\n|---|---|---|---|\n")
	for _, h := range p.Vocabularies.Harnesses {
		alias := h.Alias
		if alias == "" {
			alias = "-"
		}
		bin := h.DefaultBinary
		if bin == "" {
			bin = "-"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` |\n", h.ID, alias, bin, h.NativeEffectiveCredentialStore)
	}
	fmt.Fprintf(&b, "\n- **credential_stores:** `%s`\n", strings.Join(p.Vocabularies.CredentialStores, "`, `"))
	fmt.Fprintf(&b, "- **runtime_tiers:** `%s`\n", strings.Join(p.Vocabularies.RuntimeTiers, "`, `"))
	fmt.Fprintf(&b, "- **runtime_reasoning:** `%s`\n", strings.Join(p.Vocabularies.RuntimeReasoning, "`, `"))
	fmt.Fprintf(&b, "- **security_postures:** `%s`\n", strings.Join(p.Vocabularies.SecurityPostures, "`, `"))
	fmt.Fprintf(&b, "- **adapter_modes:** `%s`\n", strings.Join(p.Vocabularies.AdapterModes, "`, `"))
	fmt.Fprintf(&b, "- **isolation_modes:** `%s`\n", strings.Join(p.Vocabularies.IsolationModes, "`, `"))
	fmt.Fprintf(&b, "- **transitive_system_modules:** `%s`\n", strings.Join(p.Vocabularies.TransitiveSystemModules, "`, `"))

	b.WriteString("\n## Configurable Knobs\n\n")
	for _, group := range []string{"top_level", "environments", "runtimes"} {
		fmt.Fprintf(&b, "### `%s`\n\n| Knob | Values | Lockable | Description |\n|---|---|---:|---|\n", group)
		for _, k := range p.Knobs[group] {
			fmt.Fprintf(&b, "| `%s` | `%s` | %t | %s |\n", k.Name, k.Values, k.Lockable, k.Description)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Mutation & Inspection Examples\n\n```sh\n")
	for _, ex := range p.Examples {
		b.WriteString(ex + "\n")
	}
	b.WriteString("```\n")
	return b.String()
}
