package agentapi

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/relux-works/curator-rs/internal/agentquery"
	"github.com/relux-works/curator-rs/internal/config"
	"github.com/relux-works/curator-rs/internal/machineconfig"
)

// ClientGuideOverview returns a concise live host overview line for haligward guide.
func ClientGuideOverview(o ClientOptions) string {
	rt := machineconfig.BuildRuntimeGuide(o.Config, false, o.PathOverride)
	posture := "unconfigured"
	if o.Config != nil {
		posture = fmt.Sprintf("schema_version=%d, security_posture=%s", o.Config.Schema, o.Config.EffectiveSecurityPosture())
	}
	return fmt.Sprintf(
		"Host: `%s/%s` | Config: `%s` (%s) | Enabled runtimes: `%d`.\n"+
			"Everyday read-only discovery uses `haligward q '<dsl>'` (default `--format compact`; `--format json` for JSON) and `haligward q 'schema()'`. "+
			"Machine administration lives in `haligward-configurator guide`.",
		runtime.GOOS, runtime.GOARCH, o.ConfigPath, posture, len(rt.Harnesses),
	)
}

// ConfiguratorGuideOverview returns a live host & config status overview for haligward-configurator guide.
func ConfiguratorGuideOverview(o ConfiguratorOptions) string {
	p := machineconfig.BuildConfiguratorGuide(o.Config, o.ConfigPath, o.PathOverride)
	if !p.Config.Exists {
		return fmt.Sprintf(
			"Host: `%s/%s` | Config: `%s` (exists: `false` — initialize with `haligward init` before applying mutations).\n"+
				"Discover full schemas and mutation contracts via `haligward-configurator q 'schema()'` and `haligward-configurator q 'vocabularies(); knobs()'`.",
			p.Host["os"], p.Host["arch"], p.Config.Path,
		)
	}
	locks := "(none)"
	if len(p.Config.LockedKeys) > 0 {
		locks = strings.Join(p.Config.LockedKeys, ", ")
	}
	return fmt.Sprintf(
		"Host: `%s/%s` | Config: `%s` (schema_version=`%d`, security_posture=`%s`, locked=`%s`) | Runtimes: `%d` configured / `%d` enabled.\n"+
			"Use `haligward-configurator q '<dsl>'` for token-efficient reads, `haligward-configurator m '<dsl>'` for guarded mutations (`--dry-run` to preview, `--confirm` for destructive unsets), and `haligward-configurator q 'schema()'` for live introspection.",
		p.Host["os"], p.Host["arch"], p.Config.Path,
		p.Config.SchemaVersion, p.Config.SecurityPosture, locks,
		p.Summary.Runtimes.ConfiguredCount, p.Summary.Runtimes.EnabledCount,
	)
}

func registerClientGuides(s *agentquery.Schema[map[string]any], o ClientOptions) {
	s.Guide("overview", agentquery.GuideTopic{
		Topic:     "overview",
		Purpose:   "Use haligward's standard Agent-Facing API (`q`, `m`, `schema`, `guide`) for everyday host discovery without hardcoded profile assumptions.",
		WhenToUse: "At session start, before delegating workers, or when inspecting installed profiles and managed environments.",
		Rules: []string{
			"Always query `haligward q 'runtimes()'` dynamically instead of assuming which harnesses or models exist on the current host.",
			"Use `--format compact` (default) for minimal tokens and `--format json` when piping into scripts.",
			"Batch multiple reads in one call with semicolons, e.g. `haligward q 'summary(); runtimes() { minimal }'`.",
			"Route machine configuration changes (credential stores, runtimes, security posture, signers) to `haligward-configurator`.",
		},
		Workflows: []agentquery.GuideWorkflow{
			{
				Name:    "discover-host",
				Trigger: "Before delegating or resolving environments",
				Steps: []string{
					`haligward q 'runtimes()'`,
					`haligward q 'tiers()'`,
					`haligward q 'summary(); profiles() { name current }'`,
				},
			},
		},
		AntiPatterns: []string{
			"Do not hardcode host harness or model lists into portable agent profiles.",
			"Do not parse human CLI help text when `haligward q 'schema()'` provides machine-readable metadata.",
		},
	})

	s.Guide("runtimes", agentquery.GuideTopic{
		Topic:     "runtimes",
		Purpose:   "Discover locally enabled harnesses, binary availability on PATH, allowed models, tier routing, and effective credential stores.",
		WhenToUse: "Before selecting a harness/model for worker delegation or inspecting host capabilities.",
		Rules: []string{
			"Use `{ minimal }`, `{ overview }` (default), or `{ full }` presets, or explicit fields like `{ id binary models }`.",
			"Filter with `enabled=true|false`, `harness=<id>`, `tier=<tier>`, `available=true|false`, or `all=true`.",
		},
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "query-runtimes",
				Steps: []string{
					`haligward q 'runtimes()'`,
					`haligward q 'runtimes(tier=lead) { id binary models }'`,
					`haligward q 'runtimes() { full }' --format json`,
				},
			},
		},
	})

	s.Guide("profiles", agentquery.GuideTopic{
		Topic:     "profiles",
		Purpose:   "List installed profiles, active pointers, and lock hashes; switch everyday profile pointers with `haligward m`.",
		WhenToUse: "Checking installed profiles or switching active profile scope.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "inspect-and-switch-profile",
				Steps: []string{
					`haligward q 'profiles()'`,
					`haligward m 'use_profile(profile=<name>)' --dry-run`,
				},
			},
		},
	})

	s.Guide("environments", agentquery.GuideTopic{
		Topic:     "environments",
		Purpose:   "Inspect materialized managed environment homes, effective credential stores, and isolation posture.",
		WhenToUse: "Verifying managed homes before or after `haligward env resolve <harness> --repair`.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "inspect-environments",
				Steps: []string{
					`haligward q 'environments()'`,
					`haligward q 'environments(profile=<name>) { profile harness exists effective_credential_store }'`,
				},
			},
		},
	})

	s.Guide("sessions", agentquery.GuideTopic{
		Topic:     "sessions",
		Purpose:   "Inspect non-secret metadata for local supervised sessions (execution ID, model selection, input state, goal state).",
		WhenToUse: "Checking active local sessions without reading raw prompt logs or credentials.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "inspect-sessions",
				Steps: []string{
					`haligward q 'sessions()'`,
					`haligward q 'sessions(active=true) { execution model goal_state }'`,
				},
			},
		},
	})
	_ = o
}

func registerConfiguratorGuides(s *agentquery.Schema[map[string]any], o ConfiguratorOptions, currentCfg func() *config.Config) {
	s.Guide("overview", agentquery.GuideTopic{
		Topic:     "overview",
		Purpose:   "Inspect, validate, and safely mutate Haligward machine configuration using the standard Agent-Facing API (`q`, `m`, `schema`, `guide`).",
		WhenToUse: "When an administrator (CTO or Sysadmin) configures host harnesses, credential stores, isolation, security posture, or trust roots.",
		Rules: []string{
			"Start with `haligward-configurator q 'status(); vocabularies()'` or `haligward-configurator q 'schema()'` to inspect live state and allowed enum values.",
			"Preview mutations with `--dry-run`; destructive unsets require `--confirm`.",
			"Never request or print secret build credential blocks (`build_ssh`, `build_https`); they are refused by design.",
			"Respect system-locked keys reported by `status()`.",
		},
		Workflows: []agentquery.GuideWorkflow{
			{
				Name:    "inspect-host-config",
				Trigger: "Before making any machine configuration change",
				Steps: []string{
					`haligward-configurator q 'status(); validate()'`,
					`haligward-configurator q 'runtimes() { overview }; credential_stores()'`,
					`haligward-configurator q 'knobs(group=environments) { name values lockable }'`,
				},
			},
		},
	})

	s.Guide("credential_store", agentquery.GuideTopic{
		Topic:     "credential_store",
		Purpose:   "Configure machine default (`*`) and per-profile credential storage (`native`, `file`, `keychain`) across registered harnesses.",
		WhenToUse: "Selecting keychain vs file-backed credential storage per host OS or profile.",
		Rules: []string{
			"Setting `profile=*` (default) synchronizes `environments.credential_store.*.<harness>` and `runtimes.<harness>.credential_store`.",
			"Per-profile overrides take precedence over machine default (`*`).",
		},
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "configure-credential-store",
				Steps: []string{
					`haligward-configurator q 'credential_stores()'`,
					`haligward-configurator m 'set_credential_store(harness="<harness>", store="keychain")' --dry-run`,
					`haligward-configurator m 'set_credential_store(harness="<harness>", store="keychain")'`,
					`haligward-configurator m 'unset_credential_store(harness="<harness>")' --confirm`,
				},
			},
		},
	})

	s.Guide("runtimes", agentquery.GuideTopic{
		Topic:     "runtimes",
		Purpose:   "Declare locally enabled harnesses, approved models, tier tags (`lead|flagship|heavy|mid|fast`), reasoning levels, and host operational notes.",
		WhenToUse: "Provisioning a host so portable profiles dynamically discover available models via `haligward q 'runtimes()'`.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "configure-runtime",
				Steps: []string{
					`haligward-configurator q 'runtimes(all=true) { id enabled binary_available effective_credential_store }'`,
					`haligward-configurator m 'set_runtime(harness="<harness>", enabled="true", credential_store="keychain", models="model-a:lead,flagship:xhigh|model-b:fast:low", notes="<host note>")'`,
					`haligward-configurator m 'disable_runtime(harness="<harness>")'`,
					`haligward-configurator m 'unset_runtime(harness="<harness>")' --confirm`,
				},
			},
		},
	})

	s.Guide("environments", agentquery.GuideTopic{
		Topic:     "environments",
		Purpose:   "Manage machine environment knobs (`isolation`, `overlays`, `overlays_allowed`, `source_signers`, `require_source_signers`, `mcp_package_allowlist`, `passable_env_names`, `forms`, `permissions`, `native_home`).",
		WhenToUse: "Tuning managed environment isolation, trust allowlists, or overlays.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "manage-env-knobs",
				Steps: []string{
					`haligward-configurator q 'knobs(group=environments)'`,
					`haligward-configurator q 'env()' --format json`,
					`haligward-configurator m 'set_env(knob="isolation.*.<harness>", value="isolated")'`,
					`haligward-configurator m 'unset_env(knob="isolation.*.<harness>")' --confirm`,
				},
			},
		},
	})

	s.Guide("security", agentquery.GuideTopic{
		Topic:     "security",
		Purpose:   "Configure machine security posture (`permissive|hardened`), startup verification level (`1..4`), source signer requirements, and MCP allowlists.",
		WhenToUse: "Hardening a host or verifying system-locked security policies.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "harden-host",
				Steps: []string{
					`haligward-configurator q 'status(); knobs(lockable=true)'`,
					`haligward-configurator m 'set_top(key="security_posture", value="hardened"); set_startup_verification(level="3")' --dry-run`,
				},
			},
		},
	})

	s.Guide("top_level", agentquery.GuideTopic{
		Topic:     "top_level",
		Purpose:   "Read and update approved non-secret top-level machine keys (`security_posture`, `adapter_mode`, `default_agents`, `preferred_locale`, `skills_root`, `allowed_sources`, `audit`, `execution`).",
		WhenToUse: "Updating top-level machine configuration outside `environments` and `runtimes`.",
		Workflows: []agentquery.GuideWorkflow{
			{
				Name: "edit-top-level",
				Steps: []string{
					`haligward-configurator q 'top()'`,
					`haligward-configurator m 'set_top(key="adapter_mode", value="auto")'`,
					`haligward-configurator m 'unset_top(key="adapter_mode")' --confirm`,
				},
			},
		},
		AntiPatterns: []string{
			"Never attempt to read or write `build_ssh` or `build_https` through `top()` / `set_top()`; secret keys are refused.",
		},
	})
	_ = o
	_ = currentCfg
}
