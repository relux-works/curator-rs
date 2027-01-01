//! Thin Edition 2024 adapter over the shared policy, storage and provider engines.
#![forbid(unsafe_code)]
mod services;
use curator_core::{
    CoreError, Harness, ProviderRole, evaluate_require_signers, harness_bit,
    harness_effect_allowed, parse_harness_mask,
};
use curator_shell::{
    Result, ShellError,
    agentapi::{AgentApi, ApiOptions, error_value},
    attachments::{AttachmentContext, append_startup_log, check_registered_attachments, empty_snapshot, remove_owned_seat_file, render_degraded_banner, run_seat_attachments, run_seat_attachments_with_loaded},
    config_store::{ConfigPaths, ConfigStore, EffectiveProfileConfig},
    fs_safe::{Observation, atomic_write_file, read_state_observation, restore_file_if_absent},
    gitops::RANGE_PREFIX,
    homes::{CATALOG, HomeMaterializeReport, WorkspaceTrustReport, canonicalize_trusted_workspace, check_workspace_trust_plan, harness_env_spec, harness_launch_env, inspect_managed_homes, plan_antigravity_seat_sync, pre_trust_workspace_with_policy, seat_antigravity_home, sync_antigravity_seat_home, sync_antigravity_seat_home_at},
    launch::{AdmittedSeatDir, HeadlessPlanState, SeatStore, build_launch_compile_request, inspect_headless_plan_at, publish_headless_plan_at, render_drift_report, render_headless_plan, render_runtime_guide, render_runtime_guide_merged},
    mcp_native::McpBatchReport,
    profiles::{FileId, InstallRequest, ManagedEntry, ManagedFileRead, McpAction, PolicyVerifyCache, ProfileError, ProfileManager, SkillExecInput, credential_stores, inspect_managed_entry, isolations, preview_resolve_install_source_effective, read_managed_dir_names, read_managed_file_checked, skill_declaration, source_identity, validate_codex_vendor_skills_dir},
    providers::{ProviderRunner, effective_permissions_policy},
    services::{LifecycleLock, authenticate_operator_home_paths, authenticate_service_registry, open_trusted_user_dir, validate_external_launch_executable},
};
use curator_wire::{
    CredentialBinding, HarnessRef, PluginId, PluginsConfig, PresetName,
    RuntimeGuideRequest, WireError,
    agentquery::OutputFormat,
    context::{FileSelection, QuickValidateExit, SkillFile, SkillFilter, quick_validate},
    ident::{AttachmentSlot, HarnessExt, ProfileId, RepoRelPath, SeatName, ServiceName, provider_role},
    json_ccj,
    knob::{KnobAddress, parse_knob_string},
    plugins::{builtin_vendor_default_auth_env, is_admitted_credential_target, is_forbidden_auth_grant_env},
    providers_wire::{ATTACHMENTS_RESOLVED_PROTOCOL, AttachmentStatus, LaunchSpec, RUNTIME_PROVIDER_PROTOCOL, is_s4_forbidden_env_name, parse_provider_system, parse_provider_system_with_plugins, safe_launch_env_ref, valid_ui_preset},
    skill::SkillInstallMode,
};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "curator\n\
Usage: curator [--home DIR] [--config PATH] [--format compact|json] [--dry-run] [--confirm] COMMAND\n\
  guide | schema | q <dsl> | m <dsl>\n\
  profile install <source> [--as|--name ID] [--directory|--subdir PATH] [--revision|--ref REV | --tag TAG | --range EXPR] [--replace|--force] [--resolve] [--use] [--confirm]\n\
  profile sync [NAME] [--revision|--ref REV | --tag TAG | --range EXPR] [--resolve]\n\
  profile validate-repo <dir> [--json]\n\
  profile list | use NAME | remove NAME [--confirm] | status [NAME] [--check] | compose [NAME] [--harness ID] | graph [NAME]\n\
  profile mcp status|install|repair [NAME] [--env HARNESS,...] [--dry-run]\n\
  env status [--profile NAME] [--check] | resolve [--profile NAME] [--harness ID] [--workspace DIR] [--format compact|json|shell|env]\n\
  env config get|show|set|unset [KNOB] [VALUE]\n\
  runtime guide|list|set|enable|disable|unset [HARNESS] [--binary PATH] [--enabled BOOL] [--credential-store STORE] [--notes TEXT]\n\
  provider list|set|unset|check [ROLE] [--executable PATH] [--args JSON] [--env JSON] [--timeout-seconds N] [--enabled BOOL]\n\
  attachment list|get|set|unset|check|resolve [SLOT] [--executable PATH] [--args JSON] [--allow-env JSON] [--ingress-args JSON] [--timeout-seconds N] [--enabled BOOL]\n\
  service [list|get NAME|set NAME ...|unset NAME --confirm|bind SEAT SVC ...|unbind SEAT [SVC] --confirm] [--dry-run] [--json]\n\
  service <start NAME [ARGS...]|stop NAME|status NAME [ARGS...]> [--json]\n\
  preset [list|get NAME|set NAME (--seats A,B | --seat A [--seat B...]) [--description TEXT]|unset NAME --confirm] [--dry-run] [--json]\n\
  seat list [--preset NAME] [--home DIR] [--json]\n\
  seat sync-config [--seat NAME | NAME] [--profile ROLE] [--home DIR] [--dry-run] [--json]\n\
  seat onboard [--seat NAME | NAME] [--home DIR] [--force] [--dry-run] [--json]\n\
  run HARNESS [--profile NAME] [--model M] [--reasoning R] [--workspace DIR] [--seat NAME] [-- ARGS]\n\
  up [SEAT|--all|--preset NAME] [--fresh] [--restart] [--attach [--ui-theme PRESET]] [--dry-run] [--json]\n\
  down [SEAT|--all|--preset NAME] [--dry-run] [--json] | doctor [--harness ID] [--strict] [--live] | skill check PATH\n\
  skill exec --skill NAME --command CMD [--profile NAME] [--project-root DIR] [--cwd DIR] [--timeout N] [--max-output N] [--env K=V]... [-- ARGS]\n\
  --version, -V | --help, -h | <command> [subcommand] --help\n\
Global options precede COMMAND; profile install/remove also accept --confirm. Replacement and removal require confirmation.\n\
Exit codes: 0 success, 1 validation or --check drift, 2 usage, 3 unavailable/close, 4 refused; run preserves child status.";
fn subcommand_help(command: &str, action: Option<&str>) -> &'static str {
    match (command, action) {
        ("profile", Some("install")) => {
            "Usage: curator profile install <source> [OPTIONS]\n\
Install a signed context/skill profile into the managed store and materialize enabled homes.\n\
Options:\n\
  --as, --name <ID>            Profile alias (defaults to root manifest name)\n\
  --directory, --subdir <PATH> Package subdirectory inside a git repository\n\
  --revision, --ref <REV>      Exact commit OID or refs/{heads,tags}/*\n\
  --tag <TAG>                  Exact git tag (normalized to refs/tags/<TAG>)\n\
  --range <EXPR>               SemVer range or `latest` over version tags, pinned to the exact commit\n\
                               (default: latest; the default branch when the repository has no version tag)\n\
  --replace, --force           Replace an existing installed profile (requires --confirm)\n\
  --resolve                    Verify materialized managed homes have zero drift after install\n\
  --use                        Activate the installed profile as current\n\
  --confirm                    Confirm replacing an existing profile"
        }
        ("profile", Some("sync")) => {
            "Usage: curator profile sync [NAME] [OPTIONS]\n\
Re-fetch, verify signatures, and re-materialize an installed profile (supports metadata.json and legacy source.json).\n\
Options:\n\
  --revision, --ref <REV>      Override commit OID or refs/{heads,tags}/*\n\
  --tag <TAG>                  Override git tag (normalized to refs/tags/<TAG>)\n\
  --range <EXPR>               Override with a SemVer range or `latest`\n\
  --resolve                    Verify materialized managed homes have zero drift after sync"
        }
        ("profile", Some("use")) => {
            "Usage: curator profile use <NAME>\nActivate an installed profile as current."
        }
        ("profile", Some("remove")) => {
            "Usage: curator profile remove <NAME> --confirm\nRemove a non-current installed profile."
        }
        ("profile", Some("list")) => {
            "Usage: curator profile list\nList installed profiles across primary and legacy tiers."
        }
        ("profile", Some("validate-repo")) => {
            "Usage: curator profile validate-repo <dir> [--json]\nValidate an offline profile checkout, catalog parity, portability, and Antigravity render budgets.\nExit codes: 0 valid, 1 findings, 2 usage, 3 checkout unavailable."
        }
        ("profile", Some("status")) => {
            "Usage: curator profile status [NAME] [--check]\nInspect lock integrity and managed home drift; --check exits 1 on drift."
        }
        ("profile", Some("compose")) => {
            "Usage: curator profile compose [NAME] [--harness ID]\nRender the composed root context document of one harness offline."
        }
        ("profile", Some("graph")) => {
            "Usage: curator profile graph [NAME]\nEmit the deterministic lock dependency graph JSON."
        }
        ("profile", Some("mcp")) => {
            "Usage: curator profile mcp <status|install|repair> [NAME] [--env HARNESS,...] [--dry-run]\nInspect, first-install or repair the built-in native MCP entries of the profile's locked\nrequires.mcp servers (allowlist, passable_env_names and forbidden environment names enforced)."
        }
        ("profile", _) => {
            "Usage: curator profile <install|sync|list|use|remove|status|compose|graph|mcp|validate-repo> [OPTIONS]\nRun `curator profile <subcommand> --help` for subcommand details."
        }
        ("env", Some("config")) => {
            "Usage: curator env config <get|show|set|unset> [KNOB] [VALUE]\nInspect or mutate typed environment configuration knobs."
        }
        ("env", Some("resolve")) => {
            "Usage: curator env resolve [--profile NAME] [--harness ID] [--workspace DIR] [--format compact|json|shell|env]\nResolve the verified managed home and its built-in environment bindings for a harness;\nshell prints `export VAR='...'` lines and env prints `VAR=...` lines. --workspace pre-trusts\nexactly that canonical directory in the managed harness config (claude_code .claude.json,\ncodex_cli config.toml); with --dry-run it is only validated. Broad roots, $HOME, its\nancestors, the manager tiers, the managed home and symlinked paths refuse."
        }
        ("env", Some("status")) => {
            "Usage: curator env status [--profile NAME] [--check]\nShow security posture, active profile, source signers, and home drift; --check exits 1 on drift."
        }
        ("env", _) => "Usage: curator env <status|resolve|config> [OPTIONS]",
        ("runtime", _) => {
            "Usage: curator runtime <guide|list|set|enable|disable|unset> [HARNESS] [OPTIONS]"
        }
        ("provider", _) => "Usage: curator provider <list|set|unset|check> [ROLE] [OPTIONS]",
        ("attachment", Some("resolve")) => {
            "Usage: curator attachment resolve [--seat <SEAT> | <SEAT>] [--home DIR] [--dry-run] [--json]\nEvaluate saved seat attachments via host providers, append 0600 key-only startup.log, and emit curator-attachments-resolved/v1 JSON (startup_attachments + host-approved ingress[])."
        }
        ("attachment", _) => {
            "Usage: curator attachment <list|get|set|unset|check|resolve> [SLOT] [--executable PATH] [--args JSON] [--allow-env JSON] [--ingress-args JSON] [--timeout-seconds N] [--enabled BOOL]\nManage and resolve host-bound abstract seat attachment providers (`attachment-provider/v1`, `attachment-ingress/v1`)."
        }
        ("preset", _) => "Usage: curator preset [list|get NAME|set NAME (--seats A,B | --seat A [--seat B...]) [--description TEXT]|unset NAME --confirm] [--dry-run] [--json]\nManage ordered seat presets offline. Setting a preset replaces its entire entry.",
        ("service", _) => curator_shell::SERVICE_HELP,
        ("seat", Some("list")) => "Usage: curator seat list [--preset NAME] [--home DIR] [--json]\nList saved seats or report missing seats in preset order.",
        ("seat", Some("sync-config")) => "Usage: curator seat sync-config [--seat <SEAT> | <SEAT>] [--profile <ROLE>] [--home DIR] [--dry-run] [--json]\nSync a seat's real, zero-symlink Antigravity config/ from its role profile.",
        ("seat", Some("onboard")) => "Usage: curator seat onboard [--seat <SEAT> | <SEAT>] [--home DIR] [--force] [--dry-run] [--json]\nOnboard a saved seat: sync role config (zero-symlink), validate attachments, and materialize missing headless plan.json + 0700 run_lead.sh (never overwrites existing plans unless --force).",
        ("seat", _) => "Usage: curator seat <list|sync-config|onboard> [OPTIONS]\n  list         List saved seats or report missing seats in preset order.\n  sync-config  Sync a seat's real, zero-symlink Antigravity config/ from its role profile.\n  onboard      Sync role config, validate attachments, and materialize missing headless plan.json + 0700 run_lead.sh.\nRun `curator seat <subcommand> --help` for subcommand details.",
        ("run", _) => {
            "Usage: curator run <HARNESS> [--profile NAME] [--model M] [--reasoning R] [--workspace DIR] [--seat NAME] [-- ARGS]\n--workspace is canonicalized, pre-trusted in the managed harness config and used as the child's cwd."
        }
        ("up", _) => {
            "Usage: curator up [SEAT|--all|--preset NAME] [--fresh] [--restart] [--attach [--ui-theme PRESET]] [--dry-run] [--json]\nA preset checks all seats before launching them in order. Use --attach (and optional --ui-theme) only with a single seat.\nAfter a partial --fresh failure, retry without --fresh to keep running seats."
        }
        ("down", _) => {
            "Usage: curator down <SEAT|--all|--preset NAME> [--dry-run] [--json]\nStop target seat(s) cleanly and report bound host services for explicit 'curator service stop NAME'."
        }
        ("doctor", _) => {
            "Usage: curator doctor [--harness ID] [--strict] [--live]\nCheck config health, runtime provider drift, attachments, and session host health; --live runs real launch-compile/env/up smoke checks."
        }
        ("skill", Some("exec")) => {
            "Usage: curator skill exec --skill <NAME> --command <CMD> [--profile NAME] [--project-root DIR] [--cwd DIR]\n  [--timeout N] [--max-output N] [--env K=V]... [-- ARGS]\nRun a command an installed profile grants mode: runtime, through the opt-in providers.skill_runtime.\nThe script, digest and capabilities come from the locked, signature-verified commit; the source is\nre-verified against the live signers, and the interpreter is the operator's script_interpreters pin."
        }
        ("skill", _) => {
            "Usage: curator skill <check PATH | exec --skill NAME --command CMD [OPTIONS] [-- ARGS]>\nValidate an inert skill directory (guards, quick-validate, command diagnostics) or run a granted command."
        }
        ("guide", _) => {
            "Usage: curator guide\nPrint machine configuration guide and agentquery schema."
        }
        ("schema", _) => "Usage: curator schema\nPrint agentquery operations schema.",
        ("q", _) => "Usage: curator q '<dsl>'\nExecute read-only agentquery statements.",
        ("m", _) => {
            "Usage: curator m '<dsl>'\nExecute validated agentquery mutations (use --dry-run / --confirm)."
        }
        _ => HELP,
    }
}
fn is_repo_validation(args: &[String]) -> bool {
    matches!(args, [command, action, ..] if command == "profile" && action == "validate-repo")
}
fn invalid<T>() -> Result<T> {
    Err(WireError::InvalidKnobValue.into())
}
fn invalid_detail<T>(detail: impl Into<String>) -> Result<T> {
    Err(ShellError::from(WireError::InvalidKnobValue).with_detail(detail))
}
fn looks_like_secret(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.contains("ghp_")
        || lower.contains("github_pat_")
        || lower.contains("sk-ant-")
        || lower.contains("sk-proj-")
        || lower.starts_with("sk-")
        || lower.contains("akia")
        || lower.contains("asia")
        || lower.contains("xox")
        || lower.contains("bearer")
        || lower.contains("private")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("password")
        || token.contains("-----BEGIN")
}
fn sanitize_token(token: &str) -> String {
    if looks_like_secret(token)
        || !token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return "[redacted]".into();
    }
    token.chars().take(48).collect()
}
fn clean_banner_field(raw: Option<&str>, fallback: &str, max_chars: usize) -> String {
    let Some(raw) = raw else {
        return fallback.into();
    };
    let mut out = String::new();
    let mut count = 0usize;
    let mut chars = raw.chars().peekable();
    let mut prev_space = true;
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            } else if chars.peek() == Some(&']') {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\x07' {
                        break;
                    }
                    if c == '\x1b' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space && count < max_chars {
                out.push(' ');
                count += 1;
                prev_space = true;
            }
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
        prev_space = false;
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        fallback.into()
    } else {
        trimmed.into()
    }
}
fn render_quarantine_skipped_banner(seat_entry: &Value) -> Option<String> {
    let skipped = seat_entry.get("quarantine_skipped")?.as_object()?;
    let seat_raw = seat_entry.get("seat").and_then(Value::as_str).unwrap_or("");
    let seat_clean = sanitize_token(&clean_banner_field(Some(seat_raw), "", 48));
    let seat = if seat_clean.is_empty() {
        "<unknown>".to_owned()
    } else {
        seat_clean
    };
    let conv = clean_banner_field(skipped.get("conversation_id").and_then(Value::as_str), "<unknown>", 128);
    let reason = clean_banner_field(skipped.get("reason").and_then(Value::as_str), "unknown", 160);
    let at = clean_banner_field(skipped.get("quarantined_at").and_then(Value::as_str), "", 64);
    let meta = if at.is_empty() {
        format!("reason={reason}")
    } else {
        format!("reason={reason}, at={at}")
    };
    Some(format!(
        "[WARN] seat {seat}: skipped resume for quarantined conversation {conv} ({meta}); clear with: curator up {seat} --fresh --attach"
    ))
}
fn profile_error(e: ProfileError) -> ShellError {
    match e {
        ProfileError::Shell(e) => *e,
        // `HW-PARITY-007`: a pipeline refusal is never a usage error (exit 2); same code, exit 4.
        ProfileError::Wire(WireError::InvalidKnobValue) => CoreError::InvalidKnobValue.into(),
        ProfileError::Wire(e) => e.into(),
        ProfileError::Core(e) => e.into(),
        ProfileError::Io(e) => e.into(),
        ProfileError::ConfirmationRequired => ShellError::ConfirmationRequired,
        ProfileError::Invalid(msg) => ShellError::from(CoreError::InvalidKnobValue).with_detail(msg),
        ProfileError::Detail(msg) => ShellError::from(CoreError::InvalidKnobValue).with_detail(msg),
    }
}
fn read(path: &Path) -> Result<Vec<u8>> {
    match read_state_observation(path) {
        Observation::Present(bytes) => Ok(bytes),
        Observation::Absent => Err(CoreError::EvidenceUnavailable.into()),
        Observation::Unavailable(e) => Err(e.into()),
    }
}
struct Cli {
    api: AgentApi,
    config_override: Option<PathBuf>,
    options: ApiOptions,
    args: Vec<String>,
    format_explicit: bool,
    /// Set when the command's value is plain text for the terminal (`env resolve --format shell|env`).
    raw: Cell<bool>,
    /// Set when a subcommand receives a trailing `--json` switch (`up`, `attachment resolve`).
    force_json: Cell<bool>,
    attached_local: Cell<bool>,
    /// Per-invocation in-memory commit/hash verification cache (never persisted across CLI runs).
    policy_cache: RefCell<PolicyVerifyCache>,
}
impl Cli {
    fn parse(input: Vec<String>) -> Result<Self> {
        let mut home = std::env::var_os("HOME").map(PathBuf::from);
        let mut config = None;
        let mut options = ApiOptions::default();
        let mut args = Vec::new();
        let mut seen = BTreeSet::new();
        let mut input = input.into_iter();
        while let Some(arg) = input.next() {
            if arg == "--" {
                args.push(arg);
                args.extend(input);
                break;
            }
            if words("--home --config --format --json --dry-run --confirm", &arg) {
                let key = if arg == "--json" { "--format" } else { &arg };
                if !seen.insert(key.to_owned()) {
                    return Err(WireError::DuplicateArgument.into());
                }
            }
            match arg.as_str() {
                "--home" => {
                    home = Some(PathBuf::from(input.next().ok_or(WireError::InvalidKnobValue)?))
                }
                "--config" => {
                    config = Some(PathBuf::from(input.next().ok_or(WireError::InvalidKnobValue)?))
                }
                "--format" => {
                    options.format = match input.next().as_deref() {
                        Some("compact") => OutputFormat::Compact,
                        Some("json") => OutputFormat::Json,
                        _ => return invalid(),
                    }
                }
                "--json" => options.format = OutputFormat::Json,
                "--dry-run" => options.dry_run = true,
                "--confirm" => options.confirm = true,
                _ => {
                    args.push(arg);
                    args.extend(input);
                    break;
                }
            }
        }
        let (home, raw_home) = if is_repo_validation(&args) {
            (PathBuf::new(), None)
        } else {
            let home = home.ok_or(WireError::ConfigUnavailable)?;
            let raw = if home.is_absolute() { home.clone() } else { std::env::current_dir()?.join(&home) };
            let canonical = curator_shell::fs_safe::validate_home_path(&home)?;
            (canonical, Some(raw))
        };
        let mut paths = ConfigPaths::new(home, config.clone());
        if let Some(raw) = raw_home { paths = paths.with_raw_home(raw); }
        Ok(Self {
            api: AgentApi::new(ConfigStore::new(paths)),
            config_override: config,
            options,
            args,
            format_explicit: seen.contains("--format"),
            raw: Cell::new(false),
            force_json: Cell::new(false),
            attached_local: Cell::new(false),
            policy_cache: RefCell::new(PolicyVerifyCache::default()),
        })
    }
    fn manager(&self) -> ProfileManager {
        let home = &self.api.store.paths.home_dir;
        ProfileManager::new(home.join(".curator")).with_store(self.api.store.clone()).with_native_home(home)
    }
    fn read_manager(&self, name: &str) -> Result<ProfileManager> {
        self.read_manager_from(name, &self.manager())
    }
    fn read_manager_from(&self, name: &str, primary: &ProfileManager) -> Result<ProfileManager> {
        ProfileId::parse(name)?;
        let root = &self.api.store.paths.home_dir;
        for home in [primary.home.clone(), root.join(".haligward"), root.join(".archon")] {
            for kind in ["environments", "profiles"] {
                if exists_no_links(&home.join(kind).join(name))? {
                    return Ok(ProfileManager::new(home));
                }
            }
        }
        Ok(primary.clone())
    }
    fn profile_names(&self) -> Result<Vec<String>> {
        let mut names = BTreeSet::new();
        for tier in [".curator", ".haligward", ".archon"] {
            for kind in ["profiles", "environments"] {
                let root = self.api.store.paths.home_dir.join(tier).join(kind);
                if !exists_no_links(&root)? {
                    continue;
                }
                for entry in fs::read_dir(root)? {
                    let entry = entry?;
                    if !entry.file_type()?.is_dir() {
                        continue;
                    }
                    let name = entry.file_name().into_string().map_err(|_| WireError::InvalidKnobValue)?;
                    ProfileId::parse(&name)?;
                    names.insert(name);
                }
            }
        }
        Ok(names.into_iter().collect())
    }
    fn current_profile(&self) -> Result<Option<String>> {
        for tier in [".curator", ".haligward", ".archon"] {
            let path = self.api.store.paths.home_dir.join(tier).join("current");
            if exists_no_links(&path)? {
                let name =
                    String::from_utf8(read(&path)?).map_err(|_| WireError::InvalidKnobValue)?;
                let name = name.trim();
                ProfileId::parse(name)?;
                return Ok(Some(name.into()));
            }
        }
        Ok(None)
    }
    fn profile_report(&self, name: &str) -> Result<Value> {
        let mask = self.mask()?;
        self.profile_report_with_mask(name, mask)
    }
    fn profile_report_with_mask(&self, name: &str, mask: u32) -> Result<Value> {
        let manager = self.read_manager(name)?;
        if exists_no_links(&manager.home.join("profiles").join(name))? {
            let report = shared(manager.profile_status_with_mask(name, mask))?;
            Ok(
                json!({"name":report.name,"lock_sha256":report.lock_sha256,"ok":clean(&report.homes),"homes":home_values(report.homes)}),
            )
        } else {
            let root = manager.home.join("environments").join(name);
            if !exists_no_links(&root)? {
                return Err(ShellError::from(CoreError::EvidenceUnavailable)
                    .with_detail(format!("profile '{name}' not found")));
            }
            let homes = inspect_managed_homes(&root, mask).map_err(profile_error)?;
            Ok(json!({"name":name,"lock_sha256":null,"ok":clean(&homes),"homes":home_values(homes)}))
        }
    }
    fn runner(&self) -> ProviderRunner {
        ProviderRunner::new(self.api.store.clone())
    }
    fn selected(&self, explicit: Option<&str>) -> Result<Option<String>> {
        let loaded = self.api.store.load_effective()?;
        self.selected_from(explicit, &loaded)
    }
    fn selected_from(
        &self,
        explicit: Option<&str>,
        loaded: &curator_shell::config_store::LoadedConfig,
    ) -> Result<Option<String>> {
        let selected =
            explicit.or_else(|| text(loaded.effective().raw(), "/environments/current_profile"));
        match selected {
            Some(name) => {
                ProfileId::parse(name)?;
                Ok(Some(name.into()))
            }
            None => self.current_profile(),
        }
    }
    fn current(&self, explicit: Option<&str>) -> Result<String> {
        self.selected(explicit)?.ok_or_else(|| WireError::InvalidKnobValue.into())
    }
    fn current_from(
        &self,
        explicit: Option<&str>,
        loaded: &curator_shell::config_store::LoadedConfig,
    ) -> Result<String> {
        self.selected_from(explicit, loaded)?.ok_or_else(|| WireError::InvalidKnobValue.into())
    }
    fn mask_from(effective: &curator_wire::config::MachineConfig) -> u32 {
        CATALOG.into_iter().filter(|h| {
            effective.raw().pointer(&format!("/runtimes/{}/enabled", h.canonical()))
                .and_then(Value::as_bool)
                == Some(true)
        }).fold(0, |mask, h| mask | harness_bit(h))
    }
    fn mask(&self) -> Result<u32> {
        Ok(Self::mask_from(self.api.store.load_effective()?.effective()))
    }
    fn require_harness(&self, h: Harness) -> Result<()> {
        harness_effect_allowed(parse_harness_mask(self.mask()?)?, h).map_err(Into::into)
    }
    fn api_call(&self, op: &str, args: BTreeMap<String, String>) -> Result<Value> {
        let env_json = if op == "set_env" {
            let address = parse_knob_string(args.get("knob").ok_or(WireError::InvalidKnobValue)?)?;
            !matches!(
                address,
                KnobAddress::SecurityPosture
                    | KnobAddress::CurrentProfile
                    | KnobAddress::Permissions { .. }
                    | KnobAddress::Isolation { .. }
                    | KnobAddress::CredentialStoreDefault { .. }
                    | KnobAddress::CredentialStoreProfile { .. }
                    | KnobAddress::NativeHome { .. }
            )
        } else {
            false
        };
        let arguments = args.into_iter().map(|(key, value)| {
            let typed = words("enabled entry args timeout_seconds env allowed_env_keys ingress_args", &key)
                || key == "value" && env_json;
            let value = if typed {
                json_ccj::parse(value.as_bytes())?
            } else {
                json!(value)
            };
            Ok(format!("{key}={value}"))
        }).collect::<Result<Vec<_>>>()?.join(",");
        let mutation = curator_shell::agentapi::is_mutation_op(op)?;
        self.api.execute(&format!("{op}({arguments})"), mutation, self.options)
    }
    fn registry(&self, command: &str, action: &str, tail: &[String]) -> Result<Value> {
        if command == "runtime" && action == "guide" {
            let args = Args::parse(tail, "", "", "offline")?;
            let loaded = self.api.store.load_effective()?;
            let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
            let explicit_rp = loaded.effective().raw().pointer("/providers/runtime_provider").is_some();
            if args.has("offline") || (!explicit_rp && plugins.is_empty()) {
                return Ok(json!(if plugins.is_empty() {
                    render_runtime_guide(loaded.effective())
                } else {
                    render_runtime_guide_merged(loaded.effective(), None, None, None)
                }));
            }
            let runner = self.runner();
            if runner.resolve_loaded(ProviderRole::RuntimeProvider, None, &loaded).is_err() {
                return Ok(json!(render_runtime_guide_merged(loaded.effective(), None, None, Some("runtime_provider unavailable"))));
            }
            let curator_home = self.api.store.paths.home_dir.join(".curator");
            let req = RuntimeGuideRequest {
                protocol: RUNTIME_PROVIDER_PROTOCOL.into(),
                probe: true,
                curator_home: curator_home.to_str().map(str::to_owned),
                expected_plugins_sha256: Some(plugins.canonical_sha256()?),
                auth_env_present: curator_shell::providers::presence_map(&plugins),
                aggregate_timeout_ms: Some(15_000),
            };
            return Ok(json!(match runner.runtime_guide(&req, &loaded) {
                Ok(rep) => render_runtime_guide_merged(loaded.effective(), None, Some(&rep), None),
                Err(e) => render_runtime_guide_merged(loaded.effective(), None, None, Some(e.code())),
            }));
        }
        let runtime = command == "runtime";
        let key = if runtime { "harness" } else { "role" };
        let allowed = if runtime {
            "enabled binary credential_store notes"
        } else {
            "executable entry args timeout_seconds env enabled"
        };
        let (op, positional, flags): (String, &str, &str) = match action {
            "list" => (
                if runtime { "runtimes" } else { "providers" }.into(),
                "",
                "",
            ),
            "set" => (
                format!("set_{command}"),
                if runtime { key } else { "role executable" },
                allowed,
            ),
            "unset" => (format!("unset_{command}"), key, ""),
            "enable" | "disable" if runtime => (format!("{action}_runtime"), key, ""),
            "check" if !runtime => {
                let args = Args::parse(tail, key, "", "")?;
                let role = provider_role(args.required(key)?)?;
                return match role {
                    ProviderRole::RuntimeProvider => self.runner().runtime_capabilities(None),
                    ProviderRole::SkillRuntime => Ok(serde_json::to_value(self.runner().skill_runtime_capabilities(None)?)?),
                    ProviderRole::SessionHost => {
                        let store = SeatStore::discover_from(&self.api.store.paths.home_dir)
                            .map_err(profile_error)?;
                        self.runner().invoke_role(
                            role,
                            &[
                                "doctor".into(),
                                "--home".into(),
                                store.active_home().to_string_lossy().into_owned(),
                                "--json".into(),
                            ],
                            &[],
                        )
                    }
                    _ => self.runner().invoke_role(
                        role,
                        &[match role {
                            ProviderRole::CapabilityProxy => "health",
                            _ => "check",
                        }.into()],
                        &[],
                    ),
                };
            }
            _ => return invalid(),
        };
        let args = Args::parse(tail, positional, flags, "")?;
        if action != "list" {
            args.required(key)?;
        }
        self.api_call(&op, args.values)
    }
    fn attachment(&self, action: &str, tail: &[String]) -> Result<Value> {
        match action {
            "list" => {
                Args::parse(tail, "", "", "")?;
                self.api_call("attachments", BTreeMap::new())
            }
            "get" => {
                let args = Args::parse(tail, "slot", "", "")?;
                let slot = args.required("slot")?;
                if AttachmentSlot::parse(slot).is_err() {
                    return invalid_detail("invalid attachment slot name");
                }
                let loaded = self.api.store.load_effective()?;
                let value = loaded.effective().raw().get("attachments").and_then(|m| m.get(slot)).cloned();
                Ok(match value {
                    Some(entry) => json!({"slot": slot, "observation": "present", "value": entry}),
                    None => json!({"slot": slot, "observation": "absent", "value": null}),
                })
            }
            "set" => {
                let mut args = Args::parse(
                    tail,
                    "slot executable",
                    "executable entry args allow_env allowed_env_keys ingress_args timeout_seconds enabled",
                    "",
                )?;
                args.required("slot")?;
                if args.has("allow_env") && args.has("allowed_env_keys") {
                    return Err(ShellError::from(WireError::DuplicateArgument)
                        .with_detail("specify at most one of --allow-env and --allowed-env-keys"));
                }
                if let Some(allow) = args.values.remove("allow_env") {
                    args.values.insert("allowed_env_keys".into(), allow);
                }
                self.api_call("set_attachment", args.values)
            }
            "unset" => {
                let args = Args::parse(tail, "slot", "", "")?;
                args.required("slot")?;
                self.api_call("unset_attachment", args.values)
            }
            "check" => {
                let args = Args::parse(tail, "slot", "seat profile workspace", "")?;
                let store =
                    SeatStore::discover_from(&self.api.store.paths.home_dir).map_err(profile_error)?;
                let seat = args.get("seat").unwrap_or("check");
                let profile = self.selected(args.get("profile"))?.unwrap_or_default();
                let workspace = args.get("workspace").unwrap_or("");
                let session_dir = shared(store.active_session_dir(seat))?;
                let ctx = AttachmentContext {
                    op: "check",
                    seat,
                    profile: &profile,
                    workspace,
                    session_dir: &session_dir,
                };
                let snap = check_registered_attachments(&self.api.store, args.get("slot"), &ctx)?;
                if let Some(banner) = render_degraded_banner(&snap, None) {
                    let _ = output(&mut io::stderr().lock(), banner);
                }
                Ok(json!({
                    "ok": snap.overall_status != AttachmentStatus::Unavailable,
                    "attachments": snap
                }))
            }
            "resolve" => {
                let args = Args::parse(tail, "seat", "seat home", "json dry_run")?;
                if args.has("json") {
                    self.force_json.set(true);
                }
                let seat = args.required("seat")?;
                SeatName::parse(seat)?;
                let dry_run = self.options.dry_run || args.has("dry_run");
                let (cfg_store, seat_store) = self.seat_stores(args.get("home"))?;
                let plugins = PluginsConfig::from_config_value(cfg_store.load_effective()?.effective().raw())?;
                let spec = shared(seat_store.read_launch_with_plugins(seat, &plugins))?;
                let Some(decls) = spec.attachments.as_deref().filter(|d| !d.is_empty()) else {
                    return Ok(json!({
                        "protocol": ATTACHMENTS_RESOLVED_PROTOCOL,
                        "seat": seat,
                        "startup_attachments": empty_snapshot(seat),
                        "ingress": []
                    }));
                };
                let session_dir = shared(seat_store.seat_session_dir(seat))?;
                let ctx = AttachmentContext {
                    op: if dry_run { "check" } else { "prepare" },
                    seat,
                    profile: spec.environment.as_deref().unwrap_or(""),
                    workspace: spec.cwd.as_deref().unwrap_or(""),
                    session_dir: &session_dir,
                };
                let run = run_seat_attachments(&cfg_store, &ctx, decls, !dry_run)?;
                if let Some(banner) =
                    render_degraded_banner(&run.snapshot, run.startup_log.as_deref()) {
                    let _ = output(&mut io::stderr().lock(), banner);
                }
                if let Some((slot, code)) = &run.required_failure {
                    return Err(ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!(
                        "seat {}: required attachment '{slot}' unavailable: {code}",
                        sanitize_token(seat)
                    )));
                }
                Ok(json!({
                    "protocol": ATTACHMENTS_RESOLVED_PROTOCOL,
                    "seat": seat,
                    "startup_attachments": run.snapshot,
                    "ingress": run.ingress
                }))
            }
            _ => invalid(),
        }
    }
    fn seat_stores(&self, raw_home: Option<&str>) -> Result<(ConfigStore, SeatStore)> {
        let Some(raw_home) = raw_home else {
            return Ok((
                self.api.store.clone(),
                SeatStore::discover_from(&self.api.store.paths.home_dir).map_err(profile_error)?,
            ));
        };
        if fs::symlink_metadata(raw_home)?.file_type().is_symlink() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        let dir = fs::canonicalize(raw_home)?;
        let is_operator_home = [".curator", ".haligward", ".archon"].iter()
            .any(|t| fs::symlink_metadata(dir.join(t)).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()));
        if is_operator_home {
            return Ok((
                ConfigStore::new(ConfigPaths::new(dir.clone(), self.config_override.clone())),
                SeatStore::discover_from(&dir).map_err(profile_error)?,
            ));
        }
        match fs::symlink_metadata(dir.join("sessions")) {
            Ok(m) if m.file_type().is_symlink() => Err(CoreError::PathEscapeRefused.into()),
            Ok(m) if m.is_dir() => Ok((
                self.api.store.clone(),
                SeatStore::from_explicit_sanctuary_home(&dir).map_err(profile_error)?,
            )),
            Ok(_) => Err(CoreError::PathEscapeRefused.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((
                ConfigStore::new(ConfigPaths::new(dir.clone(), self.config_override.clone())),
                SeatStore::discover_from(&dir).map_err(profile_error)?,
            )),
            Err(e) => Err(e.into()),
        }
    }
    fn seat_list(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(tail, "", "preset home", "json")?;
        self.force_json.set(args.has("json"));
        let preset = args.get("preset").map(PresetName::parse).transpose()?;
        let (cfg, store) = self.seat_stores(args.get("home"))?;
        let loaded = cfg.load_effective()?;
        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
        let names = match &preset {
            Some(name) => ConfigStore::preset_from_loaded(&loaded, name)?.seats,
            None => shared(store.list_seat_names())?,
        };
        let (mut seats, mut missing) = (Vec::new(), Vec::new());
        for name in names {
            match store.read_launch_in_active_with_plugins(&name, &plugins) {
                Ok((spec, _)) => seats.push(json!({"seat":spec.seat, "environment":spec.environment,
                    "harness":spec.harness, "mode":spec.mode, "cwd":spec.cwd})),
                Err(ProfileError::Io(e)) if preset.is_some() && e.kind() == io::ErrorKind::NotFound => missing.push(name),
                Err(e) => return Err(profile_error(e)),
            }
        }
        Ok(match preset {
            Some(name) => json!({"ok":true, "preset":name, "seats":seats, "missing_seats":missing}),
            None => json!({"ok":true, "seats":seats}),
        })
    }
    fn scoped_cli(&self, store: ConfigStore, config_override: Option<PathBuf>) -> Self {
        Self { api: AgentApi::new(store), config_override, options: self.options, args: Vec::new(),
            format_explicit: self.format_explicit, raw: Cell::new(false), force_json: Cell::new(false),
            attached_local: Cell::new(false), policy_cache: RefCell::new(PolicyVerifyCache::default()) }
    }
    fn seat(&self, action: &str, tail: &[String]) -> Result<Value> {
        if action == "list" { return self.seat_list(tail); }
        if action == "onboard" { return self.seat_onboard(tail); }
        if action != "sync-config" { return invalid(); }
        let args = Args::parse(tail, "seat", "seat profile home", "dry_run json")?;
        if args.has("json") { self.force_json.set(true); }
        let seat = args.required("seat")?;
        SeatName::parse(seat)?;
        let dry_run = self.options.dry_run || args.has("dry_run");
        let (cfg_store, seat_store) = self.seat_stores(args.get("home"))?;
        let scoped = self.scoped_cli(cfg_store.clone(), self.config_override.clone());
        let profile = match args.get("profile") {
            Some(p) => { ProfileId::parse(p)?; p.to_owned() }
            None => {
                let plugins = PluginsConfig::from_config_value(cfg_store.load_effective()?.effective().raw())?;
                match seat_store.read_launch_with_plugins(seat, &plugins) {
                    Ok(spec) if spec.environment.is_some() => spec.environment.unwrap_or_default(),
                    Ok(_) => scoped.current(None)?,
                    Err(ProfileError::Io(e)) if e.kind() == io::ErrorKind::NotFound => scoped.current(None)?,
                    Err(e) => return Err(profile_error(e)),
                }
            }
        };
        let role_resolved = scoped.resolve(&profile, Harness::Antigravity)?;
        let role_home = PathBuf::from(text(&role_resolved, "/home").ok_or(WireError::InvalidKnobValue)?);
        let seat_dir = shared(seat_store.seat_session_dir(seat))?;
        let (seat_home, needs_sync) = shared(seat_antigravity_home(&role_home, &seat_dir, seat, &profile))?;
        if !needs_sync {
            return Ok(json!({"ok":true,"dry_run":dry_run,"seat":seat,"profile":profile,"seat_home":seat_home,"preserved_role_home":true,"synced_files":0,"removed_files":0,"seeded_dirs":[]}));
        }
        let report = shared(if dry_run { plan_antigravity_seat_sync(&role_home, &seat_home, &cfg_store.paths.home_dir) } else { sync_antigravity_seat_home(&role_home, &seat_home, &cfg_store.paths.home_dir) })?;
        Ok(json!({"ok":true,"dry_run":dry_run,"seat":seat,"profile":profile,"seat_home":report.seat_home,"preserved_role_home":false,"synced_files":report.synced_files,"removed_files":report.removed_files,"seeded_dirs":report.seeded_dirs}))
    }
    fn seat_onboard(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(tail, "seat", "seat home", "force dry_run json")?;
        if args.has("json") { self.force_json.set(true); }
        let seat = args.required("seat")?;
        SeatName::parse(seat)?;
        let (dry_run, force) = (self.options.dry_run || args.has("dry_run"), args.has("force"));
        if let Some(raw_home) = args.get("home") {
            let p = Path::new(raw_home);
            let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir()?.join(p) };
            open_trusted_user_dir(&abs, 0o022)?.ok_or(CoreError::PolicyPathUntrusted)?;
        }
        let (cfg_store, seat_store) = self.seat_stores(args.get("home"))?;
        let _home_fd = authenticate_operator_home_paths(&cfg_store.paths)?;
        let canonical_op_home = fs::canonicalize(&cfg_store.paths.home_dir)?;
        let canonical_cfg = canonical_op_home.join(".curator/config.json");
        if self.config_override.as_ref().is_some_and(|p| *p != canonical_cfg)
            || self.api.store.paths.user_override().is_some_and(|p| p != canonical_cfg)
            || cfg_store.paths.user_override().is_some_and(|p| p != canonical_cfg)
            || seat_store.active_home() != canonical_op_home.join(".curator/host") {
            return Err(ShellError::from(CoreError::PolicyPathUntrusted).with_detail("seat onboard requires canonical <home>/.curator/config.json and <home>/.curator/host"));
        }
        let loaded = cfg_store.load_effective()?;
        if loaded.source_path().is_some_and(|p| p != canonical_cfg) { return Err(ShellError::from(CoreError::PolicyPathUntrusted).with_detail("seat onboard requires canonical <home>/.curator/config.json")); }
        authenticate_service_registry(&cfg_store, &loaded)?;
        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
        let admitted = AdmittedSeatDir::open(&shared(seat_store.active_session_dir(seat))?)?;
        let (spec, launch_sha) = admitted.read_launch_checked(seat, &plugins)?;
        let harness_ref = HarnessRef::parse(&spec.harness)?;
        match harness_ref {
            HarnessRef::BuiltIn(h) => harness_effect_allowed(parse_harness_mask(Self::mask_from(loaded.effective()))?, h)?,
            HarnessRef::Plugin(ref pid) => if !plugins.harnesses.get(pid).ok_or(WireError::UnsupportedHarness)?.is_enabled() { return Err(CoreError::ProviderDisabled.into()); },
        }
        let scoped = self.scoped_cli(cfg_store.clone(), None);
        let explicit_prof = spec.environment.as_deref().filter(|s| !s.is_empty());
        let is_headless = spec.mode.as_deref() == Some("headless");
        let plan_state = if is_headless { Some(inspect_headless_plan_at(&admitted)?) } else { None };
        if matches!(plan_state, Some(HeadlessPlanState::RunnerOnlyRegular)) && !force {
            return Err(ShellError::from(CoreError::EvidenceUnavailable).with_detail("existing run_lead.sh present without plan.json; pass --force to replace"));
        }
        let preserved_existing = matches!(plan_state, Some(HeadlessPlanState::PresentRegular)) && !force;
        let eff_prof = match explicit_prof { Some(p) => Some(p.to_owned()), None if is_headless && !preserved_existing => scoped.selected_from(None, &loaded)?, None => None };
        let resolved = match (&harness_ref, eff_prof.as_deref()) {
            (HarnessRef::BuiltIn(h), Some(p)) => Some(scoped.resolve_with_loaded(p, *h, &loaded)?),
            _ => None,
        };
        let agy_sync_plan = if let (HarnessRef::BuiltIn(Harness::Antigravity), Some(p), Some(res)) = (&harness_ref, explicit_prof, &resolved) {
            let role_home = PathBuf::from(text(res, "/home").ok_or(CoreError::InvalidKnobValue)?);
            let (seat_home, needs_sync) = shared(seat_antigravity_home(&role_home, &admitted.path, seat, p))?;
            let preview = if needs_sync { Some(shared(plan_antigravity_seat_sync(&role_home, &seat_home, &canonical_op_home))?) } else { None };
            Some((p.to_owned(), role_home, seat_home, needs_sync, preview))
        } else { None };
        let homes = scoped.forbidden_homes();
        let home_refs: Vec<&Path> = homes.iter().map(PathBuf::as_path).collect();
        let canonical_cwd = match (spec.cwd.as_deref(), &harness_ref, &resolved) {
            (Some(cwd), HarnessRef::BuiltIn(h), Some(res)) => Some(scoped.workspace(*h, res, Path::new(cwd), false, false)?.workspace),
            (Some(cwd), _, _) => Some(shared(canonicalize_trusted_workspace(Path::new(cwd), &home_refs, None))?),
            (None, _, _) => None,
        };
        let headless_render = if let Some(state) = plan_state && !preserved_existing {
            let cwd = canonical_cwd.as_deref().ok_or_else(|| ShellError::from(CoreError::InvalidKnobValue).with_detail("headless plan generation requires cwd in launch.json"))?;
            let prof = eff_prof.as_deref().ok_or_else(|| ShellError::from(CoreError::EvidenceUnavailable).with_detail("headless plan generation requires environment in launch.json or current_profile"))?;
            let cur_exe = validate_external_launch_executable(std::env::current_exe()?.canonicalize()?.to_str().ok_or(CoreError::PolicyPathUntrusted)?)?;
            let pol = effective_permissions_policy(&loaded, Some(prof));
            let eff_yolo = if pol.locked { pol.mode == "yolo" } else { spec.permissions.as_deref().filter(|s| !s.is_empty()).unwrap_or(&pol.mode) == "yolo" };
            let (r_bytes, p_bytes) = render_headless_plan(&cur_exe, &canonical_op_home, &admitted.path, &spec, prof, cwd, eff_yolo)?;
            Some((state == HeadlessPlanState::PresentRegular, r_bytes, p_bytes))
        } else { None };
        let att_decls = spec.attachments.as_deref().unwrap_or_default();
        let att_snapshot = if att_decls.is_empty() { None } else {
            let ctx = AttachmentContext { op: "check", seat, profile: eff_prof.as_deref().unwrap_or(""), workspace: canonical_cwd.as_deref().and_then(Path::to_str).unwrap_or(""), session_dir: &admitted.path };
            let run = run_seat_attachments_with_loaded(&loaded, &ctx, att_decls, false)?;
            if let Some((slot, code)) = &run.required_failure { return Err(ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!("seat {}: required attachment '{slot}' unavailable: {code}", sanitize_token(seat)))); }
            Some(serde_json::to_value(&run.snapshot)?)
        };
        let (plan_path, runner_path) = (admitted.path.join("plan.json"), admitted.path.join("run_lead.sh"));
        let revalidate = || -> Result<()> {
            admitted.verify_same()?; authenticate_service_registry(&cfg_store, &loaded)?; cfg_store.verify_preimages(&loaded)?; admitted.verify_launch_preimage(&launch_sha)?;
            if let Some(exp) = plan_state { let cur = inspect_headless_plan_at(&admitted)?; if !force && cur != exp { return Err(CoreError::ConfigPreimageChanged.into()); } }
            Ok(())
        };
        let (_onboard_lock, _up_lock) = if dry_run { (None, None) } else {
            let ol = admitted.lock_onboard()?;
            let ul = if headless_render.is_some() { Some(admitted.lock_host_up()?) } else { None };
            revalidate()?;
            (Some(ol), ul)
        };
        let cfg_val = match agy_sync_plan {
            Some((p, _, sh, false, _)) => json!({"status":"preserved_role_home","profile":p,"seat_home":sh,"synced_files":0,"removed_files":0,"seeded_dirs":[]}),
            Some((p, role_home, seat_home, true, preview)) => {
                let (st, rep) = if dry_run { ("would_sync", preview.unwrap_or_default()) } else { ("synced", shared(sync_antigravity_seat_home_at(&role_home, &seat_home, &canonical_op_home, Some(&admitted.fd)))?) };
                json!({"status":st,"profile":p,"seat_home":rep.seat_home,"synced_files":rep.synced_files,"removed_files":rep.removed_files,"seeded_dirs":rep.seeded_dirs})
            }
            _ => json!({"status":"not_applicable","profile":explicit_prof}),
        };
        let plan_val = if !is_headless { json!({"status":"not_applicable"}) }
            else if preserved_existing { json!({"status":"preserved_existing","plan_path":plan_path,"runner_path":runner_path,"overwritten":false}) }
            else if let Some((would_over, r_bytes, p_bytes)) = headless_render {
                let (st, over) = if dry_run { (if would_over { "would_overwrite" } else { "would_create" }, would_over) }
                    else { let s = publish_headless_plan_at(&admitted, &r_bytes, &p_bytes, force, None, Some(&revalidate))?; (s, s == "overwritten") };
                json!({"status":st,"plan_path":plan_path,"runner_path":runner_path,"overwritten":over})
            } else { json!({"status":"not_applicable"}) };
        Ok(json!({"ok":true,"dry_run":dry_run,"seat":seat,"harness":spec.harness,"mode":spec.mode.as_deref().unwrap_or("interactive"),"config_sync":cfg_val,"attachments":att_snapshot,"headless_plan":plan_val}))
    }
    fn sync_profile_antigravity_seats(
        &self,
        profile: &str,
        loaded: &curator_shell::config_store::LoadedConfig,
    ) -> Result<Vec<String>> {
        let mask = parse_harness_mask(Self::mask_from(loaded.effective()))?;
        match harness_effect_allowed(mask, Harness::Antigravity) {
            Ok(()) => {}
            Err(CoreError::HarnessDisabled) => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        }
        let Ok(role_resolved) = self.resolve_with_loaded(profile, Harness::Antigravity, loaded) else {
            return Ok(Vec::new());
        };
        let Some(role_home) = text(&role_resolved, "/home").map(PathBuf::from) else {
            return Ok(Vec::new());
        };
        let store = SeatStore::discover_from(&self.api.store.paths.home_dir).map_err(profile_error)?;
        let sessions = store.active_home().join("sessions");
        if !exists_no_links(&sessions)? {
            return Ok(Vec::new());
        }
        let mut seats = Vec::new();
        for entry in fs::read_dir(&sessions)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let Ok(name) = entry.file_name().into_string() else { continue };
            let Ok(spec) = store.read_launch(&name) else { continue };
            if spec.harness != "antigravity" || spec.environment.as_deref() != Some(profile) {
                continue;
            }
            let seat_dir = shared(store.active_session_dir(&name))?;
            let (seat_home, needs_sync) =
                shared(seat_antigravity_home(&role_home, &seat_dir, &name, profile))?;
            if needs_sync {
                shared(sync_antigravity_seat_home(&role_home, &seat_home, &self.api.store.paths.home_dir))?;
                seats.push(name);
            }
        }
        seats.sort();
        Ok(seats)
    }

    fn environment(&self, action: &str, tail: &[String]) -> Result<Value> {
        if action == "config" {
            let (action, tail) = split(tail, "show");
            let (op, positional): (&str, &str) = match action {
                "get" | "show" => ("env_effective", "knob"),
                "set" => ("set_env", "knob value"),
                "unset" => ("unset_env", "knob"),
                _ => return invalid(),
            };
            let args = Args::parse(tail, positional, positional, "")?;
            if ["set", "unset"].contains(&action) {
                args.required("knob")?;
            }
            return self.api_call(op, args.values);
        }

        let (flags, switches) = if action == "resolve" { ("profile harness format workspace", "") } else { ("profile", "check") };
        let args = Args::parse(tail, "", flags, switches)?;
        if action == "resolve" {
            let loaded = self.api.store.load_effective()?;
            let mask = parse_harness_mask(Self::mask_from(loaded.effective()))?;
            let harness = match args.get("harness") {
                Some(h) => Harness::parse(h)?,
                None => loaded.effective().raw().get("default_agents").and_then(Value::as_array).into_iter()
                    .flatten().filter_map(Value::as_str).filter_map(|name| Harness::parse(name).ok())
                    .chain(CATALOG).find(|h| harness_effect_allowed(mask, *h).is_ok())
                    .ok_or(CoreError::HarnessDisabled)?,
            };
            let lines = match args.get("format") {
                None | Some("compact" | "json") => None,
                Some(form @ ("shell" | "env")) => Some(form == "shell"),
                Some(other) => return invalid_detail(format!("unknown env resolve format '{}'", sanitize_token(other))),
            };
            let profile = self.current_from(args.get("profile"), &loaded)?;
            let mut resolved = self.resolve_with_loaded(&profile, harness, &loaded)?;
            // `HW-ENV-010`: without `--workspace` resolve stays read-only.
            if let Some(raw) = args.get("workspace") {
                let dry_run = self.options.dry_run;
                let report = self.workspace(harness, &resolved, &cli_workspace_path(raw)?, !dry_run, true)?;
                let workspace = report.workspace.to_string_lossy();
                let config = report.config_path.as_deref().map(Path::to_string_lossy);
                let object = resolved.as_object_mut().ok_or(WireError::InvalidKnobValue)?;
                object.insert("trusted_workspace".into(), json!(workspace));
                object.insert("workspace_trust".into(), json!({"workspace":workspace,"written":report.written,"config":config,"dry_run":dry_run}));
            }
            return match lines {
                None => Ok(resolved),
                Some(shell) => {
                    self.raw.set(true);
                    env_lines(&resolved, shell).map(Value::String)
                }
            };
        }
        if action != "status" {
            return invalid();
        }
        let loaded = self.api.store.load_effective()?;
        let raw = loaded.effective().raw();
        let profile = self.selected_from(args.get("profile"), &loaded)?;
        let homes = match &profile {
            Some(name) => inspect_managed_homes(
                &self.read_manager(name)?.home.join("environments").join(name),
                Self::mask_from(loaded.effective()),
            ).map_err(profile_error)?,
            None => HomeMaterializeReport::default(),
        };
        let posture = match loaded.posture() {
            curator_core::Posture::Hardened => "hardened",
            curator_core::Posture::Permissive => "permissive",
        };
        let explicit_signers = raw.pointer("/environments/require_source_signers");
        let require_source_signers = evaluate_require_signers(
            loaded.posture(),
            explicit_signers.is_some(),
            explicit_signers.and_then(Value::as_bool).unwrap_or(false),
            loaded.system_signers_waiver().is_active(),
        )?;
        Ok(json!({
            "ok": clean(&homes),
            "security_posture": posture,
            "require_source_signers": require_source_signers,
            "current_profile": profile,
            "source_signers": raw.pointer("/environments/source_signers").cloned().unwrap_or(json!({})),
            "homes": home_values(homes),
        }))
    }
    fn resolve(&self, profile: &str, harness: Harness) -> Result<Value> {
        let loaded = self.api.store.load_effective()?;
        self.resolve_with_loaded(profile, harness, &loaded)
    }
    fn resolve_with_loaded(
        &self,
        profile: &str,
        harness: Harness,
        loaded: &curator_shell::config_store::LoadedConfig,
    ) -> Result<Value> {
        let mask = Self::mask_from(loaded.effective());
        let parsed_mask = parse_harness_mask(mask)?;
        harness_effect_allowed(parsed_mask, harness)?;
        ProfileId::parse(profile)?;
        let manager = self.read_manager(profile)?;
        let mut cache = self.policy_cache.borrow_mut();
        shared(manager.verify_resolve_home(profile, harness, mask, loaded, &mut cache))?;
        let home = manager.home.join("environments").join(profile).join(harness.canonical());
        // `HW-PARITY-007` + `HW-ATT-005`: built-in selector plus credential-store/isolation-gated
        // launch env (never forces file token storage when credential_store is `keychain`).
        let spec = harness_env_spec(harness);
        let stores = credential_stores(loaded.effective(), profile);
        let iso = isolations(loaded.effective(), profile);
        let store = stores.get(harness.canonical()).map(String::as_str).unwrap_or("native");
        let isolated = iso.get(harness.canonical()).is_some_and(|mode| mode == "isolated");
        let mut env = serde_json::Map::from_iter([(spec.env_var.to_owned(), json!(home))]);
        env.extend(
            harness_launch_env(harness, store, isolated).iter()
                .map(|(key, value)| ((*key).to_owned(), json!(value))),
        );
        Ok(json!({"profile":profile,"harness":harness.canonical(),"home":home,"env":env}))
    }
    /// `HW-ENV-010`: the store home plus the ambient `HOME`, never trusted as a workspace.
    fn forbidden_homes(&self) -> Vec<PathBuf> {
        let store = &self.api.store.paths.home_dir;
        let ambient = std::env::var_os("HOME").map(PathBuf::from).filter(|home| home != store);
        [store.clone()].into_iter().chain(ambient).collect()
    }
    /// `HW-ENV-010`: validates `workspace` against the forbidden homes and the `resolved` managed
    /// home; `commit` pre-trusts it in that home's harness config, otherwise the config merge is
    /// only checked (no write, no config path). `upgrade` lets an explicitly untrusted entry become
    /// trusted.
    fn workspace(&self, harness: Harness, resolved: &Value, workspace: &Path, commit: bool, upgrade: bool) -> Result<WorkspaceTrustReport> {
        let home = PathBuf::from(text(resolved, "/home").ok_or(WireError::InvalidKnobValue)?);
        let homes = self.forbidden_homes();
        let homes: Vec<&Path> = homes.iter().map(PathBuf::as_path).collect();
        if commit {
            return shared(pre_trust_workspace_with_policy(harness, &home, workspace, &homes, upgrade));
        }
        let workspace = shared(check_workspace_trust_plan(harness, &home, workspace, &homes, upgrade))?;
        Ok(WorkspaceTrustReport { workspace, harness: harness.canonical().into(), written: false, config_path: None })
    }
    fn activate_profile(&self, manager: &ProfileManager, name: &str) -> Result<Value> {
        if !self.options.dry_run {
            shared(manager.recover_publication())?;
        }
        let _guard = publication_guard(&manager.home, !self.options.dry_run)?;
        if exists_no_links(&manager.home.join(".publication.json"))? {
            return Err(ShellError::from(CoreError::ConfigPreimageChanged).with_detail("incomplete publication journal present"));
        }
        shared(manager.profile_status(name))?;
        let current = manager.home.join("current");
        let previous = if exists_no_links(&current)? {
            Some(read(&current)?)
        } else {
            None
        };
        if !self.options.dry_run {
            atomic_write_file(&current, format!("{name}\n").as_bytes(), 0o600)?;
        }
        let result = self.api_call("use_profile", BTreeMap::from([("profile".into(), name.to_owned())]));
        if result.is_err() && !self.options.dry_run {
            match previous {
                Some(bytes) => atomic_write_file(&current, &bytes, 0o600)?,
                None => fs::remove_file(&current)?,
            }
        }
        result
    }
    fn profile(&self, action: &str, tail: &[String]) -> Result<Value> {
        if action == "validate-repo" {
            if tail.iter().any(|arg| arg.starts_with('-') && !arg.starts_with("--")) {
                return invalid_detail("unknown flag");
            }
            let args = Args::parse(tail, "directory", "", "json")?;
            if args.has("json") && self.format_explicit {
                return Err(WireError::DuplicateArgument.into());
            }
            self.force_json.set(args.has("json"));
            let report = curator_shell::repo_validate::validate_repo(Path::new(args.required("directory")?))?;
            return if args.has("json") || matches!(self.options.format, OutputFormat::Json) {
                Ok(serde_json::to_value(report)?)
            } else {
                Ok(json!({"ok": report.ok, "human_report": report.human_summary()}))
            };
        }
        let (positional, flags, switches) = match action {
            "install" => (
                "source",
                "name as ref revision tag range subdir directory",
                "replace force confirm resolve use",
            ),
            "sync" => ("name", "ref revision tag range", "resolve"),
            "list" => ("", "", "json"),
            "remove" => ("name", "", "confirm"),
            "status" => ("name", "", "check"),
            "compose" => ("name", "harness", ""),
            "mcp" => ("action name", "env", "dry_run"),
            "use" | "graph" => ("name", "", ""),
            _ => {
                return invalid_detail(format!(
                    "unknown profile subcommand '{}'",
                    sanitize_token(action)
                ));
            }
        };
        let args = Args::parse(tail, positional, flags, switches)?;
        if words("use remove", action) {
            args.required("name")?;
        }
        let mut manager = self.manager();
        if action == "list" {
            if args.has("json") { self.force_json.set(true); }
            return Ok(json!(self.profile_names()?));
        }
        if action == "mcp" {
            return self.profile_mcp(&args);
        }
        if action == "install" || action == "sync" {
            let loaded = self.api.store.load_effective()?;
            let enabled_mask = Self::mask_from(loaded.effective());
            let ref_override = resolve_ref_override(&args)?;
            let (mut name, install) = if action == "install" {
                if args.has("name") && args.has("as") {
                    return Err(ShellError::from(WireError::DuplicateArgument)
                        .with_detail("conflicting flags '--as' and '--name'"));
                }
                if args.has("subdir") && args.has("directory") {
                    return Err(ShellError::from(WireError::DuplicateArgument)
                        .with_detail("conflicting flags '--directory' and '--subdir'"));
                }
                let (source, source_id) = shared(source_identity(args.required("source")?))?;
                let name = args.get("as").or_else(|| args.get("name")).unwrap_or("").to_owned();
                if !name.is_empty() {
                    ProfileId::parse(&name)?;
                }
                let allow_replace = args.has("replace") || args.has("force");
                let confirmed = self.options.confirm || args.has("confirm");
                if !name.is_empty() && exists_no_links(&manager.home.join("profiles").join(&name))? {
                    if !allow_replace {
                        return invalid_detail(format!(
                            "profile '{name}' already exists; pass --replace --confirm"
                        ));
                    }
                    if !confirmed {
                        return Err(ShellError::ConfirmationRequired.with_detail(format!(
                            "replacing existing profile '{name}' requires --confirm"
                        )));
                    }
                }
                let directory = args.get("directory").or_else(|| args.get("subdir")).unwrap_or("").to_owned();
                (name, Some((source, source_id, directory, allow_replace, confirmed)))
            } else {
                (self.current_from(args.get("name"), &loaded)?, None)
            };
            // Keep the live lock while recovering and operating on the private preview.
            let (was_unnamed, mut pre_resolved) = (install.is_some() && name.is_empty(), None);
            let _preview = if self.options.dry_run {
                let (guard, scratch, mut budget) = (publication_guard(&manager.home, false)?, Scratch::new()?, PreviewBudget::default());
                preview_recover_journal(&manager.home, &scratch.0, &mut budget)?;
                if let Some((ref src, ref sid, ref dir, _, _)) = install && name.is_empty() {
                    let rf = ref_override.clone().unwrap_or_else(|| format!("{RANGE_PREFIX}latest"));
                    let resolved = shared(preview_resolve_install_source_effective(&scratch.0, src, sid, dir, &rf, &EffectiveProfileConfig::from_loaded(&loaded)))?;
                    name = resolved.name.clone();
                    pre_resolved = Some(resolved);
                }
                preview_populate_surfaces(&manager.home, &scratch.0, &name, enabled_mask, false, &mut budget)?;
                manager.home = scratch.0.clone();
                Some((scratch, guard))
            } else { None };
            let report = if let Some((source, source_id, directory, allow_replace, confirmed)) = install {
                let request = InstallRequest {
                    name, source, source_id: source_id.into(), directory, enabled_mask, config: loaded.effective().clone(),
                    ref_spec: ref_override.unwrap_or_else(|| format!("{RANGE_PREFIX}latest")),
                };
                let rep = manager.install_profile_checked_effective_resolved(request, &loaded, allow_replace, confirmed, pre_resolved)
                    .map_err(|e| match e {
                        ProfileError::ConfirmationRequired => ShellError::ConfirmationRequired
                            .with_detail("replacing existing profile requires --confirm"),
                        other => profile_error(other),
                    })?;
                if self.options.dry_run && was_unnamed && rep.lock.root != rep.name { return Err(CoreError::ConfigPreimageChanged.into()); }
                rep
            } else {
                // Select only the eligible tier here. The manager reads the inputs under its guard.
                let origin = self.read_manager_from(&name, &manager)?;
                let legacy = (origin.home != manager.home).then_some(origin.home.as_path());
                manager.sync_profile_effective(&name, ref_override, &loaded, enabled_mask, legacy)
                    .map_err(|e| match e {
                        ProfileError::Core(CoreError::EvidenceUnavailable) => ShellError::from(CoreError::EvidenceUnavailable)
                            .with_detail(format!("required evidence for syncing profile '{name}' is unavailable")),
                        other => profile_error(other),
                    })?
            };
            let mut out = json!({
                "ok": true,
                "dry_run": self.options.dry_run,
                "name": report.name,
                "root": report.lock.root,
                "lock_sha256": report.lock_sha256,
                "emitted_order": report.emitted_order,
                "skill_commands": report.skill_commands,
                "warnings": report.warnings,
                "mcp": report.mcp.iter().map(|r| json!({"name":r.name,"environment":r.environment,"path":r.path,"state":r.state})).collect::<Vec<_>>(),
            });
            if args.has("resolve") {
                let status = shared(manager.profile_status(&report.name))?;
                if status.homes.homes.iter().any(|h| !h.drift.is_empty()) {
                    return Err(ShellError::from(CoreError::EvidenceUnavailable)
                        .with_detail("resolved managed homes reported drift"));
                }
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("resolved".into(), json!(true));
                    obj.insert("homes".into(), json!(home_values(status.homes)));
                }
            }
            if action == "sync" && !self.options.dry_run {
                let synced_seats = self.sync_profile_antigravity_seats(&report.name, &loaded)?;
                if !synced_seats.is_empty()
                    && let Some(obj) = out.as_object_mut() {
                    obj.insert("synced_seats".into(), json!(synced_seats));
                }
            }
            if action == "install" && args.has("use") {
                if !self.options.dry_run {
                    self.activate_profile(&manager, &report.name)?;
                }
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("activated".into(), json!(true));
                }
            }
            return Ok(out);
        }
        let name = self.current(args.get("name"))?;
        match action {
            "use" => self.activate_profile(&manager, &name),
            "remove" => {
                if !self.options.confirm && !args.has("confirm") {
                    return Err(ShellError::ConfirmationRequired
                        .with_detail(format!("removing profile '{name}' requires --confirm")));
                }
                if self.selected(None)?.as_deref() == Some(&name) {
                    return invalid_detail(format!("cannot remove active profile '{name}'"));
                }
                if self.options.dry_run {
                    let _guard = publication_guard(&manager.home, false)?;
                    let scratch = Scratch::new()?;
                    preview_publication(&manager.home, &scratch.0, &name, self.mask()?, true)?;
                    shared(ProfileManager::new(&scratch.0).remove_profile(&name))?;
                } else {
                    shared(manager.remove_profile(&name))?;
                }
                Ok(json!({"ok":true,"dry_run":self.options.dry_run,"name":name}))
            }
            "compose" => {
                let read_mgr = self.read_manager(&name)?;
                let composed = match args.get("harness") {
                    Some(h) => read_mgr.compose_profile_for(&name, Harness::parse(h)?),
                    None => read_mgr.compose_profile(&name),
                };
                let bytes = composed.map_err(|e| match e {
                    ProfileError::Io(io_err) if io_err.kind() == io::ErrorKind::NotFound => {
                        ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!(
                            "profile '{name}' has no local store metadata; run 'curator profile sync {name}'"
                        ))
                    }
                    other => profile_error(other),
                })?;
                Ok(json!(
                    String::from_utf8(bytes).map_err(|_| WireError::InvalidKnobValue)?
                ))
            }
            "graph" => Ok(json_ccj::parse(&shared(
                self.read_manager(&name)?.profile_graph_with_mask(&name, self.mask()?),
            )?)?),
            "status" => self.profile_report(&name),
            _ => invalid(),
        }
    }
    /// `profile mcp status|install|repair`: built-in native writers over the locked `requires.mcp`.
    fn profile_mcp(&self, args: &Args) -> Result<Value> {
        let action = match args.required("action")? {
            "status" => McpAction::Status,
            "install" => McpAction::Install,
            "repair" => McpAction::Repair,
            other => return invalid_detail(format!("unknown profile mcp action '{}'", sanitize_token(other))),
        };
        let name = self.current(args.get("name"))?;
        let harnesses = args.get("env")
            .map(|list| list.split(',').map(|h| Harness::parse(h.trim()).map_err(ShellError::from)).collect::<Result<Vec<_>>>())
            .transpose()?;
        let dry_run = self.options.dry_run || args.has("dry_run");
        let loaded = self.api.store.load_effective()?;
        let manager = if action == McpAction::Status { self.read_manager(&name)? } else { self.manager() };
        let report: McpBatchReport = shared(manager.profile_mcp_effective(&name, action, harnesses.as_deref(), &loaded, dry_run))?;
        let rows: Vec<_> = report.rows.iter().map(|r| json!({"name":r.name,"environment":r.environment,"path":r.path,"state":r.state})).collect();
        Ok(json!({"dry_run":dry_run,"capability":report.capability,"profile":report.profile,"rows":rows,"published":report.published,"message":report.message}))
    }
    fn check_launch_source(&self) -> Result<()> {
        let paths = &self.api.store.paths;
        if paths.user_override().is_some_and(|p| p != paths.home_dir.join(".curator/config.json")) {
            return invalid_detail("launch requires the selected home's canonical configuration");
        }
        Ok(())
    }
    fn launch(&self, tail: &[String]) -> Result<Value> {
        self.check_launch_source()?;
        let args = Args::parse(
            tail,
            "harness",
            "profile model reasoning effort workspace seat permissions resume",
            "continue once no_save",
        )?;
        let loaded = self.api.store.load_effective()?;
        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
        let harness_ref = HarnessRef::parse(args.required("harness")?)?;
        if let HarnessRef::Plugin(pid) = &harness_ref {
            let entry = plugins.harnesses.get(pid).ok_or(WireError::UnsupportedHarness)?;
            if !entry.is_enabled() { return Err(CoreError::ProviderDisabled.into()); }
        }
        if let HarnessRef::BuiltIn(harness) = harness_ref {
            self.require_harness(harness)?;
        }
        if args.has("continue") && args.has("resume")
            || args.get("effort").zip(args.get("reasoning")).is_some_and(|(a, b)| a != b) {
            return invalid();
        }
        let (mut profile, mut resolved, workspace) = match harness_ref {
            HarnessRef::BuiltIn(harness) => {
                let profile = self.current(args.get("profile"))?;
                let resolved = self.resolve(&profile, harness)?;
                // `HW-ENV-010`: the workspace is validated before any provider call (and under `--dry-run`).
                let workspace = match args.get("workspace") {
                    Some(raw) => Some(self.workspace(harness, &resolved, &cli_workspace_path(raw)?, false, true)?.workspace),
                    None => None,
                };
                (Some(profile), Some(resolved), workspace)
            }
            HarnessRef::Plugin(_) => {
                let explicit = args.get("profile").map(|p| ProfileId::parse(p).map(String::from)).transpose()?;
                let homes = self.forbidden_homes();
                let refs: Vec<&Path> = homes.iter().map(PathBuf::as_path).collect();
                let workspace = match args.get("workspace") {
                    Some(raw) => Some(shared(canonicalize_trusted_workspace(&cli_workspace_path(raw)?, &refs, None))?),
                    None => None,
                };
                (explicit, None, workspace)
            }
        };
        let cwd = workspace.as_deref().and_then(Path::to_str);
        let seat_name = args.get("seat").unwrap_or(harness_ref.canonical());
        SeatName::parse(seat_name)?;
        let saved_seat = if let Some(explicit_seat) = args.get("seat") {
            let store =
                SeatStore::discover_from(&self.api.store.paths.home_dir).map_err(profile_error)?;
            if let (HarnessRef::BuiltIn(Harness::Antigravity), Some(res), Some(prof)) =
                (&harness_ref, resolved.as_mut(), profile.as_deref())
                && let Some(role_home) = text(res, "/home").map(PathBuf::from) {
                let seat_dir = shared(store.active_session_dir(explicit_seat))?;
                let (effective_home, needs_sync) =
                    shared(seat_antigravity_home(&role_home, &seat_dir, explicit_seat, prof))?;
                if needs_sync {
                    if !self.options.dry_run {
                        shared(sync_antigravity_seat_home(
                            &role_home,
                            &effective_home,
                            &self.api.store.paths.home_dir,
                        ))?;
                    }
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("home".into(), json!(effective_home));
                        if let Some(env_map) = obj.get_mut("env").and_then(Value::as_object_mut) {
                            env_map.insert("ANTIGRAVITY_HOME".into(), json!(effective_home));
                        }
                    }
                }
            }
            match store.read_launch_with_plugins(explicit_seat, &plugins) {
                Ok(saved) => Some((saved, store)),
                Err(ProfileError::Io(e)) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(profile_error(e)),
            }
        } else {
            None
        };
        let cli_resume = if args.has("continue") {
            Some("last")
        } else {
            args.get("resume")
        };
        let mut spec = LaunchSpec::parse_with_plugins(&serde_json::to_vec(
            &json!({"version":"launch-spec/v1","seat":seat_name,"harness":harness_ref.canonical(),"environment":profile,"model":args.get("model"),"effort":args.get("reasoning").or(args.get("effort")),"cwd":cwd,"permissions":args.get("permissions"),"resume":cli_resume,"backend":"native"}),
        )?, &plugins)?;
        if let Some((saved, _)) = &saved_seat {
            if spec.environment.is_none() { spec.environment = saved.environment.clone().filter(|s| !s.is_empty()); }
            if spec.model.is_none() { spec.model = saved.model.clone(); }
            if spec.effort.is_none() { spec.effort = saved.effort.clone(); }
            if spec.permissions.is_none() { spec.permissions = saved.permissions.clone(); }
            if spec.cwd.is_none() { spec.cwd = saved.cwd.clone(); }
            if spec.resume.is_none() { spec.resume = saved.resume.clone(); }
            spec.workspaces = saved.workspaces.clone();
            spec.supervisor = saved.supervisor.clone();
            spec.tags = saved.tags.clone();
            spec.mode = saved.mode.clone();
            spec.extra_args = saved.extra_args.clone();
            spec.attachments = saved.attachments.clone();
            spec.interactive_delivery = saved.interactive_delivery.clone();
            spec.ui = saved.ui.clone();
            spec.compaction = if HarnessRef::parse(&saved.harness).ok().as_ref() == Some(&harness_ref) { saved.compaction.clone() } else { saved.compaction.as_ref().and_then(|c| c.policy.map(|p| curator_wire::providers_wire::LaunchCompaction { policy: Some(p), action: None, adapter_id: None, verified_release: None })) };
            if spec.mode.as_deref() == Some("headless") {
                spec.backend = None;
            } else if saved.backend.is_some() {
                spec.backend = saved.backend.clone();
            }
            spec.validate_with_plugins(&plugins)?;
        }
        if matches!(harness_ref, HarnessRef::Plugin(_)) && profile.is_none() {
            profile = spec.environment.clone().filter(|s| !s.is_empty()).or(self.selected_from(None, &loaded)?);
            if spec.environment.is_none() { spec.environment = profile.clone(); }
        }
        if matches!(harness_ref, HarnessRef::Plugin(_))
            && (spec.mode.as_deref() == Some("headless") || spec.backend.as_deref() == Some("acp")) {
            return Err(WireError::UnsupportedHarness.into());
        }
        if spec.effort.as_deref() == Some("none") { spec.effort = None; }
        // Single ownership of saved extra_args (P1-9): strip duplicate prefix forwarded by host.
        let mut native_args = args.native.clone();
        if let Some(saved_extra) = spec.extra_args.as_deref().filter(|s| !s.is_empty())
            && native_args.starts_with(saved_extra) {
            native_args.drain(..saved_extra.len());
        }
        let mut compile_spec = spec.clone();
        compile_spec.ui = None; compile_spec.compaction = None;
        if compile_spec.backend.as_deref() == Some("acp") { compile_spec.backend = None; }
        let mut request = build_launch_compile_request(
            compile_spec,
            None,
            Some(harness_ref.canonical().into()),
            resolved.as_ref().and_then(|r| r.get("home").and_then(Value::as_str)).map(str::to_owned),
            cwd.map(str::to_owned),
        );
        // `HW-ATT-005`: merge baseline safe host lookup env beneath managed-home env.
        request.env = Some(match &resolved {
            Some(res) => compile_request_env(&self.api.store.paths.home_dir, res)?,
            None => compile_request_env(&self.api.store.paths.home_dir, &json!({}))?,
        });
        request.native_args = Some(native_args);
        request.r#continue = Some(args.has("continue"));
        let result = self.runner().runtime_launch_compile_with_plugins(&request, &plugins, &loaded)?;
        if parse_provider_system_with_plugins(&result.system, &plugins)? != harness_ref {
            return Err(WireError::ProviderInvalidResponse.into());
        }
        let binary = match &harness_ref {
            HarnessRef::BuiltIn(_) => validated_executable(&result.binary)?,
            HarnessRef::Plugin(_) => validated_external_launch_executable(&result.binary)?,
        };
        // Revalidate every credential binding independently on the launcher side (P0-2).
        let bound_creds = revalidate_credential_bindings(
            result.credential_bindings.as_deref().unwrap_or_default(),
            &plugins,
            &harness_ref,
            !self.options.dry_run,
        )?;
        // `HW-ATT-003`/`HW-ATT-004`: probe declared attachments when launching a saved seat.
        let attachment_run = if let (Some(explicit_seat), Some((saved, store))) =
            (args.get("seat"), &saved_seat) {
            match saved.attachments.as_deref().filter(|d| !d.is_empty()) {
                Some(decls) => {
                    let session_dir = shared(store.active_session_dir(explicit_seat))?;
                    let ctx = AttachmentContext {
                        op: if self.options.dry_run { "check" } else { "prepare" },
                        seat: explicit_seat,
                        profile: profile.as_deref().unwrap_or(""),
                        workspace: cwd.or(saved.cwd.as_deref()).unwrap_or(""),
                        session_dir: &session_dir,
                    };
                    let run = run_seat_attachments(&self.api.store, &ctx, decls, !self.options.dry_run)?;
                    if let Some(banner) =
                        render_degraded_banner(&run.snapshot, run.startup_log.as_deref()) {
                        let _ = output(&mut io::stderr().lock(), banner);
                    }
                    if let Some((slot, code)) = &run.required_failure {
                        return Err(ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!(
                                "required attachment '{slot}' unavailable: {code}"
                            )));
                    }
                    Some((run, session_dir))
                }
                None => None,
            }
        } else {
            None
        };
        let mut command = Command::new(binary);
        command.args(result.argv.as_deref().unwrap_or_default()).env_clear();
        // Layer 1: Trusted host baseline
        for (key, value) in baseline_host_env(loaded.effective().raw()) {
            command.env(key, value);
        }
        // Layer 2a: Planner-owned & plugin env_unset applied AFTER baseline (P1-10)
        for key in result.env_unset.iter().flatten() {
            command.env_remove(key);
        }
        // Layer 2b: Validated non-secret provider/plugin overlay
        for (key, value) in result.env_overlay.iter().flatten() {
            if key != "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" {
                provider_env_ref(&mut command, key, value, &harness_ref)?;
            }
        }
        for binding in result.env.iter().flatten() {
            let (key, value) = binding.split_once('=').ok_or(WireError::ProviderInvalidResponse)?;
            if key != "AGY_CLI_FORCE_FILE_TOKEN_STORAGE" {
                provider_env_ref(&mut command, key, value, &harness_ref)?;
            }
        }
        // Layer 3: Operator-authorized credential bindings (exec-only, never in dry-run/logs)
        for (target, secret_val) in bound_creds {
            command.env(target, secret_val);
        }
        // Layer 4: Attachments + managed-home authoritative env (ALWAYS wins)
        if let Some((run, session_dir)) = &attachment_run {
            for (key, value) in &run.env {
                command.env(key, value);
            }
            command.env("CURATOR_ATTACHMENTS_STATUS", &run.status_summary);
            let log_path = run.startup_log.clone().unwrap_or_else(|| session_dir.join("startup.log"));
            command.env("CURATOR_STARTUP_LOG", log_path);
        }
        command.env_remove("AGY_CLI_FORCE_FILE_TOKEN_STORAGE");
        if let Some(res) = &resolved {
            for (key, value) in res.get("env").and_then(Value::as_object)
                .ok_or(WireError::ProviderInvalidResponse)? {
                command.env(key, value.as_str().ok_or(WireError::ProviderInvalidResponse)?);
            }
        }
        if self.options.dry_run {
            let mut value = serde_json::to_value(result)?;
            if let Some((run, _)) = attachment_run
                && let Some(obj) = value.as_object_mut() {
                obj.insert("attachments".into(), serde_json::to_value(run.snapshot)?);
            }
            return Ok(value);
        }
        if let Some(workspace) = &workspace {
            if let (HarnessRef::BuiltIn(harness), Some(res)) = (&harness_ref, &resolved) {
                self.workspace(*harness, res, workspace, true, true)?;
            }
            command.current_dir(workspace);
        }
        if args.has("seat") && !args.has("once") && !args.has("no_save") {
            SeatStore::new(self.manager().home.join("host")).write_launch_with_plugins(&spec, &plugins).map_err(profile_error)?;
        }
        let status = command.status()?;
        let code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
        Ok(json!({"ok":status.success(),"exit_code":code}))
    }
    fn up(&self, tail: &[String]) -> Result<Value> {
        self.up_inner(tail, self.options.dry_run)
    }
    fn up_inner(&self, tail: &[String], force_dry_run: bool) -> Result<Value> {
        let args = Args::parse(tail, "seat", "preset ui_theme", "all fresh restart attach dry_run json")?;
        let preset = args.get("preset").map(PresetName::parse).transpose()?;
        let ui_theme = args.get("ui_theme");
        if preset.is_some()
            && (args.has("seat") || args.has("all") || args.has("attach")
                || self.config_override.is_some() || self.api.store.paths.user_override().is_some())
        {
            return invalid();
        }
        if args.has("seat") && args.has("all") {
            return invalid_detail("cannot specify both a seat name and --all");
        }
        let dry_run = force_dry_run || args.has("dry_run");
        if args.has("json") {
            self.force_json.set(true);
        }
        let all = args.has("all") || (!args.has("seat") && !args.has("preset"));
        let fresh = args.has("fresh");
        let restart = args.has("restart") || fresh;
        let attach = args.has("attach");
        if attach && all {
            return invalid_detail("'--attach' requires a single seat name");
        }
        if attach && dry_run {
            return invalid_detail("'--attach' cannot be combined with --dry-run");
        }
        if let Some(theme) = ui_theme {
            if !attach { return invalid_detail("'--ui-theme' requires '--attach'"); }
            if !valid_ui_preset(theme) { return invalid_detail("invalid '--ui-theme' preset (expected antigravity-dark, high-contrast, light, or mono)"); }
        }
        let loaded = self.api.store.load_effective()?;
        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
        let entry = preset.as_ref().map(|n| ConfigStore::preset_from_loaded(&loaded, n)).transpose()?;
        let store = shared(SeatStore::discover_from(&self.api.store.paths.home_dir))?;
        if !dry_run && store.active_home() != store.sanctuary_home {
            return Err(ShellError::from(CoreError::PolicyPathUntrusted)
                .with_detail("legacy session root is read-only; migrate sessions to ~/.curator/host before running up"));
        }
        let (mut specs, hashes): (Vec<LaunchSpec>, Vec<String>) = if let Some(entry) = entry {
            entry.seats.iter().map(|name| shared(store.read_launch_in_active_with_plugins(name, &plugins)))
                .collect::<Result<Vec<_>>>()?.into_iter().unzip()
        } else if all {
            shared(store.list_seat_names())?.iter().map(|seat| shared(store.read_launch_in_active_with_plugins(seat, &plugins)))
                .collect::<Result<Vec<_>>>()?.into_iter().unzip()
        } else {
            let (spec, sha) = shared(store.read_launch_in_active_with_plugins(args.required("seat")?, &plugins))?;
            (vec![spec], vec![sha])
        };
        // `HW-ENV-010`: every saved seat cwd is validated, and every trust merge checked, before
        // any seat is pre-trusted; a saved seat never upgrades an explicitly untrusted entry.
        let homes = self.forbidden_homes();
        let homes: Vec<&Path> = homes.iter().map(PathBuf::as_path).collect();
        let mut trusted = Vec::new();
        let mut current = None;
        let enabled = parse_harness_mask(Self::mask_from(loaded.effective()))?;
        let has_services = loaded.effective().raw().get("seat_services").and_then(Value::as_object)
            .is_some_and(|m| specs.iter().any(|s| m.get(&s.seat).and_then(Value::as_array).is_some_and(|v| !v.is_empty())));
        if has_services && services::non_canonical_config(&self.api.store, &loaded) {
            return Err(ShellError::from(CoreError::PolicyPathUntrusted)
                .with_detail("service-bound up requires canonical ~/.curator/config.json"));
        }
        for spec in &mut specs {
            if fresh { spec.resume = Some("new".into()); }
            match HarnessRef::parse(&spec.harness)? {
                HarnessRef::BuiltIn(harness) => {
                    harness_effect_allowed(enabled, harness)?;
                    if preset.is_none() && !has_services && spec.cwd.is_none() { continue; }
                    let profile = match spec.environment.as_deref().filter(|s| !s.is_empty()) {
                        None if (preset.is_some() || has_services) && spec.mode.as_deref() != Some("headless") => {
                            if current.is_none() { current = self.selected_from(None, &loaded)?; }
                            if preset.is_some() { Some(current.as_deref().ok_or(CoreError::EvidenceUnavailable)?) } else { current.as_deref() }
                        }
                        other => other,
                    };
                    let resolved = profile.map(|p| self.resolve_with_loaded(p, harness, &loaded)).transpose()?;
                    let Some(cwd) = spec.cwd.as_deref() else { continue };
                    let checked = match resolved {
                        Some(resolved) => self.workspace(harness, &resolved, Path::new(cwd), false, false)
                            .map(|report| (report.workspace, Some(resolved))),
                        None => shared(canonicalize_trusted_workspace(Path::new(cwd), &homes, None)).map(|canonical| (canonical, None)),
                    };
                    let (canonical, resolved) = checked.map_err(|e| {
                        let detail = format!("seat {}: {}", sanitize_token(&spec.seat), e.detail().unwrap_or(e.code()));
                        e.with_detail(detail)
                    })?;
                    spec.cwd = Some(canonical.to_string_lossy().into_owned());
                    trusted.extend(resolved.map(|resolved| (harness, resolved, canonical)));
                }
                HarnessRef::Plugin(pid) => {
                    let h_entry = plugins.harnesses.get(&pid).ok_or(WireError::UnsupportedHarness)?;
                    if !h_entry.is_enabled() { return Err(CoreError::ProviderDisabled.into()); }
                    if spec.mode.as_deref() == Some("headless") || spec.backend.as_deref() == Some("acp") {
                        return Err(WireError::UnsupportedHarness.into());
                    }
                    if let Some(cwd) = spec.cwd.as_deref() {
                        let canonical = shared(canonicalize_trusted_workspace(Path::new(cwd), &homes, None)).map_err(|e| {
                            let detail = format!("seat {}: {}", sanitize_token(&spec.seat), e.detail().unwrap_or(e.code()));
                            e.with_detail(detail)
                        })?;
                        spec.cwd = Some(canonical.to_string_lossy().into_owned());
                    }
                }
            }
        }
        // Plan & validate services BEFORE attachment checks/startup.log effects (`HW-SVC-005`).
        let svc_plan = services::plan_up_services(&self.api.store, &loaded, &specs)?;
        // `HW-ATT-003`/`HW-ATT-004`: pre-flight attachment probes (`op: "check"`) avoid double
        // `prepare` or duplicate `startup.log` entries when Sanctuary subsequently invokes
        // `curator run --seat` (or reports `already_running`). If a `required: true` slot is
        // unavailable, `startup.log` is written BEFORE aborting fail-closed.
        let mut attachment_runs = Vec::new();
        let mut startup_attachments = serde_json::Map::new();
        for spec in &specs {
            let decls = spec.attachments.as_deref().unwrap_or_default();
            if decls.is_empty() && preset.is_none() { continue; }
            let session_dir = shared(store.active_session_dir(&spec.seat))?;
            let implicit = current.as_deref().filter(|_| spec.mode.as_deref() != Some("headless"));
            let ctx = AttachmentContext {
                op: "check",
                seat: &spec.seat,
                profile: spec.environment.as_deref().filter(|s| !s.is_empty()).or(implicit).unwrap_or(""),
                workspace: spec.cwd.as_deref().unwrap_or(""),
                session_dir: &session_dir,
            };
            let mut run = run_seat_attachments_with_loaded(&loaded, &ctx, decls, false)?;
            if decls.is_empty() { continue; }
            if let Some((slot, code)) = &run.required_failure {
                if !dry_run {
                    run.startup_log = Some(append_startup_log(&session_dir, &run.snapshot)?);
                }
                if let Some(banner) =
                    render_degraded_banner(&run.snapshot, run.startup_log.as_deref()) {
                    let _ = output(&mut io::stderr().lock(), banner);
                }
                return Err(ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!(
                    "seat {}: required attachment '{slot}' unavailable: {code}",
                    sanitize_token(&spec.seat)
                )));
            }
            if let Some(banner) =
                render_degraded_banner(&run.snapshot, run.startup_log.as_deref()) {
                let _ = output(&mut io::stderr().lock(), banner);
            }
            startup_attachments.insert(spec.seat.clone(), serde_json::to_value(&run.snapshot)?);
            attachment_runs.push(run);
        }
        if all && !dry_run && specs.is_empty() {
            return Ok(json!({"ok": true, "dry_run": false, "seats": []}));
        }
        let has_acp = specs.iter().any(|s| s.backend.as_deref() == Some("acp"));
        let per_seat_loop = preset.is_some() || (all && (!dry_run || !svc_plan.is_empty() || has_acp));
        let runner = self.runner();
        let session_host = if per_seat_loop || !svc_plan.is_empty() || has_acp {
            let host = runner.admit_role(ProviderRole::SessionHost, &loaded)?;
            check_host_env(&host)?;
            self.verify_up_preimages(&loaded, &store, &specs, &hashes)?;
            host
        } else {
            runner.resolve_loaded(ProviderRole::SessionHost, None, &loaded)?
        };
        let verify_pre = || -> Result<()> {
            if !svc_plan.is_empty() { authenticate_service_registry(&self.api.store, &loaded)?; }
            self.verify_up_preimages(&loaded, &store, &specs, &hashes)
        };
        let (svc_lock, svc_rows) = if dry_run {
            (None, if svc_plan.is_empty() { Vec::new() } else { services::dry_run_up_rows(&svc_plan) })
        } else {
            if !svc_plan.is_empty() { authenticate_service_registry(&self.api.store, &loaded)?; }
            let lock = if svc_plan.is_empty() { None } else { Some(LifecycleLock::acquire(&self.api.store.paths)?) };
            verify_pre()?;
            if svc_plan.is_empty() { (lock, Vec::new()) }
            else {
                match services::ensure_up_services(&self.api.store, &loaded, &svc_plan, &verify_pre) {
                    Ok(rows) => { verify_pre()?; (lock, rows) }
                    Err((err, rows)) => return Ok(json!({"ok": false, "dry_run": false, "seats": [], "services": rows, "error": err.code(), "message": services::sanitize_summary(err.detail().unwrap_or(err.code()).as_bytes())})),
                }
            }
        };
        if !dry_run {
            for (harness, resolved, canonical) in &trusted {
                self.workspace(*harness, resolved, canonical, true, false)?;
            }
        }
        let request = |target: &str, launches: &[LaunchSpec], snapshots: &serde_json::Map<String, Value>|
            -> Result<(Vec<String>, Vec<u8>)> {
            let mut argv = vec!["up".into(), target.into(), "--home".into(),
                store.active_home().to_string_lossy().into_owned(), "--json".into()];
            if let [single] = launches && single.backend.as_deref() == Some("acp") {
                argv.extend(["--backend".into(), "acp".into()]);
            }
            if fresh { argv.push("--fresh".into()); }
            if restart { argv.push("--restart".into()); }
            if dry_run { argv.push("--dry-run".into()); }
            let mut payload = serde_json::Map::from_iter([("launch_specs".into(), json!(launches))]);
            if fresh { payload.insert("fresh".into(), json!(true)); }
            if !snapshots.is_empty() { payload.insert("startup_attachments".into(), json!(snapshots)); }
            Ok((argv, serde_json::to_vec(&payload)?))
        };
        let take_runtime = |spec: &LaunchSpec| {
            if !fresh || dry_run { return Ok(None); }
            let dir = shared(store.active_session_dir(&spec.seat))?;
            remove_owned_seat_file(&dir, "runtime.json")
        };
        if per_seat_loop {
            let mut results = PresetResults::default();
            for spec in &specs {
                let snapshots = startup_attachments.get(&spec.seat).map(|v| (spec.seat.clone(), v.clone())).into_iter().collect();
                let (argv, payload) = request(&spec.seat, std::slice::from_ref(spec), &snapshots)?;
                verify_pre()?;
                let saved = take_runtime(spec)?;
                if !dry_run && let Err(err) = verify_pre() { return Err(rollback_error(err, saved)); }
                let (mut row, failed, clean_refusal) = match runner.invoke_entry_status(&session_host, &argv, &payload, false)
                    .and_then(|(status, out)| seat_outcome(status, &out, &spec.seat, dry_run, !svc_plan.is_empty()).map(|(_, row, failed, cr)| (row, failed, cr))) {
                    Ok(v) => v,
                    Err(err) => return Err(rollback_error(err, saved)),
                };
                strip_runner_plan_env(&mut row);
                if clean_refusal { restore_runtime(saved)?; }
                if let Some(banner) = render_quarantine_skipped_banner(&row) { let _ = output(&mut io::stderr().lock(), banner); }
                results.record(row, failed);
            }
            drop(svc_lock);
            return results.finish(preset, dry_run, startup_attachments, svc_rows);
        }
        let target = if all { "--all" } else { args.required("seat")? };
        let (provider_args, payload) = request(target, &specs, &startup_attachments)?;
        if !dry_run || has_acp { verify_pre()?; }
        let mut saved_runtimes = Vec::new();
        for spec in &specs {
            if let Some(saved) = take_runtime(spec)? { saved_runtimes.push(saved); }
        }
        if !dry_run && let Err(err) = verify_pre() {
            return Err(saved_runtimes.into_iter().fold(err, |acc, s| rollback_error(acc, Some(s))));
        }
        let result = if all {
            runner.invoke_entry_status(&session_host, &provider_args, &payload, false).and_then(|(st, out)| {
                if !st.success() {
                    if st.code() == Some(1) && let Ok(mut parsed) = json_ccj::parse(&out)
                        && parsed.get("seats").and_then(Value::as_array).is_some() {
                        if let Some(obj) = parsed.as_object_mut() { obj.insert("ok".into(), Value::Bool(false)); }
                        return Ok(parsed);
                    }
                    return Err(ShellError::ProviderExecFailed);
                }
                json_ccj::parse(&out).map_err(|_| WireError::ProviderInvalidResponse.into())
            })
        } else {
            runner.invoke_entry_status(&session_host, &provider_args, &payload, false).and_then(|(status, out)| {
                if status.success() && svc_plan.is_empty() {
                    let parsed = json_ccj::parse(&out).map_err(|_| WireError::ProviderInvalidResponse)?;
                    if parsed.get("seats").is_none() {
                        if !parsed.is_object()
                            || parsed.get("dry_run").is_some_and(|v| !v.is_boolean())
                            || (!dry_run && parsed.get("dry_run") == Some(&Value::Bool(true)))
                            || parsed.get("ok") != Some(&Value::Bool(true))
                            || text(&parsed, "/code").is_some_and(|c| !c.is_empty())
                            || text(&parsed, "/seat").is_some_and(|s| s != target)
                            || matches!(text(&parsed, "/action"), Some("error"))
                            || matches!(text(&parsed, "/status"), Some("error"))
                        {
                            return Err(WireError::ProviderInvalidResponse.into());
                        }
                        return Ok(parsed);
                    }
                }
                let (mut reply, row, failed, clean_refusal) = seat_outcome(status, &out, target, dry_run, !svc_plan.is_empty())?;
                if clean_refusal { for saved in saved_runtimes.drain(..) { restore_runtime(Some(saved))?; } }
                if let Some(obj) = reply.as_object_mut() {
                    obj.insert("seats".into(), Value::Array(vec![row]));
                    if failed { obj.insert("ok".into(), Value::Bool(false)); }
                    if !startup_attachments.is_empty() { obj.insert("startup_attachments".into(), Value::Object(startup_attachments.clone())); }
                    if !svc_rows.is_empty() { obj.insert("services".into(), Value::Array(svc_rows.clone())); }
                }
                Ok(reply)
            })
        };
        let mut reply = match result {
            Ok(r) => r,
            Err(err) => return Err(saved_runtimes.into_iter().fold(err, |acc, s| rollback_error(acc, Some(s)))),
        };
        strip_runner_plan_env(&mut reply);
        drop(svc_lock);
        if !svc_rows.is_empty() && reply.get("services").is_none() && reply.get("truncated") != Some(&Value::Bool(true)) && let Some(o) = reply.as_object_mut() {
            o.insert("services".into(), Value::Array(svc_rows));
        }
        if !startup_attachments.is_empty()
            && reply.get("truncated") != Some(&Value::Bool(true))
            && let Some(obj) = reply.as_object_mut() {
            obj.insert("startup_attachments".into(), Value::Object(startup_attachments));
        }
        let any_failed = reply.get("seats").and_then(Value::as_array).is_some_and(|list| {
            list.iter().any(|s| {
                s.get("ok") == Some(&Value::Bool(false))
                    || s.get("status").and_then(Value::as_str) == Some("error")
                    || s.get("action").and_then(Value::as_str) == Some("error")
            })
        });
        if any_failed && let Some(obj) = reply.as_object_mut() {
            obj.insert("ok".into(), Value::Bool(false));
        }
        if let Some(seats) = reply.get("seats").and_then(Value::as_array) {
            let mut stderr = io::stderr().lock();
            for seat_entry in seats {
                if let Some(banner) = render_quarantine_skipped_banner(seat_entry) {
                    let _ = output(&mut stderr, banner);
                }
            }
        }
        if attach {
            let seat = args.required("seat")?;
            let matched_ok = reply.get("ok") != Some(&Value::Bool(false))
                && reply.get("seats").and_then(Value::as_array).is_some_and(|list| {
                    list.iter().any(|s| {
                        s.get("seat").and_then(Value::as_str) == Some(seat)
                            && (s.get("ok") == Some(&Value::Bool(true))
                                || matches!(
                                    s.get("status").and_then(Value::as_str),
                                    Some("started" | "restarted" | "already_running")
                                ))
                    })
                });
            if !matched_ok {
                if let Some(obj) = reply.as_object_mut() {
                    obj.insert("ok".into(), Value::Bool(false));
                }
                bound_up_envelope(&mut reply, 1, true, seat);
                return Ok(reply);
            }
            // Re-emit degraded warnings right before entering the interactive attach TTY.
            for run in &attachment_runs {
                if let Some(banner) =
                    render_degraded_banner(&run.snapshot, run.startup_log.as_deref()) {
                    let _ = output(&mut io::stderr().lock(), banner);
                }
            }
            let mut cmd = Command::new(&session_host.executable);
            cmd.args(session_host.args.as_deref().unwrap_or_default()).args([
                    "attach",
                    "--home",
                    &store.active_home().to_string_lossy(),
                    "--execution",
                    seat,
                ]);
            if let Some(theme) = ui_theme {
                cmd.args(["--ui-theme", theme]);
            }
            cmd.env_clear();
            for key in [
                "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TERM", "TERM_PROGRAM", "LANG",
                "LC_ALL", "COLORTERM", "SSH_TTY",
            ] {
                if let Some(value) = std::env::var_os(key) {
                    cmd.env(key, value);
                }
            }
            if let Some(env) = &session_host.env {
                cmd.envs(env);
            }
            let status = cmd.status()?;
            self.attached_local.set(true);
            let code = status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
            let mut wrapped = json!({"ok":status.success(),"exit_code":code,"attached":seat,"up":reply});
            bound_up_envelope(&mut wrapped, 1, !status.success(), seat);
            return Ok(wrapped);
        }
        bound_up_envelope(&mut reply, specs.len(), any_failed, target);
        Ok(reply)
    }
    fn verify_up_preimages(&self, loaded: &curator_shell::config_store::LoadedConfig, store: &SeatStore, specs: &[LaunchSpec], hashes: &[String]) -> Result<()> {
        self.api.store.verify_preimages(loaded)?;
        for (spec, sha) in specs.iter().zip(hashes) { shared(store.verify_launch_preimage_in_active(&spec.seat, sha))?; }
        Ok(())
    }
    fn run_shared_query(&self, build: impl FnOnce(&mut ApiOptions, &mut BTreeSet<String>) -> Result<(curator_wire::agentquery::Query, bool)>, human_preset: bool) -> Result<Value> {
        let (mut options, mut seen) = (self.options, BTreeSet::new());
        if self.format_explicit { seen.insert("--format".into()); }
        if options.confirm { seen.insert("--confirm".into()); }
        if options.dry_run { seen.insert("--dry-run".into()); }
        let (query, mutation) = build(&mut options, &mut seen)?;
        self.force_json.set(matches!(options.format, OutputFormat::Json));
        let (value, rendered) = self.api.execute_rendered(&query, mutation, options)?;
        let rendered = if human_preset && matches!(options.format, OutputFormat::Compact) { curator_shell::human::format_preset(&query, &value) } else { rendered };
        self.raw.set(true);
        Ok(Value::String(rendered))
    }
    fn service_cmd(&self, action: &str, rest: &[String]) -> Result<Value> {
        if !matches!(action, "start" | "stop" | "status") {
            return self.run_shared_query(|o, s| curator_shell::service_query(action, rest, o, s), false);
        }
        if self.options.dry_run { return invalid_detail("service start/stop/status does not support --dry-run"); }
        let (mut it, mut name, mut extra, mut seen_fmt, mut dash) = (rest.iter().map(String::as_str), None, Vec::new(), self.format_explicit, false);
        while let Some(arg) = it.next() {
            if !dash && arg == "--" { dash = true; continue; }
            if !dash && arg.starts_with("--") {
                let (f, inline) = arg.split_once('=').map_or((arg, None), |(a, b)| (a, Some(b)));
                if f == "--dry-run" { return invalid_detail("service start/stop/status does not support --dry-run"); }
                if !matches!(f, "--json" | "--format") { return Err(WireError::UnknownField.into()); }
                if seen_fmt { return Err(WireError::DuplicateArgument.into()); }
                seen_fmt = true;
                match f {
                    "--json" if inline.is_none() => self.force_json.set(true),
                    "--format" => match inline.or_else(|| it.next()).ok_or(WireError::InvalidKnobValue)? { "json" => self.force_json.set(true), "compact" => {}, _ => return invalid() },
                    _ => return invalid(),
                }
            } else if name.is_none() { name = Some(ServiceName::parse(arg)?); } else { extra.push(arg.to_owned()); }
        }
        let svc = name.ok_or(WireError::InvalidKnobValue)?;
        let loaded = self.api.store.load_effective()?;
        match action {
            "start" => services::run_service_start(&self.api.store, &loaded, &svc, &extra),
            "stop" => if !extra.is_empty() { invalid() } else { services::run_service_stop(&self.api.store, &loaded, &svc) },
            _ => services::run_service_status(&self.api.store, &loaded, &svc, &extra),
        }
    }
    fn down(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(tail, "seat", "preset", "all dry_run json")?;
        let preset = args.get("preset").map(PresetName::parse).transpose()?;
        if usize::from(args.has("seat")) + usize::from(args.has("all")) + usize::from(preset.is_some()) != 1 { return invalid_detail("specify exactly one of SEAT, --all, or --preset"); }
        if preset.is_some() && (self.config_override.is_some() || self.api.store.paths.user_override().is_some()) { return invalid(); }
        let dry_run = self.options.dry_run || args.has("dry_run");
        if args.has("json") { self.force_json.set(true); }
        let loaded = self.api.store.load_effective()?;
        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
        let store = shared(SeatStore::discover_from(&self.api.store.paths.home_dir))?;
        if !dry_run && store.active_home() != store.sanctuary_home { return Err(ShellError::from(CoreError::PolicyPathUntrusted).with_detail("legacy session root is read-only; migrate sessions to ~/.curator/host before running down")); }
        let (specs, hashes): (Vec<LaunchSpec>, Vec<String>) = if let Some(ref name) = preset {
            ConfigStore::preset_from_loaded(&loaded, name)?.seats.iter().map(|s| shared(store.read_launch_in_active_with_plugins(s, &plugins))).collect::<Result<Vec<_>>>()?.into_iter().unzip()
        } else if args.has("all") {
            shared(store.list_seat_names())?.iter().map(|s| shared(store.read_launch_in_active_with_plugins(s, &plugins))).collect::<Result<Vec<_>>>()?.into_iter().unzip()
        } else {
            let (spec, sha) = shared(store.read_launch_in_active_with_plugins(SeatName::parse(args.required("seat")?)?.as_str(), &plugins))?;
            (vec![spec], vec![sha])
        };
        let runner = self.runner();
        let host = if dry_run { None } else {
            let h = runner.admit_role(ProviderRole::SessionHost, &loaded)?;
            check_host_env(&h)?;
            Some(h)
        };
        services::run_down(&self.api.store, &loaded, &store, &runner, host.as_ref(), &specs, &hashes, dry_run)
    }
    fn doctor(&self, tail: &[String]) -> Result<Value> {
        let args = Args::parse(tail, "", "harness", "strict live")?;
        if args.has("live") { self.check_launch_source()?; }
        let harness = args.get("harness").map(Harness::parse).transpose()?;
        let config = self.api.store.show_status().unwrap_or_else(|e| error_value(&e));
        // Keep both diagnostics even when one provider is unavailable.
        let runtime = (|| {
            if let Some(h) = harness {
                self.require_harness(h)?;
            }
            self.runner().runtime_drift(harness, args.has("strict"))
        })();
        let session = SeatStore::discover_from(&self.api.store.paths.home_dir).map_err(profile_error)
            .and_then(|store| {
                self.runner().invoke_role(
                    ProviderRole::SessionHost,
                    &[
                        "doctor".into(),
                        "--home".into(),
                        store.active_home().to_string_lossy().into_owned(),
                        "--json".into(),
                    ],
                    &[],
                )
            });
        let (runtime, human) = match runtime {
            Ok(report) => (serde_json::to_value(&report)?, render_drift_report(&report)),
            Err(e) => (error_value(&e), format!("Runtime provider: {}", e.code())),
        };
        let session = session.unwrap_or_else(|e| error_value(&e));
        // HW-PROV-010: an unconfigured skill runtime is the healthy inert default, never a failure.
        let skill_runtime = (|| match self.runner().is_skill_runtime_configured()? {
            false => Ok(json!({"configured": false, "mode": "inert"})),
            true => Ok(json!({"configured": true, "mode": "runtime", "capabilities": self.runner().skill_runtime_capabilities(None)?})),
        })().unwrap_or_else(|e: ShellError| error_value(&e));
        let (attachments, att_summary, att_strict_ok) = self.doctor_attachments();
        let live = if args.has("live") {
            Some(self.doctor_live(harness))
        } else {
            None
        };
        let live_ok = live.as_ref().is_none_or(|v| v.get("ok").and_then(Value::as_bool) == Some(true));
        let ok = config.get("error").is_none()
            && skill_runtime.get("error").is_none()
            && runtime.get("healthy").and_then(Value::as_bool) == Some(true)
            && (session.get("ok").and_then(Value::as_bool) == Some(true)
                || session.get("healthy").and_then(Value::as_bool) == Some(true))
            && session.get("ok").and_then(Value::as_bool) != Some(false)
            && session.get("healthy").and_then(Value::as_bool) != Some(false)
            && (!args.has("strict")
                || (runtime.get("warn_count").and_then(Value::as_i64) == Some(0) && att_strict_ok))
            && live_ok;
        let session_summary = if let (Some(healthy), Some(errors), Some(warnings)) = (
            session.get("healthy").and_then(Value::as_bool),
            session.get("error_count").and_then(Value::as_u64),
            session.get("warn_count").and_then(Value::as_u64),
        ) {
            let status_word = if healthy { "healthy" } else { "unhealthy" };
            match (
                session.get("active_sessions").and_then(Value::as_u64),
                session.get("sessions_total").and_then(Value::as_u64),
            ) {
                (Some(active), Some(total)) => format!(
                    "Session host: {status_word} ({errors} errors, {warnings} warnings, {active}/{total} active sessions)"
                ),
                _ => format!("Session host: {status_word} ({errors} errors, {warnings} warnings)"),
            }
        } else {
            format!(
                "Session host: {}\n{}",
                if session.get("ok").and_then(Value::as_bool) == Some(false)
                    || session.get("healthy").and_then(Value::as_bool) == Some(false) {
                    "unhealthy"
                } else {
                    "checked"
                },
                self.api.render(&session, OutputFormat::Compact)?
            )
        };
        let mut human = format!("{human}\n{session_summary}");
        if let Some(summary) = att_summary {
            human = format!("{human}\n{summary}");
        }
        if let Some(live_val) = &live {
            let status = if live_ok { "ok" } else { "failed" };
            human = format!("{human}\nLive smoke: {status}");
            return Ok(json!({"ok":ok,"config":config,"runtime_provider":runtime,"session_host":session,"skill_runtime":skill_runtime,"attachments":attachments,"live":live_val,"human_report":human}));
        }
        Ok(
            json!({"ok":ok,"config":config,"runtime_provider":runtime,"session_host":session,"skill_runtime":skill_runtime,"attachments":attachments,"human_report":human}),
        )
    }
    fn doctor_attachments(&self) -> (Value, Option<String>, bool) {
        let count = self.api.store.load_effective().ok()
            .and_then(|l| l.effective().raw().get("attachments").and_then(Value::as_object).map(serde_json::Map::len))
            .unwrap_or(0);
        if count == 0 {
            return (
                json!({"configured": false, "overall_status": "ok", "attachments": []}),
                None,
                true,
            );
        }
        let store = match SeatStore::discover_from(&self.api.store.paths.home_dir) {
            Ok(s) => s,
            Err(e) => return (error_value(&profile_error(e)), Some("Attachments: unavailable".into()), false),
        };
        let profile = self.selected(None).ok().flatten().unwrap_or_default();
        let session_dir = store.active_home().join("sessions/doctor");
        let ctx = AttachmentContext {
            op: "check",
            seat: "doctor",
            profile: &profile,
            workspace: "",
            session_dir: &session_dir,
        };
        match check_registered_attachments(&self.api.store, None, &ctx) {
            Ok(snap) => {
                let mut line = format!(
                    "Attachments: {} ({} slots)",
                    snap.overall_status.as_str(),
                    snap.attachments.len()
                );
                if let Some(banner) = render_degraded_banner(&snap, None) {
                    line = format!("{line}\n{banner}");
                }
                let ok = snap.overall_status != AttachmentStatus::Unavailable;
                let value = json!({
                    "configured": true,
                    "overall_status": snap.overall_status,
                    "attachments": snap.attachments,
                });
                (value, Some(line), ok)
            }
            Err(e) => (error_value(&e), Some(format!("Attachments: {}", e.code())), false),
        }
    }
    fn doctor_live(&self, requested: Option<Harness>) -> Value {
        if let Err(e) = self.check_launch_source() { return error_value(&e); }
        let loaded = match self.api.store.load_effective() {
            Ok(l) => l,
            Err(e) => return json!({"ok": false, "error": error_value(&e)}),
        };
        let profile = match self.selected(None) {
            Ok(Some(p)) => Some(p),
            Ok(None) => self.profile_names().ok().and_then(|mut v| (!v.is_empty()).then(|| v.remove(0))),
            Err(e) => return json!({"ok": false, "error": error_value(&e)}),
        };
        let target = match requested {
            Some(h) => Ok(h),
            None => self.mask().and_then(|mask| {
                let parsed = parse_harness_mask(mask)?;
                let candidates: Vec<Harness> = loaded.effective().raw().get("default_agents")
                    .and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
                    .filter_map(|name| Harness::parse(name).ok()).chain(CATALOG).filter(|h| {
                        harness_effect_allowed(parsed, *h).is_ok()
                    }).collect();
                if let Some(ref p) = profile
                    && let Some(present) = candidates.iter().copied().find(|h| self.resolve(p, *h).is_ok()) {
                    return Ok(present);
                }
                candidates.into_iter().next().ok_or_else(|| ShellError::from(CoreError::HarnessDisabled))
            }),
        };
        let (env_resolve, launch_compile, resolve_ok, compile_ok) = match (profile, target) {
            (Some(profile), Ok(harness)) => match self.resolve(&profile, harness) {
                Ok(resolved) => {
                    let compile = (|| -> Result<Value> {
                        let spec = LaunchSpec::parse(&serde_json::to_vec(&json!({
                            "version": "launch-spec/v1",
                            "seat": "doctor-live",
                            "harness": harness.canonical(),
                            "environment": profile,
                            "backend": "native"
                        }))?)?;
                        let plugins = PluginsConfig::from_config_value(loaded.effective().raw())?;
                        let mut req = build_launch_compile_request(
                            spec,
                            None,
                            Some(harness.canonical().into()),
                            resolved.get("home").and_then(Value::as_str).map(str::to_owned),
                            None,
                        );
                        req.env = Some(compile_request_env(&self.api.store.paths.home_dir, &resolved)?);
                        let compiled = self.runner().runtime_launch_compile_with_plugins(&req, &plugins, &loaded)?;
                        if parse_provider_system(&compiled.system)? != harness {
                            return Err(WireError::ProviderInvalidResponse.into());
                        }
                        let canonical_bin = validated_executable(&compiled.binary)?;
                        Ok(json!({
                            "ok": true,
                            "system": compiled.system,
                            "binary": canonical_bin,
                            "tool_release": compiled.tool_release
                        }))
                    })();
                    let (c_val, c_ok) = match compile {
                        Ok(v) => (v, true),
                        Err(e) => (error_value(&e), false),
                    };
                    (json!({"ok": true, "profile": profile, "harness": harness.canonical(), "env_keys": resolved.get("env").and_then(Value::as_object).map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default()}), c_val, true, c_ok)
                }
                Err(e) => (error_value(&e), json!({"ok": false, "skipped": true}), false, false),
            },
            (None, _) => (
                json!({"ok": true, "skipped": true, "reason": "no_installed_profile"}),
                json!({"ok": true, "skipped": true, "reason": "no_installed_profile"}),
                true,
                true,
            ),
            (_, Err(e)) => (error_value(&e), json!({"ok": false, "skipped": true}), false, false),
        };
        let saved = SeatStore::discover_from(&self.api.store.paths.home_dir).and_then(|s| s.list_seat_names());
        let (up_dry_run, up_ok) = match saved {
            Err(e) => (error_value(&profile_error(e)), false),
            Ok(names) if names.is_empty() => (json!({"ok":true,"skipped":true,"reason":"no_saved_seats"}), true),
            Ok(names) => match self.up_inner(&["--all".into()], true) {
                Ok(rep) => {
                    let rows = rep.get("seats").and_then(Value::as_array);
                    let ok = rep.get("ok") != Some(&Value::Bool(false)) && rows.is_some_and(|s| s.len() >= names.len());
                    (json!({"ok":ok,"seats":rows.map(Vec::len).unwrap_or(0)}), ok)
                }
                Err(e) => (error_value(&e), false),
            }
        };
        json!({
            "ok": resolve_ok && compile_ok && up_ok,
            "env_resolve": env_resolve,
            "launch_compile": launch_compile,
            "up_dry_run": up_dry_run,
        })
    }
    /// `skill exec`: one command an installed profile grants `mode: "runtime"` (`HW-CORE-011`). The
    /// caller names only the command; `ProfileManager::exec_skill_command` derives everything else
    /// from the lock and re-verifies the source, and `ProviderRunner` re-gates every call.
    fn skill_exec(&self, rest: &[String]) -> Result<Value> {
        let mut parts = rest.splitn(2, |a| a == "--");
        let (head, argv) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
        let (mut flags, mut env, mut iter) = (Vec::new(), BTreeMap::new(), head.iter());
        while let Some(arg) = iter.next() {
            let pair = match arg.strip_prefix("--env") {
                Some("") => iter.next().map(String::as_str),
                Some(inline) => inline.strip_prefix('='),
                None => {
                    flags.push(arg.clone());
                    continue;
                }
            };
            let (key, value) = pair.and_then(|p| p.split_once('=')).ok_or(WireError::InvalidKnobValue)?;
            if env.insert(key.to_owned(), value.to_owned()).is_some() {
                return Err(ShellError::from(WireError::DuplicateArgument).with_detail(format!("duplicate --env {}", sanitize_token(key))));
            }
        }
        let args = Args::parse(&flags, "", "profile skill command project_root cwd timeout max_output", "")?;
        let number = |key: &str, default: u32| args.get(key).map_or(Ok(default), |v| v.parse().map_err(|_| WireError::InvalidKnobValue));
        let project_root = match args.get("project_root") {
            Some(dir) => dir.to_owned(),
            None => std::env::current_dir()?.to_str().ok_or(WireError::InvalidKnobValue)?.to_owned(),
        };
        let input = SkillExecInput {
            profile: self.current(args.get("profile"))?,
            skill: args.required("skill")?.into(),
            command: args.required("command")?.into(),
            project_root,
            cwd: args.get("cwd").unwrap_or(".").into(),
            timeout_seconds: number("timeout", 5)?,
            max_output_bytes: number("max_output", 131_072)?,
            env,
            args: argv.to_vec(),
        };
        let out = shared(self.manager().exec_skill_command(&input))?;
        Ok(json!({"ok": out.exit_code == Some(0), "exec": out}))
    }
    fn dispatch(&self) -> Result<Value> {
        let (command, tail) = split(&self.args, "guide");
        let (action, rest) = if matches!(command, "preset" | "seat" | "service") && tail.first().is_some_and(|s| s.starts_with('-')) {
            ("list", tail)
        } else { split(tail, "list") };
        match command {
            "guide" => {
                Args::parse(tail, "", "", "")?;
                self.api.guide()
            }
            "schema" => {
                Args::parse(tail, "", "", "")?;
                Ok(self.api.schema())
            }
            "q" | "m" => match tail {
                [dsl] => self.api.execute(dsl, command == "m", self.options),
                _ => invalid(),
            },
            "runtime" | "provider" => self.registry(command, action, rest),
            "attachment" => self.attachment(action, rest),
            "service" => self.service_cmd(action, rest),
            "plugin" => self.run_shared_query(|o, s| curator_shell::plugin_query(tail, o, s), false),
            "preset" => self.run_shared_query(|o, s| curator_shell::preset_query(action, rest, o, s), true),
            "seat" => self.seat(action, rest),
            "profile" => self.profile(action, rest),
            "env" => self.environment(action, rest),
            "run" => self.launch(tail),
            "up" => self.up(tail),
            "down" => self.down(tail),
            "doctor" => self.doctor(tail),
            "skill" if action == "check" => {
                let args = Args::parse(rest, "path", "", "")?;
                skill_check(Path::new(args.required("path")?))
            }
            "skill" if action == "exec" => self.skill_exec(rest),
            "skill" => invalid(),
            _ => invalid(),
        }
    }
}
fn check_host_env(host: &curator_wire::providers_wire::ProviderEntry) -> Result<()> {
    if host.env.as_ref().is_some_and(|env| env.keys().any(|k| matches!(k.as_str(),
        "HALIGWARD_CONFIG" | "HALIGWARD_HOME" | "HALIGWARD_SYSTEM_CONFIG" | "ARCHON_CONFIG" | "ARCHON_HOME"
        | "ARCHON_SYSTEM_CONFIG" | "CURATOR_CONFIG" | "CURATOR_HOME" | "CURATOR_SYSTEM_CONFIG"))) {
        return invalid_detail("session_host provider env cannot override config selectors");
    }
    Ok(())
}
fn restore_runtime(saved: Option<(PathBuf, Vec<u8>)>) -> Result<()> {
    if let Some((path, bytes)) = saved {
        restore_file_if_absent(&path, &bytes, 0o600).map_err(|e| {
            let detail = format!("runtime_restore_failed: {e}");
            ShellError::from(CoreError::EvidenceUnavailable).with_detail(detail)
        })?;
    }
    Ok(())
}
fn rollback_error(err: ShellError, saved: Option<(PathBuf, Vec<u8>)>) -> ShellError {
    match restore_runtime(saved) {
        Ok(()) => err,
        Err(restore) => {
            let detail = format!("{}: {}", err.detail().unwrap_or(err.code()), restore.detail().unwrap_or(restore.code()));
            err.with_detail(detail)
        }
    }
}
fn seat_outcome(status: std::process::ExitStatus, out: &[u8], seat: &str, dry_run: bool, strict_lifecycle: bool) -> Result<(Value, Value, bool, bool)> {
    let invalid = || ShellError::from(WireError::ProviderInvalidResponse);
    let bad_exit = || if status.success() { invalid() } else { ShellError::ProviderExecFailed };
    if !status.success() && status.code() != Some(1) { return Err(bad_exit()); }
    let mut reply = json_ccj::parse(out).map_err(|_| bad_exit())?;
    let seats = reply.get_mut("seats").and_then(Value::as_array_mut).ok_or_else(bad_exit)?;
    if seats.len() != 1 { return Err(invalid()); }
    let row = seats.pop().ok_or_else(invalid)?;
    if text(&row, "/seat") != Some(seat) { return Err(invalid()); }
    let ok = |v: &Value| v.get("ok").map(|b| b.as_bool().ok_or_else(invalid)).transpose();
    let (top_ok, row_ok) = (ok(&reply)?, ok(&row)?);
    if reply.get("dry_run").is_some_and(|v| !v.is_boolean()) { return Err(invalid()); }
    let top_code = match reply.get("code") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then_some(s.as_str()),
        _ => return Err(invalid()),
    };
    let code_str = match row.get("code") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => (!s.is_empty()).then_some(s.as_str()),
        _ => return Err(invalid()),
    };
    let has_err_code = code_str.is_some();
    if (has_err_code && row_ok == Some(true)) || (top_code.is_some() && (top_ok == Some(true) || row_ok == Some(true))) { return Err(invalid()); }
    let failed = row_ok == Some(false) || text(&row, "/status") == Some("error")
        || text(&row, "/action") == Some("error") || has_err_code || top_code.is_some();
    if !status.success() && !failed { return Err(invalid()); }
    let tag = |key: &str| row.get(key).map(|v| match v.as_str() {
        Some(s @ ("started" | "restarted" | "already_running" | "dry_run" | "error")) => Ok(s),
        _ => Err(invalid()),
    }).transpose();
    let (state, action) = (tag("status")?, tag("action")?);
    if state.is_some() && action.is_some() && state != action { return Err(invalid()); }
    let attempted = state.or(action);
    if attempted == Some("error") && row_ok == Some(true) { return Err(invalid()); }
    if status.success() && has_err_code && row_ok != Some(false) && matches!(attempted, Some("started" | "restarted" | "already_running" | "dry_run")) { return Err(invalid()); }
    if !dry_run && (reply.get("dry_run") == Some(&Value::Bool(true)) || attempted == Some("dry_run")) { return Err(invalid()); }
    if !failed && (top_ok == Some(false) || (row_ok.is_none() && attempted.is_none())) { return Err(invalid()); }
    if !failed && strict_lifecycle && !dry_run && !matches!(attempted, Some("started" | "restarted" | "already_running")) { return Err(invalid()); }
    let clean_refusal = failed && matches!(code_str, Some(
        "invalid_seat_launch_spec" | "seat_launch_spec_not_found" | "invalid_interactive_backend"
        | "invalid_seat_name" | "headless_plan_not_found" | "invalid_request"
        | "invalid_haligward_bin" | "up_lock_failed" | "up_in_progress"
    ));
    Ok((reply, row, failed, clean_refusal))
}
fn sanitize_obj_fields(obj: &mut serde_json::Map<String, Value>, keys: &[&str]) {
    for &k in keys {
        if let Some(v) = obj.get(k).cloned() {
            let s = v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string());
            obj.insert(k.into(), json!(services::sanitize_summary(s.as_bytes())));
        }
    }
}
fn strip_runner_plan_env(v: &mut Value) {
    if let Some(rp) = v.get_mut("runner_plan").and_then(Value::as_object_mut) { rp.remove("env"); }
    if let Some(seats) = v.get_mut("seats").and_then(Value::as_array_mut) {
        for s in seats { if let Some(rp) = s.get_mut("runner_plan").and_then(Value::as_object_mut) { rp.remove("env"); } }
    }
}
fn bound_up_envelope(reply: &mut Value, seat_count: usize, failed: bool, label: &str) {
    if json_ccj::canonical(reply).is_ok() { return; }
    let Some(obj) = reply.as_object_mut() else { return };
    if let Some(up) = obj.get_mut("up") { bound_up_envelope(up, seat_count, failed, label); }
    obj.retain(|k, _| words("ok dry_run preset error code message seats services startup_attachments attached exit_code up", k));
    sanitize_obj_fields(obj, &["preset", "error", "code", "message", "attached"]);
    if let Some(Value::Array(rows)) = obj.get_mut("seats") { rows.iter_mut().for_each(PresetResults::compact); }
    if let Some(Value::Array(svcs)) = obj.get_mut("services") { svcs.iter_mut().for_each(PresetResults::compact_service); }
    if let Some(Value::Object(map)) = obj.get_mut("startup_attachments") {
        for snap in map.values_mut() { *snap = json!({"overall_status": snap.get("overall_status")}); }
    }
    if failed { obj.insert("ok".into(), json!(false)); }
    obj.insert("truncated".into(), json!(true));
    let _ = output(&mut io::stderr().lock(), format_args!("[WARN] {} reply exceeded 1 MiB and was compacted.", sanitize_token(label)));
    if json_ccj::canonical(&Value::Object(obj.clone())).is_err() {
        let failed_count = obj.get("seats").and_then(Value::as_array)
            .map_or(usize::from(failed), |r| r.iter().filter(|s| s.get("ok") == Some(&Value::Bool(false))).count());
        obj.remove("startup_attachments");
        if let Some(Value::Array(svcs)) = obj.get_mut("services") { svcs.truncate(16); }
        if let Some(Value::Array(rows)) = obj.get_mut("seats") {
            let (mut fail_rows, mut ok_rows): (Vec<_>, Vec<_>) = rows.drain(..).partition(|s| s.get("ok") == Some(&Value::Bool(false)));
            fail_rows.truncate(64);
            ok_rows.truncate(64usize.saturating_sub(fail_rows.len()));
            fail_rows.extend(ok_rows);
            *rows = fail_rows;
        }
        obj.insert("seat_count".into(), json!(seat_count));
        obj.insert("failed_count".into(), json!(failed_count));
        if json_ccj::canonical(&Value::Object(obj.clone())).is_err() {
            let dry_val = obj.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            *reply = if obj.contains_key("up") {
                json!({"ok": !failed, "exit_code": obj.get("exit_code").and_then(Value::as_i64).unwrap_or(1), "attached": sanitize_token(label), "truncated": true, "up": {"ok": !failed, "truncated": true, "seat_count": seat_count, "failed_count": failed_count}})
            } else {
                json!({"ok": !failed, "dry_run": dry_val, "truncated": true, "seat_count": seat_count, "failed_count": failed_count, "seats": []})
            };
        }
    }
}
#[derive(Default)]
struct PresetResults {
    rows: Vec<Value>,
    count: usize,
    bytes: usize,
    failed: bool,
    truncated: bool,
}
impl PresetResults {
    fn compact(row: &mut Value) {
        if let Some(obj) = row.as_object_mut() {
            let ok = !["status", "action"].iter().any(|&k| obj.get(k).and_then(Value::as_str) == Some("error"));
            obj.entry("ok").or_insert(json!(ok));
            obj.retain(|k, _| words("seat ok status action code error quarantine_skipped", k));
            sanitize_obj_fields(obj, &["code", "error"]);
            if let Some(q) = obj.get("quarantine_skipped").cloned() {
                obj.insert("quarantine_skipped".into(), json!({"summary": services::sanitize_summary(q.to_string().as_bytes())}));
            }
        }
    }
    fn record(&mut self, mut row: Value, failed: bool) {
        self.count += 1;
        self.failed |= failed;
        // Once even the summaries overflow, finish dispatch without retaining more output.
        if self.bytes > json_ccj::MAX_JSON_BYTES { return; }
        if self.truncated { Self::compact(&mut row); }
        let size = |row: &Value| json_ccj::canonical(row).map_or(json_ccj::MAX_JSON_BYTES + 1, |b| b.len());
        self.bytes += size(&row);
        self.rows.push(row);
        if !self.truncated && self.bytes > json_ccj::MAX_JSON_BYTES {
            self.truncated = true;
            self.rows.iter_mut().for_each(Self::compact);
            self.bytes = self.rows.iter().map(size).sum();
        }
    }
    fn compact_service(row: &mut Value) {
        if let Some(obj) = row.as_object_mut() {
            obj.retain(|k, _| words("name ok action code error hint", k));
            sanitize_obj_fields(obj, &["code", "error", "hint"]);
        }
    }
    fn finish(self, name: Option<PresetName>, dry_run: bool, snapshots: serde_json::Map<String, Value>, svc_rows: Vec<Value>) -> Result<Value> {
        let mut reply = serde_json::Map::from_iter([
            ("ok".into(), json!(!self.failed)), ("dry_run".into(), json!(dry_run)),
            ("seats".into(), Value::Array(self.rows)),
        ]);
        if let Some(ref p) = name { reply.insert("preset".into(), json!(p)); }
        if !snapshots.is_empty() { reply.insert("startup_attachments".into(), Value::Object(snapshots)); }
        if !svc_rows.is_empty() { reply.insert("services".into(), Value::Array(svc_rows)); }
        if self.truncated { reply.insert("truncated".into(), json!(true)); }
        let mut val = Value::Object(reply);
        let label = name.as_ref().map_or("--all", |p| p.as_str());
        if self.truncated {
            if let Some(Value::Array(svcs)) = val.get_mut("services") { svcs.iter_mut().for_each(Self::compact_service); }
            if let Some(Value::Object(map)) = val.get_mut("startup_attachments") {
                for snap in map.values_mut() { *snap = json!({"overall_status": snap.get("overall_status")}); }
            }
            let _ = output(&mut io::stderr().lock(), "[WARN] preset output exceeded 1 MiB. Showing seat summaries.");
        }
        bound_up_envelope(&mut val, self.count, self.failed, label);
        Ok(val)
    }
}
fn shared<T>(result: std::result::Result<T, ProfileError>) -> Result<T> {
    result.map_err(profile_error)
}
fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}
fn words(set: &str, key: &str) -> bool {
    set.split_whitespace().any(|word| word == key)
}
fn split<'a>(args: &'a [String], default: &'a str) -> (&'a str, &'a [String]) {
    args.split_first().map(|(head, tail)| (head.as_str(), tail)).unwrap_or((default, &[]))
}
/// `HW-PARITY-007` (`P2`): `ok` of a status view is true iff no inspected home reports drift.
fn clean(report: &HomeMaterializeReport) -> bool {
    report.homes.iter().all(|h| h.drift.is_empty())
}
/// `env resolve --format shell|env`: one binding per line, single-quoted for `shell`.
fn env_lines(resolved: &Value, shell: bool) -> Result<String> {
    let env = resolved.get("env").and_then(Value::as_object).ok_or(WireError::InvalidKnobValue)?;
    let mut lines = Vec::new();
    for (key, value) in env {
        let value = value.as_str().filter(|v| !v.contains(['\n', '\0'])).ok_or(CoreError::PathEscapeRefused)?;
        lines.push(if shell { format!("export {key}='{}'", value.replace('\'', "'\\''")) } else { format!("{key}={value}") });
    }
    Ok(lines.join("\n"))
}
/// `HW-ENV-010`: a `--workspace` value as a path. Empty, control-character and `..` values refuse
/// before any filesystem access; a relative value joins the current directory.
fn cli_workspace_path(raw: &str) -> Result<PathBuf> {
    let path = Path::new(raw);
    if raw.is_empty() || raw.chars().any(char::is_control) || path.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(ShellError::from(CoreError::PathEscapeRefused).with_detail("workspace is not a clean path"));
    }
    Ok(if path.is_absolute() { path.to_owned() } else { std::env::current_dir()?.join(path) })
}
fn home_values(report: HomeMaterializeReport) -> Vec<Value> {
    report.homes.into_iter()
        .map(|h| json!({"harness":h.harness,"marker_version":h.marker_version,"drift":h.drift})).collect()
}
fn resolve_ref_override(args: &Args) -> Result<Option<String>> {
    let selectors = ["ref", "revision", "tag", "range"].into_iter().filter(|k| args.has(k)).count();
    if selectors > 1 {
        return Err(ShellError::from(WireError::DuplicateArgument)
            .with_detail("specify at most one of --ref, --revision, --tag, --range"));
    }
    if let Some(range) = args.get("range") {
        if range.trim().is_empty() {
            return invalid_detail("flag '--range' must not be empty");
        }
        return Ok(Some(format!("{RANGE_PREFIX}{range}")));
    }
    if let Some(tag) = args.get("tag") {
        if tag.is_empty() {
            return invalid_detail("flag '--tag' must not be empty");
        }
        return Ok(Some(if tag.starts_with("refs/tags/") {
            tag.to_owned()
        } else {
            format!("refs/tags/{tag}")
        }));
    }
    Ok(args.get("revision").or_else(|| args.get("ref")).map(str::to_owned))
}
fn command_value_flags(command: &str, action: Option<&str>) -> &'static str {
    match (command, action) {
        ("profile", Some("install")) => "name as ref revision tag range subdir directory",
        ("profile", Some("sync")) => "ref revision tag range",
        ("env", Some("resolve")) => "profile harness format workspace",
        ("profile", Some("compose")) => "harness",
        ("profile", Some("mcp")) => "env",
        ("env", Some("status")) => "profile",
        ("env", Some("config")) => "knob value",
        ("runtime", Some("set")) => "enabled binary credential_store notes",
        ("provider", Some("set")) => "executable entry args timeout_seconds env enabled",
        ("attachment", Some("set")) => "executable entry args allow_env allowed_env_keys ingress_args timeout_seconds enabled",
        ("attachment", Some("check")) => "seat profile workspace",
        ("attachment", Some("resolve")) => "seat home",
        ("up", _) => "preset ui_theme",
        ("down", _) => "preset",
        ("service", Some("set")) => "executable start_arg stop_arg status_arg start_timeout stop_timeout status_timeout enabled format",
        ("service", Some("bind")) => "arg stop_on_down format",
        ("service", Some("start" | "stop" | "status")) => "format",
        ("seat", Some("list")) => "preset home",
        ("preset", Some("set")) => "seats seat description",
        ("seat", Some("sync-config")) => "seat profile home",
        ("seat", Some("onboard")) => "seat home",
        ("run", _) => "profile model reasoning effort workspace seat permissions resume",
        ("doctor", _) => "harness",
        ("skill", Some("exec")) => "profile skill command project_root cwd timeout max_output env",
        _ => "",
    }
}
/// Detect `--help`/`-h`/`help` in either the global prefix or a subcommand slot without
/// ever hijacking value arguments (such as `run codex --model -h`) or tokens after `--`.
fn detect_help(args: &[String]) -> Option<&'static str> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--" => return None,
            "--help" | "-h" => return Some(HELP),
            "help" => {
                let cmd = args.get(i + 1).map(String::as_str);
                let act = args.get(i + 2).map(String::as_str);
                return Some(match cmd {
                    Some(c) => subcommand_help(c, act),
                    None => HELP,
                });
            }
            "--home" | "--config" | "--format" => i += 2,
            "--json" | "--confirm" | "--dry-run" => i += 1,
            _ => break,
        }
    }
    let command = args.get(i)?.as_str();
    let tail = args.get(i + 1..)?;
    if command == "service" {
        return curator_shell::is_service_help(args.get(i..)?).then_some(curator_shell::SERVICE_HELP);
    }
    if matches!(command, "q" | "m") {
        return tail.first().filter(|a| matches!(a.as_str(), "--help" | "-h"))
            .map(|_| subcommand_help(command, None));
    }
    let two_level = matches!(
        command,
        "profile" | "env" | "runtime" | "provider" | "attachment" | "service" | "seat" | "preset" | "skill"
    );
    let (action, rest) = if two_level {
        match tail.split_first() {
            Some((first, _)) if matches!(first.as_str(), "--help" | "-h") => {
                return Some(subcommand_help(command, None));
            }
            Some((first, _)) if matches!(command, "preset" | "seat" | "service") && first.starts_with('-') => (Some("list"), tail),
            Some((first, rest)) => (Some(first.as_str()), rest),
            None => (None, tail),
        }
    } else {
        (None, tail)
    };
    let flags = command_value_flags(command, action);
    let mut iter = rest.iter();
    while let Some(token) = iter.next() {
        if token == "--" {
            return None;
        }
        if matches!(token.as_str(), "--help" | "-h") {
            return Some(subcommand_help(command, action));
        }
        if let Some(flag) = token.strip_prefix("--")
            && !flag.contains('=')
            && words(flags, &flag.replace('-', "_")) {
            iter.next();
        }
    }
    None
}
#[derive(Default)]
struct Args {
    values: BTreeMap<String, String>,
    native: Vec<String>,
}
impl Args {
    fn parse(input: &[String], positional: &str, flags: &str, switches: &str) -> Result<Self> {
        let mut out = Self::default();
        let mut input = input.iter();
        let mut position = positional.split_whitespace();
        while let Some(value) = input.next() {
            if value == "--" {
                if positional != "harness" || !words(flags, "workspace") {
                    return invalid_detail("'--' native arguments are only supported by 'run'");
                }
                out.native.extend(input.cloned());
                break;
            }
            let (key, value) = if let Some(raw_flag) = value.strip_prefix("--") {
                let (raw_key, inline) = match raw_flag.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (raw_flag, None),
                };
                let key = raw_key.replace('-', "_");
                let value = if words(switches, &key) {
                    if inline.is_some() {
                        return invalid_detail(format!(
                            "switch '--{}' does not take a value",
                            sanitize_token(raw_key)
                        ));
                    }
                    "true".into()
                } else if words(flags, &key) {
                    match inline {
                        Some(v) => v.to_owned(),
                        None => input.next().ok_or_else(|| {
                            ShellError::from(WireError::InvalidKnobValue).with_detail(format!(
                                "flag '--{}' requires a value",
                                sanitize_token(raw_key)
                            ))
                        })?.clone(),
                    }
                } else {
                    return Err(ShellError::from(WireError::UnknownField)
                        .with_detail(format!("unknown flag '--{}'", sanitize_token(raw_key))));
                };
                (key, value)
            } else {
                (
                    position.next().ok_or_else(|| {
                        ShellError::from(WireError::InvalidKnobValue)
                            .with_detail("unexpected positional argument")
                    })?.to_string(),
                    value.clone(),
                )
            };
            if out.values.insert(key.clone(), value).is_some() {
                return Err(ShellError::from(WireError::DuplicateArgument)
                    .with_detail(format!("duplicate argument '--{}'", sanitize_token(&key))));
            }
        }
        Ok(out)
    }
    fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
    fn required(&self, key: &str) -> Result<&str> {
        self.get(key).ok_or_else(|| {
            ShellError::from(WireError::InvalidKnobValue)
                .with_detail(format!("missing required argument '{key}'"))
        })
    }
    fn has(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }
}
fn validated_executable(raw: &str) -> Result<PathBuf> {
    let binary = Path::new(raw);
    if !binary.is_absolute() {
        return Err(WireError::ProviderInvalidResponse.into());
    }
    let canonical = fs::canonicalize(binary)?;
    let meta = fs::metadata(&canonical)?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(WireError::ProviderInvalidResponse.into());
    }
    Ok(canonical)
}
const SAFE_LOOKUP_KEYS: [&str; 9] = [
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TERM",
    "TERM_PROGRAM",
    "LANG",
    "LC_ALL",
];
fn baseline_lookup_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in SAFE_LOOKUP_KEYS {
        if let Ok(value) = std::env::var(key)
            && !value.contains('\0') {
            env.insert(key.to_owned(), value);
        }
    }
    env
}
fn baseline_host_env(config: &Value) -> BTreeMap<String, String> {
    let extra = config.pointer("/environments/passable_env_names").and_then(Value::as_array).into_iter()
        .flatten().filter_map(Value::as_str);
    let mut env = baseline_lookup_env();
    for key in extra {
        if !is_s4_forbidden_env_name(key)
            && let Ok(value) = std::env::var(key)
            && !value.contains('\0') {
            env.insert(key.to_owned(), value);
        }
    }
    env
}
fn compile_request_env(home: &Path, resolved: &Value) -> Result<Vec<String>> {
    let mut merged = baseline_lookup_env();
    if let Some(env) = resolved.get("env").and_then(Value::as_object) {
        for (key, value) in env {
            if let Some(value) = value.as_str() {
                merged.insert(key.clone(), value.to_owned());
            }
        }
    }
    merged.insert("HOME".into(), home.to_str().ok_or(WireError::ConfigUnavailable)?.into());
    Ok(merged.into_iter().map(|(k, v)| format!("{k}={v}")).collect())
}
fn provider_env_ref(command: &mut Command, key: &str, value: &str, harness: &HarnessRef) -> Result<()> {
    if !safe_launch_env_ref(key, value, harness) { return Err(WireError::ProviderInvalidResponse.into()); }
    command.env(key, value); Ok(())
}
fn validated_external_launch_executable(raw: &str) -> Result<PathBuf> { curator_shell::fs_safe::validate_external_launch_executable(raw) }
fn revalidate_credential_bindings(bindings: &[CredentialBinding], plugins: &PluginsConfig, harness: &HarnessRef, resolve_values: bool) -> Result<Vec<(String, std::ffi::OsString)>> {
    let mut out = Vec::with_capacity(bindings.len());
    for b in bindings {
        if is_forbidden_auth_grant_env(&b.source_env) || is_forbidden_auth_grant_env(&b.target_env) { return Err(CoreError::PolicyPathUntrusted.into()); }
        match (b.vendor_origin.as_str(), harness) {
            ("plugin", HarnessRef::BuiltIn(h)) => {
                let vid = PluginId::parse(&b.vendor_id).map_err(|_| CoreError::PolicyPathUntrusted)?;
                let ventry = plugins.vendors.get(&vid).filter(|v| v.is_enabled()).ok_or(CoreError::PolicyPathUntrusted)?;
                let target_ok = match h { Harness::CodexCli => b.target_env == "OPENAI_API_KEY", Harness::ClaudeCode => matches!(b.target_env.as_str(), "ANTHROPIC_API_KEY" | "ANTHROPIC_AUTH_TOKEN"), _ => false };
                if !ventry.allowed_auth_env.contains(&b.source_env) || !target_ok { return Err(CoreError::PolicyPathUntrusted.into()); }
            }
            ("builtin", HarnessRef::Plugin(hid)) => {
                let hentry = plugins.harnesses.get(hid).filter(|h| h.is_enabled()).ok_or(CoreError::PolicyPathUntrusted)?;
                let expected = builtin_vendor_default_auth_env(&b.vendor_id).ok_or(CoreError::PolicyPathUntrusted)?;
                if b.source_env != expected || b.target_env != expected || !hentry.allowed_credential_targets.contains(&b.target_env) { return Err(CoreError::PolicyPathUntrusted.into()); }
            }
            ("plugin", HarnessRef::Plugin(hid)) => {
                let vid = PluginId::parse(&b.vendor_id).map_err(|_| CoreError::PolicyPathUntrusted)?;
                let ventry = plugins.vendors.get(&vid).filter(|v| v.is_enabled()).ok_or(CoreError::PolicyPathUntrusted)?;
                let hentry = plugins.harnesses.get(hid).filter(|h| h.is_enabled()).ok_or(CoreError::PolicyPathUntrusted)?;
                if !ventry.allowed_auth_env.contains(&b.source_env) || !hentry.allowed_credential_targets.contains(&b.target_env) || !is_admitted_credential_target(&b.target_env, &hentry.allowed_credential_targets) {
                    return Err(CoreError::PolicyPathUntrusted.into());
                }
            }
            _ => return Err(CoreError::PolicyPathUntrusted.into()),
        }
        if resolve_values {
            let val = std::env::var_os(&b.source_env).filter(|v| !v.is_empty()).ok_or_else(|| ShellError::from(CoreError::EvidenceUnavailable).with_detail(format!("missing_auth_env: required credential '{}' is not set", b.source_env)))?;
            if val.as_encoded_bytes().contains(&0) { return Err(WireError::ProviderInvalidResponse.into()); }
            out.push((b.target_env.clone(), val));
        }
    }
    Ok(out)
}
fn exists_no_links(path: &Path) -> Result<bool> {
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(CoreError::PathEscapeRefused.into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(path.try_exists()?)
}
// The standard-library lock uses the same Unix flock boundary as ProfileManager.
fn publication_guard(home: &Path, create: bool) -> Result<Option<fs::File>> {
    let path = home.join(".publication-lock");
    if !exists_no_links(&path)? && !create {
        return Ok(None);
    }
    let file = fs::OpenOptions::new().read(true).write(create).create(create).truncate(false).open(path)?;
    // `HW-PARITY-007`: a busy publication is `config_preimage_changed` (Close), as in the manager.
    file.try_lock()
        .map_err(|_| ShellError::from(CoreError::ConfigPreimageChanged).with_detail("profile publication busy"))?;
    Ok(Some(file))
}
const CREDENTIAL_NAMES: [&str; 5] = ["auth.json", ".claude.json", ".credentials.json", "antigravity-oauth-token", "credentials"];
fn preview_harness_entries(h: Harness) -> Vec<&'static str> {
    let s = harness_env_spec(h);
    let extra: &[&str] = match h { Harness::Antigravity => &["antigravity-cli/antigravity-oauth-token"], Harness::ClaudeCode => &["settings.json", ".claudememory.json", ".claude.json", ".credentials.json"], Harness::CodexCli => &["config.toml", "auth.json"], Harness::KimiCode => &["credentials", "config.toml", "region", "device_id"], Harness::Pi => &["auth.json", "models.json"] };
    [".agent-environment.json", s.context_path, s.skills_path, s.mcp_path].into_iter().filter(|e| !e.is_empty()).chain(extra.iter().copied()).collect()
}
fn preview_harness_secret_entries(h: Harness) -> &'static [&'static str] {
    match h { Harness::KimiCode => &["config.toml", "region", "device_id"], Harness::Pi => &["models.json"], _ => &[] }
}
#[derive(Default)]
struct PreviewBudget { files: usize, dirs: usize, bytes: u64 }
impl PreviewBudget {
    fn rem(&self) -> u64 { (64 * 1024 * 1024u64).saturating_sub(self.bytes) }
    fn charge_file(&mut self, len: u64) -> Result<()> {
        self.files += 1; self.bytes = self.bytes.saturating_add(len);
        if self.files > 16384 || self.bytes > 64 * 1024 * 1024 { return Err(CoreError::ClosureBudgetExceeded.into()); }
        Ok(())
    }
    fn read(&mut self, p: &Path) -> Result<(Vec<u8>, u32, FileId)> {
        let empty = BTreeSet::new();
        match shared(read_managed_file_checked(p, self.rem(), &empty, false))? {
            ManagedFileRead::Bytes { raw, mode, id } => { self.charge_file(raw.len() as u64)?; Ok((raw, mode, id)) }
            _ => Err(CoreError::PathEscapeRefused.into()),
        }
    }
}
fn fold_rel(home: &Path, p: &Path) -> Option<String> { p.strip_prefix(home).ok()?.to_str().map(str::to_ascii_lowercase) }
fn in_harness_env(home: &Path, p: &Path) -> bool { p.strip_prefix(home).ok().is_some_and(|r| r.starts_with("environments") && r.components().count() >= 4) }
fn is_cred_basename(p: &Path) -> bool { p.file_name().is_some_and(|n| CREDENTIAL_NAMES.iter().any(|c| n.as_encoded_bytes().eq_ignore_ascii_case(c.as_bytes()))) }
fn is_mcp_ownership_path(home: &Path, p: &Path) -> bool {
    let Ok(rel) = p.strip_prefix(home) else { return false; };
    let mut c = rel.components();
    matches!((c.next(), c.next()), (Some(std::path::Component::Normal(a)), Some(std::path::Component::Normal(b))) if a.as_encoded_bytes().eq_ignore_ascii_case(b"mcp-native-v1") && b.as_encoded_bytes().eq_ignore_ascii_case(b"ownership"))
}
fn codex_vendor_skills_root(home: &Path, p: &Path) -> Option<PathBuf> {
    let mut c = p.strip_prefix(home).ok()?.components();
    match (c.next(), c.next(), c.next(), c.next(), c.next()) {
        (Some(std::path::Component::Normal(e)), Some(std::path::Component::Normal(prof)), Some(std::path::Component::Normal(h)), Some(std::path::Component::Normal(s)), Some(std::path::Component::Normal(v)))
            if e == "environments" && h == "codex_cli" && s == "skills" && v == ".system" => Some(home.join(e).join(prof).join(h).join(s).join(v)),
        _ => None,
    }
}
struct PreviewCopyCtx<'a> { home: &'a Path, links: &'a BTreeSet<PathBuf>, secrets: &'a BTreeSet<PathBuf>, links_folded: &'a BTreeSet<String>, secrets_folded: &'a BTreeSet<String>, link_ids: &'a BTreeSet<FileId>, secret_ids: &'a BTreeSet<FileId> }
fn preview_copy_tree(ctx: &PreviewCopyCtx<'_>, src: &Path, dst: &Path, depth: u32, b: &mut PreviewBudget) -> Result<()> {
    if depth > 64 { return Err(CoreError::PathDepthExceeded.into()); }
    if let Some(vr) = codex_vendor_skills_root(ctx.home, src) { shared(validate_codex_vendor_skills_dir(&vr, true))?; return Ok(()); }
    for anc in src.ancestors().skip(1).take_while(|a| in_harness_env(ctx.home, a)) {
        if ctx.links.contains(anc) || ctx.secrets.contains(anc) || is_cred_basename(anc)
            || fold_rel(ctx.home, anc).is_some_and(|f| ctx.links_folded.contains(&f) || ctx.secrets_folded.contains(&f))
        { return Ok(()); }
    }
    let (entry, id) = shared(inspect_managed_entry(src, true, Some(ctx.secret_ids)))?;
    let folded = fold_rel(ctx.home, src);
    let allow_link = ctx.links.contains(src) || id.is_some_and(|k| ctx.link_ids.contains(&k));
    if matches!(entry, ManagedEntry::Symlink(_)) && !allow_link { return Err(CoreError::PathEscapeRefused.into()); }
    let self_secret = allow_link || ctx.secrets.contains(src) || (in_harness_env(ctx.home, src) && is_cred_basename(src))
        || folded.as_ref().is_some_and(|f| ctx.links_folded.contains(f) || ctx.secrets_folded.contains(f)) || id.is_some_and(|k| ctx.secret_ids.contains(&k));
    match entry {
        ManagedEntry::Absent => Ok(()),
        ManagedEntry::Symlink(target) => {
            fs::create_dir_all(dst.parent().ok_or(WireError::InvalidKnobValue)?)?;
            match std::os::unix::fs::symlink(&target, dst) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && matches!(shared(inspect_managed_entry(dst, true, None))?.0, ManagedEntry::Symlink(cur) if cur == target) => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
        ManagedEntry::Dir => {
            let children = if self_secret { Some(Vec::new()) } else { shared(read_managed_dir_names(src, 32769usize.saturating_sub(b.files.saturating_add(b.dirs)), ctx.secret_ids))? };
            let Some(children) = children else { return Ok(()); };
            b.dirs += 1; if b.dirs > 16384 { return Err(CoreError::ClosureBudgetExceeded.into()); }
            fs::create_dir_all(dst)?;
            for name in children { preview_copy_tree(ctx, &src.join(&name), &dst.join(&name), depth + 1, b)?; }
            Ok(())
        }
        ManagedEntry::File => {
            let is_own = is_mcp_ownership_path(ctx.home, src);
            let placeholder = || if src.file_name().is_some_and(|n| n.as_encoded_bytes().eq_ignore_ascii_case(b".claude.json")) { b"{}\n".to_vec() } else { Vec::new() };
            let bytes = match shared(read_managed_file_checked(src, b.rem(), ctx.secret_ids, self_secret))? {
                ManagedFileRead::SkippedAncestor => return Ok(()),
                ManagedFileRead::Redacted { len, mode } => { if is_own && mode & 0o077 != 0 { return Err(CoreError::PathEscapeRefused.into()); } b.charge_file(len)?; placeholder() }
                ManagedFileRead::Bytes { raw, mode, .. } => { if is_own && mode & 0o077 != 0 { return Err(CoreError::PathEscapeRefused.into()); } b.charge_file(raw.len() as u64)?; raw }
            };
            fs::create_dir_all(dst.parent().ok_or(WireError::InvalidKnobValue)?)?; atomic_write_file(dst, &bytes, 0o600)?; Ok(())
        }
    }
}
fn filter_prefix_paths(paths: BTreeSet<PathBuf>) -> Vec<PathBuf> { paths.iter().filter(|p| !p.ancestors().skip(1).any(|a| paths.contains(a))).cloned().collect() }
fn preview_recover_journal(home: &Path, scratch: &Path, b: &mut PreviewBudget) -> Result<()> {
    let (journal, stage) = (home.join(".publication.json"), home.join(".publication"));
    let journal_entry = shared(inspect_managed_entry(&journal, false, None))?.0;
    let raw_committed = match journal_entry {
        ManagedEntry::Absent => None,
        ManagedEntry::File => {
            let raw_bytes = b.read(&journal)?.0;
            let raw = json_ccj::parse(&raw_bytes)?;
            if raw.get("committed").and_then(Value::as_bool) != Some(true) {
                return Err(ShellError::from(CoreError::ConfigPreimageChanged).with_detail("uncommitted publication journal requires live recovery before dry-run"));
            }
            Some(raw_bytes)
        }
        _ => return Err(profile_error(ProfileError::Invalid("publication journal"))),
    };
    let (stage_entry, _) = shared(inspect_managed_entry(&stage, false, None))?;
    if !matches!(stage_entry, ManagedEntry::Absent | ManagedEntry::Dir) { return Err(profile_error(ProfileError::Invalid("publication stage"))); }
    if let Some(raw_bytes) = raw_committed {
        if matches!(stage_entry, ManagedEntry::Dir) { b.dirs += 1; if b.dirs > 16384 { return Err(CoreError::ClosureBudgetExceeded.into()); } fs::create_dir_all(scratch.join(".publication"))?; }
        atomic_write_file(&scratch.join(".publication.json"), &raw_bytes, 0o600)?;
        shared(ProfileManager::new(scratch).recover_publication())?;
    }
    Ok(())
}
fn preview_populate_surfaces(home: &Path, scratch: &Path, name: &str, mask: u32, remove: bool, b: &mut PreviewBudget) -> Result<()> {
    let mut meta_paths = BTreeSet::new();
    if remove {
        match shared(inspect_managed_entry(&home.join("current"), false, None))?.0 {
            ManagedEntry::Absent => {}
            ManagedEntry::File => { let active = ProfileId::parse(String::from_utf8(b.read(&home.join("current"))?.0).map_err(|_| WireError::InvalidKnobValue)?.trim())?; meta_paths.extend([PathBuf::from("current"), PathBuf::from("profiles").join(active.as_str())]); }
            _ => return Err(CoreError::PathEscapeRefused.into()),
        }
    }
    if !name.is_empty() { meta_paths.insert(PathBuf::from("profiles").join(name)); }
    let (ep, ef, ei) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mctx = PreviewCopyCtx { home, links: &ep, secrets: &ep, links_folded: &ef, secrets_folded: &ef, link_ids: &ei, secret_ids: &ei };
    for p in filter_prefix_paths(meta_paths) { preview_copy_tree(&mctx, &home.join(&p), &scratch.join(&p), 0, b)?; }
    if name.is_empty() { return Ok(()); }
    let eff_mask = if remove {
        let rm = scratch.join("profiles").join(name).join("metadata.json");
        match shared(inspect_managed_entry(&rm, false, None))?.0 {
            ManagedEntry::Absent => 0,
            ManagedEntry::File => {
                let ManagedFileRead::Bytes { raw, .. } = shared(read_managed_file_checked(&rm, 64 * 1024 * 1024, &ei, false))? else { return Err(CoreError::PathEscapeRefused.into()); };
                let m = json_ccj::parse(&raw)?.get("enabled_mask").and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok()).ok_or(WireError::InvalidKnobValue)?;
                parse_harness_mask(m)?; m
            }
            _ => return Err(CoreError::PathEscapeRefused.into()),
        }
    } else { mask };
    let parsed = parse_harness_mask(eff_mask)?;
    if CATALOG.iter().any(|h| harness_effect_allowed(parsed, *h).is_ok() && !harness_env_spec(*h).mcp_path.is_empty()) {
        preview_copy_tree(&mctx, &home.join("mcp-native-v1"), &scratch.join("mcp-native-v1"), 0, b)?;
    }
    let (mut env_paths, mut links, mut secrets, mut links_folded, mut secrets_folded, mut link_ids, mut secret_ids, mut env_dirs, mut marker_entries) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), 0usize);
    for h in CATALOG {
        if harness_effect_allowed(parsed, h).is_err() { continue; }
        let rel_str = format!("environments/{name}/{}", h.canonical());
        let (rel_env, live_env) = (PathBuf::from(&rel_str), home.join(&rel_str));
        match shared(inspect_managed_entry(&live_env, false, None))?.0 { ManagedEntry::Absent => continue, ManagedEntry::Dir => {} _ => return Err(CoreError::PathEscapeRefused.into()) }
        env_dirs.insert(rel_env.clone());
        if matches!(h, Harness::CodexCli) { shared(validate_codex_vendor_skills_dir(&live_env.join("skills/.system"), true))?; }
        for e in preview_harness_entries(h) { env_paths.insert(rel_env.join(e)); }
        let marker = live_env.join(".agent-environment.json");
        if matches!(shared(inspect_managed_entry(&marker, false, None))?.0, ManagedEntry::File) {
            for rec in json_ccj::parse(&b.read(&marker)?.0)?.get("passthrough").and_then(Value::as_array).into_iter().flatten() {
                marker_entries += 1; if marker_entries > 16384 { return Err(CoreError::ClosureBudgetExceeded.into()); }
                let Some(rel_v) = rec.get("path") else { continue; };
                let rel = RepoRelPath::parse(rel_v.as_str().ok_or(WireError::InvalidKnobValue)?)?;
                let full = live_env.join(rel.as_str());
                let (ent, id) = shared(inspect_managed_entry(&full, true, None))?;
                links.insert(full.clone()); secrets.insert(full.clone());
                if let Some(f) = fold_rel(home, &full) { links_folded.insert(f.clone()); secrets_folded.insert(f); }
                if let Some(k) = id { secret_ids.insert(k); if matches!(ent, ManagedEntry::Symlink(_)) { link_ids.insert(k); } }
                env_paths.insert(rel_env.join(rel.as_str()));
            }
        }
        for e in preview_harness_secret_entries(h) {
            let p = live_env.join(e); secrets.insert(p.clone());
            if let Some(f) = fold_rel(home, &p) { secrets_folded.insert(f); }
            let (ent, id) = shared(inspect_managed_entry(&p, true, None))?;
            let ok_link = links.contains(&p) || id.is_some_and(|k| link_ids.contains(&k));
            if matches!(ent, ManagedEntry::Symlink(_)) && !ok_link { return Err(CoreError::PathEscapeRefused.into()); }
            if let Some(k) = id { secret_ids.insert(k); }
        }
    }
    for env_rel in env_dirs { b.dirs += 1; if b.dirs > 16384 { return Err(CoreError::ClosureBudgetExceeded.into()); } fs::create_dir_all(scratch.join(env_rel))?; }
    let ectx = PreviewCopyCtx { home, links: &links, secrets: &secrets, links_folded: &links_folded, secrets_folded: &secrets_folded, link_ids: &link_ids, secret_ids: &secret_ids };
    for p in filter_prefix_paths(env_paths) { preview_copy_tree(&ectx, &home.join(&p), &scratch.join(&p), 0, b)?; }
    Ok(())
}
fn preview_publication(home: &Path, scratch: &Path, name: &str, mask: u32, remove: bool) -> Result<()> { let mut b = PreviewBudget::default(); preview_recover_journal(home, scratch, &mut b)?; preview_populate_surfaces(home, scratch, name, mask, remove, &mut b) }
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self> {
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!(
            "curator-preview-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| CoreError::EvidenceUnavailable)?.as_nanos()
        ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        Ok(Self(root))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn skill_check(root: &Path) -> Result<Value> {
    fn walk(
        root: &Path,
        path: &Path,
        depth: u32,
        files: &mut BTreeMap<String, SkillFile>,
        total: &mut u64,
    ) -> Result<()> {
        if depth > 64 {
            return Err(CoreError::PathDepthExceeded.into());
        }
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CoreError::PathEscapeRefused.into());
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                walk(root, &entry?.path(), depth + 1, files, total)?;
            }
        } else if meta.is_file() {
            let mut bytes = Vec::new();
            fs::File::open(path)?.take(64 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            *total += bytes.len() as u64;
            if files.len() >= 16384 || *total > 64 * 1024 * 1024 {
                return Err(CoreError::SkillBoundsExceeded.into());
            }
            let rel = path.strip_prefix(root).map_err(|_| WireError::PathEscapeRefused)?.to_str()
                .ok_or(WireError::InvalidKnobValue)?.to_owned();
            files.insert(
                rel,
                SkillFile {
                    bytes,
                    executable: meta.permissions().mode() & 0o111 != 0,
                    symlink: false,
                },
            );
        } else {
            return Err(CoreError::PathEscapeRefused.into());
        }
        Ok(())
    }
    let mut files = BTreeMap::new();
    // Resolve platform aliases (/tmp, /var) outside the package, then refuse links at and below its root.
    let absolute = std::path::absolute(root)?;
    let parent = fs::canonicalize(absolute.parent().ok_or(WireError::InvalidKnobValue)?)?;
    let root = parent.join(absolute.file_name().ok_or(WireError::InvalidKnobValue)?);
    walk(&root, &root, 0, &mut files, &mut 0)?;
    // HW-SKILL-001/004: the same declaration `profile install` reads, co-present files included.
    let (_, spec) = shared(skill_declaration(&files, None))?;
    // HW-SKILL-004: runtime/build roots and script command paths are withheld, never checked as content.
    let filter = SkillFilter {
        producer: spec.files.clone(),
        consumer: FileSelection::default(),
        withheld: spec.withheld.iter().map(|p| p.as_str().to_owned()).collect(),
    };
    let issues = filter.check(&files)?;
    let quick = quick_validate(&files.get("SKILL.md").ok_or(CoreError::RequiredSkillFileMissing)?.bytes);
    Ok(
        json!({"ok":quick == QuickValidateExit::Valid && !issues.iter().any(|i| i.severity == "error"),"quick_validate":quick as u8,"issues":issues,
            "commands":spec.command_diags(spec.name.as_ref().map_or("skill", |n| n.as_str()), SkillInstallMode::Full)}),
    )
}
fn output(writer: &mut impl Write, value: impl std::fmt::Display) -> Result<()> {
    writeln!(writer, "{value}")?;
    Ok(())
}
fn run() -> Result<u8> {
    let args = std::env::args_os().skip(1).map(|arg| {
        arg.into_string().map_err(|_| ShellError::from(WireError::InvalidKnobValue))
    }).collect::<Result<Vec<_>>>()?;
    // Discovery flags are meaningful only in the global prefix; command values remain opaque.
    let mut prefix = args.iter();
    while let Some(arg) = prefix.next() {
        match arg.as_str() {
            "--version" | "-V" | "version" => {
                output(
                    &mut io::stdout().lock(),
                    format_args!("curator {}", env!("CARGO_PKG_VERSION")),
                )?;
                return Ok(0);
            }
            "--home" | "--config" | "--format" => {
                prefix.next();
            }
            "--json" | "--confirm" | "--dry-run" => {}
            _ => break,
        }
    }
    if let Some(help) = detect_help(&args) {
        output(&mut io::stdout().lock(), help)?;
        return Ok(0);
    }
    if curator_shell::is_plugin_help(&args) {
        output(&mut io::stdout().lock(), curator_shell::PLUGIN_HELP)?;
        return Ok(0);
    }
    let cli = Cli::parse(args)?;
    if let [command, dsl] = cli.args.as_slice() && command == "m" {
        let query = curator_wire::agentquery::parse(dsl)?;
        output(&mut io::stdout().lock(), cli.api.execute_rendered(&query, true, cli.options)?.1)?;
        return Ok(0);
    }
    let value = cli.dispatch()?;
    let format = if cli.force_json.get() {
        OutputFormat::Json
    } else {
        cli.options.format
    };
    let (command, tail) = split(&cli.args, "guide");
    let action = if matches!(command, "preset" | "seat" | "service") && tail.first().is_some_and(|s| s.starts_with('-')) {
        "list"
    } else {
        split(tail, "list").0
    };
    let human = matches!(format, OutputFormat::Compact).then(|| match (command, action) {
        ("seat", "list") => Some(curator_shell::human::format_seat_list(&value)),
        ("up", _) => Some(curator_shell::human::format_up(&value)),
        ("down", _) => Some(curator_shell::human::format_down(&value)),
        ("profile", "list") => Some(curator_shell::human::format_profile_list(&value)),
        _ => None,
    }).flatten();
    if let Some(text) = human {
        output(&mut io::stdout().lock(), text)?;
    } else if let Some(text) = value.as_str().or_else(|| text(&value, "/human_report"))
        .filter(|_| cli.raw.get() || matches!(format, OutputFormat::Compact)) {
        output(&mut io::stdout().lock(), text)?;
    } else if is_repo_validation(&cli.args) {
        output(&mut io::stdout().lock(), serde_json::to_string(&value)?)?;
    } else {
        output(&mut io::stdout().lock(), cli.api.render(&value, format)?)?;
    }
    let command = cli.args.first().map(String::as_str);
    if (command == Some("run") || (command == Some("up") && cli.attached_local.get()))
        && let Some(code) = value.get("exit_code").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()) {
        return Ok(code);
    }
    // `HW-PARITY-007` (`P2`): a status view reports `ok`; only `--check` turns drift into exit 1.
    let status_view = matches!(cli.args.first().map(String::as_str), Some("env" | "profile"))
        && cli.args.get(1).is_some_and(|action| action == "status");
    let checked = !status_view || cli.args.iter().any(|a| a == "--check");
    if checked && value.get("ok").and_then(Value::as_bool) == Some(false) {
        if command != Some("skill") || cli.args.get(1).map(String::as_str) != Some("check") {
            return Ok(1);
        }
        return Ok(value.get("quick_validate").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok())
            .filter(|n| *n != 0).unwrap_or(1));
    }
    Ok(0)
}
fn broken_pipe(error: &ShellError) -> bool {
    matches!(error.root_cause(), ShellError::Io(e) if e.kind() == io::ErrorKind::BrokenPipe)
}
fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) if broken_pipe(&error) => ExitCode::SUCCESS,
        Err(error) => {
            if output(&mut io::stderr().lock(), error_value(&error)).is_err_and(|e| broken_pipe(&e)) {
                return ExitCode::SUCCESS;
            }
            let code = match error.root_cause() {
                ShellError::Wire(
                    WireError::InvalidKnobValue
                    | WireError::UnknownField
                    | WireError::DuplicateArgument,
                ) => 2,
                ShellError::CatalogCommitIncomplete => 1,
                _ => match error.verdict_kind() {
                    curator_core::VerdictKind::Close => 3,
                    _ => 4,
                },
            };
            ExitCode::from(code)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{json, preview_publication, render_quarantine_skipped_banner};
    use std::{fs, os::unix::fs::symlink, path::Path};
    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn quarantine_skipped_banner_formats_sanitizes_and_skips_clean_seats() -> TestResult {
        let full = render_quarantine_skipped_banner(&json!({
            "seat": "desk",
            "ok": true,
            "quarantine_skipped": {
                "conversation_id": "conv-bad-7",
                "reason": "dead_session_loop",
                "quarantined_at": "2026-12-08T13:00:00Z"
            }
        }))
        .ok_or("expected full banner")?;
        assert_eq!(
            full,
            "[WARN] seat desk: skipped resume for quarantined conversation conv-bad-7 (reason=dead_session_loop, at=2026-12-08T13:00:00Z); clear with: curator up desk --fresh --attach"
        );

        let fallback = render_quarantine_skipped_banner(&json!({
            "seat": "desk",
            "quarantine_skipped": {
                "conversation_id": "   ",
                "reason": "",
                "quarantined_at": ""
            }
        }))
        .ok_or("expected fallback banner")?;
        assert_eq!(
            fallback,
            "[WARN] seat desk: skipped resume for quarantined conversation <unknown> (reason=unknown); clear with: curator up desk --fresh --attach"
        );

        let sanitized = render_quarantine_skipped_banner(&json!({
            "seat": "desk\x1b[31m",
            "quarantine_skipped": {
                "conversation_id": "conv\x1b[31m-9\nforged",
                "reason": "bad\x1b]0;title\x07\r\nloop",
                "quarantined_at": "2026-12-08T13:00:00Z\n"
            }
        }))
        .ok_or("expected sanitized banner")?;
        assert!(!sanitized.contains('\n') && !sanitized.contains('\r') && !sanitized.contains('\x1b'), "{sanitized}");
        assert!(sanitized.contains("seat desk: skipped resume for quarantined conversation conv-9 forged (reason=bad loop, at=2026-12-08T13:00:00Z); clear with: curator up desk --fresh --attach"), "{sanitized}");

        for clean in [
            json!({"seat": "desk", "ok": true}),
            json!({"seat": "desk", "quarantine_skipped": null}),
            json!({"seat": "desk", "quarantine_skipped": "not-an-object"}),
        ] {
            assert_eq!(render_quarantine_skipped_banner(&clean), None);
        }
        Ok(())
    }

    // Claim (P0-1): the dry-run preview copy keeps a credential entry's presence but never its bytes
    // — a recorded passthrough path a harness replaced with a regular file, `auth.json`, a
    // `.claude.json` (an empty-object stand-in) and a `credentials` directory (left empty) — keeps a
    // recorded link as a link, and copies an ordinary managed file byte-for-byte (control).
    #[test]
    fn preview_copy_never_duplicates_credential_bytes() -> TestResult {
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!("curator-preview-test-{}", std::process::id()));
        let (home, scratch) = (root.join("home"), root.join("scratch"));
        let env = home.join("environments/starter");
        for (path, body) in [
            ("codex_cli/.agent-environment.json", json!({"passthrough":[{"path":"token.json"}]}).to_string()),
            ("codex_cli/token.json", "SYNTHETIC-RECORDED".into()),
            ("codex_cli/auth.json", "SYNTHETIC-AUTH".into()),
            ("codex_cli/AGENTS.md", "context\n".into()),
            ("claude_code/.claude.json", json!({"primaryApiKey":"SYNTHETIC-KEY"}).to_string()),
            ("kimi_code/credentials/inner", "SYNTHETIC-DIR".into()),
            ("kimi_code/.agent-environment.json", json!({"passthrough":[{"path":"device_id"}]}).to_string()),
            ("pi/auth.json", "SYNTHETIC-PI-AUTH".into()),
            ("pi/models.json", r#"{"providers":{"local-llm":{"apiKey":"SYNTHETIC-PI-KEY"}}}"#.into()),
            ("pi/AGENTS.md", "pi context\n".into()),
        ] {
            fs::create_dir_all(env.join(path).parent().ok_or("parent")?)?;
            fs::write(env.join(path), body)?;
        }
        symlink("/nonexistent/native/device_id", env.join("kimi_code/device_id"))?;
        let pi_before: Vec<_> = ["pi/auth.json", "pi/models.json", "pi/AGENTS.md"].iter()
            .map(|p| Ok::<_, std::io::Error>((*p, fs::read(env.join(p))?))).collect::<std::result::Result<_, _>>()?;
        preview_publication(&home, &scratch, "starter", curator_core::HARNESS_ALL_MASK, false)?;
        let copy = scratch.join("environments/starter");
        for (path, expected) in [("codex_cli/token.json", ""), ("codex_cli/auth.json", ""), ("claude_code/.claude.json", "{}\n"), ("codex_cli/AGENTS.md", "context\n"), ("pi/auth.json", ""), ("pi/models.json", ""), ("pi/AGENTS.md", "pi context\n")] {
            assert_eq!(fs::read_to_string(copy.join(path))?, expected, "{path}");
        }
        for (path, orig) in pi_before { assert_eq!(fs::read(env.join(path))?, orig, "live {path} mutated"); }
        assert!(copy.join("kimi_code/credentials").is_dir() && !copy.join("kimi_code/credentials/inner").exists());
        assert_eq!(fs::read_link(copy.join("kimi_code/device_id"))?, Path::new("/nonexistent/native/device_id"));
        fs::remove_dir_all(&root)?;
        Ok(())
    }

    #[test]
    fn preview_publication_excludes_large_runtime_state_and_keeps_managed_checks() -> TestResult {
        use std::os::unix::fs::PermissionsExt;
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!("curator-preview-runtime-{}", std::process::id()));
        if root.exists() { fs::remove_dir_all(&root)?; }
        let (home, scratch) = (root.join("home"), root.join("scratch"));
        let env = home.join("environments/starter");
        for (p, body) in [
            ("antigravity/.agent-environment.json", json!({"passthrough":[]}).to_string()),
            ("antigravity/config/AGENTS.md", "antigravity-context\n".into()),
            ("antigravity/config/skills/s1/SKILL.md", "---\nname: s1\n---\n".into()),
            ("antigravity/antigravity-cli/antigravity-oauth-token", "SYNTHETIC-AGY-SECRET".into()),
            ("antigravity/antigravity-cli/brain/session/messages.json", r#"{"msg":"runtime"}"#.into()),
            ("claude_code/CLAUDE.md", "claude-context\n".into()),
            ("codex_cli/AGENTS.md", "codex-context\n".into()),
        ] {
            let full = env.join(p);
            fs::create_dir_all(full.parent().ok_or("parent")?)?;
            fs::write(full, body)?;
        }
        for heavy in ["antigravity/antigravity-cli/conversation_summaries.db", "claude_code/projects/session.jsonl", "codex_cli/logs_2.sqlite"] {
            let full = env.join(heavy);
            fs::create_dir_all(full.parent().ok_or("parent")?)?;
            fs::File::create(full)?.set_len(70 * 1024 * 1024)?;
        }
        symlink("log/cli-latest.log", env.join("antigravity/antigravity-cli/cli.log"))?;
        preview_publication(&home, &scratch, "starter", curator_core::HARNESS_ALL_MASK, false)?;
        let copy = scratch.join("environments/starter");
        assert_eq!(fs::read_to_string(copy.join("antigravity/config/AGENTS.md"))?, "antigravity-context\n");
        assert_eq!(fs::read_to_string(copy.join("antigravity/config/skills/s1/SKILL.md"))?, "---\nname: s1\n---\n");
        assert_eq!(fs::read_to_string(copy.join("antigravity/antigravity-cli/antigravity-oauth-token"))?, "");
        assert!(!copy.join("antigravity/antigravity-cli/conversation_summaries.db").exists() && !copy.join("antigravity/antigravity-cli/brain").exists());
        assert!(fs::symlink_metadata(copy.join("antigravity/antigravity-cli/cli.log")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
        assert!(!copy.join("claude_code/projects").exists() && !copy.join("codex_cli/logs_2.sqlite").exists());
        let assert_escape = |s: &Path| -> TestResult {
            let Err(e) = preview_publication(&home, s, "starter", curator_core::HARNESS_ALL_MASK, false) else { return Err("expected PathEscapeRefused".into()); };
            assert!(matches!(e.root_cause(), curator_shell::ShellError::Core(curator_core::CoreError::PathEscapeRefused)), "{e:?}");
            Ok(())
        };
        // Managed skills symlink, hardlink (`nlink==2`), 0644 MCP ownership, and nested passthrough ancestor symlink all fail closed.
        symlink(root.join("absent"), env.join("antigravity/config/skills/escape"))?;
        assert_escape(&root.join("s2"))?;
        fs::remove_file(env.join("antigravity/config/skills/escape"))?;
        fs::hard_link(env.join("codex_cli/AGENTS.md"), root.join("hl"))?;
        assert_escape(&root.join("s3"))?;
        fs::remove_file(root.join("hl"))?;
        let own = home.join("mcp-native-v1/ownership/bad.json");
        fs::create_dir_all(own.parent().ok_or("parent")?)?;
        fs::write(&own, "{}\n")?;
        fs::set_permissions(&own, fs::Permissions::from_mode(0o644))?;
        assert_escape(&root.join("s4"))?;
        fs::remove_file(&own)?;
        let kimi = env.join("kimi_code");
        fs::create_dir_all(kimi.join("credentials"))?;
        fs::write(kimi.join(".agent-environment.json"), json!({"passthrough":[{"path":"credentials/sub/tok"}]}).to_string())?;
        symlink(root.join("absent"), kimi.join("credentials/sub"))?;
        assert_escape(&root.join("s5"))?;
        fs::remove_dir_all(&root)?;
        Ok(())
    }
    #[test]
    fn preview_recovery_fails_closed_on_uncommitted_journals_and_binds_inodes() -> TestResult {
        use super::{ConfigPaths, ConfigStore, InstallRequest, ProfileError, ProfileManager, source_identity};
        use curator_shell::profiles::preview_resolve_install_source;
        let root = fs::canonicalize(std::env::temp_dir())?.join(format!("curator-preview-rec-{}", std::process::id()));
        if root.exists() { fs::remove_dir_all(&root)?; }
        let (home, assert_live_rec) = (root.join("home"), |res: super::Result<()>| -> TestResult {
            let Err(err) = res else { return Err("expected ConfigPreimageChanged refusal".into()); };
            assert!(matches!(err.root_cause(), curator_shell::ShellError::Core(curator_core::CoreError::ConfigPreimageChanged)), "{err:?}");
            Ok(())
        });
        // 1. ANY uncommitted journal (file, symlink, mismatched source, retired harness, or legacy era-1) refuses fail-closed without copying bytes.
        for (idx, j) in [
            json!({"name":"starter","enabled_mask":curator_core::HARNESS_ALL_MASK,"committed":false,"preimages":{"a":"present"},"targets":{"a":{"path":"environments/starter/claude_code/.claude.json","source":null}}}),
            json!({"name":"starter","enabled_mask":curator_core::HARNESS_CODEX_CLI_BIT,"committed":false,"preimages":{"m":"present"},"targets":{"m":{"path":"profiles/starter/metadata.json","source":"environment/kimi_code/config.toml"}}}),
            json!({"name":"starter","enabled_mask":curator_core::HARNESS_KIMI_CODE_BIT,"committed":false,"preimages":{"r":"present"},"targets":{"r":{"path":"environments/starter/retired_harness/custom_dir/tok","source":null}}}),
            json!({"name":"starter","enabled_mask":curator_core::HARNESS_KIMI_CODE_BIT,"committed":false,"preimages":{"kimi_code":"dir:abc"},"targets":{}}),
        ].into_iter().enumerate() {
            if home.exists() { fs::remove_dir_all(&home)?; }
            fs::create_dir_all(home.join(".publication/environment/kimi_code"))?;
            fs::write(home.join(".publication/environment/kimi_code/config.toml"), "SYNTHETIC-SECRET")?;
            fs::write(home.join(".publication.json"), serde_json::to_vec(&j)?)?;
            let s = root.join(format!("s_uncom_{idx}"));
            assert_live_rec(preview_publication(&home, &s, "starter", curator_core::HARNESS_ALL_MASK, false))?;
            assert!(!s.join(".publication").exists());
        }
        // 2. Phase-2 APFS cross-case directory ancestor (`Config` vs `config/AGENTS.md`) + `skills/x/Token` + `Auth.JSON` + Kimi `Device_ID` link alias + profile named `credentials`.
        fs::remove_dir_all(&home)?;
        let (codex, agy, kimi) = (home.join("environments/starter/codex_cli"), home.join("environments/starter/antigravity"), home.join("environments/starter/kimi_code"));
        fs::create_dir_all(codex.join("skills/x"))?; fs::create_dir_all(codex.join("custom_dir"))?;
        fs::create_dir_all(agy.join("config"))?; fs::create_dir_all(&kimi)?;
        fs::write(codex.join(".agent-environment.json"), json!({"passthrough":[{"path":"skills/x/token"},{"path":"custom_dir"}]}).to_string())?;
        fs::write(codex.join("skills/x/Token"), "SYNTHETIC-CASE-DIFF-SECRET")?;
        fs::write(codex.join("skills/x/Auth.JSON"), "SYNTHETIC-BASENAME-CASE-SECRET")?;
        fs::write(codex.join("custom_dir/tok"), "SYNTHETIC-DIR-SECRET")?;
        fs::write(agy.join(".agent-environment.json"), json!({"passthrough":[{"path":"Config"}]}).to_string())?;
        fs::write(agy.join("config/AGENTS.md"), "SYNTHETIC-CONFIG-DESCENDANT-SECRET")?;
        fs::write(kimi.join(".agent-environment.json"), json!({"passthrough":[{"path":"Device_ID"}]}).to_string())?;
        std::os::unix::fs::symlink(root.join("kdev-target"), kimi.join("Device_ID"))?;
        let s_ci = root.join("s_ci");
        preview_publication(&home, &s_ci, "starter", curator_core::HARNESS_CODEX_CLI_BIT | curator_core::HARNESS_ANTIGRAVITY_BIT | curator_core::HARNESS_KIMI_CODE_BIT, false)?;
        assert_eq!(fs::read_to_string(s_ci.join("environments/starter/codex_cli/skills/x/Token"))?, "");
        assert_eq!(fs::read_to_string(s_ci.join("environments/starter/codex_cli/skills/x/Auth.JSON"))?, "");
        assert!(!s_ci.join("environments/starter/codex_cli/custom_dir/tok").exists());
        assert!(!s_ci.join("environments/starter/antigravity/config/AGENTS.md").exists());
        assert_eq!(fs::read_link(s_ci.join("environments/starter/kimi_code/Device_ID"))?, root.join("kdev-target"));
        // Pinned-descriptor ancestor skip + pre-read inode redaction + non-UTF-8 ownership prefix + relative inspect_managed_entry.
        let (_, Some(dir_id)) = super::inspect_managed_entry(&agy.join("config"), false, None)? else { return Err("missing dir id".into()); };
        let (_, Some(file_id)) = super::inspect_managed_entry(&agy.join("config/AGENTS.md"), false, None)? else { return Err("missing file id".into()); };
        assert_eq!(super::read_managed_file_checked(&agy.join("config/AGENTS.md"), 1024, &std::collections::BTreeSet::from([dir_id]), false)?, super::ManagedFileRead::SkippedAncestor);
        assert!(matches!(super::read_managed_file_checked(&agy.join("config/AGENTS.md"), 1024, &std::collections::BTreeSet::from([file_id]), false)?, super::ManagedFileRead::Redacted { .. }));
        assert!(super::read_managed_dir_names(&agy.join("config"), 64, &std::collections::BTreeSet::from([dir_id]))?.is_none());
        assert!(super::is_mcp_ownership_path(&home, &home.join("MCP-Native-V1/Ownership").join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"rec\xff.json"))));
        assert_eq!(super::inspect_managed_entry(Path::new("Cargo.toml"), false, None)?.0, super::ManagedEntry::File);
        fs::create_dir_all(home.join("profiles/credentials"))?;
        fs::write(home.join("profiles/credentials/metadata.json"), b"{\"enabled_mask\":4}")?;
        let s_cp = root.join("s_cp");
        preview_publication(&home, &s_cp, "credentials", curator_core::HARNESS_CODEX_CLI_BIT, false)?;
        assert_eq!(fs::read_to_string(s_cp.join("profiles/credentials/metadata.json"))?, "{\"enabled_mask\":4}");
        // 3. Uncommitted journal refuses ConfigPreimageChanged BEFORE stage inspection (overlapping fault); invalid roots/current refuse.
        fs::remove_dir_all(&home)?; fs::create_dir_all(&home)?; fs::write(home.join(".publication"), b"not-a-dir")?;
        fs::write(home.join(".publication.json"), serde_json::to_vec(&json!({"name":"starter","enabled_mask":4,"committed":false,"preimages":{},"targets":{}}))?)?;
        assert_live_rec(preview_publication(&home, &root.join("s_ovl"), "starter", curator_core::HARNESS_CODEX_CLI_BIT, false))?;
        fs::remove_file(home.join(".publication.json"))?; fs::create_dir_all(home.join(".publication.json"))?;
        assert!(preview_publication(&home, &root.join("s_jdir"), "starter", curator_core::HARNESS_CODEX_CLI_BIT, false).is_err());
        fs::remove_dir_all(home.join(".publication.json"))?;
        assert!(preview_publication(&home, &root.join("s_sfile"), "starter", curator_core::HARNESS_CODEX_CLI_BIT, false).is_err());
        fs::remove_file(home.join(".publication"))?; fs::create_dir_all(home.join("current"))?;
        assert!(preview_publication(&home, &root.join("s_cdir"), "starter", curator_core::HARNESS_CODEX_CLI_BIT, true).is_err());
        // 4. ResolvedInstallSource rejects consumption under a mismatched effective security posture.
        let pkg = root.join("pkg"); fs::create_dir_all(&pkg)?;
        fs::write(pkg.join("agent-context.json"), serde_json::to_vec(&json!({"schema_version":1,"name":"starter","version":"1.0.0","context":{"modules":[{"path":"ROOT.md"}]}}))?)?;
        fs::write(pkg.join("ROOT.md"), "root\n")?;
        let src_s = pkg.to_str().ok_or("utf8")?;
        let sid = source_identity(src_s)?.1;
        let perm = curator_wire::config::MachineConfig::parse(&serde_json::to_vec(&json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"permissive","allowed_sources":[sid.as_str()],"environments":{"require_source_signers":false}}))?)?;
        let hard_p = root.join("hardened.json");
        fs::write(&hard_p, serde_json::to_vec(&json!({"schema_version":12,"skills_root":"skills","projects":{},"security_posture":"hardened","allowed_sources":[sid.as_str()],"environments":{"require_source_signers":true,"source_signers":{sid.as_str():[{"type":"ssh","key":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}]}}}))?)?;
        let loaded_hard = ConfigStore::new(ConfigPaths { home_dir: root.clone(), raw_home_dir: None, config_path: Some(hard_p), system_config_path: root.join("absent-sys.json") }).load_effective()?;
        let resolved = preview_resolve_install_source(&root.join("cache"), src_s, &sid, "", "range:latest", &perm)?;
        let req = InstallRequest { name: "starter".into(), source: src_s.into(), source_id: sid.as_str().into(), ref_spec: "range:latest".into(), directory: String::new(), config: loaded_hard.effective().clone(), enabled_mask: curator_core::HARNESS_CODEX_CLI_BIT };
        let Err(pe) = ProfileManager::new(root.join("pm")).install_profile_checked_effective_resolved(req, &loaded_hard, false, false, Some(resolved)) else { return Err("mismatched policy must fail".into()); };
        assert!(matches!(pe, ProfileError::Core(curator_core::CoreError::ConfigPreimageChanged)), "{pe:?}");
        fs::remove_dir_all(&root)?;
        Ok(())
    }
}
