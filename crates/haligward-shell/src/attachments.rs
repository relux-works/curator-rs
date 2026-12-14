//! `SPEC-025` (`attachment-provider/v1`): bounded host attachment runner, dual env gate
//! (`allowed_env_keys` + S4 denylist), `0o600` key-only `startup.log`, and degraded banners.
#![forbid(unsafe_code)]
use crate::{
    Result, ShellError,
    config_store::{ConfigStore, LoadedConfig},
    mcp_native::is_s4_forbidden_env_name,
    profiles::private_dir,
    providers::run_bounded_split_cap,
};
use haligward_core::CoreError;
use haligward_wire::{
    ident::AttachmentSlot,
    json_ccj,
    providers_wire::{
        ATTACHMENT_PROVIDER_PROTOCOL, AttachmentDiagnostic, AttachmentEntry,
        AttachmentIngressSpec, AttachmentRequest, AttachmentResponse, AttachmentStatus,
        MAX_ATTACHMENT_RESPONSE_BYTES, SeatAttachment, has_ascii_control,
    },
};
use nix::{fcntl::OFlag, unistd::Uid};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentReportEntry {
    pub slot: String,
    pub provider: String,
    pub required: bool,
    pub status: AttachmentStatus,
    pub env_keys: Vec<String>,
    pub warnings: Vec<AttachmentDiagnostic>,
    pub error: Option<AttachmentDiagnostic>,
    pub duration_ms: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeatAttachmentSnapshot {
    pub ts: String,
    pub seat: String,
    pub overall_status: AttachmentStatus,
    pub attachments: Vec<AttachmentReportEntry>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatAttachmentRun {
    pub snapshot: SeatAttachmentSnapshot,
    pub env: BTreeMap<String, String>,
    pub ingress: Vec<AttachmentIngressSpec>,
    pub status_summary: String,
    pub startup_log: Option<PathBuf>,
    pub required_failure: Option<(String, String)>,
}
pub fn empty_snapshot(seat: &str) -> SeatAttachmentSnapshot {
    SeatAttachmentSnapshot {
        ts: now_rfc3339(),
        seat: seat.into(),
        overall_status: AttachmentStatus::Ok,
        attachments: Vec::new(),
    }
}
pub struct AttachmentContext<'a> {
    pub op: &'a str,
    pub seat: &'a str,
    pub profile: &'a str,
    pub workspace: &'a str,
    pub session_dir: &'a Path,
}
fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}
fn clean_text(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}
fn clean_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}
/// Attachment-boundary env denylist: S4 forbidden names/prefixes PLUS harness auth/endpoint
/// selectors, shell/editor/locale hooks, and secret-bearing key suffixes (`HW-ATT-003`).
pub fn is_attachment_forbidden_env_name(name: &str) -> bool {
    const FORBIDDEN_EXACT: [&str; 10] = [
        "SHELL", "EDITOR", "VISUAL", "PAGER", "BROWSER", "TERMINFO", "USER", "LOGNAME", "TERM",
        "LANG",
    ];
    const FORBIDDEN_PREFIXES: [&str; 9] = [
        "CLAUDE_", "CODEX_", "OPENAI_", "ANTHROPIC_", "KIMI_", "MOONSHOT_", "AGY_", "GOOGLE_",
        "LC_",
    ];
    const FORBIDDEN_SUFFIXES: [&str; 10] = [
        "_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD", "_CREDENTIAL", "_CREDENTIALS",
        "_PRIVATE_KEY", "_BASE_URL", "_ASKPASS",
    ];
    let upper = name.to_ascii_uppercase();
    is_s4_forbidden_env_name(name)
        || FORBIDDEN_EXACT.contains(&upper.as_str())
        || FORBIDDEN_PREFIXES.iter().any(|p| upper.starts_with(p))
        || FORBIDDEN_SUFFIXES.iter().any(|s| upper.ends_with(s))
}
fn redact_values(raw: &str, values: &[&str]) -> String {
    let mut text = clean_text(raw);
    for val in values {
        if val.len() >= 4 {
            text = text.replace(val, "<redacted>");
        }
    }
    text
}
fn sanitize_diag(diag: AttachmentDiagnostic, values: &[&str]) -> AttachmentDiagnostic {
    AttachmentDiagnostic {
        code: clean_code(&diag.code),
        message: redact_values(&diag.message, values),
        hint: diag
            .hint
            .map(|h| redact_values(&h, values))
            .filter(|h| !h.is_empty()),
    }
}
fn synth(
    slot: &str,
    provider: &str,
    required: bool,
    code: &str,
    message: impl Into<String>,
    hint: Option<&str>,
    duration_ms: u64,
) -> (AttachmentReportEntry, BTreeMap<String, String>, Option<AttachmentIngressSpec>) {
    (
        AttachmentReportEntry {
            slot: slot.into(),
            provider: provider.into(),
            required,
            status: AttachmentStatus::Unavailable,
            env_keys: Vec::new(),
            warnings: Vec::new(),
            error: Some(AttachmentDiagnostic {
                code: code.into(),
                message: clean_text(&message.into()),
                hint: hint.map(str::to_owned),
            }),
            duration_ms,
        },
        BTreeMap::new(),
        None,
    )
}
fn overall_status(entries: &[AttachmentReportEntry]) -> AttachmentStatus {
    if entries.iter().any(|e| e.status == AttachmentStatus::Unavailable) {
        AttachmentStatus::Unavailable
    } else if entries.iter().any(|e| e.status == AttachmentStatus::Degraded) {
        AttachmentStatus::Degraded
    } else {
        AttachmentStatus::Ok
    }
}
pub fn status_summary(entries: &[AttachmentReportEntry]) -> String {
    entries
        .iter()
        .map(|entry| {
            let code = match entry.status {
                AttachmentStatus::Ok => None,
                AttachmentStatus::Unavailable => entry.error.as_ref().map(|e| clean_code(&e.code)),
                AttachmentStatus::Degraded => entry.warnings.first().map(|w| clean_code(&w.code)),
            }
            .filter(|c| !c.is_empty());
            match code {
                Some(code) => format!("{}={}:{code}", entry.slot, entry.status.as_str()),
                None => format!("{}={}", entry.slot, entry.status.as_str()),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}
pub fn render_degraded_banner(
    snapshot: &SeatAttachmentSnapshot,
    startup_log: Option<&Path>,
) -> Option<String> {
    if snapshot.overall_status == AttachmentStatus::Ok {
        return None;
    }
    let mut lines = Vec::new();
    let header = match startup_log {
        Some(path) => format!(
            "[WARN] seat {} attachments {} (startup.log: {})",
            clean_text(&snapshot.seat),
            snapshot.overall_status.as_str(),
            path.display()
        ),
        None => format!(
            "[WARN] seat {} attachments {}",
            clean_text(&snapshot.seat),
            snapshot.overall_status.as_str()
        ),
    };
    lines.push(header);
    for att in &snapshot.attachments {
        if att.status == AttachmentStatus::Ok {
            continue;
        }
        let diag = att.error.as_ref().or_else(|| att.warnings.first());
        let detail = match diag {
            Some(d) => match &d.hint {
                Some(h) if !h.is_empty() => format!(
                    "code={}: {} (hint: {})",
                    clean_code(&d.code),
                    clean_text(&d.message),
                    clean_text(h)
                ),
                _ => format!("code={}: {}", clean_code(&d.code), clean_text(&d.message)),
            },
            None => "no diagnostic detail".into(),
        };
        lines.push(format!(
            "  [WARN] slot={} status={} required={} {detail}",
            att.slot,
            att.status.as_str(),
            att.required
        ));
    }
    Some(lines.join("\n"))
}
fn registered_attachments(loaded: &LoadedConfig) -> Result<BTreeMap<String, AttachmentEntry>> {
    let mut out = BTreeMap::new();
    if let Some(map) = loaded.effective.raw().get("attachments").and_then(Value::as_object) {
        for (slot, raw) in map {
            let entry: AttachmentEntry = serde_json::from_value(raw.clone())?;
            entry.validate()?;
            out.insert(slot.clone(), entry);
        }
    }
    Ok(out)
}
fn probe_one(
    registry: &BTreeMap<String, AttachmentEntry>,
    ctx: &AttachmentContext<'_>,
    decl: &SeatAttachment,
) -> (AttachmentReportEntry, BTreeMap<String, String>, Option<AttachmentIngressSpec>) {
    let started = Instant::now();
    let elapsed = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let Some(entry) = registry.get(&decl.slot) else {
        return synth(
            &decl.slot,
            "",
            decl.required,
            "slot_unbound",
            format!("attachment slot '{}' is not registered on this host", decl.slot),
            Some("register via `haligward attachment set <slot> --executable <path>`"),
            elapsed(),
        );
    };
    if !entry.is_enabled() {
        return synth(
            &decl.slot,
            "",
            decl.required,
            "slot_disabled",
            format!("attachment slot '{}' is disabled in host config", decl.slot),
            Some("enable via `haligward attachment set <slot> --enabled true`"),
            elapsed(),
        );
    }
    let req = AttachmentRequest {
        protocol: ATTACHMENT_PROVIDER_PROTOCOL.into(),
        op: ctx.op.into(),
        slot: decl.slot.clone(),
        seat: ctx.seat.into(),
        profile: ctx.profile.into(),
        workspace: ctx.workspace.into(),
        session_dir: ctx.session_dir.to_string_lossy().into_owned(),
        params: decl.params.clone(),
    };
    let Ok(payload) = serde_json::to_vec(&req) else {
        return synth(&decl.slot, "", decl.required, "provider_exec_failed", "cannot encode request", None, elapsed());
    };
    let mut command = Command::new(&entry.executable);
    command.args(entry.args.as_deref().unwrap_or_default()).env_clear();
    if !ctx.workspace.is_empty() {
        let workspace_dir = Path::new(ctx.workspace);
        if workspace_dir.is_dir() {
            command.current_dir(workspace_dir);
        }
    }
    for key in ["PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let timeout = Duration::from_secs(u64::try_from(entry.effective_timeout_seconds()).unwrap_or(2));
    let (status, stdout, _) = match run_bounded_split_cap(
        command,
        &payload,
        timeout,
        MAX_ATTACHMENT_RESPONSE_BYTES,
        MAX_ATTACHMENT_RESPONSE_BYTES,
        true,
    ) {
        Ok(res) => res,
        Err(ShellError::ProviderNotFound) => {
            return synth(
                &decl.slot,
                "",
                decl.required,
                "provider_missing",
                format!("attachment provider executable '{}' was not found", entry.executable),
                None,
                elapsed(),
            );
        }
        Err(ShellError::ProviderTimeout) => {
            return synth(
                &decl.slot,
                "",
                decl.required,
                "provider_timeout",
                format!("attachment provider exceeded {}s timeout", entry.effective_timeout_seconds()),
                None,
                elapsed(),
            );
        }
        Err(_) => {
            return synth(
                &decl.slot,
                "",
                decl.required,
                "provider_exec_failed",
                "attachment provider execution failed or exceeded 64 KiB output cap",
                None,
                elapsed(),
            );
        }
    };
    if !status.success() {
        return synth(
            &decl.slot,
            "",
            decl.required,
            "provider_exec_failed",
            format!("attachment provider exited with status {}", status.code().unwrap_or(-1)),
            None,
            elapsed(),
        );
    }
    let Ok(resp) = json_ccj::decode::<AttachmentResponse>(&stdout) else {
        return synth(
            &decl.slot,
            "",
            decl.required,
            "provider_invalid_json",
            "attachment provider emitted malformed or unknown-field JSON",
            None,
            elapsed(),
        );
    };
    let diag_bad = |d: &AttachmentDiagnostic| d.code.trim().is_empty() || d.message.trim().is_empty();
    if resp.protocol != ATTACHMENT_PROVIDER_PROTOCOL
        || resp.provider.trim().is_empty()
        || has_ascii_control(&resp.provider)
        || (resp.status == AttachmentStatus::Unavailable && resp.error.is_none())
        || resp.error.as_ref().is_some_and(diag_bad)
        || resp.warnings.iter().any(diag_bad)
    {
        return synth(
            &decl.slot,
            &clean_text(&resp.provider),
            decl.required,
            "provider_invalid_json",
            "attachment provider response failed protocol validation",
            None,
            elapsed(),
        );
    }
    let env_values: Vec<String> = resp.env.values().cloned().collect();
    let value_refs: Vec<&str> = env_values.iter().map(String::as_str).collect();
    let provider_clean = redact_values(&resp.provider, &value_refs);
    let mut env = BTreeMap::new();
    for (key, value) in resp.env {
        if !entry.allowed_env_keys.iter().any(|allowed| allowed == &key)
            || is_attachment_forbidden_env_name(&key)
            || value.contains('\0')
        {
            return synth(
                &decl.slot,
                &provider_clean,
                decl.required,
                "env_key_refused",
                format!("attachment provider attempted to export disallowed env key '{}'", clean_text(&key)),
                Some("key must be non-forbidden (S4/secret-free) and explicitly listed in allowed_env_keys"),
                elapsed(),
            );
        }
        if matches!(resp.status, AttachmentStatus::Ok | AttachmentStatus::Degraded) {
            env.insert(key, value);
        }
    }
    let env_keys: Vec<String> = env.keys().cloned().collect();
    let warnings = resp
        .warnings
        .into_iter()
        .take(16)
        .map(|w| sanitize_diag(w, &value_refs))
        .collect();
    let error = resp.error.map(|e| sanitize_diag(e, &value_refs));
    let ingress = if ctx.op == "prepare"
        && resp.ingress
        && matches!(resp.status, AttachmentStatus::Ok | AttachmentStatus::Degraded)
        && !entry.ingress_args_slice().is_empty()
    {
        Some(AttachmentIngressSpec {
            slot: decl.slot.clone(),
            provider: provider_clean.clone(),
            executable: entry.executable.clone(),
            args: entry.ingress_args_slice().to_vec(),
            env: env.clone(),
        })
    } else {
        None
    };
    (
        AttachmentReportEntry {
            slot: decl.slot.clone(),
            provider: provider_clean,
            required: decl.required,
            status: resp.status,
            env_keys,
            warnings,
            error,
            duration_ms: elapsed(),
        },
        env,
        ingress,
    )
}
pub use crate::fs_safe::check_owned_private_dir;
/// Validates `seat_dir` (and its parent) as operator-owned private non-symlink directories,
/// verifies `<seat_dir>/<filename>` is a regular, operator-owned, single-link file, snapshots
/// its bytes for rollback, and removes it (`HW-ATT-006`).
pub fn remove_owned_seat_file(seat_dir: &Path, filename: &str) -> Result<Option<(PathBuf, Vec<u8>)>> {
    if Path::new(filename).file_name() != Some(std::ffi::OsStr::new(filename)) {
        return Err(CoreError::PathEscapeRefused.into());
    }
    if !seat_dir.try_exists()? {
        return Ok(None);
    }
    if let Some(parent) = seat_dir.parent() {
        check_owned_private_dir(parent)?;
    }
    check_owned_private_dir(seat_dir)?;
    let path = seat_dir.join(filename);
    let euid = Uid::effective().as_raw();
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 {
                return Err(CoreError::PathEscapeRefused.into());
            }
            let staged = tempfile::NamedTempFile::new_in(seat_dir)?.into_temp_path();
            fs::rename(&path, &staged)?;
            // Read the inode we removed, never an intervening publication at path.
            let bytes = match crate::profiles::read_file(&staged) {
                Ok(bytes) => bytes,
                Err(_) => {
                    if let Err(e) = fs::hard_link(&staged, &path)
                        && e.kind() != std::io::ErrorKind::AlreadyExists {
                        staged.keep().map_err(|e| e.error)?;
                        return Err(ShellError::from(e).with_detail("runtime_restore_failed"));
                    }
                    staged.close().map_err(ShellError::from)
                        .and_then(|()| crate::fs_safe::sync_dir(seat_dir))
                        .map_err(|e| ShellError::from(CoreError::EvidenceUnavailable)
                            .with_detail(format!("runtime_restore_failed: {e}")))?;
                    return Err(CoreError::EvidenceUnavailable.into());
                }
            };
            if let Err(e) = staged.close().map_err(ShellError::from).and_then(|_| crate::fs_safe::sync_dir(seat_dir)) {
                crate::fs_safe::restore_file_if_absent(&path, &bytes, 0o600)
                    .map_err(|restore| e.with_detail(format!("runtime_restore_failed: {restore}")))?;
                return Err(CoreError::EvidenceUnavailable.into());
            }
            Ok(Some((path, bytes)))
        }
    }
}
/// Appends one `0o600` JSONL line to `<session_dir>/startup.log`, refusing symlinks, hardlink
/// aliases, foreign ownership, or group/world-accessible pre-existing logs, and never recording
/// raw env values (key names only).
pub fn append_startup_log(session_dir: &Path, snapshot: &SeatAttachmentSnapshot) -> Result<PathBuf> {
    if let Some(parent) = session_dir.parent()
        && parent.try_exists().unwrap_or(false)
    {
        check_owned_private_dir(parent)?;
    }
    match fs::symlink_metadata(session_dir) {
        Ok(_) => check_owned_private_dir(session_dir)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            private_dir(session_dir).map_err(|_| CoreError::PathEscapeRefused)?;
            check_owned_private_dir(session_dir)?;
        }
        Err(e) => return Err(e.into()),
    }
    let log_path = session_dir.join("startup.log");
    let euid = Uid::effective().as_raw();
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK).bits())
        .open(&log_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) {
                ShellError::from(CoreError::PathEscapeRefused)
            } else {
                e.into()
            }
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 || meta.permissions().mode() & 0o777 != 0o600 {
        return Err(CoreError::PathEscapeRefused.into());
    }
    let mut line = serde_json::to_vec(snapshot)?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.sync_data()?;
    Ok(log_path)
}
pub fn run_seat_attachments(
    store: &ConfigStore,
    ctx: &AttachmentContext<'_>,
    declarations: &[SeatAttachment],
    write_log: bool,
) -> Result<SeatAttachmentRun> {
    run_seat_attachments_with_loaded(&store.load_effective()?, ctx, declarations, write_log)
}
pub fn run_seat_attachments_with_loaded(
    loaded: &LoadedConfig, ctx: &AttachmentContext<'_>, declarations: &[SeatAttachment], write_log: bool,
) -> Result<SeatAttachmentRun> {
    let registry = if declarations.is_empty() { BTreeMap::new() } else { registered_attachments(loaded)? };
    let mut entries = Vec::with_capacity(declarations.len());
    let mut env = BTreeMap::new();
    let mut ingress = Vec::new();
    let mut required_failure = None;
    for decl in declarations {
        let (entry, slot_env, slot_ingress) = probe_one(&registry, ctx, decl);
        if decl.required
            && entry.status == AttachmentStatus::Unavailable
            && required_failure.is_none()
        {
            let code = entry
                .error
                .as_ref()
                .map(|e| e.code.clone())
                .unwrap_or_else(|| "unavailable".into());
            required_failure = Some((decl.slot.clone(), code));
        }
        for (k, v) in slot_env {
            env.entry(k).or_insert(v);
        }
        if let Some(spec) = slot_ingress {
            ingress.push(spec);
        }
        entries.push(entry);
    }
    let snapshot = SeatAttachmentSnapshot {
        ts: now_rfc3339(),
        seat: ctx.seat.into(),
        overall_status: overall_status(&entries),
        attachments: entries,
    };
    let startup_log = if write_log {
        Some(append_startup_log(ctx.session_dir, &snapshot)?)
    } else {
        None
    };
    let summary = status_summary(&snapshot.attachments);
    Ok(SeatAttachmentRun {
        snapshot,
        env,
        ingress,
        status_summary: summary,
        startup_log,
        required_failure,
    })
}
pub fn check_registered_attachments(
    store: &ConfigStore,
    slot: Option<&str>,
    ctx: &AttachmentContext<'_>,
) -> Result<SeatAttachmentSnapshot> {
    let registry = registered_attachments(&store.load_effective()?)?;
    let decls: Vec<SeatAttachment> = match slot {
        Some(slot) => {
            AttachmentSlot::parse(slot)?;
            vec![SeatAttachment {
                slot: slot.into(),
                required: false,
                params: BTreeMap::new(),
            }]
        }
        None => registry
            .keys()
            .map(|slot| SeatAttachment {
                slot: slot.clone(),
                required: false,
                params: BTreeMap::new(),
            })
            .collect(),
    };
    let mut entries = Vec::with_capacity(decls.len());
    for decl in &decls {
        entries.push(probe_one(&registry, ctx, decl).0);
    }
    Ok(SeatAttachmentSnapshot {
        ts: now_rfc3339(),
        seat: ctx.seat.into(),
        overall_status: overall_status(&entries),
        attachments: entries,
    })
}
