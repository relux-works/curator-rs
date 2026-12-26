//! Table of pure operations replayed from `core` vectors: `haligward-core`
//! decisions and the `haligward-wire` identifier/knob parsers that feed them.
use crate::{
    outcome::{Coded, Expect, check_result, verdict_name},
    wire_cases,
};
use curator_core::{
    self as hc, CoreError, FileDecision, Harness, KnobKind, ObservationKind, Posture,
    ProfileSelKind, PublicationPhase, SigAlg, SkillExecRequest, SkillRuntimeMode,
    SourceTrustInput, SystemPolicyDecision, Verdict, VerdictKind,
};
use curator_wire::{
    WireError, agentquery,
    config::{MachineConfig, SystemConfig},
    ident::{HarnessExt, SourceId, matches_prefix, provider_name, provider_role},
    knob::{parse_knob_path, parse_knob_string, parse_knob_value, render_knob_path},
    providers_wire::SkillMode,
};
use serde_json::{Value, json};

/// Typed refusal or closure produced by an operation.
#[derive(Debug, Clone)]
pub struct Failure {
    verdict: &'static str,
    code: String,
}

impl Coded for Failure {
    fn verdict(&self) -> &'static str {
        self.verdict
    }
    fn code(&self) -> String {
        self.code.clone()
    }
}

/// Either a legitimate refusal/closure, or a malformed vector.
#[derive(Debug)]
pub enum OpError {
    Failure(Failure),
    Malformed(String),
}

impl From<CoreError> for OpError {
    fn from(e: CoreError) -> Self {
        Self::Failure(Failure {
            verdict: e.verdict(),
            code: Coded::code(&e),
        })
    }
}

impl From<WireError> for OpError {
    fn from(e: WireError) -> Self {
        Self::Failure(Failure {
            verdict: e.verdict(),
            code: Coded::code(&e),
        })
    }
}

impl From<String> for OpError {
    fn from(s: String) -> Self {
        Self::Malformed(s)
    }
}

type Op = Result<Value, OpError>;

struct Args<'a>(&'a Value);

impl Args<'_> {
    fn field(&self, key: &str) -> Result<&Value, String> {
        self.0
            .get(key)
            .ok_or_else(|| format!("missing argument {key:?}"))
    }
    fn u64(&self, key: &str) -> Result<u64, String> {
        self.field(key)?
            .as_u64()
            .ok_or_else(|| format!("argument {key:?} is not an unsigned integer"))
    }
    fn u32(&self, key: &str) -> Result<u32, String> {
        u32::try_from(self.u64(key)?).map_err(|_| format!("argument {key:?} exceeds u32"))
    }
    fn u16(&self, key: &str) -> Result<u16, String> {
        u16::try_from(self.u64(key)?).map_err(|_| format!("argument {key:?} exceeds u16"))
    }
    fn bool(&self, key: &str) -> Result<bool, String> {
        self.field(key)?
            .as_bool()
            .ok_or_else(|| format!("argument {key:?} is not a boolean"))
    }
    fn opt_bool(&self, key: &str) -> Result<bool, String> {
        match self.0.get(key) {
            None => Ok(false),
            Some(v) => v.as_bool().ok_or_else(|| format!("argument {key:?} is not a boolean")),
        }
    }
    fn str(&self, key: &str) -> Result<&str, String> {
        self.field(key)?
            .as_str()
            .ok_or_else(|| format!("argument {key:?} is not a string"))
    }
}

fn posture(name: &str) -> Result<Posture, String> {
    match name {
        "hardened" => Ok(Posture::Hardened),
        "permissive" => Ok(Posture::Permissive),
        other => Err(format!("unknown posture {other:?}")),
    }
}

fn posture_name(p: Posture) -> &'static str {
    match p {
        Posture::Hardened => "hardened",
        Posture::Permissive => "permissive",
    }
}

fn observation(name: &str) -> Result<ObservationKind, String> {
    match name {
        "present" => Ok(ObservationKind::Present),
        "absent" => Ok(ObservationKind::Absent),
        "unavailable" => Ok(ObservationKind::Unavailable),
        other => Err(format!("unknown observation {other:?}")),
    }
}

/// `"inert"` or a closed wire mode id (`HW-PROV-012`); anything else is a vector bug.
fn skill_runtime_mode(name: &str) -> Result<SkillRuntimeMode, String> {
    if name == "inert" {
        return Ok(SkillRuntimeMode::Inert);
    }
    serde_json::from_value::<SkillMode>(json!(name))
        .map(SkillMode::to_core)
        .map_err(|_| format!("unknown skill runtime mode {name:?}"))
}

fn sig_alg(name: &str) -> Result<SigAlg, String> {
    match name {
        "ssh-ed25519" => Ok(SigAlg::SshEd25519),
        "sk-ssh-ed25519" => Ok(SigAlg::SkSshEd25519),
        "reserved-pq" => Ok(SigAlg::ReservedPq),
        "classical-weak" => Ok(SigAlg::ClassicalWeak),
        "unsigned" => Ok(SigAlg::Unsigned),
        "unknown" => Ok(SigAlg::Unknown),
        other => Err(format!("unknown signature algorithm {other:?}")),
    }
}

fn verdict_kind(name: &str) -> Result<VerdictKind, String> {
    match name {
        "Admit" => Ok(VerdictKind::Admit),
        "Refuse" => Ok(VerdictKind::Refuse),
        "Close" => Ok(VerdictKind::Close),
        other => Err(format!("unknown verdict {other:?}")),
    }
}

fn phase(name: &str) -> Result<PublicationPhase, String> {
    match name {
        "planned" => Ok(PublicationPhase::Planned),
        "staged" => Ok(PublicationPhase::Staged),
        "committed" => Ok(PublicationPhase::Committed),
        "recovered" => Ok(PublicationPhase::Recovered),
        other => Err(format!("unknown publication phase {other:?}")),
    }
}

fn phase_name(p: PublicationPhase) -> &'static str {
    match p {
        PublicationPhase::Planned => "planned",
        PublicationPhase::Staged => "staged",
        PublicationPhase::Committed => "committed",
        PublicationPhase::Recovered => "recovered",
    }
}

fn knob_kind(name: &str) -> Result<KnobKind, String> {
    Ok(match name {
        "source_signers_all" => KnobKind::SourceSignersAll,
        "source_signers_for" => KnobKind::SourceSignersFor,
        "require_source_signers" => KnobKind::RequireSourceSigners,
        "allowed_sources" => KnobKind::AllowedSources,
        "security_posture" => KnobKind::SecurityPosture,
        "current_profile" => KnobKind::CurrentProfile,
        "mcp_package_allowlist" => KnobKind::McpPackageAllowlist,
        "passable_env_names" => KnobKind::PassableEnvNames,
        "overlays_allowed" => KnobKind::OverlaysAllowed,
        "overlays_for" => KnobKind::OverlaysFor,
        "permissions_for" => KnobKind::PermissionsFor,
        "isolation_for" => KnobKind::IsolationFor,
        "credential_store_default" => KnobKind::CredentialStoreDefault,
        "credential_store_profile" => KnobKind::CredentialStoreProfile,
        "native_home_for" => KnobKind::NativeHomeFor,
        "provider_role_entry" => KnobKind::ProviderRoleEntry,
        "runtime_entry" => KnobKind::RuntimeEntry,
        "startup_verification" => KnobKind::StartupVerification,
        other => return Err(format!("unknown knob kind {other:?}")),
    })
}

fn promote(raw: u16, kind: KnobKind) -> Result<u16, CoreError> {
    hc::parse_supported_config_schema(raw)
        .map(|s| hc::supported_config_schema_raw(hc::promote_schema_monotone(s, kind)))
}

fn unit(result: Result<(), CoreError>) -> Op {
    result?;
    Ok(Value::Null)
}

fn string_list(value: &Value) -> Result<Vec<&str>, String> {
    value
        .as_array()
        .ok_or_else(|| "expected an array of strings".to_owned())?
        .iter()
        .map(|v| v.as_str().ok_or_else(|| "expected a string".to_owned()))
        .collect()
}

fn run(op: &str, args: &Value) -> Op {
    let a = Args(args);
    match op {
        "ccj_int" => {
            // Carried as decimal text: the vector files themselves are strict CCJ-1 and cannot hold
            // an out-of-range integer literal.
            let v: i64 = a
                .str("text")?
                .parse()
                .map_err(|_| "argument \"text\" is not an i64".to_owned())?;
            hc::check_ccj_int_bounds(v)?;
            Ok(json!(v))
        }
        "closure_budget" => unit(hc::check_closure_budget(a.u32("nodes")?, a.u32("edges")?)),
        "same_repo_edge" => unit(hc::admit_same_repo_edge(
            a.u64("root_src")?,
            a.u64("root_commit")?,
            a.u64("edge_src")?,
            a.u64("edge_commit")?,
        )),
        "member_pin" => unit(hc::admit_member_pin(
            a.bool("same_repo")?,
            a.u64("root_src")?,
            a.u64("root_commit")?,
            a.u64("mem_src")?,
            a.u64("mem_commit")?,
            a.u32("nodes")?,
            a.u32("edges")?,
        )),
        "cycle" => unit(hc::check_cycle_detected(a.u32("emitted")?, a.u32("total")?)),
        "non_root_weights" => unit(hc::check_non_root_weights(
            a.bool("is_root")?,
            a.bool("declares")?,
        )),
        "skill_inert" => unit(hc::check_skill_inert(
            a.bool("commands")?,
            a.bool("build_driver")?,
        )),
        "skill_admission" => unit(hc::evaluate_skill_admission(
            skill_runtime_mode(a.str("mode")?)?,
            observation(a.str("handshake")?)?,
            a.u32("advertised")?,
            a.bool("source_verified")?,
        )),
        "skill_capability" => {
            let caps = hc::parse_skill_capability_set(a.u32("declared")?, a.u32("enforceable")?)?;
            unit(hc::evaluate_skill_capability(
                caps,
                SkillExecRequest {
                    timeout_seconds: a.u32("timeout_seconds")?,
                    provider_timeout_seconds: a.u32("provider_timeout_seconds")?,
                    max_output_bytes: a.u32("max_output_bytes")?,
                    isolated: a.bool("isolated")?,
                },
            ))
        }
        // The mode is octal text (`"0644"`, `"4755"`): JSON has no octal literal.
        "inert_file_mode" => unit(hc::check_inert_file_mode(
            u32::from_str_radix(a.str("octal")?, 8)
                .map_err(|_| "argument \"octal\" is not octal text".to_owned())?,
        )),
        "skill_runtime_spec" => Ok(wire_cases::skill_runtime_spec(args)??),
        "skill_select" => Ok(wire_cases::skill_select(args)??),
        "skill_lock" => Ok(wire_cases::skill_lock(args)??),
        "skill_mode" => Ok(wire_cases::skill_mode(a.str("mode")?)??),
        "skill_advertised" => Ok(wire_cases::skill_advertised(args)??),
        "skill_file_admission" => Ok(json!(matches!(
            hc::decide_skill_file_admission(
                a.bool("hard_excluded")?,
                a.bool("required")?,
                a.bool("producer_included")?,
                a.bool("producer_excluded")?,
                a.bool("consumer_included")?,
                a.bool("consumer_excluded")?,
            )?,
            FileDecision::Include
        ))),
        "codex_skill_bounds" => unit(hc::check_codex_skill_bounds(
            a.u32("name_len")?,
            a.u32("desc_len")?,
            a.bool("has_nul")?,
        )),
        "harness_parse" => Ok(json!(Harness::parse(a.str("input")?)?.canonical())),
        "harness_index" => Ok(json!(hc::harness_from_index(a.u32("index")?)?.canonical())),
        "harness_mask" => {
            let h = Harness::parse(a.str("harness")?)?;
            let mask = hc::parse_harness_mask(a.u32("mask")?)?;
            unit(hc::harness_effect_allowed(mask, h))
        }
        "harness_catalog" => {
            let names: Vec<&str> = (0..5)
                .map(|i| hc::harness_from_index(i).map(Harness::canonical))
                .collect::<Result<_, _>>()?;
            if hc::harness_from_index(5).is_ok() {
                return Err(OpError::Malformed(
                    "catalog accepted a sixth harness".into(),
                ));
            }
            Ok(json!(names))
        }
        "provider_role" => Ok(json!(provider_name(provider_role(a.str("input")?)?))),
        "sig_alg" => unit(hc::admit_sig_algorithm(
            posture(a.str("posture")?)?,
            sig_alg(a.str("alg")?)?,
        )),
        "tag_binding" => unit(hc::check_tag_commit_binding(
            a.bool("is_tag")?,
            a.bool("verified")?,
            a.bool("matches")?,
        )),
        "source_trust" => unit(hc::evaluate_source_trust(SourceTrustInput {
            posture: posture(a.str("posture")?)?,
            source_allowed: a.bool("source_allowed")?,
            require_signers: a.bool("require_signers")?,
            system_locked_waiver: a.opt_bool("system_locked_waiver")?,
            signer_configured: a.bool("signer_configured")?,
            signer_in_allowlist: a.bool("signer_in_allowlist")?,
            alg: sig_alg(a.str("alg")?)?,
            sig_verified: a.bool("sig_verified")?,
            is_tag: a.bool("is_tag")?,
            tag_target_matches: a.bool("tag_target_matches")?,
        })),
        "effective_posture" => Ok(json!(posture_name(hc::effective_posture(
            posture(a.str("user")?)?,
            a.u16("user_schema")?,
            a.bool("system_present")?,
            posture(a.str("system")?)?,
            a.bool("locked")?,
        )))),
        "system_policy_gate" => Ok(json!(matches!(
            hc::system_policy_gate(
                observation(a.str("obs")?)?,
                a.bool("root_owned")?,
                a.bool("writable_by_others")?,
            )?,
            SystemPolicyDecision::Trusted
        ))),
        "system_path_override" => unit(hc::evaluate_system_path_override(
            posture(a.str("posture")?)?,
            a.bool("env_override")?,
        )),
        "locked_override" => unit(hc::evaluate_locked_override(
            a.bool("locked")?,
            a.bool("same_as_system")?,
        )),
        "require_signers" => Ok(json!(hc::evaluate_require_signers(
            posture(a.str("posture")?)?,
            a.bool("explicit_present")?,
            a.bool("explicit_value")?,
            a.opt_bool("system_locked_waiver")?,
        )?)),
        "provider_env_override" => unit(hc::evaluate_provider_env_override(
            posture(a.str("posture")?)?,
            a.bool("env_override")?,
        )),
        "provider_response_cap" => unit(hc::evaluate_provider_response_cap(
            a.u64("bytes")?,
            a.bool("truncated")?,
        )),
        "provider_timeout" => unit(hc::validate_provider_timeout(a.u32("secs")?)),
        "startup_verification" => unit(hc::evaluate_startup_verification(
            posture(a.str("posture")?)?,
            a.bool("verified")?,
            observation(a.str("obs")?)?,
        )),
        "promote_schema" => Ok(json!(promote(
            a.u16("current")?,
            knob_kind(a.str("knob")?)?
        )?)),
        "system_schema" => unit(hc::validate_system_schema(a.u16("schema")?)),
        "waiver_hash_version" => unit(hc::validate_waiver_hash_version(
            a.u16("schema")?,
            a.bool("has_hash_version")?,
        )),
        "isolation_sel" => {
            let sel = match a.str("sel")? {
                "*" => ProfileSelKind::DefaultStar,
                _ => ProfileSelKind::Named,
            };
            unit(hc::validate_isolation_profile_sel(sel, a.bool("locked")?))
        }
        "knob_edit" => {
            let kind = knob_kind(a.str("knob")?)?;
            let (schema, locked) = (a.u16("schema")?, a.bool("locked")?);
            let dry = hc::validate_knob_edit(kind, schema, locked, true);
            let apply = hc::validate_knob_edit(kind, schema, locked, false);
            // `HW-KNOB-004`: a dry run must be indistinguishable from an apply.
            let same = match (&dry, &apply) {
                (Ok(x), Ok(y)) => x == y,
                (Err(x), Err(y)) => hc::core_error_code(*x) == hc::core_error_code(*y),
                _ => false,
            };
            if !same {
                return Err(OpError::Malformed(
                    "dry-run and apply validation diverged".into(),
                ));
            }
            let validated = hc::supported_config_schema_raw(apply?);
            let promoted = promote(schema, kind)?;
            if validated != promoted {
                return Err(OpError::Malformed("edit and schema promotion diverged".into()));
            }
            Ok(json!(promoted))
        }
        "verdict_combine" => {
            let pick = |key: &str| -> Result<Verdict, String> {
                match verdict_kind(a.str(key)?)? {
                    VerdictKind::Admit => Ok(Verdict::Admit),
                    VerdictKind::Refuse => Ok(Verdict::Refuse(1)),
                    VerdictKind::Close => Ok(Verdict::Close(1)),
                }
            };
            Ok(json!(verdict_name(hc::verdict_kind(hc::combine_verdict(
                pick("a")?,
                pick("b")?
            )))))
        }
        "lock_schema" => unit(hc::lock_schema_readable(a.u16("schema")?)),
        "marker_schema" => unit(hc::marker_schema_readable(a.u16("schema")?)),
        "publication_begin" => Ok(json!(phase_name(hc::begin_publication(
            a.bool("admitted")?,
            a.bool("preimage_matches")?
        )?))),
        "publication_commit" => Ok(json!(phase_name(hc::commit_publication(
            phase(a.str("phase")?)?,
            a.bool("preimage_matches")?
        )?))),
        "publication_recover" => {
            let once = hc::recover_publication(phase(a.str("phase")?)?);
            // Recovery must be idempotent.
            if hc::recover_publication(once) != once {
                return Err(OpError::Malformed("recovery is not idempotent".into()));
            }
            Ok(json!(phase_name(once)))
        }
        "source_id" => Ok(json!(SourceId::parse(a.str("input")?)?.as_str())),
        "matches_prefix" => Ok(json!(matches_prefix(a.str("identity")?, a.str("prefix")?))),
        "knob_string" => Ok(json!(render_knob_path(&parse_knob_string(a.str("knob")?)?))),
        "knob_path" => {
            let path: Vec<String> = string_list(a.field("path")?)?
                .into_iter()
                .map(str::to_owned)
                .collect();
            Ok(json!(render_knob_path(&parse_knob_path(&path)?)))
        }
        "knob_value" => {
            let address = parse_knob_string(a.str("knob")?)?;
            parse_knob_value(&address, a.field("value")?.clone())?;
            Ok(Value::Null)
        }
        "query_normalize" => {
            let query = agentquery::parse(a.str("input")?)?;
            let statement = query
                .statements
                .first()
                .ok_or_else(|| "query has no statement".to_owned())?;
            let positional = string_list(a.field("positional")?)?;
            let booleans = string_list(a.field("booleans")?)?;
            let normalized = statement.normalize_arguments(&positional, &booleans)?;
            Ok(json!(normalized))
        }
        "machine_config" => {
            MachineConfig::parse(&serde_json::to_vec(a.field("doc")?).map_err(|e| e.to_string())?)?;
            Ok(Value::Null)
        }
        "system_config" => {
            SystemConfig::parse(&serde_json::to_vec(a.field("doc")?).map_err(|e| e.to_string())?)?;
            Ok(Value::Null)
        }
        other => Err(OpError::Malformed(format!("unknown core op {other:?}"))),
    }
}

/// Replays one `core` vector; `Err` is a failed vector.
pub fn replay(op: &str, args: &Value, expect: &Expect) -> Result<(), String> {
    match run(op, args) {
        Err(OpError::Malformed(why)) => Err(why),
        Err(OpError::Failure(f)) => check_result::<Failure>(&Err(f), expect),
        Ok(value) => check_result::<Failure>(&Ok(value), expect),
    }
}
