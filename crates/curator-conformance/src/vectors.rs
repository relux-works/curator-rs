//! Language-neutral vector model. Every case is plain JSON: a Go (or any other)
//! implementation can replay the same files; nothing here is Rust-specific.
use crate::{outcome::Expect, report::Backend};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::{collections::BTreeMap, fs, path::Path};

pub const VECTOR_SCHEMA: &str = "curator-conformance-vectors/v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suite {
    pub schema: String,
    pub suite: String,
    pub description: String,
    pub requirements: Vec<String>,
    pub vectors: Vec<Vector>,
    /// `HW-ENV-010` workspace pre-trust vectors (`dir053-parity.json` only). They need a real
    /// filesystem fixture, so `conf015` replays them against the shell writer, not `replay_case`.
    #[serde(default)]
    pub workspace_pre_trust: Vec<WorkspacePreTrustVector>,
}

/// One `HW-ENV-010` pre-trust vector. Strings carry the fixture tokens `$WS`, `$SIBLING`, `$HOME`,
/// `$ROOT`, `$FILE`, `$LEAF` and `$MID`, which the replay replaces with real paths.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspacePreTrustVector {
    pub id: String,
    pub refs: Vec<String>,
    /// Canonical harness id (`claude_code`, `codex_cli`, ...).
    pub harness: String,
    pub workspace: String,
    /// The managed trust config before the call (written `0o600`); `null` leaves it absent.
    pub initial: Option<String>,
    pub expect: PreTrustExpect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum PreTrustVerdict {
    Admit,
    Refuse,
}

/// The claims of one pre-trust vector; an absent claim asserts nothing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreTrustExpect {
    pub verdict: PreTrustVerdict,
    /// Admission: whether the config was written (`false` also pins its bytes and inode).
    #[serde(default)]
    pub written: Option<bool>,
    /// Admission: the exact config bytes afterwards.
    #[serde(default)]
    pub config: Option<String>,
    /// Admission: the config afterwards, compared as JSON.
    #[serde(default)]
    pub config_json: Option<Value>,
    /// Admission: paths the decoded config must not trust.
    #[serde(default)]
    pub untrusted: Vec<String>,
    /// Refusal: the stable error code.
    #[serde(default)]
    pub code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Vector {
    pub id: String,
    /// Defect or requirement identifiers the vector witnesses (`B4`, `HW-CORE-006`).
    pub refs: Vec<String>,
    #[serde(flatten)]
    pub case: Case,
}

/// A field that distinguishes "not mentioned" from an explicit JSON `null`.
///
/// `Option<T>` cannot: serde folds both into `None`, which silently turns an explicit
/// `"source": null` assertion into "no assertion".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Presence<T> {
    /// The key is absent from the vector: nothing is asserted.
    #[default]
    Omitted,
    /// The key is present with the value `null`.
    Null,
    /// The key is present with a value.
    Value(T),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Presence<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Option::<T>::deserialize(deserializer)? {
            Some(value) => Self::Value(value),
            None => Self::Null,
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct OrderMember {
    pub name: String,
    pub weight: i64,
    #[serde(default)]
    pub required_by: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct GuardFile {
    pub path: String,
    /// Content is stored as parts so secret-shaped fixtures never appear verbatim.
    pub parts: Vec<String>,
    #[serde(default)]
    pub repeat: Option<RepeatSpec>,
    #[serde(default)]
    pub executable: bool,
}

#[derive(Debug, Deserialize)]
pub struct RepeatSpec {
    pub unit: String,
    pub count: usize,
}

#[derive(Debug, Deserialize)]
pub struct PrecedenceSpec {
    pub winner: String,
    pub placement: String,
}

/// One context member of a `compose_render` vector: its `agent-context.json` and the text
/// of each `context/<path>` module file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComposePackage {
    pub manifest: Value,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

/// One scripted step against an `AgentApi` bound to a temporary home.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default)]
    pub mutate: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "yes")]
    pub confirm: bool,
    #[serde(default)]
    pub expect: Expect,
    /// JSON-pointer -> value expected in the operation result.
    #[serde(default)]
    pub json: BTreeMap<String, Value>,
    /// JSON-pointer -> value expected in the configured (user) document afterwards.
    #[serde(default)]
    pub user: BTreeMap<String, Value>,
    #[serde(default)]
    pub user_absent: Vec<String>,
    /// JSON-pointer -> value expected in the effective (merged) document.
    #[serde(default)]
    pub effective: BTreeMap<String, Value>,
    /// Suffix of the selected config source; explicit `null` asserts that none was selected.
    #[serde(default)]
    pub source: Presence<String>,
    /// Home-relative paths that must not exist after the step (no split-brain files).
    #[serde(default)]
    pub absent: Vec<String>,
    /// Home-relative files whose bytes must equal the seeded bytes.
    #[serde(default)]
    pub unchanged: Vec<String>,
    /// Whether the step changed the write destination's bytes (`true`) or left them
    /// byte-identical (`false`). Refused, dry-run and query steps are always held to
    /// "byte-identical, nothing created" without stating it.
    #[serde(default)]
    pub written: Option<bool>,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct SourceParse {
    pub input: String,
    pub canonical: String,
}

#[derive(Debug, Deserialize)]
pub struct ParityCommand {
    pub dsl: String,
    #[serde(default)]
    pub expect: Expect,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Case {
    /// Strict JSON / CCJ-1 canonical form.
    Ccj1 {
        input: String,
        #[serde(default)]
        require_canonical: bool,
        #[serde(default)]
        canonical: Option<String>,
        #[serde(default)]
        expect: Expect,
    },
    /// Weight-primary `EmittedOrder` over a context closure.
    EmittedOrder {
        members: Vec<OrderMember>,
        winner: String,
        placement: String,
        #[serde(default)]
        order: Vec<String>,
        #[serde(default)]
        expect: Expect,
    },
    /// One pure `haligward-core` / harness / identifier operation.
    Core {
        op: String,
        #[serde(default)]
        args: Value,
        #[serde(default)]
        expect: Expect,
    },
    LockValidate {
        lock: Value,
        #[serde(default)]
        expect: Expect,
    },
    /// Legacy `context-lock` reader with pinned canonical bytes and digest.
    LockRead {
        lock: Value,
        schema: u16,
        canonical: String,
        sha256: String,
        emitted_order: Vec<String>,
        #[serde(default)]
        header: Option<String>,
        #[serde(default)]
        precedence: Option<PrecedenceSpec>,
        upgrade: Expect,
    },
    /// `HW-PARITY-002`: Go `Monolithic` bytes for one harness after the E2 system-module
    /// admission. `expected_text: null` pins "no document"; `dropped` lists `[member, path]`;
    /// `transitive_system_modules` is `drop` (default), `error`, or the programmatic `allow`.
    ComposeRender {
        lock: Value,
        #[serde(default)]
        precedence: Option<PrecedenceSpec>,
        harness: String,
        #[serde(default)]
        transitive_system_modules: Option<String>,
        packages: BTreeMap<String, ComposePackage>,
        #[serde(default)]
        expected_text: Presence<String>,
        #[serde(default)]
        expected_sha256: Option<String>,
        #[serde(default)]
        dropped: Vec<(String, String)>,
        #[serde(default)]
        expect: Expect,
    },
    ContextManifest {
        manifest: Value,
        is_root: bool,
        #[serde(default)]
        expect: Expect,
    },
    SkillManifest {
        manifest: Value,
        #[serde(default)]
        expect: Expect,
    },
    SkillGuard {
        files: Vec<GuardFile>,
        #[serde(default)]
        issues: Vec<String>,
        #[serde(default)]
        expect: Expect,
    },
    QuickValidate {
        parts: Vec<String>,
        valid: bool,
    },
    /// `.agent-environment` marker reader and writer.
    MarkerRead {
        marker: Value,
        version: u16,
        readable: Expect,
        upgrade: Expect,
        #[serde(default)]
        parse: Expect,
    },
    /// Managed-home materialisation under an enabled-harness mask.
    ManagedHomes {
        mask: u32,
        present: Vec<String>,
        absent: Vec<String>,
        #[serde(default)]
        expect: Expect,
    },
    /// Locally generated Ed25519 SSHSIG over a Git commit or tag object.
    Sshsig {
        seed_hex: String,
        object: String,
        trust: String,
        mutation: String,
        hash_alg: String,
        #[serde(default)]
        expect: Expect,
    },
    /// Signature produced by a real OpenSSH `ssh-keygen -Y sign`.
    SshsigOpenssh {
        key: String,
        armor: Vec<String>,
        message: String,
        namespace: String,
        #[serde(default)]
        expect: Expect,
    },
    /// Public-key line admission (`ReservedPq` and other algorithms).
    SshKeyLine {
        line: String,
        #[serde(default)]
        expect: Expect,
    },
    AgentScript {
        #[serde(default)]
        files: BTreeMap<String, Value>,
        /// Home-relative explicit `--config` path; legacy sources are then never selected.
        #[serde(default)]
        config_path: Option<String>,
        steps: Vec<Step>,
    },
    /// `B15`: pure identifier parsing carries no build-subsystem import or dependency.
    ImportBoundary {
        crates: Vec<String>,
        forbidden: Vec<String>,
        #[serde(default)]
        sources: Vec<SourceParse>,
        #[serde(default)]
        refused: Vec<String>,
    },
    DryRunParity {
        #[serde(default)]
        files: BTreeMap<String, Value>,
        commands: Vec<ParityCommand>,
    },
    CacheKeys {
        a: String,
        b: String,
    },
    /// Executable mock provider scenario (`mock-providers` backend).
    Provider {
        scenario: String,
    },
    /// Config read-modify-write atomicity scenario.
    Rmw {
        scenario: String,
    },
    /// System policy file trust (`B3`, `B10`): the stat/ownership gate on `system.json`.
    SystemFile {
        scenario: String,
    },
}

impl Case {
    pub const fn backend(&self) -> Backend {
        match self {
            Self::Provider { .. } => Backend::MockProviders,
            _ => Backend::RustCore,
        }
    }
}

/// Reads and shape-checks one suite file.
pub fn load_suite(path: &Path) -> Result<Suite> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    // Duplicate keys are a vector bug, not a tolerated ambiguity.
    curator_wire::json_ccj::validate(&bytes)
        .map_err(|e| anyhow::anyhow!("{}: strict JSON: {}", path.display(), e.code()))?;
    let suite: Suite =
        serde_json::from_slice(&bytes).with_context(|| format!("decoding {}", path.display()))?;
    if suite.schema != VECTOR_SCHEMA {
        bail!("{}: unsupported schema {:?}", path.display(), suite.schema);
    }
    let mut seen = std::collections::BTreeSet::new();
    for vector in &suite.vectors {
        if vector.id.is_empty() || vector.refs.is_empty() {
            bail!("{}: vector without id or refs", path.display());
        }
        if !seen.insert(vector.id.as_str()) {
            bail!("{}: duplicate vector id {:?}", path.display(), vector.id);
        }
    }
    Ok(suite)
}
