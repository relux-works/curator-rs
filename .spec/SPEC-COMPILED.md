# Haligward — Unified Compiled Specification

- **Project ID:** `proj_l55wt34i7pombcantpkdyridpy`
- **Board Sequence (`board_seq`):** `1544`
- **Published Nodes:** `47` (`81` support edges)

## Table of Contents

- **1. Root Axioms (Foundational Invariants)**
  - [`AXIOM-261126-39atr4` — AXIOM-261126-39atr4: Haligward Agent Environment, Composition & Decoupled Provider Foundation](./specs/AXIOM-261126-39atr4.md) (`accepted`)
- **3. Normative Specifications (RFC 2119 / RFC 8174)**
  - [`SPEC-004` — SPEC-004: Context Manifests, Same-Repo Relative Composition & Deterministic Closure Graph (HW-CTX-001..008)](./specs/SPEC-004.md) (`accepted`)
  - [`SPEC-005` — SPEC-005: Skill Packaging, Two-Level Include/Exclude Filtering, 4 Security Guards, codex-quick-validate-v1 & CCJ-1 (HW-SKIL-001..010)](./specs/SPEC-005.md) (`accepted`)
  - [`SPEC-006` — SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough, Snapshot Launch & Explicit Workspace Pre-Trust (HW-ENV-001..010)](./specs/SPEC-006.md) (`accepted`)
  - [`SPEC-007` — SPEC-007: Config-Driven Provider Registry (providers.*) & Closed Subprocess Boundaries (HW-PROV-001..009)](./specs/SPEC-007.md) (`accepted`)
  - [`SPEC-009` — SPEC-009: Configurable Per-Harness Credential Store Policy (Keychain vs File vs Native) (HW-CRED-001..010)](./specs/SPEC-009.md) (`accepted`)
  - [`SPEC-010` — SPEC-010: Dynamic Global Host Harness & Model Availability Registry (haligward runtime guide) (HW-RUN-001..009)](./specs/SPEC-010.md) (`accepted`)
  - [`SPEC-011` — SPEC-011: Separate Self-Describing haligward-configurator CLI, Shared Machine Config Engine & Provider Registry Admin (HW-CFG-001..009)](./specs/SPEC-011.md) (`accepted`)
  - [`SPEC-012` — SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) & Ordered Model Onboarding (HW-API-001..009)](./specs/SPEC-012.md) (`accepted`)
  - [`SPEC-013` — SPEC-013: Zero-Downtime Legacy Brand Compatibility & 3-Tier Fallback Resolution (HW-MIG-001..008)](./specs/SPEC-013.md) (`accepted`)
  - [`SPEC-015` — SPEC-015: Harness-Neutral Interactive Launch Flags on haligward run via RuntimeProvider Contract (HW-RUN-001..007)](./specs/SPEC-015.md) (`accepted`)
  - [`SPEC-016` — SPEC-016: Declarative LaunchSpec, Fleet Up & Abstract SessionHost / RuntimeProvider Integration (HW-FLEET-001..007)](./specs/SPEC-016.md) (`accepted`)
  - [`SPEC-017` — SPEC-017: OS Seat Provider (haligward-seat) — Isolated Agent Homes, Zero-Secret Provisioning & git-cow Staging (HW-SEAT-001..009)](./specs/SPEC-017.md) (`accepted`)
  - [`SPEC-018` — SPEC-018: Universal Zero-Secret Capability Proxy & Host-Side sign.sock (haligward-proxy) (HW-PROXY-001..010)](./specs/SPEC-018.md) (`accepted`)
  - [`SPEC-019` — SPEC-019: Per-Seat Egress Firewall (haligward-firewall) — Host-VPN Safe PF & nftables Dry-Run / Anchor Coexistence (HW-FW-001..008)](./specs/SPEC-019.md) (`accepted`)
  - [`SPEC-020` — SPEC-020: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Verification (HW-MAIL-001..008)](./specs/SPEC-020.md) (`accepted`)
  - [`SPEC-021` — SPEC-021: Haligward Lean 4 + no_std Rust Core Architecture, Strip Charter & Bounded Verification Contract (HW-CORE-001..010)](./specs/SPEC-021.md) (`accepted`)
  - [`SPEC-022` — SPEC-022: Typed Machine Config Knob Addressing, Transactional Edits, Non-Downgradeable Hardening & Bounded AgentQuery Subset (HW-KNOB-001..010)](./specs/SPEC-022.md) (`accepted`)
  - [`SPEC-023` — SPEC-023: Legacy Curator Manifest Normalization, Strict Inert Materialization (0o600), and Unified providers.skill_runtime (skill-runtime/v1) (HW-SKILL-001..006, HW-PROV-010..012, HW-CORE-011..012)](./specs/SPEC-023.md) (`accepted`)
  - [`SPEC-024` — SPEC-024: Curator Parity Restoration (P0-1..P0-4, P1-1..P1-10, P2), Built-In Managed-Home Seeds & MCP Native Writers, Compose E2 Byte-Identity, and Gate 4 Test-LOC Amendment (HW-PARITY-001..008)](./specs/SPEC-024.md) (`accepted`)
  - [`SPEC-025` — SPEC-025: Abstract Seat Attachments (attachment-provider/v1), Launch Env Policy & One-Command Seat Lifecycle (HW-ATT-001..006)](./specs/SPEC-025.md) (`accepted`)
  - [`SPEC-026` — SPEC-026: Decoupled Push Ingress (attachment-ingress/v1) & Host Attachment Resolution (HW-ATT-007..009)](./specs/SPEC-026.md) (`accepted`)
  - [`SPEC-027` — SPEC-027: Native Offline Profile Repository Validation (`haligward profile validate-repo`), Core-Shell Seam Closure & Gate-4 LOC Amendment (`HW-VREPO-001..008`)](./specs/SPEC-027.md) (`accepted`)
  - [`SPEC-028` — SPEC-028: Ecosystem-Agnostic User-Defined Seat Presets, Declarative Seat Listing (seat list), and Ordered Provider-Agnostic up --preset (HW-PRESET-001..007)](./specs/SPEC-028.md) (`accepted`)
  - [`SPEC-029` — SPEC-029: Declarative OS Seat Provisioning (seat-config/v2), Single-Writer Custody, Client-Only Unix Socket Endpoints & Resumable Convergence (HW-SEAT2-001..010)](./specs/SPEC-029.md) (`accepted`)
- **5. SSOT Registries & Schemas**
  - [`REG-001` — REG-001: Haligward Closed Manifest Schema, Provider Role, Diagnostic & Refusal Code Registry](./specs/REG-001.md) (`accepted`)
- **7. Executable Conformance Suites**
  - [`CONF-001` — CONF-001: Haligward Core Context, Skill, CCJ-1, SkillCheck & Managed-Home Conformance Suite (SPEC-004, SPEC-005, SPEC-006)](./specs/CONF-001.md) (`accepted`)
  - [`CONF-002` — CONF-002: Configurable Per-Harness Credential Store Conformance Vector Suite (SPEC-009)](./specs/CONF-002.md) (`accepted`)
  - [`CONF-004` — CONF-004: Host Harness & Model Availability Registry Conformance Suite (SPEC-010)](./specs/CONF-004.md) (`accepted`)
  - [`CONF-005` — CONF-005: haligward-configurator & Shared Machine Config Engine Conformance Suite (SPEC-011)](./specs/CONF-005.md) (`accepted`)
  - [`CONF-006` — CONF-006: Agent-Facing API (agentquery) & Ordered Model Onboarding Conformance Suite (SPEC-012)](./specs/CONF-006.md) (`accepted`)
  - [`CONF-007` — CONF-007: Haligward Zero-Downtime Legacy Compatibility & 3-Tier Fallback Conformance Suite (SPEC-013)](./specs/CONF-007.md) (`accepted`)
  - [`CONF-008` — CONF-008: Declarative LaunchSpec, Fleet Up & Provider Integration Conformance Suite (SPEC-015, SPEC-016)](./specs/CONF-008.md) (`accepted`)
  - [`CONF-009` — CONF-009: Config-Driven Provider Registry (providers.*) & Drop-In Mock Replaceability Suite (SPEC-007)](./specs/CONF-009.md) (`accepted`)
  - [`CONF-010` — CONF-010: OS Seat Provider (haligward-seat) & Zero-Secret Provisioning Conformance Suite (SPEC-017)](./specs/CONF-010.md) (`accepted`)
  - [`CONF-011` — CONF-011: Capability Proxy (Mode A/B, Allowlist, sign.sock) & Per-Seat Firewall Conformance Suite (SPEC-018, SPEC-019)](./specs/CONF-011.md) (`accepted`)
  - [`CONF-012` — CONF-012: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Conformance Suite (SPEC-020)](./specs/CONF-012.md) (`accepted`)
  - [`CONF-013` — CONF-013: Differential Go-vs-Rust+Lean4 Parity, Strip-Boundary, d617 & B1-B22 Security Regression Conformance Suite (SPEC-021, SPEC-022)](./specs/CONF-013.md) (`accepted`)
  - [`CONF-014` — CONF-014: Legacy Curator DTO Compat, Zero-Exec Inert Materialization (0o600), providers.skill_runtime (script-worker-v1) & Real haligward-shell Black-Box E2E Suite (SPEC-023)](./specs/CONF-014.md) (`accepted`)
  - [`CONF-015` — CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4, Explicit Workspace Pre-Trust (HW-ENV-010) & Black-Box E2E Suite (SPEC-006, SPEC-024)](./specs/CONF-015.md) (`accepted`)
  - [`CONF-016` — CONF-016: Executable Conformance Vectors for SPEC-025 (Attachment Provider v1, Launch Env Policy & Live Doctor)](./specs/CONF-016.md) (`accepted`)
  - [`CONF-017` — CONF-017: Executable Conformance Vectors for SPEC-026 (Attachment Ingress Args & Host Resolution)](./specs/CONF-017.md) (`accepted`)
  - [`CONF-018` — CONF-018: Executable Conformance Suite for `SPEC-027` (`HW-VREPO-001..008`)](./specs/CONF-018.md) (`accepted`)
  - [`CONF-019` — CONF-019: Executable Conformance Suite for SPEC-028 (HW-PRESET-001..007)](./specs/CONF-019.md) (`accepted`)
  - [`CONF-020` — CONF-020: Conformance Suite for SPEC-029 (seat-config/v2, Custody, Endpoints & Resumable Convergence)](./specs/CONF-020.md) (`accepted`)
- **8. Additional Published Knowledge**
  - [`FSPEC-001` — FSPEC-001: Haligward Pure Verified Core Invariants (haligward-core, HW-FCORE-001..063)](./specs/FSPEC-001.md) (`accepted`)
  - [`PROOF-001` — PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`)](./specs/PROOF-001.md) (`accepted`)

---

## 1. Root Axioms (Foundational Invariants)

### AXIOM-261126-39atr4: Haligward Agent Environment, Composition & Decoupled Provider Foundation

- **Key:** `AXIOM-261126-39atr4` · **Type:** `axiom` · **State:** `accepted` · **Support:** `supported` · **Depth:** `0` · **Revision:** `r3` (`rev_ppunrs567esaz7ziz4px2yudae`)
- **Supports:** `FSPEC-001`, `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-009`, `SPEC-013`, `SPEC-028`, `SPEC-029`

# AXIOM-261126-39atr4: Haligward Agent Environment, Composition & Decoupled Provider Foundation

Haligward (`github.com/relux-works/haligward`) is a deterministic, fail-closed agent environment manager, profile/skill manager, and declarative security control plane (in-repo compiled specification snapshot: `.spec/SPEC-COMPILED.md`).

1. **Deterministic Content-Addressed Materialization:** Composed root contexts, skill installations, lockfiles, and managed homes MUST be reproducible pure functions of pinned inputs with zero hidden host-state drift and zero silent best-effort repair.
2. **Fail-Closed Security & Zero-Secret Seats:** Every manifest, lockfile, credential-store policy, OS seat boundary, capability proxy allowlist, signing socket peer check, and egress firewall rule MUST fail closed on unknown fields, symlink traversal, invalid permissions, or unrecognized codes.
3. **Config-Driven Provider Decoupling (`providers.*`):** External runtime adapters (`runtime_provider`, e.g., `haligward-pantheon`), supervised session hosts (`session_host`, e.g., `haligward-sanctuary`), OS seat providers (`seat_provider`, e.g., `haligward-seat`), capability proxies (`capability_proxy`, e.g., `haligward-proxy`), and egress firewalls (`egress_firewall`, e.g., `haligward-firewall`) are independent pluggable subsystems invoked exclusively across closed CLI/JSON/UDS contracts — never coupled by mandatory Go module imports or hardcoded binary paths.

---

## 3. Normative Specifications (RFC 2119 / RFC 8174)

### SPEC-004: Context Manifests, Same-Repo Relative Composition & Deterministic Closure Graph (HW-CTX-001..008)

- **Key:** `SPEC-004` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_2efhelz4tcnkummji2fmpgxcaa`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `CONF-001`, `REG-001`

# SPEC-004: Context Manifests, Same-Repo Relative Composition & Deterministic Closure Graph (HW-CTX-001..008)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's profile composition engine (`internal/contextpkg`, `internal/contextlock`, `internal/contextmaterialize`, `internal/profilegraph`, `internal/projectcontext`, `internal/mcp`): manifest parsing (`agent-context.json` v1..5, `agent-mcp.json` v1), same-repo relative `requires` resolution, deterministic dependency closure (`context.lock` v1, 2, 4, 5, 6), Kahn topological ordering with explicit precedence, and `curator-root-context-v2` root-context materialization.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Target-harness root-context filenames and managed-home layouts are obtained from an out-of-scope `runtime_provider` (`SPEC-007`). Skill packaging and security scanning are specified in `SPEC-005`.

## 2. Terminology & Numbered Rule Inventory
- `HW-CTX-001` (`decided`): **Closed Manifest Schema Admission:** `agent-context.json` MUST accept strictly `schema_version` in `{1, 2, 3, 4, 5}` (v3 adds `startup_verification`, v4 adds `skill_capabilities`, v5 adds `skill_files` include/exclude filters); `agent-mcp.json` MUST accept strictly `schema_version = 1`. Unknown JSON fields or unsupported versions MUST fail closed.
- `HW-CTX-002` (`decided`): **Same-Repo Relative `requires` Resolution:** A member MAY reference a peer package inside the same Git repository via `source.type = "relative"` with a normalized relative `path`. The resolver MUST pin the child to the parent repository's resolved Git commit SHA and MUST reject any path escaping the repository root (`..` traversal, symlinks outside repo root).
- `HW-CTX-003` (`decided`): **Deterministic Closure & `context.lock`:** Closure resolution MUST produce a byte-deterministic `context.lock` (`schema_version` in `{1, 2, 4, 5, 6}`; v3 unused; v1 uses `hash_version: 1`, v2/4/5/6 use `hash_version: 2`, v4 adds project-context/settings, v5 adds `skill_plan`, v6 adds skill integrity digests). Cycles or conflicting version pins MUST fail closed.
- `HW-CTX-004` (`decided`): **Kahn Emission Order & Precedence:** `EmittedOrder` MUST topologically sort members via deterministic Kahn ordering (dependencies first, lexicographically smallest ready name first), stably ordered by effective weight under `winner` (`higher-weight` | `lower-weight`) and `placement` (`winner-last` | `winner-first`).
- `HW-CTX-005` (`decided`): **Deterministic `curator-root-context-v2` Header & Hash Binding:** Materialized root-context bytes MUST be a pure function of `(lock, precedence, environment, form)` emitting `HeaderTypeLine = "curator-root-context-v2"`, sorted `member:` lines, `lock: sha256:<hex>`, `generated: Haligward environments revision 1 (.spec/SPEC-COMPILED.md)`, and `NoticeLine`. Direct manual edits MUST be detected as drift.
- `HW-CTX-006` (`decided`): **Monolithic, Referenced & System-Prompt Forms:** Context materialization MUST support `monolithic`, `referenced` (chapter parts), and system-prompt emission (respecting system-module admission and zero-module pure umbrellas where `HasContext == false`).
- `HW-CTX-007` (`decided`): **MCP Declaration & Conflict Refusal (`agent-mcp.json`):** Composed MCP server declarations MUST be validated strictly against `agent-mcp` v1; conflicting server IDs across members MUST fail closed unless explicitly resolved by profile precedence rules.
- `HW-CTX-008` (`decided`): **Project Context & Settings Composition:** When `context.lock` v4+ binds project context or settings fragments, composition MUST validate deterministic merge boundaries and refuse ambient unpinned host files.

## 3. State Machine, Verdict Semantics & Data Model
- **Resolution Pipeline:** `ParseManifest(v1..5) -> ResolveRequires(git|relative) -> DetectCycles -> EmitLock(v1|2|4|5|6) -> KahnSort(precedence) -> Materialize(monolithic|referenced)`.
- **Verdicts:** `Admit` (schema valid, DAG acyclic, digests verified); `Refuse` (`ERR_SCHEMA_VERSION`, `ERR_CYCLE`, `ERR_PATH_ESCAPE`, `ERR_DIGEST_MISMATCH`, `ERR_DRIFT_DETECTED`); `Close` (lockfile and materialized bytes committed atomically).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward env install|sync|status|diff|lock|verify`, `haligward profile install [--replace]`.
- **Supported Lock Versions:** `1, 2, 4, 5, 6` (v3 rejected).
- **Refusal Codes:** `unsupported_schema_version`, `dependency_cycle`, `relative_path_escape`, `lock_digest_mismatch`, `materialized_drift_detected`, `mcp_server_conflict`.

## 5. Honest Threat Model & Security Invariants
- **Repository Escape via Symlink or `..`:** Relative `requires` and module file paths MUST be resolved with containment checks against the pinned repository tree so untrusted profiles cannot read host files (`/etc/passwd`, `~/.ssh`).
- **Silent Drift Tampering:** Content-hash binding in `context.lock` and header comments guarantees any manual or malicious post-install modification is detected deterministically before launch.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-CTX-001..003` | `internal/contextpkg/*_test.go`, `internal/contextlock/*_test.go`, `internal/profilegraph/*_test.go` | `CONF-001` |
| `HW-CTX-004..008` | `internal/contextmaterialize/*_test.go`, `internal/projectcontext/*_test.go`, `internal/mcp/*_test.go` | `CONF-001` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/contextpkg/... ./internal/contextlock/... ./internal/contextmaterialize/... ./internal/profilegraph/... ./internal/projectcontext/... ./internal/mcp/...`.

---

### SPEC-005: Skill Packaging, Two-Level Include/Exclude Filtering, 4 Security Guards, codex-quick-validate-v1 & CCJ-1 (HW-SKIL-001..010)

- **Key:** `SPEC-005` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_wbtstbzwawk7zr3ttzrp4ehhke`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `CONF-001`, `REG-001`

# SPEC-005: Skill Packaging, Two-Level Include/Exclude Filtering, 4 Security Guards, codex-quick-validate-v1 & CCJ-1 (HW-SKIL-001..010)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's skill packaging, canonical JSON serialization (`CCJ-1`), installation/source-policy verification, two-level file filtering (`skill_files`), static security scanning (`skillcheck`), and `codex-quick-validate-v1` validation (`internal/manifest`, `internal/ccj`, `internal/skillcheck`, `internal/marker`, `internal/skillfile`, `internal/sourcepolicy`, `internal/audit`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Draft/future schemas absent from live `haligward` (such as `agent-skill-v10` or `tool-provisioning-v1`) are explicitly excluded. Harness-specific skill directory discovery belongs to an out-of-scope `runtime_provider` (`SPEC-007`).

## 2. Terminology & Numbered Rule Inventory
- `HW-SKIL-001` (`decided`): **Closed Skill & Install Manifest Versions:** `agent-skill.json` / `csk-skill.json` MUST accept strictly `schema_version` in `{1..9}` (v8 enables `script-worker-v1`; v9 enables `draft-sources-v2`; v10 MUST be refused). `Skillfile.json` accepts `{1, 2, 3}`, `.csk-install.json` accepts `{1..6}`, `source-policy.json` accepts `{1, 2}`, and `Skillfile.lock` accepts `{1}`.
- `HW-SKIL-002` (`decided`): **Two-Level Skill File Filtering:** Both skill manifests (`agent-skill.json`) and profile `agent-context.json` v5+ (`skill_files`) MAY specify `include` / `exclude` glob patterns. Effective installed files MUST equal the deterministic intersection of package-allowed files and profile-filtered files; symlinks and `..` paths MUST fail closed.
- `HW-SKIL-003` (`decided`): **`skillcheck` Guard 1 — Broken Relative References:** Relative Markdown links inside `SKILL.md` that fail to resolve within the packaged skill directory MUST emit `skill.broken_relative_reference` (severity `warn`).
- `HW-SKIL-004` (`decided`): **`skillcheck` Guard 2 — `SKILL.md` Size Bounds:** `SKILL.md` exceeding `8,192` bytes MUST emit a size warning; `SKILL.md` exceeding `24,576` bytes MUST fail closed with `skill.skill_md_size_exceeded` (severity `error`).
- `HW-SKIL-005` (`decided`): **`skillcheck` Guard 3 — Hidden Unicode & Secret Injection:** Any file containing bidirectional override, zero-width, or tag-block Unicode codepoints (`U+200B..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`, `U+E0000..U+E007F`) MUST fail closed with `skill.hidden_unicode_injection` (severity `error`). Embedded credentials/private keys matching built-in secret patterns MUST fail closed with `skill.secret_detected` (severity `error`).
- `HW-SKIL-006` (`decided`): **`skillcheck` Guard 4 — Script Shebang & Executable Mode:** Script files under `scripts/` MUST declare a valid `#!` shebang (`skill.script_missing_shebang`) and executable permission bit (`skill.script_not_executable`).
- `HW-SKIL-007` (`decided`): **Canonical JSON (`CCJ-1`):** All content-hashed manifests, receipts, and lockfiles MUST serialize under `CCJ-1`: UTF-8 without BOM, bytewise lexicographically sorted object keys, zero insignificant whitespace, integer numbers strictly within `[-(2^53-1), 2^53-1]` (`MaxSafeInteger`), and hard refusal of floating-point decimals or exponents.
- `HW-SKIL-008` (`decided`): **`codex-quick-validate-v1` Exit Contract:** Quick validation of skill frontmatter and structure MUST return closed exit codes: `0` (valid), `1` (validation failure), `2` (usage/CLI error), `3` (internal/I/O error).
- `HW-SKIL-009` (`decided`): **Source Policy & Network-Contact Audit:** Skill sources MUST be admitted strictly against `source-policy.json` (v1/v2) and audited for declared vs undeclared network contacts (`internal/audit`), failing closed on denied origins.
- `HW-SKIL-010` (`decided`): **Script Worker Assurance Boundary:** Script commands are declared-only by default; only explicit `execution_policy: "script-worker-v1"` activates portable worker controls, and `execution.mode: verified` MUST fail closed whenever a trusted provider is absent.

## 3. State Machine, Verdict Semantics & Data Model
- **Validation Pipeline:** `Decode(schema v1..9) -> CCJ1Canonicalize -> SourcePolicyCheck -> SkillFilesFilter -> SkillCheck4Guards -> CommitInstallMarker(v1..6)`.
- **Verdicts:** `Admit` (zero `error`-severity findings); `Warn` (non-blocking findings such as `skill.broken_relative_reference` or `>8192B` `SKILL.md`); `Refuse` (any `error`-severity finding, unsupported schema v10+, CCJ-1 float/overflow, or denied source policy).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward skill install|verify|check|audit|lock`, `haligward skill quick-validate`.
- **Diagnostic & Refusal Codes:** `skill.broken_relative_reference`, `skill.skill_md_size_exceeded`, `skill.hidden_unicode_injection`, `skill.secret_detected`, `skill.script_missing_shebang`, `skill.script_not_executable`, `ccj1_invalid_number`, `ccj1_bom_forbidden`, `unsupported_skill_schema`, `source_policy_denied`.

## 5. Honest Threat Model & Security Invariants
- **Prompt Injection via Invisible Unicode:** Hidden tag characters (`U+E0000..U+E007F`) and bidi overrides (`U+202A..U+202E`) can smuggle malicious agent instructions invisible in code review; Guard 3 rejects them unconditionally.
- **Credential Exfiltration via Packaged Skills:** Guard 3 secret regexes block accidental commit or distribution of API tokens/private keys inside skill repositories.
- **Portable Controls Honesty:** `script-worker-v1` and `manager-worker-v1` are portable best-effort controls and NOT kernel confinement; kernel isolation requires an OS seat provider (`SPEC-017`) and egress firewall (`SPEC-019`).

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-SKIL-001..002, 009..010` | `internal/manifest/*_test.go`, `internal/marker/*_test.go`, `internal/sourcepolicy/*_test.go`, `internal/audit/*_test.go` | `CONF-001` |
| `HW-SKIL-003..008` | `internal/skillcheck/*_test.go`, `internal/ccj/*_test.go`, `internal/crossconformance/*_test.go` | `CONF-001` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/manifest/... ./internal/ccj/... ./internal/skillcheck/... ./internal/marker/... ./internal/audit/...`.

---

### SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough, Snapshot Launch & Explicit Workspace Pre-Trust (HW-ENV-001..010)

- **Key:** `SPEC-006` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r5` (`rev_owx7ubojojulzfwkbwukr2m3dy`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `CONF-001`, `REG-001`, `SPEC-009`, `SPEC-017`

# SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough, Snapshot Launch & Explicit Workspace Pre-Trust (HW-ENV-001..010)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's managed-home environment isolation layer: `.agent-environment.json` markers (`schema_version` in `{1, 2, 3, 7}` including Codex Seed C), env-var and flag-home transport bindings, credential passthrough policy enforcement, explicit path-scoped workspace pre-trust (`HW-ENV-010`), and legacy snapshot launch contracts.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Optional per-harness home metadata overrides are queried from an out-of-scope `runtime_provider` (`SPEC-007`). Credential storage backends (`keychain`/`file`/`native`) are governed by `SPEC-009`, zero-secret OS seats by `SPEC-017`/`SPEC-018`, and superseded legacy surfaces (`envsnapshot`, native-home takeover) by `SPEC-021`/`SPEC-024`.

## 2. Terminology & Numbered Rule Inventory
- `HW-ENV-001` (`decided`): **Closed Environment Marker Schemas:** `.agent-environment.json` MUST write strictly `schema_version` `3` (or `7` for Codex Seed C homes) and read strictly `{1, 2, 3, 4, 7}` (`v5..6` and `v8+` MUST fail closed).
- `HW-ENV-002` (`decided`): **Dedicated Isolated Managed Home:** Each Haligward environment MUST materialize an isolated home directory tree (root context, skills, MCP settings, environment marker) distinct from the operator's default `$HOME` so concurrent sessions never collide on shared state or locks.
- `HW-ENV-003` (`decided`): **Transport Modes (Env-Var & Flag-Home):** Launch fragments MUST support closed versions `v2`, `v4`, and `v7` (flag-home transport where the target harness supports CLI home flags rather than `HOME` override).
- `HW-ENV-004` (`decided`): **Preflight & Seed Verification:** Before first launch or sync, Haligward MUST enforce seed ownership/permission checks without copying arbitrary unapproved dotfiles.
- `HW-ENV-005` (`decided`): **Explicit Credential Passthrough Policy:** Environment variables and auth files linked into a managed home MUST be explicitly allowlisted by environment configuration and `SPEC-009` credential-store policy; ambient host secrets MUST NOT leak implicitly, and credential files MUST be linked via symlink rather than copied.
- `HW-ENV-006` (`decided`): **Zero-Secret Mode Compatibility:** When launched inside an OS-isolated seat with a capability proxy (`SPEC-017`/`SPEC-018`), managed-home seeding MUST inject ONLY non-secret dummy/macro placeholders and proxy CA/URL bindings while keeping real bearer tokens and private keys completely absent from the seat home.
- `HW-ENV-007` (`decided`): **Immutable Managed-Home Snapshots (Legacy/Superseded by `SPEC-021`):** Where legacy snapshot descriptors are validated, they MUST bind exact content digests and fail closed if snapshot files are mutated or missing.
- `HW-ENV-008` (`decided`): **Environment Resolution Precedence:** Active environment resolution MUST follow deterministic precedence: explicit `--profile`/`--env` flag > machine config current profile; ambiguous or missing environments MUST fail closed.
- `HW-ENV-009` (`decided`): **Atomic Sync & Drift Detection:** `haligward profile sync` / `status --check` MUST write updated markers and materialized files atomically and report exact drift diffs (non-zero exit under `--check`) rather than silently overwriting user-modified untracked files.
- `HW-ENV-010` (`decided`): **Explicit Path-Scoped Managed-Home Workspace Pre-Trust:** When an operator or launcher explicitly passes or approves `--workspace <dir>` (via `haligward run ... --workspace <dir>`, `haligward env resolve ... --workspace <dir>`, or a saved seat `cwd` in `haligward up`), Haligward MUST validate and canonicalize `<dir>` via `realpath` (`fs::canonicalize`) and pre-register **strictly that single canonical directory** in the managed harness config:
  - **Fail-Closed Path Refusals (`path_escape_refused`, exit `4`):** Haligward MUST refuse BEFORE writing any file if `<dir>` is empty, non-UTF-8, contains control characters (`< 0x20` or `0x7f`) or `..` traversal components, does not exist, is not a directory, is itself a symlink, traverses any symlink component (except strict non-leaf OS platform root aliases `/tmp -> private/tmp` and `/var -> private/var` on macOS), or resolves to `/` (filesystem root), `$HOME` (either configured `--home` or ambient `HOME`), any ancestor of `$HOME` (e.g., `/Users`, `/home`), a Haligward/Archon/Curator state root (`.haligward`, `.archon`, `.curator`), the managed home itself or any of its ancestors/descendants, or an OS broad top-level root (`/tmp`, `/private/tmp`, `/var`, `/private/var`, `/etc`, `/private/etc`, `/usr`, `/bin`, `/sbin`, `/dev`, `/proc`, `/sys`, `/root`, `/opt`, `/System`, `/Library`, `/Volumes`, `/Applications`, or `$TMPDIR`).
  - **Harness Config Writes (Atomic `0o600`, Transactional Preservation, Zero Wildcards):**
    - `claude_code`: update `<CLAUDE_CONFIG_DIR>/.claude.json` atomically (`0o600`), preserving all existing top-level keys, other `projects` entries, and unrelated fields inside the target project entry, setting `hasCompletedOnboarding = true` and `projects["<canonical_cwd>"].hasTrustDialogAccepted = true`. Fail closed on symlinks or corrupt JSON; idempotent no-op if already satisfied.
    - `codex_cli`: update `<CODEX_HOME>/config.toml` atomically (`0o600`), preserving all existing keys, comments, and unrelated tables byte-for-byte, ensuring `[projects."<canonical_cwd>"]` carries `trust_level = "trusted"` (updating an existing non-`trusted` value in-place, inserting into an existing table lacking `trust_level`, or appending the table when absent). Fail closed on symlinks, malformed TOML, duplicate `[projects."<cwd>"]`/`trust_level`, `[[projects...]]`, or inline/dotted-sealed `projects`; idempotent no-op if already `trust_level = "trusted"`.
    - `antigravity` / `kimi_code`: enforce the identical fail-closed canonicalization gate; no harness trust file mutation required.
  - Haligward MUST NEVER grant wildcard or disk-wide trust, MUST NEVER pre-trust unapproved sibling/parent/child directories, and MUST NOT mutate disk under `--dry-run` (while still running the full fail-closed path validation under `--dry-run`).

## 3. State Machine, Verdict Semantics & Data Model
- **Environment Lifecycle:** `Uninitialized -> Seeded -> Synced (marker v3|v7) -> [WorkspacePreTrusted(canonical_cwd)] -> Launched | Drifted -> ReSynced | Removed`.
- **Verdicts:** `Admit` (valid marker schema, clean preflight, canonical workspace approved); `Refuse` (`unsupported_env_marker`, `path_escape_refused`, `preflight_failed`, `credential_authority_unsupported`, `invalid_knob_value`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surfaces:** `haligward profile install|sync|status|list|remove|mcp`, `haligward env resolve [--profile NAME] [--harness ID] [--workspace DIR] [--format compact|json|shell|env]`, `haligward env status [--profile NAME] [--check]`, `haligward run <HARNESS> [--workspace DIR] ...`, `haligward up [SEAT|--all]`.
- **Refusal Codes:** `unsupported_marker_schema`, `path_escape_refused`, `evidence_unavailable`, `credential_authority_unsupported`, `invalid_knob_value`.

## 5. Honest Threat Model & Security Invariants
- **Cross-Environment Lock & Token Leakage:** Isolating each environment's app-data/config directories prevents concurrent leads/workers from corrupting shared caches or exposing one environment's tokens to another.
- **Symlink Traversal & Pre-Prompt Trust Spoofing (`HW-ENV-010`):** Eliminating raw PTY regex auto-`y\n` trust prompts requires explicit path-scoped pre-trust at launch/resolve time. Walking every component via `symlink_metadata`, refusing broad roots (`/`, `$HOME`, `/tmp`, `/Users`, managed homes), rejecting symlinks on both workspace and harness config files, and scoping writes strictly to one canonical `cwd` prevents pre-prompt RCE, disk-wide trust escalation, and symlink write redirection.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-ENV-001..005, 008..009` | `crates/haligward-shell/src/homes.rs`, `tests/homes_mcp_seeds.rs`, `tests/profile_homes.rs` | `CONF-001`, `CONF-015` |
| `HW-ENV-010` | `homes::canonicalize_trusted_workspace`, `homes::pre_trust_workspace`, `mcp_native::upsert_codex_project_trust`, `tests/homes_mcp_seeds.rs`, `tests/e2e_cli.rs`, `conformance/vectors/dir053-parity.json` (`workspace_pre_trust`) | `CONF-015` |
- Gate: `rust-test --remote work-mac --ssh-forward-agent lint|test|security|proof` (all 4 lanes EXIT 0, Lean 4 `0 sorry`).

---

### SPEC-007: Config-Driven Provider Registry (providers.*) & Closed Subprocess Boundaries (HW-PROV-001..009)

- **Key:** `SPEC-007` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r4` (`rev_5lzd65rafo4cbjds5sjtivagiq`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `CONF-009`, `CONF-014`, `REG-001`, `SPEC-010`, `SPEC-011`, `SPEC-012`, `SPEC-015`, `SPEC-016`, `SPEC-017`, `SPEC-018`, `SPEC-019`, `SPEC-020`, `SPEC-023`, `SPEC-025`

# SPEC-007: Config-Driven Provider Registry (providers.*) & Closed Subprocess Boundaries (HW-PROV-001..009)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's declarative, config-driven **Provider Registry** (`providers.*`) in machine configuration (`config.json`), `haligward-configurator`, and `internal/providers`. It decouples Haligward from compile-time Go module dependencies and hardcoded binary names across all 5 pluggable subsystem roles:
1. `providers.runtime_provider` (default executable: `haligward-pantheon`)
2. `providers.session_host` (default executable: `haligward-sanctuary`)
3. `providers.seat_provider` (default executable: `haligward-seat`)
4. `providers.capability_proxy` (default executable: `haligward-proxy`)
5. `providers.egress_firewall` (default executable: `haligward-firewall`)

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** The internal implementations of `runtime_provider` (e.g., `haligward-pantheon` or a third-party/mock provider such as `figantheon`) and `session_host` (e.g., `haligward-sanctuary` or `figantuary`) are strictly **out of scope**. Even when `haligward-seat`, `haligward-proxy`, and `haligward-firewall` are compiled from this repository, Haligward MUST invoke them exclusively through the registered `providers.*` boundary so any compliant drop-in replacement (`figaseat`, `figaproxy`, etc.) works without modifying Haligward code.

## 2. Terminology & Numbered Rule Inventory
- `HW-PROV-001` (`decided`): **Zero Compile-Time Runtime Coupling:** `haligward/go.mod` MUST NOT import any external runtime-adapter module (specifically ZERO `github.com/relux-works/haligward-pantheon` dependency) and MUST NOT import any external session-host Go module.
- `HW-PROV-002` (`decided`): **Closed 5-Role Provider Map:** Machine configuration (`config.json` `providers` object) MUST admit strictly the 5 closed provider roles: `runtime_provider`, `session_host`, `seat_provider`, `capability_proxy`, and `egress_firewall`. Unknown provider role keys MUST fail closed with `unknown_provider_role`.
- `HW-PROV-003` (`decided`): **Provider Entry Schema:** Each role entry MUST specify `executable` (string, non-empty command name or absolute path), optional `args` (`[]string` prepended before role subcommand), optional `timeout_seconds` (`1..300`, default `30`), optional `env` (`map[string]string` static non-secret overrides), and `enabled` (`bool`, default `true`). Unknown fields MUST fail closed (`DisallowUnknownFields`).
- `HW-PROV-004` (`decided`): **Deterministic Resolution Precedence & Zero-Regression Defaults:** For every role `<role>`, executable resolution MUST evaluate strictly in order:
  1. Explicit CLI flag (when provided)
  2. Role environment variable (`HALIGWARD_RUNTIME_PROVIDER`, `HALIGWARD_SESSION_HOST`, `HALIGWARD_SEAT_PROVIDER`, `HALIGWARD_CAPABILITY_PROXY`, `HALIGWARD_EGRESS_FIREWALL`)
  3. Machine config `providers.<role>.executable`
  4. Default local binary name (`haligward-pantheon`, `haligward-sanctuary`, `haligward-seat`, `haligward-proxy`, `haligward-firewall`) resolved via `PATH` or `~/.local/bin/<default>`.
  Zero-config operators experience zero UX regression.
- `HW-PROV-005` (`decided`): **Closed Subprocess Execution & No Shell Interpolation:** Every provider invocation MUST execute via `exec.CommandContext(ctx, resolvedExe, argv...)` with explicit argv slice and bounded deadline — NEVER via `sh -c` or string interpolation.
- `HW-PROV-006` (`decided`): **`runtime_provider` Closed CLI Wire Contract (`runtime-provider/v1`):** Haligward MUST invoke `providers.runtime_provider` using strictly: `capabilities [--harness <id>]`, `drift [--harness <id>] [--strict]`, `home-plan` (JSON stdin), and `launch-compile` (JSON stdin), validating envelope `protocol == "runtime-provider/v1"`.
- `HW-PROV-007` (`decided`): **`session_host`, `seat_provider`, `capability_proxy` & `egress_firewall` CLI Contracts:** Haligward (`up`, `doctor`, `seat`, `seatprobe`, `syncbins`) MUST invoke `providers.session_host` (`up`, `status`, `doctor`, `list`, `start`, `stop`), `providers.seat_provider` (`init`, `status`, `exec`, `check`, `verify`), `providers.capability_proxy` (`serve`, `health`, `status`), and `providers.egress_firewall` (`plan`, `render`, `check`) via the resolved provider executable rather than hardcoded binary literals.
- `HW-PROV-008` (`decided`): **Configurator Exposure (`haligward-configurator`):** `haligward-configurator` MUST expose read op `providers` and mutate ops `set_provider` / `unset_provider` (both CLI and `agentquery` `q`/`m`), validating executable safety and rejecting disabled/unknown roles.
- `HW-PROV-009` (`decided`): **Fail-Closed & Drop-In Mock Replaceability:** If a configured provider is `enabled: false`, missing, exits non-zero, times out, or emits invalid JSON, Haligward MUST fail closed (`provider_disabled`, `provider_not_found`, `provider_exec_failed`, `provider_invalid_response`) with zero silent fallback to a different binary. Exception (`SPEC-028 HW-PRESET-006`): for `session_host up` single-seat invocations, exit code `1` carrying a valid CCJ-1 JSON object with a single matching failed seat row (`ok: false`, `status: "error"`, or `action: "error"`) is admitted strictly as a domain seat failure (propagating `ok: false`, exit `1`) rather than discarded as transport `provider_exec_failed`. Replacing any provider with a mock implementation (`figantheon`, `figantuary`, `figaseat`, `figaproxy`) MUST succeed end-to-end with zero Haligward code changes.

## 3. State Machine, Verdict Semantics & Data Model
- **Provider Resolution Pipeline:** `LoadConfig -> ApplyEnvOverride -> CheckEnabled -> ResolvePath -> ExecWithTimeout(argv, stdin) -> DecodeJSON -> Return | FailClosed`.
- **Verdicts:** `Admit` (enabled, resolved, exit 0, valid protocol envelope); `Refuse` (`unknown_provider_role`, `provider_disabled`, `provider_not_found`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_response`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Config Snippet (`config.json`):**
  ```json
  "providers": {
    "runtime_provider": { "executable": "haligward-pantheon", "enabled": true },
    "session_host":     { "executable": "haligward-sanctuary", "enabled": true },
    "seat_provider":    { "executable": "haligward-seat", "enabled": true },
    "capability_proxy": { "executable": "haligward-proxy", "enabled": true },
    "egress_firewall":  { "executable": "haligward-firewall", "enabled": true }
  }
  ```
- **Refusal Codes:** `unknown_provider_role`, `invalid_provider_executable`, `provider_disabled`, `provider_not_found`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_response`.

## 5. Honest Threat Model & Security Invariants
- **Binary Hijack Prevention:** Relative paths containing `..` or shell metacharacters MUST be rejected (`invalid_provider_executable`). Operators in hardened environments SHOULD pin absolute paths (`/Users/<op>/.local/bin/...` or `/opt/haligward/bin/...`) in `config.json`.
- **No Secret Leakage Across Provider Env:** Haligward MUST NOT forward raw API keys or Keychain secrets into `runtime_provider` subprocess environments during `capabilities`, `drift`, `home-plan`, or `launch-compile`.
- **Bounded Stdout/Stderr:** Provider response buffers MUST be bounded (`<= 1 MiB`) so a misbehaving third-party provider cannot exhaust host memory.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-PROV-001..005, 008` | `internal/providers/*_test.go`, `internal/config/*_test.go`, `internal/harnessboundary/check_test.go` | `CONF-009` |
| `HW-PROV-006..007, 009` | `internal/providers/replaceability_test.go` (`figantheon`, `figantuary`, `figaseat`, `figaproxy` drop-in mocks) | `CONF-009` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/providers/... ./internal/harnessboundary/...` AND zero `haligward-pantheon` entry in `go.mod`.

---

### SPEC-009: Configurable Per-Harness Credential Store Policy (Keychain vs File vs Native) (HW-CRED-001..010)

- **Key:** `SPEC-009` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_da6n53rilaqc7xsenq44ach5lu`)
- **Grounded On:** `AXIOM-261126-39atr4`, `SPEC-006`
- **Supports:** `CONF-002`

# SPEC-009: Configurable Per-Harness Credential Store Policy (Keychain vs File vs Native) (HW-CRED-001..010)
## 1. Abstract, Scope & Non-Goals
This specification defines configurable per-harness credential storage policy (`native`, `keychain`, `file`) in Haligward machine configuration and managed-home resolution across all supported harnesses (`antigravity`, `claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`, and `muse`). It eliminates forced file-token injection on macOS Antigravity managed homes while preserving explicit file-backed workflows for headless Linux or explicit file-token operators.

Non-Goals: Reading, copying, migrating, or emitting secret token bytes; bypassing system isolation locks; altering Muse's mandatory file-backend contract (`TBH_CREDENTIAL_BACKEND=file`).

## 2. Terminology & Numbered Rule Inventory
- **HW-CRED-001** (decided): Machine configuration `environments.credential_store` MUST support a wildcard machine-default slot `"*"` alongside per-profile identifiers (`identifiers.Valid(profile)`), mapping canonical environment IDs to the closed vocabulary `{"native", "file", "keychain"}`.
- **HW-CRED-002** (decided): Effective selector precedence MUST be: (1) explicit per-profile entry `credential_store[profile][env]`, (2) machine-level default `credential_store["*"][env]`, (3) implicit `"native"`. An explicit per-profile `"native"` MUST override a non-native machine default.
- **HW-CRED-003** (decided): CLI `env config set|show|unset` MUST accept both explicit wildcard syntax (`credential_store.*.<env>`) and two-segment harness shorthand (`credential_store.<env>` when `<env>` is a registered environment ID or alias and the value is not a profile map), canonicalizing aliases (`agy`->`antigravity`, `claude`->`claude_code`, `codex`->`codex_cli`, `kimi`->`kimi_code`) before persistence without breaking existing profile-named entries.
- **HW-CRED-004** (decided): `environments.credential_store` MUST remain user-owned, non-lockable, rejected in system config, and atomically fail-closed on malformed values, unknown environment IDs, or invalid profile identifiers without modifying the config file.
- **HW-CRED-005** (decided): For flag-home adapters supporting keychain + file storage (`antigravity`), effective store resolution MUST map: (a) `keychain` -> `keychain` on all platforms; (b) `file` -> `file` on all platforms; (c) `native` -> `keychain` on `darwin` and `file` on non-`darwin`.
- **HW-CRED-006** (decided): When `antigravity` resolves to effective `keychain`, Haligward MUST NOT inject `AGY_CLI_FORCE_FILE_TOKEN_STORAGE`, MUST NOT create or require a file-link passthrough to `~/.gemini/antigravity-cli/antigravity-oauth-token`, MUST emit `launch-env-fragment-v7` with `env: {}` and `credential_store: {"selection": "keychain"}`, and MUST cleanly render `config/AGENTS.md` and `config/skills/`.
- **HW-CRED-007** (decided): When `antigravity` resolves to effective `file`, Haligward MUST preserve the file-backed contract: inject `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, emit `launch-env-fragment-v7` with `credential_store: {"selection": "file"}`, require and symlink the native token in `shared` isolation, and omit the link in `isolated` mode.
- **HW-CRED-008** (decided): Non-Muse adapters (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`) MUST admit `native`, `keychain`, and `file` without artificial refusal. Under effective `keychain`, Haligward MUST NOT create file-link passthroughs or fail on absent credential files and MUST record linkless ambient/keychain passthrough metadata (when `VerifiedRelease` is non-empty). `muse` MUST continue refusing `keychain` with `environment_credential_store_unsupported`. Malformed/unreadable native Codex `config.toml` MUST continue failing closed (`environment_seed_unreadable` / `environment_credential_unsupported`).
- **HW-CRED-009** (decided): When `--repair` transitions an existing managed home from a recorded `file-link` passthrough to effective `keychain`, Haligward MUST refuse with `environment_credential_conflict` if the path holds a regular file, directory, foreign symlink, or symlink to a live existing target (pointing at explicit `env migrate`). Only when the path is a recorded manager symlink to the declared native target AND that native target is absent (dead dangling symlink holding zero bytes) MAY `--repair` unlink the dead symlink during finalization.
- **HW-CRED-010** (decided): `envfragment.CheckBoundary` MUST enforce strict flag-home fragment invariants: `credential_store.selection == "file"` MUST carry `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` and no other env var; `credential_store.selection == "keychain"` MUST carry empty `env: {}`; any mismatch MUST refuse with `environment_credential_store_unsupported`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid selector (`native|keychain|file`) + supported adapter trait + valid isolation + clean passthrough state -> renders managed home and launch fragment.
- **Refuse**: Malformed config/CLI selector, Muse `keychain`, unreadable/malformed native Codex config, Codex `isolated` under keyring/keychain, live/forked/foreign stale credential link on transition, or mismatched flag-home fragment env -> fail closed before writes with deterministic diagnostic code.
- **Close**: Stale home (marker passthrough differs from effective store) refuses bare `resolve` with `environment_home_stale` until `--repair` or explicit `env migrate` reconciles the marker.

## 4. Wire / CLI / Config / Registry Contract
- Config file: `manager-config` schema 5/7 `environments.credential_store["*"][canonical_env]` and `environments.credential_store[profile][canonical_env]`.
- Registry traits on `envregistry.Adapter` (zero new harness-ID branches outside exempt adapter/registry packages): `SupportsKeychainStore`, `SupportsFileStore`, `NativeDefaultStoreDarwin`.
- Fragment: `launch-env-fragment-v7` for flag-home (`credential_store.selection` in `{"keychain","file"}`, `env` strictly bound to effective store); `launch-env-fragment-v2` for env-home adapters (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`); `launch-env-fragment-v4` for `muse`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never read, print, or migrate credential file bytes; never auto-unlink live native file links, regular files, directories, or foreign symlinks.
- Never allow packages, overlays, repositories, or system configs to set `credential_store`.
- Prevent ambient `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` leakage into MCP `env_names` or keychain-mode launch fragments.
- Preserve `harnessboundary` zero-growth invariant (trait-driven policy on `Adapter`, no new harness-ID branches outside owner packages).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Governed by executable conformance suite `CONF-002` covering: config grammar & precedence (`*` vs profile vs implicit native), CLI 2-segment/3-segment/alias round-trip & atomic refusals, Antigravity `darwin`/`linux` x `native`/`keychain`/`file` x `shared`/`isolated` matrix, dangling-vs-live stale link transition safety, cross-harness (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`, `muse`) admission matrix, flag-home fragment boundary negatives, and Muse narrowing mutation suite under `go test -race -count=1 ./...`.
- Maturity: `prose` -> `vectors` -> `live-verified`.

---

### SPEC-010: Dynamic Global Host Harness & Model Availability Registry (haligward runtime guide) (HW-RUN-001..009)

- **Key:** `SPEC-010` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r6` (`rev_nc3y2evua7dcm4lzwbzrlpcyri`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-004`

# SPEC-010: Dynamic Global Host Harness & Model Availability Registry (haligward runtime guide) (HW-RUN-001..009)
## 1. Abstract, Scope & Non-Goals
This specification defines a machine-local Global Host Harness & Model Availability Registry (`runtimes`) in `~/.haligward/config.json` and the `haligward runtime <guide|list|set|enable|disable|unset>` CLI surface (mirrored in `haligward`). It allows portable agent profiles (such as `ap-layer-fleet-delegation`) to remain 100% host-agnostic while dynamically discovering which harnesses, binaries, credential stores, models, tiers, and reasoning levels are enabled on the current workstation via `haligward runtime guide`.

Non-Goals: Storing API keys, OAuth tokens, or network credentials in `runtimes`; hardcoding machine-specific hostnames, usernames, or model lineups in repository code or profiles; executing remote network probes during `haligward runtime guide`.

## 2. Terminology & Numbered Rule Inventory
- **HW-RUN-001** (decided): Machine configuration MUST admit an optional top-level `runtimes` object in `manager-config` schema versions `5`, `7`, and `11` (refused in frozen schemas `1`–`3` and rejected in system config; user-owned and non-lockable).
- **HW-RUN-002** (decided): Keys of `runtimes` MUST be canonical registered environment/harness IDs (`envregistry.ByID`); raw CLI aliases MUST be normalized at the CLI boundary before persistence and rejected in raw config files.
- **HW-RUN-003** (decided): Each `runtimes.<harness>` entry MUST enforce a closed schema: `enabled` (bool, default false), optional `binary` (string <= 256 chars, no control chars), optional `adapter` (string <= 128 chars, no control chars), optional `credential_store` (`native` | `file` | `keychain`), optional `allowed_models` (array of closed `{id, tiers?, reasoning?, notes?}` objects with unique model IDs), and optional `notes` (string <= 1024 chars, no NUL/control chars).
- **HW-RUN-004** (decided): `allowed_models[].tiers` MUST use the closed vocabulary `{"lead", "flagship", "heavy", "mid", "fast"}` (no duplicates), and `allowed_models[].reasoning` MUST use the closed vocabulary `{"none", "minimal", "low", "medium", "high", "xhigh", "max"}` (no duplicates). Unknown fields, null maps, duplicate model IDs, or unknown vocabulary items MUST refuse atomically without modifying `config.json`.
- **HW-RUN-005** (decided): `credential_store` in `runtimes.<harness>` MUST stay synchronized with machine-level `environments.credential_store["*"][<harness>]`: `haligward runtime set <harness> --credential-store <val>` MUST persist both `runtimes.<harness>.credential_store` and `environments.credential_store["*"][<harness>]`, and environment resolution (`machineFromConfig`) MUST fall back to `runtimes.<harness>.credential_store` if `environments.credential_store["*"][<harness>]` is absent.
- **HW-RUN-006** (decided): `haligward runtime guide [--json] [--all]` MUST be read-only (zero disk writes, zero secret reads, zero network calls), MUST resolve effective `credential_store` and OS-effective backend (`Adapter.EffectiveCredentialStore`), MUST probe binary presence on `PATH` (respecting hermetic test overrides), and MUST render either compact agent-ready Markdown (default) or closed `haligward-runtime-guide/v1` JSON (`--json`) including a tier-to-harness/model routing index across enabled harnesses.
- **HW-RUN-007** (decided): `haligward runtime list [--json] [--enabled]`, `set <harness> [flags]`, `enable <harness>`, `disable <harness>`, and `unset <harness>` MUST accept CLI environment aliases, promote schema `1`–`3` files to schema `5` (preserving schema `7`/`11` and existing `security_posture`), write atomically via `config.WriteRaw`, and print canonical JSON.
- **HW-RUN-008** (decided): `runtime` and all child subcommands (`guide`, `list`, `set`, `enable`, `disable`, `unset`) MUST be registered in `commandRegistry` with zero-write `--help` / `help runtime ...` support and byte-identical parity between `cmd/haligward`.
- **HW-RUN-009** (decided): Production code in `internal/config/` and `cmd/` MUST remain trait- and registry-driven with zero new harness-ID branches or hardcoded host/model tables (`harnessboundary` compliant).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid schema 5/7/11 `runtimes` block and valid CLI flags -> atomic persist or read-only guide/list projection.
- **Refuse**: Frozen schema 1–3, system-config `runtimes`, unknown harness ID, raw alias in file, unknown field/tier/reasoning/credential_store, duplicate model ID, malformed `--model` spec -> fail closed with exit 1/2 and zero config mutation.
- **Close**: Unconfigured `runtimes` (`{}` or absent) is valid; `haligward runtime guide` returns an explicit unconfigured notice (`configured: false` in JSON) with setup commands instead of failing.

## 4. Wire / CLI / Config / Registry Contract
- Persisted key: top-level `runtimes` map in `~/.haligward/config.json`.
- Guide JSON schema: `haligward-runtime-guide/v1` (`schema`, `host.{os,arch}`, `configured`, `harnesses[]`, `tiers{lead,flagship,heavy,mid,fast}`).
- List JSON schema: `haligward-runtime-list/v1`.
- CLI `--model` shorthand grammar: `<id>[:<tier1,tier2>[:<reasoning1,reasoning2>]]` (repeatable) plus `--models-json '<json-array>'` and `--json '<harness-obj>'`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never read credential stores, environment tokens, or private files during `runtime guide` / `runtime list`.
- Never execute probed binaries during `runtime guide` (only `LookPath` metadata check).
- Never accept `runtimes` from untrusted project manifests, context packages, overlays, or system configs.
- Zero personal paths, usernames, hostnames, or private product names in repository code, specs, or tests.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Governed by executable conformance suite `CONF-004` (`internal/config/runtimes_test.go`, `cmd/haligward/runtime_test.go`, mirrored in `cmd/curator/runtime_test.go`) executed by `TOOL-001` (`go test -race -count=1`).
- Maturity: `prose` -> `vectors` -> `live-verified`.

> **Out-of-Scope Provider Boundary (`SPEC-007`):** Runtime harness metadata and capability probing are retrieved via the configured `providers.runtime_provider` CLI (`runtime-provider/v1`); concrete provider implementations (e.g., `haligward-pantheon`) are out of scope.

---

### SPEC-011: Separate Self-Describing haligward-configurator CLI, Shared Machine Config Engine & Provider Registry Admin (HW-CFG-001..009)

- **Key:** `SPEC-011` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_qijim5upamrrilcasjg2wvf47y`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-005`, `SPEC-022`

# SPEC-011: Separate Self-Describing haligward-configurator CLI, Shared Machine Config Engine & Provider Registry Admin (HW-CFG-001..009)
## 1. Abstract, Scope & Non-Goals
This specification defines the client/configurator separation for Haligward: keeping the everyday `haligward` CLI focused on profile install/sync/run/env-resolve and lightweight read-only runtime discovery (`haligward runtime guide`), while extracting and exposing all machine configuration inspection, validation, and mutation behind a dedicated, self-describing `haligward-configurator` binary (`cmd/haligward-configurator/`) backed by a shared internal configuration engine (`internal/machineconfig/`).

Scope:
- Shared internal engine (`internal/machineconfig/`) owning machine-config reads, writes, schema promotion, system-lock enforcement, bidirectional `credential_store`/`runtimes` sync, runtime guide generation, and configurator guide generation with ZERO duplicated logic between `cmd/haligward`, and `cmd/haligward-configurator`.
- Standalone `haligward-configurator` CLI (`guide`, `show`, `validate`, `get`, `set`, `unset`, `env`, `runtime`, `startup-verification`, `version`, `help`).
- Thin agent skill (`skills/haligward-configurator/SKILL.md`, 20-45 lines) pointing admin roles exclusively to `haligward-configurator guide`.
- 100% backwards compatibility for `haligward env config ...` and `haligward runtime ...`.

Non-Goals:
- Replacing everyday profile/env materialization in `haligward`.
- Storing, printing, or echoing secret credential material, OAuth tokens, SSH private keys, or HTTPS tokens in `guide` or `show`.
- Hardcoding host-specific harness availability or private environment paths in public repository code or skills.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY are interpreted per RFC 2119 and RFC 8174.
- `HW-CFG-001` (decided): Single Shared Engine — `cmd/haligward`, and `cmd/haligward-configurator` MUST delegate environment knob operations, runtime registry operations, and runtime guide generation to `internal/machineconfig/` with zero duplicated mutation logic.
- `HW-CFG-002` (decided): Self-Describing Configurator Guide — `haligward-configurator guide` MUST render live machine config metadata (path, existence, schema version, security posture, system config locks), non-secret config summary, dynamically derived closed vocabularies from `internal/config` and `internal/envregistry`, knob catalog, and exact mutation examples in both compact Markdown and `--json` (`schema: "haligward-configurator-guide/v1"`).
- `HW-CFG-003` (decided): Read-Only & Secret-Free Discovery — `haligward-configurator guide`, `show`, `validate`, `get`, `env show`, `runtime guide`, and `runtime list` MUST perform zero disk writes, MUST NOT execute probed binaries, and MUST NOT emit secrets, credentials, or raw `build_ssh`/`build_https` token material.
- `HW-CFG-004` (decided): Zero-Config Resilience — `haligward-configurator guide [--json]` MUST succeed with exit code 0 even when `~/.haligward/config.json` does not exist (`config.exists: false`), emitting setup guidance and the complete schema catalog.
- `HW-CFG-005` (decided): Closed Top-Level & Environment Mutations — `haligward-configurator set|unset` MUST accept only explicitly admitted non-secret top-level keys (`security_posture`, `adapter_mode`, `default_agents`, `preferred_locale`, `skills_root`, `worktree_alias_pattern`, `allowed_sources`, `disable_builtin_registries`, `audit`, `audit_registries`, `execution`, `script_interpreters`, `script_diagnostics_dir`) or `environments.<knob>` (routed to `env set|unset`), MUST enforce system locks (`cfg.LockedBySystem`), MUST promote schemas safely (`1 -> 2` for `security_posture`; `1/2/3 -> 5` for `credential_store`/`runtimes`, preserving `5/7/11` and posture), and MUST validate atomically via `config.WriteRaw` before writing.
- `HW-CFG-006` (decided): Zero Harness-Boundary Drift — Production files under `internal/machineconfig/` and `cmd/haligward-configurator/` MUST NOT contain hardcoded harness ID literals or per-harness branches; harness metadata and aliases MUST be sourced dynamically from `envregistry`.
- `HW-CFG-007` (decided): Full Backwards Compatibility — All existing `haligward env config ...` and `haligward runtime ...` invocations and `cmd/haligward` == `cmd/curator` byte-identity MUST be preserved.
- `HW-CFG-008` (decided): Thin Admin Skill — `skills/haligward-configurator/SKILL.md` MUST stay compact (<= 45 lines), remain 100% host-portable (zero personal paths, usernames, hostnames, or duplicated static schema tables), and direct admin agents to `haligward-configurator guide`.
- `HW-CFG-009` (decided): Atomic Refusal Semantics — Invalid keys, locked keys, malformed JSON/values, unknown flags, or schema violations MUST return non-zero exit codes with explicit diagnostics on `stderr` and leave the config file byte-identical on disk.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
Every configurator operation evaluates to one of:
- **Admit** (exit `0`): read-only projection emitted to `stdout`, or candidate config validated via `config.Parse` and atomically written via `config.WriteRaw`.
- **Refuse** (exit `1` or `2`): unknown command/flag/key, invalid value, locked key, or parse failure — zero bytes modified on disk, diagnostic written to `stderr`.
- **Close** (exit `0`): zero-config `guide` reports `config.exists=false` without creating files.

Data model `haligward-configurator-guide/v1`:
- `schema`: `"haligward-configurator-guide/v1"`
- `host`: `{"os", "arch"}`
- `config`: `{"path", "exists", "schema_version", "security_posture", "system_config_path", "locked_keys"}`
- `summary`: non-secret runtime, credential store, environment, and startup verification summary
- `vocabularies`: dynamically derived harnesses, credential stores, tiers, reasoning levels, postures, isolation modes, forms, transitive system module policies, startup verification levels, schema versions
- `knobs`: structured catalogs for `top_level`, `environments`, and `runtimes`
- `examples`: exact CLI mutation commands

## 4. Wire / CLI / Config / Registry Contract
Binary: `cmd/haligward-configurator` (installed as `haligward-configurator`).
Global flags: `--config <path>` (overrides `HALIGWARD_CONFIG` / `HALIGWARD_CONFIG` / default `~/.haligward/config.json`).
Subcommands:
- `guide [--json]`
- `show [--json]`
- `validate [--json]`
- `get <key>` | `set <key> <value>` | `unset <key>`
- `env <show|set|unset> [<knob> [<value>]]`
- `runtime <guide|list|set|enable|disable|unset> [flags]`
- `startup-verification [--json | --level 1..4]`
- `version` | `help [topic]` | `-h` | `--help`

## 5. Honest Threat Model, Security & Access Control Invariants
- System locks (`LockableKeys` in system config) remain authoritative; `haligward-configurator` refuses mutations to any locked top-level or `environments.*` knob.
- Non-secret guarantee: `guide`, `show`, and `get` MUST NOT expose `build_ssh` identities, `build_https` credentials, Keychain items, or OAuth token files; `get build_ssh` / `get build_https` are refused on the generic top-level `get/set/unset` surface.
- Binary probing in `guide` and `runtime guide` uses `os.Stat` / `exec.LookPath` metadata only and never spawns external processes.
- Public repository hygiene: zero personal names, home paths, hostnames, or private product references in code, tests, docs, or skills.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-005` executed via `TOOL-001` (`go test -race -count=1`) across `internal/machineconfig`, `cmd/haligward-configurator`, `cmd/haligward`, and `internal/config`, covering positive/negative vectors for `HW-CFG-001..009`, zero-config `guide`, locked-key refusal, schema promotion/preservation (`1/2/3/5/7/11`), atomic failure integrity, bidirectional `credential_store`/`runtimes` sync, zero-write help, and live verification on target host.

> **Provider Registry Admin (`SPEC-007`):** `haligward-configurator` additionally exposes `providers` (read) and `set_provider`/`unset_provider` (mutate) for the closed 5-role `providers.*` machine configuration section.

---

### SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) & Ordered Model Onboarding (HW-API-001..009)

- **Key:** `SPEC-012` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r6` (`rev_2hl53akur7uqbnr4lwjzyzutni`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-006`

# SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) for haligward & haligward-configurator (HW-API-001..009)
## 1. Abstract, Scope & Non-Goals
This specification standardizes the Agent-Facing API (`guide`, `schema()`, `q <dsl>`, `m <dsl>`) across BOTH the everyday `haligward` CLI (`haligward`) and the dedicated machine-administration `haligward-configurator` CLI (`haligward-configurator`), using the canonical `agentquery` engine and shared schemas (`haligward-wire`/`haligward-shell`).

Scope:
- Zero-dependency standard `agentquery` engine (parsing, AST execution, field projection, presets, semicolon batching, `--format compact|json`, `schema()` introspection, progressive `guide(topic=...)`, `--dry-run`, `--confirm`, structured refusal errors).
- Everyday `haligward` Agent-Facing API (`haligward guide`, `haligward schema`, `haligward q <dsl>`, `haligward m <dsl>`) exposing read-only operational entities (`runtimes()`, `tiers()`, `profiles()`, `environments()`, `sessions()`, `summary()`, `schema()`, `guide()`) and safe everyday profile mutations (`use_profile()`).
- Dedicated `haligward-configurator` Agent-Facing API (`haligward-configurator guide`, `haligward-configurator schema`, `haligward-configurator q <dsl>`, `haligward-configurator m <dsl>`) exposing machine config introspection (`status()`, `vocabularies()`, `knobs()`, `runtimes()`, `presets()`, `get_preset(name)`, `credential_stores()`, `env()`, `top()`, `validate()`, `schema()`, `guide()`) and validated mutations (`set_credential_store`, `unset_credential_store`, `set_runtime`, `enable_runtime`, `disable_runtime`, `unset_runtime`, `add_runtime_model`, `remove_runtime_model`, `set_preset`, `unset_preset`, `set_env`, `unset_env`, `set_top`, `unset_top`, `set_startup_verification`) backed by `config_store`.
- Full backwards compatibility for `haligward env config ...`, `haligward runtime ...`, and `haligward-configurator env|runtime|get|set|unset|show|validate`.
- Updated thin `skills/haligward-configurator/SKILL.md` (<= 45 lines) targeting `haligward-configurator guide`, `q 'schema()'`, `q`, and `m`.

Non-Goals:
- Adding MCP servers or external network dependencies.
- Removing existing backwards-compatible CLI commands (`env config`, `runtime`).
- Exposing credential/secret material (`build_ssh`, `build_https`, OAuth tokens, Keychain secrets).
- Coupling `haligward` to concrete external runtime-provider internals or adding a background WAL/journal daemon for two-file catalog updates.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY follow RFC 2119 and RFC 8174.
- `HW-API-001` (decided): Canonical `agentquery` Engine — Both `haligward` and `haligward-configurator` MUST parse, project, batch, introspect, and execute `q` and `m` queries through the canonical `agentquery` engine rather than ad-hoc string splitters or ad-hoc `--json` formats.
- `HW-API-002` (decided): Uniform CLI Surface — Both `haligward` and `haligward-configurator` MUST expose `guide [--topic <name>] [--format compact|json]`, `schema [--format compact|json]`, `q <dsl> [--format compact|json]`, and `m <dsl> [--format compact|json] [--dry-run] [--confirm]`. Default `--format` MUST be `compact`, while `--format json` MUST emit canonical JSON.
- `HW-API-003` (decided): Everyday `haligward q` Discovery — `haligward q 'runtimes()'` MUST return locally enabled harnesses, binaries, availability, effective credential store, models, tiers, and notes with field projection and presets. Semicolon batching MUST work in a single call.
- `HW-API-004` (decided): Dedicated `haligward-configurator` DSL — `haligward-configurator q` MUST expose `schema()`, `guide()`, `status()`, `vocabularies()`, `knobs()`, `runtimes()`, `credential_stores()`, `env()`, `top()`, and `validate()`. `haligward-configurator m` MUST expose validated mutations with Layer-1 `Enum`/`Required` checks, structured errors, `--dry-run` preview without mutating live config state, and `--confirm` enforcement on ALL `destructive: true` mutations (`unset_credential_store`, `unset_runtime`, `remove_runtime_model`, `unset_preset`, `unset_env`, `unset_top`).
- `HW-API-005` (decided): Zero-Config & Read-Only Safety — `guide`, `schema`, and `q` MUST perform zero disk writes, MUST NOT execute probed binaries, MUST NOT leak secrets (`build_ssh`/`build_https`), and `guide`/`schema`/`status`/`vocabularies`/`knobs` MUST succeed even when no machine config file exists yet.
- `HW-API-006` (decided): Zero Harness-Boundary Drift — Production files MUST NOT duplicate concrete external provider internals; runtime capabilities and validation cross only the replaceable `runtime-provider/v1` CLI seam.
- `HW-API-007` (decided): Backwards Compatibility — Every registered subcommand (`guide`, `schema`, `q`, `m`) MUST support zero-write help, and existing `haligward env config` and `haligward runtime` flows MUST remain intact.
- `HW-API-008` (decided): Thin Admin Skill — `skills/haligward-configurator/SKILL.md` MUST stay <= 45 lines, host-portable, and direct admin roles to `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `q`, and `m`, and everyday agents to `haligward q 'runtimes()'`.
- `HW-API-009` (decided): Ordered Two-File Model Onboarding & Standalone Decoupling (`add_runtime_model`, `remove_runtime_model`) — `haligward-configurator` MUST support idempotent 1-command model registration and removal across `<HOME>/.haligward/config.json` (`runtimes.<harness>.allowed_models[].reasoning` within `SPEC-010`'s closed vocabulary) and `<HOME>/.haligward/catalog.toml` under the shared `<HOME>/.haligward/config.json.lock` exclusive lock with ZERO WAL/journal daemon. When `providers.runtime_provider` is enabled, pre-write validation MUST execute strictly through the configured `runtime-provider/v1` subprocess seam (`capabilities` + ephemeral `0700` temp-`HOME` `launch-compile` workspace guaranteed outside all live state roots `.haligward`/`.archon`/`.curator`); when `providers.runtime_provider` is explicitly disabled (`enabled: false`), standalone validation MUST succeed without requiring an external provider binary. Every pre-write refusal MUST leave zero partial writes on live state. When BOTH files change, publication MUST execute in verified compatible intermediate order (`catalog_first` for additive updates, `config_first` for removals/narrowing); any I/O or directory-sync fault AFTER step 1 MUST fail closed with structured code `catalog_commit_incomplete` (exit `1`) and actionable idempotent re-run guidance rather than claiming success or corrupting the live intermediate state.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit / Committed** (exit `0`): valid `q`/`m`/`guide`/`schema` rendered in requested `OutputMode`, with all target writes and directory `sync_all` barriers completed.
- **Refuse (Pre-Write)** (exit `1` or `2`): parse error, unknown operation/field/argument, missing `--confirm` on destructive mutation, system-locked key, secret key refusal, legacy `~/.curator/catalog.toml` presence, `runtime-provider/v1` admission refusal, incompatible intermediate ordering, response-size cap overflow, or pre-rename I/O failure — emits structured JSON error with **zero partial writes** on live config/catalog state (any ephemeral `0700` temp-`HOME` validation workspace is strictly outside live state and cleaned up on drop).
- **Recovery-Pending (`catalog_commit_incomplete`, exit `1`)**: on two-file catalog mutations (`add_runtime_model`/`remove_runtime_model`) or post-rename directory-sync faults, if step 1 (`catalog.toml` in `catalog_first` or `config.json` in `config_first`) succeeded and step 2 or a post-rename `sync_dir` barrier failed, emits structured error `code: "catalog_commit_incomplete"` instructing the operator to re-run the same idempotent command to complete step 2 and re-establish directory durability.
- **Close** (exit `0`): `--dry-run` returns preview result without mutating live config/catalog state; zero-config `guide`/`status` reports `exists: false` without creating files.

## 4. Wire / CLI / Config / Registry Contract
- `haligward guide [--topic <name>] [--format compact|json]`
- `haligward schema [--format compact|json]`
- `haligward q '<dsl>' [--format compact|json]` (supports `;` batching & `{ fields|preset }`)
- `haligward m '<dsl>' [--format compact|json] [--dry-run] [--confirm]`
- `haligward-configurator [--config <path>] guide [--topic <name>] [--format compact|json]`
- `haligward-configurator [--config <path>] schema [--format compact|json]`
- `haligward-configurator [--config <path>] q '<dsl>' [--format compact|json]`
- `haligward-configurator [--config <path>] m '<dsl>' [--format compact|json] [--dry-run] [--confirm]`
- `haligward-configurator runtime add-model <harness> <id> [--tiers ...] [--efforts ...|--reasoning ...] [--recommended ...] [--context-window N] [--vendor V] [--notes TEXT] [--dry-run] [--json|--format compact|json]`
- `haligward-configurator preset [list|get <name>|set <name> (--seats ...|--seat ...) [--description TEXT]|unset <name> --confirm] [--dry-run] [--json|--format compact|json]` (`SPEC-028 HW-PRESET-003`)
- `haligward-configurator runtime remove-model <harness> <id> [--vendor V] [--dry-run] [--confirm] [--json|--format compact|json]`

## 5. Honest Threat Model, Security & Access Control Invariants
- DSL parsing uses the bounded recursive-descent `agentquery` parser — never shell `eval` or string splitting on raw semicolons.
- Destructive mutations enforce `--confirm` via shared `OpSpec.destructive` metadata before executing any statement in a batch.
- `--dry-run` performs zero live state mutations (never creates/chmods live lock files or config dirs; any ephemeral `0700` temp-`HOME` oracle workspace is strictly outside `.haligward`/`.archon`/`.curator`).
- System locks (`system_locks`) remain strictly enforced across every `m` mutation; `build_ssh`/`build_https` remain permanently refused on `q top()` / `m set_top()` / `m unset_top()`.
- `add_runtime_model` and `remove_runtime_model` enforce exact canonical `<ambient_HOME>/.haligward/config.json` provenance (rejecting `--config`, `*_CONFIG`/`*_HOME`, divergent `--home`, legacy `~/.archon`/`~/.curator` config, and legacy `~/.curator/catalog.toml`), reject batches that mix provider/posture mutations with model onboarding, and preserve manual effort-only rows in `catalog.toml`.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-006` and Rust verification suites executed on the bound build host (`rust-test`), covering `HW-API-001..009`, projection/presets, heterogeneous compact CSV projection, pre-commit response-size bounds, batching, `--dry-run`, `--confirm` refusal on all destructive ops including `remove_runtime_model`, ordered two-file publication (`catalog_first`/`config_first`), `catalog_commit_incomplete` durability/retry semantics, standalone `runtime_provider` disabled mode, real `runtime-provider/v1` differential fixtures, and live two-host Real-Seam verification.

---

### SPEC-013: Zero-Downtime Legacy Brand Compatibility & 3-Tier Fallback Resolution (HW-MIG-001..008)

- **Key:** `SPEC-013` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r3` (`rev_d2dj4ze25a73pajp6px576h3je`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `CONF-007`

# SPEC-013: Zero-Downtime Legacy Brand Compatibility & 3-Tier Fallback Resolution (HW-MIG-001..008)
## 1. Abstract, Scope & Non-Goals
This specification governs the zero-downtime brand migration from `Archon` to `Haligward` across `relux-works/haligward` and `relux-works/haligward-landing` (DIR-005).

Scope:
- Module & package rename in `relux-works/haligward`: `github.com/relux-works/archon` -> `github.com/relux-works/haligward`, `cmd/archon` -> `cmd/haligward` (mirrored byte-identically with `cmd/curator`), `cmd/archon-configurator` -> `cmd/haligward-configurator`, `skills/archon-configurator/SKILL.md` -> `skills/haligward-configurator/SKILL.md`.
- Three-tier zero-downtime environment & home directory fallback: `HALIGWARD_*` / `~/.haligward` primary, automatic fallback to `ARCHON_*` / `~/.archon` and `CURATOR_*` / `~/.curator` when higher-priority config is absent (`os.ErrNotExist`), across `internal/config`, `internal/globalbins`, `internal/buildrepo`, `internal/shell` (POSIX + PowerShell), and `internal/agentapi` (Sanctuary sessions discovery).
- Backwards-compatible binary installation on both primary and secondary macOS hosts with identical SHA-256 checksums (`haligward`, `haligward-configurator`, plus compat symlinks `archon -> haligward`, `curator -> haligward`, `archon-configurator -> haligward-configurator`).
- Full SEO-focused rebrand of `relux-works/haligward-landing` (`go.mod`, `docker-compose.yml`, `README.md`, `docs/`, `site/index.html`, `site/app.js`, `site/data/*`).
- Public repository metadata updates via `gh repo edit`.

Non-Goals:
- Deleting, moving, or breaking existing `~/.archon/` or `~/.curator/` live operator state.
- Breaking external `github.com/relux-works/archon-pantheon` module dependency until upstream publishes its renamed Go module.
- Introducing AI attribution trailers or private host/user strings in public repositories.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, and MAY follow RFC 2119 and RFC 8174.
- `HW-MIG-001` (decided): Module & CLI Surface — `go.mod` and all internal imports MUST use `github.com/relux-works/haligward`; primary CLI entrypoints MUST live at `cmd/haligward/` (byte-identical with `cmd/curator/`) and `cmd/haligward-configurator/`.
- `HW-MIG-002` (decided): Zero-Downtime 3-Tier Config Resolution — `config.UserPath()` and `config.UserPathSource()` MUST resolve env vars in strict precedence `HALIGWARD_CONFIG > HALIGWARD_HOME > ARCHON_CONFIG > ARCHON_HOME > CURATOR_CONFIG > CURATOR_HOME`, and default config files in strict precedence `~/.haligward/config.json > ~/.archon/config.json > ~/.curator/config.json` (falling back ONLY on `os.ErrNotExist`, never downgrading on unreadable/permission errors). System config resolution MUST follow `/etc/haligward/config.json > /etc/archon/config.json > /etc/curator/config.json` (and `%ProgramData%` equivalents on Windows) with `HALIGWARD_SYSTEM_CONFIG > ARCHON_SYSTEM_CONFIG > CURATOR_SYSTEM_CONFIG`.
- `HW-MIG-003` (decided): Shell Hook & Protected Bin Parity — `internal/shell` (POSIX & PowerShell), `internal/globalbins` (`HALIGWARD_GLOBAL_USER_BIN > ARCHON_GLOBAL_USER_BIN > CURATOR_GLOBAL_USER_BIN`, protected dirs `.haligward`, `.archon`, `.curator`), and `internal/buildrepo` MUST enforce the exact same 3-tier precedence and protection boundaries.
- `HW-MIG-004` (decided): Agent-Facing API & Skill Rebrand — `haligward` and `haligward-configurator` MUST expose `guide`, `schema`, `q`, `m` branded for Haligward (`haligward q 'runtimes()'`, `haligward-configurator guide`) while reading Sanctuary sessions from `~/.haligward/sanctuary/sessions` with fallback to `~/.archon/sanctuary/sessions`. `skills/haligward-configurator/SKILL.md` MUST stay <= 45 lines, host-portable, and note legacy `archon`/`archon-configurator` symlink compatibility.
- `HW-MIG-005` (decided): Backwards-Compatible Binary Parity — Both hosts MUST install ad-hoc codesigned `haligward` and `haligward-configurator` binaries with identical SHA-256 digests plus symlinks `archon -> haligward`, `curator -> haligward`, `archon-configurator -> haligward-configurator`.
- `HW-MIG-006` (decided): Landing Site Rebrand & SEO — `relux-works/haligward-landing` MUST rename module to `github.com/relux-works/haligward-landing`, update all visible product copy, SEO `<title>`, `<meta name="description">`, Open Graph metadata, repo URLs (`relux-works/haligward*`), terminal examples, and docs to `Haligward`, with zero stale `relux-works/archon` links or broken JS/Go builds.
- `HW-MIG-007` (decided): Zero Harness-Boundary Drift & Public Hygiene — Production code MUST NOT introduce new harness-ID literals; commits MUST be SSH-signed with zero personal paths, usernames, hostnames, secrets, or AI attribution trailers.
- `HW-MIG-008` (decided): Live Verification — Both `haligward` and `archon` symlink invocations MUST resolve existing `~/.archon/config.json` cleanly with zero downtime (`haligward q 'runtimes()'`, `haligward-configurator guide`, and `haligward env resolve antigravity --repair`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit** (exit `0`): `HALIGWARD_*` selected when set; otherwise falls back cleanly through `ARCHON_*` -> `CURATOR_*` and `~/.haligward/config.json` -> `~/.archon/config.json` -> `~/.curator/config.json`.
- **Refuse** (exit non-zero): unreadable primary config MUST NOT silently downgrade to legacy config; protected bin paths inside `.haligward`, `.archon`, or `.curator` MUST be rejected.
- **Close** (exit `0`): zero-config `guide` / `status()` reports `exists: false` pointing at primary `~/.haligward/config.json` when no config exists anywhere.

## 4. Wire / CLI / Config / Registry Contract
- Binaries: `haligward`, `haligward-configurator` (+ compat symlinks `archon`, `curator`, `archon-configurator`).
- Primary env vars: `HALIGWARD_CONFIG`, `HALIGWARD_HOME`, `HALIGWARD_SYSTEM_CONFIG`, `HALIGWARD_GLOBAL_USER_BIN`.
- Legacy compat env vars: `ARCHON_*`, `CURATOR_*`.
- Skill: `skills/haligward-configurator/SKILL.md`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never silently downgrade from an unreadable/corrupted `~/.haligward/config.json` to `~/.archon/config.json` (fail closed on non-`NotExist` stat errors).
- Protect `.haligward`, `.archon`, and `.curator` bin roots identically in `globalbins` and `buildrepo.SelectTrustedExecutable`.
- Never echo secrets or private paths; never touch or delete existing `~/.archon/` or `~/.curator/` data.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
Verified by `CONF-007` executed via `TOOL-001` (`go test -race -count=1` on `work-mac`) across `haligward` and `haligward-landing`, plus cross-host binary SHA-256 parity and live verification via both `haligward` and `archon` symlinks.

---

### SPEC-015: Harness-Neutral Interactive Launch Flags on haligward run via RuntimeProvider Contract (HW-RUN-001..007)

- **Key:** `SPEC-015` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r6` (`rev_nv6ij573gadpqf2knecpwq3z7y`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-008`

# SPEC-015: Harness-Neutral Interactive Launch Flags on haligward run via RuntimeProvider Contract (HW-RUN-001..007)
## 1. Abstract, Scope & Non-Goals
Governs harness-neutral interactive launch flags on `haligward run` backed by `haligward-pantheon/pkg/interactiverun` so operators select model, reasoning effort, permission posture, session continuation, and dry-run inspection without passing raw provider flags after `--`.

Scope:
- `haligward-pantheon/pkg/agentic`: `LaunchRequest.DefaultModel`, `LaunchRequest.InteractiveSession` (`Continue`, `ResumeID`), macOS `keychain` v7 Antigravity fragment acceptance (empty fragment `Env`), interactive session mapping across `agy`, `claude`, `codex`, `kimi`, `muse`, and fail-closed refusal on `pi` / `pi-native`.
- `haligward-pantheon/pkg/interactiverun`: single public facade resolving canonical system IDs, probing `agy` runtime and `ToolRelease` when required, enforcing locked `HaligwardPermissions`, and computing secret-safe `EnvOverlay`.
- `haligward/cmd/haligward/run_native.go` (byte-identical mirror in `cmd/curator/run_native.go`): CLI flags `--model`, `--effort` / `--reasoning`, `--permissions <native|yolo>`, `--continue` / `--resume <id>`, `--dry-run`, `--json`, preserving zero harness literals under `internal/harnessboundary`.

Non-Goals:
- Replacing `--` verbatim native passthrough arguments.
- Hardcoding provider flag spellings inside `haligward`.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY follow RFC 2119 / RFC 8174.
- `HW-RUN-001` (decided): Single-Source Flag Translation — `haligward` MUST delegate all provider flag mapping to `haligward-pantheon/pkg/interactiverun` and MUST NOT branch on harness IDs or spell provider flags (`internal/harnessboundary` enforced).
- `HW-RUN-002` (decided): Default Model & Effort Transport — Empty `--model` MUST set `DefaultModel: true` and omit harness model flags; `--reasoning` MUST alias `--effort` (conflicting unequal values MUST exit 2); harnesses declaring `EffortTransportNone` MUST refuse non-empty effort.
- `HW-RUN-003` (decided): Permission Posture & Release Probing — `--permissions` MUST admit only `native` or `yolo`; `yolo` MUST probe live `ToolRelease` when absent, MUST fail closed on locked global `native` policy (`ErrPermissionLocked`), and MUST fail closed on harnesses without a verified bypass flag.
- `HW-RUN-004` (decided): Session Continuation — `--continue` and `--resume <id>` MUST be mutually exclusive (exit 2) and MUST refuse conflicting continuation selectors in `--` native passthrough args (`*agentic.ResumeInvalidError`).
- `HW-RUN-005` (decided): Dry-Run Secret Hygiene — `--dry-run` (text and `--json`) MUST print only `EnvOverlay` (Pantheon/fragment-owned keys) and MUST NOT dump ambient parent environment variables; `--json` without `--dry-run` MUST exit 2.
- `HW-RUN-006` (decided): macOS Keychain v7 Antigravity Contract — `ValidateHaligwardContext` MUST accept v7 flag-home fragments with `credential_store.selection=keychain` iff `len(Env) == 0`, and MUST keep requiring `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` for `file`.
- `HW-RUN-007` (decided): Mirror & Refusal Inventory Integrity — `cmd/haligward/*.go` and `cmd/curator/*.go` MUST remain byte-identical; every new refusal site in `haligward-pantheon/pkg/agentic` MUST be inventoried with behavioral test coverage in `curator_refusal_guard_test.go`.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid flags, valid Haligward fragment, supported capability & verified release -> produce deterministic `interactiverun.Result` and either render dry-run report or exec child process.
- **Refuse**: CLI usage violations (exit 2), policy/capability/continuation/lock/probe failures (exit 1), unknown system combined with neutral flags (exit 1) -> fail closed with zero child spawn.
- **Close**: Unknown system with zero neutral flags falls back cleanly to fragment home/env launch (honoring `--dry-run`).

## 4. Wire / CLI / Config / Registry Contract
- CLI: `haligward run <env-id> [--profile <name>] [--repair] [--model <id>] [--effort|--reasoning <level>] [--permissions <native|yolo>] [--continue|--resume <id>] [--dry-run [--json]] [-- <passthrough arguments>]`.
- Dry-run JSON fields: `environment`, `system`, `profile`, `binary`, `argv`, `home`, `permissions`, `tool_release`, `env`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Never echo or serialize inherited parent secrets during `--dry-run`.
- Never bypass globally locked `native` permissions or unverified release gates.
- Strip forbidden ambient variables (`GEMINI_API_KEY`, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=false`) in Antigravity child environments.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Pantheon: `pkg/agentic/interactive_session_test.go`, `pkg/agentic/curator_context_v7_test.go`, `pkg/agentic/curator_refusal_guard_test.go`, `pkg/interactiverun/interactiverun_test.go` under `go test -race -count=1`.
- Haligward: `internal/harnessboundary`, `cmd/haligward/run_native_test.go`, `cmd/curator/run_native_test.go` under `go test -race -count=1`, plus live host E2E on `agy`, `claude`, `codex`.
- Maturity: `live-verified`.

> **Out-of-Scope Provider Boundary (`SPEC-007`):** Interactive flag compilation and banner synthesis are delegated to `providers.runtime_provider` (`launch-compile`); concrete runtime adapters (e.g., `haligward-pantheon`) are out of scope.

---

### SPEC-016: Declarative LaunchSpec, Fleet Up & Abstract SessionHost / RuntimeProvider Integration (HW-FLEET-001..007)

- **Key:** `SPEC-016` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_tg3eyd3wickuqubhyeexezsxm4`)
- **Grounded On:** `SPEC-007`
- **Supports:** `CONF-008`

# SPEC-016: Declarative LaunchSpec, Fleet Up & Abstract SessionHost / RuntimeProvider Integration (HW-FLEET-001..007)
## 1. Abstract, Scope & Non-Goals
Governs declarative `LaunchSpec`, per-seat state (`seats/<name>/{launch.json,runtime.json}` unified cleanly with Sanctuary session directories), `haligward up` / `haligward-sanctuary up --all`, the Pantheon sliding CLI version-support window (`[current-2..current]` minors with clean major-bump cutover), explicit capability-drift diagnostics (`doctor`), native interactive backend default, and Sanctuary reminder coalescing & crash/revive guarantees.

Scope:
- `haligward-pantheon/pkg/launchspec`: declarative `LaunchSpec` (`launch-spec/v1`) and `RuntimeSnapshot` (`seat-runtime/v1`) schemas, atomic `0600` persistence, sticky override merger, compiler to `interactiverun.Build`, and 1-line startup banner.
- `haligward-pantheon/pkg/capabilitydrift` & `docs/version-support-policy.md`: zero exact/minor upper-bound CLI pins, sliding `[current-2..current]` minor window + major cutover policy, live `--version`/`--help`/schema drift probes for `agy`, `claude`, `codex`, `kimi`.
- `haligward`: `haligward run --seat <name>` (sticky override save unless `--once`/`--no-save`), `haligward up <seat>`, and `haligward doctor` (byte-identical `cmd/haligward`, zero harness-ID literals under `internal/harnessboundary`).
- `haligward-sanctuary`: `haligward-sanctuary up <seat|--all|--tag>`, `interactive_backend: native` first-class default, capability-drift checks in `doctor`, and latest-wins reminder coalescing in both interactive (`PendingInteractive`) and headless (`state.Records`) queues with zero-loss `GoalChain`/`Reminders`/`WakeHooks` crash/revive persistence.

Non-Goals:
- Storing raw shell command strings inside `launch.json`.
- Moving or breaking existing live `~/.haligward/sanctuary/sessions/*` or `~/.curator` state during rollout.

## 2. Terminology & Numbered Rule Inventory
Keywords MUST, MUST NOT, REQUIRED, SHALL, SHOULD, MAY follow RFC 2119 / RFC 8174.
- `HW-SEAT-001` (decided): Environment vs Seat Separation — `environments/<env>/` MUST remain static (profile, skills, MCP); each launch instance MUST own its seat directory (`launch.json`, `runtime.json`, isolated harness home, Sanctuary `state.json`). Single-seat shortcut `haligward run <env>` MAY default `--seat` to `<env>` when seat mode is active.
- `HW-SEAT-002` (decided): Declarative LaunchSpec Only — `launch.json` (`version: "launch-spec/v1"`) MUST contain only typed declarative fields (`seat`, `environment`, `harness`, `model`, `effort`, `permissions`, `cwd`, `workspaces`, `resume`, `supervisor`, `backend`, `tags`), MUST reject unknown fields, and MUST NOT store raw shell command strings.
- `HW-SEAT-003` (decided): Sticky Overrides & Startup Banner — `haligward run --seat <name>` and `haligward up <seat>` with override flags MUST atomically persist updated `launch.json` (`0600`) unless `--once` or `--no-save` (or `--dry-run`) is set, and MUST emit a single-line startup banner (`seat=... harness=... model=... effort=... perms=... backend=... cwd=... resume=... [saved|once|up|dry-run]`).
- `HW-SEAT-004` (decided): Fleet Boot (`up`) & Native Default — `haligward up <seat>` and `haligward-sanctuary up <seat|--all|--tag>` MUST compile declarative `launch.json` via Pantheon at launch time and default interactive seats to `interactive_backend: native` (reserving `tmux` for headless/background or explicit `--backend tmux`).
- `HW-VER-001` (decided): Sliding Version-Support Policy — Pantheon adapters MUST NOT use exact or minor upper-bound CLI version pins on active ranges; active support MUST span `[current - 2 .. current]` minor versions within the current major, and on any major bump MUST cut over completely to the new major and drop the previous major plus all its minors.
- `HW-VER-002` (decided): Explicit Capability-Drift Diagnostics — Capability probes MUST check live CLI `--version`, required flags/subcommands in `--help`, and bundled model schema (`codex debug models --bundled`), surfacing detected CLI release + exact missing flag/field in `haligward doctor`, `haligward-sanctuary doctor`, and unverified-release launch errors.
- `HW-SAN-001` (decided): Reminder Coalescing (Latest Wins) & Zero-Loss Revive — Repeated firings of the same reminder ID while busy/fenced/frozen/dead MUST coalesce to the single latest pending entry in both `PendingInteractive` and headless `state.Records`; hard stop/revive MUST restore `GoalChain`, `Reminders`, and `WakeHooks` without loss and fire missed periodic intervals once.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Admit**: Valid `launch.json` + compatible CLI release/flags -> compile via Pantheon, persist sticky overrides (unless `--once`), emit banner, launch/boot seat.
- **Refuse**: Unknown JSON fields, raw shell fields, invalid seat name, missing `launch.json` on `up`, major version cutover, or missing required CLI flag -> fail closed with deterministic diagnostic.
- **Close**: `--dry-run` renders compiled launch plan without mutating `launch.json` or spawning child processes; already-live seats in `sanctuary up --all` are skipped cleanly unless `--restart`.

## 4. Wire / CLI / Config / Registry Contract
- `launch.json`: `{"version":"launch-spec/v1","seat":"...","environment":"...","harness":"...","model":"...","effort":"...","permissions":"native|yolo","cwd":"...","workspaces":[],"resume":"last|new|<id>","supervisor":"...","backend":"native|tmux","tags":[]}`.
- `runtime.json`: `{"version":"seat-runtime/v1","seat":"...","last_conversation_id":"...","profile_rev":"...","started_at":"...","exit_status":0}`.
- CLI: `haligward up <seat> [...]`, `haligward doctor [--json] [--harness <id>]`, `haligward-sanctuary up [<seat>|--all] [--tag <tag>] [--dry-run] [--restart]`.

## 5. Honest Threat Model, Security & Access Control Invariants
- Reject path traversal in seat identifiers (`..`, `/`, `\`).
- Write `launch.json` and `runtime.json` atomically with `0600` permissions; never persist ambient tokens or secrets.
- Never follow directory symlinks or mutate existing live `~/.haligward` (and `SPEC-013` legacy fallback) directories destructively.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- Governed by `CONF-008` executed via `TOOL-001` (`go test -race -count=1` on `work-mac`) across `haligward-pantheon`, `haligward`, and `haligward-sanctuary`, plus live host E2E on `codex 0.172.0`, `claude 2.1.333`, and `agy 1.5.21`.
- Maturity: `live-verified`.

> **Out-of-Scope Provider Boundaries (`SPEC-007`):** Sliding CLI version policy & capability drift belong to `providers.runtime_provider` (out of scope); crash/revive session supervision belongs to `providers.session_host` (out of scope); OS seat isolation belongs to `providers.seat_provider` (`SPEC-017`).

---

### SPEC-017: OS Seat Provider (haligward-seat) — Isolated Agent Homes, Zero-Secret Provisioning & git-cow Staging (HW-SEAT-001..009)

- **Key:** `SPEC-017` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r4` (`rev_5wsybivgmqou4yjjo6xixyz4xy`)
- **Grounded On:** `SPEC-006`, `SPEC-007`
- **Supports:** `CONF-010`, `REG-001`, `SPEC-018`, `SPEC-019`, `SPEC-020`, `SPEC-029`

# SPEC-017: OS Seat Provider (haligward-seat) — Isolated Agent Homes, Zero-Secret Provisioning & git-cow Staging (HW-SEAT-001..009)

## 1. Abstract, Scope & Non-Goals
This specification defines the OS Seat Provider (`cmd/haligward-seat`, `internal/seatstore`, `internal/seatprobe`) implementing the `providers.seat_provider` contract (`SPEC-007`): per-seat OS user/home isolation (`/opt/haligward/seats/<seat>`), zero-secret seat provisioning (`zero_secrets_in_seat`), read-only SSH public-key distribution (`*.pub` only), `insteadOf` HTTPS routing through the capability proxy, and Copy-on-Write (`git-cow` / `git worktree`) workspace staging.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Token injection and host-side `sign.sock` SSH signing belong to `providers.capability_proxy` (`SPEC-018`, out of scope). Kernel packet filtering belongs to `providers.egress_firewall` (`SPEC-019`, out of scope). Supervised session lifecycle belongs to `providers.session_host` (out of scope).

## 2. Terminology & Numbered Rule Inventory
- `HW-SEAT-001` (`decided`): **Seat Configuration Schema (`seat-config/v1`):** Seat definitions MUST validate strictly (`DisallowUnknownFields`) with closed `seat_id` (`[a-z0-9][a-z0-9_-]{0,31}`), `os_user`, `seat_uid`, `home_dir`, `proxy_url`, `sign_sock`, `allowed_repos`, and `zero_secrets_in_seat` (`bool`, default `true`).
- `HW-SEAT-002` (`decided`): **Dedicated OS UID & Private Home (`0700`):** Every seat MUST execute under a dedicated non-privileged OS UID whose home directory (`/opt/haligward/seats/<seat>`) is mode `0700` owned by that seat UID, with zero access to the operator's `$HOME`, macOS Keychain, or private keys.
- `HW-SEAT-003` (`decided`): **`zero_secrets_in_seat` Pre-Flight Audit:** Before executing or provisioning a seat with `zero_secrets_in_seat == true`, the seat provider MUST scan the seat home and environment and FAIL CLOSED (`seat_secret_detected`) if any SSH private key (`id_ed25519`, `id_rsa`, `-----BEGIN * PRIVATE KEY-----`), real API token (`sk-*`, `ghp_*`, `gho_*`, `AIza*`), `.netrc`, or unmasked real auth token is present inside the seat filesystem or env.
- `HW-SEAT-004` (`decided`): **Read-Only Public Keys Only (`*.pub`):** Seat provisioning MAY copy ONLY public keys (`*.pub`, mode `0444`) and `allowed_signers` into `<seat_home>/.ssh/` and configure `git config --global user.signingkey <pub>` + `gpg.format ssh` + `SSH_AUTH_SOCK=<sign.sock>`. Private keys MUST NEVER be copied or mounted into the seat.
- `HW-SEAT-005` (`decided`): **HTTPS `insteadOf` Proxy Routing:** Seat Git configuration MUST rewrite SSH remotes (`git@github.com:` / `ssh://git@github.com/`) to HTTPS (`url."https://github.com/".insteadOf`) routed through the configured `capability_proxy` so Git push/fetch requires zero SSH private keys or PATs inside the seat.
- `HW-SEAT-006` (`decided`): **Dummy Auth & Proxy Environment Binding:** Seat launch environments MUST bind `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` (proxy leaf CA only, never private CA key), and non-secret dummy auth placeholders (preserving non-secret workspace/account UUID metadata when required by upstream routing discovery while keeping all bearer/refresh tokens 100% dummy macros).
- `HW-SEAT-007` (`decided`): **Copy-on-Write Workspace Staging (`git-cow`):** When staging a repository workspace for a seat, the provider MUST prefer APFS/reflink `git cow add` (falling back to `git worktree add` when submodules or unsupported FS exist), enforce clean worktree teardown (`remove` + `prune`), and refuse dirty or symlink-escaping target paths.
- `HW-SEAT-008` (`decided`): **Provider-Driven Binary & Probe Verification (`seatprobe`):** Seat preflight (`haligward-seat check` / `status`) MUST invoke `providers.session_host` and `providers.runtime_provider` via configured `providers.*` executables (`SPEC-007`), never hardcoded module imports or paths.
- `HW-SEAT-009` (`decided`): **Closed CLI Contract (`seat-provider/v1`):** Any `providers.seat_provider` implementation MUST expose `init`, `status`, `check`, `stage`, `unstage`, `exec`, and `list` with `--json` structured output and deterministic non-zero refusal codes.

## 3. State Machine, Verdict Semantics & Data Model
- **Seat Lifecycle:** `Declared -> Provisioned (0700 home + *.pub + insteadOf + dummy auth) -> Verified (zero_secrets_in_seat pass) -> Staged (worktree) -> Active -> Unstaged -> Retired`.
- **Verdicts:** `Admit` (OS user exists, home `0700`, `zero_secrets_in_seat` clean, proxy & `sign.sock` reachable); `Refuse` (`invalid_seat_id`, `seat_not_found`, `seat_home_not_private`, `seat_secret_detected`, `seat_workspace_escape`, `seat_provider_failed`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI:** `haligward-seat init|status|check|stage|unstage|exec|list [--seat <id>] [--json]`.
- **Refusal Codes:** `invalid_seat_id`, `seat_not_found`, `seat_home_not_private`, `seat_secret_detected`, `seat_private_key_forbidden`, `seat_workspace_escape`, `seat_worktree_dirty`.

## 5. Honest Threat Model & Security Invariants
- **Compromised Agent Inside Seat:** Even if a prompt-injected agent obtains arbitrary code execution inside its seat UID, it reads zero real bearer tokens, zero SSH private keys, zero Keychain items, and zero operator dotfiles; egress and signing remain mediated strictly by host-side `capability_proxy` and `egress_firewall`.
- **Account Metadata vs Secret Distinction:** Copying non-secret workspace routing IDs (`account_id` UUID) into dummy auth files enables upstream routing discovery without exposing credentials; bearer/refresh/ID tokens MUST remain inert dummy strings.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-SEAT-001..006` | `internal/seatstore/*_test.go`, `cmd/haligward-seat/*_test.go` | `CONF-010` |
| `HW-SEAT-007..009` | `internal/seatprobe/*_test.go`, `internal/providers/replaceability_test.go` (`figaseat` mock) | `CONF-010` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/seatstore/... ./internal/seatprobe/... ./cmd/haligward-seat/...`.

---

### SPEC-018: Universal Zero-Secret Capability Proxy & Host-Side sign.sock (haligward-proxy) (HW-PROXY-001..010)

- **Key:** `SPEC-018` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_eoo7bftb4ecoeetyoan4y463fm`)
- **Grounded On:** `SPEC-007`, `SPEC-017`
- **Supports:** `CONF-011`, `REG-001`, `SPEC-029`

# SPEC-018: Universal Zero-Secret Capability Proxy & Host-Side sign.sock (haligward-proxy) (HW-PROXY-001..010)

## 1. Abstract, Scope & Non-Goals
This specification defines the host-side Universal Zero-Secret Capability Proxy (`cmd/haligward-proxy`, `internal/seatproxy`, `internal/signsock`) implementing `providers.capability_proxy` (`SPEC-007`): Mode A direct reverse-proxy injection, Mode B selective TLS MITM forward proxy with strict per-host allowlist & blind passthrough for non-allowlisted hosts, WebSocket/HTTP upgrade support, host-side `sign.sock` (`SSH_AUTH_SOCK` agent) with kernel `LOCAL_PEERCRED` `(seat_uid, pubkey)` binding, strict `git`-only SSHSIG namespace filtering, and the `SignerBackend` seam for future Keyholder/HSM backends.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** OS seat creation belongs to `providers.seat_provider` (`SPEC-017`). Packet-level firewall blocking of direct non-proxy egress belongs to `providers.egress_firewall` (`SPEC-019`). Host VPN routing (`utun`) is managed externally by the host OS; the proxy MUST honor standard host routing tables without interface-binding overrides that bypass active VPN routes.

## 2. Terminology & Numbered Rule Inventory
- `HW-PROXY-001` (`decided`): **Policy Schema (`haligward-proxy-policy/v1`):** Policy configuration MUST validate strictly (`DisallowUnknownFields`) with closed `listen_addr` (loopback or seat UDS), `ca_cert_path`, `ca_key_path`, `allow_hosts[]` (host, path prefixes, token source, header/macro injection rules), `passthrough_hosts[]`, `deny_private_ips` (default `true`), and `sign_sock` policy.
- `HW-PROXY-002` (`decided`): **Strict Allowlist Injection & Zero Cross-Host Secret Leakage:** Real bearer tokens, API keys, or GitHub tokens MUST be injected ONLY when `(scheme == "https", normalized_host, path_prefix)` matches an explicit `allow_hosts` rule. Requests to any non-allowlisted or passthrough host (e.g., CDN/asset hosts) MUST NEVER receive injected secrets (`injected=false`) and MUST strip any dummy macro header before forwarding.
- `HW-PROXY-003` (`decided`): **Mode A (Reverse Proxy) & Mode B (Selective TLS MITM + Blind Passthrough):** Mode A terminates local HTTP/HTTPS from the seat and forwards upstream over verified TLS. Mode B handles `HTTP CONNECT`: hosts in `allow_hosts` undergo on-the-fly leaf-cert MITM (signed by host-only local CA, private key strictly outside seat) for header/token injection and WebSocket upgrade forwarding; hosts in `passthrough_hosts` are tunneled blindly at TCP/TLS layer (`injected=false`); unlisted hosts MUST fail closed (`403 Forbidden`, `proxy_host_denied`).
- `HW-PROXY-004` (`decided`): **SSRF & Loopback Dial Guard:** Before connecting upstream, the proxy dialer MUST resolve DNS and reject loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local (`169.254.0.0/16`, `fe80::/10`), and cloud metadata endpoints (`169.254.169.254`) unless explicitly permitted in local test mode (`ssrf_target_denied`).
- `HW-PROXY-005` (`decided`): **Host Routing Preservation:** The proxy MUST dial upstream using standard OS routing without forcing `SO_BINDTODEVICE` / `IP_BOUND_IF` that would bypass host VPN (`utun`) routing tables.
- `HW-PROXY-006` (`decided`): **Response Secret Redaction & Audit Logging:** Proxy structured audit logs MUST record `(timestamp, seat_id, host, method, path, status, mode, injected: bool)` and MUST NEVER log bearer tokens, Authorization headers, cookies, or private keys.
- `HW-PROXY-007` (`decided`): **Host-Side `sign.sock` (`SSH_AUTH_SOCK`) Kernel Peer Binding:** `sign.sock` MUST bind mode `0660` (or per-seat `0600`) and verify every connecting client via kernel `LOCAL_PEERCRED` (Darwin) / `SO_PEERCRED` (Linux), mapping `peerUID` to its exact authorized `(seat_uid, allowed_pubkey)` tuple. Any unregistered UID or key mismatch MUST fail closed (`sign_peer_denied` / `SSH_AGENT_FAILURE`).
- `HW-PROXY-008` (`decided`): **Strict SSHSIG `git`-Only Namespace Filter (Phase 1):** `sign.sock` MUST inspect every `SSH_AGENTC_SIGN_REQUEST` payload and admit ONLY valid SSHSIG v1 blobs (`magic == "SSHSIG"`, `namespace == "git"`, valid hash algorithm `sha256`/`sha512`). Raw SSH login handshakes, `file` namespace, agent key add/remove (`SSH_AGENTC_ADD_IDENTITY`), or arbitrary blobs MUST be unconditionally refused (`sign_namespace_denied`).
- `HW-PROXY-009` (`decided`): **Pluggable `SignerBackend` Seam:** Cryptographic signing inside `sign.sock` MUST sit behind the closed `SignerBackend` interface (`PublicKey`, `Sign(ctx, req)`) supporting Phase-1 host-side Ed25519 software keys (kept strictly in host `0600` memory/Keychain, never readable by seat UID) and Phase-2 external Keyholder/HSM backends without changing seat protocol or peer checks.
- `HW-PROXY-010` (`decided`): **Proxy CA Key Custody:** The MITM root CA private key MUST reside exclusively in host-owned `0600` storage (never inside any seat directory); seats receive ONLY the public CA certificate PEM.

## 3. State Machine, Verdict Semantics & Data Model
- **CONNECT Decision:** `Host in allow_hosts` -> `MITM + Inject(rule) + Audit(injected=true)`; `Host in passthrough_hosts` -> `BlindTunnel + Audit(injected=false)`; `Otherwise` -> `403 proxy_host_denied`.
- **`sign.sock` Decision:** `LOCAL_PEERCRED(uid) -> Lookup(uid, pubkey) -> ParseSSHSIG(namespace=="git") -> SignerBackend.Sign -> SSH_AGENT_SIGN_RESPONSE | SSH_AGENT_FAILURE`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI:** `haligward-proxy serve --policy <path> [--sign-sock <path>]`, `haligward-proxy health|status [--json]`.
- **Refusal Codes:** `proxy_host_denied`, `proxy_path_denied`, `ssrf_target_denied`, `proxy_secret_unavailable`, `sign_peer_denied`, `sign_key_mismatch`, `sign_namespace_denied`, `sign_op_forbidden`, `sign_backend_failed`.

## 5. Honest Threat Model & Security Invariants
- **Exfiltration via Malicious Redirect or Host Spoofing:** If an agent inside a seat tries to send its dummy bearer token to `attacker.example.com` or via an HTTP 302 redirect from an allowed host, the proxy evaluates the target host per-request and refuses non-allowlisted hosts (`injected=false` / `403`), keeping real credentials 100% unexposed.
- **SSH Lateral Movement via `sign.sock`:** Strict `SSHSIG` + `namespace == "git"` verification ensures a compromised seat CANNOT use `sign.sock` to SSH-login to remote servers or `git push` over SSH.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-PROXY-001..006, 010` | `internal/seatproxy/*_test.go` (positive allowlist + negative leak/SSRF/passthrough/WebSocket tests) | `CONF-011` |
| `HW-PROXY-007..009` | `internal/signsock/*_test.go` (incl. real `git commit -S` via `sign.sock` with 0 private keys + non-git SSHSIG rejection) | `CONF-011` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/seatproxy/... ./internal/signsock/... ./cmd/haligward-proxy/...`.

---

### SPEC-019: Per-Seat Egress Firewall (haligward-firewall) — Host-VPN Safe PF & nftables Dry-Run / Anchor Coexistence (HW-FW-001..008)

- **Key:** `SPEC-019` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_eumhlek7ud5lk6syr5sobysa6u`)
- **Grounded On:** `SPEC-007`, `SPEC-017`
- **Supports:** `CONF-011`, `REG-001`

# SPEC-019: Per-Seat Egress Firewall (haligward-firewall) — Host-VPN Safe PF & nftables Dry-Run / Anchor Coexistence (HW-FW-001..008)

## 1. Abstract, Scope & Non-Goals
This specification defines the Per-Seat Egress Firewall provider (`cmd/haligward-firewall`, `internal/seatfirewall`) implementing `providers.egress_firewall` (`SPEC-007`): deterministic per-UID egress rule planning and rendering for macOS PF anchors (`com.relux.haligward/*`) and Linux `nftables` (`table inet haligward_seats`) that block 100% of direct non-loopback egress from isolated agent seat UIDs while preserving host VPN (`utun`) routing tables and existing host firewall rules.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Host VPN tunnel setup, host-wide system firewall policies, and root privilege elevation are strictly **out of scope**. `haligward-firewall` defaults strictly to read-only dry-run planning/rendering unless explicitly invoked by an operator with administrative consent.

## 2. Terminology & Numbered Rule Inventory
- `HW-FW-001` (`decided`): **Default-Deny Direct Non-Loopback Egress Per Seat UID:** For every governed `seat_uid`, rendered rules MUST allow ONLY loopback (`lo0`/`lo`) traffic to the configured local `capability_proxy` port(s) (and optional explicit loopback IPC ports) and MUST `block drop out quick` all other direct IPv4/IPv6 TCP, UDP (including raw DNS port 53), and ICMP egress originated by `seat_uid`.
- `HW-FW-002` (`decided`): **Host VPN (`utun`) Routing Preservation:** Rendered PF and `nftables` rules MUST NEVER emit `route-to` or interface-pinning directives that bypass the host's active VPN (`utun`) routing table. Because all seat traffic traverses the local `capability_proxy` (running outside the seat UID), upstream egress naturally follows the host's active `utun` routes.
- `HW-FW-003` (`decided`): **Non-Destructive Coexistence Anchor (macOS PF):** On macOS, rules MUST live strictly inside a dedicated sub-anchor (`anchor "com.relux.haligward/seats"`) and MUST NEVER flush, replace, or mutate `/etc/pf.conf`, `com.apple/*` anchors, or third-party host firewall anchors.
- `HW-FW-004` (`decided`): **Non-Destructive Dedicated Table (Linux `nftables`):** On Linux, rules MUST live inside a dedicated `table inet haligward_seats` (`chain output { type filter hook output priority 0; policy accept; }` matching `meta skuid <seat_uid>`) so host and container firewall tables remain untouched.
- `HW-FW-005` (`decided`): **Strict UID Safety Guard (`uid >= 500` / Non-Operator):** Firewall rule rendering MUST fail closed (`firewall_forbidden_uid`) if asked to block UID `0` (root), system daemon UIDs (`< 500` on macOS / `< 1000` on Linux unless explicitly allowlisted), or the active operator UID.
- `HW-FW-006` (`decided`): **Dry-Run Default & Deterministic Diff:** `haligward-firewall plan` and `render` MUST execute purely in user-space with ZERO live kernel PF/`nftables` mutations, emitting canonical, diffable rulesets + SHA-256 digests.
- `HW-FW-007` (`decided`): **Direct-DNS Exfiltration Prevention:** Blocking outbound UDP/TCP port 53 from `seat_uid` guarantees a compromised seat cannot exfiltrate data via DNS tunneling; DNS resolution occurs strictly inside the host-side `capability_proxy`.
- `HW-FW-008` (`decided`): **Closed CLI Contract (`egress-firewall/v1`):** Implementations MUST expose `plan`, `render`, and `check` with `--platform darwin|linux`, `--dry-run` (default `true`), and `--json` output.

## 3. State Machine, Verdict Semantics & Data Model
- **Pipeline:** `LoadSeatPolicy -> ValidateUIDs(non-root, non-operator) -> ValidateLoopbackPorts -> RenderRuleset(pf|nft) -> EmitDryRunPlan(sha256)`.
- **Verdicts:** `Admit` (valid non-privileged seat UIDs, loopback proxy ports, zero `route-to`, clean dry-run render); `Refuse` (`firewall_forbidden_uid`, `firewall_invalid_port`, `firewall_unsafe_route_override`, `firewall_unsupported_platform`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI:** `haligward-firewall plan|render|check --policy <path> [--platform darwin|linux] [--json]`.
- **Refusal Codes:** `firewall_forbidden_uid`, `firewall_invalid_port`, `firewall_unsafe_route_override`, `firewall_unsupported_platform`, `firewall_live_apply_denied`.

## 5. Honest Threat Model & Security Invariants
- **Proxy Bypass by Compromised Seat:** Without kernel-level UID filtering, a compromised seat could ignore `HTTP_PROXY` and connect directly to an attacker IP. `SPEC-019` enforces kernel-level `skuid`/`user <uid>` drop so only local proxy egress is physically possible.
- **Operator Lockout & VPN Breakage Prevention:** Blocking UID 0 or operator UID, or flushing host PF anchors, would brick operator SSH/VPN access. Strict UID guards (`HW-FW-005`), isolated anchors (`HW-FW-003`), and zero `route-to` (`HW-FW-002`) eliminate lockout risk.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-FW-001..008` | `internal/seatfirewall/*_test.go`, `cmd/haligward-firewall/*_test.go` | `CONF-011` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/seatfirewall/... ./cmd/haligward-firewall/...` (zero live PF mutations in tests).

---

### SPEC-020: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Verification (HW-MAIL-001..008)

- **Key:** `SPEC-020` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_7fq3ctwmkxzgwmyullvqxxitg4`)
- **Grounded On:** `SPEC-007`, `SPEC-017`
- **Supports:** `CONF-012`, `REG-001`

# SPEC-020: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Verification (HW-MAIL-001..008)

## 1. Abstract, Scope & Non-Goals
This specification defines Haligward's transport-agnostic, cryptographically signed inter-seat messaging layer (`pkg/seatmail`): canonical signed `Envelope` (`seatmail-v1`), `Resolver` (mapping seat/agent identities to Ed25519 public keys and transport endpoints), `Transport` (including the `sanctuary-ipc` cross-UID transport), optional `CipherPlugin` confidentiality seam, replay/expiry bounds, and `shadow-pair` isolated peer verification.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Underlying Unix socket delivery (`providers.session_host`), OS seat user isolation (`providers.seat_provider`), and external key-custody HSMs are **out of scope** and interact strictly via `Transport` and `Signer`/`Resolver` interfaces.

## 2. Terminology & Numbered Rule Inventory
- `HW-MAIL-001` (`decided`): **Canonical Envelope (`seatmail-v1`):** Every message MUST carry `version: "seatmail-v1"`, `id` (unique non-empty nonce/UUID), `from` (sender seat/execution ID), `to` (recipient seat/execution ID), `issued_at` (RFC 3339 UTC), `expires_at` (RFC 3339 UTC, `> issued_at`), `payload` (UTF-8 or ciphertext), `cipher` (`"none"` or registered plugin ID), `key_id`, and `signature` (Ed25519 over canonical signing bytes).
- `HW-MAIL-002` (`decided`): **Deterministic Canonical Signing Input:** Signature generation and verification MUST hash domain-separated canonical bytes (`"seatmail-v1\x00"` + deterministic canonical JSON of all header fields + payload) so field reordering, sender/recipient swapping, or cross-protocol replay fails signature verification unconditionally.
- `HW-MAIL-003` (`decided`): **Fail-Closed Verification & Clock/Replay Guard:** Recipients MUST verify: (1) `version == "seatmail-v1"`, (2) `to == localIdentity`, (3) `now` within `[issued_at - clockSkew, expires_at]`, (4) sender `key_id` resolves via trusted `Resolver` to `from`'s authorized Ed25519 public key, (5) valid Ed25519 signature, and (6) `id` not previously seen within the replay window. Any failure MUST refuse (`mail_invalid_signature`, `mail_expired`, `mail_replay_detected`, `mail_recipient_mismatch`, `mail_unknown_sender`).
- `HW-MAIL-004` (`decided`): **Pluggable `Resolver` Contract:** Identity resolution MUST sit behind a closed `Resolver` interface (`Resolve(ctx, identity) -> Endpoint{KeyID, PubKey, Transport, Address}`), preventing hardcoded host topology or socket paths inside `pkg/seatmail`.
- `HW-MAIL-005` (`decided`): **Pluggable `Transport` & `sanctuary-ipc` Binding:** Delivery MUST sit behind `Transport` (`Send(ctx, endpoint, envelope)`). The `sanctuary-ipc` transport MUST invoke the configured `providers.session_host` cross-UID socket/CLI contract rather than bypassing host peer-credential ACLs.
- `HW-MAIL-006` (`decided`): **Pluggable `CipherPlugin` Seam:** When `cipher != "none"`, payload encryption/decryption MUST execute through a registered `CipherPlugin` (`Seal`/`Open`) before signing / after signature verification (Encrypt-then-Sign), failing closed on unknown cipher IDs (`mail_unknown_cipher`).
- `HW-MAIL-007` (`decided`): **Payload Size Bounds:** Serialized envelopes MUST NOT exceed `32,768` bytes (`mail_payload_too_large`), matching the cross-UID session-host notice ceiling.
- `HW-MAIL-008` (`decided`): **`shadow-pair` Isolated Loopback Verification:** `pkg/seatmail` MUST provide deterministic `shadow-pair` verification scaffolding exercising two isolated seat identities exchanging signed (and optionally encrypted) envelopes with positive delivery and negative tamper/replay/impersonation checks.

## 3. State Machine, Verdict Semantics & Data Model
- **Send Path:** `BuildEnvelope -> OptionalCipherPlugin.Seal -> CanonicalSign(Ed25519) -> Resolve(to) -> Transport.Send`.
- **Receive Path:** `Decode(<=32KiB) -> CheckVersionAndRecipient -> CheckTimestamps -> CheckReplayCache -> Resolve(from,key_id) -> VerifyEd25519 -> OptionalCipherPlugin.Open -> Admit`.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Refusal Codes:** `mail_invalid_envelope`, `mail_payload_too_large`, `mail_recipient_mismatch`, `mail_expired`, `mail_not_yet_valid`, `mail_replay_detected`, `mail_unknown_sender`, `mail_invalid_signature`, `mail_unknown_cipher`, `mail_decrypt_failed`, `mail_transport_failed`.

## 5. Honest Threat Model & Security Invariants
- **Sender Impersonation Across Shared IPC Group:** Even if two seats share a Unix IPC group, a compromised seat A cannot forge a message claiming `from: "lead"` because Ed25519 verification binds `from` to the trusted `Resolver` public key.
- **Tampering & Replay:** Encrypt-then-Sign + bounded `expires_at` + nonce replay cache prevent ciphertext malleability and delayed replay attacks.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-MAIL-001..008` | `pkg/seatmail/*_test.go` (positive sign/verify/encrypt/sanctuary-ipc/shadow-pair + negative tamper/replay/expiry/wrong-recipient tests) | `CONF-012` |
- Gate: `go vet ./... && go test -race -count=1 ./pkg/seatmail/...`.

---

### SPEC-021: Haligward Lean 4 + no_std Rust Core Architecture, Strip Charter & Bounded Verification Contract (HW-CORE-001..010)

- **Key:** `SPEC-021` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r6` (`rev_q2md3z3ow7bzyfdkfwuelssqku`)
- **Grounded On:** `FSPEC-001`
- **Supports:** `CONF-013`, `CONF-014`, `CONF-015`, `SPEC-022`, `SPEC-023`, `SPEC-024`

# SPEC-021: Haligward Lean 4 + no_std Rust Core Architecture, Strip Charter & Bounded Verification Contract (HW-CORE-001..010)

## 1. Abstract, Scope & Non-Goals
This specification defines the target clean-room **Lean 4 + `#![no_std]` Rust Core (`haligward-core`) + Thin Rust Shell (`haligward-shell`)** architecture, the binding **171-Directory Keep/Strip Charter**, and the formal verification contract for Haligward (`relux-works/haligward`). Its purpose is to eliminate ~91% of accumulated legacy multi-ecosystem compiler/migration bloat (`242,311` Go source LOC -> owned production & test LOC ceilings governed by `SPEC-028` `HW-PRESET-007` (`<= 25,800` prod, `<= 17,000` tests, `<= 42,800` grand total)) while preserving 100% of Haligward's hardened profile curation, Ed25519 source-signature verification, machine configurator, four-harness managed-home isolation, declarative provider registry, and `relux-meta-keeper` (`d617`) compatibility contracts.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Strictly Out-of-Scope Boundaries:**
- **External Runtime Adapters (`runtime_provider`):** Subprocess/PTY runtime adapters, CLI version probing, and harness launch drivers (e.g., an out-of-scope Go `runtime-provider/v1` binary such as `haligward-pantheon` or a drop-in mock such as `figantheon`) are strictly **out of scope** for the Rust+Lean 4 rewrite and MUST be invoked solely over the abstract `providers.runtime_provider` CLI contract (`SPEC-007`).
- **External Session Host (`session_host`):** Supervised session lifecycle, PTY multiplexing, WakeHooks, reminders, and GoalChains (e.g., an out-of-scope `session-host/v1` binary such as `haligward-sanctuary` or `figantuary`) are strictly **out of scope** and MUST be invoked solely over `providers.session_host`.
- **OS Seat, Proxy, Firewall & Seatmail Providers:** OS user/Keychain seat lifecycle (`seat_provider`), TLS MITM + `sign.sock` (`capability_proxy`), per-seat PF/nftables egress enforcement (`egress_firewall`), and `seatmail` stay in Go behind their abstract `providers.*` boundaries and MUST NOT be pulled into `haligward-core`.
- **Compiled Executable Skills & Multi-Ecosystem Build Engines:** Compiling Go, Rust/Cargo, SwiftPM, npm, pnpm, Yarn, Node, or Landlock/netns script workers is strictly **out of scope**; skills in Haligward core are **inert guidance artifacts**.

## 2. Terminology & Numbered Rule Inventory
- `HW-CORE-001` (`decided`): **Pure `#![no_std]` Core & Zero Unsafe:** `haligward-core` MUST compile with `#![no_std]` (bounded `alloc` with explicit input/work ceilings) and `#![forbid(unsafe_code)]`, MUST NOT link filesystem, process, network, clock, randomness, environment-variable, or Git I/O, and MUST be 100% byte-deterministic across platforms.
- `HW-CORE-002` (`decided`): **Owned LOC Ceiling & Strip Charter Enforcement:** Owned production and test LOC ceilings are governed by `SPEC-028` `HW-PRESET-007` (`core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`). All `98` `DELETE_FOREVER` Go directories (`133,747` Go src LOC: duplicated `cmd/curator`, multi-language builders `godriver`/`rustsource`/`swiftpm*`/`npm*`/`pnpm*`/`yarn*`/`nodesource`/`artifactpolicy`/`closuregraph`/`closureexec`/`buildrepo`/`buildcache`/`scriptworker`/`install`/`runtimestore`, unqualified adapters `cursor`/`gemini`/`muse`/`opencode`/`pi`/`windsurf`, unwired `envsnapshot`, CIP-0002 `projectcontext`/`projectadapter`, `shell`/`hookapproval`/`scopes`/`gitignore`/`gitcred`, `.research/*`, and hidden pre-CLI worker modes) MUST NOT be ported.
- `HW-CORE-003` (`decided`): **Inert-Skills Admission Invariant:** Installing a profile or skill MUST NOT acquire implicit authority to compile, execute, or inject `PATH` shims from repository code. Any manifest declaring compiled build commands or script-worker directives MUST return `Refuse(unsupported_executable_skill)`.
- `HW-CORE-004` (`decided`): **Three-Valued Verdict & Observation Semantics:** Every admission, resolution, policy, and verification decision in `haligward-core` MUST return `Verdict<T> ::= Admit(T) | Refuse(RefusalCode) | Close(ClosureCode)`. Shell inputs MUST be typed as `Observation<T> ::= Present(T) | Absent | Unavailable(ObservationError)`. Missing/unreadable required evidence MUST yield `Close`, NEVER `Admit` or silent fallback.
- `HW-CORE-005` (`decided`): **Closed 4-Harness Catalog & Disabled-Harness Zero-Effect:** Haligward MUST maintain exactly ONE closed harness catalog containing strictly `{antigravity, claude_code, codex_cli, kimi_code}`. Any disabled or removed harness MUST produce zero filesystem writes, zero binary probes, zero credential reads, and zero launch effects.
- `HW-CORE-006` (`decided`): **Same-Repo Single-Commit Closure & Weight-Primary `EmittedOrder`:** Relative `requires` edges MUST inherit the enclosing root's immutable `(SourceId, ObjectId)` commit binding. `EmittedOrder` MUST compute Kahn topological order (lexicographic tie-break) followed by a stable sort by `weight` in the direction implied by `(winner, placement)`. Differing weights intentionally reorder dependents ahead of dependencies; equal-weight members preserve dependency-first topological order. Non-root `weights` declarations MUST return `Refuse(non_root_weights)`.
- `HW-CORE-007` (`decided`): **Native SSHSIG/Ed25519 Source Trust & Crypto-Agile Envelope:** `haligward-core::sig` (pure trust & tag-binding rules, `HW-FCORE-024..026`) paired with `haligward-wire::sshsig` (OpenSSH `SSHSIG` framing + Ed25519 verification) MUST perform pure OpenSSH `SSHSIG` (`"SSHSIG" || ns || reserved || hashalg || H(msg)`) + `Ed25519` verification using a single audited `no_std` code path (eliminating divergent `git verify-commit` vs `ssh-keygen -Y verify` behavior). Tag signatures MUST verify an immutable tag object and prove its target chain equals the selected commit. Under `security_posture: hardened`, ONLY `ssh-ed25519` / `sk-ssh-ed25519` are admissible; future PQ/hybrid algorithm IDs (`ReservedPq(u16)`) MUST be carried in the versioned envelope and MUST return `Close(signer_alg_unsupported)` until explicitly activated — with zero classical fallback.
- `HW-CORE-008` (`decided`): **Lean 4 Formal Proof Surface (Delegated to `FSPEC-001` & `PROOF-001`, Zero `sorry`):** Pure zero-I/O core invariants are governed by `FSPEC-001` (`HW-FCORE-001..063`) and certified by `PROOF-001` (`lean/HaligwardCore/{SpecModel,Refinement,Proofs,CheckAxioms}.lean`, `52` manifest-gated kernel theorems, `{propext, Classical.choice, Quot.sound}` only, verified by `rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam`). They formalize and machine-check all `63` `FSPEC-001` core invariants (`HW-FCORE-001..063`, `52` manifest-gated theorems) covering the three-valued `Verdict` lattice, hardened policy dominance & `B10` system-policy gate, monotone schema promotion & knob-edit lock precedence, source-trust & tag-commit binding, bounded closure & same-repo pin guards, `EmittedOrder` total-order & weight/topo tie-break invariants, CCJ-1 safe-integer bounds, lexical path-confinement walks & identifier byte/length rules, 4-harness `HarnessMask` & disabled-harness zero-effect, linear `StagedPublication` & idempotent `PubReachable` recovery, legacy lock/marker schema readers, and skill runtime admission/capability/inert-mode invariants — compiling under `lake build` with `0` `sorry` axioms (full JSON codec roundtrip, SSHSIG armor framing, and closure permutation tests are verified in `haligward-wire`/`haligward-shell`/`CONF-013`; SHA-256/Ed25519 remain TCB assumptions).
- `HW-CORE-009` (`decided`): **Unforgeable `AdmittedPlan` & Physical Recheck Boundary:** `haligward-shell` MUST execute managed-home publications ONLY through shell-private `PublicationAdmission` + core linear `StagedPublication` (`HW-FCORE-046..050`, `SPEC-027` `HW-VREPO-007`), using `openat`/no-follow physical path checks (`0700` private dirs, owner match), hashed domain-separated profile cache keys (`SHA-256(SourceId)` with origin check), and durable rename-journal transactions without delete-before-rename fallback.
- `HW-CORE-010` (`decided`): **`relux-meta-keeper` (`d617`) & Legacy Reader Compatibility Gate:** Before retiring Go readers, `haligward-core` MUST pass pinned byte/schema parity fixtures for `relux-meta-keeper` (`d617`), reading `context-lock` v1/v2/v4/v5/v6 and `.agent-environment` markers v1..v4 (writing strictly current schema) and preserving 3-tier read-only path fallback (`~/.haligward` -> `~/.archon` -> `~/.curator`; writes strictly to `~/.haligward`).

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Core Pipeline State Machine:**
  `CollectObservations(Shell) -> DecodeStrict(Core) -> EvaluatePolicyAndTrust(Core) -> ResolveAndOrderClosure(Core) -> PlanPublication(Core) -> Verdict<AdmittedPlan>`
  - `Admit(plan)`: Shell rechecks physical preimages (`openat` / no-follow / owner / digest) -> executes durable rename-journal commit -> returns `Applied`.
  - `Refuse(code)`: Deterministic policy/validation violation -> zero side effects -> returns structured refusal envelope.
  - `Close(code)`: Missing/unreadable required evidence, budget exceeded, unknown crypto algorithm, or untrusted system policy path -> zero side effects -> fails closed.
- **Verdict Combination Algebra:** `Refuse` absorbs `Close` and `Admit`; `Close` dominates `Admit`; `Admit` is the identity element. No caller MAY convert `Close` into `Admit`.
- **Core Data Model (`haligward-core`):**
  - `SourceId { host: Host, path: RepoPath }` (canonical, opaque, segment-validated).
  - `RepoRelPath` (non-empty portable components; forbids absolute paths, `.`/`..`, drive prefixes, `\`, NUL).
  - `MemberKey { kind, source: SourceId, commit: ObjectId, dir: RepoRelPath }`.
  - `Harness ::= Antigravity | ClaudeCode | CodexCli | KimiCode`.
  - `ProviderRole ::= RuntimeProvider | SessionHost | SeatProvider | CapabilityProxy | EgressFirewall`.
  - `SigAlg ::= SshEd25519 | SkSshEd25519 | ReservedPq(u16)`.
  - `Lock { schema: LockSchema, root: Name, members: BTreeMap<Name, Member>, integrity: Digest32 }`.

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes
- **Crate & Binary Topology:**
  - `crates/haligward-core` (`#![no_std]`, `#![forbid(unsafe_code)]`, `alloc`, deps limited to audited `ed25519-dalek`, `sha2`, `base64ct`, and strict JSON reader).
  - `crates/haligward-shell` (`std`, exports `haligward` and `haligward-configurator` binaries; optional `curator` symlink/`argv[0]` alias only — zero duplicate codebase).
  - `lean/HaligwardCore` (`lakefile.toml`, Lean 4 formal model & machine-checked theorems (`PROOF-001` / `FSPEC-001`)).
- **Strip Charter Budget (171 Go Directories Audited at `6c22da6dc3`):**
  - `DELETE_FOREVER`: `98` dirs (`133,747` Go src / `204,838` test LOC) -> `0` LOC.
  - `KEEP_GO_OR_EXTERNAL`: `10` dirs (`13,765` Go src / `5,334` test LOC: `haligward-seat`, `haligward-proxy`, `haligward-firewall`, `pkg/seatmail`, `ciartifact`) -> stays Go behind `providers.*`.
  - `LEAN_RUST_CORE` (`26` dirs) + `THIN_RUST_SHELL` (`12` dirs) + `SIMPLIFY` (`25` dirs) -> **owned production & test LOC ceilings governed by `SPEC-028` `HW-PRESET-007`** (`core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`).
- **New Closed Refusal & Closure Codes (extending `REG-001`):**
  - `unsupported_executable_skill` (`Refuse`), `unsupported_harness` (`Refuse`), `non_root_weights` (`Refuse`), `closure_budget_exceeded` (`Close`), `signer_alg_unsupported` (`Close`), `tag_commit_binding_mismatch` (`Refuse`), `policy_path_untrusted` (`Close`), `provider_env_override_refused` (`Refuse`), `provider_response_overflow` (`Close`), `config_unavailable` (`Close`).

## 5. Honest Threat Model, Security & Access Control Invariants
- **What Lean 4 Proves (`FSPEC-001` / `PROOF-001`):** Three-valued `Verdict` lattice & error-code injectivity (`0x0106`-disjoint), non-downgradeable hardened posture & `B10` system-policy gate, monotone schema promotion & knob-edit lock precedence, source-trust & tag-commit binding, bounded closure & same-repo pin guards, `EmittedOrder` total-order & weight/topo tie-break, CCJ-1 safe-integer bounds, lexical path-confinement walks & identifier byte/length rules, 4-harness `HarnessMask` & disabled-harness zero-effect, linear `StagedPublication` & `PubReachable` recovery, legacy lock/marker schema readers, and skill admission/capability/inert-mode invariants. Full JSON codec bijectivity, SSHSIG armor parsing, and end-to-end closure permutation tests are enforced in `haligward-wire`/`haligward-shell`/`CONF-013`.
- **Explicit TCB Boundaries (NOT proved by Lean 4):** Ed25519 unforgeability & SHA-256 collision resistance (delegated to audited `ed25519-dalek`/`sha2` crates), OS kernel/FS TOCTOU atomicity (`openat`/no-follow/owner checks enforced in `haligward-shell` + physical recheck immediately prior to rename), external Git object transport integrity, and out-of-scope Go providers (`runtime_provider`, `session_host`, `seat_provider`, `capability_proxy`, `egress_firewall`).
- **No Hidden Execution Modes:** `haligward` and `haligward-configurator` binaries MUST NOT dispatch hidden pre-CLI internal worker modes (`scriptworker`, `rustsource`, `godriver`, SSH/HTTPS brokers).

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- **Executable Conformance Suite:** `CONF-013` (`TOOL-006`) executes:
  1. `lake build` in `lean/HaligwardCore` with zero `sorry` axioms across all `PROOF-001` gated theorems (`FSPEC-001`) (`HW-CORE-008`).
  2. Differential Go-vs-Rust+Lean4 replay of `CONF-001..009` + pinned `relux-meta-keeper` (`d617`) fixtures (`HW-CORE-010`).
  3. Negative refusal/closure suite covering `HW-CORE-001..010` (inert-skill refusal, disabled-harness zero-effect, unknown PQ alg -> `Close`, tag-to-commit mismatch -> `Refuse`, non-root weights -> `Refuse`, budget overflow -> `Close`).
  4. CI owned-LOC ceiling gate (`SPEC-028` `HW-PRESET-007`) verifying `core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000`, and `grand_total <= 42,800`, and `cargo check --no-default-features` on `haligward-core` (`#![no_std]`) + `cargo clippy -- -D warnings`.

---

### SPEC-022: Typed Machine Config Knob Addressing, Transactional Edits, Non-Downgradeable Hardening & Bounded AgentQuery Subset (HW-KNOB-001..010)

- **Key:** `SPEC-022` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r6` (`rev_7mqrsvkv5ejqv6a7mknen3tlbm`)
- **Grounded On:** `SPEC-011`, `SPEC-021`
- **Supports:** `CONF-013`

# SPEC-022: Typed Machine Config Knob Addressing, Transactional Edits, Non-Downgradeable Hardening & Bounded AgentQuery Subset (HW-KNOB-001..010)

## 1. Abstract, Scope & Non-Goals
This specification supersedes untyped `.`-delimited machine config knob parsing (`SplitEnvKnob`) and resolves all production configurator, schema-promotion, system-lock, provider-resolution, and `agentquery` defects (`B1–B19`, `B22`) discovered during the DIR-036 audit of `haligward` and `haligward-configurator`. It defines the closed typed `KnobAddress` algebra, transactional config RMW protocol, non-downgradeable hardened security floor, fail-closed `providers.*` hardening, and bounded `agentquery` DSL grammar.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals:** General-purpose arbitrary JSON-Path editing, legacy `schema_version` 1..11 multi-writer preservation, and general query/sort/pagination search engines inside `agentquery` are strictly **out of scope**. External `providers.*` executables (`runtime_provider`, `session_host`, `seat_provider`, `capability_proxy`, `egress_firewall`) remain out-of-scope subprocesses.

## 2. Terminology & Numbered Rule Inventory
- `HW-KNOB-001` (`decided`): **Typed `KnobAddress` & Elimination of `source_signers` Dot-Split (`B1/B1a/B1b/B4/B5`):** Machine config reads, writes, and unsets MUST address fields via a closed algebraic `KnobAddress` enum where `SourceId` (e.g., `github.com/org/repo`), `ProfileId` (including dotted IDs such as `team.prod`), `ProfileSel ::= Default ("*") | Named(ProfileId)`, and `Harness` are atomic typed fields — NEVER naive `strings.Split(knob, ".")`. Dedicated structured operations `set_source_signers(source, signers)` / `unset_source_signer(source)` / `get_source_signers(source)` MUST be provided, and legacy string compatibility for `source_signers.<suffix>` MUST parse the entire `<suffix>` as one canonical `SourceId`. `ShowEnv` MUST distinguish `Present(v)` from `Absent` (never silently returning `null` on a mis-split key), and `isolation.*.<harness>` MUST accept `ProfileSel::Default` on unlocked machines.
- `HW-KNOB-002` (`decided`): **Monotone Schema Promotion & Capability Preservation (`B2/B3/B9`):** Every config edit MUST compute `schema' = max(schema, knob.min_schema())` (Lean theorem `config_schema_monotone`). Editing `credential_store.*` or `runtimes.*` on a `schema_version: 12` file MUST NEVER demote it to `5`. System policy files (`/etc/haligward/config.json`) MUST accept the full supported schema set including `schema_version: 12`, system overlay merge MUST preserve `max(user_schema, system_schema)`, and predecessor features such as waiver `hash_version` MUST remain valid on `schema_version >= 3` including `11` and `12`.
- `HW-KNOB-003` (`decided`): **Strict Schema-Directed Value Decoding (`B6/B16`):** Every `KnobAddress` variant MUST define an exact target value schema decoded via strict JSON (`protocoljson`: rejecting duplicate object keys, NaN/Inf, depth overflow, and trailing bytes). Implementations MUST NOT JSON-sniff strings (`"2024"` -> integer, `"null"` -> nil), MUST NOT coerce unknown booleans (`"banana"` -> `false`), and MUST enforce one canonical enum spelling everywhere.
- `HW-KNOB-004` (`decided`): **Truthful Dry-Run Validation Parity (`B7`, Amended DIR-140):** `haligward-configurator m --dry-run` MUST execute the exact same pure validation pipeline as apply over shared validation observations: strict parse, read-only lock-path trust & metadata check (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`: regular file, euid owner, `nlink == 1`, mode `0o600`; symlink, non-regular, bad mode/owner, or unreadable `EACCES` fail identically with `Close(evidence_unavailable)`), snapshot load, system policy/lock & hardened-floor checks, candidate construction, and full schema validation, skipping durable writes. Apply-only I/O and drift boundaries (acquiring writable `O_RDWR | O_CREAT` + exclusive `flock` on a read-only filesystem `EROFS`, concurrent-writer drift between independent preview and apply calls, and atomic temp-file/rename I/O errors) are explicitly distinct from shared validation observations.
- `HW-KNOB-005` (`decided`): **Compile-Time System Policy Path & Non-Downgradeable Hardened Floor (`B10/B11`):** In `security_posture: hardened` builds, the system policy path (`/etc/haligward/config.json`) MUST be a compile-time constant NOT overridable by `HALIGWARD_SYSTEM_CONFIG` / `ARCHON_SYSTEM_CONFIG` / `CURATOR_SYSTEM_CONFIG` (dev/test overrides permitted only under non-hardened explicit test builds). System policy files MUST be verified root-owned and non-group/world-writable; any stat/read/permission error other than proven `ENOENT` MUST return `Close(policy_path_untrusted)`. System-locked keys and the `hardened` security floor MUST dominate ALL legacy carriers including `schema_version: 1` (superseding legacy schema-1 permissive exemption) and MUST reject `require_source_signers: false` under hardened posture. When `security_posture` is omitted from user config and no system policy overrides it, `schema_version >= 2` MUST default implicitly to `hardened` while legacy `schema_version == 1` defaults to `permissive`.
- `HW-KNOB-006` (`decided`): **Fail-Closed `providers.*` Hardening (`B12`):** Under `security_posture: hardened`, provider environment-variable overrides (`HALIGWARD_*_PROVIDER`) MUST be refused (`Refuse(provider_env_override_refused)`), `providers.*` entries MUST be system-lockable, config load errors MUST return `Close(config_unavailable)` (zero fallback to default binaries), child process env MUST use an explicit non-secret allowlist (never full `os.Environ()`), and stdout/stderr exceeding the configured cap (`1 MiB`) MUST return `Close(provider_response_overflow)` rather than silently truncating JSON.
- `HW-KNOB-007` (`decided`): **Locked Transactional Config RMW & Atomic Persistence (`B17/B22`):** Every config mutation MUST acquire the machine config lock, record preimage SHA-256 digests of user + system files, validate the merged effective candidate, re-verify preimages, `fsync` the temp file in the target directory, and atomically `rename` — NEVER deleting the destination before rename. Credential store state MUST have a single authoritative representation (eliminating `environments.credential_store` vs `runtimes.*.credential_store` mirror desync). Reload failures in `agentapi` MUST return `Unavailable`, NEVER falling back to stale in-memory config. `ShowEnv` MUST separate `configured`, `effective`, and `installed_posture` reads.
- `HW-KNOB-008` (`decided`): **Unified 4-Harness Alias & Catalog Normalization (`B8`):** `haligward` and `haligward-configurator` MUST normalize aliases (`agy -> antigravity`, `claude -> claude_code`, `codex -> codex_cli`, `kimi -> kimi_code`) through one core table BEFORE `KnobAddress` construction across all knobs including `native_home`, `credential_store`, `isolation`, and `runtimes`.
- `HW-KNOB-009` (`decided`): **Bounded `agentquery` DSL Subset (`B18`):** `haligward-shell` MUST preserve the `CONF-006` wire contract (`guide()`, `schema()`, `op(k=v, ...) { fields }`, `;` statement lists, `--format compact|json`, `--dry-run`, `--confirm`) in a bounded parser (`<= 750` LOC) while rejecting duplicate named arguments (`Refuse(duplicate_argument)`), unifying positional/named argument normalization, and truthfully reporting non-transactional multi-statement batch behavior and exact idempotency metadata.
- `HW-KNOB-010` (`decided`): **Hashed Profile Cache Keys & Single Native Signature Binding (`B13/B14`):** Profile repository cache directories MUST be keyed by domain-separated `SHA-256("hw-repo-cache-v1:" || canonical(SourceId))` with origin-URL verification on every read (eliminating `_`-replacement/truncation collisions). All commit/tag verification MUST flow through `haligward-core::source_trust` with strict immutable tag-to-commit binding.

## 3. State Machine, Three-Valued Verdict Semantics & Data Model
- **Transactional Edit State Machine:**
  `ParseTypedAddressAndValue -> LoadEffectiveSnapshot(User, System, VerifySystemTrust) -> CheckConfigParent -> CheckLockPathReadOnly(O_RDONLY) -> PrepareAndValidateChain(Locks, HardenedFloor, MonotonePromote, Candidate, CatalogReplay) -> [DryRun: ReturnPlan | Apply: EnsurePrivateParent -> CheckConfigParent(Strict) -> AcquireConfigLock(O_RDWR|O_CREAT+flock) -> ReloadAndRecomputeOnInitialDrift -> FinalPreimageRecheck(Else config_preimage_changed) -> PublishCatalogAndConfig(FsyncTemp -> AtomicRename -> SyncDir) -> ReturnMergedEffective]`
- **Typed `KnobAddress` Algebraic Model:**
  ```rust
  pub enum ProfileSel { Default, Named(ProfileId) }
  pub enum KnobAddress {
      SourceSignersAll,
      SourceSignersFor { source: SourceId },
      RequireSourceSigners,
      AllowedSources,
      SecurityPosture,
      CurrentProfile,
      McpPackageAllowlist,
      PassableEnvNames,
      OverlaysAllowed,
      Overlays { profile: ProfileId },
      Permissions { profile: ProfileId },
      Isolation { profile: ProfileSel, harness: Harness },
      CredentialStoreDefault { harness: Harness },
      CredentialStoreProfile { profile: ProfileId, harness: Harness },
      NativeHome { harness: Harness },
      Provider { role: ProviderRole },
      Attachment { slot: String },
      Preset { name: PresetName },
      Runtime { harness: Harness },
      StartupVerification,
  }
  ```
- **Monotone Schema Invariant:** Each `KnobAddress` exposes `fn min_schema(&self) -> u16`; every mutation sets `schema' = max(current_schema, knob.min_schema())`. Supported read carriers: `{1, 2, 3, 5, 7, 11, 12}`; single normalized write carrier: `12` (or higher explicit schema revision).

## 4. Wire / CLI / Config / Registry Contract & Deterministic Refusal Codes
- **Configurator Mutations (`haligward-configurator m`):**
  - Explicit structured ops: `set_source_signers(source="<SourceId>", signers=[...])`, `unset_source_signer(source="<SourceId>")`, `get_source_signers(source="<SourceId>")`.
  - Typed path-array form: `set_env(path=["source_signers","github.com/org/repo"], value=[...])` and `set_env(path=["isolation","*","codex_cli"], value="isolated")`.
  - Backward-compatible string form: `set_env(knob="source_signers.github.com/org/repo", value=[...])` MUST parse everything after `source_signers.` as one atomic `SourceId` (zero dot splitting inside host/repo!). Ambiguous dotted profile selectors MUST use `path=[...]` or dedicated typed ops and MUST fail closed with `ambiguous_knob_address` rather than silently corrupting nesting.
- **Read Separation (`haligward-configurator q`):**
  - `env_configured(knob|path)`: exact user-configured value (`Present(v)` or `Absent`).
  - `env_effective(knob|path)`: post-system-overlay + hardened-floor effective value.
  - `permissions_posture()`: installed current-profile permissions posture (explicitly distinct from configured `permissions` map).
- **Deterministic Refusal & Closure Codes:**
  - `invalid_source_identity` (`Refuse`), `ambiguous_knob_address` (`Refuse`), `unknown_knob` (`Refuse`), `invalid_knob_value` (`Refuse`), `duplicate_argument` (`Refuse`), `locked_by_system` (`Refuse`), `hardened_floor_violation` (`Refuse`), `provider_env_override_refused` (`Refuse`), `policy_path_untrusted` (`Close`), `config_unavailable` (`Close`), `config_preimage_changed` (`Close`), `provider_response_overflow` (`Close`).

## 5. Honest Threat Model, Security & Access Control Invariants
- **System Lock Tampering & Env Downgrade (`B10`):** Under hardened posture, an unprivileged local attacker controlling environment variables (`HALIGWARD_SYSTEM_CONFIG`) MUST NOT be able to redirect system policy loading or weaken admin locks. Unreadable or group/world-writable `/etc/haligward/config.json` MUST return `Close(policy_path_untrusted)`, never "absent".
- **Legacy Hardening Bypass (`B11`):** A legacy `schema_version: 1` user file MUST NOT bypass a system-locked `security_posture: hardened` policy, and explicit `require_source_signers: false` MUST be rejected (`hardened_floor_violation`) under hardened posture.
- **Provider Hijacking & Secret Leakage (`B12`):** Hardened builds reject `HALIGWARD_*_PROVIDER` overrides, scrub child env to an explicit non-secret allowlist, and close on config load errors or response overflow (>1 MiB).
- **Cache-Key Squatting (`B13`) & Tag Substitution (`B14`):** Domain-separated SHA-256 cache keys + origin verification defeat `a_b/c` vs `a/b_c` collisions; local tag-object-to-commit verification defeats mutable tag substitution.
- **Concurrent Writer Corruption (`B17`):** Lock + preimage SHA-256 + `fsync` + atomic rename (no delete-first fallback) eliminates lost updates and missing-config windows.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- **Executable Conformance Suite:** `CONF-013` (extending `CONF-005`, `CONF-006`, `CONF-007`, `CONF-009`) MUST verify positive and negative vectors for EVERY defect in `B1–B19` and `B22`:
  1. `source_signers.github.com/example/repo` roundtrip on `set_env`, `ShowEnv`, `UnsetEnv`, and `set_source_signers`/`unset_source_signer` (`B1/B1a/B1b`).
  2. `schema_version: 12` preserved under `credential_store` / `runtimes` edits (`B2`), system file v12 accepted (`B3`), waiver `hash_version` accepted on v11/v12 (`B9`).
  3. Dotted profile IDs `team.prod` on `permissions`/`overlays`/`isolation`/`credential_store` (`B4`) and unlocked `isolation.*.codex_cli` (`B5`).
  4. Strict type rejections (`"2024"` string preserved, `enabled="banana"` refused, dup JSON keys refused) and `--dry-run` parity (`B6/B7/B18`).
  5. Unified 4-harness alias normalization (`agy/claude/codex/kimi`) and `disabled_harness_no_effect` (`B8`).
  6. Hardened lock dominance over `HALIGWARD_SYSTEM_CONFIG`, stat errors, `schema_version: 1`, `require_source_signers: false`, and `HALIGWARD_*_PROVIDER` (`B10/B11/B12`).
  7. Concurrent writer conflict detection (`config_preimage_changed`), cache-key collision resistance (`a_b/c` vs `a/b_c`), and immutable tag-to-commit binding (`B13/B14/B17`).

---

### SPEC-023: Legacy Curator Manifest Normalization, Strict Inert Materialization (0o600), and Unified providers.skill_runtime (skill-runtime/v1) (HW-SKILL-001..006, HW-PROV-010..012, HW-CORE-011..012)

- **Key:** `SPEC-023` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r5` (`rev_pn2u4aqhgjuyseichmmtzsbkou`)
- **Grounded On:** `SPEC-007`, `SPEC-021`
- **Supports:** `CONF-014`, `CONF-015`, `SPEC-024`

# SPEC-023: Legacy Curator Manifest Normalization, Strict Inert Materialization (`0o600`), and Unified `providers.skill_runtime` (`skill-runtime/v1`) (HW-SKILL-001..006, HW-PROV-010..012, HW-CORE-011..012)

## 1. Abstract, Scope & Non-Goals
This specification amends and extends `SPEC-007` (`providers.*` registry) and `SPEC-021` (`HW-CORE-002`/`HW-CORE-003`) to close three operational and security gaps in Haligward (`relux-works/haligward`) without adding repositories or Cargo crates:
1. **Legacy Curator Manifest Normalization (`haligward-wire`):** Normalize legacy `agent-context.json` (schemas `1..=5`) and `agent-skill.json` / `csk-skill.json` / `agents/runtime.json` (schemas `1..=9`) into a single canonical internal DTO (`Option<SkillRuntimeSpec>`) instead of rejecting declared commands or build/runtime roots blindly at parse time.
2. **Strict Inert Materialization (`0o600` Invariant):** Close the `scripts/` `0o700` loophole where Git `100755` executable bits leaked into `0o700` files inside inert managed harness homes. In inert mode, EVERY materialized skill file MUST be `0o600` (non-executable) and declared `runtime_roots`, `build_roots`, and script command targets MUST be hard-withheld from harness skill projections.
3. **Unified Opt-In `providers.skill_runtime` Seam (`skill-runtime/v1`):** Add a sixth closed `ProviderRole::SkillRuntime` (`config`: `providers.skill_runtime`, env: `HALIGWARD_SKILL_RUNTIME`, default executable: `haligward-skill-runtime`) governed by a `#![no_std]` Lean 4 verified admission and capability FSM (`haligward-core` + `lean/HaligwardCore`) with a Phase-1 `#![forbid(unsafe_code)]` builtin `script-worker-v1` runner (`python3-v1`, `sh-v1`) and a typed Phase-2 extension hook (`go-v1`, `cargo-v1`) refused until advertised.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Strictly Out-of-Scope Boundaries:**
- **External Sandboxed Skill Runners:** Kernel-level sandboxed runners (e.g. Linux Landlock/netns/cgroup or macOS sandbox providers speaking `skill-runtime/v1`, or drop-in test mocks such as `figaruntime`) are strictly out of scope for `haligward-core` and are integrated solely over the abstract `providers.skill_runtime` CLI contract.
- **Multi-Ecosystem Compilers & Banned Toolchains:** Porting legacy `godriver`, `rustsource`, `swiftpm`, `npm`, `pnpm`, `yarn`, `node`, `buildcache`, `closuregraph`, `closureexec`, `runtimestore`, or hidden pre-CLI worker dispatch modes into `haligward` / `haligward-configurator` remains permanently forbidden (`HW-CORE-002`).
- **Phase-2 Compilation Execution:** Executing `go-v1` or `cargo-v1` builds is deferred to Phase-2 external providers; Phase-1 only types their closed identifiers and proves fail-closed refusal until advertised.

## 2. Terminology & Numbered Rule Inventory
- `HW-SKILL-001` (`decided`): **Canonical Legacy Manifest Normalization:** `haligward-wire` MUST parse `agent-context.json` (`1..=5`, normalizing empty `codex_settings: {}` into absence while rejecting v1 presence or non-empty values; validating `weights` keys, `requires.skills.<name>.{mode,commands,files,capabilities}`, and `commands <-> mode=runtime` coupling) and `agent-skill.json` > `csk-skill.json` > `agents/runtime.json` (`1..=9`, schema-banded per legacy grammar with optional `name`/`version`/`description` extensions, `capabilities`, `runtime_roots`, `build_roots`, `build_repositories`, `commands`, and `dependencies`) into a single canonical `SkillRuntimeSpec` without failing `1284` at parse time.
- `HW-SKILL-002` (`decided`): **Inert Admission & Structured Command Diagnostics (Amends `HW-CORE-003`):** Installing a profile or skill MUST NOT acquire implicit execution, compilation, or `PATH`-shim authority. When `providers.skill_runtime` is NOT configured (opt-in `ObservationKind::Absent`): (a) a consumer explicitly requesting `mode: "runtime"` or non-empty `requires.skills.<name>.commands` MUST return `Refuse(unsupported_executable_skill)` (`0x0504` / `1284`). When `providers.skill_runtime` IS configured or explicitly overridden (cross-ref `SPEC-007`), operational provider failures (`ProviderNotFound`, `ProviderTimeout`, `ProviderExecFailed`) MUST return their explicit diagnostic mapped to `Close(evidence_unavailable)` (`0x060B` / `1547`), never conflated with opt-in `Absent` refusal. (b) a consumer using `mode: "context"` or `mode: "full"` MUST install documentation/context cleanly, hard-withhold `runtime_roots ∪ build_roots ∪ declared script command paths`, and emit structured `skill_commands` diagnostics (`skill`, `command`, `kind`, optional `binary`/`driver`/`interpreter`, `status: "not_requested" | "external_path_expected"`).
- `HW-SKILL-003` (`decided`): **Zero-Execute Inert Materialization (`0o600`):** In inert mode, `haligward-shell` MUST materialize EVERY skill file with mode `0o600` (`check_inert_file_mode` forbidding `INERT_MODE_FORBIDDEN_MASK = 0x0E5B`: setuid `0x800`, setgid `0x400`, sticky `0x200`, group/other write `0x012`, and ALL execute bits `0x049`) regardless of Git `100755` provenance in `lock.skill_integrity`. Out-of-band `+x` changes on managed inert skill files MUST be flagged as drift. `skill.script_missing_shebang` and `skill.script_not_executable` MUST be emitted as `"warn"` rather than `"error"` so inert authors are not coerced into committing `+x`.
- `HW-SKILL-004` (`decided`): **Withheld-Root Hard Exclusion:** `SkillFilter::select` MUST treat `SkillRuntimeSpec.withheld` (`runtime_roots ∪ build_roots ∪ script command paths`) as a hard exclusion that neither producer nor consumer `include` globs MAY resurrect.
- `HW-SKILL-005` (`decided`): **Lock Compatibility (`allow_exec`):** Reading existing or new `context-lock` files MUST remain schema-v6 compatible (`allow_exec: bool` on member manifest validation); runtime authority MUST be re-verified at execution time, never trusted from cached lock metadata.
- `HW-SKILL-006` (`decided`): **Clean Strip Boundary:** `haligward-wire`, `haligward-core`, `haligward-shell`, `haligward-cli`, and `haligward-configurator` MUST remove legacy `script_worker` `COMPAT_EXCEPTIONS` entries and introduce zero `STRIPPED_NAMES` regressions while remaining strictly inside `HW-CORE-002` LOC ceilings (`SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`).
- `HW-PROV-010` (`decided`): **Sixth Closed Provider Role (`providers.skill_runtime`) — Opt-In Resolution (Amends `SPEC-007` `HW-PROV-002`):** `ProviderRole` MUST be a closed 6-variant enum adding `SkillRuntime` (config key: `skill_runtime`, env override: `HALIGWARD_SKILL_RUNTIME`, default executable: `haligward-skill-runtime`). Unlike the other 5 provider roles, `skill_runtime` MUST be strictly **opt-in**: if `providers.skill_runtime` is absent from config and no explicit/env override is set, handshake observation MUST be `Absent` (never auto-activating merely because a binary exists on `PATH`). Under `security_posture: hardened`, `HALIGWARD_SKILL_RUNTIME` env override MUST return `Refuse(provider_env_override_refused)`.
- `HW-PROV-011` (`decided`): **`skill-runtime/v1` Wire Protocol & Phase-1 `script-worker-v1` Enforcement:** Providers speaking `skill-runtime/v1` MUST implement one-shot argv ops `capabilities`, `check`, and `exec` over bounded JSON stdin/stdout (`protocol: "skill-runtime/v1"`, `deny_unknown_fields`, response `<= 1 MiB`, `max_output_bytes` in `1..=131072` so `6 * max_output_bytes + 4096 <= 1 MiB`, `timeout_seconds` in `1..=300` strictly `< provider_timeout_seconds`). Builtin Phase-1 runner `haligward-skill-runtime` (compiled as a separate binary target inside `crates/haligward-shell`, NOT a hidden mode of `haligward`) MUST enforce: argv-only execution (`Command::new(interpreter_path)` for operator-bound `python3-v1` or `sh-v1`, NEVER `sh -c`), `env_clear()` + fixed safe base + allowlisted `capabilities.env_read` (refusing `LD_*`, `DYLD_*`, `HALIGWARD_*`, `PYTHON*`, `PATH`), canonical `cwd` and `script` confinement + `script_sha256` verification, process-group `SIGKILL` on timeout/overflow with ZERO partial output leaked, and honest advertisement `enforces: ["env_read", "secrets"]`, `attests: {env_clear: true, cwd_confined: true, argv_only: true}`.
- `HW-PROV-012` (`decided`): **Typed Phase-2 Extension Hook (`go-v1`, `cargo-v1`):** Wire mode enum `SkillMode` MUST be closed to `{"script-worker-v1", "go-v1", "cargo-v1"}` (rejecting `npm-v1`, `swift-v1`, `node-v1`, etc.). Core `SkillRuntimeMode` maps to support bits `{ScriptV1: 0x1, BuildGoV1: 0x2, BuildCargoV1: 0x4}`. Phase-1 builtin runner advertises `drivers: []` (`advertised = 0x1`), so `BuildGoV1`/`BuildCargoV1` return `Refuse(unsupported_executable_skill)` until an external provider advertises bit `0x2`/`0x4` with zero core/Lean changes.
- `HW-CORE-011` (`decided`): **Core Skill Admission FSM (`evaluate_skill_admission`):** `haligward-core` MUST implement `evaluate_skill_admission(mode, handshake, advertised, source_verified) -> Result<(), CoreError>`: `Inert` always returns `Ok(())`; non-inert modes MUST require `handshake == Present` (`Absent -> Refuse(unsupported_executable_skill)`, `Unavailable -> Close(evidence_unavailable)`), `advertised <= 0x0007` (`> 0x0007 -> Close(evidence_unavailable)`), `(advertised & support_bit(mode)) != 0` (`0 -> Refuse(unsupported_executable_skill)`), and `source_verified == true` (`false -> Refuse(signer_not_authorized)`). Exec-time callers MUST re-run handshake + admission on every invocation using a shell-private `BoundSkillRuntimeRequest` constructed inside the locked-member path directly from freshly verified granting-consumer and selected-skill `VerifiedObjectProof` receipts (`gitops::verify_git_object_trust`), staged script digest, command, and capabilities — never accepting a bare unauthenticated `bool`.
- `HW-CORE-012` (`decided`): **Core Capability, Exec Bounds & Inert Mode FSM (`evaluate_skill_capability`, `check_inert_file_mode`):** `evaluate_skill_capability(set, req)` MUST enforce `1 <= timeout_seconds <= 300`, `timeout_seconds < provider_timeout_seconds`, `1 <= max_output_bytes <= 0x0002_0000`, `req.isolated == true`, and for each of the 5 capability bits `{0x01 env_read, 0x02 secrets, 0x04 exec, 0x08 network, 0x10 filesystem}`, either `(declared & bit) != 0` OR `(enforceable & bit) != 0` (otherwise `Refuse(skill_capability_denied)` `0x0509` or `Refuse(skill_exec_bounds_exceeded)` `0x050A`). `check_inert_file_mode(mode)` MUST refuse any mode with `(mode & 0x0E5B) != 0` (`Refuse(unsupported_executable_skill)`).
## 3. State Machine, Core Data Model & Three-Valued Verdict Semantics
- **Admission & Execution State Machine:**
  `ParseManifest(Wire) -> BindTree(Wire) -> EvaluateSourceTrust(Core) -> ProbeSkillRuntimeHandshake(Shell, Opt-In) -> EvaluateSkillAdmission(Core) -> [Inert: Materialize 0o600 + Withhold + CommandDiag] | [Exec: EvaluateSkillCapability(Core) -> ExecuteSkillRuntimeV1(Shell)]`
- **Core Constants & Types (`crates/haligward-core/src/types.rs`):**
  - `ProviderRole` (6th closed variant): `SkillRuntime`.
  - `CoreError` (42 -> 44 variants): `SkillCapabilityDenied` (`0x0509` / `1289`, `Refuse`), `SkillExecBoundsExceeded` (`0x050A` / `1290`, `Refuse`).
  - `SKILL_CAP_ALL_MASK: u32 = 0x001F` (`0x01` env_read | `0x02` secrets | `0x04` exec | `0x08` network | `0x10` filesystem).
  - `SKILL_SUPPORT_ALL_MASK: u32 = 0x0007` (`0x1` ScriptV1 | `0x2` BuildGoV1 | `0x4` BuildCargoV1).
  - `MAX_SKILL_OUTPUT_BYTES: u32 = 0x0002_0000` (128 KiB; satisfies `6 * 0x0002_0000 + 0x1000 <= MAX_PROVIDER_RESPONSE_BYTES`).
  - `INERT_MODE_FORBIDDEN_MASK: u32 = 0x0E5B` (setuid `0x800` | setgid `0x400` | sticky `0x200` | owner-x `0x040` | group-w `0x010` | group-x `0x008` | other-w `0x002` | other-x `0x001`).
  - `SkillRuntimeMode ::= Inert | ScriptV1 | BuildGoV1 | BuildCargoV1`.
  - `SkillCapabilitySet { declared: u32, enforceable: u32 }`.
  - `SkillExecRequest { timeout_seconds: u32, provider_timeout_seconds: u32, max_output_bytes: u32, isolated: bool }`.
- **Canonical Wire DTO (`crates/haligward-wire/src/skill.rs`):**
  - `ManifestSource ::= AgentSkill | LegacyCsk | RuntimeJson | Absent`.
  - `SkillInstallMode ::= Context | Full | Runtime` (absent defaults to `Full`).
  - `SkillRuntimeSpec { schema: u8, source: ManifestSource, name: Option<ProfileId>, version: Option<String>, files: FileSelection, capabilities: Option<SkillCapabilities>, commands: Vec<SkillCommandSpec>, dependency_commands: Vec<SkillCommandSpec>, withheld: Vec<RepoRelPath> }`.
  - `CommandDiag { skill, command, kind, binary?, driver?, interpreter?, status: "not_requested" | "external_path_expected" }`.

## 4. Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Config (`config.json` v12, no schema bump):**
  - `providers.skill_runtime`: standard provider entry (`executable`, `args`, `timeout_seconds` `1..=300`, `env`, `enabled`, `deny_unknown_fields`); lockable via `locked: ["providers.skill_runtime"]`.
  - `script_interpreters`: closed interpreter keys `{"python3-v1", "sh-v1"}` mapping to operator-pinned absolute canonical regular executable paths.
- **`skill-runtime/v1` Wire Protocol (JSON stdin/stdout, one-shot argv op):**
  - `capabilities`: returns `{protocol: "skill-runtime/v1", provider, policies, drivers, interpreters, enforces, attests: {env_clear, cwd_confined, argv_only}, limits: {max_timeout_seconds, max_output_bytes}}`.
  - `check`: dry validation of mode/interpreter/script/digest/capabilities/bounds without spawning child processes.
  - `exec`: executes `{mode, interpreter, interpreter_path, skill_root, script, script_sha256, args, cwd, project_root, env, capabilities, timeout_seconds, max_output_bytes}` -> `{protocol: "skill-runtime/v1", exit_code, signal, timed_out, stdout, stderr, duration_ms}` OR `{protocol: "skill-runtime/v1", error: {code, message}}`.
- **CLI Surface:**
  - `haligward profile install|sync`: admits legacy v1..9 manifests in inert mode, materializes strictly `0o600`, emits `skill_commands` array in JSON output, refuses `mode: "runtime"` without enabled `providers.skill_runtime` with `1284`.
  - `haligward skill check|exec` & `haligward doctor`: supports 6th provider role `skill_runtime` (opt-in: absent reports clean inert status rather than unhealthy).
- **Refusal & Closure Codes (`REG-001` extension):**
  - `skill_capability_denied` (`0x0509` / `1289`, `Refuse`), `skill_exec_bounds_exceeded` (`0x050A` / `1290`, `Refuse`), `unsupported_executable_skill` (`0x0504` / `1284`, `Refuse`), `evidence_unavailable` (`0x060B` / `1547`, `Close`), `signer_not_authorized` (`0x0303` / `771`, `Refuse`), `provider_timeout_out_of_bounds` (`0x0606` / `1542`, `Refuse`).

## 5. Honest Threat Model, Security & Access Control Invariants
- **What Lean 4 Proves (`T1..T6` + `SkillSupportMask`, `0 sorry`, `{propext, Classical.choice, Quot.sound}` only):** All 6 obligations are proved as explicit conjunct clauses of manifest-gated parent theorems in `HaligwardCore.Proofs` (`FSPEC-001` `HW-FCORE-059..063`) and independently asserted as compile-time propositions in `HaligwardCore.CheckAxioms` (`CONF-014` `M9`):
  - `T1..T3` (`HW-FCORE-059`, `HaligwardCore.Proofs.skill_admission_sound`): opt-in default (`Absent`) refuses all non-inert modes, `Unavailable` closes, `Inert` always admits (`T1`); admitted non-inert modes require `Present`, valid `SkillSupportMask <= 0x7`, matching support bit, and `source_verified == true` (`T2`); `BuildGoV1`/`BuildCargoV1` refused unless bits `0x2`/`0x4` advertised with positive control `adv = 0x2` (`T3`).
  - `T4..T5` (`HW-FCORE-060`, `HaligwardCore.Proofs.skill_capability_undeclared_enforced`): every bit in `{0x01, 0x02, 0x04, 0x08, 0x10}` MUST be declared OR enforceably denied with `isolated == true` (`T4`); `1 <= timeout <= 300`, `timeout < provider_timeout`, `1 <= max_output_bytes <= 0x0002_0000`, and `6 * MAX_SKILL_OUTPUT_BYTES + 0x1000 <= MAX_PROVIDER_RESPONSE_BYTES` (`T5`).
  - `T6` (`HW-FCORE-061`, `HaligwardCore.Proofs.inert_file_mode_sound`): `check_inert_file_mode` forbids all 8 bits of `0x0E5B`.
  - `HW-FCORE-062..063` (`HaligwardCore.Proofs.skill_support_mask_parse_iff`): `parse_skill_support_mask` / `skill_support_mask_bits` round-trip over `<= 0x0007`.
- **Honest Enforcement Limitation (`#![forbid(unsafe_code)]`):** Because the workspace forbids `unsafe` (including `Command::pre_exec`), the builtin Phase-1 `haligward-skill-runtime` cannot apply kernel network/filesystem/exec sandboxing and honestly advertises `enforces: ["env_read", "secrets"]`. Consequently, fail-closed `evaluate_skill_capability` refuses skills requesting restricted/denied `network`, `exec`, or `filesystem` unless an external sandboxed `skill-runtime/v1` provider advertising those enforcement bits is configured.
- **Residual TCB Boundaries:** OS filesystem TOCTOU between script SHA-256 verification and interpreter `execve`, and correctness of external `skill-runtime/v1` providers.

## 6. Conformance Matrix, Vector Suites & Mutation/Race Gates
- **Executable Suite:** `CONF-014` (`TOOL-006`) + `CONF-013` Gate 4 verify:
  1. `rust-test proof`: `lake build` + `CheckAxioms.lean` (`0 sorry`, standard axioms only, `T1..T6` registered).
  2. `rust-test lint`: `cargo clippy --workspace --all-targets -- -D warnings`, `#![forbid(unsafe_code)]`, `haligward-core --no-default-features`.
  3. `rust-test test`: `haligward-core-tests`, `haligward-wire`, `haligward-shell` (`profile_homes`, `config_providers_api`, real black-box `e2e_cli`), `haligward-cli`, `haligward-conformance` (`CONF-013` + `CONF-014` + `figaruntime` drop-in mock + Gate 4 LOC ceilings (`SPEC-027` `HW-VREPO-008`) & `strip-boundary == 0`).
  4. `rust-test security`: `cargo audit` (0) + `cargo deny --locked` (0).

---

### SPEC-024: Curator Parity Restoration (P0-1..P0-4, P1-1..P1-10, P2), Built-In Managed-Home Seeds & MCP Native Writers, Compose E2 Byte-Identity, and Gate 4 Test-LOC Amendment (HW-PARITY-001..008)

- **Key:** `SPEC-024` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r7` (`rev_4j7kl6iellvuipumsxnh4gesl4`)
- **Grounded On:** `SPEC-021`, `SPEC-023`
- **Supports:** `CONF-015`, `SPEC-025`

# SPEC-024: Curator Parity Restoration (P0-1..P0-4, P1-1..P1-10, P2), Built-In Managed-Home Seeds & MCP Native Writers, Compose E2 Byte-Identity, and Gate 4 Test-LOC Amendment (HW-PARITY-001..008)

## 1. Abstract, Scope & Non-Goals
This specification amends `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-021`, and `SPEC-023` to close all P0, P1, and key P2 behavioral and security parity regressions identified between Go Curator and Rust Haligward (`relux-works/haligward`) while preserving zero new repositories, zero new Cargo crates, `#![forbid(unsafe_code)]`, Lean 4 `0 sorry` formal guarantees, and strict production LOC ceilings (`<= 20,930`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Explicitly Out-of-Scope / Superseded Legacy Surfaces (`HW-PARITY-008`):**
- **Native-Home Activation (`switch`, `--takeover`, `env unmanage --restore-backups`, `native_home` mutation):** Explicitly out of scope for Rust Haligward (`SPEC-021`); Haligward manages isolated profile homes only, avoiding native-home takeover/restore attack surfaces.
- **Deleted `SPEC-004`/`SPEC-005`/`SPEC-006` Legacy Surfaces:** `envsnapshot`, `projectcontext`, `projectmcp`, `Skillfile` / `.csk-install` / `devsub`, multi-ecosystem builders (`godriver`/`rustsource`/`swiftpm`/`npm`/`pnpm`/`yarn`/`node`), `system-prompt`/`referenced` compose forms, registry audit clients, and non-catalog harnesses (`muse`/`opencode`/`pi`/`cursor`/`gemini`/`windsurf`) remain permanently deleted per `SPEC-021` `HW-CORE-002`, superseding contradictory legacy prose in `SPEC-004`/`SPEC-005`/`SPEC-006`.
- **External Providers:** Optional overrides (`providers.runtime_provider` `managed_spec`, `providers.session_host`, `providers.skill_runtime`) remain strictly out of scope behind their abstract `providers.*` CLI contracts.

## 2. Terminology & Numbered Rule Inventory
- `HW-PARITY-001` (`decided`): **Managed-Home Credential Passthrough & Harness Seeds (`P0-1`):** `haligward-shell::homes` MUST provision launchable managed homes for all 4 catalog harnesses using a built-in table (optionally overridden by `providers.runtime_provider` `managed_spec` when configured):
  - `antigravity`: symlink `antigravity-cli/antigravity-oauth-token` (NEVER copy!) when present in native home, plus launch env `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`.
  - `kimi_code`: symlink credentials/config (`credentials`, `config.toml`, `region`, `device_id`) from native home when present (NEVER copy!).
  - `codex_cli`: Seed C (`config.toml` stripped of `[mcp_servers]` and trust tables, preserving unrelated non-secret settings), symlink `auth.json` when file-backed credential store applies, and emit marker `version: 7` with `codex_seed_record`.
  - `claude_code`: `.claude.json` trust seed (pre-trusting managed/workspace path without onboarding prompt) + `claude-seed-repair` idempotent recovery on drift/corruption, alongside `settings.json` (`claudeMdExcludes`) and `.claudememory.json`.
  - Credential material MUST be linked strictly via symlink (NEVER copied onto managed-home disk), and the env marker MUST record exact populated `passthrough` and `seeds` entries.
- `HW-PARITY-002` (`decided`): **Compose E2 Security & Byte-Identity (`P0-2`):** `haligward-wire::context` MUST implement pure deterministic `validate_module_bytes` (valid UTF-8, zero `\r`, exactly one trailing `\n`), `applicable_modules(class, harness, is_root, transitive_system_modules)` (filtering by `module.environments` and blocking non-root `class: "system"` modules unless `environments.transitive_system_modules` explicitly allows them), and `chapter_part` (`"---\n\n## Context: <name> <version>\n"`). `haligward-shell::profiles` and `homes` MUST render per-harness monolithic documents (`BTreeMap<Harness, Vec<u8>>`) matching Go `contextmaterialize` byte-for-byte.
- `HW-PARITY-003` (`decided`): **Permissive Non-SSH Signature Skip & Explicit Format Refusal (`P0-3`):** In `gitops::verify_git_object_trust`, when `posture == Posture::Permissive && !require_signers && trusted_signers.is_empty()`, signature parsing MUST be skipped completely so PGP/x509 commits/tags (e.g. GitHub web UI merges) install cleanly. When signature verification IS active (`Hardened`, `require_signers`, or non-empty `trusted_signers`), any non-SSH signature (`PGP`/`x509`) MUST fail closed with explicit code `unsupported_signature_format` (`Close`).
- `HW-PARITY-004` (`decided`): **Zero Silent No-Op Config Knobs & Enforced `audit.revocations` (`P0-4`):** `validate_config` MUST fail closed (`invalid_knob_value` / `unknown_field`) on active unsupported knobs (`audit_registries` non-empty, `disable_builtin_registries: true`, `audit.source_policy` non-empty, `execution` non-empty, `script_diagnostics_dir` non-empty, non-empty `projects`) while preserving legacy empty containers and `d617` redacted fields (`build_ssh`/`build_https`/`extensions`). `profiles.rs` (`visit()`, `skill()`, `mcp()`) MUST enforce `audit.revocations` content-hash and commit blocking, refusing any matching package before publication.
- `HW-PARITY-005` (`decided`): **Built-In MCP Native Writers & Security Audit S4 (`P1-1`):** `haligward-shell` MUST support `requires.mcp` out of the box via built-in native writers for all 4 harnesses (`claude_code`: `.agent-context/mcp/claude_code.json`, `codex_cli`: `curator-mcp.config.toml`, `antigravity`: `config/mcp_config.json`, `kimi_code`: `mcp.json`) with protected ownership records (`mcp-native-v1/ownership/<sha256>.json`), enforcing `environments.mcp_package_allowlist`, `environments.passable_env_names`, and Security Audit S4 `FORBIDDEN_MCP_ENV_NAMES` (blocking `PATH`, `HOME`, `TMPDIR`, `IFS`, `ENV`, `BASH_ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `LD_*`, `DYLD_*`, `HALIGWARD_*`, `ARCHON_*`, `CURATOR_*`, `PYTHON*`, `NODE_OPTIONS`, `PERL5*`, `RUBYOPT`, `AWS_*`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GITHUB_TOKEN`, `GH_TOKEN`, etc. unless explicitly safe). Optional provider override remains supported.
- `HW-PARITY-006` (`decided`): **Semver Ranges/`latest`, Permissive Local Profiles, Permissive Empty Allowlist, Weights Diagnostics & `dependencies.skills` (`P1-2`, `P1-3`, `P1-4`, `P1-5`, `P1-10`):**
  - `gitops` MUST resolve semver `range` expressions (e.g. `^1.0.0`, `~1.2`, `>=1.0.0 <2.0.0`, `=1.2.3`) and `latest` against signed/annotated/lightweight SemVer tags and pin the exact resolved commit in `context-lock.json` (`--range` and `requires.*.range` supported).
  - Unsigned local directory profiles (`KindPath`, pinned via `state_sha256` without requiring Git or SSH signers) MUST be admitted ONLY under `security_posture: permissive`, and MUST remain refused under `hardened`.
  - Empty `allowed_sources` (`[]`) MUST permit sources under `permissive` and MUST refuse (`source_not_allowed`) under `hardened`.
  - `Closure::visit` MUST enforce all 4 weights diagnostics (`DiagWeightsNotRoot`, `DiagWeightsDuplicate`, `DiagWeightUnknown`, `DiagWeightConflict`) instead of silent first-visit wins or ignored typos.
  - Non-empty skill `dependencies.skills` MUST be refused explicitly with a clear diagnostic (never silently ignored).
- `HW-PARITY-007` (`decided`): **Marker `v3`/`v7`, Provider-Free `env resolve`, Exit Codes, `--check` & Empty `commands: []` (`P1-7`, `P1-9`, `P2`):**
  - Managed-home markers MUST be written strictly as `version: 3` (or `version: 7` for Codex homes carrying `codex_seed_record`), NEVER `version: 4` (retaining read compat for `1..=4 | 7`).
  - `haligward env resolve` MUST resolve harness env-var names from the built-in 4-harness table (`ANTIGRAVITY_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `KIMI_CODE_HOME`, plus `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` for `antigravity`) without requiring an external `runtime_provider`, and MUST support `--format shell|env|json|compact`.
  - Git/publication/runtime failures MUST exit `3` (`Close`) or `4` (`Refuse`), NEVER exit `2` (usage), and Git failures MUST include sanitized stderr context (secret-free, bounded).
  - `haligward env status --check` and `haligward profile status --check` MUST return non-zero exit code on drift and include `"ok": bool` in JSON.
  - Legacy skill manifests containing empty `"commands": []` MUST NOT trigger false `unsupported_executable_skill` refusal.
- `HW-PARITY-008` (`decided`): **Gate 4 Test-LOC Ceiling Amendment (`SPEC-021` `HW-CORE-002`):** Production LOC ceilings remain strictly unchanged (`haligward-core <= 7,490`, `lean/HaligwardCore <= 3,800`, `haligward-shell <= 9,640`, total owned production `<= 20,930`). The owned Rust test-harness ceiling is intentionally amended from `4,000` to `14,000` (`grand_total <= 34,930`) so full black-box E2E and parity regression suites are maintained with clean readable formatting.

## 3. State Machine & Data Model
- **Compose Pipeline:** `ResolveClosure(weights 4-diag + revocations + semver/latest + KindPath) -> ValidateModuleBytes -> ForEachHarness(Applicable(class, env, transitive_system_modules) -> Header + ChapterPart + Join) -> BuiltInMcpWriter(S4 + allowlist) -> ManagedHomeSeeds(symlinks only + Seed C + Claude trust) -> WriteMarker(v3 | v7)`
- **New/Updated Wire Codes:** `unsupported_signature_format` (`Close`, `CoreError::SignerAlgUnsupported`), `package_revoked` (`Refuse`, `CoreError::HardenedFloorViolation`), `weights_duplicate` / `weight_unknown` / `weight_conflict` (`Refuse`, `CoreError::InvalidKnobValue`), `unsupported_skill_dependency` (`Refuse`, `CoreError::InvalidKnobValue`).

## 4. Wire / CLI / Config Contract
- `haligward env resolve <harness> [--profile <p>] [--workspace <dir>] [--format compact|json|shell|env]`
- `haligward env status [--profile <p>] [--check]` & `haligward profile status [<p>] [--check]`
- `haligward profile install <source> [--range <semver>|latest] ...`
- `haligward profile mcp status|install|repair <profile> [--env <harnesses>] [--dry-run]`
- Exit codes: `0` success, `1` check/drift failure, `2` CLI usage / invalid knob / unknown field, `3` `Close` (missing/unreadable evidence, git transport failure, publication busy/preimage), `4` `Refuse` (policy, trust, revocation, weights conflict, S4 MCP refusal, `path_escape_refused`).

## 5. Honest Threat Model & Security Invariants
- Credential passthrough strictly uses symlinks (validated via `symlink_metadata`, never copying token bytes into managed homes or backups).
- Transitive `class: "system"` prompt injection (`E2`) is blocked by default across all harnesses unless explicitly opted in via `environments.transitive_system_modules`.
- Security Audit S4 (`FORBIDDEN_MCP_ENV_NAMES`) blocks secret/loader env exfiltration in every built-in MCP writer.
- Permissive relaxations (`P0-3` non-SSH skip, `P1-3` unsigned `KindPath`, `P1-4` empty `allowed_sources`) are strictly gated on `Posture::Permissive` and NEVER weaken `Posture::Hardened` (Lean 4 hardened theorems remain 100% intact with `0 sorry`).

## 6. Conformance Matrix
- Verified by `CONF-015` (`TOOL-006`) + updated `CONF-013` (`d617-meta-keeper.json` byte-identical compose render vector + Gate 4 `prod <= 20,930`, `tests <= 14,000`, `grand_total <= 34,930`, `strip-boundary == 0`, Lean 4 `0 sorry`).

---

### SPEC-025: Abstract Seat Attachments (attachment-provider/v1), Launch Env Policy & One-Command Seat Lifecycle (HW-ATT-001..006)

- **Key:** `SPEC-025` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r5` (`rev_npezh54s3tolg36odikv2eydnm`)
- **Grounded On:** `SPEC-007`, `SPEC-024`
- **Supports:** `CONF-016`, `SPEC-026`

# SPEC-025: Abstract Seat Attachments (`attachment-provider/v1`), Launch Environment Policy & One-Command Seat Lifecycle (HW-ATT-001..006)

## 1. Abstract, Scope & Non-Goals
This specification defines:
1. Pluggable **Abstract Seat Attachments** (`attachment-provider/v1`), including the backwards-compatible `attachments` declaration on `launch-spec/v1`, the host attachment registry (`/attachments/<slot>`), bounded subprocess execution, S4/allowlist environment gating, `0o600` key-only JSONL startup logs, degraded banners, and child status exports.
2. **Launch Environment Policy Amendments** (`INC-001`): baseline safe host environment (`PATH` and allowlisted non-secret host vars) in `launch-compile` requests, and credential-store-gated emission of Antigravity's file-token storage override (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE`).
3. **One-Command Seat Lifecycle & Live Doctor Verification**: deterministic `--json` handoff on `haligward up` (including `--dry-run`), ergonomic `--fresh`, `--restart`, and `--attach` switches on `haligward up`, and non-mock `haligward doctor --live` end-to-end verification.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Concrete attachment provider implementations (such as messaging buses, issue/board tools, or identity signers), external runtime providers (`SPEC-007`), and supervised session hosts are strictly out of scope. Haligward MUST reference attachments exclusively by abstract slot identifiers and NEVER hardcode external product names, paths, or binaries.

## 2. Terminology & Numbered Rule Inventory
- `HW-ATT-001` (`decided`): **Abstract Seat Attachment Schema (`launch-spec/v1` Additive Fields):** `LaunchSpec` MUST accept optional backwards-compatible `mode` (`""` | `"interactive"` | `"headless"`), `extra_args` (array of ASCII-control-free strings), and `attachments` (array of at most 16 `SeatAttachment` objects), omitting empty/absent fields so existing 13-field specs keep identical canonical JSON. Each `SeatAttachment` MUST enforce `deny_unknown_fields` with `slot` matching `^[a-z][a-z0-9_-]{0,31}$` (unique across the seat), optional `required` boolean (default `false`), and optional `params` string-to-string map (at most 16 entries, keys matching `^[a-z][a-z0-9_-]{0,31}$`, values `<= 512` bytes with no ASCII control bytes `< 0x20` or `0x7f`).
- `HW-ATT-002` (`decided`): **Host Attachment Registry (`/attachments/<slot>` & CLI):** Machine configuration (`schema_version >= 5`) MUST support `/attachments/<slot>` entries validated with `deny_unknown_fields`: `executable` (absolute path passing provider executable hygiene), optional `args` (`<= 64` NUL-free strings), `allowed_env_keys` (default `[]`, `<= 64` valid env keys), `timeout_seconds` (default `2`, closed range `1..=15`), and `enabled` (default `true`). System policy MAY lock `attachments` or `attachments.<slot>`. CLI MUST expose `haligward attachment list|set|unset|check [SLOT] [--executable PATH] [--args JSON] [--allow-env JSON] [--timeout-seconds N] [--enabled BOOL]`.
- `HW-ATT-003` (`decided`): **Bounded `attachment-provider/v1` Subprocess & Dual Env Gate:** Each probe MUST execute `<executable> <args...>` in its own process group with a clean host environment (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `LANG`, `LC_ALL` only), JSON `AttachmentRequest` on stdin (`protocol`, `op: "prepare"|"check"`, `slot`, `seat`, `profile`, `workspace`, `session_dir`, `params`), stdout capped at `64 KiB`, and hard timeout `timeout_seconds` (`1..=15s`, reaping the process group on timeout or completion). Every returned `env` key MUST pass BOTH `allowed_env_keys` AND Haligward's S4 forbidden-env denylist (`PATH`, `HOME`, `LD_*`, `DYLD_*`, `*_PROXY`, `NPM_CONFIG*`, harness home selectors, manager namespaces, credential keys). Any disallowed key MUST discard all env bindings from that slot and synthesize `status: "unavailable"`, `error.code: "env_key_refused"`. Host failures MUST synthesize closed error codes: `slot_unbound`, `slot_disabled`, `provider_missing`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_json`, `env_key_refused`.
- `HW-ATT-004` (`decided`): **Best-Effort Default, Fail-Closed Required Policy & Secret-Free Observability:**
  - `required: false` (default): seat launch MUST proceed on `degraded` or `unavailable` outcomes.
  - `required: true`: seat launch MUST abort fail-closed on `unavailable` AFTER appending the `startup.log` record.
  - Every non-dry-run seat launch declaring attachments MUST append one `0o600` JSONL line (refusing symlinks on the log path and ancestors) to `sessions/<seat>/startup.log`: `{ts, seat, overall_status, attachments: [{slot, provider, required, status, env_keys, warnings, error, duration_ms}]}`. Raw environment values MUST NEVER be logged — ONLY sorted key names (`env_keys`).
  - Whenever any attachment outcome is `degraded` or `unavailable`, `haligward up` (and before `--attach`) MUST print an unmistakable `[WARN]` banner to stderr naming the seat, slot, status, error/warning code, message, hint (when present), and `startup.log` path.
  - `haligward run` MUST export approved slot env bindings plus `HALIGWARD_ATTACHMENTS_STATUS` (comma-separated `<slot>=<status>[:<code>]` summary) and `HALIGWARD_STARTUP_LOG=<abs-path>` into the launched harness child (with managed-home selectors applied last so attachments can never shadow managed homes).
  - `haligward up` MUST include `startup_attachments` in the JSON payload piped to the session-host provider so the session host may persist `startup_attachments` in `state.json` and surface it in `status`/`guide`/`inspect`/`doctor`.
- `HW-ATT-005` (`decided`): **Launch-Compile Baseline Safe Env & Antigravity Credential-Store Gating (Amends `SPEC-024` `HW-PARITY-007`):**
  - `haligward run` MUST populate `LaunchCompileRequest.env` with baseline safe host environment variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TERM`, `LANG`, `LC_ALL`, plus configured `environments.passable_env_names` filtered by safe-key hygiene) overlaid with managed-home bindings (managed-home selectors winning on collision), so external runtime providers can locate harness binaries across all four catalog harnesses.
  - `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` MUST be emitted for `antigravity` ONLY when its effective `credential_store` is `"file"` OR its effective `isolation` is `"isolated"`, and MUST NEVER be emitted when `credential_store` is `"keychain"` (or shared `"native"`).
- `HW-ATT-006` (`decided`): **One-Command `up` Parity & Ergonomics + Live Doctor Smoke:**
  - `haligward up` MUST always pass `--json` to the configured `session_host` provider (including under `--dry-run`) so structured JSON responses are guaranteed.
  - `haligward up [SEAT|--all] [--fresh] [--restart] [--attach]` MUST forward `--restart` when `--restart` or `--fresh` is requested, mark `fresh: true` / `resume: "new"` in the piped request (clearing non-symlink `sessions/<seat>/runtime.json` when `--fresh` and not `--dry-run`), refuse `--attach` with `--all` or `--dry-run`, and on `--attach` invoke the configured `session_host` `attach --home <home> --execution <seat>` interactively after printing any degraded attachment `[WARN]` banner.
  - `haligward doctor [--harness ID] [--strict] [--live]` MUST include attachment probe summaries (`op: "check"`) and, under `--live`, run real non-mock `env resolve`, `launch-compile`, and `up --dry-run` checks.

## 3. State Machine, Verdict Semantics & Data Model
- **Attachment Probe Lifecycle:** `Declared(slot, required, params) -> LookupRegistry(/attachments/<slot>) -> [slot_unbound | slot_disabled | SpawnBounded(timeout 1..=15s, cap 64 KiB, own PGID)] -> DecodeReply -> DualEnvGate(allowed_env_keys && !S4) -> Outcome(ok | degraded | unavailable) -> AppendStartupLog(0o600, keys_only) -> Gate(required && unavailable => Refuse; else Admit + Banner + ChildEnv)`.
- **Overall Seat Attachment Status:** `"unavailable"` if any slot is `"unavailable"`, else `"degraded"` if any slot is `"degraded"`, else `"ok"`.
- **Verdicts:** `Admit` (all required slots `ok` or `degraded`); `Refuse` (`invalid_knob_value`, `provider_timeout_out_of_bounds`, `invalid_provider_executable`, `path_escape_refused`, or required attachment unavailable); `Close` (`provider_exec_failed`, `provider_timeout`, `provider_not_found`, `provider_invalid_response`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Protocol Identifier:** `attachment-provider/v1` (stdin JSON request, stdout JSON reply `<= 65,536` bytes, exit `0` for valid protocol replies).
- **CLI Surfaces:**
  - `haligward attachment list|set|unset|check [SLOT] [--executable PATH] [--args JSON] [--allow-env JSON] [--timeout-seconds N] [--enabled BOOL]`
  - `haligward up [SEAT|--all] [--fresh] [--restart] [--attach]`
  - `haligward doctor [--harness ID] [--strict] [--live]`
- **Synthesized Host Error Codes:** `slot_unbound`, `slot_disabled`, `provider_missing`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_json`, `env_key_refused`.

## 5. Honest Threat Model & Security Invariants
- **Privilege Escalation via Attachment Env Injection:** A compromised or misconfigured attachment provider could attempt to inject `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PATH`, `HTTP_PROXY`, `NPM_CONFIG_*`, or harness home selectors (`ANTIGRAVITY_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `KIMI_CODE_HOME`). Enforcing BOTH an explicit per-slot `allowed_env_keys` allowlist AND Haligward's unconditional S4 denylist, dropping all bindings from a violating slot, and applying managed-home selectors last guarantees attachments cannot hijack execution or redirect managed homes.
- **Secret Leakage in Startup Logs & Banners:** `sessions/<seat>/startup.log` is created/appended with mode `0o600`, symlink-free checks, and records strictly `env_keys` (key names only), NEVER raw env values.
- **Hung or Runaway Attachment Subprocesses:** Running each probe in its own process group (`setpgid`) with a `1..=15s` hard deadline and `64 KiB` output cap prevents slow or broken external tools from hanging seat startup or exhausting memory.
- **Keychain Auth Breakage on macOS:** Gating `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` strictly on `file` or `isolated` prevents overriding Keychain credentials when `credential_store == "keychain"`.

## 6. Conformance Matrix
| Rule | Verification Target | Executable Suite |
| --- | --- | --- |
| `HW-ATT-001` | `LaunchSpec` `mode`/`extra_args`/`attachments` parity & strict validation (Rust + Go) | `CONF-016-01` |
| `HW-ATT-002` | `/attachments/<slot>` config validation, locks & `haligward attachment` CLI | `CONF-016-02` |
| `HW-ATT-003` | `attachment-provider/v1` runner, dual env gate & all 7 synthesized host errors | `CONF-016-03` |
| `HW-ATT-004` | `required` vs `best_effort`, `0o600` key-only `startup.log`, `[WARN]` banner, child env | `CONF-016-04` |
| `HW-ATT-005` | `launch-compile` baseline `PATH` env & Antigravity `file`/`isolated` vs `keychain` policy | `CONF-016-05` |
| `HW-ATT-006` | `up --dry-run` `--json` parity, `--fresh`/`--restart`/`--attach` & `doctor --live` | `CONF-016-06` |

---

### SPEC-026: Decoupled Push Ingress (attachment-ingress/v1) & Host Attachment Resolution (HW-ATT-007..009)

- **Key:** `SPEC-026` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r5` (`rev_xg5zpbbb3joz5kggymit2r3xny`)
- **Grounded On:** `SPEC-025`
- **Supports:** `CONF-017`

# SPEC-026: Decoupled Push Ingress (`attachment-ingress/v1`) & Host Attachment Resolution (`haligward-attachments-resolved/v1`) (HW-ATT-007..009)

## 1. Abstract, Scope & Non-Goals
This specification extends `SPEC-025` (`attachment-provider/v1`) with product-agnostic push-ingress host authorization and seat attachment resolution:
1. Optional host-configured `ingress_args` on `/attachments/<slot>` (`HW-ATT-007`).
2. Optional boolean `"ingress"` opt-in on `attachment-provider/v1` `prepare` responses (`HW-ATT-008`).
3. Host resolution CLI `haligward attachment resolve --seat <seat> --json` emitting `haligward-attachments-resolved/v1` (`HW-ATT-009`).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Concrete messaging/event daemons, supervised session hosts supervising ingress children, and upstream wire protocols are strictly out of scope. Haligward MUST NEVER hardcode product names, paths, or binaries, and MUST NEVER accept executable paths or argv from attachment providers.

## 2. Terminology & Numbered Rule Inventory
- `HW-ATT-007` (`decided`): **Host-Approved `ingress_args` on `/attachments/<slot>`:** `AttachmentEntry` MUST accept optional `ingress_args: Vec<String>` (default empty, omitted when empty on canonical serialization). Validation MUST enforce at most `16` arguments, each at most `256` bytes, containing zero NUL or ASCII control bytes (`< 0x20` or `0x7f`). CLI MUST expose `haligward attachment set <slot> --ingress-args <JSON-array>` (supporting partial updates on already-registered slots without erasing existing `executable`/`args`/`allowed_env_keys`/`timeout_seconds`/`enabled`), and surface configured `ingress_args` in `haligward attachment list` and `haligward attachment get <slot>`.
- `HW-ATT-008` (`decided`): **Boolean-Only Provider Ingress Opt-In:** `AttachmentResponse` (`attachment-provider/v1`, `deny_unknown_fields`) MUST accept optional `"ingress": bool` (default `false`). Providers MUST NOT supply an executable path or argument vector; any unknown field MUST fail closed with `provider_invalid_json`.
- `HW-ATT-009` (`decided`): **Host Attachment Resolution (`haligward-attachments-resolved/v1`):** `haligward attachment resolve --seat <seat> [--home DIR] [--json]` MUST validate `<seat>`, read `sessions/<seat>/launch.json`, evaluate declared `attachments[]` via host-configured providers (`op: "prepare"`, or `"check"` under `--dry-run`), append `0o600` key-only JSONL to `sessions/<seat>/startup.log` when attachments are declared and not `--dry-run`, enforce `required: true` fail-closed AFTER writing `startup.log`, and emit strict JSON on `stdout`:
  `{"protocol":"haligward-attachments-resolved/v1","seat":"<seat>","startup_attachments":{...},"ingress":[{"slot":"...","provider":"...","executable":"...","args":[...],"env":{...}}]}`.
  An `ingress[]` entry MUST be emitted ONLY when ALL of the following hold: (a) slot status is `"ok"` or `"degraded"`, (b) host `/attachments/<slot>` is enabled and configures non-empty `ingress_args`, and (c) the provider `prepare` reply returned `"ingress": true`. `ingress[i].executable` and `ingress[i].args` MUST come strictly from host config, and `ingress[i].env` MUST contain ONLY validated `allowed_env_keys` (passing the S4 and attachment-boundary denylists) produced by that specific slot. Seats with empty or absent `attachments` MUST exit `0` with `startup_attachments.attachments = []` and `ingress = []`. Degraded `[WARN]` banners MUST print strictly to `stderr`.

## 3. State Machine, Verdict Semantics & Data Model
- **Ingress Eligibility Predicate:** `EmitIngress(slot) <=> status in {ok, degraded} && host.enabled && !host.ingress_args.is_empty() && provider.ingress == true && env_gate_passed(slot)`.
- **Verdicts:** `Admit` (all required slots `ok|degraded` or no attachments declared); `Refuse` (`invalid_knob_value`, `path_escape_refused`, or required slot `unavailable`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Protocol Identifier:** `haligward-attachments-resolved/v1`.
- **CLI Surfaces:** `haligward attachment set <slot> --ingress-args <JSON>`, `haligward attachment list`, `haligward attachment get <slot>`, `haligward attachment resolve --seat <seat> [--home DIR] [--json]`.
- **Refusal Codes:** `invalid_knob_value`, `invalid_provider_executable`, `provider_timeout_out_of_bounds`, `path_escape_refused`, `evidence_unavailable`.

## 5. Honest Threat Model & Security Invariants
- **Untrusted Provider Command Injection:** Providers only emit a boolean opt-in (`"ingress": true`); the executable path and argv (`ingress_args`) originate exclusively from host-authored `/attachments/<slot>` configuration (lockable by system policy). Even a compromised provider cannot redirect ingress execution to an arbitrary binary or inject CLI flags.
- **Cross-Slot Env & Secret Isolation:** `ingress[i].env` is scoped strictly to the validated, non-S4, non-secret bindings produced by slot `i`; any disallowed key synthesizes `env_key_refused`, sets status `unavailable`, drops all env bindings, and omits the slot from `ingress[]`. `startup.log` remains `0o600` key-names-only with value redaction.

## 6. Conformance Matrix
| Rule | Verification Target | Executable Suite |
| --- | --- | --- |
| `HW-ATT-007` | `ingress_args` bounds (<=16, <=256B, no control bytes), partial `attachment set --ingress-args`, `list`/`get` | `CONF-017-01` |
| `HW-ATT-008` | Provider `"ingress": true/false/omitted` & refusal of unknown fields (`executable`/`args`) | `CONF-017-02` |
| `HW-ATT-009` | `attachment resolve --seat --json` schema, 4-way ingress gate, empty/absent seat, `required` abort, `0o600` `startup.log` | `CONF-017-03` |

---

### SPEC-027: Native Offline Profile Repository Validation (`haligward profile validate-repo`), Core-Shell Seam Closure & Gate-4 LOC Amendment (`HW-VREPO-001..008`)

- **Key:** `SPEC-027` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r9` (`rev_ukfqyja2dann7gdh4j2fpp7c54`)
- **Grounded On:** `FSPEC-001`
- **Supports:** `CONF-018`

# SPEC-027: Native Offline Profile Repository Validation (`haligward profile validate-repo`), Core-Shell Seam Closure & Gate-4 LOC Amendment (`HW-VREPO-001..008`)

## 1. Scope & Non-Goals
This specification (`SPEC-027`) defines the native Rust offline profile repository validator (`haligward profile validate-repo <dir> [--json]`) superseding external Python validation scripts, closes the `B10` system-policy override and verified core-to-shell seam gaps between `haligward-core` (`FSPEC-001`) and `haligward-wire`/`haligward-shell`/`haligward-cli`, and amends the Gate-4 owned LOC ceilings (`HW-VREPO-008`, superseding `SPEC-024` `HW-PARITY-008`).

External profile repositories are validated strictly as generic declarative checkouts containing `catalog.json` and `agent-context.json` manifests; Haligward MUST NOT hardcode repository names, operator paths, workstation hostnames, or private identifiers.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

- `HW-VREPO-001` (`decided`): **Offline Bounded Traversal & CLI Exit Contract:** `haligward profile validate-repo <dir> [--json]` MUST run offline with zero network calls and zero `HOME` requirement, traversing `<dir>` read-only via `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` directory-descriptor `openat`/`fstatat` with dev/ino consistency checks (`MAX_DEPTH = 64`, `MAX_ENTRIES = 32,768`, `MAX_FILE_BYTES = 8 MiB`, `MAX_REPO_BYTES = 128 MiB`). It MUST skip `.git` (both directories and worktree `.git` files), refuse symlinks and special files (`repo_symlink_forbidden`), refuse stray generated bytecode/metadata (`__pycache__`, `.pyc`, `.pyo`, `.DS_Store` -> `stray_artifact_forbidden`), and exit strictly `0` (valid), `1` (validation findings), `2` (CLI usage error or duplicate `--json`/`--format`), or `3` (missing/unreadable/symlink root -> `Close` `evidence_unavailable`).
- `HW-VREPO-002` (`decided`): **Catalog Schema & Manifest Parity:** `validate-repo` MUST parse `catalog.json` and every discovered `agent-context.json` / `agent-skill.json` with strict CCJ-1 duplicate-key and depth checks (`json_ccj::parse`). It MUST enforce `catalog.json` schema v1, positive integer budgets with `full_role_target_kb * 1024 < antigravity_hard_cap_bytes`, unique portable directories, exact 1:1 parity between `catalog.json` entries and discovered manifests (`missing_catalog_entry`, `stale_catalog_entry`), and exact match of `name`, `version`, `kind`, `tier` (`lean|full` for roles), and sorted direct `composes` directories.
- `HW-VREPO-003` (`decided`): **Real Antigravity Monolithic Render & Dual-Pin Budgets:** For every role manifest, `validate-repo` MUST resolve the transitive context closure and invoke Haligward's real `render_monolithic_for_harness(..., Harness::Antigravity, ...)` on synthetic lockfiles pinned with BOTH 40-hex and 64-hex commits. It MUST enforce per-kind own-module byte budgets (`own_budget_exceeded`), `rendered_40_bytes <= tier_target` (`pin40_target_exceeded`), `rendered_40_bytes < antigravity_hard_cap_bytes` (`pin40_hard_cap_exceeded`), and `rendered_64_bytes < antigravity_hard_cap_bytes` (`pin64_hard_cap_exceeded`).
- `HW-VREPO-004` (`decided`): **Portable Same-Repo Closure, Weights & Skill Hygiene:** `validate-repo` MUST reject external `git` coordinates on context dependencies and same-repo `git` URLs on skills (`non_portable_same_repo_dep`), forbid `revision`/`tag`/`range` pins on same-repo dependencies (`same_repo_pin_forbidden`), validate closure acyclicity across ALL packages (including non-role layers/capabilities) via `haligward_core::check_closure_budget`, enforce weight integer bounds (`0..=2147483647`), root-only `weights` maps (`non_root_weights`), transitive weight conflict detection (`weight_conflict`), duplicate profile names, and same-repo skill `SkillFilter::check` + frontmatter/manifest name checks.
- `HW-VREPO-005` (`decided`): **Portability, Secret & Hidden-Unicode Scans with Redaction:** `validate-repo` MUST scan `catalog.json` (self-exempting only its top-level `portability` configuration block via exact `RawValue` span stripping), all `README.md` files, all declared context modules, and all referenced `SKILL.md` files against built-in portability, secret-marker, and hidden-Unicode rules plus optional repo-local `catalog.json` `portability.{forbidden_terms,forbidden_patterns}` rules (bounded to <= 64 patterns, <= 1024 B each, 1 MiB compiled regex limit). Output findings and role identifiers MUST redact any control characters or matched secret/portability patterns before printing.
- `HW-VREPO-006` (`decided`): **Unified `B10` System-Policy Loader:** `ConfigStore::load_effective` and `profiles::effective_profile_config` MUST share ONE canonical FD-authenticated (`O_NOFOLLOW | O_NONBLOCK`) loader (`config_store::load_system_policy`) that authenticates fixed compile-time system policy paths via `haligward_core::policy::system_policy_gate` FIRST, derives effective posture via `effective_posture`, and gates any non-empty `HALIGWARD_SYSTEM_CONFIG`/`ARCHON_SYSTEM_CONFIG`/`CURATOR_SYSTEM_CONFIG` override via `evaluate_system_path_override` BEFORE opening the override path.
- `HW-VREPO-007` (`decided`): **Core-to-Shell Seam Fidelity, Linear Publication & Activation Boundary:** Production crates (`haligward-wire`, `haligward-shell`, `haligward-cli`, `haligward-configurator`) MUST consume and persist validated core newtypes (`SupportedConfigSchema`, `HarnessMask`, `SkillCapabilitySet`, `SkillSupportMask`), mint shell-private non-`Copy` `PublicationAdmission` only after guarded recovery, staging, MCP initial-preimage verification, and collision checks complete, and consume linear `StagedPublication` (`commit_staged_publication`) ONLY AFTER all per-target preimage checks, backups, and `rename_entry_noreplace` swaps succeed right before durable `.publication.json` `committed: true` replacement + `sync_dir` (documenting and testing the indeterminate durability interval if `sync_dir` fails after journal rename, where recovery may observe `committed: true`). CLI activation (`haligward profile use`) is a separate post-publication operation updating both `<home>/current` (regular file) and `environments.current_profile` in machine config with explicit compensation on API failure. All 63 `FSPEC-001` functions MUST pass `rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam` with zero uncalled direct proofs and zero unproven called core functions.
- `HW-VREPO-008` (`decided`): **Amended Gate-4 Owned LOC Ceilings (Superseded by `SPEC-028` `HW-PRESET-007`):** Originally amended `SPEC-024` `HW-PARITY-008` for native `validate-repo` and `52` Lean 4 proofs, and further amended by `SPEC-028` `HW-PRESET-007` to accommodate user-defined seat presets, `seat list`, and `up --preset`: Gate 4 (`haligward_conformance::loc::Ceilings::SPEC`) MUST enforce `core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000` (enforced directly in `loc::gate` as `loc-tests`), and `grand_total <= 42,800`, while retaining `strip-boundary` and `core-purity` unchanged.

## 3. State Machine, Verdict Semantics & Data Model
- **Validation Report Model:** `Report { ok: bool, manifest_count: usize, roles: Vec<Role>, warnings: Vec<Finding>, errors: Vec<Finding> }`, where `ok == errors.is_empty()`, findings are sorted and deduplicated, and `warnings` (such as broken relative skill links) do not fail `ok`.
- **CLI Exit Lattice:** Exit `0` iff checkout opened cleanly and `report.ok == true`; exit `1` iff checkout opened cleanly and `!report.ok`; exit `2` on invalid/duplicate CLI flags or missing `<dir>`; exit `3` (`Close` `evidence_unavailable`) when `<dir>` is absent, non-directory, unreadable, or a symlink.

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI Surface:** `haligward profile validate-repo <dir> [--json]` (also compatible with global `--json` or `--format json|compact`; combining `--json` with explicit `--format` refuses with exit `2` `duplicate_argument`).
- **Closed Finding Codes:** `missing_catalog`, `invalid_catalog`, `invalid_catalog_budgets`, `invalid_catalog_profile`, `duplicate_catalog_directory`, `catalog_kind_mismatch`, `invalid_role_tier`, `stale_catalog_entry`, `missing_catalog_entry`, `catalog_name_mismatch`, `catalog_version_mismatch`, `catalog_composes_mismatch`, `invalid_context_schema`, `weight_invalid`, `duplicate_module_environment`, `non_portable_same_repo_dep`, `same_repo_pin_forbidden`, `missing_context_dependency`, `invalid_skill_directory`, `invalid_skill_selector`, `dependency_name_mismatch`, `duplicate_profile_name`, `skill_name_mismatch`, `invalid_skill_manifest`, `invalid_skill_frontmatter`, `skill_bounds_exceeded`, `missing_module`, `invalid_module_bytes`, `repo_module_limit`, `closure_cycle`, `closure_unavailable`, `closure_budget_exceeded`, `non_root_weights`, `weights_duplicate`, `weight_unknown`, `weight_conflict`, `own_budget_exceeded`, `pin40_target_exceeded`, `pin40_hard_cap_exceeded`, `pin64_hard_cap_exceeded`, `portability_violation`, `secret_detected`, `hidden_unicode`, `invalid_portability_config`, `invalid_scan_text`, `stray_artifact_forbidden`, `repo_symlink_forbidden`, `repo_depth_exceeded`, `repo_file_limit`, `repo_entry_limit`, `repo_path_invalid`, `repo_entry_unavailable`, `conflicting_skill`, `diagnostics_truncated`, `unsupported_skill_dependency`, skill-filter codes (`skill.broken_relative_reference`, `skill.errors_truncated`, `skill.hidden_unicode_injection`, `skill.issues_truncated`, `skill.script_missing_shebang`, `skill.script_not_executable`, `skill.secret_detected`, `skill.skill_md_size_exceeded`, `skill.skill_md_size_warning`), and forwarded strict CCJ-1/wire boundary codes (`invalid_json`, `duplicate_json_key`, `json_depth_exceeded`, `ccj1_invalid_number`, `invalid_knob_value`, `unknown_field`, `unsupported_schema_version`, `invalid_source_identity`, `path_invalid_component`, `path_escape_refused`, `path_depth_exceeded`, `unsupported_harness`, `hard_excluded_skill_path`, `required_skill_file_missing`, `closure_cycle_detected`, `provider_response_overflow`, `evidence_unavailable`, `lock_digest_mismatch`, `unsupported_lock_schema`, `unsupported_marker_schema`, `skill_capability_denied`, `skill_exec_bounds_exceeded`).

## 5. Honest Threat Model & Security Invariants
- **Untrusted Checkout Traversal:** Malicious repositories containing symlink loops, FIFOs/device nodes, deep directory trees, or multi-gigabyte files cannot hang, escape `<dir>`, or exhaust RAM because traversal uses `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` with `fstat` dev/ino verification and strict entry/depth/file/total byte caps.
- **Regex DoS & Secret Echo Prevention:** Optional repository-provided `portability` regexes are capped at 64 entries, 1,024 B pattern length, and 1 MiB compiled automaton size (linear-time `regex` crate); matched secret markers are redacted from finding paths and role names before output.
- **Policy Downgrade Prevention (`B10`):** Evaluating fixed compile-time `/etc/haligward/config.json` before honoring `*_SYSTEM_CONFIG` env overrides prevents an unprivileged environment variable from overriding a hardened system policy.

## 6. Conformance Matrix (`HW-VREPO-001..008`)
| Rule ID | Verification Target | Executable Test Symbol (`CONF-018`) |
| --- | --- | --- |
| `HW-VREPO-001` | Offline traversal, `HOME`-free CLI, symlink/FIFO/bytecode refusal, exits 0/1/2/3 | `haligward-shell::validate_repo::filesystem_refuses_links_special_entries_and_artifacts` & `cli_contract_distinguishes_usage_and_unavailable` |
| `HW-VREPO-002` | `catalog.json` parity, strict duplicate-key & depth checks, budgets | `haligward-shell::validate_repo::validates_all_modules_and_catalog_parity` & `rejects_bad_catalogs_and_strict_json_in_all_three_inputs` |
| `HW-VREPO-003` | Real Antigravity render on 40-hex & 64-hex pins, inclusive target, exclusive hard cap | `haligward-shell::validate_repo::enforces_inclusive_targets_and_exclusive_hard_caps` |
| `HW-VREPO-004` | Portable same-repo deps, cycles (incl. non-role), weights, skills | `haligward-shell::validate_repo::guards_cycles_and_checks_weight_diagnostics` |
| `HW-VREPO-005` | Built-in + repo-local portability/secret/hidden-Unicode scans & redaction | `haligward-shell::validate_repo::scans_portability_rules_and_never_echoes_matched_secrets` |
| `HW-VREPO-006` | Shared `B10` FD-gated system policy loader & hardened override refusal | `haligward-shell::config_store::tests::b10_hardened_posture_refuses_system_env_override_before_opening` |
| `HW-VREPO-007` | Core-to-shell seam refined types, linear publication & `proof-tree` AST audit | `haligward-shell::profiles::tests::publication_linear_commit_and_dual_side_journal_recovery` |
| `HW-VREPO-008` | Amended Gate-4 LOC ceilings & `loc-tests` enforcement | `haligward-conformance::conf015::conf015_gate4_amended_ceilings_and_strip_boundary` |

---

### SPEC-028: Ecosystem-Agnostic User-Defined Seat Presets, Declarative Seat Listing (seat list), and Ordered Provider-Agnostic up --preset (HW-PRESET-001..007)

- **Key:** `SPEC-028` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r1` (`rev_bwyniz7ylchsgvzg7mxe5bp2zy`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `CONF-019`

# SPEC-028: Ecosystem-Agnostic User-Defined Seat Presets, Declarative Seat Listing (`seat list`), and Ordered Provider-Agnostic `up --preset` (`HW-PRESET-001..007`)

## 1. Scope & Non-Goals
This specification (`SPEC-028`) defines 100% ecosystem-agnostic user-defined seat presets in Haligward machine configuration (`presets` map in `~/.haligward/config.json`), declarative seat discovery (`haligward seat list [--preset <name>]`), preset CRUD across both `haligward preset` and `haligward-configurator` (`AgentApi` v1 + CLI text sugar + `KnobAddress::Preset`), provider-agnostic ordered fleet launch (`haligward up --preset <name>`), and amended Gate-4 owned LOC ceilings (`HW-PRESET-007`, superseding `SPEC-027` `HW-VREPO-008`).

**Non-Goals & Boundaries:**
- Haligward MUST NOT hardcode any ecosystem, fleet, product, organization, or seat names in code, specifications, help text, or schemas.
- External `session_host` and `runtime_provider` binaries (such as `haligward-sanctuary` or `haligward-pantheon`) are strictly out of scope and MUST NOT be modified; `up --preset` communicates exclusively through the existing single-seat `session-host/v1` CLI/JSON seam.
- `haligward-core` (`FSPEC-001`) requires zero changes; wire and shell layers reuse existing Lean-proven `haligward_core::ident::is_valid_component_byte`, `haligward_core::knob::{parse_supported_config_schema, validate_knob_edit, promote_schema_monotone}`, and `haligward_core::homes_txn::harness_effect_allowed`.
- **One-Way Reader Compatibility & Rollout:** Existing `schema_version == 12` configs without `presets` remain 100% compatible with both pre-`SPEC-028` and `SPEC-028` binaries. Because `validate_config` enforces closed top-level keys, pre-`SPEC-028` binaries reject configs containing `"presets"` with `unknown_field`; operators MUST coordinate promotion of all host binaries (`~/.local/bin` and `/opt/haligward/bin`) before writing `presets` into live machine configuration.

## 2. Terminology & Numbered Rule Inventory
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

- `HW-PRESET-001` (`decided`): **Additive `presets` Config Schema, Legacy Compatibility & System-Layer Merge Semantics:**
  - Top-level `presets` in machine `config.json` MUST be an OPTIONAL JSON object (`presets:o`, closed-object validated).
  - Existing `schema_version == 12` configs without `presets` and supported legacy carriers `{1, 2, 3, 5, 7, 11}` without `presets` MUST load unchanged (unsupported versions `{4, 6, 8, 9, 10}` and `>= 13` remain refused).
  - Error precedence: `"presets": null` or any non-object value MUST fail closed with `invalid_knob_value` on all schemas (matching `runtimes`, `providers`, `attachments`); a `"presets": {...}` object on `schema_version < 12` (`{1, 2, 3, 5, 7, 11}`) MUST fail closed with `unsupported_schema_version`.
  - Writing a preset maps `KnobAddress::Preset { name }` to `KnobKind::ProviderRoleEntry` (`min_schema = 12`), monotonically promoting `{1, 2, 3, 5, 7, 11}` to `12` on state-changing writes, never demoting `12`, and leaving `schema_version` unchanged on no-op writes or unsets. Promoting a `schema_version == 1` config without explicit `security_posture` activates implicit `hardened` effective posture (`SPEC-022 HW-KNOB-005`), visible directly in `--dry-run` preview.
  - Per `SPEC-013` and `SPEC-021 HW-CORE-010`, `set_preset` and `unset_preset` mutations MUST target primary `~/.haligward/config.json` (or explicit `--config`) and MUST refuse mutating legacy-discovered `.archon`/`.curator` configs in place.
  - Top-level `presets` MUST contain at most `MAX_PRESETS = 64` entries (including after system+user merge).
  - System config MAY define `presets` and MAY lock `"presets"` or `"presets.<name>"` (valid `PresetName`). In `config_store::merged`, any user-defined `presets.<name>` MUST replace the system `presets.<name>` object wholesale BEFORE re-applying `system_locks` (preventing stale system `description` bleed when user omits `description`), followed by full `MachineConfig::parse` validation. `presets` MUST remain outside `TOP_KEYS`.
- `HW-PRESET-002` (`decided`): **`PresetName` & `PresetEntry` Refined Domain Types:**
  - `PresetName` MUST be a private-field refined type validated via `PresetName::parse`: `1..=64` ASCII bytes, first byte `[A-Za-z0-9]`, remaining bytes `[A-Za-z0-9_-]` (forbidding `.`, `/`, `\`, `:`, whitespace, and control bytes), every byte passing `haligward_core::ident::is_valid_component_byte`, and rejecting Windows reserved device names (`CON|PRN|AUX|NUL|COM1-9|LPT1-9`, ASCII case-insensitive). Forbidding `.` guarantees lossless `presets.<name>` string and `["presets", "<name>"]` array addressing.
  - `PresetEntry` MUST enforce `deny_unknown_fields` with exact fields:
    - `seats` (REQUIRED array of strings): `1 <= seats.len() <= MAX_PRESET_SEATS (64)`. Every element MUST pass `SeatName::parse`. Duplicate seat names MUST fail closed with `invalid_knob_value` using ASCII case-insensitive uniqueness (preventing both exact duplicates and macOS APFS case-collision duplicates). Seat order MUST be preserved verbatim.
    - `description` (OPTIONAL string; `null` treated as absent; omitted when `None`): visible non-secret configuration metadata (not stripped by `redact()`). When present, MUST be `1..=256` UTF-8 bytes (rejecting empty `""`) and MUST NOT contain any `char::is_control()` (including NUL, newline, CR, TAB, ESC) or hidden/BiDi Unicode formatting characters (`U+200B..U+200F`, `U+2028..U+202F`, `U+2060..U+206F`, `U+FEFF`).
- `HW-PRESET-003` (`decided`): **Offline Preset CRUD & Full `haligward-configurator` / `AgentApi` Parity:**
  - `haligward preset [list|get|set|unset]` (default action `list`, handling `haligward preset --json` cleanly without misinterpreting `--json` as an action name) and `haligward-configurator preset [list|get|set|unset]` MUST route mutations and queries through `AgentApi::execute_rendered` so confirmation enforcement, `agentquery` round-trip validation, pre-commit response-size validation, and `--dry-run` preview parity are identical across both frontends.
  - `set` (`set_preset(name, seats, description?)`) is an offline config-layer operation that MUST NOT require `sessions/<seat>/launch.json` to exist on disk. CLI text sugar MUST accept either comma-separated `--seats s1,s2` OR repeatable `--seat s1 --seat s2` (supporting `=VALUE` forms and preserving flag-looking `--description` values), refusing `--seats` + `--seat` together (`duplicate_argument`), refusing missing/empty segments (`invalid_knob_value`), and performing idempotent full-entry replacement (omitting `--description` clears any prior description).
  - `unset` (`unset_preset(name)`) is `destructive: true` (enforced in BOTH `OpSpec.destructive` and `config_store::requires_confirmation`), MUST refuse without `--confirm` / `confirm=true` (`confirmation_required`: exit `4` in `haligward`, exit `1` in `haligward-configurator`), and is a logical config no-op when absent (never creating `"presets"` or bumping `schema_version`; `--dry-run` performs zero filesystem mutations).
  - `get` (`get_preset(name)`) validates `PresetName` (`invalid_knob_value`) and fails closed with `evidence_unavailable` (exit `3` in `haligward`, exit `1` in `haligward-configurator`) when absent from effective config. `presets()` returns the effective presets map (`{}` when absent). `KnobAddress::Preset { name }` MUST support `presets.<name>` and `["presets", "<name>"]` across `parse_knob_string`, `parse_knob_path`, `render_knob_path`, `parse_knob_value`, `address_path`, and `env_effective`/`env_configured`/`set_env`/`unset_env`.
- `HW-PRESET-004` (`decided`): **Declarative Seat Listing (`haligward seat list [--preset <name>] [--home <dir>] [--json]`):**
  - `SeatStore::list_seat_names` MUST be shared across `seat list`, `up --all`, and `doctor`, inspecting `active_home()/sessions` with `symlink_metadata` (failing closed with `path_escape_refused` if `sessions` is a symlink or non-directory, ignoring subdirectories without a regular non-symlink `launch.json`, filtering by `SeatName::parse`, sorting lexicographically).
  - Every `seat list` read MUST bind strictly to `active_home()` (`SeatStore::read_launch_in_active`), never mixing legacy-tier `launch.json` files with a different active tier root. Corrupt, symlinked, or seat-mismatched `launch.json` MUST fail closed.
  - Without `--preset`: returns `{"ok":true,"seats":[{"seat":...,"environment":...,"harness":...,"mode":...,"cwd":...}]}` sorted lexicographically.
  - With `--preset <name>` (supporting `--preset NAME` and `--preset=NAME`): validates `PresetName` (exit `2`) and resolves from effective config (unknown preset -> fail closed `evidence_unavailable`, exit `3`). Iterates `preset.seats` in exact preset order: valid saved seats go into `seats[]`; genuine `NotFound` seats go into `"missing_seats": [...]`; corrupt/symlink/mismatched `launch.json` fails closed immediately. Returns `{"ok":true,"preset":"<name>","seats":[...],"missing_seats":[...]}`.
  - Compact output MUST explicitly sanitize displayed `seat`, `environment`, `harness`, `mode`, `cwd`, and `description` values against ASCII control bytes and BiDi formatting characters.
- `HW-PRESET-005` (`decided`): **`haligward up --preset <name>` Flag Exclusivity, Consistent Snapshot & All-Or-Nothing Preflight:**
  - `haligward up` MUST accept BOTH `--preset NAME` and `--preset=NAME` alongside `--dry-run`, `--restart`, `--fresh`, `--json`, excluding `--preset` from implicit `--all` (bare `haligward up` remains `--all`).
  - Combining `--preset` with positional `SEAT`, `--all`, or `--attach`, or passing an invalid `PresetName`, MUST fail closed with **exit `2`** (`invalid_knob_value`) before seat discovery. Unknown preset MUST fail closed with `evidence_unavailable` (exit `3`). Passing an explicit `--config` override on `up --preset` MUST fail closed (`invalid_knob_value`) so downstream `session_host -> haligward run` uses canonical operator-home config identity.
  - Preflight MUST load ONE `LoadedConfig` snapshot, capture SHA-256 preimages for machine config and every preset seat's `active_home()/sessions/<seat>/launch.json`, and validate ALL preset seats BEFORE committing any workspace trust, deleting any `runtime.json`, or invoking `session_host`:
    1. Read & validate `launch.json` strictly from `active_home()` (`read_launch_in_active`); missing/invalid `launch.json` on seat #2 (or any seat) aborts BEFORE starting seat #1.
    2. Validate harness enabled (`harness_effect_allowed`) against the single `LoadedConfig` snapshot.
    3. Resolve managed profile unconditionally whenever `spec.environment` is present (independent of `cwd`); when `spec.environment` is absent on an interactive seat (where downstream `haligward run` requires an active profile), resolve the effective current profile from `&loaded` and validate workspace trust against it without upgrading untrusted entries (`commit=false, upgrade=false`).
    4. Run `op: "check"` attachment probes (`write_log=false`) using the single `LoadedConfig` snapshot; any `required: true` unavailable slot writes `0o600` `startup.log` (when `!dry_run`), prints `[WARN]` to stderr, and aborts (`evidence_unavailable`, exit `3`) BEFORE starting any seat.
    5. Admit `ProviderRole::SessionHost` from the single `LoadedConfig` snapshot by resolving effective `PATH` to an absolute path and verifying effective-user execute permission (`access(X_OK)`) BEFORE workspace commits.
    6. Propagate admitted `--home` as `HOME` into the `session_host` subprocess environment so downstream `haligward run` matches preflight operator-home identity.
    7. Re-verify machine config AND per-seat `launch.json` preimages immediately before workspace commits and before each per-seat dispatch (aborting `config_preimage_changed` / `evidence_unavailable`, exit `3`, on drift).
- `HW-PRESET-006` (`decided`): **Provider-Agnostic Ordered Per-Seat Launch, Atomic No-Replace Rollback, Truthful Aggregation & Bounded Output:**
  - After preflight succeeds, if `!dry_run`, commit pre-trusted workspaces (`commit=true, upgrade=false`) for all preflighted seats.
  - Dispatch the exact admitted `ProviderEntry` ONCE PER SEAT in exact `preset.seats` order via single-seat `session-host/v1` (`["up", <seat>, "--home", <active_home>, "--json", ("--fresh")?, ("--restart")?, ("--dry-run")?]`, stdin `{"launch_specs":[spec], ("fresh":true)?, ("startup_attachments":{<seat>:snapshot})?}`).
  - Under `--fresh && !dry_run`: snapshot and remove `sessions/<seat>/runtime.json` immediately before that seat's dispatch (never removing later seats' `runtime.json` up front). On aborting transport/timeout/protocol error OR pre-launch domain refusal (`headless_plan_not_found`, exit 1), restore saved `runtime.json` via synced temporary `0o600` file + atomic no-replace (`hard_link` + `unlink` + `sync_dir`): if a newer `runtime.json` already exists (`AlreadyExists`), preserve it untouched; if restoration fails with any other error, surface explicit `runtime_restore_failed` detail (never discarding errors). On aborting failure at seat `k`, seats `k+1..N` have untouched `runtime.json` and zero `session_host` dispatches.
  - Ordinary retry (`haligward up --preset <name>`) is idempotent (already-running seats report `already_running`, remaining seats start). `--fresh` implies `resume: "new"` and `--restart` (`SPEC-025 HW-ATT-006`); recovering after partial `--fresh` failure without restarting earlier seats uses ordinary `haligward up --preset <name>` (or `haligward up <seat_k> --fresh`).
  - Strict per-seat outcome parsing (per amended `SPEC-007 HW-PROV-009`):
    - Distinguish **attempted action** (`started`, `restarted`, `already_running`, `dry_run`, `error`) from **outcome** (`ok: bool`).
    - Require valid CCJ-1 JSON object with `seats` array of exact length `1` whose sole row is an object with `row.seat == spec.seat`, well-typed optional `ok: bool`, `status: str`, `action: str`.
    - **Admitted domain failure** (exit `0` OR exit `1`): `row.ok == Some(false)` OR `row.status == Some("error")` OR `row.action == Some("error")` (including real `haligward-sanctuary` `{"action":"started"|"restarted","ok":false}` on `daemon_start_failed` and `{"action":"error","code":"headless_plan_not_found","ok":false}` on exit `1`) -> append row, set `any_failed = true`, continue remaining seats (top-level `ok: false`, exit `1`).
    - **Admitted success** (exit `0` ONLY): `reply.ok != Some(false)` AND (`row.ok == Some(true)` OR admitted success tag in `{"started","restarted","already_running","dry_run"}`) with zero contradictions (no `"error"` tag paired with `ok: true`, no missing outcome fields, no unknown tags, no `status` vs `action` contradiction).
    - Non-zero exit without valid failure-seat JSON -> `provider_exec_failed` (exit `3`); malformed/contradictory/extra-row JSON -> `provider_invalid_response` (exit `3`).
  - **Exit-code precedence & bounded aggregation:** Interactive attach exit code is derived from local attach execution state (never trusted from provider JSON `"attached"`/`"exit_code"`). `quick_validate` exit-code precedence applies ONLY to `skill check`. Any failed `up` outcome (`ok == false` or `any_failed`) MUST exit `1`. If the aggregated JSON exceeds `MAX_JSON_BYTES (1 MiB)`, compact rows to bounded summaries (`seat`, `ok`, `status`/`action`, `code`/`error`, `quarantine_skipped`) + per-seat attachment `overall_status` + `"truncated": true` with stderr `[WARN]`; if even compacted output overflows, print a stderr partial-completion summary and fail closed with `provider_response_overflow` (exit `3`).
- `HW-PRESET-007` (`decided`): **Amended Gate-4 Owned LOC Ceilings (Supersedes `SPEC-027` `HW-VREPO-008`):**
  - To accommodate `SPEC-028` (`presets` schema/wire/configurator, `seat list`, ordered `up --preset`, single-snapshot preflight, atomic no-replace rollback, and bounded aggregation), Gate 4 (`haligward_conformance::loc::Ceilings::SPEC`) MUST enforce `core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000`, and `grand_total <= 42,800`, with `conf013.rs`, `conf015.rs`, and `conformance/src/lib.rs` all derived directly from `Ceilings::SPEC`, while retaining `strip-boundary` and `core-purity` unchanged.

## 3. State Machine, Verdict Semantics & Data Model
- **Config Schema Lattice:** `{1, 2, 3, 5, 7, 11}` (read-only for `presets`-absent configs; state-changing `set_preset` promotes monotonically to `12`) -> `12` (`presets` optional `0..=64` entries).
- **Preset Launch State Machine:** `ParseCLI(Exclusive) -> LoadSingleConfigSnapshot -> ResolvePreset -> CaptureLaunchPreimages(ActiveHomeOnly) -> PreflightAllSeats(LaunchJSON, Harness, Profile+WorkspaceDry, AttachmentsCheck, AdmitSessionHostXOK) -> RecheckPreimages -> [DryRun: PerSeatDryDispatch -> Aggregate | Apply: CommitWorkspaces -> PerSeatLoop(RecheckPreimages -> FreshRemoveRuntime -> DispatchAdmittedHost -> ClassifyOutcomeOrRestoreNoReplace) -> BoundedAggregate]`.
- **Frontend Exit Codes:**
  - `haligward`: `0` ok; `1` domain `ok:false` (failed seat in `up`); `2` CLI/wire usage/exclusivity/invalid name (`invalid_knob_value`, `duplicate_argument`, `unknown_field`); `3` `Close` (`evidence_unavailable`, `config_preimage_changed`, `provider_not_found`, `provider_exec_failed`, `provider_timeout`, `provider_invalid_response`, `provider_response_overflow`); `4` `Refuse` (`confirmation_required`, `locked_by_system`, `harness_disabled`, `path_escape_refused`).
  - `haligward-configurator`: `0` ok; `1` any error (structured JSON error on stderr per `SPEC-011`/`SPEC-012`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Config JSON (`schema_version == 12`):** `"presets": { "<PresetName>": { "seats": ["<SeatName>", ...], "description": "<optional 1..=256B safe UTF-8>" } }`.
- **CLI Surfaces:**
  - `haligward seat list [--preset <name>|--preset=<name>] [--home <dir>] [--json]`
  - `haligward preset [list|get <name>|set <name> (--seats s1,s2|--seat s1 [--seat s2...]) [--description TEXT]|unset <name> --confirm] [--dry-run] [--json]`
  - `haligward up --preset <name>|--preset=<name> [--dry-run] [--restart] [--fresh] [--json]`
  - `haligward-configurator preset [list|get|set|unset] ...` & `q 'presets()'` / `q 'get_preset(name=...)'` / `m 'set_preset(name=..., seats=[...], description?=...)'` / `m 'unset_preset(name=...)' --confirm`.
- **Closed Refusal Codes:** Reuses canonical `REG-001` codes (`invalid_knob_value`, `unknown_field`, `duplicate_argument`, `unsupported_schema_version`, `confirmation_required`, `locked_by_system`, `config_preimage_changed`, `evidence_unavailable`, `path_escape_refused`, `harness_disabled`, `provider_not_found`, `provider_exec_failed`, `provider_timeout`, `provider_invalid_response`, `provider_response_overflow`).

## 5. Honest Threat Model & Security Invariants
- **Cross-Seat / Mixed-Tier Tampering:** Reading `launch.json` strictly from `active_home()` with symlink-free `O_NOFOLLOW` checks and verifying SHA-256 preimages of both machine config and every `launch.json` before commits and per-seat dispatches prevents mixed-tier confusion and TOCTOU seat hijacking.
- **Terminal / BiDi Injection:** Rejecting ASCII control characters and BiDi formatting characters in `description` and sanitizing displayed `seat`/`environment`/`harness`/`mode`/`cwd`/`description` strings prevents terminal escape injection.
- **Concurrent Runtime Preservation & Indeterminate Timeout:** Under `--fresh`, `runtime.json` restoration uses a synced temporary `0o600` file linked via atomic no-replace (`hard_link` + `unlink` + `sync_dir`); if a provider or concurrent writer already published newer runtime state before timeout/failure, `AlreadyExists` preserves newer state untouched, and any restoration I/O failure is surfaced explicitly.
- **Provider Spoofing & Home Confusion:** Pre-admitting the resolved absolute `session_host` path with `access(X_OK)` before workspace commits, propagating admitted `--home` as `HOME`, rejecting divergent `--config` on `up --preset`, and deriving interactive attach exit codes solely from local execution prevent spoofed provider replies (`exit_code: 0` with `ok: false`) or divergent downstream config resolution.
- **Bounded Memory / Output:** Capping `MAX_PRESETS = 64`, `MAX_PRESET_SEATS = 64`, `MAX_PRESET_DESCRIPTION_BYTES = 256`, per-provider responses (`1 MiB`), and aggregated replies (`<= 1 MiB` with deterministic compaction + overflow notice) prevents unbounded memory or post-launch serialization crashes.

## 6. Conformance Matrix (`HW-PRESET-001..007`)
| Rule ID | Verification Target | Executable Test Symbol (`CONF-019`, `TOOL-006`) |
| --- | --- | --- |
| `HW-PRESET-001` | v12 compat, `{1,2,3,5,7,11}` promotion, null/schema precedence, primary-only write, system locks & whole-entry merge | `haligward-conformance::conf019::hw_preset_001_schema_compat_locks_and_merge` |
| `HW-PRESET-002` | `PresetName` & `PresetEntry` bounds, case-insensitive dedup, control/BiDi rejection, deny_unknown_fields | `haligward-conformance::conf019::hw_preset_002_refined_types_and_bounds` |
| `HW-PRESET-003` | Offline `preset` CRUD, `--seats`/`--seat`, `--confirm`, `haligward-configurator` `AgentApi` + text parity, `KnobAddress::Preset` | `haligward-conformance::conf019::hw_preset_003_crud_and_configurator_parity` |
| `HW-PRESET-004` | `seat list [--preset]`, active-home binding, `missing_seats`, corrupt/symlink refusal, terminal sanitization | `haligward-conformance::conf019::hw_preset_004_seat_list_and_preset_filter` |
| `HW-PRESET-005` | `up --preset` exclusivity (exit 2), `--preset=NAME`, single-snapshot preflight (missing 2nd seat, required attachment, profile/cwd, preimages, `X_OK`) | `haligward-conformance::conf019::hw_preset_005_up_exclusivity_and_preflight` |
| `HW-PRESET-006` | Ordered per-seat dispatch, `already_running`, exit-1 domain failures (`action:"started",ok:false`), `--fresh` atomic no-replace rollback, exit precedence, bounded compaction | `haligward-conformance::conf019::hw_preset_006_ordered_launch_rollback_and_aggregation` |
| `HW-PRESET-007` | Amended Gate-4 LOC ceilings (`25,800` prod / `17,000` tests / `42,800` grand total) derived from `Ceilings::SPEC` | `haligward-conformance::conf019::hw_preset_007_amended_gate4_ceilings` |

---

### SPEC-029: Declarative OS Seat Provisioning (seat-config/v2), Single-Writer Custody, Client-Only Unix Socket Endpoints & Resumable Convergence (HW-SEAT2-001..010)

- **Key:** `SPEC-029` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r2` (`rev_hmneed2uwoj5h4xlefgliw7nu4`)
- **Grounded On:** `AXIOM-261126-39atr4`, `SPEC-017`, `SPEC-018`
- **Supports:** `CONF-020`

# SPEC-029: Declarative OS Seat Provisioning (`seat-config/v2`), Single-Writer Custody, Client-Only Unix Socket Endpoints & Resumable Convergence (`HW-SEAT2-001..010`)

## 1. Scope & Non-Goals
This specification (`SPEC-029`) defines declarative OS seat provisioning (`seat-config/v2`) extending the Go OS Seat Provider (`cmd/haligward-seat`, `internal/seatprobe`, `internal/seatfirewall`, `SPEC-017`) and Go Capability Proxy readiness convergence (`cmd/haligward-proxy`, `internal/seatproxy`, `SPEC-018`). It replaces multi-hundred-line ad-hoc provisioning scripts with a resumable, idempotent, custody-separated convergence model featuring strict single-writer resource ownership, Darwin `sun_path <= 100` bytes preflight (`HS-IPC-005`), empirically verified client-only external Unix socket endpoints under Darwin Seatbelt, declarative tooling provenance, unified locking and cross-seat pending claims, and two-phase teardown.

**Non-Goals & Enforced Anti-Bloat Cuts:**
- `seat-config/v1` manifests (existing host registry files and standalone `v1` manifests) and `registry.go` ownership modes (`sudo` operator-owned vs `RootOnly`) MUST remain 100% backward compatible.
- `seat-config/v2` MUST NOT hardcode any external product, ecosystem, fleet, or seat names in code, defaults, specs, or tests.
- External transport daemons and account enrollment are strictly out of scope (coordinated via resumable `awaiting_dependency` / `awaiting_proxy` states).
- Explicitly excluded and refused under closed-world decoding (`DisallowUnknownFields()`): arbitrary `extra_read_paths[]`, `extra_passthrough_hosts[]`, user-configurable `dir_allow_traverse`, any second SBPL publisher (reuse `SeatUp` exclusively), any duplicate `verify` command (extend existing `verify` + `CheckIsolation` + `SeatStatus`), generated shell wrappers where fixed argv arrays suffice, automatic OS-user purge in `remove`, legacy `plugins` on `v2` manifests, and product-specific checks inside `haligward-seat`.
- No Rust crates (`crates/`) or Lean 4 proof artifacts (`lean/`) are modified by this specification.

## 2. Terminology & Numbered Rule Inventory
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

- `HW-SEAT2-001` (`decided`): **Shared Version-Dispatch Decoder (`seat-config/v1` vs `seat-config/v2`), Distinct Runtime Directories & Achievable Fresh-Seat Activation:**
  - A single shared `DecodeSeatConfig(raw []byte, maxBytes int) (SeatConfig, error)` MUST govern both standalone `LoadSeatConfig` and registry manifest reads. Standalone `v1` manifests MUST preserve existing uncapped decode compatibility (`maxBytes == 0`), while `v2` manifests and all registry manifests MUST enforce `<= 65,536` bytes.
  - Before struct unmarshaling, the decoder MUST inspect raw top-level keys (`map[string]json.RawMessage`) and raw `runtime` object keys so explicit `null` or empty values cannot bypass version gating:
    - `version` MUST be `""` (defaulted to `"seat-config/v1"`), `"seat-config/v1"`, or `"seat-config/v2"`. Any other value MUST fail closed (`unsupported_seat_config_version`).
    - On `v1`: presence of ANY `v2`-only key (`proxy`, `unix_socket_endpoints`, `tooling`, or `runtime.command`) — including explicit `null` or `{}` — MUST fail closed (`v1_v2_field_mismatch`).
    - On `v2`: presence of legacy product-specific or `v1`-only keys (`plugins`, `runtime.axiloom_home`, `runtime.axiloom_host`) — including explicit `null` — MUST fail closed (`v1_v2_field_mismatch`); `proxy` MUST be non-nil (`proxy_required_in_v2`); unknown keys and trailing JSON tokens MUST fail closed.
  - **`v2` Runtime Defaults & Strict Separation:**
    - `runtime.sanctuary_home`: defaults to `<home>/.sanctuary` (strictly inside `<home>`).
    - `runtime.proxy_ready_file`: defaults to `<run_dir>/<seat>/proxy/proxy-ready.json`.
    - `runtime.socket`: defaults to `<run_dir>/<seat>/sanctuary/host.sock`.
    - `runtime.execution`: defaults to `<seat>` (deterministic; zero implicit `<seat>-lead` probing on `v2`).
    - `runtime.supervisor`: defaults to `""` on `v2`.
    - `runtime.workspace`: defaults to `<home>/workspace` on `v2`; `apply` MUST materialize and verify `0700 seatUID:seatGID` ownership of `runtime.workspace`.
    - `v2` MUST refuse any config where `filepath.Dir(proxy_ready_file)` equals or overlaps `filepath.Dir(socket)` (`runtime_dir_collision`).
  - **Fresh-Seat Session Plan (`runtime.command []string`, `v2`-only):**
    - `runtime.command` accepts a fixed executable argv array (`argv[0]` clean absolute path under `/opt/haligward/bin`, `/usr/bin`, `/opt/homebrew/bin`, or `/usr/local/bin`, zero control/NUL chars, no shell wrapper).
    - One effective plan path `filepath.Join(SanctuaryHome, "sessions", Execution, "plan.json")` governs `v2`; if both `runtime.command` and an explicit conflicting `runtime.plan_file` are supplied, validation MUST fail closed (`conflicting_plan_config`). When `runtime.command` is set, `apply` creates `<SanctuaryHome>/sessions/<Execution>/` (`0700 seatUID:seatGID`) and atomically publishes structured JSON `plan.json` (`0600 seatUID:seatGID`, `{"binary", "args", "cwd", "env"}`). If `runtime.command` is omitted and no valid existing `plan.json` exists, preflight MUST fail closed (`missing_session_plan`, exit `2`) before mutating host state.
  - **`v2` Clean Isolation:** `v2` MUST NOT unconditionally inject legacy product directories or env vars (`AXILOOM_*`, `VOXLOOM_*`, `GH_TOKEN`, `GITLAB_TOKEN`) or add `Dir(proxy_ready_file)` to `UnixSocketDirs`. `v1` behavior and `registry.go` ownership modes (`sudo` operator-owned vs `RootOnly`) MUST remain unchanged.

- `HW-SEAT2-002` (`decided`): **Single-Writer Custody Matrix, Durable Operator Identity, Root Destination Authorization & Dedicated `v2` Identity Phase:**
  - **Canonical `OperatorIdentity { Username, UID, GID, HomeDir, LaunchDomain }`:**
    - Operator commands (`proxy-apply`, `proxy-remove`) MUST refuse `os.Geteuid() == 0` (`custody_violation`), resolve operator identity from `user.LookupId(euid)`, verify `UID >= 500`, derive `LaunchDomain = fmt.Sprintf("gui/%d", UID)` (NEVER hardcoding `gui/501`), and reject disagreement with `proxy.operator_user` / `proxy.operator_home` (`custody_violation`).
    - Root commands (`apply`, `remove`, `verify`) resolve operator identity from `SUDO_UID` (cross-checked with `SUDO_USER` if set) and/or `proxy.operator_user` / `proxy.operator_home`. All supplied inputs MUST agree on one OS account (`UID >= 500`, `!= seatUID`); conflicts -> `custody_violation`, unresolvable -> `operator_identity_required`.
    - The canonical `OperatorIdentity` (`operator_uid`, `operator_username`, `operator_home`, `operator_launch_domain`) MUST be persisted in `/opt/haligward/etc/.ops/<seat>.op.json` on creation and MUST match on every subsequent reconciliation, resume, and retirement (`custody_violation` on drift).
    - `proxyMetadata` MUST accept `allowedOperatorUID` explicitly so direct-root `apply` (without `SUDO_UID`) trusts `uid == 0 || uid == allowedOperatorUID` (never `seatUID`), independent of `registry.go` `RootOnly` vs `SUDO_UID` manifest ownership.
  - **Root Destination Authorization (`EffectiveDirs`):**
    - Every root mutation path (`registry_dir`, `sandbox_dir`, `shared_bin_dir`, `run_dir`, `ops_dir`, `claims_dir`, `seat.home`, `rt.socket`, `rt.sanctuary_home`, `rt.workspace`) MUST be derived from ONE validated, persisted `EffectiveDirs` configuration stored in `.ops/<seat>.op.json` (inconsistent overrides across resumed phases -> `inconsistent_runtime_override`).
    - Every root destination MUST be a clean absolute path, symlink-free across existing ancestors (`openDirChain`), strictly OUTSIDE `<operator_home>` (forbidding both equality and case-insensitive subtree containment), and under authorized production roots (`/opt/haligward/...`; injectable test roots in tests).
    - Root MUST NEVER write inside `<operator_home>`, read operator `token_file`/Keychain, or run `launchctl` on `gui/<opUID>`.
  - **Dedicated `v2` Identity Phase (`reconcileSeatIdentityV2`):**
    1. Probe OS account existence (`account_preexisted`) before mutation.
    2. If absent: persist `.ops/<seat>.op.json` (`last_verified_phase: "creating_account"`, `account_preexisted: false`, `target_user`, `target_home`, `target_group`) BEFORE OS account creation (`UserShell=/usr/bin/false`, `IsHidden=1`, locked auth, `NFSHomeDirectory=cfg.Home`, primary group `staff` + IPC group `cfg.Group`).
    3. Immediately capture OS-assigned `UID`/`GID` and persist `created_uid` (`last_verified_phase: "account_created"`).
    4. Materialize/verify `0700 seatUID:seatGID` home + `.tmp` + `rt.Workspace`, `<run_dir>/<seat>/` (`0755 root:wheel`), `<run_dir>/<seat>/proxy/` (`0750 opUID:socketGID`), `<run_dir>/<seat>/sanctuary/` (`0770 seatUID:socketGID`).
    5. Verify `UID >= 500`, locked auth, `UserShell == /usr/bin/false`, `IsHidden == 1`, home, and IPC group.
    6. ONLY AFTER steps 2–5 succeed, atomically publish `0644 root:wheel` `.haligward-seat.json` marker (skipping rewrite if existing valid marker matches) and advance `last_verified_phase` to `"identity_ready"`.
    7. Recovery: if OS account exists without `.haligward-seat.json`, auto-resume is permitted ONLY when `.ops/<seat>.op.json` has `last_verified_phase == "account_created"` AND `!account_preexisted` AND persisted `created_uid > 0` matches the live OS account UID alongside `target_user`/`target_home` and all locked/hidden/group invariants. Interruption in `creating_account` BEFORE `created_uid` was persisted MUST fail closed (`ambiguous_seat_account_ownership`, never blindly adopting an account).

- `HW-SEAT2-003` (`decided`): **Complete Darwin `sun_path <= 100` Bytes Preflight (`HS-IPC-005`):**
  - `MaxUnixSocketPathBytes = 100`.
  - Preflight MUST resolve and validate EVERY effective Unix socket path (after Darwin canonicalization) BEFORE any host mutation:
    1. `ResolvedHostSocket` (`runtime.socket`)
    2. `ResolvedRunnerSocket` (`filepath.Join(SanctuaryHome, "sessions", Execution, "runner.sock")`)
    3. `SupervisorSocket` (when configured/supplied)
    4. `SignSocket` (when `zero_secret != nil`: on `v2`, defaults to operator-writable `<run_dir>/<seat>/proxy/sign.sock` with client-only endpoint grant, NEVER root-only `0755` `<run_dir>/<seat>/`)
    5. Every `unix_socket_endpoints[].path`
    6. Every `proxy.apis[].vault_socket` (explicit OR resolved default `<opHome>/.vaultward-pq/broker.sock` when `vault_ref != ""` — always passed explicitly to `haligward-proxy` so ambient `$VAULTWARD_BROKER_SOCK` cannot drift)
  - Any effective path exceeding 100 bytes MUST fail closed (`unix_socket_path_too_long`, exit `2`).
  - `SanctuaryStart`, `SanctuaryControl`, `SanctuaryAttach`, and `cmd/haligward-seat sanctuary ...` MUST consume the resolved `SanctuaryHome` and `Socket` from `ResolvedSeatPolicy`.

- `HW-SEAT2-004` (`decided`): **Declarative `proxy` Spec, Unified Effective Port, Full Generation Convergence & Empty-Mount Retirement:**
  - `SeatProxyConfig` (`v2`, required): `listen_port` (`1024..65535`; if `runtime.proxy_port != 0`, MUST equal `listen_port`; propagated everywhere as `EffectiveProxyPort`), `block_unknown *bool` (MUST be explicitly `true`, else `proxy_block_unknown_required`), optional `operator_user`, `operator_home`, `passthrough_ports` (default `[443]`, `1..65535`), `apis []SeatProxyAPIMountSpec` (restricted declarative subset of `seatproxy.APIPolicySpec`: `provider`, `host`, `mount`, `upstream`, `macro_env_var`, `url_env_var`, `match_paths`, `match_methods`, `deny_methods`, `header`, `macro`, mutually exclusive `token_file` strictly inside `<opHome>` OR `vault_ref` + optional `vault_socket`; zero inline tokens, zero `token_env`).
  - **Deterministic Credential-Free Policy Compilation (`BuildDesiredProxyPolicy`):**
    - Because legacy `plugins` are explicitly refused on `v2` (`HW-SEAT2-001`), the complete effective proxy rule set comes exclusively from `proxy.apis[]`.
    - Non-empty `proxy.apis[]` compiles to canonical sorted `haligward-proxy-policy/v1` JSON (`desiredPolicySHA256 = sha256(exactBytes)`).
    - Empty `proxy.apis[]` produces `desiredPolicyBytes = nil`, `desiredPolicySHA256 = ""`: `proxy-apply` MUST remove obsolete `<opHome>/.haligward/proxy/<seat>/policy.json`, relaunch without `--policy`, and confirm `policy_sha256 == ""` & `capability_rules == 0`; root `apply` MUST retire obsolete capability env vars and managed proxy artifacts from `<seat_home>/.haligward-proxy/` and `.zshenv`.
  - **Full Proxy Generation Convergence (`cmd/haligward-proxy` + `internal/seatproxy`, additive backward-compatible):**
    - `runSummary` (`proxy-ready.json`) adds additive `omitempty` non-secret fields: `pid`, `started_at`, `instance_id` (128-bit random hex), `policy_sha256` (exact loaded `--policy` bytes, `""` if absent), `block_unknown` (`bool`), `passthrough_ports` (`[]int`), `requested_harnesses` (`[]string`), `loaded_harnesses` (`[]string`), `ca_bundle_sha256` (SHA-256 of exact published `ca-bundle.pem` bytes — system roots + ephemeral CA), `env_digest` (canonical SHA-256 of generated non-secret `profiles.*.seat_env` + `capability_env`), `artifacts` (`map[string]string`, bounded `<= 32` entries in `--seat-env-dir` -> `sha256:<hex>`), `effective_config_sha256` (canonical SHA-256 of `{seat_id, listen_addr, block_unknown, passthrough_ports, requested_harnesses, loaded_harnesses, policy_sha256}`), and `artifacts_sha256` (canonical SHA-256 of `{artifacts, env_digest}`).
    - `GET /healthz` preserves exact body `"ok\n"` (`200 OK`) and emits 3 non-secret headers: `X-Haligward-Proxy-Instance`, `X-Haligward-Proxy-Config-SHA256`, `X-Haligward-Proxy-Artifacts-SHA256`.
    - `proxy-apply`, `apply`, and `verify` MUST read `proxy-ready.json` via `proxyMetadata(..., allowedOperatorUID)`, **recompute** `effective_config_sha256` and `artifacts_sha256` from the receipt fields to verify self-consistency, assert desired `seat_id`, `listen_addr`, `block_unknown == true`, `policy_sha256`, every `requested_harnesses` entry present in `loaded_harnesses`, `ca_bundle_sha256 == artifacts["ca-bundle.pem"]`, AND confirm live `GET /healthz` (`200 "ok"`, no proxy/redirects) matches all 3 headers.
    - Root `apply` copies verified public `ca-bundle.pem` and dummy macro files from `<run_dir>/<seat>/proxy/env/` (`O_NOFOLLOW`, `opUID`-owned, `mode & 0022 == 0`, `nlink == 1`) into `<seat_home>/.haligward-proxy/`, verifies every copied file against `ready.Artifacts[name]` (incl. `ca_bundle_sha256`), and re-verifies live `/healthz` `Instance` + `Artifacts-SHA256` AFTER copying (closing copy TOCTOU).

- `HW-SEAT2-005` (`decided`): **One Authoritative `ResolvedSeatPolicy`, Extended `seatfirewall.Policy`, Client-Only `unix_socket_endpoints[]` & Full Policy-Aware SBPL Validation:**
  - Introduce ONE version-aware `resolveSeatPolicy(cfg, effectiveDirs, opID) (ResolvedSeatPolicy, error)` consumed identically by sibling inspection, `SeatUp`/`upLocked`, `AcquireSeatSandboxLaunch`/`acquireSeatSandboxLaunchLocked`, `SeatStatus`, `Apply`, and `Verify`.
  - **Version-Aware Self & Cross-Seat Overlap Matrix:**
    - On `v2`: `SeatUnixSocketDirs`, `ExternalUnixEndpoints`, and `ReservedProxyDir` (`Dir(proxy_ready_file)`) MUST be mutually disjoint (`unix_socket_overlap` / `runtime_dir_collision`). On `v1`: preserve legacy shared-dir self-grants verbatim.
    - Cross-seat comparison across ALL registered manifests (mixed `v1`/`v2`) AND pending claims MUST check the complete symmetric matrix (case-insensitive on Darwin): `dirs <-> dirs`, `dirs <-> endpoints`, `endpoints <-> endpoints`, `proxyDir <-> proxyDir`, `proxyDir <-> dirs`, `proxyDir <-> endpoints`, `ports <-> ports`, and `claimedExecSegments <-> claimedExecSegments`.
  - Extend **`seatfirewall.Policy`** (`internal/seatfirewall/firewall.go`) with `UnixSocketEndpoints []string` and add **`ValidateProfileForPolicy(pol Policy, profile string) error`** alongside legacy `ValidateProfile`/`ValidateProfileFamily`.
  - EVERY `v2` SBPL compilation, admission (`bringup.go:1547`), status/inspection (`bringup.go:1841`), and activation (`bringup.go:2479`) call site MUST dispatch through `ValidateProfileForPolicy`; legacy validators remain strictly for `v1`.
  - `ValidateUnixSocketEndpoint(path)`: clean abs path, `len <= 100B`, single encoder `encodeSBPLLiteral` (printable ASCII excluding `"`, `\`, `(`, `)`, `;`, whitespace, controls), symlink-free (`verifyNoUnixDirSymlinks` + Darwin `/tmp|/var|/etc` canonicalization), neither `path` nor `filepath.Dir(path)` in forbidden roots/subtrees.
  - Empirically verified minimal Darwin SBPL rules per endpoint `P` (`D = filepath.Dir(P)`):
    - Deny block (before file allows, deduplicated with `protectedSeatParentDirs`): `(deny file-write* (subpath "<D>"))` and `(deny file-read-data (subpath "<D>"))` (leaving Darwin `O_SEARCH`/`file-read-metadata` traversal active while denying `readdir`/`bind`/`unlink`/sibling-connect).
    - Network allow block: ONLY `(allow network-outbound (remote unix-socket (literal "<P>")))` (zero bind/inbound/file-allow rules).
  - `ValidateProfileForPolicy` mechanically verifies exact denied-parent and client-only literal sets against `pol`.

- `HW-SEAT2-006` (`decided`): **Declarative `tooling` Provenance, Approved Shared Binary Digests, Managed Skills Inventory & Collision-Free Unified Environment:**
  - **`shared_bins[]` (`{ name, sha256, required? }`):**
    - Restricted binary grammar (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`), hard-denies host-only/privileged binaries (`haligward-seat`, `haligward-proxy`, `haligward-firewall`, `sudo`, `su`, `launchctl`, `dscl`, `security`, `ssh-keygen`, `ssh-agent` -> `forbidden_shared_binary`).
    - **Authoritative Approved Release Policy (`R1:25`):** In `v2`, EVERY entry in `tooling.shared_bins[]` MUST provide a pinned 64-hex `sha256` (`unpinned_shared_binary`). Optional `tooling.approved_platform_digests` (`map[string]string` of pinned 64-hex `sha256`) governs any implicitly required platform/harness binaries: `v2` `apply` NEVER silently stages unpinned operator binaries into `/opt/haligward/bin` (an implicit platform binary not in `shared_bins[]` or `approved_platform_digests` is accepted ONLY if already installed in `shared_bin_dir` as verified `root:wheel 0755` `nlink == 1` non-symlink; staging any new/updated binary requires an approved pinned `sha256`!).
    - Required-Binary Mode (`RequireDestOnly: true`): verifies `shared_bin_dir/<name>` directly (never bypassing via `/opt/homebrew/bin`), checks `sha256`, regular file, `nlink == 1`, zero symlinks, `root:wheel 0755` even when hash already matches; missing required binary fails closed (`required_binary_missing`).
    - Serialized under `<LockDir>/.bins.lock` (`LOCK_EX`, Level 2; never nested with `.registry.lock`); cross-seat conflicting pinned `sha256` fails closed (`shared_bin_version_conflict`). `Apply` calls `SyncBins` ONCE explicitly and passes `SkipSyncBins: true` to identity setup. Shared binaries survive single-seat rollback/remove.
  - **`skills[]` (`{ name, source, sha256? }`) & `skill_roots[]`:**
    - Non-empty `skill_roots[]` required whenever `skills[]` or `agents_md_source` is set; roots MUST be clean abs non-symlink dirs owned by root or `opUID`, `mode & 0022 == 0`, outside seat home/`/tmp`/`/etc`/`/var`.
    - Each `skill.source` inside `skill_roots[]` is either a single regular file OR a directory of `<= 64` regular non-symlink files (`<= 1 MiB`/file, `<= 4 MiB` total). Digest: file SHA-256 for single file; canonical tree SHA-256 (`<posix_relpath>\0<file_sha256>\n`, sorted) for directory.
    - Descriptor validation on ALL skill files & `agents_md_source`: `openat(O_NOFOLLOW)`, `Fstat` (`S_IFREG`, `Nlink == 1`, `mode & 0002 == 0`, owner in `{0, opUID}` and `!= seatUID`, Darwin extended ACL check rejecting unexpected write/seat ACLs), bounded `io.LimitReader` copy.
    - Managed inventory `<seat_home>/.haligward-managed/inventory.json` records `map[relpath]sha256` (pure content map, no timestamp/random ID). First publication onto an existing unmanaged destination file MUST fail closed (`unmanaged_destination_conflict`, never overwriting unrelated seat files). Update/removal verifies on-disk SHA-256 matches `inventory.json` (`managed_file_locally_modified` on conflicting update; preserve & warn on removal). Recoverable publication writes `.inventory.pending` storing `{ previous_hashes, intended_hashes }` before file renames and atomically commits `inventory.json` after renames so interrupted runs deterministically distinguish old vs new bytes!
  - **`agents_md_source` + `template_vars`:** `agents_md_source` inside `skill_roots[]` (`<= 256 KiB`). Pure literal `{{VAR_NAME}}` substitution ONLY (zero `text/template` execution); keys `^[A-Z][A-Z0-9_]{0,63}$`, values `<= 256` UTF-8 bytes, zero control/BiDi chars, undefined `{{VAR}}` -> `undefined_template_var`, secret key names & secret value patterns -> `secret_pattern_rejected`.
  - **Collision-Free Unified `v2` Environment (`resolveSeatEnvV2`):**
    - Validates the COMPLETE slice of derived `(key, value, source)` tuples BEFORE constructing a map (catching duplicate derived `<PROVIDER>_DUMMY_MACRO` keys before collapse!).
    - Declares ONE canonical owner for each shared proxy/TLS binding (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, rebased to `<seat_home>/.haligward-proxy/ca-bundle.pem`), rejects conflicting declarations across harness macros, `proxy.apis[]` macros/URLs, `unix_socket_endpoints[].env_var`, and `tooling.env_allowlist` (`env_var_collision` / `reserved_env_var_forbidden`), and applies secret-key and secret-value pattern rejection (`secret_pattern_rejected`) to `env_allowlist`.
    - Delivers the EXACT same `ResolvedEnv` map to direct Sanctuary launch (`sanctuarySpec`), `plan.json`, `RunAsSeat` admission env, and the POSIX single-quoted `# >>> haligward-seat MANAGED ENV >>>` block in `.zshenv` (skipped if bytes unchanged; removed if empty).

- `HW-SEAT2-007` (`decided`): **Unified Lock Protocol Across Both Ownership Modes, Readable Pending Claims, Authoritative Content-Based `ActiveGenerationDigest`, Crash-Safe Launch Recovery & Typed Adapters:**
  - **Pure Zero-Mutation Preflight First:** Validate schema, `sun_path <= 100B`, operator identity, `EffectiveDirs`, tooling/templates/env, exact serialized registry JSON size (`<= 65,536B` after default expansion and formatting!), and read-only collision scan BEFORE creating/acquiring any lock. `--dry-run` acquires ZERO locks, creates ZERO files/dirs, exits `0` on valid plan or `2` on refusal.
  - **Unified Total Lock Order (0 AB-BA, 0 Recursive Lock, Both Ownership Modes):**
    - Level 1: `<LockDir>/<seat>.lock` (`LOCK_EX` for `Apply`, `Remove`, `SeatUp`, `SeatDown`, root `RegisterSeats`; `LOCK_SH` for standalone `AcquireSeatSandboxLaunch`). Batch `--all`/`--discover` acquires one `<seat>.lock` at a time in sorted seat order.
    - Level 2 (disjoint, never nested with each other, never acquiring Level 1):
      - **`<registryDir>/.registry.lock`** (`LOCK_EX`, owned by the registry owner so BOTH root AND operator-owned non-root `v1` `register` acquire the EXACT SAME lock file!). Inside `.registry.lock`, `Apply` calls `registerLocked` (zero recursive `<seat>.lock`!). Non-root `register` is restricted strictly to `v1` seats and MUST fail closed (`v2_requires_root`) if `<registryDir>/<seat>.json` is `v2` OR an operator-readable pending claim exists at `/opt/haligward/etc/claims/<seat>.claim.json`!
      - `<LockDir>/.bins.lock` (`LOCK_EX` for `/opt/haligward/bin` staging).
    - Level 3: `<LockDir>/<seat>.admitted.lock` (`LOCK_EX`, held by `registerAdmittedProcess`, idempotent `unregister`, and `removeAdmittedProcesses`) -> `<PFTokenDir>` (`LOCK_EX`) -> `<sessionDir>/host.lock` (`LOCK_EX|LOCK_NB`).
    - **Post-lock authoritative re-read:** `SeatUp`, `SeatDown`, `Apply`, and `Remove` ALWAYS re-read the registered manifest (or verify `--config` SHA-256 preimage) AFTER acquiring `<seat>.lock`.
    - **Lock-held verification admission (`acquireSeatSandboxLaunchLocked`):** Used inside `Apply` (holding `<seat>.lock` `LOCK_EX`), preserving SBPL profile validation + `.admitted.lock` PID registration without recursive `flock`. Plugin verification injected via CLI callback `PluginVerifyFunc` (zero `seatprobe <-> seatplugins` import cycle).
    - **Idempotent `unregister`:** Bound to `ActivationGeneration`; if `<seat>.admitted.json` is absent (`ENOENT`) or entry absent, returns `nil` without recreating an empty file.
  - **Operator-Readable Non-Secret Pending Claims (`/opt/haligward/etc/claims/<seat>.claim.json`, `0755 root` dir, `0644 root` file, ZERO secrets):**
    - Published under `<registryDir>/.registry.lock` during Stage-1 `apply` BEFORE stopping in `awaiting_dependency` / `awaiting_proxy`. Records `operation_id`, `seat`, `listen_port`, `unix_socket_dirs`, `unix_socket_endpoints`, `reserved_proxy_dir`, `execution`, `shared_bins`, `pending_retirement`.
    - Inspected alongside `<registryDir>/*.json` by EVERY cross-seat collision check (`apply`, `register`, standalone `SeatUp`, and non-root `proxy-apply` read-only scan).
    - Unpublished claims can be explicitly cancelled via `sudo haligward-seat remove --seat <name> --confirm` (clears claim + `.ops` when no active runtime/proxy exists).
    - While `pending_retirement == true`, `apply` and `SeatUp` MUST refuse activation (`seat_retirement_pending`).
  - **Content-Based `ActiveGenerationDigest` & Crash-Safe Launch Recovery:**
    - Extend `seatLaunchState` (`<LockDir>/<seat>.state.json`, additive `omitempty` preserving `v1` compat) with `ActivationGeneration`, `LaunchAttempted`, `ActiveGenerationDigest` (pure canonical content SHA-256 over `{config_digest, resource_policy, sbpl_sha256, effective_proxy_config_sha256, proxy_artifacts_sha256, tooling_content_sha256, plan_sha256}` — zero timestamps or random IDs!), and `Verified`.
    - Persist `LaunchAttempted: true` + `ActivationGeneration` + `ActiveGenerationDigest` + `Verified: false` BEFORE detached `sanctuary_start`. On resume, inspect `seatLaunchState` + authenticated `proc_listpids`/`LOCAL_PEERPID` and reconstruct or cleanly stop prior launch via `downLocked` before starting anew.
    - Required extended `verify` runs INSIDE `upLocked`'s rollback boundary (`rollbackNew`); failure on a newly started seat triggers full rollback (`stop` + remove `.sb` + `ensureZeroSeatPIDs`, preserving `.state.json` if ambiguous).
    - Promote `Verified = true` ONLY after required `verify` succeeds (NEVER under `--skip-verify`; `--skip-verify` returns `status: "applied_unverified"`, `ok: true`, and never qualifies for `unchanged`).
    - Fast-path `unchanged` requires: `seatLaunchState.Verified == true && seatLaunchState.ActiveGenerationDigest == desiredDigest` AND live `SeatStatus` + proxy `/healthz` healthy AND read-only SHA-256 verification of all managed files in `inventory.json` (plus `plan.json` & `.haligward-proxy/*`) matching expected hashes!
  - **Result Adapters & Deterministic Exit Codes:**
    - Typed adapters (`adaptProvision`, `adaptSyncBins`, `adaptRegister` verifying `status in {"registered","updated"}` AND manifest digest readback, `adaptSeatUp`, `adaptSeatDown`, `adaptCheckIsolation`) normalize every failed report into `*SeatError{Code, Kind, Message, Cause}` while preserving legacy `v1` batch APIs.
    - Single CLI exit-code mapping (`apply`, `remove`, `proxy-apply`, `proxy-remove`, `verify`): `0` success/unchanged/applied_unverified/valid-dry-run; `1` runtime/verify error; `2` usage/validation/custody/collision/confirmation refusal; `3` explicit `WaitingError` (`awaiting_dependency`, `awaiting_proxy`, `awaiting_proxy_retirement`, structured JSON `{ok:false, status:"awaiting_*", ...}`).

- `HW-SEAT2-008` (`decided`): **Extended `verify` & Strict Operation-Bound 2-Phase `remove` / `proxy-remove`:**
  - `haligward-seat verify` extends `CheckIsolation` + `seatplugins.VerifyAll` (via lock-held admission inside `Apply`) + `SeatStatus` with: (1) `v2` proxy convergence + receipt digest recomputation + seat-local `ca-bundle.pem` digest, (2) negative Darwin Seatbelt network egress probe, (3) negative POSIX/cross-UID/parent-`readdir` checks + `ScanSeatForSecrets` 0 findings, (4) `unix_socket_endpoints[]` `<= 100B` / `S_IFSOCK` / parent-deny / seat-sandboxed `O_SEARCH` traversal checks, (5) optional `--live-smoke` (generic proxy + declared endpoint connect smoke).
  - **Strict Operation-Bound 2-Phase Teardown:**
    - `sudo haligward-seat remove --seat <name> --confirm` (refuses without `--confirm` exit `2`; `--dry-run` zero writes exit `0`):
      - Phase A: acquires `<seat>.lock`, persists `operation_id` + `pending_retirement: true` on `.ops` & claim, runs `downLocked` (stops Sanctuary, removes `<seat>.sb`, confirms zero seat PIDs, clears `.state.json`/`.admitted.json`), cleans `<run_dir>/<name>/sanctuary`. If `v2` proxy is configured and no valid operation-bound `retired.json` exists (OR proxy `/healthz` is still reachable): retains `<registryDir>/<name>.json` + claim (`pending_retirement: true`) and exits `3` (`awaiting_proxy_retirement`) with exact command `haligward-seat proxy-remove --seat <name> --operation-id <op_id> --confirm`.
      - Operator runs `haligward-seat proxy-remove --seat <name> [--operation-id <op_id>] --confirm` (non-root; refuses root `custody_violation` & missing `--confirm` exit `2`; verifies operator matches `.ops`/claim identity): boots out `gui/<opUID>/works.relux.haligward-proxy.<name>`, removes ONLY managed plist `works.relux.haligward-proxy.<name>.plist`, managed `policy.json`, and managed runtime files (`proxy-ready.json`, `env/`) — **preserving operator-managed input files (e.g. `token_file`s) and `audit.jsonl`!** — and writes `0600` operator-owned `<run_dir>/<name>/proxy/retired.json` (`operation_id`, `seat`, `operator_uid`, `retired_at`, `plist_removed: true`).
      - Phase B (re-run `sudo haligward-seat remove --seat <name> --confirm`): verifies BOTH valid `retired.json` (matching current `operation_id`, `seat`, `operator_uid`, `plist_removed: true`) AND unreachable proxy `/healthz` (no absent-readiness-file shortcut!), THEN under `<registryDir>/.registry.lock` deletes `<registryDir>/<name>.json`, claim, and `.ops/<name>.op.json`, leaving `/opt/haligward/bin` and OS user `hw-*` intact (printing explicit `sudo haligward-seat delete --seat <name> --apply`), exits `0`.

- `HW-SEAT2-009` (`decided`): **Crash, Partial-Failure, Recovery & `v1`-Compat Transition Table (14 States):**
  - Covers: (1a) `--dry-run` zero writes exit `0`; (1b) preflight refusal incl. serialized `> 65,536B` zero writes exit `2`; (2) concurrent writers serialized via `<seat>.lock` + `<registryDir>/.registry.lock` + post-lock manifest re-read + readable claims; (3) `.bins.lock` staged shared binaries with approved pinned digests surviving single-seat rollback/remove; (4) interrupted account creation (`creating_account` before `created_uid` refuses `ambiguous_seat_account_ownership`; `account_created` with matching `created_uid` + locked/hidden/group verifies & completes marker); (5) missing external socket -> durable claim + `awaiting_dependency` exit `3`; (6) unconverged proxy -> durable claim + `awaiting_proxy` exit `3`; (7) `proxy-apply` convergence via `proxy-ready.json` digest recomputation + 3 `/healthz` headers (`Instance`, `Config-SHA256`, `Artifacts-SHA256`); (8) empty `proxy.apis[]` retires `policy.json`, capability env vars, and seat proxy artifacts; (9) `.inventory.pending` (`previous_hashes` + `intended_hashes`) recovers interrupted materialization & refuses unmanaged destination overwrites; (10) `LaunchAttempted` persisted before detach recovers crashed startup, and failed extended `verify` inside `upLocked` triggers `rollbackNew`; (11) `unchanged` fast-path verifies `Verified == true`, content-based `ActiveGenerationDigest`, live health, AND on-disk managed files; (12) changed `resource_policy`/endpoints/proxy/tooling performs controlled replacement (`downLocked(prev)` -> publish -> `upLocked(new)` -> `verify`); (13) 2-phase `remove` -> operation-bound `proxy-remove` (preserving inputs & `audit.jsonl`) -> finalize `remove` + idempotent `unregister`; (14) `seat-config/v1` 100% preserved.

- `HW-SEAT2-010` (`decided`): **Executable Rule-to-Vector Conformance Matrix (`CONF-020`, Scoped Go Verification):**
  - Offloaded verification on `work-mac` runs `go vet` and `go test -race -count=1` on active provider packages (`./cmd/haligward-seat/... ./cmd/haligward-proxy/... ./internal/seatprobe/... ./internal/seatfirewall/... ./internal/seatproxy/... ./internal/seatplugins/... ./internal/harnessregistry/...`).
  - Acceptance evidence explicitly distinguishes root-skipped tests from executed passes, records Darwin client-only Unix socket traversal/connect evidence under Seatbelt, verifies staged arm64 codesigned binaries on read-only live `v1` seats + isolated temp `v2` fixtures (positive & refusal), and explicitly records that installed-binary live `v2` acceptance runs during operator cutover per zero-live-mutation policy.

## 3. State Machine, Verdict Semantics & Data Model
- **Convergence State Machine:** `Declared(v2) -> Preflight(schema, <=64KiB serialized, sun_path<=100B, opID, EffectiveDirs, collisions/claims) -> SyncBins(.bins.lock) -> IdentityV2(creating_account -> account_created -> identity_ready) -> ClaimPublished(claims/<seat>.claim.json) -> [MissingEndpoint: AwaitingDependency(rc=3) | UnconvergedProxy: AwaitingProxy(rc=3)] -> OperatorProxyApply(gui/<opUID>, policy, ready+healthz) -> Materialize(workspace, skills/inventory.pending, AGENTS.md, plan.json, seat-local proxy artifacts, .zshenv) -> RegisterLocked(.registry.lock) -> UpLocked(LaunchAttempted -> SBPL ValidateProfileForPolicy -> Sanctuary -> KernelCheck -> LockHeldVerify -> Verified=true) -> Active -> [RemovePhaseA(pending_retirement, downLocked, rc=3) -> OperatorProxyRemove(retired.json) -> RemovePhaseB(unregister, clear claim/ops, rc=0)]`.
- **Exit Codes:** `0` success/unchanged/applied_unverified/valid-dry-run; `1` runtime/verify failure; `2` usage/schema/custody/collision/preflight/confirmation refusal; `3` resumable `WaitingError` (`awaiting_dependency`, `awaiting_proxy`, `awaiting_proxy_retirement`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **Config Versions:** `seat-config/v1` (preserved verbatim), `seat-config/v2` (closed `DisallowUnknownFields()`).
- **New/Extended CLIs:** `haligward-seat proxy-apply`, `haligward-seat proxy-remove`, `haligward-seat apply`, `haligward-seat remove`, `haligward-seat verify [--live-smoke]`; `haligward-proxy run` additive readiness fields + 3 `/healthz` headers.
- **Closed Refusal Codes:** `unsupported_seat_config_version`, `v1_v2_field_mismatch`, `proxy_required_in_v2`, `runtime_dir_collision`, `conflicting_plan_config`, `missing_session_plan`, `custody_violation`, `root_required`, `operator_identity_required`, `inconsistent_runtime_override`, `ambiguous_seat_account_ownership`, `unix_socket_path_too_long`, `proxy_port_collision`, `proxy_port_mismatch`, `proxy_block_unknown_required`, `proxy_not_converged`, `unix_socket_overlap`, `forbidden_shared_binary`, `unpinned_shared_binary`, `required_binary_missing`, `binary_digest_mismatch`, `shared_bin_version_conflict`, `unapproved_tooling_source`, `unmanaged_destination_conflict`, `managed_file_locally_modified`, `undefined_template_var`, `secret_pattern_rejected`, `reserved_env_var_forbidden`, `env_var_collision`, `v2_requires_root`, `seat_retirement_pending`, `confirmation_required`, `awaiting_dependency`, `awaiting_proxy`, `awaiting_proxy_retirement`.

## 5. Honest Threat Model & Security Invariants
- **Privilege & Custody Isolation:** Strict root/operator/seat separation prevents root from touching operator credentials/home/LaunchAgents, prevents `gui/501` hardcoding, and binds operator identity durably in `.ops` across resume and retirement.
- **SBPL & IPC Boundary Integrity:** Client-only literal endpoints deny parent `file-write*` and `file-read-data` while preserving Darwin `O_SEARCH` traversal, verified by closed-world AST validation (`ValidateProfileForPolicy`) across every `v2` activation, admission, and status path, and protected against APFS case-folded self/cross-seat overlap.
- **Stale-Proxy & Copy TOCTOU Defense:** Recomputing `effective_config_sha256` and `artifacts_sha256` from `proxy-ready.json`, matching 3 live `/healthz` headers, verifying copied seat-local bytes against `ready.Artifacts`, and re-checking `/healthz` after copying closes stale-file and rotation races.
- **Tooling Provenance & Local-Edit Preservation:** Pinned `sha256` shared binaries, fd-validated (`O_NOFOLLOW`, `Nlink==1`, ACL-checked) approved `skill_roots`, pure `{{VAR}}` substitution, unmanaged-destination refusal, and `.inventory.pending` dual-hash recovery prevent arbitrary file disclosure, template injection, or seat data clobbering.
- **Deadlock & Orphan Prevention:** Strict 3-level lock hierarchy (`<seat>.lock` -> `<registryDir>/.registry.lock` | `.bins.lock` -> `.admitted.lock` -> `PFTokenDir` -> `host.lock`) shared across both ownership modes, lock-held verification admission, pre-detach `LaunchAttempted` persistence, rollback inside `upLocked`, and idempotent `unregister` eliminate AB-BA deadlocks, recursive `flock`, duplicate Sanctuary processes, and orphan admission files.

## 6. Conformance Matrix (`HW-SEAT2-001..010` -> `CONF-020`)
| Rule ID | Verification Target | Executable Test Vector (`CONF-020`, `TOOL-003`) |
|---|---|---|
| `HW-SEAT2-001` | Shared decoder, `v1`/`v2` gating (incl. `null`), uncapped standalone `v1`, 64 KiB `v2`, distinct runtime dirs, `runtime.command` plan & workspace | `internal/seatprobe::TestSeatConfigV2DecodeAndV1Compat` |
| `HW-SEAT2-002` | Custody refusal, durable `OperatorIdentity`, `EffectiveDirs`, operator-home subtree refusal, `sudo`/`RootOnly`, `v2` `/usr/bin/false` + `IsHidden=1` + interrupted creation | `internal/seatprobe::TestCustodyMatrixOperatorResolutionAndRootDestinations` |
| `HW-SEAT2-003` | `sun_path` 99/100/101B boundaries on host/runner/supervisor/sign/endpoint/vault sockets + `sanctuary` resolved runtime | `internal/seatprobe::TestUnixSocketPathLengthBoundaries` |
| `HW-SEAT2-004` | Port collisions, mandatory `block_unknown`, `ca_bundle_sha256`, `env_digest`, `effective_config_sha256`, `artifacts_sha256`, 3 `/healthz` headers, post-copy recheck, empty-mount retirement | `internal/seatprobe::TestProxyConvergenceAndEmptyMountRetirement` + `cmd/haligward-proxy::TestProxyReadinessConvergenceHeaders` |
| `HW-SEAT2-005` | `Policy.UnixSocketEndpoints`, `ValidateProfileForPolicy` across all `v2` consumers, mixed `v1`/`v2` symmetric overlap matrix, live Darwin `sandbox-exec` client traversal/sibling-deny | `internal/seatfirewall::TestSeatbeltClientEndpointsAndPolicyValidation` + `internal/seatprobe::TestMixedV1V2SymmetricOverlapMatrix` |
| `HW-SEAT2-006` | Pinned `shared_bins`, host-only denylist, cross-seat digest conflict, fd/ACL-validated `skills`, `.inventory.pending`, unmanaged-dest refusal, `{{VAR}}`, collision-free `ResolvedEnv` | `internal/seatprobe::TestToolingProvenanceInventoryAndUnifiedEnv` |
| `HW-SEAT2-007` | Pure preflight incl. serialized size, unified `<registryDir>/.registry.lock`, readable claims, lock-held verify, post-lock re-read, `LaunchAttempted` recovery, `ActiveGenerationDigest`, `unchanged` file check, adapters & exit codes | `internal/seatprobe::TestApplyOrchestratorTransitionsAndRecovery` |
| `HW-SEAT2-008` | Extended `verify` negative checks, operation-bound 2-phase `remove` -> `proxy-remove` (preserving inputs & `audit.jsonl`) -> finalize, idempotent `unregister` | `internal/seatprobe::TestVerifyAndTwoPhaseCustodyTeardown` |
| `HW-SEAT2-009` | All 14 crash/partial-failure/recovery/`v1`-compat transition table states | `internal/seatprobe::TestCrashRecoveryTransitionTable14States` |
| `HW-SEAT2-010` | Scoped `work-mac` `go vet` + `go test -race -count=1`, staged arm64 codesigned binaries, live `v1` read-only + temp `v2` Darwin Real-Seam | `cmd/haligward-seat::TestApplyCLIV2Contracts` + recorded Darwin Real-Seam evidence |

---

## 5. SSOT Registries & Schemas

### REG-001: Haligward Closed Manifest Schema, Provider Role, Diagnostic & Refusal Code Registry

- **Key:** `REG-001` · **Type:** `registry` · **State:** `accepted` · **Support:** `supported` · **Depth:** `4` · **Revision:** `r5` (`rev_ddph4wcmajpf5ud2swqwlvcfki`)
- **Grounded On:** `SPEC-004`, `SPEC-005`, `SPEC-006`, `SPEC-007`, `SPEC-017`, `SPEC-018`, `SPEC-019`, `SPEC-020`
- **Supports:** `CONF-001`, `CONF-009`, `CONF-010`, `CONF-011`, `CONF-012`, `CONF-013`, `CONF-014`, `CONF-020`

# REG-001: Haligward Closed Manifest Schema, Provider Role, Diagnostic & Refusal Code Registry

## 1. Abstract & Registry Governance
This closed registry is the authoritative SSOT for all admitted manifest schema versions, provider roles, `agentquery` operations, security diagnostic codes, and deterministic refusal codes implemented in live Haligward (`SPEC-004`..`SPEC-020`; compiled snapshot: `.spec/SPEC-COMPILED.md`). Implementations MUST fail closed on unlisted schema versions, unknown fields, or unrecognized enum values.

## 2. Closed Live Schema Versions (Strictly Verified Against Live Code)
- **`agent-context.json`:** `1, 2, 3, 4, 5` (v3=`startup_verification`, v4=`skill_capabilities`, v5=`skill_files`).
- **`agent-mcp.json`:** `1`.
- **`context.lock`:** `1` (`hash_version=1`), `2, 4, 5, 6` (`hash_version=2`; v3 rejected; v4=project-context/settings, v5=`skill_plan`, v6=skill integrity).
- **`agent-skill.json` / `csk-skill.json`:** `1, 2, 3, 4, 5, 6, 7, 8, 9` (v8=`script-worker-v1`, v9=`draft-sources-v2`; v10+ rejected).
- **`Skillfile.json` / `Skillfile.lock`:** `1, 2, 3` / `1`.
- **`.csk-install.json`:** `1, 2, 3, 4, 5, 6`.
- **`source-policy.json`:** `1, 2`.
- **`.agent-environment.json`:** `1, 2, 3, 7` (v7=Codex Seed C; v4..6 and v8+ rejected).
- **Machine `config.json`:** `1, 2, 3, 5, 7, 11, 12` (v2=`security_posture`, v3=hash waivers, v5=`environments`/`credential_store`/`runtimes`, v7=`launcher_extensions`, v11=`startup_verification`, v12=`providers`/`attachments`/`presets`; v4,6,8,9,10 rejected).
- **Launch & Snapshot Fragments:** launch `v2`, `v4` (Muse), `v7` (flag-home); snapshots `v1`, `snapshot-launch-v1`, `snapshot-launch-v2`.
- **Seat / Proxy / Mail Contracts:** `seat-config/v1`, `haligward-proxy-policy/v1`, `seatmail-v1`, `runtime-provider/v1`, `session-host/v1`, `seat-provider/v1`, `egress-firewall/v1`.
- **Canonical JSON (`CCJ-1`):** UTF-8 no BOM, bytewise sorted keys, zero whitespace, integers strictly in `[-(2^53-1), 2^53-1]`, no floats/exponents.

## 3. Closed Provider Roles (`SPEC-007`) & `agentquery` Ops (`SPEC-012`)
- **5 Provider Roles (`providers.*`):** `runtime_provider` (`HALIGWARD_RUNTIME_PROVIDER`, default `haligward-pantheon`), `session_host` (`HALIGWARD_SESSION_HOST`, default `haligward-sanctuary`), `seat_provider` (`HALIGWARD_SEAT_PROVIDER`, default `haligward-seat`), `capability_proxy` (`HALIGWARD_CAPABILITY_PROXY`, default `haligward-proxy`), `egress_firewall` (`HALIGWARD_EGRESS_FIREWALL`, default `haligward-firewall`).
- **`haligward` `agentquery` ops:** read (`runtimes`, `tiers`, `profiles`, `environments`, `sessions`, `summary`); mutate (`use_profile`).
- **`haligward-configurator` `agentquery` ops:** read (`status`, `vocabularies`, `knobs`, `runtimes`, `credential_stores`, `env`, `top`, `providers`, `attachments`, `presets`, `get_preset`, `validate`); mutate (`set_credential_store`, `unset_credential_store`, `set_runtime`, `enable_runtime`, `disable_runtime`, `unset_runtime`, `set_env`, `unset_env`, `set_top`, `unset_top`, `set_startup_verification`, `set_provider`, `unset_provider`, `set_attachment`, `unset_attachment`, `set_preset`, `unset_preset`, `add_runtime_model`, `remove_runtime_model`).

## 4. Closed Diagnostic & Refusal Code Families
- **Context & Skill (`SPEC-004`, `SPEC-005`):** `unsupported_schema_version`, `dependency_cycle`, `relative_path_escape`, `lock_digest_mismatch`, `materialized_drift_detected`, `mcp_server_conflict`, `skill.broken_relative_reference`, `skill.skill_md_size_exceeded`, `skill.hidden_unicode_injection`, `skill.secret_detected`, `skill.script_missing_shebang`, `skill.script_not_executable`, `ccj1_invalid_number`, `ccj1_bom_forbidden`, `source_policy_denied`; `codex-quick-validate-v1` exit codes `0|1|2|3`.
- **Environment & Provider (`SPEC-006`, `SPEC-007`):** `unsupported_env_marker`, `env_not_found`, `env_drift_detected`, `preflight_failed`, `snapshot_corrupt`, `unknown_provider_role`, `invalid_provider_executable`, `provider_disabled`, `provider_not_found`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_response`.
- **Seat, Proxy, Firewall & Mail (`SPEC-017`..`SPEC-020`):** `invalid_seat_id`, `seat_not_found`, `seat_home_not_private`, `seat_secret_detected`, `seat_private_key_forbidden`, `seat_workspace_escape`, `proxy_host_denied`, `proxy_path_denied`, `ssrf_target_denied`, `sign_peer_denied`, `sign_key_mismatch`, `sign_namespace_denied`, `sign_op_forbidden`, `firewall_forbidden_uid`, `firewall_invalid_port`, `firewall_unsafe_route_override`, `mail_invalid_signature`, `mail_expired`, `mail_replay_detected`, `mail_recipient_mismatch`, `mail_unknown_sender`, `mail_unknown_cipher`.

---

## 7. Executable Conformance Suites

### CONF-001: Haligward Core Context, Skill, CCJ-1, SkillCheck & Managed-Home Conformance Suite (SPEC-004, SPEC-005, SPEC-006)

- **Key:** `CONF-001` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r5` (`rev_whta5aqf5pt4xt7tmywnxekbie`)
- **Grounded On:** `REG-001`, `SPEC-004`, `SPEC-005`, `SPEC-006`

# CONF-001: Haligward Core Context, Skill, CCJ-1, SkillCheck & Managed-Home Conformance Suite (SPEC-004, SPEC-005, SPEC-006)

- **Governing SPECs:** `SPEC-004`, `SPEC-005`, `SPEC-006`, `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/contextpkg/contextpkg_test.go,internal/contextlock/contextlock_test.go,internal/contextmaterialize/contextmaterialize_test.go,internal/skillcheck/skillcheck_test.go,internal/ccj/ccj_test.go,internal/envmarker/envmarker_test.go,internal/crossconformance/crossconformance_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-001` (`go test -race -count=1 ./internal/contextpkg/... ./internal/contextlock/... ./internal/contextmaterialize/... ./internal/skillcheck/... ./internal/ccj/... ./internal/envmarker/... ./internal/crossconformance/...`)

## Positive & Negative Test Vectors
1. **Context Closure & Materialization (`SPEC-004`):** Relative requires containment, lock v1/2/4/5/6 determinism, Kahn order + precedence, `curator-root-context-v2` header/hash drift detection.
2. **Skill Packaging & 4 Guards (`SPEC-005`):** Schema v1..9 admission (v10 refused), two-level filtering, broken links, `SKILL.md` size cap, hidden Unicode/secret rejection, script shebang/exec checks, `CCJ-1` safe integers & no floats, `codex-quick-validate-v1` exit codes `0..3`.
3. **Managed Homes (`SPEC-006`):** `.agent-environment.json` v1/2/3/7 (Codex Seed C), flag-home transport v7, immutable snapshots v1/v2.

---

### CONF-002: Configurable Per-Harness Credential Store Conformance Vector Suite (SPEC-009)

- **Key:** `CONF-002` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_knxujr2jb34lkm4iklqeqme6wy`)
- **Grounded On:** `SPEC-009`

# CONF-002: Configurable Per-Harness Credential Store Conformance Vector Suite (SPEC-009)
## Executable Conformance Vector Suite for SPEC-009 (HW-CRED-001..010)
- **Runner Tool:** `TOOL-001` (`go test -race -count=1 ./...`)
- **Vector Paths:**
  - `internal/config/credential_store_test.go` — Schema 5/7 grammar for `"*"` machine defaults + per-profile overrides, alias rejection in raw config, non-lockable/user-owned enforcement, atomic refusal.
  - `cmd/haligward/env_credential_store_test.go` (in `cmd/haligward/env_credential_store_test.go`) — CLI 2-segment shorthand (`credential_store.<harness>`), wildcard (`credential_store.*.<harness>`), per-profile override (`credential_store.<profile>.<harness>`), precedence (`profile > * > native`, explicit profile `native` overrides `*`), alias canonicalization (`agy`, `claude`, `codex`, `kimi`), profile-named collision safety (`codex`), malformed atomic refusal.
  - `internal/envprofile/antigravity_test.go` & `internal/envprofile/credential_store_conformance_test.go` — Antigravity `darwin`/`linux` x `native`/`keychain`/`file` x `shared`/`isolated` matrix, plus dangling-vs-live stale link transition safety.
  - `internal/envprofile/credential_policy_test.go` — Cross-harness matrix (`claude_code`, `codex_cli`, `opencode`, `pi`, `kimi_code`, `muse`): non-Muse adapters admit `native|keychain|file` without artificial refusal; `keychain` omits file-link passthrough; `muse` refuses `keychain` (`environment_credential_store_unsupported`); malformed/unreadable native Codex `config.toml` fails closed; Codex `isolated` under keyring/keychain refuses (`environment_isolated_unsupported`).
  - `internal/envfragment/antigravity_test.go` — Flag-home boundary accepts `keychain` + `env: {}` and `file` + `env: {"AGY_CLI_FORCE_FILE_TOKEN_STORAGE":"true"}`, refuses every mismatch.
  - `cmd/haligward/muse_credential_mutants_test.go` — All 14 Muse narrowing mutants killed.

---

### CONF-004: Host Harness & Model Availability Registry Conformance Suite (SPEC-010)

- **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r5` (`rev_caejy6w2eseqchsjtmtmxzmpu4`)
- **Grounded On:** `SPEC-010`

# CONF-004: Host Harness & Model Availability Registry Conformance Suite (SPEC-010)
## Executable Conformance Vector Suite for SPEC-010 (HW-RUN-001..009)
- Runner Tool: TOOL-001 (go test -race -count=1)
- Vector Paths:
  - internal/config/runtimes_test.go — Schema 5/7/11 acceptance vs frozen schema 1-3 refusal, system-config refusal & non-lockable check, closed fields/tiers/reasoning/credential_store grammar, duplicate model ID & raw alias rejection, atomic file immutability on refusal, EffectiveJSON backwards compatibility for schema 1-3, ClaudeAuth config-equality compatibility.
  - cmd/haligward/runtime_test.go — End-to-end CLI round-trip for runtime set (--enabled, --disabled, --binary, --adapter, --credential-store, repeatable --model, --models-json, --clear-models, --notes, --json), enable, disable, unset, list (--json, --enabled), guide (--json, --all), alias normalization (agy, claude, codex, kimi), zero-config guide behavior, hermetic PATH binary availability detection, credential_store sync with env config & env resolve, schema promotion preserving security posture, and atomic malformed refusals.
  - cmd/haligward/command_help_test.go / cmd/curator/command_help_test.go — TestRegisteredSubcommandHelpNoWrites across all runtime subcommands.

---

### CONF-005: haligward-configurator & Shared Machine Config Engine Conformance Suite (SPEC-011)

- **Key:** `CONF-005` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_qjzwlufa53q3uyufiiudhztsnm`)
- **Grounded On:** `SPEC-011`

# CONF-005: haligward-configurator & Shared Machine Config Engine Conformance Suite (SPEC-011)
## Conformance Vector Suite for SPEC-011 (`haligward-configurator`)
Executable Go test suites validating `HW-CFG-001..009`:
1. **`internal/machineconfig/machineconfig_test.go`**:
   - Positive & negative tests for `ShowEnv`/`SetEnv`/`UnsetEnv` (2-segment & 3-segment `credential_store`, bidirectional `runtimes` sync, `isolation`, `overlays`, `source_signers`, `mcp_package_allowlist`, system lock refusal).
   - Positive & negative tests for `ShowTop`/`SetTop`/`UnsetTop` (`security_posture` schema `1->2` promotion, `adapter_mode`, `default_agents`, locked-key refusal, secret key `build_ssh`/`build_https` refusal, atomic disk preservation on error).
   - `BuildConfiguratorGuide` with existing config, missing config (`config.exists=false`), locked system config, and secret-free projection checks.
   - `BuildRuntimeGuide` and `SetRuntime`/`ToggleRuntime`/`UnsetRuntime` parity.
2. **`cmd/haligward-configurator/main_test.go`**:
   - CLI end-to-end tests for `guide` (Markdown & `--json` `haligward-configurator-guide/v1`, zero-config & configured), `show`, `validate`, `get`/`set`/`unset` (top-level & `environments.*` forwarding), `env show|set|unset`, `runtime guide|list|set|enable|disable|unset`, `startup-verification`, `--config <path>`, zero-write `-h`/`--help`/`help`, and stderr/exit-code contracts.
   - Cross-CLI parity test verifying mutations made via `haligward-configurator` are immediately visible to `haligward runtime guide` and `haligward env config show` (and vice versa).
3. **Regression & Boundary Gates**:
   - CLI surface parity across compatibility aliases (`SPEC-013`).
   - Zero harness-ID literals in `internal/machineconfig/*.go` and `cmd/haligward-configurator/*.go`.
   - `skills/haligward-configurator/SKILL.md` exists, <= 45 lines, valid YAML frontmatter, zero hardcoded host paths/secrets.
   - Full `-race -count=1` execution via `TOOL-001`.

---

### CONF-006: Agent-Facing API (agentquery) & Ordered Model Onboarding Conformance Suite (SPEC-012)

- **Key:** `CONF-006` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r5` (`rev_rqlv5zyaveyfofbuxecsziyudi`)
- **Grounded On:** `SPEC-012`

# CONF-006: Agent-Facing API (agentquery) Conformance Suite for haligward & haligward-configurator (SPEC-012)
## Conformance Vector Suite for SPEC-012 (Agent-Facing API on `haligward` & `haligward-configurator`)
Executable Go test suites validating `HW-API-001..009`:
1. **`internal/agentapi/agentapi_test.go`**:
   - Client schema (`haligward q` / `m` / `guide`): `schema()`, `guide()`, `guide(topic=...)`, `runtimes()` with filters (`enabled`, `harness`, `tier`, `available`), field projection (`{ id models }`), presets (`minimal`, `overview`, `full`), `tiers()`, `profiles()`, `environments()`, `sessions()` (with & without sanctuary state dir), `summary()`, semicolon batching (`runtimes(); tiers(); summary()`), `compact` vs `json` rendering, and `use_profile` dry-run/apply.
   - Configurator schema (`haligward-configurator q` / `m` / `guide`): `schema()`, `guide()`, `status()` (zero-config & configured), `vocabularies()`, `knobs(group=...)`, `runtimes()`, `credential_stores()`, `env()`, `top()` (including secret refusal), `validate()`, and all mutations (`set_credential_store`, `unset_credential_store`, `set_runtime`, `enable_runtime`, `disable_runtime`, `unset_runtime`, `set_env`, `unset_env`, `set_top`, `unset_top`, `set_startup_verification`) including Layer-1 enum `AllowedValues` recovery hints, `--dry-run` zero-write proof, `--confirm` destructive guard, and system-lock refusal.
2. **CLI Integration Tests (`cmd/haligward-configurator/main_test.go` & `cmd/haligward/agent_api_test.go`)**:
   - End-to-end CLI execution of `haligward guide`, `haligward schema`, `haligward q 'runtimes()'`, `haligward q 'runtimes() { id models }; summary()' --format json`, `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `haligward-configurator m 'set_credential_store(...)' --dry-run`, destructive `--confirm` refusal & acceptance, cross-CLI mutation visibility, `TestRegisteredSubcommandHelpNoWrites`, and `skills/haligward-configurator/SKILL.md` lint.
3. **Boundary & Race Gates**:
   - CLI surface parity across compatibility aliases (`SPEC-013`).
   - Zero harness-ID literals in `internal/agentquery/`, `internal/agentapi/`, `cmd/haligward-configurator/`, and `cmd/haligward/agent_api.go`.
   - Zero PII/personal paths/hostnames in Git.
   - Full `-race -count=1` via `TOOL-001`.

4. **Rust Configurator & Ordered Model Onboarding (`HW-API-009`):** `crates/haligward-shell/tests/config_providers_api.rs` verifies 1-command `runtime add-model` / `remove-model` ordered writes (`catalog_first` for add, `config_first` for remove), real `runtime-provider/v1` temp-HOME validation, `catalog_commit_incomplete` recovery guidance, and `--dry-run` parity via `TOOL-006` (`rust-test 0.2.4`).

---

### CONF-007: Haligward Zero-Downtime Legacy Compatibility & 3-Tier Fallback Conformance Suite (SPEC-013)

- **Key:** `CONF-007` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_pj5xnfjf6ru3ffkvgvyd3buvxm`)
- **Grounded On:** `SPEC-013`

# CONF-007: Haligward Zero-Downtime Legacy Compatibility & 3-Tier Fallback Conformance Suite (SPEC-013)
## Conformance Vector Suite for SPEC-013 (Haligward Brand Migration)
1. **3-Tier Manager Path & Env Fallback (`internal/config/manager_paths_test.go`, `internal/globalbins/manager_env_test.go`, `internal/shell/manager_paths_test.go`, `internal/buildrepo/trustedexec_test.go`):**
   - Precedence `HALIGWARD_CONFIG > HALIGWARD_HOME > ARCHON_CONFIG > ARCHON_HOME > CURATOR_CONFIG > CURATOR_HOME`.
   - File fallback `~/.haligward/config.json > ~/.archon/config.json > ~/.curator/config.json` with fail-closed non-`NotExist` check.
   - System config precedence `/etc/haligward/config.json > /etc/archon/config.json > /etc/curator/config.json`.
   - Protected roots include `.haligward`, `.archon`, and `.curator`.
   - POSIX & PowerShell shell hooks match exact 3-tier resolution.
2. **CLI & Agent-Facing API (`internal/agentapi/agentapi_test.go`, `cmd/haligward-configurator/main_test.go`, `cmd/haligward/agent_api_test.go`):**
   - `haligward guide`, `haligward q 'runtimes()'`, `haligward-configurator guide`, `haligward-configurator q 'schema()'`, `skills/haligward-configurator/SKILL.md` lint, Sanctuary sessions fallback (`~/.haligward/sanctuary/sessions` -> `~/.archon/sanctuary/sessions`), `diff -rq cmd/haligward cmd/curator` empty.
3. **Landing Site (`relux-works/haligward-landing`):**
   - `go vet ./...`, `go build ./tools/spec-sync`, `go test -race -count=1 ./...`, `node --check site/app.js`, zero stale `relux-works/archon` URLs or `Archon` visible copy.
4. **Live Cross-Host Parity:**
   - Identical SHA-256 for `haligward` & `haligward-configurator` on both Macs, compat symlinks verified, `haligward` + `archon` resolve live `~/.archon/config.json` cleanly.

---

### CONF-008: Declarative LaunchSpec, Fleet Up & Provider Integration Conformance Suite (SPEC-015, SPEC-016)

- **Key:** `CONF-008` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r4` (`rev_5lxvhilpmdve2ugrqjgiyubdc4`)
- **Grounded On:** `SPEC-015`, `SPEC-016`

# CONF-008: Declarative LaunchSpec, Fleet Up & Provider Integration Conformance Suite (SPEC-015, SPEC-016)
## 1. Abstract, Scope & Non-Goals
Executable conformance vector suite verifying `SPEC-11` (`HW-SEAT-001..004`, `HW-VER-001..002`, `HW-SAN-001`) across `haligward-pantheon`, `haligward`, and `haligward-sanctuary`.

## 2. Vector Inventory & Runner Mapping
- `props.runner_tool`: `TOOL-001` (`go test -race -count=1`)
- `props.vector_path`: `pkg/launchspec/launchspec_test.go`, `pkg/capabilitydrift/drift_test.go`, `cmd/haligward/up_test.go`, `cmd/haligward/doctor_test.go`, `internal/sessionhost/reminders_test.go`, `internal/sanctuarycli/up_test.go`
- Positive vectors: declarative `launch.json` round-trip & compile (`agy`/`claude`/`codex`), sticky override persistence vs `--once` non-mutation, 1-line banner formatting, `resume: "last"` using `runtime.json` `last_conversation_id` vs `--continue` fallback, `backend` defaulting to `native`, sliding window `[current-2..current]` admission, live CLI capability probe pass, `sanctuary up --all`/`--tag`, reminder latest-wins coalescing in interactive & headless queues, hard-stop/revive zero-loss `GoalChain`/`Reminders`/`WakeHooks`.
- Negative vectors: unknown fields / raw `command` field rejected in `launch.json`, seat traversal (`../bad`) rejected, missing `launch.json` on `up`, major version cutover refusal, missing required flag drift detection (`capability_drift_missing_flag`), schema drift detection (`capability_drift_schema`).

---

### CONF-009: Config-Driven Provider Registry (providers.*) & Drop-In Mock Replaceability Suite (SPEC-007)

- **Key:** `CONF-009` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r4` (`rev_zw2hwjyk6estak7vbx5pcqll4e`)
- **Grounded On:** `REG-001`, `SPEC-007`

# CONF-009: Config-Driven Provider Registry (providers.*) & Drop-In Mock Replaceability Suite (SPEC-007)

- **Governing SPEC:** `SPEC-007` (`HW-PROV-001..009`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/providers/providers_test.go,internal/providers/replaceability_test.go,internal/harnessboundary/check_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-002` (`go test -race -count=1 ./internal/providers/... ./internal/harnessboundary/...`)

## Positive & Negative Test Vectors
1. **Zero Compile-Time Coupling:** Verify `haligward/go.mod` has zero `haligward-pantheon` dependency and `harnessboundary` passes.
2. **Closed 5-Role Config & Precedence:** Verify flag > env (`HALIGWARD_*`) > `config.json providers.*` > default `haligward-*`, unknown role refusal (`unknown_provider_role`), disabled provider refusal (`provider_disabled`), and `haligward-configurator` `providers`/`set_provider`/`unset_provider`.
3. **Mock Drop-In Replaceability:** Verify mock `figantheon`, `figantuary`, `figaseat`, and `figaproxy` executables replace default providers end-to-end with zero Haligward code changes.

---

### CONF-010: OS Seat Provider (haligward-seat) & Zero-Secret Provisioning Conformance Suite (SPEC-017)

- **Key:** `CONF-010` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r4` (`rev_s3gn5qy4h75wbd6fmc62262ene`)
- **Grounded On:** `REG-001`, `SPEC-017`

# CONF-010: OS Seat Provider (haligward-seat) & Zero-Secret Provisioning Conformance Suite (SPEC-017)

- **Governing SPEC:** `SPEC-017` (`HW-SEAT-001..009`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/seatstore/seatstore_test.go,internal/seatprobe/seatprobe_test.go,cmd/haligward-seat/main_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-003` (`go test -race -count=1 ./internal/seatstore/... ./internal/seatprobe/... ./cmd/haligward-seat/...`)

## Positive & Negative Test Vectors
1. **Zero-Secret Guard:** Verify `zero_secrets_in_seat` passes on clean seat (`*.pub` + `insteadOf` + dummy auth) and fails closed (`seat_secret_detected`) when any private key or real bearer token is planted.
2. **Worktree & Provider Boundary:** Verify `git-cow` / `git worktree` staging/cleanup and provider-driven `seatprobe` invocation via `providers.session_host` / `providers.runtime_provider`.

---

### CONF-011: Capability Proxy (Mode A/B, Allowlist, sign.sock) & Per-Seat Firewall Conformance Suite (SPEC-018, SPEC-019)

- **Key:** `CONF-011` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r4` (`rev_jk44lasjgmf7ha3jho6h275yzq`)
- **Grounded On:** `REG-001`, `SPEC-018`, `SPEC-019`

# CONF-011: Capability Proxy (Mode A/B, Allowlist, sign.sock) & Per-Seat Firewall Conformance Suite (SPEC-018, SPEC-019)

- **Governing SPECs:** `SPEC-018` (`HW-PROXY-001..010`), `SPEC-019` (`HW-FW-001..008`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/seatproxy/proxy_test.go,internal/signsock/signsock_test.go,internal/seatfirewall/firewall_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-004` (`go test -race -count=1 ./internal/seatproxy/... ./internal/signsock/... ./internal/seatfirewall/...`)

## Positive & Negative Test Vectors
1. **Allowlist vs Non-Allowlist Leak Tests:** Positive token injection on allowlisted HTTPS host/path; negative `injected=false` on passthrough CDN; negative `403 proxy_host_denied` on unlisted host; negative `ssrf_target_denied` on loopback/RFC1918/metadata targets.
2. **Real `git commit -S` via `sign.sock`:** End-to-end signed commit with zero private keys in seat + negative refusal of non-`git` SSHSIG namespaces, raw SSH login blobs, wrong UID, and key-add ops.
3. **Firewall Dry-Run & VPN Safety:** Verify macOS PF anchor + Linux `nftables` dry-run output blocks direct egress/DNS for seat UID, rejects UID 0/operator UID, and emits zero `route-to` overrides.

---

### CONF-012: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Conformance Suite (SPEC-020)

- **Key:** `CONF-012` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r4` (`rev_sohtqro2lydkhultbd26xexyzy`)
- **Grounded On:** `REG-001`, `SPEC-020`

# CONF-012: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Conformance Suite (SPEC-020)

- **Governing SPEC:** `SPEC-020` (`HW-MAIL-001..008`), `REG-001`
- **Vector Paths (`props.vector_path`):** `pkg/seatmail/seatmail_test.go,pkg/seatmail/shadow_pair_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-001` (`go test -race -count=1 ./pkg/seatmail/...`)

## Positive & Negative Test Vectors
1. **Positive Sign, Encrypt & Shadow-Pair:** Verify Ed25519 sign/verify, `CipherPlugin` Encrypt-then-Sign, `Resolver`, `sanctuary-ipc` transport, and `shadow-pair` bidirectional exchange.
2. **Negative Security Guards:** Verify refusal of tampered payload/headers (`mail_invalid_signature`), expired envelopes (`mail_expired`), replayed nonce IDs (`mail_replay_detected`), mismatched `to` (`mail_recipient_mismatch`), and unknown sender/cipher.

---

### CONF-013: Differential Go-vs-Rust+Lean4 Parity, Strip-Boundary, d617 & B1-B22 Security Regression Conformance Suite (SPEC-021, SPEC-022)

- **Key:** `CONF-013` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r6` (`rev_2dq7k7ubw6asuuk3po4wxfuaoy`)
- **Grounded On:** `REG-001`, `SPEC-021`, `SPEC-022`

# CONF-013: Differential Go-vs-Rust+Lean4 Parity, Strip-Boundary, d617 & B1-B22 Security Regression Conformance Suite (SPEC-021, SPEC-022)

- **Governing SPECs:** `SPEC-021` (`HW-CORE-001..010`), `SPEC-022` (`HW-KNOB-001..010`), `REG-001`
- **Vector Paths (`props.vector_path`):** `conformance/vectors/dir036-rust-lean-parity.json,conformance/vectors/d617-meta-keeper.json,conformance/vectors/b1-b22-regressions.json`
- **Runner Tool (`props.runner_tool`):** `TOOL-006` (`lake build && cargo test --workspace && rust-test --remote <alias> --worker-sha256 <sha> --timeout 300`)

## 1. Formal Proof Gate (Lean 4 — `lean/HaligwardCore`)
1. **`lake build` Zero-`sorry` Gate:** All `52` manifest-gated Lean 4 theorems mandated by `FSPEC-001` (`HW-FCORE-001..063`) & `PROOF-001` (`SpecModel` + `Refinement` + `Proofs` + `CheckAxioms`) compile cleanly with zero `sorry` and `{propext, Classical.choice, Quot.sound}` only via `TOOL-009` (`rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam`).
2. **Core Purity & LOC Ceiling Gate (`HW-CORE-001`, `HW-CORE-002`):**
   - `cargo check -p haligward-core --no-default-features` succeeds under `#![no_std]` + `#![forbid(unsafe_code)]`.
   - CI LOC ratchet (`SPEC-028` `HW-PRESET-007`) verifies `core <= 7,490`, `shell <= 11,050`, `lean <= 5,200`, `production <= 25,800`, `tests <= 17,000`, and `grand_total <= 42,800`.
   - Zero references to `DELETE_FOREVER` subsystems (`godriver`, `rustsource`, `swiftpm*`, `npm*`/`pnpm*`/`yarn*`, `artifactpolicy`, `scriptworker`, `cmd/curator`, `muse`/`opencode`/`pi`/`cursor`/`gemini`/`windsurf`).

## 2. Differential Go-vs-Rust+Lean4 Parity Vectors (`CONF-001..009` + `d617`)
1. **`relux-meta-keeper` (`d617`) Compatibility Gate (`HW-CORE-010`):** Replay pinned `d617` context/profile/skill manifests, `context-lock` v1/v2/v4/v5/v6 files, `.agent-environment` markers v1..v4, and `haligward profile install/sync` + `haligward-configurator` wire transcripts; byte-identical emitted context, lock integrity digest, and exit codes vs reference Go baseline.
2. **Closure & `EmittedOrder` Parity (`HW-CORE-006`):** Verify same-repo single-commit inheritance, cycle refusal, non-root `weights` refusal, weight-primary ordering (explicitly verifying differing weights reorder dependents ahead of dependencies), and equal-weight dependency-first lexicographic tie-breaking.
3. **4-Harness Managed-Home & Skill Guards (`HW-CORE-003`, `HW-CORE-005`):** Verify `antigravity`, `claude_code`, `codex_cli`, `kimi_code` isolation, disabled-harness zero-effect, 4 SPEC-005 guards, `codex-quick-validate-v1`, CCJ-1 roundtrip, and `Refuse(unsupported_executable_skill)` on compiled-command manifests.
4. **Native SSHSIG/Ed25519 & Crypto-Agile Vectors (`HW-CORE-007`):** Positive Ed25519 commit & tag verification, negative tag-to-commit substitution (`tag_commit_binding_mismatch`), negative unknown/reserved PQ algorithm (`Close(signer_alg_unsupported)` with zero classical fallback).

## 3. Live Defect Regression Vectors (`B1–B22` — `SPEC-022`)
1. **Typed Knob Addressing (`B1/B1a/B1b/B4/B5`):** `source_signers.github.com/example/repo` set/show/unset + `set_source_signers`/`unset_source_signer`; dotted profile `team.prod` across `permissions`/`overlays`/`isolation`/`credential_store`; unlocked `isolation.*.codex_cli`.
2. **Schema & Hardening (`B2/B3/B9/B10/B11`):** Monotone `schema_version: 12` preservation under `credential_store`/`runtimes` edits; system v12 acceptance; waiver `hash_version` on v11/v12; refusal of `HALIGWARD_SYSTEM_CONFIG` override & non-`ENOENT` stat errors -> `Close(policy_path_untrusted)`; system-locked `hardened` dominance over `schema_version: 1` and `require_source_signers: false`.
3. **AgentQuery, Dry-Run & RMW Atomicity (`B6/B7/B8/B17/B18/B22`):** Shared dry-run/apply validation observation parity (`O_RDONLY` lock trust/metadata check, snapshot/lock/floor/schema validation) explicitly separated from apply-only `O_RDWR|O_CREAT`+`flock`/RO-mount I/O and preparation-retry vs final `config_preimage_changed` refusal; rejection of malformed bools/enums/duplicate args/duplicate JSON keys; unified 4-harness alias normalization (`agy/claude/codex/kimi`); concurrent-writer `config_preimage_changed` refusal; zero delete-before-rename; reload failure -> `Unavailable`.
4. **Provider Hardening & Cache Collision (`B12/B13`):** Hardened refusal of `HALIGWARD_*_PROVIDER`, config-error -> `Close`, explicit child env allowlist, >1 MiB stdout -> `Close(provider_response_overflow)`, and distinct cache paths for `example.com/a_b/c` vs `example.com/a/b_c`.
5. **Go Seat Stack Regression Gate (`B20/B21` — coordinated with `CONF-011`/`CONF-012`):** Verify Go seat stack fixes for `seatmail` `[exp, exp+skew]` replay window, capacity-exhaustion refusal, nil-cache refusal, sender/cipher binding, and `seatfirewall` uint32 UID bounds, deny-all validation, ICMP rule caveat, and `pfctl -X` release.

---

### CONF-014: Legacy Curator DTO Compat, Zero-Exec Inert Materialization (0o600), providers.skill_runtime (script-worker-v1) & Real haligward-shell Black-Box E2E Suite (SPEC-023)

- **Key:** `CONF-014` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r6` (`rev_jr4t7ha6avpw3w4f67yoimktdq`)
- **Grounded On:** `REG-001`, `SPEC-007`, `SPEC-021`, `SPEC-023`

# CONF-014: Legacy Curator DTO Compat, Zero-Exec Inert Materialization (`0o600`), `providers.skill_runtime` (`script-worker-v1`) & Real `haligward-shell` Black-Box E2E Suite (SPEC-023)

## 1. Abstract, Scope & Non-Goals
This conformance suite defines the executable verification contract for `SPEC-023`, covering:
1. **Lean 4 Proof & Axiom Gate (`T1..T6`):** Machine-checked extraction (`Charon -> Aeneas -> Lean 4`) and proof of all 6 `SPEC-023` obligations (`T1..T3 -> skill_admission_sound` `HW-FCORE-059`, `T4..T5 -> skill_capability_undeclared_enforced` `HW-FCORE-060`, `T6 -> inert_file_mode_sound` `HW-FCORE-061`, plus `skill_support_mask_parse_iff` `HW-FCORE-062..063`) with compile-time `T1..T6` proposition assertions in `CheckAxioms.lean` with `0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only, zero `bv_decide`, and verified mutation controls (`M1..M10`).
2. **Legacy Curator DTO Normalization & Lock Compat Vectors (`CONF-014` JSON vectors):** Schema-banded positive and negative parsing of `agent-context.json` (`1..=5`) and `agent-skill.json` / `csk-skill.json` / `agents/runtime.json` (`1..=9`), `codex_settings` normalization, `capabilities` validation, `withheld` hard-exclusion non-resurrection, `allow_exec` lock compatibility, and zero `npm`/`pnpm`/`yarn`/`swift`/`node` runtime modes.
3. **Inert Materialization `0o600` Regression Gate:** Positive and negative black-box tests proving Git `100755` files under `scripts/` and `references/` materialize strictly as `0o600` (`mode & 0o777 == 0o600`) across all enabled harnesses, while out-of-band `chmod +x` triggers drift detection.
4. **Unified `providers.skill_runtime` (`skill-runtime/v1`) & Drop-In Mock Gate:** Opt-in absence check (binary on `PATH` without config refuses `1284`), Phase-1 `haligward-skill-runtime` (`python3-v1`, `sh-v1`) positive/negative capability, env isolation, timeout process-group kill, output overflow zero-leak, SHA-256 verification, path confinement, argv-only metacharacter safety, Phase-2 `go-v1`/`cargo-v1` refusal vs mock advertisement admission, and third-party drop-in mock (`figaruntime`) parity.
5. **Real `haligward-shell` Black-Box CLI E2E Suite:** End-to-end execution of the real compiled `haligward` and `haligward-skill-runtime` binaries against real temporary signed Git repositories (`profile install`, `profile sync`, `skill check`, `skill exec`, `doctor`, legacy Curator multi-skill composition, and `CONF-013` Gate 4 LOC + strip-boundary check).

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals:**
- Network access to external Git hosts during automated unit/conformance runs (all E2E git repos are created locally in ephemeral `/tmp` directories with real Ed25519 SSH signatures).
- Testing kernel-specific Linux Landlock/netns isolation inside the `#![forbid(unsafe_code)]` builtin runner.

## 2. Terminology & Numbered Rule Inventory
- `CONF-014-01` (`decided`): **Lean 4 `0 sorry` & Standard Axioms Gate:** `rust-test proof` (`lake build` + `CheckAxioms.lean`) MUST pass with parent theorems `skill_admission_sound`, `skill_capability_undeclared_enforced`, `inert_file_mode_sound`, and `skill_support_mask_parse_iff` registered in `requiredTheorems` and all 6 `T1..T6` propositions independently asserted in `CheckAxioms.lean` and using ONLY `{propext, Classical.choice, Quot.sound}`.
- `CONF-014-02` (`decided`): **Core Scalar & Admission Parity Gate:** `haligward-core-tests` and `conformance/vectors/dir050-skill-runtime.json` MUST exhaustively verify the `mode x observation x advertised x source_verified` matrix, `SkillCapabilitySet` all-5-bit enforcement, `SkillExecRequest` bounds (`1..=300`, `t < provider_t`, `1..=131072`), `INERT_MODE_FORBIDDEN_MASK = 0x0E5B`, and `ALL_ERRORS` count `44` with unique non-zero codes.
- `CONF-014-03` (`decided`): **Legacy Curator v1..9 Normalization & Diagnostics Gate:** Valid legacy `agent-context.json` v1..5 and `agent-skill.json`/`csk-skill.json`/`agents/runtime.json` v1..9 manifests (including `go-v1` + `build_roots` and `script-worker-v1` + `runtime_roots`) MUST install cleanly in inert `mode: full|context`, withhold `build_roots ∪ runtime_roots ∪ script paths`, emit sorted `skill_commands` diagnostics, and refuse `mode: runtime` without an enabled `providers.skill_runtime` with `1284`.
- `CONF-014-04` (`decided`): **Inert `0o600` Negative Security Gate:** Any skill containing Git `100755` scripts or files MUST materialize strictly `0o600` on disk in every enabled harness; out-of-band `chmod 0o700` MUST be reported as drift.
- `CONF-014-05` (`decided`): **`providers.skill_runtime` (`skill-runtime/v1`) Black-Box Security Gate:** Real binary E2E MUST verify: (a) opt-in refusal when unconfigured; (b) allowlisted `env_read` visible & ambient secret hidden; (c) undeclared unenforceable capability refused `skill_capability_denied`; (d) `2x` output overflow refused `skill_exec_bounds_exceeded` with `0` leaked output bytes; (e) timeout kills child AND grandchild PIDs; (f) `..`/symlink escape & `script_sha256` mismatch refused; (g) shell metacharacters in argv (`["; touch pwn"]`) treated as literal data; (h) `go-v1`/`cargo-v1` refused by Phase-1 builtin and admitted by mock provider advertising bits `0x2`/`0x4`; (i) `npm-v1`/`swift-v1`/`node-v1` rejected; (j) wrong protocol envelope fails `Close`.
- `CONF-014-06` (`decided`): **LOC Ceiling & Strip-Boundary Gate:** `CONF-013` Gate 4 MUST pass with `SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`, zero `STRIPPED_NAMES` hits (with legacy `script_worker` `COMPAT_EXCEPTIONS` removed), and a permanent plant control verifying `ScriptWorkerV1` trips `strip-boundary` while `ScriptV1` does not.
## 3. State Machine, Vector Categories & Execution Model
- **Suite Layout:**
  1. `lean/HaligwardCore/Proofs.lean` + `CheckAxioms.lean`: Theorems `T1..T6` proved against freshly Aeneas-extracted `HaligwardCore.lean` via `<alias>` (`rust-test proof`).
  2. `crates/haligward-core-tests`: Exhaustive scalar admission matrix, capability bitset matrix, exec bounds edge cases, `check_inert_file_mode` (`0x0E5B`), `ALL_ERRORS == 44` uniqueness, and verdict-kind lattice checks.
  3. `conformance/vectors/dir050-skill-runtime.json`: Language-neutral JSON vectors covering legacy Curator v1..9 manifests, `agents/runtime.json`, `codex_settings`, withheld-root non-resurrection, `allow_exec` lock reading, `skill-runtime/v1` wire DTOs, banned modes (`npm-v1`/`swift-v1`/`node-v1`), and core admission/capability/inert-mode ops.
  4. `crates/haligward-shell/tests/e2e_cli.rs` & `crates/haligward-conformance/src/mock.rs`: Real black-box CLI E2E against ephemeral signed Git repos + `haligward-skill-runtime` + drop-in mock provider `figaruntime`.

## 4. Runner Contract, Exit Codes & Deterministic Pass/Fail Criteria
- **Runner Tool:** `TOOL-006` (`rust-test --remote <alias> --worker-sha256 <sha> --timeout 300 --format compact lint|test|security|proof`).
- **Pass Criteria:**
  - `lint`: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`, `#![forbid(unsafe_code)]`, `cargo check -p haligward-core --no-default-features` -> EXIT 0.
  - `test`: `cargo nextest run --workspace` + `cargo test --doc --workspace` (including `e2e_cli`, `conf013`, `conf014`, `dir050-skill-runtime.json`, and `figaruntime` drop-in mock) -> EXIT 0.
  - `security`: `cargo audit` (0 vulns) + `cargo deny --locked check` (0 errors) -> EXIT 0.
  - `proof`: `lake build` + `CheckAxioms.lean` (`0 sorry`, `{propext, Classical.choice, Quot.sound}` only, all `52` manifest-gated obligations registered + `T1..T6` compile-time proposition assertions) -> EXIT 0.
  - Gate 4 LOC: `SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`, `strip-boundary == 0` hits, planted `ScriptWorkerV1` fails gate while `ScriptV1` passes.

## 5. Honest Threat Model & Mutation Controls (`M1..M10`)
- **Mutation Controls:** Every core and boundary check MUST be backed by mutation resistance:
  - `M1`: weakening `check_support` trips `T2` & `T3`.
  - `M2`/`M3`: admitting `Absent` or `Unavailable` handshake trips `T1` & core verdict tests.
  - `M4`: dropping `source_verified` trips `T2` (`sv = false`).
  - `M5`/`M6`: weakening `check_cap` (`&& -> ||`) or omitting a bit (`0x02`) trips `T4`.
  - `M7`: changing `timeout_seconds >= provider_timeout_seconds` to `>` trips `T5` (`300/300`).
  - `M8`: relaxing `INERT_MODE_FORBIDDEN_MASK` (`0x0E5B -> 0x0E12` or `0x0E02`) trips `T6` (`0o700`/`0o664` witnesses).
  - `M9`: omitting any parent theorem from `CheckAxioms.requiredTheorems` / `proof-manifest.json` OR weakening/removing any `T1..T6` conjunct clause trips `CheckAxioms.lean` compile-time `T1..T6` proposition assertions and `rust-test 0.2.4 proof-tree`.
  - `M10`: introducing `ScriptWorkerV1` in owned source trips `strip-boundary`.
- **Residual TCB Boundaries:** OS filesystem TOCTOU between script SHA-256 verification and interpreter `execve`, and kernel sandboxing of network/filesystem/exec (which requires an external sandboxed `skill-runtime/v1` provider advertising those bits in `enforces`).

## 6. Conformance Traceability Matrix
| Rule | Lean 4 / Core Gate | Wire / Shell / CLI E2E Gate |
|---|---|---|
| `HW-SKILL-001` | — | `dir050-skill-runtime.json`, `contracts.rs`, `e2e_cli.rs` (v1..9 + `runtime.json`) |
| `HW-SKILL-002` | `T1`, `T2` | `profile_homes.rs`, `cli_contracts.rs`, `e2e_cli.rs` (`skill_commands` + `1284` on `mode=runtime`) |
| `HW-SKILL-003` | `T6` (`0x0E5B`) | `profile_homes.rs`, `e2e_cli.rs` (Git `100755` -> `0o600`, out-of-band `+x` -> drift) |
| `HW-SKILL-004` | — | `contracts.rs`, `dir050-skill-runtime.json` (withheld roots non-resurrectable) |
| `HW-SKILL-005` | — | `contracts.rs` (`allow_exec` lock reader parity) |
| `HW-SKILL-006` | `M10` | `conf013.rs` Gate 4 (`SPEC-028 HW-PRESET-007 ceilings (`<= 42,800` grand total)`, `strip-boundary == 0`, no `script_worker` exception) |
| `HW-PROV-010` | `T1` | `config_providers_api.rs`, `e2e_cli.rs` (opt-in zero-config refusal + `figaruntime` mock) |
| `HW-PROV-011` | `T4`, `T5` | `e2e_cli.rs` (`env_clear`, overflow 0-leak, timeout tree kill, SHA-256, confinement, argv-only) |
| `HW-PROV-012` | `T3` | `dir050-skill-runtime.json`, `e2e_cli.rs` (`go-v1`/`cargo-v1` refused Phase-1, admitted via mock; `npm-v1` rejected) |
| `HW-CORE-011` | `T1`, `T2`, `T3` | `skills_tests.rs`, `dir050-skill-runtime.json` |
| `HW-CORE-012` | `T4`, `T5`, `T6` | `skills_tests.rs`, `dir050-skill-runtime.json` |

---

### CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4, Explicit Workspace Pre-Trust (HW-ENV-010) & Black-Box E2E Suite (SPEC-006, SPEC-024)

- **Key:** `CONF-015` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r7` (`rev_he32h7gzjho4qqtrbknw7k6jju`)
- **Grounded On:** `SPEC-021`, `SPEC-023`, `SPEC-024`

# CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4, Explicit Workspace Pre-Trust (HW-ENV-010) & Black-Box E2E Suite (SPEC-006, SPEC-024)

## 1. Abstract, Scope & Non-Goals
This executable conformance suite verifies every rule in `SPEC-024` (`HW-PARITY-001..008`) and `SPEC-006` `HW-ENV-010` (Explicit Path-Scoped Managed-Home Workspace Pre-Trust) across `haligward-core`, `haligward-wire`, `haligward-shell`, `haligward-cli`, `haligward-configurator`, `haligward-conformance`, and `lean/HaligwardCore`:
1. **`P0-1` Seeds & Credential Passthrough:** Real symlink verification (never copied), `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, Kimi credential links (`KIMI_CODE_HOME`), Codex Seed C stripping `[mcp_servers]`/`trust` + marker `v7`, Claude `.claude.json` trust seed + `claude-seed-repair`, marker `passthrough`/`seeds` populated, and `managed_spec` provider override.
2. **`P0-2` Compose E2 & `d617` Byte-Identity:** `validate_module_bytes` (UTF-8, CR, trailing LF), per-harness `environments` filtering, transitive `class: "system"` blocking vs `transitive_system_modules` opt-in, `"---\n\n## Context: <name> <version>\n"` chapter parts, and pinned byte-identical render vectors in `conformance/vectors/d617-meta-keeper.json`.
3. **`P0-3` Signature Format Parity:** Permissive mode with `!require_signers && signers.is_empty()` admits PGP-signed commits cleanly; hardened/signers-configured mode refuses non-SSH signatures with `unsupported_signature_format` (`Close`).
4. **`P0-4` Config Honesty & `audit.revocations`:** Unsupported active knobs fail closed in `validate_config`; `audit.revocations` blocks matching content-hash/commit/source-glob packages across context/skill/MCP installs, `skill exec`, and `env resolve`/`launch`.
5. **`P1-1`..`P1-10` & `P2`:** Built-in 4-harness MCP writers + `mcp_package_allowlist` + S4 `FORBIDDEN_MCP_ENV_NAMES`; semver `range`/`latest` resolution pinned to commit; permissive `KindPath` `state_sha256` (refused hardened); permissive empty `allowed_sources` (refused hardened); all 4 weights diagnostics; marker `v3`/`v7` (never writing `v4`); provider-free `env resolve --format shell|env`; `dependencies.skills` explicit refusal; exit-code classification + sanitized git stderr; `status --check` non-zero on drift; `"commands": []` accepted; Gate 4 `SPEC-028` `HW-PRESET-007` ceilings (`production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`), `strip-boundary == 0`, Lean 4 `0 sorry`.
6. **`HW-ENV-010` Explicit Path-Scoped Managed-Home Workspace Pre-Trust:** Canonical `realpath` validation failing closed (`path_escape_refused`, exit `4`) on `/`, `$HOME`, `$HOME` ancestors, state/managed roots, broad OS roots, non-directories, `..`, leaf symlinks, and intermediate symlinks; atomic `0o600` key-preserving single-path pre-trust in `.claude.json` (`claude_code`) and `config.toml` (`codex_cli`); unapproved siblings remain untrusted; `--dry-run` validates without mutating disk.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

## 2. Terminology & Numbered Rule Inventory
- `CONF-015-01` (`decided`): `P0-1` managed-home seeds & symlink-only credential passthrough pass positive + negative E2E across all 4 harnesses.
- `CONF-015-02` (`decided`): `P0-2` compose E2 security and `d617` byte-identical per-harness render vectors pass 100%.
- `CONF-015-03` (`decided`): `P0-3` permissive PGP/x509 commit install passes while active-signer/hardened non-SSH fails closed with `unsupported_signature_format`.
- `CONF-015-04` (`decided`): `P0-4` active no-op config knobs fail closed and `audit.revocations` blocks revoked packages across install, `skill exec`, and `env resolve`/`launch`.
- `CONF-015-05` (`decided`): `P1-1`..`P1-10` & `P2` black-box CLI E2E and `dir053-parity.json` conformance vectors pass 100% on `<alias>` alongside all 4 `rust-test` lanes (`lint`, `test`, `security`, `proof`).
- `CONF-015-06` (`decided`): `SPEC-006` `HW-ENV-010` `workspace_pre_trust` conformance vectors, `homes_mcp_seeds.rs` tests, and black-box `e2e_cli.rs` tests pass 100% for both positive (single canonical dir trusted, existing keys preserved, idempotent, `0o600`, zero drift) and negative (unapproved sibling, `/`, `$HOME`, non-dir, `..`, leaf/intermediate symlink escape, corrupt/sealed TOML/JSON) controls.

## 3. State Machine & Test Layout
- `conformance/vectors/d617-meta-keeper.json`: pinned byte-identical `compose_render` vectors (`HW-PARITY-002`).
- `conformance/vectors/dir053-parity.json` & `crates/haligward-conformance/tests/conf015.rs`: executable vectors for `SPEC-024` and `SPEC-006` `HW-ENV-010` (`workspace_pre_trust`).
- `crates/haligward-shell/tests/homes_mcp_seeds.rs`, `e2e_cli.rs`, `profile_homes.rs`, and `crates/haligward-cli/tests/cli_contracts.rs`: unit, integration, and real binary black-box E2E tests.

## 4. Runner Contract & Pass Criteria
- Executed by `TOOL-006` (`rust-test --remote <alias> --ssh-forward-agent --format compact lint|test|security|proof`): all 4 lanes EXIT 0, Lean 4 `0 sorry` & standard axioms only, `CONF-013` Gate 4 `SPEC-028` `HW-PRESET-007` ceilings (`production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`), `strip-boundary == 0`.

## 5. Honest Threat Model & Negative Controls
- Every security invariant (symlink-only creds, transitive `system` module isolation, S4 forbidden MCP env names, revocation blocking, hardened empty allowlist & unsigned local refusal, non-SSH refusal under active signers, and `HW-ENV-010` single-canonical-path workspace pre-trust refusing `/`, `$HOME`, non-dir, and symlink escapes) MUST have paired positive and negative regression tests.

## 6. Conformance Traceability Matrix
| Rule | Verification Suite |
|---|---|
| `HW-PARITY-001` | `homes.rs` tests, `homes_mcp_seeds.rs`, `profile_homes.rs`, `e2e_cli.rs` |
| `HW-PARITY-002` | `d617-meta-keeper.json` (`compose_render`), `contracts.rs`, `e2e_cli.rs` |
| `HW-PARITY-003` | `profile_homes.rs`, `e2e_cli.rs` (PGP commit permissive vs hardened) |
| `HW-PARITY-004` | `contracts.rs`, `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` |
| `HW-PARITY-005` | `homes_mcp_seeds.rs`, `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` (4-harness MCP + S4) |
| `HW-PARITY-006` | `profile_homes.rs`, `e2e_cli.rs`, `dir053-parity.json` (semver, KindPath, empty allowlist, 4 weights diags, dependencies.skills) |
| `HW-PARITY-007` | `cli_contracts.rs`, `e2e_cli.rs`, `dir053-parity.json` (v3/v7, env resolve, exit codes, --check, commands:[]) |
| `HW-PARITY-008` | `conf013.rs` Gate 4 (`SPEC-028` `HW-PRESET-007` ceilings (`production <= 25,800`, `tests <= 17,000`, `grand_total <= 42,800`), `strip-boundary == 0`) |
| `HW-ENV-010` | `homes_mcp_seeds.rs`, `e2e_cli.rs`, `dir053-parity.json` (`workspace_pre_trust`), `conf015.rs` |

---

### CONF-016: Executable Conformance Vectors for SPEC-025 (Attachment Provider v1, Launch Env Policy & Live Doctor)

- **Key:** `CONF-016` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `6` · **Revision:** `r5` (`rev_rpco33yezkvetfpqdmzqic47m4`)
- **Grounded On:** `SPEC-025`

# CONF-016: Executable Conformance Vectors for SPEC-025 (Attachment Provider v1, Launch Env Policy & Live Doctor)

## 1. Suite Metadata
- **Governing Specification:** `SPEC-025` (`HW-ATT-001`..`HW-ATT-006`)
- **Vector Runner:** `rust-test` (`cargo nextest` across `haligward-wire`, `haligward-shell`, `haligward-cli`, and `haligward-conformance`) + `go test -race -count=1 ./pkg/launchspec/...` (`haligward-pantheon`)
- **Vector Paths:** `crates/haligward-shell/tests/attachments_v1.rs`, `crates/haligward-shell/tests/e2e_cli.rs`, `crates/haligward-conformance/tests/conf015.rs`, `pkg/launchspec/launchspec_test.go`

## 2. Executable Conformance Cases
1. **`CONF-016-01` (`HW-ATT-001` LaunchSpec Parity & Validation):** 13-field backwards compatibility; `mode`/`extra_args`/`attachments` round-trip in Rust & Go; negative vectors for unknown fields, slot regex, duplicates, >16 attachments, param regex/count/512B/ASCII-control bytes.
2. **`CONF-016-02` (`HW-ATT-002` Host Attachment Registry & CLI):** `haligward attachment set|list|check|unset`, defaults (`timeout_seconds=2`, `enabled=true`, `allowed_env_keys=[]`), absolute executable enforcement, timeout `1..=15`, system locks.
3. **`CONF-016-03` (`HW-ATT-003` Subprocess Execution & Dual Env Gate):** `ok`/`degraded`/`unavailable` flows; `allowed_env_keys` + S4 denylist (`PATH`, `LD_PRELOAD`, `ANTIGRAVITY_HOME`, `HTTP_PROXY`, `NPM_CONFIG*`) -> `env_key_refused`; all 7 synthesized host errors (`slot_unbound`, `slot_disabled`, `provider_missing`, `provider_timeout`, `provider_exec_failed`, `provider_invalid_json`, `env_key_refused`), process group reaping & 64 KiB cap.
4. **`CONF-016-04` (`HW-ATT-004` Failure Policy, `startup.log` `0o600` & Observability):** `required: false` continues with `[WARN]` banner, `0o600` key-only `startup.log` (never raw env values), `HALIGWARD_ATTACHMENTS_STATUS`, `HALIGWARD_STARTUP_LOG`, and `startup_attachments` payload; `required: true` aborts fail-closed after writing `startup.log`.
5. **`CONF-016-05` (`HW-ATT-005` Baseline Launch Env & Antigravity Credential-Store Policy):** `launch-compile` receives baseline safe `PATH` + managed-home overlay; `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` emitted strictly for `file` or `isolated`, NEVER for `keychain`.
6. **`CONF-016-06` (`HW-ATT-006` `up` JSON Parity, Ergonomics & `doctor --live`):** `up --dry-run` passes `--json`; `up` supports `--fresh`/`--restart`/`--attach` with fail-closed validation; `doctor --live` runs real `env resolve` + `launch-compile` + `up --dry-run`.

---

### CONF-017: Executable Conformance Vectors for SPEC-026 (Attachment Ingress Args & Host Resolution)

- **Key:** `CONF-017` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `7` · **Revision:** `r5` (`rev_wnhtedkt76v27mmi7zcxk5nc6q`)
- **Grounded On:** `SPEC-026`

# CONF-017: Executable Conformance Vectors for SPEC-026 (Attachment Ingress Args & Host Resolution)

## 1. Suite Metadata
- **Governing Specification:** `SPEC-026` (`HW-ATT-007`..`HW-ATT-009`)
- **Vector Runner:** `rust-test` (`cargo nextest`)
- **Vector Path:** `crates/haligward-shell/tests/attachments_v1.rs`

## 2. Executable Conformance Cases
1. **`CONF-017-01` (`HW-ATT-007`):** `AttachmentEntry.ingress_args` accepts `0..=16` args `<= 256 B` without ASCII control bytes; refuses `17` args, `257 B` arg, NUL/newline/DEL bytes; `haligward attachment set <slot> --ingress-args '["watch"]'` preserves existing slot fields and appears in `attachment list` and `attachment get <slot>`.
2. **`CONF-017-02` (`HW-ATT-008`):** Provider reply with `"ingress": true` sets opt-in; omitted `"ingress"` defaults to `false`; provider reply attempting to supply `"executable"` or `"args"` fails closed with `provider_invalid_json`.
3. **`CONF-017-03` (`HW-ATT-009`):** `haligward attachment resolve --seat <seat> --json` emits `haligward-attachments-resolved/v1` with `startup_attachments` and `ingress[]` strictly for `ok|degraded` + non-empty host `ingress_args` + provider `ingress: true`; omits slots lacking `ingress_args`, returning `ingress: false`, returning `unavailable`, or failing `env_key_refused`; writes `0o600` key-only `startup.log`; handles absent/empty `attachments[]` with exit `0` and empty arrays; aborts fail-closed on `required: true` + `unavailable` after writing `startup.log`.

---

### CONF-018: Executable Conformance Suite for `SPEC-027` (`HW-VREPO-001..008`)

- **Key:** `CONF-018` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `3` · **Revision:** `r9` (`rev_724zfg6jrsrudmulsoqdlviiue`)
- **Grounded On:** `SPEC-027`

# CONF-018: Executable Conformance Suite for `SPEC-027` (`HW-VREPO-001..008`)

## 1. Scope
Executable Rust conformance suite verifying `SPEC-027` (`HW-VREPO-001..008`) via `TOOL-006` (`rust-test 0.2.4` offloaded to the secondary build host) and real-binary CLI smoke tests.

## 2. Suite Inventory
- `crates/haligward-shell/tests/validate_repo.rs` (`15` integration & real-binary CLI tests covering `HW-VREPO-001..005`):
  - `renders_aliases_and_both_pins_from_a_linked_checkout`
  - `filesystem_refuses_links_special_entries_and_artifacts`
  - `filesystem_limits_size_and_depth`
  - `validates_all_modules_and_catalog_parity`
  - `rejects_bad_catalogs_and_strict_json_in_all_three_inputs`
  - `checks_dependency_sources_pins_keys_and_directories`
  - `guards_cycles_and_checks_weight_diagnostics`
  - `root_weight_overrides_conflicting_transitive_weights`
  - `validates_skill_installer_parity_and_consumer_filters`
  - `bounds_retained_diagnostics_and_rejects_bad_catalog_identity`
  - `enforces_inclusive_targets_and_exclusive_hard_caps`
  - `scans_portability_rules_and_never_echoes_matched_secrets`
  - `cli_contract_accepts_both_formats_without_home`
  - `cli_contract_distinguishes_usage_and_unavailable`
  - `cli_contract_validates_exits_traversal_and_home_free`
- `crates/haligward-shell/src/config_store.rs` (`b10_hardened_posture_refuses_system_env_override_before_opening`) covering `HW-VREPO-006`.
- `crates/haligward-shell/src/profiles.rs` (`profiles::tests::publication_linear_commit_and_dual_side_journal_recovery`) covering `HW-VREPO-007` (pre-loop drift, mid-loop rollback, post-rename pre-journal-commit rollback, post-journal-commit forward cleanup, indeterminate `sync_dir` interval, linear witness consumption order).
- `crates/haligward-conformance/tests/conf015.rs` (`conf015_gate4_amended_ceilings_and_strip_boundary`, `conf015_control_parity_ceilings_detect_overflow`) & `conf013.rs` (`gate4_owned_loc_ceiling_and_strip_boundary`, `gate4_control_ceilings_detect_overflow`) covering `HW-VREPO-008`.

---

### CONF-019: Executable Conformance Suite for SPEC-028 (HW-PRESET-001..007)

- **Key:** `CONF-019` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r1` (`rev_vnxeesjkpkafbevqzdxsi5pu7m`)
- **Grounded On:** `SPEC-028`

# CONF-019: Executable Conformance Suite for `SPEC-028` (`HW-PRESET-001..007`)

## 1. Scope & Execution Contract
- **Governing Spec:** `SPEC-028` (`HW-PRESET-001..007`)
- **Vector Path:** `crates/haligward-conformance/tests/conf019.rs`
- **Runner Tool:** `TOOL-006` (`rust-test 0.2.4 --remote work-mac --worker-sha256 fac3b1540b4358ec53bf70e05c3ce2c7fdc482a16c185afe51ac7963dcd4d6d7 test` & `proof-tree --strict-fspec --strict-shell-seam`)
- **Prebuilt Workspace Binaries:** `haligward-cli` (`haligward`) and `haligward-configurator` (`haligward-configurator`), both listed in `lean/proof-manifest.json` `prebuild_bins_crates` and resolved via workspace target sibling lookup.

## 2. Executable Conformance Matrix (`HW-PRESET-001..007`)
| Rule ID | Test Symbol (`crates/haligward-conformance/tests/conf019.rs`) | Coverage |
| --- | --- | --- |
| `HW-PRESET-001` | `hw_preset_001_schema_compat_locks_and_merge` | v12 without presets loads cleanly; `{1,2,3,5,7,11}` promotion to 12; v1->v12 posture preview; `presets: null` -> `invalid_knob_value`; `presets: {}` on v11 -> `unsupported_schema_version`; primary-only write refuses legacy `.archon`/`.curator`; system root & entry locks; whole-entry preset replacement suppresses inherited system description; system fallback after user unset; merged `> 64` presets refused |
| `HW-PRESET-002` | `hw_preset_002_refined_types_and_bounds` | `PresetName` valid/invalid (empty, >64, leading `-`/`_`, `.`, `/`, `CON`, `NUL`); `PresetEntry` `deny_unknown_fields`, empty `seats`, >64 seats, exact & ASCII case-insensitive duplicate seats, invalid `SeatName`, empty/oversize/control/newline/ESC/BiDi `description` |
| `HW-PRESET-003` | `hw_preset_003_crud_and_configurator_parity` | Offline `preset set` without `launch.json`; `--seats a,b` vs repeatable `--seat a --seat b` vs mutual-exclusion refusal; flag-looking `--description`; `preset --json` default list; `preset get` present/unknown (exit 3); `preset unset` missing `--confirm` (exit 4 / configurator exit 1) & idempotent absent no-op; `haligward-configurator` `q`/`m`/`preset` text sugar & `KnobAddress::Preset` `env_effective`/`set_env`/`unset_env` parity |
| `HW-PRESET-004` | `hw_preset_004_seat_list_and_preset_filter` | `seat list` lexicographical saved seats; `seat list --preset` & `--preset=NAME` exact preset order + `missing_seats`; unknown preset exit 3; active-home binding (no mixed-tier fallback); symlinked `sessions/` -> `path_escape_refused`; corrupt `launch.json` refused; terminal control/BiDi sanitization |
| `HW-PRESET-005` | `hw_preset_005_up_exclusivity_and_preflight` | `--preset` + `SEAT`/`--all`/`--attach` exit 2; `--preset=NAME` parsing; unknown preset exit 3; `--config` divergence refused; missing `launch.json` on seat #2 aborts before seat #1 starts; required attachment failure on seat #2 aborts before seat #1 starts; environment-less interactive seat resolves effective profile; `0641` non-owner-executable provider refused before workspace commit; config & `launch.json` preimage drift refused before dispatch |
| `HW-PRESET-006` | `hw_preset_006_ordered_launch_rollback_and_aggregation` | Ordered per-seat dispatch + `--dry-run`; idempotent `already_running`; exit-1 domain failures (`action:"started",ok:false` & `action:"error",code:"headless_plan_not_found",ok:false`) aggregated with `ok:false` exit 1; malformed/extra-row/missing-outcome replies -> exit 3 `provider_invalid_response`; provider `exit_code:0` cannot override `ok:false`; `--fresh` atomic no-replace `runtime.json` restore on transport error & pre-launch domain refusal while preserving newer runtime state; >1 MiB aggregate compaction with `truncated:true` |
| `HW-PRESET-007` | `hw_preset_007_amended_gate4_ceilings` | Verifies `Ceilings::SPEC` matches `SPEC-028 HW-PRESET-007` (`core<=7,490`, `shell<=11,050`, `lean<=5,200`, `production<=25,800`, `tests<=17,000`, `grand_total<=42,800`) and workspace passes Gate 4 + strip-boundary + core-purity |

---

### CONF-020: Conformance Suite for SPEC-029 (seat-config/v2, Custody, Endpoints & Resumable Convergence)

- **Key:** `CONF-020` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Depth:** `5` · **Revision:** `r1` (`rev_wkkmch4a7men7wrj4ezr3l75qe`)
- **Grounded On:** `REG-001`, `SPEC-029`

# CONF-020: Conformance Suite for `SPEC-029` (Declarative OS Seat Provisioning `seat-config/v2`, Custody Separation, Client-Only Endpoints & Resumable Convergence)

- **Governing Spec:** `SPEC-029` (`HW-SEAT2-001..010`)
- **Registry Reference:** `REG-001`
- **Runner Tool:** `TOOL-003` (`go test -race -count=1` & `go vet` offloaded to `work-mac` across active provider packages `./cmd/haligward-seat/...`, `./cmd/haligward-proxy/...`, `./internal/seatprobe/...`, `./internal/seatfirewall/...`, `./internal/seatproxy/...`, `./internal/seatplugins/...`, `./internal/harnessregistry/...`)
- **Primary Vector File:** `internal/seatprobe/apply_v2_test.go` (plus companion vectors in `internal/seatfirewall/security_test.go`, `internal/seatproxy/proxy_test.go`, `cmd/haligward-proxy/main_test.go`, `cmd/haligward-seat/main_test.go`)

## Rule-to-Vector Acceptance Matrix

| Rule ID | Required Positive & Negative Vectors | Test Symbol(s) |
|---|---|---|
| `HW-SEAT2-001` | Absent/empty/`v1`/`v2`/invalid version; `null` & empty `v2` keys refused on `v1`; `plugins` & `runtime.axiloom_*` refused on `v2`; trailing JSON refused; standalone `v1` uncapped vs `v2`/registry `<= 65,536B`; distinct `proxy`/`sanctuary` runtime dirs; `runtime.command` empty-home `plan.json` + workspace materialization vs `missing_session_plan` / `conflicting_plan_config` | `TestSeatConfigV2DecodeAndV1Compat` |
| `HW-SEAT2-002` | Root refused on `proxy-apply`/`proxy-remove`; non-root refused on `apply`/`remove`; OS-resolved `gui/<opUID>` (zero `501` hardcoding); durable `OperatorIdentity` persisted & checked across resume/retirement; `EffectiveDirs` persisted & override drift refused; operator-home subtree refusal; `sudo` & `RootOnly` registry modes; `v2` `/usr/bin/false` + `IsHidden=1` + `account_created` resume vs `creating_account` ambiguous ownership refusal | `TestCustodyMatrixOperatorResolutionAndRootDestinations` |
| `HW-SEAT2-003` | Exact `99B` (pass), `100B` (pass), `101B` (fail `unix_socket_path_too_long`) boundaries after canonicalization across `host.sock`, `runner.sock`, `supervisor_socket`, `sign.sock` (`<run_dir>/<seat>/proxy/sign.sock`), `unix_socket_endpoints[]`, and explicit/implicit `vault_socket`; `sanctuary` subcommands honoring resolved `SanctuaryHome` | `TestUnixSocketPathLengthBoundaries` |
| `HW-SEAT2-004` | `listen_port` collision across `v1`/`v2` manifests & pending claims; mandatory `block_unknown: true`; `ca_bundle_sha256` hashing exact bundle bytes; `env_digest`, `effective_config_sha256`, `artifacts_sha256` recomputation + 3 `/healthz` headers; stale-file TOCTOU refusal; post-copy recheck; empty-mount retirement of `policy.json`, capability env vars, and seat proxy files | `TestProxyConvergenceAndEmptyMountRetirement`, `TestProxyReadinessConvergenceHeaders` |
| `HW-SEAT2-005` | `ValidateUnixSocketEndpoint` grammar/symlink/forbidden-root checks; `Policy.UnixSocketEndpoints` + `ValidateProfileForPolicy` across compilation/admission/status/activation; mixed `v1`/`v2` symmetric cross-seat matrix (incl. `ReservedProxyDir <-> ReservedProxyDir`); live Darwin `sandbox-exec` client traversal (`O_SEARCH` + `connect` allowed; `readdir`, `bind`, `unlink`, sibling `connect` denied `EPERM`) | `TestSeatbeltClientEndpointsAndPolicyValidation`, `TestMixedV1V2SymmetricOverlapMatrix` |
| `HW-SEAT2-006` | Pinned `sha256` required on `shared_bins[]`; host-only binary denylist; `RequireDestOnly`; cross-seat pinned digest conflict; approved `skill_roots[]`, single-file & dir canonical digest, fd/symlink/ACL checks, unmanaged-dest refusal, `.inventory.pending` dual-hash recovery, local-modification preservation; pure `{{VAR}}` substitution & undefined/secret rejection; pre-map derived env validation, single owner for shared proxy/TLS keys, unified delivery to launch/`plan.json`/admission/`.zshenv` | `TestToolingProvenanceInventoryAndUnifiedEnv` |
| `HW-SEAT2-007` | Zero-write preflight (incl. serialized `<= 65,536B` check) & `--dry-run` exit `0`; unified `<registryDir>/.registry.lock` across root & non-root `v1` `register`; operator-readable `/opt/haligward/etc/claims/<seat>.claim.json` + unpublished claim cancellation; lock-held verification without recursive `flock`; post-lock manifest re-read; pre-detach `LaunchAttempted` crash recovery; content-based `ActiveGenerationDigest` + on-disk file check before `unchanged`; `--skip-verify` non-promotion; strict result adapters & `0|1|2|3` exit codes | `TestApplyOrchestratorTransitionsAndRecovery` |
| `HW-SEAT2-008` | Extended `verify` negative network/POSIX/cross-UID/endpoint checks; operation-bound 2-phase `remove` -> `proxy-remove` (preserving operator inputs & `audit.jsonl`, writing `retired.json`) -> finalize `remove`; `seat_retirement_pending` blocks activation; idempotent `unregister` never recreates `.admitted.json` | `TestVerifyAndTwoPhaseCustodyTeardown` |
| `HW-SEAT2-009` | All 14 crash/partial-failure/recovery/`v1`-compat transition rows verified end-to-end | `TestCrashRecoveryTransitionTable14States` |
| `HW-SEAT2-010` | CLI contract exit codes (`0|1|2|3`), `--json` & human output, root-skipped vs executed test distinction, staged arm64 codesigned binary live `v1` read-only + isolated temp `v2` Darwin Real-Seam (noting installed-binary live `v2` acceptance runs during operator cutover per zero-live-mutation guardrail) | `TestApplyCLIV2Contracts` |

---

## 8. Additional Published Knowledge

### FSPEC-001: Haligward Pure Verified Core Invariants (haligward-core, HW-FCORE-001..063)

- **Key:** `FSPEC-001` · **Type:** `fspec` · **State:** `accepted` · **Support:** `supported` · **Depth:** `1` · **Revision:** `r7` (`rev_ndu4oqfax4pql7jcuqrqkvpo7q`)
- **Grounded On:** `AXIOM-261126-39atr4`
- **Supports:** `PROOF-001`, `SPEC-021`, `SPEC-027`

# FSPEC-001: Haligward Pure Verified Core Invariants (`haligward-core`, `HW-FCORE-001..063`)

## 1. Scope & Non-Goals
This formal specification (`FSPEC-001`) governs the pure, zero-I/O, `#![no_std]`, `#![forbid(unsafe_code)]` protocol decision kernel implemented in `crates/haligward-core` and extracted via Charon + Aeneas to `lean/HaligwardCore/HaligwardCore.lean` for machine-checked verification in Lean 4 (`lean/HaligwardCore/Proofs.lean`, `lean/HaligwardCore/CheckAxioms.lean`).

Every requirement in `FSPEC-001` (`HW-FCORE-001` through `HW-FCORE-063`) MUST be verified 100% by machine-checked Lean 4 theorems with zero `conformance_only` fallbacks and zero unverified gaps. All filesystem I/O, Git subprocess transport, CLI argument parsing, external provider processes, and OS sandboxing are strictly out of scope and governed by shell `SPEC-*` documents grounded on `FSPEC-001`.

## 2. Terminology & Normative Rules
The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown here.

- **Pure Kernel Boundary:** `haligward-core` MUST remain `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency, deterministic, and panic-free on every input in its typed domain.
- **Refined Domain Types:** Domain boundary invariants MUST be encoded via private-field smart-constructor newtypes (`SupportedConfigSchema`, `HarnessMask`, `SkillCapabilitySet`, `SkillSupportMask`), linear move-only witnesses (`StagedPublication`), and closed algebraic data types (`SystemPolicyDecision`, `PathStepKind`, `FileDecision`, `SourceTrustInput`) with full-domain `parse_iff` Lean theorems.
- **Zero-Escape Axiom Discipline:** Every theorem in `PROOF-001` MUST depend exclusively on `{"propext", "Classical.choice", "Quot.sound"}` with zero `sorry`, `admit`, `axiom`, `bv_decide`, `native_decide`, `unsafe`, or `opaque` declarations across the entire owned Lean closure.

## 3. State Machine, Verdict Lattice & Data Model
- **Verdict Lattice (`HW-FCORE-001..007`):** `Admit < Close < Refuse` with left-biased tie-breaking (`combine_verdict`), two-sided identity `verdict_admit`, absorbing `Refuse`, non-admitting `Close`, and closed 44-variant error classification (`core_error_verdict_kind`, injective `core_error_code`).
- **Policy & Knob Algebra (`HW-FCORE-008..023`):** Non-downgradeable hardened posture (`effective_posture`, `evaluate_require_signers`, `evaluate_system_path_override`, `evaluate_provider_env_override`), `B10` system policy ownership gate (`system_policy_gate -> SystemPolicyDecision`), startup verification (`evaluate_startup_verification`), response cap (`<= 1,048,576 B`), and monotone schema promotion over `(1, 2, 3, 5, 7, 11, 12)` returning `SupportedConfigSchema`.
- **Trust, Closure, Ordering & Identity (`HW-FCORE-024..040`):** Strict SSHSIG algorithm admission with zero PQ/classical downgrade (`admit_sig_algorithm`, `check_tag_commit_binding`, `evaluate_source_trust`), bounded closure graph (`<= 256` nodes, `<= 1024` edges, cycle/non-root-weights/same-repo-pin guards), weight-primary topological tie-broken `EmittedOrder`, CCJ-1 `±(2^53 - 1)` integer bounds, and depth-bounded (`<= 64`) `PathStepKind` confinement.
- **Managed-Home Transactions & Skill Guards (`HW-FCORE-041..063`):** Closed 4-harness `HarnessMask` (`<= 0x0F`), linear `StagedPublication` admission/commit witness, idempotent `recover_publication`, legacy lock `(1, 2, 4, 5, 6)` and marker `(1, 2, 3, 4, 7)` schema readers, provider timeout `1..=300 s`, inert skill file-admission (`FileDecision`) and `0x0E5B` mode hygiene, `SkillCapabilitySet` (`<= 0x1F`), and executable skill admission/bounds gates.

## 4. Closed Core Contract & Deterministic Refusal Codes
Every core error variant maps injectively via `core_error_code` to a stable non-zero `u16` wire code (`0x0101..0x060D`) disjoint from `VERDICT_ADMIT_CODE = 0x0000` and reserved wire-only code `0x0106` (`CatalogCommitIncomplete`, proved `forall e, haligward_core.verdict.core_error_code e != ok 0x0106#u16` under `HW-FCORE-007`), and deterministically via `core_error_verdict_kind` to `Close` (7 evidence/budget/algorithm-unsupported variants) or `Refuse` (37 policy/validation/capability refusal variants).

## 5. Honest Threat Model & Verification Trust Boundary
- **Trusted Computing Base (TCB):** `rustc`, `Charon`, `Aeneas`, and the Lean 4.36.0 kernel (audited via `CheckAxioms.lean` with 5+ runtime negative control plants verifying detection of unlisted/private `sorry`, custom axioms, `unsafe` definitions, and external compiler-trust axioms).
- **Bidirectional Shell-Seam Coverage:** Every function governed by `HW-FCORE-001..063` MUST be directly invoked by production Rust crates (`haligward-wire`, `haligward-shell`, `haligward-cli`, `haligward-configurator`) with zero uncalled direct proofs and zero unproven called core functions as audited by the `rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam` AST gate.

## 6. Formal Verification Matrix (`HW-FCORE-001..063`)
| Rule ID | Rust Core Symbol | Lean 4 Theorem (`PROOF-001`) | Normative Invariant |
| --- | --- | --- | --- |
| `HW-FCORE-001` | `haligward_core::verdict::verdict_admit` | `HaligwardCore.Proofs.verdict_admit_identity` | Canonical Admit verdict is two-sided identity of combine_verdict |
| `HW-FCORE-002` | `haligward_core::verdict::verdict_kind` | `HaligwardCore.Proofs.verdict_close_never_admits` | Verdict kind extraction agrees with verdict_permits_effect across Admit/Close/Refuse |
| `HW-FCORE-003` | `haligward_core::verdict::combine_verdict` | `HaligwardCore.Proofs.verdict_combine_assoc` | Three-valued lattice join Admit < Close < Refuse is associative, idempotent, Refuse-absorbing |
| `HW-FCORE-004` | `haligward_core::verdict::verdict_permits_effect` | `HaligwardCore.Proofs.verdict_close_never_admits` | Only Admit permits side effects; combining Close on either side never permits effects |
| `HW-FCORE-005` | `haligward_core::verdict::require_two_observations` | `HaligwardCore.Proofs.admit_requires_complete_evidence` | Two-observation gate admits iff both observations are Present and closes otherwise |
| `HW-FCORE-006` | `haligward_core::verdict::core_error_verdict_kind` | `HaligwardCore.Proofs.core_error_verdict_kind_sound` | Closed partition of all 44 CoreError variants into Close (7 evidence/budget/alg variants) vs Refuse (37 variants) |
| `HW-FCORE-007` | `haligward_core::verdict::core_error_code` | `HaligwardCore.Proofs.core_error_code_pinned_and_injective` | Stable non-zero injective 16-bit wire code map across all 44 CoreError variants, disjoint from `0x0000` and reserved wire code `0x0106` (`CatalogCommitIncomplete`) |
| `HW-FCORE-008` | `haligward_core::policy::effective_posture` | `HaligwardCore.Proofs.locked_policy_dominates` | Present Hardened system policy dominates user posture including v1; locked Permissive dominates unlocked user |
| `HW-FCORE-009` | `haligward_core::policy::system_policy_gate` | `HaligwardCore.Proofs.system_policy_gate_soundness` | System policy gate returns Ok(Trusted) iff Present+root+!writable, Ok(Absent) iff Absent, else PolicyPathUntrusted |
| `HW-FCORE-010` | `haligward_core::policy::evaluate_system_path_override` | `HaligwardCore.Proofs.no_env_downgrade` | Hardened posture refuses any environment override of system policy path with PolicyPathUntrusted |
| `HW-FCORE-011` | `haligward_core::policy::evaluate_locked_override` | `HaligwardCore.Proofs.locked_override_sound` | Locked key refuses any differing override with LockedBySystem; unlocked or identical value admits |
| `HW-FCORE-012` | `haligward_core::policy::evaluate_require_signers` | `HaligwardCore.Proofs.hardened_floor_no_weakening` | Hardened posture forbids explicit require_source_signers=false with HardenedFloorViolation and forces true |
| `HW-FCORE-013` | `haligward_core::policy::evaluate_provider_env_override` | `HaligwardCore.Proofs.no_env_downgrade` | Hardened posture refuses any provider environment override with ProviderEnvOverrideRefused |
| `HW-FCORE-014` | `haligward_core::policy::evaluate_provider_response_cap` | `HaligwardCore.Proofs.provider_overflow_closes` | Provider response cap admits iff !truncated and bytes <= 1,048,576, else ProviderResponseOverflow |
| `HW-FCORE-015` | `haligward_core::policy::evaluate_startup_verification` | `HaligwardCore.Proofs.startup_verification_hardened_complete` | Startup verification closes Unavailable and Hardened+Absent, refuses Present+!verified, admits Present+verified and Permissive+Absent |
| `HW-FCORE-016` | `haligward_core::knob::knob_min_schema` | `HaligwardCore.Proofs.knob_min_schema_pinned` | Total minimum schema table pinned across all 18 KnobKind variants |
| `HW-FCORE-017` | `haligward_core::knob::parse_supported_config_schema` | `HaligwardCore.Proofs.supported_config_schema_parse_iff` | Smart constructor admits iff raw in {1,2,3,5,7,11,12}, else UnsupportedSchemaVersion |
| `HW-FCORE-018` | `haligward_core::knob::supported_config_schema_raw` | `HaligwardCore.Proofs.supported_config_schema_parse_iff` | Accessor preserves exact validated raw schema version from SupportedConfigSchema |
| `HW-FCORE-019` | `haligward_core::knob::promote_schema_monotone` | `HaligwardCore.Proofs.config_schema_monotone` | Total schema promotion over refined `SupportedConfigSchema` returns `SupportedConfigSchema` with `max(current, knob_min_schema(k))`, monotone and idempotent |
| `HW-FCORE-020` | `haligward_core::knob::validate_system_schema` | `HaligwardCore.Proofs.system_schema_v12_admitted` | System config schema accepts exactly {1,2,3,5,7,11,12} and rejects all others |
| `HW-FCORE-021` | `haligward_core::knob::validate_waiver_hash_version` | `HaligwardCore.Proofs.waiver_hash_version_v11_v12_admitted` | Supported schemas >= v3 permit hash_version; v1..v2 reject it when present |
| `HW-FCORE-022` | `haligward_core::knob::validate_isolation_profile_sel` | `HaligwardCore.Proofs.isolation_default_star_unlocked` | Default star isolation selector refused when locked; unlocked star and named selectors admitted |
| `HW-FCORE-023` | `haligward_core::knob::validate_knob_edit` | `HaligwardCore.Proofs.knob_edit_progress` | Knob edit gate checks lock before raw schema parse, matches dry-run to apply, promotes via `promote_schema_monotone`, and returns validated `SupportedConfigSchema` |
| `HW-FCORE-024` | `haligward_core::sig::admit_sig_algorithm` | `HaligwardCore.Proofs.signature_algorithm_no_fallback` | Admits SshEd25519/SkSshEd25519; closes ReservedPq/Unknown and Hardened+ClassicalWeak; refuses Unsigned |
| `HW-FCORE-025` | `haligward_core::sig::check_tag_commit_binding` | `HaligwardCore.Proofs.tag_commit_binding_iff` | Tag commit binding admits non-tags or verified matching tags; refuses unverified or mismatched targets |
| `HW-FCORE-026` | `haligward_core::sig::evaluate_source_trust` | `HaligwardCore.Proofs.source_admit_authorized` | Full-domain source trust evaluation over typed SourceTrustInput across Hardened and Permissive postures |
| `HW-FCORE-027` | `haligward_core::resolve::admit_same_repo_edge` | `HaligwardCore.Proofs.same_repo_edge_iff` | Same-repo dependency edge admits iff source and commit hashes match root |
| `HW-FCORE-028` | `haligward_core::resolve::check_closure_budget` | `HaligwardCore.Proofs.closure_budget_iff` | Closure budget admits iff nodes <= 256 and edges <= 1024, else closes ClosureBudgetExceeded |
| `HW-FCORE-029` | `haligward_core::resolve::check_cycle_detected` | `HaligwardCore.Proofs.resolve_cycle_and_weights_refused` | Topological sort completion check refuses ClosureCycleDetected iff emitted != total |
| `HW-FCORE-030` | `haligward_core::resolve::check_non_root_weights` | `HaligwardCore.Proofs.resolve_cycle_and_weights_refused` | Non-root weights check refuses NonRootWeightsForbidden iff !is_root && declares_weights |
| `HW-FCORE-031` | `haligward_core::resolve::admit_member_pin` | `HaligwardCore.Proofs.resolve_same_repo_pin` | Member pin enforces closure budget first, then same-repo source+commit equality |
| `HW-FCORE-032` | `haligward_core::order::emitted_ascending` | `HaligwardCore.Proofs.emitted_order_weight_correct` | WinnerRule x PlacementRule maps deterministically to ascending vs descending weight emission |
| `HW-FCORE-033` | `haligward_core::order::compare_emitted_members` | `HaligwardCore.Proofs.emitted_order_equal_weight_topo_stable` | Total comparator orders primarily by weight rule and breaks ties strictly by topological index |
| `HW-FCORE-034` | `haligward_core::order::check_ccj_int_bounds` | `HaligwardCore.Proofs.ccj_bounds_sound` | CCJ-1 integer guard admits iff -9007199254740991 <= v <= 9007199254740991 |
| `HW-FCORE-035` | `haligward_core::ident::is_valid_host_byte` | `HaligwardCore.Proofs.host_byte_admitted_iff` | Host byte classifier admits strictly lowercase ASCII alphanumerics, hyphen, and dot |
| `HW-FCORE-036` | `haligward_core::ident::is_valid_component_byte` | `HaligwardCore.Proofs.component_byte_rejects_forbidden` | Component byte classifier admits strictly ASCII alphanumerics, hyphen, underscore, and dot |
| `HW-FCORE-037` | `haligward_core::ident::prefix_match_boundary` | `HaligwardCore.Proofs.path_confinement_step_safe` | Segment-aware source prefix boundary matches only equal length or slash-delimited prefix |
| `HW-FCORE-038` | `haligward_core::ident::path_confinement_step` | `HaligwardCore.Proofs.path_confinement_step_safe` | Path confinement step over PathStepKind preserves 0 <= depth <= 64 and refuses escape/forbidden bytes |
| `HW-FCORE-039` | `haligward_core::ident::validate_repo_rel_component` | `HaligwardCore.Proofs.repo_rel_component_sound` | Repo-relative component guard rejects empty, dot, dot-dot, and forbidden bytes |
| `HW-FCORE-040` | `haligward_core::ident::validate_canonical_length` | `HaligwardCore.Proofs.canonical_length_iff` | Canonical identifier length admits iff 1 <= len <= 4096 |
| `HW-FCORE-041` | `haligward_core::homes_txn::harness_bit` | `HaligwardCore.Proofs.disabled_harness_no_effect` | Closed 4-harness catalog maps bijectively to distinct single-bit masks 0x1, 0x2, 0x4, 0x8 |
| `HW-FCORE-042` | `haligward_core::homes_txn::harness_from_index` | `HaligwardCore.Proofs.harness_from_index_iff` | Index lookup maps 0..=3 to the 4 catalog harnesses and refuses >= 4 with UnsupportedHarness |
| `HW-FCORE-043` | `haligward_core::homes_txn::parse_harness_mask` | `HaligwardCore.Proofs.harness_mask_parse_iff` | HarnessMask smart constructor admits iff bits <= 0x0F, else UnsupportedHarness |
| `HW-FCORE-044` | `haligward_core::homes_txn::harness_mask_bits` | `HaligwardCore.Proofs.harness_mask_parse_iff` | HarnessMask accessor preserves exact validated mask bits |
| `HW-FCORE-045` | `haligward_core::homes_txn::harness_effect_allowed` | `HaligwardCore.Proofs.disabled_harness_no_effect` | Harness effect gate admits iff mask is in-catalog and harness bit is set, else HarnessDisabled/UnsupportedHarness |
| `HW-FCORE-046` | `haligward_core::homes_txn::begin_staged_publication` | `HaligwardCore.Proofs.begin_staged_publication_requires_admission` | Linear StagedPublication witness minted iff admitted && preimage_matches |
| `HW-FCORE-047` | `haligward_core::homes_txn::commit_staged_publication` | `HaligwardCore.Proofs.commit_staged_requires_verified_token` | Linear witness commits iff tok.admitted && tok.preimage_verified && physical_preimage_matches |
| `HW-FCORE-048` | `haligward_core::homes_txn::begin_publication` | `HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent` | Publication staging requires admission and preimage match to enter Staged |
| `HW-FCORE-049` | `haligward_core::homes_txn::commit_publication` | `HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent` | Publication commit transitions Staged+match to Committed, is idempotent on Committed, refuses Planned/Recovered |
| `HW-FCORE-050` | `haligward_core::homes_txn::recover_publication` | `HaligwardCore.Proofs.publication_requires_admission_and_recovery_idempotent` | Publication recovery is idempotent, preserves Committed, and rolls all other phases to Recovered |
| `HW-FCORE-051` | `haligward_core::homes_txn::lock_schema_readable` | `HaligwardCore.Proofs.lock_schema_readable_iff` | Lock schema reader admits strictly {1,2,4,5,6} and refuses all others including v3 |
| `HW-FCORE-052` | `haligward_core::homes_txn::marker_schema_readable` | `HaligwardCore.Proofs.marker_schema_readable_iff` | Marker schema reader admits strictly {1,2,3,4,7} and refuses all others |
| `HW-FCORE-053` | `haligward_core::homes_txn::validate_provider_timeout` | `HaligwardCore.Proofs.provider_timeout_bounds` | Provider timeout admits iff 1 <= secs <= 300 |
| `HW-FCORE-054` | `haligward_core::skills::check_skill_inert` | `HaligwardCore.Proofs.skill_guards_and_inert_sound` | Inert skill guard admits iff !has_commands && !has_build_driver |
| `HW-FCORE-055` | `haligward_core::skills::decide_skill_file_admission` | `HaligwardCore.Proofs.skill_guards_and_inert_sound` | Skill file filter over FileDecision refuses hard-excluded required files and admits only permitted inclusions |
| `HW-FCORE-056` | `haligward_core::skills::check_required_file_present` | `HaligwardCore.Proofs.required_file_present_iff` | Required skill file check admits iff present=true, else RequiredSkillFileMissing |
| `HW-FCORE-057` | `haligward_core::skills::check_codex_skill_bounds` | `HaligwardCore.Proofs.codex_skill_bounds_iff` | Skill metadata bounds admit iff !has_nul, 1 <= name <= 64, and 1 <= desc <= 1024 |
| `HW-FCORE-058` | `haligward_core::skills::parse_skill_capability_set` | `HaligwardCore.Proofs.skill_capability_set_parse_iff` | SkillCapabilitySet smart constructor admits iff declared <= 0x1F and enforceable <= 0x1F |
| `HW-FCORE-059` | `haligward_core::skills::evaluate_skill_admission` | `HaligwardCore.Proofs.skill_admission_sound` | Skill runtime admission admits Inert or Present+valid-mask+supported-bit+source-verified |
| `HW-FCORE-060` | `haligward_core::skills::evaluate_skill_capability` | `HaligwardCore.Proofs.skill_capability_undeclared_enforced` | Skill execution capability gate enforces timeout, output cap, isolation, valid mask, and all 5 capability bits |
| `HW-FCORE-061` | `haligward_core::skills::check_inert_file_mode` | `HaligwardCore.Proofs.inert_file_mode_sound` | Inert file mode check forbids all 8 set-id/sticky/write/execute bits in 0x0E5B |

| `HW-FCORE-062` | `haligward_core::skills::parse_skill_support_mask` | `HaligwardCore.Proofs.skill_support_mask_parse_iff` | SkillSupportMask smart constructor admits iff bits <= 0x0007, else EvidenceUnavailable |
| `HW-FCORE-063` | `haligward_core::skills::skill_support_mask_bits` | `HaligwardCore.Proofs.skill_support_mask_parse_iff` | SkillSupportMask accessor preserves exact validated support mask bits |

---

### PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`)

- **Key:** `PROOF-001` · **Type:** `proof` · **State:** `accepted` · **Support:** `supported` · **Depth:** `2` · **Revision:** `r3` (`rev_ebuom7s5o7zebgcajkipfpkc4e`)
- **Grounded On:** `FSPEC-001`

# PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`)

## 1. Scope & Extraction Pipeline
`PROOF-001` certifies all 63 pure invariants of `FSPEC-001` (`HW-FCORE-001..063`) over the Aeneas-extracted Lean 4 translation of `crates/haligward-core` (`--no-default-features --locked`) using direct proofs plus independent `SpecModel` + `Refinement` layers where one normative decision serves >= 2 obligations (`SourceTrust`, `Publication`, `SkillRuntime`).

- **Extracted Source:** `lean/HaligwardCore/HaligwardCore.lean` (zero opaque items, zero drift verified by `rust-test 0.2.4 proof-tree` Step B).
- **SpecModel & Refinement:** `lean/HaligwardCore/SpecModel.lean` and `lean/HaligwardCore/Refinement.lean` (including `Reachable` publication preservation from `Planned` and cross-entrypoint differential refinement linking `begin_staged_publication`/`commit_staged_publication` to `begin_publication`/`commit_publication`), transported into `HaligwardCore.Proofs` with every extracted `haligward_core.*` call named in the theorem's elaborated type.
- **Proof Module:** `lean/HaligwardCore/Proofs.lean` (`52` registered public kernel theorems matching 1:1 with `lean/proof-manifest.json`, zero unbound theorems, full-domain `Ok`/`Err` `iff`, totality `∃ r`, boundary `parse_iff` smart-constructor theorems including `SkillSupportMask`, total-order axioms for `EmittedOrder`, parameterized walk induction for `path_confinement_step_safe`, and wire-code `0x0106` disjointness).
- **Axiom & Hygiene Gate:** `lean/HaligwardCore/CheckAxioms.lean` auditing `ownedModules = [HaligwardCore, SpecModel, Refinement, Proofs, CheckAxioms]` for `{propext, Classical.choice, Quot.sound}`-only axiom closure, two-way registration of all `52` public theorems, compile-time `T1..T6` proposition assertions guarding against clause weakening (`CONF-014` `M9`), zero `unsafe` declarations, and runtime negative control plants.

## 2. Anti-Vacuity & Seam Enforcement
- **Full-Domain `iff` & Refined Types:** Proofs directly constrain `SupportedConfigSchema`, `HarnessMask`, `SkillCapabilitySet`, `SkillSupportMask`, linear `StagedPublication`, `SystemPolicyDecision`, `PathStepKind`, `FileDecision`, and `SourceTrustInput` across all valid and invalid branches.
- **Proof-Tree Manifest & Schema v3 Attestation:** `lean/proof-manifest.json` binds every `HW-FCORE-001..063` rule 1:1 to its `(rust_symbol, aeneas_def, lean_theorem)` edge and is attested on the bound secondary build host via `TOOL-009` (`rust-test 0.2.4 proof-tree --strict-fspec --strict-shell-seam`).

---

