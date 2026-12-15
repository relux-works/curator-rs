# Haligward — Specification Snapshot (`.spec/`)

> Generated directly from published Axiloom `knowledge` nodes (`accepted`, `superseded`, `deprecated`, `retired`). Do not hand-edit; refresh via `axiloom spec sync --commit`.

- **Project:** `Haligward` (`proj_l55wt34i7pombcantpkdyridpy`)
- **Board Sequence (`board_seq`):** `1544`
- **Published Nodes:** `47` (`81` epistemic edges)
- **Artifacts:** [SPEC-COMPILED.md](./SPEC-COMPILED.md) · [spec-graph.json](./spec-graph.json) · `./specs/<KEY>.md`

## Table of Contents & Status

| Key | Type | State | Support | Rev | Title |
|---|---|---|---|---|---|
| [AXIOM-261126-39atr4](./specs/AXIOM-261126-39atr4.md) | `axiom` | `accepted` | `supported` | r3 (`rev_ppunrs567esaz7ziz4px2yudae`) | AXIOM-261126-39atr4: Haligward Agent Environment, Composition & Decoupled Provider Foundation |
| [SPEC-004](./specs/SPEC-004.md) | `spec` | `accepted` | `supported` | r3 (`rev_2efhelz4tcnkummji2fmpgxcaa`) | SPEC-004: Context Manifests, Same-Repo Relative Composition & Deterministic Closure Graph (HW-CTX-001..008) |
| [SPEC-005](./specs/SPEC-005.md) | `spec` | `accepted` | `supported` | r3 (`rev_wbtstbzwawk7zr3ttzrp4ehhke`) | SPEC-005: Skill Packaging, Two-Level Include/Exclude Filtering, 4 Security Guards, codex-quick-validate-v1 & CCJ-1 (HW-SKIL-001..010) |
| [SPEC-006](./specs/SPEC-006.md) | `spec` | `accepted` | `supported` | r5 (`rev_owx7ubojojulzfwkbwukr2m3dy`) | SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough, Snapshot Launch & Explicit Workspace Pre-Trust (HW-ENV-001..010) |
| [SPEC-007](./specs/SPEC-007.md) | `spec` | `accepted` | `supported` | r4 (`rev_5lzd65rafo4cbjds5sjtivagiq`) | SPEC-007: Config-Driven Provider Registry (providers.*) & Closed Subprocess Boundaries (HW-PROV-001..009) |
| [SPEC-009](./specs/SPEC-009.md) | `spec` | `accepted` | `supported` | r4 (`rev_da6n53rilaqc7xsenq44ach5lu`) | SPEC-009: Configurable Per-Harness Credential Store Policy (Keychain vs File vs Native) (HW-CRED-001..010) |
| [SPEC-010](./specs/SPEC-010.md) | `spec` | `accepted` | `supported` | r6 (`rev_nc3y2evua7dcm4lzwbzrlpcyri`) | SPEC-010: Dynamic Global Host Harness & Model Availability Registry (haligward runtime guide) (HW-RUN-001..009) |
| [SPEC-011](./specs/SPEC-011.md) | `spec` | `accepted` | `supported` | r4 (`rev_qijim5upamrrilcasjg2wvf47y`) | SPEC-011: Separate Self-Describing haligward-configurator CLI, Shared Machine Config Engine & Provider Registry Admin (HW-CFG-001..009) |
| [SPEC-012](./specs/SPEC-012.md) | `spec` | `accepted` | `supported` | r6 (`rev_2hl53akur7uqbnr4lwjzyzutni`) | SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) & Ordered Model Onboarding (HW-API-001..009) |
| [SPEC-013](./specs/SPEC-013.md) | `spec` | `accepted` | `supported` | r3 (`rev_d2dj4ze25a73pajp6px576h3je`) | SPEC-013: Zero-Downtime Legacy Brand Compatibility & 3-Tier Fallback Resolution (HW-MIG-001..008) |
| [SPEC-015](./specs/SPEC-015.md) | `spec` | `accepted` | `supported` | r6 (`rev_nv6ij573gadpqf2knecpwq3z7y`) | SPEC-015: Harness-Neutral Interactive Launch Flags on haligward run via RuntimeProvider Contract (HW-RUN-001..007) |
| [SPEC-016](./specs/SPEC-016.md) | `spec` | `accepted` | `supported` | r4 (`rev_tg3eyd3wickuqubhyeexezsxm4`) | SPEC-016: Declarative LaunchSpec, Fleet Up & Abstract SessionHost / RuntimeProvider Integration (HW-FLEET-001..007) |
| [SPEC-017](./specs/SPEC-017.md) | `spec` | `accepted` | `supported` | r4 (`rev_5wsybivgmqou4yjjo6xixyz4xy`) | SPEC-017: OS Seat Provider (haligward-seat) — Isolated Agent Homes, Zero-Secret Provisioning & git-cow Staging (HW-SEAT-001..009) |
| [SPEC-018](./specs/SPEC-018.md) | `spec` | `accepted` | `supported` | r4 (`rev_eoo7bftb4ecoeetyoan4y463fm`) | SPEC-018: Universal Zero-Secret Capability Proxy & Host-Side sign.sock (haligward-proxy) (HW-PROXY-001..010) |
| [SPEC-019](./specs/SPEC-019.md) | `spec` | `accepted` | `supported` | r4 (`rev_eumhlek7ud5lk6syr5sobysa6u`) | SPEC-019: Per-Seat Egress Firewall (haligward-firewall) — Host-VPN Safe PF & nftables Dry-Run / Anchor Coexistence (HW-FW-001..008) |
| [SPEC-020](./specs/SPEC-020.md) | `spec` | `accepted` | `supported` | r4 (`rev_7fq3ctwmkxzgwmyullvqxxitg4`) | SPEC-020: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Verification (HW-MAIL-001..008) |
| [SPEC-021](./specs/SPEC-021.md) | `spec` | `accepted` | `supported` | r6 (`rev_q2md3z3ow7bzyfdkfwuelssqku`) | SPEC-021: Haligward Lean 4 + no_std Rust Core Architecture, Strip Charter & Bounded Verification Contract (HW-CORE-001..010) |
| [SPEC-022](./specs/SPEC-022.md) | `spec` | `accepted` | `supported` | r6 (`rev_7mqrsvkv5ejqv6a7mknen3tlbm`) | SPEC-022: Typed Machine Config Knob Addressing, Transactional Edits, Non-Downgradeable Hardening & Bounded AgentQuery Subset (HW-KNOB-001..010) |
| [SPEC-023](./specs/SPEC-023.md) | `spec` | `accepted` | `supported` | r5 (`rev_pn2u4aqhgjuyseichmmtzsbkou`) | SPEC-023: Legacy Curator Manifest Normalization, Strict Inert Materialization (0o600), and Unified providers.skill_runtime (skill-runtime/v1) (HW-SKILL-001..006, HW-PROV-010..012, HW-CORE-011..012) |
| [SPEC-024](./specs/SPEC-024.md) | `spec` | `accepted` | `supported` | r7 (`rev_4j7kl6iellvuipumsxnh4gesl4`) | SPEC-024: Curator Parity Restoration (P0-1..P0-4, P1-1..P1-10, P2), Built-In Managed-Home Seeds & MCP Native Writers, Compose E2 Byte-Identity, and Gate 4 Test-LOC Amendment (HW-PARITY-001..008) |
| [SPEC-025](./specs/SPEC-025.md) | `spec` | `accepted` | `supported` | r5 (`rev_npezh54s3tolg36odikv2eydnm`) | SPEC-025: Abstract Seat Attachments (attachment-provider/v1), Launch Env Policy & One-Command Seat Lifecycle (HW-ATT-001..006) |
| [SPEC-026](./specs/SPEC-026.md) | `spec` | `accepted` | `supported` | r5 (`rev_xg5zpbbb3joz5kggymit2r3xny`) | SPEC-026: Decoupled Push Ingress (attachment-ingress/v1) & Host Attachment Resolution (HW-ATT-007..009) |
| [SPEC-027](./specs/SPEC-027.md) | `spec` | `accepted` | `supported` | r9 (`rev_ukfqyja2dann7gdh4j2fpp7c54`) | SPEC-027: Native Offline Profile Repository Validation (`haligward profile validate-repo`), Core-Shell Seam Closure & Gate-4 LOC Amendment (`HW-VREPO-001..008`) |
| [SPEC-028](./specs/SPEC-028.md) | `spec` | `accepted` | `supported` | r1 (`rev_bwyniz7ylchsgvzg7mxe5bp2zy`) | SPEC-028: Ecosystem-Agnostic User-Defined Seat Presets, Declarative Seat Listing (seat list), and Ordered Provider-Agnostic up --preset (HW-PRESET-001..007) |
| [SPEC-029](./specs/SPEC-029.md) | `spec` | `accepted` | `supported` | r2 (`rev_hmneed2uwoj5h4xlefgliw7nu4`) | SPEC-029: Declarative OS Seat Provisioning (seat-config/v2), Single-Writer Custody, Client-Only Unix Socket Endpoints & Resumable Convergence (HW-SEAT2-001..010) |
| [REG-001](./specs/REG-001.md) | `registry` | `accepted` | `supported` | r5 (`rev_ddph4wcmajpf5ud2swqwlvcfki`) | REG-001: Haligward Closed Manifest Schema, Provider Role, Diagnostic & Refusal Code Registry |
| [CONF-001](./specs/CONF-001.md) | `conformance` | `accepted` | `supported` | r5 (`rev_whta5aqf5pt4xt7tmywnxekbie`) | CONF-001: Haligward Core Context, Skill, CCJ-1, SkillCheck & Managed-Home Conformance Suite (SPEC-004, SPEC-005, SPEC-006) |
| [CONF-002](./specs/CONF-002.md) | `conformance` | `accepted` | `supported` | r4 (`rev_knxujr2jb34lkm4iklqeqme6wy`) | CONF-002: Configurable Per-Harness Credential Store Conformance Vector Suite (SPEC-009) |
| [CONF-004](./specs/CONF-004.md) | `conformance` | `accepted` | `supported` | r5 (`rev_caejy6w2eseqchsjtmtmxzmpu4`) | CONF-004: Host Harness & Model Availability Registry Conformance Suite (SPEC-010) |
| [CONF-005](./specs/CONF-005.md) | `conformance` | `accepted` | `supported` | r4 (`rev_qjzwlufa53q3uyufiiudhztsnm`) | CONF-005: haligward-configurator & Shared Machine Config Engine Conformance Suite (SPEC-011) |
| [CONF-006](./specs/CONF-006.md) | `conformance` | `accepted` | `supported` | r5 (`rev_rqlv5zyaveyfofbuxecsziyudi`) | CONF-006: Agent-Facing API (agentquery) & Ordered Model Onboarding Conformance Suite (SPEC-012) |
| [CONF-007](./specs/CONF-007.md) | `conformance` | `accepted` | `supported` | r3 (`rev_pj5xnfjf6ru3ffkvgvyd3buvxm`) | CONF-007: Haligward Zero-Downtime Legacy Compatibility & 3-Tier Fallback Conformance Suite (SPEC-013) |
| [CONF-008](./specs/CONF-008.md) | `conformance` | `accepted` | `supported` | r4 (`rev_5lxvhilpmdve2ugrqjgiyubdc4`) | CONF-008: Declarative LaunchSpec, Fleet Up & Provider Integration Conformance Suite (SPEC-015, SPEC-016) |
| [CONF-009](./specs/CONF-009.md) | `conformance` | `accepted` | `supported` | r4 (`rev_zw2hwjyk6estak7vbx5pcqll4e`) | CONF-009: Config-Driven Provider Registry (providers.*) & Drop-In Mock Replaceability Suite (SPEC-007) |
| [CONF-010](./specs/CONF-010.md) | `conformance` | `accepted` | `supported` | r4 (`rev_s3gn5qy4h75wbd6fmc62262ene`) | CONF-010: OS Seat Provider (haligward-seat) & Zero-Secret Provisioning Conformance Suite (SPEC-017) |
| [CONF-011](./specs/CONF-011.md) | `conformance` | `accepted` | `supported` | r4 (`rev_jk44lasjgmf7ha3jho6h275yzq`) | CONF-011: Capability Proxy (Mode A/B, Allowlist, sign.sock) & Per-Seat Firewall Conformance Suite (SPEC-018, SPEC-019) |
| [CONF-012](./specs/CONF-012.md) | `conformance` | `accepted` | `supported` | r4 (`rev_sohtqro2lydkhultbd26xexyzy`) | CONF-012: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Conformance Suite (SPEC-020) |
| [CONF-013](./specs/CONF-013.md) | `conformance` | `accepted` | `supported` | r6 (`rev_2dq7k7ubw6asuuk3po4wxfuaoy`) | CONF-013: Differential Go-vs-Rust+Lean4 Parity, Strip-Boundary, d617 & B1-B22 Security Regression Conformance Suite (SPEC-021, SPEC-022) |
| [CONF-014](./specs/CONF-014.md) | `conformance` | `accepted` | `supported` | r6 (`rev_jr4t7ha6avpw3w4f67yoimktdq`) | CONF-014: Legacy Curator DTO Compat, Zero-Exec Inert Materialization (0o600), providers.skill_runtime (script-worker-v1) & Real haligward-shell Black-Box E2E Suite (SPEC-023) |
| [CONF-015](./specs/CONF-015.md) | `conformance` | `accepted` | `supported` | r7 (`rev_he32h7gzjho4qqtrbknw7k6jju`) | CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4, Explicit Workspace Pre-Trust (HW-ENV-010) & Black-Box E2E Suite (SPEC-006, SPEC-024) |
| [CONF-016](./specs/CONF-016.md) | `conformance` | `accepted` | `supported` | r5 (`rev_rpco33yezkvetfpqdmzqic47m4`) | CONF-016: Executable Conformance Vectors for SPEC-025 (Attachment Provider v1, Launch Env Policy & Live Doctor) |
| [CONF-017](./specs/CONF-017.md) | `conformance` | `accepted` | `supported` | r5 (`rev_wnhtedkt76v27mmi7zcxk5nc6q`) | CONF-017: Executable Conformance Vectors for SPEC-026 (Attachment Ingress Args & Host Resolution) |
| [CONF-018](./specs/CONF-018.md) | `conformance` | `accepted` | `supported` | r9 (`rev_724zfg6jrsrudmulsoqdlviiue`) | CONF-018: Executable Conformance Suite for `SPEC-027` (`HW-VREPO-001..008`) |
| [CONF-019](./specs/CONF-019.md) | `conformance` | `accepted` | `supported` | r1 (`rev_vnxeesjkpkafbevqzdxsi5pu7m`) | CONF-019: Executable Conformance Suite for SPEC-028 (HW-PRESET-001..007) |
| [CONF-020](./specs/CONF-020.md) | `conformance` | `accepted` | `supported` | r1 (`rev_wkkmch4a7men7wrj4ezr3l75qe`) | CONF-020: Conformance Suite for SPEC-029 (seat-config/v2, Custody, Endpoints & Resumable Convergence) |
| [FSPEC-001](./specs/FSPEC-001.md) | `fspec` | `accepted` | `supported` | r7 (`rev_ndu4oqfax4pql7jcuqrqkvpo7q`) | FSPEC-001: Haligward Pure Verified Core Invariants (haligward-core, HW-FCORE-001..063) |
| [PROOF-001](./specs/PROOF-001.md) | `proof` | `accepted` | `supported` | r3 (`rev_ebuom7s5o7zebgcajkipfpkc4e`) | PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`) |
