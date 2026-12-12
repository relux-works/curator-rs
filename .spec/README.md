# Haligward — Specification Snapshot (`.spec/`)

> Generated directly from published Axiloom `knowledge` nodes (`accepted`, `superseded`, `deprecated`, `retired`). Do not hand-edit; refresh via `axiloom spec sync --commit`.

- **Project:** `Haligward` (`proj_l55wt34i7pombcantpkdyridpy`)
- **Board Sequence (`board_seq`):** `1201`
- **Published Nodes:** `43` (`92` epistemic edges)
- **Artifacts:** [SPEC-COMPILED.md](./SPEC-COMPILED.md) · [spec-graph.json](./spec-graph.json) · `./specs/<KEY>.md`

## Table of Contents & Status

| Key | Type | State | Support | Rev | Title |
|---|---|---|---|---|---|
| [AXIOM-261126-39atr4](./specs/AXIOM-261126-39atr4.md) | `axiom` | `accepted` | `supported` | r3 (`rev_ppunrs567esaz7ziz4px2yudae`) | AXIOM-261126-39atr4: Haligward Agent Environment, Composition & Decoupled Provider Foundation |
| [SPEC-004](./specs/SPEC-004.md) | `spec` | `accepted` | `supported` | r3 (`rev_2efhelz4tcnkummji2fmpgxcaa`) | SPEC-004: Context Manifests, Same-Repo Relative Composition & Deterministic Closure Graph (HW-CTX-001..008) |
| [SPEC-005](./specs/SPEC-005.md) | `spec` | `accepted` | `supported` | r3 (`rev_wbtstbzwawk7zr3ttzrp4ehhke`) | SPEC-005: Skill Packaging, Two-Level Include/Exclude Filtering, 4 Security Guards, codex-quick-validate-v1 & CCJ-1 (HW-SKIL-001..010) |
| [SPEC-006](./specs/SPEC-006.md) | `spec` | `accepted` | `supported` | r5 (`rev_owx7ubojojulzfwkbwukr2m3dy`) | SPEC-006: Managed-Home Isolation, .agent-environment Markers, Credential Passthrough, Snapshot Launch & Explicit Workspace Pre-Trust (HW-ENV-001..010) |
| [SPEC-007](./specs/SPEC-007.md) | `spec` | `accepted` | `supported` | r3 (`rev_xuuqlb5jcqgqc36cpju7u4f6sq`) | SPEC-007: Config-Driven Provider Registry (providers.*) & Closed Subprocess Boundaries (HW-PROV-001..009) |
| [SPEC-009](./specs/SPEC-009.md) | `spec` | `accepted` | `supported` | r4 (`rev_da6n53rilaqc7xsenq44ach5lu`) | SPEC-009: Configurable Per-Harness Credential Store Policy (Keychain vs File vs Native) (HW-CRED-001..010) |
| [SPEC-010](./specs/SPEC-010.md) | `spec` | `accepted` | `supported` | r5 (`rev_mjzhr3c2ebzrrsegtgompyz4qa`) | SPEC-010: Dynamic Global Host Harness & Model Availability Registry (haligward runtime guide) (HW-RUN-001..009) |
| [SPEC-011](./specs/SPEC-011.md) | `spec` | `accepted` | `supported` | r3 (`rev_awrvvrj3vgfuacb7cvtvjhl2dq`) | SPEC-011: Separate Self-Describing haligward-configurator CLI, Shared Machine Config Engine & Provider Registry Admin (HW-CFG-001..009) |
| [SPEC-012](./specs/SPEC-012.md) | `spec` | `accepted` | `supported` | r5 (`rev_44fqb7763tfnlj4qboahckfbyu`) | SPEC-012: Standard Agent-Facing API (agentquery guide/schema/q/m) & Ordered Model Onboarding (HW-API-001..009) |
| [SPEC-013](./specs/SPEC-013.md) | `spec` | `accepted` | `supported` | r3 (`rev_d2dj4ze25a73pajp6px576h3je`) | SPEC-013: Zero-Downtime Legacy Brand Compatibility & 3-Tier Fallback Resolution (HW-MIG-001..008) |
| [SPEC-015](./specs/SPEC-015.md) | `spec` | `accepted` | `supported` | r5 (`rev_is6oe2e4lnbn2sgu7fzh4ikjw4`) | SPEC-015: Harness-Neutral Interactive Launch Flags on haligward run via RuntimeProvider Contract (HW-RUN-001..007) |
| [SPEC-016](./specs/SPEC-016.md) | `spec` | `accepted` | `supported` | r3 (`rev_6ppmsp2qjqxociavgarqsvwkuq`) | SPEC-016: Declarative LaunchSpec, Fleet Up & Abstract SessionHost / RuntimeProvider Integration (HW-FLEET-001..007) |
| [SPEC-017](./specs/SPEC-017.md) | `spec` | `accepted` | `supported` | r3 (`rev_nsc7ylklh6m2m6cvonpp23otcq`) | SPEC-017: OS Seat Provider (haligward-seat) — Isolated Agent Homes, Zero-Secret Provisioning & git-cow Staging (HW-SEAT-001..009) |
| [SPEC-018](./specs/SPEC-018.md) | `spec` | `accepted` | `supported` | r3 (`rev_hyjykk7wxmrcxvp2ykuc6nlhmu`) | SPEC-018: Universal Zero-Secret Capability Proxy & Host-Side sign.sock (haligward-proxy) (HW-PROXY-001..010) |
| [SPEC-019](./specs/SPEC-019.md) | `spec` | `accepted` | `supported` | r3 (`rev_5h6wjux4vkgrbmqebmwqkagsri`) | SPEC-019: Per-Seat Egress Firewall (haligward-firewall) — Host-VPN Safe PF & nftables Dry-Run / Anchor Coexistence (HW-FW-001..008) |
| [SPEC-020](./specs/SPEC-020.md) | `spec` | `accepted` | `supported` | r3 (`rev_juw4uxmmumyz2yqxpyn4qln2pu`) | SPEC-020: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Verification (HW-MAIL-001..008) |
| [SPEC-021](./specs/SPEC-021.md) | `spec` | `accepted` | `supported` | r2 (`rev_unocmod22m76u3cvjst47xmzqy`) | SPEC-021: Haligward Lean 4 + no_std Rust Core Architecture, Strip Charter & Bounded Verification Contract (HW-CORE-001..010) |
| [SPEC-022](./specs/SPEC-022.md) | `spec` | `accepted` | `supported` | r1 (`rev_5e3njxoymgmapayci6gyw5ok7i`) | SPEC-022: Typed Machine Config Knob Addressing, Transactional Edits, Non-Downgradeable Hardening & Bounded AgentQuery Subset (HW-KNOB-001..010) |
| [SPEC-023](./specs/SPEC-023.md) | `spec` | `accepted` | `supported` | r1 (`rev_luh6e756qkuotpbamywxsv7ury`) | SPEC-023: Legacy Curator Manifest Normalization, Strict Inert Materialization (0o600), and Unified providers.skill_runtime (skill-runtime/v1) (HW-SKILL-001..006, HW-PROV-010..012, HW-CORE-011..012) |
| [SPEC-024](./specs/SPEC-024.md) | `spec` | `accepted` | `supported` | r3 (`rev_jlyy5anudbq4zhuejp3lelqvca`) | SPEC-024: Curator Parity Restoration (P0-1..P0-4, P1-1..P1-10, P2), Built-In Managed-Home Seeds & MCP Native Writers, Compose E2 Byte-Identity, and Gate 4 Test-LOC Amendment (HW-PARITY-001..008) |
| [SPEC-025](./specs/SPEC-025.md) | `spec` | `accepted` | `supported` | r1 (`rev_zmi6q5v3t74n4btxmv6jmuaoay`) | SPEC-025: Abstract Seat Attachments (attachment-provider/v1), Launch Env Policy & One-Command Seat Lifecycle (HW-ATT-001..006) |
| [SPEC-026](./specs/SPEC-026.md) | `spec` | `accepted` | `supported` | r1 (`rev_pbwuzhmjtl23iielsacxmcqqgi`) | SPEC-026: Decoupled Push Ingress (attachment-ingress/v1) & Host Attachment Resolution (HW-ATT-007..009) |
| [SPEC-027](./specs/SPEC-027.md) | `spec` | `accepted` | `supported` | r6 (`rev_w6ycvsnernq5w644rfs3q7wxwy`) | SPEC-027: Native Offline Profile Repository Validation (`haligward profile validate-repo`), Core-Shell Seam Closure & Gate-4 LOC Amendment (`HW-VREPO-001..008`) |
| [REG-001](./specs/REG-001.md) | `registry` | `accepted` | `supported` | r4 (`rev_hkb5c5g3qmm5o6p4qdre2csxwa`) | REG-001: Haligward Closed Manifest Schema, Provider Role, Diagnostic & Refusal Code Registry |
| [CONF-001](./specs/CONF-001.md) | `conformance` | `accepted` | `supported` | r4 (`rev_trsxyjwh4vi2cbxin5hcjgyg6q`) | CONF-001: Haligward Core Context, Skill, CCJ-1, SkillCheck & Managed-Home Conformance Suite (SPEC-004, SPEC-005, SPEC-006) |
| [CONF-002](./specs/CONF-002.md) | `conformance` | `accepted` | `supported` | r4 (`rev_knxujr2jb34lkm4iklqeqme6wy`) | CONF-002: Configurable Per-Harness Credential Store Conformance Vector Suite (SPEC-009) |
| [CONF-004](./specs/CONF-004.md) | `conformance` | `accepted` | `supported` | r4 (`rev_kondnlh7pedbxhy37kqmuwwiei`) | CONF-004: Host Harness & Model Availability Registry Conformance Suite (SPEC-010) |
| [CONF-005](./specs/CONF-005.md) | `conformance` | `accepted` | `supported` | r3 (`rev_sqtowy33vtld3gwcp5uycerqoq`) | CONF-005: haligward-configurator & Shared Machine Config Engine Conformance Suite (SPEC-011) |
| [CONF-006](./specs/CONF-006.md) | `conformance` | `accepted` | `unsupported` | r3 (`rev_sca33eui2u7kjrgvzg3lu4f5c4`) | CONF-006: Agent-Facing API (agentquery) Conformance Suite for haligward & haligward-configurator (SPEC-012) |
| [CONF-007](./specs/CONF-007.md) | `conformance` | `accepted` | `supported` | r3 (`rev_pj5xnfjf6ru3ffkvgvyd3buvxm`) | CONF-007: Haligward Zero-Downtime Legacy Compatibility & 3-Tier Fallback Conformance Suite (SPEC-013) |
| [CONF-008](./specs/CONF-008.md) | `conformance` | `accepted` | `supported` | r3 (`rev_redyjwwteancftqlzqrwh5a7we`) | CONF-008: Declarative LaunchSpec, Fleet Up & Provider Integration Conformance Suite (SPEC-015, SPEC-016) |
| [CONF-009](./specs/CONF-009.md) | `conformance` | `accepted` | `supported` | r3 (`rev_yc6a3x63z5ytkbf26zvg2h73qq`) | CONF-009: Config-Driven Provider Registry (providers.*) & Drop-In Mock Replaceability Suite (SPEC-007) |
| [CONF-010](./specs/CONF-010.md) | `conformance` | `accepted` | `supported` | r3 (`rev_lw55cytavys45h242s7f6fztyu`) | CONF-010: OS Seat Provider (haligward-seat) & Zero-Secret Provisioning Conformance Suite (SPEC-017) |
| [CONF-011](./specs/CONF-011.md) | `conformance` | `accepted` | `supported` | r3 (`rev_o26d2jhac5pfqnrai6ckcblrha`) | CONF-011: Capability Proxy (Mode A/B, Allowlist, sign.sock) & Per-Seat Firewall Conformance Suite (SPEC-018, SPEC-019) |
| [CONF-012](./specs/CONF-012.md) | `conformance` | `accepted` | `supported` | r3 (`rev_g7yz7kz6xcwmu7dyg5z3yrbdua`) | CONF-012: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Conformance Suite (SPEC-020) |
| [CONF-013](./specs/CONF-013.md) | `conformance` | `accepted` | `supported` | r2 (`rev_vkcj2icex2wsp3m7grpyvlmz54`) | CONF-013: Differential Go-vs-Rust+Lean4 Parity, Strip-Boundary, d617 & B1-B22 Security Regression Conformance Suite (SPEC-021, SPEC-022) |
| [CONF-014](./specs/CONF-014.md) | `conformance` | `accepted` | `supported` | r2 (`rev_pjkzhsc6g46o2wpwocesaeytby`) | CONF-014: Legacy Curator DTO Compat, Zero-Exec Inert Materialization (0o600), providers.skill_runtime (script-worker-v1) & Real haligward-shell Black-Box E2E Suite (SPEC-023) |
| [CONF-015](./specs/CONF-015.md) | `conformance` | `accepted` | `supported` | r3 (`rev_fajx7ztjn7vkhhcifxsedmebou`) | CONF-015: Curator Parity Conformance, d617 Byte-Identical Compose Render, Managed-Home Seeds, Built-In MCP S4, Explicit Workspace Pre-Trust (HW-ENV-010) & Black-Box E2E Suite (SPEC-006, SPEC-024) |
| [CONF-016](./specs/CONF-016.md) | `conformance` | `accepted` | `supported` | r1 (`rev_kykumtyj6lh7eaqxtvmmiohoju`) | CONF-016: Executable Conformance Vectors for SPEC-025 (Attachment Provider v1, Launch Env Policy & Live Doctor) |
| [CONF-017](./specs/CONF-017.md) | `conformance` | `accepted` | `supported` | r1 (`rev_5pvshokbbv2r7kwrpqeuln2uk4`) | CONF-017: Executable Conformance Vectors for SPEC-026 (Attachment Ingress Args & Host Resolution) |
| [CONF-018](./specs/CONF-018.md) | `conformance` | `accepted` | `supported` | r6 (`rev_auk2k3bhsbwu2mzkeato7ekfmu`) | CONF-018: Executable Conformance Suite for `SPEC-027` (`HW-VREPO-001..008`) |
| [FSPEC-001](./specs/FSPEC-001.md) | `fspec` | `accepted` | `supported` | r5 (`rev_fz3x2rcxayd62xpmra5gyfmaoy`) | FSPEC-001: Haligward Pure Verified Core Invariants (haligward-core, HW-FCORE-001..061) |
| [PROOF-001](./specs/PROOF-001.md) | `proof` | `accepted` | `supported` | r2 (`rev_47nl4bufmi4pedglrtlpedu7de`) | PROOF-001: Machine-Checked Lean 4 Proof Suite for `haligward-core` (`FSPEC-001`) |
