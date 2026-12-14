<!-- axiloom-spec-sync: key=SPEC-022 type=spec state=accepted rev_no=6 rev_id=rev_7mqrsvkv5ejqv6a7mknen3tlbm -->

> **Key:** `SPEC-022` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r6` (`rev_7mqrsvkv5ejqv6a7mknen3tlbm`)
> **Grounded On:** [SPEC-011](./SPEC-011.md), [SPEC-021](./SPEC-021.md)
> **Supports:** [CONF-013](./CONF-013.md)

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
