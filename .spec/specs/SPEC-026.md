<!-- axiloom-spec-sync: key=SPEC-026 type=spec state=accepted rev_no=4 rev_id=rev_a6t4o44dtnfjyh2mta4q6uofry -->

> **Key:** `SPEC-026` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_a6t4o44dtnfjyh2mta4q6uofry`)
> **Grounded On:** [AXIOM-261126-39atr4](./AXIOM-261126-39atr4.md), [SPEC-025](./SPEC-025.md)
> **Supports:** [CONF-017](./CONF-017.md)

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
