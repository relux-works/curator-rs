<!-- axiloom-spec-sync: key=CONF-017 type=conformance state=accepted rev_no=5 rev_id=rev_wnhtedkt76v27mmi7zcxk5nc6q -->

> **Key:** `CONF-017` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_wnhtedkt76v27mmi7zcxk5nc6q`)
> **Grounded On:** [SPEC-026](./SPEC-026.md)

# CONF-017: Executable Conformance Vectors for SPEC-026 (Attachment Ingress Args & Host Resolution)

## 1. Suite Metadata
- **Governing Specification:** `SPEC-026` (`HW-ATT-007`..`HW-ATT-009`)
- **Vector Runner:** `rust-test` (`cargo nextest`)
- **Vector Path:** `crates/haligward-shell/tests/attachments_v1.rs`

## 2. Executable Conformance Cases
1. **`CONF-017-01` (`HW-ATT-007`):** `AttachmentEntry.ingress_args` accepts `0..=16` args `<= 256 B` without ASCII control bytes; refuses `17` args, `257 B` arg, NUL/newline/DEL bytes; `haligward attachment set <slot> --ingress-args '["watch"]'` preserves existing slot fields and appears in `attachment list` and `attachment get <slot>`.
2. **`CONF-017-02` (`HW-ATT-008`):** Provider reply with `"ingress": true` sets opt-in; omitted `"ingress"` defaults to `false`; provider reply attempting to supply `"executable"` or `"args"` fails closed with `provider_invalid_json`.
3. **`CONF-017-03` (`HW-ATT-009`):** `haligward attachment resolve --seat <seat> --json` emits `haligward-attachments-resolved/v1` with `startup_attachments` and `ingress[]` strictly for `ok|degraded` + non-empty host `ingress_args` + provider `ingress: true`; omits slots lacking `ingress_args`, returning `ingress: false`, returning `unavailable`, or failing `env_key_refused`; writes `0o600` key-only `startup.log`; handles absent/empty `attachments[]` with exit `0` and empty arrays; aborts fail-closed on `required: true` + `unavailable` after writing `startup.log`.
