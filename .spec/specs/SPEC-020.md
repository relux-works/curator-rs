<!-- axiloom-spec-sync: key=SPEC-020 type=spec state=accepted rev_no=4 rev_id=rev_7fq3ctwmkxzgwmyullvqxxitg4 -->

> **Key:** `SPEC-020` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_7fq3ctwmkxzgwmyullvqxxitg4`)
> **Grounded On:** [SPEC-007](./SPEC-007.md), [SPEC-017](./SPEC-017.md)
> **Supports:** [CONF-012](./CONF-012.md), [REG-001](./REG-001.md)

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
