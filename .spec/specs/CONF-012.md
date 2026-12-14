<!-- axiloom-spec-sync: key=CONF-012 type=conformance state=accepted rev_no=4 rev_id=rev_sohtqro2lydkhultbd26xexyzy -->

> **Key:** `CONF-012` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_sohtqro2lydkhultbd26xexyzy`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-020](./SPEC-020.md)

# CONF-012: Transport-Agnostic Signed Messaging (pkg/seatmail) & Shadow-Pair Conformance Suite (SPEC-020)

- **Governing SPEC:** `SPEC-020` (`HW-MAIL-001..008`), `REG-001`
- **Vector Paths (`props.vector_path`):** `pkg/seatmail/seatmail_test.go,pkg/seatmail/shadow_pair_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-001` (`go test -race -count=1 ./pkg/seatmail/...`)

## Positive & Negative Test Vectors
1. **Positive Sign, Encrypt & Shadow-Pair:** Verify Ed25519 sign/verify, `CipherPlugin` Encrypt-then-Sign, `Resolver`, `sanctuary-ipc` transport, and `shadow-pair` bidirectional exchange.
2. **Negative Security Guards:** Verify refusal of tampered payload/headers (`mail_invalid_signature`), expired envelopes (`mail_expired`), replayed nonce IDs (`mail_replay_detected`), mismatched `to` (`mail_recipient_mismatch`), and unknown sender/cipher.
