<!-- axiloom-spec-sync: key=CONF-011 type=conformance state=accepted rev_no=4 rev_id=rev_jk44lasjgmf7ha3jho6h275yzq -->

> **Key:** `CONF-011` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_jk44lasjgmf7ha3jho6h275yzq`)
> **Grounded On:** [REG-001](./REG-001.md), [SPEC-018](./SPEC-018.md), [SPEC-019](./SPEC-019.md)

# CONF-011: Capability Proxy (Mode A/B, Allowlist, sign.sock) & Per-Seat Firewall Conformance Suite (SPEC-018, SPEC-019)

- **Governing SPECs:** `SPEC-018` (`HW-PROXY-001..010`), `SPEC-019` (`HW-FW-001..008`), `REG-001`
- **Vector Paths (`props.vector_path`):** `internal/seatproxy/proxy_test.go,internal/signsock/signsock_test.go,internal/seatfirewall/firewall_test.go`
- **Runner Tool (`props.runner_tool`):** `TOOL-004` (`go test -race -count=1 ./internal/seatproxy/... ./internal/signsock/... ./internal/seatfirewall/...`)

## Positive & Negative Test Vectors
1. **Allowlist vs Non-Allowlist Leak Tests:** Positive token injection on allowlisted HTTPS host/path; negative `injected=false` on passthrough CDN; negative `403 proxy_host_denied` on unlisted host; negative `ssrf_target_denied` on loopback/RFC1918/metadata targets.
2. **Real `git commit -S` via `sign.sock`:** End-to-end signed commit with zero private keys in seat + negative refusal of non-`git` SSHSIG namespaces, raw SSH login blobs, wrong UID, and key-add ops.
3. **Firewall Dry-Run & VPN Safety:** Verify macOS PF anchor + Linux `nftables` dry-run output blocks direct egress/DNS for seat UID, rejects UID 0/operator UID, and emits zero `route-to` overrides.
