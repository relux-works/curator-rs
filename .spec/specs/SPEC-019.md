<!-- axiloom-spec-sync: key=SPEC-019 type=spec state=accepted rev_no=4 rev_id=rev_eumhlek7ud5lk6syr5sobysa6u -->

> **Key:** `SPEC-019` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_eumhlek7ud5lk6syr5sobysa6u`)
> **Grounded On:** [SPEC-007](./SPEC-007.md), [SPEC-017](./SPEC-017.md)
> **Supports:** [CONF-011](./CONF-011.md), [REG-001](./REG-001.md)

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
