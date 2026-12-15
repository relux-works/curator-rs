<!-- axiloom-spec-sync: key=SPEC-018 type=spec state=accepted rev_no=4 rev_id=rev_eoo7bftb4ecoeetyoan4y463fm -->

> **Key:** `SPEC-018` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_eoo7bftb4ecoeetyoan4y463fm`)
> **Grounded On:** [SPEC-007](./SPEC-007.md), [SPEC-017](./SPEC-017.md)
> **Supports:** [CONF-011](./CONF-011.md), [REG-001](./REG-001.md), [SPEC-029](./SPEC-029.md)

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
