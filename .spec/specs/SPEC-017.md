<!-- axiloom-spec-sync: key=SPEC-017 type=spec state=accepted rev_no=4 rev_id=rev_5wsybivgmqou4yjjo6xixyz4xy -->

> **Key:** `SPEC-017` · **Type:** `spec` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r4` (`rev_5wsybivgmqou4yjjo6xixyz4xy`)
> **Grounded On:** [SPEC-006](./SPEC-006.md), [SPEC-007](./SPEC-007.md)
> **Supports:** [CONF-010](./CONF-010.md), [REG-001](./REG-001.md), [SPEC-018](./SPEC-018.md), [SPEC-019](./SPEC-019.md), [SPEC-020](./SPEC-020.md), [SPEC-029](./SPEC-029.md)

# SPEC-017: OS Seat Provider (haligward-seat) — Isolated Agent Homes, Zero-Secret Provisioning & git-cow Staging (HW-SEAT-001..009)

## 1. Abstract, Scope & Non-Goals
This specification defines the OS Seat Provider (`cmd/haligward-seat`, `internal/seatstore`, `internal/seatprobe`) implementing the `providers.seat_provider` contract (`SPEC-007`): per-seat OS user/home isolation (`/opt/haligward/seats/<seat>`), zero-secret seat provisioning (`zero_secrets_in_seat`), read-only SSH public-key distribution (`*.pub` only), `insteadOf` HTTPS routing through the capability proxy, and Copy-on-Write (`git-cow` / `git worktree`) workspace staging.

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, and `MAY` are to be interpreted as described in RFC 2119 and RFC 8174.

**Non-Goals & Out-of-Scope Boundaries:** Token injection and host-side `sign.sock` SSH signing belong to `providers.capability_proxy` (`SPEC-018`, out of scope). Kernel packet filtering belongs to `providers.egress_firewall` (`SPEC-019`, out of scope). Supervised session lifecycle belongs to `providers.session_host` (out of scope).

## 2. Terminology & Numbered Rule Inventory
- `HW-SEAT-001` (`decided`): **Seat Configuration Schema (`seat-config/v1`):** Seat definitions MUST validate strictly (`DisallowUnknownFields`) with closed `seat_id` (`[a-z0-9][a-z0-9_-]{0,31}`), `os_user`, `seat_uid`, `home_dir`, `proxy_url`, `sign_sock`, `allowed_repos`, and `zero_secrets_in_seat` (`bool`, default `true`).
- `HW-SEAT-002` (`decided`): **Dedicated OS UID & Private Home (`0700`):** Every seat MUST execute under a dedicated non-privileged OS UID whose home directory (`/opt/haligward/seats/<seat>`) is mode `0700` owned by that seat UID, with zero access to the operator's `$HOME`, macOS Keychain, or private keys.
- `HW-SEAT-003` (`decided`): **`zero_secrets_in_seat` Pre-Flight Audit:** Before executing or provisioning a seat with `zero_secrets_in_seat == true`, the seat provider MUST scan the seat home and environment and FAIL CLOSED (`seat_secret_detected`) if any SSH private key (`id_ed25519`, `id_rsa`, `-----BEGIN * PRIVATE KEY-----`), real API token (`sk-*`, `ghp_*`, `gho_*`, `AIza*`), `.netrc`, or unmasked real auth token is present inside the seat filesystem or env.
- `HW-SEAT-004` (`decided`): **Read-Only Public Keys Only (`*.pub`):** Seat provisioning MAY copy ONLY public keys (`*.pub`, mode `0444`) and `allowed_signers` into `<seat_home>/.ssh/` and configure `git config --global user.signingkey <pub>` + `gpg.format ssh` + `SSH_AUTH_SOCK=<sign.sock>`. Private keys MUST NEVER be copied or mounted into the seat.
- `HW-SEAT-005` (`decided`): **HTTPS `insteadOf` Proxy Routing:** Seat Git configuration MUST rewrite SSH remotes (`git@github.com:` / `ssh://git@github.com/`) to HTTPS (`url."https://github.com/".insteadOf`) routed through the configured `capability_proxy` so Git push/fetch requires zero SSH private keys or PATs inside the seat.
- `HW-SEAT-006` (`decided`): **Dummy Auth & Proxy Environment Binding:** Seat launch environments MUST bind `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS` (proxy leaf CA only, never private CA key), and non-secret dummy auth placeholders (preserving non-secret workspace/account UUID metadata when required by upstream routing discovery while keeping all bearer/refresh tokens 100% dummy macros).
- `HW-SEAT-007` (`decided`): **Copy-on-Write Workspace Staging (`git-cow`):** When staging a repository workspace for a seat, the provider MUST prefer APFS/reflink `git cow add` (falling back to `git worktree add` when submodules or unsupported FS exist), enforce clean worktree teardown (`remove` + `prune`), and refuse dirty or symlink-escaping target paths.
- `HW-SEAT-008` (`decided`): **Provider-Driven Binary & Probe Verification (`seatprobe`):** Seat preflight (`haligward-seat check` / `status`) MUST invoke `providers.session_host` and `providers.runtime_provider` via configured `providers.*` executables (`SPEC-007`), never hardcoded module imports or paths.
- `HW-SEAT-009` (`decided`): **Closed CLI Contract (`seat-provider/v1`):** Any `providers.seat_provider` implementation MUST expose `init`, `status`, `check`, `stage`, `unstage`, `exec`, and `list` with `--json` structured output and deterministic non-zero refusal codes.

## 3. State Machine, Verdict Semantics & Data Model
- **Seat Lifecycle:** `Declared -> Provisioned (0700 home + *.pub + insteadOf + dummy auth) -> Verified (zero_secrets_in_seat pass) -> Staged (worktree) -> Active -> Unstaged -> Retired`.
- **Verdicts:** `Admit` (OS user exists, home `0700`, `zero_secrets_in_seat` clean, proxy & `sign.sock` reachable); `Refuse` (`invalid_seat_id`, `seat_not_found`, `seat_home_not_private`, `seat_secret_detected`, `seat_workspace_escape`, `seat_provider_failed`).

## 4. Closed Wire / CLI / Config Contract & Deterministic Refusal Codes
- **CLI:** `haligward-seat init|status|check|stage|unstage|exec|list [--seat <id>] [--json]`.
- **Refusal Codes:** `invalid_seat_id`, `seat_not_found`, `seat_home_not_private`, `seat_secret_detected`, `seat_private_key_forbidden`, `seat_workspace_escape`, `seat_worktree_dirty`.

## 5. Honest Threat Model & Security Invariants
- **Compromised Agent Inside Seat:** Even if a prompt-injected agent obtains arbitrary code execution inside its seat UID, it reads zero real bearer tokens, zero SSH private keys, zero Keychain items, and zero operator dotfiles; egress and signing remain mediated strictly by host-side `capability_proxy` and `egress_firewall`.
- **Account Metadata vs Secret Distinction:** Copying non-secret workspace routing IDs (`account_id` UUID) into dummy auth files enables upstream routing discovery without exposing credentials; bearer/refresh/ID tokens MUST remain inert dummy strings.

## 6. Conformance Matrix & Verification Gates
| Rule IDs | Verification Target | Conformance Suite |
|---|---|---|
| `HW-SEAT-001..006` | `internal/seatstore/*_test.go`, `cmd/haligward-seat/*_test.go` | `CONF-010` |
| `HW-SEAT-007..009` | `internal/seatprobe/*_test.go`, `internal/providers/replaceability_test.go` (`figaseat` mock) | `CONF-010` |
- Gate: `go vet ./... && go test -race -count=1 ./internal/seatstore/... ./internal/seatprobe/... ./cmd/haligward-seat/...`.
