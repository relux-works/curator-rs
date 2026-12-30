# `curator-firewall` — Per-Seat Egress Isolation Architecture (macOS Seatbelt SBPL)

> **Status:** Authoritative macOS Egress Isolation (`MacOSSeatbeltBackend`, `macos-seatbelt-sbpl`).
> **CRITICAL XNU KERNEL SAFETY INVARIANT (DIR-101):** `curator-firewall` and `curator-seat` **HARD-REFUSE** emitting, loading, or approving any macOS PF rule containing `user` or `group`.

## 1. Why macOS PF `user`/`group` Rules Are Permanently Banned

On macOS XNU (confirmed on macOS 26.5.1 / `xnu-12377.121.6~2`), **any** PF rule containing a `user <uid>` or `group <gid>` predicate forces XNU's packet filter hot path to perform a socket-owner lookup while already holding the global PF lock:

```text
pf_test() [holds pf_lock]
  -> pf_socket_lookup()
    -> in_pcblookup_hash()
      -> IORWLockRead(tcbinfo.ipi_lock)
```

Meanwhile, concurrent loopback TCP simultaneous-close paths (`tcp_input` / `tcp_drop`) acquire locks in the opposite order (`tcbinfo.ipi_lock` -> `so_lock` -> `pf_lock`), causing an **unrecoverable AB-BA kernel deadlock** that freezes TCP/socket syscalls host-wide (dozens of tasks wedged in unkillable `?E` state, requiring a hard reboot).

Accordingly:
- `MacOSPFBackend.Plan`, `ValidateRules`, and `ValidateLoadedRules` unconditionally return `ErrPFUserRulesDeadlock`.
- `curator-seat up` and `curator-seat down` **never** call `pfctl -f -`, `pfctl -E`, global `pfctl -F all`, or `pfctl -d`.
- Both commands automatically purge any leftover legacy PF sub-anchors (`com.apple/works.relux.curator-seat-<seat>` and legacy `com.apple/works.relux.haligward-seat-<seat>`) and stale PF token files (`/var/db/curator-seat-pf/<seat>.token` and legacy `/var/db/haligward-seat-pf/<seat>.token`), and `curator-seat status` / `up --verify` fail closed if any legacy PF rules remain in either seat sub-anchor.

## 2. Threat Model & Two-Layer Defense

`curator-proxy` and `curator-firewall` (Seatbelt SBPL) form a two-layer defense for OS-isolated Curator seats (`/opt/curator/seats/<seat>`, dedicated UID `hw-<seat>`; legacy `/opt/haligward/seats/<seat>` paths remain recognized during migration):

1. **Layer 1 (`curator-proxy` — Zero-Secret Credential Injection):**
   - The seat holds only worthless opaque macros; real upstream credentials live strictly in host-side broker RAM and are injected only on explicitly allowlisted provider hosts/prefixes.
2. **Layer 2 (`MacOSSeatbeltBackend` — In-Kernel XNU MACF Socket Enforcement):**
   - `curator-seat up` compiles a minimal, mechanically validated SBPL profile into root-owned `/opt/curator/etc/sandbox/<seat>.sb` (`0644` in `0755` root-owned directory), validates it with `/usr/bin/sandbox-exec -f <profile> /usr/bin/true` under the dropped seat credential, and launches the seat's session host root inside `/usr/bin/sandbox-exec -f <profile> /opt/curator/bin/curator-host start --detach ...`.
   - Every detached child process (`curator-host`, runner, coding harnesses, shells, git, node, python) **irreversibly inherits** the XNU MACF Seatbelt label at the `socket_check_connect` / `socket_check_bind` hook — completely outside PF and `tcbinfo.ipi_lock`.

## 3. Non-Negotiable Seatbelt SBPL Safety Invariants

Every compiled profile and every on-disk `.sb` file verified by `MacOSSeatbeltBackend.ValidateProfile` enforces these mechanical invariants (parsed via strict S-expression AST; zero regex shortcuts):

1. **Default-Deny Network & System Sockets:**
   - `(deny network*)` blocks all direct outbound/inbound TCP, UDP, TCP/UDP bind, raw sockets, and `AF_UNIX` (including `/private/var/run/mDNSResponder`, blocking DNS exfiltration).
   - `(deny system-socket (require-not (socket-domain AF_UNIX)))` blocks raw/ICMP/kernel control sockets (`PF_SYSTEM`, `PF_ROUTE`, `PF_NDRV`).
2. **Anti-Escape MACF & Default-Deny Mach Lookup:**
   - `(deny job-creation)` + `(deny mach-register)` + `(deny appleevent-send)` + default-deny `(deny mach-lookup)` block `launchctl bootstrap` / LaunchServices / RunningBoard / AppleEvent sandbox escapes as well as XPC network brokers (`nsurlsessiond`, `networkd`, `cfnetworkagent`, `nehelper`, `mDNSResponder`).
   - Only 7 minimal read-only system lookup services (`com.apple.system.logger`, `com.apple.system.notification_center`, `com.apple.system.opendirectoryd.libinfo`, `com.apple.system.opendirectoryd.membership`, `com.apple.bsd.dirhelper`, `com.apple.trustd`, `com.apple.trustd.agent`) are allowlisted.
   - **Honest Threat-Model Note on `trustd` & `opendirectoryd`:** Go's Darwin `crypto/x509` stdlib unconditionally calls `SecTrustEvaluateWithError` (`com.apple.trustd` / `com.apple.trustd.agent`) even with `SSL_CERT_FILE` set, so omitting `trustd` breaks `gh`/`glab`/`go` HTTPS through `curator-proxy` (`OSStatus -26276`). Any OCSP/AIA traffic from `trustd` or directory-service traffic from `opendirectoryd` runs under the host's VPN and host firewall policy rather than bypassing host network controls.
3. **Exact Single-Port, Single-Family Loopback Proxy Allowlist (or Zero TCP in `--unix-only` Mode):**
   - Only the exact listener family (`tcp4` for `127.0.0.1:<port>`, OR `tcp6` for `[::1]:<port>`) and exact proxy port is permitted (never emitting extra IPv4 permissions for an IPv6-only proxy).
   - Wildcards (`*:port`, `localhost:*`), UDP, non-loopback targets, sibling loopback ports, NUL/CR/control bytes, nesting depth > 16, and `(import ...)` smuggling are hard-refused.
4. **Case-Insensitive Canonical Per-Seat `AF_UNIX` Directory Allowlist:**
   - Only operator-owned canonical seat-scoped directories (seat `$HOME`, session host socket dir, proxy run dir, seat comms IPC dir, explicit manifest `unix_socket_dirs`) are allowlisted — seat-writable `launch.json` never widens `unix_socket_dirs`, and cross-seat paths under `/opt/curator/{seats,run,voxloom}/<other>` and legacy `/opt/haligward/{seats,run,voxloom}/<other>` are hard-refused.
   - Broad/system roots and sensitive subtrees (`/`, `/tmp`, `/private/tmp`, `/var/run`, `/private/var/run`, `/var/tmp`, `/private/var/tmp`, `/var/folders`, `/private/var/folders`, `/var/db`, `/private/var/db`, `/System/Volumes/Data`, `/dev`, `/opt/curator/{run,seats,voxloom}`, `/opt/haligward/{run,seats,voxloom}`) are refused **case-insensitively** to defeat macOS APFS case folding.
   - XNU MACF resolves symlinks before subpath matching, so symlinks inside an allowlisted directory pointing to `/private/var/run/mDNSResponder` are denied with `EPERM`.
5. **Fail-Closed Kernel Verification, Root-Private Locking & Full-UID Orphan Gate:**
   - `curator-seat up` and `down` serialize on a root-private `0700` lock directory (`<sandboxParent>/.sandbox-locks/<seat>.lock`, `0600`) across the entire transition with bounded lock deadlines.
   - Before purging any legacy PF sub-anchor/token, `up` and `down` enumerate **every live process owned by `seatUID`** (`proc_listpids` + `proc_pidinfo`) and fail closed if ANY unsandboxed process exists under `seatUID`.
   - `up --verify` and `status` authenticate `host.sock` via kernel `LOCAL_PEERCRED` + `LOCAL_PEERPID` (fail-closed; never falling back to JSON PIDs), bind the launched SBPL SHA-256 digest to `(host_pid, start_sec, start_usec)` in root-private `<seat>.state.json` (defeating PID reuse and profile drift), and call `sandbox_check(pid, "network-outbound", SANDBOX_CHECK_NO_REPORT)` on every live `seatUID` PID.
   - All other seat workload launch entrypoints (`curator-seat sanctuary start`, `login`, `probe`) also require a validated `<sandboxDir>/<seat>.sb` profile and wrap execution in `/usr/bin/sandbox-exec`.

## 4. Host VPN & Firewall Coexistence

```text
[Seat hw-<seat> (UID >= 500, XNU MACF Seatbelt)]
    |-- Direct TCP/UDP/ICMP/DNS/XPC --> EPERM in XNU MACF (zero PF involvement)
    |-- Loopback TCP (127.0.0.1:<proxy-port>) or allowlisted per-seat AF_UNIX
           |
           v
[Host curator-proxy (operator/host UID, unsandboxed)]
    |-- Standard OS net.Dialer (zero IP_BOUND_IF bypass)
           |
           v
[Host Routing Table -> Host VPN]
           |
           v
[Upstream Provider APIs / Internet]
```

## 5. Generated Per-Seat Seatbelt Profile Example

```scheme
(version 1)
;; curator-firewall macOS Seatbelt egress profile for seat "fleettest" (uid=503)
;; Enforced at XNU MACF socket_check_connect/bind -- zero PF user/group rules.
(allow default)
(deny network*)
(deny system-socket (require-not (socket-domain AF_UNIX)))
(deny job-creation)
(deny mach-register)
(deny appleevent-send)
(deny mach-lookup)
(allow mach-lookup
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.notification_center")
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.bsd.dirhelper")
  (global-name "com.apple.trustd")
  (global-name "com.apple.trustd.agent")
)
(allow network-outbound (remote tcp4 "localhost:41235"))
(allow network-bind (local unix-socket (subpath "/opt/curator/run/fleettest-lead")))
(allow network-inbound (local unix-socket (subpath "/opt/curator/run/fleettest-lead")))
(allow network-outbound (remote unix-socket (subpath "/opt/curator/run/fleettest-lead")))
```
