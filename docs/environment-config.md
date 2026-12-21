# Environment machine configuration

Machine administrators can use the dedicated `curator-configurator` binary
for a live schema and safe configuration edits:

```sh
curator-configurator guide
curator-configurator guide --json
curator-configurator show --json
curator-configurator validate
```

The configurator shares machine configuration and runtime operations with
`curator`. Everyday host discovery remains available through
`curator runtime guide`; it is read-only and checks binary availability
without running discovered programs.

## Agent-facing query API

Both `curator` and `curator-configurator` expose `guide`, `schema`, `q`, and
`m`. Start with `guide`, discover operations with `q 'schema()'`, then use
`q 'operation(...)'` for read-only queries. The DSL supports semicolon
batches and field projections. Use `m 'mutation(...)' --dry-run` to preview
edits; destructive mutations require `--confirm` to apply. `--format compact`
is the default and `--format json` returns structured output. Everyday agents
can use `curator q 'runtimes()'`; machine administration uses
`curator-configurator`.

Config selection checks `CURATOR_CONFIG` / `CURATOR_HOME`, then
`HALIGWARD_CONFIG` / `HALIGWARD_HOME`, then `ARCHON_CONFIG` / `ARCHON_HOME`.
Without an override, existing `~/.curator/config.json`, `~/.haligward/config.json`,
and `~/.archon/config.json` files are checked in that order. Only a missing file permits fallback.
Ordinary config edits update the selected existing config file in place to avoid split-brain
state (while profile/environment writes land under `~/.curator`, and preset or model-catalog
mutations require primary `~/.curator/config.json`).
Production system policy uses the fixed Curator, Haligward, and Archon
directories in order. A `*_SYSTEM_CONFIG` override cannot replace that policy.

## Host runtime registry

The machine-owned `runtimes` object records enabled harnesses and permitted
models in schemas 5, 7, 11 and 12. Use `curator runtime guide` to inspect
availability. Registration leaves the runtime's enabled state unchanged.

```sh
curator-configurator runtime add-model claude example-model --efforts low,high --recommended high --context-window 200000 --dry-run
curator-configurator runtime remove-model claude example-model --confirm --dry-run
```

Allowed tiers are `lead`, `flagship`, `heavy`, `mid` and `fast`. Reasoning
accepts `minimal`, `low`, `medium`, `high`, `xhigh`, `max` or `none` alone.
Each list must contain distinct entries. A runtime credential store supplies
the default unless the environment selects a store for that harness.

## Model catalog

Use an absolute, UTF-8 `HOME`. Model edits require the primary configuration
under `$HOME/.curator`. Explicit config paths, home selectors, a different
`--home`, a legacy config source, or any existing legacy `~/.haligward/catalog.toml`,
`~/.haligward/runtimes.toml`, or `~/.haligward/engines.toml` file
block these edits. Ordinary discovery still follows all three tiers.
For launches and live doctor checks an explicit config must be the selected
home's `.curator/config.json`.

The configurator validates new models against `runtime-provider/v1`
capabilities and launch plans in a private temporary home. A compiled
model keeps its provider-owned effort declaration. Set
`providers.runtime_provider.enabled` to `false` on an intentionally standalone
installation to validate locally without executing a provider. Keep the
provider's executable name in the config. Local validation cannot establish
whether a future provider accepts that model.

A preview checks the existing lock and shows the proposed catalog without
writing live files. Apply holds `config.json.lock`, checks both file versions
and publishes in a compatible order. If exit 1 reports
`catalog_commit_incomplete`, rerun the identical command, including any
`--confirm`, to finish publication and sync the directory. Manual effort-only
rows and custom comments stay in place. Removing the last generated row
unlinks an otherwise empty default catalog.

## Environment knobs

Operator reference for the `environments` knobs of `manager-config`
schema 2, including permission mode (environments §10.1/§10.2/§12.1/§12.2),
the transitive system-module policy (E2), provider trust roots (E4), and
the MCP environment passthrough bound (S4). Knob names, values, and
diagnostics follow `protocol/environments.md` and manager profile §1. The
historical audit narrative lives in
[docs/security-audit-2026-09.md](security-audit-2026-09.md) and stays
history; this file is the current usage reference.

All three knobs sit under one `environments` object:

```json
{
  "schema_version": 2,
  "skills_root": "/srv/curator/skills",
  "projects": {},
  "environments": {
    "transitive_system_modules": "drop",
    "system_module_waivers": [],
    "provider_directories": [],
    "passable_env_names": ["FIGMA_API_KEY"],
    "permissions": {"companyA": "yolo"}
  }
}
```

`env status` reports the effective state of every knob below.

## Machine credential-store selector

The user-owned selector uses the allocated `manager-config-v5` envelope:

```sh
curator env config set credential_store.*.codex_cli file
curator env config set credential_store.team.prod.codex_cli native
curator env config show credential_store.*.codex_cli
curator env config unset credential_store.*.codex_cli
```

Values are exactly `native`, `file`, or `keychain`; absent entries mean
`native`. The `*` profile is the machine default; a profile-specific selector
overrides it, including an explicit profile `native`. Set promotes older
supported machine files to schema 5 and preserves an existing schema 7; unset
leaves the current version in place. The persisted member is
`environments.credential_store`, a profile map of canonical environment IDs.
All registered harnesses are supported. CLI environment positions also accept
registered aliases, including `claude`, `codex`, and `agy`. A two-segment path
such as `credential_store.agy` sets the machine default, while a JSON object at
`credential_store.codex` remains the profile named `codex`. Profile names are
preserved, including internal dots: in `credential_store.team.prod.codex`,
`team.prod` is the profile and `codex` is the environment operand. For
whole-map edits a canonical environment key wins over its alias.
Nulls, malformed maps, unknown IDs and unknown selector values refuse
without changing the machine file. Closed manager-config versions 1–3
reject this member; version 4 is not allocated. Schema 5 retains version-3
state-hash waiver semantics.

This knob cannot appear in a system configuration or be locked. Packages,
overlays and repositories do not select it. Existing isolation locks remain
independent. Editing the knob changes no managed home, marker, link,
credential, or vendor `config.toml`; it does not migrate a login.

The selector is resolved once per operation with profile > machine default >
native precedence. Adapter traits choose any platform default and determine
which stores are supported. Antigravity's native selection resolves to
`keychain` on macOS and `file` on other platforms; its explicit `file` selection
sets `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`, while keychain emits an empty
launch environment and never attempts to link the native token file. Shared
file mode still requires a live native token. Muse continues to map native,
unset, and file to effective file with its required backend variable, and it
refuses keychain. Other registered adapters admit native, file, and keychain
selectors. Keychain mode skips file-link passthrough. Codex continues to inspect
its native `config.toml`; malformed, unreadable, or unsupported store values
remain refusals, and an operator-global keyring cannot be isolated per home.

Flag-home Antigravity fragments carry the effective `credential_store`
selection. Other non-Muse environment-home adapters retain the existing v2
fragment shape. Resolve, repair, status verification, and credential migration
use the same operation-local policy projection. Each new operation observes
native configuration again; the one-time provisioning seed is a separate read,
so this projection is not an atomic snapshot of vendor-owned state. No selector
silently falls back after a refusal.
Muse v4 carries `root_context: {"exclusive": true}` exactly when resolve
verifies a declared root surface, including header-only output. Old v1–v3
readers reject the successor; consumers must support v4 before managed launch.
This producer change does not qualify an external launcher or refresh behavior.
`env status` reports each verified Muse policy's effective file backend and
shared/isolated mode without reading credential payloads. Its standing note
separates 1.4.7 loader evidence from 1.4.8 file-backend evidence. Exact-build
1.4.8 P1–P4 replay on both forms, linked and regular-file roots, remains a
consumer-release prerequisite; refresh, discovery and model-visible exclusion
remain unverified. Workspace precedence is an observed residual.

## Security posture

Schema-2 machine configurations default to `security_posture: hardened`
(revision B). Revision A shipped its migration warning in v0.15.0-rc.3.
Hardened defaults select strict audit and registry policy, reject unwaived
transitive system modules, and require source signers. An empty source
allowlist refuses install/update; an empty MCP allowlist refuses profile
composition when MCP declarations are present. Configure the required
allowlists and signer keys before those operations.

An explicit `security_posture: permissive` retains the former per-knob
defaults and emits `security_posture_permissive` once per manager operation.
Explicit knobs and locked system values still override posture defaults.
Schema-1 machines retain their frozen permissive behavior.

## Permission mode

`permissions` maps profile names to `native` or `yolo`. An absent profile
entry is silent; it leaves the launcher's own global default available.
For example:

```json
"permissions": {
  "interactive": "yolo",
  "restricted": "native"
}
```

`env resolve --format json` emits `launch-env-fragment-v2` and its required
closed `permissions` member. A configured profile entry is emitted with
`source: "profile"` and `locked: false`. An absent entry is emitted as
`mode: "native"`, `source: "default"`, and `locked: false`; that native mode
is a silence placeholder, not an explicit profile override.

`curator env config show` adds a `permissions_posture` object keyed by
installed profile, alongside the unchanged configured `permissions` map.
`curator env config show permissions` prints the effective `{mode, locked,
source}` object for the machine's current profile. Both forms use JSON and
the fragment's permission resolver, without requiring a runtime adapter.
Configuration or profile-state read failures exit non-zero with a diagnostic
and no posture output, never an unlocked fallback; a missing current profile
makes the single-knob form unavailable. See [CLI usage](cli.md#curator-env-config-show).

A system configuration may lock `environments.permissions` only toward
`native`. The system file's map replaces the machine map whole, and a
differing machine value produces the manager §1 warning naming the system
file. While the lock is engaged, `env resolve` emits
`mode: "native"`, `source: "global"`, and `locked: true` for the resolved
profile, including when that profile has no entry in the system map. The
launcher receives lock engagement in the fragment; this Curator setting
does not write launcher configuration.

```json
{
  "schema_version": 2,
  "locked": ["environments.permissions"],
  "environments": {"permissions": {}}
}
```
## Managed-home filesystem permissions

The environments root, profile directories, managed homes (including OpenCode's
XDG parent), and manager-created subdirectories are owner-only: `0700` on Unix,
with the existing owner-only protected DACL backend on Windows. `env resolve
--repair` tightens existing wider root/home directories without removing their
contents. Read-only resolve reports directory permission drift as stale; dry-run
does not change modes.

The file mode table is defined beside `EnvRootName` in
[`internal/envprofile/managed.go`](../internal/envprofile/managed.go):

| Managed write | Unix mode |
| --- | --- |
| Native copy seeds, including transformed Codex `config.toml` | Source permission bits, unchanged; a `0600` source stays `0600` |
| Manager-authored home files, including Claude `.claude.json` trust state, copied context and MCP configuration | `0600` |
| Opted-in managed Claude settings (`claude_settings_mode.<profile>=read-only`) | `0400`; existing regular files with no write bits already satisfy the invariant |
| Single-file symlink fallback | `0600` |
| Files in a directory symlink fallback | Source permission bits masked with `0700`, preserving owner execution |
| Environment marker (transaction writer) | `0600` |
| Takeover backups of tool-owned files | Original permissions |
| Generated store documents outside managed homes | `0644` |

Copy seeds remain tool-owned after provisioning: repair never refreshes their
bytes or modes from the native source. Symlinked, unreadable and special-file
seeds still refuse with `environment_seed_unreadable`. Credential passthrough
and XDG seed links retain their native targets; the manager does not copy login
bytes. On Windows the existing private-file backend uses protected owner-only
DACLs; POSIX permission-bit preservation is a Unix guarantee.

Claude `.claude.json` trust repair compares the tool-owned input again before
publication. On macOS and Linux, it prepares native paths before that read and
publishes with `renameat` (`renameat2` with zero flags on Linux architectures
without `renameat`). On Windows, it prepares the source handle, rename buffer
and procedure address before the read and publishes with
`SetFileInformationByHandle`. There is no destination stat or handle setup
between the matching comparison and the native rename. Other platforms retain
the existing rename helper and its residual preparation window. External writers
do not share the manager lock: scheduling between the final read and rename can
still race, so this is not an atomic compare-and-swap guarantee.

### Claude instruction exclusions

Claude `settings.json` carries literal `claudeMdExcludes` entries for
`CLAUDE.md`, `.claude/CLAUDE.md` and `CLAUDE.local.md` in every strict ancestor
of the launch project's Git toplevel, through filesystem root. Outside Git,
the launch directory is the project root. Nested launch directories therefore
retain their project's own instruction files. Lexical and canonical path forms
are covered when symlinks differ. Path glob metacharacters match literally.
Curator inspects path metadata, never instruction contents. Broken repository
metadata or an unresolved existing path refuses instead of guessing a root.
When global composition omits the launch directory, memory discovery uses the
process working directory without adding trust for that directory. An explicit
relative or invalid launch directory still refuses.

No project file, `AGENTS.md` form, composed managed root or managed-policy
memory is newly excluded. Exactly two operator-native patterns are exceptions:
the real-home `.claude/CLAUDE.md` and `.claude/rules/**`, in lexical and
canonical form, remain excluded even when the project root is the operator
home or its ancestor. Only the rules suffix recurses. `CLAUDE_CONFIG_DIR` does
not change the operator home. Excluding an ancestor loader also prevents its
imports from being loaded through that file; imports from allowed files remain
outside this policy.

Repair preserves unrelated settings and user exclusions. A private ownership
record under `state/claude-memory/v1/` identifies only exact entries appended
by Curator. Changing project roots removes one previously owned occurrence
before adding the new required entries; a user duplicate survives. Without a
record, all existing entries remain user-owned, including matching patterns.
This conservative migration never guesses who originally added an entry.
The version-1 record has `version: 1` and an `owned_patterns` string array;
unknown fields/versions, duplicate keys/patterns, nonliteral paths and invalid
file kinds refuse before publication. It is not a vendor settings extension.

Settings and ownership publish through the existing manager lock and durable
transaction journal. Their existing modes are preserved, and interrupted
publication uses normal recovery. Inputs are re-read before publication and
pinned preimages are checked by the transaction engine; external writers do
not share the lock, so no filesystem compare-and-swap guarantee is claimed.
Satisfied settings retain their bytes. Read-only resolve reports missing
policy or ownership as stale, naming existing ancestor paths whose exact
entries are missing. This diagnostic does not claim the vendor loaded them:
a broader user exclusion may already cover a path.

## Logging in to managed homes

See [Agent logins](agent-logins.md) for versioned Claude Code, Codex CLI and
Muse storage behavior, session-specific recipes, and the machine-owned
`credential_store` selector (default `native`). The table below describes
current isolation defaults; the reference marks rc.7 and planned changes
separately.

Curator never copies, stores, or reads login tokens. A managed home gets its
login in one of two ways, chosen per profile × environment with
`curator env config set isolation.<profile>.<env-id> shared|isolated`:

- **`shared`**: the home reuses your native login through a link that Curator
  re-checks on every resolve. You log in once, natively.
- **`isolated`**: the home has no link and logs in by itself. You log in once
  **per home**, that is once per profile × environment, and every later launch
  into that home, including spawned agents, reuses that login.

| Environment | Default | `shared` | `isolated` |
|---|---|---|---|
| `claude_code` on macOS | `isolated` | refused with `environment_shared_unsupported`: Claude Code keys its Keychain item to `CLAUDE_CONFIG_DIR`, so there is nothing to link without copying tokens | one login per home |
| `claude_code` on Linux | `shared` | `.credentials.json` links to the native file | one login per home |
| `codex_cli` | `shared` | `auth.json` links to the native file under `file` storage (the default when `cli_auth_credentials_store` is absent); under `keyring` or `auto` the login is ambient | admitted only under `file` storage; otherwise `environment_isolated_unsupported` |
| `pi` | `shared` | `auth.json` links to the native `~/.pi/agent/auth.json` | one login per home |
| `muse` | `shared` | file backend; `config/muse/auth.json` links to the captured native file | file backend; no passthrough link or placeholder; optimistic admission under D10, refresh unqualified |
| `opencode` | `shared` (ambient) | its login lives outside the swapped config home, so nothing is linked | not applicable: refused, since the login is outside the home |

For `codex_cli`, sharing follows the storage selected by your **native**
`config.toml`. A managed `config.toml` that selects differently changes
nothing, and Curator never rewrites either file to align them.

**Claude Code on macOS needs one login per home.** A new or never-used home is
not logged in, and a launch into it, interactive or spawned, stops with
Claude Code's "Not logged in" message. Log in once before the first spawn:

```bash
eval "$(curator env resolve --harness claude_code --profile <name> --format shell)"
claude auth login
```

`--format shell` prints the `CLAUDE_CONFIG_DIR` export for that home. Each
profile has its own home, so each profile you use with Claude Code needs its
own login.

**Log in from the same kind of session the launches will run in.** Where
Claude Code stores the login depends on whether the session can use the login
Keychain, and the two stores do not see each other (observed on Claude Code
2.1.299, macOS 15):

| Session the login runs in | Login stored in | Visible to launches from |
|---|---|---|
| A session that can use the login Keychain: the desktop session and everything started from it, including tmux servers and daemons it launched | the home's Keychain item `Claude Code-credentials-<hash>` | sessions that can use the Keychain |
| A session that cannot: ssh, and anything started from an ssh session; `security show-keychain-info` exits 36 there | `<home>/.credentials.json`, mode 0600 | sessions using the same file fallback |
| An OS user with no login Keychain | nothing: the login fails with "Couldn't save your login" | none |

A home logged in from a desktop terminal reports "Not logged in" to a launch
from an ssh session, and the other way round. A daemon keeps the Keychain
access of the session that started it, so log a home in from the same kind of
session as the launcher that will use it; `security show-keychain-info` tells
the two apart. An OS user without a login Keychain cannot log in
this way at all; such launches need a token supplied in the environment
(`CLAUDE_CODE_OAUTH_TOKEN`, from `claude setup-token`), which writes nothing
to the home or the Keychain.

## Managed-home credential records

Managed-home `.agent-environment.json` markers use schema 2 for new
provisions. Each recorded credential strategy carries its effective
isolation, strategy, byte owner, backend, verified backend release, and the
mutation that last wrote the record. A record with an ambient backend or
strategy, or an isolated per-home Keychain strategy, has no `path`; other
records carry their home-relative credential path. This lets linkless
credentials remain visible without treating them as filesystem entries.

Existing schema-1 markers remain byte-for-byte untouched when the only
change would add schema-2 credential metadata. If another successful
mutation already needs to replace a schema-1 marker, Curator publishes the
complete schema-2 record in that same manager-home transaction. Marker
publication runs under the manager-home lock with journaled sibling staging
and atomic rename, so an interrupted write is recovered on the next
operation.

## Transitive system modules (E2)

`transitive_system_modules` is exactly `drop` or `error`. Its default is
`error` under hardened posture and `drop` under permissive posture.
A package is **direct** when it is the root, an active overlay, or named
by the root's or an active overlay's `requires.contexts`; every other
`context` member is **transitive**. Only the `class: system` modules of
direct packages, and of transitive packages admitted by a waiver,
reach the system-prompt output and the fragment `system_prompt` section.

- Under `drop`, a non-admitted system module is skipped at
  materialization with the warning `context_system_module_dropped`
  (names the package and the module path). Install, update, and
  resolution never fail for admission.
- Under `error`, the first such module in emitted order fails
  resolution with `context_system_module_transitive` (names the package
  and the module path): `profile install` fails and `profile update`
  leaves the old lock in place.

The `context-system-module-present` finding is unaffected by the policy:
it reports every `class: system` module of every member at install and
update, admitted or not.

`system_module_waivers` admits transitive packages' system modules by
name. Each entry carries `package` (a portable identifier naming a
`context` member of the lock) and `reason` (free text recording why the
operator admits it). An entry naming no lock member has no effect.

```json
"system_module_waivers": [
  {"package": "platform-base", "reason": "fleet-owned base prompt, reviewed 2026-09"}
]
```

Fleet rules (§12.2): a system file locks `transitive_system_modules`
only toward `error`; `system_module_waivers` is not lockable: a lock
MUST NOT admit a transitive package's system modules.

## Provider trust roots (E4)

An unknown CLI subcommand dispatches to a `curator-<name>` executable.
The provider trust roots, in search order, are exactly the install
directory (the directory holding the running manager executable) and the
machine-configuration `provider_directories` list in listed order. Every
entry MUST be an absolute path (POSIX-absolute or Windows
drive-absolute) and SHOULD name a directory only the operator
administers. The ambient `PATH` is not a trust root.

This release ships **revision A** (the warning release): the manager
searches the ambient `PATH` as before. A `PATH`-selected provider inside
a trust root resolves silently; one outside the trust roots still
resolves but warns `subcommand_provider_outside_trust_roots`, naming the
resolved path, the trust roots consulted, and the migration hint: list
the provider's directory in `provider_directories`. **Revision B** (a
later release) removes `PATH` selection: trust-root matches resolve,
`PATH`-only providers are refused with
`subcommand_provider_untrusted`.

Refusals and failures, both revisions:

- A provider inside a directory the manager itself publishes onto
  `PATH` (the user-bin shim directory, a managed skill bin directory,
  or below the environments root) is refused with
  `subcommand_provider_untrusted`, wherever else it was found.
- A trust root the manager cannot read fails the lookup with
  `subcommand_provider_root_unreadable`, naming the first unreadable
  root: unreadable is never absence, and nothing falls through to a
  later root, to `PATH`, or to missing.
- No match is `subcommand_provider_missing`, naming the trust roots
  consulted.

Migration: when the warning names a provider directory the operator
trusts, add it to `provider_directories`; the warning goes silent and
the provider keeps resolving after the revision-B flip. `env status`
reports the resolved absolute path and trust verdict per provider
(always for `curator-run` and `curator-session`); under revision A the
outside-trust-roots warning row stays current, while a refused,
missing, or unreadable provider row is non-current under `env status
--check`.

## MCP environment passthrough (S4)

`passable_env_names` bounds which operator environment variables an MCP
server launch may receive: the declaration's `env_names` name variables,
never values, and only a listed name's operator value may reach a
launch. Values never appear in any package, lock, marker, fragment, or
materialized file.

This release ships profile **`s4-warn`** (the warning release):

- An absent knob behaves as unbounded (pre-S4 behavior is kept), but
  every launch passing an operator variable warns
  `mcp_env_passthrough_unlisted`, naming the variables and the knob
  with the migration hint: list the named variables to keep passing
  them after the flip. With a configured list, the warning fires per
  passed variable outside it.
- An explicit `null` passes unbounded with no warning (an explicit,
  lockable-away operator choice).

Profile **`s4-enforce`** (the flip release, a later release) makes an
absent knob the empty list: a requested name outside the effective list
is dropped with `mcp_env_passthrough_dropped`, naming the dropped
variables. An explicit `null` stays unbounded with no diagnostic, and a
system file MAY lock `passable_env_names` to a list so that `null` is
unavailable.

Migration: read the `mcp_env_passthrough_unlisted` warnings, add the
named variables to `passable_env_names`, and re-run until the warnings
stop; the same list then bounds the launch after the flip. `env status`
reports the active profile with the effective allowlist.

Declaration visibility: at `profile install` and `profile update` the
manager prints one `mcp-declaration` surfacing row per MCP declaration
package after the audit gate passes and before the lock is published or
any surface is (re-)materialized; `env status` repeats the rows for the
current profile of each scope it reports. Surfacing is informative: it
emits no diagnostic and never fails the operation. Separately,
`profile install`, `profile update`, and `env status` MUST emit
`mcp_package_allowlist_empty`, stating that every declaration package
in the closure is admitted, whenever the MCP package allowlist is
empty.

## Absent versus null

Only absence takes a knob's default. `passable_env_names` is the one
knob of the three with a `null` meaning:

| Knob | Absent | Empty list | Explicit `null` |
|---|---|---|---|
| `transitive_system_modules` | hardened: `error`; permissive: `drop` | n/a (string knob) | rejected: must be `drop` or `error` |
| `system_module_waivers` | `[]` | `[]` | rejected: must be a list |
| `provider_directories` | `[]` | `[]` | rejected: must be a list of strings |
| `passable_env_names` | s4-warn: unbounded + warning; s4-enforce: `[]` | `[]` (nothing passes) | hardened: refused; permissive: unbounded, silent |

Lockable subset (§12.2): `transitive_system_modules` (only toward
`error`), `provider_directories`, and `passable_env_names`.
`system_module_waivers` MUST NOT be lockable.

## Selected launcher metadata (schema 7)

Schema 7 extends the implemented schema-5 envelope with one optional closed
`extensions` object. Schema 6 remains reserved for the separate node-source
configuration family. Existing fields and environment settings retain their
semantics. Ordinary configuration edits preserve both extensions and unrelated
admitted fields.

```json
{
  "schema_version": 7,
  "skills_root": "/srv/curator/skills",
  "projects": {},
  "extensions": {
    "proxy": {"profile": "filtered"},
    "claude_auth": {
      "type": "oauth",
      "store": {"type": "keychain", "service": "curator-example", "account": "subscription"}
    }
  }
}
```

Both members are optional; absence and an empty object are valid. `proxy`
contains exactly one nonempty `profile` reference to the existing network
catalog. `claude_auth` has exactly `type: "oauth"` and a closed `store` reference:
`{"type":"file","path":"/absolute/normalized/token-file"}` or
`{"type":"keychain","service":"service-name","account":"account-name"}`.
References must be valid UTF-8, at most 4096 bytes, nonempty, without control
characters or surrounding whitespace. File paths must be absolute and clean.
No token, endpoint, node enrollment, mixed store fields or unknown members are
accepted. Null, duplicate and malformed selections refuse without mutation;
errors do not reproduce supplied member names or values.

Only the Core-selected machine configuration supplies these selections. System
configuration cannot supply or lock `extensions`; the launcher's `launcher.json`
files are not an alternate source. `host_mode` and `delegated_trial` retain their
existing launcher policy route. Reading, editing and exporting metadata accesses
no selected file or Keychain entry and does not qualify a runtime or credential
backend. `curator config launcher` exports the narrow typed projection, including
the selected source path. Consumers must independently enforce the selected
launch policy. Older binaries reject schema 7 with a newer-tool requirement;
there is no silent downgrade or fallback to an older envelope.

## Read-only Claude settings (admission contract A)

`claude_settings_mode` is a machine-owned profile map. Its values are exactly
`native` (the default when absent) or `read-only`. It applies only to managed
`claude_code` homes; it has no effect on other adapters, native homes, credentials
or launcher configuration. A system configuration cannot carry or lock it.

```sh
curator env config set claude_settings_mode.example read-only
curator env resolve claude_code --profile example --repair
curator env config show claude_settings_mode.example
curator env config unset claude_settings_mode.example
```

With `read-only`, repair/provisioning creates an absent `settings.json` with the
required instruction exclusions. Existing `settings.json` retains unrelated
values and user exclusions; Curator-owned ancestor entries are refreshed. The
exclusion publisher preserves the file's existing mode. Permission repair makes
it and present `cowork_settings.json` and legacy `.config.json` regular `0400`
files on Unix; those optional files retain their exact bytes.
Absent optional files are not created. Owner-only read access fits the home's
existing `0700`, single-owner boundary; no group/other access is added. Present
symlinks, directories and special files refuse with
`environment_claude_settings_invalid` before home publication. Windows refuses
this opt-in with `environment_settings_mode_unsupported`; POSIX no-write-bit
semantics are not claimed through the Windows DACL backend.

These settings are permission-managed, not marker-owned context surfaces. Every
repair and re-materialisation reapplies this rule, independently of profile-lock
changes. The files are not seeded from native settings. Unset or `native` stops
enforcement and leaves existing settings bytes and modes in place; it does not
make previously read-only settings writable. With the default, the existing
manager-authored mode remains `0600`, and no empty settings file is added.

Read-only `env resolve` refuses `environment_home_stale` when the required file
is absent or a settings file has any owner, group or other write bit. `env status`
reports the same non-current home and finding (its existing status exit policy
is unchanged). A writable file reports, for example:

```text
Claude settings settings.json has write bits (0600); claude_settings_mode=read-only requires no write bits
```

Dry-run repair also leaves modes unchanged. A readable regular file with mode
`0444` already meets the invariant. Invalid values are refused without editing
the machine file, with the exact field diagnostic:

```text
environments.claude_settings_mode.example: must be one of native, read-only
```

Publication always stages a same-directory temporary file, sets its final
`0400` mode before writing through its already-open descriptor, syncs and closes
it, then renames it over the destination. Content updates use the same atomic
replacement rule: never chmod-write-chmod the live file. This is per-file atomic
publication, not a transaction across all three settings files or an atomic
compare-and-swap with external writers. Stop settings writers while repairing;
concurrent external edits can race the preserved-byte read and rename.

The opt-in never adds a write to `.claude.json`, credentials,
`policy-limits.json`, `remote-settings.json` or any policy-cache companions.
Existing `.claude.json` project-trust provisioning remains independent. This
prepares only the settings-files part of the launcher's
[admission contract A](https://github.com/relux-works/curator-agent-launcher#readme);
it does not qualify a build, gateway, policy cache or launch.

## Explicit native-home bindings (local carrier)

Native purge selects exact admitted directories independently of the caller's
managed adapter overrides or `HOME`. Persist a selection with:

```sh
curator env config set native_home.codex_cli /absolute/native/codex
curator env config show native_home.codex_cli
curator env config unset native_home.codex_cli
```

`native_home` is stored in `<selected-config>.native-home-bindings.json`, beside
that explicitly selected machine configuration. It uses the Curator-local
`native-home-bindings/1` carrier, a candidate for later specification adoption:

```json
{"version":1,"bindings":{"codex_cli":"/absolute/native/codex"}}
```

The schema is closed. Unknown fields, duplicate keys, unsupported versions and
unknown adapter IDs refuse. The owner-only sidecar uses mode `0600` on Unix and
the private file ACL on Windows. Links, foreign ownership and group/other
mutation rights refuse without permission repair. Writes replace the sidecar
atomically; old manager-config bytes and schema acceptance do not change.
A missing sidecar means no bindings. Show reports the values and their exact
source; the whole `env config show` includes `native_home` and
`native_home_source`. An absent source is reported as `none`.

The binding must be an existing, owned directory at a clean absolute path,
without symlinks at any path component. Relative paths, `.` or `..` components,
files, missing directories, duplicate physical directories and Curator-managed
homes refuse as `native_home_binding_required` before marker inspection.
Native bindings must also be pairwise disjoint: two adapters cannot name the
same directory or have an ancestor/descendant relationship, and neither may
overlap manager-owned state.
Validation uses the supplied path as written and does not canonicalize arbitrary
native inputs. On macOS, `/var` is a symlinked ancestor; a binding through it is
refused with the offending ancestor named in the diagnostic and a request for a
physical/resolved path. Supply the equivalent physical path under `/private/var`
when that is the intended native home. Symlinks below that physical root remain
refused. This rule applies alongside the existing owner, permission and identity
checks.
For `opencode`, bind the actual `opencode` directory, not its XDG parent.
Set validates the stored target set; unset can remove a stale selection without
opening its native directory or payloads.

`profile remove --purge` needs bindings for its four native in-place adapters:
`claude_code`, `codex_cli`, `opencode` and `pi`. An operation-specific CLI binding
wins over the persisted knob for that adapter:

```sh
curator profile remove old-profile --purge \
  --native-home claude_code=/absolute/native/claude \
  --native-home codex_cli=/absolute/native/codex \
  --native-home opencode=/absolute/native/opencode \
  --native-home pi=/absolute/native/pi
```

The paths are placeholders. Neither environment variables nor a home scan
supply omitted bindings. Purge does not touch a native marker naming another
profile. Existing profile-in-use, overlay, marker, ownership and credential
source gates still apply; a binding grants no takeover authority. Stored
bindings for adapters without native in-place purge support are retained;
explicitly requesting such an adapter for this operation refuses.

To purge only the profile's enumerated managed homes and keep native homes:

```sh
curator profile remove old-profile --purge --managed-only
```

This mode needs no native binding and does not read the binding sidecar.
Without `--purge`, ordinary removal retains native and managed homes.
Credential migration still uses its existing protocol. These bindings currently
select native purge targets only. Fixture checks do not qualify native
installations.

Purge checks every selected native surface, backup directory and manager-side
removal root before the first deletion. A known blocked or unremovable target
returns `profile_purge_preflight_refused` without changing the selected trees.
An operating-system failure after deletion starts returns
`profile_purge_incomplete`; earlier paths may already be gone, and Curator does
not promise rollback or atomic deletion across native and managed homes. Inspect
the remaining markers and paths before retrying.

Run `go test ./internal/envprofile ./cmd/curator -run '^TestNativeHomeBinding'`
for paired binding, sidecar, CLI-priority, foreign-target and refusal controls.
The Linux payload-open fixture checks a synthetic credential file and includes
an intentional read to prove its detector. Store local test output in `.temp/`.
