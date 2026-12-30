# Curator

Curator is an agent environment manager (AEM). The software manages what an AI coding agent receives in a project environment: skill packages, transitive dependencies, executable command shims, MCP server requirements, per-agent delivery adapters, and security verification gates. Declarative configuration produces reproducible installations.

Curator uses the open [skill package specification](https://github.com/relux-works/curator-spec). The specification defines skill packages, project manifests, installation semantics, and audit registry interactions; sections are cited across this repository as `Spec §N.M`.

## Agent-facing CLI API

`curator` and `curator-configurator` provide `guide`, `schema`, `q`, and `m`.
Use `guide` and `q 'schema()'` to discover the API, `q '<operation(...)>'`
for read-only queries, and `m '<mutation(...)>' --dry-run` to preview changes.
Destructive edits require `--confirm`. Everyday host discovery is available
through `curator q 'runtimes()'`; machine administration uses
`curator-configurator`.

Configuration resolution prefers `CURATOR_*` and `~/.curator`, then falls back to
`HALIGWARD_*` and `~/.haligward`, and finally `ARCHON_*` and `~/.archon`.

## Register a runtime model

Start with the [CLI reference](docs/cli.md#runtime-models) and preview the
change under the operator's normal `HOME`.

```sh
curator-configurator runtime add-model codex example-model --tiers fast --efforts low,high --dry-run
curator-configurator runtime add-model codex example-model --tiers fast --efforts low,high
curator-configurator runtime remove-model codex example-model --confirm
```

The configurator checks the effective runtime provider before publishing
`config.json` and `catalog.toml`. An explicitly disabled provider allows
[standalone administration](docs/environment-config.md#model-catalog).
On `catalog_commit_incomplete`, rerun the same command to finish the update.

## Implementation and installation

The production command line uses the Rust workspace and the verified core
in `crates/` and `lean/`. Install the matching `curator` and
`curator-configurator` binaries together. Use `curator --help` to check
the commands available in your installation. See the
[Rust conformance harness](#curator-conformance-rust-conformance-harness)
for verification details.

This repository also builds the active Go OS-seat, proxy, and firewall binaries
(`cmd/curator-seat`, `cmd/curator-proxy`, `cmd/curator-firewall`). The retired
Go CLI lives in `relux-works/curator-go`; the historical package, project
`install`/`upgrade`/`gc`, and skill-registry workflow sections below document
that retired CLI surface and can differ from the active Rust CLI (`curator --help`).

## What Curator manages

Curator controls environment dependencies and runtime delivery:

- **Skill packages**: `SKILL.md` plus context directories, with an implementation-neutral machine manifest (`agent-skill.json`, schemas 1 through 8) declaring commands, runtime layout, capabilities, and dependencies. The legacy `csk-skill.json` filename remains readable.
- **Project manifests**: `Skillfile.json` and committed `Skillfile.lock.json`, like `package-lock.json`; machine source bindings and development substitutions remain private.
- **Resolution**: Transitive dependency closures unified to one commit and one source identity per name, with activation modes.
- **Installation**: Context and runtime separation, install markers with content hashes, a commit-keyed runtime store, command shims, managed per-agent adapters.
- **Scopes**: Project, global, and hybrid (machine-stored, per-project activation).
- **MCP requirements**: Read-only verification of declared MCP servers against agent configuration surfaces.
- **Security**: Source allowlists, declared capability boundaries, zero code execution during install, and an audit registry client (Ed25519 signed records, deny-wins federation, snapshot verification).
- **Operator credentials**: Per-repository SSH selection and scoped HTTPS token sources for external build repositories, matched by canonical source identity and never selectable by a package. The default install lane binds SSH selections through the manager wrapper without an inherited `GIT_SSH`. Private HTTPS fetches use a manager-owned, host-pinned askpass broker; public HTTPS can remain anonymous.

## Registry client guarantees

Curator binds persisted rollback and equivocation state to the canonical registry URL, so signing-key rotation never resets the highest accepted snapshot. This durable state lives under the Curator home `state/registry` directory, outside the disposable `cache/registry` responses; upgrades migrate legacy state without lowering it, and corruption or write failure is fail-closed. A protected catalog distinguishes first use from deletion of a previously accepted registry state. Record pagination rejects repeated or oversized cursors, more than 10,000 records per artifact query, and responses larger than 16 MiB.

Registry requests use bounded per-attempt and total deadlines. GET requests retry network failures, `429`, and `503` at most twice after the first attempt. Publication retries the exact body only with its deterministic `Idempotency-Key`; other client errors and unsafe requests are never retried. Redirects are rejected so a registry cannot move a request or bearer token to another endpoint.

Canonical skill stores preserve unmanaged content. Install refuses named stale siblings or selected destinations without proven preceding ownership before publishing installation targets. Source ownership requires a readable regular marker, reached without links, whose JSON object carries recognized schema 5 or 6 and names that node. Invalid build evidence remains repairable; missing, unreadable or mismatching ownership evidence refuses with `source_ownership_unproven`. Owned content can still be updated or removed. Adapter takeover and backup rules remain unchanged.

## Commands without profile setup

Shell profile changes are not required. After `curator install`, agents can invoke project commands through `.agents/bin/<command>` on Unix and `.agents\bin\<command>.cmd` on Windows. Global installation publishes non-destructive forwarding shims to a safe user directory already on `PATH` when one is available; otherwise Curator reports the canonical global bin location. Installed launchers carry the project command directory and resolved system dependency directories themselves, preserve the inherited `PATH`, and return the child command status.

Run bootstrap and upgrade to set up a repository:

```bash
curator bootstrap --if-missing --non-interactive --skills-root "$HOME/src/skills"
curator upgrade .
```

`curator upgrade` fetches dependency closures for the selected project. `curator upgrade --dry-run` plans updates without mutating disk state.

To enable shell integration, cache the optional hook once:

```bash
curator shell-init --install
```

Automatic detection selects zsh or bash from `SHELL`, preserves Git Bash on Windows, and otherwise selects PowerShell on Windows. The cached hook does not start Curator during later shell launches. Curator never edits a profile automatically. Set `CURATOR_AUTO_ENV=0` to retain global activation while disabling project-directory scans.

## Installed command security

Commands launched through Curator-installed shims run as the invoking user and
with that user's operating-system privileges. Portable assurance does not
change the command's user identity or provide a complete operating-system
sandbox. For script commands, only the opt-in `script-worker-v1` policy is an
enforced command path; commands without it remain declared-only. For compiled
builds, explicitly selected `verified` mode is the provider-backed enforcement
path and never falls back to portable mode. See [Security](SECURITY.md#installed-command-execution),
[Protocol Core §4.1.1](https://github.com/relux-works/curator-spec/blob/23435129ebc4c29e5b7f75ec72a0aa0cd3f16065/protocol/core.md#411-portable-script-worker-v1-execution-policy),
[Protocol Core §4.2.1](https://github.com/relux-works/curator-spec/blob/23435129ebc4c29e5b7f75ec72a0aa0cd3f16065/protocol/core.md#421-portable-manager-worker-v1-execution-policy),
[Assurance Protocol §1](https://github.com/relux-works/curator-spec/blob/23435129ebc4c29e5b7f75ec72a0aa0cd3f16065/protocol/assurance.md#1-closed-selection),
[§2](https://github.com/relux-works/curator-spec/blob/23435129ebc4c29e5b7f75ec72a0aa0cd3f16065/protocol/assurance.md#2-platform-neutral-provider-contract),
and [§5](https://github.com/relux-works/curator-spec/blob/23435129ebc4c29e5b7f75ec72a0aa0cd3f16065/protocol/assurance.md#5-failure-rules).

## Execution assurance

Startup policy and complete external-skill evidence are specified in
[Startup verification](docs/startup-verification.md). Read the effective machine
selection with `curator-configurator get startup_verification --json`; edits use
`curator-configurator startup-verification 3`.
Unsafe immutable-store paths refuse at every level, including `--repair`;
strict repair can restore ordinary bytes only after structural checks pass.

Compiled builds default to portable execution mode using an authenticated manager/worker session. Verified execution mode (`execution.mode: verified`) is an explicit non-fallback selection: because this release ships no platform provider, a missing, unhealthy, incompatible, or drifted provider fails closed rather than falling back to portable execution. Portable, verified, legacy assurance-blind, cross-provider, and capability-drifted cache entries occupy disjoint cache key identities, and every adopted or published artifact carries the exact build-session receipt used at dispatch.

## Compiled-command status, diagnostics, and repair

`curator status` reports read-only diagnostics for project closures, reporting one status code per declared skill and one diagnostic line per active compiled command. The command accepts `--check` to fail on non-current states and `--json` for machine-readable output.

Supported currentness codes include `up-to-date`, `current`, `not-installed`, `needs-install`, `content-drift`, `unresolvable`, `invalid-marker`, `unsupported-marker`, `build-command-drift`, `build-context-exposed`, `build-source-drift`, `build-input-drift`, `unsupported-build-driver`, `unusable-build-toolchain`, `missing-build-artifact`, `corrupt-build-receipt`, `build-artifact-drift`, `corrupt-build-cache`, `untrusted-build-cache`, `unsupported-build-platform`, `build-state-changed`, and `unknown-build-state`. Cause subcodes for `build-input-drift` are `build-root`, `target`, and `unattributed`.

Run `curator install` or `curator upgrade` to reconcile drifted or missing build state. For troubleshooting procedures, see [docs/troubleshooting.md](docs/troubleshooting.md).

## Maintenance and the build-cache grace period

`curator gc` executes maintenance to sweep unreferenced runtime store entries and compiled build cache artifacts. Garbage collection acquires an exclusive lock on the manager home directory and enforces a 24-hour grace period for unreferenced cache items.

## Commands

See [docs/cli.md](docs/cli.md) for the complete CLI reference, command options, and flags.

<details open>
<summary>Project lifecycle</summary>

```bash
curator bootstrap  # create machine configuration and default directories
curator init       # initialize Skillfile.json and managed gitignore entries
curator add        # add or replace a skill declaration and install
curator remove     # remove a skill declaration from the project
curator install    # apply Skillfile.json and materialize dependencies
curator update     # fetch source repositories under skills_root
curator upgrade    # fetch dependency closure and install updated packages
curator status     # report manifest, installed, and compiled command states
curator list       # list configured projects and declared skills
```

</details>

<details>
<summary>Project subcommands</summary>

```bash
curator project add      # register a project alias and path in the machine configuration
curator project register # bind a checkout identity for explicit project-context admission
curator project resolve  # resolve transitive dependencies for a project closure
```

</details>

<details>
<summary>Skill package validation</summary>

```bash
curator skill check  # validate a skill package directory against schemas
curator skill validate-codex ./my-skill --json  # validate SKILL.md content
```

`skill validate-codex` reads only the explicit directory's UTF-8 `SKILL.md`;
it needs no machine configuration or package manifest and leaves inputs unchanged.
It checks the required string name and description, supported frontmatter keys,
name grammar and code-point limits, and unfinished TODO placeholders outside code
fences. The name need not match the directory. This bounded check does not promise
general YAML-validator equivalence or additional rules for empty strings,
duplicate/non-string keys or optional-value types. `skill check` retains its
existing package and policy checks.
Only exact `---` delimiter lines and LF/CRLF body line boundaries are covered;
other delimiter spellings and line separators remain outside this version.

With `--json`, stdout contains one `codex-quick-validate-v1` object with
`schema_version`, `contract`, `outcome` and `issues`. Valid inputs have an empty
issues array; other results contain one issue code without input values or paths.
Exit codes are 0 (valid), 1 (invalid content), 2 (invalid usage) and 3 (input I/O
failure). Ordinary command help retains its normal text output.

Profile skill dependencies with a Git `directory` extract and verify the selected
package independently of sibling discovery links. See
[profile skill directories](docs/profile-skill-directories.md) for selection and
snapshot integrity rules.

</details>

<details>
<summary>Global scope</summary>

```bash
curator global init     # initialize global machine-wide configuration
curator global add      # add a global skill declaration
curator global remove   # remove a global skill declaration
curator global list     # list installed global skills
curator global status   # check global scope installation status
curator global install  # materialize global skills into machine storage
curator global update   # update global source repositories
curator global upgrade  # upgrade global skill packages
```

Global removal serializes with install/add across profile and legacy publication.
It edits the declaration; the next install reconciles installed surfaces.
Private compilation retains the global operation lock while leaving the manager-home
lock available to profile sync. Both publishers revalidate and commit under the
home lock after staged builds succeed.

</details>

<details>
<summary>Environment profiles (agent-environments, stage a)</summary>

```bash
curator profile install <git-url|path> [--range|--tag|--revision] [--as <name>] [--use]
curator profile list    # installed profiles with locks and current markers; no initialization
curator profile use <name> [--env <env-id>]  # linked switch with backups and marker
curator profile update [<name>|--all]  # re-resolve; blocking findings keep the old lock
curator profile update myprofile --revision <commit>  # repin the same Git URL/directory in place
curator profile remove <name> [--purge]  # refuse while current in any scope
curator profile sync    # re-materialize current profiles across adapters
curator env resolve <env-id> [--profile <name>] [--repair [--preserve-lock] [--dry-run]] [--takeover] [--format json|env|shell]
curator env status [--check] [--json]  # profile x environment x surface matrix
curator env unmanage [--restore-backups] [--env <env-id>]
curator env config show|set|unset [<knob> [<value>]]  # section 12.1 knobs
# <env-id> accepts claude and codex as aliases of claude_code and codex_cli;
# outputs, markers, fragments, and config keep the canonical id.
```

Machine administrators can use the separate `curator-configurator` binary
for live schema discovery, validation, and top-level, environment, or runtime
configuration edits. Start with `curator-configurator guide` (or
`--json`); everyday read-only host discovery remains `curator runtime guide`.

`curator env resolve --profile <name> --harness <id> --workspace <dir>`,
`curator run <harness> --workspace <dir>` and `curator up` (for a saved
seat's working directory) pre-trust exactly one canonical directory in the
managed harness config: `projects."<dir>".hasTrustDialogAccepted` in Claude
Code's `.claude.json` and `[projects."<dir>"] trust_level = "trusted"` in
Codex's `config.toml`. Writes are atomic `0o600` under an exclusive
`.workspace-trust.lock` in the managed home, keep every other key, table and
project (Claude's `hasCompletedOnboarding` included), and a re-run writes
nothing; Antigravity and Kimi Code are only validated. `/`, broad system roots,
the temp root and its ancestors, `$HOME` and the passwd home, their ancestors,
the `.curator`/`.haligward`/`.archon` tiers, the managed home (also when reached
through a firmlink or bind mount), mount roots, directories not owned by the
current user or writable by group or others, missing or non-directory paths,
`..` and symlinked paths refuse with `path_escape_refused`, and so does a trust
config readable or writable by group or others. A config with duplicate keys or
a non-object/non-string trust entry refuses. `env resolve` and `run` upgrade an
explicitly untrusted entry; `up` refuses it and checks every seat before it
writes any. `env resolve --workspace` reports `workspace_trust` (`workspace`,
`written`, `config`, `dry_run`). With `--dry-run` the workspace is validated but
nothing is written.

Profile listing, environment status and resolution without `--workspace` or
`--repair` only read existing local state. They do not create the builtin
`default` profile, acquire sources, run implicit vendor release probes or
recover pending mutations.
Unobserved vendor releases remain `unknown`. Repair previews (`--repair --dry-run`)
also leave state unchanged and report missing local inputs. Initialize or update
profiles through an explicit mutating operation such as `profile use default`
(updates retain the existing builtin). Removing `default` refuses with
`builtin_profile_remove_forbidden` before any mutation.

`profile install` without `--use` registers and audits the profile and writes
its lock without changing the current profile or any adapter home, even when
no profile is current. Pass `--use` or run `profile use <name>` to activate
it. Missing runtimes during registration are warnings; explicit activation
checks the required runtimes before writing.

`profile compose <profile> add|remove` on an installed profile rebuilds that
profile's lock from the complete resulting overlay declarations under the
profile operation lock, then writes the declaration; before a profile has a
lock only the declaration changes. The hardened `source_allowlist_empty`
refusal applies to the lock rebuild, which resolves sources, and not to a
declaration-only edit. `env resolve` and `profile use` compare the
effective declarations with the lock and refuse a disagreement with
`composition_lock_mismatch`, naming the missing or extra overlay members;
rerunning `profile compose` or `profile update` converges the two.

Source signer status includes signature `verification` (`verified`, `failed` or
`unavailable`). An enforced failure retains `current=false`; unavailable verification
prints `unknown` and a verification hint; `env status --check` fails on failed or
unavailable verification. A verifier exit alone is not a bad-signature verdict:
process and input-transport failures remain `unavailable`, with bounded, escaped
verifier output in the hint. Local signature checks use inherited pipes or
private temporary regular files on Windows and an existing public keyring where supported;
they do not initialize a GPG home. Windows OpenPGP paths follow the detected
native, MSYS, or Cygwin executable convention; an unknown convention is unavailable.


`--preserve-lock` requires `--repair`. It refuses before locking or writing when repair would change the lock hash, including v1-to-v2 identity migration. Rerun without `--preserve-lock` to migrate explicitly. Otherwise repair preserves the lock bytes; a changed lock detected after acquisition refuses with `environment_repair_failed`. Current homes still resolve without a repair lock.

</details>

When a caller already uses a managed environment, Curator excludes that managed
root and its filesystem aliases as native seed or credential origins. For
`env resolve`, it selects the operator HOME default and reports that fallback.
This is a current native selection, not recovery of a previous selector. Muse uses the same selection.
Native-home operations that cannot report fallback refuse a managed caller
rather than silently retargeting the HOME default. OpenCode repair refuses managed XDG seed origins,
including individual seed routes through filesystem aliases. Native selectors
with a parent traversal component, ancestor overlap, or ambiguous case identity
under an absent managed root refuse with `environment_credential_conflict`.
A managed HOME default refuses without claiming that fallback succeeded. Global
reconciliation retains the Resolve fallback notice in its results.
Existing credential links must
still match the selected native path; repair preserves conflicting links and
refuses them. No marker upgrade is required for this default-native repair.

> **Important:** a managed home either shares your native login or logs in by itself. Claude Code on macOS always logs in by itself, so every profile you use with it needs one login in its home before the first launch or spawn; otherwise the launch stops with "Not logged in". See [Logging in to managed homes](docs/environment-config.md#logging-in-to-managed-homes).
>
> [Agent logins](docs/agent-logins.md) explains credential-store behavior across supported harnesses. The machine selector accepts `native`, `file`, or `keychain`, with `credential_store.*.<env-id>` defaults and profile-specific overrides. Antigravity resolves native to keychain on macOS and file elsewhere; explicit file mode sets its force-file variable. Muse retains its file mapping and refuses keychain. See [machine policy](docs/environment-config.md#machine-credential-store-selector).

The host runtime registry records locally enabled harnesses and allowed models
in the machine config. Run `curator runtime guide` for an agent-readable view,
`curator runtime list` to inspect entries, and `curator runtime set|enable|disable|unset`
to manage them. See [host runtime registry](docs/environment-config.md#host-runtime-registry).

<details>
<summary>Hybrid scope</summary>

```bash
curator hybrid add     # add a machine-stored hybrid skill declaration
curator hybrid remove  # remove a hybrid skill declaration
curator hybrid list    # list stored hybrid skills and activation targets
curator hybrid status  # check hybrid declaration status across projects
```

</details>

<details>
<summary>Audit and security</summary>

```bash
curator audit  # run security audit, pin trust, or publish audit records
```

</details>

<details>
<summary>Maintenance and shell integration</summary>

```bash
curator gc          # sweep unreferenced runtime store entries and build cache
curator shell-init  # print or install shell integration hooks
curator ui          # open interactive terminal status dashboard
```

</details>

<details>
<summary>Operator configuration</summary>

```bash
curator config show         # display active configuration parameters
curator config launcher     # export selected launcher metadata as JSON
curator config claude-auth  # plan, apply or restore OAuth metadata references
curator config build-ssh    # configure SSH credentials for external build repos
curator config build-https  # configure HTTPS credentials for external build repos
```

</details>

`config claude-auth` validates a schema-2 or schema-7 machine file, creates a
private candidate, and applies inspected bytes with source, result and system
policy digest guards. It retains an exact private backup for guarded restore.
Restore refuses later unrelated extension changes, including proxy selection.
It never resolves credentials. See the [command contract](docs/cli.md#curator-config-claude-auth)
for phase outcomes and the exclusive-custody requirement.

## Skillfile schema 2 project sources

Skillfile schema 2 source declarations are supported by default for
projects. Schema 1 retains its exact meaning, and no on-disk migration is implicit.

```bash
curator project resolve .   # freeze sources into Skillfile.lock.json
curator install .           # materialize the locked snapshot (repairs drift)
curator status .            # compare installed state against the lock
curator project refresh .   # re-resolve explicitly, then install again
```

```json
{
  "schema_version": 2,
  "sources": {
    "local": {"path": "./pkgs"},
    "team": {"git": "https://example.org/kit.git", "tag": "v1.2.0"}
  },
  "skills": [
    {"name": "review", "from": "local", "directory": "review"},
    {"from": "team", "directory": "skills", "include": ["docs", "release"]}
  ]
}
```

Local paths freeze working-tree bytes (never Git HEAD); Git aliases pin
exactly one tag, branch, or revision; collections select immediate child
directories. Installed shims execute the frozen runtime — launch and
status never rescan live inputs. Git endpoint selection and root
admission come from operator-owned `source-policy.json` beside the
manager configuration. See [Skillfile schema 2 sources](docs/cli.md#skillfile-schema-2-project-sources)
for local, absolute, Git, and collection examples with machine policy
setup, and [Skillfile source and transport
diagnostics](docs/troubleshooting.md#skillfile-source-and-transport-diagnostics)
for the stable error classes.

## Skillfile schema 3 MCP package declarations

Project schema 3 inherits schema 2 and adds optional `mcp_servers`. Machine-global
Skillfiles still require schema 1. No command implicitly upgrades a manifest.

```json
{
  "schema_version": 3,
  "skills": [],
  "mcp_servers": {
    "tool": {
      "package": {"git": "https://packages.example/tool", "tag": "v1.2.3"},
      "install": {"scope": "project"}
    }
  }
}
```

`curator project resolve .` (or `refresh`) validates exact Git packages through
machine source/MCP allowlists, signer policy, revocations, strict audit and
machine environment-name ceilings. It publishes `Skillfile.mcp-lock.json`
alongside the unchanged source lock and protected local replay authority.
A repository-supplied lock alone cannot authorize installation. The manifest
identity hashes the complete CCJ-1 document; whitespace and object key order
are immaterial. Declaration, normalized server and package content identities
remain distinct.

`curator install . --dry-run` and status consume only locked local input and
never fetch, authenticate or start an MCP runtime. Missing input refuses.
An actual install can reconstruct a missing snapshot at its exact locked
commit under current machine policy. No selector is re-resolved during replay.
All supplied `install` options are preserved but ignored, and their names are
reported without values. They grant no approval or scope override.

This stage has no native MCP writer. Explicit canonical environment targets
(`claude_code`, `codex_cli`, `opencode`, `pi`, `muse`) are reported individually
as `skipped: unsupported`, with an unavailable path. An absent selector selects
writable targets; none are qualified in this stage. Refused input retains independently known pairs; malformed declarations
receive declaration-level diagnostics. Existing native files are preserved. URL shorthand and inline server objects are parsed and validated,
then refused as `mcp_inline_approval_unsupported`, including purported approvals.
The stage-A `npx`/`uvx` operands require the closed exact-version pin forms;
legacy package byte bounds still apply alongside the new scalar bounds.

## Profile package MCP first install

`curator profile mcp status <profile>` inspects the separate per-record native
ownership namespace. `profile mcp install <profile> [--dry-run]` first-installs absent stdio records at the exact qualified native
pins. Foreign same-NAME entries conflict; drift remains unchanged. Restore,
replace, cleanup and takeover refuse until the separate authority capability
exists. Project scope refuses shared profile homes. See the
[writer contract and validation commands](docs/profile-mcp-native-writer.md)
for paths, journal recovery, Codex base collisions and qualification limits.

## Profile skill context files

A profile skill requirement can add relative include and exclude globs in
`agent-context.json` schema 5. Includes extend the built-in context roots;
excludes remove matching files or directory trees. `SKILL.md` is always kept,
required skill manifests cannot be excluded, and declared build/runtime inputs
remain in integrity evidence while only context files are projected. Without
`files`, projection and lock bytes are unchanged. Lock 6 records the selection
rules and effective context file set; filtering occurs before bounded integrity
capture.

```json
{
  "schema_version": 5,
  "name": "sample-profile",
  "version": "1.0.0",
  "requires": {
    "skills": {
      "guide": {
        "git": "https://example.org/skills/guide.git",
        "tag": "v1.0.0",
        "files": {
          "include": ["extras/guide.json"],
          "exclude": ["references/private"]
        }
      }
    }
  }
}
```

## An open protocol

Curator conforms to an open specification. Independent implementations include [cocoaskills](https://github.com/ivanopcode/cocoaskills). The registry protocol is implemented by [Curator Skill Registry](https://github.com/relux-works/curator-skill-registry).

## Development

Work tracking (`knowledge`, `taskboard`, `release`) lives in Axiloom. Automated gates run under `.github/ci/` and mirror `Makefile` targets; see [docs/ci-gates.md](docs/ci-gates.md) for gate definitions, CI workflows, and release checks.

### Verification and active Go/Rust lanes

- **Rust workspace (`curator`, `curator-configurator`, `curator-skill-runtime`):**
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --locked`
  - `make rust-proof-tree REMOTE=<ssh-alias>` (verifies `crates/curator-core` + `lean/CuratorCore` + strict FSPEC and shell seam checks on the configured remote build host)
- **Active Go OS-seat, proxy, and firewall binaries (`cmd/curator-seat`, `cmd/curator-proxy`, `cmd/curator-firewall`):**
  - `go vet ./...`
  - `go test -race -count=1 ./...`
  - `make lint` (`golangci-lint`) and `make check`
  - `go test -count=1 ./tools/goreleaserconfig/` (release packaging guard)
  - `go test -count=1 ./internal/harnessboundary/...` (active Go harness-boundary and adapter-ownership checks; see [internal/harnessboundary/README.md](internal/harnessboundary/README.md))
- **Reference documentation:**
  - [CLI reference](docs/cli.md), [environment configuration](docs/environment-config.md), [agent logins](docs/agent-logins.md), [startup verification](docs/startup-verification.md)
  - [Native profile skills](docs/native-profile-skills.md), [profile skill directories](docs/profile-skill-directories.md), [profile MCP native writer](docs/profile-mcp-native-writer.md), [Curator firewall design](docs/design/curator-firewall.md), [second operator guide](docs/second-operator.md), [troubleshooting](docs/troubleshooting.md)

### curator-conformance (Rust conformance harness)

`crates/curator-conformance` replays the language-neutral vector suites in
`conformance/vectors/` against `curator-core`, `curator-wire` and
`curator-shell`, and enforces the CONF-013 gates:

| Gate | What it checks |
|------|----------------|
| 1 | Replays `dir036-rust-lean-parity.json`, `d617-meta-keeper.json` and `b1-b22-regressions.json`. |
| 2 | Spawns executable mock scripts for the five provider roles and checks envelopes, disabled-role refusal, hardened env-override refusal and the 1 MiB response cap. |
| 3 | Every defect `B1`..`B14`, `B16`, `B17`, `B18` and `B22` has at least one passing witness vector. |
| 4 | Owned production Rust and Lean LOC stay within the ceilings (production <= 28,700, core <= 7,490, shell <= 12,400, Lean <= 5,200, tests <= 18,700, combined <= 47,400) and no deleted subsystem is referenced. |
| 5 | Optional live Go-vs-Rust configurator differential (skipped unless both binaries are configured). |

> **Configuration size note (`SPEC-031`):** `curator` accepts up to 1 MiB for `~/.curator/config.json` (preserving top-level `"ui"` up to 64 KiB losslessly), whereas `curator-host`'s UI theme resolver enforces a 256 KiB total-config limit; keep `~/.curator/config.json` under 256 KiB when relying on host UI theme resolution.

```sh
cargo run -p curator-conformance -- run          # prints VECTOR / SUMMARY lines; exits non-zero on any failure
cargo nextest run -p curator-conformance         # one test per gate plus control plants for each checker
```

Every `VECTOR` and `SUMMARY` line carries a `[backend=rust-core]`,
`[backend=differential-go]` or `[backend=mock-providers]` tag.

Environment variables:

| Variable | Meaning |
|----------|---------|
| `CURATOR_VECTORS_DIR` | Vector directory override. Otherwise resolved from the runtime `CARGO_MANIFEST_DIR`, then the compile-time path. |
| `CURATOR_GO_CONFIGURATOR_BIN` and `CURATOR_RUST_CONFIGURATOR_BIN` | Enable gate 5; both must be set. Identical `q` / `m` commands run against temporary clones of the config. |
| `CURATOR_CLONED_CONFIG_PATH` | Optional real config to clone for the gate 5 parity cases (a synthetic v12 config is used otherwise). |

Vector files are plain JSON (`kind` selects the case) and can be replayed by any
implementation. Keep run logs under `.temp/`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for working agreements: board-first workflow, discrete signed commits, and spec-first rules.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

### Git fixture isolation

Test packages that create or drive scratch Git repositories call the neutral
`internal/testgitenv.Isolate` helper from `TestMain`, before `m.Run`. It removes
every inherited `GIT_*` variable, `SSH_AUTH_SOCK` and `SSH_ASKPASS`,
uses an empty global Git config with system config disabled, and pins HOME and
XDG_CONFIG_HOME to disposable directories (also USERPROFILE on Windows).
It clears inherited CODEX_HOME, CLAUDE_CONFIG_DIR, PI_CODING_AGENT_DIR and
XDG_DATA_HOME/XDG_STATE_HOME/XDG_CACHE_HOME so they cannot bypass HOME pinning.
Tests can still set explicit fixture configuration inside that boundary.
Run `go test -count=1 ./internal/testgitenv` for real hostile-repository and
home-preservation regressions, or `go test ./...` for the full suite.
`TestMain` removes its temporary homes, including read-only module-cache
directories; its permission walk never follows symlinks or chmods regular
files. Optional logs belong under `.temp/`.

The prefix rule covers repository/storage selectors, tracing destinations,
attribute/index overrides, SSH commands and unknown future `GIT_*` names.
Only two Git variables are reintroduced: `GIT_CONFIG_GLOBAL` selects the owned
empty file, and `GIT_CONFIG_NOSYSTEM=1` disables host system configuration.
Fixture-local overrides, including explicit `GIT_TRACE`, still work after entry.
The independent regression inputs include random unknown names and actual
external trace sentinels. Git's `rev-parse --local-env-vars` is checked as a
reported subset, not treated as a complete environment inventory.
Scratch roots are absolute physical paths (`Abs` and `EvalSymlinks`) before
HOME, config or cleanup paths are derived. TMPDIR/TMP/TEMP are normalized too,
so a later cwd change cannot redirect a temporary fixture; cleanup restores
all managed values, including absence and explicitly empty values.

The shell fixture `internal/testgitenv/testdata/shell-ancestry-fixture.sh` sources
`.github/ci/isolate-test-env.sh` before its first fixture command. This is the
shell equivalent of the same boundary, scoped to the disposable fixture process;
the caller owns its scratch directory and cleanup. The helper suite replays the
actual ancestry prefix with hostile repository/storage, signing and trace
channels, compares every disposable decoy file, and checks shell/Go prefix
parity plus fixture-local tracing.
The shell boundary uses Node 22's OS environment API to emit a NUL-delimited
snapshot with an expected record count and a completion trailer. The reader
verifies the count, trailer and end of stream before changing environment
selectors. This includes inherited Git names that Bash's exported-variable table
omits and rejects NUL-boundary truncation, empty successful streams, missing
trailers and trailing data.
It refuses with exit 2 before fixture commands when a Git name cannot be
safely unset as a shell identifier, or complete enumeration cannot be verified.
Environment values stay in a pipe and are never recorded. Ordinary unknown
identifiers are scrubbed; only the two fixture Git defaults are reintroduced.
`TestShellCompleteGitPrefixNames` inspects a raw child before Go's TestMain,
pairs nonidentifier and enumeration-failure refusals with real two-commit
ancestry/tracing controls, and checks complete outside preimages. Run the
helper suite with Bash 5 on PATH to cover its nonidentifier inheritance;
`CURATOR_TEST_PREFIX_BASH=/absolute/path/to/bash` selects another Bash for
this focused test without adding skips. These checks cover the inherited
Git prefix. The OS environment API and Node executable are trusted snapshot
producers: framing detects a cut in that snapshot, not a forged, self-consistent
inventory from a substituted executable or arbitrary non-Git command channels.
`TestPhysicalTemporaryRoots` covers absolute, relative `.tmp` and symlinked
temporary roots plus cwd changes; a platform that cannot create a directory
symlink fails that control with an explicit error. These checks use synthetic data;
they neither read live credentials nor operate on an operator repository.
