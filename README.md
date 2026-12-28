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

The historical package, registry, installation and development workflows
below also document the retired Go implementation. Its commands and release
procedures can differ from the current Rust CLI.

## What Curator manages

Curator controls environment dependencies and runtime delivery:

- **Skill packages**: `SKILL.md` plus context directories, with an implementation-neutral machine manifest (`agent-skill.json`, schemas 1 through 8) declaring commands, runtime layout, capabilities, and dependencies. The legacy `csk-skill.json` filename remains readable. See [Authoring CLI commands](docs/authoring-cli-commands.md) for command declarations, drivers, and worked examples.
- **Project manifests**: `Skillfile.json` and committed `Skillfile.lock.json`, like `package-lock.json`; machine source bindings and development substitutions remain private.
- **Resolution**: Transitive dependency closures unified to one commit and one source identity per name, with activation modes.
- **Installation**: Context and runtime separation, install markers with content hashes, a commit-keyed runtime store, command shims, managed per-agent adapters.
- **Scopes**: Project, global, and hybrid (machine-stored, per-project activation).
- **MCP requirements**: Read-only verification of declared MCP servers against agent configuration surfaces.
- **Security**: Source allowlists, declared capability boundaries, zero code execution during install, and an audit registry client (Ed25519 signed records, deny-wins federation, snapshot verification).
- **Operator credentials**: Per-repository SSH selection and scoped HTTPS token sources for external build repositories, matched by canonical source identity and never selectable by a package. The default install lane binds SSH selections through the manager wrapper without an inherited `GIT_SSH`. Private HTTPS fetches use a manager-owned, host-pinned askpass broker; public HTTPS can remain anonymous. See [SSH credentials](docs/build-ssh.md) and [HTTPS credentials](docs/build-https.md). See [External build repositories](docs/external-build-repositories.md) for declaring `build_repositories`, locked commits, and local development substitution.

## Registry client guarantees

Curator binds persisted rollback and equivocation state to the canonical registry URL, so signing-key rotation never resets the highest accepted snapshot. This durable state lives under the Curator home `state/registry` directory, outside the disposable `cache/registry` responses; upgrades migrate legacy state without lowering it, and corruption or write failure is fail-closed. A protected catalog distinguishes first use from deletion of a previously accepted registry state. Record pagination rejects repeated or oversized cursors, more than 10,000 records per artifact query, and responses larger than 16 MiB.

Registry requests use bounded per-attempt and total deadlines. GET requests retry network failures, `429`, and `503` at most twice after the first attempt. Publication retries the exact body only with its deterministic `Idempotency-Key`; other client errors and unsafe requests are never retried. Redirects are rejected so a registry cannot move a request or bearer token to another endpoint.

Canonical skill stores preserve unmanaged content. Install refuses named stale siblings or selected destinations without proven preceding ownership before publishing installation targets. Source ownership requires a readable regular marker, reached without links, whose JSON object carries recognized schema 5 or 6 and names that node. Invalid build evidence remains repairable; missing, unreadable or mismatching ownership evidence refuses with `source_ownership_unproven`. Owned content can still be updated or removed. Adapter takeover and backup rules remain unchanged.

## Book

The standalone Russian [Curator book](docs/book/ru/00-dlya-kogo.md) explains
context layers, profiles, managed homes, environments, launch routes, MCP and
the accepted project-context design. The [outline](docs/book/OUTLINE.ru.md) maps
the chapters, CLI scenarios and glossary.

Build with `docs/book/build.sh` (pandoc 3.x, WeasyPrint 69+, PT fonts).
The output is `docs/book/curator-book.ru.pdf`, which is ignored by Git.
Run `docs/book/check-figures.sh` to verify figure inventory and source hashes.
PlantUML/Graphviz render commands, tooling tests and artifact locations are in
[book tooling](docs/book/README.md).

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

Compiled builds default to portable execution mode using an authenticated manager/worker session. Verified execution mode (`execution.mode: verified`) is an explicit non-fallback selection: because this release ships no platform provider, a missing, unhealthy, incompatible, or drifted provider fails closed rather than falling back to portable execution. Portable, verified, legacy assurance-blind, cross-provider, and capability-drifted cache entries occupy disjoint cache key identities, and every adopted or published artifact carries the exact build-session receipt used at dispatch. Language source-closure adapters (Rust, SwiftPM, npm, pnpm, Yarn Classic, and Modern Yarn) bind ecosystem toolchains and resolve immutable source snapshots. See [docs/authoring-language-adapters.md](docs/authoring-language-adapters.md) for adapter authoring contracts and [docs/source-closure-adapter-conformance.md](docs/source-closure-adapter-conformance.md) for cross-adapter conformance.

## Compiled-command status, diagnostics, and repair

`curator status` reports read-only diagnostics for project closures, reporting one status code per declared skill and one diagnostic line per active compiled command. The command accepts `--check` to fail on non-current states and `--json` for machine-readable output.

Supported currentness codes include `up-to-date`, `current`, `not-installed`, `needs-install`, `content-drift`, `unresolvable`, `invalid-marker`, `unsupported-marker`, `build-command-drift`, `build-context-exposed`, `build-source-drift`, `build-input-drift`, `unsupported-build-driver`, `unusable-build-toolchain`, `missing-build-artifact`, `corrupt-build-receipt`, `build-artifact-drift`, `corrupt-build-cache`, `untrusted-build-cache`, `unsupported-build-platform`, `build-state-changed`, and `unknown-build-state`. Cause subcodes for `build-input-drift` are `build-root`, `target`, and `unattributed`.

Run `curator install` or `curator upgrade` to reconcile drifted or missing build state. See [docs/compiled-commands.md](docs/compiled-commands.md) for status codes, cause subcodes, logical cache key derivation, and repair semantics. For troubleshooting procedures, see [docs/troubleshooting.md](docs/troubleshooting.md).

## Maintenance and the build-cache grace period

`curator gc` executes maintenance to sweep unreferenced runtime store entries and compiled build cache artifacts. Garbage collection acquires an exclusive lock on the manager home directory and enforces a 24-hour grace period for unreferenced cache items. See [docs/compiled-commands.md](docs/compiled-commands.md) for maintenance locking and garbage collection criteria.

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

Focused checks:

```bash
env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/projectmcp ./internal/projectmcpstate
env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/envprofile ./cmd/curator -run TestProjectMCP
```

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

Work tracking (`knowledge`, `taskboard`, `release`) lives in Axiloom. Automated gates run under `.github/ci/` and mirror `Makefile` targets; see [docs/ci-gates.md](docs/ci-gates.md) for gate definitions, evidence paths, platform carve-out rules, and suite consumption requirements.

### Tools

The platform case gate checks scoped skip declarations against exact package,
test, GOOS and measured filesystem capability. `bash .github/ci/case-folding-probe.sh`
reports `folding` or `sensitive` for the fixture temporary filesystem; the gate
records that observation in `case-folding.txt` beside its other evidence.
Run `bash .github/ci/gate-selftest.sh` to check policy fixtures; keep local logs
under `.temp/`. These synthetic streams do not qualify native platform behavior.

Local SSH signer inspection uses OpenSSH `ssh-keygen -Y verify` with inherited
signer/signature pipes on Unix. Windows uses ordinary temporary input files in
an atomically created owner-only directory, including protected DACLs. Inputs
are removed after every verifier result or launch failure; only the selected
temp parent's timestamp may change. Managed homes and public keyrings retain
strict content, identity and timestamp witnesses. OpenPGP inspection uses `gpgv`
and an existing private public-keyring directory; it never initializes
`GNUPGHOME`. Windows executable import descriptors, names, ordinal entries and
IAT bounds are validated before selecting native, MSYS or Cygwin paths.
Malformed or ordinal-only inventories remain unavailable. Test keyrings use the
private-directory API. Directory read-purity witnesses use current handle
metadata and retain mtime and identity checks.
Run `curator env status --json` to inspect `verification`, or
`curator env status --check` to reject failed or unavailable evidence.
Focused checks are
`go test ./internal/envprofile -run 'Test(ReadPuritySSHSignatures|ReadPuritySSHNamespaceVerdict|GPGSignaturePipe|ReadPurityDirectoryHandleWitness|ReadOnlyGPGKeyringPrivateBoundary|SignatureFilesRealSSH|SignatureFileTransport|SignaturePEImportValidation|SignatureScratchWitness)'`;
keep captured test output under `.temp/`.

The draft store qualification reader and historical compatibility checker are
documented in [startup verification](docs/startup-verification.md#store-qualification-tools).
Run `go test -p=1 -parallel=1 ./internal/storecompatibility` for the exact-partition
controls; `go run ./tools/check-store-compatibility -input .temp/store-replay.jsonl`
checks an actual complete replay stream. Save reports under `.temp/`.

For managed Claude gateway settings, configure
`curator env config set claude_settings_mode.<profile> read-only`, then run
`curator env resolve claude_code --profile <profile> --repair`. The managed-home
outputs, mode diagnostics and atomic replacement contract are documented in
[environment configuration](docs/environment-config.md#read-only-claude-settings-admission-contract-a).
Focused checks are `go test ./internal/envprofile -run '^TestClaudeReadOnlySettings'`
and `go test ./cmd/curator -run '^TestEnv(ConfigClaudeSettingsMode|ClaudeReadOnlySettings)$'`;
keep local test logs under `.temp/`.

[`curator profile graph`](docs/cli.md#profile-graph-contract) inspects an installed
profile offline, or previews a local package tree with `--source <dir>`.
Use `curator profile graph <profile> --json [--env <id>]` for versioned JSON;
without `--json` it prints the same graph and exact per-document totals.
It writes only stdout/stderr. Schema and command goldens live under
`internal/profilegraph/`. Run
`GOFLAGS= go test ./internal/profilegraph/... ./cmd/curator/...` and
`GOFLAGS= go vet ./...`; save execution logs under `.temp/`.
The full envprofile suite is a separate, approximately 30-minute lane.

Build SSH executable selection, fixed wrapper policy, prerequisites and hosted
controls are documented in [build-ssh.md](docs/build-ssh.md). The hosted-only
real-client control is `go run ./.github/ci/openssh89 <fixture> <commit> <user>`
from the OpenSSH 8.9 CI fixture; never run it on an operator host. Ordinary
capture controls run with `go test ./internal/install -run
'^TestDefaultTransportInstallScopes$'`; their logs go to the CI job output.

`.github/ci/required-tests.py LOG TEST [TEST ...]` checks exact named PASS
records in a `go test -json` log. Filtered cold-repository CI steps keep their
logs in the job workspace and refuse absent, renamed or skipped witnesses.
Run `go test ./tools/ciworkflow -run 'TestRequiredTests|TestReleaseBuild'` for
checker controls and the release platform-tag exclusion gate.

Canonical Test/Race lanes require the same-head artifact from the separate
`store-v1-compatibility` job. Revalidate it locally with
`go run ./tools/check-store-compatibility -dir .temp/store-v1-compatibility -commit <full-head>`;
then export its absolute directory as `CI_STORE_COMPATIBILITY` before running
the gate or native shard inventory. The artifact contains `head.txt`, the
complete `replay.jsonl` and `report.json`. It authorizes routing only the four
historical store families; counts alone cannot authorize that routing.

`tools/envprofilerace` partitions the native `internal/envprofile` race-build
list into eight deterministic name-hash shards plus a dedicated shard for the
measured ownership mutation suite, with exact `-run` selectors. CI runs
`go run ./tools/envprofilerace -shard 0 -dir .temp/ci-evidence/envprofile`
(with indices 0 through 8) in isolated homes. Each shard retains the 60m package
timeout and must finish below 1800s. The Race job downloads every same-platform
artifact and `test-gate.sh` invokes
`go run ./tools/envprofilerace -mode merge -dir .temp/envprofile-shards -out .temp/envprofile-merged.json`
to require the full current test list, exact source/platform, passing packages,
and exactly one completed event for each selected top-level test. New tests
are assigned automatically. The existing platform-case gate checks required
subcases and every skip against the combined shard and remaining-package JSON;
no platform obligation is excluded. Raw streams and manifests are uploaded as
`envprofile-race-<platform>-<index>` artifacts; combined evidence remains in
`race-evidence-<platform>`. Run `go test ./tools/envprofilerace ./tools/ciworkflow`
for coverage, refusal and workflow wiring controls.

The `-lane windows-test` mode runs the ordinary Windows `internal/envprofile`,
`internal/install` and `cmd/curator` tests across four shared jobs, with indices
0 through 3. Each retains the 120m package timeout and must finish below 3600s.
Run `go run ./tools/envprofilerace -lane windows-test -shard 0 -dir .temp/ci-evidence/windows-shard`
on native Windows. The Test job downloads `windows-test-shard-<index>` artifacts
and uses `go run ./tools/envprofilerace -lane windows-test -mode merge -dir .temp/windows-test-shards -out .temp/windows-merged.json`
to admit the complete per-package native inventories and actual completions.
Only the resulting `.packages` list removes packages from execution; their full
JSON still reaches the unchanged platform gate in `test-evidence-windows-latest`.
All race selectors retain their previous behavior.

The `-lane unix-test` mode reuses that same ordinary-test discovery, hash selector,
execution and admission engine for Linux (three shards) and macOS (five shards).
It runs the same three packages at the unchanged `60m` timeout and admits only
package times strictly below `1800s`. Run
`go run ./tools/envprofilerace -lane unix-test -shard 0 -dir .temp/ci-evidence/unix-shard`
on the native platform; merge downloaded `unix-test-shard-<runner>-<index>`
artifacts with
`go run ./tools/envprofilerace -lane unix-test -mode merge -dir .temp/unix-test-shards -out .temp/unix-merged.json`.
The existing Test job still executes every remaining package and enforces the
unchanged full platform-case ledger against the original combined JSON. Native
inventories, source/platform/lane, exact selectors, actual completions and budget
are checked before package removal. New tests enter the stable hash automatically;
missing or stale evidence fails admission. The five explicit native jobs share
packages without a package matrix. Test commands use an absolute disposable HOME
and clear Git, SSH, agent and XDG selectors. Outputs stay under `.temp/` and in
uploaded artifacts, as for the Windows mode. Native runtime evidence is required
in addition to tool and workflow fixture controls.

Marker/snapshot schemas use jsonschema/v6 with the shared `internal/schemaregexp`
adapter. Fixed hexadecimal revisions and digests use exact byte checks without
regexp2's timeout clock. Other ECMA patterns retain regexp2 v1.11.5 and its
one-second timeout, with serialized matches to protect concurrent idle restarts.
Backend errors surface as typed engine errors rather than pattern mismatches;
error text does not render backend input. Run
`go test -p 1 -parallel 2 ./internal/schemaregexp ./internal/envmarker ./internal/envsnapshot`
for injected timeout, valid/invalid revision, schema and carrier controls.
The full snapshot destination tests require private ancestor directories.
Keep validation output under `.temp/`.

New Codex managed homes use provisioning seed revision C: top-level `projects`
and `mcp_servers` are excluded, while unrelated decoded TOML values survive.
Existing A/B/C and pre-rule seeds keep their bytes and recorded revision.
The complete marker-7 carrier is validated offline against pinned schemas;
node credential activation remains unsupported by this manager.
Run the seed and carrier checks with
`env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/envprofile ./internal/envmarker -run 'TestCodexSeedC|TestMarker7' -count=1`.
Run `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/envauthority ./internal/envprofile ./internal/install ./cmd/curator -run 'Test(ManagedAuthority|CredentialAuthorityEntryPoints|MigrationNodeAuthorityBeforeRecovery|Operation.*Authority|TransactionRecoveredAuthority|AuthorityChange|CaptureCredentialAuthority|GlobalCredentialAuthorityEntries|InstallCredentialAuthority)' -count=1`
for manager-wide authority admission before mutation and recovery, with synthetic
node refusals and per-home controls. The seed checks include 19 isolated narrowing
plants, including a gate moved after recovery. Go writes test artifacts to its
configured cache and disposable test directories; validation logs belong under `.temp/`.

Windows Git acquisitions enforce a [measured metadata path budget](docs/windows-git-paths.md)
before creating clone/cache directories. Over-budget roots receive
`git_metadata_path_too_long`; use a short manager home. Unix path behavior is
unchanged. Run `env -u GIT_DIR -u GIT_WORK_TREE go test -count=1 ./internal/gitops ./internal/testgitenv`
for the metadata budget, actual Windows limit and fixture lifecycle controls;
keep local evidence under task-scoped `.temp/`.

Native profile/global ownership regression checks run separately with
`env -u GIT_DIR -u GIT_WORK_TREE go test ./cmd/curator -run '^TestGlobalNativeOwner'`,
`env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/envprofile -run '^TestNativeSkillOwner'`,
and `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/adapters -run '^TestGlobalProfileOwner'`.
They use temporary homes; keep validation logs under `.temp/`. See
[native profile skills](docs/native-profile-skills.md) for the ownership contract.

The [native permissions and memory research](.research/permissions-memory/README.md)
uses opt-in Go probes, Python 3, Git and macOS `sandbox-exec`. Run
`env -u GIT_DIR -u GIT_WORK_TREE go test ./.research/permissions-memory -count=1 -v`;
exact-digest vendor opt-ins and fresh `.temp/` evidence roots are documented
in its guide. `collect.py` publishes bounded synthetic observations. Complete
Codex/Muse permissions and memory-off surfaces remain unqualified.

For explicit project-context packaging and approval, see
[project admission](docs/project-admission.md). The new `project register`,
`inspect`, `package`, `preview`, `approve`, `revoke` and `rebind` controls use Go
and Git; they create protected admission state and perform no native launch.
Observed root loss requires explicit rebind, even with a full approval ledger.
Previews retain approved skill
semantics and refuse known native login-state files before snapshot publication.
Run `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/projectcontext -count=1`
and the documented opt-in Go-overlay mutation lane. Keep logs in `.temp/`.

The [project lease manager](docs/project-leases.md) provides stable Werkstatt
homes and protected session lifetime operations for composition integration.
Run `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/managerlock ./internal/projectlease ./internal/scopes`
for lease, transaction, GC and bounded narrowing controls. Store local logs and
private build caches under `.temp/`; no project launch CLI is exposed yet.

`project inspect` separates source mode from item admission and reports the
mandatory native-project isolation notice. The derived composition API and its
refusal boundaries are documented in
[project composition](docs/project-composition.md), including mode-bound strict
and explicitly enabled native-project records and separate profile-only outputs.
It uses Go and Git to render profile-first instructions and metadata-only receipts from protected inputs.
Run `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/projectcontext -run TestComposition -count=1`
and `env -u GIT_DIR -u GIT_WORK_TREE CURATOR_PROJECT_COMPOSITION_MUTANTS=1 go test ./internal/projectcontext -run '^TestCompositionNarrowingMutants$' -count=1 -v`
for its behavior, 57 pinned grammar vectors and bounded mutation controls.
Keep logs and private caches under `.temp/`; preview outputs remain in memory
and publication retains supporting records under the manager's project-context
namespace without changing the selected profile lock.

The profile MCP editor uses Go and the existing TOML parser. Run
`env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/mcpnative ./internal/transaction ./internal/config`
and the [writer consumer checks](docs/profile-mcp-native-writer.md#validation).
Keep private homes, Go state, logs and narrowing plants under task-scoped
`.temp/`; the CLI writes protected records below the configured manager home.
Its profile and project MCP entry points also run the manager-wide credential
authority gate; the writer guide documents the paired node/per-home checks and
six bounded admission/publication narrowing controls.

The internal [Claude project-home adapter](docs/project-claude-adapter.md)
adds manager settings, explicit empty MCP, receipts and a version-bound launch
contribution. Run `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/projectcontext -run TestClaude -count=1`
and the documented `CURATOR_PROJECT_CLAUDE_MUTANTS=1` lane; store logs in `.temp/`.
The typed certification report keeps unsupported strict tuples refused.
Claude homes program `claudeMdExcludes` with the operator's native
`.claude/CLAUDE.md` and `.claude/rules/**`, plus `CLAUDE.md`,
`.claude/CLAUDE.md` and `CLAUDE.local.md` in strict ancestors of the launch
project's Git toplevel (the launch directory outside Git). Lexical and
canonical paths match literally; only the native rules suffix recurses.
Project files, all `AGENTS.md` forms and the composed profile remain eligible.
The two operator-native patterns remain excluded even for a project rooted
at the operator home. Repair preserves user exclusions and unrelated settings,
and refreshes Curator-owned ancestor entries when the project changes.
Project composition retains its existing native-memory exclusions separately.
See [the settings and ownership contract](docs/environment-config.md#claude-instruction-exclusions).
Missing policy entries require `env resolve --repair`. Run focused checks with
`env -u GIT_DIR -u GIT_WORK_TREE go test -p 1 ./internal/claudememory ./internal/envprofile -run 'TestMerge|TestReconcile|TestAncestor|TestProjectRoot|TestMissingAncestor|TestClaudeAncestor|TestClaudeNativeMemory|TestClaudeNativeRulesMissingIsStale' -count=1`.
The optional `TestPinnedClaudeMemoryExclusion` additionally needs Node.js and
`CURATOR_CLAUDE_MEMORY_SPECIMEN` pointing to the exact Claude Code 2.1.314
distribution checked by the test. It executes only the extracted memory filter
against disposable files, without starting Claude or contacting a provider;
it does not qualify complete session discovery. Keep validation logs in `.temp/`.
The explicit `native-project` preparation uses dedicated profile-only document
inputs and reports "project sources not isolated". Launch also refuses while
manager permissions and memory-off remain unqualified; the adapter guide links
the exact evidence gaps and proposed qualification probes.

The [Codex composition delivery API](docs/project-adapter-codex.md) uses Go
and Git to render inspectable native-project plans with profile-only roots,
admitted skills/MCP and a receipt-bound pinned native system-skill bundle.
Native-project launch and prepared publication currently refuse because the
repository MCP permission keys survive manager argv and change the actual
exposed tools. A digest preflight still permits a post-check native read;
restored config bytes pass while the loaded tool remains callable. Trusted
previews retain native project prose/config. Run
`env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/projectadapter ./internal/projectcontext -count=1`.
The guide documents native opt-in regressions, bundle provenance, narrowing
controls and task-local `.temp/` evidence.
The [unattended lane launch design note](docs/design/unattended-lane-launch.md)
proposes the launch profile for unattended agent lanes, an owner-approved
project trust policy over the workspace trust ledger, and their threat model.
The [profile skill runtime design](docs/design/profile-skill-runtime.md)
proposes full/runtime skill installation through profiles, enrollment readiness,
and a later lock-bound command root. Its acceptance matrix defines future
implementation tests. For this design-only change, use `git diff --check`
and verify the pinned source references with `git show`; save review evidence
under `.temp/`.
The [offline Muse project adapter](docs/project-adapter-muse.md) copies retained
strict composition bytes into a new four-XDG allocation and checks its complete
receipt. Both strict and native-project launch contributions currently refuse
missing mandatory native qualification. Run
`env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/projectadapter ./internal/projectcontext -run TestMuse -count=1`
and `env -u GIT_DIR -u GIT_WORK_TREE CURATOR_MUSE_ADAPTER_MUTANTS=1 go test ./internal/projectadapter -run '^TestMuseNarrowingMutants$' -count=1 -v`.
These use Go and Git with disposable fixtures; store logs/caches under `.temp/`.

For the pinned Codex project-source exclusion probes, use
`env -u GIT_DIR -u GIT_WORK_TREE go test ./.research/project-exclusion-codex -count=1 -v`.
Vendor tests skip unless `CODEX_EXCL_BINARY` selects the exact build and
`CODEX_EXCL_RUN_ROOT` names a fresh task-local `.temp/` directory. The
[harness guide](.research/project-exclusion-codex/README.md) documents Go,
Seatbelt, stdio MCP, fixture outputs and expected-red controls; the
[qualification record](docs/qualification/project-source-exclusion-codex.md)
records the incomplete strict-context boundary.

The [Claude project-source exclusion harness](.research/project-exclusion-claude/README.md)
uses Go, Python 3, Git and macOS `sandbox-exec`. Run
`env -u GIT_DIR -u GIT_WORK_TREE go test ./.research/project-exclusion-claude -count=1 -v`;
vendor probes require the pinned binary opt-in and write evidence under `.temp/`.
See its README for gated replay, MCP fixtures and expected-red controls.

The [Claude permissions and memory replay](.research/claude-permissions-memory/README.md)
measures 2.1.305 and 2.1.307 separately using the same offline tools. Run
`env -u GIT_DIR -u GIT_WORK_TREE go test ./.research/claude-permissions-memory -count=1 -v`.
Its guide lists exact-digest opt-ins, per-atom verdicts, Python collectors and
narrowing controls; private fixtures go under `.temp/`.

On Unix, umbrella providers (including `curator run`) receive INT, TERM, HUP
and QUIT sent to the curator PID. Curator waits for the provider: normal exit
codes pass through and signal deaths return `128 + signal`. A provider that
ignores TERM keeps curator waiting; there is no timeout or forced escalation.
The provider has a separate process group and takes the controlling terminal
foreground when curator owns it, so terminal Ctrl-C reaches the provider once.
Provider stop/continue follows the curator wrapper, and terminal foreground
ownership is restored on completion. The provider owns forwarding to its
descendants. Argv, environment and stdio pass through as before; non-Unix
execution is unchanged.
Run `go test ./cmd/curator -run '^TestUmbrellaProvider' -count=1` for compiled
provider signal, exit, transport, job-control and lifecycle controls; keep logs
in `.temp/`.

Run `go test ./cmd/curator -run 'Test(RegisteredSubcommandHelpNoWrites|CommandHelp)'`
for built-in and nested command help, zero-write snapshots, the init positive
control, provider passthrough, and narrowing mutants. Keep logs under `.temp/`.
Command help is available as `curator <command> -h`, `--help`, or
`curator help <command>`; a help-looking argument after `--` remains an operand.

Run `go test -count=1 ./tools/ciworkflow/` to validate Linux CI cache isolation,
workflow concurrency, and fork routing. CI initializes private Go state with
`bash .github/ci/isolate-go-state.sh`; its environment records go to
`GITHUB_ENV`, and caches stay under `RUNNER_TEMP`. See
[the runner isolation contract](docs/self-hosted-runner-setup.md#linux-job-isolation-and-scheduling).
Store local test and workflow lint logs under `.temp/`.

Run `go test ./internal/audit -run 'Test(VerdictCacheBindsEffectiveCapabilities|CapabilityCacheRulesetRetainsOldRecords)'`
for effective-capability cache equality and prior-record retention controls.
Run `go test ./internal/audit -run 'Test(GateEffectiveCapabilityCacheCrossover|CapabilityCacheNarrowingMutants)'`
for both cache orders, v1/v2 framing, and behavioral narrowing mutants. Run
`go test ./internal/skillspec -run TestCapabilitiesNullRejectedFromV3`
for schema-3-through-9 capability-object and purpose-statement validation.
Run `go test ./internal/envprofile -run '^TestGlobalProfileCompensation' -count=1`
for exact postimage, byte, mode, owner-identity, absence and no-follow compensation
witnesses, including parent chmod and empty-directory preservation.
Run `go test ./cmd/curator -run '^TestGlobalNativeOwnerCompensation' -count=1`
for production restart, failed compensation, operator replacement, parent chmod
and pending profile-lock recovery controls. Temporary logs belong under `.temp/`.
Run `go test ./internal/envprofile -run 'Test(StrictAuditMemberCapabilityCacheIsolation|MigratedGlobalSkillNetworkCapabilities)'`
for migration admission and cache isolation between skill, context and MCP
members. Cache ruleset 4 separates these verdicts from rulesets 2 and 3 without
deleting old records. All effective capability fields participate in cache
equality; representation differences conservatively cause a miss. Keep
local validation logs under `.temp/`.

See [Linux build-cache process evidence](docs/linux-build-cache-sweep.md) for the non-root sweep controls, permission and hard-link safety argument, and the hosted qualification command.

The 40 network-contact vectors from curator-spec `c1a2bb25` are pinned in `internal/audit/testdata/network-contacts.json`; run `go test ./internal/audit ./internal/envprofile -run 'Test(NetworkContact|ProfileNetworkContact)'` for classification, cache, member-install and migration coverage. Fixture paths are placed under `scripts/`, the existing detector surface; save execution logs under `.temp/`.

For the managed Muse policy and v4 slice, run `go test ./internal/envfragment ./internal/envprofile ./cmd/curator -run TestMuse`; this includes synthetic fixtures and narrowing controls, not runtime qualification. Credential-store conformance checks use `go test ./internal/config ./internal/envregistry ./internal/envfragment ./internal/envprofile ./cmd/curator ./cmd/curator -run 'TestCredentialStore|TestAntigravity'`. See [machine credential-store configuration](docs/environment-config.md#machine-credential-store-selector) for wildcard defaults, profile precedence, and platform behavior. Keep validation output under `.temp/`.

The [Codex 0.164.0 permission grammar record](docs/qualification/codex-0.164.0.md) preserves sanitized native observations and admission limits.
The [Codex 0.167.0 permission grammar record](docs/qualification/codex-0.167.0.md) independently repeats those probes for the exact disposable npm binary and records the comparison.

The [Claude Code 2.1.317 / 2.1.319 permission grammar handoff](docs/qualification/claude-permission-grammar-handoff.md)
links the macOS arm64 records, exact sanitized command output, upstream gate
ownership and V3 evidence gaps. No row is proposed. Python 3 performs npm SHA-512 integrity checks,
binary hashing and evidence comparison; `sandbox-exec` denies network during
isolated `claude --version` and `claude --help` probes. Exact command forms and
published artifacts are under `docs/qualification/`. These observations do not
admit Linux or change the permission gate. Reproduce evidence controls with
`python3 docs/qualification/claude-permission-grammar-controls.py selector docs/qualification/claude-2.1.317-observations.json`
(and `--plant` for the intended exit-1 negative); captured results are in
`docs/qualification/claude-permission-grammar-controls.json`.

The [Muse 1.4.8 qualification record](docs/qualification/muse-1.4.8-R6256.1.md)
separates passing exec loader rows from failed interactive skill exclusion.
The [opt-in replay](.research/muse148/README.md) documents Go/tmux/sandbox-exec
commands, frozen fixtures and task-local outputs. The interactive release gate
remains pending; green regression tests do not authorize a new Muse build.

Use `go build ./...` to compile and `go vet ./...` for static validation. Run `make lint` (golangci-lint) for repository lint; store local validation logs under `.temp/`. Run `sh scripts/remote-gate.sh` for the full hosted test and race suite; capture its output under `.temp/`. The gate signs and verifies its detached snapshot with the configured human identity; it leaves the working tree, branch and index unchanged. Go tests use temporary homes. Run `go test ./internal/envprofile/... ./cmd/curator/...` for focused environment validation. The preserve-lock vector family is pinned in `internal/envprofile/testdata/environments-repair-preserve-lock.json`; `CURATOR_PRESERVE_LOCK_VECTORS=/path/to/vectors.json go test ./internal/envprofile -run TestRepairPreserveLockVectors` runs its upstream counterpart.

The ordinary Unix CI producer and consumer share `bash .github/ci/isolated-test.sh <command> [args...]`. Using the already provisioned Node 22 and its OS environment API, it removes inherited `GIT_*`, `SSH_*` and `XDG_*` selectors, GOFLAGS and agent-home selectors before discovery or execution, including names outside Bash's variable table. It creates an absolute disposable HOME, preserves CI inputs, multiline values and tool caches, and refuses dispatch if enumeration fails. For example, run `bash .github/ci/isolated-test.sh go test ./tools/ciworkflow`; save command logs under `.temp/`. Executable controls use an independent Go raw child observer, verify no dispatch on enumeration failure, and stage a real Git fixture to prove a hostile outer-index selector cannot change the separate decoy index.

Run `env -u GIT_DIR -u GIT_WORK_TREE go test ./internal/envprofile ./internal/transaction -run 'Test(SkillProjectionRepairNoGap|SkillProjectionExchangeNarrowingMutant|Exchange)' -count=1`
for deterministic projection reader, atomic exchange, crash recovery and narrowing
controls on macOS/Linux. Other platforms retain their existing replacement path;
see [skill projection repair](docs/profile-skill-directories.md). Save logs under `.temp/`.

`go test ./internal/envprofile -run TestMaterializeCapture` checks the internal non-recovering snapshot capture transaction. Closure construction and CLI publication are separate integration work. `go test -count=1 ./internal/envsnapshot` checks retained destination admission and library publication; `go test -tags snapshotcontrols -count=1 -run TestDestinationNarrowingControls ./internal/envsnapshot` exercises the isolated narrowing controls. See [snapshot publication](internal/envsnapshot/README.md) for platform bounds and `.temp/` evidence commands. Capture and metadata-only status share content verification without invoking vendor release probes; unavailable release metadata is reported as unknown. The remote gate signs its temporary snapshot with the configured author and signing key and verifies that signature before publication.

PlantUML renders the agent-login diagrams. Run `plantuml -tsvg -nometadata diagrams/plantuml/agent-login-*.puml` to write SVG files beside their sources. The [agent login reference](docs/agent-logins.md) embeds these outputs.

Lychee checks Markdown links. Run `lychee --offline --include-fragments --no-progress README.md docs/environment-config.md docs/agent-logins.md` for local targets and anchors, then `lychee --no-progress --timeout 30 docs/agent-logins.md` for the reference's external links. Store logs under `.temp/`. Run `git diff --check` for whitespace validation.

Managed Muse homes materialize monolithic root context at `config/muse/AGENTS.md`; `referenced` is refused. A profile without a context declaration writes no root file. Curator resolves the environment fragment; its external Muse `exec` consumer must add `--no-foreign-personal-context` exactly when the root target is materialized (environments §10.2). The v4 fragment carries the verified `root_context` fact, effective file agreement and mandatory `TBH_CREDENTIAL_BACKEND=file`; it carries no argv member. `env status` records the remaining discovery, `serve`, and workspace-precedence bounds.

Project command collision and legacy-shim ownership rules are documented in
[Project command ownership](docs/project-bin.md).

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

[Project-bin ownership](docs/project-bin.md) describes the read-only preflight,
legacy launcher evidence and manual recovery. Run the focused controls with
`go test ./internal/install -run '^TestProjectBin'`; results appear in the test
output and hosted CI logs.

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

Standalone `.github/ci/gate-selftest.sh` sources
`.github/ci/isolate-test-env.sh` before its first fixture command. This is the
shell equivalent of the same boundary, scoped to the disposable gate process;
the caller owns its scratch directory and cleanup. Run
`bash .github/ci/gate-selftest.sh` for gate checks. The helper suite replays the
actual ancestry prefix with hostile repository/storage, signing and trace
channels, compares every disposable decoy file, and checks shell/Go prefix
parity plus fixture-local tracing.
The shell boundary uses Node 22's OS environment API, also used by the CI test
wrapper, to emit a NUL-delimited snapshot with an expected record count and a
completion trailer. The reader verifies the count, trailer and end of stream
before changing environment selectors. This includes inherited Git names that
Bash's exported-variable table omits and rejects NUL-boundary truncation, empty
successful streams, missing trailers and trailing data.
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

The CI workflow can run bounded fixture-isolation diagnostics with
`gh workflow run ci.yml --ref <work-branch> -f fixture_isolation_diagnostics=true`.
Alongside the normal CI matrix, this repeats the native executable-cleanup and
inherited Git trace controls on Linux/macOS, and compares thirty Windows snapshot
sharing-test runs at the pinned baseline and isolation candidate. Exact revisions,
command exits and failure counts are uploaded as `snapshot-sharing-comparison`.
These comparison counts are diagnostic evidence; a successful collection job does
not turn observed test failures into passing tests.
