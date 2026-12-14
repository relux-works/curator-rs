<!-- axiloom-spec-sync: key=CONF-019 type=conformance state=accepted rev_no=1 rev_id=rev_vnxeesjkpkafbevqzdxsi5pu7m -->

> **Key:** `CONF-019` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r1` (`rev_vnxeesjkpkafbevqzdxsi5pu7m`)
> **Grounded On:** [SPEC-028](./SPEC-028.md)

# CONF-019: Executable Conformance Suite for `SPEC-028` (`HW-PRESET-001..007`)

## 1. Scope & Execution Contract
- **Governing Spec:** `SPEC-028` (`HW-PRESET-001..007`)
- **Vector Path:** `crates/haligward-conformance/tests/conf019.rs`
- **Runner Tool:** `TOOL-006` (`rust-test 0.2.4 --remote work-mac --worker-sha256 fac3b1540b4358ec53bf70e05c3ce2c7fdc482a16c185afe51ac7963dcd4d6d7 test` & `proof-tree --strict-fspec --strict-shell-seam`)
- **Prebuilt Workspace Binaries:** `haligward-cli` (`haligward`) and `haligward-configurator` (`haligward-configurator`), both listed in `lean/proof-manifest.json` `prebuild_bins_crates` and resolved via workspace target sibling lookup.

## 2. Executable Conformance Matrix (`HW-PRESET-001..007`)
| Rule ID | Test Symbol (`crates/haligward-conformance/tests/conf019.rs`) | Coverage |
| --- | --- | --- |
| `HW-PRESET-001` | `hw_preset_001_schema_compat_locks_and_merge` | v12 without presets loads cleanly; `{1,2,3,5,7,11}` promotion to 12; v1->v12 posture preview; `presets: null` -> `invalid_knob_value`; `presets: {}` on v11 -> `unsupported_schema_version`; primary-only write refuses legacy `.archon`/`.curator`; system root & entry locks; whole-entry preset replacement suppresses inherited system description; system fallback after user unset; merged `> 64` presets refused |
| `HW-PRESET-002` | `hw_preset_002_refined_types_and_bounds` | `PresetName` valid/invalid (empty, >64, leading `-`/`_`, `.`, `/`, `CON`, `NUL`); `PresetEntry` `deny_unknown_fields`, empty `seats`, >64 seats, exact & ASCII case-insensitive duplicate seats, invalid `SeatName`, empty/oversize/control/newline/ESC/BiDi `description` |
| `HW-PRESET-003` | `hw_preset_003_crud_and_configurator_parity` | Offline `preset set` without `launch.json`; `--seats a,b` vs repeatable `--seat a --seat b` vs mutual-exclusion refusal; flag-looking `--description`; `preset --json` default list; `preset get` present/unknown (exit 3); `preset unset` missing `--confirm` (exit 4 / configurator exit 1) & idempotent absent no-op; `haligward-configurator` `q`/`m`/`preset` text sugar & `KnobAddress::Preset` `env_effective`/`set_env`/`unset_env` parity |
| `HW-PRESET-004` | `hw_preset_004_seat_list_and_preset_filter` | `seat list` lexicographical saved seats; `seat list --preset` & `--preset=NAME` exact preset order + `missing_seats`; unknown preset exit 3; active-home binding (no mixed-tier fallback); symlinked `sessions/` -> `path_escape_refused`; corrupt `launch.json` refused; terminal control/BiDi sanitization |
| `HW-PRESET-005` | `hw_preset_005_up_exclusivity_and_preflight` | `--preset` + `SEAT`/`--all`/`--attach` exit 2; `--preset=NAME` parsing; unknown preset exit 3; `--config` divergence refused; missing `launch.json` on seat #2 aborts before seat #1 starts; required attachment failure on seat #2 aborts before seat #1 starts; environment-less interactive seat resolves effective profile; `0641` non-owner-executable provider refused before workspace commit; config & `launch.json` preimage drift refused before dispatch |
| `HW-PRESET-006` | `hw_preset_006_ordered_launch_rollback_and_aggregation` | Ordered per-seat dispatch + `--dry-run`; idempotent `already_running`; exit-1 domain failures (`action:"started",ok:false` & `action:"error",code:"headless_plan_not_found",ok:false`) aggregated with `ok:false` exit 1; malformed/extra-row/missing-outcome replies -> exit 3 `provider_invalid_response`; provider `exit_code:0` cannot override `ok:false`; `--fresh` atomic no-replace `runtime.json` restore on transport error & pre-launch domain refusal while preserving newer runtime state; >1 MiB aggregate compaction with `truncated:true` |
| `HW-PRESET-007` | `hw_preset_007_amended_gate4_ceilings` | Verifies `Ceilings::SPEC` matches `SPEC-028 HW-PRESET-007` (`core<=7,490`, `shell<=11,050`, `lean<=5,200`, `production<=25,800`, `tests<=17,000`, `grand_total<=42,800`) and workspace passes Gate 4 + strip-boundary + core-purity |
