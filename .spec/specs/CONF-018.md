<!-- axiloom-spec-sync: key=CONF-018 type=conformance state=accepted rev_no=9 rev_id=rev_724zfg6jrsrudmulsoqdlviiue -->

> **Key:** `CONF-018` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r9` (`rev_724zfg6jrsrudmulsoqdlviiue`)
> **Grounded On:** [SPEC-027](./SPEC-027.md)

# CONF-018: Executable Conformance Suite for `SPEC-027` (`HW-VREPO-001..008`)

## 1. Scope
Executable Rust conformance suite verifying `SPEC-027` (`HW-VREPO-001..008`) via `TOOL-006` (`rust-test 0.2.4` offloaded to the secondary build host) and real-binary CLI smoke tests.

## 2. Suite Inventory
- `crates/haligward-shell/tests/validate_repo.rs` (`15` integration & real-binary CLI tests covering `HW-VREPO-001..005`):
  - `renders_aliases_and_both_pins_from_a_linked_checkout`
  - `filesystem_refuses_links_special_entries_and_artifacts`
  - `filesystem_limits_size_and_depth`
  - `validates_all_modules_and_catalog_parity`
  - `rejects_bad_catalogs_and_strict_json_in_all_three_inputs`
  - `checks_dependency_sources_pins_keys_and_directories`
  - `guards_cycles_and_checks_weight_diagnostics`
  - `root_weight_overrides_conflicting_transitive_weights`
  - `validates_skill_installer_parity_and_consumer_filters`
  - `bounds_retained_diagnostics_and_rejects_bad_catalog_identity`
  - `enforces_inclusive_targets_and_exclusive_hard_caps`
  - `scans_portability_rules_and_never_echoes_matched_secrets`
  - `cli_contract_accepts_both_formats_without_home`
  - `cli_contract_distinguishes_usage_and_unavailable`
  - `cli_contract_validates_exits_traversal_and_home_free`
- `crates/haligward-shell/src/config_store.rs` (`b10_hardened_posture_refuses_system_env_override_before_opening`) covering `HW-VREPO-006`.
- `crates/haligward-shell/src/profiles.rs` (`profiles::tests::publication_linear_commit_and_dual_side_journal_recovery`) covering `HW-VREPO-007` (pre-loop drift, mid-loop rollback, post-rename pre-journal-commit rollback, post-journal-commit forward cleanup, indeterminate `sync_dir` interval, linear witness consumption order).
- `crates/haligward-conformance/tests/conf015.rs` (`conf015_gate4_amended_ceilings_and_strip_boundary`, `conf015_control_parity_ceilings_detect_overflow`) & `conf013.rs` (`gate4_owned_loc_ceiling_and_strip_boundary`, `gate4_control_ceilings_detect_overflow`) covering `HW-VREPO-008`.
