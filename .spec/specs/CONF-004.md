<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=5 rev_id=rev_caejy6w2eseqchsjtmtmxzmpu4 -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r5` (`rev_caejy6w2eseqchsjtmtmxzmpu4`)
> **Grounded On:** [SPEC-010](./SPEC-010.md)

# CONF-004: Host Harness & Model Availability Registry Conformance Suite (SPEC-010)
## Executable Conformance Vector Suite for SPEC-010 (HW-RUN-001..009)
- Runner Tool: TOOL-001 (go test -race -count=1)
- Vector Paths:
  - internal/config/runtimes_test.go — Schema 5/7/11 acceptance vs frozen schema 1-3 refusal, system-config refusal & non-lockable check, closed fields/tiers/reasoning/credential_store grammar, duplicate model ID & raw alias rejection, atomic file immutability on refusal, EffectiveJSON backwards compatibility for schema 1-3, ClaudeAuth config-equality compatibility.
  - cmd/haligward/runtime_test.go — End-to-end CLI round-trip for runtime set (--enabled, --disabled, --binary, --adapter, --credential-store, repeatable --model, --models-json, --clear-models, --notes, --json), enable, disable, unset, list (--json, --enabled), guide (--json, --all), alias normalization (agy, claude, codex, kimi), zero-config guide behavior, hermetic PATH binary availability detection, credential_store sync with env config & env resolve, schema promotion preserving security posture, and atomic malformed refusals.
  - cmd/haligward/command_help_test.go / cmd/curator/command_help_test.go — TestRegisteredSubcommandHelpNoWrites across all runtime subcommands.
