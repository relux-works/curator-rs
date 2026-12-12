---
name: haligward-configurator
description: Inspect and safely manage Haligward machine configuration.
---

# Haligward Configurator

Start machine administration with `haligward-configurator guide`.
Use `haligward-configurator q 'schema()'` to discover operations and arguments.
Use `haligward-configurator q` for read-only queries and
`haligward-configurator m` for edits. Preview with `--dry-run`.
Destructive operations require `--confirm`, including previews.

Use the operator's normal home and primary config for model changes.
Keep provider and posture changes in separate batches.

```sh
haligward-configurator runtime add-model codex example-model --tiers fast --efforts low,high --dry-run
haligward-configurator runtime remove-model codex example-model --confirm --dry-run
```

Check the proposed configuration and `catalog_toml` before applying.
Remove `--dry-run` to apply. If `catalog_commit_incomplete` occurs, rerun
the same command to complete the update and sync the directory.

For everyday host discovery, use `haligward q 'runtimes()'`.
