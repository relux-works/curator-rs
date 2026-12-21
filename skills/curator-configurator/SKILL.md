---
name: curator-configurator
description: Inspect and safely manage Curator machine configuration.
---

# Curator Configurator

Start machine administration with `curator-configurator guide`.
Use `curator-configurator q 'schema()'` to discover operations and arguments.
Use `curator-configurator q` for read-only queries and
`curator-configurator m` for edits. Preview with `--dry-run`.
Destructive operations require `--confirm`, including previews.

Use the operator's normal home and primary config for model changes.
Keep provider and posture changes in separate batches.

```sh
curator-configurator runtime add-model codex example-model --tiers fast --efforts low,high --dry-run
curator-configurator runtime remove-model codex example-model --confirm --dry-run
```

Check the proposed configuration and `catalog_toml` before applying.
Remove `--dry-run` to apply. If `catalog_commit_incomplete` occurs, rerun
the same command to complete the update and sync the directory.

For everyday host discovery, use `curator q 'runtimes()'`.
