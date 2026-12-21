//! Same-repo single-commit closure admission and closure budgets
//! (`SPEC-021` `HW-CORE-006`).

use crate::types::{CoreError, MAX_CLOSURE_EDGES, MAX_CLOSURE_NODES};

/// A relative `requires` edge inherits the root's `(SourceId, ObjectId)`
/// binding: both identities must be equal.
pub fn admit_same_repo_edge(
    root_source_id: u64,
    root_commit_id: u64,
    edge_source_id: u64,
    edge_commit_id: u64,
) -> Result<(), CoreError> {
    if root_source_id == edge_source_id && root_commit_id == edge_commit_id {
        Ok(())
    } else {
        Err(CoreError::SameRepoCommitMismatch)
    }
}

/// Closures above `MAX_CLOSURE_NODES` nodes or `MAX_CLOSURE_EDGES` edges close.
pub fn check_closure_budget(nodes: u32, edges: u32) -> Result<(), CoreError> {
    if nodes > MAX_CLOSURE_NODES || edges > MAX_CLOSURE_EDGES {
        Err(CoreError::ClosureBudgetExceeded)
    } else {
        Ok(())
    }
}

/// Kahn's algorithm emits every node exactly once on an acyclic graph; any
/// other emitted count proves a cycle (or broken bookkeeping) and refuses.
pub fn check_cycle_detected(emitted: u32, total: u32) -> Result<(), CoreError> {
    if emitted == total {
        Ok(())
    } else {
        Err(CoreError::ClosureCycleDetected)
    }
}

/// Only the root member may declare `weights`.
pub fn check_non_root_weights(is_root: bool, declares_weights: bool) -> Result<(), CoreError> {
    if declares_weights && !is_root {
        Err(CoreError::NonRootWeightsForbidden)
    } else {
        Ok(())
    }
}

/// Member pin admission: the closure budget first, then the same-repo binding
/// for relative (same-repo) members. Cross-repo members carry their own pin.
pub fn admit_member_pin(
    same_repo: bool,
    root_src: u64,
    root_commit: u64,
    mem_src: u64,
    mem_commit: u64,
    nodes: u32,
    edges: u32,
) -> Result<(), CoreError> {
    check_closure_budget(nodes, edges)?;
    if same_repo {
        admit_same_repo_edge(root_src, root_commit, mem_src, mem_commit)
    } else {
        Ok(())
    }
}
