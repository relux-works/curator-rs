use crate::common::*;
use curator_core::*;
use proptest::prelude::*;

// Claim: closure budgets are inclusive at 256 nodes / 1024 edges and close one
// above either bound.
#[test]
fn closure_budget_boundaries() {
    assert_eq!(check_closure_budget(0, 0), Ok(()));
    assert_eq!(check_closure_budget(256, 1024), Ok(()));
    assert_eq!(
        check_closure_budget(257, 0),
        Err(CoreError::ClosureBudgetExceeded)
    );
    assert_eq!(
        check_closure_budget(0, 1025),
        Err(CoreError::ClosureBudgetExceeded)
    );
    assert_eq!(
        core_error_verdict_kind(CoreError::ClosureBudgetExceeded),
        VerdictKind::Close
    );
}

// Claim: a complete Kahn emission passes; a short (cycle) or overlong
// (bookkeeping fault) emission is refused.
#[test]
fn cycle_detection_examples() {
    assert_eq!(check_cycle_detected(5, 5), Ok(()));
    assert_eq!(check_cycle_detected(0, 0), Ok(()));
    assert_eq!(
        check_cycle_detected(4, 5),
        Err(CoreError::ClosureCycleDetected)
    );
    assert_eq!(
        check_cycle_detected(6, 5),
        Err(CoreError::ClosureCycleDetected)
    );
}

// Claim: only non-root weights are refused (exhaustive 2x2).
#[test]
fn non_root_weights_table() {
    for is_root in BOOLS {
        for declares in BOOLS {
            let r = check_non_root_weights(is_root, declares);
            if declares && !is_root {
                assert_eq!(r, Err(CoreError::NonRootWeightsForbidden));
            } else {
                assert_eq!(r, Ok(()));
            }
        }
    }
}

// Claim: the budget is checked before the same-repo binding; cross-repo members
// carry their own pin; same-repo members must match the root binding.
#[test]
fn member_pin_examples() {
    assert_eq!(admit_member_pin(true, 1, 2, 1, 2, 3, 2), Ok(()));
    assert_eq!(admit_member_pin(false, 1, 2, 7, 9, 3, 2), Ok(()));
    assert_eq!(
        admit_member_pin(true, 1, 2, 1, 3, 3, 2),
        Err(CoreError::SameRepoCommitMismatch)
    );
    assert_eq!(
        admit_member_pin(true, 1, 2, 9, 2, 3, 2),
        Err(CoreError::SameRepoCommitMismatch)
    );
    assert_eq!(
        admit_member_pin(true, 1, 2, 1, 3, 257, 2),
        Err(CoreError::ClosureBudgetExceeded)
    );
}

proptest! {
    // Claim: a same-repo edge is admitted iff both source and commit equal the
    // root binding.
    #[test]
    fn same_repo_edge_oracle(rs in 0u64..4, rc in 0u64..4, es in 0u64..4, ec in 0u64..4) {
        prop_assert_eq!(admit_same_repo_edge(rs, rc, es, ec).is_ok(), rs == es && rc == ec);
    }

    // Claim: an edge equal to the root is always admitted (positive control on
    // the full u64 domain).
    #[test]
    fn same_repo_edge_reflexive(s in any::<u64>(), c in any::<u64>()) {
        prop_assert_eq!(admit_same_repo_edge(s, c, s, c), Ok(()));
    }

    // Claim: the budget passes iff nodes <= 256 and edges <= 1024.
    #[test]
    fn closure_budget_oracle(n in any::<u32>(), e in any::<u32>()) {
        prop_assert_eq!(check_closure_budget(n, e).is_ok(), n <= 256 && e <= 1024);
    }

    // Claim: cycle check passes iff emitted == total.
    #[test]
    fn cycle_oracle(emitted in any::<u32>(), total in any::<u32>()) {
        prop_assert_eq!(check_cycle_detected(emitted, total).is_ok(), emitted == total);
    }

    // Claim: an admitted member pin implies an in-budget closure and, for
    // same-repo members, the inherited root binding.
    #[test]
    fn member_pin_soundness(
        same in any::<bool>(), rs in 0u64..3, rc in 0u64..3, ms in 0u64..3, mc in 0u64..3,
        n in 0u32..512, e in 0u32..2048,
    ) {
        if admit_member_pin(same, rs, rc, ms, mc, n, e).is_ok() {
            prop_assert!(n <= 256 && e <= 1024);
            prop_assert!(!same || (rs == ms && rc == mc));
        }
    }
}
