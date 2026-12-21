use crate::common::*;
use core::cmp::{Ordering, Reverse};
use curator_core::*;
use proptest::prelude::*;

fn to_ordering(c: OrderCmp) -> Ordering {
    match c {
        OrderCmp::Less => Ordering::Less,
        OrderCmp::Equal => Ordering::Equal,
        OrderCmp::Greater => Ordering::Greater,
    }
}

/// Sorts `(weight, topo)` members with the core comparator.
fn core_sort(members: &[(i64, u32)], w: WinnerRule, p: PlacementRule) -> Vec<(i64, u32)> {
    let mut v = members.to_vec();
    v.sort_by(|a, b| to_ordering(compare_emitted_members(a.0, a.1, b.0, b.1, w, p)));
    v
}

/// Independent oracle (HW-CORE-006): start from topological order, then a
/// stable sort by weight in the `(winner, placement)` direction.
fn oracle_sort(members: &[(i64, u32)], w: WinnerRule, p: PlacementRule) -> Vec<(i64, u32)> {
    let mut v = members.to_vec();
    v.sort_by_key(|m| m.1);
    let ascending = matches!(
        (w, p),
        (WinnerRule::HigherWeight, PlacementRule::WinnerLast)
            | (WinnerRule::LowerWeight, PlacementRule::WinnerFirst)
    );
    if ascending {
        v.sort_by_key(|m| m.0);
    } else {
        v.sort_by_key(|m| Reverse(m.0));
    }
    v
}

// Claim: emitted_ascending, exhaustive 2x2: ascending iff the winner by higher
// weight is placed last or the winner by lower weight is placed first.
#[test]
fn emitted_ascending_table() {
    assert!(emitted_ascending(
        WinnerRule::HigherWeight,
        PlacementRule::WinnerLast
    ));
    assert!(emitted_ascending(
        WinnerRule::LowerWeight,
        PlacementRule::WinnerFirst
    ));
    assert!(!emitted_ascending(
        WinnerRule::HigherWeight,
        PlacementRule::WinnerFirst
    ));
    assert!(!emitted_ascending(
        WinnerRule::LowerWeight,
        PlacementRule::WinnerLast
    ));
}

// Claim (HW-CORE-006): a lighter dependent (topo 1) is emitted before its
// heavier dependency (topo 0) under higher-weight-wins-last, while equal
// weights keep dependency-first order under every rule pair.
#[test]
fn weight_primary_and_equal_weight_topo() {
    let (hw, wl) = (WinnerRule::HigherWeight, PlacementRule::WinnerLast);
    assert_eq!(
        compare_emitted_members(10, 0, 5, 1, hw, wl),
        OrderCmp::Greater
    );
    assert_eq!(compare_emitted_members(5, 1, 10, 0, hw, wl), OrderCmp::Less);
    for w in WINNERS {
        for p in PLACEMENTS {
            assert_eq!(compare_emitted_members(7, 0, 7, 1, w, p), OrderCmp::Less);
            assert_eq!(compare_emitted_members(7, 1, 7, 0, w, p), OrderCmp::Greater);
            assert_eq!(compare_emitted_members(7, 3, 7, 3, w, p), OrderCmp::Equal);
        }
    }
}

// Claim: the three-way comparators and their reversal are correct on extremes.
#[test]
fn three_way_helpers() {
    assert_eq!(cmp_i64(i64::MIN, i64::MAX), OrderCmp::Less);
    assert_eq!(cmp_i64(i64::MAX, i64::MIN), OrderCmp::Greater);
    assert_eq!(cmp_i64(-1, -1), OrderCmp::Equal);
    assert_eq!(cmp_u32(0, u32::MAX), OrderCmp::Less);
    assert_eq!(reverse_order(OrderCmp::Less), OrderCmp::Greater);
    assert_eq!(reverse_order(OrderCmp::Equal), OrderCmp::Equal);
    assert_eq!(reverse_order(OrderCmp::Greater), OrderCmp::Less);
}

// Claim: CCJ-1 integers are accepted exactly within ±(2^53 - 1).
#[test]
fn ccj_bounds() {
    let max = (1i64 << 53) - 1;
    assert_eq!(check_ccj_int_bounds(0), Ok(()));
    assert_eq!(check_ccj_int_bounds(max), Ok(()));
    assert_eq!(check_ccj_int_bounds(-max), Ok(()));
    for v in [max + 1, -max - 1, i64::MAX, i64::MIN] {
        assert_eq!(
            check_ccj_int_bounds(v),
            Err(CoreError::CcjNumberOutOfBounds),
            "{v}"
        );
    }
}

fn members() -> impl Strategy<Value = Vec<(i64, u32)>> {
    prop::collection::vec(-3i64..=3, 0..24).prop_map(|ws| {
        ws.into_iter()
            .enumerate()
            .map(|(i, w)| (w, u32::try_from(i).unwrap_or(u32::MAX)))
            .collect()
    })
}

proptest! {
    // Claim (HW-CORE-006): sorting with the core comparator equals the
    // topo-then-stable-weight-sort oracle for every rule pair, with many ties.
    #[test]
    fn emitted_order_matches_oracle(m in members(), w in any_winner(), p in any_placement()) {
        prop_assert_eq!(core_sort(&m, w, p), oracle_sort(&m, w, p));
    }

    // Claim: the emitted order is invariant under input permutation.
    #[test]
    fn emitted_order_permutation_invariant(
        m in members().prop_flat_map(|v| (Just(v.clone()), Just(v).prop_shuffle())),
        w in any_winner(),
        p in any_placement(),
    ) {
        prop_assert_eq!(core_sort(&m.0, w, p), core_sort(&m.1, w, p));
    }

    // Claim: the comparator is antisymmetric and reflexive.
    #[test]
    fn comparator_antisymmetric(
        wa in any::<i64>(), ta in any::<u32>(), wb in any::<i64>(), tb in any::<u32>(),
        w in any_winner(), p in any_placement(),
    ) {
        prop_assert_eq!(
            compare_emitted_members(wa, ta, wb, tb, w, p),
            reverse_order(compare_emitted_members(wb, tb, wa, ta, w, p))
        );
        prop_assert_eq!(compare_emitted_members(wa, ta, wa, ta, w, p), OrderCmp::Equal);
    }

    // Claim: the comparator is transitive on small domains with ties.
    #[test]
    fn comparator_transitive(
        a in (-2i64..=2, 0u32..4), b in (-2i64..=2, 0u32..4), c in (-2i64..=2, 0u32..4),
        w in any_winner(), p in any_placement(),
    ) {
        let ab = compare_emitted_members(a.0, a.1, b.0, b.1, w, p);
        let bc = compare_emitted_members(b.0, b.1, c.0, c.1, w, p);
        let ac = compare_emitted_members(a.0, a.1, c.0, c.1, w, p);
        if ab == OrderCmp::Less && bc == OrderCmp::Less {
            prop_assert_eq!(ac, OrderCmp::Less);
        }
    }

    // Claim: switching both winner and placement keeps the direction; flipping
    // exactly one reverses it for different weights.
    #[test]
    fn rule_flip_symmetry(wa in any::<i64>(), wb in any::<i64>(), ta in any::<u32>(), tb in any::<u32>()) {
        prop_assume!(wa != wb);
        let base = compare_emitted_members(wa, ta, wb, tb, WinnerRule::HigherWeight, PlacementRule::WinnerLast);
        let both = compare_emitted_members(wa, ta, wb, tb, WinnerRule::LowerWeight, PlacementRule::WinnerFirst);
        let one = compare_emitted_members(wa, ta, wb, tb, WinnerRule::LowerWeight, PlacementRule::WinnerLast);
        prop_assert_eq!(base, both);
        prop_assert_eq!(base, reverse_order(one));
    }

    // Claim: CCJ bounds agree with the ±(2^53 - 1) oracle on all i64.
    #[test]
    fn ccj_bounds_oracle(v in any::<i64>()) {
        let max = (1i64 << 53) - 1;
        prop_assert_eq!(check_ccj_int_bounds(v).is_ok(), (-max..=max).contains(&v));
    }
}
