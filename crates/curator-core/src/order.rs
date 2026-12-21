//! Weight-primary `EmittedOrder` comparison and CCJ-1 integer bounds
//! (`SPEC-021` `HW-CORE-006`).
//!
//! Members are first placed in Kahn topological order (`topo` index), then
//! stably sorted by weight in the direction implied by `(winner, placement)`.
//! Differing weights may reorder dependents ahead of dependencies; equal
//! weights keep dependency-first topological order.

use crate::types::{
    CoreError, MAX_CCJ_SAFE_INT, MIN_CCJ_SAFE_INT, OrderCmp, PlacementRule, WinnerRule,
};

/// Weights are emitted ascending exactly when the winner is placed last and
/// wins by higher weight, or is placed first and wins by lower weight.
pub fn emitted_ascending(winner: WinnerRule, placement: PlacementRule) -> bool {
    matches!(
        (winner, placement),
        (WinnerRule::HigherWeight, PlacementRule::WinnerLast)
            | (WinnerRule::LowerWeight, PlacementRule::WinnerFirst)
    )
}

fn order_from_flags(less: bool, greater: bool) -> OrderCmp {
    if less {
        OrderCmp::Less
    } else if greater {
        OrderCmp::Greater
    } else {
        OrderCmp::Equal
    }
}

/// Three-way comparison of two `i64` values.
pub fn cmp_i64(a: i64, b: i64) -> OrderCmp {
    order_from_flags(a < b, a > b)
}

/// Three-way comparison of two `u32` values.
pub fn cmp_u32(a: u32, b: u32) -> OrderCmp {
    order_from_flags(a < b, a > b)
}

/// Reverses a three-way comparison result.
pub fn reverse_order(c: OrderCmp) -> OrderCmp {
    match c {
        OrderCmp::Less => OrderCmp::Greater,
        OrderCmp::Equal => OrderCmp::Equal,
        OrderCmp::Greater => OrderCmp::Less,
    }
}

/// Emitted-order comparison of member `a` against member `b`.
///
/// Different weights compare in the `emitted_ascending` direction; equal
/// weights compare by topological index ascending.
pub fn compare_emitted_members(
    weight_a: i64,
    topo_a: u32,
    weight_b: i64,
    topo_b: u32,
    winner: WinnerRule,
    placement: PlacementRule,
) -> OrderCmp {
    if weight_a == weight_b {
        cmp_u32(topo_a, topo_b)
    } else if emitted_ascending(winner, placement) {
        cmp_i64(weight_a, weight_b)
    } else {
        cmp_i64(weight_b, weight_a)
    }
}

/// CCJ-1 integers are limited to the interoperable range `±(2^53 - 1)`.
pub fn check_ccj_int_bounds(val: i64) -> Result<(), CoreError> {
    match val {
        MIN_CCJ_SAFE_INT..=MAX_CCJ_SAFE_INT => Ok(()),
        _ => Err(CoreError::CcjNumberOutOfBounds),
    }
}
