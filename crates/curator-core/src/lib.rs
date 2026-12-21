//! Verified Curator protocol core (`SPEC-021`, `SPEC-022`): pure `#![no_std]`,
//! zero-dependency, `#![forbid(unsafe_code)]` kernel extracted to Lean 4.36.0 via Charon + Aeneas.
//!
//! Every function takes and returns `Copy` scalars, closed enums and small
//! structs, and every multi-stage check is a composition of single-purpose
//! `Result` helpers, so Charon/Aeneas extraction stays free of opaque items.
#![no_std]
#![forbid(unsafe_code)]
#![allow(clippy::if_same_then_else)]

pub mod homes_txn;
pub mod ident;
pub mod knob;
pub mod order;
pub mod policy;
pub mod resolve;
pub mod sig;
pub mod skills;
pub mod types;
pub mod verdict;

pub use homes_txn::*;
pub use ident::*;
pub use knob::*;
pub use order::*;
pub use policy::*;
pub use resolve::*;
pub use sig::*;
pub use skills::*;
pub use types::*;
pub use verdict::*;
