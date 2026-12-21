//! Property and exhaustive unit test suite for `haligward-core`.
//!
//! Every test states the claim it proves in a comment. Exhaustive tables cover
//! closed enum and boolean domains completely; `proptest` covers integer
//! domains and compositions against independent oracles.
#![forbid(unsafe_code)]

#[cfg(test)]
mod common;
#[cfg(test)]
mod homes_txn_tests;
#[cfg(test)]
mod ident_tests;
#[cfg(test)]
mod knob_tests;
#[cfg(test)]
mod order_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod resolve_tests;
#[cfg(test)]
mod sig_tests;
#[cfg(test)]
mod skills_tests;
#[cfg(test)]
mod verdict_tests;
