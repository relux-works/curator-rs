//! Thin Rust `std` shell over `haligward-core` + `haligward-wire`: transactional config engine,
//! hashed gitops repo cache, 4-harness managed-home materializer, fail-closed `providers.*` runner,
//! and shared `agentapi` engine (`SPEC-021`, `SPEC-022`).
#![forbid(unsafe_code)]

pub mod agentapi;
pub mod attachments;
pub mod config_store;
pub mod error;
pub mod fs_safe;
pub mod gitops;
pub mod homes;
pub mod human;
pub mod launch;
pub mod mcp_native;
pub mod profiles;
pub mod providers;
pub mod repo_validate;
pub mod skill_runtime;

pub use error::{Result, ShellError};
pub use agentapi::preset_query;
