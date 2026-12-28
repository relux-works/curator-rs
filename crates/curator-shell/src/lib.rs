//! Thin Rust `std` shell over `curator-core` + `curator-wire`: transactional config engine,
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
pub mod services;
pub mod skill_runtime;

pub use error::{ErrorMeta, Result, ShellError};
pub use agentapi::{PLUGIN_HELP, SERVICE_HELP, is_plugin_help, is_service_help, plugin_query, preset_query, service_query};
