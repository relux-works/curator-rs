//! Strict, deterministic wire boundaries for SPEC-021 and SPEC-022.
#![forbid(unsafe_code)]
pub mod agentquery;
pub mod catalog_toml;
pub mod config;
pub mod context;
pub mod error;
pub mod ident;
pub mod json_ccj;
pub mod knob;
pub mod plugins;
pub mod providers_wire;
pub mod repo_validate;
pub mod skill;
pub mod sshsig;
pub mod toml;
pub use error::{Result, WireError};
pub use ident::{HarnessRef, PluginId, PresetName, VendorRef};
pub use plugins::{
    CredentialBinding, EffectivePermissions, HarnessPluginEntry, PluginBindingEntry, PluginsConfig,
    RuntimeGuideReport, RuntimeGuideRequest, StructuredAdapter, VendorPluginEntry,
};
pub use providers_wire::{MAX_PRESET_DESCRIPTION_BYTES, MAX_PRESET_SEATS, MAX_PRESETS, PresetEntry, sanitize_display};
