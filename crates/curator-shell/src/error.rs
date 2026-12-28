//! Stable boundary diagnostics; never include config contents or child output.
use curator_core::{CoreError, VerdictKind, core_error_code, core_error_verdict_kind};
use curator_wire::WireError;
use std::io;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ShellError>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorMeta {
    pub field: Option<String>,
    pub allowed_values: Vec<String>,
    pub hint: Option<String>,
    pub provider_code: Option<String>,
}

#[derive(Debug, Error)]
pub enum ShellError {
    #[error("{0}")]
    Wire(#[from] WireError),
    #[error("{}", WireError::from(*.0).code())]
    Core(CoreError),
    #[error("evidence_unavailable")]
    Io(#[from] io::Error),
    #[error("catalog_commit_incomplete")]
    CatalogCommitIncomplete,
    #[error("confirmation_required")]
    ConfirmationRequired,
    #[error("provider_timeout")]
    ProviderTimeout,
    #[error("provider_exec_failed")]
    ProviderExecFailed,
    #[error("provider_not_found")]
    ProviderNotFound,
    #[error("{source}: {detail}")]
    Context {
        source: Box<ShellError>,
        detail: String,
    },
    #[error("{source}")]
    Annotated {
        source: Box<ShellError>,
        meta: Box<ErrorMeta>,
    },
}

impl From<CoreError> for ShellError {
    fn from(value: CoreError) -> Self {
        Self::Core(value)
    }
}

impl From<serde_json::Error> for ShellError {
    fn from(value: serde_json::Error) -> Self {
        Self::Wire(value.into())
    }
}

impl ShellError {
    pub fn with_detail(self, detail: impl Into<String>) -> Self {
        Self::Context {
            source: Box::new(self),
            detail: detail.into(),
        }
    }
    pub fn with_meta(self, meta: ErrorMeta) -> Self {
        Self::Annotated { source: Box::new(self), meta: Box::new(meta) }
    }
    pub fn meta(&self) -> Option<&ErrorMeta> {
        match self {
            Self::Annotated { meta, .. } => Some(meta),
            Self::Context { source, .. } => source.meta(),
            _ => None,
        }
    }
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::CatalogCommitIncomplete => Some("first file updated; re-run the same idempotent command to complete the second file and re-establish durability"),
            Self::Context { detail, .. } => Some(detail.as_str()),
            Self::Annotated { source, .. } => source.detail(),
            _ => None,
        }
    }
    pub fn root_cause(&self) -> &Self {
        match self {
            Self::Context { source, .. } | Self::Annotated { source, .. } => source.root_cause(),
            other => other,
        }
    }
    pub fn core_error(&self) -> CoreError {
        match self {
            Self::Wire(e) => e.core_error(),
            Self::Core(e) => *e,
            Self::CatalogCommitIncomplete | Self::ConfirmationRequired => CoreError::PublicationNotAdmitted,
            Self::Io(_)
            | Self::ProviderTimeout
            | Self::ProviderExecFailed
            | Self::ProviderNotFound => CoreError::EvidenceUnavailable,
            Self::Context { source, .. } | Self::Annotated { source, .. } => source.core_error(),
        }
    }
    pub fn code(&self) -> &'static str {
        match self {
            Self::Wire(e) => e.code(),
            Self::Core(e) => WireError::from(*e).code(),
            Self::Io(_) => "evidence_unavailable",
            Self::CatalogCommitIncomplete => "catalog_commit_incomplete",
            Self::ConfirmationRequired => "confirmation_required",
            Self::ProviderTimeout => "provider_timeout",
            Self::ProviderExecFailed => "provider_exec_failed",
            Self::ProviderNotFound => "provider_not_found",
            Self::Context { source, .. } | Self::Annotated { source, .. } => source.code(),
        }
    }
    pub fn stable_code(&self) -> u16 {
        if matches!(self.root_cause(), Self::CatalogCommitIncomplete) { 0x0106 } else { core_error_code(self.core_error()) }
    }
    pub fn verdict_kind(&self) -> VerdictKind {
        if matches!(self.root_cause(), Self::CatalogCommitIncomplete) { VerdictKind::Refuse } else { core_error_verdict_kind(self.core_error()) }
    }
}
