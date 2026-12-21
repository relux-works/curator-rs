//! Verdict-shaped comparison of an observed result against a vector expectation.
use curator_core::{CoreError, VerdictKind};
use curator_shell::ShellError;
use curator_wire::WireError;
use serde::Deserialize;
use serde_json::Value;

fn default_verdict() -> String {
    "Admit".to_owned()
}

/// Expected verdict of one vector (`Admit` unless stated otherwise).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expect {
    #[serde(default = "default_verdict")]
    pub verdict: String,
    /// Stable wire code; mandatory for `Refuse` and `Close`.
    #[serde(default)]
    pub code: Option<String>,
    /// Optional value the admitting operation must return.
    #[serde(default)]
    pub value: Option<Value>,
}

impl Default for Expect {
    fn default() -> Self {
        Self {
            verdict: default_verdict(),
            code: None,
            value: None,
        }
    }
}

/// What an operation actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: &'static str,
    pub code: Option<String>,
}

impl Outcome {
    pub const fn admit() -> Self {
        Self {
            verdict: "Admit",
            code: None,
        }
    }
}

pub const fn verdict_name(kind: VerdictKind) -> &'static str {
    match kind {
        VerdictKind::Admit => "Admit",
        VerdictKind::Refuse => "Refuse",
        VerdictKind::Close => "Close",
    }
}

/// Anything that can name its verdict and stable code.
pub trait Coded {
    fn verdict(&self) -> &'static str;
    fn code(&self) -> String;
}

impl Coded for WireError {
    fn verdict(&self) -> &'static str {
        verdict_name(self.verdict_kind())
    }
    fn code(&self) -> String {
        WireError::code(self).to_owned()
    }
}

impl Coded for ShellError {
    fn verdict(&self) -> &'static str {
        verdict_name(self.verdict_kind())
    }
    fn code(&self) -> String {
        ShellError::code(self).to_owned()
    }
}

impl Coded for CoreError {
    fn verdict(&self) -> &'static str {
        verdict_name(WireError::from(*self).verdict_kind())
    }
    fn code(&self) -> String {
        WireError::from(*self).code().to_owned()
    }
}

pub fn outcome<T, E: Coded>(result: &Result<T, E>) -> Outcome {
    match result {
        Ok(_) => Outcome::admit(),
        Err(e) => Outcome {
            verdict: e.verdict(),
            code: Some(e.code()),
        },
    }
}

/// Compares verdict and code. A refusal or closure vector without a pinned code is
/// itself malformed: "any error" is not a contract.
pub fn check_outcome(actual: &Outcome, expect: &Expect) -> Result<(), String> {
    if !matches!(expect.verdict.as_str(), "Admit" | "Refuse" | "Close") {
        return Err(format!("vector names unknown verdict {:?}", expect.verdict));
    }
    if expect.verdict != "Admit" && expect.code.is_none() {
        return Err("vector expects Refuse/Close without pinning a code".to_owned());
    }
    if actual.verdict != expect.verdict || (expect.code.is_some() && actual.code != expect.code) {
        return Err(format!(
            "expected {} {:?}, observed {} {:?}",
            expect.verdict, expect.code, actual.verdict, actual.code
        ));
    }
    Ok(())
}

/// Checks `value` only when the vector pins one.
pub fn check_value(actual: &Value, expect: &Expect) -> Result<(), String> {
    match &expect.value {
        Some(want) if want != actual => Err(format!("expected value {want}, observed {actual}")),
        _ => Ok(()),
    }
}

/// Outcome + value check in one step for operations that return a `Value`.
pub fn check_result<E: Coded>(result: &Result<Value, E>, expect: &Expect) -> Result<(), String> {
    check_outcome(&outcome(result), expect)?;
    match result {
        Ok(v) => check_value(v, expect),
        Err(_) => Ok(()),
    }
}

impl Coded for curator_shell::profiles::ProfileError {
    fn verdict(&self) -> &'static str {
        use curator_shell::profiles::ProfileError;
        match self {
            ProfileError::Wire(e) => e.verdict(),
            ProfileError::Core(e) => e.verdict(),
            ProfileError::Shell(e) => e.as_ref().verdict(),
            ProfileError::ConfirmationRequired => "Refuse",
            ProfileError::Io(_) | ProfileError::Invalid(_) | ProfileError::Detail(_) => "Close",
        }
    }
    fn code(&self) -> String {
        use curator_shell::profiles::ProfileError;
        match self {
            ProfileError::Wire(e) => Coded::code(e),
            ProfileError::Core(e) => Coded::code(e),
            ProfileError::Shell(e) => Coded::code(e.as_ref()),
            ProfileError::ConfirmationRequired => "confirmation_required".to_owned(),
            ProfileError::Io(_) | ProfileError::Invalid(_) | ProfileError::Detail(_) => {
                "evidence_unavailable".to_owned()
            }
        }
    }
}
