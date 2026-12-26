//! Source trust decisions for SSHSIG-signed commits and tags
//! (`SPEC-021` `HW-CORE-007`, `SPEC-022` `HW-KNOB-010`; defect `B14`).
//!
//! The cryptographic verification itself happens outside this module; these
//! functions decide admission from its typed results.

use crate::types::{CoreError, Posture, SigAlg, SourceTrustInput};

/// Signature algorithm admission.
///
/// `ssh-ed25519` and `sk-ssh-ed25519` are always admissible. Reserved
/// post-quantum and unknown identifiers close with `signer_alg_unsupported`
/// under every posture (no classical fallback). Unsigned objects are refused
/// with `signer_not_authorized`. Weak classical algorithms are refused under
/// hardened posture only.
pub fn admit_sig_algorithm(posture: Posture, alg: SigAlg) -> Result<(), CoreError> {
    match alg {
        SigAlg::SshEd25519 | SigAlg::SkSshEd25519 => Ok(()),
        SigAlg::ReservedPq | SigAlg::Unknown => Err(CoreError::SignerAlgUnsupported),
        SigAlg::Unsigned => Err(CoreError::SignerNotAuthorized),
        SigAlg::ClassicalWeak => match posture {
            Posture::Hardened => Err(CoreError::SignerAlgUnsupported),
            Posture::Permissive => Ok(()),
        },
    }
}

/// A selected tag must carry a verified signature over an immutable tag object
/// whose target equals the selected commit. Commits pass through unchanged.
pub fn check_tag_commit_binding(
    is_tag: bool,
    tag_verified: bool,
    target_matches_commit: bool,
) -> Result<(), CoreError> {
    if !is_tag {
        Ok(())
    } else if !tag_verified {
        Err(CoreError::SignerNotAuthorized)
    } else if !target_matches_commit {
        Err(CoreError::TagCommitBindingMismatch)
    } else {
        Ok(())
    }
}

fn check_source_allowed(source_allowed: bool) -> Result<(), CoreError> {
    if source_allowed {
        Ok(())
    } else {
        Err(CoreError::SourceNotAllowed)
    }
}

/// Hardened posture requires signers unless an authenticated system-locked waiver
/// is active and signatures are not independently required.
fn signers_required(
    posture: Posture,
    require_signers: bool,
    system_locked_waiver: bool,
) -> bool {
    if matches!(posture, Posture::Hardened) {
        require_signers || !system_locked_waiver
    } else {
        require_signers
    }
}

fn check_signer_configured(signer_configured: bool) -> Result<(), CoreError> {
    if signer_configured {
        Ok(())
    } else {
        Err(CoreError::SourceSignersMissing)
    }
}

fn check_signer_in_allowlist(signer_in_allowlist: bool) -> Result<(), CoreError> {
    if signer_in_allowlist {
        Ok(())
    } else {
        Err(CoreError::SignerNotAuthorized)
    }
}

fn check_signature_verified(sig_verified: bool) -> Result<(), CoreError> {
    if sig_verified {
        Ok(())
    } else {
        Err(CoreError::SignerNotAuthorized)
    }
}

fn check_signed_source(
    posture: Posture,
    signer_configured: bool,
    signer_in_allowlist: bool,
    alg: SigAlg,
    sig_verified: bool,
    is_tag: bool,
    tag_target_matches: bool,
) -> Result<(), CoreError> {
    check_signer_configured(signer_configured)?;
    admit_sig_algorithm(posture, alg)?;
    check_signer_in_allowlist(signer_in_allowlist)?;
    check_signature_verified(sig_verified)?;
    check_tag_commit_binding(is_tag, sig_verified, tag_target_matches)
}

/// Full source trust decision.
///
/// Order: allowed source, then (when signers are required, which hardened
/// posture forces) configured signers, algorithm, allowlist membership,
/// signature verification and tag-to-commit binding. A tag's target chain is
/// checked even when signers are not required.
pub fn evaluate_source_trust(input: SourceTrustInput) -> Result<(), CoreError> {
    check_source_allowed(input.source_allowed)?;
    if signers_required(input.posture, input.require_signers, input.system_locked_waiver) {
        check_signed_source(
            input.posture,
            input.signer_configured,
            input.signer_in_allowlist,
            input.alg,
            input.sig_verified,
            input.is_tag,
            input.tag_target_matches,
        )
    } else {
        check_optional_sig_alg(input.posture, input.alg)?;
        check_unsigned_tag_target(input.is_tag, input.tag_target_matches)
    }
}

/// Even when signers are optional (`Permissive` and `!require_signers`), any
/// supplied signature algorithm MUST still pass `admit_sig_algorithm` so
/// reserved-PQ and unknown algorithms always fail closed.
fn check_optional_sig_alg(posture: Posture, alg: SigAlg) -> Result<(), CoreError> {
    match alg {
        SigAlg::Unsigned => Ok(()),
        _ => admit_sig_algorithm(posture, alg),
    }
}

fn check_unsigned_tag_target(is_tag: bool, tag_target_matches: bool) -> Result<(), CoreError> {
    if is_tag && !tag_target_matches {
        Err(CoreError::TagCommitBindingMismatch)
    } else {
        Ok(())
    }
}
