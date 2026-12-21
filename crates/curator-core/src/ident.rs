//! Canonical identifier bytes, segment-aware prefix matching and lexical path
//! confinement (`SPEC-021` §3 `SourceId` / `RepoRelPath`).

use crate::types::{CoreError, MAX_CANONICAL_ID_LEN, MAX_PATH_DEPTH, PathStepKind};

/// Canonical host byte: lowercase ASCII letter, digit, `-` or `.`.
pub fn is_valid_host_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.')
}

/// Identifier byte: ASCII letter, digit, `-`, `_` or `.`.
pub fn is_valid_ident_byte(b: u8) -> bool {
    matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.')
}

/// Repository-relative path byte: an identifier byte or the `/` separator.
/// Backslash, NUL, `:` and every non-portable byte are rejected.
pub fn is_valid_rel_byte(b: u8) -> bool {
    is_valid_ident_byte(b) || b == b'/'
}

/// Single `RepoRelPath` component byte: excludes `/`, `\`, `:`, NUL, and all
/// non-portable characters (including Windows drive prefixes like `C:`).
pub fn is_valid_component_byte(b: u8) -> bool {
    is_valid_ident_byte(b)
}

/// Segment-aware prefix match: `prefix` matches `id` only on a whole-segment
/// boundary, so `org/repo` matches `org/repo` and `org/repo/sub` but never
/// `org/repository`.
pub fn prefix_match_boundary(
    id_len: u32,
    prefix_len: u32,
    prefix_bytes_equal: bool,
    next_byte_is_slash: bool,
) -> bool {
    prefix_bytes_equal && (id_len == prefix_len || (id_len > prefix_len && next_byte_is_slash))
}

fn check_component_bytes(has_backslash_or_nul: bool) -> Result<(), CoreError> {
    if has_backslash_or_nul {
        Err(CoreError::PathInvalidComponent)
    } else {
        Ok(())
    }
}

fn check_depth_bound(depth: u32) -> Result<(), CoreError> {
    if depth > MAX_PATH_DEPTH {
        Err(CoreError::PathDepthExceeded)
    } else {
        Ok(())
    }
}

fn step_parent(depth: u32) -> Result<u32, CoreError> {
    if depth == 0 {
        Err(CoreError::PathEscapeRefused)
    } else {
        Ok(depth - 1)
    }
}

fn step_child(depth: u32) -> Result<u32, CoreError> {
    if depth >= MAX_PATH_DEPTH {
        Err(CoreError::PathDepthExceeded)
    } else {
        Ok(depth + 1)
    }
}

/// One lexical confinement step over a typed `PathStepKind`.
///
/// Refuses absolute components and `..` at the root (`path_escape_refused`),
/// components with a backslash or NUL (`path_invalid_component`), and depth
/// above `MAX_PATH_DEPTH` (`path_depth_exceeded`). `.` keeps the depth, `..`
/// decrements it, any normal component increments it. Whenever the input depth
/// is within bounds, so is the output depth.
pub fn path_confinement_step(depth: u32, step: PathStepKind) -> Result<u32, CoreError> {
    check_depth_bound(depth)?;
    match step {
        PathStepKind::Absolute => Err(CoreError::PathEscapeRefused),
        PathStepKind::ForbiddenByte => Err(CoreError::PathInvalidComponent),
        PathStepKind::DotDot => step_parent(depth),
        PathStepKind::Dot => Ok(depth),
        PathStepKind::Normal => step_child(depth),
    }
}

/// Strict `RepoRelPath` component: non-empty, not `.` or `..`, no forbidden
/// byte (`\`, `/`, `:`, or NUL).
pub fn validate_repo_rel_component(
    len: u32,
    is_dot: bool,
    is_dotdot: bool,
    has_forbidden_byte: bool,
) -> Result<(), CoreError> {
    check_component_bytes(has_forbidden_byte)?;
    if len == 0 || is_dot {
        Err(CoreError::PathInvalidComponent)
    } else if is_dotdot {
        Err(CoreError::PathEscapeRefused)
    } else {
        Ok(())
    }
}

/// Canonical identifiers are non-empty and at most `MAX_CANONICAL_ID_LEN` bytes.
pub fn validate_canonical_length(len: u32) -> Result<(), CoreError> {
    match len {
        1..=MAX_CANONICAL_ID_LEN => Ok(()),
        _ => Err(CoreError::InvalidSourceIdentity),
    }
}
