use curator_core::*;
use proptest::prelude::*;

// Claim: host bytes are exactly lowercase ASCII letters, digits, `-` and `.`
// (exhaustive over all 256 bytes against std's ASCII classifiers).
#[test]
fn host_bytes_exhaustive() {
    for b in 0u8..=255 {
        let expected = b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.';
        assert_eq!(is_valid_host_byte(b), expected, "{b:#04x}");
    }
}

// Claim: identifier bytes are exactly ASCII alphanumerics, `-`, `_` and `.`
// (exhaustive over all 256 bytes).
#[test]
fn ident_bytes_exhaustive() {
    for b in 0u8..=255 {
        let expected = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        assert_eq!(is_valid_ident_byte(b), expected, "{b:#04x}");
    }
}

// Claim: relative-path bytes are identifier bytes plus `/` (exhaustive), and
// backslash, NUL, `:` and space are always rejected.
#[test]
fn rel_bytes_exhaustive() {
    for b in 0u8..=255 {
        assert_eq!(
            is_valid_rel_byte(b),
            is_valid_ident_byte(b) || b == b'/',
            "{b:#04x}"
        );
    }
    for b in [b'\\', 0u8, b':', b' '] {
        assert!(!is_valid_rel_byte(b), "{b:#04x}");
    }
}

fn core_prefix_match(id: &str, prefix: &str) -> bool {
    let id_b = id.as_bytes();
    let pre_b = prefix.as_bytes();
    prefix_match_boundary(
        u32::try_from(id_b.len()).unwrap_or(u32::MAX),
        u32::try_from(pre_b.len()).unwrap_or(u32::MAX),
        id_b.starts_with(pre_b),
        id_b.get(pre_b.len()) == Some(&b'/'),
    )
}

/// Independent oracle: equality or a whole-segment string prefix.
fn oracle_prefix_match(id: &str, prefix: &str) -> bool {
    id == prefix || id.starts_with(&format!("{prefix}/"))
}

// Claim: segment-aware prefix matching on concrete identifiers: whole segments
// match, a longer segment sharing the bytes (`org/repository`) never does, and
// a longer prefix never matches a shorter id.
#[test]
fn prefix_match_examples() {
    assert!(core_prefix_match(
        "github.com/org/repo",
        "github.com/org/repo"
    ));
    assert!(core_prefix_match(
        "github.com/org/repo/sub",
        "github.com/org/repo"
    ));
    assert!(!core_prefix_match(
        "github.com/org/repository",
        "github.com/org/repo"
    ));
    assert!(!core_prefix_match("github.com/org", "github.com/org/repo"));
    assert!(!core_prefix_match(
        "github.com/other/repo",
        "github.com/org/repo"
    ));
}

// Claim: unequal prefix bytes never match regardless of lengths and slash.
#[test]
fn prefix_match_requires_equal_bytes() {
    for (id_len, prefix_len) in [(4u32, 4u32), (5, 4), (3, 4)] {
        for slash in [false, true] {
            assert!(!prefix_match_boundary(id_len, prefix_len, false, slash));
        }
    }
    assert!(!prefix_match_boundary(5, 4, true, false));
    assert!(!prefix_match_boundary(3, 4, true, true));
}

// Claim: canonical identifiers are 1..=4096 bytes.
#[test]
fn canonical_length_boundaries() {
    assert_eq!(
        validate_canonical_length(0),
        Err(CoreError::InvalidSourceIdentity)
    );
    assert_eq!(validate_canonical_length(1), Ok(()));
    assert_eq!(validate_canonical_length(4096), Ok(()));
    assert_eq!(
        validate_canonical_length(4097),
        Err(CoreError::InvalidSourceIdentity)
    );
    assert_eq!(
        validate_canonical_length(u32::MAX),
        Err(CoreError::InvalidSourceIdentity)
    );
}

// Claim: concrete confinement boundaries: `..` at the root escapes, a child at
// MAX_PATH_DEPTH exceeds, an out-of-range input depth is refused even for `..`,
// absolute and backslash/NUL components are refused before depth changes.
#[test]
fn confinement_step_boundaries() {
    assert_eq!(
        path_confinement_step(0, PathStepKind::DotDot),
        Err(CoreError::PathEscapeRefused)
    );
    assert_eq!(path_confinement_step(1, PathStepKind::DotDot), Ok(0));
    assert_eq!(path_confinement_step(0, PathStepKind::Dot), Ok(0));
    assert_eq!(path_confinement_step(0, PathStepKind::Normal), Ok(1));
    assert_eq!(path_confinement_step(63, PathStepKind::Normal), Ok(64));
    assert_eq!(
        path_confinement_step(64, PathStepKind::Normal),
        Err(CoreError::PathDepthExceeded)
    );
    assert_eq!(path_confinement_step(64, PathStepKind::DotDot), Ok(63));
    assert_eq!(
        path_confinement_step(65, PathStepKind::DotDot),
        Err(CoreError::PathDepthExceeded)
    );
    assert_eq!(
        path_confinement_step(3, PathStepKind::Absolute),
        Err(CoreError::PathEscapeRefused)
    );
    assert_eq!(
        path_confinement_step(3, PathStepKind::ForbiddenByte),
        Err(CoreError::PathInvalidComponent)
    );
}

// Claim: strict RepoRelPath components reject empty, `.`, `..` and
// backslash/NUL components and accept an ordinary one (positive control).
#[test]
fn repo_rel_component_table() {
    assert_eq!(validate_repo_rel_component(3, false, false, false), Ok(()));
    assert_eq!(
        validate_repo_rel_component(0, false, false, false),
        Err(CoreError::PathInvalidComponent)
    );
    assert_eq!(
        validate_repo_rel_component(1, true, false, false),
        Err(CoreError::PathInvalidComponent)
    );
    assert_eq!(
        validate_repo_rel_component(2, false, true, false),
        Err(CoreError::PathEscapeRefused)
    );
    assert_eq!(
        validate_repo_rel_component(4, false, false, true),
        Err(CoreError::PathInvalidComponent)
    );
    // Drive prefixes (`:`), separators (`/`, `\`), and NUL are forbidden component bytes.
    for bad in [b':', b'/', b'\\', 0u8] {
        assert!(!is_valid_component_byte(bad), "{bad}");
    }
    assert!(is_valid_component_byte(b'a'));
    assert!(is_valid_component_byte(b'_'));
}

/// Path components used by the confinement walk generator.
#[derive(Clone, Copy, Debug)]
enum Comp {
    Name,
    Dot,
    DotDot,
    Abs,
    Bad,
}

fn any_comp() -> impl Strategy<Value = Comp> {
    prop_oneof![
        6 => Just(Comp::Name),
        1 => Just(Comp::Dot),
        3 => Just(Comp::DotDot),
        1 => Just(Comp::Abs),
        1 => Just(Comp::Bad),
    ]
}

fn core_walk(comps: &[Comp]) -> Result<u32, CoreError> {
    let mut depth = 0u32;
    for c in comps {
        let step = match c {
            Comp::Name => PathStepKind::Normal,
            Comp::Dot => PathStepKind::Dot,
            Comp::DotDot => PathStepKind::DotDot,
            Comp::Abs => PathStepKind::Absolute,
            Comp::Bad => PathStepKind::ForbiddenByte,
        };
        depth = path_confinement_step(depth, step)?;
    }
    Ok(depth)
}

/// Independent oracle: a lexical stack normalizer.
fn oracle_walk(comps: &[Comp]) -> Result<u32, CoreError> {
    let mut stack: Vec<u8> = Vec::new();
    for c in comps {
        match c {
            Comp::Abs => return Err(CoreError::PathEscapeRefused),
            Comp::Bad => return Err(CoreError::PathInvalidComponent),
            Comp::Dot => {}
            Comp::DotDot => {
                if stack.pop().is_none() {
                    return Err(CoreError::PathEscapeRefused);
                }
            }
            Comp::Name => {
                stack.push(b'n');
                if stack.len() > 64 {
                    return Err(CoreError::PathDepthExceeded);
                }
            }
        }
    }
    Ok(u32::try_from(stack.len()).unwrap_or(u32::MAX))
}

proptest! {
    // Claim: segment-aware prefix matching agrees with the string oracle on
    // generated identifiers over a slash-heavy alphabet.
    #[test]
    fn prefix_match_oracle(id in "[ab/]{0,8}", prefix in "[ab/]{0,6}") {
        prop_assert_eq!(core_prefix_match(&id, &prefix), oracle_prefix_match(&id, &prefix));
    }

    // Claim: folding path_confinement_step agrees with a stack normalizer on
    // arbitrary component sequences (including > 64 nesting).
    #[test]
    fn confinement_walk_oracle(comps in prop::collection::vec(any_comp(), 0..96)) {
        prop_assert_eq!(core_walk(&comps), oracle_walk(&comps));
    }

    // Claim: deep pure-name walks above 64 components are refused.
    #[test]
    fn confinement_depth_cap(n in 65usize..200) {
        let comps = vec![Comp::Name; n];
        prop_assert_eq!(core_walk(&comps), Err(CoreError::PathDepthExceeded));
    }

    // Claim: an in-bound input depth always yields an in-bound output depth,
    // and the step changes the depth by at most one.
    #[test]
    fn confinement_step_bounded(depth in 0u32..=64, comp in any_comp()) {
        let step = match comp {
            Comp::Name => PathStepKind::Normal,
            Comp::Dot => PathStepKind::Dot,
            Comp::DotDot => PathStepKind::DotDot,
            Comp::Abs => PathStepKind::Absolute,
            Comp::Bad => PathStepKind::ForbiddenByte,
        };
        if let Ok(d) = path_confinement_step(depth, step) {
            prop_assert!(d <= MAX_PATH_DEPTH);
            prop_assert!(d.abs_diff(depth) <= 1);
            prop_assert!(!matches!(step, PathStepKind::Absolute | PathStepKind::ForbiddenByte));
        }
    }

    // Claim: any input depth above the bound is refused for every component.
    #[test]
    fn confinement_rejects_out_of_range_depth(depth in 65u32.., comp in any_comp()) {
        let step = match comp {
            Comp::Name => PathStepKind::Normal,
            Comp::Dot => PathStepKind::Dot,
            Comp::DotDot => PathStepKind::DotDot,
            Comp::Abs => PathStepKind::Absolute,
            Comp::Bad => PathStepKind::ForbiddenByte,
        };
        prop_assert_eq!(
            path_confinement_step(depth, step),
            Err(CoreError::PathDepthExceeded)
        );
    }

    // Claim: canonical length validity agrees with the 1..=4096 oracle.
    #[test]
    fn canonical_length_oracle(len in any::<u32>()) {
        prop_assert_eq!(validate_canonical_length(len).is_ok(), (1..=4096).contains(&len));
    }
}
