//! `curator-skill-runtime`: the builtin Phase-1 `skill-runtime/v1` provider (`HW-PROV-011`).
#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    curator_shell::skill_runtime::run(std::env::args().nth(1).as_deref())
}
