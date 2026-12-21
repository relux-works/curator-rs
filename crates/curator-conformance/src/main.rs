//! `curator-conformance`: runs every `CONF-013` gate and prints tagged
//! `VECTOR` / `SUMMARY` lines. Exit code 0 only when no vector failed.
//!
//! `curator-conformance probe <mode> <root>` is an internal child-process mode used
//! by the environment-override vectors; it is not part of any Curator product binary.
#![forbid(unsafe_code)]

use curator_conformance::{Ctx, probe, run_all};
use std::{path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, mode, root] if cmd == "probe" => {
            ExitCode::from(u8::try_from(probe::main(mode, Path::new(root))).unwrap_or(2))
        }
        [] | [_] if args.first().is_none_or(|a| a == "run") => {
            let ctx = Ctx::discover();
            let report = run_all(&ctx);
            for line in report.render() {
                println!("{line}");
            }
            if report.failed() == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        _ => {
            eprintln!(
                "usage: curator-conformance [run]\n\
                 env: CURATOR_VECTORS_DIR, CURATOR_GO_CONFIGURATOR_BIN, CURATOR_RUST_CONFIGURATOR_BIN, CURATOR_CLONED_CONFIG_PATH"
            );
            ExitCode::from(2)
        }
    }
}
