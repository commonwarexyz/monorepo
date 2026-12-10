//! Compiler callbacks. Extraction runs after macro expansion, before any analysis steals MIR.

use crate::config::{self, CrateConfig};
use rustc_driver::{Callbacks, Compilation};
use rustc_interface::interface::Compiler;
use rustc_middle::ty::TyCtxt;
use rustc_span::def_id::LOCAL_CRATE;
use std::path::PathBuf;

struct Extract {
    targets: std::collections::BTreeMap<String, CrateConfig>,
    out: PathBuf,
    failed: bool,
}

impl Callbacks for Extract {
    fn config(&mut self, config: &mut rustc_interface::interface::Config) {
        let target = config
            .opts
            .crate_name
            .as_ref()
            .is_some_and(|k| self.targets.contains_key(k));
        if target && std::env::var_os("COMMONWARE_DROPS2_WRITE").is_some() {
            config.override_queries = Some(crate::drops_table::override_queries);
        }
    }

    fn after_expansion<'tcx>(&mut self, _: &Compiler, tcx: TyCtxt<'tcx>) -> Compilation {
        let name = tcx.crate_name(LOCAL_CRATE).to_string();
        let Some(cfg) = self.targets.get(&name) else {
            return Compilation::Continue;
        };
        // The first session of the drops check writes rustc's drop elaboration and extracts
        // nothing (drops_table.rs).
        if let Ok(dir) = std::env::var("COMMONWARE_DROPS2_WRITE") {
            if let Err(e) = crate::drops_table::write(tcx, &name, &dir) {
                eprintln!("error: commonware-extractor: {e}");
                self.failed = true;
            }
            return Compilation::Continue;
        }
        let crates: Vec<&str> = self.targets.keys().map(String::as_str).collect();
        let run = crate::fields::check(tcx, &name, &crates)
            .and_then(|()| crate::extract::run(tcx, &name, cfg, &self.out));
        if let Err(e) = run {
            // The error already carries its location. Compilation still continues so the
            // borrow checker reports on the same sources.
            eprintln!("error: commonware-extractor: {e}");
            self.failed = true;
        }
        Compilation::Continue
    }
}

/// Runs rustc with the extraction callbacks and returns the process exit code.
pub fn run(args: &[String]) -> i32 {
    let targets = std::env::var("COMMONWARE_EXTRACT_TARGETS").ok();
    let out = std::env::var("COMMONWARE_EXTRACT_OUT").ok();
    let mut cb = match (targets, out) {
        (Some(t), Some(o)) => {
            let text = std::fs::read_to_string(&t).unwrap_or_else(|e| panic!("read {t}: {e}"));
            let targets = match config::parse(&text) {
                Ok(targets) => targets,
                Err(e) => {
                    eprintln!("error: commonware-extractor: {e}");
                    return 1;
                }
            };
            Extract {
                targets,
                out: PathBuf::from(o),
                failed: false,
            }
        }
        // Without both variables the driver is a plain rustc.
        _ => Extract {
            targets: Default::default(),
            out: PathBuf::new(),
            failed: false,
        },
    };
    // Tags in built MIR change what the MIR lints see: the table session caps the lints of the
    // crates it reads.
    let mut args = args.to_vec();
    let krate = args
        .iter()
        .position(|a| a == "--crate-name")
        .and_then(|i| args.get(i + 1))
        .cloned();
    if std::env::var_os("COMMONWARE_DROPS2_WRITE").is_some()
        && krate.is_some_and(|k| cb.targets.contains_key(&k))
    {
        args.push("--cap-lints=allow".to_string());
    }
    let code =
        rustc_driver::catch_with_exit_code(|| rustc_driver::compiler_entrypoint(&args, &mut cb));
    if cb.failed {
        return 1;
    }
    if code == std::process::ExitCode::SUCCESS {
        0
    } else {
        1
    }
}
