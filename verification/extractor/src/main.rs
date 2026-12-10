//! rustc driver that extracts Lean 4 definitions from pre-transform MIR.
//!
//! Use it as RUSTC_WORKSPACE_WRAPPER. Cargo passes the real rustc path as the first argument.
//! COMMONWARE_EXTRACT_TARGETS names targets.toml and COMMONWARE_EXTRACT_OUT the output directory.
//! COMMONWARE_EXTRACT_FIELDS, when set, names fields.toml (fields.rs). A crate that targets.toml
//! does not list compiles unchanged.

#![feature(rustc_private)]

extern crate rustc_abi;
extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_hashes;
extern crate rustc_hir;
extern crate rustc_index;
extern crate rustc_infer;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_mir_transform;
extern crate rustc_session;
extern crate rustc_span;
extern crate rustc_trait_selection;

mod arcs;
mod assemble;
mod await_;
mod borrows;
mod builtin;
mod captures;
mod cells;
mod cfg;
mod config;
mod config_check;
mod coverage;
mod cx;
mod destructs;
mod discards;
mod driver;
mod drops;
mod drops2;
mod drops_gen;
mod drops_table;
mod dump;
mod dynfut;
mod emit;
mod emit_body;
mod emit_expr;
mod emit_fn;
mod emit_place;
mod emit_types;
mod erase;
mod exact;
mod extract;
mod fields;
mod fnptr;
mod fnstate;
mod forward;
mod futcount;
mod gate;
mod guard;
mod ir;
mod lower;
mod names;
mod overlap;
mod peephole;
mod poll;
mod portable;
mod provenance;
mod raw;
mod raw_bytes;
mod raw_cap;
mod raw_rows;
mod select;
mod simplify;
mod split;
mod stats;
mod structure;
mod stubgen;
mod stubs;
mod tls;
mod trust;
mod types;
mod views;
mod visibility;
mod visit;
mod walk;
mod weak;
mod xreqs;

fn main() {
    let mut args: Vec<String> = std::env::args().collect();
    // commonware-extractor --trusted-rules TARGETS [STATS] prints TRUSTED-RULES.md (trust.rs), with
    // the counts of the extraction STATS holds (stats.rs).
    if (args.len() == 3 || args.len() == 4) && args[1] == "--trusted-rules" {
        let read = |p: &String| std::fs::read_to_string(p).map_err(|e| format!("read {p}: {e}"));
        let stats = args
            .get(3)
            .map(read)
            .transpose()
            .map(Option::unwrap_or_default);
        let page = read(&args[2]).and_then(|t| stats.and_then(|s| trust::page(&t, &s)));
        match page {
            Ok(text) => {
                print!("{text}");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("error: commonware-extractor: {e}");
                std::process::exit(1);
            }
        }
    }
    // Under cargo the second argument is the path of the real rustc. Drop it.
    if args.len() > 1
        && std::path::Path::new(&args[1])
            .file_stem()
            .is_some_and(|s| s == "rustc")
    {
        args.remove(1);
    }
    std::process::exit(driver::run(&args));
}
