//! Cases for the programs over raw pointers (raw/programs.rs). A case is a line of raw.txt: the
//! program, its arguments, " = " and the expected result. The native side runs the programs
//! through raw/eval.rs, which raw/miri runs under Miri as well. A program whose name starts with
//! ub_ has undefined behaviour by the std docs: it is not run here, and its expected result is ub.
//! One whose name starts with alias_ breaks an aliasing rule of the std docs, which the model
//! does not have: it is not run here either, and its expected result is that of its defined
//! pair (PAIRS) on the same arguments. raw/check.sh runs the generated Lean on the same lines,
//! raw/miri.py runs Miri on them.

use super::draw;
use crate::hex;
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::{fmt::Write as _, fs, panic, path::Path};

#[allow(clippy::all, unused_unsafe)]
#[path = "../../raw/programs.rs"]
mod programs;

#[path = "../../raw/eval.rs"]
mod eval;

/// Cases at the bounds, before the random ones: an offset to the end and to the start, a vector
/// without capacity, an offset one byte past the end, the smallest allocation.
const EDGES: &[(&str, &str)] = &[
    ("offset_read", "x0102 2"),
    ("offset_read", "x0102 0"),
    ("from_vec", "x01 0 0"),
    ("ub_out_of_bounds", "x01 1"),
    ("zeroed", "1"),
    ("copy_back", "x0a 1"),
];

/// Each alias_ program with its defined pair: the same steps, with every access through the
/// pointer the aliasing rule allows.
const PAIRS: &[(&str, &str)] = &[("alias_read_write", "slice_read_write")];

/// The line of a case: its words, then its result.
fn line(name: &str, args: &str) -> String {
    let words: Vec<&str> = args.split(' ').collect();
    let run =
        |name: &str| eval::eval(name, &words).unwrap_or_else(|| panic!("no case: {name} {args}"));
    let result = if name.starts_with("ub_") {
        "ub".to_string()
    } else if name.starts_with("alias_") {
        let pair = PAIRS
            .iter()
            .find(|(alias, _)| *alias == name)
            .map(|(_, pair)| *pair)
            .unwrap_or_else(|| panic!("{name} has no defined pair"));
        run(pair)
    } else {
        run(name)
    };
    format!("{name} {args} = {result}")
}

/// The number of programs that a case draws from.
const PROGRAMS: u32 = 20;

/// A case of program number kind, below PROGRAMS, on random arguments.
fn case(rng: &mut TestRng, kind: u32) -> String {
    let n = rng.random_range(1..=24usize);
    let vals = draw::bytes(rng, n);
    let h = hex(&vals);
    let (name, args) = match kind {
        0 => ("write_read", h),
        1 => ("offset_read", format!("{h} {}", rng.random_range(0..=n))),
        2 => ("zeroed", n.to_string()),
        3 => ("fill", format!("{h} {}", rng.random::<u8>())),
        4 => (
            "copy_back",
            format!("{h} {}", n + rng.random_range(0..3usize)),
        ),
        5 => ("box_ref", rng.random_range(0..1u64 << 40).to_string()),
        6 => ("ub_use_after_free", h),
        7 => ("ub_double_free", n.to_string()),
        8 => (
            "ub_out_of_bounds",
            format!("{h} {}", rng.random_range(1..=4usize)),
        ),
        9 => ("ub_read_past_end", h),
        10 => ("ub_unwritten_read", n.to_string()),
        11 => (
            "ub_ref_after_free",
            rng.random_range(0..1000u64).to_string(),
        ),
        12 => {
            // A prefix of the bytes in a vector with spare capacity, often an empty one.
            let k = if rng.random_bool(0.4) {
                0
            } else {
                rng.random_range(0..=n)
            };
            (
                "from_vec",
                format!("{h} {k} {}", rng.random_range(0..3usize)),
            )
        }
        13 => ("slice_mut", format!("{h} {}", rng.random::<u8>())),
        14 => ("ub_slice_mut_unwritten", n.to_string()),
        15 => ("ub_wrong_layout", n.to_string()),
        16 => ("aligned_read", rng.random::<u64>().to_string()),
        17 => ("ub_misaligned_read", rng.random::<u64>().to_string()),
        18 => ("slice_read_write", format!("{h} {}", rng.random::<u8>())),
        19 => ("alias_read_write", format!("{h} {}", rng.random::<u8>())),
        _ => panic!("no program {kind}"),
    };
    line(name, &args)
}

/// Writes raw.txt into dir: the cases at the bounds, a case of each program, so that raw/miri.py
/// judges each, then count cases of random programs.
pub fn write_raw_cases(dir: &Path, seed: u64, count: usize) {
    panic::set_hook(Box::new(|_| {}));
    fs::create_dir_all(dir).expect("create output directory");
    let mut rng = TestRng::new(seed);
    let mut text = String::new();
    for (name, args) in EDGES {
        let _ = writeln!(text, "{}", line(name, args));
    }
    for kind in 0..PROGRAMS {
        let _ = writeln!(text, "{}", case(&mut rng, kind));
    }
    for _ in 0..count {
        let kind = rng.random_range(0..PROGRAMS);
        let _ = writeln!(text, "{}", case(&mut rng, kind));
    }
    fs::write(dir.join("raw.txt"), text).expect("write cases");
}
