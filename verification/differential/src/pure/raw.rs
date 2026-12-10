//! Cases for the programs over raw pointers (raw/programs.rs). A case is a line of raw.txt: the
//! program, its arguments, " = " and the expected result. The native side runs the programs
//! through raw/eval.rs, which raw/miri runs under Miri as well. A program whose name starts with
//! ub_ has undefined behaviour by the std docs: it is not run here, and its expected result is ub.
//! raw/check.sh runs the generated Lean on the same lines, raw/miri.py runs Miri on them.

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

/// The line of a case: its words, then its result.
fn line(name: &str, args: &str) -> String {
    let result = if name.starts_with("ub_") {
        "ub".to_string()
    } else {
        let words: Vec<&str> = args.split(' ').collect();
        eval::eval(name, &words).unwrap_or_else(|| panic!("no case: {name} {args}"))
    };
    format!("{name} {args} = {result}")
}

fn case(rng: &mut TestRng) -> String {
    let n = rng.random_range(1..=24usize);
    let vals = draw::bytes(rng, n);
    let h = hex(&vals);
    let (name, args) = match rng.random_range(0..19u32) {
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
        _ => ("alias_read_write", format!("{h} {}", rng.random::<u8>())),
    };
    line(name, &args)
}

/// Writes raw.txt into dir: the cases at the bounds, then count random cases.
pub fn write_raw_cases(dir: &Path, seed: u64, count: usize) {
    panic::set_hook(Box::new(|_| {}));
    fs::create_dir_all(dir).expect("create output directory");
    let mut rng = TestRng::new(seed);
    let mut text = String::new();
    for (name, args) in EDGES {
        let _ = writeln!(text, "{}", line(name, args));
    }
    for _ in 0..count {
        let _ = writeln!(text, "{}", case(&mut rng));
    }
    fs::write(dir.join("raw.txt"), text).expect("write cases");
}
