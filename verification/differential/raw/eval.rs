//! One case of raw/programs.rs from its words: the name of a program and its arguments, as a
//! line of raw.txt has them before " = ". `eval` runs the program on them and renders its
//! result as the line has it after: the value, or panic when the program panics. The native side
//! (src/pure/raw.rs) runs it to write the expected results, and raw/miri runs it under Miri.

use super::programs;
use std::{fmt::Write as _, panic};

/// The bytes of a word that `hex` wrote.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let d = s.strip_prefix('x')?;
    if d.len() % 2 != 0 {
        return None;
    }
    (0..d.len() / 2)
        .map(|i| u8::from_str_radix(d.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

/// Bytes as one word: x, then two lowercase hex digits per byte.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(1 + 2 * bytes.len());
    s.push('x');
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn run<T: std::fmt::Display>(f: impl FnOnce() -> T + panic::UnwindSafe) -> String {
    match panic::catch_unwind(f) {
        Ok(v) => v.to_string(),
        Err(_) => "panic".into(),
    }
}

/// The result of the case, or None when its words name no case.
pub fn eval(name: &str, args: &[&str]) -> Option<String> {
    let num = |s: &str| s.parse::<usize>().ok();
    let byte = |s: &str| s.parse::<u8>().ok();
    let word = |s: &str| s.parse::<u64>().ok();
    Some(match (name, args) {
        ("write_read", [h]) => {
            let v = unhex(h)?;
            run(move || programs::write_read(&v))
        }
        ("offset_read", [h, k]) => {
            let (v, k) = (unhex(h)?, num(k)?);
            run(move || programs::offset_read(&v, k))
        }
        ("zeroed", [n]) => {
            let n = num(n)?;
            run(move || programs::zeroed(n))
        }
        ("fill", [h, x]) => {
            let (v, x) = (unhex(h)?, byte(x)?);
            run(move || programs::fill(&v, x))
        }
        ("copy_back", [h, len]) => {
            let v = unhex(h)?;
            let mut out = vec![0u8; num(len)?];
            let r = run(panic::AssertUnwindSafe(|| {
                programs::copy_back(&v, &mut out)
            }));
            format!("{r} {}", hex(&out))
        }
        ("box_ref", [a]) => {
            let a = word(a)?;
            run(move || programs::box_ref(a))
        }
        // A prefix of k bytes in a vector with extra bytes of spare capacity. The capacity is
        // the oracle answer the model's capacity read takes.
        ("from_vec", [h, k, extra]) => {
            let (v, k, extra) = (unhex(h)?, num(k)?, num(extra)?);
            let mut w = Vec::with_capacity(k + extra);
            w.extend_from_slice(v.get(..k)?);
            assert_eq!(
                w.capacity(),
                k + extra,
                "Vec::with_capacity of u8 gives that capacity"
            );
            run(move || programs::from_vec_read(w))
        }
        ("slice_mut", [h, x]) => {
            let (v, x) = (unhex(h)?, byte(x)?);
            run(move || programs::slice_mut(&v, x))
        }
        ("aligned_read", [a]) => {
            let a = word(a)?;
            run(move || programs::aligned_read(a))
        }
        ("alias_read_write", [h, x]) => {
            let (v, x) = (unhex(h)?, byte(x)?);
            run(move || programs::alias_read_write(&v, x))
        }
        ("slice_read_write", [h, x]) => {
            let (v, x) = (unhex(h)?, byte(x)?);
            run(move || programs::slice_read_write(&v, x))
        }
        ("ub_use_after_free", [h]) => {
            let v = unhex(h)?;
            run(move || programs::ub_use_after_free(&v))
        }
        ("ub_double_free", [n]) => {
            let n = num(n)?;
            run(move || programs::ub_double_free(n))
        }
        ("ub_out_of_bounds", [h, e]) => {
            let (v, e) = (unhex(h)?, num(e)?);
            run(move || programs::ub_out_of_bounds(&v, e))
        }
        ("ub_read_past_end", [h]) => {
            let v = unhex(h)?;
            run(move || programs::ub_read_past_end(&v))
        }
        ("ub_unwritten_read", [n]) => {
            let n = num(n)?;
            run(move || programs::ub_unwritten_read(n))
        }
        ("ub_ref_after_free", [a]) => {
            let a = word(a)?;
            run(move || programs::ub_ref_after_free(a))
        }
        ("ub_slice_mut_unwritten", [n]) => {
            let n = num(n)?;
            run(move || programs::ub_slice_mut_unwritten(n))
        }
        ("ub_wrong_layout", [n]) => {
            let n = num(n)?;
            run(move || programs::ub_wrong_layout(n))
        }
        ("ub_misaligned_read", [a]) => {
            let a = word(a)?;
            run(move || programs::ub_misaligned_read(a))
        }
        _ => return None,
    })
}
