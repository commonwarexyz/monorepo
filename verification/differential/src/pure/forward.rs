//! Cases for functions that call a `&self` method through the impl of a trait for `&mut T`
//! (extractor/src/forward.rs). They go to their own file, which the Lean side reads with
//! `Commonware/Differential/Forward.lean`.

use super::{draw, replay};
use crate::hex;
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::{fmt::Write as _, fs, panic, path::Path};

/// A random replay buffer state that the reader can reach, and a request, with page sizes small
/// enough that copies cross pages and buffers. The position is inside the front buffer, every
/// page holds a byte, and `remaining` is at most what the buffers hold after it, so the copy
/// loop of the reader ends. Some buffers are one byte short, which both sides must report as
/// a panic.
fn replay_case(rng: &mut TestRng) -> String {
    let page_size = rng.random_range(1..=6usize);
    let physical = page_size + rng.random_range(0..=3usize);
    let mut bufs = Vec::new();
    let mut pages = Vec::new();
    for _ in 0..rng.random_range(0..=3usize) {
        let num_pages = rng.random_range(1..=3usize);
        let last = rng.random_range(1..=page_size);
        let full = (num_pages - 1) * physical + last;
        let len = if rng.random_range(0..8u32) == 0 {
            full - 1
        } else {
            full
        };
        pages.push((num_pages, last));
        bufs.push((draw::bytes(rng, len), num_pages, last));
    }
    let page_len =
        |num_pages: usize, last: usize, i: usize| if i + 1 == num_pages { last } else { page_size };
    let (current_page, offset_in_page) = match pages.first() {
        Some(&(n, last)) => {
            let p = rng.random_range(0..n);
            (p, rng.random_range(0..page_len(n, last, p)))
        }
        None => (0, 0),
    };
    let held: usize = pages
        .iter()
        .map(|&(n, last)| (n - 1) * page_size + last)
        .sum();
    let behind = current_page * page_size + offset_in_page;
    let actual = held - behind;
    let remaining = if rng.random_range(0..4u32) == 0 {
        rng.random_range(0..=actual)
    } else {
        actual
    };
    let len = rng.random_range(0..=remaining + 2);
    let spec = if bufs.is_empty() {
        "-".to_string()
    } else {
        bufs.iter()
            .map(|(b, n, l)| format!("{}:{n}:{l}", hex(b)))
            .collect::<Vec<_>>()
            .join(",")
    };
    let result = replay::try_copy_to_slice(
        physical,
        page_size,
        &bufs,
        current_page,
        offset_in_page,
        remaining,
        len,
    );
    format!(
        "replay_try_copy_to_slice {physical} {page_size} {spec} {current_page} {offset_in_page} {remaining} {len} = {result}"
    )
}

/// A push script on a new replay buffer: pushes of buffers with logical byte counts near the
/// top of the range, offsets set in the current page, and clears.
fn push_case(rng: &mut TestRng) -> String {
    let page_size = rng.random_range(1..=6usize);
    let physical = page_size + rng.random_range(0..=3usize);
    let mut ops = Vec::new();
    let mut toks = Vec::new();
    for _ in 0..rng.random_range(1..=6usize) {
        match rng.random_range(0..6u32) {
            0 => {
                ops.push(replay::PushOp::Clear);
                toks.push("c".to_string());
            }
            1 => {
                let o = rng.random_range(0..=page_size);
                ops.push(replay::PushOp::Offset(o));
                toks.push(format!("o:{o}"));
            }
            _ => {
                let n = rng.random_range(1..=3usize);
                let l = rng.random_range(1..=page_size);
                let b = draw::bytes(rng, (n - 1) * physical + l);
                let logical = match rng.random_range(0..5u32) {
                    0 => usize::MAX - rng.random_range(0..3usize),
                    1 => rng.random_range(0..3usize),
                    _ => (n - 1) * page_size + l,
                };
                toks.push(format!("p:{}:{n}:{l}:{logical}", hex(&b)));
                ops.push(replay::PushOp::Push(b, n, l, logical));
            }
        }
    }
    let result = replay::push_script(physical, page_size, &ops);
    format!(
        "replay_push {physical} {page_size} {} = {result}",
        toks.join(",")
    )
}

/// Writes `forward.txt` into `dir` with `count` cases per function.
pub fn write_forward_cases(dir: &Path, seed: u64, count: usize) {
    panic::set_hook(Box::new(|_| {}));
    fs::create_dir_all(dir).expect("create output directory");
    let mut rng = TestRng::new(seed);
    let mut text = String::new();
    for _ in 0..count {
        let _ = writeln!(text, "{}", replay_case(&mut rng));
        let _ = writeln!(text, "{}", push_case(&mut rng));
    }
    fs::write(dir.join("forward.txt"), text).expect("write cases");
}
