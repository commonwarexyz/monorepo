//! The tip buffer of the paged writer: `runtime/src/utils/buffer/paged/tip.rs`, cut whole by
//! build.rs and compiled over the real `IoBufMut` and `IoBufs`.
//!
//! A case is one script on one buffer: `Buffer::from`, then operations, each followed by the
//! buffer's state. A panic ends the script.
//!
//! ```text
//!  tip <offset> <seed> <capacity> <page size> ; <op> ; <op> ... = <tokens> ; <tokens> ...
//!  op             call                                    tokens
//!  ap <bytes>     append                                  ok <bool> <state>
//!  ta <bytes>     try_append                              ok none | ok some <offset>, <state>
//!  av <u64>       try_append_value of a u64 (8 bytes)     ok none | ok some <offset>, <state>
//!  dr             drain_full_pages                        ok <drained bytes> <state>
//!  rp <off> <b>   replace                                 ok <state>
//!  pa | sz | ln   partial, size, len                      ok <value> <state>
//!  em | sp | pt   is_empty, tail_spare, parts             ok <value> <state>
//!  gr <n>         allocate_growth(n, tail_spare())        ok <capacity> <length> <state>
//!  pg <n>         allocate_page(page_size, n)             ok <capacity> <length> <state>
//!  rt <n>         retire_tail(IoBufMut::with_capacity(n)) ok <state>
//!  state          st <prefix bytes> <tail bytes> <tail capacity> <len> <offset> <capacity>
//! ```

use super::draw;
use crate::hex;
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::panic::{self, AssertUnwindSafe};

#[allow(dead_code, clippy::all)]
mod cut {
    use crate::hex;
    use bytes::BufMut;
    use commonware_codec::{EncodeSize, Write};
    use commonware_runtime::{IoBufMut, IoBufs};

    /// The chunks of an `IoBufs`. The cut text iterates them with `IoBufs::iter`, which is
    /// private to the runtime crate, so its call resolves to this trait, which lists the same
    /// chunks through the public `chunk_at`.
    trait Chunks {
        fn iter(&self) -> impl Iterator<Item = &[u8]>;
    }

    impl Chunks for IoBufs {
        fn iter(&self) -> impl Iterator<Item = &[u8]> {
            (0..self.chunk_count()).filter_map(|i| self.chunk_at(i))
        }
    }

    /// The bytes of an `IoBufs`, chunk after chunk.
    fn bytes_of(bufs: &IoBufs) -> Vec<u8> {
        let mut out = Vec::new();
        bufs.for_each_chunk(|c| out.extend_from_slice(c));
        out
    }

    include!(concat!(env!("OUT_DIR"), "/tip.rs"));

    impl Buffer {
        /// The state tokens.
        pub(super) fn state(&self) -> String {
            format!(
                "st {} {} {} {} {} {}",
                hex(&bytes_of(&self.prefix)),
                hex(self.tail.as_ref()),
                self.tail.capacity(),
                self.len,
                self.offset,
                self.capacity
            )
        }

        /// One operation: its result tokens before the state.
        pub(super) fn op(&mut self, op: &super::Op) -> String {
            use super::Op;
            match op {
                Op::Append(d) => format!("ok {}", self.append(d)),
                Op::TryAppend(d) => match self.try_append(d) {
                    Some(o) => format!("ok some {o}"),
                    None => "ok none".into(),
                },
                Op::AppendValue(v) => match self.try_append_value(v) {
                    Some(o) => format!("ok some {o}"),
                    None => "ok none".into(),
                },
                Op::Drain => format!("ok {}", hex(&bytes_of(&self.drain_full_pages()))),
                Op::Replace(o, d) => {
                    self.replace(*o, d);
                    "ok".into()
                }
                Op::Partial => format!("ok {}", hex(self.partial())),
                Op::Size => format!("ok {}", self.size()),
                Op::Len => format!("ok {}", self.len()),
                Op::Empty => format!("ok {}", self.is_empty()),
                Op::Spare => format!("ok {}", self.tail_spare()),
                Op::Parts => {
                    let (p, t) = self.parts();
                    format!("ok {} {}", hex(&bytes_of(p)), hex(t))
                }
                Op::Growth(n) => {
                    let b = self.allocate_growth(*n, self.tail_spare());
                    format!("ok {} {}", b.capacity(), b.len())
                }
                Op::Page(n) => {
                    let b = Self::allocate_page(self.page_size, *n);
                    format!("ok {} {}", b.capacity(), b.len())
                }
                Op::Retire(n) => {
                    self.retire_tail(IoBufMut::with_capacity(*n));
                    "ok".into()
                }
            }
        }
    }
}

/// One operation of a script.
pub(super) enum Op {
    Append(Vec<u8>),
    TryAppend(Vec<u8>),
    AppendValue(u64),
    Drain,
    Replace(u64, Vec<u8>),
    Partial,
    Size,
    Len,
    Empty,
    Spare,
    Parts,
    Growth(usize),
    Page(usize),
    Retire(usize),
}

impl Op {
    /// The tokens of the operation.
    fn tokens(&self) -> String {
        match self {
            Self::Append(d) => format!("ap {}", hex(d)),
            Self::TryAppend(d) => format!("ta {}", hex(d)),
            Self::AppendValue(v) => format!("av {v}"),
            Self::Drain => "dr".into(),
            Self::Replace(o, d) => format!("rp {o} {}", hex(d)),
            Self::Partial => "pa".into(),
            Self::Size => "sz".into(),
            Self::Len => "ln".into(),
            Self::Empty => "em".into(),
            Self::Spare => "sp".into(),
            Self::Parts => "pt".into(),
            Self::Growth(n) => format!("gr {n}"),
            Self::Page(n) => format!("pg {n}"),
            Self::Retire(n) => format!("rt {n}"),
        }
    }
}

/// Run one script: the case line.
fn script(offset: u64, seed: &[u8], capacity: usize, page: usize, ops: &[Op]) -> String {
    let mut args = format!("tip {offset} {} {capacity} {page}", hex(seed));
    let made = panic::catch_unwind(|| cut::Buffer::from(offset, seed, capacity, page));
    let mut out = String::new();
    let mut buf = match made {
        Ok(b) => {
            out.push_str(&b.state());
            b
        }
        Err(_) => return format!("{args} = panic"),
    };
    for op in ops {
        args.push_str(" ; ");
        args.push_str(&op.tokens());
        out.push_str(" ; ");
        match panic::catch_unwind(AssertUnwindSafe(|| buf.op(op))) {
            Ok(r) => {
                out.push_str(&r);
                out.push(' ');
                out.push_str(&buf.state());
            }
            Err(_) => {
                out.push_str("panic");
                break;
            }
        }
    }
    format!("{args} = {out}")
}

/// A random script line. Page sizes are small so that appends cross pages and allocations, the
/// capacity is a few pages, and a few inputs break the assertions: page size 0, a capacity
/// that is not page-aligned, a seed of a whole page, offsets at the top of the range.
pub(super) fn case(rng: &mut TestRng) -> String {
    let page = match rng.random_range(0..20u32) {
        0 => 0,
        1..8 => rng.random_range(1..=3usize),
        8..16 => [4, 5, 8][rng.random_range(0..3usize)],
        _ => 16,
    };
    let capacity = match rng.random_range(0..10u32) {
        0 => rng.random_range(0..40usize),
        _ => page * rng.random_range(0..=4usize),
    };
    let seed_len = if page > 0 && rng.random_bool(0.9) {
        rng.random_range(0..page)
    } else {
        page
    };
    let seed = draw::bytes(rng, seed_len);
    let offset = match rng.random_range(0..6u32) {
        0 => u64::MAX - rng.random_range(0..40u64),
        _ => rng.random_range(0..100u64),
    };
    let data = |rng: &mut TestRng| {
        let n = rng.random_range(0..=3 * page.max(1) + 2);
        draw::bytes(rng, n)
    };
    let ops = (0..rng.random_range(1..12usize))
        .map(|_| match rng.random_range(0..29u32) {
            0..6 => Op::Append(data(rng)),
            6..10 => Op::TryAppend(data(rng)),
            26..29 => Op::AppendValue(rng.random()),
            10..13 => Op::Drain,
            13 => {
                let n = rng.random_range(0..=page.max(1));
                Op::Replace(rng.random_range(0..200u64), draw::bytes(rng, n))
            }
            14 => Op::Partial,
            15 => Op::Size,
            16 => Op::Len,
            17 => Op::Empty,
            18 => Op::Spare,
            19 => Op::Parts,
            20 | 21 => Op::Growth(rng.random_range(0..=4 * page.max(1) + 2)),
            22 | 23 => Op::Page(rng.random_range(0..=2usize)),
            _ => Op::Retire(rng.random_range(0..=2 * page.max(1))),
        })
        .collect::<Vec<_>>();
    script(offset, &seed, capacity, page, &ops)
}
