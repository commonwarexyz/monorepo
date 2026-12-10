//! Thirteen programs over the buffer types of `runtime/src/iobuf`, compiled over the real types and
//! compared with the same calls of the generated Lean (`Differential/IoBufCases.lean`).
//!
//! A case is one program on one byte string and two numbers. Each program drops its handles
//! where it says, so a later `try_into_mut` shows whether a release reached the shared count.
//!
//! ```text
//!  iob <program> <bytes> <a> <b> = ok <tokens> | panic
//!  program    calls                                              tokens
//!  0 split    copy_from_slice, split_to(a)                       <head> <rest>
//!  1 shared   copy_from_slice, clone, split_to(a) of the clone,  <head> unique|shared <rest>
//!             drop the first, try_into_mut of the rest
//!  2 across   three chunks cut at a and b, copy_to_bytes(k)      <count> <got> <left>
//!  3 advance  three chunks cut at a and b, advance(k)            <len> <left>
//!  4 coalesce three chunks cut at a and b, coalesce              <bytes>
//!  5 intomut  copy_from_slice, a clone when b is even,           <bytes> <len> <cap>
//!             From<IoBuf> for IoBufMut, drop the clone
//!  6 trymut   copy_from_slice, clone, try_into_mut (shared),     shared|unique, unique|shared
//!             drop the clone, try_into_mut                       <bytes>
//!  7 release  with_capacity, put_slice, freeze, 1 to 4 clones    unique|shared <bytes>
//!             dropped in the order the bits of a give,
//!             try_into_mut of the last
//!  8 tobytes  copy_from_slice, clone, From<IoBuf> for Bytes,     <bytes> unique|shared <bytes>
//!             drop the Bytes, try_into_mut of the clone
//!  9 empties  four chunks, each empty or a part of the bytes by  <count> <len> <bytes>
//!             the bits of a, appended to an empty IoBufs
//! 10 external From<Bytes> for IoBuf over Bytes::from(Vec), clone,   <bytes> unique|shared <bytes>
//!             drop the first, try_into_mut of the clone
//! 11 slice    copy_from_slice, len, slice of min(a, b)..max(a, b)   <len> <slice> <bytes>
//! 12 droplist copy_from_slice, clone, From<IoBuf> for IoBufs, len,  <len> unique|shared <bytes>
//!             drop the list, try_into_mut of the clone
//! ```
//!
//! k is (a + b) mod (len + 2), so some cases ask for one byte more than there is and panic.

use super::draw;
use crate::hex;
use bytes::Buf as _;
use commonware_runtime::{BufMut as _, IoBuf, IoBufMut, IoBufs};
use commonware_utils::TestRng;
use rand::RngExt as _;
use std::panic::{self, AssertUnwindSafe};

/// The bytes of an `IoBufs`, chunk after chunk.
fn bufs_bytes(bufs: &IoBufs) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = bufs.chunk_at(i) {
        out.extend_from_slice(c);
        i += 1;
    }
    out
}

/// `unique <bytes>` when `b` is the only handle of its storage, else `shared <bytes>`.
fn try_mut(b: IoBuf) -> String {
    match b.try_into_mut() {
        Ok(m) => format!("unique {}", hex(m.as_ref())),
        Err(b) => format!("shared {}", hex(b.as_ref())),
    }
}

/// Three chunks of `data`, cut at `a` and `b`.
fn three(data: &[u8], a: usize, b: usize) -> IoBufs {
    let n = data.len();
    let (i, j) = (a.min(n), b.min(n));
    let (i, j) = (i.min(j), i.max(j));
    let mut bufs = IoBufs::from(IoBuf::copy_from_slice(&data[..i]));
    bufs.append(IoBuf::copy_from_slice(&data[i..j]));
    bufs.append(IoBuf::copy_from_slice(&data[j..]));
    bufs
}

/// The tokens of program `p` after `ok`.
fn program(p: u8, data: &[u8], a: usize, b: usize) -> String {
    let k = (a + b) % (data.len() + 2);
    match p {
        0 => {
            let mut x = IoBuf::copy_from_slice(data);
            let y = x.split_to(a);
            format!("{} {}", hex(y.as_ref()), hex(x.as_ref()))
        }
        1 => {
            let x = IoBuf::copy_from_slice(data);
            let mut c = x.clone();
            let y = c.split_to(a);
            drop(x);
            let head = hex(y.as_ref());
            format!("{head} {}", try_mut(c))
        }
        2 => {
            let mut bufs = three(data, a, b);
            let count = bufs.chunk_count();
            let got = bufs.copy_to_bytes(k);
            format!("{count} {} {}", hex(&got), hex(&bufs_bytes(&bufs)))
        }
        3 => {
            let mut bufs = three(data, a, b);
            bufs.advance(k);
            format!("{} {}", bufs.len(), hex(&bufs_bytes(&bufs)))
        }
        4 => hex(three(data, a, b).coalesce().as_ref()),
        5 => {
            let x = IoBuf::copy_from_slice(data);
            let c = (b % 2 == 0).then(|| x.clone());
            let m = IoBufMut::from(x);
            drop(c);
            format!("{} {} {}", hex(m.as_ref()), m.len(), m.capacity())
        }
        6 => {
            let x = IoBuf::copy_from_slice(data);
            let c = x.clone();
            let first = match x.try_into_mut() {
                Ok(m) => format!("unique {}", hex(m.as_ref())),
                Err(x) => {
                    drop(x);
                    "shared".into()
                }
            };
            format!("{first} {}", try_mut(c))
        }
        7 => {
            let mut m = IoBufMut::with_capacity(data.len() + a % 4);
            m.put_slice(data);
            let f = m.freeze();
            let mut held: Vec<IoBuf> = (0..b % 4).map(|_| f.clone()).collect();
            held.push(f);
            let mut bits = a;
            while held.len() > 1 {
                let i = bits % held.len();
                bits /= 2;
                drop(held.remove(i));
            }
            try_mut(held.pop().expect("one handle is left"))
        }
        8 => {
            let x = IoBuf::copy_from_slice(data);
            let c = x.clone();
            let bytes = bytes::Bytes::from(x);
            let seen = hex(&bytes);
            drop(bytes);
            format!("{seen} {}", try_mut(c))
        }
        9 => {
            let n = data.len();
            let mut bufs = IoBufs::default();
            for i in 0..4 {
                let part = &data[(i * n / 4)..((i + 1) * n / 4)];
                let part = if (a >> i) & 1 == 1 { part } else { &[][..] };
                bufs.append(IoBuf::copy_from_slice(part));
            }
            format!(
                "{} {} {}",
                bufs.chunk_count(),
                bufs.len(),
                hex(&bufs_bytes(&bufs))
            )
        }
        10 => {
            let x = IoBuf::from(bytes::Bytes::from(data.to_vec()));
            let c = x.clone();
            let seen = hex(x.as_ref());
            drop(x);
            format!("{seen} {}", try_mut(c))
        }
        11 => {
            let x = IoBuf::copy_from_slice(data);
            let n = x.len();
            let s = x.slice(a.min(b)..a.max(b));
            let t = format!("{n} {} {}", hex(s.as_ref()), hex(x.as_ref()));
            drop(s);
            drop(x);
            t
        }
        _ => {
            let x = IoBuf::copy_from_slice(data);
            let c = x.clone();
            let bufs = IoBufs::from(x);
            let n = bufs.len();
            drop(bufs);
            format!("{n} {}", try_mut(c))
        }
    }
}

/// One random case: `iob <program> <bytes> <a> <b> = <result>`.
pub(super) fn case(rng: &mut TestRng) -> String {
    let p = rng.random_range(0..13u8);
    let len = rng.random_range(0..=24usize);
    let data = draw::bytes(rng, len);
    let a = rng.random_range(0..=len + 2);
    let b = rng.random_range(0..=len + 2);
    let result = panic::catch_unwind(AssertUnwindSafe(|| program(p, &data, a, b)))
        .map(|t| format!("ok {t}"))
        .unwrap_or_else(|_| "panic".into());
    format!("iob {p} {} {a} {b} = {result}", hex(&data))
}
