//! Conversions, clones and defaults of runtime, journal and utils types: `From` between `u64`
//! and `VecU64`, `From` of a runtime error into a journal error, `Widen` of a `NonZeroU16`,
//! `ReadOptions::default`, and `Clone` of a runtime error, a blob layout and a blob version.

use super::errors;
use commonware_runtime::{BlobLayout, BlobVersion, Error, ReadOptions};
use commonware_storage::journal;
use commonware_utils::{Widen as _, sequence::VecU64};
use std::{num::NonZeroU16, sync::Arc};

/// The digits of a `Debug` text, for types whose field is private.
fn digits(t: &str) -> String {
    t.chars().filter(char::is_ascii_digit).collect()
}

/// `VecU64::from(v)`, then `u64::from` of it.
pub(super) fn vec_u64_from(v: u64) -> String {
    format!("ok {}", u64::from(VecU64::from(v)))
}

/// `widen` of a nonzero `u16` into a `u64` and a `usize`.
pub(super) fn widen(v: u16) -> String {
    let nz = NonZeroU16::new(v).expect("nonzero case");
    let a: u64 = nz.widen();
    let b: usize = nz.widen();
    format!("ok {a} {b}")
}

/// The bits of `ReadOptions::default()`.
pub(super) fn read_options_default() -> String {
    format!("ok {}", digits(&format!("{:?}", ReadOptions::default())))
}

/// The layout with the given index.
#[allow(deprecated)]
const fn layout(x: u16) -> BlobLayout {
    if x % 2 == 0 {
        BlobLayout::V0
    } else {
        BlobLayout::V1
    }
}

/// The index of a layout.
#[allow(deprecated)]
const fn layout_index(l: &BlobLayout) -> u8 {
    match l {
        BlobLayout::V0 => 0,
        BlobLayout::V1 => 1,
    }
}

/// The runtime error with index `k` in declaration order, its strings and numbers from the
/// arguments.
fn runtime_error(k: u8, a: &str, b: &str, c: &str, x: u16, y: u16, z: u16) -> Error {
    let io = || Arc::new(std::io::Error::other("injected"));
    let (a, b, c) = (a.to_string(), b.to_string(), c.to_string());
    match k {
        0 => Error::Exited,
        1 => Error::Closed,
        2 => Error::Aborted,
        3 => Error::Timeout,
        4 => Error::BindFailed,
        5 => Error::ConnectionFailed,
        6 => Error::WriteFailed,
        7 => Error::ReadFailed,
        8 => Error::SendFailed,
        9 => Error::RecvFailed,
        10 => Error::ResolveFailed(a),
        11 => Error::PartitionNameInvalid(a),
        12 => Error::PartitionCreationFailed(a),
        13 => Error::PartitionMissing(a),
        14 => Error::PartitionCorrupt(a),
        15 => Error::BlobAlreadyOpen(a, b),
        16 => Error::BlobOpenFailed(a, b, io()),
        17 => Error::BlobMissing(a, b),
        18 => Error::BlobResizeFailed(a, b, io()),
        19 => Error::BlobSyncFailed(a, b, io()),
        20 => Error::BlobInsufficientLength,
        21 => Error::BlobCorrupt(a, b, c),
        22 => Error::BlobLayoutMismatch {
            expected: layout(x)..=layout(y),
            found: layout(z),
        },
        23 => Error::BlobVersionMismatch {
            expected: BlobVersion::new(x)..=BlobVersion::new(y),
            found: BlobVersion::new(z),
        },
        24 => Error::InvalidChecksum,
        25 => Error::OffsetOverflow,
        _ => Error::Io(io()),
    }
}

/// The payload of a layout or version mismatch, which `errors::runtime` leaves out.
fn ranges(e: &Error) -> String {
    match e {
        Error::BlobLayoutMismatch { expected, found } => format!(
            " {} {} {}",
            layout_index(expected.start()),
            layout_index(expected.end()),
            layout_index(found)
        ),
        Error::BlobVersionMismatch { expected, found } => format!(
            " {} {} {}",
            digits(&format!("{:?}", expected.start())),
            digits(&format!("{:?}", expected.end())),
            digits(&format!("{found:?}"))
        ),
        _ => String::new(),
    }
}

/// `Clone` of a runtime error and `journal::Error::from` of it.
pub(super) fn runtime_error_case(
    k: u8,
    a: &str,
    b: &str,
    c: &str,
    x: u16,
    y: u16,
    z: u16,
) -> String {
    let e = runtime_error(k, a, b, c, x, y, z);
    let cloned = e.clone();
    let clone = format!("{}{}", errors::runtime(&cloned), ranges(&cloned));
    format!("ok {clone} ; {}", errors::journal(&journal::Error::from(e)))
}

/// `Clone` of a blob layout and of a blob version.
pub(super) fn clones(x: u16, y: u16) -> String {
    let l = layout(x).clone();
    let v = BlobVersion::new(y).clone();
    format!("ok {} {}", layout_index(&l), digits(&format!("{v:?}")))
}
