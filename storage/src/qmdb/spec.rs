//! What the encoding of a QMDB operation guarantees, stated in Rust and proved in Lean.
//!
//! Production writes every keyless operation through `operation/frame.rs`. This module renders
//! an operation from the encodings of its parts (a value, a floor) through the same functions,
//! and [`claims`] states what holds about the result. `verification/merkle` compiles this module
//! and `frame.rs` unchanged, extracts them to Lean with Aeneas and proves that every function of
//! [`claims`] returns `true` on every input. Nothing is assumed about the codecs of the parts.
//!
//! An auditor reads this file, [`claims`] and `frame.rs`. With the `fuzzing` feature, `fuzz`
//! runs the claims on production's keyless operations and checks that production writes the
//! bytes this module renders.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(clippy::option_if_let_else, clippy::question_mark, clippy::manual_map)]

#[path = "spec/claims.rs"]
pub(crate) mod claims;
#[cfg(feature = "fuzzing")]
#[path = "spec/fuzz.rs"]
mod fuzz;

use crate::qmdb::operation::frame::{self, Part, Sink};
use alloc::vec::Vec;
#[cfg(feature = "fuzzing")]
pub use fuzz::{check_keyless_encoding, check_keyless_fixed_encoding, check_keyless_proof};

/// A sink that collects the bytes written to it.
pub(crate) struct Bytes {
    /// The bytes written so far.
    pub(crate) bytes: Vec<u8>,
}

impl Sink for Bytes {
    fn put_u8(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn put_zeros(&mut self, count: usize) {
        let mut i = 0;
        while i < count {
            self.bytes.push(0);
            i += 1;
        }
    }
}

/// A part given by its encoding.
pub(crate) struct Raw<'a>(pub(crate) &'a [u8]);

impl Part<Bytes> for Raw<'_> {
    fn write_to(&self, sink: &mut Bytes) {
        push_all(&mut sink.bytes, self.0);
    }
}

/// Appends `part` to `bytes`.
fn push_all(bytes: &mut Vec<u8>, part: &[u8]) {
    let mut i = 0;
    while i < part.len() {
        bytes.push(part[i]);
        i += 1;
    }
}

/// The variable encoding of a keyless operation, from the encodings of its parts. `append`
/// selects the variant. An append carries `value`. A commit carries `value` as its metadata if
/// `present`, and the floor encoded as `floor`.
pub(crate) fn variable(append: bool, value: &[u8], present: bool, floor: &[u8]) -> Vec<u8> {
    let mut sink = Bytes { bytes: Vec::new() };
    if append {
        frame::append_variable(&mut sink, &Raw(value));
    } else if present {
        frame::commit_variable(&mut sink, Some(&Raw(value)), &Raw(floor));
    } else {
        frame::commit_variable::<Bytes, Raw<'_>, Raw<'_>>(&mut sink, None, &Raw(floor));
    }
    sink.bytes
}

/// The fixed encoding of a keyless operation, as [`variable`], for values of `value_size` bytes.
pub(crate) fn fixed(
    append: bool,
    value: &[u8],
    present: bool,
    value_size: usize,
    floor: &[u8],
) -> Vec<u8> {
    let mut sink = Bytes { bytes: Vec::new() };
    if append {
        frame::append_fixed(&mut sink, &Raw(value));
    } else if present {
        frame::commit_fixed(&mut sink, Some(&Raw(value)), value_size, &Raw(floor));
    } else {
        frame::commit_fixed::<Bytes, Raw<'_>, Raw<'_>>(&mut sink, None, value_size, &Raw(floor));
    }
    sink.bytes
}

/// Whether an operation with these parts can be in memory. Longer parts cannot exist; excluding
/// them keeps the encoding's length representable.
pub(crate) const fn fits(value: &[u8], floor: &[u8]) -> bool {
    value.len() <= usize::MAX / 4 && floor.len() <= usize::MAX / 4
}

/// Byte-slice equality as a loop, since Aeneas has no model for slice `==`.
pub(crate) const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `a` is a prefix of `b`.
pub(crate) const fn is_prefix(a: &[u8], b: &[u8]) -> bool {
    if a.len() > b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether two operations, given as for [`variable`], are the same: the same variant and the
/// same parts. The parts a variant does not carry are ignored.
#[allow(clippy::too_many_arguments)]
pub(crate) const fn same_operation(
    append_a: bool,
    value_a: &[u8],
    present_a: bool,
    floor_a: &[u8],
    append_b: bool,
    value_b: &[u8],
    present_b: bool,
    floor_b: &[u8],
) -> bool {
    if append_a || append_b {
        return append_a && append_b && bytes_eq(value_a, value_b);
    }
    present_a == present_b
        && (!present_a || bytes_eq(value_a, value_b))
        && bytes_eq(floor_a, floor_b)
}

/// Whether two commits carry metadata encodings of which one is a proper prefix of the other: a
/// value codec that is not prefix-free.
#[allow(clippy::too_many_arguments)]
pub(crate) const fn prefix_conflict(
    append_a: bool,
    value_a: &[u8],
    present_a: bool,
    append_b: bool,
    value_b: &[u8],
    present_b: bool,
) -> bool {
    !append_a
        && !append_b
        && present_a
        && present_b
        && (is_prefix(value_a, value_b) || is_prefix(value_b, value_a))
}
