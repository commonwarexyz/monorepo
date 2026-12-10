//! Codec, formatting and option cases: the encodings that metadata and journal records use,
//! the hex text of commonware-formatting, the bit operations of `WriteOptions`, and the
//! capacity arithmetic of the paged writer.

use super::errors;
use crate::hex;
use commonware_codec::{Copying, EncodeSize, RangeCfg, Read, ReadExt, Write};
use commonware_runtime::{Buf as _, WriteOptions};
use commonware_utils::sequence::VecU64;

/// `runtime/src/utils/buffer/paged/writer.rs`: buffer capacity arithmetic, cut by build.rs.
#[allow(dead_code, clippy::all)]
mod writer {
    use tracing::warn;

    include!(concat!(env!("OUT_DIR"), "/writer.rs"));

    pub(in crate::pure) fn adjusted_capacity_(capacity: usize, page_size: u64) -> String {
        format!("ok {}", adjusted_capacity(capacity, page_size))
    }

    pub(in crate::pure) fn too_big_for_buffer_(
        len: usize,
        cap: usize,
        append: usize,
        page: usize,
    ) -> String {
        format!("ok {}", too_big_for_buffer(len, cap, append, page))
    }
}

pub(super) use writer::{adjusted_capacity_, too_big_for_buffer_};

/// A value written into a zeroed slice of `n` bytes: the slice after the write.
fn written(n: usize, value: &impl Write) -> String {
    let mut bytes = vec![0u8; n];
    let mut buf = bytes.as_mut_slice();
    value.write(&mut buf);
    format!("ok {}", hex(&bytes))
}

/// A decoded value with the number of bytes left, or the codec error.
fn decoded<T>(
    bytes: &[u8],
    read: impl FnOnce(&mut Copying<'_>) -> Result<T, commonware_codec::Error>,
    show: impl FnOnce(T) -> String,
) -> String {
    let mut buf = Copying(bytes);
    match read(&mut buf) {
        Ok(v) => format!("ok {} {}", show(v), buf.remaining()),
        Err(e) => format!("err {}", errors::codec(&e)),
    }
}

pub(super) fn usize_write(v: usize, n: usize) -> String {
    written(n, &v)
}

pub(super) fn usize_size(v: usize) -> String {
    format!("ok {}", v.encode_size())
}

pub(super) fn usize_read(bytes: &[u8], lo: usize, hi: usize) -> String {
    let cfg: RangeCfg<usize> = (lo..=hi).into();
    decoded(bytes, |b| usize::read_cfg(b, &cfg), |v| v.to_string())
}

pub(super) fn u64_write(v: u64, n: usize) -> String {
    written(n, &v)
}

pub(super) fn u64_read(bytes: &[u8]) -> String {
    decoded(bytes, |b| u64::read(b), |v| v.to_string())
}

pub(super) fn vec_u64_write(v: u64, n: usize) -> String {
    written(n, &VecU64::from(v))
}

pub(super) fn vec_u64_size(v: u64) -> String {
    format!("ok {}", VecU64::from(v).encode_size())
}

pub(super) fn vec_u64_read(bytes: &[u8]) -> String {
    decoded(bytes, |b| VecU64::read(b), |v| u64::from(v).to_string())
}

/// The values of a list written as decimals joined by commas, or "-" for none.
fn values_of(text: &str) -> Vec<u64> {
    if text == "-" {
        return Vec::new();
    }
    text.split(',')
        .map(|v| v.parse().expect("a decimal"))
        .collect()
}

/// Read::read_vec of VecU64, which runs the default body of the trait.
pub(super) fn vec_u64_read_vec(bytes: &[u8], len: usize) -> String {
    decoded(
        bytes,
        |b| VecU64::read_vec(b, len, &()),
        |v| {
            let shown: Vec<String> = v.iter().map(|x| u64::from(*x).to_string()).collect();
            format!("[{}]", shown.join(","))
        },
    )
}

/// Read::read_array of VecU64 for `n` items (from 0 to 3), which runs the default body of the
/// trait: read_vec, then the conversion of the vector into the array.
pub(super) fn vec_u64_read_array(bytes: &[u8], n: usize) -> String {
    fn items<const N: usize>(bytes: &[u8]) -> String {
        decoded(
            bytes,
            |b| VecU64::read_array::<N>(b, &()),
            |v| {
                let shown: Vec<String> = v.iter().map(|x| u64::from(*x).to_string()).collect();
                format!("[{}]", shown.join(","))
            },
        )
    }
    match n {
        0 => items::<0>(bytes),
        1 => items::<1>(bytes),
        2 => items::<2>(bytes),
        _ => items::<3>(bytes),
    }
}

/// Read::read_cfg of Bytes with lengths in `lo..=hi`: the length, then Buf::try_take_owned,
/// which runs the default body of Buf::take_owned for Copying.
pub(super) fn bytes_read(bytes: &[u8], lo: usize, hi: usize) -> String {
    let cfg: RangeCfg<usize> = (lo..=hi).into();
    decoded(bytes, |b| bytes::Bytes::read_cfg(b, &cfg), |v| hex(&v))
}

/// Write::write_slice of VecU64 into a zeroed slice of `n` bytes, which runs the default body
/// of the trait. `values` as in values_of.
pub(super) fn vec_u64_write_slice(values: &str, n: usize) -> String {
    let values: Vec<VecU64> = values_of(values).into_iter().map(VecU64::from).collect();
    let mut bytes = vec![0u8; n];
    let mut buf = bytes.as_mut_slice();
    VecU64::write_slice(&values, &mut buf);
    format!("ok {}", hex(&bytes))
}

pub(super) fn hex_text(bytes: &[u8]) -> String {
    format!("ok {}", hex(commonware_formatting::hex(bytes).as_bytes()))
}

/// The bits of an option set, from its `Debug` form `WriteOptions(n)`.
fn bits(o: WriteOptions) -> String {
    format!("{o:?}")
        .chars()
        .filter(char::is_ascii_digit)
        .collect()
}

/// The option set with bits `a`: the empty set, `SYNC`, `DONT_CACHE` or both.
fn options(a: u8) -> WriteOptions {
    let mut o = WriteOptions::default();
    if a & 1 != 0 {
        o = o | WriteOptions::SYNC;
    }
    if a & 2 != 0 {
        o = o | WriteOptions::DONT_CACHE;
    }
    o
}

/// `contains`, `without` and `|` on two option sets.
pub(super) fn write_options(a: u8, b: u8) -> String {
    let (x, y) = (options(a), options(b));
    format!(
        "ok {} {} {}",
        x.contains(y),
        bits(x.without(y)),
        bits(x | y)
    )
}
