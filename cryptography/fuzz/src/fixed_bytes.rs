//! Checks for keys and signatures that are fixed-size byte strings: their formatting, ordering,
//! hashing and byte-array conversions must agree with their codec.

use commonware_codec::{Copying, DecodeExt, Encode, Error as CodecError};
use commonware_utils::FuzzRng;
use core::{
    fmt::{Debug, Display},
    hash::{Hash, Hasher},
    ops::Deref,
};
use rand_core::Rng as _;
use std::collections::hash_map::DefaultHasher;

/// Encodes `bytes` as lowercase hex, independently of the crates' formatters.
pub fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(2 * bytes.len());
    for &byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Asserts that `Display` and `Debug` print the encoding as lowercase hex and that `Deref` and
/// `AsRef` expose it.
pub fn check_format<T>(value: &T)
where
    T: Encode + Display + Debug + Deref<Target = [u8]> + AsRef<[u8]>,
{
    let encoded = value.encode();
    assert_eq!(&**value, encoded.as_ref());
    assert_eq!(AsRef::<[u8]>::as_ref(value), encoded.as_ref());
    let hex = lower_hex(&encoded);
    assert_eq!(format!("{value}"), hex);
    assert_eq!(format!("{value:?}"), hex);
}

/// Asserts that the byte-array conversions, ordering and hashing of an `N`-byte type agree with
/// its codec and its bytes.
///
/// An array made from `fill` (padded with bytes derived from it) converts and decodes to one
/// value that converts back to the array, and equal values hash equally. The same array with
/// `mask` applied at `index` (modulo `N`) makes an unequal value that orders as the two bytes at
/// that position do. A slice one byte short (`length < 0`) or long (`length > 0`) is rejected.
/// `mask` must be nonzero.
///
/// Not inlined: `N` reaches tens of kilobytes, and one frame per call keeps a caller that
/// dispatches over many sizes from holding every array at once.
#[inline(never)]
pub fn check_array<T, const N: usize>(fill: &[u8], length: i8, index: u16, mask: u8)
where
    T: Encode
        + DecodeExt<()>
        + Ord
        + Hash
        + Display
        + Debug
        + Deref<Target = [u8]>
        + AsRef<[u8]>
        + From<[u8; N]>
        + for<'a> From<&'a [u8; N]>
        + for<'a> TryFrom<&'a [u8], Error = CodecError>,
    [u8; N]: From<T> + for<'a> From<&'a T>,
{
    const { assert!(N > 0) };
    assert_ne!(mask, 0, "a zero mask changes nothing");
    let mut raw = [0u8; N];
    let copied = N.min(fill.len());
    raw[..copied].copy_from_slice(&fill[..copied]);
    FuzzRng::new(fill.to_vec()).fill_bytes(&mut raw[copied..]);
    let value = T::from(raw);
    assert_eq!(value.encode().as_ref(), raw.as_slice());
    assert_eq!(T::from(&raw), value);
    assert_eq!(T::try_from(raw.as_slice()).unwrap(), value);
    let decoded = T::decode(Copying(raw.as_slice())).unwrap();
    assert_eq!(decoded, value);
    assert_eq!(hash_of(&decoded), hash_of(&value));
    check_format(&value);

    // Arrays that differ only at `at` order as their bytes there do.
    let at = usize::from(index) % N;
    let expected = raw[at].cmp(&(raw[at] ^ mask));
    raw[at] ^= mask;
    let other = T::from(raw);
    raw[at] ^= mask;
    assert!(value != other);
    assert_eq!(value.cmp(&other), expected);
    assert_eq!(value.partial_cmp(&other), Some(expected));

    assert_eq!(<[u8; N]>::from(&value), raw);
    assert_eq!(<[u8; N]>::from(value), raw);
    if length < 0 {
        assert!(matches!(
            T::try_from(&raw[..N - 1]),
            Err(CodecError::EndOfBuffer)
        ));
    } else if length > 0 {
        let mut long = raw.to_vec();
        long.push(0);
        assert!(matches!(
            T::try_from(long.as_slice()),
            Err(CodecError::ExtraData(1))
        ));
    }
}
