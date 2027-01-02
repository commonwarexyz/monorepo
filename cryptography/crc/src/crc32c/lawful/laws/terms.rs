//! Method contracts for `commonware-cryptography-crc`.

use super::super::super::portable;

/// Method spec for `portable` (call-computed precondition): on an empty slice, `portable`
/// returns the initial `crc` unchanged.
pub(crate) fn contract_portable_empty(crc: u32, data: &[u8]) -> bool {
    commonware_macros::requires!(data.is_empty());
    let out = portable(crc, data);
    out == crc
}
