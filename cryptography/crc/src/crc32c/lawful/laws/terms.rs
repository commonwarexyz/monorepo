//! Method contracts for `commonware-cryptography-crc`.

use super::super::super::portable;

/// Method spec for `portable` (call-computed precondition): on an empty slice, `portable`
/// returns the initial `crc` unchanged.
pub(crate) fn contract_portable_empty(crc: u32, data: &[u8]) -> bool {
    if !data.is_empty() {
        return true;
    }
    let out = portable(crc, data);
    out == crc
}
