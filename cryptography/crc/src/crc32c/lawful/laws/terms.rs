//! Method contracts for `commonware-cryptography-crc`.

use super::super::super::portable;

/// Method spec for `portable` (call-computed precondition): on an empty slice, `portable`
/// returns the initial `crc` unchanged.
#[commonware_macros::contract(
    requires = data.is_empty(),
    ensures = |out| out == crc,
)]
pub(crate) fn portable_empty(crc: u32, data: &[u8]) -> u32 {
    portable(crc, data)
}
