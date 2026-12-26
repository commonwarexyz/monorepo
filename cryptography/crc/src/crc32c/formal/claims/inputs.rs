//! Input records for `commonware-cryptography-crc` formal claims.

/// Input for `crc32c_word_consistent`.
#[cfg_attr(test, derive(Debug, Clone, Copy))]
pub(crate) struct Crc32cWord {
    /// Initial raw CRC-32C state.
    pub(crate) crc: u32,
    /// One 8-byte word to fold into `crc`.
    pub(crate) word: [u8; 8],
}
