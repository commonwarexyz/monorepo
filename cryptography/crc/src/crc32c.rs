//! Reflected CRC-32C with initial and final XOR masks of all ones.

mod simd;

const POLYNOMIAL: u32 = 0x82F6_3B78;

/// Compute the CRC-32C checksum of `data`.
#[inline]
pub fn checksum(data: &[u8]) -> u32 {
    simd::checksum(data)
}

/// Compute the CRC-32C of the concatenated parts without copying them.
#[inline]
pub fn checksum_parts(parts: &[&[u8]]) -> u32 {
    match parts {
        [] => 0,
        [data] => checksum(data),
        // A pair of buffers can enter both kernels directly, skipping the parts loop.
        [first, second] if first.len() >= 64 => extend(checksum(first), second),
        _ => simd::checksum_parts(parts),
    }
}

/// Extend a finalized CRC-32C checksum with the bytes in `data`.
///
/// Pass zero for a new stream. An empty slice returns `checksum`.
///
/// # Examples
///
/// ```rust
/// use commonware_cryptography_crc::{checksum, extend};
///
/// let prefix = checksum(b"1234");
/// assert_eq!(extend(prefix, b"56789"), 0xe306_9283);
/// ```
#[inline]
pub fn extend(checksum: u32, data: &[u8]) -> u32 {
    !simd::update(!checksum, data)
}

// Entry i is the raw CRC of byte i starting from zero, least significant bit first.
const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ ((crc & 1).wrapping_neg() & POLYNOMIAL);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn portable(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc = (crc >> 8) ^ TABLE[usize::from(crc as u8 ^ byte)];
    }
    crc
}

#[cfg(any(test, lawful))]
mod formal;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn castagnoli_check_value() {
        assert_eq!(checksum(b""), 0);
        assert_eq!(checksum(b"123456789"), 0xe306_9283);
        assert_eq!(extend(checksum(b"1234"), b"56789"), 0xe306_9283);
        assert_eq!(!portable(u32::MAX, b"123456789"), 0xe306_9283);
    }

    #[test]
    fn folding_matches_bytewise_updates() {
        // Vary the bytes across columns to catch folds that swap them.
        let data: [u8; 4097] = core::array::from_fn(|i| (i * 37 + i / 11) as u8);
        for seed in [0, u32::MAX, 0x0123_4567] {
            let mut expected = seed;
            for len in 0..=data.len() {
                assert_eq!(
                    extend(seed, &data[..len]),
                    expected,
                    "CRC must match bytewise updates for seed={seed} len={len}"
                );
                if let Some(&byte) = data.get(len) {
                    expected = !portable(!expected, &[byte]);
                }
            }
        }
    }
}
