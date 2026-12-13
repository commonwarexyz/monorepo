//! Reflected CRC-32C with initial and final XOR masks of all ones.

mod simd;

/// Compute the CRC-32C checksum of `data`.
#[inline]
pub fn checksum(data: &[u8]) -> u32 {
    extend(0, data)
}

/// Append `data` to a stream whose finalized CRC-32C is `checksum`.
///
/// Zero starts a new stream. An empty slice preserves every checksum.
#[inline]
pub fn extend(checksum: u32, data: &[u8]) -> u32 {
    !simd::update(!checksum, data)
}

// A reflected register consumes the least significant bit first.
const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ ((crc & 1).wrapping_neg() & 0x82F6_3B78);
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
        // Give each column different bytes so reordering columns changes the checksum.
        let data: [u8; 4097] = core::array::from_fn(|i| (i * 37 + i / 11) as u8);
        for seed in [0, u32::MAX, 0x0123_4567] {
            let mut expected = seed;
            for len in 0..=data.len() {
                assert_eq!(
                    extend(seed, &data[..len]),
                    expected,
                    "seed={seed} len={len}"
                );
                if let Some(&byte) = data.get(len) {
                    expected = !portable(!expected, &[byte]);
                }
            }
        }
    }
}
