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

// Bytes per step of the portable loop. Each byte position needs its own table.
const STEP: usize = 16;

// Entry i of table k is the raw CRC of byte i followed by k zero bytes.
static TABLES: [[u32; 256]; STEP] = {
    let mut tables = [TABLE; STEP];
    let mut k = 1;
    while k < STEP {
        let mut i = 0;
        while i < 256 {
            let crc = tables[k - 1][i];
            tables[k][i] = (crc >> 8) ^ TABLE[crc as u8 as usize];
            i += 1;
        }
        k += 1;
    }
    tables
};

// Keep the table loops out of line so that they do not enlarge the inlinable dispatch code.
#[inline(never)]
fn portable(mut crc: u32, data: &[u8]) -> u32 {
    let (blocks, mut tail) = data.as_chunks::<STEP>();
    for block in blocks {
        crc = slice(crc, block);
    }

    // One 8-byte step uses tables 0 to 7 and leaves at most 7 single bytes.
    if let Some((block, rest)) = tail.split_first_chunk::<8>() {
        crc = slice(crc, block);
        tail = rest;
    }
    for &byte in tail {
        crc = (crc >> 8) ^ TABLES[0][usize::from(crc as u8 ^ byte)];
    }
    crc
}

// Advance the CRC over a block of 8 or 16 bytes. The raw CRC of a block is the XOR of the raw
// CRCs of its words, each followed by zeros up to the end of the block. Only the lookups for w0
// wait for the previous CRC.
//
//     16-byte block    w0 ^ crc   w1   w2   w3
//     bytes after it      12       8    4    0
#[inline(always)]
fn slice<const N: usize>(crc: u32, block: &[u8; N]) -> u32 {
    let words = block.as_chunks::<4>().0;
    let mut rest = 0;
    for (i, word) in words.iter().enumerate().skip(1) {
        rest ^= lookup(u32::from_le_bytes(*word), N - 4 * (i + 1));
    }
    rest ^ lookup(crc ^ u32::from_le_bytes(words[0]), N - 4)
}

// The raw CRC of `word` followed by `after` zero bytes.
#[inline(always)]
fn lookup(word: u32, after: usize) -> u32 {
    let [a, b, c, d] = word.to_le_bytes().map(usize::from);
    (TABLES[after + 3][a] ^ TABLES[after + 2][b]) ^ (TABLES[after + 1][c] ^ TABLES[after][d])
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
        // Vary the bytes across columns to catch folds that swap them.
        let data: [u8; 4097] = core::array::from_fn(|i| (i * 37 + i / 11) as u8);
        for seed in [0, u32::MAX, 0x0123_4567] {
            let mut expected = seed;
            for len in 0..=data.len() {
                assert_eq!(
                    !portable(!seed, &data[..len]),
                    expected,
                    "portable CRC must match bytewise updates for seed={seed} len={len}"
                );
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

    #[test]
    fn portable_matches_bitwise_definition() {
        // The SIMD tests compare against the portable path at lengths up to this one.
        let data: [u8; 99_904] = core::array::from_fn(|i| (i * 37 + i / 11) as u8);
        for seed in [0, u32::MAX, 0x0123_4567] {
            for len in [4_304, 65_537, data.len()] {
                assert_eq!(
                    !portable(!seed, &data[..len]),
                    crate::fuzz::crc32c(seed, &data[..len]),
                    "portable CRC must match the bitwise definition for seed={seed} len={len}"
                );
            }
        }
    }
}
