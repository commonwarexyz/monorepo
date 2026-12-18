//! Differential checks for CRC-32C.

/// Extend a checksum one bit at a time using the reflected Castagnoli polynomial.
pub fn crc32c(checksum: u32, data: &[u8]) -> u32 {
    let mut crc = !checksum;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82F6_3B78 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use crate::Crc32;
    use commonware_cryptography::fuzz::Plan;
    use commonware_invariants::minifuzz;

    #[test]
    fn test_fuzz_crc32() {
        // Include two empty messages before trying arbitrary multipart inputs.
        Plan::<Crc32>::new(vec![], vec![]).run();
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(512)
            .test(|u| {
                u.arbitrary::<Plan<Crc32>>()?.run();
                Ok(())
            });
    }
}
