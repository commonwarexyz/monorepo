//! Sample tests for the CRC-32C formal claims.

use super::claims::{crc32c_word_consistent, inputs::Crc32cWord};

#[test]
fn crc32c_word_claim_holds_on_samples() {
    let samples = [
        Crc32cWord {
            crc: 0,
            word: [0; 8],
        },
        Crc32cWord {
            crc: u32::MAX,
            word: *b"12345678",
        },
        Crc32cWord {
            crc: 0x0123_4567,
            word: [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe],
        },
    ];
    for input in samples {
        assert!(crc32c_word_consistent(&input));
    }
}
