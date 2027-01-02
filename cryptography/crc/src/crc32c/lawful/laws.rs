//! Laws about CRC-32C portable vs. emulated SIMD equivalence.

#[path = "laws/inputs.rs"]
pub(crate) mod inputs;
#[path = "laws/terms.rs"]
pub(crate) mod terms;

use super::super::{portable, simd::full_words_checked};
use commonware_simd::emulated::{EmulatedArmV9, EmulatedNeon, EmulatedX86V3, EmulatedX86V4C};
use inputs::Crc32cWord;

/// **Table-driven `portable` CRC-32C agrees with `simd::full_words` on every 8-byte word.** (Safety.)
/// Checks `portable` against `full_words` across `EmulatedX86V3`, `EmulatedX86V4C`,
/// `EmulatedArmV9`, and `EmulatedNeon` for every initial CRC state and 8-byte word.
pub(crate) fn crc32c_word_consistent(input: &Crc32cWord) -> bool {
    let expected = portable(input.crc, &input.word);
    let words = [input.word];
    full_words_checked(EmulatedX86V3, input.crc, &words) == expected
        && full_words_checked(EmulatedX86V4C, input.crc, &words) == expected
        && full_words_checked(EmulatedArmV9, input.crc, &words) == expected
        && full_words_checked(EmulatedNeon, input.crc, &words) == expected
}
