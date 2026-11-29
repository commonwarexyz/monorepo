//! Converts a decoded wide varint back to its integer with `.into()`.

use commonware_codec::{DecodeExt as _, Encode as _, U256, varint::UInt};

#[test]
fn decoded_wide_varint_into_gives_the_value() {
    // A nonzero bit in every limb, so a conversion that drops any limb gives another value.
    let value = U256::from_limbs([
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x0f0f_0f0f_0f0f_0f0f,
        0x8000_0000_0000_0001,
    ]);
    let encoded = UInt(value).encode();
    let decoded = UInt::<U256>::decode(encoded).expect("the varint of a U256 decodes");
    let converted: U256 = decoded.into();
    assert_eq!(converted, value);
}
