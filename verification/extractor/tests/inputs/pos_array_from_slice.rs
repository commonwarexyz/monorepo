// A slice becomes an array of a known length. The model gets that length as an argument.
pub fn f(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().unwrap())
}
