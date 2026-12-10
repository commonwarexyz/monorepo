// rustc chose impl From<u32> for u64, whose hand model instFromU64U32 the conversion binds by
// name (overlap.rs NAMED). The conversion widens and keeps the value.
pub fn f(x: u32) -> u64 {
    u64::from(x)
}
