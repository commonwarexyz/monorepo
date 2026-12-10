// A raw pointer read. The lowering names no model for it.
pub fn f(x: &u64) -> u64 {
    let p = x as *const u64;
    unsafe { *p }
}
