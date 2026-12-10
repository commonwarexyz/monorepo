//! An unsafe function pointer. Refused where its type is translated.

unsafe fn inc(x: u64) -> u64 {
    x + 1
}

pub fn f() -> u64 {
    let p: unsafe fn(u64) -> u64 = inc;
    unsafe { p(1) }
}
