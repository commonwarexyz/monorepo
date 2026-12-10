// Box::from_raw has no row.
pub struct Record { pub n: u64 }
pub fn f(p: *mut Record) -> u64 {
    let b = unsafe { Box::from_raw(p) };
    b.n
}
