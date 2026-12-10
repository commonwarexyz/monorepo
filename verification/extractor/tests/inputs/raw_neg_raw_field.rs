// A raw pointer to a field has no row: the model gives a part of a typed value no address.
pub struct Record { pub n: u64, pub witness: u8 }
pub fn f(p: *mut Record) -> *mut u8 {
    unsafe { &raw mut (*p).witness }
}
