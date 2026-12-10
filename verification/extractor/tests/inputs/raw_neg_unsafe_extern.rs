// An unsafe function of another crate without a row is rejected.
pub fn f(v: &mut Vec<u8>) {
    unsafe { v.set_len(0) };
}
