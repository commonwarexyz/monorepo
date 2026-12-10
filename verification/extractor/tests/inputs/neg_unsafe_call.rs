// A call of an unsafe function that no hand model owns.
pub fn f(v: &mut Vec<u8>) {
    unsafe { v.set_len(0) };
}
