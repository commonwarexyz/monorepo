// A mutable reference is stored inside a struct. It then has no local place to write back to.
pub struct Holder<'a> {
    pub r: &'a mut u64,
}

pub fn f(x: &mut u64) -> u64 {
    let h = Holder { r: x };
    *h.r = 2;
    0
}
