// A trait method hands its callable parameter to Option::is_some_and. A trait method can be
// called through a bound that rustc does not resolve, so its parameter stays refused.
pub trait Go {
    fn go<C: FnOnce(u32) -> bool>(&self, o: Option<u32>, c: C) -> bool;
}
pub struct S;
impl Go for S {
    fn go<C: FnOnce(u32) -> bool>(&self, o: Option<u32>, c: C) -> bool {
        o.is_some_and(c)
    }
}
pub fn f(o: Option<u32>) -> bool {
    S.go(o, |x| x == 1)
}
