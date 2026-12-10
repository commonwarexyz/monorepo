// An extracted caller passes a closure without state to a root whose callable is an FnSt: the
// closure becomes an FnSt over the state () (Std/FnState.lean ofFn1).
pub fn f<F: FnMut() -> u64>(mut g: F) -> u64 {
    g() + g()
}

pub fn h() -> u64 {
    f(|| 1)
}
