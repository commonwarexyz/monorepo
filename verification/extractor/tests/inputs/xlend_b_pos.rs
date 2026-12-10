// A closure without state given to the root of another crate: an FnSt over the state () (Std/
// FnState.lean ofFn1), and the root keeps its own name.
pub fn f(x: u8) -> u8 {
    xlend_a::fill(|| x)
}
