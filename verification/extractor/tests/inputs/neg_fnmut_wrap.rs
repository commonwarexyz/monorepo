// A callable with state inside a wrapper, handed to a function that calls it twice. Its Lean
// value has no state, so the second call would not see what the first one changed.
pub struct Wrap<F>(pub F);

fn call2<F: FnMut() -> u64>(mut w: Wrap<F>) -> (u64, u64) {
    let a = (w.0)();
    let b = (w.0)();
    (a, b)
}

pub fn f<F: FnMut() -> u64>(w: Wrap<F>) -> (u64, u64) {
    call2(w)
}
