// The root calls a callable with state twice through a field of its parameter.
pub struct Wrap<F>(pub F);

pub fn f<F: FnMut() -> u64>(mut w: Wrap<F>) -> u64 {
    (w.0)() + (w.0)()
}
