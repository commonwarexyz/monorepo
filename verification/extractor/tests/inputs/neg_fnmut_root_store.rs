// A root stores its callable with state in a value: a use the FnSt does not follow.
pub struct Wrap<F>(pub F);

pub fn f<F: FnMut() -> u64>(g: F) -> Wrap<F> {
    Wrap(g)
}
