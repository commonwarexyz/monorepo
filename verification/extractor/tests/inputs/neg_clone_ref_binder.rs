// two asks for Clone at &T and at T, where the caller's binder supplies Clone T. Both are the
// goal Clone T in Lean, so the clone of the reference would stand for the binder.
fn two<A: Clone, B: Clone>(a: A, b: B) -> (A, B) {
    (a.clone(), b.clone())
}

pub fn f<T: Clone>(t: &T, u: T) -> (T, T) {
    let (x, y) = two(t, u);
    (x.clone(), y)
}
