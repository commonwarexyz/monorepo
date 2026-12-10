// The two bounds of f are one binder head for Lean once alloc.vec.Vec unfolds. Lean tries
// the later binder first, so one of the two conversions would run the other.
pub fn f<X: From<Vec<u8>> + From<&'static [u8]>>(v: Vec<u8>, s: &'static [u8]) -> (X, X) {
    (X::from(v), X::from(s))
}
