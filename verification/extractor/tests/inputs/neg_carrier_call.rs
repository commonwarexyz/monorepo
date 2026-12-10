// The Option that carries the reference is passed on to a call that is not known to hand
// the reference back. The extractor only follows a reference that is matched out of its
// carrier, or taken out by unwrap or expect.
pub fn f(a: &mut Option<u64>) {
    if let Some(x) = std::convert::identity(a.as_mut()) {
        *x += 1;
    }
}
