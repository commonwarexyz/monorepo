// Comparing two references to references uses an impl of core on a wrapper type, which has
// no declaration. Decls.lean names its source location, which must not be a path of this
// machine.
pub fn f(a: &u8, b: &u8) -> bool {
    &a == &b
}
