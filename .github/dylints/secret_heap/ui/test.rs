// aux-build:zeroize.rs
// aux-build:commonware_cryptography.rs
// compile-flags: --test

extern crate commonware_cryptography;

/// Tests may hold anything.
#[test]
fn holds() {
    assert_eq!(commonware_cryptography::Secret::new(vec![1]).0, [1]);
}
