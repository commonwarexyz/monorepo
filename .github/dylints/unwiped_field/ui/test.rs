// aux-build:zeroize.rs
// compile-flags: --test

extern crate zeroize;

/// Tests may have a type that wipes nothing.
struct Leaks([u8; 32]);

impl zeroize::ZeroizeOnDrop for Leaks {}

#[test]
fn leaks() {
    assert_eq!(Leaks([0; 32]).0, [0; 32]);
}
