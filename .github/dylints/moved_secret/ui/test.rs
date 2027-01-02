// aux-build:zeroize.rs
// compile-flags: --test

extern crate zeroize;

use zeroize::Zeroizing;

/// Tests and their helpers may move their secrets.
fn moved(seed: [u8; 32]) -> [u8; 32] {
    *Zeroizing::new(seed)
}

#[test]
fn moves() {
    assert_eq!(moved([1; 32]), [1; 32]);
}
