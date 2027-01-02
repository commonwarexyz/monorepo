// aux-build:zeroize.rs

extern crate zeroize;

use zeroize::Zeroizing;

/// A crate can use [Zeroizing] without `commonware_cryptography`.
fn moved(seed: [u8; 32]) -> [u8; 32] {
    let seed = Zeroizing::new(seed); //~ ERROR
    *seed //~ ERROR
}

fn main() {
    moved([0; 32]);
}
