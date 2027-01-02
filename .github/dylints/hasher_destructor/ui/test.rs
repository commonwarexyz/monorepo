// aux-build:commonware_cryptography.rs
// compile-flags: --test

extern crate commonware_cryptography;

use commonware_cryptography::Hasher;

/// A test may use a hasher that records what happens to it.
struct Recorder;

impl Drop for Recorder {
    fn drop(&mut self) {}
}

impl Hasher for Recorder {
    fn update(&mut self, _: &[u8]) {}
}

#[test]
fn records() {
    Recorder.update(b"");
}
