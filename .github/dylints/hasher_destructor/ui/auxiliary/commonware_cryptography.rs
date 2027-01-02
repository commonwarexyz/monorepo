#![crate_type = "lib"]

pub trait Hasher {
    fn update(&mut self, bytes: &[u8]);
}

pub trait Verifier {}

pub mod transcript {
    /// Implies [super::Hasher], which the lint checks.
    pub trait Hasher: super::Hasher {}
}

/// A state of this workspace that clears itself.
pub struct Sponge(pub [u64; 25]);

impl Drop for Sponge {
    fn drop(&mut self) {
        self.0 = [0; 25];
    }
}
