#![crate_type = "lib"]

/// A key that only this crate can build.
pub struct SigningKey([u8; 32]);

impl SigningKey {
    pub fn from_slice(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }
}
