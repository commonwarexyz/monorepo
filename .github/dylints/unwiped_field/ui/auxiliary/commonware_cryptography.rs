#![crate_type = "lib"]

pub mod certificate {
    /// A scheme, which also holds the key of its signer.
    pub trait Verifier {}
}

pub trait Verifier {}

pub struct PublicKey(pub [u8; 32]);

impl Verifier for PublicKey {}
