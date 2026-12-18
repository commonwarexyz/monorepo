//! BLS12-381 certificate scheme implementations.
//!
//! This module provides two signing scheme implementations:
//!
//! - [`multisig`]: Multi-signature scheme with attributable signatures
//! - [`threshold`]: Threshold signature scheme with non-attributable signatures

pub mod multisig;
pub mod threshold;

use crate::{
    bls12381::primitives::{sharing::Sharing, variant::Variant},
    certificate::SignerSet,
};

impl<V: Variant> SignerSet for Sharing<V> {
    fn signer_bounds(&self) -> (u32, u32) {
        (self.total().get(), self.required())
    }
}
