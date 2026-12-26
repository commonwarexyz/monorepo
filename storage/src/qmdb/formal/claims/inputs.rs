//! The inputs of the claims of [`super`]: one struct per claim, named for it, holding everything
//! the claim quantifies over except the hasher it runs with, and [`Operation`], a keyless
//! operation given by the encoded bytes of its value/metadata and its `u64` floor. What the
//! adversary sends is in [`attacker`].
//!
//! [`attacker`]: super::attacker

use super::attacker::{LocatedProof, OperationProof};
use crate::merkle::{Family, Location};
use alloc::vec::Vec;
use commonware_cryptography::Digest;

/// A keyless operation given by the encoded bytes of its value/metadata and its `u64` floor.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Clone, Debug)]
pub enum Operation {
    /// An append of a value.
    Append(Vec<u8>),
    /// A commit with optional metadata and a floor location.
    Commit(Option<Vec<u8>>, u64),
}

/// The input of [`super::variable_injective`]: two operations.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct VariableInjective {
    /// The first operation.
    pub a: Operation,
    /// The second operation.
    pub b: Operation,
}

/// The input of [`super::fixed_injective`]: two fixed-encoding keyless operations.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct FixedInjective {
    /// The first operation.
    pub a: Operation,
    /// The second operation.
    pub b: Operation,
}

/// The input of [`super::value_binding`]: a root, and two proofs of operations at one location.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>")
)]
pub struct ValueBinding<F: Family, D: Digest> {
    /// The root both proofs are verified against.
    pub root: D,
    /// The location both proofs claim.
    pub location: Location<F>,
    /// The first proof.
    pub a: OperationProof<F, D>,
    /// The second proof.
    pub b: OperationProof<F, D>,
}

/// The input of [`super::last_operation_binding`]: a root, and two proofs of a last operation.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>")
)]
pub struct LastOperationBinding<F: Family, D: Digest> {
    /// The root both proofs are verified against.
    pub root: D,
    /// The first proof.
    pub a: LocatedProof<F, D>,
    /// The second proof.
    pub b: LocatedProof<F, D>,
}
