//! What the adversary controls in the claims of [`claims`](super): the proofs of operations it
//! sends. Every field is the adversary's choice, so these types bound what the claims quantify over
//! and need review.

use super::inputs::Operation;
use crate::merkle::{Family, Location, Proof};
use commonware_cryptography::Digest;

/// A single-operation proof of a keyless operation, given by the encodings of its parts, as
/// production's range verifier takes it.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>")
)]
pub struct OperationProof<F: Family, D: Digest> {
    /// The operation.
    pub operation: Operation,
    /// The proof of the operation's encoding.
    pub proof: Proof<F, D>,
}

/// A single-operation proof of a keyless operation, given by the encodings of its parts, at a
/// location.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>")
)]
pub struct LocatedProof<F: Family, D: Digest> {
    /// The location of the operation.
    pub location: Location<F>,
    /// The operation.
    pub operation: Operation,
    /// The proof of the operation's encoding.
    pub proof: Proof<F, D>,
}
