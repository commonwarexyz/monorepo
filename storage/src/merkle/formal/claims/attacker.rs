//! What the adversary controls in the claims of [`claims`](super): the proofs it sends. Every
//! field of these types is the adversary's choice, so they bound what the claims
//! quantify over and need review. Elements are bytes, or any type the claim reads as bytes (`E`).

use super::super::super::{Family, Location, proof::Proof as Verified};
use alloc::vec::Vec;
use commonware_cryptography::Digest;

/// A range proof as production's `verify_range_inclusion` takes it: the proof, the location of
/// the first element, and the elements of consecutive locations from there.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(
        bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>, E: arbitrary::Arbitrary<'arbitrary>"
    )
)]
pub struct RangeInclusion<F: Family, D: Digest, E> {
    /// The proof.
    pub proof: Verified<F, D>,
    /// The location of the first element.
    pub start: Location<F>,
    /// The elements.
    pub elements: Vec<E>,
}

/// A multi-proof as production's `verify_multi_inclusion` takes it: the proof, and each selected
/// location with its element.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(
        bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>, E: arbitrary::Arbitrary<'arbitrary>"
    )
)]
pub struct MultiInclusion<F: Family, D: Digest, E> {
    /// The proof.
    pub proof: Verified<F, D>,
    /// The selected locations, each with its element.
    pub elements: Vec<(Location<F>, E)>,
}
