//! The inputs of the claims of [`super`]: one struct per claim, named for it, holding everything
//! the claim quantifies over except the [`Nodes`] it runs on. What the adversary sends is in
//! [`attacker`]; what is trusted is named here.
//!
//! [`Nodes`]: super::super::environment::proof::element::Nodes
//! [`attacker`]: super::attacker

use super::{
    super::super::{Family, Location},
    attacker::{MultiInclusion, RangeInclusion},
};
use alloc::vec::Vec;
use commonware_cryptography::Digest;

/// The input of [`super::verify_range_binding`]: a root, two range proofs of it as production's
/// verifier takes them, and a location both may hold.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(
        bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>, E: arbitrary::Arbitrary<'arbitrary>"
    )
)]
pub struct VerifyRangeBinding<F: Family, D: Digest, E> {
    /// The root both proofs are verified against.
    pub root: D,
    /// The location compared.
    pub location: u64,
    /// The first proof.
    pub a: RangeInclusion<F, D, E>,
    /// The second proof.
    pub b: RangeInclusion<F, D, E>,
}

/// The input of [`super::verify_multi_binding`]: a root, two multi-proofs of it as production's
/// verifier takes them, a location both may select, and the index at which each lists it.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(
        bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>, E: arbitrary::Arbitrary<'arbitrary>"
    )
)]
pub struct VerifyMultiBinding<F: Family, D: Digest, E> {
    /// The root both proofs are verified against.
    pub root: D,
    /// The location compared.
    pub location: u64,
    /// The first proof.
    pub a: MultiInclusion<F, D, E>,
    /// The index of `location` among the elements of `a`.
    pub index_a: usize,
    /// The second proof.
    pub b: MultiInclusion<F, D, E>,
    /// The index of `location` among the elements of `b`.
    pub index_b: usize,
}

/// The input of [`super::multi_completeness`]: the structure whose leaf at each location `i` holds
/// `elements[i]`, its number of inactive peaks, and the selected locations, each with its element,
/// as production's verifier takes them.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "F: Family, E: arbitrary::Arbitrary<'arbitrary>")
)]
pub struct MultiCompleteness<F: Family, E> {
    /// The number of inactive peaks of the honest root.
    pub inactive: usize,
    /// The leaves of the structure, indexed by location.
    pub elements: Vec<E>,
    /// The selected locations, each with its element.
    pub chosen: Vec<(Location<F>, E)>,
}

/// The input of [`super::range_completeness`]: the structure whose leaf at each location `i`
/// holds `elements[i]`, its number of inactive peaks, and the range of `count` locations from
/// `start` that a range proof proves.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct RangeCompleteness<E> {
    /// The number of inactive peaks of the honest root.
    pub inactive: usize,
    /// The leaves of the structure, indexed by location.
    pub elements: Vec<E>,
    /// The first proven location.
    pub start: u64,
    /// The number of proven locations.
    pub count: u64,
}
