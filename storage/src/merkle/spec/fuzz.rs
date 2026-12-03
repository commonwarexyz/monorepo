//! Runs the claims of [`super`] on production's structures, for the `proofs_malleability`
//! fuzz target. This glue is not extracted or proved.

use crate::merkle::{
    Family, Location, Position,
    hasher::Hasher,
    proof::{FamilyNodes, Proof},
};
use alloc::vec::Vec;

/// Run the formally verified claims about single-element verification on the structure of
/// family `F` whose leaf at each location `i` holds `elements[i]`.
///
/// `honest` is the structure's proof of `location`, and `element` with `other` is an
/// adversarial proof at the same location. Finds the peak that holds `location` with `F::peaks`
/// and runs `super::claims::root_binding` on the two proofs and `super::claims::completeness` and
/// `super::claims::binding` on that peak, and `super::claims::single_range` on both proofs, which
/// ties `root_digest` to the `range_root` production verifies with. Lean proves every claim true.
/// Returns `false` if one fails.
///
/// # Panics
///
/// Panics if `location` is not a leaf or if the peaks of `F` do not tile the leaves.
pub fn check_element_claims<F: Family, H: Hasher<F>>(
    hasher: &H,
    elements: &[Vec<u8>],
    location: u64,
    honest: &Proof<F, H::Digest>,
    element: &[u8],
    other: &Proof<F, H::Digest>,
) -> bool {
    let leaves = elements.len() as u64;
    assert!(
        location < leaves,
        "location {location} is not a leaf of {leaves}"
    );
    let stored = &elements[location as usize];
    let nodes = FamilyNodes::<F, H>::new(hasher);
    let single = |proof: &Proof<F, H::Digest>, element: &[u8]| {
        super::claims::single_range(
            &nodes,
            *proof.leaves,
            proof.inactive_peaks,
            location,
            &[element],
            &proof.digests,
        )
    };
    if !single(honest, stored) || !single(other, element) {
        return false;
    }
    let size = Position::<F>::try_from(Location::<F>::new(leaves)).expect("invalid leaf count");
    let mut start = 0u64;
    for (position, height) in F::peaks(size) {
        let width = 1u64 << height;
        if location < start + width {
            let mut path = Vec::new();
            super::siblings(
                &nodes,
                *position,
                height,
                elements,
                start,
                location - start,
                &mut path,
            );
            return super::claims::in_range(
                &nodes,
                *other.leaves,
                other.inactive_peaks,
                location,
                element,
                &other.digests,
            ) && super::claims::size_binding(
                &nodes,
                location,
                stored,
                *honest.leaves,
                honest.inactive_peaks,
                &honest.digests,
                element,
                *other.leaves,
                other.inactive_peaks,
                &other.digests,
            ) && super::claims::root_binding(
                &nodes,
                location,
                stored,
                *honest.leaves,
                honest.inactive_peaks,
                &honest.digests,
                element,
                *other.leaves,
                other.inactive_peaks,
                &other.digests,
            ) && super::claims::completeness(
                &nodes,
                *position,
                height,
                start,
                elements,
                location - start,
            ) && super::claims::binding(
                &nodes,
                *position,
                height,
                start,
                location,
                stored,
                &path,
                element,
                &other.digests,
            );
        }
        start += width;
    }
    panic!("the peaks of {leaves} leaves end at {start}");
}

/// Run the formally verified range binding claim on two range proofs of the structure of family
/// `F`: `honest` of `honest_elements` from `honest_start`, and `other` of `other_elements` from
/// `other_start`, at `location`, which both ranges must hold. Returns `false` if the claim
/// fails, which with SHA-256 would show a hash collision.
#[allow(clippy::too_many_arguments)]
pub fn check_range_claims<F: Family, H: Hasher<F>>(
    hasher: &H,
    location: u64,
    honest_start: u64,
    honest_elements: &[Vec<u8>],
    honest: &Proof<F, H::Digest>,
    other_start: u64,
    other_elements: &[Vec<u8>],
    other: &Proof<F, H::Digest>,
) -> bool {
    let nodes = FamilyNodes::<F, H>::new(hasher);
    super::claims::range_binding(
        &nodes,
        location,
        *honest.leaves,
        honest.inactive_peaks,
        honest_start,
        honest_elements,
        &honest.digests,
        *other.leaves,
        other.inactive_peaks,
        other_start,
        other_elements,
        &other.digests,
    )
}

/// Run the formally verified multi-proof binding claim on two multi-proofs of the structure of
/// family `F`: `honest` of `honest_elements` at `honest_locations`, and `other` of
/// `other_elements` at `other_locations`, at `location`, which both must select. The digest
/// positions are those [`super::super::multi_proof_positions`] gives each proof, or none if it
/// rejects the locations. Returns `false` if the claim fails, which with SHA-256 would show a
/// hash collision.
#[allow(clippy::too_many_arguments)]
pub fn check_multi_claims<F: Family, H: Hasher<F>>(
    hasher: &H,
    location: u64,
    honest_locations: &[u64],
    honest_elements: &[Vec<u8>],
    honest: &Proof<F, H::Digest>,
    other_locations: &[u64],
    other_elements: &[Vec<u8>],
    other: &Proof<F, H::Digest>,
) -> bool {
    let positions = |proof: &Proof<F, H::Digest>, locations: &[u64]| -> Vec<u64> {
        let locations: Vec<Location<F>> = locations.iter().map(|l| Location::new(*l)).collect();
        super::super::multi_proof_positions(proof.leaves, &locations)
            .map(|positions| positions.iter().map(|p| **p).collect())
            .unwrap_or_default()
    };
    let nodes = FamilyNodes::<F, H>::new(hasher);
    super::claims::multi_binding(
        &nodes,
        location,
        *honest.leaves,
        honest.inactive_peaks,
        honest_locations,
        honest_elements,
        &positions(honest, honest_locations),
        &honest.digests,
        *other.leaves,
        other.inactive_peaks,
        other_locations,
        other_elements,
        &positions(other, other_locations),
        &other.digests,
    )
}
