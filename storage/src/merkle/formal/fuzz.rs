//! Runs the claims of `super` on production's structures, for the `proofs_malleability` fuzz
//! target. `Claim` and `check` run any claim on production's nodes and hasher; the builders turn
//! production's proofs and honest structures into the claims' inputs; `check_range_verifier` and
//! `check_multi_verifier` compare production's verifiers with the reconstructions the claims are
//! about. This glue is not extracted or proved.

use super::{
    claims::{self, attacker, inputs},
    environment::{
        model::family::AssumedFamily,
        proof::{
            FamilyNodes,
            element::Nodes as _,
            multi::{Multi, multi_root},
            range::range_root,
        },
    },
};
use crate::merkle::{
    Family, Location,
    hasher::{Hasher, Standard},
    mmb, mmr,
    proof::Proof,
};
use alloc::vec::Vec;
use commonware_cryptography::Digest;

/// A claim of `super::claims` with its input, for elements of bytes, the family `F` and digests `D`.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "F: Family, D: Digest + for<'b> arbitrary::Arbitrary<'b>")
)]
pub enum Claim<F: Family, D: Digest> {
    /// `claims::multi_completeness`.
    MultiCompleteness(inputs::MultiCompleteness<F, Vec<u8>>),
    /// `claims::verify_range_binding`.
    VerifyRangeBinding(inputs::VerifyRangeBinding<F, D, Vec<u8>>),
    /// `claims::verify_multi_binding`.
    VerifyMultiBinding(inputs::VerifyMultiBinding<F, D, Vec<u8>>),
    /// `claims::range_completeness`.
    RangeCompleteness(inputs::RangeCompleteness<Vec<u8>>),
    /// `mmr::formal::claims::peaks_split`.
    MmrPeaksSplit(mmr::formal::claims::inputs::PeaksSplit),
    /// `mmr::formal::claims::children_split`.
    MmrChildrenSplit(mmr::formal::claims::inputs::ChildrenSplit),
    /// `mmr::formal::claims::peaks_tile`.
    MmrPeaksTile(mmr::formal::claims::inputs::PeaksTile),
    /// `mmr::formal::claims::children_halve`.
    MmrChildrenHalve(mmr::formal::claims::inputs::ChildrenHalve),
    /// `mmr::formal::claims::nodes_differ`.
    MmrNodesDiffer(mmr::formal::claims::inputs::NodesDiffer),
    /// `mmb::formal::claims::peaks_split`.
    MmbPeaksSplit(mmb::formal::claims::inputs::PeaksSplit),
    /// `mmb::formal::claims::children_split`.
    MmbChildrenSplit(mmb::formal::claims::inputs::ChildrenSplit),
    /// `mmb::formal::claims::peaks_tile`.
    MmbPeaksTile(mmb::formal::claims::inputs::PeaksTile),
    /// `mmb::formal::claims::children_halve`.
    MmbChildrenHalve(mmb::formal::claims::inputs::ChildrenHalve),
    /// `mmb::formal::claims::nodes_differ`.
    MmbNodesDiffer(mmb::formal::claims::inputs::NodesDiffer),
}

/// Whether `claim` holds on production's verifiers of family `F` with `hasher`. Lean proves every claim true: with SHA-256, a binding claim that
/// fails would show a hash collision, and a completeness claim that fails would mean the extracted
/// code is not the code that runs.
pub fn check<F: AssumedFamily, H: commonware_cryptography::Hasher>(
    hasher: &Standard<H>,
    claim: &Claim<F, H::Digest>,
) -> bool {
    match claim {
        Claim::MultiCompleteness(input) => claims::multi_completeness(hasher, input),
        Claim::VerifyRangeBinding(input) => claims::verify_range_binding(hasher, input),
        Claim::VerifyMultiBinding(input) => claims::verify_multi_binding(hasher, input),
        Claim::RangeCompleteness(input) => claims::range_completeness::<F, _, _>(hasher, input),
        Claim::MmrPeaksSplit(input) => mmr::formal::claims::peaks_split(input),
        Claim::MmrChildrenSplit(input) => mmr::formal::claims::children_split(input),
        Claim::MmrPeaksTile(input) => mmr::formal::claims::peaks_tile(input),
        Claim::MmrChildrenHalve(input) => mmr::formal::claims::children_halve(input),
        Claim::MmrNodesDiffer(input) => mmr::formal::claims::nodes_differ(input),
        Claim::MmbPeaksSplit(input) => mmb::formal::claims::peaks_split(input),
        Claim::MmbChildrenSplit(input) => mmb::formal::claims::children_split(input),
        Claim::MmbPeaksTile(input) => mmb::formal::claims::peaks_tile(input),
        Claim::MmbChildrenHalve(input) => mmb::formal::claims::children_halve(input),
        Claim::MmbNodesDiffer(input) => mmb::formal::claims::nodes_differ(input),
    }
}

/// The digest positions that `super::super::multi_proof_positions` reads for `locations` in a
/// proof of `leaves` leaves, or `None` if it rejects them.
fn positions<F: Family>(leaves: Location<F>, locations: &[u64]) -> Option<Vec<u64>> {
    let typed: Vec<Location<F>> = locations.iter().map(|l| Location::new(*l)).collect();
    super::super::multi_proof_positions(leaves, &typed)
        .ok()
        .map(|positions| positions.iter().map(|p| **p).collect())
}

/// The claims about range verification, a single element included, on two range proofs of the
/// structure of family `F` whose leaf at each location `i` holds `elements[i]`: `honest`, the
/// structure's proof of the `count` elements from location `start`, and `other`, the adversary's
/// proof of `other_elements` from `other_start`. They are `claims::verify_range_binding` against
/// `root` at every location both ranges hold.
///
/// # Panics
///
/// Panics if `count` is zero or if the range is not within `elements`.
#[allow(clippy::too_many_arguments)]
pub fn range_claims<F: Family, D: Digest>(
    elements: &[Vec<u8>],
    root: &D,
    start: u64,
    count: u64,
    honest: &Proof<F, D>,
    other_start: u64,
    other_elements: &[Vec<u8>],
    other: &Proof<F, D>,
) -> Vec<Claim<F, D>> {
    let leaves = elements.len() as u64;
    assert!(
        count > 0 && start < leaves && count <= leaves - start,
        "{count} elements from {start} are not leaves of {leaves}"
    );
    let honest_elements = &elements[start as usize..(start + count) as usize];
    let mut claims = Vec::new();

    // Binding at every location both ranges hold.
    let other_end = other_start.saturating_add(other_elements.len() as u64);
    for location in start.max(other_start)..(start + count).min(other_end) {
        claims.push(Claim::VerifyRangeBinding(inputs::VerifyRangeBinding {
            root: *root,
            location,
            a: attacker::RangeInclusion {
                proof: honest.clone(),
                start: Location::new(start),
                elements: honest_elements.to_vec(),
            },
            b: attacker::RangeInclusion {
                proof: other.clone(),
                start: Location::new(other_start),
                elements: other_elements.to_vec(),
            },
        }));
    }
    claims
}

/// Compare production's `verify_range_inclusion` with the `range_root` that Lean proves the
/// claims about: it accepts `elements` from location `start` with `proof` under `root` exactly
/// when `range_root` gives `root` for them, compared by bytes, and so must
/// `verify_element_inclusion` for one element. Returns production's verdict, or `None` if any
/// two disagree.
pub fn check_range_verifier<F: AssumedFamily, H: Hasher<F>>(
    hasher: &H,
    root: &H::Digest,
    proof: &Proof<F, H::Digest>,
    start: u64,
    elements: &[Vec<u8>],
) -> Option<bool> {
    let nodes = FamilyNodes::<F, H>::new(hasher);
    let accepted = proof.verify_range_inclusion(hasher, Location::new(start), elements, root);
    let mut unused = Vec::new();
    let reconstructed = range_root(
        &nodes,
        *proof.leaves,
        proof.inactive_peaks,
        start,
        elements.len() as u64,
        elements,
        &proof.digests,
        false,
        &mut unused,
    );
    let mut agree = true;
    if let [element] = elements {
        agree &=
            accepted == proof.verify_element_inclusion(hasher, Location::new(start), element, root);
    }
    (agree && accepted == reconstructed.is_ok_and(|r| crate::formal_hash::same(&r, root)))
        .then_some(accepted)
}

/// The multi-proof binding claim on two multi-proofs of the structure of family `F`, at
/// `location`: `honest` of `honest_elements` at `honest_locations`, and `other` of
/// `other_elements` at `other_locations`, each at the first index that lists `location`:
/// `claims::verify_multi_binding` against `root`. Returns `None` if a proof does not select
/// `location`, and no claim if the locations and elements of a proof differ in number.
#[allow(clippy::too_many_arguments)]
pub fn multi_binding_claims<F: Family, D: Digest>(
    root: &D,
    location: u64,
    honest_locations: &[u64],
    honest_elements: &[Vec<u8>],
    honest: &Proof<F, D>,
    other_locations: &[u64],
    other_elements: &[Vec<u8>],
    other: &Proof<F, D>,
) -> Option<Vec<Claim<F, D>>> {
    let index = |locations: &[u64]| locations.iter().position(|l| *l == location);
    let (index_a, index_b) = (index(honest_locations)?, index(other_locations)?);
    let inclusion =
        |proof: &Proof<F, D>, locations: &[u64], elements: &[Vec<u8>]| attacker::MultiInclusion {
            proof: proof.clone(),
            elements: pairs(locations, elements),
        };
    let mut claims = Vec::new();
    if honest_locations.len() == honest_elements.len()
        && other_locations.len() == other_elements.len()
    {
        claims.push(Claim::VerifyMultiBinding(inputs::VerifyMultiBinding {
            root: *root,
            location,
            a: inclusion(honest, honest_locations, honest_elements),
            index_a,
            b: inclusion(other, other_locations, other_elements),
            index_b,
        }));
    }
    Some(claims)
}

/// The pairs of `locations` and `elements` that production's `verify_multi_inclusion` takes.
fn pairs<F: Family>(locations: &[u64], elements: &[Vec<u8>]) -> Vec<(Location<F>, Vec<u8>)> {
    locations
        .iter()
        .map(|l| Location::new(*l))
        .zip(elements.iter().cloned())
        .collect()
}

/// Compare production's `verify_multi_inclusion` with the `multi_root` that Lean proves the
/// claims about: it accepts `elements` at `locations` with `proof` under `root` exactly when
/// `multi_root` gives `root` over the digest positions that
/// `super::super::multi_proof_positions` reads for `locations`. `locations` and `elements` are
/// the adversary's, so they may repeat, descend or differ in length; the proof's digests are not
/// checked against the positions here. Production's family must also keep its promise of at most
/// `MAX_PINNED_NODES` peaks at the proof's leaf count, which `claims::verify_multi_binding`
/// assumes. Returns `false` if either fails.
pub fn check_multi_verifier<F: AssumedFamily, H: Hasher<F>>(
    hasher: &H,
    locations: &[u64],
    elements: &[Vec<u8>],
    proof: &Proof<F, H::Digest>,
    root: &H::Digest,
) -> bool {
    let positions = positions(proof.leaves, locations);
    let nodes = FamilyNodes::<F, H>::new(hasher);
    // Production reads the elements as a list of pairs, so it needs one for each location.
    if locations.len() != elements.len() || locations.is_empty() {
        return true;
    }
    let pairs: Vec<(Location<F>, &Vec<u8>)> = locations
        .iter()
        .map(|l| Location::new(*l))
        .zip(elements)
        .collect();
    let accepted = proof.verify_multi_inclusion(hasher, &pairs, root);
    if proof.leaves.is_valid() && nodes.peaks(*proof.leaves).is_none() {
        return false;
    }
    let expected = positions.is_some_and(|positions| {
        positions.len() == proof.digests.len()
            && multi_root(
                &nodes,
                *proof.leaves,
                proof.inactive_peaks,
                &Multi {
                    locations,
                    elements,
                    positions: &positions,
                    digests: &proof.digests,
                },
            )
            .is_some_and(|reconstructed| reconstructed == *root)
    });
    accepted == expected
}

/// The multi-proof completeness claim on the structure whose leaf at each location `i` holds
/// `elements[i]`, with `inactive` inactive peaks, for `locations` and the elements there. The
/// claim runs on no digest of the input, so it fits a `Claim` of any digest type.
pub fn multi_completeness_claim<F: Family, D: Digest>(
    elements: &[Vec<u8>],
    inactive: usize,
    locations: &[u64],
) -> Claim<F, D> {
    Claim::MultiCompleteness(inputs::MultiCompleteness {
        inactive,
        elements: elements.to_vec(),
        chosen: locations
            .iter()
            .filter_map(|l| Some((Location::new(*l), elements.get(*l as usize)?.clone())))
            .collect(),
    })
}

/// The range completeness claim on the structure of family `F` whose leaf at each location `i`
/// holds `elements[i]`, with `inactive` inactive peaks, for the `count` locations from `start`.
/// The claim runs on no digest of the input, so it fits a `Claim` of any digest type.
pub fn range_completeness_claim<F: Family, D: Digest>(
    elements: &[Vec<u8>],
    inactive: usize,
    start: u64,
    count: u64,
) -> Claim<F, D> {
    Claim::RangeCompleteness(inputs::RangeCompleteness {
        inactive,
        elements: elements.to_vec(),
        start,
        count,
    })
}
