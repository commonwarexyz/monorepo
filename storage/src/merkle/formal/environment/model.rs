//! The honest structure and its proofs. `range_root` of `proof/range.rs` over every location computes
//! the root and, collecting, every node from all the leaves and no digest. The model orders them
//! ([`sort_nodes`] sorts the nodes by position), finds the digest of the node at a position among
//! them ([`honest_node`]), which `range_completeness` gives production's range prover to read,
//! and builds the honest multi-proof from them ([`honest_multi_proof`]): the digests at the
//! positions production's `multi_proof_positions` selects. The completeness claims in
//! [`super::super::claims`] say that production's verifiers accept these proofs, so these
//! definitions are part of what the claims mean and need review.

use super::super::super::{
    Family, Location, Position,
    proof::{Proof, multi_proof_positions},
};
use alloc::vec::Vec;
use commonware_cryptography::Digest;

#[path = "model/family.rs"]
pub(crate) mod family;

/// Appends to `out_positions` and `out_digests` the position and digest of each of `nodes[i..]`,
/// placed before the first position in `out_positions` that is not below it. If the positions are
/// distinct, `out_positions` ascends, and so does a list that the pairs were appended to if it
/// ascended before.
pub(crate) fn sort_nodes<D: Copy>(
    nodes: &[(u64, D)],
    i: usize,
    out_positions: &mut Vec<u64>,
    out_digests: &mut Vec<D>,
) {
    if i >= nodes.len() {
        return;
    }
    let (position, digest) = nodes[i];
    let at = out_positions.partition_point(move |&pos| pos < position);
    if at >= out_positions.len() || at >= out_digests.len() {
        out_positions.push(position);
        out_digests.push(digest);
    } else {
        out_positions.insert(at, position);
        out_digests.insert(at, digest);
    }
    sort_nodes(nodes, i + 1, out_positions, out_digests);
}

/// The honest multi-proof of the locations of `chosen` in a structure of `leaves` leaves that
/// commits `inactive` peaks as inactive: in order, the digest of the honest node at each position
/// that production's `multi_proof_positions` selects for those locations, found among the honest
/// nodes at the strictly ascending `positions`, with digests `digests`. `None` if
/// `multi_proof_positions` rejects the locations or a position it selects is not an honest node's.
pub(crate) fn honest_multi_proof<F: Family, D: Digest, E>(
    leaves: u64,
    inactive: usize,
    chosen: &[(Location<F>, E)],
    positions: &[u64],
    digests: &[D],
) -> Option<Proof<F, D>> {
    let mut locations = Vec::new();
    locations_of(chosen, 0, &mut locations);
    let leaves = Location::new(leaves);
    let selected = match multi_proof_positions(leaves, &locations) {
        Ok(selected) => selected,
        Err(_) => return None,
    };
    let mut proof_digests = Vec::new();
    if !honest_digests(&selected, positions, digests, 0, &mut proof_digests) {
        return None;
    }
    Some(Proof {
        leaves,
        inactive_peaks: inactive,
        digests: proof_digests,
    })
}

/// Appends the location of each of `chosen[i..]` to `out`.
fn locations_of<F: Family, E>(chosen: &[(Location<F>, E)], i: usize, out: &mut Vec<Location<F>>) {
    if i >= chosen.len() {
        return;
    }
    out.push(chosen[i].0);
    locations_of(chosen, i + 1, out);
}

/// Appends to `out` the digest of the honest node at each of `selected[i..]`, found among the
/// nodes at the ascending `positions` with digests `digests`. Returns whether every position is
/// among them.
fn honest_digests<F: Family, D: Copy>(
    selected: &[Position<F>],
    positions: &[u64],
    digests: &[D],
    i: usize,
    out: &mut Vec<D>,
) -> bool {
    if i >= selected.len() {
        return true;
    }
    match positions.binary_search(&*selected[i]).ok() {
        Some(index) => {
            if index >= digests.len() {
                return false;
            }
            out.push(digests[index]);
        }
        None => return false,
    }
    honest_digests(selected, positions, digests, i + 1, out)
}

/// The digest of the honest node at `position`: the one `sort_nodes` placed at `position` in
/// `positions`, or `None` if `positions` does not hold it.
pub(crate) fn honest_node<D: Copy>(positions: &[u64], digests: &[D], position: u64) -> Option<D> {
    match positions.binary_search(&position).ok() {
        Some(index) => {
            if index < digests.len() {
                Some(digests[index])
            } else {
                None
            }
        }
        None => None,
    }
}
