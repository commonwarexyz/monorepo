//! The claims about Merkle verification. Every function here returns `true` on every input, for
//! every implementation of its traits whose functions return and every [`AssumedFamily`]; Lean proves
//! it for each function of this module, and fails if one is missing. Each claim takes its environment
//! (a [`Standard`] hasher) and one input of [`inputs`], which holds everything else it quantifies over.

#[path = "claims/attacker.rs"]
pub(crate) mod attacker;
#[path = "claims/inputs.rs"]
pub(crate) mod inputs;
#[path = "claims/terms.rs"]
pub(crate) mod terms;

use super::{
    super::{Location, Position, hasher::Standard, proof::RangePlan},
    environment::{
        extract::{extract_multi, extract_range},
        model::{family::AssumedFamily, honest_multi_proof, honest_node, sort_nodes},
        proof::{
            FamilyNodes,
            element::Nodes,
            multi::{Multi, multi_root},
            multi_inputs,
            range::range_root,
        },
    },
};
use crate::formal_hash::{bytes_eq, same};
use alloc::vec::Vec;
use terms::{all_reflexive, descends, is_collision, merkle_preconditions, reflexive, selects};

/// **Production's range verifier binds every location it opens, or collides.** (Safety.) Two range
/// proofs `input.a` and `input.b` whose ranges both hold `input.location`, that give different
/// elements there and that production's public `Proof::verify_range_inclusion` accepts against
/// the same `input.root` with the hasher `hasher` yield a collision in the hash, unless `D`'s
/// `==` accepts as `input.root` two reconstructed roots whose bytes differ. Both proofs are the
/// adversary's, including the ranges, the leaf counts, the inactive peaks and the root. The
/// claim does not call `verify_element_inclusion`, which tests and the fuzzer compare with the
/// verifier of a range of one element. It rules out a server that proves a range disagreeing with
/// another proof under the same root. The ranges may start and end anywhere, so the location may
/// sit in different peaks of different layouts, and a verifier that did not tie each element to
/// its position would break it; so would one that used another leaf count, inactive peaks, start
/// or elements than the caller gave, or ignored an error.
/// Link to production: calls `<Bagging as PartialEq>::eq`, `<Position as Deref>::deref`, `<Position as TryFrom>::try_from`, `Bagging::domain`, `Location::as_u64`, `Location::new`, `Position::new`, `Proof::verify_range_inclusion`.
/// Depends 64% on formal code (statement 8%, assumptions 0%, plumbing 56%) of 1770 lines.
pub(crate) fn verify_range_binding<
    F: AssumedFamily,
    H: commonware_cryptography::Hasher,
    E: AsRef<[u8]>,
>(
    hasher: &Standard<H>,
    input: &inputs::VerifyRangeBinding<F, H::Digest, E>,
) -> bool {
    let root = &input.root;
    let location = input.location;
    let pa = &input.a.proof;
    let sa: Location<F> = input.a.start;
    let ea: &[E] = &input.a.elements;
    let pb = &input.b.proof;
    let sb: Location<F> = input.b.start;
    let eb: &[E] = &input.b.elements;
    let (i, j) = match merkle_preconditions(input) {
        Some(indices) => indices,
        None => return true,
    };
    let (a, b) = (ea[i].as_ref(), eb[j].as_ref());
    let nodes = FamilyNodes::<F, _>::new(hasher);
    if !pa.verify_range_inclusion(hasher, sa, ea, root)
        || !pb.verify_range_inclusion(hasher, sb, eb, root)
    {
        return true;
    }
    let (na, ia, da): (u64, usize, &[H::Digest]) =
        (pa.leaves.as_u64(), pa.inactive_peaks, &pa.digests);
    let (nb, ib, db): (u64, usize, &[H::Digest]) =
        (pb.leaves.as_u64(), pb.inactive_peaks, &pb.digests);
    let mut unused = Vec::new();
    match (
        range_root(
            &nodes,
            na,
            ia,
            sa.as_u64(),
            ea.len() as u64,
            ea,
            da,
            false,
            &mut unused,
        ),
        range_root(
            &nodes,
            nb,
            ib,
            sb.as_u64(),
            eb.len() as u64,
            eb,
            db,
            false,
            &mut unused,
        ),
    ) {
        (Ok(ra), Ok(rb)) => {
            // Both equal `root` under `D`'s `==`, which need not be byte equality.
            if !same(&ra, &rb) {
                return true;
            }
            match extract_range(
                &nodes,
                location,
                a,
                b,
                na,
                ia,
                sa.as_u64(),
                ea,
                da,
                nb,
                ib,
                sb.as_u64(),
                eb,
                db,
            ) {
                None => false,
                Some(collision) => is_collision(&nodes, a, b, collision),
            }
        }
        _ => false,
    }
}

/// **Production's multi-proof verifier binds every location it selects, or collides.** (Safety.)
/// Two multi-proofs `input.a` and `input.b` that both select `input.location`, at the index
/// `input.index_a` of the elements of `input.a` and `input.index_b` of those of `input.b`, that
/// give different elements there and that production's public `Proof::verify_multi_inclusion`
/// accepts against the same `input.root` with the hasher `hasher` yield a collision in the hash,
/// unless `D`'s `==` accepts as `input.root` two reconstructed roots whose bytes differ. The
/// elements are compared as `E`'s `as_ref` reads them, which is what the verifier reads. Both
/// proofs are the adversary's, including the selected locations, the leaf counts, the inactive
/// peaks and the root, and so are the indices; the positions of the digests are those that
/// production's `multi_proof_positions` gives.
/// It rules out a server that proves another element at a location through
/// `verify_multi_inclusion`. A verifier that did not tie each element to its location would break
/// it, and so would one that used other elements, leaf count or inactive peaks than the caller gave.
/// Link to production: calls `<Bagging as PartialEq>::eq`, `<Position as Deref>::deref`, `<Position as TryFrom>::try_from`, `Bagging::domain`, `Location::as_u64`, `Location::new`, `Position::as_u64`, `Position::new`, `Proof::verify_multi_inclusion`, `merkle::multi_proof_positions`.
/// Depends 66% on formal code (statement 7%, assumptions 0%, plumbing 59%) of 1451 lines.
pub(crate) fn verify_multi_binding<
    F: AssumedFamily,
    H: commonware_cryptography::Hasher,
    E: AsRef<[u8]>,
>(
    hasher: &Standard<H>,
    input: &inputs::VerifyMultiBinding<F, H::Digest, E>,
) -> bool {
    let root = &input.root;
    let location = input.location;
    let pa = &input.a.proof;
    let ea: &[(Location<F>, E)] = &input.a.elements;
    let ka = input.index_a;
    let pb = &input.b.proof;
    let eb: &[(Location<F>, E)] = &input.b.elements;
    let kb = input.index_b;
    // Slices of `usize::MAX` entries cannot exist, and a multi-proof of `n` elements can read up
    // to `63 * n + 64` positions, which do not fit in memory for `n >= usize::MAX / 64`.
    if pa.digests.len() == usize::MAX
        || pb.digests.len() == usize::MAX
        || ea.len() >= usize::MAX / 64
        || eb.len() >= usize::MAX / 64
    {
        return true;
    }
    if ka >= ea.len() || kb >= eb.len() {
        return true;
    }
    if ea[ka].0.as_u64() != location || eb[kb].0.as_u64() != location {
        return true;
    }
    let nodes = FamilyNodes::<F, _>::new(hasher);
    let (Some((la, xa, qa)), Some((lb, xb, qb))) = (multi_inputs(pa, ea), multi_inputs(pb, eb))
    else {
        return !pa.verify_multi_inclusion(hasher, ea, root)
            || !pb.verify_multi_inclusion(hasher, eb, root);
    };
    if !pa.verify_multi_inclusion(hasher, ea, root) || !pb.verify_multi_inclusion(hasher, eb, root)
    {
        return true;
    }
    let a = xa[ka];
    let b = xb[kb];
    if bytes_eq(a, b) {
        return true;
    }
    let (na, ia) = (pa.leaves.as_u64(), pa.inactive_peaks);
    let (nb, ib) = (pb.leaves.as_u64(), pb.inactive_peaks);
    let inputs_a = Multi {
        locations: &la,
        elements: &xa,
        positions: &qa,
        digests: &pa.digests,
    };
    let inputs_b = Multi {
        locations: &lb,
        elements: &xb,
        positions: &qb,
        digests: &pb.digests,
    };
    match (
        multi_root(&nodes, na, ia, &inputs_a),
        multi_root(&nodes, nb, ib, &inputs_b),
    ) {
        (Some(ra), Some(rb)) => {
            // Both equal `root` under `D`'s `==`, which need not be byte equality.
            if !same(&ra, &rb) {
                return true;
            }
            match extract_multi(&nodes, location, a, b, na, ia, &inputs_a, nb, ib, &inputs_b) {
                None => false,
                Some(collision) => is_collision(&nodes, a, b, collision),
            }
        }
        _ => false,
    }
}

/// **Production's multi-proof verifier accepts every honest multi-proof.** (Safety and liveness.)
/// For a structure whose leaf at each location `i` holds `input.elements[i]`, production's public
/// `Proof::verify_multi_inclusion` with the hasher `hasher` accepts, against the honest root for
/// `input.inactive` inactive peaks, the honest multi-proof of the strictly ascending selected
/// locations `input.chosen` with the elements there: the proof of `model::honest_multi_proof`,
/// whose digests are those of the honest nodes at the positions production's
/// `multi_proof_positions` selects.
///
/// The honest root and nodes are those that `range_root` of `environment/proof/range.rs`, which
/// production does not run, gives from all the leaves and no digest: the root it returns for the
/// range of every location, and the nodes it collects on the way, which are every node of every
/// peak. So the claim says that the witnesses `multi_proof_positions` selects are all that the
/// verifier reads, and that the verifier rebuilds the root of `range_root` on honest data.
///
/// The claim holds for every `AssumedFamily` and every hasher whose functions return. It returns
/// `true` without a check only if there is no such structure, because it would have more leaves than
/// `MAX_LEAVES` or fewer peaks than `input.inactive`, or if `D`'s `==` does not accept the honest
/// digests as equal to themselves. Any error of `range_root` fails the claim, and so do two honest
/// nodes at one position and a position that `multi_proof_positions` selects but that is not an
/// honest node's. The claim excludes structures of more than `usize::MAX / 4` leaves and selections
/// of `usize::MAX / 64` locations or more, which cannot exist in memory.
///
/// Without it, a verifier that rejects every proof would satisfy `verify_multi_binding`, and so
/// would a `multi_proof_positions` that left out a witness the verifier needs, which would make
/// every proof production builds fail. The claim pins the root to the one `range_root` gives.
/// Link to production: calls `<Bagging as PartialEq>::eq`, `<Location as Deref>::deref`, `<Position as Deref>::deref`, `<Position as TryFrom>::try_from`, `Bagging::domain`, `Location::as_u64`, `Location::new`, `Position::new`, `Proof::verify_multi_inclusion`.
/// Depends 56% on formal code (statement 9%, assumptions 7%, plumbing 40%) of 1096 lines.
pub(crate) fn multi_completeness<
    F: AssumedFamily,
    H: commonware_cryptography::Hasher,
    E: AsRef<[u8]>,
>(
    hasher: &Standard<H>,
    input: &inputs::MultiCompleteness<F, E>,
) -> bool {
    let inactive = input.inactive;
    let elements: &[E] = &input.elements;
    let chosen: &[(Location<F>, E)] = &input.chosen;
    if elements.len() > usize::MAX / 4 || chosen.len() >= usize::MAX / 64 {
        return true;
    }
    let leaves = elements.len() as u64;
    if chosen.len() == 0 || !selects(chosen, elements, 0) {
        return true;
    }
    let nodes = FamilyNodes::<F, _>::new(hasher);
    match nodes.peaks(leaves) {
        Some(peaks) if inactive <= peaks.len() => {}
        Some(_) => return true,
        None => return leaves > *F::MAX_LEAVES,
    }
    let mut honest_nodes = Vec::new();
    let honest = match range_root(
        &nodes,
        leaves,
        inactive,
        0,
        leaves,
        elements,
        &[],
        true,
        &mut honest_nodes,
    ) {
        Ok(honest) => honest,
        Err(_) => return false,
    };
    let mut sorted_positions = Vec::new();
    let mut sorted_digests = Vec::new();
    sort_nodes(&honest_nodes, 0, &mut sorted_positions, &mut sorted_digests);
    if descends(&sorted_positions, 0) {
        return false;
    }
    if !reflexive(&honest) || !all_reflexive(&sorted_digests, 0) {
        return true;
    }
    match honest_multi_proof(leaves, inactive, chosen, &sorted_positions, &sorted_digests) {
        Some(proof) => proof.verify_multi_inclusion(hasher, chosen, &honest),
        None => false,
    }
}

/// **Production's range prover and verifiers accept every honest range proof.** (Safety and
/// liveness.) For a
/// structure whose leaf at each location `i` holds `input.elements[i]`, production's prover
/// (`RangePlan::new` and `RangePlan::build`) builds a proof of the `input.count` locations from
/// `input.start` that commits `input.inactive` inactive peaks, reading each digest from the
/// structure's honest nodes by position (`honest_node`), and production's public
/// `Proof::verify_range_inclusion` accepts it with the honest root, and so does
/// `verify_element_inclusion` for a range of one location.
///
/// The honest root and nodes are those that `range_root` gives from all the leaves and no digest, as in `multi_completeness`. The claim returns `true` without a check only
/// if the range is empty or not within the leaves, if there is no such structure, because it would
/// have more leaves than `MAX_LEAVES` or fewer peaks than `input.inactive`, or if `D`'s `==` does
/// not accept the honest digests as equal to themselves. Any error of `range_root` or the prover, two
/// honest nodes at one position and any rejection fail the claim. The claim excludes structures of
/// more than `usize::MAX / 4` leaves, which cannot exist in memory.
///
/// Without it, a verifier that rejects every proof would satisfy `verify_range_binding`, and so
/// would a prover that lays out the digests in another order than the verifier reads them:
/// another split of the peaks around the range into accumulators and listed peaks, or the
/// siblings in another order. The claim pins the root to the one `range_root` gives.
/// Link to production: calls `<Bagging as PartialEq>::eq`, `<Location as Deref>::deref`, `<Position as Deref>::deref`, `<Position as TryFrom>::try_from`, `Bagging::domain`, `Location::new`, `Position::new`, `Proof::verify_element_inclusion`, `Proof::verify_range_inclusion`, `RangePlan::build`, `RangePlan::new`.
/// Depends 44% on formal code (statement 8%, assumptions 2%, plumbing 34%) of 1290 lines.
pub(crate) fn range_completeness<
    F: AssumedFamily,
    H: commonware_cryptography::Hasher,
    E: AsRef<[u8]>,
>(
    hasher: &Standard<H>,
    input: &inputs::RangeCompleteness<E>,
) -> bool {
    let inactive = input.inactive;
    let elements: &[E] = &input.elements;
    let start = input.start;
    let count = input.count;
    if elements.len() > usize::MAX / 4 {
        return true;
    }
    let leaves = elements.len() as u64;
    if count == 0 || start >= leaves || count > leaves - start {
        return true;
    }
    let end = start + count;
    let nodes = FamilyNodes::<F, _>::new(hasher);
    match nodes.peaks(leaves) {
        Some(peaks) if inactive <= peaks.len() => {}
        Some(_) => return true,
        None => return leaves > *F::MAX_LEAVES,
    }
    let mut honest_nodes = Vec::new();
    let honest = match range_root(
        &nodes,
        leaves,
        inactive,
        0,
        leaves,
        elements,
        &[],
        true,
        &mut honest_nodes,
    ) {
        Ok(honest) => honest,
        Err(_) => return false,
    };
    let mut sorted_positions = Vec::new();
    let mut sorted_digests = Vec::new();
    sort_nodes(&honest_nodes, 0, &mut sorted_positions, &mut sorted_digests);
    if descends(&sorted_positions, 0) {
        return false;
    }
    if !reflexive(&honest) || !all_reflexive(&sorted_digests, 0) {
        return true;
    }
    let plan = match RangePlan::new(
        Location::new(leaves),
        Location::new(start)..Location::new(end),
    ) {
        Ok(plan) => plan,
        Err(_) => return false,
    };
    let proof = match plan.build(hasher, inactive, |position: Position<F>| {
        honest_node(&sorted_positions, &sorted_digests, *position)
    }) {
        Ok(proof) => proof,
        Err(_) => return false,
    };
    let range: &[E] = &elements[start as usize..end as usize];
    if !proof.verify_range_inclusion(hasher, Location::new(start), range, &honest) {
        return false;
    }
    count != 1
        || proof.verify_element_inclusion(
            hasher,
            Location::new(start),
            elements[start as usize].as_ref(),
            &honest,
        )
}
