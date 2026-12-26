#![no_main]

use arbitrary::Arbitrary;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_storage::{
    bmt::Builder as BmtBuilder,
    merkle::{
        Bagging,
        Bagging::ForwardFold,
        Location, Proof,
        formal::{
            AssumedFamily, check, check_multi_verifier, check_range_verifier, multi_binding_claims,
            multi_completeness_claim, range_claims, range_completeness_claim,
        },
        hasher::Standard,
        mem::Mem,
        mmb, mmr, multi_proof_positions, verification,
    },
};
use futures::executor::block_on;
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeSet, num::NonZeroUsize};

const MAX_MUTATIONS: usize = 50;

#[derive(Arbitrary, Debug, Clone)]
enum Mutation {
    FlipBit { position: u16, bit_idx: u8 },
    InsertByte { position: u16, value: u8 },
    DeleteByte { position: u16 },
    ReplaceByte { position: u16, value: u8 },
    SwapBytes { pos1: u16, pos2: u16 },
}

#[derive(Arbitrary, Debug)]
enum ProofType {
    Merkle,
    MerkleMulti,
    Bmt,
    BmtMulti,
}

#[derive(Debug)]
struct FuzzInput {
    proof: ProofType,
    mutations: Vec<Mutation>,
    positions: Vec<u8>,
    elements: Vec<u8>,
    /// Non-zero XOR mask applied to `inactive_peaks` to drive its mutation. The mask is non-zero
    /// so the mutated value is guaranteed to differ from the original.
    inactive_peaks_mask: NonZeroUsize,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let num_elements: u8 = u.arbitrary()?;
        let proof = u.arbitrary()?;
        let num_mutations = u.int_in_range(1..=MAX_MUTATIONS)?;
        let mutations = (0..num_mutations)
            .map(|_| Mutation::arbitrary(u))
            .collect::<Result<Vec<_>, _>>()?;
        let num_positions = u.int_in_range(0..=num_elements)?;
        let positions = (0..num_positions)
            .map(|_| u.arbitrary::<u8>())
            .collect::<Result<Vec<_>, _>>()?;
        let elements = (0..num_elements)
            .map(|_| u.arbitrary::<u8>())
            .collect::<Result<Vec<_>, _>>()?;
        let inactive_peaks_mask = NonZeroUsize::new(u.int_in_range(1..=usize::MAX)?).unwrap();
        Ok(FuzzInput {
            proof,
            mutations,
            positions,
            elements,
            inactive_peaks_mask,
        })
    }
}

fn mutate_proof_bytes<P, C>(proof: &mut P, mutation: &Mutation, cfg: &C)
where
    P: Encode + Decode<Cfg = C>,
{
    let serialized = proof.encode();
    let mut bytes = serialized.to_vec();
    let mutated = match mutation {
        Mutation::FlipBit { position, bit_idx } => {
            if bytes.is_empty() {
                return;
            }
            let idx = (*position as usize) % bytes.len();
            bytes[idx] ^= 1 << (bit_idx % 8);
            true
        }
        Mutation::InsertByte { position, value } => {
            let pos = (*position as usize) % (bytes.len() + 1);
            bytes.insert(pos, *value);
            true
        }
        Mutation::DeleteByte { position } => {
            if bytes.is_empty() {
                return;
            }
            let pos = (*position as usize) % bytes.len();
            bytes.remove(pos);
            true
        }
        Mutation::ReplaceByte { position, value } => {
            if bytes.is_empty() {
                return;
            }
            let pos = (*position as usize) % bytes.len();
            bytes[pos] = *value;
            true
        }
        Mutation::SwapBytes { pos1, pos2 } => {
            if bytes.len() < 2 {
                return;
            }
            let p1 = (*pos1 as usize) % bytes.len();
            let p2 = (*pos2 as usize) % bytes.len();
            if p1 != p2 {
                bytes.swap(p1, p2);
                true
            } else {
                false
            }
        }
    };
    if mutated && let Ok(m) = P::decode_cfg(bytes, cfg) {
        *proof = m;
    }
}

/// Whether the formally verified multi-proof binding claims hold at `location` for the two
/// multi-proofs under `root`, or `true` if one of them does not select it.
#[allow(clippy::too_many_arguments)]
fn multi_claim_holds<F: AssumedFamily>(
    hasher: &Standard<Sha256>,
    root: &Digest,
    location: u64,
    honest_locations: &[u64],
    honest_elements: &[Vec<u8>],
    honest: &Proof<F, Digest>,
    other_locations: &[u64],
    other_elements: &[Vec<u8>],
    other: &Proof<F, Digest>,
) -> bool {
    multi_binding_claims(
        root,
        location,
        honest_locations,
        honest_elements,
        honest,
        other_locations,
        other_elements,
        other,
    )
    .is_none_or(|claims| claims.iter().all(|claim| check::<F, _>(hasher, claim)))
}

/// Production's verdict on `other`, the adversary's proof of `other_elements` from
/// `other_start`, against `root` of the structure whose leaf at each location `i` holds
/// `elements[i]`, after checking that production accepts `honest`, the structure's proof of the
/// `count` elements from `start`, that production agrees with the proved reconstruction on
/// both proofs, and that every claim [`range_claims`] gives for the two holds. Returns `None`
/// if a check fails: with SHA-256, a failed binding claim would show a hash collision, and a failed
/// comparison a divergence between the proved reconstruction and the rest of the verifier.
#[allow(clippy::too_many_arguments)]
fn range_verdict<F: AssumedFamily>(
    hasher: &Standard<Sha256>,
    elements: &[Vec<u8>],
    root: &Digest,
    start: u64,
    count: u64,
    honest: &Proof<F, Digest>,
    other_start: u64,
    other_elements: &[Vec<u8>],
    other: &Proof<F, Digest>,
) -> Option<bool> {
    let honest_elements = &elements[start as usize..(start + count) as usize];
    if check_range_verifier::<F, _>(hasher, root, honest, start, honest_elements) != Some(true) {
        return None;
    }
    let accepted = check_range_verifier::<F, _>(hasher, root, other, other_start, other_elements)?;
    range_claims::<F, _>(
        elements,
        root,
        start,
        count,
        honest,
        other_start,
        other_elements,
        other,
    )
    .iter()
    .all(|claim| check::<F, _>(hasher, claim))
    .then_some(accepted)
}

fn supported_root_specs<F: AssumedFamily>(merkle: &Mem<F, Digest>) -> Vec<(Bagging, usize)> {
    let peak_count = F::peaks(merkle.size()).count();
    let mut specs = Vec::with_capacity(2 * (peak_count + 1));
    let mut push_unique = |spec| {
        if !specs.contains(&spec) {
            specs.push(spec);
        }
    };
    for inactive_peaks in 0..=peak_count {
        push_unique((Bagging::ForwardFold, inactive_peaks));
        push_unique((Bagging::BackwardFold, inactive_peaks));
    }
    specs
}

fn fuzz_multi_proof<F: AssumedFamily>(input: &FuzzInput, digests: &[Digest]) {
    if digests.is_empty() || input.positions.is_empty() {
        return;
    }
    let hasher = Standard::<Sha256>::new(ForwardFold);
    let mut merkle = Mem::<F, Digest>::new();
    let batch = {
        let mut batch = merkle.new_batch();
        for digest in digests {
            batch = batch.add(&hasher, digest);
        }
        batch.merkleize(&merkle, &hasher)
    };
    merkle.apply_batch(&batch).unwrap();
    let leaves = merkle.leaves();

    // A multi-proof of the selected locations, read from the structure.
    let prove = |selected: &[u64]| {
        let locations: Vec<_> = selected.iter().map(|l| Location::<F>::new(*l)).collect();
        commonware_storage::merkle::Proof::<F, Digest> {
            leaves,
            inactive_peaks: 0,
            digests: multi_proof_positions(leaves, &locations)
                .unwrap()
                .into_iter()
                .map(|pos| merkle.get_node(pos).unwrap())
                .collect(),
        }
    };
    let selected: Vec<u64> = input
        .positions
        .iter()
        .map(|p| *p as u64 % digests.len() as u64)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let bytes: Vec<Vec<u8>> = selected
        .iter()
        .map(|l| digests[*l as usize].as_ref().to_vec())
        .collect();
    let proof = prove(&selected);

    // The formally verified completeness claim: production's verifier accepts the honest
    // multi-proof with the honest root, under every bagging and inactive-peak count.
    let leaf_bytes: Vec<Vec<u8>> = digests.iter().map(|d| d.as_ref().to_vec()).collect();
    for (bagging, inactive_peaks) in supported_root_specs(&merkle) {
        let bagged = Standard::<Sha256>::new(bagging);
        assert!(check::<F, _>(
            &bagged,
            &multi_completeness_claim::<F, Digest>(&leaf_bytes, inactive_peaks, &selected)
        ));
    }

    // Completeness: the honest multi-proof is accepted, as the proved reconstruction reads it.
    let root = merkle.root(&hasher, 0).unwrap();
    let pairs: Vec<_> = selected
        .iter()
        .zip(&bytes)
        .map(|(l, b)| (Location::<F>::new(*l), b))
        .collect();
    assert!(proof.verify_multi_inclusion(&hasher, &pairs, &root));
    assert!(check_multi_verifier::<F, _>(
        &hasher, &selected, &bytes, &proof, &root
    ));

    // Strictness: locations that repeat or descend are rejected, however the elements and
    // digests are arranged, and the proved reconstruction agrees.
    let mut repeated_locations = selected.clone();
    let mut repeated_bytes = bytes.clone();
    repeated_locations.insert(0, selected[0]);
    repeated_bytes.insert(0, bytes[0].clone());
    let mut changed_repeat = repeated_bytes.clone();
    changed_repeat[0][0] ^= 1;
    let mut reversed_locations = selected.clone();
    reversed_locations.reverse();
    let mut reversed_bytes = bytes.clone();
    reversed_bytes.reverse();
    let mut cases = vec![
        (repeated_locations, repeated_bytes),
        (selected.iter().chain(&selected[..1]).copied().collect(), {
            let mut b = bytes.clone();
            b.push(bytes[0].clone());
            b
        }),
    ];
    cases.push((cases[0].0.clone(), changed_repeat));
    if selected.len() > 1 {
        cases.push((reversed_locations, reversed_bytes));
    }
    for (locations, elements) in &cases {
        let pairs: Vec<_> = locations
            .iter()
            .zip(elements)
            .map(|(l, b)| (Location::<F>::new(*l), b))
            .collect();
        assert!(!proof.verify_multi_inclusion(&hasher, &pairs, &root));
        assert!(check_multi_verifier::<F, _>(
            &hasher, locations, elements, &proof, &root
        ));
    }
    for mutation in &input.mutations {
        let mut mutated = proof.clone();
        mutate_proof_bytes(&mut mutated, mutation, &256);
        assert!(check_multi_verifier::<F, _>(
            &hasher, &selected, &bytes, &mutated, &root
        ));
    }

    // The formally verified multi-proof binding claim, at every selected location, against the
    // proof with that element changed, a proof of that location alone, and each mutated proof.
    for (index, location) in selected.iter().enumerate() {
        let mut changed = bytes.clone();
        changed[index][0] ^= 1;
        assert!(multi_claim_holds::<F>(
            &hasher, &root, *location, &selected, &bytes, &proof, &selected, &changed, &proof,
        ));
        let single = prove(&[*location]);
        assert!(multi_claim_holds::<F>(
            &hasher,
            &root,
            *location,
            &selected,
            &bytes,
            &proof,
            &[*location],
            &[changed[index].clone()],
            &single,
        ));
        for mutation in &input.mutations {
            let mut mutated = proof.clone();
            mutate_proof_bytes(&mut mutated, mutation, &256);
            assert!(multi_claim_holds::<F>(
                &hasher, &root, *location, &selected, &bytes, &proof, &selected, &changed,
                &mutated,
            ));
        }
    }
}

/// Range proofs of every single element and of the input's range, under every bagging and
/// inactive-peak count the structure supports: production's verdict on the honest proof, the
/// honest proof with an element changed, the proof with its inactive peaks changed and each mutated
/// proof, and the formally verified claims about each, all through `range_verdict`.
fn fuzz_range_proof<F: AssumedFamily>(input: &FuzzInput, digests: &[Digest]) {
    if digests.is_empty() {
        return;
    }
    let build_hasher = Standard::<Sha256>::new(ForwardFold);
    let mut merkle = Mem::<F, Digest>::new();
    let batch = {
        let mut batch = merkle.new_batch();
        for digest in digests {
            batch = batch.add(&build_hasher, digest);
        }
        batch.merkleize(&merkle, &build_hasher)
    };
    merkle.apply_batch(&batch).unwrap();
    let elements: Vec<Vec<u8>> = digests.iter().map(|digest| digest.to_vec()).collect();

    // Every single element, and the input's range when it is longer.
    let mut ranges: Vec<(u64, u64)> = (0..digests.len() as u64).map(|i| (i, 1)).collect();
    if input.positions.len() > 1 {
        let i1 = (input.positions[0] as usize) % digests.len();
        let i2 = (input.positions[1] as usize) % digests.len();
        if i1 != i2 {
            ranges.push((i1.min(i2) as u64, (i1.abs_diff(i2) + 1) as u64));
        }
    }

    for (bagging, inactive_peaks) in supported_root_specs(&merkle) {
        let hasher = Standard::<Sha256>::new(bagging);
        let root = merkle.root(&hasher, inactive_peaks).unwrap();
        for &(start, count) in &ranges {
            let range = Location::<F>::new(start)..Location::<F>::new(start + count);
            let original_proof = merkle
                .range_proof(&hasher, range.clone(), inactive_peaks)
                .unwrap();
            let historical = block_on(verification::historical_range_proof(
                &hasher,
                &merkle,
                merkle.leaves(),
                range,
                inactive_peaks,
            ))
            .unwrap();
            assert_eq!(historical, original_proof);
            let honest = &elements[start as usize..(start + count) as usize];

            // Production's prover and verifiers agree on the honest proof of the range.
            assert!(check::<F, _>(
                &hasher,
                &range_completeness_claim::<F, Digest>(&elements, inactive_peaks, start, count)
            ));

            // Production's verdict on `other` for `other_elements` from `start`, after the claims.
            let check = |other_elements: &[Vec<u8>], other: &Proof<F, Digest>| {
                range_verdict::<F>(
                    &hasher,
                    &elements,
                    &root,
                    start,
                    count,
                    &original_proof,
                    start,
                    other_elements,
                    other,
                )
            };
            let changed = |offset: usize| {
                let mut changed = honest.to_vec();
                changed[offset][0] ^= 1;
                changed
            };

            assert_eq!(check(honest, &original_proof), Some(true));
            for offset in 0..count as usize {
                assert_eq!(check(&changed(offset), &original_proof), Some(false));
            }

            let mut mutated_proof = original_proof.clone();
            mutated_proof.inactive_peaks ^= input.inactive_peaks_mask.get();
            assert_ne!(mutated_proof, original_proof);
            assert_eq!(check(honest, &mutated_proof), Some(false));

            for (index, mutation) in input.mutations.iter().enumerate() {
                let mut mutated_proof = original_proof.clone();
                mutate_proof_bytes(&mut mutated_proof, mutation, &256);
                let unchanged = mutated_proof == original_proof;
                assert_eq!(check(honest, &mutated_proof), Some(unchanged));
                assert_eq!(
                    check(&changed(index % count as usize), &mutated_proof),
                    Some(false)
                );
            }
        }
    }
}

fn fuzz(input: FuzzInput) {
    let digests: Vec<Digest> = input
        .elements
        .iter()
        .map(|&v| Sha256::hash(&[&[v]]))
        .collect();

    match input.proof {
        ProofType::Merkle => {
            fuzz_range_proof::<mmr::Family>(&input, &digests);
            fuzz_range_proof::<mmb::Family>(&input, &digests);
        }
        ProofType::MerkleMulti => {
            fuzz_multi_proof::<mmr::Family>(&input, &digests);
            fuzz_multi_proof::<mmb::Family>(&input, &digests);
        }
        ProofType::Bmt => {
            let mut builder = BmtBuilder::<Sha256>::new(digests.len());
            for digest in &digests {
                builder.add(digest);
            }
            let tree = builder.build();
            let root = tree.root();

            for (idx, digest) in digests.iter().enumerate() {
                let original_proof = tree.proof(idx as u32).unwrap();
                assert!(
                    original_proof
                        .verify_element_inclusion::<Sha256>(idx as u32, digest, &root)
                        .is_ok()
                );

                for mutation in &input.mutations {
                    let mut mutated_proof = original_proof.clone();
                    mutate_proof_bytes(&mut mutated_proof, mutation, &1);
                    if mutated_proof != original_proof {
                        assert!(
                            mutated_proof
                                .verify_element_inclusion::<Sha256>(idx as u32, digest, &root)
                                .is_err()
                        );
                    }
                }
            }
        }
        ProofType::BmtMulti => {
            let mut builder = BmtBuilder::<Sha256>::new(digests.len());
            for digest in &digests {
                builder.add(digest);
            }
            let tree = builder.build();
            let root = tree.root();

            // Multi-proofs take strictly ascending positions
            let positions: Vec<u32> = input
                .positions
                .iter()
                .filter(|_| !digests.is_empty())
                .map(|&p| (p as u32) % (digests.len() as u32))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();

            let Ok(original_proof) = tree.multi_proof(&positions) else {
                return;
            };
            let elements: Vec<(u32, Digest)> = positions
                .iter()
                .map(|&p| (p, digests[p as usize]))
                .collect();

            assert!(
                original_proof
                    .verify_multi_inclusion::<Sha256>(&elements, &root)
                    .is_ok()
            );

            for mutation in &input.mutations {
                let mut mutated_proof = original_proof.clone();
                mutate_proof_bytes(&mut mutated_proof, mutation, &positions.len());
                if mutated_proof != original_proof {
                    assert!(
                        mutated_proof
                            .verify_multi_inclusion::<Sha256>(&elements, &root)
                            .is_err()
                    );
                }
            }
        }
    }
}

fuzz_target!(|input: FuzzInput| fuzz(input));
