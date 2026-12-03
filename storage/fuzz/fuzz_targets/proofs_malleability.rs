#![no_main]

use arbitrary::Arbitrary;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_storage::{
    bmt::Builder as BmtBuilder,
    merkle::{
        Bagging,
        Bagging::ForwardFold,
        Family as MerkleFamily, Location,
        hasher::Standard,
        mem::Mem,
        mmb, mmr, multi_proof_positions,
        spec::{check_element_claims, check_multi_claims, check_range_claims},
        verification,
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

fn supported_root_specs<F: MerkleFamily>(merkle: &Mem<F, Digest>) -> Vec<(Bagging, usize)> {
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

fn fuzz_element_proof<F: MerkleFamily>(input: &FuzzInput, digests: &[Digest]) {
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

    for (bagging, inactive_peaks) in supported_root_specs(&merkle) {
        let hasher = Standard::<Sha256>::new(bagging);
        let root = merkle.root(&hasher, inactive_peaks).unwrap();
        for (leaf, element) in digests.iter().enumerate() {
            let loc = Location::<F>::new(leaf as u64);
            let original_proof = merkle.proof(&hasher, loc, inactive_peaks).unwrap();
            assert!(original_proof.verify_element_inclusion(&hasher, loc, element, &root));

            // The claims proved in Lean (storage/src/merkle/spec.rs) hold for this
            // leaf, with the original and each mutated proof as the adversary's.
            // An element other than the stored one, for the claims' adversarial proofs.
            let forged = &digests[(leaf + 1) % digests.len()];
            assert!(check_element_claims::<F, _>(
                &hasher,
                &elements,
                leaf as u64,
                &original_proof,
                forged,
                &original_proof,
            ));

            let mut mutated_proof = original_proof.clone();
            mutated_proof.inactive_peaks ^= input.inactive_peaks_mask.get();
            assert_ne!(mutated_proof, original_proof);
            assert!(!mutated_proof.verify_element_inclusion(&hasher, loc, element, &root));

            for mutation in &input.mutations {
                let mut mutated_proof = original_proof.clone();
                mutate_proof_bytes(&mut mutated_proof, mutation, &256);
                if mutated_proof != original_proof {
                    assert!(!mutated_proof.verify_element_inclusion(&hasher, loc, element, &root));
                }
                assert!(check_element_claims::<F, _>(
                    &hasher,
                    &elements,
                    leaf as u64,
                    &original_proof,
                    forged,
                    &mutated_proof,
                ));
            }
        }
    }
}

fn fuzz_multi_proof<F: MerkleFamily>(input: &FuzzInput, digests: &[Digest]) {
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

    // The formally verified multi-proof binding claim, at every selected location, against the
    // proof with that element changed, a proof of that location alone, and each mutated proof.
    for (index, location) in selected.iter().enumerate() {
        let mut changed = bytes.clone();
        changed[index][0] ^= 1;
        assert!(check_multi_claims::<F, _>(
            &hasher, *location, &selected, &bytes, &proof, &selected, &changed, &proof,
        ));
        let single = prove(&[*location]);
        assert!(check_multi_claims::<F, _>(
            &hasher,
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
            assert!(check_multi_claims::<F, _>(
                &hasher, *location, &selected, &bytes, &proof, &selected, &changed, &mutated,
            ));
        }
    }
}

fn fuzz_range_proof<F: MerkleFamily>(input: &FuzzInput, digests: &[Digest]) {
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
    let root = merkle.root(&hasher, 0).unwrap();

    let (start_idx, range_len) = if digests.is_empty() || input.positions.is_empty() {
        (0, 0)
    } else if input.positions.len() == 1 {
        let i = (input.positions[0] as usize) % digests.len();
        (i, 1)
    } else {
        let i1 = (input.positions[0] as usize) % digests.len();
        let i2 = (input.positions[1] as usize) % digests.len();
        (i1.min(i2), i1.abs_diff(i2) + 1)
    };
    let start_loc = Location::<F>::new(start_idx as u64);
    let Ok(original_proof) =
        merkle.range_proof(&hasher, start_loc..start_loc + range_len as u64, 0)
    else {
        return;
    };
    let range_elements: Vec<Digest> = digests[start_idx..start_idx + range_len].to_vec();
    assert!(original_proof.verify_range_inclusion(&hasher, start_loc, &range_elements, &root));

    // The formally verified range binding claim, at every location of the range, against the
    // original proof with one element changed and against each mutated proof.
    let bytes: Vec<Vec<u8>> = range_elements.iter().map(|d| d.as_ref().to_vec()).collect();
    for offset in 0..range_len {
        let location = start_idx as u64 + offset as u64;
        let mut changed = bytes.clone();
        changed[offset][0] ^= 1;
        assert!(check_range_claims::<F, _>(
            &hasher,
            location,
            start_idx as u64,
            &bytes,
            &original_proof,
            start_idx as u64,
            &changed,
            &original_proof,
        ));
        for mutation in &input.mutations {
            let mut mutated_proof = original_proof.clone();
            mutate_proof_bytes(&mut mutated_proof, mutation, &256);
            assert!(check_range_claims::<F, _>(
                &hasher,
                location,
                start_idx as u64,
                &bytes,
                &original_proof,
                start_idx as u64,
                &changed,
                &mutated_proof,
            ));
        }
    }

    let mut mutated_proof = original_proof.clone();
    mutated_proof.inactive_peaks ^= input.inactive_peaks_mask.get();
    assert_ne!(mutated_proof, original_proof);
    assert!(!mutated_proof.verify_range_inclusion(&hasher, start_loc, &range_elements, &root));

    for mutation in &input.mutations {
        let mut mutated_proof = original_proof.clone();
        mutate_proof_bytes(&mut mutated_proof, mutation, &256);
        if mutated_proof != original_proof {
            assert!(!mutated_proof.verify_range_inclusion(
                &hasher,
                start_loc,
                &range_elements,
                &root
            ));
        }
    }

    for (bagging, inactive_peaks) in supported_root_specs(&merkle) {
        let hasher = Standard::<Sha256>::new(bagging);
        let root = merkle.root(&hasher, inactive_peaks).unwrap();
        let Ok(original_proof) = block_on(verification::historical_range_proof(
            &hasher,
            &merkle,
            merkle.leaves(),
            start_loc..start_loc + range_len as u64,
            inactive_peaks,
        )) else {
            continue;
        };
        assert!(original_proof.verify_range_inclusion(&hasher, start_loc, &range_elements, &root));

        let mut mutated_proof = original_proof.clone();
        mutated_proof.inactive_peaks ^= input.inactive_peaks_mask.get();
        assert_ne!(mutated_proof, original_proof);
        assert!(!mutated_proof.verify_range_inclusion(&hasher, start_loc, &range_elements, &root));

        for mutation in &input.mutations {
            let mut mutated_proof = original_proof.clone();
            mutate_proof_bytes(&mut mutated_proof, mutation, &256);
            if mutated_proof != original_proof {
                assert!(!mutated_proof.verify_range_inclusion(
                    &hasher,
                    start_loc,
                    &range_elements,
                    &root
                ));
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
            fuzz_element_proof::<mmr::Family>(&input, &digests);
            fuzz_element_proof::<mmb::Family>(&input, &digests);
        }
        ProofType::MerkleMulti => {
            fuzz_range_proof::<mmr::Family>(&input, &digests);
            fuzz_range_proof::<mmb::Family>(&input, &digests);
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
