#![no_main]

use arbitrary::Arbitrary;
use commonware_codec::{Copying, Decode, Encode};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_storage::bmt::{Builder, Error, Proof};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug, Clone)]
enum BmtOperation {
    // Tree operations
    BuildTree {
        leaf_count: u8,
    },
    AddLeaf {
        value: u64,
    },
    BuildFromLeaves,
    GetRoot,
    // Proof operations
    GenerateProof {
        position: u32,
    },
    VerifyProof {
        leaf_value: u64,
        position: u32,
    },
    SerializeProof,
    DeserializeProof {
        data: Vec<u8>,
    },
    // Edge case operations
    BuildEmptyTree,
    BuildLargeTree {
        size: u8,
    },
    // Range proof operations
    GenerateRangeProof {
        start: u32,
        end: u32,
    },
    VerifyRangeProof {
        start_position: u32,
        leaf_values: Vec<u64>,
    },
    SerializeRangeProof,
    DeserializeRangeProof {
        data: Vec<u8>,
    },
    // Range proof edge cases
    RangeProofSingleElement {
        position: u32,
    },
    RangeProofFullTree,
    VerifyRangeProofWrongPosition {
        proof_start: u32,
        verify_start: u32,
        leaf_count: u8,
    },
    VerifyRangeProofWrongLeaves {
        start: u32,
        tampered_values: Vec<u64>,
    },
    // Multi-proof operations
    GenerateMultiProof {
        positions: Vec<u32>,
    },
    VerifyMultiProof {
        elements: Vec<(u64, u32)>,
    },
    DeserializeMultiProof {
        data: Vec<u8>,
        max_items: u8,
    },
    // Multi-proof edge cases
    MultiProofDuplicatePositions {
        position: u32,
        count: u8,
    },
    VerifyMultiProofWrongElements {
        tampered_elements: Vec<(u64, u32)>,
    },
    VerifyMultiProofPartialElements {
        skip_count: u8,
    },
    VerifyMultiProofCorrect,
    VerifyMultiProofUnsorted,
    VerifyMultiProofOutOfBounds {
        out_of_bounds_position: u32,
    },
    VerifyMultiProofEmptyElements,
    VerifyMultiProofWrongRoot {
        root_modifier: u64,
    },
    VerifyMultiProofSingleElement {
        position: u32,
    },
    VerifyMultiProofDuplicatePositions {
        position: u32,
    },
}

#[derive(Arbitrary, Debug)]
struct FuzzInput {
    operations: Vec<BmtOperation>,
}

fn fuzz(input: FuzzInput) {
    let mut builder: Option<Builder<Sha256>> = None;
    let mut tree = None;
    let mut proof: Option<Proof<Sha256Digest>> = None;
    let mut range_proof = None;
    let mut multi_proof: Option<Proof<Sha256Digest>> = None;
    let mut multi_proof_positions: Vec<u32> = Vec::new();
    let mut leaf_values = Vec::new();

    for op in input.operations.iter() {
        match op {
            BmtOperation::BuildTree { leaf_count } => {
                let count = (*leaf_count as usize).min(50); // Limit to avoid excessive memory usage
                builder = Some(Builder::new(count));
                leaf_values.clear();
            }

            BmtOperation::AddLeaf { value } => {
                if let Some(ref mut b) = builder {
                    let digest = Sha256::hash(&[&value.to_be_bytes()]);
                    b.add(&digest);
                    leaf_values.push(*value);
                }
            }

            BmtOperation::BuildFromLeaves => {
                if let Some(b) = builder.take() {
                    tree = Some(b.build());
                }
            }

            BmtOperation::GetRoot => {
                if let Some(ref t) = tree {
                    t.root();
                }
            }

            BmtOperation::GenerateProof { position } => {
                if let Some(ref t) = tree
                    && let Ok(p) = t.proof(*position)
                {
                    proof = Some(p);
                }
            }

            BmtOperation::VerifyProof {
                leaf_value,
                position,
            } => {
                if let (Some(p), Some(t)) = (&proof, &tree) {
                    let leaf_digest = Sha256::hash(&[&leaf_value.to_be_bytes()]);
                    let root = t.root();
                    let _ = p.verify_element_inclusion::<Sha256>(*position, &leaf_digest, &root);
                }
            }

            BmtOperation::SerializeProof => {
                if let Some(ref p) = proof {
                    let _ = p.encode();
                }
            }

            BmtOperation::DeserializeProof { data } => {
                // Use max_items=1 since we're fuzzing single-element proofs
                let _ = Proof::<Sha256Digest>::decode_cfg(Copying(data), &1);
            }

            BmtOperation::BuildEmptyTree => {
                let b = Builder::<Sha256>::new(0);
                tree = Some(b.build());
                leaf_values.clear();
            }

            BmtOperation::BuildLargeTree { size } => {
                let count = (*size as usize).min(100); // Limit size
                let mut b = Builder::<Sha256>::new(count);
                leaf_values.clear();

                for i in 0..count {
                    let digest = Sha256::hash(&[&(i as u64).to_be_bytes()]);
                    b.add(&digest);
                    leaf_values.push(i as u64);
                }
                tree = Some(b.build());
            }

            // Range proof operations
            BmtOperation::GenerateRangeProof { start, end } => {
                if let Some(ref t) = tree
                    && let Ok(rp) = t.range_proof(*start, *end)
                {
                    range_proof = Some(rp);
                }
            }

            BmtOperation::VerifyRangeProof {
                start_position,
                leaf_values,
            } => {
                if let (Some(rp), Some(t)) = (&range_proof, &tree) {
                    // Convert leaf values to digests
                    let leaf_digests: Vec<_> = leaf_values
                        .iter()
                        .map(|v| Sha256::hash(&[&v.to_be_bytes()]))
                        .collect();

                    // Verify range proof
                    let root = t.root();
                    let _ =
                        rp.verify_range_inclusion::<Sha256>(*start_position, &leaf_digests, &root);
                }
            }

            BmtOperation::SerializeRangeProof => {
                if let Some(ref rp) = range_proof {
                    let _ = rp.encode();
                }
            }

            BmtOperation::DeserializeRangeProof { data } => {
                // Use a reasonable max_items for range proof deserialization
                let _ = Proof::<Sha256Digest>::decode_cfg(Copying(data), &32);
            }

            // Range proof edge cases
            BmtOperation::RangeProofSingleElement { position } => {
                if let Some(ref t) = tree {
                    // Test single element range proof
                    if let Ok(rp) = t.range_proof(*position, *position) {
                        range_proof = Some(rp);
                    }
                }
            }

            BmtOperation::RangeProofFullTree => {
                if let Some(ref t) = tree {
                    let last_idx = leaf_values.len().saturating_sub(1) as u32;
                    if let Ok(rp) = t.range_proof(0, last_idx) {
                        range_proof = Some(rp);
                    }
                }
            }

            BmtOperation::VerifyRangeProofWrongPosition {
                proof_start,
                verify_start,
                leaf_count,
            } => {
                if let Some(ref t) = tree {
                    // Generate a range proof at proof_start position
                    let count = (*leaf_count as usize).clamp(1, 10);
                    let start_idx = *proof_start as usize;

                    // Ensure we have enough leaves and the range is valid
                    if start_idx < leaf_values.len() {
                        let actual_count = count.min(leaf_values.len() - start_idx);
                        let end = proof_start.saturating_add(actual_count as u32 - 1);
                        if let Ok(rp) = t.range_proof(*proof_start, end) {
                            // Use real leaf values from the tree starting at proof_start
                            let leaf_digests: Vec<_> = leaf_values
                                [start_idx..start_idx + actual_count]
                                .iter()
                                .map(|v| Sha256::hash(&[&v.to_be_bytes()]))
                                .collect();

                            // Verify with wrong position (verify_start instead of proof_start)
                            let root = t.root();
                            let _ = rp.verify_range_inclusion::<Sha256>(
                                *verify_start,
                                &leaf_digests,
                                &root,
                            );
                        }
                    }
                }
            }

            BmtOperation::VerifyRangeProofWrongLeaves {
                start,
                tampered_values,
            } => {
                if let (Some(rp), Some(t)) = (&range_proof, &tree) {
                    // Generate tampered digests
                    let tampered_digests: Vec<_> = tampered_values
                        .iter()
                        .map(|v| Sha256::hash(&[&v.to_be_bytes()]))
                        .collect();

                    // Verify with tampered digests
                    let root = t.root();
                    let _ = rp.verify_range_inclusion::<Sha256>(*start, &tampered_digests, &root);
                }
            }

            // Multi-proof operations
            BmtOperation::GenerateMultiProof { positions } => {
                if let Some(ref t) = tree {
                    // Limit positions to avoid excessive memory usage
                    let raw_positions: Vec<u32> = positions.iter().take(20).copied().collect();

                    // Multi-proofs take strictly ascending positions, so sort and
                    // deduplicate them for the proof kept for later operations
                    let mut limited_positions = raw_positions.clone();
                    limited_positions.sort_unstable();
                    limited_positions.dedup();
                    let result = t.multi_proof(&limited_positions);

                    // Positions that sorting or deduplication changed are not strictly
                    // ascending, so they must be rejected. When every position is in
                    // range, the error must name a repeat or a descent.
                    if raw_positions != limited_positions {
                        let raw_result = t.multi_proof(&raw_positions);
                        if result.is_ok() {
                            assert!(matches!(
                                raw_result,
                                Err(Error::DuplicatePosition(_) | Error::UnsortedPosition(_))
                            ));
                        } else {
                            assert!(raw_result.is_err());
                        }
                    }

                    if let Ok(mp) = result {
                        multi_proof = Some(mp);
                        multi_proof_positions = limited_positions;
                    }
                }
            }

            BmtOperation::VerifyMultiProof { elements } => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree) {
                    // Convert (value, position) pairs to (position, digest)
                    let element_digests: Vec<_> = elements
                        .iter()
                        .take(20) // Limit elements
                        .map(|(v, pos)| (*pos, Sha256::hash(&[&v.to_be_bytes()])))
                        .collect();
                    let root = t.root();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&element_digests, &root);
                }
            }

            BmtOperation::DeserializeMultiProof { data, max_items } => {
                // Use max_items from fuzz input, clamped to reasonable range
                let max = (*max_items as usize).clamp(1, 100);
                let _ = Proof::<Sha256Digest>::decode_cfg(Copying(data), &max);
            }

            BmtOperation::MultiProofDuplicatePositions { position, count } => {
                if let Some(ref t) = tree {
                    // Create a positions array with duplicates
                    let count = (*count as usize).clamp(2, 10);
                    let positions: Vec<u32> = vec![*position; count];
                    if let Ok(mp) = t.multi_proof(&positions) {
                        multi_proof = Some(mp);
                        multi_proof_positions = positions;
                    }
                }
            }

            BmtOperation::VerifyMultiProofWrongElements { tampered_elements } => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree) {
                    // Convert tampered (value, position) pairs to (position, digest)
                    let tampered_digests: Vec<_> = tampered_elements
                        .iter()
                        .take(20)
                        .map(|(v, pos)| (*pos, Sha256::hash(&[&v.to_be_bytes()])))
                        .collect();
                    let root = t.root();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&tampered_digests, &root);
                }
            }

            BmtOperation::VerifyMultiProofPartialElements { skip_count } => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree)
                    && !multi_proof_positions.is_empty()
                    && !leaf_values.is_empty()
                {
                    // Skip some elements from the original proof
                    let skip = (*skip_count as usize) % multi_proof_positions.len().max(1);
                    let partial_elements: Vec<_> = multi_proof_positions
                        .iter()
                        .skip(skip)
                        .filter_map(|&pos| {
                            leaf_values
                                .get(pos as usize)
                                .map(|v| (pos, Sha256::hash(&[&v.to_be_bytes()])))
                        })
                        .collect();
                    let root = t.root();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&partial_elements, &root);
                }
            }

            BmtOperation::VerifyMultiProofCorrect => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree)
                    && !multi_proof_positions.is_empty()
                    && !leaf_values.is_empty()
                {
                    // Use correct elements matching the proof positions
                    let correct_elements: Vec<_> = multi_proof_positions
                        .iter()
                        .filter_map(|&pos| {
                            leaf_values
                                .get(pos as usize)
                                .map(|v| (pos, Sha256::hash(&[&v.to_be_bytes()])))
                        })
                        .collect();
                    let root = t.root();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&correct_elements, &root);
                }
            }

            BmtOperation::VerifyMultiProofUnsorted => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree)
                    && multi_proof_positions.len() > 1
                    && !leaf_values.is_empty()
                {
                    // Collect elements and reverse them so they descend
                    let mut unsorted_elements: Vec<_> = multi_proof_positions
                        .iter()
                        .filter_map(|&pos| {
                            leaf_values
                                .get(pos as usize)
                                .map(|v| (pos, Sha256::hash(&[&v.to_be_bytes()])))
                        })
                        .collect();
                    unsorted_elements.reverse();
                    let root = t.root();
                    let result = mp.verify_multi_inclusion::<Sha256>(&unsorted_elements, &root);

                    // The proof's positions are in range, so the first descent is reported
                    if unsorted_elements.len() > 1 {
                        let second = unsorted_elements[1].0;
                        assert!(matches!(result, Err(Error::UnsortedPosition(p)) if p == second));
                    }
                }
            }

            BmtOperation::VerifyMultiProofOutOfBounds {
                out_of_bounds_position,
            } => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree) {
                    // Create an element with an out-of-bounds position
                    let fake_digest = Sha256::hash(&[&0u64.to_be_bytes()]);
                    let elements = vec![(*out_of_bounds_position, fake_digest)];
                    let root = t.root();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&elements, &root);
                }
            }

            BmtOperation::VerifyMultiProofEmptyElements => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree) {
                    let root = t.root();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&[], &root);
                }
            }

            BmtOperation::VerifyMultiProofWrongRoot { root_modifier } => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree)
                    && !multi_proof_positions.is_empty()
                    && !leaf_values.is_empty()
                {
                    let correct_elements: Vec<_> = multi_proof_positions
                        .iter()
                        .filter_map(|&pos| {
                            leaf_values
                                .get(pos as usize)
                                .map(|v| (pos, Sha256::hash(&[&v.to_be_bytes()])))
                        })
                        .collect();
                    // Create a wrong root by hashing the real root with some modifier
                    let real_root = t.root();
                    let mut hasher = Sha256::default();
                    hasher.update(real_root.as_ref());
                    hasher.update(&root_modifier.to_be_bytes());
                    let (_, wrong_root) = hasher.finalize();
                    let _ = mp.verify_multi_inclusion::<Sha256>(&correct_elements, &wrong_root);
                }
            }

            BmtOperation::VerifyMultiProofSingleElement { position } => {
                if let Some(ref t) = tree
                    && !leaf_values.is_empty()
                {
                    // Generate a single-element multi-proof
                    if let Ok(mp) = t.multi_proof([*position])
                        && let Some(v) = leaf_values.get(*position as usize)
                    {
                        let elements = vec![(*position, Sha256::hash(&[&v.to_be_bytes()]))];
                        let root = t.root();
                        let _ = mp.verify_multi_inclusion::<Sha256>(&elements, &root);
                    }
                }
            }

            BmtOperation::VerifyMultiProofDuplicatePositions { position } => {
                if let (Some(mp), Some(t)) = (&multi_proof, &tree) {
                    // Try verifying with duplicate positions in elements
                    let digest = Sha256::hash(&[&0u64.to_be_bytes()]);
                    let elements = vec![(*position, digest), (*position, digest)];
                    let root = t.root();
                    let result = mp.verify_multi_inclusion::<Sha256>(&elements, &root);

                    // The repeat is reported unless the position is out of range
                    if *position < mp.leaf_count {
                        assert!(
                            matches!(result, Err(Error::DuplicatePosition(p)) if p == *position)
                        );
                    } else {
                        assert!(matches!(result, Err(Error::InvalidPosition(p)) if p == *position));
                    }
                }
            }
        }
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
