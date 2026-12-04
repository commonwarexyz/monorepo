#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Sha256, sha256::Digest};
use commonware_parallel::{Sequential, Strategy as _};
use commonware_runtime::{Runner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::fixed::Config as FConfig},
    merkle::{Graftable, Location, MAX_PROOF_DIGESTS_PER_ELEMENT, mmb, mmr},
    qmdb::{
        ProofExt as _,
        any::unordered::{Update as UnorderedUpdate, fixed::Operation as UnorderedOperation},
        current::unordered::{
            fixed::{Config, Db as CurrentDb},
            proof::dynamic,
        },
        value::FixedEncoding,
    },
    translator::TwoCap,
};
use commonware_storage_fuzz::{
    floor::{Plan, Recorder},
    round_trip,
};
use commonware_utils::{FuzzRng, NZU16, NZU64, NZUsize, sequence::FixedBytes};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::HashMap,
    num::{NonZeroU16, NonZeroU64},
};

type Key = FixedBytes<32>;
type Value = FixedBytes<32>;
type RawKey = [u8; 32];
type RawValue = [u8; 32];
type Db<F> =
    CurrentDb<F, deterministic::Context, Key, Value, Sha256, TwoCap, CHUNK_SIZE, Sequential>;

/// Bytes in a chunk of the database's activity bitmap.
const CHUNK_SIZE: usize = 32;

#[derive(Arbitrary, Debug, Clone)]
enum CurrentOperation {
    Update {
        key: RawKey,
        value: RawValue,
    },
    Delete {
        key: RawKey,
    },
    Get {
        key: RawKey,
    },
    Commit(Plan),
    Prune,
    OpCount,
    Root,
    GetMetadata,
    OpsRootWitness {
        other_ops_root: RawValue,
    },
    OpsHistoricalProof {
        start_loc: u64,
        max_ops: NonZeroU64,
    },
    PinnedProof {
        start_loc: u64,
        max_ops: NonZeroU64,
    },
    Sync,
    RangeProof {
        start_loc: u64,
        max_ops: NonZeroU64,
    },
    KeyValueProof {
        key: RawKey,
    },
    ArbitraryProof {
        start_loc: u64,
        bad_digests: Vec<[u8; 32]>,
        bad_pending_digest: Option<[u8; 32]>,
        bad_partial_digest: Option<[u8; 32]>,
        max_ops: NonZeroU64,
        chunk_xor: [u8; 32],
    },
    Strategy {
        values: [u8; 4],
    },
}

const MAX_OPERATIONS: usize = 100;

// The number of key/values to write to the db at the start of each fuzz run. This value is
// chosen to be large enough to ensure there is at least one pending chunk.
const MAX_INITIAL_WRITES: u16 = 320;

#[derive(Debug)]
struct FuzzInput {
    initial_writes: u16,
    operations: Vec<CurrentOperation>,
    raw_bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw_len = u.len().min(8);
        let raw_bytes = u.bytes(raw_len)?.to_vec();
        let initial_writes = u.int_in_range(0..=MAX_INITIAL_WRITES)?;
        let num_ops = u.int_in_range(1..=MAX_OPERATIONS)?;
        let operations = (0..num_ops)
            .map(|_| CurrentOperation::arbitrary(u))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(FuzzInput {
            initial_writes,
            operations,
            raw_bytes,
        })
    }
}

const PAGE_SIZE: NonZeroU16 = NZU16!(88);
const PAGE_CACHE_SIZE: usize = 8;
const LOG_ITEMS_PER_BLOB: u64 = 7;
const WRITE_BUFFER_SIZE: usize = 1024;

// Generates a deterministic key/value pair for seeding the db.
fn generate_seed_kv(index: u64) -> (RawKey, RawValue) {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&index.to_be_bytes());
    let mut value = [0u8; 32];
    value[24..].copy_from_slice(&index.to_be_bytes());
    (key, value)
}

async fn commit_pending<F: Graftable>(
    db: Db<F>,
    plan: &Plan,
    pending_writes: &mut Vec<(Key, Option<Value>)>,
    committed_state: &mut HashMap<RawKey, Option<RawValue>>,
    pending_expected: &mut HashMap<RawKey, Option<RawValue>>,
) -> Db<F> {
    let inherited = db.inactivity_floor();
    let mut batch = db.new_batch();
    for (k, v) in pending_writes.drain(..) {
        batch = batch.write(k, v);
    }
    let mut policy = Recorder::new(plan, |seed| Value::new([seed; 32]));
    let merkleized = batch.merkleize_with(&db, &mut policy).await.unwrap();
    let db = db
        .apply_batch(merkleized)
        .await
        .expect("commit should not fail");
    let db = db.commit().await.expect("commit fsync should not fail");
    committed_state.extend(pending_expected.drain());

    // Check the floor walk against the post-write state, then replay its decisions into it.
    let live = policy.check_raw(
        committed_state
            .iter()
            .filter_map(|(key, value)| Some((*key, (*value)?))),
        inherited,
        db.inactivity_floor(),
        db.bounds().end - 1,
    );
    for (key, value) in committed_state.iter_mut() {
        *value = live.get(key).copied();
    }
    db
}

fn fuzz_family<F: Graftable + PartialEq>(data: &FuzzInput, suffix: &str) {
    let cfg = deterministic::Config::new().with_rng(FuzzRng::new(data.raw_bytes.clone()));
    let runner = deterministic::Runner::new(cfg);

    let suffix = suffix.to_string();
    let initial_writes = data.initial_writes;
    let operations = data.operations.clone();
    runner.start(|context| async move {
        let page_cache = CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE));
        let cfg = Config {
            merkle: MerkleConfig {
                partition: format!("fuzz-current-{suffix}-merkle-metadata"),
                replay_buffer: NZUsize!(WRITE_BUFFER_SIZE),
                strategy: Sequential,
                resident_height: commonware_storage_fuzz::low_resident_height(),
            },
            log: FConfig {
                partition: format!("fuzz-current-{suffix}-log-journal"),
                items_per_blob: NZU64!(LOG_ITEMS_PER_BLOB),
                write_buffer: NZUsize!(WRITE_BUFFER_SIZE),
                replay_buffer: NZUsize!(WRITE_BUFFER_SIZE),
                page_cache,
            },
            grafted_metadata_partition: format!("fuzz-current-{suffix}-grafted-merkle-metadata"),
            translator: TwoCap,
            init_cache: Some(NZUsize!(3)),
            init_buffer: NZUsize!(1 << 21),
            init_concurrency: NZUsize!(2),
        };

        let mut db: Db<F> = Db::init(context.child("storage"), cfg, None)
            .await
            .expect("Failed to initialize Current database");

        // committed_state tracks state after apply_batch. pending_expected tracks
        // uncommitted mutations that haven't been applied yet.
        let mut committed_state: HashMap<RawKey, Option<RawValue>> = HashMap::new();
        let mut pending_expected: HashMap<RawKey, Option<RawValue>> = HashMap::new();
        let mut all_keys = std::collections::HashSet::new();
        let mut pending_writes: Vec<(Key, Option<Value>)> = Vec::new();
        let mut committed_op_count = Location::<F>::new(1);

        // Every commit walks the floor under the plan of the most recent Commit operation.
        let mut plan = Plan::Proportional;

        for i in 0..u64::from(initial_writes) {
            let (key, value) = generate_seed_kv(i);
            pending_writes.push((Key::new(key), Some(Value::new(value))));
            pending_expected.insert(key, Some(value));
            all_keys.insert(key);
        }
        if !pending_writes.is_empty() {
            db = commit_pending(
                db,
                &plan,
                &mut pending_writes,
                &mut committed_state,
                &mut pending_expected,
            )
            .await;
            committed_op_count = db.bounds().end;
        }

        for op in &operations {
            db = match op {
                CurrentOperation::Update { key, value } => {
                    let k = Key::new(*key);
                    let v = Value::new(*value);

                    pending_writes.push((k, Some(v)));
                    pending_expected.insert(*key, Some(*value));
                    all_keys.insert(*key);
                    db
                }

                CurrentOperation::Delete { key } => {
                    let k = Key::new(*key);
                    // Check if key exists in committed state or pending writes.
                    let key_existed = db
                        .get(&k)
                        .await
                        .expect("Get before delete should not fail")
                        .is_some()
                        || pending_expected.get(key).is_some_and(|v| v.is_some());
                    if key_existed {
                        pending_writes.push((k, None));
                        pending_expected.insert(*key, None);
                        all_keys.insert(*key);
                    }
                    db
                }

                CurrentOperation::Get { key } => {
                    let k = Key::new(*key);
                    let result = db.get(&k).await.expect("Get should not fail");

                    // Verify against committed state only.
                    match committed_state.get(key) {
                        Some(Some(expected_value)) => {
                            assert!(result.is_some(), "Expected value for key {key:?}");
                            let actual_value = result.expect("Should have value");
                            let actual_bytes: &[u8; 32] = actual_value
                                .as_ref()
                                .try_into()
                                .expect("Value should be 32 bytes");
                            assert_eq!(
                                actual_bytes, expected_value,
                                "Value mismatch for key {key:?}"
                            );
                        }
                        Some(None) => {
                            assert!(
                                result.is_none(),
                                "Expected no value for deleted key {key:?}"
                            );
                        }
                        None => {
                            assert!(result.is_none(), "Expected no value for unset key {key:?}");
                        }
                    }

                    all_keys.insert(*key);
                    db
                }

                CurrentOperation::OpCount => {
                    let actual = db.bounds().end;
                    assert_eq!(
                        actual, committed_op_count,
                        "Op count mismatch: expected {committed_op_count}, got {actual}"
                    );
                    db
                }

                CurrentOperation::Commit(next) => {
                    plan = next.clone();
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    db
                }

                CurrentOperation::Prune => {
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    let boundary = db.sync_boundary();
                    db.prune(boundary).await.expect("Prune should not fail")
                }

                CurrentOperation::Root => {
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    assert_eq!(
                        db.root(),
                        db.to_batch().root(),
                        "database and snapshot roots should match",
                    );
                    db
                }

                CurrentOperation::GetMetadata => {
                    assert!(
                        db.get_metadata()
                            .await
                            .expect("metadata read should not fail")
                            .is_none(),
                        "commits without metadata should not produce metadata"
                    );
                    db
                }

                CurrentOperation::OpsRootWitness { other_ops_root } => {
                    let witness = round_trip(db.ops_root_witness(), &());
                    let ops_root = db.ops_root();
                    let root = db.root();
                    let witness_root = witness.root::<Sha256>(&ops_root);
                    assert_eq!(
                        witness_root, root,
                        "ops root witness should reconstruct the canonical root"
                    );
                    // The witness is cached and the canonical root is derived from it, so check
                    // it against content: a range proof built from the bitmap and grafted tree
                    // must verify against the root the witness commits to.
                    let start = db.sync_boundary();
                    if start < db.bounds().end {
                        let (proof, ops, chunks) = db
                            .range_proof(start, NZU64!(1))
                            .await
                            .expect("Range proof should not fail");
                        assert!(
                            proof.verify::<Sha256, _, _>(start, &ops, &chunks, &witness_root),
                            "ops root witness should match the bitmap and grafted tree"
                        );
                    }
                    assert!(
                        witness.verify::<Sha256>(&ops_root, &root),
                        "ops root witness should authenticate the ops root"
                    );
                    let other_ops_root = Digest::from(*other_ops_root);
                    if other_ops_root != ops_root {
                        assert!(
                            !witness.verify::<Sha256>(&other_ops_root, &root),
                            "ops root witness should reject a different ops root",
                        );
                    }
                    db
                }

                CurrentOperation::OpsHistoricalProof { start_loc, max_ops } => {
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    let bounds = db.bounds();
                    let retained = *bounds.end - *bounds.start;
                    if retained == 0 {
                        db
                    } else {
                        let start = Location::<F>::new(*bounds.start + start_loc % retained);
                        let (proof, ops) = db
                            .ops_historical_proof(bounds.end, start, *max_ops)
                            .await
                            .expect("ops historical proof should not fail");
                        assert!(
                            proof.verify::<Sha256, _>(start, &ops, &db.ops_root()),
                            "ops historical proof should verify against the ops root"
                        );
                        db
                    }
                }

                CurrentOperation::PinnedProof { start_loc, max_ops } => {
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    let bounds = db.bounds();
                    let lower = db.sync_boundary().max(bounds.start);
                    let retained = *bounds.end - *lower;
                    if retained == 0 {
                        db
                    } else {
                        let start = Location::<F>::new(*lower + start_loc % retained);
                        let (proof, ops) = db
                            .ops_historical_proof(bounds.end, start, *max_ops)
                            .await
                            .expect("ops historical proof should not fail");
                        let pinned = db
                            .ops_pinned_nodes_at(start)
                            .await
                            .expect("pinned node lookup should not fail");
                        assert!(
                            proof.verify_with_pinned_nodes::<Sha256, _>(
                                start,
                                &ops,
                                &pinned,
                                &db.ops_root(),
                            ),
                            "proof and pinned nodes should verify against the ops root"
                        );
                        db
                    }
                }

                CurrentOperation::Sync => {
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    let root = db.root();
                    let ops_root = db.ops_root();
                    let bounds = db.bounds();
                    let metadata = db
                        .get_metadata()
                        .await
                        .expect("metadata read should not fail");
                    let db = db.sync().await.expect("sync should not fail");
                    assert_eq!(db.root(), root, "sync should preserve the canonical root");
                    assert_eq!(db.ops_root(), ops_root, "sync should preserve the ops root");
                    assert_eq!(db.bounds(), bounds, "sync should preserve retained bounds");
                    assert_eq!(
                        db.get_metadata()
                            .await
                            .expect("metadata read should not fail"),
                        metadata,
                        "sync should preserve metadata"
                    );
                    db
                }

                CurrentOperation::Strategy { values } => {
                    let expected = values.iter().map(|value| u64::from(*value)).sum::<u64>();
                    let actual = db.strategy().fold(
                        values,
                        || 0u64,
                        |sum, value| sum + u64::from(*value),
                        |left, right| left + right,
                    );
                    assert_eq!(actual, expected, "database strategy produced a wrong fold");
                    db
                }

                CurrentOperation::RangeProof { start_loc, max_ops } => {
                    let current_op_count = db.bounds().end;
                    if current_op_count == 0 {
                        continue;
                    }

                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    let current_root = db.root();

                    let current_op_count = db.bounds().end;
                    let start_loc = Location::<F>::new(start_loc % *current_op_count);
                    let oldest_loc = db.sync_boundary();
                    if start_loc >= oldest_loc {
                        let (proof, ops, chunks) = db
                            .range_proof(start_loc, *max_ops)
                            .await
                            .expect("Range proof should not fail");

                        assert!(
                            proof.verify::<Sha256, _, _>(start_loc, &ops, &chunks, &current_root),
                            "database range proof verification should succeed",
                        );
                        assert!(
                            proof
                                .verify_and_extract_digests::<Sha256, _, 32>(
                                    start_loc,
                                    &ops,
                                    &chunks,
                                    &current_root,
                                )
                                .is_ok(),
                            "verified range proof should yield positioned digests"
                        );
                    }
                    db
                }

                CurrentOperation::ArbitraryProof {
                    start_loc,
                    bad_digests,
                    bad_pending_digest,
                    bad_partial_digest,
                    max_ops,
                    chunk_xor,
                } => {
                    let current_op_count = db.bounds().end;
                    if current_op_count == 0 {
                        continue;
                    }
                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;

                    let current_op_count = db.bounds().end;
                    let start_loc = Location::<F>::new(start_loc % current_op_count.as_u64());
                    let root = db.root();

                    if let Ok((range_proof, ops, chunks)) =
                        db.range_proof(start_loc, *max_ops).await
                    {
                        // Try to verify the proof when providing bad proof digests.
                        let bad_digests = bad_digests.iter().map(|d| Digest::from(*d)).collect();
                        if range_proof.proof.digests != bad_digests {
                            let mut bad_digest_proof = range_proof.clone();
                            bad_digest_proof.proof.digests = bad_digests;
                            assert!(
                                !bad_digest_proof
                                    .verify::<Sha256, _, _>(start_loc, &ops, &chunks, &root),
                                "proof with bad digests should not verify"
                            );
                        }

                        let bad_pending_digest = (*bad_pending_digest).map(Digest::from);
                        if let Ok(bad_pending) =
                            <F::PendingChunk<Digest>>::try_from(bad_pending_digest)
                            && range_proof.pending_chunk_digest != bad_pending
                        {
                            let mut bad_pending_proof = range_proof.clone();
                            bad_pending_proof.pending_chunk_digest = bad_pending;
                            assert!(
                                !bad_pending_proof
                                    .verify::<Sha256, _, _>(start_loc, &ops, &chunks, &root),
                                "proof with bad pending chunk digest should not verify"
                            );
                        }

                        let bad_partial_digest = (*bad_partial_digest).map(Digest::from);
                        if range_proof.partial_chunk_digest != bad_partial_digest {
                            let mut bad_partial_proof = range_proof.clone();
                            bad_partial_proof.partial_chunk_digest = bad_partial_digest;
                            assert!(
                                !bad_partial_proof
                                    .verify::<Sha256, _, _>(start_loc, &ops, &chunks, &root),
                                "proof with bad partial chunk digest should not verify"
                            );
                        }

                        // Try to verify the proof when providing bad input chunks.
                        let bad_chunks: Vec<[u8; 32]> = chunks
                            .iter()
                            .map(|c| {
                                let mut corrupted = *c;
                                for (b, x) in corrupted.iter_mut().zip(chunk_xor.iter()) {
                                    *b ^= *x;
                                }
                                corrupted
                            })
                            .collect();
                        if chunks != bad_chunks {
                            assert!(
                                !range_proof.verify::<Sha256, _, _>(
                                    start_loc,
                                    &ops,
                                    &bad_chunks,
                                    &root
                                ),
                                "proof with bad chunks should not verify"
                            );
                        }
                    }
                    db
                }

                CurrentOperation::KeyValueProof { key } => {
                    let k = Key::new(*key);

                    let db = commit_pending(
                        db,
                        &plan,
                        &mut pending_writes,
                        &mut committed_state,
                        &mut pending_expected,
                    )
                    .await;
                    committed_op_count = db.bounds().end;
                    let current_root = db.root();

                    match db.key_value_proof(&k).await {
                        Ok((proof, value)) => {
                            let expected = committed_state
                                .get(key)
                                .copied()
                                .flatten()
                                .expect("key should exist in committed state");
                            assert_eq!(value, Value::new(expected));
                            // A client that learns the chunk size at run time decodes the
                            // dynamic form of the same bytes.
                            let encoded = proof.encode();
                            let proof = dynamic::KeyValueProof::<F, Digest>::decode_cfg(
                                encoded.clone(),
                                &(CHUNK_SIZE, MAX_PROOF_DIGESTS_PER_ELEMENT),
                            )
                            .expect("an encoded key value proof should decode");
                            assert_eq!(
                                proof.encode(),
                                encoded,
                                "a decoded key value proof should encode to the same bytes",
                            );
                            let operation: UnorderedOperation<F, Key, Value> =
                                UnorderedOperation::Update(UnorderedUpdate(
                                    k.clone(),
                                    value.clone(),
                                ));
                            assert!(
                                proof.proof.verify::<Sha256, _>(operation, &current_root),
                                "operation proof should verify against the canonical root",
                            );
                            assert!(
                                proof.verify::<Sha256, FixedEncoding<Value>, _>(
                                    k.clone(),
                                    value.clone(),
                                    &current_root,
                                ),
                                "Key value proof verification failed for key {key:?}"
                            );
                            let other_value = Value::new(*key);
                            if other_value != value {
                                assert!(
                                    !proof.verify::<Sha256, FixedEncoding<Value>, _>(
                                        k,
                                        other_value,
                                        &current_root,
                                    ),
                                    "key value proof should reject a different value",
                                );
                            }
                        }
                        Err(commonware_storage::qmdb::Error::KeyNotFound) => {
                            let expected_value = committed_state.get(key);
                            if let Some(Some(_)) = expected_value {
                                panic!("Key {key:?} should exist but proof generation failed");
                            }
                        }
                        Err(e) => {
                            panic!("Unexpected error during key value proof generation: {e:?}");
                        }
                    }
                    db
                }
            };
        }

        // Final commit to ensure all pending operations are persisted.
        if !pending_writes.is_empty() {
            db = commit_pending(
                db,
                &plan,
                &mut pending_writes,
                &mut committed_state,
                &mut pending_expected,
            )
            .await;
        }

        for key in &all_keys {
            let k = Key::new(*key);
            let result = db.get(&k).await.expect("Final get should not fail");

            match committed_state.get(key) {
                Some(Some(expected_value)) => {
                    assert!(result.is_some(), "Lost value for key {key:?} at end");
                    let actual_value = result.expect("Should have value");
                    let actual_bytes: &[u8; 32] = actual_value
                        .as_ref()
                        .try_into()
                        .expect("Value should be 32 bytes");
                    assert_eq!(
                        actual_bytes, expected_value,
                        "Final value mismatch for key {key:?}"
                    );
                }
                Some(None) => {
                    assert!(
                        result.is_none(),
                        "Deleted key {key:?} should remain deleted"
                    );
                }
                None => {
                    assert!(result.is_none(), "Unset key {key:?} should not exist");
                }
            }
        }

        db.destroy().await.expect("destroy should not fail");
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz_family::<mmr::Family>(&input, "mmr");
    fuzz_family::<mmb::Family>(&input, "mmb");
});
