#![no_main]

use arbitrary::Arbitrary;
use commonware_codec::RangeCfg;
use commonware_cryptography::{Hasher, Sha256, sha256::Digest};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::variable::Config as VConfig},
    merkle::{Family as MerkleFamily, Location, mmb, mmr},
    qmdb::{
        ProofExt as _,
        immutable::{Config, initial_root, variable::Db as Immutable},
        value::VariableEncoding,
    },
    translator::TwoCap,
};
use commonware_utils::{NZU16, NZU64, NZUsize};
use libfuzzer_sys::fuzz_target;
use std::num::{NonZeroU16, NonZeroU64};

const MAX_OPERATIONS: usize = 50;
const MAX_VALUE_SIZE: usize = 256;
const MAX_PROOF_OPS: u64 = 100;
const PAGE_SIZE: NonZeroU16 = NZU16!(77);
const PAGE_CACHE_SIZE: usize = 9;
const ITEMS_PER_SECTION: u64 = 5;

type FuzzDb<F> = Immutable<F, deterministic::Context, Digest, Vec<u8>, Sha256, TwoCap, Sequential>;

#[derive(Arbitrary, Debug, Clone)]
enum ImmutableOperation {
    Set {
        key_seed: u64,
        value_size: usize,
    },
    Get {
        key_seed: u64,
    },
    Commit {
        has_metadata: bool,
        metadata_size: usize,
        advance_floor: bool,
    },
    Prune {
        loc: u64,
    },
    Proof {
        start_index: u64,
        max_ops: u64,
    },
    HistoricalProof {
        size: u64,
        start_loc: u64,
        max_ops: u64,
    },
    GetMetadata,
    OpCount,
    OldestRetainedLoc,
    Root,
}

#[derive(Debug)]
struct FuzzInput {
    operations: Vec<ImmutableOperation>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let num_ops = u.int_in_range(1..=MAX_OPERATIONS)?;
        let mut operations = Vec::with_capacity(num_ops);

        for _ in 0..num_ops {
            operations.push(u.arbitrary()?);
        }

        Ok(FuzzInput { operations })
    }
}

// Derives a key purely from its seed so a Get with the same seed addresses the key a
// prior Set stored.
fn generate_key(seed: u64) -> Digest {
    Sha256::hash(&[&seed.to_be_bytes()])
}

// Derives value bytes purely from a seed, cycled to the clamped size.
fn generate_value(seed: u64, size: usize) -> Vec<u8> {
    let actual_size = size.clamp(1, MAX_VALUE_SIZE);
    seed.to_be_bytes()
        .into_iter()
        .cycle()
        .take(actual_size)
        .collect()
}

#[allow(clippy::type_complexity)]
fn db_config(suffix: &str) -> Config<TwoCap, VConfig<((), (RangeCfg<usize>, ()))>, Sequential> {
    let page_cache = CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE));
    Config {
        merkle: MerkleConfig {
            partition: format!("metadata-{suffix}"),
            replay_buffer: NZUsize!(1024),
            strategy: Sequential,
            resident_height: commonware_storage_fuzz::low_resident_height(),
        },
        log: VConfig {
            partition: format!("log-{suffix}"),
            items_per_section: NZU64!(ITEMS_PER_SECTION),
            compression: None,
            codec_config: ((), ((0..=10000).into(), ())),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
            page_cache,
        },
        translator: TwoCap,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(2),
    }
}

fn fuzz_family<F: MerkleFamily>(input: &FuzzInput, suffix: &str) {
    let runner = deterministic::Runner::default();

    runner.start(|context| {
        let operations = input.operations.clone();
        async move {
            let cfg = db_config(suffix);
            let mut db = FuzzDb::<F>::init(context, cfg, None).await.unwrap();
            assert_eq!(
                db.root(),
                initial_root::<F, Digest, VariableEncoding<Vec<u8>>, Sha256>(),
                "a new database does not start at the initial root"
            );

            let mut keys_set: Vec<Digest> = Vec::new();
            let mut last_commit_loc: Option<Location<F>> = None;
            let mut pending_sets: Vec<(Digest, Vec<u8>)> = Vec::new();

            for op in operations {
                db = match op {
                    ImmutableOperation::Set {
                        key_seed,
                        value_size,
                    } => {
                        let key = generate_key(key_seed);
                        let value = generate_value(key_seed, value_size);

                        if !keys_set.contains(&key) {
                            keys_set.push(key);
                            pending_sets.push((key, value));
                        }
                        db
                    }

                    ImmutableOperation::Get { key_seed } => {
                        let key = generate_key(key_seed);
                        let _ = db.get(&key).await;
                        db
                    }

                    ImmutableOperation::Commit {
                        has_metadata,
                        metadata_size,
                        advance_floor,
                    } => {
                        let metadata = if has_metadata {
                            Some(generate_value(metadata_size as u64, metadata_size))
                        } else {
                            None
                        };

                        let end = db.bounds().end;
                        let pending_count = pending_sets.len() as u64;
                        let written = pending_sets.clone();
                        let mut batch = db.new_batch();
                        for (k, v) in pending_sets.drain(..) {
                            batch = batch.set(k, v);
                        }

                        // The batch reads its own writes, and the database for every other key.
                        let read = batch.get_many(&keys_set, &db).await.unwrap();
                        for (key, value) in keys_set.iter().zip(&read) {
                            match written.iter().find(|(k, _)| k == key) {
                                Some((_, v)) => {
                                    assert_eq!(value.as_ref(), Some(v), "batch lost its write")
                                }
                                None => assert_eq!(
                                    *value,
                                    db.get(key).await.unwrap(),
                                    "batch read diverged from the database"
                                ),
                            }
                            assert_eq!(
                                batch.get(key, &db).await.unwrap(),
                                *value,
                                "single batch read diverged from the batched read"
                            );
                        }

                        if advance_floor {
                            // Advance floor to the commit location (end of this batch).
                            // total_size = end + pending_count + 1 (commit op).
                            // Floor at the commit op is the maximum valid value.
                            batch = batch.with_inactivity_floor(end + pending_count);
                        }
                        let merkleized =
                            batch.with_metadata(metadata).merkleize(&db).await.unwrap();

                        // A child batch reads what its merkleized parent reads.
                        let speculative = merkleized.get_many(&keys_set, &db).await.unwrap();
                        for (key, value) in keys_set.iter().zip(&speculative) {
                            assert_eq!(
                                merkleized.get(key, &db).await.unwrap(),
                                *value,
                                "single merkleized read diverged from the batched read"
                            );
                        }
                        let child = merkleized.new_batch::<Sha256>();
                        assert_eq!(
                            child.get_many(&keys_set, &db).await.unwrap(),
                            speculative,
                            "child read diverged from its parent"
                        );

                        // The batch was built after the last commit, so the store still holds every
                        // node its proof and its pinned nodes need.
                        let (start, ops) = merkleized.operations();
                        let root = merkleized.root();
                        let proof = merkleized.proof(&db).expect("batch proof");
                        assert!(
                            proof.verify::<Sha256, _>(start, ops.iter(), &root),
                            "batch proof did not verify"
                        );
                        let pins = merkleized.pinned_nodes(&db).expect("batch pinned nodes");
                        assert!(
                            proof.verify_with_pinned_nodes::<Sha256, _>(
                                start,
                                ops.iter(),
                                &pins,
                                &root
                            ),
                            "batch proof did not verify with the pinned nodes"
                        );
                        drop(child);

                        let db = db.apply_batch(merkleized).await.unwrap();
                        let db = db.commit().await.unwrap();
                        last_commit_loc = Some(db.bounds().end - 1);

                        // The applied database and its own batch answer as the batch did.
                        assert_eq!(db.root(), root, "applied root diverged from the batch root");
                        let snapshot = db.to_batch();
                        assert_eq!(snapshot.root(), root, "snapshot root diverged");
                        assert_eq!(
                            snapshot.get_many(&keys_set, &db).await.unwrap(),
                            speculative,
                            "snapshot read diverged from the batch"
                        );
                        for (key, value) in keys_set.iter().zip(&speculative) {
                            assert_eq!(
                                db.get(key).await.unwrap(),
                                *value,
                                "applied read diverged from the batch"
                            );
                        }
                        db
                    }

                    ImmutableOperation::Prune { loc } => {
                        if let Some(commit_loc) = last_commit_loc {
                            let safe_loc = loc % (commit_loc + 1).as_u64();
                            let safe_loc = Location::new(safe_loc);
                            let mut batch = db.new_batch();
                            for (k, v) in pending_sets.drain(..) {
                                batch = batch.set(k, v);
                            }
                            // Set the floor to at least safe_loc so the prune succeeds,
                            // but never below the current floor (monotonicity).
                            let floor = safe_loc.max(db.inactivity_floor());
                            let batch = batch.with_inactivity_floor(floor);
                            let merkleized = batch.merkleize(&db).await.unwrap();
                            let db = db.apply_batch(merkleized).await.unwrap();
                            let db = db.commit().await.unwrap();
                            last_commit_loc = Some(db.bounds().end - 1);
                            db.prune(safe_loc).await.expect("prune should not fail")
                        } else {
                            db
                        }
                    }

                    ImmutableOperation::Proof {
                        start_index,
                        max_ops,
                    } => {
                        let op_count = db.bounds().end;
                        if op_count > 0 {
                            let safe_start = start_index % op_count.as_u64();
                            let safe_start = Location::new(safe_start);
                            let safe_max_ops =
                                NonZeroU64::new((max_ops % MAX_PROOF_OPS).max(1)).unwrap();
                            let mut batch = db.new_batch();
                            for (k, v) in pending_sets.drain(..) {
                                batch = batch.set(k, v);
                            }
                            let merkleized = batch.merkleize(&db).await.unwrap();
                            let db = db.apply_batch(merkleized).await.unwrap();
                            let db = db.commit().await.unwrap();
                            last_commit_loc = Some(db.bounds().end - 1);
                            if let Ok((proof, ops)) = db.proof(safe_start, safe_max_ops).await {
                                let root = db.root();
                                let _ = proof.verify::<Sha256, _>(safe_start, &ops, &root);
                            }
                            db
                        } else {
                            db
                        }
                    }

                    ImmutableOperation::HistoricalProof {
                        size,
                        start_loc,
                        max_ops,
                    } => {
                        let op_count = db.bounds().end;
                        if op_count > 0 && pending_sets.is_empty() {
                            let safe_size = (size % op_count.as_u64()).max(1);
                            let safe_size = Location::new(safe_size);
                            let safe_start = start_loc % safe_size.as_u64();
                            let safe_start = Location::new(safe_start);
                            let safe_max_ops =
                                NonZeroU64::new((max_ops % MAX_PROOF_OPS).max(1)).unwrap();

                            let batch = db.new_batch().merkleize(&db).await.unwrap();
                            let db = db.apply_batch(batch).await.unwrap().commit().await.unwrap();
                            last_commit_loc = Some(db.bounds().end - 1);
                            if safe_start >= db.bounds().start {
                                let _ = db
                                    .historical_proof(safe_size, safe_start, safe_max_ops)
                                    .await;
                            }
                            db
                        } else {
                            db
                        }
                    }

                    ImmutableOperation::GetMetadata => {
                        let _ = db.get_metadata().await;
                        db
                    }

                    ImmutableOperation::OpCount => {
                        let _ = db.bounds().end;
                        db
                    }

                    ImmutableOperation::OldestRetainedLoc => {
                        let _ = db.bounds().start;
                        db
                    }

                    ImmutableOperation::Root => {
                        let mut batch = db.new_batch();
                        for (k, v) in pending_sets.drain(..) {
                            batch = batch.set(k, v);
                        }
                        let merkleized = batch.merkleize(&db).await.unwrap();
                        let db = db.apply_batch(merkleized).await.unwrap();
                        let db = db.commit().await.unwrap();
                        last_commit_loc = Some(db.bounds().end - 1);
                        let _ = db.root();
                        db
                    }
                };
            }

            let mut batch = db.new_batch();
            for (k, v) in pending_sets.drain(..) {
                batch = batch.set(k, v);
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            let db = db.apply_batch(merkleized).await.unwrap();
            db.destroy().await.unwrap();
        }
    });
}

fn fuzz(input: FuzzInput) {
    fuzz_family::<mmr::Family>(&input, "fuzz-mmr");
    fuzz_family::<mmb::Family>(&input, "fuzz-mmb");
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
