#![no_main]

use arbitrary::Arbitrary;
use commonware_cryptography::Sha256;
use commonware_parallel::{Sequential, Strategy as _};
use commonware_runtime::{Runner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::variable::Config as VConfig},
    merkle::{Family as MerkleFamily, Location, mmb, mmr},
    qmdb::{
        ProofExt as _,
        any::unordered::variable::{Config, Db},
    },
    translator::TwoCap,
};
use commonware_utils::{FuzzRng, NZU16, NZU64, NZUsize, sequence::FixedBytes};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::BTreeMap,
    num::{NonZeroU16, NonZeroU64},
};

const MAX_OPERATIONS: usize = 50;

type Key = FixedBytes<32>;

#[derive(Debug)]
enum Operation {
    Update {
        key: [u8; 32],
        value_bytes: Vec<u8>,
    },
    Delete {
        key: [u8; 32],
    },
    Commit {
        metadata_bytes: Option<Vec<u8>>,
    },
    Prune,
    Get {
        key: [u8; 32],
    },
    GetMetadata,
    Proof {
        start_loc: u64,
        max_ops: NonZeroU64,
    },
    HistoricalProof {
        size: u64,
        start_loc: u64,
        max_ops: NonZeroU64,
    },
    Sync,
    InactivityFloorLoc,
    OpCount,
    Root,
    SimulateFailure,
    Strategy {
        values: [u8; 4],
    },
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let choice: u8 = u.arbitrary()?;
        match choice % 15 {
            0 => {
                let key = u.arbitrary()?;
                let value_len: u16 = u.arbitrary()?;
                let actual_len = ((value_len as usize) % 10000) + 1;
                let value_bytes = u.bytes(actual_len.min(u.len()))?.to_vec();
                Ok(Operation::Update { key, value_bytes })
            }
            1 => {
                let key = u.arbitrary()?;
                Ok(Operation::Delete { key })
            }
            2 => {
                let has_metadata: bool = u.arbitrary()?;
                let metadata_bytes = if has_metadata {
                    let metadata_len: u16 = u.arbitrary()?;
                    let actual_len = ((metadata_len as usize) % 1000) + 1;
                    Some(u.bytes(actual_len.min(u.len()))?.to_vec())
                } else {
                    None
                };
                Ok(Operation::Commit { metadata_bytes })
            }
            3 => Ok(Operation::Prune),
            4 => {
                let key = u.arbitrary()?;
                Ok(Operation::Get { key })
            }
            5 => Ok(Operation::GetMetadata),
            6 => {
                let start_loc = u.arbitrary::<u64>()?;
                let max_ops = u.int_in_range(1..=u32::MAX)? as u64;
                let max_ops = NZU64!(max_ops);
                Ok(Operation::Proof { start_loc, max_ops })
            }
            7 => {
                let size = u.arbitrary()?;
                let start_loc = u.arbitrary::<u64>()?;
                let max_ops = u.int_in_range(1..=u32::MAX)? as u64;
                let max_ops = NZU64!(max_ops);
                Ok(Operation::HistoricalProof {
                    size,
                    start_loc,
                    max_ops,
                })
            }
            8 => Ok(Operation::Sync),
            9 => Ok(Operation::InactivityFloorLoc),
            10 => Ok(Operation::OpCount),
            11 => Ok(Operation::Root),
            12 => Ok(Operation::SimulateFailure {}),
            13 | 14 => Ok(Operation::Strategy {
                values: u.arbitrary()?,
            }),
            _ => unreachable!(),
        }
    }
}

#[derive(Debug)]
struct FuzzInput {
    ops: Vec<Operation>,
    raw_bytes: Vec<u8>,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let raw_len = u.len().min(8);
        let raw_bytes = u.bytes(raw_len)?.to_vec();
        let num_ops = u.int_in_range(1..=MAX_OPERATIONS)?;
        let ops = (0..num_ops)
            .map(|_| Operation::arbitrary(u))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(FuzzInput { ops, raw_bytes })
    }
}

const PAGE_SIZE: NonZeroU16 = NZU16!(128);
type CodecConfig = ((), (commonware_codec::RangeCfg<usize>, ()));

fn test_config(test_name: &str) -> Config<TwoCap, CodecConfig, Sequential> {
    let page_cache = CacheRef::new(PAGE_SIZE, NZUsize!(1));
    Config {
        merkle: MerkleConfig {
            partition: format!("{test_name}-meta"),
            replay_buffer: NZUsize!(1024),
            strategy: Sequential,
            resident_height: commonware_storage_fuzz::low_resident_height(),
        },
        log: VConfig {
            partition: format!("{test_name}-log"),
            items_per_section: NZU64!(3),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
            compression: None,
            codec_config: ((), ((0..=100000).into(), ())),
            page_cache,
        },
        translator: TwoCap,
        init_cache: Some(NZUsize!(3)),
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: NZUsize!(2),
    }
}

fn fuzz_family<F: MerkleFamily>(input: &FuzzInput, test_name: &str) {
    let cfg = deterministic::Config::new().with_rng(FuzzRng::new(input.raw_bytes.clone()));
    let runner = deterministic::Runner::new(cfg);

    let test_name = test_name.to_string();
    runner.start(|context| async move {
        let cfg = test_config(&test_name);
        let mut db = Db::<F, _, Key, Vec<u8>, Sha256, TwoCap, Sequential>::init(
            context.child("storage"),
            cfg,
            None,
        )
        .await
        .expect("Failed to init source db");
        let mut restarts = 0usize;

        let mut historical_roots: BTreeMap<
            Location<F>,
            <Sha256 as commonware_cryptography::Hasher>::Digest,
        > = BTreeMap::new();

        let mut pending_writes: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
        let mut pending_expected: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
        let mut committed_state: BTreeMap<Key, Vec<u8>> = BTreeMap::new();
        let mut expected_metadata = None;
        let mut expected_op_count = db.bounds().end;

        for op in &input.ops {
            db = match op {
                Operation::Update { key, value_bytes } => {
                    let key = Key::new(*key);
                    pending_writes.push((key.clone(), Some(value_bytes.to_vec())));
                    pending_expected.insert(key, Some(value_bytes.clone()));
                    db
                }

                Operation::Delete { key } => {
                    let key = Key::new(*key);
                    pending_writes.push((key.clone(), None));
                    pending_expected.insert(key, None);
                    db
                }

                Operation::Commit { metadata_bytes } => {
                    let mut batch = db.new_batch();
                    for (k, v) in pending_writes.drain(..) {
                        batch = batch.write(k, v);
                    }
                    let merkleized = batch
                        .with_metadata(metadata_bytes.clone())
                        .merkleize(&db)
                        .await
                        .unwrap();
                    let expected_end = merkleized.bounds().tip.size;
                    let applied_start = db.bounds().end;
                    let db = db
                        .apply_batch(merkleized)
                        .await
                        .expect("commit should not fail");
                    assert_eq!(
                        applied_start..db.bounds().end,
                        expected_op_count..expected_end
                    );
                    expected_op_count = expected_end;
                    let db = db.commit().await.expect("Commit should not fail");
                    for (key, value) in std::mem::take(&mut pending_expected) {
                        match value {
                            Some(value) => {
                                committed_state.insert(key, value);
                            }
                            None => {
                                committed_state.remove(&key);
                            }
                        }
                    }
                    expected_metadata = metadata_bytes.clone();
                    historical_roots.insert(db.bounds().end, db.root());
                    db
                }

                Operation::Prune => {
                    let boundary = db.sync_boundary();
                    db.prune(boundary).await.expect("Prune should not fail")
                }

                Operation::Get { key } => {
                    let key = Key::new(*key);
                    assert_eq!(
                        db.get(&key).await.expect("Get should not fail"),
                        committed_state.get(&key).cloned(),
                        "Get disagreed with the committed model",
                    );
                    db
                }

                Operation::GetMetadata => {
                    assert_eq!(
                        db.get_metadata()
                            .await
                            .expect("Metadata read should not fail"),
                        expected_metadata,
                        "Metadata disagreed with the committed model",
                    );
                    db
                }

                Operation::Proof { start_loc, max_ops } => {
                    // proof requires commit
                    let mut batch = db.new_batch();
                    for (k, v) in pending_writes.drain(..) {
                        batch = batch.write(k, v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let expected_end = merkleized.bounds().tip.size;
                    let applied_start = db.bounds().end;
                    let db = db
                        .apply_batch(merkleized)
                        .await
                        .expect("commit should not fail");
                    assert_eq!(
                        applied_start..db.bounds().end,
                        expected_op_count..expected_end
                    );
                    expected_op_count = expected_end;
                    let db = db.commit().await.expect("Commit should not fail");
                    for (key, value) in std::mem::take(&mut pending_expected) {
                        match value {
                            Some(value) => {
                                committed_state.insert(key, value);
                            }
                            None => {
                                committed_state.remove(&key);
                            }
                        }
                    }
                    expected_metadata = None;
                    historical_roots.insert(db.bounds().end, db.root());
                    let start_loc = Location::<F>::new(*start_loc % (*F::MAX_LEAVES + 1));
                    let op_count = db.bounds().end;
                    let oldest_retained_loc = db.sync_boundary();
                    if start_loc >= oldest_retained_loc
                        && start_loc < op_count
                        && let Ok((proof, log)) = db.proof(start_loc, *max_ops).await
                    {
                        let root = db.root();
                        assert!(proof.verify::<Sha256, _>(start_loc, &log, &root));
                    }
                    db
                }

                Operation::HistoricalProof {
                    size,
                    start_loc,
                    max_ops,
                } => {
                    // historical proof verification requires a root captured at a commit point.
                    let mut batch = db.new_batch();
                    for (k, v) in pending_writes.drain(..) {
                        batch = batch.write(k, v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let expected_end = merkleized.bounds().tip.size;
                    let applied_start = db.bounds().end;
                    let db = db
                        .apply_batch(merkleized)
                        .await
                        .expect("commit should not fail");
                    assert_eq!(
                        applied_start..db.bounds().end,
                        expected_op_count..expected_end
                    );
                    expected_op_count = expected_end;
                    let db = db.commit().await.expect("Commit should not fail");
                    for (key, value) in std::mem::take(&mut pending_expected) {
                        match value {
                            Some(value) => {
                                committed_state.insert(key, value);
                            }
                            None => {
                                committed_state.remove(&key);
                            }
                        }
                    }
                    expected_metadata = None;
                    historical_roots.insert(db.bounds().end, db.root());
                    let op_count = {
                        let idx = (*size as usize) % historical_roots.len();
                        *historical_roots
                            .keys()
                            .nth(idx)
                            .expect("historical roots should contain at least one key")
                    };
                    let start_loc = Location::<F>::new(*start_loc % (*F::MAX_LEAVES + 1));

                    if start_loc < op_count
                        && op_count <= max_ops.get()
                        && let Ok((proof, log)) =
                            db.historical_proof(op_count, start_loc, *max_ops).await
                    {
                        let root = historical_roots
                            .get(&op_count)
                            .expect("historical root missing for known commit point");
                        assert!(proof.verify::<Sha256, _>(start_loc, &log, root));
                    }
                    db
                }

                Operation::Sync => {
                    let mut batch = db.new_batch();
                    for (k, v) in pending_writes.drain(..) {
                        batch = batch.write(k, v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let expected_end = merkleized.bounds().tip.size;
                    let applied_start = db.bounds().end;
                    let db = db
                        .apply_batch(merkleized)
                        .await
                        .expect("commit should not fail");
                    assert_eq!(
                        applied_start..db.bounds().end,
                        expected_op_count..expected_end
                    );
                    expected_op_count = expected_end;
                    for (key, value) in std::mem::take(&mut pending_expected) {
                        match value {
                            Some(value) => {
                                committed_state.insert(key, value);
                            }
                            None => {
                                committed_state.remove(&key);
                            }
                        }
                    }
                    expected_metadata = None;
                    historical_roots.insert(db.bounds().end, db.root());
                    db.sync().await.expect("Sync should not fail")
                }

                Operation::InactivityFloorLoc => {
                    let bounds = db.bounds();
                    let boundary = db.sync_boundary();
                    assert!(bounds.start <= boundary && boundary <= expected_op_count);
                    db
                }

                Operation::OpCount => {
                    assert_eq!(db.bounds().end, expected_op_count);
                    assert_eq!(db.is_empty(), committed_state.is_empty());
                    db
                }

                Operation::Strategy { values } => {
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

                Operation::Root => {
                    // root requires commit
                    let mut batch = db.new_batch();
                    for (k, v) in pending_writes.drain(..) {
                        batch = batch.write(k, v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let expected_end = merkleized.bounds().tip.size;
                    let expected_root = merkleized.root();
                    let applied_start = db.bounds().end;
                    let db = db
                        .apply_batch(merkleized)
                        .await
                        .expect("commit should not fail");
                    assert_eq!(
                        applied_start..db.bounds().end,
                        expected_op_count..expected_end
                    );
                    expected_op_count = expected_end;
                    let db = db.commit().await.expect("Commit should not fail");
                    for (key, value) in std::mem::take(&mut pending_expected) {
                        match value {
                            Some(value) => {
                                committed_state.insert(key, value);
                            }
                            None => {
                                committed_state.remove(&key);
                            }
                        }
                    }
                    expected_metadata = None;
                    historical_roots.insert(db.bounds().end, db.root());
                    assert_eq!(
                        db.root(),
                        expected_root,
                        "Committed root disagreed with its batch"
                    );
                    db
                }

                Operation::SimulateFailure => {
                    // Simulate unclean shutdown by dropping the db without committing
                    let durable_root = db.root();
                    let durable_bounds = db.bounds();
                    let durable_metadata = db
                        .get_metadata()
                        .await
                        .expect("Metadata read should not fail");
                    pending_writes.clear();
                    pending_expected.clear();
                    historical_roots.clear();
                    drop(db);

                    let cfg = test_config(&test_name);
                    // A prune inside a log section hides that section's earlier operations
                    // only until a reopen, which starts at the first operation of the section.
                    let per_section = cfg.log.items_per_section.get();
                    let reopened_start =
                        Location::new(*durable_bounds.start - *durable_bounds.start % per_section);
                    let db = Db::<F, _, Key, Vec<u8>, Sha256, TwoCap, Sequential>::init(
                        context.child("db").with_attribute("instance", restarts),
                        cfg,
                        None,
                    )
                    .await
                    .expect("Failed to init source db");
                    assert_eq!(db.root(), durable_root, "reopen changed the durable root");
                    assert_eq!(
                        db.bounds(),
                        reopened_start..durable_bounds.end,
                        "reopen changed the durable bounds",
                    );
                    assert_eq!(
                        db.get_metadata()
                            .await
                            .expect("Metadata read should not fail"),
                        durable_metadata,
                        "reopen changed durable metadata",
                    );
                    restarts += 1;
                    expected_op_count = db.bounds().end;
                    expected_metadata = db
                        .get_metadata()
                        .await
                        .expect("Metadata read should not fail");
                    db
                }
            };
        }

        let mut batch = db.new_batch();
        for (k, v) in pending_writes.drain(..) {
            batch = batch.write(k, v);
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let expected_end = merkleized.bounds().tip.size;
        let applied_start = db.bounds().end;
        let db = db
            .apply_batch(merkleized)
            .await
            .expect("commit should not fail");
        assert_eq!(
            applied_start..db.bounds().end,
            expected_op_count..expected_end
        );
        db.destroy().await.expect("Destroy should not fail");
    });
}

fn fuzz(input: FuzzInput) {
    fuzz_family::<mmr::Family>(&input, "qmdb-any-variable-fuzz-mmr");
    fuzz_family::<mmb::Family>(&input, "qmdb-any-variable-fuzz-mmb");
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
