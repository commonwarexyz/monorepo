#![no_main]

use arbitrary::Arbitrary;
use commonware_cryptography::Sha256;
use commonware_parallel::{Sequential, Strategy, mocks::Explorer};
use commonware_runtime::{
    Runner, Strategizer as _, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::variable::Config as VConfig},
    merkle::{Family, Location, mmb, mmr},
    qmdb::{
        Error, ProofExt as _,
        keyless::variable::{Config, Db as Keyless},
    },
};
use commonware_utils::{FuzzRng, NZU16, NZU64, NZUsize};
use libfuzzer_sys::fuzz_target;
use std::num::{NonZeroU16, NonZeroU64};

const MAX_OPERATIONS: usize = 50;
const MAX_PROOF_OPS: u64 = 100;
/// The input's leading bytes that seed the runtime and the explorer.
const SEED_BYTES: usize = size_of::<u64>();
type CodecConfig = (commonware_codec::RangeCfg<usize>, ());

/// Which error variant a bad-floor commit should produce.
#[derive(Debug, Clone, Copy)]
enum BadFloorExpect {
    Regression,
    BeyondCommit,
}

fn assert_bad_floor_error<F: Family>(err: &Error<F>, kind: BadFloorExpect) {
    match (err, kind) {
        (Error::FloorRegressed(_, _), BadFloorExpect::Regression) => {}
        (Error::FloorBeyondCommit(_, _), BadFloorExpect::BeyondCommit) => {}
        _ => panic!("unexpected error for {kind:?}: {err:?}"),
    }
}

/// What floor value a fuzz-generated commit should carry. Merkleize must reject the floors that
/// the `Bad*` variants produce, and the handler asserts the expected error variant.
#[derive(Debug, Clone, Copy)]
enum FloorKind {
    /// Keep the current floor (monotonicity trivially preserved).
    Current,
    /// Advance to the commit location (the tight upper bound).
    AdvanceToCommit,
    /// Floor one below the current floor. It must be rejected as `FloorRegressed`.
    BadRegression,
    /// Floor one past the commit location. It must be rejected as `FloorBeyondCommit`.
    BadBeyondCommit,
}

impl<'a> Arbitrary<'a> for FloorKind {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let choice: u8 = u.arbitrary()?;
        Ok(match choice % 4 {
            0 => FloorKind::Current,
            1 => FloorKind::AdvanceToCommit,
            2 => FloorKind::BadRegression,
            3 => FloorKind::BadBeyondCommit,
            _ => unreachable!(),
        })
    }
}

#[derive(Debug)]
enum Operation {
    Append {
        value_bytes: Vec<u8>,
    },
    Commit {
        metadata_bytes: Option<Vec<u8>>,
        floor_kind: FloorKind,
    },
    /// Build a two-level batch chain (parent -> child) with a valid parent and a child floor that
    /// regresses below the parent's floor or passes the child's own commit location. Merkleizing
    /// the child must return `FloorRegressed` or `FloorBeyondCommit`.
    BadChainedCommit {
        child_kind: FloorKind,
    },
    Get {
        loc_offset: u32,
    },
    GetMany {
        first_offset: u32,
        second_offset: u32,
    },
    BatchReads {
        loc_offset: u32,
    },
    GetMetadata,
    Prune,
    Sync,
    OpCount,
    OldestRetainedLoc,
    SyncBoundary,
    /// Recover an earlier retained commit by reopening with its size as the bound.
    Rewind {
        idx: u8,
    },
    ValidateBatch,
    ToBatch,
    Root,
    Proof {
        start_offset: u32,
        max_ops: u16,
    },
    HistoricalProof {
        size_offset: u32,
        start_offset: u32,
        max_ops: u16,
    },
    SimulateFailure {},
    Strategy {
        values: [u8; 4],
    },
    ReopenAtMost {
        cap: u64,
    },
}

impl<'a> Arbitrary<'a> for Operation {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let choice: u8 = u.arbitrary()?;
        match choice % 21 {
            0 => {
                let value_len: u16 = u.arbitrary()?;
                let actual_len = ((value_len as usize) % 10000) + 1;
                let value_bytes = u.bytes(actual_len.min(u.len()))?.to_vec();
                Ok(Operation::Append { value_bytes })
            }
            1 => {
                let has_metadata: bool = u.arbitrary()?;
                let metadata_bytes = if has_metadata {
                    let metadata_len: u16 = u.arbitrary()?;
                    let actual_len = ((metadata_len as usize) % 1000) + 1;
                    Some(u.bytes(actual_len.min(u.len()))?.to_vec())
                } else {
                    None
                };
                let floor_kind = FloorKind::arbitrary(u)?;
                Ok(Operation::Commit {
                    metadata_bytes,
                    floor_kind,
                })
            }
            2 => {
                let loc_offset = u.arbitrary()?;
                Ok(Operation::Get { loc_offset })
            }
            3 => Ok(Operation::GetMetadata),
            4 => Ok(Operation::Prune),
            5 => Ok(Operation::Sync),
            6 => Ok(Operation::OpCount),
            7 => Ok(Operation::OldestRetainedLoc),
            8 => Ok(Operation::Root),
            9 => {
                let start_offset = u.arbitrary()?;
                let max_ops = u.arbitrary()?;
                Ok(Operation::Proof {
                    start_offset,
                    max_ops,
                })
            }
            10 => {
                let size_offset = u.arbitrary()?;
                let start_offset = u.arbitrary()?;
                let max_ops = u.arbitrary()?;
                Ok(Operation::HistoricalProof {
                    size_offset,
                    start_offset,
                    max_ops,
                })
            }
            11 => Ok(Operation::SimulateFailure {}),
            12 => {
                // Only Bad* kinds make sense here.
                let child_kind = match u.arbitrary::<bool>()? {
                    false => FloorKind::BadRegression,
                    true => FloorKind::BadBeyondCommit,
                };
                Ok(Operation::BadChainedCommit { child_kind })
            }
            13 => Ok(Operation::GetMany {
                first_offset: u.arbitrary()?,
                second_offset: u.arbitrary()?,
            }),
            14 => Ok(Operation::BatchReads {
                loc_offset: u.arbitrary()?,
            }),
            15 => Ok(Operation::SyncBoundary),
            16 => Ok(Operation::Rewind {
                idx: u.arbitrary()?,
            }),
            17 => Ok(Operation::ValidateBatch),
            18 => Ok(Operation::ToBatch),
            19 => Ok(Operation::Strategy {
                values: u.arbitrary()?,
            }),
            20 => Ok(Operation::ReopenAtMost {
                cap: u.arbitrary()?,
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
        let raw_len = u.len().min(SEED_BYTES);
        let raw_bytes = u.bytes(raw_len)?.to_vec();
        let num_ops = u.int_in_range(1..=MAX_OPERATIONS)?;
        let ops = (0..num_ops)
            .map(|_| Operation::arbitrary(u))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(FuzzInput { ops, raw_bytes })
    }
}

const PAGE_SIZE: NonZeroU16 = NZU16!(127);
const PAGE_CACHE_SIZE: usize = 8;
const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(7);

type Db<F, S> = Keyless<F, deterministic::Context, Vec<u8>, Sha256, S>;

fn test_config<S: Strategy>(test_name: &str, strategy: S) -> Config<CodecConfig, S> {
    let page_cache = CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE));
    Config {
        merkle: MerkleConfig {
            partition: format!("{test_name}-meta"),
            replay_buffer: NZUsize!(1024),
            strategy,
            resident_height: commonware_storage_fuzz::low_resident_height(),
        },
        log: VConfig {
            partition: format!("{test_name}-log"),
            write_buffer: NZUsize!(1024),
            replay_buffer: NZUsize!(1024),
            compression: None,
            codec_config: ((0..=10000).into(), ()),
            items_per_section: ITEMS_PER_SECTION,
            page_cache,
        },
        init_concurrency: NZUsize!(2),
    }
}

/// Reopen the database.
async fn reopen<F: Family, S: Strategy>(
    context: &deterministic::Context,
    suffix: &str,
    strategy: &S,
    restarts: &mut usize,
) -> Db<F, S> {
    let cfg = test_config(suffix, strategy.clone());
    let db = Db::init(
        context.child("db").with_attribute("instance", *restarts),
        cfg,
        None,
    )
    .await
    .expect("Failed to init keyless db");
    *restarts += 1;
    db
}

fn fuzz_family<F: Family, S: Strategy>(
    input: &FuzzInput,
    suffix: &str,
    strategy: impl FnOnce(&deterministic::Context) -> S,
) {
    deterministic::Runner::default();
    let cfg = deterministic::Config::new().with_rng(FuzzRng::new(input.raw_bytes.clone()));
    let runner = deterministic::Runner::new(cfg);

    runner.start(|context| async move {
        let strategy = strategy(&context);
        let cfg = test_config(suffix, strategy.clone());
        let mut db: Db<F, S> = Db::init(context.child("storage"), cfg, None)
            .await
            .expect("Failed to init keyless db");
        let mut restarts = 0usize;

        let mut pending_appends: Vec<Vec<u8>> = Vec::new();
        let mut expected_metadata = db.get_metadata().await.unwrap();
        let mut commit_history = vec![(
            db.bounds().end,
            db.root(),
            db.inactivity_floor(),
            db.get_metadata().await.unwrap(),
        )];
        let mut commits = std::collections::BTreeMap::new();

        for op in &input.ops {
            commits.insert(db.bounds().end, (db.root(), db.inactivity_floor()));
            db = match op {
                Operation::Append { value_bytes } => {
                    pending_appends.push(value_bytes.clone());
                    db
                }

                Operation::Commit { metadata_bytes, floor_kind } => {
                    let pending_count = pending_appends.len() as u64;
                    let end = db.bounds().end;
                    let commit_loc = end.as_u64() + pending_count;
                    let current_floor = db.inactivity_floor();

                    // Pick the floor for this commit. `Bad*` kinds are guaranteed to trigger
                    // the expected error; Valid kinds (Current/AdvanceToCommit) apply cleanly.
                    // `None` keeps the floor the batch inherits.
                    let (floor, expect_err) = match floor_kind {
                        FloorKind::Current => (None, None),
                        FloorKind::AdvanceToCommit => (Some(Location::<F>::new(commit_loc)), None),
                        FloorKind::BadRegression => {
                            // Only meaningful when current floor > 0; otherwise fall back to Current.
                            if current_floor.as_u64() == 0 {
                                (None, None)
                            } else {
                                let bad = Location::<F>::new(current_floor.as_u64() - 1);
                                (Some(bad), Some(BadFloorExpect::Regression))
                            }
                        }
                        FloorKind::BadBeyondCommit => {
                            let bad = Location::<F>::new(commit_loc + 1);
                            (Some(bad), Some(BadFloorExpect::BeyondCommit))
                        }
                    };

                    let mut batch = db.new_batch();
                    for v in pending_appends.drain(..) {
                        batch = batch.append(v);
                    }
                    if let Some(floor) = floor {
                        batch = batch.with_inactivity_floor(floor);
                    }
                    let merkleized = batch.with_metadata(metadata_bytes.clone()).merkleize(&db).await;

                    match expect_err {
                        None => {
                            let merkleized = merkleized.expect("valid floor must merkleize");
                            let expected_root = merkleized.root();
                            let expected_size = merkleized.bounds().tip.size;
                            let db = db
                                .apply_batch(merkleized)
                                .await
                                .expect("batch with a valid floor must apply");
                            let db = db.commit().await.expect("Commit should not fail");
                            assert_eq!(db.bounds().end, expected_size);
                            assert_eq!(db.root(), expected_root);
                            assert_eq!(db.inactivity_floor(), floor.unwrap_or(current_floor));
                            assert_eq!(db.get_metadata().await.unwrap(), metadata_bytes.clone());
                            expected_metadata = metadata_bytes.clone();
                            commit_history.push((
                                db.bounds().end,
                                db.root(),
                                db.inactivity_floor(),
                                db.get_metadata().await.unwrap(),
                            ));
                            db
                        }
                        Some(kind) => {
                            // Merkleize validates the floor, so the batch never reaches apply.
                            let Err(err) = merkleized else {
                                panic!("bad floor must be rejected");
                            };
                            assert_bad_floor_error(&err, kind);
                            db
                        }
                    }
                }

                Operation::BadChainedCommit { child_kind } => {
                    let end = db.bounds().end;

                    // Parent: one append at `end`, commit at `end + 1`, floor at its commit.
                    // Child: one append at `end + 2`, commit at `end + 3`.
                    let parent_commit_loc = end.as_u64() + 1;
                    let child_commit_loc = parent_commit_loc + 2;
                    let (child_floor, kind) = match child_kind {
                        FloorKind::BadRegression => (
                            Location::<F>::new(parent_commit_loc - 1),
                            BadFloorExpect::Regression,
                        ),
                        FloorKind::BadBeyondCommit => (
                            Location::<F>::new(child_commit_loc + 1),
                            BadFloorExpect::BeyondCommit,
                        ),
                        _ => continue, // only bad kinds are meaningful here
                    };

                    // Keep pending_appends for later operations.
                    let parent = db
                        .new_batch()
                        .append(vec![0u8; 1])
                        .with_inactivity_floor(Location::<F>::new(parent_commit_loc)).merkleize(&db)
                        .await
                        .expect("valid parent must merkleize");
                    let Err(err) = parent
                        .new_batch()
                        .append(vec![1u8; 1])
                        .with_inactivity_floor(child_floor).merkleize(&db)
                        .await
                    else {
                        panic!("bad child floor must be rejected");
                    };
                    assert_bad_floor_error(&err, kind);
                    db
                }

                Operation::Get { loc_offset } => {
                    let bounds = db.bounds();
                    if bounds.start < bounds.end {
                        let retained = (bounds.end - bounds.start).as_u64();
                        let mut loc = bounds.start + (*loc_offset as u64 % retained);
                        let floor = db.inactivity_floor();
                        if loc < floor {
                            assert!(matches!(
                                db.get(loc).await,
                                Err(Error::BelowInactivityFloor(below)) if below == loc
                            ));
                            assert!(matches!(
                                db.get_many(&[loc]).await,
                                Err(Error::BelowInactivityFloor(below)) if below == loc
                            ));
                            // `loc < floor <= last commit`, so the floor is retained and readable.
                            loc = floor;
                        }
                        let value = db.get(loc).await.expect("retained get should not fail");
                        assert_eq!(db.get_many(&[loc]).await.unwrap(), vec![value]);
                    }
                    db
                }

                Operation::GetMany {
                    first_offset,
                    second_offset,
                } => {
                    let bounds = db.bounds();
                    if bounds.start < bounds.end {
                        let len = (bounds.end - bounds.start).as_u64();
                        let mut locs = vec![
                            bounds.start + (*first_offset as u64 % len),
                            bounds.start + (*second_offset as u64 % len),
                        ];
                        locs.sort();
                        locs.dedup();
                        let floor = db.inactivity_floor();
                        let split = locs.partition_point(|loc| *loc < floor);
                        for loc in &locs[..split] {
                            assert!(matches!(
                                db.get(*loc).await,
                                Err(Error::BelowInactivityFloor(below)) if below == *loc
                            ));
                        }
                        if split > 0 {
                            assert!(matches!(
                                db.get_many(&locs).await,
                                Err(Error::BelowInactivityFloor(below)) if below == locs[0]
                            ));
                            locs.drain(..split);
                            if locs.is_empty() {
                                locs.push(floor);
                            }
                        }
                        let mut expected = Vec::with_capacity(locs.len());
                        for loc in &locs {
                            expected.push(db.get(*loc).await.unwrap());
                        }
                        assert_eq!(db.get_many(&locs).await.unwrap(), expected);
                    }
                    db
                }

                Operation::BatchReads { loc_offset } => {
                    let mut batch = db.new_batch();
                    for value in &pending_appends {
                        batch = batch.append(value.clone());
                    }
                    let bounds = db.bounds();
                    if bounds.start < batch.size() {
                        let len = (batch.size() - bounds.start).as_u64();
                        let loc = bounds.start + (*loc_offset as u64 % len);
                        // Reads below the inactivity floor are refused however far the database
                        // retains the location, by the batch as by the database itself.
                        let floor = db.inactivity_floor();
                        if loc < floor {
                            assert!(matches!(
                                batch.get(loc, &db).await,
                                Err(Error::BelowInactivityFloor(below)) if below == loc
                            ));
                            assert!(matches!(
                                batch.get_many(&[loc], &db).await,
                                Err(Error::BelowInactivityFloor(below)) if below == loc
                            ));
                        } else {
                            let expected = batch.get(loc, &db).await.unwrap();
                            assert_eq!(batch.get_many(&[loc], &db).await.unwrap(), vec![expected]);
                        }
                        let merkleized = batch.merkleize(&db).await.unwrap();
                        if loc < floor {
                            assert!(matches!(
                                merkleized.get(loc, &db).await,
                                Err(Error::BelowInactivityFloor(below)) if below == loc
                            ));
                            assert!(matches!(
                                merkleized.get_many(&[loc], &db).await,
                                Err(Error::BelowInactivityFloor(below)) if below == loc
                            ));
                        } else {
                            assert_eq!(
                                merkleized.get_many(&[loc], &db).await.unwrap(),
                                vec![merkleized.get(loc, &db).await.unwrap()]
                            );
                        }
                        assert_eq!(
                            merkleized.bounds().tip.size.as_u64(),
                            db.bounds().end.as_u64() + pending_appends.len() as u64 + 1
                        );
                    }
                    db
                }

                Operation::GetMetadata => {
                    assert_eq!(db.get_metadata().await.unwrap(), expected_metadata);
                    db
                }

                Operation::Prune => {
                    let pending_count = pending_appends.len() as u64;
                    let mut batch = db.new_batch();
                    for v in pending_appends.drain(..) {
                        batch = batch.append(v);
                    }
                    // Advance the floor to the new commit location so the subsequent prune
                    // actually removes data. This exercises more of the code path than pruning
                    // at a stale floor would.
                    let end = db.bounds().end;
                    let floor = Location::<F>::new(end.as_u64() + pending_count);
                    let merkleized = batch.with_inactivity_floor(floor).merkleize(&db).await.unwrap();
                    let expected_root = merkleized.root();
                    let db = db.apply_batch(merkleized).await.expect("Commit should not fail");
                    let db = db.commit().await.expect("Commit should not fail");
                    expected_metadata = None;
                    commit_history.push((
                        db.bounds().end,
                        db.root(),
                        db.inactivity_floor(),
                        db.get_metadata().await.unwrap(),
                    ));
                    let size = db.bounds().end;
                    let floor = db.inactivity_floor();
                    let db = db.prune(floor).await.expect("Prune should not fail");
                    assert_eq!(db.bounds().end, size);
                    assert_eq!(db.root(), expected_root);
                    db
                }

                Operation::Sync => {
                    let mut batch = db.new_batch();
                    for v in pending_appends.drain(..) {
                        batch = batch.append(v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let db = db.apply_batch(merkleized).await.expect("Commit should not fail");
                    let expected_root = db.root();
                    let expected_size = db.bounds().end;
                    let expected_floor = db.inactivity_floor();
                    let db = db.sync().await.expect("Sync should not fail");
                    assert_eq!(db.root(), expected_root);
                    assert_eq!(db.bounds().end, expected_size);
                    assert_eq!(db.inactivity_floor(), expected_floor);
                    assert_eq!(db.get_metadata().await.unwrap(), None);
                    expected_metadata = None;
                    commit_history.push((
                        db.bounds().end,
                        db.root(),
                        db.inactivity_floor(),
                        db.get_metadata().await.unwrap(),
                    ));
                    db
                }

                Operation::OpCount => {
                    let _ = db.bounds().end;
                    db
                }

                Operation::OldestRetainedLoc => {
                    // Keyless recovery does not replay from the floor, so a bounded reopen can
                    // restore a commit whose floor precedes the retained prefix. Only the last
                    // commit must remain retained.
                    assert!(db.bounds().start < db.bounds().end);
                    db
                }

                Operation::SyncBoundary => {
                    assert_eq!(db.sync_boundary(), db.inactivity_floor());
                    db
                }

                Operation::Rewind { idx } => {
                    let oldest = db.bounds().start;
                    let candidates = commit_history
                        .iter()
                        .filter(|(size, _, floor, _)| *size > oldest && *floor >= oldest)
                        .collect::<Vec<_>>();
                    if candidates.len() < 2 {
                        db
                    } else {
                        let expected = candidates[*idx as usize % (candidates.len() - 1)].clone();
                        let target = expected.0;
                        // A bounded reopen recovers the commit in place of the removed rewind,
                        // and the recovered prefix must survive an unbounded reopen.
                        pending_appends.clear();
                        _ = db.sync().await.expect("sync before rewind");
                        let rewound = Db::<F, S>::init(
                            context.child("rewound").with_attribute("instance", restarts),
                            test_config(suffix, strategy.clone()),
                            Some(target),
                        )
                        .await
                        .expect("reopening at a retained commit should not fail");
                        restarts += 1;
                        assert_eq!(rewound.bounds().end, expected.0);
                        assert_eq!(rewound.root(), expected.1);
                        assert_eq!(rewound.inactivity_floor(), expected.2);
                        assert_eq!(rewound.get_metadata().await.unwrap(), expected.3);
                        drop(rewound);
                        let db = reopen(&context, suffix, &strategy, &mut restarts).await;
                        assert_eq!(db.bounds().end, expected.0);
                        assert_eq!(db.root(), expected.1);
                        assert_eq!(db.inactivity_floor(), expected.2);
                        assert_eq!(db.get_metadata().await.unwrap(), expected.3);
                        expected_metadata = expected.3.clone();
                        let db = db.commit().await.expect("Rewind commit should not fail");
                        commit_history.retain(|(size, _, _, _)| *size <= target);
                        commits.retain(|candidate, _| *candidate <= target);
                        db
                    }
                }

                Operation::ValidateBatch => {
                    let before = (db.bounds(), db.root(), db.inactivity_floor());
                    let mut batch = db.new_batch();
                    for value in &pending_appends {
                        batch = batch.append(value.clone());
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    assert!(db.validate_batch(&merkleized).is_ok());
                    assert_eq!(
                        (db.bounds(), db.root(), db.inactivity_floor()),
                        before
                    );
                    db
                }

                Operation::ToBatch => {
                    let batch = db.to_batch();
                    assert_eq!(batch.root(), db.root());
                    assert_eq!(batch.bounds().base.size, db.bounds().end);
                    assert_eq!(batch.bounds().tip.size, db.bounds().end);
                    assert_eq!(batch.bounds().inactivity_floor, db.inactivity_floor());
                    db
                }

                Operation::Root => {
                    let mut batch = db.new_batch();
                    for v in pending_appends.drain(..) {
                        batch = batch.append(v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let expected_root = merkleized.root();
                    let db = db.apply_batch(merkleized).await.expect("Commit should not fail");
                    let db = db.commit().await.expect("Commit should not fail");
                    assert_eq!(db.root(), expected_root);
                    expected_metadata = None;
                    commit_history.push((
                        db.bounds().end,
                        db.root(),
                        db.inactivity_floor(),
                        db.get_metadata().await.unwrap(),
                    ));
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

                Operation::Proof {
                    start_offset,
                    max_ops,
                } => {
                    let op_count = db.bounds().end;
                    if op_count == 0 {
                        continue;
                    }
                    let mut batch = db.new_batch();
                    for v in pending_appends.drain(..) {
                        batch = batch.append(v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let db = db.apply_batch(merkleized).await.expect("Commit should not fail");
                    let db = db.commit().await.expect("Commit should not fail");
                    expected_metadata = None;
                    commit_history.push((
                        db.bounds().end,
                        db.root(),
                        db.inactivity_floor(),
                        db.get_metadata().await.unwrap(),
                    ));
                    let start_loc = (*start_offset as u64) % op_count.as_u64();
                    let max_ops_value = ((*max_ops as u64) % MAX_PROOF_OPS) + 1;
                    let start_loc: Location<F> = Location::new(start_loc);
                    let root = db.root();
                    if let Ok((proof, ops)) = db.proof(start_loc, NZU64!(max_ops_value)).await {
                        assert!(
                            proof.verify::<Sha256, _>(
                                start_loc,
                                &ops,
                                &root),
                            "Failed to verify proof for start loc{start_loc} with ops {max_ops} ops",
                        );
                        let pinned = db.pinned_nodes_at(start_loc).await.unwrap();
                        assert!(proof.verify_with_pinned_nodes::<Sha256, _>(
                            start_loc,
                            &ops,
                            &pinned,
                            &root,
                        ));
                        for op in ops {
                            let floor = op.inactivity_floor();
                            let value = op.into_value();
                            assert!(
                                floor.is_some() || value.is_some(),
                                "an append must contain a value"
                            );
                        }
                    }
                    db
                }

                Operation::HistoricalProof {
                    size_offset,
                    start_offset,
                    max_ops,
                } => {
                    let mut batch = db.new_batch();
                    for v in pending_appends.drain(..) {
                        batch = batch.append(v);
                    }
                    let merkleized = batch.merkleize(&db).await.unwrap();
                    let db = db.apply_batch(merkleized).await.expect("Commit should not fail");
                    let db = db.commit().await.expect("Commit should not fail");
                    expected_metadata = None;
                    commit_history.push((
                        db.bounds().end,
                        db.root(),
                        db.inactivity_floor(),
                        db.get_metadata().await.unwrap(),
                    ));
                    // A historical proof only requires the commit at `size - 1` to be retained.
                    let bounds = db.bounds();
                    let candidates = commit_history
                        .iter()
                        .filter(|(size, _, _, _)| *size > bounds.start)
                        .collect::<Vec<_>>();
                    let expected = candidates[*size_offset as usize % candidates.len()];
                    let retained = (expected.0 - bounds.start).as_u64();
                    let start_loc = bounds.start + (*start_offset as u64 % retained);
                    let max_ops_value = ((*max_ops as u64) % MAX_PROOF_OPS) + 1;
                    let (proof, ops) = db
                        .historical_proof(expected.0, start_loc, NZU64!(max_ops_value))
                        .await
                        .expect("retained commit should produce a historical proof");
                    assert!(
                        proof.verify::<Sha256, _>(start_loc, &ops, &expected.1),
                        "Failed to verify historical proof for start loc{start_loc} with max ops {max_ops}",
                    );
                    db
                }

                Operation::ReopenAtMost { cap } => {
                    pending_appends.clear();
                    let before_bounds = db.bounds();
                    let before_root = db.root();
                    let cap = Location::<F>::new(*cap % (*before_bounds.end + 3));
                    let selected = commits.range(..=cap).next_back().map(|(end, state)| (*end, *state));
                    _ = db.sync().await.expect("sync before cap");
                    let opened = Db::<F, S>::init(
                        context.child("capped").with_attribute("instance", restarts),
                        test_config(suffix, strategy.clone()), Some(cap),
                    ).await;
                    restarts += 1;
                    match opened {
                        Ok(opened) => {
                            let (end, (root, floor)) = selected.expect("cap must select a modeled commit");
                            assert_eq!(opened.bounds().end, end);
                            assert_eq!(opened.root(), root);
                            assert_eq!(opened.inactivity_floor(), floor);
                            drop(opened);
                            let reopened = reopen(&context, suffix, &strategy, &mut restarts).await;
                            assert_eq!(reopened.bounds().end, end);
                            assert_eq!(reopened.root(), root);
                            commits.retain(|candidate, _| *candidate <= end);
                            // The recovered commit is the newest one in both models.
                            commit_history.retain(|(size, _, _, _)| *size <= end);
                            let recovered = commit_history.last().expect("recovered commit is modeled");
                            assert_eq!(recovered.0, end, "commit models disagree on the recovered commit");
                            assert_eq!(reopened.get_metadata().await.unwrap(), recovered.3);
                            expected_metadata = recovered.3.clone();
                            reopened
                        }
                        Err(error @ (Error::InvalidInitializationBound
                            | Error::NoRetainedCommit(_))) => {
                            match error {
                                Error::InvalidInitializationBound => assert_eq!(cap, 0),
                                Error::NoRetainedCommit(bound) => {
                                    assert_eq!(bound, cap);
                                    assert_ne!(cap, 0);

                                    // A reopen starts at the oldest retained section, which can
                                    // hold commits below the pruning boundary.
                                    let start = *before_bounds.start;
                                    let retained_start = start - start % ITEMS_PER_SECTION;
                                    assert!(selected.is_none_or(|(end, _)| *end <= retained_start));
                                }
                                _ => unreachable!(),
                            }
                            let reopened = reopen(&context, suffix, &strategy, &mut restarts).await;
                            assert_eq!(reopened.root(), before_root);
                            reopened
                        }
                        Err(err) => panic!("unexpected bounded initialization error. {err:?}"),
                    }
                }

                Operation::SimulateFailure{} => {
                    pending_appends.clear();
                    drop(db);
                    let db = reopen(&context, suffix, &strategy, &mut restarts).await;
                    let expected = commit_history.last().unwrap();
                    assert_eq!(db.bounds().end, expected.0);
                    assert_eq!(db.root(), expected.1);
                    assert_eq!(db.inactivity_floor(), expected.2);
                    assert_eq!(db.get_metadata().await.unwrap(), expected.3);
                    expected_metadata = expected.3.clone();
                    db
                }
            };
        }

        let mut batch = db.new_batch();
        for v in pending_appends.drain(..) {
            batch = batch.append(v);
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db
            .apply_batch(merkleized)
            .await
            .expect("Commit should not fail");
        db.destroy().await.expect("Destroy should not fail");
    });
}

/// The explorer's seed: the input's leading bytes, which also seed the runtime. The explorer
/// takes the serial or a parallel shape of each call as the seed picks, not by wall-clock
/// measurements, so a crash input replays the same shapes.
fn shape_seed(raw_bytes: &[u8]) -> u64 {
    let mut seed = [0u8; SEED_BYTES];
    seed[..raw_bytes.len()].copy_from_slice(raw_bytes);
    u64::from_le_bytes(seed)
}

fuzz_target!(|input: FuzzInput| {
    let seed = shape_seed(&input.raw_bytes);
    fuzz_family::<mmr::Family, Sequential>(&input, "fuzz-mmr-sequential", |_| Sequential);
    fuzz_family::<mmb::Family, Sequential>(&input, "fuzz-mmb-sequential", |_| Sequential);
    fuzz_family::<mmr::Family, Explorer>(&input, "fuzz-mmr-rayon", |context| {
        Explorer::seeded(&context.strategy(NZUsize!(2)), seed)
    });
    fuzz_family::<mmb::Family, Explorer>(&input, "fuzz-mmb-rayon", |context| {
        Explorer::seeded(&context.strategy(NZUsize!(2)), seed)
    });
});
