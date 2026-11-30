#![no_main]

//! Build one batch through the staged API of a `current` QMDB, on the database or on a pending
//! parent batch, and check it against a key-value model and against a twin batch that makes the
//! same writes without staging.
//!
//! Every read through the batch, the staged reads, the expansions and the merkleized batch must
//! return the model's values. The staged batch and its twin must walk the floor alike and
//! merkleize to the same canonical root and operations root, with the same bitmap chunks,
//! grafted nodes and pinned operation nodes. The batch's witness must bind its operations root to
//! its canonical root. After the batch is applied, the log's proof of its range must verify its
//! operations and its pinned nodes against the operations root. The applied state must survive a
//! reopen.

use arbitrary::Arbitrary;
use commonware_cryptography::Sha256;
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::fixed::Config as FConfig},
    merkle::{Graftable, Location, mmb, mmr},
    qmdb::{
        ProofExt as _,
        any::batch::Slot,
        current::{ordered, unordered},
    },
    translator::OneCap,
};
use commonware_storage_fuzz::{
    floor::Recorder,
    staged::{self, Key, Scenario, SlotChoice, Value},
};
use commonware_utils::{NZU16, NZU64, NZUsize};
use libfuzzer_sys::fuzz_target;
use std::{
    collections::BTreeMap,
    num::{NonZeroU16, NonZeroU64},
};

type Unordered<F> = unordered::fixed::Db<
    F,
    deterministic::Context,
    Key,
    Value,
    Sha256,
    OneCap,
    CHUNK_SIZE,
    Sequential,
>;
type Ordered<F> = ordered::fixed::Db<
    F,
    deterministic::Context,
    Key,
    Value,
    Sha256,
    OneCap,
    CHUNK_SIZE,
    Sequential,
>;
type UnorderedConfig = unordered::fixed::Config<OneCap, Sequential>;
type OrderedConfig = ordered::fixed::Config<OneCap, Sequential>;

const CHUNK_SIZE: usize = 32;
const PAGE_SIZE: NonZeroU16 = NZU16!(137);
const PAGE_CACHE_SIZE: usize = 2;
const ITEMS_PER_BLOB: u64 = 13;
const BUFFER_SIZE: usize = 1024;
const INIT_CACHE_SIZE: usize = 3;
const INIT_BUFFER_SIZE: usize = 1 << 21;
const INIT_CONCURRENCY: usize = 2;

#[derive(Debug)]
struct FuzzInput {
    scenario: Scenario,
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            scenario: Scenario::arbitrary(u)?,
        })
    }
}

/// Define `$run`, which runs a scenario on the database type `$db` configured by `$config`.
macro_rules! staged_scenario {
    ($run:ident, $db:ident, $config:ident) => {
        fn $run<F: Graftable>(scenario: &Scenario, name: &str) {
            let runner = deterministic::Runner::default();
            runner.start(|context| async move {
                let config = || $config {
                    merkle: MerkleConfig {
                        partition: format!("{name}-meta"),
                        replay_buffer: NZUsize!(BUFFER_SIZE),
                        strategy: Sequential,
                        resident_height: Default::default(),
                    },
                    log: FConfig {
                        partition: format!("{name}-log"),
                        items_per_blob: NZU64!(ITEMS_PER_BLOB),
                        write_buffer: NZUsize!(BUFFER_SIZE),
                        replay_buffer: NZUsize!(BUFFER_SIZE),
                        page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
                    },
                    grafted_metadata_partition: format!("{name}-grafted"),
                    translator: OneCap,
                    init_cache: Some(NZUsize!(INIT_CACHE_SIZE)),
                    init_buffer: NZUsize!(INIT_BUFFER_SIZE),
                    init_concurrency: NZUsize!(INIT_CONCURRENCY),
                };
                let db: $db<F> = <$db<F>>::init(context.child("storage"), config(), None)
                    .await
                    .expect("init db");
                let keys = staged::keys();
                let mut model = BTreeMap::new();

                let batch = scenario
                    .initial
                    .iter()
                    .fold(db.new_batch(), |batch, write| {
                        batch.write(write.key.clone(), write.value.clone())
                    });
                staged::apply(&mut model, &scenario.initial);
                let mut policy = Recorder::new(&scenario.initial_plan, staged::replacement);
                let floor = db.inactivity_floor();
                let initial = batch.merkleize_with(&db, &mut policy).await.unwrap();
                assert!(
                    initial
                        .ops_root_witness()
                        .verify::<Sha256>(&initial.ops_root(), &initial.root()),
                    "seeded witness did not bind the operations root to the canonical root"
                );
                let bounds = initial.bounds();
                policy.check(
                    &mut model,
                    floor,
                    bounds.inactivity_floor,
                    bounds.tip.size - 1,
                );
                let mut db = db.apply_batch(initial).await.unwrap();
                if scenario.commit_base {
                    db = db.commit().await.unwrap();
                }

                let mut floor = db.inactivity_floor();
                let parent = match &scenario.parent {
                    Some((writes, plan)) => {
                        let batch = writes.iter().fold(db.new_batch(), |batch, write| {
                            batch.write(write.key.clone(), write.value.clone())
                        });
                        staged::apply(&mut model, writes);
                        let mut policy = Recorder::new(plan, staged::replacement);
                        let parent = batch.merkleize_with(&db, &mut policy).await.unwrap();
                        assert!(
                            parent
                                .ops_root_witness()
                                .verify::<Sha256>(&parent.ops_root(), &parent.root()),
                            "parent witness did not bind the operations root to the canonical root"
                        );
                        let bounds = parent.bounds();
                        policy.check(
                            &mut model,
                            floor,
                            bounds.inactivity_floor,
                            bounds.tip.size - 1,
                        );
                        floor = bounds.inactivity_floor;
                        Some(parent)
                    }
                    None => None,
                };
                let new_batch = || match &parent {
                    Some(parent) => parent.new_batch::<Sha256>(),
                    None => db.new_batch(),
                };

                // The batch reads its own writes over its parent's and the database's state.
                let batch = scenario
                    .pre
                    .iter()
                    .fold(new_batch(), |batch, write| {
                        batch.write(write.key.clone(), write.value.clone())
                    })
                    .with_metadata(scenario.metadata.clone());
                staged::apply(&mut model, &scenario.pre);
                assert_eq!(
                    batch.get_many(&keys, &db).await.unwrap(),
                    staged::read(&model, &keys),
                    "batch read diverged from model"
                );
                let probe = &scenario.staged[0];
                assert_eq!(
                    batch.get(probe, &db).await.unwrap().as_ref(),
                    model.get(probe),
                    "single batch read diverged from model"
                );

                // Staged reads and expansions see the same state: slot choices are not visible
                // before merkleize.
                let (mut staged_batch, values) = batch.stage(&scenario.staged, &db).await.unwrap();
                assert_eq!(
                    values,
                    staged::read(&model, &scenario.staged),
                    "staged read diverged from model"
                );
                let mut slot_count = scenario.staged.len();
                for expansion in &scenario.expansions {
                    let (expanded, range, values) =
                        staged_batch.expand(expansion, &db).await.unwrap();
                    staged_batch = expanded;
                    assert_eq!(
                        range,
                        slot_count..slot_count + expansion.len(),
                        "expansion did not append its slots"
                    );
                    assert_eq!(
                        values,
                        staged::read(&model, expansion),
                        "expanded read diverged from model"
                    );
                    slot_count = range.end;
                }
                assert_eq!(staged_batch.len(), slot_count, "slot count diverged");
                assert!(!staged_batch.is_empty(), "staged reads were lost");
                if let Some(metadata) = &scenario.staged_metadata {
                    staged_batch = staged_batch.with_metadata(metadata.clone());
                }

                let slots: Vec<Slot<Value>> = scenario
                    .slots
                    .iter()
                    .map(|slot| match slot {
                        SlotChoice::Put(value) => Slot::Put(value.clone()),
                        SlotChoice::Delete => Slot::Delete,
                        SlotChoice::Keep => Slot::Keep,
                    })
                    .collect();
                let unstaged: Vec<(Key, Option<Value>)> = scenario
                    .unstaged
                    .iter()
                    .map(|write| (write.key.clone(), write.value.clone()))
                    .collect();
                let writes = scenario.writes();
                staged::apply(&mut model, &writes);
                let twin = writes
                    .iter()
                    .fold(new_batch(), |batch, write| {
                        batch.write(write.key.clone(), write.value.clone())
                    })
                    .with_metadata(scenario.committed_metadata());
                let (merkleized, twin) = match &scenario.plan {
                    Some(plan) => {
                        let mut policy = Recorder::new(plan, staged::replacement);
                        let merkleized = staged_batch
                            .merkleize_with(slots, unstaged, &db, &mut policy)
                            .await
                            .unwrap();
                        let bounds = merkleized.bounds();
                        policy.check(
                            &mut model,
                            floor,
                            bounds.inactivity_floor,
                            bounds.tip.size - 1,
                        );
                        let mut twin_policy = Recorder::new(plan, staged::replacement);
                        let twin = twin.merkleize_with(&db, &mut twin_policy).await.unwrap();
                        twin_policy.assert_same_walk(&policy);
                        (merkleized, twin)
                    }
                    None => (
                        staged_batch.merkleize(slots, unstaged, &db).await.unwrap(),
                        twin.merkleize(&db).await.unwrap(),
                    ),
                };
                assert_eq!(
                    merkleized.root(),
                    twin.root(),
                    "staged root diverged from the same writes without staging"
                );
                assert_eq!(
                    merkleized.bounds().inactivity_floor,
                    twin.bounds().inactivity_floor,
                    "staged floor diverged from the same writes without staging"
                );
                assert_eq!(
                    merkleized.get_many(&keys, &db).await.unwrap(),
                    staged::read(&model, &keys),
                    "merkleized read diverged from model"
                );
                assert_eq!(
                    merkleized.get(probe, &db).await.unwrap().as_ref(),
                    model.get(probe),
                    "single merkleized read diverged from model"
                );

                assert_eq!(
                    merkleized.ops_root(),
                    twin.ops_root(),
                    "staged operations root diverged from the same writes without staging"
                );
                assert_eq!(
                    merkleized.chunks(),
                    twin.chunks(),
                    "staged bitmap chunks diverged from the same writes without staging"
                );
                assert_eq!(
                    merkleized.grafted_nodes(),
                    twin.grafted_nodes(),
                    "staged grafted nodes diverged from the same writes without staging"
                );

                // Each batch's witness binds its operations root to its canonical root.
                let roots = (merkleized.root(), merkleized.ops_root());
                assert!(
                    merkleized
                        .ops_root_witness()
                        .verify::<Sha256>(&roots.1, &roots.0),
                    "staged witness did not bind the operations root to the canonical root"
                );
                assert!(
                    twin.ops_root_witness()
                        .verify::<Sha256>(&twin.ops_root(), &twin.root()),
                    "twin witness did not bind the operations root to the canonical root"
                );

                // Both batches were built after the last commit of their base, so the store still
                // holds every node of the frontier at their first operation.
                let pins = merkleized
                    .ops_pinned_nodes(&db)
                    .expect("staged pinned nodes");
                assert_eq!(
                    pins,
                    twin.ops_pinned_nodes(&db).expect("twin pinned nodes"),
                    "staged pinned nodes diverged from the same writes without staging"
                );
                let (start, ops) = merkleized.operations();

                drop(twin);
                let db = db.apply_batch(merkleized).await.unwrap();
                drop(parent);
                assert_eq!(
                    (db.root(), db.ops_root()),
                    roots,
                    "applied roots diverged from the batch roots"
                );

                // The log's proof of the batch's range verifies the batch's operations, and the
                // pinned nodes as the frontier they extend, against the operations root.
                let end = Location::new(*start + ops.len() as u64);
                let len = NonZeroU64::new(ops.len() as u64).expect("a batch ends in a commit");
                let (proof, _) = db.ops_historical_proof(end, start, len).await.unwrap();
                assert!(
                    proof.verify_with_pinned_nodes::<Sha256, _>(start, ops.iter(), &pins, &roots.1),
                    "batch operations and pinned nodes did not verify against the operations root"
                );

                let db = db.commit().await.unwrap();
                assert_eq!(
                    db.get_metadata().await.unwrap(),
                    scenario.committed_metadata(),
                    "committed metadata diverged"
                );
                assert_eq!(db.is_empty(), model.is_empty(), "empty state diverged");
                for key in &keys {
                    assert_eq!(
                        db.get(key).await.unwrap().as_ref(),
                        model.get(key),
                        "db diverged from model"
                    );
                }
                let floor = db.inactivity_floor();
                drop(db);

                let db: $db<F> = <$db<F>>::init(context.child("reopened"), config(), None)
                    .await
                    .expect("reopen db");
                assert_eq!(
                    (db.root(), db.ops_root()),
                    roots,
                    "roots changed across reopen"
                );
                assert_eq!(db.inactivity_floor(), floor, "floor changed across reopen");
                for key in &keys {
                    assert_eq!(
                        db.get(key).await.unwrap().as_ref(),
                        model.get(key),
                        "reopened db diverged from model"
                    );
                }
                db.destroy().await.unwrap();
            });
        }
    };
}

staged_scenario!(run_unordered, Unordered, UnorderedConfig);
staged_scenario!(run_ordered, Ordered, OrderedConfig);

fn fuzz(input: FuzzInput) {
    let scenario = &input.scenario;
    if scenario.ordered {
        run_ordered::<mmr::Family>(scenario, "fuzz-mmr-qmdb-current-ordered-staged");
        run_ordered::<mmb::Family>(scenario, "fuzz-mmb-qmdb-current-ordered-staged");
    } else {
        run_unordered::<mmr::Family>(scenario, "fuzz-mmr-qmdb-current-unordered-staged");
        run_unordered::<mmb::Family>(scenario, "fuzz-mmb-qmdb-current-unordered-staged");
    }
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
