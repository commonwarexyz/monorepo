#![no_main]

//! A full Merkle structure synced to a range that starts at or past the end of the tree it
//! stores, against a plain in-memory model.
//!
//! `Merkle::init_sync` must discard the stored tree and leave an empty structure at the range
//! start: the start's size, root and pinned nodes, and no retained leaf. Its fixed journal is
//! reset in place when the journal's storage covers the range start, and recreated otherwise.
//! Leaves appended after the sync, and a plain reopen, must agree with the model of the whole
//! leaf sequence.

use arbitrary::{Arbitrary, Result, Unstructured};
use commonware_cryptography::{Hasher, Sha256};
use commonware_parallel::Sequential;
use commonware_runtime::{Runner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::merkle::{
    Bagging::ForwardFold,
    Family as _, Location,
    full::{Config, Merkle as FullMerkle, SyncConfig},
    hasher::Standard,
    mem::Mem,
    mmr,
};
use commonware_storage_fuzz::stream;
use commonware_utils::{NZU16, NZU64, NZUsize, non_empty_range};
use libfuzzer_sys::fuzz_target;
use std::num::NonZeroU16;

type Family = mmr::Family;
type Digest = <Sha256 as Hasher>::Digest;
type Merkle = FullMerkle<Family, deterministic::Context, Digest, Sequential>;

const JOURNAL_PARTITION: &str = "journal-fixed-sync-reset";
const METADATA_PARTITION: &str = "metadata-fixed-sync-reset";

/// Small, so the range start often falls inside the newest stored blob.
const ITEMS_PER_BLOB: u64 = 7;
const PAGE_SIZE: NonZeroU16 = NZU16!(64);
const PAGE_CACHE_SIZE: usize = 4;
const WRITE_BUFFER: usize = 128;
const REPLAY_BUFFER: usize = 128;
const MAX_LEAF_LEN: usize = 16;
const MAX_STORED: usize = 24;
const MAX_BATCH: usize = 4;

/// Most leaves between the stored tree's end and the range start.
const MAX_GAP: usize = 4;
const MAX_SPAN: u64 = 8;
const MAX_AFTER: usize = 8;

#[derive(Debug)]
struct FuzzInput {
    /// The stored tree's leaves, then the leaves before the range start that only the model
    /// holds, then the leaves appended after the sync.
    leaves: Vec<Vec<u8>>,
    /// Sizes of the batches that add the stored leaves.
    batches: Vec<usize>,
    stored: usize,
    /// The stored tree is pruned to this leaf before the sync.
    prune: Option<usize>,
    /// Leaves between the stored tree's end and the range start.
    gap: usize,
    /// Pass the start's pinned nodes to the sync instead of leaving them to storage. A range that
    /// starts past the stored tree needs them.
    pinned: bool,
    span: u64,
}

fn leaf(u: &mut Unstructured<'_>) -> Result<Vec<u8>> {
    Ok(vec![u.arbitrary()?; u.int_in_range(1..=MAX_LEAF_LEN)?])
}

impl<'a> Arbitrary<'a> for FuzzInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let stream = stream(u)?;
        let mut u = Unstructured::new(&stream);
        let stored = u.int_in_range(1..=MAX_STORED)?;
        let gap = u.int_in_range(0..=MAX_GAP)?;
        let after = u.int_in_range(0..=MAX_AFTER)?;
        let leaves = (0..stored + gap + after)
            .map(|_| leaf(&mut u))
            .collect::<Result<Vec<_>>>()?;
        let mut batches = Vec::new();
        let mut remaining = stored;
        while remaining > 0 {
            let size = u.int_in_range(1..=MAX_BATCH)?.min(remaining);
            batches.push(size);
            remaining -= size;
        }
        let prune = if u.arbitrary()? {
            Some(u.int_in_range(0..=stored)?)
        } else {
            None
        };
        let pinned = gap > 0 || u.arbitrary()?;
        let span = u.int_in_range(1..=MAX_SPAN)?;
        Ok(Self {
            leaves,
            batches,
            stored,
            prune,
            gap,
            pinned,
            span,
        })
    }
}

fn config() -> Config<Sequential> {
    Config {
        journal_partition: JOURNAL_PARTITION.into(),
        metadata_partition: METADATA_PARTITION.into(),
        items_per_blob: NZU64!(ITEMS_PER_BLOB),
        write_buffer: NZUsize!(WRITE_BUFFER),
        replay_buffer: NZUsize!(REPLAY_BUFFER),
        strategy: Sequential,
        page_cache: CacheRef::new(PAGE_SIZE, NZUsize!(PAGE_CACHE_SIZE)),
    }
}

/// The in-memory model of a tree that holds `leaves`.
fn model(hasher: &Standard<Sha256>, leaves: &[Vec<u8>]) -> Mem<Family, Digest> {
    let mut mem = Mem::new();
    let mut batch = mem.new_batch();
    for leaf in leaves {
        batch = batch.add(hasher, leaf);
    }
    let batch = batch.merkleize(&mem, hasher);
    mem.apply_batch(&batch).expect("model batch failed");
    mem
}

fn add(merkle: Merkle, hasher: &Standard<Sha256>, leaves: &[Vec<u8>]) -> Merkle {
    let mut batch = merkle.new_batch();
    for leaf in leaves {
        batch = batch.add(hasher, leaf);
    }
    let batch = batch.merkleize(merkle.mem(), hasher);
    merkle.apply_batch(&batch).expect("apply_batch failed")
}

/// Compare a structure pruned to `start` with the model of all its leaves.
async fn check(
    merkle: &Merkle,
    hasher: &Standard<Sha256>,
    start: Location<Family>,
    model: &Mem<Family, Digest>,
    pins: &[Digest],
) {
    assert_eq!(
        merkle.bounds(),
        start..model.leaves(),
        "bounds diverge from the model"
    );
    assert_eq!(merkle.size(), model.size(), "size diverges from the model");
    assert_eq!(
        merkle.root(hasher, 0).expect("root failed"),
        model.root(hasher, 0).expect("model root failed"),
        "root diverges from the model"
    );
    assert_eq!(
        merkle
            .pinned_nodes_at(start)
            .await
            .expect("pinned_nodes_at failed"),
        pins,
        "pinned nodes at the range start diverge from the model"
    );
}

fn fuzz(input: FuzzInput) {
    deterministic::Runner::default().start(|context| async move {
        let hasher = Standard::<Sha256>::new(ForwardFold);
        let stored = &input.leaves[..input.stored];
        let mut merkle = Merkle::init(context.child("stored"), &hasher, config())
            .await
            .expect("init failed");
        let mut added = 0;
        for size in input.batches {
            merkle = add(merkle, &hasher, &stored[added..added + size]);
            added += size;
        }
        assert_eq!(
            merkle.root(&hasher, 0).expect("root failed"),
            model(&hasher, stored)
                .root(&hasher, 0)
                .expect("model root failed"),
            "stored tree diverges from the model"
        );
        if let Some(prune) = input.prune {
            merkle = merkle
                .prune(Location::new(prune as u64))
                .await
                .expect("prune failed");
        }
        merkle = merkle.sync().await.expect("sync failed");
        drop(merkle);

        let boundary = input.stored + input.gap;
        let start = Location::<Family>::new(boundary as u64);
        let end = Location::<Family>::new(boundary as u64 + input.span);
        let start_model = model(&hasher, &input.leaves[..boundary]);
        let pins: Vec<Digest> = Family::nodes_to_pin(start)
            .map(|position| start_model.get_node(position).expect("model holds the pin"))
            .collect();
        let mut merkle = Merkle::init_sync(
            context.child("sync"),
            SyncConfig {
                config: config(),
                range: non_empty_range!(start, end),
                pinned_nodes: input.pinned.then(|| pins.clone()),
            },
        )
        .await
        .expect("init_sync failed");
        check(&merkle, &hasher, start, &start_model, &pins).await;

        let full_model = model(&hasher, &input.leaves);
        if boundary < input.leaves.len() {
            merkle = add(merkle, &hasher, &input.leaves[boundary..]);
        }
        check(&merkle, &hasher, start, &full_model, &pins).await;

        merkle = merkle.sync().await.expect("sync failed");
        drop(merkle);
        let merkle = Merkle::init(context.child("reopened"), &hasher, config())
            .await
            .expect("reopen failed");
        check(&merkle, &hasher, start, &full_model, &pins).await;
        merkle.destroy().await.expect("destroy failed");
    });
}

fuzz_target!(|input: FuzzInput| {
    fuzz(input);
});
