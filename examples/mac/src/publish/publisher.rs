//! Per-validator background publisher writing executed blocks to a [`Store`].
//!
//! State machine:
//!
//! ```text
//!            +-----------+   read error
//!      +---> | discover  | ------------------------+
//!      |     +-----------+                         |
//!      |        | no record: next = 1              v
//!      |        | top record at h:                 back off (100 ms doubling to 5 s,
//!      |        |   not valid for this validator:  reset after a successful put)
//!      |        |     next = 1                     ^
//!      |        |   valid, h executed locally:     |
//!      |        |     equal to record(h): h + 1    |
//!      |        |     else: next = 1               |
//!      |        |   valid, h not executed yet:     |
//!      |        |     wait for wake, then compare  |
//!      |        v                                  |
//!      |     +-----------+   put error             |
//!      |     | publish   | ------------------------+
//!      |     +-----------+
//!      |        | batch = up to 16 heights and 4 MiB while executed locally
//!      |        | batch empty: wait for wake
//!      |        | put ok: next += batch length, reset backoff
//!      +--------+ (after back off)
//! ```

use crate::{
    publish::{
        record::{PublishedBlock, SignedBlock, decode_key, encode_key},
        store::{Error as StoreError, Store},
    },
    report::Report,
    scheme::MlDsaPrivateKey,
    types::{Executed, ValidatorKey},
};
use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_consensus::types::Height;
use commonware_cryptography::{Digested, Signer as _};
use commonware_glue::executor;
use commonware_macros::select;
use commonware_runtime::{Clock, ContextCell, Handle, Spawner, spawn_cell};
use commonware_utils::{NZUsize, Participant, channel::ring};
use std::{future::Future, pin::pin, time::Duration};
use tracing::{debug, warn};

/// Maximum number of consecutive heights grouped into one atomic `put`.
pub const MAX_BATCH_HEIGHTS: usize = 16;

/// Soft byte ceiling per atomic `put` (a single oversized record still ships alone).
pub const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Initial retry delay after a store read or write failure.
pub const INITIAL_BACKOFF: Duration = Duration::from_millis(100);

/// Maximum retry delay after consecutive store failures.
pub const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Per-call deadline applied to `Store::last` and `Store::put`.
pub const STORE_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Sender half of the lossy single-slot publisher wake channel.
pub type WakeSender = ring::Sender<()>;

/// Receiver half of the lossy single-slot publisher wake channel.
pub type WakeReceiver = ring::Receiver<()>;

/// Creates the bounded single-slot ring channel that wakes a [`Publisher`].
pub fn wake_channel() -> (WakeSender, WakeReceiver) {
    ring::channel(NZUsize!(1))
}

/// Source of locally executed blocks consumed by [`Publisher`].
pub trait BlockSource: Send + Sync + 'static {
    /// Returns the executed block at `height`, or `None` if not executed yet.
    fn block_at(&self, height: Height) -> impl Future<Output = Option<Digested<Executed>>> + Send;
}

impl BlockSource for executor::Mailbox<Executed> {
    fn block_at(&self, height: Height) -> impl Future<Output = Option<Digested<Executed>>> + Send {
        Self::block_at(self, height)
    }
}

/// Background task that publishes one validator's signed [`PublishedBlock`] records in ascending,
/// contiguous, atomic batches.
pub struct Publisher<E, S, B>
where
    E: Clock + Spawner,
    S: Store,
    B: BlockSource,
{
    context: ContextCell<E>,
    store: S,
    source: B,
    index: Participant,
    signer: MlDsaPrivateKey,
    public_key: ValidatorKey,
    max_transactions: usize,
    wake_rx: WakeReceiver,
}

impl<E, S, B> Publisher<E, S, B>
where
    E: Clock + Spawner,
    S: Store,
    B: BlockSource,
{
    /// Creates a publisher task for validator `index` using `signer` and `wake_rx`.
    pub fn new(
        context: E,
        store: S,
        source: B,
        index: Participant,
        signer: MlDsaPrivateKey,
        max_transactions: usize,
        wake_rx: WakeReceiver,
    ) -> Self {
        let public_key = signer.public_key();
        Self {
            context: ContextCell::new(context),
            store,
            source,
            index,
            signer,
            public_key,
            max_transactions: Report::clamp_entries(max_transactions),
            wake_rx,
        }
    }

    /// Starts the publisher loop on the runtime.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        let mut backoff = INITIAL_BACKOFF;
        loop {
            // Discover the starting height from this validator's highest valid record in the store.
            let Some(mut next) = self.discover(&mut backoff).await else {
                return;
            };

            // Publish contiguous batches until a put fails, then rediscover after backoff.
            loop {
                let (entries, after_batch) = self.build_batch(next).await;
                if entries.is_empty() {
                    if !self.wait_wake().await {
                        return;
                    }
                    continue;
                }

                let put_res = select! {
                    _ = self.context.stopped() => return,
                    res = self.store.put(entries) => res,
                    _ = self.context.sleep(STORE_CALL_TIMEOUT) => {
                        Err(StoreError::Unavailable("store put timed out".to_string()))
                    },
                };
                match put_res {
                    Ok(()) => {
                        backoff = INITIAL_BACKOFF;
                        let Some(next_height) = after_batch else {
                            return;
                        };
                        next = next_height;
                    }
                    Err(err) => {
                        warn!(
                            validator = %self.index,
                            ?next,
                            %err,
                            "store put failed, backing off before rediscovery"
                        );
                        if !self.sleep_backoff(&mut backoff).await {
                            return;
                        }
                        break;
                    }
                }
            }
        }
    }

    /// Determines the next height to publish. Returns `None` when shutting down or on height
    /// overflow.
    async fn discover(&mut self, backoff: &mut Duration) -> Option<Height> {
        let start = Bytes::copy_from_slice(&encode_key(self.index, Height::new(1)));
        let end = Bytes::copy_from_slice(&encode_key(self.index, Height::new(u64::MAX)));

        loop {
            let last_res = select! {
                _ = self.context.stopped() => return None,
                res = self.store.last(start.clone(), end.clone()) => res,
                _ = self.context.sleep(STORE_CALL_TIMEOUT) => {
                    Err(StoreError::Unavailable("store last timed out".to_string()))
                },
            };
            let top = match last_res {
                Ok(top) => top,
                Err(err) => {
                    warn!(
                        validator = %self.index,
                        %err,
                        "store discovery failed, backing off"
                    );
                    if !self.sleep_backoff(backoff).await {
                        return None;
                    }
                    continue;
                }
            };

            let Some((key, value)) = top else {
                return Some(Height::new(1));
            };

            // Validate key, decode record, and verify our own signature before trusting it.
            let Some((key_validator, height)) = decode_key(&key) else {
                return Some(Height::new(1));
            };
            if key_validator != self.index {
                return Some(Height::new(1));
            }
            let Ok(signed) = SignedBlock::decode_cfg(value, &self.max_transactions) else {
                return Some(Height::new(1));
            };
            if signed.block.height != height || !signed.verify(&self.public_key) {
                return Some(Height::new(1));
            }

            // Loop on wakes until local execution reaches the store's valid top, then compare.
            loop {
                if let Some(local) = self.build_record(height).await {
                    if local == signed.block {
                        let next = height.get().checked_add(1).map(Height::new)?;
                        debug!(validator = %self.index, %height, "resuming after store tip");
                        return Some(next);
                    }
                    warn!(
                        validator = %self.index,
                        %height,
                        "store tip disagrees with local execution, republishing from height 1"
                    );
                    return Some(Height::new(1));
                }
                if !self.wait_wake().await {
                    return None;
                }
            }
        }
    }

    async fn build_record(&self, height: Height) -> Option<PublishedBlock> {
        let prev_height = height.previous()?;
        let current = self.source.block_at(height).await?;
        let parent = self.source.block_at(prev_height).await?;
        Some(PublishedBlock::from_executed(parent.inner(), &current))
    }

    async fn build_batch(&self, start: Height) -> (Vec<(Bytes, Bytes)>, Option<Height>) {
        let mut entries = Vec::new();
        let mut total_bytes = 0usize;
        let mut current_height = Some(start);
        let mut prev_block: Option<Digested<Executed>> = None;

        while entries.len() < MAX_BATCH_HEIGHTS {
            let Some(height) = current_height else {
                break;
            };
            let Some(prev_height) = height.previous() else {
                break;
            };
            let Some(current) = self.source.block_at(height).await else {
                break;
            };
            let parent = match prev_block {
                Some(ref block) if block.inner().height == prev_height => block.clone(),
                _ => match self.source.block_at(prev_height).await {
                    Some(block) => block,
                    None => break,
                },
            };

            let published = PublishedBlock::from_executed(parent.inner(), &current);
            let signed = SignedBlock::sign(published, &self.signer);
            let value = signed.encode();
            let key = Bytes::copy_from_slice(&encode_key(self.index, height));
            let entry_bytes = key.len().saturating_add(value.len());
            if !entries.is_empty() && total_bytes.saturating_add(entry_bytes) > MAX_BATCH_BYTES {
                break;
            }

            total_bytes = total_bytes.saturating_add(entry_bytes);
            entries.push((key, value));
            prev_block = Some(current);
            current_height = height.get().checked_add(1).map(Height::new);
        }

        (entries, current_height)
    }

    async fn wait_wake(&mut self) -> bool {
        select! {
            _ = self.context.stopped() => false,
            wake = self.wake_rx.recv() => wake.is_some(),
        }
    }

    async fn sleep_backoff(&mut self, backoff: &mut Duration) -> bool {
        let delay = *backoff;
        *backoff = delay.saturating_mul(2).min(MAX_BACKOFF);
        let mut sleep = pin!(self.context.sleep(delay));
        loop {
            select! {
                _ = self.context.stopped() => return false,
                _ = &mut sleep => return true,
                wake = self.wake_rx.recv() => {
                    if wake.is_none() {
                        return false;
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        publish::memory::MemoryStore,
        types::{Account, ExecutedTransfers, Outcome, StateTarget, Transaction},
    };
    use commonware_consensus::types::Epoch;
    use commonware_cryptography::{Digest as _, Digestible as _, sha256::Digest as Sha256Digest};
    use commonware_math::algebra::Random as _;
    use commonware_parallel::Sequential;
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_storage::mmr::Location;
    use commonware_utils::{non_empty_range, sync::Mutex, test_rng};
    use futures::executor::block_on;
    use std::{collections::BTreeMap, sync::Arc};

    #[derive(Clone, Default)]
    struct TestSource {
        blocks: Arc<Mutex<BTreeMap<Height, Digested<Executed>>>>,
    }

    impl TestSource {
        fn insert(&self, block: Digested<Executed>) {
            self.blocks.lock().insert(block.inner().height, block);
        }
    }

    impl BlockSource for TestSource {
        async fn block_at(&self, height: Height) -> Option<Digested<Executed>> {
            self.blocks.lock().get(&height).cloned()
        }
    }

    fn make_tx(nonce: u64, tag: u8) -> Transaction {
        Transaction {
            account: Account::from_bytes([tag; 32]),
            epoch: Epoch::new(0),
            nonce,
            to: Account::from_bytes([tag.wrapping_add(1); 32]),
            amount: 10 + nonce,
        }
    }

    fn sample_state_target(size: u64) -> StateTarget {
        StateTarget {
            root: Sha256Digest::from([size as u8; 32]),
            range: non_empty_range!(Location::new(0), Location::new(size)),
        }
    }

    fn make_chain(tip: u64, tag: u8) -> Vec<Digested<Executed>> {
        let mut chain = Vec::with_capacity(tip as usize + 1);
        let genesis = Executed::genesis(sample_state_target(1));
        chain.push(block_on(Digested::compute(genesis, &Sequential)));

        for h in 1..=tip {
            let parent = chain.last().unwrap();
            let settled = parent
                .inner()
                .pending()
                .unwrap()
                .iter()
                .map(|tx| (tx.account, tx.digest(), Outcome::Applied))
                .collect();
            let next = Executed {
                height: Height::new(h),
                parent: parent.digest(),
                input: Some(Sha256Digest::from([h as u8; 32])),
                leader: Some(Participant::new(0)),
                state: StateTarget {
                    root: Sha256Digest::from([tag.wrapping_add(h as u8); 32]),
                    range: non_empty_range!(Location::new(0), Location::new(h + 1)),
                },
                transfers: Some(ExecutedTransfers {
                    settled,
                    pending: vec![make_tx(h, tag)],
                }),
            };
            chain.push(block_on(Digested::compute(next, &Sequential)));
        }
        chain
    }

    fn expected_record(chain: &[Digested<Executed>], h: u64) -> PublishedBlock {
        PublishedBlock::from_executed(chain[h as usize - 1].inner(), &chain[h as usize])
    }

    fn decode_stored(store: &MemoryStore, idx: Participant, h: u64) -> Option<SignedBlock> {
        let key = encode_key(idx, Height::new(h));
        let val = store.get(&key)?;
        Some(SignedBlock::decode_cfg(val, &16).expect("valid stored record"))
    }

    #[test]
    fn publishes_contiguously_across_multiple_batches() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let pk = signer.public_key();
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let source = TestSource::default();
            let chain = make_chain(20, 1);
            for block in &chain {
                source.insert(block.clone());
            }

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source,
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            context.sleep(Duration::from_millis(50)).await;
            drop(wake_tx);
            handle.await.unwrap();

            // 20 heights require at least two batches (MAX_BATCH_HEIGHTS = 16).
            let history = store.put_history();
            assert_eq!(history.len(), 2);
            assert_eq!(history[0].len(), MAX_BATCH_HEIGHTS);
            assert_eq!(history[1].len(), 4);

            for h in 1..=20 {
                let stored = decode_stored(&store, idx, h).expect("height published");
                assert!(stored.verify(&pk));
                assert_eq!(stored.block, expected_record(&chain, h));
            }
        });
    }

    #[test]
    fn store_down_then_up_publishes_all_with_no_gap() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let pk = signer.public_key();
            let idx = Participant::new(2);
            let store = MemoryStore::new();
            store.set_down(true);

            let source = TestSource::default();
            let chain = make_chain(6, 2);
            source.insert(chain[0].clone());

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source.clone(),
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            // Execute blocks while the store is down across multiple backoff intervals.
            for block in &chain[1..] {
                source.insert(block.clone());
                wake_tx.send_lossy(());
                context.sleep(Duration::from_millis(150)).await;
            }
            assert!(store.put_history().is_empty());

            // Bring store back up and let backoff expire.
            store.set_down(false);
            context.sleep(Duration::from_secs(6)).await;
            drop(wake_tx);
            handle.await.unwrap();

            for h in 1..=6 {
                let stored = decode_stored(&store, idx, h).expect("height present");
                assert!(stored.verify(&pk));
                assert_eq!(stored.block, expected_record(&chain, h));
            }
        });
    }

    #[test]
    fn restart_resumes_after_top_record_without_putting_lower_heights() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(1);
            let store = MemoryStore::new();
            let source = TestSource::default();
            let chain = make_chain(8, 3);
            for block in &chain[..=5] {
                source.insert(block.clone());
            }

            // First run publishes 1..=5.
            let (wake_tx, wake_rx) = wake_channel();
            let h1 = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source.clone(),
                idx,
                signer.clone(),
                16,
                wake_rx,
            )
            .start();
            context.sleep(Duration::from_millis(50)).await;
            drop(wake_tx);
            h1.await.unwrap();
            assert!(decode_stored(&store, idx, 5).is_some());

            // Clear put history and restart with heights 6..=8 available locally.
            store.clear_put_history();
            for block in &chain[6..=8] {
                source.insert(block.clone());
            }
            let (wake_tx, wake_rx) = wake_channel();
            let h2 = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source,
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();
            context.sleep(Duration::from_millis(50)).await;
            drop(wake_tx);
            h2.await.unwrap();

            // Assert zero puts at or below height 5, and heights 6..=8 published.
            let written_heights: Vec<u64> = store
                .put_history()
                .into_iter()
                .flatten()
                .map(|(key, _)| decode_key(&key).unwrap().1.get())
                .collect();
            assert_eq!(written_heights, vec![6, 7, 8]);
        });
    }

    #[test]
    fn top_record_above_local_tip_loops_over_wakes_then_resumes() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let chain = make_chain(7, 4);

            // Seed the store with valid heights 1..=5 while local executor only has 0..=2.
            let seed_entries: Vec<(Bytes, Bytes)> = (1..=5)
                .map(|h| {
                    let key = Bytes::copy_from_slice(&encode_key(idx, Height::new(h)));
                    let val = SignedBlock::sign(expected_record(&chain, h), &signer).encode();
                    (key, val)
                })
                .collect();
            store.raw_put(seed_entries);

            let source = TestSource::default();
            for block in &chain[..=2] {
                source.insert(block.clone());
            }

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source.clone(),
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            // Send a stale wake and execute heights 3 and 4. No put may happen yet.
            context.sleep(Duration::from_millis(20)).await;
            wake_tx.send_lossy(());
            context.sleep(Duration::from_millis(20)).await;
            for block in &chain[3..=4] {
                source.insert(block.clone());
                wake_tx.send_lossy(());
                context.sleep(Duration::from_millis(20)).await;
            }
            assert!(
                store.put_history().is_empty(),
                "must not put before top height 5 executes locally"
            );

            // Height 5 matches the store top, so heights 1..=5 are not rewritten.
            source.insert(chain[5].clone());
            wake_tx.send_lossy(());
            context.sleep(Duration::from_millis(20)).await;
            assert!(store.put_history().is_empty());

            // Heights 6 and 7 execute next and are the only heights put.
            source.insert(chain[6].clone());
            source.insert(chain[7].clone());
            wake_tx.send_lossy(());
            context.sleep(Duration::from_millis(20)).await;

            drop(wake_tx);
            handle.await.unwrap();

            let written_heights: Vec<u64> = store
                .put_history()
                .into_iter()
                .flatten()
                .map(|(key, _)| decode_key(&key).unwrap().1.get())
                .collect();
            assert_eq!(written_heights, vec![6, 7]);
        });
    }

    #[test]
    fn top_record_above_local_tip_exits_cleanly_on_wake_close() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let chain = make_chain(5, 5);

            let key = Bytes::copy_from_slice(&encode_key(idx, Height::new(5)));
            let val = SignedBlock::sign(expected_record(&chain, 5), &signer).encode();
            store.raw_put(vec![(key, val)]);

            let source = TestSource::default();
            source.insert(chain[0].clone());
            source.insert(chain[1].clone());

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source,
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            context.sleep(Duration::from_millis(20)).await;
            drop(wake_tx);
            handle.await.unwrap();
            assert!(store.put_history().is_empty());
        });
    }

    #[test]
    fn top_record_at_u64_max_stops_cleanly_without_overflow() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(0);
            let store = MemoryStore::new();

            // Synthetic executed pair at (u64::MAX - 1, u64::MAX).
            let parent_exec = block_on(Digested::compute(
                Executed {
                    height: Height::new(u64::MAX - 1),
                    parent: Sha256Digest::EMPTY,
                    input: None,
                    leader: None,
                    state: sample_state_target(1),
                    transfers: Some(ExecutedTransfers::empty()),
                },
                &Sequential,
            ));
            let top_exec = block_on(Digested::compute(
                Executed {
                    height: Height::new(u64::MAX),
                    parent: parent_exec.digest(),
                    input: None,
                    leader: None,
                    state: sample_state_target(2),
                    transfers: Some(ExecutedTransfers::empty()),
                },
                &Sequential,
            ));
            let record = PublishedBlock::from_executed(parent_exec.inner(), &top_exec);
            let key = Bytes::copy_from_slice(&encode_key(idx, Height::new(u64::MAX)));
            let val = SignedBlock::sign(record, &signer).encode();
            store.raw_put(vec![(key, val)]);

            let source = TestSource::default();
            source.insert(parent_exec);
            source.insert(top_exec);

            let (_wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source,
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            // Publisher must stop on checked height overflow without panicking or putting.
            handle.await.unwrap();
            assert!(store.put_history().is_empty());
        });
    }

    #[test]
    fn top_record_mismatch_or_invalid_republishes_from_one() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let other = MlDsaPrivateKey::random(&mut rng);
            let pk = signer.public_key();
            let idx = Participant::new(0);
            let chain = make_chain(3, 6);
            let alt_chain = make_chain(3, 99);

            let bad_top_cases: Vec<(&str, Bytes, Bytes)> = vec![
                (
                    "content mismatch",
                    Bytes::copy_from_slice(&encode_key(idx, Height::new(3))),
                    SignedBlock::sign(expected_record(&alt_chain, 3), &signer).encode(),
                ),
                (
                    "corrupt value",
                    Bytes::copy_from_slice(&encode_key(idx, Height::new(3))),
                    Bytes::from_static(b"not-a-valid-record"),
                ),
                (
                    "signed by another validator",
                    Bytes::copy_from_slice(&encode_key(idx, Height::new(3))),
                    SignedBlock::sign(expected_record(&chain, 3), &other).encode(),
                ),
                (
                    "block height disagrees with key above local tip",
                    Bytes::copy_from_slice(&encode_key(idx, Height::new(10))),
                    SignedBlock::sign(expected_record(&chain, 2), &signer).encode(),
                ),
            ];

            for (label, bad_key, bad_val) in bad_top_cases {
                let store = MemoryStore::new();
                store.raw_put(vec![(bad_key, bad_val)]);

                let source = TestSource::default();
                for block in &chain {
                    source.insert(block.clone());
                }

                let (wake_tx, wake_rx) = wake_channel();
                let handle = Publisher::new(
                    context.child("publisher"),
                    store.clone(),
                    source,
                    idx,
                    signer.clone(),
                    16,
                    wake_rx,
                )
                .start();
                context.sleep(Duration::from_millis(50)).await;
                drop(wake_tx);
                handle.await.unwrap();

                let written: Vec<u64> = store
                    .put_history()
                    .into_iter()
                    .flatten()
                    .map(|(k, _)| decode_key(&k).unwrap().1.get())
                    .collect();
                assert_eq!(written, vec![1, 2, 3], "case {label} must republish from 1");
                for h in 1..=3 {
                    let stored = decode_stored(&store, idx, h).expect("republished");
                    assert!(stored.verify(&pk));
                    assert_eq!(stored.block, expected_record(&chain, h));
                }
            }
        });
    }

    #[test]
    fn post_commit_put_error_leaves_no_gap_and_no_stall() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let pk = signer.public_key();
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let source = TestSource::default();
            let chain = make_chain(5, 7);
            for block in &chain[..=3] {
                source.insert(block.clone());
            }

            // First put commits 1..=3 and returns Unavailable.
            store.fail_next_put_after_commit();

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source.clone(),
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            // Wait for initial put attempt (commits 1..=3 then fails), then add heights 4..=5.
            context.sleep(Duration::from_millis(20)).await;
            source.insert(chain[4].clone());
            source.insert(chain[5].clone());
            wake_tx.send_lossy(());
            context.sleep(Duration::from_millis(300)).await;
            drop(wake_tx);
            handle.await.unwrap();

            // Rediscovery finds committed height 3 and publishes 4..=5 without rewriting 1..=3.
            let batches: Vec<Vec<u64>> = store
                .put_history()
                .into_iter()
                .map(|b| {
                    b.into_iter()
                        .map(|(k, _)| decode_key(&k).unwrap().1.get())
                        .collect()
                })
                .collect();
            assert_eq!(batches, vec![vec![1, 2, 3], vec![4, 5]]);
            for h in 1..=5 {
                let stored = decode_stored(&store, idx, h).expect("present");
                assert!(stored.verify(&pk));
                assert_eq!(stored.block, expected_record(&chain, h));
            }
        });
    }

    #[test]
    fn discovery_read_error_retries_and_does_not_treat_as_empty() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let chain = make_chain(5, 8);

            // Seed heights 1..=4 in the store, then inject a read error on the first last() call.
            let seed: Vec<(Bytes, Bytes)> = (1..=4)
                .map(|h| {
                    let key = Bytes::copy_from_slice(&encode_key(idx, Height::new(h)));
                    let val = SignedBlock::sign(expected_record(&chain, h), &signer).encode();
                    (key, val)
                })
                .collect();
            store.raw_put(seed);
            store.fail_next_last();

            let source = TestSource::default();
            for block in &chain {
                source.insert(block.clone());
            }

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source,
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            context.sleep(Duration::from_millis(300)).await;
            drop(wake_tx);
            handle.await.unwrap();

            // If discovery had treated the read error as empty, heights 1..=4 would be rewritten.
            let written: Vec<u64> = store
                .put_history()
                .into_iter()
                .flatten()
                .map(|(k, _)| decode_key(&k).unwrap().1.get())
                .collect();
            assert_eq!(written, vec![5]);
        });
    }

    #[test]
    fn stalled_last_and_put_time_out_and_recover_without_gap() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let pk = signer.public_key();
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let chain = make_chain(6, 11);
            let source = TestSource::default();
            for block in &chain[..=2] {
                source.insert(block.clone());
            }

            // First last() hangs forever. Publisher must time it out, back off, and publish 1..=2.
            store.hang_next_last();
            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source.clone(),
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            context.sleep(Duration::from_secs(32)).await;
            assert!(
                decode_stored(&store, idx, 2).is_some(),
                "stalled last() must time out so heights 1..=2 are published"
            );

            // Uncommitted hanging put for 3..=4 must time out, rediscover 2, and publish 3..=4.
            store.hang_next_put(false);
            source.insert(chain[3].clone());
            source.insert(chain[4].clone());
            wake_tx.send_lossy(());
            context.sleep(Duration::from_secs(32)).await;
            assert!(
                decode_stored(&store, idx, 4).is_some(),
                "uncommitted stalled put() must time out and republish 3..=4"
            );

            // Committed-then-hanging put for 5 must time out, rediscover 5, and publish 6 only.
            store.clear_put_history();
            store.hang_next_put(true);
            source.insert(chain[5].clone());
            wake_tx.send_lossy(());
            context.sleep(Duration::from_secs(32)).await;
            source.insert(chain[6].clone());
            wake_tx.send_lossy(());
            context.sleep(Duration::from_millis(50)).await;

            drop(wake_tx);
            handle.await.unwrap();

            let batches: Vec<Vec<u64>> = store
                .put_history()
                .into_iter()
                .map(|b| {
                    b.into_iter()
                        .map(|(k, _)| decode_key(&k).unwrap().1.get())
                        .collect()
                })
                .collect();
            assert_eq!(batches, vec![vec![5], vec![6]]);
            for h in 1..=6 {
                let stored = decode_stored(&store, idx, h).expect("height present");
                assert!(stored.verify(&pk));
                assert_eq!(stored.block, expected_record(&chain, h));
            }
        });
    }

    #[test]
    fn backoff_exits_when_wake_channel_closes_with_buffered_wake() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            store.set_down(true);

            let source = TestSource::default();
            let (wake_tx, wake_rx) = wake_channel();
            // Buffer a wake before dropping every sender so is_terminated() stays false unless
            // sleep_backoff actively drains wake_rx.
            wake_tx.send_lossy(());

            let handle = Publisher::new(
                context.child("publisher"),
                store,
                source,
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            context.sleep(Duration::from_millis(20)).await;
            drop(wake_tx);

            let exited = select! {
                _ = context.sleep(Duration::from_secs(2)) => false,
                res = handle => {
                    res.unwrap();
                    true
                },
            };
            assert!(
                exited,
                "publisher must exit during backoff when wake channel closes with buffered wake"
            );
        });
    }

    #[test]
    fn uncommitted_put_error_rediscovers_and_publishes_without_gap() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let pk = signer.public_key();
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let chain = make_chain(5, 13);
            let source = TestSource::default();
            for block in &chain[..=2] {
                source.insert(block.clone());
            }

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source.clone(),
                idx,
                signer,
                16,
                wake_rx,
            )
            .start();

            // Publish heights 1..=2 while the store is up.
            context.sleep(Duration::from_millis(50)).await;
            assert!(decode_stored(&store, idx, 2).is_some());

            // Take the store down so put() for heights 3..=5 fails without committing.
            store.set_down(true);
            for block in &chain[3..=5] {
                source.insert(block.clone());
            }
            wake_tx.send_lossy(());
            context.sleep(Duration::from_millis(250)).await;
            assert!(decode_stored(&store, idx, 3).is_none());

            // Restore the store and verify 3..=5 appear contiguously with no gap.
            store.set_down(false);
            context.sleep(Duration::from_secs(6)).await;
            drop(wake_tx);
            handle.await.unwrap();

            for h in 1..=5 {
                let stored = decode_stored(&store, idx, h).expect("height present");
                assert!(stored.verify(&pk));
                assert_eq!(stored.block, expected_record(&chain, h));
            }
        });
    }

    #[test]
    fn splits_batch_at_max_batch_bytes() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let mut rng = test_rng();
            let signer = MlDsaPrivateKey::random(&mut rng);
            let idx = Participant::new(0);
            let store = MemoryStore::new();
            let source = TestSource::default();

            // Each block holds 8,192 settled txs (~732 KiB signed), so
            // 6 heights (~4.4 MiB) must split at MAX_BATCH_BYTES (4 MiB) before MAX_BATCH_HEIGHTS.
            let tx_template = make_tx(0, 9);
            let pending_full = vec![tx_template; 8_192];
            let settled_full: Vec<_> = pending_full
                .iter()
                .map(|tx| (tx.account, tx.digest(), Outcome::Applied))
                .collect();

            let mut chain = Vec::with_capacity(7);
            let genesis = Executed {
                height: Height::zero(),
                parent: Sha256Digest::EMPTY,
                input: None,
                leader: None,
                state: sample_state_target(1),
                transfers: Some(ExecutedTransfers {
                    settled: Vec::new(),
                    pending: pending_full.clone(),
                }),
            };
            chain.push(block_on(Digested::compute(genesis, &Sequential)));
            for h in 1..=6u64 {
                let parent = chain.last().unwrap();
                let next = Executed {
                    height: Height::new(h),
                    parent: parent.digest(),
                    input: Some(Sha256Digest::from([h as u8; 32])),
                    leader: Some(Participant::new(0)),
                    state: sample_state_target(h + 1),
                    transfers: Some(ExecutedTransfers {
                        settled: settled_full.clone(),
                        pending: pending_full.clone(),
                    }),
                };
                chain.push(block_on(Digested::compute(next, &Sequential)));
            }
            for block in &chain {
                source.insert(block.clone());
            }

            let (wake_tx, wake_rx) = wake_channel();
            let handle = Publisher::new(
                context.child("publisher"),
                store.clone(),
                source,
                idx,
                signer,
                Report::MAX_ENTRIES,
                wake_rx,
            )
            .start();

            context.sleep(Duration::from_millis(50)).await;
            drop(wake_tx);
            handle.await.unwrap();

            let batches: Vec<Vec<u64>> = store
                .put_history()
                .into_iter()
                .map(|b| {
                    let bytes: usize = b.iter().map(|(k, v)| k.len() + v.len()).sum();
                    assert!(bytes <= MAX_BATCH_BYTES);
                    b.into_iter()
                        .map(|(k, _)| decode_key(&k).unwrap().1.get())
                        .collect()
                })
                .collect();
            assert!(
                batches.len() >= 2,
                "expected byte-limit batch split, got {batches:?}"
            );
            assert!(batches[0].len() < MAX_BATCH_HEIGHTS);
            let all: Vec<u64> = batches.into_iter().flatten().collect();
            assert_eq!(all, vec![1, 2, 3, 4, 5, 6]);
        });
    }
}
