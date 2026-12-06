//! Verified `f + 1` stream reader ([`BlockStream`]) over an untrusted [`Store`].
//!
//! Per-entry verification pipeline:
//!
//! ```text
//!  entry (key, value)
//!    |
//!    | 1. key check (13 bytes, prefix 0x01, index < n, height >= 1,
//!    |               height > floor, not accepted, within validator quota)
//!    | 2. bounded decode SignedBlock, block.height == key height, digest dedup
//!    | 3. verify ML-DSA-65 signature under validator key and PUBLISH_NAMESPACE
//!    | 4. replace validator's claim for height with 32-byte digest
//!    | 5. if f + 1 distinct validators hold digest: yield block, mark accepted,
//!    |    drop claims for height, advance max_accepted and floor, prune <= floor
//!    v
//! ```

use crate::{
    publish::{
        record::{KEY_PREFIX, PublishedBlock, SignedBlock, decode_key},
        store::{Batch, Error, Store, Subscription},
    },
    report::Report,
    types::ValidatorKey,
};
use bytes::Bytes;
use commonware_codec::{Decode, Encode};
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest as Sha256Digest};
use commonware_macros::select;
use commonware_runtime::Clock;
use commonware_utils::{
    Faults as _, N5f1, NZUsize,
    ordered::{Quorum as _, Set},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    num::NonZeroUsize,
    time::{Duration, SystemTime},
};
use tracing::{debug, warn};

/// Default per-validator pending height cap and accepted-window width.
pub const DEFAULT_MAX_PENDING: NonZeroUsize = NZUsize!(16_384);

/// Default maximum time without any stream frame before resubscribing.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const INITIAL_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Tuning parameters for [`BlockStream`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamConfig {
    /// Maximum unaccepted heights held per validator and width of the accepted window.
    pub max_pending: NonZeroUsize,
    /// Resubscribe after this duration elapses with no incoming frame.
    pub idle_timeout: Duration,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            max_pending: DEFAULT_MAX_PENDING,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// Pull-based reader that verifies validator-signed store records and yields each accepted
/// [`PublishedBlock`] at most once when `f + 1` distinct validators agree on it.
pub struct BlockStream<S: Store, C: Clock> {
    store: S,
    clock: C,
    participants: Set<ValidatorKey>,
    max_transactions: usize,
    threshold: usize,
    max_pending: usize,
    idle_timeout: Duration,
    /// Next sequence to subscribe at (`None` while a live start has not received its first frame).
    cursor: Option<u64>,
    subscription: Option<S::Subscription>,
    /// Idle deadline for the active subscription, persisted across dropped `next()` futures.
    idle_deadline: Option<SystemTime>,
    /// Earliest time to open the next subscription after an error, persisted across drops.
    retry_at: Option<SystemTime>,
    backoff: Duration,
    /// Highest accepted height so far (0 before any acceptance). Moves only on acceptance.
    max_accepted: u64,
    /// Monotone pruning floor equal to `max_accepted.saturating_sub(max_pending)`.
    floor: u64,
    /// Accepted heights strictly inside `(floor, max_accepted]`. At most `max_pending` entries.
    accepted: BTreeSet<u64>,
    /// Per-validator map from unaccepted height to SHA-256 digest of a signature-verified block.
    claims: Vec<BTreeMap<u64, Sha256Digest>>,
    /// Blocks accepted from the last processed frame, drained before reading the next frame.
    ready: VecDeque<PublishedBlock>,
}

impl<S: Store, C: Clock> BlockStream<S, C> {
    /// Creates a new stream reader over `store` for the ordered validator keys `participants`.
    ///
    /// `since = None` or `Some(0)` starts live. `Some(n)` with `n >= 1` starts replaying at
    /// sequence `n`.
    ///
    /// # Panics
    ///
    /// Panics if `participants` is empty.
    pub fn new(
        store: S,
        clock: C,
        participants: Set<ValidatorKey>,
        max_transactions: usize,
        since: Option<u64>,
        config: StreamConfig,
    ) -> Self {
        let n = participants.len();
        assert!(n > 0, "validator set must be non-empty");
        let threshold = N5f1::max_faults(n) as usize + 1;
        Self {
            store,
            clock,
            participants,
            max_transactions: Report::clamp_entries(max_transactions),
            threshold,
            max_pending: config.max_pending.get(),
            idle_timeout: config.idle_timeout,
            cursor: since.filter(|&seq| seq >= 1),
            subscription: None,
            idle_deadline: None,
            retry_at: None,
            backoff: INITIAL_BACKOFF,
            max_accepted: 0,
            floor: 0,
            accepted: BTreeSet::new(),
            claims: vec![BTreeMap::new(); n],
            ready: VecDeque::new(),
        }
    }

    /// Returns the next accepted [`PublishedBlock`].
    ///
    /// Resubscribes immediately on idle timeout, backs off on `Unavailable` and on `Evicted` with
    /// `oldest_retained >= 1`, and returns `Error::Evicted` only for `None` or `Some(0)`.
    ///
    /// Cancel safety: dropping the returned future before completion loses no accepted blocks and
    /// preserves both the active subscription's idle deadline and any error backoff deadline.
    ///
    /// One incoming store frame is processed synchronously without yielding, and the store chooses
    /// frame size. Run `BlockStream` in its own task rather than multiplexing it with
    /// latency-sensitive branches.
    pub async fn next(&mut self) -> Result<PublishedBlock, Error> {
        loop {
            // Drain any blocks already accepted from the previous frame before reading another.
            if let Some(block) = self.ready.pop_front() {
                return Ok(block);
            }

            // Honor any pending error backoff deadline across dropped futures.
            if let Some(deadline) = self.retry_at {
                self.clock.sleep_until(deadline).await;
                self.retry_at = None;
            }

            // Open a fresh subscription when none is active.
            if self.subscription.is_none() {
                match self
                    .store
                    .subscribe(Bytes::from_static(&[KEY_PREFIX]), self.cursor)
                    .await
                {
                    Ok(sub) => {
                        self.subscription = Some(sub);
                        self.idle_deadline = self.clock.current().checked_add(self.idle_timeout);
                    }
                    Err(err) => {
                        self.schedule_retry(err)?;
                        continue;
                    }
                }
            }

            // Poll the subscription before the idle deadline so a ready frame always wins.
            let sub = self.subscription.as_mut().expect("subscription is open");
            let frame = match self.idle_deadline {
                Some(deadline) => select! {
                    res = sub.next() => res,
                    _ = self.clock.sleep_until(deadline) => {
                        debug!(cursor = ?self.cursor, "stream idle timeout, resubscribing immediately");
                        self.subscription = None;
                        self.idle_deadline = None;
                        continue;
                    },
                },
                None => sub.next().await,
            };

            // Advance the cursor and process all entries in the frame, or schedule a backoff retry.
            match frame {
                Ok(batch) => {
                    self.backoff = INITIAL_BACKOFF;
                    self.idle_deadline = self.clock.current().checked_add(self.idle_timeout);
                    let next_seq = batch.sequence.saturating_add(1);
                    self.cursor = Some(self.cursor.map_or(next_seq, |cur| cur.max(next_seq)));
                    self.process_batch(batch);
                }
                Err(err) => {
                    self.subscription = None;
                    self.idle_deadline = None;
                    self.schedule_retry(err)?;
                }
            }
        }
    }

    fn schedule_retry(&mut self, err: Error) -> Result<(), Error> {
        match err {
            Error::Unavailable(reason) => {
                warn!(cursor = ?self.cursor, %reason, "stream unavailable, backing off");
                self.arm_backoff();
                Ok(())
            }
            Error::Evicted {
                oldest_retained: Some(oldest),
            } if oldest >= 1 => {
                warn!(
                    cursor = ?self.cursor,
                    oldest_retained = oldest,
                    "stream batches evicted, advancing cursor"
                );
                if let Some(cur) = self.cursor {
                    self.cursor = Some(cur.max(oldest));
                }
                self.arm_backoff();
                Ok(())
            }
            Error::Evicted { oldest_retained } => Err(Error::Evicted { oldest_retained }),
        }
    }

    fn arm_backoff(&mut self) {
        let delay = self.backoff;
        self.backoff = delay.saturating_mul(2).min(MAX_BACKOFF);
        self.retry_at = self.clock.current().checked_add(delay);
    }

    fn process_batch(&mut self, batch: Batch) {
        for (key, value) in batch.entries {
            // Step 1: validate key, height window, and per-validator quota before decoding.
            let Some((validator, height)) = decode_key(&key) else {
                continue;
            };
            let idx = validator.get() as usize;
            if idx >= self.participants.len() {
                continue;
            }
            let h = height.get();
            if h <= self.floor || self.accepted.contains(&h) {
                continue;
            }
            let existing = self.claims[idx].get(&h).copied();
            if existing.is_none() && self.claims[idx].len() >= self.max_pending {
                continue;
            }

            // Step 2: bounded decode, check key-height agreement, and skip identical claims.
            let Ok(signed) = SignedBlock::decode_cfg(value, &self.max_transactions) else {
                continue;
            };
            if signed.block.height != height {
                continue;
            }
            let encoded_block = signed.block.encode();
            let digest = Sha256::hash(&[&encoded_block]);
            // Safe to skip verification because this validator already holds a verified claim for
            // digest and every insert already ran the quorum check, so a duplicate changes nothing.
            if existing == Some(digest) {
                continue;
            }

            // Step 3: verify ML-DSA-65 signature under validator key and PUBLISH_NAMESPACE.
            let Some(public_key) = self.participants.key(validator) else {
                continue;
            };
            if !signed.verify_encoded(public_key, &encoded_block) {
                continue;
            }

            // Step 4: record or replace this validator's single claim for height h.
            self.claims[idx].insert(h, digest);

            // Step 5: accept height h once f + 1 distinct validators hold the same digest.
            let votes = self
                .claims
                .iter()
                .filter(|claims| claims.get(&h) == Some(&digest))
                .count();
            if votes >= self.threshold {
                self.ready.push_back(signed.block);
                self.accepted.insert(h);
                for claims in &mut self.claims {
                    claims.remove(&h);
                }
                if h > self.max_accepted {
                    self.max_accepted = h;
                    let new_floor = self.max_accepted.saturating_sub(self.max_pending as u64);
                    if new_floor > self.floor {
                        self.floor = new_floor;
                        while self.accepted.first().is_some_and(|&old| old <= self.floor) {
                            self.accepted.pop_first();
                        }
                        for claims in &mut self.claims {
                            while claims
                                .first_key_value()
                                .is_some_and(|(&old, _)| old <= self.floor)
                            {
                                claims.pop_first();
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        publish::{
            memory::MemoryStore,
            record::{PublishedBlock, SignedBlock, encode_key},
        },
        scheme::MlDsaPrivateKey,
        types::{Account, Transaction},
    };
    use commonware_consensus::types::{Epoch, Height};
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic};
    use commonware_utils::{Participant, test_rng};

    fn make_committee(n: usize) -> (Vec<MlDsaPrivateKey>, Set<ValidatorKey>) {
        let mut rng = test_rng();
        let mut pairs: Vec<(ValidatorKey, MlDsaPrivateKey)> = (0..n)
            .map(|_| {
                let sk = MlDsaPrivateKey::random(&mut rng);
                (sk.public_key(), sk)
            })
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        let signers = pairs.iter().map(|(_, sk)| sk.clone()).collect();
        let participants = Set::try_from(pairs.into_iter().map(|(pk, _)| pk).collect::<Vec<_>>())
            .expect("unique validator keys");
        (signers, participants)
    }

    fn make_block(height: u64, tag: u8, tx_count: usize) -> PublishedBlock {
        let transactions = (0..tx_count)
            .map(|i| {
                (
                    Transaction {
                        account: Account::from_bytes([tag; 32]),
                        epoch: Epoch::new(0),
                        nonce: i as u64,
                        to: Account::from_bytes([tag.wrapping_add(1); 32]),
                        amount: 10 + i as u64,
                    },
                    i % 2 == 0,
                )
            })
            .collect();
        PublishedBlock {
            height: Height::new(height),
            executed: Sha256Digest::from([tag.wrapping_add(height as u8); 32]),
            transactions,
        }
    }

    fn signed_entry(
        validator: usize,
        key_height: u64,
        block: &PublishedBlock,
        signer: &MlDsaPrivateKey,
    ) -> (Bytes, Bytes) {
        let key = Bytes::copy_from_slice(&encode_key(
            Participant::new(validator as u32),
            Height::new(key_height),
        ));
        let value = SignedBlock::sign(block.clone(), signer).encode();
        (key, value)
    }

    #[test]
    fn accepts_exactly_at_f_plus_one_and_rejects_malformed_entries() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            // n = 11 -> f = 2, threshold = 3.
            let (signers, participants) = make_committee(11);
            let store = MemoryStore::new();
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                2,
                Some(1),
                StreamConfig::default(),
            );

            let block1 = make_block(1, 1, 2);
            let block2 = make_block(2, 1, 1);
            let oversized_block = make_block(1, 2, 3);

            // Two valid votes for height 1 are strictly below f + 1 = 3.
            store
                .put(vec![
                    signed_entry(0, 1, &block1, &signers[0]),
                    signed_entry(1, 1, &block1, &signers[1]),
                ])
                .await
                .unwrap();

            // Inject hostile shapes including f + 1 = 3 distinct signers behind identical content
            // for both key-height mismatch (height-2 block under key height 1) and oversized block
            // (3 txs > limit 2). None may yield a block.
            let mut hostile = vec![
                (
                    Bytes::copy_from_slice(&encode_key(Participant::new(2), Height::new(1))),
                    SignedBlock::sign(block1.clone(), &signers[3]).encode(),
                ),
                signed_entry(11, 1, &block1, &signers[4]),
                (
                    Bytes::copy_from_slice(&encode_key(Participant::new(9), Height::new(1))),
                    Bytes::from_static(b"truncated"),
                ),
                (
                    Bytes::from_static(&[KEY_PREFIX, 0, 0]),
                    Bytes::from_static(b"x"),
                ),
            ];
            for (v, signer) in signers.iter().enumerate().skip(3).take(3) {
                hostile.push(signed_entry(v, 1, &block2, signer));
            }
            for (v, signer) in signers.iter().enumerate().skip(6).take(3) {
                hostile.push(signed_entry(v, 1, &oversized_block, signer));
            }
            store.raw_put(hostile);

            let still_pending = select! {
                _ = context.sleep(Duration::from_millis(50)) => true,
                _ = stream.next() => false,
            };
            assert!(
                still_pending,
                "malformed entries and f votes must not accept"
            );

            // True height 1 and true height 2 each accept once when f + 1 valid records arrive.
            store
                .put(vec![
                    signed_entry(2, 1, &block1, &signers[2]),
                    signed_entry(0, 2, &block2, &signers[0]),
                    signed_entry(1, 2, &block2, &signers[1]),
                    signed_entry(2, 2, &block2, &signers[2]),
                ])
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap(), block1);
            assert_eq!(stream.next().await.unwrap(), block2);

            // Replaying height 1 or height 2 must not yield either height a second time.
            store
                .put(vec![
                    signed_entry(3, 1, &block1, &signers[3]),
                    signed_entry(4, 1, &block1, &signers[4]),
                    signed_entry(5, 1, &block1, &signers[5]),
                    signed_entry(3, 2, &block2, &signers[3]),
                    signed_entry(4, 2, &block2, &signers[4]),
                    signed_entry(5, 2, &block2, &signers[5]),
                ])
                .await
                .unwrap();
            let no_repeat = select! {
                _ = context.sleep(Duration::from_millis(50)) => true,
                _ = stream.next() => false,
            };
            assert!(no_repeat, "heights 1 and 2 must each be yielded only once");
        });
    }

    #[test]
    fn equivocating_validator_counts_once_and_f_forgers_never_accept_or_move_floor() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            // n = 11 -> f = 2, threshold = 3.
            let (signers, participants) = make_committee(11);
            let store = MemoryStore::new();
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig {
                    max_pending: NZUsize!(8),
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                },
            );

            let block_a = make_block(1, 10, 1);
            let block_b = make_block(1, 20, 1);

            // Validator 0 signs A twice, then switches its valid claim to B. Must count once for B.
            store
                .put(vec![
                    signed_entry(0, 1, &block_a, &signers[0]),
                    signed_entry(0, 1, &block_a, &signers[0]),
                    signed_entry(0, 1, &block_b, &signers[0]),
                ])
                .await
                .unwrap();
            // Validators 1 and 2 sign A (only 2 votes for A since validator 0 moved to B).
            store
                .put(vec![
                    signed_entry(1, 1, &block_a, &signers[1]),
                    signed_entry(2, 1, &block_a, &signers[2]),
                ])
                .await
                .unwrap();

            // f = 2 faulty validators also agree on a forged block at height 1_000_000.
            let forged_high = make_block(1_000_000, 99, 1);
            store
                .put(vec![
                    signed_entry(9, 1_000_000, &forged_high, &signers[9]),
                    signed_entry(10, 1_000_000, &forged_high, &signers[10]),
                ])
                .await
                .unwrap();

            let pending = select! {
                _ = context.sleep(Duration::from_millis(50)) => true,
                _ = stream.next() => false,
            };
            assert!(pending);
            assert_eq!(stream.floor, 0, "f forgers must not advance floor");

            // Validator 3 signs A, bringing validators 1, 2, 3 to f + 1 = 3 for acceptance.
            store
                .put(vec![signed_entry(3, 1, &block_a, &signers[3])])
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap(), block_a);
        });
    }

    #[test]
    fn flooding_validator_capped_at_max_pending_without_blocking_honest() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            // n = 6 -> f = 1, threshold = 2.
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let max_pending = 8usize;
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig {
                    max_pending: NonZeroUsize::new(max_pending).unwrap(),
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                },
            );

            // Validator 0 floods 40 distinct fake heights (5x max_pending).
            let flood: Vec<(Bytes, Bytes)> = (100..140)
                .map(|h| signed_entry(0, h, &make_block(h, 7, 1), &signers[0]))
                .collect();
            store.put(flood).await.unwrap();

            // Honest validators 1 and 2 publish heights 1..=3, all accepted despite the flood.
            for h in 1..=3 {
                let block = make_block(h, 1, 1);
                store
                    .put(vec![
                        signed_entry(1, h, &block, &signers[1]),
                        signed_entry(2, h, &block, &signers[2]),
                    ])
                    .await
                    .unwrap();
            }

            for h in 1..=3 {
                let accepted = stream.next().await.unwrap();
                assert_eq!(accepted.height, Height::new(h));
            }
            assert_eq!(
                stream.claims[0].len(),
                max_pending,
                "flooding validator must stay bounded at max_pending"
            );
        });
    }

    #[test]
    fn sequential_backlog_dump_over_64_heights_all_accepted() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            // n = 6 -> f = 1, threshold = 2. Each validator dumps 80 heights sequentially.
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let blocks: Vec<PublishedBlock> = (1..=80).map(|h| make_block(h, 3, 1)).collect();

            for (validator, signer) in signers.iter().enumerate().take(2) {
                for chunk in blocks.chunks(16) {
                    let entries = chunk
                        .iter()
                        .map(|b| signed_entry(validator, b.height.get(), b, signer))
                        .collect();
                    store.put(entries).await.unwrap();
                }
            }

            let mut stream = BlockStream::new(
                store,
                context,
                participants,
                4,
                Some(1),
                StreamConfig::default(),
            );
            for expected in &blocks {
                assert_eq!(&stream.next().await.unwrap(), expected);
            }
        });
    }

    #[test]
    fn height_never_yielded_twice_including_after_republish_from_one() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig {
                    max_pending: NZUsize!(4),
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                },
            );

            // Accept heights 1..=8 so 1..=4 fall at or below floor 4 and 5..=8 sit in accepted.
            for h in 1..=8 {
                let block = make_block(h, 5, 1);
                store
                    .put(vec![
                        signed_entry(0, h, &block, &signers[0]),
                        signed_entry(1, h, &block, &signers[1]),
                    ])
                    .await
                    .unwrap();
                assert_eq!(stream.next().await.unwrap().height, Height::new(h));
            }
            assert_eq!(stream.accepted.len(), 4);
            assert!(stream.claims.iter().all(BTreeMap::is_empty));

            // Republish heights 1..=8 from distinct validators (both below floor and in accepted).
            for h in 1..=8 {
                let block = make_block(h, 5, 1);
                store
                    .put(vec![
                        signed_entry(2, h, &block, &signers[2]),
                        signed_entry(3, h, &block, &signers[3]),
                    ])
                    .await
                    .unwrap();
            }

            // Height 9 is the next yielded block. None of 1..=8 repeats.
            let block9 = make_block(9, 5, 1);
            store
                .put(vec![
                    signed_entry(0, 9, &block9, &signers[0]),
                    signed_entry(1, 9, &block9, &signers[1]),
                ])
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap(), block9);
        });
    }

    #[test]
    fn replay_from_sequence_one_and_merged_puts_in_one_frame() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let block1 = make_block(1, 1, 1);
            let block2 = make_block(2, 1, 1);

            // Merge two separate validators' puts into one store batch frame.
            store.merge_next_two_puts();
            store
                .put(vec![
                    signed_entry(0, 1, &block1, &signers[0]),
                    signed_entry(0, 2, &block2, &signers[0]),
                ])
                .await
                .unwrap();
            store
                .put(vec![
                    signed_entry(1, 1, &block1, &signers[1]),
                    signed_entry(1, 2, &block2, &signers[1]),
                ])
                .await
                .unwrap();
            assert_eq!(store.latest_sequence(), 1);

            let mut stream = BlockStream::new(
                store,
                context,
                participants,
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(stream.next().await.unwrap(), block1);
            assert_eq!(stream.next().await.unwrap(), block2);
        });
    }

    #[test]
    fn resubscribes_after_unavailable_at_cursor() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let block1 = make_block(1, 1, 1);
            let block2 = make_block(2, 1, 1);
            store
                .put(vec![
                    signed_entry(0, 1, &block1, &signers[0]),
                    signed_entry(1, 1, &block1, &signers[1]),
                ])
                .await
                .unwrap();

            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(stream.next().await.unwrap(), block1);

            // Fail the open stream with Unavailable, then write sequence 2.
            store.fail_next_stream_next(Error::Unavailable("drop".to_string()));
            store
                .put(vec![
                    signed_entry(0, 2, &block2, &signers[0]),
                    signed_entry(1, 2, &block2, &signers[1]),
                ])
                .await
                .unwrap();

            assert_eq!(stream.next().await.unwrap(), block2);
            assert_eq!(store.subscribe_calls(), vec![Some(1), Some(2)]);
        });
    }

    #[test]
    fn idle_timeout_resubscribes_immediately_without_backoff() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let idle = Duration::from_millis(500);
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                None,
                StreamConfig {
                    max_pending: DEFAULT_MAX_PENDING,
                    idle_timeout: idle,
                },
            );

            // Spawn a task writing a live block 10ms after the idle timeout (well below the 100ms
            // error backoff). With backoff on idle timeout, a live reader would still be sleeping
            // and would miss this write.
            let store_writer = store.clone();
            let ctx_writer = context.child("stream");
            let block1 = make_block(1, 4, 1);
            let e0 = signed_entry(0, 1, &block1, &signers[0]);
            let e1 = signed_entry(1, 1, &block1, &signers[1]);
            ctx_writer.spawn(move |c| async move {
                c.sleep(idle + Duration::from_millis(10)).await;
                store_writer.put(vec![e0, e1]).await.unwrap();
            });

            let accepted = select! {
                _ = context.sleep(idle + Duration::from_millis(50)) => {
                    panic!("live reader missed record written 10ms after idle timeout")
                },
                res = stream.next() => res.unwrap(),
            };
            assert_eq!(accepted, block1);
            // Expect two live subscriptions, one at t=0 and one immediately at t=500ms.
            assert_eq!(store.subscribe_calls(), vec![None, None]);
        });
    }

    #[test]
    fn evicted_some_advances_cursor_and_evicted_none_or_zero_returns_error() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let block1 = make_block(1, 1, 1);
            let block2 = make_block(2, 1, 1);
            let block3 = make_block(3, 1, 1);
            for (h, block) in [(1, &block1), (2, &block2), (3, &block3)] {
                store
                    .put(vec![
                        signed_entry(0, h, block, &signers[0]),
                        signed_entry(1, h, block, &signers[1]),
                    ])
                    .await
                    .unwrap();
            }

            // Evict batches 1 and 2, leaving batch 3 retained -> advances cursor to Some(3).
            store.evict_below(3);
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants.clone(),
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(stream.next().await.unwrap(), block3);
            assert_eq!(store.subscribe_calls(), vec![Some(1), Some(3)]);

            // Evicted with None returns the error.
            store.evict_below(10);
            let mut evicted_none = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants.clone(),
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(
                evicted_none.next().await,
                Err(Error::Evicted {
                    oldest_retained: None
                })
            );

            // Hostile Evicted { oldest_retained: Some(0) } also returns the error.
            store.fail_next_subscribe(Error::Evicted {
                oldest_retained: Some(0),
            });
            let mut evicted_zero = BlockStream::new(
                store,
                context,
                participants,
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(
                evicted_zero.next().await,
                Err(Error::Evicted {
                    oldest_retained: Some(0)
                })
            );
        });
    }

    #[test]
    fn some_zero_normalized_to_live_and_stays_live_across_resubscribes_and_evicted() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let old_block = make_block(1, 1, 1);
            store
                .put(vec![
                    signed_entry(0, 1, &old_block, &signers[0]),
                    signed_entry(1, 1, &old_block, &signers[1]),
                ])
                .await
                .unwrap();

            // Inject Evicted { Some(5) } and Unavailable before any frame arrives.
            store.fail_next_subscribe(Error::Evicted {
                oldest_retained: Some(5),
            });
            store.fail_next_subscribe(Error::Unavailable("transient".to_string()));

            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(0),
                StreamConfig {
                    max_pending: DEFAULT_MAX_PENDING,
                    idle_timeout: Duration::from_millis(500),
                },
            );

            let live_block = make_block(2, 2, 1);
            let e0 = signed_entry(0, 2, &live_block, &signers[0]);
            let e1 = signed_entry(1, 2, &live_block, &signers[1]);
            let store_writer = store.clone();
            context.child("writer").spawn(move |c| async move {
                // Wait past the two backoffs (100ms + 200ms) and one idle timeout (500ms).
                c.sleep(Duration::from_millis(900)).await;
                store_writer.put(vec![e0, e1]).await.unwrap();
            });

            // Must receive live_block (never old_block), and every subscribe before first frame
            // must have used None (never Some(0) and never Some(5)).
            assert_eq!(stream.next().await.unwrap(), live_block);
            let calls = store.subscribe_calls();
            assert!(calls.len() >= 4, "expected >= 4 subscribes, got {calls:?}");
            assert!(
                calls.iter().all(|since| since.is_none()),
                "live start must stay None before first frame, got {calls:?}"
            );
        });
    }

    #[test]
    fn hostile_non_monotonic_and_max_sequences_do_not_rewind_or_panic() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let block1 = make_block(1, 1, 1);
            let block2 = make_block(2, 1, 1);
            let block3 = make_block(3, 1, 1);

            store.raw_emit_batch(
                5,
                vec![
                    signed_entry(0, 1, &block1, &signers[0]),
                    signed_entry(1, 1, &block1, &signers[1]),
                ],
            );
            store.raw_emit_batch(
                2,
                vec![
                    signed_entry(0, 2, &block2, &signers[0]),
                    signed_entry(1, 2, &block2, &signers[1]),
                ],
            );
            store.raw_emit_batch(
                u64::MAX,
                vec![
                    signed_entry(0, 3, &block3, &signers[0]),
                    signed_entry(1, 3, &block3, &signers[1]),
                ],
            );

            let mut stream = BlockStream::new(
                store,
                context,
                participants,
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(stream.next().await.unwrap(), block1);
            assert_eq!(stream.cursor, Some(6));
            assert_eq!(stream.next().await.unwrap(), block2);
            assert_eq!(stream.cursor, Some(6), "cursor must never decrease");
            assert_eq!(stream.next().await.unwrap(), block3);
            assert_eq!(stream.cursor, Some(u64::MAX), "cursor must saturate safely");
        });
    }

    #[test]
    fn next_cancellation_preserves_idle_deadline_across_short_ticker() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (_signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                None,
                StreamConfig {
                    max_pending: DEFAULT_MAX_PENDING,
                    idle_timeout: Duration::from_millis(500),
                },
            );

            // Drop next() every 100ms for 1000ms total. Idle timeout of 500ms must still fire
            // and trigger a second subscribe.
            for _ in 0..10 {
                select! {
                    _ = context.sleep(Duration::from_millis(100)) => {},
                    res = stream.next() => panic!("unexpected stream result: {res:?}"),
                }
            }
            let calls = store.subscribe_calls();
            assert!(
                calls.len() >= 2,
                "idle timeout must survive next() cancellation, got subscribe calls: {calls:?}"
            );
        });
    }

    #[test]
    fn next_cancellation_preserves_backoff_across_short_ticker() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (_signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            store.set_down(true);
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                None,
                StreamConfig::default(),
            );

            // Drop next() every 50ms for 1000ms total while store is down. Backoff schedule
            // (100ms, 200ms, 400ms, 800ms) allows at most 4 subscribe attempts in 1000ms.
            for _ in 0..20 {
                select! {
                    _ = context.sleep(Duration::from_millis(50)) => {},
                    res = stream.next() => panic!("unexpected stream result: {res:?}"),
                }
            }
            let calls = store.subscribe_calls();
            assert!(
                calls.len() <= 5,
                "backoff must survive next() cancellation, got {} subscribe calls",
                calls.len()
            );
        });
    }

    #[test]
    fn out_of_order_acceptance_inside_window_never_yields_twice() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig {
                    max_pending: NZUsize!(4),
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                },
            );

            // Accept height 5 first (max_accepted = 5, floor = 1), then height 3 inside (1, 5].
            let block5 = make_block(5, 5, 1);
            let block3 = make_block(3, 3, 1);
            let block6 = make_block(6, 6, 1);
            store
                .put(vec![
                    signed_entry(0, 5, &block5, &signers[0]),
                    signed_entry(1, 5, &block5, &signers[1]),
                ])
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap(), block5);

            store
                .put(vec![
                    signed_entry(0, 3, &block3, &signers[0]),
                    signed_entry(1, 3, &block3, &signers[1]),
                ])
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap(), block3);

            // Replaying height 3 from two other validators must not yield height 3 again.
            store
                .put(vec![
                    signed_entry(2, 3, &block3, &signers[2]),
                    signed_entry(3, 3, &block3, &signers[3]),
                    signed_entry(0, 6, &block6, &signers[0]),
                    signed_entry(1, 6, &block6, &signers[1]),
                ])
                .await
                .unwrap();
            assert_eq!(stream.next().await.unwrap(), block6);
        });
    }

    #[test]
    fn validator_at_quota_can_replace_existing_claim() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig {
                    max_pending: NZUsize!(4),
                    idle_timeout: DEFAULT_IDLE_TIMEOUT,
                },
            );

            // Validator 0 fills its max_pending = 4 quota on heights 10..=13 (height 10 holds A).
            let block_a = make_block(10, 1, 1);
            let block_b = make_block(10, 2, 1);
            store
                .put(vec![
                    signed_entry(0, 10, &block_a, &signers[0]),
                    signed_entry(0, 11, &make_block(11, 1, 1), &signers[0]),
                    signed_entry(0, 12, &make_block(12, 1, 1), &signers[0]),
                    signed_entry(0, 13, &make_block(13, 1, 1), &signers[0]),
                ])
                .await
                .unwrap();

            // While still at quota (4/4), validator 0 replaces height 10 with B, and validator 1
            // agrees on B. The replacement must be accepted.
            store
                .put(vec![
                    signed_entry(0, 10, &block_b, &signers[0]),
                    signed_entry(1, 10, &block_b, &signers[1]),
                ])
                .await
                .unwrap();
            let accepted = select! {
                _ = context.sleep(Duration::from_millis(50)) => {
                    panic!("validator at quota must be allowed to replace an existing claim")
                },
                res = stream.next() => res.unwrap(),
            };
            assert_eq!(accepted, block_b);
        });
    }

    #[test]
    fn idle_resubscribe_after_first_frame_uses_cursor() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let idle = Duration::from_millis(500);
            let block1 = make_block(1, 1, 1);
            let block2 = make_block(2, 1, 1);
            store
                .put(vec![
                    signed_entry(0, 1, &block1, &signers[0]),
                    signed_entry(1, 1, &block1, &signers[1]),
                ])
                .await
                .unwrap();

            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig {
                    max_pending: DEFAULT_MAX_PENDING,
                    idle_timeout: idle,
                },
            );
            assert_eq!(stream.next().await.unwrap(), block1);

            // Write sequence 2 after one idle timeout has fired and forced a resubscribe.
            let store_writer = store.clone();
            let e0 = signed_entry(0, 2, &block2, &signers[0]);
            let e1 = signed_entry(1, 2, &block2, &signers[1]);
            context.child("writer").spawn(move |c| async move {
                c.sleep(idle + Duration::from_millis(50)).await;
                store_writer.put(vec![e0, e1]).await.unwrap();
            });

            assert_eq!(stream.next().await.unwrap(), block2);
            assert_eq!(store.subscribe_calls(), vec![Some(1), Some(2)]);
        });
    }

    #[test]
    fn evicted_from_subscription_next_advances_cursor_or_returns_error() {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let (signers, participants) = make_committee(6);
            let store = MemoryStore::new();
            let block1 = make_block(1, 1, 1);
            let block2 = make_block(2, 1, 1);
            store
                .put(vec![
                    signed_entry(0, 1, &block1, &signers[0]),
                    signed_entry(1, 1, &block1, &signers[1]),
                ])
                .await
                .unwrap();

            let mut stream = BlockStream::new(
                store.clone(),
                context.child("stream"),
                participants,
                4,
                Some(1),
                StreamConfig::default(),
            );
            assert_eq!(stream.next().await.unwrap(), block1);

            // Subscription::next returns Evicted { Some(4) } -> advances cursor to 4 and resumes.
            store.fail_next_stream_next(Error::Evicted {
                oldest_retained: Some(4),
            });
            store.raw_emit_batch(
                4,
                vec![
                    signed_entry(0, 2, &block2, &signers[0]),
                    signed_entry(1, 2, &block2, &signers[1]),
                ],
            );
            assert_eq!(stream.next().await.unwrap(), block2);
            assert_eq!(store.subscribe_calls(), vec![Some(1), Some(4)]);

            // Subscription::next returns Evicted { None } -> surfaced to caller as error.
            store.fail_next_stream_next(Error::Evicted {
                oldest_retained: None,
            });
            assert_eq!(
                stream.next().await,
                Err(Error::Evicted {
                    oldest_retained: None
                })
            );
        });
    }
}
