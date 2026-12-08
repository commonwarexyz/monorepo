//! Generic on-chain committee reader and durable epoch-committee store backed
//! by the Validator Set precompile's QMDB storage.
//!
//! # Fixed-Epoch Schedule (No DKG)
//!
//! Committee changes take effect on a clean 1-epoch fixed schedule:
//! - Epoch `0`: genesis committee.
//! - Epoch `e >= 1`: the validator set stored in `VALIDATOR_PRECOMPILE_ADDRESS`
//!   as of the finalized boundary block `epocher.last(e - 1)`.

use crate::{
    consensus::provider::FinalizedHeightTracker,
    evm::{
        SLOT_LAST_MODIFIED_EPOCH_TAG, SLOT_PREV_VALIDATOR_COUNT, SLOT_VALIDATOR_COUNT,
        VALIDATOR_PRECOMPILE_ADDRESS,
        precompile::{prev_validator_key_slot, pubkey_words, validator_key_slot, words_to_pubkey},
    },
    state::{EvmDatabases, StorageQmdb},
    types::{MAX_PARTICIPANTS, storage_db_key, storage_value_to_u256},
};
use alloy_primitives::U256;
use commonware_codec::{Copying, Decode as _, Encode as _, RangeCfg};
use commonware_consensus::types::{Epoch, Epocher as _, FixedEpocher, Height};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_glue::stateful::db::Shared;
use commonware_parallel::Strategy;
use commonware_storage::{
    Context as StorageContext,
    metadata::{self, Metadata},
};
use commonware_utils::{ordered::Set, sequence::U64};
use std::{future::Future, marker::PhantomData, num::NonZeroU64, pin::Pin};

/// Lazily resolved handle to the storage QMDB once `Stateful` finishes startup.
type StorageSubscriber<E, H, S> = Box<
    dyn Fn() -> Pin<Box<dyn Future<Output = Shared<StorageQmdb<E, H, S>>> + Send>> + Send + Sync,
>;

/// Reads each epoch's validator public-key set (`Set<P>`) directly from the
/// Validator Set precompile's QMDB storage.
pub struct OnChainCommitteeProvider<E, H, P, S>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
{
    genesis_committee: Set<P>,
    epocher: FixedEpocher,
    tracker: FinalizedHeightTracker,
    storage_db: Option<Shared<StorageQmdb<E, H, S>>>,
    subscribe_storage: StorageSubscriber<E, H, S>,
    _marker: PhantomData<(H, P)>,
}

impl<E, H, P, S> OnChainCommitteeProvider<E, H, P, S>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
{
    /// Creates an on-chain committee provider that subscribes to `Stateful`'s
    /// storage QMDB on first epoch lookup.
    pub fn new<F, Fut>(
        genesis_committee: Set<P>,
        blocks_per_epoch: NonZeroU64,
        tracker: FinalizedHeightTracker,
        subscribe_dbs: F,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = EvmDatabases<E, H, S>> + Send + 'static,
    {
        Self {
            genesis_committee,
            epocher: FixedEpocher::new(blocks_per_epoch),
            tracker,
            storage_db: None,
            subscribe_storage: Box::new(move || {
                let fut = subscribe_dbs();
                Box::pin(async move {
                    let (_accounts, storage, _code) = fut.await;
                    storage
                })
            }),
            _marker: PhantomData,
        }
    }

    async fn ensure_storage(&mut self) -> Shared<StorageQmdb<E, H, S>> {
        if let Some(db) = &self.storage_db {
            return db.clone();
        }
        let db = (self.subscribe_storage)().await;
        self.storage_db = Some(db.clone());
        db
    }

    /// Resolves the deterministic validator set for `epoch`.
    pub async fn committee_for_epoch(&mut self, epoch: Epoch) -> Set<P> {
        let target_epoch = epoch.get();
        if target_epoch == 0 {
            return self.genesis_committee.clone();
        }

        let boundary = self
            .epocher
            .last(Epoch::new(target_epoch - 1))
            .expect("previous epoch must have a boundary height");
        let required = if boundary == Height::zero() {
            Height::new(1)
        } else {
            boundary
        };
        self.tracker.wait_for(required).await;

        let storage = self.ensure_storage().await;
        let guard = storage.read().await;

        let tag_key =
            storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, SLOT_LAST_MODIFIED_EPOCH_TAG);
        let count_key = storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, SLOT_VALIDATOR_COUNT);
        let prev_count_key =
            storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, SLOT_PREV_VALIDATOR_COUNT);
        let meta = guard
            .get_many(&[&tag_key, &count_key, &prev_count_key])
            .await
            .expect("storage QMDB read must succeed");

        let tag = meta[0]
            .as_ref()
            .map(storage_value_to_u256)
            .map_or(0u64, |w| w.to::<u64>());
        let use_prev = tag == target_epoch.saturating_add(1);
        let count_val = if use_prev { &meta[2] } else { &meta[1] };
        let Some(count_raw) = count_val else {
            return self.genesis_committee.clone();
        };
        let count = storage_value_to_u256(count_raw).to::<usize>();
        if count == 0 || count > MAX_PARTICIPANTS.get() as usize {
            return self.genesis_committee.clone();
        }

        let word_count = pubkey_words::<P>();
        let mut slot_keys = Vec::with_capacity(count * word_count);
        for i in 0..count {
            for w in 0..word_count {
                let slot = if use_prev {
                    prev_validator_key_slot(i, w)
                } else {
                    validator_key_slot(i, w)
                };
                slot_keys.push(storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, slot));
            }
        }
        let raw_vals = guard
            .get_many(&slot_keys)
            .await
            .expect("storage QMDB validator committee slots read must succeed");

        let mut keys = Vec::with_capacity(count);
        let mut words = vec![U256::ZERO; word_count];
        for i in 0..count {
            let base = i * word_count;
            for (w, dst) in words.iter_mut().enumerate() {
                *dst = raw_vals[base + w]
                    .as_ref()
                    .map_or(U256::ZERO, storage_value_to_u256);
            }
            let Some(pk) = words_to_pubkey::<P>(&words) else {
                tracing::warn!(target_epoch, i, "failed to decode validator key from QMDB");
                return self.genesis_committee.clone();
            };
            keys.push(pk);
        }

        Set::try_from(keys).unwrap_or_else(|_| {
            tracing::warn!(target_epoch, "failed to build validator Set from QMDB");
            self.genesis_committee.clone()
        })
    }
}

/// Durable epoch-to-committee metadata store persisted before each epoch starts so
/// Marshal can decode and verify stored certificates across restarts.
pub struct EpochCommitteeStore<E: StorageContext, P: PublicKey> {
    store: Option<Metadata<E, U64, Vec<u8>>>,
    _marker: PhantomData<P>,
}

impl<E: StorageContext, P: PublicKey> EpochCommitteeStore<E, P> {
    const MAX_COMMITTEE_BYTES: usize = (MAX_PARTICIPANTS.get() as usize) * P::SIZE + 64;

    /// Opens the metadata partition and returns all persisted `(Epoch, Set<P>)` entries.
    pub async fn init(context: E, partition: String) -> (Self, Vec<(Epoch, Set<P>)>) {
        let store = Metadata::<E, U64, Vec<u8>>::init(
            context,
            metadata::Config {
                partition,
                codec_config: (RangeCfg::from(0..=Self::MAX_COMMITTEE_BYTES), ()),
            },
        )
        .await
        .expect("epoch committee store must open");
        let mut loaded = Vec::new();
        for key in store.keys() {
            let epoch = Epoch::new(u64::from(key));
            if let Some(raw) = store.get(key)
                && let Some(committee) = decode_committee::<P>(raw)
            {
                loaded.push((epoch, committee));
            }
        }
        (
            Self {
                store: Some(store),
                _marker: PhantomData,
            },
            loaded,
        )
    }

    /// Returns the persisted validator set for `epoch`, if already recorded.
    pub fn get(&self, epoch: Epoch) -> Option<Set<P>> {
        let store = self.store.as_ref()?;
        let key = U64::new(epoch.get());
        store.get(&key).and_then(|raw| decode_committee::<P>(raw))
    }

    /// Persists `committee` for `epoch` durably before entering the epoch.
    pub async fn put(&mut self, epoch: Epoch, committee: &Set<P>) {
        let key = U64::new(epoch.get());
        let encoded = encode_committee(committee);
        let store = self
            .store
            .take()
            .expect("epoch committee store must not be written concurrently");
        let store = match store.get(&key) {
            Some(existing) if existing == &encoded => store,
            _ => store
                .put_sync(key, encoded)
                .await
                .expect("epoch committee persistence must succeed"),
        };
        self.store = Some(store);
    }
}

fn encode_committee<P: PublicKey>(committee: &Set<P>) -> Vec<u8> {
    let keys: Vec<P> = committee.iter().cloned().collect();
    keys.encode().to_vec()
}

fn decode_committee<P: PublicKey>(raw: &[u8]) -> Option<Set<P>> {
    let keys = Vec::<P>::decode_cfg(
        Copying(raw),
        &(RangeCfg::from(1..=MAX_PARTICIPANTS.get() as usize), ()),
    )
    .ok()?;
    Set::try_from(keys).ok()
}
