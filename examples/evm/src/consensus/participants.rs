//! On-chain committee reader and durable epoch-committee store backed by the
//! Validator Set precompile's QMDB storage.
//!
//! # Fixed-Epoch Schedule (No DKG)
//!
//! Without DKG dealing ceremonies, committee changes take effect on a clean
//! 1-epoch fixed schedule:
//! - Epoch `0`: genesis committee.
//! - Epoch `e >= 1`: the committee stored in `VALIDATOR_PRECOMPILE_ADDRESS` as of
//!   the finalized boundary block `epocher.last(e - 1)`.
//!
//! Because the precompile maintains `LAST_MODIFIED_EPOCH_TAG` and `prev_*`
//! snapshots, reading the committee for epoch `e` from ANY height in epoch `e`
//! (normal execution, crash recovery, or state sync) returns the exact same
//! [`Committee<P>`]. Each entered epoch's committee is also persisted in
//! [`EpochCommitteeStore`] so Marshal can verify stored finalizations across all
//! prior epochs immediately upon restart.

use crate::{
    consensus::provider::{Committee, FinalizedHeightTracker},
    evm::{
        SLOT_LAST_MODIFIED_EPOCH_TAG, SLOT_PREV_VALIDATOR_COUNT, SLOT_VALIDATOR_COUNT,
        VALIDATOR_PRECOMPILE_ADDRESS,
        precompile::{
            FALCON512_PUBLIC_KEY_WORDS, prev_validator_falcon_slot, prev_validator_slot,
            validator_falcon_slot, validator_slot, word_to_pubkey, words_to_falcon_pubkey,
        },
    },
    state::{EvmDatabases, StorageQmdb},
    types::{MAX_PARTICIPANTS, storage_db_key, storage_value_to_u256},
};
use alloy_primitives::U256;
use commonware_codec::{Copying, Decode as _, Encode as _, RangeCfg};
use commonware_consensus::types::{Epoch, Epocher as _, FixedEpocher, Height};
use commonware_cryptography::{
    Hasher, PublicKey,
    falcon::{self, Falcon512},
};
use commonware_glue::stateful::db::Shared;
use commonware_parallel::Strategy;
use commonware_storage::{
    Context as StorageContext,
    metadata::{self, Metadata},
};
use commonware_utils::{ordered::BiMap, sequence::U64};
use std::{future::Future, marker::PhantomData, num::NonZeroU64, pin::Pin};

/// Lazily resolved handle to the storage QMDB once `Stateful` finishes startup.
type StorageSubscriber<E, H, S> = Box<
    dyn Fn() -> Pin<Box<dyn Future<Output = Shared<StorageQmdb<E, H, S>>> + Send>> + Send + Sync,
>;

/// Reads each epoch's validator committee directly from the Validator Set
/// precompile's QMDB storage.
pub struct OnChainCommitteeProvider<E, H, P, S>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
{
    genesis_committee: Committee<P>,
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
        genesis_committee: Committee<P>,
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

    /// Resolves the deterministic Falcon-512 validator committee for `epoch`.
    ///
    /// - `epoch == 0`: returns the genesis committee.
    /// - `epoch >= 1`: waits until `Stateful` has applied `epocher.last(epoch - 1)`
    ///   and reads the precompile snapshot frozen as of the end of `epoch - 1`.
    pub async fn committee_for_epoch(&mut self, epoch: Epoch) -> Committee<P> {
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

        let per_val = 1 + FALCON512_PUBLIC_KEY_WORDS;
        let mut slot_keys = Vec::with_capacity(count * per_val);
        for i in 0..count {
            let id_slot = if use_prev {
                prev_validator_slot(i)
            } else {
                validator_slot(i)
            };
            slot_keys.push(storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, id_slot));
            for w in 0..FALCON512_PUBLIC_KEY_WORDS {
                let f_slot = if use_prev {
                    prev_validator_falcon_slot(i, w)
                } else {
                    validator_falcon_slot(i, w)
                };
                slot_keys.push(storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, f_slot));
            }
        }
        let raw_vals = guard
            .get_many(&slot_keys)
            .await
            .expect("storage QMDB validator committee slots read must succeed");

        let mut pairs = Vec::with_capacity(count);
        for i in 0..count {
            let base = i * per_val;
            let id_word = raw_vals[base]
                .as_ref()
                .map_or(U256::ZERO, storage_value_to_u256);
            let Some(pk) = word_to_pubkey::<P>(id_word) else {
                tracing::warn!(
                    target_epoch,
                    i,
                    "failed to decode validator identity key from QMDB"
                );
                return self.genesis_committee.clone();
            };
            let mut f_words = [U256::ZERO; FALCON512_PUBLIC_KEY_WORDS];
            for (w, dst) in f_words.iter_mut().enumerate() {
                *dst = raw_vals[base + 1 + w]
                    .as_ref()
                    .map_or(U256::ZERO, storage_value_to_u256);
            }
            let Some(falcon_pk) = words_to_falcon_pubkey(&f_words) else {
                tracing::warn!(target_epoch, i, "failed to decode Falcon-512 key from QMDB");
                return self.genesis_committee.clone();
            };
            pairs.push((pk, falcon_pk));
        }

        BiMap::try_from(pairs).unwrap_or_else(|_| {
            tracing::warn!(target_epoch, "failed to build committee BiMap from QMDB");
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
    const MAX_COMMITTEE_BYTES: usize = (MAX_PARTICIPANTS.get() as usize) * 1024 + 64;

    /// Opens the metadata partition and returns all persisted `(Epoch, Committee<P>)` entries.
    pub async fn init(context: E, partition: String) -> (Self, Vec<(Epoch, Committee<P>)>) {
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

    /// Returns the persisted committee for `epoch`, if already recorded.
    pub fn get(&self, epoch: Epoch) -> Option<Committee<P>> {
        let store = self.store.as_ref()?;
        let key = U64::new(epoch.get());
        store.get(&key).and_then(|raw| decode_committee::<P>(raw))
    }

    /// Persists `committee` for `epoch` durably before entering the epoch.
    pub async fn put(&mut self, epoch: Epoch, committee: &Committee<P>) {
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

fn encode_committee<P: PublicKey>(committee: &Committee<P>) -> Vec<u8> {
    let pairs: Vec<(P, falcon::PublicKey<Falcon512>)> = committee
        .iter_pairs()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    pairs.encode().to_vec()
}

fn decode_committee<P: PublicKey>(raw: &[u8]) -> Option<Committee<P>> {
    let pairs = Vec::<(P, falcon::PublicKey<Falcon512>)>::decode_cfg(
        Copying(raw),
        &(
            RangeCfg::from(1..=MAX_PARTICIPANTS.get() as usize),
            ((), ()),
        ),
    )
    .ok()?;
    BiMap::try_from(pairs).ok()
}
