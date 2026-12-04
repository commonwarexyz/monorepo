//! On-chain [`ParticipantsProvider`] reading the validator set directly from
//! the Validator Set precompile's QMDB storage.
//!
//! # Determinism Across Restarts & State Sync
//!
//! `glue::dkg::reshare::Actor` invokes `participants(epoch)` while deriving the
//! final block of `source_epoch = epoch - 2`. At that point, the boundary block
//! `last(source_epoch - 1)` is already finalized on every honest node (and
//! genesis is fixed for `source_epoch == 0`).
//!
//! Using the precompile's `LAST_MODIFIED_EPOCH_TAG` + `PREV_VALIDATORS`
//! snapshot slots, reading the validator set frozen at the start of
//! `source_epoch` yields the exact same [`Set<P>`] from ANY finalized height in
//! `source_epoch`, whether the node executed normally, restarted, or state-synced.
//! If no alterations occurred during the epoch, the stored set is unchanged.

use crate::{
    consensus::provider::FinalizedHeightTracker,
    evm::{
        SLOT_LAST_MODIFIED_EPOCH_TAG, SLOT_PREV_VALIDATOR_COUNT, SLOT_VALIDATOR_COUNT,
        VALIDATOR_PRECOMPILE_ADDRESS,
        precompile::{prev_validator_slot, validator_slot, word_to_pubkey},
    },
    state::{EvmDatabases, StorageQmdb},
    types::{MAX_PARTICIPANTS, storage_db_key, storage_value_to_u256},
};
use commonware_consensus::types::{Epoch, Epocher as _, FixedEpocher, Height};
use commonware_cryptography::{Hasher, PublicKey};
use commonware_glue::{
    dkg::{ParticipantsProvider, network::Directory},
    stateful::db::Shared,
};
use commonware_parallel::Strategy;
use commonware_storage::Context as StorageContext;
use commonware_utils::{ordered::Set, sequence::Unit};
use std::{future::Future, marker::PhantomData, num::NonZeroU64, pin::Pin};

/// Lazily resolved handle to the storage QMDB once `Stateful` finishes startup.
type StorageSubscriber<E, H, S> = Box<
    dyn Fn() -> Pin<Box<dyn Future<Output = Shared<StorageQmdb<E, H, S>>> + Send>> + Send + Sync,
>;

type DirectoryBuilder<P, Dir> = Box<dyn Fn(&Set<P>) -> Dir + Send + Sync>;

/// [`ParticipantsProvider`] backed by the Validator Set precompile's QMDB storage.
pub struct OnChainParticipantsProvider<E, H, P, S, Dir = Unit>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
    Dir: Directory<P>,
{
    genesis_validators: Set<P>,
    epocher: FixedEpocher,
    tracker: FinalizedHeightTracker,
    storage_db: Option<Shared<StorageQmdb<E, H, S>>>,
    subscribe_storage: StorageSubscriber<E, H, S>,
    directory_builder: DirectoryBuilder<P, Dir>,
    _marker: PhantomData<(H, P)>,
}

impl<E, H, P, S> OnChainParticipantsProvider<E, H, P, S, Unit>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
{
    /// Creates a discovery-mode provider (using [`Unit`] directory) that
    /// subscribes to `Stateful`'s storage QMDB on first epoch lookup.
    pub fn new<F, Fut>(
        genesis_validators: Set<P>,
        blocks_per_epoch: NonZeroU64,
        tracker: FinalizedHeightTracker,
        subscribe_dbs: F,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = EvmDatabases<E, H, S>> + Send + 'static,
    {
        Self::with_directory(
            genesis_validators,
            blocks_per_epoch,
            tracker,
            subscribe_dbs,
            |_| Unit,
        )
    }
}

impl<E, H, P, S, Dir> OnChainParticipantsProvider<E, H, P, S, Dir>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
    Dir: Directory<P>,
{
    /// Creates a provider with a custom transport directory builder.
    pub fn with_directory<F, Fut, D>(
        genesis_validators: Set<P>,
        blocks_per_epoch: NonZeroU64,
        tracker: FinalizedHeightTracker,
        subscribe_dbs: F,
        directory_builder: D,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = EvmDatabases<E, H, S>> + Send + 'static,
        D: Fn(&Set<P>) -> Dir + Send + Sync + 'static,
    {
        Self {
            genesis_validators,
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
            directory_builder: Box::new(directory_builder),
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

    async fn read_validators_as_of_epoch(&mut self, source_epoch: u64) -> Set<P> {
        // Epoch 0 starts from genesis before any on-chain mutation can settle.
        if source_epoch == 0 {
            return self.genesis_validators.clone();
        }

        // Wait until Stateful has applied the boundary block of `source_epoch - 1`.
        let boundary = self
            .epocher
            .last(Epoch::new(source_epoch - 1))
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
        let use_prev = tag == source_epoch.saturating_add(1);
        let count_val = if use_prev { &meta[2] } else { &meta[1] };
        let Some(count_raw) = count_val else {
            return self.genesis_validators.clone();
        };
        let count = storage_value_to_u256(count_raw).to::<usize>();
        if count == 0 || count > MAX_PARTICIPANTS.get() as usize {
            return self.genesis_validators.clone();
        }

        let slot_keys: Vec<H::Digest> = (0..count)
            .map(|i| {
                let slot = if use_prev {
                    prev_validator_slot(i)
                } else {
                    validator_slot(i)
                };
                storage_db_key::<H>(VALIDATOR_PRECOMPILE_ADDRESS, slot)
            })
            .collect();
        let raw_vals = guard
            .get_many(&slot_keys)
            .await
            .expect("storage QMDB validator slots read must succeed");
        let mut validators = Vec::with_capacity(count);
        for val in raw_vals {
            let Some(raw) = val else {
                return self.genesis_validators.clone();
            };
            let Some(pk) = word_to_pubkey::<P>(storage_value_to_u256(&raw)) else {
                return self.genesis_validators.clone();
            };
            validators.push(pk);
        }
        Set::from_iter_dedup(validators)
    }
}

impl<E, H, P, S, Dir> ParticipantsProvider for OnChainParticipantsProvider<E, H, P, S, Dir>
where
    E: StorageContext,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
    Dir: Directory<P>,
{
    type PublicKey = P;
    type Directory = Dir;

    async fn participants(&mut self, epoch: Epoch) -> Set<Self::PublicKey> {
        // `participants(target_epoch)` is called at the end of `source_epoch = target_epoch - 2`.
        let source_epoch = epoch.get().saturating_sub(2);
        self.read_validators_as_of_epoch(source_epoch).await
    }

    async fn directory(&mut self, _epoch: Epoch, peers: Set<Self::PublicKey>) -> Self::Directory {
        (self.directory_builder)(&peers)
    }
}
