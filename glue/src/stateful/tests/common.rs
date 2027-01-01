use crate::{
    simulate::processed::ProcessedHeight,
    stateful::{Application, Mailbox, db::SyncEngineConfig},
};
use commonware_consensus::{
    simplex::{
        elector::RoundRobin,
        marshal::{self, Identifier as MarshalIdentifier, core::Variant},
        mocks::scheme::Scheme as MockScheme,
    },
    types::{Height, TermLength, ViewDelta},
};
use commonware_cryptography::{Digestible, certificate::Roster, ed25519, sha256};
use commonware_runtime::{Quota, Spawner, Supervisor as _, buffer::paged::CacheRef, deterministic};
use commonware_storage::{
    archive::prunable, journal::segmented::value_cache::ValueCache, translator::TwoCap,
};
use commonware_utils::{NZDuration, NZU16, NZU32, NZU64, NZUsize, sync::Mutex};
use std::{
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

/// First readable operation in the validator's full QMDB, or `None` before anything is
/// published.
pub(crate) type PruningBoundary = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

pub(super) const LOG_ITEMS_PER_BLOB: NonZeroU64 = NZU64!(7);
pub(super) const EPOCH_LENGTH: NonZeroU64 = NZU64!(u64::MAX);
pub(super) const NAMESPACE: &[u8] = b"stateful_e2e_test";
pub(super) const PAGE_SIZE: NonZeroU16 = NZU16!(1024);
pub(super) const PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(10);
pub(super) const IO_BUFFER_SIZE: NonZeroUsize = NZUsize!(2048);
pub(super) const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));
pub(super) const SLOW_SYNC_MARSHAL_RETENTION: usize = 128;

/// Marshal blocks retained in scenarios that restart a validator without state sync. Its peers
/// must still hold every block it missed while down.
pub(super) const RESTART_MARSHAL_RETENTION: usize = 64;

/// Operations served per QMDB sync request and fetched per batch.
pub(super) const SYNC_BATCH_SIZE: NonZeroU64 = NZU64!(16);
pub(super) const SYNC_CONFIG: SyncEngineConfig = SyncEngineConfig {
    fetch_batch_size: SYNC_BATCH_SIZE,
    apply_batch_size: NZU64!(64),
    max_outstanding_requests: NZUsize!(8),
};

/// Keep the joiner in state sync until the scheduled crash. On restart it needs
/// the usual fetch capacity to catch up to the advancing chain.
pub(super) const SLOW_INITIAL_SYNC: SyncEngineConfig = SyncEngineConfig {
    fetch_batch_size: NZU64!(1),
    apply_batch_size: NZU64!(1),
    max_outstanding_requests: NZUsize!(1),
};

/// Stable leaders with optimistic validation.
///
/// Terms of four views hand leadership to another validator several times before any scenario
/// reaches its exit height. Two optimistic views let validators vote on a view within a term before
/// its parent view is certified. The stall timeout exceeds the engines' leader and certification
/// timeouts.
pub(super) fn stable_leaders() -> RoundRobin {
    RoundRobin::default().with_term(
        TermLength::new(NZU32!(4)),
        NZDuration!(Duration::from_secs(5)),
        ViewDelta::new(2),
    )
}

pub(super) fn u64_to_digest(v: u64) -> sha256::Digest {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&v.to_be_bytes());
    sha256::Digest::from(bytes)
}

pub(super) fn digest_to_u64(d: &sha256::Digest) -> u64 {
    let bytes: &[u8] = d.as_ref();
    u64::from_be_bytes(bytes[..8].try_into().unwrap())
}

/// Prunable archive config so marshal can actually prune finalized history.
///
/// Production marshals back finalized blocks and certificates with prunable
/// archives; immutable archives never prune, so the glue e2e tests use prunable
/// archives to exercise marshal pruning.
pub(super) fn archive_config<C, V: Clone>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<TwoCap, C, V> {
    prunable::Config {
        value_cache: Some(ValueCache::new(NZUsize!(64))),
        translator: TwoCap,
        metadata_partition: format!("{prefix}-{name}-metadata"),
        key_partition: format!("{prefix}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{prefix}-{name}-value"),
        compression: None,
        codec_config,
        items_per_section: NZU64!(10),
        key_write_buffer: IO_BUFFER_SIZE,
        value_write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

/// Track blocks applied after the database subscription resolves. The actor
/// can apply a retained suffix before the handoff is durable.
#[derive(Clone, Default)]
pub(super) struct Handoff(Arc<Mutex<Option<Height>>>);

impl Handoff {
    pub(super) fn watch<A: Application<deterministic::Context>>(
        &self,
        context: &deterministic::Context,
        mailbox: &Mailbox<deterministic::Context, A>,
    ) {
        let mailbox = mailbox.clone();
        let progress = self.0.clone();
        context.child("handoff").spawn(move |_| async move {
            mailbox.subscribe_databases().await;
            *progress.lock() = Some(Height::zero());
        });
    }

    pub(super) fn finalized(&self, height: Height) {
        if let Some(applied) = self.0.lock().as_mut() {
            *applied = height;
        }
    }
}

/// Per-validator state inspectable by test properties.
///
/// Generic over the marshal variant so both single-db and multi-db engines
/// can share the same state type and property implementations.
#[derive(Clone)]
pub(crate) struct MockValidatorState<V: Variant, S: Roster = MockScheme<ed25519::PublicKey>> {
    pub(super) marshal: marshal::core::Mailbox<S, V>,
    pub(super) state_sync_resumed: bool,
    pub(super) state_sync_height: Option<u64>,
    pub(super) handoff: Handoff,
    pub(super) pruning_boundary: PruningBoundary,
}

impl<V: Variant, S: Roster> PartialEq for MockValidatorState<V, S> {
    fn eq(&self, other: &Self) -> bool {
        self.state_sync_resumed == other.state_sync_resumed
            && self.state_sync_height == other.state_sync_height
    }
}

impl<V, S: Roster> MockValidatorState<V, S>
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
{
    pub(crate) async fn digest_at_height(&self, height: u64) -> Option<sha256::Digest> {
        self.marshal
            .get_block(MarshalIdentifier::Height(Height::new(height)))
            .await
            .map(|b| b.digest())
    }

    pub(super) fn applied_after_sync(&self) -> Option<u64> {
        let floor = self.state_sync_height?;
        self.handoff
            .0
            .lock()
            .map(Height::get)
            .filter(|height| *height > floor)
    }

    pub(crate) const fn state_sync_resumed(&self) -> bool {
        self.state_sync_resumed
    }

    pub(crate) fn oldest_retained(&self) -> Option<u64> {
        // The pruning test starts at genesis. Infer the first retained blob from the live boundary.
        let boundary = (self.pruning_boundary)()?;
        Some(boundary - boundary % LOG_ITEMS_PER_BLOB)
    }
}

impl<V, S: Roster> ProcessedHeight for MockValidatorState<V, S>
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
{
    async fn processed_height(&self) -> u64 {
        self.marshal
            .get_processed()
            .await
            .map_or(0, |processed| processed.height().get())
    }
}
