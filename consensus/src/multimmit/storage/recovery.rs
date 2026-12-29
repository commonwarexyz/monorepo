//! Startup recovery for one Multimmit engine.
//!
//! [`recover`] rebuilds the machine from durable state before any actor starts, in a fixed order:
//!
//! 1. Open the checkpoint store and the safety journal.
//! 2. Restore the newest checkpoint and stream the journal suffix after it into the machine.
//! 3. Verify every artifact the recovered machine retains.
//! 4. Prune journal sections the checkpoint covers.
//! 5. Ask the application to verify every recovered payload (the custody fence).
//! 6. Compact a suffix of at least one checkpoint interval into a new checkpoint.
//!
//! Compaction makes the recovered state the new base, so it must follow the custody fence.
//! [`recover`] runs every step, so callers get this order without repeating it.
//!
//! # Fresh start
//!
//! A node with no durable checkpoint and an empty journal starts fresh. Otherwise it recovers
//! from its newest complete checkpoint and contiguous journal suffix. A validator deployment may
//! use the fresh path only with a never-active epoch key and a new partition prefix. A trusted
//! epoch checkpoint describes public history. It cannot recover a validator's private choices
//! after storage loss.

use super::{
    JournalConfig, JournalError, SafetyJournal, SnapshotError, SnapshotStore, journal::SuffixReplay,
};
use crate::{
    Automaton, Epochable as _,
    multimmit::{
        config::{Error as ConfigError, Profile},
        machine::{
            CoreBootstrapError, CoreError, CoreState, Cursor, ReplayError, Snapshot,
            SnapshotCodecConfig,
        },
        scheme::{Error as SchemeError, Generic, Scheme},
        types::{Artifact, Context, Request},
    },
};
use commonware_cryptography::{Digest, Hasher};
use commonware_parallel::{Sequential, Strategy};
use commonware_runtime::{buffer::paged::CacheRef, telemetry::traces::TracedExt as _};
use commonware_storage::Context as StorageContext;
use futures::{StreamExt as _, TryStreamExt as _, stream};
use rand::{SeedableRng as _, rngs::StdRng};
use rand_core::CryptoRng;
use std::{
    collections::HashSet,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
};
use tracing::{Instrument as _, field::Empty, info_span};

/// Infix between an engine's partition prefix and the name of each store it owns.
const PARTITION_SUFFIX: &str = "machine";

/// The storage partitions an engine owns under its prefix.
pub(crate) struct Partitions {
    /// The safety journal.
    pub(crate) journal: String,
    /// The checkpoint store.
    pub(crate) checkpoints: String,
}

/// Returns the partitions an engine derives from `prefix`.
pub(crate) fn partitions(prefix: &str) -> Partitions {
    Partitions {
        journal: format!("{prefix}_{PARTITION_SUFFIX}_journal"),
        checkpoints: format!("{prefix}_{PARTITION_SUFFIX}_checkpoints"),
    }
}

/// Returns whether `prefix` is a non-empty run of ASCII alphanumerics and underscores, the form
/// every storage partition prefix takes.
pub(crate) fn valid_partition_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Opaque failure while deriving the machine's scheduling limits from its profile.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct CoreInitializationError(CoreError);

/// A failure to open an engine: an invalid configuration, or fatal storage recovery.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The partition was sealed for transfer and cannot sign.
    #[error("signing partition has been sealed")]
    Sealed,
    /// Sealing must finish an unsigned producer reservation with the original signer.
    #[error("the epoch signer is required to complete a producer reservation")]
    SignerRequired,
    /// The original signer could not complete an unsigned producer reservation.
    #[error("epoch signer failed to complete a producer reservation: {0}")]
    Signing(#[source] SchemeError),
    /// The supplied transfer budget cannot fit all outstanding choices.
    #[error("ordinary signing suffix exceeds transfer limit")]
    TransferLimit,
    /// The durable signing-authority marker could not be read or written.
    #[error("signing authority storage failed: {0}")]
    Authority(#[from] commonware_storage::metadata::Error),
    /// The configuration is invalid. Its static checks run before any storage is touched.
    #[error("invalid configuration: {0}")]
    Config(#[from] ConfigError),
    /// The safety journal failed to open, replay, or prune.
    #[error("safety journal failed: {0}")]
    Journal(#[from] JournalError),
    /// The checkpoint store failed to open or store a snapshot.
    #[error("checkpoint store failed: {0}")]
    Checkpoint(#[from] SnapshotError),
    /// The machine rejected the checkpoint or a replayed journal event.
    #[error("machine recovery failed: {0}")]
    Recovery(#[from] ReplayError),
    /// The machine could not derive its scheduling limits from the profile.
    #[error("protocol core initialization failed: {0}")]
    CoreInitialization(#[source] CoreInitializationError),
    /// The recovered machine holds staged or unacknowledged state, so it has no checkpoint cut.
    #[error("recovered machine has no acknowledged checkpoint cut")]
    NoCheckpointCut,
    /// An artifact the recovered machine retains failed verification, the partition's signing
    /// authority belongs to another signer or protocol, or the sealed import a returning validator
    /// needs is missing or wrong.
    #[error("recovered artifact, signing authority, or sealed import is invalid")]
    InvalidArtifact,
    /// The application did not verify a payload the recovered machine depends on.
    #[error("application recovery verification did not succeed for a recovered payload")]
    RecoveredPayloadUnverified,
}

impl From<CoreBootstrapError> for OpenError {
    fn from(error: CoreBootstrapError) -> Self {
        match error {
            CoreBootstrapError::Core(error) => {
                Self::CoreInitialization(CoreInitializationError(error))
            }
            CoreBootstrapError::Recovery(error) => Self::Recovery(error),
        }
    }
}

/// Configuration for [`recover`].
pub(crate) struct RecoveryConfig<'a, H: Hasher, S: Scheme, T: Strategy> {
    /// The immutable local machine profile.
    pub profile: Profile<H::Digest>,
    /// Storage partition prefix owned exclusively by this engine.
    pub partition_prefix: &'a str,
    /// Scheme that verifies the recovered machine's retained artifacts.
    pub scheme: &'a Generic<S>,
    /// Execution strategy for the retained-artifact check.
    pub strategy: &'a T,
    /// Page cache for the safety journal.
    pub page_cache: CacheRef,
    /// Replayed journal events at which recovery compacts the suffix into a new checkpoint.
    pub checkpoint_interval: NonZeroU64,
    /// Greatest number of recovered payloads the application verifies concurrently.
    pub inflight_application: NonZeroUsize,
}

/// The machine and stores rebuilt from durable state, before any actor starts.
pub(crate) struct Recovered<E: StorageContext, H: Hasher, S: Scheme> {
    /// The protocol owner: fresh, or restored from the checkpoint and replayed journal suffix.
    pub core: CoreState<H, S>,
    /// The safety journal, open for appends after the replayed suffix.
    pub journal: SafetyJournal<E, S, H::Digest>,
    /// Durable machine checkpoints.
    pub checkpoints: SnapshotStore<E, S, H::Digest>,
    /// Journal events replayed after the newest checkpoint, or `None` for a fresh start.
    pub replayed: Option<u64>,
}

impl<E, H, S> Recovered<E, H, S>
where
    E: StorageContext,
    H: Hasher,
    S: Scheme,
{
    /// Replaces a replayed suffix of at least `interval` events with a new checkpoint.
    ///
    /// The snapshot is synced before the journal rolls, so a crash at any later point reopens
    /// either the old suffix or the new checkpoint. Compaction makes the recovered state the new
    /// base, so [`recover`] runs it only after the custody fence.
    #[tracing::instrument(
        name = "multimmit.engine.compact_recovery_suffix",
        level = "info",
        skip_all
    )]
    async fn compact(self, interval: NonZeroU64) -> Result<Self, OpenError> {
        if self
            .replayed
            .is_none_or(|replayed| replayed < interval.get())
        {
            return Ok(self);
        }
        let snapshot = self
            .core
            .machine()
            .checkpoint_cut()
            .ok_or(OpenError::NoCheckpointCut)?;
        let checkpoints = self
            .checkpoints
            .store(snapshot)
            .instrument(info_span!(
                "multimmit.engine.compact_recovery_suffix.checkpoint"
            ))
            .await?;
        let journal = self.journal.roll();
        let floor = journal.section();
        let journal = journal
            .prune_before(floor)
            .instrument(info_span!(
                "multimmit.engine.compact_recovery_suffix.journal"
            ))
            .await?;
        Ok(Self {
            core: self.core,
            journal,
            checkpoints,
            replayed: Some(0),
        })
    }
}

/// Opens (or reopens) every durable store for one engine and rebuilds its machine.
///
/// Runs the steps in the module documentation in order. `context` labels the stores and seeds the
/// retained-artifact check.
pub(crate) async fn recover<E, H, S, T, A>(
    context: &mut E,
    config: RecoveryConfig<'_, H, S, T>,
    automaton: &A,
) -> Result<Recovered<E, H, S>, OpenError>
where
    E: CryptoRng + StorageContext,
    H: Hasher,
    S: Scheme,
    T: Strategy,
    A: Automaton<Context = Request<S, H::Digest>, Digest = H::Digest>,
{
    let checkpoint_interval = config.checkpoint_interval;
    let inflight_application = config.inflight_application;
    let recovered = open_stores::<_, H, _, _>(
        context,
        config.profile,
        config.partition_prefix,
        config.scheme,
        config.strategy,
        config.page_cache,
    )
    .await?;

    // A fresh machine depends on no recovered payload, so the fence passes trivially.
    verify_recovered_payloads(
        automaton,
        recovered.core.machine().recovered_payloads(),
        inflight_application,
    )
    .await?;
    recovered.compact(checkpoint_interval).await
}

/// Opens the stores, replays the journal suffix, verifies retained artifacts, and prunes covered
/// journal sections.
#[tracing::instrument(
    name = "multimmit.engine.open_stores",
    level = "info",
    skip_all,
    fields(epoch = profile.protocol().epoch().get().traced())
)]
async fn open_stores<E, H, S, T>(
    context: &mut E,
    profile: Profile<H::Digest>,
    partition_prefix: &str,
    scheme: &Generic<S>,
    strategy: &T,
    page_cache: CacheRef,
) -> Result<Recovered<E, H, S>, OpenError>
where
    E: CryptoRng + StorageContext,
    H: Hasher,
    S: Scheme,
    T: Strategy,
{
    let partitions = partitions(partition_prefix);
    let (checkpoints, checkpoint) = SnapshotStore::open(
        context.child("checkpoints"),
        partitions.checkpoints,
        SnapshotCodecConfig::from_profile(&profile),
        profile.protocol().epoch(),
    )
    .instrument(info_span!("multimmit.engine.open_stores.checkpoint"))
    .await?;
    let has_checkpoint = checkpoint.is_some();
    let covered = checkpoint.as_ref().map_or(Cursor::zero(), Snapshot::cursor);
    let mut suffix =
        open_journal::<_, H, S>(context, &profile, partitions.journal, page_cache, covered).await?;
    let restored = replay_journal::<_, H, S>(&mut suffix, profile, checkpoint).await?;
    let suffix_section = suffix.suffix_section();
    let journal = suffix.finish()?;
    if restored.replayed.is_some() {
        verify_retained_artifacts(scheme, strategy, context, &restored.core).await?;
    }

    // A fresh start has no checkpoint, so it never prunes.
    let journal = if has_checkpoint {
        prune_covered(journal, suffix_section).await?
    } else {
        journal
    };
    Ok(Recovered {
        core: restored.core,
        journal,
        checkpoints,
        replayed: restored.replayed,
    })
}

/// Opens the safety journal for a replay of the suffix after `covered`.
async fn open_journal<E, H, S>(
    context: &E,
    profile: &Profile<H::Digest>,
    partition: String,
    page_cache: CacheRef,
    covered: Cursor,
) -> Result<SuffixReplay<E, S, H::Digest>, JournalError>
where
    E: StorageContext,
    H: Hasher,
    S: Scheme,
{
    let config = JournalConfig::from_profile(profile, partition, page_cache);
    SafetyJournal::open(context.child("journal"), config, covered)
        .instrument(info_span!("multimmit.engine.open_stores.journal"))
        .await
}

/// The machine rebuilt from the checkpoint and journal suffix.
struct Restored<H: Hasher, S: Scheme> {
    /// The fresh or restored protocol owner.
    pub(crate) core: CoreState<H, S>,
    /// Journal events replayed after the checkpoint, or `None` for a fresh start.
    pub(crate) replayed: Option<u64>,
}

/// Recovers the same verified, acknowledged cut as startup without launching the engine.
///
/// Returns `None` for an unused signing partition, since it has no private history to export.
pub(crate) async fn load_final_snapshot<E, H, S>(
    context: &mut E,
    profile: Profile<H::Digest>,
    partition_prefix: &str,
    scheme: &Generic<S>,
    page_cache: CacheRef,
) -> Result<Option<Snapshot<S, H::Digest>>, OpenError>
where
    E: CryptoRng + StorageContext,
    H: Hasher,
    S: Scheme,
{
    let restored = Box::pin(open_stores::<_, H, _, _>(
        context,
        profile,
        partition_prefix,
        scheme,
        &Sequential,
        page_cache,
    ))
    .await?;
    if restored.replayed.is_none() {
        return Ok(None);
    }
    restored
        .core
        .machine()
        .checkpoint_cut()
        .map(Some)
        .ok_or(OpenError::NoCheckpointCut)
}

/// Streams the journal suffix into the machine restored from `checkpoint`.
///
/// Without a checkpoint the suffix replays over the genesis cut. That puts the machine in
/// recovery mode the same way a checkpoint does. With neither a checkpoint nor a journal record,
/// the machine starts fresh.
async fn replay_journal<E, H, S>(
    suffix: &mut SuffixReplay<E, S, H::Digest>,
    profile: Profile<H::Digest>,
    checkpoint: Option<Snapshot<S, H::Digest>>,
) -> Result<Restored<H, S>, OpenError>
where
    E: StorageContext,
    H: Hasher,
    S: Scheme,
{
    let span = info_span!(
        "multimmit.engine.open_stores.replay",
        records = Empty,
        events = Empty,
    );
    async {
        let checkpoint = checkpoint
            .map(|snapshot| snapshot.rebase_opening::<H>(&profile))
            .transpose()?;
        let mut next = suffix.next().await?;
        if next.is_none() && checkpoint.is_none() {
            return Ok(Restored {
                core: CoreState::fresh(profile)?,
                replayed: None,
            });
        }
        let snapshot = match checkpoint {
            Some(snapshot) => snapshot,
            None => CoreState::<H, S>::fresh(profile.clone())?
                .machine()
                .checkpoint_cut()
                .ok_or(OpenError::NoCheckpointCut)?,
        };
        let mut core = CoreState::restore(profile, snapshot)?;
        let mut records = 0usize;
        let mut events = 0u64;
        let replay = async {
            while let Some(record) = next {
                records += 1;
                for event in record.into_events() {
                    core.replay(event)?;
                    events += 1;
                }
                next = suffix.next().await?;
            }
            Ok::<_, OpenError>(())
        }
        .await;

        // Record the counts before propagating a failure, since they locate the rejected record.
        span.record("records", records.traced());
        span.record("events", events.traced());
        replay?;
        Ok(Restored {
            core,
            replayed: Some(events),
        })
    }
    .instrument(span.clone())
    .await
}

/// Returns each artifact `snapshot` retains once.
///
/// An artifact with several durable holders, such as a certificate that is both forwarded and a
/// view's exit proof, appears once, so recovery verifies it once.
fn retained_once<H: Hasher, S: Scheme>(
    snapshot: &Snapshot<S, H::Digest>,
) -> Vec<Arc<Artifact<S, H::Digest>>> {
    let mut ids = HashSet::new();
    snapshot
        .retained_artifacts()
        .filter(|artifact| ids.insert(artifact.id::<H>()))
        .collect()
}

/// Verifies every artifact the recovered machine retains on a `strategy` worker.
async fn verify_retained_artifacts<H, S, T>(
    scheme: &Generic<S>,
    strategy: &T,
    rng: &mut impl CryptoRng,
    core: &CoreState<H, S>,
) -> Result<(), OpenError>
where
    H: Hasher,
    S: Scheme,
    T: Strategy,
{
    let snapshot = core
        .machine()
        .checkpoint_cut()
        .ok_or(OpenError::NoCheckpointCut)?;
    let artifacts = retained_once::<H, S>(&snapshot);
    let scheme = scheme.clone();
    let mut rng = StdRng::from_rng(rng);
    let span = info_span!(
        "multimmit.engine.open_stores.verify_artifacts",
        artifacts = artifacts.len().traced(),
    );
    let worker_span = span.clone();
    let verdicts = strategy
        .spawn(artifacts.len(), move |worker| {
            worker_span.in_scope(|| {
                let unverified = artifacts.iter().map(AsRef::as_ref).collect::<Vec<_>>();
                scheme.verify_artifacts::<_, H, H::Digest>(&mut rng, &unverified, &[], &worker)
            })
        })
        .instrument(span)
        .await;
    if verdicts.into_iter().any(|valid| !valid) {
        return Err(OpenError::InvalidArtifact);
    }
    Ok(())
}

/// Prunes journal sections the checkpoint covers, completing any prune a crash interrupted.
///
/// The restored machine accepted the checkpoint and suffix, so every section below the first
/// uncovered one is obsolete. With no uncovered record, the journal rolls past every section.
async fn prune_covered<E, S, D>(
    journal: SafetyJournal<E, S, D>,
    suffix_section: Option<u64>,
) -> Result<SafetyJournal<E, S, D>, JournalError>
where
    E: StorageContext,
    S: Scheme,
    D: Digest,
{
    let journal = if suffix_section.is_some() {
        journal
    } else {
        journal.roll()
    };
    let floor = suffix_section.unwrap_or_else(|| journal.section());
    journal
        .prune_before(floor)
        .instrument(info_span!("multimmit.engine.open_stores.prune"))
        .await
}

/// Asks the application to verify every recovered payload, at most `max_inflight` at a time.
#[tracing::instrument(
    name = "multimmit.engine.verify_recovered_payloads",
    level = "info",
    skip_all,
    fields(payloads = requirements.len().traced())
)]
async fn verify_recovered_payloads<A, S, D>(
    automaton: &A,
    requirements: Vec<(Context<D>, D)>,
    max_inflight: NonZeroUsize,
) -> Result<(), OpenError>
where
    S: Scheme,
    D: Digest,
    A: Automaton<Context = Request<S, D>, Digest = D>,
{
    stream::iter(requirements)
        .map(|(context, commitment)| {
            let mut automaton = automaton.clone();
            async move {
                let verdict = automaton.verify(context.into(), commitment).await;
                if matches!(verdict.await, Ok(true)) {
                    Ok(())
                } else {
                    Err(OpenError::RecoveredPayloadUnverified)
                }
            }
        })
        .buffer_unordered(max_inflight.get())
        .try_collect::<()>()
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        multimmit::{
            actors::verifier::verify,
            config::{Role, Tuning},
            machine::{
                Capability, CoreTurn, DomainEventCodecConfig, Input, MAX_BATCH_BYTES,
                MAX_BATCH_EVENTS, PersistDirective, PersistJob,
            },
            mocks::{Committee, FnDsa, MockApplication},
            storage::snapshot::tests::flip_byte,
            types::{ArtifactId, ChainId},
        },
        types::{Epoch, Height, View},
    };
    use commonware_codec::EncodeSize as _;
    use commonware_cryptography::{Sha256, sha256::Digest as Sha256Digest};
    use commonware_macros::{select, test_traced};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock as _, Runner as _, Spawner as _, Storage as _, Supervisor as _,
        buffer::paged,
        deterministic::{Context as DeterministicContext, Runner as DeterministicRunner},
        mocks::{
            DeferredSync, DelayedSyncContext, PendingSyncs, WriteFaultContext, WriteFaults,
            next_pending_sync,
        },
    };
    use commonware_storage::metadata::Error as MetadataError;
    use commonware_utils::{NZU64, NZUsize};
    use std::{collections::BTreeSet, time::Duration};

    fn observer(committee: &Committee<FnDsa>) -> Profile<Sha256Digest> {
        Profile::new::<FnDsa>(committee.config.clone(), Role::Observer, Tuning::default()).unwrap()
    }

    fn observer_config<'a>(
        committee: &'a Committee<FnDsa>,
        partition_prefix: &'a str,
    ) -> RecoveryConfig<'a, Sha256, FnDsa, Sequential> {
        RecoveryConfig {
            profile: observer(committee),
            partition_prefix,
            scheme: &committee.verifier,
            strategy: &Sequential,
            page_cache: CacheRef::new(paged::page_size(4_096), NZUsize!(8)),
            checkpoint_interval: NZU64!(1),
            inflight_application: NZUsize!(2),
        }
    }

    /// Drives `core` until it is idle, acknowledging every barrier and verifying every job, after
    /// observing `artifacts` once it is live. Returns the acknowledged persistence barriers.
    fn drive(
        core: &mut CoreState<Sha256, FnDsa>,
        committee: &Committee<FnDsa>,
        artifacts: Vec<Artifact<FnDsa, Sha256Digest>>,
    ) -> Vec<PersistJob<FnDsa, Sha256Digest>> {
        let observed = artifacts
            .into_iter()
            .map(|artifact| artifact.identify::<Sha256>(&mut Vec::new()))
            .collect::<Vec<_>>();
        let resident_bytes = observed
            .iter()
            .map(|identified| identified.id.encode_size() + identified.artifact.encode_size())
            .sum();
        let mut observed = Some((observed, resident_bytes));
        let mut jobs = Vec::new();
        loop {
            if core.machine().inspect().is_live()
                && let Some((observed, resident_bytes)) = observed.take()
            {
                core.observe(observed, resident_bytes).unwrap();
            }
            let capabilities = match core.next_action(|_| {}).unwrap() {
                CoreTurn::Input(serviced) => serviced.transition.into_parts().0,
                CoreTurn::Work(work) => work.capabilities,
                CoreTurn::YieldRequired => {
                    core.resume_after_yield().unwrap();
                    continue;
                }
                CoreTurn::Idle if observed.is_none() => break,
                CoreTurn::Idle => panic!("the core must observe the fixture before idling"),
            };
            for capability in capabilities {
                match capability {
                    Capability::Journal(PersistDirective { job, .. }) => {
                        core.enqueue(Input::Persisted(job.ack())).unwrap();
                        jobs.push(job);
                    }
                    Capability::Verify(job) => {
                        let completion = verify::<Sha256, _>(
                            &job,
                            &mut commonware_utils::test_rng(),
                            &committee.verifier,
                            &Sequential,
                        );
                        core.enqueue(Input::Verified(completion)).unwrap();
                    }
                    _ => {}
                }
            }
        }
        jobs
    }

    fn snapshot_with_exit(
        committee: &Committee<FnDsa>,
    ) -> (Snapshot<FnDsa, Sha256Digest>, ArtifactId<Sha256Digest>) {
        let mut core = CoreState::fresh(observer(committee)).unwrap();
        core.enqueue(Input::Start).unwrap();
        let nullification = Artifact::Nullification(committee.nullification(View::new(1)));
        let id = nullification.id::<Sha256>();
        drive(&mut core, committee, vec![nullification]);

        let snapshot = core
            .machine()
            .checkpoint_cut()
            .expect("the driven core must be quiescent");
        (snapshot, id)
    }

    fn snapshot_pair(
        committee: &Committee<FnDsa>,
    ) -> (Snapshot<FnDsa, Sha256Digest>, Snapshot<FnDsa, Sha256Digest>) {
        let mut core = CoreState::fresh(observer(committee)).unwrap();
        core.enqueue(Input::Start).unwrap();
        drive(
            &mut core,
            committee,
            vec![Artifact::Nullification(
                committee.nullification(View::new(1)),
            )],
        );
        let first = core
            .machine()
            .checkpoint_cut()
            .expect("the driven core must be quiescent");
        drive(
            &mut core,
            committee,
            vec![Artifact::Nullification(
                committee.nullification(View::new(2)),
            )],
        );
        let second = core
            .machine()
            .checkpoint_cut()
            .expect("the driven core must be quiescent");
        assert!(second.cursor() > first.cursor());
        (first, second)
    }

    /// Persists `jobs` sequentially into `journal`, awaiting each sync.
    async fn persist_jobs(
        mut journal: SafetyJournal<DeterministicContext, FnDsa, Sha256Digest>,
        jobs: &[PersistJob<FnDsa, Sha256Digest>],
    ) -> SafetyJournal<DeterministicContext, FnDsa, Sha256Digest> {
        for job in jobs {
            let (next, _, sync) = journal.start_persist(job).await.unwrap();
            sync.await.unwrap();
            journal = next;
        }
        journal
    }

    #[test]
    fn recovery_verifies_a_forwarded_exit_certificate_once() {
        let committee = Committee::<FnDsa>::builder(83, 6).build();
        let (snapshot, id) = snapshot_with_exit(&committee);
        let held = snapshot
            .retained_artifacts()
            .filter(|artifact| artifact.id::<Sha256>() == id)
            .count();

        // The forwarded set, the view's exit, and the forwarding publication each hold it.
        assert!(
            held >= 2,
            "the certificate must have several durable holders: {held}"
        );

        // The verified set holds the certificate once and every other retained artifact once.
        let verified = retained_once::<Sha256, FnDsa>(&snapshot);
        let verified_ids = verified
            .iter()
            .map(|artifact| artifact.id::<Sha256>())
            .collect::<Vec<_>>();
        assert_eq!(verified_ids.iter().filter(|&&other| other == id).count(), 1);
        let retained_ids = snapshot
            .retained_artifacts()
            .map(|artifact| artifact.id::<Sha256>())
            .collect::<BTreeSet<_>>();
        assert_eq!(verified_ids.len(), retained_ids.len());
    }

    #[test]
    fn recovery_rejects_a_retained_certificate_from_another_signature_domain() {
        DeterministicRunner::default().start(|context| async move {
            let committee = Committee::<FnDsa>::builder(83, 6).build();
            let (snapshot, _) = snapshot_with_exit(&committee);

            // Store a checkpoint that retains the exit certificate, then recover it under the
            // committee that signed it.
            let config = observer_config(&committee, "exit");
            let (store, _) = SnapshotStore::open(
                context.child("write"),
                partitions(config.partition_prefix).checkpoints,
                SnapshotCodecConfig::from_profile(&config.profile),
                config.profile.protocol().epoch(),
            )
            .await
            .unwrap();
            drop(store.store(snapshot).await.unwrap());

            let application = MockApplication::new();
            let mut stores = context.child("control");
            let recovered = Box::pin(recover(&mut stores, config, &application))
                .await
                .unwrap();
            assert_eq!(recovered.replayed, Some(0));
            drop(recovered);

            // Keep the epoch, keys and stored bytes identical. Only the signature domain changes.
            let other = Committee::<FnDsa>::builder(83, 6)
                .namespace(b"_COMMONWARE_CONSENSUS_MULTIMMIT_RECOVERY_TEST")
                .build();
            let mut stores = context.child("mismatch");
            let result = Box::pin(recover(
                &mut stores,
                observer_config(&other, "exit"),
                &application,
            ))
            .await;
            assert!(matches!(result, Err(OpenError::InvalidArtifact)));
        });
    }

    #[test]
    fn checkpoint_bit_flip_after_prune_preserves_latest_checkpoint_and_heals_mirror() {
        DeterministicRunner::default().start(|context| async move {
            let committee = Committee::<FnDsa>::builder(89, 6).build();
            let (first, second) = snapshot_pair(&committee);
            let prefix = "bitflip";
            let config = observer_config(&committee, prefix);
            let checkpoint_partition = partitions(prefix).checkpoints;

            // Store two successive checkpoints, leaving an empty journal as after pruning.
            let (store, _) = SnapshotStore::open(
                context.child("write"),
                checkpoint_partition.clone(),
                SnapshotCodecConfig::from_profile(&config.profile),
                config.profile.protocol().epoch(),
            )
            .await
            .unwrap();
            let store = store.store(first).await.unwrap();
            drop(store.store(second.clone()).await.unwrap());

            // Corrupt the newer copy and recover. Recovery must retain the second checkpoint and
            // heal the damaged copy so a later bit flip in the other copy also recovers it.
            let application = MockApplication::new();
            for name in ["left", "right"] {
                flip_byte(&context, &checkpoint_partition, name.as_bytes()).await;
                let mut stores = context.child(name);
                let recovered = Box::pin(recover(
                    &mut stores,
                    observer_config(&committee, prefix),
                    &application,
                ))
                .await
                .unwrap();
                assert_eq!(recovered.replayed, Some(0));
                assert_eq!(
                    recovered.core.machine().checkpoint_cut(),
                    Some(second.clone())
                );
            }
        });
    }

    #[test]
    fn recovery_mirrors_interrupted_second_copy_before_pruning() {
        let committee = Committee::<FnDsa>::builder(91, 6).build();
        for name in ["left", "right"] {
            let damaged = name.as_bytes();
            let committee = committee.clone();
            DeterministicRunner::default().start(|context| async move {
                let prefix = format!("interrupted_mirror_{name}");
                let parts = partitions(&prefix);
                let config = observer_config(&committee, &prefix);
                let profile = config.profile.clone();

                // Persist real barriers into the safety journal across two checkpoint cuts.
                let mut core = CoreState::fresh(profile.clone()).unwrap();
                core.enqueue(Input::Start).unwrap();
                let journal = SafetyJournal::open(
                    context.child("journal_open"),
                    JournalConfig::from_profile(
                        &profile,
                        parts.journal.clone(),
                        config.page_cache.clone(),
                    ),
                    Cursor::zero(),
                )
                .await
                .unwrap()
                .finish()
                .unwrap();
                let first_jobs = drive(
                    &mut core,
                    &committee,
                    vec![Artifact::Nullification(
                        committee.nullification(View::new(1)),
                    )],
                );
                let journal = persist_jobs(journal, &first_jobs).await;
                let first = core.machine().checkpoint_cut().unwrap();
                let second_jobs = drive(
                    &mut core,
                    &committee,
                    vec![Artifact::Nullification(
                        committee.nullification(View::new(2)),
                    )],
                );
                let journal = persist_jobs(journal.roll(), &second_jobs).await;
                let second = core.machine().checkpoint_cut().unwrap();
                assert!(second.cursor() > first.cursor());
                drop(journal);

                let pending = PendingSyncs::default();
                let faults = WriteFaults::default();
                let storage = WriteFaultContext {
                    inner: DelayedSyncContext {
                        inner: context.child("cp_open"),
                        pending: pending.clone(),
                    },
                    faults: faults.clone(),
                };
                let (store, _) = SnapshotStore::open(
                    storage,
                    parts.checkpoints.clone(),
                    SnapshotCodecConfig::from_profile(&profile),
                    profile.protocol().epoch(),
                )
                .await
                .unwrap();
                let store = store.store(first).await.unwrap();

                // Sync the first copy of the replacement checkpoint, then fail the second copy's
                // write so the older copy still holds the previous checkpoint.
                pending.arm();
                let DeferredSync { release, blocked } = next_pending_sync(&pending);
                let swap_second = second.clone();
                let swap = context
                    .child("swap")
                    .spawn(move |_| async move { store.store(swap_second).await });
                blocked.await.unwrap();
                faults.arm();
                release.send(Ok(())).unwrap();
                assert!(matches!(
                    swap.await.unwrap(),
                    Err(SnapshotError::Storage(_))
                ));

                // A mirror write failure during recovery must fail before pruning any covered
                // journal section.
                let application = MockApplication::new();
                let mut failing = WriteFaultContext {
                    inner: context.child("recover_fail"),
                    faults: faults.clone(),
                };
                let err = Box::pin(recover(
                    &mut failing,
                    observer_config(&committee, &prefix),
                    &application,
                ))
                .await
                .err()
                .expect("mirror write failure must abort recovery");
                assert!(matches!(err, OpenError::Checkpoint(_)));
                assert!(
                    !context.scan(&parts.journal).await.unwrap().is_empty(),
                    "covered journal sections must remain intact when mirroring fails"
                );

                // Once mirroring succeeds, recovery prunes covered sections and restores both
                // copies so flipping either copy on a later restart still recovers the replacement.
                faults.disarm();
                let mut stores = context.child("recover");
                let recovered = Box::pin(recover(
                    &mut stores,
                    observer_config(&committee, &prefix),
                    &application,
                ))
                .await
                .unwrap();
                assert_eq!(
                    recovered.core.machine().checkpoint_cut(),
                    Some(second.clone())
                );
                assert!(context.scan(&parts.journal).await.unwrap().is_empty());
                drop(recovered);

                flip_byte(&context, &parts.checkpoints, damaged).await;
                let mut stores = context.child("reopen");
                let recovered = Box::pin(recover(
                    &mut stores,
                    observer_config(&committee, &prefix),
                    &application,
                ))
                .await
                .unwrap();
                assert_eq!(recovered.core.machine().checkpoint_cut(), Some(second));
            });
        }
    }

    #[test]
    fn recovery_fails_closed_when_surviving_copy_flips_after_interrupted_mirror() {
        DeterministicRunner::default().start(|context| async move {
            let committee = Committee::<FnDsa>::builder(93, 6).build();
            let (first, second) = snapshot_pair(&committee);
            let prefix = "interrupted_flip";
            let parts = partitions(prefix);
            let config = observer_config(&committee, prefix);

            let (store, _) = SnapshotStore::open(
                context.child("write"),
                parts.checkpoints.clone(),
                SnapshotCodecConfig::from_profile(&config.profile),
                config.profile.protocol().epoch(),
            )
            .await
            .unwrap();
            let store = store.store(first).await.unwrap();
            drop(store.store(second).await.unwrap());

            // Corrupt one copy and abort recovery before the mirror write completes, leaving the
            // damaged copy reduced to an invalid stub on disk.
            flip_byte(&context, &parts.checkpoints, b"left").await;
            let faults = WriteFaults::default();
            faults.arm();
            let application = MockApplication::new();
            let mut failing = WriteFaultContext {
                inner: context.child("recover_fail"),
                faults,
            };
            let err = Box::pin(recover(
                &mut failing,
                observer_config(&committee, prefix),
                &application,
            ))
            .await
            .err()
            .expect("armed write fault must abort recovery mirror");
            assert!(matches!(err, OpenError::Checkpoint(_)));

            // A subsequent flip in the surviving copy must fail closed with corruption instead of
            // falling back to a fresh start.
            flip_byte(&context, &parts.checkpoints, b"right").await;
            let mut stores = context.child("reopen");
            let err = Box::pin(recover(
                &mut stores,
                observer_config(&committee, prefix),
                &application,
            ))
            .await
            .err()
            .expect("corrupting both copies must fail closed");
            assert!(matches!(
                err,
                OpenError::Checkpoint(SnapshotError::Storage(MetadataError::Corruption(_)))
            ));
        });
    }

    #[test_traced]
    fn empty_stores_start_fresh_without_custody_checks() {
        DeterministicRunner::default().start(|context| async move {
            let committee = Committee::<FnDsa>::builder(79, 6).build();
            let application = MockApplication::new();
            let mut store_context: DeterministicContext = context.child("stores");
            let recovered = Box::pin(recover(
                &mut store_context,
                observer_config(&committee, "fresh"),
                &application,
            ))
            .await
            .unwrap();

            assert_eq!(recovered.replayed, None);
            assert!(!recovered.core.machine().inspect().is_recovering());
            assert_eq!(recovered.journal.section(), 0);
            assert!(application.log().lock().verifications.is_empty());
        });
    }

    #[test]
    fn journal_sizing_covers_every_machine_batch() {
        let committee = Committee::<FnDsa>::builder(79, 6).build();
        let profile = observer(&committee);
        let page_cache = CacheRef::new(paged::page_size(4_096), NZUsize!(8));
        let journal = JournalConfig::from_profile(&profile, "journal".into(), page_cache);
        let event_bytes = DomainEventCodecConfig::from_profile(&profile).max_encoded_size();

        assert_eq!(journal.max_events_per_record.get(), MAX_BATCH_EVENTS);
        assert!(journal.max_record_bytes.get() >= MAX_BATCH_BYTES.max(event_bytes) + 128);
    }

    #[test_traced]
    fn recovered_payload_verification_is_bounded_and_unordered() {
        DeterministicRunner::timed(Duration::from_secs(1)).start(|context| async move {
            // An empty set verifies without any application call.
            let application = MockApplication::<FnDsa>::new();
            verify_recovered_payloads(&application, Vec::new(), NZUsize!(2))
                .await
                .unwrap();
            let log = application.log();
            assert!(log.lock().verifications.is_empty());

            // With a bound of two, the third verification starts only once another finishes, in
            // any order.
            let mut gates = application.gate_verifications(3);
            let payload_context = Context::new(
                Epoch::new(1),
                ChainId::new(0),
                Height::new(1),
                Sha256::hash(&[b"parent"]),
            )
            .unwrap();
            let requirements = (0u8..3)
                .map(|index| (payload_context, Sha256::hash(&[&[index]])))
                .collect();
            let check = context
                .child("bounded_recovery_verification")
                .spawn(move |_| async move {
                    verify_recovered_payloads(&application, requirements, NZUsize!(2)).await
                });

            gates[0].wait_started().await;
            gates[1].wait_started().await;
            assert_eq!(log.lock().verifications.len(), 2);
            gates[1].release();
            gates[2].wait_started().await;
            assert_eq!(log.lock().verifications.len(), 3);
            gates[0].release();
            gates[2].release();
            check.await.unwrap().unwrap();
        });
    }

    #[test_traced]
    fn recovered_payload_verification_fails_closed() {
        DeterministicRunner::default().start(|context| async move {
            let payload_context = Context::new(
                Epoch::new(1),
                ChainId::new(0),
                Height::new(1),
                Sha256::hash(&[b"parent"]),
            )
            .unwrap();
            let commitment = Sha256::hash(&[b"payload"]);

            // A rejected or dropped verdict fails recovery.
            for result in [Some(false), None] {
                let application: MockApplication =
                    MockApplication::builder().verify_result(result).build();
                let failure = verify_recovered_payloads(
                    &application,
                    vec![(payload_context, commitment)],
                    NZUsize!(8),
                )
                .await
                .expect_err("recovery must fail without application verification");
                assert!(matches!(failure, OpenError::RecoveredPayloadUnverified));
            }

            // A failing verdict ends recovery while a sibling verification is still pending.
            for result in [Some(false), None] {
                let application: MockApplication =
                    MockApplication::builder().verify_result(result).build();
                let mut pending = application.gate_verification();
                let check = context
                    .child("recovery_verification")
                    .spawn(move |_| async move {
                        verify_recovered_payloads(
                            &application,
                            vec![
                                (payload_context, commitment),
                                (payload_context, Sha256::hash(&[b"other payload"])),
                            ],
                            NZUsize!(2),
                        )
                        .await
                    });
                pending.wait_started().await;
                let failure = select! {
                    result = check => result
                        .expect("recovery verification task must run")
                        .expect_err("one terminal sibling must fail payload verification"),
                    () = context.sleep(Duration::from_millis(100)) => {
                        panic!("a pending sibling must not hide a terminal verdict");
                    },
                };
                assert!(matches!(failure, OpenError::RecoveredPayloadUnverified));
            }
        });
    }
}

#[cfg(test)]
mod carry_tests;
