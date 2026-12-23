use super::*;
use crate::{
    multimmit::{
        Config as EngineConfig, Engine, OpenError,
        epoch::seal::{AuthorityRecord, SealState, authority_partition, frozen_digest},
        machine::{
            BatchId, Change, Cursor, DomainEvent, DurableEffect, EffectId, Generation, PersistJob,
            SignRequest,
        },
        mocks::{MockApplication, keys},
        scheme::{Error as SchemeError, Generic, Scheme, wots_c as refreshed},
        storage::{JournalConfig, SafetyJournal, partitions},
        types::Artifact,
    },
    wots_c::{
        Actor as ForestActor, Authority, Catalog, Config as ForestConfig, Initial,
        Protocol as ForestProtocol,
    },
};
use commonware_codec::Decode;
use commonware_cryptography::{Signer as _, ed25519};
use commonware_cryptography_crc::Crc32;
use commonware_cryptography_wots_c::TreeLayout;
use commonware_macros::select;
use commonware_p2p::utils::mocks::NoopBlocker;
use commonware_runtime::{
    Blob as _, Storage as _, WriteOptions,
    mocks::{RecordingContext, WriteFaultContext, WriteFaults},
};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{NZU32, sequence::Unit};
use std::num::NonZeroUsize;

fn page_cache() -> CacheRef {
    CacheRef::new(paged::page_size(4_096), NZUsize!(8))
}

const fn default_limits() -> SealLimits {
    SealLimits::new(NZUsize!(16), NZUsize!(64), NZUsize!(64 * 1024))
}

pub(super) fn seal_config<'a, S: Scheme>(
    prefix: &'a str,
    protocol: &'a Protocol<D>,
    scheme: &'a Generic<S>,
) -> SealConfig<'a, Sha256, S> {
    SealConfig {
        prefix,
        protocol,
        scheme,
        tuning: Tuning::default(),
        page_cache: page_cache(),
        max_choices: NZUsize!(8),
        max_bytes: NZUsize!(64 * 1024),
    }
}

fn ordinary_committee<S: Fixture>(
    epoch: u64,
    participants: u32,
    producers: Vec<Participant>,
) -> Committee<S> {
    let mut c = Committee::<S>::builder(epoch, participants)
        .producers(producers)
        .limits(PathLimits::new(0, 0).with_pipeline_window(4).unwrap())
        .build();
    let genesis = c.config.genesis().clone();
    let parameters = c
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<S, D>(NonZeroU64::new(5).unwrap())
        .unwrap();
    configure(
        &mut c,
        Protocol::from_parameters(Arc::new(parameters), genesis).unwrap(),
    );
    c
}

/// Closes ordinary committee `c` with `frozen` as the frozen prefix.
fn close_ordinary_at_tips<S: Fixture>(
    c: &Committee<S>,
    frozen: Vec<BlockRef<D>>,
) -> Arc<Candidate<D>> {
    let genesis = c.config.genesis();
    let block = LeaderBlock::closing::<Sha256>(
        Round::new(c.config.epoch(), View::new(5)),
        genesis.vqc(),
        c.codec().successor.then_some(genesis.vqc()),
        TipRecord::at_tips(genesis_history::<Sha256>(genesis), frozen).unwrap(),
        c.codec(),
    )
    .unwrap();
    let q = quorum(c, block, &vec![empty_report(c); c.codec().view_quorum()]);
    Candidate::verify::<Sha256, _>(&c.config, &c.verifier, &q, &mut test_rng(), &Sequential)
        .unwrap()
        .finish()
        .unwrap()
}

fn adopt_successor<S: Fixture>(
    c: &mut Committee<S>,
    sources: &[Option<ChainId>],
    ending: Arc<Candidate<D>>,
) -> (Protocol<D>, Protocol<D>) {
    adopt_successor_with_prior(c, sources, PriorParticipation::ImmediatePredecessor, ending)
}

/// Opens and adopts `c`'s successor from `ending`, returning the opening and active protocols.
fn adopt_successor_with_prior<S: Fixture>(
    c: &mut Committee<S>,
    sources: &[Option<ChainId>],
    prior: PriorParticipation,
    ending: Arc<Candidate<D>>,
) -> (Protocol<D>, Protocol<D>) {
    let opening = c
        .config
        .clone()
        .open_successor(sources, prior, &[ending], |_| true)
        .unwrap();
    configure(c, opening.clone());
    let proof = quorum(c, leader(c, 1), &[]);
    let selected =
        Selected::verify::<Sha256, _>(&c.config, &c.verifier, &proof, &mut test_rng(), &Sequential)
            .unwrap();
    let active = opening.clone().adopt(&selected).unwrap();
    configure(c, active.clone());
    (opening, active)
}

/// Appends `changes` to member `me`'s safety journal under `prefix` and returns the cursor
/// after the last one.
pub(super) async fn write_journal_changes<S: Fixture>(
    context: &deterministic::Context,
    prefix: &str,
    committee: &Committee<S>,
    me: usize,
    changes: Vec<Change<S, D>>,
) -> Cursor {
    write_changes(context, prefix, &committee.config, me, changes).await
}

async fn write_changes<S: Scheme>(
    context: &deterministic::Context,
    prefix: &str,
    protocol: &Protocol<D>,
    me: usize,
    changes: Vec<Change<S, D>>,
) -> Cursor {
    let profile = Profile::new::<S>(
        protocol.clone(),
        Role::Validator(Participant::from_usize(me)),
        Tuning::default(),
    )
    .unwrap();
    let cfg = JournalConfig::from_profile(&profile, partitions(prefix).journal, page_cache());
    let mut replay = SafetyJournal::<_, S, D>::open(context.child("jopen"), cfg, Cursor::zero())
        .await
        .unwrap();
    let mut cursor = Cursor::zero();
    while let Some(rec) = replay.next().await.unwrap() {
        cursor = rec.end_cursor();
    }
    let mut journal = replay.finish().unwrap();
    let epoch = protocol.epoch();
    for (idx, change) in changes.into_iter().enumerate() {
        let next = Cursor::new(cursor.get() + 1);
        let event = DomainEvent::new(epoch, next, change);
        let job = PersistJob::new(
            BatchId::new(next.get()),
            Generation::new((idx as u64) + 1),
            cursor,
            vec![event],
            true,
        );
        let (next_journal, completion, sync) = journal.start_persist(&job).await.unwrap();
        sync.await.unwrap();
        cursor = completion.cursor();
        journal = next_journal;
    }
    cursor
}

type TestConfig<S> = EngineConfig<
    Sha256,
    S,
    MockApplication<S>,
    MockApplication<S>,
    RecordingReporter<S, D>,
    Sequential,
    Sequential,
    NoopBlocker<ed25519::PublicKey>,
>;

fn engine_config<S: Fixture>(
    committee: &Committee<S>,
    me: Option<usize>,
    protocol: Protocol<D>,
    prefix: &str,
) -> TestConfig<S> {
    let app = MockApplication::new();
    EngineConfig {
        scheme: me.map_or_else(
            || committee.verifier.clone(),
            |i| committee.signers[i].clone(),
        ),
        protocol,
        tuning: Tuning::default(),
        automaton: app.clone(),
        relay: app,
        reporter: RecordingReporter::default(),
        strategy: Sequential,
        critical_strategy: Sequential,
        blocker: NoopBlocker::default(),
        partition_prefix: prefix.to_owned(),
        page_cache: page_cache(),
        mailbox_size: NZUsize!(32),
    }
}

/// Writes `value_bytes` as a checksummed metadata record at `version` into both blobs of
/// `partition`.
async fn write_raw_metadata_blob(
    context: &deterministic::Context,
    partition: &str,
    version: u64,
    value_bytes: &[u8],
) {
    let mut payload = Vec::with_capacity(8 + value_bytes.len() + 4);
    payload.extend_from_slice(&version.to_be_bytes());
    payload.extend_from_slice(value_bytes);
    let checksum = Crc32::checksum(&payload);
    payload.extend_from_slice(&checksum.to_be_bytes());
    for name in [b"left".as_slice(), b"right".as_slice()] {
        let (blob, _) = context.open(partition, name).await.unwrap();
        blob.resize(0).await.unwrap();
        blob.write_at(0, payload.clone(), WriteOptions::SYNC)
            .await
            .unwrap();
    }
}

/// After a durable import, a restart restores the transfer without predecessor data or another
/// `Protocol::import` call. A brand-new validator needs no prior key or import.
#[test]
fn crash_restart_after_import_hydrates_without_predecessor_access() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let ending = close_empty_ordinary(&old);
        let h1 = old.transaction_header(ChainId::new(0), digest(b"carry", 1));
        let signed_h1 = old.signers[0].sign_transaction_block(h1.clone()).unwrap();

        // Validator 0 produces and signs h1, and validator 1 DA-votes for it.
        seal::bind::<_, Sha256, _>(
            context.child("b0"),
            "old0",
            old.config.clone(),
            &old.signers[0],
            bind_limits(&old.config, &old.signers[0]),
        )
        .await
        .unwrap();
        write_journal_changes(
            &context,
            "old0",
            &old,
            0,
            vec![
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(1)),
                    effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                        h1.clone(),
                    ))),
                },
                Change::SignedArtifacts {
                    sign: EffectId::from_cursor(Cursor::new(1)),
                    publication: EffectId::from_cursor(Cursor::new(2)),
                    artifacts: Arc::from([Arc::new(Artifact::TransactionBlock(signed_h1.clone()))]),
                },
            ],
        )
        .await;
        seal::bind::<_, Sha256, _>(
            context.child("b1"),
            "old1",
            old.config.clone(),
            &old.signers[1],
            bind_limits(&old.config, &old.signers[1]),
        )
        .await
        .unwrap();
        write_journal_changes(
            &context,
            "old1",
            &old,
            1,
            vec![Change::OutboxQueued {
                id: EffectId::from_cursor(Cursor::new(1)),
                effect: Box::new(DurableEffect::sign(SignRequest::DaVote(Arc::new(
                    signed_h1.clone(),
                )))),
            }],
        )
        .await;

        // Seal both validators. Sealing validator 1's partition under validator 0's slot fails.
        let seal0 = seal::<_, Sha256, _>(
            context.child("s0"),
            seal_config("old0", &old.config, &old.signers[0]),
            &ending,
        )
        .await
        .unwrap();
        assert!(matches!(
            seal_for(
                context.child("wrong_slot"),
                seal_config("old1", &old.config, &old.verifier),
                Some(&ending),
                Participant::new(0),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));
        let seal1 = seal_for(
            context.child("s1"),
            seal_config("old1", &old.config, &old.verifier),
            Some(&ending),
            Participant::new(1),
        )
        .await
        .unwrap();

        // Epoch 9 adds a 7th brand-new validator (index 6) and adopts epoch 8.
        let mut next = ordinary_committee::<Next>(9, 7, vec![Participant::new(0)]);
        let fresh = ordinary_committee::<Next>(1024, 7, vec![Participant::new(0)]);
        next.network_keys[6] = fresh.network_keys[6].clone();
        next.identities[6] = fresh.identities[6].clone();
        next.network_keys[..6].clone_from_slice(&old.network_keys);
        next.identities[..6].clone_from_slice(&old.identities);
        let base_next_params = next.config.parameters().clone();
        let prior_ep9 =
            PriorParticipation::with_returning(7, Epoch::new(8), [(Participant::new(6), None)])
                .unwrap();
        let (_opening, active) =
            adopt_successor_with_prior(&mut next, &[Some(ChainId::new(0))], prior_ep9, ending);
        let cp9 = Checkpoint::from_active(&active, &next.verifier).unwrap();
        let resumed = Protocol::resume(base_next_params, cp9).unwrap();

        // The first `Engine::open` of each returning validator persists its import atomically.
        let e0 = Engine::open(
            context.child("n0_first"),
            engine_config(
                &next,
                Some(0),
                active.clone().import(&seal0).unwrap(),
                "new0",
            ),
        )
        .await
        .unwrap();
        drop(e0);
        let e1 = Engine::open(
            context.child("n1_first"),
            engine_config(
                &next,
                Some(1),
                active.clone().import(&seal1).unwrap(),
                "new1",
            ),
        )
        .await
        .unwrap();
        drop(e1);

        // Remove all predecessor partitions so no predecessor data exists on restart.
        for prefix in ["old0", "old1"] {
            context
                .remove(&partitions(prefix).journal, None)
                .await
                .unwrap();
            context
                .remove(&authority_partition(prefix), None)
                .await
                .unwrap();
        }

        // Restart validator 0 from a trusted `Protocol::resume` and validator 1 from the adopted
        // protocol, neither with a candidate or an import.
        let e0_restart = Engine::open(
            context.child("n0_restart"),
            engine_config(&next, Some(0), resumed.clone(), "new0"),
        )
        .await
        .unwrap();
        drop(e0_restart);
        let e1_restart = Engine::open(
            context.child("n1_restart"),
            engine_config(&next, Some(1), active.clone(), "new1"),
        )
        .await
        .unwrap();
        drop(e1_restart);

        // Hydration keeps carried producer envelopes and enforces DA vote locks.
        let hydrated0 = seal::bind::<_, Sha256, _>(
            context.child("h0"),
            "new0",
            resumed,
            &next.signers[0],
            bind_limits(&active, &next.signers[0]),
        )
        .await
        .unwrap();
        let transferred0 = hydrated0
            .transfer_for(next.identities[0].as_ref())
            .unwrap()
            .expect("hydrated producer must have a transfer");
        let carried = h1.carry(next.config.epoch(), ChainId::new(0)).unwrap();
        assert_eq!(
            transferred0
                .produced
                .get(&(ChainId::new(0), Height::new(1))),
            Some(&(carried.clone(), signed_h1.encode()))
        );

        let hydrated1 = seal::bind::<_, Sha256, _>(
            context.child("h1"),
            "new1",
            active.clone(),
            &next.signers[1],
            bind_limits(&active, &next.signers[1]),
        )
        .await
        .unwrap();
        let profile1 = Profile::new::<Next>(
            hydrated1,
            Role::Validator(Participant::new(1)),
            Tuning::default(),
        )
        .unwrap();
        let state1 = ChainState::<Next, D>::new(&profile1);
        let conflict = carried.context().header(digest(b"evil", 1));
        assert!(state1.permits_vote::<Sha256>(&carried));
        assert!(!state1.permits_vote::<Sha256>(&conflict));

        // Fresh validator 6 (never in epoch 8) opens cleanly with no import and no old key.
        let _fresh = Engine::open(
            context.child("fresh6"),
            engine_config(&next, Some(6), active.clone(), "new6"),
        )
        .await
        .unwrap();

        // An observer also opens cleanly with no import and no key.
        let _obs = Engine::open(
            context.child("obs"),
            engine_config(&next, None, active, "new_obs"),
        )
        .await
        .unwrap();
    });
}

/// Keyless loading returns `None` for absent and open partitions and recovers a completed
/// export after its journal is deleted. A seal retry after completion writes no metadata.
#[test]
fn keyless_load_recovers_export_including_absence_and_deleted_journal() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let ending = close_empty_ordinary(&old);

        // An absent partition loads as `None` without creating any blobs.
        assert_eq!(
            Sealed::<D>::load(context.child("absent"), "never_seen", default_limits())
                .await
                .unwrap(),
            None
        );
        assert!(
            context
                .scan(&authority_partition("never_seen"))
                .await
                .is_err()
        );

        // An open partition loads as `None`.
        seal::bind::<_, Sha256, _>(
            context.child("bind"),
            "ep8",
            old.config.clone(),
            &old.signers[0],
            bind_limits(&old.config, &old.signers[0]),
        )
        .await
        .unwrap();
        assert_eq!(
            Sealed::<D>::load(context.child("open_load"), "ep8", default_limits())
                .await
                .unwrap(),
            None
        );

        // Journal one signed block and seal it.
        let h1 = old.transaction_header(ChainId::new(0), digest(b"block", 1));
        let signed_h1 = old.signers[0].sign_transaction_block(h1.clone()).unwrap();
        write_journal_changes(
            &context,
            "ep8",
            &old,
            0,
            vec![
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(1)),
                    effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(h1))),
                },
                Change::SignedArtifacts {
                    sign: EffectId::from_cursor(Cursor::new(1)),
                    publication: EffectId::from_cursor(Cursor::new(2)),
                    artifacts: Arc::from([Arc::new(Artifact::TransactionBlock(signed_h1.clone()))]),
                },
            ],
        )
        .await;

        let exported = seal::<_, Sha256, _>(
            context.child("seal_once"),
            seal_config("ep8", &old.config, &old.signers[0]),
            &ending,
        )
        .await
        .unwrap();
        assert_eq!(
            exported.producers.as_slice(),
            &[Bytes::copy_from_slice(old.identities[0].as_ref())]
        );
        assert_eq!(exported.signed_blocks().count(), 1);

        // Delete the old safety journal completely.
        context
            .remove(&partitions("ep8").journal, None)
            .await
            .unwrap();

        // Keyless recovery succeeds without the old key, protocol, or journal.
        let loaded = Sealed::<D>::load(context.child("keyless"), "ep8", default_limits())
            .await
            .unwrap()
            .expect("completed seal must have a persisted export");
        assert_eq!(loaded, exported);

        // Retrying the completed seal succeeds without the journal and writes nothing.
        let (recording, recordings) = RecordingContext::new(context.child("retry"));
        let retried = seal::<_, Sha256, _>(
            recording,
            seal_config("ep8", &old.config, &old.signers[0]),
            &ending,
        )
        .await
        .unwrap();
        assert_eq!(retried, exported);
        assert!(recordings.snapshot().writes.is_empty());
    });
}

/// Sealing permanently fences the partition before completing lost producer signatures,
/// and recovers from a crash between Phase 1 (fenced) and Phase 2 (complete).
#[test]
fn two_phase_fencing_precedes_lost_signature_and_recovers_from_fenced_crash() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let ending = close_empty_ordinary(&old);
        let h1 = old.transaction_header(ChainId::new(0), digest(b"lost_sig", 1));

        // A proof from a different producer assignment must never authorize forgetting a choice.
        let other = ordinary_committee::<Old>(8, 6, vec![Participant::new(1)]);
        let unrelated = close_empty_ordinary(&other);
        assert!(matches!(
            seal::<_, Sha256, _>(
                context.child("foreign"),
                seal_config("lost_a", &old.config, &old.signers[0]),
                &unrelated,
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // Losing the signature requires a durable fence before signing again.
        seal::bind::<_, Sha256, _>(
            context.child("ba"),
            "lost_a",
            old.config.clone(),
            &old.signers[0],
            bind_limits(&old.config, &old.signers[0]),
        )
        .await
        .unwrap();
        write_journal_changes(
            &context,
            "lost_a",
            &old,
            0,
            vec![Change::OutboxQueued {
                id: EffectId::from_cursor(Cursor::new(1)),
                effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                    h1.clone(),
                ))),
            }],
        )
        .await;

        // A keyless seal cannot complete the lost signature.
        assert!(matches!(
            seal_for(
                context.child("missing_signer"),
                seal_config("lost_a", &old.config, &old.verifier),
                Some(&ending),
                Participant::new(0),
            )
            .await,
            Err(OpenError::SignerRequired)
        ));

        // Sealing with the signer fences and then commits the export, so it makes at least two
        // durable writes. The exported envelope verifies as h1.
        let (rec_ctx, recordings) = RecordingContext::new(context.child("seal_a"));
        let sealed_a = seal::<_, Sha256, _>(
            rec_ctx,
            seal_config("lost_a", &old.config, &old.signers[0]),
            &ending,
        )
        .await
        .unwrap();
        assert!(recordings.snapshot().writes.len() >= 2);
        let mut index = Epochs::<Sha256>::default();
        index
            .register(old.config.clone(), old.verifier.clone())
            .unwrap();
        let env = sealed_a.signed_blocks().next().unwrap().clone();
        assert_eq!(
            index.ordinary(env, &mut test_rng(), &Sequential).unwrap(),
            h1
        );

        // Simulate a crash right after Phase 1, with the fenced record persisted and the
        // completed one not yet written.
        let cursor = write_journal_changes(
            &context,
            "lost_b",
            &old,
            0,
            vec![Change::OutboxQueued {
                id: EffectId::from_cursor(Cursor::new(1)),
                effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                    h1.clone(),
                ))),
            }],
        )
        .await;
        let store = Metadata::<_, Unit, AuthorityRecord<D>>::init(
            context.child("seed_fence"),
            metadata::Config {
                partition: authority_partition("lost_b"),
                codec_config: default_limits(),
            },
        )
        .await
        .unwrap();
        let binding = old
            .config
            .authority_binding::<Sha256, _>(&old.signers[0])
            .unwrap();
        let frozen = frozen_digest::<Sha256>(&ending);
        let fenced_store = store
            .put_sync(
                Unit,
                AuthorityRecord {
                    owner: binding.owner,
                    checkpoint: binding.checkpoint,
                    seal: SealState::Fenced {
                        imported: None,
                        cursor,
                        frozen,
                    },
                },
            )
            .await
            .unwrap();

        drop(fenced_store);

        // While fenced, reopening for live signing fails closed with `OpenError::Sealed`.
        let reopen = seal::bind::<_, Sha256, _>(
            context.child("reopen_fenced"),
            "lost_b",
            old.config.clone(),
            &old.signers[0],
            bind_limits(&old.config, &old.signers[0]),
        )
        .await;
        assert!(
            matches!(reopen, Err(OpenError::Sealed)),
            "reopening a fenced partition must fail with Sealed, got {reopen:?}"
        );

        // Keyless loading returns `None` until Phase 2 commits the export.
        assert_eq!(
            Sealed::<D>::load(context.child("load_fenced"), "lost_b", default_limits())
                .await
                .unwrap(),
            None
        );

        // Retrying the seal with a different frozen prefix fails closed.
        let other_ending = close_ordinary_at_tips(&old, vec![h1.block_ref::<Sha256>()]);
        assert!(matches!(
            seal::<_, Sha256, _>(
                context.child("wrong_frozen"),
                seal_config("lost_b", &old.config, &old.signers[0]),
                &other_ending,
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // Retrying the seal with the matching transition completes Phase 2.
        let completed = seal::<_, Sha256, _>(
            context.child("finish_b"),
            seal_config("lost_b", &old.config, &old.signers[0]),
            &ending,
        )
        .await
        .unwrap();
        assert_eq!(
            Sealed::<D>::load(context.child("load_done"), "lost_b", default_limits())
                .await
                .unwrap(),
            Some(completed)
        );
    });
}

/// A successor partition bound while opening can close and seal directly. The seal binds the
/// adoption atomically and refuses every later reopen.
#[test]
fn closure_before_adoption_seals_and_permanently_fences() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let ending8 = close_empty_ordinary(&old);
        let seal8 = seal::<_, Sha256, _>(
            context.child("s8"),
            seal_config("cb8", &old.config, &old.signers[0]),
            &ending8,
        )
        .await
        .unwrap();

        let mut next = ordinary_committee::<Next>(9, 6, vec![Participant::new(0)]);
        next.network_keys.clone_from(&old.network_keys);
        next.identities.clone_from(&old.identities);
        let (opening, active) = adopt_successor(&mut next, &[Some(ChainId::new(0))], ending8);
        let ending9 = close_empty_ordinary(&next);

        // Bind epoch 9 while still opening, with no checkpoint and no import yet.
        seal::bind::<_, Sha256, _>(
            context.child("open9"),
            "cb9",
            opening.clone(),
            &next.signers[0],
            bind_limits(&opening, &next.signers[0]),
        )
        .await
        .unwrap();

        // Close before adoption by sealing epoch 9 directly with the adopted protocol and `seal8`.
        let seal9 = seal::<_, Sha256, _>(
            context.child("seal9"),
            seal_config(
                "cb9",
                &active.clone().import(&seal8).unwrap(),
                &next.signers[0],
            ),
            &ending9,
        )
        .await
        .unwrap();

        // The sealed partition refuses reopening and loads its export.
        assert_eq!(seal9.epoch(), Epoch::new(9));
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("reopen9"),
                "cb9",
                active.clone(),
                &next.signers[0],
                bind_limits(&active, &next.signers[0]),
            )
            .await,
            Err(OpenError::Sealed)
        ));
        assert_eq!(
            Sealed::<D>::load(context.child("load9"), "cb9", default_limits())
                .await
                .unwrap(),
            Some(seal9)
        );
    });
}

/// Each original envelope survives slot changes, key rotations, and export retries.
#[test]
fn two_rotations_preserve_original_signatures_and_handle_envelope_retries() {
    deterministic::Runner::default().start(|context| async move {
        // Epoch 8: producers [P0, P1].
        let ep8 = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
        let end8 = close_empty_ordinary(&ep8);
        let h1 = ep8.transaction_header(ChainId::new(0), digest(b"orig_ep8", 1));
        let s1 = ep8.signers[0].sign_transaction_block(h1.clone()).unwrap();
        let s1_bytes = s1.encode();

        seal::bind::<_, Sha256, _>(
            context.child("b8"),
            "rot8",
            ep8.config.clone(),
            &ep8.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        write_journal_changes(
            &context,
            "rot8",
            &ep8,
            0,
            vec![
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(1)),
                    effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                        h1.clone(),
                    ))),
                },
                Change::SignedArtifacts {
                    sign: EffectId::from_cursor(Cursor::new(1)),
                    publication: EffectId::from_cursor(Cursor::new(2)),
                    artifacts: Arc::from([Arc::new(Artifact::TransactionBlock(s1))]),
                },
            ],
        )
        .await;

        // The epoch 8 seal holds P0's original envelope for h1.
        let seal8 = seal::<_, Sha256, _>(
            context.child("s8"),
            seal_config("rot8", &ep8.config, &ep8.signers[0]),
            &end8,
        )
        .await
        .unwrap();
        assert_eq!(seal8.signed_blocks().collect::<Vec<_>>(), vec![&s1_bytes]);

        // In epoch 9, P0 moves from slot 0 to slot 1 and P1 takes slot 0.
        let mut ep9 =
            ordinary_committee::<Next>(9, 6, vec![Participant::new(1), Participant::new(0)]);
        ep9.network_keys.clone_from(&ep8.network_keys);
        ep9.identities.clone_from(&ep8.identities);
        let (_open9, active9) = adopt_successor(
            &mut ep9,
            &[Some(ChainId::new(1)), Some(ChainId::new(0))],
            end8,
        );
        let end9 = close_empty_ordinary(&ep9);

        // Bind epoch 9 with seal8, then journal carried h1, re-signed under epoch 9, and native h2.
        seal::bind::<_, Sha256, _>(
            context.child("b9"),
            "rot9",
            active9.clone().import(&seal8).unwrap(),
            &ep9.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        let h1_ep9 = h1.carry(Epoch::new(9), ChainId::new(1)).unwrap();
        let s1_ep9 = ep9.signers[0]
            .sign_transaction_block(h1_ep9.clone())
            .unwrap();
        let h2 = TransactionBlockHeader::new(
            Epoch::new(9),
            ChainId::new(1),
            Height::new(2),
            h1_ep9.digest::<Sha256>(),
            digest(b"orig_ep9", 2),
        )
        .unwrap();
        let s2_first = ep9.signers[0].sign_transaction_block(h2.clone()).unwrap();
        let s2_first_bytes = s2_first.encode();

        write_journal_changes(
            &context,
            "rot9",
            &ep9,
            0,
            vec![
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(1)),
                    effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                        h1_ep9.clone(),
                    ))),
                },
                Change::SignedArtifacts {
                    sign: EffectId::from_cursor(Cursor::new(1)),
                    publication: EffectId::from_cursor(Cursor::new(2)),
                    artifacts: Arc::from([Arc::new(Artifact::TransactionBlock(s1_ep9))]),
                },
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(3)),
                    effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                        h2.clone(),
                    ))),
                },
                Change::SignedArtifacts {
                    sign: EffectId::from_cursor(Cursor::new(3)),
                    publication: EffectId::from_cursor(Cursor::new(4)),
                    artifacts: Arc::from([Arc::new(Artifact::TransactionBlock(s2_first))]),
                },
            ],
        )
        .await;

        // Sealing reads the import from the epoch 9 record, so the export keeps h1's original
        // epoch 8 envelope. A retry returns the same export.
        let seal9 = seal::<_, Sha256, _>(
            context.child("s9"),
            seal_config("rot9", &active9, &ep9.signers[0]),
            &end9,
        )
        .await
        .unwrap();
        assert_eq!(
            seal9.signed_blocks().collect::<Vec<_>>(),
            vec![&s1_bytes, &s2_first_bytes]
        );

        let retried = seal::<_, Sha256, _>(
            context.child("retry9"),
            seal_config("rot9", &active9, &ep9.signers[0]),
            &end9,
        )
        .await
        .unwrap();
        assert_eq!(retried, seal9);

        // In epoch 10, P2 replaces P1 at slot 0 and P0 stays at slot 1. Both original envelopes
        // carry through.
        let mut ep10 =
            ordinary_committee::<Old>(10, 6, vec![Participant::new(2), Participant::new(0)]);
        ep10.network_keys.clone_from(&ep8.network_keys);
        ep10.identities.clone_from(&ep8.identities);
        let (_open10, active10) = adopt_successor(&mut ep10, &[None, Some(ChainId::new(1))], end9);
        let end10 = close_empty_ordinary(&ep10);
        let seal10 = seal::<_, Sha256, _>(
            context.child("s10"),
            seal_config(
                "rot10",
                &active10.clone().import(&seal9).unwrap(),
                &ep10.signers[0],
            ),
            &end10,
        )
        .await
        .unwrap();
        assert_eq!(
            seal10.signed_blocks().collect::<Vec<_>>(),
            vec![&s1_bytes, &s2_first_bytes]
        );

        // Both carried envelopes verify under their original epochs with `Epochs::verify_carried`.
        let mut index = Epochs::<Sha256>::default();
        index.register(ep8.config, ep8.verifier).unwrap();
        index.register(ep9.config, ep9.verifier).unwrap();
        index.register(ep10.config, ep10.verifier).unwrap();
        let h1_ep10 = h1.carry(Epoch::new(10), ChainId::new(1)).unwrap();
        let h2_ep10 = h2.carry(Epoch::new(10), ChainId::new(1)).unwrap();
        index
            .verify_carried(&h1_ep10, s1_bytes, &mut test_rng(), &Sequential)
            .unwrap();
        index
            .verify_carried(&h2_ep10, s2_first_bytes, &mut test_rng(), &Sequential)
            .unwrap();
    });
}

/// The authority owner does not depend on losing candidates or proposal preference, and an
/// unchanged bind writes no metadata. Every conflicting bind fails closed.
#[test]
fn authority_conflicts_losing_set_independence_and_zero_redundant_writes() {
    deterministic::Runner::default().start(|context| async move {
        let old = committee::<Old>(8);
        let shorter = close(&old, 2);
        let longer = close(&old, 3);
        let seal8 = seal::<_, Sha256, _>(
            context.child("s8"),
            seal_config("conf8", &old.config, &old.signers[0]),
            &shorter,
        )
        .await
        .unwrap();

        let mut next = committee::<Next>(9);
        next.network_keys.clone_from(&old.network_keys);
        next.identities.clone_from(&old.identities);
        let sources = [Some(ChainId::new(0))];
        let open_short = next
            .config
            .clone()
            .open_successor(
                &sources,
                PriorParticipation::ImmediatePredecessor,
                std::slice::from_ref(&shorter),
                |_| true,
            )
            .unwrap();
        let open_both = next
            .config
            .clone()
            .open_successor(
                &sources,
                PriorParticipation::ImmediatePredecessor,
                &[longer.clone(), shorter.clone()],
                |_| true,
            )
            .unwrap();

        // The first opening bind writes the record.
        let (rec, writes) = RecordingContext::new(context.child("bind1"));
        let mut next_short = next.clone();
        configure(&mut next_short, open_short.clone());
        seal::bind::<_, Sha256, _>(
            rec,
            "conf9",
            open_short.clone(),
            &next_short.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        assert!(!writes.snapshot().writes.is_empty());

        // Rebinding with a different preferred candidate and a larger candidate set writes nothing.
        let (rec, writes) = RecordingContext::new(context.child("bind2"));
        let mut next_both = next.clone();
        configure(&mut next_both, open_both.clone());
        seal::bind::<_, Sha256, _>(
            rec,
            "conf9",
            open_both.clone(),
            &next_both.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        assert!(writes.snapshot().writes.is_empty());

        // A different validator on the same partition fails closed.
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("wrong_signer"),
                "conf9",
                open_both.clone(),
                &next_both.signers[1],
                default_limits(),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // Mapping chain 0 to a new producer (`[None]`) changes the owner and fails closed.
        let wrong_map = next
            .config
            .clone()
            .open_successor(
                &[None],
                PriorParticipation::ImmediatePredecessor,
                std::slice::from_ref(&longer),
                |_| true,
            )
            .unwrap();
        let mut next_wrong = next.clone();
        configure(&mut next_wrong, wrong_map.clone());
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("wrong_map"),
                "conf9",
                wrong_map,
                &next_wrong.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // Adopting `longer` without the expected import fails closed and leaves storage unchanged.
        let proof_long = quorum(&next_both, leader(&next_both, 1), &[]);
        let sel_long = Selected::verify::<Sha256, _>(
            &next_both.config,
            &next_both.verifier,
            &proof_long,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        let active_long = open_both.clone().adopt(&sel_long).unwrap();
        let mut next_active = next.clone();
        configure(&mut next_active, active_long.clone());
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("missing_transfer"),
                "conf9",
                active_long.clone(),
                &next_active.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // Adopting `longer` with a valid import succeeds, and rebinding without the import writes
        // nothing.
        seal::bind::<_, Sha256, _>(
            context.child("adopt_ok"),
            "conf9",
            active_long.clone().import(&seal8).unwrap(),
            &next_active.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        let (rec, writes) = RecordingContext::new(context.child("adopt_retry"));
        seal::bind::<_, Sha256, _>(
            rec,
            "conf9",
            active_long.clone(),
            &next_active.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        assert!(writes.snapshot().writes.is_empty());

        // Rolling back to opening after adoption fails closed.
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("rollback"),
                "conf9",
                open_both,
                &next_both.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // Adopting `shorter` after binding `longer` fails closed.
        let proof_short = quorum(&next_short, leader(&next_short, 1), &[]);
        let sel_short = Selected::verify::<Sha256, _>(
            &next_short.config,
            &next_short.verifier,
            &proof_short,
            &mut test_rng(),
            &Sequential,
        )
        .unwrap();
        let active_short = open_short.adopt(&sel_short).unwrap();
        let mut next_short_active = next.clone();
        configure(&mut next_short_active, active_short.clone());
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("mismatch_sel"),
                "conf9",
                active_short,
                &next_short_active.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));
    });
}

/// Sealing without a closing candidate drops imported choices at or below the inherited floor.
#[test]
fn sealing_without_a_closing_proof_trims_imported_choices_at_the_inherited_floor() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let mut next = ordinary_committee::<Next>(9, 6, vec![Participant::new(0)]);
        next.network_keys.clone_from(&old.network_keys);
        next.identities.clone_from(&old.identities);
        let chain = ChainId::new(0);
        let first = old
            .transaction_header(chain, digest(b"first", 1))
            .block_ref::<Sha256>();
        let ending = close_ordinary_at_tips(&old, vec![first]);
        let (_, active) = adopt_successor(&mut next, &[Some(chain)], ending);

        // Import one choice at the inherited tip height and one above it. A one-choice budget
        // fits only the choice above the floor.
        let outstanding = ((chain, Height::new(2)), digest(b"second", 2));
        let export = Sealed {
            producers: vec![Bytes::copy_from_slice(old.identities[0].as_ref())],
            transfer: seal::Transfer {
                epoch: old.config.epoch(),
                signer: Bytes::copy_from_slice(old.identities[1].as_ref()),
                choices: BTreeMap::from([((chain, first.height()), first.digest()), outstanding]),
                produced: BTreeMap::new(),
            },
        };
        let imported = active.import(&export).unwrap();
        let mut config = seal_config("offline", &imported, &next.verifier);
        config.max_choices = NZUsize!(1);
        let sealed = seal_for(context, config, None, Participant::new(1))
            .await
            .unwrap();
        assert_eq!(sealed.transfer.choices, BTreeMap::from([outstanding]));
    });
}

/// A transfer over the successor's carry budget fails to open without persisting anything. A
/// retry with a larger budget keeps every lock.
#[test]
fn a_small_successor_budget_rejects_the_transfer_without_losing_any_lock() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let mut next = ordinary_committee::<Next>(9, 6, vec![Participant::new(0)]);
        next.network_keys.clone_from(&old.network_keys);
        next.identities.clone_from(&old.identities);
        let chain = ChainId::new(0);
        let (_, active) = adopt_successor(&mut next, &[Some(chain)], close_empty_ordinary(&old));
        let export = Sealed {
            producers: vec![Bytes::copy_from_slice(old.identities[0].as_ref())],
            transfer: seal::Transfer {
                epoch: old.config.epoch(),
                signer: Bytes::copy_from_slice(old.identities[1].as_ref()),
                choices: (1..=3)
                    .map(|i| ((chain, Height::new(i)), digest(b"lock", i)))
                    .collect(),
                produced: BTreeMap::new(),
            },
        };
        let imported = active.clone().import(&export).unwrap();
        let mut small = engine_config(&next, Some(1), imported.clone(), "rejoin");
        small.tuning.carry_horizon = Some(NZUsize!(1));
        assert!(matches!(
            Engine::open(context.child("small"), small).await,
            Err(OpenError::TransferLimit)
        ));

        // Failure leaves no partial transfer that could authorize a restart.
        let bare = engine_config(&next, Some(1), active.clone(), "rejoin");
        assert!(matches!(
            Engine::open(context.child("bare"), bare).await,
            Err(OpenError::InvalidArtifact)
        ));

        // A larger carry horizon accepts the transfer, and a restart restores every lock.
        let mut adequate = engine_config(&next, Some(1), imported, "rejoin");
        adequate.tuning.carry_horizon = Some(NZUsize!(3));
        drop(
            Engine::open(context.child("retry"), adequate)
                .await
                .unwrap(),
        );
        let restored = seal::bind::<_, Sha256, _>(
            context.child("restart"),
            "rejoin",
            active.clone(),
            &next.signers[1],
            bind_limits(&active, &next.signers[1]),
        )
        .await
        .unwrap();
        assert_eq!(
            restored.imported().unwrap().choices,
            export.transfer.choices
        );
    });
}

/// A conflicting second import, a seal with the wrong producer roster, and a journal without an
/// authority record are all rejected.
#[test]
fn conflicting_imports_and_unbound_journals_are_rejected() {
    deterministic::Runner::default().start(|context| async move {
        let ord8 = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let end_ord8 = close_empty_ordinary(&ord8);
        let mut ord9 = ordinary_committee::<Next>(9, 6, vec![Participant::new(0)]);
        ord9.network_keys.clone_from(&ord8.network_keys);
        ord9.identities.clone_from(&ord8.identities);
        let (_o9, a9) = adopt_successor(&mut ord9, &[Some(ChainId::new(0))], end_ord8);
        let s_a = Sealed {
            producers: vec![Bytes::copy_from_slice(ord8.identities[0].as_ref())],
            transfer: seal::Transfer {
                epoch: Epoch::new(8),
                signer: Bytes::copy_from_slice(ord8.identities[0].as_ref()),
                choices: BTreeMap::from([((ChainId::new(0), Height::new(1)), digest(b"a", 1))]),
                produced: BTreeMap::new(),
            },
        };
        let mut s_b = s_a.clone();
        s_b.transfer
            .choices
            .insert((ChainId::new(0), Height::new(1)), digest(b"b", 2));

        // Binding one import and then a conflicting one fails closed.
        seal::bind::<_, Sha256, _>(
            context.child("imp_a"),
            "imp9",
            a9.clone().import(&s_a).unwrap(),
            &ord9.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("imp_b"),
                "imp9",
                a9.clone().import(&s_b).unwrap(),
                &ord9.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));

        // `Protocol::import` rejects a seal whose producer roster names the wrong identity.
        let mut wrong_prod = s_a.clone();
        wrong_prod.producers = vec![Bytes::copy_from_slice(ord8.identities[1].as_ref())];
        assert!(a9.clone().import(&wrong_prod).is_err());

        // It also rejects a seal from this or a skipped epoch, one of an identity outside the
        // committee, and a second seal. Each could release a lock this validator still holds.
        for (epoch, signer) in [
            (9, ord8.identities[0].as_ref()),
            (7, ord8.identities[0].as_ref()),
            (8, b"outsider".as_slice()),
        ] {
            let mut foreign = s_a.clone();
            foreign.transfer.epoch = Epoch::new(epoch);
            foreign.transfer.signer = Bytes::copy_from_slice(signer);
            assert_eq!(a9.clone().import(&foreign), Err(Error::Configuration));
        }
        let imported = a9.import(&s_a).unwrap();
        assert_eq!(imported.import(&s_a), Err(Error::Configuration));

        // Sealing a non-empty journal without an authority record fails closed.
        let h_orphan = ord8.transaction_header(ChainId::new(0), digest(b"orphan", 1));
        let s_orphan = ord8.signers[0].sign_transaction_block(h_orphan).unwrap();
        write_journal_changes(
            &context,
            "unbound_nonempty",
            &ord8,
            1,
            vec![Change::OutboxQueued {
                id: EffectId::from_cursor(Cursor::new(1)),
                effect: Box::new(DurableEffect::sign(SignRequest::DaVote(Arc::new(s_orphan)))),
            }],
        )
        .await;
        assert!(matches!(
            seal::<_, Sha256, _>(
                context.child("unbound_seal"),
                seal_config("unbound_nonempty", &ord8.config, &ord8.signers[1]),
                &close_empty_ordinary(&ord8),
            )
            .await,
            Err(OpenError::InvalidArtifact)
        ));
    });
}

/// Count and encoded-byte limits apply independently, both before storage and at decode.
#[test]
fn independent_count_and_byte_bounds_enforced_before_storage_and_at_decode() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0), Participant::new(1)]);
        let ending = close_empty_ordinary(&old);
        let h0 = old.transaction_header(ChainId::new(0), digest(b"b0", 1));
        let s0 = old.signers[0].sign_transaction_block(h0).unwrap();
        let h1 = old.transaction_header(ChainId::new(1), digest(b"b1", 1));
        let s1 = old.signers[1].sign_transaction_block(h1).unwrap();

        // Validator 2 journals DA votes on both chains.
        seal::bind::<_, Sha256, _>(
            context.child("b"),
            "bnd",
            old.config.clone(),
            &old.signers[2],
            default_limits(),
        )
        .await
        .unwrap();
        write_journal_changes(
            &context,
            "bnd",
            &old,
            2,
            vec![
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(1)),
                    effect: Box::new(DurableEffect::sign(SignRequest::DaVote(Arc::new(s0)))),
                },
                Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(2)),
                    effect: Box::new(DurableEffect::sign(SignRequest::DaVote(Arc::new(s1)))),
                },
            ],
        )
        .await;

        // A count limit below the two choices fails with `TransferLimit` before sealing, even with
        // a generous byte limit.
        assert!(matches!(
            seal::<_, Sha256, _>(
                context.child("too_few_choices"),
                SealConfig {
                    prefix: "bnd",
                    protocol: &old.config,
                    scheme: &old.signers[2],
                    tuning: Tuning::default(),
                    page_cache: page_cache(),
                    max_choices: NZUsize!(1),
                    max_bytes: NZUsize!(64 * 1024),
                },
                &ending,
            )
            .await,
            Err(OpenError::TransferLimit)
        ));

        // A 32-byte limit fails with `TransferLimit` before sealing, even with a generous count
        // limit.
        assert!(matches!(
            seal::<_, Sha256, _>(
                context.child("too_few_bytes"),
                SealConfig {
                    prefix: "bnd",
                    protocol: &old.config,
                    scheme: &old.signers[2],
                    tuning: Tuning::default(),
                    page_cache: page_cache(),
                    max_choices: NZUsize!(16),
                    max_bytes: NZUsize!(32),
                },
                &ending,
            )
            .await,
            Err(OpenError::TransferLimit)
        ));

        // A limit failure leaves the partition open, so a retry with sufficient limits succeeds.
        let sealed = seal::<_, Sha256, _>(
            context.child("ok"),
            SealConfig {
                prefix: "bnd",
                protocol: &old.config,
                scheme: &old.signers[2],
                tuning: Tuning::default(),
                page_cache: page_cache(),
                max_choices: NZUsize!(2),
                max_bytes: NZUsize!(4096),
            },
            &ending,
        )
        .await
        .unwrap();
        let encoded = sealed.encode();

        // Decode and load enforce producer count, choice count, and byte limits independently.
        let too_few_producers = SealLimits::new(NZUsize!(1), NZUsize!(16), NZUsize!(4096));
        let too_few_choices = SealLimits::new(NZUsize!(4), NZUsize!(1), NZUsize!(4096));
        let too_few_bytes = SealLimits::new(
            NZUsize!(4),
            NZUsize!(16),
            NonZeroUsize::new(encoded.len() - 1).unwrap(),
        );
        let exact = SealLimits::new(
            NZUsize!(2),
            NZUsize!(2),
            NonZeroUsize::new(encoded.len()).unwrap(),
        );

        assert!(Sealed::<D>::decode_cfg(encoded.clone(), &too_few_producers).is_err());
        assert!(Sealed::<D>::decode_cfg(encoded.clone(), &too_few_choices).is_err());
        assert!(Sealed::<D>::decode_cfg(encoded.clone(), &too_few_bytes).is_err());
        assert_eq!(Sealed::<D>::decode_cfg(encoded, &exact).unwrap(), sealed);

        assert!(matches!(
            Sealed::<D>::load(context.child("l_prod"), "bnd", too_few_producers).await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));
        assert!(matches!(
            Sealed::<D>::load(context.child("l_ch"), "bnd", too_few_choices).await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));
        assert!(matches!(
            Sealed::<D>::load(context.child("l_by"), "bnd", too_few_bytes).await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));
        assert_eq!(
            Sealed::<D>::load(context.child("l_ok"), "bnd", exact)
                .await
                .unwrap(),
            Some(sealed)
        );
    });
}

/// Corrupted, truncated, unsupported-version, and invalid-tag authority blobs fail closed, as
/// does a write fault, without adopting partial state.
#[test]
fn corruption_truncation_version_and_write_faults_fail_closed() {
    deterministic::Runner::default().start(|context| async move {
        let old = ordinary_committee::<Old>(8, 6, vec![Participant::new(0)]);
        let ending = close_empty_ordinary(&old);

        // Corrupt both blobs with a bad checksum.
        let part_corrupt = authority_partition("corrupt");
        for name in [b"left".as_slice(), b"right".as_slice()] {
            let (blob, _) = context.open(&part_corrupt, name).await.unwrap();
            blob.write_at(0, [0xDEu8, 0xAD, 0xBE, 0xEF].repeat(8), WriteOptions::SYNC)
                .await
                .unwrap();
        }
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("c_bind"),
                "corrupt",
                old.config.clone(),
                &old.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));
        assert!(matches!(
            Sealed::<D>::load(context.child("c_load"), "corrupt", default_limits()).await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));

        // Truncate both blobs below the version and checksum size.
        let part_trunc = authority_partition("trunc");
        for name in [b"left".as_slice(), b"right".as_slice()] {
            let (blob, _) = context.open(&part_trunc, name).await.unwrap();
            blob.write_at(0, vec![1u8; 5], WriteOptions::SYNC)
                .await
                .unwrap();
        }
        assert!(matches!(
            Sealed::<D>::load(context.child("t_load"), "trunc", default_limits()).await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));

        // Wrap an unsupported `AuthorityRecord` version 2 in a valid CRC32 record.
        let part_ver = authority_partition("badver");
        let mut bad_ver = vec![2u8]; // version 2
        bad_ver.extend_from_slice(&[0u8; 40]);
        write_raw_metadata_blob(&context, &part_ver, 1, &bad_ver).await;
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                context.child("v_bind"),
                "badver",
                old.config.clone(),
                &old.signers[0],
                default_limits(),
            )
            .await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));

        // Wrap version 1 with an unknown `SealState` tag 9 in a valid CRC32 record.
        let part_tag = authority_partition("badtag");
        let mut bad_tag = vec![1u8]; // version 1
        bad_tag.extend_from_slice(&[0u8; 32]); // owner
        bad_tag.push(0); // checkpoint = None
        bad_tag.push(9); // invalid SealState tag
        write_raw_metadata_blob(&context, &part_tag, 1, &bad_tag).await;
        assert!(matches!(
            Sealed::<D>::load(context.child("tag_load"), "badtag", default_limits()).await,
            Err(OpenError::Authority(metadata::Error::Corruption(_)))
        ));

        // A write fault during sealing fails closed. Once cleared, sealing completes.
        seal::bind::<_, Sha256, _>(
            context.child("wf_bind"),
            "wfault",
            old.config.clone(),
            &old.signers[0],
            default_limits(),
        )
        .await
        .unwrap();
        let faults = WriteFaults::default();
        faults.arm();
        let faulty = WriteFaultContext {
            inner: context.child("wf_seal_fail"),
            faults: faults.clone(),
        };
        assert!(matches!(
            seal::<_, Sha256, _>(
                faulty,
                seal_config("wfault", &old.config, &old.signers[0]),
                &ending,
            )
            .await,
            Err(OpenError::Authority(_))
        ));
        faults.disarm();

        // The failed write leaves the partition open, so it loads as `None` and a retry seals it.
        assert_eq!(
            Sealed::<D>::load(context.child("wf_after_fail"), "wfault", default_limits())
                .await
                .unwrap(),
            None
        );
        let sealed = seal::<_, Sha256, _>(
            context.child("wf_retry"),
            seal_config("wfault", &old.config, &old.signers[0]),
            &ending,
        )
        .await
        .unwrap();
        assert_eq!(
            Sealed::<D>::load(context.child("wf_done"), "wfault", default_limits())
                .await
                .unwrap(),
            Some(sealed)
        );
    });
}

#[test]
fn offline_seal_exports_a_refreshed_origin_for_a_cold_reader() {
    offline_seal(Keys::Replaced);
}

/// Sealing holds the keys for lost signatures before it fences the partition.
#[test]
fn offline_seal_never_fences_without_keys() {
    offline_seal(Keys::Spent);
    offline_seal(Keys::Stalled);
}

/// What the signer has left when sealing needs a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keys {
    /// A replacement forest.
    Replaced,
    /// Nothing for the rest of the epoch.
    Spent,
    /// Nothing until its service runs.
    Stalled,
}

fn offline_seal(keys: Keys) {
    type Suite = refreshed::Scheme<ed25519::PublicKey, TreeLayout<2, 3>>;
    deterministic::Runner::default().start(|mut ctx| async move {
        let owner = Participant::new(0);
        let base = keys::test_config(8, b"seal", 1, vec![owner], PathLimits::new(0, 0));
        let params = base
            .parameters()
            .as_ref()
            .clone()
            .with_closing_view::<Suite, D>(NonZeroU64::new(5).unwrap())
            .unwrap();
        let protocol = Protocol::from_parameters(Arc::new(params), base.genesis().clone()).unwrap();
        let header = TransactionBlockHeader::new(
            protocol.epoch(),
            ChainId::new(0),
            Height::new(1),
            protocol.genesis().tips()[0].digest(),
            digest(b"pending", 1),
        )
        .unwrap();
        let next = TransactionBlockHeader::new(
            protocol.epoch(),
            ChainId::new(0),
            Height::new(2),
            header.block_ref::<Sha256>().digest(),
            digest(b"pending", 2),
        )
        .unwrap();
        let key = Authority::from_seed(47);
        let initial = Initial::generate(&mut ctx, &Sequential);
        let identity = ed25519::PrivateKey::from_seed(17).public_key();
        let roster = vec![(identity, initial.registration(&key))];
        let inventory = || {
            Catalog::with_generations(
                ForestProtocol::Multimmit,
                b"seal",
                protocol.epoch(),
                NZU32!(1),
                roster.clone(),
            )
            .unwrap()
        };
        let forests = inventory();
        let (actor, _) = ForestActor::open(
            ctx.child("service"),
            ForestConfig {
                partition: "offline".into(),
                capacity: NZUsize!(4),
                burst: NZUsize!(4),
                interval: Duration::from_secs(1),
                lease: NZUsize!(4),
                control_reserve: 2,
                retry: Duration::from_millis(100),
            },
            forests.clone(),
            Sequential,
        )
        .await
        .unwrap();
        let (actor, session) = actor.signer(key, Some(initial)).await.unwrap();
        let signer = Suite::signer(protocol.parameters(), session).unwrap();
        // Lose every key that is ready. Only the first case can complete the lost signature,
        // with an offline replacement.
        let (spent, _service) = match keys {
            Keys::Replaced => (16, Ok(actor.start_local())),
            Keys::Spent => (32, Ok(actor.start_local())),
            Keys::Stalled => (4, Err(actor)),
        };
        drop(Suite::reserve(&signer, spent, true).unwrap().await.unwrap());
        seal::bind::<_, Sha256, _>(
            ctx.child("bind"),
            "offline",
            protocol.clone(),
            &signer,
            default_limits(),
        )
        .await
        .unwrap();
        write_changes::<Suite>(
            &ctx,
            "offline",
            &protocol,
            0,
            [&header, &next]
                .into_iter()
                .zip(1..)
                .map(|(header, id)| Change::OutboxQueued {
                    id: EffectId::from_cursor(Cursor::new(id)),
                    effect: Box::new(DurableEffect::sign(SignRequest::TransactionBlock(
                        header.clone(),
                    ))),
                })
                .collect(),
        )
        .await;
        let seal = select! {
            seal = seal_for(
                ctx.child("seal"),
                seal_config("offline", &protocol, &signer),
                None,
                owner,
            ) => Some(seal),
            _ = ctx.sleep(Duration::from_secs(1)) => None,
        };
        if keys != Keys::Replaced {
            match seal {
                Some(Err(OpenError::Signing(SchemeError::Exhausted))) => {
                    assert_eq!(keys, Keys::Spent);
                }
                None => assert_eq!(keys, Keys::Stalled),
                _ => panic!("sealed without keys"),
            }
            let limits = default_limits();
            let context = ctx.child("unfenced");
            let bound =
                seal::bind::<_, Sha256, _>(context, "offline", protocol, &signer, limits).await;
            assert!(bound.is_ok());
            return;
        }
        let seal = seal.unwrap().unwrap();
        assert_eq!(seal.signed_blocks().count(), 2);
        let proof = seal.signed_blocks().next().unwrap().clone();
        let public = Suite::verifier(protocol.parameters(), forests).unwrap();
        let evidence = public.sealed_manifests(&seal).unwrap();
        assert_eq!(evidence.len(), 1);
        let cold = inventory();
        let reader = Suite::verifier(protocol.parameters(), cold.clone()).unwrap();
        let mut epochs = Epochs::<Sha256>::default();
        epochs.register(protocol.clone(), reader).unwrap();
        assert!(matches!(
            epochs.ordinary(proof.clone(), &mut ctx, &Sequential),
            Err(Error::Missing)
        ));
        for manifest in evidence {
            cold.import(manifest.id(), manifest.as_ref().clone())
                .unwrap();
        }
        assert_eq!(
            epochs.ordinary(proof, &mut ctx, &Sequential).unwrap(),
            header
        );
        assert!(matches!(
            seal::bind::<_, Sha256, _>(
                ctx.child("reopen"),
                "offline",
                protocol,
                &signer,
                default_limits()
            )
            .await,
            Err(OpenError::Sealed)
        ));
    });
}
