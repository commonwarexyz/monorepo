//! Storage recovery tests for finite-epoch carry compaction and for opening-only rebase after
//! journal section pruning.

use super::{
    JournalConfig, JournalError, OpenError, RecoveryConfig, SafetyJournal, SnapshotStore,
    load_final_snapshot, partitions, recover,
};
use crate::{
    Epochable as _,
    multimmit::{
        actors::verifier::verify,
        config::{Profile, Protocol, Role, Tuning},
        epoch::{
            PriorParticipation, Selected, seal,
            tests::{close, configure},
        },
        machine::{
            AppJob, BuildCompletion, Capability, CoreState, CoreTurn, Cursor, CustodyCompletion,
            DaVotesOffer, Input, PersistDirective, ProducedCarry, SignRequest, SigningCompletion,
            Snapshot, SnapshotCodecConfig,
        },
        mocks::{Committee, FnDsa, MockApplication},
        types::{
            Anchor, Artifact, ChainId, ChainProposal, DigestedLeader, Extension, LeaderBlock,
            PathLimits, Position, SignedTransactionBlock, TransactionBlockHeader, Vote, VoteBody,
            genesis_tip_commitment,
        },
    },
    types::{Height, Participant, Round, View},
};
use commonware_codec::EncodeSize as _;
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_macros::test_traced;
use commonware_parallel::Sequential;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    buffer::paged::{self, CacheRef},
    deterministic::{Context as DeterministicContext, Runner as DeterministicRunner},
};
use commonware_utils::{NZU64, NZUsize, test_rng};
use core::num::NonZeroU64;
use std::sync::Arc;

type Suite = FnDsa;
type TestJournal = SafetyJournal<DeterministicContext, Suite, Digest>;
type TestSnapshots = SnapshotStore<DeterministicContext, Suite, Digest>;

fn page_cache() -> CacheRef {
    CacheRef::new(paged::page_size(4_096), NZUsize!(8))
}

fn finite_committee(
    epoch: u64,
    producers: Vec<Participant>,
    payments: bool,
    closing_view: u64,
) -> Committee<Suite> {
    let mut committee = Committee::<Suite>::builder(epoch, 6)
        .producers(producers)
        .payments(payments)
        .limits(PathLimits::new(0, 0).with_pipeline_window(4).unwrap())
        .build();
    let genesis = committee.config.genesis().clone();
    let params = committee
        .config
        .parameters()
        .as_ref()
        .clone()
        .with_closing_view::<Suite, Digest>(NonZeroU64::new(closing_view).unwrap())
        .unwrap();
    configure(
        &mut committee,
        Protocol::from_parameters(Arc::new(params), genesis).unwrap(),
    );
    committee
}

/// Adopts `opening`'s preferred candidate through an opening L-QC in view `view`.
fn adopt_opening(
    committee: &mut Committee<Suite>,
    opening: Protocol<Digest>,
    view: u64,
) -> Protocol<Digest> {
    configure(committee, opening.clone());
    let codec = opening.codec_config();
    let genesis = opening.genesis();
    let leader = LeaderBlock::with_predecessor(
        Round::new(opening.epoch(), View::new(view)),
        genesis.vqc(),
        Some(genesis.vqc()),
        genesis_tip_commitment::<Sha256>(genesis),
        vec![
            ChainProposal::new(
                ChainId::new(0),
                Anchor::Tip(genesis.tips()[0]),
                Vec::new(),
                0,
            )
            .unwrap(),
        ],
        codec,
    )
    .unwrap();
    let subject = DigestedLeader::new::<Sha256>(&leader);
    let votes: Vec<Vote<Suite, Digest>> = (0..codec.view_quorum())
        .map(|i| {
            let body = VoteBody::for_leader(
                subject,
                vec![Position::new(0)],
                vec![Extension::empty()],
                codec,
            )
            .unwrap();
            committee.signers[i].sign_vote(body).unwrap()
        })
        .collect();
    let lqc = committee
        .verifier
        .assemble_lqc::<_, Sha256, _>(&mut test_rng(), leader, &votes, &Sequential)
        .unwrap();
    let selected = Selected::verify::<Sha256, _>(
        &opening,
        &committee.verifier,
        &lqc,
        &mut test_rng(),
        &Sequential,
    )
    .unwrap();
    opening.adopt(&selected).unwrap()
}

/// Drives a core over a real [`SafetyJournal`] and [`SnapshotStore`], persisting every barrier.
struct PersistedHarness<'a> {
    core: CoreState<Sha256, Suite>,
    committee: &'a Committee<Suite>,
    journal: Option<TestJournal>,
    checkpoints: Option<TestSnapshots>,
    hold_producer_height: Option<Height>,
    last_signed_block: Option<SignedTransactionBlock<Suite, Digest>>,
    held_producer_header: Option<TransactionBlockHeader<Digest>>,
}

impl<'a> PersistedHarness<'a> {
    async fn open(
        context: &DeterministicContext,
        committee: &'a Committee<Suite>,
        profile: &Profile<Digest>,
        prefix: &str,
        cache: &CacheRef,
    ) -> Self {
        seal::bind::<_, Sha256, _>(
            context.child("bind"),
            prefix,
            profile.protocol().clone(),
            &committee.signers[0],
            seal::SealLimits::from_profile(profile, &committee.signers[0]).unwrap(),
        )
        .await
        .unwrap();
        let parts = partitions(prefix);
        let journal = SafetyJournal::open(
            context.child("journal_init"),
            JournalConfig::from_profile(profile, parts.journal, cache.clone()),
            Cursor::zero(),
        )
        .await
        .unwrap()
        .finish()
        .unwrap();
        let (checkpoints, existing) = SnapshotStore::open(
            context.child("cp_init"),
            parts.checkpoints,
            SnapshotCodecConfig::from_profile(profile),
            profile.protocol().epoch(),
        )
        .await
        .unwrap();
        assert!(existing.is_none());
        let mut core = CoreState::<Sha256, Suite>::fresh(profile.clone()).unwrap();
        core.enqueue(Input::Start).unwrap();
        Self {
            core,
            committee,
            journal: Some(journal),
            checkpoints: Some(checkpoints),
            hold_producer_height: None,
            last_signed_block: None,
            held_producer_header: None,
        }
    }

    async fn observe_and_pump(&mut self, artifact: Artifact<Suite, Digest>) {
        let id = artifact.identify::<Sha256>(&mut Vec::new());
        let bytes = id.id.encode_size() + id.artifact.encode_size();
        self.core.observe(vec![id], bytes).unwrap();
        self.pump().await;
    }

    async fn checkpoint_and_prune(&mut self) -> Snapshot<Suite, Digest> {
        let snapshot = self
            .core
            .machine()
            .checkpoint_cut()
            .expect("core must be quiescent");
        let store = self
            .checkpoints
            .take()
            .expect("checkpoint store must be open");
        self.checkpoints = Some(store.store(snapshot.clone()).await.unwrap());
        let journal = self.journal.take().expect("journal must be open").roll();
        let floor = journal.section();
        self.journal = Some(journal.prune_before(floor).await.unwrap());
        snapshot
    }

    async fn pump(&mut self) {
        loop {
            let caps = match self.core.next_action(|_| {}).unwrap() {
                CoreTurn::Input(serviced) => serviced.transition.into_parts().0,
                CoreTurn::Work(work) => work.capabilities,
                CoreTurn::YieldRequired => {
                    self.core.resume_after_yield().unwrap();
                    continue;
                }
                CoreTurn::Idle => break,
            };
            for cap in caps {
                match cap {
                    Capability::Journal(PersistDirective { job, .. }) => {
                        let journal = self.journal.take().expect("journal must be open");
                        let (next, ack, sync) = journal.start_persist(&job).await.unwrap();
                        sync.await.unwrap();
                        self.journal = Some(next);
                        self.core.enqueue(Input::Persisted(ack)).unwrap();
                    }
                    Capability::Verify(job) => {
                        let completion = verify::<Sha256, _>(
                            &job,
                            &mut test_rng(),
                            &self.committee.verifier,
                            &Sequential,
                        );
                        self.core.enqueue(Input::Verified(completion)).unwrap();
                    }
                    Capability::Application(AppJob::Build(build, _)) => {
                        let h = build.parent().height().next();
                        let commitment = (h <= Height::new(2))
                            .then(|| Sha256::hash(&[b"body", &h.get().to_be_bytes()]));
                        self.core
                            .enqueue(Input::BlockBuilt(BuildCompletion::new(
                                build.issued(),
                                build.parent(),
                                commitment,
                            )))
                            .unwrap();
                    }
                    Capability::Application(AppJob::Custody(custody)) => {
                        self.core
                            .enqueue(Input::BlockCustodied(CustodyCompletion::new(
                                custody.issued(),
                                custody.header().clone(),
                            )))
                            .unwrap();
                    }
                    Capability::Released(job) => self.handle_sign(job),
                    _ => {}
                }
            }
        }
    }

    fn handle_sign(&mut self, job: crate::multimmit::machine::DurableJob<Suite, Digest>) {
        let Some(reqs) = job.request().sign_requests() else {
            return;
        };
        if let [SignRequest::TransactionBlock(header)] = reqs {
            if self.hold_producer_height == Some(header.height()) {
                self.held_producer_header = Some(header.clone());
                return;
            }
            let block = self.committee.signers[0]
                .sign_transaction_block(header.clone())
                .unwrap();
            self.last_signed_block = Some(block.clone());
            self.core
                .enqueue(Input::SigningCompleted(SigningCompletion::new(
                    job.issued(),
                    vec![Arc::new(Artifact::TransactionBlock(block))],
                )))
                .unwrap();
        } else if reqs.iter().all(|r| matches!(r, SignRequest::DaVote(_))) {
            let votes = reqs
                .iter()
                .map(|r| {
                    let SignRequest::DaVote(block) = r else {
                        unreachable!()
                    };
                    let vote = self.committee.signers[0]
                        .sign_da_vote(block.header().clone())
                        .unwrap();
                    Arc::new(Artifact::DaVote(vote))
                })
                .collect();
            self.core
                .enqueue(Input::SigningCompleted(SigningCompletion::new(
                    job.issued(),
                    votes,
                )))
                .unwrap();
        }
    }
}

/// Checks that a replay from cursor zero fails because section zero was pruned.
async fn assert_section_zero_pruned(
    context: &DeterministicContext,
    profile: &Profile<Digest>,
    prefix: &str,
    cache: &CacheRef,
) {
    let mut from_zero = SafetyJournal::<_, Suite, Digest>::open(
        context.child("from_zero"),
        JournalConfig::from_profile(profile, partitions(prefix).journal, cache.clone()),
        Cursor::zero(),
    )
    .await
    .unwrap();
    assert!(matches!(from_zero.next().await, Err(JournalError::Corrupt)));
}

#[test_traced]
fn finite_epoch_checkpoint_prunes_journal_and_preserves_carry_via_load_final_snapshot() {
    DeterministicRunner::default().start(|context| async move {
        let committee = finite_committee(
            91,
            vec![Participant::new(0), Participant::new(1)],
            false,
            10,
        );
        let profile = Profile::new::<Suite>(
            committee.config.clone(),
            Role::Validator(Participant::new(0)),
            Tuning {
                carry_horizon: Some(NZUsize!(4)),
                ..Tuning::default()
            },
        )
        .unwrap();
        let epoch = profile.protocol().epoch();
        let prefix = "carry_pruned";
        let cache = page_cache();

        // Sign our own height 1 and reserve height 2 without signing it.
        let mut harness =
            PersistedHarness::open(&context, &committee, &profile, prefix, &cache).await;
        harness.hold_producer_height = Some(Height::new(2));
        harness.pump().await;
        harness.core.enqueue(Input::ProducerWake).unwrap();
        harness.pump().await;
        let block1 = harness
            .last_signed_block
            .clone()
            .expect("height 1 must be signed");
        let header2 = harness
            .held_producer_header
            .clone()
            .expect("height 2 must be reserved without a signature");

        // Certify our own height 1. The certificate retires its `TransactionBlock` from the local
        // and outbox state.
        harness
            .observe_and_pump(Artifact::DaCertificate(
                committee.da_certificate(block1.header().clone()),
            ))
            .await;

        // DA-vote for and certify height 1 of peer chain 1. The certificate retires the `DaVote`
        // from the local and outbox state.
        let c1_h1 = TransactionBlockHeader::new(
            epoch,
            ChainId::new(1),
            Height::new(1),
            profile.protocol().genesis().tips()[1].digest(),
            Sha256::hash(&[b"peer1-h1"]),
        )
        .unwrap();
        let c1_b1 = committee.signers[1]
            .sign_transaction_block(c1_h1.clone())
            .unwrap();
        harness.core.offer(DaVotesOffer {
            generation: harness.core.machine().generation(),
            chain: ChainId::new(1),
            candidates: vec![Arc::new(c1_b1)],
            ready_through: Height::new(1),
        });
        harness.pump().await;
        harness
            .observe_and_pump(Artifact::DaCertificate(
                committee.da_certificate(c1_h1.clone()),
            ))
            .await;

        // Checkpoint, roll the journal to section 1, and prune section 0.
        let checkpoint = harness.checkpoint_and_prune().await;

        // DA-vote for height 2 of peer chain 1, appending to journal section 1 after the
        // checkpoint.
        let c1_h2 = TransactionBlockHeader::new(
            epoch,
            ChainId::new(1),
            Height::new(2),
            c1_h1.block_ref::<Sha256>().digest(),
            Sha256::hash(&[b"peer1-h2"]),
        )
        .unwrap();
        let c1_b2 = committee.signers[1]
            .sign_transaction_block(c1_h2.clone())
            .unwrap();
        harness.core.offer(DaVotesOffer {
            generation: harness.core.machine().generation(),
            chain: ChainId::new(1),
            candidates: vec![Arc::new(c1_b2)],
            ready_through: Height::new(2),
        });
        harness.pump().await;
        let expected_cursor = harness.core.machine().inspect().cursor();
        drop(harness);

        assert_section_zero_pruned(&context, &profile, prefix, &cache).await;

        // `load_final_snapshot` recovers the checkpoint and suffix and exposes every carry row.
        let mut replay = context.child("seal_load");
        let final_snap = load_final_snapshot::<_, Sha256, Suite>(
            &mut replay,
            profile.clone(),
            prefix,
            &committee.signers[0],
            cache.clone(),
        )
        .await
        .unwrap()
        .expect("partition must be non-empty");
        assert_eq!(final_snap.cursor(), expected_cursor);
        assert_eq!(
            final_snap.ordinary_carry().produced_at(Height::new(1)),
            Some(&ProducedCarry::Signed(block1.clone()))
        );
        assert_eq!(
            final_snap.ordinary_carry().produced_at(Height::new(2)),
            Some(&ProducedCarry::Reserved(header2))
        );
        assert_eq!(
            final_snap
                .ordinary_carry()
                .choice(ChainId::new(1), Height::new(1)),
            Some(c1_h1.digest::<Sha256>())
        );
        assert_eq!(
            final_snap
                .ordinary_carry()
                .choice(ChainId::new(1), Height::new(2)),
            Some(c1_h2.digest::<Sha256>())
        );

        // Engine recovery also succeeds and verifies the carried native signatures.
        let application = MockApplication::new();
        let mut rec_ctx = context.child("recover_ok");
        let recovered = Box::pin(recover::<_, Sha256, _, _, _>(
            &mut rec_ctx,
            RecoveryConfig {
                profile: profile.clone(),
                partition_prefix: prefix,
                scheme: &committee.signers[0],
                strategy: &Sequential,
                page_cache: cache.clone(),
                checkpoint_interval: NZU64!(100),
                inflight_application: NZUsize!(2),
            },
            &application,
        ))
        .await
        .unwrap();
        assert_eq!(
            recovered
                .core
                .machine()
                .ordinary_carry()
                .produced_at(Height::new(1)),
            Some(&ProducedCarry::Signed(block1.clone()))
        );
        drop(recovered);

        // A retired carry block with a tampered signature fails retained-artifact verification.
        let bad_prefix = "carry_bad_sig";
        seal::bind::<_, Sha256, _>(
            context.child("bind_bad"),
            bad_prefix,
            profile.protocol().clone(),
            &committee.signers[0],
            seal::SealLimits::from_profile(&profile, &committee.signers[0]).unwrap(),
        )
        .await
        .unwrap();
        let different = TransactionBlockHeader::new(
            epoch,
            ChainId::new(0),
            Height::new(1),
            block1.header().parent(),
            Sha256::hash(&[b"forged-payload"]),
        )
        .unwrap();
        let other_sig = committee.signers[0]
            .sign_transaction_block(different)
            .unwrap();
        let mut forged_snap = checkpoint;
        forged_snap.replace_carry_produced_for_test(
            Height::new(1),
            ProducedCarry::Signed(SignedTransactionBlock::new(
                block1.header().clone(),
                other_sig.attestation().clone(),
            )),
        );
        let (bad_store, _) = SnapshotStore::open(
            context.child("bad_cp"),
            partitions(bad_prefix).checkpoints,
            SnapshotCodecConfig::from_profile(&profile),
            epoch,
        )
        .await
        .unwrap();
        drop(bad_store.store(forged_snap).await.unwrap());
        let mut bad_ctx = context.child("recover_bad");
        let err = Box::pin(recover::<_, Sha256, _, _, _>(
            &mut bad_ctx,
            RecoveryConfig {
                profile,
                partition_prefix: bad_prefix,
                scheme: &committee.signers[0],
                strategy: &Sequential,
                page_cache: cache,
                checkpoint_interval: NZU64!(100),
                inflight_application: NZUsize!(2),
            },
            &application,
        ))
        .await;
        assert!(matches!(err, Err(OpenError::InvalidArtifact)));
    });
}

#[test_traced]
fn losing_opening_checkpoint_recovers_after_journal_pruning_without_replaying_from_zero() {
    DeterministicRunner::default().start(|context| async move {
        // The node opens the next epoch under the losing closing, while the full opening prefers
        // the shorter winner.
        let old = finite_committee(95, vec![Participant::new(0)], true, 5);
        let winner = close(&old, 1);
        let loser = close(&old, 3);

        let mut next = finite_committee(96, vec![Participant::new(0)], true, 12);
        next.identities.clone_from(&old.identities);
        next.network_keys.clone_from(&old.network_keys);
        let base_next = next.config.clone();

        let opening_loser = base_next
            .clone()
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::ImmediatePredecessor,
                std::slice::from_ref(&loser),
                |_| true,
            )
            .unwrap();
        let opening_winner = base_next
            .open_successor(
                &[Some(ChainId::new(0))],
                PriorParticipation::ImmediatePredecessor,
                &[winner, loser],
                |_| true,
            )
            .unwrap();
        configure(&mut next, opening_loser.clone());

        let role = Role::Validator(Participant::new(0));
        let loser_profile = Profile::new::<Suite>(opening_loser, role, Tuning::default()).unwrap();
        let prefix = "losing_open_pruned";
        let cache = page_cache();

        // Advance view 1 under the losing opening profile, then checkpoint, roll, and prune
        // section 0.
        let mut harness =
            PersistedHarness::open(&context, &next, &loser_profile, prefix, &cache).await;
        harness.pump().await;
        harness
            .observe_and_pump(Artifact::Nullification(next.nullification(View::new(1))))
            .await;
        let opening_cp = harness.checkpoint_and_prune().await;
        assert!(opening_cp.is_opening_only());

        // Advance view 2, appending to suffix section 1.
        harness
            .observe_and_pump(Artifact::Nullification(next.nullification(View::new(2))))
            .await;
        let final_cursor = harness.core.machine().inspect().cursor();
        drop(harness);

        assert_section_zero_pruned(&context, &loser_profile, prefix, &cache).await;

        // Adopt the shorter winning candidate. Both `load_final_snapshot` and `recover` succeed
        // through the opening rebase without replaying the pruned section 0.
        let adopted = adopt_opening(&mut next, opening_winner, 3);
        let adopted_profile = Profile::new::<Suite>(adopted, role, Tuning::default()).unwrap();

        let mut replay = context.child("open_load_final");
        let loaded = load_final_snapshot::<_, Sha256, Suite>(
            &mut replay,
            adopted_profile.clone(),
            prefix,
            &next.signers[0],
            cache.clone(),
        )
        .await
        .unwrap()
        .expect("pruned opening partition must recover via rebase");
        assert!(!loaded.is_opening_only());
        assert_eq!(loaded.cursor(), final_cursor);
        assert_eq!(
            loaded.certified_tips(),
            adopted_profile.protocol().genesis().tips()
        );

        // Engine recovery resumes in view 3 at the same cursor.
        let application = MockApplication::new();
        let mut rec_ctx = context.child("open_recover");
        let recovered = Box::pin(recover::<_, Sha256, _, _, _>(
            &mut rec_ctx,
            RecoveryConfig {
                profile: adopted_profile,
                partition_prefix: prefix,
                scheme: &next.signers[0],
                strategy: &Sequential,
                page_cache: cache,
                checkpoint_interval: NZU64!(100),
                inflight_application: NZUsize!(2),
            },
            &application,
        ))
        .await
        .unwrap();
        assert_eq!(recovered.core.machine().view(), View::new(3));
        assert_eq!(recovered.core.machine().inspect().cursor(), final_cursor);
    });
}
