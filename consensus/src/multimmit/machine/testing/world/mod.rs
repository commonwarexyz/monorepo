//! Three-replica world model that interprets bytes as a production-machine schedule and checks
//! its oracles.

use super::{
    driver::{
        CapabilityExt as _, Drive as _, Driver, DriverError, MAX_DRAIN_TURNS, SymbolicVerifier,
        Until, cohort,
    },
    fixtures::{
        BarrierCut, TestConfig, attestation, digest, role_attestation, symbolic_lqc, symbolic_vqc,
        unsigned_nullification, vote,
    },
    inline::InlineChain,
};
use crate::{
    Epochable as _, Viewable as _,
    multimmit::{
        config::{Profile, Role, Tuning},
        machine::{
            MAX_STAGED_BARRIERS,
            capability::{
                AppJob, Capability, CryptoJob, ResolverCommand, TimerCommand, ValidatorCommand,
            },
            durability::{
                Change, Cursor, DomainEvent, DurableEffect, DurableJob, EffectId, PersistDirective,
                PersistJob, ProposalPublication, Publication, Retained, SendRequest, SignRequest,
                SigningCompletion, Snapshot,
            },
            finality::LqcAggregateCompletion,
            input::{CryptoCompletion, Input, Step, StepError, StepStatus},
            job::{Generation, Issued},
            producer::{BuildCompletion, CustodyCompletion, ProductionTimer},
            reducer::machine::{Inspection, Machine},
            resolution::ResolutionCompletion,
            verification::{Observation, Verdict, VerificationCompletion, VerificationTicket},
            view::{ViewTimer, VqcAggregateCompletion},
            vote_body::VoteBuild,
        },
        mocks::FnDsa,
        types::{
            Anchor, Artifact, ArtifactId, BlockRef, CertificateId, ChainId, ChainProposal, DaVote,
            EpochGenesis, FinalityFact, LeaderBlock, LqcProof, NoVote, Nullify, SignedLeaderBlock,
            SignedTransactionBlock, TipRecord, TransactionBlockHeader, ViewProof, Vote,
            genesis_history,
        },
    },
    types::{Epoch, Height, Participant, Round, View},
};
use commonware_cryptography::{Sha256, sha256::Digest};
use core::{num::NonZeroUsize, time::Duration};
use std::{
    array::from_fn,
    collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry},
    sync::Arc,
};

/// The committee size.
const PARTICIPANTS: usize = 6;

/// The participant each simulated replica runs as.
const REPLICA_PARTICIPANTS: [usize; 3] = [0, 3, 4];

/// The number of simulated replicas.
const REPLICAS: usize = REPLICA_PARTICIPANTS.len();

/// The number of honest voters in each fixture view, exactly one view quorum.
const HONEST: usize = 5;

/// The participant that casts the fixture's Byzantine votes.
const BYZANTINE: usize = 5;

/// The namespace world replicas sign under.
const NAMESPACE: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_MACHINE_WORLD_TEST";

/// Fixture index of the signed view-one leader block.
const VIEW_ONE_LEADER: usize = 0;

/// Fixture index of the first of the [`HONEST`] view-one votes.
const VIEW_ONE_HONEST_VOTES: usize = 1;

/// Fixture index of the Byzantine view-one vote at the honest positions.
const VIEW_ONE_BYZANTINE_FULL: usize = 6;

/// Fixture index of the conflicting Byzantine view-one vote at empty positions.
const VIEW_ONE_BYZANTINE_EMPTY: usize = 7;

/// Fixture index of the signed view-two leader block.
const VIEW_TWO_LEADER: usize = 8;

/// Fixture index of the first of the [`HONEST`] view-two votes.
const VIEW_TWO_VOTES: usize = 9;

/// Fixture index of the Byzantine view-two vote.
const VIEW_TWO_BYZANTINE_VOTE: usize = 14;

/// Fixture index of the first transaction block. Blocks follow by height, then by chain.
const FIRST_TRANSACTION_BLOCK: usize = 15;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CompletionOrder {
    Oldest,
    Newest,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MalformedCompletion {
    StaleGeneration,
    MissingVerdict,
    DuplicateVerdict,
    ForeignTicket,
    ReorderedVerdicts,
    WrongArtifact,
    WrongObservation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Action {
    replica: usize,
    kind: ActionKind,
}

impl Action {
    const fn new(replica: usize, kind: ActionKind) -> Self {
        Self { replica, kind }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionKind {
    Start,
    Deliver { artifact: usize },
    DeliverPair { artifacts: [usize; 2] },
    Verify { order: CompletionOrder, valid: bool },
    Block,
    MalformedVerify { kind: MalformedCompletion },
    Persist,
    Poll,
    FireTimer,
    FireProductionTimer,
    ProducerWake,
    Build { empty: bool },
    Custody { order: CompletionOrder },
    HandleResolutionEffect,
    Resolve,
    AggregateVqc { order: CompletionOrder },
    AggregateLqc { order: CompletionOrder },
    Sign { order: CompletionOrder },
    SignBatch { order: CompletionOrder },
    AcknowledgeDelivery,
    CrashAfterAppend,
    CrashAndRestore,
}

#[derive(Debug)]
struct ReplayPlan {
    blocks: usize,
    actions: Vec<Action>,
}

impl ReplayPlan {
    const fn new(blocks: usize) -> Self {
        Self {
            blocks,
            actions: Vec::new(),
        }
    }
}

struct Fixture {
    profiles: Vec<Profile<Digest>>,
    artifacts: Vec<Artifact<FnDsa, Digest>>,
}

impl Fixture {
    fn new(blocks: usize) -> Self {
        let epoch = Epoch::new(7);
        let genesis_tips = (0..PARTICIPANTS)
            .map(|chain| {
                BlockRef::new(
                    ChainId::new(chain as u32),
                    Height::zero(),
                    digest(format!("world chain {chain} genesis").as_bytes()),
                )
            })
            .collect::<Vec<_>>();
        let genesis = EpochGenesis::new(
            epoch,
            digest(b"world leader genesis"),
            CertificateId::new(digest(b"world vqc genesis")),
            CertificateId::new(digest(b"world lqc genesis")),
            genesis_tips.clone(),
        )
        .unwrap();
        let protocol = TestConfig::new(PARTICIPANTS)
            .depth(blocks as u32)
            .namespace(NAMESPACE)
            .genesis(genesis)
            .build();
        assert_eq!(protocol.codec_config().view_quorum(), HONEST);
        assert_eq!(protocol.codec_config().nullification_quorum(), 3);

        let profiles = (0..REPLICAS)
            .map(|replica| {
                Profile::new::<FnDsa>(
                    protocol.clone(),
                    Role::Validator(Participant::from_usize(REPLICA_PARTICIPANTS[replica])),
                    Tuning {
                        view_timeout: Duration::from_secs(1),
                        production_interval: Duration::from_millis(100),
                        ..Tuning::default()
                    },
                )
                .unwrap()
            })
            .collect::<Vec<_>>();

        let mut commitments = vec![Vec::new(); PARTICIPANTS];
        for index in 0..blocks {
            let chain = index % 2;
            commitments[chain].push(digest(
                format!("world chain {chain} block {index}").as_bytes(),
            ));
        }
        let positions = commitments
            .iter()
            .map(|chain| chain.len() as u32)
            .collect::<Vec<_>>();
        let proposals = genesis_tips
            .iter()
            .enumerate()
            .map(|(chain, tip)| {
                ChainProposal::new(
                    ChainId::new(chain as u32),
                    Anchor::Tip(*tip),
                    commitments[chain].clone(),
                    protocol.codec_config().pipeline_depth(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let history = TipRecord::at_tips(
            genesis_history::<Sha256>(protocol.genesis()),
            genesis_tips.clone(),
        )
        .unwrap();
        let first_leader = LeaderBlock::new(
            Round::new(epoch, View::new(1)),
            protocol.genesis().vqc(),
            history.commitment::<Sha256>(),
            proposals,
            protocol.codec_config(),
        )
        .unwrap();

        let empty_positions = vec![0; PARTICIPANTS];
        let mut artifacts = vec![Artifact::LeaderBlock(SignedLeaderBlock::new(
            first_leader.clone(),
            attestation(1),
        ))];
        for signer in 0..HONEST {
            artifacts.push(Artifact::Vote(vote(
                &first_leader,
                signer as u32,
                &positions,
                protocol.codec_config(),
            )));
        }
        artifacts.push(Artifact::Vote(vote(
            &first_leader,
            BYZANTINE as u32,
            &positions,
            protocol.codec_config(),
        )));
        artifacts.push(Artifact::Vote(vote(
            &first_leader,
            BYZANTINE as u32,
            &empty_positions,
            protocol.codec_config(),
        )));

        let empty_proposals = genesis_tips
            .iter()
            .enumerate()
            .map(|(chain, tip)| {
                ChainProposal::new(
                    ChainId::new(chain as u32),
                    Anchor::Tip(*tip),
                    Vec::new(),
                    protocol.codec_config().pipeline_depth(),
                )
                .unwrap()
            })
            .collect();
        let second_leader = LeaderBlock::new(
            Round::new(epoch, View::new(2)),
            protocol.genesis().vqc(),
            history.commitment::<Sha256>(),
            empty_proposals,
            protocol.codec_config(),
        )
        .unwrap();
        artifacts.push(Artifact::LeaderBlock(SignedLeaderBlock::new(
            second_leader.clone(),
            attestation(2),
        )));
        for signer in 0..HONEST {
            artifacts.push(Artifact::Vote(vote(
                &second_leader,
                signer as u32,
                &empty_positions,
                protocol.codec_config(),
            )));
        }
        artifacts.push(Artifact::Vote(vote(
            &second_leader,
            BYZANTINE as u32,
            &empty_positions,
            protocol.codec_config(),
        )));

        let mut blocks_by_chain = Vec::with_capacity(PARTICIPANTS);
        for (chain, chain_commitments) in commitments.into_iter().enumerate() {
            let mut parent = genesis_tips[chain];
            let mut chain_blocks = Vec::with_capacity(chain_commitments.len());
            for (index, commitment) in chain_commitments.into_iter().enumerate() {
                let header = TransactionBlockHeader::new(
                    epoch,
                    ChainId::new(chain as u32),
                    Height::new(index as u64 + 1),
                    parent.digest(),
                    commitment,
                )
                .unwrap();
                parent = header.block_ref::<Sha256>();
                chain_blocks.push(SignedTransactionBlock::new(
                    header,
                    attestation(chain as u32),
                ));
            }
            blocks_by_chain.push(chain_blocks);
        }

        let horizon = blocks_by_chain
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or_default();
        for height in 0..horizon {
            for chain_blocks in &blocks_by_chain {
                let Some(block) = chain_blocks.get(height) else {
                    continue;
                };
                artifacts.push(Artifact::TransactionBlock(block.clone()));
            }
        }

        Self {
            profiles,
            artifacts,
        }
    }

    fn resolution(&self, view: View) -> Option<ViewProof<FnDsa, Digest>> {
        Some(ViewProof::Nullification(Box::new(unsigned_nullification(
            Round::new(self.profiles[0].protocol().epoch(), view),
        ))))
    }
}

/// Builds one deterministic DA-eligibility state per producer chain, anchored at genesis, each
/// within its chain's own pipeline window.
fn build_eligibility(profile: &Profile<Digest>) -> Vec<InlineChain> {
    profile
        .protocol()
        .genesis()
        .tips()
        .iter()
        .map(|tip| InlineChain::new(profile, *tip, Generation::new(1)))
        .collect()
}

/// One replica's machine driver, its oracles, and its coverage counters.
struct Replica {
    driver: ReplicaDriver,
    publication_oracle: PublicationOracle,
    signature_oracle: SignatureOracle,
    counters: Counters,
}

/// The replica's machine, its simulated chain planes, and the effects awaiting execution.
struct ReplicaDriver {
    runner: Driver<Sha256, FnDsa>,
    // The runtime's per-chain validator tasks, simulated inline so the world drives the same
    // DA-vote offers those tasks would.
    validators: Vec<InlineChain>,
    pending: VecDeque<Capability<FnDsa, Digest>>,
    view_timer: Option<ViewTimer>,
    production_timer: Option<ProductionTimer<Digest>>,
    appended_cursor: Cursor,
    acknowledged_cursor: Cursor,
    poll_ready: bool,
}

/// Which publications each durable fact authorizes and discharges, checked against the machine.
#[derive(Default)]
struct PublicationOracle {
    protocol_events: BTreeMap<Cursor, Vec<OracleEvent>>,
    successor_candidates: BTreeMap<ArtifactId<Digest>, SuccessorCandidate>,
    candidate_publications: BTreeMap<ArtifactId<Digest>, Cursor>,
    successor_followups: BTreeMap<Cursor, Vec<OracleEvent>>,
    scheduled_followups: BTreeSet<(Cursor, OracleEvent)>,
    pending_successors: VecDeque<PendingSuccessor>,
    publications: BTreeMap<EffectId, ObservedPublication>,
    publication_attempts: BTreeSet<(EffectId, Generation)>,
    delivered_attempts: BTreeSet<(EffectId, Generation)>,
    recovery_expected: Option<BTreeMap<EffectId, Publication<FnDsa, Digest>>>,
    discharged_publications: BTreeSet<EffectId>,
}

/// Which local signatures left the process, checked against their durable signing records.
#[derive(Default)]
struct SignatureOracle {
    signing_events: BTreeMap<ArtifactId<Digest>, SigningOrigin>,
    pending_signings: VecDeque<PendingSigning>,
    externally_injected: BTreeSet<ArtifactId<Digest>>,
    exposed_signatures: BTreeMap<SignatureSlot, ArtifactId<Digest>>,
}

/// How much of each kind of work the replica exercised.
#[derive(Default)]
struct Counters {
    polls: usize,
    verifications: usize,
    validations: usize,
    deliveries: usize,
    max_pending: usize,
    vqcs: usize,
    lqcs: usize,
    signatures: usize,
    crashes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedPublication {
    publication: Publication<FnDsa, Digest>,
    rules: Vec<PublicationRule>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SigningOrigin {
    sign: EffectId,
    subject: SignRequest<FnDsa, Digest>,
    event_cursor: Cursor,
    covering_cursor: Cursor,
}

/// Artifacts a signing effect produces, each with its signing request.
type SignedArtifacts = Vec<(ArtifactId<Digest>, SignRequest<FnDsa, Digest>)>;

#[derive(Clone, Debug)]
struct PendingSigning {
    sign: EffectId,
    artifacts: SignedArtifacts,
    publication: Publication<FnDsa, Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SuccessorCandidate {
    artifact: Artifact<FnDsa, Digest>,
    event: OracleEvent,
    followups: Vec<OracleEvent>,
}

#[derive(Copy, Clone, Debug)]
struct PendingSuccessor {
    event: OracleEvent,
    barriers_to_skip: usize,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum PublicationRule {
    Block(ChainId, Height),
    Vote(ChainId, Height),
    Certificate(ChainId, Height),
    Exit(View),
    OwnMessage(View),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum OracleEvent {
    DaCertificate(ChainId, Height),
    Exit(View),
    ViewAdvanced,
    FinalityFloor(View),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SignatureSlot {
    TransactionBlock(ChainId, Height),
    DaVote(ChainId, Height),
    Leader(View),
    Stance(View),
    Nullify(View),
}

#[derive(Debug, PartialEq, Eq)]
struct DurableOutcome {
    journals: [Vec<DomainEvent<FnDsa, Digest>>; REPLICAS],
    snapshots: [Snapshot<FnDsa, Digest>; REPLICAS],
    inspections: [Inspection<Digest>; REPLICAS],
    finality: [Vec<FinalityFact<Digest>>; REPLICAS],
    publications: [BTreeMap<EffectId, ObservedPublication>; REPLICAS],
    exposed_signatures: [BTreeMap<SignatureSlot, ArtifactId<Digest>>; REPLICAS],
    signing_events: [BTreeMap<ArtifactId<Digest>, SigningOrigin>; REPLICAS],
    pending: [Vec<String>; REPLICAS],
}

struct World<'a> {
    fixture: &'a Fixture,
    replicas: [Replica; REPLICAS],
    actions: Vec<Action>,
    poll_budget: NonZeroUsize,
    fuzz_coordinate: Option<(usize, [u8; 4])>,
}

impl<'a> World<'a> {
    fn new(fixture: &'a Fixture) -> Self {
        Self {
            fixture,
            replicas: from_fn(|replica| {
                let profile = &fixture.profiles[replica];
                Replica {
                    driver: ReplicaDriver {
                        runner: Driver::new(profile.clone()),
                        validators: build_eligibility(profile),
                        pending: VecDeque::new(),
                        view_timer: None,
                        production_timer: None,
                        appended_cursor: Cursor::zero(),
                        acknowledged_cursor: Cursor::zero(),
                        poll_ready: false,
                    },
                    publication_oracle: PublicationOracle::default(),
                    signature_oracle: SignatureOracle::default(),
                    counters: Counters::default(),
                }
            }),
            actions: Vec::new(),
            poll_budget: NonZeroUsize::MIN,
            fuzz_coordinate: None,
        }
    }

    fn with_poll_budget(fixture: &'a Fixture, poll_budget: NonZeroUsize) -> Self {
        Self {
            poll_budget,
            ..Self::new(fixture)
        }
    }

    fn replay(fixture: &'a Fixture, actions: &[Action]) -> Self {
        let mut world = Self::new(fixture);
        for action in actions {
            world.apply(*action);
        }
        world
    }

    fn apply(&mut self, action: Action) {
        let replica = action.replica;

        // Actions that complete an input return its step. The rest update the world directly.
        let step = match action.kind {
            ActionKind::Block => {
                let Capability::Quarantine(participants) =
                    self.take(replica, CompletionOrder::Oldest, Capability::is_quarantine)
                else {
                    unreachable!()
                };
                assert!(
                    !participants.is_empty(),
                    "blocking must carry attributed evidence"
                );
                assert!(
                    participants
                        .iter()
                        .all(|participant| *participant == Participant::from_usize(BYZANTINE)),
                    "quarantine must name only the Byzantine participant: {participants:?}"
                );
                None
            }
            ActionKind::HandleResolutionEffect => {
                self.take(
                    replica,
                    CompletionOrder::Oldest,
                    Capability::is_resolver_control,
                );
                None
            }
            ActionKind::MalformedVerify { kind } => {
                self.submit_malformed_verification(replica, kind);
                None
            }
            ActionKind::Poll => {
                self.poll(replica);
                None
            }
            ActionKind::Start => Some(
                self.replicas[replica]
                    .driver
                    .runner
                    .submit(Input::Start)
                    .unwrap(),
            ),
            ActionKind::FireTimer => {
                let timer = self.replicas[replica]
                    .driver
                    .view_timer
                    .take()
                    .expect("a timer action must find an armed view timer");
                Some(
                    self.replicas[replica]
                        .driver
                        .runner
                        .submit(Input::TimerFired(timer))
                        .unwrap(),
                )
            }
            ActionKind::FireProductionTimer => {
                let timer = self.replicas[replica]
                    .driver
                    .production_timer
                    .take()
                    .expect("a timer action must find an armed production timer");
                Some(
                    self.replicas[replica]
                        .driver
                        .runner
                        .submit(Input::ProductionTimerFired(timer))
                        .unwrap(),
                )
            }
            ActionKind::ProducerWake => Some(
                self.replicas[replica]
                    .driver
                    .runner
                    .submit(Input::ProducerWake)
                    .unwrap(),
            ),
            ActionKind::Build { empty } => Some(self.build(replica, empty)),
            ActionKind::Custody { order } => {
                let Capability::Application(AppJob::Custody(job)) =
                    self.take(replica, order, Capability::is_custody)
                else {
                    unreachable!()
                };
                Some(
                    self.replicas[replica]
                        .driver
                        .runner
                        .submit(Input::BlockCustodied(CustodyCompletion::new(
                            job.issued(),
                            job.header().clone(),
                        )))
                        .unwrap(),
                )
            }
            ActionKind::Deliver { artifact } => {
                self.replicas[replica].counters.deliveries += 1;
                self.record_external_artifacts(replica, [artifact]);
                Some(
                    self.replicas[replica]
                        .driver
                        .runner
                        .submit(cohort::<Sha256, _>(vec![
                            self.fixture.artifacts[artifact].clone(),
                        ]))
                        .unwrap(),
                )
            }
            ActionKind::DeliverPair { artifacts } => {
                self.replicas[replica].counters.deliveries += artifacts.len();
                self.record_external_artifacts(replica, artifacts);
                Some(
                    self.replicas[replica]
                        .driver
                        .runner
                        .submit(cohort::<Sha256, _>(
                            artifacts
                                .into_iter()
                                .map(|artifact| self.fixture.artifacts[artifact].clone())
                                .collect(),
                        ))
                        .unwrap(),
                )
            }
            ActionKind::Verify { order, valid } => Some(self.verify(replica, order, valid)),
            ActionKind::Persist => {
                let job = self.append_next(replica);
                Some(self.acknowledge(replica, &job))
            }
            ActionKind::Resolve => {
                let Capability::Resolver(ResolverCommand::Resolve(job)) =
                    self.take(replica, CompletionOrder::Oldest, Capability::is_resolve)
                else {
                    unreachable!()
                };
                let result = self
                    .fixture
                    .resolution(job.view())
                    .expect("the fixture must supply every requested view proof");
                Some(
                    self.replicas[replica]
                        .driver
                        .runner
                        .submit(Input::ResolutionCompleted(ResolutionCompletion::new(
                            job, result,
                        )))
                        .unwrap(),
                )
            }
            ActionKind::AggregateVqc { order } => Some(self.aggregate_vqc(replica, order)),
            ActionKind::AggregateLqc { order } => Some(self.aggregate_lqc(replica, order)),
            ActionKind::Sign { order } => {
                Some(self.execute_signing(replica, order, Capability::is_sign))
            }
            ActionKind::SignBatch { order } => {
                Some(self.execute_signing(replica, order, Capability::is_sign_batch))
            }
            ActionKind::AcknowledgeDelivery => {
                let effect = self.take(replica, CompletionOrder::Oldest, Capability::is_publish);
                let (id, generation) = delivery_correlation(&effect);
                self.record_delivery(replica, id, generation);
                None
            }
            ActionKind::CrashAfterAppend => {
                self.append_next(replica);
                Some(self.crash_and_restore(replica))
            }
            ActionKind::CrashAndRestore => Some(self.crash_and_restore(replica)),
        };
        if let Some(step) = step {
            self.replicas[replica].driver.poll_ready = true;
            let (capabilities, activities) = step.into_parts();
            self.queue_effects(replica, capabilities);
            self.replicas[replica].check_reports(&activities);
        }
        self.finish_action(replica, action);
    }

    fn append_next(&mut self, replica: usize) -> PersistJob<FnDsa, Digest> {
        let Capability::Journal(directive) =
            self.take(replica, CompletionOrder::Oldest, Capability::is_journal)
        else {
            unreachable!()
        };
        let PersistDirective {
            job,
            release_after_enqueue,
            ..
        } = directive;
        self.append(replica, &job);
        Self::assert_staged_custody(&release_after_enqueue);
        for proof in release_after_enqueue
            .iter()
            .flat_map(DurableJob::forwarded_proofs)
        {
            self.replicas[replica].expose(proof);
        }
        self.queue_effects(
            replica,
            release_after_enqueue.into_iter().map(Capability::Released),
        );
        job
    }

    fn execute_signing(
        &mut self,
        replica: usize,
        order: CompletionOrder,
        select: fn(&Capability<FnDsa, Digest>) -> bool,
    ) -> Step<FnDsa, Digest> {
        let Capability::Released(job) = self.take(replica, order, select) else {
            unreachable!()
        };
        let requests = job
            .request()
            .sign_requests()
            .expect("the selected job must sign");
        let artifacts = requests
            .iter()
            .map(|request| Arc::new(sign(request, REPLICA_PARTICIPANTS[replica])))
            .collect::<Vec<_>>();
        let publication = expected_publication(
            requests,
            &artifacts,
            self.fixture.profiles[replica].protocol().producers(),
        );
        self.schedule_signing(
            replica,
            job.issued().id(),
            artifacts
                .iter()
                .zip(requests)
                .map(|(artifact, request)| (artifact.id::<Sha256>(), request.clone()))
                .collect(),
            publication,
        );
        let state = &mut self.replicas[replica];
        state.counters.signatures += artifacts.len();
        state
            .driver
            .runner
            .submit(Input::SigningCompleted(SigningCompletion::new(
                job.issued(),
                artifacts,
            )))
            .unwrap()
    }

    fn aggregate_vqc(&mut self, replica: usize, order: CompletionOrder) -> Step<FnDsa, Digest> {
        let Capability::Crypto(CryptoJob::AggregateVqc(job)) =
            self.take(replica, order, Capability::is_aggregate_vqc)
        else {
            unreachable!()
        };
        let certificate = symbolic_vqc(
            job.leader().clone(),
            &job.messages().collect::<Vec<_>>(),
            self.fixture.profiles[replica].codec(),
        );
        self.register_authenticated_successor(replica, Artifact::Vqc(certificate.clone()));
        self.replicas[replica].counters.vqcs += 1;

        self.replicas[replica]
            .driver
            .runner
            .submit(Input::Crypto(CryptoCompletion::Vqc(Box::new(
                VqcAggregateCompletion::prepare::<Sha256>(
                    &job,
                    certificate,
                    self.fixture.profiles[replica].codec(),
                )
                .expect("symbolic V-QCs must match their transcripts"),
            ))))
            .unwrap()
    }

    fn aggregate_lqc(&mut self, replica: usize, order: CompletionOrder) -> Step<FnDsa, Digest> {
        let Capability::Crypto(CryptoJob::AggregateLqc(job)) =
            self.take(replica, order, Capability::is_aggregate_lqc)
        else {
            unreachable!()
        };
        let certificate = symbolic_lqc(
            job.leader().clone(),
            job.votes(),
            self.fixture.profiles[replica].codec(),
        );
        self.register_authenticated_successor(replica, Artifact::Lqc(certificate.clone()));
        self.replicas[replica].counters.lqcs += 1;

        self.replicas[replica]
            .driver
            .runner
            .submit(Input::Crypto(CryptoCompletion::Lqc(Box::new(
                LqcAggregateCompletion::prepare::<Sha256>(
                    &job,
                    certificate,
                    self.fixture.profiles[replica].codec(),
                )
                .expect("symbolic L-QCs must match their votes"),
            ))))
            .unwrap()
    }

    fn build(&mut self, replica: usize, empty: bool) -> Step<FnDsa, Digest> {
        let Capability::Application(AppJob::Build(job, reference)) =
            self.take(replica, CompletionOrder::Oldest, Capability::is_build)
        else {
            unreachable!()
        };
        assert_eq!(
            job.context(Epoch::zero()).reference(),
            reference.as_ref().map(LqcProof::id)
        );
        if let Some(proof) = &reference {
            self.replicas[replica].expose(proof.artifact());
        }
        let commitment = (!empty).then(|| {
            digest(
                format!(
                    "fuzz build replica {replica} generation {} id {:?} parent {:?}",
                    job.issued().generation().get(),
                    job.issued().id(),
                    job.parent()
                )
                .as_bytes(),
            )
        });

        self.replicas[replica]
            .driver
            .runner
            .submit(Input::BlockBuilt(BuildCompletion::new(
                job.issued(),
                job.parent(),
                commitment,
            )))
            .unwrap()
    }

    fn verify(
        &mut self,
        replica: usize,
        order: CompletionOrder,
        valid: bool,
    ) -> Step<FnDsa, Digest> {
        let Capability::Verify(job) = self.take(replica, order, Capability::is_verify) else {
            unreachable!()
        };
        let completion = SymbolicVerifier::new(valid).complete(&job);
        let artifacts = job
            .items()
            .iter()
            .map(|item| item.ticket().artifact())
            .collect::<Vec<_>>();
        if valid {
            for item in job.items() {
                self.register_authenticated_successor(replica, item.artifact().clone());
            }
        }
        self.replicas[replica].counters.verifications += 1;
        self.replicas[replica]
                    .driver.runner
                    .submit(Input::Verified(completion))
                    .unwrap_or_else(|error| {
                        panic!(
                            "replica {replica} must accept verification in view {:?} for {artifacts:?}: {error:?}",
                            self.replicas[replica].driver.runner.inspect().view(),
                        )
                    })
    }

    fn poll(&mut self, replica: usize) {
        let due = self.replicas[replica].driver.runner.vote_build_due();
        let result = self.replicas[replica]
            .driver
            .runner
            .poll_with(self.poll_budget)
            .unwrap();

        // The voter opens a vote-build span before a poll the machine says begins the pass, so
        // that poll must begin it.
        assert!(
            !due || result
                .vote_builds
                .into_iter()
                .any(|build| matches!(build, VoteBuild::Started { .. })),
            "a poll reported as beginning the vote pass must begin it"
        );
        self.replicas[replica].driver.poll_ready = self.replicas[replica]
            .driver
            .runner
            .machine()
            .work_remaining();
        self.replicas[replica].counters.polls += 1;
        let (capabilities, activities) = result.into_parts();
        self.queue_effects(replica, capabilities);
        self.replicas[replica].check_reports(&activities);
    }

    fn finish_action(&mut self, replica: usize, action: Action) {
        self.actions.push(action);
        self.assert_invariants(replica);
    }

    /// Checks that each DA vote a signing reservation in `event` authorizes extends its chain's
    /// path at the instant the reservation enters the journal.
    ///
    /// The path is rebuilt from the certified anchor and the chosen blocks, because a later
    /// certificate may validly supersede a choice on a rival branch.
    fn assert_da_parents(machine: &Machine<Sha256, FnDsa>, event: &DomainEvent<FnDsa, Digest>) {
        let Change::OutboxQueued { effect, .. } = event.change() else {
            return;
        };
        let DurableEffect::Sign(sign) = effect.as_ref() else {
            return;
        };
        let mut tips = BTreeMap::new();
        for request in sign.requests() {
            let SignRequest::DaVote(block) = request else {
                continue;
            };
            let header = block.header();
            let tip = tips.entry(header.chain()).or_insert_with(|| {
                let mut tip = machine.certified_anchor(header.chain());
                for choice in machine.chosen_choices(header.chain()) {
                    if choice.header().height() <= tip.height() {
                        continue;
                    }
                    assert_eq!(choice.header().height(), tip.height().next());
                    assert_eq!(choice.header().parent(), tip.digest());
                    tip = choice.header().block_ref::<Sha256>();
                }
                tip
            });
            assert_eq!(header.height(), tip.height().next());
            assert_eq!(header.parent(), tip.digest());
            *tip = header.block_ref::<Sha256>();
        }
    }

    fn assert_invariants(&mut self, replica: usize) {
        let action_index = self.actions.len() - 1;
        let action = self.actions[action_index];
        let fuzz_coordinate = self.fuzz_coordinate;
        let coordinate = || {
            format!("action {action_index} {action:?}, replica {replica}, fuzz {fuzz_coordinate:?}")
        };

        // Replay the journal from the checkpoint and check that it ends at the appended cut.
        let state = &self.replicas[replica];
        let runner = &state.driver.runner;
        runner.machine().assert_artifact_indices();
        let mut replayed = Machine::<Sha256, FnDsa>::restore(
            runner.profile().clone(),
            runner.checkpoint().clone(),
        )
        .expect("the invariant replay checkpoint must restore");
        for event in runner.journal() {
            Self::assert_da_parents(&replayed, event);
            replayed.replay(event.clone()).unwrap_or_else(|error| {
                panic!("{}: the journal must replay: {error:?}", coordinate())
            });
        }
        let snapshot = replayed.live_snapshot_for_test();
        assert_eq!(
            snapshot.cursor(),
            state.driver.appended_cursor,
            "{}: replay must end at the exact appended cut",
            coordinate()
        );

        // Staging and replay are one transition function, so once the journal holds every event
        // the machine applied, it recovers the state the machine reached.
        let live = runner.machine().live_snapshot_for_test();
        assert!(
            live.cursor() != snapshot.cursor() || live == snapshot,
            "{}: replay must recover the live state",
            coordinate()
        );
        assert!(
            state.driver.acknowledged_cursor <= state.driver.appended_cursor,
            "{}: acknowledgement must not pass the durable journal cut",
            coordinate()
        );

        // Only an answer moves a machine the committee left behind, so an idle one must have asked,
        // even while the journal withholds its acknowledgements.
        let machine = runner.machine();
        assert!(
            !machine.inspect().is_live()
                || machine.work_remaining()
                || !machine.stranded()
                || machine
                    .resolution
                    .views
                    .keys()
                    .any(|view| view == machine.view()),
            "{}: an idle stranded machine must have a request open",
            coordinate()
        );

        // Check the production resource ceilings and lifecycle counts.
        let inspection = runner.inspect();
        let resources = self.fixture.profiles[replica].resources();
        let progress = runner.machine().progress();
        assert!(
            progress.artifact_cache_occupancy <= resources.max_cached_artifacts(),
            "{}: promised artifact slots must fit capacity",
            coordinate()
        );
        assert!(
            progress.outbox_occupancy <= resources.max_outbox_effects(),
            "{}: promised outbox slots must fit capacity",
            coordinate()
        );
        assert!(
            progress.outbox_occupancy + 2 <= resources.max_outbox_effects(),
            "{}: the durable outbox must leave room for the current view's signing choice",
            coordinate()
        );
        assert!(
            progress.dependency_waiters <= self.fixture.profiles[replica].max_waiting_artifacts(),
            "{}: waiting messages must fit every signer's share",
            coordinate()
        );
        assert!(
            progress.verification_artifacts
                <= progress.verification_jobs * resources.max_verification_batch(),
            "{}: verification tickets must fit their job bound",
            coordinate()
        );
        assert!(
            runner.machine().staged_barriers() <= MAX_STAGED_BARRIERS,
            "{}: staged barriers must fit their bound",
            coordinate()
        );
        assert!(
            inspection.cached_artifacts() <= resources.max_cached_artifacts(),
            "{}: cached artifacts must fit their bound",
            coordinate()
        );
        assert!(
            inspection.retained_artifact_references() <= resources.max_cached_artifacts(),
            "{}: durable artifact references must fit their bound",
            coordinate()
        );
        assert!(
            inspection.verification_jobs().len() <= resources.max_inflight_verifications(),
            "{}: verification jobs must fit the service bound",
            coordinate()
        );
        assert!(
            inspection.future_artifacts() <= resources.max_future_artifacts(),
            "{}: future artifacts must fit their bound",
            coordinate()
        );
        assert!(
            inspection.outbox().len() <= resources.max_outbox_effects(),
            "{}: the durable outbox must fit its bound",
            coordinate()
        );
        assert!(
            inspection.pending_artifacts()
                + inspection.waiting_artifacts()
                + inspection.ready_artifacts().len()
                <= inspection.cached_artifacts(),
            "{}: artifact lifecycle counts must not exceed retained artifacts",
            coordinate()
        );

        // Every exposed local signature has a durable origin that an acknowledged barrier covers.
        for artifact in state.signature_oracle.exposed_signatures.values() {
            if state
                .signature_oracle
                .externally_injected
                .contains(artifact)
            {
                continue;
            }
            let origin = state
                .signature_oracle
                .signing_events
                .get(artifact)
                .unwrap_or_else(|| {
                    panic!(
                        "{}: an exposed local signature must have a durable origin",
                        coordinate()
                    )
                });
            assert!(
                origin.covering_cursor <= state.driver.acknowledged_cursor,
                "{}: a signature must not escape before its covering barrier",
                coordinate()
            );
        }

        self.assert_publication_state(replica, state.driver.appended_cursor);
    }

    fn record_external_artifacts(
        &mut self,
        replica: usize,
        artifacts: impl IntoIterator<Item = usize>,
    ) {
        self.replicas[replica]
            .signature_oracle
            .externally_injected
            .extend(
                artifacts
                    .into_iter()
                    .map(|artifact| self.fixture.artifacts[artifact].id::<Sha256>()),
            );
    }

    fn register_authenticated_successor(
        &mut self,
        replica: usize,
        artifact: Artifact<FnDsa, Digest>,
    ) {
        let candidate = match artifact {
            Artifact::DaCertificate(certificate) => SuccessorCandidate {
                event: OracleEvent::DaCertificate(
                    certificate.header().chain(),
                    certificate.header().height(),
                ),
                artifact: Artifact::DaCertificate(certificate),
                followups: Vec::new(),
            },
            Artifact::Vqc(certificate) => SuccessorCandidate {
                event: OracleEvent::Exit(certificate.view()),
                followups: vec![OracleEvent::ViewAdvanced],
                artifact: Artifact::Vqc(certificate),
            },
            Artifact::Nullification(certificate) => SuccessorCandidate {
                event: OracleEvent::Exit(certificate.view()),
                followups: vec![OracleEvent::ViewAdvanced],
                artifact: Artifact::Nullification(certificate),
            },
            Artifact::Lqc(certificate) => {
                let view = certificate.view();
                let derived = certificate
                    .derive_vqc(self.fixture.profiles[replica].codec())
                    .expect("the independently completed L-QC must derive its exact V-QC");
                SuccessorCandidate {
                    event: OracleEvent::Exit(view),
                    followups: vec![OracleEvent::FinalityFloor(view)],
                    artifact: Artifact::Vqc(derived),
                }
            }
            Artifact::TransactionBlock(_)
            | Artifact::DaVote(_)
            | Artifact::LeaderBlock(_)
            | Artifact::Vote(_)
            | Artifact::NoVote(_)
            | Artifact::Nullify(_) => return,
        };
        let id = candidate.artifact.id::<Sha256>();
        match self.replicas[replica]
            .publication_oracle
            .successor_candidates
            .entry(id)
        {
            Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            Entry::Occupied(mut entry) => {
                let prior = entry.get_mut();
                assert_eq!(prior.artifact, candidate.artifact);
                assert_eq!(prior.event, candidate.event);
                for followup in candidate.followups {
                    if !prior.followups.contains(&followup) {
                        prior.followups.push(followup);
                    }
                }
                prior.followups.sort_by_key(|event| match event {
                    OracleEvent::ViewAdvanced => 0,
                    OracleEvent::FinalityFloor(_) => 1,
                    OracleEvent::DaCertificate(_, _) | OracleEvent::Exit(_) => 2,
                });
            }
        }
        let Some(cursor) = self.replicas[replica]
            .publication_oracle
            .candidate_publications
            .get(&id)
            .copied()
        else {
            return;
        };
        let followups = self.replicas[replica]
            .publication_oracle
            .successor_candidates[&id]
            .followups
            .clone();
        let recorded = self.replicas[replica]
            .publication_oracle
            .successor_followups
            .entry(cursor)
            .or_default();
        for followup in followups {
            if !recorded.contains(&followup) {
                recorded.push(followup);
            }
        }
        recorded.sort_by_key(|event| match event {
            OracleEvent::ViewAdvanced => 0,
            OracleEvent::FinalityFloor(_) => 1,
            OracleEvent::DaCertificate(_, _) | OracleEvent::Exit(_) => 2,
        });
    }

    fn schedule_signing(
        &mut self,
        replica: usize,
        sign: EffectId,
        artifacts: SignedArtifacts,
        publication: Publication<FnDsa, Digest>,
    ) {
        let state = &mut self.replicas[replica];
        state
            .signature_oracle
            .pending_signings
            .push_back(PendingSigning {
                sign,
                artifacts,
                publication,
            });
    }

    fn submit_malformed_verification(&mut self, replica: usize, kind: MalformedCompletion) {
        let jobs = self.replicas[replica]
            .driver
            .pending
            .iter()
            .filter_map(|effect| match effect {
                Capability::Verify(job) => Some(job.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let job = jobs
            .iter()
            .find(|job| job.items().len() >= 2)
            .expect("malformed verification must find a job with two items");
        let mut verdicts = job
            .items()
            .iter()
            .map(|item| Verdict::new(item.ticket(), true))
            .collect::<Vec<_>>();

        let generation = match kind {
            MalformedCompletion::StaleGeneration => job.issued().generation().next().unwrap(),
            MalformedCompletion::MissingVerdict => {
                verdicts.pop();
                job.issued().generation()
            }
            MalformedCompletion::DuplicateVerdict => {
                verdicts[1] = verdicts[0];
                job.issued().generation()
            }
            MalformedCompletion::ForeignTicket => {
                let foreign = jobs
                    .iter()
                    .find(|candidate| candidate.issued().id() != job.issued().id())
                    .expect("foreign-ticket coverage must find another live job");
                verdicts[1] = Verdict::new(foreign.items()[0].ticket(), true);
                job.issued().generation()
            }
            MalformedCompletion::ReorderedVerdicts => {
                verdicts.reverse();
                job.issued().generation()
            }
            MalformedCompletion::WrongArtifact => {
                let ticket = verdicts[1].ticket();
                verdicts[1] = Verdict::new(
                    VerificationTicket::new(
                        ticket.job(),
                        ArtifactId::new(digest(b"malformed verification artifact")),
                        ticket.observation(),
                    ),
                    true,
                );
                job.issued().generation()
            }
            MalformedCompletion::WrongObservation => {
                let ticket = verdicts[1].ticket();
                verdicts[1] = Verdict::new(
                    VerificationTicket::new(
                        ticket.job(),
                        ticket.artifact(),
                        Observation::new(
                            ticket.observation().cohort(),
                            ticket.observation().index().checked_add(1).unwrap(),
                        ),
                    ),
                    true,
                );
                job.issued().generation()
            }
        };
        let completion =
            VerificationCompletion::new(Issued::new(job.issued().id(), generation), verdicts);
        let result = self.replicas[replica]
            .driver
            .runner
            .submit(Input::Verified(completion));
        match kind {
            MalformedCompletion::StaleGeneration => {
                assert_eq!(result.unwrap().status(), &StepStatus::StaleCompletion);
            }
            MalformedCompletion::MissingVerdict
            | MalformedCompletion::DuplicateVerdict
            | MalformedCompletion::ForeignTicket
            | MalformedCompletion::ReorderedVerdicts
            | MalformedCompletion::WrongArtifact
            | MalformedCompletion::WrongObservation => {
                assert!(matches!(
                    result,
                    Err(DriverError::Step(StepError::CompletionMismatch))
                ));
            }
        }
        assert!(self.replicas[replica].driver.pending.iter().any(
            |effect| matches!(effect, Capability::Verify(candidate) if candidate.issued().id() == job.issued().id())
        ));
    }

    fn append(&mut self, replica: usize, job: &PersistJob<FnDsa, Digest>) {
        self.replicas[replica]
            .driver.runner
            .append(job)
            .unwrap_or_else(|error| {
                panic!(
                    "replica {replica} must append to its journal in view {:?} for barrier {} with events {:?}: {error:?}",
                    self.replicas[replica].driver.runner.inspect().view(),
                    job.id().get(),
                    job.events(),
                )
            });
        self.replicas[replica].driver.appended_cursor = job.last_cursor();
        self.assert_staging_matches_replay(replica);
    }

    fn acknowledge(
        &mut self,
        replica: usize,
        job: &PersistJob<FnDsa, Digest>,
    ) -> Step<FnDsa, Digest> {
        let step = self.replicas[replica]
            .driver.runner
            .acknowledge(job)
            .unwrap_or_else(|error| {
                panic!(
                    "replica {replica} must acknowledge its journal in view {:?} for barrier {} with events {:?}: {error:?}",
                    self.replicas[replica].driver.runner.inspect().view(),
                    job.id().get(),
                    job.events(),
                )
            });
        self.replicas[replica].driver.acknowledged_cursor = job.last_cursor();
        self.activate_acknowledged_followups(replica);
        self.record_publication_payloads(replica, step.capabilities());
        self.assert_publication_state(replica, job.last_cursor());
        if job
            .events()
            .iter()
            .any(|event| matches!(event.change(), Change::GenerationAdvanced { .. }))
        {
            self.assert_recovery_releases(replica, step.capabilities());
        }
        step
    }

    fn assert_staged_custody(released: &[DurableJob<FnDsa, Digest>]) {
        let staged = released
            .iter()
            .flat_map(DurableJob::forwarded_proofs)
            .map(|artifact| artifact.id::<Sha256>())
            .collect::<BTreeSet<_>>();

        // Every artifact a released publication retains is staged for resolver custody. A
        // proposal's block and parent are not staged.
        for job in released {
            job.request().visit_retained(|retained| {
                if let Retained::Artifact(artifact) = retained {
                    assert!(
                        staged.contains(&artifact.id::<Sha256>()),
                        "a released publication's artifacts must be staged for resolver custody"
                    );
                }
            });
        }
    }

    fn activate_acknowledged_followups(&mut self, replica: usize) {
        let state = &mut self.replicas[replica];
        let ready = state
            .publication_oracle
            .successor_followups
            .iter()
            .filter(|(cursor, _)| **cursor <= state.driver.acknowledged_cursor)
            .flat_map(|(cursor, events)| events.iter().map(|event| (*cursor, *event)))
            .filter(|pair| !state.publication_oracle.scheduled_followups.contains(pair))
            .collect::<Vec<_>>();
        for (cursor, event) in ready {
            state
                .publication_oracle
                .scheduled_followups
                .insert((cursor, event));
            let skips_local_certificate = matches!(event, OracleEvent::ViewAdvanced)
                && state.publication_oracle.successor_followups[&cursor]
                    .iter()
                    .any(|event| matches!(event, OracleEvent::FinalityFloor(_)))
                || matches!(event, OracleEvent::FinalityFloor(_));
            state
                .publication_oracle
                .pending_successors
                .push_back(PendingSuccessor {
                    event,
                    barriers_to_skip: usize::from(skips_local_certificate),
                });
        }
    }

    fn bind_pending_successor(&mut self, replica: usize, job: &PersistJob<FnDsa, Digest>) {
        let Some(pending) = self.replicas[replica]
            .publication_oracle
            .pending_successors
            .front_mut()
        else {
            return;
        };
        if pending.barriers_to_skip > 0 {
            pending.barriers_to_skip -= 1;
            return;
        }
        let pending = self.replicas[replica]
            .publication_oracle
            .pending_successors
            .pop_front()
            .unwrap();
        self.record_protocol_event(replica, job.last_cursor(), pending.event);
    }

    fn crash_and_restore(&mut self, replica: usize) -> Step<FnDsa, Digest> {
        let durable = self.replicas[replica].driver.appended_cursor;
        let expected = self.expected_publications(replica, durable);

        // Drop the volatile work and every oracle record past the durable cut.
        let state = &mut self.replicas[replica];
        state.driver.pending.clear();
        state.signature_oracle.pending_signings.clear();
        state.publication_oracle.pending_successors.clear();
        state.counters.crashes += 1;
        state
            .publication_oracle
            .protocol_events
            .retain(|cursor, _| *cursor <= durable);
        state
            .publication_oracle
            .successor_followups
            .retain(|cursor, _| *cursor <= durable);
        state
            .publication_oracle
            .candidate_publications
            .retain(|_, cursor| *cursor <= durable);
        state
            .publication_oracle
            .scheduled_followups
            .retain(|(cursor, _)| *cursor <= durable);
        state
            .signature_oracle
            .signing_events
            .retain(|_, origin| origin.event_cursor <= durable);
        state
            .publication_oracle
            .publications
            .retain(|id, _| id.get() <= durable.get());
        let step = state.driver.runner.crash_and_restore().unwrap();

        // Restoring the journal confirms the entire surviving prefix, including
        // an append that crashed before its acknowledgement reached the machine.
        state.driver.acknowledged_cursor = durable;
        assert!(
            step.capabilities()
                .iter()
                .all(|effect| !effect.is_publish())
        );
        state.publication_oracle.recovery_expected = Some(expected);
        self.assert_publication_state(replica, durable);
        step
    }

    fn assert_staging_matches_replay(&self, replica: usize) {
        let runner = &self.replicas[replica].driver.runner;
        let mut replayed = Machine::<Sha256, FnDsa>::restore(
            runner.profile().clone(),
            runner.checkpoint().clone(),
        )
        .expect("the initial world checkpoint must restore");
        for event in runner.journal() {
            replayed
                .replay(event.clone())
                .expect("every staged world event must replay");
        }
        assert_eq!(
            replayed.live_snapshot_for_test(),
            runner.machine().live_snapshot_for_test()
        );
    }

    fn record_persist_job(&mut self, replica: usize, job: &PersistJob<FnDsa, Digest>) {
        for event in job.events() {
            match event.change() {
                Change::SignedArtifacts {
                    sign, artifacts, ..
                } => {
                    self.record_signing_transition(
                        replica,
                        *sign,
                        event.cursor(),
                        job.last_cursor(),
                        artifacts.iter().map(|artifact| artifact.id::<Sha256>()),
                    );
                }
                Change::GenerationAdvanced { .. }
                | Change::OutboxQueued { .. }
                | Change::DaCertificateAdvanced { .. }
                | Change::ArtifactForwarded { .. }
                | Change::ViewAdvanced { .. }
                | Change::ViewSkipped { .. }
                | Change::RunExtended { .. }
                | Change::FinalityFloorAdvanced { .. }
                | Change::ViewCertificateCreated { .. } => {}
            }
        }
    }

    fn record_signing_transition(
        &mut self,
        replica: usize,
        sign_id: EffectId,
        event_cursor: Cursor,
        covering_cursor: Cursor,
        artifacts: impl IntoIterator<Item = ArtifactId<Digest>>,
    ) {
        let actual = artifacts.into_iter().collect::<Vec<_>>();
        let state = &mut self.replicas[replica];
        let index = state
            .signature_oracle
            .pending_signings
            .iter()
            .position(|pending| pending.sign == sign_id)
            .expect("a signing transition must match an independently scheduled completion");
        let pending = state
            .signature_oracle
            .pending_signings
            .remove(index)
            .unwrap();
        assert_eq!(
            actual,
            pending
                .artifacts
                .iter()
                .map(|(artifact, _)| *artifact)
                .collect::<Vec<_>>()
        );
        for (artifact, subject) in pending.artifacts {
            assert_eq!(
                sign(&subject, REPLICA_PARTICIPANTS[replica]).id::<Sha256>(),
                artifact
            );
            let origin = SigningOrigin {
                sign: sign_id,
                subject,
                event_cursor,
                covering_cursor,
            };
            let prior = state
                .signature_oracle
                .signing_events
                .insert(artifact, origin.clone());
            assert!(prior.is_none_or(|prior| prior == origin));
        }
        let publication_id = EffectId::from_cursor(event_cursor);
        self.record_known_publication(replica, publication_id, pending.publication);
    }

    fn record_protocol_event(&mut self, replica: usize, cursor: Cursor, event: OracleEvent) {
        let events = self.replicas[replica]
            .publication_oracle
            .protocol_events
            .entry(cursor)
            .or_default();
        if !events.contains(&event) {
            events.push(event);
        }
    }

    fn record_known_publication(
        &mut self,
        replica: usize,
        id: EffectId,
        publication: Publication<FnDsa, Digest>,
    ) {
        let observed = ObservedPublication {
            rules: publication_rules(&publication),
            publication,
        };
        let prior = self.replicas[replica]
            .publication_oracle
            .publications
            .insert(id, observed.clone());
        assert!(prior.is_none_or(|prior| prior == observed));
    }

    fn expected_publications(
        &self,
        replica: usize,
        cursor: Cursor,
    ) -> BTreeMap<EffectId, Publication<FnDsa, Digest>> {
        let state = successor_state(
            self.replicas[replica]
                .publication_oracle
                .protocol_events
                .iter()
                .filter(|(event_cursor, _)| **event_cursor <= cursor)
                .flat_map(|(_, events)| events.iter().copied()),
            self.fixture.profiles[replica].view_retention().get(),
        );
        self.replicas[replica]
            .publication_oracle
            .publications
            .iter()
            .filter(|(id, publication)| {
                id.get() <= cursor.get()
                    && !publication.rules.is_empty()
                    && publication
                        .rules
                        .iter()
                        .all(|rule| !matches!(rule, PublicationRule::OwnMessage(_)))
                    && !publication
                        .rules
                        .iter()
                        .all(|rule| rule.satisfied_by(&state))
            })
            .map(|(id, publication)| (*id, publication.publication.clone()))
            .collect()
    }

    fn assert_publication_state(&mut self, replica: usize, cursor: Cursor) {
        let expected = self.expected_publications(replica, cursor);
        let runner = &self.replicas[replica].driver.runner;
        let mut durable = Machine::<Sha256, FnDsa>::restore(
            runner.profile().clone(),
            runner.checkpoint().clone(),
        )
        .expect("the independently replayed publication prefix must restore");
        for event in runner
            .journal()
            .iter()
            .filter(|event| event.cursor() <= cursor)
        {
            durable
                .replay(event.clone())
                .expect("the independently bounded publication prefix must replay");
        }
        let snapshot = durable.live_snapshot_for_test();
        let tracked = self.replicas[replica]
            .publication_oracle
            .publications
            .iter()
            .filter(|(id, publication)| {
                id.get() <= cursor.get()
                    && !publication.rules.is_empty()
                    && publication
                        .rules
                        .iter()
                        .all(|rule| !matches!(rule, PublicationRule::OwnMessage(_)))
            })
            .map(|(id, _)| *id)
            .collect::<BTreeSet<_>>();
        let actual = snapshot
            .outbox()
            .iter()
            .filter(|(id, _)| tracked.contains(id))
            .map(|(id, entry)| (*id, entry.publication().clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            &actual,
            &expected,
            "the durable outbox must match the oracle at cursor {cursor:?}, oracle events {:?}, pending successors {:?}",
            self.replicas[replica].publication_oracle.protocol_events,
            self.replicas[replica].publication_oracle.pending_successors,
        );

        let expected_ids = expected.keys().copied().collect::<BTreeSet<_>>();
        self.replicas[replica]
            .publication_oracle
            .discharged_publications
            .extend(tracked.difference(&expected_ids).copied());
    }

    fn record_publication_payloads(
        &mut self,
        replica: usize,
        effects: &[Capability<FnDsa, Digest>],
    ) {
        for effect in effects {
            let Capability::Released(job) = effect else {
                continue;
            };
            if let Some(publication) = job.request().publication() {
                self.record_known_publication(replica, job.issued().id(), publication.clone());
            }
        }
    }

    fn assert_recovery_releases(&mut self, replica: usize, effects: &[Capability<FnDsa, Digest>]) {
        let Some(expected) = self.replicas[replica]
            .publication_oracle
            .recovery_expected
            .take()
        else {
            return;
        };
        let mut actual = BTreeMap::new();
        for effect in effects {
            let Capability::Released(job) = effect else {
                continue;
            };
            if !expected.contains_key(&job.issued().id()) {
                continue;
            }
            let publication = job
                .request()
                .publication()
                .expect("recovery must reissue only publications");
            assert!(
                actual
                    .insert(job.issued().id(), publication.clone())
                    .is_none()
            );
        }
        assert_eq!(actual, expected);
    }

    fn record_delivery(&mut self, replica: usize, id: EffectId, generation: Generation) {
        assert!(
            self.replicas[replica]
                .publication_oracle
                .publication_attempts
                .contains(&(id, generation))
        );
        assert!(
            self.replicas[replica]
                .publication_oracle
                .delivered_attempts
                .insert((id, generation))
        );
    }

    fn queue_effects(
        &mut self,
        replica: usize,
        effects: impl IntoIterator<Item = Capability<FnDsa, Digest>>,
    ) {
        for effect in effects {
            if let Capability::Journal(directive) = &effect {
                self.bind_pending_successor(replica, &directive.job);
                self.record_persist_job(replica, &directive.job);
            }
            match effect {
                // The runtime routes these to the per-chain validator tasks. The world drives the
                // same planes inline and offers the resulting run back to the machine.
                Capability::Validator(chain, command) => {
                    let state = &mut self.replicas[replica];
                    if matches!(command, ValidatorCommand::Observe(_)) {
                        state.counters.validations += 1;
                    }
                    let plane = &mut state.driver.validators[chain.get() as usize];
                    plane.apply(command);
                    let runner = &mut state.driver.runner;
                    runner.offer_da_votes(plane.offer(runner.generation()));
                    continue;
                }
                Capability::Acknowledged { retention, .. } => {
                    for artifact in retention {
                        self.replicas[replica].expose(&artifact);
                    }
                    continue;
                }
                Capability::Retain(artifact) => {
                    self.replicas[replica].expose(&artifact);
                    continue;
                }
                Capability::Forward(requests) => {
                    for request in requests {
                        self.replicas[replica].check_forward(request.artifact());
                    }
                    continue;
                }
                Capability::Retire(_) => continue,
                Capability::Timer(TimerCommand::View(timer)) => {
                    self.replicas[replica].driver.view_timer = Some(timer);
                    continue;
                }
                Capability::Timer(TimerCommand::Production(timer)) => {
                    self.replicas[replica].driver.production_timer = Some(timer);
                    continue;
                }
                Capability::Timer(TimerCommand::Pace(_)) => {
                    unreachable!("world tunings must not pace leaders")
                }

                // The world hosts no DA recovery tasks, so forwarded shares and anchor
                // confirmations have no recipient here. The world drops them, and these scenarios
                // certify their own blocks through observed certificates.
                Capability::ChainDa(..) => {
                    continue;
                }
                _ => {}
            }
            if effect.is_publish() {
                self.record_publication_attempt(replica, &effect);
            }
            self.replicas[replica].driver.pending.push_back(effect);
        }
        self.replicas[replica].counters.max_pending = self.replicas[replica]
            .counters
            .max_pending
            .max(self.replicas[replica].driver.pending.len());
    }

    fn record_publication_attempt(&mut self, replica: usize, effect: &Capability<FnDsa, Digest>) {
        let Capability::Released(job) = effect else {
            unreachable!()
        };
        let publication = job
            .request()
            .publication()
            .expect("a publication attempt must carry a publication");
        self.record_known_publication(replica, job.issued().id(), publication.clone());
        assert!(
            self.replicas[replica]
                .publication_oracle
                .publication_attempts
                .insert((job.issued().id(), job.issued().generation()))
        );

        // Record the protocol event of each successor candidate the publication retains. A
        // proposal's block and parent are not successor candidates.
        let mut published = Vec::new();
        job.request().visit_retained(|retained| {
            if let Retained::Artifact(artifact) = retained {
                published.push(Arc::clone(artifact));
            }
        });
        for artifact in published {
            let artifact_id = artifact.id::<Sha256>();
            let Some(candidate) = self.replicas[replica]
                .publication_oracle
                .successor_candidates
                .get(&artifact_id)
                .cloned()
            else {
                continue;
            };
            assert_eq!(artifact.as_ref(), &candidate.artifact);
            let cursor = Cursor::new(job.issued().id().get());
            let prior = self.replicas[replica]
                .publication_oracle
                .candidate_publications
                .insert(artifact_id, cursor);
            assert!(prior.is_none_or(|prior| prior == cursor));
            self.record_protocol_event(replica, cursor, candidate.event);
            let followups = self.replicas[replica]
                .publication_oracle
                .successor_followups
                .entry(cursor)
                .or_default();
            for followup in candidate.followups {
                if !followups.contains(&followup) {
                    followups.push(followup);
                }
            }
        }
        publication.visit_retained(|retained| {
            self.replicas[replica].expose(&retained.to_artifact());
        });
    }

    fn take(
        &mut self,
        replica: usize,
        order: CompletionOrder,
        predicate: fn(&Capability<FnDsa, Digest>) -> bool,
    ) -> Capability<FnDsa, Digest> {
        let pending = &mut self.replicas[replica].driver.pending;
        let index = match order {
            CompletionOrder::Oldest => pending.iter().position(predicate),
            CompletionOrder::Newest => pending.iter().rposition(predicate),
        }
        .expect("the replay action must name a pending effect");
        pending.remove(index).unwrap()
    }

    fn has(&self, replica: usize, predicate: fn(&Capability<FnDsa, Digest>) -> bool) -> bool {
        self.replicas[replica].driver.pending.iter().any(predicate)
    }

    fn can_malformed(&self, replica: usize, kind: MalformedCompletion) -> bool {
        let jobs = self.replicas[replica]
            .driver
            .pending
            .iter()
            .filter_map(|effect| match effect {
                Capability::Verify(job) => Some(job),
                _ => None,
            })
            .collect::<Vec<_>>();
        let has_batch = jobs.iter().any(|job| job.items().len() >= 2);
        has_batch && (!matches!(kind, MalformedCompletion::ForeignTicket) || jobs.len() >= 2)
    }

    fn durable_outcome(&self) -> DurableOutcome {
        DurableOutcome {
            journals: from_fn(|replica| self.replicas[replica].driver.runner.journal().to_vec()),
            snapshots: from_fn(|replica| {
                self.replicas[replica]
                    .driver
                    .runner
                    .machine()
                    .live_snapshot_for_test()
            }),
            inspections: from_fn(|replica| self.replicas[replica].driver.runner.inspect()),
            finality: from_fn(|replica| {
                self.replicas[replica]
                    .driver
                    .runner
                    .inspect()
                    .finality()
                    .to_vec()
            }),
            publications: from_fn(|replica| {
                self.replicas[replica]
                    .publication_oracle
                    .publications
                    .clone()
            }),
            exposed_signatures: from_fn(|replica| {
                self.replicas[replica]
                    .signature_oracle
                    .exposed_signatures
                    .clone()
            }),
            signing_events: from_fn(|replica| {
                self.replicas[replica]
                    .signature_oracle
                    .signing_events
                    .clone()
            }),
            pending: from_fn(|replica| {
                self.replicas[replica]
                    .driver
                    .pending
                    .iter()
                    .map(|effect| format!("{effect:?}"))
                    .collect()
            }),
        }
    }

    /// Applies schedulable actions for `replica` until `until` holds.
    ///
    /// [`Until::Persist`] stops as soon as a persistence barrier is pending. [`Until::Quiesce`]
    /// applies each pending barrier first and stops when nothing else is schedulable, asserting a
    /// full local drain when `local` is set. Other [`Until`] variants panic.
    fn drive(
        &mut self,
        replica: usize,
        until: Until,
        verification: CompletionOrder,
        validation: CompletionOrder,
        local: bool,
    ) {
        for _ in 0..MAX_DRAIN_TURNS {
            let persist = self.has(replica, Capability::is_journal);
            let action = match until {
                Until::Persist if persist => return,
                Until::Persist => self
                    .schedulable_action(replica, verification, validation, local)
                    .expect("the crash cut must reach a persistence barrier"),
                Until::Quiesce if persist => Action::new(replica, ActionKind::Persist),
                Until::Quiesce => {
                    let Some(action) =
                        self.schedulable_action(replica, verification, validation, local)
                    else {
                        if local {
                            self.assert_locally_drained(replica);
                        }
                        return;
                    };
                    action
                }
                Until::Step | Until::CursorAdvance => {
                    unreachable!("the world must drive to a barrier or to quiescence")
                }
            };
            self.apply(action);
        }
        panic!("fair effect scheduling must reach {until:?} within the turn limit");
    }

    fn assert_locally_drained(&self, replica: usize) {
        let state = &self.replicas[replica];
        assert!(
            !state.driver.poll_ready,
            "machine-owned scheduler work must not be stranded"
        );
        assert!(
            state.driver.pending.is_empty(),
            "the machine executor must leave no pending effects: {:?}",
            state.driver.pending
        );
        let inspection = state.driver.runner.inspect();
        assert!(inspection.pending_barrier().is_none());
        assert!(inspection.verification_jobs().is_empty());
        assert_eq!(inspection.resolution_jobs(), 0);
    }

    fn schedulable_action(
        &self,
        replica: usize,
        verification: CompletionOrder,
        validation: CompletionOrder,
        local: bool,
    ) -> Option<Action> {
        if self.has(replica, Capability::is_quarantine) {
            return Some(Action::new(replica, ActionKind::Block));
        }
        if self.has(replica, Capability::is_verify) {
            return Some(Action::new(
                replica,
                ActionKind::Verify {
                    order: verification,
                    valid: true,
                },
            ));
        }
        if self.has(replica, Capability::is_aggregate_vqc) {
            return Some(Action::new(
                replica,
                ActionKind::AggregateVqc {
                    order: verification,
                },
            ));
        }
        if self.has(replica, Capability::is_aggregate_lqc) {
            return Some(Action::new(
                replica,
                ActionKind::AggregateLqc {
                    order: verification,
                },
            ));
        }
        if self.has(replica, Capability::is_custody) {
            return Some(Action::new(
                replica,
                ActionKind::Custody { order: validation },
            ));
        }
        if local && self.has(replica, Capability::is_build) {
            return Some(Action::new(replica, ActionKind::Build { empty: true }));
        }
        if self.has(replica, Capability::is_resolve)
            && self.replicas[replica].driver.pending.iter().any(|effect| {
                matches!(effect, Capability::Resolver(ResolverCommand::Resolve(job)) if self.fixture.resolution(job.view()).is_some())
            })
        {
            return Some(Action::new(replica, ActionKind::Resolve));
        }
        if self.has(replica, Capability::is_resolver_control) {
            return Some(Action::new(replica, ActionKind::HandleResolutionEffect));
        }
        if self.replicas[replica].driver.poll_ready {
            return Some(Action::new(replica, ActionKind::Poll));
        }
        if self.has(replica, Capability::is_publish) {
            return Some(Action::new(replica, ActionKind::AcknowledgeDelivery));
        }
        if local && self.has(replica, Capability::is_sign) {
            return Some(Action::new(
                replica,
                ActionKind::Sign {
                    order: verification,
                },
            ));
        }
        if local && self.has(replica, Capability::is_sign_batch) {
            return Some(Action::new(
                replica,
                ActionKind::SignBatch {
                    order: verification,
                },
            ));
        }
        None
    }
}

/// What the durable oracle events have established so far.
#[derive(Debug)]
struct SuccessorState {
    certified: BTreeMap<ChainId, Height>,
    exit: Option<View>,
    retention_floor: View,
}

/// Folds `events` into the certified heights, highest exit, and retention floor they establish.
fn successor_state(
    events: impl IntoIterator<Item = OracleEvent>,
    view_retention: u64,
) -> SuccessorState {
    let mut state = SuccessorState {
        certified: BTreeMap::new(),
        exit: None,
        retention_floor: View::zero(),
    };
    let mut view = View::new(1);
    let mut retired_view = View::zero();
    for event in events {
        match event {
            OracleEvent::DaCertificate(chain, height) => {
                let certified = state.certified.entry(chain).or_insert(Height::zero());
                *certified = (*certified).max(height);
            }
            OracleEvent::Exit(successor) => {
                state.exit = Some(state.exit.map_or(successor, |exit| exit.max(successor)));
            }
            OracleEvent::ViewAdvanced => {
                view = View::new(view.get().checked_add(1).unwrap());
                let floor = View::new(view.get().saturating_sub(view_retention).saturating_sub(1))
                    .max(retired_view);
                state.retention_floor = state.retention_floor.max(floor);
            }
            OracleEvent::FinalityFloor(floor) => {
                view = View::new(floor.get().checked_add(1).unwrap());
                retired_view = retired_view.max(floor);
                state.retention_floor = state.retention_floor.max(floor);
            }
        }
    }
    state
}

impl PublicationRule {
    /// Returns whether `state` discharges the publication this rule guards.
    fn satisfied_by(&self, state: &SuccessorState) -> bool {
        match *self {
            Self::Block(chain, height) | Self::Vote(chain, height) => state
                .certified
                .get(&chain)
                .is_some_and(|certified| *certified >= height),
            Self::Certificate(chain, height) => state
                .certified
                .get(&chain)
                .is_some_and(|certified| *certified > height),
            Self::Exit(view) => state.exit.is_some_and(|successor| successor > view),
            Self::OwnMessage(view) => state.retention_floor >= view,
        }
    }
}

fn publication_rules(publication: &Publication<FnDsa, Digest>) -> Vec<PublicationRule> {
    match publication {
        Publication::Propose(proposal) => {
            vec![PublicationRule::OwnMessage(proposal.block().view())]
        }
        Publication::Broadcast(_) | Publication::Send(_) => publication
            .artifacts()
            .map(|artifact| publication_rule(artifact.as_ref()))
            .collect(),
    }
}

fn publication_rule(artifact: &Artifact<FnDsa, Digest>) -> PublicationRule {
    match artifact {
        Artifact::TransactionBlock(block) => {
            PublicationRule::Block(block.header().chain(), block.header().height())
        }
        Artifact::DaVote(vote) => {
            PublicationRule::Vote(vote.header().chain(), vote.header().height())
        }
        Artifact::DaCertificate(certificate) => PublicationRule::Certificate(
            certificate.header().chain(),
            certificate.header().height(),
        ),
        Artifact::Vqc(certificate) => PublicationRule::Exit(certificate.view()),
        Artifact::Nullification(certificate) => PublicationRule::Exit(certificate.view()),
        Artifact::LeaderBlock(block) => PublicationRule::OwnMessage(block.view()),
        Artifact::Vote(vote) => PublicationRule::OwnMessage(vote.view()),
        Artifact::NoVote(vote) => PublicationRule::OwnMessage(vote.view()),
        Artifact::Nullify(vote) => PublicationRule::OwnMessage(vote.view()),
        Artifact::Lqc(certificate) => PublicationRule::OwnMessage(certificate.view()),
    }
}

/// Derives the exact wire audience and order of a signing batch's publication from its
/// authorized requests. The reducer independently constructs the actual publication from the
/// signed artifacts.
fn expected_publication(
    requests: &[SignRequest<FnDsa, Digest>],
    artifacts: &[Arc<Artifact<FnDsa, Digest>>],
    producers: &[Participant],
) -> Publication<FnDsa, Digest> {
    assert_eq!(requests.len(), artifacts.len());
    match requests {
        [SignRequest::LeaderBlock(request)] => {
            let Artifact::LeaderBlock(block) = artifacts[0].as_ref() else {
                panic!("proposal must sign a leader block");
            };
            Publication::Propose(ProposalPublication::new(
                Arc::new(block.clone()),
                request.parent().clone(),
                request.attach_parent(),
            ))
        }
        [SignRequest::DaVote(_), ..] => {
            let sends = requests
                .iter()
                .zip(artifacts)
                .map(|(request, artifact)| {
                    let SignRequest::DaVote(block) = request else {
                        panic!("every directed request must be a DA vote");
                    };
                    SendRequest::new(
                        producers[block.header().chain().get() as usize],
                        Arc::clone(artifact),
                    )
                })
                .collect();
            Publication::Send(sends)
        }
        [
            SignRequest::NoVote { round: left },
            SignRequest::Nullify { round: right },
        ] if left == right => Publication::Broadcast(artifacts.into()),
        [_] => Publication::Broadcast(artifacts.into()),
        _ => panic!("a signing batch must have a known publication shape"),
    }
}

fn sign(request: &SignRequest<FnDsa, Digest>, replica: usize) -> Artifact<FnDsa, Digest> {
    match request {
        SignRequest::TransactionBlock(header) => Artifact::TransactionBlock(
            SignedTransactionBlock::new(header.clone(), attestation(replica as u32)),
        ),
        SignRequest::DaVote(request) => Artifact::DaVote(DaVote::new(
            request.header().clone(),
            role_attestation(replica as u32),
        )),
        SignRequest::LeaderBlock(request) => Artifact::LeaderBlock(SignedLeaderBlock::new(
            request.block().clone(),
            attestation(replica as u32),
        )),
        SignRequest::Vote(request) => {
            Artifact::Vote(Vote::new(request.clone(), attestation(replica as u32)))
        }
        SignRequest::NoVote { round } => {
            Artifact::NoVote(NoVote::new(*round, attestation(replica as u32)).unwrap())
        }
        SignRequest::Nullify { round } => {
            Artifact::Nullify(Nullify::new(*round, role_attestation(replica as u32)).unwrap())
        }
    }
}

fn delivery_correlation(effect: &Capability<FnDsa, Digest>) -> (EffectId, Generation) {
    let Capability::Released(job) = effect else {
        unreachable!("delivery actions must consume only publication effects")
    };
    assert!(matches!(job.request(), DurableEffect::Publish(_)));
    (job.issued().id(), job.issued().generation())
}

/// Per-replica knobs of one deterministic scenario.
#[derive(Copy, Clone, Debug)]
struct ReplicaKnobs {
    /// Delivers each leader block before its votes.
    proposal_first: bool,
    /// Completes the newest outstanding verification first.
    newest_verification: bool,
    /// Delivers votes in reverse order.
    reverse_votes: bool,
    /// The Byzantine participant votes the full view-one proposal.
    byzantine_full: bool,
    /// Delivers transaction blocks newest first.
    reverse_blocks: bool,
    /// The malformed verification completion submitted before the valid one.
    malformed: MalformedCompletion,
    /// Where the replica crashes around its signing barrier, if it does.
    crash: Option<BarrierCut>,
}

/// One deterministic three-replica schedule, from genesis through finality and recovery.
struct Scenario {
    /// Transaction blocks each producer chain carries.
    blocks: usize,
    /// Knobs of each replica.
    replicas: [ReplicaKnobs; REPLICAS],
    /// Work quanta one poll action may spend.
    poll_budget: NonZeroUsize,
}

impl Scenario {
    /// Creates a scenario that polls one work quantum at a time.
    const fn new(blocks: usize, replicas: [ReplicaKnobs; REPLICAS]) -> Self {
        Self {
            blocks,
            replicas,
            poll_budget: NonZeroUsize::MIN,
        }
    }

    /// Runs the schedule and returns its action plan and durable outcome.
    fn run(&self) -> (ReplayPlan, DurableOutcome) {
        let fixture = Fixture::new(self.blocks);
        let mut world = World::with_poll_budget(&fixture, self.poll_budget);
        self.start_and_reject_malformed(&mut world);
        self.deliver_view(&mut world, View::new(1));
        self.deliver_early_blocks(&mut world);
        self.deliver_view(&mut world, View::new(2));
        self.redeliver_transcripts(&mut world);
        self.crash_at_signing_barriers(&mut world);
        self.check_recovery(&mut world);

        let durable = world.durable_outcome();
        let mut plan = ReplayPlan::new(self.blocks);
        plan.actions = world.actions;
        (plan, durable)
    }

    /// Starts every replica and lets replica zero build twice. Each replica then receives two
    /// transaction blocks and the view-one leader, and rejects a malformed and then an invalid
    /// verification completion.
    fn start_and_reject_malformed(&self, world: &mut World<'_>) {
        for replica in 0..REPLICAS {
            world.apply(Action::new(replica, ActionKind::Start));
            world.drive(
                replica,
                Until::Quiesce,
                CompletionOrder::Oldest,
                CompletionOrder::Oldest,
                false,
            );
        }

        world.apply(Action::new(0, ActionKind::ProducerWake));
        world.drive(
            0,
            Until::Quiesce,
            CompletionOrder::Oldest,
            CompletionOrder::Oldest,
            false,
        );
        assert!(world.has(0, Capability::is_build));
        world.apply(Action::new(0, ActionKind::Build { empty: false }));
        world.drive(
            0,
            Until::Quiesce,
            CompletionOrder::Oldest,
            CompletionOrder::Oldest,
            false,
        );
        assert!(world.has(0, Capability::is_build));
        world.apply(Action::new(0, ActionKind::Build { empty: true }));
        world.drive(
            0,
            Until::Quiesce,
            CompletionOrder::Oldest,
            CompletionOrder::Oldest,
            true,
        );

        for (replica, knobs) in self.replicas.iter().enumerate() {
            world.apply(Action::new(
                replica,
                ActionKind::DeliverPair {
                    artifacts: [FIRST_TRANSACTION_BLOCK, FIRST_TRANSACTION_BLOCK + 1],
                },
            ));
            world.apply(Action::new(
                replica,
                ActionKind::Deliver {
                    artifact: VIEW_ONE_LEADER,
                },
            ));
            world.apply(Action::new(
                replica,
                ActionKind::MalformedVerify {
                    kind: knobs.malformed,
                },
            ));
            world.apply(Action::new(
                replica,
                ActionKind::Verify {
                    order: CompletionOrder::Oldest,
                    valid: false,
                },
            ));
            world.drive(
                replica,
                Until::Quiesce,
                CompletionOrder::Oldest,
                CompletionOrder::Oldest,
                false,
            );
        }
    }

    /// Delivers `view`'s proposal and votes to each replica, leaving out the replica's own vote,
    /// and checks that the replica leaves the view and finalizes a pool in view one.
    fn deliver_view(&self, world: &mut World<'_>, view: View) {
        for (replica, omitted) in REPLICA_PARTICIPANTS.into_iter().enumerate() {
            let knobs = &self.replicas[replica];
            let (proposal, first_vote, byzantine) = match view.get() {
                1 => (
                    VIEW_ONE_LEADER,
                    VIEW_ONE_HONEST_VOTES,
                    if knobs.byzantine_full {
                        VIEW_ONE_BYZANTINE_FULL
                    } else {
                        VIEW_ONE_BYZANTINE_EMPTY
                    },
                ),
                2 => (VIEW_TWO_LEADER, VIEW_TWO_VOTES, VIEW_TWO_BYZANTINE_VOTE),
                _ => unreachable!("the scenario must drive only views one and two"),
            };
            let mut messages = (0..HONEST)
                .filter(|signer| *signer != omitted)
                .map(|signer| first_vote + signer)
                .collect::<Vec<_>>();
            messages.push(byzantine);
            if knobs.reverse_votes {
                messages.reverse();
            }
            let index = if knobs.proposal_first {
                0
            } else {
                messages.len()
            };
            messages.insert(index, proposal);
            for artifact in messages {
                world.apply(Action::new(replica, ActionKind::Deliver { artifact }));
            }
            world.drive(
                replica,
                Until::Quiesce,
                order(knobs.newest_verification),
                CompletionOrder::Oldest,
                false,
            );
            let inspection = world.replicas[replica].driver.runner.inspect();
            assert!(inspection.view() > view);
            if view == View::new(1) {
                assert!(inspection.pools().iter().any(|pool| pool.finalized()));
            }
        }
    }

    /// Delivers every transaction block to replicas zero and two.
    fn deliver_early_blocks(&self, world: &mut World<'_>) {
        for replica in (0..REPLICAS).step_by(2) {
            let transactions =
                transaction_order(self.blocks, self.replicas[replica].reverse_blocks);
            for artifact in transactions {
                world.apply(Action::new(replica, ActionKind::Deliver { artifact }));
            }
            let verification = order(self.replicas[replica].newest_verification);
            world.drive(replica, Until::Quiesce, verification, verification, false);
        }
    }

    /// Redelivers both views' leaders and votes, except the replica's own votes, and every
    /// transaction block.
    fn redeliver_transcripts(&self, world: &mut World<'_>) {
        for (replica, participant) in REPLICA_PARTICIPANTS.into_iter().enumerate() {
            let mut artifacts = vec![
                VIEW_ONE_LEADER,
                VIEW_ONE_BYZANTINE_FULL,
                VIEW_ONE_BYZANTINE_EMPTY,
                VIEW_TWO_LEADER,
            ];
            artifacts.extend((0..HONEST).map(|signer| VIEW_ONE_HONEST_VOTES + signer));
            artifacts.extend((0..HONEST).map(|signer| VIEW_TWO_VOTES + signer));
            artifacts.retain(|artifact| {
                *artifact != VIEW_ONE_HONEST_VOTES + participant
                    && *artifact != VIEW_TWO_VOTES + participant
            });
            artifacts.push(VIEW_TWO_BYZANTINE_VOTE);
            artifacts.extend(transaction_order(
                self.blocks,
                self.replicas[replica].reverse_blocks,
            ));
            if self.replicas[replica].reverse_votes {
                artifacts.reverse();
            }
            for artifact in artifacts {
                world.apply(Action::new(replica, ActionKind::Deliver { artifact }));
            }
        }
    }

    /// Signs each replica's next released request and crashes it at its configured barrier cut,
    /// then drives every replica to quiescence.
    fn crash_at_signing_barriers(&self, world: &mut World<'_>) {
        for replica in (0..REPLICAS).rev() {
            let verification = order(self.replicas[replica].newest_verification);
            world.drive(replica, Until::Quiesce, verification, verification, false);
            let action = if world.has(replica, Capability::is_sign) {
                Action::new(
                    replica,
                    ActionKind::Sign {
                        order: verification,
                    },
                )
            } else {
                assert!(world.has(replica, Capability::is_sign_batch));
                Action::new(
                    replica,
                    ActionKind::SignBatch {
                        order: verification,
                    },
                )
            };
            world.apply(action);
            world.drive(replica, Until::Persist, verification, verification, true);
            match self.replicas[replica].crash {
                None => world.apply(Action::new(replica, ActionKind::Persist)),
                Some(BarrierCut::BeforeAppend) => {
                    world.apply(Action::new(replica, ActionKind::CrashAndRestore))
                }
                Some(BarrierCut::AfterAppend) => {
                    world.apply(Action::new(replica, ActionKind::CrashAfterAppend))
                }
                Some(BarrierCut::AfterAck) => {
                    world.apply(Action::new(replica, ActionKind::Persist));
                    if world.has(replica, Capability::is_publish) {
                        world.apply(Action::new(replica, ActionKind::AcknowledgeDelivery));
                    }
                    world.apply(Action::new(replica, ActionKind::CrashAndRestore));
                }
            }
        }
        for replica in (0..REPLICAS).rev() {
            let verification = order(self.replicas[replica].newest_verification);
            world.drive(replica, Until::Quiesce, verification, verification, true);
        }
    }

    /// Crashes and restores each replica once more, then checks that every replica finalized,
    /// drained, and exercised each kind of work.
    fn check_recovery(&self, world: &mut World<'_>) {
        for (replica, knobs) in self.replicas.iter().enumerate() {
            assert!(
                !world.replicas[replica]
                    .publication_oracle
                    .discharged_publications
                    .is_empty()
            );
            world.apply(Action::new(replica, ActionKind::CrashAndRestore));
            let verification = order(knobs.newest_verification);
            world.drive(replica, Until::Quiesce, verification, verification, true);
        }

        assert_eq!(
            world
                .replicas
                .iter()
                .map(|replica| replica.counters.crashes)
                .sum::<usize>(),
            REPLICAS
                + self
                    .replicas
                    .iter()
                    .filter(|knobs| knobs.crash.is_some())
                    .count()
        );
        for replica in &world.replicas {
            let inspection = replica.driver.runner.inspect();
            assert!(inspection.view() >= View::new(3));
            assert!(inspection.finality().len() >= 2);
            assert!(inspection.finality_floor() >= View::new(1));
            assert!(inspection.pending_barrier().is_none());
            assert!(replica.counters.polls > 0);
            assert!(replica.counters.verifications > 0);
            assert!(replica.counters.validations > 0);
            assert!(replica.counters.deliveries > 0);
            assert!(replica.counters.max_pending > 1);
            assert!(replica.counters.vqcs >= 2);
            assert!(replica.counters.lqcs >= 2);
            assert!(replica.counters.signatures > 0);
            assert!(
                !replica
                    .publication_oracle
                    .discharged_publications
                    .is_empty()
            );
        }
    }
}

const fn order(newest: bool) -> CompletionOrder {
    if newest {
        CompletionOrder::Newest
    } else {
        CompletionOrder::Oldest
    }
}

/// Returns the fixture indices of the first `blocks` transaction blocks, newest first when
/// `reverse` is set.
fn transaction_order(blocks: usize, reverse: bool) -> Vec<usize> {
    let range = FIRST_TRANSACTION_BLOCK..FIRST_TRANSACTION_BLOCK + blocks;
    if reverse {
        range.rev().collect()
    } else {
        range.collect()
    }
}

mod exposure;
pub(crate) mod fuzz;
#[cfg(test)]
mod tests;
