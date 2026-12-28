//! A live check that the happens-before and state-coverage matchers follow the
//! logs that production Simplex emits.
//!
//! Three production engines (participants 1, 2 and 3) run on the ed25519 scheme
//! with one scripted participant, `S` (participant 0), on the simulated network.
//! Each engine logs through its own [`NodeSubscriber`] teed into the trace
//! collector, and the p2p sniffer records its wire arrivals, as in a Standard run
//! with happens-before and state coverage. The run ends once every expected kind
//! has fired, or at [`DEADLINE`], and the test names each kind that did not fire.
//!
//! The scenario forces every kind; none depends on timing or on the runtime seed:
//!
//! - Views with an honest leader and no planted fault produce the proposal,
//!   vote, certificate, certification and view-entry kinds.
//! - `S` signs its own copy of every honest vote, except in [`Plan::withheld`],
//!   so the honest engines keep a quorum while one of them falls behind. It never
//!   signs both a nullify and a finalize in one view.
//! - On the first honest certificate of each type, `S` sends every engine a copy
//!   moved to [`FAR_VIEW`]. Its signatures cover the original round and no
//!   certificate exists at that view, so each batcher verifies and rejects it
//!   ("invalid certificate", with the type in `kind`).
//! - In its first led view, and in every led view after the third, `S` sends a
//!   nullify instead of a proposal. The batchers hint the timeout ("timing out
//!   view") and the view is nullified.
//! - In its second led view, `S` proposes a block that names that view as its
//!   parent. The voters reject the ancestry before they ask their automaton.
//! - In its third led view, `S` proposes a block whose parent skips the view
//!   before. An honest engine that does not lead that view refuses to certify
//!   it, and `S` signs nothing there, so it is neither nullified nor finalized:
//!   a single nullify that is not the leader's hints no timeout. The other two
//!   engines ask `S`, the proposal's leader, for the missing nullification. `S`
//!   answers one of them with the notarization it holds, its payload changed,
//!   and the other with the notarization unchanged.
//! - The automaton of engine 1 rejects the proposal of the first view that
//!   engine 2 leads and drops the verification of the first view that engine 3
//!   leads, and that of engine 2 drops the certification of the first view that
//!   engine 1 leads. Engine 2 stays in that view until the other two engines
//!   and `S` finalize it. Each fault is checked at its own engine and view, so
//!   each of the voter's four verification and certification failure messages
//!   is checked on its own.
//!
//! Every engine blocks with a [`NoopBlocker`], so blocking `S` changes nothing.
//!
//! A control run leaves two steps out ([`Omit`]) and checks that exactly the
//! kinds those steps force are reported missing.

use crate::{
    SniffChannel, SniffingReceiver,
    happens_before::{
        EventKind,
        capture::{EventLog, NodeSubscriber},
    },
    sniff_sink, state_cov, warn_trace_dispatch,
};
use commonware_codec::{Copying, Decode, DecodeExt, Encode};
use commonware_consensus::{
    Automaton, CertifiableAutomaton, Handoff, Viewable,
    simplex::{
        ForwardPolicy,
        elector::{Config as ElectorConfig, Elector as _},
        mocks::{application, relay, reporter},
        types::{Certificate, Context, Finalize, Notarization, Notarize, Nullify, Proposal, Vote},
    },
    types::{Epoch, Participant, Round, TermLength, View, ViewDelta},
};
use commonware_consensus_fuzz_core::{
    BlockFilterChoice, CertifyChoice, DEFAULT_MAILBOX_SIZE, EPOCH, FuzzInput,
    MIN_REQUIRED_CONTAINERS, N4F1C3, PublicKeyOf, ReporterWiring, clog, setup_network,
    simplex::{Simplex, SimplexEd25519},
    start_validator_engine,
    strategy::StrategyChoice,
    utils::Partition,
};
use commonware_cryptography::{Sha256, certificate::Verifier as _, sha256::Digest as Sha256Digest};
use commonware_macros::select;
use commonware_p2p::{
    CheckedSender as _, LimitedSender as _, Receiver as _, Recipients, simulated,
    utils::mocks::NoopBlocker,
};
use commonware_resolver::p2p::mocks::{Message as ResolverMessage, Payload as ResolverPayload};
use commonware_runtime::{
    Clock, IoBuf, Runner as _, Spawner as _, Supervisor as _, deterministic,
    telemetry::traces::collector::{RecordedEvent, TraceStorage},
};
use commonware_utils::{
    channel::{fallible::OneshotExt as _, oneshot},
    ordered::Set,
    sequence::U64,
};
use futures::future::{Either, Ready, ready};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Arc,
    time::Duration,
};
use tracing::{Dispatch, dispatcher};

type P = SimplexEd25519;
type Scheme = <P as Simplex>::Scheme;
type PublicKey = PublicKeyOf<P>;
type Leaders = <<P as Simplex>::Elector as ElectorConfig<Scheme>>::Elector;
type Ballot = Vote<Scheme, Sha256Digest>;
type Proof = Certificate<Scheme, Sha256Digest>;
type Outbound = simulated::Sender<PublicKey, deterministic::Context>;
type Inbound = clog::Receiver<PublicKey>;
type Mailbox = application::Mailbox<Sha256Digest, PublicKey>;

/// Participant index of `S`.
const SCRIPTED: usize = 0;

/// Simulated time after which the run stops looking for missing kinds. The
/// scenario's last forced step happens within its first dozen views.
const DEADLINE: Duration = Duration::from_secs(10);

/// Simulated time between two looks for missing kinds.
const POLL: Duration = Duration::from_millis(50);

/// The view `S` moves one certificate of each type to. No run reaches it.
const FAR_VIEW: View = View::new(1_000_000);

/// The payload of the notarization `S` changes before it answers [`Plan::misled`].
const CHANGED_PAYLOAD: [u8; 32] = [7; 32];

/// The payload of the blocks `S` proposes. No engine verifies them.
const SCRIPTED_PAYLOAD: [u8; 32] = [9; 32];

const LEADER_TIMEOUT: Duration = Duration::from_secs(1);
const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);

/// Mean and standard deviation, in milliseconds, of every mock application latency.
const APPLICATION_LATENCY: (f64, f64) = (10.0, 5.0);

/// Every [`EventKind`]. The match in [`missing`] stops compiling when a kind is
/// added, until the kind is added here.
const KINDS: [EventKind; 27] = [
    EventKind::Propose,
    EventKind::ReceiveProposal,
    EventKind::VerifyRequested,
    EventKind::VerifyFailed,
    EventKind::ProposalInvalid,
    EventKind::SendNotarize,
    EventKind::SendNullify,
    EventKind::SendFinalize,
    EventKind::SendNotarization,
    EventKind::SendNullification,
    EventKind::SendFinalization,
    EventKind::ReceiveNotarize,
    EventKind::ReceiveNullify,
    EventKind::ReceiveFinalize,
    EventKind::ReceiveNotarization,
    EventKind::ReceiveNullification,
    EventKind::ReceiveFinalization,
    EventKind::ProcessNotarization,
    EventKind::ProcessNullification,
    EventKind::ProcessFinalization,
    EventKind::QuorumNotarization,
    EventKind::QuorumNullification,
    EventKind::QuorumFinalization,
    EventKind::CertifyRequested,
    EventKind::CertifyFailed,
    EventKind::TimeoutFired,
    EventKind::EnterView,
];

/// The state-coverage keys (`actor:kind`) of the batcher's invalid-certificate
/// warning, one per certificate type.
const INVALID_CERTIFICATE_WARNINGS: [&str; 3] = [
    "batcher:invalid_notarization",
    "batcher:invalid_nullification",
    "batcher:invalid_finalization",
];

/// The state-coverage keys (`actor:kind`) of the voter's verification and
/// certification warnings.
const VOTER_WARNINGS: [&str; 2] = [
    "voter:proposal_failed_verification",
    "voter:proposal_failed_certification",
];

/// The state-coverage tokens of `key` in `family` that did not fire: the event
/// token, and the prefix of its view bucket when no bucket fired.
fn unfired(fired: &[String], family: &str, key: &str) -> Vec<String> {
    let token = format!("{family}:{key}");
    let bucket = format!("{family}_view_bucket:{key}:");
    let mut unfired = Vec::new();
    if !fired.contains(&token) {
        unfired.push(token);
    }
    if !fired.iter().any(|fired| fired.starts_with(&bucket)) {
        unfired.push(bucket);
    }
    unfired
}

/// The kinds, planted failures and tokens that have not fired yet.
fn missing(log: &EventLog, events: &[RecordedEvent], plan: &Plan) -> Vec<String> {
    for kind in KINDS {
        match kind {
            EventKind::Propose
            | EventKind::ReceiveProposal
            | EventKind::VerifyRequested
            | EventKind::VerifyFailed
            | EventKind::ProposalInvalid
            | EventKind::SendNotarize
            | EventKind::SendNullify
            | EventKind::SendFinalize
            | EventKind::SendNotarization
            | EventKind::SendNullification
            | EventKind::SendFinalization
            | EventKind::ReceiveNotarize
            | EventKind::ReceiveNullify
            | EventKind::ReceiveFinalize
            | EventKind::ReceiveNotarization
            | EventKind::ReceiveNullification
            | EventKind::ReceiveFinalization
            | EventKind::ProcessNotarization
            | EventKind::ProcessNullification
            | EventKind::ProcessFinalization
            | EventKind::QuorumNotarization
            | EventKind::QuorumNullification
            | EventKind::QuorumFinalization
            | EventKind::CertifyRequested
            | EventKind::CertifyFailed
            | EventKind::TimeoutFired
            | EventKind::EnterView => {}
        }
    }
    let kinds = log.kinds();
    let mut missing: Vec<String> = KINDS
        .into_iter()
        .filter(|kind| !kinds.contains(kind))
        .map(|kind| format!("{kind:?}"))
        .collect();
    for (index, view, fault) in plan.faults() {
        let kind = fault.logged();
        if !log.has(index as u32, view.get(), kind) {
            missing.push(format!(
                "{kind:?} of engine {index} at its {fault:?} in {view}"
            ));
        }
    }
    let warn = state_cov::warn_event_tokens(events);
    for key in INVALID_CERTIFICATE_WARNINGS
        .into_iter()
        .chain(VOTER_WARNINGS)
    {
        missing.extend(unfired(&warn, "warn_event", key));
    }
    let trace = state_cov::trace_event_tokens(events);
    for (_, kind) in state_cov::TRACE_KINDS {
        missing.extend(unfired(&trace, "trace_event", kind));
    }
    missing
}

/// What the automaton of one honest engine does wrong, at one view. The voter
/// logs a different message for each.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// Answers false to the verification (`proposal failed verification`).
    RejectVerify,
    /// Drops the verification request without an answer (`failed to verify
    /// proposal`).
    DropVerify,
    /// Drops the certification request without an answer (`failed to certify
    /// proposal`).
    DropCertify,
    /// Answers false to the certification (`proposal failed certification`).
    RejectCertify,
}

impl Fault {
    /// The happens-before kind of the failure the voter logs.
    const fn logged(self) -> EventKind {
        match self {
            Self::RejectVerify | Self::DropVerify => EventKind::VerifyFailed,
            Self::DropCertify | Self::RejectCertify => EventKind::CertifyFailed,
        }
    }
}

/// The mock application's automaton, with [`Fault`]s at some views.
#[derive(Clone)]
struct Planted {
    inner: Mailbox,
    plants: Vec<(View, Fault)>,
}

impl Planted {
    fn fault(&self, round: Round) -> Option<Fault> {
        self.plants
            .iter()
            .find_map(|(view, fault)| (*view == round.view()).then_some(*fault))
    }
}

/// A receiver that already holds false.
fn rejected() -> Ready<oneshot::Receiver<bool>> {
    let (sender, receiver) = oneshot::channel();
    sender.send_lossy(false);
    ready(receiver)
}

/// A receiver whose sender is gone.
fn dropped() -> Ready<oneshot::Receiver<bool>> {
    let (_, receiver) = oneshot::channel();
    ready(receiver)
}

impl Automaton for Planted {
    type Context = Context<Sha256Digest, PublicKey>;
    type Digest = Sha256Digest;

    fn propose(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Self::Digest>> + Send {
        self.inner.propose(context)
    }

    fn verify(
        &mut self,
        context: Self::Context,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        match self.fault(context.round) {
            Some(Fault::RejectVerify) => Either::Left(rejected()),
            Some(Fault::DropVerify) => Either::Left(dropped()),
            _ => Either::Right(self.inner.verify(context, payload)),
        }
    }
}

impl CertifiableAutomaton for Planted {
    fn prepare(
        &mut self,
        context: Self::Context,
    ) -> impl Future<Output = oneshot::Receiver<Handoff<Self::Digest>>> + Send {
        self.inner.prepare(context)
    }

    fn certify(
        &mut self,
        round: Round,
        payload: Self::Digest,
    ) -> impl Future<Output = oneshot::Receiver<bool>> + Send {
        match self.fault(round) {
            Some(Fault::RejectCertify) => Either::Left(rejected()),
            Some(Fault::DropCertify) => Either::Left(dropped()),
            _ => Either::Right(self.inner.certify(round, payload)),
        }
    }
}

/// Steps `S` leaves out of the scenario, for the control run.
#[derive(Clone, Copy, Debug, Default)]
struct Omit {
    /// No certificate copies at [`FAR_VIEW`].
    far_copies: bool,
    /// A nullify instead of the proposal in the second led view.
    invalid_parent: bool,
}

/// The views of the scenario, all derived from the leader schedule.
#[derive(Clone, Copy, Debug)]
struct Plan {
    /// The first three views `S` leads.
    led: [View; 3],
    /// The view before the third led view: [`Self::refuser`] refuses to
    /// certify it and `S` signs nothing in it.
    withheld: View,
    /// The first honest engine that does not lead [`Self::withheld`].
    refuser: usize,
    /// The first honest engine other than [`Self::refuser`]: `S` answers its
    /// requests with a changed notarization.
    misled: usize,
    /// The first view engine 2 leads: engine 1 rejects its proposal.
    rejected: View,
    /// The first view engine 3 leads: engine 1 drops its verification.
    dropped_verify: View,
    /// The first view engine 1 leads: engine 2 drops its certification.
    dropped: View,
}

impl Plan {
    fn new(leaders: &Leaders) -> Self {
        let leader = |view: View| leaders.elect(Round::new(Epoch::new(EPOCH), view), ());
        let first_led = |participant: usize, from: View| {
            (from.get()..from.get() + 2 * N4F1C3.n as u64)
                .map(View::new)
                .find(|view| leader(*view) == Participant::from_usize(participant))
                .expect("every participant leads within two rotations")
        };
        let first = first_led(SCRIPTED, View::new(1));
        let second = first_led(SCRIPTED, first.next());
        let third = first_led(SCRIPTED, second.next());
        let withheld = third.previous().expect("the third led view is above one");
        let refuser = (1..N4F1C3.n as usize)
            .find(|index| leader(withheld) != Participant::from_usize(*index))
            .expect("one leader leaves two honest engines");
        let misled = (1..N4F1C3.n as usize)
            .find(|index| *index != refuser)
            .expect("three honest engines");
        let plan = Self {
            led: [first, second, third],
            withheld,
            refuser,
            misled,
            rejected: first_led(2, View::new(1)),
            dropped_verify: first_led(3, View::new(1)),
            dropped: first_led(1, View::new(1)),
        };
        assert!(
            leader(withheld) != Participant::from_usize(SCRIPTED)
                && plan.rejected < withheld
                && plan.dropped_verify < withheld
                && plan.dropped < withheld,
            "the leader schedule does not fit the scenario: {plan:?}"
        );
        plan
    }

    /// The faults planted in honest engine `index`.
    fn plants(&self, index: usize) -> Vec<(View, Fault)> {
        let mut plants = Vec::new();
        if index == 1 {
            plants.push((self.rejected, Fault::RejectVerify));
            plants.push((self.dropped_verify, Fault::DropVerify));
        }
        if index == 2 {
            plants.push((self.dropped, Fault::DropCertify));
        }
        if index == self.refuser {
            plants.push((self.withheld, Fault::RejectCertify));
        }
        plants
    }

    /// Every planted fault, with its honest engine and view.
    fn faults(&self) -> impl Iterator<Item = (usize, View, Fault)> + '_ {
        (1..N4F1C3.n as usize).flat_map(move |index| {
            self.plants(index)
                .into_iter()
                .map(move |(view, fault)| (index, view, fault))
        })
    }
}

/// The channel a message of `S` goes out on.
#[derive(Clone, Copy)]
enum Channel {
    Vote,
    Certificate,
    Resolver,
}

/// The vote types `S` signs, for its echo bookkeeping.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Signed {
    Notarize,
    Nullify,
    Finalize,
}

/// The scripted participant `S`.
struct Scripted {
    context: deterministic::Context,
    scheme: Scheme,
    participants: Vec<PublicKey>,
    leaders: Leaders,
    plan: Plan,
    omit: Omit,
    votes: Outbound,
    certificates: Outbound,
    resolver: Outbound,
    /// The highest view it entered.
    entered: View,
    /// The votes it signed, by view and type.
    signed: BTreeSet<(View, Signed)>,
    /// The certificate types it already moved to [`FAR_VIEW`].
    moved: BTreeSet<u8>,
    /// The honest notarizations it holds, by view.
    notarizations: BTreeMap<View, Notarization<Scheme, Sha256Digest>>,
}

impl Scripted {
    fn leads(&self, view: View) -> bool {
        self.leaders.elect(Round::new(Epoch::new(EPOCH), view), ())
            == Participant::from_usize(SCRIPTED)
    }

    async fn send(&mut self, channel: Channel, to: Recipients<PublicKey>, bytes: Vec<u8>) {
        let sender = match channel {
            Channel::Vote => &mut self.votes,
            Channel::Certificate => &mut self.certificates,
            Channel::Resolver => &mut self.resolver,
        };
        loop {
            match sender.check(to.clone()) {
                Ok(checked) => {
                    assert!(
                        checked.send(IoBuf::from(bytes), true).accepted(),
                        "the network refused a message of the scripted participant"
                    );
                    return;
                }
                Err(retry) => self.context.sleep_until(retry).await,
            }
        }
    }

    async fn vote(&mut self, vote: Option<Ballot>) {
        let vote = vote.expect("the scripted participant signs");
        self.send(Channel::Vote, Recipients::All, vote.encode().to_vec())
            .await;
    }

    async fn nullify(&mut self, view: View) {
        self.signed.insert((view, Signed::Nullify));
        let round = Round::new(Epoch::new(EPOCH), view);
        let vote = Nullify::sign::<Sha256Digest>(&self.scheme, round).map(Vote::Nullify);
        self.vote(vote).await;
    }

    async fn propose(&mut self, view: View, parent: View) {
        self.signed.insert((view, Signed::Notarize));
        let round = Round::new(Epoch::new(EPOCH), view);
        let proposal = Proposal::new(round, parent, Sha256Digest::from(SCRIPTED_PAYLOAD));
        let vote = Notarize::sign(&self.scheme, proposal).map(Vote::Notarize);
        self.vote(vote).await;
    }

    /// Acts in `view` when it newly enters it.
    async fn enter(&mut self, view: View) {
        if view <= self.entered {
            return;
        }
        self.entered = view;
        if !self.leads(view) {
            return;
        }
        let [first, second, third] = self.plan.led;
        if view == second && !self.omit.invalid_parent {
            self.propose(view, view).await;
        } else if view == third {
            let parent = view
                .previous()
                .and_then(View::previous)
                .expect("the third led view is above two");
            self.propose(view, parent).await;
        } else if view == first || view == second || view > third {
            self.nullify(view).await;
        }
    }

    /// Signs its own copy of an honest vote.
    async fn on_vote(&mut self, bytes: &[u8]) {
        let Ok(heard) = Ballot::decode(Copying(bytes)) else {
            return;
        };
        let view = heard.view();
        if view == self.plan.withheld {
            return;
        }
        let (signed, conflicting) = match &heard {
            Vote::Notarize(_) => (Signed::Notarize, None),
            Vote::Nullify(_) => (Signed::Nullify, Some(Signed::Finalize)),
            Vote::Finalize(_) => (Signed::Finalize, Some(Signed::Nullify)),
        };
        if self.signed.contains(&(view, signed))
            || conflicting.is_some_and(|other| self.signed.contains(&(view, other)))
        {
            return;
        }
        self.signed.insert((view, signed));
        let vote = match heard {
            Vote::Notarize(heard) => {
                Notarize::sign(&self.scheme, heard.proposal).map(Vote::Notarize)
            }
            Vote::Nullify(heard) => {
                Nullify::sign::<Sha256Digest>(&self.scheme, heard.round).map(Vote::Nullify)
            }
            Vote::Finalize(heard) => {
                Finalize::sign(&self.scheme, heard.proposal).map(Vote::Finalize)
            }
        };
        self.vote(vote).await;
    }

    /// Keeps notarizations, moves the first certificate of each type to
    /// [`FAR_VIEW`] and enters the next view.
    async fn on_certificate(&mut self, bytes: &[u8]) {
        let Ok(proof) = Proof::decode_cfg(Copying(bytes), &self.scheme.certificate_codec_config())
        else {
            return;
        };
        let view = proof.view();
        let far = Round::new(Epoch::new(EPOCH), FAR_VIEW);
        let (kind, moved) = match proof {
            Certificate::Notarization(proof) => {
                self.notarizations
                    .entry(view)
                    .or_insert_with(|| proof.clone());
                let mut copy = proof;
                copy.proposal.round = far;
                (0, Certificate::Notarization(copy))
            }
            Certificate::Nullification(mut copy) => {
                copy.round = far;
                (1, Certificate::Nullification(copy))
            }
            Certificate::Finalization(mut copy) => {
                copy.proposal.round = far;
                (2, Certificate::Finalization(copy))
            }
        };
        if !self.omit.far_copies && self.moved.insert(kind) {
            self.send(
                Channel::Certificate,
                Recipients::All,
                moved.encode().to_vec(),
            )
            .await;
        }
        self.enter(view.next()).await;
    }

    /// Answers a request with the lowest notarization it holds at or above the
    /// requested view: changed for [`Plan::misled`], unchanged otherwise.
    async fn on_resolver(&mut self, from: PublicKey, bytes: &[u8]) {
        let Ok(message) = ResolverMessage::<U64>::decode(Copying(bytes)) else {
            return;
        };
        let ResolverPayload::Request(requested) = message.payload else {
            return;
        };
        let requested = View::new(u64::from(&requested));
        let Some((_, notarization)) = self.notarizations.range(requested..).next() else {
            return;
        };
        let mut answer = notarization.clone();
        if from == self.participants[self.plan.misled] {
            answer.proposal.payload = Sha256Digest::from(CHANGED_PAYLOAD);
        }
        let response = ResolverMessage::<U64> {
            id: message.id,
            payload: ResolverPayload::Response(
                Proof::Notarization(answer).encode().to_vec().into(),
            ),
        };
        self.send(
            Channel::Resolver,
            Recipients::One(from),
            response.encode().to_vec(),
        )
        .await;
    }

    async fn run(mut self, mut votes: Inbound, mut certificates: Inbound, mut resolver: Inbound) {
        self.enter(View::new(1)).await;
        loop {
            select! {
                message = votes.recv() => {
                    let Ok((_, bytes)) = message else { return };
                    self.on_vote(bytes.as_ref()).await;
                },
                message = certificates.recv() => {
                    let Ok((_, bytes)) = message else { return };
                    self.on_certificate(bytes.as_ref()).await;
                },
                message = resolver.recv() => {
                    let Ok((from, bytes)) = message else { return };
                    self.on_resolver(from, bytes.as_ref()).await;
                },
            }
        }
    }
}

/// The network input: four participants, one of them Byzantine, connected.
fn input() -> FuzzInput {
    FuzzInput {
        tape: Vec::new(),
        raw_bytes: Vec::new(),
        required_containers: MIN_REQUIRED_CONTAINERS,
        term_length: TermLength::ONE,
        optimistic_views: ViewDelta::zero(),
        slow_certifiers: false,
        handoff: Handoff::Wait,
        degraded_network: false,
        degraded_victim: N4F1C3.n as usize - 1,
        configuration: N4F1C3,
        partition: Partition::Connected,
        strategy: StrategyChoice::AnyScope,
        mailbox_size: DEFAULT_MAILBOX_SIZE,
        forwarding: ForwardPolicy::Disabled,
        certify: CertifyChoice::Always,
        block_filter: BlockFilterChoice::None,
        reporting: ReporterWiring::Solo,
        sizes_enable: true,
        knobs: commonware_consensus_fuzz_core::knobs::KnobPlan::default(),
        congestion: commonware_consensus_fuzz_core::congestion::CongestionPlan::default(),
        hetero: commonware_consensus_fuzz_core::hetero::HeteroPlan::default(),
        channel_cut: commonware_consensus_fuzz_core::channel_cut::ChannelCutPlan::default(),
        storage_io: commonware_consensus_fuzz_core::storage_io::StorageIoPlan::default(),
        fault_profile: commonware_consensus_fuzz_core::fault_profile::FaultProfilePlan::default(),
    }
}

/// Runs the scenario and returns the kinds and tokens that never fired.
fn run(omit: Omit, log: EventLog, store: TraceStorage, collector: Dispatch) -> Vec<String> {
    let input = input();
    deterministic::Runner::default().start(|mut context| async move {
        let (oracle, participants, schemes, mut registrations) =
            setup_network::<P>(&mut context, &input).await;
        let set: Set<PublicKey> = participants
            .as_slice()
            .try_into()
            .expect("public keys are unique");
        let elector = P::elector(input.term_length, input.optimistic_views);
        let plan = Plan::new(&elector.clone().build(&set));
        let relay = Arc::new(relay::Relay::new());

        let scripted = participants[SCRIPTED].clone();
        let (
            (votes, vote_receiver),
            (certificates, certificate_receiver),
            (resolver, resolver_receiver),
        ) = registrations
            .remove(&scripted)
            .expect("the scripted participant is registered");
        let payloads = relay.register(scripted);
        let scheme = schemes[SCRIPTED].clone();
        let leaders = elector.clone().build(&set);
        let members = participants.clone();
        context.child("scripted").spawn(move |context| async move {
            // Registered with the relay, `S` reads nothing from it.
            let _payloads = payloads;
            let script = Scripted {
                context,
                scheme,
                participants: members,
                leaders,
                plan,
                omit,
                votes,
                certificates,
                resolver,
                entered: View::zero(),
                signed: BTreeSet::new(),
                moved: BTreeSet::new(),
                notarizations: BTreeMap::new(),
            };
            script
                .run(vote_receiver, certificate_receiver, resolver_receiver)
                .await;
        });

        let peers: Arc<[PublicKey]> = participants.clone().into();
        let ambiguous: Arc<[u32]> = Vec::new().into();
        let hb_log = Some(log.clone());
        let mut engines = Vec::new();
        for (index, validator) in participants.iter().enumerate().skip(1) {
            let scheme = schemes[index].clone();
            let context = context
                .child("validator")
                .with_attribute("public_key", validator);
            let (
                (vote_sender, vote_receiver),
                (certificate_sender, certificate_receiver),
                (resolver_sender, resolver_receiver),
            ) = registrations
                .remove(validator)
                .expect("every validator is registered");
            let sniffed = |receiver: Inbound, channel: SniffChannel| {
                SniffingReceiver::<P, _>::new(
                    receiver,
                    channel,
                    scheme.certificate_codec_config(),
                    sniff_sink::<P>(&hb_log, index as u32, &peers, &ambiguous),
                )
            };
            let vote_receiver = sniffed(vote_receiver, SniffChannel::Vote);
            let certificate_receiver = sniffed(certificate_receiver, SniffChannel::Certificate);
            let resolver_receiver = sniffed(resolver_receiver, SniffChannel::Resolver);

            let reporter = reporter::Reporter::new(
                context.child("reporter"),
                reporter::Config {
                    participants: set.clone(),
                    scheme: scheme.clone(),
                    elector: elector.clone(),
                },
            );
            let (actor, application) = application::Application::new(
                context.child("application"),
                application::Config::<Sha256, _> {
                    relay: relay.clone(),
                    me: validator.clone(),
                    propose_latency: APPLICATION_LATENCY,
                    verify_latency: APPLICATION_LATENCY,
                    certify_latency: APPLICATION_LATENCY,
                    should_certify: application::Certifier::Always,
                },
            );
            actor.start();
            let automaton = Planted {
                inner: application.clone(),
                plants: plan.plants(index),
            };
            let subscriber =
                NodeSubscriber::new(index as u32, log.clone()).with_inner(collector.clone());
            let engine = dispatcher::with_default(&Dispatch::new(subscriber), || {
                start_validator_engine::<P, _, _, _, _, _, _, _, _, _, _, _>(
                    &context,
                    NoopBlocker::default(),
                    scheme.clone(),
                    elector.clone(),
                    automaton,
                    application,
                    reporter,
                    validator.to_string(),
                    LEADER_TIMEOUT,
                    CERTIFICATION_TIMEOUT,
                    DEFAULT_MAILBOX_SIZE,
                    ForwardPolicy::Disabled,
                    (vote_sender, vote_receiver),
                    (certificate_sender, certificate_receiver),
                    (resolver_sender, resolver_receiver),
                    false,
                )
            });
            engines.push(engine);
        }

        let deadline = context.current() + DEADLINE;
        loop {
            let missing = missing(&log, &store.get_all(), &plan);
            if missing.is_empty() || context.current() >= deadline {
                drop((oracle, engines));
                return missing;
            }
            context.sleep(POLL).await;
        }
    })
}

/// Runs the scenario under the trace collector that state coverage reads.
fn capture(omit: Omit) -> Vec<String> {
    let store = TraceStorage::default();
    let collector = warn_trace_dispatch(store.clone());
    let log = EventLog::new();
    dispatcher::with_default(&collector, || {
        run(omit, log.clone(), store.clone(), collector.clone())
    })
}

#[test]
fn production_logs_reach_every_modelled_kind() {
    let missing = capture(Omit::default());
    assert!(
        missing.is_empty(),
        "production Simplex logs never produced: {missing:?}"
    );
}

#[test]
fn omitted_steps_leave_their_kinds_missing() {
    // The far-view copies are the only invalid certificates and the
    // invalid-parent proposal is the only ancestry the voters reject. Every
    // other kind still fires, so a control run that stalls fails too.
    let missing: BTreeSet<String> = capture(Omit {
        far_copies: true,
        invalid_parent: true,
    })
    .into_iter()
    .collect();
    let mut omitted = BTreeSet::from([format!("{:?}", EventKind::ProposalInvalid)]);
    for key in INVALID_CERTIFICATE_WARNINGS {
        omitted.extend(unfired(&[], "warn_event", key));
    }
    assert_eq!(missing, omitted);
}
