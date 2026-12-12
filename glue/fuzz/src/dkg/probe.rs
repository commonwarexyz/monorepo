//! The probe driver: real [`probe::Actor`]s over the deterministic simulated
//! network, driven through their public mailbox and P2P boundaries by a
//! bounded adversarial event program. No consensus and no ceremony runs.
//!
//! Five identities take part. Four are the dealers of every epoch: one runs
//! the discovering probe and three run source probes, each over a real marshal
//! actor seeded with the finalized history the input selects and a state-sync
//! plan opened over the checkpoints the input selects, which the harness
//! writes to the plan's checkpoint partition before the plan opens. A source
//! serves an epoch's boundary from that epoch's checkpoint alone. The fifth
//! is tracked as a next player and is not a dealer; the program sends as it.
//!
//! The history is a fabricated chain: blocks of the reshare chain's type in
//! epochs of two blocks, each final block of an epoch carrying the description
//! of the next. Epoch zero's output is a trusted deal over the mock group and
//! every later epoch's a reshare of the one before, so every description
//! carries the first deal's group public key, which every marshal and probe
//! verifies with, and every block is finalized under the threshold scheme of
//! its epoch's output. A source may instead hold a foreign chain: the same
//! construction from another deal, so its finalizations decode and do not
//! verify.
//!
//! Every source probe's sender is wrapped so that the response it builds is
//! captured as opaque bytes instead of being sent, together with the request
//! it answers. The event program then releases, duplicates, replays, or cuts
//! those bytes, and injects junk, all through the simulated network. The
//! discovering probe's sender, receiver, and blocker are wrapped too, so the
//! run's ledger holds, in the probe's own order, every request it sent, every
//! message it took, and every block it placed.
//!
//! Nothing here reproduces the probe's verification, floor selection, or
//! state transitions; the driver reads no more of a message than the tag and
//! epoch of the probe's own requests. It records what happened and
//! [`invariants`] judges it once the runtime has stopped: the artifact
//! against the request rounds and what each source was seeded with (I12,
//! I13) and every block against what was delivered (I14). No artifact is
//! required of a run.

use super::{
    COMMITTEE, Digest, DkgProbeFuzzInput, Info, MockGroup, PublicKey, RESHARE_NAMESPACE,
    app::{BLOCK_CFG, Block, BlockContext},
    context::EngineContext,
    invariants::{
        self, PROBE_TAGS, ProbeArtifact, ProbeChain, ProbeCheckpoint, ProbeCounts,
        ProbeFinalization, ProbeLedger, ProbeRun, ProbeSend, ProbeShape, ProbeSource, ProbeStep,
    },
    joiner::Probe,
    network::harness,
    probe_input::{CHECKPOINT_EPOCHS, SOURCES, SourceCheckpoint, introducing},
    public_keys,
    report::{Judged, Report},
    reshare_stack::{Variant, archives, backfill_config, marshal_config, max_message_size, peers},
    runner,
    schedule::directory_of,
    scheme::{Scheme, certificate_verifier},
    signers,
    stack::MAX_SUPPORTED_MODE,
};
use crate::stateful::{
    MAILBOX_SIZE, MAX_ADVANCE_STEPS, MAX_RAW_PAYLOAD, MAX_SOURCE_HEIGHT, PAGE_CACHE_SIZE,
    PAGE_SIZE, PROBE_EPOCH_LENGTH, PROBE_RETRY_TIMEOUT, PROBE_STEP, ProbeEvent,
    observe::{Acking, Observed, ObservedBlocker, Witness, certify, inject, prefix},
    runner::{LINK, network_sized},
    stack::TEST_QUOTA,
};
use commonware_consensus::{
    simplex::{
        marshal::{
            Start,
            core::{Actor as MarshalActor, Mailbox as MarshalMailbox},
            resolver::p2p as marshal_resolver,
        },
        types::{Context, Proposal},
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, Round, View},
};
use commonware_cryptography::{
    Digestible as _, Signer as _,
    bls12381::{
        dkg::feldman_desmedt::{Dealer, Info as Ceremony, Logs, Output, Player, Reveal, deal},
        primitives::{group::Share, sharing::Mode},
    },
    certificate::Verifier as _,
    ed25519,
};
use commonware_glue::dkg::{
    probe,
    state_sync::{Config as StateSyncConfig, Plan as StateSyncPlan},
    types::{EpochOutcome, Payload},
};
use commonware_macros::select;
use commonware_p2p::{
    Recipients, Sender as _,
    simulated::{Oracle, Receiver, Sender},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock as _, Handle, IoBuf, Supervisor as _, buffer::paged::CacheRef, deterministic,
};
use commonware_storage::metadata::{self, Metadata};
use commonware_utils::{
    N3f1, NZDuration, NZUsize,
    channel::oneshot::{self, error::TryRecvError},
    ordered::{Map, Set},
    sequence::U64,
};
use futures::future::select_all;
use std::{collections::BTreeMap, fmt, time::Duration};

/// Label the driver reports under.
const TARGET: &str = "glue-dkg-probe";

/// Channel identifiers.
const CHANNEL_PROBE: u64 = 0;
const CHANNEL_BACKFILL: u64 = 1;

/// The engine of the discovering probe. The sources are the engines after it.
const DISCOVERER: usize = 0;

/// Artifact subscriptions the program may hold open at once.
const MAX_SUBSCRIPTIONS: usize = 2;

/// How long the discovering probe waits before it asks again or tries
/// another responder. It is the stateful probe target's timeout, which the
/// event bounds this target reuses were set for: ten event settles, so a
/// phase of a discovery that takes more events is retried, and shorter than
/// an advance of ten steps with its settle, so one such advance lets it
/// expire whenever the probe last sent a request.
const RETRY_TIMEOUT: Duration = PROBE_RETRY_TIMEOUT;

// An advance of the most steps a program draws outlasts the retry timeout.
const _: () =
    assert!(PROBE_STEP.as_millis() * MAX_ADVANCE_STEPS as u128 > RETRY_TIMEOUT.as_millis());

/// Bound on the simulated duration of a run. The longest program, of only the
/// longest advances, ends before it, so it is reached only by a run that
/// stalls.
const RUN_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a marshal's fetch waits for a peer. No marshal of this target
/// fetches.
const FETCH_TIMEOUT: Duration = Duration::from_millis(500);

/// The kinds of event, in the order the report counts them.
const KINDS: [&str; 10] = [
    "subscribe",
    "unsubscribe",
    "attach",
    "release",
    "duplicate",
    "replay",
    "truncate",
    "fragment",
    "junk",
    "advance",
];

type Marshal = MarshalMailbox<Scheme, Variant>;
type RawSender = Sender<PublicKey, deterministic::Context>;

/// Why a probe run stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Every event was executed.
    Program,
    /// The run's bounded timeout expired.
    Timeout,
    /// A marshal or a probe stopped.
    Stopped,
}

impl fmt::Display for ProbeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Program => f.write_str("program"),
            Self::Timeout => f.write_str("timeout"),
            Self::Stopped => f.write_str("stopped"),
        }
    }
}

/// What one probe run observed. The counts show how much each check
/// compared, so a run that emitted no artifact reads as such.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    /// Why the run stopped.
    pub outcome: ProbeOutcome,
    /// Events executed, by kind: subscribe, unsubscribe, attach, release,
    /// duplicate, replay, truncate, fragment, junk, advance. A junk event
    /// counts only when its bytes were sent.
    pub events: [usize; KINDS.len()],
    /// How much each check compared.
    pub counts: ProbeCounts,
    /// How many records the check of each invariant judged, in the units of
    /// `SPEC.md`, section 8.1.
    pub judged: Judged,
}

impl ProbeReport {
    /// Whether the discovering probe emitted an artifact, which the checks
    /// then compared.
    pub const fn measured(&self) -> bool {
        self.counts.floors > 0 && self.counts.comparisons > 0
    }
}

impl fmt::Display for ProbeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{TARGET}] outcome={} events={}",
            self.outcome,
            self.events.iter().sum::<usize>(),
        )?;
        for (kind, count) in KINDS.iter().zip(self.events) {
            write!(f, " {kind}={count}")?;
        }
        write!(
            f,
            " solicitations={} fetches={} latest_replies={} boundary_replies={} block_replies={} \
             deliveries={} refusals={} admissions={} unsettled={} blocks={} blocked_peers={} \
             artifacts={} floors={} comparisons={} {}",
            self.counts.solicitations,
            self.counts.fetches,
            self.counts.latest_replies,
            self.counts.boundary_replies,
            self.counts.block_replies,
            self.counts.deliveries,
            self.counts.refusals,
            self.counts.admissions,
            self.counts.unsettled,
            self.counts.blocks,
            self.counts.blocked_peers,
            self.counts.artifacts,
            self.counts.floors,
            self.counts.comparisons,
            self.judged,
        )
    }
}

impl Report for ProbeReport {
    fn judged(&self) -> Judged {
        self.judged
    }
}

/// libFuzzer entry point.
pub fn fuzz_dkg_probe(input: DkgProbeFuzzInput) {
    runner::fuzz(input.raw_bytes.clone(), input, run_dkg_probe);
}

/// Run one event program and return what the run measured.
///
/// A run is fully determined by its input.
pub fn run_dkg_probe(input: DkgProbeFuzzInput) -> ProbeReport {
    measure(&observe(input))
}

/// What a run observed, to be checked once the runtime has stopped.
pub(super) struct Observations {
    pub(super) outcome: ProbeOutcome,
    pub(super) events: [usize; KINDS.len()],
    pub(super) run: ProbeRun,
    /// Engines of which a marshal or a probe stopped before the run ended.
    pub(super) stopped: Vec<usize>,
}

/// Where a run stands when a negative control may plant a fault in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stage {
    /// Every actor has started and no event has been executed.
    Started,
    /// Every event has been executed and the closing window begins.
    Closing,
}

/// Run one event program and return what was observed of it.
fn observe(input: DkgProbeFuzzInput) -> Observations {
    observe_planted(input, async |_, _| {})
}

/// Run one event program with `plant` called at every [`Stage`], and return
/// what was observed of it.
///
/// libFuzzer plants nothing. A test plants a fault in the running harness, so
/// that the fault is rejected by the measurement every run goes through. No
/// engine of this target is compromised, so no panic is tolerated.
pub(super) fn observe_planted(
    input: DkgProbeFuzzInput,
    plant: impl AsyncFn(&mut Harness, Stage),
) -> Observations {
    observe_seeded(input, Seeding::default(), plant)
}

/// Run one event program whose sources' plans open over `seeding`, with
/// `plant` called at every [`Stage`], and return what was observed of it.
fn observe_seeded(
    input: DkgProbeFuzzInput,
    seeding: Seeding<'_>,
    plant: impl AsyncFn(&mut Harness, Stage),
) -> Observations {
    let (observed, panics) = runner::execute(input.raw_bytes.clone(), |context| {
        run(context, input, seeding, plant)
    });
    invariants::check_panics(&panics, &[]);
    invariants::check_engines_running(&observed.stopped);
    observed
}

/// Records a regression test writes to a source's checkpoint partition in
/// place of those the input selects: given the source's position, the
/// fabricated chain, and the foreign chain, the records to write.
#[cfg(test)]
pub(super) type Seed = dyn Fn(usize, &Chain, &Chain) -> Vec<ProbeCheckpoint> + Sync;

/// What the sources' plans open over: the checkpoints the input selects, or
/// the records a regression test builds; and where a regression test that
/// watches the seeding has what it saw recorded.
#[cfg(test)]
#[derive(Clone, Copy, Default)]
pub(super) struct Seeding<'a>(
    pub(super) Option<&'a Seed>,
    pub(super) Option<&'a commonware_utils::sync::Mutex<Vec<Seeded>>>,
);

/// What a regression test saw of the seeding of one member's plan.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Seeded {
    /// The member, the discovering probe's being 0.
    pub(super) member: usize,
    /// What the partitions of its plan held before it was seeded.
    pub(super) before: super::fixtures::Plan,
    /// The partition of every blob the seeding opened or removed, in order.
    pub(super) touched: Vec<String>,
    /// What the partitions of its plan held when its plan opened over them.
    pub(super) opened: super::fixtures::Plan,
}

/// What a watched seeding of one member has seen so far.
#[cfg(test)]
struct Watch(Option<(super::fixtures::Plan, super::context::Touched)>);

/// What a seeding that nothing watches has seen: nothing.
#[cfg(not(test))]
struct Watch;

/// What the sources' plans open over: the checkpoints the input selects.
#[cfg(not(test))]
#[derive(Clone, Copy, Default)]
struct Seeding<'a>(std::marker::PhantomData<&'a ()>);

/// Run one event program whose sources' plans open over the records `seed`
/// builds in place of the checkpoints the input selects, with `plant` called
/// at every [`Stage`], and return what was observed of it.
///
/// Only a regression test seeds records the input cannot select, such as a
/// checkpoint whose introducing block lies above its source's heights.
#[cfg(test)]
pub(super) fn observe_with_seed(
    input: DkgProbeFuzzInput,
    seed: &Seed,
    plant: impl AsyncFn(&mut Harness, Stage),
) -> Observations {
    observe_seeded(input, Seeding(Some(seed), None), plant)
}

/// Run one event program, whose sources' plans open over the records `seed`
/// builds if there is one and over those the input selects otherwise, with
/// `plant` called at every [`Stage`]. Return what was observed of it, and
/// what was seen of the seeding of each member's plan, in the order of the
/// members.
#[cfg(test)]
pub(super) fn observe_seeding(
    input: DkgProbeFuzzInput,
    seed: Option<&Seed>,
    plant: impl AsyncFn(&mut Harness, Stage),
) -> (Observations, Vec<Seeded>) {
    let seeded = commonware_utils::sync::Mutex::new(Vec::new());
    let observed = observe_seeded(input, Seeding(seed, Some(&seeded)), plant);
    (observed, seeded.into_inner())
}

/// Measurement point, outside the runtime so a violation is never caught.
pub(super) fn measure(observed: &Observations) -> ProbeReport {
    let counts = invariants::check_probe(&observed.run);
    ProbeReport {
        outcome: observed.outcome,
        events: observed.events,
        counts,
        judged: counts.judged(),
    }
}

/// A chain the harness fabricates: the description of every epoch, the block
/// at every height a source may hold, and the finalization of each.
pub(super) struct Chain {
    /// Verifies the chain's finalizations, in every epoch.
    verifier: Scheme,
    /// The description of each epoch, from epoch zero.
    pub(super) infos: Vec<Info>,
    /// The block at each height, from genesis.
    pub(super) blocks: Vec<Block>,
    /// The finalization of the block at each height, from height one.
    pub(super) finalizations: Vec<ProbeFinalization>,
}

impl Chain {
    /// Fabricate a chain among `committee`, whose members deal and receive
    /// every epoch's shares, with `next` announced as each epoch's next
    /// players. `keys` holds the identity key of every committee member.
    ///
    /// Epoch zero's output is a trusted deal among the committee, and every
    /// later epoch's is a [`reshare`] of the one before, so every epoch's
    /// description carries the first deal's group public key while its
    /// sharing changes. Every block is finalized under the threshold scheme
    /// of its epoch's output.
    fn new(
        context: &mut deterministic::Context,
        mode: Mode,
        keys: &[ed25519::PrivateKey],
        committee: &Set<PublicKey>,
        next: &Set<PublicKey>,
        epocher: &FixedEpocher,
    ) -> Self {
        let top = u64::from(MAX_SOURCE_HEIGHT);
        let last_epoch = epocher
            .containing(Height::new(top))
            .expect("every source height has an epoch");
        let (mut output, mut shares) =
            deal::<MockGroup, _, N3f1>(&mut *context, mode, committee.clone())
                .expect("a trusted deal among the committee must succeed");
        let key = *output.public().public();
        let mut infos = Vec::new();
        let mut signers: Vec<Vec<Scheme>> = Vec::new();
        for epoch in (0..=last_epoch.epoch().next().get()).map(Epoch::new) {
            if !epoch.is_zero() {
                (output, shares) = reshare(context, mode, epoch, keys, &output, &shares);
            }
            assert!(
                *output.public().public() == key,
                "harness defect: the reshare into epoch {epoch} changed the group public key"
            );
            if epoch <= last_epoch.epoch() {
                signers.push(
                    shares
                        .values()
                        .iter()
                        .map(|share| {
                            Scheme::signer(
                                RESHARE_NAMESPACE,
                                committee.clone(),
                                output.public().clone(),
                                share.clone(),
                            )
                            .expect("a dealt share must sign")
                        })
                        .collect(),
                );
            }
            infos.push(Info {
                outcome: EpochOutcome::Success,
                epoch,
                directory: directory_of(output.players(), committee, next),
                output: output.clone(),
                players: committee.clone(),
                next_players: next.clone(),
            });
        }
        let verifier = certificate_verifier(key);

        let mut blocks = vec![Block::genesis(committee[0].clone(), infos[0].clone())];
        let mut finalizations = Vec::new();
        for height in 1..=top {
            let parent = blocks[height as usize - 1].digest();
            let bounds = epocher
                .containing(Height::new(height))
                .expect("every source height has an epoch");
            let payload = (bounds.last() == Height::new(height))
                .then(|| Payload::EpochInfo(infos[bounds.epoch().next().get() as usize].clone()));
            let context: BlockContext = Context {
                round: Round::new(bounds.epoch(), View::new(height)),
                leader: committee[height as usize % committee.len()].clone(),
                parent: (View::new(height - 1), parent),
            };
            let proposal_round = context.round;
            let block = Block::new(context, parent, Height::new(height), payload);
            finalizations.push(certify(
                &signers[bounds.epoch().get() as usize],
                Proposal::new(proposal_round, View::new(height - 1), block.digest()),
            ));
            blocks.push(block);
        }
        Self {
            verifier,
            infos,
            blocks,
            finalizations,
        }
    }

    /// The finalization of the block at `height`, which is at least one.
    pub(super) fn finalization(&self, height: u64) -> &ProbeFinalization {
        &self.finalizations[height as usize - 1]
    }

    /// The checkpoint record of `epoch` on this chain: the block that
    /// introduces the epoch, its commitment, and, if `finalized` and the
    /// epoch is past zero, the chain's finalization of that block, which is
    /// of the epoch before. Genesis has no finalization.
    pub(super) fn checkpoint(&self, epoch: usize, finalized: bool) -> ProbeCheckpoint {
        let height = introducing(epoch);
        let block = self.blocks[height as usize].clone();
        ProbeCheckpoint {
            epoch: Epoch::new(epoch as u64),
            commitment: block.digest(),
            finalization: (finalized && epoch > 0).then(|| self.finalization(height).clone()),
            block,
        }
    }

    /// The checkpoint records `held` selects for a source whose marshal holds
    /// this chain up to `height`: one for each epoch whose introducing block
    /// lies within that height and for which a checkpoint is selected.
    fn checkpoints(
        &self,
        held: &[SourceCheckpoint; CHECKPOINT_EPOCHS],
        height: u8,
    ) -> Vec<ProbeCheckpoint> {
        held.iter()
            .enumerate()
            .take_while(|(epoch, _)| introducing(*epoch) <= u64::from(height))
            .filter_map(|(epoch, held)| match held {
                SourceCheckpoint::Missing => None,
                SourceCheckpoint::Unfinalized => Some(self.checkpoint(epoch, false)),
                SourceCheckpoint::Finalized => Some(self.checkpoint(epoch, true)),
            })
            .collect()
    }

    /// What the oracle is told of this chain.
    fn record(&self, epocher: &FixedEpocher) -> ProbeChain {
        let boundaries: BTreeMap<_, _> = self
            .infos
            .iter()
            .skip(1)
            .map(|info| {
                let height = info
                    .epoch
                    .previous()
                    .and_then(|ending| epocher.last(ending))
                    .expect("every later epoch follows a final block");
                (
                    info.epoch,
                    (self.finalization(height.get()).clone(), info.clone()),
                )
            })
            .collect();
        ProbeChain {
            genesis: self.infos[0].clone(),
            finalizations: self.finalizations.clone(),
            boundaries,
        }
    }
}

/// Reshare `previous` among its players into `epoch` through the real dealer
/// and player state machines, every player dealing from its share in
/// `shares` and acknowledging every dealing: the output of the reshare, which
/// has the group public key of `previous`, and each player's share of it.
/// `keys` holds the identity key of every player.
fn reshare(
    context: &mut deterministic::Context,
    mode: Mode,
    epoch: Epoch,
    keys: &[ed25519::PrivateKey],
    previous: &Output<MockGroup, PublicKey>,
    shares: &Map<PublicKey, Share>,
) -> (Output<MockGroup, PublicKey>, Map<PublicKey, Share>) {
    let players = previous.players().clone();
    let key = |identity: &PublicKey| {
        keys.iter()
            .find(|key| key.public_key() == *identity)
            .expect("every player has an identity key")
            .clone()
    };
    let ceremony = Ceremony::<MockGroup, PublicKey>::new::<N3f1>(
        RESHARE_NAMESPACE,
        epoch.get(),
        Some(previous.clone()),
        mode,
        Reveal::V1,
        players.clone(),
        players.clone(),
    )
    .expect("a reshare among the previous players must be valid");
    let mut states: Vec<_> = players
        .iter()
        .map(|player| {
            Player::<MockGroup, ed25519::PrivateKey>::new(ceremony.clone(), key(player))
                .expect("every player is in the reshare")
        })
        .collect();
    let mut logs = Logs::<MockGroup, PublicKey, N3f1>::new(ceremony.clone());
    for (dealer, share) in shares.iter_pairs() {
        let (mut state, public, privates) =
            Dealer::<MockGroup, ed25519::PrivateKey>::start::<N3f1>(
                &mut *context,
                ceremony.clone(),
                key(dealer),
                Some(share.clone()),
            )
            .expect("every share holder deals");
        for (player, private) in privates {
            let index = players.position(&player).expect("a dealing names a player");
            let ack = states[index]
                .dealer_message::<N3f1>(dealer.clone(), public.clone(), private)
                .expect("the dealing is valid")
                .expect("the dealing is the dealer's first");
            state
                .receive_player_ack(player, ack)
                .expect("the ack is valid");
        }
        let (dealer, log) = state
            .finalize::<N3f1>()
            .check(&ceremony)
            .expect("the dealer's log must verify");
        logs.record(dealer, log);
    }

    // Verified once here, the logs are not verified again by each player.
    logs.pre_verify(&mut *context, &Sequential);
    let mut output = None;
    let shares =
        Map::from_iter_dedup(players.iter().cloned().zip(states).map(|(player, state)| {
            let (finalized, share) = state
                .finalize::<N3f1>(&mut *context, logs.clone(), &Sequential)
                .expect("every player derives its share");
            output.get_or_insert(finalized);
            (player, share)
        }));
    (output.expect("the reshare has players"), shares)
}

/// What a member's wrappers report to the run's ledger. The discovering
/// probe's deliveries and blocks are steps of the run. A source's deliveries
/// are the requests its responses answer, and its blocks are read from the
/// network's record.
#[derive(Clone)]
struct Tap {
    ledger: ProbeLedger,
    member: usize,
}

impl Witness for Tap {
    fn delivered(&self, peer: &PublicKey, bytes: &[u8]) {
        match self.member.checked_sub(1) {
            None => self.ledger.note(ProbeStep::Delivered {
                peer: peer.clone(),
                bytes: bytes.to_vec(),
            }),
            Some(source) => self.ledger.asked(source, bytes),
        }
    }

    fn blocked(&self, peer: &PublicKey) {
        if self.member == DISCOVERER {
            self.ledger.note(ProbeStep::Blocked { peer: peer.clone() });
        }
    }
}

/// One dealer's stack: its probe, the marshal its probe may be attached to,
/// and a raw handle on its probe channel.
struct Member {
    identity: PublicKey,
    probe: Probe,
    marshal: Marshal,
    /// The state-sync plan attached with marshal. No orchestrator runs, so it
    /// holds the checkpoints written before it opened and records no other.
    plan: StateSyncPlan<Scheme, Variant>,
    sender: RawSender,
    /// The captured response this member most recently delivered as itself.
    released: Option<(usize, Vec<u8>)>,
}

pub(super) struct Harness {
    context: deterministic::Context,
    oracle: Oracle<PublicKey, deterministic::Context>,
    ledger: ProbeLedger,
    /// The dealers: the discovering probe, then the sources.
    members: Vec<Member>,
    /// The identity that is tracked and is not a dealer, and its channel. The
    /// receiver is kept so the channel stays open.
    outsider: (PublicKey, RawSender, Receiver<PublicKey>),
    subscriptions: Vec<oneshot::Receiver<ProbeArtifact>>,
    /// The program attached the discovering probe's marshal.
    attached: bool,
    events: [usize; KINDS.len()],
}

/// What setup leaves for the oracle beside the running harness.
struct Fixture {
    sources: Vec<ProbeSource>,
    chain: ProbeChain,
    foreign: ProbeChain,
    bootstrap: Epoch,
    persisted: Option<ProbeFinalization>,
    /// Every marshal's and every probe's handle, with its engine.
    handles: Vec<(usize, Handle<()>)>,
}

async fn run(
    context: deterministic::Context,
    input: DkgProbeFuzzInput,
    seeding: Seeding<'_>,
    plant: impl AsyncFn(&mut Harness, Stage),
) -> Observations {
    let (mut harness, fixture) = Harness::setup(context, &input, seeding).await;
    let (engines, handles): (Vec<usize>, Vec<Handle<()>>) = fixture.handles.into_iter().unzip();
    let timeout = harness.context.sleep(RUN_TIMEOUT);
    let mut stopped = Vec::new();

    // Every marshal and every probe is watched from the first event to the
    // end of the closing window, so one that stops at any point is recorded.
    let outcome = {
        let session = async {
            plant(&mut harness, Stage::Started).await;
            let outcome = {
                let program = async {
                    for event in &input.events {
                        harness.step(event).await;
                    }
                };
                select! {
                    _ = timeout => ProbeOutcome::Timeout,
                    _ = program => ProbeOutcome::Program,
                }
            };
            plant(&mut harness, Stage::Closing).await;
            harness.finish().await;
            outcome
        };
        select! {
            (_, index, _) = select_all(handles) => {
                stopped.push(engines[index]);
                ProbeOutcome::Stopped
            },
            outcome = session => outcome,
        }
    };

    let blocked = runner::blocked(&harness.oracle).await;
    Observations {
        outcome,
        events: harness.events,
        run: ProbeRun {
            discoverer: harness.members[DISCOVERER].identity.clone(),
            outsider: harness.outsider.0.clone(),
            sources: fixture.sources,
            chain: fixture.chain,
            foreign: fixture.foreign,
            bootstrap: fixture.bootstrap,
            persisted: fixture.persisted,
            steps: harness.ledger.steps(),
            captures: harness.ledger.captures(),
            blocked,
        },
        stopped,
    }
}

impl Harness {
    /// Fabricate the chains, start the network, and start every dealer's
    /// marshal and probe, seeding each source with the history and the
    /// checkpoints the input selects.
    async fn setup(
        mut context: deterministic::Context,
        input: &DkgProbeFuzzInput,
        seeding: Seeding<'_>,
    ) -> (Self, Fixture) {
        let keys = signers(COMMITTEE.get() + 1);
        let identities: Vec<PublicKey> = public_keys(&keys);
        let (dealers, outsider) = identities.split_at(SOURCES + 1);
        let outsider = outsider[0].clone();
        let oracle =
            network_sized(&context, &identities, LINK, NZUsize!(1), max_message_size()).await;

        // The dealers deal and receive every epoch's shares. The identity
        // outside them is announced as a next player, so every probe tracks
        // it without soliciting it.
        let committee = Set::from_iter_dedup(dealers.iter().cloned());
        let next = Set::from_iter_dedup(
            dealers[1..]
                .iter()
                .cloned()
                .chain(std::iter::once(outsider.clone())),
        );
        let epocher = FixedEpocher::new(PROBE_EPOCH_LENGTH);
        let chain = Chain::new(
            &mut context,
            input.sharing_mode,
            &keys,
            &committee,
            &next,
            &epocher,
        );
        let foreign = Chain::new(
            &mut context,
            input.sharing_mode,
            &keys,
            &committee,
            &next,
            &epocher,
        );
        for (ours, theirs) in chain.finalizations.iter().zip(&foreign.finalizations) {
            assert!(
                ours.verify(&mut context, &chain.verifier, &Sequential),
                "harness defect: a finalization of the fabricated chain does not verify"
            );
            assert!(
                !theirs.verify(&mut context, &chain.verifier, &Sequential),
                "harness defect: a foreign finalization verifies under the fabricated chain's key"
            );
        }

        // What the discovering probe is configured with: the checkpoint of
        // the selected epoch, and the persisted floor if one is selected. A
        // control beyond what the chain holds selects the last it holds.
        let checkpoint =
            &chain.infos[usize::from(input.bootstrap_epoch).min(chain.infos.len() - 1)];
        let bootstrap = checkpoint.epoch;
        let persisted = input.floor.map(|height| {
            chain
                .finalization(u64::from(height.clamp(1, MAX_SOURCE_HEIGHT)))
                .clone()
        });

        let ledger = ProbeLedger::default();
        let mut members = Vec::with_capacity(dealers.len());
        let mut sources = Vec::with_capacity(SOURCES);
        let mut handles = Vec::new();
        for (member, identity) in dealers.iter().enumerate() {
            let source = member.checked_sub(1);
            let history = match source {
                Some(source) if input.foreign[source] => &foreign,
                _ => &chain,
            };
            let node = EngineContext::new(
                context.child("member").with_attribute("index", member),
                member,
            );
            let control = oracle.control(identity.clone());
            let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);
            let prefix = format!("member-{member}");

            // A source's checkpoints are written to the partition its plan
            // loads them from before the plan opens, as a restarted node's
            // are. The discovering probe's plan holds nothing.
            let watch = seeding.watch(&context, member, &prefix).await;
            let checkpoints = match source {
                Some(source) => {
                    let records = seeding.records(input, source, history, [&chain, &foreign]);
                    seed_checkpoints(&node, &watch, &prefix, &records).await;
                    records
                }
                None => Vec::new(),
            };
            seeding.opened(&context, member, &prefix, watch).await;
            let plan = StateSyncPlan::init(
                node.child("state_sync_plan"),
                StateSyncConfig {
                    partition_prefix: prefix.clone(),
                    max_participants: COMMITTEE,
                    max_supported_mode: MAX_SUPPORTED_MODE,
                    block_codec_config: BLOCK_CFG,
                },
                None,
            )
            .await;

            // Marshal, with its backfill resolver and archives, starting from
            // the genesis of the chain the member holds.
            let backfill = control
                .register(CHANNEL_BACKFILL, TEST_QUOTA)
                .await
                .expect("channel registration failed");
            let resolver = marshal_resolver::init(
                node.child("marshal_resolver"),
                backfill_config(
                    identity,
                    peers(&oracle),
                    control.clone(),
                    NZDuration!(FETCH_TIMEOUT),
                ),
                backfill,
            );
            let (finalizations, blocks) = archives(&node, &prefix, &page_cache).await;
            let (marshal_actor, marshal, _): (_, Marshal, _) = MarshalActor::init(
                node.child("marshal"),
                finalizations,
                blocks,
                marshal_config(
                    history.verifier.clone(),
                    epocher.clone(),
                    Start::Genesis(history.blocks[0].clone().digested()),
                    prefix,
                    page_cache,
                ),
            )
            .await;
            handles.push((
                member,
                marshal_actor.start_unbuffered(Acking::<Block>::default(), resolver),
            ));

            // Seed a source's marshal before any discovery begins, and record
            // exactly what it then holds.
            if let Some(source) = source {
                let mut held = Vec::new();
                for height in 1..=u64::from(input.sources[source].min(MAX_SOURCE_HEIGHT)) {
                    inject(
                        &marshal,
                        Height::new(height),
                        history.blocks[height as usize].clone().digested(),
                        history.finalization(height).clone(),
                    )
                    .await;
                    let stored = marshal
                        .get_finalization(Height::new(height))
                        .await
                        .expect("marshal must hold the seeded finalization");
                    let block = marshal
                        .get_block(Height::new(height))
                        .await
                        .expect("marshal must hold the seeded block");
                    assert!(
                        stored == *history.finalization(height)
                            && block.digest() == history.blocks[height as usize].digest(),
                        "harness defect: marshal holds another block or finalization than it \
                         was seeded"
                    );
                    held.push(stored);
                }
                sources.push(ProbeSource {
                    engine: member,
                    identity: identity.clone(),
                    foreign: input.foreign[source],
                    finalizations: held,
                    checkpoints,
                });
            }

            // The probe, over a wrapped sender: the discovering probe's sends
            // are recorded as requests and forwarded, and a source's are
            // captured and withheld for the program to deliver.
            let (sender, receiver) = control
                .register(CHANNEL_PROBE, TEST_QUOTA)
                .await
                .expect("channel registration failed");
            let tap = Tap {
                ledger: ledger.clone(),
                member,
            };
            let (wrapped, _) = sender.clone().split_with(harness({
                let ledger = ledger.clone();
                move |_, intended: &Recipients<PublicKey>, message: &IoBuf| match source {
                    None => {
                        ledger.note(ProbeStep::Requested {
                            recipients: intended.clone(),
                            bytes: message.as_ref().to_vec(),
                        });
                        Some(intended.clone())
                    }
                    Some(source) => {
                        ledger.captured(source, message.as_ref());
                        None
                    }
                }
            }));
            let (bootstrap, floor) = match source {
                None => (
                    probe::Bootstrap {
                        epoch: bootstrap,
                        participants: checkpoint.participants(),
                        directory: checkpoint.directory.clone(),
                    },
                    persisted.clone(),
                ),
                Some(_) => (
                    probe::Bootstrap {
                        epoch: Epoch::zero(),
                        participants: history.infos[0].participants(),
                        directory: history.infos[0].directory.clone(),
                    },
                    None,
                ),
            };
            let (actor, mailbox) =
                probe::Actor::<_, _, Scheme, Variant, _, _>::new(probe::Config {
                    context: node.child("probe"),
                    manager: peers(&oracle),
                    bootstrap,
                    floor,
                    verifier: history.verifier.clone(),
                    genesis: history.infos[0].clone(),
                    strategy: Sequential,
                    blocker: ObservedBlocker::new(control, tap.clone()),
                    blocks_per_epoch: PROBE_EPOCH_LENGTH,
                    retry_timeout: NZDuration!(RETRY_TIMEOUT),
                    mailbox_size: MAILBOX_SIZE,
                    block_codec_config: BLOCK_CFG,
                });
            handles.push((
                member,
                actor.start((wrapped, Observed::new(receiver, Some(tap)))),
            ));

            members.push(Member {
                identity: identity.clone(),
                probe: mailbox,
                marshal,
                plan,
                sender,
                released: None,
            });
        }

        let (sender, receiver) = oracle
            .control(outsider.clone())
            .register(CHANNEL_PROBE, TEST_QUOTA)
            .await
            .expect("channel registration failed");
        let fixture = Fixture {
            sources,
            chain: chain.record(&epocher),
            foreign: foreign.record(&epocher),
            bootstrap,
            persisted,
            handles,
        };
        let harness = Self {
            context,
            oracle,
            ledger,
            members,
            outsider: (outsider, sender, receiver),
            subscriptions: Vec::new(),
            attached: false,
            events: [0; KINDS.len()],
        };
        (harness, fixture)
    }

    /// The position of the source a selector names.
    const fn source(selector: u8) -> usize {
        selector as usize % SOURCES
    }

    /// The response of a source a selector names, with its position among
    /// the captures: the selector modulo the source count names the source,
    /// and the quotient how many distinct responses to go back from its
    /// newest.
    fn captured(&self, selector: u8) -> Option<(usize, Vec<u8>)> {
        self.ledger
            .recent(Self::source(selector), usize::from(selector) / SOURCES)
    }

    /// The sender and identity an origin selector names: a source, or the
    /// identity that is not a dealer.
    fn origin(&self, origin: u8) -> (RawSender, PublicKey) {
        match self.members.get(usize::from(origin) + 1) {
            Some(member) => (member.sender.clone(), member.identity.clone()),
            None => (self.outsider.1.clone(), self.outsider.0.clone()),
        }
    }

    /// The sender and identity of the source at `position`.
    fn sender(&self, position: usize) -> (RawSender, PublicKey) {
        let member = &self.members[position + 1];
        (member.sender.clone(), member.identity.clone())
    }

    /// Send `bytes` to the discovering probe as `origin`, and record the send.
    fn send(
        &self,
        (mut sender, origin): (RawSender, PublicKey),
        shape: ProbeShape,
        bytes: Vec<u8>,
    ) {
        self.ledger.note(ProbeStep::Sent(ProbeSend {
            origin,
            shape,
            bytes: bytes.clone(),
        }));
        let discoverer = self.members[DISCOVERER].identity.clone();
        sender.send(Recipients::One(discoverer), bytes, false);
    }

    /// Execute one event, let the actors settle, and observe.
    async fn step(&mut self, event: &ProbeEvent) {
        let kind = match event {
            ProbeEvent::Subscribe => {
                if self.subscriptions.len() < MAX_SUBSCRIPTIONS {
                    self.subscribe();
                }
                Some(0)
            }
            ProbeEvent::Unsubscribe => {
                if !self.subscriptions.is_empty() {
                    self.subscriptions.remove(0);
                    self.ledger.note(ProbeStep::Unsubscribed);
                    if self.subscriptions.is_empty() {
                        self.wake();
                    }
                }
                Some(1)
            }
            ProbeEvent::Attach { node } => {
                let node = usize::from(*node) % self.members.len();
                let member = &self.members[node];
                member
                    .probe
                    .attach(member.marshal.clone(), member.plan.clone());
                if node == DISCOVERER {
                    self.attached = true;
                    self.ledger.note(ProbeStep::Attached);
                }
                Some(2)
            }
            ProbeEvent::Release { source } => {
                if let Some((capture, bytes)) = self.captured(*source) {
                    let source = Self::source(*source);
                    self.members[source + 1].released = Some((capture, bytes.clone()));
                    self.send(self.sender(source), ProbeShape::Response(capture), bytes);
                }
                Some(3)
            }
            ProbeEvent::Duplicate { source } => {
                let source = Self::source(*source);
                if let Some((capture, bytes)) = self.members[source + 1].released.clone() {
                    self.send(self.sender(source), ProbeShape::Response(capture), bytes);
                }
                Some(4)
            }
            ProbeEvent::Replay { source } => {
                if let Some((capture, bytes)) = self.captured(*source) {
                    let outsider = (self.outsider.1.clone(), self.outsider.0.clone());
                    self.send(outsider, ProbeShape::Response(capture), bytes);
                }
                Some(5)
            }
            ProbeEvent::Truncate { source, keep } => {
                if let Some((capture, bytes)) = self.captured(*source) {
                    self.send(
                        self.sender(Self::source(*source)),
                        ProbeShape::Prefix(capture),
                        prefix(&bytes, *keep),
                    );
                }
                Some(6)
            }
            ProbeEvent::Fragment {
                origin,
                source,
                keep,
            } => {
                if let Some((capture, bytes)) = self.captured(*source) {
                    self.send(
                        self.origin(*origin),
                        ProbeShape::Prefix(capture),
                        prefix(&bytes, *keep),
                    );
                }
                Some(7)
            }
            ProbeEvent::Junk { origin, payload } => {
                // Junk starts with no tag of the wire format, so it is
                // malformed whatever the probe is doing. Bytes that start
                // with a tag are neither sent nor counted.
                let payload = &payload[..payload.len().min(usize::from(MAX_RAW_PAYLOAD))];
                let junk = payload.first().is_some_and(|tag| *tag >= PROBE_TAGS);
                if junk {
                    self.send(self.origin(*origin), ProbeShape::Junk, payload.to_vec());
                }
                junk.then_some(8)
            }
            ProbeEvent::Advance { steps } => {
                self.context.sleep(PROBE_STEP * u32::from(*steps)).await;
                Some(9)
            }
        };
        if let Some(kind) = kind {
            self.events[kind] += 1;
        }
        self.context.sleep(PROBE_STEP).await;
        self.observe();

        // The block of a fetch under way, from a peer the probe asked for it,
        // resolves the artifact unseen while no subscription is open. One is
        // opened so that the artifact shows before the next event: a probe
        // that holds it answers at once and is otherwise left as it was. A
        // probe whose marshal is attached serves by then and ignored the
        // block.
        if self.subscriptions.is_empty() && !self.attached && self.ledger.delivered_block() {
            self.subscribe();
            self.context.sleep(PROBE_STEP).await;
            self.observe();
        }
    }

    /// Send the discovering probe the request for latest finalizations it
    /// sent, as the identity that is not a dealer.
    ///
    /// The probe looks at its subscriptions whenever it wakes, and nothing
    /// wakes it when the program drops one. A request wakes it and changes
    /// nothing else: it ignores a request while it discovers and answers it
    /// from its marshal, which holds nothing, while it serves. Woken once the
    /// program drops its last subscription, it has noticed before the next
    /// event.
    fn wake(&self) {
        if let Some(request) = self.ledger.solicitation() {
            let outsider = (self.outsider.1.clone(), self.outsider.0.clone());
            self.send(outsider, ProbeShape::Request, request);
        }
    }

    /// Open an artifact subscription on the discovering probe.
    fn subscribe(&mut self) {
        self.subscriptions
            .push(self.members[DISCOVERER].probe.subscribe());
        self.ledger.note(ProbeStep::Subscribed);
    }

    /// Record every subscription that resolved or closed.
    fn observe(&mut self) {
        let ledger = &self.ledger;
        self.subscriptions
            .retain_mut(|subscription| match subscription.try_recv() {
                Ok(artifact) => {
                    ledger.note(ProbeStep::Resolved(Box::new(artifact)));
                    false
                }
                Err(TryRecvError::Empty) => true,
                Err(TryRecvError::Closed) => {
                    ledger.note(ProbeStep::Closed);
                    false
                }
            });
    }

    /// Let whatever is in flight settle, and learn whether an artifact was
    /// resolved while no subscription was open: the probe keeps it, and a
    /// final subscription surfaces it. No final subscription is opened once
    /// an artifact is on record, so the run records the artifact once.
    async fn finish(&mut self) {
        self.context.sleep(PROBE_STEP).await;
        self.observe();
        if !self.ledger.resolved() {
            self.subscribe();
        }
        self.context.sleep(PROBE_STEP).await;
        self.observe();
    }
}

#[cfg(test)]
impl Harness {
    /// Deliver `bytes`, which a regression test built, to the discovering
    /// probe as the identity `origin` names.
    pub(super) fn craft(&self, origin: u8, bytes: Vec<u8>) {
        self.send(self.origin(origin), ProbeShape::Crafted, bytes);
    }

    /// Deliver `bytes`, which a regression test built, to the source at
    /// position `source` as the identity that is not a dealer. What the
    /// source answers is captured like any of its responses.
    pub(super) fn ask(&self, source: usize, bytes: Vec<u8>) {
        let mut sender = self.outsider.1.clone();
        let target = self.members[source + 1].identity.clone();
        sender.send(Recipients::One(target), bytes, false);
    }

    /// Execute one event of a program, as the run does.
    pub(super) async fn execute(&mut self, event: &ProbeEvent) {
        self.step(event).await;
    }
}

impl Watch {
    /// `context`, with what is opened or removed through it recorded if the
    /// seeding is watched.
    fn touching(&self, context: EngineContext) -> EngineContext {
        #[cfg(test)]
        if let Some((_, touched)) = &self.0 {
            return context.touching(touched.clone());
        }
        context
    }
}

impl Seeding<'_> {
    /// Begin watching the seeding of `member`, whose plan's partitions are
    /// named under `prefix` in `storage`, if a test watches it: read what
    /// they hold before it.
    async fn watch(self, storage: &deterministic::Context, member: usize, prefix: &str) -> Watch {
        #[cfg(test)]
        {
            if self.1.is_none() {
                return Watch(None);
            }
            let context = storage
                .child("watched_plan")
                .with_attribute("member", member)
                .with_attribute("read", "before");
            let before = super::fixtures::plan_under(storage, context, prefix).await;
            Watch(Some((before, Default::default())))
        }
        #[cfg(not(test))]
        {
            let _ = (storage, member, prefix);
            Watch
        }
    }

    /// End watching the seeding of `member`: read what its plan's partitions
    /// hold as its plan opens over them, and record what was seen.
    async fn opened(
        self,
        storage: &deterministic::Context,
        member: usize,
        prefix: &str,
        watch: Watch,
    ) {
        #[cfg(test)]
        if let (Some(seeded), Watch(Some((before, touched)))) = (self.1, watch) {
            let context = storage
                .child("watched_plan")
                .with_attribute("member", member)
                .with_attribute("read", "opened");
            let opened = super::fixtures::plan_under(storage, context, prefix).await;
            let touched = touched.lock().clone();
            seeded.lock().push(Seeded {
                member,
                before,
                touched,
                opened,
            });
        }
        #[cfg(not(test))]
        let _ = (storage, member, prefix, watch);
    }

    /// The records the plan of the source at `source`, which holds `history`,
    /// opens over: those the input selects within the source's height, or
    /// those a regression test builds from the fabricated and foreign
    /// `chains`.
    fn records(
        self,
        input: &DkgProbeFuzzInput,
        source: usize,
        history: &Chain,
        chains: [&Chain; 2],
    ) -> Vec<ProbeCheckpoint> {
        let selected = || {
            let height = input.sources[source].min(MAX_SOURCE_HEIGHT);
            history.checkpoints(&input.checkpoints[source], height)
        };
        #[cfg(test)]
        return self
            .0
            .map_or_else(selected, |seed| seed(source, chains[0], chains[1]));
        #[cfg(not(test))]
        {
            let _ = chains;
            selected()
        }
    }
}

/// Write `records` to the checkpoint partition of the node whose storage
/// partitions are named under `prefix`, in the record format the DKG module
/// stores: keyed by the epoch, the block as marshal stores it, its
/// commitment, and an optional finalization.
async fn seed_checkpoints(
    node: &EngineContext,
    watch: &Watch,
    prefix: &str,
    records: &[ProbeCheckpoint],
) {
    if records.is_empty() {
        return;
    }
    let mut store: Metadata<_, U64, (Block, Digest, Option<ProbeFinalization>)> = Metadata::init(
        watch.touching(node.child("seeded_checkpoints")),
        metadata::Config {
            partition: format!("{prefix}_dkg_checkpoint"),
            codec_config: (BLOCK_CFG, (), Scheme::certificate_codec_config_unbounded()),
        },
    )
    .await
    .expect("the checkpoint partition must open");
    for record in records {
        store.put(
            U64::new(record.epoch.get()),
            (
                record.block.clone(),
                record.commitment,
                record.finalization.clone(),
            ),
        );
    }
    store
        .sync()
        .await
        .expect("the checkpoint partition must sync");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::{
        fixtures::{decode, sample},
        probe_input::{FINALIZED, drawable},
    };
    use commonware_consensus::{Epochable as _, Heightable as _};
    use commonware_runtime::{Runner as _, Spawner as _};

    /// Run one input whose program the decoder can draw, and return what was
    /// observed of it.
    fn observe(input: DkgProbeFuzzInput) -> Observations {
        observe_planted(input, async |_, _| {})
    }

    /// Run one input whose program the decoder can draw with `plant` called
    /// at every stage, and return what was observed of it.
    fn observe_planted(
        input: DkgProbeFuzzInput,
        plant: impl AsyncFn(&mut Harness, Stage),
    ) -> Observations {
        assert!(
            drawable(&input.events),
            "no input decodes to the program {:?}",
            input.events
        );
        super::observe_planted(input, plant)
    }

    fn tape(seed: u8) -> Vec<u8> {
        (0..96u8)
            .map(|byte| byte.wrapping_mul(29).wrapping_add(seed))
            .collect()
    }

    /// A run over the fabricated chain alone, bootstrapping from epoch zero
    /// with no persisted floor.
    fn input(sources: [u8; SOURCES], events: Vec<ProbeEvent>, seed: u8) -> DkgProbeFuzzInput {
        DkgProbeFuzzInput {
            sources,
            foreign: [false; SOURCES],
            bootstrap_epoch: 0,
            floor: None,
            sharing_mode: Mode::NonZeroCounter,
            events,
            checkpoints: [FINALIZED; SOURCES],
            raw_bytes: tape(seed),
        }
    }

    /// Attach every source, subscribe, release the sources' newest responses
    /// in `order`, and then execute `rest`.
    fn program(order: &[u8], rest: &[ProbeEvent]) -> Vec<ProbeEvent> {
        let mut events = vec![
            ProbeEvent::Attach { node: 1 },
            ProbeEvent::Attach { node: 2 },
            ProbeEvent::Attach { node: 3 },
            ProbeEvent::Subscribe,
        ];
        events.extend(
            order
                .iter()
                .map(|source| ProbeEvent::Release { source: *source }),
        );
        events.extend(rest.iter().cloned());
        events
    }

    /// The releases after which a run among three sources at height three
    /// has discovered its boundary: two latest finalizations, then the
    /// boundary finalization and the block of the first source.
    const DISCOVERY: [u8; 4] = [0, 1, 0, 0];

    /// An advance the decoder draws that lets the retry timeout expire on
    /// its own, whenever the probe last sent a request, and expire once.
    const RETRY: ProbeEvent = ProbeEvent::Advance { steps: 10 };

    /// Run one fixed input in which the discovering probe must emit an
    /// artifact, and assert the checks compared it.
    fn discovered(input: DkgProbeFuzzInput) -> ProbeReport {
        let report = measure(&observe(input));
        println!("{report}");
        assert_eq!(report.outcome, ProbeOutcome::Program);
        assert!(report.measured(), "no artifact was compared: {report}");
        report
    }

    /// Run one fixed input in which the discovering probe must not emit an
    /// artifact.
    fn undiscovered(input: DkgProbeFuzzInput) -> ProbeReport {
        let report = measure(&observe(input));
        println!("{report}");
        assert_eq!(report.outcome, ProbeOutcome::Program);
        assert_eq!(
            report.counts.artifacts, 0,
            "an artifact was emitted: {report}"
        );
        assert!(!report.measured());
        report
    }

    /// The artifact a run's first subscription resolved with.
    fn artifact(observed: &Observations) -> &ProbeArtifact {
        observed
            .run
            .steps
            .iter()
            .find_map(|step| match step {
                ProbeStep::Resolved(artifact) => Some(artifact.as_ref()),
                _ => None,
            })
            .expect("the run emitted an artifact")
    }

    /// The discovering probe samples two latest finalizations, fetches the
    /// boundary finalization and block of the floor's epoch, and emits an
    /// artifact that the checks compare with the fabricated chain.
    #[test]
    fn discovers_the_boundary_of_the_floor_epoch() {
        let observed = observe(input([2, 3, 1], program(&DISCOVERY, &[]), 1));
        let report = measure(&observed);
        println!("{report}");
        assert!(report.measured());
        assert_eq!(report.counts.solicitations, 1);
        assert_eq!(report.counts.fetches, 2);
        assert_eq!(report.counts.latest_replies, 3);
        assert_eq!(report.counts.boundary_replies, 3);
        assert_eq!(report.counts.block_replies, 1);
        assert_eq!(report.counts.deliveries, 4);
        assert_eq!(report.counts.admissions, 4);
        assert_eq!(report.counts.blocks, 0);

        // The second source holds height three, in epoch one, whose
        // description the block at height one carries.
        let run = &observed.run;
        let artifact = artifact(&observed);
        assert_eq!(artifact.floor, run.sources[1].finalizations[2]);
        assert_eq!(artifact.floor.epoch(), Epoch::new(1));
        let (boundary, info) = &run.chain.boundaries[&Epoch::new(1)];
        assert_eq!(artifact.finalization.as_ref(), Some(boundary));
        assert_eq!(artifact.info, *info);
        assert_eq!(*boundary, run.sources[0].finalizations[0]);
    }

    /// The floor is the highest finalization of the sample, whichever source
    /// delivers first, and a source that does not hold the floor epoch's
    /// boundary answers nothing for it.
    #[test]
    fn floor_is_the_highest_of_the_sample() {
        for order in [[0, 1, 1, 1], [1, 0, 1, 1]] {
            let observed = observe(input([1, 5, 3], program(&order, &[]), 2));
            let report = measure(&observed);
            assert!(report.measured(), "{report}");
            assert_eq!(
                artifact(&observed).floor,
                observed.run.sources[1].finalizations[4]
            );

            // Only the sources at heights five and three hold height three.
            assert_eq!(report.counts.boundary_replies, 2, "{report}");
        }
    }

    /// A floor in epoch zero resolves from the configured genesis description
    /// with no boundary fetch.
    #[test]
    fn genesis_floor_resolves_without_a_boundary() {
        let observed = observe(input([1, 1, 0], program(&[0, 1], &[]), 3));
        let report = measure(&observed);
        assert!(report.measured(), "{report}");
        assert_eq!(report.counts.fetches, 0);
        assert_eq!(report.counts.boundary_replies, 0);
        let artifact = artifact(&observed);
        assert!(artifact.finalization.is_none());
        assert_eq!(artifact.info, observed.run.chain.genesis);
    }

    /// A duplicate does not inflate the sample, and one latest finalization
    /// is not a floor.
    #[test]
    fn duplicates_do_not_inflate_the_sample() {
        let rest = [
            ProbeEvent::Duplicate { source: 0 },
            ProbeEvent::Duplicate { source: 0 },
        ];
        let report = undiscovered(input([3, 3, 3], program(&[0], &rest), 4));
        assert_eq!(report.counts.deliveries, 3);
        assert_eq!(report.counts.admissions, 3);
        assert_eq!(report.counts.fetches, 0);
    }

    /// A source of the foreign chain is blocked for its latest finalization
    /// while the probe samples and for its boundary finalization while the
    /// probe awaits one, and nothing of the foreign chain reaches the
    /// artifact.
    #[test]
    fn foreign_source_is_blocked_and_kept_out_of_the_artifact() {
        let mut input = input([3, 3, 3], program(&[0, 1, 2, 0, 1, 1], &[]), 5);
        input.foreign = [true, false, false];
        let observed = observe(input);
        let report = measure(&observed);
        println!("{report}");
        assert!(report.measured());
        assert_eq!(report.counts.refusals, 2, "{report}");
        assert_eq!(report.counts.blocks, 2, "{report}");
        assert_eq!(report.counts.blocked_peers, 1, "{report}");
        let run = &observed.run;
        assert_eq!(
            run.blocked,
            vec![(run.discoverer.clone(), run.sources[0].identity.clone())]
        );
        let artifact = artifact(&observed);
        assert_eq!(artifact.floor, run.chain.finalizations[2]);
        assert_ne!(artifact.floor, run.foreign.finalizations[2]);
    }

    /// With two sources on the foreign chain no sample forms, whatever they
    /// hold.
    #[test]
    fn foreign_majority_yields_no_artifact() {
        let mut input = input([5, 5, 5], program(&[0, 1, 2, 0, 1, 2], &[]), 6);
        input.foreign = [true, true, false];
        let report = undiscovered(input);
        assert_eq!(report.counts.blocked_peers, 2, "{report}");
        assert_eq!(report.counts.fetches, 0, "{report}");
    }

    /// A latest finalization below the bootstrap epoch is stale: it is set
    /// aside without a block, from the fabricated chain and from the foreign
    /// one alike, and the floor comes from the others.
    #[test]
    fn stale_replies_are_set_aside() {
        // Heights four and five are in epoch two; height three is in epoch
        // one, below the checkpoint.
        let mut input = input([3, 4, 5], program(&[0, 0, 1], &[]), 7);
        input.bootstrap_epoch = 2;
        input.foreign = [true, false, false];
        let report = undiscovered(input.clone());
        assert_eq!(report.counts.blocks, 0, "{report}");
        assert_eq!(report.counts.admissions, 3, "{report}");

        input.events.extend([
            ProbeEvent::Release { source: 2 },
            ProbeEvent::Release { source: 2 },
            ProbeEvent::Release { source: 2 },
        ]);
        let report = discovered(input);
        assert_eq!(report.counts.blocks, 0, "{report}");
    }

    /// A persisted floor raises the minimum epoch above the checkpoint's, and
    /// one below the checkpoint does not lower it.
    #[test]
    fn persisted_floor_bounds_the_sample() {
        // The floor at height four is in epoch two: the sources at height
        // three are stale.
        let mut input = input([3, 3, 5], program(&[0, 1, 2], &[]), 8);
        input.floor = Some(4);
        let report = undiscovered(input.clone());
        assert_eq!(report.counts.fetches, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");

        input.sources = [4, 3, 5];
        input.events = program(&[0, 1, 2, 2, 2], &[]);
        let observed = observe(input.clone());
        assert!(measure(&observed).measured());
        assert_eq!(artifact(&observed).floor.epoch(), Epoch::new(2));

        // The floor at height one is in epoch zero, below the checkpoint.
        input.floor = Some(1);
        input.bootstrap_epoch = 2;
        input.sources = [3, 3, 5];
        input.events = program(&[0, 1, 2], &[]);
        undiscovered(input);
    }

    /// The identity that is not a dealer is blocked for a latest finalization
    /// while the probe samples. Its boundary finalization is as good as a
    /// dealer's: the probe asks it for the block, fails over to another
    /// responder when it stays silent, and resolves.
    #[test]
    fn non_dealer_is_refused_as_a_sample_and_accepted_as_a_responder() {
        let events = [
            ProbeEvent::Replay { source: 0 },
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 1 },
            ProbeEvent::Replay { source: 2 },
            ProbeEvent::Release { source: 0 },
            RETRY,
            ProbeEvent::Replay { source: 0 },
            ProbeEvent::Release { source: 0 },
        ];
        let observed = observe(input([3, 3, 3], program(&[], &events), 9));
        let report = measure(&observed);
        println!("{report}");
        assert!(report.measured());
        assert_eq!(report.counts.refusals, 1, "{report}");
        assert_eq!(report.counts.blocks, 1, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        let run = &observed.run;
        assert_eq!(
            run.blocked,
            vec![(run.discoverer.clone(), run.outsider.clone())]
        );

        // The block was requested from the silent responder first.
        let asked: Vec<_> = run
            .steps
            .iter()
            .filter_map(|step| match step {
                ProbeStep::Requested {
                    recipients: Recipients::One(peer),
                    ..
                } => Some(peer.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            asked,
            vec![run.outsider.clone(), run.sources[0].identity.clone()]
        );
    }

    /// The identity that is not a dealer can supply the block too, once the
    /// probe has turned to it.
    #[test]
    fn non_dealer_supplies_the_boundary_block() {
        let events = [
            ProbeEvent::Replay { source: 1 },
            RETRY,
            ProbeEvent::Replay { source: 0 },
        ];
        let report = discovered(input([3, 3, 3], program(&[0, 1, 0], &events), 10));
        assert_eq!(report.counts.block_replies, 1, "{report}");
        assert_eq!(report.counts.admissions, 5, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
    }

    /// Once the floor is selected, a latest finalization from the identity
    /// that is not a dealer is no longer judged.
    #[test]
    fn late_latest_reply_from_the_non_dealer_is_ignored() {
        let events = [
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 1 },
            ProbeEvent::Replay { source: 2 },
        ];
        // The third source holds nothing of epoch one's boundary, so its
        // newest response stays its latest finalization.
        let mut input = input([3, 3, 3], program(&[], &events), 11);
        input.sources[2] = 0;
        let report = undiscovered(input.clone());
        assert_eq!(report.counts.deliveries, 2, "{report}");

        input.sources = [5, 5, 2];
        let report = undiscovered(input);
        assert_eq!(report.counts.deliveries, 3, "{report}");
        assert_eq!(report.counts.admissions, 3, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
    }

    /// A finalization response cut short is blocked whatever the cut and
    /// whoever sends it, while the probe samples and while it awaits its
    /// boundary, and the run still resolves from the others.
    #[test]
    fn cut_finalization_is_blocked_while_discovering() {
        for keep in [0u8, 1, 2, 9, 40, 67, 200] {
            // A cut latest finalization from its source, and a cut boundary
            // finalization from another source and from the non-dealer.
            let events = [
                ProbeEvent::Truncate { source: 2, keep },
                ProbeEvent::Release { source: 0 },
                ProbeEvent::Release { source: 1 },
                ProbeEvent::Fragment {
                    origin: 2,
                    source: 0,
                    keep,
                },
                ProbeEvent::Fragment {
                    origin: 3,
                    source: 1,
                    keep,
                },
                ProbeEvent::Release { source: 0 },
                ProbeEvent::Release { source: 0 },
            ];
            let report = discovered(input([3, 3, 3], program(&[], &events), 12));
            assert_eq!(report.counts.refusals, 3, "keep={keep}: {report}");
            assert_eq!(report.counts.blocks, 3, "keep={keep}: {report}");
            assert_eq!(report.counts.blocked_peers, 2, "keep={keep}: {report}");
            assert_eq!(report.counts.unsettled, 0, "keep={keep}: {report}");
        }
    }

    /// A cut block from the responder the block was requested from is
    /// blocked. Cut inside its tag it is refused before the probe looks at
    /// what it answers, so the request stands and the responder's whole block
    /// still resolves. Cut later it fails the request, and the probe turns to
    /// the next responder at once.
    #[test]
    fn cut_block_from_the_requested_responder_is_blocked() {
        for (keep, block_replies) in [(0u8, 1), (1, 1), (2, 2), (40, 2), (250, 2)] {
            let events = [
                ProbeEvent::Truncate { source: 0, keep },
                ProbeEvent::Release { source: 1 },
                ProbeEvent::Release { source: 0 },
            ];
            let report = discovered(input([3, 3, 3], program(&[0, 1, 0, 1], &events), 13));
            assert_eq!(report.counts.refusals, 1, "keep={keep}: {report}");
            assert_eq!(report.counts.blocks, 1, "keep={keep}: {report}");
            assert_eq!(report.counts.unsettled, 0, "keep={keep}: {report}");
            assert_eq!(
                report.counts.block_replies, block_replies,
                "keep={keep}: {report}"
            );
        }
    }

    /// A cut block from anyone else is decoded no further than its epoch, so
    /// its sender must not be blocked unless the cut leaves no more than the
    /// tag. That holds from another source and from the identity that is not
    /// a dealer, while the responder's block is awaited.
    #[test]
    fn cut_block_from_another_identity_is_ignored() {
        for origin in [2u8, 3] {
            for (keep, refusals) in [(0u8, 1), (1, 1), (2, 0), (40, 0), (250, 0)] {
                let events = [
                    ProbeEvent::Fragment {
                        origin,
                        source: 0,
                        keep,
                    },
                    ProbeEvent::Release { source: 0 },
                ];
                let report = discovered(input([3, 3, 3], program(&[0, 1, 0], &events), 14));
                let case = format!("origin={origin} keep={keep}: {report}");
                assert_eq!(report.counts.refusals, refusals, "{case}");
                assert_eq!(report.counts.blocks, refusals, "{case}");
                assert_eq!(report.counts.admissions, 5 - refusals, "{case}");
                assert_eq!(report.counts.unsettled, 0, "{case}");
            }
        }
    }

    /// The whole block from an identity the block was not requested from
    /// resolves nothing, so the probe still awaits its boundary and what it
    /// is sent next is still judged: a foreign boundary finalization and a
    /// cut block from the responder are blocked. The fetch then no longer
    /// counts the responder among the peers it asked for the block, so the
    /// responder's whole block resolves nothing until a new pass asks it
    /// again, and none does without a retry.
    #[test]
    fn block_from_another_identity_leaves_the_boundary_awaited() {
        let events = [
            ProbeEvent::Replay { source: 0 },
            ProbeEvent::Release { source: 2 },
            ProbeEvent::Truncate { source: 0, keep: 9 },
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 0 },
        ];
        let mut input = input([3, 3, 3], program(&[0, 1, 0], &events), 43);
        input.foreign = [false, false, true];
        let observed = observe(input);
        let report = measure(&observed);
        println!("{report}");
        assert_eq!(report.counts.artifacts, 0, "{report}");
        assert_eq!(report.counts.block_replies, 1, "{report}");
        assert_eq!(report.counts.deliveries, 8, "{report}");
        assert_eq!(report.counts.refusals, 2, "{report}");
        assert_eq!(report.counts.blocks, 2, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        let run = &observed.run;
        assert_eq!(
            run.blocked,
            vec![
                (run.discoverer.clone(), run.sources[0].identity.clone()),
                (run.discoverer.clone(), run.sources[2].identity.clone()),
            ]
        );
    }

    /// Once the probe holds its artifact it awaits no block, so a cut block
    /// from the responder the block was requested from must not be blocked,
    /// nor one from anyone else. That holds as well when the responder
    /// delivered the whole block with no subscription open: the subscription
    /// the driver then opens shows the artifact, once.
    #[test]
    fn cut_block_after_the_block_is_judged_once_the_artifact_is_seen() {
        let cuts = [
            ProbeEvent::Truncate { source: 0, keep: 9 },
            ProbeEvent::Fragment {
                origin: 1,
                source: 0,
                keep: 9,
            },
        ];
        let report = discovered(input([3, 3, 3], program(&DISCOVERY, &cuts), 47));
        assert_eq!(report.counts.deliveries, 6, "{report}");
        assert_eq!(report.counts.admissions, 6, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");

        // The deliveries are the two latest replies, the request that wakes
        // the probe, the boundary finalization, the block, and the cuts.
        let mut events = UNSEEN.to_vec();
        events.extend(cuts);
        let report = discovered(input([3, 3, 3], program(&[0, 1], &events), 44));
        assert_eq!(report.counts.artifacts, 1, "{report}");
        assert_eq!(report.counts.deliveries, 7, "{report}");
        assert_eq!(report.counts.admissions, 7, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
    }

    /// Junk is blocked in every state: before any subscription, while the
    /// probe samples, while it awaits its boundary, once it holds its
    /// artifact, and while it serves. Bytes that start with a tag are neither
    /// sent nor counted.
    #[test]
    fn junk_is_blocked_in_every_state() {
        let junk = |origin: u8, tag: u8| ProbeEvent::Junk {
            origin,
            payload: vec![tag, 7, 7],
        };
        let events = vec![
            junk(0, 6),
            ProbeEvent::Attach { node: 1 },
            ProbeEvent::Attach { node: 2 },
            ProbeEvent::Attach { node: 3 },
            ProbeEvent::Subscribe,
            junk(1, 0xff),
            junk(3, 0),
            junk(3, 5),
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 1 },
            junk(2, 200),
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 0 },
            junk(3, 77),
            ProbeEvent::Attach { node: 0 },
            junk(0, 9),
        ];
        // The junk that starts with a tag is built by hand: the decoder never
        // draws it.
        let input = input([3, 3, 3], events, 15);
        assert!(!drawable(&input.events));
        let report = measure(&super::observe(input));
        println!("{report}");
        assert_eq!(report.outcome, ProbeOutcome::Program);
        assert!(report.measured(), "{report}");
        assert_eq!(report.events[8], 5, "{report}");
        assert_eq!(report.counts.deliveries, 9, "{report}");
        assert_eq!(report.counts.refusals, 5, "{report}");
        assert_eq!(report.counts.blocks, 5, "{report}");
        assert_eq!(report.counts.blocked_peers, 4, "{report}");
    }

    /// A probe whose marshal is attached before any subscription serves: it
    /// asks for nothing and resolves nothing.
    #[test]
    fn attachment_before_subscription_serves() {
        let mut events = vec![ProbeEvent::Attach { node: 0 }];
        events.extend(program(&DISCOVERY, &[]));
        let report = undiscovered(input([3, 3, 3], events, 16));
        assert_eq!(report.counts.solicitations, 0, "{report}");
        assert_eq!(report.counts.latest_replies, 0, "{report}");
        assert_eq!(report.counts.deliveries, 0, "{report}");
    }

    /// A serving probe reads requests only: it ignores a response, whole or
    /// cut short, and still blocks a message with no tag.
    #[test]
    fn serving_probe_ignores_responses() {
        // The probe serves once its artifact is resolved and its marshal
        // attached.
        let rest = [
            ProbeEvent::Attach { node: 0 },
            ProbeEvent::Truncate { source: 1, keep: 9 },
            ProbeEvent::Fragment {
                origin: 3,
                source: 0,
                keep: 30,
            },
            ProbeEvent::Replay { source: 2 },
            ProbeEvent::Duplicate { source: 0 },
            ProbeEvent::Truncate { source: 2, keep: 0 },
        ];
        let report = discovered(input([3, 3, 3], program(&DISCOVERY, &rest), 17));
        assert_eq!(report.counts.deliveries, 9, "{report}");
        assert_eq!(report.counts.admissions, 8, "{report}");
        assert_eq!(report.counts.refusals, 1, "{report}");
        assert_eq!(report.counts.blocks, 1, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");

        // It also serves once its marshal is attached while no subscription
        // is open, with no artifact. The first delivery is the request that
        // wakes it when the subscription is dropped.
        let events = vec![
            ProbeEvent::Attach { node: 1 },
            ProbeEvent::Subscribe,
            ProbeEvent::Unsubscribe,
            ProbeEvent::Attach { node: 0 },
            ProbeEvent::Truncate { source: 0, keep: 9 },
            ProbeEvent::Release { source: 0 },
        ];
        let report = undiscovered(input([3, 3, 3], events, 18));
        assert_eq!(report.counts.admissions, 3, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
    }

    /// Attaching the discovering probe's marshal while a subscription waits
    /// keeps it discovering: it still judges what it is sent and resolves.
    #[test]
    fn attachment_while_waiting_keeps_discovery_judging() {
        let events = [
            ProbeEvent::Attach { node: 0 },
            ProbeEvent::Replay { source: 1 },
            ProbeEvent::Truncate {
                source: 0,
                keep: 30,
            },
            ProbeEvent::Release { source: 1 },
            ProbeEvent::Release { source: 2 },
            ProbeEvent::Release { source: 1 },
            ProbeEvent::Release { source: 1 },
        ];
        let report = discovered(input([3, 3, 3], program(&[], &events), 19));
        assert_eq!(report.counts.refusals, 2, "{report}");
        assert_eq!(report.counts.blocks, 2, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
    }

    /// Dropping the last subscription after the marshal is attached is
    /// followed by the request that wakes the probe, which it ignores, and
    /// it serves from then on: a cut response is ignored, not blocked.
    #[test]
    fn probe_serves_once_woken_after_its_last_subscription_is_dropped() {
        let cut = ProbeEvent::Truncate { source: 0, keep: 5 };
        let events = [
            ProbeEvent::Attach { node: 0 },
            ProbeEvent::Unsubscribe,
            cut.clone(),
            cut,
        ];
        let observed = observe(input([3, 3, 3], program(&[], &events), 20));
        let report = measure(&observed);
        println!("{report}");
        assert_eq!(report.counts.deliveries, 3, "{report}");
        assert_eq!(report.counts.admissions, 3, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
        let first = observed.run.steps.iter().find_map(|step| match step {
            ProbeStep::Sent(send) => Some(send),
            _ => None,
        });
        assert!(
            first
                .is_some_and(|send| send.shape == ProbeShape::Request
                    && send.origin == observed.run.outsider),
            "{first:?}"
        );
    }

    /// A sample that is not complete when the retry timeout expires is
    /// discarded and asked for again, and the floor comes from the replies
    /// delivered since.
    #[test]
    fn retry_asks_again_and_discards_the_sample() {
        let events = [
            ProbeEvent::Release { source: 0 },
            RETRY,
            ProbeEvent::Release { source: 1 },
        ];
        let report = undiscovered(input([3, 3, 3], program(&[], &events), 21));
        assert_eq!(report.counts.solicitations, 2, "{report}");
        assert_eq!(report.counts.fetches, 0, "{report}");

        let events = [
            ProbeEvent::Release { source: 0 },
            RETRY,
            ProbeEvent::Release { source: 1 },
            ProbeEvent::Release { source: 2 },
            ProbeEvent::Release { source: 1 },
            ProbeEvent::Release { source: 1 },
        ];
        let report = discovered(input([3, 3, 3], program(&[], &events), 22));
        assert_eq!(report.counts.solicitations, 2, "{report}");
    }

    /// An artifact resolved while no subscription is open is kept: the
    /// subscription the driver opens to show it resolves with it, and the run
    /// opens no closing subscription once it is on record.
    #[test]
    fn artifact_resolved_unseen_is_checked() {
        let observed = observe(input([3, 3, 3], program(&[0, 1], &UNSEEN), 23));
        let report = measure(&observed);
        println!("{report}");
        assert!(report.measured(), "{report}");
        assert_eq!(report.counts.artifacts, 1, "{report}");
        let steps = &observed.run.steps;
        let block = steps
            .iter()
            .rposition(|step| matches!(step, ProbeStep::Delivered { .. }))
            .expect("the run made a delivery");
        assert!(matches!(
            steps[block + 1..],
            [ProbeStep::Subscribed, ProbeStep::Resolved(_), ..]
        ));
    }

    /// A subscription is opened to show the artifact only when the block the
    /// probe awaits comes from the responder it asked: relayed by anyone
    /// else, the block resolves nothing.
    #[test]
    fn block_from_another_identity_opens_no_subscription() {
        let events = [
            ProbeEvent::Unsubscribe,
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Replay { source: 0 },
        ];
        let observed = observe(input([3, 3, 3], program(&[0, 1], &events), 23));
        let report = measure(&observed);
        println!("{report}");
        assert_eq!(report.counts.artifacts, 0, "{report}");
        assert_eq!(report.counts.block_replies, 1, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        let subscribed = observed
            .run
            .steps
            .iter()
            .filter(|step| matches!(step, ProbeStep::Subscribed))
            .count();
        assert_eq!(subscribed, 2, "{report}");
    }

    /// A selector reaches a source's older responses: its boundary
    /// finalization of the second pass behind its newest latest reply, and
    /// that finalization again, relayed by the identity that is not a dealer,
    /// which the probe takes from it.
    #[test]
    fn older_responses_are_released_by_selector() {
        // After the retry the pass has no responder left, so the probe asks
        // everyone for the boundary finalization again and the dealers for
        // their latest finalizations: the first source's newest response is
        // its latest finalization and the one before it that boundary
        // finalization.
        let events = [
            RETRY,
            ProbeEvent::Release {
                source: SOURCES as u8,
            },
            ProbeEvent::Replay {
                source: 2 * SOURCES as u8,
            },
        ];
        let observed = observe(input([3, 3, 3], program(&[0, 1, 0], &events), 40));
        let report = measure(&observed);
        println!("{report}");
        assert_eq!(report.counts.artifacts, 0, "{report}");
        assert_eq!(report.counts.block_replies, 2, "{report}");
        assert_eq!(report.counts.admissions, 5, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
        let sent: Vec<_> = observed
            .run
            .steps
            .iter()
            .filter_map(|step| match step {
                ProbeStep::Sent(send) => Some(send.shape),
                _ => None,
            })
            .collect();

        // The first source built its latest finalization, the boundary
        // finalization, its block, the boundary finalization of the second
        // pass, its latest finalization of the second round, and its block
        // again, asked for once the probe accepted that boundary finalization.
        let first: Vec<_> = observed
            .run
            .captures
            .iter()
            .enumerate()
            .filter(|(_, capture)| capture.source == 0)
            .map(|(position, _)| position)
            .collect();
        assert_eq!(first.len(), 6);
        assert_eq!(
            sent[2..],
            [
                ProbeShape::Response(first[1]),
                ProbeShape::Response(first[3]),
                ProbeShape::Response(first[3]),
            ]
        );

        // The source's newest response and then its block still resolve.
        let mut events = events.to_vec();
        events.extend([
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 0 },
        ]);
        discovered(input([3, 3, 3], program(&[0, 1, 0], &events), 41));
    }

    /// A watched seeding has what it saw of every member's plan on record,
    /// the discovering probe's first.
    #[test]
    fn watched_seeding_lists_every_member() {
        let (observed, seeded) = observe_seeding(
            input([3, 3, 3], program(&DISCOVERY, &[]), 31),
            None,
            async |_, _| {},
        );
        for seen in &seeded {
            println!("{seen:?}");
        }
        let members: Vec<_> = seeded.iter().map(|seen| seen.member).collect();
        assert_eq!(members, [0, 1, 2, 3]);
        assert_eq!(observed.run.sources.len(), 3);
    }

    /// A control beyond what the fabricated chain holds selects the last the
    /// chain holds.
    #[test]
    fn controls_beyond_the_chain_are_bounded() {
        let mut input = input([200, 9, 5], program(&[0, 1, 2, 2, 2], &[]), 42);
        input.bootstrap_epoch = 77;
        input.floor = Some(0);
        undiscovered(input.clone());
        input.floor = Some(99);
        input.bootstrap_epoch = 2;
        let observed = observe(input);
        assert!(measure(&observed).measured());
        assert_eq!(observed.run.sources[0].finalizations.len(), 5);
    }

    /// Sources that hold nothing, or are never attached, answer nothing.
    #[test]
    fn silent_sources_yield_no_artifact() {
        let report = undiscovered(input([0, 0, 0], program(&DISCOVERY, &[]), 24));
        assert_eq!(report.counts.latest_replies, 0);
        let events = vec![
            ProbeEvent::Subscribe,
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 1 },
        ];
        let report = undiscovered(input([3, 3, 3], events, 25));
        assert_eq!(report.counts.solicitations, 1);
        assert_eq!(report.counts.latest_replies, 0);
    }

    /// Both sharing modes and every bootstrap epoch run, and the checkpoint
    /// of a later epoch is tracked under its own peer set.
    #[test]
    fn every_mode_and_checkpoint_discovers() {
        for (mode, bootstrap_epoch) in [
            (Mode::RootsOfUnity, 0),
            (Mode::NonZeroCounter, 1),
            (Mode::RootsOfUnity, 2),
        ] {
            let mut input = input([5, 5, 5], program(&DISCOVERY, &[]), 26);
            input.sharing_mode = mode;
            input.bootstrap_epoch = bootstrap_epoch;
            let observed = observe(input);
            assert!(measure(&observed).measured());
            assert_eq!(artifact(&observed).floor.epoch(), Epoch::new(2));
        }
    }

    /// Every epoch of a fabricated chain carries an output of the group key
    /// its finalizations verify under, the first deal's, resharing it rather
    /// than repeating it, and so does the foreign chain under its own key.
    #[test]
    fn fabricated_chain_keeps_its_group_key() {
        deterministic::Runner::default().start(|mut context| async move {
            let keys = signers(COMMITTEE.get() + 1);
            let identities: Vec<PublicKey> = public_keys(&keys);
            let committee = Set::from_iter_dedup(identities[..=SOURCES].iter().cloned());
            let next = Set::from_iter_dedup(identities[1..].iter().cloned());
            let epocher = FixedEpocher::new(PROBE_EPOCH_LENGTH);
            for mode in [Mode::NonZeroCounter, Mode::RootsOfUnity] {
                let chain = Chain::new(&mut context, mode, &keys, &committee, &next, &epocher);
                let foreign = Chain::new(&mut context, mode, &keys, &committee, &next, &epocher);
                for chain in [&chain, &foreign] {
                    let key = chain.infos[0].output.public().public();
                    assert!(chain.infos.len() > 2);
                    for (epoch, info) in chain.infos.iter().enumerate().skip(1) {
                        assert_eq!(info.output.public().public(), key, "epoch {epoch}");
                        assert_ne!(
                            info.output.public(),
                            chain.infos[epoch - 1].output.public(),
                            "epoch {epoch}"
                        );
                    }
                }
                assert_ne!(
                    chain.infos[0].output.public().public(),
                    foreign.infos[0].output.public().public()
                );
            }
        });
    }

    /// The entry point libFuzzer calls returns on a run that discovers and on
    /// one that does not.
    #[test]
    fn fuzz_entry_point_runs() {
        fuzz_dkg_probe(input([2, 3, 1], program(&DISCOVERY, &[]), 27));
        fuzz_dkg_probe(input([0, 0, 0], Vec::new(), 28));
    }

    /// The program with no events compares nothing, and its report says so.
    #[test]
    fn empty_program_compares_nothing() {
        let report = undiscovered(input([3, 3, 3], Vec::new(), 29));
        assert_eq!(report.events, [0; KINDS.len()]);
        assert_eq!(report.counts.deliveries, 0);
        assert!(
            report
                .to_string()
                .contains("artifacts=0 floors=0 comparisons=0 ")
        );
    }

    /// I10: a replayed input observes the same thing.
    #[test]
    fn replay_is_reproducible() {
        let run = || {
            let mut input = input([3, 2, 3], program(&[0, 1, 2, 0, 2, 2], &[]), 30);
            input.foreign = [false, true, false];
            measure(&observe(input))
        };
        invariants::check_replay(run(), run());
    }

    /// Short inputs sample whole sessions: across the one-byte inputs every
    /// event kind is executed, every response kind is built, the probe is
    /// required to block and required not to, and never left to itself, and
    /// artifacts are compared in every epoch a floor can be in.
    #[test]
    fn short_inputs_reach_every_event_and_response_kind() {
        let mut events = [0usize; KINDS.len()];
        let mut counts = ProbeCounts::default();
        let mut epochs = BTreeMap::new();
        for byte in 0..=255u8 {
            let observed = observe(decode(&[byte]));
            let report = measure(&observed);
            assert_ne!(report.outcome, ProbeOutcome::Stopped);
            for (total, executed) in events.iter_mut().zip(report.events) {
                *total += executed;
            }
            counts.latest_replies += report.counts.latest_replies;
            counts.boundary_replies += report.counts.boundary_replies;
            counts.block_replies += report.counts.block_replies;
            counts.refusals += report.counts.refusals;
            counts.admissions += report.counts.admissions;
            counts.unsettled += report.counts.unsettled;
            counts.floors += report.counts.floors;
            counts.comparisons += report.counts.comparisons;
            if report.measured() {
                *epochs
                    .entry(artifact(&observed).floor.epoch())
                    .or_insert(0usize) += 1;
            }
        }
        println!("events={events:?} counts={counts:?} epochs={epochs:?}");
        assert!(events.iter().all(|executed| *executed >= 64), "{events:?}");
        assert!(counts.latest_replies >= 256, "{counts:?}");
        assert!(counts.boundary_replies >= 64, "{counts:?}");
        assert!(counts.block_replies >= 32, "{counts:?}");
        assert!(counts.refusals >= 256, "{counts:?}");
        assert!(counts.admissions >= 256, "{counts:?}");
        assert_eq!(counts.unsettled, 0, "{counts:?}");
        assert!(counts.floors >= 32 && counts.comparisons == counts.floors);
        for epoch in 0..=2 {
            assert!(epochs.contains_key(&Epoch::new(epoch)), "{epochs:?}");
        }
    }

    /// Over a large sample of decoded inputs, I14 settles every delivery:
    /// each one is required to block or required not to.
    #[test]
    #[ignore = "runs 4,096 inputs"]
    fn large_sample_settles_every_delivery() {
        let counts = sample::each(4_096, |bytes| measure(&observe(decode(bytes))).counts);
        let deliveries: usize = counts.iter().map(|counts| counts.deliveries).sum();
        let unsettled: usize = counts.iter().map(|counts| counts.unsettled).sum();
        println!("deliveries={deliveries} unsettled={unsettled}");
        assert!(deliveries > 16_384, "{deliveries}");
        assert_eq!(unsettled, 0);
    }

    /// Every junk event of a decoded program presents its bytes to the
    /// discovering probe, and the report counts the junk that was sent. The
    /// inputs run are those whose junk starts with the lowest bytes.
    #[test]
    fn decoded_junk_is_sent() {
        let junk = |input: &DkgProbeFuzzInput| -> Vec<u8> {
            input
                .events
                .iter()
                .filter_map(|event| match event {
                    ProbeEvent::Junk { payload, .. } => Some(payload[0]),
                    _ => None,
                })
                .collect()
        };
        let mut inputs: Vec<DkgProbeFuzzInput> = (0..4_096u16)
            .map(|seed| decode(&seed.to_le_bytes()))
            .filter(|input| !junk(input).is_empty())
            .collect();
        inputs.sort_by_key(|input| junk(input).into_iter().min());
        for input in inputs.into_iter().take(16) {
            let first = junk(&input);
            let observed = observe(input);
            let sent = observed
                .run
                .steps
                .iter()
                .filter(|step| {
                    matches!(
                        step,
                        ProbeStep::Sent(ProbeSend {
                            shape: ProbeShape::Junk,
                            ..
                        })
                    )
                })
                .count();
            assert_eq!(sent, first.len(), "junk starting with {first:?}");
            assert_eq!(measure(&observed).events[8], sent, "{first:?}");
        }
    }

    /// Replace the floor of every artifact the run observed.
    fn plant(observed: &mut Observations, plant: impl Fn(&mut ProbeArtifact)) {
        for step in &mut observed.run.steps {
            if let ProbeStep::Resolved(artifact) = step {
                plant(artifact);
            }
        }
    }

    /// A run whose artifact has its floor at height three, selected from the
    /// sources at heights two and three, in epoch one.
    fn sampled() -> Observations {
        observe(input([2, 3, 1], program(&DISCOVERY, &[]), 31))
    }

    /// I12 negative control: an artifact whose floor is a valid finalization
    /// of the sample, in the floor's epoch, and not its highest.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_below_the_highest_of_the_sample_is_rejected() {
        let mut observed = sampled();
        let lower = observed.run.sources[0].finalizations[1].clone();
        plant(&mut observed, |artifact| artifact.floor = lower.clone());
        measure(&observed);
    }

    /// I12 negative control: a floor no delivered reply carries, although the
    /// fabricated chain holds it.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_nobody_sent_is_rejected() {
        let mut observed = observe(input([2, 2, 3], program(&DISCOVERY, &[]), 32));
        let unsent = observed.run.sources[2].finalizations[2].clone();
        plant(&mut observed, |artifact| artifact.floor = unsent.clone());
        measure(&observed);
    }

    /// I12 negative control: a floor from a sample of one. The delivery of
    /// the second latest finalization is removed from the record.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_from_one_reply_is_rejected() {
        let mut observed = observe(input([3, 3, 3], program(&DISCOVERY, &[]), 33));
        let first = observed
            .run
            .steps
            .iter()
            .position(|step| matches!(step, ProbeStep::Sent(_)))
            .expect("the program sent a message");
        observed.run.steps.drain(first..first + 2);
        measure(&observed);
    }

    /// A latest reply a sample leaves out, and how a run delivers it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Excluded {
        /// Delivered before the probe asked for latest finalizations again.
        Earlier,
        /// Relayed by the identity that is not a dealer.
        Relayed,
        /// A finalization of the foreign chain.
        Foreign,
        /// Below the epoch of the probe's checkpoint.
        Stale,
        /// A second delivery of a reply already counted.
        Repeated,
    }

    const EXCLUSIONS: [Excluded; 5] = [
        Excluded::Earlier,
        Excluded::Relayed,
        Excluded::Foreign,
        Excluded::Stale,
        Excluded::Repeated,
    ];

    /// A run among sources at the heights `sources` whose sample is the
    /// latest replies of the second source and then of the third, and which
    /// resolves from the third. Between or before the two, one more reply is
    /// delivered that the sample leaves out: the second source's again, or
    /// the first source's in the way `excluded` names.
    fn excluding(excluded: Excluded, sources: [u8; SOURCES]) -> DkgProbeFuzzInput {
        let left_out = match excluded {
            Excluded::Earlier | Excluded::Foreign | Excluded::Stale => {
                ProbeEvent::Release { source: 0 }
            }
            Excluded::Relayed => ProbeEvent::Replay { source: 0 },
            Excluded::Repeated => ProbeEvent::Duplicate { source: 1 },
        };
        let mut events = if excluded == Excluded::Earlier {
            vec![left_out, RETRY, ProbeEvent::Release { source: 1 }]
        } else {
            vec![ProbeEvent::Release { source: 1 }, left_out]
        };
        events.extend(vec![ProbeEvent::Release { source: 2 }; 3]);
        let mut input = input(sources, program(&[], &events), 45);
        input.foreign[0] = excluded == Excluded::Foreign;
        input.bootstrap_epoch = u8::from(excluded == Excluded::Stale);
        input
    }

    /// The floor comes from the replies the probe counts and from no other:
    /// not from one delivered before it asked again, relayed by the identity
    /// that is not a dealer, of the foreign chain, below its checkpoint's
    /// epoch, or delivered twice. That holds whether the reply left out is
    /// lower than the sample's or higher.
    #[test]
    fn floor_comes_from_the_counted_replies_alone() {
        // Heights one, two, and three: the reply left out is the lowest, and
        // the floor is the third source's, in epoch one.
        for excluded in EXCLUSIONS {
            let observed = observe(excluding(excluded, [1, 2, 3]));
            let report = measure(&observed);
            assert!(report.measured(), "{excluded:?}: {report}");
            assert_eq!(
                artifact(&observed).floor,
                observed.run.sources[2].finalizations[2],
                "{excluded:?}"
            );
            assert_eq!(
                report.counts.solicitations,
                1 + usize::from(excluded == Excluded::Earlier),
                "{excluded:?}: {report}"
            );
            assert_eq!(
                report.counts.blocks,
                usize::from(matches!(excluded, Excluded::Relayed | Excluded::Foreign)),
                "{excluded:?}: {report}"
            );
            assert_eq!(report.counts.unsettled, 0, "{excluded:?}: {report}");
        }

        // Heights five, three, and three: the reply left out is the highest
        // and does not raise the floor. A stale reply is never the highest,
        // and a repeated one is counted once already.
        for excluded in [Excluded::Earlier, Excluded::Relayed, Excluded::Foreign] {
            let observed = observe(excluding(excluded, [5, 3, 3]));
            let report = measure(&observed);
            assert!(report.measured(), "{excluded:?}: {report}");
            assert_eq!(
                artifact(&observed).floor,
                observed.run.sources[1].finalizations[2],
                "{excluded:?}"
            );
        }
    }

    /// I12 negative control over [`excluding`], among sources at heights one,
    /// two, and three: the floor a probe would select had it counted the
    /// reply the sample leaves out, which is the second source's latest
    /// finalization, the higher of the first two replies delivered. It is a
    /// valid finalization of the floor's epoch, so nothing but the sample
    /// tells it from the floor.
    fn counting(excluded: Excluded) {
        let mut observed = observe(excluding(excluded, [1, 2, 3]));
        assert_eq!(
            artifact(&observed).floor,
            observed.run.sources[2].finalizations[2],
            "the run did not select the third source's finalization"
        );
        let lower = observed.run.sources[1].finalizations[1].clone();
        plant(&mut observed, |artifact| artifact.floor = lower.clone());
        measure(&observed);
    }

    /// I12 negative control: a floor that counts a reply delivered before the
    /// probe last asked for latest finalizations.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_counting_a_reply_from_before_the_last_request_is_rejected() {
        counting(Excluded::Earlier);
    }

    /// I12 negative control: a floor that counts a reply sent by another
    /// identity than the source that built it.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_counting_a_relayed_reply_is_rejected() {
        counting(Excluded::Relayed);
    }

    /// I12 negative control: a floor that counts a reply of the foreign chain.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_counting_a_foreign_reply_is_rejected() {
        counting(Excluded::Foreign);
    }

    /// I12 negative control: a floor that counts a stale reply.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_counting_a_stale_reply_is_rejected() {
        counting(Excluded::Stale);
    }

    /// I12 negative control: a floor that counts one source twice.
    #[test]
    #[should_panic(expected = "I12 violated: the floor of the artifact")]
    fn floor_counting_one_source_twice_is_rejected() {
        counting(Excluded::Repeated);
    }

    /// A run among sources at the heights `sources` whose floor is selected
    /// from the latest replies of the first two sources, and in which the
    /// third source's latest reply is delivered after them and before the
    /// boundary. Once the probe has asked for the boundary, the third
    /// source's newest response is its boundary finalization and the one
    /// before it its latest reply. The run resolves from the first source.
    fn trailing(sources: [u8; SOURCES]) -> DkgProbeFuzzInput {
        let events = [
            ProbeEvent::Release {
                source: 2 + SOURCES as u8,
            },
            ProbeEvent::Release { source: 0 },
            ProbeEvent::Release { source: 0 },
        ];
        input(sources, program(&[0, 1], &events), 48)
    }

    /// The floor is selected when the second dealer's reply arrives. A
    /// third reply delivered after it does not raise the floor, in the
    /// floor's epoch or in a later one, and does not get its sender blocked.
    #[test]
    fn reply_after_the_floor_is_selected_does_not_raise_it() {
        for sources in [[2, 2, 3], [3, 3, 5]] {
            let observed = observe(trailing(sources));
            let report = measure(&observed);
            assert!(report.measured(), "{sources:?}: {report}");
            assert_eq!(report.counts.solicitations, 1, "{sources:?}: {report}");
            assert_eq!(report.counts.deliveries, 5, "{sources:?}: {report}");
            assert_eq!(report.counts.admissions, 5, "{sources:?}: {report}");
            assert_eq!(report.counts.blocks, 0, "{sources:?}: {report}");

            // The third message the program sent is the first response the
            // third source built, which is its latest reply.
            let run = &observed.run;
            let reply = run
                .captures
                .iter()
                .position(|capture| capture.source == 2)
                .expect("the third source answered");
            let sent: Vec<_> = run
                .steps
                .iter()
                .filter_map(|step| match step {
                    ProbeStep::Sent(send) => Some(send.shape),
                    _ => None,
                })
                .collect();
            assert_eq!(sent[2], ProbeShape::Response(reply), "{sources:?}");

            let latest = |source: usize| {
                run.sources[source]
                    .finalizations
                    .last()
                    .expect("the source holds a finalization")
            };
            let floor = &artifact(&observed).floor;
            assert_eq!(floor, latest(0), "{sources:?}");
            assert!(latest(2).round() > floor.round(), "{sources:?}");
        }
    }

    /// I12 negative control: a floor raised by a reply delivered after the
    /// floor was selected. The planted floor is the third source's latest
    /// finalization: a valid one of the floor's epoch, which its own source
    /// delivered after the probe last asked and before the artifact resolved,
    /// so only its place after the first two replies tells it from the floor.
    #[test]
    #[should_panic(
        expected = "I12 violated: the floor of the artifact, at round (1, 3), is not the \
                    highest finalization of the first 2 valid latest replies from distinct \
                    dealers that were delivered since engine 0 last asked for them, [\"engine 1 \
                    at round (1, 2)\", \"engine 2 at round (1, 2)\"]; [\"engine 3 at round (1, \
                    3)\"] were delivered after them"
    )]
    fn floor_raised_by_a_reply_after_the_selection_is_rejected() {
        let mut observed = observe(trailing([2, 2, 3]));
        let later = observed.run.sources[2].finalizations[2].clone();
        plant(&mut observed, |artifact| artifact.floor = later.clone());
        measure(&observed);
    }

    /// I13 negative control: an artifact that describes another epoch than
    /// its floor's.
    #[test]
    #[should_panic(
        expected = "I13 violated: the artifact for epoch 1 does not carry the epoch \
                               description"
    )]
    fn description_of_another_epoch_is_rejected() {
        let mut observed = sampled();
        let other = observed.run.chain.boundaries[&Epoch::new(2)].1.clone();
        plant(&mut observed, |artifact| artifact.info = other.clone());
        measure(&observed);
    }

    /// I13 negative control: an artifact with the boundary finalization of
    /// another epoch.
    #[test]
    #[should_panic(
        expected = "I13 violated: the artifact for epoch 1 does not carry the \
                               fabricated chain's boundary finalization"
    )]
    fn boundary_of_another_epoch_is_rejected() {
        let mut observed = sampled();
        let other = observed.run.chain.boundaries[&Epoch::new(2)].0.clone();
        plant(&mut observed, |artifact| {
            artifact.finalization = Some(other.clone())
        });
        measure(&observed);
    }

    /// I13 negative control: an artifact with the foreign chain's boundary
    /// for the floor's epoch.
    #[test]
    #[should_panic(
        expected = "I13 violated: the boundary finalization of the artifact for epoch \
                               1 is a finalization of the foreign chain"
    )]
    fn foreign_boundary_is_rejected() {
        let mut observed = sampled();
        let (finalization, info) = observed.run.foreign.boundaries[&Epoch::new(1)].clone();
        plant(&mut observed, |artifact| {
            artifact.finalization = Some(finalization.clone());
            artifact.info = info.clone();
        });
        measure(&observed);
    }

    /// I13 negative control: an artifact with the foreign chain's epoch
    /// description under the fabricated chain's boundary finalization.
    #[test]
    #[should_panic(expected = "I13 violated: the artifact for epoch 1 carries an epoch \
                               description of the foreign chain")]
    fn foreign_description_is_rejected() {
        let mut observed = sampled();
        let info = observed.run.foreign.boundaries[&Epoch::new(1)].1.clone();
        plant(&mut observed, |artifact| artifact.info = info.clone());
        measure(&observed);
    }

    /// I13 negative control: an artifact for epoch zero that carries a
    /// boundary finalization, and one that carries another description than
    /// the configured genesis one.
    #[test]
    #[should_panic(
        expected = "I13 violated: the artifact for epoch 0 carries a boundary \
                               finalization"
    )]
    fn genesis_artifact_with_a_boundary_is_rejected() {
        let mut observed = observe(input([1, 1, 0], program(&[0, 1], &[]), 34));
        let boundary = observed.run.chain.finalizations[0].clone();
        plant(&mut observed, |artifact| {
            artifact.finalization = Some(boundary.clone())
        });
        measure(&observed);
    }

    #[test]
    #[should_panic(
        expected = "I13 violated: the artifact for epoch 0 does not carry the \
                               configured genesis description"
    )]
    fn genesis_artifact_with_another_description_is_rejected() {
        let mut observed = observe(input([1, 1, 0], program(&[0, 1], &[]), 35));
        let other = observed.run.chain.boundaries[&Epoch::new(1)].1.clone();
        plant(&mut observed, |artifact| artifact.info = other.clone());
        measure(&observed);
    }

    /// I13 negative control: a second subscription, opened after the run,
    /// resolved with another artifact than the first.
    #[test]
    #[should_panic(expected = "I13 violated: engine 0 emitted a second, different artifact")]
    fn second_different_artifact_is_rejected() {
        let mut observed = sampled();
        let other = observed.run.chain.boundaries[&Epoch::new(2)].1.clone();
        let mut second = observed
            .run
            .steps
            .iter()
            .find_map(|step| match step {
                ProbeStep::Resolved(artifact) => Some(artifact.clone()),
                _ => None,
            })
            .expect("the run resolved an artifact");
        second.info = other;
        observed.run.steps.push(ProbeStep::Subscribed);
        observed.run.steps.push(ProbeStep::Resolved(second));
        measure(&observed);
    }

    /// I13 negative control: an artifact whose boundary no source of the
    /// fabricated chain holds.
    #[test]
    #[should_panic(
        expected = "I13 violated: the artifact carries the boundary of epoch 1, which \
                               no source of the fabricated chain holds"
    )]
    fn boundary_nobody_holds_is_rejected() {
        let mut observed = sampled();
        for source in &mut observed.run.sources {
            source.foreign = true;
        }
        invariants::check_probe_artifact(&observed.run);
    }

    /// The step after which a planted block is attributed to the delivery at
    /// `position` among the run's deliveries.
    fn delivery(observed: &Observations, position: usize) -> usize {
        observed
            .run
            .steps
            .iter()
            .enumerate()
            .filter(|(_, step)| matches!(step, ProbeStep::Delivered { .. }))
            .nth(position)
            .expect("the run made the delivery")
            .0
    }

    /// I14 negative control: a source blocked for its own valid latest
    /// finalization.
    #[test]
    #[should_panic(expected = "I14 violated: engine 2 was blocked for delivery 1")]
    fn block_for_a_valid_response_is_rejected() {
        let mut observed = sampled();
        let peer = observed.run.sources[1].identity.clone();
        let at = delivery(&observed, 1);
        observed
            .run
            .steps
            .insert(at + 1, ProbeStep::Blocked { peer: peer.clone() });
        observed
            .run
            .blocked
            .push((observed.run.discoverer.clone(), peer));
        measure(&observed);
    }

    /// I14 negative control: a damaged response whose sender was not blocked.
    #[test]
    #[should_panic(expected = "I14 violated: engine 1 was not blocked for delivery 0")]
    fn unblocked_damaged_response_is_rejected() {
        let events = [ProbeEvent::Truncate { source: 0, keep: 9 }];
        let mut observed = observe(input([3, 3, 3], program(&[], &events), 36));
        observed
            .run
            .steps
            .retain(|step| !matches!(step, ProbeStep::Blocked { .. }));
        observed.run.blocked.clear();
        measure(&observed);
    }

    /// I14 negative control: a latest finalization replayed by the identity
    /// that is not a dealer, and one from the foreign chain, that did not get
    /// their sender blocked.
    #[test]
    #[should_panic(
        expected = "I14 violated: the identity that is not a dealer was not blocked \
                               for delivery 0"
    )]
    fn unblocked_non_dealer_is_rejected() {
        let events = [ProbeEvent::Replay { source: 0 }];
        let mut observed = observe(input([3, 3, 3], program(&[], &events), 37));
        observed
            .run
            .steps
            .retain(|step| !matches!(step, ProbeStep::Blocked { .. }));
        observed.run.blocked.clear();
        measure(&observed);
    }

    #[test]
    #[should_panic(expected = "I14 violated: engine 1 was not blocked for delivery 0")]
    fn unblocked_foreign_response_is_rejected() {
        let mut input = input([3, 3, 3], program(&[0], &[]), 38);
        input.foreign = [true, false, false];
        let mut observed = observe(input);
        observed
            .run
            .steps
            .retain(|step| !matches!(step, ProbeStep::Blocked { .. }));
        observed.run.blocked.clear();
        measure(&observed);
    }

    /// I14 negative control: the probe blocked another peer than the sender
    /// of the message it was processing.
    #[test]
    #[should_panic(
        expected = "I14 violated: engine 0 blocked engine 3 while it processed \
                               delivery 0, which engine 1 sent"
    )]
    fn block_of_a_bystander_is_rejected() {
        let mut observed = sampled();
        let bystander = observed.run.sources[2].identity.clone();
        let at = delivery(&observed, 0);
        observed
            .run
            .steps
            .insert(at + 1, ProbeStep::Blocked { peer: bystander });
        measure(&observed);
    }

    /// I14 negative control: the network holds a block the probe did not
    /// place, by the discovering probe and by a source.
    #[test]
    #[should_panic(
        expected = "I14 violated: the network recorded that engine 0 blocked engine \
                               2, a block engine 0 did not place"
    )]
    fn block_the_probe_did_not_place_is_rejected() {
        let mut observed = sampled();
        observed.run.blocked.push((
            observed.run.discoverer.clone(),
            observed.run.sources[1].identity.clone(),
        ));
        measure(&observed);
    }

    #[test]
    #[should_panic(
        expected = "I14 violated: the network recorded that engine 2 blocked engine \
                               0, a block engine 0 did not place"
    )]
    fn block_by_a_source_is_rejected() {
        let mut observed = sampled();
        observed.run.blocked.push((
            observed.run.sources[1].identity.clone(),
            observed.run.discoverer.clone(),
        ));
        measure(&observed);
    }

    /// I14 negative control: a block the probe placed that the network does
    /// not hold.
    #[test]
    #[should_panic(
        expected = "I14 violated: the block engine 0 placed on engine 1 did not \
                               reach the network"
    )]
    fn block_that_did_not_reach_the_network_is_rejected() {
        let events = [ProbeEvent::Truncate { source: 0, keep: 9 }];
        let mut observed = observe(input([3, 3, 3], program(&[], &events), 39));
        observed.run.blocked.clear();
        measure(&observed);
    }

    /// Plant a block of the sender of the run's last delivery, placed while
    /// the probe processed it and recorded by the network.
    fn block_last(observed: &mut Observations) {
        let (at, peer) = observed
            .run
            .steps
            .iter()
            .enumerate()
            .rev()
            .find_map(|(at, step)| match step {
                ProbeStep::Delivered { peer, .. } => Some((at, peer.clone())),
                _ => None,
            })
            .expect("the run made a delivery");
        observed
            .run
            .steps
            .insert(at + 1, ProbeStep::Blocked { peer: peer.clone() });
        observed
            .run
            .blocked
            .push((observed.run.discoverer.clone(), peer));
    }

    /// A run whose floor is selected from the first two sources, in which
    /// the identity that is not a dealer relays the first source's boundary
    /// finalization, so the probe asks it for the block, and the second
    /// source then delivers its own. The third source holds the foreign
    /// chain. `rest` follows.
    fn responders(rest: &[ProbeEvent]) -> DkgProbeFuzzInput {
        let mut events = vec![
            ProbeEvent::Replay { source: 0 },
            ProbeEvent::Release { source: 1 },
        ];
        events.extend(rest.iter().cloned());
        let mut input = input([3, 3, 3], program(&[0, 1], &events), 49);
        input.foreign = [false, false, true];
        input
    }

    /// A foreign boundary finalization relayed by the identity that is not a
    /// dealer is ignored while the fetch holds that identity as a responder
    /// of its pass, and still ignored once the retry has asked the next
    /// responder for the block: the pass has not ended, so the identity is
    /// held for the rest of it.
    #[test]
    fn foreign_boundary_is_judged_by_the_responders_held() {
        let foreign = ProbeEvent::Replay { source: 2 };
        let observed = observe(responders(std::slice::from_ref(&foreign)));
        let report = measure(&observed);
        println!("{report}");
        assert_eq!(report.counts.deliveries, 5, "{report}");
        assert_eq!(report.counts.admissions, 5, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");

        let observed = observe(responders(&[RETRY, foreign]));
        let report = measure(&observed);
        println!("{report}");
        assert_eq!(report.counts.deliveries, 5, "{report}");
        assert_eq!(report.counts.admissions, 5, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
        let run = &observed.run;
        let asked: Vec<_> = run
            .steps
            .iter()
            .filter_map(|step| match step {
                ProbeStep::Requested {
                    recipients: Recipients::One(peer),
                    ..
                } => Some(peer.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            asked,
            vec![run.outsider.clone(), run.sources[1].identity.clone()]
        );
    }

    /// I14 negative control: a foreign boundary finalization relayed by a
    /// responder the probe still holds after the retry asked the next
    /// responder for the block, whose sender was blocked.
    #[test]
    #[should_panic(
        expected = "I14 violated: the identity that is not a dealer was blocked for delivery 4"
    )]
    fn block_of_a_held_responder_after_the_retry_for_a_foreign_boundary_is_rejected() {
        let mut observed = observe(responders(&[RETRY, ProbeEvent::Replay { source: 2 }]));
        block_last(&mut observed);
        measure(&observed);
    }

    /// I14 negative control: a foreign boundary finalization relayed by the
    /// responder the probe holds, whose sender was blocked.
    #[test]
    #[should_panic(
        expected = "I14 violated: the identity that is not a dealer was blocked for delivery 4"
    )]
    fn block_of_a_held_responder_for_a_foreign_boundary_is_rejected() {
        let mut observed = observe(responders(&[ProbeEvent::Replay { source: 2 }]));
        block_last(&mut observed);
        measure(&observed);
    }

    /// The events after which the discovering probe holds no subscriber and
    /// its sample is dropped: the first source's latest reply, the program
    /// dropping the subscription, the first source's reply again, which the
    /// probe already counted, and the second source's, which reaches a probe
    /// with no subscriber.
    const DROPPED: [ProbeEvent; 4] = [
        ProbeEvent::Release { source: 0 },
        ProbeEvent::Unsubscribe,
        ProbeEvent::Duplicate { source: 0 },
        ProbeEvent::Release { source: 1 },
    ];

    /// A probe with no subscriber selects no floor however many replies it
    /// is sent, and ignores every latest reply before any check, so a latest
    /// reply from the identity that is not a dealer is ignored too.
    #[test]
    fn non_dealer_is_ignored_while_no_subscriber_holds_the_sample() {
        let mut events = DROPPED.to_vec();
        events.push(ProbeEvent::Replay { source: 0 });
        let report = undiscovered(input([3, 3, 3], program(&[], &events), 50));
        assert_eq!(report.counts.fetches, 0, "{report}");
        assert_eq!(report.counts.refusals, 0, "{report}");
        assert_eq!(report.counts.blocks, 0, "{report}");
        assert_eq!(report.counts.unsettled, 0, "{report}");
    }

    /// I14 negative control: a latest reply from the identity that is not a
    /// dealer, sent to a probe with no subscriber after two valid replies,
    /// which the probe ignores, whose sender was blocked.
    #[test]
    #[should_panic(expected = "I14 violated: the identity that is not a dealer was blocked")]
    fn block_of_a_non_dealer_after_a_dropped_sample_is_rejected() {
        let mut events = DROPPED.to_vec();
        events.push(ProbeEvent::Replay { source: 0 });
        let mut observed = observe(input([3, 3, 3], program(&[], &events), 50));
        block_last(&mut observed);
        measure(&observed);
    }

    /// I14 negative control: a cut response to a probe that serves once the
    /// program dropped its last subscription after attaching its marshal,
    /// whose sender was blocked.
    #[test]
    #[should_panic(expected = "I14 violated: engine 1 was blocked for delivery")]
    fn block_of_a_cut_response_after_the_last_subscription_is_dropped_is_rejected() {
        let cut = ProbeEvent::Truncate { source: 0, keep: 5 };
        let events = [
            ProbeEvent::Attach { node: 0 },
            ProbeEvent::Unsubscribe,
            cut.clone(),
            cut,
        ];
        let mut observed = observe(input([3, 3, 3], program(&[], &events), 20));
        block_last(&mut observed);
        measure(&observed);
    }

    /// The events after which the discovering probe resolves its artifact
    /// while no subscription is open: the floor is selected, the program
    /// drops its subscription, and the first source delivers its boundary
    /// finalization and then its block.
    const UNSEEN: [ProbeEvent; 3] = [
        ProbeEvent::Unsubscribe,
        ProbeEvent::Release { source: 0 },
        ProbeEvent::Release { source: 0 },
    ];

    /// I14 negative control: a cut block from the responder after its whole
    /// block resolved the artifact with no subscription open, whose sender
    /// was blocked.
    #[test]
    #[should_panic(expected = "I14 violated: engine 1 was blocked for delivery")]
    fn block_of_a_cut_block_after_an_unseen_resolution_is_rejected() {
        let mut events = UNSEEN.to_vec();
        events.push(ProbeEvent::Truncate { source: 0, keep: 9 });
        let mut observed = observe(input([3, 3, 3], program(&[0, 1], &events), 44));
        block_last(&mut observed);
        measure(&observed);
    }

    /// A fault an I8 negative control plants in a running harness.
    #[derive(Clone, Copy)]
    enum Fault {
        /// Close the probe channel of this engine, so that its probe ends on
        /// its own.
        Sever(usize),
        /// Panic in a task of this engine.
        EnginePanic(usize),
        /// Panic in a task of the harness, which belongs to no engine.
        HarnessPanic,
    }

    /// Run a program that discovers its boundary with `fault` planted at
    /// `stage`, through the measurement every run goes through.
    fn faulted(stage: Stage, fault: Fault) -> ProbeReport {
        let input = input([2, 3, 1], program(&DISCOVERY, &[]), 46);
        let plant = async |harness: &mut Harness, at: Stage| {
            if at != stage {
                return;
            }
            match fault {
                Fault::Sever(engine) => {
                    // Registering a channel again closes the receiver the
                    // probe holds.
                    let identity = harness.members[engine].identity.clone();
                    let control = harness.oracle.control(identity);
                    drop(control.register(CHANNEL_PROBE, TEST_QUOTA).await);
                }
                Fault::EnginePanic(engine) => {
                    let context = harness.context.child("planted");
                    drop(
                        EngineContext::new(context, engine).spawn(|_| async { panic!("planted") }),
                    );
                }
                Fault::HarnessPanic => {
                    let context = harness.context.child("planted");
                    drop(context.spawn(|_| async { panic!("planted") }));
                }
            }
        };
        measure(&observe_planted(input, plant))
    }

    /// The run the I8 negative controls plant their faults in is healthy
    /// without one.
    #[test]
    fn run_without_a_fault_is_accepted() {
        let report = measure(&observe(input([2, 3, 1], program(&DISCOVERY, &[]), 46)));
        assert_eq!(report.outcome, ProbeOutcome::Program);
        assert!(report.measured(), "{report}");
    }

    /// I8 negative control: a probe that stops while the program runs.
    #[test]
    #[should_panic(expected = "I8 violated: correct engines [2] stopped before the run ended")]
    fn actor_that_stops_is_rejected() {
        faulted(Stage::Started, Fault::Sever(2));
    }

    /// I8 negative control: a probe that stops after the last event, in the
    /// closing window, which is watched like the program.
    #[test]
    #[should_panic(expected = "I8 violated: correct engines [0] stopped before the run ended")]
    fn actor_that_stops_in_the_closing_window_is_rejected() {
        faulted(Stage::Closing, Fault::Sever(0));
    }

    /// I8 negative control: a panic in a task of an engine. No engine of this
    /// target is compromised, so it is a violation whatever it says.
    #[test]
    #[should_panic(expected = "I8 violated: correct engine 1 panicked")]
    fn engine_panic_is_rejected() {
        faulted(Stage::Started, Fault::EnginePanic(1));
    }

    /// I8 negative control: a panic in a task of the harness.
    #[test]
    #[should_panic(expected = "I8 violated: a task of no engine panicked")]
    fn harness_panic_is_rejected() {
        faulted(Stage::Started, Fault::HarnessPanic);
    }

    /// A source's plan opens over the checkpoints the input selects within
    /// its height, each record the source chain's introducing block.
    #[test]
    fn selected_checkpoints_stay_within_each_source_height() {
        let mut input = input([1, 3, 5], vec![], 60);
        input.checkpoints[2][1] = SourceCheckpoint::Missing;
        input.checkpoints[2][2] = SourceCheckpoint::Unfinalized;
        let observed = observe(input);
        let held = |source: usize| -> Vec<(u64, bool)> {
            observed.run.sources[source]
                .checkpoints
                .iter()
                .map(|record| (record.epoch.get(), record.finalization.is_some()))
                .collect()
        };
        assert_eq!(held(0), [(0, false), (1, true)]);
        assert_eq!(held(1), [(0, false), (1, true), (2, true)]);
        assert_eq!(held(2), [(0, false), (2, false), (3, true)]);
        for record in observed
            .run
            .sources
            .iter()
            .flat_map(|source| &source.checkpoints)
        {
            assert_eq!(
                record.block.height().get(),
                introducing(record.epoch.get() as usize)
            );
            assert_eq!(record.commitment, record.block.digest());
            if let Some(finalization) = &record.finalization {
                assert_eq!(finalization.proposal.payload, record.commitment);
            }
        }
    }

    /// Records a seed builds replace those the input selects, beyond the
    /// source's height too.
    #[test]
    fn seeded_records_replace_the_selected_checkpoints() {
        let seed = |source: usize, chain: &Chain, _: &Chain| {
            if source == 0 {
                vec![chain.checkpoint(2, true)]
            } else {
                Vec::new()
            }
        };
        let observed = observe_with_seed(input([1, 3, 3], vec![], 61), &seed, async |_, _| {});
        let records = &observed.run.sources[0].checkpoints;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].epoch, Epoch::new(2));
        assert!(records[0].finalization.is_some());
        assert!(observed.run.sources[1].checkpoints.is_empty());
    }

    /// A request a test delivers to a source is answered, and the answer is
    /// captured with the request it answers.
    #[test]
    fn asked_source_answers_are_captured_with_their_request() {
        let observed = observe_planted(
            input([3, 3, 3], vec![ProbeEvent::Attach { node: 1 }], 62),
            async |harness, stage| {
                if stage == Stage::Closing {
                    // A request for latest finalizations is taken whatever
                    // follows its tag, so this one is told from the probe's.
                    harness.ask(0, vec![4, 9]);
                    harness.execute(&ProbeEvent::Advance { steps: 1 }).await;
                }
            },
        );
        let answers: Vec<_> = observed
            .run
            .captures
            .iter()
            .filter(|capture| capture.request == [4, 9])
            .collect();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].source, 0);
    }

    /// Bytes a test builds are delivered as its origin and judged by their
    /// tag.
    #[test]
    fn crafted_bytes_are_judged_by_their_tag() {
        let observed = observe_planted(input([3, 3, 3], vec![], 63), async |harness, stage| {
            if stage == Stage::Started {
                harness.craft(SOURCES as u8, vec![PROBE_TAGS]);
                harness.execute(&ProbeEvent::Advance { steps: 1 }).await;
            }
        });
        let report = measure(&observed);
        assert_eq!(report.counts.deliveries, 1, "{report}");
        assert_eq!(report.counts.refusals, 1, "{report}");
        assert_eq!(
            observed.run.blocked,
            vec![(
                observed.run.discoverer.clone(),
                observed.run.outsider.clone()
            )]
        );
    }
}
