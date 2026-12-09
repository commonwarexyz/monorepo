//! In-process deterministic simulation tests for the signature-free Simplex state machine, pure
//! and signed-finalize.
//!
//! Drives `n` state machines with a seeded RNG over lossy channels, periodic summaries,
//! timeouts, Byzantine strategies, an application that answers from blocks it fetches by
//! commitment, and restarts from the pruned journal, including crashes that keep only part of
//! the journal sections of a turn. Checks agreement, view safety, no honest-blocks-honest,
//! summary batch bounds, and durability ordering after every step, plus notarized/nullified
//! convergence, view alignment, and tip finality after a fair suffix.
//! Every step also checks that each candidate with `Q - f` honest `Finalize` votes lies on one
//! chain with every honest decision and has no fast rival in its view at any node, and that each
//! honest floor above genesis has its record in the node's surviving journal. Under the
//! signed-finalize variant, that record carries a certificate
//! that verifies for the exact floor candidate, each certificate that faulty nodes hold privately
//! verifies and lies on that chain too, and a node answers each peer at most once between two of
//! its periodic ticks.

use super::{
    scheme::{
        Certificate, Finalizer, Scheme, Signature, Signed, Unsigned, ed25519 as u_ed25519, fixture,
        signed_ed25519_fixture,
    },
    state::{BlockReason, Output, State, TimeoutReason},
    tests::{UnsignedReporter, assert_reports_safe},
    types::{
        Batch, Candidate, FUTURE_VIEW_BUDGET, Floor, Id, MAX_SUMMARY_BATCHES_PER_TICK, Record,
        Statement, Vote,
    },
};
use crate::{
    Reporter as _, Viewable,
    simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        types::{Activity, Context, Finalization, Subject},
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_cryptography::{
    Sha256,
    certificate::{Scheme as _, Verifier as _},
    ed25519::PublicKey,
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::Sequential;
use commonware_utils::{Faults, N3f1, test_rng};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::{BTreeMap, BTreeSet};

const SIM_NS: &[u8] = b"unsigned_simplex_sim_signed_finalize";

type SimOutput<F = Unsigned> = Output<PublicKey, Sha256Digest, F>;

/// Share of the turns with records in two or more journal sections that a torn sync cuts.
pub(super) const TORN_SYNC_RATE: f64 = 0.5;

/// Seed offset of the RNG that picks torn syncs, so the main RNG stream of a seed is unchanged
/// until its first torn sync.
pub(super) const TORN_SYNC_SEED: u64 = 0x7042_5359_4e43;

/// Returns the outputs of one turn that survive a crash during its journal sync, or `None` if
/// the RNG picks no crash or the records of `outputs` lie in fewer than two journal sections.
/// The actor syncs the sections of a turn concurrently, so the crash keeps a prefix of the
/// records of each section, possibly empty or whole. The relays before the first record already
/// ran. No other effect of the turn ran.
pub(super) fn torn_sync<F: Finalizer>(
    outputs: &[SimOutput<F>],
    rate: f64,
    rng: &mut ChaCha8Rng,
) -> Option<Vec<SimOutput<F>>> {
    let mut sections: BTreeMap<View, usize> = BTreeMap::new();
    for output in outputs {
        if let Output::Record(record) = output {
            *sections.entry(record.view()).or_default() += 1;
        }
    }
    if sections.len() < 2 || !rng.random_bool(rate) {
        return None;
    }
    let mut left: BTreeMap<View, usize> = sections
        .into_iter()
        .map(|(view, len)| (view, rng.random_range(0..=len)))
        .collect();
    let mut kept = Vec::new();
    let mut before_records = true;
    for output in outputs {
        match output {
            Output::Relay { .. } if before_records => kept.push(output.clone()),
            Output::Record(record) => {
                before_records = false;
                let left = left.get_mut(&record.view()).expect("section is counted");
                if *left > 0 {
                    *left -= 1;
                    kept.push(output.clone());
                }
            }
            _ => {}
        }
    }
    Some(kept)
}

pub(super) type SignedEd = Signed<u_ed25519::Scheme>;
type SimState<F = Unsigned> =
    State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey, F>>, F>;
type SimFloor<F> = Floor<Sha256Digest, <F as Finalizer>::FloorAnchor<PublicKey, Sha256Digest>>;
/// A certificate and the candidate it finalizes.
type CertifiedCandidate<F> = (
    Candidate<Sha256Digest>,
    Finalization<Scheme<PublicKey, F>, Sha256Digest>,
);

/// Finalizer under simulation.
pub(super) trait SimFinalizer: Finalizer {
    /// Returns the schemes of all `n` participants and a verifier for their certificates.
    fn committee(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>);

    /// Returns the `Finalize` signature of `scheme` over `c`, or bytes that fail the check.
    fn finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        c: &Candidate<Sha256Digest>,
        valid: bool,
    ) -> Self::WireSignature;
}

impl SimFinalizer for Unsigned {
    fn committee(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = fixture(rng, n);
        (fx.schemes, fx.verifier)
    }

    fn finalize_sig(
        _scheme: &Scheme<PublicKey, Self>,
        _c: &Candidate<Sha256Digest>,
        _valid: bool,
    ) -> Signature {
        Signature
    }
}

impl SimFinalizer for SignedEd {
    fn committee(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = signed_ed25519_fixture(rng, SIM_NS, n);
        (fx.schemes, fx.verifier)
    }

    fn finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        c: &Candidate<Sha256Digest>,
        valid: bool,
    ) -> Self::WireSignature {
        if valid {
            return scheme.finalizer().sign(&c.id()).expect("participant signs");
        }
        let other = Candidate::new(
            c.round,
            c.parent_view,
            c.parent_id,
            Sha256Digest::from([0xEE; 32]),
        );
        scheme
            .finalizer()
            .sign(&other.id())
            .expect("participant signs")
    }
}

#[derive(Clone, Debug)]
enum WireMsg<F: Finalizer = Unsigned> {
    Single(Statement<Sha256Digest, F::WireSignature>),
    Batch(Batch<Sha256Digest, F::WireSignature>),
    Have(Round),
    Finalization(Finalization<Scheme<PublicKey, F>, Sha256Digest>),
}

#[derive(Clone, Debug)]
struct InFlight<F: Finalizer = Unsigned> {
    from: Participant,
    to: usize,
    msg: WireMsg<F>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertifyPolicy {
    AlwaysTrue,
    FalseOnView(View),
    NeverOnView(View),
    /// The application answers no `certify` above this view.
    NeverAbove(View),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ByzantinePolicy {
    Silent,
    EquivocatingAndChaos,
}

struct HonestNode<F: Finalizer> {
    id: Participant,
    scheme: Scheme<PublicKey, F>,
    elector: RoundRobinElector<Scheme<PublicKey, F>>,
    state: SimState<F>,
    online: bool,
    /// Every record the node journaled, also those pruned since.
    journal: Vec<Record<Sha256Digest, F::WireSignature, F::Certificate>>,
    /// The records that a restart replays: the journal without the sections below each
    /// `Pruned` view, as the actor prunes it.
    surviving: Vec<Record<Sha256Digest, F::WireSignature, F::Certificate>>,
    /// Peers this node sent a certificate to since its last periodic tick.
    answered: BTreeSet<Participant>,
    finalized: BTreeMap<View, Candidate<Sha256Digest>>,
    notarized: BTreeMap<View, BTreeSet<Id>>,
    /// Candidates of every `Fast` record the node journaled.
    fast: BTreeMap<View, BTreeSet<Id>>,
    nullified: BTreeSet<View>,
    /// Every activity the node reported in a completed turn.
    reports: Vec<Activity<Scheme<PublicKey, F>, Sha256Digest>>,
    blocked: BTreeMap<Participant, Vec<BlockReason>>,
    pending_propose: Option<Context<Sha256Digest, PublicKey>>,
    /// Pending `verify`: the view, the candidate, and the parent view and payload of its context.
    pending_verify: Option<(View, Id, (View, Sha256Digest))>,
    pending_certify: BTreeMap<(View, Sha256Digest), Round>,
}

impl<F: Finalizer> HonestNode<F> {
    fn new(
        id: Participant,
        epoch: Epoch,
        scheme: Scheme<PublicKey, F>,
        elector: RoundRobinElector<Scheme<PublicKey, F>>,
        floor: SimFloor<F>,
    ) -> Self {
        let state = State::with_floor(epoch, scheme.clone(), elector.clone(), floor);
        Self {
            id,
            scheme,
            elector,
            state,
            online: true,
            journal: Vec::new(),
            surviving: Vec::new(),
            answered: BTreeSet::new(),
            finalized: BTreeMap::new(),
            notarized: BTreeMap::new(),
            fast: BTreeMap::new(),
            nullified: BTreeSet::new(),
            reports: Vec::new(),
            blocked: BTreeMap::new(),
            pending_propose: None,
            pending_verify: None,
            pending_certify: BTreeMap::new(),
        }
    }

    /// Appends `rec` to the journal and to the surviving journal.
    fn journal_record(&mut self, rec: Record<Sha256Digest, F::WireSignature, F::Certificate>) {
        self.journal.push(rec.clone());
        self.surviving.push(rec);
    }

    fn restart_from_journal(
        &mut self,
        epoch: Epoch,
        configured_floor: SimFloor<F>,
    ) -> Vec<Output<PublicKey, Sha256Digest, F>> {
        let mut fresh = State::with_floor(
            epoch,
            self.scheme.clone(),
            self.elector.clone(),
            configured_floor,
        );
        for rec in &self.surviving {
            fresh
                .replay(rec.clone())
                .expect("honest journal must replay cleanly");
        }
        self.pending_propose = None;
        self.pending_verify = None;
        self.pending_certify.clear();
        self.answered.clear();
        let out = fresh.end_replay();
        self.state = fresh;
        out
    }
}

/// A block of the simulated application.
struct Block {
    /// Parent view and payload that the block commits to.
    parent: (View, Sha256Digest),
    /// Honest nodes that hold the block: its honest producer, the nodes that a test names with
    /// `publish`, and every node that fetched the block to accept `verify` or to answer
    /// `certify`. Only an online holder serves the block to another node.
    holders: BTreeSet<usize>,
}

struct Sim<F: SimFinalizer = Unsigned> {
    seed: u64,
    rng: ChaCha8Rng,
    epoch: Epoch,
    n: usize,
    f: usize,
    genesis: Candidate<Sha256Digest>,
    /// Indices `0..honest_count` are honest nodes. Remaining indices are Byzantine.
    honest_count: usize,
    nodes: Vec<HonestNode<F>>,
    /// Schemes of all participants, faulty ones included, and a verifier of their certificates.
    all_schemes: Vec<Scheme<PublicKey, F>>,
    verifier: Scheme<PublicKey, F>,
    pool: Vec<InFlight<F>>,
    known_candidates: BTreeMap<Id, Candidate<Sha256Digest>>,
    /// Blocks that some honest node holds, by payload commitment.
    blocks: BTreeMap<Sha256Digest, Block>,
    certify_policy: CertifyPolicy,
    byzantine_policy: ByzantinePolicy,
    drop_rate: f64,
    next_payload_nonce: u64,
    trace: Vec<String>,
    /// Picks torn syncs, apart from `rng`.
    tear_rng: ChaCha8Rng,
    /// Whether a turn may end in a torn sync and a restart (adversarial phases only).
    tear: bool,
    /// Number of torn syncs.
    torn_syncs: usize,
    /// Number of torn syncs of a turn with a `Fast` record.
    torn_syncs_with_fast: usize,
    /// Honest nodes that cast or replayed an own `Finalize` vote, by candidate. These votes
    /// are never pruned from this record.
    lockers: BTreeMap<(View, Id), BTreeSet<usize>>,
    /// Certificates that faulty nodes assembled and hold outside every honest journal
    /// (signed-finalize only).
    private_certs: Vec<CertifiedCandidate<F>>,
    /// Blocks of faulty senders for a `Finalize` signature that failed verification.
    invalid_signature_blocks: usize,
}

impl<F: SimFinalizer> Sim<F> {
    fn new(
        seed: u64,
        n: usize,
        num_byzantine: usize,
        certify_policy: CertifyPolicy,
        byzantine_policy: ByzantinePolicy,
    ) -> Self {
        Self::with_elector(
            seed,
            n,
            num_byzantine,
            certify_policy,
            byzantine_policy,
            RoundRobin::default(),
        )
    }

    /// Creates a simulation whose nodes elect leaders with `elector`.
    fn with_elector(
        seed: u64,
        n: usize,
        num_byzantine: usize,
        certify_policy: CertifyPolicy,
        byzantine_policy: ByzantinePolicy,
        elector: RoundRobin<Sha256>,
    ) -> Self {
        let f = N3f1::max_faults(n) as usize;
        assert!(
            num_byzantine <= f,
            "byzantine count exceeds N3f1 fault bound"
        );
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let epoch = Epoch::new(0);
        let (schemes, verifier) = F::committee(&mut rng, n as u32);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let honest_count = n - num_byzantine;

        let mut known_candidates = BTreeMap::new();
        known_candidates.insert(genesis.id(), genesis.clone());

        let mut nodes = Vec::with_capacity(honest_count);
        for (i, scheme) in schemes.iter().enumerate().take(honest_count) {
            let scheme = scheme.clone();
            let elector = elector.clone().build(scheme.participants());
            nodes.push(HonestNode::new(
                Participant::from_usize(i),
                epoch,
                scheme,
                elector,
                Floor::Genesis(genesis.payload),
            ));
        }

        let mut sim = Self {
            seed,
            rng,
            epoch,
            n,
            f,
            genesis,
            honest_count,
            nodes,
            all_schemes: schemes,
            verifier,
            pool: Vec::new(),
            known_candidates,
            blocks: BTreeMap::new(),
            certify_policy,
            byzantine_policy,
            drop_rate: 0.0,
            next_payload_nonce: 1,
            trace: Vec::new(),
            tear_rng: ChaCha8Rng::seed_from_u64(seed ^ TORN_SYNC_SEED),
            tear: false,
            torn_syncs: 0,
            torn_syncs_with_fast: 0,
            lockers: BTreeMap::new(),
            private_certs: Vec::new(),
            invalid_signature_blocks: 0,
        };

        for i in 0..honest_count {
            let out = sim.nodes[i].state.end_replay();
            sim.process_outputs_inner(i, out, true);
        }
        sim.check_invariants();
        sim
    }

    const fn is_honest(&self, p: Participant) -> bool {
        (p.get() as usize) < self.honest_count
    }

    fn online_honest_indices(&self) -> Vec<usize> {
        (0..self.honest_count)
            .filter(|&i| self.nodes[i].online)
            .collect()
    }

    fn next_digest(&mut self) -> Sha256Digest {
        let mut buf = [0u8; 32];
        buf[..8].copy_from_slice(&self.next_payload_nonce.to_be_bytes());
        buf[8..16].copy_from_slice(&self.seed.to_be_bytes());
        self.next_payload_nonce += 1;
        Sha256Digest::from(buf)
    }

    fn log(&mut self, msg: String) {
        if self.trace.len() < 500 {
            self.trace.push(msg);
        }
    }

    fn fail(&self, reason: &str) -> ! {
        let mut dump = format!(
            "SIMULATION FAILURE (seed={}, n={}, f={}, honest={}): {}\n--- TRACE ---\n",
            self.seed, self.n, self.f, self.honest_count, reason
        );
        for line in &self.trace {
            dump.push_str(line);
            dump.push('\n');
        }
        dump.push_str("--- NODE STATES ---\n");
        for node in &self.nodes {
            dump.push_str(&format!(
                "node {} (online={}): cv={}, highest_fin=v{}, finalized={:?}, blocked={:?}\n",
                node.id,
                node.online,
                node.state.current_view(),
                node.state.highest_finalized().view(),
                node.finalized.keys().collect::<Vec<_>>(),
                node.blocked,
            ));
        }
        panic!("{}", dump);
    }

    fn enqueue(&mut self, from: Participant, to: usize, msg: WireMsg<F>) {
        if !self.nodes[to].online {
            return;
        }
        if self.drop_rate > 0.0 && self.rng.random_bool(self.drop_rate) {
            return;
        }
        self.pool.push(InFlight { from, to, msg });
    }

    fn process_outputs(&mut self, idx: usize, outputs: Vec<Output<PublicKey, Sha256Digest, F>>) {
        if self.tear
            && let Some(kept) = torn_sync(&outputs, TORN_SYNC_RATE, &mut self.tear_rng)
        {
            // The node crashes during the sync of this turn and restarts. The checks of a
            // completed turn do not run for the crashed one.
            self.torn_syncs += 1;
            self.torn_syncs_with_fast += usize::from(
                outputs
                    .iter()
                    .any(|o| matches!(o, Output::Record(Record::Fast { .. }))),
            );
            let finalized = outputs
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Finalized { .. })));
            self.log(format!(
                "node {idx} torn sync (Finalized record in the turn: {finalized})"
            ));
            self.apply_outputs(idx, kept, false);
            let out = self.nodes[idx]
                .restart_from_journal(self.epoch, Floor::Genesis(self.genesis.payload));
            self.process_outputs_inner(idx, out, true);
            return;
        }
        self.process_outputs_inner(idx, outputs, false);
    }

    /// Applies the outputs of one completed turn at `idx` and checks the floors.
    fn process_outputs_inner(
        &mut self,
        idx: usize,
        outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
        allow_journaled_finalization: bool,
    ) {
        self.apply_outputs(idx, outputs, allow_journaled_finalization);
        self.check_floor_recorded();
    }

    /// Applies the outputs of one turn at `idx`: journals its records and queues its messages.
    fn apply_outputs(
        &mut self,
        idx: usize,
        outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
        allow_journaled_finalization: bool,
    ) {
        let reports = outputs.iter().filter_map(|o| match o {
            Output::Report(act) => Some(act.clone()),
            _ => None,
        });
        self.nodes[idx].reports.extend(reports);
        let from = Participant::from_usize(idx);
        let mut recorded_votes: Vec<Vote<Sha256Digest, F::WireSignature>> = Vec::new();
        let mut recorded_notarized = BTreeSet::new();
        let mut recorded_nullified = BTreeSet::new();
        let mut recorded_finalized = BTreeSet::new();

        for output in outputs {
            match output {
                Output::Record(rec) => {
                    match &rec {
                        Record::Vote(v) => {
                            if let Some(c) = v.candidate() {
                                self.known_candidates.insert(c.id(), c.clone());
                            }
                            if let Vote::Finalize(c, _) = v {
                                self.lockers
                                    .entry((c.view(), c.id()))
                                    .or_default()
                                    .insert(idx);
                            }
                            recorded_votes.push(v.clone());
                        }
                        Record::Echo { candidate, .. } => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            recorded_votes.push(Vote::Echo(candidate.clone()));
                        }
                        Record::Notarized { candidate, .. } => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            recorded_notarized.insert(candidate.view());
                            self.nodes[idx]
                                .notarized
                                .entry(candidate.view())
                                .or_default()
                                .insert(candidate.id());
                        }
                        Record::Nullified { round, .. } => {
                            recorded_nullified.insert(round.view());
                            self.nodes[idx].nullified.insert(round.view());
                        }
                        Record::Finalized { candidate, signers } => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            recorded_finalized.insert(candidate.view());
                            // Under Signed, the record carries a certificate that verifies for
                            // the exact candidate. The verifier takes the parent id from the
                            // certificate, so the record must name the same one.
                            if F::TRANSFER.finalizations()
                                && !(matches!(
                                    signers,
                                    Certificate::Finalization { parent_id, .. }
                                        if *parent_id == candidate.parent_id
                                ) && self.verifier.verify_certificate(
                                    &mut test_rng(),
                                    Subject::Finalize {
                                        proposal: &candidate.proposal(),
                                    },
                                    signers,
                                    &Sequential,
                                ))
                            {
                                self.fail(&format!(
                                    "node {} journaled v{} without a certificate for it",
                                    idx,
                                    candidate.view()
                                ));
                            }
                            if let Some(prev) = self.nodes[idx]
                                .finalized
                                .insert(candidate.view(), candidate.clone())
                                && prev != *candidate
                            {
                                self.fail(&format!(
                                    "node {} finalized two candidates in view {}",
                                    idx,
                                    candidate.view()
                                ));
                            }
                        }
                        Record::Certified { .. } => {}
                        Record::Fast { candidate, .. } => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            self.nodes[idx]
                                .fast
                                .entry(candidate.view())
                                .or_default()
                                .insert(candidate.id());
                        }
                        Record::Floor(candidate) => {
                            if F::TRANSFER.finalizations() {
                                self.fail(&format!(
                                    "node {} journaled a Floor record under signed finalize",
                                    idx
                                ));
                            }
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            recorded_finalized.insert(candidate.view());
                        }
                    }
                    self.nodes[idx].journal_record(rec);
                }
                Output::Broadcast(vote) => {
                    if !recorded_votes.contains(&vote) {
                        self.fail(&format!(
                            "node {} broadcast {:?} without preceding Record",
                            idx, vote
                        ));
                    }
                    if let Some(c) = vote.candidate() {
                        self.known_candidates.insert(c.id(), c.clone());
                    }
                    let stmt = Statement::from(vote);
                    for to in 0..self.honest_count {
                        if to != idx {
                            self.enqueue(from, to, WireMsg::Single(stmt.clone()));
                        }
                    }
                }
                Output::BroadcastFinalized(c) => {
                    if !recorded_finalized.contains(&c.view()) {
                        self.fail(&format!(
                            "node {} broadcast Finalized(v{}) without preceding Record::Finalized",
                            idx,
                            c.view()
                        ));
                    }
                    self.known_candidates.insert(c.id(), c.clone());
                    let stmt = Statement::Finalized(c);
                    for to in 0..self.honest_count {
                        if to != idx {
                            self.enqueue(from, to, WireMsg::Single(stmt.clone()));
                        }
                    }
                }
                Output::BroadcastHave(round) => {
                    // A Have marks a periodic tick, after which the node may answer each peer once.
                    self.nodes[idx].answered.clear();
                    for to in 0..self.honest_count {
                        if to != idx {
                            self.enqueue(from, to, WireMsg::Have(round));
                        }
                    }
                }
                Output::SendFinalization { to, finalization } => {
                    if !self.nodes[idx].answered.insert(to) {
                        self.fail(&format!(
                            "node {} sent a second certificate to {} in one tick",
                            idx, to
                        ));
                    }
                    let to = to.get() as usize;
                    if to < self.honest_count {
                        self.enqueue(from, to, WireMsg::Finalization(finalization));
                    }
                }
                Output::BroadcastBatch(batch) => {
                    for stmt in batch.statements() {
                        match stmt {
                            Statement::Notarize(c)
                            | Statement::Echo(c)
                            | Statement::Notarized(c)
                            | Statement::Finalize(c, _)
                            | Statement::Finalized(c) => {
                                self.known_candidates.insert(c.id(), c.clone());
                            }
                            _ => {}
                        }
                    }
                    for to in 0..self.honest_count {
                        if to != idx {
                            self.enqueue(from, to, WireMsg::Batch(batch.clone()));
                        }
                    }
                }
                // The producer holds the block from the moment it returned the payload.
                Output::Relay { .. } => {}
                Output::Propose(ctx) => {
                    self.nodes[idx].pending_propose = Some(ctx);
                }
                Output::Verify {
                    context,
                    candidate_id,
                    ..
                } => {
                    self.nodes[idx].pending_verify =
                        Some((context.round.view(), candidate_id, context.parent));
                }
                Output::Certify { round, payload } => {
                    // The actor skips a request at or below the floor when it dispatches it.
                    if round.view() > self.nodes[idx].state.highest_finalized().view() {
                        self.nodes[idx]
                            .pending_certify
                            .insert((round.view(), payload), round);
                    }
                }
                Output::Entered { view, leader } => {
                    self.nodes[idx].pending_propose = None;
                    self.nodes[idx].pending_verify = None;
                    self.log(format!(
                        "node {} entered v{} (leader {})",
                        idx, view, leader
                    ));
                }
                Output::Report(act) => match act {
                    Activity::Notarization(n) => {
                        let in_journal = allow_journaled_finalization
                            && self.nodes[idx].surviving.iter().any(|r| {
                                matches!(r, Record::Notarized { candidate, .. } if candidate.view() == n.view())
                            });
                        if !recorded_notarized.contains(&n.view()) && !in_journal {
                            self.fail("Notarization reported without preceding Record::Notarized");
                        }
                    }
                    Activity::Nullification(n) => {
                        let in_journal = allow_journaled_finalization
                            && self.nodes[idx].surviving.iter().any(|r| {
                                matches!(r, Record::Nullified { round, .. } if round.view() == n.view())
                            });
                        if !recorded_nullified.contains(&n.view()) && !in_journal {
                            self.fail("Nullification reported without preceding Record::Nullified");
                        }
                    }
                    Activity::Finalization(f) => {
                        let in_journal = allow_journaled_finalization
                            && self.nodes[idx].surviving.iter().any(|r| {
                                matches!(r, Record::Finalized { candidate, .. } if candidate.view() == f.view())
                            });
                        if !recorded_finalized.contains(&f.view()) && !in_journal {
                            self.fail("Finalization reported without preceding Record::Finalized");
                        }
                        self.log(format!("node {} FINALIZED v{}", idx, f.view()));
                    }
                    _ => {}
                },
                Output::Block { sender, reason } => {
                    if reason == BlockReason::InvalidSignature {
                        self.invalid_signature_blocks += 1;
                    }
                    self.nodes[idx]
                        .blocked
                        .entry(sender)
                        .or_default()
                        .push(reason);
                    self.log(format!("node {} blocked {} ({:?})", idx, sender, reason));
                }
                Output::Pruned(v) => {
                    let in_journal = allow_journaled_finalization
                        && self.nodes[idx].surviving.iter().any(|r| match r {
                            Record::Finalized { candidate, .. } | Record::Floor(candidate) => {
                                candidate.view() == v
                            }
                            _ => false,
                        });
                    if !recorded_finalized.contains(&v) && !in_journal {
                        self.fail("Pruned emitted without preceding Record::Finalized");
                    }
                    let node = &mut self.nodes[idx];
                    node.surviving.retain(|r| r.view() >= v);
                    node.pending_certify.retain(|(cv, _), _| *cv > v);
                }
            }
        }
    }

    /// Records that honest nodes `holders` hold the block `payload` with parent `parent`. A
    /// payload commits to its parent, so every record of one payload must name the same parent.
    fn add_block(
        &mut self,
        payload: Sha256Digest,
        parent: (View, Sha256Digest),
        holders: impl IntoIterator<Item = usize>,
    ) {
        let block = self.blocks.entry(payload).or_insert_with(|| Block {
            parent,
            holders: BTreeSet::new(),
        });
        assert_eq!(block.parent, parent, "payload commits to one parent");
        block.holders.extend(holders);
    }

    /// Returns the parent view and payload that candidate `c` names.
    fn named_parent(&self, c: &Candidate<Sha256Digest>) -> (View, Sha256Digest) {
        let Some(parent) = self.known_candidates.get(&c.parent_id) else {
            self.fail(&format!("parent of v{} candidate is unknown", c.view()));
        };
        (c.parent_view, parent.payload)
    }

    /// Application model for `propose` at `idx`: the application builds the block `payload` on
    /// the parent of `ctx` and keeps it, then returns the payload to the node.
    fn propose(
        &mut self,
        idx: usize,
        ctx: &Context<Sha256Digest, PublicKey>,
        payload: Sha256Digest,
    ) -> Vec<SimOutput<F>> {
        self.add_block(payload, ctx.parent, [idx]);
        self.nodes[idx]
            .state
            .proposed(ctx.round.view(), Some(payload))
    }

    /// Records that honest nodes `holders` hold the block of `c`, built on the parent that `c`
    /// names: the recipients of a faulty leader's published block, or the nodes whose fixture
    /// records say that they certified it. A faulty candidate whose block is not published has
    /// no holder, so no node can fetch it.
    fn publish(&mut self, c: &Candidate<Sha256Digest>, holders: impl IntoIterator<Item = usize>) {
        let parent = self.named_parent(c);
        self.add_block(c.payload, parent, holders);
    }

    /// Returns whether `idx` holds the block `payload` or can fetch it from an online holder.
    fn block_available(&self, idx: usize, payload: &Sha256Digest) -> bool {
        self.blocks.get(payload).is_some_and(|block| {
            block
                .holders
                .iter()
                .any(|&h| h == idx || self.nodes[h].online)
        })
    }

    /// Returns the blocks that the application at `idx` fetches by commitment for the block
    /// `payload`: that block, the blocks of its ancestors above `idx`'s highest finalized
    /// view, found through the parent that each block commits to, and the block of that
    /// finalized candidate unless it is genesis. A node can hold its floor without the block: a
    /// pure node adopts it from statements, and a signed node installs a handed-over
    /// certificate. Returns `None` unless each of these blocks is available and the links end
    /// exactly at that finalized candidate.
    fn fetch_set(&self, idx: usize, payload: Sha256Digest) -> Option<Vec<Sha256Digest>> {
        let floor = self.nodes[idx].state.highest_finalized();
        let mut payloads = vec![payload];
        let (mut pv, mut pp) = self.blocks.get(&payload)?.parent;
        while pv > floor.view() {
            let parent = self.blocks.get(&pp)?.parent;
            if parent.0 >= pv {
                return None;
            }
            payloads.push(pp);
            (pv, pp) = parent;
        }
        if pv != floor.view() || pp != floor.payload {
            return None;
        }
        if !floor.view().is_zero() {
            payloads.push(pp);
        }
        payloads
            .iter()
            .all(|p| self.block_available(idx, p))
            .then_some(payloads)
    }

    /// Application model for `verify` at `idx` of the known candidate `candidate_id` with the
    /// context parent `parent`. The application fetches the candidate's block and rejects it
    /// when the block commits to another parent. Otherwise it fetches the blocks of the
    /// ancestry as for `certify` and accepts. Returns `None` while a block it needs is
    /// unavailable. Notarization reports at `idx` play no part.
    fn verify_answer(
        &self,
        idx: usize,
        candidate_id: &Id,
        parent: (View, Sha256Digest),
    ) -> Option<bool> {
        let payload = self.known_candidates.get(candidate_id)?.payload;
        if !self.block_available(idx, &payload) {
            return None;
        }
        if self.blocks[&payload].parent != parent {
            return Some(false);
        }
        self.fetch_set(idx, payload).map(|_| true)
    }

    /// Returns whether `verify` at `idx` accepts the known candidate `candidate_id` with the
    /// parent that the candidate names.
    fn has_ancestry_for_app(&self, idx: usize, candidate_id: &Id) -> bool {
        let Some(c) = self.known_candidates.get(candidate_id) else {
            return false;
        };
        let Some(parent) = self.known_candidates.get(&c.parent_id) else {
            return false;
        };
        self.verify_answer(idx, candidate_id, (c.parent_view, parent.payload)) == Some(true)
    }

    /// Completes the application's fetch for an accepting `verify` at `idx` before its answer:
    /// when `verify_answer` accepts, `idx` keeps the blocks and this returns true.
    fn fetch_for_verify(
        &mut self,
        idx: usize,
        candidate_id: &Id,
        parent: (View, Sha256Digest),
    ) -> bool {
        if self.verify_answer(idx, candidate_id, parent) != Some(true) {
            return false;
        }
        let payload = self.known_candidates[candidate_id].payload;
        let payloads = self.fetch_set(idx, payload).expect("verify accepts");
        self.keep_blocks(idx, payloads);
        true
    }

    /// Records that `idx` fetched and keeps the blocks in `payloads`.
    fn keep_blocks(&mut self, idx: usize, payloads: Vec<Sha256Digest>) {
        for payload in payloads {
            self.blocks
                .get_mut(&payload)
                .expect("fetched block exists")
                .holders
                .insert(idx);
        }
    }

    /// Application model for `certify` at `idx` of the block `payload`: the application
    /// fetches the blocks that `fetch_set` names.
    fn can_certify_payload(&self, idx: usize, payload: Sha256Digest) -> bool {
        self.fetch_set(idx, payload).is_some()
    }

    /// Completes the application's fetch for `certify` at `idx` of the block `payload` before
    /// its answer: when the blocks are available, `idx` keeps them and this returns true.
    fn fetch_for_certify(&mut self, idx: usize, payload: Sha256Digest) -> bool {
        let Some(payloads) = self.fetch_set(idx, payload) else {
            return false;
        };
        self.keep_blocks(idx, payloads);
        true
    }

    /// Checks that the surviving journal of each honest node holds the record of its floor
    /// above genesis. Under the signed-finalize variant, that record is a `Finalized` record,
    /// whose certificate was checked when it was journaled.
    fn check_floor_recorded(&self) {
        for node in &self.nodes {
            let floor = node.state.highest_finalized();
            if floor.view().is_zero() {
                continue;
            }
            let ok = node.surviving.iter().any(|r| match r {
                Record::Finalized { candidate, .. } => candidate == floor,
                Record::Floor(candidate) => !F::TRANSFER.finalizations() && candidate == floor,
                _ => false,
            });
            if !ok {
                self.fail(&format!(
                    "node {} holds floor v{} without its record in the surviving journal",
                    node.id,
                    floor.view()
                ));
            }
        }
    }

    fn check_invariants(&self) {
        self.check_floor_recorded();

        // 1. No honest node ever blocks another honest node.
        for node in &self.nodes {
            for (&sender, reasons) in &node.blocked {
                if self.is_honest(sender) {
                    self.fail(&format!(
                        "honest node {} blocked honest node {} for {:?}",
                        node.id, sender, reasons
                    ));
                }
            }
        }

        // 2. Collect all finalized candidates across honest nodes.
        let mut all_finalized: BTreeMap<View, Candidate<Sha256Digest>> = BTreeMap::new();
        for node in &self.nodes {
            for (&v, c) in &node.finalized {
                if let Some(existing) = all_finalized.get(&v) {
                    if existing != c {
                        self.fail(&format!(
                            "AGREEMENT VIOLATION in view {}: {:?} vs {:?}",
                            v, existing, c
                        ));
                    }
                } else {
                    all_finalized.insert(v, c.clone());
                }
            }
        }

        // 3. Agreement: all finalized candidates lie on one parent_id chain.
        let fin_list: Vec<_> = all_finalized.values().collect();
        for pair in fin_list.windows(2) {
            let (lower, higher) = (pair[0], pair[1]);
            if !self.are_comparable(lower, higher) {
                self.fail(&format!(
                    "CHAIN SAFETY VIOLATION: finalized v{} ({}) is not an ancestor of finalized v{} ({})",
                    lower.view(),
                    lower.id(),
                    higher.view(),
                    higher.id()
                ));
            }
        }

        // 4. Locks: a candidate c with Q - f honest Finalize(c) votes can reach a quorum with
        //    the votes of f faulty nodes, also privately. No honest node nullifies its view,
        //    notarizes another candidate there, or latches another candidate as fast there, and
        //    c lies on one chain with every honest decision. Under the signed-finalize variant,
        //    the same holds for each certificate that faulty nodes hold privately, and each of
        //    them verifies.
        let min_honest_lockers = self.nodes[0].state.quorum().saturating_sub(self.f);
        let mut locked: Vec<&Candidate<Sha256Digest>> = self
            .lockers
            .iter()
            .filter(|(_, nodes)| nodes.len() >= min_honest_lockers)
            .map(|((_, id), _)| &self.known_candidates[id])
            .collect();
        for (c, fin) in &self.private_certs {
            if !fin.verify(&mut test_rng(), &self.verifier, &Sequential) {
                self.fail(&format!(
                    "private certificate of v{} does not verify",
                    c.view()
                ));
            }
            locked.push(c);
        }
        for c in locked {
            let v = c.view();
            let id = c.id();
            for node in &self.nodes {
                if node
                    .fast
                    .get(&v)
                    .is_some_and(|ids| ids.iter().any(|other| *other != id))
                {
                    self.fail(&format!(
                        "VIEW SAFETY VIOLATION in v{v}: node {} latched fast beside locked {id}",
                        node.id
                    ));
                }
                if node.nullified.contains(&v) || node.state.is_nullified(v) {
                    self.fail(&format!(
                        "VIEW SAFETY VIOLATION in v{}: node {} nullified a locked view",
                        v, node.id
                    ));
                }
                if let Some(ids) = node.notarized.get(&v) {
                    for other in ids {
                        if *other != id {
                            self.fail(&format!(
                                "VIEW SAFETY VIOLATION in v{}: node {} notarized {} != locked {}",
                                v, node.id, other, id
                            ));
                        }
                    }
                }
                for cand in node.state.notarized_candidates(v) {
                    if cand.id() != id {
                        self.fail(&format!(
                            "VIEW SAFETY VIOLATION in v{}: live notarized {} != locked {}",
                            v,
                            cand.id(),
                            id
                        ));
                    }
                }
            }
            // Rule 3 puts the decisions on one chain, so the nearest ones on each side suffice.
            let above = all_finalized.range(v..).next().map(|(_, c)| c);
            let below = all_finalized.range(..v).next_back().map(|(_, c)| c);
            for fin_c in above.into_iter().chain(below) {
                if !self.are_comparable(c, fin_c) {
                    self.fail(&format!(
                        "LOCK SAFETY VIOLATION: locked v{} ({}) conflicts with finalized v{} ({})",
                        v,
                        id,
                        fin_c.view(),
                        fin_c.id()
                    ));
                }
            }
        }
    }

    /// Returns whether one of `a` and `b` is the other or an ancestor of it by parent ids.
    fn are_comparable(&self, a: &Candidate<Sha256Digest>, b: &Candidate<Sha256Digest>) -> bool {
        let (lower, higher) = if a.view() <= b.view() { (a, b) } else { (b, a) };
        let mut cur = higher.clone();
        while cur.view() > lower.view() {
            if cur.parent_view == lower.view() {
                return cur.parent_id == lower.id();
            }
            let Some(parent) = self.known_candidates.get(&cur.parent_id) else {
                return false;
            };
            if parent.view() != cur.parent_view || parent.view() >= cur.view() {
                return false;
            }
            cur = parent.clone();
        }
        cur == *lower
    }

    /// Checks quorum-fact agreement across online honest nodes: for every view `v >= z` (where `z` is the
    /// highest finalized view across online honest nodes), notarized and nullified facts match.
    fn check_e1(&self) {
        let active = self.online_honest_indices();
        let z = active
            .iter()
            .map(|&i| self.nodes[i].state.highest_finalized().view())
            .max()
            .unwrap_or(View::zero());
        let max_cv = active
            .iter()
            .map(|&i| self.nodes[i].state.current_view())
            .max()
            .unwrap_or(View::new(1));

        for v_num in z.get()..max_cv.get() {
            let v = View::new(v_num);
            if v.is_zero() {
                continue;
            }
            let any_null = active.iter().any(|&i| self.nodes[i].state.is_nullified(v));
            if any_null {
                for &i in &active {
                    if !self.nodes[i].state.is_nullified(v) {
                        self.fail(&format!(
                            "E1 VIOLATION: node {} missing nullified(v{}) (z=v{})",
                            i, v, z
                        ));
                    }
                }
            }
            let mut all_notarized: BTreeSet<Id> = BTreeSet::new();
            for &i in &active {
                for c in self.nodes[i].state.notarized_candidates(v) {
                    all_notarized.insert(c.id());
                }
            }
            for id in all_notarized {
                for &i in &active {
                    let ok = self.nodes[i].state.is_notarized(v, &id)
                        || (v == z && self.nodes[i].state.is_finalized(v, &id));
                    if !ok {
                        self.fail(&format!(
                            "E1 VIOLATION: node {} missing notarized(v{}, {}) (z=v{})",
                            i, v, id, z
                        ));
                    }
                }
            }
        }
    }

    fn inject_byzantine_step(&mut self) {
        if self.byzantine_policy == ByzantinePolicy::Silent || self.honest_count == self.n {
            return;
        }
        let byz_idx = self.rng.random_range(self.honest_count..self.n);
        let byz = Participant::from_usize(byz_idx);
        let max_cv = self
            .nodes
            .iter()
            .map(|n| n.state.current_view().get())
            .max()
            .unwrap_or(1);

        match self.rng.random_range(0..7u8) {
            0 => {
                // Equivocating proposal to different honest peers, each published to its
                // recipient. No other faulty candidate is published.
                let round = Round::new(self.epoch, View::new(max_cv));
                for to in 0..self.honest_count {
                    let payload = self.next_digest();
                    let c = Candidate::new(round, View::zero(), self.genesis.id(), payload);
                    self.known_candidates.insert(c.id(), c.clone());
                    self.publish(&c, [to]);
                    self.enqueue(byz, to, WireMsg::Single(Statement::Notarize(c)));
                }
            }
            1 => {
                // Nullify + Finalize for same view.
                let round = Round::new(self.epoch, View::new(max_cv));
                let payload = self.next_digest();
                let c = Candidate::new(round, View::zero(), self.genesis.id(), payload);
                self.known_candidates.insert(c.id(), c.clone());
                let to = self.rng.random_range(0..self.honest_count);
                let sig = F::finalize_sig(&self.all_schemes[byz_idx], &c, true);
                self.enqueue(byz, to, WireMsg::Single(Statement::Nullify(round)));
                self.enqueue(byz, to, WireMsg::Single(Statement::Finalize(c, sig)));
            }
            2 => {
                // Unknown candidate Echo/Notarized/Finalize.
                let round = Round::new(self.epoch, View::new(max_cv));
                let payload = self.next_digest();
                let c = Candidate::new(round, View::new(max_cv), Id::ZERO, payload);
                let to = self.rng.random_range(0..self.honest_count);
                let stmt = match self.rng.random_range(0..3u8) {
                    0 => Statement::Echo(c),
                    1 => Statement::Notarized(c),
                    _ => Statement::Finalize(
                        c.clone(),
                        F::finalize_sig(&self.all_schemes[byz_idx], &c, false),
                    ),
                };
                self.enqueue(byz, to, WireMsg::Single(stmt));
            }
            3 => {
                // Far-future view spam (tests K = 16 budget).
                let future_v = View::new(max_cv + self.rng.random_range(1..60));
                let to = self.rng.random_range(0..self.honest_count);
                self.enqueue(
                    byz,
                    to,
                    WireMsg::Single(Statement::Nullified(Round::new(self.epoch, future_v))),
                );
                // Under the signed-finalize variant, also claim to hold nothing so every honest
                // holder answers, at most once for each of its ticks.
                if F::TRANSFER.finalizations() {
                    for to in 0..self.honest_count {
                        self.enqueue(byz, to, WireMsg::Have(Round::new(self.epoch, View::zero())));
                    }
                }
            }
            4 => {
                // Junk Finalized statement.
                let future_v = View::new(max_cv + self.rng.random_range(1..10));
                let payload = self.next_digest();
                let c = Candidate::new(
                    Round::new(self.epoch, future_v),
                    View::zero(),
                    Id::ZERO,
                    payload,
                );
                let to = self.rng.random_range(0..self.honest_count);
                // Under the signed-finalize variant, also hand over a receipt in place of a
                // certificate, which blocks the sender without a verification.
                if F::TRANSFER.finalizations() {
                    let receipt = self
                        .verifier
                        .receipt((0..self.nodes[0].state.quorum()).map(Participant::from_usize))
                        .expect("quorum of distinct signers");
                    let finalization = Finalization {
                        proposal: c.proposal(),
                        certificate: receipt,
                    };
                    self.enqueue(byz, to, WireMsg::Finalization(finalization));
                }
                self.enqueue(byz, to, WireMsg::Single(Statement::Finalized(c)));
            }
            5 => {
                // Split Nullify/Nullified.
                let round = Round::new(self.epoch, View::new(max_cv));
                let to = self.rng.random_range(0..self.honest_count);
                let stmt = if self.rng.random_bool(0.5) {
                    Statement::Nullify(round)
                } else {
                    Statement::Nullified(round)
                };
                self.enqueue(byz, to, WireMsg::Single(stmt));
            }
            _ => {
                // Coordinated Byzantine support (Notarized, Finalize, or Finalized) for a real
                // known candidate across all Byzantine senders.
                let target_lo = max_cv.saturating_sub(2).max(1);
                let real_cands: Vec<Candidate<Sha256Digest>> = self
                    .known_candidates
                    .values()
                    .filter(|c| c.view().get() >= target_lo && c.view().get() <= max_cv + 1)
                    .cloned()
                    .collect();
                if let Some(c) = real_cands
                    .get(self.rng.random_range(0..real_cands.len().max(1)))
                    .cloned()
                {
                    let kind = self.rng.random_range(0..3u8);
                    for bz_idx in self.honest_count..self.n {
                        let from = Participant::from_usize(bz_idx);
                        for to in 0..self.honest_count {
                            if self.rng.random_bool(0.75) {
                                let stmt = match kind {
                                    0 => Statement::Notarized(c.clone()),
                                    1 => {
                                        // Under the signed-finalize variant, the signature can
                                        // fail verification.
                                        let valid = !F::TRANSFER.finalizations()
                                            || self.rng.random_bool(0.5);
                                        Statement::Finalize(
                                            c.clone(),
                                            F::finalize_sig(&self.all_schemes[bz_idx], &c, valid),
                                        )
                                    }
                                    _ => Statement::Finalized(c.clone()),
                                };
                                self.enqueue(from, to, WireMsg::Single(stmt));
                            }
                        }
                    }
                }
            }
        }
    }

    fn deliver(&mut self, msg: InFlight<F>) {
        if !self.nodes[msg.to].online || self.nodes[msg.to].blocked.contains_key(&msg.from) {
            return;
        }
        let out = match msg.msg {
            WireMsg::Single(s) => self.nodes[msg.to].state.statement(msg.from, s),
            WireMsg::Batch(b) => self.nodes[msg.to].state.batch(msg.from, b),
            WireMsg::Have(r) => self.nodes[msg.to].state.have(msg.from, r),
            WireMsg::Finalization(f) => self.nodes[msg.to].state.finalization(msg.from, f),
        };
        self.process_outputs(msg.to, out);
        self.check_invariants();
    }

    fn deliver_random_message(&mut self) -> bool {
        if self.pool.is_empty() {
            return false;
        }
        let pos = self.rng.random_range(0..self.pool.len());
        let msg = self.pool.swap_remove(pos);
        self.deliver(msg);
        true
    }

    /// Delivers the pooled messages that `select` accepts, including messages that their
    /// delivery produces, until none remain. The other messages stay pooled.
    fn deliver_selected(&mut self, select: impl Fn(&InFlight<F>) -> bool) {
        while let Some(pos) = self.pool.iter().position(&select) {
            let msg = self.pool.remove(pos);
            self.deliver(msg);
        }
    }

    /// Answers the pending `verify` and `certify` requests of node `idx` that its application
    /// can answer, including requests that those answers produce, until none remain. It answers
    /// `certify` with `true`, so it runs only under `CertifyPolicy::AlwaysTrue`.
    fn answer_node(&mut self, idx: usize) {
        assert!(matches!(self.certify_policy, CertifyPolicy::AlwaysTrue));
        loop {
            if let Some((view, id, parent)) = self.nodes[idx].pending_verify
                && self.verify_answer(idx, &id, parent).is_some()
            {
                self.nodes[idx].pending_verify = None;
                let ok = self.fetch_for_verify(idx, &id, parent);
                let out = self.nodes[idx].state.verified(view, id, ok);
                self.process_outputs(idx, out);
                continue;
            }
            let ready = self.nodes[idx]
                .pending_certify
                .keys()
                .copied()
                .find(|&(_, payload)| self.can_certify_payload(idx, payload));
            let Some(key) = ready else {
                break;
            };
            let round = self.nodes[idx]
                .pending_certify
                .remove(&key)
                .expect("pending");
            assert!(self.fetch_for_certify(idx, key.1));
            let out = self.nodes[idx].state.certified(round, key.1, true);
            self.process_outputs(idx, out);
        }
        self.check_invariants();
    }

    /// Answers the pending `propose` request of node `idx` and returns its candidate.
    fn propose_at(&mut self, idx: usize) -> Candidate<Sha256Digest> {
        let ctx = self.nodes[idx]
            .pending_propose
            .take()
            .unwrap_or_else(|| self.fail(&format!("node {idx} has no pending propose")));
        let payload = self.next_digest();
        let out = self.propose(idx, &ctx, payload);
        let candidate = out
            .iter()
            .find_map(|o| match o {
                Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                _ => None,
            })
            .unwrap_or_else(|| self.fail(&format!("node {idx} cast no proposal")));
        self.process_outputs(idx, out);
        self.check_invariants();
        candidate
    }

    /// Returns whether the application answers `certify` in view `v` under the certify policy.
    const fn certify_answers(&self, v: View) -> bool {
        match self.certify_policy {
            CertifyPolicy::NeverOnView(bad) => v.get() != bad.get(),
            CertifyPolicy::NeverAbove(last) => v.get() <= last.get(),
            CertifyPolicy::AlwaysTrue | CertifyPolicy::FalseOnView(_) => true,
        }
    }

    fn answer_one_app_call(&mut self) -> bool {
        let mut candidates: Vec<(usize, u8)> = Vec::new();
        for (i, node) in self.nodes.iter().enumerate() {
            if !node.online {
                continue;
            }
            if node.pending_propose.is_some() {
                candidates.push((i, 0));
            }
            if let Some((_, cand_id, parent)) = node.pending_verify
                && self.verify_answer(i, &cand_id, parent).is_some()
            {
                candidates.push((i, 1));
            }
            let has_ready_certify = node.pending_certify.iter().any(|(&(v, payload), _)| {
                self.certify_answers(v) && self.can_certify_payload(i, payload)
            });
            if has_ready_certify {
                candidates.push((i, 2));
            }
        }
        if candidates.is_empty() {
            return false;
        }
        let &(idx, kind) = &candidates[self.rng.random_range(0..candidates.len())];
        match kind {
            0 => {
                let ctx = self.nodes[idx].pending_propose.take().unwrap();
                let payload = self.next_digest();
                let out = self.propose(idx, &ctx, payload);
                self.process_outputs(idx, out);
            }
            1 => {
                // The application can answer, so it rejects every candidate it does not accept.
                let (view, cand_id, parent) = self.nodes[idx].pending_verify.take().unwrap();
                let ok = self.fetch_for_verify(idx, &cand_id, parent);
                let out = self.nodes[idx].state.verified(view, cand_id, ok);
                self.process_outputs(idx, out);
            }
            _ => {
                let ready_keys: Vec<_> = self.nodes[idx]
                    .pending_certify
                    .iter()
                    .filter(|&(&(v, payload), _)| {
                        self.certify_answers(v) && self.can_certify_payload(idx, payload)
                    })
                    .map(|(&k, _)| k)
                    .collect();
                let key = ready_keys[self.rng.random_range(0..ready_keys.len())];
                let round = self.nodes[idx].pending_certify.remove(&key).unwrap();
                assert!(self.fetch_for_certify(idx, key.1));
                let ok = match self.certify_policy {
                    CertifyPolicy::FalseOnView(bad_v) => key.0 != bad_v,
                    _ => true,
                };
                let out = self.nodes[idx].state.certified(round, key.1, ok);
                self.process_outputs(idx, out);
            }
        }
        self.check_invariants();
        true
    }

    fn fire_timeout(&mut self, idx: usize, reason: TimeoutReason) {
        if !self.nodes[idx].online {
            return;
        }
        let view = self.nodes[idx].state.current_view();
        let out = self.nodes[idx].state.timeout(view, reason);
        let batch_count = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastBatch(_)))
            .count();
        assert!(
            batch_count <= MAX_SUMMARY_BATCHES_PER_TICK,
            "seed={}: timeout emitted {} batches > B={}",
            self.seed,
            batch_count,
            MAX_SUMMARY_BATCHES_PER_TICK
        );
        self.process_outputs(idx, out);
        self.check_invariants();
    }

    fn fire_summary_tick(&mut self, idx: usize) {
        if !self.nodes[idx].online {
            return;
        }
        let out = self.nodes[idx].state.summary_tick();
        let batch_count = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastBatch(_)))
            .count();
        assert!(
            batch_count <= MAX_SUMMARY_BATCHES_PER_TICK,
            "seed={}: summary_tick emitted {} batches > B={}",
            self.seed,
            batch_count,
            MAX_SUMMARY_BATCHES_PER_TICK
        );
        self.process_outputs(idx, out);
        self.check_invariants();
    }

    fn fire_all_summary_ticks(&mut self) {
        for i in self.online_honest_indices() {
            self.fire_summary_tick(i);
        }
    }

    fn drain_quiescent(&mut self) {
        self.drain_steps(300);
    }

    fn drain_steps(&mut self, max_steps: usize) {
        for _ in 0..max_steps {
            let progressed = self.deliver_random_message() || self.answer_one_app_call();
            if !progressed {
                break;
            }
        }
    }

    fn drain_messages_only(&mut self, max_steps: usize) {
        for _ in 0..max_steps {
            if !self.deliver_random_message() {
                break;
            }
        }
    }

    fn run_adversarial_phase(&mut self, steps: usize, drop_rate: f64) {
        self.drop_rate = drop_rate;
        self.tear = true;
        for _ in 0..steps {
            let roll: u8 = self.rng.random_range(0..100);
            if roll < 45 {
                if !self.deliver_random_message() {
                    let _ = self.answer_one_app_call();
                }
            } else if roll < 68 {
                if !self.answer_one_app_call() {
                    let _ = self.deliver_random_message();
                }
            } else if roll < 80 {
                self.inject_byzantine_step();
            } else if roll < 90 {
                let idx = self.rng.random_range(0..self.honest_count);
                self.fire_summary_tick(idx);
            } else if roll < 97 {
                let idx = self.rng.random_range(0..self.honest_count);
                let reason = if self.rng.random_bool(0.5) {
                    TimeoutReason::Leader
                } else {
                    TimeoutReason::Certification
                };
                self.fire_timeout(idx, reason);
            } else {
                let idx = self.rng.random_range(0..self.honest_count);
                let out = self.nodes[idx]
                    .restart_from_journal(self.epoch, Floor::Genesis(self.genesis.payload));
                self.process_outputs_inner(idx, out, true);
                self.check_invariants();
            }
        }
        self.tear = false;
    }

    /// Fair suffix: zero drops, no Byzantine injections, prompt delivery, summary ticks, and
    /// timeouts only when quiescent. Checks quorum-fact agreement, view convergence, tip finality, and honest-leader finalization.
    fn run_fair_suffix(&mut self, min_new_finalizations: usize) {
        self.drop_rate = 0.0;
        let active = self.online_honest_indices();
        let start_max_cv = active
            .iter()
            .map(|&i| self.nodes[i].state.current_view())
            .max()
            .unwrap();
        let start_max_fin = active
            .iter()
            .map(|&i| self.nodes[i].state.highest_finalized().view().get())
            .max()
            .unwrap_or(0);
        let mut seen_fin_views: BTreeSet<View> = BTreeSet::new();

        for _round in 0..120 {
            self.drain_steps(250);
            for &i in &active {
                for &v in self.nodes[i].finalized.keys() {
                    if v.get() > start_max_fin {
                        seen_fin_views.insert(v);
                    }
                }
            }

            if seen_fin_views.len() >= min_new_finalizations {
                // Pause new proposals briefly and run summary ticks so active honest nodes
                // converge on the tip view and quorum facts without racing ahead.
                for _ in 0..4 {
                    for &i in &active {
                        self.nodes[i].pending_propose = None;
                    }
                    self.fire_all_summary_ticks();
                    self.drain_steps(300);
                }
                let max_cv = active
                    .iter()
                    .map(|&i| self.nodes[i].state.current_view())
                    .max()
                    .unwrap();
                let all_same_cv = active
                    .iter()
                    .all(|&i| self.nodes[i].state.current_view() == max_cv);
                if max_cv > start_max_cv && all_same_cv {
                    self.check_e1();
                    return;
                }
            }

            // Three summary rounds: tick 1 clears the recent-vote filter and ticks 2-3 propagate quorum facts.
            for _ in 0..3 {
                self.fire_all_summary_ticks();
                self.drain_steps(200);
            }

            for &i in &active {
                for &v in self.nodes[i].finalized.keys() {
                    if v.get() > start_max_fin {
                        seen_fin_views.insert(v);
                    }
                }
            }

            let max_cv = active
                .iter()
                .map(|&i| self.nodes[i].state.current_view())
                .max()
                .unwrap();
            let all_same_cv = active
                .iter()
                .all(|&i| self.nodes[i].state.current_view() == max_cv);

            if seen_fin_views.len() >= min_new_finalizations && max_cv > start_max_cv && all_same_cv
            {
                self.check_e1();
                return;
            }

            // Quiescent without enough finalizations (e.g. Byzantine leader or stuck view):
            // fire t_a on active honest nodes.
            for &i in &active {
                self.fire_timeout(i, TimeoutReason::Certification);
            }
        }

        self.fail(&format!(
            "LIVENESS FAILURE in fair suffix: only {} new finalizations (wanted {}), start_max_cv=v{}",
            seen_fin_views.len(),
            min_new_finalizations,
            start_max_cv
        ));
    }
}

/// n = 4, one silent Byzantine node, losses leave the three honest nodes in views
/// u, u+1, u+2 (node 0 two views ahead of node 2). After the cut-off only timers and summary ticks
/// run. All reach one view and finalize.
#[test]
fn sim_a_views_desynced() {
    for seed in 0..500u64 {
        let mut sim = Sim::<Unsigned>::new(
            10_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let r1 = Round::new(sim.epoch, View::new(1));
        let r2 = Round::new(sim.epoch, View::new(2));
        let byz = Participant::new(3);

        sim.drop_rate = 1.0;
        sim.fire_timeout(0, TimeoutReason::Certification);
        sim.fire_timeout(1, TimeoutReason::Certification);
        sim.fire_timeout(2, TimeoutReason::Certification);
        sim.pool.clear();

        let out = sim.nodes[0]
            .state
            .vote(Participant::new(1), Vote::Nullify(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[0]
            .state
            .vote(Participant::new(2), Vote::Nullify(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[1]
            .state
            .vote(Participant::new(0), Vote::Nullify(r1));
        sim.process_outputs(1, out);
        let out = sim.nodes[1]
            .state
            .vote(Participant::new(2), Vote::Nullify(r1));
        sim.process_outputs(1, out);
        let out = sim.nodes[0]
            .state
            .vote(Participant::new(1), Vote::Nullified(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.vote(byz, Vote::Nullified(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[1]
            .state
            .vote(Participant::new(0), Vote::Nullified(r1));
        sim.process_outputs(1, out);
        let out = sim.nodes[1].state.vote(byz, Vote::Nullified(r1));
        sim.process_outputs(1, out);

        sim.fire_timeout(0, TimeoutReason::Certification);
        sim.fire_timeout(1, TimeoutReason::Certification);
        sim.pool.clear();
        for &(target, peers) in &[(0usize, [1u32, 3]), (1usize, [0u32, 3])] {
            for p in peers {
                let out = sim.nodes[target]
                    .state
                    .vote(Participant::new(p), Vote::Nullify(r2));
                sim.process_outputs(target, out);
            }
        }
        let out = sim.nodes[0]
            .state
            .vote(Participant::new(1), Vote::Nullified(r2));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.vote(byz, Vote::Nullified(r2));
        sim.process_outputs(0, out);
        sim.pool.clear();

        assert_eq!(sim.nodes[0].state.current_view(), View::new(3));
        assert_eq!(sim.nodes[1].state.current_view(), View::new(2));
        assert_eq!(sim.nodes[2].state.current_view(), View::new(1));

        sim.run_fair_suffix(2);
    }
}

/// n = 4, A, B, C finalize up to view F, one more view is nullified, C stops for good, and L
/// (finalized view far below F) returns. L catches up from A's and B's summaries and finalizes
/// past the nullified view together with A and B.
#[test]
fn sim_b_returning_node_at_tip_without_finality() {
    for seed in 0..500u64 {
        let mut sim = Sim::<Unsigned>::new(
            20_000 + seed,
            4,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        sim.nodes[3].online = false;

        // Phase 1: A (0), B (1), C (2) finalize up to view F >= 5.
        for _ in 0..2000 {
            let min_fin = (0..3)
                .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                .min()
                .unwrap();
            if min_fin >= 5 {
                break;
            }
            if !sim.deliver_random_message() && !sim.answer_one_app_call() {
                sim.fire_all_summary_ticks();
                for _ in 0..200 {
                    let min_fin_now = (0..3)
                        .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                        .min()
                        .unwrap();
                    if min_fin_now >= 5
                        || (!sim.deliver_random_message() && !sim.answer_one_app_call())
                    {
                        break;
                    }
                }
                let min_fin_after = (0..3)
                    .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                    .min()
                    .unwrap();
                if min_fin_after >= 5 {
                    break;
                }
                for i in 0..3 {
                    sim.fire_timeout(i, TimeoutReason::Certification);
                }
            }
        }
        let f_view = (0..3)
            .map(|i| sim.nodes[i].state.highest_finalized().view())
            .min()
            .unwrap();
        assert!(f_view.get() >= 5, "phase 1 failed to finalize up to F >= 5");

        // Align A, B, C and nullify one view above F.
        for _ in 0..10 {
            for node in sim.nodes.iter_mut().take(3) {
                node.pending_propose = None;
            }
            sim.drain_messages_only(500);
            sim.fire_all_summary_ticks();
            sim.drain_messages_only(500);
        }
        let target_null_v = (0..3)
            .map(|i| sim.nodes[i].state.current_view())
            .max()
            .unwrap();
        for _ in 0..10 {
            for i in 0..3 {
                sim.nodes[i].pending_propose = None;
                sim.nodes[i].pending_verify = None;
                sim.fire_timeout(i, TimeoutReason::Certification);
            }
            sim.drain_messages_only(500);
            sim.fire_all_summary_ticks();
            sim.drain_messages_only(500);
            if sim.nodes[0].state.is_nullified(target_null_v)
                && sim.nodes[1].state.is_nullified(target_null_v)
            {
                break;
            }
        }
        assert!(
            sim.nodes[0].state.is_nullified(target_null_v)
                && sim.nodes[1].state.is_nullified(target_null_v)
        );

        // Phase 2: C (2) stops for good, L (3, at genesis view 0) returns online.
        sim.nodes[2].online = false;
        sim.nodes[3].online = true;
        sim.pool.clear();
        assert_eq!(sim.nodes[3].state.highest_finalized().view(), View::zero());

        sim.run_fair_suffix(2);
        assert!(
            sim.nodes[3].state.highest_finalized().view() > target_null_v,
            "seed={}: returning node L failed to learn finality and finalize past v{}",
            seed,
            target_null_v
        );
    }
}

/// f Byzantine nodes vote normally towards everyone except they never send
/// Finalize or Finalized to honest node X, with random loss on honest links. X keeps up.
#[test]
fn sim_c_withheld_finalize() {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..250u64 {
            let mut sim = Sim::<Unsigned>::new(
                30_000 + (n as u64) * 1000 + seed,
                n,
                0,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let honest_count = n - f;
            let x = 0usize;

            let filter_withheld = |pool: &mut Vec<InFlight>| {
                let mut i = 0;
                while i < pool.len() {
                    let is_byz_to_x =
                        pool[i].to == x && (pool[i].from.get() as usize) >= honest_count;
                    if !is_byz_to_x {
                        i += 1;
                        continue;
                    }
                    match &mut pool[i].msg {
                        WireMsg::Single(Statement::Finalize(..) | Statement::Finalized(_)) => {
                            pool.swap_remove(i);
                        }
                        WireMsg::Batch(b) => {
                            let kept: Vec<_> = b
                                .statements()
                                .iter()
                                .filter(|s| {
                                    !matches!(s, Statement::Finalize(..) | Statement::Finalized(_))
                                })
                                .cloned()
                                .collect();
                            if let Some(filtered) = Batch::new(kept) {
                                *b = filtered;
                                i += 1;
                            } else {
                                pool.swap_remove(i);
                            }
                        }
                        _ => i += 1,
                    }
                }
            };

            sim.drop_rate = 0.2;
            for step in 0..400 {
                filter_withheld(&mut sim.pool);
                let roll: u8 = sim.rng.random_range(0..100);
                if roll < 50 {
                    if !sim.deliver_random_message() {
                        let _ = sim.answer_one_app_call();
                    }
                } else if roll < 80 {
                    if !sim.answer_one_app_call() {
                        let _ = sim.deliver_random_message();
                    }
                } else if roll < 95 {
                    let idx = sim.rng.random_range(0..n);
                    sim.fire_summary_tick(idx);
                } else {
                    let idx = sim.rng.random_range(0..n);
                    sim.fire_timeout(idx, TimeoutReason::Certification);
                }
                if step % 80 == 79 {
                    sim.fire_all_summary_ticks();
                }
            }

            sim.drop_rate = 0.0;
            for _round in 0..60 {
                for _ in 0..250 {
                    filter_withheld(&mut sim.pool);
                    let max_fin = (1..honest_count)
                        .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                        .max()
                        .unwrap();
                    if max_fin >= 5 {
                        break;
                    }
                    if !sim.deliver_random_message() && !sim.answer_one_app_call() {
                        break;
                    }
                }
                let max_fin = (1..honest_count)
                    .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                    .max()
                    .unwrap();
                if max_fin >= 5 {
                    break;
                }
                for _ in 0..2 {
                    sim.fire_all_summary_ticks();
                    filter_withheld(&mut sim.pool);
                    for _ in 0..200 {
                        filter_withheld(&mut sim.pool);
                        if !sim.deliver_random_message() && !sim.answer_one_app_call() {
                            break;
                        }
                    }
                }
                let max_fin_after = (1..honest_count)
                    .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                    .max()
                    .unwrap();
                if max_fin_after >= 5 {
                    break;
                }
                for i in 0..n {
                    sim.fire_timeout(i, TimeoutReason::Certification);
                }
            }
            for _ in 0..4 {
                for node in sim.nodes.iter_mut().take(n) {
                    node.pending_propose = None;
                }
                sim.fire_all_summary_ticks();
                filter_withheld(&mut sim.pool);
                let mut steps = 0;
                while steps < 2000 && sim.deliver_random_message() {
                    filter_withheld(&mut sim.pool);
                    steps += 1;
                }
            }
            let max_fin = (1..honest_count)
                .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                .max()
                .unwrap();
            let x_fin = sim.nodes[x].state.highest_finalized().view().get();
            assert!(
                max_fin >= 4 && max_fin.saturating_sub(x_fin) <= 1,
                "seed={}: X lagged too far behind (x_fin={}, max_fin={})",
                seed,
                x_fin,
                max_fin
            );
        }
    }
}

/// every honest node restarts from its Record log in the middle of a view
/// (some after Nullify, some after Finalize, some after Notarize). Progress resumes, no second
/// proposal, no blocked honest node.
#[test]
fn sim_d_cluster_restart_mid_view() {
    for n in [4usize, 5, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..170u64 {
            let mut sim = Sim::<Unsigned>::new(
                40_000 + (n as u64) * 1000 + seed,
                n,
                f,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let leader1 = sim.nodes[0].state.leader(View::new(1));
            let l_idx = leader1.get() as usize;
            if l_idx < sim.honest_count {
                sim.run_adversarial_phase(15, 0.25);
            }
            let nullify_idx = (seed as usize) % sim.honest_count;
            sim.fire_timeout(nullify_idx, TimeoutReason::Certification);
            sim.run_adversarial_phase(20, 0.3);

            let pre_notarized: Vec<(usize, View, Vec<Vote<Sha256Digest>>)> = (0..sim.honest_count)
                .map(|i| {
                    let v = sim.nodes[i].state.current_view();
                    (i, v, sim.nodes[i].state.own_votes(v))
                })
                .collect();

            sim.pool.clear();
            for i in 0..sim.honest_count {
                let out = sim.nodes[i]
                    .restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
                let (_, pre_v, ref pre_votes) = pre_notarized[i];
                if pre_votes.iter().any(|v| matches!(v, Vote::Notarize(_))) {
                    assert!(
                        !out.iter().any(
                            |o| matches!(o, Output::Propose(ctx) if ctx.round.view() == pre_v)
                        ),
                        "seed={}: restarted node {} emitted second Propose for v{}",
                        seed,
                        i,
                        pre_v
                    );
                }
                sim.process_outputs_inner(i, out, true);
            }
            sim.check_invariants();
            sim.run_fair_suffix(2);
        }
    }

    // Explicit deterministic mid-view restart: Finalize / Notarize / Nullify simultaneously.
    for seed in 0..100u64 {
        let mut sim = Sim::<Unsigned>::new(
            45_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let r1 = Round::new(sim.epoch, View::new(1));
        let leader1 = sim.nodes[0].state.leader(View::new(1));
        let l_idx = leader1.get() as usize;
        let payload = sim.next_digest();
        let c1 = Candidate::new(r1, View::zero(), sim.genesis.id(), payload);
        sim.known_candidates.insert(c1.id(), c1.clone());

        sim.drop_rate = 1.0;
        if l_idx < 2 {
            let ctx = sim.nodes[l_idx].pending_propose.take().unwrap();
            let out = sim.propose(l_idx, &ctx, payload);
            sim.process_outputs(l_idx, out);
        }
        for i in 0..2 {
            if i != l_idx {
                let out = sim.nodes[i].state.vote(leader1, Vote::Notarize(c1.clone()));
                sim.process_outputs(i, out);
                if let Some((v, id, parent)) = sim.nodes[i].pending_verify.take() {
                    assert!(sim.fetch_for_verify(i, &id, parent));
                    let out = sim.nodes[i].state.verified(v, id, true);
                    sim.process_outputs(i, out);
                }
            }
        }
        let out = sim.nodes[0]
            .state
            .vote(Participant::new(1), Vote::Notarize(c1.clone()));
        sim.process_outputs(0, out);
        let out = sim.nodes[0]
            .state
            .vote(Participant::new(3), Vote::Notarize(c1));
        sim.process_outputs(0, out);
        assert!(sim.fetch_for_certify(0, payload));
        let out = sim.nodes[0].state.certified(r1, payload, true);
        sim.process_outputs(0, out);
        sim.fire_timeout(2, TimeoutReason::Certification);
        sim.pool.clear();

        assert!(
            sim.nodes[0]
                .state
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Finalize(..)))
        );
        assert!(
            sim.nodes[1]
                .state
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Notarize(_)))
        );
        assert!(
            sim.nodes[2]
                .state
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Nullify(_)))
        );

        for i in 0..3 {
            let out =
                sim.nodes[i].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Output::Propose(ctx) if ctx.round.view() == View::new(1)))
            );
            sim.process_outputs_inner(i, out, true);
        }
        sim.check_invariants();
        sim.run_fair_suffix(2);
    }
}

/// split exits. One honest node exits view 1 by a notarized and certified
/// candidate, the others by nullification, then the Byzantine node goes silent. Everyone must
/// end up holding both facts and a later honest leader must finalize.
#[test]
fn sim_e_split_exits() {
    for seed in 0..500u64 {
        let mut sim = Sim::<Unsigned>::new(
            50_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let r1 = Round::new(sim.epoch, View::new(1));
        let byz = Participant::new(3);
        let leader1 = sim.nodes[0].state.leader(View::new(1));
        let l_idx = leader1.get() as usize;

        let c1 = if l_idx < 3 {
            let payload = sim.next_digest();
            let ctx = sim.nodes[l_idx].pending_propose.take().unwrap();
            let out = sim.propose(l_idx, &ctx, payload);
            sim.process_outputs(l_idx, out);
            Candidate::new(r1, View::zero(), sim.genesis.id(), payload)
        } else {
            let payload = sim.next_digest();
            let c = Candidate::new(r1, View::zero(), sim.genesis.id(), payload);
            sim.known_candidates.insert(c.id(), c.clone());
            c
        };
        sim.pool.clear();

        for i in 0..3 {
            if i != l_idx {
                let out = sim.nodes[i].state.vote(leader1, Vote::Notarize(c1.clone()));
                sim.process_outputs(i, out);
                if let Some((v, id, parent)) = sim.nodes[i].pending_verify.take() {
                    assert!(sim.fetch_for_verify(i, &id, parent));
                    let out = sim.nodes[i].state.verified(v, id, true);
                    sim.process_outputs(i, out);
                }
            }
        }
        sim.pool.clear();

        for &(target, peers) in &[(0usize, [1u32, 2]), (1usize, [0u32, 2])] {
            for p in peers {
                let out = sim.nodes[target]
                    .state
                    .vote(Participant::new(p), Vote::Notarize(c1.clone()));
                sim.process_outputs(target, out);
            }
        }
        sim.pool.clear();

        let out = sim.nodes[0]
            .state
            .vote(Participant::new(1), Vote::Notarized(c1.clone()));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.vote(byz, Vote::Notarized(c1.clone()));
        sim.process_outputs(0, out);
        assert!(sim.fetch_for_certify(0, c1.payload));
        let out = sim.nodes[0].state.certified(r1, c1.payload, true);
        sim.process_outputs(0, out);
        assert_eq!(sim.nodes[0].state.current_view(), View::new(2));

        sim.drop_rate = 1.0;
        sim.fire_timeout(1, TimeoutReason::Certification);
        sim.fire_timeout(2, TimeoutReason::Certification);
        sim.pool.clear();
        for &(target, peers) in &[(1usize, [2u32, 3]), (2usize, [1u32, 3])] {
            for p in peers {
                let out = sim.nodes[target]
                    .state
                    .vote(Participant::new(p), Vote::Nullify(r1));
                sim.process_outputs(target, out);
            }
        }
        for &(target, peers) in &[(1usize, [2u32, 3]), (2usize, [1u32, 3])] {
            for p in peers {
                let out = sim.nodes[target]
                    .state
                    .vote(Participant::new(p), Vote::Nullified(r1));
                sim.process_outputs(target, out);
            }
        }
        sim.pool.clear();

        sim.drop_rate = 0.0;
        for node in sim.nodes.iter_mut().take(3) {
            node.pending_propose = None;
            node.pending_verify = None;
        }
        for _ in 0..3 {
            sim.fire_all_summary_ticks();
            sim.drain_quiescent();
        }
        for (i, node) in sim.nodes.iter().enumerate().take(3) {
            assert!(
                node.state.is_notarized(View::new(1), &c1.id()),
                "seed={}: node {} did not learn notarized(c1) in v1",
                seed,
                i
            );
            assert!(
                node.state.is_nullified(View::new(1)),
                "seed={}: node {} did not learn nullified(v1)",
                seed,
                i
            );
        }

        sim.run_fair_suffix(2);
    }
}

/// Byzantine leader gives every honest node a different candidate and echoes all
/// of them. Honest nodes stay within the 3 and 8 bounds, the view ends, and later views finalize.
#[test]
fn sim_f_byzantine_leader_equivocates_and_echoes_all() {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..250u64 {
            let mut sim = Sim::<Unsigned>::new(
                60_000 + (n as u64) * 1000 + seed,
                n,
                f,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let mut byz_view = View::new(1);
            while (sim.nodes[0].state.leader(byz_view).get() as usize) < sim.honest_count {
                byz_view = byz_view.next();
            }
            while sim.nodes.iter().any(|n| n.state.current_view() < byz_view) {
                sim.drain_quiescent();
                sim.fire_all_summary_ticks();
                sim.drain_quiescent();
                for i in 0..sim.honest_count {
                    if sim.nodes[i].state.current_view() < byz_view {
                        sim.fire_timeout(i, TimeoutReason::Certification);
                    }
                }
            }
            let byz_leader = sim.nodes[0].state.leader(byz_view);
            let parent = sim.nodes[0].state.highest_finalized().clone();
            let round = Round::new(sim.epoch, byz_view);

            let mut equiv_cands = Vec::new();
            for i in 0..sim.honest_count {
                let payload = sim.next_digest();
                let c = Candidate::new(round, parent.view(), parent.id(), payload);
                sim.known_candidates.insert(c.id(), c.clone());
                sim.publish(&c, [i]);
                sim.enqueue(
                    byz_leader,
                    i,
                    WireMsg::Single(Statement::Notarize(c.clone())),
                );
                equiv_cands.push(c);
            }
            for c in &equiv_cands {
                for i in 0..sim.honest_count {
                    sim.enqueue(byz_leader, i, WireMsg::Single(Statement::Echo(c.clone())));
                }
            }

            sim.drain_quiescent();
            sim.check_invariants();
            for node in &sim.nodes {
                let votes = node.state.own_votes(byz_view);
                let echoes = votes.iter().filter(|v| matches!(v, Vote::Echo(_))).count();
                let notarized = votes
                    .iter()
                    .filter(|v| matches!(v, Vote::Notarized(_)))
                    .count();
                assert!(echoes <= 3, "honest node exceeded Echo cap: {}", echoes);
                assert!(
                    notarized <= 8,
                    "honest node exceeded Notarized cap: {}",
                    notarized
                );
            }

            sim.run_fair_suffix(2);
        }
    }
}

/// Byzantine proposal with ancestry that does not exist. No honest node sends
/// anything because of it, the view times out, and the next honest leader finalizes.
#[test]
fn sim_g_byzantine_proposal_nonexistent_ancestry() {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..250u64 {
            let mut sim = Sim::<Unsigned>::new(
                70_000 + (n as u64) * 1000 + seed,
                n,
                f,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let mut byz_view = View::new(2);
            while (sim.nodes[0].state.leader(byz_view).get() as usize) < sim.honest_count {
                byz_view = byz_view.next();
            }
            while sim.nodes.iter().any(|n| n.state.current_view() < byz_view) {
                sim.drain_quiescent();
                sim.fire_all_summary_ticks();
                sim.drain_quiescent();
                for i in 0..sim.honest_count {
                    if sim.nodes[i].state.current_view() < byz_view {
                        sim.fire_timeout(i, TimeoutReason::Certification);
                    }
                }
            }
            let byz_leader = sim.nodes[0].state.leader(byz_view);
            let bogus_parent_view = byz_view.previous().unwrap();
            let bogus_parent_id = Id::new(Sha256Digest::from([0xAB; 32]));
            let payload = sim.next_digest();
            let bogus_cand = Candidate::new(
                Round::new(sim.epoch, byz_view),
                bogus_parent_view,
                bogus_parent_id,
                payload,
            );

            for i in 0..sim.honest_count {
                let out = sim.nodes[i]
                    .state
                    .vote(byz_leader, Vote::Notarize(bogus_cand.clone()));
                assert!(
                    !out.iter().any(|o| matches!(
                        o,
                        Output::Verify { .. }
                            | Output::Broadcast(
                                Vote::Notarize(_)
                                    | Vote::Echo(_)
                                    | Vote::Notarized(_)
                                    | Vote::Finalize(..)
                            )
                    )),
                    "seed={}: honest node {} reacted to nonexistent ancestry",
                    seed,
                    i
                );
                sim.process_outputs(i, out);
            }
            sim.check_invariants();
            sim.run_fair_suffix(2);
        }
    }
}

/// restart Echo attack (n = 7 with three restarts, n = 13 with two restarts).
/// Journaling Echo triggers pins triggering Notarize senders across restarts so no honest node
/// sends > 3 Echo or > 8 Notarized candidates, nobody honest is blocked, and the view ends.
#[test]
fn sim_h_restart_echo_attack() {
    for &(n, restarts) in &[(7usize, 3usize), (13usize, 2usize)] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..250u64 {
            let mut sim = Sim::<Unsigned>::new(
                100_000 + (n as u64) * 1000 + seed,
                n,
                f,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            // Advance to a Byzantine-led view.
            let mut byz_view = View::new(1);
            while (sim.nodes[0].state.leader(byz_view).get() as usize) < sim.honest_count {
                byz_view = byz_view.next();
            }
            while sim
                .nodes
                .iter()
                .any(|node| node.state.current_view() < byz_view)
            {
                sim.drain_quiescent();
                sim.fire_all_summary_ticks();
                sim.drain_quiescent();
                for i in 0..sim.honest_count {
                    if sim.nodes[i].state.current_view() < byz_view {
                        sim.fire_timeout(i, TimeoutReason::Certification);
                    }
                }
            }
            let byz_leader = sim.nodes[0].state.leader(byz_view);
            let parent = sim.nodes[0].state.highest_finalized().clone();
            let round = Round::new(sim.epoch, byz_view);

            // Honest node 0 times out on t_l with no proposal and casts Nullify(byz_view).
            sim.fire_timeout(0, TimeoutReason::Leader);
            sim.pool.clear();

            // Byzantine leader gives distinct valid candidates to other honest nodes.
            let mut cands = Vec::new();
            for h in 1..sim.honest_count {
                let payload = sim.next_digest();
                let c = Candidate::new(round, parent.view(), parent.id(), payload);
                sim.known_candidates.insert(c.id(), c.clone());
                sim.publish(&c, [h]);
                let out = sim.nodes[h]
                    .state
                    .vote(byz_leader, Vote::Notarize(c.clone()));
                sim.process_outputs(h, out);
                if let Some((v, id, parent)) = sim.nodes[h].pending_verify.take()
                    && sim.fetch_for_verify(h, &id, parent)
                {
                    let out = sim.nodes[h].state.verified(v, id, true);
                    sim.process_outputs(h, out);
                }
                cands.push((h, c));
            }
            sim.pool.clear();

            // Attack: feed W Notarize(c_k) (from h_k + all f Byzantine nodes) to node 0,
            // restarting node 0 between each attempt to try to make it emit > 3 Echoes.
            for attempt in 0..=restarts {
                if attempt > 0 {
                    let out = sim.nodes[0]
                        .restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
                    sim.process_outputs_inner(0, out, true);
                }
                let (h_idx, ref c) = cands[attempt % cands.len()];
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::from_usize(h_idx), Vote::Notarize(c.clone()));
                sim.process_outputs(0, out);
                for b in sim.honest_count..n {
                    let out = sim.nodes[0]
                        .state
                        .vote(Participant::from_usize(b), Vote::Notarize(c.clone()));
                    sim.process_outputs(0, out);
                }
            }

            // Broadcast node 0's votes to all other honest nodes and check caps + zero honest blocks.
            sim.drain_quiescent();
            sim.check_invariants();
            for node in &sim.nodes {
                let votes = node.state.own_votes(byz_view);
                let echoes = votes.iter().filter(|v| matches!(v, Vote::Echo(_))).count();
                let notarized = votes
                    .iter()
                    .filter(|v| matches!(v, Vote::Notarized(_)))
                    .count();
                assert!(
                    echoes <= 3,
                    "seed={}: node {} sent {} Echoes > 3",
                    seed,
                    node.id,
                    echoes
                );
                assert!(
                    notarized <= 8,
                    "seed={}: node {} sent {} Notarized > 8",
                    seed,
                    node.id,
                    notarized
                );
            }

            // Once Byzantine nodes go silent, the view ends and later views finalize.
            sim.run_fair_suffix(2);
        }
    }
}

/// finality knowers apart on the chain (n = 7, W = 3). Three honest nodes hold
/// highest finalized candidates c1, c3, c5 (two hops apart), Byzantine nodes are silent. The
/// other two honest nodes hold tuples c1..c5 and must learn c1 is final via transitive F(c1).
#[test]
fn sim_i_finality_knowers_apart_on_chain() {
    for seed in 0..500u64 {
        let mut sim = Sim::<Unsigned>::new(
            110_000 + seed,
            7,
            2,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let mut chain = Vec::new();
        let mut prev = sim.genesis.clone();
        for v in 1..=5u64 {
            let payload = sim.next_digest();
            let c = Candidate::new(
                Round::new(sim.epoch, View::new(v)),
                prev.view(),
                prev.id(),
                payload,
            );
            sim.known_candidates.insert(c.id(), c.clone());
            // Every honest node certified c1..c5 below, so it holds their blocks.
            sim.publish(&c, 0..5);
            chain.push(c.clone());
            prev = c;
        }
        let q_cert = Certificate::new(7, [0, 1, 2, 3, 5].map(Participant::new)).unwrap();

        // All 5 honest nodes hold notarized + certified tuples c1..c5 (entering cv = 6).
        // Node 0 finalized c1, node 1 finalized c3 (pruned < 3), node 2 finalized c5 (pruned < 5).
        // Nodes 3 and 4 have highest_finalized = genesis (v0).
        for i in 0..5 {
            for c in &chain {
                sim.nodes[i].journal_record(Record::Notarized {
                    candidate: c.clone(),
                    signers: q_cert.clone(),
                });
                sim.nodes[i].journal_record(Record::Certified {
                    round: c.round,
                    payload: c.payload,
                    success: true,
                });
                sim.nodes[i]
                    .notarized
                    .entry(c.view())
                    .or_default()
                    .insert(c.id());
            }
            if i == 0 {
                sim.nodes[i].journal_record(Record::Finalized {
                    candidate: chain[0].clone(),
                    signers: q_cert.clone(),
                });
                sim.nodes[i]
                    .finalized
                    .insert(chain[0].view(), chain[0].clone());
            } else if i == 1 {
                sim.nodes[i].journal_record(Record::Finalized {
                    candidate: chain[2].clone(),
                    signers: q_cert.clone(),
                });
                sim.nodes[i]
                    .finalized
                    .insert(chain[2].view(), chain[2].clone());
            } else if i == 2 {
                sim.nodes[i].journal_record(Record::Finalized {
                    candidate: chain[4].clone(),
                    signers: q_cert.clone(),
                });
                sim.nodes[i]
                    .finalized
                    .insert(chain[4].view(), chain[4].clone());
            }
            let out =
                sim.nodes[i].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
            sim.process_outputs_inner(i, out, true);
        }
        sim.pool.clear();
        assert_eq!(sim.nodes[0].state.highest_finalized(), &chain[0]);
        assert_eq!(sim.nodes[1].state.highest_finalized(), &chain[2]);
        assert_eq!(sim.nodes[2].state.highest_finalized(), &chain[4]);
        assert_eq!(sim.nodes[3].state.highest_finalized().view(), View::zero());
        assert_eq!(sim.nodes[4].state.highest_finalized().view(), View::zero());

        // Pause new proposals and run ONLY summary ticks: nodes 3 and 4 MUST learn c1 is final!
        for node in sim.nodes.iter_mut().take(5) {
            node.pending_propose = None;
        }
        for _ in 0..2 {
            sim.fire_all_summary_ticks();
            sim.drain_messages_only(500);
        }
        for i in [3usize, 4] {
            assert!(
                sim.nodes[i].state.highest_finalized().view() >= View::new(1),
                "seed={}: node {} failed to learn c1 is final from staggered statements c1/c3/c5",
                seed,
                i
            );
            assert_eq!(
                sim.nodes[i].finalized.get(&View::new(1)),
                Some(&chain[0]),
                "seed={}: node {} finalized wrong candidate at v1",
                seed,
                i
            );
        }

        // Subsequent fair suffix must finalize cleanly.
        sim.run_fair_suffix(2);
    }
}

/// Verifies (1) boot under a silent view-1 leader nullifies view 1 via boot timers, and
/// (2) a node restarting into a silent-leader view arms fresh timers and nullifies the view while
/// others time out -> restarted node's fresh timer nullifies and the view ends.
#[test]
fn sim_j_boot_and_restart_silent_leader() {
    for seed in 0..500u64 {
        // Part 1: boot under silent leader of view 1.
        let mut sim = Sim::<Unsigned>::new(
            120_000 + seed,
            4,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let leader1 = sim.nodes[0].state.leader(View::new(1)).get() as usize;
        sim.nodes[leader1].online = false;
        sim.pool.clear();

        // Boot timers fire t_l on all 3 online honest nodes -> view 1 nullified.
        for i in 0..4 {
            if i != leader1 {
                sim.fire_timeout(i, TimeoutReason::Leader);
            }
        }
        sim.drain_quiescent();
        for (i, node) in sim.nodes.iter().enumerate().take(4) {
            if i != leader1 {
                assert!(
                    node.nullified.contains(&View::new(1)),
                    "seed={}: view 1 not nullified at node {} under silent boot leader",
                    seed,
                    i
                );
                assert!(node.state.current_view() >= View::new(2));
            }
        }
        sim.run_fair_suffix(2);

        // Part 2: restart mid-view under silent leader before timeout.
        let mut sim2 = Sim::<Unsigned>::new(
            125_000 + seed,
            4,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let silent = sim2.nodes[0].state.leader(View::new(1)).get() as usize;
        sim2.nodes[silent].online = false;
        sim2.pool.clear();

        let active: Vec<usize> = (0..4).filter(|&i| i != silent).collect();
        // First two honest nodes time out -> only 2 Nullify votes (< Q = 3).
        sim2.fire_timeout(active[0], TimeoutReason::Certification);
        sim2.fire_timeout(active[1], TimeoutReason::Certification);
        sim2.drain_quiescent();
        assert!(!sim2.nodes[active[0]].state.is_nullified(View::new(1)));

        // Third honest node restarts into view 1 before its own timeout -> Entered arms fresh timer.
        let restart_out = sim2.nodes[active[2]]
            .restart_from_journal(sim2.epoch, Floor::Genesis(sim2.genesis.payload));
        assert!(
            restart_out
                .iter()
                .any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(1)))
        );
        sim2.process_outputs_inner(active[2], restart_out, true);

        // Restarted node's fresh timer fires -> view 1 reaches Q Nullify, nullifies, and advances!
        sim2.fire_timeout(active[2], TimeoutReason::Certification);
        sim2.run_fair_suffix(2);
    }
}

/// receiver admits only half of the batches a sender emits per tick, with a long
/// notarized-but-not-finalized window. Every vote is eventually seen, and no tick sends > B = 4
/// batches per peer.
#[test]
fn sim_k_half_batch_receiver_long_window() {
    for seed in 0..500u64 {
        let mut rng = ChaCha8Rng::seed_from_u64(130_000 + seed);
        let epoch = Epoch::new(0);
        let fx = fixture(&mut rng, 4);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let make_state = |idx: usize| {
            let scheme = fx.schemes[idx].clone();
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            State::new(epoch, scheme, elector, genesis.clone())
        };

        // Vary window length across seeds (260..=360) to stress every modulus against B*64 = 256.
        let window_len = 260 + (seed % 101);
        let cert = Certificate::new(4, [0, 1, 2].map(Participant::new)).unwrap();
        let mut cands = Vec::with_capacity(window_len as usize);
        let mut prev = genesis.clone();
        for v in 1..=window_len {
            let mut buf = [0u8; 32];
            buf[..8].copy_from_slice(&v.to_be_bytes());
            buf[8..16].copy_from_slice(&seed.to_be_bytes());
            let c = Candidate::new(
                Round::new(epoch, View::new(v)),
                prev.view(),
                prev.id(),
                Sha256Digest::from(buf),
            );
            cands.push(c.clone());
            prev = c;
        }

        // Senders 0 and 1 both own Notarized(c_v) for v = 1..=window_len and hold w* = window_len.
        // Replaying own Nullify at tip keeps tip notarized-but-not-finalized across end_replay R7.
        let mut senders = [make_state(0), make_state(1)];
        let tip_cand = cands.last().unwrap();
        for s in &mut senders {
            for c in &cands {
                s.replay(Record::Vote(Vote::Notarized(c.clone()))).unwrap();
            }
            s.replay(Record::Vote(Vote::Nullify(tip_cand.round)))
                .unwrap();
            s.replay(Record::Notarized {
                candidate: tip_cand.clone(),
                signers: cert.clone(),
            })
            .unwrap();
            s.replay(Record::Certified {
                round: tip_cand.round,
                payload: tip_cand.payload,
                success: true,
            })
            .unwrap();
            let _ = s.end_replay();
            assert_eq!(s.current_view(), View::new(window_len + 1));
        }

        // Receiver 2 starts at cv = window_len + 1 (having exited tip) missing 1..window_len.
        let mut receiver = make_state(2);
        receiver
            .replay(Record::Vote(Vote::Nullify(tip_cand.round)))
            .unwrap();
        receiver
            .replay(Record::Notarized {
                candidate: tip_cand.clone(),
                signers: cert,
            })
            .unwrap();
        receiver
            .replay(Record::Certified {
                round: tip_cand.round,
                payload: tip_cand.payload,
                success: true,
            })
            .unwrap();
        let _ = receiver.end_replay();
        assert_eq!(receiver.current_view(), View::new(window_len + 1));

        // On every tick, receiver admits ONLY the first half of each sender's emitted batches
        // (strictly dropping the trailing half whenever >= 2 batches are sent).
        let mut converged = false;
        for _tick in 0..80 {
            for (s_idx, sender) in senders.iter_mut().enumerate() {
                let out = sender.summary_tick();
                let batches: Vec<Batch<Sha256Digest>> = out
                    .into_iter()
                    .filter_map(|o| match o {
                        Output::BroadcastBatch(b) => Some(b),
                        _ => None,
                    })
                    .collect();
                assert!(
                    batches.len() <= MAX_SUMMARY_BATCHES_PER_TICK,
                    "seed={}: sender {} emitted {} batches > B={}",
                    seed,
                    s_idx,
                    batches.len(),
                    MAX_SUMMARY_BATCHES_PER_TICK
                );
                let admit = (batches.len() / 2).max(usize::from(!batches.is_empty()));
                for b in batches.into_iter().take(admit) {
                    let _ = receiver.batch(Participant::from_usize(s_idx), b);
                }
            }
            if cands
                .iter()
                .all(|c| receiver.is_notarized(c.view(), &c.id()))
            {
                converged = true;
                break;
            }
        }
        assert!(
            converged,
            "seed={} (window={}): half-batch receiver failed to see all votes within 80 ticks",
            seed, window_len
        );
    }
}

/// a node restarted with an older configured floor keeps its journaled floor,
/// re-reports only the Finalized record of that floor, and never votes in a pruned view.
#[test]
fn sim_l_restart_older_configured_floor() {
    for seed in 0..500u64 {
        let mut sim = Sim::<Unsigned>::new(
            140_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );

        // Finalize up to at least view 5 across all 3 honest nodes.
        for _ in 0..2000 {
            let min_fin = (0..3)
                .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                .min()
                .unwrap();
            if min_fin >= 5 {
                break;
            }
            if !sim.deliver_random_message() && !sim.answer_one_app_call() {
                sim.fire_all_summary_ticks();
                for _ in 0..200 {
                    let min_fin_now = (0..3)
                        .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                        .min()
                        .unwrap();
                    if min_fin_now >= 5
                        || (!sim.deliver_random_message() && !sim.answer_one_app_call())
                    {
                        break;
                    }
                }
                if (0..3)
                    .map(|i| sim.nodes[i].state.highest_finalized().view().get())
                    .min()
                    .unwrap()
                    >= 5
                {
                    break;
                }
                for i in 0..3 {
                    sim.fire_timeout(i, TimeoutReason::Certification);
                }
            }
        }
        let target = (seed as usize) % 3;
        let journal_fin_view = sim.nodes[target].state.highest_finalized().view();
        assert!(journal_fin_view.get() >= 5);

        // Pick an older configured floor (genesis or an earlier finalized candidate < journal_fin_view).
        let older_floor = sim.nodes[target]
            .finalized
            .values()
            .find(|c| c.view() < journal_fin_view)
            .cloned()
            .unwrap_or_else(|| sim.genesis.clone());
        // The restart reports only the record of the restored floor.
        let expected_rereports = vec![journal_fin_view];

        let restart_out =
            sim.nodes[target].restart_from_journal(sim.epoch, Floor::Finalized(older_floor));
        let actual_rereports: Vec<View> = restart_out
            .iter()
            .filter_map(|o| match o {
                Output::Report(Activity::Finalization(f)) => Some(f.view()),
                _ => None,
            })
            .collect();
        assert_eq!(actual_rereports, expected_rereports);
        assert_eq!(
            sim.nodes[target].state.highest_finalized().view(),
            journal_fin_view,
            "seed={}: journaled floor dropped to configured floor",
            seed
        );
        sim.process_outputs_inner(target, restart_out, true);

        // Feed votes and timeouts for every pruned view < journal_fin_view: node must emit NOTHING.
        for pv in 1..journal_fin_view.get() {
            let v = View::new(pv);
            let r = Round::new(sim.epoch, v);
            let fake = Candidate::new(r, View::zero(), sim.genesis.id(), sim.next_digest());
            assert!(
                sim.nodes[target]
                    .state
                    .vote(Participant::new(3), Vote::Notarize(fake.clone()))
                    .is_empty()
            );
            assert!(
                sim.nodes[target]
                    .state
                    .vote(Participant::new(3), Vote::Notarized(fake))
                    .is_empty()
            );
            assert!(
                sim.nodes[target]
                    .state
                    .vote(Participant::new(3), Vote::Nullified(r))
                    .is_empty()
            );
            assert!(
                sim.nodes[target]
                    .state
                    .timeout(v, TimeoutReason::Certification)
                    .is_empty()
            );
            assert!(sim.nodes[target].state.own_votes(v).is_empty());
        }

        sim.run_fair_suffix(2);
    }
}

/// n = 4, GST at 0, no loss. In every honest-led view, the link from
/// the leader to one honest voter is slow (0.9 * Delta) while every other link is fast
/// (0.1 * Delta). The Byzantine node votes Notarize and Notarized but never Finalize. Every
/// honest-led view must finalize at all three honest nodes, and its slow voter must cast Finalize
/// without its own Notarize.
#[test]
fn sim_m_slow_leader_link_byzantine_withholds_finalize() {
    const DELTA: u64 = 100;
    const FAST: u64 = DELTA / 10; // 0.1 * Delta
    const SLOW: u64 = DELTA * 9 / 10; // 0.9 * Delta
    const APP_DELAY: u64 = 5;
    const T_L: u64 = 550;
    const T_A: u64 = 700;
    const T_S: u64 = 200;

    #[derive(Clone, Debug)]
    enum Ev {
        Deliver {
            from: Participant,
            to: usize,
            msg: WireMsg,
        },
        ByzDeliver {
            from: Participant,
            stmt: Statement<Sha256Digest>,
        },
        Propose {
            node: usize,
            view: View,
        },
        Verify {
            node: usize,
            view: View,
            cand_id: Id,
        },
        Certify {
            node: usize,
            round: Round,
            payload: Sha256Digest,
        },
        Timeout {
            node: usize,
            view: View,
            reason: TimeoutReason,
        },
        Summary {
            node: usize,
        },
    }

    for seed in 0..500u64 {
        let mut rng = ChaCha8Rng::seed_from_u64(150_000 + seed);
        let epoch = Epoch::new(0);
        let fx = fixture(&mut rng, 4);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let byz = Participant::new(3);

        let mut states: Vec<SimState> = (0..3)
            .map(|i| {
                let scheme = fx.schemes[i].clone();
                let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
                State::new(epoch, scheme, elector, genesis.clone())
            })
            .collect();

        // Pick which honest non-leader is slow for each honest-led view.
        let slow_voter_for = |v: View, leader: usize| -> usize {
            let offset = if (seed + v.get()).is_multiple_of(2) {
                1
            } else {
                2
            };
            (leader + offset) % 3
        };

        let mut queue: BTreeMap<(u64, u64), Ev> = BTreeMap::new();
        let mut seq: u64 = 0;
        let schedule = |q: &mut BTreeMap<(u64, u64), Ev>, seq_ref: &mut u64, time: u64, ev: Ev| {
            *seq_ref += 1;
            q.insert((time, *seq_ref), ev);
        };

        let mut next_nonce: u64 = 1;
        let mut finalized_by_node: [BTreeMap<View, Candidate<Sha256Digest>>; 3] =
            Default::default();
        let mut known_cands: BTreeMap<Id, Candidate<Sha256Digest>> = BTreeMap::new();
        known_cands.insert(genesis.id(), genesis);
        let mut byz_notarize_seen: BTreeMap<Id, BTreeSet<Participant>> = BTreeMap::new();
        let mut byz_sent_notarize: BTreeSet<View> = BTreeSet::new();
        let mut byz_sent_notarized: BTreeSet<Id> = BTreeSet::new();
        // Own Notarize (false) and Finalize (true) votes of each honest node, by view.
        let mut own_votes: [BTreeSet<(View, bool)>; 3] = Default::default();

        let dispatch_outputs = |idx: usize,
                                now: u64,
                                outputs: Vec<Output<PublicKey, Sha256Digest>>,
                                states_ref: &[SimState],
                                fin_ref: &mut [BTreeMap<View, Candidate<Sha256Digest>>; 3],
                                known_ref: &mut BTreeMap<Id, Candidate<Sha256Digest>>,
                                votes_ref: &mut [BTreeSet<(View, bool)>; 3],
                                q: &mut BTreeMap<(u64, u64), Ev>,
                                seq_ref: &mut u64| {
            let from = Participant::from_usize(idx);
            let mut push = |t: u64, ev: Ev| {
                *seq_ref += 1;
                q.insert((t, *seq_ref), ev);
            };
            for out in outputs {
                match out {
                    Output::Broadcast(vote) => {
                        if let Some(c) = vote.candidate() {
                            known_ref.insert(c.id(), c.clone());
                        }
                        let v = vote.view();
                        let leader_v = states_ref[0].leader(v).get() as usize;
                        let stmt = Statement::from(vote);
                        for to in 0..3 {
                            if to == idx {
                                continue;
                            }
                            let delay = if leader_v < 3
                                && idx == leader_v
                                && to == slow_voter_for(v, leader_v)
                            {
                                SLOW
                            } else {
                                FAST
                            };
                            push(
                                now + delay,
                                Ev::Deliver {
                                    from,
                                    to,
                                    msg: WireMsg::Single(stmt.clone()),
                                },
                            );
                        }
                        push(now + FAST, Ev::ByzDeliver { from, stmt });
                    }
                    Output::BroadcastFinalized(c) => {
                        known_ref.insert(c.id(), c.clone());
                        let v = c.view();
                        let leader_v = states_ref[0].leader(v).get() as usize;
                        for to in (0..3).filter(|&to| to != idx) {
                            let delay = if leader_v < 3
                                && idx == leader_v
                                && to == slow_voter_for(v, leader_v)
                            {
                                SLOW
                            } else {
                                FAST
                            };
                            push(
                                now + delay,
                                Ev::Deliver {
                                    from,
                                    to,
                                    msg: WireMsg::Single(Statement::Finalized(c.clone())),
                                },
                            );
                        }
                    }
                    Output::BroadcastBatch(batch) => {
                        let cv = states_ref[idx].current_view();
                        let leader_cv = states_ref[0].leader(cv).get() as usize;
                        for to in 0..3 {
                            if to == idx {
                                continue;
                            }
                            let delay = if leader_cv < 3
                                && idx == leader_cv
                                && to == slow_voter_for(cv, leader_cv)
                            {
                                SLOW
                            } else {
                                FAST
                            };
                            push(
                                now + delay,
                                Ev::Deliver {
                                    from,
                                    to,
                                    msg: WireMsg::Batch(batch.clone()),
                                },
                            );
                        }
                    }
                    Output::Propose(ctx) => {
                        push(
                            now + APP_DELAY,
                            Ev::Propose {
                                node: idx,
                                view: ctx.round.view(),
                            },
                        );
                    }
                    Output::Verify {
                        context,
                        candidate_id,
                        ..
                    } => {
                        push(
                            now + APP_DELAY,
                            Ev::Verify {
                                node: idx,
                                view: context.round.view(),
                                cand_id: candidate_id,
                            },
                        );
                    }
                    Output::Certify { round, payload } => {
                        push(
                            now + APP_DELAY,
                            Ev::Certify {
                                node: idx,
                                round,
                                payload,
                            },
                        );
                    }
                    Output::Entered { view, .. } => {
                        push(
                            now + T_L,
                            Ev::Timeout {
                                node: idx,
                                view,
                                reason: TimeoutReason::Leader,
                            },
                        );
                        push(
                            now + T_A,
                            Ev::Timeout {
                                node: idx,
                                view,
                                reason: TimeoutReason::Certification,
                            },
                        );
                    }
                    Output::Record(Record::Finalized { candidate, .. }) => {
                        known_ref.insert(candidate.id(), candidate.clone());
                        fin_ref[idx].insert(candidate.view(), candidate);
                    }
                    Output::Record(Record::Vote(Vote::Notarize(c))) => {
                        votes_ref[idx].insert((c.view(), false));
                    }
                    Output::Record(Record::Vote(Vote::Finalize(c, _))) => {
                        votes_ref[idx].insert((c.view(), true));
                    }
                    Output::Block { sender, reason } => {
                        assert!(
                            sender == byz,
                            "seed={}: honest {} blocked honest {} ({:?})",
                            seed,
                            idx,
                            sender,
                            reason
                        );
                    }
                    _ => {}
                }
            }
        };

        // Boot all 3 honest nodes at t = 0 and start periodic summary ticks.
        for i in 0..3 {
            let out = states[i].end_replay();
            dispatch_outputs(
                i,
                0,
                out,
                &states,
                &mut finalized_by_node,
                &mut known_cands,
                &mut own_votes,
                &mut queue,
                &mut seq,
            );
            schedule(&mut queue, &mut seq, T_S, Ev::Summary { node: i });
        }

        // Run until view 8 is reached (covering at least 6 honest-led views) or t = 15_000.
        let target_views = 8u64;
        while let Some(((now, _), ev)) = queue.pop_first() {
            if now > 15_000 {
                break;
            }
            if states.iter().all(|s| s.current_view().get() > target_views)
                && finalized_by_node
                    .iter()
                    .all(|m| m.keys().any(|v| v.get() >= target_views - 1))
            {
                break;
            }
            match ev {
                Ev::Deliver { from, to, msg } => {
                    let out = match msg {
                        WireMsg::Single(s) => states[to].statement(from, s),
                        WireMsg::Batch(b) => states[to].batch(from, b),
                        WireMsg::Have(r) => states[to].have(from, r),
                        WireMsg::Finalization(f) => states[to].finalization(from, f),
                    };
                    dispatch_outputs(
                        to,
                        now,
                        out,
                        &states,
                        &mut finalized_by_node,
                        &mut known_cands,
                        &mut own_votes,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::ByzDeliver { from, stmt } => {
                    // Byzantine votes Notarize (upon leader's Notarize) and Notarized (upon Q1),
                    // never Finalize or Finalized.
                    if let Statement::Notarize(c) = stmt {
                        let v = c.view();
                        let leader_v = states[0].leader(v);
                        let id = c.id();
                        let set = byz_notarize_seen.entry(id).or_default();
                        set.insert(from);
                        if from == leader_v
                            && (leader_v.get() as usize) < 3
                            && byz_sent_notarize.insert(v)
                        {
                            set.insert(byz);
                            for to in 0..3 {
                                schedule(
                                    &mut queue,
                                    &mut seq,
                                    now + FAST,
                                    Ev::Deliver {
                                        from: byz,
                                        to,
                                        msg: WireMsg::Single(Statement::Notarize(c.clone())),
                                    },
                                );
                            }
                        }
                        if set.len() >= 3 && byz_sent_notarized.insert(id) {
                            for to in 0..3 {
                                schedule(
                                    &mut queue,
                                    &mut seq,
                                    now + FAST,
                                    Ev::Deliver {
                                        from: byz,
                                        to,
                                        msg: WireMsg::Single(Statement::Notarized(c.clone())),
                                    },
                                );
                            }
                        }
                    }
                }
                Ev::Propose { node, view } => {
                    let mut buf = [0u8; 32];
                    buf[..8].copy_from_slice(&next_nonce.to_be_bytes());
                    buf[8..16].copy_from_slice(&seed.to_be_bytes());
                    next_nonce += 1;
                    let out = states[node].proposed(view, Some(Sha256Digest::from(buf)));
                    dispatch_outputs(
                        node,
                        now,
                        out,
                        &states,
                        &mut finalized_by_node,
                        &mut known_cands,
                        &mut own_votes,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::Verify {
                    node,
                    view,
                    cand_id,
                } => {
                    let out = states[node].verified(view, cand_id, true);
                    dispatch_outputs(
                        node,
                        now,
                        out,
                        &states,
                        &mut finalized_by_node,
                        &mut known_cands,
                        &mut own_votes,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::Certify {
                    node,
                    round,
                    payload,
                } => {
                    let out = states[node].certified(round, payload, true);
                    dispatch_outputs(
                        node,
                        now,
                        out,
                        &states,
                        &mut finalized_by_node,
                        &mut known_cands,
                        &mut own_votes,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::Timeout { node, view, reason } => {
                    if states[node].current_view() == view {
                        let out = states[node].timeout(view, reason);
                        dispatch_outputs(
                            node,
                            now,
                            out,
                            &states,
                            &mut finalized_by_node,
                            &mut known_cands,
                            &mut own_votes,
                            &mut queue,
                            &mut seq,
                        );
                    }
                }
                Ev::Summary { node } => {
                    let out = states[node].summary_tick();
                    dispatch_outputs(
                        node,
                        now,
                        out,
                        &states,
                        &mut finalized_by_node,
                        &mut known_cands,
                        &mut own_votes,
                        &mut queue,
                        &mut seq,
                    );
                    schedule(&mut queue, &mut seq, now + T_S, Ev::Summary { node });
                }
            }
        }

        // Expand each honest node's finalized chain (direct Finalized records plus their
        // parent_id ancestors: a node whose slow link delays a Finalize(v) may finalize v+1
        // first and learn v as its ancestor under R8).
        let mut finalized_chain: [BTreeMap<View, Candidate<Sha256Digest>>; 3] = Default::default();
        for i in 0..3 {
            if let Some(tip) = finalized_by_node[i].values().next_back() {
                let mut cur = tip.clone();
                while !cur.view().is_zero() {
                    finalized_chain[i].insert(cur.view(), cur.clone());
                    if cur.parent_view.is_zero() {
                        break;
                    }
                    cur = known_cands
                        .get(&cur.parent_id)
                        .expect("parent of finalized candidate must exist")
                        .clone();
                }
            }
        }

        // Every honest-led view in 1..=target_views MUST be finalized at ALL THREE honest nodes
        // and decided locally (not only as an ancestor) at >= 2 of them. Its slow voter casts
        // Finalize without its own Notarize: it notarizes and certifies the candidate from the
        // other votes, and leaves the view before the leader's proposal reaches it.
        let mut honest_led_checked = 0usize;
        for v_num in 1..=target_views {
            let v = View::new(v_num);
            let leader_v = states[0].leader(v).get() as usize;
            if leader_v < 3 {
                honest_led_checked += 1;
                let local_count = (0..3)
                    .filter(|&i| finalized_by_node[i].contains_key(&v))
                    .count();
                assert!(
                    local_count >= 2,
                    "seed={}: honest-led view {} had only {} local decisions (finalized={:?})",
                    seed,
                    v,
                    local_count,
                    finalized_by_node
                        .iter()
                        .map(|m| m.keys().collect::<Vec<_>>())
                        .collect::<Vec<_>>()
                );
                let slow = slow_voter_for(v, leader_v);
                assert!(
                    own_votes[slow].contains(&(v, true)) && !own_votes[slow].contains(&(v, false)),
                    "seed={seed}: slow voter {slow} of view {v} must cast Finalize without Notarize"
                );
                for (i, chain) in finalized_chain.iter().enumerate() {
                    assert!(
                        chain.contains_key(&v),
                        "seed={}: honest-led view {} was NOT on finalized chain of honest node {} (chain={:?})",
                        seed,
                        v,
                        i,
                        chain.keys().collect::<Vec<_>>()
                    );
                }
                assert_eq!(finalized_chain[0][&v], finalized_chain[1][&v]);
                assert_eq!(finalized_chain[1][&v], finalized_chain[2][&v]);
            }
        }
        assert!(honest_led_checked >= 5);
    }
}

/// General lossy adversarial simulation across n = 4, 5, 6, 7, 10 with `seeds_per_n` seeds for
/// each size: 2,000 seeds in total for the pure variant and 300 for the signed one. It requires
/// at least one torn sync, and for the pure variant one of a turn with a `Fast` record. It
/// returns the number of blocks for a `Finalize` signature that failed verification.
fn run_lossy_adversarial<F: SimFinalizer>(seeds_per_n: u64) -> usize {
    let mut torn_syncs = 0;
    let mut torn_syncs_with_fast = 0;
    let mut invalid_signature_blocks = 0;
    for n in [4usize, 5, 6, 7, 10] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..seeds_per_n {
            let full_seed = 80_000 + (n as u64) * 10_000 + seed;
            let mut sim = Sim::<F>::new(
                full_seed,
                n,
                f,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::EquivocatingAndChaos,
            );
            sim.run_adversarial_phase(120, 0.35);
            torn_syncs += sim.torn_syncs;
            torn_syncs_with_fast += sim.torn_syncs_with_fast;
            sim.run_fair_suffix(2);
            check_reports(&sim, 0..sim.honest_count);
            invalid_signature_blocks += sim.invalid_signature_blocks;
        }
    }
    assert!(torn_syncs > 0);
    assert!(F::TRANSFER.finalizations() || torn_syncs_with_fast > 0);
    invalid_signature_blocks
}

#[test]
fn sim_lossy_adversarial_many_seeds_and_sizes() {
    run_lossy_adversarial::<Unsigned>(400);
}

/// The general lossy adversarial simulation with signed finalize votes and certificate hand-over.
/// Faulty signatures fail quorum attempts, so honest nodes block their senders.
#[test]
fn sim_signed_lossy_adversarial_many_seeds_and_sizes() {
    assert!(run_lossy_adversarial::<SignedEd>(60) > 0);
}

/// Certify-false and certify-never-answers under lossy links.
fn run_certify_false_and_never<F: SimFinalizer>(seeds: u64) {
    for policy in [
        CertifyPolicy::FalseOnView(View::new(1)),
        CertifyPolicy::NeverOnView(View::new(1)),
    ] {
        for seed in 0..seeds {
            let mut sim = Sim::<F>::new(90_000 + seed, 4, 1, policy, ByzantinePolicy::Silent);
            sim.run_adversarial_phase(100, 0.3);
            sim.run_fair_suffix(2);
            for node in &sim.nodes {
                assert!(!node.finalized.contains_key(&View::new(1)));
            }
        }
    }
}

#[test]
fn sim_certify_false_and_never_answers_lossy() {
    run_certify_false_and_never::<Unsigned>(250);
}

/// Certify-false and certify-never-answers under lossy links with signed finalize votes.
#[test]
fn sim_signed_certify_false_and_never_answers_lossy() {
    run_certify_false_and_never::<SignedEd>(15);
}

/// Exercises a returning node and three nodes locked in one view (n = 7, f = 2, Q = 5, W = 3):
/// - Honest A, C, D, E nullify view 1 with Z1 while honest L is offline, so the candidate p of
///   view u = 2 does not sit directly on the floor and gives no private exit.
/// - Honest A, C, D, E vote p in view u while honest L is offline.
/// - Z1 sends Notarize(p) to A, C, D, E so all four reach Q1(p), certify p, and lock (Finalize(p)),
///   holding N(p) = 4 < Q = 5.
/// - Z1 sends Finalize(p) to A only, so only A finalizes p and enters u + 1.
/// - Under the pure variant, L returns and receives W = 3 Finalized(p) statements from Z1, Z2,
///   and A before any Notarized(p)/Finalize(p) from C, D, E, adopting statement floor p with no
///   own vote in u. Z1 and Z2 go silent. L's Finalized(p) statement, broadcast at its decision
///   and in its summaries, completes FV(p) at locked C, D, E so they leave view u.
/// - Under the signed-finalize variant, A's Finalized(p) statement finalizes nothing. At the
///   next ticks, A hands its certificate for p to C, D, E, which install it and leave view u by
///   finalized(p) while L is offline. L then returns and installs p from a hand-over with no own
///   vote in u.
/// - Every honest node finalizes views strictly above u.
fn run_returning_node_closes_view<F: SimFinalizer>() {
    let mut tested = 0u64;
    let mut seed = 0u64;
    while tested < 5 {
        let mut sim = Sim::<F>::new(
            230_000 + seed,
            7,
            2,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        seed += 1;

        let u = View::new(2);
        let next = View::new(3);
        let leader_idx = sim.nodes[0].state.leader(u).get() as usize;
        if leader_idx >= 5 {
            // Require an honest leader for view u (A).
            continue;
        }
        tested += 1;

        let a_idx = leader_idx;
        let l_idx = (a_idx + 1) % 5;
        let cde: Vec<usize> = (0..5).filter(|&i| i != a_idx && i != l_idx).collect();
        let acde: Vec<usize> = (0..5).filter(|&i| i != l_idx).collect();
        let z1 = Participant::new(5);
        let z2 = Participant::new(6);

        // L is offline during views 1 and u.
        sim.nodes[l_idx].online = false;

        // A, C, D, E and Z1 nullify view 1.
        let round1 = Round::new(sim.epoch, View::new(1));
        for &idx in &acde {
            sim.fire_timeout(idx, TimeoutReason::Certification);
            sim.enqueue(z1, idx, WireMsg::Single(Statement::Nullify(round1)));
            sim.enqueue(z1, idx, WireMsg::Single(Statement::Nullified(round1)));
        }
        sim.drain_messages_only(500);
        for &idx in &acde {
            assert_eq!(sim.nodes[idx].state.current_view(), u);
        }

        // A proposes p in view u.
        let ctx = sim.nodes[a_idx]
            .pending_propose
            .take()
            .expect("honest leader A must have pending_propose in view u");
        let payload = sim.next_digest();
        let p = Candidate::new(ctx.round, View::zero(), sim.genesis.id(), payload);
        let out = sim.propose(a_idx, &ctx, payload);
        sim.process_outputs(a_idx, out);

        // Z1 sends Notarize(p) to A, C, D, E so all four reach Q1(p) = 5 once A, C, D, E vote.
        for &idx in &acde {
            sim.enqueue(z1, idx, WireMsg::Single(Statement::Notarize(p.clone())));
        }

        // Deliver votes and answer verify/certify among A, C, D, E until quiescent in view u.
        sim.drain_steps(500);
        for &idx in &acde {
            assert_eq!(sim.nodes[idx].state.current_view(), u);
            assert_eq!(
                sim.nodes[idx].state.highest_finalized().view(),
                View::zero()
            );
            assert!(
                sim.nodes[idx]
                    .state
                    .own_votes(u)
                    .iter()
                    .any(|v| matches!(v, Vote::Finalize(c, _) if *c == p)),
                "seed={}: node {idx} must be locked on p in view {u}",
                sim.seed
            );
        }

        // Z1 sends Finalize(p) to A only so only A reaches Q = 5 and finalizes p.
        let z1_sig = F::finalize_sig(&sim.all_schemes[5], &p, true);
        let out_a = sim.nodes[a_idx]
            .state
            .vote(z1, Vote::Finalize(p.clone(), z1_sig));
        sim.process_outputs(a_idx, out_a);
        sim.check_invariants();

        // Drain any remaining in-flight messages among A, C, D, E without answering view-2 proposals.
        sim.drain_messages_only(500);
        assert_eq!(sim.nodes[a_idx].state.highest_finalized(), &p);
        assert_eq!(sim.nodes[a_idx].state.current_view(), next);
        for &idx in &cde {
            assert_eq!(sim.nodes[idx].state.current_view(), u);
            assert_eq!(
                sim.nodes[idx].state.highest_finalized().view(),
                View::zero()
            );
        }

        if F::TRANSFER.finalizations() {
            // At the next ticks, A answers the Have of C, D, E with its certificate for p. They
            // install it and leave view u by finalized(p), not by a nullification.
            sim.fire_summary_tick(a_idx);
            for &idx in &cde {
                sim.fire_summary_tick(idx);
            }
            sim.drain_messages_only(500);
            for &idx in &cde {
                assert_eq!(sim.nodes[idx].state.highest_finalized(), &p);
                assert_eq!(sim.nodes[idx].state.current_view(), next);
                assert!(!sim.nodes[idx].journal.iter().any(|r| matches!(
                    r,
                    Record::Vote(Vote::Nullify(round)) if round.view() == u
                )));
            }

            // L returns and installs p from a hand-over.
            sim.nodes[l_idx].online = true;
            sim.fire_summary_tick(a_idx);
            sim.fire_summary_tick(l_idx);
            sim.drain_messages_only(500);
        } else {
            // L returns and receives Finalized(p) from Z1, Z2, and A's summary BEFORE any votes
            // from C, D, E.
            sim.pool.clear();
            sim.nodes[l_idx].online = true;
            let out_z1 = sim.nodes[l_idx]
                .state
                .statement(z1, Statement::Finalized(p.clone()));
            sim.process_outputs(l_idx, out_z1);
            let out_z2 = sim.nodes[l_idx]
                .state
                .statement(z2, Statement::Finalized(p.clone()));
            sim.process_outputs(l_idx, out_z2);

            // Deliver A's summary batch (starts with Statement::Finalized(p)) directly to L.
            let a_summary = sim.nodes[a_idx].state.build_summary();
            assert!(!a_summary.is_empty());
            for batch in a_summary {
                let out_l = sim.nodes[l_idx]
                    .state
                    .batch(Participant::from_usize(a_idx), batch);
                sim.process_outputs(l_idx, out_l);
            }
        }
        sim.check_invariants();

        assert_eq!(sim.nodes[l_idx].state.highest_finalized(), &p);
        assert_eq!(sim.nodes[l_idx].state.current_view(), next);
        assert!(
            sim.nodes[l_idx].state.own_votes(u).is_empty(),
            "seed={}: L must have no own votes in view u right after adopting floor p",
            sim.seed
        );

        // Z1 and Z2 stay silent forever. Honest summaries and normal execution must unblock C, D, E
        // to leave view u and allow all 5 honest nodes to finalize views strictly above u.
        sim.run_fair_suffix(2);

        for &idx in &cde {
            assert!(
                sim.nodes[idx].state.current_view() > u,
                "seed={}: locked node {idx} failed to leave view {u}",
                sim.seed
            );
        }
        for (idx, node) in sim.nodes.iter().enumerate().take(5) {
            assert!(
                node.state.highest_finalized().view() > u,
                "seed={}: honest node {idx} failed to finalize above view {u}",
                sim.seed
            );
        }
    }
}

#[test]
fn sim_n7_returning_node_statement_floor_closes_view() {
    run_returning_node_closes_view::<Unsigned>();
}

/// Nodes locked in a view leave it by a handed-over certificate under the signed-finalize
/// variant.
#[test]
fn sim_signed_n7_locked_nodes_leave_view_by_handed_over_certificate() {
    run_returning_node_closes_view::<SignedEd>();
}

/// Exercises slow certification on one honest node at n = 4 (honest A, B, C and faulty Z):
/// In every view, B and C certify quickly and send Finalize while Z sends Finalize to A only.
/// A reaches Q = 3 Finalize = {B, C, Z} and moves its floor before its own certify answers.
/// B and C must still finalize instead of advancing views forever with zero finalizations:
/// under the pure variant, A's Finalized(c) statement completes FV(c) at B and C; under the
/// signed-finalize variant, A hands its certificate to B and C at its periodic ticks.
fn run_slow_certify<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
            240_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let a_idx = 0usize;
        let bc = [1usize, 2usize];
        let z = Participant::new(3);
        let mut honest_views_run = 0usize;
        let mut view_num = 1u64;

        while honest_views_run < 6 {
            let v = View::new(view_num);
            let round = Round::new(sim.epoch, v);
            let leader = sim.nodes[0].state.leader(v);
            let l_idx = leader.get() as usize;

            if l_idx >= 3 {
                // Faulty leader view: all honest nodes nullify and advance cleanly.
                for idx in 0..3 {
                    sim.fire_timeout(idx, TimeoutReason::Leader);
                }
                sim.drain_messages_only(500);
                for node in sim.nodes.iter().take(3) {
                    assert_eq!(node.state.current_view(), View::new(view_num + 1));
                }
                view_num += 1;
                continue;
            }
            honest_views_run += 1;

            // Honest leader proposes c_v.
            let ctx = sim.nodes[l_idx]
                .pending_propose
                .take()
                .expect("honest leader must have pending_propose");
            assert_eq!(ctx.round.view(), v);
            let payload = sim.next_digest();
            let c_v = Candidate::new(
                round,
                ctx.parent.0,
                sim.nodes[l_idx].state.highest_finalized().id(),
                payload,
            );
            // Actually capture the exact candidate broadcast by proposed().
            let prop_out = sim.propose(l_idx, &ctx, payload);
            let c_v = prop_out
                .iter()
                .find_map(|o| match o {
                    Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                    _ => None,
                })
                .unwrap_or(c_v);
            sim.process_outputs(l_idx, prop_out);

            // Deliver proposals and verify at followers, holding A's certify while answering B and C.
            for _ in 0..200 {
                sim.drain_messages_only(200);
                let mut did = false;
                for idx in 0..3 {
                    if let Some((vv, cid, parent)) = sim.nodes[idx].pending_verify
                        && vv == v
                        && sim.fetch_for_verify(idx, &cid, parent)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(vv, cid, true);
                        sim.process_outputs(idx, out);
                        did = true;
                    }
                }
                for &idx in &bc {
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, payload)) {
                        assert!(sim.fetch_for_certify(idx, payload));
                        let out = sim.nodes[idx].state.certified(r, payload, true);
                        sim.process_outputs(idx, out);
                        did = true;
                    }
                }
                if !did && sim.pool.is_empty() {
                    break;
                }
            }

            // Z sends Finalize(c_v) to A only, before A's certify answers.
            assert!(
                sim.nodes[a_idx].pending_certify.contains_key(&(v, payload)),
                "seed={seed} v={v}: A must have certify pending"
            );
            let sig = F::finalize_sig(&sim.all_schemes[3], &c_v, true);
            let out_z = sim.nodes[a_idx]
                .state
                .vote(z, Vote::Finalize(c_v.clone(), sig));
            sim.process_outputs(a_idx, out_z);
            sim.drain_messages_only(500);

            assert_eq!(sim.nodes[a_idx].state.highest_finalized(), &c_v);
            for node in sim.nodes.iter().take(3) {
                assert_eq!(node.state.current_view(), View::new(view_num + 1));
            }

            // A's late certify answer at its floor is dropped: A casts no Finalize there.
            assert!(
                sim.nodes[a_idx]
                    .state
                    .certified(round, payload, true)
                    .is_empty()
            );
            assert!(!sim.nodes[a_idx].journal.iter().any(|r| matches!(
                r,
                Record::Vote(Vote::Finalize(c, _)) if *c == c_v
            )));

            sim.fire_all_summary_ticks();
            sim.drain_messages_only(500);
            sim.check_invariants();

            view_num += 1;
        }

        // B and C must have finalized alongside A (not stuck at genesis while views advanced).
        // With signed finalize votes, they hold A's floor through hand-over at each tick.
        for &idx in &bc {
            if F::TRANSFER.finalizations() {
                assert_eq!(
                    sim.nodes[idx].state.highest_finalized(),
                    sim.nodes[a_idx].state.highest_finalized()
                );
            }
            assert!(
                sim.nodes[idx].state.highest_finalized().view().get() >= 6,
                "seed={seed}: honest node {idx} stuck at floor v{} while A reached v{}",
                sim.nodes[idx].state.highest_finalized().view().get(),
                sim.nodes[a_idx].state.highest_finalized().view().get()
            );
        }
    }
}

#[test]
fn sim_n4_slow_certify_statement_closes_finality() {
    run_slow_certify::<Unsigned>(5);
}

/// Slow certification with signed finalize votes: A decides on the signatures of B, C and Z
/// before its certify answers and casts no Finalize at its floor. B and C hold two signatures
/// only and get covering certificates from A at the periodic ticks.
#[test]
fn sim_signed_n4_slow_certify_handover_covers_finality() {
    run_slow_certify::<SignedEd>(5);
}

/// Exercises n = 7 (Q = 5, W = 3) over FIFO links with cyclic leaders Z1, A, B, C, Z2, D, E
/// (Z1, Z2 faulty). Honest node A receives selective faulty Finalize votes at each faulty
/// checkpoint (Z2, Z1), deciding and pruning the segment's honest views before honest node B's
/// delayed FIFO packets arrive at A. B is steered onto a rival candidate in each faulty checkpoint
/// so B cannot finalize it. Every honest node must still reach common finality via A's Finalized
/// statements combined with peers' Finalize votes.
fn run_fixed_laggard_private_checkpoints<F: SimFinalizer>(seeds: u64) {
    use std::collections::VecDeque;

    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
            250_000 + seed,
            7,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        // Assign exact cyclic leader roles Z1, A (X), B (Y), C, Z2, D, E from views 1..=7.
        let cycle: Vec<usize> = (1..=7)
            .map(|v| sim.nodes[0].state.leader(View::new(v)).get() as usize)
            .collect();
        let (z1_idx, x_idx, y_idx, c_idx, z2_idx, d_idx, e_idx) = (
            cycle[0], cycle[1], cycle[2], cycle[3], cycle[4], cycle[5], cycle[6],
        );
        sim.nodes[z1_idx].online = false;
        sim.nodes[z2_idx].online = false;
        let z1 = Participant::from_usize(z1_idx);
        let z2 = Participant::from_usize(z2_idx);
        let y_part = Participant::from_usize(y_idx);
        let h_set = [c_idx, d_idx, e_idx];
        let honest = [x_idx, y_idx, c_idx, d_idx, e_idx];

        let deliver_fifo = |sim: &mut Sim<F>,
                            delay_y_to_x: bool,
                            y_to_x_q: &mut VecDeque<InFlight<F>>| {
            let mut rounds = 0usize;
            while !sim.pool.is_empty() && rounds < 2000 {
                rounds += 1;
                let batch = std::mem::take(&mut sim.pool);
                for pkt in batch {
                    if pkt.to == z1_idx || pkt.to == z2_idx {
                        continue;
                    }
                    if delay_y_to_x && pkt.from == y_part && pkt.to == x_idx {
                        y_to_x_q.push_back(pkt);
                        continue;
                    }
                    let out = match pkt.msg {
                        WireMsg::Single(stmt) => sim.nodes[pkt.to].state.statement(pkt.from, stmt),
                        WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                        WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                        WireMsg::Finalization(f) => {
                            sim.nodes[pkt.to].state.finalization(pkt.from, f)
                        }
                    };
                    sim.process_outputs(pkt.to, out);
                }
            }
        };

        // Establish initial common finalized block at v = 1 (Z1's first slot).
        let round1 = Round::new(sim.epoch, View::new(1));
        let p1 = sim.next_digest();
        let c1 = Candidate::new(round1, View::zero(), sim.genesis.id(), p1);
        sim.known_candidates.insert(c1.id(), c1.clone());
        sim.publish(&c1, honest);
        let mut y_to_x_q: VecDeque<InFlight<F>> = VecDeque::new();
        for &idx in &honest {
            let out = sim.nodes[idx].state.vote(z1, Vote::Notarize(c1.clone()));
            sim.process_outputs(idx, out);
        }
        for _ in 0..50 {
            deliver_fifo(&mut sim, false, &mut y_to_x_q);
            for &idx in &honest {
                if let Some((vv, cid, parent)) = sim.nodes[idx].pending_verify
                    && sim.fetch_for_verify(idx, &cid, parent)
                {
                    sim.nodes[idx].pending_verify = None;
                    let out = sim.nodes[idx].state.verified(vv, cid, true);
                    sim.process_outputs(idx, out);
                }
                if let Some(r) = sim.nodes[idx].pending_certify.remove(&(View::new(1), p1)) {
                    assert!(sim.fetch_for_certify(idx, p1));
                    let out = sim.nodes[idx].state.certified(r, p1, true);
                    sim.process_outputs(idx, out);
                }
            }
        }
        for &idx in &honest {
            assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
            assert_eq!(sim.nodes[idx].state.current_view(), View::new(2));
        }

        // Run 2 full rotations (views 2..=15): segments [A,B,C -> Z2] and [D,E -> Z1].
        let mut last_block = c1;
        for view_num in 2..=15u64 {
            let v = View::new(view_num);
            let round = Round::new(sim.epoch, v);
            let leader_idx = sim.nodes[x_idx].state.leader(v).get() as usize;

            if leader_idx != z1_idx && leader_idx != z2_idx {
                // Honest slot: leader proposes on last_block while every Y -> X packet is delayed FIFO.
                let ctx = sim.nodes[leader_idx]
                    .pending_propose
                    .take()
                    .unwrap_or_else(|| {
                        panic!(
                            "seed={seed} v={v}: honest leader {leader_idx} missing pending_propose"
                        )
                    });
                assert_eq!(ctx.round.view(), v);
                let payload = sim.next_digest();
                let prop_out = sim.propose(leader_idx, &ctx, payload);
                let c_v = prop_out
                    .iter()
                    .find_map(|o| match o {
                        Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                        _ => None,
                    })
                    .expect("honest leader must broadcast Notarize");
                sim.process_outputs(leader_idx, prop_out);
                deliver_fifo(&mut sim, true, &mut y_to_x_q);

                // Both faulty nodes send Notarize(c_v) and Notarized(c_v) only to H and Y.
                for &target in &[c_idx, d_idx, e_idx, y_idx] {
                    for fz in [z1, z2] {
                        let o1 = sim.nodes[target]
                            .state
                            .vote(fz, Vote::Notarize(c_v.clone()));
                        sim.process_outputs(target, o1);
                        let o2 = sim.nodes[target]
                            .state
                            .vote(fz, Vote::Notarized(c_v.clone()));
                        sim.process_outputs(target, o2);
                    }
                }
                for _ in 0..50 {
                    deliver_fifo(&mut sim, true, &mut y_to_x_q);
                    for &idx in &[c_idx, d_idx, e_idx, y_idx] {
                        if let Some((vv, cid, parent)) = sim.nodes[idx].pending_verify
                            && vv == v
                            && sim.fetch_for_verify(idx, &cid, parent)
                        {
                            sim.nodes[idx].pending_verify = None;
                            let out = sim.nodes[idx].state.verified(vv, cid, true);
                            sim.process_outputs(idx, out);
                        }
                        if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, c_v.payload)) {
                            assert!(sim.fetch_for_certify(idx, c_v.payload));
                            let out = sim.nodes[idx].state.certified(r, c_v.payload, true);
                            sim.process_outputs(idx, out);
                        }
                    }
                    // X also verifies if it is in v (e.g. follower on B/C when it has ancestry).
                    if let Some((vv, cid, parent)) = sim.nodes[x_idx].pending_verify
                        && vv == v
                        && sim.fetch_for_verify(x_idx, &cid, parent)
                    {
                        sim.nodes[x_idx].pending_verify = None;
                        let out = sim.nodes[x_idx].state.verified(vv, cid, true);
                        sim.process_outputs(x_idx, out);
                    }
                }
                for &idx in &[c_idx, d_idx, e_idx, y_idx] {
                    assert_eq!(sim.nodes[idx].state.current_view(), View::new(view_num + 1));
                }
                last_block = c_v;
            } else {
                // Faulty checkpoint slot led by Z1 or Z2.
                let f_leader = Participant::from_usize(leader_idx);
                let e_cand =
                    Candidate::new(round, last_block.view(), last_block.id(), sim.next_digest());
                let e_rival =
                    Candidate::new(round, last_block.view(), last_block.id(), sim.next_digest());
                sim.known_candidates.insert(e_cand.id(), e_cand.clone());
                sim.known_candidates.insert(e_rival.id(), e_rival.clone());
                sim.publish(&e_cand, h_set);
                sim.publish(&e_rival, [y_idx]);

                // Steer Y onto rival e_rival BEFORE H's grade-3 traffic for e_cand reaches Y.
                let out_y = sim.nodes[y_idx]
                    .state
                    .vote(f_leader, Vote::Notarize(e_rival.clone()));
                sim.process_outputs(y_idx, out_y);
                if let Some((vv, cid, parent)) = sim.nodes[y_idx].pending_verify
                    && vv == v
                    && cid == e_rival.id()
                    && sim.fetch_for_verify(y_idx, &cid, parent)
                {
                    sim.nodes[y_idx].pending_verify = None;
                    let out = sim.nodes[y_idx].state.verified(vv, cid, true);
                    sim.process_outputs(y_idx, out);
                }
                assert!(
                    sim.nodes[y_idx]
                        .state
                        .own_votes(v)
                        .contains(&Vote::Notarize(e_rival)),
                    "seed={seed} v={v}: Y must have notarized rival e'"
                );
                deliver_fifo(&mut sim, true, &mut y_to_x_q);

                // Send real checkpoint e_cand only to H while Z1 and Z2 help H reach Q1/notarized.
                for &idx in &h_set {
                    for fz in [z1, z2] {
                        let o1 = sim.nodes[idx]
                            .state
                            .vote(fz, Vote::Notarize(e_cand.clone()));
                        sim.process_outputs(idx, o1);
                        let o2 = sim.nodes[idx]
                            .state
                            .vote(fz, Vote::Notarized(e_cand.clone()));
                        sim.process_outputs(idx, o2);
                    }
                }
                for _ in 0..50 {
                    deliver_fifo(&mut sim, true, &mut y_to_x_q);
                    for &idx in &h_set {
                        if let Some((vv, cid, parent)) = sim.nodes[idx].pending_verify
                            && vv == v
                            && sim.fetch_for_verify(idx, &cid, parent)
                        {
                            sim.nodes[idx].pending_verify = None;
                            let out = sim.nodes[idx].state.verified(vv, cid, true);
                            sim.process_outputs(idx, out);
                        }
                        if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, e_cand.payload))
                        {
                            assert!(sim.fetch_for_certify(idx, e_cand.payload));
                            let out = sim.nodes[idx].state.certified(r, e_cand.payload, true);
                            sim.process_outputs(idx, out);
                        }
                    }
                }

                // Both faulty Finalize(e_cand) go ONLY to X -> X decides e_cand and prunes segment.
                for fz in [z1, z2] {
                    let sig = F::finalize_sig(&sim.all_schemes[fz.get() as usize], &e_cand, true);
                    let o = sim.nodes[x_idx]
                        .state
                        .vote(fz, Vote::Finalize(e_cand.clone(), sig));
                    sim.process_outputs(x_idx, o);
                }
                deliver_fifo(&mut sim, true, &mut y_to_x_q);
                assert_eq!(sim.nodes[x_idx].state.highest_finalized(), &e_cand);

                // Now deliver Y's delayed FIFO queue to X (after X already pruned the segment).
                while let Some(pkt) = y_to_x_q.pop_front() {
                    let out = match pkt.msg {
                        WireMsg::Single(stmt) => sim.nodes[pkt.to].state.statement(pkt.from, stmt),
                        WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                        WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                        WireMsg::Finalization(f) => {
                            sim.nodes[pkt.to].state.finalization(pkt.from, f)
                        }
                    };
                    sim.process_outputs(pkt.to, out);
                }
                // Let Y certify e_cand once it holds notarized(e_cand) and exchange summaries.
                for _ in 0..20 {
                    for &idx in &honest {
                        let out = sim.nodes[idx].state.summary_tick();
                        sim.process_outputs(idx, out);
                    }
                    deliver_fifo(&mut sim, false, &mut y_to_x_q);
                    if let Some(r) = sim.nodes[y_idx]
                        .pending_certify
                        .remove(&(v, e_cand.payload))
                    {
                        assert!(sim.fetch_for_certify(y_idx, e_cand.payload));
                        let out = sim.nodes[y_idx].state.certified(r, e_cand.payload, true);
                        sim.process_outputs(y_idx, out);
                    }
                }
                for &idx in &honest {
                    assert_eq!(
                        sim.nodes[idx].state.current_view(),
                        View::new(view_num + 1),
                        "seed={seed} v={v}: honest node {idx} failed to advance"
                    );
                }
                last_block = e_cand;
            }
        }

        let summary: Vec<String> = [
            ("X(A)", x_idx),
            ("Y(B)", y_idx),
            ("C", c_idx),
            ("D", d_idx),
            ("E", e_idx),
        ]
        .iter()
        .map(|&(name, idx)| {
            let views: Vec<u64> = sim.nodes[idx].finalized.keys().map(|v| v.get()).collect();
            format!(
                "{name}=floor:v{}(finalized:{views:?})",
                sim.nodes[idx].state.highest_finalized().view().get()
            )
        })
        .collect();

        // With signed finalize votes, one more tick lets every holder serve its floor certificate,
        // and every honest floor is certified at or above the highest final view.
        if F::TRANSFER.finalizations() {
            for _ in 0..2 {
                for &idx in &honest {
                    let out = sim.nodes[idx].state.summary_tick();
                    sim.process_outputs(idx, out);
                }
                deliver_fifo(&mut sim, false, &mut y_to_x_q);
            }
            let top = honest
                .iter()
                .map(|&idx| sim.nodes[idx].state.highest_finalized().view())
                .max()
                .unwrap();
            for &idx in &honest {
                assert_eq!(
                    sim.nodes[idx].state.highest_finalized().view(),
                    top,
                    "fixed-laggard seed={seed}: honest node {idx} lacks a covering certificate"
                );
            }
        }

        for &idx in &honest {
            let new_finals = sim.nodes[idx]
                .finalized
                .keys()
                .filter(|v| v.get() > 1)
                .count();
            assert!(
                new_finals >= 2,
                "fixed-laggard seed={seed}: honest node {idx} finalized only {new_finals} new blocks above v1 ({})",
                summary.join(", ")
            );
        }
    }
}

#[test]
fn sim_n7_fixed_laggard_private_checkpoints_reach_common_finality() {
    run_fixed_laggard_private_checkpoints::<Unsigned>(3);
}

/// The fixed-laggard schedule with signed finalize votes: X alone holds each checkpoint
/// certificate, and the periodic hand-over covers every honest floor.
#[test]
fn sim_signed_n7_fixed_laggard_private_checkpoints_reach_common_certified_finality() {
    run_fixed_laggard_private_checkpoints::<SignedEd>(3);
}

/// Exercises n = 7 (Q = 5, W = 3) over FIFO links with cyclic leaders X, A, B, C, Y, D, E
/// (X, Y faulty). B, C, E certify quickly (20ms), while A and D certify slowly (150ms > 140ms
/// rotation) except at their own target checkpoints (X -> A, Y -> D). Faulty Finalize votes go
/// only to A at X's slots and only to D at Y's slots, pruning older views before slow certify
/// finishes. B, C, E must still reach common finality by combining their Finalize votes with
/// A's and D's Finalized statements.
fn run_alternating_private_checkpoints<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
            260_000 + seed,
            7,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        // Assign exact cyclic leader roles X, A, B, C, Y, D, E from views 1..=7.
        let cycle: Vec<usize> = (1..=7)
            .map(|v| sim.nodes[0].state.leader(View::new(v)).get() as usize)
            .collect();
        let (x_idx, a_idx, b_idx, c_idx, y_idx, d_idx, e_idx) = (
            cycle[0], cycle[1], cycle[2], cycle[3], cycle[4], cycle[5], cycle[6],
        );
        sim.nodes[x_idx].online = false;
        sim.nodes[y_idx].online = false;
        let x_part = Participant::from_usize(x_idx);
        let y_part = Participant::from_usize(y_idx);
        let honest = [a_idx, b_idx, c_idx, d_idx, e_idx];

        // Track per-(node, view, payload) scheduled certify completion times in ms.
        let mut certify_due: BTreeMap<(usize, View, Sha256Digest), u64> = BTreeMap::new();
        let mut now_ms: u64 = 0;

        let deliver_all_fifo = |sim: &mut Sim<F>| {
            let mut rounds = 0usize;
            while !sim.pool.is_empty() && rounds < 2000 {
                rounds += 1;
                let batch = std::mem::take(&mut sim.pool);
                for pkt in batch {
                    if pkt.to == x_idx || pkt.to == y_idx {
                        continue;
                    }
                    let out = match pkt.msg {
                        WireMsg::Single(stmt) => sim.nodes[pkt.to].state.statement(pkt.from, stmt),
                        WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                        WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                        WireMsg::Finalization(f) => {
                            sim.nodes[pkt.to].state.finalization(pkt.from, f)
                        }
                    };
                    sim.process_outputs(pkt.to, out);
                }
            }
        };

        let schedule_new_certifies =
            |sim: &Sim<F>,
             now_ms: u64,
             certify_due: &mut BTreeMap<(usize, View, Sha256Digest), u64>| {
                for &idx in &honest {
                    for &(cv, payload) in sim.nodes[idx].pending_certify.keys() {
                        certify_due.entry((idx, cv, payload)).or_insert_with(|| {
                            let l_idx = sim.nodes[idx].state.leader(cv).get() as usize;
                            let is_fast = idx == b_idx
                                || idx == c_idx
                                || idx == e_idx
                                || (idx == a_idx && l_idx == x_idx)
                                || (idx == d_idx && l_idx == y_idx);
                            now_ms + if is_fast { 20 } else { 150 }
                        });
                    }
                }
            };

        let mut last_block = sim.genesis.clone();
        // Run 2 full rotations (views 1..=14).
        for view_num in 1..=14u64 {
            let v = View::new(view_num);
            let round = Round::new(sim.epoch, v);
            let leader_idx = sim.nodes[a_idx].state.leader(v).get() as usize;

            let c_v = if leader_idx == x_idx || leader_idx == y_idx {
                let f_leader = Participant::from_usize(leader_idx);
                let cand =
                    Candidate::new(round, last_block.view(), last_block.id(), sim.next_digest());
                sim.known_candidates.insert(cand.id(), cand.clone());
                sim.publish(&cand, honest);
                for &idx in &honest {
                    let out = sim.nodes[idx]
                        .state
                        .vote(f_leader, Vote::Notarize(cand.clone()));
                    sim.process_outputs(idx, out);
                }
                cand
            } else {
                let ctx = sim.nodes[leader_idx]
                    .pending_propose
                    .take()
                    .unwrap_or_else(|| {
                        panic!(
                            "seed={seed} v={v}: honest leader {leader_idx} missing pending_propose"
                        )
                    });
                assert_eq!(ctx.round.view(), v);
                let payload = sim.next_digest();
                let prop_out = sim.propose(leader_idx, &ctx, payload);
                let cand = prop_out
                    .iter()
                    .find_map(|o| match o {
                        Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                        _ => None,
                    })
                    .expect("honest leader must broadcast Notarize");
                sim.process_outputs(leader_idx, prop_out);
                cand
            };

            // X and Y promptly send Notarize and Notarized to all honest nodes (no Finalize here).
            deliver_all_fifo(&mut sim);
            for &idx in &honest {
                for fz in [x_part, y_part] {
                    let o1 = sim.nodes[idx].state.vote(fz, Vote::Notarize(c_v.clone()));
                    sim.process_outputs(idx, o1);
                    let o2 = sim.nodes[idx].state.vote(fz, Vote::Notarized(c_v.clone()));
                    sim.process_outputs(idx, o2);
                }
            }
            for _ in 0..30 {
                deliver_all_fifo(&mut sim);
                for &idx in &honest {
                    if let Some((vv, cid, parent)) = sim.nodes[idx].pending_verify
                        && vv == v
                        && sim.fetch_for_verify(idx, &cid, parent)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(vv, cid, true);
                        sim.process_outputs(idx, out);
                    }
                }
            }
            schedule_new_certifies(&sim, now_ms, &mut certify_due);

            // Advance 20ms: fast certifies (B, C, E, plus A at X and D at Y) complete.
            now_ms += 20;
            for _ in 0..10 {
                let ready: Vec<(usize, View, Sha256Digest)> = certify_due
                    .iter()
                    .filter(|(_, due)| **due <= now_ms)
                    .map(|(&k, _)| k)
                    .collect();
                for key @ (idx, cv, payload) in ready {
                    certify_due.remove(&key);
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&(cv, payload)) {
                        assert!(sim.fetch_for_certify(idx, payload));
                        let out = sim.nodes[idx].state.certified(r, payload, true);
                        sim.process_outputs(idx, out);
                    }
                }
                deliver_all_fifo(&mut sim);
                // Selective faulty Finalize votes: X's slot -> A only, Y's slot -> D only.
                if leader_idx == x_idx {
                    for fz in [x_part, y_part] {
                        let sig = F::finalize_sig(&sim.all_schemes[fz.get() as usize], &c_v, true);
                        let out = sim.nodes[a_idx]
                            .state
                            .vote(fz, Vote::Finalize(c_v.clone(), sig));
                        sim.process_outputs(a_idx, out);
                    }
                    deliver_all_fifo(&mut sim);
                } else if leader_idx == y_idx {
                    for fz in [x_part, y_part] {
                        let sig = F::finalize_sig(&sim.all_schemes[fz.get() as usize], &c_v, true);
                        let out = sim.nodes[d_idx]
                            .state
                            .vote(fz, Vote::Finalize(c_v.clone(), sig));
                        sim.process_outputs(d_idx, out);
                    }
                    deliver_all_fifo(&mut sim);
                }
                schedule_new_certifies(&sim, now_ms, &mut certify_due);
            }

            // Exchange summaries from all 5 honest nodes.
            for &idx in &honest {
                let out = sim.nodes[idx].state.summary_tick();
                sim.process_outputs(idx, out);
            }
            deliver_all_fifo(&mut sim);
            // Prune any certify_due entries dropped by Output::Pruned.
            certify_due.retain(|&(idx, cv, payload), _| {
                sim.nodes[idx].pending_certify.contains_key(&(cv, payload))
            });
            last_block = c_v;
        }

        let summary: Vec<String> = [
            ("A", a_idx),
            ("B", b_idx),
            ("C", c_idx),
            ("D", d_idx),
            ("E", e_idx),
        ]
        .iter()
        .map(|&(name, idx)| {
            let views: Vec<u64> = sim.nodes[idx].finalized.keys().map(|v| v.get()).collect();
            format!(
                "{name}=floor:v{}(finalized:{views:?})",
                sim.nodes[idx].state.highest_finalized().view().get()
            )
        })
        .collect();

        // With signed finalize votes, one more tick lets every holder serve its floor certificate,
        // and every honest floor is certified at or above the highest final view.
        if F::TRANSFER.finalizations() {
            for _ in 0..2 {
                for &idx in &honest {
                    let out = sim.nodes[idx].state.summary_tick();
                    sim.process_outputs(idx, out);
                }
                deliver_all_fifo(&mut sim);
            }
            let top = honest
                .iter()
                .map(|&idx| sim.nodes[idx].state.highest_finalized().view())
                .max()
                .unwrap();
            for &idx in &honest {
                assert_eq!(
                    sim.nodes[idx].state.highest_finalized().view(),
                    top,
                    "alternating-checkpoints seed={seed}: honest node {idx} lacks a covering certificate"
                );
            }
        }

        for &idx in &honest {
            let new_finals = sim.nodes[idx].finalized.len();
            assert!(
                new_finals >= 2,
                "alternating-checkpoints seed={seed}: honest node {idx} finalized only {new_finals} new blocks above genesis ({})",
                summary.join(", ")
            );
        }
    }
}

#[test]
fn sim_n7_alternating_private_checkpoints_reach_common_finality() {
    run_alternating_private_checkpoints::<Unsigned>(3);
}

/// The alternating schedule with signed finalize votes: A or D alone holds each checkpoint
/// certificate, and the periodic hand-over covers every honest floor.
#[test]
fn sim_signed_n7_alternating_private_checkpoints_reach_common_certified_finality() {
    run_alternating_private_checkpoints::<SignedEd>(3);
}

/// Recovery of a returning member by periodic hand-over alone (n = 4, signed finalize votes).
///
/// A, B and C finalize more than 16 views while D is offline, so D misses every live decision.
/// The chain pauses with A as the only online holder of its floor certificate and floor block.
/// D returns with no journal. Statements between A and D are lost in both directions, so only
/// Have and certificates reach the peer. A's first answer to D is lost, and D's own Have at the
/// next ticks draws the certificate that D installs. Have(0) repeated within one tick of A then
/// draws no second certificate.
///
/// While D is offline again, A, B and C notarize a child of the floor and the application
/// holds back their certify answers. A, B and C go offline, and D receives their summaries and
/// the child's block. D's certify of the child waits for the floor block, which only A, B and
/// C hold, and answers once A is back. After the chain resumes, D finalizes above the
/// installed floor.
#[test]
fn sim_signed_n4_returning_member_recovers_by_handover_alone() {
    for seed in 0..5u64 {
        let mut sim = Sim::<SignedEd>::new(
            270_000 + seed,
            4,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let (a, b, c, d) = (0usize, 1usize, 2usize, 3usize);
        let d_part = Participant::from_usize(d);
        sim.nodes[d].online = false;
        while sim.nodes[a].state.highest_finalized().view().get() <= 17 {
            sim.run_fair_suffix(2);
        }
        let floor = sim.nodes[a].state.highest_finalized().clone();
        assert!(sim.blocks[&floor.payload].holders.contains(&a));

        // Pause: B and C stop, and A alone serves its floor certificate and block.
        sim.nodes[b].online = false;
        sim.nodes[c].online = false;
        sim.pool.clear();
        sim.nodes[d].online = true;
        let out = sim.nodes[d].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
        sim.process_outputs_inner(d, out, true);

        // Delivers every queued message, except statements to or from D and, once, a
        // certificate for D. Returns the number of certificates delivered to D.
        let deliver = |sim: &mut Sim<SignedEd>, drop_reply: &mut bool| {
            let mut delivered = 0usize;
            while !sim.pool.is_empty() {
                for pkt in std::mem::take(&mut sim.pool) {
                    if !sim.nodes[pkt.to].online {
                        continue;
                    }
                    let out = match pkt.msg {
                        WireMsg::Single(_) | WireMsg::Batch(_)
                            if pkt.from == d_part || pkt.to == d =>
                        {
                            continue;
                        }
                        WireMsg::Finalization(_) if pkt.to == d && *drop_reply => {
                            *drop_reply = false;
                            continue;
                        }
                        WireMsg::Single(s) => sim.nodes[pkt.to].state.statement(pkt.from, s),
                        WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                        WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                        WireMsg::Finalization(f) => {
                            if pkt.to == d {
                                delivered += 1;
                            }
                            sim.nodes[pkt.to].state.finalization(pkt.from, f)
                        }
                    };
                    sim.process_outputs(pkt.to, out);
                }
            }
            delivered
        };

        // First ticks: A answers D's Have(0), and the answer is lost.
        let mut drop_reply = true;
        sim.fire_summary_tick(a);
        sim.fire_summary_tick(d);
        assert_eq!(deliver(&mut sim, &mut drop_reply), 0);
        assert!(!drop_reply, "seed={seed}: A must answer D's first Have");
        assert_eq!(sim.nodes[d].state.highest_finalized().view(), View::zero());

        // At the next ticks, D's own Have draws one certificate, and D installs A's floor.
        sim.fire_summary_tick(a);
        sim.fire_summary_tick(d);
        assert_eq!(deliver(&mut sim, &mut drop_reply), 1);
        assert_eq!(sim.nodes[d].state.highest_finalized(), &floor);
        assert!(!sim.blocks[&floor.payload].holders.contains(&d));

        // Have(0) repeated within A's tick draws nothing.
        for _ in 0..3 {
            sim.enqueue(
                d_part,
                a,
                WireMsg::Have(Round::new(sim.epoch, View::zero())),
            );
        }
        assert_eq!(deliver(&mut sim, &mut drop_reply), 0);

        // While D is offline, A, B and C notarize a child of the floor. Their certify answers
        // wait, so nothing above the floor finalizes.
        sim.nodes[d].online = false;
        sim.nodes[b].online = true;
        sim.nodes[c].online = true;
        sim.certify_policy = CertifyPolicy::NeverAbove(floor.view());
        let child = |sim: &Sim<SignedEd>| {
            sim.nodes[a].notarized.values().flatten().find_map(|id| {
                let cand = &sim.known_candidates[id];
                (cand.parent_id == floor.id()).then(|| cand.clone())
            })
        };
        let mut next = None;
        for _ in 0..20 {
            sim.drain_steps(500);
            next = child(&sim);
            if next.is_some() {
                break;
            }
            for x in [a, b, c] {
                sim.fire_timeout(x, TimeoutReason::Certification);
            }
        }
        let next = next.expect("A, B and C notarize a child of the floor");
        assert_eq!(sim.nodes[a].state.highest_finalized(), &floor);

        // A, B and C go offline. D receives their summaries and the child's block. Its certify
        // of the child cannot answer without the floor block.
        for x in [a, b, c] {
            sim.nodes[x].online = false;
        }
        sim.pool.clear();
        sim.certify_policy = CertifyPolicy::AlwaysTrue;
        sim.nodes[d].online = true;
        for x in [a, b, c] {
            for batch in sim.nodes[x].state.build_summary() {
                let out = sim.nodes[d].state.batch(Participant::from_usize(x), batch);
                sim.process_outputs(d, out);
            }
        }
        sim.publish(&next, [d]);
        let key = (next.view(), next.payload);
        assert!(
            sim.nodes[d].pending_certify.contains_key(&key),
            "seed={seed}: D must request certify of the child"
        );
        sim.drain_steps(300);
        assert!(sim.nodes[d].pending_certify.contains_key(&key));
        assert!(!sim.can_certify_payload(d, next.payload));

        // Once A, a holder of the floor block, is back, D fetches it and certifies the child.
        sim.nodes[a].online = true;
        sim.drain_steps(300);
        assert!(sim.blocks[&floor.payload].holders.contains(&d));
        assert!(sim.nodes[d].journal.iter().any(|r| matches!(
            r,
            Record::Certified { round, payload, success: true }
                if round.view() == next.view() && *payload == next.payload
        )));

        // The chain resumes and D finalizes above the installed floor.
        sim.nodes[b].online = true;
        sim.nodes[c].online = true;
        sim.run_fair_suffix(1);
        assert!(
            sim.nodes[d].state.highest_finalized().view() > floor.view(),
            "seed={seed}: D must finalize above the installed floor"
        );
    }
}

/// A faulty node collects the `Finalize` votes of view 1 (n = 4, signed finalize votes). Honest
/// nodes 0 and 1 lock on c1, which is Q - f honest votes, while honest node 2 sees nothing and
/// nullifies view 1 on its timeout. Either faulty node 3 hands its vote to node 0 alone, so only
/// node 0 decides c1, or node 3 assembles a valid certificate for c1 that no honest node ever
/// receives. The checks after each step require every honest decision to lie on one chain with
/// c1 and with the private certificate, through losses, restarts and the fair suffix.
#[test]
fn sim_signed_n4_collector_only_finalize_stays_on_the_locked_chain() {
    for private_collector in [false, true] {
        for seed in 0..40u64 {
            let mut sim = Sim::<SignedEd>::new(
                210_000 + u64::from(private_collector) * 1000 + seed,
                4,
                1,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let r1 = Round::new(sim.epoch, View::new(1));
            let leader = sim.nodes[0].state.leader(View::new(1));
            assert_eq!(leader, Participant::new(1), "node 1 leads view 1");
            let payload = sim.next_digest();
            let c1 = Candidate::new(r1, View::zero(), sim.genesis.id(), payload);
            sim.known_candidates.insert(c1.id(), c1.clone());

            // Nodes 0 and 1 lock on c1 while node 2 sees nothing and times out.
            sim.drop_rate = 1.0;
            let ctx = sim.nodes[1].pending_propose.take().unwrap();
            let out = sim.propose(1, &ctx, payload);
            sim.process_outputs(1, out);
            let out = sim.nodes[0].state.vote(leader, Vote::Notarize(c1.clone()));
            sim.process_outputs(0, out);
            if let Some((v, id, _)) = sim.nodes[0].pending_verify.take() {
                let out = sim.nodes[0].state.verified(v, id, true);
                sim.process_outputs(0, out);
            }
            for (target, peers) in [(0usize, [1u32, 3]), (1usize, [0u32, 3])] {
                for p in peers {
                    let out = sim.nodes[target]
                        .state
                        .vote(Participant::new(p), Vote::Notarize(c1.clone()));
                    sim.process_outputs(target, out);
                }
                let out = sim.nodes[target].state.certified(r1, payload, true);
                sim.process_outputs(target, out);
            }
            sim.fire_timeout(2, TimeoutReason::Certification);
            sim.pool.clear();
            assert!(
                sim.lockers[&(c1.view(), c1.id())].len() >= sim.nodes[0].state.quorum() - sim.f,
                "seed={seed}: Q - f honest nodes must lock on c1"
            );

            let own_sig = |sim: &Sim<SignedEd>, idx: usize| {
                sim.nodes[idx]
                    .state
                    .own_votes(View::new(1))
                    .into_iter()
                    .find_map(|v| match v {
                        Vote::Finalize(_, s) => Some(s),
                        _ => None,
                    })
                    .expect("node cast Finalize")
            };
            let sig0 = own_sig(&sim, 0);
            let sig1 = own_sig(&sim, 1);
            let sig3 = SignedEd::finalize_sig(&sim.all_schemes[3], &c1, true);
            if private_collector {
                let inner = sim.all_schemes[3]
                    .finalizer()
                    .assemble(
                        [
                            (Participant::new(0), sig0),
                            (Participant::new(1), sig1),
                            (Participant::new(3), sig3),
                        ]
                        .into_iter(),
                    )
                    .expect("the collector assembles a certificate");
                let fin = Finalization {
                    proposal: c1.proposal(),
                    certificate: Certificate::Finalization {
                        parent_id: c1.parent_id,
                        certificate: inner,
                    },
                };
                sim.private_certs.push((c1, fin));
                assert!(sim.nodes.iter().all(|n| n.finalized.is_empty()));
            } else {
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::new(1), Vote::Finalize(c1.clone(), sig1));
                sim.process_outputs(0, out);
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::new(3), Vote::Finalize(c1, sig3));
                sim.process_outputs(0, out);
                assert!(sim.nodes[0].finalized.contains_key(&View::new(1)));
                assert!(!sim.nodes[1].finalized.contains_key(&View::new(1)));
                assert!(!sim.nodes[2].finalized.contains_key(&View::new(1)));
            }
            sim.check_invariants();
            sim.run_adversarial_phase(60, 0.25);
            sim.run_fair_suffix(3);
        }
    }
}

struct JumpedPeerOutcome {
    d_id: u32,
    a_cv: View,
    a_journaled_nullify_v2: bool,
    a_journaled_finalize_c2: bool,
    a_journaled_notarized_c2_signers: Option<Vec<u32>>,
    honest_finals_above_v5: Vec<(&'static str, u64, Vec<u64>)>,
    trace: String,
}

/// Runs an n = 7 (Q = 5, W = 3) schedule with honest A, B, C, D, E and faulty X, Y where D
/// receives Q Finalize votes for view 5 before any vote of views 2..4 arrives, prunes below
/// view 5, and never sends Notarized for c2, c3, or c4. X and Y send nothing to A and withhold
/// Finalize from everyone after view 5. D's Finalized(y5) statement must still count in N(c2..c4)
/// at A so A latches Record::Notarized(c2), certifies c2, casts Finalize(c2), leaves view 2
/// without Nullify(2), and lets every honest node finalize above view 5.
fn run_jumped_peer_skipped_views(seed: u64, xy_advance_after_v5: bool) -> JumpedPeerOutcome {
    let mut sim = Sim::<Unsigned>::new(
        270_000 + seed,
        7,
        0,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    // Cyclic leader rotation for views 1..=7: A, B, C, E, Y, D, X.
    // View 1 (A): common finalized c1.
    // Views 2..4 (B, C, E): honest leaders advanced by B, C, E + X, Y.
    // View 5 (Y): faulty leader checkpoint y5 decided privately at D before views 2..4 reach D.
    // View 6 (D): honest leader after y5. View 7 (X): faulty leader. View 8 (A): A's next slot.
    let cycle: Vec<usize> = (1..=7)
        .map(|v| sim.nodes[0].state.leader(View::new(v)).get() as usize)
        .collect();
    let (a_idx, b_idx, c_idx, e_idx, y_idx, d_idx, x_idx) = (
        cycle[0], cycle[1], cycle[2], cycle[3], cycle[4], cycle[5], cycle[6],
    );
    sim.nodes[x_idx].online = false;
    sim.nodes[y_idx].online = false;
    let x_part = Participant::from_usize(x_idx);
    let y_part = Participant::from_usize(y_idx);
    let honest = [a_idx, b_idx, c_idx, d_idx, e_idx];
    let fast_honest = [b_idx, c_idx, e_idx];
    let named_honest = [
        ("A", a_idx),
        ("B", b_idx),
        ("C", c_idx),
        ("D", d_idx),
        ("E", e_idx),
    ];

    let deliver_all = |sim: &mut Sim, hold_d_inbound: bool, d_delayed: &mut Vec<InFlight>| {
        let mut rounds = 0usize;
        while !sim.pool.is_empty() && rounds < 2000 {
            rounds += 1;
            let batch = std::mem::take(&mut sim.pool);
            for pkt in batch {
                if pkt.to == x_idx || pkt.to == y_idx {
                    continue;
                }
                if hold_d_inbound && pkt.to == d_idx {
                    d_delayed.push(pkt);
                    continue;
                }
                let out = match pkt.msg {
                    WireMsg::Single(stmt) => sim.nodes[pkt.to].state.statement(pkt.from, stmt),
                    WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                    WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                    WireMsg::Finalization(f) => sim.nodes[pkt.to].state.finalization(pkt.from, f),
                };
                sim.process_outputs(pkt.to, out);
            }
        }
    };

    // Answers ready app calls. Pending certifies are stored in a BTreeMap keyed by (View, Digest),
    // so iterating ready keys answers certify requests in ascending view order (c2 before y5).
    let answer_app = |sim: &mut Sim, nodes: &[usize], max_propose_view: Option<View>| -> bool {
        let mut did = false;
        for &idx in nodes {
            if let Some(max_v) = max_propose_view
                && sim.nodes[idx]
                    .pending_propose
                    .as_ref()
                    .is_some_and(|ctx| ctx.round.view() <= max_v)
            {
                let ctx = sim.nodes[idx].pending_propose.take().unwrap();
                let payload = sim.next_digest();
                let out = sim.propose(idx, &ctx, payload);
                sim.process_outputs(idx, out);
                did = true;
            }
            if let Some((vv, cid, parent)) = sim.nodes[idx].pending_verify
                && sim.fetch_for_verify(idx, &cid, parent)
            {
                sim.nodes[idx].pending_verify = None;
                let out = sim.nodes[idx].state.verified(vv, cid, true);
                sim.process_outputs(idx, out);
                did = true;
            }
            let ready_certs: Vec<(View, Sha256Digest)> = sim.nodes[idx]
                .pending_certify
                .iter()
                .filter(|&(&(_, payload), _)| sim.can_certify_payload(idx, payload))
                .map(|(&k, _)| k)
                .collect();
            for key in ready_certs {
                if let Some(&r) = sim.nodes[idx].pending_certify.get(&key)
                    && sim.fetch_for_certify(idx, key.1)
                {
                    sim.nodes[idx].pending_certify.remove(&key);
                    let out = sim.nodes[idx].state.certified(r, key.1, true);
                    sim.process_outputs(idx, out);
                    did = true;
                }
            }
        }
        did
    };

    let mut d_delayed: Vec<InFlight> = Vec::new();

    // Phase 1: View 1 (leader A) establishes common finalized block c1 across all 5 honest nodes.
    for _ in 0..50 {
        deliver_all(&mut sim, false, &mut d_delayed);
        let did = answer_app(&mut sim, &honest, Some(View::new(1)));
        deliver_all(&mut sim, false, &mut d_delayed);
        if !did && sim.pool.is_empty() {
            break;
        }
    }
    let c1 = sim.nodes[a_idx].state.highest_finalized().clone();
    assert_eq!(c1.view(), View::new(1), "view 1 must finalize c1 cleanly");
    for &idx in &honest {
        assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
        assert_eq!(sim.nodes[idx].state.current_view(), View::new(2));
    }

    // Phase 2: Views 2, 3, 4 (honest leaders B, C, E).
    // B, C, E + X, Y advance through c2, c3, c4 while D's inbound for views 2..4 is delayed
    // and X, Y send nothing to A (and no Finalize votes to anyone).
    let mut cands_2_to_4: Vec<Candidate<Sha256Digest>> = Vec::new();
    for view_num in 2..=4u64 {
        let v = View::new(view_num);
        let leader_idx = sim.nodes[b_idx].state.leader(v).get() as usize;
        assert!(fast_honest.contains(&leader_idx));
        let ctx = sim.nodes[leader_idx]
            .pending_propose
            .take()
            .expect("honest leader in views 2..4 must have pending_propose");
        assert_eq!(ctx.round.view(), v);
        let payload = sim.next_digest();
        let prop_out = sim.propose(leader_idx, &ctx, payload);
        let c_v = prop_out
            .iter()
            .find_map(|o| match o {
                Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                _ => None,
            })
            .expect("honest leader must broadcast Notarize");
        sim.process_outputs(leader_idx, prop_out);
        deliver_all(&mut sim, true, &mut d_delayed);

        // X and Y send Notarize and Notarized ONLY to B, C, E (never to A, never Finalize).
        for &target in &fast_honest {
            for fz in [x_part, y_part] {
                let o1 = sim.nodes[target]
                    .state
                    .vote(fz, Vote::Notarize(c_v.clone()));
                sim.process_outputs(target, o1);
                let o2 = sim.nodes[target]
                    .state
                    .vote(fz, Vote::Notarized(c_v.clone()));
                sim.process_outputs(target, o2);
            }
        }
        for _ in 0..50 {
            deliver_all(&mut sim, true, &mut d_delayed);
            let did = answer_app(&mut sim, &[a_idx, b_idx, c_idx, e_idx], None);
            deliver_all(&mut sim, true, &mut d_delayed);
            if !did && sim.pool.is_empty() {
                break;
            }
        }
        for &idx in &fast_honest {
            assert_eq!(sim.nodes[idx].state.current_view(), View::new(view_num + 1));
            assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
            assert!(
                sim.nodes[idx]
                    .state
                    .own_votes(v)
                    .contains(&Vote::Finalize(c_v.clone(), Signature))
            );
        }
        assert_eq!(sim.nodes[a_idx].state.current_view(), View::new(2));
        cands_2_to_4.push(c_v);
    }
    let c2 = cands_2_to_4[0].clone();
    let c4 = cands_2_to_4[2].clone();

    // Phase 3: View 5 (faulty leader Y, candidate y5 on c4).
    let round5 = Round::new(sim.epoch, View::new(5));
    let y5 = Candidate::new(round5, c4.view(), c4.id(), sim.next_digest());
    sim.known_candidates.insert(y5.id(), y5.clone());
    sim.publish(&y5, fast_honest);
    for &target in &fast_honest {
        for fz in [y_part, x_part] {
            let o1 = sim.nodes[target].state.vote(fz, Vote::Notarize(y5.clone()));
            sim.process_outputs(target, o1);
            let o2 = sim.nodes[target]
                .state
                .vote(fz, Vote::Notarized(y5.clone()));
            sim.process_outputs(target, o2);
        }
    }
    for _ in 0..50 {
        deliver_all(&mut sim, true, &mut d_delayed);
        let did = answer_app(&mut sim, &[b_idx, c_idx, e_idx], None);
        deliver_all(&mut sim, true, &mut d_delayed);
        if !did && sim.pool.is_empty() {
            break;
        }
    }
    for &idx in &fast_honest {
        assert_eq!(sim.nodes[idx].state.current_view(), View::new(6));
        assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
        assert!(
            sim.nodes[idx]
                .state
                .own_votes(View::new(5))
                .contains(&Vote::Finalize(y5.clone(), Signature))
        );
    }

    // Reordered inbound at D (inside delta, no FIFO): D receives the 5 Finalize(y5) votes
    // {B, C, E, X, Y} BEFORE any vote of views 2..4.
    assert_eq!(sim.nodes[d_idx].state.current_view(), View::new(2));
    assert_eq!(sim.nodes[d_idx].state.highest_finalized(), &c1);
    let mut d_notarized_y5_on_third = false;
    let mut d_decided_y5_on_fifth = false;
    let fin_senders = [
        Participant::from_usize(b_idx),
        Participant::from_usize(c_idx),
        Participant::from_usize(e_idx),
        x_part,
        y_part,
    ];
    for (k, sender) in fin_senders.into_iter().enumerate() {
        let out = sim.nodes[d_idx]
            .state
            .vote(sender, Vote::Finalize(y5.clone(), Signature));
        if k == 2 {
            d_notarized_y5_on_third = out
                .iter()
                .any(|o| matches!(o, Output::Broadcast(Vote::Notarized(c)) if *c == y5));
        }
        if k == 4 {
            d_decided_y5_on_fifth = out.iter().any(|o| {
                matches!(
                    o,
                    Output::Record(Record::Finalized { candidate, .. }) if *candidate == y5
                )
            });
        }
        sim.process_outputs(d_idx, out);
    }
    assert!(
        d_notarized_y5_on_third,
        "D must cast Notarized(y5) on the third Finalize(y5)"
    );
    assert!(
        d_decided_y5_on_fifth,
        "D must decide y5 on the fifth Finalize(y5)"
    );
    assert_eq!(sim.nodes[d_idx].state.highest_finalized(), &y5);
    assert_eq!(sim.nodes[d_idx].state.current_view(), View::new(6));

    // Flush D's delayed views 2..4 inbound (all dropped below floor 5) and deliver D's Notarized(y5)
    // and summary Finalized(y5) to A, B, C, E.
    for pkt in std::mem::take(&mut d_delayed) {
        let out = match pkt.msg {
            WireMsg::Single(stmt) => sim.nodes[pkt.to].state.statement(pkt.from, stmt),
            WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
            WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
            WireMsg::Finalization(f) => sim.nodes[pkt.to].state.finalization(pkt.from, f),
        };
        sim.process_outputs(pkt.to, out);
    }
    deliver_all(&mut sim, false, &mut d_delayed);
    for &idx in &honest {
        let out = sim.nodes[idx].state.summary_tick();
        sim.process_outputs(idx, out);
    }
    deliver_all(&mut sim, false, &mut d_delayed);

    for v_num in 2..=4u64 {
        assert!(
            sim.nodes[d_idx]
                .state
                .own_votes(View::new(v_num))
                .is_empty(),
            "D must never cast Notarized or Finalize for pruned view {v_num}"
        );
    }

    // Check A's state right after view 5 settles, before A answers certify for y5. After D
    // advertises y5, its transitive support gives A five senders for c2, c3, and c4. A also has
    // five senders for y5.
    for (v_num, cand) in [
        (2u64, &cands_2_to_4[0]),
        (3, &cands_2_to_4[1]),
        (4, &cands_2_to_4[2]),
    ] {
        assert!(
            sim.nodes[a_idx]
                .state
                .own_votes(View::new(v_num))
                .contains(&Vote::Notarized(cand.clone())),
            "A must have cast own Notarized for view {v_num} on W = 3"
        );
    }
    let a_post_v5_notarized: Vec<u64> =
        sim.nodes[a_idx].notarized.keys().map(|v| v.get()).collect();
    assert!(
        sim.nodes[a_idx]
            .notarized
            .get(&View::new(5))
            .is_some_and(|s| s.contains(&y5.id())),
        "y5 must be notarized at A (N = 5 = Q)"
    );
    assert!(
        sim.nodes[a_idx]
            .pending_certify
            .contains_key(&(View::new(5), y5.payload)),
        "A must have pending certify for y5"
    );
    let a_post_v5_can_certify_y5 = sim.can_certify_payload(a_idx, y5.payload);

    // Phase 4: Post-view-5 suffix (views 6..=11).
    // X and Y withhold Finalize from everyone and send nothing to A, ever. They also do not
    // send Nullify so we observe natural view progression (including any stall at A's leader slot).
    let settle = |sim: &mut Sim, d_delayed: &mut Vec<InFlight>, max_propose_view: Option<View>| {
        for _ in 0..80 {
            deliver_all(sim, false, d_delayed);
            let did = answer_app(sim, &honest, max_propose_view);
            deliver_all(sim, false, d_delayed);
            if !did && sim.pool.is_empty() {
                break;
            }
        }
        for &idx in &honest {
            let out = sim.nodes[idx].state.summary_tick();
            sim.process_outputs(idx, out);
        }
        for _ in 0..80 {
            deliver_all(sim, false, d_delayed);
            let did = answer_app(sim, &honest, max_propose_view);
            deliver_all(sim, false, d_delayed);
            if !did && sim.pool.is_empty() {
                break;
            }
        }
    };

    // First settle without proposing or firing timeouts so any ready certify at A runs in
    // ascending view order before view 6 begins or t_a fires.
    settle(&mut sim, &mut d_delayed, None);

    let mut last_tip = y5.clone();
    if xy_advance_after_v5 {
        // X and Y keep sending Notarize and Notarized to {B, C, D, E} only (never A, never
        // Finalize, never Nullify).
        let bcde = [b_idx, c_idx, d_idx, e_idx];
        for view_num in 6..=11u64 {
            let v = View::new(view_num);
            let round = Round::new(sim.epoch, v);
            let leader_idx = sim.nodes[d_idx].state.leader(v).get() as usize;

            settle(&mut sim, &mut d_delayed, Some(v));
            if bcde
                .iter()
                .all(|&idx| sim.nodes[idx].state.current_view() > v)
            {
                if let Some(c) = sim.nodes[d_idx]
                    .state
                    .notarized_candidates(v)
                    .into_iter()
                    .next()
                {
                    last_tip = c;
                } else if sim.nodes[d_idx].state.highest_finalized().view() == v {
                    last_tip = sim.nodes[d_idx].state.highest_finalized().clone();
                }
                continue;
            }

            if leader_idx == x_idx || leader_idx == y_idx {
                let cand = Candidate::new(round, last_tip.view(), last_tip.id(), sim.next_digest());
                sim.known_candidates.insert(cand.id(), cand.clone());
                sim.publish(&cand, bcde);
                for &target in &bcde {
                    for fz in [x_part, y_part] {
                        let o1 = sim.nodes[target]
                            .state
                            .vote(fz, Vote::Notarize(cand.clone()));
                        sim.process_outputs(target, o1);
                        let o2 = sim.nodes[target]
                            .state
                            .vote(fz, Vote::Notarized(cand.clone()));
                        sim.process_outputs(target, o2);
                    }
                }
                settle(&mut sim, &mut d_delayed, Some(v));
                last_tip = cand;
            } else {
                settle(&mut sim, &mut d_delayed, Some(v));
                let cand = sim.nodes[leader_idx]
                    .state
                    .own_votes(v)
                    .into_iter()
                    .find_map(|vote| match vote {
                        Vote::Notarize(c) => Some(c),
                        _ => None,
                    });
                if let Some(c_v) = cand {
                    for &target in &bcde {
                        for fz in [x_part, y_part] {
                            let o1 = sim.nodes[target]
                                .state
                                .vote(fz, Vote::Notarize(c_v.clone()));
                            sim.process_outputs(target, o1);
                            let o2 = sim.nodes[target]
                                .state
                                .vote(fz, Vote::Notarized(c_v.clone()));
                            sim.process_outputs(target, o2);
                        }
                    }
                    settle(&mut sim, &mut d_delayed, Some(v));
                    last_tip = c_v;
                } else {
                    // Leader did not propose (for example A stuck in view 2): fire Leader timeout
                    // on peers in v without faulty Nullify and observe whether v stalls.
                    for &idx in &bcde {
                        if sim.nodes[idx].state.current_view() == v {
                            sim.fire_timeout(idx, TimeoutReason::Leader);
                        }
                    }
                    settle(&mut sim, &mut d_delayed, Some(v));
                }
            }

            for &idx in &honest {
                if sim.nodes[idx].state.current_view() <= v {
                    sim.fire_timeout(idx, TimeoutReason::Certification);
                }
            }
            settle(&mut sim, &mut d_delayed, Some(v));
        }
    } else {
        // X and Y are completely silent after view 5. Run fair suffix with timeouts for any
        // stalled views.
        let max_v = Some(View::new(11));
        for _ in 0..15 {
            settle(&mut sim, &mut d_delayed, max_v);
            if honest
                .iter()
                .all(|&idx| sim.nodes[idx].state.current_view().get() >= 11)
            {
                break;
            }
            for &idx in &honest {
                sim.fire_timeout(idx, TimeoutReason::Leader);
            }
            settle(&mut sim, &mut d_delayed, max_v);
            for &idx in &honest {
                sim.fire_timeout(idx, TimeoutReason::Certification);
            }
            settle(&mut sim, &mut d_delayed, max_v);
        }
    }

    sim.check_invariants();

    let a_cv = sim.nodes[a_idx].state.current_view();
    let a_journaled_nullify_v2 = sim.nodes[a_idx]
        .journal
        .iter()
        .any(|r| matches!(r, Record::Vote(Vote::Nullify(round)) if round.view() == View::new(2)));
    let a_journaled_finalize_c2 = sim.nodes[a_idx]
        .journal
        .iter()
        .any(|r| matches!(r, Record::Vote(Vote::Finalize(c, _)) if *c == c2));
    let a_journaled_finalize_y5 = sim.nodes[a_idx]
        .journal
        .iter()
        .any(|r| matches!(r, Record::Vote(Vote::Finalize(c, _)) if *c == y5));
    let a_journaled_notarized_c2_signers: Option<Vec<u32>> =
        sim.nodes[a_idx].journal.iter().find_map(|r| match r {
            Record::Notarized { candidate, signers } if *candidate == c2 => {
                Some(signers.signers().iter().map(|p| p.get()).collect())
            }
            _ => None,
        });
    let a_notarized_views: Vec<u64> = sim.nodes[a_idx].notarized.keys().map(|v| v.get()).collect();
    let a_own_finalize_views: Vec<u64> = sim.nodes[a_idx]
        .journal
        .iter()
        .filter_map(|r| match r {
            Record::Vote(Vote::Finalize(c, _)) => Some(c.view().get()),
            _ => None,
        })
        .collect();
    let honest_finals_above_v5: Vec<(&'static str, u64, Vec<u64>)> = named_honest
        .iter()
        .map(|&(name, idx)| {
            let floor_v = sim.nodes[idx].state.highest_finalized().view().get();
            let above: Vec<u64> = sim.nodes[idx]
                .finalized
                .keys()
                .map(|v| v.get())
                .filter(|&v| v > 5)
                .collect();
            (name, floor_v, above)
        })
        .collect();
    let cvs: Vec<String> = named_honest
        .iter()
        .map(|&(name, idx)| format!("{name}:cv={}", sim.nodes[idx].state.current_view().get()))
        .collect();
    let finals_str: Vec<String> = honest_finals_above_v5
        .iter()
        .map(|(name, floor_v, above)| format!("{name}=floor:v{floor_v}(>5:{above:?})"))
        .collect();
    let role_ids =
        format!("roles(A={a_idx},B={b_idx},C={c_idx},D={d_idx},E={e_idx},X={x_idx},Y={y_idx})");
    let trace = format!(
        "seed={seed} xy_adv={xy_advance_after_v5} {role_ids}: \
         post_v5_not={a_post_v5_notarized:?} post_v5_can_certify_y5={a_post_v5_can_certify_y5}, \
         A_cv={}, A_nullify2={a_journaled_nullify_v2}, A_fin_c2={a_journaled_finalize_c2}, \
         A_not_c2_signers={a_journaled_notarized_c2_signers:?}, A_fin_y5={a_journaled_finalize_y5}, \
         A_notarized={a_notarized_views:?}, A_own_fin={a_own_finalize_views:?}, \
         cvs=[{}], finals=[{}]",
        a_cv.get(),
        cvs.join(","),
        finals_str.join(", ")
    );

    JumpedPeerOutcome {
        d_id: d_idx as u32,
        a_cv,
        a_journaled_nullify_v2,
        a_journaled_finalize_c2,
        a_journaled_notarized_c2_signers,
        honest_finals_above_v5,
        trace,
    }
}

fn assert_jumped_peer_skipped_views(label: &str, xy_advance_after_v5: bool) {
    for seed in 0..3u64 {
        let out = run_jumped_peer_skipped_views(seed, xy_advance_after_v5);
        let a1_ok = out.a_cv.get() > 5 && !out.a_journaled_nullify_v2;
        let a2_ok = out.a_journaled_finalize_c2;
        let a2b_ok = out
            .a_journaled_notarized_c2_signers
            .as_ref()
            .is_some_and(|s| s.contains(&out.d_id));
        assert!(
            a1_ok,
            "{label}: expected A's current view to advance past 5 without journaling Nullify(2) ({})",
            out.trace
        );
        assert!(
            a2_ok,
            "{label}: expected A to journal its own Finalize(c2) ({})",
            out.trace
        );
        assert!(
            a2b_ok,
            "{label}: expected A to journal Record::Notarized for c2 with D ({}) in its receipt ({})",
            out.d_id, out.trace
        );
        for &(name, floor_v, ref above) in &out.honest_finals_above_v5 {
            assert!(
                !above.is_empty(),
                "{label}: expected honest node {name} to finalize at least one block above view 5 (floor=v{floor_v}, {})",
                out.trace
            );
        }
    }
}

/// Exercises n = 7 (Q = 5, W = 3) when peer D decides view 5 before views 2..4 arrive and
/// faulty X, Y keep sending Notarize and Notarized (no Finalize or Nullify) after view 5.
/// D's Finalized(y5) statement must notarize c2 at A and let A cast Finalize(c2) when certify
/// answers in ascending view order.
#[test]
fn sim_n7_jumped_peer_statement_notarizes_skipped_views_faulty_advance() {
    assert_jumped_peer_skipped_views("jumped_faulty_advance", true);
}

/// Exercises n = 7 (Q = 5, W = 3) when peer D decides view 5 before views 2..4 arrive and
/// faulty X, Y go silent after view 5. D's Finalized(y5) statement must notarize c2 at A and
/// let A cast Finalize(c2) when certify answers in ascending view order.
#[test]
fn sim_n7_jumped_peer_statement_notarizes_skipped_views_faulty_silent() {
    assert_jumped_peer_skipped_views("jumped_faulty_silent", false);
}

/// Exercises a laggard more than K views behind the tip while fewer than W honest nodes decided
/// ahead (n = 4, Q = 3, W = 2, honest A, B, R and faulty D):
/// - R is cut off while A, B, and D run views 1..=40. A and B nullify R's views with D's votes
///   and notarize and certify every other view. D sends Finalize only to A, so A decides every
///   block and B decides none.
/// - D goes silent and R returns in view 1, more than K views below the tip c40. R cannot hold
///   its peers' votes for every view in between.
/// - A's and B's summaries carry their votes for c40, so R notarizes c40. R certifies c40 from
///   fetched blocks, enters view 41, casts Finalize(c40), and decides c40. The committee then
///   finalizes above view 40.
#[test]
fn sim_n4_laggard_beyond_future_view_budget_decides_tip() {
    let tip_view = 40u64;
    for seed in 0..3u64 {
        let mut sim = Sim::<Unsigned>::new(
            290_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let leaders: Vec<usize> = (0..=tip_view + 1)
            .map(|v| sim.nodes[0].state.leader(View::new(v)).get() as usize)
            .collect();
        // R leads neither the tip view nor the view after it.
        let tip_leader = leaders[tip_view as usize];
        let next_leader = leaders[tip_view as usize + 1];
        let r_idx = (0..3)
            .find(|&i| i != tip_leader && i != next_leader)
            .expect("an honest node leads neither view");
        let ab: Vec<usize> = (0..3).filter(|&i| i != r_idx).collect();
        let (a_idx, b_idx) = (ab[0], ab[1]);
        let d = Participant::new(3);
        sim.nodes[r_idx].online = false;

        // Delivers every queued message and answers ready verify and certify calls at A and B.
        let settle = |sim: &mut Sim| {
            for _ in 0..200 {
                let mut did = false;
                for pkt in std::mem::take(&mut sim.pool) {
                    let out = match pkt.msg {
                        WireMsg::Single(stmt) => sim.nodes[pkt.to].state.statement(pkt.from, stmt),
                        WireMsg::Batch(b) => sim.nodes[pkt.to].state.batch(pkt.from, b),
                        WireMsg::Have(r) => sim.nodes[pkt.to].state.have(pkt.from, r),
                        WireMsg::Finalization(f) => {
                            sim.nodes[pkt.to].state.finalization(pkt.from, f)
                        }
                    };
                    sim.process_outputs(pkt.to, out);
                    did = true;
                }
                for idx in [a_idx, b_idx] {
                    if let Some((v, id, parent)) = sim.nodes[idx].pending_verify
                        && sim.fetch_for_verify(idx, &id, parent)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(v, id, true);
                        sim.process_outputs(idx, out);
                        did = true;
                    }
                    let ready: Vec<(View, Sha256Digest)> = sim.nodes[idx]
                        .pending_certify
                        .iter()
                        .filter(|&(&(_, payload), _)| sim.can_certify_payload(idx, payload))
                        .map(|(&key, _)| key)
                        .collect();
                    for key in ready {
                        if let Some(&round) = sim.nodes[idx].pending_certify.get(&key)
                            && sim.fetch_for_certify(idx, key.1)
                        {
                            sim.nodes[idx].pending_certify.remove(&key);
                            let out = sim.nodes[idx].state.certified(round, key.1, true);
                            sim.process_outputs(idx, out);
                            did = true;
                        }
                    }
                }
                if !did {
                    break;
                }
            }
        };

        let mut tip = sim.genesis.clone();
        for view_num in 1..=tip_view {
            let v = View::new(view_num);
            let round = Round::new(sim.epoch, v);
            let leader = leaders[view_num as usize];
            if leader == r_idx {
                // A and B time out in R's view and nullify it with D's votes.
                for idx in [a_idx, b_idx] {
                    sim.fire_timeout(idx, TimeoutReason::Leader);
                    for vote in [Vote::Nullify(round), Vote::Nullified(round)] {
                        let out = sim.nodes[idx].state.vote(d, vote);
                        sim.process_outputs(idx, out);
                    }
                }
                settle(&mut sim);
            } else {
                let c_v = if leader == 3 {
                    // D proposes on the tip and publishes its block to A and B.
                    let c = Candidate::new(round, tip.view(), tip.id(), sim.next_digest());
                    sim.known_candidates.insert(c.id(), c.clone());
                    sim.publish(&c, [a_idx, b_idx]);
                    c
                } else {
                    let ctx = sim.nodes[leader]
                        .pending_propose
                        .take()
                        .expect("honest leader must have pending_propose");
                    assert_eq!(ctx.round.view(), v);
                    let payload = sim.next_digest();
                    let out = sim.propose(leader, &ctx, payload);
                    let c = out
                        .iter()
                        .find_map(|o| match o {
                            Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                            _ => None,
                        })
                        .expect("honest leader must broadcast Notarize");
                    sim.process_outputs(leader, out);
                    c
                };
                for idx in [a_idx, b_idx] {
                    for vote in [Vote::Notarize(c_v.clone()), Vote::Notarized(c_v.clone())] {
                        let out = sim.nodes[idx].state.vote(d, vote);
                        sim.process_outputs(idx, out);
                    }
                }
                settle(&mut sim);
                // D sends Finalize only to A, so A decides and B does not.
                let out = sim.nodes[a_idx]
                    .state
                    .vote(d, Vote::Finalize(c_v.clone(), Signature));
                sim.process_outputs(a_idx, out);
                settle(&mut sim);
                assert_eq!(sim.nodes[a_idx].state.highest_finalized(), &c_v);
                tip = c_v;
            }
            for idx in [a_idx, b_idx] {
                assert_eq!(
                    sim.nodes[idx].state.current_view(),
                    View::new(view_num + 1),
                    "seed={seed}: node {idx} failed to leave view {view_num}"
                );
            }
        }

        // Only A decided ahead, and R is more than K views below the tip.
        assert_eq!(tip.view(), View::new(tip_view));
        assert_eq!(
            sim.nodes[b_idx].state.highest_finalized().view(),
            View::zero()
        );
        assert_eq!(sim.nodes[r_idx].state.current_view(), View::new(1));
        assert!(tip_view - 1 > FUTURE_VIEW_BUDGET as u64);

        // D stays silent and R returns.
        sim.nodes[r_idx].online = true;
        sim.run_fair_suffix(2);
        assert!(
            sim.nodes[r_idx].finalized.contains_key(&tip.view()),
            "seed={seed}: R must decide the tip c{tip_view}"
        );
        assert!(sim.nodes[b_idx].state.highest_finalized().view() >= tip.view());
    }
}

/// Exercises the application model of block availability (n = 4, Q = 3, W = 2, honest A, B, C
/// and faulty D, which leads view 3):
/// - D publishes to A a block x on p, a block of view 1, and proposes x on genesis to C. C
///   fetches x from A, finds that x commits to p, and rejects the proposal.
/// - D proposes c3 to A and B without publishing its block, so neither can fetch it for verify.
/// - D publishes the block of c3 to A only, and A goes offline. As the sole holder A serves
///   nothing, so B still cannot verify c3.
/// - A returns. B fetches c3 from A, verifies it, and keeps its copy. With A offline B can still
///   read c3, and with A and B offline C, which never fetched c3, cannot.
#[test]
fn sim_app_fetches_blocks_only_from_reachable_holders() {
    let mut sim = Sim::<Unsigned>::new(
        300_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let (a, b, c_node) = (0usize, 1usize, 2usize);
    let d = Participant::new(3);
    assert_eq!(sim.nodes[0].state.leader(View::new(3)), d);

    // Views 1 and 2 time out and are nullified.
    for v in 1..=2u64 {
        for i in 0..3 {
            sim.nodes[i].pending_propose = None;
            sim.fire_timeout(i, TimeoutReason::Leader);
        }
        sim.drain_messages_only(500);
        for node in &sim.nodes {
            assert_eq!(node.state.current_view(), View::new(v + 1));
        }
    }

    // D publishes p and x on p to A, and proposes x on genesis to C. C's application fetches x
    // from A and rejects it, because x commits to p and the context names genesis.
    let round1 = Round::new(sim.epoch, View::new(1));
    let round3 = Round::new(sim.epoch, View::new(3));
    let p = Candidate::new(round1, View::zero(), sim.genesis.id(), sim.next_digest());
    let x = Candidate::new(round3, p.view(), p.id(), sim.next_digest());
    for cand in [&p, &x] {
        sim.known_candidates.insert(cand.id(), cand.clone());
        sim.publish(cand, [a]);
    }
    let forged = Candidate::new(round3, View::zero(), sim.genesis.id(), x.payload);
    sim.known_candidates.insert(forged.id(), forged.clone());
    let out = sim.nodes[c_node]
        .state
        .vote(d, Vote::Notarize(forged.clone()));
    sim.process_outputs(c_node, out);
    let (v, id, parent) = sim.nodes[c_node].pending_verify.take().unwrap();
    assert_eq!(id, forged.id());
    assert_eq!(parent, (View::zero(), sim.genesis.payload));
    assert!(sim.block_available(c_node, &x.payload));
    assert_eq!(sim.verify_answer(c_node, &id, parent), Some(false));
    assert!(!sim.fetch_for_verify(c_node, &id, parent));
    let out = sim.nodes[c_node].state.verified(v, id, false);
    sim.process_outputs(c_node, out);
    let votes = sim.nodes[c_node].state.own_votes(View::new(3));
    assert!(votes.contains(&Vote::Nullify(round3)));
    assert!(!votes.contains(&Vote::Notarize(forged)));

    // D proposes c3 on genesis to A and B without publishing its block.
    let c3 = Candidate::new(round3, View::zero(), sim.genesis.id(), sim.next_digest());
    sim.known_candidates.insert(c3.id(), c3.clone());
    for i in [a, b] {
        let out = sim.nodes[i].state.vote(d, Vote::Notarize(c3.clone()));
        sim.process_outputs(i, out);
        assert_eq!(
            sim.nodes[i].pending_verify.map(|(_, id, _)| id),
            Some(c3.id())
        );
        assert!(!sim.has_ancestry_for_app(i, &c3.id()));
    }

    // D publishes the block to A only, and A goes offline.
    sim.publish(&c3, [a]);
    sim.nodes[a].online = false;
    assert!(!sim.has_ancestry_for_app(b, &c3.id()));

    // A returns: B fetches c3 from A and verifies it.
    sim.nodes[a].online = true;
    let (v, id, parent) = sim.nodes[b].pending_verify.take().unwrap();
    assert!(sim.fetch_for_verify(b, &id, parent));
    let out = sim.nodes[b].state.verified(v, id, true);
    sim.process_outputs(b, out);
    assert!(
        sim.nodes[b]
            .state
            .own_votes(View::new(3))
            .contains(&Vote::Notarize(c3.clone()))
    );

    // B keeps its own copy, and C has none.
    sim.nodes[a].online = false;
    sim.nodes[c_node].online = false;
    assert!(sim.has_ancestry_for_app(b, &c3.id()));
    sim.nodes[c_node].online = true;
    sim.nodes[b].online = false;
    assert!(!sim.has_ancestry_for_app(c_node, &c3.id()));
}

/// Exercises a certify that fetches a parent block and decides in the same answer (n = 4,
/// Q = 3, W = 2, honest A, B, C and faulty D):
/// - A alone holds p (view 1, on genesis) and c (view 2, on p).
/// - B nullifies view 1, counts Finalize(c) from A and D, notarizes c, and requests certify.
/// - B's application fetches c and p, and B's certify answer casts its own Finalize(c), so B
///   decides c in the same answer.
/// - With A offline, C can still fetch p and c from B alone.
#[test]
fn sim_app_keeps_blocks_fetched_for_a_deciding_certify() {
    let mut sim = Sim::<Unsigned>::new(
        310_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let (a, b, c_node) = (0usize, 1usize, 2usize);
    let d = Participant::new(3);
    let round1 = Round::new(sim.epoch, View::new(1));
    let round2 = Round::new(sim.epoch, View::new(2));
    let p = Candidate::new(round1, View::zero(), sim.genesis.id(), sim.next_digest());
    let c = Candidate::new(round2, View::new(1), p.id(), sim.next_digest());
    for cand in [&p, &c] {
        sim.known_candidates.insert(cand.id(), cand.clone());
        sim.publish(cand, [a]);
    }

    // B nullifies view 1 with the Nullified votes of A, C, and D.
    for sender in [
        Participant::from_usize(a),
        Participant::from_usize(c_node),
        d,
    ] {
        let out = sim.nodes[b].state.vote(sender, Vote::Nullified(round1));
        sim.process_outputs(b, out);
    }
    assert_eq!(sim.nodes[b].state.current_view(), View::new(2));

    // Finalize(c) from A and D makes B cast Notarized(c), notarize c, and request certify.
    for sender in [Participant::from_usize(a), d] {
        let out = sim.nodes[b]
            .state
            .vote(sender, Vote::Finalize(c.clone(), Signature));
        sim.process_outputs(b, out);
    }
    assert!(sim.nodes[b].state.is_notarized(View::new(2), &c.id()));
    assert_eq!(
        sim.nodes[b]
            .pending_certify
            .remove(&(View::new(2), c.payload)),
        Some(round2)
    );

    // B fetches c and p, and its certify answer decides c.
    assert!(sim.fetch_for_certify(b, c.payload));
    let out = sim.nodes[b].state.certified(round2, c.payload, true);
    sim.process_outputs(b, out);
    assert_eq!(sim.nodes[b].state.highest_finalized(), &c);

    // With A offline, C (still at genesis) fetches p and c from B alone.
    sim.nodes[a].online = false;
    assert!(sim.has_ancestry_for_app(c_node, &p.id()));
    assert!(sim.has_ancestry_for_app(c_node, &c.id()));
}

/// Exercises a crash after a leader relays its proposal and before its Notarize record syncs
/// (n = 4). The actor relays the payload before the sync, so the block stays fetchable from the
/// leader, and the leader casts no vote in that view.
#[test]
fn sim_app_keeps_relayed_block_when_crash_loses_the_proposal_vote() {
    let mut seed = 320_000;
    let mut sim = loop {
        let sim = Sim::<Unsigned>::new(
            seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        if (sim.nodes[0].state.leader(View::new(1)).get() as usize) < sim.honest_count {
            break sim;
        }
        seed += 1;
    };
    let v1 = View::new(1);
    let leader = sim.nodes[0].state.leader(v1).get() as usize;
    let ctx = sim.nodes[leader].pending_propose.take().unwrap();
    let payload = sim.next_digest();
    let out = sim.propose(leader, &ctx, payload);
    assert!(matches!(out.first(), Some(Output::Relay { .. })));
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Record(Record::Vote(Vote::Notarize(_)))))
    );

    // The crash keeps the relay and loses the record, so nothing else of the turn runs.
    sim.apply_outputs(leader, out[..1].to_vec(), false);
    let out =
        sim.nodes[leader].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
    sim.process_outputs_inner(leader, out, true);
    assert!(
        sim.nodes[leader]
            .journal
            .iter()
            .all(|r| !matches!(r, Record::Vote(_)))
    );
    assert!(sim.nodes[leader].state.own_votes(v1).is_empty());
    assert!(
        sim.pool
            .iter()
            .all(|m| m.from != Participant::from_usize(leader))
    );
    let follower = (leader + 1) % sim.honest_count;
    assert!(sim.block_available(follower, &payload));
}

/// Returns whether `m` carries `Notarize(c)`.
fn carries_notarize<F: Finalizer>(m: &InFlight<F>, c: &Candidate<Sha256Digest>) -> bool {
    matches!(&m.msg, WireMsg::Single(Statement::Notarize(x)) if x == c)
}

/// Returns whether `m` carries `Notarized(c)`.
fn carries_notarized<F: Finalizer>(m: &InFlight<F>, c: &Candidate<Sha256Digest>) -> bool {
    matches!(&m.msg, WireMsg::Single(Statement::Notarized(x)) if x == c)
}

/// Returns whether `m` carries `Finalized(c)`.
fn carries_finalized<F: Finalizer>(m: &InFlight<F>, c: &Candidate<Sha256Digest>) -> bool {
    matches!(&m.msg, WireMsg::Single(Statement::Finalized(x)) if x == c)
}

/// Feeds the reports of `nodes`, in this order, to the reporter oracle of the end-to-end tests.
fn check_reports<F: SimFinalizer>(sim: &Sim<F>, nodes: impl IntoIterator<Item = usize>) {
    let reporters: Vec<_> = nodes
        .into_iter()
        .map(|i| {
            let mut reporter = UnsignedReporter::new(sim.nodes[i].scheme.clone());
            for act in sim.nodes[i].reports.clone() {
                let _ = reporter.report(act);
            }
            reporter
        })
        .collect();
    assert_reports_safe(&reporters);
}

/// Statements can decide an ancestor in a view that the deciding node reported nullified, and a
/// view can hold a notarized rival of a final candidate whose parent lies on another branch
/// (n = 7, honest A to E, faulty Z3, which leads view 3, and Z. B leads view 4, D and E are the
/// two lowest other indices, and A and C are the rest):
/// 1. L on genesis in view 1 and S on genesis in view 2 are notarized at every honest node, and
///    both views are nullified. The leader of view 2 builds on genesis because it enters view 2
///    on the nullification before it certifies L.
/// 2. In view 3, Z3 proposes P on L to A, B and C, and R on S to D and E. A holds a quorum for P.
///    C echoes R on the votes of D, E and Z, so D holds Q2(R). P is notarized at A, B, C and E,
///    and R at C, D and E.
/// 3. B leads view 4 on P, and a quorum of Finalize(T) decides T at A. Then the statements of A
///    for T and of Z3 and Z for L decide L at E, which reported view 1 nullified.
/// 4. The statements of A for T and of Z3 and Z for P decide P at D, which reported R notarized
///    in view 3.
///
/// After step 3, D is node 0 and reports only R in view 3, and the reports of view 2 name only S,
/// whose parent view lies below view 1. A parent walk through the reported notarizations that
/// takes the first report of each view follows R and S and finds no link back to view 1.
#[test]
fn sim_reports_name_a_rival_on_another_branch_below_a_final_candidate() {
    let is_faulty = |p: Participant| p.get() >= 5;
    let (mut sim, leaders) = (0u64..1_000)
        .find_map(|s| {
            let sim = Sim::<Unsigned>::with_elector(
                390_000,
                7,
                2,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
                RoundRobin::shuffled(&s.to_be_bytes()),
            );
            let leaders: Vec<Participant> = (1..=4)
                .map(|v| sim.nodes[0].state.leader(View::new(v)))
                .collect();
            let order = !is_faulty(leaders[0])
                && !is_faulty(leaders[1])
                && is_faulty(leaders[2])
                && !is_faulty(leaders[3])
                && leaders[3].get() != 0;
            order.then_some((sim, leaders))
        })
        .expect("honest leaders of views 1, 2 and 4 and a faulty leader of view 3");
    let (l1, l2, b) = (
        leaders[0].get() as usize,
        leaders[1].get() as usize,
        leaders[3].get() as usize,
    );
    let z3 = leaders[2];
    let z = Participant::new(if z3.get() == 5 { 6 } else { 5 });
    let others: Vec<usize> = (0..5).filter(|&i| i != b).collect();
    let (d, e, a, c) = (others[0], others[1], others[2], others[3]);
    assert_eq!(d, 0);
    let honest = 0..5usize;
    let round = |v: u64| Round::new(Epoch::new(0), View::new(v));
    let to_any = |m: &InFlight, nodes: &[usize]| nodes.contains(&m.to);

    // Step 1: L and S are notarized everywhere, and views 1 and 2 are nullified everywhere. The
    // first votes reach every node before the timeouts, and the certify answers come last.
    let ctx = sim.nodes[l1]
        .pending_propose
        .clone()
        .expect("l1 leads view 1");
    assert_eq!(ctx.parent, (View::zero(), sim.genesis.payload));
    let l = sim.propose_at(l1);
    sim.deliver_selected(|m| carries_notarize(m, &l));
    for i in honest.clone() {
        sim.answer_node(i);
    }
    sim.deliver_selected(|m| carries_notarize(m, &l));
    for i in honest.clone() {
        sim.fire_timeout(i, TimeoutReason::Certification);
    }
    sim.deliver_selected(|_| true);
    let ctx = sim.nodes[l2]
        .pending_propose
        .clone()
        .expect("l2 leads view 2");
    assert_eq!(ctx.parent, (View::zero(), sim.genesis.payload));
    let s = sim.propose_at(l2);
    sim.deliver_selected(|m| carries_notarize(m, &s));
    for i in honest.clone() {
        sim.answer_node(i);
    }
    sim.deliver_selected(|m| carries_notarize(m, &s));
    for i in honest.clone() {
        sim.fire_timeout(i, TimeoutReason::Certification);
    }
    sim.deliver_selected(|_| true);
    for i in honest.clone() {
        sim.answer_node(i);
        let node = &sim.nodes[i];
        assert_eq!(node.state.current_view(), View::new(3), "node {i}");
        assert!(node.nullified.contains(&View::new(1)) && node.nullified.contains(&View::new(2)));
        assert!(node.notarized[&View::new(1)].contains(&l.id()));
        assert!(node.notarized[&View::new(2)].contains(&s.id()));
    }

    // Step 2: Z3 proposes P on L and R on S.
    let p = Candidate::new(round(3), View::new(1), l.id(), sim.next_digest());
    let r = Candidate::new(round(3), View::new(2), s.id(), sim.next_digest());
    for (x, voters) in [(&p, [a, b, c].as_slice()), (&r, [d, e].as_slice())] {
        sim.known_candidates.insert(x.id(), x.clone());
        sim.publish(x, voters.iter().copied());
        for &i in voters {
            sim.enqueue(z3, i, WireMsg::Single(Statement::Notarize(x.clone())));
        }
    }
    sim.deliver_selected(|m| m.from == z3);
    for i in [a, b, c, d, e] {
        sim.answer_node(i);
    }
    sim.enqueue(z, a, WireMsg::Single(Statement::Notarize(p.clone())));
    sim.deliver_selected(|m| m.to == a && carries_notarize(m, &p));
    sim.enqueue(z, c, WireMsg::Single(Statement::Notarize(r.clone())));
    sim.deliver_selected(|m| m.to == c && carries_notarize(m, &r));
    sim.enqueue(z, d, WireMsg::Single(Statement::Notarize(r.clone())));
    sim.deliver_selected(|m| {
        m.to == d
            && (carries_notarize(m, &r)
                || matches!(&m.msg, WireMsg::Single(Statement::Echo(y)) if *y == r))
    });
    for (x, nodes) in [(&p, &[a, b, c, e][..]), (&r, &[c, d, e])] {
        for from in [z3, z] {
            for &i in nodes {
                sim.enqueue(from, i, WireMsg::Single(Statement::Notarized(x.clone())));
            }
        }
        sim.deliver_selected(|m| to_any(m, nodes) && carries_notarized(m, x));
    }
    for i in [a, b, c] {
        sim.answer_node(i);
        assert_eq!(sim.nodes[i].state.current_view(), View::new(4), "node {i}");
    }
    for i in [a, b, c, e] {
        assert!(
            sim.nodes[i].notarized[&View::new(3)].contains(&p.id()),
            "node {i}"
        );
    }
    assert_eq!(
        sim.nodes[d].notarized[&View::new(3)],
        BTreeSet::from([r.id()])
    );
    assert!(!sim.nodes[b].notarized[&View::new(3)].contains(&r.id()));

    // Step 3: B leads view 4 on P, and T is final at A.
    let ctx = sim.nodes[b]
        .pending_propose
        .clone()
        .expect("b leads view 4");
    assert_eq!(ctx.parent, (View::new(3), p.payload));
    let t = sim.propose_at(b);
    sim.deliver_selected(|m| to_any(m, &[a, c]) && carries_notarize(m, &t));
    for i in [a, c] {
        sim.answer_node(i);
    }
    for from in [z3, z] {
        for i in [a, b, c] {
            sim.enqueue(from, i, WireMsg::Single(Statement::Notarize(t.clone())));
        }
        sim.enqueue(
            from,
            a,
            WireMsg::Single(Statement::Finalize(t.clone(), Signature)),
        );
    }
    sim.deliver_selected(|m| to_any(m, &[a, b, c]) && carries_notarize(m, &t));
    for i in [a, b, c] {
        sim.answer_node(i);
    }
    sim.deliver_selected(|m| {
        m.to == a && matches!(&m.msg, WireMsg::Single(Statement::Finalize(y, _)) if *y == t)
    });
    assert_eq!(sim.nodes[a].finalized.get(&View::new(4)), Some(&t));

    // The statements of A for T and of Z3 and Z for L decide L at E.
    let from_a = Participant::from_usize(a);
    sim.deliver_selected(|m| m.from == from_a && m.to == e && carries_finalized(m, &t));
    for from in [z3, z] {
        sim.enqueue(from, e, WireMsg::Single(Statement::Finalized(l.clone())));
    }
    sim.deliver_selected(|m| m.to == e && carries_finalized(m, &l));
    assert_eq!(sim.nodes[e].finalized.get(&View::new(1)), Some(&l));

    // The oracle reads the reports, so the run checks them.
    let finalizes = |act: &Activity<Scheme<PublicKey>, Sha256Digest>,
                     x: &Candidate<Sha256Digest>| {
        matches!(act, Activity::Finalization(f) if f.proposal == x.proposal())
    };
    assert!(sim.nodes[a].reports.iter().any(|act| finalizes(act, &t)));
    assert!(
        sim.nodes[e]
            .reports
            .iter()
            .any(|act| matches!(act, Activity::Nullification(n) if n.view() == View::new(1)))
    );
    assert!(sim.nodes[e].reports.iter().any(|act| finalizes(act, &l)));
    let notarized_at_d: Vec<_> = sim.nodes[d]
        .reports
        .iter()
        .filter_map(|act| match act {
            Activity::Notarization(n) if n.view() == View::new(3) => Some(n.proposal.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(notarized_at_d, vec![r.proposal()]);
    check_reports(&sim, honest.clone());

    // Step 4: the statements of A for T and of Z3 and Z for P decide P at D.
    sim.deliver_selected(|m| m.from == from_a && m.to == d && carries_finalized(m, &t));
    for from in [z3, z] {
        sim.enqueue(from, d, WireMsg::Single(Statement::Finalized(p.clone())));
    }
    sim.deliver_selected(|m| m.to == d && carries_finalized(m, &p));
    assert_eq!(sim.nodes[d].finalized.get(&View::new(3)), Some(&p));
    assert!(sim.nodes[d].reports.iter().any(|act| finalizes(act, &p)));
    check_reports(&sim, honest);
}

/// Checks the torn-sync crash model on interleaved records of views 1 and 2: each section keeps a
/// prefix of its records, some crash loses an earlier record of one section and keeps a later
/// record of the other, and only the relays before the first record survive among the other
/// outputs.
#[test]
fn torn_sync_keeps_a_prefix_of_each_section() {
    let epoch = Epoch::new(0);
    let r1 = Round::new(epoch, View::new(1));
    let r2 = Round::new(epoch, View::new(2));
    let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
    let c2 = Candidate::new(
        r2,
        View::zero(),
        genesis.id(),
        Sha256Digest::from([2u8; 32]),
    );
    let relay = |byte: u8| Output::Relay {
        round: r2,
        payload: Sha256Digest::from([byte; 32]),
    };
    let record = |vote: Vote<Sha256Digest>| Output::Record(Record::Vote(vote));
    let outputs: Vec<SimOutput> = vec![
        relay(8),
        record(Vote::Nullified(r1)),
        record(Vote::Notarize(c2.clone())),
        Output::Broadcast(Vote::Notarize(c2.clone())),
        record(Vote::Nullify(r1)),
        relay(9),
        record(Vote::Notarized(c2)),
        Output::Entered {
            view: View::new(2),
            leader: Participant::new(0),
        },
    ];
    let section = |o: &SimOutput| match o {
        Output::Record(r) => Some(r.view()),
        _ => None,
    };

    let mut split = false;
    for seed in 0..64 {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let kept = torn_sync(&outputs, 1.0, &mut rng).expect("records lie in two sections");
        let others: Vec<&SimOutput> = kept.iter().filter(|o| section(o).is_none()).collect();
        assert_eq!(others, vec![&outputs[0]]);
        for view in [View::new(1), View::new(2)] {
            let all: Vec<&SimOutput> = outputs
                .iter()
                .filter(|o| section(o) == Some(view))
                .collect();
            let got: Vec<&SimOutput> = kept.iter().filter(|o| section(o) == Some(view)).collect();
            assert_eq!(got[..], all[..got.len()]);
        }
        split |= outputs.iter().enumerate().any(|(i, later)| {
            section(later).is_some()
                && kept.contains(later)
                && outputs[..i].iter().any(|earlier| {
                    section(earlier).is_some_and(|v| Some(v) != section(later))
                        && !kept.contains(earlier)
                })
        });
    }
    assert!(split);
}

/// Checks that the ancestry walk of the agreement and lock checks follows an edge only when the
/// candidate names both the parent's view and its id. A decision at view 4 that names the id of
/// the view-1 decision with parent view 2 is not on its chain.
#[test]
fn sim_ancestry_walk_checks_the_parent_view_of_each_edge() {
    let mut sim = Sim::<Unsigned>::new(
        330_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let epoch = sim.epoch;
    let low = Candidate::new(
        Round::new(epoch, View::new(1)),
        View::zero(),
        sim.genesis.id(),
        Sha256Digest::from([1u8; 32]),
    );
    let high = |parent_view: u64| {
        Candidate::new(
            Round::new(epoch, View::new(4)),
            View::new(parent_view),
            low.id(),
            Sha256Digest::from([4u8; 32]),
        )
    };
    let (wrong, right) = (high(2), high(1));
    for c in [&low, &wrong, &right] {
        sim.known_candidates.insert(c.id(), c.clone());
    }
    assert!(sim.are_comparable(&low, &right));
    assert!(sim.are_comparable(&right, &low));
    assert!(!sim.are_comparable(&low, &wrong));
    assert!(!sim.are_comparable(&wrong, &low));

    // Two edges: the middle candidate must sit at the view that its child names.
    let middle = Candidate::new(
        Round::new(epoch, View::new(2)),
        View::new(1),
        low.id(),
        Sha256Digest::from([2u8; 32]),
    );
    let child = |parent_view: u64| {
        Candidate::new(
            Round::new(epoch, View::new(4)),
            View::new(parent_view),
            middle.id(),
            Sha256Digest::from([5u8; 32]),
        )
    };
    let (skewed, linked) = (child(3), child(2));
    for c in [&middle, &skewed, &linked] {
        sim.known_candidates.insert(c.id(), c.clone());
    }
    assert!(sim.are_comparable(&low, &linked));
    assert!(!sim.are_comparable(&low, &skewed));
}

/// One step of a run on a clock.
#[derive(Clone, Debug)]
enum Step<F: Finalizer> {
    Deliver {
        from: Participant,
        to: usize,
        msg: WireMsg<F>,
    },
    Propose {
        node: usize,
        view: View,
    },
    Verify {
        node: usize,
        view: View,
        id: Id,
    },
    Certify {
        node: usize,
        round: Round,
        payload: Sha256Digest,
    },
    Timeout {
        node: usize,
        view: View,
        reason: TimeoutReason,
    },
    Tick {
        node: usize,
    },
}

/// Time that a message from a sender takes to a receiver.
type Delay<F> = Box<dyn Fn(Participant, usize, &WireMsg<F>) -> u64>;

/// Settings of a run on a clock.
struct Setup<F: Finalizer> {
    /// Time that each message takes.
    delay: Delay<F>,
    /// Views whose leader proposes nothing.
    silent: BTreeSet<View>,
    /// Nodes that never run. A test sends their messages with `Clock::inject`.
    crashed: BTreeSet<usize>,
    /// Leader and certification timeouts.
    timeouts: (u64, u64),
    /// Latency of `propose`, and of `verify` and `certify`.
    costs: (u64, u64),
    /// Interval of the periodic summary ticks, if any.
    tick: Option<u64>,
}

/// Honest nodes on a clock. The application accepts every request after the latency of
/// `Setup::costs`.
struct Clock<F: SimFinalizer> {
    states: Vec<SimState<F>>,
    setup: Setup<F>,
    now: u64,
    steps: BTreeMap<(u64, u64), Step<F>>,
    seq: u64,
    turn: u64,
    /// Time and turn of each entry of each node into a view.
    entered: Vec<BTreeMap<View, (u64, u64)>>,
    /// Time and turn of each decision of each node.
    decided: Vec<BTreeMap<View, (u64, u64)>>,
    /// Time of each own `Nullify` vote of each node, by view.
    nullify_cast: Vec<BTreeMap<View, u64>>,
    /// Time of each leader's proposal.
    proposed: BTreeMap<View, u64>,
}

impl<F: SimFinalizer> Clock<F> {
    fn new(
        seed: u64,
        n: usize,
        delay: Delay<F>,
        silent: BTreeSet<View>,
        timeouts: (u64, u64),
    ) -> Self {
        let setup = Setup {
            delay,
            silent,
            crashed: BTreeSet::new(),
            timeouts,
            costs: (0, 0),
            tick: None,
        };
        Self::with_setup(seed, n, setup)
    }

    fn with_setup(seed: u64, n: usize, setup: Setup<F>) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let (schemes, _) = F::committee(&mut rng, n as u32);
        let genesis = Candidate::genesis(Epoch::new(0), Sha256Digest::from([0u8; 32]));
        let states = schemes
            .into_iter()
            .map(|scheme| {
                let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
                State::with_floor(
                    Epoch::new(0),
                    scheme,
                    elector,
                    Floor::Genesis(genesis.payload),
                )
            })
            .collect();
        let mut clock = Self {
            states,
            setup,
            now: 0,
            steps: BTreeMap::new(),
            seq: 0,
            turn: 0,
            entered: vec![BTreeMap::new(); n],
            decided: vec![BTreeMap::new(); n],
            nullify_cast: vec![BTreeMap::new(); n],
            proposed: BTreeMap::new(),
        };
        for node in clock.running() {
            let out = clock.states[node].end_replay();
            clock.dispatch(node, out);
            if let Some(tick) = clock.setup.tick {
                clock.push(tick, Step::Tick { node });
            }
        }
        clock
    }

    /// Returns the nodes that run.
    fn running(&self) -> Vec<usize> {
        (0..self.states.len())
            .filter(|i| !self.setup.crashed.contains(i))
            .collect()
    }

    fn push(&mut self, at: u64, step: Step<F>) {
        self.seq += 1;
        self.steps.insert((at, self.seq), step);
    }

    /// Delivers `msg` from `from` to `to` at time `at`.
    fn inject(&mut self, at: u64, from: Participant, to: usize, msg: WireMsg<F>) {
        self.push(at, Step::Deliver { from, to, msg });
    }

    fn send(&mut self, from: usize, to: usize, msg: WireMsg<F>) {
        if self.setup.crashed.contains(&to) {
            return;
        }
        let sender = Participant::from_usize(from);
        let at = self.now + (self.setup.delay)(sender, to, &msg);
        self.inject(at, sender, to, msg);
    }

    fn broadcast(&mut self, from: usize, msg: WireMsg<F>) {
        for to in 0..self.states.len() {
            if to != from {
                self.send(from, to, msg.clone());
            }
        }
    }

    fn dispatch(&mut self, idx: usize, outputs: Vec<Output<PublicKey, Sha256Digest, F>>) {
        self.turn += 1;
        let (propose_cost, check_cost) = self.setup.costs;
        for output in outputs {
            match output {
                Output::Broadcast(vote) => {
                    if let Vote::Nullify(round) = &vote {
                        self.nullify_cast[idx]
                            .entry(round.view())
                            .or_insert(self.now);
                    }
                    self.broadcast(idx, WireMsg::Single(Statement::from(vote)));
                }
                Output::BroadcastFinalized(c) => {
                    self.broadcast(idx, WireMsg::Single(Statement::Finalized(c)));
                }
                Output::BroadcastBatch(batch) => self.broadcast(idx, WireMsg::Batch(batch)),
                Output::BroadcastHave(round) => self.broadcast(idx, WireMsg::Have(round)),
                Output::SendFinalization { to, finalization } => {
                    self.send(idx, to.get() as usize, WireMsg::Finalization(finalization));
                }
                Output::Propose(ctx) => {
                    let view = ctx.round.view();
                    self.push(self.now + propose_cost, Step::Propose { node: idx, view });
                }
                Output::Verify {
                    context,
                    candidate_id,
                    ..
                } => {
                    let view = context.round.view();
                    let id = candidate_id;
                    self.push(
                        self.now + check_cost,
                        Step::Verify {
                            node: idx,
                            view,
                            id,
                        },
                    );
                }
                Output::Certify { round, payload } => {
                    self.push(
                        self.now + check_cost,
                        Step::Certify {
                            node: idx,
                            round,
                            payload,
                        },
                    );
                }
                Output::Entered { view, .. } => {
                    self.entered[idx]
                        .entry(view)
                        .or_insert((self.now, self.turn));
                    let (leader_timeout, certification_timeout) = self.setup.timeouts;
                    for (after, reason) in [
                        (leader_timeout, TimeoutReason::Leader),
                        (certification_timeout, TimeoutReason::Certification),
                    ] {
                        let step = Step::Timeout {
                            node: idx,
                            view,
                            reason,
                        };
                        self.push(self.now + after, step);
                    }
                }
                Output::Record(Record::Finalized { candidate, .. }) => {
                    self.decided[idx]
                        .entry(candidate.view())
                        .or_insert((self.now, self.turn));
                }
                Output::Block { sender, reason } => {
                    panic!("node {idx} blocked {sender}: {reason:?}");
                }
                _ => {}
            }
        }
    }

    /// Runs the next step. Returns false when no step is left.
    fn step(&mut self) -> bool {
        let Some(((at, _), step)) = self.steps.pop_first() else {
            return false;
        };
        self.now = at;
        let (idx, out) = match step {
            Step::Deliver { from, to, msg } => {
                let state = &mut self.states[to];
                let out = match msg {
                    WireMsg::Single(s) => state.statement(from, s),
                    WireMsg::Batch(b) => state.batch(from, b),
                    WireMsg::Have(r) => state.have(from, r),
                    WireMsg::Finalization(f) => state.finalization(from, f),
                };
                (to, out)
            }
            Step::Propose { node, view } => {
                if self.setup.silent.contains(&view) {
                    return true;
                }
                self.proposed.entry(view).or_insert(at);
                let mut payload = [0u8; 32];
                payload[..8].copy_from_slice(&view.get().to_be_bytes());
                let out = self.states[node].proposed(view, Some(Sha256Digest::from(payload)));
                (node, out)
            }
            Step::Verify { node, view, id } => (node, self.states[node].verified(view, id, true)),
            Step::Certify {
                node,
                round,
                payload,
            } => (node, self.states[node].certified(round, payload, true)),
            Step::Timeout { node, view, reason } => (node, self.states[node].timeout(view, reason)),
            Step::Tick { node } => {
                let next = at + self.setup.tick.expect("ticks are set");
                self.push(next, Step::Tick { node });
                (node, self.states[node].summary_tick())
            }
        };
        self.dispatch(idx, out);
        true
    }

    /// Runs every step up to time `until`.
    fn run(&mut self, until: u64) {
        while self
            .steps
            .first_key_value()
            .is_some_and(|((at, _), _)| *at <= until)
        {
            self.step();
        }
    }

    /// Runs steps until `done` holds.
    fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        while !done(self) {
            assert!(self.step(), "no step left");
        }
    }
}

/// Returns whether `msg` is a `Finalize` vote or a `Finalized` statement for view `view`.
fn is_finality_of(msg: &WireMsg<impl Finalizer>, view: View) -> bool {
    matches!(
        msg,
        WireMsg::Single(Statement::Finalize(c, _) | Statement::Finalized(c)) if c.view() == view
    )
}

/// Steady state on a clock (n honest nodes, every message takes `DELTA`, prompt answers): each
/// view is entered `2 * DELTA` after the proposal of the view before it, and each block is final
/// `3 * DELTA` after its proposal. Node `x` gets the `Finalize` votes and decision statements of
/// view `V - 1` `3 * DELTA / 2` late, so it holds the quorum of view `V` and its certification
/// before its floor reaches the parent. It enters `V + 1` in the turn that decides `V - 1`.
fn run_steady_state<F: SimFinalizer>(n: usize) {
    const DELTA: u64 = 100;
    const VIEWS: u64 = 8;
    const V: u64 = 4;
    let x = (V as usize + 2) % n;
    let delay: Delay<F> = Box::new(move |_, to, msg| {
        if to == x && is_finality_of(msg, View::new(V - 1)) {
            DELTA + 3 * DELTA / 2
        } else {
            DELTA
        }
    });
    let mut clock = Clock::<F>::new(n as u64, n, delay, BTreeSet::new(), (100_000, 150_000));
    clock.run((VIEWS + 1) * 2 * DELTA);

    for v in 1..=VIEWS {
        let view = View::new(v);
        let proposal = (v - 1) * 2 * DELTA;
        assert_eq!(clock.proposed[&view], proposal, "n={n} v={v}");
        for i in 0..n {
            let late = i == x && v == V + 1;
            let expected = if late { proposal + DELTA / 2 } else { proposal };
            assert_eq!(
                clock.entered[i][&view].0, expected,
                "n={n} node={i} entry of v{v}"
            );
            let late = i == x && v == V - 1;
            let expected = if late {
                proposal + 3 * DELTA + 3 * DELTA / 2
            } else {
                proposal + 3 * DELTA
            };
            assert_eq!(
                clock.decided[i][&view].0, expected,
                "n={n} node={i} decision of v{v}"
            );
        }
    }
    // Node x leaves view V in the turn that installs the floor at its parent.
    assert_eq!(
        clock.entered[x][&View::new(V + 1)].1,
        clock.decided[x][&View::new(V - 1)].1
    );
}

#[test]
fn sim_fast_steady_state_two_hops_per_view() {
    run_steady_state::<Unsigned>(4);
    run_steady_state::<Unsigned>(7);
    run_steady_state::<SignedEd>(4);
    run_steady_state::<SignedEd>(7);
}

/// A view without a proposal on a clock (every message takes `DELTA`, prompt answers): view
/// `v` is nullified, view `v + 1` is built on the floor in `v - 1`, gives no private exit, and
/// is left `3 * DELTA` after its proposal, when `notarized` and the decision arrive together.
/// View `v + 2` is left `2 * DELTA` after its proposal again.
fn run_skipped_view<F: SimFinalizer>(n: usize) {
    const DELTA: u64 = 100;
    let v = 4u64;
    let delay: Delay<F> = Box::new(|_, _, _| DELTA);
    let silent = BTreeSet::from([View::new(v)]);
    let mut clock = Clock::<F>::new(n as u64, n, delay, silent, (1_000, 1_500));
    clock.run(3_000);

    let next = clock.proposed[&View::new(v + 1)];
    let after = clock.proposed[&View::new(v + 2)];
    for i in 0..n {
        assert!(!clock.decided[i].contains_key(&View::new(v)));
        assert!(
            clock.entered[i].contains_key(&View::new(v + 1)),
            "n={n} node={i}"
        );
        assert_eq!(
            clock.entered[i][&View::new(v + 2)].0,
            next + 3 * DELTA,
            "n={n} node={i}"
        );
        assert_eq!(
            clock.decided[i][&View::new(v + 1)].0,
            next + 3 * DELTA,
            "n={n} node={i}"
        );
        assert_eq!(
            clock.entered[i][&View::new(v + 3)].0,
            after + 2 * DELTA,
            "n={n} node={i}"
        );
        assert_eq!(
            clock.decided[i][&View::new(v + 2)].0,
            after + 3 * DELTA,
            "n={n} node={i}"
        );
    }
}

#[test]
fn sim_fast_skipped_view_takes_three_hops_once() {
    run_skipped_view::<Unsigned>(4);
    run_skipped_view::<Unsigned>(7);
    run_skipped_view::<SignedEd>(4);
    run_skipped_view::<SignedEd>(7);
}

/// Steady state on a clock with `f` nodes that never run (every message takes `DELTA`, prompt
/// answers): every quorum needs each honest node, and the honest-led views before the first
/// silent leader still enter the next view `2 * DELTA` after the proposal and decide
/// `3 * DELTA` after it.
fn run_steady_state_with_silent_nodes<F: SimFinalizer>(n: usize) {
    const DELTA: u64 = 100;
    let f = N3f1::max_faults(n) as usize;
    let setup = Setup {
        delay: Box::new(|_, _, _| DELTA),
        silent: BTreeSet::new(),
        crashed: (n - f..n).collect(),
        timeouts: (100_000, 150_000),
        costs: (0, 0),
        tick: None,
    };
    let mut clock = Clock::<F>::with_setup(n as u64, n, setup);
    let last = (n - f - 1) as u64;
    clock.run((last + 1) * 2 * DELTA);
    for v in 1..=last {
        let proposal = (v - 1) * 2 * DELTA;
        assert_eq!(clock.proposed[&View::new(v)], proposal, "n={n} v={v}");
        for i in clock.running() {
            assert_eq!(
                clock.entered[i][&View::new(v)].0,
                proposal,
                "n={n} node={i} v={v}"
            );
            assert_eq!(
                clock.entered[i][&View::new(v + 1)].0,
                proposal + 2 * DELTA,
                "n={n} node={i} v={v}"
            );
            assert_eq!(
                clock.decided[i][&View::new(v)].0,
                proposal + 3 * DELTA,
                "n={n} node={i} v={v}"
            );
        }
    }
}

#[test]
fn sim_fast_steady_state_with_f_silent_nodes_two_hops_per_view() {
    run_steady_state_with_silent_nodes::<Unsigned>(4);
    run_steady_state_with_silent_nodes::<Unsigned>(7);
    run_steady_state_with_silent_nodes::<SignedEd>(4);
    run_steady_state_with_silent_nodes::<SignedEd>(7);
}

/// Timing of the late-entrant schedule.
const LATE_DELTA: u64 = 100;
const LATE_PROPOSE: u64 = 10;
const LATE_CHECK: u64 = 20;
const LATE_TICK: u64 = 50;
/// The recipe's minimums with `V = 0`: `5 * Delta + C + P + t_s` and
/// `6 * Delta + 3 * C + P + t_s`.
const LATE_LEADER_TIMEOUT: u64 = 5 * LATE_DELTA + LATE_CHECK + LATE_PROPOSE + LATE_TICK;
const LATE_CERTIFICATION_TIMEOUT: u64 = 6 * LATE_DELTA + 3 * LATE_CHECK + LATE_PROPOSE + LATE_TICK;

/// Late entrants on a clock (n = 7; faulty 5 and 6 never run; every message takes `DELTA`,
/// `propose` takes `P`, `verify` and `certify` take `C`, and every node ticks every `t_s`):
/// - Views 1 to 4 decide. Once every honest node decided view 4, faulty 5 proposes p on it in
///   view 5 to every honest node, and p is final at every honest node.
/// - Once every honest node decided p, faulty 6 proposes c on p in view 6 to A = 1, B1 = 2 and
///   B2 = 3, and faulty 5 votes for c at A. Votes of view 6 among A, B1 and B2 take no time.
///   A holds a quorum for c on its floor p and leaves view 6 after verify and certify. L = 0,
///   the leader of view 7, and M = 4 get the first votes after `DELTA`, echo, and leave view 6
///   on `notarized(c)`, `3 * DELTA` after A.
///
/// Returns the clock after view 7 decided or after a time limit.
fn run_late_entrants<F: SimFinalizer>(timeouts: (u64, u64)) -> Clock<F> {
    let early = [1usize, 2, 3];
    let delay: Delay<F> = Box::new(move |from, to, msg| {
        let in_view_six = matches!(
            msg,
            WireMsg::Single(
                Statement::Notarize(c)
                    | Statement::Echo(c)
                    | Statement::Notarized(c)
                    | Statement::Finalize(c, _)
            ) if c.view() == View::new(6)
        );
        if in_view_six && early.contains(&(from.get() as usize)) && early.contains(&to) {
            0
        } else {
            LATE_DELTA
        }
    });
    let setup = Setup {
        delay,
        silent: BTreeSet::new(),
        crashed: BTreeSet::from([5, 6]),
        timeouts,
        costs: (LATE_PROPOSE, LATE_CHECK),
        tick: Some(LATE_TICK),
    };
    let mut clock = Clock::<F>::with_setup(7, 7, setup);
    let honest = clock.running();
    let decided = |clock: &Clock<F>, view: u64| {
        honest
            .iter()
            .all(|&i| clock.decided[i].contains_key(&View::new(view)))
    };
    let wait = |clock: &mut Clock<F>, view: u64| {
        let limit = clock.now + 3_000;
        clock.run_until(|clock| decided(clock, view) || clock.now > limit);
        let views: Vec<View> = clock.states.iter().map(|s| s.current_view()).collect();
        assert!(
            decided(clock, view),
            "view {view} undecided at {}: views {views:?}",
            clock.now
        );
    };

    wait(&mut clock, 4);
    let tip = clock.states[0].highest_finalized().clone();
    assert_eq!(tip.view(), View::new(4));
    let p = Candidate::new(
        Round::new(Epoch::new(0), View::new(5)),
        tip.view(),
        tip.id(),
        Sha256Digest::from([0x55; 32]),
    );
    for &i in &honest {
        let msg = WireMsg::Single(Statement::Notarize(p.clone()));
        clock.inject(clock.now, Participant::new(5), i, msg);
    }

    wait(&mut clock, 5);
    let c = Candidate::new(
        Round::new(Epoch::new(0), View::new(6)),
        View::new(5),
        p.id(),
        Sha256Digest::from([0x66; 32]),
    );
    for i in early {
        let msg = WireMsg::Single(Statement::Notarize(c.clone()));
        clock.inject(clock.now, Participant::new(6), i, msg);
    }
    let msg = WireMsg::Single(Statement::Notarize(c));
    clock.inject(clock.now, Participant::new(5), early[0], msg);
    let limit = clock.now + 3_000;
    clock.run_until(|clock| decided(clock, 7) || clock.now > limit);
    clock
}

#[test]
fn sim_fast_late_entrants_with_advised_timers_decide() {
    fn check<F: SimFinalizer>() {
        let (a, l) = (1usize, 0usize);
        let clock = run_late_entrants::<F>((LATE_LEADER_TIMEOUT, LATE_CERTIFICATION_TIMEOUT));
        let view = View::new(7);
        let spread = clock.entered[l][&view].0 - clock.entered[a][&view].0;
        assert_eq!(spread, 3 * LATE_DELTA);
        for i in clock.running() {
            assert!(clock.decided[i].contains_key(&view), "node {i}");
            assert!(!clock.nullify_cast[i].contains_key(&view), "node {i}");
        }

        // A leader timer one below the measured spread, P, and DELTA fires at A before L's
        // proposal arrives.
        let leader_timeout = spread + LATE_PROPOSE + LATE_DELTA - 1;
        let clock = run_late_entrants::<F>((leader_timeout, LATE_CERTIFICATION_TIMEOUT));
        assert_eq!(
            clock.nullify_cast[a].get(&view),
            Some(&(clock.entered[a][&view].0 + leader_timeout))
        );

        // An advance timer one below the time A needs to lock (the proposal, verify, the
        // Notarize votes, and certify) fires at A before its Finalize vote. The leader timer
        // fires just after the proposal arrives.
        let certification_timeout = spread + LATE_PROPOSE + 2 * LATE_DELTA + 2 * LATE_CHECK - 1;
        let clock = run_late_entrants::<F>((leader_timeout + 2, certification_timeout));
        assert_eq!(
            clock.nullify_cast[a].get(&view),
            Some(&(clock.entered[a][&view].0 + certification_timeout))
        );
    }
    check::<Unsigned>();
    check::<SignedEd>();
}

/// Returns whether `m` carries a single `Nullify` or `Nullified` vote for `view`.
fn carries_nullification<F: Finalizer>(m: &InFlight<F>, view: View) -> bool {
    matches!(
        &m.msg,
        WireMsg::Single(Statement::Nullify(r) | Statement::Nullified(r)) if r.view() == view
    )
}

/// Returns whether `m` carries a single `Nullified` vote for `view`.
fn carries_nullified<F: Finalizer>(m: &InFlight<F>, view: View) -> bool {
    matches!(&m.msg, WireMsg::Single(Statement::Nullified(r)) if r.view() == view)
}

/// Returns whether the journal of node `idx` holds `Record::Fast` and the own `Finalize` vote
/// for `c`.
fn journaled_fast_and_finalize<F: SimFinalizer>(
    sim: &Sim<F>,
    idx: usize,
    c: &Candidate<Sha256Digest>,
) -> bool {
    let journal = &sim.nodes[idx].journal;
    journal
        .iter()
        .any(|r| matches!(r, Record::Fast { candidate, .. } if candidate == c))
        && journal
            .iter()
            .any(|r| matches!(r, Record::Vote(Vote::Finalize(x, _)) if x == c))
}

/// Lets views 1 and 2 decide with the faulty node silent, so all honest nodes of a sim at
/// `n = 4` share the floor in view 2 and enter view 3, which the faulty node 3 leads. Returns the
/// floor.
fn decide_views_one_and_two<F: SimFinalizer>(sim: &mut Sim<F>) -> Candidate<Sha256Digest> {
    sim.drain_steps(2_000);
    let g = sim.nodes[0].state.highest_finalized().clone();
    assert_eq!(g.view(), View::new(2));
    assert_eq!(sim.nodes[0].state.leader(View::new(3)), Participant::new(3));
    for node in &sim.nodes {
        assert_eq!(node.state.highest_finalized(), &g);
        assert_eq!(node.state.current_view(), View::new(3));
    }
    g
}

/// Two handovers after a faulty leader (n = 4, honest A, B, C and faulty Z lead views g + 1,
/// g + 2, g + 3, g + 4 in the order Z, A, B, C on the common floor g):
/// 1. In g + 1, A holds a quorum for Z's x on g, leaves, and builds y on x. B and C nullify
///    g + 1 with Z.
/// 2. In g + 2, Z gives B notarized(x) and Notarize(y). B latches fast(y), certifies it, and
///    sends Finalize(y), but y does not sit on the floor, so B stays until A, C, and Z nullify
///    g + 2.
/// 3. B builds z on x over the nullified g + 2, and z is final in g + 3 at A, B, and C.
fn run_two_handovers<F: SimFinalizer>() {
    let mut sim = Sim::<F>::new(
        320_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let z = Participant::new(3);
    let (a, b, c) = (0usize, 1usize, 2usize);
    let g = decide_views_one_and_two(&mut sim);
    let (v1, v2, v3) = (View::new(3), View::new(4), View::new(5));
    let round = |v: View| Round::new(Epoch::new(0), v);

    // Step 1: Z proposes x on g to A and B, and A's Notarize(x) reaches neither B nor C.
    let x = Candidate::new(round(v1), g.view(), g.id(), sim.next_digest());
    sim.known_candidates.insert(x.id(), x.clone());
    sim.publish(&x, [a, b]);
    for i in [a, b] {
        let out = sim.nodes[i].state.vote(z, Vote::Notarize(x.clone()));
        sim.process_outputs(i, out);
        sim.answer_node(i);
    }
    let from_a = Participant::from_usize(a);
    sim.pool
        .retain(|m| !(m.from == from_a && carries_notarize(m, &x)));
    sim.deliver_selected(|m| m.to == a);
    sim.answer_node(a);
    assert!(sim.nodes[a].state.is_fast(v1, &x.id()));
    assert_eq!(sim.nodes[a].state.current_view(), v2);
    let y = sim.propose_at(a);
    assert_eq!(y.parent_id, x.id());

    // B and C miss the quorum and nullify g + 1 with Z.
    sim.deliver_selected(|m| m.to != a);
    sim.fire_timeout(b, TimeoutReason::Certification);
    sim.fire_timeout(c, TimeoutReason::Leader);
    for i in [b, c] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullify(round(v1))));
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullified(round(v1))));
    }
    sim.deliver_selected(|_| true);
    for i in [a, b, c] {
        assert_eq!(sim.nodes[i].state.current_view(), v2);
    }
    assert!(sim.nodes[b].pending_verify.is_none());

    // Step 2: Z gives B notarized(x) and Notarize(y). B votes for y, latches fast(y), certifies
    // it, and sends Finalize(y), but stays in g + 2.
    let out = sim.nodes[b].state.vote(z, Vote::Notarized(x.clone()));
    sim.process_outputs(b, out);
    sim.answer_node(b);
    let out = sim.nodes[b].state.vote(z, Vote::Notarize(y.clone()));
    sim.process_outputs(b, out);
    sim.answer_node(b);
    assert!(sim.nodes[b].state.is_notarized(v1, &x.id()));
    assert!(journaled_fast_and_finalize(&sim, b, &y));
    assert_eq!(sim.nodes[b].state.current_view(), v2);

    // A, C, and Z nullify g + 2 before B's votes reach A or C. B enters g + 3 only then.
    sim.fire_timeout(a, TimeoutReason::Certification);
    sim.fire_timeout(c, TimeoutReason::Certification);
    for i in [a, b, c] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullify(round(v2))));
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullified(round(v2))));
    }
    assert_eq!(sim.nodes[b].state.current_view(), v2);
    sim.deliver_selected(|m| carries_nullification(m, v2));
    assert!(sim.nodes[b].state.is_nullified(v2));
    assert_eq!(sim.nodes[b].state.current_view(), v3);

    // Step 3: B builds z on x over the nullified g + 2, not on y and not on g.
    let ctx = sim.nodes[b].pending_propose.clone().expect("B leads g + 3");
    assert_eq!(ctx.parent, (v1, x.payload));
    let zc = sim.propose_at(b);
    sim.drain_steps(2_000);
    for i in [a, b, c] {
        assert_eq!(sim.nodes[i].finalized.get(&v3), Some(&zc), "node {i}");
    }
}

#[test]
fn sim_fast_two_handovers_decide_the_second_honest_view() {
    run_two_handovers::<Unsigned>();
    run_two_handovers::<SignedEd>();
}

/// Recovery schedule (n = 4, all honest, floors at genesis, A leads view 2 and B leads view 3):
/// 1. A, C, D nullify view 1 while B is cut off. A proposes y on genesis, and D votes for it.
///    C nullifies view 2 before the proposal reaches it and holds fewer than W Notarize(y). A,
///    C, D nullify view 2 and enter view 3.
/// 2. B gets the first votes of A and D for y while it is in view 1, and then the three single
///    Nullified(1) votes. The entry into view 2 echoes y and asks to verify it. B votes for y,
///    latches fast(y), certifies it, and sends Finalize(y). y does not sit on the floor, so B
///    stays in view 2 and proposes nothing while nullified(2) is held back.
/// 3. With nullified(2), B enters view 3, builds on genesis, and view 3 decides.
fn run_recovery_schedule<F: SimFinalizer>() {
    let mut sim = Sim::<F>::new(
        330_000,
        4,
        0,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let (c, d, a, b) = (0usize, 1usize, 2usize, 3usize);
    let (v1, v2, v3) = (View::new(1), View::new(2), View::new(3));
    assert_eq!(sim.nodes[0].state.leader(v2), Participant::from_usize(a));
    assert_eq!(sim.nodes[0].state.leader(v3), Participant::from_usize(b));

    // Step 1: D, the leader of view 1, fails to build. A, C, D nullify view 1. Summaries are
    // lost before stabilization.
    sim.nodes[d].pending_propose = None;
    let out = sim.nodes[d].state.proposed(v1, None);
    sim.process_outputs(d, out);
    sim.fire_timeout(a, TimeoutReason::Leader);
    sim.fire_timeout(c, TimeoutReason::Leader);
    sim.pool.retain(|m| !matches!(m.msg, WireMsg::Batch(_)));
    sim.deliver_selected(|m| m.to != b);
    for i in [a, c, d] {
        assert_eq!(sim.nodes[i].state.current_view(), v2);
    }

    // A proposes y. C nullifies view 2 before y reaches it, and D's vote does not reach C.
    sim.fire_timeout(c, TimeoutReason::Leader);
    let y = sim.propose_at(a);
    sim.pool.retain(|m| !matches!(m.msg, WireMsg::Batch(_)));
    sim.deliver_selected(|m| m.to == d);
    sim.answer_node(d);
    let from_d = Participant::from_usize(d);
    sim.pool
        .retain(|m| !(m.from == from_d && m.to == c && carries_notarize(m, &y)));
    sim.deliver_selected(|m| m.to != b);
    sim.fire_timeout(a, TimeoutReason::Certification);
    sim.fire_timeout(d, TimeoutReason::Certification);
    sim.pool.retain(|m| !matches!(m.msg, WireMsg::Batch(_)));
    sim.deliver_selected(|m| m.to != b);
    for i in [a, c, d] {
        assert_eq!(sim.nodes[i].state.current_view(), v3);
    }
    assert!(
        sim.nodes[c]
            .state
            .own_votes(v2)
            .iter()
            .all(|v| !matches!(v, Vote::Echo(_)))
    );

    // Step 2: B gets the Notarize(y) votes of A and D in view 1, and then the Nullified(1)
    // votes. Entry into view 2 echoes y and asks to verify it.
    sim.deliver_selected(|m| {
        m.to == b && matches!(&m.msg, WireMsg::Single(Statement::Notarize(_)))
    });
    assert_eq!(sim.nodes[b].state.current_view(), v1);
    sim.deliver_selected(|m| m.to == b && carries_nullified(m, v1));
    assert_eq!(sim.nodes[b].state.current_view(), v2);
    assert!(sim.nodes[b].journal.iter().any(|r| matches!(
        r,
        Record::Echo { candidate, .. } if *candidate == y
    )));
    assert!(
        sim.nodes[b]
            .pending_verify
            .is_some_and(|(v, id, _)| v == v2 && id == y.id())
    );

    // B's verify and certify answers complete Q1(y) and R7. A propose request, which only a
    // private exit of view 2 would give, would return before nullified(2) is released.
    sim.answer_node(b);
    assert!(journaled_fast_and_finalize(&sim, b, &y));
    if sim.nodes[b].pending_propose.is_some() {
        let _ = sim.propose_at(b);
    }
    assert_eq!(sim.nodes[b].state.current_view(), v2);

    // Step 3: nullified(2) reaches B. B enters view 3 and builds on genesis.
    sim.deliver_selected(|m| m.to == b && carries_nullified(m, v2));
    assert_eq!(sim.nodes[b].state.current_view(), v3);
    let ctx = sim.nodes[b]
        .pending_propose
        .clone()
        .expect("B leads view 3");
    assert_eq!(ctx.parent, (View::zero(), sim.genesis.payload));
    let zc = sim.propose_at(b);
    sim.drain_steps(2_000);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert_eq!(node.finalized.get(&v3), Some(&zc), "node {i}");
    }
}

#[test]
fn sim_fast_recovery_waits_for_nullification_after_an_off_floor_quorum() {
    run_recovery_schedule::<Unsigned>();
    run_recovery_schedule::<SignedEd>();
}

/// Starts a child of a parent that only one node ever holds as fast (n = 4, honest H0, H1, H2
/// and faulty Z, which leads view g + 1 on the common floor g). Z proposes p to H0 and H1. H0
/// holds a quorum for p, leaves g + 1, and builds c on p in g + 2. H1 and H2 nullify g + 1 with
/// Z and never hold p as notarized. Z votes for c. Returns p and c.
fn start_child_of_unreported_parent<F: SimFinalizer>(
    sim: &mut Sim<F>,
) -> (Candidate<Sha256Digest>, Candidate<Sha256Digest>) {
    let z = Participant::new(3);
    let (h0, h1, h2) = (0usize, 1usize, 2usize);
    let g = decide_views_one_and_two(sim);
    let (v1, v2) = (View::new(3), View::new(4));
    let round = |v: View| Round::new(Epoch::new(0), v);

    let p = Candidate::new(round(v1), g.view(), g.id(), sim.next_digest());
    sim.known_candidates.insert(p.id(), p.clone());
    sim.publish(&p, [h0, h1]);
    for i in [h0, h1] {
        let out = sim.nodes[i].state.vote(z, Vote::Notarize(p.clone()));
        sim.process_outputs(i, out);
        sim.answer_node(i);
    }
    let from_h0 = Participant::from_usize(h0);
    sim.pool
        .retain(|m| !(m.from == from_h0 && carries_notarize(m, &p)));
    sim.deliver_selected(|m| m.to == h0);
    sim.answer_node(h0);
    assert_eq!(sim.nodes[h0].state.current_view(), v2);
    let c = sim.propose_at(h0);

    sim.deliver_selected(|m| m.to != h0);
    sim.fire_timeout(h1, TimeoutReason::Certification);
    sim.fire_timeout(h2, TimeoutReason::Leader);
    for i in [h1, h2] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullify(round(v1))));
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullified(round(v1))));
    }
    sim.deliver_selected(|_| true);
    for i in [h0, h1, h2] {
        assert_eq!(sim.nodes[i].state.current_view(), v2);
        sim.enqueue(z, i, WireMsg::Single(Statement::Notarize(c.clone())));
    }
    (p, c)
}

/// A child of a parent that only one node ever holds as fast, started by
/// [`start_child_of_unreported_parent`]. H1 and H2 echo c, every node holds notarized(c), and
/// every application certifies c from the blocks it fetches, so g + 2 decides c.
fn run_child_of_unreported_parent<F: SimFinalizer>() {
    let mut sim = Sim::<F>::new(
        340_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let (h0, h1, h2) = (0usize, 1usize, 2usize);
    let (p, c) = start_child_of_unreported_parent(&mut sim);
    let v2 = c.view();
    assert_eq!(c.parent_id, p.id());
    sim.drain_steps(2_000);

    for i in [h0, h1, h2] {
        assert_eq!(sim.nodes[i].finalized.get(&v2), Some(&c), "node {i}");
        assert!(
            !sim.nodes[i].reports.iter().any(|act| matches!(
                act,
                Activity::Notarization(n) if n.proposal.payload == p.payload
            )),
            "node {i}"
        );
    }
    for i in [h1, h2] {
        assert!(sim.nodes[i].journal.iter().any(|r| matches!(
            r,
            Record::Certified { round, payload, success: true }
                if round.view() == v2 && *payload == c.payload
        )));
    }
}

#[test]
fn sim_fast_child_of_unreported_parent_decides() {
    run_child_of_unreported_parent::<Unsigned>();
    run_child_of_unreported_parent::<SignedEd>();
}

/// Under the pure variant, statements decide a parent in a view that the deciding node reported
/// nullified. In the run of [`start_child_of_unreported_parent`], H0 decides c. Before H1 holds a
/// quorum for c, it holds the statement of H0 for c and that of Z for p. These `W` statements
/// decide p, the parent of c, in the view that H1 and H2 nullified.
#[test]
fn sim_fast_statements_decide_a_parent_in_a_nullified_view() {
    let mut sim = Sim::<Unsigned>::new(
        340_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let z = Participant::new(3);
    let (h0, h1, h2) = (0usize, 1usize, 2usize);
    let (p, c) = start_child_of_unreported_parent(&mut sim);
    let (v1, v2) = (p.view(), c.view());
    assert_eq!(c.parent_id, p.id());

    // H2 sends nothing about the decision of c to H1 yet.
    let from_h2 = Participant::from_usize(h2);
    let held = |m: &InFlight| {
        m.from == from_h2
            && m.to == h1
            && matches!(
                &m.msg,
                WireMsg::Single(Statement::Finalize(..) | Statement::Finalized(_))
            )
    };
    for _ in 0..10 {
        sim.deliver_selected(|m| !held(m));
        for i in [h0, h1, h2] {
            sim.answer_node(i);
        }
    }
    assert_eq!(sim.nodes[h0].finalized.get(&v2), Some(&c));
    assert_eq!(sim.nodes[h1].finalized.get(&v2), None);
    assert!(sim.nodes[h1].nullified.contains(&v1));

    sim.enqueue(z, h1, WireMsg::Single(Statement::Finalized(p.clone())));
    sim.deliver_selected(|m| !held(m));
    assert_eq!(sim.nodes[h1].finalized.get(&v1), Some(&p));
    sim.deliver_selected(|_| true);
    for i in [h0, h1, h2] {
        assert_eq!(sim.nodes[i].finalized.get(&v2), Some(&c), "node {i}");
    }

    // The reporter oracle of the end-to-end tests accepts these reports.
    check_reports(&sim, [h0, h1, h2]);
}

/// A node locked without an exit (n = 4 with faulty Z, n = 7 with faulty Z1, Z2). View 1 is
/// nullified, so the candidate c of view 2 on genesis does not sit on the floor:
/// - Before stabilization, only B gets the first votes for c. It latches fast(c), certifies c,
///   and holds its Finalize vote without an exit. The faulty nodes are silent after that.
/// - At n = 7, W Nullified votes make B send Nullified, which does not end the view.
/// - In the fair suffix, restated Notarize votes, Echo, Q2, and Notarized end the view on
///   notarized(c), and every honest node decides above view 2.
fn run_locked_without_exit<F: SimFinalizer>(n: usize) {
    let f = N3f1::max_faults(n) as usize;
    let h = n - f;
    let mut sim = Sim::<F>::new(
        350_000 + n as u64,
        n,
        f,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let faulty: Vec<Participant> = (h..n).map(Participant::from_usize).collect();
    let v2 = View::new(2);
    for i in 0..h {
        sim.nodes[i].pending_propose = None;
        sim.fire_timeout(i, TimeoutReason::Leader);
    }
    sim.deliver_selected(|_| true);
    for node in &sim.nodes {
        assert_eq!(node.state.current_view(), v2);
    }

    let l = sim.nodes[0].state.leader(v2).get() as usize;
    let b = usize::from(l == 0);
    let c = sim.propose_at(l);
    let from_l = Participant::from_usize(l);
    sim.deliver_selected(|m| m.from == from_l && matches!(m.msg, WireMsg::Single(_)));
    for i in 0..h {
        sim.answer_node(i);
    }
    // Only B gets the first votes of the others.
    sim.pool.retain(|m| !(m.to != b && carries_notarize(m, &c)));
    for &z in &faulty {
        let out = sim.nodes[b].state.vote(z, Vote::Notarize(c.clone()));
        sim.process_outputs(b, out);
    }
    sim.deliver_selected(|m| m.to == b);
    sim.answer_node(b);
    assert!(journaled_fast_and_finalize(&sim, b, &c));
    assert_eq!(sim.nodes[b].state.current_view(), v2);
    for i in (0..h).filter(|&i| i != b) {
        assert!(!sim.nodes[i].state.is_fast(v2, &c.id()));
    }

    if n == 7 {
        // A gets a quorum of Nullify votes with the faulty ones and sends Nullified(2). With
        // the faulty Nullified votes, B holds W of them and sends Nullified(2), which does not
        // end the view.
        let a = (0..h)
            .find(|&i| i != b && i != l)
            .expect("third honest node");
        let round2 = Round::new(Epoch::new(0), v2);
        for i in (0..h).filter(|&i| i != b) {
            sim.fire_timeout(i, TimeoutReason::Certification);
        }
        for &z in &faulty {
            let out = sim.nodes[a].state.vote(z, Vote::Nullify(round2));
            sim.process_outputs(a, out);
        }
        sim.deliver_selected(|m| m.to == a && carries_nullification(m, v2));
        let from_a = Participant::from_usize(a);
        sim.deliver_selected(|m| m.from == from_a && m.to == b && carries_nullified(m, v2));
        for &z in &faulty {
            let out = sim.nodes[b].state.vote(z, Vote::Nullified(round2));
            sim.process_outputs(b, out);
        }
        assert!(
            sim.nodes[b]
                .state
                .own_votes(v2)
                .contains(&Vote::Nullified(round2))
        );
        assert!(!sim.nodes[b].state.is_nullified(v2));
        assert_eq!(sim.nodes[b].state.current_view(), v2);
    }

    // The remaining pre-stabilization traffic is lost, and the faulty nodes stay silent.
    sim.pool.clear();
    sim.run_fair_suffix(2);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(
            node.notarized
                .get(&v2)
                .is_some_and(|ids| ids.contains(&c.id())),
            "node {i}"
        );
        assert!(!node.nullified.contains(&v2), "node {i}");
        assert!(node.state.highest_finalized().view() > v2, "node {i}");
    }
}

#[test]
fn sim_fast_locked_node_without_exit_leaves_on_restated_votes() {
    run_locked_without_exit::<Unsigned>(4);
    run_locked_without_exit::<Unsigned>(7);
    run_locked_without_exit::<SignedEd>(4);
    run_locked_without_exit::<SignedEd>(7);
}

/// Fewer than W honest nodes leave view 1 on a private candidate (n = 4: one node, n = 7: two
/// nodes). The other honest nodes miss the live Notarize votes of the leavers while the faulty
/// nodes stay silent. The leavers restate the open view 1 from their next view, so Echo, Q2,
/// and Notarized end view 1 everywhere and every honest node decides above it.
fn run_open_view_restated<F: SimFinalizer>(n: usize) {
    let f = N3f1::max_faults(n) as usize;
    let h = n - f;
    let w = f + 1;
    let mut tested = 0;
    let mut seed = 0;
    while tested < 3 {
        let mut sim = Sim::<F>::new(
            360_000 + 1_000 * n as u64 + seed,
            n,
            f,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        seed += 1;
        let u = View::new(1);
        let l = sim.nodes[0].state.leader(u).get() as usize;
        if l >= h {
            continue;
        }
        tested += 1;
        let mut ordered = vec![l];
        ordered.extend((0..h).filter(|&i| i != l));
        let leavers = ordered[..w - 1].to_vec();
        let voters = ordered[..w].to_vec();
        let extra = ordered[w - 1];
        let late = ordered[w..].to_vec();

        // The leader's proposal reaches only W honest nodes, which vote.
        let p = sim.propose_at(l);
        sim.pool.clear();
        for &i in &voters[1..] {
            let out = sim.nodes[i]
                .state
                .vote(Participant::from_usize(l), Vote::Notarize(p.clone()));
            sim.process_outputs(i, out);
            sim.answer_node(i);
        }
        sim.pool.clear();

        // Only the leavers get every vote (W honest and f faulty, Q in all), and they leave.
        for &i in &leavers {
            for src in voters.iter().copied().chain(h..n) {
                if src != i {
                    let out = sim.nodes[i]
                        .state
                        .vote(Participant::from_usize(src), Vote::Notarize(p.clone()));
                    sim.process_outputs(i, out);
                }
            }
            sim.answer_node(i);
        }
        sim.pool.clear();
        // The late nodes get the vote of one voter, fewer than W.
        for &i in &late {
            let out = sim.nodes[i]
                .state
                .vote(Participant::from_usize(extra), Vote::Notarize(p.clone()));
            sim.process_outputs(i, out);
        }
        sim.pool.clear();
        for &i in &leavers {
            assert_eq!(sim.nodes[i].state.current_view(), View::new(2));
            assert!(!sim.nodes[i].state.is_notarized(u, &p.id()));
        }
        for &i in &ordered[w - 1..] {
            assert_eq!(sim.nodes[i].state.current_view(), u);
        }

        sim.run_fair_suffix(2);
        for (i, node) in sim.nodes.iter().enumerate() {
            assert!(node.state.highest_finalized().view() > u, "node {i}");
        }
    }
}

#[test]
fn sim_fast_open_view_restated_by_fewer_than_w_leavers() {
    run_open_view_restated::<Unsigned>(4);
    run_open_view_restated::<Unsigned>(7);
    run_open_view_restated::<SignedEd>(4);
    run_open_view_restated::<SignedEd>(7);
}

/// Three views on genesis, each with a fast and certified candidate at one honest node, all
/// nullified (n = 4 with faulty Z silent after its votes). The holder of view 1 leaves it at once
/// because its candidate sits on the genesis floor. The holders of views 2 and 3 stay until the
/// nullification arrives, because their candidates do not. The leader of view 4 builds on
/// genesis, and every honest node decides above view 3.
fn run_fast_candidates_on_genesis<F: SimFinalizer>() {
    let mut sim = Sim::<F>::new(
        370_000,
        4,
        1,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let z = Participant::new(3);
    for v in 1..=3u64 {
        let view = View::new(v);
        let round = Round::new(sim.epoch, view);
        let holder = (v - 1) as usize;
        let helper = (holder + 1) % 3;
        let other = (holder + 2) % 3;
        let cand = Candidate::new(round, View::zero(), sim.genesis.id(), sim.next_digest());
        sim.known_candidates.insert(cand.id(), cand.clone());
        sim.publish(&cand, [holder]);
        for src in [
            Participant::from_usize(helper),
            Participant::from_usize(other),
            z,
        ] {
            let out = sim.nodes[holder]
                .state
                .vote(src, Vote::Notarize(cand.clone()));
            sim.process_outputs(holder, out);
        }
        sim.answer_node(holder);
        sim.pool.clear();
        assert!(sim.nodes[holder].state.is_fast(view, &cand.id()));
        let expected = if v == 1 { View::new(2) } else { view };
        assert_eq!(sim.nodes[holder].state.current_view(), expected);

        for target in 0..3usize {
            for src in [helper, other, holder] {
                if src != target {
                    let from = Participant::from_usize(src);
                    let out = sim.nodes[target].state.vote(from, Vote::Nullified(round));
                    sim.process_outputs(target, out);
                }
            }
            let out = sim.nodes[target].state.vote(z, Vote::Nullified(round));
            sim.process_outputs(target, out);
        }
        sim.pool.clear();
        for node in sim.nodes.iter() {
            assert!(node.state.is_nullified(view));
            assert_eq!(node.state.current_view(), View::new(v + 1));
        }
    }

    let leader = sim.nodes[0].state.leader(View::new(4)).get() as usize;
    let ctx = sim.nodes[leader]
        .pending_propose
        .clone()
        .expect("an honest node leads view 4");
    assert_eq!(ctx.parent, (View::zero(), sim.genesis.payload));
    sim.run_fair_suffix(2);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(
            node.state.highest_finalized().view() > View::new(3),
            "node {i}"
        );
    }
}

#[test]
fn sim_fast_candidates_on_genesis_after_view_one_wait_for_nullification() {
    run_fast_candidates_on_genesis::<Unsigned>();
    run_fast_candidates_on_genesis::<SignedEd>();
}

/// Two handovers after a leader that proposes two candidates (n = 7, honest A, B, C, D, E and
/// faulty Z1, Z2). Z1 leads the view of the common floor g, and Z2, A, B, C lead g + 1 to g + 4:
/// 1. In g + 1, Z2 proposes x to A, B, D and x' to C, E. A holds a quorum for x with Z1, leaves,
///    and builds y on x. The others nullify g + 1 with Z1.
/// 2. In g + 2, Z1 and Z2 give B and D notarized(x), and B gets Notarize(y) from both. B latches
///    fast(y), certifies it, and sends Finalize(y), but y does not sit on the floor, so B stays
///    until A, C, D, E, and Z1 nullify g + 2.
/// 3. B builds z on x over the nullified g + 2, and z is final in g + 3 at every honest node.
fn run_two_handovers_two_candidates<F: SimFinalizer>() {
    let mut sim = Sim::<F>::new(
        321_000,
        7,
        2,
        CertifyPolicy::AlwaysTrue,
        ByzantinePolicy::Silent,
    );
    let (z1, z2) = (Participant::new(5), Participant::new(6));
    let (a, b, c, d, e) = (0usize, 1usize, 2usize, 3usize, 4usize);
    let round = |v: View| Round::new(Epoch::new(0), v);

    // Views 1 to 4 decide. Z1 leads view 5 and proposes g on the floor like an honest leader.
    sim.drain_steps(4_000);
    let f4 = sim.nodes[0].state.highest_finalized().clone();
    assert_eq!(f4.view(), View::new(4));
    let g = Candidate::new(round(View::new(5)), f4.view(), f4.id(), sim.next_digest());
    sim.known_candidates.insert(g.id(), g.clone());
    sim.publish(&g, 0..5);
    for i in 0..5 {
        sim.enqueue(z1, i, WireMsg::Single(Statement::Notarize(g.clone())));
    }
    sim.drain_steps(4_000);
    let (v1, v2, v3) = (View::new(6), View::new(7), View::new(8));
    for node in &sim.nodes {
        assert_eq!(node.state.highest_finalized(), &g);
        assert_eq!(node.state.current_view(), v1);
    }

    // Step 1: Z2 proposes x to A, B, D and x' to C, E. Z1 votes for x at A only. A's
    // Notarize(x) reaches nobody, so only A holds a quorum for x.
    let x = Candidate::new(round(v1), g.view(), g.id(), sim.next_digest());
    let x2 = Candidate::new(round(v1), g.view(), g.id(), sim.next_digest());
    for (cand, holders) in [(&x, vec![a, b, d]), (&x2, vec![c, e])] {
        sim.known_candidates.insert(cand.id(), cand.clone());
        sim.publish(cand, holders.iter().copied());
        for &i in &holders {
            let out = sim.nodes[i].state.vote(z2, Vote::Notarize(cand.clone()));
            sim.process_outputs(i, out);
            sim.answer_node(i);
        }
    }
    let from_a = Participant::from_usize(a);
    sim.pool
        .retain(|m| !(m.from == from_a && carries_notarize(m, &x)));
    let out = sim.nodes[a].state.vote(z1, Vote::Notarize(x.clone()));
    sim.process_outputs(a, out);
    sim.deliver_selected(|m| m.to == a);
    sim.answer_node(a);
    assert!(sim.nodes[a].state.is_fast(v1, &x.id()));
    assert_eq!(sim.nodes[a].state.current_view(), v2);
    let y = sim.propose_at(a);

    // B, C, D, E miss the quorum and nullify g + 1 with Z1.
    sim.deliver_selected(|m| m.to != a);
    for i in [b, c, d, e] {
        assert_eq!(sim.nodes[i].state.current_view(), v1);
        sim.fire_timeout(i, TimeoutReason::Certification);
        sim.enqueue(z1, i, WireMsg::Single(Statement::Nullify(round(v1))));
        sim.enqueue(z1, i, WireMsg::Single(Statement::Nullified(round(v1))));
    }
    sim.deliver_selected(|_| true);
    for node in &sim.nodes {
        assert_eq!(node.state.current_view(), v2);
    }

    // Step 2: Z1 and Z2 give B and D notarized(x), and B gets Notarize(y) from both. B latches
    // fast(y), certifies it, and sends Finalize(y), but stays in g + 2.
    for i in [b, d] {
        for z in [z1, z2] {
            sim.enqueue(z, i, WireMsg::Single(Statement::Notarized(x.clone())));
        }
    }
    sim.deliver_selected(|m| m.to == b || m.to == d);
    for i in [b, d] {
        sim.answer_node(i);
    }
    sim.deliver_selected(|m| m.to == b || m.to == d);
    for z in [z1, z2] {
        let out = sim.nodes[b].state.vote(z, Vote::Notarize(y.clone()));
        sim.process_outputs(b, out);
    }
    sim.answer_node(b);
    assert!(sim.nodes[b].state.is_notarized(v1, &x.id()));
    assert!(journaled_fast_and_finalize(&sim, b, &y));
    assert_eq!(sim.nodes[b].state.current_view(), v2);

    // A, C, D, E, and Z1 nullify g + 2 before B's votes reach anyone. B enters g + 3 only then.
    for i in [a, c, d, e] {
        sim.fire_timeout(i, TimeoutReason::Certification);
    }
    for i in 0..5 {
        sim.enqueue(z1, i, WireMsg::Single(Statement::Nullify(round(v2))));
        sim.enqueue(z1, i, WireMsg::Single(Statement::Nullified(round(v2))));
    }
    assert_eq!(sim.nodes[b].state.current_view(), v2);
    sim.deliver_selected(|m| carries_nullification(m, v2));
    assert!(sim.nodes[b].state.is_nullified(v2));
    assert_eq!(sim.nodes[b].state.current_view(), v3);

    // Step 3: B builds z on x over the nullified g + 2, and z is final at every honest node.
    let ctx = sim.nodes[b].pending_propose.clone().expect("B leads g + 3");
    assert_eq!(ctx.parent, (v1, x.payload));
    let zc = sim.propose_at(b);
    sim.drain_steps(4_000);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert_eq!(node.finalized.get(&v3), Some(&zc), "node {i}");
    }
}

#[test]
fn sim_fast_two_handovers_with_two_candidates_decide_the_second_honest_view() {
    run_two_handovers_two_candidates::<Unsigned>();
    run_two_handovers_two_candidates::<SignedEd>();
}

/// Alternating faulty leaders on one floor (n = 7, f = 2). A shuffled leader order gives views 1
/// to 4 to faulty X1, honest h1, faulty X2 and honest h2. o1, o2 and o3 are the other honest
/// nodes, and the floor is genesis g:
/// 1. In view 1, X1 proposes c1 to h1, o1 and o2, which verify and vote. Only h1 receives a
///    quorum, with the votes of X1 and X2. h1 leaves view 1 privately and builds y on c1 in view
///    2. The others nullify view 1 and then view 2, where y has no eligible parent for them.
/// 2. In view 3, X2 proposes c3 on g over the nullified views 1 and 2 to h2, o1 and o2, which
///    verify and vote. Only h2 receives a quorum. c3 is not in view 1, so h2 stays in view 3
///    after its certification and any propose request, until nullified(3) arrives.
/// 3. h2 leads view 4 on the public parent g, and view 4 decides.
fn run_alternating_faulty_leaders<F: SimFinalizer>() {
    let is_faulty = |p: Participant| p.get() >= 5;
    let (mut sim, leaders) = (0u64..1_000)
        .find_map(|s| {
            let sim = Sim::<F>::with_elector(
                380_000,
                7,
                2,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
                RoundRobin::shuffled(&s.to_be_bytes()),
            );
            let leaders: Vec<Participant> = (1..=4)
                .map(|v| sim.nodes[0].state.leader(View::new(v)))
                .collect();
            let order = is_faulty(leaders[0])
                && !is_faulty(leaders[1])
                && is_faulty(leaders[2])
                && leaders[2] != leaders[0]
                && !is_faulty(leaders[3]);
            order.then_some((sim, leaders))
        })
        .expect("a leader order X1, h1, X2, h2");
    let (x1, x2) = (leaders[0], leaders[2]);
    let (h1, h2) = (leaders[1].get() as usize, leaders[3].get() as usize);
    let others: Vec<usize> = (0..5).filter(|&i| i != h1 && i != h2).collect();
    let (o1, o2, o3) = (others[0], others[1], others[2]);
    let round = |v: u64| Round::new(Epoch::new(0), View::new(v));
    let g = sim.genesis.clone();

    // Step 1: only h1 holds a quorum for c1, and it leads view 2 on c1.
    let c1 = Candidate::new(round(1), g.view(), g.id(), sim.next_digest());
    sim.known_candidates.insert(c1.id(), c1.clone());
    sim.publish(&c1, [h1, o1, o2]);
    for i in [h1, o1, o2] {
        sim.enqueue(x1, i, WireMsg::Single(Statement::Notarize(c1.clone())));
    }
    sim.enqueue(x2, h1, WireMsg::Single(Statement::Notarize(c1.clone())));
    sim.deliver_selected(|_| true);
    for i in [h1, o1, o2] {
        sim.answer_node(i);
    }
    sim.pool.retain(|m| m.to == h1 || !carries_notarize(m, &c1));
    sim.deliver_selected(|m| m.to == h1);
    sim.answer_node(h1);
    assert!(sim.nodes[h1].state.is_fast(View::new(1), &c1.id()));
    assert_eq!(sim.nodes[h1].state.current_view(), View::new(2));
    let y = sim.propose_at(h1);
    assert_eq!(y.parent_id, c1.id());

    // The others nullify views 1 and 2. Summaries are lost.
    for (v, nullifiers) in [(1, vec![o1, o2, o3, h2]), (2, vec![o1, o2, o3, h2, h1])] {
        for &i in &nullifiers {
            assert_eq!(sim.nodes[i].state.current_view(), View::new(v));
            sim.fire_timeout(i, TimeoutReason::Certification);
        }
        for i in 0..5 {
            sim.enqueue(x1, i, WireMsg::Single(Statement::Nullify(round(v))));
        }
        sim.pool.retain(|m| !matches!(m.msg, WireMsg::Batch(_)));
        sim.deliver_selected(|_| true);
        for (i, node) in sim.nodes.iter().enumerate() {
            assert!(node.state.is_nullified(View::new(v)), "node {i} v{v}");
        }
    }
    for node in &sim.nodes {
        assert_eq!(node.state.current_view(), View::new(3));
    }

    // Step 2: only h2 holds a quorum for c3 on g. It latches, certifies and locks, and stays.
    let c3 = Candidate::new(round(3), g.view(), g.id(), sim.next_digest());
    sim.known_candidates.insert(c3.id(), c3.clone());
    sim.publish(&c3, [h2, o1, o2]);
    for i in [h2, o1, o2] {
        sim.enqueue(x2, i, WireMsg::Single(Statement::Notarize(c3.clone())));
    }
    sim.enqueue(x1, h2, WireMsg::Single(Statement::Notarize(c3.clone())));
    sim.deliver_selected(|_| true);
    for i in [h2, o1, o2] {
        sim.answer_node(i);
    }
    sim.pool.retain(|m| m.to == h2 || !carries_notarize(m, &c3));
    sim.deliver_selected(|m| m.to == h2);
    sim.answer_node(h2);
    assert!(journaled_fast_and_finalize(&sim, h2, &c3));
    if sim.nodes[h2].pending_propose.is_some() {
        let _ = sim.propose_at(h2);
    }
    assert_eq!(sim.nodes[h2].state.current_view(), View::new(3));

    // The others nullify view 3. h2 gets nullified(3) last.
    for i in [o1, o2, o3, h1] {
        sim.fire_timeout(i, TimeoutReason::Certification);
    }
    for i in 0..5 {
        sim.enqueue(x1, i, WireMsg::Single(Statement::Nullify(round(3))));
    }
    sim.pool.retain(|m| !matches!(m.msg, WireMsg::Batch(_)));
    sim.deliver_selected(|m| m.to != h2 || !carries_nullification(m, View::new(3)));
    assert_eq!(sim.nodes[h2].state.current_view(), View::new(3));
    sim.deliver_selected(|_| true);

    // Step 3: h2 leads view 4 on g, and view 4 decides.
    assert_eq!(sim.nodes[h2].state.current_view(), View::new(4));
    let ctx = sim.nodes[h2]
        .pending_propose
        .clone()
        .expect("h2 leads view 4");
    assert_eq!(ctx.parent, (g.view(), g.payload));
    let c4 = sim.propose_at(h2);
    sim.drain_steps(4_000);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert_eq!(node.finalized.get(&View::new(4)), Some(&c4), "node {i}");
    }
}

#[test]
fn sim_fast_alternating_faulty_leaders_keep_the_second_honest_view_public() {
    run_alternating_faulty_leaders::<Unsigned>();
    run_alternating_faulty_leaders::<SignedEd>();
}

/// Returns the view of a single statement in flight, if `m` carries one.
fn single_view<F: Finalizer>(m: &InFlight<F>) -> Option<View> {
    match &m.msg {
        WireMsg::Single(
            Statement::Notarize(c)
            | Statement::Echo(c)
            | Statement::Notarized(c)
            | Statement::Finalize(c, _)
            | Statement::Finalized(c),
        ) => Some(c.view()),
        WireMsg::Single(Statement::Nullify(r) | Statement::Nullified(r)) => Some(r.view()),
        _ => None,
    }
}

/// A rival of a fast candidate becomes final through statements (n = 7, f = 2, pure variant). A
/// shuffled leader order gives view 1 to faulty Z1 and view 2 to honest L1. Honest A, B1, B2,
/// L1, L2, faulty Z1, Z2, genesis floor:
/// 1. Z1 proposes p to A, B1, B2 and r to L1, L2, and all five vote. Z2 votes for p at A only, so
///    A holds a quorum for p, latches fast(p), certifies p and leaves view 1.
/// 2. Z2 votes for r at B1, B2, L1, L2. With the votes of L1 and L2, B1 and B2 echo r, and r is
///    notarized and certified at every honest node. L1 and L2 send Finalize(r).
/// 3. L1 builds d on r in view 2. A, B1, L1, L2 and Z1 vote for d and send Finalize(d), while B2
///    gets nothing of view 2. A decides d and states Finalized(d).
/// 4. B2 gets Finalized(d) from A and Finalized(r) from Z1 and Z2: F(r) reaches W and B2 decides
///    r in view 1, beside A's fast(p). r is an ancestor of d, so agreement holds, and p and its
///    children are never decided.
#[test]
fn sim_fast_rival_of_fast_candidate_becomes_final_through_statements() {
    let is_faulty = |p: Participant| p.get() >= 5;
    let (mut sim, z1, l1) = (0u64..1_000)
        .find_map(|s| {
            let sim = Sim::<Unsigned>::with_elector(
                390_000,
                7,
                2,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
                RoundRobin::shuffled(&s.to_be_bytes()),
            );
            let z1 = sim.nodes[0].state.leader(View::new(1));
            let l1 = sim.nodes[0].state.leader(View::new(2));
            (is_faulty(z1) && !is_faulty(l1)).then_some((sim, z1, l1))
        })
        .expect("a faulty leader of view 1 and an honest leader of view 2");
    let z2 = Participant::new(if z1.get() == 5 { 6 } else { 5 });
    let l1 = l1.get() as usize;
    let others: Vec<usize> = (0..5).filter(|&i| i != l1).collect();
    let (a, b1, b2, l2) = (others[0], others[1], others[2], others[3]);
    let (v1, v2) = (View::new(1), View::new(2));
    let round1 = Round::new(Epoch::new(0), v1);
    let g = sim.genesis.clone();

    // Step 1: A alone holds a quorum for p.
    let p = Candidate::new(round1, g.view(), g.id(), sim.next_digest());
    let r = Candidate::new(round1, g.view(), g.id(), sim.next_digest());
    for (c, voters) in [(&p, [a, b1, b2].to_vec()), (&r, [l1, l2].to_vec())] {
        sim.known_candidates.insert(c.id(), c.clone());
        sim.publish(c, voters.iter().copied());
        for &i in &voters {
            sim.enqueue(z1, i, WireMsg::Single(Statement::Notarize(c.clone())));
        }
    }
    sim.deliver_selected(|_| true);
    for i in [a, b1, b2, l1, l2] {
        sim.answer_node(i);
    }
    // First votes for p stay among A, B1, B2, and first votes for r do not reach A.
    let p_voters = [a, b1, b2].map(Participant::from_usize);
    sim.pool.retain(|m| {
        !(carries_notarize(m, &p) && !p_voters.contains(&Participant::from_usize(m.to)))
            && !(carries_notarize(m, &r) && m.to == a)
    });
    sim.deliver_selected(|_| true);
    sim.enqueue(z2, a, WireMsg::Single(Statement::Notarize(p.clone())));
    sim.deliver_selected(|m| m.to == a);
    sim.answer_node(a);
    assert!(sim.nodes[a].state.is_fast(v1, &p.id()));
    assert_eq!(sim.nodes[a].state.current_view(), v2);

    // Step 2: r becomes notarized and certified at every honest node.
    for i in [b1, b2, l1, l2] {
        sim.enqueue(z2, i, WireMsg::Single(Statement::Notarize(r.clone())));
    }
    sim.deliver_selected(|m| m.to != b2 || single_view(m) != Some(v2));
    for i in 0..5 {
        sim.answer_node(i);
    }
    sim.deliver_selected(|m| m.to != b2 || single_view(m) != Some(v2));
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(node.state.is_notarized(v1, &r.id()), "node {i}");
        assert_eq!(node.state.current_view(), v2, "node {i}");
    }
    assert_eq!(sim.lockers.get(&(v1, r.id())).map(BTreeSet::len), Some(2));

    // Step 3: L1 builds d on r, and view 2 decides at A without B2.
    let d = sim.propose_at(l1);
    assert_eq!(d.parent_id, r.id());
    for i in [a, b1, l1, l2] {
        sim.enqueue(z1, i, WireMsg::Single(Statement::Notarize(d.clone())));
    }
    for _ in 0..4 {
        sim.deliver_selected(|m| m.to != b2);
        for i in [a, b1, l1, l2] {
            sim.answer_node(i);
        }
    }
    let sig = Signature;
    sim.enqueue(z1, a, WireMsg::Single(Statement::Finalize(d.clone(), sig)));
    sim.deliver_selected(|m| m.to != b2);
    assert_eq!(sim.nodes[a].finalized.get(&v2), Some(&d));

    // Step 4: B2 gets A's decision statement for d, but no other message of view 2, and the
    // statements of Z1 and Z2 for r. It decides r through statements, beside A's fast(p).
    let from_a = Participant::from_usize(a);
    sim.pool.retain(|m| {
        m.to != b2
            || (m.from == from_a
                && matches!(&m.msg, WireMsg::Single(Statement::Finalized(c)) if *c == d))
    });
    assert!(sim.pool.iter().any(|m| m.to == b2));
    for z in [z1, z2] {
        sim.enqueue(z, b2, WireMsg::Single(Statement::Finalized(r.clone())));
    }
    sim.deliver_selected(|m| m.to == b2);
    assert_eq!(sim.nodes[b2].finalized.get(&v1), Some(&r));
    assert!(
        sim.nodes[a]
            .fast
            .get(&v1)
            .is_some_and(|ids| ids.contains(&p.id()))
    );

    // The decisions r and d lie on one chain, and every honest node decides above view 2.
    assert_eq!(d.parent_id, r.id());
    sim.run_fair_suffix(2);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(node.state.highest_finalized().view() > v2, "node {i}");
    }
}
