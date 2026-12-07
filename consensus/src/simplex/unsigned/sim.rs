//! In-process deterministic simulation tests for unsigned and signed-finalize Simplex.
//!
//! Drives `n` state machines with a seeded RNG over lossy channels, periodic summaries,
//! timeouts, Byzantine strategies, faithful ancestry-gated application answers, and journal
//! restarts. Checks agreement, view safety, certificate comparability, no honest-blocks-honest,
//! summary batch bounds, and durability ordering after every step, plus notarized/nullified
//! convergence, view alignment, and tip finality after a fair suffix.

use super::{
    scheme::{
        Certificate, Finalizer, Scheme, Signature, Signed, Unsigned, ed25519 as u_ed25519, fixture,
        signed_ed25519_fixture,
    },
    state::{BlockReason, Output, State, TimeoutReason},
    types::{
        Batch, Candidate, Floor, Id, MAX_SUMMARY_BATCHES_PER_TICK, Message, Record, Statement, Vote,
    },
};
use crate::{
    Viewable,
    simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        types::{Activity, Context, Finalization},
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{
    Sha256,
    certificate::Scheme as _,
    ed25519::{PublicKey, Signature as EdSig},
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::Sequential;
use commonware_utils::{Faults, N3f1};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::{BTreeMap, BTreeSet};

const SIM_NS: &[u8] = b"unsigned_simplex_sim_signed_finalize";

type SignedEd = Signed<u_ed25519::Scheme>;
type SimState<F> = State<PublicKey, Sha256Digest, RoundRobinElector<Scheme<PublicKey, F>>, F>;
type SimFloor<F> = Floor<Sha256Digest, <F as Finalizer>::FloorAnchor<PublicKey, Sha256Digest>>;
type SimHeldCert<F> = (
    Candidate<Sha256Digest>,
    Finalization<Scheme<PublicKey, F>, Sha256Digest>,
);
type PreNotarizedRow<F> = (
    usize,
    View,
    Vec<Vote<Sha256Digest, <F as Finalizer>::Signature>>,
);

trait SimFinalizer: Finalizer {
    fn make_fixture(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>);

    fn finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        cand: &Candidate<Sha256Digest>,
        valid: bool,
    ) -> Self::Signature;

    fn make_direct_finalized_cert(
        all_schemes: &[Scheme<PublicKey, Self>],
        signers: &[u32],
        cand: &Candidate<Sha256Digest>,
    ) -> Certificate<Self::Certificate>;

    fn make_older_floor(
        node: &HonestNode<Self>,
        journal_fin_view: View,
        genesis: &Candidate<Sha256Digest>,
    ) -> (SimFloor<Self>, View, Vec<View>);
}

impl SimFinalizer for Unsigned {
    fn make_fixture(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = fixture(rng, n);
        (fx.schemes, fx.verifier)
    }

    fn finalize_sig(
        _scheme: &Scheme<PublicKey, Self>,
        _cand: &Candidate<Sha256Digest>,
        _valid: bool,
    ) -> Self::Signature {
        Signature
    }

    fn make_direct_finalized_cert(
        all_schemes: &[Scheme<PublicKey, Self>],
        signers: &[u32],
        _cand: &Candidate<Sha256Digest>,
    ) -> Certificate<Self::Certificate> {
        Certificate::new(
            all_schemes.len() as u32,
            signers.iter().copied().map(Participant::new),
        )
        .expect("valid receipt signers")
    }

    fn make_older_floor(
        node: &HonestNode<Self>,
        journal_fin_view: View,
        genesis: &Candidate<Sha256Digest>,
    ) -> (SimFloor<Self>, View, Vec<View>) {
        let older = node
            .finalized
            .values()
            .find(|c| c.view() < journal_fin_view)
            .cloned();
        let (floor, floor_v) = older.map_or_else(
            || (Floor::Genesis(genesis.payload), View::zero()),
            |c| {
                let v = c.view();
                (Floor::Finalized(c), v)
            },
        );
        let expected: Vec<View> = node
            .journal
            .iter()
            .filter_map(|r| match r {
                Record::Finalized { candidate, .. } if candidate.view() > floor_v => {
                    Some(candidate.view())
                }
                _ => None,
            })
            .collect();
        (floor, floor_v, expected)
    }
}

impl SimFinalizer for SignedEd {
    fn make_fixture(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = signed_ed25519_fixture(rng, SIM_NS, n);
        (fx.schemes, fx.verifier)
    }

    fn finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        cand: &Candidate<Sha256Digest>,
        valid: bool,
    ) -> Self::Signature {
        let sig = scheme.finalizer().sign(&cand.id()).expect("signer signs");
        if valid {
            sig
        } else {
            let mut bytes = sig.encode().to_vec();
            bytes[0] ^= 0xFF;
            EdSig::decode(bytes::Bytes::from(bytes)).expect("corrupted ed25519 sig decodes")
        }
    }

    fn make_direct_finalized_cert(
        all_schemes: &[Scheme<PublicKey, Self>],
        signers: &[u32],
        cand: &Candidate<Sha256Digest>,
    ) -> Certificate<Self::Certificate> {
        let id = cand.id();
        let votes = signers.iter().map(|&idx| {
            let sig = all_schemes[idx as usize]
                .finalizer()
                .sign(&id)
                .expect("signer signs");
            (Participant::new(idx), sig)
        });
        let inner = all_schemes[0]
            .finalizer()
            .assemble(votes)
            .expect("quorum assembles");
        Certificate::Finalization {
            parent_id: cand.parent_id,
            certificate: inner,
        }
    }

    fn make_older_floor(
        node: &HonestNode<Self>,
        journal_fin_view: View,
        genesis: &Candidate<Sha256Digest>,
    ) -> (SimFloor<Self>, View, Vec<View>) {
        let older_fin = node.journal.iter().find_map(|r| match r {
            Record::Finalized { candidate, signers }
                if candidate.view() < journal_fin_view && signers.is_finalization() =>
            {
                Some((
                    candidate.view(),
                    Finalization {
                        proposal: candidate.proposal(),
                        certificate: signers.clone(),
                    },
                ))
            }
            _ => None,
        });
        let (floor, floor_v) = match older_fin {
            Some((v, fin)) => (Floor::Finalized(fin), v),
            None => (Floor::Genesis(genesis.payload), View::zero()),
        };
        let expected: Vec<View> = node
            .journal
            .iter()
            .filter_map(|r| match r {
                Record::Finalized { candidate, signers }
                    if signers.is_finalization() && candidate.view() >= floor_v =>
                {
                    Some(candidate.view())
                }
                _ => None,
            })
            .collect();
        (floor, floor_v, expected)
    }
}

#[derive(Clone, Debug)]
enum WireMsg<F: Finalizer> {
    Single(Statement<Sha256Digest, F::Signature>),
    Batch(Batch<Sha256Digest, F::Signature>),
    Have(Round),
    Finalization(Finalization<Scheme<PublicKey, F>, Sha256Digest>),
}

impl<F: Finalizer> WireMsg<F> {
    fn deliver(
        self,
        state: &mut SimState<F>,
        from: Participant,
    ) -> Vec<Output<PublicKey, Sha256Digest, F>> {
        match self {
            Self::Single(s) => state.statement(from, s),
            Self::Batch(b) => state.batch(from, b),
            Self::Have(r) => state.have(from, r),
            Self::Finalization(f) => state.finalization(from, f),
        }
    }
}

#[derive(Clone, Debug)]
struct InFlight<F: Finalizer> {
    from: Participant,
    to: usize,
    msg: WireMsg<F>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertifyPolicy {
    AlwaysTrue,
    FalseOnView(View),
    NeverOnView(View),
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
    journal: Vec<Record<Sha256Digest, F::Signature, F::Certificate>>,
    reported_certs: Vec<View>,
    finalized: BTreeMap<View, Candidate<Sha256Digest>>,
    fast: BTreeMap<View, BTreeSet<Id>>,
    certified_true: BTreeSet<(View, Sha256Digest)>,
    notarized: BTreeMap<View, BTreeSet<Id>>,
    nullified: BTreeSet<View>,
    blocked: BTreeMap<Participant, Vec<BlockReason>>,
    pending_propose: Option<Context<Sha256Digest, PublicKey>>,
    pending_verify: Option<(View, Id, Sha256Digest)>,
    pending_certify: BTreeMap<(View, Sha256Digest), Round>,
}

impl<F: Finalizer> HonestNode<F> {
    fn new(
        id: Participant,
        epoch: Epoch,
        scheme: Scheme<PublicKey, F>,
        elector: RoundRobinElector<Scheme<PublicKey, F>>,
        genesis_payload: Sha256Digest,
    ) -> Self {
        let state = State::with_floor(
            epoch,
            scheme.clone(),
            elector.clone(),
            Floor::Genesis(genesis_payload),
        );
        Self {
            id,
            scheme,
            elector,
            state,
            online: true,
            journal: Vec::new(),
            reported_certs: Vec::new(),
            finalized: BTreeMap::new(),
            fast: BTreeMap::new(),
            certified_true: BTreeSet::new(),
            notarized: BTreeMap::new(),
            nullified: BTreeSet::new(),
            blocked: BTreeMap::new(),
            pending_propose: None,
            pending_verify: None,
            pending_certify: BTreeMap::new(),
        }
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
        for rec in &self.journal {
            fresh
                .replay(rec.clone())
                .expect("honest journal must replay cleanly");
        }
        self.pending_propose = None;
        self.pending_verify = None;
        self.pending_certify.clear();
        let out = fresh.end_replay();
        self.state = fresh;
        out
    }
}

struct Sim<F: SimFinalizer> {
    seed: u64,
    rng: ChaCha8Rng,
    epoch: Epoch,
    n: usize,
    f: usize,
    genesis: Candidate<Sha256Digest>,
    /// Indices `0..honest_count` are honest nodes. Remaining indices are Byzantine.
    honest_count: usize,
    all_schemes: Vec<Scheme<PublicKey, F>>,
    verifier: Scheme<PublicKey, F>,
    nodes: Vec<HonestNode<F>>,
    pool: Vec<InFlight<F>>,
    known_candidates: BTreeMap<Id, Candidate<Sha256Digest>>,
    honest_finalize_sigs: BTreeMap<Id, BTreeMap<Participant, F::Signature>>,
    held_certs: Vec<SimHeldCert<F>>,
    certify_policy: CertifyPolicy,
    byzantine_policy: ByzantinePolicy,
    drop_rate: f64,
    next_payload_nonce: u64,
    trace: Vec<String>,
}

impl<F: SimFinalizer> Sim<F> {
    fn new(
        seed: u64,
        n: usize,
        num_byzantine: usize,
        certify_policy: CertifyPolicy,
        byzantine_policy: ByzantinePolicy,
    ) -> Self {
        let f = N3f1::max_faults(n) as usize;
        assert!(
            num_byzantine <= f,
            "byzantine count exceeds N3f1 fault bound"
        );
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let epoch = Epoch::new(0);
        let (all_schemes, verifier) = F::make_fixture(&mut rng, n as u32);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let honest_count = n - num_byzantine;

        let mut known_candidates = BTreeMap::new();
        known_candidates.insert(genesis.id(), genesis.clone());

        let mut nodes = Vec::with_capacity(honest_count);
        for (i, scheme) in all_schemes.iter().enumerate().take(honest_count) {
            let scheme = scheme.clone();
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            nodes.push(HonestNode::new(
                Participant::from_usize(i),
                epoch,
                scheme,
                elector,
                genesis.payload,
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
            all_schemes,
            verifier,
            nodes,
            pool: Vec::new(),
            known_candidates,
            honest_finalize_sigs: BTreeMap::new(),
            held_certs: Vec::new(),
            certify_policy,
            byzantine_policy,
            drop_rate: 0.0,
            next_payload_nonce: 1,
            trace: Vec::new(),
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
        self.process_outputs_inner(idx, outputs, false);
    }

    fn process_outputs_inner(
        &mut self,
        idx: usize,
        outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
        allow_journaled_finalization: bool,
    ) {
        let from = Participant::from_usize(idx);
        let mut recorded_votes: Vec<Vote<Sha256Digest, F::Signature>> = Vec::new();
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
                            // Assemble a Byzantine-collector certificate whenever honest Finalize
                            // votes plus the f Byzantine peers can form a quorum.
                            if F::TRANSFER.finalizations()
                                && let Vote::Finalize(c, sig) = v
                            {
                                let id = c.id();
                                let entry = self.honest_finalize_sigs.entry(id).or_default();
                                entry.insert(from, sig.clone());
                                let byz_count = self.n - self.honest_count;
                                let q = N3f1::quorum(self.n) as usize;
                                if entry.len() + byz_count >= q
                                    && !self.held_certs.iter().any(|(hc, _)| hc == c)
                                {
                                    let mut votes: Vec<(Participant, F::Signature)> =
                                        entry.iter().map(|(&p, s)| (p, s.clone())).collect();
                                    for (bz, scheme) in self
                                        .all_schemes
                                        .iter()
                                        .enumerate()
                                        .take(self.n)
                                        .skip(self.honest_count)
                                    {
                                        votes.push((
                                            Participant::from_usize(bz),
                                            F::finalize_sig(scheme, c, true),
                                        ));
                                    }
                                    if let Some(inner) =
                                        self.verifier.finalizer().assemble(votes.into_iter())
                                    {
                                        let fin = Finalization {
                                            proposal: c.proposal(),
                                            certificate: Certificate::finalization(
                                                c.parent_id,
                                                inner,
                                            ),
                                        };
                                        self.held_certs.push((c.clone(), fin));
                                    }
                                }
                            }
                            recorded_votes.push(v.clone());
                        }
                        Record::Echo { candidate, .. } => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            recorded_votes.push(Vote::Echo(candidate.clone()));
                        }
                        Record::Fast { candidate, .. } => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            self.nodes[idx]
                                .fast
                                .entry(candidate.view())
                                .or_default()
                                .insert(candidate.id());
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
                            if F::TRANSFER.finalizations() && signers.is_finalization() {
                                let fin = Finalization {
                                    proposal: candidate.proposal(),
                                    certificate: signers.clone(),
                                };
                                if !self.held_certs.iter().any(|(c, _)| c == candidate) {
                                    self.held_certs.push((candidate.clone(), fin));
                                }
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
                        Record::Certified {
                            round,
                            payload,
                            success,
                        } => {
                            if *success {
                                self.nodes[idx]
                                    .certified_true
                                    .insert((round.view(), *payload));
                            }
                        }
                        Record::Floor(candidate) => {
                            self.known_candidates
                                .insert(candidate.id(), candidate.clone());
                            recorded_finalized.insert(candidate.view());
                        }
                    }
                    self.nodes[idx].journal.push(rec);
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
                Output::BroadcastHave(round) => {
                    for to in 0..self.honest_count {
                        if to != idx {
                            self.enqueue(from, to, WireMsg::Have(round));
                        }
                    }
                }
                Output::Send { to, message } => {
                    let to_idx = to.get() as usize;
                    if to_idx < self.honest_count && to_idx != idx {
                        let wire = match message {
                            Message::Batch(b) => WireMsg::Batch(b),
                            Message::Have(r) => WireMsg::Have(r),
                            Message::Finalization(f) => WireMsg::Finalization(f),
                        };
                        self.enqueue(from, to_idx, wire);
                    }
                }
                Output::Relay { .. } => {}
                Output::Propose(ctx) => {
                    self.nodes[idx].pending_propose = Some(ctx);
                }
                Output::Verify {
                    context,
                    candidate_id,
                    payload,
                } => {
                    self.nodes[idx].pending_verify =
                        Some((context.round.view(), candidate_id, payload));
                }
                Output::Certify { round, payload } => {
                    self.nodes[idx]
                        .pending_certify
                        .insert((round.view(), payload), round);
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
                            && self.nodes[idx].journal.iter().any(|r| {
                                matches!(r, Record::Notarized { candidate, .. } if candidate.view() == n.view())
                            });
                        if !recorded_notarized.contains(&n.view()) && !in_journal {
                            self.fail("Notarization reported without preceding Record::Notarized");
                        }
                    }
                    Activity::Nullification(n) => {
                        let in_journal = allow_journaled_finalization
                            && self.nodes[idx].journal.iter().any(|r| {
                                matches!(r, Record::Nullified { round, .. } if round.view() == n.view())
                            });
                        if !recorded_nullified.contains(&n.view()) && !in_journal {
                            self.fail("Nullification reported without preceding Record::Nullified");
                        }
                    }
                    Activity::Finalization(f) => {
                        if F::TRANSFER.finalizations() {
                            if !f.certificate.is_finalization() {
                                self.fail("signed-finalize variant reported Receipt Finalization");
                            }
                            if !f.verify(&mut self.rng, &self.verifier, &Sequential) {
                                self.fail("reported Finalization certificate failed verification");
                            }
                            self.nodes[idx].reported_certs.push(f.view());
                        }
                        let in_journal = allow_journaled_finalization
                            && self.nodes[idx].journal.iter().any(|r| {
                                matches!(r, Record::Finalized { candidate, .. } if candidate.view() == f.view())
                            });
                        // Peer certificate hand-over strictly below a statement floor reports
                        // without writing a journal record.
                        let below_floor_handover = F::TRANSFER.finalizations()
                            && f.view() < self.nodes[idx].state.highest_finalized().view();
                        if !recorded_finalized.contains(&f.view())
                            && !in_journal
                            && !below_floor_handover
                        {
                            self.fail("Finalization reported without preceding Record::Finalized");
                        }
                        self.log(format!("node {} FINALIZED v{}", idx, f.view()));
                    }
                    _ => {}
                },
                Output::Block { sender, reason } => {
                    self.nodes[idx]
                        .blocked
                        .entry(sender)
                        .or_default()
                        .push(reason);
                    self.log(format!("node {} blocked {} ({:?})", idx, sender, reason));
                }
                Output::Pruned(v) => {
                    let in_journal = allow_journaled_finalization
                        && self.nodes[idx].journal.iter().any(|r| match r {
                            Record::Finalized { candidate, .. } | Record::Floor(candidate) => {
                                candidate.view() == v
                            }
                            _ => false,
                        });
                    if !recorded_finalized.contains(&v) && !in_journal {
                        self.fail("Pruned emitted without preceding Record::Finalized");
                    }
                    self.nodes[idx]
                        .pending_certify
                        .retain(|(cv, _), _| *cv >= v);
                }
            }
        }
    }

    /// Simulated application ancestry check: `verify` and `certify` answer at `idx` once every
    /// ancestor strictly above `idx`'s highest finalized view is finalized, notarized, or fast and
    /// certified at `idx`, and the ancestor at `highest_finalized.view()` matches it.
    fn has_ancestry_for_app(&self, idx: usize, candidate_id: &Id) -> bool {
        let Some(cand) = self.known_candidates.get(candidate_id) else {
            return false;
        };
        let node = &self.nodes[idx];
        let fin_view = node.state.highest_finalized().view();
        let mut pv = cand.parent_view;
        let mut pid = cand.parent_id;
        while pv > fin_view {
            let Some(parent) = self.known_candidates.get(&pid) else {
                return false;
            };
            let reported_fin = node.finalized.get(&pv).is_some_and(|fc| fc.id() == pid);
            let reported_not = node
                .notarized
                .get(&pv)
                .is_some_and(|ids| ids.contains(&pid));
            let local_fast_cert = node.fast.get(&pv).is_some_and(|ids| ids.contains(&pid))
                && node.certified_true.contains(&(pv, parent.payload));
            if !reported_fin && !reported_not && !local_fast_cert {
                return false;
            }
            if parent.parent_view >= parent.view() {
                return false;
            }
            pv = parent.parent_view;
            pid = parent.parent_id;
        }
        if pv == fin_view {
            return pid == node.state.highest_finalized().id();
        }
        true
    }

    fn can_certify_payload(&self, idx: usize, round: Round, payload: Sha256Digest) -> bool {
        self.known_candidates
            .values()
            .filter(|c| c.round == round && c.payload == payload)
            .any(|c| self.has_ancestry_for_app(idx, &c.id()))
    }

    fn check_invariants(&self) {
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
        let fin_list: Vec<_> = all_finalized.values().cloned().collect();
        for pair in fin_list.windows(2) {
            let lower = &pair[0];
            let higher = &pair[1];
            let mut cur = higher.clone();
            let mut found = false;
            while cur.view() > lower.view() {
                if cur.parent_view == lower.view() {
                    if cur.parent_id == lower.id() {
                        found = true;
                    }
                    break;
                }
                let Some(parent) = self.known_candidates.get(&cur.parent_id) else {
                    self.fail(&format!(
                        "missing ancestor {} while checking chain from v{} to v{}",
                        cur.parent_id,
                        higher.view(),
                        lower.view()
                    ));
                };
                cur = parent.clone();
            }
            if !found {
                self.fail(&format!(
                    "CHAIN SAFETY VIOLATION: finalized v{} ({}) is not an ancestor of finalized v{} ({})",
                    lower.view(),
                    lower.id(),
                    higher.view(),
                    higher.id()
                ));
            }
        }

        // 4. View safety: any view anchored by at least Q - f honest Finalize(c) votes has no
        //    conflicting notarized candidate or nullification at any honest node.
        let min_honest_lockers = self.nodes[0].state.quorum().saturating_sub(self.f);
        for (&v, fin_c) in &all_finalized {
            let fin_id = fin_c.id();
            let honest_lockers = self
                .nodes
                .iter()
                .take(self.honest_count)
                .filter(|n| {
                    n.journal.iter().any(|r| {
                        matches!(
                            r,
                            Record::Vote(Vote::Finalize(c, _))
                                if c.view() == v && c.id() == fin_id
                        )
                    })
                })
                .count();
            let has_cert = self.nodes.iter().any(|n| {
                n.journal.iter().any(|r| {
                    matches!(
                        r,
                        Record::Finalized { candidate, signers }
                            if candidate.view() == v
                                && candidate.id() == fin_id
                                && signers.is_finalization()
                    )
                })
            });
            if honest_lockers < min_honest_lockers && !has_cert {
                continue;
            }
            for node in &self.nodes {
                if node.nullified.contains(&v) || node.state.is_nullified(v) {
                    self.fail(&format!(
                        "VIEW SAFETY VIOLATION in v{}: node {} nullified a directly finalized view",
                        v, node.id
                    ));
                }
                if let Some(ids) = node.fast.get(&v) {
                    for id in ids {
                        if *id != fin_id {
                            self.fail(&format!(
                                "VIEW SAFETY VIOLATION in v{}: node {} latched fast {} != finalized {}",
                                v, node.id, id, fin_id
                            ));
                        }
                    }
                }
                if let Some(ids) = node.notarized.get(&v) {
                    for id in ids {
                        if *id != fin_id {
                            self.fail(&format!(
                                "VIEW SAFETY VIOLATION in v{}: node {} notarized {} != finalized {}",
                                v, node.id, id, fin_id
                            ));
                        }
                    }
                }
                for cand in node.state.notarized_candidates(v) {
                    if cand.id() != fin_id {
                        self.fail(&format!(
                            "VIEW SAFETY VIOLATION in v{}: live notarized {} != finalized {}",
                            v,
                            cand.id(),
                            fin_id
                        ));
                    }
                }
            }
        }

        // 5. Every certificate any node or collector holds verifies and is
        //    comparable with every candidate any honest node treats as final.
        if F::TRANSFER.finalizations() {
            let mut vrng = ChaCha8Rng::seed_from_u64(self.seed ^ 0xCE77_1F1C);
            for (cert_cand, fin) in &self.held_certs {
                if !fin.verify(&mut vrng, &self.verifier, &Sequential) {
                    self.fail(&format!(
                        "CERTIFICATE VERIFICATION FAILURE for v{}",
                        cert_cand.view()
                    ));
                }
                for fin_cand in all_finalized.values() {
                    if !self.are_comparable(cert_cand, fin_cand) {
                        self.fail(&format!(
                            "CERTIFICATE SAFETY VIOLATION: cert v{} ({}) conflicts with honest final v{} ({})",
                            cert_cand.view(),
                            cert_cand.id(),
                            fin_cand.view(),
                            fin_cand.id()
                        ));
                    }
                }
            }

            // (I-kept): every block above genesis final at an honest participant is covered by
            // some honest participant's live kept certificate on the same parent chain.
            let mut kept_certs: Vec<Candidate<Sha256Digest>> = Vec::new();
            for node in self.nodes.iter().take(self.honest_count) {
                if let Some((cand, cert)) = node.state.kept_certificate() {
                    let fin: Finalization<Scheme<PublicKey, F>, Sha256Digest> = Finalization {
                        proposal: cand.proposal(),
                        certificate: cert.clone(),
                    };
                    if !fin.verify(&mut vrng, &self.verifier, &Sequential) {
                        self.fail(&format!(
                            "KEPT CERTIFICATE VERIFICATION FAILURE at node {} for v{}",
                            node.id,
                            cand.view()
                        ));
                    }
                    kept_certs.push(cand.clone());
                }
            }
            for fin_cand in all_finalized.values() {
                if fin_cand.view().is_zero() {
                    continue;
                }
                let covered = kept_certs
                    .iter()
                    .any(|kc| kc.view() >= fin_cand.view() && self.are_comparable(kc, fin_cand));
                if !covered {
                    self.fail(&format!(
                        "(I-kept) VIOLATION: no honest kept certificate covers final v{} ({}); kept={:?}",
                        fin_cand.view(),
                        fin_cand.id(),
                        kept_certs.iter().map(|c| c.view().get()).collect::<Vec<_>>()
                    ));
                }
            }
        }
    }

    fn are_comparable(&self, a: &Candidate<Sha256Digest>, b: &Candidate<Sha256Digest>) -> bool {
        if a.view() == b.view() {
            return a == b;
        }
        let (lower, higher) = if a.view() < b.view() { (a, b) } else { (b, a) };
        let mut cur = higher.clone();
        while cur.view() > lower.view() {
            if cur.parent_view == lower.view() {
                return cur.parent_id == lower.id();
            }
            let Some(parent) = self.known_candidates.get(&cur.parent_id) else {
                return false;
            };
            if parent.view() >= cur.view() {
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

        let action_count = if F::TRANSFER.finalizations() {
            9u8
        } else {
            7u8
        };
        match self.rng.random_range(0..action_count) {
            0 => {
                // Equivocating proposal to different honest peers.
                let round = Round::new(self.epoch, View::new(max_cv));
                for to in 0..self.honest_count {
                    let payload = self.next_digest();
                    let c = Candidate::new(round, View::zero(), self.genesis.id(), payload);
                    self.known_candidates.insert(c.id(), c.clone());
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
                let valid = !F::TRANSFER.finalizations() || self.rng.random_bool(0.5);
                let sig = F::finalize_sig(&self.all_schemes[byz_idx], &c, valid);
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
                    _ => {
                        let valid = !F::TRANSFER.finalizations() || self.rng.random_bool(0.5);
                        let sig = F::finalize_sig(&self.all_schemes[byz_idx], &c, valid);
                        Statement::Finalize(c, sig)
                    }
                };
                self.enqueue(byz, to, WireMsg::Single(stmt));
            }
            3 => {
                // Far-future view spam (tests K = max(16, n) budget).
                let future_v = View::new(max_cv + self.rng.random_range(1..60));
                let to = self.rng.random_range(0..self.honest_count);
                self.enqueue(
                    byz,
                    to,
                    WireMsg::Single(Statement::Nullified(Round::new(self.epoch, future_v))),
                );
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
            6 if F::TRANSFER.finalizations() => {
                // Garbage Have values (random epoch and views) to test per-tick answer bounds.
                let hv_epoch = if self.rng.random_bool(0.25) {
                    Epoch::new(self.epoch.get() + 1)
                } else {
                    self.epoch
                };
                let hv = View::new(self.rng.random_range(0..=max_cv + 20));
                let to = self.rng.random_range(0..self.honest_count);
                self.enqueue(byz, to, WireMsg::Have(Round::new(hv_epoch, hv)));
            }
            7 if F::TRANSFER.finalizations() => {
                // Stale, structurally invalid, or Receipt-disguised Finalization messages.
                let to = self.rng.random_range(0..self.honest_count);
                if !self.held_certs.is_empty() && self.rng.random_bool(0.5) {
                    let idx = self.rng.random_range(0..self.held_certs.len());
                    let fin = self.held_certs[idx].1.clone();
                    self.enqueue(byz, to, WireMsg::Finalization(fin));
                } else {
                    let bad_v = View::new(self.rng.random_range(0..=max_cv + 3));
                    let bad_parent = if bad_v.is_zero() {
                        View::zero()
                    } else {
                        View::new(self.rng.random_range(0..=bad_v.get()))
                    };
                    let prop = crate::simplex::types::Proposal::new(
                        Round::new(self.epoch, bad_v),
                        bad_parent,
                        self.next_digest(),
                    );
                    let receipt = Certificate::new(self.n as u32, [byz]).expect("valid receipt");
                    self.enqueue(
                        byz,
                        to,
                        WireMsg::Finalization(Finalization {
                            proposal: prop,
                            certificate: receipt,
                        }),
                    );
                }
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
                                        let valid = !F::TRANSFER.finalizations()
                                            || self.rng.random_bool(0.75);
                                        let sig =
                                            F::finalize_sig(&self.all_schemes[bz_idx], &c, valid);
                                        Statement::Finalize(c.clone(), sig)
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

    fn deliver_random_message(&mut self) -> bool {
        if self.pool.is_empty() {
            return false;
        }
        let pos = self.rng.random_range(0..self.pool.len());
        let msg = self.pool.swap_remove(pos);
        if !self.nodes[msg.to].online || self.nodes[msg.to].blocked.contains_key(&msg.from) {
            return true;
        }
        let out = msg.msg.deliver(&mut self.nodes[msg.to].state, msg.from);
        self.process_outputs(msg.to, out);
        self.check_invariants();
        true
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
            if let Some((_, cand_id, _)) = node.pending_verify
                && self.has_ancestry_for_app(i, &cand_id)
            {
                candidates.push((i, 1));
            }
            let has_ready_certify = node.pending_certify.iter().any(|(&(v, payload), &round)| {
                if matches!(self.certify_policy, CertifyPolicy::NeverOnView(bad) if bad == v) {
                    return false;
                }
                self.can_certify_payload(i, round, payload)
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
                let out = self.nodes[idx]
                    .state
                    .proposed(ctx.round.view(), Some(payload));
                self.process_outputs(idx, out);
            }
            1 => {
                let (view, cand_id, _payload) = self.nodes[idx].pending_verify.take().unwrap();
                let out = self.nodes[idx].state.verified(view, cand_id, true);
                self.process_outputs(idx, out);
            }
            _ => {
                let ready_keys: Vec<_> = self.nodes[idx]
                    .pending_certify
                    .iter()
                    .filter(|&(&(v, payload), &round)| {
                        !matches!(self.certify_policy, CertifyPolicy::NeverOnView(bad) if bad == v)
                            && self.can_certify_payload(idx, round, payload)
                    })
                    .map(|(&k, _)| k)
                    .collect();
                let key = ready_keys[self.rng.random_range(0..ready_keys.len())];
                let round = self.nodes[idx].pending_certify.remove(&key).unwrap();
                let ok = match self.certify_policy {
                    CertifyPolicy::AlwaysTrue | CertifyPolicy::NeverOnView(_) => true,
                    CertifyPolicy::FalseOnView(bad_v) => key.0 != bad_v,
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
        let have_count = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastHave(_)))
            .count();
        assert!(
            have_count <= usize::from(F::TRANSFER.finalizations()),
            "seed={}: summary_tick emitted {} Have messages",
            self.seed,
            have_count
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
                    TimeoutReason::Advance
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

        let (main_budget, pause_budget, summary_budget) = if F::TRANSFER.finalizations() {
            let b = (active.len() * active.len() * 6).max(300);
            (b, b, b)
        } else {
            (250, 300, 200)
        };
        for _round in 0..120 {
            self.drain_steps(main_budget);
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
                    self.drain_steps(pause_budget);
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
                self.drain_steps(summary_budget);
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
                self.fire_timeout(i, TimeoutReason::Advance);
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
fn run_sim_a_views_desynced<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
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
        sim.fire_timeout(0, TimeoutReason::Advance);
        sim.fire_timeout(1, TimeoutReason::Advance);
        sim.fire_timeout(2, TimeoutReason::Advance);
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

        sim.fire_timeout(0, TimeoutReason::Advance);
        sim.fire_timeout(1, TimeoutReason::Advance);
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
/// (finalized view far below F) returns. Because verify and certify require reported ancestry back
/// to highest_finalized, L cannot vote until it learns finality from A's and B's Finalized
/// statements.
fn run_sim_b_returning_node_at_tip_without_finality<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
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
                    sim.fire_timeout(i, TimeoutReason::Advance);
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
                sim.fire_timeout(i, TimeoutReason::Advance);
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
fn run_sim_c_withheld_finalize<F: SimFinalizer>(seeds: u64) {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..seeds {
            let mut sim = Sim::<F>::new(
                30_000 + (n as u64) * 1000 + seed,
                n,
                0,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let honest_count = n - f;
            let x = 0usize;

            let filter_withheld = |pool: &mut Vec<InFlight<F>>| {
                let mut i = 0;
                while i < pool.len() {
                    let is_byz_to_x =
                        pool[i].to == x && (pool[i].from.get() as usize) >= honest_count;
                    if !is_byz_to_x {
                        i += 1;
                        continue;
                    }
                    match &mut pool[i].msg {
                        WireMsg::Single(Statement::Finalize(_, _) | Statement::Finalized(_)) => {
                            pool.swap_remove(i);
                        }
                        WireMsg::Batch(b) => {
                            let kept: Vec<_> = b
                                .statements()
                                .iter()
                                .filter(|s| {
                                    !matches!(
                                        s,
                                        Statement::Finalize(_, _) | Statement::Finalized(_)
                                    )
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
                    sim.fire_timeout(idx, TimeoutReason::Advance);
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
                    sim.fire_timeout(i, TimeoutReason::Advance);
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
fn run_sim_d_cluster_restart_mid_view<F: SimFinalizer>(seeds_main: u64, seeds_det: u64) {
    for n in [4usize, 5, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..seeds_main {
            let mut sim = Sim::<F>::new(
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
            sim.fire_timeout(nullify_idx, TimeoutReason::Advance);
            sim.run_adversarial_phase(20, 0.3);

            let pre_notarized: Vec<PreNotarizedRow<F>> = (0..sim.honest_count)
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
    for seed in 0..seeds_det {
        let mut sim = Sim::<F>::new(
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
            sim.nodes[l_idx].pending_propose = None;
            let out = sim.nodes[l_idx].state.proposed(View::new(1), Some(payload));
            sim.process_outputs(l_idx, out);
        }
        for i in 0..2 {
            if i != l_idx {
                let out = sim.nodes[i].state.vote(leader1, Vote::Notarize(c1.clone()));
                sim.process_outputs(i, out);
                if let Some((v, id, _)) = sim.nodes[i].pending_verify.take() {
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
        let out = sim.nodes[0].state.certified(r1, payload, true);
        sim.process_outputs(0, out);
        sim.fire_timeout(2, TimeoutReason::Advance);
        sim.pool.clear();

        assert!(
            sim.nodes[0]
                .state
                .own_votes(View::new(1))
                .iter()
                .any(|v| matches!(v, Vote::Finalize(_, _)))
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
fn run_sim_e_split_exits<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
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
            sim.nodes[l_idx].pending_propose = None;
            let out = sim.nodes[l_idx].state.proposed(View::new(1), Some(payload));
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
                if let Some((v, id, _)) = sim.nodes[i].pending_verify.take() {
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
        let out = sim.nodes[0].state.certified(r1, c1.payload, true);
        sim.process_outputs(0, out);
        assert_eq!(sim.nodes[0].state.current_view(), View::new(2));

        sim.drop_rate = 1.0;
        sim.fire_timeout(1, TimeoutReason::Advance);
        sim.fire_timeout(2, TimeoutReason::Advance);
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
fn run_sim_f_byzantine_leader_equivocates_and_echoes_all<F: SimFinalizer>(seeds: u64) {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..seeds {
            let mut sim = Sim::<F>::new(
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
                        sim.fire_timeout(i, TimeoutReason::Advance);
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
fn run_sim_g_byzantine_proposal_nonexistent_ancestry<F: SimFinalizer>(seeds: u64) {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..seeds {
            let mut sim = Sim::<F>::new(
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
                        sim.fire_timeout(i, TimeoutReason::Advance);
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
                                    | Vote::Finalize(_, _)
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
fn run_sim_h_restart_echo_attack<F: SimFinalizer>(seeds: u64) {
    for &(n, restarts) in &[(7usize, 3usize), (13usize, 2usize)] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..seeds {
            let mut sim = Sim::<F>::new(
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
                        sim.fire_timeout(i, TimeoutReason::Advance);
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
                let out = sim.nodes[h]
                    .state
                    .vote(byz_leader, Vote::Notarize(c.clone()));
                sim.process_outputs(h, out);
                if let Some((v, id, _)) = sim.nodes[h].pending_verify.take() {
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
fn run_sim_i_finality_knowers_apart_on_chain<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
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
            chain.push(c.clone());
            prev = c;
        }
        let q_cert = Certificate::new(7, [0, 1, 2, 3, 5].map(Participant::new)).unwrap();

        // All 5 honest nodes hold notarized + certified tuples c1..c5 (entering cv = 6).
        // Node 0 finalized c1, node 1 finalized c3 (pruned < 3), node 2 finalized c5 (pruned < 5).
        // Nodes 3 and 4 have highest_finalized = genesis (v0).
        for i in 0..5 {
            for c in &chain {
                sim.nodes[i].journal.push(Record::Notarized {
                    candidate: c.clone(),
                    signers: q_cert.clone(),
                });
                sim.nodes[i].journal.push(Record::Certified {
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
                let fin_cert =
                    F::make_direct_finalized_cert(&sim.all_schemes, &[0, 1, 2, 3, 5], &chain[0]);
                sim.nodes[i].journal.push(Record::Finalized {
                    candidate: chain[0].clone(),
                    signers: fin_cert,
                });
                sim.nodes[i]
                    .finalized
                    .insert(chain[0].view(), chain[0].clone());
            } else if i == 1 {
                let fin_cert =
                    F::make_direct_finalized_cert(&sim.all_schemes, &[0, 1, 2, 3, 5], &chain[2]);
                sim.nodes[i].journal.push(Record::Finalized {
                    candidate: chain[2].clone(),
                    signers: fin_cert,
                });
                sim.nodes[i]
                    .finalized
                    .insert(chain[2].view(), chain[2].clone());
            } else if i == 2 {
                let fin_cert =
                    F::make_direct_finalized_cert(&sim.all_schemes, &[0, 1, 2, 3, 5], &chain[4]);
                sim.nodes[i].journal.push(Record::Finalized {
                    candidate: chain[4].clone(),
                    signers: fin_cert,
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
            if F::TRANSFER.finalizations() {
                let floor = sim.nodes[i].state.highest_finalized();
                assert!(
                    floor == &chain[0] || floor == &chain[2] || floor == &chain[4],
                    "seed={}: node {} finalized unexpected candidate {:?} (expected c1, c3, or c5)",
                    seed,
                    i,
                    floor
                );
            } else {
                assert_eq!(
                    sim.nodes[i].finalized.get(&View::new(1)),
                    Some(&chain[0]),
                    "seed={}: node {} finalized wrong candidate at v1",
                    seed,
                    i
                );
            }
        }

        // Subsequent fair suffix must finalize cleanly.
        sim.run_fair_suffix(2);
    }
}

/// Verifies (1) boot under a silent view-1 leader nullifies view 1 via boot timers, and
/// (2) a node restarting into a silent-leader view arms fresh timers and nullifies the view while
/// others time out -> restarted node's fresh timer nullifies and the view ends.
fn run_sim_j_boot_and_restart_silent_leader<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        // Part 1: boot under silent leader of view 1.
        let mut sim = Sim::<F>::new(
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
        let mut sim2 = Sim::<F>::new(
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
        sim2.fire_timeout(active[0], TimeoutReason::Advance);
        sim2.fire_timeout(active[1], TimeoutReason::Advance);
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
        sim2.fire_timeout(active[2], TimeoutReason::Advance);
        sim2.run_fair_suffix(2);
    }
}

/// receiver admits only half of the batches a sender emits per tick, with a long
/// notarized-but-not-finalized window. Every vote is eventually seen, and no tick sends > B = 4
/// batches per peer.
fn run_sim_k_half_batch_receiver_long_window<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut rng = ChaCha8Rng::seed_from_u64(130_000 + seed);
        let epoch = Epoch::new(0);
        let (schemes, _verifier) = F::make_fixture(&mut rng, 4);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let make_state = |idx: usize| {
            let scheme = schemes[idx].clone();
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis.payload))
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
                let batches: Vec<Batch<Sha256Digest, F::Signature>> = out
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
/// re-reports Finalized records above the configured floor, and never votes in a pruned view.
fn run_sim_l_restart_older_configured_floor<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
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
                    sim.fire_timeout(i, TimeoutReason::Advance);
                }
            }
        }
        let target = (seed as usize) % 3;
        let journal_fin_view = sim.nodes[target].state.highest_finalized().view();
        assert!(journal_fin_view.get() >= 5);

        // Pick an older configured floor (genesis or an earlier finalized anchor < journal_fin_view).
        let (older_floor, _older_v, expected_rereports) =
            F::make_older_floor(&sim.nodes[target], journal_fin_view, &sim.genesis);

        let restart_out = sim.nodes[target].restart_from_journal(sim.epoch, older_floor);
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
                    .timeout(v, TimeoutReason::Advance)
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
/// honest-led view must finalize at all three honest nodes.
fn run_sim_m_slow_leader_link_byzantine_withholds_finalize<F: SimFinalizer>(seeds: u64) {
    const DELTA: u64 = 100;
    const FAST: u64 = DELTA / 10; // 0.1 * Delta
    const SLOW: u64 = DELTA * 9 / 10; // 0.9 * Delta
    const APP_DELAY: u64 = 5;
    const T_L: u64 = 550;
    const T_A: u64 = 700;
    const T_S: u64 = 200;

    #[derive(Clone, Debug)]
    enum Ev<F: Finalizer> {
        Deliver {
            from: Participant,
            to: usize,
            msg: WireMsg<F>,
        },
        ByzDeliver {
            from: Participant,
            stmt: Statement<Sha256Digest, F::Signature>,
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

    for seed in 0..seeds {
        let mut rng = ChaCha8Rng::seed_from_u64(150_000 + seed);
        let epoch = Epoch::new(0);
        let (schemes, verifier) = F::make_fixture(&mut rng, 4);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let byz = Participant::new(3);

        let mut states: Vec<SimState<F>> = (0..3)
            .map(|i| {
                let scheme = schemes[i].clone();
                let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis.payload))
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

        let mut queue: BTreeMap<(u64, u64), Ev<F>> = BTreeMap::new();
        let mut seq: u64 = 0;
        let schedule =
            |q: &mut BTreeMap<(u64, u64), Ev<F>>, seq_ref: &mut u64, time: u64, ev: Ev<F>| {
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

        let dispatch_outputs = |idx: usize,
                                now: u64,
                                outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
                                states_ref: &[SimState<F>],
                                fin_ref: &mut [BTreeMap<View, Candidate<Sha256Digest>>; 3],
                                known_ref: &mut BTreeMap<Id, Candidate<Sha256Digest>>,
                                q: &mut BTreeMap<(u64, u64), Ev<F>>,
                                seq_ref: &mut u64| {
            let from = Participant::from_usize(idx);
            let mut push = |t: u64, ev: Ev<F>| {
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
                                reason: TimeoutReason::Advance,
                            },
                        );
                    }
                    Output::Record(Record::Finalized { candidate, signers }) => {
                        if F::TRANSFER.finalizations() && signers.is_finalization() {
                            let fin: Finalization<Scheme<PublicKey, F>, Sha256Digest> =
                                Finalization {
                                    proposal: candidate.proposal(),
                                    certificate: signers,
                                };
                            let mut vrng = ChaCha8Rng::seed_from_u64(seed ^ candidate.view().get());
                            assert!(
                                fin.verify(&mut vrng, &verifier, &Sequential),
                                "seed={seed}: sim_m emitted unverifiable certificate for v{}",
                                candidate.view()
                            );
                        }
                        known_ref.insert(candidate.id(), candidate.clone());
                        fin_ref[idx].insert(candidate.view(), candidate);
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
                    let out = msg.deliver(&mut states[to], from);
                    dispatch_outputs(
                        to,
                        now,
                        out,
                        &states,
                        &mut finalized_by_node,
                        &mut known_cands,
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
        // (and directly finalized by Q Finalize votes at >= 2 honest nodes, proving the slow
        // voter cast Finalize via notarized(c) + certification without own Notarize in every honest-led view).
        let mut honest_led_checked = 0usize;
        for v_num in 1..=target_views {
            let v = View::new(v_num);
            if (states[0].leader(v).get() as usize) < 3 {
                honest_led_checked += 1;
                let direct_count = (0..3)
                    .filter(|&i| finalized_by_node[i].contains_key(&v))
                    .count();
                assert!(
                    direct_count >= 2,
                    "seed={}: honest-led view {} had only {} direct finalizers (finalized={:?})",
                    seed,
                    v,
                    direct_count,
                    finalized_by_node
                        .iter()
                        .map(|m| m.keys().collect::<Vec<_>>())
                        .collect::<Vec<_>>()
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

fn run_sim_lossy_adversarial<F: SimFinalizer>(seeds_per_n: u64) {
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
            sim.run_fair_suffix(2);
        }
    }
}

fn run_sim_certify_false_and_never<F: SimFinalizer>(seeds: u64) {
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

// --- Pure unsigned variant scenario tests ---

#[test]
fn sim_a_views_desynced() {
    run_sim_a_views_desynced::<Unsigned>(500);
}

#[test]
fn sim_b_returning_node_at_tip_without_finality() {
    run_sim_b_returning_node_at_tip_without_finality::<Unsigned>(500);
}

#[test]
fn sim_c_withheld_finalize() {
    run_sim_c_withheld_finalize::<Unsigned>(250);
}

#[test]
fn sim_d_cluster_restart_mid_view() {
    run_sim_d_cluster_restart_mid_view::<Unsigned>(170, 100);
}

#[test]
fn sim_e_split_exits() {
    run_sim_e_split_exits::<Unsigned>(500);
}

#[test]
fn sim_f_byzantine_leader_equivocates_and_echoes_all() {
    run_sim_f_byzantine_leader_equivocates_and_echoes_all::<Unsigned>(250);
}

#[test]
fn sim_g_byzantine_proposal_nonexistent_ancestry() {
    run_sim_g_byzantine_proposal_nonexistent_ancestry::<Unsigned>(250);
}

#[test]
fn sim_h_restart_echo_attack() {
    run_sim_h_restart_echo_attack::<Unsigned>(250);
}

#[test]
fn sim_i_finality_knowers_apart_on_chain() {
    run_sim_i_finality_knowers_apart_on_chain::<Unsigned>(500);
}

#[test]
fn sim_j_boot_and_restart_silent_leader() {
    run_sim_j_boot_and_restart_silent_leader::<Unsigned>(500);
}

#[test]
fn sim_k_half_batch_receiver_long_window() {
    run_sim_k_half_batch_receiver_long_window::<Unsigned>(500);
}

#[test]
fn sim_l_restart_older_configured_floor() {
    run_sim_l_restart_older_configured_floor::<Unsigned>(500);
}

#[test]
fn sim_m_slow_leader_link_byzantine_withholds_finalize() {
    run_sim_m_slow_leader_link_byzantine_withholds_finalize::<Unsigned>(500);
}

/// General lossy adversarial simulation across n = 4, 5, 6, 7, 10 with 2,000 seeds total.
#[test]
fn sim_lossy_adversarial_many_seeds_and_sizes() {
    run_sim_lossy_adversarial::<Unsigned>(400);
}

/// Certify-false and certify-never-answers under lossy links.
#[test]
fn sim_certify_false_and_never_answers_lossy() {
    run_sim_certify_false_and_never::<Unsigned>(250);
}

// --- Signed-finalize variant scenario tests ---

#[test]
fn sim_signed_a_views_desynced() {
    run_sim_a_views_desynced::<SignedEd>(25);
}

#[test]
fn sim_signed_b_returning_node_at_tip_without_finality() {
    run_sim_b_returning_node_at_tip_without_finality::<SignedEd>(25);
}

#[test]
fn sim_signed_c_withheld_finalize() {
    run_sim_c_withheld_finalize::<SignedEd>(15);
}

#[test]
fn sim_signed_d_cluster_restart_mid_view() {
    run_sim_d_cluster_restart_mid_view::<SignedEd>(12, 12);
}

#[test]
fn sim_signed_e_split_exits() {
    run_sim_e_split_exits::<SignedEd>(25);
}

#[test]
fn sim_signed_f_byzantine_leader_equivocates_and_echoes_all() {
    run_sim_f_byzantine_leader_equivocates_and_echoes_all::<SignedEd>(15);
}

#[test]
fn sim_signed_g_byzantine_proposal_nonexistent_ancestry() {
    run_sim_g_byzantine_proposal_nonexistent_ancestry::<SignedEd>(15);
}

#[test]
fn sim_signed_h_restart_echo_attack() {
    run_sim_h_restart_echo_attack::<SignedEd>(6);
}

#[test]
fn sim_signed_i_finality_knowers_apart_on_chain() {
    run_sim_i_finality_knowers_apart_on_chain::<SignedEd>(25);
}

#[test]
fn sim_signed_j_boot_and_restart_silent_leader() {
    run_sim_j_boot_and_restart_silent_leader::<SignedEd>(25);
}

#[test]
fn sim_signed_k_half_batch_receiver_long_window() {
    run_sim_k_half_batch_receiver_long_window::<SignedEd>(25);
}

#[test]
fn sim_signed_l_restart_older_configured_floor() {
    run_sim_l_restart_older_configured_floor::<SignedEd>(25);
}

#[test]
fn sim_signed_m_slow_leader_link_byzantine_withholds_finalize() {
    run_sim_m_slow_leader_link_byzantine_withholds_finalize::<SignedEd>(25);
}

#[test]
fn sim_signed_lossy_adversarial_many_seeds_and_sizes() {
    run_sim_lossy_adversarial::<SignedEd>(12);
}

#[test]
fn sim_signed_certify_false_and_never_answers_lossy() {
    run_sim_certify_false_and_never::<SignedEd>(15);
}

/// Signed-finalize: Byzantine peers sign garbage on Finalize. Every honest node blocks them
/// with InvalidSignature, no honest node is blocked, and fair suffix finalizes with verified
/// certificates.
#[test]
fn sim_signed_byzantine_garbage_finalize() {
    for n in [4usize, 7] {
        let f = N3f1::max_faults(n) as usize;
        for seed in 0..20u64 {
            let mut sim = Sim::<SignedEd>::new(
                200_000 + (n as u64) * 1000 + seed,
                n,
                f,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
            );
            let r1 = Round::new(sim.epoch, View::new(1));
            let payload = sim.next_digest();
            let c1 = Candidate::new(r1, View::zero(), sim.genesis.id(), payload);
            sim.known_candidates.insert(c1.id(), c1.clone());

            for bz_idx in sim.honest_count..n {
                let bad_sig = SignedEd::finalize_sig(&sim.all_schemes[bz_idx], &c1, false);
                let byz = Participant::from_usize(bz_idx);
                for h in 0..sim.honest_count {
                    sim.enqueue(
                        byz,
                        h,
                        WireMsg::Single(Statement::Finalize(c1.clone(), bad_sig.clone())),
                    );
                }
            }
            sim.drain_messages_only(500);
            sim.check_invariants();

            for h in 0..sim.honest_count {
                for bz_idx in sim.honest_count..n {
                    let byz = Participant::from_usize(bz_idx);
                    assert_eq!(
                        sim.nodes[h].blocked.get(&byz),
                        Some(&vec![BlockReason::InvalidSignature]),
                        "seed={seed}: honest node {h} must block byzantine {byz} for InvalidSignature"
                    );
                }
            }
            sim.run_fair_suffix(3);
            assert!(
                !sim.held_certs.is_empty(),
                "seed={seed}: expected verified certificates"
            );
        }
    }
}

/// Signed-finalize: Byzantine peer sends valid Finalize only to one collector (or assembles
/// privately with two honest Finalize votes). Every step verifies that the collector
/// certificate stays comparable with every candidate any honest node treats as final.
#[test]
fn sim_signed_byzantine_collector_only_finalize() {
    for private_collector in [false, true] {
        for seed in 0..25u64 {
            let mut sim = Sim::<SignedEd>::new(
                210_000 + u64::from(private_collector) * 1000 + seed,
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

            // Honest nodes 0 and 1 lock and cast valid signed Finalize(c1), while honest node 2
            // sees nothing and times out.
            sim.drop_rate = 1.0;
            if l_idx < 2 {
                sim.nodes[l_idx].pending_propose = None;
                let out = sim.nodes[l_idx].state.proposed(View::new(1), Some(payload));
                sim.process_outputs(l_idx, out);
            }
            for h in 0..2 {
                if h != l_idx {
                    let out = sim.nodes[h].state.vote(leader1, Vote::Notarize(c1.clone()));
                    sim.process_outputs(h, out);
                    if let Some((v, id, _)) = sim.nodes[h].pending_verify.take() {
                        let out = sim.nodes[h].state.verified(v, id, true);
                        sim.process_outputs(h, out);
                    }
                }
            }
            for &(target, peers) in &[(0usize, [1u32, 3]), (1usize, [0u32, 3])] {
                for p in peers {
                    let out = sim.nodes[target]
                        .state
                        .vote(Participant::new(p), Vote::Notarize(c1.clone()));
                    sim.process_outputs(target, out);
                }
                let out = sim.nodes[target].state.certified(r1, payload, true);
                sim.process_outputs(target, out);
            }
            sim.fire_timeout(2, TimeoutReason::Advance);
            sim.pool.clear();

            let sig0 = sim.nodes[0]
                .state
                .own_votes(View::new(1))
                .into_iter()
                .find_map(|v| match v {
                    Vote::Finalize(_, s) => Some(s),
                    _ => None,
                })
                .expect("node 0 cast Finalize");
            let sig1 = sim.nodes[1]
                .state
                .own_votes(View::new(1))
                .into_iter()
                .find_map(|v| match v {
                    Vote::Finalize(_, s) => Some(s),
                    _ => None,
                })
                .expect("node 1 cast Finalize");
            let sig_byz = SignedEd::finalize_sig(&sim.all_schemes[3], &c1, true);

            if private_collector {
                // Byzantine collector assembles cert privately without delivering sig_byz to any honest node.
                let inner = sim.all_schemes[3]
                    .finalizer()
                    .assemble(
                        [
                            (Participant::new(0), sig0),
                            (Participant::new(1), sig1),
                            (Participant::new(3), sig_byz),
                        ]
                        .into_iter(),
                    )
                    .expect("collector assembles cert");
                let fin = Finalization {
                    proposal: c1.proposal(),
                    certificate: Certificate::Finalization {
                        parent_id: c1.parent_id,
                        certificate: inner,
                    },
                };
                sim.held_certs.push((c1, fin));
                assert!(sim.nodes.iter().all(|n| n.finalized.is_empty()));
            } else {
                // Byzantine sends valid Finalize(c1) only to honest collector node 0.
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::new(1), Vote::Finalize(c1.clone(), sig1));
                sim.process_outputs(0, out);
                let out = sim.nodes[0]
                    .state
                    .vote(Participant::new(3), Vote::Finalize(c1, sig_byz));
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

/// Under signed-finalize with n = 4, one honest node is always one live Finalize vote short as the
/// other three advance and then the chain stalls. Within a few summary ticks, that node upgrades
/// its statement-derived floor to a verified finalization certificate.
#[test]
fn sim_signed_s7_one_vote_short_upgrades_at_floor() {
    for seed in 0..20u64 {
        let mut sim = Sim::<SignedEd>::new(
            220_000 + seed,
            4,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let target_view = View::new(4);
        let has_cert_at = |sim: &Sim<SignedEd>, idx: usize, v: View| {
            sim.nodes[idx].journal.iter().any(|r| {
                matches!(
                    r,
                    Record::Finalized { candidate, signers }
                        if candidate.view() == v && signers.is_finalization()
                )
            })
        };

        // Advance nodes 0, 1, 2 to at least target_view while node 3 misses node 0's live Finalize
        // votes and does not certify, keeping node 3 always one live vote short of Q = 3.
        for _ in 0..4000 {
            let min_012 = (0..3)
                .map(|i| sim.nodes[i].state.highest_finalized().view())
                .min()
                .unwrap();
            let max_012 = (0..3)
                .map(|i| sim.nodes[i].state.highest_finalized().view())
                .max()
                .unwrap();
            if min_012 >= target_view && min_012 == max_012 {
                break;
            }
            // Drop live Finalize votes from node 0 to node 3 and stall summaries to node 3 during
            // the live phase so node 3 stays one live vote short until the chain stalls.
            sim.pool.retain(|m| {
                !(m.to == 3
                    && matches!(
                        m.msg,
                        WireMsg::Single(Statement::Finalize(_, _)) | WireMsg::Batch(_)
                    )
                    && (m.from == Participant::new(0) || matches!(m.msg, WireMsg::Batch(_))))
            });
            if !sim.pool.is_empty() {
                let _ = sim.deliver_random_message();
                continue;
            }
            // Answer app calls only for nodes 0, 1, 2 (and stop proposing once max_012 >= target_view).
            let mut answered = false;
            for i in 0..3 {
                if max_012 < target_view
                    && let Some(ctx) = sim.nodes[i].pending_propose.take()
                {
                    let payload = sim.next_digest();
                    let out = sim.nodes[i].state.proposed(ctx.round.view(), Some(payload));
                    sim.process_outputs(i, out);
                    answered = true;
                    break;
                }
                if let Some((v, cid, _)) = sim.nodes[i].pending_verify.take() {
                    let out = sim.nodes[i].state.verified(v, cid, true);
                    sim.process_outputs(i, out);
                    answered = true;
                    break;
                }
                if let Some((&(v, payload), &round)) = sim.nodes[i].pending_certify.iter().next() {
                    sim.nodes[i].pending_certify.remove(&(v, payload));
                    let out = sim.nodes[i].state.certified(round, payload, true);
                    sim.process_outputs(i, out);
                    answered = true;
                    break;
                }
            }
            if !answered {
                for i in 0..3 {
                    let out = sim.nodes[i].state.summary_tick();
                    sim.process_outputs(i, out);
                }
                if max_012 < target_view {
                    for i in 0..3 {
                        sim.fire_timeout(i, TimeoutReason::Advance);
                    }
                }
            }
        }

        let tip_view = sim.nodes[0].state.highest_finalized().view();
        assert!(tip_view >= target_view, "seed={seed}: tip_view={tip_view}");
        for i in 0..3 {
            assert_eq!(sim.nodes[i].state.highest_finalized().view(), tip_view);
            assert!(has_cert_at(&sim, i, tip_view));
        }
        assert!(
            !has_cert_at(&sim, 3, tip_view),
            "seed={seed}: node 3 must not hold tip certificate before stall summaries"
        );

        // Chain stalls with no further proposals or timeouts while summary ticks deliver.
        let mut upgraded = false;
        for _tick in 0..5 {
            sim.fire_all_summary_ticks();
            sim.drain_messages_only(500);
            sim.check_invariants();
            if has_cert_at(&sim, 3, tip_view) {
                upgraded = true;
                break;
            }
        }
        assert!(
            upgraded,
            "seed={seed}: node 3 failed to upgrade statement floor v{tip_view} to a certificate within 5 ticks"
        );
    }
}

/// Exercises a returning node that adopts statement finality before receiving floor votes
/// (n = 7, f = 2, Q = 5, W = 3):
/// - Honest A, C, D, E vote p in view u while honest L is offline.
/// - Z1 sends Notarize(p) to A, C, D, E so all four latch fast(p), certify p, cast Finalize(p),
///   and fast-exit to u + 1 while view u remains open with N(p) = 4 < Q = 5.
/// - Z1 sends Finalize(p) to A only, so only A finalizes p.
/// - L returns and receives W = 3 Finalized(p) statements from Z1, Z2, and A before any
///   Notarized(p)/Finalize(p) from C, D, E, adopting statement floor p with no own vote in u.
/// - Z1 and Z2 go silent. Open-view summaries from C, D, E deliver N(p) to L, which counts N(p)
///   at its floor view u and casts Notarized(p) on W, closing view u at C, D, E before all honest
///   nodes finalize views above u.
fn run_sim_n7_returning_node_statement_floor_closes_view<F: SimFinalizer>(seeds: u64) {
    let mut tested = 0u64;
    let mut seed = 0u64;
    while tested < seeds {
        let mut sim = Sim::<F>::new(
            230_000 + seed,
            7,
            2,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        seed += 1;

        let u = View::new(1);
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

        // L is offline during view u.
        sim.nodes[l_idx].online = false;

        // A proposes p in view u.
        let ctx = sim.nodes[a_idx]
            .pending_propose
            .take()
            .expect("honest leader A must have pending_propose in view 1");
        let payload = sim.next_digest();
        let p = Candidate::new(ctx.round, View::zero(), sim.genesis.id(), payload);
        let out = sim.nodes[a_idx].state.proposed(u, Some(payload));
        sim.process_outputs(a_idx, out);

        // Z1 sends Notarize(p) to A, C, D, E so all four reach Q1(p) = 5 once A, C, D, E vote.
        for &idx in &acde {
            sim.enqueue(z1, idx, WireMsg::Single(Statement::Notarize(p.clone())));
        }

        // Deliver votes and answer verify/certify among A, C, D, E until quiescent.
        // With fast views, all four fast-exit to view 2 while view u remains open (only 4 < Q
        // senders of Notarized(p) / Finalize(p)).
        sim.drain_steps(500);
        for &idx in &acde {
            assert_eq!(sim.nodes[idx].state.current_view(), View::new(2));
            assert_eq!(
                sim.nodes[idx].state.highest_finalized().view(),
                View::zero()
            );
            assert!(
                sim.nodes[idx].state.is_fast(u, &p.id())
                    && !sim.nodes[idx].state.is_notarized(u, &p.id()),
                "seed={}: node {idx} must hold fast(p) without notarized(p) in view {u}",
                sim.seed
            );
            assert!(
                sim.nodes[idx]
                    .state
                    .own_votes(u)
                    .iter()
                    .any(|v| matches!(v, Vote::Finalize(c, _) if *c == p)),
                "seed={}: node {idx} must have cast Finalize(p) in view {u}",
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
        assert_eq!(sim.nodes[a_idx].state.current_view(), View::new(2));
        for &idx in &cde {
            assert_eq!(
                sim.nodes[idx].state.highest_finalized().view(),
                View::zero()
            );
            assert!(!sim.nodes[idx].state.is_notarized(u, &p.id()));
        }

        // L returns and receives Finalized(p) from Z1, Z2, and A's summary BEFORE any votes from C, D, E.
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
        sim.check_invariants();

        assert_eq!(sim.nodes[l_idx].state.highest_finalized(), &p);
        assert_eq!(sim.nodes[l_idx].state.current_view(), View::new(2));
        assert!(
            sim.nodes[l_idx].state.own_votes(u).is_empty(),
            "seed={}: L must have no own votes in view u right after adopting statement floor",
            sim.seed
        );

        // Z1 and Z2 stay silent forever. Honest summaries from C, D, E carry open view u's
        // Notarized(p) and Finalize(p) to L. L counts N(p) at its floor view u, broadcasts its
        // own Notarized(p), and closes view u at C, D, E.
        for _ in 0..2 {
            for &idx in &cde {
                let out = sim.nodes[idx].state.summary_tick();
                sim.process_outputs(idx, out);
            }
            sim.drain_messages_only(500);
        }
        for &idx in &cde {
            assert!(
                sim.nodes[idx].state.is_notarized(u, &p.id()),
                "seed={}: node {idx} failed to close view {u} via L's floor-view Notarized(p)",
                sim.seed
            );
        }

        // Normal execution continues and all 5 honest nodes finalize views strictly above u.
        sim.run_fair_suffix(2);
        for idx in 0..5 {
            assert!(
                sim.nodes[idx].state.highest_finalized().view() > u,
                "seed={}: honest node {idx} failed to finalize above view {u}",
                sim.seed
            );
        }
    }
}

#[test]
fn sim_n7_returning_node_statement_floor_closes_view() {
    run_sim_n7_returning_node_statement_floor_closes_view::<Unsigned>(5);
}

#[test]
fn sim_signed_n7_returning_node_statement_floor_closes_view() {
    run_sim_n7_returning_node_statement_floor_closes_view::<SignedEd>(5);
}

/// Exercises slow certification on one honest node at n = 4 (honest A, B, C and faulty Z):
/// In every view, B and C certify quickly and send Finalize while Z sends Finalize to A only.
/// A reaches Q = 3 Finalize = {B, C, Z} and moves its floor before its own certify answers.
/// When A's certify answers true, A must still cast and broadcast its own Finalize(c) at its
/// floor view so B and C finalize instead of advancing views forever with zero finalizations.
fn run_sim_n4_slow_certify_floor_finalize_liveness<F: SimFinalizer>(seeds: u64) {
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
            let prop_out = sim.nodes[l_idx].state.proposed(v, Some(payload));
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
                    if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                        && vv == v
                        && sim.has_ancestry_for_app(idx, &cid)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(vv, cid, true);
                        sim.process_outputs(idx, out);
                        did = true;
                    }
                }
                for &idx in &bc {
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, payload)) {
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
            let z_sig = F::finalize_sig(&sim.all_schemes[3], &c_v, true);
            let out_z = sim.nodes[a_idx]
                .state
                .vote(z, Vote::Finalize(c_v.clone(), z_sig));
            sim.process_outputs(a_idx, out_z);
            sim.drain_messages_only(500);

            assert_eq!(sim.nodes[a_idx].state.highest_finalized(), &c_v);
            for node in sim.nodes.iter().take(3) {
                assert_eq!(node.state.current_view(), View::new(view_num + 1));
            }

            // Now A's slower certify answers true.
            if let Some(r) = sim.nodes[a_idx].pending_certify.remove(&(v, payload)) {
                let out_cert = sim.nodes[a_idx].state.certified(r, payload, true);
                sim.process_outputs(a_idx, out_cert);
            }
            sim.drain_messages_only(500);
            sim.fire_all_summary_ticks();
            sim.drain_messages_only(500);
            sim.check_invariants();

            view_num += 1;
        }

        // B and C must have finalized alongside A (not stuck at genesis while views advanced).
        for &idx in &bc {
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
fn sim_n4_slow_certify_floor_finalize_liveness() {
    run_sim_n4_slow_certify_floor_finalize_liveness::<Unsigned>(5);
}

#[test]
fn sim_signed_n4_slow_certify_floor_finalize_liveness() {
    run_sim_n4_slow_certify_floor_finalize_liveness::<SignedEd>(5);
}

/// Verifies `(I-cert)` in signed-finalize mode: every candidate any honest node treats as final
/// (above genesis) is an ancestor-or-equal of a verified `Certificate::Finalization` held by some
/// honest node.
fn assert_signed_icert<F: SimFinalizer>(sim: &Sim<F>, honest: &[usize], label: &str) {
    if !F::TRANSFER.finalizations() {
        return;
    }
    let mut rng = ChaCha8Rng::seed_from_u64(0x1ce7);
    let mut honest_certs: Vec<Candidate<Sha256Digest>> = Vec::new();
    for &idx in honest {
        for rec in &sim.nodes[idx].journal {
            if let Record::Finalized { candidate, signers } = rec
                && signers.is_finalization()
            {
                let fin: Finalization<Scheme<PublicKey, F>, Sha256Digest> = Finalization {
                    proposal: candidate.proposal(),
                    certificate: signers.clone(),
                };
                assert!(
                    fin.verify(&mut rng, &sim.verifier, &Sequential),
                    "{label}: honest node {idx} holds unverifiable Finalization certificate at v{}",
                    candidate.view().get()
                );
                if !honest_certs.contains(candidate) {
                    honest_certs.push(candidate.clone());
                }
            }
        }
    }
    for &idx in honest {
        let mut finals: Vec<&Candidate<Sha256Digest>> = sim.nodes[idx].finalized.values().collect();
        let floor = sim.nodes[idx].state.highest_finalized();
        if !floor.view().is_zero() && !finals.contains(&floor) {
            finals.push(floor);
        }
        for target in finals {
            if target.view().is_zero() {
                continue;
            }
            let covered = honest_certs.iter().any(|cert_cand| {
                if cert_cand.view() < target.view() {
                    return false;
                }
                let mut cur = cert_cand.clone();
                while cur.view() > target.view() {
                    let Some(parent) = sim.known_candidates.get(&cur.parent_id) else {
                        return false;
                    };
                    cur = parent.clone();
                }
                cur == *target
            });
            assert!(
                covered,
                "{label}: (I-cert) violated for honest node {idx}'s final v{} (honest certs at {:?})",
                target.view().get(),
                honest_certs
                    .iter()
                    .map(|c| c.view().get())
                    .collect::<Vec<_>>()
            );
        }
    }
}

struct PrivateCheckpointOutcome {
    /// `(role_name, floor_view, finalized_views_above_baseline, cert_views_above_baseline)`
    nodes: Vec<(&'static str, u64, Vec<u64>, Vec<u64>)>,
    summary: String,
}

fn run_fixed_laggard_private_checkpoints<F: SimFinalizer>(
    seed: u64,
    label: &str,
) -> PrivateCheckpointOutcome {
    use std::collections::VecDeque;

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

    let deliver_fifo =
        |sim: &mut Sim<F>, delay_y_to_x: bool, y_to_x_q: &mut VecDeque<InFlight<F>>| {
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
                    let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
                    sim.process_outputs(pkt.to, out);
                }
            }
        };

    // Establish initial common finalized block at v = 1 (Z1's first slot).
    let round1 = Round::new(sim.epoch, View::new(1));
    let p1 = sim.next_digest();
    let c1 = Candidate::new(round1, View::zero(), sim.genesis.id(), p1);
    sim.known_candidates.insert(c1.id(), c1.clone());
    let mut y_to_x_q: VecDeque<InFlight<F>> = VecDeque::new();
    for &idx in &honest {
        let out = sim.nodes[idx].state.vote(z1, Vote::Notarize(c1.clone()));
        sim.process_outputs(idx, out);
    }
    for _ in 0..50 {
        deliver_fifo(&mut sim, false, &mut y_to_x_q);
        for &idx in &honest {
            if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                && sim.has_ancestry_for_app(idx, &cid)
            {
                sim.nodes[idx].pending_verify = None;
                let out = sim.nodes[idx].state.verified(vv, cid, true);
                sim.process_outputs(idx, out);
            }
            if let Some(r) = sim.nodes[idx].pending_certify.remove(&(View::new(1), p1)) {
                let out = sim.nodes[idx].state.certified(r, p1, true);
                sim.process_outputs(idx, out);
            }
        }
    }
    for &idx in &honest {
        assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
        assert_eq!(sim.nodes[idx].state.current_view(), View::new(2));
    }
    assert_signed_icert(&sim, &honest, &format!("{label} seed={seed} v1"));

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
                    panic!("seed={seed} v={v}: honest leader {leader_idx} missing pending_propose")
                });
            assert_eq!(ctx.round.view(), v);
            let payload = sim.next_digest();
            let prop_out = sim.nodes[leader_idx].state.proposed(v, Some(payload));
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
                    if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                        && vv == v
                        && sim.has_ancestry_for_app(idx, &cid)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(vv, cid, true);
                        sim.process_outputs(idx, out);
                    }
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, c_v.payload)) {
                        let out = sim.nodes[idx].state.certified(r, c_v.payload, true);
                        sim.process_outputs(idx, out);
                    }
                }
                // X also verifies if it is in v (e.g. follower on B/C when it has ancestry).
                if let Some((vv, cid, _)) = sim.nodes[x_idx].pending_verify
                    && vv == v
                    && sim.has_ancestry_for_app(x_idx, &cid)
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

            // Steer Y onto rival e_rival BEFORE H's grade-3 traffic for e_cand reaches Y.
            let out_y = sim.nodes[y_idx]
                .state
                .vote(f_leader, Vote::Notarize(e_rival.clone()));
            sim.process_outputs(y_idx, out_y);
            if let Some((vv, cid, _)) = sim.nodes[y_idx].pending_verify
                && vv == v
                && cid == e_rival.id()
                && sim.has_ancestry_for_app(y_idx, &cid)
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
                    if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                        && vv == v
                        && sim.has_ancestry_for_app(idx, &cid)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(vv, cid, true);
                        sim.process_outputs(idx, out);
                    }
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, e_cand.payload)) {
                        let out = sim.nodes[idx].state.certified(r, e_cand.payload, true);
                        sim.process_outputs(idx, out);
                    }
                }
            }

            // Both faulty Finalize(e_cand) go ONLY to X -> X decides e_cand and prunes segment.
            for fz in [z1, z2] {
                let sig = F::finalize_sig(&sim.nodes[fz.get() as usize].scheme, &e_cand, true);
                let o = sim.nodes[x_idx]
                    .state
                    .vote(fz, Vote::Finalize(e_cand.clone(), sig));
                sim.process_outputs(x_idx, o);
            }
            deliver_fifo(&mut sim, true, &mut y_to_x_q);
            assert_eq!(sim.nodes[x_idx].state.highest_finalized(), &e_cand);
            assert_signed_icert(
                &sim,
                &honest,
                &format!("{label} seed={seed} v{view_num} x-decided"),
            );

            // Let X certify e_cand so floor R7 also fires at X.
            let out_xc = sim.nodes[x_idx]
                .state
                .certified(round, e_cand.payload, true);
            sim.process_outputs(x_idx, out_xc);
            deliver_fifo(&mut sim, true, &mut y_to_x_q);

            // Now deliver Y's delayed FIFO queue to X (after X already pruned the segment).
            while let Some(pkt) = y_to_x_q.pop_front() {
                let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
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
        assert_signed_icert(&sim, &honest, &format!("{label} seed={seed} v{view_num}"));
    }

    // Under signed-finalize, run two extra periodic ticks so any holder's final certificate
    // hands over within 2 T_s + 2 Delta.
    if F::TRANSFER.finalizations() {
        for _ in 0..2 {
            for &idx in &honest {
                let out = sim.nodes[idx].state.summary_tick();
                sim.process_outputs(idx, out);
            }
            deliver_fifo(&mut sim, false, &mut y_to_x_q);
        }
    }

    sim.check_invariants();
    assert_signed_icert(&sim, &honest, &format!("{label} seed={seed} end"));

    let named = [
        ("X(A)", x_idx),
        ("Y(B)", y_idx),
        ("C", c_idx),
        ("D", d_idx),
        ("E", e_idx),
    ];
    let mut nodes = Vec::new();
    let mut summary_parts = Vec::new();
    for &(name, idx) in &named {
        let floor_v = sim.nodes[idx].state.highest_finalized().view().get();
        let finals_above: Vec<u64> = sim.nodes[idx]
            .finalized
            .keys()
            .map(|v| v.get())
            .filter(|&v| v > 1)
            .collect();
        let certs_above: Vec<u64> = sim.nodes[idx]
            .reported_certs
            .iter()
            .map(|v| v.get())
            .filter(|&v| v > 1)
            .collect();
        summary_parts.push(format!(
            "{name}=floor:v{floor_v}(fin>1:{finals_above:?},certs>1:{certs_above:?})"
        ));
        nodes.push((name, floor_v, finals_above, certs_above));
    }
    PrivateCheckpointOutcome {
        nodes,
        summary: summary_parts.join(", "),
    }
}

/// Exercises n = 7 (Q = 5, W = 3) over FIFO links with cyclic leaders Z1, A, B, C, Z2, D, E
/// (Z1, Z2 faulty). Honest node A receives selective faulty Finalize votes at each faulty
/// checkpoint (Z2, Z1), deciding and pruning the segment's honest views before honest node B's
/// delayed FIFO packets arrive at A. B is steered onto a rival candidate in each faulty checkpoint
/// so B cannot finalize it. Every honest node must still reach common finality via A's Finalized
/// statements combined with peers' Finalize votes.
#[test]
fn sim_n7_fixed_laggard_private_checkpoints_reach_common_finality() {
    for seed in 0..3u64 {
        let out = run_fixed_laggard_private_checkpoints::<Unsigned>(seed, "fixed-laggard");
        eprintln!("fixed-laggard seed={seed}: {}", out.summary);
        for &(name, _, ref finals_above, _) in &out.nodes {
            assert!(
                finals_above.len() >= 2,
                "fixed-laggard seed={seed}: honest node {name} finalized only {} new blocks above v1 ({})",
                finals_above.len(),
                out.summary
            );
        }
    }
}

/// Exercises certificate hand-over on the fixed-laggard private-checkpoint schedule
/// (n = 7, Q = 5, W = 3) in the signed-finalize variant. Even though faulty Finalize votes go
/// only to honest node A, periodic Have advertisements and unicast Finalization hand-over must
/// deliver verified certificates covering every final block to all 5 honest nodes, with each
/// honest node's floor at or above its highest reported certificate.
#[test]
fn sim_signed_n7_fixed_laggard_private_checkpoints_reach_common_certified_finality() {
    for seed in 0..3u64 {
        let out = run_fixed_laggard_private_checkpoints::<SignedEd>(seed, "signed-fixed-laggard");
        eprintln!("signed-fixed-laggard seed={seed}: {}", out.summary);
        let max_final = out
            .nodes
            .iter()
            .map(|(_, floor_v, _, _)| *floor_v)
            .max()
            .unwrap_or(0);
        assert!(
            max_final > 1,
            "signed-fixed-laggard seed={seed}: expected at least one final block above v1 ({})",
            out.summary
        );
        for &(name, floor_v, _, ref certs_above) in &out.nodes {
            let max_cert = certs_above.iter().copied().max().unwrap_or(0);
            assert!(
                max_cert >= max_final,
                "signed-fixed-laggard seed={seed}: honest node {name} reported max cert v{max_cert} < max final v{max_final} ({})",
                out.summary
            );
            assert!(
                floor_v >= max_cert,
                "signed-fixed-laggard seed={seed}: honest node {name} floor v{floor_v} < reported cert v{max_cert} ({})",
                out.summary
            );
        }
    }
}

fn run_alternating_private_checkpoints<F: SimFinalizer>(
    seed: u64,
    label: &str,
) -> PrivateCheckpointOutcome {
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
                let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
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
            let cand = Candidate::new(round, last_block.view(), last_block.id(), sim.next_digest());
            sim.known_candidates.insert(cand.id(), cand.clone());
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
                    panic!("seed={seed} v={v}: honest leader {leader_idx} missing pending_propose")
                });
            assert_eq!(ctx.round.view(), v);
            let payload = sim.next_digest();
            let prop_out = sim.nodes[leader_idx].state.proposed(v, Some(payload));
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
                if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                    && vv == v
                    && sim.has_ancestry_for_app(idx, &cid)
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
                    let out = sim.nodes[idx].state.certified(r, payload, true);
                    sim.process_outputs(idx, out);
                }
            }
            deliver_all_fifo(&mut sim);
            // Selective faulty Finalize votes: X's slot -> A only, Y's slot -> D only.
            if leader_idx == x_idx {
                for fz in [x_part, y_part] {
                    let sig = F::finalize_sig(&sim.nodes[fz.get() as usize].scheme, &c_v, true);
                    let out = sim.nodes[a_idx]
                        .state
                        .vote(fz, Vote::Finalize(c_v.clone(), sig));
                    sim.process_outputs(a_idx, out);
                }
                deliver_all_fifo(&mut sim);
            } else if leader_idx == y_idx {
                for fz in [x_part, y_part] {
                    let sig = F::finalize_sig(&sim.nodes[fz.get() as usize].scheme, &c_v, true);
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
        assert_signed_icert(&sim, &honest, &format!("{label} seed={seed} v{view_num}"));
        last_block = c_v;
    }

    // Under signed-finalize, run two extra periodic ticks so any holder's final certificate
    // hands over within 2 T_s + 2 Delta.
    if F::TRANSFER.finalizations() {
        for _ in 0..2 {
            for &idx in &honest {
                let out = sim.nodes[idx].state.summary_tick();
                sim.process_outputs(idx, out);
            }
            deliver_all_fifo(&mut sim);
        }
    }

    sim.check_invariants();
    assert_signed_icert(&sim, &honest, &format!("{label} seed={seed} end"));

    let named = [
        ("A", a_idx),
        ("B", b_idx),
        ("C", c_idx),
        ("D", d_idx),
        ("E", e_idx),
    ];
    let mut nodes = Vec::new();
    let mut summary_parts = Vec::new();
    for &(name, idx) in &named {
        let floor_v = sim.nodes[idx].state.highest_finalized().view().get();
        let finals: Vec<u64> = sim.nodes[idx].finalized.keys().map(|v| v.get()).collect();
        let certs: Vec<u64> = sim.nodes[idx]
            .reported_certs
            .iter()
            .map(|v| v.get())
            .collect();
        summary_parts.push(format!(
            "{name}=floor:v{floor_v}(fin:{finals:?},certs:{certs:?})"
        ));
        nodes.push((name, floor_v, finals, certs));
    }
    PrivateCheckpointOutcome {
        nodes,
        summary: summary_parts.join(", "),
    }
}

/// Exercises n = 7 (Q = 5, W = 3) over FIFO links with cyclic leaders X, A, B, C, Y, D, E
/// (X, Y faulty). B, C, E certify quickly (20ms), while A and D certify slowly (150ms > 140ms
/// rotation) except at their own target checkpoints (X -> A, Y -> D). Faulty Finalize votes go
/// only to A at X's slots and only to D at Y's slots, pruning older views before slow certify
/// finishes. B, C, E must still reach common finality by combining their Finalize votes with
/// A's and D's Finalized statements.
#[test]
fn sim_n7_alternating_private_checkpoints_reach_common_finality() {
    for seed in 0..3u64 {
        let out = run_alternating_private_checkpoints::<Unsigned>(seed, "alternating-checkpoints");
        eprintln!("alternating-checkpoints seed={seed}: {}", out.summary);
        for &(name, _, ref finals, _) in &out.nodes {
            assert!(
                finals.len() >= 2,
                "alternating-checkpoints seed={seed}: honest node {name} finalized only {} new blocks above genesis ({})",
                finals.len(),
                out.summary
            );
        }
    }
}

/// Exercises certificate hand-over on the alternating private-checkpoint schedule
/// (n = 7, Q = 5, W = 3) in the signed-finalize variant. Faulty Finalize votes go only to A at
/// X's slots and only to D at Y's slots, yet periodic Have advertisements and unicast Finalization
/// hand-over must deliver verified certificates covering every final block to all 5 honest nodes,
/// with each honest node's floor at or above its highest reported certificate.
#[test]
fn sim_signed_n7_alternating_private_checkpoints_reach_common_certified_finality() {
    for seed in 0..3u64 {
        let out =
            run_alternating_private_checkpoints::<SignedEd>(seed, "signed-alternating-checkpoints");
        eprintln!(
            "signed-alternating-checkpoints seed={seed}: {}",
            out.summary
        );
        let max_final = out
            .nodes
            .iter()
            .map(|(_, floor_v, _, _)| *floor_v)
            .max()
            .unwrap_or(0);
        assert!(
            max_final > 0,
            "signed-alternating-checkpoints seed={seed}: expected at least one final block above genesis ({})",
            out.summary
        );
        for &(name, floor_v, _, ref certs) in &out.nodes {
            let max_cert = certs.iter().copied().max().unwrap_or(0);
            assert!(
                max_cert >= max_final,
                "signed-alternating-checkpoints seed={seed}: honest node {name} reported max cert v{max_cert} < max final v{max_final} ({})",
                out.summary
            );
            assert!(
                floor_v >= max_cert,
                "signed-alternating-checkpoints seed={seed}: honest node {name} floor v{floor_v} < reported cert v{max_cert} ({})",
                out.summary
            );
        }
    }
}

struct JumpedPeerOutcome {
    d_id: u32,
    a_cv: View,
    a_journaled_nullify_v2: bool,
    a_journaled_finalize_c2: bool,
    a_finalize_c2_sig_valid: bool,
    a_journaled_notarized_c2_signers: Option<Vec<u32>>,
    any_honest_finalized_2_to_4: bool,
    honest_finals_above_v5: Vec<(&'static str, u64, Vec<u64>)>,
    honest_certs_above_v5: Vec<(&'static str, Vec<u64>)>,
    trace: String,
}

/// Runs an n = 7 (Q = 5, W = 3) schedule with honest A, B, C, D, E and faulty X, Y where D
/// receives Q Finalize votes for view 5 before any vote of views 2..4 arrives, prunes below
/// view 5, and never sends Notarized for c2, c3, or c4. X and Y send nothing to A and withhold
/// Finalize from everyone after view 5. D's Finalized(y5) statement counts in N(c2..c4) at A in
/// both variants so A latches Record::Notarized(c2), certifies c2, casts Finalize(c2), leaves
/// view 2 without Nullify(2), and rejoins the other honest nodes above view 5.
fn run_jumped_peer_skipped_views<F: SimFinalizer>(
    seed: u64,
    ancestry_gated_certify: bool,
    xy_advance_after_v5: bool,
) -> JumpedPeerOutcome {
    let mut sim = Sim::<F>::new(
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

    let deliver_all = |sim: &mut Sim<F>, hold_d_inbound: bool, d_delayed: &mut Vec<InFlight<F>>| {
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
                let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
                sim.process_outputs(pkt.to, out);
            }
        }
    };

    // Answers ready app calls. Pending certifies are stored in a BTreeMap keyed by (View, Digest),
    // so iterating ready keys answers certify requests in ascending view order (c2 before y5).
    let answer_app = |sim: &mut Sim<F>,
                      nodes: &[usize],
                      gated_certify: bool,
                      max_propose_view: Option<View>|
     -> bool {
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
                let out = sim.nodes[idx]
                    .state
                    .proposed(ctx.round.view(), Some(payload));
                sim.process_outputs(idx, out);
                did = true;
            }
            if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                && sim.has_ancestry_for_app(idx, &cid)
            {
                sim.nodes[idx].pending_verify = None;
                let out = sim.nodes[idx].state.verified(vv, cid, true);
                sim.process_outputs(idx, out);
                did = true;
            }
            let ready_certs: Vec<(View, Sha256Digest)> = sim.nodes[idx]
                .pending_certify
                .iter()
                .filter(|&(&(_, payload), &round)| {
                    !gated_certify || sim.can_certify_payload(idx, round, payload)
                })
                .map(|(&k, _)| k)
                .collect();
            for key in ready_certs {
                if let Some(r) = sim.nodes[idx].pending_certify.remove(&key) {
                    let out = sim.nodes[idx].state.certified(r, key.1, true);
                    sim.process_outputs(idx, out);
                    did = true;
                }
            }
        }
        did
    };

    let mut d_delayed: Vec<InFlight<F>> = Vec::new();

    // Phase 1: View 1 (leader A) establishes common finalized block c1 across all 5 honest nodes.
    for _ in 0..50 {
        deliver_all(&mut sim, false, &mut d_delayed);
        let did = answer_app(&mut sim, &honest, true, Some(View::new(1)));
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
        let prop_out = sim.nodes[leader_idx].state.proposed(v, Some(payload));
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
            let did = answer_app(&mut sim, &[a_idx, b_idx, c_idx, e_idx], true, None);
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
                    .iter()
                    .any(|vote| matches!(vote, Vote::Finalize(c, _) if *c == c_v))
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
        let did = answer_app(&mut sim, &[b_idx, c_idx, e_idx], true, None);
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
                .iter()
                .any(|vote| matches!(vote, Vote::Finalize(c, _) if *c == y5))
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
        let sig = F::finalize_sig(&sim.nodes[sender.get() as usize].scheme, &y5, true);
        let out = sim.nodes[d_idx]
            .state
            .vote(sender, Vote::Finalize(y5.clone(), sig));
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
        let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
        sim.process_outputs(pkt.to, out);
    }
    deliver_all(&mut sim, false, &mut d_delayed);
    // Under signed-finalize, deliver B, C, D, E summaries (including D's Finalized(y5) statement)
    // to A before A emits its own Have so A processes D's statement on views 2..4 prior to any
    // certificate hand-over. Under pure unsigned, tick all honest nodes including A.
    let summary_senders: &[usize] = if F::TRANSFER.finalizations() {
        &[b_idx, c_idx, d_idx, e_idx]
    } else {
        &honest
    };
    for &idx in summary_senders {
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

    // Check A's exact state right after view 5 settles (before answering A's pending_certify(y5)).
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
    let a_post_v5_can_certify_y5 = sim.can_certify_payload(a_idx, round5, y5.payload);

    // Phase 4: Post-view-5 suffix (views 6..=11).
    // X and Y withhold Finalize from everyone and send nothing to A, ever. They also do not
    // send Nullify so we observe natural view progression (including any stall at A's leader slot).
    let settle =
        |sim: &mut Sim<F>, d_delayed: &mut Vec<InFlight<F>>, max_propose_view: Option<View>| {
            for _ in 0..80 {
                deliver_all(sim, false, d_delayed);
                let did = answer_app(sim, &honest, ancestry_gated_certify, max_propose_view);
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
                let did = answer_app(sim, &honest, ancestry_gated_certify, max_propose_view);
                deliver_all(sim, false, d_delayed);
                if !did && sim.pool.is_empty() {
                    break;
                }
            }
        };

    // First settle without proposing or firing timeouts so any ready certify runs in ascending
    // view order before view 6 begins or t_a fires.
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
                    sim.fire_timeout(idx, TimeoutReason::Advance);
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
                sim.fire_timeout(idx, TimeoutReason::Advance);
            }
            settle(&mut sim, &mut d_delayed, max_v);
        }
    }

    sim.check_invariants();
    assert_signed_icert(&sim, &honest, &format!("jumped-peer seed={seed}"));

    let a_cv = sim.nodes[a_idx].state.current_view();
    let a_journaled_nullify_v2 = sim.nodes[a_idx]
        .journal
        .iter()
        .any(|r| matches!(r, Record::Vote(Vote::Nullify(round)) if round.view() == View::new(2)));
    let a_finalize_c2_sig = sim.nodes[a_idx].journal.iter().find_map(|r| match r {
        Record::Vote(Vote::Finalize(c, sig)) if *c == c2 => Some(sig.clone()),
        _ => None,
    });
    let a_journaled_finalize_c2 = a_finalize_c2_sig.is_some();
    let a_finalize_c2_sig_valid = a_finalize_c2_sig.as_ref().is_some_and(|sig| {
        sim.verifier
            .finalizer()
            .verify(Participant::from_usize(a_idx), &c2.id(), sig)
    });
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
    let any_honest_finalized_2_to_4 = honest.iter().any(|&idx| {
        sim.nodes[idx]
            .finalized
            .keys()
            .any(|v| (2..=4).contains(&v.get()))
    });
    let honest_certs_above_v5: Vec<(&'static str, Vec<u64>)> = named_honest
        .iter()
        .map(|&(name, idx)| {
            let certs: Vec<u64> = sim.nodes[idx]
                .journal
                .iter()
                .filter_map(|r| match r {
                    Record::Finalized { candidate, signers }
                        if candidate.view().get() > 5 && signers.is_finalization() =>
                    {
                        Some(candidate.view().get())
                    }
                    _ => None,
                })
                .collect();
            (name, certs)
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
        "seed={seed} gated={ancestry_gated_certify} xy_adv={xy_advance_after_v5} {role_ids}: \
         post_v5_not={a_post_v5_notarized:?} post_v5_can_certify_y5={a_post_v5_can_certify_y5}, \
         any_fin_2_4={any_honest_finalized_2_to_4}, A_cv={}, A_nullify2={a_journaled_nullify_v2}, \
         A_fin_c2={a_journaled_finalize_c2}(valid={a_finalize_c2_sig_valid}), \
         A_not_c2_signers={a_journaled_notarized_c2_signers:?}, A_fin_y5={a_journaled_finalize_y5}, \
         A_notarized={a_notarized_views:?}, A_own_fin={a_own_finalize_views:?}, \
         cvs=[{}], finals=[{}], certs>5={honest_certs_above_v5:?}",
        a_cv.get(),
        cvs.join(","),
        finals_str.join(", ")
    );

    JumpedPeerOutcome {
        d_id: d_idx as u32,
        a_cv,
        a_journaled_nullify_v2,
        a_journaled_finalize_c2,
        a_finalize_c2_sig_valid,
        a_journaled_notarized_c2_signers,
        any_honest_finalized_2_to_4,
        honest_finals_above_v5,
        honest_certs_above_v5,
        trace,
    }
}

fn assert_jumped_peer_skipped_views(
    label: &str,
    ancestry_gated_certify: bool,
    xy_advance_after_v5: bool,
) {
    for seed in 0..3u64 {
        let out = run_jumped_peer_skipped_views::<Unsigned>(
            seed,
            ancestry_gated_certify,
            xy_advance_after_v5,
        );
        let a1_ok = out.a_cv.get() > 5 && !out.a_journaled_nullify_v2;
        let a2_ok = out.a_journaled_finalize_c2;
        let a2b_ok = out
            .a_journaled_notarized_c2_signers
            .as_ref()
            .is_some_and(|s| s.contains(&out.d_id));
        let a3_ok = out
            .honest_finals_above_v5
            .iter()
            .all(|(_, _, above)| !above.is_empty());
        eprintln!(
            "{label} seed={seed}: (1)={a1_ok} (2)={a2_ok} (2b)={a2b_ok} (3)={a3_ok} | {}",
            out.trace
        );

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

fn assert_signed_jumped_peer_skipped_views(
    label: &str,
    ancestry_gated_certify: bool,
    xy_advance_after_v5: bool,
) {
    for seed in 0..3u64 {
        let out = run_jumped_peer_skipped_views::<SignedEd>(
            seed,
            ancestry_gated_certify,
            xy_advance_after_v5,
        );
        let a1_ok = out.a_cv.get() > 5 && !out.a_journaled_nullify_v2;
        let a2_ok = out.a_journaled_finalize_c2 && out.a_finalize_c2_sig_valid;
        let a2b_ok = out
            .a_journaled_notarized_c2_signers
            .as_ref()
            .is_some_and(|s| s.contains(&out.d_id));
        let a3_ok = out
            .honest_certs_above_v5
            .iter()
            .all(|(_, certs)| !certs.is_empty());
        eprintln!(
            "{label} seed={seed}: (1)={a1_ok} (2)={a2_ok} (2b)={a2b_ok} (3-certs)={a3_ok} fin_2_4={} | {}",
            out.any_honest_finalized_2_to_4, out.trace
        );

        assert!(
            a1_ok,
            "{label}: expected A's current view to advance past 5 without journaling Nullify(2) ({})",
            out.trace
        );
        assert!(
            a2_ok,
            "{label}: expected A to journal a validly signed own Finalize(c2) ({})",
            out.trace
        );
        assert!(
            a2b_ok,
            "{label}: expected A to journal Record::Notarized for c2 with D ({}) in its receipt ({})",
            out.d_id, out.trace
        );
        assert!(
            !out.any_honest_finalized_2_to_4,
            "{label}: under Signed, views 2..4 hold only 4 signatures + D's statement and must not finalize ({})",
            out.trace
        );
        for &(name, ref certs) in &out.honest_certs_above_v5 {
            assert!(
                !certs.is_empty(),
                "{label}: expected honest node {name} to assemble a verified Finalization certificate above view 5 once A rejoins ({})",
                out.trace
            );
        }
    }
}

/// Exercises n = 7 (Q = 5, W = 3) with ancestry-gated certify when peer D decides view 5 before
/// views 2..4 arrive and faulty X, Y keep sending Notarize and Notarized (no Finalize or Nullify)
/// after view 5. D's Finalized(y5) statement must notarize c2..c4 at A so every honest node
/// finalizes above view 5.
#[test]
fn sim_n7_jumped_peer_statement_notarizes_skipped_views_ancestry_certify_faulty_advance() {
    assert_jumped_peer_skipped_views("jumped_ancestry_faulty_advance", true, true);
}

/// Exercises n = 7 (Q = 5, W = 3) with ancestry-gated certify when peer D decides view 5 before
/// views 2..4 arrive and faulty X, Y go silent after view 5. D's Finalized(y5) statement must
/// notarize c2..c4 at A so every honest node finalizes above view 5.
#[test]
fn sim_n7_jumped_peer_statement_notarizes_skipped_views_ancestry_certify_faulty_silent() {
    assert_jumped_peer_skipped_views("jumped_ancestry_faulty_silent", true, false);
}

/// Exercises n = 7 (Q = 5, W = 3) with direct certify when peer D decides view 5 before views
/// 2..4 arrive and faulty X, Y keep sending Notarize and Notarized (no Finalize or Nullify)
/// after view 5. D's Finalized(y5) statement must still notarize c2 at A and let A cast
/// Finalize(c2) when certify answers in ascending view order.
#[test]
fn sim_n7_jumped_peer_statement_notarizes_skipped_views_direct_certify_faulty_advance() {
    assert_jumped_peer_skipped_views("jumped_direct_faulty_advance", false, true);
}

/// Exercises n = 7 (Q = 5, W = 3) with direct certify when peer D decides view 5 before views
/// 2..4 arrive and faulty X, Y go silent after view 5. D's Finalized(y5) statement must still
/// notarize c2 at A and let A cast Finalize(c2) when certify answers in ascending view order.
#[test]
fn sim_n7_jumped_peer_statement_notarizes_skipped_views_direct_certify_faulty_silent() {
    assert_jumped_peer_skipped_views("jumped_direct_faulty_silent", false, false);
}

/// Exercises n = 19 (Q = 13, W = 7, f = 6) with lagging honest node A stuck in cv = 2 while
/// 11 fast honest peers plus 6 faulty peers advance views 2..=18. Only W - 1 = 6 fast peers'
/// votes for view 3 reach A so view 3's linking tuple is held purely in volatile future-view
/// slots. Jumped honest peer D decides view 18 before views 2..=17 arrive, prunes below 18,
/// leads and decides view 19 (17 views above A's cv = 2), and advertises Finalized(y19).
/// With K = max(16, 19) = 19, view 19's votes do not evict view 3 at A, so D's statement walks
/// y19 -> c18 -> ... -> c3 -> c2 and A journals Record::Notarized(c2) listing D in its receipt.
fn run_sim_n19_jumped_peer_statement_links_17_views_above_cv<F: SimFinalizer>() {
    for seed in 0..3u64 {
        let mut sim = Sim::<F>::new(
            280_000 + seed,
            19,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        // Cyclic leader rotation for views 1..=19:
        //   v1 (cycle[0])          = A (honest lagging node, establishes common c1, all enter cv = 2)
        //   v2..=12 (cycle[1..12]) = 11 fast honest nodes
        //   v13..=18 (cycle[12..18]) = 6 faulty nodes
        //   v19 (cycle[18])        = D (honest jumped node, decides c18, proposes and decides y19)
        let cycle: Vec<usize> = (1..=19)
            .map(|v| sim.nodes[0].state.leader(View::new(v)).get() as usize)
            .collect();
        let a_idx = cycle[0];
        let fast_honest: Vec<usize> = cycle[1..12].to_vec();
        let faulty_indices: Vec<usize> = cycle[12..18].to_vec();
        let d_idx = cycle[18];
        for &f_idx in &faulty_indices {
            sim.nodes[f_idx].online = false;
        }
        let faulty_parts: Vec<Participant> = faulty_indices
            .iter()
            .map(|&i| Participant::from_usize(i))
            .collect();
        let mut honest = vec![a_idx];
        honest.extend_from_slice(&fast_honest);
        honest.push(d_idx);
        let mut fast_and_a = vec![a_idx];
        fast_and_a.extend_from_slice(&fast_honest);
        // First 6 (= W - 1) fast peers whose view-3 votes reach A. The other 5 drop view-3 packets to A.
        let v3_to_a_senders: BTreeSet<Participant> = fast_honest[..6]
            .iter()
            .map(|&i| Participant::from_usize(i))
            .collect();

        let deliver_all = |sim: &mut Sim<F>,
                           hold_d_inbound: bool,
                           drop_v3_excess_to_a: bool,
                           d_delayed: &mut Vec<InFlight<F>>| {
            let mut rounds = 0usize;
            while !sim.pool.is_empty() && rounds < 4000 {
                rounds += 1;
                let batch = std::mem::take(&mut sim.pool);
                for pkt in batch {
                    if faulty_indices.contains(&pkt.to) {
                        continue;
                    }
                    if hold_d_inbound && pkt.to == d_idx {
                        d_delayed.push(pkt);
                        continue;
                    }
                    if drop_v3_excess_to_a
                        && pkt.to == a_idx
                        && !v3_to_a_senders.contains(&pkt.from)
                    {
                        let stmt_is_v3 = |s: &Statement<Sha256Digest, F::Signature>| match s {
                            Statement::Notarize(c)
                            | Statement::Echo(c)
                            | Statement::Notarized(c)
                            | Statement::Finalize(c, _)
                            | Statement::Finalized(c) => c.view() == View::new(3),
                            Statement::Nullify(r) | Statement::Nullified(r) => {
                                r.view() == View::new(3)
                            }
                            Statement::NullifiedBitmap(_) => false,
                        };
                        let is_v3 = match &pkt.msg {
                            WireMsg::Single(stmt) => stmt_is_v3(stmt),
                            WireMsg::Batch(b) => b.statements().iter().any(stmt_is_v3),
                            WireMsg::Have(_) | WireMsg::Finalization(_) => false,
                        };
                        if is_v3 {
                            continue;
                        }
                    }
                    let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
                    sim.process_outputs(pkt.to, out);
                }
            }
        };

        let answer_app = |sim: &mut Sim<F>,
                          nodes: &[usize],
                          max_propose_view: Option<View>|
         -> bool {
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
                    let out = sim.nodes[idx]
                        .state
                        .proposed(ctx.round.view(), Some(payload));
                    sim.process_outputs(idx, out);
                    did = true;
                }
                if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                    && sim.has_ancestry_for_app(idx, &cid)
                {
                    sim.nodes[idx].pending_verify = None;
                    let out = sim.nodes[idx].state.verified(vv, cid, true);
                    sim.process_outputs(idx, out);
                    did = true;
                }
                let ready_certs: Vec<(View, Sha256Digest)> = sim.nodes[idx]
                    .pending_certify
                    .iter()
                    .filter(|&(&(_, payload), &round)| sim.can_certify_payload(idx, round, payload))
                    .map(|(&k, _)| k)
                    .collect();
                for key in ready_certs {
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&key) {
                        let out = sim.nodes[idx].state.certified(r, key.1, true);
                        sim.process_outputs(idx, out);
                        did = true;
                    }
                }
            }
            did
        };

        let mut d_delayed: Vec<InFlight<F>> = Vec::new();

        // Phase 1: View 1 (leader A) establishes common finalized block c1 across all 13 honest nodes.
        for _ in 0..50 {
            deliver_all(&mut sim, false, false, &mut d_delayed);
            let did = answer_app(&mut sim, &honest, Some(View::new(1)));
            deliver_all(&mut sim, false, false, &mut d_delayed);
            if !did && sim.pool.is_empty() {
                break;
            }
        }
        let c1 = sim.nodes[a_idx].state.highest_finalized().clone();
        assert_eq!(c1.view(), View::new(1));
        for &idx in &honest {
            assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
            assert_eq!(sim.nodes[idx].state.current_view(), View::new(2));
        }

        // Phase 2: Views 2..=18 (11 fast honest leaders then 6 faulty leaders).
        // Fast honest (11) + faulty (6) advance through c2..c18 while D's inbound is held,
        // faulty send nothing to A, and only 6 (< W = 7) fast peers' view-3 votes reach A.
        let mut last_block = c1.clone();
        let mut c2_opt = None;
        for view_num in 2..=18u64 {
            let v = View::new(view_num);
            let round = Round::new(sim.epoch, v);
            let leader_idx = sim.nodes[a_idx].state.leader(v).get() as usize;

            let c_v = if fast_honest.contains(&leader_idx) {
                let ctx = sim.nodes[leader_idx]
                    .pending_propose
                    .take()
                    .expect("fast honest leader must have pending_propose");
                assert_eq!(ctx.round.view(), v);
                let payload = sim.next_digest();
                let prop_out = sim.nodes[leader_idx].state.proposed(v, Some(payload));
                let cand = prop_out
                    .iter()
                    .find_map(|o| match o {
                        Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                        _ => None,
                    })
                    .expect("fast honest leader must broadcast Notarize");
                sim.process_outputs(leader_idx, prop_out);
                cand
            } else {
                assert!(faulty_indices.contains(&leader_idx));
                let cand =
                    Candidate::new(round, last_block.view(), last_block.id(), sim.next_digest());
                sim.known_candidates.insert(cand.id(), cand.clone());
                cand
            };

            deliver_all(&mut sim, true, true, &mut d_delayed);
            for &target in &fast_honest {
                for &fz in &faulty_parts {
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
                deliver_all(&mut sim, true, true, &mut d_delayed);
                let did = answer_app(&mut sim, &fast_and_a, None);
                deliver_all(&mut sim, true, true, &mut d_delayed);
                if !did && sim.pool.is_empty() {
                    break;
                }
            }
            for &idx in &fast_honest {
                assert_eq!(sim.nodes[idx].state.current_view(), View::new(view_num + 1));
                assert_eq!(sim.nodes[idx].state.highest_finalized(), &c1);
            }
            assert_eq!(sim.nodes[a_idx].state.current_view(), View::new(2));
            if view_num == 2 {
                c2_opt = Some(c_v.clone());
            }
            last_block = c_v;
        }
        let c2 = c2_opt.expect("c2 must be constructed");
        let c18 = last_block;

        // Confirm A cast own Notarized(c2) (N(c2) = 12 < Q = 13) and has NO own vote in view 3.
        assert!(
            sim.nodes[a_idx]
                .state
                .own_votes(View::new(2))
                .contains(&Vote::Notarized(c2.clone()))
        );
        assert!(
            sim.nodes[a_idx].state.own_votes(View::new(3)).is_empty(),
            "A must hold view 3 purely via volatile future-view votes from W - 1 = 6 peers"
        );
        assert!(!sim.nodes[a_idx].state.is_notarized(View::new(2), &c2.id()));

        // Phase 3: Reordered inbound at D: 13 Finalize(c18) votes (11 fast honest + 2 faulty)
        // arrive at D before views 2..=17, so D decides c18, prunes below 18, and enters cv = 19.
        assert_eq!(sim.nodes[d_idx].state.current_view(), View::new(2));
        for &idx in &fast_honest {
            let sig = F::finalize_sig(&sim.all_schemes[idx], &c18, true);
            let out = sim.nodes[d_idx].state.vote(
                Participant::from_usize(idx),
                Vote::Finalize(c18.clone(), sig),
            );
            sim.process_outputs(d_idx, out);
        }
        for &fz in &faulty_parts[..2] {
            let sig = F::finalize_sig(&sim.all_schemes[fz.get() as usize], &c18, true);
            let out = sim.nodes[d_idx]
                .state
                .vote(fz, Vote::Finalize(c18.clone(), sig));
            sim.process_outputs(d_idx, out);
        }
        assert_eq!(sim.nodes[d_idx].state.highest_finalized(), &c18);
        assert_eq!(sim.nodes[d_idx].state.current_view(), View::new(19));

        // D is the honest leader of view 19 (17 views above A's cv = 2). D proposes y19 on c18,
        // then fast honest + D + faulty advance view 19 and D decides y19 before emitting a summary.
        let ctx19 = sim.nodes[d_idx]
            .pending_propose
            .take()
            .expect("D must have pending_propose as leader of view 19");
        assert_eq!(ctx19.round.view(), View::new(19));
        let p19 = sim.next_digest();
        let prop19 = sim.nodes[d_idx].state.proposed(View::new(19), Some(p19));
        let y19 = prop19
            .iter()
            .find_map(|o| match o {
                Output::Broadcast(Vote::Notarize(c)) => Some(c.clone()),
                _ => None,
            })
            .expect("D must broadcast Notarize(y19)");
        assert_eq!(y19.parent_id, c18.id());
        sim.process_outputs(d_idx, prop19);
        deliver_all(&mut sim, false, true, &mut d_delayed);

        let mut fast_and_d = fast_honest.clone();
        fast_and_d.push(d_idx);
        for &target in &fast_and_d {
            for &fz in &faulty_parts {
                let o1 = sim.nodes[target]
                    .state
                    .vote(fz, Vote::Notarize(y19.clone()));
                sim.process_outputs(target, o1);
                let o2 = sim.nodes[target]
                    .state
                    .vote(fz, Vote::Notarized(y19.clone()));
                sim.process_outputs(target, o2);
            }
        }
        for _ in 0..50 {
            deliver_all(&mut sim, false, true, &mut d_delayed);
            let did = answer_app(&mut sim, &fast_and_d, None);
            deliver_all(&mut sim, false, true, &mut d_delayed);
            if !did && sim.pool.is_empty() {
                break;
            }
        }
        // One faulty Finalize(y19) to D only -> D decides y19 (floor = v19, 17 views above A's cv = 2).
        let f0_sig = F::finalize_sig(&sim.all_schemes[faulty_parts[0].get() as usize], &y19, true);
        let out_d_fin = sim.nodes[d_idx]
            .state
            .vote(faulty_parts[0], Vote::Finalize(y19.clone(), f0_sig));
        sim.process_outputs(d_idx, out_d_fin);
        deliver_all(&mut sim, false, true, &mut d_delayed);
        assert_eq!(sim.nodes[d_idx].state.highest_finalized(), &y19);

        // Deliver D's summary carrying Finalized(y19) to A.
        let d_sum = sim.nodes[d_idx].state.summary_tick();
        sim.process_outputs(d_idx, d_sum);
        deliver_all(&mut sim, false, true, &mut d_delayed);

        // D never cast any vote in skipped views 2..=17.
        for v_num in 2..=17u64 {
            assert!(
                sim.nodes[d_idx]
                    .state
                    .own_votes(View::new(v_num))
                    .is_empty()
            );
        }
        sim.check_invariants();

        // A must have kept view 3's linking tuple across the 17 future views (3..=19), walked
        // y19 -> c18 -> ... -> c3 -> c2, and journaled Record::Notarized(c2) listing D.
        let a_not_c2_signers: Option<Vec<u32>> =
            sim.nodes[a_idx].journal.iter().find_map(|r| match r {
                Record::Notarized { candidate, signers } if *candidate == c2 => {
                    Some(signers.signers().iter().map(|p| p.get()).collect())
                }
                _ => None,
            });
        assert!(
            a_not_c2_signers
                .as_ref()
                .is_some_and(|s| s.contains(&(d_idx as u32))),
            "seed={seed}: expected A to journal Record::Notarized(c2) with D ({d_idx}) in its receipt (got {a_not_c2_signers:?}, A_cv={})",
            sim.nodes[a_idx].state.current_view().get()
        );
    }
}

#[test]
fn sim_n19_jumped_peer_statement_links_17_views_above_cv() {
    run_sim_n19_jumped_peer_statement_links_17_views_above_cv::<Unsigned>();
}

#[test]
fn sim_signed_n19_jumped_peer_statement_links_17_views_above_cv() {
    run_sim_n19_jumped_peer_statement_links_17_views_above_cv::<SignedEd>();
}

/// Signed-finalize variant of the jumped-peer schedule with ancestry-gated certify while faulty
/// X, Y keep advancing views without Finalize after view 5. D's Finalized(y5) statement counts in
/// N(c2..c4) at A so A latches Record::Notarized(c2) listing D, casts a validly signed
/// Finalize(c2), and leaves view 2 without Nullify(2). Signed certificates require Q = 5 real
/// signatures (statements never complete them), so views 2..4 never finalize directly, while once
/// A rejoins B, C, D, E above view 5 all 5 honest nodes sign and assemble verified Finalization
/// certificates above view 5.
#[test]
fn sim_signed_n7_jumped_peer_statement_notarizes_skipped_views_ancestry_certify_faulty_advance() {
    assert_signed_jumped_peer_skipped_views("signed_jumped_ancestry_faulty_advance", true, true);
}

/// Signed-finalize variant of the jumped-peer schedule with ancestry-gated certify when faulty
/// X, Y go silent after view 5. D's Finalized(y5) statement notarizes c2..c4 at A so A leaves
/// view 2 without Nullify(2) and casts a validly signed Finalize(c2). Views 2..4 never finalize
/// directly because statements do not complete signed certificates, while once A rejoins B, C, D,
/// E above view 5 all 5 honest nodes assemble verified Finalization certificates above view 5.
#[test]
fn sim_signed_n7_jumped_peer_statement_notarizes_skipped_views_ancestry_certify_faulty_silent() {
    assert_signed_jumped_peer_skipped_views("signed_jumped_ancestry_faulty_silent", true, false);
}

/// Signed-finalize variant of the jumped-peer schedule with direct certify while faulty X, Y keep
/// advancing views without Finalize after view 5. D's Finalized(y5) statement notarizes c2 at A
/// so A journals Record::Notarized(c2) listing D and casts a validly signed Finalize(c2) when
/// certify answers in ascending view order. Views 2..4 never finalize directly because signed
/// certificates require Q signatures, while above view 5 all 5 honest nodes assemble verified
/// Finalization certificates.
#[test]
fn sim_signed_n7_jumped_peer_statement_notarizes_skipped_views_direct_certify_faulty_advance() {
    assert_signed_jumped_peer_skipped_views("signed_jumped_direct_faulty_advance", false, true);
}

/// Signed-finalize variant of the jumped-peer schedule with direct certify when faulty X, Y go
/// silent after view 5. D's Finalized(y5) statement notarizes c2 at A so A journals
/// Record::Notarized(c2) listing D and casts a validly signed Finalize(c2). Views 2..4 never
/// finalize directly because signed certificates require Q signatures, while above view 5 all 5
/// honest nodes assemble verified Finalization certificates.
#[test]
fn sim_signed_n7_jumped_peer_statement_notarizes_skipped_views_direct_certify_faulty_silent() {
    assert_signed_jumped_peer_skipped_views("signed_jumped_direct_faulty_silent", false, false);
}

/// Good-case latency at n = 4 and n = 7 with deterministic one-way delay DELTA.
/// Asserts on simulated time that views advance every 2 * DELTA (2 trips) and finalize after
/// 3 * DELTA (3 trips).
fn run_sim_fast_good_case_two_trip_views<F: SimFinalizer>(n: usize, seeds: u64) {
    const DELTA: u64 = 100;
    const TARGET_VIEWS: u64 = 8;

    #[derive(Clone, Debug)]
    enum Ev<F: Finalizer> {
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
            cand_id: Id,
        },
        Certify {
            node: usize,
            round: Round,
            payload: Sha256Digest,
        },
    }

    for seed in 0..seeds {
        let mut rng = ChaCha8Rng::seed_from_u64(240_000 + (n as u64) * 1000 + seed);
        let epoch = Epoch::new(0);
        let (schemes, verifier) = F::make_fixture(&mut rng, n as u32);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let mut states: Vec<SimState<F>> = (0..n)
            .map(|i| {
                let scheme = schemes[i].clone();
                let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis.payload))
            })
            .collect();

        let mut queue: BTreeMap<(u64, u64), Ev<F>> = BTreeMap::new();
        let mut seq: u64 = 0;
        let mut next_nonce: u64 = 1;
        let mut entered_times: Vec<BTreeMap<View, u64>> = vec![BTreeMap::new(); n];
        let mut fin_times: Vec<BTreeMap<View, u64>> = vec![BTreeMap::new(); n];

        let dispatch = |idx: usize,
                        now: u64,
                        outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
                        entered: &mut [BTreeMap<View, u64>],
                        fins: &mut [BTreeMap<View, u64>],
                        q: &mut BTreeMap<(u64, u64), Ev<F>>,
                        seq_ref: &mut u64| {
            let from = Participant::from_usize(idx);
            let mut push = |t: u64, ev: Ev<F>| {
                *seq_ref += 1;
                q.insert((t, *seq_ref), ev);
            };
            for out in outputs {
                match out {
                    Output::Broadcast(vote) => {
                        let stmt = Statement::from(vote);
                        for to in 0..n {
                            if to != idx {
                                push(
                                    now + DELTA,
                                    Ev::Deliver {
                                        from,
                                        to,
                                        msg: WireMsg::Single(stmt.clone()),
                                    },
                                );
                            }
                        }
                    }
                    Output::Propose(ctx) => {
                        push(
                            now,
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
                            now,
                            Ev::Verify {
                                node: idx,
                                view: context.round.view(),
                                cand_id: candidate_id,
                            },
                        );
                    }
                    Output::Certify { round, payload } => {
                        push(
                            now,
                            Ev::Certify {
                                node: idx,
                                round,
                                payload,
                            },
                        );
                    }
                    Output::Entered { view, .. } => {
                        entered[idx].entry(view).or_insert(now);
                    }
                    Output::Record(Record::Finalized { candidate, signers }) => {
                        if F::TRANSFER.finalizations() && signers.is_finalization() {
                            let fin: Finalization<Scheme<PublicKey, F>, Sha256Digest> =
                                Finalization {
                                    proposal: candidate.proposal(),
                                    certificate: signers,
                                };
                            let mut vrng = ChaCha8Rng::seed_from_u64(seed ^ candidate.view().get());
                            assert!(fin.verify(&mut vrng, &verifier, &Sequential));
                        }
                        fins[idx].entry(candidate.view()).or_insert(now);
                    }
                    Output::Block { sender, reason } => {
                        panic!("good case blocked honest {sender}: {reason:?}");
                    }
                    _ => {}
                }
            }
        };

        for (i, state) in states.iter_mut().enumerate().take(n) {
            let out = state.end_replay();
            dispatch(
                i,
                0,
                out,
                &mut entered_times,
                &mut fin_times,
                &mut queue,
                &mut seq,
            );
        }

        while let Some(((now, _), ev)) = queue.pop_first() {
            if fin_times
                .iter()
                .all(|m| m.contains_key(&View::new(TARGET_VIEWS)))
            {
                break;
            }
            if now > TARGET_VIEWS * 4 * DELTA {
                break;
            }
            match ev {
                Ev::Deliver { from, to, msg } => {
                    let out = msg.deliver(&mut states[to], from);
                    dispatch(
                        to,
                        now,
                        out,
                        &mut entered_times,
                        &mut fin_times,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::Propose { node, view } => {
                    let mut buf = [0u8; 32];
                    buf[..8].copy_from_slice(&next_nonce.to_be_bytes());
                    buf[8..16].copy_from_slice(&seed.to_be_bytes());
                    next_nonce += 1;
                    let out = states[node].proposed(view, Some(Sha256Digest::from(buf)));
                    dispatch(
                        node,
                        now,
                        out,
                        &mut entered_times,
                        &mut fin_times,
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
                    dispatch(
                        node,
                        now,
                        out,
                        &mut entered_times,
                        &mut fin_times,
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
                    dispatch(
                        node,
                        now,
                        out,
                        &mut entered_times,
                        &mut fin_times,
                        &mut queue,
                        &mut seq,
                    );
                }
            }
        }

        for v_num in 1..=TARGET_VIEWS {
            let v = View::new(v_num);
            let expected_enter = (v_num - 1) * 2 * DELTA;
            let expected_fin = expected_enter + 3 * DELTA;
            for i in 0..n {
                assert_eq!(
                    entered_times[i].get(&v).copied(),
                    Some(expected_enter),
                    "seed={seed} n={n} node={i} view={v}: expected 2-trip view entry at {expected_enter}"
                );
                assert_eq!(
                    fin_times[i].get(&v).copied(),
                    Some(expected_fin),
                    "seed={seed} n={n} node={i} view={v}: expected 3-trip finality at {expected_fin}"
                );
            }
        }
    }
}

#[test]
fn sim_fast_good_case_two_trip_views_n4_and_n7() {
    run_sim_fast_good_case_two_trip_views::<Unsigned>(4, 3);
    run_sim_fast_good_case_two_trip_views::<Unsigned>(7, 3);
    run_sim_fast_good_case_two_trip_views::<SignedEd>(4, 2);
    run_sim_fast_good_case_two_trip_views::<SignedEd>(7, 2);
}

/// Lossy schedule with fewer than W honest nodes leaving fast (n = 4: 1 node, n = 7: 2).
/// The remaining honest nodes miss the fast leavers live Notarize votes while the f faulty nodes
/// stay silent. Open-view restatement of cv - 1 unblocks Echo -> Q2 -> Notarized so everyone
/// leaves view u and finalizes above u.
fn run_sim_fewer_than_w_fast_exits_open_summary<F: SimFinalizer>(n: usize, seeds: u64) {
    let f = N3f1::max_faults(n) as usize;
    let h = n - f;
    let w = f + 1;
    let fast_leavers_count = w - 1;
    let mut tested = 0u64;
    let mut seed = 0u64;
    while tested < seeds {
        let mut sim = Sim::<F>::new(
            250_000 + (n as u64) * 1000 + seed,
            n,
            f,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        seed += 1;

        let u = View::new(1);
        let leader_idx = sim.nodes[0].state.leader(u).get() as usize;
        if leader_idx >= h {
            continue;
        }
        tested += 1;

        let mut ordered: Vec<usize> = vec![leader_idx];
        for i in 0..h {
            if i != leader_idx {
                ordered.push(i);
            }
        }
        let fast_leavers = &ordered[..fast_leavers_count];
        let extra_voter = ordered[fast_leavers_count];
        let voters_w = &ordered[..w];
        let late_nodes = &ordered[w..];

        // Leader proposes p in view u.
        let ctx = sim.nodes[leader_idx].pending_propose.take().unwrap();
        let payload = sim.next_digest();
        let p = Candidate::new(ctx.round, View::zero(), sim.genesis.id(), payload);
        let out = sim.nodes[leader_idx].state.proposed(u, Some(payload));
        sim.process_outputs(leader_idx, out);
        sim.pool.clear();

        // Deliver leader proposal only to voters_w so exactly W honest nodes cast Notarize(p),
        // while late_nodes miss fast_leavers live Notarize(p).
        for &idx in &voters_w[1..] {
            let out = sim.nodes[idx].state.vote(
                Participant::from_usize(leader_idx),
                Vote::Notarize(p.clone()),
            );
            sim.process_outputs(idx, out);
            let (v, cid, _) = sim.nodes[idx].pending_verify.take().unwrap();
            let out = sim.nodes[idx].state.verified(v, cid, true);
            sim.process_outputs(idx, out);
        }
        sim.pool.clear();

        // Deliver all W honest and f faulty Notarize(p) votes only to fast_leavers (Q total), so
        // fast_leavers latch fast(p), certify, lock, and enter cv = 2.
        for &target in fast_leavers {
            for &src in voters_w {
                if src != target {
                    let out = sim.nodes[target]
                        .state
                        .vote(Participant::from_usize(src), Vote::Notarize(p.clone()));
                    sim.process_outputs(target, out);
                }
            }
            for bz in h..n {
                let out = sim.nodes[target]
                    .state
                    .vote(Participant::from_usize(bz), Vote::Notarize(p.clone()));
                sim.process_outputs(target, out);
            }
            let round = sim.nodes[target]
                .pending_certify
                .remove(&(u, payload))
                .unwrap();
            let out = sim.nodes[target].state.certified(round, payload, true);
            sim.process_outputs(target, out);
        }
        sim.pool.clear();

        // Deliver extra_voter Notarize(p) to late_nodes (1 < W, insufficient without open-view summary).
        for &late in late_nodes {
            let out = sim.nodes[late].state.vote(
                Participant::from_usize(extra_voter),
                Vote::Notarize(p.clone()),
            );
            sim.process_outputs(late, out);
        }
        sim.pool.clear();

        for &fl in fast_leavers {
            assert_eq!(sim.nodes[fl].state.current_view(), View::new(2));
            assert!(sim.nodes[fl].state.is_fast(u, &p.id()));
            assert!(!sim.nodes[fl].state.is_notarized(u, &p.id()));
        }
        for &idx in &ordered[fast_leavers_count..] {
            assert_eq!(sim.nodes[idx].state.current_view(), u);
        }

        // Faulty nodes stay silent. Open-view restatement unblocks Echo -> Q2 -> Notarized at late_nodes.
        sim.run_fair_suffix(2);

        for idx in 0..h {
            assert!(
                sim.nodes[idx].state.current_view() > u,
                "seed={} n={n}: node {idx} stuck in view {u}",
                sim.seed
            );
            assert!(
                sim.nodes[idx].state.highest_finalized().view() > u,
                "seed={} n={n}: node {idx} failed to finalize above view {u}",
                sim.seed
            );
        }
    }
}

#[test]
fn sim_fewer_than_w_fast_exits_open_summary() {
    run_sim_fewer_than_w_fast_exits_open_summary::<Unsigned>(4, 5);
    run_sim_fewer_than_w_fast_exits_open_summary::<Unsigned>(7, 5);
    run_sim_fewer_than_w_fast_exits_open_summary::<SignedEd>(4, 3);
    run_sim_fewer_than_w_fast_exits_open_summary::<SignedEd>(7, 3);
}

/// Three private fast-only parents (n = 4, f = 1 faulty silent after setup).
/// Each honest node holds a private fast-only candidate in views 1, 2, 3 while nullified(1..=3)
/// hold everywhere. Private-parent exclusion falls back to genesis so leaders finalize.
fn run_sim_three_private_fast_parents_recovery<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
            260_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let z = Participant::new(3);

        for v_num in 1..=3u64 {
            let v = View::new(v_num);
            let round = Round::new(sim.epoch, v);
            let holder = (v_num - 1) as usize;
            let helper = (holder + 1) % 3;
            let payload = sim.next_digest();
            let cand = Candidate::new(round, View::zero(), sim.genesis.id(), payload);
            sim.known_candidates.insert(cand.id(), cand.clone());

            // Deliver Q = 3 Notarize(cand) only to holder in cv = v -> fast(cand), then certify.
            for src in [
                Participant::from_usize(holder),
                Participant::from_usize(helper),
                z,
            ] {
                let out = sim.nodes[holder]
                    .state
                    .vote(src, Vote::Notarize(cand.clone()));
                sim.process_outputs(holder, out);
            }
            let cert_round = sim.nodes[holder]
                .pending_certify
                .remove(&(v, payload))
                .unwrap();
            let out = sim.nodes[holder].state.certified(cert_round, payload, true);
            sim.process_outputs(holder, out);
            sim.pool.clear();

            // Nullify view v at all 3 honest nodes via Q = 3 Nullified(v).
            for target in 0..3usize {
                for src in [
                    Participant::from_usize(helper),
                    Participant::from_usize((holder + 2) % 3),
                    z,
                ] {
                    let out = sim.nodes[target].state.vote(src, Vote::Nullified(round));
                    sim.process_outputs(target, out);
                }
            }
            sim.pool.clear();
            assert!(sim.nodes[holder].state.is_fast(v, &cand.id()));
            assert!(!sim.nodes[holder].state.is_notarized(v, &cand.id()));
            for node in sim.nodes.iter().take(3) {
                assert!(node.state.is_nullified(v));
                assert_eq!(node.state.current_view(), View::new(v_num + 1));
            }
        }

        sim.run_fair_suffix(2);

        for (idx, node) in sim.nodes.iter().enumerate().take(3) {
            assert!(
                node.state.highest_finalized().view().get() >= 4,
                "seed={seed}: node {idx} failed to finalize above view 3 after three private parents"
            );
        }
    }
}

#[test]
fn sim_three_private_fast_parents_recovery() {
    run_sim_three_private_fast_parents_recovery::<Unsigned>(5);
    run_sim_three_private_fast_parents_recovery::<SignedEd>(3);
}

/// Late entrants at n = 7 (4*Delta + 2*C view-entry gap).
/// Verifies that with t_l = 5*Delta + 2*C + P + t_s and t_a = 6*Delta + 4*C + P + t_s,
/// the honest leader after the gap still finalizes cleanly.
fn run_sim_n7_late_entrants_fast_view_timers<F: SimFinalizer>(seeds: u64) {
    const DELTA: u64 = 100;
    const C: u64 = 10;
    const P: u64 = 10;
    const T_S: u64 = 50;
    const T_L: u64 = 5 * DELTA + 2 * C + P + T_S;
    const T_A: u64 = 6 * DELTA + 4 * C + P + T_S;

    #[derive(Clone, Debug)]
    enum Ev<F: Finalizer> {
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

    let mut tested = 0u64;
    let mut seed = 0u64;
    while tested < seeds {
        let mut rng = ChaCha8Rng::seed_from_u64(270_000 + seed);
        seed += 1;
        let epoch = Epoch::new(0);
        let (schemes, verifier) = F::make_fixture(&mut rng, 7);
        let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
        let mut states: Vec<SimState<F>> = (0..5)
            .map(|i| {
                let scheme = schemes[i].clone();
                let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
                State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis.payload))
            })
            .collect();

        let Some(u_num) = (2..20u64).find(|&v| {
            states[0].leader(View::new(v)).get() >= 5
                && states[0].leader(View::new(v + 1)).get() < 5
        }) else {
            continue;
        };
        tested += 1;
        let u = View::new(u_num);
        let u_next = View::new(u_num + 1);
        let z_leader = states[0].leader(u);
        let z_other = if z_leader == Participant::new(5) {
            Participant::new(6)
        } else {
            Participant::new(5)
        };
        let next_leader = states[0].leader(u_next).get() as usize;

        let mut honest_order: Vec<usize> = (0..5).filter(|&i| i != next_leader).collect();
        honest_order.push(next_leader);
        let early_h = &honest_order[0..3];
        let late_h = &honest_order[3..5];
        let h0 = early_h[0];

        let mut queue: BTreeMap<(u64, u64), Ev<F>> = BTreeMap::new();
        let mut seq: u64 = 0;
        let mut next_nonce: u64 = 1;
        let mut finalized: [BTreeSet<View>; 5] = Default::default();
        let mut next_view_entered_at: [Option<u64>; 5] = [None; 5];

        let dispatch = |idx: usize,
                        now: u64,
                        outputs: Vec<Output<PublicKey, Sha256Digest, F>>,
                        fin_ref: &mut [BTreeSet<View>; 5],
                        ent_ref: &mut [Option<u64>; 5],
                        q: &mut BTreeMap<(u64, u64), Ev<F>>,
                        seq_ref: &mut u64| {
            let from = Participant::from_usize(idx);
            let mut push = |t: u64, ev: Ev<F>| {
                *seq_ref += 1;
                q.insert((t, *seq_ref), ev);
            };
            for out in outputs {
                match out {
                    Output::Broadcast(vote) => {
                        let vote_view = vote.view();
                        let stmt = Statement::from(vote);
                        for to in 0..5 {
                            if to != idx {
                                let delay = if early_h.contains(&idx)
                                    && early_h.contains(&to)
                                    && vote_view == u
                                {
                                    0
                                } else {
                                    DELTA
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
                        }
                    }
                    Output::BroadcastBatch(batch) => {
                        for to in 0..5 {
                            if to != idx {
                                push(
                                    now + DELTA,
                                    Ev::Deliver {
                                        from,
                                        to,
                                        msg: WireMsg::Batch(batch.clone()),
                                    },
                                );
                            }
                        }
                    }
                    Output::Propose(ctx) => {
                        push(
                            now + P,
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
                            now + C,
                            Ev::Verify {
                                node: idx,
                                view: context.round.view(),
                                cand_id: candidate_id,
                            },
                        );
                    }
                    Output::Certify { round, payload } => {
                        push(
                            now + C,
                            Ev::Certify {
                                node: idx,
                                round,
                                payload,
                            },
                        );
                    }
                    Output::Entered { view, .. } => {
                        if view == u_next {
                            ent_ref[idx].get_or_insert(now);
                        }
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
                                reason: TimeoutReason::Advance,
                            },
                        );
                    }
                    Output::Record(Record::Finalized { candidate, signers }) => {
                        if F::TRANSFER.finalizations() && signers.is_finalization() {
                            let fin: Finalization<Scheme<PublicKey, F>, Sha256Digest> =
                                Finalization {
                                    proposal: candidate.proposal(),
                                    certificate: signers,
                                };
                            let mut vrng = ChaCha8Rng::seed_from_u64(seed ^ candidate.view().get());
                            assert!(fin.verify(&mut vrng, &verifier, &Sequential));
                        }
                        fin_ref[idx].insert(candidate.view());
                    }
                    Output::Block { sender, reason } => {
                        assert!(
                            sender.get() >= 5,
                            "honest {idx} blocked honest {sender}: {reason:?}"
                        );
                    }
                    _ => {}
                }
            }
        };

        for state in states.iter_mut().take(5) {
            let _ = state.end_replay();
            for prev_v in 1..(u_num - 1) {
                let r = Round::new(epoch, View::new(prev_v));
                for p_idx in 0..5u32 {
                    let _ = state.vote(Participant::new(p_idx), Vote::Nullified(r));
                }
            }
            assert_eq!(state.current_view(), View::new(u_num - 1));
        }

        let r_prev = Round::new(epoch, View::new(u_num - 1));
        for &idx in early_h {
            for p_idx in [early_h[0], early_h[1], early_h[2], 5, 6] {
                let out = states[idx].vote(Participant::from_usize(p_idx), Vote::Nullified(r_prev));
                dispatch(
                    idx,
                    0,
                    out,
                    &mut finalized,
                    &mut next_view_entered_at,
                    &mut queue,
                    &mut seq,
                );
            }
            assert_eq!(states[idx].current_view(), u);
        }
        for &idx in late_h {
            for p_idx in [early_h[0], early_h[1], early_h[2], 5, 6] {
                seq += 1;
                queue.insert(
                    (2 * DELTA + C, seq),
                    Ev::Deliver {
                        from: Participant::from_usize(p_idx),
                        to: idx,
                        msg: WireMsg::Single(Statement::Nullified(r_prev)),
                    },
                );
            }
        }

        let c_u = Candidate::new(
            Round::new(epoch, u),
            View::zero(),
            genesis.id(),
            Sha256Digest::from([0xAA; 32]),
        );
        for &idx in early_h {
            seq += 1;
            queue.insert(
                (0, seq),
                Ev::Deliver {
                    from: z_leader,
                    to: idx,
                    msg: WireMsg::Single(Statement::Notarize(c_u.clone())),
                },
            );
        }
        seq += 1;
        queue.insert(
            (C, seq),
            Ev::Deliver {
                from: z_other,
                to: h0,
                msg: WireMsg::Single(Statement::Notarize(c_u)),
            },
        );
        for i in 0..5 {
            seq += 1;
            queue.insert((T_S, seq), Ev::Summary { node: i });
        }

        while let Some(((now, _), ev)) = queue.pop_first() {
            if finalized.iter().all(|s| s.contains(&u_next)) {
                break;
            }
            if now > 3000 {
                break;
            }
            match ev {
                Ev::Deliver { from, to, msg } => {
                    let out = msg.deliver(&mut states[to], from);
                    dispatch(
                        to,
                        now,
                        out,
                        &mut finalized,
                        &mut next_view_entered_at,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::Propose { node, view } => {
                    let mut buf = [0u8; 32];
                    buf[..8].copy_from_slice(&next_nonce.to_be_bytes());
                    buf[8..16].copy_from_slice(&seed.to_be_bytes());
                    next_nonce += 1;
                    let out = states[node].proposed(view, Some(Sha256Digest::from(buf)));
                    dispatch(
                        node,
                        now,
                        out,
                        &mut finalized,
                        &mut next_view_entered_at,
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
                    dispatch(
                        node,
                        now,
                        out,
                        &mut finalized,
                        &mut next_view_entered_at,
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
                    dispatch(
                        node,
                        now,
                        out,
                        &mut finalized,
                        &mut next_view_entered_at,
                        &mut queue,
                        &mut seq,
                    );
                }
                Ev::Timeout { node, view, reason } => {
                    if states[node].current_view() == view {
                        let out = states[node].timeout(view, reason);
                        dispatch(
                            node,
                            now,
                            out,
                            &mut finalized,
                            &mut next_view_entered_at,
                            &mut queue,
                            &mut seq,
                        );
                    }
                }
                Ev::Summary { node } => {
                    let out = states[node].summary_tick();
                    dispatch(
                        node,
                        now,
                        out,
                        &mut finalized,
                        &mut next_view_entered_at,
                        &mut queue,
                        &mut seq,
                    );
                    seq += 1;
                    queue.insert((now + T_S, seq), Ev::Summary { node });
                }
            }
        }

        let t_h0 = next_view_entered_at[h0].expect("h0 must enter u_next");
        let t_late = next_view_entered_at[next_leader].expect("late next_leader must enter u_next");
        assert!(
            t_late >= t_h0 + 3 * DELTA,
            "seed={seed}: expected wide late-entrant gap >= 3*DELTA, got h0={t_h0}, late={t_late}"
        );
        for (i, fin) in finalized.iter().enumerate() {
            assert!(
                fin.contains(&u_next),
                "seed={seed}: honest node {i} failed to finalize view {u_next} after late-entrant gap (h0={t_h0}, late={t_late})"
            );
        }
    }
}

#[test]
fn sim_n7_late_entrants_fast_view_timers() {
    run_sim_n7_late_entrants_fast_view_timers::<Unsigned>(5);
    run_sim_n7_late_entrants_fast_view_timers::<SignedEd>(3);
}

/// Simulated 50-node WAN across 5 global regions (inter-region delays 10ms..120ms, 5ms app
/// latency). Verifies safety and checks that 2-trip view advance outpaces 3-trip finality.
#[test]
fn sim_n50_wan_fast_views_throughput_and_finality() {
    const N: usize = 50;
    const TARGET_VIEWS: u64 = 20;
    const APP_DELAY: u64 = 5;
    const REGION_RTT_HALF: [[u64; 5]; 5] = [
        [10, 40, 75, 105, 120],
        [40, 10, 50, 90, 110],
        [75, 50, 10, 65, 95],
        [105, 90, 65, 10, 55],
        [120, 110, 95, 55, 10],
    ];

    #[derive(Clone, Debug)]
    enum Ev {
        Deliver {
            from: Participant,
            to: usize,
            stmt: Statement<Sha256Digest, Signature>,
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
    }

    let seed = 280_000u64;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let epoch = Epoch::new(0);
    let fx = fixture(&mut rng, N as u32);
    let genesis = Candidate::genesis(epoch, Sha256Digest::from([0u8; 32]));
    let mut states: Vec<SimState<Unsigned>> = (0..N)
        .map(|i| {
            let scheme = fx.schemes[i].clone();
            let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
            State::with_floor(epoch, scheme, elector, Floor::Genesis(genesis.payload))
        })
        .collect();

    let link_delay = |from: usize, to: usize| -> u64 {
        let r1 = from / 10;
        let r2 = to / 10;
        let base = REGION_RTT_HALF[r1][r2];
        let jitter = ((from * 7 + to * 13) % 7) as u64;
        base + jitter
    };

    let mut queue: BTreeMap<(u64, u64), Ev> = BTreeMap::new();
    let mut seq: u64 = 0;
    let mut next_nonce: u64 = 1;
    let mut propose_time: BTreeMap<View, u64> = BTreeMap::new();
    let mut fin_times: BTreeMap<View, Vec<u64>> = BTreeMap::new();
    let mut finalized_cand: BTreeMap<View, Candidate<Sha256Digest>> = BTreeMap::new();

    let dispatch = |idx: usize,
                    now: u64,
                    outputs: Vec<Output<PublicKey, Sha256Digest, Unsigned>>,
                    fin_map: &mut BTreeMap<View, Vec<u64>>,
                    fin_cand: &mut BTreeMap<View, Candidate<Sha256Digest>>,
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
                    let stmt = Statement::from(vote);
                    for to in 0..N {
                        if to != idx {
                            push(
                                now + link_delay(idx, to),
                                Ev::Deliver {
                                    from,
                                    to,
                                    stmt: stmt.clone(),
                                },
                            );
                        }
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
                Output::Record(Record::Finalized { candidate, .. }) => {
                    if let Some(prev) = fin_cand.insert(candidate.view(), candidate.clone()) {
                        assert_eq!(
                            prev,
                            candidate,
                            "WAN agreement violation in {}",
                            candidate.view()
                        );
                    }
                    fin_map.entry(candidate.view()).or_default().push(now);
                }
                Output::Block { sender, reason } => {
                    panic!("WAN honest node {idx} blocked honest {sender}: {reason:?}");
                }
                _ => {}
            }
        }
    };

    for (i, state) in states.iter_mut().enumerate().take(N) {
        let out = state.end_replay();
        dispatch(
            i,
            0,
            out,
            &mut fin_times,
            &mut finalized_cand,
            &mut queue,
            &mut seq,
        );
    }

    while let Some(((now, _), ev)) = queue.pop_first() {
        if fin_times
            .get(&View::new(TARGET_VIEWS))
            .is_some_and(|v| v.len() == N)
        {
            break;
        }
        match ev {
            Ev::Deliver { from, to, stmt } => {
                let out = states[to].statement(from, stmt);
                dispatch(
                    to,
                    now,
                    out,
                    &mut fin_times,
                    &mut finalized_cand,
                    &mut queue,
                    &mut seq,
                );
            }
            Ev::Propose { node, view } => {
                propose_time.entry(view).or_insert(now);
                let mut buf = [0u8; 32];
                buf[..8].copy_from_slice(&next_nonce.to_be_bytes());
                next_nonce += 1;
                let out = states[node].proposed(view, Some(Sha256Digest::from(buf)));
                dispatch(
                    node,
                    now,
                    out,
                    &mut fin_times,
                    &mut finalized_cand,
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
                dispatch(
                    node,
                    now,
                    out,
                    &mut fin_times,
                    &mut finalized_cand,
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
                dispatch(
                    node,
                    now,
                    out,
                    &mut fin_times,
                    &mut finalized_cand,
                    &mut queue,
                    &mut seq,
                );
            }
        }
    }

    let target_fins = fin_times
        .get(&View::new(TARGET_VIEWS))
        .expect("all 50 nodes must finalize target view");
    assert_eq!(target_fins.len(), N);
    let end_ms = *target_fins.last().unwrap();
    let views_per_sec = (TARGET_VIEWS as f64) / (end_ms as f64 / 1000.0);

    let mut median_fin_latencies = Vec::new();
    for v_num in 1..=TARGET_VIEWS {
        let v = View::new(v_num);
        let p_t = propose_time[&v];
        let mut fts = fin_times[&v].clone();
        fts.sort_unstable();
        median_fin_latencies.push(fts[N / 2] - p_t);
    }
    let avg_median_fin_ms: f64 =
        median_fin_latencies.iter().sum::<u64>() as f64 / median_fin_latencies.len() as f64;
    let avg_view_ms = end_ms as f64 / TARGET_VIEWS as f64;

    // 2-trip view advance should stay well below 3-trip median finality (ratio ~0.80 vs ~0.97
    // without fast view exits).
    assert!(
        avg_view_ms < avg_median_fin_ms * 0.88,
        "expected 2-trip WAN avg_view_ms ({avg_view_ms:.1}ms) < 0.88 * avg_median_finality_ms ({avg_median_fin_ms:.1}ms), views/s={views_per_sec:.2}"
    );
}

/// Exercises a lagging follower whose certify(v - 1) finishes after Q peers already broadcast
/// Notarize(c_v) in view v. Verifies the laggard never emits Verify after Certify for the same
/// round, skips Notarize in those views, participates via Echo/Notarized/Finalize, and never
/// stalls progress across multiple consecutive views.
fn run_sim_laggard_skips_verify_after_certify_no_stall<F: SimFinalizer>(n: usize, seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(
            290_000 + (n as u64) * 100 + seed,
            n,
            0,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let laggard = 0usize;
        let mut certified_rounds: Vec<BTreeSet<View>> = vec![BTreeSet::new(); n];
        let mut laggard_certify_before_entry_views = 0usize;
        let mut laggard_skipped_notarize_views = 0usize;

        let record_and_check =
            |sim: &mut Sim<F>,
             idx: usize,
             outs: Vec<Output<PublicKey, Sha256Digest, F>>,
             certified_rounds: &mut [BTreeSet<View>]| {
                for o in &outs {
                    match o {
                        Output::Certify { round, .. } => {
                            certified_rounds[idx].insert(round.view());
                        }
                        Output::Verify { context, .. } => {
                            assert!(
                                !certified_rounds[idx].contains(&context.round.view()),
                                "seed={seed} n={n}: node {idx} emitted Verify after Certify for view {}",
                                context.round.view()
                            );
                        }
                        _ => {}
                    }
                }
                sim.process_outputs(idx, outs);
            };

        let mut held_laggard_fin: Vec<InFlight<F>> = Vec::new();
        let drain_checked = |sim: &mut Sim<F>,
                             certified_rounds: &mut [BTreeSet<View>],
                             delay_fin_to_laggard: bool,
                             held: &mut Vec<InFlight<F>>| {
            for _ in 0..500 {
                if sim.pool.is_empty() {
                    break;
                }
                let batch = std::mem::take(&mut sim.pool);
                for pkt in batch {
                    if delay_fin_to_laggard
                        && pkt.to == laggard
                        && matches!(
                            pkt.msg,
                            WireMsg::Single(Statement::Finalize(_, _) | Statement::Finalized(_))
                        )
                    {
                        held.push(pkt);
                        continue;
                    }
                    let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
                    record_and_check(sim, pkt.to, out, certified_rounds);
                }
            }
        };

        // Drive 8 consecutive views. Whenever the laggard is a follower of view v + 1, hold its
        // certify(v) until the other n - 1 nodes have already entered v + 1 and sent Q Notarize
        // votes for v + 1 (causing the laggard to emit Output::Certify(v + 1) while still in v).
        for view_num in 1..=8u64 {
            let v = View::new(view_num);
            let l_idx = sim.nodes[0].state.leader(v).get() as usize;

            // If the laggard leads v, flush any delayed prior certifies first so it enters v.
            if l_idx == laggard {
                let keys: Vec<_> = sim.nodes[laggard].pending_certify.keys().cloned().collect();
                for k in keys {
                    if let Some(r) = sim.nodes[laggard].pending_certify.remove(&k) {
                        let out = sim.nodes[laggard].state.certified(r, k.1, true);
                        record_and_check(&mut sim, laggard, out, &mut certified_rounds);
                    }
                }
                sim.pool.append(&mut held_laggard_fin);
                drain_checked(
                    &mut sim,
                    &mut certified_rounds,
                    false,
                    &mut held_laggard_fin,
                );
            }

            let ctx = sim.nodes[l_idx].pending_propose.take().unwrap_or_else(|| {
                panic!("seed={seed} n={n} v={v}: leader {l_idx} missing pending_propose")
            });
            assert_eq!(ctx.round.view(), v);
            let payload = sim.next_digest();
            let prop_out = sim.nodes[l_idx].state.proposed(v, Some(payload));
            record_and_check(&mut sim, l_idx, prop_out, &mut certified_rounds);

            let hold_laggard_cert =
                (sim.nodes[0].state.leader(View::new(view_num + 1)).get() as usize) != laggard;

            for _ in 0..100 {
                drain_checked(
                    &mut sim,
                    &mut certified_rounds,
                    hold_laggard_cert,
                    &mut held_laggard_fin,
                );
                let mut did = false;
                for idx in 0..n {
                    if let Some((vv, cid, _)) = sim.nodes[idx].pending_verify
                        && vv == v
                        && sim.has_ancestry_for_app(idx, &cid)
                    {
                        sim.nodes[idx].pending_verify = None;
                        let out = sim.nodes[idx].state.verified(vv, cid, true);
                        record_and_check(&mut sim, idx, out, &mut certified_rounds);
                        did = true;
                    }
                    if idx == laggard && hold_laggard_cert {
                        continue;
                    }
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&(v, payload)) {
                        let out = sim.nodes[idx].state.certified(r, payload, true);
                        record_and_check(&mut sim, idx, out, &mut certified_rounds);
                        did = true;
                    }
                }
                if !did && sim.pool.is_empty() {
                    break;
                }
            }

            // If we held laggard's certify(v - 1) until Q1(v) arrived, laggard now has
            // Certify(v) requested while still in v - 1: release certify(v - 1) so it enters v.
            if sim.nodes[laggard].state.current_view() < v && certified_rounds[laggard].contains(&v)
            {
                laggard_certify_before_entry_views += 1;
                let prev_keys: Vec<_> = sim.nodes[laggard]
                    .pending_certify
                    .keys()
                    .filter(|(cv, _)| *cv < v)
                    .cloned()
                    .collect();
                for k in prev_keys {
                    if let Some(r) = sim.nodes[laggard].pending_certify.remove(&k) {
                        let out = sim.nodes[laggard].state.certified(r, k.1, true);
                        record_and_check(&mut sim, laggard, out, &mut certified_rounds);
                    }
                }
                drain_checked(
                    &mut sim,
                    &mut certified_rounds,
                    hold_laggard_cert,
                    &mut held_laggard_fin,
                );
                if !sim.nodes[laggard]
                    .state
                    .own_votes(v)
                    .iter()
                    .any(|vt| matches!(vt, Vote::Notarize(_)))
                {
                    laggard_skipped_notarize_views += 1;
                }
            }
        }

        // Release remaining held Finalize messages, certifies, and summaries so all nodes finalize
        // through view 8.
        sim.pool.append(&mut held_laggard_fin);
        for _ in 0..30 {
            for idx in 0..n {
                let keys: Vec<_> = sim.nodes[idx].pending_certify.keys().cloned().collect();
                for k in keys {
                    if let Some(r) = sim.nodes[idx].pending_certify.remove(&k) {
                        let out = sim.nodes[idx].state.certified(r, k.1, true);
                        record_and_check(&mut sim, idx, out, &mut certified_rounds);
                    }
                }
                let sum_out = sim.nodes[idx].state.summary_tick();
                record_and_check(&mut sim, idx, sum_out, &mut certified_rounds);
            }
            drain_checked(
                &mut sim,
                &mut certified_rounds,
                false,
                &mut held_laggard_fin,
            );
        }
        sim.check_invariants();

        assert!(
            laggard_certify_before_entry_views >= 2,
            "seed={seed} n={n}: expected >= 2 views where laggard requested Certify before entry, got {laggard_certify_before_entry_views}"
        );
        assert!(
            laggard_skipped_notarize_views >= 2,
            "seed={seed} n={n}: expected >= 2 views where laggard skipped Notarize, got {laggard_skipped_notarize_views}"
        );
        for (idx, node) in sim.nodes.iter().enumerate().take(n) {
            assert!(
                node.state.highest_finalized().view().get() >= 8,
                "seed={seed} n={n}: node {idx} stalled at floor v{}",
                node.state.highest_finalized().view().get()
            );
        }
    }
}

#[test]
fn sim_laggard_skips_verify_after_certify_no_stall() {
    run_sim_laggard_skips_verify_after_certify_no_stall::<Unsigned>(4, 3);
    run_sim_laggard_skips_verify_after_certify_no_stall::<Unsigned>(7, 2);
    run_sim_laggard_skips_verify_after_certify_no_stall::<SignedEd>(4, 2);
}

/// Exercises certificate hand-over when W = f + 1 Finalized statements strip each certificate
/// holder's floor certificate in turn before starved peers' Have advertisements arrive
/// (n = 7, f = 2, Q = 5, W = 3, signed-finalize variant).
///
/// Honest A assembles cert(c1), then B assembles cert(c2) and B + X + Y move A's floor to c2
/// by statements (clearing A's floor_has_cert). Next C assembles cert(c3) and C + X + Y move
/// B's floor to c3 by statements (clearing B's floor_has_cert). Even with C withheld, stripped
/// holders A and B retain kept certificates and must serve starved genesis peers D and E. Once
/// C also ticks, all 5 honest nodes report verified certificates covering c3.
#[test]
fn sim_signed_n7_stripped_holders_still_serve_starved_nodes() {
    for seed in 0..3u64 {
        let mut sim = Sim::<SignedEd>::new(
            290_000 + seed,
            7,
            2,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let (a_idx, b_idx, c_idx, d_idx, e_idx) = (0usize, 1usize, 2usize, 3usize, 4usize);
        let x = Participant::new(5);
        let y = Participant::new(6);
        let honest = [a_idx, b_idx, c_idx, d_idx, e_idx];

        let c1 = Candidate::new(
            Round::new(sim.epoch, View::new(1)),
            View::zero(),
            sim.genesis.id(),
            sim.next_digest(),
        );
        let c2 = Candidate::new(
            Round::new(sim.epoch, View::new(2)),
            View::new(1),
            c1.id(),
            sim.next_digest(),
        );
        let c3 = Candidate::new(
            Round::new(sim.epoch, View::new(3)),
            View::new(2),
            c2.id(),
            sim.next_digest(),
        );
        for c in [&c1, &c2, &c3] {
            sim.known_candidates.insert(c.id(), c.clone());
        }

        let deliver_filtered = |sim: &mut Sim<SignedEd>, allowed: &[usize]| {
            let mut rounds = 0usize;
            while !sim.pool.is_empty() && rounds < 200 {
                rounds += 1;
                let batch = std::mem::take(&mut sim.pool);
                for pkt in batch {
                    let from_idx = pkt.from.get() as usize;
                    if !allowed.contains(&from_idx) || !allowed.contains(&pkt.to) {
                        continue;
                    }
                    let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
                    sim.process_outputs(pkt.to, out);
                }
            }
        };

        // Step 1: A assembles cert(c1) via Q = 5 signed Finalize votes and ticks once.
        for p in [0usize, 1, 2, 5, 6] {
            let sig = SignedEd::finalize_sig(&sim.all_schemes[p], &c1, true);
            let out = sim.nodes[a_idx]
                .state
                .vote(Participant::from_usize(p), Vote::Finalize(c1.clone(), sig));
            sim.process_outputs(a_idx, out);
        }
        assert_eq!(sim.nodes[a_idx].state.highest_finalized(), &c1);
        let out = sim.nodes[a_idx].state.summary_tick();
        sim.process_outputs(a_idx, out);
        sim.pool.clear();

        // Step 2: B assembles cert(c2), ticks once, and B + X + Y strip A's floor to c2 by W statements.
        for p in [0usize, 1, 2, 5, 6] {
            let sig = SignedEd::finalize_sig(&sim.all_schemes[p], &c2, true);
            let out = sim.nodes[b_idx]
                .state
                .vote(Participant::from_usize(p), Vote::Finalize(c2.clone(), sig));
            sim.process_outputs(b_idx, out);
        }
        assert_eq!(sim.nodes[b_idx].state.highest_finalized(), &c2);
        let out = sim.nodes[b_idx].state.summary_tick();
        sim.process_outputs(b_idx, out);
        sim.pool.clear();

        for stater in [Participant::from_usize(b_idx), x, y] {
            let out = sim.nodes[a_idx]
                .state
                .statement(stater, Statement::Finalized(c2.clone()));
            sim.process_outputs(a_idx, out);
        }
        assert_eq!(sim.nodes[a_idx].state.highest_finalized(), &c2);
        // A ticks after its floor moved by statements. Held stays at 1 (from kept = c1).
        let out = sim.nodes[a_idx].state.summary_tick();
        sim.process_outputs(a_idx, out);
        sim.pool.clear();

        // Step 3: C assembles cert(c3), and C + X + Y strip B's floor to c3 by W statements.
        for p in [0usize, 1, 2, 5, 6] {
            let sig = SignedEd::finalize_sig(&sim.all_schemes[p], &c3, true);
            let out = sim.nodes[c_idx]
                .state
                .vote(Participant::from_usize(p), Vote::Finalize(c3.clone(), sig));
            sim.process_outputs(c_idx, out);
        }
        assert_eq!(sim.nodes[c_idx].state.highest_finalized(), &c3);
        for stater in [Participant::from_usize(c_idx), x, y] {
            let out = sim.nodes[b_idx]
                .state
                .statement(stater, Statement::Finalized(c3.clone()));
            sim.process_outputs(b_idx, out);
        }
        assert_eq!(sim.nodes[b_idx].state.highest_finalized(), &c3);
        // B ticks after its floor moved by statements. Held stays at 2 (from kept = c2).
        let out = sim.nodes[b_idx].state.summary_tick();
        sim.process_outputs(b_idx, out);
        sim.pool.clear();

        // Step 4: With C silent, starved genesis nodes D and E tick. Stripped holders A and B
        // still answer from kept and advance D and E to verified certificates at v2.
        for &idx in &[d_idx, e_idx] {
            assert_eq!(
                sim.nodes[idx].state.highest_finalized().view(),
                View::zero()
            );
            assert!(sim.nodes[idx].reported_certs.is_empty());
            let out = sim.nodes[idx].state.summary_tick();
            sim.process_outputs(idx, out);
        }
        deliver_filtered(&mut sim, &[a_idx, b_idx, d_idx, e_idx]);

        for &idx in &[d_idx, e_idx] {
            let max_cert = sim.nodes[idx]
                .reported_certs
                .iter()
                .map(|v| v.get())
                .max()
                .unwrap_or(0);
            assert!(
                max_cert >= 2,
                "seed={seed}: starved node {idx} was not served by stripped holders A/B (reported_certs={:?}, floor=v{})",
                sim.nodes[idx].reported_certs,
                sim.nodes[idx].state.highest_finalized().view().get()
            );
            assert!(
                sim.nodes[idx].state.highest_finalized().view().get() >= max_cert,
                "seed={seed}: starved node {idx} floor v{} < reported cert v{max_cert}",
                sim.nodes[idx].state.highest_finalized().view().get()
            );
        }

        // Step 5: Once C also ticks and exchanges Have with all honest nodes, every honest node
        // must report a verified certificate for c3 and reach floor v3.
        for _ in 0..2 {
            for &idx in &honest {
                let out = sim.nodes[idx].state.summary_tick();
                sim.process_outputs(idx, out);
            }
            deliver_filtered(&mut sim, &honest);
        }
        sim.check_invariants();
        for &idx in &honest {
            let max_cert = sim.nodes[idx]
                .reported_certs
                .iter()
                .map(|v| v.get())
                .max()
                .unwrap_or(0);
            assert_eq!(
                max_cert, 3,
                "seed={seed}: honest node {idx} failed to report cert v3 (reported_certs={:?})",
                sim.nodes[idx].reported_certs
            );
            assert_eq!(
                sim.nodes[idx].state.highest_finalized().view(),
                View::new(3),
                "seed={seed}: honest node {idx} floor did not reach v3"
            );
        }
    }
}

/// Exercises certificate hand-over when a starved node's statement-derived floor stays strictly
/// ahead of every certificate delivered to it (n = 4, f = 1, Q = 3, W = 2, signed-finalize).
///
/// P's floor advances to c2 by W statements before H's cert(c1) arrives, then advances to c3 by
/// W statements before J's cert(c2) arrives. P must still report both verified certificates while
/// keeping its higher statement floor untouched and writing no journal record for below-floor certs.
#[test]
fn sim_signed_n4_statement_floor_ahead_of_certs_still_reports() {
    for seed in 0..3u64 {
        let mut sim = Sim::<SignedEd>::new(
            295_000 + seed,
            4,
            1,
            CertifyPolicy::AlwaysTrue,
            ByzantinePolicy::Silent,
        );
        let (h_idx, j_idx, p_idx) = (0usize, 1usize, 2usize);
        let z = Participant::new(3);

        let c1 = Candidate::new(
            Round::new(sim.epoch, View::new(1)),
            View::zero(),
            sim.genesis.id(),
            sim.next_digest(),
        );
        let c2 = Candidate::new(
            Round::new(sim.epoch, View::new(2)),
            View::new(1),
            c1.id(),
            sim.next_digest(),
        );
        let c3 = Candidate::new(
            Round::new(sim.epoch, View::new(3)),
            View::new(2),
            c2.id(),
            sim.next_digest(),
        );
        for c in [&c1, &c2, &c3] {
            sim.known_candidates.insert(c.id(), c.clone());
        }

        let deliver_pair = |sim: &mut Sim<SignedEd>, a: usize, b: usize| {
            let mut rounds = 0usize;
            while !sim.pool.is_empty() && rounds < 200 {
                rounds += 1;
                let batch = std::mem::take(&mut sim.pool);
                for pkt in batch {
                    let from_idx = pkt.from.get() as usize;
                    if !((from_idx == a && pkt.to == b) || (from_idx == b && pkt.to == a)) {
                        continue;
                    }
                    let out = pkt.msg.deliver(&mut sim.nodes[pkt.to].state, pkt.from);
                    sim.process_outputs(pkt.to, out);
                }
            }
        };

        // Round 1: H holds cert(c1) and samples held = 1. J holds cert(c2), and J + Z push P's
        // floor to c2 by W statements before H's cert(c1) reaches P.
        for p in [0usize, 1, 3] {
            let sig = SignedEd::finalize_sig(&sim.all_schemes[p], &c1, true);
            let out = sim.nodes[h_idx]
                .state
                .vote(Participant::from_usize(p), Vote::Finalize(c1.clone(), sig));
            sim.process_outputs(h_idx, out);
        }
        let out = sim.nodes[h_idx].state.summary_tick();
        sim.process_outputs(h_idx, out);
        for p in [0usize, 1, 3] {
            let sig = SignedEd::finalize_sig(&sim.all_schemes[p], &c2, true);
            let out = sim.nodes[j_idx]
                .state
                .vote(Participant::from_usize(p), Vote::Finalize(c2.clone(), sig));
            sim.process_outputs(j_idx, out);
        }
        let out = sim.nodes[j_idx].state.summary_tick();
        sim.process_outputs(j_idx, out);
        sim.pool.clear();

        for stater in [Participant::from_usize(j_idx), z] {
            let out = sim.nodes[p_idx]
                .state
                .statement(stater, Statement::Finalized(c2.clone()));
            sim.process_outputs(p_idx, out);
        }
        assert_eq!(sim.nodes[p_idx].state.highest_finalized(), &c2);
        sim.check_invariants();
        let p_journal_len_before_c1 = sim.nodes[p_idx].journal.len();

        // P ticks Have(0). Deliver between P and H only so H sends Finalization(c1) below P's floor v2.
        let out = sim.nodes[p_idx].state.summary_tick();
        sim.process_outputs(p_idx, out);
        deliver_pair(&mut sim, h_idx, p_idx);

        assert!(
            sim.nodes[p_idx].reported_certs.contains(&View::new(1)),
            "seed={seed}: expected P (floor v2) to report below-floor cert v1 (reported={:?})",
            sim.nodes[p_idx].reported_certs
        );
        assert_eq!(sim.nodes[p_idx].state.highest_finalized(), &c2);
        assert_eq!(
            sim.nodes[p_idx].journal.len(),
            p_journal_len_before_c1,
            "seed={seed}: below-floor cert v1 must not write any journal record at P"
        );
        sim.check_invariants();

        // Round 2: H advances to cert(c3), and H + Z push P's floor to c3 by W statements while
        // J still holds held = 2 (cert(c2)).
        for p in [0usize, 1, 3] {
            let sig = SignedEd::finalize_sig(&sim.all_schemes[p], &c3, true);
            let out = sim.nodes[h_idx]
                .state
                .vote(Participant::from_usize(p), Vote::Finalize(c3.clone(), sig));
            sim.process_outputs(h_idx, out);
        }
        sim.pool.clear();

        for stater in [Participant::from_usize(h_idx), z] {
            let out = sim.nodes[p_idx]
                .state
                .statement(stater, Statement::Finalized(c3.clone()));
            sim.process_outputs(p_idx, out);
        }
        assert_eq!(sim.nodes[p_idx].state.highest_finalized(), &c3);
        sim.check_invariants();
        let p_journal_len_before_c2 = sim.nodes[p_idx].journal.len();

        // P ticks Have(1). Deliver between P and J only so J sends Finalization(c2) below P's floor v3.
        let out = sim.nodes[p_idx].state.summary_tick();
        sim.process_outputs(p_idx, out);
        deliver_pair(&mut sim, j_idx, p_idx);

        assert!(
            sim.nodes[p_idx].reported_certs.contains(&View::new(2)),
            "seed={seed}: expected P (floor v3) to report below-floor cert v2 (reported={:?})",
            sim.nodes[p_idx].reported_certs
        );
        assert_eq!(sim.nodes[p_idx].state.highest_finalized(), &c3);
        assert_eq!(
            sim.nodes[p_idx].journal.len(),
            p_journal_len_before_c2,
            "seed={seed}: below-floor cert v2 must not write any journal record at P"
        );
        sim.check_invariants();
    }
}
