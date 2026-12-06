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
    types::{Batch, Candidate, Floor, Id, MAX_SUMMARY_BATCHES_PER_TICK, Record, Statement, Vote},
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
type SimHeldCert<F> = (Candidate<Sha256Digest>, Finalization<Scheme<PublicKey, F>, Sha256Digest>);
type PreNotarizedRow<F> = (usize, View, Vec<Vote<Sha256Digest, <F as Finalizer>::Signature>>);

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
    finalized: BTreeMap<View, Candidate<Sha256Digest>>,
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
            finalized: BTreeMap::new(),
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
        assert!(num_byzantine <= f, "byzantine count exceeds N3f1 fault bound");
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
                                    let mut votes: Vec<(Participant, F::Signature)> = entry
                                        .iter()
                                        .map(|(&p, s)| (p, s.clone()))
                                        .collect();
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
                            self.known_candidates.insert(candidate.id(), candidate.clone());
                            recorded_votes.push(Vote::Echo(candidate.clone()));
                        }
                        Record::Notarized { candidate, .. } => {
                            self.known_candidates.insert(candidate.id(), candidate.clone());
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
                            self.known_candidates.insert(candidate.id(), candidate.clone());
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
                        Record::Certified { .. } => {}
                        Record::Floor(candidate) => {
                            self.known_candidates.insert(candidate.id(), candidate.clone());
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
                    self.log(format!("node {} entered v{} (leader {})", idx, view, leader));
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
                        }
                        let in_journal = allow_journaled_finalization
                            && self.nodes[idx].journal.iter().any(|r| {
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
                    self.nodes[idx].pending_certify.retain(|(cv, _), _| *cv >= v);
                }
            }
        }
    }

    /// Faithful application ancestry check: `verify` and `certify` answer at `idx` only once
    /// every ancestor strictly above `idx`'s highest finalized view has been reported final or
    /// notarized at `idx`, and the ancestor at `highest_finalized.view()` matches it.
    fn has_ancestry_for_app(&self, idx: usize, candidate_id: &Id) -> bool {
        let Some(cand) = self.known_candidates.get(candidate_id) else {
            return false;
        };
        let node = &self.nodes[idx];
        let fin_view = node.state.highest_finalized().view();
        let mut pv = cand.parent_view;
        let mut pid = cand.parent_id;
        while pv > fin_view {
            let reported_fin = node.finalized.get(&pv).is_some_and(|fc| fc.id() == pid);
            let reported_not = node.notarized.get(&pv).is_some_and(|ids| ids.contains(&pid));
            if !reported_fin && !reported_not {
                return false;
            }
            let Some(parent) = self.known_candidates.get(&pid) else {
                return false;
            };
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

        // 4. View safety: any view directly finalized by Q Finalize votes has no conflicting
        //    notarized candidate or nullification at any honest node.
        for (&v, fin_c) in &all_finalized {
            let fin_id = fin_c.id();
            let directly_finalized = self.nodes.iter().any(|n| {
                n.journal.iter().any(|r| {
                    matches!(
                        r,
                        Record::Finalized { candidate, signers }
                            if candidate.view() == v
                                && (signers.is_finalization()
                                    || signers
                                        .receipt_signers()
                                        .is_some_and(|s| s.count() >= n.state.quorum()))
                    )
                })
            });
            if !directly_finalized {
                continue;
            }
            for node in &self.nodes {
                if node.nullified.contains(&v) || node.state.is_nullified(v) {
                    self.fail(&format!(
                        "VIEW SAFETY VIOLATION in v{}: node {} nullified a directly finalized view",
                        v, node.id
                    ));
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
                            v, cand.id(), fin_id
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

        match self.rng.random_range(0..7u8) {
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
                // Far-future view spam (tests K = 16 budget).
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
                                        let valid = !F::TRANSFER.finalizations() || self.rng.random_bool(0.75);
                                        let sig = F::finalize_sig(&self.all_schemes[bz_idx], &c, valid);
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
        let out = match msg.msg {
            WireMsg::Single(s) => self.nodes[msg.to].state.statement(msg.from, s),
            WireMsg::Batch(b) => self.nodes[msg.to].state.batch(msg.from, b),
        };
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
        assert!(
            out.len() <= MAX_SUMMARY_BATCHES_PER_TICK,
            "seed={}: summary_tick emitted {} batches > B={}",
            self.seed,
            out.len(),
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
                let out = self.nodes[idx].restart_from_journal(self.epoch, Floor::Genesis(self.genesis.payload));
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

            if seen_fin_views.len() >= min_new_finalizations && max_cv > start_max_cv && all_same_cv {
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
        let mut sim = Sim::<F>::new(10_000 + seed, 4, 1, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
        let r1 = Round::new(sim.epoch, View::new(1));
        let r2 = Round::new(sim.epoch, View::new(2));
        let byz = Participant::new(3);

        sim.drop_rate = 1.0;
        sim.fire_timeout(0, TimeoutReason::Advance);
        sim.fire_timeout(1, TimeoutReason::Advance);
        sim.fire_timeout(2, TimeoutReason::Advance);
        sim.pool.clear();

        let out = sim.nodes[0].state.vote(Participant::new(1), Vote::Nullify(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.vote(Participant::new(2), Vote::Nullify(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[1].state.vote(Participant::new(0), Vote::Nullify(r1));
        sim.process_outputs(1, out);
        let out = sim.nodes[1].state.vote(Participant::new(2), Vote::Nullify(r1));
        sim.process_outputs(1, out);
        let out = sim.nodes[0].state.vote(Participant::new(1), Vote::Nullified(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.vote(byz, Vote::Nullified(r1));
        sim.process_outputs(0, out);
        let out = sim.nodes[1].state.vote(Participant::new(0), Vote::Nullified(r1));
        sim.process_outputs(1, out);
        let out = sim.nodes[1].state.vote(byz, Vote::Nullified(r1));
        sim.process_outputs(1, out);

        sim.fire_timeout(0, TimeoutReason::Advance);
        sim.fire_timeout(1, TimeoutReason::Advance);
        sim.pool.clear();
        for &(target, peers) in &[(0usize, [1u32, 3]), (1usize, [0u32, 3])] {
            for p in peers {
                let out = sim.nodes[target].state.vote(Participant::new(p), Vote::Nullify(r2));
                sim.process_outputs(target, out);
            }
        }
        let out = sim.nodes[0].state.vote(Participant::new(1), Vote::Nullified(r2));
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
        let mut sim = Sim::<F>::new(20_000 + seed, 4, 0, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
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
                    if min_fin_now >= 5 || (!sim.deliver_random_message() && !sim.answer_one_app_call()) {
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
                                    !matches!(s, Statement::Finalize(_, _) | Statement::Finalized(_))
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
                let out = sim.nodes[i].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
                let (_, pre_v, ref pre_votes) = pre_notarized[i];
                if pre_votes.iter().any(|v| matches!(v, Vote::Notarize(_))) {
                    assert!(
                        !out.iter().any(|o| matches!(o, Output::Propose(ctx) if ctx.round.view() == pre_v)),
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
        let mut sim = Sim::<F>::new(45_000 + seed, 4, 1, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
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
        let out = sim.nodes[0].state.vote(Participant::new(1), Vote::Notarize(c1.clone()));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.vote(Participant::new(3), Vote::Notarize(c1));
        sim.process_outputs(0, out);
        let out = sim.nodes[0].state.certified(r1, payload, true);
        sim.process_outputs(0, out);
        sim.fire_timeout(2, TimeoutReason::Advance);
        sim.pool.clear();

        assert!(sim.nodes[0].state.own_votes(View::new(1)).iter().any(|v| matches!(v, Vote::Finalize(_, _))));
        assert!(sim.nodes[1].state.own_votes(View::new(1)).iter().any(|v| matches!(v, Vote::Notarize(_))));
        assert!(sim.nodes[2].state.own_votes(View::new(1)).iter().any(|v| matches!(v, Vote::Nullify(_))));

        for i in 0..3 {
            let out = sim.nodes[i].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
            assert!(!out.iter().any(|o| matches!(o, Output::Propose(ctx) if ctx.round.view() == View::new(1))));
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
        let mut sim = Sim::<F>::new(50_000 + seed, 4, 1, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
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
                let out = sim.nodes[target].state.vote(Participant::new(p), Vote::Notarize(c1.clone()));
                sim.process_outputs(target, out);
            }
        }
        sim.pool.clear();

        let out = sim.nodes[0].state.vote(Participant::new(1), Vote::Notarized(c1.clone()));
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
                let out = sim.nodes[target].state.vote(Participant::new(p), Vote::Nullify(r1));
                sim.process_outputs(target, out);
            }
        }
        for &(target, peers) in &[(1usize, [2u32, 3]), (2usize, [1u32, 3])] {
            for p in peers {
                let out = sim.nodes[target].state.vote(Participant::new(p), Vote::Nullified(r1));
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
                sim.enqueue(byz_leader, i, WireMsg::Single(Statement::Notarize(c.clone())));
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
                let notarized = votes.iter().filter(|v| matches!(v, Vote::Notarized(_))).count();
                assert!(echoes <= 3, "honest node exceeded Echo cap: {}", echoes);
                assert!(notarized <= 8, "honest node exceeded Notarized cap: {}", notarized);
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
                    !out.iter().any(|o| matches!(o, Output::Verify { .. } | Output::Broadcast(Vote::Notarize(_) | Vote::Echo(_) | Vote::Notarized(_) | Vote::Finalize(_, _)))),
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
            while sim.nodes.iter().any(|node| node.state.current_view() < byz_view) {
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
                    let out = sim.nodes[0].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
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
                let notarized = votes.iter().filter(|v| matches!(v, Vote::Notarized(_))).count();
                assert!(echoes <= 3, "seed={}: node {} sent {} Echoes > 3", seed, node.id, echoes);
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
        let mut sim = Sim::<F>::new(110_000 + seed, 7, 2, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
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
                let fin_cert = F::make_direct_finalized_cert(&sim.all_schemes, &[0, 1, 2, 3, 5], &chain[0]);
                sim.nodes[i].journal.push(Record::Finalized {
                    candidate: chain[0].clone(),
                    signers: fin_cert,
                });
                sim.nodes[i].finalized.insert(chain[0].view(), chain[0].clone());
            } else if i == 1 {
                let fin_cert = F::make_direct_finalized_cert(&sim.all_schemes, &[0, 1, 2, 3, 5], &chain[2]);
                sim.nodes[i].journal.push(Record::Finalized {
                    candidate: chain[2].clone(),
                    signers: fin_cert,
                });
                sim.nodes[i].finalized.insert(chain[2].view(), chain[2].clone());
            } else if i == 2 {
                let fin_cert = F::make_direct_finalized_cert(&sim.all_schemes, &[0, 1, 2, 3, 5], &chain[4]);
                sim.nodes[i].journal.push(Record::Finalized {
                    candidate: chain[4].clone(),
                    signers: fin_cert,
                });
                sim.nodes[i].finalized.insert(chain[4].view(), chain[4].clone());
            }
            let out = sim.nodes[i].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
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
fn run_sim_j_boot_and_restart_silent_leader<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        // Part 1: boot under silent leader of view 1.
        let mut sim = Sim::<F>::new(120_000 + seed, 4, 0, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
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
        let mut sim2 = Sim::<F>::new(125_000 + seed, 4, 0, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);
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
        let restart_out = sim2.nodes[active[2]].restart_from_journal(sim2.epoch, Floor::Genesis(sim2.genesis.payload));
        assert!(restart_out.iter().any(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(1))));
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
            s.replay(Record::Vote(Vote::Nullify(tip_cand.round))).unwrap();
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
            if cands.iter().all(|c| receiver.is_notarized(c.view(), &c.id())) {
                converged = true;
                break;
            }
        }
        assert!(
            converged,
            "seed={} (window={}): half-batch receiver failed to see all votes within 80 ticks",
            seed,
            window_len
        );
    }
}

/// a node restarted with an older configured floor keeps its journaled floor,
/// re-reports Finalized records above the configured floor, and never votes in a pruned view.
fn run_sim_l_restart_older_configured_floor<F: SimFinalizer>(seeds: u64) {
    for seed in 0..seeds {
        let mut sim = Sim::<F>::new(140_000 + seed, 4, 1, CertifyPolicy::AlwaysTrue, ByzantinePolicy::Silent);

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
                    if min_fin_now >= 5 || (!sim.deliver_random_message() && !sim.answer_one_app_call()) {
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
            assert!(sim.nodes[target].state.vote(Participant::new(3), Vote::Notarize(fake.clone())).is_empty());
            assert!(sim.nodes[target].state.vote(Participant::new(3), Vote::Notarized(fake)).is_empty());
            assert!(sim.nodes[target].state.vote(Participant::new(3), Vote::Nullified(r)).is_empty());
            assert!(sim.nodes[target].state.timeout(v, TimeoutReason::Advance).is_empty());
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
        Deliver { from: Participant, to: usize, msg: WireMsg<F> },
        ByzDeliver { from: Participant, stmt: Statement<Sha256Digest, F::Signature> },
        Propose { node: usize, view: View },
        Verify { node: usize, view: View, cand_id: Id },
        Certify { node: usize, round: Round, payload: Sha256Digest },
        Timeout { node: usize, view: View, reason: TimeoutReason },
        Summary { node: usize },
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
            let offset = if (seed + v.get()).is_multiple_of(2) { 1 } else { 2 };
            (leader + offset) % 3
        };

        let mut queue: BTreeMap<(u64, u64), Ev<F>> = BTreeMap::new();
        let mut seq: u64 = 0;
        let schedule = |q: &mut BTreeMap<(u64, u64), Ev<F>>, seq_ref: &mut u64, time: u64, ev: Ev<F>| {
            *seq_ref += 1;
            q.insert((time, *seq_ref), ev);
        };

        let mut next_nonce: u64 = 1;
        let mut finalized_by_node: [BTreeMap<View, Candidate<Sha256Digest>>; 3] = Default::default();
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
                        push(now + APP_DELAY, Ev::Propose { node: idx, view: ctx.round.view() });
                    }
                    Output::Verify { context, candidate_id, .. } => {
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
                        push(now + APP_DELAY, Ev::Certify { node: idx, round, payload });
                    }
                    Output::Entered { view, .. } => {
                        push(now + T_L, Ev::Timeout { node: idx, view, reason: TimeoutReason::Leader });
                        push(now + T_A, Ev::Timeout { node: idx, view, reason: TimeoutReason::Advance });
                    }
                    Output::Record(Record::Finalized { candidate, signers }) => {
                        if F::TRANSFER.finalizations() && signers.is_finalization() {
                            let fin: Finalization<Scheme<PublicKey, F>, Sha256Digest> = Finalization {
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
            dispatch_outputs(i, 0, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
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
                    };
                    dispatch_outputs(to, now, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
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
                        if from == leader_v && (leader_v.get() as usize) < 3 && byz_sent_notarize.insert(v) {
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
                    dispatch_outputs(node, now, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
                }
                Ev::Verify { node, view, cand_id } => {
                    let out = states[node].verified(view, cand_id, true);
                    dispatch_outputs(node, now, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
                }
                Ev::Certify { node, round, payload } => {
                    let out = states[node].certified(round, payload, true);
                    dispatch_outputs(node, now, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
                }
                Ev::Timeout { node, view, reason } => {
                    if states[node].current_view() == view {
                        let out = states[node].timeout(view, reason);
                        dispatch_outputs(node, now, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
                    }
                }
                Ev::Summary { node } => {
                    let out = states[node].summary_tick();
                    dispatch_outputs(node, now, out, &states, &mut finalized_by_node, &mut known_cands, &mut queue, &mut seq);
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
                    finalized_by_node.iter().map(|m| m.keys().collect::<Vec<_>>()).collect::<Vec<_>>()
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
                    sim.enqueue(byz, h, WireMsg::Single(Statement::Finalize(c1.clone(), bad_sig.clone())));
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
            assert!(!sim.held_certs.is_empty(), "seed={seed}: expected verified certificates");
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
                    let out = sim.nodes[target].state.vote(Participant::new(p), Vote::Notarize(c1.clone()));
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
                .find_map(|v| match v { Vote::Finalize(_, s) => Some(s), _ => None })
                .expect("node 0 cast Finalize");
            let sig1 = sim.nodes[1]
                .state
                .own_votes(View::new(1))
                .into_iter()
                .find_map(|v| match v { Vote::Finalize(_, s) => Some(s), _ => None })
                .expect("node 1 cast Finalize");
            let sig_byz = SignedEd::finalize_sig(&sim.all_schemes[3], &c1, true);

            if private_collector {
                // Byzantine collector assembles cert privately without delivering sig_byz to any honest node.
                let inner = sim.all_schemes[3]
                    .finalizer()
                    .assemble([
                        (Participant::new(0), sig0),
                        (Participant::new(1), sig1),
                        (Participant::new(3), sig_byz),
                    ].into_iter())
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
                let out = sim.nodes[0].state.vote(Participant::new(1), Vote::Finalize(c1.clone(), sig1));
                sim.process_outputs(0, out);
                let out = sim.nodes[0].state.vote(Participant::new(3), Vote::Finalize(c1, sig_byz));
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
/// - Z1 sends Notarize(p) to A, C, D, E so all four reach Q1(p), certify p, and lock (Finalize(p)),
///   holding N(p) = 4 < Q = 5.
/// - Z1 sends Finalize(p) to A only, so only A finalizes p and enters u + 1.
/// - L returns and receives W = 3 Finalized(p) statements from Z1, Z2, and A before any
///   Notarized(p)/Finalize(p) from C, D, E, adopting statement floor p with no own vote in u.
/// - Z1 and Z2 go silent. L must count N(p) at its floor view u and cast Notarized(p) on W,
///   unblocking locked C, D, E to leave view u and finalize views above u.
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

        // Deliver votes and answer verify/certify among A, C, D, E until quiescent in view u.
        sim.drain_steps(500);
        for &idx in &acde {
            assert_eq!(sim.nodes[idx].state.current_view(), u);
            assert_eq!(sim.nodes[idx].state.highest_finalized().view(), View::zero());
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
        assert_eq!(sim.nodes[a_idx].state.current_view(), View::new(2));
        for &idx in &cde {
            assert_eq!(sim.nodes[idx].state.current_view(), u);
            assert_eq!(sim.nodes[idx].state.highest_finalized().view(), View::zero());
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
            let out_l = sim.nodes[l_idx].state.batch(Participant::from_usize(a_idx), batch);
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
        assert!(
            sim.nodes[l_idx]
                .journal
                .iter()
                .any(|r| matches!(r, Record::Vote(Vote::Notarized(c)) if *c == p)),
            "seed={}: L must have journaled own Notarized(p) at floor view {u}",
            sim.seed
        );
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
