//! Randomized adversarial fuzz harness for the pure unsigned Simplex state machine.
//!
//! Exercises coordinated Byzantine senders, equivocating forks, Byzantine `Finalized` statements
//! for real chains, random restarts with crash cuts inside one output list, `certify` responses
//! above `cv` (both true and false), and statement-floor adoption without entering a view.
//! Checks per-node lock discipline, per-view Echo and Notarized bounds, honest Notarize evidence, durability ordering,
//! global chain agreement, and fair-suffix liveness.

use super::{
    scheme::{
        Certificate, Finalizer, Scheme, Signature, Signed, Unsigned, ed25519 as u_ed25519, fixture,
        signed_ed25519_fixture,
    },
    state::{Output, State, TimeoutReason},
    types::{
        Batch, Candidate, Floor, Id, MAX_SUMMARY_BATCHES_PER_TICK, Message, NullifiedBitmap,
        Record, Statement, Vote,
    },
};
use crate::{
    Viewable,
    simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        types::{Activity, Finalization},
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_codec::{DecodeExt as _, Encode as _};
use commonware_cryptography::{
    Sha256,
    certificate::Scheme as _,
    ed25519::{PublicKey, Signature as EdSig},
    sha256::Digest as D,
};
use commonware_parallel::Sequential;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::{BTreeMap, BTreeSet};

const FUZZ_NS: &[u8] = b"unsigned_simplex_fuzz_signed_finalize";

type SignedEd = Signed<u_ed25519::Scheme>;
type FuzzState<F> = State<PublicKey, D, RoundRobinElector<Scheme<PublicKey, F>>, F>;
type Out<F> = Output<PublicKey, D, F>;
type HeldCert<F> = (Candidate<D>, Finalization<Scheme<PublicKey, F>, D>);

trait FuzzFinalizer: Finalizer {
    fn make_fixture(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>);

    fn byz_finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        cand: &Candidate<D>,
        valid: bool,
    ) -> Self::Signature;
}

impl FuzzFinalizer for Unsigned {
    fn make_fixture(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = fixture(rng, n);
        (fx.schemes, fx.verifier)
    }

    fn byz_finalize_sig(
        _scheme: &Scheme<PublicKey, Self>,
        _cand: &Candidate<D>,
        _valid: bool,
    ) -> Self::Signature {
        Signature
    }
}

impl FuzzFinalizer for SignedEd {
    fn make_fixture(
        rng: &mut ChaCha8Rng,
        n: u32,
    ) -> (Vec<Scheme<PublicKey, Self>>, Scheme<PublicKey, Self>) {
        let fx = signed_ed25519_fixture(rng, FUZZ_NS, n);
        (fx.schemes, fx.verifier)
    }

    fn byz_finalize_sig(
        scheme: &Scheme<PublicKey, Self>,
        cand: &Candidate<D>,
        valid: bool,
    ) -> Self::Signature {
        let sig = scheme
            .finalizer()
            .sign(&cand.id())
            .expect("byzantine signer signs");
        if valid {
            sig
        } else {
            let mut bytes = sig.encode().to_vec();
            bytes[0] ^= 0xFF;
            EdSig::decode(bytes::Bytes::from(bytes)).expect("corrupted ed25519 sig decodes")
        }
    }
}

#[derive(Clone, Debug)]
enum Msg<F: Finalizer> {
    One(Statement<D, F::Signature>),
    Many(Batch<D, F::Signature>),
    Have(Round),
    Finalization(Finalization<Scheme<PublicKey, F>, D>),
}

struct Node<F: Finalizer> {
    scheme: Scheme<PublicKey, F>,
    state: FuzzState<F>,
    journal: Vec<Record<D, F::Signature, F::Certificate>>,
    propose: Option<View>,
    verify: Option<(View, Id)>,
    certify: Vec<(Round, D)>,
    // Every own vote ever journaled, keyed by view.
    notarize: BTreeMap<View, Id>,
    finalize: BTreeMap<View, Id>,
    nullify: BTreeSet<View>,
    nullified: BTreeSet<View>,
    echo: BTreeMap<View, BTreeSet<Id>>,
    notarized: BTreeMap<View, BTreeSet<Id>>,
    fast_facts: BTreeMap<View, BTreeSet<Id>>,
    certified_true: BTreeSet<(View, D)>,
    notarized_facts: BTreeMap<View, BTreeSet<Id>>,
    finalized: BTreeMap<View, Candidate<D>>,
    applied_cv: View,
    restarts: usize,
}

struct Harness<F: FuzzFinalizer> {
    seed: u64,
    rng: ChaCha8Rng,
    n: usize,
    h: usize,
    q: usize,
    genesis: Candidate<D>,
    all_schemes: Vec<Scheme<PublicKey, F>>,
    verifier: Scheme<PublicKey, F>,
    nodes: Vec<Node<F>>,
    pool: Vec<(Participant, usize, Msg<F>)>,
    known: BTreeMap<Id, Candidate<D>>,
    by_view: BTreeMap<View, Vec<Candidate<D>>>,
    all_final: BTreeMap<View, Candidate<D>>,
    /// Honest finalize signatures observed per candidate (lets Byzantine collectors assemble).
    honest_finalize_sigs: BTreeMap<Id, BTreeMap<Participant, F::Signature>>,
    /// Every verified finalization certificate assembled by any honest or Byzantine node.
    held_certs: Vec<HeldCert<F>>,
    stats: BTreeMap<&'static str, u64>,
    byz_on: bool,
    chaos: bool,
    log: Vec<String>,
}

fn make_state<F: Finalizer>(scheme: &Scheme<PublicKey, F>, genesis: &Candidate<D>) -> FuzzState<F> {
    let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
    State::with_floor(
        Epoch::new(0),
        scheme.clone(),
        elector,
        Floor::Genesis(genesis.payload),
    )
}

impl<F: FuzzFinalizer> Harness<F> {
    fn new(seed: u64, n: usize, byz: usize) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let (all_schemes, verifier) = F::make_fixture(&mut rng, n as u32);
        let genesis = Candidate::genesis(Epoch::new(0), D::from([0u8; 32]));
        let h = n - byz;
        let mut nodes = Vec::with_capacity(h);
        for scheme in all_schemes.iter().take(h) {
            let state = make_state(scheme, &genesis);
            nodes.push(Node {
                scheme: scheme.clone(),
                state,
                journal: Vec::new(),
                propose: None,
                verify: None,
                certify: Vec::new(),
                notarize: BTreeMap::new(),
                finalize: BTreeMap::new(),
                nullify: BTreeSet::new(),
                nullified: BTreeSet::new(),
                echo: BTreeMap::new(),
                notarized: BTreeMap::new(),
                fast_facts: BTreeMap::new(),
                certified_true: BTreeSet::new(),
                notarized_facts: BTreeMap::new(),
                finalized: BTreeMap::new(),
                applied_cv: View::zero(),
                restarts: 0,
            });
        }
        let q = nodes[0].state.quorum();
        let mut known = BTreeMap::new();
        known.insert(genesis.id(), genesis.clone());
        let mut harn = Self {
            seed,
            rng,
            n,
            h,
            q,
            genesis,
            all_schemes,
            verifier,
            nodes,
            pool: Vec::new(),
            known,
            by_view: BTreeMap::new(),
            all_final: BTreeMap::new(),
            honest_finalize_sigs: BTreeMap::new(),
            held_certs: Vec::new(),
            stats: BTreeMap::new(),
            byz_on: true,
            chaos: true,
            log: Vec::new(),
        };
        for i in 0..h {
            let out = harn.nodes[i].state.end_replay();
            harn.apply(i, out);
        }
        harn
    }

    fn stat(&mut self, k: &'static str) {
        *self.stats.entry(k).or_default() += 1;
    }

    fn fail(&self, why: String) -> ! {
        let mut s = format!(
            "FUZZ FAIL seed={} n={} h={}: {why}\n",
            self.seed, self.n, self.h
        );
        for line in self.log.iter().rev().take(120).rev() {
            s.push_str(line);
            s.push('\n');
        }
        for (i, nd) in self.nodes.iter().enumerate() {
            s.push_str(&format!(
                "node {i} cv={} hf=v{} restarts={} finalized={:?}\n",
                nd.state.current_view(),
                nd.state.highest_finalized().view(),
                nd.restarts,
                nd.finalized.keys().collect::<Vec<_>>()
            ));
        }
        panic!("{s}");
    }

    fn learn(&mut self, c: &Candidate<D>) {
        if self.known.insert(c.id(), c.clone()).is_none() {
            self.by_view.entry(c.view()).or_default().push(c.clone());
        }
    }

    fn fresh(&mut self) -> D {
        let mut b = [0u8; 32];
        self.rng.fill(&mut b[..]);
        D::from(b)
    }

    const fn certify_ok(p: &D) -> bool {
        !p.0[31].is_multiple_of(5)
    }

    const fn verify_ok(id: &Id) -> bool {
        !id.digest().0[0].is_multiple_of(16)
    }

    // Checks journal-derived parent and nullification evidence before an own Notarize is accepted.
    fn check_notarize_evidence(&self, i: usize, c: &Candidate<D>) {
        let j = &self.nodes[i].journal;
        let v = c.view();
        let w = c.parent_view;
        if w >= v {
            self.fail(format!(
                "node {i} notarized candidate with parent_view >= view"
            ));
        }
        let mut floor = self.genesis.clone();
        for r in j {
            if let Record::Finalized { candidate, .. } = r
                && candidate.view() > floor.view()
            {
                floor = candidate.clone();
            }
        }
        if w < floor.view() {
            self.fail(format!(
                "node {i} notarized v{v} with parent v{w} below floor v{}",
                floor.view()
            ));
        }
        if w == floor.view() {
            if c.parent_id != floor.id() {
                self.fail(format!(
                    "node {i} notarized v{v} on non-final candidate of floor view v{w}"
                ));
            }
        } else {
            let fin = j.iter().any(|r| {
                matches!(
                    r,
                    Record::Finalized { candidate, .. }
                        if candidate.view() == w && candidate.id() == c.parent_id
                )
            });
            let strong = j.iter().find_map(|r| match r {
                Record::Notarized { candidate, .. } | Record::Fast { candidate, .. }
                    if candidate.view() == w && candidate.id() == c.parent_id =>
                {
                    Some(candidate.clone())
                }
                _ => None,
            });
            let cert = strong.as_ref().is_some_and(|p| {
                j.iter().any(|r| {
                    matches!(
                        r,
                        Record::Certified { round, payload, success }
                            if round.view() == w && *payload == p.payload && *success
                    )
                })
            });
            if !fin && !cert {
                self.fail(format!(
                    "node {i} notarized v{v} without parent evidence at v{w} (strong={} certified={cert})",
                    strong.is_some()
                ));
            }
            // For a leader's own proposal (R1), a fast-only parent must not be excluded by a
            // total exit of view w (nullified(w) or another notarized and certified candidate).
            if !fin && Participant::from_usize(i) == self.nodes[i].state.leader(v) {
                let parent_notarized = j.iter().any(|r| {
                    matches!(
                        r,
                        Record::Notarized { candidate, .. }
                            if candidate.view() == w && candidate.id() == c.parent_id
                    )
                });
                if !parent_notarized {
                    let w_nullified = j
                        .iter()
                        .any(|r| matches!(r, Record::Nullified { round, .. } if round.view() == w));
                    let other_not_cert = j.iter().any(|r| {
                        if let Record::Notarized { candidate, .. } = r
                            && candidate.view() == w
                            && candidate.id() != c.parent_id
                        {
                            j.iter().any(|cr| {
                                matches!(
                                    cr,
                                    Record::Certified { round, payload, success }
                                        if round.view() == w
                                            && *payload == candidate.payload
                                            && *success
                                )
                            })
                        } else {
                            false
                        }
                    });
                    if w_nullified || other_not_cert {
                        self.fail(format!(
                            "node {i} leader proposed v{v} on excluded fast-only parent at v{w} (nullified={w_nullified} other_not_cert={other_not_cert})"
                        ));
                    }
                }
            }
        }
        for y in (w.get() + 1)..v.get() {
            let ok = j
                .iter()
                .any(|r| matches!(r, Record::Nullified { round, .. } if round.view().get() == y));
            if !ok {
                self.fail(format!(
                    "node {i} notarized v{v} parent v{w} without nullified(v{y})"
                ));
            }
        }
    }

    fn are_comparable(&self, a: &Candidate<D>, b: &Candidate<D>) -> bool {
        if a.view() == b.view() {
            return a == b;
        }
        let (lo, hi) = if a.view() < b.view() { (a, b) } else { (b, a) };
        let mut cur = hi.clone();
        while cur.view() > lo.view() {
            if cur.parent_view == lo.view() {
                return cur.parent_id == lo.id();
            }
            if cur.parent_view < lo.view() {
                return false;
            }
            let Some(p) = self.known.get(&cur.parent_id) else {
                return false;
            };
            cur = p.clone();
        }
        false
    }

    /// Checks that every held certificate is comparable with every honest finalized candidate.
    fn check_cert_comparability(&self) {
        for (cert_cand, _) in &self.held_certs {
            for honest_cand in self.all_final.values() {
                if !self.are_comparable(cert_cand, honest_cand) {
                    self.fail(format!(
                        "CERT SAFETY: certificate v{} ({}) conflicts with honest final v{} ({})",
                        cert_cand.view(),
                        cert_cand.id(),
                        honest_cand.view(),
                        honest_cand.id()
                    ));
                }
            }
        }
    }

    fn record_verified_cert(&mut self, cand: Candidate<D>, cert: Certificate<F::Certificate>) {
        let fin = Finalization {
            proposal: cand.proposal(),
            certificate: cert,
        };
        if !fin.verify(&mut self.rng, &self.verifier, &Sequential) {
            self.fail(format!(
                "assembled certificate for v{} failed verification",
                cand.view()
            ));
        }
        if !self.held_certs.iter().any(|(c, _)| c.id() == cand.id()) {
            self.held_certs.push((cand, fin));
            self.stat("verified_certs");
        }
        self.check_cert_comparability();
    }

    fn on_own_vote(&mut self, i: usize, vote: &Vote<D, F::Signature>) {
        let v = vote.view();
        match vote {
            Vote::Notarize(c) => {
                let id = c.id();
                if self.nodes[i].notarize.contains_key(&v) {
                    self.fail(format!("node {i} second Notarize record in v{v}"));
                }
                if self.nodes[i].nullify.contains(&v) {
                    self.fail(format!("node {i} Notarize after Nullify in v{v}"));
                }
                if self.nodes[i].finalize.get(&v).is_some_and(|f| *f != id) {
                    self.fail(format!(
                        "LOCK: node {i} Notarize(c') after Finalize(c) in v{v}"
                    ));
                }
                self.check_notarize_evidence(i, c);
                self.nodes[i].notarize.insert(v, id);
                self.stat("own_notarize");
            }
            Vote::Echo(c) => {
                let id = c.id();
                if self.nodes[i].finalize.get(&v).is_some_and(|f| *f != id) {
                    self.fail(format!("LOCK: node {i} Echo(c') after Finalize(c) in v{v}"));
                }
                let set = self.nodes[i].echo.entry(v).or_default();
                let fresh = set.insert(id);
                let len = set.len();
                if !fresh {
                    self.fail(format!("node {i} duplicate Echo record in v{v}"));
                }
                if len > 3 {
                    self.fail(format!(
                        "Echo bound: node {i} sent {len} Echo votes in v{v}"
                    ));
                }
                self.stat("own_echo");
            }
            Vote::Notarized(c) => {
                let set = self.nodes[i].notarized.entry(v).or_default();
                let fresh = set.insert(c.id());
                let len = set.len();
                if !fresh {
                    self.fail(format!("node {i} duplicate Notarized record in v{v}"));
                }
                if len > 8 {
                    self.fail(format!(
                        "Notarized bound: node {i} sent {len} Notarized votes in v{v}"
                    ));
                }
                if len > 1 {
                    self.stat("own_notarized_2nd_candidate");
                }
            }
            Vote::Nullify(_) => {
                if self.nodes[i].finalize.contains_key(&v) {
                    self.fail(format!("LOCK: node {i} Nullify after Finalize in v{v}"));
                }
                if !self.nodes[i].nullify.insert(v) {
                    self.fail(format!("node {i} duplicate Nullify record in v{v}"));
                }
                self.stat("own_nullify");
            }
            Vote::Nullified(_) => {
                if !self.nodes[i].nullified.insert(v) {
                    self.fail(format!("node {i} duplicate Nullified record in v{v}"));
                }
            }
            Vote::Finalize(c, sig) => {
                let id = c.id();
                let nd = &self.nodes[i];
                if nd.finalize.contains_key(&v) {
                    self.fail(format!("node {i} second Finalize in v{v}"));
                }
                if nd.nullify.contains(&v) {
                    self.fail(format!("LOCK: node {i} Finalize after Nullify in v{v}"));
                }
                if nd.nullified.contains(&v) {
                    self.fail(format!("node {i} Finalize after own Nullified in v{v}"));
                }
                if nd.notarize.get(&v).is_some_and(|x| *x != id) {
                    self.fail(format!(
                        "LOCK: node {i} Finalize(c) after Notarize(c') in v{v}"
                    ));
                }
                if nd.echo.get(&v).is_some_and(|s| s.iter().any(|x| *x != id)) {
                    self.fail(format!("LOCK: node {i} Finalize(c) after Echo(c') in v{v}"));
                }
                if nd
                    .notarized
                    .get(&v)
                    .is_some_and(|s| s.iter().any(|x| *x != id))
                {
                    self.fail(format!("node {i} Finalize(c) after Notarized(c') in v{v}"));
                }
                if !nd.notarize.contains_key(&v) {
                    self.stat("d12_finalize_without_own_notarize");
                }
                self.nodes[i].finalize.insert(v, id);
                self.stat("own_finalize");
                // Track honest Finalize signatures so Byzantine collectors can also assemble.
                if F::TRANSFER.finalizations() {
                    let entry = self.honest_finalize_sigs.entry(id).or_default();
                    entry.insert(Participant::from_usize(i), sig.clone());
                    let byz_count = self.n - self.h;
                    if entry.len() + byz_count >= self.q {
                        let mut votes: Vec<(Participant, F::Signature)> =
                            entry.iter().map(|(&p, s)| (p, s.clone())).collect();
                        for (bz, scheme) in self
                            .all_schemes
                            .iter()
                            .enumerate()
                            .take(self.n)
                            .skip(self.h)
                        {
                            votes.push((
                                Participant::from_usize(bz),
                                F::byz_finalize_sig(scheme, c, true),
                            ));
                        }
                        if let Some(inner) = self.verifier.finalizer().assemble(votes.into_iter()) {
                            let cert = Certificate::finalization(c.parent_id, inner);
                            self.record_verified_cert(c.clone(), cert);
                        }
                    }
                }
            }
        }
    }

    fn on_finalized(&mut self, i: usize, c: &Candidate<D>, by_votes: bool) {
        let v = c.view();
        if let Some(prev) = self.nodes[i].finalized.insert(v, c.clone())
            && prev != *c
        {
            self.fail(format!("node {i} finalized two candidates in v{v}"));
        }
        if by_votes {
            self.stat("final_by_votes");
        } else {
            self.stat("final_by_statements");
        }
        if let Some(prev) = self.all_final.get(&v)
            && prev != c
        {
            self.fail(format!(
                "AGREEMENT: two honest nodes finalized different candidates in v{v}"
            ));
        }
        self.all_final.insert(v, c.clone());

        // Check global parent_id chain agreement across all finalized candidates.
        let list: Vec<_> = self.all_final.values().cloned().collect();
        for pair in list.windows(2) {
            let (lo, hi) = (&pair[0], &pair[1]);
            let mut cur = hi.clone();
            loop {
                if cur.parent_view < lo.view() {
                    self.fail(format!(
                        "CHAIN: finalized v{} skips finalized v{}",
                        hi.view(),
                        lo.view()
                    ));
                }
                if cur.parent_view == lo.view() {
                    if cur.parent_id != lo.id() {
                        self.fail(format!(
                            "CHAIN: finalized v{} does not descend from finalized v{}",
                            hi.view(),
                            lo.view()
                        ));
                    }
                    break;
                }
                match self.known.get(&cur.parent_id) {
                    Some(p) => cur = p.clone(),
                    None => self.fail(format!(
                        "CHAIN: unknown ancestor below finalized v{}",
                        hi.view()
                    )),
                }
            }
        }
        self.check_cert_comparability();
    }

    fn restart(&mut self, i: usize) {
        let scheme = self.nodes[i].scheme.clone();
        let mut fresh = make_state(&scheme, &self.genesis);
        let journal = self.nodes[i].journal.clone();
        let mut journal_max_fin = View::zero();
        for r in journal {
            if let Record::Finalized { ref candidate, .. } = r
                && candidate.view() > journal_max_fin
            {
                journal_max_fin = candidate.view();
            }
            if let Err(e) = fresh.replay(r.clone()) {
                self.fail(format!("node {i} journal failed to replay: {e:?} on {r:?}"));
            }
        }
        let nd = &mut self.nodes[i];
        nd.propose = None;
        nd.verify = None;
        nd.certify.clear();
        nd.applied_cv = View::zero();
        nd.restarts += 1;
        let before_cv = nd.state.current_view();
        let out = fresh.end_replay();
        if fresh.highest_finalized().view() < journal_max_fin {
            self.fail(format!(
                "node {i} restart rolled floor back from v{journal_max_fin} to v{}",
                fresh.highest_finalized().view()
            ));
        }
        self.nodes[i].state = fresh;
        self.log.push(format!(
            "node {i} RESTART cv {before_cv} -> {}",
            self.nodes[i].state.current_view()
        ));
        self.stat("restarts");
        self.apply_inner(i, out, None);
    }

    fn apply(&mut self, i: usize, outs: Vec<Out<F>>) {
        let cut = if self.chaos && !outs.is_empty() && self.rng.random_bool(0.02) {
            Some(self.rng.random_range(0..outs.len()))
        } else {
            None
        };
        self.apply_inner(i, outs, cut);
    }

    fn apply_inner(&mut self, i: usize, outs: Vec<Out<F>>, cut: Option<usize>) {
        let me = Participant::from_usize(i);
        let mut recorded: Vec<Vote<D, F::Signature>> = Vec::new();
        for (k, o) in outs.into_iter().enumerate() {
            if cut == Some(k) {
                self.stat("crash_cuts");
                self.log.push(format!("node {i} CRASH CUT at output {k}"));
                self.restart(i);
                return;
            }
            match o {
                Output::Record(rec) => {
                    match &rec {
                        Record::Vote(v) => {
                            if let Some(c) = v.candidate() {
                                self.learn(c);
                            }
                            self.on_own_vote(i, v);
                            recorded.push(v.clone());
                        }
                        Record::Echo { candidate, .. } => {
                            self.learn(candidate);
                            let v = Vote::Echo(candidate.clone());
                            self.on_own_vote(i, &v);
                            recorded.push(v);
                        }
                        Record::Fast { candidate, .. } => {
                            self.learn(candidate);
                            let fv = candidate.view();
                            let fid = candidate.id();
                            let nd = &self.nodes[i];
                            if fv != nd.applied_cv {
                                self.fail(format!(
                                    "node {i} wrote Record::Fast for v{fv} while applied_cv is v{}",
                                    nd.applied_cv
                                ));
                            }
                            if nd.fast_facts.get(&fv).is_some_and(|s| !s.is_empty()) {
                                self.fail(format!("node {i} wrote second Record::Fast for v{fv}"));
                            }
                            let has_own_not =
                                nd.notarized.get(&fv).is_some_and(|s| s.contains(&fid));
                            let has_own_g12 = nd.notarize.get(&fv) == Some(&fid)
                                || nd.echo.get(&fv).is_some_and(|s| s.contains(&fid));
                            if !has_own_not || !has_own_g12 {
                                self.fail(format!(
                                    "node {i} wrote Record::Fast for v{fv} before own Notarized ({has_own_not}) and Notarize/Echo ({has_own_g12})"
                                ));
                            }
                            self.nodes[i].fast_facts.entry(fv).or_default().insert(fid);
                        }
                        Record::Certified {
                            round,
                            payload,
                            success,
                        } => {
                            if *success {
                                self.nodes[i]
                                    .certified_true
                                    .insert((round.view(), *payload));
                            }
                        }
                        Record::Notarized { candidate, .. } => {
                            self.learn(candidate);
                            self.nodes[i]
                                .notarized_facts
                                .entry(candidate.view())
                                .or_default()
                                .insert(candidate.id());
                        }
                        Record::Finalized { candidate, signers } => {
                            self.learn(candidate);
                            let by_votes = signers.is_finalization()
                                || signers
                                    .receipt_signers()
                                    .is_some_and(|s| s.count() >= self.q);
                            let c = candidate.clone();
                            let cert_opt = signers.is_finalization().then(|| signers.clone());
                            self.log
                                .push(format!("node {i} FINAL v{} by_votes={by_votes}", c.view()));
                            self.nodes[i].journal.push(rec);
                            if let Some(cert) = cert_opt {
                                self.record_verified_cert(c.clone(), cert);
                            }
                            self.on_finalized(i, &c, by_votes);
                            continue;
                        }
                        _ => {}
                    }
                    self.nodes[i].journal.push(rec);
                }
                Output::Broadcast(v) => {
                    if !recorded.contains(&v) {
                        self.fail(format!("node {i} broadcast without record {v:?}"));
                    }
                    for to in 0..self.h {
                        if to != i {
                            self.pool
                                .push((me, to, Msg::One(Statement::from(v.clone()))));
                        }
                    }
                }
                Output::BroadcastBatch(b) => {
                    for s in b.statements() {
                        if let Statement::Notarize(c)
                        | Statement::Echo(c)
                        | Statement::Notarized(c)
                        | Statement::Finalize(c, _)
                        | Statement::Finalized(c) = s
                        {
                            let c = c.clone();
                            self.learn(&c);
                        }
                    }
                    for to in 0..self.h {
                        if to != i {
                            self.pool.push((me, to, Msg::Many(b.clone())));
                        }
                    }
                }
                Output::BroadcastHave(round) => {
                    for to in 0..self.h {
                        if to != i {
                            self.pool.push((me, to, Msg::Have(round)));
                        }
                    }
                }
                Output::Send { to, message } => {
                    let to_idx = to.get() as usize;
                    if to_idx < self.h && to_idx != i {
                        let msg = match message {
                            Message::Batch(b) => Msg::Many(b),
                            Message::Have(r) => Msg::Have(r),
                            Message::Finalization(f) => Msg::Finalization(f),
                        };
                        self.pool.push((me, to_idx, msg));
                    }
                }
                Output::Report(Activity::Finalization(fin)) => {
                    if F::TRANSFER.finalizations() {
                        if !fin.certificate.is_finalization() {
                            self.fail(format!("node {i} reported Receipt in signed variant"));
                        }
                        if !fin.verify(&mut self.rng, &self.verifier, &Sequential) {
                            self.fail(format!(
                                "node {i} reported unverifiable finalization for v{}",
                                fin.view()
                            ));
                        }
                    }
                }
                Output::Relay { .. } | Output::Report(_) | Output::Pruned(_) => {}
                Output::Propose(ctx) => self.nodes[i].propose = Some(ctx.round.view()),
                Output::Verify {
                    context,
                    candidate_id,
                    ..
                } => self.nodes[i].verify = Some((context.round.view(), candidate_id)),
                Output::Certify { round, payload } => self.nodes[i].certify.push((round, payload)),
                Output::Entered { view, .. } => {
                    self.nodes[i].applied_cv = view;
                    self.nodes[i].propose = None;
                    self.nodes[i].verify = None;
                    self.log.push(format!("node {i} entered v{view}"));
                }
                Output::Block { sender, reason } => {
                    if (sender.get() as usize) < self.h {
                        self.fail(format!(
                            "honest node {i} blocked honest {sender} for {reason:?}"
                        ));
                    }
                    self.stat("blocks_of_byzantine");
                }
            }
        }
    }

    fn deliver(&mut self) -> bool {
        if self.pool.is_empty() {
            return false;
        }
        let pos = self.rng.random_range(0..self.pool.len());
        let dup = self.chaos && self.rng.random_bool(0.05);
        let (from, to, msg) = if dup {
            self.pool[pos].clone()
        } else {
            self.pool.swap_remove(pos)
        };
        let before_cv = self.nodes[to].state.current_view();
        let before_hf = self.nodes[to].state.highest_finalized().view();
        let out = match msg {
            Msg::One(s) => self.nodes[to].state.statement(from, s),
            Msg::Many(b) => self.nodes[to].state.batch(from, b),
            Msg::Have(r) => self.nodes[to].state.have(from, r),
            Msg::Finalization(f) => self.nodes[to].state.finalization(from, f),
        };
        let after_cv = self.nodes[to].state.current_view();
        let after_hf = self.nodes[to].state.highest_finalized().view();
        if after_hf > before_hf && after_cv == before_cv {
            self.stat("floor_adopted_same_cv");
        }
        self.apply(to, out);
        true
    }

    /// Returns whether node `i` knows the ancestry from `candidate_id` back to its highest
    /// finalized candidate.
    fn has_ancestry_for_app(&self, i: usize, candidate_id: &Id) -> bool {
        let Some(cand) = self.known.get(candidate_id) else {
            return false;
        };
        let node = &self.nodes[i];
        let fin_view = node.state.highest_finalized().view();
        let mut pv = cand.parent_view;
        let mut pid = cand.parent_id;
        while pv > fin_view {
            let Some(parent) = self.known.get(&pid) else {
                return false;
            };
            let known_fin = node.finalized.get(&pv).is_some_and(|fc| fc.id() == pid);
            let known_not = node
                .notarized_facts
                .get(&pv)
                .is_some_and(|ids| ids.contains(&pid));
            let known_fast_cert = node
                .fast_facts
                .get(&pv)
                .is_some_and(|ids| ids.contains(&pid))
                && node.certified_true.contains(&(pv, parent.payload));
            if !known_fin && !known_not && !known_fast_cert {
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

    fn app(&mut self) -> bool {
        let mut opts = Vec::new();
        for (i, node) in self.nodes.iter().enumerate().take(self.h) {
            if node.propose.is_some() {
                opts.push((i, 0));
            }
            if let Some((_, id)) = node.verify
                && self.has_ancestry_for_app(i, &id)
            {
                opts.push((i, 1));
            }
            if !node.certify.is_empty() {
                opts.push((i, 2));
            }
        }
        if opts.is_empty() {
            return false;
        }
        let (i, k) = opts[self.rng.random_range(0..opts.len())];
        let out = match k {
            0 => {
                let v = self.nodes[i].propose.take().unwrap();
                let p = if self.chaos && self.rng.random_bool(0.03) {
                    None
                } else {
                    Some(self.fresh())
                };
                self.nodes[i].state.proposed(v, p)
            }
            1 => {
                let (v, id) = self.nodes[i].verify.take().unwrap();
                self.nodes[i].state.verified(v, id, Self::verify_ok(&id))
            }
            _ => {
                let cv = self.nodes[i].state.current_view();
                let above_pos = self.nodes[i]
                    .certify
                    .iter()
                    .position(|(r, _)| r.view() > cv);
                let pos = if let Some(p) = above_pos.filter(|_| self.rng.random_bool(0.75)) {
                    p
                } else {
                    self.rng.random_range(0..self.nodes[i].certify.len())
                };
                let (round, payload) = self.nodes[i].certify.swap_remove(pos);
                let ok = Self::certify_ok(&payload);
                if round.view() > self.nodes[i].state.current_view() {
                    self.stat("certify_above_cv");
                    if !ok {
                        self.stat("certify_false_above_cv");
                    }
                }
                self.nodes[i].state.certified(round, payload, ok)
            }
        };
        self.apply(i, out);
        true
    }

    fn max_cv(&self) -> u64 {
        self.nodes
            .iter()
            .map(|n| n.state.current_view().get())
            .max()
            .unwrap()
    }

    fn min_cv(&self) -> u64 {
        self.nodes
            .iter()
            .map(|n| n.state.current_view().get())
            .min()
            .unwrap()
    }

    fn pick_known_near(&mut self) -> Option<Candidate<D>> {
        let hi = self.max_cv() + 1;
        let lo = self.min_cv().saturating_sub(2).max(1);
        let v = View::new(self.rng.random_range(lo..=hi));
        let list = self.by_view.get(&v)?;
        Some(list[self.rng.random_range(0..list.len())].clone())
    }

    fn subset(&mut self) -> Vec<usize> {
        let mut out = Vec::new();
        for i in 0..self.h {
            if self.rng.random_bool(0.6) {
                out.push(i);
            }
        }
        out
    }

    fn byz(&mut self) {
        if self.h == self.n {
            return;
        }
        let e = Epoch::new(0);
        let b = Participant::from_usize(self.rng.random_range(self.h..self.n));
        match self.rng.random_range(0..10u8) {
            0 | 1 => {
                // Fork: new candidates on a plausible parent, proposed by a Byzantine leader if it leads.
                let v = View::new(self.rng.random_range(self.min_cv()..=self.max_cv() + 1));
                let leader = self.nodes[0].state.leader(v);
                let from = if (leader.get() as usize) >= self.h {
                    leader
                } else {
                    b
                };
                let parents: Vec<Candidate<D>> = self
                    .known
                    .values()
                    .filter(|c| c.view() < v && c.view().get() + 4 >= v.get())
                    .cloned()
                    .collect();
                if parents.is_empty() {
                    return;
                }
                let k = self.rng.random_range(1..=2usize);
                let mut cands = Vec::new();
                for _ in 0..k {
                    let p = parents[self.rng.random_range(0..parents.len())].clone();
                    let payload = self.fresh();
                    let c = Candidate::new(Round::new(e, v), p.view(), p.id(), payload);
                    self.learn(&c);
                    cands.push(c);
                }
                for to in 0..self.h {
                    let c = cands[self.rng.random_range(0..cands.len())].clone();
                    self.pool.push((from, to, Msg::One(Statement::Notarize(c))));
                }
                self.stat("byz_forks");
            }
            2..=5 => {
                // Coordinated Byzantine support for one known candidate across all Byzantine senders.
                let Some(c) = self.pick_known_near() else {
                    return;
                };
                for bz in self.h..self.n {
                    if !self.rng.random_bool(0.8) {
                        continue;
                    }
                    let from = Participant::from_usize(bz);
                    for to in self.subset() {
                        let s = match self.rng.random_range(0..5u8) {
                            0 => Statement::Notarize(c.clone()),
                            1 => Statement::Echo(c.clone()),
                            2 | 4 => Statement::Notarized(c.clone()),
                            _ => {
                                let valid =
                                    !F::TRANSFER.finalizations() || self.rng.random_bool(0.5);
                                let sig = F::byz_finalize_sig(&self.all_schemes[bz], &c, valid);
                                Statement::Finalize(c.clone(), sig)
                            }
                        };
                        self.pool.push((from, to, Msg::One(s)));
                    }
                }
            }
            6 => {
                let v = View::new(
                    self.rng
                        .random_range(self.min_cv().saturating_sub(2).max(1)..=self.max_cv() + 2),
                );
                let r = Round::new(e, v);
                for bz in self.h..self.n {
                    let from = Participant::from_usize(bz);
                    for to in self.subset() {
                        let s = if self.rng.random_bool(0.5) {
                            Statement::Nullify(r)
                        } else {
                            Statement::Nullified(r)
                        };
                        self.pool.push((from, to, Msg::One(s)));
                    }
                }
            }
            7 | 8 => {
                // Byzantine Finalized statement for a real known candidate or a fresh child of one.
                let Some(c) = self.pick_known_near() else {
                    return;
                };
                let d = if self.rng.random_bool(0.5) {
                    c
                } else {
                    let payload = self.fresh();
                    let d = Candidate::new(
                        Round::new(e, View::new(c.view().get() + self.rng.random_range(1..4))),
                        c.view(),
                        c.id(),
                        payload,
                    );
                    self.learn(&d);
                    d
                };
                for bz in self.h..self.n {
                    let from = Participant::from_usize(bz);
                    for to in self.subset() {
                        self.pool
                            .push((from, to, Msg::One(Statement::Finalized(d.clone()))));
                    }
                }
            }
            _ => {
                let base = self.rng.random_range(1..=self.max_cv() + 3);
                let views: Vec<View> = (0..6)
                    .filter(|_| self.rng.random_bool(0.5))
                    .map(|o| View::new(base + o))
                    .collect();
                for bm in NullifiedBitmap::from_views(e, &views) {
                    for to in self.subset() {
                        self.pool
                            .push((b, to, Msg::One(Statement::NullifiedBitmap(bm.clone()))));
                    }
                }
                // Under signed-finalize, also inject garbage Have values and stale or invalid
                // Finalization messages.
                if F::TRANSFER.finalizations() {
                    for to in self.subset() {
                        if self.rng.random_bool(0.5) {
                            let hv_epoch = if self.rng.random_bool(0.2) {
                                Epoch::new(e.get() + 1)
                            } else {
                                e
                            };
                            let hv = View::new(self.rng.random_range(0..=self.max_cv() + 10));
                            self.pool.push((b, to, Msg::Have(Round::new(hv_epoch, hv))));
                        } else if !self.held_certs.is_empty() && self.rng.random_bool(0.5) {
                            let (_, fin) =
                                &self.held_certs[self.rng.random_range(0..self.held_certs.len())];
                            self.pool.push((b, to, Msg::Finalization(fin.clone())));
                        } else {
                            let bad_v = View::new(self.rng.random_range(0..=self.max_cv() + 2));
                            let bad_parent = if bad_v.is_zero() {
                                View::zero()
                            } else {
                                View::new(self.rng.random_range(0..=bad_v.get()))
                            };
                            let prop = crate::simplex::types::Proposal::new(
                                Round::new(e, bad_v),
                                bad_parent,
                                self.fresh(),
                            );
                            let receipt = Certificate::new(self.n as u32, [b]).expect("valid");
                            self.pool.push((
                                b,
                                to,
                                Msg::Finalization(Finalization {
                                    proposal: prop,
                                    certificate: receipt,
                                }),
                            ));
                        }
                    }
                }
            }
        }
    }

    fn timeout(&mut self, i: usize, reason: TimeoutReason) {
        let v = self.nodes[i].state.current_view();
        let out = self.nodes[i].state.timeout(v, reason);
        self.apply(i, out);
    }

    fn tick(&mut self, i: usize) {
        let out = self.nodes[i].state.summary_tick();
        let batch_count = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastBatch(_)))
            .count();
        if batch_count > MAX_SUMMARY_BATCHES_PER_TICK {
            self.fail(format!("summary tick emitted {batch_count} batches"));
        }
        let have_count = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastHave(_)))
            .count();
        if have_count > usize::from(F::TRANSFER.finalizations()) {
            self.fail(format!("summary tick emitted {have_count} Have messages"));
        }
        self.apply(i, out);
    }

    fn check_map_bounds(&self) {
        for node in &self.nodes {
            node.state.assert_statement_finality_bounds();
        }
    }

    fn adversarial(&mut self, steps: usize) {
        for step in 0..steps {
            if step % 50 == 0 {
                self.check_map_bounds();
            }
            let roll = self.rng.random_range(0..100u8);
            if roll < 40 {
                if !self.deliver() {
                    self.app();
                }
            } else if roll < 60 {
                if !self.app() {
                    self.deliver();
                }
            } else if roll < 78 {
                if self.byz_on {
                    self.byz();
                }
            } else if roll < 86 {
                let i = self.rng.random_range(0..self.h);
                self.tick(i);
            } else if roll < 92 {
                let i = self.rng.random_range(0..self.h);
                let r = if self.rng.random_bool(0.5) {
                    TimeoutReason::Leader
                } else {
                    TimeoutReason::Advance
                };
                self.timeout(i, r);
            } else if roll < 95 {
                let i = self.rng.random_range(0..self.h);
                self.restart(i);
            } else if !self.pool.is_empty() {
                let pos = self.rng.random_range(0..self.pool.len());
                self.pool.swap_remove(pos);
            }
        }
    }

    /// Fair suffix: no Byzantine input, no loss, no restarts. Expects every honest node to
    /// finalize at least `want` views above the highest finalized view at suffix start.
    fn fair(&mut self, want: u64) -> bool {
        self.chaos = false;
        self.byz_on = false;
        let h = self.h;
        self.pool.retain(|(from, _, _)| (from.get() as usize) < h);
        let start_max = self
            .nodes
            .iter()
            .map(|n| n.state.highest_finalized().view().get())
            .max()
            .unwrap();
        for round in 0..400 {
            for _ in 0..4000 {
                if !(self.deliver() || self.app()) {
                    break;
                }
            }
            if self
                .nodes
                .iter()
                .all(|n| n.state.highest_finalized().view().get() >= start_max + want)
            {
                return true;
            }
            for _ in 0..2 {
                for i in 0..self.h {
                    self.tick(i);
                }
                for _ in 0..4000 {
                    if !(self.deliver() || self.app()) {
                        break;
                    }
                }
            }
            if self
                .nodes
                .iter()
                .all(|n| n.state.highest_finalized().view().get() >= start_max + want)
            {
                return true;
            }
            if self.pool.is_empty() {
                for i in 0..self.h {
                    self.timeout(i, TimeoutReason::Leader);
                }
                for _ in 0..4000 {
                    if !(self.deliver() || self.app()) {
                        break;
                    }
                }
                if self.pool.is_empty() && round % 2 == 1 {
                    for i in 0..self.h {
                        self.timeout(i, TimeoutReason::Advance);
                    }
                }
            }
        }
        false
    }
}

fn run_fuzz<F: FuzzFinalizer>(
    n: usize,
    byz: usize,
    seeds: std::ops::Range<u64>,
    steps: usize,
) -> BTreeMap<&'static str, u64> {
    let mut total: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in seeds {
        let mut h = Harness::<F>::new(seed, n, byz);
        h.adversarial(steps);
        h.check_map_bounds();
        assert!(
            h.fair(2),
            "liveness failure in fuzz seed={seed} n={n} byz={byz}"
        );
        h.check_cert_comparability();
        for (k, v) in &h.stats {
            *total.entry(k).or_default() += v;
        }
    }
    total
}

#[test]
fn fuzz_n4_coordinated_byz_restarts_and_crash_cuts() {
    let stats = run_fuzz::<Unsigned>(4, 1, 0..1000, 500);
    assert!(*stats.get("d12_finalize_without_own_notarize").unwrap_or(&0) > 0);
    assert!(*stats.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*stats.get("restarts").unwrap_or(&0) > 0);
    assert!(*stats.get("byz_forks").unwrap_or(&0) > 0);
    assert!(*stats.get("certify_above_cv").unwrap_or(&0) > 0);
    assert!(*stats.get("certify_false_above_cv").unwrap_or(&0) > 0);
    assert!(*stats.get("floor_adopted_same_cv").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n5_n6_coordinated_byz_restarts_and_crash_cuts() {
    let s5 = run_fuzz::<Unsigned>(5, 1, 0..250, 700);
    let s6 = run_fuzz::<Unsigned>(6, 1, 0..250, 700);
    assert!(*s5.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*s6.get("crash_cuts").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n7_coordinated_byz_restarts_and_crash_cuts() {
    let stats = run_fuzz::<Unsigned>(7, 2, 0..350, 800);
    assert!(*stats.get("d12_finalize_without_own_notarize").unwrap_or(&0) > 0);
    assert!(*stats.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*stats.get("byz_forks").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n4_long_runs() {
    let stats = run_fuzz::<Unsigned>(4, 1, 5000..5200, 2500);
    assert!(*stats.get("final_by_statements").unwrap_or(&0) > 0);
    assert!(*stats.get("final_by_votes").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_signed_n4_n5_n6_n7_coordinated_byz_restarts_and_certs() {
    let s4 = run_fuzz::<SignedEd>(4, 1, 0..60, 450);
    assert!(*s4.get("verified_certs").unwrap_or(&0) > 0);
    assert!(*s4.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*s4.get("restarts").unwrap_or(&0) > 0);
    assert!(*s4.get("byz_forks").unwrap_or(&0) > 0);
    assert!(*s4.get("blocks_of_byzantine").unwrap_or(&0) > 0);

    let s5 = run_fuzz::<SignedEd>(5, 1, 0..25, 450);
    assert!(*s5.get("verified_certs").unwrap_or(&0) > 0);

    let s6 = run_fuzz::<SignedEd>(6, 1, 0..25, 450);
    assert!(*s6.get("verified_certs").unwrap_or(&0) > 0);

    let s7 = run_fuzz::<SignedEd>(7, 2, 0..25, 500);
    assert!(*s7.get("verified_certs").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_signed_n4_long_runs() {
    let stats = run_fuzz::<SignedEd>(4, 1, 5000..5030, 1600);
    assert!(*stats.get("final_by_votes").unwrap_or(&0) > 0);
    assert!(*stats.get("final_by_statements").unwrap_or(&0) > 0);
    assert!(*stats.get("verified_certs").unwrap_or(&0) > 0);
}
