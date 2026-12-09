//! Randomized adversarial fuzz harness for the signature-free Simplex state machine, pure and
//! signed-finalize.
//!
//! Exercises coordinated Byzantine senders, equivocating forks, Byzantine `Finalized` statements
//! for real chains, random restarts, crash cuts that keep a prefix of a turn's records or all of
//! them and a prefix of its other effects, torn syncs that keep a prefix of each journal section
//! of a turn, `certify` responses above `cv` (both true and false), and statement-floor adoption
//! without entering a view.
//! Under the signed-finalize variant, faulty senders also sign `Finalize` votes that fail
//! verification, send `Have`, and hand over valid and tampered certificates.
//! Checks per-node lock discipline, per-view Echo and Notarized bounds, honest Notarize evidence,
//! durability ordering, global chain agreement, and fair-suffix liveness. Each floor above genesis
//! has its record in the node's surviving journal. Under the signed-finalize variant, that record
//! carries a certificate that verifies for the exact floor candidate.

use super::{
    scheme::{Certificate, Finalizer, Scheme, Unsigned},
    sim::{SignedEd, SimFinalizer, TORN_SYNC_RATE, TORN_SYNC_SEED, torn_sync},
    state::{BlockReason, Output, State, TimeoutReason},
    types::{
        Batch, Candidate, Id, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap, Record, Statement,
        Vote,
    },
};
use crate::{
    Viewable,
    simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        types::{Finalization, Subject},
        unsigned::types::Floor,
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_cryptography::{
    Sha256,
    certificate::{Scheme as _, Verifier as _},
    ed25519::PublicKey,
    sha256::Digest as D,
};
use commonware_parallel::Sequential;
use commonware_utils::test_rng;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::{BTreeMap, BTreeSet};

type FuzzState<F> = State<PublicKey, D, RoundRobinElector<Scheme<PublicKey, F>>, F>;
type Out<F> = Output<PublicKey, D, F>;

#[derive(Clone, Debug)]
enum Msg<F: Finalizer> {
    One(Statement<D, F::WireSignature>),
    Many(Batch<D, F::WireSignature>),
    Have(Round),
    Finalization(Finalization<Scheme<PublicKey, F>, D>),
}

struct Node<F: Finalizer> {
    scheme: Scheme<PublicKey, F>,
    state: FuzzState<F>,
    /// Every record the node journaled, also those pruned since.
    journal: Vec<Record<D, F::WireSignature, F::Certificate>>,
    /// The records that a restart replays: the journal without the sections below each
    /// `Pruned` view, as the actor prunes it.
    kept: Vec<Record<D, F::WireSignature, F::Certificate>>,
    /// Pending `propose`: the view, and the parent view and payload of its context.
    propose: Option<(View, (View, D))>,
    /// Pending `verify`: the view, the candidate, and the parent view and payload of its context.
    verify: Option<(View, Id, (View, D))>,
    certify: Vec<(Round, D)>,
    // Every own vote ever journaled, keyed by view.
    notarize: BTreeMap<View, Id>,
    finalize: BTreeMap<View, Id>,
    nullify: BTreeSet<View>,
    nullified: BTreeSet<View>,
    echo: BTreeMap<View, BTreeSet<Id>>,
    notarized: BTreeMap<View, BTreeSet<Id>>,
    finalized: BTreeMap<View, Candidate<D>>,
    /// Every `Fast` record the node journaled, keyed by view.
    fast: BTreeMap<View, Id>,
    /// View of the node's last `Entered` output.
    entered: View,
    /// Senders that the node blocked since its last start.
    blocked: BTreeSet<Participant>,
    restarts: usize,
}

struct Harness<F: SimFinalizer> {
    seed: u64,
    rng: ChaCha8Rng,
    /// Picks torn syncs, apart from `rng`.
    tear_rng: ChaCha8Rng,
    n: usize,
    h: usize,
    q: usize,
    genesis: Candidate<D>,
    nodes: Vec<Node<F>>,
    /// Schemes of all participants, faulty ones included, and a verifier of certificates.
    all_schemes: Vec<Scheme<PublicKey, F>>,
    verifier: Scheme<PublicKey, F>,
    pool: Vec<(Participant, usize, Msg<F>)>,
    known: BTreeMap<Id, Candidate<D>>,
    /// Blocks, by payload commitment, that some honest node holds, with the parent view and
    /// payload that each block commits to: blocks that an honest node built, and blocks that a
    /// faulty leader published to an honest node. A node that fetches a block only keeps another
    /// copy, because honest nodes never go offline here.
    blocks: BTreeMap<D, (View, D)>,
    by_view: BTreeMap<View, Vec<Candidate<D>>>,
    all_final: BTreeMap<View, Candidate<D>>,
    /// Certificates that honest nodes journaled, by view (signed-finalize only). Faulty
    /// senders hand them over, also tampered.
    certs: BTreeMap<View, Finalization<Scheme<PublicKey, F>, D>>,
    stats: BTreeMap<&'static str, u64>,
    byz_on: bool,
    /// Faulty senders only sign `Finalize` votes, valid or not, and send hand-over traffic,
    /// so honest nodes block them late (signed-finalize only).
    quiet_byz: bool,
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

impl<F: SimFinalizer> Harness<F> {
    fn new(seed: u64, n: usize, byz: usize) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let (schemes, verifier) = F::committee(&mut rng, n as u32);
        let genesis = Candidate::genesis(Epoch::new(0), D::from([0u8; 32]));
        let h = n - byz;
        let mut nodes = Vec::with_capacity(h);
        for scheme in schemes.iter().take(h) {
            let state = make_state(scheme, &genesis);
            nodes.push(Node {
                scheme: scheme.clone(),
                state,
                journal: Vec::new(),
                kept: Vec::new(),
                propose: None,
                verify: None,
                certify: Vec::new(),
                notarize: BTreeMap::new(),
                finalize: BTreeMap::new(),
                nullify: BTreeSet::new(),
                nullified: BTreeSet::new(),
                echo: BTreeMap::new(),
                notarized: BTreeMap::new(),
                finalized: BTreeMap::new(),
                fast: BTreeMap::new(),
                entered: View::zero(),
                blocked: BTreeSet::new(),
                restarts: 0,
            });
        }
        let q = nodes[0].state.quorum();
        let mut known = BTreeMap::new();
        known.insert(genesis.id(), genesis.clone());
        let mut harn = Self {
            seed,
            rng,
            tear_rng: ChaCha8Rng::seed_from_u64(seed ^ TORN_SYNC_SEED),
            n,
            h,
            q,
            genesis,
            nodes,
            all_schemes: schemes,
            verifier,
            pool: Vec::new(),
            known,
            blocks: BTreeMap::new(),
            by_view: BTreeMap::new(),
            all_final: BTreeMap::new(),
            certs: BTreeMap::new(),
            stats: BTreeMap::new(),
            byz_on: true,
            quiet_byz: false,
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

    /// Returns the floor of node `i` that its journal shows: the highest `Finalized` or `Floor`
    /// record over the configured floor.
    fn journal_floor(&self, i: usize) -> Candidate<D> {
        let mut floor = self.genesis.clone();
        for r in &self.nodes[i].journal {
            if let Record::Finalized { candidate, .. } | Record::Floor(candidate) = r
                && candidate.view() > floor.view()
            {
                floor = candidate.clone();
            }
        }
        floor
    }

    /// Returns whether the journal of node `i` holds `Certified(true)` for `c`.
    fn journal_certified(&self, i: usize, c: &Candidate<D>) -> bool {
        self.nodes[i].journal.iter().any(|r| {
            matches!(
                r,
                Record::Certified { round, payload, success: true }
                    if round.view() == c.view() && *payload == c.payload
            )
        })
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
        let floor = self.journal_floor(i);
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
            let not = j.iter().find_map(|r| match r {
                Record::Notarized { candidate, .. }
                    if candidate.view() == w && candidate.id() == c.parent_id =>
                {
                    Some(candidate.clone())
                }
                _ => None,
            });
            let cert = not.as_ref().is_some_and(|p| {
                j.iter().any(|r| {
                    matches!(
                        r,
                        Record::Certified { round, payload, success }
                            if round.view() == w && *payload == p.payload && *success
                    )
                })
            });
            if !fin && !cert {
                // A parent known only by Fast and Certified must sit directly on the floor and
                // serve the next view.
                let fast = j.iter().find_map(|r| match r {
                    Record::Fast { candidate, .. }
                        if candidate.view() == w && candidate.id() == c.parent_id =>
                    {
                        Some(candidate.clone())
                    }
                    _ => None,
                });
                let Some(p) = fast.filter(|p| self.journal_certified(i, p)) else {
                    self.fail(format!(
                        "node {i} notarized v{v} without parent evidence at v{w} (notarized={} certified={cert})",
                        not.is_some()
                    ));
                };
                let on_floor = w.get() == floor.view().get() + 1
                    && p.parent_view == floor.view()
                    && p.parent_id == floor.id();
                if v.get() != w.get() + 1 || !on_floor {
                    self.fail(format!(
                        "node {i} notarized v{v} on fast parent v{w} off its floor v{}",
                        floor.view()
                    ));
                }
                // The leader builds on a private parent only while its view has no public exit.
                if Participant::from_usize(i) == self.nodes[i].state.leader(v) {
                    let nullified = j
                        .iter()
                        .any(|r| matches!(r, Record::Nullified { round, .. } if round.view() == w));
                    let public = j.iter().any(|r| {
                        matches!(r, Record::Notarized { candidate, .. }
                            if candidate.view() == w && self.journal_certified(i, candidate))
                    });
                    if nullified || public {
                        self.fail(format!(
                            "node {i} led v{v} on private parent v{w} after a public exit of v{w}"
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

    /// Checks that the journal of node `i` holds an exit of view `k - 1` when it enters `k`:
    /// the floor view, a nullification, a notarized and certified candidate, or a fast and
    /// certified candidate directly on the floor.
    fn check_entered(&self, i: usize, k: View) {
        let floor = self.journal_floor(i);
        let Some(u) = k.get().checked_sub(1) else {
            self.fail(format!("node {i} entered v{k}"));
        };
        if u < floor.view().get() {
            self.fail(format!(
                "node {i} entered v{k} below its floor v{}",
                floor.view()
            ));
        }
        if u == floor.view().get() {
            return;
        }
        let j = &self.nodes[i].journal;
        let nullified = j
            .iter()
            .any(|r| matches!(r, Record::Nullified { round, .. } if round.view().get() == u));
        let public = j.iter().any(|r| {
            matches!(r, Record::Notarized { candidate, .. }
                if candidate.view().get() == u && self.journal_certified(i, candidate))
        });
        let private = u == floor.view().get() + 1
            && j.iter().any(|r| {
                matches!(r, Record::Fast { candidate, .. }
                    if candidate.view().get() == u
                        && candidate.parent_view == floor.view()
                        && candidate.parent_id == floor.id()
                        && self.journal_certified(i, candidate))
            });
        if !nullified && !public && !private {
            self.fail(format!(
                "node {i} entered v{k} without an exit of v{u} in its journal (floor v{})",
                floor.view()
            ));
        }
    }

    fn on_own_vote(&mut self, i: usize, vote: &Vote<D, F::WireSignature>) {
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
            Vote::Finalize(c, _) => {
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
            }
        }
    }

    fn on_finalized(&mut self, i: usize, c: &Candidate<D>, signers: usize) {
        let v = c.view();
        if let Some(prev) = self.nodes[i].finalized.insert(v, c.clone())
            && prev != *c
        {
            self.fail(format!("node {i} finalized two candidates in v{v}"));
        }
        if signers >= self.q {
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
    }

    fn restart(&mut self, i: usize) {
        let scheme = self.nodes[i].scheme.clone();
        let mut fresh = make_state(&scheme, &self.genesis);
        let journal = self.nodes[i].kept.clone();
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
        nd.blocked.clear();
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
        self.check_latch_views(i, &out);
        self.apply_inner(i, out);
    }

    /// Checks that each `Fast` record of a turn at node `i` names the view that the node is in
    /// when it emits the record, including outputs that a crash loses.
    fn check_latch_views(&self, i: usize, outs: &[Out<F>]) {
        let mut entered = self.nodes[i].entered;
        for o in outs {
            match o {
                Output::Entered { view, .. } => entered = *view,
                Output::Record(Record::Fast { candidate, .. }) if candidate.view() != entered => {
                    self.fail(format!(
                        "node {i} latched fast in v{} while in v{entered}",
                        candidate.view()
                    ));
                }
                _ => {}
            }
        }
    }

    fn apply(&mut self, i: usize, outs: Vec<Out<F>>) {
        self.check_latch_views(i, &outs);
        let cut = if self.chaos && !outs.is_empty() && self.rng.random_bool(0.02) {
            Some(self.rng.random_range(0..outs.len()))
        } else {
            None
        };
        if let Some(k) = cut {
            // A crash in the turn. The relays before the first record ran, and the actor syncs
            // every record before any other effect. The cut keeps the first k records, or every
            // record and the first k effects after them.
            self.stat("crash_cuts");
            self.log.push(format!("node {i} CRASH CUT at position {k}"));
            let first_record = outs
                .iter()
                .position(|o| matches!(o, Output::Record(_)))
                .unwrap_or(outs.len());
            let (mut kept, mut records, mut effects) = (Vec::new(), Vec::new(), Vec::new());
            for (j, o) in outs.into_iter().enumerate() {
                match o {
                    Output::Record(_) => records.push(o),
                    Output::Relay { .. } if j < first_record => kept.push(o),
                    _ => effects.push(o),
                }
            }
            if k < records.len() {
                records.truncate(k);
                kept.extend(records);
            } else {
                effects.truncate(k - records.len());
                kept.extend(records);
                kept.extend(effects);
            }
            self.apply_effects(i, kept);
            self.restart(i);
            return;
        }
        // A crash during the sync of the turn keeps a prefix of each journal section.
        if self.chaos
            && let Some(kept) = torn_sync(&outs, TORN_SYNC_RATE, &mut self.tear_rng)
        {
            self.stat("torn_syncs");
            if outs
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Finalized { .. })))
            {
                self.stat("torn_syncs_with_finalized");
            }
            if outs
                .iter()
                .any(|o| matches!(o, Output::Record(Record::Fast { .. })))
            {
                self.stat("torn_syncs_with_fast");
            }
            self.log
                .push(format!("node {i} TORN SYNC kept {} outputs", kept.len()));
            self.apply_effects(i, kept);
            self.restart(i);
            return;
        }
        self.apply_inner(i, outs);
    }

    /// Applies the outputs of one completed turn at node `i`, then checks its floor.
    fn apply_inner(&mut self, i: usize, outs: Vec<Out<F>>) {
        self.apply_effects(i, outs);
        self.check_floor(i);
    }

    /// Applies the outputs of one turn at node `i`. After a crash, the outputs that survive it
    /// apply and no check of a completed turn runs.
    fn apply_effects(&mut self, i: usize, outs: Vec<Out<F>>) {
        let me = Participant::from_usize(i);
        let mut recorded: Vec<Vote<D, F::WireSignature>> = Vec::new();
        for o in outs {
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
                        Record::Notarized { candidate, .. } => {
                            self.learn(candidate);
                        }
                        Record::Floor(_) if F::TRANSFER.finalizations() => {
                            self.fail(format!(
                                "node {i} journaled a Floor record under signed finalize"
                            ));
                        }
                        Record::Fast { candidate, .. } => {
                            self.learn(candidate);
                            let (v, id) = (candidate.view(), candidate.id());
                            let nd = &self.nodes[i];
                            // The latch fires once for each view.
                            if nd.fast.contains_key(&v) {
                                self.fail(format!("node {i} latched fast twice in v{v}"));
                            }
                            // Its own Notarized(c), and its Notarize(c) or Echo(c), come first.
                            let notarized = nd.notarized.get(&v).is_some_and(|s| s.contains(&id));
                            let first = nd.notarize.get(&v) == Some(&id)
                                || nd.echo.get(&v).is_some_and(|s| s.contains(&id));
                            if !notarized || !first {
                                self.fail(format!(
                                    "node {i} latched fast in v{v} before its own votes \
                                     (notarized={notarized}, notarize or echo={first})"
                                ));
                            }
                            self.nodes[i].fast.insert(v, id);
                        }
                        Record::Finalized { candidate, signers } => {
                            self.learn(candidate);
                            // A finalization certificate stands for a quorum of votes.
                            let cnt = signers.receipt_signers().map_or(self.q, |s| s.count());
                            if F::TRANSFER.finalizations() {
                                // The verifier takes the parent id from the certificate, so the
                                // record must name the same one.
                                let certified = matches!(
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
                                );
                                if !certified {
                                    self.fail(format!(
                                        "node {i} journaled v{} without a verifying certificate",
                                        candidate.view()
                                    ));
                                }
                                self.certs.insert(
                                    candidate.view(),
                                    Finalization {
                                        proposal: candidate.proposal(),
                                        certificate: signers.clone(),
                                    },
                                );
                            }
                            self.log.push(format!(
                                "node {i} FINAL v{} signers={cnt}",
                                candidate.view()
                            ));
                            let c = candidate.clone();
                            self.nodes[i].journal.push(rec.clone());
                            self.nodes[i].kept.push(rec);
                            self.on_finalized(i, &c, cnt);
                            continue;
                        }
                        _ => {}
                    }
                    self.nodes[i].journal.push(rec.clone());
                    self.nodes[i].kept.push(rec);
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
                Output::BroadcastFinalized(c) => {
                    self.learn(&c);
                    for to in 0..self.h {
                        if to != i {
                            self.pool
                                .push((me, to, Msg::One(Statement::Finalized(c.clone()))));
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
                Output::SendFinalization { to, finalization } => {
                    let to = to.get() as usize;
                    if to < self.h {
                        self.pool.push((me, to, Msg::Finalization(finalization)));
                    } else {
                        self.stat("answers_to_byzantine");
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
                // The producer holds the block from the moment it returned the payload.
                Output::Relay { .. } | Output::Report(_) => {}
                Output::Pruned(v) => {
                    // The floor record precedes the prune, and the actor removes only the
                    // journal sections below it.
                    let floor_kept = self.nodes[i].kept.iter().any(|r| {
                        matches!(
                            r,
                            Record::Finalized { candidate, .. } | Record::Floor(candidate)
                                if candidate.view() == v
                        )
                    });
                    if !floor_kept {
                        self.fail(format!(
                            "node {i} pruned below v{v} before its floor record"
                        ));
                    }
                    self.nodes[i].kept.retain(|r| r.view() >= v);
                    // The actor aborts certify calls at or below the new floor.
                    self.nodes[i].certify.retain(|(r, _)| r.view() > v);
                }
                Output::Propose(ctx) => {
                    self.nodes[i].propose = Some((ctx.round.view(), ctx.parent));
                }
                Output::Verify {
                    context,
                    candidate_id,
                    ..
                } => {
                    self.nodes[i].verify =
                        Some((context.round.view(), candidate_id, context.parent));
                }
                Output::Certify { round, payload } => {
                    // The actor skips a request at or below the floor when it dispatches it.
                    if round.view() > self.nodes[i].state.highest_finalized().view() {
                        self.nodes[i].certify.push((round, payload));
                    }
                }
                Output::Entered { view, .. } => {
                    self.check_entered(i, view);
                    self.nodes[i].entered = view;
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
                    self.nodes[i].blocked.insert(sender);
                    self.stat("blocks_of_byzantine");
                    match reason {
                        BlockReason::InvalidSignature => self.stat("blocks_invalid_signature"),
                        BlockReason::InvalidCertificate => self.stat("blocks_invalid_certificate"),
                        _ => {}
                    }
                }
            }
        }
    }

    /// Checks the floor of node `i` after a completed turn.
    fn check_floor(&self, i: usize) {
        // The surviving journal holds the record of each floor above genesis. Under the
        // signed-finalize variant, that record is a Finalized record, whose certificate was
        // checked when it was journaled.
        let floor = self.nodes[i].state.highest_finalized();
        if !floor.view().is_zero()
            && !self.nodes[i].kept.iter().any(|r| match r {
                Record::Finalized { candidate, .. } => candidate == floor,
                Record::Floor(candidate) => !F::TRANSFER.finalizations() && candidate == floor,
                _ => false,
            })
        {
            self.fail(format!(
                "node {i} holds floor v{} without its record in the surviving journal",
                floor.view()
            ));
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
        let handover = matches!(msg, Msg::Finalization(_));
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
        if handover && after_hf > before_hf && (from.get() as usize) >= self.h {
            self.stat("installs_from_byzantine");
        }
        self.apply(to, out);
        true
    }

    /// Records the block `payload`, built on `parent`. A payload commits to its parent, so every
    /// record of one payload must name the same parent.
    fn add_block(&mut self, payload: D, parent: (View, D)) {
        if *self.blocks.entry(payload).or_insert(parent) != parent {
            self.fail(format!("payload {payload:?} names two parents"));
        }
    }

    /// Returns whether `certify` at node `i` can answer for the block `payload`: the
    /// application fetches that block and the blocks of its ancestors above node `i`'s highest
    /// finalized view, found through the parent that each block commits to, and the links end
    /// exactly at that finalized candidate.
    fn can_certify(&self, i: usize, payload: &D) -> bool {
        let Some(&(mut pv, mut pp)) = self.blocks.get(payload) else {
            return false;
        };
        let floor = self.nodes[i].state.highest_finalized();
        while pv > floor.view() {
            let Some(&(gv, gp)) = self.blocks.get(&pp) else {
                return false;
            };
            if gv >= pv {
                return false;
            }
            (pv, pp) = (gv, gp);
        }
        pv == floor.view() && pp == floor.payload
    }

    /// Returns the answer of `verify` at node `i` for `candidate_id` with the context parent
    /// `parent`, or `None` while a block it needs is missing. The application rejects a block
    /// that commits to another parent, and otherwise fetches the blocks as for `certify`.
    fn verify_answer(&self, i: usize, candidate_id: &Id, parent: (View, D)) -> Option<bool> {
        let payload = self.known.get(candidate_id)?.payload;
        if *self.blocks.get(&payload)? != parent {
            return Some(false);
        }
        self.can_certify(i, &payload)
            .then_some(Self::verify_ok(candidate_id))
    }

    fn app(&mut self) -> bool {
        let mut opts = Vec::new();
        for (i, node) in self.nodes.iter().enumerate().take(self.h) {
            if node.propose.is_some() {
                opts.push((i, 0));
            }
            if let Some((_, id, parent)) = node.verify
                && self.verify_answer(i, &id, parent).is_some()
            {
                opts.push((i, 1));
            }
            if node
                .certify
                .iter()
                .any(|(_, payload)| self.can_certify(i, payload))
            {
                opts.push((i, 2));
            }
        }
        if opts.is_empty() {
            return false;
        }
        let (i, k) = opts[self.rng.random_range(0..opts.len())];
        let out = match k {
            0 => {
                // The application keeps the block that it builds on the context's parent.
                let (v, parent) = self.nodes[i].propose.take().unwrap();
                let p = if self.chaos && self.rng.random_bool(0.03) {
                    None
                } else {
                    Some(self.fresh())
                };
                if let Some(p) = p {
                    self.add_block(p, parent);
                }
                self.nodes[i].state.proposed(v, p)
            }
            1 => {
                let (v, id, parent) = self.nodes[i].verify.take().unwrap();
                let ok = self
                    .verify_answer(i, &id, parent)
                    .expect("verify is answerable");
                self.nodes[i].state.verified(v, id, ok)
            }
            _ => {
                let cv = self.nodes[i].state.current_view();
                let ready: Vec<usize> = (0..self.nodes[i].certify.len())
                    .filter(|&k| {
                        let (_, payload) = self.nodes[i].certify[k];
                        self.can_certify(i, &payload)
                    })
                    .collect();
                let above_pos = ready
                    .iter()
                    .copied()
                    .find(|&k| self.nodes[i].certify[k].0.view() > cv);
                let pos = if let Some(p) = above_pos.filter(|_| self.rng.random_bool(0.75)) {
                    p
                } else {
                    ready[self.rng.random_range(0..ready.len())]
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
        if self.quiet_byz {
            if self.rng.random_bool(0.5) {
                self.byz_handover(b);
            } else {
                self.byz_finalize();
            }
            return;
        }
        if F::TRANSFER.finalizations() && self.rng.random_bool(0.2) {
            self.byz_handover(b);
            return;
        }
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
                // Each recipient gets the block of the candidate sent to it. No other faulty
                // candidate is published.
                for to in 0..self.h {
                    let c = cands[self.rng.random_range(0..cands.len())].clone();
                    let parent = (c.parent_view, self.known[&c.parent_id].payload);
                    self.add_block(c.payload, parent);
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
                        // Under the signed-finalize variant, a node that blocked the sender
                        // drops its input, so the sender skips that node.
                        if F::TRANSFER.finalizations() && self.nodes[to].blocked.contains(&from) {
                            continue;
                        }
                        let s = match self.rng.random_range(0..5u8) {
                            0 => Statement::Notarize(c.clone()),
                            1 => Statement::Echo(c.clone()),
                            2 | 4 => Statement::Notarized(c.clone()),
                            _ => {
                                // Under the signed-finalize variant, the signature can fail
                                // verification.
                                let valid =
                                    !F::TRANSFER.finalizations() || self.rng.random_bool(0.5);
                                Statement::Finalize(
                                    c.clone(),
                                    F::finalize_sig(&self.all_schemes[bz], &c, valid),
                                )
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
            }
        }
    }

    /// Hand-over traffic from faulty sender `b` (signed-finalize only) to nodes that did not
    /// block it: a `Have` that claims nothing, the highest journaled certificate, or that
    /// certificate with another payload.
    fn byz_handover(&mut self, b: Participant) {
        let kind = self.rng.random_range(0..3u8);
        let msg = if kind == 0 {
            Msg::Have(Round::new(Epoch::new(0), View::zero()))
        } else {
            let Some(mut fin) = self.certs.values().next_back().cloned() else {
                return;
            };
            if kind == 2 {
                fin.proposal.payload = self.fresh();
            }
            Msg::Finalization(fin)
        };
        for to in self.subset() {
            if !self.nodes[to].blocked.contains(&b) {
                self.pool.push((b, to, msg.clone()));
            }
        }
        self.stat("byz_handover");
    }

    /// Every faulty sender signs one known candidate near the tip, validly or not, for nodes
    /// that did not block it (signed-finalize only).
    fn byz_finalize(&mut self) {
        let Some(c) = self.pick_known_near() else {
            return;
        };
        for bz in self.h..self.n {
            let from = Participant::from_usize(bz);
            let valid = self.rng.random_bool(0.5);
            let s =
                Statement::Finalize(c.clone(), F::finalize_sig(&self.all_schemes[bz], &c, valid));
            for to in self.subset() {
                if !self.nodes[to].blocked.contains(&from) {
                    self.pool.push((from, to, Msg::One(s.clone())));
                }
            }
        }
    }

    fn timeout(&mut self, i: usize, reason: TimeoutReason) {
        let v = self.nodes[i].state.current_view();
        let out = self.nodes[i].state.timeout(v, reason);
        self.check_summary(i, &out, false);
        self.apply(i, out);
    }

    fn tick(&mut self, i: usize) {
        let out = self.nodes[i].state.summary_tick();
        self.check_summary(i, &out, true);
        self.apply(i, out);
    }

    /// Checks the summary outputs of node `i`: at most B batches, and, under the signed-finalize
    /// variant, one `Have` of the floor view after a periodic tick and none after a timeout.
    fn check_summary(&self, i: usize, out: &[Out<F>], periodic: bool) {
        let batches = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastBatch(_)))
            .count();
        if batches > MAX_SUMMARY_BATCHES_PER_TICK {
            self.fail(format!("node {i} summary emitted {batches} batches"));
        }
        let haves: Vec<Round> = out
            .iter()
            .filter_map(|o| match o {
                Output::BroadcastHave(round) => Some(*round),
                _ => None,
            })
            .collect();
        let floor = self.nodes[i].state.highest_finalized().view();
        let expected = if F::TRANSFER.finalizations() && periodic {
            vec![Round::new(Epoch::new(0), floor)]
        } else {
            Vec::new()
        };
        if haves != expected {
            self.fail(format!(
                "node {i} summary (periodic={periodic}) sent Have {haves:?}, expected {expected:?}"
            ));
        }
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
                    TimeoutReason::Certification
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
                        self.timeout(i, TimeoutReason::Certification);
                    }
                }
            }
        }
        false
    }
}

fn run_fuzz<F: SimFinalizer>(
    n: usize,
    byz: usize,
    seeds: std::ops::Range<u64>,
    steps: usize,
) -> BTreeMap<&'static str, u64> {
    let mut total: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in seeds {
        let mut h = Harness::<F>::new(seed, n, byz);
        h.quiet_byz = F::TRANSFER.finalizations() && seed % 2 == 1;
        h.adversarial(steps);
        h.check_map_bounds();
        assert!(
            h.fair(2),
            "liveness failure in fuzz seed={seed} n={n} byz={byz}"
        );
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
    assert!(*stats.get("torn_syncs").unwrap_or(&0) > 0);
    assert!(*stats.get("torn_syncs_with_fast").unwrap_or(&0) > 0);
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
    assert!(*s5.get("torn_syncs").unwrap_or(&0) > 0);
    assert!(*s6.get("torn_syncs").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n7_coordinated_byz_restarts_and_crash_cuts() {
    let stats = run_fuzz::<Unsigned>(7, 2, 0..350, 800);
    assert!(*stats.get("d12_finalize_without_own_notarize").unwrap_or(&0) > 0);
    assert!(*stats.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*stats.get("torn_syncs").unwrap_or(&0) > 0);
    assert!(*stats.get("byz_forks").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n4_long_runs() {
    let stats = run_fuzz::<Unsigned>(4, 1, 5000..5200, 2500);
    assert!(*stats.get("final_by_statements").unwrap_or(&0) > 0);
    assert!(*stats.get("final_by_votes").unwrap_or(&0) > 0);
}

/// The fuzz harness with signed finalize votes and certificate hand-over: safety, certified
/// floors, and fair-suffix liveness. Faulty signatures fail quorum attempts at n = 4 and n = 7.
/// At n = 4, where floors also move before the fair suffix, torn syncs occur, faulty senders
/// also fail the hand-over check, and honest nodes answer their `Have` and install the
/// certificates they hand over. The run at n = 7 does not require one.
#[test]
fn fuzz_signed_n4_n7_coordinated_byz_restarts_and_crash_cuts() {
    let s4 = run_fuzz::<SignedEd>(4, 1, 0..60, 500);
    let s7 = run_fuzz::<SignedEd>(7, 2, 0..20, 800);
    let n4_only = [
        "torn_syncs",
        "blocks_invalid_certificate",
        "installs_from_byzantine",
        "answers_to_byzantine",
    ];
    for (stats, extra) in [(&s4, &n4_only[..]), (&s7, &[][..])] {
        for key in [
            "crash_cuts",
            "restarts",
            "byz_forks",
            "blocks_invalid_signature",
        ]
        .iter()
        .chain(extra)
        {
            assert!(*stats.get(key).unwrap_or(&0) > 0, "{key}: {stats:?}");
        }
        assert_eq!(stats.get("final_by_statements"), None);
    }
}
