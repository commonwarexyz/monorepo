//! Randomized adversarial fuzz harness for the signature-free Simplex state machine.
//!
//! Exercises coordinated Byzantine senders, equivocating forks, Byzantine `Finalized` statements
//! for real chains, random restarts, crash cuts that keep a prefix of a turn's records or all of
//! them and a prefix of its other effects, `certify` responses above `cv` (both true and false),
//! and statement-floor adoption without entering a view. The journal model uses the sections of
//! the actor: it prunes below the floor's section and replays in section order.
//! Checks per-node lock discipline, per-view Echo and Notarized bounds, honest Notarize evidence,
//! durability ordering, global chain agreement, and fair-suffix liveness. Each floor above genesis
//! has its record in the node's surviving journal.
//! After a restart, the current view is at least the view of every own `Echo` record that it
//! replays. Each process of a node has at most one live `propose` call and calls `propose` at most
//! once for each view, counted after the view filter of the actor. An early request for the next
//! view rests on the evidence that the rule names, checked against the node's journal and the
//! senders it counted, and a timeout summary restates the own early `Notarize` of the next view.

use super::{
    actor::section,
    scheme::{Scheme, fixture},
    sim::{START_FLOOR_VIEW, start_floor},
    state::{Output, State, TimeoutReason},
    types::{
        Batch, Candidate, Floor, Id, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap, Record,
        Statement, Vote,
    },
};
use crate::{
    Viewable,
    simplex::{
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
        types::Context,
    },
    types::{Epoch, Participant, Round, View},
};
use commonware_cryptography::{
    Sha256, certificate::Scheme as _, ed25519::PublicKey, sha256::Digest as D,
};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::collections::{BTreeMap, BTreeSet};

type FuzzState = State<PublicKey, D, RoundRobinElector<Scheme<PublicKey>>>;
type Out = Output<PublicKey, D>;

#[derive(Clone, Debug)]
enum Msg {
    One(Statement<D>),
    Many(Batch<D>),
}

struct Node {
    scheme: Scheme<PublicKey>,
    state: FuzzState,
    /// Every record the node journaled, also those pruned since.
    journal: Vec<Record<D>>,
    /// The records that a restart replays: the journal without the sections below each
    /// `Pruned` view, as the actor prunes it.
    kept: Vec<Record<D>>,
    /// Pending `propose`: the view, and the parent view and payload of its context.
    propose: Option<(View, (View, D))>,
    /// View of the live `propose` call of this process: not answered and not dropped by the
    /// entry into a higher view.
    live_request: Option<View>,
    /// Views for which this process called `propose`.
    requested_views: BTreeSet<View>,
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
    restarts: usize,
    /// The node's view as the outputs of its turns move it.
    view: View,
    /// Senders that delivered `Notarize(c)` to the node since its last start, by id of `c`.
    delivered: BTreeMap<Id, BTreeSet<Participant>>,
    /// Early requests of this process: the target view and the parent id.
    early: BTreeMap<View, Id>,
}

struct Harness {
    seed: u64,
    rng: ChaCha8Rng,
    n: usize,
    h: usize,
    q: usize,
    genesis: Candidate<D>,
    /// The floor that each node is configured with at its start and at every restart.
    configured_floor: Floor<D>,
    nodes: Vec<Node>,
    pool: Vec<(Participant, usize, Msg)>,
    known: BTreeMap<Id, Candidate<D>>,
    /// Blocks, by payload commitment, that some honest node holds, with the parent view and
    /// payload that each block commits to: blocks that an honest node built, and blocks that a
    /// faulty leader published to an honest node. A node that fetches a block only keeps another
    /// copy, because honest nodes never go offline here.
    blocks: BTreeMap<D, (View, D)>,
    by_view: BTreeMap<View, Vec<Candidate<D>>>,
    all_final: BTreeMap<View, Candidate<D>>,
    stats: BTreeMap<&'static str, u64>,
    /// Own `Notarize` votes that answer an early request, by view.
    early_votes: BTreeMap<View, BTreeSet<Id>>,
    byz_on: bool,
    chaos: bool,
    log: Vec<String>,
}

fn make_state(scheme: &Scheme<PublicKey>, floor: Floor<D>) -> FuzzState {
    let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
    State::with_floor(Epoch::new(0), scheme.clone(), elector, floor)
}

impl Harness {
    /// Creates a harness whose nodes start and restart at a trusted floor at `floor_view` (genesis
    /// at view 0).
    fn new(seed: u64, n: usize, byz: usize, floor_view: u64) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let schemes = fixture(&mut rng, n as u32).schemes;
        let genesis = Candidate::genesis(Epoch::new(0), D::from([0u8; 32]));
        let configured_floor = start_floor(&genesis, floor_view);
        let h = n - byz;
        let mut nodes = Vec::with_capacity(h);
        for scheme in schemes.iter().take(h) {
            let state = make_state(scheme, configured_floor.clone());
            nodes.push(Node {
                scheme: scheme.clone(),
                state,
                journal: Vec::new(),
                kept: Vec::new(),
                propose: None,
                live_request: None,
                requested_views: BTreeSet::new(),
                verify: None,
                certify: Vec::new(),
                notarize: BTreeMap::new(),
                finalize: BTreeMap::new(),
                nullify: BTreeSet::new(),
                nullified: BTreeSet::new(),
                echo: BTreeMap::new(),
                notarized: BTreeMap::new(),
                finalized: BTreeMap::new(),
                restarts: 0,
                view: View::zero(),
                delivered: BTreeMap::new(),
                early: BTreeMap::new(),
            });
        }
        let q = nodes[0].state.quorum();
        let mut known = BTreeMap::new();
        known.insert(genesis.id(), genesis.clone());
        // Every honest node holds the block of a floor above genesis.
        let mut blocks = BTreeMap::new();
        if let Floor::Finalized(floor) = &configured_floor {
            known.insert(floor.id(), floor.clone());
            blocks.insert(floor.payload, (View::zero(), genesis.payload));
        }
        let mut harn = Self {
            seed,
            rng,
            n,
            h,
            q,
            genesis,
            configured_floor,
            nodes,
            pool: Vec::new(),
            known,
            blocks,
            by_view: BTreeMap::new(),
            all_final: BTreeMap::new(),
            stats: BTreeMap::new(),
            early_votes: BTreeMap::new(),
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
        if self.nodes[i].early.get(&v) == Some(&c.parent_id) {
            // An answer to an early request of this process: the floor is below the parent's
            // view, or is the parent.
            let floor = self.journal_floor(j.iter());
            if floor.view() >= w && floor.id() != c.parent_id {
                self.fail(format!(
                    "node {i} cast an early Notarize in v{v} on a parent the floor v{} passed",
                    floor.view()
                ));
            }
            return;
        }
        if w >= v {
            self.fail(format!(
                "node {i} notarized candidate with parent_view >= view"
            ));
        }
        let mut floor = self.genesis.clone();
        for r in j {
            if let Record::Finalized { candidate, .. } | Record::Floor(candidate) = r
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
                self.fail(format!(
                    "node {i} notarized v{v} without parent evidence at v{w} (notarized={} certified={cert})",
                    not.is_some()
                ));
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

    /// Returns the highest floor that `records` journal.
    fn journal_floor<'r>(&self, records: impl Iterator<Item = &'r Record<D>>) -> Candidate<D> {
        let mut floor = self.genesis.clone();
        for r in records {
            if let Record::Finalized { candidate, .. } | Record::Floor(candidate) = r
                && candidate.view() > floor.view()
            {
                floor = candidate.clone();
            }
        }
        floor
    }

    /// Checks one turn of node `i` from its full output list, before a crash cut keeps a prefix
    /// of it. The node's view at each output is its view before the turn, moved by each
    /// `Entered` before the output. A `Propose` for the next view is an early request (O1).
    fn check_turn(&mut self, i: usize, outs: &[Out]) {
        let mut view = self.nodes[i].view;
        let mut records = Vec::new();
        let mut snapshots = self.nodes[i].state.take_early_snapshots().into_iter();
        for o in outs {
            match o {
                Output::Entered { view: v, .. } => {
                    view = *v;
                    self.count_entry_with_request(i, view);
                }
                Output::Record(r) => {
                    if let Record::Vote(Vote::Notarize(x)) = r
                        && x.view().get() >= view.get().saturating_add(2)
                    {
                        self.fail(format!(
                            "node {i} journaled Notarize of v{} while in v{view}",
                            x.view()
                        ));
                    }
                    records.push(r.clone());
                }
                Output::Propose(ctx) => {
                    let u = ctx.round.view();
                    if u.get() == view.get() + 1 {
                        let Some(snapshot) = snapshots.next() else {
                            self.fail(format!("node {i} asked early for v{u} without a snapshot"));
                        };
                        self.check_early_request(i, ctx, &records, snapshot);
                        self.stat("early_request");
                    } else if u != view {
                        self.fail(format!("node {i} asked for v{u} while in v{view}"));
                    }
                }
                _ => {}
            }
        }
        if snapshots.next().is_some() {
            self.fail(format!("node {i} took an early snapshot without a request"));
        }
        self.nodes[i].view = view;
    }

    /// O1: checks an early request of node `i` for `ctx.round.view()` against the snapshot that
    /// the state took when it asked and the node's journal up to the request.
    fn check_early_request(
        &mut self,
        i: usize,
        ctx: &Context<D, PublicKey>,
        turn: &[Record<D>],
        (sv, cid, senders): (View, Id, BTreeSet<Participant>),
    ) {
        let me = Participant::from_usize(i);
        let u = ctx.round.view();
        let v = View::new(u.get() - 1);
        let nd = &self.nodes[i];
        if nd.state.leader(u) != me {
            self.fail(format!("node {i} asked early for v{u} it does not lead"));
        }
        if sv != u {
            self.fail(format!("node {i} early snapshot names v{sv}, not v{u}"));
        }
        let journal: Vec<_> = nd.kept.iter().chain(turn.iter()).collect();
        for r in &journal {
            let blocked = match r {
                Record::Vote(Vote::Notarize(x)) => x.view() == u,
                Record::Vote(Vote::Nullified(rd)) => rd.view() == v,
                _ => false,
            };
            if blocked {
                self.fail(format!("node {i} asked early for v{u} after {r:?}"));
            }
        }
        let Some(c) = journal.iter().find_map(|r| match r {
            Record::Vote(Vote::Finalize(x)) if x.id() == cid => Some(x.clone()),
            _ => None,
        }) else {
            self.fail(format!(
                "node {i} asked early for v{u} without its Finalize"
            ));
        };
        if c.view() != v || ctx.parent != (v, c.payload) {
            self.fail(format!("node {i} early context names another parent"));
        }
        let certified = journal.iter().any(|r| {
            matches!(
                r,
                Record::Certified { round, payload, success: true }
                    if round.view() == v && *payload == c.payload
            )
        });
        if !certified {
            self.fail(format!(
                "node {i} asked early for v{u} without Certified(c)"
            ));
        }
        let floor = self.journal_floor(journal.iter().copied());
        if floor.view().get() + 2 != u.get()
            || c.parent_view != floor.view()
            || c.parent_id != floor.id()
        {
            self.fail(format!(
                "node {i} asked early for v{u} on a parent off the floor v{}",
                floor.view()
            ));
        }
        if senders.len() < self.q {
            self.fail(format!(
                "node {i} asked early for v{u} with {} Notarize senders",
                senders.len()
            ));
        }
        for s in &senders {
            let own = *s == me
                && journal
                    .iter()
                    .any(|r| matches!(r, Record::Vote(Vote::Notarize(x)) if x.id() == cid));
            let echo = journal.iter().any(|r| {
                matches!(
                    r,
                    Record::Echo { candidate, triggers }
                        if candidate.id() == cid && triggers.signers().iter().any(|t| t == *s)
                )
            });
            let delivered = nd.delivered.get(&cid).is_some_and(|d| d.contains(s));
            if !own && !echo && !delivered {
                self.fail(format!(
                    "node {i} counted an unjustified Notarize of {s} for its early request"
                ));
            }
        }
        self.nodes[i].early.insert(u, cid);
    }

    fn on_own_vote(&mut self, i: usize, vote: &Vote<D>) {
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
                if self.nodes[i].early.get(&v) == Some(&c.parent_id) {
                    self.early_votes.entry(v).or_default().insert(id);
                    if self.nodes[i].state.current_view() < v {
                        self.stat("early_vote_in_v");
                    } else {
                        self.stat("early_vote_after_entry");
                    }
                }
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
                if self.early_votes.contains_key(&v) {
                    self.stat("early_vote_dead");
                }
            }
            Vote::Finalize(c) => {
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
        let mut fresh = make_state(&scheme, self.configured_floor.clone());
        // The actor replays sections in ascending order, and each section in write order.
        let mut journal = self.nodes[i].kept.clone();
        journal.sort_by_key(|r| section(r.view()));
        if journal
            .first()
            .zip(journal.last())
            .is_some_and(|(a, b)| section(a.view()) != section(b.view()))
        {
            self.stat("restart_two_sections");
        }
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
        nd.live_request = None;
        nd.requested_views.clear();
        nd.verify = None;
        nd.certify.clear();
        nd.restarts += 1;
        nd.delivered.clear();
        nd.early.clear();
        let before_cv = nd.state.current_view();
        let out = fresh.end_replay();
        // A crash keeps a prefix of a turn's records, so the journal holds the entry of the view
        // of each own Echo record. After a restart, the current view is at least the view of every
        // own Echo record that it replays.
        for r in &self.nodes[i].kept {
            if let Record::Echo { candidate, .. } = r
                && candidate.view() > fresh.current_view()
            {
                self.fail(format!(
                    "node {i} restarts in view {} below its Echo in view {}",
                    fresh.current_view(),
                    candidate.view()
                ));
            }
        }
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
        self.check_turn(i, &out);
        self.apply_inner(i, out);
    }

    fn apply(&mut self, i: usize, outs: Vec<Out>) {
        self.check_turn(i, &outs);
        // Every turn with records in two journal sections is cut.
        let sections: BTreeSet<u64> = outs
            .iter()
            .filter_map(|o| match o {
                Output::Record(r) => Some(section(r.view())),
                _ => None,
            })
            .collect();
        let rate = if sections.len() > 1 { 1.0 } else { 0.02 };
        let cut = if self.chaos && !outs.is_empty() && self.rng.random_bool(rate) {
            Some(self.rng.random_range(0..outs.len()))
        } else {
            None
        };
        if let Some(k) = cut {
            // A crash in the turn. The relays before the first record ran, and the actor syncs
            // every record before any other effect. The cut keeps the first k records, or every
            // record and the first k effects after them.
            self.stat("crash_cuts");
            if sections.len() > 1 {
                self.stat("crash_cut_two_sections");
            }
            self.log.push(format!("node {i} CRASH CUT at position {k}"));
            let early = outs.iter().find_map(|o| match o {
                Output::Record(Record::Vote(Vote::Notarize(d)))
                    if self.nodes[i].early.get(&d.view()) == Some(&d.parent_id) =>
                {
                    Some(d.clone())
                }
                _ => None,
            });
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
            if let Some(d) = early {
                let journaled = kept.iter().any(
                    |o| matches!(o, Output::Record(Record::Vote(Vote::Notarize(x))) if *x == d),
                );
                let sent = kept
                    .iter()
                    .any(|o| matches!(o, Output::Broadcast(Vote::Notarize(x)) if *x == d));
                if journaled && !sent {
                    self.stat("early_vote_cut_before_send");
                }
            }
            self.apply_effects(i, kept);
            self.restart(i);
            return;
        }
        self.apply_inner(i, outs);
    }

    /// Applies the outputs of one completed turn at node `i`, then checks its floor.
    fn apply_inner(&mut self, i: usize, outs: Vec<Out>) {
        self.apply_effects(i, outs);
        self.check_floor(i);
        self.nodes[i].state.check_exit_index();
    }

    /// Applies the outputs of one turn at node `i`. After a crash, the outputs that survive it
    /// apply and no check of a completed turn runs.
    fn apply_effects(&mut self, i: usize, outs: Vec<Out>) {
        let me = Participant::from_usize(i);
        let mut recorded: Vec<Vote<D>> = Vec::new();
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
                        Record::Finalized { candidate, signers } => {
                            self.learn(candidate);
                            let cnt = signers.signers().count();
                            self.log.push(format!(
                                "node {i} FINAL v{} signers={cnt}",
                                candidate.view()
                            ));
                            let c = candidate.clone();
                            if self
                                .early_votes
                                .get(&c.view())
                                .is_some_and(|ids| ids.contains(&c.id()))
                            {
                                self.stat("early_vote_decided");
                            }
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
                Output::BroadcastBatch(b) => {
                    for s in b.statements() {
                        if let Statement::Notarize(c)
                        | Statement::Echo(c)
                        | Statement::Notarized(c)
                        | Statement::Finalize(c)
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
                    let before = self.nodes[i].kept.len();
                    self.nodes[i]
                        .kept
                        .retain(|r| section(r.view()) >= section(v));
                    if self.nodes[i].kept.len() < before {
                        self.stat("prune_removed");
                    }
                    // The actor aborts certify calls at or below the new floor.
                    self.nodes[i].certify.retain(|(r, _)| r.view() > v);
                }
                Output::Propose(ctx) => {
                    // The actor calls the application only for a request at or above its view at
                    // the end of the turn. A process has one live request and asks once for a view.
                    let view = ctx.round.view();
                    let node = &mut self.nodes[i];
                    if view >= node.state.current_view() {
                        let live = node.live_request.replace(view);
                        let repeated = !node.requested_views.insert(view);
                        if let Some(live) = live {
                            self.fail(format!(
                                "node {i} asks for view {view} while its request for view {live} is live"
                            ));
                        }
                        if repeated {
                            self.fail(format!("node {i} asks twice for view {view}"));
                        }
                    }
                    self.nodes[i].propose = Some((view, ctx.parent));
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
                    // The application keeps a request for the entered view (an early request).
                    if self.nodes[i].propose.is_some_and(|(v, _)| v != view) {
                        self.nodes[i].propose = None;
                    }
                    // The actor drops a request below the entered view.
                    if self.nodes[i].live_request.is_some_and(|live| live < view) {
                        self.nodes[i].live_request = None;
                    }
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

    /// Checks the floor of node `i` after a completed turn.
    fn check_floor(&self, i: usize) {
        // The surviving journal holds the record of each floor above genesis.
        let floor = self.nodes[i].state.highest_finalized();
        if !floor.view().is_zero()
            && !self.nodes[i].kept.iter().any(|r| match r {
                Record::Finalized { candidate, .. } => candidate == floor,
                Record::Floor(candidate) => candidate == floor,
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
        let notarized_ids: Vec<Id> = match &msg {
            Msg::One(Statement::Notarize(c)) => vec![c.id()],
            Msg::Many(b) => b
                .statements()
                .iter()
                .filter_map(|s| match s {
                    Statement::Notarize(c) => Some(c.id()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };
        for id in notarized_ids {
            self.nodes[to].delivered.entry(id).or_default().insert(from);
        }
        let out = match msg {
            Msg::One(s) => self.nodes[to].state.statement(from, s),
            Msg::Many(b) => self.nodes[to].state.batch(from, b),
        };
        let after_cv = self.nodes[to].state.current_view();
        let after_hf = self.nodes[to].state.highest_finalized().view();
        if after_hf > before_hf && after_cv == before_cv {
            self.stat("floor_adopted_same_cv");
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
        // A slow application holds early requests while other work goes on, so that entries
        // reach a pending early request.
        let early = |node: &Node| {
            node.propose
                .is_some_and(|(v, _)| v > node.state.current_view())
        };
        let hold_early =
            self.chaos && self.nodes.iter().take(self.h).any(early) && self.rng.random_bool(0.75);
        let mut opts = Vec::new();
        for (i, node) in self.nodes.iter().enumerate().take(self.h) {
            if node.propose.is_some() && !(hold_early && early(node)) {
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
                self.nodes[i].live_request = None;
                let p = if self.chaos && self.rng.random_bool(0.03) {
                    None
                } else {
                    Some(self.fresh())
                };
                if p.is_none() && self.nodes[i].early.contains_key(&v) {
                    self.stat("early_decline");
                }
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
                        let s = match self.rng.random_range(0..5u8) {
                            0 => Statement::Notarize(c.clone()),
                            1 => Statement::Echo(c.clone()),
                            2 | 4 => Statement::Notarized(c.clone()),
                            _ => Statement::Finalize(c.clone()),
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

    fn timeout(&mut self, i: usize, reason: TimeoutReason) {
        let v = self.nodes[i].state.current_view();
        let out = self.nodes[i].state.timeout(v, reason);
        self.check_summary(i, &out);
        self.check_early_vote_restated(i, v, &out);
        self.apply(i, out);
    }

    /// O4: a summary at a timeout in `v` holds the own `Notarize` of `v + 1`, the early vote.
    fn check_early_vote_restated(&mut self, i: usize, v: View, out: &[Out]) {
        if self.nodes[i].state.current_view() != v {
            return;
        }
        let Some(next) = v.get().checked_add(1) else {
            return;
        };
        let Some(d) = self.nodes[i]
            .state
            .own_votes(View::new(next))
            .into_iter()
            .find_map(|x| match x {
                Vote::Notarize(d) => Some(d),
                _ => None,
            })
        else {
            return;
        };
        let restated = out.iter().any(|o| {
            matches!(o, Output::BroadcastBatch(b)
                if b.statements().iter().any(|s| matches!(s, Statement::Notarize(x) if *x == d)))
        });
        if !restated {
            self.fail(format!(
                "node {i} timeout summary in v{v} omits its early vote of v{next}"
            ));
        }
        self.stat("early_vote_restated");
    }

    /// Counts an entry of node `i` into `view` while an early request of this process for
    /// `view` is pending and its parent is not notarized here.
    fn count_entry_with_request(&mut self, i: usize, view: View) {
        let Some((u, _)) = self.nodes[i].propose else {
            return;
        };
        let Some(&cid) = self.nodes[i].early.get(&u) else {
            return;
        };
        if u == view
            && !self.nodes[i]
                .state
                .is_notarized(View::new(u.get() - 1), &cid)
        {
            self.stat("early_entry_parent_not_notarized");
        }
    }

    fn tick(&mut self, i: usize) {
        let out = self.nodes[i].state.summary_tick();
        self.check_summary(i, &out);
        self.apply(i, out);
    }

    /// Checks the summary outputs of node `i`: at most B batches.
    fn check_summary(&self, i: usize, out: &[Out]) {
        let batches = out
            .iter()
            .filter(|o| matches!(o, Output::BroadcastBatch(_)))
            .count();
        if batches > MAX_SUMMARY_BATCHES_PER_TICK {
            self.fail(format!("node {i} summary emitted {batches} batches"));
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

/// Runs the fuzz harness for each of `seeds` from genesis, and for a quarter as many seeds (at
/// least 40) from a trusted floor at the end of journal section 0.
fn run_fuzz(
    n: usize,
    byz: usize,
    seeds: std::ops::Range<u64>,
    steps: usize,
) -> BTreeMap<&'static str, u64> {
    let mut total: BTreeMap<&'static str, u64> = BTreeMap::new();
    let floored = (seeds.end - seeds.start).div_ceil(4).max(40);
    let floored = (FLOORED_SEEDS..FLOORED_SEEDS + floored).map(|seed| (seed, START_FLOOR_VIEW));
    for (seed, floor_view) in seeds.map(|seed| (seed, 0)).chain(floored) {
        let mut h = Harness::new(seed, n, byz, floor_view);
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

/// First seed of the fuzz runs that start from a trusted floor.
const FLOORED_SEEDS: u64 = 1_000_000;

/// Checks that the runs of a fuzz set crossed the journal section boundary at view 1,024: a prune
/// removed a record, a restart replayed two sections, and a crash cut a turn with records in both.
fn assert_section_coverage(sets: &[&BTreeMap<&'static str, u64>]) {
    for key in [
        "prune_removed",
        "restart_two_sections",
        "crash_cut_two_sections",
    ] {
        let total: u64 = sets.iter().map(|stats| stats.get(key).unwrap_or(&0)).sum();
        assert!(total > 0, "{key}: {sets:?}");
    }
}

#[test]
fn fuzz_n4_coordinated_byz_restarts_and_crash_cuts() {
    let stats = run_fuzz(4, 1, 0..1000, 500);
    assert_section_coverage(&[&stats]);
    assert!(*stats.get("d12_finalize_without_own_notarize").unwrap_or(&0) > 0);
    assert!(*stats.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*stats.get("restarts").unwrap_or(&0) > 0);
    assert!(*stats.get("byz_forks").unwrap_or(&0) > 0);
    assert!(*stats.get("certify_above_cv").unwrap_or(&0) > 0);
    assert!(*stats.get("certify_false_above_cv").unwrap_or(&0) > 0);
    assert!(*stats.get("floor_adopted_same_cv").unwrap_or(&0) > 0);
    for key in [
        "early_request",
        "early_vote_in_v",
        "early_vote_after_entry",
        "early_vote_cut_before_send",
        "early_vote_restated",
        "early_decline",
        "early_entry_parent_not_notarized",
        "early_vote_dead",
        "early_vote_decided",
    ] {
        assert!(*stats.get(key).unwrap_or(&0) > 0, "{key}: {stats:?}");
    }
}

#[test]
fn fuzz_n5_n6_coordinated_byz_restarts_and_crash_cuts() {
    let s5 = run_fuzz(5, 1, 0..250, 700);
    let s6 = run_fuzz(6, 1, 0..250, 700);
    assert_section_coverage(&[&s5, &s6]);
    assert!(*s5.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*s6.get("crash_cuts").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n7_coordinated_byz_restarts_and_crash_cuts() {
    let stats = run_fuzz(7, 2, 0..350, 800);
    assert_section_coverage(&[&stats]);
    assert!(*stats.get("d12_finalize_without_own_notarize").unwrap_or(&0) > 0);
    assert!(*stats.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*stats.get("byz_forks").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n4_long_runs() {
    let stats = run_fuzz(4, 1, 5000..5200, 2500);
    assert_section_coverage(&[&stats]);
    assert!(*stats.get("final_by_statements").unwrap_or(&0) > 0);
    assert!(*stats.get("final_by_votes").unwrap_or(&0) > 0);
}
