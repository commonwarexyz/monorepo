//! Randomized adversarial fuzz harness for the pure unsigned Simplex state machine.
//!
//! Exercises coordinated Byzantine senders, equivocating forks, Byzantine `Finalized` statements
//! for real chains, random restarts with crash cuts inside one output list, `certify` responses
//! above `cv` (both true and false), and statement-floor adoption without entering a view.
//! Checks per-node lock discipline, per-view Echo and Notarized bounds, honest Notarize evidence, durability ordering,
//! global chain agreement, and fair-suffix liveness.

use super::{
    scheme::{Scheme, fixture},
    state::{Output, State, TimeoutReason},
    types::{
        Batch, Candidate, Id, MAX_SUMMARY_BATCHES_PER_TICK, NullifiedBitmap, Record, Statement,
        Vote,
    },
};
use crate::{
    Viewable,
    simplex::elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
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
    journal: Vec<Record<D>>,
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
    notarized_facts: BTreeMap<View, BTreeSet<Id>>,
    finalized: BTreeMap<View, Candidate<D>>,
    restarts: usize,
}

struct Harness {
    seed: u64,
    rng: ChaCha8Rng,
    n: usize,
    h: usize,
    q: usize,
    genesis: Candidate<D>,
    nodes: Vec<Node>,
    pool: Vec<(Participant, usize, Msg)>,
    known: BTreeMap<Id, Candidate<D>>,
    by_view: BTreeMap<View, Vec<Candidate<D>>>,
    all_final: BTreeMap<View, Candidate<D>>,
    stats: BTreeMap<&'static str, u64>,
    byz_on: bool,
    chaos: bool,
    log: Vec<String>,
}

fn make_state(scheme: &Scheme<PublicKey>, floor: &Candidate<D>) -> FuzzState {
    let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
    State::new(Epoch::new(0), scheme.clone(), elector, floor.clone())
}

impl Harness {
    fn new(seed: u64, n: usize, byz: usize) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let fx = fixture(&mut rng, n as u32);
        let genesis = Candidate::genesis(Epoch::new(0), D::from([0u8; 32]));
        let h = n - byz;
        let mut nodes = Vec::with_capacity(h);
        for scheme in fx.schemes.iter().take(h) {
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
                notarized_facts: BTreeMap::new(),
                finalized: BTreeMap::new(),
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
            nodes,
            pool: Vec::new(),
            known,
            by_view: BTreeMap::new(),
            all_final: BTreeMap::new(),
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

    fn apply(&mut self, i: usize, outs: Vec<Out>) {
        let cut = if self.chaos && !outs.is_empty() && self.rng.random_bool(0.02) {
            Some(self.rng.random_range(0..outs.len()))
        } else {
            None
        };
        self.apply_inner(i, outs, cut);
    }

    fn apply_inner(&mut self, i: usize, outs: Vec<Out>, cut: Option<usize>) {
        let me = Participant::from_usize(i);
        let mut recorded: Vec<Vote<D>> = Vec::new();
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
                            let cnt = signers.signers().count();
                            self.log.push(format!(
                                "node {i} FINAL v{} signers={cnt}",
                                candidate.view()
                            ));
                            let c = candidate.clone();
                            self.nodes[i].journal.push(rec);
                            self.on_finalized(i, &c, cnt);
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
                Output::Relay { .. } | Output::Report(_) | Output::Pruned(_) => {}
                Output::Propose(ctx) => self.nodes[i].propose = Some(ctx.round.view()),
                Output::Verify {
                    context,
                    candidate_id,
                    ..
                } => self.nodes[i].verify = Some((context.round.view(), candidate_id)),
                Output::Certify { round, payload } => self.nodes[i].certify.push((round, payload)),
                Output::Entered { view, .. } => {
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
            let known_fin = node.finalized.get(&pv).is_some_and(|fc| fc.id() == pid);
            let known_not = node
                .notarized_facts
                .get(&pv)
                .is_some_and(|ids| ids.contains(&pid));
            if !known_fin && !known_not {
                return false;
            }
            let Some(parent) = self.known.get(&pid) else {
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
        self.apply(i, out);
    }

    fn tick(&mut self, i: usize) {
        let out = self.nodes[i].state.summary_tick();
        if out.len() > MAX_SUMMARY_BATCHES_PER_TICK {
            self.fail(format!("summary tick emitted {} batches", out.len()));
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

fn run_fuzz(
    n: usize,
    byz: usize,
    seeds: std::ops::Range<u64>,
    steps: usize,
) -> BTreeMap<&'static str, u64> {
    let mut total: BTreeMap<&'static str, u64> = BTreeMap::new();
    for seed in seeds {
        let mut h = Harness::new(seed, n, byz);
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
    let stats = run_fuzz(4, 1, 0..1000, 500);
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
    let s5 = run_fuzz(5, 1, 0..250, 700);
    let s6 = run_fuzz(6, 1, 0..250, 700);
    assert!(*s5.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*s6.get("crash_cuts").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n7_coordinated_byz_restarts_and_crash_cuts() {
    let stats = run_fuzz(7, 2, 0..350, 800);
    assert!(*stats.get("d12_finalize_without_own_notarize").unwrap_or(&0) > 0);
    assert!(*stats.get("crash_cuts").unwrap_or(&0) > 0);
    assert!(*stats.get("byz_forks").unwrap_or(&0) > 0);
}

#[test]
fn fuzz_n4_long_runs() {
    let stats = run_fuzz(4, 1, 5000..5200, 2500);
    assert!(*stats.get("final_by_statements").unwrap_or(&0) > 0);
    assert!(*stats.get("final_by_votes").unwrap_or(&0) > 0);
}
