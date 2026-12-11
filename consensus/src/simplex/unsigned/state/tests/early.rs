//! Tests of the early proposal of the next leader (EARLY) in the state machine.

use super::*;
use crate::{simplex::elector::Elector, types::Round};
use commonware_cryptography::Sha256;

type Out = TestOutputs;
type Rec = Record<Sha256Digest>;
type Cand = Candidate<Sha256Digest>;
const E: Epoch = Epoch::new(0);

fn p(i: usize) -> Participant {
    Participant::from_usize(i)
}

fn round(view: u64) -> Round {
    Round::new(E, View::new(view))
}

fn cand(view: u64, parent: &Cand, byte: u8) -> Cand {
    Candidate::new(round(view), parent.view(), parent.id(), digest(byte))
}

fn proposes(out: &Out) -> Vec<Context<Sha256Digest, PublicKey>> {
    out.iter()
        .filter_map(|o| match o {
            Output::Propose(ctx) => Some(ctx.clone()),
            _ => None,
        })
        .collect()
}

fn pos(out: &Out, pred: impl Fn(&Output<PublicKey, Sha256Digest>) -> bool) -> Option<usize> {
    out.iter().position(pred)
}

fn sends(out: &Out, pred: impl Fn(&Vote<Sha256Digest>) -> bool) -> bool {
    out.iter()
        .any(|o| matches!(o, Output::Broadcast(v) if pred(v)))
}

/// Returns whether `out` casts the own `Notarize` of `view` on `parent`.
fn casts_on(out: &Out, view: u64, parent: &Cand) -> bool {
    let id = parent.id();
    sends(
        out,
        |v| matches!(v, Vote::Notarize(x) if x.view() == View::new(view) && x.parent_id == id),
    )
}

fn nullifies(out: &Out, view: u64) -> bool {
    sends(
        out,
        |v| matches!(v, Vote::Nullify(r) if r.view() == View::new(view)),
    )
}

fn entered(out: &Out) -> Option<View> {
    out.iter().find_map(|o| match o {
        Output::Entered { view, .. } => Some(*view),
        _ => None,
    })
}

/// Returns the statements of every summary batch in `out`, in order.
fn summary(out: &Out) -> Vec<Statement<Sha256Digest>> {
    out.iter()
        .filter_map(|o| match o {
            Output::BroadcastBatch(b) => Some(b.statements().to_vec()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn notarize_of(stmts: &[Statement<Sha256Digest>], c: &Cand) -> Option<usize> {
    stmts
        .iter()
        .position(|s| matches!(s, Statement::Notarize(x) if x == c))
}

/// A committee and its genesis.
struct Net {
    n: usize,
    schemes: Vec<Scheme<PublicKey>>,
    genesis: Cand,
}

impl Net {
    fn new(n: usize) -> Self {
        Self {
            n,
            schemes: fixture(&mut test_rng(), n as u32).schemes,
            genesis: Candidate::genesis(E, digest(0)),
        }
    }

    /// Starts node `i` at the genesis floor.
    fn fresh(&self, i: usize) -> TestState {
        let scheme = self.schemes[i].clone();
        let elector = RoundRobin::<Sha256>::default().build(scheme.participants());
        State::new(E, scheme, elector, self.genesis.clone())
    }

    fn leader(&self, view: u64) -> usize {
        self.fresh(0).leader(View::new(view)).get() as usize
    }

    fn key(&self, i: usize) -> PublicKey {
        self.schemes[0].participants().key(p(i)).unwrap().clone()
    }
}

/// One node driven by the test, with its journal and every request it made.
struct Run<'a> {
    net: &'a Net,
    s: TestState,
    me: usize,
    journal: Vec<Rec>,
    asks: Vec<Context<Sha256Digest, PublicKey>>,
}

impl<'a> Run<'a> {
    fn new(net: &'a Net, me: usize) -> Self {
        let mut s = net.fresh(me);
        let out = s.end_replay();
        let mut run = Self {
            net,
            s,
            me,
            journal: Vec::new(),
            asks: Vec::new(),
        };
        let _ = run.keep(out);
        run
    }

    fn keep(&mut self, out: Out) -> Out {
        self.journal.extend(records(out.clone()));
        self.asks.extend(proposes(&out));
        out
    }

    fn vote(&mut self, from: usize, vote: Vote<Sha256Digest>) -> Out {
        let out = self.s.vote(p(from), vote);
        self.keep(out)
    }

    fn notarize(&mut self, from: usize, c: &Cand) -> Out {
        self.vote(from, Vote::Notarize(c.clone()))
    }

    fn notarized(&mut self, from: usize, c: &Cand) -> Out {
        self.vote(from, Vote::Notarized(c.clone()))
    }

    fn finalize(&mut self, from: usize, c: &Cand) -> Out {
        self.vote(from, Vote::Finalize(c.clone()))
    }

    fn nullify(&mut self, from: usize, view: u64) -> Out {
        self.vote(from, Vote::Nullify(round(view)))
    }

    fn nullified(&mut self, from: usize, view: u64) -> Out {
        self.vote(from, Vote::Nullified(round(view)))
    }

    fn verified(&mut self, c: &Cand) -> Out {
        let out = self.s.verified(c.view(), c.id(), true);
        self.keep(out)
    }

    fn certified(&mut self, c: &Cand) -> Out {
        let out = self.s.certified(c.round, c.payload, true);
        self.keep(out)
    }

    fn answer(&mut self, view: u64, payload: Option<Sha256Digest>) -> Out {
        let out = self.s.proposed(View::new(view), payload);
        self.keep(out)
    }

    fn timeout(&mut self, view: u64, reason: TimeoutReason) -> Out {
        let out = self.s.timeout(View::new(view), reason);
        self.keep(out)
    }

    fn tick(&mut self) -> Out {
        let out = self.s.summary_tick();
        self.keep(out)
    }

    /// Peers other than this node, in index order.
    fn others(&self) -> Vec<usize> {
        (0..self.net.n).filter(|&i| i != self.me).collect()
    }

    /// Peers other than this node and `skip`.
    fn others_but(&self, skip: &[usize]) -> Vec<usize> {
        self.others()
            .into_iter()
            .filter(|i| !skip.contains(i))
            .collect()
    }

    /// Starts the node again from `journal` at the genesis floor.
    fn restart(&self, journal: &[Rec]) -> Self {
        let mut s = self.net.fresh(self.me);
        for r in journal {
            s.replay(r.clone()).unwrap();
        }
        let out = s.end_replay();
        let mut run = Self {
            net: self.net,
            s,
            me: self.me,
            journal: journal.to_vec(),
            asks: Vec::new(),
        };
        let _ = run.keep(out);
        run
    }

    /// Feeds the proposal `c` from the leader of its view and verifies it, then
    /// `Notarize(c)` from more peers until `Q1(c)`, then certifies `c`. Returns the
    /// outputs of the last turn.
    fn ready(&mut self, c: &Cand) -> Out {
        let leader = self.net.leader(c.view().get());
        assert_ne!(leader, self.me);
        let _ = self.notarize(leader, c);
        let _ = self.verified(c);
        let q = self.s.quorum();
        for i in self.others_but(&[leader]).into_iter().take(q - 2) {
            let _ = self.notarize(i, c);
        }
        self.certified(c)
    }

    /// Decides `c` by `Finalize` votes of `Q` peers.
    fn decide(&mut self, c: &Cand) -> Out {
        let q = self.s.quorum();
        let mut out = Vec::new();
        for i in self.others().into_iter().take(q) {
            out = self.finalize(i, c);
        }
        out
    }

    /// Nullifies `view` by `Nullified` votes of `Q` peers.
    fn null(&mut self, view: u64) -> Out {
        let q = self.s.quorum();
        let mut all = Vec::new();
        for i in self.others().into_iter().take(q) {
            all.extend(self.nullified(i, view));
        }
        all
    }

    /// Brings the node into view 2: `c1` of view 1 on genesis is notarized and certified
    /// here, and the node cast `Finalize(c1)`. Returns `c1`.
    fn enter_view_two(&mut self) -> Cand {
        let l1 = self.net.leader(1);
        let c1 = cand(1, &self.net.genesis, 1);
        let _ = self.ready(&c1);
        for i in self.others().into_iter().take(self.s.quorum() - 1) {
            let _ = self.notarized(i, &c1);
        }
        assert_ne!(l1, self.me);
        assert_eq!(self.s.current_view(), View::new(2));
        c1
    }

    /// Feeds the proposal `c` of view 2 on `c1` and verifies it.
    fn propose_two(&mut self, c1: &Cand) -> Cand {
        let c = cand(2, c1, 2);
        let _ = self.notarize(self.net.leader(2), &c);
        let _ = self.verified(&c);
        c
    }

    /// Brings the leader of view 3 to the turn that asks for view 3: in view 2 at the genesis
    /// floor, it holds `Q1(c)` and its `Finalize(c)` for `c` of view 2 on `c1`, and the
    /// decision of `c1` arrives last. Returns `c1` and `c`.
    fn asked(net: &'a Net) -> (Self, Cand, Cand) {
        let mut r = Self::new(net, net.leader(3));
        let c1 = r.enter_view_two();
        let c = r.propose_two(&c1);
        let rest = r.others_but(&[net.leader(2)]);
        let q = r.s.quorum();
        for &i in rest.iter().take(q - 2) {
            let _ = r.notarize(i, &c);
        }
        let _ = r.certified(&c);
        for &i in r.others().iter().take(q - 2) {
            let _ = r.finalize(i, &c1);
        }
        let last = r.others()[q - 2];
        let out = r.finalize(last, &c1);
        assert_eq!(r.s.highest_finalized(), &c1);
        assert_eq!(
            proposes(&out).len(),
            1,
            "the decision of c1 asks for view 3"
        );
        assert_eq!(r.asks.len(), 1);
        (r, c1, c)
    }

    /// Makes `Notarized(c)` reach `Q` with the node's own vote: enters the view after `c`.
    fn notarize_public(&mut self, c: &Cand) -> Out {
        let mut all = Vec::new();
        let q = self.s.quorum();
        for i in self.others().into_iter().take(q - 1) {
            all.extend(self.notarized(i, c));
        }
        all
    }
}

fn early_vote(c: &Cand, view: u64, payload: Sha256Digest) -> Cand {
    Candidate::new(round(view), c.view(), c.id(), payload)
}

#[test]
fn test_early_t1a_asks_once_in_the_turn_of_the_last_fact() {
    let net = Net::new(4);
    let l = net.leader(3);
    let l2 = net.leader(2);
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        let mut r = Run::new(&net, l);
        let c1 = r.enter_view_two();
        let c = r.propose_two(&c1);
        let rest = r.others_but(&[l2]);
        let mut outs = Vec::new();
        let _ = r.finalize(rest[1], &c1);
        for fact in order {
            let out = match fact {
                0 => r.notarize(rest[0], &c),
                1 => r.certified(&c),
                _ => r.finalize(l2, &c1),
            };
            outs.push(out);
        }
        assert!(proposes(&outs[0]).is_empty(), "{order:?}");
        assert!(proposes(&outs[1]).is_empty(), "{order:?}");
        // The own Notarize(c), cast by verified, is one of the Q votes.
        let snapshots = r.s.take_early_snapshots();
        assert_eq!(snapshots.len(), 1, "{order:?}");
        assert_eq!(
            snapshots[0].2,
            BTreeSet::from([p(l), p(l2), p(rest[0])]),
            "{order:?}"
        );
        let asks = proposes(&outs[2]);
        assert_eq!(asks.len(), 1, "{order:?}");
        assert_eq!(asks[0].round, round(3));
        assert_eq!(asks[0].leader, net.key(l));
        assert_eq!(asks[0].parent, (View::new(2), c.payload));
        let ask = pos(&outs[2], |o| matches!(o, Output::Propose(_))).unwrap();
        if let Some(fin) = pos(
            &outs[2],
            |o| matches!(o, Output::Record(Record::Vote(Vote::Finalize(x))) if *x == c),
        ) {
            assert!(fin < ask, "{order:?}");
        }
        assert_eq!(r.asks.len(), 1);
        assert_eq!(r.s.current_view(), View::new(2));
        // The request is pending: its answer is cast on c.
        let out = r.answer(3, Some(digest(30)));
        assert!(casts_on(&out, 3, &c), "{order:?}");
    }

    // A node that is not Leader(3) asks nothing.
    let m = net.leader(4);
    let mut r = Run::new(&net, m);
    let c1 = r.enter_view_two();
    let c = r.propose_two(&c1);
    let rest = r.others_but(&[l2]);
    let _ = r.notarize(rest[0], &c);
    let _ = r.certified(&c);
    let _ = r.decide(&c1);
    assert!(r.asks.is_empty());
}

/// T1b, T1c: a restart that keeps the lock and loses the votes asks at Q, not before.
#[test]
fn test_early_t1bc_restart_asks_at_q_or_from_echo_triggers() {
    let net = Net::new(4);
    let l2 = net.leader(2);
    let (r, _c1, c) = Run::asked(&net);
    // K1: the journal has the floor, Certified(c) and Finalize(c), no vote of view 3.
    let mut back = r.restart(&r.journal);
    assert!(back.asks.is_empty());
    assert_eq!(back.s.current_view(), View::new(2));
    let rest = back.others_but(&[l2]);
    // The own Notarize(c) is restored: one sender.
    let out = back.notarize(l2, &c);
    assert!(proposes(&out).is_empty(), "no request at W = Q - 1 = 2");
    let out = back.notarize(rest[0], &c);
    assert_eq!(proposes(&out).len(), 1, "one request at Q");

    // T1c: an own Echo(c) record with Q triggers restores Q1(c) at once.
    let echo_journal: Vec<Rec> = r
        .journal
        .iter()
        .filter(|rec| {
            !matches!(rec, Record::Vote(Vote::Notarize(x)) if *x == c)
                && !matches!(rec, Record::Vote(Vote::Notarized(x)) if *x == c)
        })
        .cloned()
        .chain(std::iter::once(Record::Echo {
            candidate: c.clone(),
            triggers: Certificate::new(4, [p(l2), p(rest[0]), p(rest[1])]).unwrap(),
        }))
        .collect();
    let back = r.restart(&echo_journal);
    assert_eq!(back.s.current_view(), View::new(2));
    assert_eq!(back.asks.len(), 1, "end_replay asks for view 3");
    assert_eq!(back.asks[0].round, round(3));
}

/// T1d: one batch of one sender completes Q1(c) and then notarized(c). The turn asks for
/// view 3 and then enters it, and the request stays.
#[test]
fn test_early_t1d_one_batch_asks_then_enters() {
    let net = Net::new(4);
    let l2 = net.leader(2);
    let (r, _c1, c) = Run::asked(&net);
    let mut back = r.restart(&r.journal);
    let rest = back.others_but(&[l2]);
    let _ = back.notarize(l2, &c);
    let _ = back.notarized(rest[0], &c);
    assert!(back.asks.is_empty());
    let batch = Batch::new(vec![
        Statement::Notarize(c.clone()),
        Statement::Notarized(c.clone()),
    ])
    .unwrap();
    let out = back.s.batch(p(rest[1]), batch);
    let ask = pos(&out, |o| matches!(o, Output::Propose(_))).expect("asks for view 3");
    let entry = pos(
        &out,
        |o| matches!(o, Output::Entered { view, .. } if *view == View::new(3)),
    )
    .expect("enters view 3");
    assert!(ask < entry);
    // The request stays across the entry: its answer is cast in view 3 on c.
    let out = back.answer(3, Some(digest(30)));
    assert!(casts_on(&out, 3, &c));
    let snapshots = back.s.take_early_snapshots();
    assert_eq!(snapshots.len(), 1);
    let (view, id, senders) = &snapshots[0];
    assert_eq!((*view, *id), (View::new(3), c.id()));
    // The own Notarize(c), restored from the journal, is one of the Q votes.
    assert_eq!(senders, &BTreeSet::from([p(back.me), p(l2), p(rest[1])]));
}

/// T1e: the late certification of a parent with more than Q Notarize votes. The leader of
/// view 3 counts the Notarize votes of all four nodes before certify answers, and asks when it
/// answers. The snapshot holds the four senders.
#[test]
fn test_early_t1e_late_certify_with_more_than_q_senders() {
    let net = Net::new(4);
    let l = net.leader(3);
    let mut r = Run::new(&net, l);
    let c1 = r.enter_view_two();
    let _ = r.decide(&c1);
    let c = r.propose_two(&c1);
    for i in r.others_but(&[net.leader(2)]) {
        let _ = r.notarize(i, &c);
    }
    assert!(r.asks.is_empty(), "no request before certify answers");
    let out = r.certified(&c);
    assert_eq!(proposes(&out).len(), 1);
    let snapshots = r.s.take_early_snapshots();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].2.len(), 4);
}

fn t2(stuck_in_v: bool) {
    let net = Net::new(4);
    let (mut r, _c1, c) = Run::asked(&net);
    if stuck_in_v {
        let out = r.timeout(2, TimeoutReason::Leader);
        assert!(!nullifies(&out, 2));
    }
    let payload = digest(30);
    let d = early_vote(&c, 3, payload);
    let out = r.answer(3, Some(payload));
    assert!(
        matches!(out.first(), Some(Output::Relay { round: rd, payload: x }) if *rd == round(3) && *x == payload)
    );
    assert!(matches!(out.get(1), Some(Output::Record(Record::Vote(Vote::Notarize(x)))) if *x == d));
    assert!(matches!(out.get(2), Some(Output::Broadcast(Vote::Notarize(x))) if *x == d));
    assert_eq!(entered(&out), None);
    assert_eq!(r.s.current_view(), View::new(2));
    assert!(
        r.answer(3, Some(digest(31))).is_empty(),
        "a second answer gives nothing"
    );

    let out = r.notarize_public(&c);
    assert_eq!(entered(&out), Some(View::new(3)));
    assert!(proposes(&out).is_empty());
    for _ in 0..2 {
        let out = r.tick();
        assert_eq!(notarize_of(&summary(&out), &d), None);
    }
    let out = r.timeout(3, TimeoutReason::Leader);
    assert!(!nullifies(&out, 3));
    assert_eq!(r.asks.len(), 1);
}

#[test]
fn test_early_t2_answer_in_v_relays_journals_then_sends() {
    t2(false);
    t2(true);
}

/// T2 after a restart in view 2: the node asks again at Q. Its early vote is live, so the
/// node is not stuck in view 3 and the first summaries there omit the vote.
#[test]
fn test_early_t2_restarted_live_vote_does_not_mark_stuck() {
    let net = Net::new(4);
    let l2 = net.leader(2);
    let (r, _c1, c) = Run::asked(&net);
    let mut back = r.restart(&r.journal);
    let rest = back.others_but(&[l2]);
    let _ = back.notarize(l2, &c);
    let _ = back.notarize(rest[0], &c);
    assert_eq!(back.asks.len(), 1);
    let payload = digest(30);
    let d = early_vote(&c, 3, payload);
    let out = back.answer(3, Some(payload));
    assert!(sends(&out, |v| matches!(v, Vote::Notarize(x) if *x == d)));
    let out = back.notarize_public(&c);
    assert_eq!(entered(&out), Some(View::new(3)));
    for _ in 0..2 {
        let out = back.tick();
        assert_eq!(notarize_of(&summary(&out), &d), None);
    }
}

#[test]
fn test_early_t3_restart_restates_the_early_vote() {
    let net = Net::new(4);
    let l2 = net.leader(2);
    let (mut r, _c1, c) = Run::asked(&net);
    let payload = digest(30);
    let d = early_vote(&c, 3, payload);
    let _ = r.answer(3, Some(payload));
    let k2 = r.journal.clone();
    let rest = r.others_but(&[l2]);

    // (a) Restored in view 2. Q1(c) again asks nothing. The first tick carries the vote
    // after the own votes of view 2.
    let mut a = r.restart(&k2);
    assert_eq!(a.s.current_view(), View::new(2));
    let _ = a.notarize(l2, &c);
    let _ = a.notarize(rest[0], &c);
    assert!(a.asks.is_empty());
    let stmts = summary(&a.tick());
    let at = notarize_of(&stmts, &d).expect("the first tick in view 2 restates the vote");
    let own_v = notarize_of(&stmts, &c).expect("the own votes of view 2 come first");
    assert!(own_v < at);

    // (b) Restored in view 2, the exit of view 2 arrives before any tick.
    let mut b = r.restart(&k2);
    let out = b.notarize_public(&c);
    assert_eq!(entered(&out), Some(View::new(3)));
    assert!(b.asks.is_empty());
    assert!(notarize_of(&summary(&b.tick()), &d).is_some());

    // (c) The journal holds the exit of view 2: restored in view 3.
    let _ = r.notarize_public(&c);
    assert_eq!(r.s.current_view(), View::new(3));
    let mut cc = r.restart(&r.journal);
    assert_eq!(cc.s.current_view(), View::new(3));
    assert!(cc.asks.is_empty());
    assert!(notarize_of(&summary(&cc.tick()), &d).is_some());

    // (d) The journal holds the exit of view 3: restored in view 4, nothing for view 3.
    let mut dd = r.restart(&r.journal);
    let _ = dd.null(3);
    assert_eq!(dd.s.current_view(), View::new(4));
    let mut ddd = dd.restart(&dd.journal);
    assert_eq!(ddd.s.current_view(), View::new(4));
    assert!(ddd.asks.iter().all(|ctx| ctx.round != round(3)));
    assert_eq!(notarize_of(&summary(&ddd.tick()), &d), None);
}

#[test]
fn test_early_t4_answer_after_entry_is_cast() {
    let net = Net::new(4);
    let (mut r, _c1, c) = Run::asked(&net);
    let out = r.notarize_public(&c);
    assert_eq!(entered(&out), Some(View::new(3)));
    assert!(proposes(&out).is_empty(), "the pending request stays");
    let payload = digest(30);
    let d = early_vote(&c, 3, payload);
    let out = r.answer(3, Some(payload));
    assert!(sends(&out, |v| matches!(v, Vote::Notarize(x) if *x == d)));
    assert_eq!(r.asks.len(), 1);
}

/// Brings the node from a view below 5 to a request for view 7: decides `c5` of view 5,
/// then makes `c6` of view 6 on it ready. The node must lead view 7.
fn ask_seven(r: &mut Run<'_>) {
    assert_eq!(r.net.leader(7), r.me);
    let c5 = cand(5, &r.net.genesis, 55);
    let _ = r.decide(&c5);
    assert_eq!(r.s.current_view(), View::new(6));
    let c6 = cand(6, &c5, 66);
    let before = r.asks.len();
    let _ = r.ready(&c6);
    assert_eq!(r.asks.len(), before + 1);
    assert_eq!(r.asks.last().unwrap().round, round(7));
}

#[test]
fn test_early_t5_declines() {
    let net = Net::new(4);
    let l2 = net.leader(2);

    // (a) A decline in view 2 sends nothing and casts Nullify at the entry.
    let (mut r, _c1, c) = Run::asked(&net);
    let rest = r.others_but(&[l2]);
    assert!(r.answer(3, None).is_empty());
    let _ = r.notarize(rest[1], &c);
    let _ = r.notarized(rest[0], &c);
    let out = r.notarized(rest[1], &c);
    assert_eq!(entered(&out), Some(View::new(3)));
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Record(Record::Vote(Vote::Nullify(x))) if *x == round(3)))
    );
    assert!(proposes(&out).is_empty());
    assert_eq!(r.asks.len(), 1);

    // (b) A decline, then a jump over view 3: no Nullify(3), and the node asks again in a later
    // view.
    let (mut r, _c1, _c) = Run::asked(&net);
    assert!(r.answer(3, None).is_empty());
    let out = r.null(4);
    assert!(!nullifies(&out, 3));
    assert_eq!(r.s.current_view(), View::new(5));
    ask_seven(&mut r);

    // (c) A decline after the entry casts Nullify(3) in its turn.
    let (mut r, _c1, c) = Run::asked(&net);
    let _ = r.notarize_public(&c);
    assert_eq!(r.s.current_view(), View::new(3));
    let out = r.answer(3, None);
    assert!(nullifies(&out, 3));

    // (d) The mark is volatile: after a restart the node asks once more.
    let (mut r, _c1, c) = Run::asked(&net);
    let _ = r.answer(3, None);
    let mut back = r.restart(&r.journal);
    let rest = back.others_but(&[l2]);
    let _ = back.notarize(l2, &c);
    let _ = back.notarize(rest[0], &c);
    assert_eq!(back.asks.len(), 1);
}

#[test]
fn test_early_t6_request_survives_an_entry_on_another_exit() {
    let net = Net::new(4);
    // Entry into view 3 through nullified(2) while c is not notarized.
    let entry = || {
        let (mut r, c1, c) = Run::asked(&net);
        let out = r.null(2);
        assert_eq!(entered(&out), Some(View::new(3)));
        assert!(proposes(&out).is_empty());
        assert!(!nullifies(&out, 3));
        assert!(!r.s.is_notarized(View::new(2), &c.id()));
        (r, c1, c)
    };
    let payload = digest(30);

    // (a) The answer is cast on c. t_a then casts Nullify(3).
    let (mut r, _c1, c) = entry();
    let d = early_vote(&c, 3, payload);
    let out = r.answer(3, Some(payload));
    assert!(matches!(out.first(), Some(Output::Relay { .. })));
    assert!(matches!(out.get(1), Some(Output::Record(Record::Vote(Vote::Notarize(x)))) if *x == d));
    assert!(matches!(out.get(2), Some(Output::Broadcast(Vote::Notarize(x))) if *x == d));
    let out = r.timeout(3, TimeoutReason::Certification);
    assert!(nullifies(&out, 3));
    assert_eq!(r.asks.len(), 1);

    // (b) A decline casts Nullify(3).
    let (mut r, _c1, _c) = entry();
    assert!(nullifies(&r.answer(3, None), 3));

    // (c) t_l casts Nullify(3), the answer gives nothing.
    let (mut r, _c1, _c) = entry();
    assert!(nullifies(&r.timeout(3, TimeoutReason::Leader), 3));
    assert!(r.answer(3, Some(payload)).is_empty());
}

/// T6d (pure): after the entry into view 3 through nullified(2), f faulty senders state
/// Finalized(c2) for a rival c2 of c, and one honest sender states Finalized(z) for a child
/// z of c2 above view 3. The floor is c2 and the answer counts as a decline.
fn t6d(n: usize) {
    let net = Net::new(n);
    for answer in [Some(digest(30)), None] {
        let (mut r, c1, c) = Run::asked(&net);
        let _ = r.null(2);
        assert_eq!(r.s.current_view(), View::new(3));
        let c2 = cand(2, &c1, 22);
        let z = cand(5, &c2, 55);
        let others = r.others();
        let f = r.s.weak_quorum() - 1;
        // The tuple of c2 is held through one Notarized vote.
        let _ = r.notarized(others[0], &c2);
        let _ = r.s.statement(p(others[0]), Statement::Finalized(z));
        for &i in &others[1..=f] {
            let _ = r.s.statement(p(i), Statement::Finalized(c2.clone()));
        }
        assert_eq!(r.s.highest_finalized(), &c2);
        assert_eq!(r.s.current_view(), View::new(3));
        let out = r.answer(3, answer);
        assert!(nullifies(&out, 3));
        assert!(!sends(&out, |v| matches!(v, Vote::Notarize(_))));
        assert!(proposes(&out).is_empty());
        assert_eq!(r.asks.len(), 1);
        let _ = c;
    }
}

#[test]
fn test_early_t6d_answer_on_a_rival_floor_is_a_decline() {
    t6d(4);
    t6d(7);
}

#[test]
fn test_early_t7_jump_drops_the_request() {
    let net = Net::new(4);
    for answer in [Some(digest(30)), None] {
        let (mut r, _c1, _c) = Run::asked(&net);
        let out = r.null(4);
        assert_eq!(entered(&out), Some(View::new(5)));
        assert!(r.answer(3, answer).is_empty());
        ask_seven(&mut r);
    }
}

#[test]
fn test_early_t8_blocking_facts() {
    // (a) An own Notarize for a rival of c blocks Finalize(c) and the request (n = 7).
    let net7 = Net::new(7);
    let mut r = Run::new(&net7, net7.leader(3));
    let c1 = r.enter_view_two();
    let rival = r.propose_two(&c1);
    let c = cand(2, &c1, 3);
    let l2 = net7.leader(2);
    for i in r.others_but(&[l2]).into_iter().take(5) {
        let _ = r.notarize(i, &c);
    }
    let _ = r.certified(&c);
    let _ = r.decide(&c1);
    assert!(
        !r.s.own_votes(View::new(2))
            .iter()
            .any(|v| matches!(v, Vote::Finalize(..)))
    );
    assert!(r.asks.is_empty());
    let _ = rival;

    let net = Net::new(4);
    let l2 = net.leader(2);
    // (b) An own Nullify(2) from t_a blocks Finalize(c).
    let mut r = Run::new(&net, net.leader(3));
    let c1 = r.enter_view_two();
    assert!(nullifies(&r.timeout(2, TimeoutReason::Certification), 2));
    let c = cand(2, &c1, 2);
    let _ = r.notarize(l2, &c);
    for i in r.others_but(&[l2]) {
        let _ = r.notarize(i, &c);
    }
    let _ = r.certified(&c);
    let _ = r.decide(&c1);
    assert!(r.asks.is_empty());

    // (c) Finalize(c) at the floor of view 0, then the own Nullified(2), then the decision
    // of c1: no request.
    let mut r = Run::new(&net, net.leader(3));
    let c1 = r.enter_view_two();
    let c = r.propose_two(&c1);
    let rest = r.others_but(&[l2]);
    let _ = r.notarize(rest[0], &c);
    let _ = r.certified(&c);
    assert!(r.asks.is_empty());
    for i in r.others() {
        let _ = r.nullify(i, 2);
    }
    assert!(
        r.s.own_votes(View::new(2))
            .iter()
            .any(|v| matches!(v, Vote::Nullified(_)))
    );
    assert_eq!(r.s.current_view(), View::new(2));
    let _ = r.decide(&c1);
    assert!(r.asks.is_empty());

    // (d) The own Nullified(2) after the request: the answer is cast.
    let (mut r, _c1, c) = Run::asked(&net);
    for i in r.others() {
        let _ = r.nullify(i, 2);
    }
    assert_eq!(r.s.current_view(), View::new(2));
    let payload = digest(30);
    let d = early_vote(&c, 3, payload);
    let out = r.answer(3, Some(payload));
    assert!(sends(&out, |v| matches!(v, Vote::Notarize(x) if *x == d)));
}

#[test]
fn test_early_t9_last_view_and_members() {
    // (a) Floor at u64::MAX - 2: no request for u64::MAX.
    let (mut nodes, floor, _) = start_at_floor(u64::MAX - 2);
    let last = View::new(u64::MAX);
    let me = nodes[0].leader(last).get() as usize;
    let v = View::new(u64::MAX - 1);
    let leader_v = nodes[0].leader(v).get() as usize;
    let c = Candidate::new(
        Round::new(Epoch::new(0), v),
        floor.view(),
        floor.id(),
        digest(9),
    );
    let s = &mut nodes[me];
    assert_eq!(s.current_view(), v);
    let mut all = s.vote(Participant::from_usize(leader_v), Vote::Notarize(c.clone()));
    all.extend(s.verified(v, c.id(), true));
    let other = (0..4).find(|&i| i != me && i != leader_v).unwrap();
    all.extend(s.vote(Participant::from_usize(other), Vote::Notarize(c.clone())));
    all.extend(s.certified(c.round, c.payload, true));
    assert!(
        all.iter()
            .any(|o| matches!(o, Output::Broadcast(Vote::Finalize(x)) if *x == c))
    );
    assert!(!all.iter().any(|o| matches!(o, Output::Propose(_))));

    // (b) A keyless member asks nothing, early or under R1.
    let net = Net::new(4);
    let l = net.leader(3);
    let member = Scheme::member(net.schemes[0].participants().clone(), &net.key(l)).unwrap();
    let elector = RoundRobin::<Sha256>::default().build(member.participants());
    let mut s: TestState = State::new(E, member, elector, net.genesis.clone());
    let mut all = s.end_replay();
    let c1 = cand(1, &net.genesis, 1);
    let c = cand(2, &c1, 2);
    for i in (0..4).filter(|&i| i != l) {
        all.extend(s.vote(p(i), Vote::Notarize(c1.clone())));
        all.extend(s.vote(p(i), Vote::Notarized(c1.clone())));
    }
    all.extend(s.certified(c1.round, c1.payload, true));
    for i in (0..4).filter(|&i| i != l) {
        all.extend(s.vote(p(i), Vote::Notarize(c.clone())));
        all.extend(s.vote(p(i), Vote::Finalize(c1.clone())));
    }
    all.extend(s.certified(c.round, c.payload, true));
    for i in (0..4).filter(|&i| i != l) {
        all.extend(s.vote(p(i), Vote::Notarized(c.clone())));
    }
    assert_eq!(s.current_view(), View::new(3));
    assert!(!all.iter().any(|o| matches!(o, Output::Propose(_))));
}

/// An elector that names `twice` for views 2 and 3, and the round-robin leader otherwise.
#[derive(Clone)]
struct Twice {
    inner: RoundRobinElector<Scheme<PublicKey>>,
    twice: Participant,
}

impl Elector<Scheme<PublicKey>> for Twice {
    type Mode = crate::simplex::elector::Scheduled;

    fn terms(&self) -> crate::simplex::elector::Terms {
        Elector::<Scheme<PublicKey>>::terms(&self.inner)
    }

    fn elect(&self, round: Round, input: ()) -> Participant {
        let view = round.view().get();
        if view == 2 || view == 3 {
            self.twice
        } else {
            self.inner.elect(round, input)
        }
    }
}

#[test]
fn test_early_t10_one_leader_for_two_views_asks_once_at_a_time() {
    let net = Net::new(4);
    let x = net.leader(3);
    let scheme = net.schemes[x].clone();
    let inner = RoundRobin::<Sha256>::default().build(scheme.participants());
    let twice = Twice { inner, twice: p(x) };
    let mut s = State::new(E, scheme, twice, net.genesis.clone());
    let mut all = s.end_replay();
    let l1 = net.leader(1);
    assert_ne!(l1, x);
    let c1 = cand(1, &net.genesis, 1);
    let others: Vec<usize> = (0..4).filter(|&i| i != x).collect();
    all.extend(s.vote(p(l1), Vote::Notarize(c1.clone())));
    all.extend(s.verified(View::new(1), c1.id(), true));
    for &i in &others {
        all.extend(s.vote(p(i), Vote::Notarize(c1.clone())));
        all.extend(s.vote(p(i), Vote::Notarized(c1.clone())));
    }
    all.extend(s.certified(c1.round, c1.payload, true));
    assert_eq!(s.current_view(), View::new(2));
    // R1 asks for view 2 at the entry. Its answer is c, the node's own proposal.
    let asks: Vec<_> = all
        .iter()
        .filter(|o| matches!(o, Output::Propose(_)))
        .collect();
    assert_eq!(asks.len(), 1);
    assert!(matches!(asks[0], Output::Propose(ctx) if ctx.round == round(2)));
    let mut all = s.proposed(View::new(2), Some(digest(2)));
    let c = cand(2, &c1, 2);
    assert!(
        all.iter()
            .any(|o| matches!(o, Output::Broadcast(Vote::Notarize(y)) if *y == c))
    );
    all.extend(s.certified(c.round, c.payload, true));
    for &i in &others {
        all.extend(s.vote(p(i), Vote::Finalize(c1.clone())));
    }
    assert_eq!(s.highest_finalized(), &c1);
    assert!(
        !all.iter().any(|o| matches!(o, Output::Propose(_))),
        "no Q1(c) yet"
    );
    let out = s.vote(p(others[0]), Vote::Notarize(c.clone()));
    assert!(out.iter().all(|o| !matches!(o, Output::Propose(_))));
    let out = s.vote(p(others[1]), Vote::Notarize(c.clone()));
    let asks: Vec<_> = out
        .iter()
        .filter(|o| matches!(o, Output::Propose(_)))
        .collect();
    assert_eq!(asks.len(), 1);
    assert!(matches!(asks[0], Output::Propose(ctx) if ctx.round == round(3)));
    // The request is pending: its answer is cast in view 3 on c.
    let out = s.proposed(View::new(3), Some(digest(3)));
    assert!(casts_on(&out, 3, &c));
}

#[test]
fn test_early_t11_followers_take_the_early_proposal_at_entry() {
    let net = Net::new(4);
    let l = net.leader(3);
    let x = net.leader(4);
    let rest: Vec<usize> = (0..4).filter(|&i| i != x).collect();
    let follower = |prefill: bool| {
        let mut r = Run::new(&net, x);
        let c1 = r.enter_view_two();
        let c = r.propose_two(&c1);
        if prefill {
            for view in 4..20 {
                let _ = r.nullify(l, view);
            }
        }
        let d = early_vote(&c, 3, digest(30));
        let _ = r.notarize(l, &d);
        let other = (0..4)
            .find(|&i| i != x && i != l && i != net.leader(2))
            .unwrap();
        let _ = r.notarize(other, &c);
        let _ = r.certified(&c);
        (r, c, d)
    };
    let verifies = |out: &Out, d: &Cand| {
        out.iter()
            .any(|o| matches!(o, Output::Verify { candidate_id, .. } if *candidate_id == d.id()))
    };

    // (a) Entry through notarized(c): Verify(d) in the entry turn.
    let (mut r, c, d) = follower(false);
    let out = r.notarize_public(&c);
    assert_eq!(entered(&out), Some(View::new(3)));
    assert!(verifies(&out, &d));

    // (b) Entry through nullified(2): no Verify, no Nullify at t_l; Verify once c is an eligible
    // parent.
    let (mut r, c, d) = follower(false);
    let out = r.null(2);
    assert_eq!(entered(&out), Some(View::new(3)));
    assert!(!verifies(&out, &d));
    assert!(!nullifies(&r.timeout(3, TimeoutReason::Leader), 3));
    let mut all = Vec::new();
    for &i in rest.iter().take(3) {
        all.extend(r.notarized(i, &c));
    }
    assert!(verifies(&all, &d));

    // (c) Votes of L fill 16 higher views: no proposal at the entry, Nullify at t_l.
    let (mut r, c, d) = follower(false);
    for view in 4..20 {
        let _ = r.nullify(l, view);
    }
    let out = r.notarize_public(&c);
    assert!(!verifies(&out, &d));
    // (e) A summary of L brings d again before t_l.
    let batch = Batch::new(vec![Statement::Notarize(d.clone())]).unwrap();
    let out = r.s.batch(p(l), batch);
    assert!(verifies(&out, &d));

    // (f) After t_l: the follower cast Nullify(3), so d gives no Verify and no own Notarize(d).
    let (mut r, c, d) = follower(false);
    for view in 4..20 {
        let _ = r.nullify(l, view);
    }
    let _ = r.notarize_public(&c);
    assert!(nullifies(&r.timeout(3, TimeoutReason::Leader), 3));
    let batch = Batch::new(vec![Statement::Notarize(d.clone())]).unwrap();
    let out = r.s.batch(p(l), batch);
    assert!(!verifies(&out, &d));
    assert!(!sends(&out, |v| matches!(v, Vote::Notarize(_))));

    // (d) L's budget is full when d arrives.
    let (mut r, c, d) = follower(true);
    let out = r.notarize_public(&c);
    assert!(!verifies(&out, &d));
    assert!(nullifies(&r.timeout(3, TimeoutReason::Leader), 3));
}

#[test]
fn test_early_t12_restored_lock_blocks_rival_votes() {
    let net = Net::new(4);
    let l2 = net.leader(2);
    let (mut r, c1, c) = Run::asked(&net);
    let _ = r.answer(3, Some(digest(30)));
    let mut back = r.restart(&r.journal);
    assert_eq!(back.s.current_view(), View::new(2));
    let c2 = cand(2, &c1, 22);
    let mut all = Vec::new();
    for i in back.others_but(&[l2]) {
        all.extend(back.notarize(i, &c2));
    }
    all.extend(back.timeout(2, TimeoutReason::Certification));
    assert!(!sends(&all, |v| matches!(v, Vote::Echo(x) if *x == c2)));
    assert!(!nullifies(&all, 2));
    assert!(!sends(
        &all,
        |v| matches!(v, Vote::Notarize(x) if x.view() == View::new(3))
    ));
    assert!(back.asks.is_empty());
    let _ = c;
}

/// T13 (pure): W `Finalized` statements for a view at or above view 3 move the node over view 3
/// while a request for it is pending. The request is gone and its answer gives nothing.
#[test]
fn test_early_t13_floor_moves_while_a_request_is_pending() {
    let net = Net::new(4);
    let payload = digest(30);
    for view in [3u64, 5] {
        let (mut r, _c1, c) = Run::asked(&net);
        let x = cand(view, &c, 40);
        for i in r.others().into_iter().take(2) {
            let _ = r.s.statement(p(i), Statement::Finalized(x.clone()));
        }
        assert!(r.s.current_view() > View::new(3), "view {view}");
        assert!(r.answer(3, Some(payload)).is_empty());
    }
}

/// T15: a child of the early vote that a faulty peer named in advance completes the fact of the
/// parent in the turn of the answer: `FV(c)` reaches `Q` with the `Finalized` statement of the
/// child. The turn journals the vote first, then the decision of the parent, then enters view 3. A
/// crash that keeps the vote and loses the rest restores the node in view 2 with its vote, and the
/// node asks for nothing.
#[test]
fn test_early_t15_answer_turn_journals_the_vote_first() {
    let net = Net::new(4);
    let l2 = net.leader(2);
    let (mut r, _c1, c) = Run::asked(&net);
    let rest = r.others_but(&[l2]);
    let payload = digest(30);
    let d = early_vote(&c, 3, payload);
    let x = cand(4, &d, 44);
    let _ = r.finalize(rest[1], &c);
    let z = rest[0];
    let _ = r.s.statement(p(z), Statement::Finalized(x));
    let prior = r.journal.clone();
    let out = r.answer(3, Some(payload));
    let vote = pos(
        &out,
        |o| matches!(o, Output::Record(Record::Vote(Vote::Notarize(y))) if *y == d),
    )
    .unwrap();
    let fact = pos(
        &out,
        |o| matches!(o, Output::Record(Record::Finalized { candidate, .. }) if *candidate == c),
    )
    .expect("the turn records the decision of c");
    let entry = pos(
        &out,
        |o| matches!(o, Output::Entered { view, .. } if *view == View::new(3)),
    )
    .unwrap();
    assert!(vote < fact && fact < entry);

    // A crash keeps the prefix of the turn's records up to the vote.
    let mut prefix = prior;
    prefix.push(Record::Vote(Vote::Notarize(d.clone())));
    let back = r.restart(&prefix);
    assert_eq!(back.s.current_view(), View::new(2));
    assert!(back.asks.is_empty());
    assert!(back.s.own_votes(View::new(3)).contains(&Vote::Notarize(d)));
}

/// View 1 holds two notarized and certified candidates p and p2 at the leader of view 3,
/// which enters view 2.
fn two_parents(r: &mut Run<'_>) -> (Cand, Cand) {
    let pp = cand(1, &r.net.genesis, 1);
    let p2 = cand(1, &r.net.genesis, 11);
    let _ = r.notarize(r.net.leader(1), &pp);
    let _ = r.verified(&pp);
    for c in [&pp, &p2] {
        for i in r.others() {
            let _ = r.notarized(i, c);
        }
        let _ = r.certified(c);
    }
    assert_eq!(r.s.current_view(), View::new(2));
    (pp, p2)
}

#[test]
fn test_early_t16_floor_by_view_and_id() {
    let net = Net::new(4);
    let l = net.leader(3);
    let l2 = net.leader(2);

    // (a) c* is on p2, the floor becomes p: no request.
    let mut r = Run::new(&net, l);
    let (pp, p2) = two_parents(&mut r);
    let star = cand(2, &p2, 2);
    let _ = r.ready(&star);
    assert!(
        r.s.own_votes(View::new(2))
            .iter()
            .any(|v| matches!(v, Vote::Finalize(x) if *x == star))
    );
    let _ = r.decide(&pp);
    assert_eq!(r.s.highest_finalized(), &pp);
    assert!(r.asks.is_empty());

    // (b) c names the floor by id two views above it: no request.
    let mut r = Run::new(&net, l);
    let _ = r.null(1);
    assert_eq!(r.s.current_view(), View::new(2));
    let c = cand(2, &net.genesis, 2);
    let _ = r.ready(&c);
    assert!(
        r.s.own_votes(View::new(2))
            .iter()
            .any(|v| matches!(v, Vote::Finalize(x) if *x == c))
    );
    assert!(r.asks.is_empty());

    // (c) c on the floor p and c* on p2 with one payload: the vote names id(c).
    let mut r = Run::new(&net, l);
    let (pp, p2) = two_parents(&mut r);
    let star = cand(2, &p2, 2);
    let c = cand(2, &pp, 2);
    assert_eq!(star.payload, c.payload);
    let other = r.others_but(&[l2])[1];
    let _ = r.notarize(other, &star);
    let _ = r.decide(&pp);
    let _ = r.ready(&c);
    assert_eq!(r.asks.len(), 1);
    let payload = digest(30);
    let out = r.answer(3, Some(payload));
    assert!(sends(
        &out,
        |v| matches!(v, Vote::Notarize(x) if x.parent_id == c.id())
    ));
}
