//! Simulations of the early proposal of the next leader (EARLY): a run on a clock with fixed
//! message delays and application latencies that measures the times of entries, proposals and
//! decisions, and scripted schedules on the simulation.

use super::*;

/// One step of a run on a clock.
#[derive(Clone, Debug)]
enum Step {
    Deliver {
        from: Participant,
        to: usize,
        msg: WireMsg,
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
type Delay = Box<dyn Fn(Participant, usize, &WireMsg) -> u64>;

/// Settings of a run on a clock.
struct Setup {
    /// Time that each message takes.
    delay: Delay,
    /// Views whose leader proposes nothing.
    silent: BTreeSet<View>,
    /// Views whose leader gets no payload: the application answers its request with none.
    declined: BTreeSet<View>,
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
struct Clock {
    states: Vec<SimState>,
    setup: Setup,
    now: u64,
    steps: BTreeMap<(u64, u64), Step>,
    seq: u64,
    turn: u64,
    /// Time and turn of each entry of each node into a view.
    entered: Vec<BTreeMap<View, (u64, u64)>>,
    /// Time and turn of each decision of each node.
    decided: Vec<BTreeMap<View, (u64, u64)>>,
    /// Time of each own `Nullify` vote of each node, by view.
    nullify_cast: Vec<BTreeMap<View, u64>>,
    /// Time of each leader's proposal: the broadcast of its `Notarize`.
    proposed: BTreeMap<View, u64>,
    /// Time of each request for a payload, by view, in the order they were made.
    asked: BTreeMap<View, Vec<u64>>,
    /// Time of each own `Notarize` vote of each node, by view.
    voted: Vec<BTreeMap<View, u64>>,
    /// Time of the first summary of each node that states its own `Notarize` of a view.
    restated: Vec<BTreeMap<View, u64>>,
}

impl Clock {
    fn new(
        seed: u64,
        n: usize,
        delay: Delay,
        silent: BTreeSet<View>,
        timeouts: (u64, u64),
    ) -> Self {
        let setup = Setup {
            delay,
            silent,
            declined: BTreeSet::new(),
            crashed: BTreeSet::new(),
            timeouts,
            costs: (0, 0),
            tick: None,
        };
        Self::with_setup(seed, n, setup)
    }

    fn with_setup(seed: u64, n: usize, setup: Setup) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed);
        let schemes = fixture(&mut rng, n as u32).schemes;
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
            asked: BTreeMap::new(),
            voted: vec![BTreeMap::new(); n],
            restated: vec![BTreeMap::new(); n],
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

    fn push(&mut self, at: u64, step: Step) {
        self.seq += 1;
        self.steps.insert((at, self.seq), step);
    }

    /// Delivers `msg` from `from` to `to` at time `at`.
    fn inject(&mut self, at: u64, from: Participant, to: usize, msg: WireMsg) {
        self.push(at, Step::Deliver { from, to, msg });
    }

    fn send(&mut self, from: usize, to: usize, msg: WireMsg) {
        if self.setup.crashed.contains(&to) {
            return;
        }
        let sender = Participant::from_usize(from);
        let at = self.now + (self.setup.delay)(sender, to, &msg);
        self.inject(at, sender, to, msg);
    }

    fn broadcast(&mut self, from: usize, msg: WireMsg) {
        for to in 0..self.states.len() {
            if to != from {
                self.send(from, to, msg.clone());
            }
        }
    }

    fn dispatch(&mut self, idx: usize, outputs: Vec<Output<PublicKey, Sha256Digest>>) {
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
                    if let Vote::Notarize(c) = &vote {
                        self.voted[idx].entry(c.view()).or_insert(self.now);
                        if self.states[idx].leader(c.view()).get() as usize == idx {
                            self.proposed.entry(c.view()).or_insert(self.now);
                        }
                    }
                    self.broadcast(idx, WireMsg::Single(Statement::from(vote)));
                }
                Output::BroadcastFinalized(c) => {
                    self.broadcast(idx, WireMsg::Single(Statement::Finalized(c)));
                }
                Output::BroadcastBatch(batch) => {
                    for s in batch.statements() {
                        if let Statement::Notarize(c) = s {
                            self.restated[idx].entry(c.view()).or_insert(self.now);
                        }
                    }
                    self.broadcast(idx, WireMsg::Batch(batch));
                }
                Output::Propose(ctx) => {
                    let view = ctx.round.view();
                    self.asked.entry(view).or_default().push(self.now);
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
                };
                (to, out)
            }
            Step::Propose { node, view } => {
                if self.setup.silent.contains(&view) {
                    return true;
                }
                let payload = if self.setup.declined.contains(&view) {
                    None
                } else {
                    let mut payload = [0u8; 32];
                    payload[..8].copy_from_slice(&view.get().to_be_bytes());
                    Some(Sha256Digest::from(payload))
                };
                (node, self.states[node].proposed(view, payload))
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

/// Runs a clock with uniform delay `DELTA` and no work at the nodes.
const DELTA: u64 = 100;

fn uniform() -> Delay {
    Box::new(|_, _, _| DELTA)
}

/// Returns the participant index that leads `view` under the default round robin of `n`.
fn leader_of(clock: &Clock, view: u64) -> usize {
    clock.states[0].leader(View::new(view)).get() as usize
}

/// H1 (C1): with every node up, a proposal goes out every two hops from view 2, one hop before
/// any node enters its view, and every view is final three hops after its proposal.
fn run_h1(n: usize) {
    const VIEWS: u64 = 10;
    let mut clock = Clock::new(n as u64, n, uniform(), BTreeSet::new(), (100_000, 150_000));
    clock.run((2 * VIEWS + 1) * DELTA);
    for w in 1..=VIEWS {
        let view = View::new(w);
        let proposal = (2 * w - 2) * DELTA;
        let entry = if w == 1 { 0 } else { (2 * w - 1) * DELTA };
        assert_eq!(clock.proposed[&view], proposal, "n={n} v{w}");
        assert_eq!(clock.asked[&view].len(), 1, "n={n} v{w}");
        for i in 0..n {
            assert_eq!(clock.entered[i][&view].0, entry, "n={n} node {i} v{w}");
            assert_eq!(
                clock.decided[i][&view].0,
                (2 * w + 1) * DELTA,
                "n={n} node {i} v{w}"
            );
        }
    }
}

#[test]
fn sim_early_h1_two_hops_per_view() {
    run_h1(4);
    run_h1(7);
}

/// H2 (C2): with f nodes that never run and lead no view of the window, the times of H1 hold at
/// the other nodes.
fn run_h2(n: usize) {
    let f = N3f1::max_faults(n) as usize;
    let probe = Clock::new(n as u64, n, uniform(), BTreeSet::new(), (100_000, 150_000));
    let window = (n - f) as u64;
    let crashed: BTreeSet<usize> = (window + 1..=n as u64)
        .map(|v| leader_of(&probe, v))
        .collect();
    assert_eq!(crashed.len(), f);
    let setup = Setup {
        delay: uniform(),
        silent: BTreeSet::new(),
        declined: BTreeSet::new(),
        crashed,
        timeouts: (100_000, 150_000),
        costs: (0, 0),
        tick: None,
    };
    let mut clock = Clock::with_setup(n as u64, n, setup);
    clock.run((2 * window + 1) * DELTA);
    for w in 1..=window {
        let view = View::new(w);
        assert_eq!(clock.proposed[&view], (2 * w - 2) * DELTA, "n={n} v{w}");
        for i in clock.running() {
            let entry = if w == 1 { 0 } else { (2 * w - 1) * DELTA };
            assert_eq!(clock.entered[i][&view].0, entry, "n={n} node {i} v{w}");
            assert_eq!(
                clock.decided[i][&view].0,
                (2 * w + 1) * DELTA,
                "n={n} node {i} v{w}"
            );
        }
    }
}

#[test]
fn sim_early_h2_silent_voters_keep_the_times() {
    run_h2(4);
    run_h2(7);
}

/// H3 (C3): after a view k without a proposal, views k + 1 and k + 2 are proposed at their
/// entry and take three hops, and view k + 3 is proposed one hop before its entry and takes two.
fn run_h3(n: usize) {
    const T: u64 = 10;
    let k = 4u64;
    let silent = BTreeSet::from([View::new(k)]);
    let mut clock = Clock::new(n as u64, n, uniform(), silent, (T * DELTA, 2 * T * DELTA));
    clock.run(60 * DELTA);
    let entered = |v: u64| {
        let t = clock.entered[0][&View::new(v)].0;
        for (i, times) in clock.entered.iter().enumerate() {
            assert_eq!(times[&View::new(v)].0, t, "n={n} node {i} v{v}");
        }
        t
    };
    let e = entered(k);
    assert_eq!(e, (2 * k - 1) * DELTA);
    for (i, cast) in clock.nullify_cast.iter().enumerate() {
        assert_eq!(cast[&View::new(k)], e + T * DELTA, "n={n} node {i}");
    }
    assert_eq!(entered(k + 1), e + (T + 2) * DELTA);
    assert_eq!(clock.proposed[&View::new(k + 1)], entered(k + 1));
    assert_eq!(entered(k + 2), entered(k + 1) + 3 * DELTA);
    assert_eq!(clock.proposed[&View::new(k + 2)], entered(k + 2));
    assert_eq!(entered(k + 3), entered(k + 2) + 3 * DELTA);
    assert_eq!(clock.proposed[&View::new(k + 3)], entered(k + 3) - DELTA);
    assert_eq!(entered(k + 4), entered(k + 3) + 2 * DELTA);
}

#[test]
fn sim_early_h3_after_a_silent_leader() {
    run_h3(4);
    run_h3(7);
}

/// H4 (C4): cycles of n views with crashed leaders. `slots` marks the crashed positions of a
/// cycle that starts at view `start`. Returns the hops of three cycles from `start`.
fn run_h4(n: usize, start: u64, slots: &[bool]) -> Vec<u64> {
    const T: u64 = 10;
    let probe = Clock::new(n as u64, n, uniform(), BTreeSet::new(), (100_000, 150_000));
    let crashed: BTreeSet<usize> = slots
        .iter()
        .enumerate()
        .filter(|(_, x)| **x)
        .map(|(j, _)| leader_of(&probe, start + j as u64))
        .collect();
    let setup = Setup {
        delay: uniform(),
        silent: BTreeSet::new(),
        declined: BTreeSet::new(),
        crashed,
        timeouts: (T * DELTA, 2 * T * DELTA),
        costs: (0, 0),
        tick: None,
    };
    let mut clock = Clock::with_setup(n as u64, n, setup);
    let last = start + 3 * n as u64;
    clock.run_until(|c| {
        c.running()
            .iter()
            .all(|&i| c.entered[i].contains_key(&View::new(last)))
    });
    let at = |v: u64| clock.entered[clock.running()[0]][&View::new(v)].0;
    (0..3)
        .map(|j| (at(start + (j + 1) * n as u64) - at(start + j * n as u64)) / DELTA)
        .collect()
}

/// The cycles of H4: n = 4 with slots H H H X from view 1, where the first cycle takes 9 + t and
/// the next ones 10 + t, and n = 7 with slots X H X H H H H from view 1, 17 + 2t in every cycle.
#[test]
fn sim_early_h4_cycles_with_crashed_leaders() {
    const T: u64 = 10;
    assert_eq!(
        run_h4(4, 1, &[false, false, false, true]),
        vec![9 + T, 10 + T, 10 + T]
    );
    let slots = [true, false, true, false, false, false, false];
    assert_eq!(run_h4(7, 1, &slots), vec![17 + 2 * T; 3]);
}

/// C5: `propose` takes 3/2 hops. Each view gets one request, and its proposal goes out P after
/// the request, after the leader entered the view.
fn run_c5(n: usize) {
    const P: u64 = 3 * DELTA / 2;
    let setup = Setup {
        delay: uniform(),
        silent: BTreeSet::new(),
        declined: BTreeSet::new(),
        crashed: BTreeSet::new(),
        timeouts: (100_000, 150_000),
        costs: (P, 0),
        tick: None,
    };
    let mut clock = Clock::with_setup(n as u64, n, setup);
    clock.run(40 * DELTA);
    for w in 2..=8u64 {
        let view = View::new(w);
        let asks = &clock.asked[&view];
        assert_eq!(asks.len(), 1, "n={n} v{w}");
        assert_eq!(clock.proposed[&view], asks[0] + P, "n={n} v{w}");
        let l = leader_of(&clock, w);
        assert!(
            asks[0] < clock.entered[l][&view].0,
            "n={n} v{w}: an early request"
        );
        assert!(
            clock.proposed[&view] > clock.entered[l][&view].0,
            "n={n} v{w}"
        );
    }
}

#[test]
fn sim_early_c5_slow_build_is_answered_inside_the_view() {
    run_c5(4);
    run_c5(7);
}

/// H5 (C6): with certify and verify time C, a proposal goes out every 2 Delta + 2 C, a gain of
/// max(0, Delta - C) over the base's 3 Delta + C when C <= Delta, and none when C >= Delta.
fn run_h5(n: usize, c: u64, period: u64) {
    let setup = Setup {
        delay: uniform(),
        silent: BTreeSet::new(),
        declined: BTreeSet::new(),
        crashed: BTreeSet::new(),
        timeouts: (100_000, 150_000),
        costs: (0, c),
        tick: None,
    };
    let mut clock = Clock::with_setup(n as u64, n, setup);
    clock.run(80 * DELTA);
    for w in 3..=8u64 {
        let gap = clock.proposed[&View::new(w + 1)] - clock.proposed[&View::new(w)];
        assert_eq!(gap, period, "n={n} C={c} v{w}");
    }
}

#[test]
fn sim_early_h5_gain_depends_on_certify_time() {
    for n in [4, 7] {
        // C = Delta / 2: 3 Delta per view, against 3.5 Delta in the base.
        run_h5(n, DELTA / 2, 3 * DELTA);
        // C = 2 Delta: 6 Delta per view, as in the base.
        run_h5(n, 2 * DELTA, 6 * DELTA);
    }
}

/// C7: the `Notarized` and `Finalize` votes of view `V` reach follower X `x` late. X votes
/// for the proposal of `V + 1` at its entry, `x` after the others. The other times are those
/// of H1.
fn run_c7(n: usize) {
    const V: u64 = 4;
    const X: u64 = DELTA / 2;
    let probe = Clock::new(n as u64, n, uniform(), BTreeSet::new(), (100_000, 150_000));
    let x = (0..n)
        .find(|&i| i != leader_of(&probe, V + 1) && i != leader_of(&probe, V + 2))
        .unwrap();
    let delay: Delay = Box::new(move |_, to, msg| {
        let late = matches!(
            msg,
            WireMsg::Single(Statement::Notarized(c) | Statement::Finalize(c)) if c.view() == View::new(V)
        );
        if to == x && late { DELTA + X } else { DELTA }
    });
    let mut clock = Clock::new(n as u64, n, delay, BTreeSet::new(), (100_000, 150_000));
    clock.run(30 * DELTA);
    let u = View::new(V + 1);
    let entry = (2 * (V + 1) - 1) * DELTA;
    assert_eq!(clock.entered[x][&u].0, entry + X);
    assert_eq!(clock.voted[x][&u], entry + X);
    for i in (0..n).filter(|&i| i != x) {
        assert_eq!(clock.entered[i][&u].0, entry, "node {i}");
        if i != leader_of(&clock, V + 1) {
            assert_eq!(clock.voted[i][&u], entry, "node {i}");
        }
    }
    for w in 1..=8u64 {
        assert_eq!(clock.proposed[&View::new(w)], (2 * w - 2) * DELTA, "v{w}");
        for i in (0..n).filter(|&i| i != x) {
            assert_eq!(
                clock.decided[i][&View::new(w)].0,
                (2 * w + 1) * DELTA,
                "node {i} v{w}"
            );
        }
    }
}

#[test]
fn sim_early_c7_late_follower_votes_at_its_entry() {
    run_c7(4);
    run_c7(7);
}

/// Returns a simulation of `n` nodes with `byz` faulty ones whose leader order satisfies
/// `order` for views 1 to 4.
fn with_order(
    seed: u64,
    n: usize,
    byz: usize,
    order: impl Fn(&[usize]) -> bool,
) -> (Sim, Vec<usize>) {
    (0u64..1_000)
        .find_map(|s| {
            let sim = Sim::with_elector(
                seed,
                n,
                byz,
                CertifyPolicy::AlwaysTrue,
                ByzantinePolicy::Silent,
                RoundRobin::shuffled(&s.to_be_bytes()),
            );
            let leaders: Vec<usize> = (1..=4)
                .map(|v| sim.nodes[0].state.leader(View::new(v)).get() as usize)
                .collect();
            order(&leaders).then_some((sim, leaders))
        })
        .expect("a leader order")
}

/// Moves the pooled messages that `select` accepts out of the pool.
fn hold(sim: &mut Sim, select: impl Fn(&InFlight) -> bool) -> Vec<InFlight> {
    let (held, rest): (Vec<_>, Vec<_>) =
        std::mem::take(&mut sim.pool).into_iter().partition(select);
    sim.pool = rest;
    held
}

/// S1, the fork schedule (n = 4): faulty Z leads view 1 and sends c1 to A, the leader of view
/// 2, and c2 to B and C. B and C hold Q1(c2) and cast Finalize(c2), A holds two Notarize(c1)
/// votes. A asks nothing in view 1, enters view 2 on notarized(c2), proposes on c2 under R1,
/// and view 2 decides.
#[test]
fn sim_early_s1_fork_schedule() {
    let (mut sim, leaders) = with_order(410_000, 4, 1, |l| l[0] == 3 && l[1] != 3);
    let z = Participant::new(3);
    let a = leaders[1];
    let rest: Vec<usize> = (0..3).filter(|&i| i != a).collect();
    let (b, c) = (rest[0], rest[1]);
    let round = Round::new(Epoch::new(0), View::new(1));
    let g = sim.genesis.clone();
    let c1 = Candidate::new(round, View::zero(), g.id(), sim.next_digest());
    let c2 = Candidate::new(round, View::zero(), g.id(), sim.next_digest());
    for (x, holders) in [(&c1, vec![a]), (&c2, vec![b, c])] {
        sim.known_candidates.insert(x.id(), x.clone());
        sim.publish(x, holders.iter().copied());
        for i in holders {
            sim.enqueue(z, i, WireMsg::Single(Statement::Notarize(x.clone())));
        }
    }
    sim.deliver_selected(|m| m.from == z);
    for i in [a, b, c] {
        sim.answer_node(i);
    }
    // B and C exchange their votes: Q1(c2) = {Z, B, C}. They certify c2 and cast Finalize(c2).
    let (pb, pc) = (Participant::from_usize(b), Participant::from_usize(c));
    sim.deliver_selected(|m| {
        (m.from == pb || m.from == pc) && (m.to == b || m.to == c) && carries_notarize(m, &c2)
    });
    for i in [b, c] {
        sim.answer_node(i);
        assert!(
            sim.nodes[i]
                .journal
                .iter()
                .any(|r| matches!(r, Record::Vote(Vote::Finalize(x)) if *x == c2))
        );
    }
    // A holds Notarize(c1) from Z and A only, and asks nothing in view 1.
    assert!(sim.nodes[a].pending_propose.is_none());
    // A counts Notarized(c2) of B and C, casts its own, certifies c2 and enters view 2.
    sim.deliver_selected(|m| m.to == a && carries_notarized(m, &c2));
    sim.answer_node(a);
    assert_eq!(sim.nodes[a].state.current_view(), View::new(2));
    let ctx = sim.nodes[a]
        .pending_propose
        .clone()
        .expect("A leads view 2");
    assert_eq!(ctx.round.view(), View::new(2));
    assert_eq!(ctx.parent, (View::new(1), c2.payload));
    let d = sim.propose_at(a);
    sim.drain_steps(3_000);
    for (i, node) in sim.nodes.iter().enumerate().take(3) {
        assert_eq!(node.finalized.get(&View::new(2)), Some(&d), "node {i}");
    }
    check_reports(&sim, 0..3);
}

/// S2, the Echo path (n = 4): faulty Z leads view 1 and sends c to A, the leader of view 2, and
/// to B. A holds Q1(c) with B's vote and casts its early vote d. A's votes for c reach the
/// others only after they left view 1, and C gets nothing of c. B and C time out, view 1 is
/// nullified everywhere, and Z sends Notarize(d) to B and C, who echo d. d is final on c, every
/// node reported the nullification of view 1, and none reported a notarization of c.
#[test]
fn sim_early_s2_echo_path_decides_on_a_private_parent() {
    let (mut sim, leaders) = with_order(420_000, 4, 1, |l| l[0] == 3 && l[1] != 3);
    let z = Participant::new(3);
    let a = leaders[1];
    let rest: Vec<usize> = (0..3).filter(|&i| i != a).collect();
    let (b, c) = (rest[0], rest[1]);
    let r1 = Round::new(Epoch::new(0), View::new(1));
    let g = sim.genesis.clone();
    let cc = Candidate::new(r1, View::zero(), g.id(), sim.next_digest());
    sim.known_candidates.insert(cc.id(), cc.clone());
    sim.publish(&cc, [a, b]);
    for i in [a, b] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Notarize(cc.clone())));
    }
    sim.deliver_selected(|m| m.from == z);
    for i in [a, b] {
        sim.answer_node(i);
    }
    let pb = Participant::from_usize(b);
    sim.deliver_selected(|m| m.from == pb && m.to == a && carries_notarize(m, &cc));
    sim.answer_node(a);
    let ctx = sim.nodes[a].pending_propose.clone().expect("A asks early");
    assert_eq!(ctx.round.view(), View::new(2));
    assert_eq!(ctx.parent, (View::new(1), cc.payload));
    assert_eq!(sim.nodes[a].state.current_view(), View::new(1));
    let d = sim.propose_at(a);
    assert_eq!(d.parent_id, cc.id());

    // Every vote of view 1 for c waits until the others left view 1.
    let late = hold(&mut sim, |m| match &m.msg {
        WireMsg::Single(
            Statement::Notarize(x)
            | Statement::Echo(x)
            | Statement::Notarized(x)
            | Statement::Finalize(x),
        ) => x.view() == View::new(1),
        _ => false,
    });
    for i in [b, c] {
        sim.fire_timeout(i, TimeoutReason::Certification);
    }
    for i in [a, b, c] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullify(r1)));
    }
    sim.deliver_selected(|m| !matches!(&m.msg, WireMsg::Batch(_)));
    for i in [a, b, c] {
        assert_eq!(sim.nodes[i].state.current_view(), View::new(2), "node {i}");
    }
    sim.pool.extend(late);
    for i in [b, c] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Notarize(d.clone())));
    }
    sim.drain_steps(3_000);
    for i in [a, b, c] {
        assert_eq!(
            sim.nodes[i].finalized.get(&View::new(2)),
            Some(&d),
            "node {i}"
        );
        let reports = &sim.nodes[i].reports;
        assert!(
            reports
                .iter()
                .any(|act| matches!(act, Activity::Nullification(n) if n.view() == View::new(1))),
            "node {i}"
        );
        assert!(
            !reports
                .iter()
                .any(|act| matches!(act, Activity::Notarization(n) if n.proposal == cc.proposal())),
            "node {i}"
        );
    }
    check_reports(&sim, 0..3);
}

/// S3, a lost view (n = 7): faulty Z1 leads view 1, Z2 is faulty, L leads view 2, B1 to B4 are
/// honest. Z1 sends c2 to B3 and B4 and c to L, B1 and B2; Z2 votes c2 at B1 to B4 and c at L
/// alone. B1 and B2 echo c2 and vote c. L holds Q1(c) and casts its early vote d. c2 becomes
/// notarized everywhere and every node enters view 2, while c stays private: N(c) = {L}. No
/// follower votes d, every node casts Nullify(2) at t_a, and later views decide. S3b
/// (`early = false`) sends the same messages, but the vote of Z2 for c reaches L after its entry
/// into view 2. L asks nothing in view 1, asks at its entry on c2, and view 2 decides. The base
/// rules give this result for the S3 schedule too, since there L proposes only at its entry. This
/// is a deduction: the test runs the rules of this engine.
fn run_s3(early: bool) {
    let (mut sim, leaders) = with_order(430_000, 7, 2, |l| l[0] >= 5 && l[1] < 5);
    let z1 = Participant::from_usize(leaders[0]);
    let z2 = Participant::new(if leaders[0] == 5 { 6 } else { 5 });
    let l = leaders[1];
    let bs: Vec<usize> = (0..5).filter(|&i| i != l).collect();
    let (b1, b2, b3, b4) = (bs[0], bs[1], bs[2], bs[3]);
    let r1 = Round::new(Epoch::new(0), View::new(1));
    let g = sim.genesis.clone();
    let c2 = Candidate::new(r1, View::zero(), g.id(), sim.next_digest());
    let c = Candidate::new(r1, View::zero(), g.id(), sim.next_digest());
    for (x, holders) in [(&c2, vec![b3, b4]), (&c, vec![l, b1, b2])] {
        sim.known_candidates.insert(x.id(), x.clone());
        sim.publish(x, holders);
    }
    let from = |i: usize| Participant::from_usize(i);
    let single = |x: Statement<Sha256Digest>| WireMsg::Single(x);

    // Time 0: B3 and B4 vote c2. Z2 votes c2 at B1 to B4.
    for i in [b3, b4] {
        sim.enqueue(z1, i, single(Statement::Notarize(c2.clone())));
    }
    for i in [b1, b2, b3, b4] {
        sim.enqueue(z2, i, single(Statement::Notarize(c2.clone())));
    }
    sim.deliver_selected(|m| m.from == z1 || m.from == z2);
    for i in [b3, b4] {
        sim.answer_node(i);
    }
    // Time 1: the votes of B3 and B4 arrive. B1 and B2 echo c2.
    sim.deliver_selected(|m| {
        (m.from == from(b3) || m.from == from(b4)) && carries_notarize(m, &c2)
    });
    // Time 1 + x: Z1 proposes c to L, B1 and B2, who vote it.
    for i in [l, b1, b2] {
        sim.enqueue(z1, i, single(Statement::Notarize(c.clone())));
    }
    sim.deliver_selected(|m| m.from == z1);
    for i in [l, b1, b2] {
        sim.answer_node(i);
    }
    // Time 2: the Echo(c2) votes of B1 and B2 and the Notarized(c2) votes of Z1 and Z2 arrive.
    sim.deliver_selected(|m| matches!(&m.msg, WireMsg::Single(Statement::Echo(x)) if *x == c2));
    for i in [l, b1, b2, b3, b4] {
        for z in [z1, z2] {
            sim.enqueue(z, i, single(Statement::Notarized(c2.clone())));
        }
    }
    sim.deliver_selected(|m| (m.from == z1 || m.from == z2) && carries_notarized(m, &c2));
    // Time 2 + x: the votes for c arrive. L holds Q1(c) with the vote of Z2. In S3b that vote
    // arrives after the entry into view 2.
    if early {
        sim.enqueue(z2, l, single(Statement::Notarize(c.clone())));
    }
    sim.deliver_selected(|m| carries_notarize(m, &c));
    sim.answer_node(l);
    let asked = sim.nodes[l]
        .pending_propose
        .clone()
        .filter(|ctx| ctx.round.view() == View::new(2));
    assert_eq!(asked.is_some(), early);
    let d = asked.map(|_| sim.propose_at(l));
    // The Echo(c) votes of B3 and B4 arrive after the entry into view 2.
    let late = hold(
        &mut sim,
        |m| matches!(&m.msg, WireMsg::Single(Statement::Echo(x)) if *x == c),
    );
    // Time 3: Notarized(c2) of B1 to B4 arrive. Every node enters view 2 on c2.
    sim.deliver_selected(|m| carries_notarized(m, &c2));
    for i in 0..5 {
        sim.answer_node(i);
        assert_eq!(sim.nodes[i].state.current_view(), View::new(2), "node {i}");
    }
    if !early {
        sim.enqueue(z2, l, single(Statement::Notarize(c.clone())));
    }
    sim.pool.extend(late);
    sim.deliver_selected(|m| !matches!(&m.msg, WireMsg::Batch(_)));
    for i in 0..5 {
        sim.answer_node(i);
    }
    for (i, node) in sim.nodes.iter().enumerate().take(5) {
        assert!(!node.state.is_notarized(View::new(1), &c.id()), "node {i}");
    }
    if let Some(d) = d {
        // No follower votes d. Every node casts Nullify(2) at t_a.
        for i in bs.iter().copied() {
            assert!(
                !sim.nodes[i]
                    .journal
                    .iter()
                    .any(|r| matches!(r, Record::Vote(Vote::Notarize(x)) if *x == d)),
                "node {i}"
            );
        }
        for i in 0..5 {
            sim.fire_timeout(i, TimeoutReason::Leader);
            assert!(
                !sim.nodes[i].journal.iter().any(
                    |r| matches!(r, Record::Vote(Vote::Nullify(x)) if x.view() == View::new(2))
                ),
                "node {i}: t_l casts no Nullify while the proposal is held"
            );
            sim.fire_timeout(i, TimeoutReason::Certification);
            assert!(
                sim.nodes[i].journal.iter().any(
                    |r| matches!(r, Record::Vote(Vote::Nullify(x)) if x.view() == View::new(2))
                ),
                "node {i}"
            );
        }
        sim.run_fair_suffix(2);
        for (i, node) in sim.nodes.iter().enumerate().take(5) {
            assert!(!node.finalized.contains_key(&View::new(2)), "node {i}");
            assert!(!node.state.is_notarized(View::new(1), &c.id()), "node {i}");
        }
    } else {
        let ctx = sim.nodes[l]
            .pending_propose
            .clone()
            .expect("L leads view 2");
        assert_eq!(ctx.parent, (View::new(1), c2.payload));
        let d = sim.propose_at(l);
        sim.drain_steps(4_000);
        for (i, node) in sim.nodes.iter().enumerate().take(5) {
            assert_eq!(node.finalized.get(&View::new(2)), Some(&d), "node {i}");
        }
    }
    check_reports(&sim, 0..5);
}

#[test]
fn sim_early_s3_lost_view_after_a_faulty_leader() {
    run_s3(true);
}

#[test]
fn sim_early_s3b_control_without_the_second_fault() {
    run_s3(false);
}

/// S4 and S5: the early vote of L is durable and not sent (cut K2), and L restarts at once.
/// With `nullify = false` (S4), the exit of view 1 reaches L before its first tick, the peers take
/// d from that first summary, and view 2 decides on d. With `nullify = true` (S5), view 1 is
/// nullified instead: L enters view 2 with its vote, asks nothing, and casts Nullify(2) at t_a.
fn run_s4(nullify: bool) {
    let (mut sim, leaders) = with_order(440_000, 4, 0, |l| l[0] != l[1]);
    let (l1, l) = (leaders[0], leaders[1]);
    let ctx = sim.nodes[l1]
        .pending_propose
        .clone()
        .expect("l1 leads view 1");
    assert_eq!(ctx.round.view(), View::new(1));
    let c = sim.propose_at(l1);
    sim.deliver_selected(|m| carries_notarize(m, &c));
    for i in 0..4 {
        sim.answer_node(i);
    }
    // With `nullify`, the votes for c reach L alone: no peer holds Q1(c) or casts Finalize(c).
    sim.deliver_selected(|m| carries_notarize(m, &c) && (!nullify || m.to == l));
    for i in 0..4 {
        sim.answer_node(i);
    }
    let ask = sim.nodes[l].pending_propose.clone().expect("L asks early");
    assert_eq!(ask.round.view(), View::new(2));
    assert_eq!(sim.nodes[l].state.current_view(), View::new(1));
    let d = sim.propose_at(l);
    // Cut K2: the record of d is durable, its send is lost. L restarts at once.
    let pl = Participant::from_usize(l);
    let _ = hold(&mut sim, |m| m.from == pl && carries_notarize(m, &d));
    let out = sim.nodes[l].restart_from_journal(sim.epoch, Floor::Genesis(sim.genesis.payload));
    sim.process_outputs_inner(l, out, true);
    assert!(sim.nodes[l].pending_propose.is_none());
    assert_eq!(sim.nodes[l].state.current_view(), View::new(1));
    if nullify {
        // Every peer times out in view 1 before it learns c is notarized.
        let _ = hold(
            &mut sim,
            |m| matches!(&m.msg, WireMsg::Single(s) if !matches!(s, Statement::Nullify(_) | Statement::Nullified(_))),
        );
        for i in (0..4).filter(|&i| i != l) {
            sim.fire_timeout(i, TimeoutReason::Certification);
        }
        sim.deliver_selected(|m| {
            matches!(
                &m.msg,
                WireMsg::Single(Statement::Nullify(_) | Statement::Nullified(_))
            )
        });
        assert_eq!(sim.nodes[l].state.current_view(), View::new(2));
        assert!(sim.nodes[l].pending_propose.is_none());
        sim.fire_timeout(l, TimeoutReason::Leader);
        assert!(
            !sim.nodes[l]
                .journal
                .iter()
                .any(|r| matches!(r, Record::Vote(Vote::Nullify(x)) if x.view() == View::new(2)))
        );
        sim.fire_timeout(l, TimeoutReason::Certification);
        assert!(
            sim.nodes[l]
                .journal
                .iter()
                .any(|r| matches!(r, Record::Vote(Vote::Nullify(x)) if x.view() == View::new(2)))
        );
        return;
    }
    // The exit of view 1 reaches L before its first tick.
    sim.deliver_selected(|m| m.to == l && !matches!(&m.msg, WireMsg::Batch(_)));
    sim.answer_node(l);
    assert_eq!(sim.nodes[l].state.current_view(), View::new(2));
    assert!(sim.nodes[l].pending_propose.is_none());
    // The first summary of L restates d. The peers take it, and view 2 decides on d.
    sim.fire_summary_tick(l);
    assert!(sim.pool.iter().any(|m| m.from == pl
        && matches!(&m.msg, WireMsg::Batch(b) if b.statements().iter().any(|s| matches!(s, Statement::Notarize(x) if *x == d)))));
    sim.drain_steps(4_000);
    for (i, node) in sim.nodes.iter().enumerate().take(4) {
        assert_eq!(node.finalized.get(&View::new(2)), Some(&d), "node {i}");
    }
    let notarizes = sim.nodes[l]
        .journal
        .iter()
        .filter(|r| matches!(r, Record::Vote(Vote::Notarize(x)) if x.view() == View::new(2)))
        .count();
    assert_eq!(notarizes, 1);
}

#[test]
fn sim_early_s4_restart_after_a_durable_unsent_vote() {
    run_s4(false);
}

#[test]
fn sim_early_s5_restart_then_nullified_view() {
    run_s4(true);
}

/// S6a on the clock: the leader of view 4 declines its early request. View 4 ends t_l + 2 hops
/// after its entry.
fn run_s6a(n: usize) {
    const T: u64 = 10;
    let k = 4u64;
    let setup = Setup {
        delay: uniform(),
        silent: BTreeSet::new(),
        declined: BTreeSet::from([View::new(k)]),
        crashed: BTreeSet::new(),
        timeouts: (T * DELTA, 2 * T * DELTA),
        costs: (0, 0),
        tick: None,
    };
    let mut clock = Clock::with_setup(n as u64, n, setup);
    clock.run(40 * DELTA);
    let l = leader_of(&clock, k);
    let e = clock.entered[l][&View::new(k)].0;
    assert_eq!(clock.asked[&View::new(k)].len(), 1);
    assert!(clock.asked[&View::new(k)][0] < e);
    assert_eq!(clock.nullify_cast[l][&View::new(k)], e);
    for (i, times) in clock.entered.iter().enumerate() {
        assert_eq!(times[&View::new(k)].0, e, "node {i}");
        assert_eq!(times[&View::new(k + 1)].0, e + (T + 2) * DELTA, "node {i}");
    }
}

#[test]
fn sim_early_s6a_declined_view_ends_after_t_l() {
    run_s6a(4);
    run_s6a(7);
}

/// R1 (c) on the clock: the late proposal of one faulty leader Z of view 2 after synchrony, at
/// n = 4 with the minimum timers of the recipe (`Delta` = 1, `t_s` = 1, `t_l` = 4, no local work).
/// The followers A and B enter view 2 half a hop before the leader L of view 3. Z sends its
/// proposal c to A just before the `t_l` of B, and to L just before the `t_l` of L, after the
/// vote of A for c. L holds Q1(c) and proposes d on c early. The votes of L for c reach A and B one
/// hop later. Z casts `Nullify(2)` and `Nullified(2)` just after the `t_a` of A. Returns the
/// clock, L, A and B.
fn run_late_leader(t_a: u64) -> (Clock, usize, usize, usize) {
    const T0: u64 = 5 * DELTA / 2;
    let probe = Clock::new(4, 4, uniform(), BTreeSet::new(), (1, 2));
    let [a, z, l, b] = [1, 2, 3, 4].map(|v| leader_of(&probe, v));
    let delay: Delay = Box::new(move |from, to, msg| match msg {
        // The exit of view 1 reaches A and B half a hop before L.
        WireMsg::Single(Statement::Notarized(x) | Statement::Finalize(x))
            if x.view() == View::new(1) && to != l =>
        {
            DELTA / 2
        }
        // The vote of A for c reaches L before the proposal does.
        WireMsg::Single(Statement::Notarize(x))
            if x.view() == View::new(2) && from == Participant::from_usize(a) && to == l =>
        {
            DELTA / 2
        }
        // A and B exchange their votes to nullify view 2 at once.
        WireMsg::Single(Statement::Nullify(r) | Statement::Nullified(r))
            if r.view() == View::new(2) && to != l =>
        {
            DELTA / 10
        }
        _ => DELTA,
    });
    let setup = Setup {
        delay,
        silent: BTreeSet::new(),
        declined: BTreeSet::new(),
        crashed: BTreeSet::from([z]),
        timeouts: (4 * DELTA, t_a),
        costs: (0, 0),
        tick: Some(DELTA),
    };
    let mut clock = Clock::with_setup(4, 4, setup);
    clock.run(T0);
    let c1 = clock.states[a].highest_finalized().clone();
    let r2 = Round::new(Epoch::new(0), View::new(2));
    let c = Candidate::new(r2, c1.view(), c1.id(), Sha256Digest::from([2u8; 32]));
    let zp = Participant::from_usize(z);
    let single = |s: Statement<Sha256Digest>| WireMsg::Single(s);
    clock.inject(
        T0 + 38 * DELTA / 10,
        zp,
        a,
        single(Statement::Notarize(c.clone())),
    );
    clock.inject(T0 + 44 * DELTA / 10, zp, l, single(Statement::Notarize(c)));
    for to in [a, b, l] {
        clock.inject(T0 + t_a + 1, zp, to, single(Statement::Nullify(r2)));
        clock.inject(T0 + t_a + 2, zp, to, single(Statement::Nullified(r2)));
    }
    clock.run(T0 + 40 * DELTA);
    let entry = |i: usize| clock.entered[i][&View::new(2)].0;
    assert_eq!((entry(a), entry(b), entry(l)), (T0, T0, T0 + DELTA / 2));
    assert_eq!(clock.proposed[&View::new(3)], T0 + 44 * DELTA / 10);
    (clock, l, a, b)
}

#[test]
fn sim_early_r1c_late_proposal_of_one_faulty_leader() {
    // t_a - t_l is one hop, less than the entry spread of half a hop plus Delta. A and B leave
    // view 2 through nullified(2) before the votes of L for c reach them, so c is never notarized
    // at them. They hold d in view 3 and cast Nullify(3) at t_a, and view 4 decides.
    let (clock, l, a, b) = run_late_leader(5 * DELTA);
    assert!(clock.proposed[&View::new(3)] < clock.entered[l][&View::new(3)].0);
    for i in [a, b] {
        let entry = clock.entered[i][&View::new(3)].0;
        assert_eq!(
            clock.nullify_cast[i][&View::new(3)],
            entry + 5 * DELTA,
            "node {i}"
        );
    }
    for i in clock.running() {
        assert!(!clock.decided[i].contains_key(&View::new(3)), "node {i}");
        assert!(clock.decided[i].contains_key(&View::new(4)), "node {i}");
    }

    // t_a = t_l + 3 Delta: A casts Finalize(c) before its t_a, view 2 exits through c, and
    // view 3 decides d.
    let (clock, ..) = run_late_leader(7 * DELTA);
    for i in clock.running() {
        assert!(
            !clock.nullify_cast[i].contains_key(&View::new(3)),
            "node {i}"
        );
        assert!(clock.decided[i].contains_key(&View::new(3)), "node {i}");
    }
}

/// A2 on the clock: the early vote is lost before synchrony, with every node honest (n = 4,
/// `Delta` = 1, `t_s` = 1, `t_l` = 4, `t_a` = 5). The network drops the live `Notarize` of the
/// leader L of view 2, and every node enters view 2 through c1 at the same time. Periodic
/// summaries leave out the own votes of the current view, so the followers hold no proposal and
/// cast `Nullify(2)` at `t_l`. L states its vote first in the summary of its own `t_l`, one hop
/// before it arrives, and view 2 decides nothing.
#[test]
fn sim_early_a2_lost_early_vote_ends_the_view_at_t_l() {
    const T_L: u64 = 4 * DELTA;
    let probe = Clock::new(4, 4, uniform(), BTreeSet::new(), (1, 2));
    let l = leader_of(&probe, 2);
    let delay: Delay = Box::new(move |from, _, msg| {
        let lost = from == Participant::from_usize(l)
            && matches!(msg, WireMsg::Single(Statement::Notarize(x)) if x.view() == View::new(2));
        if lost { u64::MAX / 2 } else { DELTA }
    });
    let setup = Setup {
        delay,
        silent: BTreeSet::new(),
        declined: BTreeSet::new(),
        crashed: BTreeSet::new(),
        timeouts: (T_L, 5 * DELTA),
        costs: (0, 0),
        tick: Some(DELTA),
    };
    let mut clock = Clock::with_setup(4, 4, setup);
    clock.run(20 * DELTA);
    let view = View::new(2);
    let entry = clock.entered[l][&view].0;
    assert!(clock.proposed[&view] < entry);
    for i in (0..4).filter(|&i| i != l) {
        assert_eq!(clock.entered[i][&view].0, entry, "node {i}");
        assert_eq!(clock.nullify_cast[i][&view], entry + T_L, "node {i}");
    }
    assert_eq!(clock.restated[l][&view], entry + T_L);
    for (i, decided) in clock.decided.iter().enumerate() {
        assert!(!decided.contains_key(&view), "node {i}");
    }
}

/// Brings the leader L of view 2 to an early request in view 1, with every vote for the
/// proposal c of view 1 delivered to L alone: L holds Q1(c) and its Finalize(c), and no other
/// node holds Q1(c). Returns the simulation, the leader of view 1, L and c.
fn early_asked(seed: u64) -> (Sim, usize, usize, Candidate<Sha256Digest>) {
    let (mut sim, leaders) = with_order(seed, 4, 0, |l| l[0] != l[1]);
    let (l1, l) = (leaders[0], leaders[1]);
    let c = sim.propose_at(l1);
    sim.deliver_selected(|m| carries_notarize(m, &c));
    for i in 0..4 {
        sim.answer_node(i);
    }
    sim.deliver_selected(|m| carries_notarize(m, &c) && m.to == l);
    sim.answer_node(l);
    let node = &sim.nodes[l];
    assert_eq!(node.state.current_view(), View::new(1));
    assert_eq!(
        node.pending_propose.as_ref().map(|ctx| ctx.round.view()),
        Some(View::new(2))
    );
    assert_eq!(node.live_request, Some(View::new(2)));
    assert_eq!(node.requested_views, BTreeSet::from([View::new(2)]));
    (sim, l1, l, c)
}

/// Lets the nodes other than `l` time out in their view and delivers the `Nullify` and
/// `Nullified` votes that follow, while every other message waits.
fn nullify_view(sim: &mut Sim, l: usize, reason: TimeoutReason) -> Vec<InFlight> {
    let is_nullify = |m: &InFlight| {
        matches!(
            &m.msg,
            WireMsg::Single(Statement::Nullify(_) | Statement::Nullified(_))
        )
    };
    let held = hold(sim, |m| !is_nullify(m));
    for i in (0..4).filter(|&i| i != l) {
        sim.fire_timeout(i, reason);
    }
    sim.deliver_selected(is_nullify);
    held
}

/// Y2 (b): the request survives the entry into its view through nullified(1) and is answered
/// there: one call, and the vote names c.
#[test]
fn sim_early_y2_request_survives_its_entry_and_is_answered_there() {
    let (mut sim, _l1, l, c) = early_asked(450_000);
    let _ = nullify_view(&mut sim, l, TimeoutReason::Certification);
    let node = &sim.nodes[l];
    assert_eq!(node.state.current_view(), View::new(2));
    assert_eq!(node.live_request, Some(View::new(2)));
    assert!(node.pending_propose.is_some());
    let d = sim.propose_at(l);
    assert_eq!((d.view(), d.parent_id), (View::new(2), c.id()));
    assert_eq!(sim.nodes[l].live_request, None);
    assert_eq!(sim.nodes[l].requested_views, BTreeSet::from([View::new(2)]));
}

/// Y2 (a), (c): after a restart, one batch completes Q1(c) and then nullified(2). L asks for
/// view 2 and enters view 3 in one turn, so the actor calls nothing, and an answer for view 2
/// gives nothing. A restart lets the new process ask again (f).
#[test]
fn sim_early_y2_restart_then_a_jump_in_the_turn_of_the_request() {
    let (mut sim, l1, l, c) = early_asked(460_000);
    let floor = sim.configured_floor.clone();
    let out = sim.nodes[l].restart_from_journal(sim.epoch, floor);
    sim.process_outputs_inner(l, out, true);
    assert!(sim.nodes[l].requested_views.is_empty());
    let others: Vec<usize> = (0..4).filter(|&i| i != l && i != l1).collect();
    let (a, b) = (others[0], others[1]);
    let r2 = Round::new(sim.epoch, View::new(2));
    sim.pool.clear();
    sim.enqueue(
        Participant::from_usize(l1),
        l,
        WireMsg::Single(Statement::Notarize(c.clone())),
    );
    sim.enqueue(
        Participant::from_usize(a),
        l,
        WireMsg::Single(Statement::Nullified(r2)),
    );
    sim.deliver_selected(|m| m.to == l);
    assert_eq!(sim.nodes[l].state.current_view(), View::new(1));
    assert!(sim.nodes[l].pending_propose.is_none());

    let batch = Batch::new(vec![Statement::Notarize(c), Statement::Nullified(r2)]).unwrap();
    let out = sim.nodes[l].state.batch(Participant::from_usize(b), batch);
    let ask = out
        .iter()
        .position(|o| matches!(o, Output::Propose(ctx) if ctx.round == r2))
        .expect("asks for view 2");
    let jump = out
        .iter()
        .position(|o| matches!(o, Output::Entered { view, .. } if *view == View::new(3)))
        .expect("enters view 3");
    assert!(ask < jump);
    sim.process_outputs(l, out);
    let node = &sim.nodes[l];
    assert!(
        node.requested_views.is_empty(),
        "the actor skips the request"
    );
    assert_eq!(node.live_request, None);
    assert!(node.pending_propose.is_none());
    let stale = sim.next_digest();
    assert!(
        sim.nodes[l]
            .state
            .proposed(View::new(2), Some(stale))
            .is_empty()
    );

    // (f) Another process asks again when Q1(c) forms again.
    let (mut sim, l1, l, c) = early_asked(470_000);
    let floor = sim.configured_floor.clone();
    let out = sim.nodes[l].restart_from_journal(sim.epoch, floor);
    sim.process_outputs_inner(l, out, true);
    sim.pool.clear();
    let b = (0..4).find(|&i| i != l && i != l1).unwrap();
    for from in [l1, b] {
        sim.enqueue(
            Participant::from_usize(from),
            l,
            WireMsg::Single(Statement::Notarize(c.clone())),
        );
    }
    sim.deliver_selected(|m| m.to == l);
    assert_eq!(sim.nodes[l].live_request, Some(View::new(2)));
    assert_eq!(sim.nodes[l].requested_views, BTreeSet::from([View::new(2)]));
}

/// Y2 (d), (e): the request survives the entry into view 2, and the nullification of view 2
/// drops it after the actor called the application. The stale answer gives nothing, and the later
/// calls of the process start with no live request.
#[test]
fn sim_early_y2_entry_over_a_dispatched_request() {
    let (mut sim, _l1, l, _c) = early_asked(480_000);
    let held = nullify_view(&mut sim, l, TimeoutReason::Certification);
    assert_eq!(sim.nodes[l].state.current_view(), View::new(2));
    let _ = nullify_view(&mut sim, l, TimeoutReason::Leader);
    sim.pool.extend(held);
    let node = &sim.nodes[l];
    assert_eq!(node.state.current_view(), View::new(3));
    assert_eq!(node.live_request, None);
    assert!(node.pending_propose.is_none());
    assert_eq!(node.requested_views, BTreeSet::from([View::new(2)]));
    let stale = sim.next_digest();
    assert!(
        sim.nodes[l]
            .state
            .proposed(View::new(2), Some(stale))
            .is_empty()
    );
    let before = sim.nodes[l].state.highest_finalized().view();
    sim.drain_steps(20_000);
    assert!(sim.nodes[l].requested_views.len() > 1);
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(node.state.highest_finalized().view() > before, "node {i}");
    }
}

/// Returns whether node `i` journaled its own `Nullify` of `view`.
fn nullified_by(sim: &Sim, i: usize, view: u64) -> bool {
    sim.nodes[i]
        .journal
        .iter()
        .any(|r| matches!(r, Record::Vote(Vote::Nullify(x)) if x.view() == View::new(view)))
}

/// S6 (b): the early request is pending when the leader L enters view 2 through nullified(1), and
/// c stays private: only L holds Q1(c). The answer gives L's vote d on c. No follower votes d,
/// `t_l` casts no `Nullify` because the followers hold the proposal, `t_a` nullifies view 2,
/// and later views decide.
#[test]
fn sim_early_s6b_pending_request_on_a_private_parent_ends_the_view_at_t_a() {
    let (mut sim, _l1, l, c) = early_asked(490_000);
    let held = nullify_view(&mut sim, l, TimeoutReason::Certification);
    sim.pool.extend(held);
    assert_eq!(sim.nodes[l].state.current_view(), View::new(2));
    let d = sim.propose_at(l);
    assert_eq!(d.parent_id, c.id());
    sim.deliver_selected(|m| !matches!(&m.msg, WireMsg::Batch(_)));
    for i in (0..4).filter(|&i| i != l) {
        sim.answer_node(i);
        assert_eq!(sim.nodes[i].state.current_view(), View::new(2), "node {i}");
        assert!(
            !sim.nodes[i].state.is_notarized(View::new(1), &c.id()),
            "node {i}"
        );
        assert!(
            !sim.nodes[i]
                .journal
                .iter()
                .any(|r| matches!(r, Record::Vote(Vote::Notarize(x)) if *x == d)),
            "node {i}"
        );
        sim.fire_timeout(i, TimeoutReason::Leader);
        assert!(!nullified_by(&sim, i, 2), "node {i}");
        sim.fire_timeout(i, TimeoutReason::Certification);
        assert!(nullified_by(&sim, i, 2), "node {i}");
    }
    sim.fire_timeout(l, TimeoutReason::Certification);
    sim.deliver_selected(|m| !matches!(&m.msg, WireMsg::Batch(_)));
    for node in &sim.nodes {
        assert!(node.state.current_view() > View::new(2));
    }
    sim.run_fair_suffix(2);
    for node in &sim.nodes {
        assert!(!node.finalized.contains_key(&View::new(2)));
    }
}

/// S6 (c): as S6 (b) with one faulty node Z that leads view 1 and sends c to the leader A of
/// view 2 and to B, while C gets nothing of c. A's request is pending when it enters view 2
/// through nullified(1). Inside view 2, the `Notarized(c)` votes of A and Z arrive: B and C cast
/// their own, c is notarized and certified everywhere, the followers verify the early proposal d
/// on c and vote for it, and view 2 decides d.
#[test]
fn sim_early_s6c_parent_eligible_inside_the_view_decides_the_early_proposal() {
    let (mut sim, leaders) = with_order(500_000, 4, 1, |l| l[0] == 3 && l[1] != 3);
    let z = Participant::new(3);
    let a = leaders[1];
    let rest: Vec<usize> = (0..3).filter(|&i| i != a).collect();
    let (b, cn) = (rest[0], rest[1]);
    let r1 = Round::new(Epoch::new(0), View::new(1));
    let g = sim.genesis.clone();
    let c = Candidate::new(r1, View::zero(), g.id(), sim.next_digest());
    sim.known_candidates.insert(c.id(), c.clone());
    sim.publish(&c, [a, b]);
    for i in [a, b] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Notarize(c.clone())));
    }
    sim.deliver_selected(|m| m.from == z);
    for i in [a, b] {
        sim.answer_node(i);
    }
    let pb = Participant::from_usize(b);
    sim.deliver_selected(|m| m.from == pb && m.to == a && carries_notarize(m, &c));
    sim.answer_node(a);
    assert!(sim.nodes[a].pending_propose.is_some(), "A asks early");

    // Every vote of view 1 for c waits, and view 1 is nullified everywhere.
    let late = hold(&mut sim, |m| match &m.msg {
        WireMsg::Single(
            Statement::Notarize(x) | Statement::Notarized(x) | Statement::Finalize(x),
        ) => x.view() == View::new(1),
        _ => false,
    });
    for i in [b, cn] {
        sim.fire_timeout(i, TimeoutReason::Certification);
    }
    for i in [a, b, cn] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Nullify(r1)));
    }
    sim.deliver_selected(|m| !matches!(&m.msg, WireMsg::Batch(_)));
    assert_eq!(sim.nodes[a].state.current_view(), View::new(2));
    let d = sim.propose_at(a);

    // Inside view 2: the late votes of A and the Notarized(c) of Z arrive.
    sim.pool.extend(late);
    for i in [b, cn] {
        sim.enqueue(z, i, WireMsg::Single(Statement::Notarized(c.clone())));
    }
    sim.drain_steps(3_000);
    for i in [a, b, cn] {
        assert!(
            sim.nodes[i]
                .reports
                .iter()
                .any(|act| matches!(act, Activity::Notarization(n) if n.proposal == c.proposal())),
            "node {i}"
        );
        assert_eq!(
            sim.nodes[i].finalized.get(&View::new(2)),
            Some(&d),
            "node {i}"
        );
    }
    assert_eq!(sim.nodes[a].requested_views, BTreeSet::from([View::new(2)]));
    check_reports(&sim, 0..3);
}
