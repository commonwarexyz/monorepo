//! Engine and actor tests of the early proposal of the next leader (EARLY). The scripted peers
//! send encoded batches, as the engine does.

use super::*;

/// Application that holds each propose sender until the test takes it. Verify and certify
/// answer true at once. It logs each propose call.
#[derive(Clone)]
struct HoldingApp {
    held: Arc<Mutex<BTreeMap<View, oneshot::Sender<Sha256Digest>>>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl HoldingApp {
    fn new() -> Self {
        Self {
            held: Arc::new(Mutex::new(BTreeMap::new())),
            log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns the number of propose calls for `view`.
    fn calls(&self, view: u64) -> usize {
        let call = format!("app:propose:{view}");
        self.log.lock().iter().filter(|e| **e == call).count()
    }

    /// Takes the held propose sender of `view`.
    fn take(&self, view: u64) -> oneshot::Sender<Sha256Digest> {
        self.held
            .lock()
            .remove(&View::new(view))
            .expect("a held propose sender")
    }
}

impl Automaton for HoldingApp {
    type Context = Context<Sha256Digest, PublicKey>;
    type Digest = Sha256Digest;

    async fn propose(&mut self, context: Self::Context) -> oneshot::Receiver<Self::Digest> {
        let view = context.round.view();
        self.log.lock().push(format!("app:propose:{view}"));
        let (tx, rx) = oneshot::channel();
        self.held.lock().insert(view, tx);
        rx
    }

    async fn verify(
        &mut self,
        _context: Self::Context,
        _payload: Self::Digest,
    ) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(true);
        rx
    }
}

impl CertifiableAutomaton for HoldingApp {
    async fn certify(&mut self, _round: Round, _payload: Self::Digest) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        tx.send_lossy(true);
        rx
    }
}

impl RelayTrait for HoldingApp {
    type Digest = Sha256Digest;
    type PublicKey = PublicKey;
    type Plan = Plan<PublicKey>;

    fn broadcast(&mut self, _payload: Self::Digest, plan: Self::Plan) -> Feedback {
        if let Plan::Propose { round } = plan {
            self.log.lock().push(format!("relay:{}", round.view()));
        }
        Feedback::Ok
    }
}

/// Sender that delivers nothing and signals at the first send of a batch that holds a
/// `Notarize` of `view`.
#[derive(Clone)]
struct StopAtNotarizeSender {
    view: View,
    stop: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

struct StopAtNotarizeChecked {
    view: View,
    stop: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl CheckedSender for StopAtNotarizeChecked {
    type PublicKey = PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        Vec::new()
    }

    fn send(self, message: impl Into<IoBufs> + Send, _priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        let batch = Batch::<Sha256Digest>::decode_cfg(bytes, &MAX_BATCH_SIZE)
            .expect("actor emitted valid batch");
        if batch
            .statements()
            .iter()
            .any(|s| matches!(s, Statement::Notarize(c) if c.view() == self.view))
            && let Some(tx) = self.stop.lock().take()
        {
            tx.send_lossy(());
        }
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for StopAtNotarizeSender {
    type PublicKey = PublicKey;
    type Checked<'a> = StopAtNotarizeChecked;

    fn check(
        &mut self,
        _recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(StopAtNotarizeChecked {
            view: self.view,
            stop: self.stop.clone(),
        })
    }
}

type Inbox =
    commonware_utils::channel::mpsc::UnboundedSender<(PublicKey, commonware_runtime::IoBuf)>;

/// Starts one engine at the genesis floor with `app` as automaton and relay, `sender` as its
/// network sender, timers t_l = 5 s and t_a = 10 s, and summaries every `summary`. Returns its
/// inbox, its handle and its blocker.
fn start_scripted<A>(
    context: &deterministic::Context,
    scheme: Scheme<PublicKey>,
    app: A,
    sender: impl P2pSender<PublicKey = PublicKey>,
    partition: &str,
    summary: Duration,
) -> (Inbox, Handle<()>, RecordingBlocker)
where
    A: CertifiableAutomaton<Context = Context<Sha256Digest, PublicKey>, Digest = Sha256Digest>
        + RelayTrait<Digest = Sha256Digest, PublicKey = PublicKey, Plan = Plan<PublicKey>>
        + Clone,
{
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    start_scripted_at(
        context,
        scheme,
        app,
        sender,
        partition,
        summary,
        Floor::Genesis(genesis.payload),
    )
}

/// Starts one engine as `start_scripted` does, at the configured floor `floor`.
fn start_scripted_at<A>(
    context: &deterministic::Context,
    scheme: Scheme<PublicKey>,
    app: A,
    sender: impl P2pSender<PublicKey = PublicKey>,
    partition: &str,
    summary: Duration,
    floor: Floor<Sha256Digest>,
) -> (Inbox, Handle<()>, RecordingBlocker)
where
    A: CertifiableAutomaton<Context = Context<Sha256Digest, PublicKey>, Digest = Sha256Digest>
        + RelayTrait<Digest = Sha256Digest, PublicKey = PublicKey, Plan = Plan<PublicKey>>
        + Clone,
{
    let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
    let blocker = RecordingBlocker::new();
    let engine = Engine::new(
        context.child("engine"),
        Config {
            reporter: UnsignedReporter::new(scheme.clone()),
            scheme,
            elector: RoundRobin::<Sha256>::default(),
            blocker: blocker.clone(),
            automaton: app.clone(),
            relay: app,
            partition: partition.to_string(),
            epoch: TEST_EPOCH,
            floor,
            replay_buffer: NZUsize!(64 * 1024),
            write_buffer: NZUsize!(64 * 1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            leader_timeout: Duration::from_secs(5),
            certification_timeout: Duration::from_secs(10),
            summary_interval: summary,
        },
    );
    let handle = engine.start((sender, FakeReceiver { rx: in_rx }));
    (in_tx, handle, blocker)
}

/// Returns the leader of view 1, the leader of view 2 and the two other participants of a
/// committee of four.
fn early_parties(scheme: &Scheme<PublicKey>) -> (usize, usize, [usize; 2]) {
    let elector: RoundRobinElector<Scheme<PublicKey>> =
        RoundRobin::<Sha256>::default().build(scheme.participants());
    let leader = |v: u64| {
        elector
            .elect(Round::new(TEST_EPOCH, View::new(v)), ())
            .get() as usize
    };
    let (l1, l2) = (leader(1), leader(2));
    assert_ne!(l1, l2);
    let rest: Vec<usize> = (0..4).filter(|i| *i != l1 && *i != l2).collect();
    (l1, l2, [rest[0], rest[1]])
}

/// The candidate of view 1 on genesis in the early tests.
fn early_c1() -> Candidate<Sha256Digest> {
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    Candidate::new(
        Round::new(TEST_EPOCH, View::new(1)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([7u8; 32]),
    )
}

/// Sends `statements` from participant `from` to the engine as one encoded batch.
fn deliver(
    inbox: &Inbox,
    participants: &[PublicKey],
    from: usize,
    statements: Vec<Statement<Sha256Digest>>,
) {
    let batch = Batch::new(statements).unwrap();
    let _ = inbox.send((participants[from].clone(), batch.encode().into()));
}

/// Brings the leader of view 2 to its early request in view 1: `Notarize(c1)` from the leader of
/// view 1 and from `peer`, its own vote and certify complete Q1(c1).
async fn ask_early(
    context: &deterministic::Context,
    inbox: &Inbox,
    participants: &[PublicKey],
    l1: usize,
    peer: usize,
) {
    for from in [l1, peer] {
        deliver(
            inbox,
            participants,
            from,
            vec![Statement::Notarize(early_c1())],
        );
    }
    context.sleep(Duration::from_millis(50)).await;
}

/// Returns the first sent `Notarize` of `view`.
fn sent_notarize(sender: &FakeSender, view: u64) -> Option<Candidate<Sha256Digest>> {
    sender
        .sent_statements()
        .into_iter()
        .flat_map(|(statements, _)| statements)
        .find_map(|s| match s {
            Statement::Notarize(c) if c.view() == View::new(view) => Some(c),
            _ => None,
        })
}

/// A1: with every validator up, a leader asks for its payload before it reports the
/// notarization of the view below, and it asks once for each view.
#[test]
fn test_early_proposal_precedes_parent_notarization() {
    let n = 4;
    let target = View::new(30);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(200),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let mut reporters = Vec::new();
        let mut logs = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let log = Arc::new(Mutex::new(Vec::new()));
            let app = ScriptedApp::new(AppMode::AcceptAll, Some(log.clone()));
            let reporter = UnsignedReporter::new(fx.schemes[idx].clone()).with_log(log.clone());
            let engine = Engine::new(
                context.child("validator").with_attribute("public_key", pk),
                Config {
                    scheme: fx.schemes[idx].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(pk.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: reporter.clone(),
                    partition: pk.to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(2),
                    certification_timeout: Duration::from_secs(4),
                    summary_interval: Duration::from_secs(1),
                },
            );
            _handles.push(engine.start(channels.remove(pk).unwrap()));
            reporters.push(reporter);
            logs.push(log);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        for (idx, log) in logs.iter().enumerate() {
            let log = log.lock();
            let at = |event: &str| log.iter().position(|e| e == event);
            let mut early = 0;
            for w in 2..target.get() {
                let call = format!("app:propose:{w}");
                assert!(
                    log.iter().filter(|e| **e == call).count() <= 1,
                    "validator {idx} asked twice for view {w}"
                );
                if let (Some(asked), Some(reported)) =
                    (at(&call), at(&format!("report:notarization:{}", w - 1)))
                    && asked < reported
                {
                    early += 1;
                }
            }
            assert!(early > 0, "validator {idx} never asked early: {log:?}");
        }
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

/// A2: a validator whose application drops every propose sender declines each view it leads.
/// It asks once for each view, every view it leads is nullified, and the others decide theirs.
#[test]
fn test_early_declines_nullify_the_views_of_the_leader() {
    let n = 4;
    let target = View::new(20);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = fixture(&mut context, n);
        let mut oracle =
            start_unsigned_network(context.child("network"), fx.participants.clone(), true).await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(50),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
        let decliner = 0;
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate() {
            let app = if idx == decliner {
                ScriptedApp::new(AppMode::DropPropose, Some(log.clone()))
            } else {
                ScriptedApp::new(AppMode::AcceptAll, None)
            };
            let reporter = UnsignedReporter::new(fx.schemes[idx].clone());
            let engine = Engine::new(
                context.child("validator").with_attribute("public_key", pk),
                Config {
                    scheme: fx.schemes[idx].clone(),
                    elector: RoundRobin::<Sha256>::default(),
                    blocker: oracle.control(pk.clone()),
                    automaton: app.clone(),
                    relay: app,
                    reporter: reporter.clone(),
                    partition: pk.to_string(),
                    epoch: TEST_EPOCH,
                    floor: Floor::Genesis(genesis.payload),
                    replay_buffer: NZUsize!(1024 * 1024),
                    write_buffer: NZUsize!(1024 * 1024),
                    page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                    leader_timeout: Duration::from_secs(1),
                    certification_timeout: Duration::from_secs(2),
                    summary_interval: Duration::from_millis(500),
                },
            );
            _handles.push(engine.start(channels.remove(pk).unwrap()));
            reporters.push(reporter);
        }

        wait_for_finalization(&context, &mut reporters, target).await;
        let elector: RoundRobinElector<Scheme<PublicKey>> =
            RoundRobin::<Sha256>::default().build(fx.schemes[0].participants());
        let log = log.lock().clone();
        let mut led = 0;
        for w in 1..target.get() {
            let round = Round::new(TEST_EPOCH, View::new(w));
            if elector.elect(round, ()).get() as usize != decliner {
                continue;
            }
            led += 1;
            let call = format!("app:propose:{w}");
            assert_eq!(
                log.iter().filter(|e| **e == call).count(),
                1,
                "one call for view {w}: {log:?}"
            );
            for rep in &reporters {
                assert!(rep.nullifications.lock().contains_key(&View::new(w)));
                assert!(!rep.finalizations.lock().contains_key(&View::new(w)));
            }
        }
        assert!(led > 0);
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

/// A3: the engine stops at the first send of its early vote, after the sync of its record.
/// The restarted engine asks for no payload of view 2 and sends the vote from its journal in
/// a summary: in view 1, or in view 2 when the exit of view 1 arrives before the first tick.
#[test]
fn test_early_vote_is_durable_before_its_send() {
    for exit_first in [false, true] {
        let mut rng = test_rng();
        let fx = fixture(&mut rng, 4);
        let (l1, me, rest) = early_parties(&fx.schemes[0]);
        let partition = format!("early_durable_{exit_first}");

        let fx1 = fx.clone();
        let part1 = partition.clone();
        let (_, checkpoint) = deterministic::Runner::timed(Duration::from_secs(30))
            .start_and_recover(|context| async move {
                let (stop_tx, stop_rx) = oneshot::channel();
                let sender = StopAtNotarizeSender {
                    view: View::new(2),
                    stop: Arc::new(Mutex::new(Some(stop_tx))),
                };
                let app = ScriptedApp::new(AppMode::AcceptAll, None);
                let (inbox, handle, blocker) = start_scripted(
                    &context,
                    fx1.schemes[me].clone(),
                    app,
                    sender,
                    &part1,
                    Duration::from_millis(200),
                );
                context.sleep(Duration::from_millis(10)).await;
                ask_early(&context, &inbox, &fx1.participants, l1, rest[0]).await;
                stop_rx.await.expect("the engine sends its early vote");
                assert!(blocker.blocked().is_empty());
                handle.abort();
            });

        deterministic::Runner::from(checkpoint).start(|context| async move {
            let log = Arc::new(Mutex::new(Vec::new()));
            let app = ScriptedApp::new(AppMode::DropPropose, Some(log.clone()));
            let fake_tx = FakeSender::new(None);
            let (inbox, _handle, blocker) = start_scripted(
                &context,
                fx.schemes[me].clone(),
                app,
                fake_tx.clone(),
                &partition,
                Duration::from_millis(200),
            );
            if exit_first {
                context.sleep(Duration::from_millis(10)).await;
                for from in [l1, rest[0], rest[1]] {
                    deliver(
                        &inbox,
                        &fx.participants,
                        from,
                        vec![Statement::Notarized(early_c1())],
                    );
                }
            }
            context.sleep(Duration::from_millis(350)).await;
            let sent = fake_tx.sent_statements();
            let holds_vote = |statements: &[Statement<Sha256Digest>]| {
                statements
                    .iter()
                    .any(|s| matches!(s, Statement::Notarize(c) if c.view() == View::new(2)))
            };
            assert!(
                sent.iter().any(|(s, prio)| !*prio && holds_vote(s)),
                "a summary holds the journaled early vote"
            );
            assert!(!sent.iter().any(|(s, prio)| *prio && holds_vote(s)));
            assert!(!log.lock().iter().any(|e| e == "app:propose:2"));
            assert!(blocker.blocked().is_empty());
        });
    }
}

/// A6: an application holds the propose sender of an early request. (a) The entry into view 2
/// through nullified(1) keeps the request: no second call, and the answer gives a sent Notarize
/// on c1. (b) A jump over view 2 closes the sender, and a late answer gives no vote. (c) A
/// dropped sender is a decline: the entry into view 2 sends Nullify(2) and calls nothing.
#[test]
fn test_early_request_across_entry_jump_and_drop() {
    for case in 0..3 {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|mut context| async move {
            let fx = fixture(&mut context, 4);
            let (l1, me, rest) = early_parties(&fx.schemes[0]);
            let app = HoldingApp::new();
            let fake_tx = FakeSender::new(None);
            let (inbox, _handle, blocker) = start_scripted(
                &context,
                fx.schemes[me].clone(),
                app.clone(),
                fake_tx.clone(),
                "early_held",
                Duration::from_secs(1),
            );
            context.sleep(Duration::from_millis(10)).await;
            ask_early(&context, &inbox, &fx.participants, l1, rest[0]).await;
            assert_eq!(app.calls(2), 1);
            let nullified = |v: u64| Statement::Nullified(Round::new(TEST_EPOCH, View::new(v)));
            let others = [l1, rest[0], rest[1]];
            match case {
                0 => {
                    for from in others {
                        deliver(&inbox, &fx.participants, from, vec![nullified(1)]);
                    }
                    context.sleep(Duration::from_millis(50)).await;
                    assert_eq!(app.calls(2), 1);
                    let tx = app.take(2);
                    assert!(!tx.is_closed());
                    tx.send_lossy(Sha256::hash(&[b"d"]));
                    context.sleep(Duration::from_millis(50)).await;
                    let d = sent_notarize(&fake_tx, 2).expect("the answer is cast in view 2");
                    assert_eq!(d.parent_id, early_c1().id());
                }
                1 => {
                    for from in others {
                        deliver(
                            &inbox,
                            &fx.participants,
                            from,
                            vec![nullified(1), nullified(2)],
                        );
                    }
                    context.sleep(Duration::from_millis(50)).await;
                    let tx = app.take(2);
                    assert!(tx.is_closed());
                    assert!(tx.send(Sha256::hash(&[b"d"])).is_err());
                    context.sleep(Duration::from_millis(50)).await;
                    assert_eq!(sent_notarize(&fake_tx, 2), None);
                }
                _ => {
                    drop(app.take(2));
                    context.sleep(Duration::from_millis(50)).await;
                    for from in others {
                        deliver(
                            &inbox,
                            &fx.participants,
                            from,
                            vec![Statement::Notarized(early_c1())],
                        );
                    }
                    context.sleep(Duration::from_millis(50)).await;
                    assert_eq!(app.calls(2), 1);
                    assert!(fake_tx.sent_statements().iter().any(|(s, _)| {
                        s.iter()
                            .any(|x| matches!(x, Statement::Nullify(r) if r.view() == View::new(2)))
                    }));
                    assert_eq!(sent_notarize(&fake_tx, 2), None);
                }
            }
            assert!(blocker.blocked().is_empty());
        });
    }
}

/// The chain of the section tests: the configured floor at view 1,022 on genesis, `c` of view
/// 1,023 on it, the early vote `d` of view 1,024 on `c` with the payload `section_payload`,
/// and `x` of view 1,025 on `d`, which a peer names in advance.
fn section_chain() -> [Candidate<Sha256Digest>; 4] {
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let floor = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_022)),
        View::zero(),
        genesis.id(),
        Sha256Digest::from([5u8; 32]),
    );
    let c = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_023)),
        floor.view(),
        floor.id(),
        Sha256Digest::from([6u8; 32]),
    );
    let d = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_024)),
        c.view(),
        c.id(),
        section_payload(),
    );
    let x = Candidate::new(
        Round::new(TEST_EPOCH, View::new(1_025)),
        d.view(),
        d.id(),
        Sha256Digest::from([44u8; 32]),
    );
    [floor, c, d, x]
}

/// Payload that the application of the section tests returns for view 1,024.
fn section_payload() -> Sha256Digest {
    Sha256::hash(&[b"d"])
}

/// The leader of view 1,024, the leader of view 1,023 and the two other participants.
fn section_parties(scheme: &Scheme<PublicKey>) -> (usize, usize, usize, usize) {
    let elector: RoundRobinElector<Scheme<PublicKey>> =
        RoundRobin::<Sha256>::default().build(scheme.participants());
    let leader = |v: u64| {
        elector
            .elect(Round::new(TEST_EPOCH, View::new(v)), ())
            .get() as usize
    };
    let (me, l1023) = (leader(1_024), leader(1_023));
    assert_ne!(me, l1023);
    let rest: Vec<usize> = (0..4).filter(|i| *i != me && *i != l1023).collect();
    (me, l1023, rest[0], rest[1])
}

/// Storage fault of the answer turn of the section tests.
#[derive(Clone, Copy)]
enum SectionFault {
    /// Opening the blob of a new journal section fails.
    Open,
    /// Each sync fails with probability one half, and a crash keeps no unsynced byte.
    Sync,
}

/// What survived the answer turn of the section tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SectionCut {
    /// The early vote is not in the journal.
    NoVote,
    /// The early vote is in section 1, and section 0 has no new byte.
    VoteOnly,
    /// The early vote and the decision of its parent are in the journal.
    Both,
}

/// Runs the answer turn of the section tests at the leader of view 1,024, on `partition`, with
/// the runtime seeded by `seed`. The node starts at the configured floor of view 1,022 and holds
/// Q1(c) and its Finalize(c) in view 1,023. Its early request is pending. Peer `b` has sent
/// Finalize(c), and peer `a` has sent the Finalized statement of x, a child of the early vote. The
/// answer turn appends the early vote to section 1 and then the decision of c to section 0, under
/// `fault`. Without a fault, the run stops before the answer. Returns whether the payload was
/// relayed, whether the early vote was sent, and the checkpoint after the run.
fn run_section_turn(
    fx: &TestFixture,
    seed: u64,
    partition: &str,
    fault: Option<SectionFault>,
) -> (bool, bool, deterministic::Checkpoint) {
    let fx = fx.clone();
    let partition = partition.to_string();
    let cfg = deterministic::Config::default()
        .with_seed(seed)
        .with_catch_panics(true)
        .with_timeout(Some(Duration::from_secs(30)));
    let ((relayed, sent), checkpoint) =
        deterministic::Runner::new(cfg).start_and_recover(|context| async move {
            let [floor, c, d, x] = section_chain();
            let (me, l1023, a, b) = section_parties(&fx.schemes[0]);
            let app = HoldingApp::new();
            let fake_tx = FakeSender::new(None);
            let (inbox, _handle, blocker) = start_scripted_at(
                &context,
                fx.schemes[me].clone(),
                app.clone(),
                fake_tx.clone(),
                &partition,
                Duration::from_secs(4),
                Floor::Finalized(floor),
            );
            context.sleep(Duration::from_millis(10)).await;
            for (from, statement) in [
                (l1023, Statement::Notarize(c.clone())),
                (a, Statement::Notarize(c.clone())),
                (b, Statement::Finalize(c.clone())),
                (a, Statement::Finalized(x)),
            ] {
                deliver(&inbox, &fx.participants, from, vec![statement]);
                context.sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(app.calls(1_024), 1);
            let Some(fault) = fault else {
                return (false, false);
            };
            {
                let config = context.storage_fault_config();
                let mut faults = config.write();
                match fault {
                    SectionFault::Open => faults.open_rate = Some(probability!(1.0)),
                    SectionFault::Sync => {
                        faults.sync_rate = Some(probability!(0.5));
                        faults.write_rate = Some(deterministic::WriteConfig {
                            failure_rate: probability!(0.0),
                            retention_rate: probability!(0.0),
                            mode: deterministic::PartialWriteMode::Prefix,
                        });
                    }
                }
            }
            app.take(1_024).send_lossy(d.payload);
            context.sleep(Duration::from_millis(50)).await;
            assert!(blocker.blocked().is_empty());
            let relayed = app.log.lock().iter().any(|e| e == "relay:1024");
            (relayed, sent_notarize(&fake_tx, 1_024).is_some())
        });
    (relayed, sent, checkpoint)
}

/// Returns the bytes of journal section 0 in `partition` at `checkpoint`.
fn section_zero(checkpoint: deterministic::Checkpoint, partition: &str) -> Vec<u8> {
    let partition = partition.to_string();
    deterministic::Runner::from(checkpoint)
        .start(|context| async move { read_section(&context, &partition, 0).await })
}

/// Y1: an early vote that opens a journal section. The leader of view 1,024 answers its early
/// request in view 1,023, and a child of the vote that a peer named in advance decides the parent
/// in the same turn, so the turn appends the vote to section 1 and then the decision to section 0.
/// A crash keeps a prefix of these records:
/// - At the open of section 1: the payload was relayed and the vote was not sent. After a restart
///   the node holds no vote and asks again when the quorum of the parent forms again.
/// - After the sync of section 1, with no new byte of section 0: after a restart the node is in
///   view 1,023 with its vote, states the vote in its first summary, and makes no propose call for
///   view 1,024. The decision of the parent then prunes below section 0 and keeps section 1.
/// - After both syncs: replay reads section 0 and then section 1. The node is in view 1,024 with
///   the same parent and vote, stuck from its entry, and states the vote in its first summary.
#[test]
fn test_early_vote_that_opens_a_journal_section() {
    let mut rng = test_rng();
    let fx = fixture(&mut rng, 4);
    let mut seen = BTreeSet::new();
    let runs = std::iter::once((0, SectionFault::Open))
        .chain((0..24).map(|seed| (seed, SectionFault::Sync)));
    for (seed, fault) in runs {
        let partition = format!(
            "early_section_{seed}_{}",
            matches!(fault, SectionFault::Open)
        );
        let (relayed, sent, checkpoint) = run_section_turn(&fx, seed, &partition, Some(fault));
        // The same seed without the answer gives the bytes of section 0 before the turn.
        let (_, _, baseline) = run_section_turn(&fx, seed, &partition, None);
        let before = section_zero(baseline, &partition);
        assert!(
            relayed,
            "seed {seed}: the leading relay runs before the sync"
        );
        let fx2 = fx.clone();
        let part2 = partition.clone();
        let (cut, checkpoint) =
            deterministic::Runner::from(checkpoint).start_and_recover(|context| async move {
                let [floor, c, d, _x] = section_chain();
                let (me, l1023, a, b) = section_parties(&fx2.schemes[0]);
                let records = read_test_journal(&context, &part2, &fx2.schemes[me]).await;
                let vote = records
                    .iter()
                    .position(|(_, r)| matches!(r, Record::Vote(Vote::Notarize(y)) if *y == d));
                let decision = records.iter().position(
                    |(_, r)| matches!(r, Record::Finalized { candidate, .. } if *candidate == c),
                );
                let cut = match (vote, decision) {
                    (None, None) => SectionCut::NoVote,
                    (Some(_), None) => SectionCut::VoteOnly,
                    (Some(v), Some(f)) => {
                        // Replay reads section 0 before section 1.
                        assert_eq!(records[f].0, 0);
                        assert_eq!(records[v].0, 1);
                        assert!(f < v);
                        SectionCut::Both
                    }
                    (None, Some(_)) => {
                        panic!("seed {seed}: the decision survived without the vote")
                    }
                };
                if cut != SectionCut::Both {
                    assert!(
                        !sent,
                        "seed {seed}: the vote went out before its record was durable"
                    );
                }
                if cut == SectionCut::VoteOnly {
                    assert_eq!(read_section(&context, &part2, 0).await, before);
                }

                let app = HoldingApp::new();
                let fake_tx = FakeSender::new(None);
                let (inbox, _handle, blocker) = start_scripted_at(
                    &context,
                    fx2.schemes[me].clone(),
                    app.clone(),
                    fake_tx.clone(),
                    &part2,
                    Duration::from_millis(200),
                    Floor::Finalized(floor),
                );
                context.sleep(Duration::from_millis(300)).await;
                let in_summary = fake_tx.sent_statements().iter().any(|(s, prio)| {
                    !*prio
                        && s.iter()
                            .any(|x| matches!(x, Statement::Notarize(y) if *y == d))
                });
                assert_eq!(in_summary, cut != SectionCut::NoVote, "seed {seed}");
                for from in [l1023, a] {
                    deliver(
                        &inbox,
                        &fx2.participants,
                        from,
                        vec![Statement::Notarize(c.clone())],
                    );
                }
                context.sleep(Duration::from_millis(50)).await;
                let calls = usize::from(cut == SectionCut::NoVote);
                assert_eq!(app.calls(1_024), calls, "seed {seed}");
                if cut == SectionCut::VoteOnly {
                    // The decision of c moves the floor to view 1,023.
                    deliver(
                        &inbox,
                        &fx2.participants,
                        b,
                        vec![Statement::Finalize(c.clone())],
                    );
                    deliver(
                        &inbox,
                        &fx2.participants,
                        a,
                        vec![Statement::Finalize(c.clone())],
                    );
                    context.sleep(Duration::from_millis(50)).await;
                }
                assert!(blocker.blocked().is_empty());
                cut
            });
        if cut == SectionCut::VoteOnly {
            // The prune at the floor of view 1,023 keeps section 1 and the vote.
            let fx3 = fx.clone();
            deterministic::Runner::from(checkpoint).start(|context| async move {
                let [_floor, c, d, _x] = section_chain();
                let (me, ..) = section_parties(&fx3.schemes[0]);
                let records = read_test_journal(&context, &partition, &fx3.schemes[me]).await;
                assert!(records.iter().any(
                    |(_, r)| matches!(r, Record::Finalized { candidate, .. } if *candidate == c)
                ));
                assert!(records.iter().any(
                    |(s, r)| *s == 1 && matches!(r, Record::Vote(Vote::Notarize(y)) if *y == d)
                ));
            });
        }
        seen.insert(format!("{cut:?}"));
    }
    for cut in ["NoVote", "VoteOnly", "Both"] {
        assert!(seen.contains(cut), "no seed reached {cut}: {seen:?}");
    }
}
