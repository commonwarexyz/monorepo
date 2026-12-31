use super::*;
use crate::simplex::unsigned::{
    signed_max_payload_size,
    verifier::{
        Signed,
        drawing::{Drawing, take_draws},
        ed25519 as u_ed25519, signed_ed25519_fixture,
    },
};
use commonware_utils::ordered::BiMap;

/// The signed engine draws one seed from the runtime. It uses that generator to check the
/// configured floor certificate.
#[test]
fn test_signed_engine_seeds_its_generator_from_the_runtime() {
    type DrawSigned = Signed<Drawing<Ed>>;

    /// Returns the first random bytes used in the floor check and the next runtime draw.
    fn floor_check_coins(seed: u64) -> ([u8; 32], u64) {
        deterministic::Runner::seeded(seed).start(|mut context| async move {
            let _ = take_draws();
            let fx = u_ed25519::fixture(&mut test_rng(), SIGNED_E2E_NS, 4);
            let schemes: Vec<Verifier<PublicKey, DrawSigned>> = fx
                .schemes
                .into_iter()
                .map(|s| Verifier::signed(Drawing(s)))
                .collect();
            let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
            let floor = Candidate::new(
                Round::new(TEST_EPOCH, View::new(1)),
                View::zero(),
                genesis.id(),
                Sha256Digest::from([7u8; 32]),
            );
            let signatures = [0usize, 1, 2].map(|i| {
                (
                    Participant::from_usize(i),
                    schemes[i].finalizer().sign(&floor.id()).unwrap(),
                )
            });
            let certificate = Certificate::finalization(
                floor.parent_id,
                schemes[0]
                    .finalizer()
                    .assemble(signatures.into_iter())
                    .unwrap(),
            );
            let app = ScriptedApp::new(AppMode::AcceptAll, None);
            let cfg = Config {
                verifier: schemes[0].clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: UnsignedReporter::new(schemes[0].clone()),
                partition: "engine_generator".to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Finalized(Finalization {
                    proposal: floor.proposal(),
                    certificate,
                }),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                summary_interval: Duration::from_millis(500),
            };
            let _engine = Engine::new(context.child("engine"), cfg);
            let draws = take_draws();
            assert_eq!(draws.len(), 1, "the floor check draws once");
            (draws[0], context.random::<u64>())
        })
    }

    let (coins, next_draw) = floor_check_coins(1);
    assert_eq!(floor_check_coins(1), (coins, next_draw));
    assert_ne!(floor_check_coins(2).0, coins);

    // Building the engine advances the runtime generator.
    let first_draw = deterministic::Runner::seeded(1)
        .start(|mut context| async move { context.random::<u64>() });
    assert_ne!(next_draw, first_draw);

    // Only one seed comes from the runtime.
    let one_generator = deterministic::Runner::seeded(1).start(|mut context| async move {
        let _ = DrawSigned::generator(&mut context);
        context.random::<u64>()
    });
    assert_eq!(next_draw, one_generator);
}

type RawLog = Arc<Mutex<Vec<(Recipients<PublicKey>, bytes::Bytes)>>>;

/// Records the recipients and encoded bytes of every outgoing message.
#[derive(Clone, Default)]
struct RawSender(RawLog);

/// Checked sender of [`RawSender`].
struct RawChecked(RawLog, Recipients<PublicKey>);

impl CheckedSender for RawChecked {
    type Name = PublicKey;

    fn recipients(&self) -> Vec<Self::Name> {
        Vec::new()
    }

    fn send(self, message: impl Into<IoBufs> + Send, _priority: bool) -> Unreliable<Feedback> {
        let bytes = message.into().coalesce();
        self.0
            .lock()
            .push((self.1, bytes::Bytes::copy_from_slice(bytes.as_ref())));
        Unreliable::new(Feedback::Ok)
    }
}

impl LimitedSender for RawSender {
    type Name = PublicKey;
    type Checked<'a> = RawChecked;

    fn check(
        &mut self,
        recipients: Recipients<Self::Name>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        Ok(RawChecked(self.0.clone(), recipients))
    }
}

/// A member without a signing key starts at genesis. It requests a certificate from the
/// only peer ahead of it. Once it advertises that certificate, it learns a newer one.
/// A request queued during the sync must receive the newer certificate exactly once.
#[test]
fn test_keyless_member_replies_with_latest_durable_certificate() {
    type Wire = Message<Sha256Digest, SignedEd>;

    deterministic::Runner::timed(Duration::from_secs(20)).start(|context| async move {
        let fx = fixture(&mut test_rng(), 4);
        let peers = &fx.participants;
        let roster = BiMap::from(fx.verifier.participants().clone());
        let member =
            Verifier::signed(Ed::member(SIGNED_E2E_NS, roster.clone(), &peers[0]).unwrap());
        let signers = [1usize, 2, 3].map(|i| {
            let signer = Ed::signer(SIGNED_E2E_NS, roster.clone(), fx.private_keys[i].clone());
            Verifier::signed(signer.unwrap())
        });
        let certificate = |candidate: &Candidate<Sha256Digest>| {
            let signatures = signers.iter().map(|verifier| {
                (
                    verifier.me().unwrap().index(),
                    verifier.finalizer().sign(&candidate.id()).unwrap(),
                )
            });
            Wire::Finalization {
                proposal: candidate.proposal(),
                certificate: Certificate::finalization(
                    candidate.parent_id,
                    member.finalizer().assemble(signatures).unwrap(),
                ),
            }
        };
        let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0; 32]));
        let c1 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(1)),
            genesis.view(),
            genesis.id(),
            Sha256Digest::from([1; 32]),
        );
        let c2 = Candidate::new(
            Round::new(TEST_EPOCH, View::new(2)),
            c1.view(),
            c1.id(),
            Sha256Digest::from([2; 32]),
        );
        let pending = PendingSyncs::default();
        let app = ScriptedApp::new(AppMode::AcceptAll, None);
        let reporter = UnsignedReporter::new(member.clone());
        let engine = Engine::new(
            DelayedSyncContext {
                inner: context.child("member"),
                pending: pending.clone(),
            },
            Config {
                verifier: member.clone(),
                elector: RoundRobin::<Sha256>::default(),
                blocker: RecordingBlocker::new(),
                automaton: app.clone(),
                relay: app,
                reporter: reporter.clone(),
                partition: "keyless_recovery".to_string(),
                epoch: TEST_EPOCH,
                floor: Floor::Genesis(genesis.payload),
                replay_buffer: NZUsize!(64 * 1024),
                write_buffer: NZUsize!(64 * 1024),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                leader_timeout: Duration::from_secs(10),
                certification_timeout: Duration::from_secs(15),
                summary_interval: Duration::from_secs(1),
            },
        );
        let sent = RawSender::default();
        let (tx, rx) = commonware_utils::channel::mpsc::unbounded_channel();
        let _handle = engine.start((sent.clone(), FakeReceiver { rx }));
        let send = |peer: usize, message: Wire| {
            tx.send((peers[peer].clone(), message.encode().into()))
                .unwrap();
        };
        let take = || {
            let cfg = (MAX_BATCH_SIZE, member.certificate_codec_config());
            sent.0
                .lock()
                .drain(..)
                .map(|(to, bytes)| (to, Wire::decode_cfg(bytes, &cfg).unwrap()))
                .collect::<Vec<_>>()
        };

        // A higher hint must persist across two ticks before the member asks for a proof.
        send(1, Wire::Have(c1.round, None));
        context.sleep(Duration::from_millis(2100)).await;
        let requests = take();
        let [(Recipients::All, first), (Recipients::All, second)] = requests.as_slice() else {
            panic!("expected two broadcasts, got {requests:?}");
        };
        assert_eq!(*first, Wire::Have(genesis.round, None));
        assert_eq!(
            *second,
            Wire::Have(genesis.round, Some(Participant::new(1)))
        );

        send(1, certificate(&c1));
        context.sleep(Duration::from_secs(1)).await;
        assert_eq!(reporter.finalization_count(c1.view()), 1);
        assert!(matches!(
            take().as_slice(),
            [(Recipients::All, Wire::Have(round, None))] if *round == c1.round
        ));

        // Neither an advertisement nor a request addressed to another peer merits an answer.
        send(2, Wire::Have(genesis.round, None));
        send(3, Wire::Have(genesis.round, Some(Participant::new(1))));
        context.sleep(Duration::from_millis(10)).await;
        assert!(take().is_empty());

        pending.arm();
        let sync = next_pending_sync(&pending);
        let newest = certificate(&c2);
        send(1, newest.clone());
        sync.blocked.await.unwrap();
        for _ in 0..2 {
            send(2, Wire::Have(genesis.round, Some(Participant::new(0))));
        }
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(reporter.finalization_count(c2.view()), 0);
        assert!(take().is_empty());

        sync.release.send(Ok(())).unwrap();
        context.sleep(Duration::from_millis(10)).await;
        assert_eq!(reporter.finalization_count(c2.view()), 1);
        let replies = take();
        let [(Recipients::One(peer), proof)] = replies.as_slice() else {
            panic!("expected one certificate reply, got {replies:?}");
        };
        assert_eq!(peer, &peers[2]);
        assert_eq!(*proof, newest);
    });
}

/// A certificate for view 1,023 moves the floor from 1,022 and unlocks votes for view 1,024.
/// The actor must sync the certificate in section 0 before it writes either vote to section 1.
/// A failed open, a failed sync or a torn vote must leave a prefix of the records. After a
/// restart, the actor must report the surviving floor once and serve its certificate to the
/// requesting peer. Each process must seed its own verifier from the runtime.
#[test]
fn test_actor_signed_handover_across_a_section_switch() {
    type DrawEd = Signed<Drawing<Ed>>;
    type DrawMessage = Message<Sha256Digest, DrawEd>;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Fault {
        Clean,
        OpenFails,
        TornEcho,
        SyncFails,
    }

    let fx = u_ed25519::fixture(&mut test_rng(), SIGNED_E2E_NS, 4);
    let peers = &fx.participants;
    let schemes: Vec<Verifier<PublicKey, DrawEd>> = fx
        .schemes
        .iter()
        .cloned()
        .map(|s| Verifier::signed(Drawing(s)))
        .collect();
    let child = |parent: &Candidate<Sha256Digest>, view: u64, byte: u8| {
        Candidate::new(
            Round::new(TEST_EPOCH, View::new(view)),
            parent.view(),
            parent.id(),
            Sha256Digest::from([byte; 32]),
        )
    };
    let genesis = Candidate::genesis(TEST_EPOCH, Sha256Digest::from([0u8; 32]));
    let c1022 = child(&genesis, 1_022, 5);
    let c1023 = child(&c1022, 1_023, 6);
    let c1024 = child(&c1023, 1_024, 7);
    let c1025 = child(&c1024, 1_025, 8);
    let finalization = |c: &Candidate<Sha256Digest>, signers: [usize; 3]| {
        let signatures = signers.map(|i| {
            (
                Participant::from_usize(i),
                schemes[i].finalizer().sign(&c.id()).unwrap(),
            )
        });
        Finalization {
            proposal: c.proposal(),
            certificate: Certificate::finalization(
                c.parent_id,
                schemes[0]
                    .finalizer()
                    .assemble(signatures.into_iter())
                    .unwrap(),
            ),
        }
    };
    let floor = finalization(&c1022, [0, 1, 2]);
    let fin1023 = finalization(&c1023, [1, 2, 3]);
    let fin1025 = finalization(&c1025, [1, 2, 3]);
    // The test reporter checks each reported certificate with coins of `test_rng`. The comparison
    // of the engine draws leaves these draws out.
    let _ = take_draws();
    assert!(floor.verify(
        &mut test_rng(),
        &schemes[0],
        &commonware_parallel::Sequential
    ));
    let reporter_draw = take_draws()[0];
    let engine_draws = |draws: Vec<[u8; 32]>| -> Vec<[u8; 32]> {
        draws.into_iter().filter(|d| *d != reporter_draw).collect()
    };
    let config = |partition: &str, reporter: UnsignedReporter<PublicKey, Sha256Digest, DrawEd>| {
        let app = ScriptedApp::new(AppMode::DropCertify, None);
        Config {
            verifier: schemes[0].clone(),
            elector: RoundRobin::<Sha256>::default(),
            blocker: RecordingBlocker::new(),
            automaton: app.clone(),
            relay: app,
            reporter,
            partition: partition.to_string(),
            epoch: TEST_EPOCH,
            floor: Floor::Finalized(floor.clone()),
            replay_buffer: NZUsize!(64 * 1024),
            write_buffer: NZUsize!(64 * 1024),
            page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
            leader_timeout: Duration::from_secs(10),
            certification_timeout: Duration::from_secs(20),
            summary_interval: Duration::from_secs(5),
        }
    };

    // Take the bytes for the torn write from section 1 of the clean run.
    let mut cases = vec![
        (0, Fault::Clean),
        (0, Fault::OpenFails),
        (0, Fault::TornEcho),
    ];
    cases.extend((0..24u64).map(|seed| (seed, Fault::SyncFails)));
    let mut torn = Vec::new();
    // (Finalized(c1023) kept, Echo(c1024) kept) of each seed whose syncs fail.
    let mut outcomes = BTreeSet::new();
    for (case, (seed, fault)) in cases.into_iter().enumerate() {
        let partition = format!("signed_handover_{case}");

        // Process 1: the hand-over turn.
        let cfg1 = config(&partition, UnsignedReporter::new(schemes[0].clone()));
        let (c4, f3, part1) = (c1024.clone(), fin1023.clone(), partition.clone());
        let torn_write = (fault == Fault::TornEcho).then(|| torn.clone());
        let runtime = deterministic::Config::default()
            .with_seed(seed)
            .with_catch_panics(true)
            .with_timeout(Some(Duration::from_secs(30)));
        let (first_draws, checkpoint) =
            deterministic::Runner::new(runtime).start_and_recover(|context| async move {
                let _ = take_draws();
                let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
                let engine = Engine::new(context.child("engine"), cfg1);
                let _handle = engine.start((RawSender::default(), FakeReceiver { rx: in_rx }));
                context.sleep(Duration::from_millis(10)).await;
                let send = |peer: usize, message: DrawMessage| {
                    let _ = in_tx.send((peers[peer].clone(), message.encode().into()));
                };
                let batch = |stmt| Message::Batch(Batch::new(vec![stmt]).unwrap());
                for peer in [1, 2] {
                    send(peer, batch(Statement::Notarize(c4.clone())));
                }
                for peer in [1, 2, 3] {
                    send(peer, batch(Statement::Echo(c4.clone())));
                }
                context.sleep(Duration::from_millis(10)).await;
                {
                    let storage = context.storage();
                    let mut faults = storage.config();
                    match fault {
                        Fault::Clean => {}
                        Fault::OpenFails | Fault::TornEcho => {
                            faults.open_rate = Some(probability!(1.0));
                        }
                        Fault::SyncFails => {
                            faults.sync_rate = Some(probability!(0.5));
                            faults.write_rate = Some(deterministic::WriteConfig {
                                failure_rate: probability!(0.0),
                                retention_rate: probability!(0.0),
                                mode: deterministic::PartialWriteMode::Prefix,
                            });
                        }
                    }
                    storage.set_config(faults);
                }
                send(
                    1,
                    Message::Finalization {
                        proposal: f3.proposal,
                        certificate: f3.certificate,
                    },
                );
                context.sleep(Duration::from_millis(10)).await;
                if let Some(bytes) = torn_write {
                    context
                        .storage()
                        .set_config(deterministic::FaultConfig::default());
                    let (blob, _) = context.open(&part1, &1u64.to_be_bytes()).await.unwrap();
                    blob.write_at(0, bytes, WriteOptions::SYNC).await.unwrap();
                }
                take_draws()
            });

        // Read the journal on a copy of the storage: the read repairs a torn record, and the
        // restart must recover on the bytes that the crash left.
        let reporter = UnsignedReporter::new(schemes[0].clone());
        let cfg2 = config(&partition, reporter.clone());
        let (verifier, f5) = (&schemes[0], fin1025.clone());
        let (records, section_1) = checkpoint.fork_storage().start(|context| async move {
            let records = read_test_journal(&context, &partition, verifier).await;
            let section_1 = if fault == Fault::Clean {
                read_section(&context, &partition, 1).await
            } else {
                Vec::new()
            };
            (records, section_1)
        });

        // Process 2: restart from the journal and hand over c1025.
        let (answers, views, second_draws) =
            deterministic::Runner::from(checkpoint).start(|context| async move {
                context
                    .storage()
                    .set_config(deterministic::FaultConfig::default());
                let _ = take_draws();
                let (in_tx, in_rx) = commonware_utils::channel::mpsc::unbounded_channel();
                let engine = Engine::new(context.child("restart"), cfg2);
                let sent = RawSender::default();
                let _handle = engine.start((sent.clone(), FakeReceiver { rx: in_rx }));
                context.sleep(Duration::from_millis(10)).await;
                let restored = metric_total(&context.encode(), &["restart", "current_view"]);

                // Request the restored certificate before the holder's first periodic tick.
                let have = DrawMessage::Have(
                    Round::new(TEST_EPOCH, View::new(1_000)),
                    Some(Participant::new(0)),
                )
                .encode();
                let _ = in_tx.send((peers[2].clone(), have.into()));
                context.sleep(Duration::from_millis(10)).await;
                let cfg = (MAX_BATCH_SIZE, verifier.certificate_codec_config());
                let answers: Vec<_> = sent
                    .0
                    .lock()
                    .iter()
                    .filter_map(|(recipients, bytes)| {
                        match DrawMessage::decode_cfg(bytes.clone(), &cfg) {
                            Ok(Message::Finalization {
                                proposal,
                                certificate,
                            }) => {
                                assert!(
                                    matches!(recipients, Recipients::One(peer) if peer == &peers[2])
                                );
                                Some(Finalization::<Verifier<PublicKey, DrawEd>, Sha256Digest> {
                                    proposal,
                                    certificate,
                                })
                            }
                            _ => None,
                        }
                    })
                    .collect();

                let message = DrawMessage::Finalization {
                    proposal: f5.proposal,
                    certificate: f5.certificate,
                }
                .encode();
                let _ = in_tx.send((peers[1].clone(), message.into()));
                context.sleep(Duration::from_millis(10)).await;
                let advanced = metric_total(&context.encode(), &["restart", "current_view"]);
                (answers, (restored, advanced), take_draws())
            });

        // The kept records of the turn, in replay order, are a prefix of its records.
        let turn: Vec<(u64, &str)> = records
            .iter()
            .filter_map(|(section, r)| match r {
                Record::Finalized { candidate, signers }
                    if *candidate == c1023 && *signers == fin1023.certificate =>
                {
                    Some((*section, "Finalized"))
                }
                Record::Echo { candidate, .. } if *candidate == c1024 => Some((*section, "Echo")),
                Record::Vote(Vote::Notarized(candidate)) if *candidate == c1024 => {
                    Some((*section, "Notarized"))
                }
                _ => None,
            })
            .collect();
        let expected = [(0, "Finalized"), (1, "Echo"), (1, "Notarized")];
        assert!(expected.starts_with(&turn), "case {case}: {records:?}");
        let (finalized, echo) = (!turn.is_empty(), turn.len() > 1);
        match fault {
            Fault::Clean => {
                assert_eq!(turn, expected, "{records:?}");
                // A torn write keeps the bytes of section 1 up to the middle of the Echo record.
                let echo = records
                    .iter()
                    .find_map(|(_, r)| matches!(r, Record::Echo { .. }).then(|| r.encode()))
                    .expect("the clean turn keeps its Echo record");
                let at = section_1
                    .windows(echo.len())
                    .position(|w| w == echo.as_ref())
                    .expect("the Echo record is in section 1");
                torn = section_1[..at + echo.len() / 2].to_vec();
                torn.resize(section_1.len(), 0);
            }
            Fault::OpenFails | Fault::TornEcho => {
                assert_eq!(turn, expected[..1], "case {case}: {records:?}");
            }
            Fault::SyncFails => {
                outcomes.insert((finalized, echo));
            }
        }

        // The restart reports the restored floor once and hands its certificate over, then
        // reports the certificate handed over to it.
        let (restored_floor, restored_view) = if finalized {
            (&fin1023, 1_024)
        } else {
            (&floor, 1_023)
        };
        let reports: Vec<_> = reporter
            .finalizations
            .lock()
            .iter()
            .map(|(view, (fin, count))| (*view, fin.clone(), *count))
            .collect();
        assert_eq!(
            reports,
            [
                (restored_floor.view(), restored_floor.clone(), 1),
                (c1025.view(), fin1025.clone(), 1),
            ],
            "case {case}"
        );
        assert_eq!(answers, std::slice::from_ref(restored_floor), "case {case}");
        assert_eq!(views, (restored_view, 1_026), "case {case}");

        // Each process draws the coins of the floor check and of the hand-over check from a
        // generator of its own.
        let (first_draws, second_draws) = (engine_draws(first_draws), engine_draws(second_draws));
        assert_eq!(first_draws.len(), 2, "case {case}");
        assert_eq!(second_draws.len(), 2, "case {case}");
        assert_ne!(first_draws[0], second_draws[0], "case {case}");
        assert_ne!(first_draws[1], second_draws[1], "case {case}");
    }

    // The seeds fail the sync of section 0, and the sync of section 1 with section 0 durable.
    assert!(outcomes.contains(&(false, false)), "{outcomes:?}");
    assert!(outcomes.contains(&(true, false)), "{outcomes:?}");
}

// ---------------------------------------------------------------------------
// Signed-finalize end-to-end cluster tests
// ---------------------------------------------------------------------------

const SIGNED_E2E_NS: &[u8] = b"unsigned_simplex_e2e_signed_finalize";

type Ed = u_ed25519::Scheme<PublicKey>;
type SignedEd = Signed<Ed>;

type SignedFixture =
    commonware_cryptography::certificate::mocks::Fixture<Verifier<PublicKey, SignedEd>>;

/// Spawns every participant of a signed-finalize committee with the given link and timers.
/// `restrict_to` selects the links to add, as in [`link_validators`]. Returns the fixture too.
async fn spawn_signed_cluster(
    context: &deterministic::Context,
    n: u32,
    link: Link,
    timers: (Duration, Duration, Duration),
    restrict_to: Option<fn(usize, usize, usize) -> bool>,
) -> (
    Oracle<PublicKey, deterministic::Context>,
    Vec<UnsignedReporter<PublicKey, Sha256Digest, SignedEd>>,
    Vec<Handle<()>>,
    SignedFixture,
) {
    let fx = signed_ed25519_fixture(&mut test_rng(), SIGNED_E2E_NS, n);
    let mut oracle = start_network(
        context.child("network"),
        fx.participants.clone(),
        true,
        signed_max_payload_size::<Sha256Digest, Ed>(n),
    )
    .await;
    let mut channels = register_validators(&mut oracle, &fx.participants).await;
    link_validators(&mut oracle, &fx.participants, &link, restrict_to).await;
    let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
    let mut reporters = Vec::new();
    let mut handles = Vec::new();
    for (idx, pk) in fx.participants.iter().enumerate() {
        let ch = channels.remove(pk).unwrap();
        let (rep, h) = spawn_honest_validator(
            context,
            &mut oracle,
            &relay,
            fx.schemes[idx].clone(),
            pk,
            ch,
            timers.0,
            timers.1,
            timers.2,
        );
        reporters.push(rep);
        handles.push(h);
    }
    (oracle, reporters, handles, fx)
}

#[test]
fn test_signed_all_online() {
    let target = View::new(30);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|context| async move {
        let link = Link {
            latency: Duration::from_millis(100),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        let timers = (
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(1),
        );
        let (mut oracle, mut reporters, _handles, _fx) =
            spawn_signed_cluster(&context, 5, link, timers, None).await;
        wait_for_finalization(&context, &mut reporters, target).await;
        for rep in &reporters {
            assert!(!rep.finalized_map().is_empty());
        }
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

#[test]
fn test_signed_slow_and_lossy_links() {
    let target = View::new(25);
    let cfg = deterministic::Config::new()
        .with_seed(17)
        .with_timeout(Some(Duration::from_secs(2_000)));
    let runner = deterministic::Runner::new(cfg);
    runner.start(|context| async move {
        let link = Link {
            latency: Duration::from_millis(200),
            jitter: Duration::from_millis(150),
            success_rate: probability!(0.5),
        };
        let timers = (
            Duration::from_secs(3),
            Duration::from_secs(5),
            Duration::from_millis(500),
        );
        let (mut oracle, mut reporters, _handles, _fx) =
            spawn_signed_cluster(&context, 5, link, timers, None).await;
        wait_for_finalization(&context, &mut reporters, target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
    });
}

#[test]
fn test_signed_unclean_shutdown() {
    let target = View::new(25);
    let all_generations: ReporterGenerations<SignedEd> = Arc::new(Mutex::new(Vec::new()));
    let mut prev_checkpoint = None;
    loop {
        let all_generations = all_generations.clone();
        let f = |mut context: deterministic::Context| async move {
            let link = Link {
                latency: Duration::from_millis(30),
                jitter: Duration::from_millis(20),
                success_rate: probability!(1.0),
            };
            let timers = (
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            );
            let (mut oracle, mut reporters, _handles, _fx) =
                spawn_signed_cluster(&context, 5, link, timers, None).await;
            let mut waiters = Vec::new();
            for rep in reporters.iter_mut() {
                let (mut latest, mut monitor) = rep.subscribe().await;
                waiters.push(context.child("finalizer").spawn(move |_| async move {
                    while latest < target {
                        latest = monitor.recv().await.expect("monitor closed");
                    }
                }));
            }
            let wait =
                context.random_range(Duration::from_millis(300)..Duration::from_millis(2500));
            let done = select! {
                _ = context.sleep(wait) => {
                    all_generations.lock().push(reporters.clone());
                    false
                },
                _ = join_all(waiters) => {
                    all_generations.lock().push(reporters.clone());
                    true
                },
            };
            // The reporters of this run hold only the facts at or above each restored floor, so
            // the checks take the reports of every run.
            let history: Vec<_> = all_generations.lock().iter().flatten().cloned().collect();
            assert_cluster_safety(&history, &mut oracle, &HashSet::new(), false).await;
            done
        };
        let (complete, checkpoint) = prev_checkpoint
            .map_or_else(
                || deterministic::Runner::timed(Duration::from_secs(300)),
                deterministic::Runner::from,
            )
            .start_and_recover(f);
        if complete {
            break;
        }
        prev_checkpoint = Some(checkpoint);
    }

    // Every generation restarts from the journal, which holds signed records and certificates.
    // The last run checked the reports of every run.
    let gens = all_generations.lock();
    assert!(gens.len() >= 2, "expected at least one unclean shutdown");
    assert!(
        gens.iter()
            .flatten()
            .any(|rep| !rep.finalized_map().is_empty())
    );
}

/// A faulty peer answers each proposal with a `Finalize` that carries a corrupted signature,
/// before any honest signature arrives. Every honest node checks it in a quorum attempt, blocks
/// only that peer, and finalizes.
#[test]
fn test_signed_byzantine_invalid_finalize_signature() {
    let n = 4;
    let target = View::new(18);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle = start_network(
            context.child("network"),
            fx.participants.clone(),
            true,
            signed_max_payload_size::<Sha256Digest, Ed>(n),
        )
        .await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(&mut oracle, &fx.participants, &link, None).await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let byz_idx = (n - 1) as usize;
        let byz_pk = fx.participants[byz_idx].clone();
        let byz_scheme = fx.schemes[byz_idx].clone();
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        for (idx, pk) in fx.participants.iter().enumerate().take(byz_idx) {
            let ch = channels.remove(pk).unwrap();
            let (rep, h) = spawn_honest_validator(
                &context,
                &mut oracle,
                &relay,
                fx.schemes[idx].clone(),
                pk,
                ch,
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(400),
            );
            reporters.push(rep);
            _handles.push(h);
        }

        let (mut byz_tx, mut byz_rx) = channels.remove(&byz_pk).unwrap();
        let honest_pks: Vec<PublicKey> = fx.participants[..byz_idx].to_vec();
        let cfg = (MAX_BATCH_SIZE, byz_scheme.certificate_codec_config());
        let _byz_handle = context.child("byzantine").spawn(move |_| async move {
            let mut sent = 0usize;
            while let Ok((_peer, bytes)) = byz_rx.recv().await {
                let Ok(Message::Batch(batch)) =
                    Message::<Sha256Digest, SignedEd>::decode_cfg(bytes, &cfg)
                else {
                    continue;
                };
                for stmt in batch.into_statements() {
                    let Statement::Notarize(cand) = stmt else {
                        continue;
                    };
                    let good = byz_scheme.finalizer().sign(&cand.id()).unwrap();
                    let mut raw = good.encode().to_vec();
                    raw[0] ^= 0xFF;
                    let bad = commonware_codec::types::lazy::Lazy::deferred(
                        &mut bytes::Bytes::from(raw),
                        (),
                    );
                    let stmts = if sent.is_multiple_of(2) {
                        vec![Statement::Finalize(cand, bad)]
                    } else {
                        vec![
                            Statement::Notarized(cand.clone()),
                            Statement::Finalize(cand, bad),
                        ]
                    };
                    let msg = Message::<Sha256Digest, SignedEd>::Batch(Batch::new(stmts).unwrap())
                        .encode();
                    byz_tx.send(Recipients::Some(honest_pks.clone()), msg, true);
                    sent += 1;
                    if sent >= 3 {
                        return;
                    }
                }
            }
        });

        wait_for_finalization(&context, &mut reporters, target).await;
        let allowed = HashSet::from([byz_pk.clone()]);
        assert_cluster_safety(&reporters, &mut oracle, &allowed, true).await;
        let blocked = oracle.blocked().await.unwrap();
        for honest in &fx.participants[..byz_idx] {
            assert!(
                blocked.contains(&(honest.clone(), byz_pk.clone())),
                "{honest:?} must block the faulty peer: {blocked:?}"
            );
        }
    });
}

/// Recovery by hand-over alone through the actor (n = 4, signed finalize votes). Node 0 is cut
/// off while nodes 1 to 3 finalize more than 16 views. Then only nodes 0 and 1 are linked, so
/// no quorum of `Finalize` signatures forms and node 1's floor stays. Node 0 sends `Have` at
/// its periodic ticks, node 1 answers with its floor certificate, and node 0 reports a
/// verifying finalization at node 1's floor view and nothing else.
#[test]
fn test_signed_handover_alone_recovers_a_cut_off_node() {
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|context| async move {
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        let timers = (
            Duration::from_secs(1),
            Duration::from_secs(2),
            Duration::from_millis(300),
        );
        let (oracle, mut reporters, _handles, fx) = spawn_signed_cluster(
            &context,
            4,
            link.clone(),
            timers,
            Some(|_, i, j| i != 0 && j != 0),
        )
        .await;
        let pk = &fx.participants;
        wait_for_finalization(&context, &mut reporters[1..], View::new(20)).await;
        assert!(reporters[0].finalized_map().is_empty());

        // Cut every link and let the messages in flight arrive. Node 1's floor then stays.
        for i in 1..4 {
            for j in 1..4 {
                if i != j {
                    oracle
                        .remove_link(pk[i].clone(), pk[j].clone())
                        .await
                        .unwrap();
                }
            }
        }
        context.sleep(Duration::from_secs(2)).await;
        let floor = *reporters[1]
            .finalized_map()
            .keys()
            .max()
            .expect("node 1 finalized");

        // Link only nodes 0 and 1.
        oracle
            .add_link(pk[0].clone(), pk[1].clone(), link.clone())
            .await
            .unwrap();
        oracle
            .add_link(pk[1].clone(), pk[0].clone(), link)
            .await
            .unwrap();
        wait_for_finalization(&context, &mut reporters[..1], floor).await;
        context.sleep(Duration::from_secs(3)).await;
        let finalizations = reporters[0].finalizations.lock();
        assert_eq!(
            finalizations.keys().copied().collect::<Vec<_>>(),
            vec![floor]
        );
        let (fin, _) = &finalizations[&floor];
        assert!(fin.verify(
            &mut test_rng(),
            &fx.verifier,
            &commonware_parallel::Sequential
        ));
        assert_eq!(reporters[1].finalized_map().keys().max(), Some(&floor));
    });
}

/// A returning node keeps up by hand-over while a peer withholds `Finalize` and `Finalized` from
/// it (n = 4, signed finalize votes). Node 0 is cut off while nodes 1 to 3 finalize more than 16
/// views. Then node 2 stops, and node 0 returns linked to nodes 1 and 3. Node 3 strips those
/// statements from every batch to node 0 and still sends it `Have` and certificates. Nodes 1
/// and 3 need node 0's votes for a quorum, but node 0 receives only node 1's `Finalize` votes, so
/// it learns each decision from a handed-over certificate. Node 0 decides no view it missed and
/// reports only verifying certificates.
#[test]
fn test_signed_returning_node_with_withheld_finalize() {
    let n = 4;
    let gap_target = View::new(20);
    let final_target = View::new(40);
    let runner = deterministic::Runner::timed(Duration::from_secs(300));
    runner.start(|mut context| async move {
        let fx = signed_ed25519_fixture(&mut context, SIGNED_E2E_NS, n);
        let mut oracle = start_network(
            context.child("network"),
            fx.participants.clone(),
            true,
            signed_max_payload_size::<Sha256Digest, Ed>(n),
        )
        .await;
        let mut channels = register_validators(&mut oracle, &fx.participants).await;
        let link = Link {
            latency: Duration::from_millis(20),
            jitter: Duration::from_millis(5),
            success_rate: probability!(1.0),
        };
        link_validators(
            &mut oracle,
            &fx.participants,
            &link,
            Some(|_, i, j| i != 0 && j != 0),
        )
        .await;

        let relay = Arc::new(mocks::relay::Relay::<Sha256Digest, PublicKey>::new());
        let mut reporters = Vec::new();
        let mut _handles = Vec::new();
        let mut stripped = None;
        for (idx, pk) in fx.participants.iter().enumerate() {
            let (tx, rx) = channels.remove(pk).unwrap();
            let timers = (
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_millis(300),
            );
            let (rep, h) = if idx == 3 {
                let sender = WithholdingSender::new(
                    tx,
                    fx.participants.clone(),
                    &fx.schemes[idx],
                    fx.participants[0].clone(),
                );
                stripped = Some(sender.stripped.clone());
                spawn_honest_validator(
                    &context,
                    &mut oracle,
                    &relay,
                    fx.schemes[idx].clone(),
                    pk,
                    (sender, rx),
                    timers.0,
                    timers.1,
                    timers.2,
                )
            } else {
                spawn_honest_validator(
                    &context,
                    &mut oracle,
                    &relay,
                    fx.schemes[idx].clone(),
                    pk,
                    (tx, rx),
                    timers.0,
                    timers.1,
                    timers.2,
                )
            };
            reporters.push(rep);
            _handles.push(h);
        }
        let stripped = stripped.unwrap();

        wait_for_finalization(&context, &mut reporters[1..], gap_target).await;
        assert!(reporters[0].finalized_map().is_empty());
        let pk = &fx.participants;
        for peer in [1, 3] {
            oracle
                .remove_link(pk[2].clone(), pk[peer].clone())
                .await
                .unwrap();
            oracle
                .remove_link(pk[peer].clone(), pk[2].clone())
                .await
                .unwrap();
            oracle
                .add_link(pk[0].clone(), pk[peer].clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(pk[peer].clone(), pk[0].clone(), link.clone())
                .await
                .unwrap();
        }

        wait_for_finalization(&context, &mut reporters[..1], final_target).await;
        assert_cluster_safety(&reporters, &mut oracle, &HashSet::new(), false).await;
        assert_eq!(*stripped.lock(), (true, true));
        let finalizations = reporters[0].finalizations.lock();
        assert!(finalizations.keys().all(|v| *v >= gap_target));
        for (fin, _) in finalizations.values() {
            assert!(fin.verify(
                &mut test_rng(),
                &fx.verifier,
                &commonware_parallel::Sequential
            ));
        }
    });
}
