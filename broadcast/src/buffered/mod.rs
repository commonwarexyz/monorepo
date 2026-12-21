//! Broadcast messages to and cache messages from untrusted peers.
//!
//! # Overview
//!
//! The core of the module is the [Engine]. It is responsible for:
//! - Accepting and caching messages from other participants
//! - Broadcasting messages to all peers
//! - Serving cached messages on-demand
//!
//! # Message Sizes
//!
//! ```text
//! Broadcast message:
//! +------------------------+
//! | message (encoded size) |
//! +------------------------+
//! ```
//!
//! Each payload the engine sends is the encoding of one message broadcast through its [Mailbox].
//! The engine adds no framing, so a broadcast message must fit the network's configured
//! `max_message_size`, less the subchannel prefix on a
//! [Muxer](commonware_p2p::utils::mux::Muxer) subchannel.
//!
//! # Ingress
//!
//! A background receiver uses [`Config::strategy`] to decode each message and compute its digest
//! in the same job. If decoding fails, the receiver blocks the peer with [`Config::blocker`]
//! and skips the digest.
//!
//! The background receiver queues each message with its digest in an inbox sized to the
//! network receiver's [`capacity`](commonware_p2p::Receiver::capacity). A full inbox drops
//! the message after the receiver has computed its digest.
//!
//! # Message Caching
//!
//! The engine receives messages from other peers and caches them. The cache is a bounded queue of
//! messages per peer. When the cache is full, the oldest message is removed to make room for the
//! new one.
//!
//! Messages referenced by multiple senders stay cached until the last per-sender deque that
//! contains them is evicted (meaning redundant messages are only stored once).
//!
//! # Peer Management
//!
//! Only primary peers of a tracked peer set (`all.primary`, see [commonware_p2p::Provider]) may
//! buffer messages. When a peer is no longer a primary of any tracked set, its buffered messages
//! are evicted unless buffered by any other primary peer. A peer that only leaves the latest set
//! keeps its messages through the overlap window.

mod config;
pub use config::Config;
mod engine;
pub use engine::Engine;
mod ingress;
pub use ingress::Mailbox;
pub(crate) use ingress::Message;
mod metrics;

#[cfg(test)]
pub mod mocks;

#[cfg(test)]
mod tests {
    use super::{mocks::TestMessage, *};
    use crate::Broadcaster;
    use commonware_actor::{
        Feedback,
        mailbox::{Overflow, Policy},
    };
    use commonware_codec::{
        Buf, Encode as _, EncodeSize, Error as CodecError, RangeCfg, Read, Write,
    };
    use commonware_cryptography::{
        Digested, Digestible, Hasher, Sha256, Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::test_traced;
    use commonware_p2p::{
        Manager as _, Receiver as _, Recipients, Sender as _, TrackedPeers,
        simulated::{Control, Link, Manager, Network, Oracle, Receiver, Sender},
    };
    use commonware_parallel::{
        Sequential, Strategy,
        mocks::{Explorer, pooled},
    };
    use commonware_runtime::{
        BufMut, Clock, Error, IoBuf, Metrics as _, Quota, Runner, Supervisor as _, deterministic,
        telemetry::metrics::count_running_tasks, utils::reschedule,
    };
    use commonware_utils::{NZU32, NZUsize, Probability, probability, sync::Mutex};
    use futures::FutureExt as _;
    use std::{
        collections::{BTreeMap, VecDeque},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        thread,
        time::Duration,
    };

    // Number of messages to cache per sender
    const CACHE_SIZE: usize = 10;

    // Enough time to receive a cached message. Cannot be instantaneous as the test runtime
    // requires some time to switch context.
    const A_JIFFY: Duration = Duration::from_millis(10);

    // Network speed for the simulated network
    const NETWORK_SPEED: Duration = Duration::from_millis(100);

    // Enough time for a message to propagate through the network
    const NETWORK_SPEED_WITH_BUFFER: Duration = Duration::from_millis(200);

    /// Default rate limit set high enough to not interfere with normal operation
    const TEST_QUOTA: Quota = Quota::per_second(NZU32!(1_024));

    type Registrations = BTreeMap<
        PublicKey,
        (
            Sender<PublicKey, deterministic::Context>,
            Receiver<PublicKey>,
        ),
    >;

    type TestManager = Manager<PublicKey, deterministic::Context>;
    type TestControl = Control<PublicKey, deterministic::Context>;
    type TestEngine = Engine<
        deterministic::Context,
        PublicKey,
        TestMessage,
        TestManager,
        TestControl,
        Sequential,
    >;

    /// Returns the engine configuration for `peer` on the simulated network behind `oracle`.
    fn config(
        peer: &PublicKey,
        oracle: &Oracle<PublicKey, deterministic::Context>,
    ) -> Config<PublicKey, RangeCfg<usize>, TestManager, TestControl, Sequential> {
        Config {
            name: peer.clone(),
            mailbox_size: NZUsize!(1024),
            deque_size: CACHE_SIZE,
            priority: false,
            codec_config: RangeCfg::from(..),
            peer_provider: oracle.manager(),
            blocker: oracle.control(peer.clone()),
            strategy: Sequential,
        }
    }

    fn digest_config<T: Strategy>(
        peer: &PublicKey,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        probe: Arc<DigestProbe>,
        strategy: T,
    ) -> Config<PublicKey, Arc<DigestProbe>, TestManager, TestControl, T> {
        Config {
            name: peer.clone(),
            mailbox_size: NZUsize!(16),
            deque_size: 1,
            priority: false,
            codec_config: probe,
            peer_provider: oracle.manager(),
            blocker: oracle.control(peer.clone()),
            strategy,
        }
    }

    /// Message that counts how often its digest is computed.
    #[derive(Clone)]
    struct CountingMessage {
        value: u64,
        calls: Arc<AtomicUsize>,
    }

    impl Digestible for CountingMessage {
        type Digest = <Sha256 as Hasher>::Digest;

        fn digest(&self) -> Self::Digest {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Sha256::hash(&[&self.value.to_be_bytes()])
        }
    }

    #[derive(Debug, Default)]
    struct DigestProbe {
        direct: AtomicUsize,
        across: AtomicUsize,
        /// When armed, hold the next digest on a worker until the engine has served a read.
        gate: Mutex<Option<(thread::ThreadId, mpsc::Receiver<()>)>>,
    }

    #[derive(Clone, Debug)]
    struct StrategyCountingMessage {
        payload: u64,
        probe: Arc<DigestProbe>,
    }

    impl Digestible for StrategyCountingMessage {
        type Digest = <Sha256 as Hasher>::Digest;

        fn digest(&self) -> Self::Digest {
            self.probe.direct.fetch_add(1, Ordering::Relaxed);
            Sha256::hash(&[&self.payload.to_be_bytes()])
        }

        fn digest_across(&self, _strategy: &impl Strategy) -> Self::Digest {
            // Take the gate before signaling entry so the next digest can run independently.
            let gate = self.probe.gate.lock().take();
            self.probe.across.fetch_add(1, Ordering::Relaxed);
            if let Some((engine, release)) = gate {
                assert_ne!(
                    thread::current().id(),
                    engine,
                    "digest ran on the engine thread"
                );
                release.recv().expect("digest gate dropped");
            }
            Sha256::hash(&[&self.payload.to_be_bytes()])
        }
    }

    impl Write for StrategyCountingMessage {
        fn write(&self, buf: &mut impl BufMut) {
            self.payload.write(buf);
        }
    }

    impl EncodeSize for StrategyCountingMessage {
        fn encode_size(&self) -> usize {
            self.payload.encode_size()
        }
    }

    impl Read for StrategyCountingMessage {
        type Cfg = Arc<DigestProbe>;

        fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
            Ok(Self {
                payload: u64::read_cfg(buf, &())?,
                probe: cfg.clone(),
            })
        }
    }

    async fn initialize_simulation(
        context: deterministic::Context,
        num_peers: usize,
        success_rate: Probability,
    ) -> (
        Vec<PublicKey>,
        Registrations,
        Oracle<PublicKey, deterministic::Context>,
    ) {
        let (network, oracle) = Network::<deterministic::Context, PublicKey>::new(
            context,
            commonware_p2p::simulated::Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(num_peers),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();

        let mut schemes = (0..num_peers)
            .map(|i| PrivateKey::from_seed(i as u64))
            .collect::<Vec<_>>();
        schemes.sort_by_key(|s| s.public_key());
        let peers: Vec<PublicKey> = schemes.iter().map(|c| c.public_key()).collect();

        let mut registrations: Registrations = BTreeMap::new();
        for peer in peers.iter() {
            let (sender, receiver) = oracle
                .control(peer.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            registrations.insert(peer.clone(), (sender, receiver));
        }

        // Add links between all peers
        let link = Link {
            latency: NETWORK_SPEED,
            jitter: Duration::ZERO,
            success_rate,
        };
        for p1 in peers.iter() {
            for p2 in peers.iter() {
                if p2 == p1 {
                    continue;
                }
                oracle
                    .add_link(p1.clone(), p2.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }

        // Track all peers so the simulated network allows message delivery.
        let all_peers = commonware_utils::ordered::Set::from_iter_dedup(peers.clone());
        oracle.manager().track(0, all_peers);

        (peers, registrations, oracle)
    }

    #[test]
    fn policy_handles_closed_responders() {
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        let pending_subscribe = TestMessage::shared(b"pending_subscribe");
        let pending_get = TestMessage::shared(b"pending_get");
        let open_subscribe = TestMessage::shared(b"open_subscribe");
        let open_get = TestMessage::shared(b"open_get");
        let current_get = TestMessage::shared(b"current_get");

        let (closed_responder, closed_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Subscribe {
                digest: pending_subscribe.digest(),
                responder: closed_responder,
            },
        );
        drop(closed_receiver);

        let (open_responder, _open_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Subscribe {
                digest: open_subscribe.digest(),
                responder: open_responder,
            },
        );

        let (closed_responder, closed_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: pending_get.digest(),
                responder: closed_responder,
            },
        );
        drop(closed_receiver);

        let (open_responder, _open_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: open_get.digest(),
                responder: open_responder,
            },
        );

        let (current_responder, current_receiver) = commonware_utils::channel::oneshot::channel();
        drop(current_receiver);
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: current_get.digest(),
                responder: current_responder,
            },
        );

        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            None
        });

        assert_eq!(drained.len(), 2);
        assert!(drained.iter().any(|message| matches!(
            message,
            Message::Subscribe { digest, responder }
                if *digest == open_subscribe.digest() && !responder.is_closed()
        )));
        assert!(drained.iter().any(|message| matches!(
            message,
            Message::Get { digest, responder }
                if *digest == open_get.digest() && !responder.is_closed()
        )));
    }

    #[test]
    fn policy_coalesces_duplicate_broadcasts_and_merges_recipients() {
        // Use one digest across broadcasts with different recipients.
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        let message = TestMessage::shared(b"duplicate broadcast");
        let message = Digested::precomputed(message.clone(), message.digest());
        let first = PrivateKey::from_seed(1).public_key();
        let second = PrivateKey::from_seed(2).public_key();

        // Queue duplicates for the first peer, then add the second peer to the same broadcast.
        for _ in 0..1_000 {
            <Message<PublicKey, TestMessage> as Policy>::handle(
                &mut overflow,
                Message::Broadcast {
                    recipients: Recipients::One(first.clone()),
                    message: message.clone(),
                },
            );
        }
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Broadcast {
                recipients: Recipients::Some(vec![second.clone()]),
                message: message.clone(),
            },
        );

        // Draining must yield one broadcast with each recipient exactly once.
        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            None
        });
        assert_eq!(drained.len(), 1);
        let Message::Broadcast { recipients, .. } = drained.pop_front().unwrap() else {
            panic!("coalesced entry must be a broadcast");
        };
        let Recipients::Some(recipients) = recipients else {
            panic!("distinct recipients must merge into Recipients::Some");
        };
        assert_eq!(recipients, vec![first, second]);

        // Queue repeated broadcasts addressed to all peers.
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        for _ in 0..1_000 {
            <Message<PublicKey, TestMessage> as Policy>::handle(
                &mut overflow,
                Message::Broadcast {
                    recipients: Recipients::All,
                    message: message.clone(),
                },
            );
        }

        // Coalescing must yield one broadcast addressed to all peers.
        let mut count = 0;
        overflow.drain(|message| {
            count += usize::from(matches!(
                message,
                Message::Broadcast {
                    recipients: Recipients::All,
                    ..
                }
            ));
            None
        });
        assert_eq!(count, 1);
    }

    #[test]
    fn policy_coalesces_at_first_broadcast_position() {
        // Queue a broadcast, an unrelated get, then a duplicate of the broadcast.
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        let message = TestMessage::shared(b"first position");
        let message = Digested::precomputed(message.clone(), message.digest());
        let other = TestMessage::shared(b"unrelated get");
        let first = PrivateKey::from_seed(1).public_key();
        let second = PrivateKey::from_seed(2).public_key();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Broadcast {
                recipients: Recipients::One(first.clone()),
                message: message.clone(),
            },
        );
        let (responder, _receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: other.digest(),
                responder,
            },
        );
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Broadcast {
                recipients: Recipients::One(second.clone()),
                message,
            },
        );

        // Draining must yield the merged broadcast before the get.
        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            None
        });
        assert_eq!(drained.len(), 2);
        let Some(Message::Broadcast { recipients, .. }) = drained.pop_front() else {
            panic!("coalesced broadcast must keep the first broadcast's position");
        };
        let Recipients::Some(recipients) = recipients else {
            panic!("distinct recipients must merge into Recipients::Some");
        };
        assert_eq!(recipients, vec![first, second]);
        assert!(matches!(drained.pop_front(), Some(Message::Get { .. })));
    }

    #[test]
    fn policy_reuses_carried_digests_of_overflow_broadcasts() {
        /// Number of distinct broadcasts that the overflow queue must retain.
        const MESSAGES: usize = 1_000;

        // Track digest calls across overflow insertion and draining.
        let calls = Arc::new(AtomicUsize::new(0));
        let mut overflow = <Message<PublicKey, CountingMessage> as Policy>::Overflow::default();
        let recipient = PrivateKey::from_seed(1).public_key();

        // Supply digests directly so fixture construction does not increment the counter.
        for value in 0..MESSAGES as u64 {
            let message = CountingMessage {
                value,
                calls: Arc::clone(&calls),
            };
            let digest = Sha256::hash(&[&value.to_be_bytes()]);
            <Message<PublicKey, CountingMessage> as Policy>::handle(
                &mut overflow,
                Message::Broadcast {
                    recipients: Recipients::One(recipient.clone()),
                    message: Digested::precomputed(message, digest),
                },
            );
        }

        // All broadcasts must drain without recomputing a message digest.
        let mut drained = 0;
        overflow.drain(|_| {
            drained += 1;
            None
        });
        assert_eq!(drained, MESSAGES);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn rejected_broadcast_remains_indexed_for_coalescing() {
        // Start with one pending broadcast addressed to the first peer.
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        let message = TestMessage::shared(b"rejected broadcast");
        let message = Digested::precomputed(message.clone(), message.digest());
        let first = PrivateKey::from_seed(1).public_key();
        let second = PrivateKey::from_seed(2).public_key();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Broadcast {
                recipients: Recipients::One(first.clone()),
                message: message.clone(),
            },
        );

        // Simulate a full mailbox, then extend the rejected broadcast's recipients.
        overflow.drain(Some);
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Broadcast {
                recipients: Recipients::One(second.clone()),
                message,
            },
        );

        // Accepting the drain must yield one broadcast addressed to both peers.
        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            None
        });
        assert_eq!(drained.len(), 1);
        let Some(Message::Broadcast { recipients, .. }) = drained.pop_front() else {
            panic!("coalesced broadcast must be retained");
        };
        let Recipients::Some(recipients) = recipients else {
            panic!("distinct recipients must merge into Recipients::Some");
        };
        assert_eq!(recipients, vec![first, second]);
    }

    #[test]
    fn policy_drain_continues_until_rejected_message() {
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        let first = TestMessage::shared(b"first");
        let second = TestMessage::shared(b"second");
        let third = TestMessage::shared(b"third");

        let (closed_responder, closed_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Subscribe {
                digest: TestMessage::shared(b"closed").digest(),
                responder: closed_responder,
            },
        );
        drop(closed_receiver);

        let (first_responder, _first_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: first.digest(),
                responder: first_responder,
            },
        );
        let (second_responder, _second_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: second.digest(),
                responder: second_responder,
            },
        );
        let (third_responder, _third_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: third.digest(),
                responder: third_responder,
            },
        );

        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            if drained.len() == 3 {
                drained.pop_back()
            } else {
                None
            }
        });

        assert_eq!(drained.len(), 2);
        assert!(matches!(
            &drained[0],
            Message::Get { digest, responder }
                if *digest == first.digest() && !responder.is_closed()
        ));
        assert!(matches!(
            &drained[1],
            Message::Get { digest, responder }
                if *digest == second.digest() && !responder.is_closed()
        ));

        overflow.drain(|message| {
            drained.push_back(message);
            None
        });
        assert_eq!(drained.len(), 3);
        assert!(matches!(
            &drained[2],
            Message::Get { digest, responder }
                if *digest == third.digest() && !responder.is_closed()
        ));
    }

    #[test]
    fn policy_drain_stops_after_returned_message_closes() {
        let mut overflow = <Message<PublicKey, TestMessage> as Policy>::Overflow::default();
        let first = TestMessage::shared(b"first");
        let second = TestMessage::shared(b"second");

        let (first_responder, first_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: first.digest(),
                responder: first_responder,
            },
        );
        let (second_responder, _second_receiver) = commonware_utils::channel::oneshot::channel();
        <Message<PublicKey, TestMessage> as Policy>::handle(
            &mut overflow,
            Message::Get {
                digest: second.digest(),
                responder: second_responder,
            },
        );

        let mut first_receiver = Some(first_receiver);
        let mut attempts = 0;
        overflow.drain(|message| {
            attempts += 1;
            drop(first_receiver.take());
            Some(message)
        });
        assert_eq!(attempts, 1);

        let mut drained = VecDeque::new();
        overflow.drain(|message| {
            drained.push_back(message);
            None
        });
        assert_eq!(drained.len(), 1);
        assert!(matches!(
            &drained[0],
            Message::Get { digest, responder }
                if *digest == second.digest() && !responder.is_closed()
        ));
    }

    async fn spawn_peer_engines(
        context: deterministic::Context,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        registrations: &mut Registrations,
    ) -> BTreeMap<PublicKey, Mailbox<PublicKey, TestMessage>> {
        // Start each peer and retain its mailbox for test traffic.
        let mut mailboxes = BTreeMap::new();
        while let Some((peer, network)) = registrations.pop_first() {
            let context = context.child("peer").with_attribute("public_key", &peer);
            let (engine, engine_mailbox) = TestEngine::new(context, config(&peer, oracle));
            mailboxes.insert(peer, engine_mailbox);
            engine.start(network);
        }

        // Let each engine run until it applies the peer set from `initialize_simulation` so
        // `primary_peers` is populated before any broadcast.
        context.sleep(A_JIFFY).await;
        mailboxes
    }

    #[test_traced]
    fn test_broadcast() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 4, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Send a single broadcast message from the first peer
            let message = TestMessage::shared(b"hello world test message");
            let first_mailbox = mailboxes.get(peers.first().unwrap()).unwrap().clone();
            assert!(
                first_mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(message.clone(), message.digest())
                    )
                    .accepted()
            );

            // Allow time for propagation
            context.sleep(Duration::from_secs(1)).await;

            // Check that all peers received the message
            for peer in peers.iter() {
                let mailbox = mailboxes.get(peer).unwrap().clone();
                let digest = message.digest();
                let receiver = mailbox.subscribe(digest);
                let received_message = receiver.await.ok();
                assert_eq!(received_message.unwrap().inner(), &message);
            }

            // Send another message
            let message = TestMessage::shared(b"hello world again");
            assert!(
                first_mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(message.clone(), message.digest())
                    )
                    .accepted()
            );

            // Allow time for propagation
            context.sleep(Duration::from_secs(1)).await;

            // Check that all peers received the new message
            let mut found = 0;
            for peer in peers.iter() {
                let mailbox = mailboxes.get(peer).unwrap().clone();
                let digest = message.digest();
                let receiver = mailbox.get(digest).await;
                if let Some(receiver) = receiver {
                    assert_eq!(receiver.inner(), &message);
                    found += 1;
                }
            }
            assert!(found > 0, "No peers received the message");
        });
    }

    #[test_traced]
    fn test_self_retrieval() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            // Initialize simulation with 1 peer
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 1, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Set up mailbox for Peer A
            let mailbox_a = mailboxes.get(&peers[0]).unwrap().clone();

            // Create a test message
            let m1 = TestMessage::shared(b"hello world");
            let digest_m1 = m1.digest();

            // Attempt immediate retrieval before broadcasting
            let receiver_before = mailbox_a.get(digest_m1).await;
            assert!(receiver_before.is_none());

            // Attempt retrieval before broadcasting
            let receiver_before = mailbox_a.subscribe(digest_m1);

            // Broadcast the message
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(m1.clone(), m1.digest())
                    )
                    .accepted()
            );

            // Wait for the pre-broadcast retrieval to complete
            let msg_before = receiver_before
                .await
                .expect("Pre-broadcast retrieval failed");
            assert_eq!(msg_before.inner(), &m1);

            // Attempt immediate retrieval after broadcasting
            let receiver_after = mailbox_a.get(digest_m1).await;
            assert_eq!(receiver_after.as_ref().map(Digested::inner), Some(&m1));

            // Perform a second retrieval after the broadcast
            let receiver_after = mailbox_a.subscribe(digest_m1);

            // Measure the time taken for the second retrieval
            let start = context.current();
            let msg_after = receiver_after
                .await
                .expect("Post-broadcast retrieval failed");
            let duration = context.current().duration_since(start).unwrap();

            // Verify the second retrieval matches the original message
            assert_eq!(msg_after.inner(), &m1);

            // Verify the second retrieval was instant (less than 10ms)
            assert!(duration < A_JIFFY, "get not instant");
        });
    }

    #[test_traced]
    fn test_shared_broadcast_reuses_message() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 1, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;
            let mailbox = mailboxes.get(&peers[0]).unwrap();

            let message = Arc::new(TestMessage::shared(b"shared broadcast"));
            let digest = message.digest();
            assert!(
                mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(Arc::clone(&message), digest),
                    )
                    .accepted()
            );

            let cached = mailbox.get(digest).await.expect("message should be cached");
            assert!(Arc::ptr_eq(&message, &cached.inner_shared()));
        });
    }

    #[test_traced]
    fn test_packet_loss() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 10, probability!(0.1)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Create a message and grab an arbitrary mailbox
            let message = TestMessage::shared(b"hello world test message");
            let first_mailbox = mailboxes.get(peers.first().unwrap()).unwrap().clone();

            // Retry until all peers receive the message (or timeout)
            let digest = message.digest();
            for i in 0..100 {
                // Broadcast the message
                assert!(
                    first_mailbox
                        .broadcast(
                            Recipients::All,
                            Digested::precomputed(message.clone(), message.digest())
                        )
                        .accepted()
                );
                context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

                // Check if all peers received the message
                let mut all_received = true;
                for peer in peers.iter() {
                    let mailbox = mailboxes.get(peer).unwrap().clone();
                    let receiver = mailbox.subscribe(digest);
                    let has = match context.timeout(A_JIFFY, receiver).await {
                        Ok(r) => r.is_ok(),
                        Err(Error::Timeout) => false,
                        Err(e) => panic!("unexpected error: {e:?}"),
                    };
                    all_received &= has;
                }
                // If all received, we're done
                if all_received {
                    assert!(i > 0, "Message received on first try");
                    return;
                }
            }
            panic!("Not all peers received the message after retries");
        });
    }

    #[test_traced]
    fn test_get_cached() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Broadcast a message
            let message = TestMessage::shared(b"cached message");
            let first_mailbox = mailboxes.get(peers.first().unwrap()).unwrap().clone();
            assert!(
                first_mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(message.clone(), message.digest())
                    )
                    .accepted()
            );

            // Wait for propagation
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Get from cache (should be instant)
            let digest = message.digest();
            let mailbox = mailboxes.get(peers.last().unwrap()).unwrap().clone();
            let receiver = mailbox.subscribe(digest);
            let start = context.current();
            let received = receiver.await.expect("failed to get cached message");
            let duration = context.current().duration_since(start).unwrap();
            assert_eq!(received.inner(), &message);
            assert!(duration < A_JIFFY, "get not instant",);
        });
    }

    #[test_traced]
    fn test_get_nonexistent() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Request nonexistent message from two nodes
            let message = TestMessage::shared(b"future message");
            let digest = message.digest();
            let mailbox1 = mailboxes.get(&peers[0]).unwrap().clone();
            let mailbox2 = mailboxes.get(&peers[1]).unwrap().clone();
            let receiver = mailbox1.subscribe(digest);

            // Create two other requests which are dropped
            let dummy1 = mailbox1.subscribe(digest);
            let dummy2 = mailbox2.subscribe(digest);
            drop(dummy1);
            drop(dummy2);

            // Broadcast the message
            assert!(
                mailbox1
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(message.clone(), message.digest())
                    )
                    .accepted()
            );

            // Wait for propagation
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Check receiver1 gets the message, receiver2 was dropped
            let received = receiver.await.expect("receiver1 should get message");
            assert_eq!(received.inner(), &message);
        });
    }

    #[test_traced]
    fn test_cache_eviction_single_peer() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Broadcast messages exceeding cache size
            let mailbox = mailboxes.get(&peers[0]).unwrap().clone();
            let mut messages = vec![];
            for i in 0..CACHE_SIZE + 1 {
                messages.push(TestMessage::shared(format!("message {i}").as_bytes()));
            }
            for message in messages.iter() {
                assert!(
                    mailbox
                        .broadcast(
                            Recipients::All,
                            Digested::precomputed(message.clone(), message.digest())
                        )
                        .accepted()
                );
            }

            // Wait for propagation
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Check all other messages exist
            let peer_mailbox = mailboxes.get(&peers[1]).unwrap().clone();
            for msg in messages.iter().skip(1) {
                let result = peer_mailbox.subscribe(msg.digest()).await.unwrap();
                assert_eq!(result.inner(), msg);
            }

            // Check first message times out
            let receiver = peer_mailbox.subscribe(messages[0].digest());
            match context.timeout(A_JIFFY, receiver).await {
                Ok(_) => panic!("receiver should have failed"),
                Err(Error::Timeout) => {} // Expected timeout
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        });
    }

    #[test_traced]
    fn test_cache_eviction_multi_peer() {
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        runner.start(|context| async move {
            // Initialize simulation with 3 peers
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 3, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            // Assign mailboxes for peers A, B, C
            let mailbox_a = mailboxes.get(&peers[0]).unwrap().clone();
            let mailbox_b = mailboxes.get(&peers[1]).unwrap().clone();
            let mailbox_c = mailboxes.get(&peers[2]).unwrap().clone();

            // Create and broadcast message M1 from A
            let m1 = TestMessage::shared(b"message M1");
            let digest_m1 = m1.digest();
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(m1.clone(), m1.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Broadcast M1 from C
            assert!(
                mailbox_c
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(m1.clone(), m1.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // M1 is now in A's and C's deques in B's engine

            // Peer A broadcasts 10 new messages to evict M1 from A's deque
            let mut new_messages_a = Vec::with_capacity(CACHE_SIZE);
            for i in 0..CACHE_SIZE {
                new_messages_a.push(TestMessage::shared(format!("A{i}").as_bytes()));
            }
            for msg in &new_messages_a {
                assert!(
                    mailbox_a
                        .broadcast(
                            Recipients::All,
                            Digested::precomputed(msg.clone(), msg.digest())
                        )
                        .accepted()
                );
            }
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Verify B can still get M1 (in C's deque)
            let receiver = mailbox_b.subscribe(digest_m1);
            let received = receiver.await.expect("M1 should be retrievable");
            assert_eq!(received.inner(), &m1);

            // Peer C broadcasts 10 new messages to evict M1 from C's deque
            let mut new_messages_c = Vec::with_capacity(CACHE_SIZE);
            for i in 0..CACHE_SIZE {
                new_messages_c.push(TestMessage::shared(format!("C{i}").as_bytes()));
            }
            for msg in &new_messages_c {
                assert!(
                    mailbox_c
                        .broadcast(
                            Recipients::All,
                            Digested::precomputed(msg.clone(), msg.digest())
                        )
                        .accepted()
                );
            }
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Verify B cannot get M1 (evicted from all deques)
            let receiver = mailbox_b.subscribe(digest_m1);
            match context.timeout(A_JIFFY, receiver).await {
                Ok(_) => panic!("M1 should not be retrievable"),
                Err(Error::Timeout) => {} // Expected timeout
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        });
    }

    #[test_traced]
    fn test_selective_recipients() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 4, probability!(1.0)).await;

            let sender_pk = peers[0].clone();
            let target_peer = peers[1].clone();
            let non_target_peer = peers[2].clone();

            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;
            let sender_mb = mailboxes.get(&sender_pk).unwrap().clone();

            let msg = TestMessage::shared(b"selective-broadcast");
            assert!(
                sender_mb
                    .broadcast(
                        Recipients::One(target_peer.clone()),
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted()
            );

            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Only target peer should retrieve the message.
            let got_target = mailboxes
                .get(&target_peer)
                .unwrap()
                .clone()
                .get(msg.digest())
                .await;
            assert_eq!(got_target.as_ref().map(Digested::inner), Some(&msg));

            // Non-target peer should not retrieve the message.
            let got_other = mailboxes
                .get(&non_target_peer)
                .unwrap()
                .clone()
                .get(msg.digest())
                .await;
            assert!(got_other.is_none());
        });
    }

    #[test_traced]
    fn test_overflow_coalesces_duplicate_broadcasts() {
        /// Number of queued broadcasts of the same message to the first recipient.
        const DUPLICATES: usize = 16;

        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        runner.start(|context| async move {
            // Keep raw receivers for both recipients to count the copies they get.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 3, probability!(1.0)).await;
            let sender = peers[0].clone();
            let first = peers[1].clone();
            let second = peers[2].clone();
            let network = registrations.remove(&sender).unwrap();
            let (_, mut first_receiver) = registrations.remove(&first).unwrap();
            let (_, mut second_receiver) = registrations.remove(&second).unwrap();

            // Give the sender a one-slot inbox and fill it before its engine starts.
            let mut sender_config = config(&sender, &oracle);
            sender_config.mailbox_size = NZUsize!(1);
            let (engine, mailbox) = TestEngine::new(context.child("sender"), sender_config);
            let message = TestMessage::shared(b"coalesced");
            let subscription = mailbox.subscribe(message.digest());

            // Queue duplicate broadcasts to the first recipient, then one to the second.
            let broadcast = Digested::precomputed(message.clone(), message.digest());
            for _ in 0..DUPLICATES {
                assert!(
                    mailbox
                        .broadcast(Recipients::One(first.clone()), broadcast.clone())
                        .accepted()
                );
            }
            assert!(
                mailbox
                    .broadcast(Recipients::One(second.clone()), broadcast)
                    .accepted()
            );

            // The coalesced broadcast must resolve the subscription and reach each recipient once.
            engine.start(network);
            let received = subscription
                .await
                .expect("subscriber must receive the queued broadcast");
            assert_eq!(received.inner(), &message);
            for receiver in [&mut first_receiver, &mut second_receiver] {
                let (from, bytes) = receiver
                    .recv()
                    .await
                    .expect("recipient must stay connected");
                assert_eq!(from, sender);
                assert_eq!(bytes, message.encode().as_ref());
            }
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;
            for receiver in [&mut first_receiver, &mut second_receiver] {
                assert!(
                    receiver.recv().now_or_never().is_none(),
                    "recipient must receive the broadcast once"
                );
            }
        });
    }

    #[test_traced]
    fn test_ref_count_across_peers() {
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        runner.start(|context| async move {
            // three peers so we can observe from a third
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 3, probability!(1.0)).await;
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

            let p0 = peers[0].clone();
            let p1 = peers[1].clone();
            let observer = peers[2].clone();

            let mb0 = mailboxes.get(&p0).unwrap().clone();
            let mb1 = mailboxes.get(&p1).unwrap().clone();
            let obs = mailboxes.get(&observer).unwrap().clone();

            // the message duplicated by p0 and p1
            let dup = TestMessage::shared(b"dup");
            let digest = dup.digest();

            // broadcast from both senders
            assert!(
                mb0.broadcast(
                    Recipients::All,
                    Digested::precomputed(dup.clone(), dup.digest())
                )
                .accepted()
            );
            assert!(
                mb1.broadcast(
                    Recipients::All,
                    Digested::precomputed(dup.clone(), dup.digest())
                )
                .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // observer must get it now
            assert_eq!(
                obs.get(digest).await.as_ref().map(Digested::inner),
                Some(&dup)
            );

            // Evict from p0's deque only
            for i in 0..CACHE_SIZE {
                let spam = TestMessage::shared(format!("p0-{i}").into_bytes());
                assert!(
                    mb0.broadcast(
                        Recipients::All,
                        Digested::precomputed(spam.clone(), spam.digest())
                    )
                    .accepted()
                );
            }
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;
            assert_eq!(
                obs.get(digest).await.as_ref().map(Digested::inner),
                Some(&dup)
            );

            // Evict from p1's deque as well
            for i in 0..CACHE_SIZE {
                let spam = TestMessage::shared(format!("p1-{i}").into_bytes());
                assert!(
                    mb1.broadcast(
                        Recipients::All,
                        Digested::precomputed(spam.clone(), spam.digest())
                    )
                    .accepted()
                );
            }
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;
            assert!(obs.get(digest).await.is_none());
        });
    }

    #[test_traced]
    fn test_deterministic_retrieval() {
        let run = |seed: u64| {
            let config = deterministic::Config::new()
                .with_seed(seed)
                .with_timeout(Some(Duration::from_secs(5)));
            let runner = deterministic::Runner::new(config);
            runner.start(|context| async move {
                let (peers, mut registrations, oracle) =
                    initialize_simulation(context.child("network"), 1, probability!(1.0)).await;
                let mailboxes =
                    spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;

                let sender1 = peers[0].clone();
                let mb1 = mailboxes.get(&sender1).unwrap().clone();

                // Three messages with distinct digests.
                let m1 = TestMessage::shared(b"content-1");
                let m2 = TestMessage::shared(b"content-2");
                let m3 = TestMessage::shared(b"content-3");
                assert!(
                    mb1.broadcast(
                        Recipients::All,
                        Digested::precomputed(m1.clone(), m1.digest())
                    )
                    .accepted()
                );
                assert!(
                    mb1.broadcast(
                        Recipients::All,
                        Digested::precomputed(m2.clone(), m2.digest())
                    )
                    .accepted()
                );
                assert!(
                    mb1.broadcast(
                        Recipients::All,
                        Digested::precomputed(m3.clone(), m3.digest())
                    )
                    .accepted()
                );

                let mut hasher = Sha256::default();
                for msg in [&m1, &m2, &m3] {
                    if let Some(value) = mb1.get(msg.digest()).await {
                        hasher.update(&value.inner().content);
                    }
                }
                hasher.finalize().1
            })
        };

        for seed in 0..10 {
            let h1 = run(seed);
            let h2 = run(seed);

            assert_eq!(h1, h2, "Messages returned in different order for {seed}");
        }
    }

    #[test_traced]
    fn test_invalid_message_blocks_peer() {
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        runner.start(|context| async move {
            // Connect an attacker, an honest sender, and a victim.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 3, probability!(1.0)).await;
            let attacker = peers[0].clone();
            let honest = peers[1].clone();
            let victim = peers[2].clone();

            // Send attacker traffic directly so malformed bytes can bypass message encoding.
            let (mut attacker_sender, _) = registrations.remove(&attacker).unwrap();
            let mailboxes =
                spawn_peer_engines(context.child("peers"), &oracle, &mut registrations).await;
            let honest_mailbox = mailboxes.get(&honest).unwrap().clone();
            let victim_mailbox = mailboxes.get(&victim).unwrap().clone();

            // Malformed bytes block the attacker at the victim.
            let sent = attacker_sender.send(
                Recipients::One(victim.clone()),
                IoBuf::from(vec![0xFF]),
                false,
            );
            assert_eq!(sent, vec![victim.clone()]);
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // A later well-formed message from the blocked attacker is never buffered.
            let from_attacker = TestMessage::shared(b"from-blocked-peer");
            let _ = attacker_sender.send(
                Recipients::One(victim.clone()),
                from_attacker.encode(),
                false,
            );

            // Valid traffic from an honest peer still flows.
            let from_honest = TestMessage::shared(b"from-honest-peer");
            assert!(
                honest_mailbox
                    .broadcast(
                        Recipients::One(victim.clone()),
                        Digested::precomputed(from_honest.clone(), from_honest.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // The victim must cache honest traffic and reject the blocked attacker's message.
            let received = victim_mailbox
                .subscribe(from_honest.digest())
                .await
                .expect("victim must receive valid traffic from honest peers");
            assert_eq!(received.inner(), &from_honest);
            assert!(
                victim_mailbox.get(from_attacker.digest()).await.is_none(),
                "messages from a blocked peer must not be buffered"
            );
        });
    }

    #[test_traced]
    fn test_dropped_waiters_for_missing_digest_are_cleaned_up() {
        let runner = deterministic::Runner::timed(Duration::from_secs(10));
        runner.start(|context| async move {
            // Use one engine so its metrics account for every subscription in the test.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 1, probability!(1.0)).await;
            let peer = peers[0].clone();
            let (sender, receiver) = registrations.remove(&peer).unwrap();
            let engine_context = context.child("waiter_cleanup");
            let (engine, mailbox) = TestEngine::new(engine_context, config(&peer, &oracle));
            engine.start((sender, receiver));

            // Leave two subscribers waiting for a digest that will never arrive.
            let missing = TestMessage::shared(b"never-arrives");
            let missing_digest = missing.digest();
            let rx1 = mailbox.subscribe(missing_digest);
            let rx2 = mailbox.subscribe(missing_digest);

            // Ensure subscriptions are processed and waiters are reflected in metrics.
            let _ = mailbox
                .get(TestMessage::shared(b"before-cleanup").digest())
                .await;
            context.sleep(A_JIFFY).await;
            let metrics_before = context.encode();
            let waiter_values_before: Vec<f64> = metrics_before
                .lines()
                .filter(|line| {
                    line.starts_with("waiters")
                        || (line.contains("_waiters")
                            && !line.starts_with("# HELP")
                            && !line.starts_with("# TYPE"))
                })
                .filter_map(|line| line.split_whitespace().last())
                .filter_map(|value| value.parse::<f64>().ok())
                .collect();
            assert!(
                !waiter_values_before.is_empty(),
                "waiters metric not found in output:\n{metrics_before}"
            );
            assert!(
                waiter_values_before.iter().any(|value| *value > 0.0),
                "expected positive waiters before cleanup, got:\n{metrics_before}"
            );

            // Cancel both subscriptions without supplying the missing message.
            drop(rx1);
            drop(rx2);

            // Trigger another mailbox event and give the run loop time to clean closed waiters.
            let _ = mailbox
                .get(TestMessage::shared(b"after-cleanup").digest())
                .await;
            context.sleep(A_JIFFY).await;

            // The waiter gauges must be zero after both subscriptions close.
            let metrics_after = context.encode();
            let waiter_values_after: Vec<f64> = metrics_after
                .lines()
                .filter(|line| {
                    line.starts_with("waiters")
                        || (line.contains("_waiters")
                            && !line.starts_with("# HELP")
                            && !line.starts_with("# TYPE"))
                })
                .filter_map(|line| line.split_whitespace().last())
                .filter_map(|value| value.parse::<f64>().ok())
                .collect();
            assert!(
                !waiter_values_after.is_empty(),
                "waiters metric not found in output:\n{metrics_after}"
            );
            assert!(
                waiter_values_after.iter().all(|value| *value == 0.0),
                "expected zero retained waiters, got:\n{metrics_after}"
            );
        });
    }

    async fn spawn_peer_engines_with_handles(
        context: deterministic::Context,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        registrations: &mut Registrations,
    ) -> (
        BTreeMap<PublicKey, Mailbox<PublicKey, TestMessage>>,
        Vec<commonware_runtime::Handle<()>>,
    ) {
        // Retain each peer's mailbox and handle so tests can send requests and stop the engine.
        let mut mailboxes = BTreeMap::new();
        let mut handles = Vec::new();
        while let Some((peer, network)) = registrations.pop_first() {
            let ctx = context.child("peer").with_attribute("public_key", &peer);
            let (engine, engine_mailbox) = TestEngine::new(ctx, config(&peer, oracle));
            mailboxes.insert(peer, engine_mailbox);
            handles.push(engine.start(network));
        }

        // Let the engines apply the initial peer set before test traffic begins.
        context.sleep(A_JIFFY).await;
        (mailboxes, handles)
    }

    #[test_traced]
    fn test_operations_after_shutdown_do_not_panic() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;
            let (mut mailboxes, handles) = spawn_peer_engines_with_handles(
                context.child("peers"),
                &oracle,
                &mut registrations,
            )
            .await;

            // Broadcast a message to verify network is functional
            let message = TestMessage::shared(b"test message");
            let mailbox = mailboxes.remove(&peers[0]).unwrap();
            assert!(
                mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(message.clone(), message.digest())
                    )
                    .accepted(),
                "broadcast should succeed before shutdown"
            );

            // Abort all engine handles
            for handle in handles {
                handle.abort();
            }
            context.sleep(Duration::from_millis(100)).await;

            // All operations should not panic after shutdown

            // Broadcast should not panic
            assert_eq!(
                mailbox.broadcast(
                    Recipients::All,
                    Digested::precomputed(message.clone(), message.digest())
                ),
                Feedback::Closed,
                "broadcast after shutdown should return Closed"
            );

            // Subscribe should not panic (returns Canceled since engine is down)
            let digest = message.digest();
            let receiver = mailbox.subscribe(digest);
            let result = receiver.await;
            assert!(
                result.is_err(),
                "subscribe after shutdown should return Canceled"
            );

            // Get should not panic
            let result = mailbox.get(digest).await;
            assert!(result.is_none(), "get after shutdown should return None");
        });
    }

    fn clean_shutdown(seed: u64) {
        let cfg = deterministic::Config::new()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(30)));
        let runner = deterministic::Runner::new(cfg);
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;

            let (mailboxes, handles) = spawn_peer_engines_with_handles(
                context.child("peers"),
                &oracle,
                &mut registrations,
            )
            .await;

            // Allow tasks to start
            context.sleep(Duration::from_millis(100)).await;

            // Count running tasks under the peers prefix
            let running_before = count_running_tasks(&context, "peers");
            assert!(
                running_before > 0,
                "at least one peer engine task should be running"
            );

            // Verify network is functional
            let message = TestMessage::shared(b"test message");
            let mailbox = mailboxes.get(&peers[0]).unwrap().clone();
            assert!(
                mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(message.clone(), message.digest())
                    )
                    .accepted(),
                "broadcast should succeed"
            );

            // Wait for propagation
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Verify message received
            let peer_mailbox = mailboxes.get(&peers[1]).unwrap().clone();
            let received = peer_mailbox.get(message.digest()).await;
            assert_eq!(received.as_ref().map(Digested::inner), Some(&message));

            // Abort all engine handles
            for handle in handles {
                handle.abort();
            }
            context.sleep(Duration::from_millis(100)).await;

            // Verify all peer engine tasks are stopped
            let running_after = count_running_tasks(&context, "peers");
            assert_eq!(
                running_after, 0,
                "all peer engine tasks should be stopped, but {running_after} still running"
            );
        });
    }

    #[test]
    fn test_clean_shutdown() {
        for seed in 0..25 {
            clean_shutdown(seed);
        }
    }

    #[test_traced]
    fn test_closed_network_receiver_stops_engine() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            // Registering the channel again closes the receiver the engine starts with.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 1, probability!(1.0)).await;
            let peer = peers[0].clone();
            let network = registrations.remove(&peer).unwrap();
            let _replacement = oracle
                .control(peer.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (engine, mailbox) = TestEngine::new(context.child("peer"), config(&peer, &oracle));

            // The engine must stop once its ingress reports the closed receiver.
            engine
                .start(network)
                .await
                .expect("engine must stop cleanly after its network receiver closes");

            // Requests after the stop must observe the closed mailbox.
            let message = TestMessage::shared(b"after-stop");
            assert_eq!(
                mailbox.broadcast(
                    Recipients::All,
                    Digested::precomputed(message.clone(), message.digest())
                ),
                Feedback::Closed
            );
            assert!(mailbox.get(message.digest()).await.is_none());
            context.sleep(A_JIFFY).await;
            assert_eq!(count_running_tasks(&context, "peer"), 0);
        });
    }

    #[test_traced]
    fn test_peer_set_update_evicts_disconnected_peer_buffers() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 3, probability!(1.0)).await;

            let peer_a = peers[0].clone();
            let peer_b = peers[1].clone();
            let peer_c = peers[2].clone();

            // Spawn peer B's engine with its own manager.
            let network_b = registrations.remove(&peer_b).unwrap();
            let (engine_b, mailbox_b) =
                TestEngine::new(context.child("peer_b"), config(&peer_b, &oracle));
            engine_b.start(network_b);

            // Spawn remaining peer engines.
            let mut mailboxes = BTreeMap::new();
            mailboxes.insert(peer_b.clone(), mailbox_b);
            for (peer, network) in registrations {
                let ctx = context.child("peer").with_attribute("public_key", &peer);
                let (engine, mailbox) = TestEngine::new(ctx, config(&peer, &oracle));
                mailboxes.insert(peer, mailbox);
                engine.start(network);
            }
            context.sleep(A_JIFFY).await;

            // Peer A broadcasts a message.
            let msg = TestMessage::shared(b"eviction-test");
            let mailbox_a = mailboxes.get(&peer_a).unwrap().clone();
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Peer B should have cached the message (received from A).
            let mailbox_b = mailboxes.get(&peer_b).unwrap().clone();
            assert_eq!(
                mailbox_b
                    .get(msg.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&msg),
                "peer B should have the message before eviction"
            );

            // Send a peer set update excluding peer A.
            let remaining = commonware_utils::ordered::Set::from_iter_dedup(vec![peer_b, peer_c]);
            oracle.manager().track(1, remaining);
            context.sleep(A_JIFFY).await;

            // Peer A's deque was evicted; the message should be gone.
            assert!(
                mailbox_b.get(msg.digest()).await.is_none(),
                "message should be evicted after peer A left the peer set"
            );
        });
    }

    #[test_traced]
    fn test_peer_set_update_keeps_peers_in_overlap_until_their_set_ages_out() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            // Use tracked_peer_sets=2 so old sets are retained in the window.
            let (network, oracle) = Network::<deterministic::Context, PublicKey>::new(
                context.child("network"),
                commonware_p2p::simulated::Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
            );
            network.start();

            let mut schemes = (0..3)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            schemes.sort_by_key(|s| s.public_key());
            let peers: Vec<PublicKey> = schemes.iter().map(|c| c.public_key()).collect();
            let peer_a = peers[0].clone();
            let peer_b = peers[1].clone();
            let peer_c = peers[2].clone();

            let mut registrations: Registrations = BTreeMap::new();
            for peer in peers.iter() {
                let (sender, receiver) = oracle
                    .control(peer.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                registrations.insert(peer.clone(), (sender, receiver));
            }
            let link = Link {
                latency: NETWORK_SPEED,
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            for p1 in peers.iter() {
                for p2 in peers.iter() {
                    if p2 != p1 {
                        oracle
                            .add_link(p1.clone(), p2.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            // Track all three peers in set 0.
            let all = commonware_utils::ordered::Set::from_iter_dedup(peers.clone());
            oracle.manager().track(0, all);

            // Spawn engines for B (with its own manager) and the rest.
            let network_b = registrations.remove(&peer_b).unwrap();
            let (engine_b, mailbox_b) =
                TestEngine::new(context.child("peer_b"), config(&peer_b, &oracle));
            engine_b.start(network_b);

            let mut mailboxes = BTreeMap::new();
            mailboxes.insert(peer_b.clone(), mailbox_b);
            for (peer, network) in registrations {
                let ctx = context.child("peer").with_attribute("public_key", &peer);
                let (engine, mailbox) = TestEngine::new(ctx, config(&peer, &oracle));
                mailboxes.insert(peer, mailbox);
                engine.start(network);
            }
            context.sleep(A_JIFFY).await;

            // Peer A broadcasts a message. B caches it.
            let msg = TestMessage::shared(b"eviction-latest-test");
            let mailbox_a = mailboxes.get(&peer_a).unwrap().clone();
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            let mailbox_b = mailboxes.get(&peer_b).unwrap().clone();
            assert_eq!(
                mailbox_b
                    .get(msg.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&msg),
                "peer B should have the message before eviction"
            );

            // Track set 1 with only [B, C]. With tracked_peer_sets=2, both sets 0 and 1 are
            // retained, so A is still in `all.primary` and keeps its deque.
            let remaining = commonware_utils::ordered::Set::from_iter_dedup(vec![
                peer_b.clone(),
                peer_c.clone(),
            ]);
            oracle.manager().track(1, remaining.clone());
            context.sleep(A_JIFFY).await;

            assert_eq!(
                mailbox_b
                    .get(msg.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&msg),
                "message should survive while peer A is still a primary of a tracked set"
            );

            // A still buffers fresh messages through the overlap window.
            let fresh = TestMessage::shared(b"overlap-latest-test");
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(fresh.clone(), fresh.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;
            assert_eq!(
                mailbox_b
                    .get(fresh.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&fresh),
                "message from a peer in the overlap window should still be cached"
            );

            // Tracking another set without A ages set 0 out of the window, so A leaves every
            // tracked set and its deque is evicted.
            oracle.manager().track(2, remaining);
            context.sleep(A_JIFFY).await;
            assert!(
                mailbox_b.get(msg.digest()).await.is_none()
                    && mailbox_b.get(fresh.digest()).await.is_none(),
                "messages should be evicted once peer A left every tracked set"
            );
        });
    }

    #[test_traced]
    fn test_initial_latest_peer_set_blocks_sender_not_in_latest_primary() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            // Use one tracked peer set so its primary membership controls cache admission.
            let (network, oracle) = Network::<deterministic::Context, PublicKey>::new(
                context.child("network"),
                commonware_p2p::simulated::Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Register three peers and connect every pair with reliable links.
            let mut schemes = (0..3)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            schemes.sort_by_key(|s| s.public_key());
            let peers: Vec<PublicKey> = schemes.iter().map(|c| c.public_key()).collect();
            let peer_a = peers[0].clone();
            let peer_b = peers[1].clone();
            let peer_c = peers[2].clone();
            let mut registrations: Registrations = BTreeMap::new();
            for peer in &peers {
                let (sender, receiver) = oracle
                    .control(peer.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                registrations.insert(peer.clone(), (sender, receiver));
            }
            let link = Link {
                latency: NETWORK_SPEED,
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            for p1 in &peers {
                for p2 in &peers {
                    if p1 != p2 {
                        oracle
                            .add_link(p1.clone(), p2.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            // Include A only as a secondary so its messages are ineligible for caching.
            let latest_primary = commonware_utils::ordered::Set::from_iter_dedup(vec![
                peer_b.clone(),
                peer_c.clone(),
            ]);
            let latest_secondary =
                commonware_utils::ordered::Set::from_iter_dedup(vec![peer_a.clone()]);
            oracle
                .manager()
                .track(0, TrackedPeers::new(latest_primary, latest_secondary));

            // Let every engine apply the initial peer set before broadcasting.
            let mut mailboxes = BTreeMap::new();
            for (peer, network) in registrations {
                let ctx = context.child("peer").with_attribute("public_key", &peer);
                let (engine, mailbox) = TestEngine::new(ctx, config(&peer, &oracle));
                mailboxes.insert(peer, mailbox);
                engine.start(network);
            }
            context.sleep(A_JIFFY).await;

            // Broadcast from the peer excluded from the initial primary set.
            let mailbox_a = mailboxes.get(&peer_a).unwrap().clone();
            let mailbox_b = mailboxes.get(&peer_b).unwrap().clone();
            let msg = TestMessage::shared(b"startup-latest-primary-only");
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted(),
                "Recipients::All is accepted locally; cache policy is separate"
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // Neither the sender nor the recipient may cache the excluded peer's message.
            assert_eq!(
                mailbox_a.get(msg.digest()).await,
                None,
                "sender not in latest.primary should not buffer, including own broadcasts"
            );
            assert!(
                mailbox_b.get(msg.digest()).await.is_none(),
                "peer B must not cache from a sender outside the initial latest.primary set"
            );
        });
    }

    /// A broadcast queued before startup is cached when the local peer is in the initial primary
    /// set. The engine applies that peer set before handling queued requests.
    #[test_traced]
    fn test_broadcast_queued_before_start_respects_initial_latest_primary() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            // Prepare a sole primary peer without starting its engine.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 1, probability!(1.0)).await;
            let peer = peers[0].clone();
            let network = registrations.remove(&peer).unwrap();
            let (engine, mailbox) = TestEngine::new(context.child("peer"), config(&peer, &oracle));

            // Queue a local broadcast before the engine can apply its initial peer set.
            let msg = TestMessage::shared(b"queued-before-start");
            assert!(
                mailbox
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted()
            );

            // Startup must apply primary membership before caching the queued broadcast.
            engine.start(network);
            assert_eq!(
                mailbox
                    .get(msg.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&msg),
                "a sender in the initial latest.primary set must cache its own broadcast"
            );
        });
    }

    #[test_traced]
    fn test_engine_starts_before_initial_peer_set_and_delivers_after_tracking() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            // Create a network with no tracked peer set.
            let (network, oracle) = Network::<deterministic::Context, PublicKey>::new(
                context.child("network"),
                commonware_p2p::simulated::Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Register two peers without assigning primary membership.
            let mut schemes = (0..2)
                .map(|i| PrivateKey::from_seed(i as u64))
                .collect::<Vec<_>>();
            schemes.sort_by_key(|s| s.public_key());
            let peers: Vec<PublicKey> = schemes.iter().map(|c| c.public_key()).collect();
            let peer_a = peers[0].clone();
            let peer_b = peers[1].clone();
            let mut registrations: Registrations = BTreeMap::new();
            for peer in &peers {
                let (sender, receiver) = oracle
                    .control(peer.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                registrations.insert(peer.clone(), (sender, receiver));
            }

            // Keep delivery reliable so cache checks reflect the current peer set.
            let link = Link {
                latency: NETWORK_SPEED,
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            for p1 in &peers {
                for p2 in &peers {
                    if p1 != p2 {
                        oracle
                            .add_link(p1.clone(), p2.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            // Start both engines before any peer set is tracked.
            let mut mailboxes = BTreeMap::new();
            for (peer, network) in registrations {
                let ctx = context.child("peer").with_attribute("public_key", &peer);
                let (engine, mailbox) = TestEngine::new(ctx, config(&peer, &oracle));
                mailboxes.insert(peer, mailbox);
                engine.start(network);
            }

            // Broadcast before either peer is eligible to populate a cache.
            let mailbox_a = mailboxes.get(&peer_a).unwrap().clone();
            let mailbox_b = mailboxes.get(&peer_b).unwrap().clone();
            let before = TestMessage::shared(b"before-tracking");
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(before.clone(), before.digest())
                    )
                    .accepted(),
                "broadcast request should be accepted before a peer set is tracked"
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // A missing primary set prevents local and remote cache admission.
            assert_eq!(
                mailbox_a.get(before.digest()).await,
                None,
                "without latest.primary, local broadcasts are not buffered"
            );
            assert!(
                mailbox_b.get(before.digest()).await.is_none(),
                "without latest.primary, remote peers do not cache inbound messages"
            );

            // Make both peers primary members and let the engines observe the update.
            oracle.manager().track(
                0,
                commonware_utils::ordered::Set::from_iter_dedup(peers.clone()),
            );
            context.sleep(A_JIFFY).await;

            // Broadcast again after primary membership is available.
            let after = TestMessage::shared(b"after-tracking");
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(after.clone(), after.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // The remote peer must cache the message from a primary peer.
            assert_eq!(
                mailbox_b
                    .get(after.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&after)
            );
        });
    }

    #[test_traced]
    fn test_peer_set_update_preserves_shared_messages() {
        let runner = deterministic::Runner::timed(Duration::from_secs(5));
        runner.start(|context| async move {
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 3, probability!(1.0)).await;

            let peer_a = peers[0].clone();
            let peer_b = peers[1].clone();
            let peer_c = peers[2].clone();

            // Spawn peer B with its own manager.
            let network_b = registrations.remove(&peer_b).unwrap();
            let (engine_b, mailbox_b) =
                TestEngine::new(context.child("peer_b"), config(&peer_b, &oracle));
            engine_b.start(network_b);

            // Spawn remaining peer engines.
            let mut mailboxes = BTreeMap::new();
            mailboxes.insert(peer_b.clone(), mailbox_b);
            for (peer, network) in registrations {
                let ctx = context.child("peer").with_attribute("public_key", &peer);
                let (engine, mailbox) = TestEngine::new(ctx, config(&peer, &oracle));
                mailboxes.insert(peer, mailbox);
                engine.start(network);
            }
            context.sleep(A_JIFFY).await;

            // Both A and C broadcast the same message.
            let msg = TestMessage::shared(b"shared-msg");
            let mailbox_a = mailboxes.get(&peer_a).unwrap().clone();
            let mailbox_c = mailboxes.get(&peer_c).unwrap().clone();
            assert!(
                mailbox_a
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;
            assert!(
                mailbox_c
                    .broadcast(
                        Recipients::All,
                        Digested::precomputed(msg.clone(), msg.digest())
                    )
                    .accepted()
            );
            context.sleep(NETWORK_SPEED_WITH_BUFFER).await;

            // B has the message in both A's and C's deques (ref count = 2).
            let mailbox_b = mailboxes.get(&peer_b).unwrap().clone();
            assert_eq!(
                mailbox_b
                    .get(msg.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&msg)
            );

            // Evict peer A only; C is still in the latest primary set.
            let remaining = commonware_utils::ordered::Set::from_iter_dedup(vec![peer_b, peer_c]);
            oracle.manager().track(1, remaining);
            context.sleep(A_JIFFY).await;

            // Message should still be available (C's deque still holds it).
            assert_eq!(
                mailbox_b
                    .get(msg.digest())
                    .await
                    .as_ref()
                    .map(Digested::inner),
                Some(&msg),
                "message should survive when another peer in the primary set still references it"
            );
        });
    }

    #[test_traced]
    fn test_network_receive_uses_digest_across_and_skips_trailing_bytes() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|context| async move {
            // Count both digest methods on the receiving peer.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;
            let sender = peers[0].clone();
            let receiver = peers[1].clone();
            let probe = Arc::new(DigestProbe::default());
            let cfg = digest_config(&receiver, &oracle, probe.clone(), Sequential);
            let (engine, mailbox) = Engine::<_, _, StrategyCountingMessage, _, _, _>::new(
                context.child("receiver"),
                cfg,
            );
            engine.start(registrations.remove(&receiver).unwrap());
            let (mut raw_sender, _raw_receiver) = registrations.remove(&sender).unwrap();

            // A complete frame uses the strategy-aware digest.
            let valid = 77u64.encode();
            let expected_digest = Sha256::hash(&[&77u64.to_be_bytes()]);
            let waiting = mailbox.subscribe(expected_digest);
            let sent =
                raw_sender.send(Recipients::One(receiver.clone()), IoBuf::from(valid), false);
            assert_eq!(sent, vec![receiver.clone()]);
            assert_eq!(waiting.await.unwrap().inner().payload, 77);
            assert_eq!(
                mailbox
                    .get(expected_digest)
                    .await
                    .map(|d| d.inner().payload),
                Some(77)
            );
            assert_eq!(probe.across.load(Ordering::Relaxed), 1);
            assert_eq!(probe.direct.load(Ordering::Relaxed), 0);

            // The peer block confirms that the receiver rejected the trailing byte.
            let mut trailing = 88u64.encode().to_vec();
            trailing.push(0xAA);
            let sent = raw_sender.send(
                Recipients::One(receiver.clone()),
                IoBuf::from(trailing),
                false,
            );
            assert_eq!(sent, vec![receiver.clone()]);
            let blocked = (receiver, sender);
            while !oracle.blocked().await.unwrap().contains(&blocked) {
                reschedule().await;
            }
            assert_eq!(probe.across.load(Ordering::Relaxed), 1);
            assert_eq!(probe.direct.load(Ordering::Relaxed), 0);
        });
    }

    #[test_traced]
    fn test_mailbox_serves_reads_while_digest_is_pending() {
        let runner = deterministic::Runner::timed(Duration::from_secs(30));
        runner.start(|context| async move {
            // Give the second message a worker while the first digest is held.
            let (peers, mut registrations, oracle) =
                initialize_simulation(context.child("network"), 2, probability!(1.0)).await;
            let sender = &peers[0];
            let receiver = &peers[1];
            let (release, gate) = mpsc::channel();
            let probe = Arc::new(DigestProbe {
                gate: Mutex::new(Some((thread::current().id(), gate))),
                ..Default::default()
            });
            let strategy = Explorer::parallel(&pooled(NZUsize!(2), NZUsize!(2)));
            let cfg = digest_config(receiver, &oracle, probe.clone(), strategy);
            let (engine, mailbox) = Engine::<_, _, StrategyCountingMessage, _, _, _>::new(
                context.child("receiver"),
                cfg,
            );
            engine.start(registrations.remove(receiver).unwrap());
            let (mut raw_sender, _raw_receiver) = registrations.remove(sender).unwrap();

            // Keep the simulated executor runnable while a pool worker finishes the digest.
            let read = async |digest| {
                loop {
                    if let Some(message) = mailbox.get(digest).await {
                        break message.inner().payload;
                    }
                    reschedule().await;
                }
            };
            let mut send = |payload: u64| {
                let sent =
                    raw_sender.send(Recipients::One(receiver.clone()), payload.encode(), false);
                assert_eq!(sent, vec![receiver.clone()]);
                Sha256::hash(&[&payload.to_be_bytes()])
            };

            // The first message has decoded, but its digest cannot finish yet.
            let first = send(1);
            while probe.across.load(Ordering::Relaxed) == 0 {
                reschedule().await;
            }
            let mut waiting = mailbox.subscribe(first);

            // The engine must cache and serve the second message before we release the first.
            let second = send(2);
            assert_eq!(read(second).await, 2);
            assert!((&mut waiting).now_or_never().is_none());

            // The last completed digest takes the sender's only cache slot.
            release.send(()).unwrap();
            assert_eq!(read(first).await, 1);
            assert_eq!(waiting.await.unwrap().inner().payload, 1);
            assert!(mailbox.get(second).await.is_none());
        });
    }
}
