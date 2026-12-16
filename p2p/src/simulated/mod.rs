//! Test peer membership, blocking and channel routing over simulated links.
//!
//! [commonware_runtime::network::simulated::delivery] models latency, loss, priority and bandwidth.
//! The network uses the caller's clock and random source and needs no socket implementation.
//! With [commonware_runtime::deterministic], the same seed reproduces the delivery sequence.
//!
//! ```text
//! send -> membership and block checks -> runtime links -> peer channel
//! ```
//!
//! # Peer Sets
//!
//! Two peers exchange messages only while each tracks the other, as on an authenticated network.
//! When either stops tracking the other, their connection ends and the messages still to arrive
//! over their links are discarded.
//! Each peer tracks the names in its own peer sets.
//!
//! ```text
//!          Oracle::manager()
//!                  |
//!                  | track
//!                  v
//!     +------------------------+
//!     | network-wide peer sets |
//!     +------------------------+
//!         |        |        |
//!         v        v        v
//!     +------+ +------+ +------+
//!     | A's  | | B's  | | C's  |
//!     | sets | | sets | | sets |
//!     +------+ +------+ +------+
//!                  ^
//!                  | track
//!                  |
//!       Control::manager() for B
//! ```
//!
//! A set tracked through [Oracle::manager] or [Oracle::socket_manager] is network-wide. It reaches
//! every peer, including peers created later. A set tracked through [Control::manager] or
//! [Control::socket_manager] reaches that peer alone, so peers can advance through peer sets at
//! different times. A peer ignores a set whose id is not newer than every set it tracks, so a peer
//! that has moved ahead on its own skips the network-wide sets it has passed.
//! [Control::reset_peer_sets] empties a peer's sets, as a restart does.
//!
//! # Links
//!
//! A [Link] connects one ordered pair of peers. [Oracle::update_link] changes settings for
//! subsequent sends. [Oracle::remove_link] cuts the link and discards traffic due after the
//! cut. Adding it again starts with an empty queue. A block with [Config::disconnect_on_block]
//! cuts both directions and keeps their settings.
//!
//! One message transmits at a time on each link. Priority applies only to messages waiting
//! for that link. [Oracle::limit_backlog] caps each waiting queue separately. The message
//! being sent occupies neither queue.
//!
//! [Oracle::limit_bandwidth] sets each peer's sending and receiving rates. The runtime
//! shares these rates fairly across active links. A lost message uses sender bandwidth
//! alone. Propagation starts after transmission and preserves order even with jitter.
//!
//! ```text
//!                 transmit             propagate
//! 10 KB at 10 KB/s |---- 1 second ----|--- latency ---> receive
//! ```
//!
//! # Example
//!
//! ```rust
//! use commonware_p2p::simulated::{Config, Link, Network};
//! use commonware_cryptography::{ed25519, PrivateKey, Signer as _, PublicKey as _, };
//! use commonware_runtime::{deterministic, Metrics, Quota, Runner, Spawner, Supervisor};
//! use commonware_utils::{NZU32, NZUsize, probability};
//! use std::time::Duration;
//!
//! // Generate peers
//! let peers = vec![
//!     ed25519::PrivateKey::from_seed(0).public_key(),
//!     ed25519::PrivateKey::from_seed(1).public_key(),
//!     ed25519::PrivateKey::from_seed(2).public_key(),
//!     ed25519::PrivateKey::from_seed(3).public_key(),
//! ];
//!
//! // Configure network
//! let p2p_cfg = Config {
//!     max_size: 1024 * 1024, // 1MB
//!     max_peers_per_set: NZUsize!(4),
//!     disconnect_on_block: true,
//!     tracked_peer_sets: NZUsize!(3),
//! };
//!
//! // Rate limit quota (1000 messages per second per peer)
//! let quota = Quota::per_second(NZU32!(1000));
//!
//! // Start context
//! let executor = deterministic::Runner::seeded(0);
//! executor.start(|context| async move {
//!     // Initialize the network with an initial peer set (tracked at id 0).
//!     let (network, oracle) =
//!         Network::new_with_peers(context.child("network"), p2p_cfg, peers.clone())
//!             .await;
//!
//!     // Start network
//!     let network_handler = network.start();
//!
//!     let (sender1, receiver1) = oracle.control(peers[0].clone()).register(0, quota).await.unwrap();
//!     let (sender2, receiver2) = oracle.control(peers[1].clone()).register(0, quota).await.unwrap();
//!
//!     // Set bandwidth limits
//!     // peer[0]: 10KB/s egress, unlimited ingress
//!     // peer[1]: unlimited egress, 5KB/s ingress
//!     oracle.limit_bandwidth(peers[0].clone(), Some(10_000), None).await.unwrap();
//!     oracle.limit_bandwidth(peers[1].clone(), None, Some(5_000)).await.unwrap();
//!
//!     // Link 2 peers
//!     oracle.add_link(
//!         peers[0].clone(),
//!         peers[1].clone(),
//!         Link {
//!             latency: Duration::from_millis(5),
//!             jitter: Duration::from_millis(2),
//!             success_rate: probability!(0.75),
//!         },
//!     ).await.unwrap();
//!
//!     // ... Use sender and receiver ...
//!
//!     // Update link
//!     oracle.update_link(
//!         peers[0].clone(),
//!         peers[1].clone(),
//!         Link {
//!             latency: Duration::from_millis(100),
//!             jitter: Duration::from_millis(25),
//!             success_rate: probability!(0.8),
//!         },
//!     ).await.unwrap();
//!
//!     // ... Use sender and receiver ...
//!
//!     // Shutdown network
//!     network_handler.abort();
//! });
//! ```

mod ingress;
mod metrics;
mod network;

use thiserror::Error;

/// Errors that can occur when interacting with the network.
#[derive(Debug, Error)]
pub enum Error {
    #[error("network closed")]
    NetworkClosed,
    #[error("not valid to link self")]
    LinkingSelf,
    #[error("link already exists")]
    LinkExists,
    #[error("link missing")]
    LinkMissing,
}

pub use ingress::{Control, Link, Manager, Oracle, SocketManager};
pub use network::{
    Config, MAX_SIZE, Network, Receiver, Sender, SplitForwarder, SplitOrigin, SplitRouter,
    SplitSender, SplitTarget, UnlimitedSender,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Address, AddressableManager, Blocker as _, Ingress, Manager, Provider, Receiver,
        Recipients, Sender, TrackedPeers,
    };
    use commonware_cryptography::{
        Signer as _,
        ed25519::{self, PrivateKey, PublicKey},
    };
    use commonware_macros::{select, test_group};
    use commonware_runtime::{
        Clock, IoBuf, Metrics as _, Quota, Runner, Spawner, Supervisor as _, deterministic,
        reschedule,
        telemetry::metrics::{count_running_tasks, metric_sum},
    };
    use commonware_utils::{
        NZU32, NZUsize,
        channel::{mpsc, oneshot},
        hostname, ordered,
        ordered::{Map, Set},
        probability,
        sync::Mutex,
    };
    use futures::{
        FutureExt as _, StreamExt,
        future::BoxFuture,
        task::{ArcWake, waker, waker_ref},
    };
    use rand::RngExt as _;
    use std::{
        collections::{BTreeMap, HashMap, HashSet},
        net::SocketAddr,
        num::NonZeroU32,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Context as TaskContext,
        time::Duration,
    };

    /// Default rate limit set high enough to not interfere with normal operation
    const TEST_QUOTA: Quota = Quota::per_second(NonZeroU32::MAX);

    async fn track_peers<I>(oracle: &Oracle<PublicKey, deterministic::Context>, peers: I)
    where
        I: IntoIterator<Item = PublicKey>,
    {
        let mut manager = oracle.manager();
        manager.track(0, Set::from_iter_dedup(peers));
        assert!(manager.peer_set(0).await.is_some());
    }

    async fn wait_for_task_count(
        context: &deterministic::Context,
        prefix: &str,
        expected: impl Fn(usize) -> bool,
    ) {
        loop {
            let count = count_running_tasks(context, prefix);
            if expected(count) {
                return;
            }
            reschedule().await;
        }
    }

    type Inbox = (usize, Vec<crate::Message<PublicKey>>);

    fn simulate_messages(seed: u64, size: usize) -> (String, Vec<Inbox>) {
        let executor = deterministic::Runner::seeded(seed);
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(size),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Register agents
            let mut agents = BTreeMap::new();
            let (seen_sender, mut seen_receiver) = mpsc::channel(1024);
            for i in 0..size {
                let pk = PrivateKey::from_seed(i as u64).public_key();
                let (sender, mut receiver) = oracle
                    .control(pk.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                agents.insert(pk, sender);
                let agent_sender = seen_sender.clone();
                context.child("agent_receiver").spawn(move |_| async move {
                    // Mailbox delivery bypasses the socket audit. Record the messages in order.
                    let mut messages = Vec::with_capacity(size);
                    for _ in 0..size {
                        messages.push(receiver.recv().await.unwrap());
                    }

                    // Drop this receiver as soon as it reports its share of the traffic.
                    agent_sender.send((i, messages)).await.unwrap();
                });
            }
            track_peers(&oracle, agents.keys().cloned()).await;

            // Link all outbound-capable agents.
            let only_inbound = PrivateKey::from_seed(0).public_key();
            for agent in agents.keys() {
                if agent == &only_inbound {
                    // Leave this peer inbound-only to exercise missing-link handling.
                    continue;
                }
                for other in agents.keys() {
                    let result = oracle
                        .add_link(
                            agent.clone(),
                            other.clone(),
                            Link {
                                latency: Duration::from_millis(5),
                                jitter: Duration::from_millis(2),
                                success_rate: probability!(0.75),
                            },
                        )
                        .await;
                    if agent == other {
                        assert!(matches!(result, Err(Error::LinkingSelf)));
                    } else {
                        assert!(result.is_ok());
                    }
                }
            }

            context
                .child("agent_sender")
                .spawn(|mut context| async move {
                    // BTreeMap iteration gives deterministic sender selection.
                    let keys = agents.keys().cloned().collect::<Vec<_>>();

                    // Distinguish repeated broadcasts from the same sender.
                    for sequence in 0u64.. {
                        let index = context.random_range(0..keys.len());
                        let sender = &keys[index];
                        let msg = IoBuf::from(sequence.to_be_bytes().to_vec());
                        let message_sender = agents.get_mut(sender).unwrap();
                        let sent = message_sender.send(Recipients::All, msg, false);
                        assert_eq!(sent.len(), keys.len() - 1);
                        reschedule().await;
                    }
                });

            // Preserve both completion order and delivery order within each inbox.
            let mut results = Vec::with_capacity(size);
            for _ in 0..size {
                results.push(seen_receiver.recv().await.unwrap());
            }
            (context.auditor().state(), results)
        })
    }

    fn compare_outputs(seeds: u64, size: usize) {
        // Collect outputs
        let mut outputs = Vec::new();
        for seed in 0..seeds {
            outputs.push(simulate_messages(seed, size));
        }

        // Confirm outputs are deterministic
        for seed in 0..seeds {
            let output = simulate_messages(seed, size);
            assert_eq!(output, outputs[seed as usize]);
        }
    }

    #[test_group("slow")]
    #[test]
    fn test_determinism() {
        compare_outputs(25, 25);
    }

    /// A receiver reports a capacity of one quota burst for every identity the tracked peer sets
    /// may hold, and both halves of a split report the same capacity.
    #[test]
    fn test_receiver_reports_channel_capacity() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk = PrivateKey::from_seed(0).public_key();
            let (_, receiver) = oracle
                .control(pk)
                .register(0, Quota::per_second(NZU32!(7)))
                .await
                .unwrap();
            assert_eq!(receiver.capacity(), NZUsize!(42));

            let (primary, secondary) =
                receiver.split_with(context.child("split"), |_| SplitTarget::Primary);
            assert_eq!(primary.capacity(), NZUsize!(42));
            assert_eq!(secondary.capacity(), NZUsize!(42));
        });
    }

    #[test]
    #[should_panic(expected = "message too large")]
    fn test_message_too_big() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Register agents
            let mut agents = HashMap::new();
            for i in 0..10 {
                let pk = PrivateKey::from_seed(i as u64).public_key();
                let (sender, _) = oracle
                    .control(pk.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                agents.insert(pk, sender);
            }

            // Send invalid message
            let keys = agents.keys().collect::<Vec<_>>();
            let index = context.random_range(0..keys.len());
            let sender = keys[index];
            let mut message_sender = agents.get(sender).unwrap().clone();
            let mut msg = vec![0u8; 1024 * 1024 + 1];
            context.fill(&mut msg[..]);
            message_sender.send(Recipients::All, msg, false);
        });
    }

    #[test]
    fn test_linking_self() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Register agents
            let pk = PrivateKey::from_seed(0).public_key();
            oracle
                .control(pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Attempt to link self
            let result = oracle
                .add_link(
                    pk.clone(),
                    pk,
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(0.75),
                    },
                )
                .await;

            // Confirm error is correct
            assert!(matches!(result, Err(Error::LinkingSelf)));
        });
    }

    #[test]
    fn test_registration_feedback_yields_to_the_clock() {
        struct Driver(Mutex<Option<BoxFuture<'static, ()>>>);
        impl ArcWake for Driver {
            fn wake_by_ref(this: &Arc<Self>) {
                let wake = waker_ref(this);
                let mut cx = TaskContext::from_waker(&wake);
                let mut future = this.0.lock();
                if future
                    .as_mut()
                    .is_some_and(|f| f.as_mut().poll(&mut cx).is_ready())
                {
                    *future = None;
                }
            }
        }

        deterministic::Runner::default().start(|ctx| async move {
            let (network, oracle) = Network::new(
                ctx.child("network"),
                Config {
                    max_size: 1024,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();
            let control = oracle.control(PrivateKey::from_seed(0).public_key());

            // Each reply immediately submits one more request. Only one is outstanding.
            let (done, finished) = oneshot::channel();
            let deadline = ctx.current() + Duration::from_millis(5);
            let driver = async move {
                for _ in 0..100 {
                    let _ = control.register(0, TEST_QUOTA).await.unwrap();
                    if ctx.current() >= deadline {
                        let _ = done.send(());
                        return;
                    }
                }
                panic!("registration replies prevented the clock from advancing");
            };
            let driver = Arc::new(Driver(Mutex::new(Some(driver.boxed()))));
            Driver::wake_by_ref(&driver);
            finished.await.unwrap();
        });
    }

    #[test]
    fn test_duplicate_channel() {
        struct OnClose {
            sender: super::Sender<PublicKey, deterministic::Context>,
            recipient: PublicKey,
            fired: AtomicBool,
        }

        impl ArcWake for OnClose {
            fn wake_by_ref(this: &Arc<Self>) {
                this.fired.store(true, Ordering::Relaxed);
                let peer = Recipients::One(this.recipient.clone());
                assert!(this.sender.clone().send(peer, b"stale", false).is_empty());
            }
        }

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Setup links
            let my_pk = PrivateKey::from_seed(0).public_key();
            let other_pk = PrivateKey::from_seed(1).public_key();
            oracle
                .add_link(
                    my_pk.clone(),
                    other_pk.clone(),
                    Link {
                        latency: Duration::from_millis(10),
                        jitter: Duration::from_millis(1),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();
            oracle
                .add_link(
                    other_pk.clone(),
                    my_pk.clone(),
                    Link {
                        latency: Duration::from_millis(10),
                        jitter: Duration::from_millis(1),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Register channels
            let (mut my_sender, mut my_receiver) = oracle
                .control(my_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut other_sender, mut other_receiver) = oracle
                .control(other_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [my_pk.clone(), other_pk.clone()]).await;

            // Send messages
            let msg = IoBuf::from(b"hello");
            let sent = my_sender.send(Recipients::One(other_pk.clone()), msg.clone(), false);
            assert_eq!(sent.len(), 1);
            let (from, message) = other_receiver.recv().await.unwrap();
            assert_eq!(from, my_pk);
            assert_eq!(message, msg.clone());
            let sent = other_sender.send(Recipients::One(my_pk.clone()), msg.clone(), false);
            assert_eq!(sent.len(), 1);
            let (from, message) = my_receiver.recv().await.unwrap();
            assert_eq!(from, other_pk);
            assert_eq!(message, msg);

            // Closing the old inbox can synchronously wake code that uses the old sender.
            let observer = Arc::new(OnClose {
                sender: my_sender.clone(),
                recipient: other_pk.clone(),
                fired: AtomicBool::new(false),
            });
            let wake = waker(observer.clone());
            let mut waiting = Box::pin(my_receiver.recv());
            assert!(
                waiting
                    .poll_unpin(&mut TaskContext::from_waker(&wake))
                    .is_pending()
            );

            // Update the channel while the old receiver is waiting.
            let (mut my_sender_2, mut my_receiver_2) = oracle
                .control(my_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            assert!(observer.fired.load(Ordering::Relaxed));
            assert!(matches!(waiting.await, Err(Error::NetworkClosed)));

            // Send message
            let msg = IoBuf::from(b"hello again");
            let sent = my_sender_2.send(Recipients::One(other_pk.clone()), msg.clone(), false);
            assert_eq!(sent.len(), 1);
            let (from, message) = other_receiver.recv().await.unwrap();
            assert_eq!(from, my_pk);
            assert_eq!(message, msg.clone());
            let sent = other_sender.send(Recipients::One(my_pk.clone()), msg.clone(), false);
            assert_eq!(sent.len(), 1);
            let (from, message) = my_receiver_2.recv().await.unwrap();
            assert_eq!(from, other_pk);
            assert_eq!(message, msg.clone());
        });
    }

    #[test]
    fn test_add_link_before_channel_registration() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create peers
            let pk1 = PrivateKey::from_seed(0).public_key();
            let pk2 = PrivateKey::from_seed(1).public_key();

            // Create simulated network
            let (network, oracle) = Network::new_with_peers(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
                [pk1.clone(), pk2.clone()],
            )
            .await;
            network.start();

            // Add link
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Register channels
            let (mut sender1, _receiver1) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver2) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Send message
            let msg1 = IoBuf::from(b"link-before-register-1");
            sender1.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            let (from, received) = receiver2.recv().await.unwrap();
            assert_eq!(from, pk1);
            assert_eq!(received, msg1);
        });
    }

    #[test]
    fn test_simple_message_delivery() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Register agents
            let pk1 = PrivateKey::from_seed(0).public_key();
            let pk2 = PrivateKey::from_seed(1).public_key();
            let (mut sender1, mut receiver1) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut sender2, mut receiver2) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Register unused channels
            let _ = oracle
                .control(pk1.clone())
                .register(1, TEST_QUOTA)
                .await
                .unwrap();
            let _ = oracle
                .control(pk2.clone())
                .register(2, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;

            // Link agents
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();
            oracle
                .add_link(
                    pk2.clone(),
                    pk1.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send messages
            let msg1 = IoBuf::from(b"hello from pk1");
            let msg2 = IoBuf::from(b"hello from pk2");
            sender1.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            sender2.send(Recipients::One(pk1.clone()), msg2.clone(), false);

            // Confirm message delivery
            let (sender, message) = receiver1.recv().await.unwrap();
            assert_eq!(sender, pk2);
            assert_eq!(message, msg2);
            let (sender, message) = receiver2.recv().await.unwrap();
            assert_eq!(sender, pk1);
            assert_eq!(message, msg1);
        });
    }

    #[test]
    fn test_send_wrong_channel() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Register agents
            let pk1 = PrivateKey::from_seed(0).public_key();
            let pk2 = PrivateKey::from_seed(1).public_key();
            let (mut sender1, _) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver2) = oracle
                .control(pk2.clone())
                .register(1, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;

            // Link agents
            oracle
                .add_link(
                    pk1,
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send message
            let msg = IoBuf::from(b"hello from pk1");
            sender1.send(Recipients::One(pk2), msg, false);

            // Confirm no message delivery
            select! {
                _ = receiver2.recv() => {
                    panic!("unexpected message");
                },
                _ = context.sleep(Duration::from_secs(1)) => {},
            }
        });
    }

    #[test]
    fn test_dynamic_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Define agents
            let pk1 = PrivateKey::from_seed(0).public_key();
            let pk2 = PrivateKey::from_seed(1).public_key();
            let (mut sender1, mut receiver1) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut sender2, mut receiver2) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;

            // Link agents
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();
            oracle
                .add_link(
                    pk2.clone(),
                    pk1.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send messages
            let msg1 = IoBuf::from(b"attempt 1: hello from pk1");
            let msg2 = IoBuf::from(b"attempt 1: hello from pk2");
            sender1.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            sender2.send(Recipients::One(pk1.clone()), msg2.clone(), false);

            // Confirm message delivery
            let (sender, message) = receiver1.recv().await.unwrap();
            assert_eq!(sender, pk2);
            assert_eq!(message, msg2);
            let (sender, message) = receiver2.recv().await.unwrap();
            assert_eq!(sender, pk1);
            assert_eq!(message, msg1);
        });
    }

    #[test]
    fn test_dynamic_links() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );

            // Start network
            network.start();

            // Register agents
            let pk1 = PrivateKey::from_seed(0).public_key();
            let pk2 = PrivateKey::from_seed(1).public_key();
            let (mut sender1, mut receiver1) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut sender2, mut receiver2) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;

            // Send messages
            let msg1 = IoBuf::from(b"attempt 1: hello from pk1");
            let msg2 = IoBuf::from(b"attempt 1: hello from pk2");
            sender1.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            sender2.send(Recipients::One(pk1.clone()), msg2.clone(), false);

            // Confirm no message delivery
            select! {
                _ = receiver1.recv() => {
                    panic!("unexpected message");
                },
                _ = receiver2.recv() => {
                    panic!("unexpected message");
                },
                _ = context.sleep(Duration::from_secs(1)) => {},
            }

            // Link agents
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();
            oracle
                .add_link(
                    pk2.clone(),
                    pk1.clone(),
                    Link {
                        latency: Duration::from_millis(5),
                        jitter: Duration::from_millis(2),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send messages
            let msg1 = IoBuf::from(b"attempt 2: hello from pk1");
            let msg2 = IoBuf::from(b"attempt 2: hello from pk2");
            sender1.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            sender2.send(Recipients::One(pk1.clone()), msg2.clone(), false);

            // Confirm message delivery
            let (sender, message) = receiver1.recv().await.unwrap();
            assert_eq!(sender, pk2);
            assert_eq!(message, msg2);
            let (sender, message) = receiver2.recv().await.unwrap();
            assert_eq!(sender, pk1);
            assert_eq!(message, msg1);

            // Remove links
            oracle.remove_link(pk1.clone(), pk2.clone()).await.unwrap();
            oracle.remove_link(pk2.clone(), pk1.clone()).await.unwrap();

            // Send messages
            let msg1 = IoBuf::from(b"attempt 3: hello from pk1");
            let msg2 = IoBuf::from(b"attempt 3: hello from pk2");
            sender1.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            sender2.send(Recipients::One(pk1.clone()), msg2.clone(), false);

            // Confirm no message delivery
            select! {
                _ = receiver1.recv() => {
                    panic!("unexpected message");
                },
                _ = receiver2.recv() => {
                    panic!("unexpected message");
                },
                _ = context.sleep(Duration::from_secs(1)) => {},
            }

            // Remove non-existent links
            let result = oracle.remove_link(pk1, pk2).await;
            assert!(matches!(result, Err(Error::LinkMissing)));
        });
    }

    async fn test_bandwidth_between_peers(
        context: &mut deterministic::Context,
        oracle: &Oracle<PublicKey, deterministic::Context>,
        index: u64,
        sender_bps: Option<usize>,
        receiver_bps: Option<usize>,
        message_size: usize,
        expected_duration_ms: u64,
    ) {
        // Create two agents
        let pk1 = PrivateKey::from_seed(context.random::<u64>()).public_key();
        let pk2 = PrivateKey::from_seed(context.random::<u64>()).public_key();
        let (mut sender, _) = oracle
            .control(pk1.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        let (_, mut receiver) = oracle
            .control(pk2.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        let mut manager = oracle.manager();
        manager.track(index, Set::from_iter_dedup([pk1.clone(), pk2.clone()]));

        // Set bandwidth limits
        oracle
            .limit_bandwidth(pk1.clone(), sender_bps, None)
            .await
            .unwrap();
        oracle
            .limit_bandwidth(pk2.clone(), None, receiver_bps)
            .await
            .unwrap();

        // Link the two agents
        oracle
            .add_link(
                pk1.clone(),
                pk2.clone(),
                Link {
                    // No latency so it doesn't interfere with bandwidth delay calculation
                    latency: Duration::ZERO,
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                },
            )
            .await
            .unwrap();

        // Send a message from agent 1 to 2
        let msg = IoBuf::from(vec![42u8; message_size]);
        let start = context.current();
        sender.send(Recipients::One(pk2.clone()), msg.clone(), true);

        // Measure how long it takes for agent 2 to receive the message
        let (origin, received) = receiver.recv().await.unwrap();
        let elapsed = context.current().duration_since(start).unwrap();

        assert_eq!(origin, pk1);
        assert_eq!(received, msg);
        assert!(
            elapsed >= Duration::from_millis(expected_duration_ms),
            "Message arrived too quickly: {elapsed:?} (expected >= {expected_duration_ms}ms)"
        );
        assert!(
            elapsed < Duration::from_millis(expected_duration_ms + 100),
            "Message took too long: {elapsed:?} (expected ~{expected_duration_ms}ms)"
        );
    }

    #[test]
    fn test_bandwidth() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Both sender and receiver have the same bandiwdth (1000 B/s)
            // 500 bytes at 1000 B/s = 0.5 seconds
            test_bandwidth_between_peers(
                &mut context,
                &oracle,
                0,
                Some(1000), // sender egress
                Some(1000), // receiver ingress
                500,        // message size
                500,        // expected duration in ms
            )
            .await;

            // Sender has lower bandwidth (500 B/s) than receiver (2000 B/s)
            // Should be limited by sender's 500 B/s
            // 250 bytes at 500 B/s = 0.5 seconds
            test_bandwidth_between_peers(
                &mut context,
                &oracle,
                1,
                Some(500),  // sender egress
                Some(2000), // receiver ingress
                250,        // message size
                500,        // expected duration in ms
            )
            .await;

            // Sender has higher bandwidth (2000 B/s) than receiver (500 B/s)
            // Should be limited by receiver's 500 B/s
            // 250 bytes at 500 B/s = 0.5 seconds
            test_bandwidth_between_peers(
                &mut context,
                &oracle,
                2,
                Some(2000), // sender egress
                Some(500),  // receiver ingress
                250,        // message size
                500,        // expected duration in ms
            )
            .await;

            // Unlimited sender, limited receiver
            // Should be limited by receiver's 1000 B/s
            // 500 bytes at 1000 B/s = 0.5 seconds
            test_bandwidth_between_peers(
                &mut context,
                &oracle,
                3,
                None,       // sender egress (unlimited)
                Some(1000), // receiver ingress
                500,        // message size
                500,        // expected duration in ms
            )
            .await;

            // Limited sender, unlimited receiver
            // Should be limited by sender's 1000 B/s
            // 500 bytes at 1000 B/s = 0.5 seconds
            test_bandwidth_between_peers(
                &mut context,
                &oracle,
                4,
                Some(1000), // sender egress
                None,       // receiver ingress (unlimited)
                500,        // message size
                500,        // expected duration in ms
            )
            .await;

            // Unlimited sender, unlimited receiver
            // Delivery should be (almost) instant
            test_bandwidth_between_peers(
                &mut context,
                &oracle,
                5,
                None, // sender egress (unlimited)
                None, // receiver ingress (unlimited)
                500,  // message size
                0,    // expected duration in ms
            )
            .await;
        });
    }

    #[test]
    fn test_bandwidth_contention() {
        // Test bandwidth contention with many peers (one-to-many and many-to-one scenarios)
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(101),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Configuration
            const NUM_PEERS: usize = 100;
            const MESSAGE_SIZE: usize = 1000; // 1KB per message
            const EFFECTIVE_BPS: usize = 10_000; // 10KB/s egress/ingress per peer

            // Create peers
            let mut peers = Vec::with_capacity(NUM_PEERS + 1);
            let mut senders = Vec::with_capacity(NUM_PEERS + 1);
            let mut receivers = Vec::with_capacity(NUM_PEERS + 1);

            // Create the main peer (index 0) and 100 other peers
            for i in 0..=NUM_PEERS {
                let pk = PrivateKey::from_seed(i as u64).public_key();
                let (sender, receiver) = oracle
                    .control(pk.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                peers.push(pk);
                senders.push(sender);
                receivers.push(receiver);
            }
            track_peers(&oracle, peers.iter().cloned()).await;

            // Set bandwidth limits for all peers
            for pk in &peers {
                oracle
                    .limit_bandwidth(pk.clone(), Some(EFFECTIVE_BPS), Some(EFFECTIVE_BPS))
                    .await
                    .unwrap();
            }

            // Link all peers to the main peer (peers[0]) with zero latency
            for peer in peers.iter().skip(1) {
                oracle
                    .add_link(
                        peer.clone(),
                        peers[0].clone(),
                        Link {
                            latency: Duration::ZERO,
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
                oracle
                    .add_link(
                        peers[0].clone(),
                        peer.clone(),
                        Link {
                            latency: Duration::ZERO,
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }

            // One-to-many (main peer sends to all others). Verifies that bandwidth limits
            // are properly enforced when sending to multiple recipients
            let start = context.current();

            // Send message to all peers concurrently
            // and wait for all sends to be acknowledged
            let msg = IoBuf::from(vec![0u8; MESSAGE_SIZE]);
            for peer in peers.iter().skip(1) {
                senders[0].send(Recipients::One(peer.clone()), msg.clone(), true);
            }

            // Verify all messages are received
            for receiver in receivers.iter_mut().skip(1) {
                let (origin, received) = receiver.recv().await.unwrap();
                assert_eq!(origin, peers[0]);
                assert_eq!(received.len(), MESSAGE_SIZE);
            }

            let elapsed = context.current().duration_since(start).unwrap();

            // Calculate expected time
            let expected_ms = (NUM_PEERS * MESSAGE_SIZE * 1000) / EFFECTIVE_BPS;

            assert!(
                elapsed >= Duration::from_millis(expected_ms as u64),
                "One-to-many completed too quickly: {elapsed:?} (expected >= {expected_ms}ms)"
            );
            assert!(
                elapsed < Duration::from_millis((expected_ms as u64) + 500),
                "One-to-many took too long: {elapsed:?} (expected ~{expected_ms}ms)"
            );

            // Many-to-one (all peers send to the main peer)
            let start = context.current();

            // Each peer sends a message to the main peer concurrently and we wait for all
            // sends to be acknowledged
            let msg = IoBuf::from(vec![0; MESSAGE_SIZE]);
            for mut sender in senders.into_iter().skip(1) {
                sender.send(Recipients::One(peers[0].clone()), msg.clone(), true);
            }

            // Collect all messages at the main peer
            let mut received_from = HashSet::new();
            for _ in 1..=NUM_PEERS {
                let (origin, received) = receivers[0].recv().await.unwrap();
                assert_eq!(received.len(), MESSAGE_SIZE);
                assert!(
                    received_from.insert(origin.clone()),
                    "Received duplicate from {origin:?}"
                );
            }

            let elapsed = context.current().duration_since(start).unwrap();

            // Calculate expected time
            let expected_ms = (NUM_PEERS * MESSAGE_SIZE * 1000) / EFFECTIVE_BPS;

            assert!(
                elapsed >= Duration::from_millis(expected_ms as u64),
                "Many-to-one completed too quickly: {elapsed:?} (expected >= {expected_ms}ms)"
            );
            assert!(
                elapsed < Duration::from_millis((expected_ms as u64) + 500),
                "Many-to-one took too long: {elapsed:?} (expected ~{expected_ms}ms)"
            );

            // Verify we received from all peers
            assert_eq!(received_from.len(), NUM_PEERS);
            for peer in peers.iter().skip(1) {
                assert!(received_from.contains(peer));
            }
        });
    }

    #[test]
    fn test_message_ordering() {
        // Test that messages arrive in order even with variable latency
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Register agents
            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let (mut sender, _) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;

            // Link agents with high jitter to create variable delays
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(50),
                        jitter: Duration::from_millis(40),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send multiple messages that should arrive in order
            let messages = vec![
                IoBuf::from(b"message 1"),
                IoBuf::from(b"message 2"),
                IoBuf::from(b"message 3"),
                IoBuf::from(b"message 4"),
                IoBuf::from(b"message 5"),
            ];

            for msg in messages.clone() {
                sender.send(Recipients::One(pk2.clone()), msg, true);
            }

            // Receive messages and verify they arrive in order
            for expected_msg in messages {
                let (origin, received_msg) = receiver.recv().await.unwrap();
                assert_eq!(origin, pk1);
                assert_eq!(received_msg, expected_msg);
            }
        })
    }

    /// Register two mutually tracked peers before configuring the directed link.
    async fn tracked_pair(
        context: &deterministic::Context,
    ) -> (
        Oracle<PublicKey, deterministic::Context>,
        PublicKey,
        PublicKey,
        impl Sender<Name = PublicKey>,
        impl Receiver<Name = PublicKey>,
    ) {
        let (network, oracle) = Network::new(
            context.child("network"),
            Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(1),
            },
        );
        network.start();

        // Register agents
        let pk1 = PrivateKey::from_seed(1).public_key();
        let pk2 = PrivateKey::from_seed(2).public_key();
        let (sender, _) = oracle
            .control(pk1.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        let (_, receiver) = oracle
            .control(pk2.clone())
            .register(0, TEST_QUOTA)
            .await
            .unwrap();
        track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;
        (oracle, pk1, pk2, sender, receiver)
    }

    /// Link the two peers with zero latency and a 1,000 byte/s egress limit.
    async fn limited_link(
        context: &deterministic::Context,
    ) -> (
        Oracle<PublicKey, deterministic::Context>,
        PublicKey,
        impl Sender<Name = PublicKey>,
        impl Receiver<Name = PublicKey>,
    ) {
        let (oracle, pk1, pk2, sender, receiver) = tracked_pair(context).await;

        // Limit sender bandwidth and link agents
        oracle
            .limit_bandwidth(pk1.clone(), Some(1_000), None)
            .await
            .unwrap();
        oracle
            .add_link(
                pk1.clone(),
                pk2.clone(),
                Link {
                    latency: Duration::ZERO,
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                },
            )
            .await
            .unwrap();
        (oracle, pk2, sender, receiver)
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6072
    ///
    /// A priority message is sent ahead of the non-priority messages already waiting for
    /// bandwidth. Here it arrives second, behind only the message that was being sent.
    #[test]
    fn issue_6072_regression() {
        deterministic::Runner::default().start(|context| async move {
            let (_oracle, pk2, mut sender, mut receiver) = limited_link(&context).await;

            // Five messages take 1s each to send
            for i in 0..5u8 {
                let message = IoBuf::from(vec![i; 1_000]);
                sender.send(Recipients::One(pk2.clone()), message, false);
            }

            // A small priority message follows while the first is being sent
            context.sleep(Duration::from_millis(100)).await;
            sender.send(
                Recipients::One(pk2.clone()),
                IoBuf::from(vec![9u8; 10]),
                true,
            );

            // The priority message arrives ahead of the four that waited
            let mut order = Vec::new();
            for _ in 0..6 {
                let (_, message) = receiver.recv().await.unwrap();
                order.push(message.as_ref()[0]);
            }
            assert_eq!(order, [0, 9, 1, 2, 3, 4]);
        });
    }

    #[test]
    fn priority_applies_only_to_waiting_messages() {
        deterministic::Runner::timed(Duration::from_secs(5)).start(|context| async move {
            let (oracle, pk2, mut sender, mut receiver) = limited_link(&context).await;
            let pk1 = PrivateKey::from_seed(1).public_key();
            oracle.limit_backlog(pk1, Some(NZUsize!(1))).await.unwrap();

            // Submit one burst. The idle link starts the first send immediately.
            for (byte, priority) in [(1, false), (2, false), (3, true)] {
                sender.send(
                    Recipients::One(pk2.clone()),
                    IoBuf::from(vec![byte; 1_000]),
                    priority,
                );
            }

            // Both waiting slots are available, one in each priority class.
            for expected in [1, 3, 2] {
                assert_eq!(receiver.recv().await.unwrap().1.as_ref()[0], expected);
            }
        });
    }

    /// A sender limited to one waiting message per recipient and priority drops any excess. Here
    /// the first message is being sent, the second waits, and the last two are dropped and never
    /// count as sent.
    #[test]
    fn full_backlog_drops_messages() {
        deterministic::Runner::default().start(|context| async move {
            let (oracle, pk2, mut sender, mut receiver) = limited_link(&context).await;
            let pk1 = PrivateKey::from_seed(1).public_key();
            oracle.limit_backlog(pk1, Some(NZUsize!(1))).await.unwrap();

            // Send four messages that need 1s each
            for i in 0..4u8 {
                let message = IoBuf::from(vec![i; 1_000]);
                sender.send(Recipients::One(pk2.clone()), message, false);
            }

            // Only the first two arrive
            for i in 0..2u8 {
                let (_, message) = receiver.recv().await.unwrap();
                assert_eq!(message.as_ref()[0], i);
            }
            select! {
                _ = receiver.recv() => panic!("a dropped message must not arrive"),
                _ = context.sleep(Duration::from_secs(10)) => {},
            }

            // Only the two that were sent count as sent
            let metrics = context.encode();
            let sent = metrics
                .lines()
                .find(|line| line.contains("messages_sent") && !line.starts_with('#'))
                .expect("sent messages must be counted");
            assert!(
                sent.ends_with(" 2"),
                "two messages must count as sent: {sent}"
            );
        });
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6070
    ///
    /// Changing a link's settings preserves arrival order for messages already in flight. Here
    /// the first message is still in flight when its link's latency drops to zero, so the second
    /// is held until the first arrives and both are due at the same instant.
    #[test]
    fn issue_6070_regression() {
        deterministic::Runner::default().start(|context| async move {
            let (oracle, pk1, pk2, mut sender, mut receiver) = tracked_pair(&context).await;

            // Send one message over a slow link and one after its latency drops to zero
            let link = |latency| Link {
                latency: Duration::from_secs(latency),
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), link(10))
                .await
                .unwrap();
            let start = context.current();
            sender.send(Recipients::One(pk2.clone()), IoBuf::from(vec![0u8]), false);
            context.sleep(Duration::from_secs(1)).await;
            oracle
                .update_link(pk1.clone(), pk2.clone(), link(0))
                .await
                .unwrap();
            sender.send(Recipients::One(pk2.clone()), IoBuf::from(vec![1u8]), false);

            // Receive both in the order sent, when the first is due
            for message in [0u8, 1u8] {
                let (_, received) = receiver.recv().await.unwrap();
                assert_eq!(received.as_ref(), &[message]);
            }
            let elapsed = context.current().duration_since(start).unwrap();
            assert!(
                elapsed.abs_diff(Duration::from_secs(10)) <= Duration::from_millis(100),
                "both messages must arrive after 10s (elapsed = {elapsed:?})"
            );
        });
    }

    /// A link that is updated, or removed and added again, uses its new latency and success rate.
    #[test]
    fn changed_link_uses_new_settings() {
        for update in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                let (oracle, pk1, pk2, mut sender, mut receiver) = tracked_pair(&context).await;

                // Only an existing link can be updated
                let settings = [
                    (Duration::ZERO, probability!(1.0)),
                    (Duration::from_secs(2), probability!(1.0)),
                    (Duration::ZERO, probability!(0.0)),
                ];
                let link = |(latency, success_rate)| Link {
                    latency,
                    jitter: Duration::ZERO,
                    success_rate,
                };
                assert!(matches!(
                    oracle
                        .update_link(pk1.clone(), pk2.clone(), link(settings[0]))
                        .await,
                    Err(Error::LinkMissing)
                ));

                // Send one message under each of three settings in turn
                let tolerance = Duration::from_millis(10);
                for (i, (latency, success_rate)) in settings.into_iter().enumerate() {
                    let link = link((latency, success_rate));
                    if update && i > 0 {
                        oracle
                            .update_link(pk1.clone(), pk2.clone(), link)
                            .await
                            .unwrap();
                    } else {
                        oracle
                            .add_link(pk1.clone(), pk2.clone(), link)
                            .await
                            .unwrap();
                    }
                    let start = context.current();
                    sender.send(Recipients::One(pk2.clone()), IoBuf::from(b"x"), false);

                    // The message arrives after the link's latency, or never over the lossy link
                    select! {
                        _ = receiver.recv() => {
                            let elapsed = context.current().duration_since(start).unwrap();
                            assert!(
                                success_rate == probability!(1.0)
                                    && elapsed.abs_diff(latency) <= tolerance,
                                "message must arrive after {latency:?} (elapsed = {elapsed:?})"
                            );
                        },
                        _ = context.sleep(Duration::from_secs(5)) => {
                            assert!(
                                success_rate == probability!(0.0),
                                "message must arrive over a link that delivers"
                            );
                        },
                    }
                    if !update {
                        oracle.remove_link(pk1.clone(), pk2.clone()).await.unwrap();
                    }
                }
            });
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6071
    ///
    /// Removing a link discards the messages still to arrive over it, and they do not hold back a
    /// link added later. Here the first message is in flight, or still being sent under a
    /// bandwidth limit, when its link is removed. It never arrives, and a follow-up sent over a
    /// link added later arrives on that link's own schedule.
    #[test]
    fn issue_6071_regression() {
        for limited in [false, true] {
            deterministic::Runner::default().start(|context| async move {
                let (oracle, pk1, pk2, mut sender, mut receiver) = tracked_pair(&context).await;

                // With the limit the first message takes 1s to send
                if limited {
                    oracle
                        .limit_bandwidth(pk1.clone(), Some(1_000), None)
                        .await
                        .unwrap();
                }

                // Remove the link half a second after sending over it
                let link = |latency| Link {
                    latency,
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle
                    .add_link(pk1.clone(), pk2.clone(), link(Duration::from_secs(5)))
                    .await
                    .unwrap();
                let start = context.current();
                let first = IoBuf::from(vec![0u8; 1_000]);
                sender.send(Recipients::One(pk2.clone()), first, false);
                context.sleep(Duration::from_millis(500)).await;
                oracle.remove_link(pk1.clone(), pk2.clone()).await.unwrap();

                // Send again over a fast link added at 2s
                context.sleep(Duration::from_millis(1_500)).await;
                oracle
                    .add_link(pk1.clone(), pk2.clone(), link(Duration::from_millis(1)))
                    .await
                    .unwrap();
                let second = IoBuf::from(vec![1u8; 100]);
                sender.send(Recipients::One(pk2.clone()), second.clone(), false);

                // The second message takes 100ms to send under the limit and 1ms to arrive
                let (_, received) = receiver.recv().await.unwrap();
                assert_eq!(received, second);
                let elapsed = context.current().duration_since(start).unwrap();
                let expected = Duration::from_millis(if limited { 2_101 } else { 2_001 });
                assert!(
                    elapsed.abs_diff(expected) <= Duration::from_millis(10),
                    "second message must arrive after {expected:?} (elapsed = {elapsed:?})"
                );

                // The first message never arrives
                select! {
                    _ = receiver.recv() => panic!("a discarded message must not arrive"),
                    _ = context.sleep(Duration::from_secs(10)) => {},
                }
            });
        }
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6078
    ///
    /// A block or a peer-set change that ends a pair's connection discards the messages still
    /// to arrive over the pair's links, in both directions, and leaves other links alone. Here
    /// A and B have a message in flight each way, and A has one in flight to C, when B blocks A
    /// or one of them stops tracking the other. A block without `disconnect_on_block` discards
    /// nothing.
    #[test]
    fn issue_6078_regression() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Event {
            Block,
            BlockWithoutDisconnect,
            Track,
            Reset,
        }
        for event in [
            Event::Block,
            Event::BlockWithoutDisconnect,
            Event::Track,
            Event::Reset,
        ] {
            deterministic::Runner::default().start(|context| async move {
                let (network, oracle) = Network::new(
                    context.child("network"),
                    Config {
                        max_size: 1024 * 1024,
                        max_peers_per_set: NZUsize!(3),
                        disconnect_on_block: event != Event::BlockWithoutDisconnect,
                        tracked_peer_sets: NZUsize!(1),
                    },
                );
                network.start();

                // Register agents
                let [a, b, c] = [1, 2, 3].map(|seed| PrivateKey::from_seed(seed).public_key());
                let (mut sender_a, mut receiver_a) = oracle
                    .control(a.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                let (mut sender_b, mut receiver_b) = oracle
                    .control(b.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                let (_, mut receiver_c) = oracle
                    .control(c.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                track_peers(&oracle, [a.clone(), b.clone(), c.clone()]).await;

                // Send messages that take 5s to arrive
                let link = Link {
                    latency: Duration::from_secs(5),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                for (from, to) in [(&a, &b), (&b, &a), (&a, &c)] {
                    oracle
                        .add_link(from.clone(), to.clone(), link.clone())
                        .await
                        .unwrap();
                }
                sender_a.send(Recipients::One(b.clone()), IoBuf::from(b"x"), false);
                sender_b.send(Recipients::One(a.clone()), IoBuf::from(b"x"), false);
                sender_a.send(Recipients::One(c.clone()), IoBuf::from(b"x"), false);

                // End the connection between A and B after 1s
                context.sleep(Duration::from_secs(1)).await;
                match event {
                    Event::Block | Event::BlockWithoutDisconnect => {
                        crate::block_peer(&mut oracle.control(b.clone()), a.clone());
                    }
                    Event::Track => {
                        let mut manager = oracle.manager();
                        manager.track(1, Set::from_iter_dedup([a.clone(), c.clone()]));
                        assert!(manager.peer_set(1).await.is_some());
                    }
                    Event::Reset => oracle.control(b.clone()).reset_peer_sets(),
                }

                // Only the message to C arrives, unless the block keeps the connection
                context.sleep(Duration::from_secs(10)).await;
                let kept = event == Event::BlockWithoutDisconnect;
                for (receiver, origin, expected) in [
                    (&mut receiver_b, &a, kept),
                    (&mut receiver_a, &b, kept),
                    (&mut receiver_c, &a, true),
                ] {
                    let message = select! {
                        message = receiver.recv() => Some(message.unwrap()),
                        _ = context.sleep(Duration::from_millis(1)) => None,
                    };
                    assert_eq!(
                        message,
                        expected.then(|| (origin.clone(), IoBuf::from(b"x")))
                    );
                }

                // Once the block is lifted, the link delivers again with its latency
                if event == Event::Block {
                    oracle.unblock(b.clone(), a.clone()).await.unwrap();
                    let start = context.current();
                    sender_a.send(Recipients::One(b.clone()), IoBuf::from(b"x"), false);
                    receiver_b.recv().await.unwrap();
                    let elapsed = context.current().duration_since(start).unwrap();
                    assert!(
                        elapsed.abs_diff(Duration::from_secs(5)) <= Duration::from_millis(10),
                        "message must arrive after 5s (elapsed = {elapsed:?})"
                    );
                }
            });
        }
    }

    #[test]
    fn closing_channels_replays_in_the_same_order() {
        let run = || {
            deterministic::Runner::seeded(17).start(|context| async move {
                let peer = PrivateKey::from_seed(1).public_key();
                let cfg = Config {
                    max_size: 1024,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                };
                let (network, oracle) =
                    Network::new_with_peers(context.child("network"), cfg, [peer.clone()]).await;
                let handle = network.start();
                let control = oracle.control(peer);

                // Park a different reader on each channel before shutting down the network.
                let mut readers = Vec::new();
                for channel in 0..8 {
                    let (_, mut inbox) = control.register(channel, TEST_QUOTA).await.unwrap();
                    readers.push(context.child("reader").spawn(move |_| async move {
                        assert!(inbox.recv().await.is_err());
                    }));
                }
                reschedule().await;
                reschedule().await;
                handle.abort();
                for reader in readers {
                    reader.await.unwrap();
                }
                context.auditor().state()
            })
        };
        assert_eq!(run(), run());
    }

    fn router_polls(context: &deterministic::Context) -> f64 {
        metric_sum(
            &context.encode(),
            "task_polls_total",
            &[("name", "network")],
        )
    }

    #[test]
    fn queued_bandwidth_change_skips_obsolete_timer() {
        deterministic::Runner::timed(Duration::from_secs(20)).start(|context| async move {
            // A bandwidth change already in the mailbox makes the whole transmission immediate.
            let (oracle, a, b, mut sender, mut receiver) = tracked_pair(&context).await;
            oracle
                .add_link(
                    a.clone(),
                    b.clone(),
                    Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();
            for _ in 0..16 {
                oracle
                    .limit_bandwidth(a.clone(), Some(1), None)
                    .await
                    .unwrap();
                sender.send(
                    Recipients::One(b.clone()),
                    IoBuf::from(b"0123456789"),
                    false,
                );
                oracle.limit_bandwidth(a.clone(), None, None).await.unwrap();
                assert_eq!(receiver.recv().await.unwrap().1.as_ref(), b"0123456789");
            }

            // No traffic remains when the superseded transmission deadlines expire.
            let before = router_polls(&context);
            assert!(before > 0.0);
            context.sleep(Duration::from_secs(11)).await;
            assert_eq!(router_polls(&context) - before, 0.0);
        });
    }

    #[test]
    fn displaced_delivery_reuses_its_alarm() {
        deterministic::Runner::timed(Duration::from_secs(20)).start(|context| async move {
            // Keep a slow delivery pending while the reverse link delivers short messages.
            let (oracle, a, b, mut sender, mut slow) = tracked_pair(&context).await;
            let (mut reverse, _) = oracle
                .control(b.clone())
                .register(1, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut fast) = oracle
                .control(a.clone())
                .register(1, TEST_QUOTA)
                .await
                .unwrap();
            let link = |latency| Link {
                latency,
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(a.clone(), b.clone(), link(Duration::from_secs(10)))
                .await
                .unwrap();
            sender.send(Recipients::One(b.clone()), IoBuf::from(b"slow"), false);

            // Keep the slow delivery pending while the reverse link is active.
            oracle
                .add_link(b, a.clone(), link(Duration::from_millis(10)))
                .await
                .unwrap();
            for _ in 0..16 {
                reverse.send(Recipients::One(a.clone()), IoBuf::from(b"fast"), false);
                assert_eq!(fast.recv().await.unwrap().1.as_ref(), b"fast");
            }

            // Each alarm still registered at the long deadline would poll the router again.
            let before = router_polls(&context);
            assert!(before > 0.0);
            assert_eq!(slow.recv().await.unwrap().1.as_ref(), b"slow");
            assert_eq!(router_polls(&context) - before, 1.0);
        });
    }

    #[test]
    fn disconnect_discards_long_delays_without_link_tasks() {
        deterministic::Runner::timed(Duration::from_secs(60)).start(|context| async move {
            let (oracle, pk1, pk2, mut sender, mut receiver) = tracked_pair(&context).await;

            // Verify the route before introducing delays.
            let fast_link = Link {
                latency: Duration::ZERO,
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            let long_link = Link {
                latency: Duration::from_secs(86_400),
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), fast_link.clone())
                .await
                .unwrap();
            sender.send(Recipients::One(pk2.clone()), IoBuf::from(b"open"), false);
            let (_, got) = receiver.recv().await.unwrap();
            assert_eq!(got.as_ref(), b"open");
            assert_eq!(count_running_tasks(&context, "network"), 1);

            oracle
                .update_link(pk1.clone(), pk2.clone(), long_link)
                .await
                .unwrap();

            // Repeatedly send a 1-day message and cut the link via block/unblock.
            for _ in 0..8 {
                sender.send(Recipients::One(pk2.clone()), IoBuf::from(b"x"), false);
                context.sleep(Duration::from_secs(1)).await;
                crate::block_peer(&mut oracle.control(pk2.clone()), pk1.clone());
                oracle.unblock(pk2.clone(), pk1.clone()).await.unwrap();
            }

            // Updating preserves the queue. Any surviving day-long message would hold up "fresh".
            oracle
                .update_link(pk1, pk2.clone(), fast_link)
                .await
                .unwrap();
            sender.send(Recipients::One(pk2), IoBuf::from(b"fresh"), false);
            assert_eq!(receiver.recv().await.unwrap().1.as_ref(), b"fresh");
            assert_eq!(count_running_tasks(&context, "network"), 1);
        });
    }

    /// A zero-delay send reaches the mailbox before the next command acknowledges removal.
    #[test]
    fn immediate_delivery_precedes_link_removal_ack() {
        deterministic::Runner::default().start(|context| async move {
            let (oracle, pk1, pk2, mut sender, mut receiver) = tracked_pair(&context).await;

            // Establish the route and drain the first message.
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();
            sender.send(Recipients::One(pk2.clone()), IoBuf::from(b"a"), false);
            assert_eq!(receiver.recv().await.unwrap().1.as_ref(), b"a");

            // Queue both commands before reading the mailbox.
            sender.send(Recipients::One(pk2.clone()), IoBuf::from(b"b"), false);
            oracle.remove_link(pk1.clone(), pk2.clone()).await.unwrap();
            let (_, message) = receiver
                .recv()
                .now_or_never()
                .expect("message ready when removal returns")
                .unwrap();
            assert_eq!(message.as_ref(), b"b");
        });
    }

    #[test]
    fn test_high_latency_message_blocks_followup() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let (mut sender, _) = oracle.control(pk1.clone()).register(0, TEST_QUOTA).await.unwrap();
            let (_, mut receiver) = oracle.control(pk2.clone()).register(0, TEST_QUOTA).await.unwrap();
            track_peers(&oracle, [pk1.clone(), pk2.clone()]).await;

            const BPS: usize = 1_000;
            oracle
                .limit_bandwidth(pk1.clone(), Some(BPS), None)
                .await
                .unwrap();
            oracle
                .limit_bandwidth(pk2.clone(), None, Some(BPS))
                .await
                .unwrap();

            // Send slow message
            oracle
                .add_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(5_000),
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            let egress_time = Duration::from_secs(1);
            let start = context.current();
            let slow = IoBuf::from(vec![0u8; 1_000]);
            sender
                .send(Recipients::One(pk2.clone()), slow.clone(), true);

            // Update link
            oracle
                .update_link(
                    pk1.clone(),
                    pk2.clone(),
                    Link {
                        latency: Duration::from_millis(1),
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send fast message
            let fast = IoBuf::from(vec![1u8; 1_000]);
            sender
                .send(Recipients::One(pk2.clone()), fast.clone(), true);

            let (origin1, message1) = receiver.recv().await.unwrap();
            assert_eq!(origin1, pk1);
            assert_eq!(message1, slow);
            let first_elapsed = context.current().duration_since(start).unwrap();

            let (origin2, message2) = receiver.recv().await.unwrap();
            let second_elapsed = context.current().duration_since(start).unwrap();
            assert_eq!(origin2, pk1);
            assert_eq!(message2, fast);

            let slow_latency = Duration::from_millis(5_000);
            let expected_first = egress_time + slow_latency;
            let tolerance = Duration::from_millis(10);
            assert!(
                first_elapsed >= expected_first.saturating_sub(tolerance)
                    && first_elapsed <= expected_first + tolerance,
                "slow message arrived outside expected window: {first_elapsed:?} (expected {expected_first:?} ± {tolerance:?})"
            );
            assert!(
                second_elapsed >= first_elapsed,
                "fast message arrived before slow transmission completed"
            );

            let arrival_gap = second_elapsed
                .checked_sub(first_elapsed)
                .expect("timestamps ordered");
            assert!(
                arrival_gap <= tolerance,
                "fast message must arrive with the slow one (gap = {arrival_gap:?})"
            );
        })
    }

    #[test]
    fn test_many_to_one_bandwidth_sharing() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(11),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Create 10 senders and 1 receiver
            let mut senders = Vec::new();
            let mut sender_txs = Vec::new();
            for i in 0..10 {
                let sender = ed25519::PrivateKey::from_seed(i).public_key();
                senders.push(sender.clone());
                let (tx, _) = oracle
                    .control(sender.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                sender_txs.push(tx);

                // Each sender has 10KB/s egress
                oracle
                    .limit_bandwidth(sender.clone(), Some(10_000), None)
                    .await
                    .unwrap();
            }

            let receiver = ed25519::PrivateKey::from_seed(100).public_key();
            let (_, mut receiver_rx) = oracle
                .control(receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, senders.iter().cloned().chain([receiver.clone()])).await;

            // Receiver has 100KB/s ingress
            oracle
                .limit_bandwidth(receiver.clone(), None, Some(100_000))
                .await
                .unwrap();

            // Add links with no latency
            for sender in &senders {
                oracle
                    .add_link(
                        sender.clone(),
                        receiver.clone(),
                        Link {
                            latency: Duration::ZERO,
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }

            let start = context.current();

            // All senders send 10KB simultaneously
            for (i, mut tx) in sender_txs.into_iter().enumerate() {
                let receiver_clone = receiver.clone();
                let msg = IoBuf::from(vec![i as u8; 10_000]);
                tx.send(Recipients::One(receiver_clone), msg, true);
            }

            // All 10 messages should be received at ~1s
            // (100KB total data at 100KB/s aggregate bandwidth)
            for i in 0..10 {
                let (_, _msg) = receiver_rx.recv().await.unwrap();
                let recv_time = context.current().duration_since(start).unwrap();

                // Messages should all complete around 1s
                assert!(
                    recv_time >= Duration::from_millis(950)
                        && recv_time <= Duration::from_millis(1100),
                    "Message {i} received at {recv_time:?}, expected ~1s",
                );
            }
        });
    }

    #[test]
    fn test_one_to_many_fast_sender() {
        // Test that 1 fast sender (100KB/s) sending to 10 receivers (10KB/s each)
        // should complete all sends in ~1s and all messages received in ~1s
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(11),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Create fast sender
            let sender = ed25519::PrivateKey::from_seed(0).public_key();
            let (mut sender_tx, _) = oracle
                .control(sender.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Sender has 100KB/s egress
            oracle
                .limit_bandwidth(sender.clone(), Some(100_000), None)
                .await
                .unwrap();

            // Create 10 receivers
            let mut receivers = Vec::new();
            let mut receiver_rxs = Vec::new();
            for i in 0..10 {
                let receiver = ed25519::PrivateKey::from_seed(i + 1).public_key();
                receivers.push(receiver.clone());
                let (_, rx) = oracle
                    .control(receiver.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                receiver_rxs.push(rx);

                // Each receiver has 10KB/s ingress
                oracle
                    .limit_bandwidth(receiver.clone(), None, Some(10_000))
                    .await
                    .unwrap();

                // Add link with no latency
                oracle
                    .add_link(
                        sender.clone(),
                        receiver.clone(),
                        Link {
                            latency: Duration::ZERO,
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }
            track_peers(
                &oracle,
                core::iter::once(sender.clone()).chain(receivers.iter().cloned()),
            )
            .await;

            let start = context.current();

            // Send 10KB to each receiver (100KB total)
            for (i, receiver) in receivers.iter().enumerate() {
                let msg = IoBuf::from(vec![i as u8; 10_000]);
                sender_tx.send(Recipients::One(receiver.clone()), msg, true);
            }

            // Each receiver should receive their 10KB message in ~1s (10KB at 10KB/s)
            for (i, mut rx) in receiver_rxs.into_iter().enumerate() {
                let (_, msg) = rx.recv().await.unwrap();
                assert_eq!(msg.as_ref()[0], i as u8);
                let recv_time = context.current().duration_since(start).unwrap();

                // All messages should be received around 1s
                assert!(
                    recv_time >= Duration::from_millis(950)
                        && recv_time <= Duration::from_millis(1100),
                    "Receiver {i} received at {recv_time:?}, expected ~1s",
                );
            }
        });
    }

    #[test]
    fn test_many_slow_senders_to_fast_receiver() {
        // Test that 10 slow senders (1KB/s each) sending to a fast receiver (10KB/s)
        // should complete all transfers in ~1s
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(11),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Create 10 slow senders
            let mut senders = Vec::new();
            let mut sender_txs = Vec::new();
            for i in 0..10 {
                let sender = ed25519::PrivateKey::from_seed(i).public_key();
                senders.push(sender.clone());
                let (tx, _) = oracle
                    .control(sender.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                sender_txs.push(tx);

                // Each sender has 1KB/s egress (slow)
                oracle
                    .limit_bandwidth(sender.clone(), Some(1_000), None)
                    .await
                    .unwrap();
            }

            // Create fast receiver
            let receiver = ed25519::PrivateKey::from_seed(100).public_key();
            let (_, mut receiver_rx) = oracle
                .control(receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, senders.iter().cloned().chain([receiver.clone()])).await;

            // Receiver has 10KB/s ingress (can handle all 10 senders at full speed)
            oracle
                .limit_bandwidth(receiver.clone(), None, Some(10_000))
                .await
                .unwrap();

            // Add links with no latency
            for sender in &senders {
                oracle
                    .add_link(
                        sender.clone(),
                        receiver.clone(),
                        Link {
                            latency: Duration::ZERO,
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }

            let start = context.current();

            // All senders send 1KB simultaneously
            for (i, mut tx) in sender_txs.into_iter().enumerate() {
                let receiver_clone = receiver.clone();
                let msg = IoBuf::from(vec![i as u8; 1_000]);
                tx.send(Recipients::One(receiver_clone), msg, true);
            }

            // Each sender takes 1s to transmit 1KB at 1KB/s
            // All transmissions happen in parallel, so total send time is ~1s

            // All 10 messages (10KB total) should be received at ~1s
            // Receiver processes at 10KB/s, can handle all 10KB in 1s
            for i in 0..10 {
                let (_, _msg) = receiver_rx.recv().await.unwrap();
                let recv_time = context.current().duration_since(start).unwrap();

                // All messages should complete around 1s
                assert!(
                    recv_time >= Duration::from_millis(950)
                        && recv_time <= Duration::from_millis(1100),
                    "Message {i} received at {recv_time:?}, expected ~1s",
                );
            }
        });
    }

    #[test]
    fn test_dynamic_bandwidth_allocation_staggered() {
        // Test that bandwidth is dynamically allocated as
        // transfers start and complete at different times
        //
        // 3 senders to 1 receiver, starting at different times
        // Receiver has 30KB/s, senders each have 30KB/s
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(4),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Create 3 senders
            let mut senders = Vec::new();
            let mut sender_txs = Vec::new();
            for i in 0..3 {
                let sender = ed25519::PrivateKey::from_seed(i).public_key();
                senders.push(sender.clone());
                let (tx, _) = oracle
                    .control(sender.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                sender_txs.push(tx);

                // Each sender has 30KB/s egress
                oracle
                    .limit_bandwidth(sender.clone(), Some(30_000), None)
                    .await
                    .unwrap();
            }

            // Create receiver with 30KB/s ingress
            let receiver = ed25519::PrivateKey::from_seed(100).public_key();
            let (_, mut receiver_rx) = oracle
                .control(receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, senders.iter().cloned().chain([receiver.clone()])).await;
            oracle
                .limit_bandwidth(receiver.clone(), None, Some(30_000))
                .await
                .unwrap();

            // Add links with minimal latency
            for sender in &senders {
                oracle
                    .add_link(
                        sender.clone(),
                        receiver.clone(),
                        Link {
                            latency: Duration::from_millis(1),
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }

            let start = context.current();
            let mut sender_txs = sender_txs.into_iter();

            // Sender 0: sends 30KB at t=0
            // Gets full 30KB/s for the first 0.5s, then shares with sender 1
            // at 15KB/s until completion at t=1.5s
            let mut tx0 = sender_txs.next().expect("missing sender 0");
            let rx_clone = receiver.clone();
            context.child("task").spawn(move |_| async move {
                let msg = IoBuf::from(vec![0u8; 30_000]);
                tx0.send(Recipients::One(rx_clone), msg, true);
            });

            // Sender 1: sends 30KB at t=0.5s
            // Shares bandwidth with sender 0 (15KB/s each) until t=1.5s,
            // then gets the full 30KB/s
            let mut tx1 = sender_txs.next().expect("missing sender 1");
            let rx_clone = receiver.clone();
            context.child("task").spawn(move |context| async move {
                context.sleep(Duration::from_millis(500)).await;
                let msg = IoBuf::from(vec![1u8; 30_000]);
                tx1.send(Recipients::One(rx_clone), msg, true);
            });

            // Sender 2: sends 15KB at t=1.5s and shares the receiver with
            // sender 1, completing at roughly t=2.5s
            let mut tx2 = sender_txs.next().expect("missing sender 2");
            let rx_clone = receiver.clone();
            context.child("task").spawn(move |context| async move {
                context.sleep(Duration::from_millis(1500)).await;
                let msg = IoBuf::from(vec![2u8; 15_000]);
                tx2.send(Recipients::One(rx_clone), msg, true);
            });

            // Receive and verify timing
            // Message 0: starts at t=0, shares bandwidth after 0.5s,
            // and completes at t=1.5s (plus link latency)
            let (_, msg0) = receiver_rx.recv().await.unwrap();
            assert_eq!(msg0.as_ref()[0], 0);
            let t0 = context.current().duration_since(start).unwrap();
            assert!(
                t0 >= Duration::from_millis(1490) && t0 <= Duration::from_millis(1600),
                "Message 0 received at {t0:?}, expected ~1.5s",
            );

            // The algorithm may deliver messages in a different order based on
            // efficient bandwidth usage. Let's collect the next two messages and
            // verify their timings regardless of order.
            let (_, msg_a) = receiver_rx.recv().await.unwrap();
            let t_a = context.current().duration_since(start).unwrap();

            let (_, msg_b) = receiver_rx.recv().await.unwrap();
            let t_b = context.current().duration_since(start).unwrap();

            // Figure out which message is which based on content
            let (msg1, t1, msg2, t2) = if msg_a.as_ref()[0] == 1 {
                (msg_a, t_a, msg_b, t_b)
            } else {
                (msg_b, t_b, msg_a, t_a)
            };

            assert_eq!(msg1.as_ref()[0], 1);
            assert_eq!(msg2.as_ref()[0], 2);

            // Message 1 (30KB) started at t=0.5s
            // Message 2 (15KB) started at t=1.5s
            // With efficient scheduling, message 2 might complete first since it's smaller
            // Both should complete between 1.5s and 2.5s
            assert!(
                t1 >= Duration::from_millis(1500) && t1 <= Duration::from_millis(2600),
                "Message 1 received at {t1:?}, expected between 1.5s-2.6s",
            );

            assert!(
                t2 >= Duration::from_millis(1500) && t2 <= Duration::from_millis(2600),
                "Message 2 received at {t2:?}, expected between 1.5s-2.6s",
            );
        });
    }

    #[test]
    fn test_dynamic_bandwidth_varied_sizes() {
        // Test dynamic allocation with different message sizes arriving simultaneously
        // This tests that smaller messages complete first when bandwidth is shared
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(4),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Create 3 senders
            let mut senders = Vec::new();
            let mut sender_txs = Vec::new();
            for i in 0..3 {
                let sender = ed25519::PrivateKey::from_seed(i).public_key();
                senders.push(sender.clone());
                let (tx, _) = oracle
                    .control(sender.clone())
                    .register(0, TEST_QUOTA)
                    .await
                    .unwrap();
                sender_txs.push(tx);

                // Each sender has unlimited egress
                oracle
                    .limit_bandwidth(sender.clone(), None, None)
                    .await
                    .unwrap();
            }

            // Create receiver with 30KB/s ingress
            let receiver = ed25519::PrivateKey::from_seed(100).public_key();
            let (_, mut receiver_rx) = oracle
                .control(receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, senders.iter().cloned().chain([receiver.clone()])).await;
            oracle
                .limit_bandwidth(receiver.clone(), None, Some(30_000))
                .await
                .unwrap();

            // Add links
            for sender in &senders {
                oracle
                    .add_link(
                        sender.clone(),
                        receiver.clone(),
                        Link {
                            latency: Duration::from_millis(1),
                            jitter: Duration::ZERO,
                            success_rate: probability!(1.0),
                        },
                    )
                    .await
                    .unwrap();
            }

            let start = context.current();

            // All start at the same time but with different sizes
            //
            // The scheduler reserves bandwidth in advance, the actual behavior
            // depends on the order tasks are processed. Since all senders
            // start at once, they'll compete for bandwidth
            let sizes = [10_000, 20_000, 30_000];
            for (i, (mut tx, size)) in sender_txs.into_iter().zip(sizes.iter()).enumerate() {
                let rx_clone = receiver.clone();
                let msg_size = *size;
                let msg = IoBuf::from(vec![i as u8; msg_size]);
                tx.send(Recipients::One(rx_clone), msg, true);
            }

            // Receive messages. They arrive in the order they were scheduled,
            // not necessarily size order. Collect all messages and sort by
            // receive time to verify timing
            let mut messages = Vec::new();
            for _ in 0..3 {
                let (_, msg) = receiver_rx.recv().await.unwrap();
                let t = context.current().duration_since(start).unwrap();
                messages.push((msg.as_ref()[0] as usize, msg.len(), t));
            }

            // When all start at once, they'll reserve bandwidth slots
            // sequentially. First gets full 30KB/s, others wait or get
            // remaining bandwidth. Just verify all messages arrived and total
            // time is reasonable
            assert_eq!(messages.len(), 3);

            // Total data is 60KB at 30KB/s receiver ingress = 2s minimum
            let max_time = messages.iter().map(|&(_, _, t)| t).max().unwrap();
            assert!(
                max_time >= Duration::from_millis(2000),
                "Total time {max_time:?} should be at least 2s for 60KB at 30KB/s",
            );
        });
    }

    #[test]
    fn test_bandwidth_pipe_reservation_duration() {
        // Test that bandwidth pipe is only reserved for transmission duration, not latency
        // This means new messages can start transmitting while others are still in flight
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Create two peers
            let sender = PrivateKey::from_seed(1).public_key();
            let receiver = PrivateKey::from_seed(2).public_key();

            let (mut sender_tx, _) = oracle
                .control(sender.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_rx) = oracle
                .control(receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [sender.clone(), receiver.clone()]).await;

            // Set bandwidth: 1000 B/s (1 byte per millisecond)
            oracle
                .limit_bandwidth(sender.clone(), Some(1000), None)
                .await
                .unwrap();
            oracle
                .limit_bandwidth(receiver.clone(), None, Some(1000))
                .await
                .unwrap();

            // Add link with significant latency (1 second)
            oracle
                .add_link(
                    sender.clone(),
                    receiver.clone(),
                    Link {
                        latency: Duration::from_secs(1), // 1 second latency
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send 3 messages of 500 bytes each
            // At 1000 B/s, each message takes 500ms to transmit
            // With 1s latency, if pipe was reserved for tx+latency, total would be:
            //   - Msg 1: 0-1500ms (500ms tx + 1000ms latency)
            //   - Msg 2: 1500-3000ms (starts after msg 1 fully delivered)
            //   - Msg 3: 3000-4500ms
            // But if pipe is only reserved during tx (correct behavior):
            //   - Msg 1: tx 0-500ms, delivered at 1500ms
            //   - Msg 2: tx 500-1000ms, delivered at 2000ms
            //   - Msg 3: tx 1000-1500ms, delivered at 2500ms
            let start = context.current();

            // Send all messages in quick succession
            for i in 0..3 {
                let msg = IoBuf::from(vec![i; 500]);
                sender_tx.send(Recipients::One(receiver.clone()), msg, false);
            }

            // Wait for all receives to complete and record their completion times
            let mut receive_times = Vec::new();
            for i in 0..3 {
                let (_, received) = receiver_rx.recv().await.unwrap();
                receive_times.push(context.current().duration_since(start).unwrap());
                assert_eq!(received.as_ref()[0], i);
            }

            // Messages should be received at:
            // - Msg 1: ~1500ms (500ms transmission + 1000ms latency)
            // - Msg 2: ~2000ms (500ms wait + 500ms transmission + 1000ms latency)
            // - Msg 3: ~2500ms (1000ms wait + 500ms transmission + 1000ms latency)
            for (i, time) in receive_times.iter().enumerate() {
                let expected_min = (i as u64 * 500) + 1500;
                let expected_max = expected_min + 100;

                assert!(
                    *time >= Duration::from_millis(expected_min)
                        && *time < Duration::from_millis(expected_max),
                    "Message {} should arrive at ~{}ms, got {:?}",
                    i + 1,
                    expected_min,
                    time
                );
            }
        });
    }

    #[test]
    fn test_dynamic_bandwidth_affects_new_transfers() {
        // This test verifies that a transfer started after a bandwidth change uses the new limit
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk_sender = PrivateKey::from_seed(1).public_key();
            let pk_receiver = PrivateKey::from_seed(2).public_key();

            // Register peers and establish link
            let (mut sender_tx, _) = oracle
                .control(pk_sender.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_rx) = oracle
                .control(pk_receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk_sender.clone(), pk_receiver.clone()]).await;
            oracle
                .add_link(
                    pk_sender.clone(),
                    pk_receiver.clone(),
                    Link {
                        latency: Duration::from_millis(1), // Small latency
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Initial bandwidth: 10 KB/s
            oracle
                .limit_bandwidth(pk_sender.clone(), Some(10_000), None)
                .await
                .unwrap();
            oracle
                .limit_bandwidth(pk_receiver.clone(), None, Some(10_000))
                .await
                .unwrap();

            // Send first message at 10 KB/s
            let msg1 = IoBuf::from(vec![1u8; 20_000]); // 20 KB
            let start_time = context.current();
            sender_tx.send(Recipients::One(pk_receiver.clone()), msg1.clone(), false);

            // Receive first message (should take ~2s at 10KB/s)
            let (_sender, received_msg1) = receiver_rx.recv().await.unwrap();
            let msg1_time = context.current().duration_since(start_time).unwrap();
            assert_eq!(received_msg1.len(), 20_000);
            assert!(
                msg1_time >= Duration::from_millis(1999)
                    && msg1_time <= Duration::from_millis(2010),
                "First message should take ~2s, got {msg1_time:?}",
            );

            // Change bandwidth to 2 KB/s
            oracle
                .limit_bandwidth(pk_sender.clone(), Some(2_000), None)
                .await
                .unwrap();

            // Send second message at new bandwidth
            let msg2 = IoBuf::from(vec![2u8; 10_000]); // 10 KB
            let msg2_start = context.current();
            sender_tx.send(Recipients::One(pk_receiver.clone()), msg2.clone(), false);

            // Receive second message (should take ~5s at 2KB/s)
            let (_sender, received_msg2) = receiver_rx.recv().await.unwrap();
            let msg2_time = context.current().duration_since(msg2_start).unwrap();
            assert_eq!(received_msg2.len(), 10_000);
            assert!(
                msg2_time >= Duration::from_millis(4999)
                    && msg2_time <= Duration::from_millis(5010),
                "Second message should take ~5s at reduced bandwidth, got {msg2_time:?}",
            );
        });
    }

    #[test]
    fn test_zero_receiver_ingress_bandwidth() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk_sender = PrivateKey::from_seed(1).public_key();
            let pk_receiver = PrivateKey::from_seed(2).public_key();

            // Register peers and establish link
            let (mut sender_tx, _) = oracle
                .control(pk_sender.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_rx) = oracle
                .control(pk_receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk_sender.clone(), pk_receiver.clone()]).await;
            oracle
                .add_link(
                    pk_sender.clone(),
                    pk_receiver.clone(),
                    Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Set sender bandwidth to 0
            oracle
                .limit_bandwidth(pk_receiver.clone(), None, Some(0))
                .await
                .unwrap();

            // Send message to receiver
            let msg1 = IoBuf::from(vec![1u8; 20_000]); // 20 KB
            let sent = sender_tx.send(Recipients::One(pk_receiver.clone()), msg1.clone(), false);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0], pk_receiver);

            // Message should not be received after 10 seconds
            select! {
                _ = receiver_rx.recv() => {
                    panic!("unexpected message");
                },
                _ = context.sleep(Duration::from_secs(10)) => {},
            }

            // Unset bandwidth
            oracle
                .limit_bandwidth(pk_receiver.clone(), None, None)
                .await
                .unwrap();

            // Message should be immediately received
            select! {
                _ = receiver_rx.recv() => {},
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("timeout");
                },
            }
        });
    }

    #[test]
    fn test_zero_sender_egress_bandwidth() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk_sender = PrivateKey::from_seed(1).public_key();
            let pk_receiver = PrivateKey::from_seed(2).public_key();

            // Register peers and establish link
            let (mut sender_tx, _) = oracle
                .control(pk_sender.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_rx) = oracle
                .control(pk_receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk_sender.clone(), pk_receiver.clone()]).await;
            oracle
                .add_link(
                    pk_sender.clone(),
                    pk_receiver.clone(),
                    Link {
                        latency: Duration::ZERO,
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Set sender bandwidth to 0
            oracle
                .limit_bandwidth(pk_sender.clone(), Some(0), None)
                .await
                .unwrap();

            // Send message to receiver
            let msg1 = IoBuf::from(vec![1u8; 20_000]); // 20 KB
            let sent = sender_tx.send(Recipients::One(pk_receiver.clone()), msg1.clone(), false);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0], pk_receiver);

            // Message should not be received after 10 seconds
            select! {
                _ = receiver_rx.recv() => {
                    panic!("unexpected message");
                },
                _ = context.sleep(Duration::from_secs(10)) => {},
            }

            // Unset bandwidth
            oracle
                .limit_bandwidth(pk_sender.clone(), None, None)
                .await
                .unwrap();

            // Message should be immediately received
            select! {
                _ = receiver_rx.recv() => {},
                _ = context.sleep(Duration::from_secs(1)) => {
                    panic!("timeout");
                },
            }
        });
    }

    /// Sends 600 messages 100ms apart over a link with 500ms latency and 500ms jitter. Returns
    /// how many arrive within 60s of the last send and the mean delay of the last tenth.
    ///
    /// `limit` names a peer by seed and the bandwidth limit set on it in both directions before
    /// the first send. With `lift`, that limit is removed after the tenth send.
    fn jittered_link_tail_delay(
        limit: Option<(u64, Option<usize>)>,
        lift: bool,
    ) -> (usize, Duration) {
        deterministic::Runner::seeded(0).start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            // Link the sender (seed 1) to the recipient (seed 2)
            let pk_sender = PrivateKey::from_seed(1).public_key();
            let pk_receiver = PrivateKey::from_seed(2).public_key();
            let (mut sender_tx, _) = oracle
                .control(pk_sender.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_, mut receiver_rx) = oracle
                .control(pk_receiver.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            track_peers(&oracle, [pk_sender.clone(), pk_receiver.clone()]).await;
            oracle
                .add_link(
                    pk_sender,
                    pk_receiver.clone(),
                    Link {
                        latency: Duration::from_millis(500),
                        jitter: Duration::from_millis(500),
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Set the bandwidth limit
            let limit = limit.map(|(seed, bps)| (PrivateKey::from_seed(seed).public_key(), bps));
            if let Some((peer, bps)) = limit.clone() {
                oracle.limit_bandwidth(peer, bps, bps).await.unwrap();
            }

            // Send the messages, each carrying its index
            let start = context.current();
            let gap = Duration::from_millis(100);
            context.child("sender").spawn(move |context| async move {
                for i in 0..600u32 {
                    context.sleep_until(start + gap * i).await;
                    if lift && i == 10 {
                        let (peer, _) = limit.clone().unwrap();
                        oracle.limit_bandwidth(peer, None, None).await.unwrap();
                    }
                    let msg = IoBuf::copy_from_slice(&i.to_be_bytes());
                    sender_tx.send(Recipients::One(pk_receiver.clone()), msg, false);
                }
            });

            // Record how long each message takes to arrive
            let deadline = start + gap * 599 + Duration::from_secs(60);
            let mut delays = Vec::new();
            while delays.len() < 600 {
                select! {
                    received = receiver_rx.recv() => {
                        let (_, msg) = received.unwrap();
                        let i = u32::from_be_bytes(msg.as_ref().try_into().unwrap());
                        delays.push(context.current().duration_since(start + gap * i).unwrap());
                    },
                    _ = context.sleep_until(deadline) => break,
                }
            }
            let tail = &delays[delays.len() * 9 / 10..];
            (
                delays.len(),
                tail.iter().sum::<Duration>() / tail.len().max(1) as u32,
            )
        })
    }

    /// Regression test for https://github.com/commonwarexyz/monorepo/issues/6061
    ///
    /// A busy link does not fall behind when a bandwidth limit is set on another peer, set to
    /// `None`, lifted, or set far above the link's traffic.
    #[test]
    fn issue_6061_regression() {
        let (arrived, baseline) = jittered_link_tail_delay(None, false);
        assert_eq!(arrived, 600);

        for (limit, lift) in [
            // Another peer, without a limit
            (Some((3, None)), false),
            // Another peer, with a limit
            (Some((3, Some(1_000))), false),
            // The sender, with a lifted limit
            (Some((1, Some(1))), true),
            // The sender, with a limit far above its traffic
            (Some((1, Some(1_000_000_000))), false),
        ] {
            let (arrived, delay) = jittered_link_tail_delay(limit, lift);
            assert_eq!(
                arrived, 600,
                "{limit:?}: all messages must arrive (tail delay {delay:?} vs {baseline:?})"
            );

            // A limit on the sender changes when the network wakes, and with it the latencies
            // drawn, so the delays agree only roughly.
            assert!(
                delay.abs_diff(baseline) < Duration::from_secs(2),
                "{limit:?}: tail delay {delay:?} must stay near baseline {baseline:?}"
            );
        }
    }

    #[test]
    fn register_peer_set() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let mut manager = oracle.manager();
            assert_eq!(manager.peer_set(0).await, None);

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            manager.track(0xFF, Set::try_from([pk1.clone(), pk2.clone()]).unwrap());

            assert_eq!(
                manager.peer_set(0xFF).await.unwrap(),
                TrackedPeers::primary(Set::try_from([pk1, pk2]).unwrap())
            );
        });
    }

    #[test]
    fn test_socket_manager() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let addr1: Address = SocketAddr::from(([127, 0, 0, 1], 4000)).into();
            let addr2: Address = SocketAddr::from(([127, 0, 0, 1], 4001)).into();

            let mut manager = oracle.socket_manager();
            manager.track(
                1,
                Map::<_, Address>::try_from([
                    (pk1.clone(), addr1.clone()),
                    (pk2.clone(), addr2.clone()),
                ])
                .unwrap(),
            );

            let peer_set = manager.peer_set(1).await.expect("peer set missing");
            let keys: Vec<_> = Vec::from(peer_set.primary.clone());
            assert_eq!(keys, vec![pk1.clone(), pk2.clone()]);

            let mut subscription = manager.subscribe().await;
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            let latest_keys: Vec<_> = Vec::from(update.latest.primary.clone());
            assert_eq!(latest_keys, vec![pk1.clone(), pk2.clone()]);
            assert!(update.latest.secondary.is_empty());
            let all_primary_keys: Vec<_> = Vec::from(update.all.primary.clone());
            assert_eq!(all_primary_keys, vec![pk1.clone(), pk2.clone()]);
            assert!(update.all.secondary.is_empty());

            manager.track(
                2,
                Map::<_, Address>::try_from([(pk2.clone(), addr2)]).unwrap(),
            );

            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 2);
            let latest_keys: Vec<_> = Vec::from(update.latest.primary);
            assert_eq!(latest_keys, vec![pk2.clone()]);
            assert!(update.latest.secondary.is_empty());
            let all_primary_keys: Vec<_> = Vec::from(update.all.primary);
            assert_eq!(all_primary_keys, vec![pk1, pk2]);
            assert!(update.all.secondary.is_empty());
        });
    }

    #[test]
    fn test_manager_track_accepts_tracked_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let mut manager = oracle.manager();

            manager.track(
                7,
                TrackedPeers::new(
                    Set::try_from([pk1.clone()]).unwrap(),
                    Set::try_from([pk2]).unwrap(),
                ),
            );

            assert_eq!(
                manager.peer_set(7).await.unwrap(),
                TrackedPeers::new(
                    Set::try_from([pk1]).unwrap(),
                    Set::try_from([PrivateKey::from_seed(2).public_key()]).unwrap(),
                )
            );
        });
    }

    #[test]
    fn test_manager_track_tracked_peers_overlap_primary_wins() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // pk2 is in both primary and secondary TrackedPeers; stored secondary is pk3 only.
            // latest and aggregate.secondary omit pk2; aggregate.primary still includes pk2.
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();
            let mut manager = oracle.manager();

            manager.track(
                9,
                TrackedPeers::new(
                    Set::try_from([pk1.clone(), pk2.clone()]).unwrap(),
                    Set::try_from([pk2.clone(), pk3.clone()]).unwrap(),
                ),
            );

            assert_eq!(
                manager.peer_set(9).await.unwrap(),
                TrackedPeers::new(
                    Set::try_from([pk1.clone(), pk2.clone()]).unwrap(),
                    Set::try_from([pk3.clone()]).unwrap(),
                )
            );

            let mut subscription = manager.subscribe().await;
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 9);
            assert!(update.latest.primary.position(&pk2).is_some());
            assert!(update.latest.secondary.position(&pk2).is_none());
            assert!(update.latest.secondary.position(&pk3).is_some());
            assert!(update.all.secondary.position(&pk2).is_none());
            assert!(update.all.primary.position(&pk2).is_some());
        });
    }

    #[test]
    fn test_socket_manager_track_accepts_addressable_tracked_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let addr1: Address = SocketAddr::from(([127, 0, 0, 1], 4000)).into();
            let addr2: Address = SocketAddr::from(([127, 0, 0, 1], 4001)).into();
            let mut manager = oracle.socket_manager();

            manager.track(
                7,
                TrackedPeers::new(
                    Map::<_, Address>::try_from([(pk1.clone(), addr1)]).unwrap(),
                    Map::<_, Address>::try_from([(pk2, addr2)]).unwrap(),
                ),
            );

            assert_eq!(
                manager.peer_set(7).await.unwrap(),
                TrackedPeers::new(
                    Set::try_from([pk1]).unwrap(),
                    Set::try_from([PrivateKey::from_seed(2).public_key()]).unwrap(),
                )
            );
        });
    }

    #[test]
    fn test_socket_manager_track_addressable_overlap_primary_wins() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Same key in primary and secondary maps; primary address and role win (secondary ignored).
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(1),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk = PrivateKey::from_seed(1).public_key();
            let addr_primary: Address = SocketAddr::from(([127, 0, 0, 1], 4000)).into();
            let addr_secondary: Address = SocketAddr::from(([127, 0, 0, 1], 5000)).into();
            let mut manager = oracle.socket_manager();
            let mut subscription = manager.subscribe().await;

            manager.track(
                11,
                TrackedPeers::new(
                    Map::<_, Address>::try_from([(pk.clone(), addr_primary.clone())]).unwrap(),
                    Map::<_, Address>::try_from([(pk.clone(), addr_secondary)]).unwrap(),
                ),
            );

            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 11);
            assert_eq!(update.latest.primary.len(), 1);
            assert!(update.latest.secondary.is_empty());
            assert!(update.all.secondary.is_empty());
            assert_eq!(update.latest.primary, Set::try_from([pk.clone()]).unwrap());
        });
    }

    #[test]
    fn test_socket_manager_with_asymmetric_addresses() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();

            // Use asymmetric addresses where ingress (dial) differs from egress (filter)
            let addr1 = Address::Asymmetric {
                ingress: Ingress::Socket(SocketAddr::from(([10, 0, 0, 1], 8080))),
                egress: SocketAddr::from(([192, 168, 1, 1], 9090)),
            };
            let addr2 = Address::Asymmetric {
                ingress: Ingress::Dns {
                    host: hostname!("node2.example.com"),
                    port: 8080,
                },
                egress: SocketAddr::from(([192, 168, 1, 2], 9090)),
            };

            let mut manager = oracle.socket_manager();
            manager.track(
                1,
                Map::<_, Address>::try_from([(pk1.clone(), addr1), (pk2.clone(), addr2)]).unwrap(),
            );

            // Verify peer set contains expected keys (addresses are ignored by simulated network)
            let peer_set = manager.peer_set(1).await.expect("peer set missing");
            let keys: Vec<_> = Vec::from(peer_set.primary);
            assert_eq!(keys, vec![pk1.clone(), pk2.clone()]);

            // Verify subscription works
            let mut subscription = manager.subscribe().await;
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            let latest_keys: Vec<_> = Vec::from(update.latest.primary);
            assert_eq!(latest_keys, vec![pk1, pk2]);
            assert!(update.latest.secondary.is_empty());
        });
    }

    #[test]
    fn test_peer_set_window_management() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2), // Only track 2 peer sets
                },
            );
            network.start();

            // Create 4 peers
            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();
            let pk4 = PrivateKey::from_seed(4).public_key();

            // Register first peer set with pk1 and pk2
            let mut manager = oracle.manager();
            manager.track(1, Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap());

            // Register channels for all peers
            let (mut sender1, _receiver1) = oracle
                .control(pk1.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut sender2, _receiver2) = oracle
                .control(pk2.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (mut sender3, _receiver3) = oracle
                .control(pk3.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_mut_sender4, _receiver4) = oracle
                .control(pk4.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Create bidirectional links between all peers
            for peer_a in &[pk1.clone(), pk2.clone(), pk3.clone(), pk4.clone()] {
                for peer_b in &[pk1.clone(), pk2.clone(), pk3.clone(), pk4.clone()] {
                    if peer_a != peer_b {
                        oracle
                            .add_link(
                                peer_a.clone(),
                                peer_b.clone(),
                                Link {
                                    latency: Duration::from_millis(1),
                                    jitter: Duration::ZERO,
                                    success_rate: probability!(1.0),
                                },
                            )
                            .await
                            .unwrap();
                    }
                }
            }

            // pk1 can broadcast to pk2, but not pk3 while pk3 is untracked.
            let recipients = sender1.available(Recipients::All).unwrap();
            assert_eq!(recipients, vec![pk2.clone()]);
            assert!(!recipients.contains(&pk3));

            // Register second peer set with pk2 and pk3
            manager.track(2, Set::try_from(vec![pk2.clone(), pk3.clone()]).unwrap());
            assert!(manager.peer_set(2).await.is_some());

            // Now pk3 is in a peer set and pk1 can broadcast to it.
            let recipients = sender1.available(Recipients::All).unwrap();
            assert!(recipients.contains(&pk3));

            // Register third peer set with pk3 and pk4 (this will evict peer set 1)
            manager.track(3, Set::try_from(vec![pk3.clone(), pk4.clone()]).unwrap());
            assert!(manager.peer_set(3).await.is_some());

            // pk1 should now be removed from all peer sets.
            let recipients = sender2.available(Recipients::All).unwrap();
            assert!(!recipients.contains(&pk1));

            // pk3 should still be reachable (in sets 2 and 3).
            assert!(recipients.contains(&pk3));

            // pk4 should be reachable (in set 3).
            let recipients = sender3.available(Recipients::All).unwrap();
            assert!(recipients.contains(&pk4));

            // Verify peer set contents
            let peer_set_2 = manager.peer_set(2).await.unwrap();
            assert!(peer_set_2.primary.position(&pk2).is_some());
            assert!(peer_set_2.primary.position(&pk3).is_some());

            let peer_set_3 = manager.peer_set(3).await.unwrap();
            assert!(peer_set_3.primary.position(&pk3).is_some());
            assert!(peer_set_3.primary.position(&pk4).is_some());

            // Peer set 1 should no longer exist
            assert!(manager.peer_set(1).await.is_none());
        });
    }

    #[test]
    fn test_connected_peers_update_after_track() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let control = oracle.control(pk1.clone());
            let (mut sender, _) = control.register(0, TEST_QUOTA).await.unwrap();

            assert!(sender.available(Recipients::All).unwrap().is_empty());

            let mut manager = oracle.manager();
            manager.track(1, Set::try_from([pk1, pk2.clone()]).unwrap());
            assert!(manager.peer_set(1).await.is_some());

            assert_eq!(
                sender.available(Recipients::All).unwrap(),
                vec![pk2.clone()]
            );

            // A second channel on the same peer shares the first channel's peer list
            let (mut second, _) = control.register(1, TEST_QUOTA).await.unwrap();
            assert_eq!(second.available(Recipients::All).unwrap(), vec![pk2]);
            control.reset_peer_sets();
            assert!(control.manager().peer_set(1).await.is_none());
            assert!(sender.available(Recipients::All).unwrap().is_empty());
            assert!(second.available(Recipients::All).unwrap().is_empty());
        });
    }

    #[test]
    fn test_sender_removed_from_peer_set_drops_message() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create a simulated network
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();
            let mut manager = oracle.manager();
            let mut subscription = manager.subscribe().await;

            // Register a peer set
            let sender_pk = PrivateKey::from_seed(1).public_key();
            let recipient_pk = PrivateKey::from_seed(2).public_key();
            manager.track(
                1,
                Set::try_from(vec![sender_pk.clone(), recipient_pk.clone()]).unwrap(),
            );
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);

            // Register channels
            let (mut sender, _) = oracle
                .control(sender_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            let (_sender2, mut receiver) = oracle
                .control(recipient_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Add link
            oracle
                .add_link(
                    sender_pk.clone(),
                    recipient_pk.clone(),
                    Link {
                        latency: Duration::from_millis(1),
                        jitter: Duration::ZERO,
                        success_rate: probability!(1.0),
                    },
                )
                .await
                .unwrap();

            // Send and confirm message
            let initial_msg = IoBuf::from(b"tracked");
            let sent = sender.send(
                Recipients::One(recipient_pk.clone()),
                initial_msg.clone(),
                false,
            );
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0], recipient_pk);
            let (_pk, received) = receiver.recv().await.unwrap();
            assert_eq!(received, initial_msg.clone());

            // Register another peer set
            let other_pk = PrivateKey::from_seed(3).public_key();
            manager.track(
                2,
                Set::try_from(vec![recipient_pk.clone(), other_pk]).unwrap(),
            );
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 2);

            // Explicit sends are accepted locally, but the network drops
            // messages from peers no longer in any peer set.
            let sent = sender.send(
                Recipients::One(recipient_pk.clone()),
                IoBuf::from(b"untracked"),
                false,
            );
            assert_eq!(sent, vec![recipient_pk.clone()]);

            // Confirm message was not delivered
            select! {
                _ = receiver.recv() => {
                    panic!("unexpected message");
                },
                _ = context.sleep(Duration::from_secs(10)) => {},
            }

            // Add a peer back to a peer set
            manager.track(
                3,
                Set::try_from(vec![sender_pk.clone(), recipient_pk.clone()]).unwrap(),
            );
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 3);

            // Send message from a peer now back in a peer set
            let sent = sender.send(
                Recipients::One(recipient_pk.clone()),
                initial_msg.clone(),
                false,
            );
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0], recipient_pk);
            let (_pk, received) = receiver.recv().await.unwrap();
            assert_eq!(received, initial_msg);
        });
    }

    /// Sends one message from `sender` to `to` and reports whether `receiver` gets it.
    async fn delivered(
        context: &deterministic::Context,
        sender: &mut impl Sender<Name = PublicKey>,
        receiver: &mut impl Receiver<Name = PublicKey>,
        to: &PublicKey,
    ) -> bool {
        sender.send(Recipients::One(to.clone()), IoBuf::from(b"ping"), false);
        select! {
            message = receiver.recv() => { message.is_ok() },
            _ = context.sleep(Duration::from_secs(1)) => { false },
        }
    }

    /// Returns the peers `sender` would reach with [`Recipients::All`].
    fn all_recipients(
        sender: &mut super::Sender<PublicKey, deterministic::Context>,
    ) -> Vec<PublicKey> {
        sender.available(Recipients::All).unwrap()
    }

    #[test]
    fn test_own_peer_sets_require_mutual_tracking() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            let (mut sender1, mut receiver1) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (mut sender2, mut receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();
            for (from, to) in [(pk1.clone(), pk2.clone()), (pk2.clone(), pk1.clone())] {
                let link = Link {
                    latency: Duration::from_millis(1),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle.add_link(from, to, link).await.unwrap();
            }

            // A network-wide peer set connects the peers it lists
            let mut global = oracle.manager();
            global.track(0, Set::try_from([pk1.clone(), pk2.clone()]).unwrap());
            assert!(global.peer_set(0).await.is_some());
            assert_eq!(all_recipients(&mut sender1), vec![pk2.clone()]);
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);

            // Resetting each peer's sets disconnects pk1 and pk2, and leaves pk3 tracking no one
            control1.reset_peer_sets();
            control2.reset_peer_sets();
            oracle.control(pk3.clone()).reset_peer_sets();
            let mut manager1 = control1.manager();
            let mut manager2 = control2.manager();
            assert!(manager2.peer_set(0).await.is_none());
            assert!(all_recipients(&mut sender1).is_empty());
            assert!(all_recipients(&mut sender2).is_empty());
            assert!(!delivered(&context, &mut sender1, &mut receiver2, &pk2).await);

            // After a reset, a peer accepts the id of a set it forgot. Tracking on one side only
            // does not connect.
            manager1.track(0, Set::try_from([pk2.clone()]).unwrap());
            manager2.track(0, Set::try_from([pk3.clone()]).unwrap());
            assert!(manager2.peer_set(0).await.is_some());
            assert!(all_recipients(&mut sender1).is_empty());
            assert!(!delivered(&context, &mut sender1, &mut receiver2, &pk2).await);
            assert!(!delivered(&context, &mut sender2, &mut receiver1, &pk1).await);

            // Peers at different peer set ids connect while each tracks the other
            manager2.track(5, Set::try_from([pk1.clone(), pk3.clone()]).unwrap());
            assert!(manager2.peer_set(5).await.is_some());
            assert_eq!(all_recipients(&mut sender1), vec![pk2.clone()]);
            assert_eq!(all_recipients(&mut sender2), vec![pk1.clone()]);
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);
            assert!(delivered(&context, &mut sender2, &mut receiver1, &pk1).await);

            // Evicting the other peer on one side disconnects both directions
            manager1.track(2, Set::try_from([pk3]).unwrap());
            assert!(manager1.peer_set(2).await.is_some());
            assert!(all_recipients(&mut sender1).is_empty());
            assert!(all_recipients(&mut sender2).is_empty());
            assert!(!delivered(&context, &mut sender1, &mut receiver2, &pk2).await);
            assert!(!delivered(&context, &mut sender2, &mut receiver1, &pk1).await);
        });
    }

    #[test]
    fn test_own_peer_sets_with_network_wide_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            let (mut sender1, mut receiver1) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (mut sender2, mut receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();
            for (from, to) in [(pk1.clone(), pk2.clone()), (pk2.clone(), pk1.clone())] {
                let link = Link {
                    latency: Duration::from_millis(1),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle.add_link(from, to, link).await.unwrap();
            }

            // pk1 tracks pk2 at id 1 through its own manager, so it ignores network-wide sets up
            // to id 1. pk2 tracks them.
            let mut manager1 = control1.manager();
            manager1.track(1, Set::try_from([pk2.clone()]).unwrap());
            let mut global = oracle.manager();

            // The network-wide set does not list pk1, so pk2 does not track it
            let pk3 = PrivateKey::from_seed(3).public_key();
            global.track(0, Set::try_from([pk3]).unwrap());
            assert!(global.peer_set(0).await.is_some());
            assert!(all_recipients(&mut sender1).is_empty());
            assert!(all_recipients(&mut sender2).is_empty());
            assert!(!delivered(&context, &mut sender1, &mut receiver2, &pk2).await);
            assert!(!delivered(&context, &mut sender2, &mut receiver1, &pk1).await);

            // A network-wide set that lists pk1 connects them in both directions. pk1 keeps its own
            // set at id 1.
            global.track(1, Set::try_from([pk1.clone()]).unwrap());
            assert!(global.peer_set(1).await.is_some());
            assert_eq!(
                manager1.peer_set(1).await.unwrap().primary,
                Set::try_from([pk2.clone()]).unwrap()
            );
            assert_eq!(all_recipients(&mut sender1), vec![pk2.clone()]);
            assert_eq!(all_recipients(&mut sender2), vec![pk1.clone()]);
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);
            assert!(delivered(&context, &mut sender2, &mut receiver1, &pk1).await);
        });
    }

    #[test]
    fn test_own_peer_sets_are_reported_separately() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();
            let mut global = oracle.manager();
            let mut own = oracle.control(pk1.clone()).manager();
            let mut global_updates = global.subscribe().await;
            let mut own_updates = own.subscribe().await;

            // A set tracked through a peer's own manager is reported for that peer alone. A clone
            // of the manager reports it too.
            own.track(1, Set::try_from([pk2.clone()]).unwrap());
            let update = own_updates.recv().await.unwrap();
            assert_eq!(update.index, 1);
            assert_eq!(update.latest.primary, Set::try_from([pk2.clone()]).unwrap());
            assert!(own.clone().peer_set(1).await.is_some());
            assert!(global.peer_set(1).await.is_none());

            // A newer network-wide set is reported for the peer beside its own sets
            global.track(3, Set::try_from([pk3.clone()]).unwrap());
            assert_eq!(global_updates.recv().await.unwrap().index, 3);
            let update = own_updates.recv().await.unwrap();
            assert_eq!(update.index, 3);
            assert_eq!(
                update.all.primary,
                Set::try_from([pk2.clone(), pk3.clone()]).unwrap()
            );

            // The peer keeps two sets, so network-wide set 3 stays beside its own set at id 5
            own.track(5, Set::try_from([pk2.clone()]).unwrap());
            let update = own_updates.recv().await.unwrap();
            assert_eq!(update.index, 5);
            assert_eq!(
                update.all.primary,
                Set::try_from([pk2.clone(), pk3.clone()]).unwrap()
            );

            // A peer ignores its own set at an id it holds and a network-wide set at an older id
            own.track(5, Set::try_from([pk3.clone()]).unwrap());
            global.track(4, Set::try_from([pk2.clone()]).unwrap());
            assert_eq!(global_updates.recv().await.unwrap().index, 4);
            assert_eq!(
                own.peer_set(5).await.unwrap().primary,
                Set::try_from([pk2.clone()]).unwrap()
            );
            assert!(own.peer_set(4).await.is_none());

            // The ignored sets send the peer's subscriber no update. Its next update is for set 6.
            global.track(6, Set::try_from([pk3.clone()]).unwrap());
            assert_eq!(own_updates.recv().await.unwrap().index, 6);

            // A socket manager for another peer keeps that peer's sets apart too. A clone of the
            // manager reports them.
            let addr: Address = SocketAddr::from(([127, 0, 0, 1], 4000)).into();
            let mut socket = oracle.control(pk2).socket_manager();
            socket.track(
                9,
                TrackedPeers::new(
                    Map::<_, Address>::try_from([(pk1.clone(), addr)]).unwrap(),
                    Map::default(),
                ),
            );
            assert_eq!(
                socket.peer_set(9).await.unwrap().primary,
                Set::try_from([pk1]).unwrap()
            );
            let mut socket_updates = socket.clone().subscribe().await;
            assert_eq!(socket_updates.recv().await.unwrap().index, 9);
            assert!(own.peer_set(9).await.is_none());
            assert!(global.peer_set(9).await.is_none());
        });
    }

    #[test]
    fn test_reset_peer_sets_starts_empty() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            let (mut sender1, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (mut sender2, mut receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();
            let link = Link {
                latency: Duration::from_millis(1),
                jitter: Duration::ZERO,
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), link)
                .await
                .unwrap();

            // Each peer tracks the other through its own manager, so they connect
            let mut manager1 = control1.manager();
            let mut manager2 = control2.manager();
            manager2.track(1, Set::try_from([pk1.clone()]).unwrap());
            manager1.track(2, Set::try_from([pk2.clone()]).unwrap());
            let mut updates = manager1.subscribe().await;
            assert_eq!(updates.recv().await.unwrap().index, 2);
            assert_eq!(all_recipients(&mut sender2), vec![pk1.clone()]);
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);

            // Another manager for the same peer shares its sets
            let mut shared = oracle.control(pk1.clone()).manager();
            assert!(shared.peer_set(2).await.is_some());
            shared.track(3, Set::try_from([pk2.clone()]).unwrap());
            assert_eq!(updates.recv().await.unwrap().index, 3);
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);

            // A reset forgets the old sets, ends their subscriptions and disconnects both sides
            control1.reset_peer_sets();
            assert!(manager1.peer_set(3).await.is_none());
            assert!(updates.recv().await.is_none());
            assert!(all_recipients(&mut sender1).is_empty());
            assert!(all_recipients(&mut sender2).is_empty());
            assert!(!delivered(&context, &mut sender1, &mut receiver2, &pk2).await);

            // An id older than the forgotten sets is accepted
            manager1.track(1, Set::try_from([pk2.clone()]).unwrap());
            assert!(manager1.peer_set(1).await.is_some());
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);
        });
    }

    #[test]
    fn test_own_peer_sets_limit_connected_peers() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(3),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            let (mut sender, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, mut receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();
            let (_, mut receiver3) = oracle
                .control(pk3.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();
            for to in [pk2.clone(), pk3.clone()] {
                let link = Link {
                    latency: Duration::from_millis(1),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle.add_link(pk1.clone(), to, link).await.unwrap();
            }

            // pk2 tracks pk1 as a secondary peer through its own manager. pk3 has no peer sets.
            let mut manager1 = control1.manager();
            let mut manager2 = control2.manager();
            manager2.track(
                1,
                TrackedPeers::new(Set::default(), Set::try_from([pk1.clone()]).unwrap()),
            );
            manager1.track(1, Set::try_from([pk2.clone(), pk3]).unwrap());
            assert!(manager1.peer_set(1).await.is_some());

            assert_eq!(all_recipients(&mut sender), vec![pk2]);
            sender.send(Recipients::All, IoBuf::from(b"ping"), false);
            assert!(receiver2.recv().await.is_ok());
            select! {
                _ = receiver3.recv() => panic!("pk3 does not track pk1"),
                _ = context.sleep(Duration::from_secs(1)) => {},
            }
        });
    }

    /// A network-wide peer set reaches a peer created after the set was tracked and a peer whose
    /// sets were reset before it.
    #[test]
    fn test_network_wide_peer_sets_reach_every_peer() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Keep three peer sets, so the first two stay tracked beside the third
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            // Track two network-wide sets before pk2 exists
            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();
            let mut global = oracle.manager();
            global.track(0, Set::try_from([pk1.clone()]).unwrap());
            global.track(1, Set::try_from([pk3]).unwrap());

            // pk2 is created by a query through its own manager and starts with both sets
            let control2 = oracle.control(pk2.clone());
            let mut manager2 = control2.manager();
            assert!(manager2.peer_set(0).await.is_some());
            assert!(manager2.peer_set(1).await.is_some());

            // Register the peers and link them in both directions
            let control1 = oracle.control(pk1.clone());
            let (mut sender1, mut receiver1) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (mut sender2, mut receiver2) = control2.register(0, TEST_QUOTA).await.unwrap();
            for (from, to) in [(pk1.clone(), pk2.clone()), (pk2.clone(), pk1.clone())] {
                let link = Link {
                    latency: Duration::from_millis(1),
                    jitter: Duration::ZERO,
                    success_rate: probability!(1.0),
                };
                oracle.add_link(from, to, link).await.unwrap();
            }

            // No set lists pk2, so pk1 does not track it
            assert!(!delivered(&context, &mut sender2, &mut receiver1, &pk1).await);

            // A set that lists only pk2 connects them, because pk2 still tracks pk1 through set 0
            global.track(2, Set::try_from([pk2.clone()]).unwrap());
            assert!(global.peer_set(2).await.is_some());
            assert!(delivered(&context, &mut sender2, &mut receiver1, &pk1).await);
            assert!(delivered(&context, &mut sender1, &mut receiver2, &pk2).await);

            // Resetting pk2 empties its sets, so it stops tracking pk1. The network-wide sets stay.
            control2.reset_peer_sets();
            assert!(manager2.peer_set(2).await.is_none());
            assert!(global.peer_set(2).await.is_some());
            assert!(!delivered(&context, &mut sender2, &mut receiver1, &pk1).await);

            // The next network-wide set reaches the reset peer and reconnects them
            global.track(3, Set::try_from([pk1.clone(), pk2.clone()]).unwrap());
            assert!(global.peer_set(3).await.is_some());
            assert!(delivered(&context, &mut sender2, &mut receiver1, &pk1).await);
        });
    }

    #[test]
    fn test_subscribe_to_peer_sets() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
            );
            network.start();

            // Subscribe to peer set updates
            let mut manager = oracle.manager();
            let mut subscription = manager.subscribe().await;

            // Create peers
            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let pk3 = PrivateKey::from_seed(3).public_key();

            // Register first peer set
            manager.track(1, Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap());

            // Verify we receive the notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            assert_eq!(
                update.latest.primary,
                Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap()
            );
            assert!(update.latest.secondary.is_empty());
            assert_eq!(
                update.all.primary,
                Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap()
            );
            assert!(update.all.secondary.is_empty());

            // Register second peer set
            manager.track(2, Set::try_from(vec![pk2.clone(), pk3.clone()]).unwrap());

            // Verify we receive the notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 2);
            assert_eq!(
                update.latest.primary,
                Set::try_from(vec![pk2.clone(), pk3.clone()]).unwrap()
            );
            assert!(update.latest.secondary.is_empty());
            assert_eq!(
                update.all.primary,
                vec![pk1.clone(), pk2.clone(), pk3.clone()]
                    .try_into()
                    .unwrap()
            );
            assert!(update.all.secondary.is_empty());

            // Register third peer set
            manager.track(3, Set::try_from(vec![pk1.clone(), pk3.clone()]).unwrap());

            // Verify we receive the notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 3);
            assert_eq!(
                update.latest.primary,
                Set::try_from(vec![pk1.clone(), pk3.clone()]).unwrap()
            );
            assert!(update.latest.secondary.is_empty());
            assert_eq!(
                update.all.primary,
                vec![pk1.clone(), pk2.clone(), pk3.clone()]
                    .try_into()
                    .unwrap()
            );
            assert!(update.all.secondary.is_empty());

            // Register fourth peer set
            manager.track(4, Set::try_from(vec![pk1.clone(), pk3.clone()]).unwrap());

            // Verify we receive the notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 4);
            assert_eq!(
                update.latest.primary,
                Set::try_from(vec![pk1.clone(), pk3.clone()]).unwrap()
            );
            assert!(update.latest.secondary.is_empty());
            assert_eq!(
                update.all.primary,
                Set::try_from(vec![pk1.clone(), pk3.clone()]).unwrap()
            );
            assert!(update.all.secondary.is_empty());
        });
    }

    #[test]
    fn test_multiple_subscriptions() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            // Create multiple subscriptions
            let mut manager = oracle.manager();
            let mut subscription1 = manager.subscribe().await;
            let mut subscription2 = manager.subscribe().await;
            let mut subscription3 = manager.subscribe().await;

            // Create peers
            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();

            // Register a peer set
            manager.track(1, Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap());

            // Verify all subscriptions receive the notification
            let update1 = subscription1.recv().await.unwrap();
            let update2 = subscription2.recv().await.unwrap();
            let update3 = subscription3.recv().await.unwrap();

            assert_eq!(update1.index, 1);
            assert_eq!(update2.index, 1);
            assert_eq!(update3.index, 1);

            // Drop one subscription
            drop(subscription2);

            // Register another peer set
            manager.track(2, Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap());

            // Verify remaining subscriptions still receive notifications
            let update1 = subscription1.recv().await.unwrap();
            let update3 = subscription3.recv().await.unwrap();

            assert_eq!(update1.index, 2);
            assert_eq!(update3.index, 2);
        });
    }

    #[test]
    fn test_subscription_includes_self_when_registered() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(2),
                },
            );
            network.start();

            // Create "self" and "other" peers
            let self_pk = PrivateKey::from_seed(0).public_key();
            let other_pk = PrivateKey::from_seed(1).public_key();

            // Register a channel for self (this creates the peer in the network)
            let (_sender, _receiver) = oracle
                .control(self_pk.clone())
                .register(0, TEST_QUOTA)
                .await
                .unwrap();

            // Subscribe to peer set updates
            let mut manager = oracle.manager();
            let mut subscription = manager.subscribe().await;

            // Register a peer set that does NOT include self
            manager.track(1, Set::try_from(vec![other_pk.clone()]).unwrap());

            // Receive subscription notification
            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 1);
            assert_eq!(update.latest.primary.len(), 1);
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary.len(), 1);
            assert!(update.all.secondary.is_empty());

            // Self should NOT be in the latest primary set
            assert!(
                update.latest.primary.position(&self_pk).is_none(),
                "latest primary set should not include self"
            );
            assert!(
                update.latest.primary.position(&other_pk).is_some(),
                "latest primary set should include other"
            );

            // Self should NOT be in the peer set (not tracked)
            assert!(
                update.all.primary.position(&self_pk).is_none(),
                "peer set should not include self"
            );
            assert!(
                update.all.primary.position(&other_pk).is_some(),
                "peer set should include other"
            );

            // Now register a peer set that DOES include self
            manager.track(
                2,
                Set::try_from(vec![self_pk.clone(), other_pk.clone()]).unwrap(),
            );

            let update = subscription.recv().await.unwrap();
            assert_eq!(update.index, 2);
            assert_eq!(update.latest.primary.len(), 2);
            assert!(update.latest.secondary.is_empty());
            assert_eq!(update.all.primary.len(), 2);
            assert!(update.all.secondary.is_empty());

            // Both peers should be in the latest primary set
            assert!(
                update.latest.primary.position(&self_pk).is_some(),
                "latest primary set should include self"
            );
            assert!(
                update.latest.primary.position(&other_pk).is_some(),
                "latest primary set should include other"
            );

            // Both peers should be in the peer set
            assert!(
                update.all.primary.position(&self_pk).is_some(),
                "peer set should include self"
            );
            assert!(
                update.all.primary.position(&other_pk).is_some(),
                "peer set should include other"
            );
        });
    }

    #[test]
    fn test_rate_limiting() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            // Create two public keys
            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();

            let (network, oracle) =
                Network::new_with_peers(context.child("network"), cfg, [pk1.clone(), pk2.clone()])
                    .await;
            network.start();

            // Register with a very restrictive quota: 1 message per second
            let restrictive_quota = Quota::per_second(NZU32!(1));
            let control1 = oracle.control(pk1.clone());
            let (mut sender, _) = control1.register(0, restrictive_quota).await.unwrap();
            let control2 = oracle.control(pk2.clone());
            let (_, mut receiver) = control2.register(0, TEST_QUOTA).await.unwrap();

            // Add bidirectional links
            let link = ingress::Link {
                latency: Duration::from_millis(0),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), link.clone())
                .await
                .unwrap();
            oracle.add_link(pk2.clone(), pk1, link).await.unwrap();

            // First message should succeed immediately
            let msg1 = IoBuf::from(b"message1");
            let result1 = sender.send(Recipients::One(pk2.clone()), msg1.clone(), false);
            assert_eq!(result1.len(), 1, "first message should be sent");

            // Verify first message is received
            let (_, received1) = receiver.recv().await.unwrap();
            assert_eq!(received1, msg1);

            // Second message should be rate-limited (quota is 1/sec, no time has passed)
            let msg2 = IoBuf::from(b"message2");
            let result2 = sender.send(Recipients::One(pk2.clone()), msg2.clone(), false);
            assert_eq!(
                result2.len(),
                0,
                "second message should be rate-limited (skipped)"
            );

            // Advance time by 1 second to allow the rate limiter to reset
            context.sleep(Duration::from_secs(1)).await;

            // Third message should succeed after waiting
            let msg3 = IoBuf::from(b"message3");
            let result3 = sender.send(Recipients::One(pk2.clone()), msg3.clone(), false);
            assert_eq!(result3.len(), 1, "third message should be sent after wait");

            // Verify third message is received
            let (_, received3) = receiver.recv().await.unwrap();
            assert_eq!(received3, msg3);
        });
    }

    #[test]
    fn test_blocked_subscription_tracks_block_and_unblock() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();
            let (network, oracle) =
                Network::new_with_peers(context.child("network"), cfg, [pk1.clone(), pk2.clone()])
                    .await;
            network.start();

            // A new subscription starts with the current, empty set.
            let mut control1 = oracle.control(pk1.clone());
            let mut blocked = control1.blocked();
            assert!(blocked.next().await.unwrap().iter().next().is_none());

            // Blocking publishes the peer to the blocker's subscribers only.
            crate::block_peer(&mut control1, pk2.clone());
            assert_eq!(
                blocked
                    .next()
                    .await
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>(),
                vec![pk2.clone()]
            );
            let mut control2 = oracle.control(pk2.clone());
            crate::block_peer(&mut control2, pk1.clone());

            // Neither the other peer's block nor a repeated block reaches pk1's
            // subscription, since pk1's set is unchanged.
            crate::block_peer(&mut control1, pk2.clone());
            assert_eq!(oracle.blocked().await.unwrap().len(), 2);
            assert!(blocked.try_recv().is_err());

            // Lifting the block publishes the empty set again.
            oracle.unblock(pk1.clone(), pk2.clone()).await.unwrap();
            assert!(blocked.next().await.unwrap().iter().next().is_none());
            assert_eq!(oracle.blocked().await.unwrap(), vec![(pk2, pk1)]);
        });
    }

    #[test]
    fn test_operations_after_shutdown_do_not_panic() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let cfg = Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            // Create peers
            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();

            let (network, oracle) =
                Network::new_with_peers(context.child("network"), cfg, [pk1.clone(), pk2.clone()])
                    .await;
            let handle = network.start();
            let mut manager = oracle.manager();

            // Register channels
            let control1 = oracle.control(pk1.clone());
            let (mut sender, _receiver) = control1.register(0, TEST_QUOTA).await.unwrap();

            // Add link
            let link = ingress::Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), link.clone())
                .await
                .unwrap();
            wait_for_task_count(&context, "network", |count| count > 0).await;

            // Abort the network
            handle.abort();
            let _ = handle.await;
            wait_for_task_count(&context, "network", |count| count == 0).await;

            // Sending messages should not panic and should return empty
            let msg = IoBuf::from(b"test");
            let result = sender.send(Recipients::One(pk2.clone()), msg, false);
            assert!(result.is_empty(), "send after shutdown should return empty");

            // Manager operations should not panic
            manager.track(1, Set::try_from([pk1.clone()]).unwrap());
            let _ = manager.peer_set(0).await;
            let _ = manager.subscribe().await;

            // Oracle operations should not panic
            let _ = oracle
                .add_link(pk1.clone(), pk2.clone(), link.clone())
                .await;
            let _ = oracle.remove_link(pk1.clone(), pk2.clone()).await;
            let _ = oracle.blocked().await;

            // Control operations should not panic
            let _ = control1.register(1, TEST_QUOTA).await;
        });
    }

    fn clean_shutdown(seed: u64) {
        let cfg = deterministic::Config::default()
            .with_seed(seed)
            .with_timeout(Some(Duration::from_secs(30)));
        let executor = deterministic::Runner::new(cfg);
        executor.start(|context| async move {
            let cfg = Config {
                max_size: 1024 * 1024,
                max_peers_per_set: NZUsize!(2),
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(3),
            };
            // Create peers
            let pk1 = ed25519::PrivateKey::from_seed(1).public_key();
            let pk2 = ed25519::PrivateKey::from_seed(2).public_key();

            let (network, oracle) =
                Network::new_with_peers(context.child("network"), cfg, [pk1.clone(), pk2.clone()])
                    .await;
            let handle = network.start();

            // Register channels
            let control1 = oracle.control(pk1.clone());
            let control2 = oracle.control(pk2.clone());
            let (mut sender, _) = control1.register(0, TEST_QUOTA).await.unwrap();
            let (_, mut receiver) = control2.register(0, TEST_QUOTA).await.unwrap();

            // Add bidirectional links
            let link = ingress::Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            oracle
                .add_link(pk1.clone(), pk2.clone(), link.clone())
                .await
                .unwrap();
            oracle
                .add_link(pk2.clone(), pk1.clone(), link)
                .await
                .unwrap();

            // Wait until the network has started at least one task.
            wait_for_task_count(&context, "network", |count| count > 0).await;
            let running_before = count_running_tasks(&context, "network");
            assert!(
                running_before > 0,
                "at least one network task should be running"
            );

            // Send and receive a message to verify network is functional
            let msg = IoBuf::from(b"test_message");
            let result = sender.send(Recipients::One(pk2.clone()), msg.clone(), false);
            assert_eq!(result.len(), 1, "message should be sent");

            let (_, received) = receiver.recv().await.unwrap();
            assert_eq!(received, msg, "message should be received");

            // Abort the network
            handle.abort();
            let _ = handle.await;

            // Wait until task shutdown is reflected in the metrics.
            wait_for_task_count(&context, "network", |count| count == 0).await;
            let running_after = count_running_tasks(&context, "network");
            assert_eq!(
                running_after, 0,
                "all network tasks should be stopped, but {running_after} still running"
            );
        });
    }

    #[test]
    fn test_clean_shutdown() {
        for seed in 0..25 {
            clean_shutdown(seed);
        }
    }

    #[test]
    fn test_socket_manager_overwrite() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Create simulated network with peer set tracking
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            // Generate keys
            let pk1 = PrivateKey::from_seed(1).public_key();
            let pk2 = PrivateKey::from_seed(2).public_key();
            let _pk3 = PrivateKey::from_seed(3).public_key();

            let mut socket_manager = oracle.socket_manager();

            // Simulated network ignores addresses, so overwrite is a no-op
            let addr: Address = "127.0.0.1:8000".parse::<SocketAddr>().unwrap().into();

            // Register a peer set
            socket_manager.track(
                0,
                Map::<PublicKey, Address>::try_from([
                    (
                        pk1.clone(),
                        "127.0.0.1:8001".parse::<SocketAddr>().unwrap().into(),
                    ),
                    (pk2, "127.0.0.1:8002".parse::<SocketAddr>().unwrap().into()),
                ])
                .unwrap(),
            );

            // overwrite is a no-op for simulated network (addresses not used)
            socket_manager.overwrite([(pk1, addr)].try_into().unwrap());
        });
    }

    #[test]
    fn test_subscribe_returns_current_peer_set() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                Config {
                    max_size: 1024 * 1024,
                    max_peers_per_set: NZUsize!(2),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                },
            );
            network.start();

            // Create peers and track them
            let pk1 = PrivateKey::from_seed(0).public_key();
            let pk2 = PrivateKey::from_seed(1).public_key();
            let peers = ordered::Set::try_from(vec![pk1.clone(), pk2.clone()]).unwrap();

            let mut manager = oracle.manager();
            Manager::track(&mut manager, 0, peers.clone());

            // Subscribe after tracking. The current peer set should be
            // available immediately on the subscription channel.
            let mut subscription = Provider::subscribe(&mut manager).await;
            let update = subscription
                .try_recv()
                .expect("current peer set should be available immediately after subscribe");
            assert_eq!(update.index, 0);
            assert_eq!(update.latest.primary, peers);
            assert!(update.latest.secondary.is_empty());
        });
    }
}
