//! Actor responsible for dialing peers and establishing connections.

use crate::authenticated::{
    Mailbox, Suite,
    discovery::{
        actors::{
            spawner,
            tracker::{self, Metadata, Reservation},
        },
        metrics,
    },
    stream::Config as StreamConfig,
};
use commonware_macros::{select, select_loop};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Network, Resolver, SinkOf, Spawner, StreamOf, spawn_cell,
    telemetry::metrics::{CounterFamily, MetricsExt as _},
};
use commonware_stream::Upgrader;
use commonware_utils::{Array, SystemTimeExt};
use rand::seq::{IndexedRandom, SliceRandom};
use rand_core::CryptoRng;
use std::{sync::Arc, time::Duration};
use tracing::debug;

// Mailbox for the spawner actor.
type SupervisorMailbox<E, U> = Mailbox<
    spawner::Message<
        <U as Upgrader>::Sender<StreamOf<E>, SinkOf<E>>,
        <U as Upgrader>::Receiver<StreamOf<E>, SinkOf<E>>,
        <U as Upgrader>::Name,
        <U as Upgrader>::Suite,
    >,
>;

/// Configuration for the dialer actor.
pub struct Config<U: Upgrader> {
    /// Settings for authenticating and wrapping connections.
    pub stream: Arc<StreamConfig<U>>,

    /// Maximum duration of an outbound dial attempt.
    pub dial_timeout: Duration,

    /// The frequency at which to dial a single peer from the queue. This also limits the rate at
    /// which we attempt to dial peers in general.
    pub dial_frequency: Duration,

    /// The maximum interval between tracker queries when the queue is empty. The dialer queries
    /// sooner when the tracker reports an earlier time at which a waiting peer becomes dialable.
    /// A peer that becomes dialable for another reason, such as a newly tracked peer set, waits
    /// for the next query.
    pub peer_connection_cooldown: Duration,

    /// Whether to allow dialing private IP addresses after DNS resolution.
    pub allow_private_ips: bool,
}

/// Actor responsible for dialing peers and establishing outgoing connections.
pub struct Actor<E: Spawner + Clock + Network + Resolver + Metrics, U: Upgrader>
where
    U::Name: Array,
{
    context: ContextCell<E>,

    /// The list of peers to dial.
    queue: Vec<U::Name>,

    stream: Arc<StreamConfig<U>>,
    dial_timeout: Duration,
    dial_frequency: Duration,
    peer_connection_cooldown: Duration,
    allow_private_ips: bool,

    /// The number of dial attempts made to each peer.
    attempts: CounterFamily<metrics::Peer<U::Name>>,
}

impl<E: Spawner + Clock + Network + Resolver + CryptoRng + Metrics, U: Upgrader> Actor<E, U>
where
    U::Name: Array,
    U::Suite: Suite,
{
    pub fn new(context: E, cfg: Config<U>) -> Self {
        let attempts = context.family("attempts", "The number of dial attempts made to each peer");
        Self {
            context: ContextCell::new(context),
            queue: Vec::new(),
            stream: cfg.stream,
            dial_timeout: cfg.dial_timeout,
            dial_frequency: cfg.dial_frequency,
            peer_connection_cooldown: cfg.peer_connection_cooldown,
            allow_private_ips: cfg.allow_private_ips,
            attempts,
        }
    }

    /// Dial a peer for which we have a reservation, under the suite registered for it.
    fn dial_peer(
        &mut self,
        reservation: Reservation<U::Name>,
        suite: U::Suite,
        supervisor: &mut SupervisorMailbox<E, U>,
    ) {
        // Extract metadata from the reservation
        let Metadata::Dialer(peer, ingress) = reservation.metadata().clone() else {
            unreachable!("unexpected reservation metadata");
        };

        // Increment metrics.
        self.attempts.get_or_create_by(&peer).inc();

        // Spawn dialer to connect to peer
        self.context.child("dialer").spawn({
            let stream = self.stream.clone();
            let mut supervisor = supervisor.clone();
            let allow_private_ips = self.allow_private_ips;
            let dial_timeout = self.dial_timeout;
            move |mut context| async move {
                let timeout = context.sleep(dial_timeout);
                let dial = async {
                    // Resolve ingress to socket addresses (filtered by private IP policy)
                    let addresses: Vec<_> = ingress
                        .resolve_filtered(&context, allow_private_ips)
                        .await
                        .map(Iterator::collect)
                        .unwrap_or_default();
                    let Some(&address) = addresses.choose(&mut context) else {
                        debug!(?ingress, "failed to resolve or no valid addresses");
                        return;
                    };

                    // Attempt to dial peer
                    let (sink, raw_stream) = match context.dial(address).await {
                        Ok(connection) => connection,
                        Err(err) => {
                            debug!(?err, "failed to dial peer");
                            return;
                        }
                    };
                    debug!(?peer, ?ingress, "dialed peer");

                    // Upgrade connection
                    let connection = stream
                        .dial(context, peer.clone(), suite.clone(), raw_stream, sink)
                        .await;
                    let connection = match connection {
                        Ok(connection) => connection,
                        Err(err) => {
                            debug!(?err, ?peer, ?suite, "failed to upgrade connection");
                            return;
                        }
                    };
                    debug!(?peer, ?ingress, "upgraded connection");

                    // Start peer to handle messages
                    let _ = supervisor.spawn(connection, reservation, suite);
                };

                select! {
                    _ = dial => {},
                    _ = timeout => {
                        debug!(?peer, ?ingress, "dial attempt timed out");
                    },
                }
            }
        });
    }

    /// Start the dialer actor. `G` is the signature of an address record.
    pub fn start<G: Send + 'static>(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite, G>,
        supervisor: SupervisorMailbox<E, U>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, supervisor))
    }

    async fn run<G: Send + 'static>(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite, G>,
        mut supervisor: SupervisorMailbox<E, U>,
    ) {
        let mut dial_deadline = self.context.current();
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping dialer");
            },
            _ = self.context.sleep_until(dial_deadline) => {
                // Refill the queue if empty.
                let now = self.context.current();
                let mut next_query_at = None;
                if self.queue.is_empty() {
                    let dialable = tracker.dialable().await;
                    self.queue = dialable.peers;
                    self.queue.shuffle(self.context.as_mut());
                    next_query_at = dialable.next_query_at;
                }

                // Set next deadline.
                dial_deadline = if self.queue.is_empty() {
                    let min = now + self.dial_frequency;
                    let max = now
                        .saturating_add_ext(self.peer_connection_cooldown)
                        .max(min);
                    next_query_at.unwrap_or(max).clamp(min, max)
                } else {
                    now + self.dial_frequency
                };

                // Pop through peers until we can reserve and dial one.
                while let Some(peer) = self.queue.pop() {
                    if let Some((reservation, suite)) = tracker.dial(peer).await {
                        self.dial_peer(reservation, suite, &mut supervisor);
                        break;
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Ingress,
        authenticated::{
            dialing::Dialable,
            discovery::actors::tracker::{Metadata, ingress::Releaser},
        },
    };
    use commonware_actor::mailbox;
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer as _,
        ed25519::{PrivateKey, PublicKey, Signature},
    };
    use commonware_macros::select;
    use commonware_runtime::{Clock, Runner, Supervisor as _, deterministic};
    use commonware_stream::{
        SakeCupsSuite,
        cups::{self, Cups},
        sake::{self, Sake},
        utils::Timeout,
    };
    use commonware_utils::NZUsize;
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };

    #[test]
    fn test_dial_timeout_releases_reservation() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let peer = PrivateKey::from_seed(1).public_key();
            let address = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8000);
            let dial_timeout = Duration::from_millis(100);

            // The deterministic network completes the transport dial immediately, but retaining
            // the listener without accepting leaves the handshake pending.
            let _listener = context
                .bind(address)
                .await
                .expect("Failed to bind listener");
            let mut dialer = Actor::new(
                context.child("dialer"),
                Config {
                    stream: Arc::new(StreamConfig::new(
                        Timeout::new(
                            Cups::<_, ChaCha20Poly1305>::new(
                                Sake::new(
                                    signer.public_key(),
                                    Duration::from_secs(5),
                                    Duration::from_secs(10),
                                )
                                .with(
                                    signer,
                                    sake::X25519,
                                    sake::Version::V1,
                                ),
                                cups::Version::V1,
                            ),
                            Duration::from_secs(5),
                        ),
                        b"test",
                        1024,
                    )),
                    dial_timeout,
                    dial_frequency: Duration::from_secs(1),
                    peer_connection_cooldown: Duration::from_secs(60),
                    allow_private_ips: true,
                },
            );

            let (releaser, mut releases) = mailbox::new::<tracker::Message<PublicKey, (), Signature>>(
                context.child("releaser"),
                NZUsize!(1),
            );
            let ingress = Ingress::from(address);
            let reservation = Reservation::new(
                Metadata::Dialer(peer.clone(), ingress),
                0,
                Releaser::new(releaser),
            );
            let (mut supervisor, _supervisor_rx) =
                Mailbox::<spawner::Message<_, _, PublicKey, _>>::new(
                    context.child("supervisor_mailbox"),
                    NZUsize!(1),
                );

            let start = context.current();
            dialer.dial_peer(
                reservation,
                SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519),
                &mut supervisor,
            );

            // The outer dial timeout must cancel the pending handshake and drop its reservation
            // before the much longer handshake timeout can fire.
            let deadline = start + dial_timeout * 2;
            let message = select! {
                message = releases.recv() => message.expect("Releaser mailbox closed"),
                _ = context.sleep_until(deadline) => panic!("Dial reservation was not released"),
            };
            let tracker::Message::Release { metadata, .. } = message else {
                panic!("Unexpected releaser message");
            };

            assert_eq!(metadata.public_key(), &peer);
            assert!(
                context.current().duration_since(start).unwrap() >= dial_timeout,
                "Reservation released before the dial timeout"
            );
        });
    }

    #[test]
    fn test_dialer_dials_one_peer_per_tick() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let dial_frequency = Duration::from_millis(100);

            let dialer_cfg = Config {
                stream: Arc::new(StreamConfig::new(
                    Timeout::new(
                        Cups::<_, ChaCha20Poly1305>::new(
                            Sake::new(
                                signer.public_key(),
                                Duration::from_secs(5),
                                Duration::from_secs(10),
                            )
                            .with(
                                signer,
                                sake::X25519,
                                sake::Version::V1,
                            ),
                            cups::Version::V1,
                        ),
                        Duration::from_secs(5),
                    ),
                    b"test",
                    1024,
                )),
                dial_timeout: Duration::from_secs(15),
                dial_frequency,
                peer_connection_cooldown: Duration::from_secs(60),
                allow_private_ips: true,
            };

            let dialer = Actor::new(context.child("dialer"), dialer_cfg);

            let (tracker_mailbox, mut tracker_rx) =
                mailbox::new::<tracker::Message<PublicKey, _, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            // Create a releaser for reservations
            let (sender, _receiver) = mailbox::new::<tracker::Message<PublicKey, (), Signature>>(
                context.child("releaser"),
                NZUsize!(1024),
            );
            let releaser = Releaser::new(sender);

            // Generate 10 peers
            let peers: Vec<PublicKey> = (0..10)
                .map(|i| PrivateKey::from_seed(i).public_key())
                .collect();

            // Create a supervisor that just drops spawn messages
            let (supervisor, mut supervisor_rx) =
                Mailbox::<spawner::Message<_, _, PublicKey, _>>::new(
                    context.child("supervisor_mailbox"),
                    NZUsize!(100),
                );
            context
                .child("supervisor")
                .spawn(|_| async move { while supervisor_rx.recv().await.is_some() {} });

            // Start the dialer
            let _handle = dialer.start(tracker::Mailbox::new(tracker_mailbox), supervisor);

            // Handle messages until deadline, counting dial attempts
            let mut dial_count = 0;
            let deadline = context.current() + dial_frequency * 3;
            loop {
                select! {
                    msg = tracker_rx.recv() => match msg {
                        Some(tracker::Message::Dialable { responder }) => {
                            let _ = responder.send(Dialable {
                                peers: peers.clone(),
                                next_query_at: Some(context.current()),
                            });
                        }
                        Some(tracker::Message::Dial {
                            public_key,
                            reservation,
                        }) => {
                            dial_count += 1;
                            let ingress: Ingress =
                                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8000).into();
                            let suite = SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519);
                            let metadata = Metadata::Dialer(public_key, ingress);
                            let res = tracker::Reservation::new(metadata, 0, releaser.clone());
                            let _ = reservation.send(Some((res, suite)));
                        }
                        _ => {}
                    },
                    _ = context.sleep_until(deadline) => break,
                }
            }

            // Should have dialed ~3 peers (one per tick), not all 10 at once
            assert!(
                (2..=4).contains(&dial_count),
                "expected 2-4 dial attempts (one per tick), got {}",
                dial_count
            );
        });
    }

    #[test]
    fn test_dialer_uses_tracker_next_query_deadline() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let dial_frequency = Duration::from_millis(500);

            let dialer = Actor::new(
                context.child("dialer"),
                Config {
                    stream: Arc::new(StreamConfig::new(
                        Timeout::new(
                            Cups::<_, ChaCha20Poly1305>::new(
                                Sake::new(
                                    signer.public_key(),
                                    Duration::from_secs(5),
                                    Duration::from_secs(10),
                                )
                                .with(
                                    signer,
                                    sake::X25519,
                                    sake::Version::V1,
                                ),
                                cups::Version::V1,
                            ),
                            Duration::from_secs(5),
                        ),
                        b"test",
                        1024,
                    )),
                    dial_timeout: Duration::from_secs(15),
                    dial_frequency,
                    peer_connection_cooldown: dial_frequency,
                    allow_private_ips: true,
                },
            );

            let (tracker_mailbox, mut tracker_rx) =
                mailbox::new::<tracker::Message<PublicKey, _, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );
            let (supervisor, mut supervisor_rx) =
                Mailbox::<spawner::Message<_, _, PublicKey, _>>::new(
                    context.child("supervisor_mailbox"),
                    NZUsize!(100),
                );
            context
                .child("supervisor")
                .spawn(|_| async move { while supervisor_rx.recv().await.is_some() {} });

            let _handle = dialer.start(tracker::Mailbox::new(tracker_mailbox), supervisor);

            // Tracker reports next_query_at=100ms, which is shorter than
            // dial_frequency=500ms. The dialer should clamp to dial_frequency,
            // so we only get 1 refresh in 350ms instead of 3-4.
            let mut refresh_count = 0;
            let deadline = context.current() + Duration::from_millis(350);
            loop {
                select! {
                    msg = tracker_rx.recv() => {
                        if let Some(tracker::Message::Dialable { responder }) = msg {
                            refresh_count += 1;
                            let _ = responder.send(Dialable {
                                peers: Vec::new(),
                                next_query_at: Some(context.current() + Duration::from_millis(100)),
                            });
                        }
                    },
                    _ = context.sleep_until(deadline) => break,
                }
            }

            assert_eq!(
                refresh_count, 1,
                "expected 1 refresh (clamped to dial_frequency), got {}",
                refresh_count
            );
        });
    }

    #[test]
    fn test_dialer_drains_queue_at_dial_frequency() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let dial_frequency = Duration::from_millis(100);

            let dialer = Actor::new(
                context.child("dialer"),
                Config {
                    stream: Arc::new(StreamConfig::new(
                        Timeout::new(
                            Cups::<_, ChaCha20Poly1305>::new(
                                Sake::new(
                                    signer.public_key(),
                                    Duration::from_secs(5),
                                    Duration::from_secs(10),
                                )
                                .with(
                                    signer,
                                    sake::X25519,
                                    sake::Version::V1,
                                ),
                                cups::Version::V1,
                            ),
                            Duration::from_secs(5),
                        ),
                        b"test",
                        1024,
                    )),
                    dial_timeout: Duration::from_secs(15),
                    dial_frequency,
                    peer_connection_cooldown: Duration::from_secs(60),
                    allow_private_ips: true,
                },
            );

            let (tracker_mailbox, mut tracker_rx) =
                mailbox::new::<tracker::Message<PublicKey, _, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );

            let (sender, _receiver) = mailbox::new::<tracker::Message<PublicKey, (), Signature>>(
                context.child("releaser"),
                NZUsize!(1024),
            );
            let releaser = Releaser::new(sender);

            let peers: Vec<PublicKey> = (0..3)
                .map(|i| PrivateKey::from_seed(i).public_key())
                .collect();

            let (supervisor, mut supervisor_rx) =
                Mailbox::<spawner::Message<_, _, PublicKey, _>>::new(
                    context.child("supervisor_mailbox"),
                    NZUsize!(100),
                );
            context
                .child("supervisor")
                .spawn(|_| async move { while supervisor_rx.recv().await.is_some() {} });

            let _handle = dialer.start(tracker::Mailbox::new(tracker_mailbox), supervisor);

            let mut dial_count = 0;
            let deadline = context.current() + Duration::from_millis(250);
            loop {
                select! {
                    msg = tracker_rx.recv() => match msg {
                        Some(tracker::Message::Dialable { responder }) => {
                            let _ = responder.send(Dialable {
                                peers: peers.clone(),
                                next_query_at: None,
                            });
                        }
                        Some(tracker::Message::Dial {
                            public_key,
                            reservation,
                        }) => {
                            dial_count += 1;
                            let ingress: Ingress =
                                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8000).into();
                            let suite = SakeCupsSuite::keyed::<PublicKey, _>(sake::X25519);
                            let metadata = Metadata::Dialer(public_key, ingress);
                            let res = tracker::Reservation::new(metadata, 0, releaser.clone());
                            let _ = reservation.send(Some((res, suite)));
                        }
                        _ => {}
                    },
                    _ = context.sleep_until(deadline) => break,
                }
            }

            assert_eq!(
                dial_count, 3,
                "expected queued peers to drain at dial_frequency, got {} dials",
                dial_count
            );
        });
    }

    #[test]
    fn test_dialer_does_not_panic_when_dial_frequency_exceeds_peer_connection_cooldown() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let dial_frequency = Duration::from_millis(200);

            let dialer = Actor::new(
                context.child("dialer"),
                Config {
                    stream: Arc::new(StreamConfig::new(
                        Timeout::new(
                            Cups::<_, ChaCha20Poly1305>::new(
                                Sake::new(
                                    signer.public_key(),
                                    Duration::from_secs(5),
                                    Duration::from_secs(10),
                                )
                                .with(
                                    signer,
                                    sake::X25519,
                                    sake::Version::V1,
                                ),
                                cups::Version::V1,
                            ),
                            Duration::from_secs(5),
                        ),
                        b"test",
                        1024,
                    )),
                    dial_timeout: Duration::from_secs(15),
                    dial_frequency,
                    peer_connection_cooldown: Duration::from_millis(50),
                    allow_private_ips: true,
                },
            );

            let (tracker_mailbox, mut tracker_rx) =
                mailbox::new::<tracker::Message<PublicKey, _, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );
            let (supervisor, mut supervisor_rx) =
                Mailbox::<spawner::Message<_, _, PublicKey, _>>::new(
                    context.child("supervisor_mailbox"),
                    NZUsize!(100),
                );
            context
                .child("supervisor")
                .spawn(|_| async move { while supervisor_rx.recv().await.is_some() {} });

            let _handle = dialer.start(tracker::Mailbox::new(tracker_mailbox), supervisor);

            let mut refresh_count = 0;
            let deadline = context.current() + Duration::from_millis(350);
            loop {
                select! {
                    msg = tracker_rx.recv() => {
                        if let Some(tracker::Message::Dialable { responder }) = msg {
                            refresh_count += 1;
                            let _ = responder.send(Dialable {
                                peers: Vec::new(),
                                next_query_at: None,
                            });
                        }
                    },
                    _ = context.sleep_until(deadline) => break,
                }
            }

            assert_eq!(
                refresh_count, 2,
                "expected 2 refreshes at dial_frequency without panicking, got {}",
                refresh_count
            );
        });
    }

    #[test]
    fn test_dialer_does_not_panic_with_unbounded_peer_connection_cooldown() {
        let executor = deterministic::Runner::timed(Duration::from_secs(10));
        executor.start(|context| async move {
            let signer = PrivateKey::from_seed(0);
            let dial_frequency = Duration::from_millis(50);
            let query_interval = Duration::from_millis(100);

            let dialer = Actor::new(
                context.child("dialer"),
                Config {
                    stream: Arc::new(StreamConfig::new(
                        Timeout::new(
                            Cups::<_, ChaCha20Poly1305>::new(
                                Sake::new(
                                    signer.public_key(),
                                    Duration::from_secs(5),
                                    Duration::from_secs(10),
                                )
                                .with(
                                    signer,
                                    sake::X25519,
                                    sake::Version::V1,
                                ),
                                cups::Version::V1,
                            ),
                            Duration::from_secs(5),
                        ),
                        b"test",
                        1024,
                    )),
                    dial_timeout: Duration::from_secs(15),
                    dial_frequency,
                    peer_connection_cooldown: Duration::MAX,
                    allow_private_ips: true,
                },
            );

            let (tracker_mailbox, mut tracker_rx) =
                mailbox::new::<tracker::Message<PublicKey, _, Signature>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(1024),
                );
            let (supervisor, mut supervisor_rx) =
                Mailbox::<spawner::Message<_, _, PublicKey, _>>::new(
                    context.child("supervisor_mailbox"),
                    NZUsize!(100),
                );
            context
                .child("supervisor")
                .spawn(|_| async move { while supervisor_rx.recv().await.is_some() {} });

            let _handle = dialer.start(tracker::Mailbox::new(tracker_mailbox), supervisor);

            // An effectively unbounded cooldown only caps the idle query interval, so the
            // tracker's next query deadline must still drive refreshes.
            let mut refresh_count = 0;
            let deadline = context.current() + Duration::from_millis(350);
            loop {
                select! {
                    msg = tracker_rx.recv() => {
                        if let Some(tracker::Message::Dialable { responder }) = msg {
                            refresh_count += 1;
                            let _ = responder.send(Dialable {
                                peers: Vec::new(),
                                next_query_at: Some(context.current() + query_interval),
                            });
                        }
                    },
                    _ = context.sleep_until(deadline) => break,
                }
            }

            assert_eq!(refresh_count, 4);
        });
    }
}
