//! Listener

use crate::authenticated::{
    Mailbox, Suite, connection,
    discovery::actors::{spawner, tracker},
    handshake,
    stream::Config as StreamConfig,
};
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Listener, Metrics, Network, Quota, SinkOf, Spawner, StreamOf,
    spawn_cell,
    telemetry::metrics::{Counter, MetricsExt as _},
};
use commonware_stream::{Admission, Upgrader};
use commonware_utils::{Array, IpAddrExt};
use rand_core::CryptoRng;
use std::{net::SocketAddr, num::NonZeroU32, sync::Arc};
use tracing::debug;

/// Configuration for the listener actor.
pub struct Config<U: Upgrader> {
    pub address: SocketAddr,
    pub stream: Arc<StreamConfig<U>>,
    pub allow_private_ips: bool,
    pub max_concurrent_handshakes: NonZeroU32,
    pub allowed_handshake_rate_per_ip: Quota,
    pub allowed_handshake_rate_per_subnet: Quota,
}

pub struct Actor<E: Spawner + Clock + Network + CryptoRng + Metrics, U: Upgrader> {
    context: ContextCell<E>,

    address: SocketAddr,
    stream: Arc<StreamConfig<U>>,
    allow_private_ips: bool,
    handshake_limiter: handshake::Limiter<E>,
    handshakes_blocked: Counter,
}

impl<E: Spawner + Clock + Network + CryptoRng + Metrics, U: Upgrader> Actor<E, U>
where
    U::Name: Array,
    U::Suite: Suite,
{
    pub fn new(context: E, cfg: Config<U>) -> Self {
        // Create metrics
        let handshakes_blocked = context.counter(
            "handshakes_blocked",
            "number of handshake attempts blocked because the IP was private",
        );
        let handshake_limiter = handshake::Limiter::new(
            &context,
            cfg.max_concurrent_handshakes,
            cfg.allowed_handshake_rate_per_ip,
            cfg.allowed_handshake_rate_per_subnet,
        );

        Self {
            context: ContextCell::new(context),

            address: cfg.address,
            stream: cfg.stream,
            allow_private_ips: cfg.allow_private_ips,
            handshake_limiter,
            handshakes_blocked,
        }
    }

    #[allow(clippy::type_complexity)]
    async fn handshake(
        context: E,
        address: SocketAddr,
        stream: Arc<StreamConfig<U>>,
        sink: SinkOf<E>,
        raw_stream: StreamOf<E>,
        tracker: tracker::Mailbox<U::Name, U::Suite>,
        mut supervisor: Mailbox<
            spawner::Message<
                U::Sender<StreamOf<E>, SinkOf<E>>,
                U::Receiver<StreamOf<E>, SinkOf<E>>,
                U::Name,
                U::Suite,
            >,
        >,
    ) {
        // Perform handshake under one of the pairs the tracker admits for the claimed peer. The
        // tracker keeps nothing for a claim, so this task keeps its decision and hands it back
        // with the reservation.
        let mut claimed = None;
        let attempt = stream.listen(
            context,
            |peer| {
                let acceptable = tracker.acceptable(peer.clone());
                let claimed = &mut claimed;
                async move {
                    let decision = acceptable.await;
                    let admission = Admission::new(decision.pairs.clone());
                    *claimed = Some((peer, decision));
                    admission
                }
            },
            raw_stream,
            sink,
        );
        let (peer, suite, own, send, recv) = match attempt.await {
            Ok(x) => x,
            Err(err) => {
                let (peer, decision) = claimed.unzip();
                debug!(
                    ?err,
                    ?address,
                    ?peer,
                    ?decision,
                    "failed to complete handshake"
                );
                return;
            }
        };
        debug!(?peer, ?address, ?suite, ?own, "completed handshake");

        // Attempt to claim the connection under the decision of this handshake. The tracker
        // refuses a suite the peer is no longer accepted under, and a replacement if the peer no
        // longer has the connection the decision was taken for.
        let (_, decision) = claimed.expect("a completed handshake asked the bouncer");
        let Some(reservation) = tracker
            .listen(peer.clone(), suite.clone(), own.clone(), decision)
            .await
        else {
            debug!(?peer, ?address, "unable to reserve connection to peer");
            return;
        };
        debug!(?peer, ?address, "reserved connection");

        // Start peer to handle messages
        let _ = supervisor.spawn((send, recv), reservation, suite, own);
    }

    /// Start the listener actor.
    #[allow(clippy::type_complexity)]
    pub fn start(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite>,
        supervisor: Mailbox<
            spawner::Message<
                U::Sender<StreamOf<E>, SinkOf<E>>,
                U::Receiver<StreamOf<E>, SinkOf<E>>,
                U::Name,
                U::Suite,
            >,
        >,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, supervisor))
    }

    #[allow(clippy::type_complexity)]
    async fn run(
        mut self,
        tracker: tracker::Mailbox<U::Name, U::Suite>,
        supervisor: Mailbox<
            spawner::Message<
                U::Sender<StreamOf<E>, SinkOf<E>>,
                U::Receiver<StreamOf<E>, SinkOf<E>>,
                U::Name,
                U::Suite,
            >,
        >,
    ) {
        // Start listening for incoming connections
        let Some(mut listener) = connection::bind(self.context.as_present(), self.address).await
        else {
            return;
        };

        // Loop over incoming connections as fast as our rate limiter allows
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping listener");
            },
            conn = listener.accept() => {
                // Accept a new connection
                let (address, sink, raw_stream) = match conn {
                    Ok(connection) => connection,
                    Err(e) => {
                        debug!(error = ?e, "failed to accept connection");
                        continue;
                    }
                };
                debug!(?address, "accepted incoming connection");

                // Check whether the IP is private
                let ip = address.ip();
                if !self.allow_private_ips && !IpAddrExt::is_global(&ip) {
                    self.handshakes_blocked.inc();
                    debug!(?address, "rejecting private address");
                    continue;
                }

                // Only connections that pass the IP check count toward the handshake limits
                let Some(reservation) = self.handshake_limiter.try_acquire(ip) else {
                    continue;
                };

                // Spawn a new handshaker to upgrade connection
                self.context.child("handshaker").spawn({
                    let stream = self.stream.clone();
                    let tracker = tracker.clone();
                    let supervisor = supervisor.clone();
                    move |context| async move {
                        Self::handshake(
                            context,
                            address,
                            stream,
                            sink,
                            raw_stream,
                            tracker,
                            supervisor,
                        )
                        .await;

                        // Once the handshake attempt is complete, release the reservation
                        drop(reservation);
                    }
                });
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::{dialing::Decision, stream::test_upgrader};
    use commonware_actor::mailbox;
    use commonware_cryptography::{
        Blake3, ChaCha20Poly1305, Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_macros::test_traced;
    use commonware_runtime::{
        Error as RuntimeError, Runner as _, Stream, Supervisor as _, deterministic,
    };
    use commonware_stream::{SakeCups, SakeCupsSuite, cups, sake, utils::Timeout};
    use commonware_utils::{NZDuration, NZU32, NZUsize, channel::oneshot};
    use futures::FutureExt as _;
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    fn listener(
        context: &deterministic::Context,
        address: SocketAddr,
        allow_private_ips: bool,
        allowed_handshake_rate_per_ip: Quota,
        allowed_handshake_rate_per_subnet: Quota,
    ) -> Actor<deterministic::Context, Timeout<SakeCups<PublicKey, ChaCha20Poly1305>>> {
        let handshake = test_upgrader(
            PrivateKey::from_seed(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );

        Actor::new(
            context.child("listener"),
            Config {
                address,
                stream: Arc::new(StreamConfig::new(
                    Timeout::new(handshake, NZDuration!(Duration::from_millis(5))),
                    b"test-listener",
                    1024,
                )),
                allow_private_ips,
                max_concurrent_handshakes: NZU32!(8),
                allowed_handshake_rate_per_ip,
                allowed_handshake_rate_per_subnet,
            },
        )
    }

    #[rstest::rstest]
    #[case::crash(true, false)]
    #[case::address_in_use(false, false)]
    #[case::address_in_use_during_stop(false, true)]
    fn bind_failure_during_startup(#[case] crash: bool, #[case] stop: bool) {
        let config = deterministic::Config::default().with_catch_panics(true);
        deterministic::Runner::new(config).orchestrate(|world| async move {
            // A cooperative stop leaves the host and its bindings live.
            let host = world.host(Ipv4Addr::LOCALHOST.into());
            let context = host.context();
            let address = SocketAddr::new(host.ip(), 30_001);
            let _occupied = if crash {
                None
            } else {
                Some(context.bind(address).await.unwrap())
            };
            if stop {
                host.context().stop(0, None).await.unwrap();
            }
            let quota = Quota::per_hour(NZU32!(1));
            let mut actor = listener(&context, address, true, quota, quota);
            let (tracker, _requests) = mailbox::new(context.child("tracker"), NZUsize!(1));
            let (supervisor, _peers) = Mailbox::new(context.child("supervisor"), NZUsize!(1));

            // Revoke the host inside the first poll. Crash waits for this poll to
            // return, so the controller joins the worker after the bind attempt.
            let (send, worker) = oneshot::channel();
            let task = spawn_cell!(actor.context, async move {
                if crash {
                    let mut shutdown = actor.context.stopped();
                    send.send(std::thread::spawn(move || host.crash())).unwrap();
                    while (&mut shutdown).now_or_never().is_none() {
                        std::thread::yield_now();
                    }
                }
                actor.run(tracker::Mailbox::new(tracker), supervisor).await;
            });

            // Only revocation excuses a failed bind.
            if crash {
                worker.await.unwrap().join().unwrap();
                task.await.unwrap();
            } else {
                assert!(matches!(task.await, Err(RuntimeError::Exited)));
            }
        });
    }

    /// Dials the listener from loopback twice, waits for the listener to drop each connection,
    /// and returns the encoded metrics.
    fn dial_listener(
        allow_private_ips: bool,
        allowed_handshake_rate_per_ip: Quota,
        allowed_handshake_rate_per_subnet: Quota,
    ) -> String {
        let runner = deterministic::Runner::default();
        runner.start(|context| async move {
            let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30_001);
            let actor = listener(
                &context,
                address,
                allow_private_ips,
                allowed_handshake_rate_per_ip,
                allowed_handshake_rate_per_subnet,
            );

            let (tracker_mailbox, mut tracker_rx) = mailbox::new::<tracker::Message<PublicKey, _>>(
                context.child("tracker_mailbox"),
                NZUsize!(1024),
            );
            let tracker_task = context.child("tracker").spawn(|_| async move {
                while let Some(message) = tracker_rx.recv().await {
                    match message {
                        tracker::Message::Acceptable { responder, .. } => {
                            let suite = SakeCupsSuite::keyed::<PublicKey, _, Blake3>(
                                sake::X25519,
                                sake::KeyedVersion::V1,
                                cups::Version::V1,
                            );
                            let _ = responder.send(Decision {
                                live: None,
                                pairs: vec![(suite, None)],
                            });
                        }
                        tracker::Message::Listen { reservation, .. } => {
                            let _ = reservation.send(None);
                        }
                        tracker::Message::Release { .. } => {}
                        _ => panic!("unexpected tracker message"),
                    }
                }
            });

            let (supervisor_mailbox, mut supervisor_rx) =
                Mailbox::new(context.child("supervisor_mailbox"), NZUsize!(1));
            let supervisor_task = context
                .child("supervisor")
                .spawn(|_| async move { while supervisor_rx.recv().await.is_some() {} });
            let listener_handle =
                actor.start(tracker::Mailbox::new(tracker_mailbox), supervisor_mailbox);

            // Connect to the listener from a private IP
            let (sink, mut stream) = loop {
                match context.dial(address).await {
                    Ok(pair) => break pair,
                    Err(RuntimeError::ConnectionFailed) => {
                        context.sleep(Duration::from_millis(1)).await;
                    }
                    Err(err) => panic!("unexpected dial error: {err:?}"),
                }
            };

            // Wait for some message or drop
            let _ = stream.recv(1).await;
            drop((sink, stream));

            let (sink, mut stream) = context.dial(address).await.expect("dial");
            let _ = stream.recv(1).await;
            drop((sink, stream));
            let metrics = context.encode();

            listener_handle.abort();
            tracker_task.abort();
            supervisor_task.abort();
            metrics
        })
    }

    #[test_traced("DEBUG")]
    fn blocks_private_ips() {
        // The listener blocks a private IP before charging any quota
        let metrics = dial_listener(
            false,
            Quota::per_hour(NZU32!(1)),
            Quota::per_hour(NZU32!(100)),
        );
        assert!(
            metrics.contains("listener_handshakes_blocked_total 2"),
            "{metrics}"
        );
        assert!(
            metrics.contains("listener_handshake_ip_rate_limited_total 0"),
            "{metrics}"
        );
    }

    #[test_traced("DEBUG")]
    fn rate_limits_ip() {
        let metrics = dial_listener(
            true,
            Quota::per_hour(NZU32!(1)),
            Quota::per_hour(NZU32!(100)),
        );
        assert!(
            metrics.contains("listener_handshakes_blocked_total 0"),
            "{metrics}"
        );
        assert!(
            metrics.contains("listener_handshake_ip_rate_limited_total 1"),
            "{metrics}"
        );
        assert!(
            metrics.contains("listener_handshake_subnet_rate_limited_total 0"),
            "{metrics}"
        );
    }

    #[test_traced("DEBUG")]
    fn rate_limits_subnet() {
        let metrics = dial_listener(
            true,
            Quota::per_hour(NZU32!(100)),
            Quota::per_hour(NZU32!(1)),
        );
        assert!(
            metrics.contains("listener_handshakes_blocked_total 0"),
            "{metrics}"
        );
        assert!(
            metrics.contains("listener_handshake_ip_rate_limited_total 0"),
            "{metrics}"
        );
        assert!(
            metrics.contains("listener_handshake_subnet_rate_limited_total 1"),
            "{metrics}"
        );
    }
}
