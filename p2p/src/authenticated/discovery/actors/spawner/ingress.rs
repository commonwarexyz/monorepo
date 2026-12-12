use crate::authenticated::{Mailbox, discovery::actors::tracker::Reservation};
use commonware_actor::{Feedback, Unreliable, mailbox::UnreliablePolicy};
use commonware_stream::{Receiver, Sender};
use commonware_utils::Array;
use std::collections::VecDeque;

/// Messages that can be processed by the spawner actor.
pub enum Message<O: Sender, I: Receiver, N: Array, S> {
    /// Notify the spawner to create a new task for the given peer.
    Spawn {
        /// The name of the peer.
        peer: N,
        /// The suite the peer was authenticated under.
        suite: S,
        /// The own suite the handshake of the connection used.
        own: S,
        /// The connection to the peer.
        connection: (O, I),
        /// The reservation for the peer.
        reservation: Reservation<N, S>,
    },
}

impl<N: Array, S, O: Sender, I: Receiver> UnreliablePolicy for Message<O, I, N, S> {
    type Overflow = VecDeque<Self>;

    fn handle(_overflow: &mut Self::Overflow, _message: Self) -> bool {
        // We drop spawn requests when we are backlogged because it is more likely
        // than not that by the time we get around to handling it the peer connection
        // will have already timed out (and closed).
        false
    }
}

impl<N: Array, S: Send + 'static, O: Sender, I: Receiver> Mailbox<Message<O, I, N, S>> {
    /// Send a message to the actor to spawn a new task for the given peer, whose connection
    /// authenticated the peer under `suite` and the local node under `own`.
    ///
    /// This may be rejected when the spawner is backlogged, or return closed after shutdown, which
    /// is harmless since stale connections do not need to be spawned.
    pub fn spawn(
        &mut self,
        connection: (O, I),
        reservation: Reservation<N, S>,
        suite: S,
        own: S,
    ) -> Unreliable<Feedback> {
        self.0.enqueue(Message::Spawn {
            peer: reservation.metadata().name().clone(),
            suite,
            own,
            connection,
            reservation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authenticated::discovery::actors::tracker::{self, Metadata};
    use commonware_actor::mailbox;
    use commonware_cryptography::{
        ChaCha20Poly1305, Signer as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use commonware_runtime::{Runner as _, Spawner as _, Supervisor as _, deterministic, mocks};
    use commonware_stream::{
        SakeCups, SakeCupsSuite, Upgrader,
        cups::{self, Cups},
        sake::{self, Sake},
        utils::Timeout,
    };
    use commonware_utils::{NZDuration, NZUsize};
    use futures::FutureExt as _;
    use std::time::Duration;

    const STREAM_NAMESPACE: &[u8] = b"test_discovery_spawner_ingress";
    const MAX_MESSAGE_SIZE: u32 = 64 * 1024;

    type Sender =
        <SakeCups<PublicKey, ChaCha20Poly1305> as Upgrader>::Sender<mocks::Stream, mocks::Sink>;
    type Receiver =
        <SakeCups<PublicKey, ChaCha20Poly1305> as Upgrader>::Receiver<mocks::Stream, mocks::Sink>;
    type Connection = (Sender, Receiver);

    fn handshake(signer: PrivateKey) -> Timeout<SakeCups<PublicKey, ChaCha20Poly1305>> {
        let handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake::new(
                signer.public_key(),
                Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .with(signer, sake::X25519),
        );
        Timeout::new(handshake, NZDuration!(Duration::from_secs(10)))
    }

    async fn connections(
        context: &deterministic::Context,
        signer: PrivateKey,
        remote_signer: PrivateKey,
    ) -> (Connection, Connection) {
        let local_pk = signer.public_key();
        let remote_pk = remote_signer.public_key();
        let (local_sink, remote_stream) = mocks::Channel::init();
        let (remote_sink, local_stream) = mocks::Channel::init();

        let listener = context.child("listener").spawn({
            let expected = local_pk.clone();
            move |context| async move {
                handshake(remote_signer)
                    .listen(
                        context,
                        STREAM_NAMESPACE,
                        MAX_MESSAGE_SIZE,
                        |_| async move {
                            vec![SakeCupsSuite::keyed::<PublicKey, _>(
                                sake::X25519,
                                sake::Legacy::V1,
                                cups::Version::V1,
                            )]
                            .into()
                        },
                        remote_stream,
                        remote_sink,
                    )
                    .await
                    .map(|(peer, suite, _, sender, receiver)| (peer, suite, sender, receiver))
                    .map(|(peer, _, sender, receiver)| {
                        assert_eq!(peer, expected);
                        (sender, receiver)
                    })
            }
        });

        let dialer = handshake(signer)
            .dial(
                context.child("dialer"),
                STREAM_NAMESPACE,
                MAX_MESSAGE_SIZE,
                remote_pk.clone(),
                SakeCupsSuite::keyed::<PublicKey, _>(
                    sake::X25519,
                    sake::Legacy::V1,
                    cups::Version::V1,
                ),
                None,
                local_stream,
                local_sink,
            )
            .await
            .map(|(_, sender, receiver)| (sender, receiver))
            .expect("dial failed");

        let listener = listener
            .await
            .expect("listener task failed")
            .expect("listen failed");

        (dialer, listener)
    }

    #[test]
    fn spawn_overflow_rejects_message_and_releases_reservation() {
        deterministic::Runner::default().start(|context| async move {
            let (connection_1, connection_2) =
                connections(&context, PrivateKey::from_seed(1), PrivateKey::from_seed(2)).await;
            let peer_1 = PrivateKey::from_seed(1).public_key();
            let peer_2 = PrivateKey::from_seed(2).public_key();

            let (mut spawner, mut receiver) =
                Mailbox::<Message<Sender, Receiver, PublicKey, ()>>::new(
                    context.child("spawner_mailbox"),
                    NZUsize!(1),
                );
            let (tracker_sender, mut tracker_receiver) =
                mailbox::new::<tracker::Message<PublicKey, ()>>(
                    context.child("tracker_mailbox"),
                    NZUsize!(10),
                );
            let releaser = tracker::ingress::Releaser::new(tracker_sender);

            let reservation_1 =
                Reservation::new(Metadata::Listener(peer_1.clone()), 0, releaser.clone());
            let reservation_2 = Reservation::new(Metadata::Listener(peer_2.clone()), 0, releaser);

            assert_eq!(
                spawner.spawn(connection_1, reservation_1, (), ()),
                Unreliable::new(Feedback::Ok)
            );
            assert_eq!(
                spawner.spawn(connection_2, reservation_2, (), ()),
                Unreliable::Rejected
            );

            let release = tracker_receiver
                .recv()
                .await
                .expect("release should be enqueued");
            let tracker::Message::Release { metadata, .. } = release else {
                panic!("unexpected tracker message");
            };
            assert_eq!(metadata.name(), &peer_2);

            let Message::Spawn { peer, .. } = receiver
                .recv()
                .await
                .expect("ready spawn should be retained");
            assert_eq!(peer, peer_1);
            assert!(receiver.recv().now_or_never().is_none());
        });
    }
}
