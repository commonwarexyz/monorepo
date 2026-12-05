use super::{Config, ingress::Message};
use crate::authenticated::{
    Mailbox,
    lookup::{
        actors::{peer, tracker},
        metrics,
    },
    router,
};
use commonware_actor::mailbox;
use commonware_macros::select_loop;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell,
    telemetry::metrics::{CounterFamily, MetricsExt as _},
};
use commonware_stream::{Receiver, Sender};
use commonware_utils::Array;
use rand_core::CryptoRng;
use std::num::NonZeroUsize;
use tracing::debug;

pub struct Actor<E: Spawner + Clock + CryptoRng + Metrics, S: Sender, R: Receiver, C: Array> {
    context: ContextCell<E>,

    mailbox_size: NonZeroUsize,
    send_batch_size: NonZeroUsize,
    ping_frequency: std::time::Duration,
    max_message_size: u32,

    receiver: mailbox::UnreliableReceiver<Message<S, R, C>>,

    sent_messages: CounterFamily<metrics::Message<C>>,
    received_messages: CounterFamily<metrics::Message<C>>,
    rate_limited: CounterFamily<metrics::Message<C>>,
}

impl<E: Spawner + Clock + CryptoRng + Metrics, S: Sender, R: Receiver, C: Array> Actor<E, S, R, C> {
    pub fn new(context: E, cfg: Config) -> (Self, Mailbox<Message<S, R, C>>) {
        let sent_messages = context.family("messages_sent", "messages sent");
        let received_messages = context.family("messages_received", "messages received");
        let rate_limited = context.family("messages_rate_limited", "messages rate limited");
        let (sender, receiver) = Mailbox::new(context.child("mailbox"), cfg.mailbox_size);

        (
            Self {
                context: ContextCell::new(context),
                mailbox_size: cfg.mailbox_size,
                send_batch_size: cfg.send_batch_size,
                ping_frequency: cfg.ping_frequency,
                max_message_size: cfg.max_message_size,
                receiver,
                sent_messages,
                received_messages,
                rate_limited,
            },
            sender,
        )
    }

    pub fn start<T: tracker::Suite>(
        mut self,
        tracker: tracker::Mailbox<C, T>,
        router: router::Mailbox<C>,
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(tracker, router))
    }

    async fn run<T: tracker::Suite>(
        mut self,
        tracker: tracker::Mailbox<C, T>,
        router: router::Mailbox<C>,
    ) {
        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping spawner");
            },
            Some(msg) = self.receiver.recv() else {
                debug!("mailbox closed, stopping spawner");
                break;
            } => {
                match msg {
                    Message::Spawn {
                        peer,
                        connection,
                        reservation,
                    } => {
                        // Clone required variables
                        let sent_messages = self.sent_messages.clone();
                        let received_messages = self.received_messages.clone();
                        let rate_limited = self.rate_limited.clone();
                        let tracker = tracker.clone();
                        let router = router.clone();

                        // Spawn peer
                        self.context.child("peer").spawn(move |context| async move {
                            // Create peer
                            debug!(?peer, "peer started");
                            let (peer_actor, peer_mailbox, messenger) = peer::Actor::new(
                                context,
                                peer::Config {
                                    ping_frequency: self.ping_frequency,
                                    max_message_size: self.max_message_size,
                                    sent_messages,
                                    received_messages,
                                    rate_limited,
                                    mailbox_size: self.mailbox_size,
                                    send_batch_size: self.send_batch_size,
                                },
                            );

                            // Register peer with tracker before making it routable.
                            let dialer = matches!(reservation.metadata(), tracker::Metadata::Dialer(..));
                            if !tracker
                                .connect(peer.clone(), peer_mailbox, dialer)
                                .accepted()
                            {
                                debug!(?peer, "tracker shut down during peer setup");
                                drop(reservation);
                                return;
                            }

                            // Register peer with the router (may fail during shutdown)
                            let connection_id = reservation.id();
                            let Some(channels) = router
                                .ready(peer.clone(), connection_id, messenger)
                                .await
                            else {
                                debug!(?peer, "router shut down during peer setup");
                                drop(reservation);
                                return;
                            };

                            // Run peer
                            let result = peer_actor.run(peer.clone(), connection, channels).await;

                            // Let the router know the peer has exited
                            match result {
                                Ok(()) => debug!(?peer, "peer shutdown gracefully"),
                                Err(e) => debug!(error = ?e, ?peer, "peer shutdown"),
                            }
                            let _ = router.release(peer, connection_id);
                            // Release the reservation
                            drop(reservation)
                        });
                    }
                }
            },
        }
    }
}
