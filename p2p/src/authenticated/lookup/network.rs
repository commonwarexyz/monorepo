//! Implementation of an `authenticated` network.

use super::{
    actors::{dialer, listener, spawner, tracker},
    config::Config,
};
use crate::{
    Channel,
    authenticated::{
        MAX_PAYLOAD_OVERHEAD, Suite,
        channels::{self, Channels},
        max_size, router,
        stream::Config as StreamConfig,
    },
    sizing::max_retained_peers,
};
use commonware_macros::select;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Network as RNetwork, Quota, Resolver, Spawner, spawn_cell,
};
use commonware_stream::{Upgrader, utils::Timeout};
use commonware_utils::{Array, union};
use rand_core::CryptoRng;
use std::sync::Arc;
use tracing::{debug, info};

/// Unique suffix for stream authentication.
const STREAM_SUFFIX: &[u8] = b"_STREAM";

/// Implementation of an `authenticated` network.
pub struct Network<E: Spawner + Clock + CryptoRng + RNetwork + Metrics, U: Upgrader>
where
    U::Name: Array,
{
    context: ContextCell<E>,
    cfg: Config<U>,
    max_frame_size: u32,

    channels: Channels<U::Name>,
    tracker: tracker::Actor<E, U::Name, U::Suite>,
    tracker_mailbox: tracker::Mailbox<U::Name, U::Suite>,
    listener: listener::Updates,
}

impl<E: Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics, U: Upgrader> Network<E, U>
where
    U::Name: Array,
    U::Suite: Suite,
{
    /// Create a new instance of an `authenticated` network.
    ///
    /// # Parameters
    ///
    /// * `cfg`: Configuration for the network.
    ///
    /// # Returns
    ///
    /// * A tuple containing the network instance and the oracle that
    ///   can be used by a developer to configure which peers are authorized.
    ///
    /// # Panics
    ///
    /// Panics if the configured frame size exceeds the stream limit or capacity arithmetic overflows.
    pub fn new(context: E, cfg: Config<U>) -> (Self, tracker::Oracle<U::Name, U::Suite>) {
        // `max_size` subtracts framing overhead from `U::MAX_SIZE`, so this bound guarantees
        // that adding the overhead back cannot overflow.
        assert!(
            cfg.max_message_size <= max_size::<U>(),
            "maximum message size exceeds stream limit"
        );

        // A ping fits within the framing overhead alone, so data messages set the largest frame.
        let max_frame_size = cfg
            .max_message_size
            .checked_add(MAX_PAYLOAD_OVERHEAD)
            .expect("maximum frame size overflow");
        let max_retained_peers =
            max_retained_peers(cfg.max_peers_per_set, cfg.tracked_peer_sets, 0);
        let (listener_mailbox, listener) = listener::Mailbox::new();
        let (tracker, tracker_mailbox, oracle) = tracker::Actor::new(
            context.child("tracker"),
            tracker::Config {
                name: cfg.handshake.name(),
                mailbox_size: cfg.mailbox_size,
                max_peers_per_set: cfg.max_peers_per_set.get(),
                tracked_peer_sets: cfg.tracked_peer_sets,
                peer_connection_cooldown: cfg.peer_connection_cooldown,
                allow_private_ips: cfg.allow_private_ips,
                allow_dns: cfg.allow_dns,
                bypass_ip_check: cfg.bypass_ip_check,
                listener: listener_mailbox,
                block_duration: cfg.block_duration,
            },
            U::pairs,
        );
        let messenger = router::Messenger::unbound();
        let channels = Channels::new(messenger, cfg.max_message_size, max_retained_peers);

        (
            Self {
                context: ContextCell::new(context),
                cfg,
                max_frame_size,

                channels,
                tracker,
                tracker_mailbox,
                listener,
            },
            oracle,
        )
    }

    /// Register a new channel over the network.
    ///
    /// # Parameters
    ///
    /// * `channel`: Unique identifier for the channel.
    /// * `rate`: Message quota for the channel. Inbound traffic on each connection is paced
    ///   independently, so a peer is paced on both of its connections while one replaces the
    ///   other. The returned sender applies the same quota independently to each recipient.
    ///
    /// # Backpressure
    ///
    /// All peer connections share the channel's inbound mailbox. Enqueueing never waits for
    /// capacity. When the mailbox is full, the arriving message is dropped and queued messages
    /// remain. There is no per-peer reservation or fairness.
    ///
    /// The mailbox holds one quota burst for every identity allowed by the derived retained-peer
    /// bound. This includes honest traffic since protocol events can synchronize honest senders,
    /// but does not cover receiver stalls or sustained ingress above the receiver's drain rate.
    /// The returned receiver reports this capacity through [`crate::Receiver::capacity`].
    ///
    /// Outbound send invocations from all channels share one router mailbox. The final mailbox
    /// capacity is [`Config::mailbox_size`] plus every registered channel's derived inbound
    /// capacity. This capacity is pooled rather than reserved per channel, and each send uses one
    /// slot regardless of its number of recipients.
    ///
    /// The derived capacity budgets per-recipient quota bursts for every configured remote
    /// identity. It does not reserve space for arbitrary offline recipient identities, so bursts
    /// to those identities may be rejected under backpressure.
    ///
    /// For memory budgeting, multiply the derived retained-peer bound by the burst size and maximum
    /// message size, then add queue and allocator overhead.
    ///
    /// # Panics
    ///
    /// Panics if `channel` is already registered or if the derived channel or router mailbox
    /// capacity overflows.
    ///
    /// # Returns
    ///
    /// * A tuple containing the sender and receiver for the channel (how to communicate
    ///   with external peers on the network). It is safe to close either the sender or receiver
    ///   without impacting the ability to process messages on other channels.
    pub fn register(
        &mut self,
        channel: Channel,
        rate: Quota,
    ) -> (channels::Sender<U::Name, E>, channels::Receiver<U::Name>) {
        let context = self
            .context
            .child("channel")
            .with_attribute("index", channel);
        self.channels.register(channel, rate, context)
    }

    /// Register a channel with a smaller payload or queue limit.
    ///
    /// All peers must agree on `max_size`. A larger payload disconnects the
    /// sender. The local mailbox holds the smaller of `max_messages` and the
    /// capacity derived by [Self::register]. Its receiver reports that capacity
    /// to multiplexers. Queue limits do not change the per-peer rate.
    ///
    /// # Panics
    ///
    /// Panics if `max_size` exceeds the network limit or registration fails
    /// for a reason listed in [Self::register].
    #[commonware_macros::stability(ALPHA)]
    pub fn register_bounded(
        &mut self,
        channel: Channel,
        rate: Quota,
        max_size: u32,
        max_messages: std::num::NonZeroUsize,
    ) -> (channels::Sender<U::Name, E>, channels::Receiver<U::Name>) {
        let context = self
            .context
            .child("channel")
            .with_attribute("index", channel);
        self.channels
            .register_bounded(channel, rate, context, max_size, max_messages)
    }

    /// Starts the network.
    ///
    /// After the network is started, it is not possible to add more channels.
    ///
    /// # Panics
    ///
    /// Panics if adding the internal mailbox capacity to the registered channel capacities
    /// overflows.
    pub fn start(mut self) -> Handle<()> {
        // Size the router mailbox from the registered channels before binding their senders.
        // Submissions made before binding are accepted and dropped.
        let (router, router_mailbox) = router::Actor::new(
            self.context.child("router"),
            router::Config {
                mailbox_size: self.channels.outbound_mailbox_size(self.cfg.mailbox_size),
            },
        );
        self.channels.bind(router_mailbox.clone());
        spawn_cell!(self.context, self.run(router, router_mailbox))
    }

    async fn run(
        self,
        router: router::Actor<E, U::Name>,
        router_mailbox: router::Mailbox<U::Name>,
    ) {
        // Start tracker
        let mut tracker_task = self.tracker.start();

        // Start router
        let mut router_task = router.start(self.channels);

        // Start spawner
        let (spawner, spawner_mailbox) = spawner::Actor::new(
            self.context.child("spawner"),
            spawner::Config {
                mailbox_size: self.cfg.mailbox_size,
                send_batch_size: self.cfg.send_batch_size,
                ping_frequency: self.cfg.ping_frequency.get(),
                max_message_size: self.cfg.max_message_size,
            },
        );
        let mut spawner_task = spawner.start(self.tracker_mailbox.clone(), router_mailbox);

        // Inbound and outbound connections share the same handshake policy.
        let stream = Arc::new(StreamConfig::new(
            Timeout::new(self.cfg.handshake, self.cfg.handshake_timeout),
            union(&self.cfg.namespace, STREAM_SUFFIX),
            self.max_frame_size,
        ));

        // Start listener
        let listener = listener::Actor::new(
            self.context.child("listener"),
            listener::Config {
                address: self.cfg.listen,
                stream: stream.clone(),
                allow_private_ips: self.cfg.allow_private_ips,
                bypass_ip_check: self.cfg.bypass_ip_check,
                max_concurrent_handshakes: self.cfg.max_concurrent_handshakes,
                allowed_handshake_rate_per_ip: self.cfg.allowed_handshake_rate_per_ip,
                allowed_handshake_rate_per_subnet: self.cfg.allowed_handshake_rate_per_subnet,
            },
            self.listener,
        );
        let mut listener_task =
            listener.start(self.tracker_mailbox.clone(), spawner_mailbox.clone());

        // Start dialer
        let dialer = dialer::Actor::new(
            self.context.child("dialer"),
            dialer::Config {
                stream,
                dial_timeout: self.cfg.dial_timeout.get(),
                dial_frequency: self.cfg.dial_frequency.get(),
                peer_connection_cooldown: self.cfg.peer_connection_cooldown,
                allow_private_ips: self.cfg.allow_private_ips,
            },
        );
        let mut dialer_task = dialer.start(self.tracker_mailbox, spawner_mailbox);

        let mut shutdown = self.context.stopped();

        // If any task completes, the network should stop
        info!("network started");
        select! {
            _ = &mut shutdown => {
                debug!("context shutdown, stopping network");
            },
            tracker = &mut tracker_task => {
                debug!(?tracker, "tracker stopped, shutting down network");
            },
            router = &mut router_task => {
                debug!(?router, "router stopped, shutting down network");
            },
            spawner = &mut spawner_task => {
                debug!(?spawner, "spawner stopped, shutting down network");
            },
            listener = &mut listener_task => {
                debug!(?listener, "listener stopped, shutting down network");
            },
            dialer = &mut dialer_task => {
                debug!(?dialer, "dialer stopped, shutting down network");
            },
        }
    }
}
