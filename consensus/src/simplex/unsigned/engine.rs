//! Consensus engine wiring for signature-free Simplex.

use crate::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{Activity, Context},
        unsigned::{
            actor::{Actor, ActorConfig},
            config::Config,
            scheme::{Finalizer, Scheme, Unsigned},
        },
    },
};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as _};
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell};
use tracing::debug;

/// Signature-free Simplex consensus engine (pure unsigned or signed-finalize).
///
/// Wraps a single consensus actor that owns the protocol state machine, segmented journal,
/// runtime timers, application interfaces, and one authenticated p2p channel.
pub struct Engine<E, P, L, B, D, A, R, Rep, F = Unsigned>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    F: Finalizer,
    L: elector::Config<Scheme<P, F>>,
    L::Elector: Elector<Scheme<P, F>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = Activity<Scheme<P, F>, D>>,
{
    context: ContextCell<E>,
    actor: Actor<E, P, L::Elector, B, D, A, R, Rep, F>,
}

impl<E, P, L, B, D, A, R, Rep, F> Engine<E, P, L, B, D, A, R, Rep, F>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    F: Finalizer,
    L: elector::Config<Scheme<P, F>>,
    L::Elector: Elector<Scheme<P, F>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = Activity<Scheme<P, F>, D>>,
{
    /// Creates a new signature-free Simplex engine after validating `cfg`.
    ///
    /// # Panics
    ///
    /// Panics if `cfg` fails [`Config::assert`].
    pub fn new(context: E, cfg: Config<P, L, B, D, A, R, Rep, F>) -> Self {
        cfg.assert();

        let elector = cfg.elector.build(cfg.scheme.participants());
        let actor = Actor::new(
            context.child("actor"),
            ActorConfig {
                scheme: cfg.scheme,
                elector,
                blocker: cfg.blocker,
                automaton: cfg.automaton,
                relay: cfg.relay,
                reporter: cfg.reporter,
                partition: cfg.partition,
                epoch: cfg.epoch,
                floor: cfg.floor,
                replay_buffer: cfg.replay_buffer,
                write_buffer: cfg.write_buffer,
                page_cache: cfg.page_cache,
                leader_timeout: cfg.leader_timeout,
                certification_timeout: cfg.certification_timeout,
                summary_interval: cfg.summary_interval,
            },
        );

        Self {
            context: ContextCell::new(context),
            actor,
        }
    }

    /// Starts the engine over its single authenticated p2p channel.
    ///
    /// Replays the journal before entering the initial view or transmitting any messages.
    ///
    /// # Network Channel
    ///
    /// `network` must be dedicated to this exact protocol instance `(application, variant, epoch,
    /// validator)` because non-participants are blocked on their first message, pure and
    /// signed-finalize variants have different wire formats, and the six unsigned statement kinds
    /// carry no instance tag. Non-participants and peers sending malformed bytes, invalid
    /// `Finalize` signatures, or conflicting votes are blocked, while wrong-epoch statements from
    /// current participants are dropped silently. Size the channel using
    /// [`max_payload_size`](super::max_payload_size) and the quota guidance on [`Config`].
    pub fn start(
        mut self,
        network: (
            impl Sender<PublicKey = P>,
            impl Receiver<PublicKey = P>,
        ),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    async fn run(
        self,
        network: (
            impl Sender<PublicKey = P>,
            impl Receiver<PublicKey = P>,
        ),
    ) {
        let (sender, receiver) = network;
        let mut actor_task = self.actor.start(sender, receiver);
        let mut shutdown = self.context.stopped();
        select! {
            _ = &mut shutdown => {
                debug!("context shutdown, stopping unsigned simplex engine");
            },
            actor = &mut actor_task => {
                debug!(?actor, "unsigned simplex actor stopped, shutting down engine");
            },
        }
    }
}
