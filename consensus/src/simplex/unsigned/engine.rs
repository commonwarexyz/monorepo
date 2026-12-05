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
            scheme::Scheme,
        },
    },
};
use commonware_cryptography::{Digest, PublicKey, certificate::Scheme as _};
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell};
use tracing::debug;

/// Signature-free Simplex consensus engine.
///
/// Wraps a single consensus actor that owns the protocol state machine, segmented journal,
/// runtime timers, application interfaces, and one authenticated p2p channel.
pub struct Engine<E, P, L, B, D, A, R, F>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    L: elector::Config<Scheme<P>>,
    L::Elector: Elector<Scheme<P>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    F: Reporter<Activity = Activity<Scheme<P>, D>>,
{
    context: ContextCell<E>,
    actor: Actor<E, P, L::Elector, B, D, A, R, F>,
}

impl<E, P, L, B, D, A, R, F> Engine<E, P, L, B, D, A, R, F>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    L: elector::Config<Scheme<P>>,
    L::Elector: Elector<Scheme<P>, Mode = Scheduled>,
    B: Blocker<PublicKey = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, PublicKey = P, Plan = Plan<P>>,
    F: Reporter<Activity = Activity<Scheme<P>, D>>,
{
    /// Creates a new signature-free Simplex engine after validating `cfg`.
    ///
    /// # Panics
    ///
    /// Panics if `cfg` fails [`Config::assert`].
    pub fn new(context: E, cfg: Config<P, L, B, D, A, R, F>) -> Self {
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
    /// `network` must be scoped to this engine's epoch (for example, a muxed sub-channel per
    /// epoch) because any peer outside this epoch's participant set is blocked on its first
    /// message. It carries bounded [`Batch`](super::Batch) messages containing live votes,
    /// periodic `Finalized` statements, and compact `NullifiedBitmap` summaries. Peers are
    /// authenticated exclusively by their connection identity. Non-participants and peers
    /// sending malformed bytes or conflicting votes are blocked, while wrong-epoch statements
    /// from current participants are dropped silently. Size the channel using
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
