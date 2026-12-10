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
use commonware_cryptography::{Digest, PublicKey};
use commonware_macros::select;
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell};
use rand_core::CryptoRng;
use tracing::debug;

/// Signature-free Simplex consensus engine, pure (`F = Unsigned`) or signed-finalize
/// (`F = Signed<I>`).
///
/// Wraps a single consensus actor that owns the protocol state machine, segmented journal,
/// runtime timers, application interfaces, and one authenticated p2p channel.
pub struct Engine<E, P, L, B, D, A, R, Rep, F = Unsigned>
where
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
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
    E: Clock + CryptoRng + Spawner + Storage + Metrics,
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
    /// Under [`Unsigned`], the engine draws nothing from `context`.
    /// Under the signed-finalize variant, it seeds the generator of its randomized checks from
    /// `context`, lends it to the check of a configured floor certificate, and then hands it to its
    /// state machine.
    ///
    /// # Panics
    ///
    /// Panics if `cfg` fails [`Config::assert`].
    pub fn new(mut context: E, cfg: Config<P, L, B, D, A, R, Rep, F>) -> Self {
        let mut generator = F::generator(&mut context);
        let (elector, floor, floor_cert) = cfg.validate(&mut generator);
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
                floor,
                floor_cert,
                generator,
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
    /// `network` must be dedicated to this engine's application, variant and epoch, because any
    /// peer outside this epoch's participant set is blocked on its first message.
    /// The two variants also encode different messages.
    /// Every message carries a tag byte. It carries bounded [`Batch`](super::Batch) messages: live
    /// votes, the `Finalized` statement of each decision, and summaries of the node's own
    /// statements.
    /// Under the signed-finalize variant, the channel also carries `Have` rounds and finalization
    /// certificates sent to one peer.
    /// Peers are authenticated exclusively by their connection identity. The actor blocks unknown
    /// peers, malformed messages and conflicting votes. It drops decoded statements from another
    /// epoch.
    /// Under signed finalize, it also drops certificates from another epoch, a quorum check can
    /// identify and block a sender with an invalid signature, and the actor blocks the sender of an
    /// invalid certificate above the floor.
    /// Size the channel using [`max_payload_size`](super::max_payload_size) and the quota guidance
    /// on [`Config`].
    pub fn start(
        mut self,
        network: (impl Sender<PublicKey = P>, impl Receiver<PublicKey = P>),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    async fn run(self, network: (impl Sender<PublicKey = P>, impl Receiver<PublicKey = P>)) {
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
