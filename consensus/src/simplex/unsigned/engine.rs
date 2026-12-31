//! Consensus engine wiring for signature-free Simplex.

use crate::{
    CertifiableAutomaton, Relay, Reporter,
    simplex::{
        Plan,
        elector::{self, Elector, Scheduled},
        types::{CertificateActivity, Context},
        unsigned::{
            actor::{Actor, ActorConfig},
            config::Config,
            verifier::Verifier,
        },
    },
};
use commonware_cryptography::{Digest, PublicKey};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, Storage, spawn_cell};
use tracing::debug;

/// Signature-free Simplex consensus engine.
///
/// Wraps a single consensus actor that owns the protocol state machine, segmented journal,
/// runtime timers, application interfaces, and one authenticated p2p channel.
pub struct Engine<E, P, L, B, D, A, R, Rep>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    L: elector::Config<Verifier<P>>,
    L::Elector: Elector<Verifier<P>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P>, D>>,
{
    context: ContextCell<E>,
    actor: Actor<E, P, L::Elector, B, D, A, R, Rep>,
}

impl<E, P, L, B, D, A, R, Rep> Engine<E, P, L, B, D, A, R, Rep>
where
    E: Clock + Spawner + Storage + Metrics,
    P: PublicKey,
    L: elector::Config<Verifier<P>>,
    L::Elector: Elector<Verifier<P>, Mode = Scheduled>,
    B: Blocker<Name = P>,
    D: Digest,
    A: CertifiableAutomaton<Context = Context<D, P>, Digest = D>,
    R: Relay<Digest = D, Name = P, Plan = Plan<P>>,
    Rep: Reporter<Activity = CertificateActivity<Verifier<P>, D>>,
{
    /// Creates a new signature-free Simplex engine after validating `cfg`.
    ///
    /// # Panics
    ///
    /// Panics if `cfg` fails [`Config::assert`].
    pub fn new(context: E, cfg: Config<P, L, B, D, A, R, Rep>) -> Self {
        let (elector, floor) = cfg.validate();
        let actor = Actor::new(
            context.child("actor"),
            ActorConfig {
                verifier: cfg.verifier,
                elector,
                blocker: cfg.blocker,
                automaton: cfg.automaton,
                relay: cfg.relay,
                reporter: cfg.reporter,
                partition: cfg.partition,
                epoch: cfg.epoch,
                floor,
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
    /// `network` must be dedicated to this engine's application and epoch, because any
    /// peer outside this epoch's participant set is blocked on its first message.
    /// Each bounded [`Batch`](super::Batch) can carry live votes, `Finalized` statements or a
    /// summary of the node's own statements.
    /// Peers are authenticated exclusively by their connection identity. The actor blocks unknown
    /// peers, malformed messages and conflicting votes. It drops decoded statements from another
    /// epoch.
    /// Size the channel using [`max_payload_size`](super::max_payload_size) and the quota guidance
    /// on [`Config`].
    ///
    /// # Stop
    ///
    /// A runtime stop without a timeout waits for the actor to exit. The actor syncs pending
    /// writes if storage remains available. Aborting the handle can interrupt the sync.
    pub fn start(
        mut self,
        network: (impl Sender<Name = P>, impl Receiver<Name = P>),
    ) -> Handle<()> {
        spawn_cell!(self.context, self.run(network))
    }

    async fn run(self, network: (impl Sender<Name = P>, impl Receiver<Name = P>)) {
        // Hold the stop signal so a clean shutdown waits for the actor to sync its journal.
        // Ending this task aborts the actor.
        let _shutdown = self.context.stopped();
        let (sender, receiver) = network;
        let actor = self.actor.start(sender, receiver).await;
        debug!(?actor, "unsigned simplex actor stopped");
    }
}
