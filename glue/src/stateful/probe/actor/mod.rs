use super::mailbox::{Mailbox, Message};
use crate::probe::sample::Sample;
use commonware_actor::mailbox::Receiver as ActorReceiver;
use commonware_codec::Read;
use commonware_consensus::{
    simplex::{marshal::core::Variant, scheme::CertificateVerifier},
    types::Epoch,
};
use commonware_cryptography::certificate::{Provider, Roster, ScopeCfg};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, ContextCell, Handle, Metrics, Spawner, spawn_cell};
use commonware_utils::{Array, NonZeroDuration};
use discovery::Discovery;
use rand_core::CryptoRng;
use std::num::NonZeroUsize;

mod discovery;
mod service;

/// Configuration for the [`Probe`] actor.
pub struct Config<E, D, T, N, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    D: Provider<Scope = Epoch>,
    T: Strategy,
    N: Array,
    B: Blocker<Name = N>,
{
    /// The runtime context.
    pub context: E,
    /// Provider of the verifier and roster of each epoch, for finalization verification.
    pub provider: D,
    /// The strategy to use for signature verification.
    pub strategy: T,
    /// The mailbox capacity.
    pub mailbox_size: NonZeroUsize,
    /// Blocker used to block malicious peers.
    pub blocker: B,
    /// Lowest epoch whose finalizations are accepted.
    ///
    /// Requests go to this epoch's participants, only they may contribute replies, and its
    /// committee size sets the `f + 1` sample threshold.
    pub minimum_epoch: Epoch,
    /// Time to wait for a complete sample before starting a new request round.
    pub retry_timeout: NonZeroDuration,
}

/// Discovers a floor from a peer sample, then serves this node's latest finalization to peers.
///
/// See the [module documentation](crate::stateful::probe#lifecycle) for when each phase runs.
pub struct Probe<E, S, D, V, T, N, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    S: CertificateVerifier<V::Commitment> + Roster<Name = N>,
    D: Provider<Scope = Epoch, Verifier = S>,
    V: Variant,
    T: Strategy,
    N: Array,
    B: Blocker<Name = N>,
{
    context: ContextCell<E>,
    mailbox: ActorReceiver<Message<S, V, N>>,
    provider: D,
    strategy: T,
    blocker: B,
    minimum_epoch: Epoch,
    retry_timeout: NonZeroDuration,
}

impl<E, S, D, V, T, N, B> Probe<E, S, D, V, T, N, B>
where
    E: Spawner + CryptoRng + Clock + Metrics,
    S: CertificateVerifier<V::Commitment, Certificate: Read<Cfg: ScopeCfg<Epoch>>>
        + Roster<Name = N>,
    D: Provider<Scope = Epoch, Verifier = S>,
    V: Variant,
    T: Strategy,
    N: Array,
    B: Blocker<Name = N>,
{
    /// Creates a probe actor and its mailbox.
    pub fn new(config: Config<E, D, T, N, B>) -> (Self, Mailbox<S, V>) {
        let (sender, receiver) =
            commonware_actor::mailbox::new(config.context.child("mailbox"), config.mailbox_size);
        let mailbox = Mailbox::new(sender);
        (
            Self {
                context: ContextCell::new(config.context),
                mailbox: receiver,
                provider: config.provider,
                strategy: config.strategy,
                blocker: config.blocker,
                minimum_epoch: config.minimum_epoch,
                retry_timeout: config.retry_timeout,
            },
            mailbox,
        )
    }

    /// Starts the actor on the probe channel `net`.
    pub fn start(mut self, net: (impl Sender<Name = N>, impl Receiver<Name = N>)) -> Handle<()> {
        spawn_cell!(self.context, self.run(net))
    }

    async fn run(
        self,
        (mut sender, mut receiver): (impl Sender<Name = N>, impl Receiver<Name = N>),
    ) {
        Discovery {
            context: self.context,
            mailbox: self.mailbox,
            provider: self.provider,
            strategy: self.strategy,
            blocker: self.blocker,
            retry_timeout: self.retry_timeout,
            minimum_epoch: self.minimum_epoch,
            sample: Sample::new(),
            subscribers: Vec::new(),
        }
        .run(&mut sender, &mut receiver)
        .await;
    }
}
