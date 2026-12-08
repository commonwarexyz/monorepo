//! Epoch-transition orchestrator driving epoch-scoped Vinaigrette presigner actors.

use super::{
    ingress::{Mailbox, Message},
    metrics::Metrics,
};
use commonware_consensus::{
    simplex::scheme::vinaigrette::{
        SimplexSlot,
        mpc::MacMode,
        presigner::{
            Actor as PresignerActor, Config as PresignerConfig, Mailbox as PresignerMailbox,
            PreCookPolicy,
        },
    },
    types::{Epoch, View, ViewDelta},
};
use commonware_cryptography::{
    PublicKey,
    certificate::PresignedScheme,
    vinaigrette::{
        FileKeyStore, Params, ShamirPresignatureShare, distributed::DistributedKeyShare,
    },
};
use commonware_macros::{select, select_loop};
use commonware_p2p::{Blocker, Receiver, Sender, utils::mux::Muxer};
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics as RuntimeMetrics, Spawner, spawn_cell,
};
use commonware_utils::{channel::mpsc, ordered::Set};
use rand_core::CryptoRng;
use std::time::Duration;

const PRESIGNER_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

async fn stop_presigner<E: Clock>(clock: &E, prev: ActiveEpoch) {
    drop(prev.mailbox);
    let mut handle = prev.handle;
    select! {
        _ = &mut handle => {},
        _ = clock.sleep(PRESIGNER_DRAIN_TIMEOUT) => {
            handle.abort();
            let _ = handle.await;
        },
    }
}

/// Epoch-specific key share, committee, and scheme installed when entering a new epoch.
pub struct EpochSpec<Pk: PublicKey, P: Params, Sch> {
    /// Epoch identifier (must strictly advance across transitions).
    pub epoch: Epoch,
    /// Ordered committee for `epoch`.
    pub participants: Set<Pk>,
    /// Local validator's distributed key share produced by DKG or proactive resharing.
    pub key_share: DistributedKeyShare<P>,
    /// Simplex Vinaigrette scheme bound to `epoch`.
    pub scheme: Sch,
    /// Optional crash-safe key store for persisting this epoch's key state.
    pub key_store: Option<FileKeyStore<P>>,
}

/// Static presigning configuration shared across all epochs managed by [`Actor`].
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Lookahead window of future views kept pre-cooked per epoch.
    pub lookahead: ViewDelta,
    /// Target slots per amortized Direct King-DN batch.
    pub batch_size: usize,
    /// Number of concurrent Direct King-DN workers per epoch presigner.
    pub num_workers: usize,
    /// Per-verifier MAC delivery mode.
    pub mac_mode: MacMode,
    /// Eager `AllPhases` vs lazy-nullify `HappyPathOnly` policy.
    pub pre_cook_policy: PreCookPolicy,
}

struct ActiveEpoch {
    epoch: Epoch,
    mailbox: PresignerMailbox,
    handle: Handle<()>,
}

/// Orchestrator actor bridging proactive Vinaigrette epoch transitions with single-epoch
/// [`PresignerActor`] instances over one epoch-multiplexed P2P channel.
pub struct Actor<E, Pk, P, Sch, S, R, B>
where
    E: Clock + CryptoRng + Spawner + RuntimeMetrics,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    context: ContextCell<E>,
    cfg: Config,
    network: (S, R),
    blocker: B,
    mailbox: mpsc::UnboundedReceiver<Message<Pk, P, Sch>>,
    metrics: Metrics,
}

impl<E, Pk, P, Sch, S, R, B> Actor<E, Pk, P, Sch, S, R, B>
where
    E: Clock + CryptoRng + Spawner + RuntimeMetrics,
    Pk: PublicKey,
    P: Params,
    Sch: PresignedScheme<Slot = SimplexSlot, Presignature = ShamirPresignatureShare<P>>,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    /// Creates a new epoch orchestrator operating over one `(Sender, Receiver)` P2P channel
    /// (multiplexed by epoch subchannel via [`Muxer`]) and returns `(Actor, Mailbox)`.
    pub fn new(
        context: E,
        cfg: Config,
        network: (S, R),
        blocker: B,
    ) -> (Self, Mailbox<Pk, P, Sch>) {
        let metrics = Metrics::new(&context);
        let (mailbox, rx) = Mailbox::new();
        (
            Self {
                context: ContextCell::new(context),
                cfg,
                network,
                blocker,
                mailbox: rx,
                metrics,
            },
            mailbox,
        )
    }

    /// Starts the epoch orchestrator actor.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        let (net_tx, net_rx) = self.network;
        let (muxer, mut mux_handle) = Muxer::new(self.context.child("epoch_muxer"), net_tx, net_rx);
        let _muxer_handle = muxer.start();
        let mut active: Option<ActiveEpoch> = None;

        select_loop! {
            self.context,
            on_stopped => {},
            msg = self.mailbox.recv() => {
                let Some(msg) = msg else {
                    break;
                };
                match msg {
                    Message::EnterEpoch(spec) => {
                        if let Some(prev) = &active
                            && spec.epoch <= prev.epoch
                        {
                            self.metrics.stale_epochs_ignored_total.inc();
                            continue;
                        }
                        // Retire prior epoch presigner gracefully before starting the new epoch.
                        if let Some(prev) = active.take() {
                            stop_presigner(self.context.as_present(), prev).await;
                        }
                        let epoch_u64 = spec.epoch.get();
                        let Ok((sub_tx, sub_rx)) = mux_handle.register(epoch_u64).await else {
                            break;
                        };
                        let base_session_id = epoch_u64.wrapping_shl(32);
                        let (presigner, presigner_mb) = PresignerActor::new(
                            self.context
                                .child("presigner")
                                .with_attribute("epoch", epoch_u64),
                            PresignerConfig {
                                epoch: spec.epoch,
                                base_session_id,
                                participants: spec.participants,
                                key_share: spec.key_share,
                                scheme: spec.scheme,
                                lookahead: self.cfg.lookahead,
                                batch_size: self.cfg.batch_size,
                                num_workers: self.cfg.num_workers,
                                mac_mode: self.cfg.mac_mode,
                                pre_cook_policy: self.cfg.pre_cook_policy,
                                key_store: spec.key_store,
                            },
                            (sub_tx, sub_rx),
                            self.blocker.clone(),
                        );
                        // Prime initial lookahead window starting at View 1 immediately.
                        presigner_mb.advance(spec.epoch, View::new(1), View::zero());
                        let handle = presigner.start();
                        self.metrics.active_epoch.set(epoch_u64 as i64);
                        self.metrics.epoch_transitions_total.inc();
                        active = Some(ActiveEpoch {
                            epoch: spec.epoch,
                            mailbox: presigner_mb,
                            handle,
                        });
                    }
                    Message::Advance { epoch, tip, floor } => {
                        if let Some(curr) = &active
                            && curr.epoch == epoch
                        {
                            curr.mailbox.advance(epoch, tip, floor);
                        }
                    }
                    Message::RequestNullify { epoch, view } => {
                        if let Some(curr) = &active
                            && curr.epoch == epoch
                        {
                            curr.mailbox.request_nullify(epoch, view);
                        }
                    }
                }
            },
        }

        if let Some(prev) = active.take() {
            stop_presigner(self.context.as_present(), prev).await;
        }
    }
}
