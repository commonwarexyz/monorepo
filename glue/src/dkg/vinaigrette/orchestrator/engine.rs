//! Simplex consensus engine orchestration for Vinaigrette epoch transitions.
//!
//! Mirrors [`crate::dkg::orchestrator::Actor`] for Classic UOV Vinaigrette:
//! runs one [`simplex::Engine`] per epoch over epoch-multiplexed `(vote, certificate, resolver)`
//! channels (wrapping the vote channel with
//! [`wrap_vote_network`] in [`MacMode::PerVerifier`] so column-sliced per-verifier Carter-Wegman
//! MAC tags are attached and verified), gates each epoch transition on [`Gate`], activates
//! epoch peer sets via [`Manager`], records durable boundary
//! checkpoints in [`StateSyncPlan`](crate::dkg::vinaigrette::state_sync::Plan), and uses
//! future-epoch backup messages to hint missing boundary finalizations to marshal.

use crate::dkg::{
    fence::Gate,
    network::Manager,
    orchestrator::SimplexConfig,
    vinaigrette::{
        ReshareBlock,
        state_sync::{self, Checkpoint, Plan as StateSyncPlan},
        types::EpochInfo,
    },
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy, Sender as ActorSender},
};
use commonware_consensus::{
    CertifiableAutomaton, Heightable as _, Relay, Reporter,
    marshal::{
        Update,
        core::{Mailbox as MarshalMailbox, Variant as MarshalVariant},
    },
    simplex::{
        self, Floor, Plan,
        elector::Config as Elector,
        scheme::{
            self,
            vinaigrette::{SimplexSlot, mpc::MacMode, wrap_vote_network},
        },
        types::{Activity, Context},
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height},
};
use commonware_cryptography::{
    Digest, Digested,
    certificate::{MacScheme, Provider, Verifier},
    vinaigrette::MacTag,
};
use commonware_macros::{select, select_loop};
use commonware_p2p::{
    Blocker, Channel, Message as P2pMessage, Receiver, Sender,
    utils::mux::{Builder, MuxHandle, Muxer},
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Network, Spawner, Storage, spawn_cell,
    telemetry::metrics::{Gauge, GaugeExt as _, MetricsExt as _},
};
use commonware_utils::{Acknowledgement, acknowledgement::Exact, channel::mpsc, vec::NonEmptyVec};
use rand_core::CryptoRng;
use std::{
    collections::VecDeque,
    num::{NonZeroU64, NonZeroUsize},
};
use tracing::{debug, error, info, warn};

/// Messages accepted by [`EngineActor`].
pub enum EngineMessage<B: ReshareBlock, ACK: Acknowledgement = Exact> {
    /// Finalized block delivered by marshal, acknowledged after any epoch transition completes.
    Finalized {
        /// Finalized application block.
        block: Digested<B>,
        /// Acknowledgement resolved once the block's epoch effects are durable.
        acknowledgement: ACK,
    },
}

impl<B: ReshareBlock, ACK: Acknowledgement> Policy for EngineMessage<B, ACK> {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut VecDeque<Self>, message: Self) {
        overflow.push_back(message);
    }
}

/// Mailbox for delivering finalized marshal updates to [`EngineActor`].
#[derive(Clone)]
pub struct EngineMailbox<B: ReshareBlock, ACK: Acknowledgement = Exact> {
    sender: ActorSender<EngineMessage<B, ACK>>,
}

impl<B: ReshareBlock, ACK: Acknowledgement> EngineMailbox<B, ACK> {
    /// Creates a mailbox backed by `sender`.
    pub const fn new(sender: ActorSender<EngineMessage<B, ACK>>) -> Self {
        Self { sender }
    }
}

impl<B: ReshareBlock, ACK: Acknowledgement> Reporter for EngineMailbox<B, ACK> {
    type Activity = Update<B, ACK>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };
        self.sender.enqueue(EngineMessage::Finalized {
            block,
            acknowledgement,
        })
    }
}

struct Channels<S: Sender> {
    vote: MuxHandle<S>,
    vote_backup: mpsc::Receiver<(Channel, P2pMessage<S::PublicKey>)>,
    certificate: MuxHandle<S>,
    certificate_backup: mpsc::Receiver<(Channel, P2pMessage<S::PublicKey>)>,
    resolver: MuxHandle<S>,
}

struct ActiveEngine {
    epoch: Epoch,
    handle: Handle<()>,
}

impl Drop for ActiveEngine {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

enum EnterEpochError<E> {
    GateClosed,
    PeerSet(E),
    MuxClosed,
    Stopped,
}

type SigOf<MV> = <<MV as MarshalVariant>::ApplicationBlock as ReshareBlock>::Signature;
type DirOf<MV> = <<MV as MarshalVariant>::ApplicationBlock as ReshareBlock>::Directory;

struct ResolvedStart<S, D, MV>
where
    S: scheme::Scheme<D>,
    D: Digest,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = S::PublicKey>,
{
    epoch: Epoch,
    floor: Floor<S, D>,
    info: EpochInfo<S::PublicKey, SigOf<MV>, DirOf<MV>>,
}

/// Configuration for [`EngineActor`].
pub struct EngineConfig<B, M, P, MV, A, L, T>
where
    P: Provider<Scope = Epoch>,
    P::Scheme: scheme::Scheme<MV::Commitment> + MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = <P::Scheme as Verifier>::PublicKey>,
{
    /// Network blocker shared with each epoch consensus engine.
    pub oracle: B,
    /// Peer manager that activates each epoch's peers and transport directory.
    pub manager: M,
    /// Provider of epoch-scoped Vinaigrette consensus schemes.
    pub provider: P,
    /// Marshal mailbox used to read boundary blocks and hint missing finalizations.
    pub marshal: MarshalMailbox<P::Scheme, MV>,
    /// Application automaton, relay, and reporter used by each epoch consensus engine.
    pub application: A,
    /// Strategy for parallel verification and signing work.
    pub strategy: T,
    /// Simplex settings applied to every epoch engine.
    pub simplex: SimplexConfig<L>,
    /// Per-verifier MAC delivery mode. In [`MacMode::PerVerifier`], each epoch's vote
    /// channel is wrapped with [`wrap_vote_network`] so column-sliced MAC tags are attached
    /// outbound and installed write-once inbound.
    pub mac_mode: MacMode,
    /// The actor enters an epoch only after this gate reaches it.
    pub gate: Gate,
    /// Durable state-sync and epoch-checkpoint plan.
    pub state_sync: StateSyncPlan<P::Scheme, MV>,
    /// Number of blocks in each epoch.
    pub blocks_per_epoch: NonZeroU64,
    /// Maximum number of finalized-block reports to buffer.
    pub mailbox_size: NonZeroUsize,
    /// Partition prefix used for per-epoch consensus journals.
    pub partition_prefix: String,
}

/// Runs one Simplex consensus engine per Vinaigrette epoch across finalized boundaries.
pub struct EngineActor<E, B, M, P, MV, A, L, T, ACK = Exact>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    B: Blocker<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    M: Manager<
            PublicKey = <P::Scheme as Verifier>::PublicKey,
            Directory = <MV::ApplicationBlock as ReshareBlock>::Directory,
        >,
    P: Provider<Scope = Epoch>,
    P::Scheme: scheme::Scheme<MV::Commitment> + MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    A: CertifiableAutomaton<
            Context = Context<MV::Commitment, <P::Scheme as Verifier>::PublicKey>,
            Digest = MV::Commitment,
        > + Relay<
            Digest = MV::Commitment,
            PublicKey = <P::Scheme as Verifier>::PublicKey,
            Plan = Plan<<P::Scheme as Verifier>::PublicKey>,
        > + Reporter<Activity = Activity<P::Scheme, MV::Commitment>>,
    L: Elector<P::Scheme>,
    T: Strategy,
    ACK: Acknowledgement,
{
    context: ContextCell<E>,
    mailbox: mailbox::Receiver<EngineMessage<MV::ApplicationBlock, ACK>>,
    oracle: B,
    manager: M,
    provider: P,
    marshal: MarshalMailbox<P::Scheme, MV>,
    application: A,
    strategy: T,
    simplex: SimplexConfig<L>,
    mac_mode: MacMode,
    gate: Gate,
    state_sync: StateSyncPlan<P::Scheme, MV>,
    blocks_per_epoch: NonZeroU64,
    partition_prefix: String,
    latest_epoch: Gauge,
}

impl<E, B, M, P, MV, A, L, T, ACK> EngineActor<E, B, M, P, MV, A, L, T, ACK>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage + Network,
    B: Blocker<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    M: Manager<
            PublicKey = <P::Scheme as Verifier>::PublicKey,
            Directory = <MV::ApplicationBlock as ReshareBlock>::Directory,
        >,
    P: Provider<Scope = Epoch>,
    P::Scheme: scheme::Scheme<MV::Commitment> + MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    MV: MarshalVariant,
    MV::ApplicationBlock: ReshareBlock<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    A: CertifiableAutomaton<
            Context = Context<MV::Commitment, <P::Scheme as Verifier>::PublicKey>,
            Digest = MV::Commitment,
        > + Relay<
            Digest = MV::Commitment,
            PublicKey = <P::Scheme as Verifier>::PublicKey,
            Plan = Plan<<P::Scheme as Verifier>::PublicKey>,
        > + Reporter<Activity = Activity<P::Scheme, MV::Commitment>>,
    L: Elector<P::Scheme>,
    T: Strategy,
    ACK: Acknowledgement,
{
    /// Creates a new Vinaigrette consensus engine orchestrator and its [`EngineMailbox`].
    pub fn new(
        context: E,
        config: EngineConfig<B, M, P, MV, A, L, T>,
    ) -> (Self, EngineMailbox<MV::ApplicationBlock, ACK>) {
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        let latest_epoch = context.gauge("latest_epoch", "current Vinaigrette consensus epoch");
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                oracle: config.oracle,
                manager: config.manager,
                provider: config.provider,
                marshal: config.marshal,
                application: config.application,
                strategy: config.strategy,
                simplex: config.simplex,
                mac_mode: config.mac_mode,
                gate: config.gate,
                state_sync: config.state_sync,
                blocks_per_epoch: config.blocks_per_epoch,
                partition_prefix: config.partition_prefix,
                latest_epoch,
            },
            EngineMailbox::new(sender),
        )
    }

    /// Starts the engine orchestrator over `(votes, certificates, resolver)` channels
    /// multiplexed by epoch.
    pub fn start<S, R>(
        mut self,
        votes: (S, R),
        certificates: (S, R),
        resolver: (S, R),
    ) -> Handle<()>
    where
        S: Sender<PublicKey = <P::Scheme as Verifier>::PublicKey>,
        R: Receiver<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    {
        spawn_cell!(self.context, self.run(votes, certificates, resolver))
    }

    async fn run<S, R>(mut self, votes: (S, R), certificates: (S, R), resolver: (S, R))
    where
        S: Sender<PublicKey = <P::Scheme as Verifier>::PublicKey>,
        R: Receiver<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    {
        let mut channels = self.create_channels(votes, certificates, resolver);
        let epocher = FixedEpocher::new(self.blocks_per_epoch);
        let Some(start) = self.resolve_start(&epocher).await else {
            debug!("context shutdown while resolving Vinaigrette startup epoch");
            return;
        };
        let mut active = match self
            .enter_epoch(start.epoch, start.floor, &start.info, &mut channels)
            .await
        {
            Ok(active) => active,
            Err(EnterEpochError::GateClosed) => {
                debug!(
                    epoch = start.epoch.get(),
                    "epoch gate closed before startup"
                );
                return;
            }
            Err(EnterEpochError::PeerSet(error)) => {
                warn!(epoch = %start.epoch, %error, "failed to activate startup peer set");
                return;
            }
            Err(EnterEpochError::MuxClosed) => {
                debug!(
                    epoch = start.epoch.get(),
                    "consensus mux closed before startup"
                );
                return;
            }
            Err(EnterEpochError::Stopped) => {
                debug!("context shutdown before startup epoch");
                return;
            }
        };

        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping Vinaigrette engine orchestrator");
            },
            Some((their_epoch, (from, _))) = channels.vote_backup.recv() else {
                debug!("vote mux backup closed, stopping Vinaigrette engine orchestrator");
                break;
            } => {
                self.handle_backup(&epocher, active.epoch, their_epoch, from);
            },
            Some((their_epoch, (from, _))) = channels.certificate_backup.recv() else {
                debug!("certificate mux backup closed, stopping Vinaigrette engine orchestrator");
                break;
            } => {
                self.handle_backup(&epocher, active.epoch, their_epoch, from);
            },
            result = &mut active.handle => match result {
                Ok(()) => {
                    debug!(epoch = active.epoch.get(), "simplex engine stopped");
                    break;
                }
                Err(error) => {
                    panic!("simplex engine for epoch {} stopped unexpectedly: {error}", active.epoch);
                }
            },
            Some(message) = self.mailbox.recv() else {
                debug!("mailbox closed, stopping Vinaigrette engine orchestrator");
                break;
            } => match message {
                EngineMessage::Finalized {
                    block,
                    acknowledgement,
                } => {
                    let keep_running = self
                        .handle_finalized(
                            &epocher,
                            &mut active,
                            block.height(),
                            acknowledgement,
                            &mut channels,
                        )
                        .await;
                    if !keep_running {
                        break;
                    }
                }
            },
        }
    }

    async fn resolve_start(
        &mut self,
        epocher: &FixedEpocher,
    ) -> Option<ResolvedStart<P::Scheme, MV::Commitment, MV>> {
        let recovered_epoch = self
            .marshal
            .get_processed()
            .await
            .map(|processed| state_sync::recovered_epoch(processed, epocher));
        if let Some(material) = self
            .state_sync
            .resolve(
                self.context.as_present().child("state_sync"),
                recovered_epoch,
            )
            .await
        {
            return Some(ResolvedStart {
                epoch: material.info.epoch,
                floor: Floor::Finalized(material.floor),
                info: material.info,
            });
        }

        let epoch = recovered_epoch.unwrap_or_else(Epoch::zero);
        if let Some(checkpoint) = self.state_sync.checkpoint(epoch).await {
            return Some(ResolvedStart {
                epoch,
                floor: Floor::Genesis(checkpoint.commitment()),
                info: checkpoint.info(),
            });
        }

        self.resolve_boundary(epoch, epocher).await
    }

    async fn resolve_boundary(
        &mut self,
        epoch: Epoch,
        epocher: &FixedEpocher,
    ) -> Option<ResolvedStart<P::Scheme, MV::Commitment, MV>> {
        let height = epoch
            .previous()
            .and_then(|e| epocher.last(e))
            .unwrap_or_else(Height::zero);
        let finalization = self.marshal.get_finalization(height).await;
        let Some(boundary) = self.marshal.get_block(height).await else {
            error!(%epoch, %height, "boundary block unavailable, stopping engine orchestrator");
            return None;
        };
        let checkpoint = Checkpoint::new(boundary, finalization);
        let commitment = checkpoint.commitment();
        let info = checkpoint.info();
        assert_eq!(
            info.epoch, epoch,
            "boundary block {height} carries the wrong Vinaigrette epoch"
        );

        let retained_from = self
            .marshal
            .get_processed()
            .await
            .map_or_else(Epoch::zero, |processed| {
                state_sync::recovered_epoch(processed, epocher)
            });
        self.state_sync
            .record_checkpoint(
                self.context.as_present().child("checkpoint"),
                epoch,
                checkpoint,
                retained_from,
            )
            .await;
        Some(ResolvedStart {
            epoch,
            floor: Floor::Genesis(commitment),
            info,
        })
    }

    fn create_channels<S, R>(
        &self,
        (vote_sender, vote_receiver): (S, R),
        (certificate_sender, certificate_receiver): (S, R),
        (resolver_sender, resolver_receiver): (S, R),
    ) -> Channels<S>
    where
        S: Sender<PublicKey = <P::Scheme as Verifier>::PublicKey>,
        R: Receiver<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    {
        let (mux, vote, vote_backup) =
            Muxer::builder(self.context.child("vote_mux"), vote_sender, vote_receiver)
                .with_backup()
                .build();
        mux.start();

        let (mux, certificate, certificate_backup) = Muxer::builder(
            self.context.child("certificate_mux"),
            certificate_sender,
            certificate_receiver,
        )
        .with_backup()
        .build();
        mux.start();

        let (mux, resolver) = Muxer::new(
            self.context.child("resolver_mux"),
            resolver_sender,
            resolver_receiver,
        );
        mux.start();

        Channels {
            vote,
            vote_backup,
            certificate,
            certificate_backup,
            resolver,
        }
    }

    fn handle_backup(
        &self,
        epocher: &FixedEpocher,
        our_epoch: Epoch,
        their_epoch: u64,
        from: <P::Scheme as Verifier>::PublicKey,
    ) {
        let their_epoch = Epoch::new(their_epoch);
        if their_epoch <= our_epoch {
            return;
        }
        let boundary_height = epocher
            .last(our_epoch)
            .expect("our epoch must be covered by epocher");
        self.marshal
            .hint_finalized(boundary_height, NonEmptyVec::new(from));
    }

    async fn handle_finalized<S>(
        &mut self,
        epocher: &FixedEpocher,
        active: &mut ActiveEngine,
        height: Height,
        acknowledgement: ACK,
        channels: &mut Channels<S>,
    ) -> bool
    where
        S: Sender<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    {
        let current = active.epoch;
        let last = epocher
            .last(current)
            .expect("active epoch must be covered by epocher");
        assert!(
            height <= last,
            "finalized block skips the final block of epoch {current}"
        );
        if height != last {
            acknowledgement.acknowledge();
            return true;
        }

        let next_epoch = current.next();
        let Some(start) = self.resolve_boundary(next_epoch, epocher).await else {
            return false;
        };
        let next = match self
            .enter_epoch(next_epoch, start.floor, &start.info, channels)
            .await
        {
            Ok(next) => next,
            Err(EnterEpochError::GateClosed) => return false,
            Err(EnterEpochError::PeerSet(error)) => {
                warn!(%next_epoch, %error, "failed to activate boundary peer set");
                return false;
            }
            Err(EnterEpochError::MuxClosed | EnterEpochError::Stopped) => return false,
        };

        *active = next;
        acknowledgement.acknowledge();
        true
    }

    async fn enter_epoch<S>(
        &mut self,
        epoch: Epoch,
        floor: Floor<P::Scheme, MV::Commitment>,
        info: &EpochInfo<<P::Scheme as Verifier>::PublicKey, SigOf<MV>, DirOf<MV>>,
        channels: &mut Channels<S>,
    ) -> Result<ActiveEngine, EnterEpochError<M::Error>>
    where
        S: Sender<PublicKey = <P::Scheme as Verifier>::PublicKey>,
    {
        let mut shutdown = self.context.stopped();
        select! {
            _ = &mut shutdown => {
                return Err(EnterEpochError::Stopped);
            },
            result = self.gate.wait(epoch) => {
                if result.is_err() {
                    return Err(EnterEpochError::GateClosed);
                }
            },
        };
        drop(shutdown);

        self.manager
            .track(epoch, info.tracked_peers(), &info.directory)
            .map_err(EnterEpochError::PeerSet)?;
        let scheme = self
            .provider
            .scheme(epoch)
            .unwrap_or_else(|| panic!("missing Vinaigrette consensus scheme for epoch {epoch}"));
        let context = self
            .context
            .child("consensus_engine")
            .with_attribute("epoch", epoch);
        let engine = simplex::Engine::new(
            context,
            simplex::Config {
                scheme: scheme.as_ref().clone(),
                elector: self.simplex.elector.clone(),
                blocker: self.oracle.clone(),
                automaton: self.application.clone(),
                relay: self.application.clone(),
                reporter: self.application.clone(),
                strategy: self.strategy.clone(),
                partition: format!("{}_vinaigrette_consensus_{epoch}", self.partition_prefix),
                mailbox_size: self.simplex.mailbox_size,
                epoch,
                floor,
                replay_buffer: self.simplex.replay_buffer,
                write_buffer: self.simplex.write_buffer,
                page_cache: self.simplex.page_cache.clone(),
                leader_timeout: self.simplex.leader_timeout,
                certification_timeout: self.simplex.certification_timeout,
                timeout_retry: self.simplex.timeout_retry,
                fetch_timeout: self.simplex.fetch_timeout,
                fetch_retry_delay: self.simplex.fetch_retry_delay,
                view_retention: self.simplex.view_retention,
                skip: self.simplex.skip,
                forward: self.simplex.forward,
                track_historical_votes: self.simplex.track_historical_votes,
            },
        );

        let Ok((vote_tx, vote_rx)) = channels.vote.register(epoch.get()).await else {
            return Err(EnterEpochError::MuxClosed);
        };
        let Ok(certificate) = channels.certificate.register(epoch.get()).await else {
            return Err(EnterEpochError::MuxClosed);
        };
        let Ok(resolver) = channels.resolver.register(epoch.get()).await else {
            return Err(EnterEpochError::MuxClosed);
        };
        let handle = match self.mac_mode {
            MacMode::PerVerifier(_) => {
                let vote = wrap_vote_network(scheme.as_ref().clone(), vote_tx, vote_rx);
                engine.start(vote, certificate, resolver)
            }
            MacMode::OptimisticNoMac => engine.start((vote_tx, vote_rx), certificate, resolver),
        };
        let _ = self.latest_epoch.try_set(epoch.get());

        info!(%epoch, "entered Vinaigrette consensus epoch");
        Ok(ActiveEngine { epoch, handle })
    }
}
