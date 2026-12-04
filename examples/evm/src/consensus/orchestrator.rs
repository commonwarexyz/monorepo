//! Generic fixed-epoch Simplex orchestrator (no DKG).
//!
//! Runs one [`simplex::Engine`] per fixed epoch on muxed vote, certificate, and
//! resolver subchannels. Generic over any P2P peer identity `SB::PublicKey` and
//! Simplex certificate scheme `SB::Scheme` via [`SchemeBuilder`].

use crate::consensus::{
    DynamicProvider, EpochCommitteeStore, OnChainCommitteeProvider, SchemeBuilder,
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy},
};
use commonware_consensus::{
    Block as ConsensusBlock, CertifiableAutomaton, Heightable as _, Relay, Reporter,
    marshal::{
        Update,
        core::{Mailbox as MarshalMailbox, Variant as MarshalVariant},
    },
    simplex::{
        self, Floor, Plan,
        config::{ForwardPolicy, SkipPolicy},
        elector::Config as Elector,
        scheme::Scheme as SimplexScheme,
        types::{Activity, Context},
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, ViewDelta},
};
use commonware_cryptography::{Hasher, certificate::Scheme as _};
use commonware_macros::select_loop;
use commonware_p2p::{
    Blocker, Channel, Manager as P2pManager, Message as P2pMessage, Receiver, Sender, TrackedPeers,
    utils::mux::{Builder as _, MuxHandle, Muxer},
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    ContextCell, Handle, Network, Spawner, buffer::paged::CacheRef, spawn_cell,
};
use commonware_storage::Context as StorageContext;
use commonware_utils::{
    Acknowledgement as _, NonZeroDuration, acknowledgement::Exact, channel::mpsc, ordered::Set,
    vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{
    collections::VecDeque,
    marker::PhantomData,
    num::{NonZeroU64, NonZeroUsize},
    time::Duration,
};
use tracing::{debug, info, warn};

/// Simplex settings applied to every epoch engine.
#[derive(Clone)]
pub struct SimplexConfig<L> {
    pub elector: L,
    pub mailbox_size: NonZeroUsize,
    pub replay_buffer: NonZeroUsize,
    pub write_buffer: NonZeroUsize,
    pub page_cache: CacheRef,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub timeout_retry: Duration,
    pub fetch_timeout: NonZeroDuration,
    pub fetch_retry_delay: Duration,
    pub view_retention: ViewDelta,
    pub skip: SkipPolicy,
    pub track_historical_votes: bool,
    pub forward: ForwardPolicy,
}

/// Finalized block notification delivered by Marshal to the orchestrator.
pub struct Finalized {
    height: Height,
    acknowledgement: Exact,
}

impl Policy for Finalized {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut VecDeque<Self>, message: Self) {
        overflow.push_back(message);
    }
}

/// Reporter handle installed in Marshal to notify the orchestrator of finalized blocks.
pub struct Mailbox<B> {
    sender: mailbox::Sender<Finalized>,
    _block: PhantomData<fn() -> B>,
}

impl<B> Clone for Mailbox<B> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
            _block: PhantomData,
        }
    }
}

impl<B: ConsensusBlock> Reporter for Mailbox<B> {
    type Activity = Update<B>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };
        self.sender.enqueue(Finalized {
            height: block.height(),
            acknowledgement,
        })
    }
}

/// Configuration for the generic fixed-epoch [`Actor`].
pub struct Config<E, H, SB, B, M, MV, A, L, S>
where
    E: StorageContext,
    H: Hasher,
    SB: SchemeBuilder,
    MV: MarshalVariant,
    S: Strategy,
{
    pub blocker: B,
    pub manager: M,
    pub provider: DynamicProvider<SB::Scheme>,
    pub committee_store: EpochCommitteeStore<E, SB::PublicKey>,
    pub committee_provider: OnChainCommitteeProvider<E, H, SB::PublicKey, S>,
    pub scheme_builder: SB,
    pub marshal: MarshalMailbox<SB::Scheme, MV>,
    pub application: A,
    pub strategy: S,
    pub simplex: SimplexConfig<L>,
    pub blocks_per_epoch: NonZeroU64,
    pub mailbox_size: NonZeroUsize,
    pub partition_prefix: String,
}

struct Channels<S: Sender> {
    vote: MuxHandle<S>,
    vote_backup: mpsc::Receiver<(Channel, P2pMessage<S::PublicKey>)>,
    certificate: MuxHandle<S>,
    certificate_backup: mpsc::Receiver<(Channel, P2pMessage<S::PublicKey>)>,
    resolver: MuxHandle<S>,
}

struct ActiveEpoch {
    epoch: Epoch,
    handle: Handle<()>,
}

impl Drop for ActiveEpoch {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Runs one Simplex consensus engine per fixed epoch, generic over `SB: SchemeBuilder`.
pub struct Actor<E, H, SB, B, M, MV, A, L, S>
where
    E: Spawner + StorageContext + CryptoRng + Network,
    H: Hasher,
    SB: SchemeBuilder,
    SB::Scheme: SimplexScheme<MV::Commitment>,
    B: Blocker<PublicKey = SB::PublicKey>,
    M: P2pManager<PublicKey = SB::PublicKey>,
    MV: MarshalVariant,
    A: CertifiableAutomaton<
            Context = Context<MV::Commitment, SB::PublicKey>,
            Digest = MV::Commitment,
        > + Relay<Digest = MV::Commitment, PublicKey = SB::PublicKey, Plan = Plan<SB::PublicKey>>
        + Reporter<Activity = Activity<SB::Scheme, MV::Commitment>>,
    L: Elector<SB::Scheme>,
    S: Strategy,
{
    context: ContextCell<E>,
    mailbox: mailbox::Receiver<Finalized>,
    blocker: B,
    manager: M,
    provider: DynamicProvider<SB::Scheme>,
    committee_store: EpochCommitteeStore<E, SB::PublicKey>,
    committee_provider: OnChainCommitteeProvider<E, H, SB::PublicKey, S>,
    scheme_builder: SB,
    marshal: MarshalMailbox<SB::Scheme, MV>,
    application: A,
    strategy: S,
    simplex: SimplexConfig<L>,
    blocks_per_epoch: NonZeroU64,
    partition_prefix: String,
}

impl<E, H, SB, B, M, MV, A, L, S> Actor<E, H, SB, B, M, MV, A, L, S>
where
    E: Spawner + StorageContext + CryptoRng + Network,
    H: Hasher,
    SB: SchemeBuilder,
    SB::Scheme: SimplexScheme<MV::Commitment>,
    B: Blocker<PublicKey = SB::PublicKey>,
    M: P2pManager<PublicKey = SB::PublicKey>,
    MV: MarshalVariant,
    A: CertifiableAutomaton<
            Context = Context<MV::Commitment, SB::PublicKey>,
            Digest = MV::Commitment,
        > + Relay<Digest = MV::Commitment, PublicKey = SB::PublicKey, Plan = Plan<SB::PublicKey>>
        + Reporter<Activity = Activity<SB::Scheme, MV::Commitment>>,
    L: Elector<SB::Scheme>,
    S: Strategy,
{
    /// Creates the orchestrator actor and its Marshal reporter mailbox.
    pub fn new(
        context: E,
        config: Config<E, H, SB, B, M, MV, A, L, S>,
    ) -> (Self, Mailbox<MV::ApplicationBlock>) {
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), config.mailbox_size);
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                blocker: config.blocker,
                manager: config.manager,
                provider: config.provider,
                committee_store: config.committee_store,
                committee_provider: config.committee_provider,
                scheme_builder: config.scheme_builder,
                marshal: config.marshal,
                application: config.application,
                strategy: config.strategy,
                simplex: config.simplex,
                blocks_per_epoch: config.blocks_per_epoch,
                partition_prefix: config.partition_prefix,
            },
            Mailbox {
                sender,
                _block: PhantomData,
            },
        )
    }

    /// Starts the orchestrator on the vote, certificate, and resolver P2P channels.
    pub fn start<NS, NR>(
        mut self,
        votes: (NS, NR),
        certificates: (NS, NR),
        resolver: (NS, NR),
    ) -> Handle<()>
    where
        NS: Sender<PublicKey = SB::PublicKey>,
        NR: Receiver<PublicKey = SB::PublicKey>,
    {
        spawn_cell!(self.context, self.run(votes, certificates, resolver))
    }

    async fn run<NS, NR>(mut self, votes: (NS, NR), certificates: (NS, NR), resolver: (NS, NR))
    where
        NS: Sender<PublicKey = SB::PublicKey>,
        NR: Receiver<PublicKey = SB::PublicKey>,
    {
        let mut channels = self.create_channels(votes, certificates, resolver);
        let epocher = FixedEpocher::new(self.blocks_per_epoch);

        let start_epoch =
            self.marshal
                .get_processed()
                .await
                .map_or_else(Epoch::zero, |processed| {
                    epocher
                        .containing(processed.height().next())
                        .expect("epocher must cover every height")
                        .epoch()
                });

        let Some(mut active) = self.enter_epoch(start_epoch, &epocher, &mut channels).await else {
            return;
        };

        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping orchestrator");
            },
            Some((subchannel, (from, _))) = channels.vote_backup.recv() else {
                debug!("vote backup channel closed, stopping orchestrator");
                break;
            } => {
                self.hint_future_epoch(&epocher, active.epoch, subchannel, from);
            },
            Some((subchannel, (from, _))) = channels.certificate_backup.recv() else {
                debug!("certificate backup channel closed, stopping orchestrator");
                break;
            } => {
                self.hint_future_epoch(&epocher, active.epoch, subchannel, from);
            },
            result = &mut active.handle => {
                warn!(epoch = %active.epoch, ?result, "simplex engine stopped");
                break;
            },
            Some(finalized) = self.mailbox.recv() else {
                debug!("orchestrator mailbox closed");
                break;
            } => {
                if !self.handle_finalized(finalized, &epocher, &mut active, &mut channels).await {
                    break;
                }
            },
        }
    }

    fn create_channels<NS, NR>(
        &self,
        (vote_sender, vote_receiver): (NS, NR),
        (certificate_sender, certificate_receiver): (NS, NR),
        (resolver_sender, resolver_receiver): (NS, NR),
    ) -> Channels<NS>
    where
        NS: Sender<PublicKey = SB::PublicKey>,
        NR: Receiver<PublicKey = SB::PublicKey>,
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

    fn hint_future_epoch(
        &self,
        epocher: &FixedEpocher,
        ours: Epoch,
        subchannel: Channel,
        from: SB::PublicKey,
    ) {
        let theirs = Epoch::new(subchannel);
        if theirs <= ours {
            return;
        }
        let boundary = epocher.last(ours).expect("epocher must cover every epoch");
        debug!(%ours, %theirs, ?from, %boundary, "peer ahead, hinting boundary finalization");
        self.marshal
            .hint_finalized(boundary, NonEmptyVec::new(from));
    }

    async fn handle_finalized<NS>(
        &mut self,
        finalized: Finalized,
        epocher: &FixedEpocher,
        active: &mut ActiveEpoch,
        channels: &mut Channels<NS>,
    ) -> bool
    where
        NS: Sender<PublicKey = SB::PublicKey>,
    {
        let last = epocher
            .last(active.epoch)
            .expect("epocher must cover every epoch");
        if finalized.height < last {
            finalized.acknowledgement.acknowledge();
            return true;
        }
        assert_eq!(
            finalized.height, last,
            "marshal skipped boundary {} of epoch {}",
            last, active.epoch
        );

        let next_epoch = active.epoch.next();
        let Some(next) = self.enter_epoch(next_epoch, epocher, channels).await else {
            return false;
        };
        *active = next;
        finalized.acknowledgement.acknowledge();
        true
    }

    async fn resolve_committee(&mut self, epoch: Epoch) -> Set<SB::PublicKey> {
        if let Some(stored) = self.committee_store.get(epoch) {
            return stored;
        }
        let committee = self.committee_provider.committee_for_epoch(epoch).await;
        self.committee_store.put(epoch, &committee).await;
        committee
    }

    async fn enter_epoch<NS>(
        &mut self,
        epoch: Epoch,
        epocher: &FixedEpocher,
        channels: &mut Channels<NS>,
    ) -> Option<ActiveEpoch>
    where
        NS: Sender<PublicKey = SB::PublicKey>,
    {
        let parent_height = epoch
            .previous()
            .and_then(|prev| epocher.last(prev))
            .unwrap_or_else(Height::zero);
        let Some(parent_block) = self.marshal.get_block(parent_height).await else {
            warn!(%epoch, %parent_height, "marshal stopped before boundary block lookup");
            return None;
        };
        let floor_commitment = MV::commitment(&parent_block);

        let participants = self.resolve_committee(epoch).await;
        let scheme = self.scheme_builder.build(participants.clone());
        let is_signer = scheme.me().is_some();
        self.provider.register(epoch, scheme.clone());

        let _ = self
            .manager
            .track(epoch.get(), TrackedPeers::primary(participants));

        let Ok(vote) = channels.vote.register(epoch.get()).await else {
            warn!(%epoch, "vote mux closed");
            return None;
        };
        let Ok(certificate) = channels.certificate.register(epoch.get()).await else {
            warn!(%epoch, "certificate mux closed");
            return None;
        };
        let Ok(resolver) = channels.resolver.register(epoch.get()).await else {
            warn!(%epoch, "resolver mux closed");
            return None;
        };

        let engine_ctx = self
            .context
            .child("consensus_engine")
            .with_attribute("epoch", epoch);
        let engine = simplex::Engine::new(
            engine_ctx,
            simplex::Config {
                scheme,
                elector: self.simplex.elector.clone(),
                blocker: self.blocker.clone(),
                automaton: self.application.clone(),
                relay: self.application.clone(),
                reporter: self.application.clone(),
                strategy: self.strategy.clone(),
                partition: format!("{}_consensus_{epoch}", self.partition_prefix),
                mailbox_size: self.simplex.mailbox_size,
                epoch,
                floor: Floor::Genesis(floor_commitment),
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
        let handle = engine.start(vote, certificate, resolver);
        info!(%epoch, is_signer, "entered consensus epoch");
        Some(ActiveEpoch { epoch, handle })
    }
}
