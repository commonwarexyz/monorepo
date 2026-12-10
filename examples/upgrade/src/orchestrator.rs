//! Run the consensus engine of one epoch at a time across every cryptographic era and
//! marshal dissemination variants (`standard` and `coding`).
//!
//! Each epoch runs its own Simplex engine on the scheme and dissemination mode [Plan](crate::config::Plan)
//! selects for it. The engine of epoch `e` uses subchannel `e` of the vote, certificate, and
//! resolver channels. When the active marshal delivers the last block of an epoch, the
//! orchestrator transitions to the next one:
//!
//! ```text
//!   same mode:     enter(e + 1) -> swap engine -> acknowledge last block of e
//!
//!   mode switch:   acknowledge last block of e (old marshal syncs processed = H)
//!                       |
//!                       v
//!                  new_marshal.set_anchor(anchor(B_H))   durable anchor at H, closes epoch e
//!                       |
//!                       v
//!                  epochs.name(e + 1, era, new_mode)     disk + new marshal's schedule
//!                       |
//!                       v
//!                  register peer sets -> start engine(e + 1) -> stop engine(e)
//! ```
//!
//! Acknowledging the boundary block on the old marshal before naming `e + 1` in the new
//! marshal's schedule guarantees strict height-ordered delivery to the application across mode
//! switches and restarts: the old marshal has no scheme for `e + 1`, and the new marshal cannot
//! verify or deliver `e + 1` until `e` is durable on disk.

use crate::{
    application::{Application, CodingApplication},
    config::{Dissemination, Era, IO_BUFFER_SIZE, MAILBOX_SIZE},
    epochs::Epochs,
    keys::{Network, Schemes, Suite},
    lift::Lift,
    types::{
        Block, Certificate, CodingBlock, CodingCommitment, CodingMarshal, CodingScheme, Digest,
        Provider, PublicKey, Scheme, StandardMarshal,
    },
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy},
};
use commonware_consensus::{
    CertifiableAutomaton, Heightable as _, Relay, Reporter,
    marshal::{Update, coding::Marshaled, standard::Inline},
    simplex::{
        self, Floor, ForwardPolicy, Plan as RelayPlan, SkipBudget, SkipPolicy, elector::RoundRobin,
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, ViewDelta},
};
use commonware_cryptography::{
    Committable as _, Digest as DigestTrait, Digested, Digestible as _, Sha256,
    certificate::Verifier,
};
use commonware_macros::select_loop;
use commonware_p2p::{
    Channel, Message, Receiver, Sender,
    authenticated::lookup::Oracle,
    utils::mux::{self, Builder as _, MuxHandle, Muxer},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, Storage, buffer::paged::CacheRef, spawn_cell,
    utils::reschedule,
};
use commonware_utils::{
    Acknowledgement as _, NZDuration, acknowledgement::Exact, channel::mpsc, vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{collections::VecDeque, time::Duration};
use tracing::{debug, info, warn};

/// Application wrapper for `marshal::standard` epochs.
pub type StandardAutomaton<E> = Inline<E, Scheme, Application, Block, FixedEpocher>;

/// Application wrapper for `marshal::coding` epochs.
pub type CodingAutomaton<E> = Marshaled<
    E,
    CodingApplication,
    CodingBlock,
    CodingScheme,
    Sha256,
    Provider,
    Sequential,
    FixedEpocher,
>;

/// Messages of unregistered subchannels, each with its subchannel.
type Backup = mpsc::Receiver<(Channel, Message<PublicKey>)>;

/// Finalized block metadata delivered by either marshal, with the acknowledgement it waits for.
pub struct Finalized {
    boundary: Boundary,
    dissemination: Dissemination,
    acknowledgement: Exact,
}

impl Policy for Finalized {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut VecDeque<Self>, message: Self) {
        // A dropped block would never be acknowledged, and marshal would stop delivering blocks.
        overflow.push_back(message);
    }
}

/// Reporter that gives the orchestrator every finalized block `marshal::standard` delivers.
#[derive(Clone)]
pub struct StandardMailbox {
    sender: mailbox::Sender<Finalized>,
}

impl Reporter for StandardMailbox {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };
        self.sender.enqueue(Finalized {
            boundary: Boundary {
                height: block.height(),
                digest: block.digest(),
                timestamp: block.inner().timestamp,
            },
            dissemination: Dissemination::Standard,
            acknowledgement,
        })
    }
}

/// Reporter that gives the orchestrator every finalized block `marshal::coding` delivers.
#[derive(Clone)]
pub struct CodingMailbox {
    sender: mailbox::Sender<Finalized>,
}

impl Reporter for CodingMailbox {
    type Activity = Update<CodingBlock>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        let Update::Block(block, acknowledgement) = activity else {
            return Feedback::Ok;
        };
        self.sender.enqueue(Finalized {
            boundary: Boundary {
                height: block.height(),
                digest: block.digest(),
                timestamp: block.inner().timestamp,
            },
            dissemination: Dissemination::Coding,
            acknowledgement,
        })
    }
}

/// Configuration of the [Actor].
pub struct Config<E: Clock + Metrics + Storage> {
    /// The plan and the nodes of the network.
    pub network: Network,

    /// Schemes the local node votes with.
    pub schemes: Schemes,

    /// Names the era and dissemination mode of each epoch the node enters, for both marshals.
    pub epochs: Epochs<E>,

    /// Registers peer sets with the network and blocks peers for the engines.
    pub oracle: Oracle<PublicKey, Suite>,

    /// Standard marshal that orders finalized blocks for `Dissemination::Standard` epochs.
    pub standard_marshal: StandardMarshal,

    /// Application wrapper given to `Dissemination::Standard` engines.
    pub standard_application: StandardAutomaton<E>,

    /// Coding marshal that orders finalized blocks for `Dissemination::Coding` epochs.
    pub coding_marshal: CodingMarshal,

    /// Application wrapper given to `Dissemination::Coding` engines.
    pub coding_application: CodingAutomaton<E>,

    /// Page cache of the engine journals.
    pub page_cache: CacheRef,

    /// Prefix of the storage partitions of the engines.
    pub partition_prefix: String,
}

/// The vote, certificate, and resolver channels, split into one subchannel for each epoch.
struct Channels<S: Sender> {
    vote: MuxHandle<S>,
    vote_backup: Backup,
    certificate: MuxHandle<S>,
    certificate_backup: Backup,
    resolver: MuxHandle<S>,
}

/// The running engine.
struct Active {
    epoch: Epoch,
    dissemination: Dissemination,
    handle: Handle<()>,
}

// Dropping `Active` aborts its engine, so replacing the running engine stops it.
impl Drop for Active {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Summary of an epoch boundary block needed to derive and anchor the next epoch.
struct Boundary {
    height: Height,
    digest: Digest,
    timestamp: u64,
}

/// Runs the consensus engine of the current epoch, as the [module docs](self) describe.
pub struct Actor<E>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage,
{
    context: ContextCell<E>,
    mailbox: mailbox::Receiver<Finalized>,
    network: Network,
    schemes: Schemes,
    epochs: Epochs<E>,
    oracle: Oracle<PublicKey, Suite>,
    standard_marshal: StandardMarshal,
    standard_application: StandardAutomaton<E>,
    coding_marshal: CodingMarshal,
    coding_application: CodingAutomaton<E>,
    page_cache: CacheRef,
    partition_prefix: String,
}

impl<E> Actor<E>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage,
{
    /// Returns the orchestrator and the reporters to install in the standard and coding marshals.
    pub fn new(context: E, config: Config<E>) -> (Self, StandardMailbox, CodingMailbox) {
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), MAILBOX_SIZE);
        let standard = StandardMailbox {
            sender: sender.clone(),
        };
        let coding = CodingMailbox { sender };
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                network: config.network,
                schemes: config.schemes,
                epochs: config.epochs,
                oracle: config.oracle,
                standard_marshal: config.standard_marshal,
                standard_application: config.standard_application,
                coding_marshal: config.coding_marshal,
                coding_application: config.coding_application,
                page_cache: config.page_cache,
                partition_prefix: config.partition_prefix,
            },
            standard,
            coding,
        )
    }

    /// Starts the orchestrator on the vote, certificate, and resolver channels.
    pub fn start<S, R>(
        mut self,
        votes: (S, R),
        certificates: (S, R),
        resolver: (S, R),
    ) -> Handle<()>
    where
        S: Sender<Name = PublicKey>,
        R: Receiver<Name = PublicKey>,
    {
        spawn_cell!(self.context, self.run(votes, certificates, resolver))
    }

    /// Enters the epoch the marshals have reached, then moves to the next epoch each time the
    /// active marshal delivers the last block of the current one.
    async fn run<S, R>(mut self, votes: (S, R), certificates: (S, R), resolver: (S, R))
    where
        S: Sender<Name = PublicKey>,
        R: Receiver<Name = PublicKey>,
    {
        let mut channels = self.channels(votes, certificates, resolver);
        let epocher = self.network.plan.epocher();

        // Enter the epoch of the first block the node has not processed across both marshals.
        // On a fresh node, the standard marshal has not yet processed height zero while the
        // coding marshal starts anchored at height zero, so start in epoch zero.
        let std_processed = self.standard_marshal.get_processed().await;
        let coding_processed = self.coding_marshal.get_processed().await;
        let epoch = std_processed.map_or_else(Epoch::zero, |std_pos| {
            let latest = coding_processed.map_or_else(
                || std_pos.height(),
                |coding_pos| std_pos.height().max(coding_pos.height()),
            );
            epocher
                .containing(latest.next())
                .expect("epocher must cover every height")
                .epoch()
        });
        let Some(mut active) = self.enter(epoch, None, &epocher, &mut channels).await else {
            return;
        };

        select_loop! {
            self.context,
            on_stopped => {
                debug!("context shutdown, stopping orchestrator");
            },
            Some((subchannel, (from, _))) = channels.vote_backup.recv() else {
                debug!("vote channel closed, stopping orchestrator");
                break;
            } => {
                self.hint(&epocher, &active, subchannel, from);
            },
            Some((subchannel, (from, _))) = channels.certificate_backup.recv() else {
                debug!("certificate channel closed, stopping orchestrator");
                break;
            } => {
                self.hint(&epocher, &active, subchannel, from);
            },
            result = &mut active.handle => {
                warn!(epoch = %active.epoch, ?result, "engine stopped, stopping orchestrator");
                break;
            },
            Some(finalized) = self.mailbox.recv() else {
                debug!("mailbox closed, stopping orchestrator");
                break;
            } => {
                if !self.finalized(finalized, &epocher, &mut active, &mut channels).await {
                    break;
                }
            },
        }
    }

    /// Starts the muxers that split each channel by epoch.
    ///
    /// The vote and certificate muxers pass messages of epochs that have no engine to a backup
    /// channel. Such a message tells the orchestrator that its sender may be ahead.
    fn channels<S, R>(
        &self,
        (vote_sender, vote_receiver): (S, R),
        (certificate_sender, certificate_receiver): (S, R),
        (resolver_sender, resolver_receiver): (S, R),
    ) -> Channels<S>
    where
        S: Sender<Name = PublicKey>,
        R: Receiver<Name = PublicKey>,
    {
        let (muxer, vote, vote_backup) =
            Muxer::builder(self.context.child("vote_mux"), vote_sender, vote_receiver)
                .with_backup()
                .build();
        muxer.start();

        let (muxer, certificate, certificate_backup) = Muxer::builder(
            self.context.child("certificate_mux"),
            certificate_sender,
            certificate_receiver,
        )
        .with_backup()
        .build();
        muxer.start();

        let (muxer, resolver) = Muxer::new(
            self.context.child("resolver_mux"),
            resolver_sender,
            resolver_receiver,
        );
        muxer.start();

        Channels {
            vote,
            vote_backup,
            certificate,
            certificate_backup,
            resolver,
        }
    }

    /// Asks `from` for the finalization of the last block of `active.epoch` through the active
    /// marshal if `from` sent a message of a later epoch.
    fn hint(&self, epocher: &FixedEpocher, active: &Active, subchannel: Channel, from: PublicKey) {
        let theirs = Epoch::new(subchannel);
        if theirs <= active.epoch {
            return;
        }
        let boundary = epocher
            .last(active.epoch)
            .expect("epocher must cover every epoch");
        debug!(
            ours = %active.epoch,
            %theirs,
            ?from,
            %boundary,
            dissemination = ?active.dissemination,
            "peer is ahead, fetching the end of the epoch"
        );
        let targets = NonEmptyVec::new(from);
        match active.dissemination {
            Dissemination::Standard => self.standard_marshal.hint_finalized(boundary, targets),
            Dissemination::Coding => self.coding_marshal.hint_finalized(boundary, targets),
        }
    }

    /// Reads the finalized boundary block at `height` from the marshal that owns `dissemination`.
    async fn boundary(&self, dissemination: Dissemination, height: Height) -> Option<Boundary> {
        match dissemination {
            Dissemination::Standard => {
                let block = self.standard_marshal.get_block(height).await?;
                Some(Boundary {
                    height: block.height(),
                    digest: block.digest(),
                    timestamp: block.inner().timestamp,
                })
            }
            Dissemination::Coding => {
                let block = self.coding_marshal.get_block(height).await?;
                Some(Boundary {
                    height: block.height(),
                    digest: block.digest(),
                    timestamp: block.inner().timestamp,
                })
            }
        }
    }

    /// Waits until the marshal for `dissemination` has durably recorded `height` as processed,
    /// returning `false` if the marshal stopped.
    async fn wait_processed(&self, dissemination: Dissemination, height: Height) -> bool {
        loop {
            let processed = match dissemination {
                Dissemination::Standard => self.standard_marshal.get_processed().await,
                Dissemination::Coding => self.coding_marshal.get_processed().await,
            };
            match processed {
                Some(position) if position.height() >= height => return true,
                None if self.boundary(dissemination, height).await.is_none() => return false,
                _ => reschedule().await,
            }
        }
    }

    /// Handles a finalized block and returns whether the orchestrator keeps running.
    async fn finalized<S>(
        &mut self,
        finalized: Finalized,
        epocher: &FixedEpocher,
        active: &mut Active,
        channels: &mut Channels<S>,
    ) -> bool
    where
        S: Sender<Name = PublicKey>,
    {
        let last = epocher
            .last(active.epoch)
            .expect("epocher must cover every epoch");
        assert!(
            finalized.boundary.height <= last,
            "marshal must deliver the last block of epoch {} before a later one",
            active.epoch
        );
        if finalized.boundary.height != last {
            finalized.acknowledgement.acknowledge();
            return true;
        }

        let next_epoch = active.epoch.next();
        let next_dissemination = self
            .network
            .plan
            .dissemination(next_epoch, finalized.boundary.digest);

        if next_dissemination != active.dissemination {
            // Drain the boundary acknowledgement on the old marshal before opening the new
            // epoch on the other marshal, so neither marshal can race the other across a crash.
            finalized.acknowledgement.acknowledge();
            if !self.wait_processed(finalized.dissemination, last).await {
                return false;
            }
            let Some(next) = self
                .enter(
                    next_epoch,
                    Some((finalized.dissemination, finalized.boundary)),
                    epocher,
                    channels,
                )
                .await
            else {
                return false;
            };
            *active = next;
            return true;
        }

        // Same marshal: start the next engine before acknowledging the boundary block.
        let Some(next) = self
            .enter(
                next_epoch,
                Some((finalized.dissemination, finalized.boundary)),
                epocher,
                channels,
            )
            .await
        else {
            return false;
        };
        *active = next;
        finalized.acknowledgement.acknowledge();
        true
    }

    /// Anchors the target marshal if switching dissemination, names the epoch in [Epochs],
    /// registers its peer sets, and starts its Simplex engine.
    async fn enter<S>(
        &mut self,
        epoch: Epoch,
        delivered: Option<(Dissemination, Boundary)>,
        epocher: &FixedEpocher,
        channels: &mut Channels<S>,
    ) -> Option<Active>
    where
        S: Sender<Name = PublicKey>,
    {
        let (prev_dissemination, boundary) = match delivered {
            Some(pair) => pair,
            None => match epoch.previous() {
                None => {
                    let genesis = Block::genesis();
                    (
                        Dissemination::Standard,
                        Boundary {
                            height: genesis.height,
                            digest: genesis.digest(),
                            timestamp: genesis.timestamp,
                        },
                    )
                }
                Some(previous) => {
                    let prev_dissemination = self
                        .epochs
                        .dissemination(previous)
                        .expect("previous epoch must be recorded before entering the next");
                    let parent_height = epocher
                        .last(previous)
                        .expect("epocher must cover every epoch");
                    let Some(boundary) = self.boundary(prev_dissemination, parent_height).await
                    else {
                        warn!(%epoch, "marshal stopped before the epoch started");
                        return None;
                    };
                    (prev_dissemination, boundary)
                }
            },
        };

        let plan = self.network.plan;
        let era = plan.era(epoch, boundary.digest);
        let dissemination = plan.dissemination(epoch, boundary.digest);

        // Anchor the target marshal before naming the epoch in its schedule so it never accepts
        // certificates for `epoch` before its processed floor reaches `boundary.height`.
        let mut standard_floor = None;
        let mut coding_floor = None;
        if dissemination != prev_dissemination {
            match dissemination {
                Dissemination::Standard => {
                    let anchor = Digested::compute(
                        Block::new(boundary.digest, boundary.height, boundary.timestamp),
                        &Sequential,
                    )
                    .await;
                    standard_floor = Some(anchor.digest());
                    if !self.standard_marshal.set_anchor(anchor).await {
                        warn!(%epoch, "standard marshal stopped while installing anchor");
                        return None;
                    }
                }
                Dissemination::Coding => {
                    let leader = self.network.validators[0].identity.name.clone();
                    let participants = u16::try_from(self.network.validators.len())
                        .expect("validators must fit in u16");
                    let anchor = CodingBlock::encode_anchor(
                        boundary.digest,
                        boundary.height,
                        boundary.timestamp,
                        leader,
                        participants,
                    )
                    .await;
                    coding_floor = Some(anchor.commitment());
                    if !self.coding_marshal.set_anchor(anchor).await {
                        warn!(%epoch, "coding marshal stopped while installing anchor");
                        return None;
                    }
                }
            }
        }

        // Persist the epoch's era and dissemination mode before starting its engine.
        self.epochs.name(epoch, era, dissemination).await;

        // Register the peer sets of the epoch in the order `Plan::peer_sets` returns them.
        for (id, peer_era) in plan.peer_sets(epoch, era) {
            let _ = self
                .oracle
                .track_suites(id, self.network.peer_set(peer_era));
        }

        // Start the engine on the scheme and dissemination mode of the epoch.
        let started = match dissemination {
            Dissemination::Standard => {
                let floor = standard_floor.unwrap_or(boundary.digest);
                let app = self.standard_application.clone();
                match era {
                    Era::Classical => {
                        self.engine(
                            epoch,
                            floor,
                            self.schemes.classical.clone(),
                            Certificate::Classical,
                            app,
                            channels,
                        )
                        .await
                    }
                    Era::MlDsa => {
                        self.engine(
                            epoch,
                            floor,
                            self.schemes.ml_dsa.clone(),
                            Certificate::MlDsa,
                            app,
                            channels,
                        )
                        .await
                    }
                    Era::FnDsa => {
                        self.engine(
                            epoch,
                            floor,
                            self.schemes.fn_dsa.clone(),
                            Certificate::FnDsa,
                            app,
                            channels,
                        )
                        .await
                    }
                }
            }
            Dissemination::Coding => {
                let floor: CodingCommitment = match coding_floor {
                    Some(floor) => floor,
                    None => {
                        let Some(parent) = self.coding_marshal.get_block(boundary.height).await
                        else {
                            warn!(%epoch, "coding marshal stopped before floor read");
                            return None;
                        };
                        parent.commitment()
                    }
                };
                let app = self.coding_application.clone();
                match era {
                    Era::Classical => {
                        self.engine(
                            epoch,
                            floor,
                            self.schemes.classical.clone(),
                            Certificate::Classical,
                            app,
                            channels,
                        )
                        .await
                    }
                    Era::MlDsa => {
                        self.engine(
                            epoch,
                            floor,
                            self.schemes.ml_dsa.clone(),
                            Certificate::MlDsa,
                            app,
                            channels,
                        )
                        .await
                    }
                    Era::FnDsa => {
                        self.engine(
                            epoch,
                            floor,
                            self.schemes.fn_dsa.clone(),
                            Certificate::FnDsa,
                            app,
                            channels,
                        )
                        .await
                    }
                }
            }
        };
        let handle = match started {
            Ok(handle) => handle,
            Err(error) => {
                warn!(%epoch, %error, "muxer stopped before the epoch started");
                return None;
            }
        };
        info!(%epoch, cryptography = ?era, ?dissemination, "entered epoch");
        Some(Active {
            epoch,
            dissemination,
            handle,
        })
    }

    /// Starts the engine of `epoch` on `scheme` and payload `D`, from `floor`.
    async fn engine<C, D, A, S>(
        &self,
        epoch: Epoch,
        floor: D,
        scheme: C,
        wrap: fn(<C as Verifier>::Certificate) -> Certificate,
        application: A,
        channels: &mut Channels<S>,
    ) -> Result<Handle<()>, mux::Error>
    where
        D: DigestTrait,
        C: simplex::scheme::Scheme<D, Name = PublicKey>,
        A: CertifiableAutomaton<Digest = D, Context = simplex::types::Context<D, PublicKey>>
            + Relay<Digest = D, Name = PublicKey, Plan = RelayPlan<PublicKey>>
            + Reporter<Activity = simplex::types::Activity<Scheme, D>>
            + Clone
            + Send
            + 'static,
        S: Sender<Name = PublicKey>,
    {
        let vote = channels.vote.register(epoch.get()).await?;
        let certificate = channels.certificate.register(epoch.get()).await?;
        let resolver = channels.resolver.register(epoch.get()).await?;

        let engine = simplex::Engine::new(
            self.context.child("engine").with_attribute("epoch", epoch),
            simplex::Config {
                scheme,
                elector: RoundRobin::<Sha256>::default(),
                blocker: self.oracle.clone(),
                automaton: application.clone(),
                relay: application.clone(),
                reporter: Lift::<C, D, _>::new(application, wrap),
                track_historical_votes: false,
                strategy: Sequential,
                partition: format!("{}-consensus-{epoch}", self.partition_prefix),
                mailbox_size: MAILBOX_SIZE,
                epoch,
                floor: Floor::Genesis(floor),
                replay_buffer: IO_BUFFER_SIZE,
                write_buffer: IO_BUFFER_SIZE,
                page_cache: self.page_cache.clone(),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                timeout_retry: Duration::from_millis(500),
                view_retention: ViewDelta::new(10),
                skip: SkipPolicy::Enabled {
                    timeout: Duration::from_secs(5),
                    budget: SkipBudget::Participants,
                },
                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_millis(100),
                forward: ForwardPolicy::Disabled,
            },
        );
        Ok(engine.start(vote, certificate, resolver))
    }
}
