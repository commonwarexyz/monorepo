//! Run the consensus engine of one epoch at a time.
//!
//! Each epoch runs its own Simplex engine on the scheme [Plan](crate::config::Plan) names for
//! it. The engine of epoch `e` uses subchannel `e` of the vote, certificate, and resolver
//! channels. When marshal delivers the last block of an epoch, the orchestrator moves to the
//! next one:
//!
//! ```text
//!   marshal delivers the last block of epoch e
//!        |
//!        v
//!   name the era of e + 1                    on disk, then in marshal's schedule
//!        |
//!        v
//!   register the peer sets of e + 1          lookup dials under the suites of e + 1
//!        |
//!        v
//!   start the engine of e + 1                on subchannel e + 1, on the scheme of e + 1
//!        |
//!        v
//!   stop the engine of e
//!        |
//!        v
//!   acknowledge the block                    marshal delivers the first block of e + 1
//! ```
//!
//! A node that starts enters the epoch of the first block it has not processed. If the network
//! is ahead, votes and certificates arrive on subchannels of later epochs. The orchestrator
//! cannot verify them, so it takes each as a hint to have marshal fetch the finalization of the
//! last block of the current epoch from the sender. Marshal verifies it under the scheme of the
//! current epoch and delivers the blocks below it. The last one moves the orchestrator to the
//! next epoch, so a node that is behind catches up one epoch at a time.

use crate::{
    application::Application,
    config::{Era, IO_BUFFER_SIZE, MAILBOX_SIZE},
    epochs::Epochs,
    keys::{Network, Schemes, Suite},
    lift::Lift,
    types::{Block, Certificate, Digest, Marshal, PublicKey, Scheme},
};
use commonware_actor::{
    Feedback,
    mailbox::{self, Policy},
};
use commonware_consensus::{
    Heightable as _, Reporter,
    marshal::{Update, standard::Inline},
    simplex::{
        self, Floor, ForwardPolicy, SkipBudget, SkipPolicy, elector::RoundRobin, scheme::either,
    },
    types::{Epoch, Epocher as _, FixedEpocher, Height, ViewDelta},
};
use commonware_cryptography::{Digestible as _, Sha256, certificate::Verifier};
use commonware_macros::select_loop;
use commonware_p2p::{
    Channel, Message, Receiver, Sender,
    authenticated::lookup::Oracle,
    utils::mux::{self, Builder as _, MuxHandle, Muxer},
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, ContextCell, Handle, Metrics, Spawner, Storage, buffer::paged::CacheRef, spawn_cell,
};
use commonware_utils::{
    Acknowledgement as _, NZDuration, acknowledgement::Exact, channel::mpsc, vec::NonEmptyVec,
};
use rand_core::CryptoRng;
use std::{collections::VecDeque, time::Duration};
use tracing::{debug, info, warn};

/// Application every engine runs. Marshal wraps [Application] and also forwards the
/// certificates an engine reports to marshal.
pub type Automaton<E> = Inline<E, Scheme, Application, Block, FixedEpocher>;

/// Messages of unregistered subchannels, each with its subchannel.
type Backup = mpsc::Receiver<(Channel, Message<PublicKey>)>;

/// Height of a finalized block marshal delivered, with the acknowledgement marshal waits for.
pub struct Finalized {
    height: Height,
    acknowledgement: Exact,
}

impl Policy for Finalized {
    type Overflow = VecDeque<Self>;

    fn handle(overflow: &mut VecDeque<Self>, message: Self) {
        // A dropped block would never be acknowledged, and marshal would stop delivering blocks.
        overflow.push_back(message);
    }
}

/// Reporter that gives the orchestrator every finalized block marshal delivers.
#[derive(Clone)]
pub struct Mailbox {
    sender: mailbox::Sender<Finalized>,
}

impl Reporter for Mailbox {
    type Activity = Update<Block>;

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

/// Configuration of the [Actor].
pub struct Config<E: Clock + Metrics + Storage> {
    /// The plan and the nodes of the network.
    pub network: Network,

    /// Schemes the local node votes with.
    pub schemes: Schemes,

    /// Names the era of each epoch the node enters, for marshal.
    pub epochs: Epochs<E>,

    /// Registers peer sets with the network and blocks peers for the engines.
    pub oracle: Oracle<PublicKey, Suite>,

    /// Marshal that orders the finalized blocks of every epoch.
    pub marshal: Marshal,

    /// Application given to every engine.
    pub application: Automaton<E>,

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
    handle: Handle<()>,
}

// Dropping `Active` aborts its engine, so replacing the running engine stops it.
impl Drop for Active {
    fn drop(&mut self) {
        self.handle.abort();
    }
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
    marshal: Marshal,
    application: Automaton<E>,
    page_cache: CacheRef,
    partition_prefix: String,
}

impl<E> Actor<E>
where
    E: Spawner + Metrics + CryptoRng + Clock + Storage,
{
    /// Returns the orchestrator and the reporter to install in marshal.
    pub fn new(context: E, config: Config<E>) -> (Self, Mailbox) {
        let (sender, mailbox) = mailbox::new(context.child("mailbox"), MAILBOX_SIZE);
        (
            Self {
                context: ContextCell::new(context),
                mailbox,
                network: config.network,
                schemes: config.schemes,
                epochs: config.epochs,
                oracle: config.oracle,
                marshal: config.marshal,
                application: config.application,
                page_cache: config.page_cache,
                partition_prefix: config.partition_prefix,
            },
            Mailbox { sender },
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
        S: Sender<PublicKey = PublicKey>,
        R: Receiver<PublicKey = PublicKey>,
    {
        spawn_cell!(self.context, self.run(votes, certificates, resolver))
    }

    /// Enters the epoch marshal has reached, then moves to the next epoch each time marshal
    /// delivers the last block of the current one.
    async fn run<S, R>(mut self, votes: (S, R), certificates: (S, R), resolver: (S, R))
    where
        S: Sender<PublicKey = PublicKey>,
        R: Receiver<PublicKey = PublicKey>,
    {
        let mut channels = self.channels(votes, certificates, resolver);
        let epocher = self.network.plan.epocher();

        // Enter the epoch of the first block the node has not processed.
        let epoch = self
            .marshal
            .get_processed()
            .await
            .map_or_else(Epoch::zero, |processed| {
                epocher
                    .containing(processed.height().next())
                    .expect("epocher must cover every height")
                    .epoch()
            });
        let Some(mut active) = self.enter(epoch, &epocher, &mut channels).await else {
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
                self.hint(&epocher, active.epoch, subchannel, from);
            },
            Some((subchannel, (from, _))) = channels.certificate_backup.recv() else {
                debug!("certificate channel closed, stopping orchestrator");
                break;
            } => {
                self.hint(&epocher, active.epoch, subchannel, from);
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
        S: Sender<PublicKey = PublicKey>,
        R: Receiver<PublicKey = PublicKey>,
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

    /// Asks `from` for the finalization of the last block of epoch `ours` if `from` sent a
    /// message of a later epoch.
    ///
    /// Marshal verifies the answer under the scheme of `ours`, so a false hint costs only a
    /// fetch from its sender.
    fn hint(&self, epocher: &FixedEpocher, ours: Epoch, subchannel: Channel, from: PublicKey) {
        let theirs = Epoch::new(subchannel);
        if theirs <= ours {
            return;
        }
        let boundary = epocher.last(ours).expect("epocher must cover every epoch");
        debug!(%ours, %theirs, ?from, %boundary, "peer is ahead, fetching the end of the epoch");
        self.marshal
            .hint_finalized(boundary, NonEmptyVec::new(from));
    }

    /// Handles a finalized block and returns whether the orchestrator keeps running.
    ///
    /// The last block of the current epoch is acknowledged only once the engine of the next
    /// epoch runs. Marshal holds at most one unacknowledged block (`max_pending_acks` is one),
    /// so it delivers no block of an epoch that has no engine.
    async fn finalized<S>(
        &mut self,
        finalized: Finalized,
        epocher: &FixedEpocher,
        active: &mut Active,
        channels: &mut Channels<S>,
    ) -> bool
    where
        S: Sender<PublicKey = PublicKey>,
    {
        let last = epocher
            .last(active.epoch)
            .expect("epocher must cover every epoch");
        assert!(
            finalized.height <= last,
            "marshal must deliver the last block of epoch {} before a later one",
            active.epoch
        );
        if finalized.height != last {
            finalized.acknowledgement.acknowledge();
            return true;
        }

        // Start the next engine before the current one stops.
        let Some(next) = self.enter(active.epoch.next(), epocher, channels).await else {
            return false;
        };
        *active = next;
        finalized.acknowledgement.acknowledge();
        true
    }

    /// Names the era of `epoch` for marshal, registers its peer sets, and starts its engine on
    /// the scheme of its era.
    ///
    /// Returns `None` if marshal or a muxer has stopped.
    async fn enter<S>(
        &mut self,
        epoch: Epoch,
        epocher: &FixedEpocher,
        channels: &mut Channels<S>,
    ) -> Option<Active>
    where
        S: Sender<PublicKey = PublicKey>,
    {
        // An epoch builds on the last block of the epoch before it, or on genesis.
        let parent = epoch
            .previous()
            .and_then(|previous| epocher.last(previous))
            .unwrap_or_else(Height::zero);
        let Some(parent) = self.marshal.get_block(parent).await else {
            warn!(%epoch, "marshal stopped before the epoch started");
            return None;
        };

        // Name the era of the epoch before its engine starts, so marshal can verify every
        // certificate of the epoch. A network that decides the upgrade on chain would read the
        // era from its finalized state here.
        let plan = self.network.plan;
        let era = plan.era(epoch);
        self.epochs.name(epoch, era).await;

        // Register the peer sets of the epoch in the order `Plan::peer_sets` returns them. The
        // network keeps a connection made under an older suite until its replacement connects.
        for (id, era) in plan.peer_sets(epoch) {
            let _ = self.oracle.track_suites(id, self.network.peer_set(era));
        }

        // Start the engine on the scheme of the epoch. Its certificates reach marshal as the
        // side of that scheme.
        let started = match era {
            Era::Classical => {
                let scheme = self.schemes.classical.clone();
                self.engine(
                    epoch,
                    parent.digest(),
                    scheme,
                    either::Certificate::Left,
                    channels,
                )
                .await
            }
            Era::PostQuantum => {
                let scheme = self.schemes.post_quantum.clone();
                self.engine(
                    epoch,
                    parent.digest(),
                    scheme,
                    either::Certificate::Right,
                    channels,
                )
                .await
            }
        };
        let handle = match started {
            Ok(handle) => handle,
            Err(error) => {
                warn!(%epoch, %error, "muxer stopped before the epoch started");
                return None;
            }
        };
        info!(%epoch, cryptography = ?era, "entered epoch");
        Some(Active { epoch, handle })
    }

    /// Starts the engine of `epoch` on `scheme`, from the block with digest `floor`. The
    /// engine reports each certificate to marshal wrapped by `wrap`.
    async fn engine<C, S>(
        &self,
        epoch: Epoch,
        floor: Digest,
        scheme: C,
        wrap: fn(<C as Verifier>::Certificate) -> Certificate,
        channels: &mut Channels<S>,
    ) -> Result<Handle<()>, mux::Error>
    where
        C: simplex::scheme::Scheme<Digest, PublicKey = PublicKey>,
        S: Sender<PublicKey = PublicKey>,
    {
        // Open the subchannels of the epoch.
        let vote = channels.vote.register(epoch.get()).await?;
        let certificate = channels.certificate.register(epoch.get()).await?;
        let resolver = channels.resolver.register(epoch.get()).await?;

        // Start the engine. Its journal is kept in a partition of its own, so an engine that
        // restarts in the same epoch resumes from it.
        let engine = simplex::Engine::new(
            self.context.child("engine").with_attribute("epoch", epoch),
            simplex::Config {
                scheme,
                elector: RoundRobin::<Sha256>::default(),
                blocker: self.oracle.clone(),
                automaton: self.application.clone(),
                relay: self.application.clone(),
                reporter: Lift::<C, _>::new(self.application.clone(), wrap),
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
