//! Opening, starting and stopping marshal.

use super::{
    config::{Config, ConfigError, Limits},
    input::{Bridge, Feed, Message},
    ledger::{Inputs, Ledger, Services, Stores},
    mailbox::Mailbox,
    relay::{Relay, Staged},
    store::{
        Buffers, Error as StoreError,
        blocks::{self, Blocks},
        meta::{Ack, Meta, State},
        proofs::{self, Proofs},
    },
    types::{Error, LqcVerifier, Update},
    wire::Key,
};
use crate::{
    Reporter,
    multimmit::{
        config::{Protocol, max_outbox_effects},
        order::Lanes,
        scheme::Scheme,
        types::{
            BlockRef, Body, CertificateId, ChainId, CodecConfig, TipRecord, TransactionBlock,
            genesis_history,
        },
    },
    types::Height,
};
use commonware_broadcast::buffered;
use commonware_cryptography::{Digest, Hasher};
use commonware_resolver::Resolver;
use commonware_runtime::{Handle, Spawner};
use commonware_storage::Context;
use commonware_utils::{Array, channel::mpsc, sync::Mutex};
use std::{num::NonZeroUsize, sync::Arc};

/// Binds the indexed stream to the genesis and chain order, including per-chain bounds.
/// Bump the version when the traversal rule changes.
pub(super) fn ordering_commitment<H: Hasher>(
    protocol: &Protocol<H::Digest>,
    history: H::Digest,
) -> H::Digest {
    const DOMAIN: &[u8] = b"_COMMONWARE_CONSENSUS_MULTIMMIT_MARSHAL_ORDER";
    const VERSION: u8 = 3;
    let mut hasher = H::default();
    hasher
        .update(DOMAIN)
        .update(&[VERSION])
        .update(history.as_ref());
    let codec = protocol.codec_config();
    hasher.update(&[
        u8::from(codec.closing_view().is_some()),
        u8::from(codec.successor),
    ]);
    if let Some(view) = codec.closing_view() {
        hasher.update(&view.get().to_be_bytes());
    }
    if let Some(id) = protocol.predecessor() {
        hasher
            .update(id.get().as_ref())
            .update(&protocol.start_index().to_be_bytes());
    }
    hasher.update(&(codec.participants() as u64).to_be_bytes());
    hasher.update(&(codec.chains() as u64).to_be_bytes());
    for chain in codec.chain_ids() {
        let limits = protocol.chain_limits().get(chain).expect("validated chain");
        let producer = protocol.producer(chain).expect("validated producer");
        hasher
            .update(&producer.get().to_be_bytes())
            .update(&limits.pipeline_depth().to_be_bytes())
            .update(&limits.pipeline_window().to_be_bytes())
            .update(&limits.extension_bound().to_be_bytes())
            .update(&[u8::from(protocol.payment_chain(chain))]);
    }
    hasher.finalize().1
}

/// Opening marshal failed.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The configuration cannot run.
    #[error("invalid configuration: {0}")]
    Config(#[from] ConfigError),
    /// A store could not be opened.
    #[error("storage failed: {0}")]
    Storage(#[source] super::types::Failure),
    /// Stored progress belongs to another epoch.
    #[error("stored progress belongs to another epoch")]
    Epoch,
    /// The stored stream used a different genesis, chain configuration or ordering rule.
    #[error("stored progress belongs to another ordering configuration")]
    Ordering,
}

impl From<StoreError> for OpenError {
    fn from(error: StoreError) -> Self {
        Self::Storage(super::types::Failure::from(super::types::Cause::Storage(
            error,
        )))
    }
}

/// Requests a peer delivery or serving queue holds before the bridge drops more.
const PEER_QUEUE: usize = 1024;

/// A segment orders the active chains locally. Earlier outputs on departed
/// chains count in every public index but have no position in this segment.
pub(super) struct Base<D: Digest> {
    pub(super) offset: u64,
    pub(super) predecessor: Option<CertificateId<D>>,
    pub(super) inherited: Vec<BlockRef<D>>,
}

impl<D: Digest> Base<D> {
    fn new(protocol: &Protocol<D>) -> Result<Self, OpenError> {
        let predecessor = protocol.predecessor();
        let inherited = if predecessor.is_some() {
            protocol.genesis().tips().to_vec()
        } else {
            Vec::new()
        };
        let offset = inherited
            .iter()
            .try_fold(protocol.start_index(), |sum, tip| {
                sum.checked_sub(tip.height().get())
                    .ok_or(OpenError::Ordering)
            })?;
        Ok(Self {
            offset,
            predecessor,
            inherited,
        })
    }

    // Boundary bodies belong to the predecessor's stores, possibly under
    // different slots and a different signature scheme.
    pub(super) fn inherited(&self, block: &BlockRef<D>) -> bool {
        block.height().is_zero() || self.inherited.get(block.chain().index()) == Some(block)
    }
}

/// An opened marshal, not yet started.
pub struct Service<E, H, S, B, P>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
{
    context: E,
    ordering: H::Digest,
    codec: CodecConfig,
    base: Base<H::Digest>,
    lanes: Lanes,
    limits: Limits,
    stores: Stores<E, H, S, B>,
    inputs: Inputs<H, S, B>,
    sender: mpsc::Sender<Message<H, S, B>>,
    buffer: buffered::Mailbox<P, TransactionBlock<H, B>>,
    staged: Option<Arc<Mutex<Staged<H, B>>>>,
}

/// Opens marshal's stores and returns the service and the bridge to attach to a network
/// resolver, as its consumer and producer.
///
/// `buffer` is the broadcast engine whose recently received blocks satisfy subscriptions and
/// spare fetches.
pub async fn open<E, H, S, B, P>(
    context: E,
    config: Config<H::Digest, B::Cfg>,
    buffer: buffered::Mailbox<P, TransactionBlock<H, B>>,
) -> Result<(Service<E, H, S, B, P>, Bridge<H, S, B>), OpenError>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
{
    config.validate()?;
    let Config {
        protocol,
        partition_prefix: prefix,
        page_cache,
        body_codec_config: body_codec,
        limits,
    } = config;
    if protocol.opening() {
        return Err(OpenError::Epoch);
    }
    let genesis = protocol.genesis();
    let base = Base::new(&protocol)?;
    let codec = protocol.codec_config();
    let lanes = Lanes::from_parameters(protocol.parameters());
    let chains = codec.chains();
    let buffers = Buffers {
        page_cache,
        index_write_buffer: limits.write_buffer,
        value_write_buffer: limits.write_buffer,
        replay_buffer: limits.replay_buffer,
    };
    let history = genesis_history::<H>(genesis);
    let ordering = ordering_commitment::<H>(&protocol, history);
    let initial = State {
        ordering,
        epoch: genesis.epoch(),
        ack: Ack {
            history,
            ordered: genesis.tips().to_vec(),
            emitted: genesis.tips().to_vec(),
            // The inherited prefix is already acknowledged.
            closed: true,
        },
        floor: None,
        base: history,
        retained: vec![Height::zero(); chains],
    };
    // The stores open behind boxes so that callers' futures stay small.
    let meta = Box::pin(Meta::open(
        context.child("meta"),
        format!("{prefix}_meta"),
        chains,
        initial,
    ))
    .await?;
    let state = meta.durable().clone();
    if state.epoch != genesis.epoch() {
        return Err(OpenError::Epoch);
    }
    if state.ordering != ordering {
        return Err(OpenError::Ordering);
    }
    // Segments are named in their manifests; generous bounds keep a manifest decodable even
    // when retention lags far behind.
    let max_segments = NonZeroUsize::new(1 << 20).expect("nonzero");
    let blocks = Box::pin(Blocks::open(
        context.child("blocks"),
        blocks::Config {
            prefix: format!("{prefix}_blocks"),
            buffers: buffers.clone(),
            body_codec: body_codec.clone(),
            epoch: genesis.epoch(),
            segment_capacity: limits.blocks_per_segment,
            max_segments,
        },
        state.retained.clone(),
    ))
    .await?;
    let mut proofs = Box::pin(Proofs::open(
        context.child("proofs"),
        proofs::Config {
            prefix: format!("{prefix}_proofs"),
            buffers,
            codec,
            segment_capacity: limits.proofs_per_segment,
            max_segments,
        },
        state.base,
        state.floor,
    ))
    .await?;

    // Selection may complete before this segment exists. Its only
    // opening is fully determined by the authenticated epoch genesis.
    if base.predecessor.is_some() && state.floor.is_none() {
        let opening =
            TipRecord::at_tips(history, base.inherited.clone()).expect("validated chain order");
        proofs.insert_record(opening.commitment::<H>(), Arc::new(opening));
    }

    let (sender, mailbox) = mpsc::channel(limits.mailbox_size.get());
    let feed = Feed::new(&context, chains, limits.max_record_backlog_bytes.get());
    let (deliveries_sender, deliveries) = mpsc::channel(PEER_QUEUE);
    let (requests_sender, requests) = mpsc::channel(PEER_QUEUE);
    let bridge = Bridge::new(
        deliveries_sender,
        requests_sender,
        codec,
        body_codec.clone(),
        &limits,
    );
    Ok((
        Service {
            context,
            ordering,
            base,
            codec,
            lanes,
            limits,
            stores: Stores {
                blocks,
                proofs,
                meta,
            },
            inputs: Inputs {
                mailbox,
                feed,
                deliveries,
                requests,
            },
            sender,
            buffer,
            staged: None,
        },
        bridge,
    ))
}

impl<E, H, S, B, P> Service<E, H, S, B, P>
where
    E: Context + Spawner,
    H: Hasher,
    S: Scheme,
    B: Body<H>,
    P: Array,
{
    /// Returns a relay that broadcasts blocks staged through this service's mailbox.
    ///
    /// The relay keeps as many of this node's blocks (those of `chain`) as an engine of this
    /// committee keeps publications awaiting acknowledgement. Call before [`Self::start`]; later
    /// calls share the first call's settings.
    pub fn relay(&mut self, chain: Option<ChainId>) -> Relay<H, B, P> {
        let retention = max_outbox_effects(self.codec.participants());
        let staged = self
            .staged
            .get_or_insert_with(|| Arc::new(Mutex::new(Staged::new(retention, chain))));
        Relay::new(Arc::clone(staged), self.buffer.clone())
    }

    /// Starts marshal after the bridge is attached to the network resolver.
    pub fn start<R, V, A>(
        self,
        resolver: R,
        verifier: V,
        application: A,
    ) -> (Mailbox<H, S, B>, ServiceHandle)
    where
        R: Resolver<Key = Key<H::Digest>, Subscriber = ()>,
        V: LqcVerifier<H, S> + Clone,
        A: Reporter<Activity = Update<TransactionBlock<H, B>>>,
    {
        let mailbox = Mailbox::new(
            self.ordering,
            self.sender,
            Arc::clone(&self.inputs.feed.lane),
            self.staged,
            self.limits.max_pending_acks,
        );
        let codec = self.codec;
        let lanes = self.lanes;
        let limits = self.limits;
        let stores = self.stores;
        let inputs = self.inputs;
        let buffer = self.buffer;
        let task = self
            .context
            .child("ledger")
            .spawn(move |context| async move {
                let ledger = Ledger::new(
                    context,
                    codec,
                    self.base,
                    lanes,
                    limits,
                    stores,
                    inputs,
                    Services {
                        resolver,
                        verifier,
                        application,
                        buffer,
                    },
                )?;
                ledger.run().await
            });
        (
            mailbox,
            ServiceHandle {
                task,
                stopping: false,
            },
        )
    }
}

/// Stops a running marshal and reports how it stopped.
pub struct ServiceHandle {
    task: Handle<Result<(), Error>>,
    stopping: bool,
}

impl ServiceHandle {
    /// Stops marshal.
    pub fn abort(&mut self) {
        self.stopping = true;
        self.task.abort();
    }

    /// Waits until marshal stops and returns the failure that stopped it, if any.
    pub async fn join(mut self) -> Result<(), Error> {
        self.wait().await
    }

    /// Waits for termination while retaining the ability to abort if another task finishes first.
    /// After this resolves the result has been consumed.
    pub async fn wait(&mut self) -> Result<(), Error> {
        match (&mut self.task).await {
            Ok(result) => result,
            Err(commonware_runtime::Error::Closed | commonware_runtime::Error::Aborted)
                if self.stopping =>
            {
                Ok(())
            }
            Err(error) => Err(Error::Failed(super::types::Failure::from(
                super::types::Cause::Task(error),
            ))),
        }
    }
}
