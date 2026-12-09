//! Wire one node: network, marshal, application, and orchestrator.

use crate::{
    application::Application,
    config::{
        BACKFILL_CHANNEL, BROADCAST_CHANNEL, CERTIFICATE_CHANNEL, IO_BUFFER_SIZE,
        ITEMS_PER_SECTION, MAILBOX_SIZE, MESSAGE_RATE, NAMESPACE, P2P_SUFFIX, PAGE_CACHE_SIZE,
        PAGE_SIZE, RESOLVER_CHANNEL, TRACKED_PEER_SETS, VOTE_CHANNEL,
    },
    epochs::Epochs,
    handshake::{Connections, Observed},
    keys::{Keys, Network},
    orchestrator,
    types::{Block, Bls, Digest, FnDsa, Marshal, MlDsa, Scheme},
};
use commonware_broadcast::buffered;
use commonware_consensus::{
    Reporters,
    marshal::{
        self,
        core::Actor as MarshalActor,
        resolver::p2p as marshal_resolver,
        standard::{Inline, Standard},
    },
    simplex,
    types::ViewDelta,
};
use commonware_cryptography::{Digested, Signer as _, certificate::Provider as _};
use commonware_macros::boxed;
use commonware_p2p::{
    authenticated::{self, lookup},
    utils::mux::prefixed,
};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Clock, Handle, Metrics, Network as RNetwork, Resolver, Spawner, Storage,
    buffer::paged::CacheRef,
};
use commonware_storage::{archive::prunable, translator::TwoCap};
use commonware_utils::{
    NZDuration, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot},
    union,
};
use rand_core::CryptoRng;
use std::{net::SocketAddr, time::Duration};
use tracing::{info, warn};

/// What one node runs with.
pub struct Config {
    /// Private keys of the node.
    pub keys: Keys,

    /// The plan and the nodes of the network.
    pub network: Network,

    /// Address to listen on. It may differ from the address peers dial.
    pub listen: SocketAddr,

    /// Log that receives every handshake the node completes.
    pub connections: Connections,
}

/// Handles to a running node.
pub struct Started {
    /// Marshal of the node, to read the blocks and finalizations it holds.
    pub marshal: Marshal,

    /// Application of the node, to read the finalized tip.
    pub application: Application,
}

/// Starts a node and returns its task and a receiver that resolves once every actor runs.
/// Stopping the task stops every actor of the node.
pub fn start<E>(context: E, config: Config) -> (Handle<()>, oneshot::Receiver<Started>)
where
    E: Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics + Storage,
{
    let (started, receiver) = oneshot::channel();
    let handle = context.spawn(move |context| run(context, config, started));
    (handle, receiver)
}

/// Returns the largest payload a node sends when at most `participants` validators vote.
fn max_message_size(participants: u32) -> u32 {
    commonware_p2p::max_message_size([
        prefixed(simplex::max_payload_size::<Bls, Digest>(participants)),
        prefixed(simplex::max_payload_size::<MlDsa, Digest>(participants)),
        prefixed(simplex::max_payload_size::<FnDsa, Digest>(participants)),
        marshal::max_payload_size::<Standard<Block>, Scheme>(participants, &()),
    ])
}

/// Returns the configuration of the archive named `name`.
fn archive_config<C>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{prefix}-{name}-metadata"),
        key_partition: format!("{prefix}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{prefix}-{name}-value"),
        compression: None,
        codec_config,
        items_per_section: ITEMS_PER_SECTION,
        key_write_buffer: IO_BUFFER_SIZE,
        value_write_buffer: IO_BUFFER_SIZE,
        replay_buffer: IO_BUFFER_SIZE,
    }
}

/// Starts every actor of a node and runs until one stops.
///
/// ```text
///   lookup network ----> orchestrator ----> engine of the epoch
///         |                   ^                    |
///         |                   | finalized blocks   | blocks and certificates
///         |                   |                    v
///         +--------------> marshal <----------- application wrapper
///      backfill, broadcast    |
///                             v finalized blocks
///                        application
/// ```
#[boxed]
async fn run<E>(context: E, config: Config, started: oneshot::Sender<Started>)
where
    E: Spawner + Clock + CryptoRng + RNetwork + Resolver + Metrics + Storage,
{
    let Config {
        keys,
        network,
        listen,
        connections,
    } = config;
    let name = keys.identity.public_key();
    let epocher = network.plan.epocher();
    let partition_prefix = format!("upgrade-{name}");
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);

    // Start the network. It holds the handshakes of all three eras from the start, and the
    // tracked peer sets select the one each connection runs.
    let participants = u32::try_from(network.validators.len()).expect("validators must fit in u32");
    let mut p2p_config = lookup::Config::local(
        Observed::new(keys.handshake(), network.clone(), connections),
        &union(NAMESPACE, P2P_SUFFIX),
        listen,
        authenticated::peer_set_limit(&network.names(), &name),
        max_message_size(participants),
        MAILBOX_SIZE,
    );
    p2p_config.tracked_peer_sets = TRACKED_PEER_SETS;
    let (mut p2p, oracle) = lookup::Network::new(context.child("network"), p2p_config);
    let vote_network = p2p.register(VOTE_CHANNEL, MESSAGE_RATE);
    let certificate_network = p2p.register(CERTIFICATE_CHANNEL, MESSAGE_RATE);
    let resolver_network = p2p.register(RESOLVER_CHANNEL, MESSAGE_RATE);
    let backfill_network = p2p.register(BACKFILL_CHANNEL, MESSAGE_RATE);
    let broadcast_network = p2p.register(BROADCAST_CHANNEL, MESSAGE_RATE);
    let p2p_handle = p2p.start();

    // Start the resolver and the broadcast engine that marshal fetches and receives blocks
    // through.
    let resolver = marshal_resolver::init(
        context.child("marshal_resolver"),
        marshal_resolver::Config {
            public_key: name.clone(),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            mailbox_size: MAILBOX_SIZE,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        },
        backfill_network,
    );
    let (broadcast_engine, buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: name.clone(),
            mailbox_size: MAILBOX_SIZE,
            deque_size: 16,
            priority: false,
            codec_config: (),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            strategy: Sequential,
        },
    );
    let broadcast_handle = broadcast_engine.start(broadcast_network);

    // Name every epoch the node entered before it stopped. This must happen before the archives
    // open, since marshal reads stored certificates while it starts and picks the scheme of each
    // from its epoch.
    let epochs = Epochs::init(
        context.child("epochs"),
        format!("{partition_prefix}-epochs"),
    )
    .await;

    // Open the archives. A stored finalization decodes under the scheme the schedule names for
    // its epoch, so one archive holds the certificates of all three schemes.
    let provider = network.provider(epochs.schedule());
    let finalizations_by_height = prunable::Archive::init(
        context.child("finalizations_by_height"),
        archive_config(
            &partition_prefix,
            "finalizations",
            page_cache.clone(),
            provider.certificate_codec_config_unbounded(),
        ),
    )
    .await
    .expect("finalizations archive must open");
    let finalized_blocks = prunable::Archive::init(
        context.child("finalized_blocks"),
        archive_config(&partition_prefix, "blocks", page_cache.clone(), ()),
    )
    .await
    .expect("blocks archive must open");

    // Start one marshal that serves every epoch. It verifies each certificate under the scheme
    // of the certificate's epoch.
    let genesis = Digested::compute(Block::genesis(), &Sequential).await;
    let (marshal_actor, marshal, _) = MarshalActor::init(
        context.child("marshal"),
        finalizations_by_height,
        finalized_blocks,
        marshal::Config {
            provider,
            epocher: epocher.clone(),
            start: marshal::Start::Genesis(genesis),
            partition_prefix: partition_prefix.clone(),
            mailbox_size: MAILBOX_SIZE,
            view_retention: ViewDelta::new(10),
            prunable_items_per_section: ITEMS_PER_SECTION,
            page_cache: page_cache.clone(),
            replay_buffer: IO_BUFFER_SIZE,
            key_write_buffer: IO_BUFFER_SIZE,
            value_write_buffer: IO_BUFFER_SIZE,
            block_codec_config: (),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(1),
            strategy: Sequential,
        },
    )
    .await;

    // Start the orchestrator. The engine of each epoch runs the application wrapped by marshal.
    // The wrapper disseminates blocks and handles the epoch boundaries.
    let application = Application::new();
    let (orchestrator_actor, orchestrator_mailbox) = orchestrator::Actor::new(
        context.child("orchestrator"),
        orchestrator::Config {
            schemes: network.schemes(&keys),
            network,
            epochs,
            oracle,
            marshal: marshal.clone(),
            application: Inline::new(
                context.child("application"),
                application.clone(),
                marshal.clone(),
                epocher,
            ),
            page_cache,
            partition_prefix,
        },
    );
    let orchestrator_handle =
        orchestrator_actor.start(vote_network, certificate_network, resolver_network);

    // Deliver finalized blocks to the application and to the orchestrator.
    let reporters = Reporters::from((application.clone(), orchestrator_mailbox));
    let marshal_handle = marshal_actor.start(reporters, buffer, resolver);
    info!(%name, "started");
    started.send_lossy(Started {
        marshal,
        application,
    });

    // Stop the node when any of its actors stops.
    let stopped = Handle::select([
        p2p_handle,
        broadcast_handle,
        orchestrator_handle,
        marshal_handle,
    ])
    .await;
    warn!(?stopped, "node stopped");
}
