//! Wire one node: network, standard and coding marshals, application, and orchestrator.

use crate::{
    application::Application,
    config::{
        BACKFILL_CHANNEL, BLOCK_CACHE_SIZE, BROADCAST_CHANNEL, CERTIFICATE_CACHE_SIZE,
        CERTIFICATE_CHANNEL, CODING_BACKFILL_CHANNEL, IO_BUFFER_SIZE, ITEMS_PER_SECTION,
        MAILBOX_SIZE, MESSAGE_RATE, NAMESPACE, P2P_SUFFIX, PAGE_CACHE_SIZE, PAGE_SIZE,
        RESOLVER_CHANNEL, SHARDS_CHANNEL, TRACKED_PEER_SETS, VOTE_CHANNEL,
    },
    epochs::Epochs,
    handshake::{Connections, Observed},
    keys::{Entries, Keys, Network},
    orchestrator,
    types::{
        Block, Bls, CodingCommitment, CodingMarshal, CodingVariant, Digest, FnDsa, MlDsa,
        StandardMarshal, Verifier,
    },
};
use commonware_broadcast::buffered;
use commonware_consensus::{
    Reporters, simplex,
    simplex::marshal::{
        self,
        coding::{Marshaled, MarshaledConfig, shards},
        core::Actor as MarshalActor,
        resolver::p2p as marshal_resolver,
        standard::{Inline, Standard},
    },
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
    Clock, Handle, Metrics, Network as RNetwork, Resolver, Storage, Strategizer,
    buffer::paged::CacheRef,
};
use commonware_storage::{
    archive::prunable, journal::segmented::value_cache::ValueCache, translator::TwoCap,
};
use commonware_utils::{
    NZDuration, NZUsize,
    channel::{fallible::OneshotExt as _, oneshot},
    union,
};
use futures::{FutureExt as _, future::Shared};
use rand_core::CryptoRng;
use std::{net::SocketAddr, num::NonZeroUsize, time::Duration};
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

    /// Threads in the pool that every actor of the node runs its heavy work on. With one, that work
    /// runs on the task that needs it.
    pub compute_threads: NonZeroUsize,

    #[cfg(test)]
    pub(crate) pause: Option<(crate::tests::Cut, oneshot::Sender<()>)>,
}

/// Handles to a running node.
pub struct Started {
    /// Standard marshal of the node, to read standard-epoch blocks and finalizations.
    pub standard: StandardMarshal,

    /// Resolves when the node starts its coding marshal at the standard boundary.
    pub coding: Shared<oneshot::Receiver<CodingMarshal>>,

    /// Application of the node, to read the finalized tip across both marshals.
    pub application: Application,

    /// Lets tests wait for the node to register its peer sets before the observer dials.
    #[cfg(test)]
    pub(crate) tracker: lookup::Oracle<crate::types::PublicKey, crate::keys::Suite>,
}

/// Starts a node and returns its task and a receiver that resolves once the standard marshal runs.
/// Stopping the task stops every actor of the node.
pub fn start<E>(context: E, config: Config) -> (Handle<()>, oneshot::Receiver<Started>)
where
    E: Strategizer + Clock + CryptoRng + RNetwork + Resolver + Metrics + Storage,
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
        prefixed(simplex::max_payload_size::<Bls, CodingCommitment>(
            participants,
        )),
        prefixed(simplex::max_payload_size::<MlDsa, CodingCommitment>(
            participants,
        )),
        prefixed(simplex::max_payload_size::<FnDsa, CodingCommitment>(
            participants,
        )),
        prefixed(simplex::max_payload_size::<
            crate::wots::Scheme,
            CodingCommitment,
        >(participants)),
        marshal::max_payload_size::<Standard<Block>, Verifier>(participants, &()),
        marshal::max_payload_size::<CodingVariant, Verifier>(participants, &()),
    ])
}

/// Returns the configuration of the archive named `name`.
fn archive_config<C, V>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
    value_cache: &ValueCache<V>,
) -> prunable::Config<TwoCap, C, V> {
    prunable::Config {
        value_cache: Some(value_cache.clone()),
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

/// Runs the node until one of its actors stops. Coding starts at the handoff.
///
/// ```text
///   lookup network ----> orchestrator ----> engine of epoch e (Standard or Coding)
///         |                   ^                    |
///         |                   | finalized blocks   | blocks and certificates
///         |                   |                    v
///         +----------> standard marshal <----- Inline(Application)
///         |  backfill, broadcast |
///         |                      +----------> application (contiguous heights)
///         |                      |
///         +----------> coding marshal <------- Marshaled(CodingApplication)
///            backfill, shards
/// ```
#[boxed]
async fn run<E>(context: E, config: Config, started: oneshot::Sender<Started>)
where
    E: Strategizer + Clock + CryptoRng + RNetwork + Resolver + Metrics + Storage,
{
    let Config {
        keys,
        network,
        listen,
        connections,
        compute_threads,
        #[cfg(test)]
        pause,
    } = config;
    let name = keys.identity.public_key();
    let epocher = network.plan.epocher();
    let partition_prefix = format!("upgrade-{name}");
    let page_cache = CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE);

    // Start the network. It holds the keys and registry entries of every era from the start,
    // and the tracked peer sets select the ones each connection runs.
    let participants = u32::try_from(network.validators.len()).expect("validators must fit in u32");
    let strategy = context.strategy(compute_threads);
    let handshake = keys.handshake(strategy.clone());
    let entries = Entries::new(&handshake);
    let mut p2p_config = lookup::Config::local(
        Observed::new(handshake, &network, connections),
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
    let coding_backfill_network = p2p.register(CODING_BACKFILL_CHANNEL, MESSAGE_RATE);
    let shards_network = p2p.register(SHARDS_CHANNEL, MESSAGE_RATE);
    let p2p_handle = p2p.start();

    // Name every epoch the node entered before it stopped. This must happen before the archives
    // open, since both marshals read stored certificates while they start.
    let epochs = Epochs::init(
        context.child("epochs"),
        format!("{partition_prefix}-epochs"),
        page_cache.clone(),
    )
    .await;

    // Start the standard marshal's resolver and buffered broadcast engine.
    let standard_resolver = marshal_resolver::init(
        context.child("standard_resolver"),
        marshal_resolver::Config {
            name: name.clone(),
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
    let (broadcast_engine, broadcast_buffer) = buffered::Engine::new(
        context.child("broadcast"),
        buffered::Config {
            name: name.clone(),
            mailbox_size: MAILBOX_SIZE,
            deque_size: 16,
            priority: false,
            codec_config: (),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            strategy: strategy.clone(),
        },
    );
    let broadcast_handle = broadcast_engine.start(broadcast_network);

    // Start the coding marshal's resolver and erasure-coded shard engine.
    let schemes = network.schemes(&keys);
    let coding_provider = schemes.provider(epochs.coding_schedule());
    let coding_resolver = marshal_resolver::init(
        context.child("coding_resolver"),
        marshal_resolver::Config {
            name: name.clone(),
            peer_provider: oracle.clone(),
            blocker: oracle.clone(),
            mailbox_size: MAILBOX_SIZE,
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        },
        coding_backfill_network,
    );
    let (shards_engine, shards_mailbox) = shards::Engine::new(
        context.child("shards"),
        shards::Config {
            verifier_provider: coding_provider.clone(),
            blocker: oracle.clone(),
            block_codec_config: (),
            strategy: strategy.clone(),
            mailbox_size: MAILBOX_SIZE,
            peer_buffer_size: NZUsize!(16),
            records: NZUsize!(16),
            peer_provider: oracle.clone(),
        },
    );
    let shards_handle = shards_engine.start(shards_network);

    // Open the standard marshal archives and initialize the actor from height-zero genesis.
    let standard_provider = schemes.provider(epochs.standard_schedule());

    // A marshal's archives of one value type share a cache, and with it one capacity.
    let std_block_cache = ValueCache::new(BLOCK_CACHE_SIZE);
    let std_notarization_cache = ValueCache::new(CERTIFICATE_CACHE_SIZE);
    let std_finalization_cache = ValueCache::new(CERTIFICATE_CACHE_SIZE);
    let std_finalizations = prunable::Archive::init(
        context.child("finalizations_by_height"),
        archive_config(
            &partition_prefix,
            "finalizations",
            page_cache.clone(),
            standard_provider.certificate_codec_config_unbounded(),
            &std_finalization_cache,
        ),
    )
    .await
    .expect("standard finalizations archive must open");
    let std_blocks = prunable::Archive::init(
        context.child("finalized_blocks"),
        archive_config(
            &partition_prefix,
            "blocks",
            page_cache.clone(),
            (),
            &std_block_cache,
        ),
    )
    .await
    .expect("standard blocks archive must open");
    let genesis = Digested::compute(Block::genesis(), &Sequential).await;
    let (standard_actor, standard_marshal, _) = MarshalActor::init(
        context.child("standard_marshal"),
        std_finalizations,
        std_blocks,
        marshal::Config {
            provider: standard_provider,
            epocher: epocher.clone(),
            start: marshal::Start::Genesis(genesis),
            partition_prefix: partition_prefix.clone(),
            mailbox_size: MAILBOX_SIZE,
            view_retention: ViewDelta::new(10),
            prunable_items_per_section: ITEMS_PER_SECTION,
            page_cache: page_cache.clone(),
            block_cache: Some(std_block_cache),
            notarization_cache: Some(std_notarization_cache),
            finalization_cache: Some(std_finalization_cache),
            replay_buffer: IO_BUFFER_SIZE,
            key_write_buffer: IO_BUFFER_SIZE,
            value_write_buffer: IO_BUFFER_SIZE,
            block_codec_config: (),
            max_repair: NZUsize!(10),
            max_pending_acks: NZUsize!(1),
            strategy: strategy.clone(),
        },
    )
    .await;

    // Start the orchestrator and standard application at genesis or their durable position.
    let application = Application::new();
    let standard_application = Inline::new(
        context.child("standard_application"),
        application.clone(),
        standard_marshal.clone(),
        epocher.clone(),
    );
    #[cfg(test)]
    let tracker = oracle.clone();
    let (orchestrator_actor, standard_orchestrator, coding_orchestrator) = orchestrator::Actor::new(
        context.child("orchestrator"),
        orchestrator::Config {
            schemes,
            network,
            epochs,
            oracle,
            entries,
            standard_marshal: standard_marshal.clone(),
            standard_application,
            #[cfg(test)]
            pause,
            strategy: strategy.clone(),
            page_cache: page_cache.clone(),
            partition_prefix: partition_prefix.clone(),
        },
    );
    let standard_reporters = Reporters::from((application.clone(), standard_orchestrator));
    let standard_handle =
        standard_actor.start(standard_reporters, broadcast_buffer, standard_resolver);

    // Keep the coding mailbox available to readers that start before the handoff.
    let (ready, coding) = oneshot::channel();
    let coding_app = application.coding();
    let start_coding = move |anchor| async move {
        // The coding marshal's values differ in type from the standard marshal's, so its
        // archives share caches of their own.
        let coding_block_cache = ValueCache::new(BLOCK_CACHE_SIZE);
        let coding_notarization_cache = ValueCache::new(CERTIFICATE_CACHE_SIZE);
        let coding_finalization_cache = ValueCache::new(CERTIFICATE_CACHE_SIZE);

        // Install the anchor before the orchestrator names the first coding epoch.
        let coding_finalizations = prunable::Archive::init(
            context.child("coding_finalizations_by_height"),
            archive_config(
                &partition_prefix,
                "coding-finalizations",
                page_cache.clone(),
                coding_provider.certificate_codec_config_unbounded(),
                &coding_finalization_cache,
            ),
        )
        .await
        .expect("coding finalizations archive must open");
        let coding_blocks = prunable::Archive::init(
            context.child("coding_finalized_blocks"),
            archive_config(
                &partition_prefix,
                "coding-blocks",
                page_cache.clone(),
                (),
                &coding_block_cache,
            ),
        )
        .await
        .expect("coding blocks archive must open");
        let (coding_actor, coding_marshal, _) = MarshalActor::init(
            context.child("coding_marshal"),
            coding_finalizations,
            coding_blocks,
            marshal::Config {
                provider: coding_provider.clone(),
                epocher: epocher.clone(),
                start: marshal::Start::Anchor(anchor),
                partition_prefix: format!("{partition_prefix}-coding"),
                mailbox_size: MAILBOX_SIZE,
                view_retention: ViewDelta::new(10),
                prunable_items_per_section: ITEMS_PER_SECTION,
                page_cache: page_cache.clone(),
                block_cache: Some(coding_block_cache),
                notarization_cache: Some(coding_notarization_cache),
                finalization_cache: Some(coding_finalization_cache),
                replay_buffer: IO_BUFFER_SIZE,
                key_write_buffer: IO_BUFFER_SIZE,
                value_write_buffer: IO_BUFFER_SIZE,
                block_codec_config: (),
                max_repair: NZUsize!(10),
                max_pending_acks: NZUsize!(1),
                strategy: strategy.clone(),
            },
        )
        .await;

        // Publish the mailbox once the coding marshal can answer requests.
        let coding_application = Marshaled::new(
            context.child("coding_application"),
            MarshaledConfig {
                application: coding_app.clone(),
                marshal: coding_marshal.clone(),
                shards: shards_mailbox.clone(),
                verifier_provider: coding_provider,
                strategy,
                epocher,
            },
        );
        let reporters = Reporters::from((coding_app, coding_orchestrator));
        let handle = coding_actor.start(reporters, shards_mailbox, coding_resolver);
        ready.send_lossy(coding_marshal.clone());
        (coding_marshal, coding_application, handle)
    };
    let orchestrator_handle = orchestrator_actor.start(
        vote_network,
        certificate_network,
        resolver_network,
        start_coding,
    );

    info!(%name, "started");
    started.send_lossy(Started {
        standard: standard_marshal,
        coding: coding.shared(),
        application,
        #[cfg(test)]
        tracker,
    });

    // Stop the node when any of its actors stops.
    let stopped = Handle::select([
        p2p_handle,
        broadcast_handle,
        shards_handle,
        orchestrator_handle,
        standard_handle,
    ])
    .await;
    warn!(?stopped, "node stopped");
}
