//! Runs a validator with its network, Marshal, application, and progress display.

use crate::{
    application::{self, Body},
    committee,
    config::{Output, RunConfig},
    gui::Gui,
    marshal::{self, Transport},
    progress, trace_file,
};
use commonware_consensus::{
    Reporters,
    multimmit::{self, Engine, Planes, Running, types::CodecConfig},
    types::Participant,
};
use commonware_cryptography::{Blake3, ChaCha20Poly1305, Sha256, ed25519, sha256::Digest};
use commonware_macros::select;
use commonware_p2p::{
    Manager as _,
    authenticated::{self, discovery},
};
use commonware_parallel::{Rayon, Sequential, rayon::ThreadPoolBuilder};
use commonware_runtime::{
    Clock, Quota, Supervisor as _,
    buffer::paged::{self, CacheRef},
    tokio,
};
use commonware_stream::{
    Entry as _,
    cups::{self, Cups},
    sake::{self, Identity, Sake},
};
use commonware_utils::{NZU32, NZUsize, ordered::Set};
use std::{
    net::SocketAddr,
    num::{NonZeroU16, NonZeroU32, NonZeroUsize},
    time::Duration,
};
use tracing::info;

/// Network namespace for this example's authenticated traffic.
const P2P_NAMESPACE: &[u8] = b"_COMMONWARE_MULTILOG_P2P";

/// Signed producer headers, data-availability votes, and their certificates.
const DATA_CHANNEL: u64 = 0;

/// Leader proposals, votes, novotes, and nullify shares.
const CONSENSUS_CHANNEL: u64 = 1;

/// View and leader quorum certificates and nullifications.
const CERTIFICATE_CHANNEL: u64 = 2;

/// Requests and responses for view proofs and newer DA certificates.
const ENGINE_RESOLVER_CHANNEL: u64 = 3;

/// Requests and responses for blocks, history records, and proofs.
const MARSHAL_RESOLVER_CHANNEL: u64 = 4;

/// Broadcasts of complete producer blocks.
const MARSHAL_BROADCAST_CHANNEL: u64 = 5;

/// Messages each peer may send per second on each channel.
///
/// A quorum can end the view as soon as its votes arrive. Leave room for several views of
/// traffic per second so the channel quota does not pace consensus.
const CHANNEL_RATE: NonZeroU32 = NZU32!(1_024);

/// Storage partition prefix shared by the consensus engine and marshal.
pub(crate) const PARTITION_PREFIX: &str = "multilog";

/// Logical page size of the engine's page cache.
const ENGINE_PAGE_SIZE: NonZeroU16 = paged::page_size(16_384);

/// Pages held by the engine's page cache.
const ENGINE_CACHE_PAGES: NonZeroUsize = NZUsize!(2);

/// Messages buffered by the engine and application mailboxes.
const MAILBOX_SIZE: NonZeroUsize = NZUsize!(1_024);

/// Most recent local blocks tracked from input submission to finality and ordering.
///
/// A bounded history lets the example measure delivery lag without retaining the entire log.
const TRACKED_BLOCKS: NonZeroUsize = NZUsize!(1_024);

/// Framing headroom above the largest resolver response in one network message.
const MESSAGE_ENVELOPE_BYTES: usize = 1_024;

/// Smallest network message bound, whatever the body size.
const MIN_MESSAGE_BYTES: usize = 1024 * 1024;

/// Returns the network message limit, shared by every channel, that fits both the largest
/// consensus frame and the largest resolver response.
fn max_message_size(codec: CodecConfig, max_block_size: usize) -> u32 {
    let frame = codec
        .max_frame_bytes::<committee::Suite, Digest>()
        .expect("the largest consensus frame must fit in memory");
    let response = marshal::response_limits(codec, max_block_size).max_response_bytes;
    frame
        .max(response)
        .get()
        .checked_add(MESSAGE_ENVELOPE_BYTES)
        .and_then(|bytes| u32::try_from(bytes.max(MIN_MESSAGE_BYTES)).ok())
        .expect("network message and framing must fit in the network codec")
}

/// How the node reports progress once consensus is running.
enum Mode {
    /// Log progress lines.
    Headless,
    /// Run the terminal UI.
    Terminal(Box<Gui<tokio::Context>>),
}

impl Mode {
    /// The engine reports its own failures. If it stops during startup, skip the display.
    async fn run(self, clock: &impl Clock, running: &mut Running<Digest>) {
        if running.ready().await.is_err() {
            return;
        }

        let inspector = running.inspector().clone();
        match self {
            Self::Headless => progress::log(clock, inspector).await,
            Self::Terminal(gui) => gui.run(inspector).await,
        }
    }
}

/// Runs one node until consensus stops or the user quits the terminal UI.
pub async fn run(context: tokio::Context, config: RunConfig) {
    let index = config.index();
    let key = config.identity.key;
    let port = config.identity.port;
    let committee = committee::derive(&config);
    let producer_chain = committee
        .config
        .producer_chain(Participant::from_usize(index));

    // Headless nodes log through the runtime's telemetry. The terminal UI owns stdout, so its
    // tracing goes to an optional file that must outlive every service.
    let mut trace_guard = None;
    let mode = match config.output {
        Output::Headless(telemetry) => {
            let traces = telemetry.traces.map(|traces| tokio::tracing::Config {
                endpoint: traces.endpoint,
                name: key.to_string(),
                rate: traces.rate,
            });
            tokio::telemetry::init(
                context.child("telemetry"),
                tokio::telemetry::Logs {
                    level: telemetry.log_level,
                    json: true,
                },
                telemetry.metrics,
                traces,
            );
            Mode::Headless
        }
        Output::Terminal { trace_file: path } => {
            trace_guard =
                path.map(|path| trace_file::install(&path).expect("trace file must open"));
            Mode::Terminal(Box::new(Gui::new(
                context.child("gui"),
                u32::try_from(index).expect("participant index must fit in a u32"),
                producer_chain.map(|chain| chain.get()),
            )))
        }
    };
    let identity = committee.identities[index].clone();
    info!(key = ?identity, port, "loaded signer");

    // Start the network with one channel per protocol plane.
    let validators =
        Set::try_from(committee.identities.clone()).expect("participants must be unique");
    let max_peers_per_set = authenticated::peer_set_limit(&validators, &identity);
    let upgrader = Cups::<_, ChaCha20Poly1305>::new(Sake::new(
        Identity::new(identity.clone())
            .with::<Blake3>(committee.network_keys[index].clone(), sake::X25519),
        Duration::from_secs(5),
        Duration::from_secs(10),
        Sequential,
    ));
    let keyed: cups::Entry<sake::Keyed<ed25519::PublicKey, _>> =
        upgrader.keyed(sake::X25519, sake::KeyedVersion::V1, cups::Version::V1);
    let suite = keyed.suite(&());
    let bootstrappers = config
        .network
        .bootstrappers
        .iter()
        .map(|bootstrapper| {
            let position = config
                .network
                .participants
                .iter()
                .position(|participant| *participant == bootstrapper.key)
                .expect("validated bootstrapper must be a participant");
            (
                committee.identities[position].clone(),
                bootstrapper.address.into(),
                suite.clone(),
            )
        })
        .collect();
    let max_block_size = Body::max_block_size(config.tuning.body_size);
    let p2p = discovery::Config::local(
        upgrader,
        P2P_NAMESPACE,
        SocketAddr::new(config.network.listen_ip, port),
        SocketAddr::new(config.network.public_ip, port),
        bootstrappers,
        max_peers_per_set,
        max_message_size(committee.codec(), max_block_size),
        MAILBOX_SIZE,
    );
    let (mut network, mut oracle) = discovery::Network::new(context.child("network"), p2p);
    oracle.track(0, keyed.peers(validators));
    let quota = Quota::per_second(CHANNEL_RATE);
    let data = network.register(DATA_CHANNEL, quota);
    let consensus = network.register(CONSENSUS_CHANNEL, quota);
    let certificates = network.register(CERTIFICATE_CHANNEL, quota);
    let engine_resolver = network.register(ENGINE_RESOLVER_CHANNEL, quota);
    let marshal_resolver = network.register(MARSHAL_RESOLVER_CHANNEL, quota);
    let marshal_broadcast = network.register(MARSHAL_BROADCAST_CHANNEL, quota);
    let network_handle = network.start();

    // Start Marshal to disseminate, store, and order complete blocks.
    let strategy = Rayon::new(ThreadPoolBuilder::new(config.tuning.compute_threads))
        .expect("verification pool must start");
    let participants = committee.codec().participants();
    let benchmark_quorum = config.benchmark.as_ref().map(|_| {
        NonZeroUsize::new(committee.codec().view_quorum()).expect("quorum must be positive")
    });
    let (application, application_mailbox) = application::Actor::new(
        context.child("application"),
        application::Config {
            seed: key,
            production: application::Production {
                body_size: config.tuning.body_size,
                interval: config.tuning.production_interval(),
                offered_bytes_per_second: config.tuning.offered_bytes_per_second,
                schedule: config.benchmark.map(|benchmark| benchmark.schedule),
            },
            tracked_blocks: TRACKED_BLOCKS,
            producer_chain,
            benchmark_quorum,
            mailbox_size: MAILBOX_SIZE,
        },
    );
    let sink = match &mode {
        Mode::Headless => None,
        Mode::Terminal(gui) => Some(gui.reporter()),
    };
    let (marshal, relay, mut marshal_services) = marshal::start(
        &context,
        &committee,
        identity,
        &strategy,
        &config.tuning,
        Transport {
            oracle: oracle.clone(),
            broadcast: marshal_broadcast,
            resolver: marshal_resolver,
        },
        application::OutputReporter::new(application_mailbox.clone(), sink),
    )
    .await;

    // The application gives consensus the body digest. Consensus uses the resulting header
    // digest to tell Marshal which complete block to broadcast.
    let application_handle = application.start(marshal.clone());

    // Keep signing and view changes from waiting behind bulk verification and DA recovery.
    let critical_threads = config
        .tuning
        .critical_threads
        .unwrap_or_else(|| multimmit::critical_threads(participants));
    let critical_strategy =
        Rayon::new(ThreadPoolBuilder::new(critical_threads)).expect("critical pool must start");
    let engine = Engine::open(
        context.child("engine"),
        multimmit::Config::<Sha256, _, _, _, _, _, _, _> {
            scheme: committee.signers[index].clone(),
            protocol: committee.config.clone(),
            tuning: multimmit::config::Tuning {
                proposal_policy: config.tuning.proposal_policy.into(),
                ..committee::tuning()
            },
            automaton: application_mailbox.clone(),
            relay,
            // Marshal receives every activity, and the application keeps only what it tracks.
            reporter: Reporters::from((marshal, application_mailbox)),
            strategy,
            critical_strategy,
            blocker: oracle,
            partition_prefix: String::from(PARTITION_PREFIX),
            page_cache: CacheRef::new(ENGINE_PAGE_SIZE, ENGINE_CACHE_PAGES),
            mailbox_size: MAILBOX_SIZE,
        },
    )
    .await
    .expect("engine must open");
    let mut running = engine.start(Planes {
        data,
        consensus,
        certificates,
        resolver: engine_resolver,
    });

    // Run until Marshal stops or the progress display exits.
    let stopped = select! {
        _ = &mut marshal_services.marshal => true,
        _ = mode.run(&context, &mut running) => false,
    };

    // Stop consumers before the services they depend on. The engine may already have stopped.
    running.abort();
    let _ = running.join().await;
    application_handle.abort();
    let _ = application_handle.await;
    marshal_services.stop(stopped).await;
    network_handle.abort();
    let _ = network_handle.await;
    drop(trace_guard);
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::multimmit::{
        mocks::{Committee, MockApplication, NoopReporter},
        types::PathLimits,
    };
    use commonware_p2p::utils::mocks::{NoopBlocker, inert_channel};
    use commonware_runtime::{
        Error as RuntimeError, Runner as _, deterministic,
        mocks::{DelayedSyncContext, PendingSyncs, drive_pending_syncs, next_pending_sync},
    };

    fn fail_startup_sync(error: RuntimeError) {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            // Open the stores before intercepting the voter's first sync.
            let committee = Committee::<committee::Suite>::builder(7, 6).build();
            let application = MockApplication::new();
            let pending = PendingSyncs::default();
            let delayed = DelayedSyncContext {
                inner: context.child("engine"),
                pending: pending.clone(),
            };
            let config = multimmit::Config::<Sha256, _, _, _, _, _, _, _> {
                scheme: committee.signers[0].clone(),
                protocol: committee.config,
                tuning: committee::tuning(),
                automaton: application.clone(),
                relay: application,
                reporter: NoopReporter::default(),
                strategy: Sequential,
                critical_strategy: Sequential,
                blocker: NoopBlocker::default(),
                partition_prefix: PARTITION_PREFIX.into(),
                page_cache: CacheRef::new(ENGINE_PAGE_SIZE, ENGINE_CACHE_PAGES),
                mailbox_size: MAILBOX_SIZE,
            };
            let engine = drive_pending_syncs(&pending, Engine::open(delayed, config))
                .await
                .unwrap();

            // Release the startup write only once persistence is waiting for it.
            pending.arm();
            let sync = next_pending_sync(&pending);
            let peers = &committee.identities;
            let mut running = engine.start(Planes {
                data: inert_channel(peers),
                consensus: inert_channel(peers),
                certificates: inert_channel(peers),
                resolver: inert_channel(peers),
            });
            sync.blocked.await.unwrap();
            sync.release.send(Err(error)).unwrap();

            // A stopped engine must let the node proceed to cleanup.
            Mode::Headless.run(&context, &mut running).await;
            assert!(running.ready().await.is_err());
            running.join().await.unwrap();
        });
    }

    #[test]
    fn interrupted_startup_reaches_cleanup() {
        for error in [RuntimeError::Closed, RuntimeError::Aborted] {
            fail_startup_sync(error);
        }
    }

    #[test]
    #[should_panic(expected = "sync failed: io error: injected sync failure")]
    fn failed_startup_reports_the_storage_cause() {
        fail_startup_sync(std::io::Error::other("injected sync failure").into());
    }

    #[test]
    fn fifty_producers_can_send_a_proposal_with_fresh_certificates() {
        let codec = CodecConfig::new(50, 50, PathLimits::new(4, 1)).unwrap();
        let block = Body::max_block_size(1_024);

        // The proposal and its attached V-QC may each carry 50 DA certificates.
        let limit = max_message_size(codec, block);
        assert!(limit >= 3_482_690);
        let proof = codec.max_proof_bytes::<committee::Suite, Digest>().unwrap();
        assert!(marshal::response_limits(codec, block).max_response_bytes >= proof);
        assert!(limit as usize >= proof.get() + MESSAGE_ENVELOPE_BYTES);
    }

    #[test]
    fn network_messages_fit_backfill_responses() {
        let codec = CodecConfig::new(6, 6, PathLimits::new(4, 1)).unwrap();
        assert_eq!(
            max_message_size(codec, Body::max_block_size(1_024)),
            1_048_576
        );
        assert_eq!(
            max_message_size(codec, Body::max_block_size(1024 * 1024)),
            16_779_888
        );
    }
}
