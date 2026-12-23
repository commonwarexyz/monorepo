//! Marshal wiring: storage sizing, L-QC verification, body broadcast, and body backfill.

use crate::{
    application::{Block, Body, Marshal, Relay},
    committee::{Committee, Suite},
    config::NodeTuning,
    node::PARTITION_PREFIX,
};
use commonware_broadcast::buffered;
use commonware_consensus::{
    Reporter,
    multimmit::{
        marshal::{Config, Limits, SchemeVerifier, ServiceHandle, Update, open as open_marshal},
        types::CodecConfig,
    },
    types::Participant,
};
use commonware_cryptography::{Sha256, ed25519, sha256::Digest};
use commonware_p2p::{Receiver, Sender, authenticated::discovery};
use commonware_parallel::Rayon;
use commonware_resolver::p2p as resolver;
use commonware_runtime::{
    Handle, Supervisor as _,
    buffer::paged::{self, CacheRef},
    tokio,
};
use commonware_utils::{NZDuration, NZUsize};
use std::{
    num::{NonZeroU16, NonZeroUsize},
    time::Duration,
};

/// Most delivered outputs that may await the application's acknowledgement at once.
const DELIVERY_ACK_WINDOW: NonZeroUsize = NZUsize!(2_048);

/// Logical page size of marshal's index page cache.
const INDEX_PAGE_SIZE: NonZeroU16 = paged::page_size(16_384);

/// Pages held by marshal's index page cache.
const INDEX_CACHE_PAGES: NonZeroUsize = NZUsize!(256);

/// Messages buffered by the body broadcast and body backfill mailboxes.
const MAILBOX_SIZE: NonZeroUsize = NZUsize!(1_024);

/// Recent bodies the buffered broadcast engine keeps per sender.
const BROADCAST_CACHE_BODIES: usize = 1_024;

/// How long a body backfill request waits for a response.
const RESOLVER_TIMEOUT: Duration = Duration::from_secs(2);

/// How long body backfill waits before retrying a failed fetch.
const RESOLVER_RETRY: Duration = Duration::from_millis(100);

/// Returns marshal's limits for blocks of at most `max_block_size` bytes, with a response bound
/// that fits either a page of blocks or a complete proof.
pub(crate) fn response_limits(codec: CodecConfig, max_block_size: usize) -> Limits {
    let mut limits = Limits::for_block_bytes(
        NonZeroUsize::new(max_block_size).expect("encoded blocks must be non-empty"),
    );
    let proof = codec
        .max_proof_bytes::<Suite, Digest>()
        .expect("the largest proof must fit in memory");
    limits.max_response_bytes = limits.max_response_bytes.max(proof);
    limits
}

/// Builds marshal's configuration for this committee and body size.
///
/// Byte limits follow the largest encoded block. Subscriptions cover every pipeline position of
/// every chain, so producers withholding their bodies cannot occupy other chains' slots.
fn config(
    committee: &Committee,
    tuning: &NodeTuning,
) -> Config<
    <Sha256 as commonware_cryptography::Hasher>::Digest,
    <Body as commonware_codec::Read>::Cfg,
> {
    let codec = committee.codec();
    let subscriptions = codec
        .chains()
        .checked_mul(codec.pipeline_window())
        .expect("the committee's pipeline windows must fit in memory");
    let limits = Limits {
        mailbox_size: NonZeroUsize::new(subscriptions.max(MAILBOX_SIZE.get())).unwrap(),
        max_pending_acks: DELIVERY_ACK_WINDOW,
        ..response_limits(codec, Body::max_block_size(codec, tuning.body_size))
    }
    .within_memory(tuning.marshal_memory_bytes);
    Config::new(
        &committee.config,
        PARTITION_PREFIX.into(),
        CacheRef::new(INDEX_PAGE_SIZE, INDEX_CACHE_PAGES),
        Body::codec_config(tuning.body_size),
    )
    .with_limits(limits)
}

/// Handles of marshal and the transport services it runs on.
pub struct Services {
    pub(crate) marshal: ServiceHandle,
    resolver: Handle<()>,
    broadcast: Handle<()>,
}

impl Services {
    /// Stops marshal, then its transport services.
    pub async fn stop(
        mut self,
        stopped: Option<Result<(), commonware_consensus::multimmit::marshal::Error>>,
    ) -> Result<(), commonware_consensus::multimmit::marshal::Error> {
        let result = if let Some(result) = stopped {
            result
        } else {
            self.marshal.abort();
            self.marshal.join().await
        };
        for handle in [self.resolver, self.broadcast] {
            handle.abort();
            let _ = handle.await;
        }
        result
    }
}

/// Peer tracking and channels for marshal's transport services.
pub struct Transport<S, R> {
    /// Peer set and blocker shared with the network.
    pub oracle: discovery::Oracle<ed25519::PublicKey, commonware_stream::SakeCupsSuite>,
    /// Complete-block broadcast.
    pub broadcast: (S, R),
    /// Exact block backfill.
    pub resolver: (S, R),
}

/// Opens marshal storage and starts marshal with body broadcast and body backfill.
///
/// `reporter` receives the total order. Inbound bodies are decoded on `strategy` because body
/// decode checks the full-body digest. The returned relay can broadcast every recent block this
/// node staged that the engine may still ask it to publish.
pub async fn start<S, R>(
    context: &tokio::Context,
    committee: &Committee,
    identity: ed25519::PublicKey,
    strategy: &Rayon,
    tuning: &NodeTuning,
    transport: Transport<S, R>,
    reporter: impl Reporter<Activity = Update<Block>>,
) -> (Marshal, Relay, Services)
where
    S: Sender<Name = ed25519::PublicKey>,
    R: Receiver<Name = ed25519::PublicKey>,
{
    // Body broadcast feeds the buffer marshal stages and receives blocks through.
    let (broadcast_engine, buffer) = buffered::Engine::new(
        context.child("body_broadcast"),
        buffered::Config {
            name: identity.clone(),
            mailbox_size: MAILBOX_SIZE,
            deque_size: BROADCAST_CACHE_BODIES,
            priority: false,
            codec_config: Body::codec_config(tuning.body_size),
            peer_provider: transport.oracle.clone(),
            blocker: transport.oracle.clone(),
            strategy: strategy.clone(),
        },
    );
    let broadcast = broadcast_engine.start(transport.broadcast);
    let (mut service, resolver_bridge) = open_marshal(
        context.child("marshal"),
        config(committee, tuning),
        buffer.clone(),
    )
    .await
    .expect("marshal storage must open");

    // Body backfill fetches and serves exact blocks through marshal's resolver bridge.
    let (resolver_engine, resolver_mailbox) = resolver::Engine::new(
        context.child("body_resolver"),
        resolver::Config {
            peer_provider: transport.oracle.clone(),
            blocker: transport.oracle,
            consumer: resolver_bridge.clone(),
            producer: resolver_bridge,
            mailbox_size: MAILBOX_SIZE,
            me: Some(identity.clone()),
            fetch_timeout: NZDuration!(RESOLVER_TIMEOUT),
            fetch_retry_delay: RESOLVER_RETRY,
            // Body backfill bypasses ordinary outbound traffic.
            priority_requests: true,
            priority_responses: true,
        },
    );
    let resolver = resolver_engine.start(transport.resolver);

    // A producer's relay publishes the staged blocks of its own chain.
    let chain = committee
        .identities
        .iter()
        .position(|participant| *participant == identity)
        .and_then(|index| {
            committee
                .config
                .producer_chain(Participant::from_usize(index))
        });
    let relay = service.relay(chain);
    let verifier = SchemeVerifier::new(
        context.child("marshal_verifier"),
        committee.verifier.clone(),
        strategy.clone(),
    );
    let (mailbox, marshal) = service.start(resolver_mailbox, verifier, reporter);
    (
        mailbox,
        relay,
        Services {
            marshal,
            resolver,
            broadcast,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::multimmit::types::PathLimits;

    #[test]
    fn resolver_responses_page_large_blocks() {
        let codec = CodecConfig::new(6, 6, PathLimits::new(4, 1)).unwrap();
        let max_block_size = Body::max_block_size(codec, 512 * 1024);
        assert_eq!(max_block_size, 524_378);
        assert_eq!(
            Limits::for_block_bytes(NonZeroUsize::new(max_block_size).unwrap())
                .max_response_bytes
                .get(),
            8_390_112
        );
    }
}
