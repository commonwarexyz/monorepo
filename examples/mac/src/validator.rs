//! Full validator assembly wiring Checker, sessions, pool, columns, Simplex, marshal, executor,
//! and ordered stateful execution.
//!
//! Startup follows the order required by the protocol:
//! 1. Seed genesis balances into an empty account QMDB (skipped on restart).
//! 2. Initialize and start the durable [`Checker`].
//! 3. Create the local [`SharedPool`] and bind the session [`Server`].
//! 4. Initialize the shards engine, marshal `Actor`, and column receiver.
//! 5. Initialize [`Ledger`] (full when `store` is `Some`, compact backed by marshal when `None`),
//!    [`ordered::Stateful`], [`Executor`] (no checkpoints, no pruning), [`Gated`] (creating
//!    [`NotarizationCache`] before Simplex replays its journal), and Simplex.
//! 6. Start session server, column receiver, broadcast, marshal, Simplex, executor,
//!    and ordered stateful actor, await the opened [`crate::ledger::Databases`] handle, then start
//!    the optional executed block [`Publisher`].

use crate::{
    CONSENSUS_NAMESPACE, P2P_NAMESPACE,
    application::{
        Application, BlockDigests, BuiltColumns, Config as AppConfig, LeaderReports,
        NotarizationCache, TagChecker,
    },
    checker::{Checker, Config as CheckerConfig, Mailbox as CheckerMailbox},
    column::{NetworkSender, ReceiverActor as ColumnReceiver},
    gate::{Gated, MacVoteGate, VoteGateConfig},
    ledger::{Ledger, NoopResolver, account_db_config_with_strategy, seed_genesis},
    pool::SharedPool,
    publish::{ExowareStore, Publisher, Store, wake_channel},
    report::Report,
    scheme::{Reports, Scheme},
    session::{
        CupsUpgrader, DEFAULT_MAX_HANDSHAKE_AGE, DEFAULT_SYNCHRONY_BOUND, SessionSuite, build_cups,
        server::{AccountReader, Config as SessionConfig, Mailbox as SessionMailbox, Server},
        session_suite,
    },
    tag::Binding,
    types::{
        Account, AccountState, Block, BlockCfg, BlockCommitment, CodedBlock, ColumnMessage,
        ConsensusScheme, Executed, MarshalVariant, StoredCodedBlock, ValidatorKey,
    },
};
use commonware_consensus::{
    Heightable as _,
    ancestry::Ancestry,
    marshal::{
        self,
        coding::{Marshaled, MarshaledConfig, shards, types::coding_config_for_participants},
        core::{Actor as MarshalActor, Mailbox as MarshalMailbox},
        resolver::p2p as marshal_resolver,
    },
    simplex::{
        self, Engine, SkipBudget,
        config::{self as simplex_config, ForwardPolicy, SkipPolicy},
        elector::{Config as ElectorConfig, RoundRobin, RoundRobinElector},
    },
    types::{Epoch, FixedEpocher, ViewDelta},
};
use commonware_cryptography::{
    Committable as _, Digested, Digestible, Sha256, Signer as _,
    certificate::ConstantProvider,
    ml_dsa::{MlDsa65, PrivateKey as MlDsaPrivateKey},
};
use commonware_glue::{
    executor::{self, Execute, Executor, Halt, StoreConfig, Update},
    stateful::{db::SyncEngineConfig, ordered},
};
use commonware_p2p::{
    Address, Blocker, Provider, Receiver as P2pReceiver, Sender as P2pSender,
    authenticated::{self, lookup},
};
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_runtime::{Handle, Network, Quota, Resolver, Spawner, buffer::paged::CacheRef};
use commonware_storage::{Context as StorageContext, archive::prunable, translator::TwoCap};
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZU64, NZUsize, NonZeroDuration, Participant,
    acknowledgement::Exact,
    channel::ring,
    ordered::{BiMap, Map, Set},
};
use rand_core::CryptoRng;
use std::{
    future::Future,
    net::SocketAddr,
    num::{NonZeroU64, NonZeroUsize},
    sync::Arc,
    time::Duration,
};
use thiserror::Error;

/// Recommended per-thread stack size (8 MiB) when running a validator in debug builds.
///
/// ML-DSA-65 public keys (1,952 bytes) embedded in Simplex consensus contexts produce unoptimized
/// async state machines that exceed Rust's default 2 MiB thread stack in debug builds. The stack
/// usage is a fixed function of the by-value key and signature types and is not input dependent.
/// Configure worker threads (for example via
/// `commonware_runtime::tokio::Config::with_thread_stack_size` or test helper threads) with at
/// least this stack size.
pub const RECOMMENDED_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Default per-account submission pool cap: one full account nonce window (`base..=base + 64`).
///
/// A validator never needs to hold more than one window of pending submissions for an account.
pub const DEFAULT_POOL_MAX_PER_ACCOUNT: usize = (AccountState::NONCE_WINDOW + 1) as usize;

/// Returns the Simplex leader elector configuration shared by validators and session clients.
pub fn committee_elector_config() -> RoundRobin<Sha256> {
    RoundRobin::<Sha256>::default()
}

/// Builds the scheduled round-robin leader elector for `participants`.
pub fn committee_elector(participants: &Set<ValidatorKey>) -> RoundRobinElector<ConsensusScheme> {
    <RoundRobin<Sha256> as ElectorConfig<ConsensusScheme>>::build(
        committee_elector_config(),
        participants,
    )
}

/// Computes the shared p2p maximum message size covering Simplex, marshal, and column channels.
pub fn max_p2p_message_size(participants: u32, max_transactions: usize, tag_bits: u32) -> u32 {
    let block_cfg = BlockCfg {
        participants: participants as usize,
        max_transactions: Report::clamp_entries(max_transactions),
    };
    commonware_p2p::max_message_size([
        simplex::max_payload_size::<ConsensusScheme, BlockCommitment>(participants),
        marshal::max_payload_size::<MarshalVariant, ConsensusScheme>(participants, &block_cfg),
        ColumnMessage::max_encode_size(tag_bits, max_transactions),
    ])
}

/// Six p2p channel pairs consumed by a running validator.
pub struct Channels<S, R> {
    /// Simplex pending votes.
    pub pending: (S, R),
    /// Simplex recovered certificates.
    pub recovered: (S, R),
    /// Simplex certificate resolver.
    pub resolver: (S, R),
    /// Marshal backfill resolver.
    pub marshal_resolver: (S, R),
    /// Marshal block broadcast.
    pub marshal_broadcast: (S, R),
    /// Per-validator MAC tag columns.
    pub columns: (S, R),
}

/// Configuration for a single validator node.
///
/// Chain-defining and storage-layout parameters (`participants`, `genesis_balances`,
/// `max_transactions`, `binding`, `tag_bits`, `key_epoch_length`, `qmdb_items_per_blob`,
/// `archive_items_per_section`, and whether `store` is `Some` or `None`) are fixed at genesis
/// and must not be changed across restarts on existing storage. Startup asserts that any
/// non-genesis executed tip matches whether `store` is configured.
#[derive(Clone)]
pub struct Config<St: Store = ExowareStore> {
    /// Validator ML-DSA-65 private key (signs consensus votes, p2p and session handshakes, and
    /// published records).
    pub signer: MlDsaPrivateKey<MlDsa65>,
    /// Ordered committee public keys.
    pub participants: Set<ValidatorKey>,
    /// Storage partition prefix for this validator.
    pub partition_prefix: String,
    /// Socket address to bind for user sessions.
    pub session_addr: SocketAddr,
    /// MAC tag binding mode.
    pub binding: Binding,
    /// MAC tag length in bits (`1..=256`).
    pub tag_bits: u32,
    /// Maximum transactions per block (clamped to [`Report::MAX_ENTRIES`]).
    pub max_transactions: usize,
    /// Heights per key epoch (`FixedEpocher` over heights).
    pub key_epoch_length: NonZeroU64,
    /// Initial genesis balances seeded into an empty database.
    pub genesis_balances: Vec<(Account, u64)>,
    /// Local submission pool cap per account.
    pub pool_max_per_account: usize,
    /// Local submission pool global cap (defaults to `max(256, 4 * max_transactions)`).
    pub pool_max_total: usize,
    /// Acknowledgement window shared by marshal and the executor.
    pub max_pending_acks: NonZeroUsize,
    /// Simplex leader timeout.
    pub leader_timeout: Duration,
    /// Simplex certification timeout.
    pub certification_timeout: Duration,
    /// Simplex timeout retry interval.
    pub timeout_retry: Duration,
    /// Fetch timeout for Simplex and marshal resolvers.
    pub fetch_timeout: NonZeroDuration,
    /// Fetch retry delay for Simplex and marshal resolvers.
    pub fetch_retry_delay: Duration,
    /// Shared page cache for storage partitions.
    pub page_cache: CacheRef,
    /// Write buffer size for journals and QMDB.
    pub write_buffer: NonZeroUsize,
    /// Replay buffer size for journals and QMDB.
    pub replay_buffer: NonZeroUsize,
    /// Account operations stored per QMDB log blob file.
    ///
    /// Larger blobs reduce file descriptor count and open overhead at scale in exchange for
    /// coarser log-file granularity.
    pub qmdb_items_per_blob: NonZeroU64,
    /// Entries stored per section in marshal, finalization, block, and executor archives.
    ///
    /// Larger sections reduce archive file count at high view rates in exchange for coarser
    /// pruning granularity.
    pub archive_items_per_section: NonZeroU64,
    /// Per-peer, per-channel p2p message rate quota (also bounds channel mailbox capacity).
    pub p2p_message_rate: Quota,
    /// Optional Rayon thread count for parallel coding, hashing, column transposes, tag checks,
    /// signature verification, and settlement (`None` uses [`Sequential`]).
    pub parallel_threads: Option<NonZeroUsize>,
    /// Optional store for publishing signed executed block records.
    ///
    /// When `Some`, archived [`Executed`] blocks retain `settled` and `pending` transfer lists for
    /// [`Publisher`]. When `None`, archived [`Executed`] blocks omit both transfer lists and the
    /// next height reads the parent's pending transfers from memory or marshal's archive. The
    /// stored form of a data directory never changes and is checked at startup against any
    /// non-genesis executed tip.
    pub store: Option<St>,
}

impl Config<ExowareStore> {
    /// Creates a validator configuration with standard timeouts and storage buffer sizes.
    #[allow(clippy::too_many_arguments)]
    pub fn default_with(
        signer: MlDsaPrivateKey<MlDsa65>,
        participants: Set<ValidatorKey>,
        partition_prefix: String,
        session_addr: SocketAddr,
        binding: Binding,
        tag_bits: u32,
        max_transactions: usize,
        key_epoch_length: NonZeroU64,
        genesis_balances: Vec<(Account, u64)>,
    ) -> Self {
        let max_transactions = Report::clamp_entries(max_transactions);
        // Hold four full blocks (two unexecuted ancestors, one proposal, one block of admission
        // headroom), floored at 256 for small block caps.
        let pool_max_total = max_transactions.saturating_mul(4).max(256);
        Self {
            signer,
            participants,
            partition_prefix,
            session_addr,
            binding,
            tag_bits,
            max_transactions,
            key_epoch_length,
            genesis_balances,
            pool_max_per_account: DEFAULT_POOL_MAX_PER_ACCOUNT,
            pool_max_total,
            max_pending_acks: NZUsize!(DEFAULT_MAX_PENDING_ACKS),
            leader_timeout: Duration::from_secs(2),
            certification_timeout: Duration::from_secs(3),
            timeout_retry: Duration::from_secs(10),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            page_cache: CacheRef::new(NZU16!(1024), NZUsize!(32)),
            write_buffer: NZUsize!(4096),
            replay_buffer: NZUsize!(4096),
            qmdb_items_per_blob: NZU64!(4096),
            archive_items_per_section: NZU64!(256),
            p2p_message_rate: P2P_MESSAGE_RATE,
            parallel_threads: None,
            store: None,
        }
    }
}

impl<St: Store> Config<St> {
    /// Attaches or replaces the optional executed block store.
    pub fn with_store<T: Store>(self, store: Option<T>) -> Config<T> {
        Config {
            signer: self.signer,
            participants: self.participants,
            partition_prefix: self.partition_prefix,
            session_addr: self.session_addr,
            binding: self.binding,
            tag_bits: self.tag_bits,
            max_transactions: self.max_transactions,
            key_epoch_length: self.key_epoch_length,
            genesis_balances: self.genesis_balances,
            pool_max_per_account: self.pool_max_per_account,
            pool_max_total: self.pool_max_total,
            max_pending_acks: self.max_pending_acks,
            leader_timeout: self.leader_timeout,
            certification_timeout: self.certification_timeout,
            timeout_retry: self.timeout_retry,
            fetch_timeout: self.fetch_timeout,
            fetch_retry_delay: self.fetch_retry_delay,
            page_cache: self.page_cache,
            write_buffer: self.write_buffer,
            replay_buffer: self.replay_buffer,
            qmdb_items_per_blob: self.qmdb_items_per_blob,
            archive_items_per_section: self.archive_items_per_section,
            p2p_message_rate: self.p2p_message_rate,
            parallel_threads: self.parallel_threads,
            store,
        }
    }
}

/// Running validator handles exposed to callers and tests.
pub struct Validator<E: StorageContext> {
    /// Local bound session server address.
    pub session_addr: SocketAddr,
    /// Executed chain mailbox for reading archived [`Executed`] blocks.
    pub chain: executor::Mailbox<Executed>,
    /// Shared account QMDB reader for applied account balances and nonces.
    pub databases: Arc<dyn AccountReader>,
    /// Durable MAC tag checker mailbox.
    pub checker: CheckerMailbox,
    /// Local validator submission pool.
    pub pool: SharedPool,
    /// Session server handle for pushing notices or checking session counts.
    pub sessions: SessionMailbox,
    /// Marshal mailbox for reading archived consensus blocks in tests.
    #[cfg(test)]
    pub(crate) marshal: MarshalMailbox<ConsensusScheme, MarshalVariant>,
    session_handle: Handle<()>,
    handles: Vec<Handle<()>>,
    executor_handle: Handle<Result<(), Halt>>,
    _marker: std::marker::PhantomData<fn() -> E>,
}

impl<E: StorageContext> Validator<E> {
    /// Stops the session listener, drains active sessions, and aborts and awaits the executor
    /// before aborting marshal and the remaining validator tasks.
    pub async fn stop(self) {
        self.session_handle.abort();
        let _ = self.session_handle.await;
        self.sessions.shutdown().await;
        self.executor_handle.abort();
        let _ = self.executor_handle.await;
        for handle in &self.handles {
            handle.abort();
        }
        for handle in self.handles {
            let _ = handle.await;
        }
    }

    /// Waits until the executor finishes or exits abnormally, then shuts down sessions and
    /// all remaining tasks.
    pub async fn wait(self) -> Result<(), WaitError> {
        let Self {
            sessions,
            session_handle,
            handles,
            executor_handle,
            ..
        } = self;
        let res = match executor_handle.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(halt)) => Err(WaitError::Halted(halt)),
            Err(err) => Err(WaitError::Task(err)),
        };
        session_handle.abort();
        let _ = session_handle.await;
        sessions.shutdown().await;
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            let _ = handle.await;
        }
        res
    }
}

/// Error returned by [`Validator::wait`] when the executor halts or exits abnormally.
#[derive(Debug, Error)]
pub enum WaitError {
    /// Executor halted due to a fatal invariant violation or shutdown halt.
    #[error("executor halted: {0:?}")]
    Halted(Halt),
    /// Executor task panicked or was aborted.
    #[error("executor task exited abnormally: {0}")]
    Task(#[from] commonware_runtime::Error),
}

const VOTE_CHANNEL: u64 = 0;
const CERTIFICATE_CHANNEL: u64 = 1;
const RESOLVER_CHANNEL: u64 = 2;
const BACKFILL_CHANNEL: u64 = 3;
const BROADCAST_CHANNEL: u64 = 4;
const COLUMN_CHANNEL: u64 = 5;

/// Default per-peer, per-channel message rate quota for authenticated lookup p2p.
///
/// Lookup p2p sizes each registered channel's inbound capacity from its peer budget and rate
/// burst. Keeping the rate bounded keeps large committees within practical RAM, and sharing
/// this rate across `COLUMN_CHANNEL` ensures column traffic never throttles a peer connection
/// ahead of votes.
const P2P_MESSAGE_RATE: Quota = Quota::per_second(NZU32!(256));

/// Default acknowledgement window shared by marshal and the block executor.
pub(crate) const DEFAULT_MAX_PENDING_ACKS: usize = 8;

/// Wraps an [`Execute`] implementation so [`Executor::init`] verifies that any resumed
/// non-genesis executed tip matches the configured store mode and seeds the submission pool's
/// processed height before sessions accept submissions.
#[derive(Clone)]
struct PoolResumingExecute<X> {
    inner: X,
    pool: SharedPool,
    expect_transfers: bool,
}

impl<E, X> Execute<E> for PoolResumingExecute<X>
where
    E: StorageContext + CryptoRng + Spawner,
    X: Execute<E, Input = Block, Block = Executed>,
{
    type Input = Block;
    type Block = Executed;

    fn genesis(&mut self) -> impl Future<Output = Self::Block> + Send {
        self.inner.genesis()
    }

    fn resume(&mut self, tip: Digested<Self::Block>) {
        if !tip.height().is_zero() {
            let has_transfers = tip.inner().transfers.is_some();
            assert_eq!(
                has_transfers,
                self.expect_transfers,
                "store presence changed on existing storage at height {}: archived executed blocks {}, but config.store is {}",
                tip.height(),
                if has_transfers {
                    "retain transfer lists"
                } else {
                    "omit transfer lists"
                },
                if self.expect_transfers {
                    "Some"
                } else {
                    "None"
                },
            );
        }
        self.pool.on_executed(tip.height(), std::iter::empty());
        self.inner.resume(tip);
    }

    fn certified(&mut self, block: Digested<Self::Block>) {
        self.inner.certified(block);
    }

    fn sync(
        &mut self,
        target: Digested<Self::Block>,
        updates: ring::Receiver<Update<Self::Block>>,
    ) -> impl Future<Output = Digested<Self::Block>> + Send {
        self.inner.sync(target, updates)
    }

    fn execute(
        self,
        context: (E, executor::Context<<Self::Input as Digestible>::Digest>),
        ancestry: impl Ancestry<Self::Block>,
        input: Digested<Self::Input>,
    ) -> impl Future<Output = Digested<Self::Block>> + Send {
        self.inner.execute(context, ancestry, input)
    }
}

/// Post-quantum p2p stream upgrader: SAKE V1 (ML-KEM-768 + ML-DSA-65) over CUPS V1
/// (ChaCha20-Poly1305).
pub type P2pUpgrader = CupsUpgrader;

/// Builds the post-quantum p2p upgrader for `signer`.
pub fn p2p_upgrader(signer: MlDsaPrivateKey<MlDsa65>) -> P2pUpgrader {
    build_cups(signer, DEFAULT_SYNCHRONY_BOUND, DEFAULT_MAX_HANDSHAKE_AGE)
}

/// Builds the authenticated lookup p2p configuration for a fixed genesis committee.
///
/// The committee never rotates (peer set 0 only), so retaining a single peer set keeps channel
/// and router mailbox reservations proportional to `n` rather than `4 * n`.
fn build_p2p_config<St: Store>(config: &NetworkConfig<St>) -> lookup::Config<P2pUpgrader> {
    let me = config.validator.signer.public_key();
    let participants =
        u32::try_from(config.validator.participants.len()).expect("committee size must fit in u32");
    let max_msg = max_p2p_message_size(
        participants,
        config.validator.max_transactions,
        config.validator.tag_bits,
    );
    let peer_names: Vec<ValidatorKey> = config.validator.participants.iter().cloned().collect();
    let mut p2p_cfg = lookup::Config::local(
        p2p_upgrader(config.validator.signer.clone()),
        P2P_NAMESPACE,
        config.p2p_listen,
        authenticated::peer_set_limit(&peer_names, &me),
        max_msg,
        NZUsize!(128),
    );
    p2p_cfg.tracked_peer_sets = NZUsize!(1);
    p2p_cfg
}

type LookupChannels<E> = Channels<lookup::Sender<ValidatorKey, E>, lookup::Receiver<ValidatorKey>>;

/// Registers all validator p2p channels with their configured quotas.
///
/// Shared by [`start_network`] and channel-capacity tests so any new channel or quota change
/// is covered automatically.
fn register_p2p_channels<E, St>(
    p2p: &mut lookup::Network<E, P2pUpgrader>,
    config: &Config<St>,
) -> LookupChannels<E>
where
    E: StorageContext + Network + Resolver + Spawner + CryptoRng,
    St: Store,
{
    let rate = config.p2p_message_rate;
    Channels {
        pending: p2p.register(VOTE_CHANNEL, rate),
        recovered: p2p.register(CERTIFICATE_CHANNEL, rate),
        resolver: p2p.register(RESOLVER_CHANNEL, rate),
        marshal_resolver: p2p.register(BACKFILL_CHANNEL, rate),
        marshal_broadcast: p2p.register(BROADCAST_CHANNEL, rate),
        columns: p2p.register(COLUMN_CHANNEL, rate),
    }
}

/// Configuration for starting one validator over real authenticated lookup p2p networking.
#[derive(Clone)]
pub struct NetworkConfig<St: Store = ExowareStore> {
    /// Core validator configuration.
    pub validator: Config<St>,
    /// Socket address to bind for validator-to-validator p2p connections.
    pub p2p_listen: SocketAddr,
    /// Dial address of every validator in the committee, keyed by its ML-DSA-65 public key.
    pub peers: Map<ValidatorKey, SocketAddr>,
}

/// Starts a complete validator backed by real authenticated lookup p2p networking (SAKE V1 +
/// ML-KEM-768 + ML-DSA-65 keyed suites + CUPS V1 ChaCha20-Poly1305 under [`P2P_NAMESPACE`]).
#[commonware_macros::boxed]
pub async fn start_network<E, St>(
    context: E,
    config: NetworkConfig<St>,
) -> Result<Validator<E>, commonware_runtime::Error>
where
    E: StorageContext + Network + Resolver + Spawner + CryptoRng,
    St: Store,
{
    let p2p_cfg = build_p2p_config(&config);
    let (mut p2p, mut oracle) = lookup::Network::new(context.child("p2p"), p2p_cfg);
    let channels = register_p2p_channels(&mut p2p, &config.validator);
    let peer_set: Map<ValidatorKey, (Address, SessionSuite)> = Map::try_from(
        config
            .peers
            .iter_pairs()
            .map(|(k, &addr)| (k.clone(), (Address::Symmetric(addr), session_suite())))
            .collect::<Vec<_>>(),
    )
    .expect("peer map keys are unique");
    let _ = oracle.track_suites(0, peer_set);
    let p2p_h = p2p.start();

    match start(context, config.validator, oracle.clone(), oracle, channels).await {
        Ok(mut validator) => {
            validator.handles.push(p2p_h);
            Ok(validator)
        }
        Err(err) => {
            p2p_h.abort();
            let _ = p2p_h.await;
            Err(err)
        }
    }
}

fn archive_cfg<C>(
    prefix: &str,
    name: &str,
    page_cache: CacheRef,
    items_per_section: NonZeroU64,
    write_buffer: NonZeroUsize,
    replay_buffer: NonZeroUsize,
    codec_config: C,
) -> prunable::Config<TwoCap, C> {
    prunable::Config {
        translator: TwoCap,
        metadata_partition: format!("{prefix}-{name}-meta"),
        key_partition: format!("{prefix}-{name}-key"),
        key_page_cache: page_cache,
        value_partition: format!("{prefix}-{name}-val"),
        compression: None,
        codec_config,
        items_per_section,
        key_write_buffer: write_buffer,
        value_write_buffer: write_buffer,
        replay_buffer,
    }
}

/// Starts a complete validator over the supplied p2p channels.
pub async fn start<E, S, R, P, B, St>(
    context: E,
    config: Config<St>,
    peer_provider: P,
    blocker: B,
    channels: Channels<S, R>,
) -> Result<Validator<E>, commonware_runtime::Error>
where
    E: StorageContext + Network + Spawner + CryptoRng,
    S: P2pSender<PublicKey = ValidatorKey>,
    R: P2pReceiver<PublicKey = ValidatorKey>,
    P: Provider<PublicKey = ValidatorKey>,
    B: Blocker<PublicKey = ValidatorKey>,
    St: Store,
{
    start_with_checker(context, config, peer_provider, blocker, channels, |mb| mb).await
}

/// Starts a validator with a customizable [`TagChecker`] wrapper (used in tests for lying reports).
#[commonware_macros::boxed]
pub(crate) async fn start_with_checker<E, S, R, P, B, C, St>(
    context: E,
    config: Config<St>,
    peer_provider: P,
    blocker: B,
    channels: Channels<S, R>,
    make_checker: impl FnOnce(CheckerMailbox) -> C + Send,
) -> Result<Validator<E>, commonware_runtime::Error>
where
    E: StorageContext + Network + Spawner + CryptoRng,
    S: P2pSender<PublicKey = ValidatorKey>,
    R: P2pReceiver<PublicKey = ValidatorKey>,
    P: Provider<PublicKey = ValidatorKey>,
    B: Blocker<PublicKey = ValidatorKey>,
    C: TagChecker,
    St: Store,
{
    if let Some(threads) = config.parallel_threads {
        let strategy =
            Rayon::new(ThreadPoolBuilder::new(threads)).expect("rayon thread pool must initialize");
        start_with_checker_and_strategy(
            context,
            config,
            peer_provider,
            blocker,
            channels,
            make_checker,
            strategy,
        )
        .await
    } else {
        start_with_checker_and_strategy(
            context,
            config,
            peer_provider,
            blocker,
            channels,
            make_checker,
            Sequential,
        )
        .await
    }
}

#[commonware_macros::boxed]
#[allow(clippy::too_many_arguments)]
async fn start_with_checker_and_strategy<E, S, R, P, B, C, St, Par>(
    mut context: E,
    config: Config<St>,
    peer_provider: P,
    blocker: B,
    channels: Channels<S, R>,
    make_checker: impl FnOnce(CheckerMailbox) -> C + Send,
    strategy: Par,
) -> Result<Validator<E>, commonware_runtime::Error>
where
    E: StorageContext + Network + Spawner + CryptoRng,
    S: P2pSender<PublicKey = ValidatorKey>,
    R: P2pReceiver<PublicKey = ValidatorKey>,
    P: Provider<PublicKey = ValidatorKey>,
    B: Blocker<PublicKey = ValidatorKey>,
    C: TagChecker,
    St: Store,
    Par: Strategy,
{
    let me = config.signer.public_key();
    let pos = config
        .participants
        .position(&me)
        .expect("validator public key must be in participants");
    let my_index = Participant::new(u32::try_from(pos).expect("participant index fits u32"));
    let n = config.participants.len();
    let max_transactions = Report::clamp_entries(config.max_transactions);
    let prefix = &config.partition_prefix;
    let key_epocher = FixedEpocher::new(config.key_epoch_length);
    let db_config = account_db_config_with_strategy(
        prefix,
        context.next_u64(),
        config.page_cache.clone(),
        config.write_buffer,
        config.replay_buffer,
        config.qmdb_items_per_blob,
        strategy.clone(),
    );

    // 1. Seed genesis accounts on an empty database before ordered::Stateful opens it.
    let genesis_target = seed_genesis(
        context.child("genesis"),
        db_config.clone(),
        &config.genesis_balances,
    )
    .await;

    // 2. Open and start the durable Checker so sessions and verify can query it.
    let (checker_actor, checker_mb) = Checker::init_with_strategy(
        context.child("checker"),
        CheckerConfig {
            partition_prefix: format!("{prefix}-chk"),
            binding: config.binding,
            tag_bits: config.tag_bits,
            page_cache: config.page_cache.clone(),
            write_buffer: config.write_buffer,
            replay_buffer: config.replay_buffer,
            mailbox_size: NZUsize!(128),
        },
        strategy.clone(),
    )
    .await;
    let checker_h = checker_actor.start();
    let tag_checker = make_checker(checker_mb.clone());

    // 3. Create the local pool, bind the session server, and set up the optional publisher wake.
    let pool = SharedPool::new(config.pool_max_per_account, config.pool_max_total);
    let session_cfg = SessionConfig::default_with(
        config.session_addr,
        my_index,
        n,
        config.tag_bits,
        config.signer.clone(),
    );
    let (session_server, session_mb) = match Server::init(
        context.child("sessions"),
        session_cfg,
        checker_mb.clone(),
        pool.clone(),
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            checker_h.abort();
            let _ = checker_h.await;
            return Err(err);
        }
    };
    let session_addr = session_mb.local_addr();
    let (publisher_wake, publisher_setup) = match config.store {
        Some(store) => {
            let (wake_tx, wake_rx) = wake_channel();
            (Some(wake_tx), Some((store, wake_rx, config.signer.clone())))
        }
        None => (None, None),
    };

    // 4. Initialize shards engine, marshal, and column receiver before Ledger so compact mode
    // receives the marshal mailbox directly.
    let block_cfg = BlockCfg {
        participants: n,
        max_transactions,
    };
    let coding_config =
        coding_config_for_participants(u16::try_from(n).expect("committee size must fit in u16"));
    let reports = Reports::default();
    let participant_map: BiMap<ValidatorKey, ValidatorKey> = config
        .participants
        .iter()
        .map(|pk| (pk.clone(), pk.clone()))
        .collect::<Vec<_>>()
        .try_into()
        .expect("unique committee keys");
    let scheme = Scheme::signer(CONSENSUS_NAMESPACE, participant_map, config.signer, reports)
        .expect("validator is a committee participant");
    let scheme_provider = ConstantProvider::new(scheme.clone());

    let (col_tx, col_rx) = channels.columns;
    let (col_actor, columns) = ColumnReceiver::new(
        context.child("columns"),
        col_rx,
        blocker.clone(),
        config.participants.clone(),
        config.tag_bits,
        max_transactions,
    );
    let col_sender = NetworkSender::new(col_tx);

    let resolver = marshal_resolver::init(
        context.child("marshal_resolver"),
        marshal_resolver::Config {
            public_key: me.clone(),
            peer_provider: peer_provider.clone(),
            blocker: blocker.clone(),
            mailbox_size: NZUsize!(128),
            fetch_timeout: config.fetch_timeout,
            fetch_retry_delay: config.fetch_retry_delay,
            priority_requests: false,
            priority_responses: false,
        },
        channels.marshal_resolver,
    );
    let (broadcast_engine, buffer) = shards::Engine::new(
        context.child("shards"),
        shards::Config {
            scheme_provider: scheme_provider.clone(),
            blocker: blocker.clone(),
            block_codec_config: block_cfg,
            strategy: strategy.clone(),
            mailbox_size: NZUsize!(128),
            peer_buffer_size: NZUsize!(16),
            records: NZUsize!(16),
            peer_provider,
        },
    );
    let finalizations = prunable::Archive::init(
        context.child("finalizations"),
        archive_cfg(
            prefix,
            "fin",
            config.page_cache.clone(),
            config.archive_items_per_section,
            config.write_buffer,
            config.replay_buffer,
            n,
        ),
    )
    .await
    .expect("finalizations archive must open");
    let finalized_blocks = prunable::Archive::<_, _, _, StoredCodedBlock>::init(
        context.child("blocks"),
        archive_cfg(
            prefix,
            "blk",
            config.page_cache.clone(),
            config.archive_items_per_section,
            config.write_buffer,
            config.replay_buffer,
            block_cfg,
        ),
    )
    .await
    .expect("finalized blocks archive must open");
    let consensus_epocher = FixedEpocher::new(NZU64!(u64::MAX));
    let genesis_digested = Digested::compute(Block::genesis(coding_config), &strategy).await;
    let genesis_block =
        Arc::new(CodedBlock::encode(genesis_digested, coding_config, &strategy).await);
    let (marshal_actor, marshal, _) = MarshalActor::init(
        context.child("marshal"),
        finalizations,
        finalized_blocks,
        marshal::Config {
            provider: scheme_provider.clone(),
            epocher: consensus_epocher.clone(),
            start: marshal::Start::Genesis(genesis_block.clone()),
            partition_prefix: format!("{prefix}-marshal"),
            mailbox_size: NZUsize!(128),
            view_retention: ViewDelta::new(10),
            prunable_items_per_section: config.archive_items_per_section,
            page_cache: config.page_cache.clone(),
            replay_buffer: config.replay_buffer,
            key_write_buffer: config.write_buffer,
            value_write_buffer: config.write_buffer,
            block_codec_config: block_cfg,
            max_repair: NZUsize!(10),
            max_pending_acks: config.max_pending_acks,
            strategy: strategy.clone(),
        },
    )
    .await;

    // 5. Initialize Ledger, ordered::Stateful, Executor (Start::Genesis, no checkpoints, no
    // pruning), Application, Marshaled, Gated, and Simplex.
    let expect_transfers = publisher_wake.is_some();
    let ledger = match publisher_wake {
        Some(wake) => Ledger::new_with_strategy(
            config.participants.clone(),
            genesis_target,
            my_index,
            key_epocher.clone(),
            pool.clone(),
            checker_mb.clone(),
            session_mb.clone(),
            Some(wake),
            strategy.clone(),
        ),
        None => Ledger::compact_with_strategy(
            config.participants.clone(),
            genesis_target,
            my_index,
            key_epocher.clone(),
            pool.clone(),
            checker_mb.clone(),
            session_mb.clone(),
            marshal.clone(),
            config.max_pending_acks,
            strategy.clone(),
        ),
    };
    let (stateful_actor, stateful_mb) = ordered::Stateful::init(
        context.child("stateful"),
        ordered::Config {
            application: ledger,
            db_config,
            resolvers: NoopResolver::<E, Par>::default(),
            sync_config: SyncEngineConfig {
                fetch_batch_size: NZU64!(16),
                apply_batch_size: NZU64!(64),
                max_outstanding_requests: NZUsize!(4),
            },
            mailbox_size: NZUsize!(128),
            prune_config: None,
            strategy: strategy.clone(),
        },
    );
    type MarshalMb = MarshalMailbox<ConsensusScheme, MarshalVariant>;
    let (executor_actor, executor_inbox, chain) =
        Executor::<_, _, MarshalMb, _, TwoCap, Exact, Par>::init(
            context.child("executor"),
            executor::Config {
                execute: PoolResumingExecute {
                    inner: stateful_mb.clone(),
                    pool: pool.clone(),
                    expect_transfers,
                },
                consumer: stateful_mb.clone(),
                ack_window: config.max_pending_acks,
                epoch: Epoch::zero(),
                start: executor::Start::Genesis,
                store: StoreConfig {
                    partition_prefix: format!("{prefix}-exec"),
                    translator: TwoCap,
                    page_cache: config.page_cache.clone(),
                    items_per_section: config.archive_items_per_section,
                    write_buffer: config.write_buffer,
                    replay_buffer: config.replay_buffer,
                    codec_config: max_transactions,
                },
                mailbox_size: NZUsize!(128),
                strategy: strategy.clone(),
            },
        )
        .await;

    let notarizations = NotarizationCache::new();
    let built = BuiltColumns::new();
    let leader_reports = LeaderReports::new();
    let block_digests = BlockDigests::new();
    let app = Application::new(AppConfig {
        me: me.clone(),
        participants: config.participants.clone(),
        scheme: scheme.clone(),
        engine_epoch: Epoch::zero(),
        key_epocher,
        max_transactions,
        tag_bits: config.tag_bits,
        pool: pool.clone(),
        checker: tag_checker.clone(),
        notarizations: notarizations.clone(),
        built: built.clone(),
        leader_reports: leader_reports.clone(),
        block_digests: block_digests.clone(),
    })
    .with_early_column_sender(col_sender.clone())
    .with_strategy(strategy.clone());
    let marshaled = Marshaled::new(
        context.child("marshaled"),
        MarshaledConfig {
            application: app,
            marshal: marshal.clone(),
            shards: buffer.clone(),
            scheme_provider,
            strategy: strategy.clone(),
            epocher: consensus_epocher,
        },
    );
    let vote_gate = MacVoteGate::new(
        context.child("vote_gate"),
        VoteGateConfig {
            participants: config.participants,
            scheme: scheme.clone(),
            engine_epoch: Epoch::zero(),
            max_transactions,
            tag_bits: config.tag_bits,
            marshal: marshal.clone(),
            columns: columns.clone(),
            checker: tag_checker,
            leader_reports,
            block_digests,
        },
    )
    .with_strategy(strategy.clone());
    let gated = Gated::new(
        marshaled,
        me,
        my_index,
        built,
        notarizations,
        col_sender,
        vote_gate,
    )
    .with_sessions(session_mb.clone());
    let engine = Engine::new(
        context.child("simplex"),
        simplex_config::Config {
            scheme,
            elector: committee_elector_config(),
            blocker,
            automaton: gated.clone(),
            relay: gated.clone(),
            reporter: gated,
            strategy,
            partition: format!("{prefix}-simplex"),
            mailbox_size: NZUsize!(128),
            epoch: Epoch::zero(),
            floor: simplex_config::Floor::Genesis(genesis_block.commitment()),
            leader_timeout: config.leader_timeout,
            certification_timeout: config.certification_timeout,
            timeout_retry: config.timeout_retry,
            fetch_timeout: config.fetch_timeout,
            fetch_retry_delay: config.fetch_retry_delay,
            view_retention: ViewDelta::new(5),
            // Enable inactive-leader skipping (timeout must exceed certification_timeout and
            // timeout_retry) and SilentVoters forwarding. On Plan::Forward the coded marshal sends
            // nothing while Gated resends columns for blocks this validator proposed. Validators
            // missing shards reconstruct from relayed shards or fetch blocks during certification.
            skip: SkipPolicy::Enabled {
                timeout: config.certification_timeout.max(config.timeout_retry)
                    + Duration::from_secs(1),
                budget: SkipBudget::Participants,
            },
            replay_buffer: config.replay_buffer,
            write_buffer: config.write_buffer,
            page_cache: config.page_cache,
            forward: ForwardPolicy::SilentVoters,
            track_historical_votes: false,
        },
    );

    // 6. Start all actors: sessions, columns, broadcast, marshal, Simplex, executor, stateful,
    // and the optional executed block publisher.
    let session_h = session_server.start();
    let col_h = col_actor.start();
    let broadcast_h = broadcast_engine.start(channels.marshal_broadcast);
    let marshal_h = marshal_actor.start(executor_inbox, buffer, resolver);
    let engine_h = engine.start(channels.pending, channels.recovered, channels.resolver);
    #[cfg(test)]
    let marshal_for_tests = marshal.clone();
    let executor_handle = executor_actor.start(marshal);
    let stateful_h = stateful_actor.start(chain.clone());

    let databases = stateful_mb
        .subscribe_databases()
        .await
        .expect("stateful actor must open databases");
    let databases: Arc<dyn AccountReader> = Arc::new(databases);
    session_mb.set_account_reader(Arc::clone(&databases));

    let mut handles = vec![
        engine_h,
        marshal_h,
        broadcast_h,
        col_h,
        stateful_h,
        checker_h,
    ];
    if let Some((store, wake_rx, publisher_signer)) = publisher_setup {
        let publisher = Publisher::new(
            context.child("publisher"),
            store,
            chain.clone(),
            my_index,
            publisher_signer,
            max_transactions,
            wake_rx,
        );
        handles.push(publisher.start());
    }

    Ok(Validator {
        session_addr,
        chain,
        databases,
        checker: checker_mb,
        pool,
        sessions: session_mb,
        #[cfg(test)]
        marshal: marshal_for_tests,
        session_handle: session_h,
        handles,
        executor_handle,
        _marker: std::marker::PhantomData,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tag;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{IoBuf, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::test_rng;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn p2p_registered_channel_capacity_at_50_validators_is_bounded() {
        let mut rng = test_rng();
        let n = 50usize;
        let signers: Vec<MlDsaPrivateKey<MlDsa65>> =
            (0..n).map(|_| MlDsaPrivateKey::random(&mut rng)).collect();
        let participants: Set<ValidatorKey> = signers
            .iter()
            .map(|s| s.public_key())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let peers: Map<ValidatorKey, SocketAddr> = participants
            .iter()
            .enumerate()
            .map(|(i, k)| {
                (
                    k.clone(),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000 + i as u16),
                )
            })
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let val_cfg = Config::default_with(
            signers[0].clone(),
            participants,
            "val0".to_string(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000),
            Binding::None,
            tag::tag_bits(n as u32, 128, 32, Binding::None).unwrap(),
            64,
            NZU64!(100),
            Vec::new(),
        );
        let net_cfg = NetworkConfig {
            validator: val_cfg,
            p2p_listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3000),
            peers,
        };
        let p2p_cfg = build_p2p_config(&net_cfg);
        assert_eq!(p2p_cfg.tracked_peer_sets, NZUsize!(1));
        let val_cfg = net_cfg.validator;

        deterministic::Runner::seeded(0).start(move |context| async move {
            let (mut p2p, _oracle) = lookup::Network::new(context.child("p2p"), p2p_cfg);
            let Channels {
                pending: (_, r0),
                recovered: (_, r1),
                resolver: (_, r2),
                marshal_resolver: (_, r3),
                marshal_broadcast: (_, r4),
                columns: (_, r5),
            } = register_p2p_channels(&mut p2p, &val_cfg);
            let total_inbound_slots: usize = [r0, r1, r2, r3, r4, r5]
                .into_iter()
                .map(|rx| rx.capacity().get())
                .sum();
            assert!(total_inbound_slots > 0);
            let inbound_bytes = total_inbound_slots * size_of::<(ValidatorKey, IoBuf)>();
            const MAX_INBOUND_BYTES: usize = 256 * 1024 * 1024;
            assert!(
                inbound_bytes < MAX_INBOUND_BYTES,
                "p2p inbound channel reservation for n={n} ({inbound_bytes} bytes, {total_inbound_slots} slots) exceeds 256 MiB cap"
            );
        });
    }

    #[test]
    fn p2p_and_block_size_bounds_at_n50_cap() {
        use crate::{
            application::BUILT_CACHE_CAPACITY,
            column::{
                RETAINED_COLUMNS_PER_SENDER, RETAINED_EARLY_PER_SENDER,
                RETAINED_PENDING_FINAL_PER_SENDER,
            },
            tag::{LOG2_TRANSACTIONS, SECURITY_BITS, Tags},
            types::{
                Account, Column, ColumnFinal, ColumnMessage, EarlyColumn, EarlyId, Submission,
                Transaction,
            },
        };
        use commonware_codec::{FixedSize as _, MaxEncodeSize as _};
        use commonware_consensus::{
            BoundedBlock as _, marshal::coding::types::coding_config_for_participants,
            simplex::types::Notarization,
        };
        use commonware_cryptography::sha256::Digest as Sha256Digest;

        let n = 50usize;
        let cap = Report::MAX_ENTRIES;
        let tb_proposer = tag::tag_bits(
            n as u32,
            SECURITY_BITS,
            LOG2_TRANSACTIONS,
            Binding::Proposer,
        )
        .unwrap();
        let tb_none =
            tag::tag_bits(n as u32, SECURITY_BITS, LOG2_TRANSACTIONS, Binding::None).unwrap();
        let report_max = Report::MAX_ENCODE_SIZE;
        let notarization_max =
            Notarization::<ConsensusScheme, BlockCommitment>::max_encode_size(n as u32);
        let block_cfg = BlockCfg {
            participants: n,
            max_transactions: cap,
        };
        let block_max = Block::max_encode_size(&block_cfg);
        let max_msg_proposer = max_p2p_message_size(n as u32, cap, tb_proposer) as usize;
        let max_msg_none = max_p2p_message_size(n as u32, cap, tb_none) as usize;
        let tx_payload_max = cap * (Account::SIZE + 67);
        let tx_vec_bytes = cap * size_of::<Transaction>();
        let col_max_23 = Column::max_encode_size(tb_proposer, cap);
        let col_max_25 = Column::max_encode_size(tb_none, cap);
        let col_msg_max_23 = ColumnMessage::max_encode_size(tb_proposer, cap);
        let col_msg_max_25 = ColumnMessage::max_encode_size(tb_none, cap);
        let built_8_23 = BUILT_CACHE_CAPACITY * n * col_msg_max_23;
        let built_8_25 = BUILT_CACHE_CAPACITY * n * col_msg_max_25;
        let col_recv_4_23 = RETAINED_COLUMNS_PER_SENDER * n * col_max_23;
        let col_recv_4_25 = RETAINED_COLUMNS_PER_SENDER * n * col_max_25;
        let col_early_2_23 =
            RETAINED_EARLY_PER_SENDER * n * EarlyColumn::max_encode_size(tb_proposer, cap);
        let col_early_2_25 =
            RETAINED_EARLY_PER_SENDER * n * EarlyColumn::max_encode_size(tb_none, cap);
        let col_pending_1_23 =
            RETAINED_PENDING_FINAL_PER_SENDER * n * ColumnFinal::max_encode_size(tb_proposer, cap);
        let col_pending_1_25 =
            RETAINED_PENDING_FINAL_PER_SENDER * n * ColumnFinal::max_encode_size(tb_none, cap);
        let coding = coding_config_for_participants(n as u16);
        let k = coding.minimum_shards.get() as usize;
        let shard_data_max = block_max.div_ceil(k);
        let per_peer_ring_16 = 16 * shard_data_max;
        let all_peers_ring_49 = (n - 1) * per_peer_ring_16;
        let digests_per_block = cap * Sha256Digest::SIZE;
        let block_digests_16 = 16 * digests_per_block;
        let reports_256 = 256 * report_max;
        let prefix_tags_23 = n * Tags::max_encode_size(tb_proposer, cap);
        let prefix_tags_25 = n * Tags::max_encode_size(tb_none, cap);
        let prefix_early_id = EarlyId::SIZE;
        let prefix_own_25 = tx_vec_bytes
            + digests_per_block
            + tx_payload_max
            + cap * Account::SIZE
            + prefix_tags_25
            + prefix_early_id
            + cap * size_of::<u32>();
        let compact_summaries_8 = DEFAULT_MAX_PENDING_ACKS * 2 * digests_per_block;
        let prefix_own_23 = tx_vec_bytes
            + digests_per_block
            + tx_payload_max
            + cap * Account::SIZE
            + prefix_tags_23
            + prefix_early_id
            + cap * size_of::<u32>();
        let cached_block_max = tx_vec_bytes + block_max;
        let shard_records_16 = 16 * cached_block_max;
        let compact_total = compact_summaries_8 + cached_block_max;
        let sub_bytes_25 = size_of::<Submission>() + ((n as u32 * tb_none) as usize).div_ceil(8);
        let pool_4blocks_payload = 4 * cap * sub_bytes_25;
        let total_bounded_windows = all_peers_ring_49
            + shard_records_16
            + built_8_25
            + col_recv_4_25
            + col_early_2_25
            + col_pending_1_25
            + block_digests_16
            + prefix_own_25
            + compact_total
            + reports_256;

        // Exact sizes at n = 50, cap = 262,144, k = 17, 23-bit (Proposer) and 25-bit (None) tags.
        assert_eq!(cap, 262_144);
        assert_eq!(tb_proposer, 23);
        assert_eq!(tb_none, 25);
        assert_eq!(k, 17);
        // Report: 3-byte varint for ((262_144 << 1) | 1 = 524_289) + 262_144 / 8 = 32,771 B.
        assert_eq!(report_max, 32_771);
        // Notarization: 50 * (32,771 report + 3,309 sig) + proposal and signers framing.
        assert_eq!(notarization_max, 1_804_150);
        // Worst-case transfers: 262,144 * 99 B = 25,952,256 B (24.75 MiB).
        assert_eq!(tx_payload_max, 25_952_256);
        // Compact block: header (2,103 B) + notarization (1,804,150 B) + transfers (25,952,256 B).
        assert_eq!(block_max, 27_758_509);
        // Largest p2p message: marshal backfill (block + 2 notarizations + 18 B framing).
        assert_eq!(max_msg_proposer, 29_562_677);
        assert_eq!(max_msg_none, 29_562_677);
        // In-memory Vec<Transaction>: 262,144 * 88 B = 23,068,672 B (22.00 MiB).
        assert_eq!(tx_vec_bytes, 23_068_672);
        // Per-validator Column and ColumnMessage (Final: tag + block + early_id + tail_tags).
        assert_eq!(col_max_23, 753_701);
        assert_eq!(col_max_25, 819_237);
        assert_eq!(col_msg_max_23, 753_716);
        assert_eq!(col_msg_max_25, 819_251);
        // BuiltColumns (8 * 50 cols) and Columns receiver (50 * (4 done + 2 early + 1 pending)).
        assert_eq!(built_8_23, 301_486_400);
        assert_eq!(built_8_25, 327_700_400);
        assert_eq!(col_recv_4_23, 150_740_200);
        assert_eq!(col_recv_4_25, 163_847_400);
        assert_eq!(col_early_2_23, 75_368_500);
        assert_eq!(col_early_2_25, 81_922_100);
        assert_eq!(col_pending_1_23, 37_685_750);
        assert_eq!(col_pending_1_25, 40_962_500);
        // Shards engine: max shard ceil(27,758,509 / 17), 16/peer, 49 peers, 16 cached records.
        assert_eq!(shard_data_max, 1_632_854);
        assert_eq!(per_peer_ring_16, 26_125_664);
        assert_eq!(all_peers_ring_49, 1_280_157_536);
        assert_eq!(shard_records_16, 813_234_896);
        // BlockDigests (16 * 8 MiB), Reports (256 * 32,771 B), PreparedPrefix, CompactState.
        assert_eq!(digests_per_block, 8_388_608);
        assert_eq!(block_digests_16, 134_217_728);
        assert_eq!(reports_256, 8_389_376);
        assert_eq!(prefix_own_23, 104_530_186);
        assert_eq!(prefix_own_25, 107_806_986);
        assert_eq!(compact_summaries_8, 134_217_728);
        assert_eq!(compact_total, 185_044_909);
        // Default 4-block pool payload (1,048,576 * 285 B) and total bounded windows (2.93 GiB).
        assert_eq!(pool_4blocks_payload, 298_844_160);
        assert_eq!(total_bounded_windows, 3_143_283_831);
    }

    #[test]
    fn default_pool_caps_scale_with_block_cap() {
        let mut rng = test_rng();
        let signers: Vec<MlDsaPrivateKey<MlDsa65>> = (0..6)
            .map(|_| MlDsaPrivateKey::<MlDsa65>::random(&mut rng))
            .collect();
        let participants: Set<ValidatorKey> = signers
            .iter()
            .map(|s| s.public_key())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let make = |max_txs: usize| {
            Config::default_with(
                signers[0].clone(),
                participants.clone(),
                "p".to_string(),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000),
                Binding::None,
                25,
                max_txs,
                NZU64!(100),
                Vec::new(),
            )
        };

        assert_eq!(DEFAULT_POOL_MAX_PER_ACCOUNT, 65);
        for (req, expected_max, expected_pool) in [
            (16, 16, 256),
            (64, 64, 256),
            (1_000, 1_000, 4_000),
            (
                Report::MAX_ENTRIES,
                Report::MAX_ENTRIES,
                4 * Report::MAX_ENTRIES,
            ),
            (
                Report::MAX_ENTRIES + 500,
                Report::MAX_ENTRIES,
                4 * Report::MAX_ENTRIES,
            ),
        ] {
            let cfg = make(req);
            assert_eq!(cfg.max_transactions, expected_max);
            assert_eq!(cfg.pool_max_per_account, DEFAULT_POOL_MAX_PER_ACCOUNT);
            assert_eq!(cfg.pool_max_total, expected_pool);
        }
    }
}
