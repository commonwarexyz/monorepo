//! Composable library-first validator builder (`EvmNode::builder(...)`) wiring Simplex,
//! `marshal::coding`, `glue::stateful`, 3-QMDB, `StakingPolicy`, fork rules, and the non-blocking
//! local outbox.

use crate::{
    Forks,
    consensus::{
        Committee, DynamicProvider, EvmApplication, FinalizedHeightTracker, OrchestratorConfig,
        PeerUpdates, SchemeBuilder, ValidatorNetwork,
        orchestrator::{max_p2p_message_size, start_coded, start_validator},
    },
    mempool::{Mempool, MempoolConfig, MempoolHandle},
    metrics::EvmMetrics,
    outbox::{FinalizedBlockSink, NoopSink, OutboxSender, spawn_outbox},
    state::{
        EvmDatabases, EvmMerkleized, EvmReaders, GenesisAccount, GenesisSnapshot, PreloadedDb,
        QmdbStateSnapshot, build_genesis_alloc, db_configs,
    },
    types::{
        BlockLimits, EvmError,
        block::{BlockFormat, Coded, Whole},
    },
};
use alloy_primitives::{Address, B256};
use bytes::Bytes;
use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::Provider as _;
use commonware_evm_rules::{
    DEFAULT_CHAIN_ID, EpochPeers, PEER_HISTORY, PolicyError, StakingPolicy, StateSnapshot,
};
use commonware_p2p::{Blocker, Provider, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Supervisor, buffer::paged::CacheRef};
use commonware_storage::Context as StorageContext;
use commonware_utils::{Array, channel::ring, ordered::Map, sync::Mutex};
use rand_core::CryptoRng;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// Configuration for a `commonware-evm` validator node.
#[derive(Clone, Debug)]
pub struct EvmConfig {
    /// EVM chain ID.
    pub chain_id: u64,
    /// Installed and scheduled chain rules.
    pub forks: Forks,
    /// Coinbase address for blocks proposed by this validator.
    pub beneficiary: Address,
    /// Genesis block timestamp (Unix seconds).
    pub genesis_timestamp: u64,
    /// Genesis account allocations (prefunded wallets, deployed contracts).
    pub genesis_alloc: BTreeMap<Address, GenesisAccount>,
    /// Maximum key and value bytes retained in a decoded parent view.
    /// Includes code payloads. Set to zero to load from QMDB for every block.
    pub state_cache_bytes: usize,
    /// After an empty block, wait up to this long for the first transaction.
    /// Zero disables the wait. Leave time for execution before the leader timeout.
    pub empty_block_wait: Duration,
    /// Mempool configuration.
    pub mempool: MempoolConfig,
    /// Partition prefix for QMDB & outbox storage.
    pub partition_prefix: String,
}

impl Default for EvmConfig {
    fn default() -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            forks: Forks::default(),
            beneficiary: Address::ZERO,
            genesis_timestamp: 1_700_000_000,
            genesis_alloc: BTreeMap::new(),
            state_cache_bytes: 256 << 20,
            empty_block_wait: Duration::ZERO,
            mempool: MempoolConfig::default(),
            partition_prefix: "commonware-evm".to_string(),
        }
    }
}

/// The chain's genesis allocation and the committee resolved from that allocation.
pub(crate) struct Genesis<N, Peer> {
    pub(crate) alloc: BTreeMap<Address, GenesisAccount>,
    pub(crate) peers: EpochPeers<N, Peer>,
}

/// Peer sets from a single trusted checkpoint. Only the current validators
/// vote at the checkpoint epoch and answer the initial probe.
#[derive(Clone, Debug)]
pub struct Bootstrap<N, Peer> {
    /// The oldest epoch from which a finalization may be accepted.
    pub epoch: Epoch,
    /// The voting committee and secondary peers at the checkpoint.
    pub current: EpochPeers<N, Peer>,
    /// The preceding peer sets, oldest first, back to genesis or the retention limit.
    pub previous: Vec<EpochPeers<N, Peer>>,
}

impl<N: Array, Peer> Bootstrap<N, Peer> {
    /// Resolve every retained set from one fixed view of the registry.
    pub async fn from_snapshot(
        epoch: Epoch,
        policy: &impl StakingPolicy<N, Peer = Peer>,
        state: &impl StateSnapshot,
    ) -> Result<Self, PolicyError> {
        let mut previous = Vec::new();
        for e in Self::previous_epochs(epoch) {
            previous.push(policy.peers(e, state).await?);
        }
        let current = policy.peers(epoch.get(), state).await?;
        Ok(Self {
            epoch,
            current,
            previous,
        })
    }

    const fn previous_epochs(epoch: Epoch) -> std::ops::Range<u64> {
        epoch.get().saturating_sub(PEER_HISTORY as u64 - 1)..epoch.get()
    }

    pub(crate) fn sets(&self) -> impl Iterator<Item = (Epoch, &EpochPeers<N, Peer>)> {
        Self::previous_epochs(self.epoch)
            .map(Epoch::new)
            .zip(&self.previous)
            .chain(std::iter::once((self.epoch, &self.current)))
    }

    pub(crate) fn install(
        &self,
        on_peers: &mut Option<PeerUpdates<N, Peer>>,
    ) -> Result<(), EvmError> {
        if let Some(track) = on_peers {
            for (epoch, peers) in self.sets() {
                track(epoch, peers)?;
            }
        }
        Ok(())
    }
}

/// Composable builder for instantiating an [`EvmApplication`] and validator node stack.
pub struct EvmNodeBuilder<SB, Staking, Sink, S>
where
    SB: SchemeBuilder,
    Staking: StakingPolicy<SB::Name>,
    Sink: FinalizedBlockSink,
    S: Strategy,
{
    config: EvmConfig,
    scheme_builder: SB,
    staking: Staking,
    sink: Sink,
    certificates: Option<ring::Sender<Bytes>>,
    strategy: S,
    execution: Option<S>,
    bootstrap: Option<Bootstrap<SB::Name, Staking::Peer>>,
    trusted_committees: Vec<(Epoch, Map<SB::Name, Staking::Peer>)>,
}

/// Entrypoint for building a composable `commonware-evm` validator node.
pub struct EvmNode;

impl EvmNode {
    /// Starts configuring a new validator node with `config`, `scheme_builder`, `staking`, and
    /// `strategy`.
    pub const fn builder<SB, Staking, S>(
        config: EvmConfig,
        scheme_builder: SB,
        staking: Staking,
        strategy: S,
    ) -> EvmNodeBuilder<SB, Staking, NoopSink, S>
    where
        SB: SchemeBuilder,
        Staking: StakingPolicy<SB::Name>,
        S: Strategy,
    {
        EvmNodeBuilder {
            config,
            scheme_builder,
            staking,
            sink: NoopSink,
            certificates: None,
            strategy,
            execution: None,
            bootstrap: None,
            trusted_committees: Vec::new(),
        }
    }
}

impl<SB, Staking, Sink, S> EvmNodeBuilder<SB, Staking, Sink, S>
where
    SB: SchemeBuilder,
    Staking: StakingPolicy<SB::Name>,
    Sink: FinalizedBlockSink,
    S: Strategy,
{
    /// Use a separate strategy for transaction selection, execution and
    /// preparing state changes. Consensus, signature verification and QMDB
    /// share the original strategy. By default all use the same resources.
    pub fn with_execution_strategy(mut self, strategy: S) -> Self {
        self.execution = Some(strategy);
        self
    }

    /// Join a running chain using a trusted checkpoint and its retained peers.
    /// Without this input a fresh store starts at genesis.
    pub fn with_bootstrap(mut self, bootstrap: Bootstrap<SB::Name, Staking::Peer>) -> Self {
        self.bootstrap = Some(bootstrap);
        self
    }

    /// Trust an additional voting roster for finalizations newer than the bootstrap epoch.
    pub fn with_trusted_committee(
        mut self,
        epoch: Epoch,
        committee: Map<SB::Name, Staking::Peer>,
    ) -> Self {
        self.trusted_committees.push((epoch, committee));
        self
    }

    /// Stream encoded Simplex certificates to a tip follower. A slow receiver
    /// loses the oldest proofs. Finalized blocks still go to the block sink.
    pub fn with_certificates(mut self, certificates: ring::Sender<Bytes>) -> Self {
        self.certificates = Some(certificates);
        self
    }

    /// Attaches a [`FinalizedBlockSink`] drained
    /// asynchronously by the local outbox without stalling consensus.
    pub fn with_sink<NewSink: FinalizedBlockSink>(
        self,
        sink: NewSink,
    ) -> EvmNodeBuilder<SB, Staking, NewSink, S> {
        EvmNodeBuilder {
            config: self.config,
            scheme_builder: self.scheme_builder,
            staking: self.staking,
            sink,
            certificates: self.certificates,
            strategy: self.strategy,
            execution: self.execution,
            bootstrap: self.bootstrap,
            trusted_committees: self.trusted_committees,
        }
    }

    /// Builds the wired [`EvmApplication`], 3-QMDB configs, [`DynamicProvider`], [`MempoolHandle`],
    /// and background outbox drainer ready to plug into `glue::stateful::Stateful` +
    /// `simplex::marshal`.
    pub async fn build_components<E>(
        self,
        context: &E,
        page_cache: CacheRef,
    ) -> Result<BuiltEvmNode<E, SB, Staking, S>, EvmError>
    where
        E: StorageContext + Spawner + Supervisor + Clock + Metrics,
        <SB::Scheme as commonware_cryptography::certificate::Verifier>::Certificate:
            commonware_codec::Read<Cfg: commonware_cryptography::certificate::ScopeCfg<Epoch>>,
        SB::Scheme: commonware_cryptography::certificate::UnboundedCodec,
    {
        self.components::<E, Whole>(context, page_cache).await
    }

    /// Builds the application for an externally driven Marshal variant.
    /// All epochs must agree on the delivery format.
    pub async fn components<E, F: BlockFormat<SB::Name>>(
        self,
        context: &E,
        page_cache: CacheRef,
    ) -> Result<BuiltEvmNode<E, SB, Staking, S, F>, EvmError>
    where
        E: StorageContext + Spawner + Supervisor + Clock + Metrics,
        <SB::Scheme as commonware_cryptography::certificate::Verifier>::Certificate:
            commonware_codec::Read<Cfg: commonware_cryptography::certificate::ScopeCfg<Epoch>>,
        SB::Scheme: commonware_cryptography::certificate::UnboundedCodec,
    {
        let genesis = self.genesis().await?;
        self.assemble(context, page_cache, genesis)
    }

    async fn genesis(&self) -> Result<Genesis<SB::Name, Staking::Peer>, EvmError> {
        // Preserve storage only on accounts that survive EIP-161 clearing.
        let system = self.staking.system_accounts();
        for (&addr, acc) in &self.config.genesis_alloc {
            if !acc.storage.is_empty() && system.contains(&addr) {
                return Err(EvmError::Config(format!(
                    "staking policy owns genesis storage at {addr}"
                )));
            }
            if !acc.storage.is_empty() && acc.nonce == 0 && acc.code.is_empty() {
                return Err(EvmError::Config(format!(
                    "genesis account {addr} has storage without nonce or code"
                )));
            }
        }

        // All consumers, including the coding configuration, use this snapshot.
        let slots = self.staking.genesis_storage()?;
        let alloc = build_genesis_alloc(&self.config.genesis_alloc, &system, &slots);
        let peers = self.staking.peers(0, &GenesisSnapshot(&alloc)).await?;
        Ok(Genesis { alloc, peers })
    }

    fn assemble<E, F: BlockFormat<SB::Name>>(
        self,
        context: &E,
        page_cache: CacheRef,
        genesis: Genesis<SB::Name, Staking::Peer>,
    ) -> Result<BuiltEvmNode<E, SB, Staking, S, F>, EvmError>
    where
        E: StorageContext + Spawner + Supervisor + Clock + Metrics,
        <SB::Scheme as commonware_cryptography::certificate::Verifier>::Certificate:
            commonware_codec::Read<Cfg: commonware_cryptography::certificate::ScopeCfg<Epoch>>,
        SB::Scheme: commonware_cryptography::certificate::UnboundedCodec,
    {
        // Size the codec from the chain configuration before spawning any actors.
        let limits = self.config.forks.limits();
        if !F::supports(genesis.peers.validators.len())
            || self
                .bootstrap
                .as_ref()
                .is_some_and(|b| !F::supports(b.current.validators.len()))
            || self
                .trusted_committees
                .iter()
                .any(|(_, members)| !F::supports(members.len()))
        {
            return Err(EvmError::Config(
                "unsupported committee size for block delivery".into(),
            ));
        }
        max_p2p_message_size::<SB>(genesis.peers.validators.len() as u32, limits)?;

        // The genesis verifier always comes from the policy. Later verifiers
        // can be provisioned to authenticate replies newer than the peer set.
        let voting = SB::voting();
        if self.staking.voting_profile() != voting.map(|(profile, _)| profile) {
            return Err(EvmError::Config(
                "validator registry and voting scheme disagree on registration rules".into(),
            ));
        }
        let committee = |epoch, peers: &Map<SB::Name, Staking::Peer>| {
            Committee::from_peers::<Staking>(self.config.chain_id, epoch, peers)
        };
        let initial_scheme = self
            .scheme_builder
            .verifier(&committee(Epoch::zero(), &genesis.peers.validators))?;
        let unbounded_cfg =
            <SB::Scheme as commonware_cryptography::certificate::UnboundedCodec>::certificate_codec_config_unbounded();
        let provider = DynamicProvider::new(Epoch::zero(), initial_scheme, unbounded_cfg);
        if let Some(bootstrap) = &self.bootstrap {
            let expected = Bootstrap::<SB::Name, Staking::Peer>::previous_epochs(bootstrap.epoch);
            if bootstrap.previous.len() != expected.count() {
                return Err(EvmError::Config("incomplete bootstrap peer history".into()));
            }
            for (epoch, peers) in bootstrap.sets() {
                let known = (epoch == Epoch::zero()).then_some(&genesis.peers);
                self.staking.validate_bootstrap(peers, known)?;
                if epoch != Epoch::zero() {
                    let scheme = self
                        .scheme_builder
                        .verifier(&committee(epoch, &peers.validators))?;
                    provider.register(epoch, scheme);
                }
            }
        }
        for (epoch, peers) in self.trusted_committees {
            if self.bootstrap.as_ref().is_none_or(|b| epoch <= b.epoch)
                || provider.verifier(epoch).is_some()
            {
                return Err(EvmError::Config(
                    "expected a distinct verifier after the bootstrap epoch".into(),
                ));
            }
            let peers = EpochPeers::new(peers);
            self.staking.validate_bootstrap(&peers, None)?;
            provider.register(
                epoch,
                self.scheme_builder
                    .verifier(&committee(epoch, &peers.validators))?,
            );
        }

        // Admission uses the same fork schedule and precompiles as execution.
        let mempool = Arc::new(Mempool::with_forks(
            self.config.mempool.clone(),
            self.config.chain_id,
            self.config.forks.clone(),
            self.staking.precompiles(),
        ));
        let mempool_handle = MempoolHandle::new(Arc::clone(&mempool));

        let metrics = EvmMetrics::register(&context.child("evm"));
        let finalized_height = FinalizedHeightTracker::new(
            PreloadedDb::from_genesis_alloc(&genesis.alloc, Default::default()),
            self.config.genesis_timestamp,
            self.config.forks.genesis(),
        );
        let (outbox_sender, outbox_handle) = spawn_outbox(context.child("outbox"), self.sink);

        let db_config = db_configs::<E, S>(
            &self.config.partition_prefix,
            page_cache,
            self.strategy.clone(),
        );

        let application = EvmApplication::new(
            context.child("builder"),
            self.config,
            voting.map(|(_, checkpoint)| checkpoint),
            genesis,
            self.staking,
            mempool,
            outbox_sender.clone(),
            finalized_height.clone(),
            metrics.clone(),
            self.execution.unwrap_or_else(|| self.strategy.clone()),
            self.strategy,
        );

        Ok(BuiltEvmNode {
            bootstrap: self.bootstrap,
            certificates: self.certificates,
            limits,
            application,
            db_config,
            provider,
            mempool: mempool_handle,
            outbox_sender,
            outbox_handle,
            finalized_height,
            metrics,
        })
    }

    /// Builds and starts the complete validator stack (3-QMDB `Stateful`, `Marshal`, `Simplex`,
    /// `Muxer` + 3× QMDB state-sync resolvers, and the non-blocking outbox), returning
    /// `(NodeHandle, Handle<()>)`.
    pub async fn start<E, NetS, NetR, P2pProvider, P2pBlocker>(
        self,
        context: E,
        page_cache: CacheRef,
        network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker, Staking::Peer>,
        orchestrator: OrchestratorConfig,
    ) -> Result<(NodeHandle<E, S>, Handle<()>), EvmError>
    where
        E: StorageContext + Spawner + Supervisor + Clock + Metrics + CryptoRng,
        <SB::Scheme as commonware_cryptography::certificate::Verifier>::Certificate:
            commonware_codec::Read<Cfg: commonware_cryptography::certificate::ScopeCfg<Epoch>>,
        SB::Scheme: commonware_cryptography::certificate::UnboundedCodec,
        NetS: Sender<Name = SB::Name>,
        NetR: Receiver<Name = SB::Name>,
        P2pProvider: Provider<Name = SB::Name> + Clone,
        P2pBlocker: Blocker<Name = SB::Name> + Clone,
    {
        let genesis = self.genesis().await?;
        let config = self.config.clone();
        let scheme_builder = self.scheme_builder.clone();
        let strategy = self.strategy.clone();
        // The delivery format is fixed for the chain. Small committees have
        // no fault budget for erasure coding.
        if genesis.peers.validators.len() >= <Coded as BlockFormat<SB::Name>>::MIN_VALIDATORS {
            let built = self.assemble::<E, Coded>(&context, page_cache.clone(), genesis)?;
            Box::pin(start_coded(
                context,
                &config,
                &scheme_builder,
                built,
                page_cache,
                network,
                orchestrator,
                strategy,
            ))
            .await
        } else {
            let built = self.assemble::<E, Whole>(&context, page_cache.clone(), genesis)?;
            Box::pin(start_validator(
                context,
                &config,
                &scheme_builder,
                built,
                page_cache,
                network,
                orchestrator,
                strategy,
            ))
            .await
        }
    }
}

/// Wired components returned by [`EvmNodeBuilder::build_components`].
pub struct BuiltEvmNode<E, SB, Staking, S, F = Whole>
where
    E: StorageContext + Spawner + Supervisor + Clock + Metrics,
    SB: SchemeBuilder,
    SB::Scheme: commonware_cryptography::certificate::UnboundedCodec,
    Staking: StakingPolicy<SB::Name>,
    F: BlockFormat<SB::Name>,
    S: Strategy,
{
    /// Peer and voting information used only during state sync.
    pub bootstrap: Option<Bootstrap<SB::Name, Staking::Peer>>,
    /// Optional bounded feed of Simplex certificates for live routing.
    pub certificates: Option<ring::Sender<Bytes>>,
    /// Block codec configuration shared by storage, broadcast and sync.
    pub limits: BlockLimits,
    /// `glue::stateful::Application<E>` implementation.
    pub application: EvmApplication<E, SB::Scheme, Staking, S, F>,
    /// 3-QMDB database configs for `glue::stateful::Config`.
    pub db_config: <EvmDatabases<E, S> as commonware_glue::stateful::db::DatabaseSet<E>>::Config,
    /// Dynamic epoch certificate provider.
    pub provider: DynamicProvider<SB::Scheme>,
    /// Mempool handle for transaction submission.
    pub mempool: MempoolHandle,
    /// Outbox sender handle.
    pub outbox_sender: OutboxSender,
    /// Background outbox drainer task handle.
    pub outbox_handle: Handle<()>,
    /// Monotonic finalized height tracker.
    pub finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
    /// Registered Prometheus metrics.
    pub metrics: EvmMetrics,
}

/// External handle to a running validator.
pub struct NodeHandle<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    mempool: MempoolHandle,
    pub(crate) finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
    state: StateReader<E, S>,
    pub(crate) routes: std::sync::Weak<Mutex<Option<crate::Routes>>>,
}

impl<E: StorageContext + Spawner, S: Strategy> Clone for NodeHandle<E, S> {
    fn clone(&self) -> Self {
        Self {
            mempool: self.mempool.clone(),
            finalized_height: self.finalized_height.clone(),
            state: self.state.clone(),
            routes: self.routes.clone(),
        }
    }
}

impl<E, S> NodeHandle<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    /// Creates a new [`NodeHandle`].
    pub const fn new(
        mempool: MempoolHandle,
        finalized_height: FinalizedHeightTracker<EvmMerkleized<E, S>>,
        state: StateReader<E, S>,
    ) -> Self {
        Self {
            mempool,
            finalized_height,
            state,
            routes: std::sync::Weak::new(),
        }
    }

    /// Current validator submission routes. Unavailable during sync or after shutdown.
    pub fn routes(&self) -> Option<crate::Routes> {
        self.routes.upgrade()?.lock().clone()
    }

    /// Returns the mempool handle.
    pub fn mempool(&self) -> MempoolHandle {
        self.mempool.clone()
    }

    /// Returns the latest finalized block height.
    pub fn finalized_height(&self) -> u64 {
        self.finalized_height.get()
    }

    /// Returns a read-only state handle for local queries and QMDB proofs.
    pub fn state(&self) -> StateReader<E, S> {
        self.state.clone()
    }
}

/// Read-only 3-QMDB snapshot reader exposed by [`NodeHandle::state`].
pub struct StateReader<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    readers: Arc<Mutex<Option<EvmReaders<E, S>>>>,
    genesis_hash: B256,
}

impl<E, S> Clone for StateReader<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    fn clone(&self) -> Self {
        Self {
            readers: Arc::clone(&self.readers),
            genesis_hash: self.genesis_hash,
        }
    }
}

impl<E, S> StateReader<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    /// Creates a new [`StateReader`] backed by a live slot populated once `Stateful` opens the
    /// databases (immediately on normal start, or upon state-sync completion).
    pub const fn new(readers: Arc<Mutex<Option<EvmReaders<E, S>>>>, genesis_hash: B256) -> Self {
        Self {
            readers,
            genesis_hash,
        }
    }

    /// Returns a live storage reader once databases are ready.
    /// Separate calls may observe different finalized blocks.
    pub fn storage_snapshot(&self) -> Option<QmdbStateSnapshot<E, S>> {
        self.readers
            .lock()
            .as_ref()
            .map(|(_, stor, _)| QmdbStateSnapshot::new(stor.clone()))
    }

    /// Returns the raw 3-QMDB readers (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`) once ready.
    pub fn readers(&self) -> Option<EvmReaders<E, S>> {
        self.readers.lock().clone()
    }

    /// Returns the canonical genesis Ethereum block hash.
    pub const fn genesis_hash(&self) -> B256 {
        self.genesis_hash
    }
}
