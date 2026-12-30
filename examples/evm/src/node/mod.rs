//! Composable library-first validator builder (`EvmNode::builder(...)`) wiring Simplex,
//! `marshal::coding`, `glue::stateful`, 3-QMDB, `StakingPolicy`, `FeePolicy`, and the non-blocking
//! local outbox.

use crate::{
    consensus::{
        DynamicProvider, EvmApplication, FinalizedHeightTracker, OrchestratorConfig, SchemeBuilder,
        ValidatorNetwork,
        orchestrator::{start_coded, start_validator},
    },
    mempool::{Mempool, MempoolConfig, MempoolHandle},
    metrics::EvmMetrics,
    outbox::{FinalizedBlockSink, NoopSink, OutboxSender, spawn_outbox},
    state::{
        EvmDatabases, EvmReaders, GenesisAccount, QmdbStateSnapshot, build_genesis_alloc,
        db_configs,
    },
    types::{
        DEFAULT_BLOCKS_PER_EPOCH, DEFAULT_MAX_BLOCK_TXS, DEFAULT_TERM_LENGTH, EvmError,
        block::{BlockFormat, Coded, Whole},
    },
};
use alloy_primitives::{Address, B256};
use commonware_consensus::types::Epoch;
use commonware_evm_rules::{
    DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT, DEFAULT_CHAIN_ID, FeePolicy, StakingPolicy,
};
use commonware_p2p::{Blocker, Provider, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Handle, Metrics, Spawner, Supervisor, buffer::paged::CacheRef};
use commonware_storage::Context as StorageContext;
use commonware_utils::{ordered::Set, sync::Mutex};
use rand_core::CryptoRng;
use std::{collections::BTreeMap, sync::Arc};

/// Configuration for a `commonware-evm` validator node.
#[derive(Clone, Debug)]
pub struct EvmConfig<P: commonware_utils::Array> {
    /// EVM chain ID.
    pub chain_id: u64,
    /// Block gas limit.
    pub block_gas_limit: u64,
    /// Minimum EIP-1559 base fee (wei).
    pub min_base_fee: u64,
    /// Maximum transactions per block.
    pub max_block_txs: usize,
    /// Fee recipient / coinbase address.
    pub beneficiary: Address,
    /// Consensus blocks per epoch.
    pub blocks_per_epoch: u64,
    /// Leader term length (views per leader; `1` = rotating leader).
    pub term_length: u64,
    /// Genesis block timestamp (Unix seconds).
    pub genesis_timestamp: u64,
    /// Maximum allowed forward timestamp drift (seconds) for candidate blocks in consensus.
    pub max_timestamp_drift_secs: u64,
    /// Initial validator committee.
    pub initial_validators: Set<P>,
    /// Genesis account allocations (prefunded wallets, deployed contracts).
    pub genesis_alloc: BTreeMap<Address, GenesisAccount>,
    /// Mempool configuration.
    pub mempool: MempoolConfig,
    /// Partition prefix for QMDB & outbox storage.
    pub partition_prefix: String,
}

impl<P: commonware_utils::Array> EvmConfig<P> {
    /// Creates a default configuration for `initial_validators`.
    pub fn new(initial_validators: Set<P>) -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            block_gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            min_base_fee: DEFAULT_BASE_FEE,
            max_block_txs: DEFAULT_MAX_BLOCK_TXS,
            beneficiary: Address::ZERO,
            blocks_per_epoch: DEFAULT_BLOCKS_PER_EPOCH,
            term_length: DEFAULT_TERM_LENGTH,
            genesis_timestamp: 1_700_000_000,
            max_timestamp_drift_secs: 2,
            initial_validators,
            genesis_alloc: BTreeMap::new(),
            mempool: MempoolConfig::default(),
            partition_prefix: "commonware-evm".to_string(),
        }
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
    config: EvmConfig<SB::Name>,
    scheme_builder: SB,
    staking: Staking,
    fee_policy: FeePolicy,
    sink: Sink,
    strategy: S,
    trusted_committees: Vec<(Epoch, Set<SB::Name>)>,
}

/// Entrypoint for building a composable `commonware-evm` validator node.
pub struct EvmNode;

impl EvmNode {
    /// Starts configuring a new validator node with `config`, `scheme_builder`, `staking`, and
    /// `strategy`.
    pub const fn builder<SB, Staking, S>(
        config: EvmConfig<SB::Name>,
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
            fee_policy: FeePolicy::Eip1559CoinbaseEndOfBlock,
            sink: NoopSink,
            strategy,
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
    /// Sets the fee settlement policy (default: [`FeePolicy::Eip1559CoinbaseEndOfBlock`]).
    pub const fn with_fee_policy(mut self, fee_policy: FeePolicy) -> Self {
        self.fee_policy = fee_policy;
        self
    }

    /// Registers a trusted committee for `epoch` in the [`DynamicProvider`] before startup so
    /// fresh state-syncing nodes joining after epoch 0 can verify later-epoch `Probe` replies.
    pub fn with_trusted_committee(mut self, epoch: Epoch, committee: Set<SB::Name>) -> Self {
        self.trusted_committees.push((epoch, committee));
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
            fee_policy: self.fee_policy,
            sink,
            strategy: self.strategy,
            trusted_committees: self.trusted_committees,
        }
    }

    /// Builds the wired [`EvmApplication`], 3-QMDB configs, [`DynamicProvider`], [`MempoolHandle`],
    /// and background outbox drainer ready to plug into `glue::stateful::Stateful` +
    /// `simplex::marshal`.
    pub fn build_components<E>(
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
        self.components::<E, Whole>(context, page_cache)
    }

    /// Builds the application for an externally driven Marshal variant.
    /// All epochs must agree on the delivery format.
    pub fn components<E, F: BlockFormat<SB::Name>>(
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
        if !F::supports(self.config.initial_validators.len())
            || self
                .trusted_committees
                .iter()
                .any(|(_, members)| !F::supports(members.len()))
        {
            return Err(EvmError::Config(
                "unsupported committee size for block delivery".into(),
            ));
        }
        if self.config.blocks_per_epoch == 0 {
            return Err(EvmError::Config("empty epoch".into()));
        }

        // Under Osaka (EIP-161 + EIP-6780 + EIP-7610), codeless zero-nonce accounts cannot hold
        // pre-existing storage; reject invalid genesis allocations up front so `StorageQmdb`
        // can never retain orphaned slots after a same-tx create + selfdestruct.
        for (&addr, acc) in &self.config.genesis_alloc {
            if !acc.storage.is_empty() && acc.nonce == 0 && acc.code.is_empty() {
                return Err(EvmError::Config(format!(
                    "genesis account {addr} has storage with nonce=0 and empty code (set nonce >= 1 or deploy code)"
                )));
            }
        }
        let validators_slice: Vec<SB::Name> =
            self.config.initial_validators.iter().cloned().collect();
        let policy_sys = self.staking.system_accounts();
        let policy_storage = self
            .staking
            .genesis_storage(&validators_slice, F::MIN_VALIDATORS);
        let full_genesis_alloc =
            build_genesis_alloc(&self.config.genesis_alloc, &policy_sys, &policy_storage);

        let mut mempool_cfg = self.config.mempool.clone();
        mempool_cfg.chain_id = self.config.chain_id;
        mempool_cfg.max_tx_gas_limit = mempool_cfg
            .max_tx_gas_limit
            .min(self.config.block_gas_limit);
        let mempool = Arc::new(Mempool::new(mempool_cfg));
        mempool.set_base_fee(self.config.min_base_fee);
        let mempool_handle = MempoolHandle::new(Arc::clone(&mempool));

        let metrics = EvmMetrics::register(&context.child("evm"));
        let finalized_height = FinalizedHeightTracker::new(0);
        let (outbox_sender, outbox_handle) = spawn_outbox(context.child("outbox"), self.sink);

        let voting_commitments = self
            .scheme_builder
            .voting_commitments(self.config.blocks_per_epoch)?;
        let initial_scheme = self
            .scheme_builder
            .build(Epoch::zero(), self.config.initial_validators.clone())?;
        let unbounded_cfg =
            <SB::Scheme as commonware_cryptography::certificate::UnboundedCodec>::certificate_codec_config_unbounded();
        let provider = DynamicProvider::new(Epoch::zero(), initial_scheme, unbounded_cfg);
        for (epoch, committee) in self.trusted_committees {
            let scheme = self.scheme_builder.build(epoch, committee)?;
            provider.register(epoch, scheme);
        }

        let db_config = db_configs::<E, S>(
            &self.config.partition_prefix,
            page_cache,
            self.strategy.clone(),
        );

        let application = EvmApplication::new(
            self.config,
            voting_commitments,
            full_genesis_alloc,
            self.staking,
            self.fee_policy,
            mempool,
            outbox_sender.clone(),
            finalized_height.clone(),
            metrics.clone(),
            self.strategy,
        );

        Ok(BuiltEvmNode {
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
        network: ValidatorNetwork<NetS, NetR, P2pProvider, P2pBlocker>,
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
        let config = self.config.clone();
        let scheme_builder = self.scheme_builder.clone();
        let strategy = self.strategy.clone();
        // The delivery format is fixed for the chain. Small committees have
        // no fault budget for erasure coding.
        if config.initial_validators.len() >= <Coded as BlockFormat<SB::Name>>::MIN_VALIDATORS {
            let built = self.components::<E, Coded>(&context, page_cache.clone())?;
            Ok(Box::pin(start_coded(
                context,
                &config,
                &scheme_builder,
                built,
                page_cache,
                network,
                orchestrator,
                strategy,
            ))
            .await)
        } else {
            let built = self.build_components(&context, page_cache.clone())?;
            Ok(Box::pin(start_validator(
                context,
                &config,
                &scheme_builder,
                built,
                page_cache,
                network,
                orchestrator,
                strategy,
            ))
            .await)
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
    S: Strategy,
{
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
    pub finalized_height: FinalizedHeightTracker,
    /// Registered Prometheus metrics.
    pub metrics: EvmMetrics,
}

/// External handle to a running validator.
#[derive(Clone)]
pub struct NodeHandle<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    mempool: MempoolHandle,
    finalized_height: FinalizedHeightTracker,
    state: StateReader<E, S>,
}

impl<E, S> NodeHandle<E, S>
where
    E: StorageContext + Spawner,
    S: Strategy,
{
    /// Creates a new [`NodeHandle`].
    pub const fn new(
        mempool: MempoolHandle,
        finalized_height: FinalizedHeightTracker,
        state: StateReader<E, S>,
    ) -> Self {
        Self {
            mempool,
            finalized_height,
            state,
        }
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

    /// Returns a [`QmdbStateSnapshot`] over `StorageQmdb` once databases are ready.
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
