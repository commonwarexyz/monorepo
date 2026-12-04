//! Node orchestration for Primary Validators and Secondary Indexer nodes.
//!
//! ```text
//!  Primary Validator                           Secondary Indexer (Constantinople pattern)
//!  +------------------------------------+      +------------------------------------+
//!  | Private HTTP POST /tx (local only) |      | (No mempool ingress, no tx gossip) |
//!  |   -> Closed Mempool                |      |                                    |
//!  | Falcon-512 Signer Scheme           |      | Falcon-512 Verifier-Only Scheme    |
//!  | Erasure-Coded Simplex (Fixed Epoch)| <==> | P2P Shard Reconstruction + Verify  |
//!  | 3-QMDB Stateful + Pre-Warming      |      | 3-QMDB Stateful + Pre-Warming      |
//!  +------------------------------------+      +-----------------+------------------+
//!                                                                | FinalizedBlockEvent
//!                                                                v
//!                                                     ExowarePublisher (atomic batch)
//!                                                                |
//!                                                                v
//!                                                        Exoware Store URL
//! ```

use crate::{
    consensus::{
        DynamicProvider, EpochCommitteeStore, EvmApplication, FalconConsensusScheme,
        FalconSchemeBuilder, FalconValidatorKey, FinalizedHeightTracker, GenesisState,
        OnChainCommitteeProvider, SchemeBuilder, application::IndexerDelivery, orchestrator,
        stable_leader_elector,
    },
    indexer::ExowarePublisher,
    mempool::{Mempool, MempoolConfig, MempoolError, validate::validate_txs_batch_cached},
    state::{EvmDatabases, EvmDbConfigs, db_configs},
    types::{
        Block, DEFAULT_BLOCKS_PER_EPOCH, DEFAULT_OPTIMISTIC_VIEWS, DEFAULT_STALL_TIMEOUT, Header,
        MAX_BLOCK_TXS, MAX_PARTICIPANTS, SignedTx, derive_address, receipts_root, txs_root,
    },
};
use alloy_primitives::{Address, B256, Bytes, U256};
use axum::{
    Json, Router,
    body::Bytes as AxumBytes,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use commonware_codec::{
    Copying, Decode as _, DecodeExt as _, Encode as _, RangeCfg, Read as CodecRead,
};
use commonware_coding::{Config as CodingConfig, ReedSolomon};
use commonware_consensus::{
    CertifiableBlock as _, Reporters,
    marshal::{
        self,
        coding::{
            Coding, Marshaled, MarshaledConfig, shards,
            types::{CodedBlock, hash_context},
        },
        core::Actor as MarshalActor,
        resolver::p2p as marshal_resolver,
    },
    simplex::{
        self,
        config::{ForwardPolicy, SkipBudget, SkipPolicy},
        scheme::Scheme as SimplexScheme,
        types::Context,
    },
    types::{Epoch, FixedEpocher, Height, Round, TermLength, View, ViewDelta, coding::Commitment},
};
use commonware_cryptography::{
    BatchVerifier, Digest as _, Digested, Digestible as _, Hasher, PublicKey, Sha256, Signer,
    certificate::{Scheme as CertificateScheme, Verifier as CertificateVerifier},
    falcon::{self, Falcon512},
};
use commonware_cryptography_curve25519::signing as curve25519;
use commonware_glue::stateful::{
    Config as StatefulConfig, Stateful as StatefulActor, SyncPlan,
    db::{SyncEngineConfig, p2p as qmdb_resolver},
};
use commonware_p2p::{
    Blocker, Manager as P2pManager, Provider as PeerProvider, Receiver, Sender, TrackedPeers,
    utils::mux::Muxer,
};
use commonware_parallel::Strategy;
use commonware_runtime::{
    Clock, Handle, Metrics, Network as RuntimeNetwork, Quota, Spawner, Storage,
    buffer::paged::CacheRef,
};
use commonware_storage::archive::prunable;
use commonware_utils::{
    NZDuration, NZU16, NZU32, NZU64, NZUsize, TestRng, channel::mpsc, ordered::Set,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, SeedableRng as _};
use serde::{Deserialize, Serialize};
use std::{
    marker::PhantomData,
    net::SocketAddr,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tracing::{info, info_span};

fn signing_key_from_seed(seed: u64) -> curve25519::SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    curve25519::SigningKey::decode(Copying(bytes.as_slice())).expect("32-byte ed25519 seed")
}

fn falcon_key_from_seed(seed: u64) -> falcon::PrivateKey<Falcon512> {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    falcon::PrivateKey::<Falcon512>::decode(Copying(bytes.as_slice()))
        .expect("32-byte falcon-512 seed")
}

/// P2P channel IDs shared by validators and secondary indexers.
/// Note: there is intentionally NO transaction gossip channel.
pub const VOTE_CHANNEL: u64 = 0;
pub const CERTIFICATE_CHANNEL: u64 = 1;
pub const RESOLVER_CHANNEL: u64 = 2;
pub const BACKFILL_CHANNEL: u64 = 3;
pub const SHARDS_CHANNEL: u64 = 4;
pub const QMDB_CHANNEL: u64 = 5;

/// Smallest valid coding configuration used to commit to the genesis block.
pub const GENESIS_CODING_CONFIG: CodingConfig = CodingConfig {
    minimum_shards: NZU16!(1),
    extra_shards: NZU16!(1),
};

/// Role played by a node in the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole {
    /// Primary voting validator running erasure-coded Falcon-512 Simplex + closed mempool.
    Validator,
    /// Non-voting secondary observer that verifies finalized blocks and publishes
    /// them atomically to Exoware Store (Constantinople pattern).
    SecondaryIndexer,
}

/// Constructs the canonical genesis [`Block`] (height 0, empty QMDB sync targets).
pub fn build_genesis_block<E, H, P, S, TxP>(
    leader: P,
    genesis_state: &GenesisState<P>,
) -> Block<H, P, ReedSolomon<H>, TxP>
where
    E: commonware_storage::Context + Spawner,
    H: Hasher,
    P: PublicKey,
    S: Strategy,
    TxP: PublicKey,
{
    let (accounts_target, storage_target, code_target) =
        <EvmDatabases<E, H, S> as commonware_glue::stateful::db::DatabaseSet<E>>::initial_sync_targets();
    let empty_commitment =
        Commitment::<Block<H, P, ReedSolomon<H>, TxP>, ReedSolomon<H>, H>::from((
            H::Digest::EMPTY,
            H::Digest::EMPTY,
            H::Digest::EMPTY,
            GENESIS_CODING_CONFIG,
        ));
    Block {
        header: Header {
            context: Context {
                round: Round::new(Epoch::zero(), View::zero()),
                leader,
                parent: (View::zero(), empty_commitment),
            },
            parent: H::Digest::EMPTY,
            height: Height::zero(),
            timestamp: genesis_state.timestamp,
            gas_limit: genesis_state.block_gas_limit,
            gas_used: 0,
            base_fee: genesis_state.base_fee,
            accounts_root: accounts_target.root,
            accounts_target,
            storage_root: storage_target.root,
            storage_target,
            code_target,
            txs_root: txs_root::<H, TxP>(&[]),
            receipts_root: receipts_root::<H>(&[]),
        },
        transactions: Vec::new(),
        preencoded_txs: None,
    }
}

/// Coded block alias used by the Reed-Solomon Marshal stack.
pub type CodedEvmBlock<H, P, TxP = P> =
    CodedBlock<Block<H, P, ReedSolomon<H>, TxP>, ReedSolomon<H>, H>;

/// Wraps the genesis [`Block`] into a precomputed [`CodedBlock`] for coding Marshal.
pub fn genesis_coded_block<H, P, TxP>(
    genesis: Block<H, P, ReedSolomon<H>, TxP>,
) -> Arc<CodedEvmBlock<H, P, TxP>>
where
    H: Hasher,
    P: PublicKey,
    TxP: PublicKey,
{
    let digest = genesis.digest();
    let commitment = Commitment::from((
        digest,
        digest,
        hash_context::<H, _>(&genesis.context()),
        GENESIS_CODING_CONFIG,
    ));
    Arc::new(CodedBlock::precomputed(
        Digested::precomputed(genesis, digest),
        commitment,
    ))
}

/// Private local HTTP transaction submission body for `POST /tx`.
#[derive(Deserialize)]
pub struct SubmitTxRequest {
    pub raw_tx: Bytes,
}

/// Response returned by `POST /tx`.
#[derive(Serialize)]
pub struct SubmitTxResponse {
    pub tx_hash: B256,
}

/// Response returned by `POST /txs` batch binary submission.
#[derive(Serialize)]
pub struct SubmitTxsBatchResponse {
    pub accepted: usize,
    pub rejected: usize,
    pub first_tx_hash: Option<B256>,
}

struct IngressState<H: Hasher, P: BatchVerifier, R: CryptoRng + Send + 'static> {
    mempool: Mempool<H, P>,
    rng: Arc<commonware_utils::sync::Mutex<R>>,
    verify_permits: Arc<tokio::sync::Semaphore>,
}

impl<H: Hasher, P: BatchVerifier, R: CryptoRng + Send + 'static> Clone for IngressState<H, P, R> {
    fn clone(&self) -> Self {
        Self {
            mempool: self.mempool.clone(),
            rng: Arc::clone(&self.rng),
            verify_permits: Arc::clone(&self.verify_permits),
        }
    }
}

/// Builds the private local HTTP router for submitting transactions into a
/// validator's closed mempool (never exposed to the open internet; no gossip).
pub fn mempool_ingress_router<H: Hasher, P: BatchVerifier>(mempool: Mempool<H, P>) -> Router {
    mempool_ingress_router_with_rng(mempool, TestRng::new(0), 8)
}

/// Builds the private local HTTP router offloading batch decoding and
/// multi-scalar batch signature verification off Tokio worker threads onto
/// bounded blocking workers so consensus and P2P never starve.
pub fn mempool_ingress_router_with_rng<
    H: Hasher,
    P: BatchVerifier,
    R: CryptoRng + Send + 'static,
>(
    mempool: Mempool<H, P>,
    rng: R,
    max_concurrent_batches: usize,
) -> Router {
    Router::new()
        .route("/tx", post(handle_submit_tx::<H, P, R>))
        .route("/txs", post(handle_submit_txs_batch::<H, P, R>))
        .route("/health", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(IngressState {
            mempool,
            rng: Arc::new(commonware_utils::sync::Mutex::new(rng)),
            verify_permits: Arc::new(tokio::sync::Semaphore::new(max_concurrent_batches.max(1))),
        })
}

async fn handle_submit_tx<H: Hasher, P: BatchVerifier, R: CryptoRng + Send + 'static>(
    State(state): State<IngressState<H, P, R>>,
    Json(body): Json<SubmitTxRequest>,
) -> impl IntoResponse {
    let signed = match SignedTx::<P>::decode(Copying(body.raw_tx.as_ref())) {
        Ok(tx) => tx,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, format!("invalid tx codec: {err}")).into_response();
        }
    };
    match state.mempool.insert(signed) {
        Ok(hash) => {
            let tx_hash = crate::indexer::digest_to_b256(hash.as_ref());
            (StatusCode::OK, Json(SubmitTxResponse { tx_hash })).into_response()
        }
        Err(err) => {
            let status = match err {
                MempoolError::PoolFull | MempoolError::SenderQueueFull(_) => {
                    StatusCode::TOO_MANY_REQUESTS
                }
                _ => StatusCode::BAD_REQUEST,
            };
            (status, err.to_string()).into_response()
        }
    }
}

async fn handle_submit_txs_batch<H: Hasher, P: BatchVerifier, R: CryptoRng + Send + 'static>(
    State(state): State<IngressState<H, P, R>>,
    body: AxumBytes,
) -> impl IntoResponse {
    // Fast capacity gate before acquiring a worker permit or decoding.
    if !state.mempool.has_capacity(1, body.len()) {
        return (StatusCode::TOO_MANY_REQUESTS, "mempool is full").into_response();
    }

    let Ok(_permit) = state.verify_permits.clone().acquire_owned().await else {
        return (StatusCode::SERVICE_UNAVAILABLE, "ingress shutting down").into_response();
    };
    if !state.mempool.has_capacity(1, body.len()) {
        return (StatusCode::TOO_MANY_REQUESTS, "mempool is full").into_response();
    }

    let mempool = state.mempool.clone();
    let mut seed = [0u8; 32];
    state.rng.lock().fill_bytes(&mut seed);
    let mut rng = ChaCha20Rng::from_seed(seed);
    let res = tokio::task::spawn_blocking(move || {
        let body_len = body.len();
        let signed_txs = match Vec::<SignedTx<P>>::decode_cfg(
            Copying(body.as_ref()),
            &(RangeCfg::from(0..=MAX_BLOCK_TXS), ()),
        ) {
            Ok(txs) => txs,
            Err(err) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("invalid batch codec: {err}"),
                ));
            }
        };
        if signed_txs.is_empty() {
            return Ok(SubmitTxsBatchResponse {
                accepted: 0,
                rejected: 0,
                first_tx_hash: None,
            });
        }
        if !mempool.has_capacity(signed_txs.len(), body_len) {
            return Err((StatusCode::TOO_MANY_REQUESTS, "mempool is full".to_string()));
        }

        let validation_cfg = *mempool.validation_config();
        let sig_cache = mempool.verified_sig_cache();
        let batch_len = signed_txs.len();
        let (verified, static_rejected) =
            info_span!("evm.mempool.batch_verify", tx_count = batch_len).in_scope(|| {
                validate_txs_batch_cached::<H, P, _, _>(
                    &mut rng,
                    &commonware_parallel::Sequential,
                    signed_txs,
                    &validation_cfg,
                    Some(&sig_cache),
                )
            });
        if verified.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("all {static_rejected} transactions failed validation"),
            ));
        }

        let insert_res = info_span!("evm.mempool.insert_batch", tx_count = verified.len())
            .in_scope(|| mempool.insert_verified_batch(verified));
        match insert_res {
            Ok((accepted, pool_rejected, first_hash)) => {
                let first_tx_hash = first_hash.map(|h| crate::indexer::digest_to_b256(h.as_ref()));
                Ok(SubmitTxsBatchResponse {
                    accepted,
                    rejected: static_rejected + pool_rejected,
                    first_tx_hash,
                })
            }
            Err(MempoolError::PoolFull | MempoolError::SenderQueueFull(_)) => {
                Err((StatusCode::TOO_MANY_REQUESTS, "mempool is full".to_string()))
            }
            Err(err) => Err((StatusCode::BAD_REQUEST, err.to_string())),
        }
    })
    .await;

    match res {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err((status, msg))) => (status, msg).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("ingress worker failed: {err}"),
        )
            .into_response(),
    }
}

/// Serves the private local mempool HTTP ingress on `addr`.
pub async fn serve_mempool_ingress<H: Hasher, P: BatchVerifier>(
    addr: SocketAddr,
    mempool: Mempool<H, P>,
) -> std::io::Result<()> {
    serve_mempool_ingress_with_rng(addr, mempool, TestRng::new(0), 8).await
}

/// Serves the private local mempool HTTP ingress on `addr` with non-blocking
/// batch decoding and multi-scalar batch signature verification.
pub async fn serve_mempool_ingress_with_rng<
    H: Hasher,
    P: BatchVerifier,
    R: CryptoRng + Send + 'static,
>(
    addr: SocketAddr,
    mempool: Mempool<H, P>,
    rng: R,
    max_concurrent_batches: usize,
) -> std::io::Result<()> {
    let app = mempool_ingress_router_with_rng(mempool, rng, max_concurrent_batches);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!(%addr, max_concurrent_batches, "private local mempool ingress listening (no tx gossip)");
    axum::serve(listener, app).await
}

/// Portable on-disk devnet cluster specification.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevnetConfig {
    pub chain_id: u64,
    pub blocks_per_epoch: u64,
    pub admin_address: Address,
    pub admin_private_key_hex: String,
    /// Validator records (index, identity keys, Falcon-512 keys, p2p port).
    pub validators: Vec<DevnetNodeEntry>,
    /// Non-voting secondary indexer identity.
    pub indexer: DevnetNodeEntry,
}

/// One node entry inside [`DevnetConfig`] (Falcon-512 P2P + consensus keypair).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevnetNodeEntry {
    pub index: usize,
    pub role: NodeRole,
    pub public_key_hex: String,
    pub private_key_hex: String,
    pub p2p_port: u16,
}

/// Generates a local devnet configuration with `num_validators` voting validators,
/// 1 non-voting secondary indexer (all with Falcon-512 P2P + consensus keys),
/// and a funded Ed25519 admin account.
pub fn generate_devnet_config(
    out_dir: &Path,
    num_validators: usize,
    seed: u64,
    blocks_per_epoch: u64,
) -> anyhow::Result<DevnetConfig> {
    anyhow::ensure!(
        num_validators >= 4,
        "need at least 4 validators for BFT (3f+1)"
    );
    std::fs::create_dir_all(out_dir)?;

    let admin_signer = signing_key_from_seed(seed.wrapping_add(999_999));
    let admin_address =
        derive_address::<Sha256, curve25519::VerifyingKey>(&admin_signer.public_key());

    let mut validators = Vec::with_capacity(num_validators);
    for i in 0..num_validators {
        let falcon_signer = falcon_key_from_seed(seed.wrapping_add(10_000 + i as u64 + 1));
        let fpk = falcon_signer.public_key();
        validators.push(DevnetNodeEntry {
            index: i,
            role: NodeRole::Validator,
            public_key_hex: commonware_formatting::hex(&fpk.encode()),
            private_key_hex: commonware_formatting::hex(&falcon_signer.encode()),
            p2p_port: 20_000 + i as u16,
        });
    }

    let indexer_signer = falcon_key_from_seed(seed.wrapping_add(500_000));
    let indexer = DevnetNodeEntry {
        index: num_validators,
        role: NodeRole::SecondaryIndexer,
        public_key_hex: commonware_formatting::hex(&indexer_signer.public_key().encode()),
        private_key_hex: commonware_formatting::hex(&indexer_signer.encode()),
        p2p_port: 20_000 + num_validators as u16,
    };

    let cfg = DevnetConfig {
        chain_id: crate::types::DEFAULT_CHAIN_ID,
        blocks_per_epoch,
        admin_address,
        admin_private_key_hex: commonware_formatting::hex(&admin_signer.encode()),
        validators,
        indexer,
    };
    let path = out_dir.join("devnet.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&cfg)?)?;
    Ok(cfg)
}

/// Prunable archive configuration helper used by Marshal archives.
pub fn archive_config<C>(
    partition_prefix: &str,
    name: &str,
    page_cache: CacheRef,
    codec_config: C,
) -> prunable::Config<commonware_storage::translator::TwoCap, C> {
    prunable::Config {
        translator: commonware_storage::translator::TwoCap,
        metadata_partition: format!("{partition_prefix}-{name}-meta"),
        key_partition: format!("{partition_prefix}-{name}-keys"),
        key_page_cache: page_cache,
        value_partition: format!("{partition_prefix}-{name}-values"),
        compression: None,
        codec_config,
        items_per_section: crate::types::ITEMS_PER_SECTION,
        key_write_buffer: crate::types::IO_BUFFER_SIZE,
        value_write_buffer: crate::types::IO_BUFFER_SIZE,
        replay_buffer: crate::types::IO_BUFFER_SIZE,
    }
}

/// Parameters for initializing a single node's complete consensus + execution stack,
/// generic over the P2P/consensus signer `C`, consensus [`SchemeBuilder`] `SB`,
/// and execution-layer transaction key `TxP`.
pub struct StackParams<C, SB, M, X, S, TxP>
where
    C: Signer,
    SB: SchemeBuilder<PublicKey = C::PublicKey>,
    TxP: PublicKey,
{
    pub role: NodeRole,
    pub signer: C,
    pub scheme_builder: SB,
    pub partition_prefix: String,
    pub blocks_per_epoch: NonZeroU64,
    pub term_length: TermLength,
    pub genesis_state: GenesisState<C::PublicKey>,
    pub manager: M,
    pub blocker: X,
    pub strategy: S,
    pub page_size: NonZeroU16,
    pub page_cache_size: NonZeroUsize,
    pub mempool: Mempool<Sha256, TxP>,
    pub indexer_tx: Option<EvmIndexerSender<C::PublicKey, TxP>>,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub empty_block_delay: Duration,
}

/// Finalized-block channel sender type for the default SHA-256 + Reed-Solomon node stack.
pub type EvmIndexerSender<P, TxP = P> =
    mpsc::Sender<IndexerDelivery<Sha256, P, ReedSolomon<Sha256>, TxP>>;

/// Marshal mailbox type for the default SHA-256 + Reed-Solomon node stack.
pub type EvmMarshalMailbox<Sch, TxP = <Sch as CertificateVerifier>::PublicKey> =
    commonware_consensus::marshal::core::Mailbox<
        Sch,
        Coding<
            Block<Sha256, <Sch as CertificateVerifier>::PublicKey, ReedSolomon<Sha256>, TxP>,
            ReedSolomon<Sha256>,
            Sha256,
            <Sch as CertificateVerifier>::PublicKey,
        >,
    >;

/// Channel bundle required by [`init_node_stack`].
pub struct NodeChannels<S: Sender, R: Receiver> {
    pub vote: (S, R),
    pub certificate: (S, R),
    pub resolver: (S, R),
    pub backfill: (S, R),
    pub shards: (S, R),
    pub qmdb: (S, R),
}

/// Running actor handles and inspectable mailboxes returned by [`init_node_stack`].
pub struct StartedNodeStack<Sch, TxP = <Sch as CertificateVerifier>::PublicKey>
where
    Sch: CertificateScheme,
    TxP: PublicKey,
{
    pub handles: Vec<Handle<()>>,
    pub marshal: EvmMarshalMailbox<Sch, TxP>,
    pub finalized_tracker: FinalizedHeightTracker,
    pub provider: DynamicProvider<Sch>,
}

/// Initializes and wires all Commonware actors for either a Primary Validator
/// or a Secondary Indexer node, generic over the P2P/consensus signer `C`,
/// consensus [`SchemeBuilder`] `SB`, and execution transaction verifier `TxP`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
#[commonware_macros::boxed]
pub async fn init_node_stack<E, C, SB, TxP, M, X, S, NS, NR, Rep>(
    context: E,
    params: StackParams<C, SB, M, X, S, TxP>,
    channels: NodeChannels<NS, NR>,
    extra_reporter: Rep,
) -> StartedNodeStack<SB::Scheme, TxP>
where
    E: Spawner + Metrics + Clock + Storage + RuntimeNetwork + CryptoRng,
    C: Signer,
    SB: SchemeBuilder<PublicKey = C::PublicKey>,
    SB::Scheme: SimplexScheme<
        Commitment<
            Block<Sha256, C::PublicKey, ReedSolomon<Sha256>, TxP>,
            ReedSolomon<Sha256>,
            Sha256,
        >,
    >,
    <<SB::Scheme as CertificateVerifier>::Certificate as CodecRead>::Cfg:
        Clone + Send + Sync + 'static,
    TxP: PublicKey + BatchVerifier,
    M: P2pManager<PublicKey = C::PublicKey>,
    X: Blocker<PublicKey = C::PublicKey>,
    S: Strategy,
    NS: Sender<PublicKey = C::PublicKey>,
    NR: Receiver<PublicKey = C::PublicKey>,
    Rep: commonware_consensus::Reporter<
            Activity = commonware_consensus::marshal::Update<
                Block<Sha256, C::PublicKey, ReedSolomon<Sha256>, TxP>,
            >,
        >,
{
    type B<P, TxP> = Block<Sha256, P, ReedSolomon<Sha256>, TxP>;
    type MV<P, TxP> = Coding<B<P, TxP>, ReedSolomon<Sha256>, Sha256, P>;

    let pk = params.signer.public_key();
    let page_cache = CacheRef::new(params.page_size, params.page_cache_size);
    let io_buf = crate::types::IO_BUFFER_SIZE;
    let sync_batch = NZU64!(16);
    let epocher = FixedEpocher::new(params.blocks_per_epoch);

    // 1. Restore durable epoch committees and seed epoch 0 BEFORE opening Marshal archives,
    //    so Marshal can decode and verify stored certificates immediately on restart.
    let (mut committee_store, persisted_committees) = EpochCommitteeStore::<E, C::PublicKey>::init(
        context.child("epoch_committees"),
        format!("{}-epoch-committees", params.partition_prefix),
    )
    .await;
    committee_store
        .put(Epoch::zero(), &params.genesis_state.validators)
        .await;

    let provider = DynamicProvider::<SB::Scheme>::default();
    provider.register(
        Epoch::zero(),
        params
            .scheme_builder
            .build(params.genesis_state.validators.clone()),
    );
    for (epoch, committee) in persisted_committees {
        if epoch != Epoch::zero() {
            provider.register(epoch, params.scheme_builder.build(committee));
        }
    }

    // 2. Marshal backfill resolver + Erasure-coded shard engine.
    let resolver = marshal_resolver::init(
        context.child("marshal_resolver"),
        marshal_resolver::Config {
            public_key: pk.clone(),
            peer_provider: params.manager.clone(),
            blocker: params.blocker.clone(),
            mailbox_size: NZUsize!(128),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            priority_requests: false,
            priority_responses: false,
        },
        channels.backfill,
    );

    let (shards_engine, shards_mailbox) = shards::Engine::new(
        context.child("shards"),
        shards::Config {
            scheme_provider: provider.clone(),
            blocker: params.blocker.clone(),
            block_codec_config: (),
            strategy: params.strategy.clone(),
            mailbox_size: NZUsize!(256),
            peer_buffer_size: NZUsize!(128),
            records: NZUsize!(256),
            peer_provider: params.manager.clone(),
        },
    );
    let shards_inner = shards_engine.start(channels.shards);
    let shards_handle = context
        .child("shards_supervisor")
        .spawn(move |_| async move {
            let _ = shards_inner.await;
        });

    // 3. Marshal archives + coding Marshal actor.
    let cert_codec_cfg = params
        .scheme_builder
        .certificate_codec_config(MAX_PARTICIPANTS.get() as usize);
    let finalizations_by_height = prunable::Archive::init(
        context.child("finalizations_by_height"),
        archive_config(
            &params.partition_prefix,
            "finalizations",
            page_cache.clone(),
            cert_codec_cfg,
        ),
    )
    .await
    .expect("finalizations archive");
    let finalized_blocks = prunable::Archive::init(
        context.child("finalized_blocks"),
        archive_config(&params.partition_prefix, "blocks", page_cache.clone(), ()),
    )
    .await
    .expect("blocks archive");

    let genesis_leader = params
        .genesis_state
        .validators
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| pk.clone());
    let genesis_block = build_genesis_block::<E, Sha256, C::PublicKey, S, TxP>(
        genesis_leader,
        &params.genesis_state,
    );
    let coded_genesis = genesis_coded_block(genesis_block.clone());

    let sync_plan = SyncPlan::init(
        context.child("stateful_sync_plan"),
        params.partition_prefix.clone(),
    )
    .await;

    let (marshal_actor, marshal_mailbox, floor) =
        MarshalActor::<_, MV<C::PublicKey, TxP>, _, _, _, _, _>::init(
            context.child("marshal"),
            finalizations_by_height,
            finalized_blocks,
            marshal::Config {
                provider: provider.clone(),
                epocher: epocher.clone(),
                start: sync_plan.marshal_start(coded_genesis),
                partition_prefix: params.partition_prefix.clone(),
                mailbox_size: NZUsize!(256),
                view_retention: ViewDelta::new(64),
                prunable_items_per_section: NZU64!(512),
                page_cache: page_cache.clone(),
                replay_buffer: io_buf,
                key_write_buffer: io_buf,
                value_write_buffer: io_buf,
                block_codec_config: (),
                max_repair: NZUsize!(32),
                max_pending_acks: NZUsize!(6),
                strategy: params.strategy.clone(),
            },
        )
        .await;

    // 4. Mux the QMDB channel into 3 subchannels (accounts, storage, bytecode).
    let (qmdb_mux, mut qmdb_mux_handle) =
        Muxer::new(context.child("qmdb_mux"), channels.qmdb.0, channels.qmdb.1);
    let qmdb_mux_inner = qmdb_mux.start();
    let qmdb_mux_handle_task = context
        .child("qmdb_mux_supervisor")
        .spawn(move |_| async move {
            let _ = qmdb_mux_inner.await;
        });
    let acc_net = qmdb_mux_handle.register(0).await.expect("accounts mux");
    let sto_net = qmdb_mux_handle.register(1).await.expect("storage mux");
    let code_net = qmdb_mux_handle.register(2).await.expect("code mux");

    let (acc_res_actor, acc_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_accounts_resolver"),
        qmdb_resolver::Config {
            peer_provider: params.manager.clone(),
            blocker: params.blocker.clone(),
            database: None,
            operation_codec_config: (),
            mailbox_size: NZUsize!(64),
            me: Some(pk.clone()),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            max_serve_ops: sync_batch,
            priority_requests: false,
            priority_responses: false,
        },
    );
    let (sto_res_actor, sto_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_storage_resolver"),
        qmdb_resolver::Config {
            peer_provider: params.manager.clone(),
            blocker: params.blocker.clone(),
            database: None,
            operation_codec_config: (),
            mailbox_size: NZUsize!(64),
            me: Some(pk.clone()),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            max_serve_ops: sync_batch,
            priority_requests: false,
            priority_responses: false,
        },
    );
    let (code_res_actor, code_resolver) = qmdb_resolver::Actor::new(
        context.child("qmdb_code_resolver"),
        qmdb_resolver::Config {
            peer_provider: params.manager.clone(),
            blocker: params.blocker.clone(),
            database: None,
            operation_codec_config: ((), ()),
            mailbox_size: NZUsize!(64),
            me: Some(pk.clone()),
            fetch_timeout: NZDuration!(Duration::from_secs(2)),
            fetch_retry_delay: Duration::from_millis(100),
            max_serve_ops: sync_batch,
            priority_requests: false,
            priority_responses: false,
        },
    );
    let acc_res_handle = acc_res_actor.start(acc_net);
    let sto_res_handle = sto_res_actor.start(sto_net);
    let code_res_handle = code_res_actor.start(code_net);

    // 5. Stateful 3-QMDB application actor (created before the orchestrator so
    //    OnChainCommitteeProvider can lazily subscribe to StorageQmdb with zero cycle).
    let finalized_tracker = FinalizedHeightTracker::default();
    let evm_ctx = context.child("evm");
    let evm_metrics = crate::metrics::EvmAppMetrics::register(&evm_ctx);
    let evm_app =
        EvmApplication::<E, Sha256, SB::Scheme, ReedSolomon<Sha256>, S, TxP>::with_metrics(
            genesis_block,
            params.genesis_state.clone(),
            params.blocks_per_epoch,
            params.strategy.clone(),
            finalized_tracker.clone(),
            (params.role == NodeRole::Validator).then(|| params.mempool.clone()),
            params.indexer_tx,
            evm_metrics,
        )
        .with_term_length(params.term_length)
        .with_empty_block_delay(params.empty_block_delay);
    let cfgs: EvmDbConfigs<S> = db_configs(
        &params.partition_prefix,
        page_cache.clone(),
        params.strategy.clone(),
    );
    let (stateful_actor, stateful_mailbox) = StatefulActor::new(
        context.child("stateful"),
        StatefulConfig {
            application: evm_app,
            db_config: cfgs,
            provider: params.mempool,
            marshal: (marshal_mailbox.clone(), floor),
            mailbox_size: NZUsize!(128),
            plan: sync_plan,
            resolvers: (acc_resolver, sto_resolver, code_resolver),
            sync_config: SyncEngineConfig {
                fetch_batch_size: sync_batch,
                apply_batch_size: NZU64!(64),
                max_outstanding_requests: NZUsize!(8),
            },
            prune_config: None,
            strategy: params.strategy.clone(),
        },
    );

    // 6. On-chain committee provider + erasure-coded Marshaled + generic fixed-epoch orchestrator.
    let sub_mb = stateful_mailbox.clone();
    let committee_provider = OnChainCommitteeProvider::<E, Sha256, C::PublicKey, S>::new(
        params.genesis_state.validators,
        params.blocks_per_epoch,
        finalized_tracker.clone(),
        move || {
            let mb = sub_mb.clone();
            async move { mb.subscribe_databases().await }
        },
    );

    let marshaled_app = Marshaled::new(
        context.child("marshaled"),
        MarshaledConfig {
            application: stateful_mailbox.clone(),
            marshal: marshal_mailbox.clone(),
            shards: shards_mailbox.clone(),
            scheme_provider: provider.clone(),
            strategy: params.strategy.clone(),
            epocher,
        },
    );

    let (orchestrator_actor, orchestrator_mailbox) = orchestrator::Actor::new(
        context.child("orchestrator"),
        orchestrator::Config {
            blocker: params.blocker,
            manager: params.manager,
            provider: provider.clone(),
            committee_store,
            committee_provider,
            scheme_builder: params.scheme_builder,
            marshal: marshal_mailbox.clone(),
            application: marshaled_app,
            strategy: params.strategy,
            simplex: orchestrator::SimplexConfig {
                elector: stable_leader_elector::<Sha256>(
                    params.term_length,
                    DEFAULT_STALL_TIMEOUT,
                    if params.term_length.get() >= 16 {
                        ViewDelta::new(8)
                    } else if params.term_length.get() >= 8 {
                        ViewDelta::new(4)
                    } else {
                        DEFAULT_OPTIMISTIC_VIEWS
                    },
                ),
                mailbox_size: NZUsize!(128),
                replay_buffer: io_buf,
                write_buffer: io_buf,
                page_cache,
                leader_timeout: params.leader_timeout,
                certification_timeout: params.certification_timeout,
                timeout_retry: Duration::from_millis(500),
                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                fetch_retry_delay: Duration::from_secs(1),
                view_retention: ViewDelta::new(64),
                skip: SkipPolicy::Enabled {
                    timeout: Duration::from_secs(5),
                    budget: SkipBudget::Participants,
                },
                forward: ForwardPolicy::Disabled,
                track_historical_votes: false,
            },
            blocks_per_epoch: params.blocks_per_epoch,
            mailbox_size: NZUsize!(128),
            partition_prefix: format!("{}-orchestrator", params.partition_prefix),
        },
    );
    let orchestrator_handle =
        orchestrator_actor.start(channels.vote, channels.certificate, channels.resolver);

    let reporters = Reporters::from((
        extra_reporter,
        Reporters::from((stateful_mailbox, orchestrator_mailbox)),
    ));
    let marshal_handle = marshal_actor.start(reporters, shards_mailbox, resolver);
    // Seed FinalizedHeightTracker from persisted processed tip so restarts right at
    // an epoch boundary never stall waiting for an already-applied height.
    if let Some(processed) = marshal_mailbox.get_processed().await {
        finalized_tracker.advance(processed.height());
    }
    let stateful_handle = stateful_actor.start();

    StartedNodeStack {
        handles: vec![
            shards_handle,
            qmdb_mux_handle_task,
            acc_res_handle,
            sto_res_handle,
            code_res_handle,
            orchestrator_handle,
            marshal_handle,
            stateful_handle,
        ],
        marshal: marshal_mailbox,
        finalized_tracker,
        provider,
    }
}

/// Helper to build a default [`Mempool`] from [`GenesisState`].
pub fn default_mempool_for_genesis<H: Hasher, P: PublicKey, TxP: PublicKey>(
    genesis: &GenesisState<P>,
) -> Mempool<H, TxP> {
    Mempool::new(MempoolConfig::default_for_chain(
        genesis.chain_id,
        genesis.base_fee,
        genesis.block_gas_limit,
    ))
}

/// Launches a standalone [`ExowarePublisher`] task on Commonware's runtime
/// consuming finalized blocks emitted by a Secondary Indexer node.
pub fn spawn_exoware_indexer<E, H, P, C, TxP>(
    context: E,
    exoware_url: &str,
    chain_id: u64,
    rx: mpsc::Receiver<IndexerDelivery<H, P, C, TxP>>,
) -> Handle<()>
where
    E: Spawner + Clock + Metrics,
    H: Hasher,
    P: PublicKey,
    C: commonware_coding::Scheme,
    TxP: PublicKey,
{
    let metrics = crate::metrics::IndexerMetrics::register(&context);
    spawn_exoware_indexer_with_metrics(context, exoware_url, None, chain_id, metrics, rx)
}

/// Launches a standalone [`ExowarePublisher`] task on Commonware's runtime
/// wired to registered [`crate::metrics::IndexerMetrics`] and an optional API key.
pub fn spawn_exoware_indexer_with_metrics<E, H, P, C, TxP>(
    context: E,
    exoware_url: &str,
    exoware_api_key: Option<&str>,
    chain_id: u64,
    metrics: crate::metrics::IndexerMetrics,
    rx: mpsc::Receiver<IndexerDelivery<H, P, C, TxP>>,
) -> Handle<()>
where
    E: Spawner + Clock,
    H: Hasher,
    P: PublicKey,
    C: commonware_coding::Scheme,
    TxP: PublicKey,
{
    let publisher =
        ExowarePublisher::with_metrics_and_key(exoware_url, exoware_api_key, chain_id, metrics);
    context
        .child("indexer_publisher")
        .spawn(move |ctx| async move {
            publisher.run_loop(ctx, rx).await;
        })
}

/// Standard P2P channel table for both real and simulated networks.
pub fn standard_channels(quota: Quota) -> Vec<(u64, Quota)> {
    vec![
        (VOTE_CHANNEL, quota),
        (CERTIFICATE_CHANNEL, quota),
        (RESOLVER_CHANNEL, quota),
        (BACKFILL_CHANNEL, quota),
        (SHARDS_CHANNEL, quota),
        (QMDB_CHANNEL, quota),
    ]
}

/// Default Genesis funding helper for local devnets (1,000,000 ETH to admin).
pub fn default_genesis_state_from_devnet(
    cfg: &DevnetConfig,
) -> anyhow::Result<GenesisState<FalconValidatorKey>> {
    let mut keys = Vec::with_capacity(cfg.validators.len());
    for v in &cfg.validators {
        let raw_falcon = commonware_formatting::from_hex(&v.public_key_hex)
            .ok_or_else(|| anyhow::anyhow!("invalid validator Falcon-512 pubkey hex"))?;
        let falcon_pk = FalconValidatorKey::decode(Copying(raw_falcon.as_slice()))?;
        keys.push(falcon_pk);
    }
    let committee = Set::try_from(keys)
        .map_err(|_| anyhow::anyhow!("duplicate Falcon-512 validator key in devnet"))?;
    let one_million_eth = U256::from(1_000_000u64) * U256::from(10u64).pow(U256::from(18u64));
    let mut gs = GenesisState::new(
        cfg.admin_address,
        committee,
        vec![(cfg.admin_address, one_million_eth)],
    );
    gs.chain_id = cfg.chain_id;
    Ok(gs)
}

/// Default epoch length helper.
pub const fn default_blocks_per_epoch() -> NonZeroU64 {
    DEFAULT_BLOCKS_PER_EPOCH
}

/// Default P2P quota helper.
pub const fn default_p2p_quota() -> Quota {
    Quota::per_second(NZU32!(8_192))
}

/// Wraps any P2P [`P2pManager`] so configured non-voting secondary nodes
/// (such as the Secondary Indexer or standby validators) remain tracked in the
/// secondary peer set across every fixed-epoch committee transition.
#[derive(Clone, Debug)]
pub struct ObserverAwareManager<M, P: PublicKey> {
    inner: M,
    observers: Set<P>,
}

impl<M, P: PublicKey> ObserverAwareManager<M, P> {
    /// Creates a manager wrapper that preserves `observers` as secondary peers.
    pub const fn new(inner: M, observers: Set<P>) -> Self {
        Self { inner, observers }
    }
}

impl<M, P> PeerProvider for ObserverAwareManager<M, P>
where
    M: PeerProvider<PublicKey = P>,
    P: PublicKey,
{
    type PublicKey = P;

    async fn peer_set(&mut self, id: u64) -> Option<TrackedPeers<Self::PublicKey>> {
        self.inner.peer_set(id).await
    }

    async fn subscribe(&mut self) -> commonware_p2p::PeerSetSubscription<Self::PublicKey> {
        self.inner.subscribe().await
    }
}

impl<M, P> P2pManager for ObserverAwareManager<M, P>
where
    M: P2pManager<PublicKey = P>,
    P: PublicKey,
{
    fn track<R>(&mut self, id: u64, peers: R) -> commonware_actor::Feedback
    where
        R: Into<TrackedPeers<Self::PublicKey>> + Send,
    {
        let peers = peers.into();
        let merged_secondary =
            Set::from_iter_dedup(peers.secondary.iter().chain(self.observers.iter()).cloned());
        let expanded = TrackedPeers::new(peers.primary, merged_secondary);
        self.inner.track(id, expanded)
    }
}

struct NoopMarshalReporter<P: PublicKey, TxP: PublicKey>(PhantomData<(P, TxP)>);

impl<P: PublicKey, TxP: PublicKey> Default for NoopMarshalReporter<P, TxP> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

impl<P: PublicKey, TxP: PublicKey> Clone for NoopMarshalReporter<P, TxP> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}

impl<P: PublicKey, TxP: PublicKey> commonware_consensus::Reporter for NoopMarshalReporter<P, TxP> {
    type Activity =
        commonware_consensus::marshal::Update<Block<Sha256, P, ReedSolomon<Sha256>, TxP>>;

    fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
        use commonware_utils::Acknowledgement as _;
        if let commonware_consensus::marshal::Update::Block(_, ack) = activity {
            ack.acknowledge();
        }
        commonware_actor::Feedback::Ok
    }
}

fn parse_log_level(level: &str) -> tracing::Level {
    match level.to_ascii_lowercase().as_str() {
        "trace" => tracing::Level::TRACE,
        "debug" => tracing::Level::DEBUG,
        "warn" | "warning" => tracing::Level::WARN,
        "error" => tracing::Level::ERROR,
        _ => tracing::Level::INFO,
    }
}

/// Computes the maximum P2P message size for any consensus scheme `Sch`,
/// peer identity key `P`, and execution transaction public key `TxP`.
pub fn p2p_max_message_size<P, Sch, TxP>() -> u32
where
    P: PublicKey,
    TxP: PublicKey,
    Sch: SimplexScheme<
            Commitment<Block<Sha256, P, ReedSolomon<Sha256>, TxP>, ReedSolomon<Sha256>, Sha256>,
            PublicKey = P,
        >,
{
    type B<P, TxP> = Block<Sha256, P, ReedSolomon<Sha256>, TxP>;
    type MV<P, TxP> = Coding<B<P, TxP>, ReedSolomon<Sha256>, Sha256, P>;

    let participants = MAX_PARTICIPANTS.get();
    let qmdb = qmdb_resolver::max_payload_size::<
        commonware_storage::mmr::Family,
        commonware_cryptography::sha256::Digest,
    >(NZU64!(16), 32 * 1024);
    let simplex_payload = simplex::max_payload_size::<
        Sch,
        Commitment<B<P, TxP>, ReedSolomon<Sha256>, Sha256>,
    >(participants);
    commonware_p2p::max_message_size([
        commonware_p2p::utils::mux::prefixed(simplex_payload),
        marshal::max_payload_size::<MV<P, TxP>, Sch>(participants, &()),
        commonware_p2p::utils::mux::prefixed(qmdb),
    ])
}

/// Launches a configured node (`Validator`, `SecondaryIndexer`, `ExowareSimulator`,
/// or `Rpc`) from a YAML [`crate::deploy::NodeConfig`] plus either `hosts.yaml`
/// (`commonware-deployer` remote mode) or `peers.yaml` (local mode).
pub fn run_configured_node(
    cfg: crate::deploy::NodeConfig,
    hosts: Option<commonware_deployer::aws::Hosts>,
    peers: Option<crate::deploy::PeersFile>,
) -> anyhow::Result<()> {
    use crate::deploy::{DeploymentRole, resolve_host_ip};
    use commonware_runtime::{
        Runner as _, Supervisor as _,
        tokio::{self as cw_tokio, telemetry::Logs},
    };
    use std::net::{IpAddr, Ipv4Addr};

    match cfg.role.clone() {
        DeploymentRole::ExowareSimulator {
            port,
            max_open_files,
        } => {
            std::fs::create_dir_all(&cfg.storage_dir)?;
            let runtime_cfg = cw_tokio::Config::new()
                .with_worker_threads(cfg.worker_threads.max(2))
                .with_storage_directory(cfg.storage_dir.join("runtime"));
            let runner = cw_tokio::Runner::new(runtime_cfg);
            let metrics_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.metrics_port);
            let log_level = parse_log_level(&cfg.log_level);
            let log_json = cfg.log_json;
            let data_dir = cfg.storage_dir.join("rocksdb");
            runner.start(move |context| async move {
                cw_tokio::telemetry::init(
                    context.child("telemetry"),
                    Logs {
                        level: log_level,
                        json: log_json,
                    },
                    Some(metrics_addr),
                    None,
                );
                std::fs::create_dir_all(&data_dir).expect("create exoware data dir");
                exoware_simulator::server::run(&data_dir, port, max_open_files)
                    .await
                    .expect("exoware simulator exited with error");
            });
            Ok(())
        }
        DeploymentRole::Rpc {
            listen_port,
            exoware_url,
            exoware_api_key,
            exoware_host,
            exoware_port,
            mempool_url,
            mempool_host,
            mempool_port,
        } => {
            let resolved_exoware = match exoware_url {
                Some(u) => u,
                None => {
                    let host_name = exoware_host.as_deref().unwrap_or("exoware");
                    let ip = resolve_host_ip(host_name, hosts.as_ref(), peers.as_ref())
                        .ok_or_else(|| {
                            anyhow::anyhow!("unable to resolve Exoware host '{host_name}'")
                        })?;
                    format!("http://{ip}:{exoware_port}")
                }
            };
            let resolved_mempool = mempool_url.or_else(|| {
                mempool_host.and_then(|host_name| {
                    resolve_host_ip(&host_name, hosts.as_ref(), peers.as_ref())
                        .map(|ip| format!("http://{ip}:{mempool_port}/tx"))
                })
            });

            std::fs::create_dir_all(&cfg.storage_dir)?;
            let runtime_cfg = cw_tokio::Config::new()
                .with_worker_threads(cfg.worker_threads.max(2))
                .with_storage_directory(cfg.storage_dir.join("runtime"));
            let runner = cw_tokio::Runner::new(runtime_cfg);
            let metrics_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.metrics_port);
            let rpc_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), listen_port);
            let log_level = parse_log_level(&cfg.log_level);
            let log_json = cfg.log_json;
            let chain_id = cfg.chain_id;
            let traces_cfg = hosts.as_ref().map(|h| cw_tokio::tracing::Config {
                endpoint: format!(
                    "http://{}:{}/v1/traces",
                    h.monitoring.private,
                    commonware_deployer::aws::TRACES_PORT
                ),
                name: cfg.name.clone(),
                rate: commonware_utils::probability!(0.1),
            });
            runner.start(move |context| async move {
                cw_tokio::telemetry::init(
                    context.child("telemetry"),
                    Logs {
                        level: log_level,
                        json: log_json,
                    },
                    Some(metrics_addr),
                    traces_cfg,
                );
                let mut rpc_cfg = crate::rpc::RpcConfig::new(resolved_exoware);
                rpc_cfg.exoware_api_key = exoware_api_key;
                rpc_cfg.chain_id = chain_id;
                rpc_cfg.mempool_ingress_url = resolved_mempool;

                let rpc_metrics = crate::metrics::RpcMetrics::register(&context);
                let state = crate::rpc::RpcState::with_metrics(rpc_cfg, rpc_metrics);
                let app = crate::rpc::rpc_router(state);
                let listener = tokio::net::TcpListener::bind(rpc_addr)
                    .await
                    .expect("bind JSON-RPC listener");
                info!(%rpc_addr, %metrics_addr, "standalone Ethereum JSON-RPC server listening");
                axum::serve(listener, app)
                    .await
                    .expect("JSON-RPC server exited");
            });
            Ok(())
        }
        DeploymentRole::Validator {
            private_key_hex,
            p2p_port,
            mempool_http_port,
        } => run_p2p_node(
            cfg,
            hosts,
            peers,
            NodeRole::Validator,
            private_key_hex,
            p2p_port,
            mempool_http_port,
            None,
            None,
        ),
        DeploymentRole::SecondaryIndexer {
            private_key_hex,
            p2p_port,
            exoware_url,
            exoware_api_key,
            exoware_host,
            exoware_port,
        } => {
            let resolved_exoware = match exoware_url {
                Some(u) => u,
                None => {
                    let host_name = exoware_host.as_deref().unwrap_or("exoware");
                    let ip = resolve_host_ip(host_name, hosts.as_ref(), peers.as_ref())
                        .ok_or_else(|| {
                            anyhow::anyhow!("unable to resolve Exoware host '{host_name}'")
                        })?;
                    format!("http://{ip}:{exoware_port}")
                }
            };
            run_p2p_node(
                cfg,
                hosts,
                peers,
                NodeRole::SecondaryIndexer,
                private_key_hex,
                p2p_port,
                None,
                Some(resolved_exoware),
                exoware_api_key,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_p2p_node(
    cfg: crate::deploy::NodeConfig,
    hosts: Option<commonware_deployer::aws::Hosts>,
    peers: Option<crate::deploy::PeersFile>,
    role: NodeRole,
    private_key_hex: String,
    p2p_port: u16,
    mempool_http_port: Option<u16>,
    exoware_url: Option<String>,
    exoware_api_key: Option<String>,
) -> anyhow::Result<()> {
    use crate::deploy::resolve_host_ip;
    use commonware_cryptography::{ChaCha20Poly1305, ml_kem::MlKem768};
    use commonware_p2p::{
        Ingress,
        authenticated::{self, discovery},
    };
    use commonware_runtime::{
        Runner as _, Strategizer as _, Supervisor as _,
        tokio::{self as cw_tokio, telemetry::Logs, tracing as cw_tracing},
    };
    use commonware_stream::{
        cups::{self, Cups},
        sake::{self, Sake},
    };
    use std::net::{IpAddr, Ipv4Addr};

    let raw_sk = commonware_formatting::from_hex(&private_key_hex)
        .ok_or_else(|| anyhow::anyhow!("invalid Falcon-512 private_key_hex"))?;
    let signer = falcon::PrivateKey::<Falcon512>::decode(Copying(raw_sk.as_slice()))?;
    let local_pk = signer.public_key();

    let committee = cfg.validator_committee()?;
    let validators = cfg.validator_pubkeys()?;
    let secondaries = cfg.secondary_pubkeys()?;
    let secondary_set = Set::from_iter_dedup(secondaries.iter().map(|(_, pk)| pk.clone()));
    let all_peers: Vec<(String, FalconValidatorKey)> =
        validators.into_iter().chain(secondaries).collect();
    let all_pks: Vec<FalconValidatorKey> = all_peers.iter().map(|(_, pk)| pk.clone()).collect();

    let local_ip = resolve_host_ip(&cfg.name, hosts.as_ref(), peers.as_ref())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let local_p2p_addr = peers
        .as_ref()
        .and_then(|p| p.p2p.get(&cfg.name).copied())
        .unwrap_or_else(|| SocketAddr::new(local_ip, p2p_port));
    let listen_addr = if hosts.is_some() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p2p_port)
    } else {
        local_p2p_addr
    };

    let mut bootstrappers = Vec::new();
    for (peer_name, peer_pk) in &all_peers {
        if *peer_pk == local_pk {
            continue;
        }
        let addr = peers
            .as_ref()
            .and_then(|p| p.p2p.get(peer_name).copied())
            .or_else(|| {
                resolve_host_ip(peer_name, hosts.as_ref(), peers.as_ref())
                    .map(|ip| SocketAddr::new(ip, p2p_port))
            });
        if let Some(sock) = addr {
            bootstrappers.push((peer_pk.clone(), Ingress::Socket(sock)));
        }
    }

    let one_million_eth = U256::from(1_000_000u64) * U256::from(10u64).pow(U256::from(18u64));
    let mut genesis_state = GenesisState::new(
        cfg.admin_address,
        committee,
        vec![(cfg.admin_address, one_million_eth)],
    );
    genesis_state.chain_id = cfg.chain_id;
    genesis_state.block_gas_limit = cfg.block_gas_limit;

    let blocks_per_epoch = NonZeroU64::new(cfg.blocks_per_epoch)
        .ok_or_else(|| anyhow::anyhow!("blocks_per_epoch must be non-zero"))?;
    let term_length = TermLength::new(
        std::num::NonZeroU32::new(cfg.leader_term_views)
            .filter(|v| v.get() >= 2)
            .ok_or_else(|| anyhow::anyhow!("leader_term_views must be at least 2"))?,
    );
    let rayon_threads = NonZeroUsize::new(cfg.rayon_threads.max(1)).expect("non-zero");
    std::fs::create_dir_all(&cfg.storage_dir)?;
    let runtime_cfg = cw_tokio::Config::new()
        .with_worker_threads(cfg.worker_threads.max(2))
        .with_storage_directory(cfg.storage_dir.join("runtime"));
    let runner = cw_tokio::Runner::new(runtime_cfg);

    let metrics_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), cfg.metrics_port);
    let traces_cfg = hosts.as_ref().map(|h| cw_tracing::Config {
        endpoint: format!(
            "http://{}:{}/v1/traces",
            h.monitoring.private,
            commonware_deployer::aws::TRACES_PORT
        ),
        name: cfg.name.clone(),
        rate: commonware_utils::probability!(0.25),
    });
    let log_level = parse_log_level(&cfg.log_level);
    let log_json = cfg.log_json;
    let is_remote = hosts.is_some();
    let max_peers_per_set = authenticated::peer_set_limit(&all_pks, &local_pk);

    runner.start(move |context| async move {
        cw_tokio::telemetry::init(
            context.child("telemetry"),
            Logs {
                level: log_level,
                json: log_json,
            },
            Some(metrics_addr),
            traces_cfg,
        );

        let handshake = Cups::<_, ChaCha20Poly1305>::new(
            Sake {
                name: local_pk.clone(),
                signer: signer.clone(),
                kem: MlKem768,
                synchrony_bound: Duration::from_secs(5),
                max_handshake_age: Duration::from_secs(10),
                version: sake::Version::V1,
            },
            cups::Version::V1,
        );
        let max_msg_size = p2p_max_message_size::<
            FalconValidatorKey,
            FalconConsensusScheme,
            curve25519::VerifyingKey,
        >();
        let p2p_cfg = if is_remote {
            discovery::Config::recommended(
                handshake,
                crate::types::P2P_NAMESPACE,
                listen_addr,
                Ingress::Socket(local_p2p_addr),
                bootstrappers,
                max_peers_per_set,
                max_msg_size,
                crate::types::MAILBOX_SIZE,
            )
        } else {
            discovery::Config::local(
                handshake,
                crate::types::P2P_NAMESPACE,
                listen_addr,
                Ingress::Socket(local_p2p_addr),
                bootstrappers,
                max_peers_per_set,
                max_msg_size,
                crate::types::MAILBOX_SIZE,
            )
        };

        let (mut p2p, oracle) = discovery::Network::new(context.child("network"), p2p_cfg);
        let quota = default_p2p_quota();
        let node_channels = NodeChannels {
            vote: p2p.register(VOTE_CHANNEL, quota),
            certificate: p2p.register(CERTIFICATE_CHANNEL, quota),
            resolver: p2p.register(RESOLVER_CHANNEL, quota),
            backfill: p2p.register(BACKFILL_CHANNEL, quota),
            shards: p2p.register(SHARDS_CHANNEL, quota),
            qmdb: p2p.register(QMDB_CHANNEL, quota),
        };
        let p2p_handle = p2p.start();

        let mempool_ctx = context.child("mempool");
        let mempool_metrics = crate::metrics::MempoolMetrics::register(&mempool_ctx);
        let mempool = Mempool::<Sha256, curve25519::VerifyingKey>::with_metrics(
            MempoolConfig::default_for_chain(
                genesis_state.chain_id,
                genesis_state.base_fee,
                genesis_state.block_gas_limit,
            ),
            mempool_metrics,
        );

        let strategy = context.strategy(rayon_threads);

        if role == NodeRole::Validator
            && let Some(http_port) = mempool_http_port
        {
            let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), http_port);
            let mp = mempool.clone();
            let ingress_concurrency = rayon_threads.get().clamp(4, 12);
            context.child("mempool_http").spawn(move |ctx| async move {
                if let Err(err) =
                    serve_mempool_ingress_with_rng(bind, mp, ctx, ingress_concurrency).await
                {
                    tracing::error!(?err, "private mempool HTTP ingress exited");
                }
            });
        }

        let (indexer_tx, idx_handle) = if role == NodeRole::SecondaryIndexer {
            let url = exoware_url.expect("secondary indexer requires resolved exoware_url");
            let idx_ctx = context.child("indexer");
            let idx_metrics = crate::metrics::IndexerMetrics::register(&idx_ctx);
            let (tx, rx) = mpsc::channel(64);
            let publisher = ExowarePublisher::with_metrics_and_key(
                &url,
                exoware_api_key.as_deref(),
                genesis_state.chain_id,
                idx_metrics,
            )
            .with_strategy(strategy.clone());
            let handle = idx_ctx
                .child("indexer_publisher")
                .spawn(move |ctx| async move {
                    Box::pin(publisher.run_loop(ctx, rx)).await;
                });
            (Some(tx), Some(handle))
        } else {
            (None, None)
        };

        let scheme_builder =
            FalconSchemeBuilder::new((role == NodeRole::Validator).then_some(signer.clone()));
        let manager = ObserverAwareManager::new(oracle.clone(), secondary_set);
        let stack = init_node_stack(
            context,
            StackParams {
                role,
                signer,
                scheme_builder,
                partition_prefix: cfg.name.clone(),
                blocks_per_epoch,
                term_length,
                genesis_state,
                manager,
                blocker: oracle,
                strategy,
                page_size: crate::types::PAGE_SIZE,
                page_cache_size: NZUsize!(131_072),
                mempool,
                indexer_tx,
                leader_timeout: Duration::from_secs(2),
                certification_timeout: Duration::from_secs(4),
                empty_block_delay: Duration::from_millis(25),
            },
            node_channels,
            NoopMarshalReporter::default(),
        )
        .await;

        let mut handles = stack.handles;
        handles.push(p2p_handle);
        if let Some(h) = idx_handle {
            handles.push(h);
        }
        let _ = Handle::select(handles).await;
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{ChaCha20Poly1305, ml_kem::MlKem768};
    use commonware_p2p::{Ingress, Recipients, authenticated::discovery};
    use commonware_runtime::{Runner as _, Supervisor as _, deterministic};
    use commonware_stream::{
        cups::{self, Cups},
        sake::{self, Sake},
    };
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn pq_p2p_falcon_mlkem768_handshake_and_delivery() {
        let executor = deterministic::Runner::seeded(42);
        executor.start(|context| async move {
            let sk0 = falcon_key_from_seed(1);
            let sk1 = falcon_key_from_seed(2);
            let pk0 = sk0.public_key();
            let pk1 = sk1.public_key();
            let addr0 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30_000);
            let addr1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30_001);

            let make_cfg = |sk: &falcon::PrivateKey<Falcon512>,
                            listen: SocketAddr,
                            boot: Vec<(FalconValidatorKey, Ingress)>| {
                let handshake = Cups::<_, ChaCha20Poly1305>::new(
                    Sake {
                        name: sk.public_key(),
                        signer: sk.clone(),
                        kem: MlKem768,
                        synchrony_bound: Duration::from_secs(5),
                        max_handshake_age: Duration::from_secs(10),
                        version: sake::Version::V1,
                    },
                    cups::Version::V1,
                );
                discovery::Config::local(
                    handshake,
                    crate::types::P2P_NAMESPACE,
                    listen,
                    Ingress::Socket(listen),
                    boot,
                    NZUsize!(4),
                    p2p_max_message_size::<
                        FalconValidatorKey,
                        FalconConsensusScheme,
                        curve25519::VerifyingKey,
                    >(),
                    crate::types::MAILBOX_SIZE,
                )
            };

            let (mut net0, mut oracle0) = discovery::Network::new(
                context.child("node0"),
                make_cfg(&sk0, addr0, vec![(pk1.clone(), Ingress::Socket(addr1))]),
            );
            let (mut net1, mut oracle1) = discovery::Network::new(
                context.child("node1"),
                make_cfg(&sk1, addr1, vec![(pk0.clone(), Ingress::Socket(addr0))]),
            );

            let quota = default_p2p_quota();
            let (mut tx0, _rx0) = net0.register(VOTE_CHANNEL, quota);
            let (_tx1, mut rx1) = net1.register(VOTE_CHANNEL, quota);
            let _h0 = net0.start();
            let _h1 = net1.start();

            let peers = Set::from_iter_dedup([pk0.clone(), pk1.clone()]);
            let _ = oracle0.track(0, TrackedPeers::primary(peers.clone()));
            let _ = oracle1.track(0, TrackedPeers::primary(peers));

            // Periodically send until the PQ Falcon-512 + ML-KEM-768 handshake completes
            // and node1 receives the authenticated, ML-KEM-768-encrypted message.
            let payload = b"post-quantum-p2p-ok";
            let pk1_send = pk1.clone();
            let sender_handle = context.child("sender").spawn(move |ctx| async move {
                loop {
                    let _ = tx0.send(Recipients::One(pk1_send.clone()), payload.as_slice(), true);
                    ctx.sleep(Duration::from_millis(100)).await;
                }
            });

            let (from, got) = rx1.recv().await.expect("recv");
            sender_handle.abort();
            assert_eq!(from, pk0);
            assert_eq!(got.as_ref(), payload.as_slice());
        });
    }
}
