//! Deterministic multi-validator & secondary-indexer simulation suite using
//! `commonware-glue::simulate`.
//!
//! Validates end-to-end:
//! - Erasure-coded Falcon-512 Simplex (`Coding` + `ReedSolomon` + `shards::Engine` + `Marshaled`)
//! - Stable leaders (`RoundRobin::with_term`)
//! - Fixed-epoch committee transitions without DKG
//! - 3-QMDB state layer (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`) via `glue::stateful`
//! - Pre-warmed QMDB execution + `O(T + A)` parallel wave execution
//! - On-chain Validator Set Precompile governance (admin-only mutations, admin transfer,
//!   unchanged-epoch stability, and live Falcon-512 committee rotation at epoch boundaries)
//! - Non-voting Secondary Indexer node (Constantinople pattern) verifying and capturing
//!   every finalized block and state diff
//! - Validator crash & restart recovery across epoch boundaries

use crate::{
    consensus::{
        DynamicProvider, FalconConsensusScheme, FalconSchemeBuilder, FalconValidatorKey,
        FinalizedBlockEvent, GenesisState,
    },
    evm::{IValidatorManager, VALIDATOR_PRECOMPILE_ADDRESS},
    node::{
        NodeChannels, NodeRole, ObserverAwareManager, StackParams, default_mempool_for_genesis,
        init_node_stack, standard_channels,
    },
    types::{
        AccessListEntry, AccessMode, Block, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, MAX_PARTICIPANTS,
        ReceiptStatus, SignedTx, UnsignedTx, derive_address,
    },
};
use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::SolCall as _;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_coding::ReedSolomon;
use commonware_consensus::{
    Heightable as _,
    marshal::{self, coding::Coding},
    simplex,
    types::{Epoch, coding::Commitment},
};
use commonware_cryptography::{
    Sha256, Signer as _,
    certificate::{Provider as _, Scheme as _},
    ed25519,
    falcon::{self, Falcon512},
};
use commonware_glue::{
    simulate::{
        action::Crash,
        engine::{EngineDefinition, InitContext},
        exit::ProcessedHeightAtLeast,
        plan::PlanBuilder,
        processed::ProcessedHeight,
        reporter::MonitorReporter,
    },
    stateful::db::p2p as qmdb_resolver,
};
use commonware_p2p::{max_message_size, simulated::Link, utils::mux::prefixed};
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_runtime::{Handle, Quota, Spawner, Supervisor as _, deterministic};
use commonware_storage::mmr;
use commonware_utils::{
    NZU16, NZU32, NZU64, NZUsize, channel::mpsc, ordered::Set, probability, sync::Mutex,
    vec::NonEmptyVec,
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    num::NonZeroU64,
    sync::Arc,
    time::Duration,
};

type SimBlock = Block<Sha256, FalconValidatorKey, ReedSolomon<Sha256>, ed25519::PublicKey>;
type SimCoding = Coding<SimBlock, ReedSolomon<Sha256>, Sha256, FalconValidatorKey>;
type SimEvent =
    FinalizedBlockEvent<Sha256, FalconValidatorKey, ReedSolomon<Sha256>, ed25519::PublicKey>;

const SIM_QUOTA: Quota = Quota::per_second(NZU32!(4_096));

fn sim_falcon_key(seed: u64) -> falcon::PrivateKey<Falcon512> {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    falcon::PrivateKey::<Falcon512>::decode(Copying(bytes.as_slice()))
        .expect("32-byte falcon-512 seed")
}

/// Per-node inspectable state tracked during simulation runs.
#[derive(Clone)]
struct SimNodeState {
    public_key: FalconValidatorKey,
    tracker: crate::consensus::FinalizedHeightTracker,
}

impl PartialEq for SimNodeState {
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
    }
}

impl ProcessedHeight for SimNodeState {
    async fn processed_height(&self) -> u64 {
        self.tracker.current().get()
    }
}

#[derive(Clone, Default)]
struct AckOnlyReporter;

impl commonware_consensus::Reporter for AckOnlyReporter {
    type Activity = marshal::Update<SimBlock>;

    fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
        use commonware_utils::Acknowledgement as _;
        if let marshal::Update::Block(_, ack) = activity {
            ack.acknowledge();
        }
        commonware_actor::Feedback::Ok
    }
}

struct SimNodeEngine {
    context: deterministic::Context,
    handles: Vec<Handle<()>>,
}

/// Deterministic multi-node simulation engine built on `glue::simulate::EngineDefinition`.
type RootPair = (
    commonware_cryptography::sha256::Digest,
    commonware_cryptography::sha256::Digest,
);

#[derive(Clone)]
struct EvmSimEngine<S: Strategy> {
    falcon_signers: Vec<falcon::PrivateKey<Falcon512>>,
    participants: Vec<FalconValidatorKey>,
    /// Index of the non-voting Secondary Indexer node, if enabled.
    indexer_index: Option<usize>,
    observers: Set<FalconValidatorKey>,
    blocks_per_epoch: NonZeroU64,
    genesis_state: GenesisState<FalconValidatorKey>,
    mempools: Arc<
        Mutex<BTreeMap<FalconValidatorKey, crate::mempool::Mempool<Sha256, ed25519::PublicKey>>>,
    >,
    /// Transactions pre-seeded into every voting validator's closed local mempool.
    initial_txs: Arc<Vec<SignedTx<ed25519::PublicKey>>>,
    /// Finalized blocks captured by the Secondary Indexer node.
    indexed_events: Arc<Mutex<Vec<SimEvent>>>,
    /// Finalized QMDB roots captured by every node (for agreement assertions).
    validator_roots: Arc<Mutex<BTreeMap<(usize, u64), RootPair>>>,
    /// Latest scheme provider per node index (for inspecting epoch committee transitions).
    providers: Arc<Mutex<BTreeMap<usize, DynamicProvider<FalconConsensusScheme>>>>,
    /// Caller-provided parallel strategy shared across all blocks and nodes.
    strategy: S,
}

impl<S: Strategy> EvmSimEngine<S> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        seed: u64,
        initial_committee: usize,
        standby_validators: usize,
        include_indexer: bool,
        blocks_per_epoch: NonZeroU64,
        admin: Address,
        balances: Vec<(Address, U256)>,
        initial_txs: Vec<SignedTx<ed25519::PublicKey>>,
        strategy: S,
    ) -> Self {
        let total_validators = initial_committee + standby_validators;
        let total_nodes = total_validators + usize::from(include_indexer);
        let falcon_signers: Vec<falcon::PrivateKey<Falcon512>> = (0..total_nodes)
            .map(|i| sim_falcon_key(seed.wrapping_add(10_000 + i as u64 + 1)))
            .collect();
        let participants: Vec<FalconValidatorKey> =
            falcon_signers.iter().map(|s| s.public_key()).collect();
        let committee = Set::try_from(participants[..initial_committee].to_vec())
            .expect("initial Falcon-512 simulation committee");

        // Standby validators + secondary indexer stay tracked as secondary peers so they
        // can observe blocks and join on-chain on the next fixed epoch boundary.
        let observer_list: Vec<FalconValidatorKey> = participants[initial_committee..].to_vec();
        let observers = Set::from_iter_dedup(observer_list);
        let indexer_index = include_indexer.then_some(total_validators);

        let genesis_state = GenesisState::new(admin, committee, balances);

        Self {
            falcon_signers,
            participants,
            indexer_index,
            observers,
            blocks_per_epoch,
            genesis_state,
            mempools: Arc::new(Mutex::new(BTreeMap::new())),
            initial_txs: Arc::new(initial_txs),
            indexed_events: Arc::new(Mutex::new(Vec::new())),
            validator_roots: Arc::new(Mutex::new(BTreeMap::new())),
            providers: Arc::new(Mutex::new(BTreeMap::new())),
            strategy,
        }
    }
}

impl<S: Strategy> EngineDefinition for EvmSimEngine<S> {
    type PublicKey = FalconValidatorKey;
    type Engine = SimNodeEngine;
    type State = SimNodeState;

    fn participants(&self) -> Vec<Self::PublicKey> {
        self.participants.clone()
    }

    fn channels(&self) -> Vec<(u64, Quota)> {
        standard_channels(SIM_QUOTA)
    }

    fn max_message_size(&self) -> u32 {
        let participants = MAX_PARTICIPANTS.get();
        let qmdb = qmdb_resolver::max_payload_size::<
            mmr::Family,
            commonware_cryptography::sha256::Digest,
        >(NZU64!(16), 32 * 1024);
        let simplex_payload = simplex::max_payload_size::<
            FalconConsensusScheme,
            Commitment<SimBlock, ReedSolomon<Sha256>, Sha256>,
        >(participants);
        max_message_size([
            prefixed(simplex_payload),
            marshal::max_payload_size::<SimCoding, FalconConsensusScheme>(participants, &()),
            prefixed(qmdb),
        ])
    }

    async fn init(&self, ctx: InitContext<'_, Self::PublicKey>) -> (Self::Engine, Self::State) {
        let InitContext {
            context,
            index,
            delayed: _,
            public_key,
            oracle,
            channels,
            participants: _,
            monitor,
        } = ctx;

        let role = if self.indexer_index == Some(index) {
            NodeRole::SecondaryIndexer
        } else {
            NodeRole::Validator
        };
        let signer = self.falcon_signers[index].clone();
        let control = oracle.control(public_key.clone());
        control.reset_peer_sets();
        let manager = ObserverAwareManager::new(control.manager(), self.observers.clone());

        let mut ch = channels.into_iter();
        let node_channels = NodeChannels {
            vote: ch.next().unwrap(),
            certificate: ch.next().unwrap(),
            resolver: ch.next().unwrap(),
            backfill: ch.next().unwrap(),
            shards: ch.next().unwrap(),
            qmdb: ch.next().unwrap(),
        };

        // Closed local mempool (populated on validators only; no P2P tx gossip).
        let mempool = {
            let mut pools = self.mempools.lock();
            match pools.entry(public_key.clone()) {
                Entry::Occupied(e) => e.get().clone(),
                Entry::Vacant(v) => {
                    let pool = default_mempool_for_genesis::<Sha256, _, _>(&self.genesis_state);
                    if role == NodeRole::Validator {
                        for tx in self.initial_txs.iter() {
                            pool.insert(tx.clone())
                                .expect("simulation seed tx must pass static validation");
                        }
                    }
                    v.insert(pool.clone());
                    pool
                }
            }
        };

        let (ev_tx, mut ev_rx) = mpsc::channel::<
            crate::consensus::application::IndexerDelivery<
                Sha256,
                FalconValidatorKey,
                ReedSolomon<Sha256>,
                ed25519::PublicKey,
            >,
        >(32);
        let capture_indexer = role == NodeRole::SecondaryIndexer;
        let indexed_events = self.indexed_events.clone();
        let validator_roots = self.validator_roots.clone();
        let collector_handle = context.child("event_collector").spawn(move |_| async move {
            while let Some((ev, ack)) = ev_rx.recv().await {
                let h = ev.block.height().get();
                validator_roots.lock().insert(
                    (index, h),
                    (ev.block.header.accounts_root, ev.block.header.storage_root),
                );
                if capture_indexer {
                    indexed_events.lock().push(ev);
                }
                let _ = ack.send(());
            }
        });

        let scheme_builder =
            FalconSchemeBuilder::new((role == NodeRole::Validator).then_some(signer.clone()));
        let supervisor_ctx = context.child("supervisor");
        let stack = init_node_stack(
            context,
            StackParams {
                role,
                signer,
                scheme_builder,
                partition_prefix: format!("evm-sim-{index}"),
                blocks_per_epoch: self.blocks_per_epoch,
                term_length: commonware_consensus::types::TermLength::new(
                    commonware_utils::NZU32!(4),
                ),
                genesis_state: self.genesis_state.clone(),
                manager,
                blocker: control,
                strategy: self.strategy.clone(),
                page_size: NZU16!(4096),
                page_cache_size: NZUsize!(32),
                mempool,
                indexer_tx: Some(ev_tx),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                empty_block_delay: Duration::ZERO,
            },
            node_channels,
            MonitorReporter::new(public_key.clone(), monitor, AckOnlyReporter),
        )
        .await;

        self.providers.lock().insert(index, stack.provider.clone());
        let mut handles = stack.handles;
        handles.push(collector_handle);
        (
            SimNodeEngine {
                context: supervisor_ctx,
                handles,
            },
            SimNodeState {
                public_key: public_key.clone(),
                tracker: stack.finalized_tracker,
            },
        )
    }

    fn start(engine: Self::Engine) -> Handle<()> {
        let SimNodeEngine { context, handles } = engine;
        context.spawn(move |_| async move {
            Handle::select(handles)
                .await
                .expect("simulation node actor failed");
        })
    }
}

fn make_transfer_tx(
    signer: &ed25519::PrivateKey,
    nonce: u64,
    to: Address,
    value: U256,
) -> SignedTx<ed25519::PublicKey> {
    let sender = derive_address::<Sha256, _>(&signer.public_key());
    UnsignedTx {
        chain_id: DEFAULT_CHAIN_ID,
        nonce,
        gas_limit: 35_000,
        max_fee_per_gas: DEFAULT_BASE_FEE,
        to: Some(to),
        value,
        data: Bytes::new(),
        access_list: vec![
            AccessListEntry::write(sender, Vec::new()),
            AccessListEntry::write(to, Vec::new()),
        ],
    }
    .sign::<Sha256, _>(signer)
}

fn make_precompile_tx(
    signer: &ed25519::PrivateKey,
    nonce: u64,
    calldata: Vec<u8>,
) -> SignedTx<ed25519::PublicKey> {
    let sender = derive_address::<Sha256, _>(&signer.public_key());
    UnsignedTx {
        chain_id: DEFAULT_CHAIN_ID,
        nonce,
        gas_limit: 300_000,
        max_fee_per_gas: DEFAULT_BASE_FEE,
        to: Some(VALIDATOR_PRECOMPILE_ADDRESS),
        value: U256::ZERO,
        data: Bytes::from(calldata),
        access_list: vec![
            AccessListEntry::write(sender, Vec::new()),
            AccessListEntry::write(VALIDATOR_PRECOMPILE_ADDRESS, Vec::new()),
        ],
    }
    .sign::<Sha256, _>(signer)
}

/// 1. End-to-end multi-epoch simulation with erasure-coded Falcon-512 Simplex,
///    stable leaders, parallel EVM execution (transfers + contract deploy),
///    3 QMDBs, and a non-voting Secondary Indexer node.
#[test]
fn sim_multi_epoch_parallel_evm_and_secondary_indexer() {
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    let admin_sk = ed25519::PrivateKey::from_seed(900);
    let admin_addr = derive_address::<Sha256, _>(&admin_sk.public_key());

    // 4 disjoint user senders for parallel wave-0 execution + 1 contract deployer.
    let users: Vec<ed25519::PrivateKey> = (1..=4)
        .map(|i| ed25519::PrivateKey::from_seed(1000 + i))
        .collect();
    let mut balances = vec![(admin_addr, one_eth * U256::from(100u64))];
    let mut txs = Vec::new();
    for (i, u) in users.iter().enumerate() {
        let addr = derive_address::<Sha256, _>(&u.public_key());
        balances.push((addr, one_eth * U256::from(10u64)));
        let recipient = Address::repeat_byte(0x50 + i as u8);
        txs.push(make_transfer_tx(u, 0, recipient, U256::from(10_000u64)));
    }

    // Deploy a tiny contract that stores 0x42 at slot 0 during init and returns 1 byte `0x00` (STOP).
    // Initcode: PUSH1 0x42, PUSH1 0x00, SSTORE, PUSH1 0x01, PUSH1 0x00, RETURN
    let initcode =
        Bytes::from_static(&[0x60, 0x42, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x00, 0xf3]);
    let created_addr = admin_addr.create(0);
    let deploy_tx = UnsignedTx {
        chain_id: DEFAULT_CHAIN_ID,
        nonce: 0,
        gas_limit: 150_000,
        max_fee_per_gas: DEFAULT_BASE_FEE,
        to: None,
        value: U256::ZERO,
        data: initcode,
        access_list: vec![
            AccessListEntry::write(admin_addr, Vec::new()),
            AccessListEntry::write(created_addr, vec![(U256::ZERO, AccessMode::Write)]),
        ],
    }
    .sign::<Sha256, _>(&admin_sk);
    txs.push(deploy_tx);

    let rayon = Rayon::new(ThreadPoolBuilder::new(NZUsize!(2))).expect("rayon pool");
    let engine = EvmSimEngine::new(7, 4, 0, true, NZU64!(32), admin_addr, balances, txs, rayon);

    let indexed = engine.indexed_events.clone();
    let roots = engine.validator_roots.clone();
    let providers = engine.providers.clone();

    PlanBuilder::new(engine)
        .seed(7)
        .link(Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        })
        .exit_condition(ProcessedHeightAtLeast::new(70))
        .timeout(Duration::from_secs(240))
        .run()
        .expect("multi-epoch simulation succeeded");

    // Verify Secondary Indexer observed blocks across 2+ fixed epochs (0, 1, 2).
    let events = indexed.lock();
    assert!(
        events.len() >= 68,
        "secondary indexer should have received >= 68 finalized blocks, got {}",
        events.len()
    );

    // Verify all 5 txs (4 parallel transfers + 1 contract deploy) executed and succeeded.
    let total_success_txs: usize = events
        .iter()
        .flat_map(|e| e.receipts.iter())
        .filter(|r| r.status == ReceiptStatus::Success)
        .count();
    assert_eq!(total_success_txs, 5, "all 5 txs must execute and succeed");

    // Verify contract bytecode and slot-0 storage mutation appeared in the state diff.
    let saw_deployed_code = events.iter().any(|e| !e.state_diff.bytecodes.is_empty());
    let saw_contract_slot = events.iter().any(|e| {
        e.state_diff.storage.get(&(created_addr, U256::ZERO)) == Some(&U256::from(0x42u64))
    });
    assert!(
        saw_deployed_code,
        "contract bytecode must be written to CodeQmdb"
    );
    assert!(saw_contract_slot, "contract storage slot 0 must equal 0x42");

    // Verify unchanged 4-validator Falcon-512 committee persisted across epochs 0, 1, and 2.
    let prov_map = providers.lock();
    let v0_provider = prov_map.get(&0).expect("validator 0 provider");
    for ep in 0..=2u64 {
        let scheme = v0_provider
            .scheme(Epoch::new(ep))
            .expect("epoch scheme registered");
        assert_eq!(
            scheme.participants().len(),
            4,
            "unchanged epoch {ep} keeps 4 validators"
        );
    }

    // Verify Secondary Indexer (node 4) matches Validator 0 on canonical QMDB roots at height 66.
    let roots_map = roots.lock();
    let v0_roots = roots_map.get(&(0, 66)).expect("validator 0 at height 66");
    let idx_roots = roots_map.get(&(4, 66)).expect("indexer at height 66");
    assert_eq!(
        v0_roots, idx_roots,
        "indexer and validator QMDB roots must match"
    );
}

/// 2. End-to-end on-chain Validator Set Precompile governance with Falcon-512:
///    - Non-admin mutation reverts
///    - Admin adds a 5th validator (with its Falcon-512 public key) and transfers admin role
///    - Old admin loses mutation privileges
///    - New 5-validator committee activates on the next fixed epoch boundary (epoch 1)
///      without any DKG ceremony!
#[test]
fn sim_onchain_validator_precompile_rotation_and_admin_transfer() {
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    let admin_sk = ed25519::PrivateKey::from_seed(2000);
    let new_admin_sk = ed25519::PrivateKey::from_seed(2001);
    let outsider_sk = ed25519::PrivateKey::from_seed(2002);
    let admin_addr = derive_address::<Sha256, _>(&admin_sk.public_key());
    let new_admin_addr = derive_address::<Sha256, _>(&new_admin_sk.public_key());
    let outsider_addr = derive_address::<Sha256, _>(&outsider_sk.public_key());

    // Pre-derive the 5th (standby) validator's Falcon-512 key matching
    // EvmSimEngine::new(seed=19, 4, 1, ...).
    let seed = 19u64;
    let standby_pk = sim_falcon_key(seed + 10_005).public_key();
    let v0_pk = sim_falcon_key(seed + 10_001).public_key();
    let standby_falcon_bytes = Bytes::copy_from_slice(standby_pk.as_ref());
    let v0_falcon_bytes = Bytes::copy_from_slice(v0_pk.as_ref());

    let txs = vec![
        // Outsider tries to add validator -> MUST REVERT
        make_precompile_tx(
            &outsider_sk,
            0,
            IValidatorManager::addValidatorCall {
                pubkey: standby_falcon_bytes.clone(),
            }
            .abi_encode(),
        ),
        // Admin adds 5th validator with its Falcon-512 key -> MUST SUCCEED
        make_precompile_tx(
            &admin_sk,
            0,
            IValidatorManager::addValidatorCall {
                pubkey: standby_falcon_bytes,
            }
            .abi_encode(),
        ),
        // Admin transfers admin role -> MUST SUCCEED
        make_precompile_tx(
            &admin_sk,
            1,
            IValidatorManager::setAdminCall {
                newAdmin: new_admin_addr,
            }
            .abi_encode(),
        ),
        // Old admin tries to remove v0 after transfer -> MUST REVERT
        make_precompile_tx(
            &admin_sk,
            2,
            IValidatorManager::removeValidatorCall {
                pubkey: v0_falcon_bytes,
            }
            .abi_encode(),
        ),
    ];

    let balances = vec![
        (admin_addr, one_eth * U256::from(100u64)),
        (outsider_addr, one_eth * U256::from(100u64)),
    ];

    let engine = EvmSimEngine::new(
        seed,
        4,
        1,
        true,
        NZU64!(24),
        admin_addr,
        balances,
        txs,
        Sequential,
    );
    let indexed = engine.indexed_events.clone();
    let providers = engine.providers.clone();
    let roots = engine.validator_roots.clone();

    // Fixed 1-epoch schedule (no DKG delay):
    // Epoch 0: blocks 0..=23 (mutation occurs in epoch 0, frozen at last(0)=23)
    // Epoch 1: blocks 24..=47 (all 5 Falcon-512 validators actively sign!)
    // Epoch 2: blocks 48..=71 (5-validator committee carries forward unchanged)
    PlanBuilder::new(engine)
        .seed(seed)
        .link(Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        })
        .exit_condition(ProcessedHeightAtLeast::new(54))
        .timeout(Duration::from_secs(240))
        .run()
        .expect("precompile governance simulation succeeded");

    let events = indexed.lock();
    let mut receipts_by_from: Vec<(Address, ReceiptStatus)> = events
        .iter()
        .flat_map(|e| e.receipts.iter().map(|r| (r.from, r.status)))
        .collect();
    assert_eq!(
        receipts_by_from.len(),
        4,
        "all 4 governance txs must be included"
    );

    // Outsider tx must have reverted.
    let outsider_status = receipts_by_from
        .iter()
        .find(|(from, _)| *from == outsider_addr)
        .map(|(_, s)| *s);
    assert_eq!(outsider_status, Some(ReceiptStatus::Failure));

    // Admin txs: nonce 0 (addValidator) = Success, nonce 1 (setAdmin) = Success, nonce 2 (old admin remove) = Failure.
    receipts_by_from.retain(|(from, _)| *from == admin_addr);
    assert_eq!(
        receipts_by_from
            .into_iter()
            .map(|(_, s)| s)
            .collect::<Vec<_>>(),
        vec![
            ReceiptStatus::Success,
            ReceiptStatus::Success,
            ReceiptStatus::Failure
        ]
    );

    // Verify epoch 0 had 4 validators and epochs 1 & 2 activated all 5 Falcon-512 validators,
    // including the newly added 5th validator acting as an active signer!
    let prov_map = providers.lock();
    let standby_provider = prov_map.get(&4).expect("standby validator provider");
    let epoch0 = standby_provider
        .scheme(Epoch::zero())
        .expect("epoch 0 scheme");
    assert_eq!(epoch0.participants().len(), 4);
    assert!(epoch0.me().is_none(), "standby must not sign in epoch 0");

    let epoch1 = standby_provider
        .scheme(Epoch::new(1))
        .expect("epoch 1 scheme");
    assert_eq!(
        epoch1.participants().len(),
        5,
        "epoch 1 active Falcon-512 committee must include the newly added 5th validator"
    );
    assert!(epoch1.participants().position(&standby_pk).is_some());
    assert!(
        epoch1.me().is_some(),
        "standby validator must be an active Falcon-512 signer in epoch 1"
    );

    let epoch2 = standby_provider
        .scheme(Epoch::new(2))
        .expect("epoch 2 scheme");
    assert_eq!(epoch2.participants().len(), 5);
    assert!(epoch2.me().is_some());

    let roots_map = roots.lock();
    let v0 = roots_map.get(&(0, 50)).expect("v0 at height 50");
    let v4 = roots_map.get(&(4, 50)).expect("new v4 at height 50");
    assert_eq!(v0, v4, "new 5th validator must match canonical QMDB roots");
}

/// 3. Validator crash & restart recovery across an epoch boundary.
#[test]
fn sim_validator_crash_and_restart_recovery() {
    let admin_sk = ed25519::PrivateKey::from_seed(3000);
    let admin_addr = derive_address::<Sha256, _>(&admin_sk.public_key());
    let recipient = Address::repeat_byte(0x99);
    let one_eth = U256::from(1_000_000_000_000_000_000u128);

    // Nonce 0 registers admin's public key in CodeQmdb (0x7e); nonces 1..=3 use
    // compact 0x7f Registered txs so consensus verification, CodeQmdb persistence,
    // and crash/restart replay are all exercised end-to-end.
    let mut initial_txs = Vec::new();
    for nonce in 0..4u64 {
        let unsigned = UnsignedTx {
            chain_id: DEFAULT_CHAIN_ID,
            nonce,
            gas_limit: 24_000,
            max_fee_per_gas: DEFAULT_BASE_FEE,
            to: Some(recipient),
            value: U256::from(1_000u64),
            data: Bytes::new(),
            access_list: vec![AccessListEntry::write(recipient, Vec::new())],
        };
        if nonce == 0 {
            initial_txs.push(unsigned.sign::<Sha256, _>(&admin_sk));
        } else {
            initial_txs.push(unsigned.sign_registered::<Sha256, _>(&admin_sk));
        }
    }

    let engine = EvmSimEngine::new(
        31,
        4,
        0,
        false,
        NZU64!(24),
        admin_addr,
        vec![(admin_addr, one_eth * U256::from(10u64))],
        initial_txs,
        Sequential,
    );
    let victim = engine.participants[3].clone();
    let roots = engine.validator_roots.clone();

    PlanBuilder::new(engine)
        .seed(31)
        .link(Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        })
        .crash(Crash::ProcessedHeight {
            participants: NonEmptyVec::new(victim),
            heights: 4..=8,
            downtime: Duration::from_secs(3),
        })
        .exit_condition(ProcessedHeightAtLeast::new(32))
        .timeout(Duration::from_secs(180))
        .run()
        .expect("crash/restart recovery simulation succeeded");

    let roots_map = roots.lock();
    let v0 = roots_map.get(&(0, 28)).expect("v0 at height 28");
    let v3 = roots_map.get(&(3, 28)).expect("restarted v3 at height 28");
    assert_eq!(
        v0, v3,
        "crashed and restarted validator must converge to identical QMDB roots"
    );
}
