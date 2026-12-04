//! Deterministic multi-validator & secondary-indexer simulation suite using
//! `commonware-glue::simulate`.
//!
//! Validates end-to-end:
//! - Erasure-coded Simplex (`Coding` + `ReedSolomon` + `shards::Engine` + `Marshaled`)
//! - Stable leaders (`RoundRobin::with_term`)
//! - BLS12-381 threshold signatures & continuous DKG resharing (`glue::dkg`)
//! - 3-QMDB state layer (`AccountsQmdb`, `StorageQmdb`, `CodeQmdb`) via `glue::stateful`
//! - Pre-warmed QMDB execution + `O(T + A)` parallel wave execution
//! - On-chain Validator Set Precompile governance (admin-only mutations, admin transfer,
//!   unchanged-epoch stability, and live committee rotation across DKG reshares)
//! - Non-voting Secondary Indexer node (Constantinople pattern) verifying and capturing
//!   every finalized block and state diff
//! - Validator crash & restart recovery

use crate::{
    consensus::{FinalizedBlockEvent, GenesisState},
    evm::{IValidatorManager, VALIDATOR_PRECOMPILE_ADDRESS},
    node::{
        NodeChannels, NodeRole, StackParams, default_mempool_for_genesis, init_node_stack,
        standard_channels,
    },
    types::{
        AccessListEntry, AccessMode, Block, DEFAULT_BASE_FEE, DEFAULT_CHAIN_ID, MAX_PARTICIPANTS,
        ReceiptStatus, SignedTx, UnsignedTx, derive_address,
    },
};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::SolCall as _;
use commonware_coding::ReedSolomon;
use commonware_consensus::{
    Heightable as _,
    marshal::{self, coding::Coding},
    types::Epoch,
};
use commonware_cryptography::{
    PublicKey, Sha256, Signer as _,
    bls12381::{
        dkg::feldman_desmedt::deal,
        primitives::{group::Share, sharing::Mode as SharingMode, variant::MinSig},
    },
    ed25519,
};
use commonware_glue::{
    dkg::{
        max_payload_size as dkg_payload_size,
        network::Manager as DkgManager,
        orchestrator, probe as dkg_probe,
        types::{EpochInfo, EpochOutcome, Payload},
    },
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
use commonware_p2p::{
    PeerSetSubscription, Provider as PeerProvider, TrackedPeers, max_message_size, simulated::Link,
    utils::mux::prefixed,
};
use commonware_parallel::{Rayon, Sequential, Strategy, rayon::ThreadPoolBuilder};
use commonware_runtime::{Handle, Quota, Spawner, Supervisor as _, deterministic};
use commonware_storage::mmr;
use commonware_utils::{
    N3f1, NZU16, NZU32, NZU64, NZUsize, TestRng,
    channel::mpsc,
    ordered::{Map, Set},
    probability,
    sequence::Unit,
    sync::Mutex,
    vec::NonEmptyVec,
};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    num::NonZeroU64,
    sync::Arc,
    time::Duration,
};

type SimBlock = Block<Sha256, ed25519::PublicKey, ReedSolomon<Sha256>, MinSig, Unit>;
type SimCoding = Coding<SimBlock, ReedSolomon<Sha256>, Sha256, ed25519::PublicKey>;
type SimEvent = FinalizedBlockEvent<Sha256, ed25519::PublicKey, ReedSolomon<Sha256>, MinSig, Unit>;

const SIM_QUOTA: Quota = Quota::per_second(NZU32!(4_096));

/// Wraps a P2P [`DkgManager`] so non-voting observers (such as the Secondary Indexer)
/// remain tracked as secondary peers across every epoch transition and DKG reshare.
#[derive(Clone, Debug)]
struct ObserverAwareManager<M, P: PublicKey> {
    inner: M,
    observers: Set<P>,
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

    async fn subscribe(&mut self) -> PeerSetSubscription<Self::PublicKey> {
        self.inner.subscribe().await
    }
}

impl<M, P> DkgManager for ObserverAwareManager<M, P>
where
    M: DkgManager<PublicKey = P, Directory = Unit>,
    P: PublicKey,
{
    type Directory = Unit;
    type Error = M::Error;

    fn track(
        &mut self,
        epoch: Epoch,
        peers: TrackedPeers<Self::PublicKey>,
        directory: &Self::Directory,
    ) -> Result<(), Self::Error> {
        let merged_secondary =
            Set::from_iter_dedup(peers.secondary.iter().chain(self.observers.iter()).cloned());
        let expanded = TrackedPeers::new(peers.primary, merged_secondary);
        self.inner.track(epoch, expanded, directory)
    }
}

/// Per-node inspectable state tracked during simulation runs.
#[derive(Clone)]
struct SimNodeState {
    public_key: ed25519::PublicKey,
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
struct EvmSimEngine<S: Strategy + Clone + 'static> {
    signers: Vec<ed25519::PrivateKey>,
    participants: Vec<ed25519::PublicKey>,
    /// Index of the non-voting Secondary Indexer node, if enabled.
    indexer_index: Option<usize>,
    observers: Set<ed25519::PublicKey>,
    blocks_per_epoch: NonZeroU64,
    genesis_state: GenesisState<ed25519::PublicKey>,
    epoch0_info: EpochInfo<MinSig, ed25519::PublicKey, Unit>,
    initial_shares: Map<ed25519::PublicKey, Share>,
    mempools: Arc<
        Mutex<BTreeMap<ed25519::PublicKey, crate::mempool::Mempool<Sha256, ed25519::PublicKey>>>,
    >,
    /// Transactions pre-seeded into every voting validator's closed local mempool.
    initial_txs: Arc<Vec<SignedTx<ed25519::PublicKey>>>,
    /// Finalized blocks captured by the Secondary Indexer node (and/or validator 0).
    indexed_events: Arc<Mutex<Vec<SimEvent>>>,
    /// Finalized blocks captured by every voting validator (for agreement assertions).
    validator_roots: Arc<Mutex<BTreeMap<(usize, u64), RootPair>>>,
    /// Caller-provided parallel strategy shared across all blocks and nodes.
    strategy: S,
}

impl<S: Strategy + Clone + 'static> EvmSimEngine<S> {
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
        let signers: Vec<ed25519::PrivateKey> = (0..total_nodes)
            .map(|i| ed25519::PrivateKey::from_seed(seed.wrapping_add(i as u64 + 1)))
            .collect();
        let participants: Vec<ed25519::PublicKey> =
            signers.iter().map(|s| s.public_key()).collect();
        let committee_pks: Set<ed25519::PublicKey> =
            Set::from_iter_dedup(participants[..initial_committee].iter().cloned());

        // Standby validators + secondary indexer stay tracked as secondary peers so they
        // can observe blocks and join on-chain after DKG resharing.
        let observer_list: Vec<ed25519::PublicKey> = participants[initial_committee..].to_vec();
        let observers = Set::from_iter_dedup(observer_list);
        let indexer_index = include_indexer.then_some(total_validators);

        let mut rng = TestRng::new(seed.wrapping_add(100));
        let (output, initial_shares) =
            deal::<MinSig, _, N3f1>(&mut rng, SharingMode::NonZeroCounter, committee_pks.clone())
                .expect("initial simulation threshold deal");
        let epoch0_info = EpochInfo {
            outcome: EpochOutcome::Success,
            epoch: Epoch::zero(),
            output,
            players: committee_pks.clone(),
            next_players: committee_pks.clone(),
            directory: Unit,
        };
        let genesis_state = GenesisState::new(admin, committee_pks, balances);

        Self {
            signers,
            participants,
            indexer_index,
            observers,
            blocks_per_epoch,
            genesis_state,
            epoch0_info,
            initial_shares,
            mempools: Arc::new(Mutex::new(BTreeMap::new())),
            initial_txs: Arc::new(initial_txs),
            indexed_events: Arc::new(Mutex::new(Vec::new())),
            validator_roots: Arc::new(Mutex::new(BTreeMap::new())),
            strategy,
        }
    }
}

impl<S: Strategy + Clone + 'static> EngineDefinition for EvmSimEngine<S> {
    type PublicKey = ed25519::PublicKey;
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
        max_message_size([
            orchestrator::max_payload_size::<
                crate::consensus::EvmThresholdScheme<ed25519::PublicKey, MinSig>,
                commonware_consensus::types::coding::Commitment<
                    SimBlock,
                    ReedSolomon<Sha256>,
                    Sha256,
                >,
            >(participants),
            marshal::max_payload_size::<
                SimCoding,
                crate::consensus::EvmThresholdScheme<ed25519::PublicKey, MinSig>,
            >(participants, &()),
            dkg_probe::max_payload_size::<
                SimCoding,
                crate::consensus::EvmThresholdScheme<ed25519::PublicKey, MinSig>,
            >(participants, &()),
            dkg_payload_size::<MinSig, ed25519::PublicKey>(MAX_PARTICIPANTS),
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
        let signer = self.signers[index].clone();
        let control = oracle.control(public_key.clone());
        control.reset_peer_sets();
        let manager = ObserverAwareManager {
            inner: control.manager(),
            observers: self.observers.clone(),
        };

        let mut ch = channels.into_iter();
        let node_channels = NodeChannels {
            vote: ch.next().unwrap(),
            certificate: ch.next().unwrap(),
            resolver: ch.next().unwrap(),
            backfill: ch.next().unwrap(),
            shards: ch.next().unwrap(),
            qmdb: ch.next().unwrap(),
            dkg: ch.next().unwrap(),
            dkg_probe: ch.next().unwrap(),
        };

        // Closed local mempool (populated on validators only; no P2P tx gossip).
        let mempool = {
            let mut pools = self.mempools.lock();
            match pools.entry(public_key.clone()) {
                Entry::Occupied(e) => e.get().clone(),
                Entry::Vacant(v) => {
                    let pool = default_mempool_for_genesis::<Sha256, _>(&self.genesis_state);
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
                ed25519::PublicKey,
                ReedSolomon<Sha256>,
                MinSig,
                Unit,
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

        let initial_share = if role == NodeRole::Validator {
            self.initial_shares.get_value(public_key).cloned()
        } else {
            None
        };
        let supervisor_ctx = context.child("supervisor");
        let secret_store = crate::node::StorageSecretStore::init(
            context.child("dkg_secrets"),
            format!("evm-sim-{index}-dkg-secrets"),
        )
        .await;
        let stack = init_node_stack(
            context,
            StackParams {
                role,
                signer,
                partition_prefix: format!("evm-sim-{index}"),
                blocks_per_epoch: self.blocks_per_epoch,
                term_length: commonware_consensus::types::TermLength::new(
                    commonware_utils::NZU32!(4),
                ),
                genesis_state: self.genesis_state.clone(),
                epoch0_info: self.epoch0_info.clone(),
                initial_share,
                secret_store,
                manager,
                blocker: control,
                strategy: self.strategy.clone(),
                page_size: NZU16!(4096),
                page_cache_size: NZUsize!(32),
                mempool,
                indexer_tx: Some(ev_tx),
                directory_builder: Box::new(|_| Unit),
                leader_timeout: Duration::from_secs(1),
                certification_timeout: Duration::from_secs(2),
                empty_block_delay: Duration::ZERO,
            },
            node_channels,
            MonitorReporter::new(public_key.clone(), monitor, AckOnlyReporter),
        )
        .await;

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
        gas_limit: 200_000,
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

/// 1. End-to-end multi-epoch simulation with erasure-coded Simplex, stable leaders,
///    continuous DKG resharing, parallel EVM execution (transfers + contract deploy + call),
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
    // 64 blocks/epoch gives 31 inclusion-window blocks -> 7+ stable-leader terms of 4 views,
    // guaranteeing >= 2f+1 dealers publish reshare logs in every epoch in fast simulations.
    let engine = EvmSimEngine::new(7, 4, 0, true, NZU64!(64), admin_addr, balances, txs, rayon);

    let indexed = engine.indexed_events.clone();
    let roots = engine.validator_roots.clone();

    PlanBuilder::new(engine)
        .seed(7)
        .link(Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        })
        .exit_condition(ProcessedHeightAtLeast::new(130))
        .timeout(Duration::from_secs(240))
        .run()
        .expect("multi-epoch simulation succeeded");

    // Verify Secondary Indexer observed blocks across 2+ epochs (0, 1, 2).
    let events = indexed.lock();
    assert!(
        events.len() >= 128,
        "secondary indexer should have received >= 128 finalized blocks, got {}",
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

    // Verify unchanged validator set across epoch boundaries.
    let epoch_infos: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.block.payload {
            Some(Payload::EpochInfo(info)) => Some(info.clone()),
            _ => None,
        })
        .collect();
    assert!(
        epoch_infos.len() >= 2,
        "expected >= 2 DKG reshare boundaries"
    );
    for info in &epoch_infos {
        assert_eq!(info.outcome, EpochOutcome::Success);
        assert_eq!(
            info.output.players().len(),
            4,
            "unchanged epoch keeps 4 validators"
        );
    }

    // Verify Secondary Indexer (node 4) matches Validator 0 on canonical QMDB roots at height 128.
    let roots_map = roots.lock();
    let v0_roots = roots_map.get(&(0, 128)).expect("validator 0 at height 128");
    let idx_roots = roots_map.get(&(4, 128)).expect("indexer at height 128");
    assert_eq!(
        v0_roots, idx_roots,
        "indexer and validator QMDB roots must match"
    );
}

/// 2. End-to-end on-chain Validator Set Precompile governance:
///    - Non-admin mutation reverts
///    - Admin adds a 5th validator and transfers admin role
///    - Old admin loses mutation privileges
///    - New 5-validator committee is reshared via DKG and signs epoch 3!
#[test]
fn sim_onchain_validator_precompile_rotation_and_admin_transfer() {
    let one_eth = U256::from(1_000_000_000_000_000_000u128);
    let admin_sk = ed25519::PrivateKey::from_seed(2000);
    let new_admin_sk = ed25519::PrivateKey::from_seed(2001);
    let outsider_sk = ed25519::PrivateKey::from_seed(2002);
    let admin_addr = derive_address::<Sha256, _>(&admin_sk.public_key());
    let new_admin_addr = derive_address::<Sha256, _>(&new_admin_sk.public_key());
    let outsider_addr = derive_address::<Sha256, _>(&outsider_sk.public_key());

    // Pre-derive the 5th (standby) validator's public key matching EvmSimEngine::new(seed=19, 4, 1, ...).
    let seed = 19u64;
    let standby_pk = ed25519::PrivateKey::from_seed(seed + 5).public_key();
    let v0_pk = ed25519::PrivateKey::from_seed(seed + 1).public_key();
    let standby_b256 = B256::from_slice(standby_pk.as_ref());
    let v0_b256 = B256::from_slice(v0_pk.as_ref());

    let txs = vec![
        // Outsider tries to add validator -> MUST REVERT
        make_precompile_tx(
            &outsider_sk,
            0,
            IValidatorManager::addValidatorCall {
                pubkey: standby_b256,
            }
            .abi_encode(),
        ),
        // Admin adds 5th validator -> MUST SUCCEED
        make_precompile_tx(
            &admin_sk,
            0,
            IValidatorManager::addValidatorCall {
                pubkey: standby_b256,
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
            IValidatorManager::removeValidatorCall { pubkey: v0_b256 }.abi_encode(),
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
        NZU64!(40),
        admin_addr,
        balances,
        txs,
        Sequential,
    );
    let indexed = engine.indexed_events.clone();

    // Epoch 0: blocks 0..=39 (mutation occurs in epoch 0, frozen at last(0)=39)
    // Epoch 1: blocks 40..=79 (last(1)=79 announces 5-validator next_players in EpochInfo(2))
    // Epoch 2: blocks 80..=119 (last(2)=119 commits 5-validator players in EpochInfo(3))
    // Epoch 3: blocks 120..=159 (DKG reshare deals shares to all 5 validators)
    // Epoch 4: blocks 160..=199 (all 5 validators actively sign!)
    PlanBuilder::new(engine)
        .seed(seed)
        .link(Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(2),
            success_rate: probability!(1.0),
        })
        .exit_condition(ProcessedHeightAtLeast::new(164))
        .timeout(Duration::from_secs(300))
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

    // Check EpochInfo(3) schedules the 5-validator DKG and EpochInfo(4) activates all 5 signers.
    let epoch3_info = events
        .iter()
        .find_map(|e| match &e.block.payload {
            Some(Payload::EpochInfo(info)) if info.epoch == Epoch::new(3) => Some(info.clone()),
            _ => None,
        })
        .expect("epoch 3 EpochInfo must be finalized");
    assert_eq!(epoch3_info.outcome, EpochOutcome::Success);
    assert_eq!(
        epoch3_info.players.len(),
        5,
        "epoch 3 reshare targets all 5 validators"
    );

    let epoch4_info = events
        .iter()
        .find_map(|e| match &e.block.payload {
            Some(Payload::EpochInfo(info)) if info.epoch == Epoch::new(4) => Some(info.clone()),
            _ => None,
        })
        .expect("epoch 4 EpochInfo must be finalized");
    assert_eq!(epoch4_info.outcome, EpochOutcome::Success);
    assert_eq!(
        epoch4_info.output.players().len(),
        5,
        "epoch 4 active threshold committee must include the newly added 5th validator"
    );
    assert!(epoch4_info.output.players().position(&standby_pk).is_some());
}

/// 3. Validator crash & restart recovery across an epoch boundary.
#[test]
fn sim_validator_crash_and_restart_recovery() {
    let admin_sk = ed25519::PrivateKey::from_seed(3000);
    let admin_addr = derive_address::<Sha256, _>(&admin_sk.public_key());
    let one_eth = U256::from(1_000_000_000_000_000_000u128);

    let engine = EvmSimEngine::new(
        31,
        4,
        0,
        false,
        NZU64!(40),
        admin_addr,
        vec![(admin_addr, one_eth * U256::from(10u64))],
        Vec::new(),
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
        .exit_condition(ProcessedHeightAtLeast::new(45))
        .timeout(Duration::from_secs(180))
        .run()
        .expect("crash/restart recovery simulation succeeded");

    let roots_map = roots.lock();
    let v0 = roots_map.get(&(0, 42)).expect("v0 at height 42");
    let v3 = roots_map.get(&(3, 42)).expect("restarted v3 at height 42");
    assert_eq!(
        v0, v3,
        "crashed and restarted validator must converge to identical QMDB roots"
    );
}
