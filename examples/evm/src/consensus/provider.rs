//! Consensus certificate provider, DKG registrar, secret stores, genesis
//! configuration, and finalized-block event hooks.

use crate::{
    evm::{VALIDATOR_PRECOMPILE_ADDRESS, genesis_storage_entries},
    mempool::{ShardedNonceMap, mempool_shard_index},
    state::StateDiff,
    types::{
        AccountRecord, Block, CONSENSUS_NAMESPACE, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_CHAIN_ID, Receipt,
    },
};
use ahash::AHashMap;
use alloy_primitives::{Address, U256};
use commonware_coding::Scheme as CodingScheme;
use commonware_consensus::{
    simplex::scheme::bls12381_threshold::vrf::Scheme as ThresholdScheme,
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Hasher, PublicKey,
    bls12381::{
        dkg::feldman_desmedt::{DealerPrivMsg, DealerPubMsg},
        primitives::{
            group::Share,
            variant::{MinSig, Variant},
        },
    },
    certificate::{Provider as CertificateProvider, Scoped},
    transcript::Summary,
};
use commonware_glue::dkg::{
    Registrar as RegistrarTrait, SecretStore, network::Directory, types::SchemeInfo,
};
use commonware_utils::channel::watch;
use commonware_utils::{ordered::Set, sequence::Unit, sync::Mutex};
use std::{collections::HashMap, sync::Arc};

/// Threshold BLS12-381 consensus scheme parameterized by public key and BLS variant.
pub type EvmThresholdScheme<P, V = MinSig> = ThresholdScheme<P, V>;

/// Genesis state seeded deterministically at block height 1.
///
/// Height 0 (genesis) commits to empty QMDB sync targets so fresh nodes and
/// state-syncing nodes match `DatabaseSet::initial_sync_targets()`. Block 1
/// applies this deterministic seed before executing its transactions.
#[derive(Clone, Debug)]
pub struct GenesisState<P: PublicKey> {
    /// Chain ID.
    pub chain_id: u64,
    /// Block gas limit.
    pub block_gas_limit: u64,
    /// Minimum base fee (in wei).
    pub base_fee: u128,
    /// Genesis timestamp in Unix seconds.
    pub timestamp: u64,
    /// Initial administrator account allowed to mutate the validator precompile.
    pub admin: Address,
    /// Initial active validator public keys (written into precompile storage).
    pub validators: Set<P>,
    /// Initial funded EOA balances.
    pub balances: Vec<(Address, U256)>,
}

impl<P: PublicKey> GenesisState<P> {
    /// Creates a default genesis state with the given admin, validators, and funded accounts.
    pub const fn new(admin: Address, validators: Set<P>, balances: Vec<(Address, U256)>) -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            block_gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            base_fee: DEFAULT_BASE_FEE,
            timestamp: 0,
            admin,
            validators,
            balances,
        }
    }

    /// Materializes the genesis accounts and validator precompile storage into
    /// an initial [`StateDiff`] applied on block 1.
    pub fn to_state_diff(&self) -> StateDiff {
        let mut diff = StateDiff::default();
        // Non-zero nonce protects the precompile account from EIP-161 empty-account pruning.
        diff.accounts.insert(
            VALIDATOR_PRECOMPILE_ADDRESS,
            Some(AccountRecord::new_eoa(1, U256::ZERO)),
        );
        for (slot, word) in genesis_storage_entries(self.admin, &self.validators) {
            diff.storage
                .insert((VALIDATOR_PRECOMPILE_ADDRESS, slot), word);
        }
        for &(addr, balance) in &self.balances {
            if !balance.is_zero() {
                diff.accounts
                    .insert(addr, Some(AccountRecord::new_eoa(0, balance)));
            }
        }
        diff
    }

    /// Lists all account addresses written during block-1 genesis seeding.
    pub fn seed_accounts(&self) -> Vec<Address> {
        let mut addrs = Vec::with_capacity(1 + self.balances.len());
        addrs.push(VALIDATOR_PRECOMPILE_ADDRESS);
        for &(addr, balance) in &self.balances {
            if !balance.is_zero() {
                addrs.push(addr);
            }
        }
        addrs
    }

    /// Lists all storage `(address, slot)` pairs written during block-1 genesis seeding.
    pub fn seed_storage(&self) -> Vec<(Address, U256)> {
        genesis_storage_entries(self.admin, &self.validators)
            .into_iter()
            .map(|(slot, _)| (VALIDATOR_PRECOMPILE_ADDRESS, slot))
            .collect()
    }
}

/// Builds an [`EvmThresholdScheme`] from a DKG [`SchemeInfo`].
pub fn build_threshold_scheme<P: PublicKey, V: Variant>(
    info: SchemeInfo<V, P>,
) -> EvmThresholdScheme<P, V> {
    match info {
        SchemeInfo::Verifier {
            participants,
            sharing,
        } => EvmThresholdScheme::verifier(CONSENSUS_NAMESPACE, participants, sharing),
        SchemeInfo::Member {
            participants,
            sharing,
            public_key,
        } => EvmThresholdScheme::member(CONSENSUS_NAMESPACE, participants, sharing, &public_key)
            .expect("member public key must be in participants"),
        SchemeInfo::Signer {
            participants,
            sharing,
            share,
        } => EvmThresholdScheme::signer(CONSENSUS_NAMESPACE, participants, sharing, share)
            .expect("signer share must match participants"),
    }
}

type EpochSchemeMap<P, V> = HashMap<Epoch, Arc<EvmThresholdScheme<P, V>>>;

/// Epoch-scoped threshold certificate provider populated by the DKG reshare actor.
pub struct DynamicProvider<P: PublicKey, V: Variant = MinSig> {
    schemes: Arc<Mutex<EpochSchemeMap<P, V>>>,
}

impl<P: PublicKey, V: Variant> Default for DynamicProvider<P, V> {
    fn default() -> Self {
        Self {
            schemes: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<P: PublicKey, V: Variant> Clone for DynamicProvider<P, V> {
    fn clone(&self) -> Self {
        Self {
            schemes: Arc::clone(&self.schemes),
        }
    }
}

impl<P: PublicKey, V: Variant> DynamicProvider<P, V> {
    /// Registers the threshold signing/verifying scheme for `epoch`.
    pub fn register(&self, epoch: Epoch, scheme: EvmThresholdScheme<P, V>) {
        self.schemes.lock().insert(epoch, Arc::new(scheme));
    }
}

impl<P: PublicKey, V: Variant> CertificateProvider for DynamicProvider<P, V> {
    type Scope = Epoch;
    type Scheme = EvmThresholdScheme<P, V>;

    fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Scheme>> {
        self.schemes.lock().get(&scope).cloned().map(Scoped::scheme)
    }

    fn scheme(&self, scope: Self::Scope) -> Option<Arc<Self::Scheme>> {
        self.schemes.lock().get(&scope).cloned()
    }
}

/// [`RegistrarTrait`] adapter installing DKG ceremony outputs into [`DynamicProvider`].
pub struct DynamicRegistrar<P: PublicKey, V: Variant = MinSig> {
    provider: DynamicProvider<P, V>,
    force_verifier: bool,
}

impl<P: PublicKey, V: Variant> Clone for DynamicRegistrar<P, V> {
    fn clone(&self) -> Self {
        Self {
            provider: self.provider.clone(),
            force_verifier: self.force_verifier,
        }
    }
}

impl<P: PublicKey, V: Variant> DynamicRegistrar<P, V> {
    /// Creates a registrar for a primary voting validator.
    pub const fn new(provider: DynamicProvider<P, V>) -> Self {
        Self {
            provider,
            force_verifier: false,
        }
    }

    /// Creates a registrar for a non-voting secondary observer/indexer node
    /// (always installs a verifier scheme without signing authority).
    pub const fn verifier_only(provider: DynamicProvider<P, V>) -> Self {
        Self {
            provider,
            force_verifier: true,
        }
    }
}

impl<P: PublicKey, V: Variant> RegistrarTrait for DynamicRegistrar<P, V> {
    type Variant = V;
    type PublicKey = P;

    async fn register(&self, epoch: Epoch, info: SchemeInfo<Self::Variant, Self::PublicKey>) {
        let info = if self.force_verifier {
            match info {
                SchemeInfo::Verifier { .. } => info,
                SchemeInfo::Member {
                    participants,
                    sharing,
                    ..
                }
                | SchemeInfo::Signer {
                    participants,
                    sharing,
                    ..
                } => SchemeInfo::Verifier {
                    participants,
                    sharing,
                },
            }
        } else {
            info
        };
        self.provider.register(epoch, build_threshold_scheme(info));
    }
}

/// In-memory [`SecretStore`] used by deterministic simulations and tests.
#[derive(Clone, Default)]
pub struct MemorySecretStore {
    inner: Arc<Mutex<MemorySecretState>>,
}

#[derive(Default)]
struct MemorySecretState {
    shares: HashMap<Epoch, Share>,
    seeds: HashMap<Epoch, Summary>,
    dealings: HashMap<(Epoch, Vec<u8>, Vec<u8>), DealerPrivMsg>,
}

impl MemorySecretStore {
    /// Pre-seeds epoch-0 threshold share (e.g. from bootstrap).
    pub fn with_initial_share(epoch: Epoch, share: Share) -> Self {
        let store = Self::default();
        store.inner.lock().shares.insert(epoch, share);
        store
    }
}

impl SecretStore for MemorySecretStore {
    async fn put_share(&mut self, epoch: Epoch, share: Share) {
        self.inner.lock().shares.insert(epoch, share);
    }

    async fn get_share(&mut self, epoch: Epoch) -> Option<Share> {
        self.inner.lock().shares.get(&epoch).cloned()
    }

    async fn put_seed(&mut self, epoch: Epoch, seed: Summary) {
        self.inner.lock().seeds.insert(epoch, seed);
    }

    async fn get_seed(&mut self, epoch: Epoch) -> Option<Summary> {
        self.inner.lock().seeds.get(&epoch).cloned()
    }

    async fn put_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: P,
        public: &DealerPubMsg<V>,
        private: DealerPrivMsg,
    ) {
        use commonware_codec::Encode as _;
        self.inner.lock().dealings.insert(
            (epoch, dealer.as_ref().to_vec(), public.encode().to_vec()),
            private,
        );
    }

    async fn get_dealing<V: Variant, P: PublicKey>(
        &mut self,
        epoch: Epoch,
        dealer: &P,
        public: &DealerPubMsg<V>,
    ) -> Option<DealerPrivMsg> {
        use commonware_codec::Encode as _;
        self.inner
            .lock()
            .dealings
            .get(&(epoch, dealer.as_ref().to_vec(), public.encode().to_vec()))
            .cloned()
    }

    async fn prune(&mut self, min: Epoch) {
        let mut state = self.inner.lock();
        state.shares.retain(|&e, _| e >= min);
        state.seeds.retain(|&e, _| e >= min);
        state.dealings.retain(|(e, _, _), _| *e >= min);
    }
}

/// Finalized block artifact emitted by [`EvmApplication`](super::EvmApplication) to
/// downstream observers (specifically the Secondary Indexer node's Exoware publisher).
#[derive(Clone, Debug)]
pub struct FinalizedBlockEvent<
    H: Hasher,
    P: PublicKey,
    C: CodingScheme,
    V: Variant = MinSig,
    Dir: Directory<P> = Unit,
> {
    /// Finalized block.
    pub block: Block<H, P, C, V, Dir>,
    /// Block digest under `H`.
    pub block_hash: H::Digest,
    /// Ordered execution receipts for `block.transactions`.
    pub receipts: Vec<Receipt<H::Digest>>,
    /// Coalesced block state diff (accounts, storage slots, newly deployed bytecodes).
    pub state_diff: StateDiff,
}

/// Shared tracker of the highest finalized height applied to QMDB, used to
/// synchronize [`OnChainParticipantsProvider`](super::OnChainParticipantsProvider).
#[derive(Clone)]
pub struct FinalizedHeightTracker {
    tx: Arc<watch::Sender<Height>>,
}

impl Default for FinalizedHeightTracker {
    fn default() -> Self {
        let (tx, _rx) = watch::channel(Height::zero());
        Self { tx: Arc::new(tx) }
    }
}

impl FinalizedHeightTracker {
    /// Advances the tracked finalized height if `height` is newer.
    pub fn advance(&self, height: Height) {
        let _ = self.tx.send_if_modified(|cur| {
            if height > *cur {
                *cur = height;
                true
            } else {
                false
            }
        });
    }

    /// Returns the latest finalized height applied to QMDB.
    pub fn current(&self) -> Height {
        *self.tx.borrow()
    }

    /// Waits until the finalized height reaches at least `target`.
    pub async fn wait_for(&self, target: Height) {
        let mut rx = self.tx.subscribe();
        while *rx.borrow_and_update() < target {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }
}

/// Execution summary cached between `propose`/`process` and `finalized`.
///
/// Primary validators (`indexer_tx.is_none()`) store only lightweight counters
/// and committed sender nonces (`full: None`), eliminating `StateDiff` and
/// `Vec<Receipt>` retention and synchronous drop stalls inside `finalized()`.
/// Secondary indexers retain `full: Some((receipts, state_diff))` for Exoware.
pub struct CachedExecution<H: Hasher> {
    pub ok_count: u64,
    pub reverted_count: u64,
    pub precompile_mutated: bool,
    pub committed_nonces: Vec<(Address, u64)>,
    pub full: Option<(Vec<Receipt<H::Digest>>, StateDiff)>,
}

type ExecutionOutcomeMap<H> = AHashMap<<H as Hasher>::Digest, (Height, CachedExecution<H>)>;

struct NonceLayer<D> {
    height: Height,
    parent: Option<D>,
    deltas: Arc<ShardedNonceMap>,
}

type PendingNonceMap<D> = AHashMap<D, NonceLayer<D>>;

/// Height-indexed cache retaining execution artifacts from `propose`/`process`
/// so `capture` can forward them to `finalized` without re-executing the block,
/// plus ancestor-indexed next sender nonces so optimistic pipelined proposals
/// never re-select transactions already included in unfinalized ancestor blocks.
///
/// Entries are only pruned once their height is at or below a finalized height,
/// so an in-flight block that later finalizes is never evicted.
#[derive(Default)]
struct PruneTracker {
    max_finalized: Height,
    in_flight: std::collections::BTreeSet<Height>,
}

impl PruneTracker {
    fn safe_cutoff(&self) -> Option<Height> {
        self.in_flight
            .first()
            .copied()
            .map_or(Some(self.max_finalized), Height::previous)
    }
}

pub struct PendingExecutionCache<H: Hasher> {
    entries: Arc<Mutex<ExecutionOutcomeMap<H>>>,
    pending_nonces: Arc<Mutex<PendingNonceMap<H::Digest>>>,
    prune_tracker: Arc<Mutex<PruneTracker>>,
}

impl<H: Hasher> Default for PendingExecutionCache<H> {
    fn default() -> Self {
        Self {
            entries: Arc::new(Mutex::new(AHashMap::new())),
            pending_nonces: Arc::new(Mutex::new(AHashMap::new())),
            prune_tracker: Arc::new(Mutex::new(PruneTracker::default())),
        }
    }
}

impl<H: Hasher> Clone for PendingExecutionCache<H> {
    fn clone(&self) -> Self {
        Self {
            entries: Arc::clone(&self.entries),
            pending_nonces: Arc::clone(&self.pending_nonces),
            prune_tracker: Arc::clone(&self.prune_tracker),
        }
    }
}

impl<H: Hasher> PendingExecutionCache<H> {
    /// Records execution output for `digest` at `height`.
    pub fn insert(&self, digest: H::Digest, height: Height, entry: CachedExecution<H>) {
        self.entries.lock().insert(digest, (height, entry));
    }

    /// Records a pre-built sharded per-block next-nonce delta layer linked to `parent`.
    pub fn record_next_nonces_sharded(
        &self,
        digest: H::Digest,
        height: Height,
        parent: &H::Digest,
        deltas: Arc<ShardedNonceMap>,
    ) {
        let mut guard = self.pending_nonces.lock();
        let parent_link = guard.contains_key(parent).then_some(*parent);
        guard.insert(
            digest,
            NonceLayer {
                height,
                parent: parent_link,
                deltas,
            },
        );
    }

    /// Records per-block next-expected nonces after `digest` as a sharded delta
    /// layer linked to `parent` (zero cloning of ancestor maps).
    pub fn record_next_nonces(
        &self,
        digest: H::Digest,
        height: Height,
        parent: &H::Digest,
        accepted: impl IntoIterator<Item = (Address, u64)>,
    ) {
        let mut deltas: ShardedNonceMap = std::array::from_fn(|_| AHashMap::new());
        for (sender, nonce) in accepted {
            let next_nonce = nonce.saturating_add(1);
            deltas[mempool_shard_index(&sender)]
                .entry(sender)
                .and_modify(|cur: &mut u64| *cur = (*cur).max(next_nonce))
                .or_insert(next_nonce);
        }
        self.record_next_nonces_sharded(digest, height, parent, Arc::new(deltas));
    }

    /// Returns the unfinalized sharded ancestor nonce delta layers starting at `parent`
    /// (newest first, typically 0..=8 layers), with zero map cloning.
    pub fn next_nonce_layers_sharded(&self, parent: &H::Digest) -> Vec<Arc<ShardedNonceMap>> {
        let guard = self.pending_nonces.lock();
        let mut layers = Vec::with_capacity(8);
        let mut cursor = Some(*parent);
        while let Some(key) = cursor {
            if let Some(layer) = guard.get(&key) {
                layers.push(Arc::clone(&layer.deltas));
                cursor = layer.parent;
            } else {
                break;
            }
        }
        layers
    }

    /// Takes cached execution output for `digest`, if present.
    pub fn remove(&self, digest: &H::Digest) -> Option<CachedExecution<H>> {
        self.entries.lock().remove(digest).map(|(_, entry)| entry)
    }

    /// Drops speculative/forked execution artifacts at or below `finalized_height`
    /// and advances non-mempool nonce pruning up to the highest height with no
    /// earlier async mempool prune still in flight.
    pub fn prune_through(&self, finalized_height: Height) {
        self.entries
            .lock()
            .retain(|_, (height, _)| *height > finalized_height);
        let cutoff = {
            let mut tracker = self.prune_tracker.lock();
            if finalized_height > tracker.max_finalized {
                tracker.max_finalized = finalized_height;
            }
            tracker.safe_cutoff()
        };
        if let Some(safe) = cutoff {
            self.pending_nonces
                .lock()
                .retain(|_, layer| layer.height > safe);
        }
    }

    /// Marks `height` as having an asynchronous mempool prune in flight so its
    /// ancestor nonce layer (and all newer layers) stay visible to `propose()`
    /// until [`Self::finish_async_prune`] is called.
    pub fn begin_async_prune(&self, height: Height) {
        self.entries.lock().retain(|_, (h, _)| *h > height);
        let mut tracker = self.prune_tracker.lock();
        if height > tracker.max_finalized {
            tracker.max_finalized = height;
        }
        tracker.in_flight.insert(height);
    }

    /// Completes an asynchronous mempool prune for `height` and drops all
    /// pending nonce layers below the lowest remaining in-flight prune height.
    pub fn finish_async_prune(&self, height: Height) {
        let cutoff = {
            let mut tracker = self.prune_tracker.lock();
            tracker.in_flight.remove(&height);
            tracker.safe_cutoff()
        };
        if let Some(safe) = cutoff {
            self.pending_nonces
                .lock()
                .retain(|_, layer| layer.height > safe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Sha256;

    #[test]
    fn async_prune_preserves_nonce_chain_under_out_of_order_completion() {
        let cache = PendingExecutionCache::<Sha256>::default();
        let d0 = Sha256::hash(&[b"b0"]);
        let d1 = Sha256::hash(&[b"b1"]);
        let d2 = Sha256::hash(&[b"b2"]);
        let d3 = Sha256::hash(&[b"b3"]);
        let sender = Address::repeat_byte(0x11);

        cache.record_next_nonces(d1, Height::new(1), &d0, [(sender, 0)]);
        cache.record_next_nonces(d2, Height::new(2), &d1, [(sender, 1)]);
        cache.record_next_nonces(d3, Height::new(3), &d2, [(sender, 2)]);

        cache.begin_async_prune(Height::new(1));
        cache.begin_async_prune(Height::new(2));
        // Height 2 finishes before height 1: neither layer 1 nor layer 2 may be dropped.
        cache.finish_async_prune(Height::new(2));
        assert_eq!(cache.next_nonce_layers_sharded(&d3).len(), 3);

        // Once height 1 finishes, both 1 and 2 drop cleanly while 3 remains.
        cache.finish_async_prune(Height::new(1));
        assert_eq!(cache.next_nonce_layers_sharded(&d3).len(), 1);

        // Non-mempool empty block 3 prunes through 3 immediately.
        cache.prune_through(Height::new(3));
        assert!(cache.next_nonce_layers_sharded(&d3).is_empty());
    }
}
