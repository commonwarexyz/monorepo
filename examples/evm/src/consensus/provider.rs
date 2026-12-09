//! Falcon-512 consensus certificate provider, genesis configuration, execution
//! caches, and finalized-block event hooks.

use crate::{
    evm::{VALIDATOR_PRECOMPILE_ADDRESS, genesis_storage_entries},
    mempool::{ShardedNonceMap, mempool_shard_index},
    state::StateDiff,
    types::{
        AccountRecord, Block, CONSENSUS_NAMESPACE, DEFAULT_BASE_FEE, DEFAULT_BLOCK_GAS_LIMIT,
        DEFAULT_CHAIN_ID, MAX_BLOCK_BODY_BYTES, Receipt,
    },
};
use ahash::AHashMap;
use alloy_primitives::{Address, U256};
use commonware_codec::Read as CodecRead;
use commonware_coding::Scheme as CodingScheme;
use commonware_consensus::{
    simplex::scheme::falcon::Scheme as FalconScheme,
    types::{Epoch, Height},
};
use commonware_cryptography::{
    Hasher, PublicKey,
    certificate::{
        Provider as CertificateProvider, Scheme as CertificateScheme, Scoped,
        Verifier as CertificateVerifier,
    },
    falcon::{self, Falcon512},
};
use commonware_utils::{
    channel::watch,
    ordered::{BiMap, Set},
    sync::Mutex,
};
use std::{collections::HashMap, sync::Arc};

/// Builds an epoch's Simplex certificate [`Scheme`](CertificateScheme) from
/// the on-chain validator public-key set `Set<Self::PublicKey>`.
///
/// Keeps the EVM application, orchestrator, and node stack completely generic
/// over the underlying P2P identity and consensus signing cryptography.
pub trait SchemeBuilder: Clone + Send + Sync + 'static {
    /// Peer / validator identity public key type (used by P2P and Simplex).
    type PublicKey: PublicKey;
    /// Simplex certificate scheme type.
    type Scheme: CertificateScheme<PublicKey = Self::PublicKey>;

    /// Builds the voting (if this node belongs to `participants`) or
    /// verifier-only consensus scheme for an epoch.
    fn build(&self, participants: Set<Self::PublicKey>) -> Self::Scheme;

    /// Codec configuration used when decoding persisted certificates for this
    /// scheme from Marshal archives.
    fn certificate_codec_config(
        &self,
        max_participants: usize,
    ) -> <<Self::Scheme as CertificateVerifier>::Certificate as CodecRead>::Cfg;
}

/// Post-quantum Falcon-512 validator public key (used at the node/deploy layer
/// for both P2P peer identity and Simplex consensus).
pub type FalconValidatorKey = falcon::PublicKey<Falcon512>;

/// Post-quantum Falcon-512 Simplex consensus scheme.
pub type FalconConsensusScheme = FalconScheme<FalconValidatorKey, Falcon512>;

/// Concrete post-quantum [`SchemeBuilder`] constructing [`FalconConsensusScheme`]
/// instances from any on-chain `Set<FalconValidatorKey>`.
#[derive(Clone)]
pub struct FalconSchemeBuilder {
    signer: Option<falcon::PrivateKey<Falcon512>>,
}

impl FalconSchemeBuilder {
    /// Creates a Falcon-512 scheme builder (voting when `signer` is `Some`,
    /// verifier-only when `None`).
    pub const fn new(signer: Option<falcon::PrivateKey<Falcon512>>) -> Self {
        Self { signer }
    }
}

impl SchemeBuilder for FalconSchemeBuilder {
    type PublicKey = FalconValidatorKey;
    type Scheme = FalconConsensusScheme;

    fn build(&self, participants: Set<Self::PublicKey>) -> Self::Scheme {
        let pairs: Vec<(FalconValidatorKey, FalconValidatorKey)> = participants
            .iter()
            .map(|pk| (pk.clone(), pk.clone()))
            .collect();
        let committee = BiMap::try_from(pairs).expect("Set keys are unique");
        if let Some(sk) = &self.signer
            && let Some(scheme) =
                FalconConsensusScheme::signer(CONSENSUS_NAMESPACE, committee.clone(), sk.clone())
        {
            return scheme;
        }
        FalconConsensusScheme::verifier(CONSENSUS_NAMESPACE, committee)
    }

    fn certificate_codec_config(&self, max_participants: usize) -> usize {
        max_participants
    }
}

/// Genesis state seeded deterministically at block height 1, generic over the
/// validator/P2P public key type `P`.
#[derive(Clone, Debug)]
pub struct GenesisState<P: PublicKey> {
    /// Chain ID.
    pub chain_id: u64,
    /// Block gas limit.
    pub block_gas_limit: u64,
    /// Maximum encoded transaction body bytes selected per block.
    pub max_block_body_bytes: usize,
    /// Minimum base fee (in wei).
    pub base_fee: u128,
    /// Genesis timestamp in Unix seconds.
    pub timestamp: u64,
    /// Initial administrator account allowed to mutate the validator precompile.
    pub admin: Address,
    /// Initial active validator set (written into precompile storage).
    pub validators: Set<P>,
    /// Initial funded EOA balances.
    pub balances: Vec<(Address, U256)>,
}

impl<P: PublicKey> GenesisState<P> {
    /// Creates a default genesis state with the given admin, validator set, and funded accounts.
    pub const fn new(admin: Address, validators: Set<P>, balances: Vec<(Address, U256)>) -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            block_gas_limit: DEFAULT_BLOCK_GAS_LIMIT,
            max_block_body_bytes: MAX_BLOCK_BODY_BYTES,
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

/// Generic epoch-scoped certificate provider populated on startup and at fixed
/// epoch boundaries from the on-chain Validator Set precompile.
pub struct DynamicProvider<S: CertificateScheme> {
    schemes: Arc<Mutex<HashMap<Epoch, Arc<S>>>>,
}

impl<S: CertificateScheme> Default for DynamicProvider<S> {
    fn default() -> Self {
        Self {
            schemes: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<S: CertificateScheme> Clone for DynamicProvider<S> {
    fn clone(&self) -> Self {
        Self {
            schemes: Arc::clone(&self.schemes),
        }
    }
}

impl<S: CertificateScheme> DynamicProvider<S> {
    /// Registers the consensus signing/verifying scheme for `epoch`.
    pub fn register(&self, epoch: Epoch, scheme: S) {
        self.schemes.lock().insert(epoch, Arc::new(scheme));
    }
}

impl<S: CertificateScheme> CertificateProvider for DynamicProvider<S> {
    type Scope = Epoch;
    type Scheme = S;

    fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Scheme>> {
        self.schemes.lock().get(&scope).cloned().map(Scoped::scheme)
    }

    fn scheme(&self, scope: Self::Scope) -> Option<Arc<Self::Scheme>> {
        self.schemes.lock().get(&scope).cloned()
    }
}

/// Finalized block artifact emitted by [`EvmApplication`](super::EvmApplication) to
/// downstream observers (specifically the Secondary Indexer node's Exoware publisher).
#[derive(Clone, Debug)]
pub struct FinalizedBlockEvent<H: Hasher, P: PublicKey, C: CodingScheme> {
    /// Finalized block.
    pub block: Block<H, P, C>,
    /// Block digest under `H`.
    pub block_hash: H::Digest,
    /// Ordered execution receipts for `block.transactions`.
    pub receipts: Vec<Receipt<H::Digest>>,
    /// Coalesced block state diff (accounts, storage slots, newly deployed bytecodes).
    pub state_diff: StateDiff,
}

/// Shared tracker of the highest finalized height applied to QMDB, used to
/// synchronize [`OnChainCommitteeProvider`](super::OnChainCommitteeProvider).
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

/// Height-indexed cache retaining execution artifacts from `propose`/`process`
/// plus ancestor-indexed next sender nonces for pipelined block proposals.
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

    /// Returns the unfinalized sharded ancestor nonce delta layers starting at `parent`.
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

    /// Drops speculative/forked execution artifacts at or below `finalized_height`.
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

    /// Marks `height` as having an asynchronous mempool prune in flight.
    pub fn begin_async_prune(&self, height: Height) {
        self.entries.lock().retain(|_, (h, _)| *h > height);
        let mut tracker = self.prune_tracker.lock();
        if height > tracker.max_finalized {
            tracker.max_finalized = height;
        }
        tracker.in_flight.insert(height);
    }

    /// Completes an asynchronous mempool prune for `height`.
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
        cache.finish_async_prune(Height::new(2));
        assert_eq!(cache.next_nonce_layers_sharded(&d3).len(), 3);

        cache.finish_async_prune(Height::new(1));
        assert_eq!(cache.next_nonce_layers_sharded(&d3).len(), 1);

        cache.prune_through(Height::new(3));
        assert!(cache.next_nonce_layers_sharded(&d3).is_empty());
    }
}
