//! Dynamic epoch certificate provider and finalized height tracker.

use super::application::Executed;
use crate::state::PreloadedDb;
use ahash::AHashMap;
use commonware_consensus::types::Epoch;
use commonware_cryptography::{
    certificate::{Provider, Scoped, UnboundedCodec},
    keccak256,
};
use commonware_evm_rules::PEER_HISTORY;
use commonware_utils::sync::{AsyncRwLock, Mutex, RwLock};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Dynamic per-epoch certificate verifier provider backed by `commonware_utils::sync::RwLock`.
#[derive(Clone)]
pub struct DynamicProvider<V: UnboundedCodec> {
    schemes: Arc<RwLock<BTreeMap<Epoch, Arc<V>>>>,
    unbounded_cfg: <V::Certificate as commonware_codec::Read>::Cfg,
}

impl<V: UnboundedCodec> DynamicProvider<V> {
    /// Creates a provider seeded with `initial_epoch -> initial_scheme`.
    pub fn new(
        initial_epoch: Epoch,
        initial_scheme: V,
        unbounded_cfg: <V::Certificate as commonware_codec::Read>::Cfg,
    ) -> Self {
        let mut map = BTreeMap::new();
        map.insert(initial_epoch, Arc::new(initial_scheme));
        Self {
            schemes: Arc::new(RwLock::new(map)),
            unbounded_cfg,
        }
    }

    // The same window can be rebuilt from the registry after restart. Keep
    // explicitly supplied future verifiers until their epochs arrive.
    pub(super) fn activate(&self, epoch: Epoch, scheme: V) {
        let first = epoch.get().saturating_sub(PEER_HISTORY as u64 - 1);
        let mut schemes = self.schemes.write();
        schemes.retain(|e, _| e.get() >= first);
        schemes.insert(epoch, Arc::new(scheme));
    }

    /// Registers the verifier for `epoch`.
    pub fn register(&self, epoch: Epoch, scheme: V) -> Arc<V> {
        let arc = Arc::new(scheme);
        self.schemes.write().insert(epoch, Arc::clone(&arc));
        arc
    }
}

impl<V: UnboundedCodec> Provider for DynamicProvider<V> {
    type Scope = Epoch;
    type Verifier = V;

    fn scoped(&self, scope: Epoch) -> Option<Scoped<V>> {
        self.schemes.read().get(&scope).cloned().map(Scoped::full)
    }

    fn verifier(&self, scope: Epoch) -> Option<Arc<V>> {
        self.schemes.read().get(&scope).cloned()
    }

    fn certificate_codec_config_unbounded(
        &self,
    ) -> <V::Certificate as commonware_codec::Read>::Cfg {
        self.unbounded_cfg.clone()
    }
}

/// Admission reads the allocation until block one installs it in QMDB.
pub(crate) struct Applied {
    pub height: u64,
    pub next_fork: alloy_primitives::B256,
    pub base_fee: u64,
    pub digest: Option<keccak256::Digest>,
    pub timestamp: u64,
    pub genesis: Option<Arc<PreloadedDb>>,
}

/// The height is readable without waiting for an in-progress database apply.
#[derive(Clone)]
pub struct FinalizedHeightTracker<B> {
    pub(crate) executed: Arc<Mutex<AHashMap<keccak256::Digest, Executed<B>>>>,
    height: Arc<AtomicU64>,
    pub(crate) view: Arc<AsyncRwLock<Option<Applied>>>,
}

impl<B> FinalizedHeightTracker<B> {
    pub(crate) fn new(genesis: PreloadedDb, timestamp: u64, genesis_fork: crate::Fork) -> Self {
        Self {
            height: Arc::new(AtomicU64::new(0)),
            executed: Arc::default(),
            view: Arc::new(AsyncRwLock::new(Some(Applied {
                height: 0,
                next_fork: genesis_fork.id(),
                base_fee: genesis_fork.base_fee.initial(),
                digest: None,
                timestamp,
                genesis: Some(Arc::new(genesis)),
            }))),
        }
    }

    pub(crate) fn advance(&self, height: u64) {
        self.height.fetch_max(height, Ordering::AcqRel);
    }

    /// Returns the highest finalized height observed so far.
    pub fn get(&self) -> u64 {
        self.height.load(Ordering::Acquire)
    }
}
