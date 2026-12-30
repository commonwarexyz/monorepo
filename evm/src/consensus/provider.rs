//! Dynamic epoch certificate provider and finalized height tracker.

use commonware_consensus::types::Epoch;
use commonware_cryptography::certificate::{Provider, Scoped, UnboundedCodec};
use commonware_utils::sync::RwLock;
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

/// Lock-free tracker for the highest finalized block height observed by this node.
#[derive(Clone, Default)]
pub struct FinalizedHeightTracker {
    height: Arc<AtomicU64>,
}

impl FinalizedHeightTracker {
    /// Creates a new tracker initialized to `initial`.
    pub fn new(initial: u64) -> Self {
        Self {
            height: Arc::new(AtomicU64::new(initial)),
        }
    }

    /// Advances the tracked finalized height monotonically.
    pub fn advance(&self, height: u64) {
        self.height.fetch_max(height, Ordering::AcqRel);
    }

    /// Returns the highest finalized height observed so far.
    pub fn get(&self) -> u64 {
        self.height.load(Ordering::Acquire)
    }
}
