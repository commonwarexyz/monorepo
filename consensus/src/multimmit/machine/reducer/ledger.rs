//! Durable state and the reference ledgers derived from it.

use crate::{
    multimmit::{
        machine::durability::{DurableState, EffectId},
        scheme::Scheme,
        types::{ArtifactId, CertificateId},
    },
    types::Height,
};
use commonware_cryptography::Digest;
use std::collections::BTreeMap;

/// Applied durable state with the artifact references, safe ordered floor, and signing
/// reservations derived from it.
///
/// The ledgers are derived from the state and kept in step with every applied transition, so
/// occupancy and horizon checks read them in O(1) without walking the state.
pub(crate) struct DurableLedger<S: Scheme, D: Digest> {
    /// The durable state as of the newest staged event.
    pub(in crate::multimmit::machine) state: DurableState<S, D>,
    /// Durable references held per artifact.
    pub(in crate::multimmit::machine) artifact_references: BTreeMap<ArtifactId<D>, usize>,
    /// Artifact identifiers carried by every live outbox effect.
    ///
    /// An identifier hashes the full encoded artifact. Each effect's set is computed once at
    /// admission, so release and occupancy accounting can skip hashing its certificates again on
    /// every durable transition.
    pub(in crate::multimmit::machine) effect_ids: BTreeMap<EffectId, Vec<ArtifactId<D>>>,
    /// Artifacts the durable signing reservations promise.
    pub(in crate::multimmit::machine) signing_reservations: usize,
    /// Per-chain durable safe ordered heights derived from genesis and `state.signing_floor`.
    pub(in crate::multimmit::machine) safe_ordered_heights: Vec<Height>,
    /// Set while at least one ordinary chain has reached its signing or production horizon.
    pub(in crate::multimmit::machine) carry_full: bool,
}

impl<S: Scheme, D: Digest> DurableLedger<S, D> {
    pub(super) const fn new(state: DurableState<S, D>, safe_ordered_heights: Vec<Height>) -> Self {
        Self {
            state,
            artifact_references: BTreeMap::new(),
            effect_ids: BTreeMap::new(),
            signing_reservations: 0,
            safe_ordered_heights,
            carry_full: false,
        }
    }

    /// Returns whether durable state holds the V-QC `id`.
    pub(super) fn pins_vqc(&self, id: &CertificateId<D>) -> bool {
        self.artifact_references
            .contains_key(&ArtifactId::new(id.get()))
    }
}
