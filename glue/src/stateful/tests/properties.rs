use super::common::MockValidatorState;
use crate::simulate::{
    exit::{ExitCondition, ProcessedHeightAtLeast},
    property::Property,
    tracker::ProgressTracker,
};
use commonware_consensus::simplex::marshal::core::Variant;
use commonware_cryptography::{Digestible, ed25519, sha256};
use std::{future::Future, pin::Pin};

/// Post-run property: all validators agree on the finalized block at `height`.
#[derive(Clone, Copy)]
pub(crate) struct BlockAgreementAtHeight {
    height: u64,
}

impl BlockAgreementAtHeight {
    pub const fn new(height: u64) -> Self {
        Self { height }
    }

    /// A missing block can become available as validators catch up. A conflict is final.
    async fn agrees<V>(&self, states: &[&MockValidatorState<V>]) -> Result<bool, String>
    where
        V: Variant,
        V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
    {
        let mut expected = None;
        let mut complete = true;
        for state in states {
            let Some(digest) = state.digest_at_height(self.height).await else {
                complete = false;
                continue;
            };
            if let Some(previous) = expected
                && digest != previous
            {
                return Err(format!(
                    "digest disagreement at finalized height {}",
                    self.height
                ));
            }
            expected = Some(digest);
        }
        Ok(complete)
    }
}

impl<V> Property<ed25519::PublicKey, MockValidatorState<V>> for BlockAgreementAtHeight
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
    MockValidatorState<V>: Send + Sync,
{
    fn name(&self) -> &str {
        "block_agreement_at_height"
    }

    fn check<'a>(
        &'a self,
        _tracker: &'a ProgressTracker<ed25519::PublicKey>,
        states: &'a [&'a MockValidatorState<V>],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if !self.agrees(states).await? {
                return Err(format!(
                    "missing finalized digest at height {} on at least one validator",
                    self.height
                ));
            }
            Ok(())
        })
    }
}

/// Post-run property: marshal pruned its finalized block history.
///
/// Asserts that every active validator no longer serves the block at
/// `pruned_height` (pruned out of marshal) while still serving the more recent
/// block at `retained_height`. This proves marshal pruning actually ran through
/// the live actor, not merely that it was configured.
#[derive(Clone, Copy)]
pub(crate) struct MarshalPrunedBelow {
    pruned_height: u64,
    retained_height: u64,
}

impl MarshalPrunedBelow {
    pub fn new(pruned_height: u64, retained_height: u64) -> Self {
        Self {
            pruned_height,
            retained_height,
        }
    }
}

impl<V> Property<ed25519::PublicKey, MockValidatorState<V>> for MarshalPrunedBelow
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
    MockValidatorState<V>: Send + Sync,
{
    fn name(&self) -> &str {
        "marshal_pruned_below"
    }

    fn check<'a>(
        &'a self,
        _tracker: &'a ProgressTracker<ed25519::PublicKey>,
        states: &'a [&'a MockValidatorState<V>],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            for (index, state) in states.iter().enumerate() {
                if state.digest_at_height(self.retained_height).await.is_none() {
                    return Err(format!(
                        "validator {index} pruned the retained block at height {}",
                        self.retained_height
                    ));
                }
                if state.digest_at_height(self.pruned_height).await.is_some() {
                    return Err(format!(
                        "validator {index} still serves the block at height {}; marshal did not prune",
                        self.pruned_height
                    ));
                }
            }

            Ok(())
        })
    }
}

/// Check how far each active validator advanced its live QMDB pruning boundary.
///
/// Round down to the start of the containing blob. An advance within the first blob
/// alone cannot satisfy a positive `min_oldest_retained`.
#[derive(Clone, Copy)]
pub(crate) struct QmdbPruned {
    min_oldest_retained: u64,
}

impl QmdbPruned {
    pub fn new(min_oldest_retained: u64) -> Self {
        Self {
            min_oldest_retained,
        }
    }
}

impl<V> Property<ed25519::PublicKey, MockValidatorState<V>> for QmdbPruned
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
    MockValidatorState<V>: Send + Sync,
{
    fn name(&self) -> &str {
        "qmdb_pruned"
    }

    fn check<'a>(
        &'a self,
        _tracker: &'a ProgressTracker<ed25519::PublicKey>,
        states: &'a [&'a MockValidatorState<V>],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            for (index, state) in states.iter().enumerate() {
                let Some(oldest_retained) = state.oldest_retained() else {
                    return Err(format!("validator {index} has published no snapshots"));
                };
                if oldest_retained < self.min_oldest_retained {
                    return Err(format!(
                        "validator {index} has a rounded prune boundary of {oldest_retained}, \
                         expected at least {}",
                        self.min_oldest_retained
                    ));
                }
            }

            Ok(())
        })
    }
}

/// Wait for every validator to process the minimum height and agree on a block
/// the joiner applied at or above it after database handoff.
#[derive(Clone, Copy)]
pub(super) struct LateJoinerStateSyncHandoff(pub(super) u64);

impl<V> ExitCondition<ed25519::PublicKey, MockValidatorState<V>> for LateJoinerStateSyncHandoff
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
    MockValidatorState<V>: Send + Sync,
{
    fn name(&self) -> &str {
        "late_joiner_state_sync_handoff"
    }

    fn requires_polling(&self) -> bool {
        true
    }

    fn reached<'a>(
        &'a self,
        tracker: &'a ProgressTracker<ed25519::PublicKey>,
        states: &'a [&'a MockValidatorState<V>],
        target_count: usize,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            // Marshal can acknowledge a recorded target before the databases reach it.
            if !ProcessedHeightAtLeast::new(self.0)
                .reached(tracker, states, target_count)
                .await?
            {
                return Ok(false);
            }

            // Peers may have pruned the minimum height by the time the joiner is ready.
            let Some(height) = states
                .iter()
                .filter_map(|state| state.applied_after_sync())
                .find(|height| *height >= self.0)
            else {
                return Ok(false);
            };
            BlockAgreementAtHeight::new(height).agrees(states).await
        })
    }
}

/// Post-run property: a validator started state sync, crashed before it
/// completed, restarted, re-entered state sync, then advanced beyond the
/// synced height.
#[derive(Clone, Copy)]
pub(crate) struct CrashDuringStateSyncRecovery;

impl<V> Property<ed25519::PublicKey, MockValidatorState<V>> for CrashDuringStateSyncRecovery
where
    V: Variant,
    V::ApplicationBlock: Digestible<Digest = sha256::Digest>,
    MockValidatorState<V>: Send + Sync,
{
    fn name(&self) -> &str {
        "crash_during_state_sync_recovery"
    }

    fn check<'a>(
        &'a self,
        _tracker: &'a ProgressTracker<ed25519::PublicKey>,
        states: &'a [&'a MockValidatorState<V>],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if states
                .iter()
                .any(|state| state.state_sync_resumed() && state.applied_after_sync().is_some())
            {
                return Ok(());
            }

            Err(
                "no joiner resumed state sync and applied a block after database handoff"
                    .to_string(),
            )
        })
    }
}
