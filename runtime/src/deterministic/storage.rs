//! Storage fault controls for one host incarnation.

use super::{FaultConfig, ResizeConfig, Revocation, WriteConfig};
use crate::storage::faulty::FaultGate;
use commonware_utils::{Probability, channel::oneshot, sync::RwLock};
use std::sync::Arc;

/// Controls fault injection and mutation ordering for one host.
///
/// Clones share the same settings. A crash freezes them for operations already
/// in progress. Later changes through an old oracle have no effect, even after
/// the host restarts. Get a new oracle from [super::Context::storage].
#[derive(Clone)]
pub struct Oracle {
    pub(super) gate: Arc<FaultGate>,
    pub(super) config: Arc<RwLock<FaultConfig>>,
    pub(super) revoked: Arc<Revocation>,
}

impl Oracle {
    /// Snapshot the current settings, or the settings at the time of the crash.
    pub fn config(&self) -> FaultConfig {
        self.config.read().clone()
    }

    /// Replace all settings together for subsequent storage operations.
    ///
    /// # Panics
    ///
    /// Panics if the host is live and [`FaultConfig::reorder_rate`] is one.
    #[track_caller]
    pub fn set_config(&self, config: FaultConfig) {
        self.check_reorder_rate(config.reorder_rate);
        self.change(|current| *current = config);
    }

    /// Leave calls that would return an injected error pending. The first such
    /// call notifies the receiver. Other errors still reach the caller.
    ///
    /// Run storage operations in host tasks. Await the receiver outside the host
    /// and call [`Host::crash`](super::Host::crash) to cancel those tasks.
    /// A controller waiting on a parked operation cannot respond to the signal.
    ///
    /// Dropping the receiver or clearing fault rates does not resume parked calls.
    /// A deferred write or resize can take effect without sending a notification
    /// if its caller dropped the future.
    ///
    /// Stop listening before restart so a late signal cannot crash the new host.
    /// The new host inherits the fault rates and returns errors normally until
    /// you call this method again.
    ///
    /// # Panics
    ///
    /// Panics if called twice on the same host incarnation.
    pub fn park_on_fault(&self) -> oneshot::Receiver<()> {
        self.gate.arm()
    }

    /// Set the open failure rate. Pass `None` to disable open failures.
    pub fn set_open_rate(&self, rate: Option<Probability>) {
        self.change(|c| c.open_rate = rate);
    }

    /// Set the read failure rate. Pass `None` to disable read failures.
    pub fn set_read_rate(&self, rate: Option<Probability>) {
        self.change(|c| c.read_rate = rate);
    }

    /// Set write failures and crash retention for newly issued writes.
    pub fn set_write_faults(&self, faults: Option<WriteConfig>) {
        self.change(|c| c.write_rate = faults);
    }

    /// Set the failure rate for `sync`, `start_sync` and the sync phase of a durable write.
    pub fn set_sync_rate(&self, rate: Option<Probability>) {
        self.change(|c| c.sync_rate = rate);
    }

    /// Set resize failures and crash retention for newly issued resizes.
    pub fn set_resize_faults(&self, faults: Option<ResizeConfig>) {
        self.change(|c| c.resize_rate = faults);
    }

    /// Set the removal failure rate. Pass `None` to disable removal failures.
    pub fn set_remove_rate(&self, rate: Option<Probability>) {
        self.change(|c| c.remove_rate = rate);
    }

    /// Set the scan failure rate. Pass `None` to disable scan failures.
    pub fn set_scan_rate(&self, rate: Option<Probability>) {
        self.change(|c| c.scan_rate = rate);
    }

    /// Set the probability of deferring a pending mutation.
    ///
    /// # Panics
    ///
    /// Panics if the host is live and the rate is one.
    #[track_caller]
    pub fn set_reorder_rate(&self, rate: Probability) {
        self.check_reorder_rate(rate);
        self.change(|c| c.reorder_rate = rate);
    }

    /// Set the probability of flushing unsynced mutations when a blob reopens.
    pub fn set_reopen_flush_rate(&self, rate: Probability) {
        self.change(|c| c.reopen_flush_rate = rate);
    }

    // A panic hook may inspect the policy. Validate outside the lock and let
    // change recheck revocation under the lock before publishing the edit.
    #[track_caller]
    fn check_reorder_rate(&self, rate: Probability) {
        if !self.revoked.is_set() {
            FaultConfig::check_reorder_rate(rate);
        }
    }

    // A live edit takes effect at this check. Policy readers, including the
    // checkpoint, wait for the edit to finish before observing the settings.
    fn change(&self, apply: impl FnOnce(&mut FaultConfig)) {
        let mut config = self.config.write();
        if !self.revoked.is_set() {
            apply(&mut config);
        }
    }
}
