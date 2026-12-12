//! Metrics collected from bcmalloc.
//!
//! The family is registered only when the process's global allocator is
//! [`commonware_allocator::bcmalloc::Bcmalloc`], installed directly or
//! wrapped by another allocator. Counters are raised to the cumulative value
//! read from each snapshot of its region.

use crate::telemetry::metrics::{Counter, Gauge, GaugeExt, Register, raw};
use commonware_allocator::bcmalloc::{self, Bcmalloc, Kind, METRICS, Region, Stats};
use std::sync::{LazyLock, atomic::Ordering};
use tracing::warn;

/// The region of the global allocator, if it is bcmalloc.
///
/// A probe allocation lands in a bcmalloc region exactly when allocations
/// reach it, whichever wrapper installed bcmalloc as the global allocator. The
/// global allocator is fixed for the life of the process, so one probe
/// suffices. Every runtime constructs these metrics, so the warning is logged
/// once per process.
static GLOBAL: LazyLock<Option<&'static Region<'static>>> = LazyLock::new(|| {
    let region = Bcmalloc::global();
    if region.is_none() {
        warn!("bcmalloc metrics enabled but bcmalloc is not the global allocator");
    }
    region
});

/// Reads one statistic from a pair of snapshots.
type Read = fn(&Stats, &bcmalloc::Metrics) -> u64;

/// The registered series, each with the statistic that feeds it.
pub struct Metrics {
    region: &'static Region<'static>,
    gauges: Vec<(Gauge, Read)>,
    counters: Vec<(Counter, Read)>,
}

impl Metrics {
    /// Registers the allocator family if bcmalloc is the global allocator.
    /// Otherwise returns `None`, and the first call in the process logs a
    /// warning.
    pub fn init(registry: &mut impl Register) -> Option<Self> {
        let region = (*GLOBAL)?;
        let mut registry = registry.sub_registry("allocator");
        let mut gauges = Vec::new();
        let mut counters = Vec::new();
        for metric in &METRICS {
            match metric.kind {
                Kind::Gauge => {
                    let gauge = registry.register(metric.name, metric.help, raw::Gauge::default());
                    gauges.push((gauge, metric.read));
                }
                Kind::Counter => {
                    let counter =
                        registry.register(metric.name, metric.help, raw::Counter::default());
                    counters.push((counter, metric.read));
                }
            }
        }
        let mut metrics = Self {
            region,
            gauges,
            counters,
        };
        metrics.update();
        Some(metrics)
    }

    /// Reads the current statistics into the metrics.
    pub fn update(&mut self) {
        let stats = self.region.stats();
        let snapshot = self.region.metrics();
        for (gauge, read) in &self.gauges {
            let _ = gauge.try_set(read(&stats, &snapshot));
        }
        for (counter, read) in &self.counters {
            counter
                .inner()
                .fetch_max(read(&stats, &snapshot), Ordering::Relaxed);
        }
    }
}
