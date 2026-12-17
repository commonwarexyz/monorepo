//! Utility functions for metrics

mod batched;
pub mod histogram;
mod registration;
pub mod status;
pub(crate) mod task;

/// Prefix for runtime metrics.
pub(crate) const METRICS_PREFIX: &str = "runtime";

pub use commonware_runtime_macros::{EncodeLabelSet, EncodeLabelValue, EncodeStruct};
pub use prometheus_client::{
    collector, encoding,
    encoding::{
        CounterValueEncoder, DescriptorEncoder, EncodeCounterValue, EncodeExemplarTime,
        EncodeExemplarValue, EncodeGaugeValue, EncodeLabel, EncodeLabelKey,
        EncodeLabelSet as EncodeLabelSetTrait, EncodeLabelValue as EncodeLabelValueTrait,
        EncodeMetric, ExemplarValueEncoder, GaugeValueEncoder, LabelEncoder, LabelKeyEncoder,
        LabelSetEncoder, LabelValueEncoder, MetricEncoder, NoLabelSet,
    },
    metrics::{MetricType, TypedMetric},
    registry,
    registry::Metric,
};

/// Underlying Prometheus metric types. Used when constructing a metric
/// to pass to [`crate::Metrics::register`].
pub mod raw {
    pub use prometheus_client::metrics::{
        counter::Counter,
        family::{self, Family},
        gauge::Gauge,
        histogram::Histogram,
    };
}

pub use batched::{Batchable, Batched};
use commonware_utils::sync::Mutex;
use prometheus_client::encoding::{
    MetricEncoder as PromMetricEncoder,
    text::{encode, encode_eof},
};
pub use registration::Registration;
use std::{
    any::Any,
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    ops::Deref,
    sync::{Arc, Weak, atomic::Ordering},
};

/// Native integer width used by [`raw::Gauge`] on this target.
///
/// `i64` on platforms with 64-bit atomics, `i32` otherwise. Matches
/// `prometheus_client::metrics::gauge::Gauge`'s backing type.
#[cfg(target_has_atomic = "64")]
pub type GaugeValue = i64;
#[cfg(not(target_has_atomic = "64"))]
pub type GaugeValue = i32;

/// A registered counter metric.
pub type Counter = Registered<raw::Counter>;
/// A registered gauge metric.
pub type Gauge = Registered<raw::Gauge>;
/// A registered histogram metric.
pub type Histogram = Registered<raw::Histogram>;
/// A registered family of counters keyed by `L`.
pub type CounterFamily<L> = Registered<raw::Family<L, raw::Counter>>;
/// A registered family of gauges keyed by `L`.
pub type GaugeFamily<L> = Registered<raw::Family<L, raw::Gauge>>;

/// Convenience methods for Prometheus gauges.
pub trait GaugeExt {
    /// Set a gauge from a lossless integer conversion.
    fn try_set<T: TryInto<GaugeValue>>(&self, value: T) -> Result<GaugeValue, T::Error>;

    /// Atomically raise a gauge to at least the provided value.
    fn try_set_max<T: TryInto<GaugeValue>>(&self, value: T) -> Result<GaugeValue, T::Error>;
}

impl GaugeExt for raw::Gauge {
    fn try_set<T: TryInto<GaugeValue>>(&self, value: T) -> Result<GaugeValue, T::Error> {
        let value = value.try_into()?;
        Ok(self.set(value))
    }

    fn try_set_max<T: TryInto<GaugeValue>>(&self, value: T) -> Result<GaugeValue, T::Error> {
        let value = value.try_into()?;
        Ok(self.inner().fetch_max(value, Ordering::Relaxed))
    }
}

pub use histogram::HistogramExt;

/// One-line constructors for the common metric types.
pub trait MetricsExt: crate::Metrics {
    /// Register a counter with the runtime.
    fn counter<N: Into<String>, H: Into<String>>(&self, name: N, help: H) -> Counter {
        self.register(name, help, raw::Counter::default())
    }

    /// Register a gauge with the runtime.
    fn gauge<N: Into<String>, H: Into<String>>(&self, name: N, help: H) -> Gauge {
        self.register(name, help, raw::Gauge::default())
    }

    /// Register a histogram with the runtime.
    fn histogram<N: Into<String>, H: Into<String>, I>(
        &self,
        name: N,
        help: H,
        buckets: I,
    ) -> Histogram
    where
        I: IntoIterator<Item = f64>,
    {
        self.register(name, help, raw::Histogram::new(buckets))
    }

    /// Register a metric family with the runtime.
    fn family<N, H, S, M>(&self, name: N, help: H) -> Registered<raw::Family<S, M>>
    where
        N: Into<String>,
        H: Into<String>,
        S: Clone + std::hash::Hash + Eq,
        M: Default,
        raw::Family<S, M>: Metric,
    {
        self.register(name, help, raw::Family::<S, M>::default())
    }
}

impl<T: crate::Metrics> MetricsExt for T {}

/// Validates that a label matches Prometheus metric name format: `[a-zA-Z][a-zA-Z0-9_]*`.
///
/// # Panics
///
/// Panics if the label is empty, starts with a non-alphabetic character,
/// or contains characters other than `[a-zA-Z0-9_]`.
pub fn validate_label(label: &str) {
    let mut chars = label.chars();
    assert!(
        chars.next().is_some_and(|c| c.is_ascii_alphabetic()),
        "label must start with [a-zA-Z]: {label}"
    );
    assert!(
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "label must only contain [a-zA-Z0-9_]: {label}"
    );
}

/// Add an attribute to a sorted attribute list, maintaining sorted order via binary search.
///
/// A duplicate key has its value overwritten.
pub fn add_attribute(
    attributes: &mut Vec<(String, String)>,
    key: &str,
    value: impl std::fmt::Display,
) {
    let key_string = key.to_string();
    let value_string = value.to_string();

    match attributes.binary_search_by(|(k, _)| k.cmp(&key_string)) {
        Ok(pos) => attributes[pos].1 = value_string,
        Err(pos) => attributes.insert(pos, (key_string, value_string)),
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn matches_metric_name(full: &str, name: &str) -> bool {
    full == name
        || full
            .strip_suffix(name)
            .is_some_and(|prefix| prefix.ends_with('_'))
}

/// Return `true` if encoded Prometheus metrics contain a sample with `name` and `value`.
///
/// `name` may be either the full encoded metric name or its unprefixed suffix.
/// Labels attached to the sample are ignored.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn has_metric_value(metrics: &str, name: &str, value: impl std::fmt::Display) -> bool {
    let value = value.to_string();
    metric_samples(metrics, name).any(|(_, sample_value)| sample_value == value)
}

/// Iterate over the label set and value of encoded Prometheus samples matching `name`.
///
/// `name` may be either the full encoded metric name or its unprefixed suffix. Label sets are
/// returned without their surrounding braces and are empty for unlabeled samples.
#[cfg(any(test, feature = "test-utils"))]
pub fn metric_samples<'a>(
    metrics: &'a str,
    name: &'a str,
) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
    named_metric_samples(metrics, name).map(|(_, labels, value)| (labels, value))
}

/// Iterates over the full encoded name, label set, and value of encoded Prometheus samples
/// matching `name`, as [`metric_samples`] does.
#[cfg(any(test, feature = "test-utils"))]
fn named_metric_samples<'a>(
    metrics: &'a str,
    name: &'a str,
) -> impl Iterator<Item = (&'a str, &'a str, &'a str)> + 'a {
    metrics.lines().filter_map(move |line| {
        let line = line.trim();
        if line.starts_with('#') {
            return None;
        }

        let sample_end = line.find(|c: char| c == '{' || c.is_whitespace())?;
        let sample_name = &line[..sample_end];
        if !matches_metric_name(sample_name, name) {
            return None;
        }

        let mut rest = &line[sample_end..];
        let labels = if let Some(labeled) = rest.strip_prefix('{') {
            // Label values may contain braces and escaped quotes. Only an unquoted brace ends
            // the label set.
            let mut quoted = false;
            let mut escaped = false;
            let labels_end = labeled.bytes().position(|byte| {
                if quoted {
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        quoted = false;
                    }
                    false
                } else if byte == b'"' {
                    quoted = true;
                    false
                } else {
                    byte == b'}'
                }
            })?;
            rest = &labeled[labels_end + 1..];
            &labeled[..labels_end]
        } else {
            ""
        };
        if !rest.chars().next().is_some_and(char::is_whitespace) {
            return None;
        }

        Some((sample_name, labels, rest.split_whitespace().next()?))
    })
}

/// Iterates over complete label pairs, decoding the Prometheus label escapes `\\`, `\"` and `\n`.
/// Any other backslash is kept literally with the character after it.
#[cfg(any(test, feature = "test-utils"))]
fn metric_labels(mut labels: &str) -> impl Iterator<Item = (&str, Cow<'_, str>)> {
    std::iter::from_fn(move || {
        let (key, rest) = labels.trim_start().split_once('=')?;
        let rest = rest.trim_start().strip_prefix('"')?;
        let mut escaped = false;
        let end = rest.bytes().position(|byte| {
            if escaped {
                escaped = false;
                false
            } else if byte == b'\\' {
                escaped = true;
                false
            } else {
                byte == b'"'
            }
        })?;
        let value = &rest[..end];
        labels = rest[end + 1..].trim_start().strip_prefix(',').unwrap_or("");
        let value = if value.contains('\\') {
            let mut decoded = String::with_capacity(value.len());
            let mut chars = value.chars();
            while let Some(c) = chars.next() {
                if c != '\\' {
                    decoded.push(c);
                    continue;
                }
                match chars.next()? {
                    'n' => decoded.push('\n'),
                    '"' => decoded.push('"'),
                    '\\' => decoded.push('\\'),
                    other => {
                        decoded.push('\\');
                        decoded.push(other);
                    }
                }
            }
            Cow::Owned(decoded)
        } else {
            Cow::Borrowed(value)
        };
        Some((key.trim_end(), value))
    })
}

/// Returns the sum of every sample of `name` in encoded Prometheus `metrics` whose labels include
/// each `(key, value)` pair of `labels`.
///
/// `name` may be either the full encoded metric name or its unprefixed suffix. Label values are
/// compared after decoding the Prometheus escapes `\\`, `\"` and `\n`. Any other backslash is
/// literal. Because this crate's encoder writes label values unescaped, a value containing a
/// quote, a newline, or a backslash followed by `\`, `"` or `n` cannot be recovered, and a
/// value ending in a backslash can hide its whole sample.
///
/// # Panics
///
/// Panics if a matching sample's value is not a number.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn metric_sum(metrics: &str, name: &str, labels: &[(&str, &str)]) -> f64 {
    metric_samples(metrics, name)
        .filter(|(sample_labels, _)| {
            labels.iter().all(|(key, value)| {
                metric_labels(sample_labels)
                    .any(|(sample_key, sample_value)| sample_key == *key && sample_value == *value)
            })
        })
        .map(|(_, value)| {
            value
                .parse::<f64>()
                .expect("metric sample value is a number")
        })
        .sum()
}

/// Returns the upper bound of the first bucket of histogram `name` in encoded Prometheus `metrics`
/// that holds its `percentile`-th percentile sample, with the histogram's sample count.
///
/// A series is the set of bucket samples that share their full encoded metric name and every label
/// but `le`. Every series must use the same bucket bounds, and buckets with the same bound are
/// summed across series. `name` may be either the full encoded metric name or its unprefixed
/// suffix, without the `_bucket` suffix, so every histogram ending in `name` contributes series.
/// Label values are decoded as in [`metric_sum`]. The percentile-0 sample is the first sample.
/// Returns `None` when the histogram is absent or holds no samples. The bound is infinite when the
/// percentile falls beyond the largest finite bucket. With finite bucket bounds, an observation
/// of positive infinity lands in no bucket and is not counted.
///
/// # Panics
///
/// Panics if `percentile` is above 100, if a bucket's bound is not a number or its count is not
/// an integer, or if two series have different bucket bounds.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn histogram_percentile(metrics: &str, name: &str, percentile: u64) -> Option<(f64, u64)> {
    assert!(percentile <= 100, "percentile must be at most 100");
    let bucket = format!("{name}_bucket");
    let mut series = BTreeMap::<(&str, Vec<(&str, Cow<'_, str>)>), Vec<(f64, u64)>>::new();
    for (sample_name, labels, value) in named_metric_samples(metrics, &bucket) {
        let mut bound = None;
        let mut key = Vec::new();
        for (label, label_value) in metric_labels(labels) {
            if label == "le" {
                bound = Some(label_value);
            } else {
                key.push((label, label_value));
            }
        }
        let Some(bound) = bound else {
            continue;
        };
        key.sort();
        let bound = match bound.as_ref() {
            "+Inf" => f64::INFINITY,
            bound => bound.parse().expect("histogram bucket bound is a number"),
        };
        let count = value.parse().expect("histogram bucket count is an integer");
        series
            .entry((sample_name, key))
            .or_default()
            .push((bound, count));
    }

    let mut series = series.into_values().map(|mut buckets| {
        buckets.sort_by(|(left, _), (right, _)| left.total_cmp(right));
        buckets
    });
    let mut buckets = series.next()?;
    for other in series {
        // Summing series with different bounds would credit a sample to a bucket that does not
        // bound it in its own series.
        assert!(
            buckets.len() == other.len()
                && buckets
                    .iter()
                    .zip(&other)
                    .all(|((left, _), (right, _))| left.total_cmp(right).is_eq()),
            "histogram series have different bucket bounds"
        );
        for ((_, total), (_, count)) in buckets.iter_mut().zip(other) {
            *total += count;
        }
    }

    let samples = buckets.last().map(|(_, count)| *count)?;
    if samples == 0 {
        return None;
    }
    // The product of two u64 values fits in a u128. The rank of the first sample is 1.
    let rank = (u128::from(samples) * u128::from(percentile))
        .div_ceil(100)
        .max(1);
    buckets
        .into_iter()
        .find_map(|(bound, count)| (u128::from(count) >= rank).then_some((bound, samples)))
}

/// Count the number of running tasks whose name starts with the given prefix.
///
/// This function encodes metrics and counts tasks that are currently running
/// (have a value of 1) and whose name starts with the specified prefix.
///
/// This is useful for verifying that all child tasks under a given label hierarchy
/// have been properly shut down.
///
/// # Example
///
/// ```rust
/// use commonware_runtime::{
///     deterministic, telemetry::metrics::count_running_tasks, Clock, Metrics, Runner, Spawner,
///     Supervisor,
/// };
/// use std::time::Duration;
///
/// let executor = deterministic::Runner::default();
/// executor.start(|context| async move {
///     // Spawn a task under a labeled context
///     let handle = context.child("worker").spawn(|ctx| async move {
///         ctx.sleep(Duration::from_secs(100)).await;
///     });
///
///     // Allow the task to start
///     context.sleep(Duration::from_millis(10)).await;
///
///     // Count running tasks with "worker" prefix
///     let count = count_running_tasks(&context, "worker");
///     assert!(count > 0, "worker task should be running");
///
///     // Abort the task
///     handle.abort();
///     let _ = handle.await;
///     context.sleep(Duration::from_millis(10)).await;
///
///     // Verify task is stopped
///     let count = count_running_tasks(&context, "worker");
///     assert_eq!(count, 0, "worker task should be stopped");
/// });
/// ```
#[cfg(any(test, feature = "test-utils"))]
pub fn count_running_tasks(metrics: &impl crate::Metrics, prefix: &str) -> usize {
    let encoded = metrics.encode();
    encoded
        .lines()
        .filter_map(|line| {
            if !line.starts_with("runtime_tasks_running{") || !line.contains("kind=\"Task\"") {
                return None;
            }
            let name = line.split("name=\"").nth(1)?.split('"').next()?;
            if !name.starts_with(prefix) {
                return None;
            }
            line.trim_end().rsplit(' ').next()?.parse::<usize>().ok()
        })
        .sum()
}

// Adaptation of client_rust's internal descriptor encoder.
//
// Source:
// https://github.com/prometheus/client_rust/blob/4a6d40a55443d5b18f5be311d246c03e56f417d6/src/encoding/text.rs#L218-L275
fn encode_descriptor<W>(
    writer: &mut W,
    name: &str,
    help: &str,
    metric_type: MetricType,
) -> Result<(), std::fmt::Error>
where
    W: std::fmt::Write,
{
    writer.write_str("# HELP ")?;
    writer.write_str(name)?;
    writer.write_str(" ")?;
    writer.write_str(help)?;
    writer.write_str("\n# TYPE ")?;
    writer.write_str(name)?;
    writer.write_str(" ")?;
    writer.write_str(metric_type.as_str())?;
    writer.write_str("\n")?;
    Ok(())
}

/// Join a metric or label prefix with a child name using Prometheus' `_` separator.
pub(crate) fn prefixed_name(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}_{name}")
    }
}

/// Build a child context label by appending `label` to `prefix`, asserting that
/// `label` is valid and does not shadow the reserved runtime metric prefix.
pub(crate) fn child_label(prefix: &str, label: &str) -> String {
    validate_label(label);
    let name = prefixed_name(prefix, label);
    assert!(
        !name.starts_with(METRICS_PREFIX),
        "using runtime label is not allowed"
    );
    name
}

struct RegistryGuard {
    id: usize,
    registry: Weak<Mutex<RegistryInner>>,
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        let Some(registry) = self.registry.upgrade() else {
            return;
        };

        // A metric destructor may release another registration in this registry.
        let retired = registry.lock().release_registration(self.id);
        drop(retired);
    }
}

/// A metric handle whose lifetime controls registry exposure and attached cleanup.
#[must_use = "registered metrics are removed when the returned handle is dropped"]
pub struct Registered<M> {
    metric: Arc<M>,
    registration: Registration,
}

impl<M> Clone for Registered<M> {
    fn clone(&self) -> Self {
        Self {
            metric: self.metric.clone(),
            registration: self.registration.clone(),
        }
    }
}

impl<M> Registered<M> {
    /// Create a metric handle with an explicit lifecycle registration.
    ///
    /// The provided [`Registration`] controls what happens when the last clone
    /// of this handle is dropped. Use [`Self::detached`] when the handle needs no
    /// registry entry or cleanup.
    pub fn with_registration(metric: M, registration: Registration) -> Self {
        Self {
            metric: Arc::new(metric),
            registration,
        }
    }

    /// Create a metric handle with no registry entry and no cleanup on drop.
    pub fn detached(metric: M) -> Self {
        Self::with_registration(metric, Registration::from(()))
    }

    pub fn metric(&self) -> &M {
        self.metric.as_ref()
    }
}

impl<S, M, C> Registered<raw::Family<S, M, C>>
where
    S: Clone + std::hash::Hash + Eq,
    C: raw::family::MetricConstructor<M>,
{
    pub fn get_by<Q>(
        &self,
        label_set: &Q,
    ) -> Option<impl Deref<Target = M> + '_ + use<'_, Q, S, M, C>>
    where
        for<'a> S: From<&'a Q>,
    {
        let label_set = S::from(label_set);
        self.get(&label_set)
    }

    pub fn get_or_create_by<Q>(
        &self,
        label_set: &Q,
    ) -> impl Deref<Target = M> + '_ + use<'_, Q, S, M, C>
    where
        for<'a> S: From<&'a Q>,
    {
        let label_set = S::from(label_set);
        self.get_or_create(&label_set)
    }

    pub fn remove_by<Q>(&self, label_set: &Q) -> bool
    where
        for<'a> S: From<&'a Q>,
    {
        let label_set = S::from(label_set);
        self.remove(&label_set)
    }
}

impl<M> Deref for Registered<M> {
    type Target = M;

    fn deref(&self) -> &Self::Target {
        self.metric()
    }
}

impl<M: std::fmt::Debug> std::fmt::Debug for Registered<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("metric", self.metric())
            .finish_non_exhaustive()
    }
}

type MetricAttributes = Vec<(Cow<'static, str>, Cow<'static, str>)>;
type MetricKey = (String, MetricAttributes);
type SampleEncoder = dyn Fn(&mut String) -> Result<(), std::fmt::Error> + Send + Sync;

struct PendingMetricEntry {
    family_name: String,
    attributes: MetricAttributes,
    encode_samples: Arc<SampleEncoder>,
    metric_any: Arc<dyn Any + Send + Sync>,
}

pub(crate) struct SharedMetric<M>(pub(crate) Arc<M>);

impl<M: std::fmt::Debug> std::fmt::Debug for SharedMetric<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl<M: EncodeMetric> EncodeMetric for SharedMetric<M> {
    fn encode(&self, encoder: PromMetricEncoder<'_>) -> Result<(), std::fmt::Error> {
        self.0.encode(encoder)
    }

    fn metric_type(&self) -> MetricType {
        self.0.metric_type()
    }
}

fn create_sample_encoder<M>(
    name: String,
    labels: MetricAttributes,
    metric: Arc<M>,
) -> Arc<SampleEncoder>
where
    M: Metric,
{
    // TODO (#3659): Avoid allocating an upstream registry per metric once
    // `prometheus-client` exposes a public sample-only `MetricEncoder` path
    // for encoding one metric with const labels.
    let mut registry = registry::Registry::with_labels(labels.into_iter());
    registry.register(name, "", SharedMetric(metric));

    Arc::new(move |samples| {
        let mut encoded = String::new();
        encode(&mut encoded, &registry).expect("encoding temporary metric registry failed");
        for line in encoded.lines() {
            if line.starts_with('#') {
                continue;
            }
            samples.push_str(line);
            samples.push('\n');
        }
        Ok(())
    })
}

fn owned_attributes(attributes: Vec<(String, String)>) -> MetricAttributes {
    attributes
        .into_iter()
        .map(|(k, v)| (Cow::Owned(k), Cow::Owned(v)))
        .collect()
}

// Match upstream prometheus-client's `Descriptor::new` normalization.
//
// Source:
// https://github.com/prometheus/client_rust/blob/4a6d40a55443d5b18f5be311d246c03e56f417d6/src/registry.rs#L340-L348
fn normalize_help(help: String) -> String {
    help + "."
}

struct MetricEntry {
    family_name: String,
    attributes: MetricAttributes,
    encode_samples: Arc<SampleEncoder>,
    metric_any: Arc<dyn Any + Send + Sync>,
    claims: usize,
    family_index: usize,
}

#[derive(Debug)]
struct MetricFamily {
    help: String,
    metric_type: MetricType,
    descriptor: Arc<str>,
    metric_ids: Vec<usize>,
}

/// Manages metrics with explicit lifetimes.
#[derive(Clone)]
pub struct Registry {
    inner: Arc<Mutex<RegistryInner>>,
}

struct RegistryInner {
    /// Dense metric storage indexed by stable metric id.
    metrics: Vec<Option<MetricEntry>>,
    /// Metric ids that can be reused after a metric is fully unregistered.
    free_metric_ids: Vec<usize>,
    /// Metric families keyed by family name, kept sorted for deterministic encoding.
    families: BTreeMap<String, MetricFamily>,
    /// Exact metric keys for duplicate registration detection.
    keys: HashMap<MetricKey, usize>,
    /// Monotonic id source used when there is no reusable metric slot.
    next_metric_id: usize,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(RegistryInner::new())),
        }
    }

    pub(crate) fn register<M>(
        &self,
        name: String,
        help: String,
        attributes: Vec<(String, String)>,
        metric: Arc<M>,
    ) -> Registered<M>
    where
        M: Metric,
    {
        let attributes = owned_attributes(attributes);
        let help = normalize_help(help);
        let metric_type = metric.metric_type();
        let key = (name.clone(), attributes.clone());
        let registry = Arc::downgrade(&self.inner);

        // Keep the incoming metric alive until after the lock is released, even on a duplicate.
        let mut inner = self.inner.lock();
        if let Some(existing_id) = inner.keys.get(&key).copied() {
            let entry = inner.metric_ref(existing_id);
            if let Some(family) = inner.families.get(&name) {
                assert_eq!(
                    family.help, help,
                    "metric family `{}` registered with inconsistent help text",
                    name
                );
            }
            let existing_metric = Arc::clone(&entry.metric_any)
                .downcast::<M>()
                .unwrap_or_else(|_| {
                    panic!(
                        "duplicate metric `{}` with attributes {:?} registered with different type",
                        key.0, key.1
                    )
                });
            inner.claim_registration(existing_id);
            return Registered {
                metric: existing_metric,
                registration: Registration::from(RegistryGuard {
                    id: existing_id,
                    registry,
                }),
            };
        }

        // The first registration owns the encoder. Subsequent claims share it.
        inner.assert_family_matches(&name, &help, metric_type);
        let encode_samples =
            create_sample_encoder(name.clone(), attributes.clone(), metric.clone());

        let id = inner.allocate_metric_id();
        let registration = Registration::from(RegistryGuard { id, registry });
        let metric_any: Arc<dyn Any + Send + Sync> = metric.clone();
        inner.insert_metric_entry(
            id,
            help,
            metric_type,
            PendingMetricEntry {
                family_name: name,
                attributes,
                encode_samples,
                metric_any,
            },
        );
        Registered {
            metric,
            registration,
        }
    }

    pub fn encode(&self) -> String {
        // Take a snapshot of the registered families and their sample order. An encoder can release another metric
        // while it runs, including by canceling the task that owns its handle.
        let (families, encoders) = {
            let inner = self.inner.lock();
            let mut families = Vec::with_capacity(inner.families.len());
            let mut encoders = Vec::with_capacity(inner.keys.len());
            for family in inner.families.values() {
                let start = encoders.len();
                for &id in &family.metric_ids {
                    encoders.push(inner.metric_ref(id).encode_samples.clone());
                }
                families.push((family.descriptor.clone(), start..encoders.len()));
            }
            (families, encoders)
        };

        // Suppress the descriptor for families with no samples, as prometheus-client does.
        let mut output = String::new();
        let mut samples = String::new();
        for (descriptor, range) in families {
            samples.clear();
            for encode in &encoders[range] {
                encode(&mut samples).expect("encoding live metric samples failed");
            }
            if !samples.is_empty() {
                output.push_str(&descriptor);
                output.push_str(&samples);
            }
        }

        encode_eof(&mut output).expect("encoding EOF failed");
        output
    }
}

impl RegistryInner {
    fn new() -> Self {
        Self {
            metrics: Vec::new(),
            free_metric_ids: Vec::new(),
            families: BTreeMap::new(),
            keys: HashMap::new(),
            next_metric_id: 0,
        }
    }

    fn metric_slot_mut(&mut self, id: usize) -> &mut Option<MetricEntry> {
        if id == self.metrics.len() {
            self.metrics.push(None);
        }
        &mut self.metrics[id]
    }

    fn metric_ref(&self, id: usize) -> &MetricEntry {
        self.metrics
            .get(id)
            .and_then(Option::as_ref)
            .expect("metric id missing from registry")
    }

    fn metric_mut(&mut self, id: usize) -> &mut MetricEntry {
        self.metrics
            .get_mut(id)
            .and_then(Option::as_mut)
            .expect("metric id missing from registry")
    }

    fn allocate_metric_id(&mut self) -> usize {
        if let Some(id) = self.free_metric_ids.pop() {
            return id;
        }
        let id = self.next_metric_id;
        self.next_metric_id = self
            .next_metric_id
            .checked_add(1)
            .expect("metric id overflow");
        id
    }

    fn assert_family_matches(&self, name: &str, help: &str, metric_type: MetricType) {
        if let Some(family) = self.families.get(name) {
            assert_eq!(
                family.help, help,
                "metric family `{}` registered with inconsistent help text",
                name
            );
            assert_eq!(
                family.metric_type.as_str(),
                metric_type.as_str(),
                "metric family `{}` registered with inconsistent metric type",
                name
            );
        }
    }

    fn insert_metric_entry(
        &mut self,
        id: usize,
        help: String,
        metric_type: MetricType,
        entry: PendingMetricEntry,
    ) {
        let PendingMetricEntry {
            family_name,
            attributes,
            encode_samples,
            metric_any,
        } = entry;
        self.keys
            .insert((family_name.clone(), attributes.clone()), id);
        let family = match self.families.entry(family_name.clone()) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                let mut descriptor = String::new();
                encode_descriptor(&mut descriptor, &family_name, &help, metric_type)
                    .expect("encoding cached descriptor failed");
                entry.insert(MetricFamily {
                    help,
                    metric_type,
                    descriptor: descriptor.into(),
                    metric_ids: Vec::new(),
                })
            }
        };
        let family_index = family.metric_ids.len();
        family.metric_ids.push(id);
        self.metric_slot_mut(id).replace(MetricEntry {
            family_name,
            attributes,
            encode_samples,
            metric_any,
            claims: 1,
            family_index,
        });
    }

    fn claim_registration(&mut self, id: usize) {
        let entry = self.metric_mut(id);
        entry.claims = entry
            .claims
            .checked_add(1)
            .expect("registration claims overflow");
    }

    fn release_registration(&mut self, id: usize) -> Option<Arc<dyn Any + Send + Sync>> {
        let entry = self.metric_mut(id);
        entry.claims = entry
            .claims
            .checked_sub(1)
            .expect("registration claim count underflow");
        if entry.claims > 0 {
            return None;
        }

        // Detach the metric while preserving the family's dense index.
        let metric = self
            .metrics
            .get_mut(id)
            .and_then(Option::take)
            .expect("metric id missing from registry");
        let MetricEntry {
            family_name,
            attributes,
            family_index,
            metric_any,
            ..
        } = metric;
        let key = (family_name, attributes);
        if self.keys.get(&key).copied() == Some(id) {
            self.keys.remove(&key);
        }
        let (family_name, _) = key;
        let (swapped_metric_id, remove_family) = {
            let family = self
                .families
                .get_mut(&family_name)
                .expect("family missing during unregister");
            let removed = family.metric_ids.swap_remove(family_index);
            assert_eq!(removed, id, "family index mismatch during unregister");
            let swapped = family.metric_ids.get(family_index).copied();
            (swapped, family.metric_ids.is_empty())
        };
        if let Some(swapped_metric_id) = swapped_metric_id {
            self.metric_mut(swapped_metric_id).family_index = family_index;
        }
        if remove_family {
            self.families.remove(&family_name);
        }
        self.free_metric_ids.push(id);
        Some(metric_any)
    }
}

pub(crate) struct Scope {
    registry: Registry,
    prefix: String,
}

pub(crate) trait Register {
    /// Register a metric under this scope's prefix.
    fn register<M: Metric>(&mut self, name: &str, help: &str, metric: M) -> Registered<M>;

    /// Create a child scope by appending `prefix` to the current prefix.
    fn sub_registry(&mut self, prefix: &str) -> Scope;
}

impl Register for Registry {
    fn register<M: Metric>(&mut self, name: &str, help: &str, metric: M) -> Registered<M> {
        validate_label(name);
        Self::register(
            self,
            name.to_string(),
            help.to_string(),
            Vec::new(),
            Arc::new(metric),
        )
    }

    fn sub_registry(&mut self, prefix: &str) -> Scope {
        validate_label(prefix);
        Scope {
            registry: self.clone(),
            prefix: prefix.to_string(),
        }
    }
}

impl Register for Scope {
    fn register<M: Metric>(&mut self, name: &str, help: &str, metric: M) -> Registered<M> {
        validate_label(name);
        let name = prefixed_name(&self.prefix, name);
        let help = help.to_string();
        let metric = Arc::new(metric);
        Registry::register(&self.registry, name, help, Vec::new(), metric)
    }

    fn sub_registry(&mut self, prefix: &str) -> Scope {
        validate_label(prefix);
        Self {
            registry: self.registry.clone(),
            prefix: prefixed_name(&self.prefix, prefix),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Metrics as _, Runner, Spawner, Supervisor as _, deterministic};
    use commonware_macros::test_traced;
    use futures::future;
    use std::sync::mpsc::{self, TryRecvError};

    #[test]
    fn metric_sum_matches_complete_labels() {
        let metrics = r#"
syncs_total{other_kind="journal"} 2
syncs_total{kind="journal",detail="kind=\"snapshot\""} 3
syncs_total{kind="snapshot",detail="kind=\"journal\""} 5
"#;
        assert_eq!(
            metric_sum(metrics, "syncs_total", &[("kind", "journal")]),
            3.0
        );
    }

    #[test]
    fn metric_sum_matches_escaped_label_values() {
        let metrics = r#"items_total{path="a\\b\"c\n雪,}",node="a"} 7"#;
        assert_eq!(
            metric_sum(
                metrics,
                "items_total",
                &[("path", "a\\b\"c\n雪,}"), ("node", "a")]
            ),
            7.0
        );
    }

    #[test]
    fn helpers_match_encoded_label_values_with_a_backslash() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let context = context.with_attribute("path", "a\\b");
            let items = context.counter("items", "Items.");
            items.inc_by(3);
            let latency = context.histogram("latency", "Latency.", [1.0, 2.0]);
            latency.observe(1.5);

            // The encoder writes label values unescaped.
            let encoded = context.encode();
            assert!(encoded.contains(r#"path="a\b""#), "{encoded}");
            assert_eq!(
                metric_sum(&encoded, "items_total", &[("path", "a\\b")]),
                3.0,
                "{encoded}"
            );
            assert_eq!(
                histogram_percentile(&encoded, "latency", 50),
                Some((2.0, 1)),
                "{encoded}"
            );
        });
    }

    #[test]
    fn histogram_percentile_matches_complete_bucket_label() {
        let metrics = r#"
latency_bucket{note="a,b}c\"d\\e\nf",role="worker",le="0.01"} 1
latency_bucket{note="a,b}c\"d\\e\nf",role="worker",le="+Inf"} 1
latency_bucket{role="0.001"} 10
"#;
        assert_eq!(
            histogram_percentile(metrics, "latency", 50),
            Some((0.01, 1))
        );
    }

    #[test]
    fn metric_sum_adds_matching_samples_with_every_label() {
        let metrics = "\
# HELP node_syncs_total Syncs.
node_syncs_total{kind=\"journal\",node=\"a\"} 2
node_syncs_total{kind=\"journal\",node=\"b\"} 3
node_syncs_total{kind=\"snapshot\",node=\"a\"} 5
node_resyncs_total 7
";
        assert_eq!(metric_sum(metrics, "syncs_total", &[]), 10.0);
        assert_eq!(
            metric_sum(metrics, "syncs_total", &[("kind", "journal")]),
            5.0
        );
        assert_eq!(
            metric_sum(
                metrics,
                "node_syncs_total",
                &[("kind", "journal"), ("node", "b")]
            ),
            3.0
        );
        assert_eq!(metric_sum(metrics, "missing_total", &[]), 0.0);
    }

    #[test]
    fn histogram_percentile_sums_buckets_across_label_sets() {
        let metrics = "\
latency_bucket{node=\"a\",le=\"0.001\"} 2
latency_bucket{node=\"a\",le=\"0.01\"} 8
latency_bucket{node=\"a\",le=\"+Inf\"} 10
latency_bucket{node=\"b\",le=\"0.001\"} 0
latency_bucket{node=\"b\",le=\"0.01\"} 9
latency_bucket{node=\"b\",le=\"+Inf\"} 10
";
        assert_eq!(
            histogram_percentile(metrics, "latency", 10),
            Some((0.001, 20))
        );
        assert_eq!(
            histogram_percentile(metrics, "latency", 85),
            Some((0.01, 20))
        );
        assert_eq!(
            histogram_percentile(metrics, "latency", 100),
            Some((f64::INFINITY, 20))
        );
        assert_eq!(histogram_percentile(metrics, "missing", 50), None);

        // A bucket sample without a bound is skipped, and an empty histogram has no percentile.
        let empty = "\
empty_bucket{node=\"a\",le=\"0.001\"} 0
empty_bucket{node=\"a\",le=\"+Inf\"} 0
empty_bucket{node=\"a\"} 5
";
        assert_eq!(histogram_percentile(empty, "empty", 50), None);
    }

    #[test]
    fn histogram_percentile_matches_series_by_labels_in_any_order() {
        let metrics = "\
latency_bucket{node=\"a\",role=\"x\",le=\"1\"} 1
latency_bucket{role=\"x\",le=\"2\",node=\"a\"} 2
latency_bucket{le=\"+Inf\",node=\"a\",role=\"x\"} 2
latency_bucket{role=\"x\",node=\"b\",le=\"1\"} 0
latency_bucket{node=\"b\",le=\"2\",role=\"x\"} 1
latency_bucket{node=\"b\",role=\"x\",le=\"+Inf\"} 1
";
        // Each series lists its labels in different orders, so a series is keyed by its labels
        // rather than by their text.
        assert_eq!(histogram_percentile(metrics, "latency", 30), Some((1.0, 3)));
        assert_eq!(
            histogram_percentile(metrics, "latency", 100),
            Some((2.0, 3))
        );
    }

    #[test]
    fn histogram_percentile_keeps_metrics_with_a_shared_suffix_apart() {
        // Both histograms end in `latency` and have the same labels, so only their names tell
        // their series apart.
        let metrics = "\
a_latency_bucket{node=\"x\",le=\"1\"} 50
a_latency_bucket{node=\"x\",le=\"+Inf\"} 50
b_latency_bucket{node=\"x\",le=\"1\"} 0
b_latency_bucket{node=\"x\",le=\"+Inf\"} 50
";
        assert_eq!(
            histogram_percentile(metrics, "latency", 50),
            Some((1.0, 100))
        );
        assert_eq!(
            histogram_percentile(metrics, "latency", 51),
            Some((f64::INFINITY, 100))
        );
        assert_eq!(
            histogram_percentile(metrics, "b_latency", 50),
            Some((f64::INFINITY, 50))
        );
    }

    #[test]
    fn histogram_percentile_zero_is_the_first_sample() {
        let metrics = "\
latency_bucket{le=\"1\"} 0
latency_bucket{le=\"2\"} 5
latency_bucket{le=\"+Inf\"} 5
";
        assert_eq!(histogram_percentile(metrics, "latency", 0), Some((2.0, 5)));
    }

    #[test]
    #[should_panic(expected = "percentile must be at most 100")]
    fn histogram_percentile_rejects_percentile_above_100() {
        let metrics = "latency_bucket{le=\"+Inf\"} 1\n";
        let _ = histogram_percentile(metrics, "latency", 101);
    }

    #[test]
    #[should_panic(expected = "histogram series have different bucket bounds")]
    fn histogram_percentile_rejects_series_with_different_bounds() {
        // Every sample is at most 2, but summing the bounds of both series would put the last
        // sample past every finite bucket.
        let metrics = "\
latency_bucket{node=\"a\",le=\"1\"} 1
latency_bucket{node=\"a\",le=\"+Inf\"} 1
latency_bucket{node=\"b\",le=\"2\"} 1
latency_bucket{node=\"b\",le=\"+Inf\"} 1
";
        let _ = histogram_percentile(metrics, "latency", 100);
    }

    #[test]
    fn histogram_percentile_ranks_large_counts_without_overflow() {
        // `samples * 50` exceeds `u64::MAX`, and the median sample is past the bucket at 1.
        let metrics = format!(
            "latency_bucket{{le=\"1\"}} {}\nlatency_bucket{{le=\"+Inf\"}} {}\n",
            1u64 << 60,
            u64::MAX
        );
        assert_eq!(
            histogram_percentile(&metrics, "latency", 50),
            Some((f64::INFINITY, u64::MAX))
        );
        assert_eq!(
            histogram_percentile(&metrics, "latency", 6),
            Some((1.0, u64::MAX))
        );
    }

    #[test]
    fn histogram_percentile_reads_encoded_overflow_bucket() {
        let mut registry = prometheus_client::registry::Registry::default();
        let histogram = raw::Histogram::new([1.0]);
        registry.register("latency", "Latency.", histogram.clone());
        histogram.observe(2.0);
        let mut encoded = String::new();
        encode(&mut encoded, &registry).unwrap();
        assert_eq!(
            histogram_percentile(&encoded, "latency", 100),
            Some((f64::INFINITY, 1)),
            "{encoded}"
        );
    }

    #[test]
    fn test_has_metric_value_unlabeled() {
        let metrics = "# HELP storage_items_tracked items\nstorage_items_tracked 2\n";
        assert!(has_metric_value(metrics, "items_tracked", 2));
        assert!(has_metric_value(metrics, "storage_items_tracked", 2));
        assert!(!has_metric_value(metrics, "items_tracked_extra", 2));
        assert!(!has_metric_value(metrics, "items_tracked", 3));
    }

    #[test]
    fn test_has_metric_value_labeled() {
        let metrics = r#"storage_init_items_tracked{index="2"} 2"#;
        assert!(has_metric_value(metrics, "items_tracked", 2));
        assert!(has_metric_value(metrics, "storage_init_items_tracked", 2));
    }

    #[test]
    fn test_metric_samples() {
        let metrics = r#"
            # HELP storage_items_tracked items
            storage_items_tracked 2
            storage_init_items_tracked{index="2",path="a}b",quote="a\"b"} 3
            storage_other_items_tracked{index="4"} 5 123
            otheritems_tracked 6
            storage_items_tracked_extra 6
            storage_items_tracked{broken="label} 7
            storage_items_tracked{index="8"}
        "#;

        assert_eq!(
            metric_samples(metrics, "items_tracked").collect::<Vec<_>>(),
            vec![
                ("", "2"),
                (r#"index="2",path="a}b",quote="a\"b""#, "3"),
                (r#"index="4""#, "5"),
            ]
        );
        assert_eq!(
            metric_samples(metrics, "storage_init_items_tracked").collect::<Vec<_>>(),
            vec![(r#"index="2",path="a}b",quote="a\"b""#, "3")]
        );
    }

    #[test_traced]
    fn test_count_running_tasks() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Initially no tasks with "worker" prefix
            assert_eq!(
                count_running_tasks(&context, "worker"),
                0,
                "no worker tasks initially"
            );

            // Spawn a task under a labeled context that stays running
            let handle1 = context.child("worker").spawn(|_| async move {
                future::pending::<()>().await;
            });

            // Count running tasks with "worker" prefix
            let count = count_running_tasks(&context, "worker");
            assert_eq!(count, 1, "worker task should be running");

            // Non-matching prefix should return 0
            assert_eq!(
                count_running_tasks(&context, "other"),
                0,
                "no tasks with 'other' prefix"
            );

            // Spawn a nested task (worker_child)
            let handle2 = context
                .child("worker")
                .child("child")
                .spawn(|_| async move {
                    future::pending::<()>().await;
                });

            // Count should include both parent and nested tasks
            let count = count_running_tasks(&context, "worker");
            assert_eq!(count, 2, "both worker and worker_child should be counted");

            // Abort parent task
            handle1.abort();
            let _ = handle1.await;

            // Only nested task remains
            let count = count_running_tasks(&context, "worker");
            assert_eq!(count, 1, "only worker_child should remain");

            // Abort nested task
            handle2.abort();
            let _ = handle2.await;

            // All tasks stopped
            assert_eq!(
                count_running_tasks(&context, "worker"),
                0,
                "all worker tasks should be stopped"
            );
        });
    }

    #[test_traced]
    fn test_no_duplicate_metrics() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            // Register metrics under different labels (no duplicates)
            let c1 = raw::Counter::<u64>::default();
            let _metric_a = context.child("a").register("test", "help", c1);
            let c2 = raw::Counter::<u64>::default();
            let _metric_b = context.child("b").register("test", "help", c2);
        });
        // Test passes if runtime doesn't panic on shutdown
    }

    #[test_traced]
    fn test_duplicate_metrics_reuse_existing_handle() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let c1 = raw::Counter::<u64>::default();
            let metric_a = context.child("a").register("test", "help", c1);
            let c2 = raw::Counter::<u64>::default();
            let metric_b = context.child("a").register("test", "help", c2);

            assert!(std::ptr::eq(metric_a.metric(), metric_b.metric()));

            metric_a.inc();
            metric_b.inc_by(2);
            let encoded = context.encode();
            assert!(encoded.contains("a_test_total 3"));
        });
    }

    #[test]
    fn test_metric_callbacks_run_outside_the_registry_lock() {
        #[derive(Debug)]
        struct Probe {
            registry: Weak<Mutex<RegistryInner>>,
            unlocked: mpsc::Sender<bool>,
        }

        impl Probe {
            fn check_registry(&self) {
                let registry = self.registry.upgrade().unwrap();
                let unlocked = registry.try_lock().is_some();
                self.unlocked.send(unlocked).unwrap();
            }
        }

        impl EncodeMetric for Probe {
            fn encode(&self, encoder: MetricEncoder<'_>) -> std::fmt::Result {
                self.check_registry();
                raw::Counter::<u64>::default().encode(encoder)
            }

            fn metric_type(&self) -> MetricType {
                assert!(self.registry.upgrade().unwrap().try_lock().is_some());
                MetricType::Counter
            }
        }

        impl Drop for Probe {
            fn drop(&mut self) {
                self.check_registry();
            }
        }

        // A callback can crash a host and release a task's registration in this registry.
        let registry = Registry::new();
        let (tx, rx) = mpsc::channel();
        let register = || {
            let metric = Probe {
                registry: Arc::downgrade(&registry.inner),
                unlocked: tx.clone(),
            };
            registry.register("probe".into(), "Probe".into(), Vec::new(), Arc::new(metric))
        };

        // Each callback must be able to take the lock, including the encoder.
        let first = register();
        let second = register();
        assert_eq!(rx.try_recv(), Ok(true));
        registry.encode();
        assert_eq!(rx.try_recv(), Ok(true));

        // Only the last claim releases the shared metric.
        drop(first);
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        drop(second);
        assert_eq!(rx.try_recv(), Ok(true));
    }

    #[test]
    fn test_claims_track_register_calls_not_handle_clones() {
        let registry = Registry::new();
        let key: MetricKey = ("votes".to_string(), Vec::new());

        let first = registry.register(
            key.0.clone(),
            "vote count".to_string(),
            Vec::new(),
            Arc::new(raw::Counter::<u64>::default()),
        );
        let first_clone = first.clone();
        let id = {
            let registry = registry.inner.lock();
            let id = *registry.keys.get(&key).expect("metric key missing");
            assert_eq!(registry.metric_ref(id).claims, 1);
            id
        };

        let second = registry.register(
            key.0,
            "vote count".to_string(),
            Vec::new(),
            Arc::new(raw::Counter::<u64>::default()),
        );
        let second_clone = second.clone();
        {
            let registry = registry.inner.lock();
            assert_eq!(registry.metric_ref(id).claims, 2);
        }

        drop(first);
        drop(second);
        {
            let registry = registry.inner.lock();
            assert_eq!(registry.metric_ref(id).claims, 2);
        }

        drop(second_clone);
        {
            let registry = registry.inner.lock();
            assert_eq!(registry.metric_ref(id).claims, 1);
        }

        drop(first_clone);
        let registry = registry.inner.lock();
        assert!(
            registry.keys.is_empty(),
            "keys left behind: {:?}",
            registry.keys
        );
        assert!(
            registry.families.is_empty(),
            "families left behind: {:?}",
            registry.families
        );
    }

    #[test]
    #[should_panic(expected = "registered with different type")]
    fn test_duplicate_metrics_different_type_panics() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let counter = raw::Counter::<u64>::default();
            let _metric_a = context.child("a").register("test", "help", counter);
            let gauge = raw::Gauge::<i64>::default();
            let _metric_b = context.child("a").register("test", "help", gauge);
        });
    }

    #[test]
    fn test_duplicate_register_acquires_during_last_drop_window() {
        let registry = Registry::new();
        let key: MetricKey = ("votes".to_string(), Vec::new());

        let original = registry.register(
            key.0.clone(),
            "vote count".to_string(),
            Vec::new(),
            Arc::new(raw::Counter::<u64>::default()),
        );
        let original_metric = Arc::clone(&original.metric);
        let _original = std::mem::ManuallyDrop::new(original);
        let original_id = {
            let registry = registry.inner.lock();
            *registry.keys.get(&key).expect("metric key missing")
        };
        // Simulate the final drop after it has decided to clean up but before
        // it obtains the registry lock. The dropped claim is still counted in
        // this window.
        let duplicate = registry.register(
            key.0,
            "vote count".to_string(),
            Vec::new(),
            Arc::new(raw::Counter::<u64>::default()),
        );
        assert!(Arc::ptr_eq(&original_metric, &duplicate.metric));

        assert!(
            registry
                .inner
                .lock()
                .release_registration(original_id)
                .is_none()
        );

        duplicate.inc_by(7);
        let encoded = registry.encode();
        assert!(
            encoded.contains("votes_total 7"),
            "last drop removed duplicate registration: {encoded}"
        );

        drop(duplicate);
        let registry = registry.inner.lock();
        assert!(
            registry.keys.is_empty(),
            "keys left behind: {:?}",
            registry.keys
        );
        assert!(
            registry.families.is_empty(),
            "families left behind: {:?}",
            registry.families
        );
    }

    #[test]
    fn test_registered_with_registration_notifies_on_last_drop() {
        struct NotifyOnDrop(mpsc::Sender<&'static str>);

        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                let _ = self.0.send("dropped");
            }
        }

        let (tx, rx) = mpsc::channel();
        let registered = Registered::with_registration(
            raw::Counter::<u64>::default(),
            Registration::from(NotifyOnDrop(tx)),
        );
        let clone = registered.clone();

        drop(registered);
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));

        drop(clone);
        assert_eq!(rx.recv().unwrap(), "dropped");
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Disconnected)));
    }

    fn register_counter(registry: &Registry, name: &str, help: &str, value: u64) -> Counter {
        let counter = raw::Counter::<u64>::default();
        counter.inc_by(value);
        registry.register(
            name.to_string(),
            help.to_string(),
            Vec::new(),
            Arc::new(counter),
        )
    }

    #[test]
    fn test_encode_is_deterministic() {
        let registry = Registry::default();
        let _beta = register_counter(&registry, "beta", "beta counter", 2);
        let _alpha = register_counter(&registry, "alpha", "alpha counter", 1);
        let first = registry.encode();
        let second = registry.encode();
        assert_eq!(first, second);
        let alpha = first
            .find("# TYPE alpha")
            .expect("alpha family header present");
        let beta = first
            .find("# TYPE beta")
            .expect("beta family header present");
        assert!(alpha < beta, "families emitted in sorted order: {first}");
    }

    #[test]
    fn test_encode_emits_single_eof() {
        let registry = Registry::default();
        let _a = register_counter(&registry, "a", "help", 1);
        let _b = register_counter(&registry, "b", "help", 2);
        let encoded = registry.encode();
        assert_eq!(encoded.matches("# EOF").count(), 1);
        assert!(
            encoded.ends_with("# EOF\n"),
            "must terminate with EOF: {encoded}"
        );
    }

    #[test]
    fn test_encode_type_aware_suffixes() {
        let registry = Registry::default();
        let _requests = register_counter(&registry, "requests", "request count", 3);
        let histogram = raw::Histogram::new([0.1, 1.0, 10.0]);
        histogram.observe(0.5);
        let _histogram = registry.register(
            "latency".to_string(),
            "latency seconds".to_string(),
            Vec::new(),
            Arc::new(histogram),
        );
        let encoded = registry.encode();
        assert!(
            encoded.contains("requests_total 3"),
            "counter _total suffix: {encoded}"
        );
        assert!(
            encoded.contains("latency_bucket"),
            "histogram _bucket suffix: {encoded}"
        );
        assert!(
            encoded.contains("latency_sum"),
            "histogram _sum suffix: {encoded}"
        );
        assert!(
            encoded.contains("latency_count"),
            "histogram _count suffix: {encoded}"
        );
    }

    #[test]
    fn test_encode_shares_family_header_across_attributes() {
        let registry = Registry::default();
        let c1 = raw::Counter::<u64>::default();
        c1.inc();
        let _c1 = registry.register(
            "votes".to_string(),
            "vote count".to_string(),
            vec![("epoch".to_string(), "1".to_string())],
            Arc::new(c1),
        );
        let c2 = raw::Counter::<u64>::default();
        c2.inc_by(2);
        let _c2 = registry.register(
            "votes".to_string(),
            "vote count".to_string(),
            vec![("epoch".to_string(), "2".to_string())],
            Arc::new(c2),
        );
        let encoded = registry.encode();
        assert_eq!(
            encoded.matches("# HELP votes").count(),
            1,
            "single HELP: {encoded}"
        );
        assert_eq!(
            encoded.matches("# TYPE votes").count(),
            1,
            "single TYPE: {encoded}"
        );
        assert!(encoded.contains("votes_total{epoch=\"1\"} 1"));
        assert!(encoded.contains("votes_total{epoch=\"2\"} 2"));
    }

    #[test]
    fn test_encode_registers_without_prefix() {
        let registry = Registry::default();
        let _registered = register_counter(&registry, "votes", "vote count", 1);
        let encoded = registry.encode();
        assert!(
            encoded.contains("votes_total 1"),
            "no prefix applied: {encoded}"
        );
        assert!(
            encoded.starts_with("# HELP votes"),
            "family header at start: {encoded}"
        );
    }

    #[test]
    fn test_encode_suppresses_empty_family() {
        // A Family registered with no child entries should not emit its HELP/TYPE
        // descriptor on scrape. This matches upstream prometheus-client's
        // `encode_omit_empty` behavior.
        let registry = Registry::default();
        let empty_family = raw::Family::<Vec<(String, String)>, raw::Counter>::default();
        let _empty_family = registry.register(
            "votes".to_string(),
            "vote count".to_string(),
            Vec::new(),
            Arc::new(empty_family),
        );
        let _ticks = register_counter(&registry, "ticks", "tick count", 1);
        let encoded = registry.encode();
        assert!(!encoded.contains("votes"), "empty family leaked: {encoded}");
        assert!(
            encoded.contains("ticks_total 1"),
            "populated metric missing: {encoded}"
        );
        assert_eq!(encoded.matches("# EOF").count(), 1);
    }

    #[test]
    fn test_encode_matches_upstream_registry() {
        // Byte-for-byte parity between our `Registry::encode` and upstream
        // prometheus-client's `registry::Registry::encode` on an equivalent
        // metric set. Covers HELP normalization (trailing `.`), TYPE lines,
        // counter `_total` suffix, histogram `_bucket`/`_sum`/`_count`, and
        // the single final `# EOF`. Our registry emits families in sorted
        // order (see `test_encode_is_deterministic`); upstream preserves
        // registration order. Register here in sorted order so the parity
        // assertion only flags real format divergences.
        let counter = raw::Counter::<u64>::default();
        counter.inc_by(7);
        let gauge = raw::Gauge::<i64>::default();
        gauge.set(-3);
        let histogram = raw::Histogram::new([0.1, 1.0]);
        histogram.observe(0.5);

        let ours = Registry::default();
        let _latency = ours.register(
            "latency".to_string(),
            "request latency seconds".to_string(),
            Vec::new(),
            Arc::new(histogram.clone()),
        );
        let _level = ours.register(
            "level".to_string(),
            "current level".to_string(),
            Vec::new(),
            Arc::new(gauge.clone()),
        );
        let _votes = ours.register(
            "votes".to_string(),
            "number of votes".to_string(),
            Vec::new(),
            Arc::new(counter.clone()),
        );
        let ours_encoded = ours.encode();

        let mut theirs = registry::Registry::default();
        theirs.register("latency", "request latency seconds", histogram);
        theirs.register("level", "current level", gauge);
        theirs.register("votes", "number of votes", counter);
        let mut theirs_encoded = String::new();
        encode(&mut theirs_encoded, &theirs).expect("upstream encode failed");

        assert_eq!(
            ours_encoded, theirs_encoded,
            "output diverged from upstream prometheus-client registry"
        );
    }

    #[test]
    fn test_shuffled_duplicate_drops_do_not_leave_registry_entries() {
        let registry = Registry::new();
        let mut handles = Vec::new();

        for _ in 0..8 {
            handles.push(registry.register(
                "votes".to_string(),
                "vote count".to_string(),
                Vec::new(),
                Arc::new(raw::Counter::<u64>::default()),
            ));
        }

        for index in [3, 0, 6, 1] {
            let _ = handles.swap_remove(index);
            handles.push(registry.register(
                "votes".to_string(),
                "vote count".to_string(),
                Vec::new(),
                Arc::new(raw::Counter::<u64>::default()),
            ));
        }

        drop(handles);
        let registry = registry.inner.lock();
        assert!(
            registry.keys.is_empty(),
            "keys left behind: {:?}",
            registry.keys
        );
        assert!(
            registry.families.is_empty(),
            "families left behind: {:?}",
            registry.families
        );
    }
}
