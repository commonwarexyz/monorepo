//! The engine timers a Simplex run took, read from its engines' metrics.
//!
//! The voter counts the first nullify vote of each view under the reason of the
//! timeout behind it ([`TIMEOUTS`]) and every nullify vote it sends, retries
//! included ([`OUTBOUND_MESSAGES`]). [`read`] reads both for every engine in one
//! encoded metrics text, so a driver can tell which timers fired by an instant
//! such as GST ([`record_before_gst`]).

use crate::{reach, state_bounds::TIMEOUTS};
use std::collections::BTreeMap;

/// Name suffix of the voter's counter of the messages it sent, by kind.
pub const OUTBOUND_MESSAGES: &str = "engine_voter_outbound_messages_total";

/// [`reach`] label: one nullify retry an engine sent before GST.
pub const RETRY_BEFORE_GST: &str = "retry_before_gst";

/// [`reach`] label: one view an engine skipped on entry for an inactive leader
/// before GST.
pub const SKIP_BEFORE_GST: &str = "skip_before_gst";

/// [`reach`] label: one view a stable term's stall timeout made an engine
/// nullify before GST.
pub const STALL_BEFORE_GST: &str = "stall_before_gst";

/// The timers the engines of a run took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timers {
    /// Nullify votes sent beyond the first of each view: the timeout retries.
    pub retries: u64,
    /// Views nullified on entry for a leader inactive for the skip timeout
    /// (reason `Inactivity`).
    pub skips: u64,
    /// Views nullified by the stall timeout of a stable term (reason
    /// `StallTimeout`).
    pub stalls: u64,
}

/// An engine of a metrics text: a metric name's prefix and the labels that tell
/// its samples from another engine's.
type Engine<'a> = (&'a str, Vec<&'a str>);

/// The engine a sample belongs to, the name before `suffix` and every label but
/// those in `drop`, then the dropped labels and the value, or `None` for a line
/// that is no sample of a metric whose name ends in `suffix`.
fn engine_of<'a>(
    line: &'a str,
    suffix: &str,
    drop: &[&str],
) -> Option<(Engine<'a>, Vec<&'a str>, &'a str)> {
    let (series, value) = line.rsplit_once(' ')?;
    let (name, labels) = series.split_once('{')?;
    let labels = labels.strip_suffix('}')?;
    let prefix = name.strip_suffix(suffix)?;
    if !(prefix.is_empty() || prefix.ends_with('_')) {
        return None;
    }
    let (dropped, kept): (Vec<&str>, Vec<&str>) = labels.split(',').partition(|pair| {
        drop.iter()
            .any(|key| pair.split_once('=').is_some_and(|(k, _)| k == *key))
    });
    Some(((prefix, kept), dropped, value))
}

/// The timers the engines whose metrics `metrics` holds have taken so far. A
/// retry is a nullify vote an engine sent beyond the first nullify vote of each
/// view it counted, so an engine that sent none counts none.
pub fn read(metrics: &str) -> Timers {
    let mut sent: BTreeMap<Engine<'_>, u64> = BTreeMap::new();
    let mut first: BTreeMap<Engine<'_>, u64> = BTreeMap::new();
    let mut timers = Timers::default();
    for line in metrics.lines() {
        if let Some((engine, dropped, value)) = engine_of(line, OUTBOUND_MESSAGES, &["message"]) {
            if dropped.contains(&"message=\"Nullify\"")
                && let Ok(value) = value.parse::<u64>()
            {
                *sent.entry(engine).or_default() += value;
            }
        } else if let Some((engine, dropped, value)) =
            engine_of(line, TIMEOUTS, &["leader", "reason"])
            && let Ok(value) = value.parse::<u64>()
        {
            *first.entry(engine).or_default() += value;
            if dropped.contains(&"reason=\"Inactivity\"") {
                timers.skips += value;
            } else if dropped.contains(&"reason=\"StallTimeout\"") {
                timers.stalls += value;
            }
        }
    }
    timers.retries = sent
        .iter()
        .map(|(engine, sent)| sent.saturating_sub(first.get(engine).copied().unwrap_or(0)))
        .sum();
    timers
}

/// [`read`] at a run's GST, recording each timer once per firing under
/// [`RETRY_BEFORE_GST`], [`SKIP_BEFORE_GST`] and [`STALL_BEFORE_GST`].
pub fn record_before_gst(metrics: &str) -> Timers {
    let timers = read(metrics);
    for (label, count) in [
        (RETRY_BEFORE_GST, timers.retries),
        (SKIP_BEFORE_GST, timers.skips),
        (STALL_BEFORE_GST, timers.stalls),
    ] {
        for _ in 0..count {
            reach::record(label);
        }
    }
    timers
}

#[cfg(test)]
mod tests {
    use super::*;

    const METRICS: &str = "\
# TYPE validator_engine_voter_outbound_messages counter
validator_engine_voter_outbound_messages_total{public_key=\"a\",message=\"Nullify\"} 5
validator_engine_voter_outbound_messages_total{public_key=\"a\",message=\"Notarize\"} 9
validator_engine_voter_outbound_messages_total{public_key=\"b\",message=\"Nullify\"} 1
validator_engine_voter_state_timeouts_total{public_key=\"a\",leader=\"c\",reason=\"LeaderTimeout\"} 1
validator_engine_voter_state_timeouts_total{public_key=\"a\",leader=\"d\",reason=\"Inactivity\"} 1
validator_engine_voter_state_timeouts_total{public_key=\"b\",leader=\"c\",reason=\"StallTimeout\"} 1
validator_engine_voter_state_timeouts_total{public_key=\"b\",leader=\"d\",reason=\"LeaderTimeout\"} 1
";

    #[test]
    fn timers_are_read_per_engine() {
        // Engine a sent 5 nullify votes for 2 counted views: 3 retries. Engine
        // b counted 2 views but sent 1 nullify vote: no retry.
        assert_eq!(
            read(METRICS),
            Timers {
                retries: 3,
                skips: 1,
                stalls: 1,
            }
        );
        assert_eq!(read(""), Timers::default());
    }

    #[test]
    fn timers_before_gst_are_recorded() {
        reach::reset();
        record_before_gst(METRICS);
        assert_eq!(reach::count(RETRY_BEFORE_GST), 3);
        assert_eq!(reach::count(SKIP_BEFORE_GST), 1);
        assert_eq!(reach::count(STALL_BEFORE_GST), 1);
        reach::reset();
    }
}
