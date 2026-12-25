//! A check that no node dropped a decoded message at a full ingress mailbox.
//!
//! The p2p codec's background receiver decodes each message it reads and
//! forwards it to a mailbox that holds as many messages as its receiver reports
//! through `capacity`. When that mailbox is full it drops the message and counts
//! it in a counter whose name ends with `ingress_decode_total`, with the label
//! `status="Dropped"`. Production drops there by design when a consumer falls
//! behind, so the check holds only where the harness guarantees two things:
//!
//! - a responsive consumer: the engine behind the mailbox handles each message
//!   without waiting on the network, and nothing stalls it;
//! - quota-bound arrivals: every sender goes through the simulated network's
//!   quota, every fault layer between the network and the receiver releases
//!   what it holds paced, at most one message per poll, and the receiver paces
//!   what an ordered link makes ready at once past one quota burst per origin,
//!   as after a slow spell (see [`crate::clog::Receiver`]).
//!
//! A run opts in with [`checked`]; each target that does states in its code
//! why it meets both.
//!
//! [`Drain`] holds the pacing check (`PACE`) of the drain tests of the
//! hold-and-release layers, which must keep the second guarantee.

use std::cell::Cell;

/// Suffix of the name of the counter that counts decoded messages by status.
const DECODE_METRIC: &str = "ingress_decode_total";

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with the check armed on this thread: [`armed`] is true inside it.
/// The check is disarmed when `f` returns or unwinds.
pub fn checked<R>(f: impl FnOnce() -> R) -> R {
    struct Armed(bool);
    impl Drop for Armed {
        fn drop(&mut self) {
            ARMED.set(self.0);
        }
    }
    let _armed = Armed(ARMED.replace(true));
    f()
}

/// Whether the current run checks for dropped decoded messages ([`checked`]).
pub fn armed() -> bool {
    ARMED.get()
}

/// When a check needs a sample of the counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sample {
    /// At the end of a run: some judged node decoded a message, so the check
    /// saw the counter it reads.
    Required,
    /// At a snapshot during a run, which may come before the first message, or
    /// at the end of a run whose faults may keep every message from every
    /// judged node.
    Optional,
}

/// The check `id`: no sample of `metrics`, the text of `Metrics::encode`, that
/// `judged` accepts counts a decoded message dropped at a full ingress mailbox.
/// `judged` gets each sample line; it keeps the nodes the check holds for.
///
/// # Panics
///
/// Panics with `<id> violated` when the judged `Dropped` samples sum above 0,
/// or when one has a value that is not an integer. Panics with `<id> blind`
/// when `sample` is [`Sample::Required`] and `judged` accepts no sample of the
/// counter, of any status: a renamed counter or a wrong label filter would
/// hide every drop.
pub fn check_no_dropped(id: &str, metrics: &str, sample: Sample, judged: impl Fn(&str) -> bool) {
    let samples: Vec<&str> = metrics
        .lines()
        .map(str::trim)
        .filter(|line| is_sample(line) && judged(line))
        .collect();
    assert!(
        sample == Sample::Optional || !samples.is_empty(),
        "{id} blind: no judged sample of a counter named *{DECODE_METRIC} in the run's metrics"
    );
    let is_dropped = labelled("status", &["Dropped"]);
    let dropped: Vec<&str> = samples
        .into_iter()
        .filter(|line| is_dropped(line))
        .collect();
    let mut sum = 0u64;
    for line in &dropped {
        let Some(value) = line.rsplit(' ').next().and_then(|v| v.parse::<u64>().ok()) else {
            panic!("{id} violated: unreadable drop count in {line}");
        };
        sum = sum.saturating_add(value);
    }
    assert!(
        sum == 0,
        "{id} violated: {sum} decoded message(s) dropped at a full ingress mailbox\n{}",
        dropped.join("\n")
    );
}

/// A judge for [`check_no_dropped`] that keeps the samples whose label `key`
/// has one of `values`.
pub fn labelled<V: std::fmt::Display>(key: &str, values: &[V]) -> impl Fn(&str) -> bool {
    let labels: Vec<String> = values
        .iter()
        .flat_map(|value| ['{', ','].map(|before| format!("{before}{key}=\"{value}\"")))
        .collect();
    move |line| labels.iter().any(|label| line.contains(label.as_str()))
}

/// Whether `line`, a trimmed line of `Metrics::encode`, is a sample of the
/// counter whose name ends with [`DECODE_METRIC`].
fn is_sample(line: &str) -> bool {
    !line.starts_with('#')
        && line
            .split(['{', ' '])
            .next()
            .unwrap_or_default()
            .ends_with(DECODE_METRIC)
}

/// One release under load, as a drain test of a hold-and-release layer saw it,
/// for the pacing check [`Drain::check`] (`PACE`).
///
/// The test holds messages for a receiver that feeds the p2p codec's
/// background receiver with `Sequential` decode and a consumer task, releases
/// them while senders keep sending, and records what the consumer got.
#[derive(Clone, Debug, Default)]
pub struct Drain {
    /// The capacity the layer reports, which sizes the mailbox.
    pub capacity: usize,
    /// Messages the layer held when the release started.
    pub held: usize,
    /// Messages sent after the release started and up to the delivery of the
    /// last message held before it.
    pub during: usize,
    /// Messages sent in all.
    pub sent: usize,
    /// What the consumer got, as sender and per-sender sequence number, in
    /// delivery order.
    pub delivered: Vec<(usize, u64)>,
}

impl Drain {
    /// The pacing check: a release under load drops nothing at the mailbox,
    /// repeats nothing and, with `in_order`, keeps each sender's order.
    ///
    /// # Panics
    ///
    /// Panics with `PACE violated` when a message was dropped or repeated, the
    /// distinct messages delivered differ from those sent, or a message left
    /// out of order with `in_order`. Otherwise panics with `PACE blind`
    /// when the load did not test the release: no more than twice the
    /// capacity held, or no more than the capacity sent during the drain.
    pub fn check(&self, in_order: bool) {
        let distinct: std::collections::BTreeSet<_> = self.delivered.iter().collect();
        if distinct.len() != self.delivered.len() {
            panic!(
                "PACE violated: {} message(s) delivered twice",
                self.delivered.len() - distinct.len()
            );
        }
        if distinct.len() != self.sent {
            panic!(
                "PACE violated: {} distinct message(s) delivered of {} sent, at a mailbox of {}",
                distinct.len(),
                self.sent,
                self.capacity
            );
        }
        if in_order {
            let mut last = std::collections::BTreeMap::new();
            for (sender, seq) in &self.delivered {
                if last
                    .insert(*sender, *seq)
                    .is_some_and(|before| before >= *seq)
                {
                    panic!("PACE violated: sender {sender} out of order at {seq}");
                }
            }
        }
        if self.held <= 2 * self.capacity || self.during <= self.capacity {
            panic!(
                "PACE blind: {} held and {} sent during the drain, at a capacity of {}",
                self.held, self.during, self.capacity
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const METRICS: &str = "# TYPE node_broadcast_ingress_decode counter\n\
         node_broadcast_ingress_decode_total{index=\"0\",status=\"Success\"} 9\n\
         node_broadcast_ingress_decode_total{index=\"1\",status=\"Dropped\"} 3\n\
         node_broadcast_ingress_decode_total{index=\"0\",status=\"Dropped\"} 0\n\
         node_other_total{index=\"0\",status=\"Dropped\"} 5\n";

    fn panic_of(f: impl FnOnce() + std::panic::UnwindSafe) -> String {
        let panic = std::panic::catch_unwind(f).expect_err("the check must fail");
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    #[test]
    fn counts_only_judged_drops_of_the_counter() {
        check_no_dropped("X-1", METRICS, Sample::Required, labelled("index", &[0]));
        // A label whose name only ends with the key is another label.
        let other = "node_broadcast_ingress_decode_total{round_index=\"0\",status=\"Dropped\"} 1";
        check_no_dropped("X-1", other, Sample::Optional, labelled("index", &[0]));
        let message = panic_of(|| {
            check_no_dropped("X-1", METRICS, Sample::Required, labelled("index", &[0, 1]))
        });
        assert!(
            message.starts_with("X-1 violated: 3 decoded message(s) dropped"),
            "{message}"
        );
    }

    #[test]
    fn an_unreadable_count_fails() {
        let metrics = "node_broadcast_ingress_decode_total{status=\"Dropped\"} x\n";
        let message = panic_of(|| check_no_dropped("X-1", metrics, Sample::Optional, |_| true));
        assert!(message.starts_with("X-1 violated: unreadable"), "{message}");
    }

    #[test]
    fn no_judged_sample_is_blind_only_when_required() {
        let message = panic_of(|| {
            check_no_dropped("X-1", METRICS, Sample::Required, labelled("index", &[2]))
        });
        assert!(message.starts_with("X-1 blind"), "{message}");
        check_no_dropped("X-1", METRICS, Sample::Optional, labelled("index", &[2]));
    }

    #[test]
    fn checked_is_scoped() {
        assert!(!armed());
        checked(|| {
            assert!(armed());
            checked(|| assert!(armed()));
            assert!(armed());
        });
        assert!(!armed());
        assert!(std::panic::catch_unwind(|| checked(|| panic!("run fails"))).is_err());
        assert!(!armed());
    }

    fn drain() -> Drain {
        Drain {
            capacity: 2,
            held: 5,
            during: 3,
            sent: 4,
            delivered: vec![(0, 0), (1, 0), (0, 1), (1, 1)],
        }
    }

    #[test]
    fn a_full_drain_in_order_passes() {
        drain().check(true);
    }

    #[test]
    #[should_panic(expected = "PACE violated: 3 distinct message(s) delivered of 4 sent")]
    fn a_dropped_message_fails() {
        let mut drain = drain();
        drain.delivered.pop();
        drain.check(false);
    }

    #[test]
    #[should_panic(expected = "PACE violated: 5 distinct message(s) delivered of 4 sent")]
    fn an_extra_message_fails() {
        let mut drain = drain();
        drain.delivered.push((2, 0));
        drain.check(false);
    }

    #[test]
    #[should_panic(expected = "PACE violated: 1 message(s) delivered twice")]
    fn a_repeated_message_fails() {
        let mut drain = drain();
        drain.delivered[3] = (0, 1);
        drain.check(false);
    }

    #[test]
    fn order_is_checked_only_when_asked() {
        let mut drain = drain();
        drain.delivered.swap(0, 2);
        drain.check(false);
        assert!(
            panic_of(move || drain.check(true)).starts_with("PACE violated: sender 0 out of order")
        );
    }

    #[test]
    #[should_panic(expected = "PACE blind")]
    fn a_light_load_is_blind() {
        let mut drain = drain();
        drain.during = 2;
        drain.check(true);
    }
}
