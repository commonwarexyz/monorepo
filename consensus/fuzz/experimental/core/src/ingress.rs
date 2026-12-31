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
//!   what it holds paced, at most half the mailbox's capacity at one instant
//!   (the clog layer at most four messages, a gate or a packet pump one per
//!   poll), and the receiver paces what an ordered link makes ready at once
//!   past one quota burst per origin, as after a slow spell (see
//!   [`crate::clog::Receiver`]).
//!
//! A run opts in with [`checked`]; each target that does states in its code
//! why it meets both.
//!
//! At the end of a run the check needs a sample of the counter exactly when
//! the current incarnation of a node it judges got a message at its ingress
//! ([`end_sample`]). The harness hands each such ingress its receiver through
//! [`counted`], last before the engine, which counts what the receiver
//! returns. A codec that decodes inline (`Sequential`) decodes each message
//! it reads, and counts it as `Success`, `Dropped` or `Invalid`, before its
//! task next waits, so a counted message has a sample by the time another
//! task reads the metrics; a node's sample goes with its tasks. A judged node
//! that got a message and has no sample shows a renamed counter or a wrong
//! node filter. A node that got none, because a cut, a crash, a lossy link or
//! the end of the run came first, needs none.
//!
//! [`Drain`] holds the pacing check (`PACE`) of the drain tests of the
//! hold-and-release layers, which must keep the second guarantee.

use commonware_p2p::{Message, Receiver};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Suffix of the name of the counter that counts decoded messages by status.
const DECODE_METRIC: &str = "ingress_decode_total";

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static ARRIVALS: RefCell<BTreeMap<String, Arc<AtomicU64>>> =
        const { RefCell::new(BTreeMap::new()) };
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
    /// At the end of a run in which the current incarnation of a judged node
    /// got a message at its ingress ([`end_sample`]): that node decoded it,
    /// so the check sees the counter it reads.
    Required,
    /// At a snapshot during a run, which may come before the first message, or
    /// at the end of a run in which no judged node's current incarnation got a
    /// message.
    Optional,
}

/// Forgets the ingress of every node ([`counted`]). A run calls it when it
/// sets up its network, before it builds a receiver.
pub fn forget_arrivals() {
    ARRIVALS.with_borrow_mut(BTreeMap::clear);
}

/// The ingress receiver of the current incarnation of `node`: `receiver`,
/// which counts each message it returns, for [`end_sample`]. What an earlier
/// incarnation of `node` got no longer counts.
///
/// It goes last before the engine whose codec reads it, so that every message
/// it counts reaches the codec.
pub fn counted<R>(node: impl std::fmt::Display, receiver: R) -> Counted<R> {
    let arrivals = Arc::new(AtomicU64::new(0));
    ARRIVALS.with_borrow_mut(|nodes| nodes.insert(node.to_string(), arrivals.clone()));
    Counted {
        inner: receiver,
        arrivals,
    }
}

/// A receiver that counts each message it returns ([`counted`]).
#[derive(Debug)]
pub struct Counted<R> {
    inner: R,
    arrivals: Arc<AtomicU64>,
}

impl<R: Receiver> Receiver for Counted<R> {
    type Error = R::Error;
    type Name = R::Name;

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }

    async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
        let message = self.inner.recv().await?;
        self.arrivals.fetch_add(1, Ordering::Relaxed);
        Ok(message)
    }
}

/// The sample the check needs at the end of a run that judges the nodes
/// `judged`: [`Sample::Required`] when the current incarnation of one of them
/// got a message at its ingress ([`counted`]), else [`Sample::Optional`].
pub fn end_sample<T: std::fmt::Display>(judged: &[T]) -> Sample {
    let got = ARRIVALS.with_borrow(|nodes| {
        judged.iter().any(|node| {
            nodes
                .get(&node.to_string())
                .is_some_and(|arrivals| arrivals.load(Ordering::Relaxed) > 0)
        })
    });
    if got {
        Sample::Required
    } else {
        Sample::Optional
    }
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
    use commonware_codec::Encode as _;
    use commonware_cryptography::{Signer as _, ed25519};
    use commonware_p2p::utils::{codec::WrappedBackgroundReceiver, mocks::NoopBlocker};
    use commonware_parallel::Sequential;
    use commonware_runtime::{
        Clock as _, IoBuf, Metrics as _, Runner as _, Spawner as _, Supervisor as _, deterministic,
    };
    use commonware_utils::{NZUsize, channel::mpsc};
    use std::{io, time::Duration};

    /// A receiver that returns what its channel holds.
    #[derive(Debug)]
    struct Channel(mpsc::UnboundedReceiver<Message<ed25519::PublicKey>>);

    impl Receiver for Channel {
        type Error = io::Error;
        type Name = ed25519::PublicKey;

        fn capacity(&self) -> NonZeroUsize {
            NZUsize!(1)
        }

        async fn recv(&mut self) -> Result<Message<Self::Name>, Self::Error> {
            self.0
                .recv()
                .await
                .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    fn peer() -> ed25519::PublicKey {
        ed25519::PrivateKey::from_seed(0).public_key()
    }

    /// An end check needs a sample only after the current incarnation of a
    /// judged node got a message; a new incarnation and a new run start with
    /// none.
    #[test]
    fn only_a_judged_arrival_requires_an_end_sample() {
        deterministic::Runner::default().start(|_| async move {
            forget_arrivals();
            assert_eq!(end_sample(&["a"]), Sample::Optional);
            let (tx, rx) = mpsc::unbounded_channel();
            let mut first = counted("a", Channel(rx));
            assert_eq!(first.capacity(), NZUsize!(1));
            assert_eq!(end_sample(&["a"]), Sample::Optional);
            for _ in 0..2 {
                tx.send((peer(), IoBuf::from(vec![1]))).unwrap();
            }
            first.recv().await.unwrap();
            assert_eq!(end_sample(&["a"]), Sample::Required);
            assert_eq!(end_sample(&["b", "a"]), Sample::Required);
            assert_eq!(end_sample(&["b"]), Sample::Optional);
            assert_eq!(end_sample::<&str>(&[]), Sample::Optional);
            let (_tx, rx) = mpsc::unbounded_channel();
            let _second = counted("a", Channel(rx));
            assert_eq!(end_sample(&["a"]), Sample::Optional);
            first.recv().await.unwrap();
            assert_eq!(end_sample(&["a"]), Sample::Optional);
            forget_arrivals();
            assert_eq!(end_sample(&["a"]), Sample::Optional);
        });
    }

    /// The metrics of a run in which an inline codec reads `messages`
    /// messages through a counted receiver, read by another task as soon as
    /// the count is above zero, and the sample [`end_sample`] then asks for.
    fn metrics_at_first_arrival(messages: u64) -> (String, Sample) {
        deterministic::Runner::default().start(|context| async move {
            forget_arrivals();
            let (tx, rx) = mpsc::unbounded_channel();
            let (ingress, mut mailbox) = WrappedBackgroundReceiver::<_, _, _, _, u64, _>::new(
                context.child("ingress"),
                counted("me", Channel(rx)),
                (),
                NoopBlocker::default(),
                Sequential,
            );
            ingress.start();
            context
                .child("consumer")
                .spawn(move |_| async move { while mailbox.recv().await.is_some() {} });
            context.child("sender").spawn(move |context| async move {
                for seq in 0..messages {
                    context.sleep(Duration::from_millis(3)).await;
                    tx.send((peer(), IoBuf::from(seq.encode()))).unwrap();
                }
                context.sleep(Duration::from_secs(1)).await;
            });
            for _ in 0..100 {
                if end_sample(&["me"]) == Sample::Required {
                    break;
                }
                context.sleep(Duration::from_millis(1)).await;
            }
            (context.encode(), end_sample(&["me"]))
        })
    }

    /// The codec counts a message the counted receiver returned before the
    /// next task reads the metrics, so the end check finds the sample it asks
    /// for; without a message it asks for none.
    #[test]
    fn a_counted_arrival_has_its_decode_sample() {
        let (metrics, sample) = metrics_at_first_arrival(3);
        assert_eq!(sample, Sample::Required);
        check_no_dropped("X-1", &metrics, sample, |_| true);
        let (metrics, sample) = metrics_at_first_arrival(0);
        assert_eq!(sample, Sample::Optional);
        check_no_dropped("X-1", &metrics, sample, |_| true);
    }

    /// Control of [`a_counted_arrival_has_its_decode_sample`]: the same
    /// metrics with the counter renamed fail as blind.
    #[test]
    fn a_counted_arrival_without_its_counter_is_blind() {
        let (metrics, sample) = metrics_at_first_arrival(3);
        let renamed = metrics.replace(DECODE_METRIC, "ingress_decoded");
        let message = panic_of(|| check_no_dropped("X-1", &renamed, sample, |_| true));
        assert!(message.starts_with("X-1 blind"), "{message}");
    }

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
