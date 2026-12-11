//! A bounded summary of the network faults that one run applies.
//!
//! A fuzz entry arms the summary for one run with [`arm`]. While the guard
//! lives, the places that apply a fault record it: [`record`] counts an event
//! and keeps it in a log of at most [`MAX_EVENTS`] entries (the oldest go
//! first), and [`reject`] counts a block the relay filter rejects. Outside an
//! armed run both calls do nothing. [`take`] removes the summary, so a caller
//! that prints it prints it at most once.
//!
//! The summary is a thread-local: the deterministic runtime executes every task
//! of a run on the thread that started it.

use crate::utils::SetPartition;
use commonware_runtime::{Clock, deterministic};
use std::{cell::RefCell, collections::VecDeque, time::Duration};

/// The most events a summary keeps; older ones are dropped and counted.
pub const MAX_EVENTS: usize = 64;

/// A network fault that a run applied, at a simulated time since the start of
/// the runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The cut a run starts with: a static partition at network setup, or the
    /// partition an adaptive schedule gives view 1.
    Cut {
        at: Duration,
        partition: SetPartition,
    },
    /// A change of an adaptive schedule, applied while the run executed `view`;
    /// `None` restores the full mesh.
    Scheduled {
        at: Duration,
        view: u64,
        partition: Option<SetPartition>,
    },
    /// The heal at the run's GST: each reporter's finalized view then, in
    /// reporter order, and the progress target.
    Heal {
        at: Duration,
        views: Vec<u64>,
        target: u64,
    },
}

/// Why the block relay filter rejected a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The active partition cuts the sender from the recipient.
    Partition,
    /// The input withholds the block from the recipient.
    Withheld,
}

/// The faults one armed run applied so far.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// [`Event::Cut`] events.
    pub cuts: u64,
    /// [`Event::Scheduled`] events.
    pub scheduled: u64,
    /// [`Event::Heal`] events.
    pub heals: u64,
    /// Blocks rejected with [`Rejection::Partition`].
    pub partition_rejections: u64,
    /// Blocks rejected with [`Rejection::Withheld`].
    pub withheld_rejections: u64,
    /// The last [`MAX_EVENTS`] events, in order.
    pub events: VecDeque<Event>,
    /// Events dropped from the front of `events`.
    pub dropped_events: u64,
}

thread_local! {
    static ACTIVE: RefCell<Option<Summary>> = const { RefCell::new(None) };
}

/// Keeps a run's summary armed; dropping it disarms the summary and drops what
/// is left of it.
pub struct Armed(());

impl Drop for Armed {
    fn drop(&mut self) {
        ACTIVE.with(|active| {
            if let Ok(mut active) = active.try_borrow_mut() {
                *active = None;
            }
        });
    }
}

/// Starts an empty summary for the run on this thread, replacing any earlier
/// one, and keeps it armed for the life of the returned guard.
pub fn arm() -> Armed {
    ACTIVE.set(Some(Summary::default()));
    Armed(())
}

/// The simulated time of `context` since the start of its runtime.
pub fn now(context: &deterministic::Context) -> Duration {
    context
        .current()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// Counts `event` and keeps it in the armed summary; does nothing when no run
/// is armed on this thread.
pub fn record(event: Event) {
    with_active(|summary| {
        match event {
            Event::Cut { .. } => summary.cuts += 1,
            Event::Scheduled { .. } => summary.scheduled += 1,
            Event::Heal { .. } => summary.heals += 1,
        }
        if summary.events.len() == MAX_EVENTS {
            summary.events.pop_front();
            summary.dropped_events += 1;
        }
        summary.events.push_back(event);
    });
}

/// Counts a block that the relay filter rejected for `reason`; does nothing
/// when no run is armed on this thread.
pub fn reject(reason: Rejection) {
    with_active(|summary| match reason {
        Rejection::Partition => summary.partition_rejections += 1,
        Rejection::Withheld => summary.withheld_rejections += 1,
    });
}

/// Removes and returns the armed summary of this thread. Later calls, and
/// [`record`] and [`reject`], find no armed run until the next [`arm`]. Returns
/// `None` when no run is armed, or when the summary is in use (a panic inside
/// [`record`]).
pub fn take() -> Option<Summary> {
    ACTIVE.with(|active| {
        active
            .try_borrow_mut()
            .ok()
            .and_then(|mut active| active.take())
    })
}

/// A copy of the summary of the run armed on this thread, which stays armed:
/// for a failure message that a panic hook may print the summary after.
pub fn peek() -> Option<Summary> {
    ACTIVE.with(|active| active.try_borrow().ok().and_then(|active| active.clone()))
}

impl Summary {
    /// The counts of the summary on one line, as a failure message shows them:
    /// `faults={cuts=.. scheduled=.. heals=.. relay_rejections={partition=.. withheld=..} events=..}`.
    pub fn counts(&self) -> String {
        format!(
            "faults={{cuts={} scheduled={} heals={} relay_rejections={{partition={} withheld={}}} events={}}}",
            self.cuts,
            self.scheduled,
            self.heals,
            self.partition_rejections,
            self.withheld_rejections,
            self.events.len() as u64 + self.dropped_events,
        )
    }
}

fn with_active(f: impl FnOnce(&mut Summary)) {
    ACTIVE.with_borrow_mut(|active| {
        if let Some(summary) = active.as_mut() {
            f(summary);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut(at: u64) -> Event {
        Event::Cut {
            at: Duration::from_secs(at),
            partition: SetPartition::n4(5),
        }
    }

    #[test]
    fn nothing_is_recorded_outside_an_armed_run() {
        record(cut(1));
        reject(Rejection::Partition);
        assert_eq!(take(), None);
        let armed = arm();
        drop(armed);
        record(cut(1));
        assert_eq!(take(), None);
    }

    #[test]
    fn an_armed_run_counts_every_event_and_keeps_the_last_ones() {
        let _armed = arm();
        for at in 0..MAX_EVENTS as u64 + 3 {
            record(cut(at));
        }
        record(Event::Scheduled {
            at: Duration::from_secs(100),
            view: 4,
            partition: None,
        });
        record(Event::Heal {
            at: Duration::from_secs(101),
            views: vec![0, 2, 1],
            target: 3,
        });
        reject(Rejection::Partition);
        reject(Rejection::Partition);
        reject(Rejection::Withheld);
        let summary = take().expect("armed");
        assert_eq!(summary.cuts, MAX_EVENTS as u64 + 3);
        assert_eq!((summary.scheduled, summary.heals), (1, 1), "{summary:?}");
        assert_eq!(
            (summary.partition_rejections, summary.withheld_rejections),
            (2, 1)
        );
        assert_eq!(summary.events.len(), MAX_EVENTS);
        assert_eq!(summary.dropped_events, 5);
        assert_eq!(summary.events.front(), Some(&cut(5)));
        // The summary is taken once.
        assert_eq!(take(), None);
        record(cut(0));
        assert_eq!(take(), None);
    }

    #[test]
    fn arming_again_starts_an_empty_summary() {
        let _first = arm();
        record(cut(1));
        let _second = arm();
        assert_eq!(take(), Some(Summary::default()));
    }
}
