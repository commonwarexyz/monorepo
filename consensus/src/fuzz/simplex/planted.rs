//! Planted network stalls for tests of the GST heal.

use super::{
    FAST_LINK, FuzzInput,
    utils::{Action, link_peers},
};
use commonware_p2p::simulated::{Link, Oracle};
use commonware_runtime::Clock;
use commonware_utils::{Array, probability};
use std::{cell::Cell, time::Duration};

/// A link that loses every message.
const DEAD_LINK: Link = Link {
    latency: Duration::from_millis(10),
    jitter: Duration::from_millis(1),
    success_rate: probability!(0.0),
};

/// How a run's network stalls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stall {
    /// The network keeps the links of the run.
    Off,
    /// Every link loses every message from before the validators start until GST.
    Cut,
    /// Every link loses every message from before the validators start, also after GST.
    CutThroughGst,
}

thread_local! {
    static STALL: Cell<Stall> = const { Cell::new(Stall::Off) };
}

/// Sets the stall of the runs on this thread until the guard drops and restores the previous
/// stall.
#[must_use = "the stall ends when the guard drops"]
pub(super) fn set(stall: Stall) -> impl Drop {
    struct Restore(Stall);
    impl Drop for Restore {
        fn drop(&mut self) {
            STALL.set(self.0);
        }
    }
    Restore(STALL.replace(stall))
}

/// Cuts every link of the run's partition when a stall is planted.
pub(super) async fn cut<N: Array, E: Clock>(
    oracle: &mut Oracle<N, E>,
    participants: &[N],
    input: &FuzzInput,
) {
    if STALL.get() != Stall::Off {
        link_peers(
            oracle,
            participants,
            Action::Update(DEAD_LINK),
            input.partition.filter(),
        )
        .await;
    }
}

/// The link that every directed link becomes at GST.
pub(super) fn heal_link() -> Link {
    if STALL.get() == Stall::CutThroughGst {
        DEAD_LINK
    } else {
        FAST_LINK
    }
}
