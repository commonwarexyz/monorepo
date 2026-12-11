//! Hyper's execution, timer, and I/O interfaces over Commonware runtime capabilities.

mod executor;
mod io;
mod timer;

use commonware_runtime::MonotonicClock;
pub use executor::Executor;
pub use io::Io;
use std::{
    future::Future,
    time::{Duration, SystemTime},
};
pub use timer::Timer;

/// A supported interval for configured deadlines and individual runtime sleeps.
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

pub(crate) fn checked_deadline(
    clock: &impl MonotonicClock,
    duration: Duration,
) -> Option<SystemTime> {
    clock.monotonic_now().checked_add(duration)?;
    let now = clock.current();
    let deadline = now.checked_add(duration)?;
    // Some platforms round sub-tick additions down. A positive sleep must advance time.
    (duration.is_zero() || deadline > now).then_some(deadline)
}

/// Schedule a sleep using the deadline that was checked for overflow.
pub(crate) fn checked_sleep<C: MonotonicClock>(
    clock: &C,
    duration: Duration,
) -> Option<impl Future<Output = ()> + Send + 'static + use<C>> {
    Some(clock.sleep_until(checked_deadline(clock, duration)?))
}
