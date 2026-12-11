use super::{MAX_TIMEOUT, checked_sleep};
use commonware_runtime::MonotonicClock;
use commonware_utils::sync::Exclusive;
use hyper::rt::Sleep;
use std::{
    future::{Future, pending},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

/// Provides Hyper with the owning runtime's monotonic time and sleeps.
///
/// Deadlines use instants from this timer's runtime. Long sleeps use bounded
/// intervals to account for runtimes that clamp sleeps. If the next interval
/// cannot be represented by the runtime clock, the sleep stays pending until
/// it is dropped or reset.
pub struct Timer<E> {
    context: Arc<E>,
    expire_unrepresentable: bool,
}

impl<E> Timer<E> {
    /// Use the clock of `context` for Hyper's deadlines.
    pub fn new(context: E) -> Self {
        Self::from_shared(Arc::new(context))
    }

    pub(crate) const fn from_shared(context: Arc<E>) -> Self {
        Self {
            context,
            expire_unrepresentable: false,
        }
    }

    pub(crate) const fn for_header_timeout(context: Arc<E>) -> Self {
        Self {
            context,
            expire_unrepresentable: true,
        }
    }
}

impl<E: MonotonicClock> Timer<E> {
    fn sleep_for(&self, start: Instant, duration: Duration) -> Pin<Box<dyn Sleep>> {
        let context = self.context.clone();
        let expire_unrepresentable = self.expire_unrepresentable;
        let future = async move {
            let result = sleep_in_intervals(
                start,
                duration,
                || context.monotonic_now(),
                |duration| checked_sleep(context.as_ref(), duration),
            )
            .await;
            // Periodic timers can reset an already-ready sleep in the same poll.
            if result.is_none() && !expire_unrepresentable {
                pending::<()>().await;
            }
        };
        Box::pin(RuntimeSleep(Exclusive::new(Box::pin(future))))
    }
}

async fn sleep_in_intervals<F: Future<Output = ()>>(
    start: Instant,
    duration: Duration,
    now: impl Fn() -> Instant,
    sleep: impl Fn(Duration) -> Option<F>,
) -> Option<()> {
    loop {
        let elapsed = now().saturating_duration_since(start);
        let remaining = duration.saturating_sub(elapsed);
        if remaining.is_zero() {
            return Some(());
        }
        sleep(remaining.min(MAX_TIMEOUT))?.await;
    }
}

impl<E> Clone for Timer<E> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
            expire_unrepresentable: self.expire_unrepresentable,
        }
    }
}

struct RuntimeSleep<F>(Exclusive<Pin<Box<F>>>);

impl<F: Future<Output = ()>> Future for RuntimeSleep<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.get_mut().0.get_mut().as_mut().poll(cx)
    }
}

impl<F: Future<Output = ()> + Send> Sleep for RuntimeSleep<F> {}

impl<E: MonotonicClock> hyper::rt::Timer for Timer<E> {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        self.sleep_for(self.now(), duration)
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        let start = self.now();
        self.sleep_for(start, deadline.saturating_duration_since(start))
    }

    fn now(&self) -> Instant {
        self.context.monotonic_now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Clock, Runner, deterministic};
    #[cfg(unix)]
    use commonware_utils::SystemTimeExt as _;
    use futures::FutureExt as _;
    use hyper::rt::Timer as _;
    #[cfg(unix)]
    use std::time::SystemTime;

    #[test]
    fn sleep_rechecks_the_deadline_after_a_clamped_runtime_wake() {
        deterministic::Runner::timed(Duration::from_secs(1)).start(|context| async move {
            let duration = Duration::from_millis(100);
            let clamp = Duration::from_millis(25);
            let start = context.monotonic_now();
            sleep_in_intervals(
                start,
                duration,
                || context.monotonic_now(),
                |duration| Some(context.sleep(duration.min(clamp))),
            )
            .await
            .unwrap();
            assert!(context.monotonic_now().saturating_duration_since(start) >= duration);
        });
    }

    #[test]
    fn timer_tracks_deadlines_from_creation_without_overflow() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let timer = Timer::new(context);
            let duration = Duration::from_secs(1);
            let start = timer.now();
            let deadline = start.checked_add(duration).unwrap();
            let relative = timer.sleep(duration);
            let absolute = timer.sleep_until(deadline);
            let mut reset = timer.sleep(Duration::MAX);
            assert!(futures::poll!(&mut reset).is_pending());
            timer.reset(&mut reset, deadline);
            timer.sleep(duration).await;
            assert!(timer.now() >= deadline);
            assert!(relative.now_or_never().is_some());
            assert!(absolute.now_or_never().is_some());
            assert!(reset.now_or_never().is_some());
            assert!(timer.sleep_until(start).now_or_never().is_some());
            assert!(timer.sleep(Duration::ZERO).now_or_never().is_some());
        });
    }

    #[cfg(unix)]
    #[test]
    fn timer_stays_pending_when_its_runtime_interval_is_unrepresentable() {
        let config = deterministic::Config::new()
            .with_start_time(SystemTime::limit() - Duration::from_secs(15))
            .with_timeout(Some(Duration::from_secs(10)));
        deterministic::Runner::new(config).start(|context| async move {
            context.sleep(Duration::from_secs(8)).await;
            let timer = Timer::new(context);
            let duration = Duration::from_secs(10);
            let deadline = timer.now().checked_add(duration).unwrap();
            let mut sleeps = [timer.sleep(duration), timer.sleep_until(deadline)];
            let earlier = timer.now() + Duration::from_secs(1);
            for sleep in &mut sleeps {
                assert!(futures::poll!(&mut *sleep).is_pending());
                timer.reset(sleep, earlier);
            }
            for sleep in sleeps {
                sleep.await;
            }
            assert!(timer.now() >= earlier);
        });
    }
}
