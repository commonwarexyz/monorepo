//! Engine timers that wake late by a sampled delay.
//!
//! The deterministic runtime wakes a sleeper at its exact deadline, so a harness never sees the
//! late wakeups of a loaded host, whose timers fire after their deadlines. [`LateTimerContext`]
//! wraps a context and, under a [`LateTimerPlan::Sampled`] plan, adds a delay drawn by its
//! [`LateTimerController`] to a share of the timers it starts: each [`Clock::sleep`] of a
//! positive duration and each [`Clock::sleep_until`] of a future deadline is one timer, and
//! [`Clock::timeout`] sleeps through it. A delayed timer records
//! [`reach::labels::fault::LATE_TIMER_ACTIVE`]. Derived contexts (`child`, `with_attribute`,
//! `shared`, `dedicated`, and the context a spawned task receives) keep the controller.
//!
//! A task that starts a timer again in each turn of its loop, as a `select!` over a deadline
//! does, draws again for each new timer; once the deadline has passed a new timer forwards
//! without a draw, so a deadline wakes at most the plan's largest delay late.
//!
//! The controller of a run comes from a thread-local mode set with [`scope`]
//! ([`current`]). Outside a scope, and under [`LateTimerPlan::Off`], every call forwards and no
//! random value is drawn, so a run without a sampled plan is unchanged.

use crate::reach;
use commonware_runtime::{
    BlobVersion, Clock, Error, Handle, Metrics, Name, Spawner, Storage, Supervisor,
    signal::Signal,
    telemetry::metrics::{Metric, Registered},
};
use commonware_utils::{FuzzRng, sync::Mutex};
use rand::{Rng, RngExt as _, TryCryptoRng, TryRng};
use std::{
    cell::RefCell,
    future::Future,
    ops::RangeInclusive,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// Tag XORed over the bytes a late-timer stream is drawn from, so the stream does not repeat
/// the runtime's random stream or another tagged stream drawn from the same bytes.
pub const LATE_TIMER_TAG: u8 = 0x74;

/// One in this many non-empty tapes draws a sampled plan; every other tape draws
/// [`LateTimerPlan::Off`].
pub const LATE_TIMER_ODDS: u8 = 4;

/// The shares of timers, in percent, a drawn sampled plan delays.
pub const LATE_TIMER_RATES_PCT: [u8; 3] = [5, 10, 20];

/// The shortest delay of a drawn sampled plan.
pub const LATE_TIMER_MIN_DELAY: Duration = Duration::from_millis(1);

/// The longest delays a drawn sampled plan may give, one per plan.
pub const LATE_TIMER_MAX_DELAYS: [Duration; 3] = [
    Duration::from_millis(5),
    Duration::from_millis(15),
    LATE_TIMER_MAX_DELAY,
];

/// The longest delay of any plan a controller accepts ([`LateTimerController::new`]).
pub const LATE_TIMER_MAX_DELAY: Duration = Duration::from_millis(25);

/// What a [`LateTimerController`] does to the timers it sees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LateTimerPlan {
    /// Every timer wakes at its deadline.
    #[default]
    Off,
    /// `rate_pct` percent of the timers wake late by a delay drawn uniformly, in nanoseconds,
    /// from `min_delay..=max_delay`; the others wake at their deadlines.
    Sampled {
        rate_pct: u8,
        min_delay: Duration,
        max_delay: Duration,
    },
}

impl LateTimerPlan {
    /// The plan of a run over the runtime tape `tape`: [`Self::Off`] for an empty tape, else
    /// the first draw of a stream of the tape, each byte XORed with [`LATE_TIMER_TAG`]
    /// ([`Self::sample`]).
    pub fn draw(tape: &[u8]) -> Self {
        if tape.is_empty() {
            return Self::Off;
        }
        Self::sample(&mut stream(tape))
    }

    /// Draws a plan: sampled with odds 1 in [`LATE_TIMER_ODDS`], with a rate from
    /// [`LATE_TIMER_RATES_PCT`], [`LATE_TIMER_MIN_DELAY`] and a longest delay from
    /// [`LATE_TIMER_MAX_DELAYS`]; [`Self::Off`] otherwise.
    pub fn sample(rng: &mut impl Rng) -> Self {
        if rng.random_range(0..LATE_TIMER_ODDS) != 0 {
            return Self::Off;
        }
        let rate_pct = LATE_TIMER_RATES_PCT[rng.random_range(0..LATE_TIMER_RATES_PCT.len())];
        let max_delay = LATE_TIMER_MAX_DELAYS[rng.random_range(0..LATE_TIMER_MAX_DELAYS.len())];
        Self::Sampled {
            rate_pct,
            min_delay: LATE_TIMER_MIN_DELAY,
            max_delay,
        }
    }
}

/// The stream of `tape` that late-timer draws come from: each byte XORed with
/// [`LATE_TIMER_TAG`].
fn stream(tape: &[u8]) -> FuzzRng {
    FuzzRng::new(tape.iter().map(|byte| byte ^ LATE_TIMER_TAG).collect())
}

/// What a [`LateTimerController`] did so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Timers a sampled plan drew for.
    pub timers: u64,
    /// Of those, the timers it delayed.
    pub delayed: u64,
}

/// The plan of one run and the stream it draws each timer's delay from.
pub struct LateTimerController {
    plan: LateTimerPlan,
    state: Mutex<(FuzzRng, Counters)>,
}

impl LateTimerController {
    /// A controller that runs `plan`, drawing from `rng`.
    ///
    /// # Panics
    ///
    /// Panics if a sampled plan has a rate above 100, a shortest delay below
    /// [`LATE_TIMER_MIN_DELAY`], a shortest delay above its longest one, or a longest delay
    /// above [`LATE_TIMER_MAX_DELAY`].
    pub fn new(plan: LateTimerPlan, rng: FuzzRng) -> Self {
        if let LateTimerPlan::Sampled {
            rate_pct,
            min_delay,
            max_delay,
        } = plan
        {
            assert!(rate_pct <= 100, "late-timer rate {rate_pct} above 100");
            assert!(
                LATE_TIMER_MIN_DELAY <= min_delay
                    && min_delay <= max_delay
                    && max_delay <= LATE_TIMER_MAX_DELAY,
                "late-timer delays {min_delay:?}..={max_delay:?} outside {LATE_TIMER_MIN_DELAY:?}..={LATE_TIMER_MAX_DELAY:?}"
            );
        }
        Self {
            plan,
            state: Mutex::new((rng, Counters::default())),
        }
    }

    /// The controller of a run over the runtime tape `tape`: the plan [`LateTimerPlan::draw`]
    /// gives, with the rest of the same stream drawing the delays, or `None` when the plan is
    /// [`LateTimerPlan::Off`]. With `CONSENSUS_FUZZ_LOG` set it prints a sampled plan on
    /// standard error.
    pub fn from_tape(tape: &[u8]) -> Option<Arc<Self>> {
        if tape.is_empty() {
            return None;
        }
        let mut rng = stream(tape);
        let plan = LateTimerPlan::sample(&mut rng);
        if plan == LateTimerPlan::Off {
            return None;
        }
        if std::env::var_os(crate::FUZZ_LOG_ENV).is_some() {
            eprintln!("late timers: {plan:?}");
        }
        Some(Arc::new(Self::new(plan, rng)))
    }

    /// The plan this controller runs.
    pub const fn plan(&self) -> LateTimerPlan {
        self.plan
    }

    /// What this controller did so far.
    pub fn counters(&self) -> Counters {
        self.state.lock().1
    }

    /// The delay of one new timer: zero under [`LateTimerPlan::Off`], with no draw. Under a
    /// sampled plan it counts the timer and draws whether to delay it; a delayed timer is
    /// counted, records [`reach::labels::fault::LATE_TIMER_ACTIVE`] and gets a delay drawn
    /// uniformly in nanoseconds from the plan's range.
    pub fn sample_delay(&self) -> Duration {
        let LateTimerPlan::Sampled {
            rate_pct,
            min_delay,
            max_delay,
        } = self.plan
        else {
            return Duration::ZERO;
        };
        let nanos = |delay: Duration| u64::try_from(delay.as_nanos()).expect("bounded delay");
        let delay = {
            let mut state = self.state.lock();
            let (rng, counters) = &mut *state;
            counters.timers += 1;
            if rng.random_range(0..100u8) >= rate_pct {
                return Duration::ZERO;
            }
            counters.delayed += 1;
            Duration::from_nanos(rng.random_range(nanos(min_delay)..=nanos(max_delay)))
        };
        reach::record(reach::labels::fault::LATE_TIMER_ACTIVE);
        delay
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<LateTimerController>>> = const { RefCell::new(None) };
}

/// The controller of the [`scope`] in force on this thread, if any.
pub fn current() -> Option<Arc<LateTimerController>> {
    CURRENT.with_borrow(Clone::clone)
}

/// Sets [`current`] to `controller` on this thread until the returned guard drops. The guard
/// restores the previous controller, also when the thread unwinds.
#[must_use = "the controller is in force until the guard drops"]
pub fn scope(controller: Option<Arc<LateTimerController>>) -> Scope {
    let previous = CURRENT.with_borrow_mut(|current| std::mem::replace(current, controller));
    Scope { previous }
}

/// Guard of [`scope`]: restores the previous controller on drop.
pub struct Scope {
    previous: Option<Arc<LateTimerController>>,
}

impl Drop for Scope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CURRENT.with_borrow_mut(|current| *current = previous);
    }
}

/// Context wrapper whose timers wake late by the delays its controller draws.
///
/// Every other runtime trait is forwarded to the wrapped context. Derived contexts (`child`,
/// `with_attribute`, `shared`, `dedicated`, and the context a spawned task receives) keep the
/// same controller. Without a controller every call forwards.
#[derive(Clone)]
pub struct LateTimerContext<E> {
    inner: E,
    controller: Option<Arc<LateTimerController>>,
}

impl<E> LateTimerContext<E> {
    /// Wraps `inner`; its timers take the delays `controller` draws.
    pub const fn new(inner: E, controller: Option<Arc<LateTimerController>>) -> Self {
        Self { inner, controller }
    }
}

impl<E: Supervisor> Supervisor for LateTimerContext<E> {
    fn name(&self) -> Name {
        self.inner.name()
    }

    fn child(&self, label: &'static str) -> Self {
        Self {
            inner: self.inner.child(label),
            controller: self.controller.clone(),
        }
    }

    fn with_attribute(self, key: &'static str, value: impl std::fmt::Display) -> Self {
        Self {
            inner: self.inner.with_attribute(key, value),
            controller: self.controller,
        }
    }
}

impl<E: Clock> Clock for LateTimerContext<E> {
    fn current(&self) -> SystemTime {
        self.inner.current()
    }

    fn sleep(&self, duration: Duration) -> impl Future<Output = ()> + Send + 'static + use<E> {
        let delay = match &self.controller {
            Some(controller) if !duration.is_zero() => controller.sample_delay(),
            _ => Duration::ZERO,
        };
        self.inner.sleep(duration.saturating_add(delay))
    }

    fn sleep_until(
        &self,
        deadline: SystemTime,
    ) -> impl Future<Output = ()> + Send + 'static + use<E> {
        let delay = match &self.controller {
            Some(controller) if deadline > self.inner.current() => controller.sample_delay(),
            _ => Duration::ZERO,
        };
        self.inner
            .sleep_until(deadline.checked_add(delay).unwrap_or(deadline))
    }
}

impl<E: Metrics> Metrics for LateTimerContext<E> {
    fn register<N: Into<String>, H: Into<String>, M: Metric>(
        &self,
        name: N,
        help: H,
        metric: M,
    ) -> Registered<M> {
        self.inner.register(name, help, metric)
    }

    fn encode(&self) -> String {
        self.inner.encode()
    }
}

impl<E: TryRng> TryRng for LateTimerContext<E> {
    type Error = E::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.inner.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.inner.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.try_fill_bytes(dest)
    }
}

impl<E: TryCryptoRng> TryCryptoRng for LateTimerContext<E> {}

impl<E: Spawner> Spawner for LateTimerContext<E> {
    fn shared(mut self, blocking: bool) -> Self {
        self.inner = self.inner.shared(blocking);
        self
    }

    fn dedicated(mut self) -> Self {
        self.inner = self.inner.dedicated();
        self
    }

    fn spawn<F, Fut, T>(self, f: F) -> Handle<T>
    where
        F: FnOnce(Self) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let controller = self.controller;
        self.inner.spawn(move |inner| f(Self { inner, controller }))
    }

    async fn stop(self, value: i32, timeout: Option<Duration>) -> Result<(), Error> {
        self.inner.stop(value, timeout).await
    }

    fn stopped(&self) -> Signal {
        self.inner.stopped()
    }
}

impl<E: Storage> Storage for LateTimerContext<E> {
    type Blob = E::Blob;

    async fn open_versioned(
        &self,
        partition: &str,
        name: &[u8],
        versions: RangeInclusive<BlobVersion>,
    ) -> Result<(Self::Blob, u64, BlobVersion), Error> {
        self.inner.open_versioned(partition, name, versions).await
    }

    async fn remove(&self, partition: &str, name: Option<&[u8]>) -> Result<(), Error> {
        self.inner.remove(partition, name).await
    }

    async fn scan(&self, partition: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.inner.scan(partition).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{Runner as _, deterministic};
    use std::panic;

    /// Timers each workload starts.
    const TIMERS: usize = 100;
    /// The duration of each timer of a workload.
    const TIMER: Duration = Duration::from_millis(10);
    /// The plan the sampled tests run.
    const SAMPLED: LateTimerPlan = LateTimerPlan::Sampled {
        rate_pct: 25,
        min_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(20),
    };
    /// A plan that delays every timer.
    const ALWAYS: LateTimerPlan = LateTimerPlan::Sampled {
        rate_pct: 100,
        min_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(20),
    };

    fn controller(plan: LateTimerPlan) -> Arc<LateTimerController> {
        Arc::new(LateTimerController::new(plan, FuzzRng::new(vec![7; 8])))
    }

    /// How late one timer of `context` woke, by its kind: `sleep` for an even `index`,
    /// `sleep_until` for an odd one. Each timer starts alone on the runtime, so the executor
    /// jumps to its alarm and the lateness is exactly the delay it took.
    async fn lateness<E: Clock>(context: &E, index: usize) -> Duration {
        let deadline = context.current() + TIMER;
        if index.is_multiple_of(2) {
            context.sleep(TIMER).await;
        } else {
            context.sleep_until(deadline).await;
        }
        context
            .current()
            .duration_since(deadline)
            .expect("woke early")
    }

    /// The lateness of each of [`TIMERS`] timers on `context`, one after another, every third
    /// one in a task spawned from a child of `context`.
    async fn latenesses<E: Clock + Spawner>(context: E) -> Vec<Duration> {
        let mut woke = Vec::with_capacity(TIMERS);
        for index in 0..TIMERS {
            let late = if index.is_multiple_of(3) {
                context
                    .child("timer")
                    .spawn(move |spawned| async move { lateness(&spawned, index).await })
                    .await
                    .expect("timer task")
            } else {
                lateness(&context, index).await
            };
            woke.push(late);
        }
        woke
    }

    /// [`TIMERS`] tasks of `context` that each start a timer in every one of five rounds, so
    /// the executor interleaves them, and the instant each one woke in each round.
    async fn concurrent<E: Clock + Spawner>(context: E) -> Vec<Vec<SystemTime>> {
        let tasks: Vec<_> = (0..TIMERS)
            .map(|index| {
                context.child("worker").spawn(move |worker| async move {
                    let mut woke = Vec::new();
                    for round in 0..5 {
                        let _ = lateness(&worker, index + round).await;
                        woke.push(worker.current());
                    }
                    woke
                })
            })
            .collect();
        let mut woke = Vec::with_capacity(TIMERS);
        for task in tasks {
            woke.push(task.await.expect("worker task"));
        }
        woke
    }

    #[test]
    fn scope_sets_and_restores_the_controller() {
        assert!(current().is_none());
        let outer = controller(SAMPLED);
        {
            let _outer = scope(Some(outer.clone()));
            assert!(Arc::ptr_eq(&current().unwrap(), &outer));
            {
                let _inner = scope(None);
                assert!(current().is_none());
            }
            assert!(Arc::ptr_eq(&current().unwrap(), &outer));
        }
        assert!(current().is_none());
        let unwound = panic::catch_unwind(|| {
            let _guard = scope(Some(controller(SAMPLED)));
            assert!(current().is_some());
            panic!("unwind");
        });
        assert!(unwound.is_err());
        assert!(current().is_none());
    }

    #[test]
    fn without_a_sampled_plan_every_timer_wakes_at_its_deadline() {
        for wrapped in [None, Some(controller(LateTimerPlan::Off))] {
            reach::reset();
            let counters = wrapped.as_ref().map(Arc::clone);
            let woke = deterministic::Runner::default().start(|context| async move {
                latenesses(LateTimerContext::new(context, wrapped)).await
            });
            assert_eq!(woke, vec![Duration::ZERO; TIMERS]);
            if let Some(controller) = counters {
                assert_eq!(controller.counters(), Counters::default());
            }
            assert_eq!(reach::count(reach::labels::fault::LATE_TIMER_ACTIVE), 0);
        }
        reach::reset();
    }

    #[test]
    fn a_sampled_plan_wakes_a_share_of_timers_late_within_its_range() {
        reach::reset();
        let late = controller(SAMPLED);
        let wrapped = late.clone();
        let woke = deterministic::Runner::default().start(|context| async move {
            latenesses(LateTimerContext::new(context, Some(wrapped))).await
        });
        let LateTimerPlan::Sampled {
            min_delay,
            max_delay,
            ..
        } = SAMPLED
        else {
            unreachable!()
        };
        let delayed = woke.iter().filter(|late| !late.is_zero()).count() as u64;
        for late in &woke {
            assert!(
                late.is_zero() || (min_delay..=max_delay).contains(late),
                "{late:?}"
            );
        }
        assert!(delayed > 0 && delayed < TIMERS as u64, "{delayed}");
        assert_eq!(
            late.counters(),
            Counters {
                timers: TIMERS as u64,
                delayed,
            }
        );
        assert_eq!(
            reach::count(reach::labels::fault::LATE_TIMER_ACTIVE),
            delayed
        );
        reach::reset();
    }

    /// A zero sleep and a deadline that is not in the future wake at once and draw nothing,
    /// even under a plan that delays every timer.
    #[test]
    fn zero_and_elapsed_timers_forward_without_a_draw() {
        let late = controller(ALWAYS);
        let wrapped = late.clone();
        deterministic::Runner::default().start(|context| async move {
            let context = LateTimerContext::new(context, Some(wrapped));
            let start = context.current();
            context.sleep(Duration::ZERO).await;
            context.sleep_until(start).await;
            assert_eq!(context.current(), start);
            assert!(!lateness(&context, 0).await.is_zero());
            let after = context.current();
            context.sleep_until(start).await;
            context.sleep_until(after).await;
            assert_eq!(context.current(), after);
        });
        assert_eq!(
            late.counters(),
            Counters {
                timers: 1,
                delayed: 1,
            }
        );
    }

    #[test]
    fn derived_contexts_keep_the_controller() {
        let late = controller(ALWAYS);
        let wrapped = late.clone();
        deterministic::Runner::default().start(|context| async move {
            let context = LateTimerContext::new(context, Some(wrapped));
            let derived = [
                context.child("child"),
                context.child("attribute").with_attribute("key", 1),
                context.child("shared").shared(true),
                context.child("dedicated").dedicated(),
            ];
            for derived in &derived {
                assert!(!lateness(derived, 0).await.is_zero());
            }
            let spawned = context
                .child("spawned")
                .spawn(|spawned| async move { lateness(&spawned, 1).await })
                .await
                .unwrap();
            assert!(!spawned.is_zero());
        });
        assert_eq!(late.counters().delayed, 5);
    }

    /// The prefix of a planted exact-deadline check's failure.
    const EXACT_DEADLINE: &str = "EXACT-DEADLINE violated:";

    /// A handler that starts timers on `context` and requires each to wake by its deadline.
    async fn exact_deadlines<E: Clock>(context: E) {
        for _ in 0..TIMERS {
            let deadline = context.current() + TIMER;
            context.sleep_until(deadline).await;
            let woke = context.current();
            assert!(
                woke <= deadline + Duration::from_nanos(1),
                "{EXACT_DEADLINE} woke {:?} after the deadline",
                woke.duration_since(deadline).unwrap()
            );
        }
    }

    /// A handler that requires exact deadlines passes without a sampled plan and fails with
    /// its own prefix once a plan delays its timers.
    #[test]
    fn a_late_timer_fails_an_exact_deadline_check() {
        let run = |plan| {
            panic::catch_unwind(move || {
                deterministic::Runner::default().start(move |context| async move {
                    exact_deadlines(LateTimerContext::new(context, Some(controller(plan)))).await;
                });
            })
        };
        assert!(run(LateTimerPlan::Off).is_ok());
        let payload = run(ALWAYS).expect_err("a late timer must fail the check");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .unwrap_or_default();
        assert!(message.starts_with(EXACT_DEADLINE), "{message}");
        reach::reset();
    }

    /// The same interleaved workload under the same plan and seed runs twice to the same
    /// auditor state, wake instants and counters.
    #[test]
    fn a_sampled_workload_replays_exactly() {
        let run = || {
            let late = controller(SAMPLED);
            let wrapped = late.clone();
            let (woke, state) = deterministic::Runner::new(
                deterministic::Config::new().with_seed(3),
            )
            .start(|context| async move {
                let auditor = context.auditor();
                let woke = concurrent(LateTimerContext::new(context, Some(wrapped))).await;
                (woke, auditor.state())
            });
            (woke, state, late.counters())
        };
        assert_eq!(run(), run());
        reach::reset();
    }

    /// Without a sampled plan the wrapper runs the interleaved workload exactly as the raw
    /// context does.
    #[test]
    fn an_off_context_runs_as_the_raw_context() {
        let config = || deterministic::Config::new().with_seed(5);
        let raw = deterministic::Runner::new(config()).start(|context| async move {
            let auditor = context.auditor();
            let woke = concurrent(context).await;
            (woke, auditor.state())
        });
        for wrapped in [None, Some(controller(LateTimerPlan::Off))] {
            let off = deterministic::Runner::new(config()).start(|context| async move {
                let auditor = context.auditor();
                let woke = concurrent(LateTimerContext::new(context, wrapped)).await;
                (woke, auditor.state())
            });
            assert_eq!(off, raw);
        }
    }

    /// Every non-empty tape draws either no plan or a sampled plan inside the drawn bounds,
    /// and the controller of a tape runs the plan [`LateTimerPlan::draw`] gives. Both kinds
    /// of plan occur over the one-byte tapes.
    #[test]
    fn tapes_draw_bounded_plans() {
        assert_eq!(LateTimerPlan::draw(&[]), LateTimerPlan::Off);
        assert!(LateTimerController::from_tape(&[]).is_none());
        let mut sampled = 0;
        for byte in 0..=u8::MAX {
            let tape = [byte];
            let plan = LateTimerPlan::draw(&tape);
            let armed = LateTimerController::from_tape(&tape);
            assert_eq!(
                armed
                    .as_ref()
                    .map_or(LateTimerPlan::Off, |armed| armed.plan()),
                plan
            );
            if let LateTimerPlan::Sampled {
                rate_pct,
                min_delay,
                max_delay,
            } = plan
            {
                sampled += 1;
                assert!(LATE_TIMER_RATES_PCT.contains(&rate_pct));
                assert_eq!(min_delay, LATE_TIMER_MIN_DELAY);
                assert!(LATE_TIMER_MAX_DELAYS.contains(&max_delay));
            }
        }
        assert!(sampled > 0 && sampled < 256, "{sampled}");
    }

    #[test]
    fn a_controller_refuses_an_unbounded_plan() {
        for plan in [
            LateTimerPlan::Sampled {
                rate_pct: 101,
                min_delay: LATE_TIMER_MIN_DELAY,
                max_delay: LATE_TIMER_MAX_DELAY,
            },
            LateTimerPlan::Sampled {
                rate_pct: 10,
                min_delay: Duration::ZERO,
                max_delay: LATE_TIMER_MAX_DELAY,
            },
            LateTimerPlan::Sampled {
                rate_pct: 10,
                min_delay: LATE_TIMER_MIN_DELAY - Duration::from_nanos(1),
                max_delay: LATE_TIMER_MAX_DELAY,
            },
            LateTimerPlan::Sampled {
                rate_pct: 10,
                min_delay: LATE_TIMER_MAX_DELAY,
                max_delay: LATE_TIMER_MIN_DELAY,
            },
            LateTimerPlan::Sampled {
                rate_pct: 10,
                min_delay: LATE_TIMER_MIN_DELAY,
                max_delay: LATE_TIMER_MAX_DELAY + Duration::from_nanos(1),
            },
        ] {
            let refused = panic::catch_unwind(|| controller(plan));
            assert!(refused.is_err(), "{plan:?}");
        }
    }
}
