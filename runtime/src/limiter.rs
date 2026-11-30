//! Rate limiting with the generic cell rate algorithm (GCRA).
//!
//! A new [RateLimiter] can admit up to [Quota::burst_size] cells immediately.
//! In a [KeyedRateLimiter], each new key gets its own allowance of that size.
//! The allowance refills by one cell every [Quota::replenish_interval], up to the burst size.
//!
//! The limiter measures refill with [MonotonicClock::monotonic]. Wall clock adjustments
//! do not change the allowance. A rejected check adds its wait to [crate::Clock::current]
//! to estimate a retry time.

use crate::MonotonicClock;
use commonware_utils::{DurationExt as _, SystemTimeExt as _, time::NANOS_PER_SEC};
use std::{
    collections::HashMap,
    future::pending,
    hash::Hash,
    num::NonZeroU32,
    time::{Duration, SystemTime},
};

/// The refill rate and maximum burst size for a rate limiter.
///
/// [Quota::per_second], [Quota::per_minute], and [Quota::per_hour] divide the period by
/// the burst size to get the refill interval. They round the interval down to whole
/// nanoseconds, with a minimum of one nanosecond.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Quota {
    interval: Duration,
    burst: NonZeroU32,
}

impl Quota {
    /// Sets the refill interval to the period divided by `max_burst` and the burst size to
    /// `max_burst`. Rounds the interval down to whole nanoseconds, with a minimum of one.
    const fn per_period(seconds: u64, max_burst: NonZeroU32) -> Self {
        let mut nanos = seconds as u128 * NANOS_PER_SEC / max_burst.get() as u128;
        if nanos == 0 {
            nanos = 1;
        }
        Self {
            interval: Duration::from_nanos(nanos as u64),
            burst: max_burst,
        }
    }

    /// Targets a refill rate of `max_burst` cells per second with a burst size of `max_burst`.
    pub const fn per_second(max_burst: NonZeroU32) -> Self {
        Self::per_period(1, max_burst)
    }

    /// Targets a refill rate of `max_burst` cells per minute with a burst size of `max_burst`.
    pub const fn per_minute(max_burst: NonZeroU32) -> Self {
        Self::per_period(60, max_burst)
    }

    /// Targets a refill rate of `max_burst` cells per hour with a burst size of `max_burst`.
    pub const fn per_hour(max_burst: NonZeroU32) -> Self {
        Self::per_period(3_600, max_burst)
    }

    /// Replenishes one cell every `period` with a burst of one, or returns `None` if `period`
    /// is zero.
    pub const fn with_period(period: Duration) -> Option<Self> {
        if period.is_zero() {
            return None;
        }
        Some(Self {
            interval: period,
            burst: NonZeroU32::MIN,
        })
    }

    /// Returns this quota with a burst of `max_burst` cells.
    pub const fn allow_burst(self, max_burst: NonZeroU32) -> Self {
        Self {
            interval: self.interval,
            burst: max_burst,
        }
    }

    /// Returns the maximum number of cells admitted at once.
    pub const fn burst_size(&self) -> NonZeroU32 {
        self.burst
    }

    /// Returns the time to replenish one cell.
    pub const fn replenish_interval(&self) -> Duration {
        self.interval
    }
}

/// Clock and quota parameters for [RateLimiter] and [KeyedRateLimiter].
struct Gcra<C> {
    clock: C,
    /// Nanoseconds to replenish one cell.
    interval: u128,
    /// Nanoseconds to replenish a full burst.
    capacity: u128,
}

impl<C: MonotonicClock> Gcra<C> {
    const fn new(quota: Quota, clock: C) -> Self {
        let interval = quota.interval.as_nanos();
        Self {
            clock,
            interval,
            // The interval is below 2^64 * 10^9 nanoseconds and the burst is below 2^32.
            // Their product fits in u128.
            capacity: interval * quota.burst.get() as u128,
        }
    }

    /// Returns the next theoretical arrival time if the quota allows one cell at `now`.
    /// Otherwise, returns the time to wait.
    fn admit(&self, tat: u128, now: u128) -> Result<u128, Duration> {
        let next = tat.max(now).saturating_add(self.interval);
        let allowed = now.saturating_add(self.capacity);
        if next <= allowed {
            return Ok(next);
        }
        Err(Duration::from_nanos_saturating(next - allowed))
    }

    /// Adds a wait to [crate::Clock::current] to estimate a retry time.
    /// Returns the greatest representable time if the sum is not representable.
    fn not_until(&self, wait: Duration) -> SystemTime {
        self.clock.current().saturating_add_ext(wait)
    }
}

/// A rate limiter with one shared allowance.
pub struct RateLimiter<C> {
    gcra: Gcra<C>,
    /// Theoretical arrival time (TAT), in nanoseconds of [MonotonicClock::monotonic].
    tat: u128,
}

impl<C: MonotonicClock> RateLimiter<C> {
    /// Creates a limiter that can admit [Quota::burst_size] cells immediately.
    pub const fn new(quota: Quota, clock: C) -> Self {
        Self {
            gcra: Gcra::new(quota, clock),
            tat: 0,
        }
    }

    /// Admits and charges one cell at the current [MonotonicClock::monotonic] reading.
    /// Otherwise, returns that reading and the time to wait.
    fn admit(&mut self) -> Result<(), (Duration, Duration)> {
        let now = self.gcra.clock.monotonic();
        match self.gcra.admit(self.tat, now.as_nanos()) {
            Ok(next) => {
                self.tat = next;
                Ok(())
            }
            Err(wait) => Err((now, wait)),
        }
    }

    /// Admits and charges one cell, or returns an estimated retry time.
    ///
    /// A rejected check charges nothing. The retry time is [crate::Clock::current] plus the wait.
    /// It is an estimate because the wall clock can change. If the sum is not representable,
    /// the retry time is the greatest representable time.
    pub fn check(&mut self) -> Result<(), SystemTime> {
        self.admit().map_err(|(_, wait)| self.gcra.not_until(wait))
    }

    /// Waits until one cell can be admitted and charges it.
    ///
    /// The wait uses [MonotonicClock::monotonic], so a change to [crate::Clock::current] does not move it.
    /// If the wake time is not representable, this future stays pending.
    pub async fn until_ready(&mut self) {
        while let Err((now, wait)) = self.admit() {
            let Some(deadline) = now.checked_add(wait) else {
                return pending().await;
            };
            self.gcra.clock.sleep_until_monotonic(deadline).await;
        }
    }
}

/// A rate limiter that tracks each key independently.
///
/// The limiter uses a randomized hasher to resist collisions from attacker-chosen keys.
/// Call [KeyedRateLimiter::retain_recent] periodically to remove keys whose allowance
/// has fully refilled.
pub struct KeyedRateLimiter<K, C> {
    gcra: Gcra<C>,
    /// Theoretical arrival time for each tracked key, in nanoseconds of [MonotonicClock::monotonic].
    /// A key without an entry has its full allowance.
    tats: HashMap<K, u128>,
}

impl<K: Hash + Eq + Clone, C: MonotonicClock> KeyedRateLimiter<K, C> {
    /// Creates a limiter that can admit [Quota::burst_size] cells immediately for each new key.
    pub fn new(quota: Quota, clock: C) -> Self {
        Self {
            gcra: Gcra::new(quota, clock),
            tats: HashMap::new(),
        }
    }

    /// Admits and charges one cell for `key`, or returns an estimated retry time.
    ///
    /// A rejected check charges nothing. The retry time is [crate::Clock::current] plus the wait.
    /// It is an estimate because the wall clock can change. If the sum is not representable,
    /// the retry time is the greatest representable time.
    pub fn check_key(&mut self, key: &K) -> Result<(), SystemTime> {
        let gcra = &self.gcra;
        let now = gcra.clock.monotonic().as_nanos();
        match self.tats.get_mut(key) {
            Some(tat) => *tat = gcra.admit(*tat, now).map_err(|wait| gcra.not_until(wait))?,
            None => {
                // A new key has a full burst, so it can always admit its first cell.
                let next = now.saturating_add(gcra.interval);
                self.tats.insert(key.clone(), next);
            }
        }
        Ok(())
    }

    /// Returns what [KeyedRateLimiter::check_key] would return for `key` now, without charging.
    pub fn check_key_available(&self, key: &K) -> Result<(), SystemTime> {
        let now = self.gcra.clock.monotonic().as_nanos();
        let tat = self.tats.get(key).copied().unwrap_or(0);
        match self.gcra.admit(tat, now) {
            Ok(_) => Ok(()),
            Err(wait) => Err(self.gcra.not_until(wait)),
        }
    }

    /// Removes keys whose allowance has fully refilled.
    /// Shrinks the table if it has excess capacity.
    pub fn retain_recent(&mut self) {
        let now = self.gcra.clock.monotonic().as_nanos();
        self.tats.retain(|_, tat| *tat > now);
        let len = self.tats.len();
        if self.tats.capacity() > 4 * len.max(4) {
            self.tats.shrink_to(2 * len);
        }
    }

    /// Returns the number of tracked keys.
    pub fn len(&self) -> usize {
        self.tats.len()
    }

    /// Returns true if the limiter tracks no keys.
    pub fn is_empty(&self) -> bool {
        self.tats.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Clock, Runner as _, Supervisor as _, deterministic};
    use commonware_utils::{NZU32, sync::Mutex};
    use rstest::rstest;
    use std::{
        future::{Future, ready},
        pin::pin,
        sync::Arc,
        task::{Context, Waker},
    };

    /// A clock whose wall time and monotonic time move independently.
    ///
    /// A sleep completes at once and moves both times to the deadline.
    #[derive(Clone)]
    struct ManualClock {
        wall: Arc<Mutex<SystemTime>>,
        monotonic: Arc<Mutex<Duration>>,
        /// Time that passes between reading the clock and registering a sleep.
        registration_delay: Duration,
    }

    impl ManualClock {
        fn new(wall: SystemTime) -> Self {
            Self::with_monotonic(wall, Duration::ZERO)
        }

        fn with_monotonic(wall: SystemTime, monotonic: Duration) -> Self {
            Self {
                wall: Arc::new(Mutex::new(wall)),
                monotonic: Arc::new(Mutex::new(monotonic)),
                registration_delay: Duration::ZERO,
            }
        }

        /// Moves the wall time without moving the monotonic time.
        fn set_wall(&self, wall: SystemTime) {
            *self.wall.lock() = wall;
        }

        /// Advances both times. The wall time saturates at the clock limit.
        fn advance(&self, step: Duration) {
            let mut wall = self.wall.lock();
            *wall = wall.saturating_add_ext(step);
            *self.monotonic.lock() += step;
        }
    }

    impl Clock for ManualClock {
        fn current(&self) -> SystemTime {
            *self.wall.lock()
        }

        fn sleep(&self, _: Duration) -> impl Future<Output = ()> + Send + 'static + use<> {
            unreachable_sleep()
        }

        fn sleep_until(&self, _: SystemTime) -> impl Future<Output = ()> + Send + 'static + use<> {
            unreachable_sleep()
        }
    }

    impl MonotonicClock for ManualClock {
        fn monotonic(&self) -> Duration {
            *self.monotonic.lock()
        }

        fn sleep_until_monotonic(
            &self,
            deadline: Duration,
        ) -> impl Future<Output = ()> + Send + 'static + use<> {
            self.advance(self.registration_delay);
            let now = self.monotonic();
            assert!(
                deadline > now,
                "a rejected admission must sleep until a future deadline"
            );
            self.advance(deadline - now);
            ready(())
        }
    }

    fn unreachable_sleep() -> std::future::Ready<()> {
        panic!("the limiter must sleep until a monotonic deadline")
    }

    const START: SystemTime = SystemTime::UNIX_EPOCH;

    fn poll_once(future: impl Future<Output = ()>) -> bool {
        pin!(future)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    }

    #[test]
    fn test_quota_constructors() {
        let quota = Quota::per_second(NZU32!(4));
        assert_eq!(quota.burst_size(), NZU32!(4));
        assert_eq!(quota.replenish_interval(), Duration::from_millis(250));
        assert_eq!(
            Quota::per_minute(NZU32!(2)).replenish_interval(),
            Duration::from_secs(30)
        );
        assert_eq!(
            Quota::per_hour(NZU32!(3)).replenish_interval(),
            Duration::from_secs(1_200)
        );
        assert_eq!(
            Quota::per_second(NZU32!(3)).replenish_interval(),
            Duration::from_nanos(333_333_333)
        );
        assert_eq!(
            Quota::per_second(NonZeroU32::MAX).replenish_interval(),
            Duration::from_nanos(1)
        );
        assert_eq!(Quota::with_period(Duration::ZERO), None);
        let quota = Quota::with_period(Duration::from_secs(2))
            .unwrap()
            .allow_burst(NZU32!(5));
        assert_eq!(quota.burst_size(), NZU32!(5));
        assert_eq!(quota.replenish_interval(), Duration::from_secs(2));
    }

    #[test]
    fn test_full_burst_then_reject_without_charge() {
        let clock = ManualClock::new(START);
        let mut limiter = RateLimiter::new(Quota::per_second(NZU32!(4)), clock.clone());
        for _ in 0..4 {
            limiter.check().unwrap();
        }
        let earliest = START + Duration::from_millis(250);
        assert_eq!(limiter.check(), Err(earliest));
        assert_eq!(limiter.check(), Err(earliest));

        // Rejected checks use no quota. One cell is available after one interval.
        clock.advance(Duration::from_millis(249));
        assert_eq!(limiter.check(), Err(earliest));
        clock.advance(Duration::from_millis(1));
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(START + Duration::from_millis(500)));
    }

    #[test]
    fn test_forward_jump_refills_one_burst() {
        let clock = ManualClock::new(START);
        let mut limiter = RateLimiter::new(Quota::per_second(NZU32!(2)), clock.clone());
        limiter.check().unwrap();
        limiter.check().unwrap();
        limiter.check().unwrap_err();

        clock.advance(Duration::from_secs(3_600));
        limiter.check().unwrap();
        limiter.check().unwrap();
        assert_eq!(
            limiter.check(),
            Err(START + Duration::from_secs(3_600) + Duration::from_millis(500))
        );
    }

    #[test]
    fn test_wall_clock_steps_do_not_change_refill() {
        let wall = START + Duration::from_secs(1_000);
        let clock = ManualClock::new(wall);
        let mut limiter = RateLimiter::new(Quota::per_second(NZU32!(10)), clock.clone());
        for _ in 0..10 {
            limiter.check().unwrap();
        }
        let wait = Duration::from_millis(100);
        assert_eq!(limiter.check(), Err(wall + wait));

        // A wall clock that moves back and forth refills nothing.
        // The retry time follows the wall clock, but the wait does not change.
        let back = wall - Duration::from_secs(60);
        let forward = wall + Duration::from_secs(3_600);
        for _ in 0..100 {
            clock.set_wall(back);
            assert_eq!(limiter.check(), Err(back + wait));
            clock.set_wall(forward);
            assert_eq!(limiter.check(), Err(forward + wait));
        }

        // The same rule applies if the wall clock moves back before the limiter was created.
        clock.set_wall(START);
        assert_eq!(limiter.check(), Err(START + wait));

        // Refill follows the monotonic time.
        clock.advance(wait - Duration::from_nanos(1));
        limiter.check().unwrap_err();
        clock.advance(Duration::from_nanos(1));
        limiter.check().unwrap();
        limiter.check().unwrap_err();
    }

    #[test]
    fn test_sub_nanosecond_rate_clamps_to_one_nanosecond() {
        let clock = ManualClock::new(START);
        let quota = Quota::per_second(NonZeroU32::MAX).allow_burst(NZU32!(1));
        let mut limiter = RateLimiter::new(quota, clock.clone());
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(START + Duration::from_nanos(1)));
        clock.advance(Duration::from_nanos(1));
        limiter.check().unwrap();
        limiter.check().unwrap_err();
    }

    #[test]
    fn test_extreme_quota_does_not_overflow() {
        let clock = ManualClock::new(START);
        let quota = Quota::with_period(Duration::MAX)
            .unwrap()
            .allow_burst(NonZeroU32::MAX);
        let mut limiter = RateLimiter::new(quota, clock.clone());
        limiter.check().unwrap();

        // One interval fits in a u64 count of nanoseconds. Two do not.
        let period = Duration::from_nanos(1u64 << 63);
        let quota = Quota::with_period(period).unwrap().allow_burst(NZU32!(3));
        let mut keyed = KeyedRateLimiter::new(quota, clock.clone());
        for _ in 0..3 {
            keyed.check_key(&0u8).unwrap();
        }
        assert_eq!(keyed.check_key(&0u8), Err(START + period));

        // A retry time beyond the clock limit returns the limit.
        let quota = Quota::with_period(Duration::MAX).unwrap();
        let mut limiter = RateLimiter::new(quota, clock);
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(SystemTime::limit()));
    }

    #[test]
    fn test_large_elapsed_time_refills_one_burst() {
        let clock = ManualClock::new(START);
        let interval = Duration::from_nanos(u64::MAX) + Duration::from_nanos(2);
        let quota = Quota::with_period(interval).unwrap().allow_burst(NZU32!(2));
        let mut limiter = RateLimiter::new(quota, clock.clone());
        limiter.check().unwrap();
        limiter.check().unwrap();
        limiter.check().unwrap_err();

        // Advance the same limiter by more than a u64 can represent in nanoseconds.
        clock.advance(interval * 2);
        limiter.check().unwrap();
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(START + interval * 3));
    }

    #[test]
    fn test_limiter_created_at_late_monotonic_time_has_one_burst() {
        let clock = ManualClock::with_monotonic(START, Duration::from_secs(3_600));
        let mut limiter = RateLimiter::new(Quota::per_second(NZU32!(2)), clock.clone());
        limiter.check().unwrap();
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(START + Duration::from_millis(500)));

        let mut keyed = KeyedRateLimiter::new(Quota::per_second(NZU32!(2)), clock);
        keyed.check_key(&0u8).unwrap();
        keyed.check_key(&0).unwrap();
        assert_eq!(keyed.check_key(&0), Err(START + Duration::from_millis(500)));
    }

    #[test]
    fn test_keyed_independent_keys() {
        let clock = ManualClock::new(START);
        let mut limiter = KeyedRateLimiter::new(Quota::per_second(NZU32!(2)), clock);
        assert!(limiter.is_empty());
        limiter.check_key(&1u32).unwrap();
        limiter.check_key(&1).unwrap();
        assert_eq!(
            limiter.check_key(&1),
            Err(START + Duration::from_millis(500))
        );

        // Key 2 can use its entire allowance even though key 1 has spent its own.
        limiter.check_key(&2).unwrap();
        limiter.check_key(&2).unwrap();
        limiter.check_key(&2).unwrap_err();
        assert_eq!(limiter.len(), 2);
    }

    #[test]
    fn test_keyed_available_does_not_charge() {
        let clock = ManualClock::new(START);
        let mut limiter = KeyedRateLimiter::new(Quota::per_second(NZU32!(1)), clock.clone());
        {
            // The check needs only shared access.
            let shared = &limiter;
            shared.check_key_available(&1u32).unwrap();
            shared.check_key_available(&1).unwrap();
        }
        assert!(limiter.is_empty());
        limiter.check_key(&1).unwrap();
        let earliest = START + Duration::from_secs(1);
        assert_eq!(limiter.check_key_available(&1), Err(earliest));
        assert_eq!(limiter.check_key(&1), Err(earliest));

        // A wall clock step moves the retry time, but not the wait.
        let stepped = START + Duration::from_secs(60);
        clock.set_wall(stepped);
        assert_eq!(
            limiter.check_key_available(&1),
            Err(stepped + Duration::from_secs(1))
        );
        clock.advance(Duration::from_secs(1));
        limiter.check_key_available(&1).unwrap();
        limiter.check_key(&1).unwrap();
    }

    #[test]
    fn test_retain_recent_drops_refilled_keys() {
        let clock = ManualClock::new(START);
        let mut limiter = KeyedRateLimiter::new(Quota::per_second(NZU32!(2)), clock.clone());
        limiter.check_key(&1u32).unwrap();
        clock.advance(Duration::from_millis(250));
        limiter.check_key(&2).unwrap();
        limiter.check_key(&2).unwrap();

        // Key 1 fully refills at 500 ms and key 2 at 1250 ms.
        // A wall clock step does not remove a key early.
        clock.advance(Duration::from_millis(249));
        clock.set_wall(START + Duration::from_secs(3_600));
        limiter.retain_recent();
        assert_eq!(limiter.len(), 2);
        clock.advance(Duration::from_millis(1));
        limiter.retain_recent();
        assert_eq!(limiter.len(), 1);
        clock.advance(Duration::from_millis(750));
        limiter.retain_recent();
        assert!(limiter.is_empty());
    }

    #[test]
    fn test_retain_recent_releases_capacity() {
        let clock = ManualClock::new(START);
        let mut limiter = KeyedRateLimiter::new(Quota::per_second(NZU32!(1)), clock.clone());
        for key in 0..10_000u32 {
            limiter.check_key(&key).unwrap();
        }
        clock.advance(Duration::from_secs(1));
        limiter.retain_recent();
        assert!(limiter.is_empty());
        assert!(limiter.tats.capacity() < 100);
    }

    #[test]
    fn test_until_ready_waits_and_charges() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let start = context.current();
            let mut limiter =
                RateLimiter::new(Quota::per_second(NZU32!(2)), context.child("limiter"));
            limiter.until_ready().await;
            limiter.until_ready().await;
            assert_eq!(context.current(), start);

            limiter.until_ready().await;
            assert_eq!(context.current(), start + Duration::from_millis(500));
            limiter.until_ready().await;
            assert_eq!(context.current(), start + Duration::from_secs(1));
            assert_eq!(limiter.check(), Err(start + Duration::from_millis(1_500)));
        });
    }

    #[rstest]
    #[case::deterministic(deterministic::Runner::default())]
    #[cfg_attr(
        not(target_arch = "wasm32"),
        case::tokio(crate::tokio::Runner::default())
    )]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_until_ready_bounds_unrepresentable_wait<R: crate::Runner>(#[case] executor: R)
    where
        R::Context: MonotonicClock,
    {
        executor.start(|context| async move {
            let quota = Quota::with_period(Duration::MAX).unwrap();
            let mut limiter = RateLimiter::new(quota, context);
            limiter.until_ready().await;

            let mut wait = pin!(limiter.until_ready());
            assert!(
                wait.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        });
    }

    #[test]
    fn test_until_ready_ignores_wall_clock() {
        // The wall clock is at its limit, so every retry time saturates.
        let ceiling = SystemTime::limit();
        let clock = ManualClock::new(ceiling);
        let mut limiter = RateLimiter::new(Quota::per_second(NZU32!(1)), clock.clone());
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(ceiling));

        // The wait still ends after one interval of monotonic time.
        assert!(poll_once(limiter.until_ready()));
        assert_eq!(clock.monotonic(), Duration::from_secs(1));

        // A wall clock step before the wait does not change the deadline.
        clock.set_wall(START);
        assert!(poll_once(limiter.until_ready()));
        assert_eq!(clock.monotonic(), Duration::from_secs(2));
    }

    #[test]
    fn test_until_ready_registers_at_sampled_deadline() {
        let period = Duration::from_nanos(5);
        let clock = ManualClock {
            registration_delay: Duration::from_nanos(1),
            ..ManualClock::with_monotonic(START, Duration::MAX - period)
        };
        let mut limiter = RateLimiter::new(Quota::with_period(period).unwrap(), clock.clone());
        limiter.check().unwrap();

        // The deadline is the greatest monotonic time. A deadline computed after the
        // registration delay would not be representable.
        assert!(poll_once(limiter.until_ready()));
        assert_eq!(clock.monotonic(), Duration::MAX);
    }

    #[test]
    fn test_until_ready_parks_at_monotonic_limit_without_charge() {
        let period = Duration::from_nanos(5);
        let start = Duration::MAX - Duration::from_nanos(3);
        let clock = ManualClock::with_monotonic(START, start);
        let mut limiter = RateLimiter::new(Quota::with_period(period).unwrap(), clock.clone());
        limiter.check().unwrap();
        assert_eq!(limiter.check(), Err(START + period));

        // The wake time is not representable. The test clock panics on any sleep that
        // does not end later than the current time.
        assert!(!poll_once(limiter.until_ready()));
        assert_eq!(clock.monotonic(), start);

        // Dropping the pending wait leaves only the original charge in place.
        assert_eq!(limiter.check(), Err(START + period));
        clock.advance(Duration::from_nanos(3));
        assert_eq!(clock.monotonic(), Duration::MAX);
        limiter.check().unwrap_err();
        assert!(!poll_once(limiter.until_ready()));
    }
}
