//! The atomics the allocator is written against, and the ways it waits for another thread.
//!
//! Normal builds use `core`'s atomics. With the `loom` feature the same names resolve to loom's
//! instrumented versions, so the model checker can explore every interleaving of the lock-free
//! code without that code knowing the difference.

#[cfg(not(feature = "loom"))]
pub(crate) use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering, fence,
};
#[cfg(feature = "loom")]
pub(crate) use loom::{
    sync::atomic::{Ordering, fence},
    thread::yield_now,
};
#[cfg(feature = "loom")]
pub(crate) use model::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize};

/// Lets other threads run, for a thread that waits on one of them.
#[cfg(not(feature = "loom"))]
pub(crate) fn yield_now() {
    // SAFETY: sched_yield has no preconditions, and its only failure is not yielding.
    unsafe { libc::sched_yield() };
}

/// How many times a waiter only pauses before it yields to other threads on every further look.
const SPINS: u32 = 16;

/// Pauses a thread that waits for another before it looks again. `spins` counts the pauses of
/// one wait from zero. After `SPINS` of them the waiter yields instead, so that a holder that
/// was descheduled can run. Loom has to see a yield on every look to explore the thread that is
/// waited for.
#[inline]
pub(crate) fn backoff(spins: &mut u32) {
    if cfg!(feature = "loom") || *spins == SPINS {
        yield_now();
    } else {
        *spins += 1;
        core::hint::spin_loop();
    }
}

/// loom's atomics, with the orders that loom 0.7 leaves out.
///
/// loom runs an access ahead of an earlier one only if it finds that the two depend on each
/// other, and it looks at one earlier access: for a load the last store, for anything else the
/// last access of any kind. A thread that loads an atomic and then stores to it, as every
/// compare-and-swap loop does, hides with its own load every load that another thread made
/// before it. loom then never runs the store ahead of that load, and a model in which the
/// thread that only reads comes first passes whatever the reader would have seen.
///
/// Each atomic here keeps a second loom atomic, a mark, for every thread. A thread that loads
/// the atomic first touches its mark, and a thread that stores first loads the marks of the
/// threads whose loads loom would not compare the store with, which loom does compare.
///
/// The marks cost little more than the interleavings that were missing. A thread touches its
/// mark with a load and a compare-and-swap that fails. The second counts as a store when
/// another thread loads the mark later, and the thread's own load hides the earlier loads of
/// the other threads from it, which is the flaw above put to use: loom does not run a load
/// ahead of the mark of an earlier store as well as ahead of the store, which it finds by
/// itself. Nothing is ever stored to a mark and every access is relaxed, so the marks give loom
/// no values to choose from and add no order between threads that the code under test did not
/// ask for.
#[cfg(feature = "loom")]
mod model {
    use core::sync::atomic::{AtomicUsize as Plain, Ordering::Relaxed};
    use loom::sync::atomic::{self as inner, Ordering};

    loom::lazy_static! {
        /// How many threads of this execution have used an atomic.
        static ref STARTED: Plain = Plain::new(0);
    }

    loom::thread_local! {
        /// The number of this thread among those that have used an atomic.
        static THREAD: usize = STARTED.fetch_add(1, Relaxed);
    }

    /// How many threads a model may have, the one that sets it up among them: as many as loom
    /// runs.
    const THREADS: usize = loom::MAX_THREADS;

    /// The marks of one atomic. They are kept behind a pointer because the allocator lays out
    /// memory by the size of its atomics.
    struct Marks(Box<State>);

    /// What [`Marks`] points to. Only the marks are loom's: loom runs one thread at a time and
    /// lets another run only inside an access to something of its own, so the rest is plain.
    struct State {
        /// The mark of each thread. loom wants an atomic to be made before the threads that use
        /// it start, so all of them are made with the atomic.
        marks: [inner::AtomicUsize; THREADS],
        /// Whether each thread has loaded the atomic.
        loaded: [Plain; THREADS],
        /// The thread of the last access, which loom compares with the next one by itself.
        last: Plain,
    }

    impl Marks {
        #[track_caller]
        fn new() -> Self {
            Self(Box::new(State {
                marks: core::array::from_fn(|_| inner::AtomicUsize::new(0)),
                loaded: [const { Plain::new(0) }; THREADS],
                last: Plain::new(usize::MAX),
            }))
        }

        /// Runs `load`, which loads the atomic, and has a later store by another thread
        /// compared with it.
        #[track_caller]
        fn load<T>(&self, load: impl FnOnce() -> T) -> T {
            let me = THREAD.with(|me| *me);
            let mark = &self.0.marks[me];
            mark.load(Ordering::Relaxed);
            let _ = mark.compare_exchange(1, 1, Ordering::Relaxed, Ordering::Relaxed);
            let value = load();
            // Nothing else runs between the load and these.
            self.0.loaded[me].store(1, Relaxed);
            self.0.last.store(me, Relaxed);
            value
        }

        /// Runs `store`, which does anything but load the atomic, after it has been compared
        /// with the last load of every other thread.
        #[track_caller]
        fn store<T>(&self, store: impl FnOnce() -> T) -> T {
            let me = THREAD.with(|me| *me);
            let last = self.0.last.load(Relaxed);
            for (thread, mark) in self.0.marks.iter().enumerate() {
                if thread != me && thread != last && self.0.loaded[thread].load(Relaxed) == 1 {
                    mark.load(Ordering::Relaxed);
                }
            }
            let value = store();
            self.0.last.store(me, Relaxed);
            value
        }
    }

    /// Declares an atomic with the methods that every kind has.
    macro_rules! atomic {
        ($(#[$doc:meta])* $name:ident $(<$param:ident>)?, $value:ty) => {
            $(#[$doc])*
            pub(crate) struct $name $(<$param>)? {
                value: inner::$name $(<$param>)?,
                marks: Marks,
            }

            impl $(<$param>)? core::fmt::Debug for $name $(<$param>)? {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    self.value.fmt(f)
                }
            }

            #[allow(
                dead_code,
                reason = "which methods are used depends on what the loom feature leaves out"
            )]
            impl $(<$param>)? $name $(<$param>)? {
                #[track_caller]
                pub(crate) fn new(value: $value) -> Self {
                    Self {
                        value: inner::$name::new(value),
                        marks: Marks::new(),
                    }
                }

                #[track_caller]
                pub(crate) fn load(&self, order: Ordering) -> $value {
                    self.marks.load(|| self.value.load(order))
                }

                #[track_caller]
                pub(crate) fn store(&self, value: $value, order: Ordering) {
                    self.marks.store(|| self.value.store(value, order));
                }

                #[track_caller]
                pub(crate) fn swap(&self, value: $value, order: Ordering) -> $value {
                    self.marks.store(|| self.value.swap(value, order))
                }

                #[track_caller]
                pub(crate) fn compare_exchange(
                    &self,
                    current: $value,
                    new: $value,
                    success: Ordering,
                    failure: Ordering,
                ) -> Result<$value, $value> {
                    self.marks
                        .store(|| self.value.compare_exchange(current, new, success, failure))
                }

                #[track_caller]
                pub(crate) fn compare_exchange_weak(
                    &self,
                    current: $value,
                    new: $value,
                    success: Ordering,
                    failure: Ordering,
                ) -> Result<$value, $value> {
                    self.marks.store(|| {
                        self.value
                            .compare_exchange_weak(current, new, success, failure)
                    })
                }
            }
        };
    }

    /// Adds the methods that read, change and write a value in one step.
    macro_rules! updates {
        ($name:ident, $value:ty, $($method:ident),+) => {
            #[allow(
                dead_code,
                reason = "which methods are used depends on what the loom feature leaves out"
            )]
            impl $name {
                $(
                    #[track_caller]
                    pub(crate) fn $method(&self, value: $value, order: Ordering) -> $value {
                        self.marks.store(|| self.value.$method(value, order))
                    }
                )+
            }
        };
    }

    atomic!(
        /// loom's `AtomicBool`.
        AtomicBool,
        bool
    );
    atomic!(
        /// loom's `AtomicPtr`.
        AtomicPtr<T>,
        *mut T
    );
    atomic!(
        /// loom's `AtomicU64`.
        AtomicU64,
        u64
    );
    atomic!(
        /// loom's `AtomicUsize`.
        AtomicUsize,
        usize
    );
    updates!(AtomicBool, bool, fetch_and, fetch_or);
    updates!(
        AtomicU64, u64, fetch_add, fetch_sub, fetch_and, fetch_or, fetch_max
    );
    updates!(
        AtomicUsize,
        usize,
        fetch_add,
        fetch_sub,
        fetch_and,
        fetch_or,
        fetch_max
    );
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use super::{AtomicUsize, Ordering};
    use core::sync::atomic::AtomicUsize as Plain;
    use loom::{sync::Arc, thread};

    /// Runs `model`, which returns a small number, in every interleaving, and returns the
    /// numbers it returned as the bits of one.
    fn outcomes(model: impl Fn() -> usize + Send + Sync + 'static) -> usize {
        let seen = std::sync::Arc::new(Plain::new(0));
        let record = seen.clone();
        loom::model(move || {
            record.fetch_or(1 << model(), Ordering::Relaxed);
        });
        seen.load(Ordering::Relaxed)
    }

    /// Loads the value and stores one more, as a compare-and-swap loop loads before it swaps.
    fn bump(value: &AtomicUsize) {
        let now = value.load(Ordering::Acquire);
        value.store(now + 1, Ordering::Release);
    }

    #[test]
    fn a_store_runs_ahead_of_the_load_that_another_thread_made_first() {
        // loom starts with the thread that was spawned first. With its own atomics it runs
        // this model nine times and the reader never sees the store.
        let seen = outcomes(|| {
            let value = Arc::new(AtomicUsize::new(0));
            let (reads, bumps) = (value.clone(), value);
            let reader = thread::spawn(move || reads.load(Ordering::Acquire));
            let bumper = thread::spawn(move || bump(&bumps));
            bumper.join().unwrap();
            reader.join().unwrap()
        });
        assert_eq!(seen, 0b11, "the reader saw 0 and 1");
    }

    #[test]
    fn a_store_runs_ahead_of_the_load_of_the_thread_that_started_it() {
        // With loom's own atomics this model runs once.
        let seen = outcomes(|| {
            let value = Arc::new(AtomicUsize::new(0));
            let bumps = value.clone();
            let bumper = thread::spawn(move || bump(&bumps));
            let read = value.load(Ordering::Acquire);
            bumper.join().unwrap();
            read
        });
        assert_eq!(seen, 0b11, "the reader saw 0 and 1");
    }

    #[test]
    fn the_marks_put_no_order_between_threads() {
        // Each thread stores to its own atomic and loads the other's. With relaxed accesses
        // both may load the old value, which marks that ordered the threads would hide.
        let seen = outcomes(|| {
            let both = Arc::new((AtomicUsize::new(0), AtomicUsize::new(0)));
            let (one, two) = (both.clone(), both);
            let first = thread::spawn(move || {
                one.0.store(1, Ordering::Relaxed);
                one.1.load(Ordering::Relaxed)
            });
            let second = thread::spawn(move || {
                two.1.store(1, Ordering::Relaxed);
                two.0.load(Ordering::Relaxed)
            });
            2 * first.join().unwrap() + second.join().unwrap()
        });
        assert_eq!(
            seen & 1,
            1,
            "both threads loaded the old value in no run: {seen:#b}"
        );
    }
}
