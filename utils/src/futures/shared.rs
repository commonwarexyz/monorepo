//! A cloneable future whose clones share one output (see [Shared]).

use crate::sync::Mutex;
use futures::task::{ArcWake, waker_ref};
use std::{
    future::Future,
    mem,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

/// Number of wakers collected without allocating when waking several clones at once.
const INLINE_WAKES: usize = 4;

/// A cloneable future that drives `F` through whichever clone is polled and resolves every clone
/// to a clone of its output.
///
/// Several tasks can wait on one future without a task of its own, and each completes even if the
/// clone that created the future is never polled again. Clones complete together, and a clone
/// polled after completion resolves immediately. Dropping the last clone drops the inner future,
/// or its output, after which no [WeakShared] handle can recover it.
///
/// Polling requires `F` to be [Unpin] (box it first otherwise) and its output to be [Clone].
/// The shared state is itself the inner future's waker, and a waker must be `'static`, [Send],
/// and [Sync], so `F` must also be [Send] and `'static`, and its output [Send] and [Sync].
///
/// # Liveness
///
/// Exactly one clone polls the inner future at a time. A clone polled meanwhile registers its
/// waker and returns [Poll::Pending] without waiting for that poll. A clone's waker stays
/// registered until the clone completes or is dropped, and waking the inner future wakes every
/// registered clone. If the inner future is woken while a clone polls it, or another clone finds
/// it busy meanwhile, the polling clone wakes every other clone again once it stops polling, so a
/// clone that went back to sleep after finding the inner future busy observes what that poll did
/// and polls the inner future if it was woken. Progress therefore never depends on any particular
/// clone being polled again. A clone may stop polling, because it is dropped or finished through
/// another path, without stranding the others. A clone polled when the inner future was not woken
/// since its last poll only registers, so the inner future is polled about once per wake however
/// many clones are woken.
///
/// # Panics
///
/// A panic while polling the inner future propagates to the polling clone and poisons the future.
/// Every waiting clone is woken, and polling any clone afterwards panics.
///
/// If a waker panics, the other waiters are still notified. The first panic propagates
/// unless the thread was already unwinding.
///
/// # Wakers
///
/// Caller-provided wakers are cloned, woken, and dropped outside the shared state lock, so a
/// waker callback can poll or drop another clone. Wakes for the same clone can coalesce until
/// it polls again. That poll registers for subsequent wakes even if the callback is still running.
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Shared<F: Future> {
    inner: Arc<Inner<F>>,
    /// This clone's slot in [State::slots], assigned when it first waits.
    key: Option<usize>,
}

/// A weak handle to a [Shared] that does not keep its future alive.
pub struct WeakShared<F: Future>(Weak<Inner<F>>);

/// The state every clone of a [Shared] refers to.
///
/// It is also the inner future's waker, so wakers the inner future hands out keep this allocation
/// alive, possibly after every clone is dropped. The clones therefore count themselves, and the
/// last one releases the future or its output (see [Stage::Released]).
struct Inner<F: Future> {
    /// Number of live [Shared] clones. Once zero, it never increases again.
    clones: AtomicUsize,
    /// A hint that a new clone will need a waker. Preparing it before locking saves
    /// a second lock acquisition. The state under the lock is authoritative.
    waiting: AtomicBool,
    state: Mutex<State<F>>,
}

struct State<F: Future> {
    stage: Stage<F>,
    /// Whether the inner future was woken since a clone last started polling it, or was never
    /// polled. While it is unset, the inner future cannot make progress, so clones only register.
    woken: bool,
    /// Whether a clone found the inner future busy since a clone last started polling it.
    contended: bool,
    /// Registrations indexed by [Shared::key]. Completion or poisoning takes the whole table.
    slots: Vec<WakerSlot>,
    /// Vacant indices available for reuse. A wake in progress reserves its index until it ends.
    free: Vec<usize>,
}

enum Stage<F: Future> {
    /// No clone is polling the inner future.
    Idle(F),
    /// A clone took the inner future out of the state to poll it without holding the lock.
    Polling,
    /// The inner future completed. Clones of the output are made outside the lock, since
    /// cloning it may wake the inner future, which locks the state.
    Ready(Arc<F::Output>),
    /// The inner future panicked.
    Poisoned,
    /// Every clone was dropped, and the last one dropped the future or its output.
    Released,
}

/// One clone's registration. A wake takes the waker out of the table so the callback
/// can run without the lock. If the clone polls again meanwhile, it gets a new slot.
enum WakerSlot {
    /// Registered and ready to be woken.
    Waiting(Waker),
    /// [Wakes] holds the waker and will restore it if the slot is still in this state.
    Waking,
    /// No clone uses this slot. It can be reused once it appears in [State::free].
    Vacant,
}

impl WakerSlot {
    fn will_wake(&self, waker: &Waker) -> bool {
        matches!(self, Self::Waiting(old) if old.will_wake(waker))
    }
}

/// Wakers borrowed for a notification, with the first few stored inline.
/// Dropping [Wakes] restores the registrations still in use.
struct Wakes<'a, F: Future> {
    inner: &'a Inner<F>,
    inline: [Option<(usize, Waker)>; INLINE_WAKES],
    spilled: Vec<(usize, Waker)>,
}

/// A waiter may get only one wake. Finish the whole notification before
/// propagating a callback panic, even if the caller will catch it.
fn notify_all<T>(items: impl IntoIterator<Item = T>, notify: impl Fn(T)) {
    let mut first = None;
    for item in items {
        let Err(panic) = catch_unwind(AssertUnwindSafe(|| notify(item))) else {
            continue;
        };

        // Poisoning already runs during unwinding. A second panic would abort.
        if first.is_none() && !std::thread::panicking() {
            first = Some(panic);
        } else if let Err(nested) = catch_unwind(AssertUnwindSafe(|| drop(panic))) {
            // A panicking destructor could keep producing new payloads.
            mem::forget(nested);
        }
    }

    if let Some(panic) = first {
        resume_unwind(panic);
    }
}

/// On completion or poisoning, consume every registration outside the lock.
fn wake_waiters(slots: Vec<WakerSlot>, except: Option<usize>) {
    notify_all(slots.into_iter().enumerate(), |(key, slot)| {
        if Some(key) != except
            && let WakerSlot::Waiting(waker) = slot
        {
            waker.wake();
        }
    });
}

impl<F: Future> Wakes<'_, F> {
    fn wake(self, extra: Option<&Waker>) {
        let waiters = self
            .inline
            .iter()
            .flatten()
            .chain(&self.spilled)
            .map(|(_, waker)| waker);
        notify_all(waiters.chain(extra), Waker::wake_by_ref);
    }
}

impl<F: Future> Drop for Wakes<'_, F> {
    fn drop(&mut self) {
        if self.inline[0].is_none() {
            return;
        }

        // Completion and poisoning permanently remove every slot.
        let mut state = self.inner.state.lock();
        if state.slots.is_empty() {
            return;
        }

        // Restore live registrations. Drop displaced wakers outside the lock.
        for (key, waker) in self.inline.iter_mut().flatten().chain(&mut self.spilled) {
            let slot = &mut state.slots[*key];
            if matches!(slot, WakerSlot::Waking) {
                *slot = WakerSlot::Waiting(mem::replace(waker, Waker::noop().clone()));
            } else {
                state.free.push(*key);
            }
        }
    }
}

impl<F: Future> State<F> {
    /// Register `waker` for the clone with `key`, assigning the clone a key if it has none.
    ///
    /// Returns the waker it replaces, if any, for the caller to drop after releasing the lock,
    /// since a waker's destructor may run arbitrary code, including dropping another clone.
    #[must_use]
    fn register(&mut self, key: &mut Option<usize>, waker: Waker) -> Option<Waker> {
        if let Some(index) = *key {
            let slot = &mut self.slots[index];
            if let WakerSlot::Waiting(old) = slot {
                return Some(mem::replace(old, waker));
            }

            // A notification owns the previous slot until it returns.
            *slot = WakerSlot::Vacant;
        }

        let slot = WakerSlot::Waiting(waker);
        *key = Some(if let Some(index) = self.free.pop() {
            self.slots[index] = slot;
            index
        } else {
            self.slots.push(slot);
            self.slots.len() - 1
        });
        None
    }

    /// Remove the registration of the clone with `key`, returning its waker for the caller to
    /// drop after releasing the lock (see [Self::register]).
    /// A wake in progress owns the slot until its callback returns.
    #[must_use]
    fn deregister(&mut self, key: usize) -> Option<Waker> {
        if let WakerSlot::Waiting(waker) = mem::replace(self.slots.get_mut(key)?, WakerSlot::Vacant)
        {
            self.free.push(key);
            Some(waker)
        } else {
            None
        }
    }

    /// Take the registered wakers without invoking their clone callbacks.
    fn wakes<'a>(&mut self, inner: &'a Inner<F>, except: Option<usize>) -> Wakes<'a, F> {
        let mut wakes = Wakes {
            inner,
            inline: Default::default(),
            spilled: Vec::new(),
        };

        let mut inline = wakes.inline.iter_mut();
        for (key, slot) in self.slots.iter_mut().enumerate() {
            if Some(key) == except || !matches!(slot, WakerSlot::Waiting(_)) {
                continue;
            }

            let WakerSlot::Waiting(waker) = mem::replace(slot, WakerSlot::Waking) else {
                unreachable!();
            };
            match inline.next() {
                Some(target) => *target = Some((key, waker)),
                None => wakes.spilled.push((key, waker)),
            }
        }
        wakes
    }

    /// Move to the terminal `stage`, returning the slots for the caller to wake after
    /// releasing the lock.
    fn finish(&mut self, stage: Stage<F>) -> Vec<WakerSlot> {
        self.stage = stage;
        mem::take(&mut self.slots)
    }
}

impl<F: Future> Shared<F> {
    /// Share `future` among the clones of the returned [Shared].
    pub fn new(future: F) -> Self {
        Self {
            inner: Arc::new(Inner {
                clones: AtomicUsize::new(1),
                waiting: AtomicBool::new(false),
                state: Mutex::new(State {
                    stage: Stage::Idle(future),
                    woken: true,
                    contended: false,
                    slots: Vec::new(),
                    free: Vec::new(),
                }),
            }),
            key: None,
        }
    }

    /// Create a [WeakShared] handle to this future.
    pub fn downgrade(&self) -> WeakShared<F> {
        WeakShared(Arc::downgrade(&self.inner))
    }

    /// Whether `self` and `other` are clones of the same future, whether or not it completed.
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl<F: Future> Clone for Shared<F> {
    fn clone(&self) -> Self {
        self.inner.clones.fetch_add(1, Ordering::Relaxed);
        Self {
            inner: self.inner.clone(),
            key: None,
        }
    }
}

impl<F: Future> Drop for Shared<F> {
    fn drop(&mut self) {
        // Finish this clone's bookkeeping before running any destructor, since a destructor may
        // panic: deregister its waker and, as the last clone, take the future or output out of
        // the state. Both are dropped afterwards, outside the lock (see [State::register]).
        let waker = self
            .key
            .and_then(|key| self.inner.state.lock().deregister(key));
        let released = (self.inner.clones.fetch_sub(1, Ordering::AcqRel) == 1)
            .then(|| mem::replace(&mut self.inner.state.lock().stage, Stage::Released));
        drop(waker);
        drop(released);
    }
}

impl<F> Future for Shared<F>
where
    F: Future + Send + Unpin + 'static,
    F::Output: Clone + Send + Sync,
{
    type Output = F::Output;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let this = self.get_mut();

        // A new observer of a pending future usually needs a registration.
        // Prepare it before locking to avoid acquiring the lock twice.
        let mut registration = (this.key.is_none() && this.inner.waiting.load(Ordering::Relaxed))
            .then(|| cx.waker().clone());

        let (mut future, replaced) = loop {
            let mut state = this.inner.state.lock();
            match &state.stage {
                Stage::Ready(output) => {
                    this.key = None;
                    let output = Arc::clone(output);
                    drop(state);
                    return Poll::Ready((*output).clone());
                }
                Stage::Poisoned => panic!("Shared future polled after its inner future panicked"),
                Stage::Released => unreachable!("a live clone keeps the future"),
                Stage::Idle(_) | Stage::Polling => {}
            }

            let drive = matches!(state.stage, Stage::Idle(_)) && state.woken;

            // Reuse a matching registration. A first poll that can drive the
            // inner future needs no registration unless it returns Pending.
            let needs_waker = this
                .key
                .map_or(!drive, |key| !state.slots[key].will_wake(cx.waker()));

            if needs_waker && registration.is_none() {
                // Cloning can poll or drop a sibling. Start over because the
                // callback may have completed the future or consumed a wake.
                drop(state);
                registration = Some(cx.waker().clone());
                continue;
            }

            let replaced = registration
                .take()
                .and_then(|waker| state.register(&mut this.key, waker));

            if !drive {
                state.contended |= matches!(state.stage, Stage::Polling);
                drop(state);
                drop(replaced);
                return Poll::Pending;
            }

            state.woken = false;
            state.contended = false;
            let Stage::Idle(future) = mem::replace(&mut state.stage, Stage::Polling) else {
                unreachable!("only an idle future can be polled");
            };
            break (future, replaced);
        };

        // Poll, and clone any output, without holding the lock, so wakes and other clones never
        // wait on the inner future. Unwinding out of either, or out of dropping the replaced
        // waker, poisons the future, which another clone could otherwise never find idle again.
        let poison = Poison(&this.inner);
        drop(replaced);
        let waker = waker_ref(&this.inner);
        let poll = Pin::new(&mut future)
            .poll(&mut Context::from_waker(&waker))
            .map(|output| {
                let shared = Arc::new(output);
                ((*shared).clone(), shared)
            });

        // The first observer may need a waker now. A callback that polls
        // another clone still finds the inner future busy.
        let first = (poll.is_pending() && this.key.is_none()).then(|| cx.waker().clone());
        mem::forget(poison);

        let mut state = this.inner.state.lock();
        match poll {
            Poll::Pending => {
                // An event during the first poll could only wake the other
                // observers. Forward it to this one after publishing the future.
                let wake_self = first.is_some() && state.woken;
                if let Some(waker) = first {
                    this.inner.waiting.store(true, Ordering::Relaxed);
                    let _ = state.register(&mut this.key, waker);
                }

                state.stage = Stage::Idle(future);
                if !state.woken && !state.contended {
                    return Poll::Pending;
                }

                // A sibling that found us busy may have gone back to sleep.
                let wakes = state.wakes(&this.inner, this.key);
                drop(state);
                wakes.wake(wake_self.then_some(cx.waker()));

                Poll::Pending
            }
            Poll::Ready((output, shared)) => {
                this.inner.waiting.store(false, Ordering::Relaxed);
                let slots = state.finish(Stage::Ready(shared));
                drop(state);

                // Do not notify the observer returning the result.
                wake_waiters(slots, this.key.take());
                Poll::Ready(output)
            }
        }
    }
}

impl<F: Future> WeakShared<F> {
    /// Recover a [Shared] clone, unless every [Shared] clone has been dropped.
    pub fn upgrade(&self) -> Option<Shared<F>> {
        let inner = self.0.upgrade()?;
        inner
            .clones
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |clones| {
                (clones != 0).then_some(clones + 1)
            })
            .ok()?;
        Some(Shared { inner, key: None })
    }
}

impl<F: Future> Clone for WeakShared<F> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<F> ArcWake for Inner<F>
where
    F: Future + Send,
    F::Output: Send + Sync,
{
    fn wake_by_ref(arc_self: &Arc<Self>) {
        let wakes = {
            let mut state = arc_self.state.lock();
            state.woken = true;
            state.wakes(arc_self, None)
        };
        wakes.wake(None);
    }
}

/// Poison the future if a clone unwinds while it owns the inner future.
struct Poison<'a, F: Future>(&'a Inner<F>);

impl<F: Future> Drop for Poison<'_, F> {
    fn drop(&mut self) {
        // Wake every waiting clone so it observes the panic instead of waiting forever.
        let slots = self.0.state.lock().finish(Stage::Poisoned);
        wake_waiters(slots, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::{
        FutureExt as _,
        executor::block_on,
        future::{self, BoxFuture},
        task,
    };
    use std::{
        panic::{self, AssertUnwindSafe},
        sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        thread,
        time::Duration,
    };

    /// A waker that counts its wakes.
    struct Counter(AtomicUsize);

    impl Counter {
        fn count(&self) -> usize {
            self.0.load(SeqCst)
        }
    }

    impl ArcWake for Counter {
        fn wake_by_ref(arc_self: &Arc<Self>) {
            arc_self.0.fetch_add(1, SeqCst);
        }
    }

    /// A waker and the counter of its wakes.
    fn counter() -> (Arc<Counter>, Waker) {
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        (counter.clone(), task::waker(counter))
    }

    fn poll<F>(shared: &mut Shared<F>, waker: &Waker) -> Poll<F::Output>
    where
        F: Future + Send + Unpin + 'static,
        F::Output: Clone + Send + Sync,
    {
        Pin::new(shared).poll(&mut Context::from_waker(waker))
    }

    /// Controls an inner future that the tests wake and complete by hand.
    #[derive(Default)]
    struct Control {
        /// The waker of the inner future's latest poll.
        waker: Mutex<Option<Waker>>,
        /// Runs once during the next poll of the inner future, after it decides its result.
        hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        /// Whether the inner future's next poll resolves.
        ready: AtomicBool,
        /// Polls of the inner future.
        polls: AtomicUsize,
    }

    impl Control {
        /// The inner future, which resolves to 7 once [Self::ready] is set.
        fn future(self: &Arc<Self>) -> BoxFuture<'static, u32> {
            let control = self.clone();
            future::poll_fn(move |cx| {
                control.polls.fetch_add(1, SeqCst);
                *control.waker.lock() = Some(cx.waker().clone());
                let ready = control.ready.load(SeqCst);
                let hook = control.hook.lock().take();
                if let Some(hook) = hook {
                    hook();
                }
                if ready { Poll::Ready(7) } else { Poll::Pending }
            })
            .boxed()
        }

        /// Wake the inner future, as the event it waits on would.
        fn wake(&self) {
            self.waker
                .lock()
                .as_ref()
                .expect("inner future never polled")
                .wake_by_ref();
        }
    }

    #[test]
    fn test_clones_share_output_and_poll_one_at_a_time() {
        const CLONES: usize = 8;
        const POLLS: usize = 1_000;

        // The inner future wakes itself until its last poll, so every clone keeps polling it from
        // its own thread.
        let polls = Arc::new(AtomicUsize::new(0));
        let shared = {
            let active = AtomicBool::new(false);
            let polls = polls.clone();
            Shared::new(future::poll_fn(move |cx| {
                assert!(
                    !active.swap(true, SeqCst),
                    "inner future polled concurrently"
                );
                thread::yield_now();
                let polled = polls.fetch_add(1, SeqCst) + 1;
                active.store(false, SeqCst);
                if polled == POLLS {
                    return Poll::Ready(Arc::new(polled));
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }))
        };
        let outputs: Vec<_> = (0..CLONES)
            .map(|_| {
                let shared = shared.clone();
                thread::spawn(move || block_on(shared))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        // Every clone resolved to a clone of the one output.
        for output in &outputs {
            assert!(Arc::ptr_eq(output, &outputs[0]));
        }
        assert_eq!(*outputs[0], POLLS);
        assert_eq!(polls.load(SeqCst), POLLS);
    }

    #[test]
    fn test_clone_after_completion_resolves() {
        let shared = Shared::new(future::ready(5u32));
        assert_eq!(block_on(shared.clone()), 5);
        let (wakes, waker) = counter();
        let mut late = shared.clone();
        assert_eq!(poll(&mut late, &waker), Poll::Ready(5));
        assert_eq!(poll(&mut late, &waker), Poll::Ready(5));
        let mut upgraded = shared.downgrade().upgrade().expect("strong clone alive");
        assert_eq!(poll(&mut upgraded, &waker), Poll::Ready(5));
        assert_eq!(wakes.count(), 0);

        // Completion does not change identity.
        assert!(late.ptr_eq(&shared));
        assert!(!late.ptr_eq(&Shared::new(future::ready(5))));
    }

    #[test]
    fn test_wake_during_poll_rewakes_clone_polled_meanwhile() {
        let control = Arc::new(Control::default());
        let a = Arc::new(Mutex::new(Shared::new(control.future())));
        let mut b = a.lock().clone();
        let (a_wakes, a_waker) = counter();
        let (b_wakes, b_waker) = counter();

        // A polls the inner future, which waits. An earlier event then wakes it, which wakes A.
        assert!(poll(&mut a.lock(), &a_waker).is_pending());
        control.wake();
        assert_eq!(a_wakes.count(), 1);

        // B polls the inner future before A does. After the inner future decides to wait, its
        // final event arrives and wakes it, and A, polled meanwhile, finds B polling and goes
        // back to sleep.
        let parked = Arc::new(AtomicUsize::new(0));
        *control.hook.lock() = Some(Box::new({
            let (control, a, a_waker, a_wakes, parked) = (
                control.clone(),
                a.clone(),
                a_waker.clone(),
                a_wakes.clone(),
                parked.clone(),
            );
            move || {
                control.ready.store(true, SeqCst);
                control.wake();
                assert!(poll(&mut a.lock(), &a_waker).is_pending());
                parked.store(a_wakes.count(), SeqCst);
            }
        }));
        assert!(poll(&mut b, &b_waker).is_pending());
        assert_eq!(control.polls.load(SeqCst), 2);

        // Finishing that poll wakes A again, but not B, whose own waker the final event already
        // woke. B can leave without polling again and A still completes the inner future.
        assert!(a_wakes.count() > parked.load(SeqCst));
        assert_eq!(b_wakes.count(), 1);
        drop(b);
        assert_eq!(poll(&mut a.lock(), &a_waker), Poll::Ready(7));
        assert_eq!(control.polls.load(SeqCst), 3);
    }

    #[test]
    fn test_clone_finding_future_busy_is_woken_after_poll() {
        let control = Arc::new(Control::default());
        let a = Arc::new(Mutex::new(Shared::new(control.future())));
        let mut b = a.lock().clone();
        let (a_wakes, a_waker) = counter();
        let (b_wakes, b_waker) = counter();

        // While B polls the inner future, which is not woken, A finds it busy and waits.
        *control.hook.lock() = Some(Box::new({
            let a = a.clone();
            move || assert!(poll(&mut a.lock(), &a_waker).is_pending())
        }));
        assert!(poll(&mut b, &b_waker).is_pending());

        // B's poll may have done what A waits for, so finishing it wakes A, but not B.
        assert_eq!((a_wakes.count(), b_wakes.count()), (1, 0));
    }

    #[test]
    fn test_dropped_woken_clone_leaves_others_woken() {
        let control = Arc::new(Control::default());
        let mut a = Shared::new(control.future());
        let mut b = a.clone();
        let (a_wakes, a_waker) = counter();
        let (b_wakes, b_waker) = counter();
        assert!(poll(&mut a, &a_waker).is_pending());
        assert!(poll(&mut b, &b_waker).is_pending());

        // The event the inner future waits on wakes both clones, and A is dropped before it is
        // polled again.
        control.ready.store(true, SeqCst);
        control.wake();
        assert_eq!((a_wakes.count(), b_wakes.count()), (1, 1));
        drop(a);

        // The dropped clone is no longer registered, and B completes the inner future.
        control.wake();
        assert_eq!((a_wakes.count(), b_wakes.count()), (1, 2));
        assert_eq!(poll(&mut b, &b_waker), Poll::Ready(7));
    }

    #[test]
    fn test_last_clone_drops_future_despite_retained_waker() {
        struct DropFlag(Arc<AtomicBool>);

        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, SeqCst);
            }
        }

        // The inner future hands its waker to a registration that outlives it, as an event source
        // would.
        let dropped = Arc::new(AtomicBool::new(false));
        let registration: Arc<Mutex<Option<Waker>>> = Arc::default();
        let mut shared = {
            let flag = DropFlag(dropped.clone());
            let registration = registration.clone();
            Shared::new(
                async move {
                    let _flag = flag;
                    future::poll_fn(|cx| {
                        *registration.lock() = Some(cx.waker().clone());
                        Poll::<u32>::Pending
                    })
                    .await
                }
                .boxed(),
            )
        };
        let (_, waker) = counter();
        assert!(poll(&mut shared, &waker).is_pending());
        let weak = shared.downgrade();
        let upgraded = weak.upgrade().expect("strong clone alive");
        assert!(upgraded.ptr_eq(&shared));

        // Only the last clone drops the future, after which upgrading fails and the retained waker
        // wakes nothing.
        drop(shared);
        assert!(!dropped.load(SeqCst));
        drop(upgraded);
        assert!(dropped.load(SeqCst));
        assert!(weak.clone().upgrade().is_none());
        registration.lock().take().unwrap().wake();
        assert!(weak.upgrade().is_none());
    }

    #[test]
    #[should_panic(expected = "Shared future polled after its inner future panicked")]
    fn test_panic_poisons_every_clone() {
        // The inner future wakes itself before waiting, so the next clone polled polls it again.
        let mut polled = false;
        let mut a = Shared::new(future::poll_fn(move |cx| -> Poll<u32> {
            assert!(!polled, "inner future failed");
            polled = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }));
        let mut b = a.clone();
        let (_, a_waker) = counter();
        let (b_wakes, b_waker) = counter();
        assert!(poll(&mut b, &b_waker).is_pending());
        let woken = b_wakes.count();

        // The panic reaches the polling clone and wakes the waiting one, which then panics too.
        let panicked = panic::catch_unwind(AssertUnwindSafe(|| poll(&mut a, &a_waker)));
        assert!(panicked.is_err());
        assert_eq!(b_wakes.count(), woken + 1);
        let _ = poll(&mut b, &b_waker);
    }

    /// A panicking waker must not strand later waiters, even during unwinding.
    #[rstest::rstest]
    #[case::complete(false)]
    #[case::poison(true)]
    fn test_panicking_waker_does_not_strand_other_clones(#[case] poison: bool) {
        struct PanicsOnWake;
        impl ArcWake for PanicsOnWake {
            fn wake_by_ref(_: &Arc<Self>) {
                panic!("observer failed");
            }
        }

        let control = Arc::new(Control::default());
        let mut driver = Shared::new(control.future());
        let mut first = driver.clone();
        let mut second = driver.clone();
        let (wakes, waker) = counter();
        assert!(poll(&mut first, &task::waker(Arc::new(PanicsOnWake))).is_pending());
        assert!(poll(&mut second, &waker).is_pending());

        // A wake borrows the registrations, so the next poll can notify both again.
        control.ready.store(true, SeqCst);
        assert!(panic::catch_unwind(AssertUnwindSafe(|| control.wake())).is_err());
        assert_eq!(wakes.count(), 1);

        // If the inner poll itself panics, its failure must survive the wake.
        if poison {
            *control.hook.lock() = Some(Box::new(|| panic!("inner future failed")));
        }
        let result = panic::catch_unwind(AssertUnwindSafe(|| poll(&mut driver, Waker::noop())));
        let panic = result.unwrap_err();
        assert_eq!(wakes.count(), 2);
        if poison {
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"inner future failed"));
        } else {
            assert_eq!(panic.downcast_ref::<&str>(), Some(&"observer failed"));
            assert_eq!(poll(&mut second, &waker), Poll::Ready(7));
        }
    }

    #[test]
    fn test_clones_poll_inner_future_once_per_wake() {
        const CLONES: usize = 8;

        let control = Arc::new(Control::default());
        let shared = Shared::new(control.future());
        let mut clones: Vec<_> = (0..CLONES).map(|_| shared.clone()).collect();
        drop(shared);
        let (wakes, waker) = counter();

        // Only the first clone polls the inner future, which is not woken afterwards.
        for clone in &mut clones {
            assert!(poll(clone, &waker).is_pending());
        }
        assert_eq!(control.polls.load(SeqCst), 1);

        // A wake reaches every clone, and only the first clone polled afterwards polls the inner
        // future.
        control.wake();
        assert_eq!(wakes.count(), CLONES);
        for clone in &mut clones {
            assert!(poll(clone, &waker).is_pending());
        }
        assert_eq!(control.polls.load(SeqCst), 2);

        // Every clone resolves after the final wake, which the first clone polls through.
        control.ready.store(true, SeqCst);
        control.wake();
        for clone in &mut clones {
            assert_eq!(poll(clone, &waker), Poll::Ready(7));
        }
        assert_eq!(control.polls.load(SeqCst), 3);
    }

    /// A notification can poll its own observer again before the callback
    /// returns. The old notification must leave the new registration intact.
    #[test]
    fn test_reregister_during_wake() {
        struct Repoll {
            observer: Mutex<Shared<BoxFuture<'static, u32>>>,
            next: Waker,
        }

        impl ArcWake for Repoll {
            fn wake_by_ref(this: &Arc<Self>) {
                assert!(poll(&mut this.observer.lock(), &this.next).is_pending());
            }
        }

        completes(|| {
            // The first callback synchronously switches to a different waker.
            let control = Arc::new(Control::default());
            let (count, next) = counter();
            let task = Arc::new(Repoll {
                observer: Mutex::new(Shared::new(control.future())),
                next,
            });
            let first = task::waker(task.clone());
            assert!(poll(&mut task.observer.lock(), &first).is_pending());

            // Take the inner waker out of the control lock before reentering.
            let wake = control.waker.lock().take().unwrap();
            wake.wake_by_ref();
            assert_eq!(count.count(), 0);

            // Only the new registration receives subsequent notifications.
            control.ready.store(true, SeqCst);
            wake.wake_by_ref();
            assert_eq!(count.count(), 1);
            assert_eq!(poll(&mut task.observer.lock(), &task.next), Poll::Ready(7));
        });
    }

    /// Dropping a sibling during notification must recycle its slot exactly
    /// once. A double release would give two later observers the same slot.
    #[test]
    fn test_drop_sibling_during_wake_recycles_slot_once() {
        struct DropSibling(Mutex<Option<Shared<BoxFuture<'static, u32>>>>);

        impl ArcWake for DropSibling {
            fn wake_by_ref(this: &Arc<Self>) {
                let sibling = this.0.lock().take();
                drop(sibling);
            }
        }

        completes(|| {
            // The notifier owns both slots when the first callback drops the second clone.
            let control = Arc::new(Control::default());
            let mut first = Shared::new(control.future());
            let mut sibling = first.clone();
            let task = Arc::new(DropSibling(Mutex::new(None)));
            assert!(poll(&mut first, &task::waker(task.clone())).is_pending());
            assert!(poll(&mut sibling, Waker::noop()).is_pending());
            *task.0.lock() = Some(sibling);
            control.wake();

            // Reuse the vacated slot and register one more observer. Each needs its own wake.
            let (left, left_waker) = counter();
            let (right, right_waker) = counter();
            let mut a = first.clone();
            let mut b = first.clone();
            assert!(poll(&mut a, &left_waker).is_pending());
            assert!(poll(&mut b, &right_waker).is_pending());

            control.wake();
            assert_eq!((left.count(), right.count()), (1, 1));
        });
    }

    /// A waker whose destructor panics.
    struct PanicsOnDrop;

    impl ArcWake for PanicsOnDrop {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    impl Drop for PanicsOnDrop {
        fn drop(&mut self) {
            panic!("waker destructor failed");
        }
    }

    #[test]
    #[should_panic(expected = "Shared future polled after its inner future panicked")]
    fn test_panicking_replaced_waker_poisons_every_clone() {
        // The inner future wakes itself before waiting, so A polls it again below.
        let mut a = Shared::new(future::poll_fn(|cx| -> Poll<u32> {
            cx.waker().wake_by_ref();
            Poll::Pending
        }));
        let mut b = a.clone();
        let (_, plain) = counter();
        assert!(poll(&mut a, &task::waker(Arc::new(PanicsOnDrop))).is_pending());
        assert!(poll(&mut b, &plain).is_pending());

        // Re-registering A drops its replaced waker, whose destructor panics while A holds the
        // inner future. B observes the panic instead of finding the future busy forever.
        let panicked = panic::catch_unwind(AssertUnwindSafe(|| poll(&mut a, &plain)));
        assert!(panicked.is_err());
        let _ = poll(&mut b, &plain);
    }

    /// Runs `f` on its own thread and fails instead of waiting forever if it does not return, since
    /// a regression that re-enters the state lock would otherwise deadlock the test.
    fn completes(f: impl FnOnce() + Send + 'static) {
        let (done, finished) = std::sync::mpsc::channel();
        thread::spawn(move || {
            f();
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("call re-entered the shared state and deadlocked");
    }

    /// An output whose clones wake the inner future that produced it.
    struct WakingOutput(Arc<Mutex<Option<Waker>>>);

    impl Clone for WakingOutput {
        fn clone(&self) -> Self {
            if let Some(waker) = self.0.lock().as_ref() {
                waker.wake_by_ref();
            }
            Self(self.0.clone())
        }
    }

    #[test]
    fn test_output_clone_may_wake_inner_future() {
        completes(|| {
            let registered = Arc::new(Mutex::new(None));
            let mut a = Shared::new(future::poll_fn(move |cx| {
                *registered.lock() = Some(cx.waker().clone());
                Poll::Ready(WakingOutput(registered.clone()))
            }));
            let mut b = a.clone();
            let (_, waker) = counter();

            // Both the completing clone and a clone polled afterwards clone the output, which
            // wakes the inner future's retained waker.
            assert!(poll(&mut a, &waker).is_ready());
            assert!(poll(&mut b, &waker).is_ready());
        });
    }

    /// A waker that drops a registered clone of a [Shared] when it is dropped.
    struct DropsClone(Mutex<Option<Shared<BoxFuture<'static, ()>>>>);

    impl ArcWake for DropsClone {
        fn wake_by_ref(_: &Arc<Self>) {}
    }

    impl Drop for DropsClone {
        fn drop(&mut self) {
            drop(self.0.lock().take());
        }
    }

    /// A registered waker whose destructor drops `sibling`, a registered clone of the future.
    fn dropping_waker(sibling: Shared<BoxFuture<'static, ()>>) -> Waker {
        task::waker(Arc::new(DropsClone(Mutex::new(Some(sibling)))))
    }

    #[rstest::rstest]
    #[case::replaced(true)]
    #[case::dropped(false)]
    fn test_destroyed_waker_may_drop_a_registered_clone(#[case] replaced: bool) {
        completes(move || {
            let mut a = Shared::new(future::pending::<()>().boxed());
            let mut b = a.clone();
            let (_, plain) = counter();
            assert!(poll(&mut b, &plain).is_pending());
            let waker = dropping_waker(b);
            assert!(poll(&mut a, &waker).is_pending());
            drop(waker);

            // Re-registering A with another waker, or dropping A, destroys its registered waker,
            // which drops the other clone and removes its registration.
            if replaced {
                assert!(poll(&mut a, &plain).is_pending());
            } else {
                drop(a);
            }
        });
    }

    #[test]
    fn test_last_drop_with_panicking_waker_releases_future() {
        struct DropFlag(Arc<AtomicBool>);

        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, SeqCst);
            }
        }

        // The inner future hands its waker to a registration that outlives every clone, as an
        // event source would, so only the last clone's drop can release the future.
        let dropped = Arc::new(AtomicBool::new(false));
        let registration: Arc<Mutex<Option<Waker>>> = Arc::default();
        let mut shared = {
            let flag = DropFlag(dropped.clone());
            let registration = registration.clone();
            Shared::new(
                async move {
                    let _flag = flag;
                    future::poll_fn(|cx| {
                        *registration.lock() = Some(cx.waker().clone());
                        Poll::<u32>::Pending
                    })
                    .await
                }
                .boxed(),
            )
        };
        let weak = shared.downgrade();
        let waker = task::waker(Arc::new(PanicsOnDrop));
        assert!(poll(&mut shared, &waker).is_pending());
        drop(waker);

        // The registered waker's destructor panics while the last clone drops. The clone still
        // releases the future, so the weak handle cannot recover it, although the retained waker
        // keeps the shared allocation alive.
        let unwound = panic::catch_unwind(AssertUnwindSafe(|| drop(shared)));
        assert!(unwound.is_err());
        assert!(dropped.load(SeqCst));
        assert!(weak.upgrade().is_none());
        assert!(registration.lock().is_some());
    }
}
