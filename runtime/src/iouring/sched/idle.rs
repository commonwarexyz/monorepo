//! The pool's idle state: idle publications, search counts, and which worker
//! to wake for pool work.
//!
//! [`Idle`] holds that state for a [`Pool`](super::pool::Pool). Each pool
//! worker searches and parks through its [`Searcher`].
//! [`Searcher::prepare_park`] returns a [`Park`] that says what the worker does
//! after its last look.
//!
//! # Idle state and parker
//!
//! [`Idle`] decides whether to wake a pool worker, and which one, on a kick
//! through [`Idle::kick`] and on a push into the global queue through
//! [`Idle::notify_global`] or [`Idle::notify_global_n`]. A kick claims the
//! lowest published worker, and a push the one its [`Choose`] picks: the
//! lowest ([`Lowest`]), or in a pool with a worker map, one near the pusher
//! ([`Near`]). A successful claim clears that worker's idle bit and transfers
//! a reserved search count, then unparks the worker through the [`Unparker`]
//! of its word that [`Idle`] holds.
//!
//! The unpark advances the sequence of the worker's futex word, which its next
//! wait compares against, and wakes an armed worker unless another
//! notification already did. Mailbox messages and driver permit grants unpark
//! the same word without going through [`Idle`].
//!
//! A pool worker publishes its idle bit, returns any held search count, and
//! fences before its last look for work. If it proceeds to wait, the
//! publication stays live until withdrawal, even if a claim clears the bit.
//!
//! With unfinished I/O requests, [`Driver::park`] arms the worker's word
//! before waiting on it in the io_uring ring. Otherwise, [`Parker::wait`] arms
//! it after any unsuccessful spin and waits with a thread futex wait. Both
//! paths block only while the armed word still carries the sequence that the
//! worker's [`Parker`] observed before its last look, so an early unpark can
//! prevent blocking. After spinning or waiting, even if it did not block, the
//! worker ends its publication through [`Searcher::finish_park`] before user
//! code and keeps the count a claim brought.
//!
//! [`Driver::park`]: crate::iouring::engine::driver::Driver::park
//! [`Parker`]: crate::iouring::engine::park::Parker
//! [`Parker::wait`]: crate::iouring::engine::park::Parker::wait
//! [`Unparker`]: crate::iouring::engine::park::Unparker
//!
//! # Waking a parked worker
//!
//! [`Idle`] holds the idle set and the search count on one cache line for pool
//! wake selection. The idle set is one `u64` with a bit per worker, so a pool
//! has at most [`MAX_WORKERS`] workers. A worker's bit is set while it is
//! published as parked or about to park and no wake has claimed it. Claiming a
//! worker clears its bit, so each publication is claimed at most once.
//!
//! The search count is the number of workers and wakes responsible for finding
//! work or handing the search on. A worker keeps its count across a search
//! until it parks or leaves searching. A wake reserves a count before claiming
//! a bit. A successful claim transfers the count to the claimed worker, and a
//! wake whose claim fails returns it. So a count can belong to a wake still
//! attempting its claim, as well as to a worker. The idle-bit exchange
//! transfers the count, not the notification. A late notification from an
//! earlier claim cannot transfer another count.
//!
//! A push into the global queue fences and claims a published worker, even
//! while another worker searches, so a burst of spawns wakes a worker per push
//! while idle bits remain. When every worker's home lies within one cache
//! domain and the homes span at least two, the claim takes the lowest
//! published worker in the pusher's domain ([`Near`]) if there is one, unless
//! that worker's word shows an armed blocking wait while the lowest published
//! worker's does not, since a worker still spinning is reached without a futex
//! wake. The waiter bits are a hint that can be stale as soon as they are read.
//! Without a worker in the pusher's domain, the claim takes the lowest
//! published worker. A failed exchange recomputes both from the current set.
//! The preference holds only while every worker's last sampled CPU, read after
//! each blocking wait, lies in its home's domain
//! ([`super::pool::Pool::map`]). A pair of spawns claims up to two workers
//! behind one fence ([`Idle::notify_global_n`]). A kick is a push into a
//! worker's own run queue that leaves it holding [`KICK`] or more runnables. A
//! kick tries to wake a worker only while the search count is zero, and claims
//! the lowest published worker whatever the homes, as does a searcher that
//! hands on its last count. A lone runnable kicks no one, though a worker that
//! searches, or looks before it parks, can steal it if a spawn queued it (see
//! [`super::pool`]). A look treats any other lone runnable as no work, so it
//! takes no count for it, and the worker parks as if nothing were queued.
//!
//! The holder of a count finds the backlog or hands the duty on when it returns
//! the count, and further kicks are suppressed while that count is held. A wake
//! that finds no bit to claim returns the count it took. If that was the last
//! count, the wake fences and looks at the idle set again, since a kick the
//! count suppressed meanwhile may need a worker that published since.
//!
//! A worker returns its count before it runs user code: before every poll, the
//! root's included, before every nonempty batch of callbacks, and whenever it
//! goes round its loop again without parking. The last count returned this way
//! hands the duty on. It fences and wakes a parked worker, as a kick does.
//!
//! A parking worker publishes its idle bit, returns its count without handing
//! it on, fences, and looks once more. A global runnable sends it back to work.
//! That look stops before the run queues, so a worker that returned the last
//! count withdraws and then hands the duty on as a last return does, unless a
//! claim brought it a count. That count stays held until the worker returns it
//! before user code.
//!
//! A held count makes the parking worker wait without reading the other run
//! queues, since that count's last return will find a backlog or wake a parked
//! worker, this one included. Otherwise a stealable backlog in another run
//! queue sends it to search. A thief whose claim holds room in the parking
//! worker's run queue holds a count, so that wait covers it as well. Every exit
//! of the drive loop, unwinding included, withdraws a live publication and
//! returns a held count before the worker destroys its root.
//!
//! ```text
//! push or kick                           parking worker i
//!   publish work (or hand on a search)     set bit i, return a held count
//!   fence(SeqCst)                          fence(SeqCst)
//!   kick: a count is held, return          global nonempty: withdraw
//!   no idle bit: return                      last count returned, unclaimed: kick
//!   reserve a count                          run
//!     kick: only if still zero             a count held: wait
//!   claim a bit from the current set       stealable backlog: take the count
//!     push with a map: lowest near bit,      if zero, withdraw
//!       or lowest bit if that one spins        claimed: run, otherwise search
//!       while the near one waits, or       otherwise: wait
//!       lowest bit with none near          wait: spin, or arm and attempt a wait,
//!     kick or no map: lowest bit             then withdraw, keeping a claim's count
//!     success: unpark its worker
//!     failure: return the reserved count
//!       last return: fence and retry
//! ```
//!
//! Each side fences between its store and its loads, so one of them sees the
//! other's store. A kick that sees a count is covered by the fence after the
//! last return of a count. That fence, and the look or wake after it, follow
//! the kick. A push that sees no idle bit missed only workers that fence after
//! it and workers that were claimed or withdrew and run again. A worker that
//! fences after the push sees it in its last look. A push into the global queue
//! is therefore never left queued with every worker asleep, and a backlog of
//! [`KICK`] or more that persists is taken or offered to a parked worker. A
//! lone runnable wakes no one, so one behind its owner's long poll waits for
//! its owner unless a spawn queued it and some worker's search or look finds
//! it. A worker that waits because a count is held, without reading the run
//! queues, relies on that count's last return, which looks or kicks as above.
//!
//! A take queues its share without a kick. A look that reads the length the
//! take left, or a later one, sees the share. A worker that parked on a zero
//! from before the push that filled the queue was seen by that push, and that
//! push wakes a worker for it.
//!
//! A notification that arrives before the worker arms its wait moves the
//! sequence the wait compares against, so the wait returns at once. A claimed
//! worker withdraws its bit as soon as its wait returns, before it runs any
//! callback, and a withdrawal reports a claim only when it ends a live
//! publication.
//!
//! The fences carry most of the argument. When two sides each store, pass a
//! sequentially consistent fence, and then load what the other side stores, the
//! loads cannot both read values older than those stores in modification order.
//! Either load can see an update later than the other side's store, such as a
//! claim or withdrawal clearing the idle bit. Most accesses to the idle state
//! are relaxed. A read-modify-write reads its immediate predecessor in
//! modification order, and a fence pair covers a stale load.
//!
//! Two handshakes need more. The claim's exchange releases the reserved count
//! to the claimed worker, and the worker's withdrawal acquires it, so the
//! worker returns that count after the reservation. A worker leaving a
//! successful search releases its count to publish the victim's claim release
//! and its own run queue's tail, since no fence separates those updates from
//! the return. Every count modification is a read-modify-write, so each one
//! extends the release sequences of earlier returns. The last return reads
//! those sequences, so its following fence acquires the queue updates. Its
//! look, and a worker it claims, cannot then observe queue states older than
//! those updates.
//!
//! [`KICK`]: super::pool::KICK
//!
//! # Search cap
//!
//! A worker with nothing to run searches the other run queues before it parks,
//! as [`super::pool`] describes. A worker holding no search count starts a
//! search only while the count is less than half the worker count. Otherwise it
//! parks, since a count holder finds work or hands the duty on. The check is
//! soft. Workers that check at once can all pass it, and wakes reserve counts
//! without this cap, so the search count can exceed half the worker count.

use super::queues::{Queues, Ready};
use crate::iouring::{engine::park::Unparker, placement::WorkerMap};
use std::{mem, thread};

cfg_if::cfg_if! {
    if #[cfg(feature = "loom")] {
        use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
    } else {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};
    }
}

/// Maximum number of workers in one pool, since the idle set gives each worker
/// one bit of a `u64`.
pub const MAX_WORKERS: usize = 64;

/// The idle set and search count of a pool, kept on one cache line, with the
/// slice of the unparkers of the workers it wakes. Each unparker is a handle to
/// the same word as the unparker in that worker's mailbox.
pub struct Idle {
    /// Bit `i` is set while worker `i` is published as parked or about to
    /// park and no wake has claimed it. A wake clears the bit to claim the
    /// worker before waking it, and the worker clears it when it runs again.
    set: AtomicU64,
    /// Search counts held by workers or reserved by wakes attempting a claim.
    /// A successful claim transfers its reservation to the worker. A kick
    /// wakes nobody while any count is held.
    searching: AtomicUsize,
    /// The unparker of each pool worker's word, indexed by worker, through
    /// which a claim wakes the worker. All exist before any worker starts, so a
    /// push can wake any worker from the first spawn on.
    unparkers: Box<[Unparker]>,
}

// In native 64-bit x86_64 and aarch64 builds, the set, the count and the boxed
// slice handle fit in the 128-byte slot the pool pads them to.
#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_pointer_width = "64",
    not(feature = "loom")
))]
const _: () = assert!(mem::size_of::<Idle>() <= 128);

impl Idle {
    /// The idle state of a pool with no worker published and no count held,
    /// waking its workers through `unparkers`, in worker order.
    // Loom's atomics have no const constructor.
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(unparkers: Box<[Unparker]>) -> Self {
        Self {
            set: AtomicU64::new(0),
            searching: AtomicUsize::new(0),
            unparkers,
        }
    }

    /// Number of workers in the pool.
    fn workers(&self) -> usize {
        self.unparkers.len()
    }

    /// Wake a parked worker for a run queue's backlog, unless a worker holding
    /// or reserving a search count will find it or hand the duty on. The caller
    /// has published work or returned the last search count.
    pub fn kick(&self) {
        // Pairs with the fence in `Searcher::prepare_park`. Either the loads in
        // `Self::kick_fenced` see the worker's bit, or its last look sees what
        // the caller published before this fence: the run queue's new tail or
        // the return of the last search count.
        fence(Ordering::SeqCst);
        self.kick_fenced(&self.unparkers);
    }

    /// The wake of [`Self::kick`] after its fence, through `targets`, the
    /// workers' unparkers in worker order. The caller has fenced after
    /// publishing work or returning the last search count.
    fn kick_fenced(&self, targets: &[Unparker]) {
        loop {
            // A worker holding a count either finds the backlog or hands the
            // duty on when it returns the last count. The caller's fence
            // orders these loads after the work it published. A stale count
            // is covered by the fence after that count's last return, and a
            // stale idle set by the fence of the worker that published since,
            // so the loads themselves are relaxed.
            if self.searching.load(Ordering::Relaxed) != 0 {
                return;
            }

            // With no worker published idle, there is nobody to wake.
            let idle = self.set.load(Ordering::Relaxed);
            if idle == 0 {
                return;
            }

            // Reserve the count the claimed worker inherits. If the exchange
            // fails, another worker began searching or another wake is
            // claiming, and that holder has the duty. The reservation reaches
            // the claimed worker through the claim's release, and a failure
            // delegates as the load above does, so both orderings are relaxed.
            if self
                .searching
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                return;
            }

            // A claimed worker wakes holding the reserved count, so the search
            // for the backlog becomes its duty.
            if self.claim(idle, targets, &mut Lowest) {
                return;
            }

            // Every bit was claimed or withdrawn first. Return the count, and
            // look again only if it was the last one.
            if !self.undo_claim() {
                return;
            }
        }
    }

    /// Wake a parked worker for a push into the global queue, even while
    /// another worker searches. Each push can wake one while idle bits remain.
    /// `choose` picks the worker among the published ones, and the claimed
    /// worker inherits a count, as with [`Self::kick`]. The caller has
    /// published the push.
    pub fn notify_global(&self, choose: impl Choose) {
        self.notify_global_n(1, choose);
    }

    /// Wake up to `count` parked workers for a push into the global queue,
    /// as [`Self::notify_global`] wakes one, behind a single fence. Stops at
    /// the first attempt that finds no idle bit to claim. Each claimed worker
    /// inherits a count. The caller has published the push.
    pub fn notify_global_n(&self, count: usize, mut choose: impl Choose) {
        // Pairs with the fence in `Searcher::prepare_park`, which a worker puts
        // between publishing its bit and its last look. Either the loads in
        // `Self::notify_global_fenced` see the bit, or that look sees the
        // length the push stored. The pair alone forbids both sides missing the
        // other's store, so the loads that follow need no ordering of their
        // own.
        fence(Ordering::SeqCst);
        for _ in 0..count {
            if !self.notify_global_fenced(&self.unparkers, &mut choose) {
                break;
            }
        }
    }

    /// One wake of [`Self::notify_global_n`] after its fence, through
    /// `targets`, the workers' unparkers in worker order, claiming the worker
    /// `choose` picks. The caller has published the push and fenced. Returns
    /// whether it claimed a worker.
    fn notify_global_fenced(&self, targets: &[Unparker], choose: &mut impl Choose) -> bool {
        loop {
            // The caller's fence orders this load, and the reservation reaches
            // the claimed worker through the claim's release, so both are
            // relaxed, as in `kick_fenced`.
            let idle = self.set.load(Ordering::Relaxed);
            if idle == 0 {
                return false;
            }

            // Reserve a count for the worker to wake. Unlike a kick, a push
            // into the global queue reserves one even while other workers
            // search, so a burst of pushes wakes a worker per push rather than
            // one at a time.
            self.searching.fetch_add(1, Ordering::Relaxed);

            // A claimed worker wakes holding the reserved count.
            if self.claim(idle, targets, choose) {
                return true;
            }

            // No bit was left to claim. Return the count, as `kick_fenced`
            // does.
            if !self.undo_claim() {
                return false;
            }
        }
    }

    /// Return the count a wake reserved when it found no bit to claim. Returns
    /// whether the wake must look at the idle set again. The count may have
    /// suppressed a kick, and that kick relies on the count's last return, so
    /// the last return fences and the wake looks for a worker that published
    /// since.
    fn undo_claim(&self) -> bool {
        #[cfg(test)]
        tests::at_wake_point(tests::WakePoint::AfterFailedClaim);

        // Only the last count's return can leave a kick unanswered, so any
        // other return is done.
        if self.searching.fetch_sub(1, Ordering::Relaxed) != 1 {
            return false;
        }

        // Pairs with the fence in `Searcher::prepare_park`, as a kick's does. A
        // kick that saw this count returned without looking, so either the
        // loads after this fence see a bit published since, or that worker's
        // last look saw the kicked backlog.
        //
        // The return above is relaxed because this fence, not the return,
        // orders the loads that follow. No queue updates follow the caller's
        // fence. Its release half already publishes earlier updates through the
        // reservation RMW, and later count RMWs extend that release sequence
        // for the last return's fence to acquire.
        fence(Ordering::SeqCst);
        true
    }

    /// Claim the worker `choose` picks in the idle set, starting from `idle`,
    /// and wake it through its unparker in `targets`, which are in worker
    /// order. The caller has reserved one search count. Success transfers it to
    /// the claimed worker, while failure leaves the caller obliged to return it
    /// through [`Self::undo_claim`].
    fn claim(&self, mut idle: u64, targets: &[Unparker], choose: &mut impl Choose) -> bool {
        #[cfg(test)]
        tests::at_wake_point(tests::WakePoint::BeforeClaim);

        // Clearing a worker's idle bit claims it, so a wake that loses the
        // exchange to another retries with the bits that remain, and each
        // publication is claimed at most once. The exchange can also fail
        // spuriously or because a worker published or withdrew its bit, and the
        // retry uses the current set.
        //
        // The exchange releases the reserved count to the claimed worker, and
        // the worker's withdrawal acquires it. The worker's later return of
        // that count therefore follows the reservation in the count's
        // modification order, even when its wait returns before this wake
        // unparks it. A failed exchange only yields the set to retry with, so
        // it is relaxed.
        while idle != 0 {
            // The choice is among the bits in `idle`, which the exchange
            // arbitrates, so a retry chooses again from the current set.
            let index = choose.choose(idle, targets);
            debug_assert!(index < u64::BITS && idle & (1 << index) != 0);
            match self.set.compare_exchange_weak(
                idle,
                idle & !(1 << index),
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    #[cfg(test)]
                    tests::at_wake_point(tests::WakePoint::AfterClaim);

                    // An unpark before the worker blocks moves the sequence
                    // its wait compares against, so the claimed worker wakes
                    // either way.
                    targets[index as usize].unpark();
                    return true;
                }
                Err(actual) => idle = actual,
            }
        }

        // Every bit went to another wake or was withdrawn.
        false
    }
}

/// How a claim picks a worker among the published ones.
pub trait Choose {
    /// The worker to claim from the nonempty idle set `idle`, given the
    /// workers' unparkers in worker order. It must return a worker whose bit
    /// is set in `idle`. A claim whose exchange fails asks again with the
    /// current set.
    fn choose(&mut self, idle: u64, targets: &[Unparker]) -> u32;
}

/// Picks the lowest published worker, as kicks and pools without a worker
/// map do.
#[derive(Clone, Copy, Debug)]
pub struct Lowest;

impl Choose for Lowest {
    #[inline(always)]
    fn choose(&mut self, idle: u64, _targets: &[Unparker]) -> u32 {
        idle.trailing_zeros()
    }
}

/// Which workers a wake prefers to claim.
#[derive(Clone, Copy, Debug)]
pub enum Near<'a> {
    /// Prefer these workers, or none when zero: a pool worker's peers, or a
    /// lookup already made.
    Mask(u64),
    /// A thread outside the pool, whose CPU decides through the map, looked up
    /// at most once per push and only when the idle set holds workers of two
    /// or more domains.
    Cpu(&'a WorkerMap),
}

impl<'a> Near<'a> {
    /// The preference of a push by pool worker `from`, its peers in `map`, or
    /// for `None`, by a thread outside the pool, whose CPU decides.
    #[inline]
    pub fn of(map: &'a WorkerMap, from: Option<u32>) -> Self {
        from.map_or(Self::Cpu(map), |index| Self::Mask(map.peers(index)))
    }

    /// The preferred workers for a claim from the idle set `idle`.
    #[inline]
    pub fn resolve(&mut self, idle: u64) -> u64 {
        match *self {
            Self::Mask(near) => near,
            Self::Cpu(map) => {
                // One idle worker, or idle workers all homed together, leave
                // nothing to choose, so no lookup.
                if idle & idle.wrapping_sub(1) == 0 || idle & !map.peers(idle.trailing_zeros()) == 0
                {
                    return 0;
                }
                let near = map.current();
                *self = Self::Mask(near);
                near
            }
        }
    }
}

impl Choose for Near<'_> {
    /// The lowest published worker the preference names, unless that
    /// worker's word shows an armed blocking wait while the lowest published
    /// worker's does not, and then that one, since a worker still spinning is
    /// reached without a futex wake. Without a preferred worker in `idle`, the
    /// lowest published worker. The waiter bits are a hint that can be stale
    /// as soon as they are read, and up to two of them are read, only when the
    /// two workers differ.
    #[inline(always)]
    fn choose(&mut self, idle: u64, targets: &[Unparker]) -> u32 {
        let lowest = idle.trailing_zeros();
        let preferred = idle & self.resolve(idle);
        if preferred == 0 {
            return lowest;
        }
        let near = preferred.trailing_zeros();
        if near != lowest
            && targets[near as usize].is_waiting()
            && !targets[lowest as usize].is_waiting()
        {
            lowest
        } else {
            near
        }
    }
}

impl Drop for Idle {
    fn drop(&mut self) {
        // Check the idle state after all workers and wakes have released the
        // pool, without replacing an in-flight panic with an assertion failure.
        if thread::panicking() {
            return;
        }
        assert_eq!(
            self.searching.load(Ordering::Relaxed),
            0,
            "every search count must be returned before the idle state drops"
        );
        assert_eq!(
            self.set.load(Ordering::Relaxed),
            0,
            "every idle bit must be withdrawn before the idle state drops"
        );
    }
}

/// What a pool worker does after publishing itself idle and looking once
/// more, from [`Searcher::prepare_park`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Park {
    /// No stealable work was observed, or an existing count covers it,
    /// including a thief holding the slots this worker needs. Wait for a wake.
    Wait,
    /// The global queue's mirror was nonzero, or a push into it claimed this
    /// worker after it took a count to search, so run again and try to take
    /// work. A last count returned in the park was handed on, unless a claim
    /// brought one.
    Run,
    /// A stealable backlog was observed, this worker holds a count to search,
    /// and no wake claimed its publication.
    Search,
}

/// A pool worker's part in searching and waking: whether its idle bit is
/// published, whether it holds a search count, and where its next search
/// starts.
///
/// Each worker has exactly one searcher, used only with that worker's run queue.
/// It searches only while unpublished and with no runnable of its own. A wait
/// must end through [`Self::finish_park`] before user code runs, and a held
/// count must be returned through [`Self::leave_search`] before user code or
/// another drive turn without parking.
///
/// Dropping it withdraws a live publication, then returns a held count, so a
/// worker that drops it on any exit, unwinding included, leaves the idle state
/// as if it had run on.
pub struct Searcher<'a> {
    /// The pool's idle state.
    idle: &'a Idle,
    /// The pool's queues.
    queues: &'a Queues,
    /// The worker's index in the pool.
    index: u32,
    /// Whether the worker's idle bit is set, or was set until a wake claimed
    /// it, since the worker last withdrew it.
    published: bool,
    /// Whether the worker holds a search count.
    searching: bool,
    /// State of the xorshift generator that picks where each search starts.
    rng: u32,
}

impl<'a> Searcher<'a> {
    /// The part of worker `index` of the pool whose idle state is `idle` and
    /// whose queues are `queues`, unpublished and holding no count. Panics if
    /// `index` is outside the pool. The caller must not create a second live
    /// searcher for the same worker.
    pub fn for_worker(idle: &'a Idle, queues: &'a Queues, index: u32) -> Self {
        assert!((index as usize) < idle.workers());
        Self {
            idle,
            queues,
            index,
            published: false,
            searching: false,
            // Zero is the generator's fixed point.
            rng: index + 1,
        }
    }

    /// Scan the other workers' run queues once and steal half of the first
    /// backlog found into `ready`. Returns whether it took any. A worker
    /// holding no count first takes one, unless the search count is already at
    /// least half the worker count. A count taken or inherited stays held
    /// whether or not the steal succeeds, until the worker leaves searching or
    /// parks. The worker must be unpublished, and `ready` must be its own empty
    /// run queue. A one-worker pool returns `false` without taking a count.
    #[must_use]
    pub fn search(&mut self, ready: &mut Ready) -> bool {
        let workers = self.idle.workers();

        // A one-worker pool has no run queue to steal from, and a worker
        // without a count needs one, under the cap, before it searches.
        if workers == 1 || (!self.searching && !self.begin()) {
            return false;
        }

        // Each search starts at a random worker, so concurrent searchers spread
        // over different victims.
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 17;
        self.rng ^= self.rng << 5;

        // Scan the other run queues from `start` and steal from the first
        // backlog found.
        let start = self.rng as usize % workers;
        self.queues.steal(self.index, start, ready)
    }

    /// Take a search count unless the total is already at least half the
    /// worker count. Returns whether the search may run. The worker is
    /// unpublished and holds no count.
    fn begin(&mut self) -> bool {
        // The cap only limits contention, so a soft check is harmless. Workers
        // that load the count at once can all pass it, and claimed workers
        // inherit counts without it. Nothing is published with the count. A
        // kick that sees it relies on the fence after its return.
        let searching = self.idle.searching.load(Ordering::Relaxed);
        if 2 * searching >= self.idle.workers() {
            return false;
        }

        // Hold the count until the worker leaves searching or parks.
        self.idle.searching.fetch_add(1, Ordering::Relaxed);
        self.searching = true;
        true
    }

    /// Return a held search count, as the worker must before it runs user
    /// code. The last count returned hands the duty on. A live publication
    /// must first end through [`Self::finish_park`].
    #[inline]
    pub fn leave_search(&mut self) {
        if self.searching {
            self.end_search();
        }
    }

    /// Return the held search count. Panics if the worker is still published.
    /// The caller holds exactly one count. A worker returning the last count
    /// was the one other workers relied on to find what they kicked, so it
    /// fences and wakes a parked worker to carry on the search.
    #[inline(never)]
    fn end_search(&mut self) {
        // A published worker returns its count in its park. That park's last
        // look covers what the return would hand on, or the park hands the duty
        // on once withdrawn. A wake here could also claim the worker itself.
        assert!(
            !self.published,
            "a publication must end before leaving a search"
        );

        self.searching = false;
        let idle = self.idle;

        // Release publishes a successful steal's claim release and destination
        // tail before this worker can enter user code. Every count modification
        // is an RMW, so a later last return reads this release sequence and its
        // following fence acquires both queue updates. That fence can be in
        // `Idle::kick`, `Idle::undo_claim`, or `Searcher::prepare_park`. If
        // this is the last return, both updates already precede the kick's
        // fence in this thread.
        if idle.searching.fetch_sub(1, Ordering::Release) == 1 {
            #[cfg(test)]
            tests::at_wake_point(tests::WakePoint::LastSearchReturn);

            // That was the last count, so wake a parked worker, if any, to carry
            // on the search.
            idle.kick();
        }
    }

    /// Publish the worker idle, return a held count, and look once more for
    /// work. The look checks the global queue, then the other run queues while
    /// no search count is held. `ready` must belong to this worker. Panics if
    /// already published or if `ready` is not empty.
    ///
    /// [`Park::Wait`] leaves a live publication. The caller ends it through
    /// [`Self::finish_park`] after its wait, even if that wait does not block.
    /// The other results withdraw it. [`Park::Search`] holds exactly one count
    /// for the caller's search, while [`Park::Run`] may inherit a claim's count
    /// and otherwise hands on a last count returned here.
    #[must_use]
    pub fn prepare_park(&mut self, ready: &Ready) -> Park {
        assert!(
            !self.published,
            "a publication must end before the next one"
        );
        assert!(ready.is_empty(), "run queue must be empty to park");

        let idle = self.idle;
        let queues = self.queues;

        // Publish this worker idle, so a wake can claim it from here on.
        idle.set.fetch_or(1 << self.index, Ordering::Relaxed);
        self.published = true;

        // The look below covers whatever this worker would hand on, so the
        // count is returned without a wake, except on the global branch. The
        // return is relaxed because it has nothing to publish. A search that
        // stole is left through `leave_search` before its runnables are polled,
        // and this run queue is empty, so the count returned here was held
        // through a search that moved nothing.
        let last =
            mem::take(&mut self.searching) && idle.searching.fetch_sub(1, Ordering::Relaxed) == 1;

        // Pairs with the fences in `Idle::notify_global_n`, `Idle::kick`, and
        // `Idle::undo_claim`. Either the loads after their fence see the bit
        // published above, or the look below sees what they published: the
        // global queue's length, a run queue's tail, or the return of a count.
        // The publication above and the count load below are relaxed, since
        // this fence pair orders them. The queue loads acquire for the queues'
        // own sake, so a length a take left shows the runnables it moved.
        fence(Ordering::SeqCst);

        // The global queue has work, so the worker runs again instead of
        // waiting. This look stops before the run queues, so it does not cover
        // a backlog whose kick the returned count suppressed. The last count is
        // handed on as a last return does, after the withdrawal so the wake
        // cannot claim this worker. A claim's count stays held until the worker
        // returns it before any user code.
        if !queues.global().is_empty() {
            if !self.withdraw() && last {
                idle.kick();
            }
            return Park::Run;
        }

        // A worker holding a count searches, or hands the duty on when it
        // returns the last count. A fence follows that return in a kick, a
        // failed wake, or the returning worker's own park. That fence pairs
        // with the fence above, so a backlog is found or a parked worker, this
        // one included, is woken. A held count therefore settles the look
        // without reading the other run queues. The load is relaxed, since a
        // nonzero value delegates through that later fence.
        if idle.searching.load(Ordering::Relaxed) != 0 {
            return Park::Wait;
        }

        // Otherwise this worker takes the count and searches, if another run
        // queue holds a backlog. A count taken here is this worker's own and
        // carries nothing to another thread, so the exchange is relaxed. A
        // failed exchange means a count appeared since the load, and that count
        // delegates the same way. A lone runnable that a wake queued is no
        // backlog, so no count is held for it.
        if !queues.has_stealable(self.index)
            || idle
                .searching
                .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return Park::Wait;
        }

        #[cfg(test)]
        tests::at_wake_point(tests::WakePoint::BeforeParkSearch);

        // A push into the global queue may have claimed this worker meanwhile,
        // bringing a count of its own. That one is returned here, and is never
        // the last, since this worker holds the count it just took and the
        // withdrawal acquired the claim's reservation. The claim notifies this
        // worker, possibly later, since the withdrawal can acquire the claim
        // before its unpark runs. The worker runs again with the count it keeps
        // instead of searching and publishing again under the same observation.
        // Only a publication that no wake claimed leads to a search, so the
        // last looks of a turn collect at most one claim.
        if self.withdraw() {
            idle.searching.fetch_sub(1, Ordering::Relaxed);
            return Park::Run;
        }

        // Search with the count taken above.
        self.searching = true;
        Park::Search
    }

    /// Publish the worker idle and look once more, searching again whenever
    /// the look asks it to. Requires this worker's empty run queue and no live
    /// publication, as [`Self::prepare_park`] does.
    ///
    /// `true` leaves the worker unpublished with work observed or stolen, and
    /// possibly a held count. `false` leaves it published for the caller to
    /// wait and then call [`Self::finish_park`], even if the wait does not block.
    #[must_use]
    pub fn publish_and_look(&mut self, ready: &mut Ready) -> bool {
        // A search that finds nothing keeps its count, and the next publication
        // returns it. Another worker can pop or claim the backlog between the
        // look and the steal, so a failed scan must publish and look again.
        // Concurrent progress can require more than one retry. Each retry
        // follows a publication that no wake claimed, so only the last
        // publication of a call can bring a claim's notification.
        loop {
            match self.prepare_park(ready) {
                Park::Wait => return false,
                Park::Run => return true,
                Park::Search => {
                    if self.search(ready) {
                        return true;
                    }
                }
            }
        }
    }

    /// Withdraw the worker's publication once its wait returns, before it runs
    /// any callback. A claim leaves the worker holding the count its wake took
    /// for it. Must also be called after a wait that did not block. Panics if
    /// there is no live publication.
    pub fn finish_park(&mut self) {
        self.withdraw();
    }

    /// Clear the worker's idle bit, ending its publication. Returns whether a
    /// wake had claimed it, and keeps the count that wake took for it. Panics
    /// without a live publication, or if a claim adds to an already held count.
    fn withdraw(&mut self) -> bool {
        assert!(self.published, "withdrawal must end a live publication");

        self.published = false;
        let bit = 1 << self.index;

        // Acquire pairs with the release of a claim's exchange, so a count the
        // claim reserved is held, and later returned, after the reservation.
        let claimed = self.idle.set.fetch_and(!bit, Ordering::Acquire) & bit == 0;
        if claimed {
            #[cfg(test)]
            tests::at_wake_point(tests::WakePoint::AfterClaimedWithdrawal);

            // The wake that cleared the bit reserved a count for this worker,
            // and the worker takes it over.
            assert!(
                !self.searching,
                "a claimed worker must not already hold a search count"
            );
            self.searching = true;
        }

        claimed
    }
}

impl Drop for Searcher<'_> {
    fn drop(&mut self) {
        // Withdraw first, folding in a count a claim brought, so returning the
        // last count below can neither be skipped nor claim this worker.
        if self.published {
            self.withdraw();
        }
        self.leave_search();
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::iouring::{
        engine::park::{Parker, tests::notifications},
        placement::tests as placement_tests,
        sched::{
            pool::{
                KICK, Pool,
                tests::{pool, push, ready, stage_stolen, task},
            },
            queue::CAPACITY,
            queues::HALF,
            task::{
                Task,
                tests::{queue, task_of},
            },
            tasks::Tasks,
        },
    };
    use std::{cell::RefCell, rc::Rc};

    impl Idle {
        /// Wake as [`Idle::kick`] does after its fence, through `targets` in
        /// place of the workers' unparkers, in worker order.
        pub fn kick_with_targets(&self, targets: &[Unparker]) {
            self.kick_fenced(targets);
        }

        /// Whether worker `index` is published in the idle set.
        pub fn is_idle(&self, index: u32) -> bool {
            self.set.load(Ordering::Relaxed) & (1 << index) != 0
        }

        /// Search counts held.
        pub fn search_count(&self) -> usize {
            self.searching.load(Ordering::Relaxed)
        }
    }

    impl<'a> Searcher<'a> {
        /// The part of worker `index` of `pool`, as [`Pool::searcher`] builds
        /// it.
        pub fn new(pool: &'a Pool, index: u32) -> Self {
            pool.searcher(index)
        }
    }

    /// A point in a wake or a park where a test runs a hook on the calling
    /// thread.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum WakePoint {
        /// In a wake that took a count, before it claims a bit.
        BeforeClaim,
        /// In a wake that claimed a bit, before it notifies the claimed worker.
        AfterClaim,
        /// In a wake that found no bit to claim, before it returns its count.
        AfterFailedClaim,
        /// In a park that took a count to search, before it withdraws its bit.
        BeforeParkSearch,
        /// In a withdrawal that found its bit claimed, before the worker takes
        /// over the claim's count.
        AfterClaimedWithdrawal,
        /// In a search's return of the last count, before it kicks.
        LastSearchReturn,
    }

    /// A hook this thread runs once when it reaches its point.
    type WakeHook = (WakePoint, Box<dyn FnOnce()>);

    thread_local! {
        /// Hooks each run once by this thread at one point.
        static WAKE_HOOKS: RefCell<Vec<WakeHook>> = const { RefCell::new(Vec::new()) };
    }

    /// Run `hook` the next time this thread reaches `point`.
    pub fn on_wake_point(point: WakePoint, hook: impl FnOnce() + 'static) {
        WAKE_HOOKS.with(|hooks| hooks.borrow_mut().push((point, Box::new(hook))));
    }

    /// Run the hook this thread installed for `point`, if any.
    pub fn at_wake_point(point: WakePoint) {
        // Remove the hook before running it, outside the borrow, so the hook can
        // install hooks of its own.
        let hook = WAKE_HOOKS.with(|hooks| {
            let mut hooks = hooks.borrow_mut();
            hooks
                .iter()
                .position(|hook| hook.0 == point)
                .map(|at| hooks.remove(at).1)
        });

        if let Some(hook) = hook {
            hook();
        }
    }

    /// Drop every hook this thread installed and has not run. Loom runs every
    /// thread of a model on one thread, across executions.
    #[cfg(feature = "loom")]
    pub fn clear_wake_hooks() {
        // Drop the hooks outside the borrow, as `at_wake_point` runs them.
        let hooks = WAKE_HOOKS.with(|hooks| mem::take(&mut *hooks.borrow_mut()));
        drop(hooks);
    }

    /// Queue new tasks' first runnables in `ready` through the pool, kicking
    /// as a worker's wakes do, and return the tasks.
    fn enqueue(pool: &Pool, ready: &mut Ready, set: &Tasks, count: usize) -> Vec<Task> {
        (0..count)
            .map(|_| {
                let (task, runnable) = task(set);
                pool.enqueue(ready, 0, runnable);
                task
            })
            .collect()
    }

    /// Whether worker `index` was unparked since its word was created.
    fn notified(pool: &Pool, index: u32) -> bool {
        notifications(&pool.mailbox(index).unparker) != 0
    }

    /// Discard every runnable in the global queue and in `readies`, then
    /// clear `tasks`.
    fn release(pool: &Pool, readies: &mut [&mut Ready], tasks: Vec<Task>) {
        while let Some(runnable) = pool.pop() {
            runnable.discard();
        }

        for ready in readies {
            ready.discard();
        }

        for task in tasks {
            task.clear();
        }
    }

    /// A worker's part, the owner's end of its run queue, and its parker,
    /// shared with hooks.
    type Part = Rc<RefCell<(Searcher<'static>, Ready, Parker)>>;

    /// A pool that lives as long as the test thread, for hooks that act on
    /// its workers, with every worker's part, run queue owner, and parker.
    fn leaked(workers: usize) -> (&'static Pool, Vec<Part>) {
        let (pool, parkers) = Pool::new(workers);
        let pool: &'static Pool = Box::leak(Box::new(pool));

        let parts = (0..workers as u32)
            .zip(parkers)
            .map(|(index, parker)| {
                Rc::new(RefCell::new((
                    Searcher::new(pool, index),
                    ready(pool, index),
                    parker,
                )))
            })
            .collect();
        (pool, parts)
    }

    /// A pair pushed into the global queue claims two of three parked
    /// workers, each inheriting one count, and leaves the third parked.
    #[test]
    fn test_global_pair_wakes_two_parked_workers() {
        let pool = pool(4);
        let set = Tasks::new(1);
        let readies: Vec<_> = (1..4).map(|index| ready(&pool, index)).collect();
        let mut peers: Vec<_> = (1..4).map(|index| Searcher::new(&pool, index)).collect();
        for (peer, queue) in peers.iter_mut().zip(&readies) {
            assert_eq!(peer.prepare_park(queue), Park::Wait);
        }

        let (first_task, first) = task(&set);
        let (second_task, second) = task(&set);
        pool.inject_pair(first, second, None);
        assert_eq!(pool.idle().search_count(), 2);
        assert!(notified(&pool, 1));
        assert!(notified(&pool, 2));
        assert!(pool.idle().is_idle(3));
        assert!(!notified(&pool, 3));

        pool.close();
        for peer in &mut peers[..2] {
            peer.finish_park();
            peer.leave_search();
        }

        // The last of their counts kicks the remaining parked worker, even
        // with the queue closed.
        assert!(notified(&pool, 3));
        assert_eq!(pool.idle().search_count(), 1);
        peers[2].finish_park();
        peers[2].leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        first_task.clear();
        second_task.clear();
    }

    /// A steal publishes what it takes in the thief's run queue unmarked, so a
    /// runnable stolen alone there cannot be stolen again before the thief
    /// polls it.
    ///
    /// The count the thief returns before its poll wakes a worker that finds
    /// nothing to steal.
    #[test]
    fn test_stolen_runnable_is_left_for_the_thief_poll() {
        let pool = pool(2);
        let set = Tasks::new(2);
        let (mut zero, mut one) = (ready(&pool, 0), ready(&pool, 1));
        let (mut a, mut b) = (Searcher::new(&pool, 0), Searcher::new(&pool, 1));
        assert_eq!(b.prepare_park(&one), Park::Wait);

        // Worker zero queues two tasks, waking worker one, which steals the
        // oldest, alone and unmarked in its run queue.
        let (first, runnable) = task(&set);
        pool.enqueue(&mut zero, 0, runnable);
        let (remaining, runnable) = task(&set);
        pool.enqueue(&mut zero, 0, runnable);
        assert_eq!(notifications(&pool.mailbox(1).unparker), 1);
        b.finish_park();
        assert!(b.search(&mut one));
        assert_eq!(one.len(), 1);
        assert!(!pool.queue(1).is_stealable());

        // Worker zero runs its other task and parks on worker one's count.
        zero.pop().expect("the second task remains").discard();
        remaining.clear();
        assert!(b.searching);
        assert!(!a.search(&mut zero));
        assert!(!a.publish_and_look(&mut zero));

        // Worker one returns its count before its poll, which wakes worker
        // zero. Its search finds nothing to steal.
        let mailbox = pool.mailbox(0);
        let before = notifications(&mailbox.unparker);
        b.leave_search();
        assert_eq!(notifications(&mailbox.unparker), before + 1);
        a.finish_park();
        assert!(!a.search(&mut zero));
        a.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        // Only worker one polls the task.
        let stolen = one.pop().expect("the stolen task stays with worker one");
        assert_eq!(task_of(&stolen).as_ptr(), first.as_ptr());
        stolen.discard();
        first.clear();
    }

    /// A push into the global queue claims the lowest published worker, and
    /// that worker inherits a search count. A second push claims the next even
    /// while that count is held. A kick claims nobody while a count is held,
    /// and the last count returned hands the duty on to the worker left parked.
    #[test]
    fn test_global_pushes_each_wake_a_worker_lowest_first() {
        let pool = pool(4);
        let set = Tasks::new(1);
        let mut readies: Vec<Ready> = (0..4).map(|index| ready(&pool, index)).collect();
        let mut parked: Vec<Searcher<'_>> =
            (1..4).map(|index| Searcher::new(&pool, index)).collect();

        // Workers one to three find no work and publish themselves parked.
        for (searcher, ready) in parked.iter_mut().zip(&readies[1..]) {
            assert_eq!(searcher.prepare_park(ready), Park::Wait);
        }

        // The first push claims worker one, the lowest bit, and reserves its count.
        let mut tasks = vec![push(&pool, &set)];
        assert!(!pool.idle().is_idle(1));
        assert!(pool.idle().is_idle(2));
        assert!(notified(&pool, 1));
        assert!(!notified(&pool, 2));
        assert_eq!(pool.idle().search_count(), 1);

        // A second push claims worker two, although worker one's count is held.
        tasks.push(push(&pool, &set));
        assert!(!pool.idle().is_idle(2));
        assert!(notified(&pool, 2));
        assert_eq!(pool.idle().search_count(), 2);

        // A kick leaves its backlog to the workers holding counts.
        tasks.extend(enqueue(&pool, &mut readies[0], &set, KICK));
        assert!(pool.idle().is_idle(3));
        assert!(!notified(&pool, 3));

        // Each claimed worker resumes with its count. The first return is not
        // the last, and the last wakes worker three.
        parked[0].finish_park();
        parked[1].finish_park();
        assert!(parked[0].searching);
        assert!(parked[1].searching);

        parked[0].leave_search();
        assert!(pool.idle().is_idle(3));

        parked[1].leave_search();
        assert!(!pool.idle().is_idle(3));
        assert!(notified(&pool, 3));

        // Worker three resumes with the count handed on, and returns it.
        parked[2].finish_park();
        parked[2].leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        // With no worker published, a push wakes nobody, even after a worker
        // published and withdrew. Draining the global queue first lets worker
        // zero's park wait.
        while let Some(runnable) = pool.pop() {
            runnable.discard();
        }

        // Worker zero empties its run queue, publishes, and withdraws unclaimed.
        let mut zero = Searcher::new(&pool, 0);
        readies[0].discard();
        assert_eq!(zero.prepare_park(&readies[0]), Park::Wait);
        zero.finish_park();

        // The push finds no idle bit, so it notifies nobody and reserves no count.
        tasks.push(push(&pool, &set));
        assert!(!notified(&pool, 0));
        assert_eq!(pool.idle().search_count(), 0);

        drop((parked, zero));
        let mut readies: Vec<&mut Ready> = readies.iter_mut().collect();
        release(&pool, &mut readies, tasks);
    }

    /// A push that leaves its run queue holding [`KICK`] runnables wakes a
    /// parked worker, and a lone runnable, even one a spawn queued, which is
    /// stealable, does not.
    #[test]
    fn test_kick_needs_two_queued_runnables() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let (mut zero, mut one) = (ready(&pool, 0), ready(&pool, 1));

        // Worker one finds no work and publishes itself parked.
        let mut parked = Searcher::new(&pool, 1);
        assert_eq!(parked.prepare_park(&one), Park::Wait);

        // A lone runnable that a spawn queued is stealable, but its push does
        // not kick.
        let (spawned, runnable) = task(&set);
        pool.enqueue_spawned(&mut zero, 0, runnable);
        let mut tasks = vec![spawned];
        assert!(pool.queue(0).is_stealable());
        assert!(pool.idle().is_idle(1));
        assert!(!notified(&pool, 1));

        // The push that queues a second one kicks, and with no count held,
        // the kick claims worker one.
        tasks.extend(enqueue(&pool, &mut zero, &set, 1));
        assert!(!pool.idle().is_idle(1));
        assert!(notified(&pool, 1));

        // The woken worker holds the count its wake took and steals.
        parked.finish_park();
        assert!(parked.searching);
        assert!(parked.search(&mut one));

        // Its return is the last and hands the duty on, but no worker is parked.
        parked.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        drop(parked);
        release(&pool, &mut [&mut zero, &mut one], tasks);
    }

    /// Searches started one after another stop taking counts once half the
    /// workers hold one, and a search that finds nothing keeps its count.
    #[test]
    fn test_searches_started_in_turn_stop_at_half_the_workers() {
        let pool = pool(4);
        let mut readies: Vec<Ready> = (0..4).map(|index| ready(&pool, index)).collect();
        let mut searchers: Vec<Searcher<'_>> =
            (0..4).map(|index| Searcher::new(&pool, index)).collect();

        // Each worker searches in turn and finds nothing to steal. The first two
        // take counts and keep them, and the cap then refuses the other two.
        let mut held = Vec::new();
        for (searcher, ready) in searchers.iter_mut().zip(&mut readies) {
            assert!(!searcher.search(ready));
            held.push(searcher.searching);
        }

        assert_eq!(held, [true, true, false, false]);
        assert_eq!(pool.idle().search_count(), 2);

        // Leaving the search returns the held counts, and the others return nothing.
        for searcher in &mut searchers {
            searcher.leave_search();
        }

        assert_eq!(pool.idle().search_count(), 0);
    }

    /// A worker refused by the search cap that then sees a stealable backlog as
    /// it parks leaves the backlog to the workers holding counts and waits. The
    /// last of them to return its count wakes it.
    #[test]
    fn test_cap_refused_parker_waits_for_the_searchers() {
        let pool = pool(4);
        let set = Tasks::new(1);
        let mut readies: Vec<Ready> = (0..4).map(|index| ready(&pool, index)).collect();
        let mut searchers: Vec<Searcher<'_>> =
            (0..3).map(|index| Searcher::new(&pool, index)).collect();

        // Workers zero and one take the two counts the cap allows, and the cap
        // refuses worker two.
        for (searcher, ready) in searchers.iter_mut().zip(&mut readies) {
            assert!(!searcher.search(ready));
        }

        assert!(searchers[0].searching);
        assert!(searchers[1].searching);
        assert!(!searchers[2].searching);

        // Worker three's kick finds counts held.
        let tasks = enqueue(&pool, &mut readies[3], &set, KICK);

        // Worker two parks despite the backlog, since the held counts cover it,
        // and no wake claims it yet.
        assert_eq!(searchers[2].prepare_park(&readies[2]), Park::Wait);
        assert!(pool.idle().is_idle(2));
        assert!(!notified(&pool, 2));

        // The first return is not the last, so worker two stays parked.
        searchers[0].leave_search();
        assert!(pool.idle().is_idle(2));

        // The last return hands the duty on and claims worker two.
        searchers[1].leave_search();
        assert!(!pool.idle().is_idle(2));
        assert!(notified(&pool, 2));

        // Worker two resumes with the count its wake took and steals the backlog.
        searchers[2].finish_park();
        assert!(searchers[2].search(&mut readies[2]));
        searchers[2].leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        drop(searchers);
        let mut readies: Vec<&mut Ready> = readies.iter_mut().collect();
        release(&pool, &mut readies, tasks);
    }

    /// A look that finds a lone runnable that a wake queued treats it as no
    /// work: neither the search nor the look keeps a count for it, and the
    /// worker parks with no wake coming, so the runnable waits for its owner.
    ///
    /// A worker parked this way holds no count, so a second push kicks and
    /// claims it. It resumes with the claim's count and searches with that one,
    /// and leaving the search returns the only count.
    #[test]
    fn test_kick_claims_a_worker_that_refused_a_woken_lone_runnable() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let (mut zero, mut one) = (ready(&pool, 0), ready(&pool, 1));
        let mut tasks = enqueue(&pool, &mut zero, &set, 1);
        let mut searcher = Searcher::new(&pool, 1);

        // The search and the look both refuse the lone runnable, and the
        // worker parks with no count held and no wake.
        assert!(!searcher.search(&mut one));
        searcher.leave_search();
        assert_eq!(searcher.prepare_park(&one), Park::Wait);
        assert!(!notified(&pool, 1));
        assert_eq!(pool.idle().search_count(), 0);

        // A second push kicks and claims the parked worker.
        tasks.extend(enqueue(&pool, &mut zero, &set, 1));
        assert!(!pool.idle().is_idle(1) && notified(&pool, 1));
        assert_eq!(pool.idle().search_count(), 1);

        // Resumed, it searches with the claim's count.
        searcher.finish_park();
        assert!(searcher.searching);
        assert!(searcher.search(&mut one));
        assert_eq!(pool.idle().search_count(), 1);
        searcher.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        drop(searcher);
        release(&pool, &mut [&mut zero, &mut one], tasks);
    }

    /// A parking worker that sees a stealable backlog searches itself when no
    /// worker holds a search count. Otherwise it leaves the backlog to the
    /// worker holding a count, and that worker's return wakes it.
    #[test]
    fn test_parker_seeing_a_backlog_delegates_or_searches() {
        for held in [true, false] {
            let pool = pool(3);
            let set = Tasks::new(1);
            let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
            let mut holder = Searcher::new(&pool, 0);
            let mut searcher = Searcher::new(&pool, 1);

            // In the first round, worker zero keeps the count of a search that
            // found nothing.
            if held {
                assert!(!holder.search(&mut zero));
            }

            // A backlog queued without a kick, as a take leaves it.
            let mut tasks = Vec::new();
            for _ in 0..KICK {
                let (task, runnable) = task(&set);
                queue(&mut two, runnable);
                tasks.push(task);
            }

            // Worker one sees worker two's backlog in its last look.
            let park = searcher.prepare_park(&one);

            if held {
                // The held count covers the backlog, so worker one waits unclaimed.
                assert_eq!(park, Park::Wait);
                assert!(pool.idle().is_idle(1));

                // Worker zero's return is the last, so it claims worker one.
                holder.leave_search();
                assert!(!pool.idle().is_idle(1));
                assert!(notified(&pool, 1));
                searcher.finish_park();
            } else {
                // With no count held, worker one takes one and withdraws to search.
                assert_eq!(park, Park::Search);
                assert!(!pool.idle().is_idle(1));
            }

            // Either way, worker one holds a count and steals the backlog.
            assert!(searcher.searching);
            assert!(searcher.search(&mut one));
            searcher.leave_search();
            assert_eq!(pool.idle().search_count(), 0);

            drop((holder, searcher));
            release(&pool, &mut [&mut zero, &mut one, &mut two], tasks);
        }
    }

    /// A worker whose last look sees the global queue runs, and its look
    /// stops before the run queues. If it returned the last count, it hands
    /// the duty on, so a backlog whose kicks that count suppressed still
    /// reaches a parked worker.
    #[test]
    fn test_run_after_the_last_count_hands_the_duty_on() {
        let pool = pool(4);
        let set = Tasks::new(1);
        let (mut r0, mut r1, mut r2, mut r3) = (
            ready(&pool, 0),
            ready(&pool, 1),
            ready(&pool, 2),
            ready(&pool, 3),
        );
        let mut zero = Searcher::new(&pool, 0);
        let mut one = Searcher::new(&pool, 1);
        let mut two = Searcher::new(&pool, 2);

        // Workers zero and one find no work and park.
        assert_eq!(zero.prepare_park(&r0), Park::Wait);
        assert_eq!(one.prepare_park(&r1), Park::Wait);

        // Worker two searches, finds nothing, and keeps its count.
        assert!(!two.search(&mut r2));
        assert_eq!(pool.idle().search_count(), 1);

        // Worker three fills its run queue and overflows. Its kicks see the
        // held count, and the overflow's push claims only worker zero.
        let tasks = enqueue(&pool, &mut r3, &set, CAPACITY + 1);
        assert!(!pool.idle().is_idle(0));
        assert!(notified(&pool, 0));
        assert!(pool.idle().is_idle(1));
        assert!(!notified(&pool, 1));
        assert_eq!(pool.idle().search_count(), 2);

        // Worker zero resumes with the claim's count, takes a share, and
        // returns the count before polling. The return is not the last.
        zero.finish_park();
        pool.take(&mut r0).unwrap().discard();
        zero.leave_search();
        assert!(pool.idle().is_idle(1));
        assert!(!notified(&pool, 1));
        assert_eq!(pool.idle().search_count(), 1);

        // Worker two parks and returns the last count. Its look sees the
        // global queue, so it runs and hands the duty on to worker one.
        assert_eq!(two.prepare_park(&r2), Park::Run);
        assert!(!two.searching);
        assert!(!pool.idle().is_idle(1));
        assert!(notified(&pool, 1));
        assert_eq!(pool.idle().search_count(), 1);

        // Worker one resumes with the count its wake reserved and steals a
        // backlog.
        one.finish_park();
        assert!(one.searching);
        assert!(one.search(&mut r1));

        one.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        drop((zero, one, two));
        release(&pool, &mut [&mut r0, &mut r1, &mut r2, &mut r3], tasks);
    }

    /// A worker whose empty run queue is pinned by a thief's claim returns
    /// `Wait` with a live publication, since the thief holds a search count. It
    /// searches after the thief frees the slots and hands on the last search
    /// count.
    #[test]
    fn test_parker_without_room_waits_for_the_claiming_thief() {
        let pool = pool(3);
        let set = Tasks::new(1);
        let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
        let mut searcher = Searcher::new(&pool, 0);
        let mut thief = Searcher::new(&pool, 1);

        // Fill worker zero's run queue without kicks.
        let mut tasks = Vec::new();
        for _ in 0..CAPACITY {
            let (task, runnable) = task(&set);
            queue(&mut zero, runnable);
            tasks.push(task);
        }

        // A thief takes a count and pauses while holding a claim on half the queue.
        assert!(thief.begin());
        let claim = pool.queue(0).hold_claim(HALF as u32);

        // Worker zero runs the rest of its queue, while the claim pins half its slots.
        while let Some(runnable) = zero.pop() {
            runnable.discard();
        }

        // Worker two's backlog kicks, but the thief's count suppresses the wake.
        tasks.extend(enqueue(&pool, &mut two, &set, KICK));

        // The thief's held count makes worker zero wait rather than search,
        // although a backlog is stealable.
        assert_eq!(zero.room(), 0);
        assert_eq!(searcher.prepare_park(&zero), Park::Wait);
        assert!(pool.idle().is_idle(0));
        assert!(!notified(&pool, 0));
        assert_eq!(pool.idle().search_count(), 1);

        // The thief finishes its claim, freeing worker zero's slots.
        for runnable in pool.queue(0).finish_claim(claim) {
            runnable.discard();
        }

        // The thief's return is the last and hands the duty on to worker zero.
        thief.leave_search();
        assert!(!pool.idle().is_idle(0));
        assert!(notified(&pool, 0));

        // Worker zero resumes with the count its wake took and steals the backlog.
        searcher.finish_park();
        assert!(searcher.search(&mut zero));
        searcher.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        release(&pool, &mut [&mut zero, &mut one, &mut two], tasks);
    }

    /// Dropping a worker's part withdraws a live publication and returns a
    /// held count, including the count a claim brought, and a worker that
    /// never published neither withdraws nor returns anything.
    #[test]
    fn test_dropping_a_searcher_restores_the_idle_state() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let (mut zero, one) = (ready(&pool, 0), ready(&pool, 1));

        // Never published, holding nothing.
        drop(Searcher::new(&pool, 1));
        assert_eq!(pool.idle().search_count(), 0);

        // Published, unclaimed.
        let mut searcher = Searcher::new(&pool, 1);
        assert_eq!(searcher.prepare_park(&one), Park::Wait);

        // The drop withdraws the live publication.
        drop(searcher);
        assert!(!pool.idle().is_idle(1));

        // Published, then claimed by a push.
        let mut searcher = Searcher::new(&pool, 1);
        assert_eq!(searcher.prepare_park(&one), Park::Wait);

        // The push clears the worker's bit and reserves a count for it.
        let task = push(&pool, &set);
        assert!(!pool.idle().is_idle(1));
        assert_eq!(pool.idle().search_count(), 1);

        // The drop withdraws, taking the count the claim brought, and returns it.
        drop(searcher);
        assert_eq!(pool.idle().search_count(), 0);

        // Holding the count of a search that found nothing.
        let mut searcher = Searcher::new(&pool, 0);
        assert!(!searcher.search(&mut zero));
        assert_eq!(pool.idle().search_count(), 1);

        // The drop returns the held count.
        drop(searcher);
        assert_eq!(pool.idle().search_count(), 0);

        drop((zero, one));
        release(&pool, &mut [], vec![task]);
    }

    /// A kick's wake loses its candidate when the candidate resumes on its own
    /// before the claim. The wake returns its count, finds it was the last,
    /// looks again, and claims a worker that published meanwhile and left the
    /// backlog to that count.
    #[test]
    fn test_kick_whose_claim_fails_looks_again() {
        let (pool, parts) = leaked(3);
        let set = Tasks::new(1);

        // Worker one parks, the only worker the kick can claim.
        {
            let (candidate, ready, _) = &mut *parts[1].borrow_mut();
            assert_eq!(candidate.prepare_park(ready), Park::Wait);
        }

        // Worker one resumes on its own before the wake claims it, so the claim fails.
        on_wake_point(WakePoint::BeforeClaim, {
            let part = parts[1].clone();
            move || part.borrow_mut().0.finish_park()
        });

        // Before the failed wake returns its count, worker two parks. The held
        // count makes it wait and leave the backlog to that count's last return.
        on_wake_point(WakePoint::AfterFailedClaim, {
            let part = parts[2].clone();
            move || {
                let (later, ready, _) = &mut *part.borrow_mut();
                assert_eq!(later.prepare_park(ready), Park::Wait);
            }
        });

        // Worker zero's kick fails its claim, returns the last count, and looks
        // again, so it claims worker two.
        let tasks = enqueue(pool, &mut parts[0].borrow_mut().1, &set, KICK);
        assert!(!pool.idle().is_idle(2));
        assert!(notified(pool, 2));

        // Worker two resumes with the count and steals, leaving a clean idle state.
        let (later, ready, _) = &mut *parts[2].borrow_mut();
        later.finish_park();
        assert!(later.search(ready));
        later.leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        assert!((0..3).all(|index| !pool.idle().is_idle(index)));

        release(pool, &mut [&mut parts[0].borrow_mut().1, ready], tasks);
    }

    /// The wake of a push into the global queue loses its candidate when the
    /// candidate resumes on its own before the claim. The wake returns its
    /// count, finds it was the last, looks again, and claims a worker that
    /// published meanwhile. That worker left a kicked backlog to the count once
    /// another worker took the push.
    #[test]
    fn test_global_push_whose_claim_fails_looks_again() {
        let (pool, parts) = leaked(4);
        let set = Rc::new(Tasks::new(1));
        let kicked = Rc::new(RefCell::new(Vec::new()));

        // Worker one parks, the only worker the push can claim.
        {
            let (candidate, ready, _) = &mut *parts[1].borrow_mut();
            assert_eq!(candidate.prepare_park(ready), Park::Wait);
        }

        // Worker one resumes on its own before the wake claims it, so the claim fails.
        on_wake_point(WakePoint::BeforeClaim, {
            let part = parts[1].clone();
            move || part.borrow_mut().0.finish_park()
        });

        // Before the failed wake returns its count, the hook below runs.
        on_wake_point(WakePoint::AfterFailedClaim, {
            let owner = parts[0].clone();
            let later = parts[2].clone();
            let set = set.clone();
            let kicked = kicked.clone();
            move || {
                // Another worker takes the push, so worker two's park below
                // finds the global queue empty.
                pool.pop().unwrap().discard();

                // A kick from worker zero finds the count held and wakes nobody.
                kicked
                    .borrow_mut()
                    .extend(enqueue(pool, &mut owner.borrow_mut().1, &set, KICK));

                // Then worker two parks, leaving the backlog to the held count.
                let (later, ready, _) = &mut *later.borrow_mut();
                assert_eq!(later.prepare_park(ready), Park::Wait);
            }
        });

        // The push's wake fails its claim, returns the last count, and looks
        // again, so it claims worker two.
        let pushed = push(pool, &set);
        assert!(!pool.idle().is_idle(2));
        assert!(notified(pool, 2));

        // Worker two resumes with the count and steals the kicked backlog.
        let (later, ready, _) = &mut *parts[2].borrow_mut();
        later.finish_park();
        assert!(later.search(ready));
        later.leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        assert!((0..4).all(|index| !pool.idle().is_idle(index)));

        let mut tasks = kicked.take();
        tasks.push(pushed);
        release(pool, &mut [&mut parts[0].borrow_mut().1, ready], tasks);
    }

    /// A push into the global queue that claims a parking worker after it took
    /// a count to search brings a second count. The worker returns that count,
    /// keeps its own, and runs again.
    #[test]
    fn test_global_claim_of_a_worker_about_to_search_leaves_one_count() {
        let (pool, parts) = leaked(2);
        let set = Tasks::new(1);

        // Worker one holds a backlog queued without a kick.
        let mut tasks = Vec::new();
        for _ in 0..KICK {
            let (task, runnable) = task(&set);
            queue(&mut parts[1].borrow_mut().1, runnable);
            tasks.push(task);
        }

        // Once worker zero takes a count to search, a push claims it before it
        // withdraws its bit.
        let (pushed, runnable) = task(&set);
        on_wake_point(WakePoint::BeforeParkSearch, move || {
            assert!(pool.push(runnable).is_ok());
        });

        // Worker zero returns the claim's count, keeping its own, and runs again.
        let (searcher, ready, _) = &mut *parts[0].borrow_mut();
        assert_eq!(searcher.prepare_park(ready), Park::Run);
        assert!(notified(pool, 0));
        assert_eq!(pool.idle().search_count(), 1);

        // The kept count covers the steal, and its return leaves a clean idle state.
        assert!(searcher.search(ready));
        searcher.leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        assert!((0..2).all(|index| !pool.idle().is_idle(index)));

        tasks.push(pushed);
        release(pool, &mut [ready, &mut parts[1].borrow_mut().1], tasks);
    }

    /// A push into the global queue that claims a parking worker after it took
    /// a count to search sends it back to run, even though the backlog is gone.
    /// The worker does not search or publish again under the observation the
    /// claim moved, so one last look collects at most one claim.
    #[test]
    fn test_claim_of_a_worker_about_to_search_ends_its_last_look() {
        let (pool, parts) = leaked(2);
        let set = Tasks::new(1);

        // Worker zero holds a stealable backlog queued without a kick.
        let mut tasks = Vec::new();
        for _ in 0..KICK {
            let (task, runnable) = task(&set);
            queue(&mut parts[0].borrow_mut().1, runnable);
            tasks.push(task);
        }

        // Once worker one takes a count to search, a push claims it, another
        // worker takes the pushed runnable, and worker zero drains its backlog.
        let (pushed, runnable) = task(&set);
        tasks.push(pushed);
        on_wake_point(WakePoint::BeforeParkSearch, {
            let victim = parts[0].clone();
            move || {
                assert!(pool.push(runnable).is_ok());
                pool.pop().unwrap().discard();
                victim.borrow_mut().1.discard();
            }
        });

        // The claim ends the last look: worker one is unpublished, notified,
        // and holds one count.
        let (searcher, ready, _) = &mut *parts[1].borrow_mut();
        assert!(searcher.publish_and_look(ready));
        assert!(notified(pool, 1));
        assert!(!pool.idle().is_idle(1));
        assert_eq!(pool.idle().search_count(), 1);

        // Returning that count leaves a clean idle state.
        searcher.leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        assert!((0..2).all(|index| !pool.idle().is_idle(index)));

        release(pool, &mut [ready, &mut parts[0].borrow_mut().1], tasks);
    }

    /// A worker a push claimed can resume on an independent wake before the
    /// push notifies it. It then withdraws with the count the claim brought,
    /// returns it, and publishes again, and the late notification ends its
    /// next wait with no claim and no count, while a later claim brings one as
    /// usual.
    #[test]
    fn test_late_notification_of_a_claim_brings_no_count() {
        let (pool, parts) = leaked(2);
        let unparker = &pool.mailbox(1).unparker;

        // Worker one finds no work and publishes itself parked.
        {
            let (searcher, ready, _) = &mut *parts[1].borrow_mut();
            assert_eq!(searcher.prepare_park(ready), Park::Wait);
        }

        // Pause the wake after its claim, so the worker runs before the
        // notification.
        on_wake_point(WakePoint::AfterClaim, {
            let part = parts[1].clone();
            move || {
                // The claim cleared worker one's bit and reserved its count.
                assert_eq!(pool.idle().search_count(), 1);
                assert!(!pool.idle().is_idle(1));

                // An independent wake resumes the claimed worker, which runs
                // its loop and parks again.
                let before = notifications(unparker);
                unparker.unpark();
                assert_eq!(notifications(unparker), before + 1);

                // Its withdrawal keeps the claim's count, and it returns that
                // count before it publishes again.
                let (searcher, ready, _) = &mut *part.borrow_mut();
                searcher.finish_park();
                assert!(searcher.searching);
                searcher.leave_search();
                assert_eq!(pool.idle().search_count(), 0);
                assert_eq!(searcher.prepare_park(ready), Park::Wait);
            }
        });

        // A push's wake claims worker one and runs the hook before it notifies.
        let before = notifications(unparker);
        pool.idle()
            .notify_global_fenced(&pool.idle().unparkers, &mut Lowest);

        // The push's notification follows the hook's independent wake and
        // reaches the new publication, which no wake claimed.
        assert_eq!(notifications(unparker), before + 2);
        assert!(pool.idle().is_idle(1));

        // Its withdrawal finds no claim, so it holds no count, and it parks again.
        {
            let (searcher, ready, _) = &mut *parts[1].borrow_mut();
            searcher.finish_park();
            assert!(!searcher.searching);
            assert_eq!(pool.idle().search_count(), 0);
            assert_eq!(searcher.prepare_park(ready), Park::Wait);
        }

        // A fresh claim notifies once and brings one count.
        let before = notifications(unparker);
        pool.idle()
            .notify_global_fenced(&pool.idle().unparkers, &mut Lowest);
        assert_eq!(notifications(unparker), before + 1);
        let (searcher, _, _) = &mut *parts[1].borrow_mut();
        searcher.finish_park();
        assert!(searcher.searching);

        // Returning that count leaves a clean idle state.
        searcher.leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        assert!((0..2).all(|index| !pool.idle().is_idle(index)));
    }

    /// The workers that successive pushes from a waker preferring `near`
    /// claim, one per push, from a pool of four workers in two fake domains
    /// (workers 0-1 and 2-3) with every worker parked.
    fn claim_order(near: u64) -> Vec<u32> {
        let (pool, _parkers) = Pool::with_map(4, WorkerMap::fake(&[2, 2]));
        let readies: Vec<Ready> = (0..4).map(|index| ready(&pool, index)).collect();
        let mut parked: Vec<Searcher<'_>> =
            (0..4).map(|index| Searcher::new(&pool, index)).collect();
        for (searcher, ready) in parked.iter_mut().zip(&readies) {
            assert_eq!(searcher.prepare_park(ready), Park::Wait);
        }
        let order = (0..4)
            .map(|_| {
                let before = pool.idle().set.load(Ordering::Relaxed);
                assert!(
                    pool.idle()
                        .notify_global_fenced(&pool.idle().unparkers, &mut Near::Mask(near))
                );
                let claimed = before & !pool.idle().set.load(Ordering::Relaxed);
                assert_eq!(claimed.count_ones(), 1);
                assert!(notified(&pool, claimed.trailing_zeros()));
                claimed.trailing_zeros()
            })
            .collect();
        for searcher in &mut parked {
            searcher.finish_park();
            searcher.leave_search();
        }
        assert_eq!(pool.idle().search_count(), 0);
        order
    }

    /// Claims take the lowest worker in the preferred domain, then the lowest
    /// of the rest. Without a preference they take the lowest worker.
    #[test]
    fn test_claims_prefer_near_workers() {
        assert_eq!(claim_order(0b1100), [2, 3, 0, 1]);
        assert_eq!(claim_order(0b0011), [0, 1, 2, 3]);
        assert_eq!(claim_order(0b1000), [3, 0, 1, 2]);
        assert_eq!(claim_order(0), [0, 1, 2, 3]);
    }

    /// A claim whose exchange fails recomputes its tiers from the current
    /// set: the preferred tier while it holds a worker, then the whole set.
    #[test]
    fn test_claim_retries_with_the_current_tiers() {
        let parkers: Vec<Parker> = (0..4).map(|_| Parker::new()).collect();
        let idle = Idle::new(parkers.iter().map(Parker::unparker).collect());

        // Worker three withdrew since the stale snapshot, so the first
        // exchange fails and the retry takes worker two, still preferred.
        idle.set.store(0b0111, Ordering::Relaxed);
        assert!(idle.claim(0b1111, &idle.unparkers, &mut Near::Mask(0b1100)));
        assert_eq!(idle.set.load(Ordering::Relaxed), 0b0011);
        assert_eq!(notifications(&idle.unparkers[2]), 1);

        // No preferred worker remains, so the retry takes the lowest of all.
        assert!(idle.claim(0b1111, &idle.unparkers, &mut Near::Mask(0b1100)));
        assert_eq!(idle.set.load(Ordering::Relaxed), 0b0010);
        assert_eq!(notifications(&idle.unparkers[0]), 1);

        // The last tier is the whole set, so a claim fails only when it is
        // empty.
        assert!(idle.claim(0b0010, &idle.unparkers, &mut Near::Mask(0b1100)));
        assert!(!idle.claim(0b0010, &idle.unparkers, &mut Near::Mask(0b1100)));
        assert_eq!(idle.set.load(Ordering::Relaxed), 0);
    }

    /// A preferred worker in a blocking wait gives way to the lowest published
    /// worker when that one does not wait. Otherwise the preferred one wins.
    #[test]
    fn test_claim_prefers_a_spinning_lowest_worker_over_a_waiting_near_one() {
        let parkers: Vec<Parker> = (0..4).map(|_| Parker::new()).collect();
        let idle = Idle::new(parkers.iter().map(Parker::unparker).collect());
        let claim = |near: u64| {
            idle.set.store(0b1111, Ordering::Relaxed);
            assert!(idle.claim(0b1111, &idle.unparkers, &mut Near::Mask(near)));
            let claimed = !idle.set.load(Ordering::Relaxed) & 0b1111;
            idle.set.store(0, Ordering::Relaxed);
            claimed.trailing_zeros()
        };

        // Nobody waits: the preferred worker.
        assert_eq!(claim(0b1100), 2);

        // The preferred worker waits and the lowest spins: the lowest.
        let two = parkers[2].arm_ring(parkers[2].observe());
        assert!(idle.unparkers[2].is_waiting());
        assert_eq!(claim(0b1100), 0);

        // Both wait: the preferred worker, whose wake clears its waiter bit.
        let zero = parkers[0].arm_ring(parkers[0].observe());
        assert_eq!(claim(0b1100), 2);
        assert!(!idle.unparkers[2].is_waiting());
        drop(two);

        // The lowest is itself preferred, or nothing is: the lowest.
        assert_eq!(claim(0b0011), 0);
        assert_eq!(claim(0), 0);
        drop(zero);
    }

    /// A thread outside the pool looks up its CPU only when the idle set
    /// holds two or more workers that are not all homed together, and at
    /// most once per push.
    #[test]
    fn test_foreign_preference_looks_up_only_when_it_matters() {
        // The thread runs on CPU 1, which homes workers 2 and 3.
        let _cpu = placement_tests::on_cpu(1);
        let map = WorkerMap::fake(&[2, 2]).unwrap();
        let mut near = Near::Cpu(&map);
        assert_eq!(near.resolve(0b0100), 0);
        assert_eq!(near.resolve(0b0011), 0);
        assert_eq!(near.resolve(0b1100), 0);
        assert!(matches!(near, Near::Cpu(_)));
        assert_eq!(near.resolve(0b0101), 0b1100);
        assert!(matches!(near, Near::Mask(0b1100)));

        // The lookup is cached for the rest of the push.
        let _elsewhere = placement_tests::on_cpu(0);
        assert_eq!(near.resolve(0b0101), 0b1100);
    }

    /// A claim from outside the pool that skipped the lookup on a stale idle
    /// set of one home looks its CPU up on the retry, once the current set
    /// holds workers of two homes.
    #[test]
    fn test_foreign_claim_looks_up_on_retry() {
        // The thread runs on CPU 1, which homes workers 2 and 3.
        let _cpu = placement_tests::on_cpu(1);
        let (pool, _parkers) = Pool::with_map(4, WorkerMap::fake(&[2, 2]));
        let idle = pool.idle();
        idle.set.store(0b0111, Ordering::Relaxed);
        let mut near = Near::of(pool.map().unwrap(), None);
        assert!(idle.claim(0b0011, &idle.unparkers, &mut near));
        assert!(matches!(near, Near::Mask(0b1100)));
        assert_eq!(idle.set.load(Ordering::Relaxed), 0b0011);
        idle.set.store(0, Ordering::Relaxed);
    }

    /// A pool worker's push prefers its peers, a foreign push its CPU, and a
    /// pool whose map a refused home disabled has no map to prefer by.
    #[test]
    fn test_disabled_map_prefers_no_worker() {
        let (pool, _parkers) = Pool::with_map(4, WorkerMap::fake(&[2, 2]));
        let map = pool.map().unwrap();
        assert!(matches!(Near::of(map, Some(3)), Near::Mask(0b1100)));
        assert!(matches!(Near::of(map, None), Near::Cpu(_)));
        pool.refuse_home(0);
        assert!(pool.map().is_none());
    }

    /// A push into the global queue of a pool with a map carries its pusher's
    /// preference to the claim: a pool worker's push, offer, overflow, or push
    /// past a thief's claim claims its parked peer ahead of the lower workers,
    /// and a pair claims both of its peers.
    #[test]
    fn test_global_pushes_claim_the_pushers_peers() {
        /// End every park of `parked` and return the counts their claims
        /// brought.
        fn settle(pool: &Pool, parked: &mut [Searcher<'_>]) {
            pool.close();
            for searcher in parked.iter_mut() {
                searcher.finish_park();
            }
            for searcher in parked.iter_mut() {
                searcher.leave_search();
            }
            assert_eq!(pool.idle().search_count(), 0);
        }

        /// Run `push` as worker three of a pool whose workers 0-1 and 2-3
        /// share a domain, with the others parked, and check that it claims
        /// worker two alone. The thread runs on CPU 0, in the other domain,
        /// so a push that dropped its pusher would prefer worker zero. `push`
        /// gets worker zero's and worker three's run queues and returns its
        /// tasks.
        fn claims_worker_two(
            push: impl FnOnce(&Pool, &mut Ready, &mut Ready, &Tasks) -> Vec<Task>,
        ) {
            let _cpu = placement_tests::on_cpu(0);
            let set = Tasks::new(1);
            let (pool, _parkers) = Pool::with_map(4, WorkerMap::fake(&[2, 2]));
            let mut readies: Vec<Ready> = (0..4).map(|index| ready(&pool, index)).collect();
            let mut parked: Vec<Searcher<'_>> =
                (0..3).map(|index| Searcher::new(&pool, index)).collect();
            for (searcher, ready) in parked.iter_mut().zip(&readies) {
                assert_eq!(searcher.prepare_park(ready), Park::Wait);
            }
            let (low, high) = readies.split_at_mut(3);
            let tasks = push(&pool, &mut low[0], &mut high[0], &set);
            assert!(notified(&pool, 2));
            assert!(!notified(&pool, 0) && !notified(&pool, 1));
            assert!(pool.idle().is_idle(0) && pool.idle().is_idle(1));
            settle(&pool, &mut parked);
            for ready in &mut readies {
                ready.discard();
            }
            for task in tasks {
                task.clear();
            }
        }

        /// Fill worker three's run queue `ready`, and return the tasks.
        fn fill(ready: &mut Ready, set: &Tasks) -> Vec<Task> {
            (0..CAPACITY)
                .map(|_| {
                    let (task, runnable) = task(set);
                    queue(ready, runnable);
                    task
                })
                .collect()
        }

        // A push into the global queue.
        claims_worker_two(|pool, _, _, set| {
            let (single, runnable) = task(set);
            pool.inject(runnable, Some(3));
            vec![single]
        });

        // An offer of the runnables worker three stole from worker zero.
        claims_worker_two(|pool, zero, three, set| {
            let tasks = stage_stolen(pool, set, zero, 3, three, 8);
            pool.offer(three, 3);
            assert_eq!(three.stolen(), 0);
            tasks
        });

        // A push into worker three's full run queue moves half of it.
        claims_worker_two(|pool, _, three, set| {
            let mut tasks = fill(three, set);
            let (last, runnable) = task(set);
            pool.enqueue(three, 3, runnable);
            assert_eq!(three.len(), CAPACITY - HALF);
            tasks.push(last);
            tasks
        });

        // A push into worker three's full run queue while a thief holds a
        // claim on it moves only the new runnable.
        claims_worker_two(|pool, _, three, set| {
            let mut tasks = fill(three, set);
            let claim = pool.queue(3).hold_claim(HALF as u32);
            let (last, runnable) = task(set);
            pool.enqueue(three, 3, runnable);
            for runnable in pool.queue(3).finish_claim(claim) {
                runnable.discard();
            }
            tasks.push(last);
            tasks
        });

        // Workers 0-1 and 2-4 share a domain. Worker four pushes a pair.
        let set = Tasks::new(1);
        let (pool, _parkers) = Pool::with_map(5, WorkerMap::fake(&[2, 3]));
        let readies: Vec<Ready> = (0..4).map(|index| ready(&pool, index)).collect();
        let mut parked: Vec<Searcher<'_>> =
            (0..4).map(|index| Searcher::new(&pool, index)).collect();
        for (searcher, ready) in parked.iter_mut().zip(&readies) {
            assert_eq!(searcher.prepare_park(ready), Park::Wait);
        }
        let (first_task, first) = task(&set);
        let (second_task, second) = task(&set);
        pool.inject_pair(first, second, Some(4));
        assert!(notified(&pool, 2) && notified(&pool, 3));
        assert!(pool.idle().is_idle(0) && pool.idle().is_idle(1));
        settle(&pool, &mut parked);
        first_task.clear();
        second_task.clear();
    }
}

#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use super::{
        tests::{WakePoint, clear_wake_hooks, on_wake_point},
        *,
    };
    use crate::iouring::{
        engine::park::Parker,
        sched::{
            pool::{Pool, tests::pool},
            task::{AfterPoll, Runnable, Task, tests::refs},
            tasks::Tasks,
        },
    };
    use loom::{cell::Cell, thread};
    use std::{rc::Rc, sync::Arc};

    /// A pool of `workers` workers with no runner, and the parker of worker
    /// `index`. The other parkers are dropped, so only that worker waits.
    fn pool_with_parker(workers: usize, index: usize) -> (Pool, Parker) {
        let (pool, mut parkers) = Pool::new(workers);
        (pool, parkers.swap_remove(index))
    }

    /// Runs of the tasks a model queues: per task and in all, with a
    /// condition variable for an owner that blocks until enough have run.
    struct Runs {
        /// Polls of each task.
        each: Vec<AtomicUsize>,
        /// Polls of all tasks.
        all: loom::sync::Mutex<usize>,
        /// Signalled on every poll.
        ran: loom::sync::Condvar,
    }

    impl Runs {
        /// No runs yet of `tasks` tasks.
        fn new(tasks: usize) -> Arc<Self> {
            Arc::new(Self {
                each: (0..tasks).map(|_| AtomicUsize::new(0)).collect(),
                all: loom::sync::Mutex::new(0),
                ran: loom::sync::Condvar::new(),
            })
        }

        /// Polls of all tasks so far.
        fn total(&self) -> usize {
            *self.all.lock().unwrap()
        }

        /// Block until `count` polls have run.
        fn wait(&self, count: usize) {
            let mut all = self.all.lock().unwrap();
            while *all < count {
                all = self.ran.wait(all).unwrap();
            }
        }

        /// Whether every task ran exactly once.
        fn exactly_once(&self) -> bool {
            self.each
                .iter()
                .all(|runs| runs.load(Ordering::Relaxed) == 1)
        }
    }

    /// Queue tasks `range` of `runs` in `ready` through `Pool::enqueue`, as a
    /// worker's own wakes do, so a push that leaves [`KICK`] queued kicks.
    /// Each task completes on its first poll, recording it.
    fn enqueue_runs(
        pool: &Arc<Pool>,
        set: &Tasks,
        ready: &mut Ready,
        runs: &Arc<Runs>,
        range: std::ops::Range<usize>,
    ) -> Vec<Task> {
        queue_runs(pool, set, ready, runs, range, false)
    }

    /// Queue tasks as [`enqueue_runs`] does, through
    /// `Pool::enqueue_spawned`, as a spawn does, if `spawned` is set.
    fn queue_runs(
        pool: &Arc<Pool>,
        set: &Tasks,
        ready: &mut Ready,
        runs: &Arc<Runs>,
        range: std::ops::Range<usize>,
        spawned: bool,
    ) -> Vec<Task> {
        range
            .map(|index| {
                let runs = runs.clone();
                let future = std::future::poll_fn(move |_| {
                    runs.each[index].fetch_add(1, Ordering::Relaxed);
                    *runs.all.lock().unwrap() += 1;
                    runs.ran.notify_all();
                    std::task::Poll::Ready(())
                });
                let (task, runnable) = Task::new(future, set, Arc::downgrade(pool));
                assert!(set.insert(task.clone()).is_ok());
                if spawned {
                    pool.enqueue_spawned(ready, 0, runnable);
                } else {
                    pool.enqueue(ready, 0, runnable);
                }
                task
            })
            .collect()
    }

    /// Poll every runnable in `ready`, the calling worker's run queue. The
    /// poll that completes the last task of `runs` notifies every worker of
    /// `pool`, so none waits for work that no longer exists.
    fn run_queued(pool: &Pool, set: &Tasks, ready: &mut Ready, runs: &Runs) {
        while let Some(runnable) = ready.pop() {
            match runnable.poll(set.id()) {
                AfterPoll::Retire(task) => drop(set.remove(&task)),
                _ => panic!("a model task completes on its first poll"),
            }
            if runs.total() == runs.each.len() {
                for worker in 0..pool.workers() as u32 {
                    pool.mailbox(worker).unparker.unpark();
                }
            }
        }
    }

    /// Run worker `index` of `pool`, whose word `parker` owns, through the
    /// drive loop's search, park and retry until every task of `runs` has
    /// run: search while holding a count, then publish and look, running
    /// whatever either finds, and otherwise wait for a wake.
    fn search_until_done(
        pool: &Pool,
        set: &Tasks,
        searcher: &mut Searcher<'_>,
        parker: &Parker,
        index: u32,
        runs: &Runs,
    ) {
        let mut ready = pool.queue(index).owner();
        while runs.total() < runs.each.len() {
            let seen = parker.observe();
            if searcher.search(&mut ready) || searcher.publish_and_look(&mut ready) {
                searcher.leave_search();
                run_queued(pool, set, &mut ready, runs);
                continue;
            }
            if runs.total() < runs.each.len() {
                parker.park(seen, None);
            }
            searcher.finish_park();
        }
    }

    /// Check what every model leaves behind: each task ran exactly once, the
    /// search count and idle bits are restored, the owner's run queue is
    /// empty, and only the set's reference to each task remains.
    fn check_done(pool: &Pool, runs: &Runs, owner: &Ready, tasks: Vec<Task>) {
        assert!(runs.exactly_once());
        assert_eq!(pool.idle().searching.load(Ordering::Relaxed), 0);
        assert_eq!(pool.idle().set.load(Ordering::Relaxed), 0);
        assert!(owner.is_empty());
        for task in tasks {
            assert_eq!(refs(&task), 1);
        }
    }

    /// A searcher's released claim reaches the last return of a search count.
    /// Worker zero queued four runnables while both peers held counts, so its
    /// kicks left the backlog to them. Worker one steals and returns its count
    /// while worker two parks. If worker one still holds its count, its return
    /// must wake worker two. Otherwise worker two's last look must see what
    /// the released claim left and search rather than wait. A lost handoff
    /// leaves worker two waiting, which loom reports as a deadlock.
    ///
    /// Only four operations take part in that handoff: the claim release (an
    /// exchange on the victim's head), the thief's count return in
    /// `Searcher::end_search` (a Release decrement, then a kick when it was
    /// the last), the parking worker's count return and fence in
    /// `Searcher::prepare_park`, and its look at the other run queues with the
    /// search it starts. This model starts from a backlog behind two held
    /// counts with its owner blocked, and explores every interleaving of those
    /// operations with no preemption bound, the parking worker's wait and wake
    /// included. The task loop model
    /// `test_search_return_publishes_the_steal_to_the_last_return` reaches the
    /// same handoff through whole worker loops, within a preemption bound and
    /// after a steal of one runnable. Weakening the Release in
    /// `Searcher::end_search` to Relaxed makes this model deadlock.
    /// `test_search_continues_to_the_last_stealable_runnable` covers the
    /// search, retry, execution and next park that follow.
    #[test]
    fn test_last_search_return_observes_a_released_claim() {
        loom::model(|| {
            let (pool, parker) = pool_with_parker(3, 2);
            let pool = std::sync::Arc::new(pool);
            let set = Tasks::new(1);
            let mut owner = pool.queue(0).owner();
            let tasks: Vec<_> = (0..4)
                .map(|_| {
                    let (task, runnable) = Task::new(
                        std::future::pending::<()>(),
                        &set,
                        std::sync::Arc::downgrade(&pool),
                    );
                    pool.enqueue(&mut owner, 0, runnable);
                    task
                })
                .collect();

            // Model both peers holding counts after empty searches. Neither
            // peer published an idle bit for the enqueues above to claim.
            pool.idle().searching.store(2, Ordering::Relaxed);
            let thief = thread::spawn({
                let pool = pool.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    searcher.searching = true;
                    assert!(pool.steal(1, 0, &mut ready));
                    searcher.leave_search();
                    ready.discard();
                }
            });

            let last = thread::spawn({
                let pool = pool.clone();
                move || {
                    let mut ready = pool.queue(2).owner();
                    let mut searcher = Searcher::new(&pool, 2);
                    searcher.searching = true;
                    let seen = parker.observe();

                    match searcher.prepare_park(&ready) {
                        // Worker one's return, if still to come, must wake it.
                        Park::Wait => {
                            parker.park(seen, None);
                            searcher.finish_park();
                        }
                        // A search may still lose to a claim, but it is the
                        // worker's own retry rather than a wait.
                        Park::Search => {}
                        Park::Run => panic!("the global queue is empty"),
                    }

                    searcher.leave_search();
                    ready.discard();
                }
            });

            thief.join().unwrap();
            last.join().unwrap();
            assert_eq!(pool.idle().searching.load(Ordering::Relaxed), 0);
            owner.discard();

            for task in tasks {
                assert_eq!(refs(&task), 1);
                task.clear();
            }
        });
    }

    /// A worker's last look before parking finds a lone runnable that a spawn
    /// queued, which a claim can take, while its owner pops it.
    ///
    /// The pop's exchange and the claim's arbitrate, so the runnable is taken
    /// exactly once, and the parking worker searches or waits without leaving a
    /// search count or an idle bit behind.
    #[test]
    fn test_parking_look_and_owner_pop_race_for_a_lone_runnable() {
        loom::model(|| {
            let pool = std::sync::Arc::new(pool(2));
            let set = Tasks::new(1);
            let mut owner = pool.queue(0).owner();
            let (task, runnable) = Task::new(
                std::future::pending::<()>(),
                &set,
                std::sync::Arc::downgrade(&pool),
            );

            // A lone push kicks no worker.
            pool.enqueue_spawned(&mut owner, 0, runnable);

            let parker = thread::spawn({
                let pool = pool.clone();
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    let mut stolen = Vec::new();
                    match searcher.prepare_park(&ready) {
                        Park::Search => {
                            if searcher.search(&mut ready) {
                                stolen.extend(std::iter::from_fn(|| ready.pop()));
                            }

                            searcher.leave_search();
                        }
                        Park::Wait => searcher.finish_park(),
                        Park::Run => panic!("the global queue is empty"),
                    }

                    stolen
                }
            });

            let mut taken: Vec<Runnable> = owner.pop().into_iter().collect();
            taken.extend(parker.join().unwrap());
            assert_eq!(taken.len(), 1, "the lone runnable is taken exactly once");
            assert_eq!(pool.idle().searching.load(Ordering::Relaxed), 0);
            assert_eq!(pool.idle().set.load(Ordering::Relaxed), 0);
            task.clear();

            for runnable in taken {
                runnable.discard();
            }
        });
    }

    /// Stealing continues through the search count protocol to the last
    /// stealable runnable.
    ///
    /// Worker zero queued four runnables as wakes do, while both peers held
    /// search counts, so its kicks left them to the peers, and it blocks as in
    /// a long poll until three have run, which only the peers can do, and then
    /// runs the last, which no steal takes alone. Worker one searches once,
    /// taking half the backlog, returns its count and runs what it took. Worker
    /// two searches, parks and retries as the drive loop does. Whichever of
    /// them returns the last count either finds what is still stealable in its
    /// last look or wakes the other, so worker two takes it. A lost handoff
    /// leaves worker two parked and worker zero blocked, which loom reports as
    /// a deadlock. Every task runs exactly once, and the search counts and idle
    /// bits are restored.
    #[test]
    fn test_search_continues_to_the_last_stealable_runnable() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parker) = pool_with_parker(3, 2);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(4);
            let mut owner = pool.queue(0).owner();
            pool.idle().searching.store(2, Ordering::Relaxed);
            let tasks = enqueue_runs(&pool, &set, &mut owner, &runs, 0..4);

            let first = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    searcher.searching = true;
                    let _ = searcher.search(&mut ready);
                    searcher.leave_search();
                    run_queued(&pool, &set, &mut ready, &runs);
                }
            });

            let last = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 2);
                    searcher.searching = true;
                    search_until_done(&pool, &set, &mut searcher, &parker, 2, &runs);
                }
            });

            runs.wait(3);
            run_queued(&pool, &set, &mut owner, &runs);
            first.join().unwrap();
            last.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A spawn's lone push races a worker's last look before parking, then two
    /// wakes reach the kick threshold.
    ///
    /// The lone runnable may stay with its owner, which takes it back unless
    /// the parking worker's look stole it first. The backlog of two must then
    /// be taken or offered: the owner blocks as in a long poll until one of
    /// them has run on the other worker, which searches, parks and retries as
    /// the drive loop does. A backlog left behind with the other worker parked
    /// deadlocks, which loom reports. Every task runs exactly once, and the
    /// search count and idle bits are restored.
    #[test]
    fn test_lone_push_racing_the_last_look_then_a_kick() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(|| {
            let (pool, parker) = pool_with_parker(2, 1);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(3);
            let parking = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 1);
                    search_until_done(&pool, &set, &mut searcher, &parker, 1, &runs);
                }
            });

            let mut owner = pool.queue(0).owner();
            let mut tasks = queue_runs(&pool, &set, &mut owner, &runs, 0..1, true);
            run_queued(&pool, &set, &mut owner, &runs);
            tasks.extend(enqueue_runs(&pool, &set, &mut owner, &runs, 1..3));
            runs.wait(2);
            run_queued(&pool, &set, &mut owner, &runs);
            parking.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A lone runnable that a wake queued stays with its owner, whose pop races
    /// the other worker's search and look.
    ///
    /// Those refuse it, take no count for it, and leave the worker parked until
    /// the last run wakes it. The owner's pop gets the runnable, so it runs
    /// exactly once, and no count or idle bit is left behind. A refused
    /// runnable that left a count held, or a worker that waited for it with no
    /// wake, fails the final checks or deadlocks.
    #[test]
    fn test_owner_pop_races_the_look_at_a_woken_lone_runnable() {
        loom::model(|| {
            let (pool, parker) = pool_with_parker(2, 1);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(1);
            let mut owner = pool.queue(0).owner();
            let tasks = enqueue_runs(&pool, &set, &mut owner, &runs, 0..1);

            let thief = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 1);
                    search_until_done(&pool, &set, &mut searcher, &parker, 1, &runs);
                }
            });

            run_queued(&pool, &set, &mut owner, &runs);
            runs.wait(1);
            thief.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A new task's first runnable that a spawn queued alone behind a long poll
    /// is stealable.
    ///
    /// The other worker's look takes a count for it and steals it, and its
    /// owner blocks until it has run, so only that steal can run it, and a
    /// runnable left queued would deadlock. The runnable runs exactly once, and
    /// the search count and idle bits are restored.
    #[test]
    fn test_spawned_lone_runnable_is_stolen() {
        loom::model(|| {
            let (pool, parker) = pool_with_parker(2, 1);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(1);
            let mut owner = pool.queue(0).owner();
            let tasks = queue_runs(&pool, &set, &mut owner, &runs, 0..1, true);

            let thief = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 1);
                    search_until_done(&pool, &set, &mut searcher, &parker, 1, &runs);
                }
            });

            runs.wait(1);
            thief.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A kick races a look that refuses a lone runnable that a wake queued.
    ///
    /// The other worker's search and look refuse it, taking no count for it,
    /// while the owner, blocked as in a long poll until one runnable has run
    /// elsewhere, pushes a second one. That push's kick can find the worker's
    /// count of a failed search held, or claim the worker parked after its
    /// look. Either way the worker searches with exactly one count and takes a
    /// runnable, so the owner resumes. A count left held for the lone runnable
    /// would suppress the kick, and a lost handoff leaves the worker parked and
    /// the owner blocked, which loom reports as a deadlock, while a second
    /// count or a leaked one fails the final checks. The owner then runs what
    /// is left, racing the worker's next search and look.
    #[test]
    fn test_kick_races_a_look_that_refuses_a_woken_lone_runnable() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parker) = pool_with_parker(2, 1);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(2);
            let mut owner = pool.queue(0).owner();
            let mut tasks = enqueue_runs(&pool, &set, &mut owner, &runs, 0..1);

            let thief = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 1);
                    search_until_done(&pool, &set, &mut searcher, &parker, 1, &runs);
                }
            });

            tasks.extend(enqueue_runs(&pool, &set, &mut owner, &runs, 1..2));
            runs.wait(1);
            run_queued(&pool, &set, &mut owner, &runs);
            runs.wait(2);
            thief.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A count taken by the exchange in the look of [`Searcher::prepare_park`]
    /// hands on what its steal left. Worker zero queued four runnables as wakes
    /// do, before its peers started, so its kicks found nobody, and it blocks
    /// as in a long poll until three ran elsewhere, then runs the last, which
    /// no steal takes alone. Worker one publishes and looks once, takes a
    /// count by that exchange and steals two, then returns its count, runs
    /// what it took and stops, as a worker that enters a long poll would.
    /// Worker two searches, parks and retries. If it parked on worker one's
    /// count, the return of that last count must wake it. Otherwise the
    /// remainder stays queued with every worker blocked, which loom reports as
    /// a deadlock.
    ///
    /// Worker one's look loads the count before its exchange takes it, and
    /// loom does not move such an exchange ahead of a load of another thread
    /// that it scheduled earlier. The owner blocks before either worker runs,
    /// and worker one is spawned first, so loom's first schedule runs worker
    /// one's exchange before worker two starts. Backtracking then moves worker
    /// two's scan and park, which read what worker one writes, between worker
    /// one's exchange and its return, where worker two parks on worker one's
    /// count. Skipping the kick of that count's last return makes this model
    /// deadlock.
    #[test]
    fn test_count_taken_in_a_look_hands_on_its_remainder() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parker) = pool_with_parker(3, 2);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(4);
            let mut owner = pool.queue(0).owner();
            let tasks = enqueue_runs(&pool, &set, &mut owner, &runs, 0..4);

            // Worker one looks once, steals with the count its look took, and
            // stops as for a long poll.
            let first = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    if searcher.publish_and_look(&mut ready) {
                        searcher.leave_search();
                        run_queued(&pool, &set, &mut ready, &runs);
                    } else {
                        searcher.finish_park();
                    }
                }
            });

            // Worker two searches, parks and retries as the drive loop does.
            let last = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 2);
                    search_until_done(&pool, &set, &mut searcher, &parker, 2, &runs);
                }
            });

            // The owner blocks as in a long poll until three ran elsewhere.
            runs.wait(3);
            run_queued(&pool, &set, &mut owner, &runs);
            first.join().unwrap();
            last.join().unwrap();

            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A kick whose claim fails looks again for a worker that published since.
    /// Worker one publishes and looks before any work exists, and its wait then
    /// returns for a reason of its own, as for its I/O, so it withdraws without
    /// searching. Worker zero queues two runnables, whose second push kicks
    /// and can find only worker one's bit, and blocks as in a long poll until
    /// one of them ran elsewhere, then runs the rest. Worker two searches,
    /// parks and retries, and can park on the kick's reservation after the
    /// claim failed. If the kick returned that count without looking again,
    /// worker two would stay parked with worker zero blocked, which loom
    /// reports as a deadlock.
    ///
    /// The kick loads the count and the idle set before its exchanges on them,
    /// and loom does not move such an exchange ahead of a load of another
    /// thread that it scheduled earlier. The kick runs on the main thread,
    /// which loom's first schedule runs until it blocks, so the kick comes
    /// before the workers' loads. Backtracking then moves worker one's
    /// publication ahead of the kick's look at the idle set and its withdrawal
    /// between that look and the claim, since loom explores another thread's
    /// write between a load and the exchange that follows it, and worker two's
    /// park after the kick's reservation. Returning after a failed claim
    /// without looking again makes this model deadlock.
    #[test]
    fn test_failed_claim_looks_again_for_a_later_publication() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parker) = pool_with_parker(3, 2);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(2);
            let mut owner = pool.queue(0).owner();

            // Worker one parks once and withdraws without waiting, as for its
            // I/O, unless its look saw the backlog and sent it to search.
            let busy = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    match searcher.prepare_park(&ready) {
                        Park::Wait => searcher.finish_park(),
                        Park::Search => {
                            if searcher.search(&mut ready) {
                                searcher.leave_search();
                                run_queued(&pool, &set, &mut ready, &runs);
                            }
                        }
                        Park::Run => panic!("the global queue is empty"),
                    }
                }
            });

            // Worker two searches, parks and retries as the drive loop does.
            let last = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 2);
                    search_until_done(&pool, &set, &mut searcher, &parker, 2, &runs);
                }
            });

            // The owner's second push kicks. The owner then blocks as in a long
            // poll until one runnable ran elsewhere, and runs the rest.
            let tasks = enqueue_runs(&pool, &set, &mut owner, &runs, 0..2);
            runs.wait(1);
            run_queued(&pool, &set, &mut owner, &runs);
            runs.wait(2);
            busy.join().unwrap();
            last.join().unwrap();

            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// The wake of a push into the global queue whose claim fails looks again
    /// for a worker that published since. A push from outside the pool can
    /// find only worker zero's bit. Worker zero publishes and looks once: its
    /// look sees the push and withdraws, or it waits until the push claims it.
    /// It then runs the pushed runnable, whose work queues two runnables in
    /// worker zero's own run queue and blocks as in a long poll until one of
    /// them ran elsewhere. Worker one starts once the push is taken, so its
    /// looks never find the global queue nonempty, and searches, parks and
    /// retries as the drive loop does. While the push's reservation is held,
    /// its look waits without reading the run queues. If the push returned
    /// that count without looking again, worker one would stay parked with
    /// worker zero blocked, which loom reports as a deadlock.
    ///
    /// The push runs on the main thread, which loom's first schedule runs
    /// until it blocks, so the push's look at the idle set comes before
    /// worker zero publishes. Backtracking then moves worker zero's turn,
    /// from its publication to its long poll, ahead of that look, which can
    /// still read worker zero's withdrawn bit, since nothing orders the
    /// withdrawal before that relaxed load. The claim then fails, and
    /// backtracking moves worker one's park ahead of the push's return of its
    /// count, since that park reads the count. Returning after a failed claim
    /// without looking again makes this model deadlock.
    #[test]
    fn test_failed_global_claim_looks_again_for_a_later_publication() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(2);
        builder.check(|| {
            let (pool, parkers) = Pool::new(2);
            let mut parkers = parkers.into_iter();
            let (first, second) = (parkers.next().unwrap(), parkers.next().unwrap());
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(2);

            // Worker zero parks once, then runs the push and the work it queues.
            let owner = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut ready = pool.queue(0).owner();
                    let mut searcher = Searcher::new(&pool, 0);
                    let seen = first.observe();
                    match searcher.prepare_park(&ready) {
                        Park::Run => {}
                        Park::Wait => {
                            first.park(seen, None);
                            searcher.finish_park();
                        }
                        Park::Search => panic!("no run queue holds a backlog yet"),
                    }
                    searcher.leave_search();
                    pool.pop().expect("the push is queued").discard();

                    // Worker one searches, parks and retries as the drive loop
                    // does.
                    let last = thread::spawn({
                        let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                        move || {
                            let mut searcher = Searcher::new(&pool, 1);
                            search_until_done(&pool, &set, &mut searcher, &second, 1, &runs);
                        }
                    });

                    // The pushed runnable's second push kicks. It then blocks
                    // as in a long poll until one runnable ran elsewhere, and
                    // worker zero runs the rest.
                    let tasks = enqueue_runs(&pool, &set, &mut ready, &runs, 0..2);
                    runs.wait(1);
                    run_queued(&pool, &set, &mut ready, &runs);
                    runs.wait(2);
                    last.join().unwrap();
                    (ready, tasks)
                }
            });

            // The push can find only worker zero's bit.
            let (pushed, runnable) =
                Task::new(std::future::pending::<()>(), &set, Arc::downgrade(&pool));
            assert!(pool.push(runnable).is_ok());
            let (ready, tasks) = owner.join().unwrap();

            check_done(&pool, &runs, &ready, tasks);
            assert_eq!(refs(&pushed), 1);
            pushed.clear();
        });
    }

    /// A claimed worker returns the count its wake reserved only after that
    /// reservation. The claim's exchange releases the reservation and the
    /// worker's withdrawal acquires it, even when the worker withdraws before
    /// the wake unparks it. Every write to the count is a read-modify-write,
    /// which loom resolves to the newest value, so the count alone cannot
    /// show a return ordered before the reservation. A cell that the wake
    /// writes after its reservation, before its claim, and that the worker
    /// reads right after a withdrawal that found it claimed, checks the
    /// handshake instead: without it, loom reports the read as a causality
    /// violation.
    ///
    /// Worker one publishes and looks once while a push from outside the pool
    /// tries to claim it. Its look sees the push, or its wait returns for a
    /// reason of its own, as for its I/O. Either way it withdraws without
    /// waiting, so the push's unpark cannot order the read by another route.
    /// Only the push claims, and worker one publishes once, so each hook point
    /// is reached at most once. The hooks live in a thread local that every
    /// loom thread of an execution shares and that outlives executions, so
    /// each execution starts and ends by clearing them. Weakening the claim's
    /// release or the withdrawal's acquire to Relaxed makes the read a
    /// causality violation.
    #[test]
    fn test_claimed_withdrawal_follows_the_reservation() {
        loom::model(|| {
            clear_wake_hooks();
            let pool = Arc::new(pool(2));
            let set = Tasks::new(1);
            let reserved = Rc::new(Cell::new(false));
            on_wake_point(WakePoint::BeforeClaim, {
                let reserved = reserved.clone();
                move || reserved.set(true)
            });
            on_wake_point(WakePoint::AfterClaimedWithdrawal, move || {
                assert!(reserved.get(), "a claim follows its reservation");
            });

            // Worker one publishes and looks once, then withdraws without
            // waiting.
            let worker = thread::spawn({
                let pool = pool.clone();
                move || {
                    let ready = pool.queue(1).owner();
                    let mut searcher = Searcher::new(&pool, 1);
                    match searcher.prepare_park(&ready) {
                        Park::Run => {}
                        Park::Wait => searcher.finish_park(),
                        Park::Search => panic!("no run queue holds a backlog"),
                    }
                    searcher.leave_search();
                }
            });

            let (pushed, runnable) =
                Task::new(std::future::pending::<()>(), &set, Arc::downgrade(&pool));
            assert!(pool.push(runnable).is_ok());
            worker.join().unwrap();
            clear_wake_hooks();

            assert_eq!(pool.idle().searching.load(Ordering::Relaxed), 0);
            assert_eq!(pool.idle().set.load(Ordering::Relaxed), 0);
            pool.pop().expect("the push is queued").discard();
            assert_eq!(refs(&pushed), 1);
            pushed.clear();
        });
    }

    /// Two wakes that prefer the same worker claim distinct workers. One takes
    /// the preferred worker, and the other's exchange fails and retries with
    /// the set that remains, falling back to the lowest published worker,
    /// while the preferred worker's word may show a wait that a claim ends.
    #[test]
    fn test_preferred_claim_races_with_another_wake() {
        loom::model(|| {
            let parkers: Vec<Parker> = (0..3).map(|_| Parker::new()).collect();
            let idle = Arc::new(Idle::new(parkers.iter().map(Parker::unparker).collect()));
            idle.set.store(0b111, Ordering::Relaxed);
            idle.searching.store(2, Ordering::Relaxed);
            let other = thread::spawn({
                let idle = idle.clone();
                move || assert!(idle.claim(0b111, &idle.unparkers, &mut Near::Mask(0b100)))
            });
            let armed = parkers[2].arm_ring(parkers[2].observe());
            assert!(idle.claim(0b111, &idle.unparkers, &mut Near::Mask(0b100)));
            other.join().unwrap();
            drop(armed);

            // Exactly two distinct workers were claimed, and the counts stay
            // with them.
            let left = idle.set.load(Ordering::Relaxed);
            assert_eq!(left.count_ones(), 1);
            assert_eq!(idle.searching.load(Ordering::Relaxed), 2);
            idle.set.store(0, Ordering::Relaxed);
            idle.searching.store(0, Ordering::Relaxed);
        });
    }
}
