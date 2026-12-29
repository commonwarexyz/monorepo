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
//! [`Idle::notify_global`] or [`Idle::notify_global_n`]. A successful claim
//! clears that worker's idle bit and transfers a reserved search count, then
//! unparks the worker through the [`Unparker`] of its word that [`Idle`] holds.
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
//! before waiting on it in the io_uring ring. Otherwise, [`Parker::park`] arms
//! it after any unsuccessful spin and waits with a thread futex wait. Both
//! paths block only while the armed word still carries the sequence that the
//! worker's [`Parker`] observed before its last look, so an early unpark can
//! prevent blocking. After spinning or waiting, even if it did not block, the
//! worker ends its publication through [`Searcher::finish_park`] before user
//! code and keeps the count a claim brought.
//!
//! [`Driver::park`]: crate::iouring::engine::driver::Driver::park
//! [`Parker`]: crate::iouring::engine::park::Parker
//! [`Parker::park`]: crate::iouring::engine::park::Parker::park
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
//! A push into the global queue fences and claims the lowest published worker,
//! even while another worker searches, so a burst of spawns wakes a worker per
//! push while idle bits remain. A pair pushed together claims up to two workers
//! behind one fence ([`Idle::notify_global_n`]). A local push kicks when it
//! leaves [`KICK`] or more runnables, or when a task or root poll queues a
//! wake. A kick tries to wake a worker only while the search count is zero.
//! A lone spawn or in-poll wake is marked for a search or a look before
//! parking (see [`super::pool`]). A look treats an unmarked lone runnable as
//! no work and takes no count for it.
//!
//! The holder of a count finds the backlog or hands the duty on when it returns
//! the count, and further kicks are suppressed while that count is held. A wake
//! that finds no bit to claim returns the count it took. If that was the last
//! count, the wake fences and looks at the idle set again, since a kick the
//! count suppressed meanwhile may need a worker that published since.
//!
//! A worker returns its count before it runs user code: before every poll, the
//! root's included, before every nonempty batch of callbacks, and whenever it
//! goes round its loop again without parking, except to serve its own work
//! between two searches ([`Park::Search`]). The last count returned this way
//! hands the duty on. It fences and wakes a parked worker, as a kick does. A
//! worker whose search stole first looks at the global queue and then at every
//! run queue, its own included, and wakes nobody if none holds work a peer
//! could take. A runnable stolen alone would otherwise wait before its poll
//! while its thief wakes a worker for no queued work, and the count passed to
//! that worker would suppress other kicks. A worker whose claim ended an idle
//! wait of at least [`REST`] looks first as well ([`Searcher::waited`]), so the
//! runnable of a lone wake from outside the pool does not wait behind a wake
//! for no queued work. A count that ends otherwise, as by a take from the
//! global queue after a shorter wait, wakes a worker without looking, since
//! pushes there often come in streams, and a peer that is already up spares the
//! next push its wake.
//!
//! A search whose grace ends with nothing to take ([`Scan::Deferred`]) is
//! followed by another without a park between them, if no other count was held
//! when the searcher took its own. The owners it watched are likely to queue
//! more, and with its count returned each of their wakes would claim a worker.
//! The searcher checks the global queue in between, since a push there wakes
//! no unpublished worker. After [`LOOKS`] such searches it serves its own ring,
//! mailbox and timers before the next, count still held. A searcher that took
//! its count beside another publishes after its grace instead, and parks
//! behind that count if it is still held.
//!
//! A parking worker publishes its idle bit, returns its count without handing
//! it on, fences, and looks once more. A global runnable sends it back to work.
//! That look stops before the run queues, so a worker that returned the last
//! count withdraws and then hands the duty on as a last return does, unless a
//! claim brought it a count. That count stays held until the worker returns it
//! before user code.
//!
//! A held count makes the parking worker wait without reading the other run
//! queues, since that count's last return wakes a parked worker, this one
//! included, unless it finds no backlog. Otherwise a stealable backlog in
//! another run queue sends it to search. A thief whose claim holds room in the
//! parking worker's run queue holds a count, so that wait covers it as well.
//! Every exit of the drive loop, unwinding included, withdraws a live
//! publication and returns a held count before the worker destroys its root.
//!
//! ```text
//! push or kick                           parking worker i
//!   publish work (or hand on a search)     set bit i, return a held count
//!   fence(SeqCst)                          fence(SeqCst)
//!   kick: a count is held, return          global nonempty: withdraw
//!   no idle bit: return                      last count returned, unclaimed: kick
//!   reserve a count                          run
//!     kick: only if still zero             a count held: wait
//!   claim lowest bit                       stealable backlog: take the count
//!     success: unpark its worker             if zero, withdraw
//!     failure: return the reserved count       claimed: run, otherwise search
//!       last return: fence and retry       otherwise: wait
//!                                          wait: spin, or arm and attempt a wait,
//!                                            then withdraw, keeping a claim's count
//! ```
//!
//! Each side fences between its store and its loads, so one of them sees the
//! other's store. A kick that sees a count is covered by the fence after the
//! last return of a count. That fence, and the look or wake after it, follow
//! the kick. A push that sees no idle bit missed only workers that fence after
//! it and workers that were claimed or withdrew and run again. A worker that
//! fences after the push sees it in its last look. A push into the global queue
//! is therefore never left queued with every worker asleep. A run queue with
//! a backlog of [`KICK`] or more, or a lone marked runnable from an in-poll
//! wake, is searched or offered to a parked worker while it stays stealable.
//! A steal, a share taken from the global queue, or an overflow republishes
//! runnables unmarked, so one of those can be left queued alone behind a long
//! poll. A worker that waits because a count is held, without reading the run
//! queues, relies on that count's last return, which looks or kicks as above.
//!
//! A take queues its share without a kick. A look, or a last return, reads the
//! global queue's length before the run queues, so if it reads the length the
//! take left, or a later one, it sees the share. A worker that parked on a zero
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

use super::queues::{Patience, Queues, Ready, Scan};
use crate::iouring::engine::park::Unparker;
use std::{mem, thread, time::Duration};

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

/// Shortest idle wait after which a worker that a wake claimed looks for work
/// before it wakes another (see [`Searcher::waited`]). A shorter one, such as a
/// refused park or a spin that soon saw a notification, can be a gap in a
/// stream of pushes.
pub const REST: Duration = Duration::from_micros(10);

/// Searches that one call of [`Searcher::publish_and_look`] may make before
/// its worker serves its ring, mailbox and timers again. A thief that leaves
/// lone runnables to owners which keep replacing them can fail every search.
const LOOKS: usize = 8;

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

    /// Hand on the duty of the last search count, which the caller has just
    /// returned after a steal or an idle wait: wake a parked worker as
    /// [`Self::kick`] does, but only if `queues` hold work it could take.
    ///
    /// A push whose kick that count suppressed fenced before it read the count,
    /// so the look below sees the push or what became of it. A later push kicks
    /// for itself or finds a newer count, whose last return covers it.
    fn hand_on(&self, queues: &Queues) {
        // Pairs with the fences in `Self::kick` and `Searcher::prepare_park`,
        // as a kick's does, and orders the look below after the return.
        fence(Ordering::SeqCst);

        // Another count carries the duty, or nobody is parked. `kick_fenced`
        // checks both again, but the look reads every run queue.
        if self.searching.load(Ordering::Relaxed) != 0
            || self.set.load(Ordering::Relaxed) == 0
            || !queues.has_work()
        {
            return;
        }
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
            if self.claim(idle, targets) {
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
    /// The claimed worker inherits a count, as with [`Self::kick`]. The caller
    /// has published the push.
    pub fn notify_global(&self) {
        self.notify_global_n(1);
    }

    /// Wake up to `count` parked workers for a push into the global queue,
    /// as [`Self::notify_global`] wakes one, behind a single fence. Stops at
    /// the first attempt that finds no idle bit to claim. Each claimed worker
    /// inherits a count. The caller has published the push.
    pub fn notify_global_n(&self, count: usize) {
        // Pairs with the fence in `Searcher::prepare_park`, which a worker puts
        // between publishing its bit and its last look. Either the loads in
        // `Self::notify_global_fenced` see the bit, or that look sees the
        // length the push stored. The pair alone forbids both sides missing the
        // other's store, so the loads that follow need no ordering of their
        // own.
        fence(Ordering::SeqCst);
        for _ in 0..count {
            if !self.notify_global_fenced(&self.unparkers) {
                break;
            }
        }
    }

    /// One wake of [`Self::notify_global_n`] after its fence, through
    /// `targets`, the workers' unparkers in worker order. The caller has
    /// published the push and fenced. Returns whether it claimed a worker.
    fn notify_global_fenced(&self, targets: &[Unparker]) -> bool {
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
            if self.claim(idle, targets) {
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

    /// Claim the lowest worker in the idle set, starting from `idle`, and wake
    /// it through its unparker in `targets`, which are in worker order. The
    /// caller has reserved one search count. Success transfers it to the
    /// claimed worker, while failure leaves the caller obliged to return it
    /// through [`Self::undo_claim`].
    fn claim(&self, mut idle: u64, targets: &[Unparker]) -> bool {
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
            // Claim the lowest published worker.
            let index = idle.trailing_zeros();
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
    /// This worker is unpublished and holds a count to search. Its look
    /// observed a stealable backlog, or, from [`Searcher::publish_and_look`],
    /// every search failed. It then serves its own work and searches again,
    /// and keeps the count meanwhile unless a callback runs.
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
/// another drive turn without parking, unless [`Park::Search`] asked for that
/// turn.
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
    /// Whether the last return of the held count looks for work before it wakes
    /// a worker. A search that steals sets it, and so does an idle wait of at
    /// least [`REST`], for the count of the claim that ended it (see
    /// [`Self::waited`]). Cleared when a count is returned.
    look: bool,
    /// Whether the last search failed after a grace ([`Scan::Deferred`]), and
    /// the worker is not [`Self::second`], so another follows before the worker
    /// publishes.
    deferred: bool,
    /// Whether another worker held a search count when this one took its own.
    /// That holder already waits on the owners, so this one publishes after a
    /// grace, rather than search again. A hint: the park that follows rechecks
    /// the count and searches again if the other holder has left.
    second: bool,
    /// State of the xorshift generator that picks where each search starts.
    rng: u32,
    /// Whether this worker's searches leave lone runnables to their owners
    /// first.
    patience: Patience,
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
            look: false,
            deferred: false,
            second: false,
            // Zero is the generator's fixed point.
            rng: index + 1,
            patience: Patience::default(),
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
        self.deferred = false;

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
        let scan = self
            .queues
            .steal(self.index, start, &mut self.patience, ready);
        let deferred = scan == Scan::Deferred;
        if deferred && self.second {
            self.patience.calm();
        }
        self.deferred = deferred && !self.second;
        self.look |= scan == Scan::Stole;
        scan == Scan::Stole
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

        // Hold the count until the worker leaves searching or parks. Of workers
        // that pass the cap at once, only the first to add finds no other.
        self.second = self.idle.searching.fetch_add(1, Ordering::Relaxed) != 0;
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
    /// fences and wakes a parked worker to carry on the search, after a steal
    /// or an idle wait only if some queue still holds work.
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
        self.patience.calm();
        let look = mem::take(&mut self.look);
        let idle = self.idle;

        // Release publishes a successful steal's claim release and destination
        // tail before this worker can enter user code. Every count modification
        // is an RMW, so a later last return reads this release sequence and its
        // following fence acquires both queue updates. That fence can be in
        // `Idle::kick`, `Idle::hand_on`, `Idle::undo_claim`, or
        // `Searcher::prepare_park`. If this is the last return, both updates
        // already precede the fence below in this thread.
        if idle.searching.fetch_sub(1, Ordering::Release) == 1 {
            #[cfg(test)]
            tests::at_wake_point(tests::WakePoint::LastSearchReturn);

            // That was the last count, so wake a parked worker, if any, to carry
            // on the search. After a steal or an idle wait, first check that
            // something is left.
            if look {
                idle.hand_on(self.queues);
            } else {
                idle.kick();
            }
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
        // return is relaxed because it has nothing to publish. A worker that
        // stole returns its count before it pops what it took, and its run
        // queue is empty here, so a count still held comes from a search that
        // moved nothing or from a claim.
        let last =
            mem::take(&mut self.searching) && idle.searching.fetch_sub(1, Ordering::Relaxed) == 1;

        // The returned count takes its flag with it. A count this park's look
        // takes, or one a claim brings before `Self::waited` records the wait,
        // ended no rest. This also clears what a wait that no claim ended left
        // set.
        self.look = false;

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
        // delegates the same way. An unmarked lone runnable is no backlog,
        // so no count is held for it.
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

        // Search with the count taken above, the only one held.
        self.searching = true;
        self.second = false;
        Park::Search
    }

    /// Publish the worker idle and look once more, searching again whenever
    /// the look asks it to. A search that failed only after a grace, the one
    /// before this call included, is made again without publishing, unless
    /// another count was held when this worker took its own. Requires
    /// this worker's empty run queue and no live publication, as
    /// [`Self::prepare_park`] does.
    ///
    /// [`Park::Run`] leaves the worker unpublished with work observed or
    /// stolen, and possibly a held count. [`Park::Wait`] leaves it published
    /// for the caller to wait and then call [`Self::finish_park`], even if the
    /// wait does not block. [`Park::Search`] leaves it unpublished and holding
    /// a count after [`LOOKS`] failed searches, to serve its own work and
    /// search again.
    #[must_use]
    pub fn publish_and_look(&mut self, ready: &mut Ready) -> Park {
        // A search that finds nothing keeps its count, and the next publication
        // returns it. Another worker can pop or claim the backlog between the
        // look and the steal, so a failed scan must publish and look again.
        // Concurrent progress can require more than one retry. No retry follows
        // a publication that a wake claimed, so only the last publication of a
        // call can bring a claim's notification.
        for _ in 0..LOOKS {
            // After a grace, the owners are likely to queue more lone
            // runnables. A publication would return the count, so their next
            // wakes would claim a parked peer, or this worker. Search again
            // instead, unless a push went into the global queue, which wakes
            // no unpublished worker.
            let park = if !self.deferred {
                self.prepare_park(ready)
            } else if self.queues.global().is_empty() {
                Park::Search
            } else {
                Park::Run
            };
            if park != Park::Search {
                return park;
            }

            if self.search(ready) {
                return Park::Run;
            }
        }

        // The count stays held, so pushes still need not wake a peer, and the
        // caller returns it before it runs user code.
        Park::Search
    }

    /// Withdraw the worker's publication once its wait returns, before it runs
    /// any callback. A claim leaves the worker holding the count its wake took
    /// for it. Must also be called after a wait that did not block. Panics if
    /// there is no live publication.
    pub fn finish_park(&mut self) {
        self.withdraw();
    }

    /// Record that the wait which just ended lasted `waited`. If that is at
    /// least [`REST`] and a claim ended it, a last return of the claim's count
    /// looks for work before it wakes another worker. A worker that was idle so
    /// long shows no stream of pushes, so a peer woken for the next one would
    /// likely find nothing, and its wake would delay the poll of what this push
    /// queued.
    ///
    /// A wait that no claim ended brings no count for this to apply to.
    #[inline]
    pub fn waited(&mut self, waited: Duration) {
        self.look = self.searching && waited >= REST;

        // An owner that was busy before so long a wait may not be by now. Short
        // waits keep the record, since the workers of a busy pool park often.
        if waited >= REST {
            self.patience.reset();
        }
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
            self.second = self.idle.searching.load(Ordering::Relaxed) > 1;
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
        sched::{
            pool::{
                KICK, Pool,
                tests::{pool, push, ready, task},
            },
            queue::{CAPACITY, Push},
            queues::HALF,
            task::{Task, tests::queue},
            tasks::Tasks,
        },
    };
    use std::{
        cell::{Cell, RefCell},
        iter,
        rc::Rc,
    };

    impl Idle {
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
        /// In a search's return of the last count, before it looks or kicks.
        LastSearchReturn,
        /// In a thief's grace for a lone marked runnable, before it waits.
        Grace,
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

    /// Run `during` in every grace this thread waits, until
    /// [`clear_wake_hooks`], and count those graces in the returned cell.
    pub fn in_every_grace(during: impl Fn() + 'static) -> Rc<Cell<usize>> {
        fn arm(graces: Rc<Cell<usize>>, during: Rc<dyn Fn()>) {
            on_wake_point(WakePoint::Grace, move || {
                graces.set(graces.get() + 1);
                during();
                arm(graces, during);
            });
        }

        let graces = Rc::new(Cell::new(0));
        arm(graces.clone(), Rc::new(during));
        graces
    }

    /// Drop every hook this thread installed and has not run. Loom runs every
    /// thread of a model on one thread, across executions.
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
                pool.enqueue(ready, runnable);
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
        pool.inject_pair(first, second);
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

    /// Queue a new task's runnable alone with `part`, marked, as an in-poll
    /// wake does, without a kick.
    fn queue_lone(part: &Part, set: &Tasks) -> Task {
        let (task, runnable) = task(set);
        assert!(matches!(
            part.borrow_mut().1.push_marked(runnable),
            Push::Pushed(1)
        ));
        task
    }

    /// A thief whose owner replaces its lone marked runnable during every grace
    /// searches again without publishing, so no wake can claim it and its count
    /// keeps the parked peer asleep. It stops after [`LOOKS`] failed searches,
    /// count still held, to serve its own work, or once the global queue has
    /// some. Without a count of its own it publishes as usual.
    #[test]
    fn test_look_stops_after_lone_runnables_keep_moving() {
        let (pool, parts) = leaked(3);
        let set = Tasks::new(1);
        {
            let (parked, ready, _) = &mut *parts[2].borrow_mut();
            assert_eq!(parked.prepare_park(ready), Park::Wait);
        }

        // During every grace, worker one polls its lone runnable and wakes
        // another. The global queue gets one during the first of the second
        // look.
        let mut tasks = vec![queue_lone(&parts[1], &set)];
        let (pushed, runnable) = task(&set);
        tasks.push(pushed);
        let global = Cell::new(Some(runnable));
        let graces = in_every_grace({
            let part = parts[1].clone();
            let seen = Cell::new(0);
            move || {
                let ready = &mut part.borrow_mut().1;
                let runnable = ready.pop().unwrap();
                assert!(matches!(ready.push_marked(runnable), Push::Pushed(1)));

                seen.set(seen.get() + 1);
                if seen.get() == LOOKS + 2 {
                    assert!(pool.push(global.take().unwrap()).is_ok());
                }
            }
        });

        // A publication that saw the runnable would reach this hook.
        let published = Rc::new(Cell::new(false));
        on_wake_point(WakePoint::BeforeParkSearch, {
            let published = published.clone();
            move || published.set(true)
        });

        // The first search and each of the look's leave the runnable.
        let (thief, ready, _) = &mut *parts[0].borrow_mut();
        assert!(!thief.search(ready));
        assert_eq!(thief.publish_and_look(ready), Park::Search);
        assert_eq!(graces.get(), LOOKS + 1);
        assert!(!published.get());
        assert!(!pool.idle().is_idle(0));
        assert_eq!(pool.idle().search_count(), 1);
        assert!(!notified(pool, 2));

        // The push ends the second look after its first grace.
        assert_eq!(thief.publish_and_look(ready), Park::Run);
        assert_eq!(graces.get(), LOOKS + 2);
        assert!(thief.searching);
        thief.leave_search();
        pool.pop().unwrap().discard();

        // Both peers now hold counts, so the cap refuses the thief's search.
        let (parked, last, _) = &mut *parts[2].borrow_mut();
        parked.finish_park();
        let (owner, one, _) = &mut *parts[1].borrow_mut();
        assert!(owner.begin());
        assert!(!thief.search(ready));
        assert_eq!(thief.publish_and_look(ready), Park::Wait);
        thief.finish_park();

        clear_wake_hooks();
        owner.leave_search();
        parked.leave_search();
        release(pool, &mut [ready, one, last], tasks);
    }

    /// A worker that takes a count beside a thief waiting on owners does not
    /// wait on them too. After its grace it publishes and parks behind that
    /// thief's count. The thief's return hands the count on to it, and with the
    /// only count it then waits on the owners itself.
    #[test]
    fn test_second_searcher_parks_behind_a_waiting_thief() {
        let (pool, parts) = leaked(3);
        let set = Tasks::new(1);

        // During every grace, worker one polls its lone runnable and wakes
        // another.
        let tasks = vec![queue_lone(&parts[1], &set)];
        let graces = in_every_grace({
            let part = parts[1].clone();
            move || {
                let ready = &mut part.borrow_mut().1;
                let runnable = ready.pop().unwrap();
                assert!(matches!(ready.push_marked(runnable), Push::Pushed(1)));
            }
        });

        // Worker zero waits on worker one between its looks and keeps its
        // count. Worker two takes a second count, waits one grace, and parks.
        // Observations are checked after cleanup, so a failure reports instead
        // of aborting in the teardown of the grace hook.
        let (thief, ready, _) = &mut *parts[0].borrow_mut();
        let (second, last, _) = &mut *parts[2].borrow_mut();
        let first = (thief.search(ready), thief.publish_and_look(ready));
        let seen = graces.get();
        let parked = (second.search(last), second.publish_and_look(last));
        let behind = (
            graces.get() - seen,
            pool.idle().is_idle(2),
            pool.idle().search_count(),
        );

        // The thief's return claims worker two for the last count.
        thief.leave_search();
        second.finish_park();
        let took = second.searching;
        let promoted = (second.search(last), second.deferred);

        clear_wake_hooks();
        second.leave_search();
        let (_, one, _) = &mut *parts[1].borrow_mut();
        release(pool, &mut [ready, one, last], tasks);

        assert_eq!(first, (false, Park::Search));
        assert_eq!(parked, (false, Park::Wait));
        assert_eq!(behind, (1, true, 1));
        assert!(took);
        assert_eq!(promoted, (false, true));
    }

    /// Only a first searcher whose search goes on still expects lone runnables
    /// after a grace that ended with none, and waits another grace in a scan
    /// that meets nothing. A second searcher's next scan waits none, and
    /// neither does a new search.
    #[test]
    fn test_only_a_first_search_that_goes_on_expects_more() {
        let (pool, parts) = leaked(3);
        let set = Tasks::new(1);

        // During every grace, worker one polls its lone runnable and queues
        // nothing more.
        let mut tasks = vec![queue_lone(&parts[1], &set)];
        let graces = in_every_grace({
            let part = parts[1].clone();
            move || part.borrow_mut().1.discard()
        });

        // Worker zero takes the first count and worker two the second, and
        // each waits out a grace for a lone runnable of worker one.
        let (first, zero, _) = &mut *parts[0].borrow_mut();
        let (second, two, _) = &mut *parts[2].borrow_mut();
        let mut found = first.search(zero);
        tasks.push(queue_lone(&parts[1], &set));
        found |= second.search(two);
        let mut counts = vec![graces.get()];

        // Nothing is queued from here on. Worker zero's search goes on and
        // waits a grace, worker two's does not, and nor does a new search of
        // worker zero.
        found |= first.search(zero);
        counts.push(graces.get());
        found |= second.search(two);
        first.leave_search();
        found |= first.search(zero);
        counts.push(graces.get());

        clear_wake_hooks();
        first.leave_search();
        second.leave_search();
        let (_, one, _) = &mut *parts[1].borrow_mut();
        release(pool, &mut [zero, one, two], tasks);

        assert!(!found);
        assert_eq!(counts, [2, 3, 3]);
    }

    /// A thief takes the lone runnables after one that outlasted its grace at
    /// once, even after a short wait, but after a long one the next gets a
    /// grace again.
    #[test]
    fn test_long_wait_brings_the_grace_back() {
        let (pool, parts) = leaked(2);
        let set = Tasks::new(1);
        let (thief, ready, _) = &mut *parts[0].borrow_mut();
        let graces = in_every_grace(|| {});
        let mut tasks = Vec::new();
        for (waited, expected) in [
            (None, 1),
            (None, 0),
            (Some(REST - Duration::from_nanos(1)), 0),
            (Some(REST), 1),
        ] {
            if let Some(waited) = waited {
                assert_eq!(thief.prepare_park(ready), Park::Wait);
                thief.finish_park();
                thief.waited(waited);
            }

            tasks.push(queue_lone(&parts[1], &set));
            assert!(thief.search(ready));
            thief.leave_search();
            ready.discard();
            assert_eq!(graces.take(), expected, "after a wait of {waited:?}");
        }

        clear_wake_hooks();
        release(pool, &mut [], tasks);
    }

    /// The last return after a steal wakes a parked worker for a backlog the
    /// steal left in the thief's own run queue, or for a runnable in the global
    /// queue alone, and leaves it parked if the steal took a lone runnable and
    /// nothing else is queued.
    #[test]
    fn test_last_return_after_a_steal_wakes_only_for_work() {
        for (queued, global, wakes) in [(4, 0, true), (1, 1, true), (1, 0, false)] {
            let pool = pool(3);
            let set = Tasks::new(1);
            let (mut zero, mut one, two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
            let mut thief = Searcher::new(&pool, 1);
            let mut parked = Searcher::new(&pool, 2);

            // Worker one finds nothing and keeps its count, on which worker two
            // parks and which suppresses the kicks of worker zero's pushes.
            assert!(!thief.search(&mut one));
            assert_eq!(parked.prepare_park(&two), Park::Wait);
            let mut tasks: Vec<Task> = (0..queued)
                .map(|_| {
                    let (task, runnable) = task(&set);
                    pool.enqueue_spawned(&mut zero, runnable);
                    task
                })
                .collect();
            assert!(!notified(&pool, 2));

            // Worker one steals half, or the lone runnable, and worker zero
            // takes the rest, so no other run queue can hold work.
            assert!(thief.search(&mut one));
            zero.discard();

            // A push into the global queue has stored its length but not yet
            // woken a worker.
            for _ in 0..global {
                let (task, runnable) = task(&set);
                assert!(thief.queues.global().push(iter::once(runnable)).is_ok());
                tasks.push(task);
            }
            assert!(!notified(&pool, 2));

            thief.leave_search();
            assert_eq!(notified(&pool, 2), wakes);
            assert_eq!(pool.idle().search_count(), usize::from(wakes));

            parked.finish_park();
            parked.leave_search();
            assert_eq!(pool.idle().search_count(), 0);
            drop((thief, parked));
            release(&pool, &mut [&mut zero, &mut one], tasks);
        }
    }

    /// A worker that a push into the global queue claimed during an idle wait
    /// leaves the other worker parked if it took the only runnable. It wakes
    /// that worker if another runnable is queued, or if its wait was short.
    #[test]
    fn test_last_return_after_an_idle_wait_wakes_only_for_work() {
        let short = REST - Duration::from_nanos(1);
        for (waited, queued, wakes) in [(REST, 1, false), (REST, 2, true), (short, 1, true)] {
            let pool = pool(3);
            let set = Tasks::new(1);
            let (one, two) = (ready(&pool, 1), ready(&pool, 2));
            let mut claimed = Searcher::new(&pool, 1);
            let mut parked = Searcher::new(&pool, 2);

            // The first push claims worker one before worker two parks.
            assert_eq!(claimed.prepare_park(&one), Park::Wait);
            let mut tasks = vec![push(&pool, &set)];
            claimed.finish_park();
            claimed.waited(waited);
            pool.pop().expect("the push must be queued").discard();
            assert_eq!(parked.prepare_park(&two), Park::Wait);

            // A second push has stored its length but not yet woken a worker.
            for _ in 1..queued {
                let (task, runnable) = task(&set);
                assert!(claimed.queues.global().push(iter::once(runnable)).is_ok());
                tasks.push(task);
            }

            claimed.leave_search();
            assert_eq!(notified(&pool, 2), wakes);
            assert_eq!(pool.idle().search_count(), usize::from(wakes));

            parked.finish_park();
            parked.leave_search();
            assert_eq!(pool.idle().search_count(), 0);
            drop((claimed, parked));
            release(&pool, &mut [], tasks);
        }
    }

    /// The look after a long idle wait belongs to the count of the claim that
    /// ended it. A worker that found nothing returns that count in its next
    /// park, and the count of a claim it returns before that park's wait is
    /// recorded wakes the other worker without looking.
    #[test]
    fn test_park_ends_the_look_after_an_idle_wait() {
        let pool = pool(3);
        let set = Tasks::new(1);
        let (one, two) = (ready(&pool, 1), ready(&pool, 2));
        let mut claimed = Searcher::new(&pool, 1);
        let mut parked = Searcher::new(&pool, 2);

        // A push claims worker one after a long wait, and its runnable is gone
        // before worker one takes it, so worker one parks again.
        let mut tasks = Vec::new();
        for waited in [Some(REST), None] {
            assert_eq!(claimed.prepare_park(&one), Park::Wait);
            tasks.push(push(&pool, &set));
            claimed.finish_park();
            if let Some(waited) = waited {
                claimed.waited(waited);
            }
            pool.pop().expect("the push must be queued").discard();
        }

        // Nothing is queued, so only a return that does not look wakes worker
        // two.
        assert_eq!(parked.prepare_park(&two), Park::Wait);
        claimed.leave_search();
        let woke = notified(&pool, 2);

        parked.finish_park();
        parked.leave_search();
        drop((claimed, parked));
        release(&pool, &mut [], tasks);
        assert!(woke, "the second claim's count must wake without looking");
    }

    /// A push into the global queue claims the lowest published worker, and
    /// that worker inherits a search count. A second push claims the next even
    /// while that count is held, and each resumes as a second searcher. A kick
    /// claims nobody while a count is held, and the last count returned hands
    /// the duty on to the worker left parked.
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

        // Each claimed worker resumes with its count, beside the other's. The
        // first return is not the last, and the last wakes worker three.
        parked[0].finish_park();
        parked[1].finish_park();
        assert!(parked[0].searching && parked[0].second);
        assert!(parked[1].searching && parked[1].second);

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

    /// An ordinary push kicks when its run queue holds [`KICK`] runnables.
    /// A lone spawn stays available to peers already looking for work.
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
        pool.enqueue_spawned(&mut zero, runnable);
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

    /// A look that finds an unmarked lone runnable treats it as no work:
    /// neither the search nor the look keeps a count for it, and the worker
    /// parks with no wake coming, so the runnable waits for its owner.
    ///
    /// A worker parked this way holds no count, so a second push kicks and
    /// claims it. It resumes with the claim's count and searches with that one,
    /// and leaving the search returns the only count.
    #[test]
    fn test_kick_claims_a_worker_that_refused_an_unmarked_lone_runnable() {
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
    /// worker holding a count, and that worker's return wakes it. Either way it
    /// then holds the only count, so it searches as a first searcher, though
    /// its earlier search was a second.
    #[test]
    fn test_parker_seeing_a_backlog_delegates_or_searches() {
        for held in [true, false] {
            let pool = pool(3);
            let set = Tasks::new(1);
            let (mut zero, mut one, mut two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
            let mut holder = Searcher::new(&pool, 0);
            let mut searcher = Searcher::new(&pool, 1);

            // Worker zero keeps the count of a search that found nothing, and
            // worker one searches beside it as a second. In the second round,
            // worker zero then returns its count.
            assert!(!holder.search(&mut zero));
            assert!(!searcher.search(&mut one));
            assert!(searcher.second);
            if !held {
                holder.leave_search();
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

            // Either way, worker one holds the only count and steals the
            // backlog.
            assert!(searcher.searching && !searcher.second);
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
        assert_eq!(searcher.publish_and_look(ready), Park::Run);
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
        pool.idle().notify_global_fenced(&pool.idle().unparkers);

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
        pool.idle().notify_global_fenced(&pool.idle().unparkers);
        assert_eq!(notifications(unparker), before + 1);
        let (searcher, _, _) = &mut *parts[1].borrow_mut();
        searcher.finish_park();
        assert!(searcher.searching);

        // Returning that count leaves a clean idle state.
        searcher.leave_search();
        assert_eq!(pool.idle().search_count(), 0);
        assert!((0..2).all(|index| !pool.idle().is_idle(index)));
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
            pool::{Origin, Placed, Pool, tests::pool},
            task::{AfterPoll, Runnable, Task, tests::refs, with_root_poll},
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
        queue_runs(pool, set, ready, runs, range, Pool::enqueue)
    }

    /// Queue tasks as [`enqueue_runs`] does, using the given placement.
    fn queue_runs(
        pool: &Arc<Pool>,
        set: &Tasks,
        ready: &mut Ready,
        runs: &Arc<Runs>,
        range: std::ops::Range<usize>,
        enqueue: impl Fn(&Pool, &mut Ready, Runnable),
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
                enqueue(pool, ready, runnable);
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
            let park = if searcher.search(&mut ready) {
                Park::Run
            } else {
                searcher.publish_and_look(&mut ready)
            };
            match park {
                Park::Run => {
                    searcher.leave_search();
                    run_queued(pool, set, &mut ready, runs);
                    continue;
                }
                // As in the drive loop, the count stays held for the next
                // search.
                Park::Search => continue,
                Park::Wait => {}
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
    /// `Searcher::end_search` (a Release decrement, then, when it was the last,
    /// a look and a kick), the parking worker's count return and fence in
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
                    pool.enqueue(&mut owner, runnable);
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
                    assert!(searcher.search(&mut ready));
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

    /// A lone wake from a poll races the last return of a count whose search
    /// stole. Either the wake's push finds no count and kicks, or the return's
    /// look finds the wakee, so the parked worker is claimed, with one count,
    /// and steals it. Skipping the return's fence, or its look at the victim's
    /// run queue, leaves that worker parked.
    #[test]
    fn test_lone_wake_races_the_last_return_after_a_steal() {
        loom::model(|| {
            let pool = Arc::new(pool(3));
            let set = Tasks::new(1);
            let mut owner = pool.queue(0).owner();
            let mut one = pool.queue(1).owner();
            let mut two = pool.queue(2).owner();
            let new_task = || Task::new(std::future::pending::<()>(), &set, Arc::downgrade(&pool));

            // Worker two parks, and a lone spawn kicks nobody, so worker one
            // steals it with a count of its own.
            let mut parked = Searcher::new(&pool, 2);
            assert_eq!(parked.prepare_park(&two), Park::Wait);
            let (stolen, runnable) = new_task();
            pool.enqueue_spawned(&mut owner, runnable);
            let mut thief = Searcher::new(&pool, 1);
            assert!(thief.search(&mut one));

            let (woken, runnable) = new_task();
            let waker = thread::spawn({
                let pool = pool.clone();
                move || {
                    with_root_poll(|| {
                        assert!(matches!(
                            pool.place(&mut owner, Origin::Wake, runnable),
                            Placed::Local
                        ));
                    });
                    owner
                }
            });
            thief.leave_search();
            let mut owner = waker.join().unwrap();

            assert_eq!(pool.idle().set.load(Ordering::Relaxed), 0);
            parked.finish_park();
            assert!(parked.search(&mut two));
            parked.leave_search();
            assert_eq!(pool.idle().searching.load(Ordering::Relaxed), 0);

            for ready in [&mut owner, &mut one, &mut two] {
                ready.discard();
            }
            for task in [stolen, woken] {
                task.clear();
            }
        });
    }

    /// Takes from the global queue race the last return of a count whose search
    /// stole. The first take queues its share behind a lone runnable without a
    /// kick, which leaves a backlog, and the second empties the global queue.
    /// The return's look must find the global queue nonempty or that backlog,
    /// and wake the parked worker, which steals from it. Reading the run queues
    /// before the global queue's length can miss both and leaves that worker
    /// parked.
    #[test]
    fn test_takes_race_the_last_return_after_a_steal() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(|| {
            let pool = Arc::new(pool(3));
            let set = Tasks::new(1);
            let mut owner = pool.queue(0).owner();
            let mut one = pool.queue(1).owner();
            let mut two = pool.queue(2).owner();
            let new_task = || Task::new(std::future::pending::<()>(), &set, Arc::downgrade(&pool));

            // Worker two parks, and a lone spawn kicks nobody, so worker one
            // steals it with a count of its own.
            let mut parked = Searcher::new(&pool, 2);
            assert_eq!(parked.prepare_park(&two), Park::Wait);
            let (stolen, runnable) = new_task();
            pool.enqueue_spawned(&mut owner, runnable);
            let mut thief = Searcher::new(&pool, 1);
            assert!(thief.search(&mut one));

            // Worker zero holds a lone unmarked runnable, and three more are in
            // the global queue, as if their push had woken another worker.
            let (lone, runnable) = new_task();
            pool.enqueue(&mut owner, runnable);
            let (tasks, runnables): (Vec<_>, Vec<_>) = (0..3).map(|_| new_task()).unzip();
            assert!(thief.queues.global().push(runnables.into_iter()).is_ok());

            // The first take returns one runnable and queues one, and the
            // second returns the last.
            let taker = thread::spawn({
                let pool = pool.clone();
                move || {
                    for _ in 0..2 {
                        pool.take(&mut owner).unwrap().discard();
                    }
                    owner
                }
            });

            // The takes must run first. Loom only reorders a store with the
            // last access to its atomic, and a take loads the length and its
            // own tail before it stores them. After the return, those loads
            // would hide the return's, leaving Loom a single execution.
            thread::yield_now();
            thief.leave_search();
            let mut owner = taker.join().unwrap();

            let global = pool.has_global();
            let idle = pool.idle().set.load(Ordering::Relaxed);
            parked.finish_park();
            let stole = parked.search(&mut two);
            parked.leave_search();
            let searching = pool.idle().searching.load(Ordering::Relaxed);

            // Checked once no task holds its future, since freeing one that
            // does would panic again and abort the run.
            for ready in [&mut owner, &mut one, &mut two] {
                ready.discard();
            }
            for task in tasks.into_iter().chain([stolen, lone]) {
                task.clear();
            }
            assert!(!global);
            assert_eq!(idle, 0, "the return must wake the parked worker");
            assert!(stole);
            assert_eq!(searching, 0);
        });
    }

    /// A look that reads the length the takes left in the global queue's mirror
    /// also sees the share a take queued. Worker zero holds a lone unmarked
    /// runnable, which is no work for a peer. Its first take queues one
    /// runnable behind that one, which leaves a backlog, and its second empties
    /// the global queue. A look racing them must find the global queue nonempty
    /// or that backlog.
    ///
    /// The look reads the mirror before the run queues, a take stores it after
    /// its pushes with a release, and the look loads it with an acquire.
    /// Reading the run queues first, or relaxing that store or that load, lets
    /// the look read zero and worker zero's run queue as it was before the
    /// takes.
    #[test]
    fn test_takes_race_a_look_for_work() {
        loom::model(|| {
            let pool = Arc::new(pool(3));
            let set = Tasks::new(1);
            let mut owner = pool.queue(0).owner();
            let new_task = || Task::new(std::future::pending::<()>(), &set, Arc::downgrade(&pool));

            let (lone, runnable) = new_task();
            pool.enqueue(&mut owner, runnable);
            let (tasks, runnables): (Vec<_>, Vec<_>) = (0..3).map(|_| new_task()).unzip();
            let queues = Searcher::new(&pool, 0).queues;
            assert!(queues.global().push(runnables.into_iter()).is_ok());

            let look = thread::spawn({
                let pool = pool.clone();
                move || Searcher::new(&pool, 1).queues.has_work()
            });
            for _ in 0..2 {
                pool.take(&mut owner).unwrap().discard();
            }
            let found = look.join().unwrap();

            // Checked once no task holds its future, since freeing one that
            // does would panic again and abort the run.
            owner.discard();
            for task in tasks.into_iter().chain([lone]) {
                task.clear();
            }
            assert!(found, "the look must find the global queue or the share");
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
            pool.enqueue_spawned(&mut owner, runnable);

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
            let mut tasks = queue_runs(&pool, &set, &mut owner, &runs, 0..1, Pool::enqueue_spawned);
            run_queued(&pool, &set, &mut owner, &runs);
            tasks.extend(enqueue_runs(&pool, &set, &mut owner, &runs, 1..3));
            runs.wait(2);
            run_queued(&pool, &set, &mut owner, &runs);
            parking.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// An unmarked lone runnable stays with its owner, whose pop races the
    /// other worker's search and look.
    ///
    /// Those refuse it, take no count for it, and leave the worker parked until
    /// the last run wakes it. The owner's pop gets the runnable, so it runs
    /// exactly once, and no count or idle bit is left behind. A refused
    /// runnable that left a count held, or a worker that waited for it with no
    /// wake, fails the final checks or deadlocks.
    #[test]
    fn test_owner_pop_races_the_look_at_an_unmarked_lone_runnable() {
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

    /// A lone wake from a poll races a peer's search, last look and wait.
    /// The owner stays in the poll until the peer runs the wakee, so a wake
    /// lost across either the idle bit publication or the search count
    /// return leaves both blocked and loom reports a deadlock.
    #[test]
    fn test_lone_in_poll_wake_races_a_parking_worker() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(|| {
            let (pool, parker) = pool_with_parker(2, 1);
            let pool = Arc::new(pool);
            let set = Arc::new(Tasks::new(1));
            let runs = Runs::new(1);
            let mut owner = pool.queue(0).owner();
            let peer = thread::spawn({
                let (pool, set, runs) = (pool.clone(), set.clone(), runs.clone());
                move || {
                    let mut searcher = Searcher::new(&pool, 1);
                    search_until_done(&pool, &set, &mut searcher, &parker, 1, &runs);
                }
            });

            let tasks = with_root_poll(|| {
                let tasks =
                    queue_runs(&pool, &set, &mut owner, &runs, 0..1, |pool, ready, task| {
                        assert!(matches!(
                            pool.place(ready, Origin::Wake, task),
                            Placed::Local
                        ));
                    });
                runs.wait(1);
                tasks
            });
            peer.join().unwrap();
            check_done(&pool, &runs, &owner, tasks);
        });
    }

    /// A kick races a look that refuses an unmarked lone runnable.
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
    fn test_kick_races_a_look_that_refuses_an_unmarked_lone_runnable() {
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
                    if searcher.publish_and_look(&mut ready) != Park::Wait {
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
}
