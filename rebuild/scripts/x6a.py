
import sys
R='/workspace/rebuild/arms/runtime/src/iouring/sched/'
def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)
edit('idle.rs',[
('''//! goes round its loop again without parking. The last count returned this way
//! hands the duty on. It fences and wakes a parked worker, as a kick does.
''','''//! goes round its loop again without parking. The last count returned this way
//! hands the duty on. It fences, as a kick does, and wakes a parked worker only
//! if it then finds a global runnable or a stealable backlog in some run queue,
//! its own included, which is all a woken worker could take (see
//! [`Idle::kick_if`]). A parked worker woken for nothing would only search and
//! park again.
'''),
('''//! count withdraws and then hands the duty on as a last return does, unless a
//! claim brought it a count. That count stays held until the worker returns it
//! before user code.
''','''//! count withdraws and then hands the duty on as a last return does, unless a
//! claim brought it a count. Its check leaves out one global runnable, the one
//! this worker goes to take. A claim's count stays held until the worker
//! returns it before user code.
'''),
('''//! queues, since that count's last return will find a backlog or wake a parked
//! worker, this one included. Otherwise''','''//! queues, since that count's last return will find a backlog or wake a parked
//! worker, this one included, if any backlog remains. Otherwise'''),
('''//!   no idle bit: return                      last count returned, unclaimed: kick
''','''//!   no idle bit: return                      last count returned, unclaimed:
//!                                              kick if other work remains
'''),
('''//! take left, or a later one, sees the share. A worker that parked on a zero
//! from before the push that filled the queue was seen by that push, and that
//! push wakes a worker for it.
''','''//! take left, or a later one, sees the share. A worker that parked on a zero
//! from before the push that filled the queue was seen by that push, and that
//! push wakes a worker for it. A last return that checks for work reads the
//! length before the run queues for the same reason, so a zero it reads
//! carries the tail of the share queued by the take that left it.
'''),
('''        fence(Ordering::SeqCst);
        self.kick_fenced(&self.unparkers);
    }

    /// The wake of [`Self::kick`] after its fence, through `targets`, the
    /// workers' unparkers in worker order. The caller has fenced after
    /// publishing work or returning the last search count.
    fn kick_fenced(&self, targets: &[Unparker]) {''','''        fence(Ordering::SeqCst);
        self.kick_fenced(&self.unparkers, || true);
    }

    /// Hand on the search duty of the last returned count as [`Self::kick`]
    /// does, but wake a parked worker only if `has_work` reports work that a
    /// woken worker could take: a global runnable or a stealable backlog in any
    /// run queue, the returning worker's included. Every last return of a count
    /// goes through here. The duty covers only such work. A push that saw the
    /// count skipped its kick only for a backlog that a steal can take, a
    /// parked worker that saw the count skipped its last look only at the run
    /// queues, and a global push wakes a worker regardless of the count. A
    /// backlog popped or claimed since needs no wake. A claim moves what it
    /// took into the thief's run queue, which the check also reads, and the
    /// thief holds a count of its own. The check follows the fence: a push
    /// whose fence comes first has its tail seen there, and one whose fence
    /// comes after sees the return and kicks itself. Checked before the fence,
    /// both could miss each other and strand the backlog.
    pub fn kick_if(&self, has_work: impl Fn() -> bool) {
        // Pairs with the fences in `Self::kick` and `Searcher::prepare_park`
        // as the fence in `Self::kick` does.
        fence(Ordering::SeqCst);
        self.kick_fenced(&self.unparkers, has_work);
    }

    /// The wake of [`Self::kick`] after its fence, through `targets`, the
    /// workers' unparkers in worker order, if `has_work` reports work a woken
    /// worker could take. The caller has fenced after publishing work or
    /// returning the last search count. `has_work` is called after that
    /// fence, and only once no count is held and a worker is published idle,
    /// so it costs nothing when no wake could follow.
    fn kick_fenced(&self, targets: &[Unparker], has_work: impl Fn() -> bool) {'''),
('''            // With no worker published idle, there is nobody to wake.
            let idle = self.set.load(Ordering::Relaxed);
            if idle == 0 {
                return;
            }

            // Reserve the count the claimed worker inherits.''','''            // With no worker published idle, there is nobody to wake, and
            // without work, nothing to wake one for.
            let idle = self.set.load(Ordering::Relaxed);
            if idle == 0 || !has_work() {
                return;
            }

            // Reserve the count the claimed worker inherits.'''),
('''    /// was the one other workers relied on to find what they kicked, so it
    /// fences and wakes a parked worker to carry on the search.''','''    /// was the one other workers relied on to find what they kicked, so it
    /// fences and wakes a parked worker to carry on the search if work
    /// remains.'''),
('''        self.searching = false;
        let idle = self.idle;
''','''        self.searching = false;
        let idle = self.idle;
        let queues = self.queues;
'''),
('''        // following fence acquires both queue updates. That fence can be in
        // `Idle::kick`, `Idle::undo_claim`, or `Searcher::prepare_park`. If
        // this is the last return, both updates already precede the kick's
        // fence in this thread.
        if idle.searching.fetch_sub(1, Ordering::Release) == 1 {
            // That was the last count, so wake a parked worker, if any, to carry
            // on the search.
            idle.kick();
        }''','''        // following fence acquires both queue updates. That fence can be in
        // `Idle::kick`, `Idle::kick_if`, `Idle::undo_claim`, or
        // `Searcher::prepare_park`. `Idle::kick_if` reads the queues itself
        // after it, so a finished thief's released claim never shows it a
        // stale gap. If this is the last return, both updates already precede
        // the kick's fence in this thread.
        if idle.searching.fetch_sub(1, Ordering::Release) == 1 {
            // That was the last count, so wake a parked worker, if any, to carry
            // on the search, but only for work that remains. A worker woken for
            // nothing would only search and park again.
            idle.kick_if(|| queues.has_work(0));
        }'''),
('''        // a backlog whose kick the returned count suppressed. The last count is
        // handed on as a last return does, after the withdrawal so the wake
        // cannot claim this worker. A claim's count stays held until the worker
        // returns it before any user code.
        if !queues.global().is_empty() {
            if !self.withdraw() && last {
                idle.kick();
            }''','''        // a backlog whose kick the returned count suppressed. The last count is
        // handed on as a last return does, after the withdrawal so the wake
        // cannot claim this worker. This worker goes to take a global runnable,
        // so the check counts only the others, and a global push wakes a worker
        // regardless of counts. A claim's count stays held until the worker
        // returns it before any user code.
        if !queues.global().is_empty() {
            if !self.withdraw() && last {
                idle.kick_if(|| queues.has_work(1));
            }'''),
])
edit('queues.rs',[
('''    /// Whether the mirrored length is zero, read without the lock.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len.load(Ordering::Acquire) == 0
    }''','''    /// Whether the mirrored length is zero, read without the lock.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The mirrored length, read without the lock. Acquire, so a length a
    /// take stored shows the runnables it moved into the taker's run queue.
    #[inline]
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }'''),
('''    /// Whether a run queue other than worker `index`'s holds an unclaimed''','''    /// Whether the global queue or a run queue, any worker's, holds work that
    /// a woken worker could take: more than `mine` global runnables, which the
    /// caller is about to take from, or a stealable backlog. The answer is a
    /// snapshot.
    ///
    /// A take queues its share in the taker's run queue with neither a kick
    /// nor a fence, so this reads the global queue's length first, as a look
    /// does (see [`super::idle`]). A take stores the taker's run queue tail,
    /// then the length with Release, under the global lock, so a length read
    /// here with Acquire carries the tail of the share queued by the take
    /// that left it, and of every earlier take. Read after the run queues, a
    /// small length could follow a stale tail and miss that share.
    pub fn has_work(&self, mine: usize) -> bool {
        self.global.len() > mine || self.locals.iter().any(LocalQueue::is_stealable)
    }

    /// Whether a run queue other than worker `index`'s holds an unclaimed'''),
])
