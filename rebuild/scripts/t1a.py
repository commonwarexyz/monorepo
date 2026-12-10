
import sys
R='/workspace/rebuild/arms/runtime/src/iouring/'
def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)
edit('sched/pool.rs',[
('''    /// Picks between the last forced check and the next, paced by time
    /// between [`MIN_SPAN`] and `interval`.
    span: u32,
    /// When the last forced check ran.
    checked: Instant,''','''    /// Picks between the last forced check and the next, paced by time
    /// between [`MIN_SPAN`] and `interval`.
    span: u32,
    /// When pacing last read the clock, or `None` before the first reading
    /// and after an idle wait.
    checked: Option<Instant>,
    /// Picks of the forced checks since that reading that found the global
    /// queue empty and read no clock.
    skipped: u64,'''),
('''            span: interval,
            checked: Instant::now(),
            paced: false,''','''            span: interval,
            checked: None,
            skipped: 0,
            paced: false,'''),
('''    /// Pick what to poll next: the global queue when the countdown runs out,
    /// otherwise what `pop` returns from the worker's run queue, otherwise the
    /// global queue if its mirror is nonzero. A forced pick neither pops nor
    /// reads the mirror here, and a local hit reads no mirror.''','''    /// Pick what to poll next: the global queue when the countdown runs out and
    /// its mirror is nonzero, otherwise what `pop` returns from the worker's
    /// run queue, otherwise the global queue if its mirror is nonzero. A forced
    /// pick reads the mirror, and only one that finds it nonzero reads the
    /// clock. A local hit between forced picks reads neither.'''),
('''        self.until_global -= 1;
        if self.until_global == 0 {
            self.until_global = self.pace();
            self.paced = self.until_global < self.interval;
            return Pick::Global;
        }''','''        self.until_global -= 1;
        if self.until_global == 0 {
            if self.pool.has_global() {
                self.until_global = self.pace();
                self.paced = self.until_global < self.interval;
                return Pick::Global;
            }

            // Nothing to take, so no clock either. The span stays, and its
            // picks count toward the next reading's rate.
            self.skipped += u64::from(self.span);
            self.until_global = self.span;
        }'''),
('''    /// The countdown to the next forced pick, scaled from the last one so that
    /// the next forced pick follows about [`GLOBAL_CHECK`] after this one. It
    /// shrinks at once, grows at most twofold, and stays between [`MIN_SPAN`]
    /// and the configured interval, so short polls keep the interval. One clock
    /// read per forced pick, none at an interval of [`MIN_SPAN`] or less. Time
    /// parked counts too, so the first forced picks after a park come early,
    /// which costs a read of the global queue's mirror each.
    #[cold]
    #[inline(never)]
    fn pace(&mut self) -> u32 {
        if self.interval <= MIN_SPAN {
            return self.interval;
        }
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.checked)
            .as_nanos()
            .max(1);
        self.checked = now;
        let span = u128::from(self.span);
        let next = ((span * GLOBAL_CHECK.as_nanos() + elapsed / 2) / elapsed).min(2 * span);
        self.span = next.clamp(MIN_SPAN.into(), self.interval.into()) as u32;
        self.span
    }''','''    /// The countdown to the next forced pick, from the picks per time since
    /// the last clock reading, so that forced picks come about [`GLOBAL_CHECK`]
    /// apart. Called only by a forced pick that finds the global queue's mirror
    /// nonzero, so a worker whose global queue stays empty reads no clock. The
    /// span shrinks at once, grows at most twofold, and stays between
    /// [`MIN_SPAN`] and the configured interval, so short polls keep the
    /// interval. The first reading, and the first after an idle wait (see
    /// [`Self::rest`]), only starts the measurement. An interval of
    /// [`MIN_SPAN`] or less reads no clock.
    #[cold]
    #[inline(never)]
    fn pace(&mut self) -> u32 {
        if self.interval <= MIN_SPAN {
            return self.interval;
        }
        let picks = mem::take(&mut self.skipped) + u64::from(self.span);
        let now = Instant::now();
        let Some(checked) = self.checked.replace(now) else {
            return self.span;
        };
        let elapsed = now.saturating_duration_since(checked).as_nanos().max(1);
        let rate = (u128::from(picks) * GLOBAL_CHECK.as_nanos() + elapsed / 2) / elapsed;
        let next = rate.min(2 * u128::from(self.span));
        self.span = next.clamp(MIN_SPAN.into(), self.interval.into()) as u32;
        self.span
    }

    /// Forget the time since the last clock reading after an idle wait, whose
    /// length says nothing about the polls, so the next reading only restarts
    /// the measurement.
    #[inline]
    pub fn rest(&mut self) {
        self.checked = None;
        self.skipped = 0;
    }'''),
('''    /// share to `ready`, the worker's run queue. A forced pick while recent
    /// polls were long, by a worker whose run queue holds at most one runnable,
    /// takes only the oldest. Fall back to the oldest run queue
    /// runnable if the global queue was empty.
    #[inline]
    #[must_use]
    pub fn take_global(&mut self, ready: &mut Ready) -> Option<Runnable> {
        // What a share queued behind a lone runnable would wait for that
        // runnable's next poll, which recent polls say is long, alone where no
        // thief takes it, while workers with shorter polls reach the global
        // queue sooner.
        let runnable = if mem::take(&mut self.paced) && ready.len() <= 1 {''','''    /// share to `ready`, the worker's run queue. A forced pick while recent
    /// polls were long, by a worker whose run queue holds at most one runnable,
    /// takes only the oldest. Fall back to the oldest run queue runnable if the
    /// global queue was empty.
    #[inline]
    #[must_use]
    pub fn take_global(&mut self, ready: &mut Ready) -> Option<Runnable> {
        // An empty mirror leaves nothing to take, so the run queue's length is
        // not read.
        let paced = mem::take(&mut self.paced);
        if !self.pool.has_global() {
            return ready.pop();
        }

        // What a share queued behind a lone runnable would wait for that
        // runnable's next poll, which recent polls say is long, alone where no
        // thief takes it, while workers with shorter polls reach the global
        // queue sooner.
        let runnable = if paced && ready.len() <= 1 {'''),
])
edit('sched/queues.rs',[
('''        let admitted = ready.room().min(HALF.saturating_sub(ready.len()));''','''        let (queued, room) = ready.occupancy();
        let admitted = room.min(HALF.saturating_sub(queued));'''),
])
edit('sched/queue.rs',[
('''    /// Slots free for publication. A pending claim holds its slots, and those
    /// the owner popped past it, until it is released.
    pub fn room(&self) -> usize {''','''    /// Values available to the owner and slots free for publication, as
    /// [`Self::len`] and [`Self::room`] report them, from one head snapshot.
    pub fn occupancy(&self) -> (usize, usize) {
        let (real, gap) = unpack(self.0.head.load(Ordering::Acquire));
        let tail = self.0.tail.load(Ordering::Relaxed) as u32;
        let len = Widen::widen(tail.wrapping_sub(real as u32));
        let room = CAPACITY - Widen::widen(tail.wrapping_sub(steal(real, gap)));
        (len, room)
    }

    /// Slots free for publication. A pending claim holds its slots, and those
    /// the owner popped past it, until it is released.
    pub fn room(&self) -> usize {'''),
])
edit('runtime.rs',[
('''            // only repolls registered sleeps reads no clock for them.
            self.local.borrow_mut().mark_clock_stale();
        }''','''            // only repolls registered sleeps reads no clock for them. The pick
            // cadence forgets the wait as well.
            self.local.borrow_mut().mark_clock_stale();
            if let Some(shift) = &mut shift {
                shift.rest();
            }
        }'''),
])
