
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
('''//! batch only when the run queue has room below half full. A forced take by a
//! worker whose run queue holds at most one runnable takes only the runnable it
//! polls next: what else it took would wait behind that runnable's next poll,
//! which can be long, alone where no thief takes it, while workers with shorter
//! polls reach the global queue sooner.''','''//! batch only when the run queue has room below half full. A forced take that
//! pacing brought before the interval, by a worker whose run queue holds at
//! most one runnable, takes only the runnable it polls next: what else it took
//! would wait behind that runnable's next poll, which is long, alone where no
//! thief takes it, while workers with shorter polls reach the global queue
//! sooner.'''),
('''    /// When the last forced check ran.
    checked: Instant,
    /// Whether the pending global pick is forced by the countdown.
    forced: bool,''','''    /// When the last forced check ran.
    checked: Instant,
    /// Whether the pending global pick is a forced one that pacing brought
    /// before the configured interval, because recent polls were long.
    paced: bool,'''),
('''            checked: Instant::now(),
            forced: false,''','''            checked: Instant::now(),
            paced: false,'''),
('''            self.until_global = self.pace();
            self.forced = true;
            return Pick::Global;''','''            self.until_global = self.pace();
            self.paced = self.until_global < self.interval;
            return Pick::Global;'''),
('''    /// share to `ready`, the worker's run queue. A forced pick by a worker whose
    /// run queue holds at most one runnable takes only the oldest. Fall back to
    /// the oldest run queue runnable if the global queue was empty.''','''    /// share to `ready`, the worker's run queue. A forced pick that pacing
    /// brought before the interval, by a worker whose run queue holds at most
    /// one runnable, takes only the oldest. Fall back to the oldest run queue
    /// runnable if the global queue was empty.'''),
('''        // What a share queued behind a lone runnable would wait for that
        // runnable's next poll, alone where no thief takes it, while workers
        // with shorter polls reach the global queue sooner.
        let runnable = if mem::take(&mut self.forced) && ready.len() <= 1 {''','''        // What a share queued behind a lone runnable would wait for that
        // runnable's next poll, long since pacing brought this pick forward,
        // alone where no thief takes it, while workers with shorter polls reach
        // the global queue sooner.
        let runnable = if mem::take(&mut self.paced) && ready.len() <= 1 {'''),
])
edit('runtime.rs',[
('''//! polling when its polls are long, then takes only one runnable if its run
//! queue holds at most one.''','''//! polling when its polls are long, and such an early look takes only one
//! runnable if its run queue holds at most one.'''),
])
