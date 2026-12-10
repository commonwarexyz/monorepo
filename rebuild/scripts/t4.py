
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
('''//! batch only when the run queue has room below half full. A forced take that
//! pacing brought before the interval, by a worker whose run queue holds at
//! most one runnable, takes only the runnable it polls next: what else it took
//! would wait behind that runnable's next poll, which is long, alone where no
//! thief takes it, while workers with shorter polls reach the global queue
//! sooner.''','''//! batch only when the run queue has room below half full. A forced take while
//! recent polls were long, so pacing has cut the countdown below the interval,
//! by a worker whose run queue holds at most one runnable, takes only the
//! runnable it polls next: what else it took would wait behind that runnable's
//! next poll, alone where no thief takes it, while workers with shorter polls
//! reach the global queue sooner.'''),
('''    /// Whether the pending global pick is a forced one that pacing brought
    /// before the configured interval, because recent polls were long.''','''    /// Whether the pending global pick is forced while pacing holds the
    /// countdown below the configured interval, because recent polls were
    /// long.'''),
('''    /// share to `ready`, the worker's run queue. A forced pick that pacing
    /// brought before the interval, by a worker whose run queue holds at most
    /// one runnable, takes only the oldest.''','''    /// share to `ready`, the worker's run queue. A forced pick while recent
    /// polls were long, by a worker whose run queue holds at most one runnable,
    /// takes only the oldest.'''),
('''        // runnable's next poll, long since pacing brought this pick forward,''','''        // runnable's next poll, which recent polls say is long,'''),
])
edit('runtime.rs',[
('''//! polling when its polls are long, and such an early look takes only one
//! runnable if its run queue holds at most one.''','''//! polling when its polls are long, and such a look takes only one runnable if
//! its run queue holds at most one.'''),
])
