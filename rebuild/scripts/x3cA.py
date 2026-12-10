
import re
def resolve(path, choices):
    s=open(path).read()
    blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
    assert len(blocks)==len(choices),(path,len(blocks))
    out=[];last=0
    for m,c in zip(blocks,choices):
        out.append(s[last:m.start()]); out.append(c(m.group(1),m.group(2)) if callable(c) else c); last=m.end()
    out.append(s[last:]); open(path,'w').write(''.join(out))
R='/workspace/rebuild/arms/runtime/src/iouring/'
resolve(R+'sched/pool.rs',[
'''//! [`Shift`] checks the global queue first on forced picks, at most
//! [global queue interval] picks apart. A worker whose polls are long gets them
//! sooner: each forced pick reads the clock once and scales the next countdown
//! so that forced picks come about [`GLOBAL_CHECK`] apart, shrinking at once,
//! growing at most twofold per forced pick, and never below [`MIN_SPAN`]
//! picks, so the run queue keeps every other pick. Other picks try the local
//! queue first. An empty local queue prompts a global take if its mirror is
//! nonzero, and an empty global take falls back to the local queue. A busy
//! worker can aim for a larger share, since while it stays busy, what it
//! leaves waits for its next check unless another worker takes it. A global
//! take appends a batch only when the run queue has room below half full. A
//! forced take while recent polls were long, so pacing has cut the countdown
//! below the interval, by a worker whose run queue holds at most one runnable,
//! takes only the runnable it polls next: what else it took would wait behind
//! that runnable's next poll, alone where no thief takes it, while workers with
//! shorter polls reach the global queue sooner. A worker whose run queue stays
//! at least half full can take at most one global runnable per forced pick.
''',
lambda h,t: h+'\n'+t,
'''    /// share to `ready`, the worker's run queue. A forced pick while recent
    /// polls were long, by a worker whose run queue holds at most one runnable,
    /// takes only the oldest. Otherwise a take on an interval above 1 while
    /// `ready` holds two or more runnables aims for at least [`BUSY_SHARE`].
    /// Fall back to the oldest run queue runnable if the global queue was
    /// empty.
    #[inline]
    #[must_use]
    pub fn take_global(&mut self, ready: &mut Ready) -> Option<Runnable> {
        // What a share queued behind a lone runnable would wait for that
        // runnable's next poll, which recent polls say is long, alone where no
        // thief takes it, while workers with shorter polls reach the global
        // queue sooner.
        let runnable = if mem::take(&mut self.paced) && ready.len() <= 1 {
            self.pool.take_one()
        } else {
            // At an interval of 1 the worker checks again on its next pick, and
            // a larger share would only queue runnables behind its own work,
            // where later global arrivals can keep them waiting.
            let busy_share = if self.interval > 1 { BUSY_SHARE } else { 1 };
            self.pool.take(ready, busy_share)
        };
        runnable.or_else(|| ready.pop())
'''])
resolve(R+'runtime.rs',[
'''//! A pool worker looks at the global queue first at most every
//! [`Config::with_global_queue_interval`] picks, and about every 200 us of
//! polling when its polls are long, and such a look takes only one runnable if
//! its run queue holds at most one. On other picks it tries the global queue if
//! its run queue is empty and the global mirror is nonzero. Taking a share
//! returns one runnable to poll next and queues the rest in the run queue, no
//! more than it has room for and no more than would fill it to half. Before
//! those limits, a worker whose run queue holds two or more runnables and whose
//! interval is above 1 aims for at least
//! [`BUSY_SHARE`](super::sched::pool::BUSY_SHARE). A pool worker that finds
//! both queues empty after a service pass tries to steal before parking, or
//! relies on workers already holding search counts when the search cap refuses
//! it. Several workers can recheck the same queue.
'''])
