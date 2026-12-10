
import re,sys
def resolve(path, choices):
    s=open(path).read()
    blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
    assert len(blocks)==len(choices),(path,len(blocks))
    out=[];last=0
    for m,c in zip(blocks,choices):
        out.append(s[last:m.start()]); out.append(c(m.group(1),m.group(2)) if callable(c) else c); last=m.end()
    out.append(s[last:]); open(path,'w').write(''.join(out))
R='/workspace/rebuild/arms/runtime/src/iouring/'
resolve(R+'runtime.rs',[
'''//! A pool worker looks at the global queue first at most every
//! [BT Config::with_global_queue_interval BT] picks, and about every 200 us of
//! polling when its polls are long, and such a look takes only one runnable if
//! its run queue holds at most one. On other picks it tries the global queue if
//! its run queue is empty and the global mirror is nonzero. Taking a share
//! returns one runnable to poll next and queues the rest in the run queue, no
//! more than it has room for and no more than would fill it to half. Before
//! those limits, a worker whose run queue holds two or more runnables and whose
//! interval is above 1 aims for at least
//! [BT BUSY_SHARE BT](super::sched::pool::BUSY_SHARE). A pool worker that finds
//! both queues empty after a service pass tries to steal before parking, or
//! relies on workers already holding search counts when the search cap refuses
//! it. Several workers can recheck the same queue.
'''.replace('BT ','\x60').replace(' BT','\x60'),
lambda h,t: h,
'''    /// share of the global queue. A take on an interval above 1 while the run
    /// queue holds two or more runnables aims for at least
    /// [BT BUSY_SHARE BT](super::sched::pool::BUSY_SHARE). An empty global take
    /// falls back to the run queue. BT shift BT must be this pool worker's, and
    /// the caller must hold no Local borrow.
'''.replace('BT ','\x60').replace(' BT','\x60')])
resolve(R+'sched/pool.rs',[
lambda h,t: h.replace('''//! empty global take falls back to the local queue. A global take appends a''','''//! empty global take falls back to the local queue. A busy worker can aim for
//! a larger share, since while it stays busy, what it leaves waits for its next
//! check unless another worker takes it. A global take appends a'''),
lambda h,t: h+'\n'+t,
'''    /// share to BT ready BT, the worker's run queue. A forced pick while recent
    /// polls were long, by a worker whose run queue holds at most one runnable,
    /// takes only the oldest. Otherwise a take on an interval above 1 while
    /// BT ready BT holds two or more runnables aims for at least [BT BUSY_SHARE BT].
    /// Fall back to the oldest run queue runnable if the global queue was
    /// empty.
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
        let runnable = if paced && ready.len() <= 1 {
            self.pool.take_one()
        } else {
            // At an interval of 1 the worker checks again on its next pick, and
            // a larger share would only queue runnables behind its own work,
            // where later global arrivals can keep them waiting.
            let busy_share = if self.interval > 1 { BUSY_SHARE } else { 1 };
            self.pool.take(ready, busy_share)
        };
        runnable.or_else(|| ready.pop())
'''.replace('BT ','\x60').replace(' BT','\x60')])
