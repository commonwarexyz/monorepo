
import re,sys
def resolve(path, choices):
    s=open(path).read()
    blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
    assert len(blocks)==len(choices),(path,len(blocks))
    out=[];last=0
    for m,c in zip(blocks,choices):
        out.append(s[last:m.start()]); out.append(c(m.group(1),m.group(2))); last=m.end()
    out.append(s[last:]); open(path,'w').write(''.join(out))
R='/workspace/rebuild/arms/runtime/src/iouring/'
resolve(R+'runtime.rs',[
 lambda h,t: '''//! [`Config::with_global_queue_interval`] picks. On other picks it tries the
//! global queue if its run queue is empty and the global mirror is nonzero.
//! Taking a share returns one runnable to poll next and queues the rest in the
//! run queue, no more than it has room for and no more than would fill it to
//! half. Before those limits, a worker whose run queue holds two or more
//! runnables and whose interval is above 1 aims for at least
//! [`BUSY_SHARE`](super::sched::pool::BUSY_SHARE). A pool worker that finds
//! both queues empty after a service pass tries to steal before parking, or
//! relies on workers already holding search counts when the search cap refuses
//! it. Several workers can recheck the same queue.
''',
 lambda h,t: '''    /// the global queue before every poll and polls its own queued tasks only
    /// while the global queue is empty. At `u32::MAX`, a worker whose run
    /// queue never empties takes from the global queue only once every four
    /// billion or so picks, so global work can wait for another worker to run
    /// dry.
''',
 lambda h,t: '''    /// share of the global queue. A take on an interval above 1 while the run
    /// queue holds two or more runnables aims for at least
    /// [`BUSY_SHARE`](super::sched::pool::BUSY_SHARE). An empty global take
    /// falls back to the run queue. `shift` must be this pool worker's, and
    /// the caller must hold no Local borrow.
'''])
resolve(R+'sched/idle.rs',[
 lambda h,t: '''    /// The count the thief returns before its poll wakes no one, since
    /// nothing is left to steal.
'''])
