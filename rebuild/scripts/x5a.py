
import re
def resolve(path, choices):
    s=open(path).read()
    blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
    assert len(blocks)==len(choices),(path,len(blocks))
    out=[];last=0
    for m,c in zip(blocks,choices):
        out.append(s[last:m.start()]); out.append(c); last=m.end()
    out.append(s[last:]); open(path,'w').write(''.join(out))
R='/workspace/rebuild/arms/runtime/src/iouring/'
resolve(R+'runtime.rs',['''//! A pool worker looks at the global queue first at most every
//! [`Config::with_global_queue_interval`] picks, and about every 200 us of
//! polling when its polls are long, and such a look takes only one runnable if
//! its run queue holds at most one. On other picks it tries the global queue if
//! its run queue is empty and the global mirror is nonzero. Taking a share
//! returns one runnable to poll next and queues the rest in the run queue, no
//! more than it has room for and no more than would fill it to half. A pool
//! worker that finds both queues empty after a service pass tries to steal
//! before parking, or relies on workers already holding search counts when the
//! search cap refuses it.
'''])
resolve(R+'sched/pool.rs',['''/// Time a busy pool worker aims to leave between forced checks of the global
/// queue, so global work waits about as long behind long polls as behind short
/// ones. The configured interval still bounds the picks between them.
pub const GLOBAL_CHECK: Duration = Duration::from_micros(200);

/// Fewest picks between forced checks of the global queue, so a worker keeps
/// polling its own run queue at least every other pick while global work waits.
pub const MIN_SPAN: u32 = 2;

'''])
