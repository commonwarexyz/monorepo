
import re
def resolve(path, choices):
    s=open(path).read()
    blocks=list(re.finditer(r'<<<<<<< HEAD\n(.*?)=======\n(.*?)>>>>>>> [^\n]*\n', s, re.S))
    assert len(blocks)==len(choices),(path,len(blocks))
    out=[];last=0
    for m,c in zip(blocks,choices):
        out.append(s[last:m.start()]); out.append(c); last=m.end()
    out.append(s[last:]); open(path,'w').write(''.join(out))
resolve('/workspace/rebuild/arms/runtime/src/iouring/runtime.rs',[
'''//! [`Config::with_global_queue_interval`] picks. On other picks it tries the
//! global queue if its run queue is empty and the global mirror is nonzero.
//! Taking a share returns one runnable to poll next and queues the rest in the
//! run queue, no more than it has room for and no more than would fill it to
//! half. A pool worker that finds both queues empty after a service pass tries
//! to steal before parking, or relies on workers already holding search counts
//! when the search cap refuses it. Several workers can recheck the same queue.
''',
'''    /// the global queue before every poll and polls its own queued tasks only
    /// while the global queue is empty.
''',
'''    /// share of the global queue. An empty global take falls back to the run
    /// queue. `shift` must be this pool worker's, and
'''])
