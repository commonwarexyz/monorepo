
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
def sub(old,new,count=1):
    global s
    n=s.count(old)
    if n!=count: sys.exit(f"expected {count} got {n} for {old[:90]!r}")
    s=s.replace(old,new)
sub('''                    let (stolen, _) = pool.steal(1, 0, &mut ready).expect("the backlog is stolen");''','''                    let stolen = pool.steal(1, 0, &mut ready);
                    let stolen = stolen.expect("the backlog is stolen");''')
sub('''                    searcher.searching = true;
                    searcher.took_last = true;
                    searcher.leave_search();''','''                    searcher.searching = true;
                    searcher.leave_search();''',2)
sub('''    /// A run queue's backlog races the last return of a search count after a
    /// steal that emptied its victim, which wakes a parked worker only if it
    /// then finds work a woken worker could take.
    ///
    /// Worker one holds the only count, from such a steal, and returns it.''','''    /// A run queue's backlog races the last return of a search count, which
    /// wakes a parked worker only if it then finds work a woken worker could
    /// take.
    ///
    /// Worker one holds the only count and returns it.''')
sub('''    /// Takes from the global queue race the last return of a search count after
    /// a steal that emptied its victim.
    ///
    /// Worker zero holds one runnable of its own, and three wait in the global
    /// queue. Worker one returns the count it kept from such a steal. Worker''','''    /// Takes from the global queue race the gated last return of a search
    /// count.
    ///
    /// Worker zero holds one runnable of its own, and three wait in the global
    /// queue. Worker one returns the count it kept from a steal. Worker''')
open(p,'w').write(s)
