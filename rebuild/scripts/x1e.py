
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
old='''    /// A steal of one runnable leaves that run queue empty, and the count the
    /// thief returns before its poll wakes a worker that finds nothing to
    /// steal.'''
new='''    /// A steal of one runnable leaves that run queue empty, and the count the
    /// thief returns before its poll wakes no one, since nothing is left to
    /// steal.'''
assert s.count(old)==1; s=s.replace(old,new)
old='''        // Worker one returns its count before its poll, which wakes worker
        // zero. Its search finds nothing to steal.
        let mailbox = pool.mailbox(0);
        let before = notifications(&mailbox.unparker);
        b.leave_search();
        assert_eq!(notifications(&mailbox.unparker), before + 1);'''
new='''        // Worker one returns its count before its poll, which leaves worker
        // zero parked, since nothing is left to steal.
        let mailbox = pool.mailbox(0);
        let before = notifications(&mailbox.unparker);
        b.leave_search();
        assert_eq!(notifications(&mailbox.unparker), before);'''
assert s.count(old)==1; s=s.replace(old,new)
open(p,'w').write(s)
