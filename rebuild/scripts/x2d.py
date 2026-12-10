
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
old='''A claim hands the oldest
    /// runnable it took to its thief's next poll and moves the rest to the
    /// thief's run queue, which the check also reads, and the thief holds a
    /// count of its own.'''
assert s.count(old)==1, s.count(old)
s=s.replace(old,'''A claim moves what it took
    /// into the thief's run queue, which the check also reads, and the thief
    /// holds a count of its own.''')
open(p,'w').write(s)
