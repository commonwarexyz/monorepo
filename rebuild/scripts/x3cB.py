
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
old='''    /// runnable if the run queue holds at most one runnable, and an even share
    /// otherwise. A forced pick after short polls keeps the even share.'''
assert s.count(old)==1
s=s.replace(old,'''    /// runnable if the run queue holds at most one runnable, and its usual
    /// share otherwise. A forced pick after short polls keeps its usual share.''')
open(p,'w').write(s)
