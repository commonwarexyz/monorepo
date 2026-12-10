
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
old='''    /// Take only the oldest runnable of the global queue, for the caller to poll
    /// next, queueing nothing.'''
assert s.count(old)==1
s=s.replace(old,'''    /// Take only the oldest global runnable, for the caller to poll next,
    /// queueing nothing.''')
open(p,'w').write(s)
