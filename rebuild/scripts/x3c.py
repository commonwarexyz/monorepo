
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
old='''    /// Worker zero takes with a busy share of 1, as a worker at a global queue
    /// interval of 1 does, polls what it took and takes again, then blocks as'''
assert s.count(old)==1
s=s.replace(old,'''    /// Worker zero takes its share, polls what it took and takes again, then blocks as''')
s=s.replace('''    /// queue. Worker one returns the count it kept from a steal. Worker
    /// two, which''','''    /// queue. Worker one returns the count it kept from a steal. Worker two, which''')
open(p,'w').write(s)
