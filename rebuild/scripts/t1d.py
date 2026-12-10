p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
old='//! each forced pick reads the clock once and scales the next countdown so that'
assert s.count(old)==1
s=s.replace(old,'//! each forced pick that finds the global queue nonempty reads the clock once,\n//! one that finds it empty reads none, and the next countdown is scaled so that')
open(p,'w').write(s)
