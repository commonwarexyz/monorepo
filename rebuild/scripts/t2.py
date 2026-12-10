
R='/workspace/rebuild/arms/runtime/src/iouring/'
p=R+'sched/pool.rs'; s=open(p).read()
old='''//! [`Shift`] checks the global queue first on forced picks, at most [global
//! queue interval] picks apart. A worker whose polls are long gets them sooner:
//! each forced pick reads the clock once and scales the next countdown so that
//! forced picks come about [`GLOBAL_CHECK`] apart, shrinking at once, growing at
//! most twofold per forced pick, and never below [`MIN_SPAN`] picks, so the
//! run queue keeps every other pick.'''
new='''//! [`Shift`] checks the global queue first on forced picks, at most
//! [global queue interval] picks apart. A worker whose polls are long gets them
//! sooner: each forced pick reads the clock once and scales the next countdown
//! so that forced picks come about [`GLOBAL_CHECK`] apart, shrinking at once,
//! growing at most twofold per forced pick, and never below [`MIN_SPAN`]
//! picks, so the run queue keeps every other pick.'''
assert s.count(old)==1; s=s.replace(old,new); open(p,'w').write(s)
p=R+'runtime.rs'; s=open(p).read()
old='''    /// Take the next runnable to poll, as `shift` picks it: a share of the
    /// pool's global queue every [`Config::with_global_queue_interval`] calls,
    /// otherwise the oldest runnable in this worker's run queue, otherwise a
    /// share of the global queue.'''
new='''    /// Take the next runnable to poll, as `shift` picks it: a share of the
    /// pool's global queue on a forced pick, at most
    /// [`Config::with_global_queue_interval`] calls apart (see [`Shift`]),
    /// otherwise the oldest runnable in this worker's run queue, otherwise a
    /// share of the global queue.'''
assert s.count(old)==1; s=s.replace(old,new); open(p,'w').write(s)
