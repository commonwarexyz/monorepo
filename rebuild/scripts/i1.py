
import sys
R='/workspace/rebuild/arms/runtime/src/iouring/sched/'
def edit(path, pairs):
    s=open(R+path).read()
    for old,new in pairs:
        n=s.count(old)
        if n!=1: sys.exit(f"{path}: expected 1 got {n} for {old[:90]!r}")
        s=s.replace(old,new)
    open(R+path,'w').write(s)
edit('pool.rs',[
('''//! woken runnable ([`Origin::Wake`]) is always admitted. A new task's first
//! ([`Origin::Spawn`]) is admitted when the run queue is empty or the pool has
//! one worker.''','''//! woken runnable ([`Origin::Wake`]) is always admitted. A new task's first
//! ([`Origin::Spawn`]) is admitted when the run queue is empty and no worker is
//! published idle, or when the pool has one worker. A run queue holding it
//! alone keeps it from thieves and wakes no one, so with an idle worker the
//! spawn goes to the global queue instead, whose push wakes that worker, and
//! the child starts there while its spawner goes on running.'''),
('''    /// `ready`. A woken runnable is always admitted. A new task's first
    /// runnable is admitted only when `ready` is empty or the pool has one
    /// worker, and is handed back otherwise, for the caller to push into the
    /// global queue once it holds no worker borrow.''','''    /// `ready`. A woken runnable is always admitted. A new task's first
    /// runnable is admitted only when `ready` is empty and no worker is
    /// published idle, or the pool has one worker, and is handed back
    /// otherwise, for the caller to push into the global queue once it holds no
    /// worker borrow. That push wakes an idle worker, which a runnable alone in
    /// `ready` would not.'''),
('''        if matches!(origin, Origin::Spawn) && !(ready.is_empty() || self.workers() == 1) {
            return Err(runnable);
        }''','''        // The idle set is read relaxed, as a hint. A worker that publishes
        // itself just after finds the spawn alone here, as with no worker idle,
        // and one that withdraws just after leaves the push to the spawner,
        // which takes from the global queue once its run queue is empty.
        if matches!(origin, Origin::Spawn)
            && self.workers() > 1
            && !(ready.is_empty() && !self.idle.has_idle())
        {
            return Err(runnable);
        }'''),
])
edit('idle.rs',[
('''    /// Number of workers in the pool.
    fn workers(&self) -> usize {
        self.unparkers.len()
    }''','''    /// Number of workers in the pool.
    fn workers(&self) -> usize {
        self.unparkers.len()
    }

    /// Whether any worker is published idle, read relaxed, as a hint that a
    /// push into the global queue would wake one.
    #[inline]
    pub fn has_idle(&self) -> bool {
        self.set.load(Ordering::Relaxed) != 0
    }'''),
])
s=open(R+'pool.rs').read()
anchor='''    /// Pacing scales the countdown so forced picks come about'''
assert s.count(anchor)==1
test='''    /// A spawn into an empty run queue stays there while no worker is idle,
    /// and goes to the global queue, waking the idle worker, while one is. A
    /// spawn into a nonempty run queue always goes to the global queue.
    #[test]
    fn test_spawn_goes_global_while_a_worker_is_idle() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let (mut zero, one) = (ready(&pool, 0), ready(&pool, 1));
        let mut tasks = Vec::new();
        let mut taken = Vec::new();

        // No worker is idle, so the spawn stays, and a second goes global.
        let (task, runnable) = task(&set);
        tasks.push(task);
        assert!(pool.place(&mut zero, Origin::Spawn, runnable).is_ok());
        let (task, runnable) = task(&set);
        tasks.push(task);
        taken.push(pool.place(&mut zero, Origin::Spawn, runnable).unwrap_err());
        taken.push(zero.pop().unwrap());

        // Worker one parks, so a spawn into the empty run queue goes global
        // and its push wakes worker one.
        let mut searcher = Searcher::new(&pool, 1);
        assert_eq!(searcher.prepare_park(&one), Park::Wait);
        let (task, runnable) = task(&set);
        tasks.push(task);
        let refused = pool.place(&mut zero, Origin::Spawn, runnable).unwrap_err();
        assert!(zero.is_empty());
        assert!(pool.push(refused).is_ok());
        assert_eq!(notifications(&pool.mailbox(1).unparker), 1);
        searcher.finish_park();
        searcher.leave_search();
        taken.push(pool.pop().unwrap());

        for runnable in taken {
            runnable.discard();
        }
        pool.close();
        for task in tasks {
            task.clear();
        }
    }

'''
s=s.replace(anchor,test+anchor)
open(R+'pool.rs','w').write(s)
