
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
def sub(old,new,count=1):
    global s
    n=s.count(old)
    if n!=count: sys.exit(f"expected {count} got {n} for {old[:90]!r}")
    s=s.replace(old,new)
sub('''    fn run_queued(pool: &Pool, set: &Tasks, ready: &mut Ready, runs: &Runs) {
        while let Some(runnable) = ready.pop() {
            match runnable.poll(set.id()) {
                AfterPoll::Retire(task) => drop(set.remove(&task)),
                _ => panic!("a model task completes on its first poll"),
            }
            if runs.total() == runs.each.len() {
                for worker in 0..pool.workers() as u32 {
                    pool.mailbox(worker).unparker.unpark();
                }
            }
        }
    }
''','''    fn run_queued(pool: &Pool, set: &Tasks, ready: &mut Ready, runs: &Runs) {
        while let Some(runnable) = ready.pop() {
            run_one(pool, set, runnable, runs);
        }
    }

    /// Poll `runnable`, notifying every worker of `pool` if that completes
    /// the last task of `runs`, as [`run_queued`] does.
    fn run_one(pool: &Pool, set: &Tasks, runnable: Runnable, runs: &Runs) {
        match runnable.poll(set.id()) {
            AfterPoll::Retire(task) => drop(set.remove(&task)),
            _ => panic!("a model task completes on its first poll"),
        }
        if runs.total() == runs.each.len() {
            for worker in 0..pool.workers() as u32 {
                pool.mailbox(worker).unparker.unpark();
            }
        }
    }
''')
sub('''                    match searcher.publish_and_look(&mut ready) {
                        Look::Wait => {
                            parker.park(seen, None);
                            searcher.finish_park();
                        }
                        Look::Run => searcher.leave_search(),
                        Look::Stole(runnable) => {
                            let stolen = Some(runnable);
                            run_taken(&pool, &set, &mut searcher, stolen, &mut ready, &runs);
                        }
                    }

                    while runs.total() < runs.each.len() {
                        let seen = parker.observe();

                        if let Some(runnable) = pool.take(&mut ready, BUSY_SHARE) {
                            let taken = Some(runnable);
                            run_taken(&pool, &set, &mut searcher, taken, &mut ready, &runs);
                            continue;
                        }

                        let (run, stolen) = search_then_look(&mut searcher, &mut ready);

                        if run {
                            run_taken(&pool, &set, &mut searcher, stolen, &mut ready, &runs);
                            continue;
                        }
''','''                    if searcher.publish_and_look(&mut ready) {
                        searcher.leave_search();
                        run_queued(&pool, &set, &mut ready, &runs);
                    } else {
                        parker.park(seen, None);
                        searcher.finish_park();
                    }

                    while runs.total() < runs.each.len() {
                        let seen = parker.observe();

                        if let Some(runnable) = pool.take(&mut ready, BUSY_SHARE) {
                            searcher.leave_search();
                            run_one(&pool, &set, runnable, &runs);
                            run_queued(&pool, &set, &mut ready, &runs);
                            continue;
                        }

                        if searcher.search(&mut ready) || searcher.publish_and_look(&mut ready) {
                            searcher.leave_search();
                            run_queued(&pool, &set, &mut ready, &runs);
                            continue;
                        }
''')
open(p,'w').write(s)
