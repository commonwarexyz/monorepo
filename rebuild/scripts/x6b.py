
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
anchor='''    /// A push into the global queue claims the lowest published worker, and
    /// that worker inherits a search count.'''
assert s.count(anchor)==1
test='''    /// The last count returned wakes a parked worker only if work remains:
    /// none after a steal that left nothing stealable, one for a backlog queued
    /// while the count was held.
    ///
    /// Worker two parks with nothing queued. Worker one holds a count while
    /// worker zero queues two woken tasks, whose kick leaves them to that
    /// count, and steals the older, leaving one, which a steal cannot take.
    #[test]
    fn test_last_return_wakes_only_for_work() {
        for backlog in [false, true] {
            let pool = pool(3);
            let set = Tasks::new(3);
            let (mut zero, mut one, two) = (ready(&pool, 0), ready(&pool, 1), ready(&pool, 2));
            let (mut b, mut c) = (Searcher::new(&pool, 1), Searcher::new(&pool, 2));
            assert_eq!(c.prepare_park(&two), Park::Wait);
            assert!(!b.search(&mut one));

            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (task, runnable) = task(&set);
                pool.enqueue(&mut zero, runnable);
                tasks.push(task);
            }
            assert!(b.search(&mut one));
            assert_eq!((zero.len(), one.len()), (1, 1));

            // Worker zero, still busy, may queue two more, which kick no one
            // while worker one's count is held.
            if backlog {
                for _ in 0..2 {
                    let (task, runnable) = task(&set);
                    pool.enqueue(&mut zero, runnable);
                    tasks.push(task);
                }
            }
            let mailbox = pool.mailbox(2);
            assert_eq!(notifications(&mailbox.unparker), 0);

            // Worker one returns the last count before its poll, which wakes
            // worker two only for the backlog.
            b.leave_search();
            assert_eq!(
                notifications(&mailbox.unparker),
                usize::from(backlog),
                "backlog {backlog}"
            );
            c.finish_park();
            c.leave_search();
            assert_eq!(pool.idle().search_count(), 0);

            zero.discard();
            one.discard();
            for task in tasks {
                task.clear();
            }
        }
    }

'''
s=s.replace(anchor,test+anchor)
open(p,'w').write(s)
