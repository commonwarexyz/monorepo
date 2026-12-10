
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
anchor='''    /// Pacing scales the countdown so forced picks come about'''
assert s.count(anchor)==1
test='''    /// A spawn refused because the run queue holds the previous spawn alone
    /// sends that one to the global queue ahead of itself, while a woken
    /// runnable alone stays with its worker.
    #[test]
    fn test_second_spawn_sends_the_first_along() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut tasks = Vec::new();
        let mut spawn = |ready: &mut Ready| {
            let (task, runnable) = task(&set);
            let ptr = task.as_ptr();
            tasks.push(task);
            if let Err(runnable) = pool.place(ready, Origin::Spawn, runnable) {
                assert!(pool.push(runnable).is_ok());
            }
            ptr
        };

        // The first spawn stays, and the second sends it along, in order.
        let first = spawn(&mut ready);
        assert_eq!(ready.len(), 1);
        let second = spawn(&mut ready);
        assert!(ready.is_empty());
        let order: Vec<_> = iter::from_fn(|| pool.pop()).collect();
        assert_eq!(order.iter().map(|r| task_of(r).as_ptr()).collect::<Vec<_>>(), [first, second]);

        // A woken runnable alone stays, and the spawn goes to the global queue.
        let (woken, runnable) = task(&set);
        assert!(pool.place(&mut ready, Origin::Wake, runnable).is_ok());
        let third = spawn(&mut ready);
        assert_eq!(task_of(&ready.pop().unwrap()).as_ptr(), woken.as_ptr());
        let global = pool.pop().expect("the spawn went to the global queue");
        assert_eq!(task_of(&global).as_ptr(), third);

        for runnable in order.into_iter().chain([global]) {
            runnable.discard();
        }
        pool.close();
        for task in tasks.into_iter().chain([woken]) {
            task.clear();
        }
    }

'''
s=s.replace(anchor,test+anchor)
open(p,'w').write(s)
