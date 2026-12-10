
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
def sub(old,new,count=1):
    global s
    n=s.count(old)
    if n!=count: sys.exit(f"expected {count} got {n} for {old[:90]!r}")
    s=s.replace(old,new)
sub('''            // Worker one steals the oldest for its next poll. The second of
            // two stays with worker zero, which runs it.
            let stolen = b.search(&mut one).expect("worker one steals");
            assert_eq!(task_of(&stolen).as_ptr(), tasks[0].as_ptr());
            assert!(one.is_empty());
            assert_eq!(zero.len(), queued - 1);
''','''            // Worker one steals the oldest, alone and unmarked in its run
            // queue. The second of two stays with worker zero, which runs it.
            assert!(b.search(&mut one));
            assert_eq!(one.len(), 1);
            assert_eq!(zero.len(), queued - 1);
''')
sub('''            assert!(b.searching);
            assert!(!a.searched(&mut zero));
            assert!(!a.looked(&mut zero));
''','''            assert!(b.searching);
            assert!(!a.search(&mut zero));
            assert!(!a.publish_and_look(&mut zero));
''')
sub('''            a.finish_park();
            assert!(a.search(&mut zero).is_none());
            a.leave_search();
            assert_eq!(pool.idle().search_count(), 0);

            stolen.discard();
''','''            a.finish_park();
            assert!(!a.search(&mut zero));
            a.leave_search();
            assert_eq!(pool.idle().search_count(), 0);

            let stolen = one.pop().expect("the stolen task stays with worker one");
            assert_eq!(task_of(&stolen).as_ptr(), tasks[0].as_ptr());
            stolen.discard();
''')
sub('''        // Worker one steals worker zero's lone spawn for its next poll.
        let (first, runnable) = task(&set);
        pool.enqueue_spawned(&mut zero, runnable);
        let stolen = b.search(&mut one).expect("worker one steals");
        assert_eq!(task_of(&stolen).as_ptr(), first.as_ptr());
        assert!(one.is_empty());
        assert!(zero.is_empty());
''','''        // Worker one steals worker zero's lone spawn into its run queue.
        let (first, runnable) = task(&set);
        pool.enqueue_spawned(&mut zero, runnable);
        assert!(b.search(&mut one));
        assert_eq!(one.len(), 1);
        assert!(zero.is_empty());
''')
sub('''        c.finish_park();
        let taken = c.search(&mut two).expect("worker two steals");
        assert_eq!(task_of(&taken).as_ptr(), second.as_ptr());
        c.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        stolen.discard();
''','''        c.finish_park();
        assert!(c.search(&mut two));
        let taken = two.pop().expect("worker two steals");
        assert_eq!(task_of(&taken).as_ptr(), second.as_ptr());
        c.leave_search();
        assert_eq!(pool.idle().search_count(), 0);

        let stolen = one.pop().expect("worker one keeps what it stole");
        assert_eq!(task_of(&stolen).as_ptr(), first.as_ptr());
        stolen.discard();
''')
open(p,'w').write(s)
