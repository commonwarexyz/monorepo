
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
def sub(old,new):
    global s
    assert s.count(old)==1, old[:60]
    s=s.replace(old,new)
sub('''/// A wake of an idle task queues it on the waker's worker, so a pair started on
/// two workers converges onto the first waker's worker and stays there. A lone
/// queued runnable is not stolen, so the idle worker takes neither end.''','''/// A wake of an idle task queues it on the waker's worker, so a pair started on
/// two workers converges onto the first waker's worker and stays there. A lone
/// queued runnable is not stolen, so the idle worker takes neither end. The
/// requester's spawn finds the responder's worker idle, so it starts there, and
/// the pair converges onto that worker instead.''')
sub('''        // The requester starts here. Its first request moves the responder
        // here, after which each task is woken only by the other on this
        // worker while idle.''','''        // The requester's spawn goes to the global queue, since worker one is
        // idle, and starts wherever it is taken. Its first request moves the
        // responder there, after which each task is woken only by the other on
        // that worker while idle.''')
sub('''        let home = thread::current().id();
        assert_ne!(responder_first, home);
        assert!(''','''        let home = requester_seen[0].0;
        assert_ne!(responder_first, thread::current().id());
        assert!(''')
open(p,'w').write(s)
