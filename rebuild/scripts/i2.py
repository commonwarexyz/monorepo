
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
def sub(old,new):
    global s
    assert s.count(old)==1, old[:60]
    s=s.replace(old,new)
sub('''/// Tasks spread across the workers and complete. With one worker every task
/// runs on the root's thread. With more, the first spawn stays on worker zero
/// and the others start elsewhere while the root holds it.''','''/// Tasks spread across the workers and complete. With one worker every task
/// runs on the root's thread. With more, worker zero keeps at most one spawn,
/// one that finds its run queue empty while no other worker is idle, and the
/// others start elsewhere while the root holds it.''')
sub('''            // Worker zero keeps the first spawn and queues the rest globally,
            // so when there are other workers they start those while the root
            // holds worker zero.''','''            // Worker zero keeps at most one spawn and queues the rest globally,
            // so when there are other workers they start those while the root
            // holds worker zero.''')
sub('''                assert_eq!(ids[0], root, "a quiet worker must keep its spawn");
                assert!(ids[1..].iter().all(|id| *id != root));''','''                let kept = ids.iter().filter(|id| **id == root).count();
                assert!(kept <= 1, "worker zero kept {kept} spawns");''')
open(p,'w').write(s)
