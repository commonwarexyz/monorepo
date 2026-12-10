
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/idle.rs'
s=open(p).read()
def sub(old,new,count=1):
    global s
    n=s.count(old)
    if n!=count: sys.exit(f"expected {count} got {n} for {old[:90]!r}")
    s=s.replace(old,new)
sub('''    /// The last count returned after a steal that took the only runnable its
    /// victim held wakes a parked worker only if work remains, while one
    /// returned after a steal that left a backlog behind wakes one regardless.
    ///
    /// Worker one steals from worker zero, a lone spawn or the older of two
    /// woken tasks, while worker zero runs what is left and parks on worker
    /// one's count, with nothing queued anywhere when the count returns.
    #[test]
    fn test_last_return_after_an_emptying_steal_wakes_only_for_work() {
        for (queued, wakes) in [(1, 0), (2, 1)] {''','''    /// The last count returned wakes a parked worker only if work remains,
    /// whether its steal took the only runnable its victim held or left one
    /// behind.
    ///
    /// Worker one steals from worker zero, a lone spawn or the older of two
    /// woken tasks, while worker zero runs what is left and parks on worker
    /// one's count, with nothing queued anywhere when the count returns.
    #[test]
    fn test_last_return_wakes_only_for_work() {
        for queued in [1, 2] {''')
sub('''            // Worker one returns its count before its poll. Only the return
            // after a steal that left a backlog wakes worker zero.
            let mailbox = pool.mailbox(0);
            let before = notifications(&mailbox.unparker);
            b.leave_search();
            assert_eq!(
                notifications(&mailbox.unparker),
                before + wakes,
                "a last return after stealing one of {queued}"
            );''','''            // Worker one returns its count before its poll. Nothing is left to
            // take, so worker zero is not woken.
            let mailbox = pool.mailbox(0);
            let before = notifications(&mailbox.unparker);
            b.leave_search();
            assert_eq!(
                notifications(&mailbox.unparker),
                before,
                "a last return after stealing one of {queued}"
            );''')
open(p,'w').write(s)
