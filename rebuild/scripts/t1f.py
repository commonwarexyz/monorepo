
p='/workspace/rebuild/arms/runtime/src/iouring/sched/queues.rs'
s=open(p).read()
old_a='''        // One more than an even split, so a lone runnable still moves and a
        // burst spreads over the workers that look. A taker with two or more
        // runnables queued raises it to at least BTbusy_shareBT, since what it
        // leaves can wait for its next check. With one queued, the extras would
        // wait for that runnable's whole next poll instead. A busy share of 1
        // cannot raise the share, so only a larger one reads the run queue's
        // length here. The caps below can still lower it. Another take may have
        // emptied the queue since the check above, so the share never exceeds
        // what is left.
        let len = queue.runnables.len();
        let mut share = len / workers() + 1;
        if busy_share > 1 && ready.len() >= 2 {
            share = share.max(busy_share);
        }
        let share = share.min(len);

        // The caller polls the first runnable next, and the run queue takes the
        // rest. Filling at most its oldest half keeps every taken runnable out
        // of the half an overflow exports and bounds the work under the lock.
        // The room read here only grows before the pushes below.
        let (queued, room) = ready.occupancy();
        let admitted'''.replace('BT','\x60')
new_a='''        // One more than an even split, so a lone runnable still moves and a
        // burst spreads over the workers that look. A taker with two or more
        // runnables queued raises it to at least BTbusy_shareBT, since what it
        // leaves can wait for its next check. With one queued, the extras would
        // wait for that runnable's whole next poll instead. The caps below can
        // still lower it. Another take may have emptied the queue since the
        // check above, so the share never exceeds what is left. The run queue's
        // length and room come from one snapshot.
        let (queued, room) = ready.occupancy();
        let len = queue.runnables.len();
        let mut share = len / workers() + 1;
        if busy_share > 1 && queued >= 2 {
            share = share.max(busy_share);
        }
        let share = share.min(len);

        // The caller polls the first runnable next, and the run queue takes the
        // rest. Filling at most its oldest half keeps every taken runnable out
        // of the half an overflow exports and bounds the work under the lock.
        // The room read here only grows before the pushes below.
        let admitted'''.replace('BT','\x60')
assert s.count(old_a)==1
s=s.replace(old_a,new_a)
open(p,'w').write(s)
