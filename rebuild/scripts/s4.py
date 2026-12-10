
p='/workspace/rebuild/arms/runtime/src/iouring/runtime.rs'
s=open(p).read()
old='''                    if slice_end.is_some_and(|end| Instant::now() >= end)
                        && self.local.borrow().ready().room() > 0
                    {
                        break;
                    }
                }
            }
'''
assert s.count(old)==1
new='''                    if slice_end.is_some_and(|end| Instant::now() >= end)
                        && self.local.borrow().ready().room() > 0
                    {
                        break;
                    }
                }

                // Only a batch that its size ended says how long that size
                // takes to poll.
                if polled == self.batch {
                    self.pace_batch();
                }
            }
'''
s=s.replace(old,new)
open(p,'w').write(s)
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
s=s.replace('TURN_TIME','BATCH_TIME')
s=s.replace('''    /// Most passes before the deadline: one per turn of long polls, which
    /// batch pacing holds to about [`BATCH_TIME`], and one more at each end.''','''    /// Most passes before the deadline: one per batch of long polls, which
    /// pacing holds to about [`BATCH_TIME`], and one more at each end.''')
s=s.replace('''        // A pass soon after the storm cleared the backlog, so the batches
        // between later passes are paced to a turn of about `BATCH_TIME`, not
        // cut to a slice, and no longer.''','''        // A pass soon after the storm cleared the backlog, so the batches
        // between later passes are paced to about `BATCH_TIME`, not cut to a
        // slice, and no longer.''')
s=s.replace('''/// bound stays early, and the long polls get batches paced to a turn again.''','''/// bound stays early, and the long polls get paced batches again.''')
open(p,'w').write(s)
