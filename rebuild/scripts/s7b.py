
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/runtime.rs'
s=open(p).read()
def sub(old,new):
    global s
    n=s.count(old)
    if n!=1: sys.exit(f"expected 1 got {n}: {old[:80]!r}")
    s=s.replace(old,new)
sub('''/// short enough to fill a batch within this time keep [`BATCH_SIZE`]. A batch
/// that ends early, because the run queue emptied or the backlog slice ran
/// out, reads no clock and leaves the size, as does a batch after an idle wait.
const BATCH_TIME: Duration = Duration::from_micros(500);''','''/// short enough to fill a batch within this time keep [`BATCH_SIZE`]. A batch
/// that ends early, because the run queue emptied, the backlog slice ran out
/// or a deadline came due, reads no clock and leaves the size, as does a batch
/// after an idle wait.
///
/// Only a service pass fires a sleep, so a batch also ends about when the
/// worker's earliest sleep or request deadline comes due: its polls are capped
/// at the time to that deadline divided by the time per poll the last timed
/// batch measured. Without the cap a sleep that comes due just after a pass
/// waits a whole batch, and a task that sleeps again right after each wake,
/// for a period that is a multiple of the batch's length, comes due just after
/// a pass every time. The cap reads no clock and stays off until a batch has
/// been timed.
const BATCH_TIME: Duration = Duration::from_micros(500);''')
sub('''    /// When the latest service pass sampled the time, unless the worker waited
    /// idle since, which would make the next batch read as long.
    last_pass: Option<Instant>,''','''    /// When the latest service pass sampled the time, unless the worker waited
    /// idle since, which would make the next batch read as long.
    last_pass: Option<Instant>,
    /// Nanoseconds per poll in the latest timed batch, or zero before the
    /// first, which caps a batch at the worker's next deadline.
    poll_nanos: u128,''')
sub('''            batch: BATCH_SIZE,
            last_pass: None,''','''            batch: BATCH_SIZE,
            last_pass: None,
            poll_nanos: 0,''')
sub('''        let elapsed = start.elapsed().as_nanos().max(1);
        let polls = self.batch as u128;
        let next = ((polls * BATCH_TIME.as_nanos() + elapsed / 2) / elapsed).min(2 * polls);
        self.batch = next.clamp(1, BATCH_SIZE as u128) as usize;
    }''','''        let elapsed = start.elapsed().as_nanos().max(1);
        let polls = self.batch as u128;
        self.poll_nanos = (elapsed / polls).max(1);
        let next = ((polls * BATCH_TIME.as_nanos() + elapsed / 2) / elapsed).min(2 * polls);
        self.batch = next.clamp(1, BATCH_SIZE as u128) as usize;
    }

    /// Polls the next batch may make: its paced size, capped so that the batch
    /// ends about when this worker's earliest sleep or request deadline after
    /// the latest service pass comes due, as estimated from the time per poll
    /// of the latest timed batch (see [`BATCH_TIME`]). A deadline at or before
    /// that pass, or no timed batch yet, leaves the paced size.
    #[inline]
    fn batch_limit(&self) -> usize {
        let Some(start) = self.last_pass else {
            return self.batch;
        };
        if self.poll_nanos == 0 {
            return self.batch;
        }

        // A cap that ends the batch just before the deadline leaves the next
        // batch one poll, after which a pass fires it.
        match self.local.borrow().next_deadline() {
            Some(deadline) if deadline > start => {
                let polls = (deadline - start).as_nanos().div_ceil(self.poll_nanos);
                polls.min(self.batch as u128) as usize
            }
            _ => self.batch,
        }
    }''')
sub('''                let mut polled = 0;
                for _ in 0..self.batch {''','''                let mut polled = 0;
                for _ in 0..self.batch_limit() {''')
sub('''                // Only a batch that its size ended says how long that size
                // takes to poll.''','''                // Only a batch that its paced size ended says how long that size
                // takes to poll. One capped at a deadline polls fewer.''')
open(p,'w').write(s)
