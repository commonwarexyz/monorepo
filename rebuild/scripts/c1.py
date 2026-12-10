
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/runtime.rs'
s=open(p).read()
def sub(old,new):
    global s
    n=s.count(old)
    if n!=1: sys.exit(f"expected 1 got {n}: {old[:80]!r}")
    s=s.replace(old,new)
sub('''/// A batch that polls its full size is timed from the service pass before it,
/// whose time sample it reuses, with one clock read at its end. The next
/// batch's size is scaled so it lasts about this long: it shrinks at once,
/// grows at most twofold, and stays between one poll and [`BATCH_SIZE`]. Polls
/// short enough to fill a batch within this time keep [`BATCH_SIZE`]. A batch
/// that ends early, because the run queue emptied, the backlog slice ran out
/// or a deadline came due, reads no clock and leaves the size, as does a batch
/// after an idle wait.''','''/// A batch that its limit ends, its paced size or the deadline cap below, is
/// timed from the service pass before it, whose time sample it reuses, with
/// one clock read at its end, which gives the time per poll. Only a batch that
/// polls its full size rescales the size, so that the next batch lasts about
/// this long: it shrinks at once, grows at most twofold, and stays between one
/// poll and [`BATCH_SIZE`]. Polls short enough to fill a batch within this
/// time keep [`BATCH_SIZE`]. A batch that ends early because the run queue
/// emptied or the backlog slice ran out reads no clock and changes nothing, as
/// does a batch after an idle wait.''')
sub('''/// at the time to that deadline divided by the time per poll the last timed
/// batch measured. Without the cap''','''/// at the time to that deadline divided by the time per poll the latest timed
/// batch measured, capped or not, so a worker whose every batch the cap ends
/// still follows its polls' length. Without the cap''')
sub('''    /// Size the next batch of task polls from a batch that polled its full
    /// size, timed from the latest service pass, so that a batch lasts about
    /// [`BATCH_TIME`]. After an idle wait the size stays.
    #[cold]
    #[inline(never)]
    fn pace_batch(&mut self) {
        let Some(start) = self.last_pass else {
            return;
        };

        // Shrink at once, grow at most twofold, so a few short polls do not
        // send a worker of long polls back to a full batch.
        let elapsed = start.elapsed().as_nanos().max(1);
        let polls = self.batch as u128;
        self.poll_nanos = (elapsed / polls).max(1);
        let next = ((polls * BATCH_TIME.as_nanos() + elapsed / 2) / elapsed).min(2 * polls);
        self.batch = next.clamp(1, BATCH_SIZE as u128) as usize;
    }''','''    /// Time a batch that its limit ended after `polled` polls, from the
    /// latest service pass, for the time per poll that the deadline cap uses.
    /// A batch that polled its full paced size, `full`, also sizes the next
    /// batch so that it lasts about [`BATCH_TIME`]. After an idle wait neither
    /// changes.
    #[cold]
    #[inline(never)]
    fn pace_batch(&mut self, polled: usize, full: bool) {
        let Some(start) = self.last_pass else {
            return;
        };
        let elapsed = start.elapsed().as_nanos().max(1);
        let polls = polled as u128;
        self.poll_nanos = (elapsed / polls).max(1);

        // Shrink at once, grow at most twofold, so a few short polls do not
        // send a worker of long polls back to a full batch.
        if full {
            let next = ((polls * BATCH_TIME.as_nanos() + elapsed / 2) / elapsed).min(2 * polls);
            self.batch = next.clamp(1, BATCH_SIZE as u128) as usize;
        }
    }''')
sub('''    /// of the latest timed batch (see [`BATCH_TIME`]).''','''    /// of the latest timed batch, capped or not (see [`BATCH_TIME`]).''')
sub('''                let mut polled = 0;
                for _ in 0..self.batch_limit() {''','''                let limit = self.batch_limit();
                let mut polled = 0;
                for _ in 0..limit {''')
sub('''                // Only a batch that its paced size ended says how long that
                // size takes to poll. One capped at a deadline polls fewer.
                if polled == self.batch {
                    self.pace_batch();
                }''','''                // A batch that its limit ended says how long a poll takes, and
                // only one that its paced size ended rescales that size. One
                // that ran out of work or the backlog slice says neither.
                if polled != 0 && polled == limit {
                    self.pace_batch(polled, limit == self.batch);
                }''')
open(p,'w').write(s)
