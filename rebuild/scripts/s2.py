
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
def sub(old,new):
    global s
    assert s.count(old)==1, old[:80]
    s=s.replace(old,new)
sub('''    /// Receives without a deadline registered ahead of the storm. A pass
    /// stages at most [`MAX_FLUSHES`] requests through the one-entry SQ.
    const FILLERS: usize = 4 * BUDGET as usize;

    /// Most passes before the deadline: one per full batch of long polls,
    /// and one more at each end.
    const PASSES: usize =
        LEAD.as_micros() as usize / (BATCH_SIZE * 2 * BACKLOG_SLICE.as_micros() as usize) + 2;

    // Those passes stage at most half of the fillers.
    const _: () = assert!(2 * PASSES * MAX_FLUSHES <= FILLERS);''','''    /// Most passes before the deadline: one per turn of long polls, which
    /// batch pacing holds to about [`TURN_TIME`], and one more at each end.
    const PASSES: usize = LEAD.as_micros() as usize / TURN_TIME.as_micros() as usize + 2;

    /// Receives without a deadline registered ahead of the storm. A pass
    /// stages at most [`MAX_FLUSHES`] requests through the one-entry SQ, so
    /// the passes before the deadline stage at most half of them.
    const FILLERS: usize = 2 * PASSES * MAX_FLUSHES;''')
sub('''        // A pass soon after the storm cleared the backlog, so a full batch of
        // long polls, and no more, ran between two later passes.
        assert_eq!(
            longest, BATCH_SIZE,
            "longest run of long polls between passes in {MEASURED} after the storm"
        );''','''        // A pass soon after the storm cleared the backlog, so the batches
        // between later passes are paced to a turn of about `TURN_TIME`, not
        // cut to a slice, and no longer.
        let paced = (TURN_TIME.as_micros() / (2 * BACKLOG_SLICE.as_micros())) as usize;
        assert!(
            (2..=paced).contains(&longest),
            "longest run of long polls between passes in {MEASURED} after the storm: {longest}"
        );''')
open(p,'w').write(s)
