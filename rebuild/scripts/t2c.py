
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
def sub(old,new):
    global s
    n=s.count(old)
    if n!=1: sys.exit(f"expected 1 got {n}: {old[:80]!r}")
    s=s.replace(old,new)
sub('''        let mut shift = Shift::new(&pool, 3);

        // A last check in the future reads as no time elapsed, so pacing keeps
        // the interval however slowly this test runs.
        shift.checked = Some(Instant::now() + Duration::from_secs(3600));
''','''        let mut shift = Shift::new(&pool, 3);
''')
i=s.index('    /// Pacing scales the countdown so forced picks come about')
j=s.index('    /// A forced pick while recent polls were long takes only the oldest global')
s=s[:i]+'''    /// Pacing sets the countdown so forced picks come about [BTGLOBAL_CHECKBT]
    /// apart at the measured time per poll: it shrinks at once after long
    /// polls, grows at most twofold after short ones, cuts a running countdown
    /// to the new span, and stays between [BTMIN_SPANBT] and the interval. An
    /// interval of [BTMIN_SPANBT] or less is never paced.
    #[test]
    fn test_pace_sets_the_countdown_from_the_time_per_poll() {
        let pool = pool(2);
        let mut shift = Shift::new(&pool, 31);

        // Polls of 100 us cut the countdown to two picks, at once.
        shift.pace(100_000);
        assert_eq!((shift.span, shift.until_global), (2, 2));

        // Polls of 10 us double it, not more.
        shift.pace(10_000);
        assert_eq!(shift.span, 4);

        // Polls of 25 us give eight picks for 200 us.
        shift.pace(25_000);
        assert_eq!(shift.span, 8);

        // Short polls grow it back to the interval and no further.
        for expected in [16, 31, 31] {
            shift.pace(1_000);
            assert_eq!(shift.span, expected);
        }

        let mut shift = Shift::new(&pool, MIN_SPAN);
        shift.pace(100_000);
        assert_eq!(shift.span, MIN_SPAN);
    }

'''.replace('BT',chr(96))+s[j:]
sub('''            shift.until_global = 1;
            shift.checked =
                Some(Instant::now() - Duration::from_micros(if long { 3_100 } else { 10 }));''','''            shift.pace(if long { 100_000 } else { 1_000 });
            shift.until_global = 1;''')
sub('''            // The next pick is forced, after one interval of short or long
            // polls.''','''            // The next pick is forced, after batches of short or long polls.''')
open(p,'w').write(s)

p='/workspace/rebuild/arms/runtime/src/iouring/runtime.rs'
s=open(p).read()
old='''                if polled != 0 && polled == limit {
                    self.pace_batch(polled, limit == self.batch);
                }'''
assert s.count(old)==1
s=s.replace(old,'''                if polled != 0 && polled == limit {
                    self.pace_batch(polled, limit == self.batch);

                    // The pick cadence follows the same time per poll, so a
                    // pick reads no clock of its own.
                    shift.pace(self.poll_nanos);
                }''')
open(p,'w').write(s)
