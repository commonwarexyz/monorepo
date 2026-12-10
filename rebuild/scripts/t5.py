
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
old='''/// A busy worker takes from the global queue on exactly every configured
/// interval. A task queued there just after one take runs after the interval's
/// other polls, none of them at 1.'''
new='''/// A busy worker takes from the global queue at least every configured
/// interval. A task queued there just after one take runs after at most the
/// interval's other polls, none of them at 1. The chain's polls spawn threads,
/// so they are long enough for pacing to bring the looks forward, but never
/// closer than every other poll.'''
assert s.count(old)==1; s=s.replace(old,new)
old='''            // The first task waits for wherever the countdown stood. Each later
            // one is queued while its predecessor polls, so it waits exactly
            // one interval. The runner's metrics task sleeps for ten seconds
            // after its first poll, so it takes none of those polls.
            assert_eq!(records.len(), CHAIN);
            for pair in records.windows(2) {
                assert_eq!(
                    pair[1] - pair[0],
                    interval as usize - 1,
                    "interval {interval}"
                );
            }'''
new='''            // The first task waits for wherever the countdown stood. Each later
            // one is queued while its predecessor polls, so it waits at most
            // one interval, and at least the shortest paced countdown. The
            // runner's metrics task sleeps for ten seconds after its first
            // poll, so it takes none of those polls.
            assert_eq!(records.len(), CHAIN);
            let shortest = interval.min(MIN_SPAN) as usize - 1;
            for pair in records.windows(2) {
                let waited = pair[1] - pair[0];
                assert!(
                    (shortest..interval as usize).contains(&waited),
                    "interval {interval}: waited {waited}"
                );
            }'''
assert s.count(old)==1; s=s.replace(old,new)
open(p,'w').write(s)
