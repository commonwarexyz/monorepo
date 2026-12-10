
import sys
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
old='''        tasks.extend((0..2).map(|_| push(&pool, &set)));
        let mut shift = Shift::new(&pool, 3);
        let mut pick = |ready: &mut Ready| {'''
new='''        tasks.extend((0..2).map(|_| push(&pool, &set)));
        let mut shift = Shift::new(&pool, 3);

        // A last check in the future reads as no time elapsed, so pacing keeps
        // the interval however slowly this test runs.
        shift.checked = Instant::now() + Duration::from_secs(3600);
        let mut pick = |ready: &mut Ready| {'''
assert s.count(old)==1; s=s.replace(old,new)
anchor='''    /// A take queues runnables only in the run queue's oldest half, besides the'''
assert s.count(anchor)==1
tests='''    /// Pacing scales the countdown so forced picks come about
    /// [`GLOBAL_CHECK`] apart: it shrinks at once after long polls, grows at
    /// most twofold after short ones, and stays between [`MIN_SPAN`] and the
    /// interval. An interval of [`MIN_SPAN`] or less is never paced.
    #[test]
    fn test_pace_scales_the_countdown_by_time() {
        let pool = pool(2);
        let mut shift = Shift::new(&pool, 31);
        let ago = |micros| Instant::now() - Duration::from_micros(micros);

        // Thirty-one polls of 100 us cut the countdown to two picks.
        shift.checked = ago(3_100);
        assert_eq!(shift.pace(), 2);

        // Two short picks double it, not more.
        shift.checked = ago(20);
        assert_eq!(shift.pace(), 4);

        // Polls of 25 us give eight picks for 200 us.
        shift.checked = ago(100);
        assert_eq!(shift.pace(), 8);

        // Short polls grow it back to the interval and no further.
        for expected in [16, 31, 31] {
            shift.checked = ago(10);
            assert_eq!(shift.pace(), expected);
        }

        let mut shift = Shift::new(&pool, MIN_SPAN);
        shift.checked = ago(3_100);
        assert_eq!(shift.pace(), MIN_SPAN);
    }

    /// A forced pick while recent polls were long takes only the oldest global
    /// runnable if the run queue holds at most one runnable, and an even share
    /// otherwise. A forced pick after short polls keeps the even share.
    #[test]
    fn test_paced_take_behind_a_lone_runnable_takes_one() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut tasks = Vec::new();
        let mut taken = Vec::new();

        // Each case: runnables in the run queue, whether recent polls were
        // long, and how many the forced pick moves out of eight global ones.
        for (queued, long, moved) in [(1, true, 1), (0, true, 1), (2, true, 5), (1, false, 5)] {
            for _ in 0..queued {
                let (task, runnable) = task(&set);
                queue(&mut ready, runnable);
                tasks.push(task);
            }
            tasks.extend((0..8).map(|_| push(&pool, &set)));

            // The next pick is forced, after one interval of short or long
            // polls.
            let mut shift = Shift::new(&pool, 31);
            shift.until_global = 1;
            shift.checked = Instant::now() - Duration::from_micros(if long { 3_100 } else { 10 });
            taken.push(shift.next(&mut ready).expect("the global queue is nonempty"));
            assert_eq!(ready.len(), queued + moved - 1, "{queued} queued, long {long}");

            while let Some(runnable) = ready.pop() {
                taken.push(runnable);
            }
            while let Some(runnable) = pool.pop() {
                taken.push(runnable);
            }
        }

        for runnable in taken {
            runnable.discard();
        }
        pool.close();
        for task in tasks {
            task.clear();
        }
    }

'''
s=s.replace(anchor, tests+anchor)
open(p,'w').write(s)
