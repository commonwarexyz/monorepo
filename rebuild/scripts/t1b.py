
import sys,re
p='/workspace/rebuild/arms/runtime/src/iouring/sched/pool.rs'
s=open(p).read()
s=s.replace('shift.checked = Instant::now() + Duration::from_secs(3600);','shift.checked = Some(Instant::now() + Duration::from_secs(3600));')
s=re.sub(r'shift\.checked = ago\((\d[\d_]*)\);', r'shift.checked = Some(ago(\1));', s)
old='shift.checked = Instant::now() - Duration::from_micros(if long { 3_100 } else { 10 });'
assert s.count(old)==1
s=s.replace(old,'shift.checked = Some(Instant::now() - Duration::from_micros(if long { 3_100 } else { 10 }));')
anchor='''    /// A forced pick while recent polls were long takes only the oldest global'''
assert s.count(anchor)==1
test='''    /// A forced pick that finds the global queue empty reads no clock and keeps
    /// the span, and the next one that finds work paces by the picks of all the
    /// forced picks since the last reading. After an idle wait the first
    /// reading only restarts the measurement.
    #[test]
    fn test_pace_counts_the_picks_of_skipped_checks() {
        let pool = pool(2);
        let set = Tasks::new(1);
        let mut ready = ready(&pool, 0);
        let mut shift = Shift::new(&pool, 31);

        // Two forced picks find nothing: 62 picks, no reading.
        shift.checked = Some(Instant::now() - Duration::from_micros(1_860));
        for _ in 0..62 {
            assert!(matches!(shift.step(|| None), Pick::Empty));
        }
        assert_eq!(shift.span, 31);

        // The third finds work. Its 93 picks in 1.86 ms give about ten for
        // 200 us, where the last span's 31 alone would give about three.
        let task = push(&pool, &set);
        for _ in 0..30 {
            assert!(matches!(shift.step(|| None), Pick::Global));
            assert!(pool.has_global());
            shift.until_global = shift.until_global.max(2);
            break;
        }
        shift.until_global = 1;
        assert!(matches!(shift.step(|| None), Pick::Global));
        assert!((9..=10).contains(&shift.span), "span {}", shift.span);
        shift.take_global(&mut ready).expect("the push is taken").discard();

        // After an idle wait, the next reading keeps the span.
        shift.rest();
        let span = shift.span;
        assert_eq!(shift.pace(), span);
        assert!(shift.checked.is_some());

        pool.close();
        task.clear();
    }

'''
s=s.replace(anchor,test+anchor)
open(p,'w').write(s)
