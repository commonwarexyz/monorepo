
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
anchor='''/// A storm of sleeps due at once beside a task whose every poll outlasts the'''
assert s.count(anchor)==1
test='''/// A task that sleeps again right after each wake, for a period of two paced
/// batches, beside a task that requeues itself after short polls, wakes within
/// a few of those polls of each deadline. Its sleep comes due within a batch,
/// and the batch ends at the deadline rather than at its paced size. Otherwise
/// each deadline would fall just after a pass, a few polls after the one that
/// fired the previous sleep, and every wake would wait a whole batch.
#[test]
fn test_periodic_sleep_ends_the_batch_at_its_deadline() {
    /// Time each poll of the requeuing task spins.
    const POLL: Duration = Duration::from_micros(20);

    /// Sleeps measured, after as many that let the batch size settle.
    const SLEEPS: usize = 40;

    Runner::new(config()).start(|context| async move {
        let stop = Arc::new(AtomicBool::new(false));
        let spinner = context.child("spinner").spawn({
            let stop = stop.clone();
            move |_| async move {
                while !stop.load(Ordering::Relaxed) {
                    let began = Instant::now();

                    while began.elapsed() < POLL {
                        std::hint::spin_loop();
                    }

                    reschedule().await;
                }
            }
        });

        let period = 2 * BATCH_TIME;
        let sleeper = context.child("sleeper").spawn(move |context| async move {
            let mut late = Vec::new();

            for _ in 0..2 * SLEEPS {
                let at = Instant::now();
                context.sleep(period).await;
                late.push(at.elapsed().saturating_sub(period));
            }

            late
        });

        let mut late = sleeper.await.unwrap().split_off(SLEEPS);
        stop.store(true, Ordering::Relaxed);
        spinner.await.unwrap();

        // Behind a whole batch, the median would be most of `BATCH_TIME`.
        late.sort_unstable();
        let median = late[SLEEPS / 2];
        assert!(median < 10 * POLL, "median lateness {median:?}");
    });
}

'''
s=s.replace(anchor,test+anchor)
open(p,'w').write(s)
