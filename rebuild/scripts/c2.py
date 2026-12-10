
p='/workspace/rebuild/arms/runtime/src/iouring/runtime/tests.rs'
s=open(p).read()
i=s.index('/// A task that sleeps again right after each wake, for a period of two paced')
j=s.index('/// A storm of sleeps due at once beside a task whose every poll outlasts the')
new='''/// A task that sleeps again right after each wake, for a period of two paced
/// batches, beside a task that requeues itself after short polls, wakes within
/// a few of those polls of each deadline. Its sleep comes due within a batch,
/// and the batch ends at the deadline rather than at its paced size. Otherwise
/// each deadline would fall just after a pass, a few polls after the one that
/// fired the previous sleep, and every wake would wait a whole batch, about
/// BTBATCH_TIME / POLLBT polls.
///
/// Lateness is counted in the requeuing task's polls that start at or after
/// the deadline before the wake, not in time, so a slow or preempted host,
/// which stretches the polls and the batch alike, leaves the count alone.
#[test]
fn test_periodic_sleep_ends_the_batch_at_its_deadline() {
    /// Time each poll of the requeuing task spins.
    const POLL: Duration = Duration::from_micros(20);

    /// Sleeps measured, after as many that let the batch size settle.
    const SLEEPS: usize = 40;

    Runner::new(config()).start(|context| async move {
        // When each poll of the requeuing task started, in order, since the
        // only worker runs it and the sleeper alike.
        let starts = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let spinner = context.child("spinner").spawn({
            let (starts, stop) = (starts.clone(), stop.clone());
            move |_| async move {
                while !stop.load(Ordering::Relaxed) {
                    let began = Instant::now();
                    starts.lock().push(began);

                    while began.elapsed() < POLL {
                        std::hint::spin_loop();
                    }

                    reschedule().await;
                }
            }
        });

        let period = 2 * BATCH_TIME;
        let sleeper = context.child("sleeper").spawn({
            let starts = starts.clone();
            move |context| async move {
                let mut late = Vec::new();

                for _ in 0..2 * SLEEPS {
                    let deadline = Instant::now() + period;
                    context.sleep(period).await;
                    let starts = starts.lock();
                    let before = starts.partition_point(|start| *start < deadline);
                    late.push(starts.len() - before);
                }

                late
            }
        });

        let mut late = sleeper.await.unwrap().split_off(SLEEPS);
        stop.store(true, Ordering::Relaxed);
        spinner.await.unwrap();

        // Behind a whole batch, the median would be about 25 polls.
        late.sort_unstable();
        let median = late[SLEEPS / 2];
        assert!(median <= 6, "median lateness of {median} polls");
    });
}

'''
s=s[:i]+new.replace('BT',chr(96))+s[j:]
open(p,'w').write(s)
