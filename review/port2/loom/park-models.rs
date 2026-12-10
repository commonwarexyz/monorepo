    /// A foreign push and the last parking searcher race. The push claims
    /// worker zero, which had already observed its parker. Its ring wait is
    /// rejected, so it returns its count before a blocking catch-up callback.
    /// Worker two can also run a catch-up callback after Park::Run and before
    /// its next take. Neither callback can guarantee progress on queued work.
    /// Optionally a fourth worker makes its own queue stealable and enters a
    /// long poll. Worker one is the spare that can run the outstanding work.
    fn park_global_handoff(local_backlog: bool) {
        use crate::iouring::sched::pool::tests::{push, task};

        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(move || {
            let (pool, parkers) = Pool::new(if local_backlog { 4 } else { 3 });
            let pool = Arc::new(pool);
            let set = Tasks::new(1);
            let mut claimed = Searcher::new(&pool, 0);
            let mut spare = Searcher::new(&pool, 1);
            let seen_claimed = parkers[0].observe();
            let seen_spare = parkers[1].observe();
            assert_eq!(claimed.prepare_park(&pool.queue(0).owner()), Park::Wait);
            assert_eq!(spare.prepare_park(&pool.queue(1).owner()), Park::Wait);

            // Worker two searched empty and has not yet published its idle
            // bit. The production count and Searcher::searching reflect that.
            pool.idle().searching.store(1, Ordering::Relaxed);
            let returning = thread::spawn({
                let pool = pool.clone();
                move || {
                    let mut searcher = Searcher::new(&pool, 2);
                    searcher.searching = true;
                    let result = searcher.prepare_park(&pool.queue(2).owner());
                    if result == Park::Wait {
                        searcher.finish_park();
                    }
                    searcher.leave_search();
                    result
                }
            });

            let local = local_backlog.then(|| {
                let (first_task, first) = task(&set);
                let (second_task, second) = task(&set);
                let pool = pool.clone();
                thread::spawn(move || {
                    let mut ready = pool.queue(3).owner();
                    pool.enqueue(&mut ready, first);
                    pool.enqueue(&mut ready, second);
                    (ready, first_task, second_task)
                })
            });

            let global = push(&pool, &set);
            // The first claim selects worker zero. If another thread claimed
            // its bit but has yet to notify it, wait for that notification.
            // Only an actual ring-arm rejection implies a catch-up callback.
            let rejected = !parkers[0].arm_ring(seen_claimed).still_idle();
            if !rejected {
                let _ = parkers[0].park(seen_claimed, None);
            }
            claimed.finish_park();
            assert!(claimed.searching);
            claimed.leave_search();

            let park = returning.join().unwrap();
            let backlog = local.map(|worker| worker.join().unwrap());
            let woke_spare = parkers[1].moved(seen_spare);
            assert_eq!(woke_spare, !pool.idle().is_idle(1));
            assert!(!spare.queues.global().is_empty());
            if local_backlog {
                assert!(pool.has_stealable(1));
            }

            // Record the wake before teardown releases duties. No runnable
            // has been taken and no further publication is required.
            spare.finish_park();
            spare.leave_search();
            pool.pop().unwrap().discard();
            global.clear();
            if let Some((mut ready, first, second)) = backlog {
                ready.discard();
                first.clear();
                second.clear();
            }
            if park == Park::Run && rejected {
                assert!(woke_spare, "Park::Run entered catch-up with a spare asleep and work queued");
            }
        });
    }

    #[test]
    fn test_park_global_return_before_blocking_catch_up() {
        park_global_handoff(false);
    }

    #[test]
    fn test_global_push_and_local_backlog_racing_park_return() {
        park_global_handoff(true);
    }

