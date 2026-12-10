#[cfg(test)]
mod tests {
    use loom::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering::*, fence},
        },
        thread,
    };

    // A worker is already parked. An accepted wake satisfies the duty, as
    // does a nonempty scan by the worker returning the last count.
    fn push_against_return(early_check: bool) {
        loom::model(move || {
            let queue = Arc::new(AtomicUsize::new(0));
            let count = Arc::new(AtomicUsize::new(1));
            let push = {
                let queue = queue.clone();
                let count = count.clone();
                thread::spawn(move || {
                    queue.store(2, Release);
                    fence(SeqCst);
                    count.load(Relaxed) == 0
                })
            };

            assert_eq!(count.fetch_sub(1, Release), 1);
            let saw_queue = if early_check {
                let saw = queue.load(Acquire) >= 2;
                fence(SeqCst);
                saw
            } else {
                fence(SeqCst);
                queue.load(Acquire) >= 2
            };
            assert!(push.join().unwrap() || saw_queue, "missed persistent backlog");
        });
    }

    #[test]
    fn post_fence_scan() { push_against_return(false); }

    #[test]
    #[should_panic(expected = "missed persistent backlog")]
    fn pre_fence_scan_mutant() { push_against_return(true); }

    // A thief has released its victim claim and published extras in its
    // destination. A second thief stole a singleton. Only its gated scan
    // is modelled when it is the last return. The parker is already visible.
    fn other_thief(release: bool) {
        loom::model(move || {
            let tail = Arc::new(AtomicUsize::new(0));
            let count = Arc::new(AtomicUsize::new(2));
            let first = {
                let tail = tail.clone();
                let count = count.clone();
                thread::spawn(move || {
                    tail.store(2, Release);
                    count.fetch_sub(1, if release { Release } else { Relaxed });
                })
            };

            if count.fetch_sub(1, Release) == 1 {
                fence(SeqCst);
                assert!(tail.load(Acquire) >= 2, "missed moved backlog");
            }
            first.join().unwrap();
        });
    }

    #[test]
    fn gate_acquires_nonfinal_steal() { other_thief(true); }

    #[test]
    #[should_panic(expected = "missed moved backlog")]
    fn relaxed_nonfinal_steal_mutant() { other_thief(false); }

    // A locked global take moves a share behind existing local work, then
    // stores zero to the mirror. A parked peer has delegated to the returner.
    fn move_global_share(local_first: bool) {
        loom::model(move || {
            let global = Arc::new(AtomicUsize::new(2));
            let local = Arc::new(AtomicUsize::new(1));
            let take = {
                let global = global.clone();
                let local = local.clone();
                thread::spawn(move || {
                    local.store(2, Release);
                    global.store(0, Release);
                })
            };

            fence(SeqCst);
            let has_work = if local_first {
                local.load(Acquire) >= 2 || global.load(Acquire) != 0
            } else {
                global.load(Acquire) != 0 || local.load(Acquire) >= 2
            };
            assert!(has_work, "missed global transfer");
            take.join().unwrap();
        });
    }

    #[test]
    fn mirror_first() { move_global_share(false); }

    #[test]
    #[should_panic(expected = "missed global transfer")]
    fn local_first_mutant() { move_global_share(true); }
}
