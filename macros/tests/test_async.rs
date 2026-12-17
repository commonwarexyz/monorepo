#[cfg(test)]
mod tests {
    use commonware_macros::test_async;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test_async]
    async fn test_async_fn() {
        assert_eq!(2 + 2, 4);
    }

    #[test_async]
    #[should_panic(expected = "This test will panic")]
    async fn test_async_panic() {
        panic!("This test will panic");
    }

    /// A function that is already a test is registered once, so one process runs it once.
    #[test_async]
    #[test]
    async fn test_marked_test_runs_once() {
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        assert_eq!(
            RUNS.fetch_add(1, Ordering::SeqCst),
            0,
            "test is registered more than once"
        );
    }
}
