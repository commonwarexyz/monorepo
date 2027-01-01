#[cfg(all(test, feature = "test-utils"))]
mod tests {
    use commonware_macros::test_async;
    use rstest::rstest;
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

    /// Each case of a parametrized test is registered once, so one process runs it once.
    #[rstest]
    #[case::first(0)]
    #[case::second(1)]
    #[test_attr(test_async)]
    async fn test_rstest_case_runs_once(#[case] case: usize) {
        static RUNS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
        assert_eq!(
            RUNS[case].fetch_add(1, Ordering::SeqCst),
            0,
            "case is registered more than once"
        );
    }
}
