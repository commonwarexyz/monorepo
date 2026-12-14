#[cfg(test)]
mod tests {
    use commonware_macros::test_traced;
    use rstest::rstest;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tracing::{debug, error, info};

    #[test_traced("INFO")]
    fn test_info_level() {
        info!("This is an info log");
        debug!("This is a debug log (won't be shown)");
        assert_eq!(2 + 2, 4);
    }

    #[test_traced]
    fn test_default_level() {
        debug!("This is a debug log");
        assert_eq!(3 * 3, 9);
    }

    #[test_traced("ERROR")]
    fn test_error_level() {
        error!("This is an error log");
        assert_eq!(5 * 2, 10);
    }

    /// Each case of a parametrized test is registered once, so one process runs it once.
    #[rstest]
    #[case::first(0)]
    #[case::second(1)]
    #[test_traced]
    fn test_rstest_case_runs_once(#[case] case: usize) {
        static RUNS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];
        assert_eq!(
            RUNS[case].fetch_add(1, Ordering::SeqCst),
            0,
            "case is registered more than once"
        );
    }
}
