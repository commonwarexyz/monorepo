#[cfg(test)]
mod tests {
    use commonware_macros::test_traced;
    use rstest::rstest;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[cfg(not(target_arch = "wasm32"))]
    use std::{env, process::Command};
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

    #[cfg(not(target_arch = "wasm32"))]
    #[test_traced]
    fn field_directive_enables_nested_warnings() {
        const FILTER: &str = "[test.work{ok=true}]=warn";

        // Set RUST_LOG only in the child so sibling tests keep their filters.
        if env::var("RUST_LOG").as_deref() != Ok(FILTER) {
            let output = Command::new(env::current_exe().unwrap())
                .arg(stringify!(field_directive_enables_nested_warnings))
                .env("RUST_LOG", FILTER)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            return;
        }

        // The INFO span controls whether WARN events are enabled in its scope.
        assert!(!tracing::enabled!(tracing::Level::WARN));
        tracing::info_span!("test.work", ok = false).in_scope(|| {
            assert!(!tracing::enabled!(tracing::Level::WARN));
        });
        tracing::info_span!("test.work", ok = true).in_scope(|| {
            assert!(tracing::enabled!(tracing::Level::WARN));
            assert!(!tracing::enabled!(tracing::Level::INFO));
        });
        assert!(!tracing::enabled!(tracing::Level::WARN));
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
