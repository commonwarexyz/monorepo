#![cfg(feature = "test-utils")]
#![no_std]

extern crate std as harness;

use commonware_macros::test_traced;
use harness::{env, thread};
use tracing::{Span, callsite, info_span, subscriber};

// This binary runs one test so no other subscriber affects callsite registration.
#[test_traced]
fn untraced_thread_does_not_poison_or_bypass_test_filter() {
    fn worker_first() -> Span {
        info_span!("test.worker_first")
    }

    fn traced_first() -> Span {
        info_span!("test.traced_first")
    }

    // Worker-first: a plain thread registers the callsite while the test subscriber is live.
    let worker_span = thread::spawn(worker_first).join().unwrap();
    assert!(worker_span.is_disabled());
    let disabled = worker_first().is_disabled();
    if env::var_os("RUST_LOG").is_none() {
        assert!(!disabled);
    }

    // Registration on the test thread must agree for any RUST_LOG filter.
    callsite::rebuild_interest_cache();
    assert_eq!(disabled, worker_first().is_disabled());

    // Traced-first: a live span on the test thread must not hand a dummy ID to plain threads.
    let test_span = traced_first();
    if env::var_os("RUST_LOG").is_none() {
        assert!(!test_span.is_disabled());
    }
    assert!(thread::spawn(traced_first).join().unwrap().is_disabled());
    thread::spawn(move || drop(test_span)).join().unwrap();

    // The test harness must leave the process-wide global subscriber slot available.
    assert!(subscriber::set_global_default(subscriber::NoSubscriber::new()).is_ok());
}
