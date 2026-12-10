//! The crash search of `src/search` as a standing check: the bounded searches that
//! `search.expected` names must show exactly the classes of broken promises it lists. `run.sh`
//! runs the same check through `commonware-differential search-check`.
//!
//! ```text
//!  cargo test --release --test crash_search -- --nocapture
//! ```
//!
//! On the production code no search shows a class in scope: after any crashes an open returns the
//! last completed commit or one in flight since. The searches with the adversary show only classes
//! outside scope, each resting on a torn or cut copy whose bytes end in their own CRC-32C.

use commonware_differential::check_classes;

#[test]
fn the_search_shows_the_expected_classes() {
    let (summary, diff) = check_classes(include_str!("../search.expected"));
    for line in &summary {
        println!("{line}");
    }
    assert!(
        diff.is_empty(),
        "the crash search differs from search.expected (+ a class no line lists, - a listed \
         class not shown):\n{}",
        diff.join("\n")
    );
}
