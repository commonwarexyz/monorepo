//! TCP connection establishment through matched public dial and accept calls.
//!
//! Listener binding and runtime construction are setup. Each iteration starts immediately before
//! concurrently polling one dial and one accept, then stops once both calls complete and their
//! results are validated. Dropping the established connection is excluded so the row represents
//! establishment, not socket teardown.

use super::network::{bind_loopback, connect, iouring_runner};
use commonware_runtime::{Listener as _, Network, Runner as _};
use std::time::{Duration, Instant};

/// Measure io_uring connection establishment inside one runtime root.
pub(super) fn run(iters: u64) -> Duration {
    iouring_runner().start(move |network| measure(network, iters))
}

/// Sum only the interval in which both sides establish each connection.
async fn measure<N: Network>(network: N, iters: u64) -> Duration {
    let mut listener = bind_loopback(&network).await;
    let address = listener
        .local_addr()
        .expect("failed to read benchmark listener address");
    let mut elapsed = Duration::ZERO;

    for _ in 0..iters {
        // Stop the interval before dropping the socket halves. This keeps close behavior and client
        // port reclamation out of the connect-and-accept measurement.
        let start = Instant::now();
        let connection = connect(&network, &mut listener, address).await;
        elapsed += start.elapsed();
        drop(connection);
    }

    elapsed
}
