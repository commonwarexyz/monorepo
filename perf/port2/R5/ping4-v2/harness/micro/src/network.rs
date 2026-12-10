//! Shared runtime configuration and connection setup for network benchmarks.

use commonware_runtime::{Listener as _, ListenerOf, Network, SinkOf, StreamOf, iouring};
use std::{net::SocketAddr, time::Duration};

use super::iouring_config;

/// Connect and read/write timeout shared by both network implementations.
///
/// The runtime applies this to dial, accept, and established I/O calls.
const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn iouring_runner() -> iouring::Runner {
    iouring::Runner::new(
        iouring_config()
            .with_connect_timeout(NETWORK_TIMEOUT)
            .with_read_write_timeout(NETWORK_TIMEOUT),
    )
}

/// Client and server halves for one established connection.
///
/// Client halves are first, followed by server halves.
pub(super) type Connection<N> = (SinkOf<N>, StreamOf<N>, SinkOf<N>, StreamOf<N>);

/// Bind a listener to an ephemeral IPv4 loopback port.
pub(super) async fn bind_loopback<N: Network>(network: &N) -> ListenerOf<N> {
    network
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("failed to bind benchmark listener")
}

/// Establish one connection through concurrent public dial and accept calls.
pub(super) async fn connect<N: Network>(
    network: &N,
    listener: &mut ListenerOf<N>,
    address: SocketAddr,
) -> Connection<N> {
    let (accepted, dialed) = futures::join!(listener.accept(), network.dial(address));
    let (_, server_sink, server_stream) = accepted.expect("failed to accept benchmark connection");
    let (client_sink, client_stream) = dialed.expect("failed to dial benchmark listener");
    (client_sink, client_stream, server_sink, server_stream)
}

/// Establish `width` connections before a steady-state measurement begins.
pub(super) async fn connections<N: Network>(network: &N, width: usize) -> Vec<Connection<N>> {
    let mut listener = bind_loopback(network).await;
    let address = listener
        .local_addr()
        .expect("failed to read benchmark listener address");
    let mut connections = Vec::with_capacity(width);
    for _ in 0..width {
        connections.push(connect(network, &mut listener, address).await);
    }
    connections
}
