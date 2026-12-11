use crate::{
    IoBufs, SinkOf, StreamOf,
    telemetry::metrics::{Counter, Register, raw},
};
use commonware_macros::stability;
#[stability(ALPHA)]
use std::num::NonZeroUsize;
use std::{net::SocketAddr, sync::Arc};

#[derive(Debug)]
/// Tracks network metrics.
struct Metrics {
    /// Number of connections created by dialing us.
    inbound_connections: Counter,
    /// Number of connections created by dialing others.
    outbound_connections: Counter,
    /// Bandwidth used by receiving data from others.
    inbound_bandwidth: Counter,
    /// Bandwidth used by sending data to others.
    outbound_bandwidth: Counter,
}

impl Metrics {
    fn new(registry: &mut impl Register) -> Self {
        Self {
            inbound_connections: registry.register(
                "inbound_connections",
                "Number of connections created by dialing us",
                raw::Counter::default(),
            ),
            outbound_connections: registry.register(
                "outbound_connections",
                "Number of connections created by dialing others",
                raw::Counter::default(),
            ),
            inbound_bandwidth: registry.register(
                "inbound_bandwidth",
                "Bandwidth used by receiving data from others",
                raw::Counter::default(),
            ),
            outbound_bandwidth: registry.register(
                "outbound_bandwidth",
                "Bandwidth used by sending data to others",
                raw::Counter::default(),
            ),
        }
    }
}

/// Sends using the `inner` sink and tracks metrics for it.
pub struct Sink<S: crate::Sink> {
    inner: S,
    metrics: Arc<Metrics>,
}

impl<S: crate::Sink> crate::Sink for Sink<S> {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), crate::Error> {
        let bufs = bufs.into();
        let len = bufs.len();
        self.inner.send(bufs).await?;
        self.metrics.outbound_bandwidth.inc_by(len as u64);
        Ok(())
    }
}

#[stability(ALPHA)]
impl<S: crate::Shutdown> crate::Shutdown for Sink<S> {
    async fn shutdown(self) -> Result<(), crate::Error> {
        self.inner.shutdown().await
    }
}

/// Receives from the `inner` stream and tracks metrics for it.
pub struct Stream<S: crate::Stream> {
    inner: S,
    metrics: Arc<Metrics>,
}

impl<S: crate::Stream> crate::Stream for Stream<S> {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, crate::Error> {
        let bufs = self.inner.recv(len).await?;
        self.metrics.inbound_bandwidth.inc_by(len as u64);
        Ok(bufs)
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        self.inner.peek(max_len)
    }
}

#[stability(ALPHA)]
impl<S: crate::RecvSome> crate::RecvSome for Stream<S> {
    async fn recv_some(&mut self, max: NonZeroUsize) -> Result<Option<IoBufs>, crate::Error> {
        let bufs = self.inner.recv_some(max).await?;
        if let Some(bufs) = &bufs {
            // Count the bytes delivered, not the caller's limit.
            self.metrics.inbound_bandwidth.inc_by(bufs.len() as u64);
        }
        Ok(bufs)
    }
}

/// Listens for incoming connections using the `inner` listener
/// and tracks metrics for it.
pub struct Listener<L: crate::Listener> {
    inner: L,
    metrics: Arc<Metrics>,
}

impl<L: crate::Listener> crate::Listener for Listener<L> {
    type Sink = Sink<L::Sink>;
    type Stream = Stream<L::Stream>;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), crate::Error> {
        let (addr, sink, stream) = self.inner.accept().await?;
        self.metrics.inbound_connections.inc();
        Ok((
            addr,
            Sink {
                inner: sink,
                metrics: self.metrics.clone(),
            },
            Stream {
                inner: stream,
                metrics: self.metrics.clone(),
            },
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.inner.local_addr()
    }
}

/// A metered network implementation which wraps another
/// [crate::Network] and tracks metrics for it.
#[derive(Debug, Clone)]
pub struct Network<N: crate::Network> {
    inner: N,
    /// Metrics for the network.
    /// Note these are not tracked on a per-connection basis.
    /// That would be nice but it would be very expensive
    /// and potentially an OOM vector.
    metrics: Arc<Metrics>,
}

impl<N: crate::Network> Network<N> {
    /// Wraps `inner` to make it metered.
    /// The `registry` is used to register the metrics.
    pub(crate) fn new(inner: N, registry: &mut impl Register) -> Self {
        let metrics = Metrics::new(registry);
        Self {
            inner,
            metrics: Arc::new(metrics),
        }
    }
}

impl<N: crate::Network> crate::Network for Network<N> {
    type Listener = Listener<N::Listener>;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, crate::Error> {
        let inner = self.inner.bind(socket).await?;
        Ok(Listener {
            inner,
            metrics: self.metrics.clone(),
        })
    }

    async fn dial(
        &self,
        socket: SocketAddr,
    ) -> Result<(SinkOf<Self>, StreamOf<Self>), crate::Error> {
        let (sink, stream) = self.inner.dial(socket).await?;
        self.metrics.outbound_connections.inc();
        Ok((
            Sink {
                inner: sink,
                metrics: self.metrics.clone(),
            },
            Stream {
                inner: stream,
                metrics: self.metrics.clone(),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Clock, Listener as _, Network as _, RecvSome as _, Runner, Shutdown as _, Sink as _,
        Spawner, Stream as _, Supervisor as _,
        network::{
            deterministic::Network as DeterministicNetwork, metered::Network as MeteredNetwork,
            tests,
        },
    };
    use commonware_macros::test_group;
    use commonware_utils::NZUsize;
    use rstest::rstest;
    use std::net::SocketAddr;

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_trait<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner + Clock,
    {
        runner.start(|context| async move {
            tests::test_network_trait(context, || {
                let mut registry = crate::telemetry::metrics::Registry::default();
                MeteredNetwork::new(DeterministicNetwork::default(), &mut registry)
            })
            .await;
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    #[test_group("slow")]
    fn test_stress_trait<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner + Clock,
    {
        runner.start(|context| async move {
            tests::stress_test_network_trait(context, || {
                let mut registry = crate::telemetry::metrics::Registry::default();
                MeteredNetwork::new(DeterministicNetwork::default(), &mut registry)
            })
            .await;
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_metrics<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            const MSG_SIZE: usize = 100;

            // Create a registry and network
            let mut registry = crate::telemetry::metrics::Registry::default();
            let network = MeteredNetwork::new(DeterministicNetwork::default(), &mut registry);

            // Set up server.
            // Note this is a deterministic network, so we can use any address
            // since we're not actually binding to a real socket.
            let addr = SocketAddr::from(([127, 0, 0, 1], 1234));
            let mut listener = network.bind(addr).await.unwrap();

            // Create a server task that accepts one connection and echoes data
            let server = context.child("server").spawn(|_| async move {
                let (_, mut sink, mut stream) = listener.accept().await.unwrap();
                let received = stream.recv(MSG_SIZE).await.unwrap();
                sink.send(received).await.unwrap();
            });

            // Send and receive data as client
            let (mut client_sink, mut client_stream) = network.dial(addr).await.unwrap();

            // Send fixed-size data and receive response
            let msg = vec![42u8; MSG_SIZE];
            client_sink.send(msg.clone()).await.unwrap();

            let response = client_stream.recv(MSG_SIZE).await.unwrap().coalesce();
            assert_eq!(response.len(), MSG_SIZE);
            assert_eq!(response, msg.as_slice());

            // Wait for server to complete
            server.await.unwrap();

            // Verify metrics were incremented correctly
            assert_eq!(network.metrics.inbound_connections.get(), 1,);
            assert_eq!(network.metrics.outbound_connections.get(), 1,);
            assert_eq!(
                network.metrics.inbound_bandwidth.get(),
                2 * MSG_SIZE as u64,
                "client and server should both have received MSG_SIZE"
            );
            assert_eq!(
                network.metrics.outbound_bandwidth.get(),
                2 * MSG_SIZE as u64,
                "client and server should both have sent MSG_SIZE"
            );
        });
    }

    #[rstest]
    #[case::tokio(crate::tokio::Runner::default())]
    #[cfg_attr(target_os = "linux", case::iouring(crate::iouring::Runner::default()))]
    fn test_recv_some_metrics<R: Runner>(#[case] runner: R)
    where
        R::Context: Spawner,
    {
        runner.start(|context| async move {
            const MSG_SIZE: usize = 10;

            let mut registry = crate::telemetry::metrics::Registry::default();
            let network = MeteredNetwork::new(DeterministicNetwork::default(), &mut registry);
            let addr = SocketAddr::from(([127, 0, 0, 1], 1234));
            let mut listener = network.bind(addr).await.unwrap();

            // The server sends one message and closes its write half.
            let server = context.child("server").spawn(|_| async move {
                let (_, mut sink, stream) = listener.accept().await.unwrap();
                sink.send(vec![42u8; MSG_SIZE]).await.unwrap();
                sink.shutdown().await.unwrap();
                stream
            });

            // A limit larger than the message, then the end-of-stream.
            let (sink, mut stream) = network.dial(addr).await.unwrap();
            let received = stream.recv_some(NZUsize!(1024)).await.unwrap().unwrap();
            assert_eq!(received.len(), MSG_SIZE);
            assert!(stream.recv_some(NZUsize!(1024)).await.unwrap().is_none());
            let _server_stream = server.await.unwrap();

            // Only delivered bytes count, not the limit.
            assert_eq!(network.metrics.inbound_bandwidth.get(), MSG_SIZE as u64);
            assert_eq!(network.metrics.outbound_bandwidth.get(), MSG_SIZE as u64);
            drop(sink);
        });
    }
}
