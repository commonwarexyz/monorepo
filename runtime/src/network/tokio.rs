#[stability(ALPHA)]
use crate::IoBuf;
use crate::{Error, IoBufMut, IoBufs};
use commonware_macros::stability;
#[stability(ALPHA)]
use std::num::NonZeroUsize;
use std::{net::SocketAddr, time::Duration};
#[stability(ALPHA)]
use tokio::io::AsyncBufReadExt as _;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    time::timeout,
};
use tracing::warn;

/// Largest buffer allocated by one [crate::RecvSome::recv_some] call (64 KB),
/// independent of the caller's limit.
#[stability(ALPHA)]
const MAX_RECV_SOME: usize = 64 * 1024;

/// Implementation of [crate::Sink] for the [tokio] runtime.
pub struct Sink {
    write_timeout: Duration,
    sink: OwnedWriteHalf,
    state: SinkState,
}

/// Lifecycle state for the write-half of a connection.
enum SinkState {
    /// Sends may be attempted.
    Open,
    /// A send is currently in progress.
    Sending,
    /// The write-half has been shut down.
    Closed,
}

impl Sink {
    async fn close(&mut self) {
        if matches!(self.state, SinkState::Closed) {
            return;
        }
        let _ = self.sink.shutdown().await;
        self.state = SinkState::Closed;
    }

    async fn send_single(&mut self, buf: &[u8]) -> Result<(), Error> {
        self.sink
            .write_all(buf)
            .await
            .map_err(|_| Error::SendFailed)
    }

    async fn send_vectored(&mut self, bufs: &mut IoBufs) -> Result<(), Error> {
        self.sink
            .write_all_buf(bufs)
            .await
            .map_err(|_| Error::SendFailed)
    }
}

impl crate::Sink for Sink {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
        match self.state {
            SinkState::Open => {}
            SinkState::Sending => {
                self.close().await;
                return Err(Error::Closed);
            }
            SinkState::Closed => return Err(Error::Closed),
        }

        // Mark the sink as sending before awaiting so cancellation can be
        // detected by the next send.
        self.state = SinkState::Sending;

        let write_timeout = self.write_timeout;
        let bufs = bufs.into();
        let send = async {
            match bufs.try_into_single() {
                Ok(buf) => self.send_single(buf.as_ref()).await,
                Err(mut bufs) => self.send_vectored(&mut bufs).await,
            }
        };

        // Time out if we take too long to write
        let result = timeout(write_timeout, send)
            .await
            .unwrap_or(Err(Error::Timeout));

        // A failed send leaves the write-half unusable.
        if result.is_err() {
            self.close().await;
            return result;
        }

        // Mark the sink reusable on success.
        self.state = SinkState::Open;
        Ok(())
    }
}

#[stability(ALPHA)]
impl crate::Shutdown for Sink {
    async fn shutdown(mut self) -> Result<(), Error> {
        // A canceled or failed send leaves the sink unusable. Dropping it
        // performs the best-effort close.
        if !matches!(self.state, SinkState::Open) {
            return Err(Error::Closed);
        }

        // Clear any zero linger first, so closing the socket later lets the
        // kernel deliver queued bytes and the end-of-stream instead of resetting
        // the connection. Clearing linger cannot block a later close.
        #[allow(
            deprecated,
            reason = "only a nonzero linger blocks on close, and this clears it"
        )]
        self.sink.as_ref().set_linger(None)?;
        self.sink.shutdown().await?;

        // The write half is closed, so dropping the sink does nothing more.
        self.state = SinkState::Closed;
        Ok(())
    }
}

/// Implementation of [crate::Stream] for the [tokio] runtime.
///
/// Uses a [`BufReader`] to reduce syscall overhead. Multiple small reads
/// can be satisfied from the buffer without additional network operations.
pub struct Stream {
    read_timeout: Duration,
    stream: BufReader<OwnedReadHalf>,
    poisoned: bool,
    /// Whether [crate::RecvSome::recv_some] observed the peer's end-of-stream.
    eof: bool,
}

impl crate::Stream for Stream {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, Error> {
        if self.poisoned {
            return Err(Error::Closed);
        }

        // Pre-poison so that cancellation leaves the stream permanently closed
        // rather than silently corrupted.
        self.poisoned = true;

        let recv = async {
            // Read into the buffer's spare capacity, which is exactly `len` bytes, until it is
            // full. Its length grows only over bytes a read wrote.
            let mut buf = IoBufMut::with_capacity(len);
            while buf.len() < len {
                // A short receive already observed the end-of-stream, so no
                // more bytes can arrive once the read-ahead buffer is empty.
                if self.eof && self.stream.buffer().is_empty() {
                    return Err(Error::RecvFailed);
                }
                let read = self
                    .stream
                    .read_buf(&mut buf)
                    .await
                    .map_err(|_| Error::RecvFailed)?;
                if read == 0 {
                    return Err(Error::RecvFailed);
                }
            }
            Ok(IoBufs::from(buf.freeze()))
        };

        // Time out if we take too long to read
        let result = timeout(self.read_timeout, recv)
            .await
            .unwrap_or(Err(Error::Timeout));

        // Unpoison on success.
        if result.is_ok() {
            self.poisoned = false;
        }

        result
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        let buffered = self.stream.buffer();
        let len = std::cmp::min(buffered.len(), max_len);
        &buffered[..len]
    }
}

#[stability(ALPHA)]
impl crate::RecvSome for Stream {
    async fn recv_some(&mut self, max: NonZeroUsize) -> Result<Option<IoBufs>, Error> {
        if self.poisoned {
            return Err(Error::Closed);
        }

        // Bytes read ahead by exact receives precede the end-of-stream and need
        // no I/O.
        let buffered = self.stream.buffer();
        if !buffered.is_empty() {
            let len = buffered.len().min(max.get());
            let bytes = IoBuf::copy_from_slice(&buffered[..len]);
            self.stream.consume(len);
            return Ok(Some(IoBufs::from(bytes)));
        }
        if self.eof {
            return Ok(None);
        }

        // Pre-poison so that cancellation leaves the stream permanently closed.
        self.poisoned = true;

        // The read-ahead buffer is empty, so read once from the socket directly
        // into a bounded buffer, with no deadline.
        let mut buffer = IoBufMut::with_capacity(max.get().min(MAX_RECV_SOME));
        let read = self
            .stream
            .get_mut()
            .read_buf(&mut buffer)
            .await
            .map_err(|_| Error::RecvFailed)?;
        self.poisoned = false;

        if read == 0 {
            self.eof = true;
            return Ok(None);
        }
        Ok(Some(IoBufs::from(buffer.freeze())))
    }
}

/// Implementation of [crate::Listener] using the [tokio] runtime.
pub struct Listener {
    cfg: Config,
    listener: TcpListener,
}

impl crate::Listener for Listener {
    type Sink = Sink;
    type Stream = Stream;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), Error> {
        // Accept a new TCP stream
        let (stream, addr) = self.listener.accept().await.map_err(|_| Error::Closed)?;

        // Set TCP_NODELAY if configured
        if let Some(tcp_nodelay) = self.cfg.tcp_nodelay
            && let Err(err) = stream.set_nodelay(tcp_nodelay)
        {
            warn!(?err, "failed to set TCP_NODELAY");
        }

        // Set SO_LINGER to zero if configured
        if self.cfg.zero_linger
            && let Err(err) = stream.set_zero_linger()
        {
            warn!(?err, "failed to set SO_LINGER");
        }

        // Return the sink and stream
        let (stream, sink) = stream.into_split();
        Ok((
            addr,
            Sink {
                write_timeout: self.cfg.write_timeout,
                sink,
                state: SinkState::Open,
            },
            Stream {
                read_timeout: self.cfg.read_timeout,
                stream: BufReader::with_capacity(self.cfg.read_buffer_size, stream),
                poisoned: false,
                eof: false,
            },
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.listener.local_addr()
    }
}

/// Configuration for the tokio [Network] implementation of the [crate::Network] trait.
#[derive(Clone, Debug)]
pub struct Config {
    /// Whether or not to disable Nagle's algorithm.
    ///
    /// The algorithm combines a series of small network packets into a single packet
    /// before sending to reduce overhead of sending multiple small packets which might not
    /// be efficient on slow, congested networks. However, to do so the algorithm introduces
    /// a slight delay as it waits to accumulate more data. Latency-sensitive networks should
    /// consider disabling it to send the packets as soon as possible to reduce latency.
    tcp_nodelay: Option<bool>,
    /// Whether to set `SO_LINGER` to zero on the socket.
    ///
    /// When enabled, causes an immediate RST on close, avoiding
    /// `TIME_WAIT` state. This is useful in adversarial environments to
    /// reclaim socket resources immediately when closing connections to
    /// misbehaving peers.
    zero_linger: bool,
    /// Timeout for establishing an outbound TCP connection.
    ///
    /// If the timeout expires, `Network::dial` returns [`Error::Timeout`].
    connect_timeout: Duration,
    /// Read timeout for connections, after which the stream half returns
    /// [`Error::Timeout`] and is no longer reusable.
    ///
    /// This bounds the entire `Stream::recv` call, not each underlying socket
    /// read attempt.
    read_timeout: Duration,
    /// Write timeout for connections, after which the sink half returns
    /// [`Error::Timeout`] and is no longer reusable.
    ///
    /// This bounds the entire `Sink::send` call, not each underlying socket
    /// write attempt. If callers batch more bytes into one send, slow links may
    /// require a larger timeout.
    write_timeout: Duration,
    /// Size of the read buffer for batching network reads.
    ///
    /// A larger buffer reduces syscall overhead by reading more data per call,
    /// but uses more memory per connection. Defaults to 64 KB.
    read_buffer_size: usize,
}

impl Config {
    // Setters
    /// See [Config]
    pub const fn with_tcp_nodelay(mut self, tcp_nodelay: Option<bool>) -> Self {
        self.tcp_nodelay = tcp_nodelay;
        self
    }
    /// See [Config]
    pub const fn with_zero_linger(mut self, zero_linger: bool) -> Self {
        self.zero_linger = zero_linger;
        self
    }
    /// See [Config]
    pub const fn with_connect_timeout(mut self, connect_timeout: Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }
    /// See [Config]
    pub const fn with_read_timeout(mut self, read_timeout: Duration) -> Self {
        self.read_timeout = read_timeout;
        self
    }
    /// See [Config]
    pub const fn with_write_timeout(mut self, write_timeout: Duration) -> Self {
        self.write_timeout = write_timeout;
        self
    }
    /// See [Config]
    pub const fn with_read_buffer_size(mut self, read_buffer_size: usize) -> Self {
        self.read_buffer_size = read_buffer_size;
        self
    }

    // Getters
    /// See [Config]
    pub const fn tcp_nodelay(&self) -> Option<bool> {
        self.tcp_nodelay
    }
    /// See [Config]
    pub const fn zero_linger(&self) -> bool {
        self.zero_linger
    }
    /// See [Config]
    pub const fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }
    /// See [Config]
    pub const fn read_timeout(&self) -> Duration {
        self.read_timeout
    }
    /// See [Config]
    pub const fn write_timeout(&self) -> Duration {
        self.write_timeout
    }
    /// See [Config]
    pub const fn read_buffer_size(&self) -> usize {
        self.read_buffer_size
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tcp_nodelay: Some(true),
            zero_linger: true,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            read_buffer_size: 64 * 1024, // 64 KB
        }
    }
}

#[derive(Clone)]
/// [crate::Network] implementation that uses the [tokio] runtime.
pub struct Network {
    cfg: Config,
}

impl Network {
    /// Creates a new Network with the given configuration.
    pub const fn new(cfg: Config) -> Self {
        Self { cfg }
    }
}

impl crate::Network for Network {
    type Listener = Listener;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, crate::Error> {
        TcpListener::bind(socket)
            .await
            .map_err(|_| Error::BindFailed)
            .map(|listener| Listener {
                cfg: self.cfg.clone(),
                listener,
            })
    }

    async fn dial(
        &self,
        socket: SocketAddr,
    ) -> Result<(crate::SinkOf<Self>, crate::StreamOf<Self>), crate::Error> {
        // Create a new TCP stream
        let stream = timeout(self.cfg.connect_timeout, TcpStream::connect(socket))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::ConnectionFailed)?;

        // Set TCP_NODELAY if configured
        if let Some(tcp_nodelay) = self.cfg.tcp_nodelay
            && let Err(err) = stream.set_nodelay(tcp_nodelay)
        {
            warn!(?err, "failed to set TCP_NODELAY");
        }

        // Set SO_LINGER to zero if configured
        if self.cfg.zero_linger
            && let Err(err) = stream.set_zero_linger()
        {
            warn!(?err, "failed to set SO_LINGER");
        }

        // Return the sink and stream
        let (stream, sink) = stream.into_split();
        Ok((
            Sink {
                write_timeout: self.cfg.write_timeout,
                sink,
                state: SinkState::Open,
            },
            Stream {
                read_timeout: self.cfg.read_timeout,
                stream: BufReader::with_capacity(self.cfg.read_buffer_size, stream),
                poisoned: false,
                eof: false,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Listener as _, Network as _, RecvSome as _, Runner as _, Shutdown as _, Sink as _,
        Stream as _,
        network::{tests, tokio as TokioNetwork},
        tokio::Runner,
    };
    use commonware_macros::test_group;
    use commonware_utils::NZUsize;
    use std::time::{Duration, Instant};

    #[test]
    fn test_trait() {
        Runner::default().start(|context| async move {
            tests::test_network_trait(context, || {
                TokioNetwork::Network::new(
                    TokioNetwork::Config::default()
                        .with_read_timeout(Duration::from_secs(15))
                        .with_write_timeout(Duration::from_secs(15)),
                )
            })
            .await;
        });
    }

    #[test]
    fn test_recv_some_unbuffered() {
        Runner::default().start(|context| async move {
            // Short receives do not depend on the read-ahead buffer.
            tests::test_network_byte_stream_trait(context, || {
                TokioNetwork::Network::new(
                    TokioNetwork::Config::default()
                        .with_read_buffer_size(0)
                        .with_read_timeout(Duration::from_secs(15))
                        .with_write_timeout(Duration::from_secs(15)),
                )
            })
            .await;
        });
    }

    #[cfg(unix)]
    #[test]
    fn test_recv_some_fin_and_reset() {
        Runner::default().start(|context| async move {
            tests::test_network_recv_some_fin_and_reset(
                context,
                TokioNetwork::Network::new(TokioNetwork::Config::default()),
            )
            .await;
        });
    }

    #[test]
    fn test_shutdown_clears_zero_linger() {
        Runner::default().start(|_| async move {
            let network = TokioNetwork::Network::new(TokioNetwork::Config::default());
            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_sink, client_stream) = network.dial(addr).await.unwrap();
            let (_, _server_sink, mut server_stream) = listener.accept().await.unwrap();

            // The default policy closes abortively until the sink shuts down.
            let linger = || client_stream.stream.get_ref().as_ref().linger().unwrap();
            assert_eq!(linger(), Some(Duration::ZERO));
            client_sink.shutdown().await.unwrap();
            assert_eq!(linger(), None);
            assert!(matches!(
                server_stream.recv_some(NZUsize!(8)).await,
                Ok(None)
            ));
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_connect_timeout() {
        Runner::default().start(|context| async move {
            let connect_timeout = Duration::from_millis(100);
            let network = TokioNetwork::Network::new(
                TokioNetwork::Config::default().with_connect_timeout(connect_timeout),
            );

            tests::test_network_connect_timeout(context, network, connect_timeout).await;
        });
    }

    #[test_group("slow")]
    #[test]
    fn test_stress_trait() {
        Runner::default().start(|context| async move {
            tests::stress_test_network_trait(context, || {
                TokioNetwork::Network::new(
                    TokioNetwork::Config::default()
                        .with_read_timeout(Duration::from_secs(15))
                        .with_write_timeout(Duration::from_secs(15)),
                )
            })
            .await;
        });
    }

    #[tokio::test]
    async fn test_small_send_read_quickly() {
        // Use a long read timeout to ensure we're not just waiting for timeout
        let read_timeout = Duration::from_secs(30);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(read_timeout)
                .with_write_timeout(Duration::from_secs(5)),
        );

        // Bind a listener
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Spawn a task to accept and read
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // Read a small message (much smaller than the 64KB buffer)
            let start = Instant::now();
            let received = stream.recv(10).await.unwrap();
            let elapsed = start.elapsed();

            (received, elapsed)
        });

        // Connect and send a small message
        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        let msg = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];
        sink.send(msg.clone()).await.unwrap();

        // Wait for the reader to complete
        let (received, elapsed) = reader.await.unwrap();

        // Verify we got the right data
        assert_eq!(received.coalesce(), msg.as_slice());

        // Verify it completed quickly (well under the read timeout)
        // Should complete in milliseconds, not seconds
        assert!(elapsed < read_timeout);
    }

    #[tokio::test]
    async fn test_read_timeout_with_partial_data() {
        // Use a short read timeout to make the test fast
        let read_timeout = Duration::from_millis(100);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(read_timeout)
                .with_write_timeout(Duration::from_secs(5)),
        );

        // Bind a listener
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // Try to read 100 bytes, but only 5 will be sent
            let start = Instant::now();
            let result = stream.recv(100).await;
            let elapsed = start.elapsed();

            (result, elapsed)
        });

        // Connect and send only partial data
        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        sink.send([1u8, 2, 3, 4, 5].as_slice()).await.unwrap();

        // Wait for the reader to complete
        let (result, elapsed) = reader.await.unwrap();
        assert!(matches!(result, Err(crate::Error::Timeout)));

        // Verify the timeout occurred around the expected time
        assert!(elapsed >= read_timeout);
        // Allow some margin for timing variance
        assert!(elapsed < read_timeout * 2);
    }

    #[tokio::test]
    async fn test_unbuffered_mode() {
        // Set read_buffer_size to 0 to disable buffering
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_buffer_size(0)
                .with_read_timeout(Duration::from_secs(5))
                .with_write_timeout(Duration::from_secs(5)),
        );

        // Bind a listener
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Spawn a task to accept and read
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // In unbuffered mode, peek should always return empty
            assert!(stream.peek(100).is_empty());

            // Read messages without buffering
            let buf1 = stream.recv(5).await.unwrap();

            // Even after recv, peek should be empty in unbuffered mode
            assert!(stream.peek(100).is_empty());

            let buf2 = stream.recv(5).await.unwrap();
            assert!(stream.peek(100).is_empty());

            (buf1, buf2)
        });

        // Connect and send two messages
        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        sink.send([1u8, 2, 3, 4, 5].as_slice()).await.unwrap();
        sink.send([6u8, 7, 8, 9, 10].as_slice()).await.unwrap();

        // Wait for the reader to complete
        let (buf1, buf2) = reader.await.unwrap();

        // Verify we got the right data
        assert_eq!(buf1.coalesce(), &[1u8, 2, 3, 4, 5]);
        assert_eq!(buf2.coalesce(), &[6u8, 7, 8, 9, 10]);
    }

    #[tokio::test]
    async fn test_peek_with_buffered_data() {
        // Use default buffer size to enable buffering
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::from_secs(5))
                .with_write_timeout(Duration::from_secs(5)),
        );

        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // Initially peek should be empty (no data received yet)
            assert!(stream.peek(100).is_empty());

            // Receive partial data - this should buffer more than requested
            let first = stream.recv(5).await.unwrap();
            assert_eq!(first.coalesce(), b"hello");

            // Peek should show remaining buffered data
            let peeked = stream.peek(100);
            assert!(!peeked.is_empty());
            assert_eq!(peeked, b" world");

            // Peek again should return the same (non-consuming)
            assert_eq!(stream.peek(100), b" world");

            // Peek with max_len should truncate
            assert_eq!(stream.peek(3), b" wo");

            // Receive the rest
            let rest = stream.recv(6).await.unwrap();
            assert_eq!(rest.coalesce(), b" world");

            // Peek should be empty after consuming all buffered data
            assert!(stream.peek(100).is_empty());
        });

        // Connect and send data
        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        sink.send(b"hello world").await.unwrap();

        reader.await.unwrap();
    }
}
