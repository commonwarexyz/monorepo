use crate::{Error, IoBufMut, IoBufs};
use commonware_utils::NZUsize;
use std::{
    future::{Future, poll_fn},
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    time::{Instant, Sleep, sleep_until, timeout},
};
use tracing::warn;

/// Reusable timeout bound to one connection half.
///
/// A fresh Tokio timeout reads the clock on every call and registers and clears
/// a timer wheel entry on every call that goes pending, such as a reader
/// waiting for the next frame. Here, a call that completes on its first poll
/// skips both `Instant::now()` and the timer wheel. A call that goes pending
/// anchors its deadline once on its first `Poll::Pending` and reuses the half's
/// armed timer, reducing pending calls from two wheel operations per call to
/// about one wheel operation per timeout period.
///
/// Invariant: when `sleep` is present, it is armed at some deadline `d` that is
/// never later than the active call's `deadline`. An early wake at `d` advances
/// `sleep` once to `deadline` and keeps polling. Only a wake with
/// `sleep.deadline() >= deadline` fails the call with [`Error::Timeout`].
///
/// ```text
/// t0        t1       d = t0 + T              deadline = t1 + T
/// |=========|========|=======================|
///  call 1    call 2   early wake from call 1  call 2 deadline
///  arms d    reuses d resets sleep to deadline
/// ```
///
/// Leaving the timer armed between calls has two consequences. While the half
/// is idle, the timer fires at most once and wakes the task that last polled
/// it. The cached timer also stays bound to the Tokio runtime that first waited
/// on it, so a half is expected to stay on that runtime (the socket is bound to
/// that runtime's reactor as well).
struct ReusableTimer {
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl ReusableTimer {
    const fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            sleep: None,
        }
    }

    async fn run<T, F: Future<Output = Result<T, Error>>>(&mut self, fut: F) -> Result<T, Error> {
        let mut fut = std::pin::pin!(fut);
        let mut deadline = None;

        let result = poll_fn(|cx| {
            let had_budget_before = tokio::task::coop::has_budget_remaining();

            // Fast path: complete ready I/O without reading the clock or touching the timer wheel.
            if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                return Poll::Ready(res);
            }

            let Some(deadline) =
                *deadline.get_or_insert_with(|| Instant::now().checked_add(self.timeout))
            else {
                // Unrepresentable timeout (e.g. Duration::MAX): wait without arming a timer.
                return Poll::Pending;
            };

            let sleep = match self.sleep.as_mut() {
                Some(sleep) => {
                    if sleep.deadline() > deadline {
                        sleep.as_mut().reset(deadline);
                    }
                    sleep
                }
                None => self.sleep.insert(Box::pin(sleep_until(deadline))),
            };

            loop {
                // Mirror Tokio timeout: bypass the cooperative budget only on a
                // true to false transition so an already depleted budget yields.
                let poll = if had_budget_before && !tokio::task::coop::has_budget_remaining() {
                    let mut unconstrained = tokio::task::coop::unconstrained(sleep.as_mut());
                    Pin::new(&mut unconstrained).poll(cx)
                } else {
                    sleep.as_mut().poll(cx)
                };
                match poll {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        if sleep.deadline() >= deadline {
                            return Poll::Ready(Err(Error::Timeout));
                        }
                        sleep.as_mut().reset(deadline);
                    }
                }
            }
        })
        .await;

        // Release the cached timer on any error so a closed or poisoned half
        // does not keep the last polling task's waker alive.
        if result.is_err() {
            self.sleep = None;
        }
        result
    }
}

/// Implementation of [crate::Sink] for the [tokio] runtime.
pub struct Sink {
    write_timer: ReusableTimer,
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

        let bufs = bufs.into();
        let Self {
            write_timer, sink, ..
        } = self;
        let send = async {
            match bufs.try_into_single() {
                Ok(buf) => sink
                    .write_all(buf.as_ref())
                    .await
                    .map_err(|_| Error::SendFailed),
                Err(mut bufs) => sink
                    .write_all_buf(&mut bufs)
                    .await
                    .map_err(|_| Error::SendFailed),
            }
        };

        // Time out if we take too long to write
        let result = write_timer.run(send).await;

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

/// Implementation of [crate::Stream] for the [tokio] runtime.
///
/// Uses a [`BufReader`] to reduce syscall overhead. Multiple small reads
/// can be satisfied from the buffer without additional network operations.
pub struct Stream {
    read_timer: ReusableTimer,
    stream: BufReader<OwnedReadHalf>,
    poisoned: bool,
}

impl crate::Stream for Stream {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, Error> {
        if self.poisoned {
            return Err(Error::Closed);
        }

        // Pre-poison so that cancellation leaves the stream permanently closed
        // rather than silently corrupted.
        self.poisoned = true;

        let Self {
            read_timer, stream, ..
        } = self;
        let recv = async {
            // Read into the buffer's spare capacity, which is exactly `len` bytes, until it is
            // full. Its length grows only over bytes a read wrote.
            let mut buf = IoBufMut::with_capacity(len);
            while buf.len() < len {
                let read = stream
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
        let result = read_timer.run(recv).await;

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
                write_timer: ReusableTimer::new(self.cfg.write_timeout),
                sink,
                state: SinkState::Open,
            },
            Stream {
                read_timer: ReusableTimer::new(self.cfg.read_timeout),
                stream: BufReader::with_capacity(self.cfg.read_buffer_size.get(), stream),
                poisoned: false,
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
    /// A one-byte buffer disables read-ahead because every nonempty read
    /// bypasses it. Larger buffers trade memory for fewer syscalls.
    /// Defaults to 64 KiB.
    read_buffer_size: NonZeroUsize,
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
    pub const fn with_read_buffer_size(mut self, read_buffer_size: NonZeroUsize) -> Self {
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
    pub const fn read_buffer_size(&self) -> NonZeroUsize {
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
            read_buffer_size: NZUsize!(64 * 1024),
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
                write_timer: ReusableTimer::new(self.cfg.write_timeout),
                sink,
                state: SinkState::Open,
            },
            Stream {
                read_timer: ReusableTimer::new(self.cfg.read_timeout),
                stream: BufReader::with_capacity(self.cfg.read_buffer_size.get(), stream),
                poisoned: false,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Listener as _, Network as _, Runner as _, Sink as _, Stream as _,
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
        // Disable read-ahead on both ends of the connection.
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_buffer_size(NZUsize!(1))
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

    #[tokio::test]
    async fn test_stalled_read_timeout_and_poison() {
        let read_timeout = Duration::from_millis(100);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(read_timeout)
                .with_write_timeout(Duration::from_secs(5)),
        );
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();
            let start = Instant::now();
            let err = stream.recv(1).await.unwrap_err();
            let elapsed = start.elapsed();
            assert!(matches!(err, crate::Error::Timeout));
            assert!(elapsed >= read_timeout, "timed out early: {elapsed:?}");
            assert!(elapsed < read_timeout * 4, "timed out late: {elapsed:?}");

            // Timeout releases the cached timer and leaves the stream poisoned.
            assert!(stream.read_timer.sleep.is_none());
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));
        });

        let (_sink, _stream) = network.dial(addr).await.unwrap();
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn test_timer_released_on_io_error() {
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::from_secs(5))
                .with_write_timeout(Duration::from_secs(5)),
        );
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (armed_tx, armed_rx) = tokio::sync::oneshot::channel::<()>();
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // Poll once to arm the timer before the peer closes the connection.
            {
                let mut recv_fut = std::pin::pin!(stream.recv(1));
                assert!(poll_once(recv_fut.as_mut()).await.is_pending());
                armed_tx.send(()).unwrap();
                let err = recv_fut.await.unwrap_err();
                assert!(matches!(err, crate::Error::RecvFailed));
            }

            // I/O failure releases the cached timer and poisons the stream.
            assert!(stream.read_timer.sleep.is_none());
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));
        });

        let (sink, _stream) = network.dial(addr).await.unwrap();
        armed_rx.await.unwrap();
        drop(sink);
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn test_stalled_write_timeout_and_close() {
        let write_timeout = Duration::from_millis(100);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::from_secs(5))
                .with_write_timeout(write_timeout),
        );
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Keep the accepted stream open without reading so TCP backpressure stalls writes.
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let peer = tokio::spawn(async move {
            let (_addr, _sink, _stream) = listener.accept().await.unwrap();
            let _ = done_rx.await;
        });

        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        let chunk = vec![0xABu8; 256 * 1024];
        let mut timed_out_elapsed = None;
        for _ in 0..512 {
            let start = Instant::now();
            match sink.send(chunk.clone()).await {
                Ok(()) => continue,
                Err(crate::Error::Timeout) => {
                    timed_out_elapsed = Some(start.elapsed());
                    break;
                }
                Err(other) => panic!("expected Timeout, got {other:?}"),
            }
        }

        let elapsed = timed_out_elapsed.expect("write should time out once buffers fill");
        assert!(elapsed >= write_timeout, "timed out early: {elapsed:?}");
        assert!(elapsed < write_timeout * 4, "timed out late: {elapsed:?}");

        // Timeout closes the sink and releases the cached timer immediately.
        assert!(matches!(sink.state, super::SinkState::Closed));
        assert!(sink.write_timer.sleep.is_none());

        // Further writes fail with Closed.
        assert!(matches!(
            sink.send([1u8].as_slice()).await,
            Err(crate::Error::Closed)
        ));

        let _ = done_tx.send(());
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn test_fast_then_slow_read_uses_second_call_deadline() {
        let read_timeout = Duration::from_millis(300);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(read_timeout)
                .with_write_timeout(Duration::from_secs(5)),
        );
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (armed_tx, armed_rx) = tokio::sync::oneshot::channel::<()>();
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // Poll the first read once to confirm it goes pending and arms the
            // timer before allowing the peer to write.
            {
                let mut first_recv = std::pin::pin!(stream.recv(1));
                assert!(poll_once(first_recv.as_mut()).await.is_pending());
                armed_tx.send(()).unwrap();
                let got = first_recv.await.unwrap();
                assert_eq!(got.coalesce().as_ref(), &[42]);
            }
            assert!(stream.read_timer.sleep.is_some());

            // Second call starts with the earlier timer already armed and must
            // still receive its full read_timeout before failing.
            let start = Instant::now();
            let err = stream.recv(1).await.unwrap_err();
            let elapsed = start.elapsed();
            assert!(matches!(err, crate::Error::Timeout));
            assert!(elapsed >= read_timeout, "timed out early: {elapsed:?}");
            assert!(elapsed < read_timeout * 3, "timed out late: {elapsed:?}");
            assert!(stream.read_timer.sleep.is_none());
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));
        });

        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        armed_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.send([42u8].as_slice()).await.unwrap();
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn test_read_timeout_after_idle_period() {
        let read_timeout = Duration::from_millis(100);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(read_timeout)
                .with_write_timeout(Duration::from_secs(5)),
        );
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (armed_tx, armed_rx) = tokio::sync::oneshot::channel::<()>();
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

            // Poll the first read once to confirm it goes pending and arms the
            // timer before allowing the peer to write.
            {
                let mut first_recv = std::pin::pin!(stream.recv(1));
                assert!(poll_once(first_recv.as_mut()).await.is_pending());
                armed_tx.send(()).unwrap();
                let got = first_recv.await.unwrap();
                assert_eq!(got.coalesce().as_ref(), &[7]);
            }
            assert!(stream.read_timer.sleep.is_some());

            // Wait past the armed deadline so the cached timer has already elapsed.
            tokio::time::sleep(Duration::from_millis(160)).await;

            // Second call must reset the elapsed timer and wait a full read_timeout.
            let start = Instant::now();
            let err = stream.recv(1).await.unwrap_err();
            let elapsed = start.elapsed();
            assert!(matches!(err, crate::Error::Timeout));
            assert!(elapsed >= read_timeout, "timed out early: {elapsed:?}");
            assert!(elapsed < read_timeout * 4, "timed out late: {elapsed:?}");
            assert!(stream.read_timer.sleep.is_none());
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));
        });

        let (mut sink, _stream) = network.dial(addr).await.unwrap();
        armed_rx.await.unwrap();
        sink.send([7u8].as_slice()).await.unwrap();
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn test_many_fast_calls_exceeding_timeout_never_time_out() {
        let timeout_dur = Duration::from_millis(200);
        let network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(timeout_dur)
                .with_write_timeout(timeout_dur),
        );
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let reader = tokio::spawn(async move {
            let (_addr, mut sink, mut stream) = listener.accept().await.unwrap();

            // Six spaced exchanges span about 270ms without stalling.
            for i in 0u8..6 {
                let got = stream.recv(1).await.unwrap();
                assert_eq!(got.coalesce().as_ref(), &[i]);
                sink.send(vec![i]).await.unwrap();
            }

            // Immediate buffered reads also succeed without touching the timer.
            for i in 0u8..20 {
                let got = stream.recv(1).await.unwrap();
                assert_eq!(got.coalesce().as_ref(), &[i]);
            }
        });

        let (mut sink, mut stream) = network.dial(addr).await.unwrap();
        for i in 0u8..6 {
            tokio::time::sleep(Duration::from_millis(45)).await;
            sink.send(vec![i]).await.unwrap();
            let echo = stream.recv(1).await.unwrap();
            assert_eq!(echo.coalesce().as_ref(), &[i]);
        }
        let burst: Vec<u8> = (0u8..20).collect();
        sink.send(burst).await.unwrap();
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn test_zero_and_max_timeouts() {
        // Zero timeout returns Timeout on pending I/O and succeeds on immediately ready I/O.
        let zero_net = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::ZERO)
                .with_write_timeout(Duration::from_secs(5)),
        );
        let mut listener = zero_net.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();
            let empty = stream.recv(0).await.unwrap();
            assert!(empty.is_empty());
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Timeout)));
            assert!(stream.read_timer.sleep.is_none());
            assert!(matches!(stream.recv(1).await, Err(crate::Error::Closed)));
        });
        let (_sink, _stream) = zero_net.dial(addr).await.unwrap();
        reader.await.unwrap();

        // Duration::MAX overflows Instant::checked_add and waits without arming a timer.
        let max_net = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::MAX)
                .with_write_timeout(Duration::MAX),
        );
        let mut listener = max_net.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (pending_tx, pending_rx) = tokio::sync::oneshot::channel::<()>();
        let reader = tokio::spawn(async move {
            let (_addr, _sink, mut stream) = listener.accept().await.unwrap();
            {
                let mut recv_fut = std::pin::pin!(stream.recv(4));
                assert!(poll_once(recv_fut.as_mut()).await.is_pending());
                pending_tx.send(()).unwrap();
                let got = recv_fut.await.unwrap();
                assert_eq!(got.coalesce().as_ref(), b"ping");
            }
            assert!(stream.read_timer.sleep.is_none());
        });
        let (mut sink, _stream) = max_net.dial(addr).await.unwrap();
        pending_rx.await.unwrap();
        sink.send(b"ping".as_slice()).await.unwrap();
        reader.await.unwrap();
    }

    #[tokio::test]
    async fn test_reusable_timer_deadline_anchor_and_coop_budget() {
        use super::ReusableTimer;

        // Ready-on-first-poll completes without arming a timer even with a zero timeout.
        let mut ready_timer = ReusableTimer::new(Duration::ZERO);
        ready_timer
            .run(std::future::ready(Ok::<(), crate::Error>(())))
            .await
            .unwrap();
        assert!(ready_timer.sleep.is_none());

        // Deadline is anchored once on the first Pending and never shifted by later polls.
        let timeout_dur = Duration::from_millis(300);
        let mut timer = ReusableTimer::new(timeout_dur);
        let start = Instant::now();
        let mut polls = 0u8;
        let err = timer
            .run(std::future::poll_fn(|cx| {
                polls += 1;
                if polls == 1 {
                    let waker = cx.waker().clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        waker.wake();
                    });
                } else if polls == 2 {
                    std::thread::sleep(Duration::from_millis(150));
                }
                std::task::Poll::<Result<(), crate::Error>>::Pending
            }))
            .await
            .unwrap_err();
        let elapsed = start.elapsed();
        assert!(matches!(err, crate::Error::Timeout));
        assert!(timer.sleep.is_none());
        assert!(polls >= 2);
        assert!(elapsed >= timeout_dur, "timed out early: {elapsed:?}");
        assert!(
            elapsed < Duration::from_millis(450),
            "deadline shifted on later poll: {elapsed:?}"
        );

        // Continuous cooperative budget exhaustion cannot defer timeout expiry.
        // An independent watchdog fails the test instead of hanging if the escape breaks.
        let mut coop_timer = ReusableTimer::new(Duration::from_millis(80));
        let start = Instant::now();
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            coop_timer.run(async {
                loop {
                    tokio::task::coop::consume_budget().await;
                }
                #[allow(unreachable_code)]
                Ok::<(), crate::Error>(())
            }),
        )
        .await
        .expect("coop budget exhaustion hung past watchdog")
        .unwrap_err();
        let elapsed = start.elapsed();
        assert!(matches!(err, crate::Error::Timeout));
        assert!(coop_timer.sleep.is_none());
        assert!(
            elapsed >= Duration::from_millis(75),
            "timed out early: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "coop budget deferred timeout: {elapsed:?}"
        );
    }

    async fn poll_once<F: std::future::Future>(
        mut fut: std::pin::Pin<&mut F>,
    ) -> std::task::Poll<F::Output> {
        std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await
    }

    async fn exhaust_coop_budget() {
        while tokio::task::coop::has_budget_remaining() {
            tokio::task::coop::consume_budget().await;
        }
        assert!(!tokio::task::coop::has_budget_remaining());
    }

    #[tokio::test]
    async fn test_depleted_coop_budget_on_entry_does_not_spuriously_time_out() {
        let peer_network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::from_secs(5))
                .with_write_timeout(Duration::from_secs(5)),
        );
        let zero_network = TokioNetwork::Network::new(
            TokioNetwork::Config::default()
                .with_read_timeout(Duration::ZERO)
                .with_write_timeout(Duration::ZERO),
        );
        let mut listener = peer_network
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let (peer_ready_tx, peer_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let (arm_tx, arm_rx) = tokio::sync::oneshot::channel::<()>();
        let (second_ready_tx, second_ready_rx) = tokio::sync::oneshot::channel::<()>();
        let peer = tokio::spawn(async move {
            let (_addr, mut peer_sink, mut peer_stream) = listener.accept().await.unwrap();

            // Buffer bytes in the peer socket before the reader starts.
            peer_sink.send(b"ping".as_slice()).await.unwrap();
            peer_ready_tx.send(()).unwrap();

            // Wait until the reader arms a pending recv, then send the second frame.
            arm_rx.await.unwrap();
            peer_sink.send(b"next".as_slice()).await.unwrap();
            second_ready_tx.send(()).unwrap();

            let got = peer_stream.recv(4).await.unwrap();
            assert_eq!(got.coalesce().as_ref(), b"pong");
        });

        let (mut sink, mut stream) = zero_network.dial(addr).await.unwrap();
        peer_ready_rx.await.unwrap();
        stream.stream.get_ref().readable().await.unwrap();

        // Exhaust budget on entry to a zero timeout recv with socket data ready.
        // First poll yields on budget, and after the timer elapses a second poll
        // with depleted budget must still yield and succeed on the next turn.
        {
            let mut recv_fut = std::pin::pin!(stream.recv(4));
            exhaust_coop_budget().await;
            let first = poll_once(recv_fut.as_mut()).await;
            assert!(
                first.is_pending(),
                "expected Pending on depleted budget, got {first:?}"
            );

            tokio::time::sleep(Duration::from_millis(20)).await;
            exhaust_coop_budget().await;
            let got = recv_fut
                .await
                .expect("ready recv should succeed when budget was depleted on entry");
            assert_eq!(got.coalesce().as_ref(), b"ping");
        }

        // Arm the timer while the stream is pending, let both data arrival and
        // timer expiry happen, then repoll with depleted budget on entry.
        {
            let mut recv_fut = std::pin::pin!(stream.recv(4));
            assert!(poll_once(recv_fut.as_mut()).await.is_pending());
            arm_tx.send(()).unwrap();
            second_ready_rx.await.unwrap();

            tokio::time::sleep(Duration::from_millis(20)).await;
            exhaust_coop_budget().await;
            let got = recv_fut
                .await
                .expect("armed recv should succeed when data is ready and budget is depleted");
            assert_eq!(got.coalesce().as_ref(), b"next");
        }

        // Same check for a writable zero timeout send with depleted budget on entry.
        sink.sink.writable().await.unwrap();
        {
            let mut send_fut = std::pin::pin!(sink.send(b"pong".as_slice()));
            exhaust_coop_budget().await;
            let first = poll_once(send_fut.as_mut()).await;
            assert!(
                first.is_pending(),
                "expected Pending on depleted budget, got {first:?}"
            );

            tokio::time::sleep(Duration::from_millis(20)).await;
            exhaust_coop_budget().await;
            send_fut
                .await
                .expect("writable send should succeed when budget was depleted on entry");
        }

        assert!(!stream.poisoned);
        assert!(matches!(sink.state, super::SinkState::Open));
        peer.await.unwrap();
    }
}
