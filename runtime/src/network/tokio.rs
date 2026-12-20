use crate::{Error, IoBufMut, IoBufs};
use commonware_utils::NZUsize;
use std::{
    future::{Future, poll_fn},
    net::SocketAddr,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    runtime::{Handle, Id},
    task::coop,
    time::{Instant, Sleep, sleep_until, timeout},
};
use tracing::warn;

/// Each call on this half gets the same timeout duration. An older alarm
/// is due no later than the new deadline, so we can reuse it until it fires.
///
/// ```text
///           0 s     2 s     4 s                     10 s            14 s
/// recv A    |-------ok
/// recv B                    |-----------------------+---------------timeout
/// timer     arm for 10 s    reuse                   reset for 14 s
/// ```
///
/// An idle timer can wake its last waiter once.
struct ReusableTimer {
    timeout: Duration,
    sleep: Option<(Id, Pin<Box<Sleep>>)>,
}

impl ReusableTimer {
    const fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            sleep: None,
        }
    }

    async fn run<T>(&mut self, io: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        // The deadline includes the first poll, which can transfer part of a frame.
        let mut cached = self.sleep.take();
        let Some(deadline) = Instant::now().checked_add(self.timeout) else {
            return io.await;
        };

        // Only a call that waits needs to arm the timer.
        let mut io = pin!(io);
        let mut active = None;
        let value = poll_fn(|cx| {
            let had_budget = coop::has_budget_remaining();
            if let Poll::Ready(result) = io.as_mut().poll(cx) {
                return Poll::Ready(result);
            }

            // A Sleep belongs to the runtime that created it, even after reset.
            let (_, sleep) = active.get_or_insert_with(|| {
                let id = Handle::current().id();
                cached
                    .take()
                    .filter(|(owner, _)| *owner == id)
                    .unwrap_or_else(|| (id, Box::pin(sleep_until(deadline))))
            });

            // As in Tokio's timeout, the timer gets a turn if this poll spent
            // the last budget unit. A task that arrived without one must yield.
            loop {
                let elapsed = if had_budget && !coop::has_budget_remaining() {
                    pin!(coop::unconstrained(sleep.as_mut())).poll(cx)
                } else {
                    sleep.as_mut().poll(cx)
                };
                std::task::ready!(elapsed);
                if sleep.deadline() >= deadline {
                    return Poll::Ready(Err(Error::Timeout));
                }

                // Poll again to register the waker for this call's deadline.
                sleep.as_mut().reset(deadline);
            }
        })
        .await?;

        // A failed or canceled call drops the timer with its waker.
        self.sleep = active.or(cached);
        Ok(value)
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

        // All buffers share one deadline, even if the socket needs several writes.
        let bufs = bufs.into();
        let send = async {
            match bufs.try_into_single() {
                Ok(buf) => self.sink.write_all(buf.as_ref()).await,
                Err(mut bufs) => self.sink.write_all_buf(&mut bufs).await,
            }
            .map_err(|_| Error::SendFailed)
        };
        let result = self.write_timer.run(send).await;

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

        // A read served entirely from the buffer cannot block.
        let buffered = self.stream.buffer().len() >= len;
        let recv = async {
            // Read into the buffer's spare capacity, which is exactly `len` bytes, until it is
            // full. Its length grows only over bytes a read wrote.
            let mut buf = IoBufMut::with_capacity(len);
            while buf.len() < len {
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

        // If any bytes are missing, time the entire read, including the buffered prefix.
        let result = if buffered {
            recv.await
        } else {
            self.read_timer.run(recv).await
        };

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
    use super::{ReusableTimer, SinkState};
    use crate::{
        Error, IoBuf, Listener as _, Network as _, Runner as _, Sink as _, Stream as _,
        network::{tests, tokio as TokioNetwork},
        tokio::Runner,
    };
    use commonware_macros::test_group;
    use commonware_utils::NZUsize;
    use futures::{FutureExt as _, poll};
    use rstest::rstest;
    use std::{
        future::{pending, ready},
        pin::pin,
        task::Poll,
        time::{Duration, Instant},
    };
    use tokio::{
        runtime::Builder,
        task::{self, coop},
        time,
    };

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

            // A timed-out read leaves no timer behind on the poisoned stream.
            assert!(stream.read_timer.sleep.is_none());
            assert!(matches!(stream.recv(1).await, Err(Error::Closed)));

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

    #[tokio::test(start_paused = true)]
    async fn test_timeout_covers_the_first_poll() {
        let timeout = Duration::from_secs(10);
        let mut timer = ReusableTimer::new(timeout);
        let start = time::Instant::now();

        // The first poll spends four seconds before yielding.
        let mut call = pin!(timer.run(async {
            time::advance(Duration::from_secs(4)).await;
            pending::<Result<(), Error>>().await
        }));
        assert!(poll!(call.as_mut()).is_pending());

        // A later poll cannot restart the timeout.
        time::sleep_until(start + Duration::from_secs(7)).await;
        assert!(poll!(call.as_mut()).is_pending());
        time::sleep_until(start + timeout).await;
        assert!(matches!(poll!(call), Poll::Ready(Err(Error::Timeout))));
    }

    /// Reusing a timer before or after its first deadline gives the next call a full timeout.
    #[rstest]
    // The first alarm fires six seconds into the second call.
    #[case::still_armed(Duration::from_secs(4))]
    // The first alarm fires while the timer is idle.
    #[case::already_fired(Duration::from_secs(12))]
    #[tokio::test(start_paused = true)]
    async fn test_reused_timer_has_a_fresh_deadline(#[case] gap: Duration) {
        // Complete the first call with its timer still armed.
        let timeout = Duration::from_secs(10);
        let mut timer = ReusableTimer::new(timeout);
        timer.run(task::yield_now().map(Ok)).await.unwrap();
        assert!(timer.sleep.is_some());
        time::sleep(gap).await;

        // Only the second call's deadline can time out the stalled operation.
        let start = time::Instant::now();
        let result = timer.run(pending::<Result<(), Error>>()).await;
        assert!(matches!(result, Err(Error::Timeout)));
        assert_eq!(start.elapsed(), timeout);
        assert!(timer.sleep.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn test_timeout_limits() {
        // Ready I/O wins even with no time left.
        let mut timer = ReusableTimer::new(Duration::ZERO);
        timer.run(ready(Ok(()))).await.unwrap();
        assert!(timer.sleep.is_none());
        let result = timer.run(pending::<Result<(), Error>>()).await;
        assert!(matches!(result, Err(Error::Timeout)));

        // An unrepresentable deadline leaves a waiting call untimed.
        let mut timer = ReusableTimer::new(Duration::MAX);
        timer.run(task::yield_now().map(Ok)).await.unwrap();
        assert!(timer.sleep.is_none());
    }

    async fn exhaust_budget() {
        while coop::has_budget_remaining() {
            coop::consume_budget().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_budget_yield_does_not_extend_the_previous_wait() {
        let timeout = Duration::from_secs(10);
        let mut timer = ReusableTimer::new(timeout);
        timer.run(task::yield_now().map(Ok)).await.unwrap();

        // This call yields for budget and completes before it can replace the waker.
        time::sleep(timeout / 2).await;
        exhaust_budget().await;
        timer.run(coop::consume_budget().map(Ok)).await.unwrap();

        // The previous waiter's timer still fires at its original deadline.
        time::sleep(timeout / 2).await;
        assert!(timer.sleep.as_ref().unwrap().1.is_elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn test_timeout_cooperative_budget() {
        let timeout = Duration::from_secs(1);

        // With no budget on entry, both the ready I/O and the elapsed timer yield.
        let mut timer = ReusableTimer::new(timeout);
        let mut call = pin!(timer.run(async {
            task::yield_now().await;
            coop::consume_budget().await;
            Ok(())
        }));
        assert!(poll!(call.as_mut()).is_pending());
        time::sleep(timeout).await;
        exhaust_budget().await;
        assert!(poll!(call.as_mut()).is_pending());
        call.await.unwrap();

        // I/O that spends the last unit cannot starve the elapsed timer.
        let mut timer = ReusableTimer::new(timeout);
        let mut call = pin!(timer.run(async {
            task::yield_now().await;
            exhaust_budget().await;
            pending::<Result<(), Error>>().await
        }));
        assert!(poll!(call.as_mut()).is_pending());
        time::sleep(timeout).await;
        assert!(matches!(poll!(call), Poll::Ready(Err(Error::Timeout))));
    }

    async fn connection() -> (TokioNetwork::Sink, TokioNetwork::Stream) {
        let network = TokioNetwork::Network::new(TokioNetwork::Config::default());
        let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (sink, _) = network.dial(listener.local_addr().unwrap()).await.unwrap();
        let (_, _, stream) = listener.accept().await.unwrap();
        (sink, stream)
    }

    #[test]
    fn test_recv_after_timer_runtime_shutdown() {
        // The socket stays on its own live reactor across both reads.
        let owner = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (mut sink, mut stream) = owner.block_on(connection());

        // Each read waits on a temporary runtime that exits before the next read.
        for _ in 0..2 {
            let runtime = Builder::new_current_thread().enable_time().build().unwrap();
            runtime.block_on(async {
                let mut recv = pin!(stream.recv(1));
                assert!(poll!(recv.as_mut()).is_pending());
                sink.send(b"x").await.unwrap();
                assert_eq!(recv.await.unwrap().coalesce(), b"x");
            });
        }
    }

    #[tokio::test]
    async fn test_read_timer_released_on_cancel_or_error() {
        for cancel in [true, false] {
            let (sink, mut stream) = connection().await;

            // Poll before canceling the read or closing the peer.
            {
                let mut recv = pin!(stream.recv(1));
                assert!(poll!(recv.as_mut()).is_pending());
                if !cancel {
                    drop(sink);
                    assert!(matches!(recv.await, Err(Error::RecvFailed)));
                }
            }

            // The poisoned stream cannot use the timer again.
            assert!(stream.read_timer.sleep.is_none());
        }
    }

    #[tokio::test]
    async fn test_write_timeout_closes_sink() {
        // A nonreading peer stalls the send once the socket buffers fill.
        let (mut sink, _stream) = connection().await;
        time::pause();
        let chunk = IoBuf::from(vec![0; 128 * 1024]);
        let result = sink.send(vec![chunk; 1024]).await;

        // Timeout releases the timer and closes the write half.
        assert!(matches!(result, Err(Error::Timeout)));
        assert!(matches!(sink.state, SinkState::Closed));
        assert!(sink.write_timer.sleep.is_none());
        assert!(matches!(sink.send(b"x").await, Err(Error::Closed)));
    }
}
