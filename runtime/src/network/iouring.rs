//! This module provides an io_uring-based implementation of the [crate::Network] trait,
//! offering fast, high-throughput network operations on Linux systems.
//!
//! ## Architecture
//!
//! Ring-backed operations register requests with the worker that first polls them.
//! Requests stay on that worker, with completion forwarded when their futures are
//! polled elsewhere. Connected socket halves and listeners retain descriptors and
//! buffering policy. They own no ring and can move between workers. Moving a future
//! does not keep its original worker alive.
//!
//! Accept first tries a nonblocking syscall. Only an empty accept queue registers
//! a single-shot readiness request, and cancellation cannot consume a connection.
//!
//! ## Memory Safety
//!
//! Buffers and file descriptors are owned by the active request state machine inside the io_uring
//! loop, ensuring that the memory location is valid for the duration of the operation.
//!
//! ## Linux Only
//!
//! This implementation is only available on Linux systems that support io_uring.
//! It requires Linux kernel 7.0 or newer. See [crate::iouring] for details.

use crate::{
    Buf, BufMut as _, Error, IoBuf, IoBufMut, IoBufs,
    iouring::{
        engine::{
            request::{
                ConnectRequest, PollRequest, RecvRequest, Request, RequestOutput, SendRequest,
            },
            sockaddr::SockAddr,
        },
        operation::Operation,
    },
};
use std::{
    io,
    mem::MaybeUninit,
    net::{SocketAddr, TcpListener},
    num::NonZeroUsize,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::warn;

/// Default read buffer size (64 KB).
const DEFAULT_READ_BUFFER_SIZE: usize = 64 * 1024;

/// Largest buffer allocated by one [crate::RecvSome::recv_some] call (64 KB),
/// independent of the caller's limit.
const MAX_RECV_SOME: usize = 64 * 1024;

/// Configuration for the io_uring network backend.
#[derive(Clone, Debug)]
pub struct Config {
    /// If Some, explicitly sets TCP_NODELAY on the socket.
    /// Otherwise uses system default.
    pub tcp_nodelay: Option<bool>,
    /// Whether to set `SO_LINGER` to zero on the socket.
    ///
    /// When enabled, causes an immediate RST on close, avoiding
    /// `TIME_WAIT` state. This is useful in adversarial environments to
    /// reclaim socket resources immediately when closing connections to
    /// misbehaving peers.
    pub zero_linger: bool,
    /// Timeout for establishing an outbound TCP connection.
    ///
    /// If the timeout expires, `Network::dial` returns [`Error::Timeout`].
    pub connect_timeout: Duration,
    /// Timeout budget applied to each top-level send/recv call.
    pub read_write_timeout: Duration,
    /// Size of the read buffer for batching network reads.
    ///
    /// A larger buffer reduces syscall overhead by reading more data per call,
    /// but uses more memory per connection. Defaults to 64 KB.
    pub read_buffer_size: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tcp_nodelay: Some(true),
            zero_linger: true,
            connect_timeout: Duration::from_secs(10),
            read_write_timeout: Duration::from_secs(60),
            read_buffer_size: DEFAULT_READ_BUFFER_SIZE,
        }
    }
}

/// [crate::Network] implementation that uses io_uring to do async I/O.
#[derive(Clone)]
pub struct Network {
    /// If Some, explicitly sets TCP_NODELAY on the socket.
    /// Otherwise uses system default.
    tcp_nodelay: Option<bool>,
    /// Whether to set `SO_LINGER` to zero on the socket.
    zero_linger: bool,
    /// Timeout for establishing an outbound TCP connection.
    connect_timeout: Duration,
    /// Timeout budget applied to each send/recv call.
    read_write_timeout: Duration,
    /// Size of the read buffer for batching network reads.
    read_buffer_size: usize,
}

impl Network {
    /// Create a network with the given socket policy.
    pub(crate) const fn new(cfg: Config) -> Self {
        Self {
            tcp_nodelay: cfg.tcp_nodelay,
            zero_linger: cfg.zero_linger,
            connect_timeout: cfg.connect_timeout,
            read_write_timeout: cfg.read_write_timeout,
            read_buffer_size: cfg.read_buffer_size,
        }
    }
}

/// Set or clear a zero `SO_LINGER` on a socket without transferring ownership.
///
/// Enabling it makes a later close abortive (reset). Disabling it restores the
/// default close, which delivers queued bytes and an end-of-stream.
fn set_zero_linger(fd: &OwnedFd, enabled: bool) -> io::Result<()> {
    let value = libc::linger {
        l_onoff: enabled.into(),
        l_linger: 0,
    };
    // SAFETY: `fd` remains owned and `value` is initialized, correctly aligned
    // linger storage. setsockopt copies its bytes synchronously.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&value).cast(),
            size_of_val(&value) as libc::socklen_t,
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Apply best-effort TCP policy to a socket without transferring ownership.
fn configure_socket(fd: &OwnedFd, tcp_nodelay: Option<bool>, zero_linger: bool) {
    if let Some(enabled) = tcp_nodelay {
        let value: libc::c_int = enabled.into();

        // SAFETY: `fd` owns the live socket throughout this call. The kernel reads
        // exactly one initialized integer from `value` before setsockopt returns.
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                std::ptr::from_ref(&value).cast(),
                size_of_val(&value) as libc::socklen_t,
            )
        } == -1
        {
            warn!(err = ?io::Error::last_os_error(), "failed to set TCP_NODELAY");
        }
    }

    if zero_linger && let Err(err) = set_zero_linger(fd, true) {
        warn!(?err, "failed to set SO_LINGER");
    }
}

impl crate::Network for Network {
    type Listener = Listener;

    async fn bind(&self, socket: SocketAddr) -> Result<Self::Listener, Error> {
        let listener = TcpListener::bind(socket).map_err(|_| Error::BindFailed)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::BindFailed)?;

        Ok(Listener {
            tcp_nodelay: self.tcp_nodelay,
            zero_linger: self.zero_linger,
            inner: Arc::new(listener),
            read_write_timeout: self.read_write_timeout,
            read_buffer_size: self.read_buffer_size,
        })
    }

    async fn dial(
        &self,
        socket: SocketAddr,
    ) -> Result<(crate::SinkOf<Self>, crate::StreamOf<Self>), Error> {
        // Include socket creation and time waiting for staging in the timeout.
        let deadline = Instant::now() + self.connect_timeout;
        let family = if socket.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };

        // SAFETY: socket takes only integer flags and returns a fresh descriptor
        // or -1. The successful descriptor is immediately placed in one owner.
        let raw = unsafe {
            libc::socket(
                family,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if raw < 0 {
            return Err(Error::ConnectionFailed);
        }

        // SAFETY: `raw` is the unique successful result of socket above and has
        // not been closed or placed in another owning descriptor.
        let fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw) });
        let output = Operation::register(Request::Connect(ConnectRequest {
            fd: fd.clone(),
            address: Box::new(SockAddr::from(socket)),
            deadline: Some(deadline),
        }))
        .await
        .map_err(|_| Error::ConnectionFailed)?;

        let RequestOutput::Connect(result) = output else {
            unreachable!("connect request returned another output kind");
        };
        result.map_err(|error| match error {
            Error::Timeout => Error::Timeout,
            _ => Error::ConnectionFailed,
        })?;

        configure_socket(&fd, self.tcp_nodelay, self.zero_linger);

        Ok((
            Sink::new(fd.clone(), self.read_write_timeout),
            Stream::new(fd, self.read_write_timeout, self.read_buffer_size),
        ))
    }
}

/// Implementation of [crate::Listener] for an io-uring [Network].
pub struct Listener {
    /// If Some, explicitly sets TCP_NODELAY on the socket.
    /// Otherwise uses system default.
    tcp_nodelay: Option<bool>,
    /// Whether to set `SO_LINGER` to zero on the socket.
    zero_linger: bool,
    /// Shared listener retained by every outstanding readiness observation.
    inner: Arc<TcpListener>,
    /// Timeout budget applied to each send/recv call.
    read_write_timeout: Duration,
    /// Size of the read buffer for batching network reads.
    read_buffer_size: usize,
}

/// Accept one TCP connection with `accept4`, so the new socket is close-on-exec
/// and nonblocking from the start, and return it with the decoded peer address.
/// The call can block if `listener` is blocking and its accept queue is empty.
/// Kernel errors are returned as they are. A peer address that is not a full
/// IPv4 or IPv6 address closes the new descriptor and fails with
/// [`io::ErrorKind::InvalidData`].
fn accept_nonblocking(listener: &TcpListener) -> io::Result<(OwnedFd, SocketAddr)> {
    let mut address = MaybeUninit::<libc::sockaddr_storage>::uninit();
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;

    // SAFETY: The listener stays open, and both outputs point to writable
    // storage. The input length is the address buffer's capacity. accept4
    // writes synchronously.
    let raw = unsafe {
        libc::accept4(
            listener.as_raw_fd(),
            address.as_mut_ptr().cast(),
            &mut len,
            libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: A successful accept4 transfers one new, uniquely owned
    // descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: The successful call initialized the returned TCP peer address.
    // The input capacity fits both address families in full.
    let peer = unsafe { SockAddr::decode(&address, len) }?;
    Ok((fd, peer))
}

impl crate::Listener for Listener {
    type Stream = Stream;
    type Sink = Sink;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), Error> {
        let (fd, remote_addr) = loop {
            // Accept only while this future is being polled. A readiness
            // request left behind by cancellation cannot consume a connection.
            match accept_nonblocking(&self.inner) {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return Err(Error::ConnectionFailed),
            }

            let output = Operation::register(Request::Poll(PollRequest {
                fd: self.inner.clone(),
                deadline: Some(Instant::now() + self.read_write_timeout),
            }))
            .await
            .map_err(|_| Error::ConnectionFailed)?;

            let RequestOutput::Poll(result) = output else {
                unreachable!("readiness request returned another output kind");
            };

            match result {
                // Readiness may be stale, and an idle listener has no public
                // timeout. Both outcomes retry the nonblocking accept syscall.
                Ok(()) | Err(Error::Timeout) => {}
                Err(_) => return Err(Error::ConnectionFailed),
            }
        };

        let fd = Arc::new(fd);
        configure_socket(&fd, self.tcp_nodelay, self.zero_linger);

        Ok((
            remote_addr,
            Sink::new(fd.clone(), self.read_write_timeout),
            Stream::new(fd, self.read_write_timeout, self.read_buffer_size),
        ))
    }

    fn local_addr(&self) -> Result<SocketAddr, io::Error> {
        self.inner.local_addr()
    }
}

/// Implementation of [crate::Sink] for an io-uring [Network].
pub struct Sink {
    /// Shared socket descriptor backing this sink half.
    fd: Arc<OwnedFd>,
    /// Timeout budget for a top-level send call.
    timeout: Duration,
    /// Tracks this sink's lifecycle.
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
    /// Construct an open sink with a timeout for each send.
    const fn new(fd: Arc<OwnedFd>, timeout: Duration) -> Self {
        Self {
            fd,
            timeout,
            state: SinkState::Open,
        }
    }

    fn close(&mut self) {
        if matches!(self.state, SinkState::Closed) {
            return;
        }

        // Best-effort write-half shutdown so the peer can observe that no more
        // bytes will be sent after this sink becomes unusable.
        //
        // SAFETY: `self.fd` owns a live socket descriptor for the lifetime of
        // the sink. `shutdown` does not take ownership of the descriptor.
        unsafe {
            libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR);
        }

        self.state = SinkState::Closed;
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        self.close();
    }
}

impl crate::Sink for Sink {
    async fn send(&mut self, bufs: impl Into<IoBufs> + Send) -> Result<(), Error> {
        match self.state {
            SinkState::Open => {}
            SinkState::Sending => {
                self.close();
                return Err(Error::Closed);
            }
            SinkState::Closed => return Err(Error::Closed),
        }

        let bufs = bufs.into();
        if !bufs.has_remaining() {
            return Ok(());
        }

        // Mark the sink as sending before awaiting so cancellation can be
        // detected by the next send.
        self.state = SinkState::Sending;

        let result = match Operation::register(Request::Send(SendRequest {
            fd: self.fd.clone(),
            write: bufs.into(),
            deadline: Some(Instant::now() + self.timeout),
        }))
        .await
        {
            Ok(RequestOutput::Send(result)) => result,
            Ok(_) => unreachable!("send request returned another output kind"),
            Err(_) => Err(Error::SendFailed),
        };

        // A failed send leaves the write-half unusable.
        if result.is_err() {
            self.close();
            return result;
        }

        // Mark the sink reusable on success.
        self.state = SinkState::Open;
        Ok(())
    }
}

impl crate::Shutdown for Sink {
    async fn shutdown(mut self) -> Result<(), Error> {
        // A canceled or failed send leaves the sink unusable. Dropping it
        // performs the best-effort close.
        if !matches!(self.state, SinkState::Open) {
            return Err(Error::Closed);
        }

        // Clear any zero linger first, so closing the shared descriptor later
        // lets the kernel deliver queued bytes and the end-of-stream instead of
        // resetting the connection.
        set_zero_linger(&self.fd, false)?;

        // Dropping the sink must not repeat the write-half shutdown, whether or
        // not it succeeds.
        self.state = SinkState::Closed;

        // SAFETY: `self.fd` owns a live socket descriptor for the lifetime of
        // the sink. `shutdown` does not take ownership of the descriptor.
        let result = unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR) };
        if result == -1 {
            // A socket that is no longer connected, such as after a reset, has
            // no write half left to close. Tokio reports this as success too.
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENOTCONN) {
                return Err(error.into());
            }
        }
        Ok(())
    }
}

/// Implementation of [crate::Stream] for an io-uring [Network].
///
/// Uses an internal buffer to reduce syscall overhead. Multiple small reads
/// can be satisfied from the buffer without additional network operations.
pub struct Stream {
    /// Shared socket descriptor backing this stream half.
    fd: Arc<OwnedFd>,
    /// Timeout budget for a top-level recv call.
    timeout: Duration,
    /// Tracks whether a previous recv failure has made this stream unusable.
    poisoned: bool,
    /// Whether [crate::RecvSome::recv_some] observed the peer's end-of-stream.
    eof: bool,
    /// Internal read buffer.
    buffer: IoBufMut,
    /// Current read position in the buffer.
    buffer_pos: usize,
}

impl Stream {
    /// Construct a stream with an optional internal read buffer.
    fn new(fd: Arc<OwnedFd>, timeout: Duration, buffer_capacity: usize) -> Self {
        Self {
            fd,
            timeout,
            poisoned: false,
            eof: false,
            buffer: IoBufMut::with_capacity(buffer_capacity),
            buffer_pos: 0,
        }
    }

    /// Submit a recv request to io_uring and wait for completion.
    ///
    /// `offset` is the byte offset into `buffer` where received data should
    /// start. `len` is the number of bytes to read starting at that offset.
    ///
    /// Returns the buffer and the number of bytes read by this invocation. A
    /// non-exact request reads zero bytes once the peer has closed its write
    /// half. Failed requests discard their buffers because the stream is
    /// poisoned. The request owns the buffer until its completion retires,
    /// even if this future is dropped first.
    async fn submit_recv(
        &self,
        buffer: IoBufMut,
        offset: usize,
        len: usize,
        exact: bool,
        deadline: Option<Instant>,
    ) -> Result<(IoBufMut, usize), Error> {
        let output = Operation::register(Request::Recv(RecvRequest {
            fd: self.fd.clone(),
            buf: buffer,
            offset,
            len: offset + len,
            exact,
            deadline,
        }))
        .await
        .map_err(|_| Error::RecvFailed)?;

        let RequestOutput::Recv(result) = output else {
            unreachable!("recv request returned another output kind");
        };

        // Request progress includes the bytes filled by earlier calls.
        result
            .map(|(buf, total)| (buf, total - offset))
            .map_err(|(_, error)| error)
    }

    /// Fills the internal buffer by reading from the socket via io_uring.
    ///
    /// Fails with [`Error::RecvFailed`] if the peer has closed its write half,
    /// so exact receives never retry at end-of-stream.
    async fn fill_buffer(&mut self, deadline: Instant) -> Result<(), Error> {
        self.buffer_pos = 0;

        let buffer = std::mem::take(&mut self.buffer);
        let len = buffer.capacity();

        let (buffer, read) = self
            .submit_recv(buffer, 0, len, false, Some(deadline))
            .await?;
        self.buffer = buffer;

        // SAFETY: The successful receive initialized the first `read` bytes.
        unsafe { self.buffer.set_len(read) };

        if read == 0 {
            return Err(Error::RecvFailed);
        }
        Ok(())
    }
}

impl crate::Stream for Stream {
    async fn recv(&mut self, len: usize) -> Result<IoBufs, Error> {
        if self.poisoned {
            return Err(Error::Closed);
        }

        // Pre-poison so that cancellation leaves the stream permanently closed
        // rather than silently corrupted.
        self.poisoned = true;

        let result = async {
            // The loop writes the first `bytes_received` bytes of the spare capacity, by copying
            // and by receiving, and sets the length once all `len` are written.
            let mut owned_buf = IoBufMut::with_capacity(len);
            let mut bytes_received = 0;
            let deadline = Instant::now() + self.timeout;

            while bytes_received < len {
                // First drain any buffered data
                let buffered = self.buffer.len() - self.buffer_pos;
                if buffered > 0 {
                    let to_copy = std::cmp::min(buffered, len - bytes_received);
                    owned_buf.chunk_mut()[bytes_received..bytes_received + to_copy]
                        .copy_from_slice(
                            &self.buffer.as_ref()[self.buffer_pos..self.buffer_pos + to_copy],
                        );
                    self.buffer_pos += to_copy;
                    bytes_received += to_copy;
                    continue;
                }

                // A short receive already observed the end-of-stream, so no
                // more bytes can arrive.
                if self.eof {
                    return Err(Error::RecvFailed);
                }

                let remaining = len - bytes_received;

                // Skip internal buffer if disabled, or if the read is large enough
                // to fill the buffer and immediately drain it
                let buffer_capacity = self.buffer.capacity();
                if buffer_capacity == 0 || remaining >= buffer_capacity {
                    let (buf, read) = self
                        .submit_recv(owned_buf, bytes_received, remaining, true, Some(deadline))
                        .await?;
                    owned_buf = buf;
                    bytes_received += read;
                } else {
                    // Fill internal buffer, then loop will copy
                    self.fill_buffer(deadline).await?;
                }
            }

            // SAFETY: the loop above wrote all `len` bytes.
            unsafe { owned_buf.advance_mut(len) };
            Ok(IoBufs::from(owned_buf.freeze()))
        }
        .await;

        // Unpoison on success.
        if result.is_ok() {
            self.poisoned = false;
        }

        result
    }

    fn peek(&self, max_len: usize) -> &[u8] {
        let buffered = self.buffer.len() - self.buffer_pos;
        let len = std::cmp::min(buffered, max_len);
        &self.buffer.as_ref()[self.buffer_pos..self.buffer_pos + len]
    }
}

impl crate::RecvSome for Stream {
    async fn recv_some(&mut self, max: NonZeroUsize) -> Result<Option<IoBufs>, Error> {
        if self.poisoned {
            return Err(Error::Closed);
        }

        // Bytes read ahead by exact receives precede the end-of-stream and need
        // no I/O.
        let buffered = self.buffer.len() - self.buffer_pos;
        if buffered > 0 {
            let len = buffered.min(max.get());
            let start = self.buffer_pos;
            let bytes = IoBuf::copy_from_slice(&self.buffer.as_ref()[start..start + len]);
            self.buffer_pos += len;
            return Ok(Some(IoBufs::from(bytes)));
        }
        if self.eof {
            return Ok(None);
        }

        // Pre-poison so that cancellation leaves the stream permanently closed.
        // A dropped request keeps the buffer until its completion retires, and
        // any bytes it received are lost with the stream.
        self.poisoned = true;

        // Receive directly into a bounded buffer with no deadline, completing
        // on the first transfer or the end-of-stream.
        let len = max.get().min(MAX_RECV_SOME);
        let (mut buffer, read) = self
            .submit_recv(IoBufMut::with_capacity(len), 0, len, false, None)
            .await?;
        self.poisoned = false;

        if read == 0 {
            self.eof = true;
            return Ok(None);
        }

        // SAFETY: The successful receive initialized the first `read` bytes.
        unsafe { buffer.set_len(read) };
        Ok(Some(IoBufs::from(buffer.freeze())))
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, Network, Sink, Stream, accept_nonblocking};
    use crate::{
        Clock as _, Error, IoBuf, IoBufMut, IoBufs, Listener as _, Network as _, RecvSome as _,
        Runner as _, Shutdown as _, Sink as _, Spawner as _, Stream as _, Supervisor as _, iouring,
        network::tests,
    };
    use commonware_macros::{select, test_group};
    use commonware_utils::{NZUsize, channel::oneshot};
    use futures::FutureExt as _;
    use std::{
        io::{self, Read, Write},
        net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::net::UnixStream,
        },
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
        time::{Duration, Instant},
    };

    #[derive(Default)]
    struct Notify(AtomicBool);

    impl Wake for Notify {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Read the TCP_NODELAY and SO_LINGER settings from a connected socket.
    fn socket_options(fd: &OwnedFd) -> (bool, Option<Duration>) {
        let stream = TcpStream::from(fd.try_clone().unwrap());
        let nodelay = stream.nodelay().unwrap();
        let mut linger = libc::linger {
            l_onoff: 0,
            l_linger: 0,
        };
        let mut len = size_of_val(&linger) as libc::socklen_t;

        // SAFETY: `fd` owns the socket and both output pointers refer to writable
        // storage. `len` gives the full size of the initialized linger value.
        let result = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                std::ptr::from_mut(&mut linger).cast(),
                &mut len,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(len as usize, size_of_val(&linger));

        let linger =
            (linger.l_onoff != 0).then(|| Duration::from_secs(linger.l_linger.try_into().unwrap()));
        (nodelay, linger)
    }

    #[test]
    fn test_queued_accept_and_empty_operations_without_worker() {
        let network = Network::new(Config::default());
        let mut listener =
            futures::executor::block_on(network.bind("127.0.0.1:0".parse().unwrap())).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();

        // A completed handshake is already in the accept queue. No current
        // worker exists, so success also proves no readiness request was polled.
        let (_, mut sink, mut stream) = futures::executor::block_on(listener.accept()).unwrap();
        assert!(stream.peek(1).is_empty());

        futures::executor::block_on(sink.send(IoBufs::default())).unwrap();
        futures::executor::block_on(sink.send(IoBuf::default())).unwrap();
        futures::executor::block_on(sink.send(Vec::<u8>::new())).unwrap();
        assert!(
            futures::executor::block_on(stream.recv(0))
                .unwrap()
                .is_empty()
        );
        drop(peer);
    }

    #[test]
    fn test_cancel_accept_before_service_preserves_next_connection() {
        iouring::Runner::new(iouring::Config::default().with_ring_size(1)).start(|_| async {
            let network = Network::new(Config::default());
            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let address = listener.local_addr().unwrap();

            // Cancel readiness before driver service. Its stale queue entry
            // must not interfere with the connect that reuses the waiter slot.
            assert!(futures::FutureExt::now_or_never(listener.accept()).is_none());
            let (mut sender, _receiver) = network.dial(address).await.unwrap();
            let (_, _sender, mut receiver) = listener.accept().await.unwrap();
            sender.send(b"kept").await.unwrap();
            assert_eq!(receiver.recv(4).await.unwrap().coalesce(), b"kept"[..]);
        });
    }

    #[test]
    fn test_pending_network_operations_observe_worker_closure() {
        let (send, recv, peer) = iouring::Runner::default().start(|_| async {
            let (socket, peer) = UnixStream::pair().unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let mut sink = Sink::new(fd.clone(), Duration::from_secs(1));
            let mut stream = Stream::new(fd, Duration::from_secs(1), 0);
            let mut send = Box::pin(async move { sink.send(b"x").await });
            let mut recv = Box::pin(async move { stream.recv(1).await });

            // Retain registered futures across shutdown, including their
            // resources, before polling their original worker's closed state.
            assert!(futures::poll!(send.as_mut()).is_pending());
            assert!(futures::poll!(recv.as_mut()).is_pending());

            (send, recv, peer)
        });

        assert!(matches!(
            futures::executor::block_on(send),
            Err(Error::SendFailed)
        ));
        assert!(matches!(
            futures::executor::block_on(recv),
            Err(Error::RecvFailed)
        ));
        drop(peer);
    }

    #[test]
    fn test_trait() {
        iouring::Runner::default().start(|context| async move {
            // Verify the io_uring backend satisfies the shared network trait suite.
            tests::test_network_trait(context, || {
                Network::new(Config {
                    read_write_timeout: Duration::from_secs(15),
                    ..Default::default()
                })
            })
            .await;
        });
    }

    #[test]
    fn test_recv_some_fin_and_reset() {
        iouring::Runner::default().start(|context| async move {
            tests::test_network_recv_some_fin_and_reset(context, Network::new(Config::default()))
                .await;
        });
    }

    #[test]
    fn test_recv_some_unbuffered() {
        iouring::Runner::default().start(|context| async move {
            // Short receives do not depend on the exact-read buffer.
            tests::test_network_byte_stream_trait(context, || {
                Network::new(Config {
                    read_buffer_size: 0,
                    read_write_timeout: Duration::from_secs(15),
                    ..Default::default()
                })
            })
            .await;
        });
    }

    #[test]
    fn test_exact_recv_fails_at_end_of_stream_without_retrying() {
        iouring::Runner::default().start(|_| async {
            for capacity in [0, 8] {
                let (socket, mut peer) = UnixStream::pair().unwrap();
                let timeout = Duration::from_secs(10);
                let mut stream = Stream::new(Arc::new(socket.into()), timeout, capacity);
                peer.write_all(b"ab").unwrap();
                peer.shutdown(std::net::Shutdown::Write).unwrap();

                // Both the buffered and the direct path fail at the
                // end-of-stream instead of receiving zero bytes until the
                // deadline.
                let start = Instant::now();
                assert!(matches!(stream.recv(3).await, Err(Error::RecvFailed)));
                assert!(start.elapsed() < timeout / 2);
                assert!(matches!(
                    stream.recv_some(NZUsize!(8)).await,
                    Err(Error::Closed)
                ));
            }
        });
    }

    #[test]
    fn test_recv_some_drains_read_ahead_before_end_of_stream() {
        let mut stream = iouring::Runner::default().start(|_| async {
            let (socket, mut peer) = UnixStream::pair().unwrap();
            let mut stream = Stream::new(Arc::new(socket.into()), Duration::from_secs(1), 8);
            peer.write_all(b"abcdef").unwrap();
            peer.shutdown(std::net::Shutdown::Write).unwrap();

            // The exact receive reads ahead into the internal buffer.
            assert_eq!(stream.recv(2).await.unwrap().coalesce(), b"ab");
            assert_eq!(stream.peek(8), b"cdef");
            let some = stream.recv_some(NZUsize!(3)).await.unwrap().unwrap();
            assert_eq!(some.coalesce(), b"cde");
            let some = stream.recv_some(NZUsize!(3)).await.unwrap().unwrap();
            assert_eq!(some.coalesce(), b"f");
            assert!(matches!(stream.recv_some(NZUsize!(3)).await, Ok(None)));
            stream
        });

        // The observed end-of-stream repeats and fails an exact receive without
        // registering ring I/O, which would panic here with no current worker.
        assert!(matches!(
            futures::executor::block_on(stream.recv_some(NZUsize!(3))),
            Ok(None)
        ));
        assert!(matches!(
            futures::executor::block_on(stream.recv(1)),
            Err(Error::RecvFailed)
        ));
        assert!(matches!(
            futures::executor::block_on(stream.recv_some(NZUsize!(3))),
            Err(Error::Closed)
        ));
    }

    #[test]
    fn test_recv_some_caps_allocation() {
        iouring::Runner::default().start(|_| async {
            let (socket, mut peer) = UnixStream::pair().unwrap();
            let mut stream = Stream::new(Arc::new(socket.into()), Duration::from_secs(1), 0);
            let payload = vec![7u8; super::MAX_RECV_SOME + 1];
            peer.write_all(&payload).unwrap();

            // A limit beyond the cap receives at most the cap in one call.
            let first = stream
                .recv_some(NZUsize!(usize::MAX))
                .await
                .unwrap()
                .unwrap();
            assert!(first.len() <= super::MAX_RECV_SOME);
            let mut received = first.len();
            while received < payload.len() {
                received += stream
                    .recv_some(NZUsize!(usize::MAX))
                    .await
                    .unwrap()
                    .unwrap()
                    .len();
            }
            assert_eq!(received, payload.len());
        });
    }

    #[test]
    fn test_canceled_recv_some_retains_resources_until_completion() {
        iouring::Runner::default().start(|context| async move {
            let (socket, peer) = UnixStream::pair().unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let mut stream = Stream::new(fd.clone(), Duration::from_secs(1), 0);
            assert_eq!(Arc::strong_count(&fd), 2);

            // A short receive has no deadline, so only cancellation ends it.
            select! {
                _ = stream.recv_some(NZUsize!(8)) => unreachable!("no data was sent"),
                _ = context.sleep(Duration::from_millis(50)) => {},
            }

            // The dropped request still owns its descriptor and buffer until
            // its completion retires, and the stream is poisoned.
            assert_eq!(Arc::strong_count(&fd), 3);
            assert!(matches!(
                stream.recv_some(NZUsize!(8)).await,
                Err(Error::Closed)
            ));
            assert!(matches!(stream.recv(1).await, Err(Error::Closed)));
            drop(stream);
            assert_eq!(Arc::strong_count(&fd), 2);

            // Allow the worker to cancel and retire the request.
            let deadline = Instant::now() + Duration::from_secs(5);
            while Arc::strong_count(&fd) > 1 {
                assert!(Instant::now() < deadline, "canceled receive did not retire");
                context.sleep(Duration::from_millis(1)).await;
            }
            drop(peer);
        });
    }

    #[test]
    fn test_pending_recv_some_observes_worker_closure() {
        let (recv, peer) = iouring::Runner::default().start(|_| async {
            let (socket, peer) = UnixStream::pair().unwrap();
            let mut stream = Stream::new(Arc::new(socket.into()), Duration::from_secs(1), 0);
            let mut recv = Box::pin(async move {
                let result = stream.recv_some(NZUsize!(8)).await;
                (result, stream)
            });
            assert!(futures::poll!(recv.as_mut()).is_pending());
            (recv, peer)
        });

        // A worker that closes under a pending short receive fails it and
        // poisons the stream.
        let (result, mut stream) = futures::executor::block_on(recv);
        assert!(matches!(result, Err(Error::RecvFailed)));
        assert!(matches!(
            futures::executor::block_on(stream.recv_some(NZUsize!(8))),
            Err(Error::Closed)
        ));
        drop(peer);
    }

    #[test]
    fn test_in_flight_recv_some_observes_owner_closure() {
        iouring::Runner::default().start(|context| async move {
            let (socket, peer) = UnixStream::pair().unwrap();
            let fd: Arc<OwnedFd> = Arc::new(socket.into());
            let stream = Stream::new(fd.clone(), Duration::from_secs(1), 0);
            let (handoff, handed_off) = oneshot::channel();
            let (observed, observing) = oneshot::channel();

            // A dedicated worker registers the receive and services its ring
            // while sleeping, so the receive is in the kernel when it moves.
            let owner = context
                .child("owner")
                .dedicated()
                .spawn(move |context| async move {
                    let mut recv = Box::pin(async move {
                        let mut stream = stream;
                        let result = stream.recv_some(NZUsize!(8)).await;
                        (result, stream)
                    });
                    assert!(futures::poll!(recv.as_mut()).is_pending());
                    context.sleep(Duration::from_millis(10)).await;
                    assert!(futures::poll!(recv.as_mut()).is_pending());
                    assert!(handoff.send(recv).is_ok(), "root should be waiting");

                    // Close this worker only once the root observes the
                    // receive through forwarding.
                    observing.await.expect("root should observe the receive");
                });

            // Observe the receive from a pool worker, then let its owner close
            // with the receive still in flight.
            let mut recv = handed_off.await.expect("owner should hand off");
            assert!(futures::poll!(recv.as_mut()).is_pending());
            observed.send(()).expect("owner should be waiting");
            owner.await.expect("owner should finish");

            // Closure cancels the receive, fails it, and poisons the stream.
            let (result, mut stream) = recv.await;
            assert!(matches!(result, Err(Error::RecvFailed)), "{result:?}");
            assert!(matches!(
                stream.recv_some(NZUsize!(8)).await,
                Err(Error::Closed)
            ));

            // The closed worker retires the request and its resources.
            drop(stream);
            let deadline = Instant::now() + Duration::from_secs(5);
            while Arc::strong_count(&fd) > 1 {
                assert!(Instant::now() < deadline, "closed worker kept the receive");
                context.sleep(Duration::from_millis(1)).await;
            }
            drop(peer);
        });
    }

    #[test]
    fn test_shutdown_clears_zero_linger() {
        iouring::Runner::default().start(|_| async {
            let network = Network::new(Config::default());
            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (client_sink, _client_stream) = network.dial(address).await.unwrap();
            let (_, _server_sink, mut server_stream) = listener.accept().await.unwrap();

            // The default policy closes abortively until the sink shuts down.
            let fd = client_sink.fd.clone();
            assert_eq!(socket_options(&fd).1, Some(Duration::ZERO));
            client_sink.shutdown().await.unwrap();
            assert_eq!(socket_options(&fd).1, None);
            assert!(matches!(
                server_stream.recv_some(NZUsize!(8)).await,
                Ok(None)
            ));
        });
    }

    #[test]
    fn test_shutdown_reports_errors() {
        iouring::Runner::default().start(|_| async {
            // Clearing linger fails on a descriptor that is not a socket.
            let file = std::fs::File::open("/dev/null").unwrap();
            let sink = Sink::new(Arc::new(file.into()), Duration::from_secs(1));
            assert!(matches!(sink.shutdown().await, Err(Error::Io(_))));

            let socket = |domain, kind, protocol| {
                // SAFETY: socket takes only integer arguments and returns a
                // fresh descriptor or -1, which is checked before taking
                // ownership.
                let raw = unsafe { libc::socket(domain, kind, protocol) };
                assert!(raw >= 0, "{}", io::Error::last_os_error());
                // SAFETY: `raw` is the unique successful result of socket above.
                let fd = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
                Sink::new(Arc::new(fd), Duration::from_secs(1))
            };

            // A socket that clears linger but cannot shut down reports why.
            let sink = socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE);
            assert!(matches!(
                sink.shutdown().await,
                Err(Error::Io(error)) if error.raw_os_error() == Some(libc::EOPNOTSUPP)
            ));

            // A socket that is not connected has no write half left to close.
            let sink = socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(sink.shutdown().await.is_ok());
        });
    }

    #[test]
    fn test_connect_timeout() {
        iouring::Runner::default().start(|context| async move {
            let connect_timeout = Duration::from_millis(100);
            let network = Network::new(Config {
                connect_timeout,
                ..Default::default()
            });

            tests::test_network_connect_timeout(context, network, connect_timeout).await;
        });
    }

    #[test_group("slow")]
    #[test]
    fn test_stress_trait() {
        iouring::Runner::new(iouring::Config::default().with_ring_size(256)).start(
            |context| async move {
                tests::stress_test_network_trait(context, || Network::new(Config::default())).await;
            },
        );
    }

    #[test]
    fn test_read_timeout_with_partial_data() {
        iouring::Runner::default().start(|context| async move {
            let op_timeout = Duration::from_millis(100);
            let network = Network::new(Config {
                read_write_timeout: op_timeout,
                ..Default::default()
            });

            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let addr = listener.local_addr().unwrap();

            let reader = context.child("reader").spawn(move |_| async move {
                let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

                // Keep the call pending after a short read so expiry must
                // return an error instead of exposing a partial result.
                let start = Instant::now();
                let result = stream.recv(100).await;
                let elapsed = start.elapsed();

                // Failed buffered reads expose no partial data and cannot resume.
                assert!(stream.peek(100).is_empty());
                assert!(matches!(stream.recv(1).await, Err(Error::Closed)));

                (result, elapsed)
            });

            let (mut sink, _stream) = network.dial(addr).await.unwrap();
            sink.send([1u8, 2, 3, 4, 5].as_slice()).await.unwrap();

            let (result, elapsed) = reader.await.unwrap();
            assert!(matches!(result, Err(Error::Timeout)));
            assert!(elapsed >= op_timeout);

            // Allow some margin for scheduling and timer precision.
            assert!(elapsed < op_timeout * 3);
        });
    }

    #[test]
    fn test_carried_receive_deadline_completes_without_rescheduling() {
        iouring::Runner::default().start(|context| async move {
            let timeout = Duration::from_secs(1);
            let (socket, mut peer) = UnixStream::pair().unwrap();
            socket.set_nonblocking(true).unwrap();
            let mut observer = socket.try_clone().unwrap();
            let mut stream = Stream::new(Arc::new(socket.into()), timeout, 8);
            let notified = Arc::new(Notify::default());
            let waker = Waker::from(notified.clone());
            let mut cx = Context::from_waker(&waker);

            peer.write_all(b"x").unwrap();
            {
                let deadline = Instant::now() + timeout;
                let mut receive = pin!(stream.recv(2));
                assert!(receive.poll_unpin(&mut cx).is_pending());

                // Let the first refill complete without observing its result.
                while !notified.0.load(Ordering::Relaxed) {
                    assert!(Instant::now() < deadline, "first refill did not complete");
                    context.sleep(Duration::from_millis(1)).await;
                }
                assert!(Instant::now() < deadline);
                assert_eq!(
                    observer.read(&mut [0]).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );

                // The next refill carries the first call's deadline. A timer
                // wake proves the worker's cached time has passed that deadline.
                context.sleep(timeout).await;
                peer.write_all(b"y").unwrap();
                assert!(matches!(
                    receive.poll_unpin(&mut cx),
                    Poll::Ready(Err(Error::Timeout))
                ));
            }

            context.sleep(Duration::from_millis(1)).await;
            let mut remaining = [0];
            assert_eq!(observer.read(&mut remaining).unwrap(), 1);
            assert_eq!(&remaining, b"y");
        });
    }

    #[test]
    fn test_unbuffered_mode() {
        iouring::Runner::default().start(|context| async move {
            let network = Network::new(Config {
                read_buffer_size: 0,
                ..Default::default()
            });

            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let addr = listener.local_addr().unwrap();

            let reader = context.child("reader").spawn(move |_| async move {
                let (_addr, _sink, mut stream) = listener.accept().await.unwrap();

                // Direct receives must leave no unread bytes in the stream buffer.
                assert!(stream.peek(100).is_empty());
                let buf1 = stream.recv(5).await.unwrap();
                assert!(stream.peek(100).is_empty());

                let buf2 = stream.recv(5).await.unwrap();
                assert!(stream.peek(100).is_empty());

                (buf1, buf2)
            });

            let (mut sink, _stream) = network.dial(addr).await.unwrap();
            sink.send([1u8, 2, 3, 4, 5].as_slice()).await.unwrap();
            sink.send([6u8, 7, 8, 9, 10].as_slice()).await.unwrap();

            let (buf1, buf2) = reader.await.unwrap();
            assert_eq!(buf1.coalesce(), &[1u8, 2, 3, 4, 5]);
            assert_eq!(buf2.coalesce(), &[6u8, 7, 8, 9, 10]);
        });
    }

    #[test]
    fn test_cancelled_recv_retains_descriptor_until_completion() {
        iouring::Runner::default().start(|context| async move {
            let op_timeout = Duration::from_millis(200);
            let network = Network::new(Config {
                read_write_timeout: op_timeout,
                ..Default::default()
            });

            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let addr = listener.local_addr().unwrap();

            let (client_sink, mut client_stream) = network.dial(addr).await.unwrap();
            let (_addr, _server_sink, _server_stream) = listener.accept().await.unwrap();

            // Sink + stream + our clone.
            let fd = client_stream.fd.clone();
            assert_eq!(Arc::strong_count(&fd), 3);

            // Cancel a recv mid-flight (blocks because no data arrives).
            select! {
                _ = client_stream.recv(1) => unreachable!("no data was sent"),
                _ = context.sleep(Duration::from_millis(50)) => {},
            }

            // Cancellation cannot release the descriptor before the receive CQE.
            assert_eq!(Arc::strong_count(&fd), 4);

            // Only this test and the in-flight request retain the descriptor.
            drop(client_sink);
            drop(client_stream);
            assert_eq!(Arc::strong_count(&fd), 2);

            // Allow the worker to process cancellation and retire the request.
            context.sleep(op_timeout).await;
            assert_eq!(Arc::strong_count(&fd), 1);
        });
    }

    #[test]
    fn test_peek_with_buffered_data() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mut stream = Stream::new(Arc::new(socket.into()), Duration::from_secs(1), 64);
        assert!(stream.peek(100).is_empty());

        // Queue the full payload before receiving so the fill can read ahead.
        peer.write_all(b"hello world").unwrap();
        let mut stream = iouring::Runner::default().start(|_| async move {
            let first = stream.recv(5).await.unwrap();
            assert_eq!(first.coalesce(), b"hello");
            assert_eq!(stream.peek(100), b" world");

            // Peeking does not consume bytes and respects the requested limit.
            assert_eq!(stream.peek(100), b" world");
            assert_eq!(stream.peek(3), b" wo");
            assert!(stream.peek(0).is_empty());

            // A shorter refill must replace the previous readable extent.
            peer.write_all(b"xy").unwrap();
            assert_eq!(stream.recv(7).await.unwrap().coalesce(), b" worldx");
            assert_eq!(stream.peek(100), b"y");

            // Buffered prefixes and later refills must survive the direct path.
            let direct = [b'z'; 64];
            peer.write_all(&direct).unwrap();
            let received = stream.recv(65).await.unwrap().coalesce();
            assert_eq!(&received.as_ref()[..1], b"y");
            assert_eq!(&received.as_ref()[1..], &direct);
            assert!(stream.peek(100).is_empty());

            peer.write_all(b"next").unwrap();
            assert_eq!(stream.recv(2).await.unwrap().coalesce(), b"ne");
            assert_eq!(stream.peek(100), b"xt");
            stream
        });

        // Buffered bytes remain readable after the worker has shut down.
        let rest = futures::executor::block_on(stream.recv(2)).unwrap();
        assert_eq!(rest.coalesce(), b"xt");
        assert!(stream.peek(100).is_empty());
    }

    #[test]
    fn test_submit_recv_returns_bytes_for_this_call() {
        iouring::Runner::default().start(|_| async {
            let (left, mut right) = UnixStream::pair().unwrap();
            let stream = Stream::new(Arc::new(left.into()), Duration::from_secs(1), 0);

            // Preserve an existing two-byte prefix while receiving three more bytes.
            right.write_all(b"abc").unwrap();
            let buffer = IoBufMut::from(b"xy___");
            let result = stream
                .submit_recv(
                    buffer,
                    2,
                    3,
                    true,
                    Some(Instant::now() + Duration::from_secs(1)),
                )
                .await;

            // Report this call's progress while returning the whole buffer.
            let (buffer, read) = result.expect("submit_recv should succeed");
            assert_eq!(read, 3);
            assert_eq!(buffer.as_ref(), b"xyabc");
        });
    }

    #[test]
    fn test_large_recv_skips_internal_buffer() {
        iouring::Runner::default().start(|context| async move {
            let network = Network::new(Config {
                read_buffer_size: 8,
                ..Default::default()
            });

            let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let expected = b"abcdefgh";

            // Accept one connection and issue a recv that exactly matches the
            // internal buffer size, forcing the direct-recv branch.
            let reader = context.child("reader").spawn(move |_| async move {
                let (_addr, _sink, mut stream) = listener.accept().await.unwrap();
                let received = stream.recv(expected.len()).await.unwrap();
                assert!(stream.peek(1).is_empty());
                received
            });

            let (mut sink, _stream) = network.dial(addr).await.unwrap();
            sink.send(expected).await.unwrap();

            assert_eq!(reader.await.unwrap().coalesce(), expected);
        });
    }

    #[test]
    fn test_socket_options_on_accept_and_dial() {
        iouring::Runner::default().start(|_| async {
            for (tcp_nodelay, zero_linger) in
                [(Some(true), true), (Some(false), false), (None, false)]
            {
                let network = Network::new(Config {
                    tcp_nodelay,
                    zero_linger,
                    ..Default::default()
                });
                let mut listener = network.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
                let address = listener.local_addr().unwrap();

                let (client_sink, _client_stream) = network.dial(address).await.unwrap();
                let (_, server_sink, _server_stream) = listener.accept().await.unwrap();

                // Both connection paths must apply the policy. Unconfigured
                // sockets retain the default Nagle and disabled-linger settings.
                let expected = (
                    tcp_nodelay.unwrap_or(false),
                    zero_linger.then_some(Duration::ZERO),
                );
                for fd in [&client_sink.fd, &server_sink.fd] {
                    assert_eq!(socket_options(fd), expected);
                }
            }
        });
    }

    #[test]
    fn test_accept_nonblocking_sets_both_flags_and_decodes_the_peer() {
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ] {
            // A host without IPv6 loopback skips that family.
            let listener = match TcpListener::bind(address) {
                Ok(listener) => listener,
                Err(error)
                    if address.is_ipv6()
                        && matches!(
                            error.raw_os_error(),
                            Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL)
                        ) =>
                {
                    continue;
                }
                Err(error) => panic!("failed to bind {address}: {error}"),
            };
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();

            // The connect returned after the handshake, so the connection is
            // queued and the accept does not block.
            let (fd, peer) = accept_nonblocking(&listener).unwrap();
            assert_eq!(peer, client.local_addr().unwrap());

            // SAFETY: `fd` owns an open descriptor for both calls.
            let (status, flags) = unsafe {
                (
                    libc::fcntl(fd.as_raw_fd(), libc::F_GETFL),
                    libc::fcntl(fd.as_raw_fd(), libc::F_GETFD),
                )
            };
            assert!(status >= 0 && flags >= 0);
            assert_ne!(status & libc::O_NONBLOCK, 0);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
    }

    #[test]
    fn test_accept_nonblocking_empty_listener_would_block() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();

        let error = accept_nonblocking(&listener).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }
}
