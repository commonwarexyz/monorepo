//! Supervised HTTP/1 servers with bounded connections, parsing, and shutdown.

use crate::rt::{Io, MAX_TIMEOUT, Timer, checked_deadline, checked_sleep};
use bytes::Bytes;
use commonware_macros::select;
use commonware_runtime::{
    Error as RuntimeError, Handle, Listener, Metrics, MonotonicClock, RecvSome, Shutdown, Spawner,
    signal::Signal,
    telemetry::metrics::{Counter, MetricsExt as _},
    utils::reschedule,
};
use futures::{StreamExt as _, stream::FuturesUnordered};
use http::{
    Request, Response, StatusCode,
    header::{CONNECTION, DATE, HeaderValue},
};
use http_body::Body;
use http_body_util::{Either, Full};
use hyper::{
    body::Incoming,
    rt::{Read, ReadBuf, Write},
    server::conn::http1,
    service::Service,
};
use std::{
    error::Error as StdError,
    future::{Future, pending, poll_fn},
    io,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, UNIX_EPOCH},
};
use thiserror::Error;

const MIN_BUFFER_SIZE: usize = 8192;
const MAX_HEADERS: usize = 1024;
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
// httpdate supports dates from the Unix epoch through the end of year 9999.
const HTTP_DATE_END: Duration = Duration::from_secs(253_402_300_800);
type BoxError = Box<dyn StdError + Send + Sync>;

/// Limits for an HTTP/1 server.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Maximum live connections. When full, the server pauses accepting.
    pub max_connections: usize,
    /// Maximum time spent waiting for a request head, including keep-alive idle time.
    /// Must be nonzero and at most 24 hours.
    pub header_read_timeout: Duration,
    /// Maximum parsed headers per request. Must be between 1 and 1024.
    pub max_headers: usize,
    /// Hyper's buffer threshold in bytes for incomplete heads and queued writes.
    ///
    /// Must be at least 8192. A read that completes the head can pass the
    /// threshold. Hyper queues response body frames until the writer accepts
    /// their bytes.
    pub max_buf_size: usize,
    /// Maximum time for each service call, including any request body reads by the service.
    ///
    /// Expiry sends 408 and closes the connection. This deadline ends when the
    /// service returns its response headers. Must be nonzero and at most 24 hours.
    pub request_timeout: Duration,
    /// Maximum time for outstanding connections to finish after the runtime stops.
    /// Zero cancels them immediately. Must be at most 24 hours.
    pub shutdown_timeout: Duration,
    /// Maximum time to drain unread data after closing the write half.
    /// Must be at most 24 hours.
    pub linger_timeout: Duration,
    /// Maximum bytes to discard while closing a connection.
    pub max_linger_bytes: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_connections: 128,
            header_read_timeout: Duration::from_secs(15),
            max_headers: 100,
            max_buf_size: 64 * 1024,
            request_timeout: Duration::from_secs(120),
            shutdown_timeout: Duration::from_secs(5),
            linger_timeout: Duration::from_millis(200),
            max_linger_bytes: 64 * 1024,
        }
    }
}

/// Errors from starting or running the accept loop.
#[derive(Debug, Error)]
pub enum Error {
    /// A configured limit is outside its supported range.
    #[error("invalid HTTP server configuration")]
    InvalidConfig,
    /// The listener reported an error that could not be retried.
    #[error("HTTP listener failed to accept a connection")]
    Accept(#[source] commonware_runtime::Error),
}

/// Serve HTTP/1 connections until the runtime signals shutdown.
///
/// Call this on a long-lived server task on the runtime's shared executor. Each
/// accepted connection runs as a child of that task. On shutdown the accept
/// loop drops the listener and lets existing connections finish within
/// [`Config::shutdown_timeout`]. It then cancels and joins any remaining
/// connection tasks.
///
/// The accept loop retries `ConnectionFailed`, `Closed`, and `Timeout` with a
/// backoff. For `Io` errors, it retries `Interrupted`, `WouldBlock`,
/// `ConnectionAborted`, `ConnectionReset`, `TimedOut`, `NetworkDown`,
/// `NetworkUnreachable`, `HostUnreachable`, `OutOfMemory`, and `ResourceBusy`.
/// Other listener errors are returned as [`Error::Accept`].
///
/// If the runtime clock can no longer represent a deadline, the corresponding
/// timeout expires immediately. Accept returns the listener's error if it
/// cannot schedule a retry.
///
/// Services should enforce route-specific request body limits. For Axum this
/// includes configuring limits for extractors and limiting reads from raw bodies.
/// Responses from the service and request timeout responses use the runtime's
/// wall clock for Date when it can be represented as an HTTP date. Hyper's
/// parser-generated errors leave Date unset.
///
/// # Examples
///
/// ~~~
/// use bytes::Bytes;
/// use commonware_http::server::{self, Config};
/// use commonware_runtime::{Listener, Metrics, MonotonicClock, RecvSome, Shutdown, Spawner};
/// use http::Response;
/// use http_body_util::Full;
/// use hyper::service::service_fn;
/// use std::convert::Infallible;
///
/// async fn run<E, L>(context: E, listener: L) -> Result<(), server::Error>
/// where
///     E: MonotonicClock + Spawner + Metrics,
///     L: Listener,
///     L::Sink: Shutdown,
///     L::Stream: RecvSome,
/// {
///     server::serve(context, listener, Config::default(), service_fn(|_| async {
///         Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
///     }))
///     .await
/// }
/// ~~~
pub async fn serve<E, L, S, B>(
    context: E,
    mut listener: L,
    config: Config,
    service: S,
) -> Result<(), Error>
where
    E: MonotonicClock + Spawner + Metrics,
    L: Listener,
    L::Sink: Shutdown,
    L::Stream: RecvSome,
    S: Service<Request<Incoming>, Response = Response<B>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let longest = config
        .header_read_timeout
        .max(config.request_timeout)
        .max(config.shutdown_timeout)
        .max(config.linger_timeout)
        .max(ACCEPT_BACKOFF);
    if config.max_connections == 0
        || config.header_read_timeout.is_zero()
        || !(1..=MAX_HEADERS).contains(&config.max_headers)
        || config.max_buf_size < MIN_BUFFER_SIZE
        || config.request_timeout.is_zero()
        || longest > MAX_TIMEOUT
        || checked_deadline(&context, longest).is_none()
    {
        return Err(Error::InvalidConfig);
    }

    let accepted = context.counter("accepted_connections", "Accepted HTTP connections");
    let accept_errors = context.counter("accept_errors", "Errors accepting HTTP connections");
    let failed = context.counter(
        "failed_connections",
        "HTTP connections that encountered errors",
    );
    let mut stopped = context.stopped();
    let context = Arc::new(context);
    let mut connections = FuturesUnordered::new();
    let result = 'serving: loop {
        if connections.len() == config.max_connections {
            select! {
                _ = &mut stopped => break Ok(()),
                _ = connections.next() => {},
            }
            reschedule().await;
            continue;
        }

        let accepted_conn = {
            // Accept may already hold a socket when another connection completes.
            let mut accept = pin!(accept_with_retry(
                &mut listener,
                context.as_ref(),
                &accept_errors
            ));
            loop {
                let has_connections = !connections.is_empty();
                select! {
                    _ = &mut stopped => break 'serving Ok(()),
                    _ = async {
                        if has_connections {
                            connections.next().await
                        } else {
                            pending().await
                        }
                    } => reschedule().await,
                    accepted_conn = accept.as_mut() => break accepted_conn,
                }
            }
        };
        let (_, sink, stream) = match accepted_conn {
            Ok(conn) => conn,
            Err(error) => break Err(Error::Accept(error)),
        };
        accepted.inc();
        let service = DeadlineService {
            service: service.clone(),
            clock: Arc::clone(&context),
            timeout: config.request_timeout,
        };
        let stopped = stopped.clone();
        let failed = failed.clone();
        let connection = context.child("connection").spawn(move |context| {
            serve_connection(
                context,
                Io::new(sink, stream),
                config,
                service,
                stopped,
                failed,
            )
        });
        connections.push(ConnectionTask(connection));
        reschedule().await;
    };

    drop(listener);
    if !connections.is_empty()
        && result.is_ok()
        && !config.shutdown_timeout.is_zero()
        && let Some(timeout) = checked_sleep(context.as_ref(), config.shutdown_timeout)
    {
        select! {
            _ = timeout => {},
            _ = async { while connections.next().await.is_some() {} } => {},
        }
    }

    // Broadcast cancellation before joining and hold the stop guard through teardown.
    for connection in &connections {
        connection.0.abort();
    }
    while connections.next().await.is_some() {}
    drop(stopped);
    result
}

async fn accept_with_retry<E: MonotonicClock, L: Listener>(
    listener: &mut L,
    clock: &E,
    errors: &Counter,
) -> Result<(std::net::SocketAddr, L::Sink, L::Stream), RuntimeError> {
    loop {
        match listener.accept().await {
            Ok(socket) => return Ok(socket),
            Err(error) => {
                errors.inc();
                // Stock listeners collapse native errors into ConnectionFailed or Closed.
                let retry = match &error {
                    RuntimeError::ConnectionFailed
                    | RuntimeError::Closed
                    | RuntimeError::Timeout => true,
                    RuntimeError::Io(error) => matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::NetworkDown
                            | io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::HostUnreachable
                            | io::ErrorKind::OutOfMemory
                            | io::ErrorKind::ResourceBusy
                    ),
                    _ => false,
                };
                if !retry {
                    return Err(error);
                }
                // Without a backoff, an immediately failing listener would busy-loop.
                let Some(backoff) = checked_sleep(clock, ACCEPT_BACKOFF) else {
                    return Err(error);
                };
                backoff.await;
            }
        }
    }
}

struct ConnectionTask(Handle<()>);

impl Future for ConnectionTask {
    type Output = Result<(), RuntimeError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn serve_connection<E, Si, St, S, B>(
    context: E,
    io: Io<Si, St>,
    config: Config,
    service: DeadlineService<E, S>,
    mut stopped: Signal,
    failed: Counter,
) where
    E: MonotonicClock,
    Si: Shutdown,
    St: RecvSome,
    S: Service<Request<Incoming>, Response = Response<B>>,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let context = Arc::new(context);
    let mut connection = http1::Builder::new()
        .timer(Timer::for_header_timeout(Arc::clone(&context)))
        .header_read_timeout(config.header_read_timeout)
        .max_headers(config.max_headers)
        .max_buf_size(config.max_buf_size)
        .auto_date_header(false)
        .half_close(true)
        .serve_connection(io, service);

    // Keep ownership of the connection so it can receive graceful_shutdown().
    let result = select! {
        _ = &mut stopped => None,
        result = poll_fn(|cx| connection.poll_without_shutdown(cx)) => Some(result),
    };
    let result = match result {
        Some(result) => result,
        None => {
            Pin::new(&mut connection).graceful_shutdown();
            poll_fn(|cx| connection.poll_without_shutdown(cx)).await
        }
    };

    let parts = connection.into_parts();
    let max_drain = config.max_linger_bytes.saturating_sub(parts.read_buf.len());
    drop(parts.read_buf);
    let close = orderly_close(parts.io, context.as_ref(), config.linger_timeout, max_drain).await;
    if result.is_err() || close.is_err() {
        failed.inc();
    }
}

async fn orderly_close<E: MonotonicClock, Si: Shutdown, St: RecvSome>(
    mut io: Io<Si, St>,
    clock: &E,
    timeout: Duration,
    mut remaining: usize,
) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut io).poll_shutdown(cx)).await?;
    if remaining == 0 || timeout.is_zero() {
        return Ok(());
    }
    let Some(timeout) = checked_sleep(clock, timeout) else {
        return Ok(());
    };
    select! {
        _ = timeout => Ok(()),
        result = async {
            let mut scratch = Box::new([0; 4096]);
            while remaining > 0 {
                let n = remaining.min(scratch.len());
                let read = poll_fn(|cx| {
                    let mut buf = ReadBuf::new(&mut scratch[..n]);
                    std::task::ready!(Pin::new(&mut io).poll_read(cx, buf.unfilled()))?;
                    std::task::Poll::Ready(Ok::<_, io::Error>(buf.filled().len()))
                })
                .await?;
                if read == 0 {
                    break;
                }
                remaining -= read;
                reschedule().await;
            }
            Ok(())
        } => result,
    }
}

struct DeadlineService<E, S> {
    service: S,
    clock: Arc<E>,
    timeout: Duration,
}

// The service is never projected through a pin.
impl<E, S> Unpin for DeadlineService<E, S> {}

impl<E, S, B> Service<Request<Incoming>> for DeadlineService<E, S>
where
    E: MonotonicClock,
    S: Service<Request<Incoming>, Response = Response<B>>,
    S::Future: Send + 'static,
{
    type Response = Response<Either<B, Full<Bytes>>>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, request: Request<Incoming>) -> Self::Future {
        let work = checked_sleep(self.clock.as_ref(), self.timeout)
            .map(|timeout| (timeout, self.service.call(request)));
        let clock = Arc::clone(&self.clock);
        Box::pin(async move {
            let response = match work {
                Some((timeout, response)) => select! {
                    _ = timeout => None,
                    result = response => Some(result?),
                },
                None => None,
            };
            let mut response = response.map_or_else(
                || {
                    let mut response = Response::new(Either::Right(Full::default()));
                    *response.status_mut() = StatusCode::REQUEST_TIMEOUT;
                    response
                        .headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                    response
                },
                |response| response.map(Either::Left),
            );
            add_date(&mut response, clock.as_ref());
            Ok(response)
        })
    }
}

fn add_date<T>(response: &mut Response<T>, clock: &impl MonotonicClock) {
    let status = response.status();
    if (status.is_success() || status.is_redirection() || status.is_client_error())
        && let http::header::Entry::Vacant(entry) = response.headers_mut().entry(DATE)
    {
        let now = clock.current();
        if now
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|elapsed| elapsed < HTTP_DATE_END)
        {
            let date = Bytes::from(httpdate::fmt_http_date(now));
            entry.insert(HeaderValue::from_maybe_shared(date).expect("ASCII HTTP date"));
        }
    }
}
