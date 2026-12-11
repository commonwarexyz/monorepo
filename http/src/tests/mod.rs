use crate::{
    client::{self, Client, collect_bounded},
    server,
};
use axum::{
    Router,
    extract::DefaultBodyLimit,
    routing::{get, post},
};
use bytes::Bytes;
use commonware_runtime::{
    Clock, Error as RuntimeError, Listener, Metrics, MonotonicClock, Network, RecvSome, Resolver,
    Runner, Shutdown, Sink, SinkOf, Spawner, StreamOf, Supervisor, deterministic,
};
#[cfg(unix)]
use commonware_utils::SystemTimeExt as _;
use commonware_utils::{channel::oneshot, sync::Mutex};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::{rt::Write as _, service::service_fn};
use hyper_util::service::TowerToHyperService;
#[cfg(unix)]
use std::time::SystemTime;
use std::{
    collections::VecDeque,
    convert::Infallible,
    future::{pending, poll_fn},
    io,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};
use tower_service::Service as _;

#[cfg(all(target_os = "linux", feature = "tls"))]
mod tls;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_BODY_SIZE: usize = 4 * 1024 * 1024;

#[cfg(unix)]
fn near_clock_limit(timeout: Duration) -> deterministic::Runner {
    deterministic::Runner::new(
        deterministic::Config::new()
            .with_start_time(SystemTime::limit() - Duration::from_secs(15))
            .with_timeout(Some(timeout)),
    )
}

fn assert_runtime(expect_tokio: bool) {
    assert_eq!(tokio::runtime::Handle::try_current().is_ok(), expect_tokio);
}

async fn round_trip<E>(context: E, bind: SocketAddr, expect_tokio: bool)
where
    E: Metrics + MonotonicClock + Network + Resolver + Spawner,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let simulated = bind.port() != 0;
    let listener = context.bind(bind).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/",
            get(move || async move {
                assert_runtime(expect_tokio);
                "commonware"
            }),
        )
        .route(
            "/close",
            get(move || async move {
                assert_runtime(expect_tokio);
                Bytes::from(vec![b'x'; CLOSE_BODY_SIZE])
            }),
        )
        .route("/upload", post(|_: Bytes| async { StatusCode::NO_CONTENT }))
        .layer(DefaultBodyLimit::max(32));
    let config = server::Config {
        header_read_timeout: Duration::from_secs(3),
        linger_timeout: Duration::from_secs(2),
        ..server::Config::default()
    };
    let server = context.child("server").spawn(move |context| async move {
        server::serve(context, listener, config, TowerToHyperService::new(app))
            .await
            .unwrap();
    });

    let owner = context.child("client");
    let client = context
        .child("build")
        .spawn(move |_| async move {
            let config = client::Config {
                pool_idle_timeout: if simulated {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(60)
                },
                ..client::Config::default()
            };
            let client = Client::new(owner, config).unwrap();
            request(&client, addr, expect_tokio).await;
            client
        })
        .await
        .unwrap();
    if simulated {
        context.sleep(Duration::from_millis(20)).await;
    }
    request(&client, addr, expect_tokio).await;

    if simulated {
        assert!(
            context
                .encode()
                .contains("server_accepted_connections_total 1"),
            "expected both requests to reuse the first connection"
        );
        context.sleep(Duration::from_secs(2)).await;
        request(&client, addr, expect_tokio).await;
        assert!(
            context
                .encode()
                .contains("server_accepted_connections_total 2"),
            "expected a new connection after the idle pool deadline"
        );

        let (mut sink, mut stream) = context.dial(addr).await.unwrap();
        let started = context.monotonic_now();
        sink.send(Bytes::from_static(
            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ))
        .await
        .unwrap();
        let max = NonZeroUsize::new(4096).unwrap();
        let mut received = Vec::new();
        while let Some(data) = stream.recv_some(max).await.unwrap() {
            received.extend_from_slice(data.coalesce().as_ref());
        }
        assert!(received.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(context.monotonic_now().duration_since(started) >= config.header_read_timeout);
        sink.shutdown().await.unwrap();
    } else {
        assert_orderly_close(&context, addr).await;
        let mut connector = client::Connector::plain(context.child("connector"));
        let mut connect = connector.call(format!("http://{addr}/").parse().unwrap());
        let mut connection = poll_fn(|cx| {
            assert_runtime(expect_tokio);
            connect.as_mut().poll(cx)
        })
        .await
        .unwrap();
        poll_fn(|cx| Pin::new(&mut connection).poll_shutdown(cx))
            .await
            .unwrap();
    }

    assert_orderly_413(&context, addr).await;
    context
        .child("stop")
        .stop(0, Some(TEST_TIMEOUT))
        .await
        .unwrap();
    server.await.unwrap();
}

async fn assert_orderly_close<E>(context: &E, addr: SocketAddr)
where
    E: Network,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let (mut sink, mut stream) = context.dial(addr).await.unwrap();
    sink.send(Bytes::from_static(
        b"GET /close HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ))
    .await
    .unwrap();
    sink.shutdown().await.unwrap();
    let max = NonZeroUsize::new(64 * 1024).unwrap();
    let mut response = Vec::new();
    while let Some(data) = stream.recv_some(max).await.unwrap() {
        response.extend_from_slice(data.coalesce().as_ref());
    }
    let body_start = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let body = &response[body_start..];
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert_eq!(body.len(), CLOSE_BODY_SIZE);
    assert!(body.iter().all(|byte| *byte == b'x'));
}

async fn assert_orderly_413<E>(context: &E, addr: SocketAddr)
where
    E: Network,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let (mut sink, mut stream) = context.dial(addr).await.unwrap();
    let mut upload = b"POST /upload HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 4096\r\n\r\n".to_vec();
    upload.extend_from_slice(&[0; 256]);
    sink.send(Bytes::from(upload)).await.unwrap();
    let max = NonZeroUsize::new(4096).unwrap();
    let mut response = stream
        .recv_some(max)
        .await
        .unwrap()
        .unwrap()
        .coalesce()
        .as_ref()
        .to_vec();

    // The server must still accept and discard bytes while closing its write half.
    sink.send(Bytes::from_static(b"additional request bytes"))
        .await
        .unwrap();
    sink.shutdown().await.unwrap();
    while let Some(data) = stream.recv_some(max).await.unwrap() {
        response.extend_from_slice(data.coalesce().as_ref());
    }
    assert!(response.starts_with(b"HTTP/1.1 413 Payload Too Large\r\n"));
    assert!(response.ends_with(b"length limit exceeded"));
}

async fn request<E>(client: &Client<E, Full<Bytes>>, addr: SocketAddr, expect_tokio: bool)
where
    E: MonotonicClock + Network + Resolver + Spawner,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let request = Request::get(format!("http://{addr}/"))
        .body(Full::default())
        .unwrap();
    let mut response = std::pin::pin!(client.request(request));
    let response = poll_fn(|cx| {
        assert_runtime(expect_tokio);
        response.as_mut().poll(cx)
    })
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        collect_bounded(response.into_body(), 32).await.unwrap(),
        "commonware"
    );
}

#[test]
fn a_long_lived_client_owner_reuses_connections_after_its_builder_exits() {
    deterministic::Runner::timed(TEST_TIMEOUT)
        .start(|context| round_trip(context, "127.0.0.1:18080".parse().unwrap(), false));
}

fn native_round_trip<R>(runner: R, expect_tokio: bool)
where
    R: Runner,
    R::Context: Metrics + MonotonicClock + Network + Resolver + Spawner,
    SinkOf<R::Context>: Shutdown,
    StreamOf<R::Context>: RecvSome,
{
    runner.start(move |context| async move {
        let scenario = round_trip(
            context.child("scenario"),
            "127.0.0.1:0".parse().unwrap(),
            expect_tokio,
        );
        context.timeout(TEST_TIMEOUT, scenario).await.unwrap();
    });
}

#[test]
fn tokio_http1_over_loopback() {
    use commonware_runtime::tokio::{Config, Runner};

    native_round_trip(
        Runner::new(Config::new().with_worker_threads(2).with_zero_linger(true)),
        true,
    );
}

#[cfg(target_os = "linux")]
#[test]
fn iouring_http1_over_loopback_without_tokio() {
    use commonware_runtime::iouring::{Config, Runner};

    native_round_trip(
        Runner::new(Config::new().with_worker_threads(2).with_zero_linger(true)),
        false,
    );
}

#[test]
fn header_timeout_frees_connection_slot_and_request_timeout_bounds_body() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server::Config {
            max_connections: 1,
            header_read_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(1),
            ..server::Config::default()
        };
        let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
            request.into_body().collect().await.unwrap();
            Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from_static(b"ok"))))
        });
        context.child("server").spawn(move |context| async move {
            server::serve(context, listener, config, service)
                .await
                .unwrap();
        });

        let (mut slow, mut response) = context.dial(addr).await.unwrap();
        slow.send(Bytes::from_static(b"GET / HTTP/1.1\r\nHost:"))
            .await
            .unwrap();
        let (mut body, mut queued_response) = context.dial(addr).await.unwrap();
        body.send(Bytes::from_static(
            b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nx",
        ))
        .await
        .unwrap();

        context.sleep(Duration::from_millis(100)).await;
        assert!(
            context
                .encode()
                .contains("server_accepted_connections_total 1")
        );
        let max = NonZeroUsize::new(4096).unwrap();
        let now = context.monotonic_now();
        while response.recv_some(max).await.unwrap().is_some() {}
        assert!(context.monotonic_now().duration_since(now) >= Duration::from_millis(900));
        let request_started = context.monotonic_now();
        slow.shutdown().await.unwrap();
        let mut received = Vec::new();
        while let Some(bufs) = queued_response.recv_some(max).await.unwrap() {
            received.extend_from_slice(bufs.coalesce().as_ref());
        }
        assert!(context.monotonic_now().duration_since(request_started) >= config.request_timeout);
        assert!(received.starts_with(b"HTTP/1.1 408 Request Timeout\r\n"));
        assert!(
            received
                .windows(17)
                .any(|bytes| bytes == b"connection: close")
        );
    });
}

fn http2_prior_knowledge<R>(runner: R, bind: SocketAddr)
where
    R: Runner,
    R::Context: MonotonicClock + Network + Resolver + Spawner,
    SinkOf<R::Context>: Shutdown,
    StreamOf<R::Context>: RecvSome,
{
    runner.start(move |context| async move {
        let mut listener = context.bind(bind).await.unwrap();
        let addr = listener.local_addr().unwrap();
        context
            .child("http2_peer")
            .spawn(move |context| async move {
                let (_, sink, stream) = listener.accept().await.unwrap();
                let io = crate::rt::Io::new(sink, stream);
                let service = service_fn(|request: Request<hyper::body::Incoming>| async move {
                    assert_runtime(false);
                    assert_eq!(request.version(), http::Version::HTTP_2);
                    let body = Full::new(Bytes::from_static(b"commonware"));
                    Ok::<_, Infallible>(http::Response::new(body))
                });
                let mut builder = hyper::server::conn::http2::Builder::new(
                    crate::rt::Executor::new(context.child("executor")),
                );
                builder
                    .timer(crate::rt::Timer::new(context))
                    .keep_alive_interval(Duration::from_millis(20));
                builder.serve_connection(io, service).await.unwrap();
            });

        let config = client::Config {
            http2_only: true,
            ..client::Config::default()
        };
        context
            .child("timeout")
            .timeout(TEST_TIMEOUT, async move {
                let owner = context.child("client");
                let client = context
                    .child("build")
                    .spawn(move |_| async move {
                        let client = Client::new(owner, config).unwrap();
                        request(&client, addr, false).await;
                        client
                    })
                    .await
                    .unwrap();
                context.sleep(Duration::from_millis(60)).await;
                request(&client, addr, false).await;
            })
            .await
            .unwrap();
    });
}

#[test]
fn deterministic_http2_prior_knowledge() {
    http2_prior_knowledge(
        deterministic::Runner::timed(TEST_TIMEOUT),
        "127.0.0.1:18080".parse().unwrap(),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn iouring_http2_prior_knowledge_without_tokio() {
    use commonware_runtime::iouring::{Config, Runner};

    http2_prior_knowledge(
        Runner::new(Config::new().with_worker_threads(2).with_zero_linger(true)),
        "127.0.0.1:0".parse().unwrap(),
    );
}

#[test]
fn graceful_shutdown_finishes_an_active_service_call() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let clock = Arc::new(context.child("handler"));
        let (start, started) = oneshot::channel();
        let response_started = Arc::new(Mutex::new(Some(start)));
        let service = service_fn(move |_: Request<hyper::body::Incoming>| {
            let start = response_started.lock().take().unwrap();
            let sleep = clock.sleep(Duration::from_millis(50));
            async move {
                start.send(()).unwrap();
                sleep.await;
                let body = Full::new(Bytes::from_static(b"commonware"));
                Ok::<_, Infallible>(http::Response::new(body))
            }
        });
        let server = context.child("server").spawn(move |context| async move {
            server::serve(context, listener, server::Config::default(), service)
                .await
                .unwrap();
        });

        let client = Client::new(context.child("client"), client::Config::default()).unwrap();
        let pending = context.child("request").spawn(move |_| async move {
            request(&client, addr, false).await;
        });
        started.await.unwrap();
        assert!(
            context
                .child("stop")
                .stop(0, Some(TEST_TIMEOUT))
                .await
                .is_ok()
        );
        pending.await.unwrap();
        server.await.unwrap();
    });
}

enum AcceptStep {
    Accept,
    Hold(oneshot::Sender<()>, oneshot::Receiver<()>),
    Fail(RuntimeError, oneshot::Sender<()>),
}

struct ScriptedListener<L> {
    listener: L,
    steps: VecDeque<AcceptStep>,
}

impl<L: Listener> Listener for ScriptedListener<L> {
    type Sink = L::Sink;
    type Stream = L::Stream;

    async fn accept(&mut self) -> Result<(SocketAddr, Self::Sink, Self::Stream), RuntimeError> {
        match self.steps.pop_front() {
            Some(AcceptStep::Fail(error, attempted)) => {
                attempted.send(()).unwrap();
                Err(error)
            }
            Some(AcceptStep::Hold(accepted, resume)) => {
                let socket = self.listener.accept().await?;
                accepted.send(()).unwrap();
                resume.await.unwrap();
                Ok(socket)
            }
            Some(AcceptStep::Accept) | None => self.listener.accept().await,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

async fn read_to_eof(mut stream: impl RecvSome) -> Vec<u8> {
    let max = NonZeroUsize::new(4096).unwrap();
    let mut received = Vec::new();
    while let Some(data) = stream.recv_some(max).await.unwrap() {
        received.extend_from_slice(data.coalesce().as_ref());
    }
    received
}

#[test]
fn transient_accept_errors_preserve_active_and_later_requests() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (start, started) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let gate = Arc::new(Mutex::new(Some((start, wait))));
        let service = service_fn(move |request: Request<_>| {
            let gate = (request.uri().path() == "/hold").then(|| gate.lock().take().unwrap());
            async move {
                if let Some((start, wait)) = gate {
                    start.send(()).unwrap();
                    wait.await.unwrap();
                }
                Ok::<_, Infallible>(Response::new(Full::default()))
            }
        });
        let (failed_first, first_failure) = oneshot::channel();
        let (failed_second, second_failure) = oneshot::channel();
        let listener = ScriptedListener {
            listener,
            steps: [
                AcceptStep::Accept,
                AcceptStep::Fail(RuntimeError::ConnectionFailed, failed_first),
                AcceptStep::Fail(
                    io::Error::from(io::ErrorKind::OutOfMemory).into(),
                    failed_second,
                ),
            ]
            .into(),
        };
        let server = context.child("server").spawn(move |context| {
            server::serve(context, listener, server::Config::default(), service)
        });
        let (mut first, response) = context.dial(addr).await.unwrap();
        first
            .send(Bytes::from_static(
                b"GET /hold HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
            ))
            .await
            .unwrap();
        first.shutdown().await.unwrap();
        started.await.unwrap();
        first_failure.await.unwrap();
        let before_retry = context.monotonic_now();
        second_failure.await.unwrap();
        assert!(context.monotonic_now() > before_retry);
        resume.send(()).unwrap();
        assert!(
            read_to_eof(response)
                .await
                .starts_with(b"HTTP/1.1 200 OK\r\n")
        );

        let (mut next, response) = context.dial(addr).await.unwrap();
        next.send(Bytes::from_static(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        ))
        .await
        .unwrap();
        next.shutdown().await.unwrap();
        assert!(
            read_to_eof(response)
                .await
                .starts_with(b"HTTP/1.1 200 OK\r\n")
        );
        context.stop(0, Some(TEST_TIMEOUT)).await.unwrap();
        server.await.unwrap().unwrap();
    });
}

#[test]
fn stopping_interrupts_accept_backoff() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let (failed, failure) = oneshot::channel();
        let listener = ScriptedListener {
            listener,
            steps: [AcceptStep::Fail(RuntimeError::Closed, failed)].into(),
        };
        let server = context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                server::Config::default(),
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });
        failure.await.unwrap();
        context
            .stop(0, Some(Duration::from_millis(10)))
            .await
            .unwrap();
        server.await.unwrap().unwrap();
    });
}

#[test]
fn terminal_accept_error_is_returned_without_retrying() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let (failed, failure) = oneshot::channel();
        let listener = ScriptedListener {
            listener,
            steps: [AcceptStep::Fail(
                io::Error::from(io::ErrorKind::Unsupported).into(),
                failed,
            )]
            .into(),
        };
        let server = context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                server::Config::default(),
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });
        failure.await.unwrap();
        let result = context
            .timeout(Duration::from_millis(50), server)
            .await
            .expect("terminal accept error was retried")
            .unwrap();
        assert!(matches!(
            result,
            Err(server::Error::Accept(RuntimeError::Io(error)))
                if error.kind() == io::ErrorKind::Unsupported
        ));
    });
}

#[cfg(unix)]
#[test]
fn unrepresentable_accept_backoff_returns_the_listener_error() {
    near_clock_limit(Duration::from_millis(14_990)).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, accepting) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let (failed, failure) = oneshot::channel();
        let listener = ScriptedListener {
            listener,
            steps: [
                AcceptStep::Hold(accepted, wait),
                AcceptStep::Fail(RuntimeError::ConnectionFailed, failed),
            ]
            .into(),
        };
        let config = server::Config {
            header_read_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(10),
            ..server::Config::default()
        };
        let server = context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                config,
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });
        let _peer = context.dial(addr).await.unwrap();
        accepting.await.unwrap();
        context.sleep(Duration::from_millis(14_950)).await;
        resume.send(()).unwrap();
        failure.await.unwrap();
        assert!(matches!(
            server.await.unwrap(),
            Err(server::Error::Accept(RuntimeError::ConnectionFailed))
        ));
    });
}

#[test]
fn reaping_a_connection_preserves_an_in_flight_accept() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, accepting) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        let listener = ScriptedListener {
            listener,
            steps: [AcceptStep::Accept, AcceptStep::Hold(accepted, wait)].into(),
        };
        context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                server::Config::default(),
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });

        let (mut first, first_response) = context.dial(addr).await.unwrap();
        let (mut second, second_response) = context.dial(addr).await.unwrap();
        accepting.await.unwrap();
        let request = Bytes::from_static(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        first.send(request.clone()).await.unwrap();
        first.shutdown().await.unwrap();
        assert!(
            read_to_eof(first_response)
                .await
                .starts_with(b"HTTP/1.1 200 OK\r\n")
        );
        context.sleep(Duration::from_millis(5)).await;

        resume.send(()).unwrap();
        second.send(request).await.unwrap();
        second.shutdown().await.unwrap();
        assert!(
            read_to_eof(second_response)
                .await
                .starts_with(b"HTTP/1.1 200 OK\r\n")
        );
    });
}

struct Tracked<T>(T, Arc<AtomicBool>);

impl<T> Drop for Tracked<T> {
    fn drop(&mut self) {
        self.1.store(true, Ordering::Relaxed);
    }
}

impl AsRef<[u8]> for Tracked<Vec<u8>> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[test]
fn forced_shutdown_joins_handlers_with_and_without_grace() {
    for (runner, shutdown_timeout, wait) in [
        (
            deterministic::Runner::timed(TEST_TIMEOUT),
            Duration::ZERO,
            Duration::ZERO,
        ),
        (
            deterministic::Runner::timed(TEST_TIMEOUT),
            Duration::from_millis(50),
            Duration::ZERO,
        ),
        #[cfg(unix)]
        (
            near_clock_limit(TEST_TIMEOUT),
            Duration::from_secs(10),
            Duration::from_secs(8),
        ),
    ] {
        runner.start(move |context| async move {
            let listener = context
                .bind("127.0.0.1:18080".parse().unwrap())
                .await
                .unwrap();
            let addr = listener.local_addr().unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let handler_dropped = Arc::clone(&dropped);
            let (start, started) = oneshot::channel();
            let start = Arc::new(Mutex::new(Some(start)));
            let service = service_fn(move |_| {
                let start = start.lock().take().unwrap();
                let track = Tracked((), Arc::clone(&handler_dropped));
                async move {
                    let _track = track;
                    start.send(()).unwrap();
                    pending::<Result<Response<Full<Bytes>>, Infallible>>().await
                }
            });
            let config = server::Config {
                header_read_timeout: Duration::from_secs(1),
                request_timeout: Duration::from_secs(1),
                shutdown_timeout,
                ..server::Config::default()
            };
            let server = context.child("server").spawn(move |context| async move {
                server::serve(context, listener, config, service)
                    .await
                    .unwrap();
                assert!(
                    dropped.load(Ordering::Relaxed),
                    "serve returned before its handler was destroyed"
                );
            });
            context.sleep(wait).await;
            let (mut sink, _stream) = context.dial(addr).await.unwrap();
            sink.send(Bytes::from_static(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
                .await
                .unwrap();
            started.await.unwrap();
            context.stop(0, None).await.unwrap();
            server.await.unwrap();
        });
    }
}

#[test]
fn large_response_frame_remains_owned_while_the_peer_is_backpressured() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let service_dropped = Arc::clone(&dropped);
        let service = service_fn(move |_| {
            let frame = Bytes::from_owner(Tracked(
                vec![b'x'; CLOSE_BODY_SIZE],
                Arc::clone(&service_dropped),
            ));
            async move { Ok::<_, Infallible>(Response::new(Full::new(frame))) }
        });
        context.child("server").spawn(move |context| {
            server::serve(context, listener, server::Config::default(), service)
        });
        let (mut sink, mut stream) = context.dial(addr).await.unwrap();
        sink.send(Bytes::from_static(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        ))
        .await
        .unwrap();
        sink.shutdown().await.unwrap();
        assert!(stream.recv_some(NonZeroUsize::MIN).await.unwrap().is_some());
        assert!(
            !dropped.load(Ordering::Relaxed),
            "Hyper copied the whole frame before the peer drained it"
        );
        let response = read_to_eof(stream).await;
        assert!(response.ends_with(&[b'x'; 64]));
        assert!(dropped.load(Ordering::Relaxed));
    });
}

#[test]
fn unsafe_server_limits_are_rejected_before_accept() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let base = server::Config::default();
        for (index, config) in [
            server::Config {
                max_headers: 25_000,
                ..base
            },
            server::Config {
                header_read_timeout: Duration::MAX,
                ..base
            },
            server::Config {
                request_timeout: Duration::MAX,
                ..base
            },
            server::Config {
                linger_timeout: Duration::MAX,
                ..base
            },
            server::Config {
                shutdown_timeout: Duration::MAX,
                ..base
            },
        ]
        .into_iter()
        .enumerate()
        {
            let addr = SocketAddr::from(([127, 0, 0, 1], 18080 + index as u16));
            let listener = context.bind(addr).await.unwrap();
            let (accepted, attempted) = oneshot::channel();
            let listener = ScriptedListener {
                listener,
                steps: [AcceptStep::Fail(RuntimeError::ReadFailed, accepted)].into(),
            };
            assert!(matches!(
                server::serve(
                    context.child("server"),
                    listener,
                    config,
                    service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) })
                )
                .await,
                Err(server::Error::InvalidConfig)
            ));
            assert!(attempted.await.is_err(), "invalid limits reached accept");
        }
    });
}

#[cfg(unix)]
#[test]
fn delayed_first_request_expires_when_its_deadline_is_unrepresentable() {
    near_clock_limit(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server::Config {
            header_read_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(10),
            ..server::Config::default()
        };
        context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                config,
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });
        context.sleep(Duration::from_secs(8)).await;
        let (mut sink, stream) = context.dial(addr).await.unwrap();
        sink.send(Bytes::from_static(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
            .await
            .unwrap();
        let response = read_to_eof(stream).await;
        assert!(response.starts_with(b"HTTP/1.1 408 Request Timeout\r\n"));
    });
}

#[cfg(unix)]
#[test]
fn unrepresentable_header_deadline_closes_an_idle_connection() {
    near_clock_limit(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server::Config {
            header_read_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(1),
            ..server::Config::default()
        };
        context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                config,
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });
        context.sleep(Duration::from_secs(8)).await;
        let (_sink, stream) = context.dial(addr).await.unwrap();
        assert!(read_to_eof(stream).await.is_empty());
    });
}

#[cfg(unix)]
#[test]
fn unrepresentable_linger_deadline_releases_the_connection_slot() {
    near_clock_limit(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server::Config {
            max_connections: 1,
            header_read_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(1),
            linger_timeout: Duration::from_secs(10),
            ..server::Config::default()
        };
        context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                config,
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });
        context.sleep(Duration::from_secs(8)).await;
        let request = Bytes::from_static(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
        let (mut first, stream) = context.dial(addr).await.unwrap();
        first.send(request.clone()).await.unwrap();
        assert!(
            read_to_eof(stream)
                .await
                .starts_with(b"HTTP/1.1 200 OK\r\n")
        );

        // Keeping the first write half open prevents its linger drain from reaching EOF.
        let (mut second, stream) = context.dial(addr).await.unwrap();
        second.send(request).await.unwrap();
        assert!(
            read_to_eof(stream)
                .await
                .starts_with(b"HTTP/1.1 200 OK\r\n")
        );
        drop(first);
    });
}

#[test]
fn excess_headers_are_rejected_at_the_supported_limit() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server::Config {
            max_headers: 1024,
            ..server::Config::default()
        };
        context.child("server").spawn(move |context| {
            server::serve(
                context,
                listener,
                config,
                service_fn(|_| async { Ok::<_, Infallible>(Response::new(Full::default())) }),
            )
        });

        for (count, status) in [
            (1024, "431 Request Header Fields Too Large"),
            (1022, "200 OK"),
        ] {
            let (mut sink, stream) = context.dial(addr).await.unwrap();
            let mut request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n".to_vec();
            request.extend_from_slice(&b"x: a\r\n".repeat(count));
            request.extend_from_slice(b"\r\n");
            sink.send(Bytes::from(request)).await.unwrap();
            sink.shutdown().await.unwrap();
            let response = read_to_eof(stream).await;
            assert!(response.starts_with(format!("HTTP/1.1 {status}\r\n").as_bytes()));
        }
    });
}

#[test]
fn response_dates_use_the_runtime_clock_and_preserve_explicit_dates() {
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let config = deterministic::Config::new()
        .with_start_time(now)
        .with_timeout(Some(TEST_TIMEOUT));
    deterministic::Runner::new(config).start(|context| async move {
        let listener = context
            .bind("127.0.0.1:18080".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let service = service_fn(move |request: Request<_>| async move {
            let mut response = Response::new(Full::default());
            match request.uri().path() {
                "/custom" => {
                    response.headers_mut().insert(
                        header::DATE,
                        header::HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
                    );
                }
                "/timeout" => pending::<()>().await,
                _ => {}
            }
            Ok::<_, Infallible>(response)
        });
        let config = server::Config {
            request_timeout: Duration::from_millis(50),
            ..server::Config::default()
        };
        context
            .child("server")
            .spawn(move |context| server::serve(context, listener, config, service));

        for (path, status, date) in [
            ("/", "200 OK", "Tue, 14 Nov 2023 22:13:20 GMT"),
            ("/custom", "200 OK", "Thu, 01 Jan 1970 00:00:00 GMT"),
            (
                "/timeout",
                "408 Request Timeout",
                "Tue, 14 Nov 2023 22:13:20 GMT",
            ),
        ] {
            let (mut sink, stream) = context.dial(addr).await.unwrap();
            sink.send(Bytes::from(format!(
                "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"
            )))
            .await
            .unwrap();
            sink.shutdown().await.unwrap();
            let response = String::from_utf8(read_to_eof(stream).await).unwrap();
            assert!(response.starts_with(&format!("HTTP/1.1 {status}\r\n")));
            assert!(
                response.contains(&format!("\r\ndate: {date}\r\n")),
                "{response:?}"
            );
        }
    });
}

#[test]
fn standalone_connector_dials_https_with_address_fallback_without_tls() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        context.resolver_register(
            "store.example",
            Some(vec!["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()]),
        );
        let mut listener = context
            .bind("127.0.0.1:443".parse().unwrap())
            .await
            .unwrap();
        let mut connector = client::Connector::plain(context.child("connector"));
        let _io = connector
            .call("https://store.example/".parse().unwrap())
            .await
            .unwrap();
        listener.accept().await.unwrap();
    });
}

#[test]
fn a_zero_idle_timeout_requires_disabled_pooling() {
    deterministic::Runner::timed(TEST_TIMEOUT).start(|context| async move {
        let mut config = client::Config {
            pool_idle_timeout: Duration::ZERO,
            ..client::Config::default()
        };
        assert!(matches!(
            Client::<_, Full<Bytes>>::new(context.child("client"), config.clone()),
            Err(client::Error::InvalidConfig)
        ));
        config.max_idle_per_host = 0;
        Client::<_, Full<Bytes>>::new(context, config).unwrap();
    });
}
