//! Collect and report telemetry using a Commonware runtime.

use crate::{
    client::{self, Client},
    server,
};
use async_trait::async_trait;
use bytes::Bytes;
use commonware_macros::select;
pub use commonware_runtime::tokio::{telemetry::Logs, tracing::Config as TracesConfig};
use commonware_runtime::{
    Listener, Metrics, MonotonicClock, Network, RecvSome, Resolver, Shutdown, SinkOf, Spawner,
    StreamOf, signal::Signal,
};
use commonware_utils::channel::{mpsc, oneshot};
use futures_timer::Delay;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::service::service_fn;
use opentelemetry::{global, trace::TracerProvider as _};
use opentelemetry_http::{HttpClient, HttpError};
use opentelemetry_otlp::{SpanExporter, WithExportConfig, WithHttpConfig};
use opentelemetry_sdk::{
    Resource,
    trace::{BatchSpanProcessor, Sampler, SdkTracerProvider},
};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use tracing_subscriber::{EnvFilter, Layer, Registry, filter::filter_fn, layer::SubscriberExt};

const EXPORT_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: Duration = EXPORT_TIMEOUT;
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
// The registry encodes the OpenMetrics text format, terminated by `# EOF`.
const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// An error initializing telemetry.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The metrics listener could not bind.
    #[error("could not bind metrics listener: {0}")]
    MetricsBind(#[source] commonware_runtime::Error),
    /// The OTLP HTTP client could not be created.
    #[error("could not create OTLP HTTP client: {0}")]
    TraceClient(#[source] client::Error),
    /// The OTLP exporter rejected its configuration.
    #[error("could not configure OTLP exporter: {0}")]
    TraceExporter(#[source] opentelemetry_otlp::ExporterBuildError),
    /// A global tracing subscriber is already installed.
    #[error("could not install global tracing subscriber: {0}")]
    Subscriber(#[from] tracing::subscriber::SetGlobalDefaultError),
}

/// Install the global tracing subscriber and start the configured telemetry services.
///
/// Metrics are served at `/metrics` in the OpenMetrics text format. A fatal
/// error in the metrics server panics.
/// Without traces, the subscriber enables only log events up to [`Logs::level`].
///
/// Traces are exported over plain HTTP. Use a context that outlives the services.
/// Each export fails if it has not completed within 15 seconds of entering the
/// exporter's queue, measured on the host's monotonic clock, even if the runtime
/// never polls the trace worker. The worker then abandons the request.
/// During graceful runtime shutdown, the trace worker stays available while the
/// trace provider attempts to flush its queued spans. The OpenTelemetry batch
/// processor uses a background thread. Deterministic runners can use the
/// runtime's `external` feature to wait on that thread.
pub async fn init<E>(
    context: E,
    logs: Logs,
    metrics: Option<SocketAddr>,
    traces: Option<TracesConfig>,
) -> Result<(), Error>
where
    E: Metrics + MonotonicClock + Network + Resolver + Spawner,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    let listener = match metrics {
        Some(address) => Some(context.bind(address).await.map_err(Error::MetricsBind)?),
        None => None,
    };

    let log_layer = tracing_subscriber::fmt::layer()
        .with_line_number(true)
        .with_thread_ids(true)
        .with_file(true);
    let log_layer = if logs.json {
        log_layer.json().boxed()
    } else {
        log_layer.compact().boxed()
    };
    let log_layer = if traces.is_some() {
        log_layer
            .with_filter(EnvFilter::new(logs.level.to_string()))
            .boxed()
    } else {
        log_layer
            .with_filter(filter_fn(move |metadata| {
                metadata.is_event() && *metadata.level() <= logs.level
            }))
            .boxed()
    };

    let registry = Registry::default().with(log_layer);
    if let Some(config) = traces {
        let context = context.child("traces");
        let client = Client::new(context.child("client"), client::Config::default())
            .map_err(Error::TraceClient)?;
        let (sender, requests) = mpsc::channel(1);
        let exporter = SpanExporter::builder()
            .with_http()
            .with_endpoint(config.endpoint)
            .with_timeout(EXPORT_TIMEOUT)
            .with_http_client(Bridge::new(sender))
            .build()
            .map_err(Error::TraceExporter)?;
        let provider = SdkTracerProvider::builder()
            .with_span_processor(BatchSpanProcessor::builder(exporter).build())
            .with_resource(
                Resource::builder_empty()
                    .with_service_name(config.name.clone())
                    .build(),
            )
            .with_sampler(Sampler::TraceIdRatioBased(config.rate.as_f64()))
            .build();
        let tracer = provider.tracer(config.name);
        let trace_layer = tracing_opentelemetry::layer()
            .with_tracer(tracer)
            .with_filter(EnvFilter::new(logs.level.to_string()));
        let shutdown = ProviderShutdown(Some(provider.clone()));
        tracing::subscriber::set_global_default(registry.with(trace_layer))?;
        global::set_tracer_provider(provider);

        let stopped = context.stopped();
        context.spawn(move |_| run_traces(stopped, shutdown, client, requests));
    } else {
        tracing::subscriber::set_global_default(registry)?;
    }

    if let Some(listener) = listener {
        context.child("metrics").spawn(move |context| async move {
            serve_metrics(context, listener)
                .await
                .expect("Could not serve metrics");
        });
    }
    Ok(())
}

async fn serve_metrics<E, L>(context: E, listener: L) -> Result<(), server::Error>
where
    E: Metrics + MonotonicClock + Spawner,
    L: Listener,
    L::Sink: Shutdown,
    L::Stream: RecvSome,
{
    let metrics = Arc::new(context.child("encoder"));
    let service = service_fn(move |request: Request<_>| {
        let response = metrics_response(&*metrics, request.method(), request.uri().path());
        std::future::ready(Ok::<_, Infallible>(response))
    });
    server::serve(context, listener, server::Config::default(), service).await
}

// Service exports until the bridge closes, and keep doing so while the provider
// flushes after a stop signal.
async fn run_traces<E>(
    mut stopped: Signal,
    mut shutdown: ProviderShutdown,
    client: Client<E, Full<Bytes>>,
    requests: mpsc::Receiver<ExportRequest>,
) where
    E: MonotonicClock + Network + Resolver + Spawner,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    // Keep the stop guard until flushing completes and the bridge closes.
    let flush = async {
        let _ = (&mut stopped).await;
        if let Some(done) = shutdown.start() {
            let _ = done.await;
        }
    };
    select! {
        _ = flush => {},
        _ = export(client, requests) => {},
    }
}

fn metrics_response(context: &impl Metrics, method: &Method, path: &str) -> Response<Full<Bytes>> {
    if path != "/metrics" {
        let mut response = Response::new(Full::default());
        *response.status_mut() = StatusCode::NOT_FOUND;
        return response;
    }
    if *method != Method::GET && *method != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "GET,HEAD")
            .body(Full::default())
            .unwrap();
    }

    let metrics = context.encode();
    Response::builder()
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .header(header::CONTENT_LENGTH, metrics.len())
        .body(if *method == Method::HEAD {
            Full::default()
        } else {
            Full::new(Bytes::from(metrics))
        })
        .unwrap()
}

type ExportResult = Result<Response<Bytes>, HttpError>;

struct ExportRequest {
    request: Request<Bytes>,
    reply: oneshot::Sender<ExportResult>,
    // The caller's deadline on the host's monotonic clock.
    deadline: Instant,
}

// The SDK calls the bridge from its own threads, outside the runtime, so the
// caller enforces each export's deadline with a timer that needs no runtime
// worker: a runtime sleep may only register on a worker, and the runtime may
// never poll the export worker. The deadline starts at admission to the queue
// and uses the host's monotonic clock, the clock the SDK uses for its own waits.
// The caller reports a timeout for any reply it observes at or after the
// deadline, even if the timer has not yet fired. Returning drops the response
// receiver, so the worker abandons the request.
#[derive(Debug)]
struct Bridge {
    sender: mpsc::Sender<ExportRequest>,
    timeout: Duration,
}

impl Bridge {
    const fn new(sender: mpsc::Sender<ExportRequest>) -> Self {
        Self {
            sender,
            timeout: EXPORT_TIMEOUT,
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum BridgeError {
    #[error("OTLP request queue is full")]
    Busy,
    #[error("OTLP request worker is closed")]
    Closed,
    #[error("OTLP request timed out")]
    Timeout,
}

#[async_trait]
impl HttpClient for Bridge {
    async fn send_bytes(&self, request: Request<Bytes>) -> ExportResult {
        let deadline = Instant::now() + self.timeout;
        let (reply, response) = oneshot::channel();
        self.sender
            .try_send(ExportRequest {
                request,
                reply,
                deadline,
            })
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => BridgeError::Busy,
                mpsc::error::TrySendError::Closed(_) => BridgeError::Closed,
            })?;

        let expired = Delay::new(deadline.saturating_duration_since(Instant::now()));
        select! {
            _ = expired => Err(BridgeError::Timeout.into()),
            result = response => {
                let result = result.map_err(|_| BridgeError::Closed)?;
                if Instant::now() >= deadline {
                    return Err(BridgeError::Timeout.into());
                }
                result
            },
        }
    }
}

async fn export<E>(client: Client<E, Full<Bytes>>, mut requests: mpsc::Receiver<ExportRequest>)
where
    E: MonotonicClock + Network + Resolver + Spawner,
    SinkOf<E>: Shutdown,
    StreamOf<E>: RecvSome,
{
    while let Some(ExportRequest {
        request,
        mut reply,
        deadline,
    }) = requests.recv().await
    {
        // Never start a request whose caller stopped waiting, or whose
        // deadline passed while it was queued. The deadline is on the host
        // clock, which the caller uses, and is only compared here.
        if reply.is_closed() {
            continue;
        }
        if Instant::now() >= deadline {
            let _ = reply.send(Err(BridgeError::Timeout.into()));
            continue;
        }

        let request = async {
            let response = client.request(request.map(Full::new)).await?;
            let (parts, body) = response.into_parts();
            let body = client::collect_bounded(body, MAX_RESPONSE_BYTES).await?;
            Ok(Response::from_parts(parts, body))
        };
        select! {
            _ = reply.closed() => {},
            result = request => {
                let _ = reply.send(result);
            },
        }
    }
}

// The SDK's processor blocks on exports, including during shutdown. Run its
// blocking shutdown on a separate thread so the runtime can drive those exports.
struct ProviderShutdown(Option<SdkTracerProvider>);

impl ProviderShutdown {
    fn start(&mut self) -> Option<oneshot::Receiver<()>> {
        let provider = self.0.take()?;
        let (done, waiting) = oneshot::channel();
        if let Err(err) = thread::Builder::new()
            .name("otlp-shutdown".to_owned())
            .spawn(move || {
                if let Err(err) = provider.shutdown_with_timeout(SHUTDOWN_TIMEOUT) {
                    tracing::warn!(%err, "OTLP provider shutdown failed");
                }
                let _ = done.send(());
            })
        {
            tracing::warn!(%err, "Could not start OTLP shutdown thread");
            return None;
        }
        Some(waiting)
    }
}

impl Drop for ProviderShutdown {
    fn drop(&mut self) {
        // Also shut down if supervision cancels the worker before a stop signal.
        let _ = self.start();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_runtime::{
        Runner as _, Supervisor as _, deterministic, telemetry::metrics::MetricsExt as _,
    };
    use futures::{poll, stream};
    use http_body_util::{BodyExt as _, StreamBody};
    use hyper::body::Frame;
    use opentelemetry::trace::{Span as _, Tracer as _};
    use opentelemetry_sdk::trace::SpanExporter as _;
    use std::{sync::mpsc as std_mpsc, task::Poll};

    const OPENMETRICS: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

    // Run a blocking caller on its own thread, like the SDK's processor, and fail
    // instead of hanging if it does not finish in time.
    fn finish_within<T: Send + 'static>(
        limit: Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (sender, receiver) = std_mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(f());
        });
        receiver
            .recv_timeout(limit)
            .expect("caller did not finish in time")
    }

    fn request(address: SocketAddr, path: &str) -> Request<Bytes> {
        Request::builder()
            .method(Method::POST)
            .uri(format!("http://{address}{path}"))
            .body(Bytes::new())
            .unwrap()
    }

    #[test]
    fn metrics_route() {
        deterministic::Runner::default().start(|context| async move {
            let encoded = context.encode();
            let length = encoded.len().to_string();
            let get = metrics_response(&context, &Method::GET, "/metrics");
            assert_eq!(get.status(), StatusCode::OK);
            assert_eq!(get.headers()[header::CONTENT_TYPE], OPENMETRICS);
            assert_eq!(get.headers()[header::CONTENT_LENGTH], length);
            assert_eq!(get.into_body().collect().await.unwrap().to_bytes(), encoded);

            let head = metrics_response(&context, &Method::HEAD, "/metrics");
            assert_eq!(head.status(), StatusCode::OK);
            assert_eq!(head.headers()[header::CONTENT_TYPE], OPENMETRICS);
            assert_eq!(head.headers()[header::CONTENT_LENGTH], length);
            assert!(
                head.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty()
            );

            let post = metrics_response(&context, &Method::POST, "/metrics");
            assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(post.headers()[header::ALLOW], "GET,HEAD");
            assert_eq!(
                metrics_response(&context, &Method::GET, "/missing").status(),
                StatusCode::NOT_FOUND,
            );
        });
    }

    #[test]
    fn metrics_are_served_as_openmetrics_on_the_wire() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let exports = context.counter("exports", "Exports sent");
            exports.inc_by(3);
            let listener = context
                .bind("127.0.0.1:18082".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            context.child("metrics").spawn(move |context| async move {
                serve_metrics(context, listener).await.unwrap();
            });

            let client =
                Client::<_, Full<Bytes>>::new(context.child("client"), client::Config::default())
                    .unwrap();
            let response = client
                .request(
                    Request::get(format!("http://{address}/metrics"))
                        .body(Full::default())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let content_type = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
            let media_type = content_type.split(';').next().unwrap().trim();
            assert_eq!(media_type, "application/openmetrics-text");
            assert_eq!(content_type, OPENMETRICS);
            let body = client::collect_bounded(response.into_body(), MAX_RESPONSE_BYTES)
                .await
                .unwrap();
            let body = std::str::from_utf8(&body).unwrap();

            // OpenMetrics text ends with a single EOF marker and names counter
            // samples with a _total suffix of the family declared by TYPE.
            assert!(body.ends_with("# EOF\n"));
            assert_eq!(body.matches("# EOF").count(), 1);
            let family = body
                .lines()
                .find_map(|line| {
                    let family = line.strip_prefix("# TYPE ")?.strip_suffix(" counter")?;
                    family.ends_with("exports").then_some(family)
                })
                .expect("missing counter family");
            let help = format!("# HELP {family} Exports sent");
            assert!(body.lines().any(|line| line.starts_with(&help)));
            assert!(body.contains(&format!("\n{family}_total 3\n")));
        });
    }

    #[test]
    fn bridge_rejects_full_and_closed_queue() {
        deterministic::Runner::default().start(|_| async {
            let (sender, requests) = mpsc::channel(1);
            let bridge = Bridge::new(sender);
            let mut pending = bridge.send_bytes(Request::new(Bytes::new()));
            assert!(poll!(&mut pending).is_pending());

            let busy = bridge
                .send_bytes(Request::new(Bytes::new()))
                .await
                .unwrap_err();
            assert!(matches!(busy.downcast_ref(), Some(BridgeError::Busy)));

            drop(requests);
            let closed = pending.await.unwrap_err();
            assert!(matches!(closed.downcast_ref(), Some(BridgeError::Closed)));
            let closed = bridge
                .send_bytes(Request::new(Bytes::new()))
                .await
                .unwrap_err();
            assert!(matches!(closed.downcast_ref(), Some(BridgeError::Closed)));
        });
    }

    #[test]
    fn caller_deadline_expires_while_the_worker_is_not_polled() {
        let timeout = Duration::from_millis(100);
        let (sender, mut requests) = mpsc::channel(1);
        let bridge = Bridge { sender, timeout };
        let (elapsed, result) = finish_within(Duration::from_secs(10), move || {
            let start = Instant::now();
            let result = futures::executor::block_on(bridge.send_bytes(Request::new(Bytes::new())));
            (start.elapsed(), result)
        });
        let err = result.unwrap_err();
        assert!(matches!(err.downcast_ref(), Some(BridgeError::Timeout)));
        assert!(elapsed >= timeout, "expired after {elapsed:?}");

        // The request stays queued, and its worker can see the caller is gone.
        let queued = requests.try_recv().unwrap();
        assert!(queued.reply.is_closed());
    }

    #[test]
    fn a_reply_observed_after_the_deadline_times_out() {
        // A zero budget makes every reply late, whether or not the timer
        // thread has fired by the time the caller observes the reply.
        let (sender, mut requests) = mpsc::channel(1);
        let bridge = Bridge {
            sender,
            timeout: Duration::ZERO,
        };
        let result = futures::executor::block_on(async {
            let mut pending = bridge.send_bytes(Request::new(Bytes::new()));
            let first = poll!(&mut pending);
            let job = requests.try_recv().unwrap();
            let _ = job.reply.send(Ok(Response::new(Bytes::new())));
            match first {
                Poll::Ready(result) => result,
                Poll::Pending => pending.await,
            }
        });
        let err = result.unwrap_err();
        assert!(matches!(err.downcast_ref(), Some(BridgeError::Timeout)));
    }

    fn job(
        address: SocketAddr,
        path: &str,
        deadline: Instant,
    ) -> (ExportRequest, oneshot::Receiver<ExportResult>) {
        let (reply, response) = oneshot::channel();
        let job = ExportRequest {
            request: request(address, path),
            reply,
            deadline,
        };
        (job, response)
    }

    #[test]
    fn worker_never_starts_expired_or_abandoned_requests() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let listener = context
                .bind("127.0.0.1:18084".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (received, mut paths) = mpsc::unbounded_channel();
            context.child("collector").spawn(move |context| async move {
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let _ = received.send(request.uri().path().to_owned());
                    let body = if request.uri().path() == "/stalled" {
                        StreamBody::new(stream::pending::<Result<Frame<Bytes>, Infallible>>())
                            .boxed()
                    } else {
                        Full::new(Bytes::new()).boxed()
                    };
                    std::future::ready(Ok::<_, Infallible>(Response::new(body)))
                });
                server::serve(context, listener, server::Config::default(), service)
                    .await
                    .unwrap();
            });
            let client = Client::new(context.child("client"), client::Config::default()).unwrap();
            let (sender, queue) = mpsc::channel(1);
            context
                .child("export")
                .spawn(move |_| export(client, queue));
            let later = Instant::now() + Duration::from_secs(3600);

            // Queue an expired request behind an export that is still in flight.
            let (stalled, active) = job(address, "/stalled", later);
            assert!(sender.send(stalled).await.is_ok());
            assert_eq!(paths.recv().await.unwrap(), "/stalled");
            let (expired, mut response) = job(address, "/expired", Instant::now());
            assert!(sender.send(expired).await.is_ok());
            assert!(poll!(&mut response).is_pending());

            // Dropping the first receiver cancels the active export. Its
            // successor fails on dequeue without reaching the collector.
            drop(active);
            let err = response.await.unwrap().unwrap_err();
            assert!(matches!(err.downcast_ref(), Some(BridgeError::Timeout)));

            // A request whose caller left while it was queued is skipped.
            let (abandoned, response) = job(address, "/abandoned", later);
            drop(response);
            assert!(sender.send(abandoned).await.is_ok());

            let (next, response) = job(address, "/next", later);
            assert!(sender.send(next).await.is_ok());
            assert_eq!(response.await.unwrap().unwrap().status(), StatusCode::OK);
            assert_eq!(paths.recv().await.unwrap(), "/next");
            assert!(paths.try_recv().is_err());
        });
    }

    #[test]
    fn runtime_teardown_closes_an_outstanding_reply() {
        let finish =
            deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
                let listener = context
                    .bind("127.0.0.1:18083".parse().unwrap())
                    .await
                    .unwrap();
                let address = listener.local_addr().unwrap();
                let (received, mut paths) = mpsc::unbounded_channel();
                context.child("collector").spawn(move |context| async move {
                    let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                        let _ = received.send(request.uri().path().to_owned());
                        let body =
                            StreamBody::new(stream::pending::<Result<Frame<Bytes>, Infallible>>());
                        std::future::ready(Ok::<_, Infallible>(Response::new(body)))
                    });
                    server::serve(context, listener, server::Config::default(), service)
                        .await
                        .unwrap();
                });
                let client =
                    Client::new(context.child("client"), client::Config::default()).unwrap();
                let (sender, queue) = mpsc::channel(1);
                context
                    .child("export")
                    .spawn(move |_| export(client, queue));

                let bridge = Bridge {
                    sender,
                    timeout: Duration::from_secs(3600),
                };
                let mut pending =
                    Box::pin(async move { bridge.send_bytes(request(address, "/stalled")).await });
                select! {
                    _ = &mut pending => panic!("export finished before teardown"),
                    path = paths.recv() => assert_eq!(path.unwrap(), "/stalled"),
                };
                move || futures::executor::block_on(pending)
            });

        // Tearing down the runtime drops the worker and with it the reply.
        let result = finish_within(Duration::from_secs(10), finish);
        let err = result.unwrap_err();
        assert!(matches!(err.downcast_ref(), Some(BridgeError::Closed)));
    }

    #[test]
    fn provider_shutdown_flushes_pending_span() {
        let (sender, mut requests) = mpsc::channel(1);
        let exporter = SpanExporter::builder()
            .with_http()
            .with_endpoint("http://127.0.0.1/v1/traces")
            .with_http_client(Bridge::new(sender))
            .build()
            .unwrap();
        let provider = SdkTracerProvider::builder()
            .with_span_processor(BatchSpanProcessor::builder(exporter).build())
            .build();
        provider.tracer("test").start("pending").end();

        let mut shutdown = ProviderShutdown(Some(provider));
        let mut done = shutdown.start().unwrap();
        futures::executor::block_on(async {
            let request = select! {
                _ = &mut done => panic!("provider shut down before exporting"),
                request = requests.recv() => request.unwrap(),
            };
            assert!(!request.request.body().is_empty());
            request.reply.send(Ok(Response::new(Bytes::new()))).unwrap();
            done.await.unwrap();
            assert!(requests.recv().await.is_none());
        });
    }

    #[test]
    fn export_to_local_collector() {
        deterministic::Runner::timed(Duration::from_secs(10)).start(|context| async move {
            let listener = context
                .bind("127.0.0.1:18081".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let (received, mut requests) = mpsc::channel(1);
            context.child("collector").spawn(move |context| async move {
                let service = service_fn(move |request: Request<hyper::body::Incoming>| {
                    let received = received.clone();
                    async move {
                        let response = match request.uri().path() {
                            "/v1/traces" => {
                                let _ = received.try_send(request.method().clone());
                                Full::new(Bytes::new()).boxed()
                            }
                            "/large" => {
                                Full::new(Bytes::from(vec![0; MAX_RESPONSE_BYTES + 1])).boxed()
                            }
                            _ => unreachable!(),
                        };
                        Ok::<_, Infallible>(Response::new(response))
                    }
                });
                server::serve(context, listener, server::Config::default(), service)
                    .await
                    .unwrap();
            });

            let client = Client::new(context.child("client"), client::Config::default()).unwrap();
            let (sender, queue) = mpsc::channel(1);
            let worker = context
                .child("export")
                .spawn(move |_| export(client, queue));
            let exporter = SpanExporter::builder()
                .with_http()
                .with_endpoint(format!("http://{address}/v1/traces"))
                .with_http_client(Bridge::new(sender.clone()))
                .build()
                .unwrap();
            exporter.export(Vec::new()).await.unwrap();
            assert_eq!(requests.recv().await, Some(Method::POST));

            let bridge = Bridge::new(sender);
            let large = bridge
                .send_bytes(request(address, "/large"))
                .await
                .unwrap_err();
            assert!(matches!(
                large.downcast_ref(),
                Some(client::Error::BodyTooLarge {
                    limit: MAX_RESPONSE_BYTES
                })
            ));
            worker.abort();
            let _ = worker.await;
        });
    }
}
