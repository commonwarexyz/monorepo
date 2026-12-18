//! Utilities for collecting and reporting telemetry data.

use super::{
    Context,
    tracing::{Config, export},
};
use crate::{Metrics as _, Spawner, Supervisor as _};
use axum::{
    Extension, Router,
    body::Body,
    http::{Response, StatusCode, header},
    routing::get,
    serve,
};
use cfg_if::cfg_if;
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tracing::Level;
use tracing_subscriber::{
    Layer, Registry, filter::filter_fn, fmt::MakeWriter, layer::SubscriberExt,
};

/// Log configuration.
pub struct Logs {
    /// The level of logging to use.
    pub level: Level,

    /// Whether to log in JSON format.
    ///
    /// This is useful for structured logging in server-based environments.
    /// If you are running things locally, it is recommended to use
    /// `json = false` to get a human-readable format.
    pub json: bool,
}

/// Initialize telemetry with the given configuration.
///
/// If `metrics` is provided, starts serving metrics at the given address at `/metrics`.
/// If `traces` is provided, enables OpenTelemetry trace export. When `None`, span
/// callsites in the runtime-provided subscriber are disabled and only log events
/// are emitted (per [`Logs::level`]).
pub fn init(context: Context, logs: Logs, metrics: Option<SocketAddr>, traces: Option<Config>) {
    init_with_writer(context, logs, metrics, traces, std::io::stdout);
}

/// Initialize telemetry as [init] does, with logs written to `writer`.
fn init_with_writer<W>(
    context: Context,
    logs: Logs,
    metrics: Option<SocketAddr>,
    traces: Option<Config>,
    writer: W,
) where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    // Create fmt layer for logging
    let log_layer = tracing_subscriber::fmt::layer()
        .with_line_number(true)
        .with_thread_ids(true)
        .with_file(true)
        .with_writer(writer);

    // Set the format to JSON (if specified)
    let log_layer = if logs.json {
        log_layer.json().boxed()
    } else {
        log_layer.compact().boxed()
    };
    let log_layer = match &traces {
        None => log_layer
            .with_filter(filter_fn(move |metadata| {
                !metadata.is_span() && *metadata.level() <= logs.level
            }))
            .boxed(),
        Some(_) => log_layer
            .with_filter(tracing_subscriber::EnvFilter::new(logs.level.to_string()))
            .boxed(),
    };

    // Create OpenTelemetry layer for tracing
    let trace_layer = traces.map(|cfg| {
        let tracer = export(cfg).expect("Failed to initialize tracer");
        tracing_opentelemetry::layer()
            .with_tracer(tracer)
            .with_filter(tracing_subscriber::EnvFilter::new(logs.level.to_string()))
    });

    // Create tracing registry.
    cfg_if! {
        if #[cfg(feature = "tokio-console")] {
            let console_layer = console_subscriber::spawn();
            let registry = Registry::default()
                .with(log_layer)
                .with(trace_layer)
                .with(console_layer);
        } else {
            // A per-layer filter that rejects a callsite keeps the rejection in
            // thread-local state. The dispatch of the rejected span or event
            // clears it. An `enabled!` check has no dispatch, so a rejected check
            // leaves the state, and the next event on the thread is skipped.
            // Upstream cannot fix this with the current API:
            // https://github.com/tokio-rs/tracing/issues/2519#issuecomment-4126774557
            //
            // A global filter below the per-layer filters clears the state when it
            // rejects a callsite. Thus it rejects all callsites above the log level.
            // The log filter above accepts `enabled!` checks, which are not spans.
            let registry = Registry::default()
                .with(tracing_subscriber::filter::LevelFilter::from_level(logs.level))
                .with(log_layer)
                .with(trace_layer);
        }
    }

    // Set the global subscriber
    tracing::subscriber::set_global_default(registry).expect("Failed to set subscriber");

    // Expose metrics over HTTP
    if let Some(cfg) = metrics {
        context.child("metrics").spawn(move |context| async move {
            // Create a tokio listener for the metrics server.
            //
            // We explicitly avoid using a runtime `Listener` because
            // it will track bandwidth used for metrics and apply a policy
            // for read/write timeouts fit for a p2p network.
            let listener = TcpListener::bind(cfg)
                .await
                .expect("Failed to bind metrics server");

            // Create a router for the metrics server
            let shared = Arc::new(context);
            let app = Router::new()
                .route(
                    "/metrics",
                    get(|Extension(ctx): Extension<Arc<Context>>| async move {
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
                            .body(Body::from(ctx.encode()))
                            .expect("Failed to create response")
                    }),
                )
                .layer(Extension(shared));

            // Serve the metrics over HTTP.
            //
            // `serve` will spawn its own tasks using `tokio::spawn` (and there is no way to specify
            // it to do otherwise). These tasks will not be tracked like metrics spawned using `Spawner`.
            serve(listener, app.into_make_service())
                .await
                .expect("Could not serve metrics");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Runner as _, tokio::Runner};
    use std::{
        io,
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// Checks that `enabled!` returns the correct value and that the event after it
    /// is still written.
    #[test]
    fn test_enabled_check_keeps_next_event() {
        // A second dispatcher makes callsite interest `sometimes`, so every
        // `enabled!` check gets to the per-layer filters.
        let _other = tracing::Dispatch::new(Registry::default());

        let events = Arc::new(AtomicUsize::new(0));
        let writer = {
            let events = events.clone();
            move || {
                events.fetch_add(1, Ordering::Relaxed);
                io::sink()
            }
        };
        Runner::default().start(|context| async move {
            let logs = Logs {
                level: Level::INFO,
                json: false,
            };
            init_with_writer(context, logs, None, None, writer);
            for i in 0..3 {
                assert!(!tracing::enabled!(Level::DEBUG));
                tracing::info!(i, "after debug check");
                assert!(tracing::enabled!(Level::INFO));
                tracing::info!(i, "after info check");
            }
        });
        assert_eq!(events.load(Ordering::Relaxed), 6);
    }
}
