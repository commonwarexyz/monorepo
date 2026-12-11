# commonware-http

Serve and request HTTP over the Commonware runtime.

The server accepts HTTP/1.1 and drives Hyper services, including Axum routers through
`hyper_util::service::TowerToHyperService`. The client supports HTTP/1.1 and HTTP/2
prior knowledge over cleartext. Enable the `tls` feature and supply a Rustls
configuration in `client::Config::tls_config` for HTTPS. A standalone TCP connector,
executor, and timer can also drive Hyper clients with a separate TLS layer.

The supplied Commonware context owns the tasks spawned for pooled connections and
must outlive its clients. Poll network and timer futures on that runtime's ordinary
workers. The telemetry helper serves `/metrics` in OpenMetrics 1.0 text format and
exports OTLP traces over the same runtime.

## Status

ALPHA. See the [workspace README](https://github.com/commonwarexyz/monorepo#stability).
