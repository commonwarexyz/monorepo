//! Serve and request HTTP over the Commonware runtime.
//!
//! A server owns its connection tasks. A client uses the supplied context to own its
//! pool and dispatch tasks, which may live across several requests. Poll requests and
//! serve connections on the owning runtime's ordinary workers.
//! The optional `tls` feature adds HTTPS to the client with a caller-supplied Rustls
//! configuration.
//!
//! The telemetry helper serves `/metrics` as OpenMetrics 1.0 text
//! (`application/openmetrics-text; version=1.0.0; charset=utf-8`).
//!
//! # Status
//!
//! ALPHA. See the [workspace README](https://github.com/commonwarexyz/monorepo#stability).

#![cfg(not(target_arch = "wasm32"))]
#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]

commonware_macros::stability_scope!(ALPHA {
    pub mod client;
    pub mod rt;
    pub mod server;
    pub mod telemetry;
});

#[cfg(test)]
mod tests;
