//! Multiplexed single-epoch background presigner actor for Simplex Vinaigrette.
//!
//! Structured following Commonware's actor conventions:
//! - `ingress`: Typed control [`Message`]s and [`Mailbox`] implementing
//!   [`super::PresignerHandle`].
//! - `metrics`: Prometheus telemetry for pantry depth, starvation, batches, and blames.
//! - `actor`: Deterministic view-chunk & on-demand `Nullify` dispatcher driving resilient
//!   Direct King-DN worker tasks over a single multiplexed P2P channel.

mod actor;
mod ingress;
mod metrics;

#[cfg(test)]
mod tests;

pub use actor::{Actor, Config, PreCookPolicy};
pub use ingress::{Mailbox, Message};
