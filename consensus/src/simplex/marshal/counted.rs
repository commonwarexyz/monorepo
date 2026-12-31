//! Repairing gaps with counted pages.
//!
//! With `Transfer::Nothing` or `Transfer::Finalizations`, Marshal can repair a gap below
//! its tip without a certificate for every height. Without a counted channel, Marshal
//! follows parent commitments from the top of the gap down. Each missing ancestor unavailable locally costs the walk a request round trip, and the
//! application receives no block of the gap until the walk ends.
//!
//! [`Actor::start_counted`](super::core::Actor::start_counted) adds a counted channel, which
//! repairs a gap from its lowest height.
//!
//! - The reader requests at most [`PAGE_MAX`] heights within one epoch at or below its tip.
//!   It asks all committee members except itself for the final commitments of that range (a page).
//! - A member answers only for heights at or below its finalized tip whose blocks are durable in
//!   the finalized archive. Only a node started with `start_counted` answers.
//! - When `f + 1` members, counted by the sender that p2p reports, send the same page, one of
//!   them is honest, so the commitments are final. Each member counts once per read.
//! - Marshal considers the lowest `max_repair` missing heights at or below its tip. For each
//!   height covered by a decided page, it uses a local block or schedules one body fetch.
//!   The limit applies to missing heights. Resolver subscriptions can outlive the gap. If
//!   another path stores a block first, its request can retry until the resolver accepts a
//!   response or the processed height reaches the block. Marshal checks the height and parent
//!   link of each fetched body and delivers contiguous blocks in order.
//! - The parent walk keeps running. When fewer than `f + 1` members answer, it repairs the gap.
//!
//! # Wire
//!
//! ```text
//! Request (tag 0):  | tag (1) | start (varint, 1-10) | len (1) |
//! Page    (tag 1):  | tag (1) | start (varint, 1-10) | len (1) | len x commitment |
//! ```
//!
//! `len` is in `1..=PAGE_MAX` and `start + len - 1` does not overflow. A node blocks the sender
//! of any other encoding. A page that differs from other members' pages is never a reason to
//! block.
//!
//! # Bounds an operator configures
//!
//! - The channel carries messages of at most [`max_payload_size`] bytes.
//! - Every node registers the channel with the same quota. The quota should admit a burst of at
//!   least `2 x PAGES_OPEN` messages per peer. This allows one request per open page and
//!   one reply per page when both peers read at the same time. A smaller burst can drop
//!   requests or replies.
//! - Each initial request solicits one page from each remote member. An undecided read retries
//!   its silent members, and retries can add further pages.
//! - Each request costs at most [`PAGE_MAX`] block reads. For `p` steady connections at `r` requests
//!   per second each, budget `r x p x PAGE_MAX` block reads per second. Allow extra capacity for
//!   bursts and overlapping connections. On a cache miss, the actor completes the archive reads
//!   and restores the last block before it handles another event.
//! - The `retry` of [`Network`] should be a few round trips.
//!
//! Use an authenticated channel dedicated to one chain.
//! The receiver must report the authenticated peer identity for each message.

pub use super::core::counted::{PAGE_MAX, PAGES_OPEN};
use super::core::{
    Carrier, Variant,
    counted::{Message, wire},
};
use commonware_codec::{DecodeExt as _, Encode as _, Error as CodecError};
use commonware_cryptography::{
    Digest,
    certificate::{Membership, Roster},
};
use commonware_p2p::{Blocker, Receiver, Recipients, Sender};
use commonware_utils::{Array, NonZeroDuration, ordered::Set};
use std::time::Duration;
use tracing::debug;

/// The counted channel of the Marshal actor.
pub struct Network<S, R, B> {
    /// Sends counted requests and answers.
    pub sender: S,
    /// Receives counted requests and answers.
    pub receiver: R,
    /// Blocks a peer that sends a malformed message.
    pub blocker: B,
    /// Delay before an open read asks silent members again.
    pub retry: NonZeroDuration,
}

/// Returns the encoded size bound for a page of [`PAGE_MAX`] commitments of `V`.
pub const fn max_payload_size<V: Variant>() -> usize {
    wire::max_message_size::<V::Commitment>()
}

impl<X, P, C, S, R, B> Carrier<X, P, C> for Network<S, R, B>
where
    X: Roster<Name = P>,
    P: Array,
    C: Digest,
    S: Sender<Name = P>,
    R: Receiver<Name = P>,
    B: Blocker<Name = P>,
{
    fn retry(&self) -> Option<Duration> {
        Some(self.retry.get())
    }

    fn roster<'a>(&self, verifier: &'a X) -> Option<(&'a Set<P>, Option<Membership>)> {
        Some((verifier.participants(), verifier.me()))
    }

    async fn recv(&mut self) -> Option<(P, Result<Message<C>, CodecError>)> {
        match self.receiver.recv().await {
            Ok((peer, bytes)) => Some((peer, Message::decode(bytes))),
            Err(err) => {
                debug!(?err, "counted receiver closed");
                None
            }
        }
    }

    fn send(&mut self, recipients: Vec<P>, message: &Message<C>) {
        if recipients.is_empty() {
            return;
        }
        self.sender
            .send(Recipients::Some(recipients), message.encode(), false);
    }

    fn block(&mut self, peer: P, reason: &'static str) {
        commonware_p2p::block!(self.blocker, peer, reason);
    }
}
