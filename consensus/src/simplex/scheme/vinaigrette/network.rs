//! Column-sliced Return-of-the-MAC vote network adapters for Simplex.
//!
//! Outbound votes have their cached per-verifier MAC tag row sliced by column so each
//! recipient receives only its own `tag_len`-byte tag (`8 B` compact 64-bit tags by default,
//! `16 B` full, or `4 B` short tags for `N5f1`). Inbound votes have their trailing tag
//! stripped and installed write-once under the authenticated P2P sender identity.

use super::{SimplexSlot, decode_vote_slot};
use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::{certificate::MacScheme, vinaigrette::MacTag};
use commonware_p2p::{CheckedSender, LimitedSender, Message, Receiver, Recipients, Sender};
use commonware_runtime::{IoBuf, IoBufs};
use commonware_utils::ordered::Quorum;
use std::{
    fmt::{self, Debug},
    num::NonZeroUsize,
    time::SystemTime,
};

/// Wraps a Simplex vote channel `(sender, receiver)` with Return-of-the-MAC column-sliced
/// per-verifier MAC tag delivery.
pub fn wrap_vote_network<M, S, R>(
    scheme: M,
    sender: S,
    receiver: R,
) -> (MacVoteSender<S, M>, MacVoteReceiver<R, M>)
where
    M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    S: LimitedSender<PublicKey = M::PublicKey>,
    R: Receiver<PublicKey = M::PublicKey>,
{
    (
        MacVoteSender::new(scheme.clone(), sender),
        MacVoteReceiver::new(scheme, receiver),
    )
}

/// Column-slicing MAC sender adapter for Simplex's `vote_network`.
#[derive(Clone)]
pub struct MacVoteSender<S, M> {
    scheme: M,
    inner: S,
}

impl<S, M> MacVoteSender<S, M> {
    /// Creates a new column-slicing MAC sender wrapping `inner`.
    pub const fn new(scheme: M, inner: S) -> Self {
        Self { scheme, inner }
    }
}

impl<S: Debug, M: Debug> Debug for MacVoteSender<S, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacVoteSender")
            .field("scheme", &self.scheme)
            .field("inner", &self.inner)
            .finish()
    }
}

/// Checked sender returned by [`MacVoteSender::check`].
pub struct MacCheckedSender<'a, S, M>
where
    S: LimitedSender,
{
    inner: &'a mut S,
    scheme: &'a M,
    recipients: Vec<S::PublicKey>,
}

impl<S, M> LimitedSender for MacVoteSender<S, M>
where
    M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    S: LimitedSender<PublicKey = M::PublicKey>,
{
    type PublicKey = S::PublicKey;
    type Checked<'a>
        = MacCheckedSender<'a, S, M>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<Self::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let _ = self.inner.check(recipients.clone())?;
        let my_idx = self.scheme.me().map(|m| m.index());
        let resolved: Vec<Self::PublicKey> = match recipients {
            Recipients::All => self
                .scheme
                .participants()
                .iter()
                .enumerate()
                .filter(|(idx, _)| my_idx.map(usize::from) != Some(*idx))
                .map(|(_, pk)| pk.clone())
                .collect(),
            Recipients::Some(peers) => peers,
            Recipients::One(peer) => vec![peer],
        };
        Ok(MacCheckedSender {
            inner: &mut self.inner,
            scheme: &self.scheme,
            recipients: resolved,
        })
    }
}

impl<'a, S, M> CheckedSender for MacCheckedSender<'a, S, M>
where
    M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    S: LimitedSender<PublicKey = M::PublicKey>,
{
    type PublicKey = S::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.recipients.clone()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let vote_buf: IoBuf = message.into().coalesce();
        let tag_row =
            decode_vote_slot(vote_buf.as_ref()).and_then(|slot| self.scheme.tag_row(&slot));

        let Some(tags) = tag_row else {
            let sent = self
                .inner
                .send(Recipients::Some(self.recipients), vote_buf, priority);
            return if sent.is_empty() {
                Unreliable::new(Feedback::Backoff)
            } else {
                Unreliable::new(Feedback::Ok)
            };
        };

        let participants = self.scheme.participants();
        let mut any_sent = false;
        for peer in self.recipients {
            let Some(peer_idx) = participants.index(&peer) else {
                continue;
            };
            let Some(tag) = tags.get(usize::from(peer_idx)) else {
                continue;
            };
            let mut framed = IoBufs::from(vote_buf.clone());
            framed.append(IoBuf::copy_from_slice(tag.as_bytes()));
            if !self
                .inner
                .send(Recipients::One(peer), framed, priority)
                .is_empty()
            {
                any_sent = true;
            }
        }
        if any_sent {
            Unreliable::new(Feedback::Ok)
        } else {
            Unreliable::new(Feedback::Backoff)
        }
    }
}

/// Column-slicing MAC receiver adapter for Simplex's `vote_network`.
///
/// Strips each incoming peer's trailing per-verifier MAC tag and installs it write-once
/// under the authenticated P2P `sender_pk`, preventing any Byzantine peer from spoofing
/// or poisoning another validator's tag slot.
pub struct MacVoteReceiver<R, M> {
    scheme: M,
    inner: R,
}

impl<R, M> MacVoteReceiver<R, M> {
    /// Creates a new column-slicing MAC receiver wrapping `inner`.
    pub const fn new(scheme: M, inner: R) -> Self {
        Self { scheme, inner }
    }
}

impl<R: Debug, M: Debug> Debug for MacVoteReceiver<R, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacVoteReceiver")
            .field("scheme", &self.scheme)
            .field("inner", &self.inner)
            .finish()
    }
}

impl<R, M> Receiver for MacVoteReceiver<R, M>
where
    M: MacScheme<Slot = SimplexSlot, MacTag = MacTag>,
    R: Receiver<PublicKey = M::PublicKey>,
{
    type Error = R::Error;
    type PublicKey = R::PublicKey;

    async fn recv(&mut self) -> Result<Message<Self::PublicKey>, Self::Error> {
        let (sender_pk, payload) = self.inner.recv().await?;
        let tag_len = self.scheme.mac_tag_len();
        if payload.len() >= tag_len
            && let Some(sender_idx) = self.scheme.participants().index(&sender_pk)
        {
            let split_at = payload.len() - tag_len;
            let vote_buf = payload.slice(..split_at);
            if let Some(slot) = decode_vote_slot(vote_buf.as_ref())
                && let Some(tag) = MacTag::from_slice(&payload.as_ref()[split_at..])
            {
                self.scheme.install_mac_tag(slot, sender_idx, tag);
                return Ok((sender_pk, vote_buf));
            }
        }
        Ok((sender_pk, payload))
    }

    fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}
