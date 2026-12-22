use crate::{
    PublicKey,
    transcript::{Hasher, Transcript, Version},
};
use bytes::Buf;

/// Starts a handshake under a fixed protocol label and commits its mode or suite.
/// The application namespace may be empty. Give each protocol its own label.
pub fn start_transcript<H: Hasher>(
    namespace: &[u8],
    protocol: &'static [u8],
    suite: impl Buf,
) -> Transcript<H> {
    let mut transcript = Transcript::<H>::new(namespace, Version::V1).fork(protocol);
    transcript.commit(suite);
    transcript
}

/// Binds a registry entry and both peer names to a signed handshake.
/// Commit these fields before the two identity keys in [commit_syn].
pub fn commit_names(
    transcript: &mut Transcript<impl Hasher>,
    scheme: u8,
    dialer: &[u8],
    listener: &[u8],
) {
    transcript
        .commit(&[scheme][..])
        .commit(dialer)
        .commit(listener);
}

/// Binds both identity keys to their roles before the dialer signs its offer.
///
/// ```text
/// Syn     time_D | listener key | dialer key | offer_D
/// SynAck  time_L | offer_L
/// ```
///
/// Each field is a separate packet. Both peers use the same order.
pub fn commit_syn<'a, H: Hasher>(
    transcript: &'a mut Transcript<H>,
    time_ms: u64,
    dialer: &impl PublicKey,
    listener: &impl PublicKey,
    offer: impl Buf,
) -> &'a mut Transcript<H> {
    transcript
        .commit(time_ms.to_be_bytes().as_slice())
        .commit(listener.encode())
        .commit(dialer.encode())
        .commit(offer)
}

/// Extends the [dialer's transcript](commit_syn) with the listener's timestamp and response.
pub fn commit_syn_ack<H: Hasher>(
    transcript: &mut Transcript<H>,
    time_ms: u64,
    response: impl Buf,
) -> &mut Transcript<H> {
    transcript
        .commit(time_ms.to_be_bytes().as_slice())
        .commit(response)
}
