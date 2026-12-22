//! Exchange fresh verification keys for authenticated, public records.
//!
//! Each identity signs its own offer and the listener also signs the dialer's offer.
//! The dialer proves it received the reply by signing the completed transcript with
//! its fresh record key. This consumes the first signature in its sending direction.
//!
//! ```text
//!                  Dialer                          Listener
//!   identity signs     |-- Syn(time, key, sig) ------->|
//!                      |<- SynAck(time, key, sig) -----|  identity signs
//!   record key signs   |-- Ack(proof) ---------------->|
//!                      |                               |  verify and advance
//! ```
//!
//! This exchange requires [Version::V2], whose scheme byte names the record protocol.
//! It establishes no shared secret. Use the session identifier and distinct direction labels to
//! bind each record to one direction of one exchange.

use super::{Error, Version, exchange::Exchange};
use crate::transcript::{Hasher, Summary, Transcript};
use commonware_codec::CodecFixed;
use core::marker::PhantomData;
use rand_core::CryptoRng;

const DOMAIN: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE_SIGNING";
const ACK: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE_SIGNING_ACK";
const SESSION: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE_SIGNING_SESSION";

/// Fresh, directional record keys. Each call to [Keys::generate] must create an
/// independent key, even when the same identity connects to the same peer again.
pub trait Keys: Send + Sync + 'static {
    /// Domain unique to this record protocol.
    const DOMAIN: &'static [u8];
    /// Canonical encoding of the parameters both peers must agree on.
    const PARAMETERS: &'static [u8];
    /// Private state for signing successive records.
    type Signer: Send + 'static;
    /// State for verifying successive records from the peer.
    type Verifier: Send + 'static;
    /// Public material needed to initialize a verifier.
    type Key: CodecFixed<Cfg = ()>;
    /// Signature made with a fresh record key.
    type Proof: CodecFixed<Cfg = ()>;

    /// Returns a fresh signer and its public material.
    fn generate(rng: impl CryptoRng) -> (Self::Signer, Self::Key);

    /// Starts a verifier at the advertised key.
    fn verifier(key: Self::Key) -> Self::Verifier;

    /// Signs the first message and advances the signer.
    fn sign(signer: &mut Self::Signer, namespace: &[u8], message: &[u8]) -> Self::Proof;

    /// Verifies the first message and advances the verifier on success.
    fn verify(
        verifier: &mut Self::Verifier,
        namespace: &[u8],
        message: &[u8],
        proof: &Self::Proof,
    ) -> bool;
}

/// Selects signing keys in place of a KEM in a [SAKE context](super::Context).
pub struct Signing<R>(PhantomData<fn() -> R>);

impl<R> Default for Signing<R> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

/// Record state for one authenticated session. Only the dialer's chain has advanced.
pub struct Session<R: Keys> {
    /// Local sending key.
    pub signer: R::Signer,
    /// Verifier for messages sent by the peer.
    pub verifier: R::Verifier,
    /// Public commitment to the authenticated exchange.
    pub id: Summary,
}

impl<R: Keys> Session<R> {
    fn new(signer: R::Signer, key: R::Key, transcript: &Transcript<impl Hasher>) -> Self {
        Self {
            signer,
            verifier: R::verifier(key),
            id: transcript.fork(SESSION).summarize(),
        }
    }
}

/// The listener cannot use the record keys until the dialer confirms its reply.
pub struct Pending<R: Keys> {
    session: Session<R>,
    challenge: Summary,
}

impl<R: Keys> Pending<R> {
    /// Accepts only a proof over this exchange, including the fresh listener key.
    pub fn finish(mut self, proof: R::Proof) -> Result<Session<R>, Error> {
        if !R::verify(
            &mut self.session.verifier,
            ACK,
            self.challenge.as_ref(),
            &proof,
        ) {
            return Err(Error::InvalidConfirmation);
        }
        Ok(self.session)
    }
}

impl<R: Keys> super::exchange::Sealed for Signing<R> {}

impl<R: Keys> Exchange for Signing<R> {
    type Offer = R::Key;
    type Reply = R::Key;
    type Confirmation = [u8; 0];
    type Ack = R::Proof;
    type Dial = R::Signer;
    type Response = (R::Signer, R::Key);
    type Pending<H: Hasher> = Pending<R>;
    type Output<H: Hasher> = Session<R>;

    fn bind(transcript: &mut Transcript<impl Hasher>, version: Version) {
        assert!(
            matches!(version, Version::V2(_)),
            "signing keys require SAKE V2"
        );
        *transcript = transcript.fork(DOMAIN);
        transcript.commit(R::DOMAIN).commit(R::PARAMETERS);
    }

    fn offer(rng: impl CryptoRng) -> (R::Signer, R::Key) {
        R::generate(rng)
    }

    fn respond(rng: impl CryptoRng, offer: R::Key) -> Result<(Self::Response, R::Key), Error> {
        let (signer, reply) = R::generate(rng);
        Ok(((signer, offer), reply))
    }

    fn confirm<H: Hasher>(
        (signer, key): Self::Response,
        transcript: Transcript<H>,
    ) -> (Pending<R>, Self::Confirmation) {
        let session = Session::new(signer, key, &transcript);
        (
            Pending {
                session,
                challenge: transcript.summarize(),
            },
            [],
        )
    }

    fn finish_dial<H: Hasher>(
        mut signer: R::Signer,
        reply: R::Key,
        []: Self::Confirmation,
        transcript: Transcript<H>,
    ) -> Result<(R::Proof, Session<R>), Error> {
        let proof = R::sign(&mut signer, ACK, transcript.summarize().as_ref());
        Ok((proof, Session::new(signer, reply, &transcript)))
    }

    fn finish_listen<H: Hasher>(state: Pending<R>, ack: R::Proof) -> Result<Session<R>, Error> {
        state.finish(ack)
    }
}
