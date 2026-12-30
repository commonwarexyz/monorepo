//! The ephemeral material carried by SAKE. The handshake authenticates both offers
//! before handing either to the exchange that consumes it.

use super::{
    Error,
    protocol::{Ack, Version},
};
use crate::{
    Kem, Secret,
    transcript::{Hasher, Summary, Transcript},
};
use commonware_codec::CodecFixed;
use rand_core::CryptoRng;

/// Names the KEM exchange in a [Version::V2] transcript. Like every exchange, it authenticates
/// both peers. It also establishes a shared secret.
const KEM_NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE_KEM";

const LABEL_CONFIRMATION_L2D: &[u8] = b"confirmation_l2d";
const LABEL_CONFIRMATION_D2L: &[u8] = b"confirmation_d2l";

// Keep the choices of authenticated material and confirmation together.
pub trait Sealed {}

/// The ephemeral exchange a [SAKE context](super::Context) authenticates.
/// Every [Kem] produces a shared secret transcript. An authentication exchange instead
/// produces a signer and verifier for one public session.
///
/// This trait is sealed. Use [super::dial_start], [super::listen_start], [super::dial_end]
/// and [super::listen_end] to authenticate the messages before consuming their contents.
pub trait Exchange: Sealed + Send + Sync + 'static {
    /// Names the exchange in a [Version::V2] transcript.
    const NAMESPACE: &'static [u8];
    /// Versions the exchange runs under. The type leaves out versions it does not support.
    type Version: Into<Version> + TryFrom<Version>;
    /// Public material signed by the dialer.
    type Offer: CodecFixed<Cfg = ()>;
    /// Response signed by the listener.
    type Reply: CodecFixed<Cfg = ()>;
    /// Additional listener proof, empty for authentication.
    type Confirmation: CodecFixed<Cfg = ()>;
    /// Proof the dialer sends after verifying the reply.
    type Ack: CodecFixed<Cfg = ()>;
    /// Private state retained by the dialer.
    type Dial: Send + 'static;
    /// Private state needed to confirm the reply.
    type Response;
    /// Listener state awaiting the dialer proof. [super::ListenState] holds it.
    type Pending<H: Hasher>: Send + 'static;
    /// Record material released after authentication.
    type Output<H: Hasher>: Send + 'static;

    /// Commits the parameters both peers must agree on, if the exchange has any.
    fn bind(_transcript: &mut Transcript<impl Hasher>) {}

    /// Generates fresh dialer material.
    fn offer(rng: &mut impl CryptoRng) -> (Self::Dial, Self::Offer);

    /// Processes the dialer's authenticated offer.
    fn respond(
        rng: &mut impl CryptoRng,
        offer: Self::Offer,
    ) -> Result<(Self::Response, Self::Reply), Error>;

    /// Binds the reply to the signed transcript.
    fn confirm<H: Hasher>(
        response: Self::Response,
        transcript: Transcript<H>,
    ) -> (Self::Pending<H>, Self::Confirmation);

    /// Checks the listener's proof and produces the acknowledgement.
    fn finish_dial<H: Hasher>(
        private: Self::Dial,
        reply: Self::Reply,
        confirmation: Self::Confirmation,
        transcript: Transcript<H>,
    ) -> Result<(Self::Ack, Self::Output<H>), Error>;

    /// Verifies the final acknowledgement before releasing the session.
    fn finish_listen<H: Hasher>(
        state: Self::Pending<H>,
        ack: Self::Ack,
    ) -> Result<Self::Output<H>, Error>;
}

impl<K: Kem> Sealed for K {}

impl<K: Kem> Exchange for K {
    const NAMESPACE: &'static [u8] = KEM_NAMESPACE;

    type Version = Version;
    type Offer = K::EncapsulationKey;
    type Reply = K::Ciphertext;
    type Confirmation = Summary;
    type Ack = Ack;
    type Dial = K::DecapsulationKey;
    type Response = Secret<K::SharedSecret>;
    type Pending<H: Hasher> = Transcript<H>;
    type Output<H: Hasher> = Transcript<H>;

    fn offer(rng: &mut impl CryptoRng) -> (Self::Dial, Self::Offer) {
        K::generate(rng)
    }

    fn respond(
        rng: &mut impl CryptoRng,
        offer: Self::Offer,
    ) -> Result<(Self::Response, Self::Reply), Error> {
        let (reply, shared) = K::encapsulate(rng, &offer).ok_or(Error::InvalidEphemeralKey)?;
        Ok((shared, reply))
    }

    fn confirm<H: Hasher>(
        shared: Self::Response,
        mut transcript: Transcript<H>,
    ) -> (Transcript<H>, Summary) {
        shared.expose_unscrubbed(|secret| transcript.commit(secret.as_ref()));
        let confirmation = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();
        (transcript, confirmation)
    }

    fn finish_dial<H: Hasher>(
        private: Self::Dial,
        reply: Self::Reply,
        confirmation: Summary,
        transcript: Transcript<H>,
    ) -> Result<(Ack, Transcript<H>), Error> {
        // Derive the listener's confirmation from the same secret and signed offers.
        let shared = K::decapsulate(private, &reply).ok_or(Error::InvalidEphemeralKey)?;
        let (transcript, expected) = Self::confirm(shared, transcript);
        if confirmation != expected {
            return Err(Error::InvalidConfirmation);
        }

        // Bind the return confirmation to the opposite direction.
        let confirmation = transcript.fork(LABEL_CONFIRMATION_D2L).summarize();
        Ok((Ack { confirmation }, transcript))
    }

    fn finish_listen<H: Hasher>(
        transcript: Transcript<H>,
        ack: Ack,
    ) -> Result<Transcript<H>, Error> {
        let expected = transcript.fork(LABEL_CONFIRMATION_D2L).summarize();
        if ack.confirmation != expected {
            return Err(Error::InvalidConfirmation);
        }
        Ok(transcript)
    }
}
