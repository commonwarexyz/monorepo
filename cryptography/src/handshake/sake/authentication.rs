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
//! Every SAKE handshake authenticates both identities. This exchange also lets the peers
//! authenticate the messages that follow it.
//!
//! It runs only under [Version::V2], whose scheme byte names the record protocol.
//! [V2] is the one version its [Context](super::Context) accepts. The exchange establishes no
//! shared secret. Use the session identifier and distinct direction labels to bind each record to
//! one direction of one exchange.

use super::{Error, Version, exchange::Exchange};
use crate::transcript::{Hasher, Summary, Transcript};
use commonware_codec::CodecFixed;
use core::marker::PhantomData;
use rand_core::CryptoRng;

const NAMESPACE: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE_AUTHENTICATION";
const ACK: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_SAKE_AUTHENTICATION_ACK";

/// Signs an ordered sequence of messages with fresh, directional keys.
///
/// The nth call to [Keys::verify] accepts only the nth message signed under the same key, so
/// replayed, reordered, or modified messages fail to verify. The implementation tracks these
/// positions. A failed call consumes the signer or the verifier.
pub trait Keys: Send + Sync + 'static {
    /// Domain unique to this signature scheme.
    const DOMAIN: &'static [u8];
    /// Canonical encoding of the parameters both peers must agree on.
    const PARAMETERS: &'static [u8];
    /// Private state for signing successive messages.
    ///
    /// It must keep its secrets in heap blocks that it wipes on drop, such as a
    /// [Secret](crate::Secret), so that a move copies none of them.
    type Signer: Send + 'static;
    /// State for verifying successive messages from the peer.
    type Verifier: Send + 'static;
    /// Public material needed to initialize a verifier.
    type Key: CodecFixed<Cfg = ()>;
    /// Signature of one message.
    type Signature: CodecFixed<Cfg = ()>;

    /// Returns a fresh signer and its public material. Each call must create an independent key,
    /// even when the same identity connects to the same peer again. The signer must be able to
    /// sign at least one message.
    fn generate(rng: impl CryptoRng) -> (Self::Signer, Self::Key);

    /// Starts a verifier at the advertised key.
    fn verifier(key: Self::Key) -> Self::Verifier;

    /// Signs the concatenation of `parts` in `namespace` as the next message, and returns the
    /// signer with the signature.
    ///
    /// `namespace` and the message must be bound unambiguously, so that a signature in one
    /// namespace never verifies in another. See [commonware_utils::union_unique] for details.
    ///
    /// Returns `None` if the signer cannot sign another message.
    #[must_use = "the signer is returned only if signing succeeds"]
    fn sign(
        signer: Self::Signer,
        namespace: &[u8],
        parts: &[&[u8]],
    ) -> Option<(Self::Signer, Self::Signature)>;

    /// Does work ahead of the next [Keys::sign]. Callers use it once a message is on its way, so
    /// the work does not delay that message.
    fn prepare(_signer: &mut Self::Signer) {}

    /// Returns the verifier if `signature` authenticates `message` in `namespace` as the next
    /// message.
    #[must_use = "the message is authentic only if verification succeeds"]
    fn verify(
        verifier: Self::Verifier,
        namespace: &[u8],
        message: &[u8],
        signature: &Self::Signature,
    ) -> Option<Self::Verifier>;
}

/// The scheme byte of [Version::V2], the only version that runs [Authentication].
///
/// ```
/// use commonware_cryptography::{
///     ed25519,
///     handshake::sake::{Context, authentication::{Keys, Authentication, V2}},
/// };
///
/// fn context<K: Keys>(signer: ed25519::PrivateKey, peer: ed25519::PublicKey) {
///     let _ = Context::<_, _, Authentication<K>>::new(b"app", 0, 0..1, signer, peer, V2(1));
/// }
/// ```
///
/// Earlier versions do not compile.
///
/// ```compile_fail
/// use commonware_cryptography::{
///     ed25519,
///     handshake::sake::{Context, Version, authentication::{Keys, Authentication}},
/// };
///
/// fn context<K: Keys>(signer: ed25519::PrivateKey, peer: ed25519::PublicKey) {
///     let _ = Context::<_, _, Authentication<K>>::new(b"app", 0, 0..1, signer, peer, Version::V1);
/// }
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct V2(pub u8);

impl From<V2> for Version {
    fn from(V2(scheme): V2) -> Self {
        Self::V2(scheme)
    }
}

impl TryFrom<Version> for V2 {
    type Error = Version;

    /// Returns `version` as the error if it carries no scheme byte.
    fn try_from(version: Version) -> Result<Self, Version> {
        match version {
            Version::V2(scheme) => Ok(Self(scheme)),
            Version::V0 | Version::V1 => Err(version),
        }
    }
}

/// Selects an exchange of fresh signing keys in place of a KEM in a
/// [SAKE context](super::Context).
pub struct Authentication<K>(PhantomData<fn() -> K>);

impl<K> Default for Authentication<K> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

/// Record state for one authenticated session. Only the dialer's sending direction has advanced.
pub struct Session<K: Keys> {
    /// Local sending key.
    pub signer: K::Signer,
    /// Verifier for messages sent by the peer.
    pub verifier: K::Verifier,
    /// Summary of the final transcript, which identifies the session to both peers. It is public,
    /// and the listener's identity already signs it in the [SynAck](super::SynAck) under an empty
    /// namespace. Any other signature over it needs a nonempty namespace of its own.
    pub id: Summary,
}

impl<K: Keys> Session<K> {
    fn new(signer: K::Signer, key: K::Key, id: Summary) -> Self {
        Self {
            signer,
            verifier: K::verifier(key),
            id,
        }
    }
}

impl<K: Keys> super::exchange::Sealed for Authentication<K> {}

impl<K: Keys> Exchange for Authentication<K> {
    const NAMESPACE: &'static [u8] = NAMESPACE;

    type Version = V2;
    type Offer = K::Key;
    type Reply = K::Key;
    type Confirmation = [u8; 0];
    type Ack = K::Signature;
    type Dial = K::Signer;
    type Response = (K::Signer, K::Key);

    type Pending<H: Hasher> = Session<K>;
    type Output<H: Hasher> = Session<K>;

    fn bind(transcript: &mut Transcript<impl Hasher>) {
        transcript.commit(K::DOMAIN).commit(K::PARAMETERS);
    }

    fn offer(rng: impl CryptoRng) -> (K::Signer, K::Key) {
        K::generate(rng)
    }

    fn respond(rng: impl CryptoRng, offer: K::Key) -> Result<(Self::Response, K::Key), Error> {
        let (signer, reply) = K::generate(rng);
        Ok(((signer, offer), reply))
    }

    fn confirm<H: Hasher>(
        (signer, key): Self::Response,
        transcript: Transcript<H>,
    ) -> (Self::Pending<H>, Self::Confirmation) {
        (Session::new(signer, key, transcript.summarize()), [])
    }

    fn finish_dial<H: Hasher>(
        signer: K::Signer,
        reply: K::Key,
        []: Self::Confirmation,
        transcript: Transcript<H>,
    ) -> Result<(K::Signature, Session<K>), Error> {
        let id = transcript.summarize();
        let (mut signer, proof) = K::sign(signer, ACK, &[id.as_ref()])
            .expect("a fresh signer must sign its first message");
        K::prepare(&mut signer);
        Ok((proof, Session::new(signer, reply, id)))
    }

    fn finish_listen<H: Hasher>(
        session: Session<K>,
        proof: K::Signature,
    ) -> Result<Session<K>, Error> {
        // The identifier covers the fresh listener key, so an old proof cannot pass.
        let verifier = K::verify(session.verifier, ACK, session.id.as_ref(), &proof)
            .ok_or(Error::InvalidConfirmation)?;
        Ok(Session {
            verifier,
            ..session
        })
    }
}
