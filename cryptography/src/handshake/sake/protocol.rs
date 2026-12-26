use super::{Error, X25519};
use crate::{
    Blake3, Kem, PublicKey, Signature, Signer,
    handshake::signed,
    transcript::{self, Hasher, Summary, Transcript},
};
use commonware_codec::{
    Buf, Encode, Error as CodecError, FixedSize, Mode, Read, ReadExt, Write, mode, modes,
};
use core::{marker::PhantomData, ops::Range};
use rand_core::CryptoRng;

const LABEL_CONFIRMATION_L2D: &[u8] = b"confirmation_l2d";
const LABEL_CONFIRMATION_D2L: &[u8] = b"confirmation_d2l";

/// Transcript schema used by a SAKE handshake.
///
/// The version is part of the protocol definition: both peers must agree on it out of band.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Version {
    /// Commits the dialer identity after the [Syn] signature. If the signature scheme lacks
    /// conservative exclusive ownership (it admits key substitution), a dialer can complete a
    /// handshake under a public key other than its own under which its [Syn] signature also
    /// verifies.
    V0,
    /// Commits both identities before every signature and uses injective transcript framing.
    V1,
    /// Uses the namespace and framing of [Version::V1]. Before the V1 fields, both peers commit
    /// mode `2`, the scheme byte and the [Names] in dialer-first order. The signatures bind both
    /// names to their roles and to the same registry entry.
    ///
    /// Each entry fixes the signature key type, KEM, transcript hasher and record protocol.
    ///
    /// ```text
    /// application namespace    separates applications or networks (arbitrary bytes)
    /// Version::V2(scheme)      separates entries within one application (1 byte)
    ///
    /// scheme    signature   KEM       transcript   records
    ///   0       Ed25519     X25519    BLAKE3       v1
    ///   1       ML-DSA      ML-KEM    SHA3-256     v1
    /// ```
    ///
    /// Assign each entry a distinct byte. Changing any primitive requires a new byte. Rotating a
    /// key within the same entry keeps its byte.
    V2(u8),
}

impl From<Version> for Mode {
    fn from(version: Version) -> Self {
        match version {
            Version::V0 => mode!(0),
            Version::V1 => mode!(1),
            Version::V2(_) => mode!(2),
        }
    }
}

impl Version {
    /// Returns the protocol namespace forked from the application namespace.
    ///
    /// V0 has its own namespace. Subsequent versions share the SAKE namespace and commit their
    /// mode before the handshake fields.
    const fn namespace(self) -> &'static [u8] {
        match self {
            Self::V0 => b"_COMMONWARE_CRYPTOGRAPHY_HANDSHAKE",
            Self::V1 | Self::V2(_) => b"_COMMONWARE_CRYPTOGRAPHY_SAKE",
        }
    }

    /// Returns the transcript framing used by this version.
    ///
    /// V0 framing is safe for [Version::V0] because the application namespace is summarized as a
    /// single packet before SAKE commits a fixed sequence of canonical encodings at fixed
    /// positions.
    const fn transcript(self) -> transcript::Version {
        match self {
            Self::V0 => transcript::Version::V0,
            Self::V1 | Self::V2(_) => transcript::Version::V1,
        }
    }

    /// Returns whether a peer's own identity is committed before it signs [Syn].
    const fn binds_identity_before_syn(self) -> bool {
        match self {
            Self::V0 => false,
            Self::V1 | Self::V2(_) => true,
        }
    }

    /// Returns whether a peer's own identity is committed before it signs [Syn], for the formal
    /// module.
    #[cfg(any(test, feature = "fuzz", lawful))]
    pub(super) const fn early(self) -> bool {
        self.binds_identity_before_syn()
    }

    /// Commits the scheme byte of [Version::V2] and then the names of the dialer and the
    /// listener, each as its own packet. Earlier versions commit nothing.
    fn commit_names(
        self,
        transcript: &mut Transcript<impl Hasher>,
        dialer: &[u8],
        listener: &[u8],
    ) {
        if let Self::V2(scheme) = self {
            transcript
                .commit(&[scheme][..])
                .commit(dialer)
                .commit(listener);
        }
    }

    /// Commits the scheme byte and peer names for the formal module.
    #[cfg(any(test, feature = "fuzz", lawful))]
    pub(super) fn commit_names_for_formal(
        self,
        transcript: &mut Transcript<impl Hasher>,
        dialer: &[u8],
        listener: &[u8],
    ) {
        self.commit_names(transcript, dialer, listener);
    }

    /// Returns the statement signed by the dialer and leaves both identities in the transcript.
    fn syn_summary(
        self,
        transcript: &mut Transcript<impl Hasher>,
        time_ms: u64,
        dialer: &impl PublicKey,
        listener: &impl PublicKey,
        ek: impl bytes::Buf,
    ) -> Summary {
        if self.binds_identity_before_syn() {
            return signed::commit_syn(transcript, time_ms, dialer, listener, ek).summarize();
        }

        // V0 covers the dialer key only from SynAck onward.
        let summary = transcript
            .commit(time_ms.encode())
            .commit(listener.encode())
            .commit(ek)
            .summarize();
        transcript.commit(dialer.encode());
        summary
    }
}

/// The names the two peers of one handshake go by, as one peer sees them: its own name and the
/// name of its peer.
///
/// A name is the bytes a caller dials, looks up, or files a peer under. It need not be the key
/// the peer signs with. [Version::V2] commits both names, and earlier versions ignore them.
///
/// Each peer passes its own name first. [dial_start] and [listen_start] know the role and commit
/// the dialer's name first:
///
/// ```text
///   role       passes                                         commits
///   dialer     Names::new(its own name, the name it dials)    local, then peer
///   listener   Names::new(its own name, the name claimed)     peer, then local
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Names<'a> {
    local: &'a [u8],
    peer: &'a [u8],
}

impl<'a> Names<'a> {
    /// Returns the names of a handshake in which the local peer goes by `local` and its peer by
    /// `peer`.
    pub const fn new(local: &'a [u8], peer: &'a [u8]) -> Self {
        Self { local, peer }
    }
}

/// First handshake message sent by the dialer.
/// Contains the dialer's timestamp, encapsulation key, and transcript signature.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct Syn<S: Signature, K: Kem = X25519> {
    time_ms: u64,
    ek: K::EncapsulationKey,
    sig: S,
}

impl<S: Signature, K: Kem> FixedSize for Syn<S, K> {
    const SIZE: usize = u64::SIZE + K::EncapsulationKey::SIZE + S::SIZE;
}

impl<S: Signature, K: Kem> Write for Syn<S, K> {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.time_ms.write(buf);
        self.ek.write(buf);
        self.sig.write(buf);
    }
}

impl<S: Signature, K: Kem> Read for Syn<S, K> {
    type Cfg = S::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            time_ms: ReadExt::read(buf)?,
            ek: ReadExt::read(buf)?,
            sig: Read::read_cfg(buf, cfg)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Signature, K: Kem> arbitrary::Arbitrary<'_> for Syn<S, K>
where
    S: for<'a> arbitrary::Arbitrary<'a>,
    K::EncapsulationKey: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            time_ms: u.arbitrary()?,
            ek: u.arbitrary()?,
            sig: u.arbitrary()?,
        })
    }
}

/// Second handshake message sent by the listener.
/// Contains the listener's timestamp, KEM ciphertext, transcript signature, and confirmation tag.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub struct SynAck<S: Signature, K: Kem = X25519> {
    time_ms: u64,
    ct: K::Ciphertext,
    sig: S,
    confirmation: Summary,
}

impl<S: Signature, K: Kem> FixedSize for SynAck<S, K> {
    const SIZE: usize = u64::SIZE + K::Ciphertext::SIZE + S::SIZE + Summary::SIZE;
}

impl<S: Signature, K: Kem> Write for SynAck<S, K> {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.time_ms.write(buf);
        self.ct.write(buf);
        self.sig.write(buf);
        self.confirmation.write(buf);
    }
}

impl<S: Signature, K: Kem> Read for SynAck<S, K> {
    type Cfg = S::Cfg;

    fn read_cfg(buf: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            time_ms: ReadExt::read(buf)?,
            ct: ReadExt::read(buf)?,
            sig: Read::read_cfg(buf, cfg)?,
            confirmation: ReadExt::read(buf)?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<S: Signature, K: Kem> arbitrary::Arbitrary<'_> for SynAck<S, K>
where
    S: for<'a> arbitrary::Arbitrary<'a>,
    K::Ciphertext: for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            time_ms: u.arbitrary()?,
            ct: u.arbitrary()?,
            sig: u.arbitrary()?,
            confirmation: u.arbitrary()?,
        })
    }
}

/// Third handshake message sent by the dialer.
/// Contains dialer's confirmation tag to complete the handshake.
#[cfg_attr(test, derive(PartialEq))]
#[cfg_attr(feature = "arbitrary", derive(Debug, arbitrary::Arbitrary))]
pub struct Ack {
    confirmation: Summary,
}

impl FixedSize for Ack {
    const SIZE: usize = Summary::SIZE;
}

impl Write for Ack {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.confirmation.write(buf);
    }
}

impl Read for Ack {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, CodecError> {
        Ok(Self {
            confirmation: ReadExt::read(buf)?,
        })
    }
}

/// State maintained by the dialer during handshake.
/// Retains the decapsulation key, peer identity, and protocol transcript.
pub struct DialState<P, K: Kem = X25519, H: Hasher = Blake3> {
    dk: K::DecapsulationKey,
    peer_identity: P,
    transcript: Transcript<H>,
    ok_timestamps: Range<u64>,
}

/// State maintained by the listener during handshake.
/// Retains the secret transcript until the dialer's confirmation is verified.
pub struct ListenState<H: Hasher = Blake3> {
    transcript: Transcript<H>,
}

/// Local inputs for starting a handshake. Both peers must agree on the namespace, [Version], KEM
/// `K` and transcript hasher `H`.
pub struct Context<S, P, K: Kem = X25519, H: Hasher = Blake3> {
    kem: PhantomData<fn() -> K>,
    version: Version,
    transcript: Transcript<H>,
    current_time: u64,
    ok_timestamps: Range<u64>,
    my_identity: S,
    peer_identity: P,
}

impl<S, P, K: Kem, H: Hasher> Context<S, P, K, H> {
    /// Creates a context from the application namespace, the local time, the accepted range of
    /// peer timestamps (both in milliseconds), the local signer, the expected peer identity, and
    /// the [Version].
    pub fn new(
        namespace: &[u8],
        current_time_ms: u64,
        ok_timestamps: Range<u64>,
        my_identity: S,
        peer_identity: P,
        version: Version,
    ) -> Self {
        let transcript = modes![version].map_or_else(
            || Transcript::<H>::new(namespace, version.transcript()).fork(version.namespace()),
            |modes| signed::start_transcript(namespace, version.namespace(), modes.encode()),
        );
        Self {
            kem: PhantomData,
            version,
            transcript,
            current_time: current_time_ms,
            ok_timestamps,
            my_identity,
            peer_identity,
        }
    }

    /// Returns the version, transcript, local time, accepted timestamps, local signer, and peer
    /// identity, for the formal module.
    #[cfg(any(test, feature = "fuzz", lawful))]
    pub(super) fn into_parts(self) -> (Version, Transcript<H>, u64, Range<u64>, S, P) {
        (
            self.version,
            self.transcript,
            self.current_time,
            self.ok_timestamps,
            self.my_identity,
            self.peer_identity,
        )
    }
}

// What the formal module needs of the messages and states above, whose fields stay private. It
// builds messages for the attacker and takes apart the outputs of the public steps.
#[cfg(any(test, feature = "fuzz", lawful))]
impl<S: Signature, K: Kem> Syn<S, K> {
    pub(super) const fn new(time_ms: u64, ek: K::EncapsulationKey, sig: S) -> Self {
        Self { time_ms, ek, sig }
    }

    pub(super) fn into_parts(self) -> (u64, K::EncapsulationKey, S) {
        (self.time_ms, self.ek, self.sig)
    }
}

#[cfg(any(test, feature = "fuzz", lawful))]
impl<S: Signature, K: Kem> SynAck<S, K> {
    pub(super) const fn new(
        time_ms: u64,
        ct: K::Ciphertext,
        sig: S,
        confirmation: Summary,
    ) -> Self {
        Self {
            time_ms,
            ct,
            sig,
            confirmation,
        }
    }

    pub(super) fn into_parts(self) -> (u64, K::Ciphertext, S, Summary) {
        (self.time_ms, self.ct, self.sig, self.confirmation)
    }
}

#[cfg(any(test, feature = "fuzz", lawful))]
impl Ack {
    pub(super) const fn new(confirmation: Summary) -> Self {
        Self { confirmation }
    }

    pub(super) const fn confirmation(&self) -> &Summary {
        &self.confirmation
    }
}

#[cfg(any(test, feature = "fuzz", lawful))]
impl<P, K: Kem, H: Hasher> DialState<P, K, H> {
    pub(super) const fn dk(&self) -> &K::DecapsulationKey {
        &self.dk
    }

    pub(super) const fn peer_identity(&self) -> &P {
        &self.peer_identity
    }

    pub(super) const fn transcript(&self) -> &Transcript<H> {
        &self.transcript
    }

    pub(super) const fn ok_timestamps(&self) -> &Range<u64> {
        &self.ok_timestamps
    }
}

#[cfg(any(test, feature = "fuzz", lawful))]
impl<H: Hasher> ListenState<H> {
    pub(super) const fn new(transcript: Transcript<H>) -> Self {
        Self { transcript }
    }

    pub(super) const fn transcript(&self) -> &Transcript<H> {
        &self.transcript
    }
}

/// Initiates a handshake as the dialer.
/// Returns the dialer state and the first message to send.
///
/// `names` holds the dialer's own name and the name it dials. [Version::V2] commits them, and
/// [Version::V0] and [Version::V1] ignore them.
pub fn dial_start<S: Signer, P: PublicKey, K: Kem, H: Hasher>(
    rng: impl CryptoRng,
    ctx: Context<S, P, K, H>,
    names: Names<'_>,
) -> (DialState<P, K, H>, Syn<S::Signature, K>) {
    let Context {
        version,
        current_time,
        ok_timestamps,
        my_identity,
        peer_identity,
        mut transcript,
        ..
    } = ctx;

    // Generate a fresh encapsulation key and commit the first handshake fields.
    let (dk, ek) = K::generate(rng);
    version.commit_names(&mut transcript, names.local, names.peer);
    let sig = version
        .syn_summary(
            &mut transcript,
            current_time,
            &my_identity.public_key(),
            &peer_identity,
            ek.encode(),
        )
        .sign(&my_identity);
    (
        DialState {
            dk,
            peer_identity,
            transcript,
            ok_timestamps,
        },
        Syn {
            time_ms: current_time,
            ek,
            sig,
        },
    )
}

/// Completes a handshake as the dialer.
/// Verifies the listener's [SynAck] and returns the [Ack] to send and the confirmed secret
/// transcript. The caller must send [Ack] before using the transcript for application data.
pub fn dial_end<P: PublicKey, K: Kem, H: Hasher>(
    state: DialState<P, K, H>,
    msg: SynAck<P::Signature, K>,
) -> Result<(Ack, Transcript<H>), Error> {
    let DialState {
        dk,
        peer_identity,
        mut transcript,
        ok_timestamps,
    } = state;

    // Check the listener's timestamp and verify its signature over the transcript.
    if !ok_timestamps.contains(&msg.time_ms) {
        return Err(Error::InvalidTimestamp(msg.time_ms, ok_timestamps));
    }
    if !signed::commit_syn_ack(&mut transcript, msg.time_ms, msg.ct.encode())
        .verify(&peer_identity, &msg.sig)
    {
        return Err(Error::InvalidSignature);
    }

    // Commit the shared secret, then derive the confirmations from the transcript.
    let Some(shared) = K::decapsulate(dk, &msg.ct) else {
        return Err(Error::InvalidEphemeralKey);
    };
    shared.expose(|secret| transcript.commit(secret.as_ref()));
    let confirmation_l2d = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();
    let confirmation_d2l = transcript.fork(LABEL_CONFIRMATION_D2L).summarize();

    // Accept the listener only if it derived the same transcript.
    if msg.confirmation != confirmation_l2d {
        return Err(Error::InvalidConfirmation);
    }

    Ok((
        Ack {
            confirmation: confirmation_d2l,
        },
        transcript,
    ))
}

/// Processes the first handshake message as the listener.
/// Verifies the dialer's [Syn] and returns the listener state and the [SynAck] to send.
///
/// `names` holds the listener's own name and the name the dialer claims. [Version::V2] commits
/// them, and [Version::V0] and [Version::V1] ignore them.
#[allow(clippy::type_complexity)]
pub fn listen_start<S: Signer, P: PublicKey, K: Kem, H: Hasher>(
    rng: impl CryptoRng,
    ctx: Context<S, P, K, H>,
    names: Names<'_>,
    msg: Syn<P::Signature, K>,
) -> Result<(ListenState<H>, SynAck<S::Signature, K>), Error> {
    let Context {
        version,
        current_time,
        my_identity,
        peer_identity,
        ok_timestamps,
        mut transcript,
        ..
    } = ctx;

    // Check the dialer's timestamp and commit the first handshake fields as the dialer did.
    if !ok_timestamps.contains(&msg.time_ms) {
        return Err(Error::InvalidTimestamp(msg.time_ms, ok_timestamps));
    }
    version.commit_names(&mut transcript, names.peer, names.local);
    if !version
        .syn_summary(
            &mut transcript,
            msg.time_ms,
            &peer_identity,
            &my_identity.public_key(),
            msg.ek.encode(),
        )
        .verify(&peer_identity, &msg.sig)
    {
        return Err(Error::InvalidSignature);
    }

    // Encapsulate a fresh secret and sign the listener's timestamp and ciphertext.
    let Some((ct, shared)) = K::encapsulate(rng, &msg.ek) else {
        return Err(Error::InvalidEphemeralKey);
    };
    let sig = signed::commit_syn_ack(&mut transcript, current_time, ct.encode()).sign(&my_identity);

    // Commit the shared secret and derive the confirmation the dialer must match.
    shared.expose(|secret| transcript.commit(secret.as_ref()));
    let confirmation_l2d = transcript.fork(LABEL_CONFIRMATION_L2D).summarize();

    Ok((
        ListenState { transcript },
        SynAck {
            time_ms: current_time,
            ct,
            sig,
            confirmation: confirmation_l2d,
        },
    ))
}

/// Completes the handshake as the listener.
/// Verifies the dialer's confirmation and returns the confirmed secret transcript.
pub fn listen_end<H: Hasher>(state: ListenState<H>, msg: Ack) -> Result<Transcript<H>, Error> {
    let confirmation_d2l = state.transcript.fork(LABEL_CONFIRMATION_D2L).summarize();
    if msg.confirmation != confirmation_d2l {
        return Err(Error::InvalidConfirmation);
    }

    Ok(state.transcript)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        Secret, Signer,
        ed25519::{self, PrivateKey},
        handshake::sake::{EphemeralPublicKey, SecretKey},
        secp256r1::standard,
    };
    use commonware_codec::{Codec, Copying, DecodeExt};
    use commonware_math::algebra::Random;
    use commonware_utils::{test_rng, union_unique};
    use p256::{
        AffinePoint, FieldBytes, ProjectivePoint, Scalar,
        elliptic_curve::{ops::Reduce, sec1::ToSec1Point as _},
    };
    use rstest::rstest;
    use sha2::{Digest, Sha256};

    const VERSIONS: [Version; 3] = [Version::V0, Version::V1, Version::V2(0)];

    /// Names a test dialer passes unless the test is about names.
    const DIALER_NAMES: Names<'static> = Names::new(b"dialer", b"listener");

    /// Names a test listener passes unless the test is about names.
    const LISTENER_NAMES: Names<'static> = Names::new(b"listener", b"dialer");

    fn test_encode_roundtrip<T: Codec<Cfg = ()> + PartialEq>(value: &T) {
        assert!(value == &<T as DecodeExt<_>>::decode(value.encode()).unwrap());
    }

    /// An X25519 public key followed by `N` tag bytes. Decoding rejects any other tag.
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Suffixed<const N: usize>(EphemeralPublicKey);

    impl<const N: usize> Suffixed<N> {
        /// Value of every tag byte.
        const TAG: u8 = 0xA5;
    }

    impl<const N: usize> Write for Suffixed<N> {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            self.0.write(buf);
            buf.put_bytes(Self::TAG, N);
        }
    }

    impl<const N: usize> FixedSize for Suffixed<N> {
        const SIZE: usize = EphemeralPublicKey::SIZE + N;
    }

    impl<const N: usize> Read for Suffixed<N> {
        type Cfg = ();

        fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
            let key = EphemeralPublicKey::read(buf)?;
            if <[u8; N]>::read(buf)? != [Self::TAG; N] {
                return Err(CodecError::Invalid("Suffixed", "invalid tag"));
            }
            Ok(Self(key))
        }
    }

    /// A KEM whose encapsulation key and ciphertext differ in size from each other and from
    /// [X25519]'s. Tests use it to check that SAKE takes its encodings from the KEM.
    ///
    /// ```text
    /// encapsulation key  [ X25519 key (32) | tag (1) ]
    /// ciphertext         [ X25519 key (32) | tag (2) ]
    /// ```
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Tagged;

    impl Kem for Tagged {
        type DecapsulationKey = SecretKey;
        type EncapsulationKey = Suffixed<1>;
        type Ciphertext = Suffixed<2>;
        type SharedSecret = <X25519 as Kem>::SharedSecret;

        fn generate(rng: impl CryptoRng) -> (SecretKey, Suffixed<1>) {
            let (dk, ek) = X25519::generate(rng);
            (dk, Suffixed(ek))
        }

        fn encapsulate(
            rng: impl CryptoRng,
            ek: &Suffixed<1>,
        ) -> Option<(Suffixed<2>, Secret<Self::SharedSecret>)> {
            let (ct, shared) = X25519::encapsulate(rng, &ek.0)?;
            Some((Suffixed(ct), shared))
        }

        fn decapsulate(dk: SecretKey, ct: &Suffixed<2>) -> Option<Secret<Self::SharedSecret>> {
            X25519::decapsulate(dk, &ct.0)
        }
    }

    /// Checks that [Syn] and [SynAck] take their sizes from the KEM's encodings and reject another
    /// KEM's.
    #[test]
    fn test_messages_follow_kem() {
        // Each message's size is its fixed fields plus the KEM's encoding.
        type Signature = ed25519::Signature;
        let fixed = u64::SIZE + Signature::SIZE;
        assert_eq!(Syn::<Signature>::SIZE, fixed + 32);
        assert_eq!(Syn::<Signature, Tagged>::SIZE, fixed + 33);
        assert_eq!(SynAck::<Signature>::SIZE, fixed + 32 + Summary::SIZE);
        assert_eq!(
            SynAck::<Signature, Tagged>::SIZE,
            fixed + 34 + Summary::SIZE
        );

        // An X25519 `Syn` is one byte short of a `Tagged` `Syn` and fails to decode as one.
        let mut rng = test_rng();
        let dialer = PrivateKey::random(&mut rng);
        let listener = PrivateKey::random(&mut rng);
        let (_, syn) = dial_start(
            &mut rng,
            Context::<_, _, X25519>::new(
                b"test_namespace",
                0,
                0..1,
                dialer.clone(),
                listener.public_key(),
                Version::V1,
            ),
            DIALER_NAMES,
        );
        assert!(
            Syn::<Signature, Tagged>::decode(syn.encode()).is_err(),
            "an X25519 Syn must not decode as a Tagged Syn"
        );

        // An X25519 `SynAck` is two bytes short of a `Tagged` `SynAck` and fails to decode as one.
        let (_, syn_ack) = listen_start(
            &mut rng,
            Context::<_, _, X25519>::new(
                b"test_namespace",
                0,
                0..1,
                listener,
                dialer.public_key(),
                Version::V1,
            ),
            LISTENER_NAMES,
            syn,
        )
        .unwrap();
        assert!(
            SynAck::<Signature, Tagged>::decode(syn_ack.encode()).is_err(),
            "an X25519 SynAck must not decode as a Tagged SynAck"
        );
    }

    /// Completes a handshake under each [Version] and checks that both peers return the same
    /// transcript.
    #[rstest]
    #[case(X25519)]
    #[case(Tagged)]
    fn test_can_setup<K: Kem + PartialEq>(#[case] _kem: K) -> Result<(), Error> {
        for version in VERSIONS {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);

            // Run the three-message handshake and check each message round-trips through its codec.
            let (d_state, msg1) = dial_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer_crypto.clone(),
                    listener_crypto.public_key(),
                    version,
                ),
                DIALER_NAMES,
            );
            test_encode_roundtrip(&msg1);
            let (l_state, msg2) = listen_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    listener_crypto,
                    dialer_crypto.public_key(),
                    version,
                ),
                LISTENER_NAMES,
                msg1,
            )?;
            test_encode_roundtrip(&msg2);
            let (msg3, dialer) = dial_end(d_state, msg2)?;
            test_encode_roundtrip(&msg3);
            let listener = listen_end(l_state, msg3)?;
            assert_eq!(dialer.summarize(), listener.summarize());
        }

        Ok(())
    }

    /// Rejects a [SynAck] or [Ack] whose confirmation does not match the transcript.
    #[rstest]
    #[case(X25519)]
    #[case(Tagged)]
    fn test_mismatched_confirmation_fails<K: Kem>(#[case] _kem: K) {
        for version in VERSIONS {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);
            let wrong = Transcript::<Blake3>::new(b"wrong", version.transcript()).summarize();
            let start = |rng: &mut _| {
                let (d_state, msg1) = dial_start(
                    &mut *rng,
                    Context::<_, _, K>::new(
                        b"test_namespace",
                        0,
                        0..1,
                        dialer_crypto.clone(),
                        listener_crypto.public_key(),
                        version,
                    ),
                    DIALER_NAMES,
                );
                let (l_state, msg2) = listen_start(
                    &mut *rng,
                    Context::<_, _, K>::new(
                        b"test_namespace",
                        0,
                        0..1,
                        listener_crypto.clone(),
                        dialer_crypto.public_key(),
                        version,
                    ),
                    LISTENER_NAMES,
                    msg1,
                )
                .unwrap();
                (d_state, l_state, msg2)
            };

            // The dialer rejects a SynAck carrying the wrong confirmation.
            let (d_state, _, mut msg2) = start(&mut rng);
            msg2.confirmation = wrong;
            assert!(matches!(
                dial_end(d_state, msg2),
                Err(Error::InvalidConfirmation)
            ));

            // The listener rejects an Ack carrying the wrong confirmation.
            let (d_state, l_state, msg2) = start(&mut rng);
            let (mut msg3, _) = dial_end(d_state, msg2).unwrap();
            msg3.confirmation = wrong;
            assert!(matches!(
                listen_end(l_state, msg3),
                Err(Error::InvalidConfirmation)
            ));
        }
    }

    /// Rejects a [Syn] signed under a different application namespace.
    #[rstest]
    #[case(X25519)]
    #[case(Tagged)]
    fn test_mismatched_namespace_fails<K: Kem>(#[case] _kem: K) {
        for version in VERSIONS {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);

            let (_, msg1) = dial_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"namespace_a",
                    0,
                    0..1,
                    dialer_crypto.clone(),
                    listener_crypto.public_key(),
                    version,
                ),
                DIALER_NAMES,
            );

            let result = listen_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"namespace_b",
                    0,
                    0..1,
                    listener_crypto,
                    dialer_crypto.public_key(),
                    version,
                ),
                LISTENER_NAMES,
                msg1,
            );

            assert!(matches!(result, Err(Error::InvalidSignature)));
        }
    }

    /// Rejects a [Syn] from a dialer running a different [Version].
    #[rstest]
    #[case(X25519)]
    #[case(Tagged)]
    fn test_mismatched_version_fails<K: Kem>(#[case] _kem: K) {
        let pairs = VERSIONS.into_iter().flat_map(|dialer| {
            VERSIONS
                .into_iter()
                .filter(move |listener| *listener != dialer)
                .map(move |listener| (dialer, listener))
        });
        for (dialer_version, listener_version) in pairs {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);

            let (_, msg1) = dial_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer_crypto.clone(),
                    listener_crypto.public_key(),
                    dialer_version,
                ),
                DIALER_NAMES,
            );

            let result = listen_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    listener_crypto,
                    dialer_crypto.public_key(),
                    listener_version,
                ),
                LISTENER_NAMES,
                msg1,
            );

            assert!(matches!(result, Err(Error::InvalidSignature)));
        }
    }

    /// Runs a handshake in which the dialer and the listener each pass the names as they see them,
    /// as (own name, peer name). Returns every message and the summary of the transcript both
    /// peers hold, or the error of `listen_start`. Once the listener accepts the [Syn], the rest
    /// of the handshake must complete.
    fn exchange(
        version: Version,
        dialer: (&str, &str),
        listener: (&str, &str),
    ) -> Result<(Vec<u8>, Summary), Error> {
        let mut rng = test_rng();
        let dialer_crypto = PrivateKey::random(&mut rng);
        let listener_crypto = PrivateKey::random(&mut rng);
        let (d_state, syn) = dial_start(
            &mut rng,
            Context::<_, _, X25519>::new(
                b"test_namespace",
                0,
                0..1,
                dialer_crypto.clone(),
                listener_crypto.public_key(),
                version,
            ),
            Names::new(dialer.0.as_bytes(), dialer.1.as_bytes()),
        );
        let mut messages = syn.encode().to_vec();
        let (l_state, syn_ack) = listen_start(
            &mut rng,
            Context::<_, _, X25519>::new(
                b"test_namespace",
                0,
                0..1,
                listener_crypto,
                dialer_crypto.public_key(),
                version,
            ),
            Names::new(listener.0.as_bytes(), listener.1.as_bytes()),
            syn,
        )?;
        messages.extend(syn_ack.encode());
        let (ack, dialed) =
            dial_end(d_state, syn_ack).expect("the dialer must accept the listener's SynAck");
        messages.extend(ack.encode());
        let listened = listen_end(l_state, ack).expect("the listener must accept the dialer's Ack");
        assert_eq!(dialed.summarize(), listened.summarize());
        Ok((messages, dialed.summarize()))
    }

    /// Checks that V2 completes when the peers agree on the ordered dialer and listener names. A
    /// disagreement on either name, or distinct names swapped at one end, fails the listener's
    /// signature check.
    #[rstest]
    #[case::same(("d", "l"), ("l", "d"), true)]
    #[case::empty(("", ""), ("", ""), true)]
    #[case::listener_goes_by_another_name(("d", "l"), ("x", "d"), false)]
    #[case::listener_expects_another_dialer(("d", "l"), ("l", "x"), false)]
    #[case::dialer_goes_by_another_name(("x", "l"), ("l", "d"), false)]
    #[case::dialer_dials_another_name(("d", "x"), ("l", "d"), false)]
    #[case::listener_swaps_the_pair(("d", "l"), ("d", "l"), false)]
    #[case::dialer_swaps_the_pair(("l", "d"), ("l", "d"), false)]
    #[case::shifted(("ab", "c"), ("bc", "a"), false)]
    fn test_v2_binds_names(
        #[case] dialer: (&str, &str),
        #[case] listener: (&str, &str),
        #[case] completes: bool,
    ) {
        let result = exchange(Version::V2(0), dialer, listener);
        if completes {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::InvalidSignature)));
        }
    }

    /// Checks that V0 and V1 produce the same messages and transcript whatever names the peers
    /// supply, and that V2 does not.
    #[test]
    fn test_only_v2_depends_on_names() {
        for version in VERSIONS {
            let one = exchange(version, ("d", "l"), ("l", "d")).unwrap();
            let other = match version {
                Version::V0 | Version::V1 => exchange(version, ("a", "b"), ("c", "e")),
                Version::V2(_) => exchange(version, ("a", "b"), ("b", "a")),
            }
            .unwrap();
            if matches!(version, Version::V2(_)) {
                assert_ne!(one.0, other.0, "V2 messages must depend on the names");
                assert_ne!(one.1, other.1, "the V2 transcript must depend on the names");
            } else {
                assert_eq!(one, other, "{version:?}");
            }
        }
    }

    /// Checks that V2 completes only between peers that run the same scheme byte.
    #[test]
    fn test_v2_binds_the_scheme() {
        for (dialer_scheme, listener_scheme) in [(1, 1), (1, 2)] {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);
            let (_, syn) = dial_start(
                &mut rng,
                Context::<_, _, X25519>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer_crypto.clone(),
                    listener_crypto.public_key(),
                    Version::V2(dialer_scheme),
                ),
                DIALER_NAMES,
            );
            let result = listen_start(
                &mut rng,
                Context::<_, _, X25519>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    listener_crypto,
                    dialer_crypto.public_key(),
                    Version::V2(listener_scheme),
                ),
                LISTENER_NAMES,
                syn,
            );
            if dialer_scheme == listener_scheme {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::InvalidSignature)));
            }
        }
    }

    /// Checks that a V2 [Syn] with empty names does not pass as a V1 [Syn].
    #[test]
    fn test_v2_with_empty_names_is_not_v1() {
        let mut rng = test_rng();
        let dialer_crypto = PrivateKey::random(&mut rng);
        let listener_crypto = PrivateKey::random(&mut rng);
        let empty = Names::new(b"", b"");
        let (_, syn) = dial_start(
            &mut rng,
            Context::<_, _, X25519>::new(
                b"test_namespace",
                0,
                0..1,
                dialer_crypto.clone(),
                listener_crypto.public_key(),
                Version::V2(0),
            ),
            empty,
        );
        let result = listen_start(
            &mut rng,
            Context::<_, _, X25519>::new(
                b"test_namespace",
                0,
                0..1,
                listener_crypto,
                dialer_crypto.public_key(),
                Version::V1,
            ),
            empty,
            syn,
        );
        assert!(matches!(result, Err(Error::InvalidSignature)));
    }

    /// Rejects a [Syn] when the listener expects a different dialer identity.
    #[rstest]
    #[case(X25519)]
    #[case(Tagged)]
    fn test_mismatched_dialer_identity_fails<K: Kem>(#[case] _kem: K) {
        for version in VERSIONS {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);
            let impostor_crypto = PrivateKey::random(&mut rng);

            let (_, msg1) = dial_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer_crypto,
                    listener_crypto.public_key(),
                    version,
                ),
                DIALER_NAMES,
            );

            let result = listen_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    listener_crypto,
                    impostor_crypto.public_key(),
                    version,
                ),
                LISTENER_NAMES,
                msg1,
            );

            assert!(matches!(result, Err(Error::InvalidSignature)));
        }
    }

    /// Reconstructs the transcript a listener verifies a [Syn] against, with the dialer identity
    /// included or omitted before the encapsulation key. Under V2 it commits the scheme byte and
    /// then the names of [DIALER_NAMES], packet by packet, dialer first.
    fn syn_transcript<P: PublicKey, K: Kem>(
        version: Version,
        syn: &Syn<P::Signature, K>,
        listener: &P,
        dialer: Option<&P>,
    ) -> Transcript {
        let mut transcript =
            Transcript::new(b"test_namespace", version.transcript()).fork(version.namespace());
        match version {
            Version::V0 => {}
            Version::V1 => {
                transcript.commit(&[1][..]);
            }
            Version::V2(scheme) => {
                transcript
                    .commit(&[2][..])
                    .commit(&[scheme][..])
                    .commit(&b"dialer"[..])
                    .commit(&b"listener"[..]);
            }
        }
        transcript
            .commit(syn.time_ms.encode())
            .commit(listener.encode());
        if let Some(dialer) = dialer {
            transcript.commit(dialer.encode());
        }
        transcript.commit(syn.ek.encode());
        transcript
    }

    /// Checks that a V1 or V2 [Syn] signature covers the dialer identity and that a V0 [Syn]
    /// signature omits it. The V2 signature also covers both names, in the order the
    /// reconstruction commits them.
    #[test]
    fn test_syn_signature_dialer_identity() {
        for (version, covers) in [
            (Version::V0, false),
            (Version::V1, true),
            (Version::V2(0), true),
            (Version::V2(7), true),
        ] {
            let mut rng = test_rng();
            let dialer_crypto = PrivateKey::random(&mut rng);
            let listener_crypto = PrivateKey::random(&mut rng);
            let dialer = dialer_crypto.public_key();
            let listener = listener_crypto.public_key();

            let (_, syn) = dial_start(
                &mut rng,
                Context::<_, _, X25519>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer_crypto,
                    listener.clone(),
                    version,
                ),
                DIALER_NAMES,
            );

            // The signature verifies only over the transcript layout of its version.
            let with = syn_transcript(version, &syn, &listener, Some(&dialer));
            let without = syn_transcript(version, &syn, &listener, None);
            assert_eq!(with.verify(&dialer, &syn.sig), covers, "{version:?}");
            assert_eq!(without.verify(&dialer, &syn.sig), !covers, "{version:?}");
        }
    }

    /// Checks that the dialer rejects a [SynAck] whose ciphertext it decapsulates to another
    /// secret than the listener committed.
    #[rstest]
    #[case(X25519)]
    #[case(Tagged)]
    fn test_changed_secret_confirmation<K: Kem>(#[case] _kem: K) {
        for version in VERSIONS {
            let mut rng = test_rng();
            let dialer = PrivateKey::random(&mut rng);
            let listener = PrivateKey::random(&mut rng);

            // The listener answers a valid [Syn] with a signature and a confirmation over the
            // secret it encapsulated.
            let (state, syn) = dial_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer.clone(),
                    listener.public_key(),
                    version,
                ),
                DIALER_NAMES,
            );
            let (_, syn_ack) = listen_start(
                &mut rng,
                Context::<_, _, K>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    listener,
                    dialer.public_key(),
                    version,
                ),
                LISTENER_NAMES,
                syn,
            )
            .unwrap();

            // The dialer decapsulates with a key the ciphertext was not made for. It accepts the
            // signature and rejects the confirmation.
            let state = DialState {
                dk: K::generate(&mut rng).0,
                ..state
            };
            assert!(
                matches!(dial_end(state, syn_ack), Err(Error::InvalidConfirmation)),
                "{version:?}: a dialer must reject a confirmation over another shared secret"
            );
        }
    }

    /// Derives the second public key under which an ECDSA signature over `summary` verifies.
    ///
    /// Replacing the signature's nonce point `R` with `-R` yields `Q' = -Q - 2 e r^-1 G`.
    fn substitute(
        key: &standard::PublicKey,
        summary: &Summary,
        sig: &standard::Signature,
    ) -> standard::PublicKey {
        // Transcript signatures use an empty namespace, so the signed payload is the summary
        // behind a zero-length namespace prefix.
        let payload = union_unique(b"", summary.as_ref());
        let hash: [u8; 32] = Sha256::digest(&payload).into();
        let e = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(hash));
        let sig = p256::ecdsa::Signature::from_slice(&sig.encode()).unwrap();
        let r: Scalar = *sig.r();
        let r_inv = r.invert().unwrap();
        let q = p256::PublicKey::from_sec1_bytes(&key.encode())
            .unwrap()
            .to_projective();
        let derived: AffinePoint = (-q - ProjectivePoint::GENERATOR * (e * r_inv).double()).into();
        standard::PublicKey::decode(Copying(derived.to_sec1_point(true).as_bytes())).unwrap()
    }

    /// V1 rejects a [Syn] whose signature verifies under a derived identity.
    ///
    /// Some signature schemes let anyone derive a second public key under which an existing
    /// signature verifies. Under V0 the [Syn] signature does not cover the dialer identity, so a
    /// dialer that signs with its own key can complete the handshake while claiming the derived
    /// key. V1 and V2 commit the dialer identity before signing, so the claim fails verification.
    #[test]
    fn test_v1_rejects_derived_identity() {
        for version in VERSIONS {
            let mut rng = test_rng();
            let dialer = standard::PrivateKey::random(&mut rng);
            let listener = standard::PrivateKey::random(&mut rng);

            // The dialer signs a Syn with its own key.
            let (state, syn) = dial_start(
                &mut rng,
                Context::<_, _, X25519>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    dialer.clone(),
                    listener.public_key(),
                    version,
                ),
                DIALER_NAMES,
            );

            // It derives a second identity under which that signature verifies and claims it.
            let (dialer_key, listener_key) = (dialer.public_key(), listener.public_key());
            let signed = syn_transcript(
                version,
                &syn,
                &listener_key,
                version.binds_identity_before_syn().then_some(&dialer_key),
            )
            .summarize();
            let derived = substitute(&dialer_key, &signed, &syn.sig);
            assert_ne!(derived, dialer_key);
            assert!(signed.verify(&derived, &syn.sig));

            // Rebuild the dialer transcript with the derived identity in its V0 position.
            let mut claimed = syn_transcript(version, &syn, &listener_key, None);
            claimed.commit(derived.encode());
            let result = listen_start(
                &mut rng,
                Context::<_, _, X25519>::new(
                    b"test_namespace",
                    0,
                    0..1,
                    listener,
                    derived,
                    version,
                ),
                LISTENER_NAMES,
                syn,
            );

            // V1 and V2 fail the [Syn] signature check because the signature covers the real
            // dialer identity.
            if version != Version::V0 {
                assert!(matches!(result, Err(Error::InvalidSignature)));
                continue;
            }

            // Under V0 the dialer finishes the exchange under the derived identity.
            let (listen_state, syn_ack) = result.unwrap();
            let state = DialState {
                transcript: claimed,
                ..state
            };
            let (ack, dialer) = dial_end(state, syn_ack).unwrap();
            let listener = listen_end(listen_state, ack).unwrap();
            assert_eq!(dialer.summarize(), listener.summarize());
        }
    }
}
