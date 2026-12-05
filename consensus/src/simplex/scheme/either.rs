//! Hold the certificates of two [Scheme](certificate::Scheme)s in one scheme type.
//!
//! A network may change its certificate scheme from one epoch to the next. It then keeps
//! certificates of more than one kind: in storage, in what it serves to peers that sync, and in
//! what consensus produces next. [Scheme] lets one consumer of certificates, such as marshal, hold
//! them all. Its certificate is the certificate of either scheme with no byte added, so everything
//! already stored or sent stays valid. Three or more schemes nest: `Scheme<Scheme<A, B>, C>`.
//!
//! # Choosing the scheme
//!
//! Nothing in a certificate says which scheme produced it, and two schemes can share an encoding
//! prefix. The epoch does. Every notarization and finalization encodes its proposal, and with it
//! the epoch, before the certificate.
//!
//! ```text
//!   [ round: epoch, view ][ parent ][ payload ][ certificate ]
//!            |                                       ^
//!            +--> Selector::side(epoch) --> Left or Right
//! ```
//!
//! The application implements [Selector] to name the scheme of each epoch, in the way it
//! implements [Epocher](crate::types::Epocher) to name the epoch of each height. Any epoch may
//! use either scheme.
//!
//! A selector must answer for every epoch whose certificates may still be read, must give the same
//! answer for an epoch every time, and must agree with the selector of every other participant. It
//! answers `None` for an epoch whose scheme is not decided yet, and a [Provider] then has neither
//! a scheme nor a decoder for that epoch. An application names an epoch before it stores a
//! certificate of that epoch. [Schedule] is a selector an application extends as epochs are
//! decided.
//!
//! # Voting
//!
//! A [Scheme] verifies certificates and never signs. Its [Signature] has no values, since the
//! two schemes may sign with different sizes. Each epoch runs consensus on its own scheme, and
//! a certificate of that epoch enters this type as [Certificate::Left] or [Certificate::Right].

use crate::{
    simplex::{scheme::Native, types::Subject},
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, EncodeSize, Error, FixedSize, Read, Write, types::lazy::Lazy};
use commonware_cryptography::{
    Digest,
    certificate::{self, AssemblyError, Attestation, Membership, Scoped, Verification, Verifier},
};
use commonware_parallel::Strategy;
use commonware_utils::{N3f1, iter::NonEmpty, ordered::Set, sync::RwLock};
use rand_core::CryptoRng;
use std::{any::Any, collections::BTreeMap, fmt::Debug, sync::Arc};

/// One of the two schemes of a [Scheme].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The first scheme.
    Left,
    /// The second scheme.
    Right,
}

/// Names the scheme each epoch uses.
///
/// Participants must agree on this mapping, and the side of an epoch never changes. A
/// [Provider](certificate::Provider) may forget the keys of an old epoch, but a selector must
/// still answer for every epoch whose certificates may be read from storage.
pub trait Selector: Debug + Send + Sync + 'static {
    /// Returns the scheme `epoch` uses, or `None` if it is not known.
    fn side(&self, epoch: Epoch) -> Option<Side>;
}

/// A [Selector] the application extends as the scheme of each epoch is decided.
///
/// It names an epoch only once the application sets it, so its answer for an epoch never
/// changes:
///
/// ```text
///   epoch            0      1      2      3
///   Schedule::new()  -      -      -      -
///   set(0, Left)     Left   -      -      -
///   set(1, Left)     Left   Left   -      -
///   set(2, Right)    Left   Left   Right  -
/// ```
///
/// Clones share one schedule. On restart the application sets the same entries again before any
/// stored certificate is read.
#[derive(Clone, Debug, Default)]
pub struct Schedule(Arc<RwLock<BTreeMap<Epoch, Side>>>);

impl Schedule {
    /// Returns a schedule that names no epoch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `epoch` uses `side`.
    ///
    /// # Panics
    ///
    /// Panics if the schedule already names the other side for `epoch`.
    pub fn set(&self, epoch: Epoch, side: Side) {
        let named = *self.0.write().entry(epoch).or_insert(side);
        assert_eq!(
            named, side,
            "schedule must not change the side for epoch {epoch}"
        );
    }
}

impl Selector for Schedule {
    fn side(&self, epoch: Epoch) -> Option<Side> {
        self.0.read().get(&epoch).copied()
    }
}

/// The scheme of one epoch: either `A` or `B`.
#[derive(Debug)]
pub enum Scheme<A, B> {
    /// The epoch uses the first scheme.
    Left(Arc<A>),
    /// The epoch uses the second scheme.
    Right(Arc<B>),
}

// Manual implementation avoids the `Clone` bounds a derive would add.
impl<A, B> Clone for Scheme<A, B> {
    fn clone(&self) -> Self {
        match self {
            Self::Left(scheme) => Self::Left(scheme.clone()),
            Self::Right(scheme) => Self::Right(scheme.clone()),
        }
    }
}

/// A certificate of either scheme, encoded exactly as that scheme encodes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Certificate<A, B> {
    /// A certificate of the first scheme.
    Left(A),
    /// A certificate of the second scheme.
    Right(B),
}

impl<A: Write, B: Write> Write for Certificate<A, B> {
    fn write(&self, writer: &mut impl BufMut) {
        match self {
            Self::Left(certificate) => certificate.write(writer),
            Self::Right(certificate) => certificate.write(writer),
        }
    }
}

impl<A: EncodeSize, B: EncodeSize> EncodeSize for Certificate<A, B> {
    fn encode_size(&self) -> usize {
        match self {
            Self::Left(certificate) => certificate.encode_size(),
            Self::Right(certificate) => certificate.encode_size(),
        }
    }
}

/// How to decode a [Certificate].
#[derive(Clone, Debug)]
pub enum Config<A, B> {
    /// Decode a certificate of the first scheme.
    Left(A),
    /// Decode a certificate of the second scheme.
    Right(B),
    /// Decode the certificate of an epoch, once [Verifier::certificate_codec_config_scoped]
    /// resolves it through the selector.
    Select {
        /// Names the scheme of each epoch.
        selector: Arc<dyn Selector>,
        /// Configuration of the first scheme.
        left: A,
        /// Configuration of the second scheme.
        right: B,
    },
    /// Decode nothing. Returned where no selector is known.
    Unresolved,
}

impl<A: Read, B: Read> Read for Certificate<A, B> {
    type Cfg = Config<A::Cfg, B::Cfg>;

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        match cfg {
            Config::Left(cfg) => A::read_cfg(reader, cfg).map(Self::Left),
            Config::Right(cfg) => B::read_cfg(reader, cfg).map(Self::Right),
            Config::Select { .. } | Config::Unresolved => Err(Error::Invalid(
                "consensus::simplex::scheme::either::Certificate",
                "Scheme of the certificate is not resolved",
            )),
        }
    }
}

/// The signature of a scheme that never signs. It has no values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signature {}

impl Write for Signature {
    fn write(&self, _: &mut impl BufMut) {
        match *self {}
    }
}

impl FixedSize for Signature {
    const SIZE: usize = 0;
}

impl Read for Signature {
    type Cfg = ();

    fn read_cfg(_: &mut impl Buf, _: &Self::Cfg) -> Result<Self, Error> {
        Err(Error::Invalid(
            "consensus::simplex::scheme::either::Signature",
            "Scheme does not sign",
        ))
    }
}

impl<A, B> Verifier for Scheme<A, B>
where
    A: Native<Faults = N3f1>,
    B: Native<Faults = N3f1, PublicKey = A::PublicKey>,
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type PublicKey = A::PublicKey;
    type Certificate = Certificate<A::Certificate, B::Certificate>;

    fn verify_certificate<R, D>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        // A certificate of the other scheme cannot belong to this epoch.
        match (self, certificate) {
            (Self::Left(scheme), Certificate::Left(certificate)) => {
                scheme.verify_certificate(rng, A::subject(subject), certificate, strategy)
            }
            (Self::Right(scheme), Certificate::Right(certificate)) => {
                scheme.verify_certificate(rng, B::subject(subject), certificate, strategy)
            }
            _ => false,
        }
    }

    fn verify_certificates<'a, R, D, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
        I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
    {
        // Hand the whole batch to the epoch's scheme, so it can verify the batch at once.
        match self {
            Self::Left(scheme) => {
                let mut batch = Vec::new();
                for (subject, certificate) in certificates {
                    let Certificate::Left(certificate) = certificate else {
                        return false;
                    };
                    batch.push((A::subject(subject), certificate));
                }
                let batch = NonEmpty::try_new(batch.into_iter())
                    .expect("certificate batch must not be empty");
                scheme.verify_certificates(rng, batch, strategy)
            }
            Self::Right(scheme) => {
                let mut batch = Vec::new();
                for (subject, certificate) in certificates {
                    let Certificate::Right(certificate) = certificate else {
                        return false;
                    };
                    batch.push((B::subject(subject), certificate));
                }
                let batch = NonEmpty::try_new(batch.into_iter())
                    .expect("certificate batch must not be empty");
                scheme.verify_certificates(rng, batch, strategy)
            }
        }
    }

    fn is_batchable() -> bool {
        A::is_batchable() && B::is_batchable()
    }

    fn max_certificate_size(participants: u32) -> usize {
        A::max_certificate_size(participants).max(B::max_certificate_size(participants))
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        match self {
            Self::Left(scheme) => Config::Left(scheme.certificate_codec_config()),
            Self::Right(scheme) => Config::Right(scheme.certificate_codec_config()),
        }
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        Config::Unresolved
    }

    fn certificate_codec_config_scoped<T: 'static>(
        cfg: &<Self::Certificate as Read>::Cfg,
        scope: &T,
    ) -> <Self::Certificate as Read>::Cfg {
        // Resolve the side of the epoch, then let that side resolve its own configuration. Nested
        // schemes pick among more than two this way.
        match cfg {
            Config::Left(left) => Config::Left(A::certificate_codec_config_scoped(left, scope)),
            Config::Right(right) => Config::Right(B::certificate_codec_config_scoped(right, scope)),
            Config::Select {
                selector,
                left,
                right,
            } => {
                let epoch = (scope as &dyn Any).downcast_ref::<Epoch>();
                match epoch.and_then(|epoch| selector.side(*epoch)) {
                    Some(Side::Left) => {
                        Config::Left(A::certificate_codec_config_scoped(left, scope))
                    }
                    Some(Side::Right) => {
                        Config::Right(B::certificate_codec_config_scoped(right, scope))
                    }
                    None => cfg.clone(),
                }
            }
            Config::Unresolved => Config::Unresolved,
        }
    }
}

impl<A, B> certificate::Scheme for Scheme<A, B>
where
    A: Native<Faults = N3f1>,
    B: Native<Faults = N3f1, PublicKey = A::PublicKey>,
{
    type Signature = Signature;

    fn read_signature(reader: &mut impl Buf) -> Result<Lazy<Self::Signature>, Error> {
        // Defer decoding for fixed-size signatures.
        Lazy::read_cfg(reader, &())
    }

    fn me(&self) -> Option<Membership> {
        match self {
            Self::Left(scheme) => scheme.me(),
            Self::Right(scheme) => scheme.me(),
        }
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        match self {
            Self::Left(scheme) => scheme.participants(),
            Self::Right(scheme) => scheme.participants(),
        }
    }

    fn sign<D: Digest>(&self, _: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        None
    }

    fn verify_attestation<R, D>(
        &self,
        _: &mut R,
        _: Self::Subject<'_, D>,
        _: &Attestation<Self>,
        _: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        false
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        _: &mut R,
        _: Self::Subject<'_, D>,
        pending: I,
        _: J,
        _: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        let invalid = pending
            .into_iter()
            .map(|attestation| attestation.signer)
            .collect();
        Err(Verification::new(Vec::new(), invalid))
    }

    fn assemble<I>(
        &self,
        _: NonEmpty<I>,
        _: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        Err(AssemblyError::RecoveryFailed)
    }

    fn is_attributable() -> bool {
        A::is_attributable() && B::is_attributable()
    }
}

impl<A, B> Native for Scheme<A, B>
where
    A: Native<Faults = N3f1>,
    B: Native<Faults = N3f1, PublicKey = A::PublicKey>,
{
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

/// Provides `PA`'s scheme for the epochs a [Selector] names [Side::Left] and `PB`'s for the
/// epochs it names [Side::Right].
#[derive(Clone, Debug)]
pub struct Provider<PA, PB> {
    selector: Arc<dyn Selector>,
    left: PA,
    right: PB,
}

impl<PA, PB> Provider<PA, PB> {
    /// Returns a provider that asks `selector` which of `left` and `right` serves an epoch.
    pub fn new(selector: impl Selector, left: PA, right: PB) -> Self {
        Self {
            selector: Arc::new(selector),
            left,
            right,
        }
    }
}

impl<PA, PB> certificate::Provider for Provider<PA, PB>
where
    PA: certificate::Provider<Scope = Epoch>,
    PB: certificate::Provider<Scope = Epoch>,
    PA::Scheme: Native<Faults = N3f1>,
    PB::Scheme: Native<Faults = N3f1, PublicKey = <PA::Scheme as Verifier>::PublicKey>,
{
    type Scope = Epoch;
    type Scheme = Scheme<PA::Scheme, PB::Scheme>;

    fn scoped(&self, epoch: Epoch) -> Option<Scoped<Self::Scheme>> {
        Some(match self.selector.side(epoch)? {
            Side::Left => self.left.scoped(epoch)?.map(Scheme::Left),
            Side::Right => self.right.scoped(epoch)?.map(Scheme::Right),
        })
    }

    fn scheme(&self, epoch: Epoch) -> Option<Arc<Self::Scheme>> {
        Some(Arc::new(match self.selector.side(epoch)? {
            Side::Left => Scheme::Left(self.left.scheme(epoch)?),
            Side::Right => Scheme::Right(self.right.scheme(epoch)?),
        }))
    }

    fn certificate_codec_config_unbounded(
        &self,
    ) -> <<Self::Scheme as Verifier>::Certificate as Read>::Cfg {
        // Each side supplies its own configuration, so a side that is itself a provider of two
        // schemes resolves through its own selector.
        Config::Select {
            selector: self.selector.clone(),
            left: self.left.certificate_codec_config_unbounded(),
            right: self.right.certificate_codec_config_unbounded(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        simplex::{
            scheme::{
                bls12381_multisig, bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519,
            },
            types::{Finalization, Finalize, Notarization, Notarize, Proposal},
        },
        types::{Round, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Hasher as _, Sha256,
        bls12381::primitives::variant::MinPk,
        certificate::{ConstantProvider, Provider as _, Scheme as _, mocks::Fixture},
        ed25519::PublicKey,
        sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};
    use rstest::rstest;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    const NAMESPACE: &[u8] = b"either";

    /// First scheme of the tests. Its certificates start with a signer bitmap.
    type Ed25519 = ed25519::Scheme;

    /// Second scheme of the tests. Its certificates start with the same signer bitmap, so their
    /// bytes alone do not tell the two schemes apart.
    type Multisig = bls12381_multisig::Scheme<PublicKey, MinPk>;

    type Both = Scheme<Ed25519, Multisig>;

    /// Third scheme of the tests, for a scheme of a scheme.
    type Threshold = bls12381_threshold_vrf::Scheme<PublicKey, MinPk>;

    /// Returns fixtures of five participants for both schemes.
    fn fixtures() -> (Fixture<Ed25519>, Fixture<Multisig>) {
        let mut rng = test_rng();
        (
            ed25519::fixture(&mut rng, NAMESPACE, 5),
            bls12381_multisig::fixture::<MinPk, _>(&mut rng, NAMESPACE, 5),
        )
    }

    /// Returns a schedule that names epochs 0 to 20: the first scheme for epochs 0 to 4, the
    /// second for epochs 5 to 8, and the first again for epochs 9 to 20.
    fn schedule() -> Schedule {
        let schedule = Schedule::new();
        for epoch in 0..=20 {
            let side = if (5..9).contains(&epoch) {
                Side::Right
            } else {
                Side::Left
            };
            schedule.set(Epoch::new(epoch), side);
        }
        schedule
    }

    /// Returns the provider of both schemes that asks `selector`.
    fn provider(
        selector: impl Selector,
    ) -> Provider<ConstantProvider<Ed25519, Epoch>, ConstantProvider<Multisig, Epoch>> {
        let (left, right) = fixtures();
        Provider::new(
            selector,
            ConstantProvider::new(left.verifier),
            ConstantProvider::new(right.verifier),
        )
    }

    /// Returns a proposal in `epoch`.
    fn proposal(epoch: u64) -> Proposal<Sha256Digest> {
        let round = Round::new(Epoch::new(epoch), View::new(10));
        Proposal::new(round, View::new(5), Sha256::hash(&[b"payload"]))
    }

    /// Returns the finalization of `proposal` that `schemes` certify.
    fn finalization<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        proposal: &Proposal<Sha256Digest>,
    ) -> Finalization<S, Sha256Digest> {
        let finalizes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Finalization::from_finalizes(&schemes[0], non_empty![@&finalizes], &Sequential).unwrap()
    }

    /// Returns the notarization of `proposal` that `schemes` certify.
    fn notarization<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        proposal: &Proposal<Sha256Digest>,
    ) -> Notarization<S, Sha256Digest> {
        let notarizes: Vec<_> = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Notarization::from_notarizes(&schemes[0], non_empty![@&notarizes], &Sequential).unwrap()
    }

    /// Returns the stored encodings of a finalization and a notarization in `epoch`, certified by
    /// the scheme on `side`.
    fn stored(side: Side, epoch: u64) -> (Bytes, Bytes) {
        let (left, right) = fixtures();
        let proposal = proposal(epoch);
        match side {
            Side::Left => (
                finalization(&left.schemes, &proposal).encode(),
                notarization(&left.schemes, &proposal).encode(),
            ),
            Side::Right => (
                finalization(&right.schemes, &proposal).encode(),
                notarization(&right.schemes, &proposal).encode(),
            ),
        }
    }

    /// Returns the side a certificate belongs to.
    const fn side<A, B>(certificate: &Certificate<A, B>) -> Side {
        match certificate {
            Certificate::Left(_) => Side::Left,
            Certificate::Right(_) => Side::Right,
        }
    }

    /// Checks that stored certificates decode under the scheme the selector names for their
    /// epoch, across a schedule that changes sides twice, and encode back to the bytes their own
    /// scheme wrote.
    #[rstest]
    #[case::first_epoch(Side::Left, 0)]
    #[case::before_first_change(Side::Left, 4)]
    #[case::at_first_change(Side::Right, 5)]
    #[case::before_second_change(Side::Right, 8)]
    #[case::at_second_change(Side::Left, 9)]
    #[case::later(Side::Left, 20)]
    fn test_stored_certificate_decodes_by_epoch(#[case] expected: Side, #[case] epoch: u64) {
        let cfg = provider(schedule()).certificate_codec_config_unbounded();
        let (finalization, notarization) = stored(expected, epoch);

        let decoded =
            Finalization::<Both, Sha256Digest>::decode_cfg(finalization.clone(), &cfg).unwrap();
        assert_eq!(side(&decoded.certificate), expected);
        assert_eq!(decoded.encode(), finalization);

        let decoded =
            Notarization::<Both, Sha256Digest>::decode_cfg(notarization.clone(), &cfg).unwrap();
        assert_eq!(side(&decoded.certificate), expected);
        assert_eq!(decoded.encode(), notarization);
    }

    /// Checks that a schedule names no epoch until it is set, and that an epoch set after a
    /// configuration was made decodes under that configuration.
    #[test]
    fn test_schedule_set_after_configuration() {
        let schedule = Schedule::new();
        let cfg = provider(schedule.clone()).certificate_codec_config_unbounded();
        let (finalization, _) = stored(Side::Right, 9);
        assert_eq!(schedule.side(Epoch::new(9)), None);
        assert!(
            Finalization::<Both, Sha256Digest>::decode_cfg(finalization.clone(), &cfg).is_err()
        );

        schedule.set(Epoch::new(9), Side::Right);
        assert_eq!(schedule.side(Epoch::new(8)), None);
        assert_eq!(schedule.side(Epoch::new(10)), None);
        let decoded = Finalization::<Both, Sha256Digest>::decode_cfg(finalization, &cfg).unwrap();
        assert_eq!(side(&decoded.certificate), Side::Right);
    }

    /// Selector that knows no epoch.
    #[derive(Debug)]
    struct Unknown;

    impl Selector for Unknown {
        fn side(&self, _: Epoch) -> Option<Side> {
            None
        }
    }

    /// Checks that a certificate is not decoded without the scheme of its epoch: on its own
    /// under the stored configuration, under the configuration that has no selector, and inside
    /// a finalization whose epoch the selector does not know.
    #[test]
    fn test_certificate_without_scheme_does_not_decode() {
        let (left, _) = fixtures();
        let finalization = finalization(&left.schemes, &proposal(0));
        let certificate = finalization.certificate.encode();
        let stored = provider(schedule()).certificate_codec_config_unbounded();
        let unbounded = Both::certificate_codec_config_unbounded();
        for cfg in [stored, unbounded] {
            assert!(
                <Both as Verifier>::Certificate::decode_cfg(certificate.clone(), &cfg).is_err()
            );
        }
        let unknown = provider(Unknown).certificate_codec_config_unbounded();
        assert!(
            Finalization::<Both, Sha256Digest>::decode_cfg(finalization.encode(), &unknown)
                .is_err()
        );
    }

    /// Checks that a schedule accepts the side it already names for an epoch without changing
    /// anything, and refuses the other side.
    #[rstest]
    #[case::same_side_left(3, Side::Left, false)]
    #[case::same_side_right(5, Side::Right, false)]
    #[case::other_side_left(5, Side::Left, true)]
    #[case::other_side_right(3, Side::Right, true)]
    fn test_schedule_never_changes_an_epoch(
        #[case] epoch: u64,
        #[case] side: Side,
        #[case] panics: bool,
    ) {
        let schedule = schedule();
        let sides = |schedule: &Schedule| -> Vec<_> {
            (0..15)
                .map(|epoch| schedule.side(Epoch::new(epoch)))
                .collect()
        };
        let before = sides(&schedule);
        let set = AssertUnwindSafe(|| schedule.set(Epoch::new(epoch), side));
        assert_eq!(catch_unwind(set).is_err(), panics);
        assert_eq!(sides(&schedule), before);
    }

    /// Checks that the provider hands out the scheme the selector names for each epoch, that the
    /// scheme decodes and verifies the certificates of that epoch received from a peer, and that
    /// it rejects a certificate of the other scheme.
    #[test]
    fn test_provider_verifies_under_the_scheme_of_the_epoch() {
        let mut rng = test_rng();
        let (left, right) = fixtures();
        let provider = provider(schedule());

        // Decode each finalization with the bounded configuration of its epoch.
        let old = finalization(&left.schemes, &proposal(4)).encode();
        let new = finalization(&right.schemes, &proposal(5)).encode();
        let scoped_old = provider.scoped(Epoch::new(4)).unwrap();
        let scoped_new = provider.scoped(Epoch::new(5)).unwrap();
        let old = Finalization::<Both, Sha256Digest>::decode_cfg(
            old,
            &scoped_old.certificate_codec_config(),
        )
        .unwrap();
        let new = Finalization::<Both, Sha256Digest>::decode_cfg(
            new,
            &scoped_new.certificate_codec_config(),
        )
        .unwrap();
        assert_eq!(side(&old.certificate), Side::Left);
        assert_eq!(side(&new.certificate), Side::Right);

        // Each verifies under the scheme of its own epoch alone.
        assert!(old.verify(&mut rng, &scoped_old, &Sequential));
        assert!(new.verify(&mut rng, &scoped_new, &Sequential));
        assert!(!old.verify(&mut rng, &scoped_new, &Sequential));
        assert!(!new.verify(&mut rng, &scoped_old, &Sequential));

        // The participants are those of the epoch's scheme, and the first scheme serves again
        // once the schedule returns to it.
        let scheme = provider.scheme(Epoch::new(5)).unwrap();
        assert_eq!(scheme.participants(), right.verifier.participants());
        let scheme = provider.scheme(Epoch::new(9)).unwrap();
        assert!(matches!(*scheme, Scheme::Left(_)));

        // Certificates stored by the provider's consumer decode by epoch.
        let cfg = provider.certificate_codec_config_unbounded();
        let (finalization, _) = stored(Side::Right, 6);
        let decoded = Finalization::<Both, Sha256Digest>::decode_cfg(finalization, &cfg).unwrap();
        assert_eq!(side(&decoded.certificate), Side::Right);
    }

    /// Checks that the scheme never signs and has no signature to decode.
    #[test]
    fn test_scheme_does_not_sign() {
        let (left, _) = fixtures();
        let scheme = Both::Left(Arc::new(left.schemes[0].clone()));
        let subject = Subject::Finalize {
            proposal: &proposal(0),
        };
        assert!(scheme.sign(subject).is_none());
        assert!(Signature::decode(Bytes::new()).is_err());
    }

    /// Checks that a provider of a provider decodes the stored certificates of three schemes,
    /// each side through its own selector, and verifies each under the scheme of its epoch.
    #[test]
    fn test_nested_provider_decodes_stored_certificates() {
        let mut rng = test_rng();
        let (ed25519, multisig) = fixtures();
        let threshold = bls12381_threshold_vrf::fixture::<MinPk, _>(&mut rng, NAMESPACE, 5);

        // Give epochs 0 to 8 to the pair of schemes and later epochs to the third.
        let outer = Schedule::new();
        for epoch in 0..=20 {
            let side = if epoch < 9 { Side::Left } else { Side::Right };
            outer.set(Epoch::new(epoch), side);
        }
        let provider = Provider::new(
            outer,
            provider(schedule()),
            ConstantProvider::<Threshold, Epoch>::new(threshold.verifier.clone()),
        );
        let cfg = provider.certificate_codec_config_unbounded();

        // Decode one finalization of each scheme.
        let stored = [
            (4, finalization(&ed25519.schemes, &proposal(4)).encode()),
            (5, finalization(&multisig.schemes, &proposal(5)).encode()),
            (9, finalization(&threshold.schemes, &proposal(9)).encode()),
        ];
        let mut sides = Vec::new();
        for (epoch, stored) in stored {
            let decoded = Finalization::<Scheme<Both, Threshold>, Sha256Digest>::decode_cfg(
                stored.clone(),
                &cfg,
            )
            .unwrap();
            assert_eq!(decoded.encode(), stored);
            let scoped = provider.scoped(Epoch::new(epoch)).unwrap();
            assert!(decoded.verify(&mut rng, &scoped, &Sequential));
            sides.push(match decoded.certificate {
                Certificate::Left(inner) => (Side::Left, Some(side(&inner))),
                Certificate::Right(_) => (Side::Right, None),
            });
        }
        assert_eq!(
            sides,
            [
                (Side::Left, Some(Side::Left)),
                (Side::Left, Some(Side::Right)),
                (Side::Right, None),
            ]
        );
    }
}
