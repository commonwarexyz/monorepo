use super::*;

/// Reserved suffix appended to an application namespace for signed `Finalize` votes.
///
/// The suffix does not end with any signed-engine subject tag (`_NOTARIZE`, `_NULLIFY`,
/// `_FINALIZE`, `_SEED`), keeping signed-finalize signatures disjoint from the signed engine.
pub(crate) const FINALIZE_NAMESPACE_SUFFIX: &[u8] =
    b"_COMMONWARE_CONSENSUS_SIMPLEX_UNSIGNED_FINALIZE_ID";

/// Pre-computed namespace for [`FinalizeSubject`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FinalizeNamespace(Vec<u8>);

impl FinalizeNamespace {
    /// Derives the signed-finalize namespace from an application base namespace.
    pub(crate) fn new(namespace: &[u8]) -> Self {
        Self(union(namespace, FINALIZE_NAMESPACE_SUFFIX))
    }
}

impl CertificateNamespace for FinalizeNamespace {
    fn derive(namespace: &[u8]) -> Self {
        Self::new(namespace)
    }
}

/// Signing subject for a `Finalize` vote in the signed-finalize variant.
///
/// The signed message is the 32-byte hash-chained candidate [`Id`], which binds epoch, view,
/// parent view, parent id, and payload digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FinalizeSubject<'a> {
    /// Hash-chained identifier of the finalized candidate.
    pub id: &'a Id,
}

impl CertificateSubject for FinalizeSubject<'_> {
    type Namespace = FinalizeNamespace;

    fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
        &derived.0
    }

    fn message(&self) -> Bytes {
        Bytes::copy_from_slice(self.id.as_ref())
    }
}

/// Ed25519 inner signing scheme instantiated for [`FinalizeSubject`].
pub mod ed25519 {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_ed25519;
    use commonware_utils::N3f1;

    impl_certificate_ed25519!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// Secp256r1 inner signing scheme instantiated for [`FinalizeSubject`].
pub mod secp256r1 {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_secp256r1;
    use commonware_utils::N3f1;

    impl_certificate_secp256r1!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// BLS12-381 multi-signature inner signing scheme instantiated for [`FinalizeSubject`].
pub mod bls12381_multisig {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_bls12381_multisig;
    use commonware_utils::N3f1;

    impl_certificate_bls12381_multisig!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// Standard BLS12-381 threshold inner signing scheme instantiated for [`FinalizeSubject`].
///
/// Threshold VRF is excluded because leaders follow a fixed schedule.
pub mod bls12381_threshold {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography::impl_certificate_bls12381_threshold;
    use commonware_utils::N3f1;

    impl_certificate_bls12381_threshold!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// ML-DSA inner signing scheme instantiated for [`FinalizeSubject`].
///
/// A `Finalize` statement carries one signature of 2420 bytes (ML-DSA-44), 3309 bytes (ML-DSA-65)
/// or 4627 bytes (ML-DSA-87). A batch of 64 `Finalize` statements carries 154,880, 211,776 or
/// 296,128 bytes of signatures. Size the channel with
/// [`signed_max_payload_size`](crate::simplex::unsigned::types::signed_max_payload_size).
///
/// Each decision journals a `Finalized` record with its certificate. With ML-DSA-65 and 100
/// validators, a certificate of 67 signatures makes a record of about 222 kB, and the `Finalized`
/// records of one journal section of 1,024 views take about 227 MB.
pub mod ml_dsa {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography_ml_dsa::impl_certificate_ml_dsa;
    use commonware_utils::N3f1;

    impl_certificate_ml_dsa!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

/// FN-DSA (Falcon) inner signing scheme instantiated for [`FinalizeSubject`].
///
/// A `Finalize` statement carries one signature of 666 bytes (FN-DSA-512) or 1280 bytes
/// (FN-DSA-1024). A batch of 64 `Finalize` statements carries 42,624 or 81,920 bytes of
/// signatures. Size the channel with
/// [`signed_max_payload_size`](crate::simplex::unsigned::types::signed_max_payload_size).
pub mod fn_dsa {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;
    use commonware_utils::N3f1;

    impl_certificate_fn_dsa!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

impl<T: Read> sealed::Sealed for Lazy<T> {}

impl<T> FinalizeSignature for Lazy<T>
where
    T: Clone
        + Debug
        + Eq
        + Hash
        + Send
        + Sync
        + MaxEncodeSize
        + Encode
        + ReadSize<Cfg = ()>
        + 'static,
{
    const SIZE: usize = T::MAX_ENCODE_SIZE;

    fn detached(self) -> Self {
        Self::deferred(&mut self.encode(), ())
    }
}

#[cfg(feature = "arbitrary")]
impl<T> ArbitrarySignature for Lazy<T>
where
    T: Read + for<'a> arbitrary::Arbitrary<'a>,
{
    fn arbitrary_signature(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self::new(T::arbitrary(u)?))
    }
}

/// Signs [`FinalizeSubject`] with a stateless inner signer.
///
/// # Randomness
///
/// Each engine seeds one generator from its runtime context. It uses that generator for the
/// configured floor, quorum attempts and certificates from peers. [`Verifier`] uses the caller's
/// generator.
#[derive(Clone, Debug)]
pub struct Signed<I> {
    inner: I,
}

impl<I> sealed::Sealed for Signed<I> {}

impl<I> Signed<I> {
    /// Wraps an inner certificate scheme instantiated for [`FinalizeSubject`].
    pub(crate) const fn new(inner: I) -> Self {
        Self { inner }
    }

    /// Returns a reference to the inner certificate scheme.
    #[cfg(test)]
    pub(crate) const fn inner(&self) -> &I {
        &self.inner
    }
}

impl<I> Finalizer for Signed<I>
where
    I: Signer
        + UnboundedCodec
        + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    type WireSignature = Lazy<I::Signature>;
    type Certificate = I::Certificate;
    type FloorAnchor<P: PublicKey, D: Digest> = Finalization<Verifier<P, Self>, D>;
    type Generator = StdRng;

    const TRANSFER: Transfer = Transfer::Finalizations;

    fn generator<R: CryptoRng + ?Sized>(rng: &mut R) -> Self::Generator {
        StdRng::from_rng(rng)
    }

    fn sign(&self, id: &Id) -> Option<Self::WireSignature> {
        let attestation = self.inner.sign::<Sha256Digest>(FinalizeSubject { id })?;
        Some(attestation.signature)
    }

    fn assemble<It>(&self, signatures: It) -> Option<Self::Certificate>
    where
        It: Iterator<Item = (Participant, Self::WireSignature)> + Send,
    {
        let attestations =
            NonEmpty::try_new(
                signatures.map(|(signer, signature)| Attestation::<I> { signer, signature }),
            )?;
        self.inner.assemble(attestations, &Sequential).ok()
    }

    fn optimistic_assemble(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        pending: &[(Participant, &Self::WireSignature)],
        verified: &[(Participant, &Self::WireSignature)],
    ) -> Result<Self::Certificate, (Vec<Participant>, Vec<Participant>)> {
        // Cache each result before cloning. A retry reuses the cached result in the stored vote.
        for (_, signature) in pending {
            let _ = signature.get();
        }

        let to_attestation =
            |(signer, signature): (Participant, &Lazy<I::Signature>)| Attestation::<I> {
                signer,
                signature: signature.clone(),
            };
        let pending = pending.iter().copied().map(to_attestation);
        let verified: Vec<_> = verified.iter().copied().map(to_attestation).collect();
        self.inner
            .optimistic_assemble::<_, Sha256Digest, _, _>(
                generator,
                FinalizeSubject { id },
                pending,
                verified.iter(),
                &Sequential,
            )
            .map_err(|verification| {
                (
                    verification
                        .verified
                        .into_iter()
                        .map(|attestation| attestation.signer)
                        .collect(),
                    verification.invalid,
                )
            })
    }

    fn verify_certificate<R: CryptoRng>(
        &self,
        rng: &mut R,
        id: &Id,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        self.inner.verify_certificate::<_, Sha256Digest>(
            rng,
            FinalizeSubject { id },
            certificate,
            strategy,
        )
    }

    fn verify_certificates<R: CryptoRng>(
        &self,
        rng: &mut R,
        certificates: &[(FinalizeSubject<'_>, &Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        self.inner
            .verify_certificates::<_, Sha256Digest>(rng, certificates, strategy)
    }

    fn verify_handover_certificate(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        certificate: &Self::Certificate,
    ) -> bool {
        self.verify_certificate(generator, id, certificate, &Sequential)
    }

    fn max_certificate_size(participants: u32) -> usize {
        I::max_certificate_size(participants)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.inner.certificate_codec_config()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        I::certificate_codec_config_unbounded()
    }

    fn resolve_floor_anchor<P: PublicKey, D: Digest>(
        &self,
        generator: &mut Self::Generator,
        epoch: Epoch,
        finalization: &Self::FloorAnchor<P, D>,
    ) -> (Candidate<D>, Option<Certificate<Self::Certificate>>) {
        let proposal = &finalization.proposal;
        let Certificate::Finalization {
            parent_id,
            certificate,
        } = &finalization.certificate
        else {
            panic!("floor finalization must carry a cryptographic certificate");
        };
        let candidate = Candidate::new(
            proposal.round,
            proposal.parent,
            *parent_id,
            proposal.payload,
        );
        validate_floor_candidate(epoch, &candidate);
        assert!(
            self.verify_certificate(generator, &candidate.id(), certificate, &Sequential),
            "floor finalization certificate must verify"
        );
        (candidate, Some(finalization.certificate.clone()))
    }
}

impl<I> Verifier<I::Name, Signed<I>>
where
    I: Signer
        + UnboundedCodec
        + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    /// Uses the participant order and local membership of the inner signer, member or observer.
    pub fn signed(inner: I) -> Self {
        Self {
            participants: inner.participants().clone(),
            me: inner.me(),
            finalizer: Signed::new(inner),
        }
    }
}

/// Verifies signed finalizations without a participant roster.
///
/// A threshold light client can supply a [`bls12381_threshold::CertificateVerifier`] built
/// from the group key alone. Receipts never verify.
#[derive(Clone, Debug)]
pub struct FinalizationVerifier<I>(I);

impl<I> FinalizationVerifier<I> {
    /// Wraps an inner verifier for [`FinalizeSubject`].
    pub const fn new(inner: I) -> Self {
        Self(inner)
    }
}

impl<I> CryptoVerifier for FinalizationVerifier<I>
where
    I: for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
{
    type Subject<'a, D: Digest> = Subject<'a, D>;
    type Faults = N3f1;
    type Certificate = Certificate<I::Certificate>;

    fn verify_certificate<R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        let Some((id, certificate)) = finalization_id(subject, certificate) else {
            return false;
        };
        self.0.verify_certificate::<_, Sha256Digest>(
            rng,
            FinalizeSubject { id: &id },
            certificate,
            strategy,
        )
    }

    fn verify_certificates<'a, R: CryptoRng, D: Digest>(
        &self,
        rng: &mut R,
        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
        strategy: &impl Strategy,
    ) -> Vec<bool> {
        verify_batch(certificates, |items| {
            self.0
                .verify_certificates::<_, Sha256Digest>(rng, items, strategy)
        })
    }

    fn max_certificate_size(participants: u32) -> usize {
        Certificate::<I::Certificate>::max_encode_size_with_inner(
            participants,
            I::max_certificate_size(participants),
        )
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        (0, self.0.certificate_codec_config())
    }
}

impl<I> UnboundedCodec for FinalizationVerifier<I>
where
    I: UnboundedCodec
        + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
{
    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        (u32::MAX as usize, I::certificate_codec_config_unbounded())
    }
}

impl<D: Digest, I> CertificateVerifier<D> for FinalizationVerifier<I>
where
    I: for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
{
    const TRANSFER: Transfer = Transfer::Finalizations;
}

#[cfg(test)]
impl<P: Array, F: Finalizer> Verifier<P, F> {
    /// Builds a verifier with explicit membership for tests.
    pub(crate) const fn with_finalizer(
        participants: Set<P>,
        me: Option<Membership>,
        finalizer: F,
    ) -> Self {
        Self {
            participants,
            me,
            finalizer,
        }
    }
}

/// Generates a test fixture with Ed25519 identities and signed-finalize [`Verifier`] instances.
#[cfg(feature = "mocks")]
pub fn signed_ed25519_fixture<R>(
    rng: &mut R,
    namespace: &[u8],
    n: u32,
) -> commonware_cryptography::certificate::mocks::Fixture<
    Verifier<
        commonware_cryptography::ed25519::PublicKey,
        Signed<ed25519::Scheme<commonware_cryptography::ed25519::PublicKey>>,
    >,
>
where
    R: CryptoRng,
{
    let inner = ed25519::fixture(rng, namespace, n);
    commonware_cryptography::certificate::mocks::Fixture {
        participants: inner.participants,
        private_keys: inner.private_keys,
        schemes: inner.schemes.into_iter().map(Verifier::signed).collect(),
        verifier: Verifier::signed(inner.verifier),
    }
}

/// Ed25519 whose signature type counts its decodes, to observe decoding below [`Signed`].
#[cfg(test)]
pub(crate) mod counted {
    use super::*;
    use commonware_utils::non_empty;
    use std::cell::Cell;

    type Ed = ed25519::Scheme<commonware_cryptography::ed25519::PublicKey>;

    thread_local! {
        static DECODES: Cell<usize> = const { Cell::new(0) };
    }

    /// Returns the number of signature decodes on this thread.
    pub(crate) fn decodes() -> usize {
        DECODES.with(Cell::get)
    }

    /// Ed25519 signature that counts each decode. Sixty-four 0xFF bytes fail to decode.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub(crate) struct Sig(pub(crate) commonware_cryptography::ed25519::Signature);

    impl FixedSize for Sig {
        const SIZE: usize = commonware_cryptography::ed25519::Signature::SIZE;
    }

    impl Write for Sig {
        fn write(&self, writer: &mut impl BufMut) {
            self.0.write(writer);
        }
    }

    impl Read for Sig {
        type Cfg = ();

        fn read_cfg(reader: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
            DECODES.with(|d| d.set(d.get() + 1));
            let sig = commonware_cryptography::ed25519::Signature::read(reader)?;
            if sig.as_ref().iter().all(|b| *b == 0xFF) {
                return Err(CodecError::Invalid("Sig", "malformed"));
            }
            Ok(Self(sig))
        }
    }

    /// Ed25519 inner scheme with [`Sig`] signatures.
    #[derive(Clone, Debug)]
    pub(crate) struct Counted(pub(crate) Ed);

    /// Decodes the signature of `attestation` and converts it for the Ed25519 scheme.
    fn to_ed(attestation: &Attestation<Counted>) -> Attestation<Ed> {
        Attestation {
            signer: attestation.signer,
            signature: Lazy::new(
                attestation
                    .signature
                    .get()
                    .expect("test signatures decode")
                    .0
                    .clone(),
            ),
        }
    }

    fn from_ed(attestation: Attestation<Ed>) -> Attestation<Counted> {
        Attestation {
            signer: attestation.signer,
            signature: Lazy::new(Sig(attestation
                .signature
                .get()
                .expect("Ed25519 signatures decode")
                .clone())),
        }
    }

    impl CryptoVerifier for Counted {
        type Subject<'a, D: Digest> = FinalizeSubject<'a>;
        type Faults = N3f1;
        type Certificate = <Ed as CryptoVerifier>::Certificate;

        fn verify_certificate<R, D>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            certificate: &Self::Certificate,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            self.0
                .verify_certificate::<_, D>(rng, subject, certificate, strategy)
        }

        fn max_certificate_size(participants: u32) -> usize {
            Ed::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.0.certificate_codec_config()
        }
    }

    impl UnboundedCodec for Counted {
        fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
            Ed::certificate_codec_config_unbounded()
        }
    }

    impl Roster for Counted {
        type Name = commonware_cryptography::ed25519::PublicKey;

        fn me(&self) -> Option<Membership> {
            self.0.me()
        }

        fn participants(&self) -> &Set<Self::Name> {
            self.0.participants()
        }
    }

    impl Signer for Counted {
        fn sign<D: Digest>(&self, subject: FinalizeSubject<'_>) -> Option<Attestation<Self>> {
            self.0.sign::<D>(subject).map(from_ed)
        }
    }

    impl Attester for Counted {
        type Signature = Sig;

        fn verify_attestation<R, D>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            attestation: &Attestation<Self>,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            self.0
                .verify_attestation::<_, D>(rng, subject, &to_ed(attestation), strategy)
        }

        fn optimistic_assemble<'a, R, D, I, J>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            pending: I,
            verified: J,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, Verification<Self>>
        where
            R: CryptoRng,
            D: Digest,
            I: IntoIterator<Item = Attestation<Self>>,
            I::IntoIter: ExactSizeIterator,
            J: IntoIterator<Item = &'a Attestation<Self>>,
        {
            let pending: Vec<_> = pending.into_iter().map(|a| to_ed(&a)).collect();
            let verified: Vec<_> = verified.into_iter().map(to_ed).collect();
            self.0
                .optimistic_assemble::<_, D, _, _>(rng, subject, pending, verified.iter(), strategy)
                .map_err(|v| {
                    Verification::new(v.verified.into_iter().map(from_ed).collect(), v.invalid)
                })
        }

        fn assemble<I>(
            &self,
            attestations: NonEmpty<I>,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, AssemblyError>
        where
            I: Iterator<Item = Attestation<Self>>,
        {
            self.0.assemble(
                non_empty![@attestations.into_iter().map(|a| to_ed(&a))],
                strategy,
            )
        }

        fn is_attributable() -> bool {
            Ed::is_attributable()
        }

        fn is_batchable() -> bool {
            Ed::is_batchable()
        }
    }
}

/// Inner scheme that records the first 32 bytes of each generator that a randomized check passes
/// to it, and delegates everything to the wrapped scheme. Used to observe which generator the
/// engine passes, whatever the inner scheme does with it.
#[cfg(test)]
pub(crate) mod drawing {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static DRAWS: RefCell<Vec<[u8; 32]>> = const { RefCell::new(Vec::new()) };
    }

    /// Returns and clears the draws recorded on this thread, in order.
    pub(crate) fn take_draws() -> Vec<[u8; 32]> {
        DRAWS.with(|d| std::mem::take(&mut *d.borrow_mut()))
    }

    fn draw(rng: &mut impl CryptoRng) {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        DRAWS.with(|d| d.borrow_mut().push(bytes));
    }

    /// Wraps the inner scheme `I`.
    #[derive(Clone, Debug)]
    pub(crate) struct Drawing<I>(pub(crate) I);

    fn to_inner<I: Attester>(attestation: &Attestation<Drawing<I>>) -> Attestation<I>
    where
        Drawing<I>: Attester<Signature = I::Signature>,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature.clone(),
        }
    }

    fn from_inner<I: Attester>(attestation: Attestation<I>) -> Attestation<Drawing<I>>
    where
        Drawing<I>: Attester<Signature = I::Signature>,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature,
        }
    }

    impl<I> CryptoVerifier for Drawing<I>
    where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        type Subject<'a, D: Digest> = FinalizeSubject<'a>;
        type Faults = N3f1;
        type Certificate = I::Certificate;

        fn verify_certificate<R, D>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            certificate: &Self::Certificate,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            draw(rng);
            self.0
                .verify_certificate::<_, Sha256Digest>(rng, subject, certificate, strategy)
        }

        fn max_certificate_size(participants: u32) -> usize {
            I::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.0.certificate_codec_config()
        }
    }

    impl<I> UnboundedCodec for Drawing<I>
    where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
            I::certificate_codec_config_unbounded()
        }
    }

    impl<I> Roster for Drawing<I>
    where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        type Name = I::Name;

        fn me(&self) -> Option<Membership> {
            self.0.me()
        }

        fn participants(&self) -> &Set<Self::Name> {
            self.0.participants()
        }
    }

    impl<I> Signer for Drawing<I>
    where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        fn sign<D: Digest>(&self, subject: FinalizeSubject<'_>) -> Option<Attestation<Self>> {
            self.0.sign::<Sha256Digest>(subject).map(from_inner)
        }
    }

    impl<I> Attester for Drawing<I>
    where
        I: Signer
            + UnboundedCodec
            + for<'a> CryptoVerifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        type Signature = I::Signature;

        fn verify_attestation<R, D>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            attestation: &Attestation<Self>,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            D: Digest,
        {
            self.0.verify_attestation::<_, Sha256Digest>(
                rng,
                subject,
                &to_inner(attestation),
                strategy,
            )
        }

        fn optimistic_assemble<'a, R, D, P, J>(
            &self,
            rng: &mut R,
            subject: FinalizeSubject<'_>,
            pending: P,
            verified: J,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, Verification<Self>>
        where
            R: CryptoRng,
            D: Digest,
            P: IntoIterator<Item = Attestation<Self>>,
            P::IntoIter: ExactSizeIterator,
            J: IntoIterator<Item = &'a Attestation<Self>>,
        {
            draw(rng);
            let pending: Vec<_> = pending.into_iter().map(|a| to_inner(&a)).collect();
            let verified: Vec<_> = verified.into_iter().map(to_inner).collect();
            self.0
                .optimistic_assemble::<_, Sha256Digest, _, _>(
                    rng,
                    subject,
                    pending,
                    verified.iter(),
                    strategy,
                )
                .map_err(|v| {
                    Verification::new(v.verified.into_iter().map(from_inner).collect(), v.invalid)
                })
        }

        fn assemble<A>(
            &self,
            attestations: NonEmpty<A>,
            strategy: &impl Strategy,
        ) -> Result<Self::Certificate, AssemblyError>
        where
            A: Iterator<Item = Attestation<Self>>,
        {
            self.0.assemble(
                commonware_utils::non_empty![@attestations.into_iter().map(|a| to_inner(&a))],
                strategy,
            )
        }

        fn is_attributable() -> bool {
            I::is_attributable()
        }

        fn is_batchable() -> bool {
            I::is_batchable()
        }
    }
}
