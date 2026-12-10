use super::*;

/// Reserved suffix appended to an application namespace for signed `Finalize` votes.
///
/// The suffix does not end with any signed-engine subject tag (`_NOTARIZE`, `_NULLIFY`,
/// `_FINALIZE`, `_SEED`), keeping signed-finalize signatures disjoint from the signed engine.
pub(crate) const FINALIZE_NAMESPACE_SUFFIX: &[u8] = b"_UNSIGNED_FINALIZE_ID";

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
/// [`max_payload_size`](crate::simplex::unsigned::max_payload_size).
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
/// [`max_payload_size`](crate::simplex::unsigned::max_payload_size).
pub mod fn_dsa {
    use super::{FinalizeNamespace, FinalizeSubject};
    use commonware_cryptography_fn_dsa::impl_certificate_fn_dsa;
    use commonware_utils::N3f1;

    impl_certificate_fn_dsa!(FinalizeSubject<'a>, FinalizeNamespace, N3f1);
}

impl<T: Read> sealed::Sealed for Lazy<T> {}

impl<T> FinalizeSignature for Lazy<T>
where
    T: Clone + Debug + Eq + Hash + Send + Sync + FixedSize + Write + Read<Cfg = ()> + 'static,
{
    const SIZE: usize = T::SIZE;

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

/// Signed-finalize [`Finalizer`] delegating to an inner certificate scheme `I` over
/// [`FinalizeSubject`].
///
/// # Randomness
///
/// Each engine seeds one generator from its runtime context ([`Finalizer::generator`]). It lends
/// the generator to the check of a configured floor certificate, and then its state owns the
/// generator and passes it to every quorum attempt and to the check of every handed-over
/// certificate. Verification through [`Verifier`] uses the caller's generator.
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
    I: CertificateScheme
        + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    type WireSignature = Lazy<I::Signature>;
    type Certificate = I::Certificate;
    type FloorAnchor<P: PublicKey, D: Digest> = Finalization<Scheme<P, Self>, D>;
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
        // Decode each pending signature in place. The copies passed to the inner scheme and the
        // caller's stored value then share the decoded form, so no signature is decoded twice.
        for (_, signature) in pending {
            let _ = signature.get();
        }

        let to_attestation =
            |(signer, signature): (Participant, &Lazy<I::Signature>)| Attestation::<I> {
                signer,
                signature: signature.clone(),
            };
        let pending: Vec<_> = pending.iter().copied().map(to_attestation).collect();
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

    fn verify_certificates<'a, R, It>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<It>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        It: Iterator<Item = (&'a Id, &'a Self::Certificate)>,
    {
        let (first, rest) = certificates.into_parts();
        let mapped = NonEmpty::new(
            (FinalizeSubject { id: first.0 }, first.1),
            rest.map(|(id, cert)| (FinalizeSubject { id }, cert)),
        );
        self.inner
            .verify_certificates::<_, Sha256Digest, _>(rng, mapped, strategy)
    }

    fn verify_handover_certificate(
        &self,
        generator: &mut Self::Generator,
        id: &Id,
        certificate: &Self::Certificate,
    ) -> bool {
        self.verify_certificate(generator, id, certificate, &Sequential)
    }

    fn is_batchable() -> bool {
        I::is_batchable()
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

impl<I> Scheme<I::PublicKey, Signed<I>>
where
    I: CertificateScheme
        + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    I::Certificate: 'static,
{
    /// Wraps an inner finalize certificate scheme into a signed-finalize consensus [`Scheme`].
    ///
    /// Participant order and local membership are taken directly from `inner` so voting,
    /// verification, assembly, and replay always share one immutable committee order.
    ///
    /// Requires an inner signer, keyless member, or full participant-set verifier. For lightweight
    /// certificate-only verifiers (such as [`bls12381_threshold::Scheme::certificate_verifier`]),
    /// use [`Self::certificate_verifier`].
    pub fn signed(inner: I) -> Self {
        let participants = inner.participants().clone();
        let me = inner.me();
        Self {
            participants,
            me,
            finalizer: Signed::new(inner),
        }
    }

    /// Wraps an inner finalize verifier into a certificate-only [`Scheme`] for light clients.
    ///
    /// Does not query `inner.participants()`, so it works with identity-only verifiers such as
    /// [`bls12381_threshold::Scheme::certificate_verifier`] as well as full verifiers of any
    /// inner scheme. The resulting scheme cannot participate in consensus (`participants` is empty
    /// and `me` is `None`) and verifies [`Certificate::Finalization`] proofs.
    pub fn certificate_verifier(inner: I) -> Self {
        Self {
            participants: Set::default(),
            me: None,
            finalizer: Signed::new(inner),
        }
    }
}

#[cfg(test)]
impl<P: PublicKey, F: Finalizer> Scheme<P, F> {
    /// Builds a scheme from explicit participants, membership, and [`Finalizer`] for tests.
    #[cfg(test)]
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

/// Generates a test fixture with Ed25519 identities and signed-finalize [`Scheme`] instances.
#[cfg(feature = "mocks")]
pub fn signed_ed25519_fixture<R>(
    rng: &mut R,
    namespace: &[u8],
    n: u32,
) -> commonware_cryptography::certificate::mocks::Fixture<
    Scheme<commonware_cryptography::ed25519::PublicKey, Signed<ed25519::Scheme>>,
>
where
    R: CryptoRng,
{
    let inner = ed25519::fixture(rng, namespace, n);
    commonware_cryptography::certificate::mocks::Fixture {
        participants: inner.participants,
        private_keys: inner.private_keys,
        schemes: inner.schemes.into_iter().map(Scheme::signed).collect(),
        verifier: Scheme::signed(inner.verifier),
    }
}

/// Ed25519 whose signature type counts its decodes, to observe decoding below [`Signed`].
#[cfg(test)]
pub(crate) mod counted {
    use super::*;
    use commonware_utils::non_empty;
    use std::cell::Cell;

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
    pub(crate) struct Counted(pub(crate) ed25519::Scheme);

    /// Decodes the signature of `attestation` and converts it for the Ed25519 scheme.
    fn to_ed(attestation: &Attestation<Counted>) -> Attestation<ed25519::Scheme> {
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

    fn from_ed(attestation: Attestation<ed25519::Scheme>) -> Attestation<Counted> {
        Attestation {
            signer: attestation.signer,
            signature: Lazy::new(Sig(attestation
                .signature
                .get()
                .expect("Ed25519 signatures decode")
                .clone())),
        }
    }

    impl Verifier for Counted {
        type Subject<'a, D: Digest> = FinalizeSubject<'a>;
        type Faults = N3f1;
        type PublicKey = <ed25519::Scheme as Verifier>::PublicKey;
        type Certificate = <ed25519::Scheme as Verifier>::Certificate;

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

        fn is_batchable() -> bool {
            ed25519::Scheme::is_batchable()
        }

        fn max_certificate_size(participants: u32) -> usize {
            ed25519::Scheme::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.0.certificate_codec_config()
        }

        fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
            ed25519::Scheme::certificate_codec_config_unbounded()
        }
    }

    impl CertificateScheme for Counted {
        type Signature = Sig;

        fn me(&self) -> Option<Membership> {
            self.0.me()
        }

        fn participants(&self) -> &Set<Self::PublicKey> {
            self.0.participants()
        }

        fn sign<D: Digest>(&self, subject: FinalizeSubject<'_>) -> Option<Attestation<Self>> {
            self.0.sign::<D>(subject).map(from_ed)
        }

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
            I::IntoIter: ExactSizeIterator + Send,
            J: IntoIterator<Item = &'a Attestation<Self>>,
            J::IntoIter: Send,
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
            I: Iterator<Item = Attestation<Self>> + Send,
        {
            self.0.assemble(
                non_empty![@attestations.into_iter().map(|a| to_ed(&a))],
                strategy,
            )
        }

        fn is_attributable() -> bool {
            ed25519::Scheme::is_attributable()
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

    fn to_inner<I: CertificateScheme>(attestation: &Attestation<Drawing<I>>) -> Attestation<I>
    where
        Drawing<I>: CertificateScheme<Signature = I::Signature>,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature.clone(),
        }
    }

    fn from_inner<I: CertificateScheme>(attestation: Attestation<I>) -> Attestation<Drawing<I>>
    where
        Drawing<I>: CertificateScheme<Signature = I::Signature>,
    {
        Attestation {
            signer: attestation.signer,
            signature: attestation.signature,
        }
    }

    impl<I> Verifier for Drawing<I>
    where
        I: CertificateScheme
            + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        type Subject<'a, D: Digest> = FinalizeSubject<'a>;
        type Faults = N3f1;
        type PublicKey = I::PublicKey;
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

        fn is_batchable() -> bool {
            I::is_batchable()
        }

        fn max_certificate_size(participants: u32) -> usize {
            I::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.0.certificate_codec_config()
        }

        fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
            I::certificate_codec_config_unbounded()
        }
    }

    impl<I> CertificateScheme for Drawing<I>
    where
        I: CertificateScheme
            + for<'a> Verifier<Subject<'a, Sha256Digest> = FinalizeSubject<'a>, Faults = N3f1>,
    {
        type Signature = I::Signature;

        fn me(&self) -> Option<Membership> {
            self.0.me()
        }

        fn participants(&self) -> &Set<Self::PublicKey> {
            self.0.participants()
        }

        fn sign<D: Digest>(&self, subject: FinalizeSubject<'_>) -> Option<Attestation<Self>> {
            self.0.sign::<Sha256Digest>(subject).map(from_inner)
        }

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
            P::IntoIter: ExactSizeIterator + Send,
            J: IntoIterator<Item = &'a Attestation<Self>>,
            J::IntoIter: Send,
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
            A: Iterator<Item = Attestation<Self>> + Send,
        {
            self.0.assemble(
                commonware_utils::non_empty![@attestations.into_iter().map(|a| to_inner(&a))],
                strategy,
            )
        }

        fn is_attributable() -> bool {
            I::is_attributable()
        }
    }
}
