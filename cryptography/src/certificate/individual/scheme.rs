//! Signing and verification for schemes that retain individual signatures.

use super::Certificate;
use crate::{
    BatchEntry, BatchVerifier, Signer, Verifier as _,
    certificate::{
        AssemblyError, Attestation, Namespace, Scheme, Signers, Subject, Verification, Verifier,
    },
};
#[commonware_macros::stability(ALPHA)]
use crate::{
    Digest,
    certificate::{Bundler, Claim, Term, individual::Bundle},
};
#[cfg(not(feature = "std"))]
use alloc::{collections::BTreeSet, vec::Vec};
use bytes::Bytes;
use commonware_codec::{FixedSize, Read, types::lazy::Lazy};
use commonware_parallel::Strategy;
use commonware_utils::{
    Array, Faults, Participant,
    iter::NonEmpty,
    ordered::{BiMap, Quorum, Set},
};
use core::fmt;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::collections::BTreeSet;

/// Individual certificate scheme for a committee whose participant names `P` order and index its
/// participants. Each participant signs with a key of type `K`, and its signing public key sits
/// at the same index as its name.
///
/// The `verify_*` methods check signatures one by one. When `K::PublicKey` implements
/// [`BatchVerifier`], callers can also choose the `verify_*_batch` methods to check signatures
/// in one batch.
#[derive(Clone)]
pub struct Generic<P: Array, K: Signer, N: Namespace> {
    /// Participants in the committee.
    pub participants: BiMap<P, K::PublicKey>,
    /// Key used for generating signatures.
    pub signer: Option<(Participant, K)>,
    /// Pre-computed namespace(s) for this subject type.
    pub namespace: N,
}

impl<P: Array, K: Signer, N: Namespace> fmt::Debug for Generic<P, K, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Generic")
            .field("participants", &self.participants)
            .field("signer", &self.signer_index())
            .finish_non_exhaustive()
    }
}

impl<P: Array, K: Signer, N: Namespace> Generic<P, K, N> {
    /// Creates a new scheme instance with the provided key material.
    ///
    /// Each participant has a name and a signing key. The name is used for participant set
    /// ordering and indexing, while the signing key is used for signing and verification.
    ///
    /// Returns `None` if the provided private key does not match any signing key
    /// in the participant set.
    pub fn signer(
        namespace: &[u8],
        participants: BiMap<P, K::PublicKey>,
        private_key: K,
    ) -> Option<Self> {
        let public_key = private_key.public_key();
        let signer = participants
            .values()
            .iter()
            .position(|p| p == &public_key)
            .map(|index| (Participant::from_usize(index), private_key))?;

        Some(Self {
            participants,
            signer: Some(signer),
            namespace: N::derive(namespace),
        })
    }

    /// Builds a verifier that can authenticate signatures and certificates.
    ///
    /// Each participant has a name and a signing key. The name is used for participant set
    /// ordering and indexing, while the signing key is used for verification.
    pub fn verifier(namespace: &[u8], participants: BiMap<P, K::PublicKey>) -> Self {
        Self {
            participants,
            signer: None,
            namespace: N::derive(namespace),
        }
    }

    /// Returns the ordered set of participant names.
    pub const fn participants(&self) -> &Set<P> {
        self.participants.keys()
    }

    /// Returns the index this instance signs at, or `None` if it cannot sign.
    pub fn signer_index(&self) -> Option<Participant> {
        self.signer.as_ref().map(|(index, _)| *index)
    }

    /// Signs a subject and returns the attestation.
    pub fn sign<S>(&self, subject: impl Subject<Namespace = N>) -> Option<Attestation<S>>
    where
        S: Scheme<Signature = K::Signature>,
    {
        let (index, private_key) = self.signer.as_ref()?;

        let signature = private_key.sign(subject.namespace(&self.namespace), &subject.message());

        Some(Attestation {
            signer: *index,
            signature: signature.into(),
        })
    }

    /// Verifies a single attestation from a signer.
    pub fn verify_attestation<S>(
        &self,
        subject: &impl Subject<Namespace = N>,
        attestation: &Attestation<S>,
    ) -> bool
    where
        S: Scheme<Signature = K::Signature>,
    {
        let Some(public_key) = self.participants.value(attestation.signer.into()) else {
            return false;
        };
        let Some(signature) = attestation.signature.get() else {
            return false;
        };

        public_key.verify(
            subject.namespace(&self.namespace),
            &subject.message(),
            signature,
        )
    }

    /// Verifies attestations one-by-one and returns verified attestations and invalid signers.
    pub fn verify_attestations<S, R, I>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
    ) -> Verification<S>
    where
        S: Scheme<Signature = K::Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();

        // Verify each attestation against its signer's key.
        let mut invalid = BTreeSet::new();
        let mut verified = Vec::new();
        for attestation in attestations.into_iter() {
            let Some(public_key) = self.participants.value(attestation.signer.into()) else {
                invalid.insert(attestation.signer);
                continue;
            };
            let Some(signature) = attestation.signature.get() else {
                invalid.insert(attestation.signer);
                continue;
            };

            if public_key.verify(namespace, &message, signature) {
                verified.push(attestation);
            } else {
                invalid.insert(attestation.signer);
            }
        }

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Assembles a certificate with signatures in signer index order.
    pub fn assemble<S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Certificate<K::Signature>, AssemblyError>
    where
        S: Scheme<Signature = K::Signature>,
        I: Iterator<Item = Attestation<S>>,
    {
        let participants = self.participants();

        // Cap the initial reservation at the committee size because the caller controls
        // the iterator's size hint.
        let attestations = attestations.into_iter();
        let mut entries = Vec::with_capacity(attestations.size_hint().0.min(participants.len()));

        // Collect each signer and its decoded signature in one pass over the attestations.
        for Attestation { signer, signature } in attestations {
            participants
                .key(signer)
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            let signature = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, signature));
        }

        // Sort by signer index so the signatures follow the bitmap's iteration order.
        entries.sort_by_key(|(signer, _)| *signer);

        // Reject duplicate signers and require a quorum of distinct participants.
        let signers = Signers::try_from((participants, entries.iter().map(|(signer, _)| *signer)))?
            .require(participants.quorum::<S::Faults>())?;

        // Store decoded signatures. Keeping a deferred Lazy would also keep its input
        // buffer alive for the lifetime of the certificate.
        let signatures = entries
            .into_iter()
            .map(|(_, signature)| Lazy::from(signature))
            .collect();

        Ok(Certificate::new(signers, signatures))
    }

    /// Checks the quorum required by `S` and verifies each signature individually.
    pub fn verify_certificate<S, R>(
        &self,
        _rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<K::Signature>,
    ) -> bool
    where
        S: Verifier,
        R: CryptoRng,
    {
        // Check the signer count and quorum before decoding signatures.
        if !certificate.valid_for::<S::Faults>(self.participants()) {
            return false;
        }

        // Verify each signature against its signer's key.
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        for (signer, signature) in certificate.signers().iter().zip(certificate.signatures()) {
            let Some(public_key) = self.participants.value(signer.into()) else {
                return false;
            };
            let Some(signature) = signature.get() else {
                return false;
            };
            if !public_key.verify(namespace, &message, signature) {
                return false;
            }
        }

        true
    }

    /// Lists signatures in the order supplied by the caller.
    #[commonware_macros::stability(ALPHA)]
    pub fn bundle<'a, S, I>(
        &self,
        attestations: NonEmpty<I>,
    ) -> Result<Bundle<K::Signature>, AssemblyError>
    where
        S: Scheme<Signature = K::Signature>,
        I: Iterator<Item = &'a Attestation<S>>,
    {
        Bundle::assemble(self.participants.keys(), attestations)
    }

    /// Verifies one signature list in term order.
    #[commonware_macros::stability(ALPHA)]
    pub fn verify_bundle<'a, S, D>(
        &self,
        terms: &[Term<'a, S, D>],
        bundle: &Bundle<K::Signature>,
    ) -> bool
    where
        S: Scheme<Signature = K::Signature>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        bundle.verify(
            self.participants.keys(),
            terms,
            |signer, subject, signature| {
                self.participants.value(signer.into()).is_some_and(|key| {
                    key.verify(
                        subject.namespace(&self.namespace),
                        &subject.message(),
                        signature,
                    )
                })
            },
        )
    }

    /// Verifies independent claims in parallel, preserving their input order.
    #[commonware_macros::stability(ALPHA)]
    pub fn verify_claims<'a, S, D>(
        &self,
        claims: &[Claim<'_, 'a, S, D>],
        strategy: &impl Strategy,
    ) -> Vec<bool>
    where
        S: Bundler<Signature = K::Signature, Bundle = Bundle<K::Signature>>,
        S::Subject<'a, D>: Subject<Namespace = N>,
        D: Digest,
    {
        strategy.map_collect_vec(claims, |claim| match claim {
            Claim::Attestation {
                subject,
                attestation,
            } => self.verify_attestation(subject, attestation),
            Claim::Bundle { terms, bundle } => self.verify_bundle(terms, bundle),
        })
    }

    /// Returns whether signatures can be attributed to individual signers.
    pub const fn is_attributable() -> bool {
        true
    }

    /// Returns an upper bound on the encoded certificate size for at most `participants`
    /// participants.
    pub fn max_certificate_size(participants: u32) -> usize {
        crate::certificate::max_individual_certificate_size(
            participants,
            <K::Signature as FixedSize>::SIZE,
        )
    }

    /// Encoding configuration for bounded-size certificate decoding used in network payloads.
    pub const fn certificate_codec_config(&self) -> <Certificate<K::Signature> as Read>::Cfg {
        self.participants.len()
    }

    /// Encoding configuration that allows unbounded certificate decoding.
    ///
    /// Only use this when decoding data from trusted local storage, not adversarial inputs.
    pub const fn certificate_codec_config_unbounded() -> <Certificate<K::Signature> as Read>::Cfg {
        u32::MAX as usize
    }
}

impl<P: Array, K: Signer, N: Namespace> Generic<P, K, N>
where
    K::PublicKey: BatchVerifier,
{
    /// Verifies attestations in one batch. If the batch fails, checks each candidate attestation
    /// individually to identify invalid signers.
    ///
    /// On inputs with duplicate signers, every attestation of a signer that has an invalid
    /// attestation is excluded from `verified`.
    pub fn verify_attestations_batch<S, R, I>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<S>
    where
        S: Scheme<Signature = K::Signature>,
        R: CryptoRng,
        I: IntoIterator<Item = Attestation<S>>,
    {
        // All attestations authenticate the same message.
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();

        // Exclude unknown signers and undecodable signatures before drawing randomness.
        let attestations = attestations.into_iter();
        let mut invalid = BTreeSet::new();
        let mut candidates = Vec::with_capacity(attestations.size_hint().0);
        for attestation in attestations {
            let Some(public_key) = self.participants.value(attestation.signer.into()) else {
                invalid.insert(attestation.signer);
                continue;
            };
            if attestation.signature.get().is_none() {
                invalid.insert(attestation.signer);
                continue;
            }
            candidates.push((attestation, public_key));
        }

        // Verify all candidates in one batch, skipping an empty batch to leave `rng` untouched.
        if !candidates.is_empty()
            && !K::PublicKey::verify_batch(
                rng,
                &candidates,
                |_, (attestation, public_key)| BatchEntry {
                    namespace,
                    message: &message,
                    public_key,
                    signature: attestation.signature.get().expect("validated signature"),
                },
                strategy,
            )
        {
            // Check each candidate individually to identify invalid signers.
            for (attestation, public_key) in &candidates {
                let signature = attestation.signature.get().expect("validated signature");
                if !public_key.verify(namespace, &message, signature) {
                    invalid.insert(attestation.signer);
                }
            }
        }

        // Reject every attestation from a signer that fails verification.
        let verified = candidates
            .into_iter()
            .filter(|(attestation, _)| !invalid.contains(&attestation.signer))
            .map(|(attestation, _)| attestation)
            .collect();

        Verification::new(verified, invalid.into_iter().collect())
    }

    /// Stages a certificate and returns the subject's namespace and message.
    ///
    /// Returns `None` if the certificate structure or a signature encoding is invalid. Earlier
    /// signatures may already have been staged.
    fn stage_certificate<'a, F: Faults>(
        &'a self,
        subject: impl Subject<Namespace = N>,
        certificate: &'a Certificate<K::Signature>,
        mut stage: impl FnMut(&'a K::PublicKey, &'a K::Signature),
    ) -> Option<(&'a [u8], Bytes)> {
        // Check the signer count and quorum before decoding signatures.
        if !certificate.valid_for::<F>(self.participants()) {
            return None;
        }

        // Stage each signing key and decoded signature in signer index order.
        for (signer, signature) in certificate.signers().iter().zip(certificate.signatures()) {
            stage(self.participants.value(signer.into())?, signature.get()?);
        }

        Some((subject.namespace(&self.namespace), subject.message()))
    }

    /// Checks the quorum required by `S` and verifies all signatures in one batch.
    pub fn verify_certificate_batch<S, R>(
        &self,
        rng: &mut R,
        subject: impl Subject<Namespace = N>,
        certificate: &Certificate<K::Signature>,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Verifier,
        R: CryptoRng,
    {
        // Stage every key and signature before drawing verification randomness.
        let mut entries = Vec::with_capacity(certificate.signatures().len());
        let Some((namespace, message)) =
            self.stage_certificate::<S::Faults>(subject, certificate, |public_key, signature| {
                entries.push((public_key, signature));
            })
        else {
            return false;
        };

        // Verify all staged entries in one batch.
        K::PublicKey::verify_batch(
            rng,
            &entries,
            |_, (public_key, signature)| BatchEntry {
                namespace,
                message: &message,
                public_key,
                signature,
            },
            strategy,
        )
    }

    /// Returns `true` only if every certificate meets the quorum required by `S` and verifies
    /// for its subject. A failed batch does not identify which certificates failed.
    ///
    /// For one result per certificate, use [`Verifier::verify_certificates`].
    pub fn verify_certificates_batch<'a, S, R, T, I>(
        &self,
        rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        S: Verifier,
        T: Subject<Namespace = N>,
        R: CryptoRng,
        I: Iterator<Item = (T, &'a Certificate<K::Signature>)>,
    {
        // Stage every certificate and its message before drawing verification randomness.
        let per_certificate = self.participants.len();
        let certificates = certificates.into_iter();
        let mut messages = Vec::with_capacity(certificates.size_hint().0);
        let mut entries =
            Vec::with_capacity(certificates.size_hint().0.saturating_mul(per_certificate));
        for (subject, certificate) in certificates {
            let index = messages.len();
            let Some(message) = self.stage_certificate::<S::Faults>(
                subject,
                certificate,
                |public_key, signature| {
                    entries.push((index, public_key, signature));
                },
            ) else {
                return false;
            };
            messages.push(message);
        }

        // Verify all staged entries across every certificate in one batch.
        K::PublicKey::verify_batch(
            rng,
            &entries,
            |_, (index, public_key, signature)| BatchEntry {
                namespace: messages[*index].0,
                message: &messages[*index].1,
                public_key,
                signature,
            },
            strategy,
        )
    }
}

/// Generates a protocol's signing scheme wrapper, named `Scheme`, over an individual certificate
/// scheme for signing keys of type `$private_key`.
///
/// Prefix with `batch,` when `<$private_key as Signer>::PublicKey` implements [`BatchVerifier`].
/// A scheme declared with `batch,` verifies attestations and certificates in batches, isolates
/// invalid certificates by bisection in `Verifier::verify_certificates`, and reports
/// `Scheme::is_batchable` as `true`. Without `batch,`, the scheme verifies signatures one by one
/// and reports `Scheme::is_batchable` as `false`.
///
/// `$name` names the signature scheme in the generated docs. The optional `$param: $bound` adds a
/// type parameter to `Scheme`, after the identity type, that `$private_key` may use. The other
/// parameters are those of the scheme macros built on it, such as
/// `impl_certificate_secp256r1` and `impl_certificate_ed25519`.
#[doc(hidden)]
#[macro_export]
macro_rules! impl_certificate_individual {
    ($name:literal, $($args:tt)*) => {
        $crate::impl_certificate_individual!(single, $name, $($args)*);
    };
    (@mode single, single { $($single:tt)* } batch { $($batch:tt)* }) => {
        $($single)*
    };
    (@mode batch, single { $($single:tt)* } batch { $($batch:tt)* }) => {
        $($batch)*
    };
    (
        $mode:ident,
        $name:literal,
        $subject:ty,
        $namespace:ty,
        $faults:ty,
        $private_key:ty
        $(, $param:ident: $bound:path)?
    ) => {
        $crate::cfg_mocks! {
            #[doc = ::core::concat!(
                "Generates a test fixture with Ed25519 identities and ",
                $name,
                " signing schemes."
            )]
            ///
            /// Returns a [`commonware_cryptography::certificate::mocks::Fixture`] whose keys and
            /// scheme instances share a consistent ordering. The fixture draws each signing key
            /// separately from the identity key. `Fixture::private_keys` holds the identity keys.
            pub fn fixture<$($param,)? R>(
                rng: &mut R,
                namespace: &[u8],
                n: u32,
            ) -> $crate::certificate::mocks::Fixture<
                Scheme<$crate::ed25519::PublicKey $(, $param)?>,
            >
            where
                $($param: $bound,)?
                R: rand_core::CryptoRng,
            {
                $crate::certificate::individual::mocks::fixture::<_, $private_key, _>(
                    rng,
                    namespace,
                    n,
                    Scheme::signer,
                    Scheme::verifier,
                )
            }
        }

        #[doc = ::core::concat!($name, " signing scheme wrapper.")]
        #[derive(Clone, Debug)]
        pub struct Scheme<N: commonware_utils::Array $(, $param: $bound)?> {
            /// Verification state, plus the signing material of a signer.
            generic: $crate::certificate::individual::Generic<N, $private_key, $namespace>,
            /// Index of the local participant name for an instance built with [`Self::member`].
            member: Option<commonware_utils::Participant>,
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> Scheme<N $(, $param)?> {
            /// Returns a signer at the name paired with `private_key`'s public key, or `None`
            /// if that public key is absent from the map.
            pub fn signer(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
                private_key: $private_key,
            ) -> Option<Self> {
                Some(Self {
                    generic: $crate::certificate::individual::Generic::signer(
                        namespace,
                        participants,
                        private_key,
                    )?,
                    member: None,
                })
            }

            /// Builds a verifier that can authenticate signatures and certificates.
            ///
            /// A participant without signing material should use [`Self::member`] instead, so the
            /// scheme reports its membership.
            pub fn verifier(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
            ) -> Self {
                Self {
                    generic: $crate::certificate::individual::Generic::verifier(
                        namespace,
                        participants,
                    ),
                    member: None,
                }
            }

            /// Builds a committee member that verifies like [`Self::verifier`] but also knows
            /// its own place in the participant set.
            ///
            /// The instance cannot sign, and [`Roster::me`] returns [`Membership::Member`] at
            /// the position of `name` in the participant set. Returns `None` if `name` is not a
            /// participant.
            ///
            /// [`Roster::me`]: commonware_cryptography::certificate::Roster::me
            /// [`Membership::Member`]: commonware_cryptography::certificate::Membership::Member
            pub fn member(
                namespace: &[u8],
                participants: commonware_utils::ordered::BiMap<
                    N,
                    <$private_key as $crate::Signer>::PublicKey,
                >,
                name: &N,
            ) -> Option<Self> {
                let member =
                    commonware_utils::ordered::Quorum::index(participants.keys(), name)?;
                Some(Self {
                    generic: $crate::certificate::individual::Generic::verifier(
                        namespace,
                        participants,
                    ),
                    member: Some(member),
                })
            }

            /// Encoding configuration that allows unbounded certificate decoding from trusted local
            /// storage.
            pub const fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::UnboundedCodec
            for Scheme<N $(, $param)?> {
            fn certificate_codec_config_unbounded(
            ) -> <<Self as $crate::certificate::Verifier>::Certificate as commonware_codec::Read>::Cfg {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::certificate_codec_config_unbounded()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Verifier
            for Scheme<N $(, $param)?>
        {
            type Subject<'a, D: $crate::Digest> = $subject;
            type Faults = $faults;
            type Certificate = $crate::certificate::individual::Certificate<
                <$private_key as $crate::Signer>::Signature,
            >;

            fn verify_certificate<R, D>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                $crate::impl_certificate_individual!(
                    @mode $mode,
                    single {{
                        let _ = strategy;
                        self.generic.verify_certificate::<Self, _>(rng, subject, certificate)
                    }}
                    batch {
                        self.generic
                            .verify_certificate_batch::<Self, _>(rng, subject, certificate, strategy)
                    }
                )
            }

            $crate::impl_certificate_individual!(
                @mode $mode,
                single {}
                batch {
                    fn verify_certificates<'a, R, D>(
                        &self,
                        rng: &mut R,
                        certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                        strategy: &impl commonware_parallel::Strategy,
                    ) -> $crate::certificate::__private::Vec<bool>
                    where
                        R: rand_core::CryptoRng,
                        D: $crate::Digest,
                    {
                        $crate::certificate::bisect(certificates, |range| {
                            let range =
                                commonware_utils::iter::NonEmpty::try_new(range.iter().cloned())
                                    .expect("bisection ranges are non-empty");
                            self.generic
                                .verify_certificates_batch::<Self, _, _, _>(rng, range, strategy)
                        })
                    }
                }
            );

            fn max_certificate_size(participants: u32) -> usize {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::max_certificate_size(participants)
            }

            fn certificate_codec_config(
                &self,
            ) -> <Self::Certificate as commonware_codec::Read>::Cfg {
                self.generic.certificate_codec_config()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Roster
            for Scheme<N $(, $param)?>
        {
            type Name = N;

            fn me(&self) -> Option<$crate::certificate::Membership> {
                self.generic
                    .signer_index()
                    .map($crate::certificate::Membership::Signer)
                    .or(self.member.map($crate::certificate::Membership::Member))
            }

            fn participants(&self) -> &commonware_utils::ordered::Set<Self::Name> {
                self.generic.participants()
            }
        }

        impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Scheme
            for Scheme<N $(, $param)?>
        {
            type Signature = <$private_key as $crate::Signer>::Signature;

            fn sign<D: $crate::Digest>(
                &self,
                subject: Self::Subject<'_, D>,
            ) -> Option<$crate::certificate::Attestation<Self>> {
                self.generic.sign(subject)
            }

            fn verify_attestation<R, D>(
                &self,
                _rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestation: &$crate::certificate::Attestation<Self>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> bool
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
            {
                self.generic.verify_attestation(&subject, attestation)
            }

            fn verify_attestations<R, D, I>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                attestations: I,
                strategy: &impl commonware_parallel::Strategy,
            ) -> $crate::certificate::Verification<Self>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
            {
                $crate::impl_certificate_individual!(
                    @mode $mode,
                    single {{
                        let _ = strategy;
                        self.generic.verify_attestations(rng, subject, attestations)
                    }}
                    batch {
                        self.generic
                            .verify_attestations_batch(rng, subject, attestations, strategy)
                    }
                )
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                pending: I,
                verified: J,
                strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::Verification<Self>>
            where
                R: rand_core::CryptoRng,
                D: $crate::Digest,
                I: IntoIterator<Item = $crate::certificate::Attestation<Self>>,
                I::IntoIter: ExactSizeIterator,
                J: IntoIterator<Item = &'a $crate::certificate::Attestation<Self>>,
            {
                $crate::certificate::verify_then_assemble::<Self, _, D, _, _>(
                    self, rng, subject, pending, verified, strategy,
                )
            }

            fn assemble<I>(
                &self,
                attestations: commonware_utils::iter::NonEmpty<I>,
                _strategy: &impl commonware_parallel::Strategy,
            ) -> Result<Self::Certificate, $crate::certificate::AssemblyError>
            where
                I: Iterator<Item = $crate::certificate::Attestation<Self>>,
            {
                self.generic.assemble::<Self, _>(attestations)
            }

            fn is_attributable() -> bool {
                $crate::certificate::individual::Generic::<N, $private_key, $namespace>::is_attributable()
            }

            fn is_batchable() -> bool {
                $crate::impl_certificate_individual!(@mode $mode, single { false } batch { true })
            }
        }

        $crate::cfg_bundler! {
            impl<N: commonware_utils::Array $(, $param: $bound)?> $crate::certificate::Bundler
                for Scheme<N $(, $param)?>
            {
                type Bundle = $crate::certificate::individual::Bundle<Self::Signature>;

                fn bundle<'a, I>(
                    &self,
                    attestations: commonware_utils::iter::NonEmpty<I>,
                ) -> Result<Self::Bundle, $crate::certificate::AssemblyError>
                where
                    I: Iterator<Item = &'a $crate::certificate::Attestation<Self>>,
                {
                    self.generic.bundle::<Self, _>(attestations)
                }

                fn verify_bundle<R, D>(
                    &self,
                    _rng: &mut R,
                    terms: &[$crate::certificate::Term<'_, Self, D>],
                    bundle: &Self::Bundle,
                    _strategy: &impl commonware_parallel::Strategy,
                ) -> bool
                where
                    R: rand_core::CryptoRng,
                    D: $crate::Digest,
                {
                    self.generic.verify_bundle(terms, bundle)
                }

                fn verify_claims<R, D>(
                    &self,
                    _rng: &mut R,
                    claims: &[$crate::certificate::Claim<'_, '_, Self, D>],
                    strategy: &impl commonware_parallel::Strategy,
                ) -> $crate::certificate::__private::Vec<bool>
                where
                    R: rand_core::CryptoRng,
                    D: $crate::Digest,
                {
                    self.generic.verify_claims(claims, strategy)
                }

                fn max_bundle_size(terms: u32) -> usize {
                    Self::Bundle::max_encode_size(terms)
                }

                fn bundle_codec_config(
                    terms: u32,
                ) -> <Self::Bundle as commonware_codec::Read>::Cfg {
                    commonware_utils::Widen::widen(terms)
                }
            }
        }
    };
}

#[test]
fn generic_debug_requires_only_scheme_bounds() {
    fn assert_debug<T: fmt::Debug>() {}

    fn check<P: Array, K: Signer, N: Namespace>() {
        assert_debug::<Generic<P, K, N>>();
    }

    check::<crate::ed25519::PublicKey, crate::ed25519::PrivateKey, Vec<u8>>();
}
