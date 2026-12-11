//! Combine multiple certificate [`Scheme`](crate::certificate::Scheme)s into one flat,
//! static-dispatch verifier scheme without trait objects.
//!
//! When a protocol changes certificate schemes across scopes (such as consensus epochs), consumers
//! must hold certificates from every era in one archive and type. [`crate::impl_certificate_indexed!`]
//! generates flat enums (`Kind`, `Scheme`, `Certificate`, `Config`, and `Provider`) for any number
//! of scheme kinds. Each certificate encodes identically to its native scheme with no tag byte.
//!
//! # Scope-driven decoding
//!
//! Container types encode the scope ahead of the certificate and narrow the codec configuration
//! through [`ScopeCfg`](crate::certificate::ScopeCfg):
//!
//! ```text
//!   container  [ scope ][ ... ][ certificate ]
//!                 |
//!                 +--> Config::for_scope(scope) --> Kind variant cfg
//! ```
//!
//! Callers obtain storage codec configurations from the `Provider` via
//! [`Provider::certificate_codec_config_unbounded`](crate::certificate::Provider::certificate_codec_config_unbounded).
//!
//! # Verification
//!
//! The scheme of a scope holds the native scheme of one variant, and every verification runs on
//! that scheme. [`Verifier::verify_certificates_bisect`](crate::certificate::Verifier::verify_certificates_bisect)
//! hands the certificates of the variant to the native scheme's own implementation, so a scope
//! whose scheme verifies a batch at once does so whatever the other variants are:
//!
//! ```text
//!   scope --> Scheme::A(native scheme of A)
//!
//!   verify_certificates_bisect   [ A(a0), A(a1), B(b0), A(a2) ]
//!                                    |      |              |
//!                                    v      v              v
//!   native bisect of A           [   a0,    a1,            a2 ]   one batch if A batches,
//!                                    |      |              |      else one by one
//!                                    v      v              v
//!   result                       [   r0,    r1,   false,   r2 ]
//! ```
//!
//! A certificate of another variant is not valid in the scope. `is_batchable()` and
//! `is_attributable()` have no scope to look at, so they answer for the type: `true` only if
//! every variant's scheme answers `true`.

use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, Write};
use commonware_utils::sync::RwLock;
use std::{collections::BTreeMap, fmt::Debug, sync::Arc};

/// Re-exports used by [`crate::impl_certificate_indexed!`] so downstream crates need no extra
/// imports.
#[doc(hidden)]
pub mod __private {
    use crate::certificate::Scheme;
    pub use crate::{
        Digest,
        certificate::{
            self, AssemblyError, Attestation, Membership, ScopeCfg, Scoped, Verification, Verifier,
        },
    };
    pub use bytes::BufMut;
    pub use commonware_codec::{Buf, EncodeSize, Error, Read, Write};
    pub use commonware_parallel::Strategy;
    pub use commonware_utils::{iter::NonEmpty, ordered::Set};
    pub use rand_core::CryptoRng;
    pub use std::{sync::Arc, vec::Vec};

    /// Read configuration of a verifier's certificate.
    pub type CfgOf<S> = <<S as Verifier>::Certificate as Read>::Cfg;

    /// Wraps a scope in an indexed scheme built from it, keeping whether the scope may sign.
    ///
    /// `build` receives the scope itself, never its scheme, so a verify-only scope stays
    /// verify-only.
    pub fn wrap<S: Scheme, T: Scheme>(
        scoped: Scoped<S>,
        build: impl FnOnce(Scoped<S>) -> T,
    ) -> Scoped<T> {
        let can_sign = scoped.can_sign;
        Scoped {
            scheme: Arc::new(build(scoped)),
            can_sign,
        }
    }

    /// Returns the [`Membership`] of the scope's scheme.
    pub fn me<S: Scheme>(scoped: &Scoped<S>) -> Option<Membership> {
        scoped.scheme.me()
    }

    /// Returns the participants of the scope's scheme.
    pub fn participants<S: Scheme>(scoped: &Scoped<S>) -> &Set<S::Name> {
        scoped.scheme.participants()
    }
}

/// Dynamic mapping from scope `Sc` to a scheme kind `K`, extended as scopes are decided.
///
/// Once a scope is named, its scheme kind never changes:
///
/// ```text
///   scope             0      1      2      3
///   Index::new()      -      -      -      -
///   set(0, Bls)       Bls    -      -      -
///   set(1, MlDsa)     Bls    MlDsa  -      -
///   set(2, FnDsa)     Bls    MlDsa  FnDsa  -
/// ```
///
/// Clones share one index. On restart, repopulate every scope whose certificates may be read
/// from storage before opening archives.
#[derive(Clone, Debug)]
pub struct Index<Sc, K>(Arc<RwLock<BTreeMap<Sc, K>>>);

impl<Sc, K> Default for Index<Sc, K> {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(BTreeMap::new())))
    }
}

impl<Sc, K> Index<Sc, K>
where
    Sc: Ord + Copy + Debug + Send + Sync + 'static,
    K: Copy + Eq + Debug + Send + Sync + 'static,
{
    /// Returns an empty index that names no scope.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `scope` uses `kind`.
    ///
    /// # Panics
    ///
    /// Panics if `scope` is already assigned a different kind.
    pub fn set(&self, scope: Sc, kind: K) {
        let existing = *self.0.write().entry(scope).or_insert(kind);
        assert_eq!(
            existing, kind,
            "index must not change the kind for scope {scope:?}"
        );
    }

    /// Returns the kind recorded for `scope`, or `None` if undecided.
    pub fn get(&self, scope: Sc) -> Option<K> {
        self.0.read().get(&scope).copied()
    }
}

/// Uninhabited signature type for verify-only indexed schemes.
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
            "cryptography::certificate::indexed::Signature",
            "Scheme does not sign",
        ))
    }
}

/// Generates a flat, static-dispatch indexed certificate verifier scheme in the current module.
///
/// The first argument names the provider `Scope` type, followed by at least one
/// `Variant => SchemeType` entry. All listed schemes must share the same `Subject`, `Faults`, and
/// `Name` types, and their certificate codec configurations must implement
/// [`ScopeCfg`](crate::certificate::ScopeCfg) for the chosen scope type.
///
/// Generates `Kind`, `Scheme`, `Certificate`, `Config`, and `Provider`.
#[macro_export]
macro_rules! impl_certificate_indexed {
    (
        @impl $scope:ty;
        $first_scheme:ty;
        $($variant:ident => $scheme:ty),+
    ) => {
        /// Variant selector for this indexed verifier.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Kind {
            $(
                /// Configured era.
                $variant,
            )+
        }

        /// The verify-only scheme of one scope, backed by its era's native scheme.
        ///
        /// [`me`](commonware_cryptography::certificate::Roster::me) reports the native
        /// scheme's [`Membership`](commonware_cryptography::certificate::Membership) so
        /// callers can inspect the committee, while
        /// [`sign`](commonware_cryptography::certificate::Scheme::sign) always returns `None`.
        /// Its [`Signature`](commonware_cryptography::certificate::indexed::Signature) is
        /// uninhabited, so it cannot drive an engine that votes. Certificates are verified by
        /// the native scheme, with its batch verification if it has one.
        #[derive(Clone, Debug)]
        pub enum Scheme {
            $(
                /// Configured era.
                $variant($crate::certificate::indexed::__private::Scoped<$scheme>),
            )+
        }

        /// A certificate from one of the configured eras, encoded identically to that era's
        /// native certificate with no tag byte.
        #[allow(clippy::large_enum_variant)]
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum Certificate {
            $(
                /// Configured era.
                $variant(<$scheme as $crate::certificate::indexed::__private::Verifier>::Certificate),
            )+
        }

        impl $crate::certificate::indexed::__private::Write for Certificate {
            fn write(&self, writer: &mut impl $crate::certificate::indexed::__private::BufMut) {
                match self {
                    $(Self::$variant(cert) => cert.write(writer),)+
                }
            }
        }

        impl $crate::certificate::indexed::__private::EncodeSize for Certificate {
            fn encode_size(&self) -> usize {
                match self {
                    $(Self::$variant(cert) => cert.encode_size(),)+
                }
            }
        }

        /// Codec configuration for [`Certificate`].
        #[derive(Clone)]
        pub enum Config {
            $(
                /// Decode a certificate of this era.
                $variant($crate::certificate::indexed::__private::CfgOf<$scheme>),
            )+
            /// Resolve the scheme kind from the scope via
            /// [`Index`](commonware_cryptography::certificate::indexed::Index).
            Select(
                $crate::certificate::indexed::Index<$scope, Kind>,
                $($crate::certificate::indexed::__private::CfgOf<$scheme>,)+
            ),
        }

        impl ::core::fmt::Debug for Config {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self {
                    $(Self::$variant(_) => f.write_str(::core::stringify!($variant)),)+
                    Self::Select(..) => f.write_str("Select"),
                }
            }
        }

        impl $crate::certificate::indexed::__private::ScopeCfg<$scope> for Config {
            #[allow(non_snake_case)]
            fn for_scope(&self, scope: $scope) -> ::core::result::Result<Self, $crate::certificate::indexed::__private::Error> {
                match self {
                    $(Self::$variant(cfg) => ::core::result::Result::Ok(Self::$variant(
                        <$crate::certificate::indexed::__private::CfgOf<$scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope(cfg, scope)?,
                    )),)+
                    Self::Select(index, $($variant),+) => match index.get(scope) {
                        $(::core::option::Option::Some(Kind::$variant) => {
                            ::core::result::Result::Ok(Self::$variant(
                                <$crate::certificate::indexed::__private::CfgOf<$scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope(
                                    $variant, scope,
                                )?,
                            ))
                        })+
                        ::core::option::Option::None => ::core::result::Result::Err(
                            $crate::certificate::indexed::__private::Error::Invalid(
                                ::core::concat!(::core::module_path!(), "::Certificate"),
                                "unknown scope for indexed certificate",
                            ),
                        ),
                    },
                }
            }
        }

        impl $crate::certificate::indexed::__private::Read for Certificate {
            type Cfg = Config;

            fn read_cfg(
                reader: &mut impl $crate::certificate::indexed::__private::Buf,
                cfg: &Self::Cfg,
            ) -> ::core::result::Result<Self, $crate::certificate::indexed::__private::Error> {
                match cfg {
                    $(Config::$variant(cfg) => {
                        <<$scheme as $crate::certificate::indexed::__private::Verifier>::Certificate as $crate::certificate::indexed::__private::Read>::read_cfg(
                            reader, cfg,
                        )
                        .map(Self::$variant)
                    })+
                    Config::Select(..) => ::core::result::Result::Err($crate::certificate::indexed::__private::Error::Invalid(
                        ::core::concat!(::core::module_path!(), "::Certificate"),
                        "scheme of the certificate is not resolved",
                    )),
                }
            }
        }

        // Quorums follow the first era's fault model, so every era must share it.
        const _: fn() = || {
            fn same_faults<S: $crate::certificate::indexed::__private::Verifier<Faults = F>, F>() {}
            $(same_faults::<$scheme, <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Faults>();)+
        };

        impl $crate::certificate::indexed::__private::Verifier for Scheme {
            type Subject<'a, D: $crate::certificate::indexed::__private::Digest> = <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Subject<'a, D>;
            type Faults = <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Faults;
            type Name = <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Name;
            type Certificate = Certificate;

            fn verify_certificate<R, D>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> bool
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
            {
                match (self, certificate) {
                    $((Self::$variant(scheme), Certificate::$variant(cert)) => {
                        scheme.verify_certificate(rng, subject, cert, strategy)
                    })+
                    #[allow(unreachable_patterns)]
                    _ => false,
                }
            }

            fn verify_certificates<'a, R, D, I>(
                &self,
                rng: &mut R,
                certificates: $crate::certificate::indexed::__private::NonEmpty<I>,
                strategy: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> bool
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
                I: ::core::iter::Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
            {
                match self {
                    $(Self::$variant(scheme) => {
                        let mut batch = $crate::certificate::indexed::__private::Vec::new();
                        for (subject, certificate) in certificates {
                            #[allow(irrefutable_let_patterns)]
                            let Certificate::$variant(cert) = certificate else {
                                return false;
                            };
                            batch.push((subject, cert));
                        }
                        let batch = $crate::certificate::indexed::__private::NonEmpty::try_new(batch.into_iter())
                            .expect("certificate batch must not be empty");
                        scheme.verify_certificates(rng, batch, strategy)
                    })+
                }
            }

            fn verify_certificates_bisect<'a, R, D>(
                &self,
                rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> $crate::certificate::indexed::__private::Vec<bool>
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
                Self::Subject<'a, D>: ::core::marker::Copy,
            {
                match self {
                    $(Self::$variant(scheme) => {
                        // Collect the certificates of this era as native certificates.
                        let mut native = $crate::certificate::indexed::__private::Vec::with_capacity(certificates.len());
                        for &(subject, certificate) in certificates {
                            #[allow(irrefutable_let_patterns)]
                            if let Certificate::$variant(certificate) = certificate {
                                native.push((subject, certificate));
                            }
                        }

                        // The scheme of the era verifies them its own way.
                        let verified = scheme.verify_certificates_bisect(rng, &native, strategy);
                        if verified.len() == certificates.len() {
                            return verified;
                        }

                        // A certificate of another era is not valid in this scope.
                        let mut verified = verified.into_iter();
                        certificates
                            .iter()
                            .map(|(_, certificate)| match certificate {
                                Certificate::$variant(_) => verified
                                    .next()
                                    .expect("scheme must return one result per certificate"),
                                #[allow(unreachable_patterns)]
                                _ => false,
                            })
                            .collect()
                    })+
                }
            }

            /// Returns whether every era's scheme benefits from batch verification. An era
            /// verifies with its own scheme whatever this returns.
            fn is_batchable() -> bool {
                $(<$scheme as $crate::certificate::indexed::__private::Verifier>::is_batchable())&&+
            }

            fn max_certificate_size(participants: u32) -> usize {
                0 $(.max(<$scheme as $crate::certificate::indexed::__private::Verifier>::max_certificate_size(participants)))+
            }

            fn certificate_codec_config(&self) -> Config {
                match self {
                    $(Self::$variant(scheme) => {
                        Config::$variant(scheme.certificate_codec_config())
                    })+
                }
            }
        }

        impl $crate::certificate::indexed::__private::certificate::Roster for Scheme {
            /// Reports the native scheme's
            /// [`Membership`](commonware_cryptography::certificate::Membership), although
            /// [`Self::sign`] never signs.
            fn me(&self) -> ::core::option::Option<$crate::certificate::indexed::__private::Membership> {
                match self {
                    $(Self::$variant(scheme) => $crate::certificate::indexed::__private::me(scheme),)+
                }
            }

            fn participants(&self) -> &$crate::certificate::indexed::__private::Set<<Self as $crate::certificate::indexed::__private::Verifier>::Name> {
                match self {
                    $(Self::$variant(scheme) => $crate::certificate::indexed::__private::participants(scheme),)+
                }
            }
        }

        impl $crate::certificate::indexed::__private::certificate::Scheme for Scheme {
            type Signature = $crate::certificate::indexed::Signature;

            fn sign<D: $crate::certificate::indexed::__private::Digest>(
                &self,
                _: <Self as $crate::certificate::indexed::__private::Verifier>::Subject<'_, D>,
            ) -> ::core::option::Option<$crate::certificate::indexed::__private::Attestation<Self>> {
                ::core::option::Option::None
            }

            fn verify_attestation<R, D>(
                &self,
                _: &mut R,
                _: <Self as $crate::certificate::indexed::__private::Verifier>::Subject<'_, D>,
                _: &$crate::certificate::indexed::__private::Attestation<Self>,
                _: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> bool
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
            {
                false
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                _: &mut R,
                _: <Self as $crate::certificate::indexed::__private::Verifier>::Subject<'_, D>,
                pending: I,
                _: J,
                _: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> ::core::result::Result<Certificate, $crate::certificate::indexed::__private::Verification<Self>>
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
                I: ::core::iter::IntoIterator<Item = $crate::certificate::indexed::__private::Attestation<Self>>,
                I::IntoIter: ::core::iter::ExactSizeIterator + ::core::marker::Send,
                J: ::core::iter::IntoIterator<Item = &'a $crate::certificate::indexed::__private::Attestation<Self>>,
                J::IntoIter: ::core::marker::Send,
            {
                let invalid = pending
                    .into_iter()
                    .map(|attestation| attestation.signer)
                    .collect();
                ::core::result::Result::Err($crate::certificate::indexed::__private::Verification::new($crate::certificate::indexed::__private::Vec::new(), invalid))
            }

            fn assemble<I>(
                &self,
                _: $crate::certificate::indexed::__private::NonEmpty<I>,
                _: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> ::core::result::Result<Certificate, $crate::certificate::indexed::__private::AssemblyError>
            where
                I: ::core::iter::Iterator<Item = $crate::certificate::indexed::__private::Attestation<Self>> + ::core::marker::Send,
            {
                ::core::result::Result::Err($crate::certificate::indexed::__private::AssemblyError::RecoveryFailed)
            }

            fn is_attributable() -> bool {
                $(<$scheme as $crate::certificate::indexed::__private::certificate::Scheme>::is_attributable())&&+
            }
        }

        /// Supplies each scope's [`Scheme`] by delegating to the era provider selected for that
        /// scope.
        #[derive(Clone, Debug)]
        pub struct Provider<$($variant),+>(
            $crate::certificate::indexed::Index<$scope, Kind>,
            $($variant,)+
        );

        impl<$($variant),+> Provider<$($variant),+> {
            /// Creates a provider backed by `index` and one provider per scheme kind.
            #[allow(non_snake_case)]
            pub fn new(
                index: $crate::certificate::indexed::Index<$scope, Kind>,
                $($variant: $variant,)+
            ) -> Self {
                Self(index, $($variant,)+)
            }
        }

        const _: () = {
            struct Schemes;
            trait KindSchemes {
                $(type $variant;)+
            }

            impl KindSchemes for Schemes {
                $(type $variant = $scheme;)+
            }

            impl<$($variant),+> $crate::certificate::indexed::__private::certificate::Provider for Provider<$($variant),+>
            where
                $($variant: $crate::certificate::indexed::__private::certificate::Provider<
                    Scope = $scope,
                    Scheme = <Schemes as KindSchemes>::$variant,
                >,)+
            {
                type Scope = $scope;
                type Scheme = Scheme;

                fn scoped(&self, scope: $scope) -> ::core::option::Option<$crate::certificate::indexed::__private::Scoped<Scheme>> {
                    #[allow(non_snake_case)]
                    let Self(index, $($variant),+) = self;
                    ::core::option::Option::Some(match index.get(scope)? {
                        $(Kind::$variant => $crate::certificate::indexed::__private::wrap($variant.scoped(scope)?, Scheme::$variant),)+
                    })
                }

                fn scheme(&self, scope: $scope) -> ::core::option::Option<$crate::certificate::indexed::__private::Arc<Scheme>> {
                    #[allow(non_snake_case)]
                    let Self(index, $($variant),+) = self;
                    ::core::option::Option::Some($crate::certificate::indexed::__private::Arc::new(match index.get(scope)? {
                        $(Kind::$variant => {
                            Scheme::$variant($crate::certificate::indexed::__private::Scoped::scheme($variant.scheme(scope)?))
                        })+
                    }))
                }

                fn certificate_codec_config_unbounded(&self) -> Config {
                    #[allow(non_snake_case)]
                    let Self(index, $($variant),+) = self;
                    Config::Select(
                        index.clone(),
                        $($variant.certificate_codec_config_unbounded(),)+
                    )
                }
            }
        };
    };
    (
        $scope:ty;
        $first_variant:ident => $first_scheme:ty
        $(, $variant:ident => $scheme:ty)* $(,)?
    ) => {
        $crate::impl_certificate_indexed!(
            @impl $scope;
            $first_scheme;
            $first_variant => $first_scheme $(, $variant => $scheme)*
        );
    };
}

// The tests pair ed25519 with secp256r1, which is ALPHA.
#[cfg(test)]
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
mod tests {
    use super::*;
    use crate::{
        Digest, Hasher as _, Sha256, Signer as _,
        certificate::{
            AssemblyError, Attestation, ConstantProvider, Membership, Provider as _, Roster as _,
            Scheme as _, ScopeCfg as _, Scoped, Subject, Verification, Verifier,
        },
        ed25519::{self, PublicKey},
        secp256r1,
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_parallel::{Sequential, Strategy};
    use commonware_utils::{
        Faults as _, N3f1,
        iter::NonEmpty,
        non_empty,
        ordered::{BiMap, Set},
        test_rng,
    };
    use rand_core::CryptoRng;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone, Copy, Debug)]
    pub struct TestSubject<'a, D: Digest>(&'a D);

    impl<D: Digest> Subject for TestSubject<'_, D> {
        type Namespace = Vec<u8>;

        fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
            derived
        }

        fn message(&self) -> Bytes {
            self.0.encode()
        }
    }

    #[allow(dead_code)]
    mod ed {
        use super::TestSubject;
        use crate::impl_certificate_ed25519;

        impl_certificate_ed25519!(TestSubject<'a, D>, Vec<u8>, commonware_utils::N3f1);
    }

    #[allow(dead_code)]
    mod secp {
        use super::TestSubject;
        use crate::impl_certificate_secp256r1;

        impl_certificate_secp256r1!(TestSubject<'a, D>, Vec<u8>, commonware_utils::N3f1);
    }

    mod two_kind {
        use super::{PublicKey, ed, secp};

        crate::impl_certificate_indexed!(
            u64;
            Ed25519 => ed::Scheme,
            Secp256r1 => secp::Scheme<PublicKey>,
        );
    }

    #[test]
    fn decodes_and_verifies_generic_subject_across_scopes() {
        let mut rng = test_rng();
        let ed_keys: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
        let names: Set<PublicKey> = Set::try_from(
            ed_keys
                .iter()
                .map(ed25519::PrivateKey::public_key)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let secp_keys: Vec<_> = (0..4)
            .map(secp256r1::standard::PrivateKey::from_seed)
            .collect();
        let secp_participants: BiMap<PublicKey, secp256r1::standard::PublicKey> = BiMap::try_from(
            ed_keys
                .iter()
                .zip(&secp_keys)
                .map(|(e, s)| (e.public_key(), s.public_key()))
                .collect::<Vec<_>>(),
        )
        .unwrap();

        let index = Index::new();
        index.set(0u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Secp256r1);
        let provider = two_kind::Provider::new(
            index,
            ConstantProvider::<_, u64>::new(ed::Scheme::verifier(b"multi-ed", names.clone())),
            ConstantProvider::<_, u64>::new(secp::Scheme::verifier(
                b"multi-p256",
                secp_participants.clone(),
            )),
        );
        let cfg = provider.certificate_codec_config_unbounded();

        let digest = Sha256::hash(&[b"hello"]);
        let subject = TestSubject(&digest);

        let ed_schemes: Vec<_> = ed_keys
            .iter()
            .map(|k| ed::Scheme::signer(b"multi-ed", names.clone(), k.clone()).unwrap())
            .collect();
        let ed_atts: Vec<_> = ed_schemes
            .iter()
            .map(|s| s.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let ed_cert = ed_schemes[0]
            .assemble(non_empty![@ed_atts], &Sequential)
            .unwrap()
            .encode();

        let secp_schemes: Vec<_> = secp_keys
            .iter()
            .map(|k| {
                secp::Scheme::<PublicKey>::signer(
                    b"multi-p256",
                    secp_participants.clone(),
                    k.clone(),
                )
                .unwrap()
            })
            .collect();
        let secp_atts: Vec<_> = secp_schemes
            .iter()
            .map(|s| s.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let secp_cert = secp_schemes[0]
            .assemble(non_empty![@secp_atts], &Sequential)
            .unwrap()
            .encode();

        for (scope, raw) in [(0u64, ed_cert), (1u64, secp_cert)] {
            let scoped_cfg = cfg.for_scope(scope).unwrap();
            let decoded = two_kind::Certificate::decode_cfg(raw.clone(), &scoped_cfg).unwrap();
            assert_eq!(decoded.encode(), raw);
            let verifier = provider.scoped(scope).unwrap();
            assert!(verifier.verify_certificate(&mut rng, subject, &decoded, &Sequential));
            let wrong = provider.scoped(1 - scope).unwrap();
            assert!(!wrong.verify_certificate(&mut rng, subject, &decoded, &Sequential));
        }

        assert!(cfg.for_scope(2u64).is_err());
        assert!(two_kind::Certificate::decode_cfg(Bytes::new(), &cfg).is_err());
        assert!(Signature::decode(Bytes::new()).is_err());
        assert_eq!(
            <two_kind::Scheme as Verifier>::Faults::quorum(4),
            N3f1::quorum(4)
        );
        assert_eq!(
            two_kind::Scheme::max_certificate_size(10),
            ed::Scheme::max_certificate_size(10)
                .max(secp::Scheme::<PublicKey>::max_certificate_size(10))
        );
    }

    /// Serves one scheme as a verify-only scope for every scope.
    #[derive(Clone, Debug)]
    struct VerifierOnly<S>(Arc<S>);

    impl<S: crate::certificate::Scheme> crate::certificate::Provider for VerifierOnly<S> {
        type Scope = u64;
        type Scheme = S;

        fn scoped(&self, _: u64) -> Option<Scoped<S>> {
            Some(Scoped::verifier(self.0.clone()))
        }

        fn certificate_codec_config_unbounded(&self) -> <S::Certificate as Read>::Cfg {
            self.0.certificate_codec_config()
        }
    }

    #[test]
    fn provider_keeps_whether_each_scope_may_sign() {
        let ed_keys: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
        let names: Set<PublicKey> = Set::try_from(
            ed_keys
                .iter()
                .map(ed25519::PrivateKey::public_key)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let secp_keys: Vec<_> = (0..4)
            .map(secp256r1::standard::PrivateKey::from_seed)
            .collect();
        let secp_participants: BiMap<PublicKey, secp256r1::standard::PublicKey> = BiMap::try_from(
            ed_keys
                .iter()
                .zip(&secp_keys)
                .map(|(e, s)| (e.public_key(), s.public_key()))
                .collect::<Vec<_>>(),
        )
        .unwrap();

        // Era zero serves a signer only as a verify-only scope. Era one serves a signer.
        let ed_signer = ed::Scheme::signer(b"multi-ed", names, ed_keys[1].clone()).unwrap();
        let secp_signer = secp::Scheme::<PublicKey>::signer(
            b"multi-p256",
            secp_participants,
            secp_keys[2].clone(),
        )
        .unwrap();
        let index = Index::new();
        index.set(0u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Secp256r1);
        let provider = two_kind::Provider::new(
            index,
            VerifierOnly(Arc::new(ed_signer)),
            ConstantProvider::<_, u64>::new(secp_signer.clone()),
        );

        // A verify-only era yields no scheme, from either entry point.
        assert!(provider.scoped(0).unwrap().into_scheme().is_none());
        assert!(provider.scheme(0).is_none());

        // A signing era yields an indexed scheme that reports the native membership but never
        // signs.
        assert!(provider.scoped(1).unwrap().into_scheme().is_some());
        let scheme = provider.scheme(1).unwrap();
        assert_eq!(scheme.me(), secp_signer.me());
        assert!(scheme.me().is_some());
        assert_eq!(scheme.participants(), secp_signer.participants());
        let digest = Sha256::hash(&[b"hello"]);
        assert!(scheme.sign::<Sha256Digest>(TestSubject(&digest)).is_none());

        // An undecided scope yields nothing.
        assert!(provider.scoped(2).is_none());
        assert!(provider.scheme(2).is_none());
    }

    #[test]
    #[should_panic(expected = "index must not change the kind")]
    fn index_panics_on_conflicting_kind() {
        let index = Index::new();
        index.set(1u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Secp256r1);
    }

    /// How often a [Counted] scheme was asked to verify one certificate, and how often a batch.
    #[derive(Debug, Default)]
    struct Calls {
        single: AtomicUsize,
        batch: AtomicUsize,
    }

    impl Calls {
        /// Returns the number of single verifications and of batch verifications so far.
        fn get(&self) -> (usize, usize) {
            (
                self.single.load(Ordering::Relaxed),
                self.batch.load(Ordering::Relaxed),
            )
        }
    }

    /// Verify-only scheme that counts the verifications it forwards to `S`.
    #[derive(Clone, Debug)]
    pub struct Counted<S> {
        inner: S,
        calls: Arc<Calls>,
    }

    impl<S: crate::certificate::Scheme> Verifier for Counted<S> {
        type Subject<'a, D: Digest> = S::Subject<'a, D>;
        type Faults = S::Faults;
        type Name = S::Name;
        type Certificate = S::Certificate;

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
            self.calls.single.fetch_add(1, Ordering::Relaxed);
            self.inner
                .verify_certificate(rng, subject, certificate, strategy)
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
            self.calls.batch.fetch_add(1, Ordering::Relaxed);
            self.inner.verify_certificates(rng, certificates, strategy)
        }

        fn is_batchable() -> bool {
            S::is_batchable()
        }

        fn max_certificate_size(participants: u32) -> usize {
            S::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.inner.certificate_codec_config()
        }
    }

    impl<S: crate::certificate::Scheme> crate::certificate::Roster for Counted<S> {
        fn me(&self) -> Option<Membership> {
            self.inner.me()
        }

        fn participants(&self) -> &Set<Self::Name> {
            self.inner.participants()
        }
    }

    impl<S: crate::certificate::Scheme> crate::certificate::Scheme for Counted<S> {
        type Signature = S::Signature;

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
            let invalid = pending.into_iter().map(|pending| pending.signer).collect();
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
            S::is_attributable()
        }
    }

    /// An index over ed25519, which verifies a batch at once, and secp256r1, which does not.
    #[allow(dead_code)]
    mod counted {
        use super::{Counted, PublicKey, ed, secp};

        crate::impl_certificate_indexed!(
            u64;
            Ed25519 => Counted<ed::Scheme>,
            Secp256r1 => Counted<secp::Scheme<PublicKey>>,
        );
    }

    /// A committee that signs with ed25519 and with secp256r1, behind one counted scheme each.
    struct Committee {
        ed: Vec<ed::Scheme>,
        secp: Vec<secp::Scheme<PublicKey>>,
        ed_calls: Arc<Calls>,
        secp_calls: Arc<Calls>,
    }

    impl Committee {
        fn new() -> Self {
            let ed_keys: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
            let names: Vec<_> = ed_keys
                .iter()
                .map(ed25519::PrivateKey::public_key)
                .collect();
            let secp_keys: Vec<_> = (0..4)
                .map(secp256r1::standard::PrivateKey::from_seed)
                .collect();
            let secp_participants: BiMap<PublicKey, secp256r1::standard::PublicKey> =
                BiMap::try_from(
                    names
                        .iter()
                        .cloned()
                        .zip(secp_keys.iter().map(|key| key.public_key()))
                        .collect::<Vec<_>>(),
                )
                .unwrap();
            let names = Set::try_from(names).unwrap();
            Self {
                ed: ed_keys
                    .into_iter()
                    .map(|key| ed::Scheme::signer(b"counted-ed", names.clone(), key).unwrap())
                    .collect(),
                secp: secp_keys
                    .into_iter()
                    .map(|key| {
                        secp::Scheme::signer(b"counted-p256", secp_participants.clone(), key)
                            .unwrap()
                    })
                    .collect(),
                ed_calls: Arc::default(),
                secp_calls: Arc::default(),
            }
        }

        /// Returns a certificate of every member over `digest` in the ed25519 era.
        fn ed_certificate(&self, digest: &Sha256Digest) -> counted::Certificate {
            let attestations: Vec<_> = self
                .ed
                .iter()
                .map(|scheme| scheme.sign(TestSubject(digest)).unwrap())
                .collect();
            let certificate = self.ed[0].assemble(non_empty![@attestations], &Sequential);
            counted::Certificate::Ed25519(certificate.unwrap())
        }

        /// Returns a certificate of every member over `digest` in the secp256r1 era.
        fn secp_certificate(&self, digest: &Sha256Digest) -> counted::Certificate {
            let attestations: Vec<_> = self
                .secp
                .iter()
                .map(|scheme| scheme.sign(TestSubject(digest)).unwrap())
                .collect();
            let certificate = self.secp[0].assemble(non_empty![@attestations], &Sequential);
            counted::Certificate::Secp256r1(certificate.unwrap())
        }

        /// Returns the indexed scheme of a scope in the ed25519 era.
        fn ed_scheme(&self) -> counted::Scheme {
            counted::Scheme::Ed25519(Scoped::verifier(Arc::new(Counted {
                inner: self.ed[0].clone(),
                calls: self.ed_calls.clone(),
            })))
        }

        /// Returns the indexed scheme of a scope in the secp256r1 era.
        fn secp_scheme(&self) -> counted::Scheme {
            counted::Scheme::Secp256r1(Scoped::verifier(Arc::new(Counted {
                inner: self.secp[0].clone(),
                calls: self.secp_calls.clone(),
            })))
        }
    }

    /// Returns `count` distinct digests.
    fn digests(count: u8) -> Vec<Sha256Digest> {
        (0..count).map(|i| Sha256::hash(&[&[i]])).collect()
    }

    /// Pairs each digest with the certificate at the same position.
    fn pairs<'a>(
        digests: &'a [Sha256Digest],
        certificates: &'a [counted::Certificate],
    ) -> Vec<(TestSubject<'a, Sha256Digest>, &'a counted::Certificate)> {
        digests.iter().map(TestSubject).zip(certificates).collect()
    }

    #[test]
    fn bisect_verifies_a_batch_with_the_scheme_of_the_scope() {
        let committee = Committee::new();
        let digests = digests(4);
        let certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.ed_certificate(digest))
            .collect();
        let batch = pairs(&digests, &certificates);
        let mut rng = test_rng();

        // The indexed scheme is not batchable as a type, because secp256r1 is not.
        assert!(!counted::Scheme::is_batchable());
        assert!(ed::Scheme::is_batchable());

        // Four valid certificates of the ed25519 era take one batch verification.
        let scheme = committee.ed_scheme();
        let verified = scheme.verify_certificates_bisect(&mut rng, &batch, &Sequential);
        assert_eq!(verified, [true; 4]);
        assert_eq!(committee.ed_calls.get(), (0, 1));

        // A scope a provider hands out verifies the same way.
        let scoped = Scoped::verifier(Arc::new(scheme));
        let verified = scoped.verify_certificates_bisect(&mut rng, &batch, &Sequential);
        assert_eq!(verified, [true; 4]);
        assert_eq!(committee.ed_calls.get(), (0, 2));
        assert_eq!(committee.secp_calls.get(), (0, 0));
    }

    #[test]
    fn bisect_finds_the_invalid_certificate_of_a_batch() {
        let committee = Committee::new();
        let digests = digests(4);
        let mut certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.ed_certificate(digest))
            .collect();

        // The third certificate signs another digest than its subject.
        certificates[2] = committee.ed_certificate(&Sha256::hash(&[b"other"]));
        let batch = pairs(&digests, &certificates);

        // Bisection verifies batches only: the whole, both halves, and the two of the bad half.
        let scoped = Scoped::verifier(Arc::new(committee.ed_scheme()));
        let verified = scoped.verify_certificates_bisect(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, true, false, true]);
        assert_eq!(committee.ed_calls.get(), (0, 5));
    }

    #[test]
    fn bisect_rejects_a_certificate_of_another_variant() {
        let committee = Committee::new();
        let digests = digests(3);
        let certificates = [
            committee.ed_certificate(&digests[0]),
            committee.secp_certificate(&digests[1]),
            committee.ed_certificate(&digests[2]),
        ];
        let batch = pairs(&digests, &certificates);

        // The secp256r1 certificate is not valid in an ed25519 scope. The other two still
        // verify, in one batch.
        let scoped = Scoped::verifier(Arc::new(committee.ed_scheme()));
        let verified = scoped.verify_certificates_bisect(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, false, true]);
        assert_eq!(committee.ed_calls.get(), (0, 1));
        assert_eq!(committee.secp_calls.get(), (0, 0));

        // A batch of another variant only verifies nothing.
        let verified =
            scoped.verify_certificates_bisect(&mut test_rng(), &batch[1..2], &Sequential);
        assert_eq!(verified, [false]);
        assert_eq!(committee.ed_calls.get(), (0, 1));
    }

    #[test]
    fn bisect_verifies_one_by_one_without_batching() {
        let committee = Committee::new();
        let digests = digests(4);
        let mut certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.secp_certificate(digest))
            .collect();
        certificates[1] = committee.secp_certificate(&Sha256::hash(&[b"other"]));
        let batch = pairs(&digests, &certificates);

        // secp256r1 gains nothing from a batch, so each certificate is verified alone.
        let scoped = Scoped::verifier(Arc::new(committee.secp_scheme()));
        let verified = scoped.verify_certificates_bisect(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, false, true, true]);
        assert_eq!(committee.secp_calls.get(), (4, 0));
        assert_eq!(committee.ed_calls.get(), (0, 0));
    }

    #[test]
    fn bisect_of_no_certificates_is_empty() {
        let committee = Committee::new();
        for scheme in [committee.ed_scheme(), committee.secp_scheme()] {
            let scoped = Scoped::verifier(Arc::new(scheme));
            let verified = scoped.verify_certificates_bisect::<_, Sha256Digest>(
                &mut test_rng(),
                &[],
                &Sequential,
            );
            assert!(verified.is_empty());
        }
        assert_eq!(committee.ed_calls.get(), (0, 0));
        assert_eq!(committee.secp_calls.get(), (0, 0));
    }
}
