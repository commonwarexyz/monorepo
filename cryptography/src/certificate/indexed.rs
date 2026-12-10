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

use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, Write};
use commonware_utils::sync::RwLock;
use std::{collections::BTreeMap, fmt::Debug, sync::Arc};

/// Re-exports used by [`crate::impl_certificate_indexed!`] so downstream crates need no extra
/// imports.
#[doc(hidden)]
pub mod __private {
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
}

/// Dynamic mapping from scope `Sc` to a scheme kind `K`, extended as scopes are decided.
///
/// Once a scope is named, its scheme kind never changes:
///
/// ```text
///   scope             0      1      2      3
///   Index::new()   -      -      -      -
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
/// The first argument names the provider `Scope` type, followed by `Variant => SchemeType` entries.
/// All listed schemes must share the same `Subject`, `Faults`, and `Name` types, and their
/// certificate codec configurations must implement [`ScopeCfg`](crate::certificate::ScopeCfg) for
/// the chosen scope type.
///
/// Generates `Kind`, `Scheme`, `Certificate`, `Config`, and `Provider`.
#[cfg(all(
    feature = "std",
    not(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
))] // ALPHA
#[macro_export]
macro_rules! impl_certificate_indexed {
    (
        $scope:ty;
        $first_variant:ident => $first_scheme:ty
        $(, $variant:ident => $scheme:ty)* $(,)?
    ) => {
        /// Variant selector for this indexed verifier.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Kind {
            /// First configured era.
            $first_variant,
            $(
                /// Configured era.
                $variant,
            )*
        }

        /// The active signing scheme of one scope.
        #[derive(Debug)]
        pub enum Scheme {
            /// First configured era.
            $first_variant($crate::certificate::indexed::__private::Arc<$first_scheme>),
            $(
                /// Configured era.
                $variant($crate::certificate::indexed::__private::Arc<$scheme>),
            )*
        }

        impl ::core::clone::Clone for Scheme {
            fn clone(&self) -> Self {
                match self {
                    Self::$first_variant(scheme) => Self::$first_variant(scheme.clone()),
                    $(Self::$variant(scheme) => Self::$variant(scheme.clone()),)*
                }
            }
        }

        /// A certificate from one of the configured eras, encoded identically to that era's
        /// native certificate with no tag byte.
        #[allow(clippy::large_enum_variant)]
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum Certificate {
            /// First configured era.
            $first_variant(
                <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Certificate,
            ),
            $(
                /// Configured era.
                $variant(
                    <$scheme as $crate::certificate::indexed::__private::Verifier>::Certificate,
                ),
            )*
        }

        impl $crate::certificate::indexed::__private::Write for Certificate {
            fn write(&self, writer: &mut impl $crate::certificate::indexed::__private::BufMut) {
                match self {
                    Self::$first_variant(cert) => cert.write(writer),
                    $(Self::$variant(cert) => cert.write(writer),)*
                }
            }
        }

        impl $crate::certificate::indexed::__private::EncodeSize for Certificate {
            fn encode_size(&self) -> usize {
                match self {
                    Self::$first_variant(cert) => cert.encode_size(),
                    $(Self::$variant(cert) => cert.encode_size(),)*
                }
            }
        }

        /// Codec configuration for [`Certificate`].
        #[derive(Clone, Debug)]
        pub enum Config {
            /// Decode a certificate of the first era.
            $first_variant($crate::certificate::indexed::__private::CfgOf<$first_scheme>),
            $(
                /// Decode a certificate of this era.
                $variant($crate::certificate::indexed::__private::CfgOf<$scheme>),
            )*
            /// Resolve the scheme kind from the scope via
            /// [`Index`]($crate::certificate::indexed::Index).
            Select(
                $crate::certificate::indexed::Index<$scope, Kind>,
                $crate::certificate::indexed::__private::CfgOf<$first_scheme>,
                $($crate::certificate::indexed::__private::CfgOf<$scheme>,)*
            ),
        }

        impl $crate::certificate::indexed::__private::ScopeCfg<$scope> for Config {
            #[allow(non_snake_case)]
            fn for_scope(
                &self,
                scope: $scope,
            ) -> ::core::result::Result<Self, $crate::certificate::indexed::__private::Error> {
                match self {
                    Self::$first_variant(cfg) => ::core::result::Result::Ok(
                        Self::$first_variant(
                            <$crate::certificate::indexed::__private::CfgOf<$first_scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope(cfg, scope)?,
                        ),
                    ),
                    $(Self::$variant(cfg) => ::core::result::Result::Ok(
                        Self::$variant(
                            <$crate::certificate::indexed::__private::CfgOf<$scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope(cfg, scope)?,
                        ),
                    ),)*
                    Self::Select(index, $first_variant $(, $variant)*) => {
                        match index.get(scope) {
                            ::core::option::Option::Some(Kind::$first_variant) => {
                                ::core::result::Result::Ok(Self::$first_variant(
                                    <$crate::certificate::indexed::__private::CfgOf<$first_scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope($first_variant, scope)?,
                                ))
                            }
                            $(::core::option::Option::Some(Kind::$variant) => {
                                ::core::result::Result::Ok(Self::$variant(
                                    <$crate::certificate::indexed::__private::CfgOf<$scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope($variant, scope)?,
                                ))
                            })*
                            ::core::option::Option::None => ::core::result::Result::Err(
                                $crate::certificate::indexed::__private::Error::Invalid(
                                    ::core::concat!(::core::module_path!(), "::Certificate"),
                                    "unknown scope for indexed certificate",
                                ),
                            ),
                        }
                    }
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
                    Config::$first_variant(cfg) => {
                        <<$first_scheme as $crate::certificate::indexed::__private::Verifier>::Certificate as $crate::certificate::indexed::__private::Read>::read_cfg(reader, cfg)
                            .map(Self::$first_variant)
                    }
                    $(Config::$variant(cfg) => {
                        <<$scheme as $crate::certificate::indexed::__private::Verifier>::Certificate as $crate::certificate::indexed::__private::Read>::read_cfg(reader, cfg)
                            .map(Self::$variant)
                    })*
                    Config::Select(..) => ::core::result::Result::Err(
                        $crate::certificate::indexed::__private::Error::Invalid(
                            ::core::concat!(::core::module_path!(), "::Certificate"),
                            "scheme of the certificate is not resolved",
                        ),
                    ),
                }
            }
        }

        impl $crate::certificate::indexed::__private::Verifier for Scheme {
            type Subject<'a, D: $crate::certificate::indexed::__private::Digest> =
                <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Subject<'a, D>;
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
                    (Self::$first_variant(scheme), Certificate::$first_variant(cert)) => {
                        scheme.verify_certificate(rng, subject, cert, strategy)
                    }
                    $((Self::$variant(scheme), Certificate::$variant(cert)) => {
                        scheme.verify_certificate(rng, subject, cert, strategy)
                    })*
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
                    Self::$first_variant(scheme) => {
                        let mut batch = $crate::certificate::indexed::__private::Vec::new();
                        for (subject, certificate) in certificates {
                            let Certificate::$first_variant(cert) = certificate else {
                                return false;
                            };
                            batch.push((subject, cert));
                        }
                        let batch = $crate::certificate::indexed::__private::NonEmpty::try_new(
                            batch.into_iter(),
                        )
                        .expect("certificate batch must not be empty");
                        scheme.verify_certificates(rng, batch, strategy)
                    }
                    $(Self::$variant(scheme) => {
                        let mut batch = $crate::certificate::indexed::__private::Vec::new();
                        for (subject, certificate) in certificates {
                            let Certificate::$variant(cert) = certificate else {
                                return false;
                            };
                            batch.push((subject, cert));
                        }
                        let batch = $crate::certificate::indexed::__private::NonEmpty::try_new(
                            batch.into_iter(),
                        )
                        .expect("certificate batch must not be empty");
                        scheme.verify_certificates(rng, batch, strategy)
                    })*
                }
            }

            fn is_batchable() -> bool {
                <$first_scheme as $crate::certificate::indexed::__private::Verifier>::is_batchable()
                    $(&& <$scheme as $crate::certificate::indexed::__private::Verifier>::is_batchable())*
            }

            fn max_certificate_size(participants: u32) -> usize {
                let mut max = <$first_scheme as $crate::certificate::indexed::__private::Verifier>::max_certificate_size(participants);
                $(
                    max = max.max(<$scheme as $crate::certificate::indexed::__private::Verifier>::max_certificate_size(participants));
                )*
                max
            }

            fn certificate_codec_config(&self) -> Config {
                match self {
                    Self::$first_variant(scheme) => {
                        Config::$first_variant(scheme.certificate_codec_config())
                    }
                    $(Self::$variant(scheme) => {
                        Config::$variant(scheme.certificate_codec_config())
                    })*
                }
            }
        }

        impl $crate::certificate::indexed::__private::certificate::Scheme for Scheme {
            type Signature = $crate::certificate::indexed::Signature;

            fn me(
                &self,
            ) -> ::core::option::Option<$crate::certificate::indexed::__private::Membership> {
                match self {
                    Self::$first_variant(scheme) => scheme.me(),
                    $(Self::$variant(scheme) => scheme.me(),)*
                }
            }

            fn participants(
                &self,
            ) -> &$crate::certificate::indexed::__private::Set<
                <Self as $crate::certificate::indexed::__private::Verifier>::Name,
            > {
                match self {
                    Self::$first_variant(scheme) => scheme.participants(),
                    $(Self::$variant(scheme) => scheme.participants(),)*
                }
            }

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
            ) -> ::core::result::Result<
                Certificate,
                $crate::certificate::indexed::__private::Verification<Self>,
            >
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::certificate::indexed::__private::Attestation<Self>,
                >,
                I::IntoIter: ::core::iter::ExactSizeIterator + ::core::marker::Send,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::certificate::indexed::__private::Attestation<Self>,
                >,
                J::IntoIter: ::core::marker::Send,
            {
                let invalid = pending
                    .into_iter()
                    .map(|attestation| attestation.signer)
                    .collect();
                ::core::result::Result::Err(
                    $crate::certificate::indexed::__private::Verification::new(
                        $crate::certificate::indexed::__private::Vec::new(),
                        invalid,
                    ),
                )
            }

            fn assemble<I>(
                &self,
                _: $crate::certificate::indexed::__private::NonEmpty<I>,
                _: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> ::core::result::Result<
                Certificate,
                $crate::certificate::indexed::__private::AssemblyError,
            >
            where
                I: ::core::iter::Iterator<
                        Item = $crate::certificate::indexed::__private::Attestation<Self>,
                    > + ::core::marker::Send,
            {
                ::core::result::Result::Err(
                    $crate::certificate::indexed::__private::AssemblyError::RecoveryFailed,
                )
            }

            fn is_attributable() -> bool {
                <$first_scheme as $crate::certificate::indexed::__private::certificate::Scheme>::is_attributable()
                    $(&& <$scheme as $crate::certificate::indexed::__private::certificate::Scheme>::is_attributable())*
            }
        }

        /// Supplies each scope's [`Scheme`] by delegating to the era provider selected for that
        /// scope.
        #[derive(Clone, Debug)]
        pub struct Provider<$first_variant $(, $variant)*>(
            $crate::certificate::indexed::Index<$scope, Kind>,
            $first_variant,
            $($variant,)*
        );

        impl<$first_variant $(, $variant)*> Provider<$first_variant $(, $variant)*> {
            /// Creates a provider backed by `index` and one provider per scheme kind.
            #[allow(non_snake_case)]
            pub fn new(
                index: $crate::certificate::indexed::Index<$scope, Kind>,
                $first_variant: $first_variant,
                $($variant: $variant,)*
            ) -> Self {
                Self(index, $first_variant, $($variant,)*)
            }
        }

        const _: () = {
            struct Schemes;
            trait KindSchemes {
                type $first_variant;
                $(type $variant;)*
            }

            impl KindSchemes for Schemes {
                type $first_variant = $first_scheme;
                $(type $variant = $scheme;)*
            }

            impl<$first_variant $(, $variant)*>
                $crate::certificate::indexed::__private::certificate::Provider
                for Provider<$first_variant $(, $variant)*>
            where
                $first_variant: $crate::certificate::indexed::__private::certificate::Provider<
                    Scope = $scope,
                    Scheme = <Schemes as KindSchemes>::$first_variant,
                >,
                $($variant: $crate::certificate::indexed::__private::certificate::Provider<
                    Scope = $scope,
                    Scheme = <Schemes as KindSchemes>::$variant,
                >,)*
            {
                type Scope = $scope;
                type Scheme = Scheme;

                fn scoped(
                    &self,
                    scope: $scope,
                ) -> ::core::option::Option<$crate::certificate::indexed::__private::Scoped<Scheme>> {
                    #[allow(non_snake_case)]
                    let Self(index, $first_variant $(, $variant)*) = self;
                    ::core::option::Option::Some(match index.get(scope)? {
                        Kind::$first_variant => {
                            $first_variant.scoped(scope)?.map(Scheme::$first_variant)
                        }
                        $(Kind::$variant => $variant.scoped(scope)?.map(Scheme::$variant),)*
                    })
                }

                fn scheme(
                    &self,
                    scope: $scope,
                ) -> ::core::option::Option<$crate::certificate::indexed::__private::Arc<Scheme>> {
                    #[allow(non_snake_case)]
                    let Self(index, $first_variant $(, $variant)*) = self;
                    ::core::option::Option::Some(
                        $crate::certificate::indexed::__private::Arc::new(
                            match index.get(scope)? {
                                Kind::$first_variant => {
                                    Scheme::$first_variant($first_variant.scheme(scope)?)
                                }
                                $(Kind::$variant => Scheme::$variant($variant.scheme(scope)?),)*
                            },
                        ),
                    )
                }

                fn certificate_codec_config_unbounded(&self) -> Config {
                    #[allow(non_snake_case)]
                    let Self(index, $first_variant $(, $variant)*) = self;
                    Config::Select(
                        index.clone(),
                        $first_variant.certificate_codec_config_unbounded(),
                        $($variant.certificate_codec_config_unbounded(),)*
                    )
                }
            }
        };
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Digest, Hasher as _, Sha256, Signer as _,
        certificate::{
            ConstantProvider, Provider as _, Scheme as _, ScopeCfg as _, Subject, Verifier,
        },
        ed25519::{self, PublicKey},
        secp256r1,
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_parallel::Sequential;
    use commonware_utils::{
        Faults as _, N3f1, non_empty,
        ordered::{BiMap, Set},
        test_rng,
    };

    #[derive(Clone, Debug)]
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
            .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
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
            .map(|s| s.sign::<Sha256Digest>(subject.clone()).unwrap())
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
            assert!(verifier.verify_certificate(&mut rng, subject.clone(), &decoded, &Sequential));
            let wrong = provider.scoped(1 - scope).unwrap();
            assert!(!wrong.verify_certificate(&mut rng, subject.clone(), &decoded, &Sequential));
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

    #[test]
    #[should_panic(expected = "index must not change the kind")]
    fn index_panics_on_conflicting_kind() {
        let index = Index::new();
        index.set(1u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Secp256r1);
    }
}
