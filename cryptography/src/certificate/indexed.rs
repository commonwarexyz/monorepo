//! Verify the certificates of multiple certificate [`Scheme`](crate::certificate::Scheme)s with
//! one flat, static-dispatch type without trait objects.
//!
//! When a protocol changes certificate schemes across scopes (such as consensus epochs), consumers
//! must hold certificates from every era in one archive and type. [`crate::impl_certificate_indexed!`]
//! generates five types (`Kind`, `Verifier`, `Certificate`, `Config`, and `Provider`) for any number
//! of scheme kinds. Each certificate encodes identically to its native scheme with no tag byte.
//!
//! # What the generated type is
//!
//! The generated `Verifier` verifies certificates and names the participants of its scope. It
//! does not sign:
//!
//! ```text
//!   trait      native scheme of an era   generated `Verifier`
//!   Verifier   yes                       yes, by the native scheme of the scope
//!   Roster     yes                       yes, that of the native scheme of the scope
//!   Scheme     yes                       no
//! ```
//!
//! It has no signature type, so no vote exists for it and a consumer that votes does not compile
//! with it. The engine of a scope runs on the native scheme of that scope's era. Consumers that
//! outlive an era, such as an archive of certificates, take the generated type.
//!
//! Only the generated `Provider` builds a `Verifier`. A `Verifier` outside a
//! [`Scoped`](crate::certificate::Scoped) therefore always holds the value of a full scope, and
//! its roster is the roster of that value. See [`crate::impl_certificate_indexed!`].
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
//! The generated `Verifier` of a scope holds the native scheme of one variant, and every
//! verification runs on that scheme. [`Verifier::verify_certificates_bisect`](crate::certificate::Verifier::verify_certificates_bisect)
//! hands the certificates of the variant to the native scheme's own implementation, so a scope
//! whose scheme verifies a batch at once does so whatever the other variants are:
//!
//! ```text
//!   scope --> provider.scoped(scope) --> a Verifier that verifies with the scheme of era A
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
//! A certificate of another variant is not valid in the scope.

use commonware_utils::sync::RwLock;
use std::{collections::BTreeMap, fmt::Debug, sync::Arc};

/// Re-exports used by [`crate::impl_certificate_indexed!`] so downstream crates need no extra
/// imports.
#[doc(hidden)]
pub mod __private {
    pub use crate::{
        Digest,
        certificate::{self, Membership, Roster, ScopeCfg, Scoped, Verifier},
    };
    pub use bytes::BufMut;
    pub use commonware_codec::{Buf, EncodeSize, Error, Read, Write};
    pub use commonware_parallel::Strategy;
    pub use commonware_utils::{iter::NonEmpty, ordered::Set};
    pub use rand_core::CryptoRng;
    pub use std::{sync::Arc, vec::Vec};

    /// Read configuration of a verifier's certificate.
    pub type CfgOf<S> = <<S as Verifier>::Certificate as Read>::Cfg;

    /// Wraps a scope in an indexed verifier built from it, keeping whether the scope is full.
    ///
    /// `build` receives the scope itself, never its value, so a verify-only scope stays
    /// verify-only and its value stays hidden.
    pub fn wrap<S: Verifier, T: Verifier>(
        scoped: Scoped<S>,
        build: impl FnOnce(Scoped<S>) -> T,
    ) -> Scoped<T> {
        let full = scoped.full;
        Scoped {
            verifier: Arc::new(build(scoped)),
            full,
        }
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

/// Generates a flat, static-dispatch indexed certificate verifier in the current module.
///
/// The first argument names the provider `Scope` type, followed by at least one
/// `Variant => SchemeType` entry. All listed schemes must share the same `Subject`, `Faults`, and
/// `Name` types, and their certificate codec configurations must implement
/// [`ScopeCfg`](crate::certificate::ScopeCfg) for the chosen scope type.
///
/// Generates `Kind`, `Verifier`, `Certificate`, `Config`, and `Provider`.
///
/// # Building a `Verifier`
///
/// Only the generated `Provider` builds a `Verifier`. It keeps what the provider of the era
/// serves for the scope:
///
/// ```text
///   provider of the era             generated Provider             roster of the result
///   verifier(scope) = native    ->  verifier(scope) = Verifier     that of native
///   scoped(scope), full         ->  scoped(scope), full            that of its value
///   scoped(scope), verify-only  ->  scoped(scope), verify-only     hidden, as the scope hides it
/// ```
///
/// ```
/// # use bytes::Bytes;
/// # use commonware_codec::Encode as _;
/// # use commonware_cryptography::{
/// #     Digest, Signer as _,
/// #     certificate::{ConstantProvider, Provider as _, Roster as _, Scoped, Subject, indexed::Index},
/// #     ed25519::PrivateKey,
/// #     impl_certificate_ed25519, impl_certificate_indexed,
/// # };
/// # use commonware_utils::{N3f1, ordered::Set};
/// # use std::sync::Arc;
/// # #[derive(Clone, Copy, Debug)]
/// # pub struct Message<'a, D: Digest>(&'a D);
/// # impl<D: Digest> Subject for Message<'_, D> {
/// #     type Namespace = Vec<u8>;
/// #     fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
/// #         derived
/// #     }
/// #     fn message(&self) -> Bytes {
/// #         self.0.encode()
/// #     }
/// # }
/// # mod native {
/// #     use super::*;
/// #     impl_certificate_ed25519!(Message<'a, D>, Vec<u8>, N3f1);
/// # }
/// mod index {
/// #     use super::*;
///     impl_certificate_indexed!(u64; Ed25519 => native::Scheme);
/// }
///
/// # fn main() {
/// # let names = (0..4).map(|seed| PrivateKey::from_seed(seed).public_key());
/// # let participants = Set::try_from(names.collect::<Vec<_>>()).unwrap();
/// let native = native::Scheme::verifier(b"example", participants);
/// let schedule = Index::new();
/// schedule.set(0, index::Kind::Ed25519);
/// let provider = index::Provider::new(schedule, ConstantProvider::<_, u64>::new(native.clone()));
/// let verifier = provider.verifier(0).unwrap();
/// assert_eq!(verifier.participants(), native.participants());
/// # }
/// ```
///
/// The types are generated in a private module and re-exported, so no other code can build a
/// `Verifier`. One built by hand around a verify-only scope would show the roster the scope
/// hides:
///
/// ```compile_fail,E0599
/// # use bytes::Bytes;
/// # use commonware_codec::Encode as _;
/// # use commonware_cryptography::{
/// #     Digest, Signer as _,
/// #     certificate::{ConstantProvider, Provider as _, Roster as _, Scoped, Subject, indexed::Index},
/// #     ed25519::PrivateKey,
/// #     impl_certificate_ed25519, impl_certificate_indexed,
/// # };
/// # use commonware_utils::{N3f1, ordered::Set};
/// # use std::sync::Arc;
/// # #[derive(Clone, Copy, Debug)]
/// # pub struct Message<'a, D: Digest>(&'a D);
/// # impl<D: Digest> Subject for Message<'_, D> {
/// #     type Namespace = Vec<u8>;
/// #     fn namespace<'a>(&self, derived: &'a Self::Namespace) -> &'a [u8] {
/// #         derived
/// #     }
/// #     fn message(&self) -> Bytes {
/// #         self.0.encode()
/// #     }
/// # }
/// # mod native {
/// #     use super::*;
/// #     impl_certificate_ed25519!(Message<'a, D>, Vec<u8>, N3f1);
/// # }
/// mod index {
/// #     use super::*;
///     impl_certificate_indexed!(u64; Ed25519 => native::Scheme);
/// }
///
/// # fn main() {
/// # let names = (0..4).map(|seed| PrivateKey::from_seed(seed).public_key());
/// # let participants = Set::try_from(names.collect::<Vec<_>>()).unwrap();
/// let native = native::Scheme::verifier(b"example", participants);
/// let verifier = index::Verifier::Ed25519(Scoped::verifier(Arc::new(native)));
/// let _ = verifier.participants();
/// # }
/// ```
#[macro_export]
macro_rules! impl_certificate_indexed {
    (
        @impl $scope:ty;
        $name:expr;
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

        /// The verifier of one scope, backed by its era's native scheme.
        ///
        /// It implements [`Verifier`](commonware_cryptography::certificate::Verifier) and
        /// [`Roster`](commonware_cryptography::certificate::Roster) and nothing that signs, so
        /// it cannot drive an engine that votes. Certificates are verified by the native scheme,
        /// with its batch verification if it has one.
        ///
        /// Only [`Provider`] builds one. It gives one out bare only around a full scope, so the
        /// roster is always that of the scope's own value.
        #[derive(Clone, Debug)]
        pub struct Verifier(Era);

        /// The scope a [`Verifier`] holds, as the provider of its era serves it.
        ///
        /// ```text
        ///   built by            holds a scope that is   the Verifier is given out
        ///   Provider::verifier  full                    bare
        ///   Provider::scoped    full                    in a full scope
        ///   Provider::scoped    verify-only             in a verify-only scope, never bare
        /// ```
        #[derive(Clone, Debug)]
        enum Era {
            $(
                $variant($crate::certificate::indexed::__private::Scoped<$scheme>),
            )+
        }

        /// A [`Verifier`] outside a scope holds a full scope, as the table of [`Era`] shows.
        const FULL: &str = "a verifier outside a scope must hold a full scope";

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
                    $(Self::$variant(_) => {
                        f.write_str(::core::stringify!($variant))
                    })+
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
                                $name,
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
                        $name,
                        "scheme of the certificate is not resolved",
                    )),
                }
            }
        }

        // Quorums follow the first era's fault model, so every era must share it. Naming the
        // type below for an era with another fault model does not compile.
        const _: () = {
            #[allow(dead_code)]
            struct SameFaults<S: $crate::certificate::indexed::__private::Verifier<Faults = F>, F>(
                ::core::marker::PhantomData<(S, F)>,
            );
            $(const _: ::core::option::Option<
                SameFaults<$scheme, <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Faults>,
            > = ::core::option::Option::None;)+
        };

        impl $crate::certificate::indexed::__private::Verifier for Verifier {
            type Subject<'a, D: $crate::certificate::indexed::__private::Digest> = <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Subject<'a, D>;
            type Faults = <$first_scheme as $crate::certificate::indexed::__private::Verifier>::Faults;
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
                match (&self.0, certificate) {
                    $((Era::$variant(scheme), Certificate::$variant(cert)) => {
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
                match &self.0 {
                    $(Era::$variant(scheme) => {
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
                match &self.0 {
                    $(Era::$variant(scheme) => {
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

            fn max_certificate_size(participants: u32) -> usize {
                0 $(.max(<$scheme as $crate::certificate::indexed::__private::Verifier>::max_certificate_size(participants)))+
            }

            fn certificate_codec_config(&self) -> Config {
                match &self.0 {
                    $(Era::$variant(scheme) => {
                        Config::$variant(scheme.certificate_codec_config())
                    })+
                }
            }
        }

        impl $crate::certificate::indexed::__private::Roster for Verifier {
            type Name = <$first_scheme as $crate::certificate::indexed::__private::Roster>::Name;

            fn me(&self) -> ::core::option::Option<$crate::certificate::indexed::__private::Membership> {
                match &self.0 {
                    $(Era::$variant(scoped) => {
                        <$scheme as $crate::certificate::indexed::__private::Roster>::me(scoped.as_full().expect(FULL))
                    })+
                }
            }

            fn participants(&self) -> &$crate::certificate::indexed::__private::Set<<Self as $crate::certificate::indexed::__private::Roster>::Name> {
                match &self.0 {
                    $(Era::$variant(scoped) => {
                        <$scheme as $crate::certificate::indexed::__private::Roster>::participants(scoped.as_full().expect(FULL))
                    })+
                }
            }
        }

        /// Supplies each scope's [`Verifier`] by delegating to the era provider selected for that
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

        impl<$($variant),+> $crate::certificate::indexed::__private::certificate::Provider for Provider<$($variant),+>
        where
            $($variant: $crate::certificate::indexed::__private::certificate::Provider<
                Scope = $scope,
                Verifier = $scheme,
            >,)+
        {
            type Scope = $scope;
            type Verifier = Verifier;

            fn scoped(&self, scope: $scope) -> ::core::option::Option<$crate::certificate::indexed::__private::Scoped<Verifier>> {
                #[allow(non_snake_case)]
                let Self(index, $($variant),+) = self;
                ::core::option::Option::Some(match index.get(scope)? {
                    $(Kind::$variant => $crate::certificate::indexed::__private::wrap($variant.scoped(scope)?, |scoped| Verifier(Era::$variant(scoped))),)+
                })
            }

            fn verifier(&self, scope: $scope) -> ::core::option::Option<$crate::certificate::indexed::__private::Arc<Verifier>> {
                #[allow(non_snake_case)]
                let Self(index, $($variant),+) = self;
                ::core::option::Option::Some($crate::certificate::indexed::__private::Arc::new(match index.get(scope)? {
                    $(Kind::$variant => {
                        Verifier(Era::$variant($crate::certificate::indexed::__private::Scoped::full($variant.verifier(scope)?)))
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
    (
        $scope:ty;
        $first_variant:ident => $first_scheme:ty
        $(, $variant:ident => $scheme:ty)* $(,)?
    ) => {
        /// Carries the arguments of the macro into the module of the generated types.
        #[doc(hidden)]
        pub struct __Eras;

        /// The arguments of the macro, resolved where the macro is invoked.
        #[doc(hidden)]
        pub trait __Era {
            /// Name of the generated certificate in decoding errors.
            const CERTIFICATE: &'static str;
            /// Scope of the provider.
            type __Scope;
            /// Scheme of the era.
            type $first_variant;
            $(
                /// Scheme of the era.
                type $variant;
            )*
        }

        impl __Era for __Eras {
            const CERTIFICATE: &'static str =
                ::core::concat!(::core::module_path!(), "::Certificate");
            type __Scope = $scope;
            type $first_variant = $first_scheme;
            $(type $variant = $scheme;)*
        }

        // The module keeps the representation of `Verifier` private to the generated code. Its
        // paths start one module deeper, so it names the arguments through `__Era`.
        mod __indexed {
            $crate::impl_certificate_indexed!(
                @impl <super::__Eras as super::__Era>::__Scope;
                <super::__Eras as super::__Era>::CERTIFICATE;
                <super::__Eras as super::__Era>::$first_variant;
                $first_variant => <super::__Eras as super::__Era>::$first_variant
                $(, $variant => <super::__Eras as super::__Era>::$variant)*
            );
        }
        // A module that invokes the macro need not use every generated type.
        #[allow(unused_imports)]
        pub use __indexed::{Certificate, Config, Kind, Provider, Verifier};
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
            ConstantProvider, Membership, Provider as _, Roster, Scheme as _, ScopeCfg as _,
            Scoped, Subject, Verifier,
        },
        ed25519::{self, PublicKey},
        secp256r1,
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode, Read};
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

    /// An index whose arguments are paths relative to the module that invokes the macro.
    #[allow(dead_code)]
    mod relative {
        crate::impl_certificate_indexed!(
            u64;
            Ed25519 => super::ed::Scheme,
            Secp256r1 => super::secp::Scheme<super::PublicKey>,
        );
    }

    #[test]
    fn arguments_resolve_where_the_macro_is_invoked() {
        assert_eq!(
            relative::Verifier::max_certificate_size(10),
            two_kind::Verifier::max_certificate_size(10)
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

        let ed_verifiers: Vec<_> = ed_keys
            .iter()
            .map(|k| ed::Scheme::signer(b"multi-ed", names.clone(), k.clone()).unwrap())
            .collect();
        let ed_atts: Vec<_> = ed_verifiers
            .iter()
            .map(|s| s.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let ed_cert = ed_verifiers[0]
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

        // A configuration prints the era it reads, or that it selects one by scope.
        assert_eq!(format!("{cfg:?}"), "Select");
        assert_eq!(format!("{:?}", cfg.for_scope(0u64).unwrap()), "Ed25519");
        assert_eq!(format!("{:?}", cfg.for_scope(1u64).unwrap()), "Secp256r1");
        assert_eq!(
            <two_kind::Verifier as Verifier>::Faults::quorum(4),
            N3f1::quorum(4)
        );
        assert_eq!(
            two_kind::Verifier::max_certificate_size(10),
            ed::Scheme::max_certificate_size(10)
                .max(secp::Scheme::<PublicKey>::max_certificate_size(10))
        );
    }

    /// Serves one scope for every scope, and supplies the verifier of the scope on its own.
    #[derive(Clone, Debug)]
    struct Served<S: Verifier> {
        scoped: Scoped<S>,
        verifier: Option<Arc<S>>,
    }

    impl<S: Verifier> Served<S> {
        /// Serves `verifier` as a full scope.
        fn full(verifier: Arc<S>) -> Self {
            Self {
                scoped: Scoped::full(verifier.clone()),
                verifier: Some(verifier),
            }
        }

        /// Serves `verifier` as a verify-only scope, and no verifier of the scope.
        fn verify_only(verifier: Arc<S>) -> Self {
            Self {
                scoped: Scoped::verifier(verifier),
                verifier: None,
            }
        }

        /// Serves `shared` as a verify-only scope, and `own` as the verifier of the scope.
        fn split(shared: Arc<S>, own: Arc<S>) -> Self {
            Self {
                scoped: Scoped::verifier(shared),
                verifier: Some(own),
            }
        }
    }

    impl<S: Verifier> crate::certificate::Provider for Served<S> {
        type Scope = u64;
        type Verifier = S;

        fn scoped(&self, _: u64) -> Option<Scoped<S>> {
            Some(self.scoped.clone())
        }

        fn verifier(&self, _: u64) -> Option<Arc<S>> {
            self.verifier.clone()
        }

        fn certificate_codec_config_unbounded(&self) -> <S::Certificate as Read>::Cfg {
            self.scoped.certificate_codec_config()
        }
    }

    #[test]
    fn provider_keeps_whether_each_scope_is_full() {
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

        // Era zero serves a signer only as a verify-only scope. Era one serves a full scope.
        let ed_signers: Vec<_> = ed_keys
            .iter()
            .map(|key| ed::Scheme::signer(b"multi-ed", names.clone(), key.clone()).unwrap())
            .collect();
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
            Served::verify_only(Arc::new(ed_signers[1].clone())),
            ConstantProvider::<_, u64>::new(secp_signer.clone()),
        );

        // A verify-only era gives out no value, from any entry point.
        assert!(provider.scoped(0).unwrap().as_full().is_none());
        assert!(provider.scoped(0).unwrap().into_full().is_none());
        assert!(provider.verifier(0).is_none());

        // Its scope still verifies the certificates of the era.
        let digest = Sha256::hash(&[b"hello"]);
        let subject = TestSubject(&digest);
        let attestations: Vec<_> = ed_signers
            .iter()
            .map(|signer| signer.sign::<Sha256Digest>(subject).unwrap())
            .collect();
        let certificate = ed_signers[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let scoped = provider.scoped(0).unwrap();
        assert!(scoped.verify_certificate(
            &mut test_rng(),
            subject,
            &two_kind::Certificate::Ed25519(certificate),
            &Sequential,
        ));

        // A full era yields an indexed verifier that reports the native membership, bare and
        // from its scope.
        let scoped = provider.scoped(1).unwrap();
        assert_eq!(scoped.as_full().unwrap().me(), secp_signer.me());
        assert_eq!(scoped.into_full().unwrap().me(), secp_signer.me());
        let verifier = provider.verifier(1).unwrap();
        assert_eq!(verifier.me(), secp_signer.me());
        assert!(verifier.me().is_some());
        assert_eq!(verifier.participants(), secp_signer.participants());

        // An undecided scope yields nothing.
        assert!(provider.scoped(2).is_none());
        assert!(provider.verifier(2).is_none());

        // The storage configuration asks the provider of every era, verify-only or not.
        let cfg = provider.certificate_codec_config_unbounded();
        assert!(matches!(
            cfg.for_scope(0).unwrap(),
            two_kind::Config::Ed25519(_)
        ));
        assert!(matches!(
            cfg.for_scope(1).unwrap(),
            two_kind::Config::Secp256r1(_)
        ));
    }

    /// A provider may serve a verify-only scope and supply the verifier of the scope on its
    /// own. The generated provider keeps both: its scope hides the shared value, and its
    /// verifier is built from the one supplied.
    #[test]
    fn provider_keeps_a_verifier_supplied_beside_a_verify_only_scope() {
        let ed_keys: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
        let names: Set<PublicKey> = Set::try_from(
            ed_keys
                .iter()
                .map(ed25519::PrivateKey::public_key)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let shared = ed::Scheme::verifier(b"multi-ed", names.clone());
        let own = ed::Scheme::signer(b"multi-ed", names, ed_keys[1].clone()).unwrap();
        assert!(shared.me().is_none());
        assert!(own.me().is_some());

        let index = Index::new();
        index.set(0u64, two_kind::Kind::Ed25519);
        let provider = two_kind::Provider::new(
            index,
            Served::split(Arc::new(shared), Arc::new(own.clone())),
            Served::<secp::Scheme<PublicKey>>::verify_only(Arc::new(secp::Scheme::verifier(
                b"multi-p256",
                BiMap::try_from(Vec::new()).unwrap(),
            ))),
        );

        // The scope stays verify-only.
        assert!(provider.scoped(0).unwrap().as_full().is_none());
        assert!(provider.scoped(0).unwrap().into_full().is_none());

        // The verifier is the one the era supplies, not the value behind the scope.
        let verifier = provider.verifier(0).unwrap();
        assert_eq!(verifier.me(), own.me());
        assert_eq!(verifier.participants(), own.participants());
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

    /// Verifier that counts the verifications it forwards to `S`.
    #[derive(Clone, Debug)]
    pub struct Counted<S> {
        inner: S,
        calls: Arc<Calls>,
    }

    impl<S: crate::certificate::Scheme> Verifier for Counted<S> {
        type Subject<'a, D: Digest> = S::Subject<'a, D>;
        type Faults = S::Faults;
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

        fn verify_certificates_bisect<'a, R, D>(
            &self,
            rng: &mut R,
            certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
            strategy: &impl Strategy,
        ) -> Vec<bool>
        where
            R: CryptoRng,
            D: Digest,
            Self::Subject<'a, D>: Copy,
        {
            // Verify as `S` does, through the counting methods of this wrapper.
            crate::certificate::verify_each_certificate::<_, _, D>(
                self,
                rng,
                certificates,
                strategy,
                S::is_batchable(),
            )
        }

        fn max_certificate_size(participants: u32) -> usize {
            S::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.inner.certificate_codec_config()
        }
    }

    impl<S: crate::certificate::Scheme> Roster for Counted<S> {
        type Name = S::Name;

        fn me(&self) -> Option<Membership> {
            self.inner.me()
        }

        fn participants(&self) -> &Set<Self::Name> {
            self.inner.participants()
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

    /// Provider of [counted] over one fixed scope for each era.
    type CountedProvider =
        counted::Provider<Served<Counted<ed::Scheme>>, Served<Counted<secp::Scheme<PublicKey>>>>;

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

        /// Returns a provider of the ed25519 era in scope 0 and of the secp256r1 era in scope
        /// 1, each a full scope around a counted scheme.
        fn provider(&self) -> CountedProvider {
            let index = Index::new();
            index.set(0u64, counted::Kind::Ed25519);
            index.set(1u64, counted::Kind::Secp256r1);
            counted::Provider::new(
                index,
                Served::full(Arc::new(Counted {
                    inner: self.ed[0].clone(),
                    calls: self.ed_calls.clone(),
                })),
                Served::full(Arc::new(Counted {
                    inner: self.secp[0].clone(),
                    calls: self.secp_calls.clone(),
                })),
            )
        }

        /// Returns the indexed verifier of the scope in the ed25519 era.
        fn ed_verifier(&self) -> Arc<counted::Verifier> {
            self.provider().verifier(0).unwrap()
        }

        /// Returns the indexed verifier of the scope in the secp256r1 era.
        fn secp_verifier(&self) -> Arc<counted::Verifier> {
            self.provider().verifier(1).unwrap()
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

        // ed25519 verifies a batch at once, whatever the other variant of the index does.
        assert!(ed::Scheme::is_batchable());
        assert!(!secp::Scheme::<PublicKey>::is_batchable());

        // Four valid certificates of the ed25519 era take one batch verification.
        let verifier = committee.ed_verifier();
        let verified = verifier.verify_certificates_bisect(&mut rng, &batch, &Sequential);
        assert_eq!(verified, [true; 4]);
        assert_eq!(committee.ed_calls.get(), (0, 1));

        // A scope a provider hands out verifies the same way.
        let scoped = Scoped::verifier(verifier);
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
        let scoped = Scoped::verifier(committee.ed_verifier());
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
        let scoped = Scoped::verifier(committee.ed_verifier());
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
        let scoped = Scoped::verifier(committee.secp_verifier());
        let verified = scoped.verify_certificates_bisect(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, false, true, true]);
        assert_eq!(committee.secp_calls.get(), (4, 0));
        assert_eq!(committee.ed_calls.get(), (0, 0));
    }

    #[test]
    fn bisect_of_no_certificates_is_empty() {
        let committee = Committee::new();
        for verifier in [committee.ed_verifier(), committee.secp_verifier()] {
            let scoped = Scoped::verifier(verifier);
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

    #[test]
    fn verify_certificates_hands_one_batch_to_the_scheme_of_the_scope() {
        let committee = Committee::new();
        let digests = digests(3);
        let certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.ed_certificate(digest))
            .collect();
        let mut rng = test_rng();

        // Certificates of the era of the scope reach its native scheme as one batch.
        let verifier = committee.ed_verifier();
        let batch = pairs(&digests, &certificates);
        assert!(verifier.verify_certificates(&mut rng, non_empty![@batch], &Sequential));
        assert_eq!(committee.ed_calls.get(), (0, 1));

        // A certificate of another era fails the batch before the native scheme sees it.
        let mut mixed = certificates;
        mixed[1] = committee.secp_certificate(&digests[1]);
        let batch = pairs(&digests, &mixed);
        assert!(!verifier.verify_certificates(&mut rng, non_empty![@batch], &Sequential));
        assert_eq!(committee.ed_calls.get(), (0, 1));
        assert_eq!(committee.secp_calls.get(), (0, 0));
    }

    #[test]
    fn indexed_verifier_answers_for_the_scheme_of_its_scope() {
        let committee = Committee::new();
        let ed = committee.ed_verifier();
        let secp = committee.secp_verifier();

        // The roster is that of the native scheme of the scope.
        assert_eq!(ed.me(), committee.ed[0].me());
        assert_eq!(ed.participants(), committee.ed[0].participants());
        assert_eq!(secp.me(), committee.secp[0].me());
        assert_eq!(secp.participants(), committee.secp[0].participants());

        // The codec configuration is that of the era of the scope.
        assert!(matches!(
            ed.certificate_codec_config(),
            counted::Config::Ed25519(_)
        ));
        assert!(matches!(
            secp.certificate_codec_config(),
            counted::Config::Secp256r1(_)
        ));

        // The size bound has no scope to look at, so it covers every era.
        assert_eq!(
            counted::Verifier::max_certificate_size(4),
            ed::Scheme::max_certificate_size(4)
                .max(secp::Scheme::<PublicKey>::max_certificate_size(4))
        );
    }
}
