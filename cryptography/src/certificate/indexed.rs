//! Verify certificates from multiple schemes with one statically dispatched type.
//!
//! When a protocol changes certificate schemes across scopes (such as consensus epochs), consumers
//! must hold certificates from every era in one archive and type. [`crate::impl_certificate_indexed!`]
//! generates five types (`Kind`, `Verifier`, `Certificate`, `Config`, and `Provider`) for any number
//! of scheme kinds. Each certificate encodes identically to its native scheme with no tag byte.
//!
//! # What the generated type is
//!
//! The generated `Verifier` can verify certificates from every era. It exposes a roster
//! only when every era supplies one with the same participant name type.
//!
//! ```text
//!   native verifiers                  generated Verifier
//!   all have compatible rosters       Verifier + Roster
//!   any holds only a group key        Verifier
//! ```
//!
//! It has no signature type, so no vote exists for it and a consumer that votes does not compile
//! with it. The engine of a scope runs on the native scheme of that scope's era. Consumers that
//! outlive an era, such as an archive of certificates, take the generated type.
//!
//! Only the generated `Provider` builds a `Verifier`. A `Verifier` outside a
//! [`Scoped`](crate::certificate::Scoped) therefore always holds the value of a full scope, and
//! any roster it exposes belongs to that value. See [`crate::impl_certificate_indexed!`].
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
//! verification runs on that scheme. [`Verifier::verify_certificates`](crate::certificate::Verifier::verify_certificates)
//! hands the certificates of the variant to the native scheme's own implementation, so a scope
//! whose scheme verifies a batch at once does so whatever the other variants are:
//!
//! ```text
//!   scope --> provider.scoped(scope) --> a Verifier that verifies with the scheme of era A
//!
//!   verify_certificates          [ A(a0), A(a1), B(b0), A(a2) ]
//!                                    |      |              |
//!                                    v      v              v
//!   verify_certificates of A     [   a0,    a1,            a2 ]   one batch if A batches,
//!                                    |      |              |      else one by one
//!                                    v      v              v
//!   result                       [   r0,    r1,   false,   r2 ]
//! ```
//!
//! A certificate of another variant is not valid in the scope.

use commonware_utils::sync::RwLock;
use std::{
    borrow::Borrow,
    collections::{BTreeMap, btree_map::Entry},
    fmt::Debug,
    sync::Arc,
};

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
    pub use commonware_utils::{Array, ordered::Set};
    pub use paste::paste;
    pub use rand_core::CryptoRng;
    pub use std::{sync::Arc, vec, vec::Vec};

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

impl<Sc, K> Index<Sc, K> {
    /// Returns an empty index that names no scope.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `scope` uses `kind`.
    ///
    /// # Panics
    ///
    /// Panics if `scope` is already assigned a different kind.
    pub fn set(&self, scope: Sc, kind: K)
    where
        Sc: Ord + Debug,
        K: Eq + Debug,
    {
        match self.0.write().entry(scope) {
            Entry::Occupied(entry) => assert_eq!(
                entry.get(),
                &kind,
                "index must not change the kind for scope {:?}",
                entry.key()
            ),
            Entry::Vacant(entry) => {
                entry.insert(kind);
            }
        }
    }

    /// Returns the kind recorded for `scope`, or `None` if undecided.
    pub fn get(&self, scope: impl Borrow<Sc>) -> Option<K>
    where
        Sc: Ord,
        K: Copy,
    {
        self.0.read().get(scope.borrow()).copied()
    }
}

/// Generates a flat, static-dispatch indexed certificate verifier in the current module.
///
/// The first argument is the provider's `Scope` type, which must implement `Ord` and `Debug`.
/// At least one `Variant => VerifierType` entry follows. The verifiers must agree on
/// `Subject` and `Faults`. Their certificate codec configurations must implement
/// [`ScopeCfg`](crate::certificate::ScopeCfg) for the chosen scope type. If every verifier
/// implements [`Roster`](crate::certificate::Roster) with the same `Name`, the generated
/// verifier implements it too.
///
/// Generates `Kind`, `Verifier`, `Certificate`, `Config`, and `Provider`. The configuration
/// that selects an era by scope is named `Config::Select`, with trailing underscores
/// added only if needed to distinguish it from an era.
///
/// # Building a `Verifier`
///
/// Only the generated `Provider` builds a `Verifier`. It keeps what the provider of the era
/// serves for the scope. When the eras have compatible rosters, the scope controls access.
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
/// #     ed25519::{PrivateKey, PublicKey},
/// #     impl_certificate_ed25519, impl_certificate_indexed,
/// # };
/// # use commonware_utils::{N3f1, ordered::{BiMap, Set}};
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
///     impl_certificate_indexed!(u64; Ed25519 => native::Scheme<PublicKey>);
/// }
///
/// # fn main() {
/// # let names = (0..4).map(|seed| PrivateKey::from_seed(seed).public_key());
/// # let participants = BiMap::from(Set::try_from(names.collect::<Vec<_>>()).unwrap());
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
/// #     ed25519::{PrivateKey, PublicKey},
/// #     impl_certificate_ed25519, impl_certificate_indexed,
/// # };
/// # use commonware_utils::{N3f1, ordered::{BiMap, Set}};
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
///     impl_certificate_indexed!(u64; Ed25519 => native::Scheme<PublicKey>);
/// }
///
/// # fn main() {
/// # let names = (0..4).map(|seed| PrivateKey::from_seed(seed).public_key());
/// # let participants = BiMap::from(Set::try_from(names.collect::<Vec<_>>()).unwrap());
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
        $selector:ident;
        $($variant:ident $param:ident => $scheme:ty),+
    ) => {
        /// Variant selector for this indexed verifier.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Kind {
            $(
                /// Configured era.
                $variant,
            )+
        }

        /// Verifies certificates with the native verifier of the selected era. A roster
        /// is available when every era has one with the same participant name type.
        pub type Verifier = Indexed<super::__Eras>;

        // Keep the era types generic here so Rust can check the roster bounds separately
        // from the bounds needed for verification.
        #[derive(Clone, Debug)]
        pub struct Indexed<E: super::__Era> {
            era: Era<E>,
        }

        #[derive(Clone, Debug)]
        enum Era<E: super::__Era> {
            $(
                $variant($crate::certificate::indexed::__private::Scoped<E::$param>),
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
                    $(Self::$variant(cert) => $crate::certificate::indexed::__private::Write::write(cert, writer),)+
                }
            }
        }

        impl $crate::certificate::indexed::__private::EncodeSize for Certificate {
            fn encode_size(&self) -> usize {
                match self {
                    $(Self::$variant(cert) => $crate::certificate::indexed::__private::EncodeSize::encode_size(cert),)+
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
            $selector(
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
                    Self::$selector(..) => f.write_str(::core::stringify!($selector)),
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
                    Self::$selector(index, $($param),+) => match index.get(&scope) {
                        $(::core::option::Option::Some(Kind::$variant) => {
                            ::core::result::Result::Ok(Self::$variant(
                                <$crate::certificate::indexed::__private::CfgOf<$scheme> as $crate::certificate::indexed::__private::ScopeCfg<$scope>>::for_scope(
                                    $param, scope,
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
                    Config::$selector(..) => ::core::result::Result::Err($crate::certificate::indexed::__private::Error::Invalid(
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
                match (&self.era, certificate) {
                    $((Era::$variant(scheme), Certificate::$variant(cert)) => {
                        scheme.verify_certificate::<_, D>(rng, subject, cert, strategy)
                    })+
                    #[allow(unreachable_patterns)]
                    _ => false,
                }
            }

            fn prefers_certificate_batches(&self) -> bool {
                match &self.era {
                    $(Era::$variant(scheme) => scheme.prefers_certificate_batches(),)+
                }
            }

            fn verify_certificates<'a, R, D>(
                &self,
                rng: &mut R,
                certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
                strategy: &impl $crate::certificate::indexed::__private::Strategy,
            ) -> $crate::certificate::indexed::__private::Vec<bool>
            where
                R: $crate::certificate::indexed::__private::CryptoRng,
                D: $crate::certificate::indexed::__private::Digest,
            {
                match &self.era {
                    $(Era::$variant(scheme) => {
                        // Collect the certificates of this era as native certificates.
                        let mut native = $crate::certificate::indexed::__private::Vec::with_capacity(certificates.len());
                        for (subject, certificate) in certificates {
                            #[allow(irrefutable_let_patterns)]
                            if let Certificate::$variant(certificate) = *certificate {
                                native.push((::core::clone::Clone::clone(subject), certificate));
                            }
                        }

                        // Only native certificates have a result to scatter back.
                        if native.is_empty() {
                            return $crate::certificate::indexed::__private::vec![false; certificates.len()];
                        }
                        let verified = scheme.verify_certificates::<_, D>(rng, &native, strategy);
                        assert_eq!(verified.len(), native.len(), "scheme must return one result per certificate");
                        if native.len() == certificates.len() {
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
                match &self.era {
                    $(Era::$variant(scheme) => {
                        Config::$variant(scheme.certificate_codec_config())
                    })+
                }
            }
        }

        impl<E: super::__Era, N: $crate::certificate::indexed::__private::Array>
            $crate::certificate::indexed::__private::Roster for Indexed<E>
        where
            Self: $crate::certificate::indexed::__private::Verifier,
            $(E::$param: $crate::certificate::indexed::__private::Roster<Name = N>,)+
        {
            type Name = N;

            fn me(&self) -> ::core::option::Option<$crate::certificate::indexed::__private::Membership> {
                match &self.era {
                    $(Era::$variant(scoped) => {
                        let verifier = scoped.as_full().expect("a bare verifier holds a full scope");
                        <E::$param as $crate::certificate::indexed::__private::Roster>::me(verifier)
                    })+
                }
            }

            fn participants(&self) -> &$crate::certificate::indexed::__private::Set<<Self as $crate::certificate::indexed::__private::Roster>::Name> {
                match &self.era {
                    $(Era::$variant(scoped) => {
                        let verifier = scoped.as_full().expect("a bare verifier holds a full scope");
                        <E::$param as $crate::certificate::indexed::__private::Roster>::participants(verifier)
                    })+
                }
            }
        }

        /// Supplies the verifier selected by the index for each scope.
        #[derive(Clone, Debug)]
        pub struct Provider<$($param),+>(
            $crate::certificate::indexed::Index<$scope, Kind>,
            $($param,)+
        );

        impl<$($param),+> Provider<$($param),+> {
            /// Creates a provider backed by `index` and one provider per era.
            #[allow(non_snake_case, clippy::too_many_arguments)]
            pub fn new(
                index: $crate::certificate::indexed::Index<$scope, Kind>,
                $($param: $param,)+
            ) -> Self {
                Self(index, $($param,)+)
            }
        }

        impl<$($param),+> $crate::certificate::indexed::__private::certificate::Provider for Provider<$($param),+>
        where
            $($param: $crate::certificate::indexed::__private::certificate::Provider<
                Scope = $scope,
                Verifier = $scheme,
            >,)+
        {
            type Scope = $scope;
            type Verifier = Verifier;

            fn scoped(&self, scope: $scope) -> ::core::option::Option<$crate::certificate::indexed::__private::Scoped<Self::Verifier>> {
                #[allow(non_snake_case)]
                let Self(index, $($param),+) = self;
                ::core::option::Option::Some(match index.get(&scope)? {
                    $(Kind::$variant => $crate::certificate::indexed::__private::wrap(
                        $param.scoped(scope)?,
                        |scoped| Verifier { era: Era::$variant(scoped) },
                    ),)+
                })
            }

            fn verifier(&self, scope: $scope) -> ::core::option::Option<$crate::certificate::indexed::__private::Arc<Self::Verifier>> {
                #[allow(non_snake_case)]
                let Self(index, $($param),+) = self;
                let era = match index.get(&scope)? {
                    $(Kind::$variant => Era::$variant(
                        $crate::certificate::indexed::__private::Scoped::full($param.verifier(scope)?),
                    ),)+
                };
                ::core::option::Option::Some($crate::certificate::indexed::__private::Arc::new(Verifier { era }))
            }

            fn certificate_codec_config_unbounded(&self) -> Config {
                #[allow(non_snake_case)]
                let Self(index, $($param),+) = self;
                Config::$selector(
                    index.clone(),
                    $($param.certificate_codec_config_unbounded(),)+
                )
            }
        }
    };
    (
        @eras $scope:ty; $first:ident;
        $($variant:ident $param:ident => $scheme:ty),+
    ) => {
        /// Carries the arguments of the macro into the module of the generated types.
        #[doc(hidden)]
        #[derive(Clone, Debug)]
        pub struct __Eras;

        /// The arguments of the macro, resolved where the macro is invoked.
        #[doc(hidden)]
        pub trait __Era {
            /// Name of the generated certificate in decoding errors.
            const CERTIFICATE: &'static str;
            /// Scope of the provider.
            type Scope;
            $(
                /// Scheme of the era.
                type $param: $crate::certificate::Verifier;
            )*
        }

        impl __Era for __Eras {
            const CERTIFICATE: &'static str =
                ::core::concat!(::core::module_path!(), "::Certificate");
            type Scope = $scope;
            $(type $param = $scheme;)*
        }

        // The module keeps the representation of `Verifier` private to the generated code. Its
        // paths start one module deeper, so it names the arguments through `__Era`.
        mod __indexed {
            // Compare unescaped names so Select and r#Select reserve the same variant.
            $crate::certificate::indexed::__private::paste! {
                macro_rules! __declare {
                    $(([<$variant>]) => { __declare!([<$variant _>]); };)+
                    ($selector:ident) => {
                        $crate::impl_certificate_indexed!(
                            @impl <super::__Eras as super::__Era>::Scope;
                            <super::__Eras as super::__Era>::CERTIFICATE;
                            <super::__Eras as super::__Era>::$first;
                            $selector;
                            $($variant $param => <super::__Eras as super::__Era>::$param),+
                        );
                    };
                }
                __declare!(Select);
            }
        }
        // A module that invokes the macro need not use every generated type.
        #[allow(unused_imports)]
        pub use __indexed::{Certificate, Config, Kind, Provider, Verifier};
    };
    (
        $scope:ty;
        $first_variant:ident => $first_scheme:ty
        $(, $variant:ident => $scheme:ty)* $(,)?
    ) => {
        // Keep caller-chosen labels out of type parameters and local bindings.
        $crate::certificate::indexed::__private::paste! {
            $crate::impl_certificate_indexed!(
                @eras $scope; [<__ $first_variant>];
                $first_variant [<__ $first_variant>] => $first_scheme
                $(, $variant [<__ $variant>] => $scheme)*
            );
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Digest, Hasher as _, Sha256, Signer,
        bls12381::primitives::{ops, variant::MinPk},
        certificate::{
            Attester as _, ConstantProvider, Provider as _, Roster, ScopeCfg as _, Scoped,
            Signer as _, Subject, Verifier,
        },
        ed25519::{self, PublicKey},
        sha256::Digest as Sha256Digest,
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, Encode, Read};
    use commonware_parallel::{Sequential, Strategy};
    use commonware_utils::{
        Faults as _, N3f1, NZU32, non_empty,
        ordered::{BiMap, Set},
        test_rng,
    };
    use rand_core::CryptoRng;
    use rstest::rstest;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
    mod bls {
        use super::TestSubject;
        use crate::impl_certificate_bls12381_multisig;

        impl_certificate_bls12381_multisig!(TestSubject<'a, D>, Vec<u8>, commonware_utils::N3f1);
    }

    type Bls = bls::Scheme<PublicKey, MinPk>;

    mod two_kind {
        use super::{Bls, PublicKey, ed};

        crate::impl_certificate_indexed!(
            u64;
            Ed25519 => ed::Scheme<PublicKey>,
            Multisig => Bls,
        );
    }

    /// Era names may match generated types, bindings or prelude variants.
    #[allow(dead_code, non_camel_case_types, clippy::enum_variant_names)]
    mod relative {
        crate::impl_certificate_indexed!(
            u64;
            Verifier => super::ed::Scheme<super::PublicKey>,
            Config => super::Bls,
            Kind => super::ed::Scheme<super::PublicKey>,
            Era => super::Bls,
            Provider => super::ed::Scheme<super::PublicKey>,
            index => super::ed::Scheme<super::PublicKey>,
            Select => super::ed::Scheme<super::PublicKey>,
            __Scope => super::ed::Scheme<super::PublicKey>,
            Some => super::ed::Scheme<super::PublicKey>,
            None => super::ed::Scheme<super::PublicKey>,
            Ok => super::ed::Scheme<super::PublicKey>,
            r#Select_ => super::ed::Scheme<super::PublicKey>,
            Nested => super::counted::Verifier,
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
    fn colliding_era_names_preserve_native_bytes_and_scope_selection() {
        // Only the thirteenth provider contains a Counted verifier.
        let committee = Committee::new();
        let ed = || ConstantProvider::<_, u64>::new(committee.ed[0].clone());
        let bls = || ConstantProvider::<_, u64>::new(committee.bls[0].clone());
        let index = Index::new();
        index.set(0, relative::Kind::Nested);
        index.set(1, relative::Kind::Select);
        let provider = relative::Provider::new(
            index,
            ed(),
            bls(),
            ed(),
            bls(),
            ed(),
            ed(),
            ed(),
            ed(),
            ed(),
            ed(),
            ed(),
            ed(),
            committee.provider(),
        );
        assert!(format!("{provider:?}").contains("Counted"));

        // The nested certificate has its own framed writer as well as a native codec.
        let digest = Sha256::hash(&[b"hello"]);
        let native = committee.ed_certificate(&digest);
        let bytes = native.encode();
        assert_eq!(native.encode_size(), bytes.len() + 1);
        let wrapped = relative::Certificate::Nested(native);
        assert_eq!(wrapped.encode(), bytes);
        let cfg = provider.certificate_codec_config_unbounded();
        assert_eq!(format!("{cfg:?}"), "Select__");
        let decoded =
            relative::Certificate::decode_cfg(bytes.clone(), &cfg.for_scope(0).unwrap()).unwrap();
        assert_eq!(decoded, wrapped);

        // The same bytes in the era named Select must decode to a different variant.
        let decoded = relative::Certificate::decode_cfg(bytes, &cfg.for_scope(1).unwrap()).unwrap();
        assert!(matches!(decoded, relative::Certificate::Select(_)));
        let verifier = provider.scoped(1).unwrap();
        assert!(verifier.verify_certificate(
            &mut test_rng(),
            TestSubject(&digest),
            &decoded,
            &Sequential
        ));
        assert!(!verifier.verify_certificate(
            &mut test_rng(),
            TestSubject(&digest),
            &wrapped,
            &Sequential
        ));
    }

    #[allow(dead_code)]
    mod fixed {
        use super::{PublicKey, Sha256Digest, TestSubject};

        crate::impl_certificate_ed25519!(
            TestSubject<'a, Sha256Digest>,
            Vec<u8>,
            commonware_utils::N3f1
        );
        crate::impl_certificate_indexed!(String; Ed25519 => Scheme<PublicKey>);
    }

    #[test]
    fn verifies_a_subject_independent_of_the_digest_parameter() {
        // Read a native Ed25519 proof through an era with a fixed subject type.
        let committee = Committee::new();
        let digest = Sha256::hash(&[b"hello"]);
        let proof = committee.ed_certificate(&digest).encode();
        let native = fixed::Scheme::verifier(
            b"counted-ed",
            BiMap::from(committee.ed[0].participants().clone()),
        );

        // The provider and decoder both select the era by an owned scope.
        let index = Index::new();
        let scope = String::from("first");
        index.set(scope.clone(), fixed::Kind::Ed25519);
        let provider = fixed::Provider::new(index, ConstantProvider::<_, String>::new(native));
        let verifier = provider.scoped(scope.clone()).unwrap();
        let cfg = provider
            .certificate_codec_config_unbounded()
            .for_scope(scope)
            .unwrap();
        let cert = fixed::Certificate::decode_cfg(proof, &cfg).unwrap();

        // Both entry points must forward D even when the subject cannot determine it.
        let other = Sha256::hash(&[b"other"]);
        assert!(verifier.verify_certificate::<_, Sha256Digest>(
            &mut test_rng(),
            TestSubject(&digest),
            &cert,
            &Sequential
        ));
        assert_eq!(
            verifier.verify_certificates::<_, Sha256Digest>(
                &mut test_rng(),
                &[(TestSubject(&digest), &cert), (TestSubject(&other), &cert)],
                &Sequential,
            ),
            [true, false]
        );
    }

    #[test]
    fn decodes_and_verifies_generic_subject_across_scopes() {
        let mut rng = test_rng();
        let committee = Committee::new();
        let provider = committee.provider();
        let cfg = provider.certificate_codec_config_unbounded();
        let digest = Sha256::hash(&[b"hello"]);
        let ed_cert = committee.ed_certificate(&digest).encode();
        let bls_cert = committee.bls_certificate(&digest).encode();

        // Decode native bytes with the selected era, then verify in that era alone.
        for (scope, raw) in [(0u64, ed_cert), (1u64, bls_cert)] {
            let scoped_cfg = cfg.for_scope(scope).unwrap();
            let decoded = counted::Certificate::decode_cfg(raw.clone(), &scoped_cfg).unwrap();
            assert_eq!(decoded.encode(), raw);
            let verifier = provider.scoped(scope).unwrap();
            assert!(verifier.verify_certificate(
                &mut rng,
                TestSubject(&digest),
                &decoded,
                &Sequential
            ));
            let wrong = provider.scoped(1 - scope).unwrap();
            assert!(!wrong.verify_certificate(
                &mut rng,
                TestSubject(&digest),
                &decoded,
                &Sequential
            ));
        }

        assert!(cfg.for_scope(2u64).is_err());
        assert!(counted::Certificate::decode_cfg(Bytes::new(), &cfg).is_err());

        // A configuration prints the era it reads, or that it selects one by scope.
        assert_eq!(format!("{cfg:?}"), "Select");
        assert_eq!(format!("{:?}", cfg.for_scope(0u64).unwrap()), "Ed25519");
        assert_eq!(format!("{:?}", cfg.for_scope(1u64).unwrap()), "Multisig");
        assert_eq!(
            <counted::Verifier as Verifier>::Faults::quorum(NZU32!(4)),
            N3f1::quorum(NZU32!(4))
        );
        assert_eq!(
            counted::Verifier::max_certificate_size(10),
            ed::Scheme::<PublicKey>::max_certificate_size(10).max(Bls::max_certificate_size(10))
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
        // Era zero serves only a verify-only scope. Era one serves a full scope.
        let committee = Committee::new();
        let ed_signers = committee.ed;
        let bls_signer = &committee.bls[2];
        let index = Index::new();
        index.set(0u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Multisig);
        let provider = two_kind::Provider::new(
            index,
            Served::verify_only(Arc::new(ed_signers[1].clone())),
            ConstantProvider::<_, u64>::new(bls_signer.clone()),
        );

        // A verify-only era gives out no value, from any entry point.
        assert!(provider.scoped(0).unwrap().as_full().is_none());
        assert!(provider.scoped(0).unwrap().into_full().is_none());
        assert!(provider.verifier(0).is_none());

        // Its scope still verifies the certificates of the era.
        let digest = Sha256::hash(&[b"hello"]);
        let attestations: Vec<_> = ed_signers
            .iter()
            .map(|signer| signer.sign::<Sha256Digest>(TestSubject(&digest)).unwrap())
            .collect();
        let certificate = ed_signers[0]
            .assemble(non_empty![@attestations], &Sequential)
            .unwrap();
        let scoped = provider.scoped(0).unwrap();
        assert!(scoped.verify_certificate(
            &mut test_rng(),
            TestSubject(&digest),
            &two_kind::Certificate::Ed25519(certificate),
            &Sequential,
        ));

        // A full era yields an indexed verifier that reports the native membership, bare and
        // from its scope.
        let scoped = provider.scoped(1).unwrap();
        assert_eq!(scoped.as_full().unwrap().me(), bls_signer.me());
        assert_eq!(scoped.into_full().unwrap().me(), bls_signer.me());
        let verifier = provider.verifier(1).unwrap();
        assert_eq!(verifier.me(), bls_signer.me());
        assert!(verifier.me().is_some());
        assert_eq!(verifier.participants(), bls_signer.participants());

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
            two_kind::Config::Multisig(_)
        ));
    }

    /// A provider may serve a verify-only scope and supply the verifier of the scope on its
    /// own. The generated provider keeps both: its scope hides the shared value, and its
    /// verifier is built from the one supplied.
    #[test]
    fn provider_keeps_a_verifier_supplied_beside_a_verify_only_scope() {
        let committee = Committee::new();
        let own = committee.ed[1].clone();
        let shared = ed::Scheme::verifier(b"counted-ed", BiMap::from(own.participants().clone()));
        assert!(shared.me().is_none());
        assert!(own.me().is_some());

        let index = Index::new();
        index.set(0u64, two_kind::Kind::Ed25519);
        let provider = two_kind::Provider::new(
            index,
            Served::split(Arc::new(shared), Arc::new(own.clone())),
            Served::verify_only(Arc::new(committee.bls[0].clone())),
        );

        // The scope stays verify-only.
        assert!(provider.scoped(0).unwrap().as_full().is_none());
        assert!(provider.scoped(0).unwrap().into_full().is_none());

        // The bare verifier reports the membership of the epoch-specific signer.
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
        index.set(1u64, two_kind::Kind::Multisig);
    }

    /// Tracks single and batch calls, including calls with an empty batch.
    #[derive(Debug, Default)]
    struct Calls {
        single: AtomicUsize,
        batch: AtomicUsize,
        extra_result: bool,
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

    impl<S: Verifier> Verifier for Counted<S> {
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

        fn prefers_certificate_batches(&self) -> bool {
            self.inner.prefers_certificate_batches()
        }

        fn verify_certificates<'a, R, D>(
            &self,
            rng: &mut R,
            certificates: &[(Self::Subject<'a, D>, &'a Self::Certificate)],
            strategy: &impl Strategy,
        ) -> Vec<bool>
        where
            R: CryptoRng,
            D: Digest,
        {
            self.calls.batch.fetch_add(1, Ordering::Relaxed);
            let mut results = self.inner.verify_certificates(rng, certificates, strategy);
            if self.calls.extra_result {
                results.push(true);
            }
            results
        }

        fn max_certificate_size(participants: u32) -> usize {
            S::max_certificate_size(participants)
        }

        fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
            self.inner.certificate_codec_config()
        }
    }

    /// Both wrappers expose only verification, even though the underlying schemes have rosters.
    #[allow(dead_code)]
    mod counted {
        use super::{Bls, Counted, PublicKey, ed};
        use bytes::BufMut;
        use commonware_codec::{EncodeSize, Write};

        crate::impl_certificate_indexed!(
            u64;
            Ed25519 => Counted<ed::Scheme<PublicKey>>,
            Multisig => Counted<Bls>,
        );

        // A caller may also write a framed certificate outside the codec.
        impl Certificate {
            pub fn write(&self, writer: &mut impl BufMut) {
                writer.put_u8(1);
                Write::write(self, writer);
            }

            pub fn encode_size(&self) -> usize {
                1 + EncodeSize::encode_size(self)
            }
        }
    }

    /// Provider of [counted] over one fixed scope for each era.
    type CountedProvider =
        counted::Provider<Served<Counted<ed::Scheme<PublicKey>>>, Served<Counted<Bls>>>;

    /// A committee with an Ed25519 key and a BLS key for each participant.
    struct Committee {
        ed: Vec<ed::Scheme<PublicKey>>,
        bls: Vec<Bls>,
        ed_calls: Arc<Calls>,
        bls_calls: Arc<Calls>,
    }

    impl Committee {
        fn new() -> Self {
            let ed_keys: Vec<_> = (0..4).map(ed25519::PrivateKey::from_seed).collect();
            let names: Vec<_> = ed_keys
                .iter()
                .map(ed25519::PrivateKey::public_key)
                .collect();
            let mut rng = test_rng();
            let (bls_keys, public): (Vec<_>, Vec<_>) =
                (0..4).map(|_| ops::keypair::<_, MinPk>(&mut rng)).unzip();
            let bls_participants =
                BiMap::try_from(names.iter().cloned().zip(public).collect::<Vec<_>>()).unwrap();
            let ed_participants = BiMap::from(Set::try_from(names).unwrap());
            Self {
                ed: ed_keys
                    .into_iter()
                    .map(|key| {
                        ed::Scheme::signer(b"counted-ed", ed_participants.clone(), key).unwrap()
                    })
                    .collect(),
                bls: bls_keys
                    .into_iter()
                    .map(|key| {
                        bls::Scheme::signer(b"counted-bls", bls_participants.clone(), key).unwrap()
                    })
                    .collect(),
                ed_calls: Arc::default(),
                bls_calls: Arc::default(),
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

        /// Returns a certificate of every member over `digest` in the BLS12-381 era.
        fn bls_certificate(&self, digest: &Sha256Digest) -> counted::Certificate {
            let attestations: Vec<_> = self
                .bls
                .iter()
                .map(|scheme| scheme.sign(TestSubject(digest)).unwrap())
                .collect();
            let certificate = self.bls[0].assemble(non_empty![@attestations], &Sequential);
            counted::Certificate::Multisig(certificate.unwrap())
        }

        /// Returns a provider of the ed25519 era in scope 0 and of the BLS12-381 era in scope
        /// 1, each a full scope around a counted scheme.
        fn provider(&self) -> CountedProvider {
            let index = Index::new();
            index.set(0u64, counted::Kind::Ed25519);
            index.set(1u64, counted::Kind::Multisig);
            counted::Provider::new(
                index,
                Served::full(Arc::new(Counted {
                    inner: self.ed[0].clone(),
                    calls: self.ed_calls.clone(),
                })),
                Served::full(Arc::new(Counted {
                    inner: self.bls[0].clone(),
                    calls: self.bls_calls.clone(),
                })),
            )
        }

        /// Returns the indexed verifier of the scope in the ed25519 era.
        fn ed_verifier(&self) -> Arc<counted::Verifier> {
            self.provider().verifier(0).unwrap()
        }

        /// Returns the indexed verifier of the scope in the BLS12-381 era.
        fn bls_verifier(&self) -> Arc<counted::Verifier> {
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
    fn verify_certificates_hands_a_batch_to_the_scheme_of_the_scope() {
        let committee = Committee::new();
        let digests = digests(4);
        let certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.ed_certificate(digest))
            .collect();
        let batch = pairs(&digests, &certificates);
        let mut rng = test_rng();

        // Four certificates of the ed25519 era reach the scheme of the era together.
        let verifier = committee.ed_verifier();
        let verified = verifier.verify_certificates(&mut rng, &batch, &Sequential);
        assert_eq!(verified, [true; 4]);
        assert_eq!(committee.ed_calls.get(), (0, 1));

        // A scope a provider hands out verifies the same way.
        let scoped = Scoped::verifier(verifier);
        assert!(scoped.prefers_certificate_batches());
        let verified = scoped.verify_certificates(&mut rng, &batch, &Sequential);
        assert_eq!(verified, [true; 4]);
        assert_eq!(committee.ed_calls.get(), (0, 2));
        assert_eq!(committee.bls_calls.get(), (0, 0));
    }

    #[test]
    fn verify_certificates_finds_the_invalid_certificate_of_a_batch() {
        let committee = Committee::new();
        let digests = digests(4);
        let mut certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.ed_certificate(digest))
            .collect();

        // The third certificate signs another digest than its subject.
        certificates[2] = committee.ed_certificate(&Sha256::hash(&[b"other"]));
        let batch = pairs(&digests, &certificates);

        // The scheme of the era gets the whole batch once and finds the invalid certificate.
        let scoped = Scoped::verifier(committee.ed_verifier());
        let verified = scoped.verify_certificates(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, true, false, true]);
        assert_eq!(committee.ed_calls.get(), (0, 1));
    }

    /// An extra native result must never fill a foreign slot or be silently discarded.
    #[rstest]
    #[case::mixed(true)]
    #[case::native(false)]
    #[should_panic(expected = "one result per certificate")]
    fn verify_certificates_rejects_extra_results(#[case] mixed: bool) {
        let mut committee = Committee::new();
        committee.ed_calls = Arc::new(Calls {
            extra_result: true,
            ..Calls::default()
        });
        let digests = digests(2);
        let mut certificates = vec![committee.ed_certificate(&digests[0])];
        if mixed {
            certificates.push(committee.bls_certificate(&digests[1]));
        }
        committee.ed_verifier().verify_certificates(
            &mut test_rng(),
            &pairs(&digests, &certificates),
            &Sequential,
        );
    }

    #[test]
    fn verify_certificates_rejects_a_certificate_of_another_variant() {
        let committee = Committee::new();
        let digests = digests(3);
        let certificates = [
            committee.ed_certificate(&digests[0]),
            committee.bls_certificate(&digests[1]),
            committee.ed_certificate(&digests[2]),
        ];
        let batch = pairs(&digests, &certificates);

        // The BLS12-381 certificate is not valid in an ed25519 scope. The other two still
        // verify, in one batch.
        let scoped = Scoped::verifier(committee.ed_verifier());
        let verified = scoped.verify_certificates(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, false, true]);
        assert_eq!(committee.ed_calls.get(), (0, 1));
        assert_eq!(committee.bls_calls.get(), (0, 0));

        // A batch from a different era never reaches the native verifier.
        let verified = scoped.verify_certificates(&mut test_rng(), &batch[1..2], &Sequential);
        assert_eq!(verified, [false]);
        assert_eq!(committee.ed_calls.get(), (0, 1));
    }

    #[test]
    fn verify_certificates_hands_a_batch_to_a_scheme_that_checks_one_by_one() {
        let committee = Committee::new();
        let digests = digests(4);
        let mut certificates: Vec<_> = digests
            .iter()
            .map(|digest| committee.bls_certificate(digest))
            .collect();
        certificates[1] = committee.bls_certificate(&Sha256::hash(&[b"other"]));
        let batch = pairs(&digests, &certificates);

        // The BLS verifier gets a single batch and checks each certificate in turn.
        let scoped = Scoped::verifier(committee.bls_verifier());
        assert!(!scoped.prefers_certificate_batches());
        let verified = scoped.verify_certificates(&mut test_rng(), &batch, &Sequential);
        assert_eq!(verified, [true, false, true, true]);
        assert_eq!(committee.bls_calls.get(), (0, 1));
        assert_eq!(committee.ed_calls.get(), (0, 0));
    }

    #[test]
    fn verify_certificates_of_no_certificates_is_empty() {
        let committee = Committee::new();
        for verifier in [committee.ed_verifier(), committee.bls_verifier()] {
            let scoped = Scoped::verifier(verifier);
            let verified =
                scoped.verify_certificates::<_, Sha256Digest>(&mut test_rng(), &[], &Sequential);
            assert!(verified.is_empty());
        }
        assert_eq!(committee.ed_calls.get(), (0, 0));
        assert_eq!(committee.bls_calls.get(), (0, 0));
    }

    #[test]
    fn indexed_verifier_answers_for_the_scheme_of_its_scope() {
        let committee = Committee::new();
        let index = Index::new();
        index.set(0u64, two_kind::Kind::Ed25519);
        index.set(1u64, two_kind::Kind::Multisig);
        let provider = two_kind::Provider::new(
            index,
            ConstantProvider::<_, u64>::new(committee.ed[0].clone()),
            ConstantProvider::<_, u64>::new(committee.bls[0].clone()),
        );
        let ed = provider.verifier(0).unwrap();
        let bls = provider.verifier(1).unwrap();

        // The roster is that of the native scheme of the scope.
        assert_eq!(ed.me(), committee.ed[0].me());
        assert_eq!(ed.participants(), committee.ed[0].participants());
        assert_eq!(bls.me(), committee.bls[0].me());
        assert_eq!(bls.participants(), committee.bls[0].participants());

        // The codec configuration is that of the era of the scope.
        assert!(matches!(
            ed.certificate_codec_config(),
            two_kind::Config::Ed25519(_)
        ));
        assert!(matches!(
            bls.certificate_codec_config(),
            two_kind::Config::Multisig(_)
        ));

        // The size bound has no scope to look at, so it covers every era.
        assert_eq!(
            two_kind::Verifier::max_certificate_size(4),
            ed::Scheme::<PublicKey>::max_certificate_size(4).max(Bls::max_certificate_size(4))
        );
    }
}
