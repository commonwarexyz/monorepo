//! Combine multiple Simplex [`Scheme`](certificate::Scheme)s into one flat, static-dispatch
//! verifier scheme without trait objects.
//!
//! When a network changes certificate schemes across epochs, consumers such as marshal must hold
//! certificates from every era in one archive and type. [`crate::impl_simplex_multi!`] generates
//! flat enums (`Era`, `Scheme`, `Certificate`, `Config`, and `Provider`) for any number of eras.
//! Each certificate encodes identically to its native scheme with no tag byte.
//!
//! # Epoch-driven decoding
//!
//! Every notarization, finalization, and nullification encodes the epoch of its round ahead of its
//! certificate:
//!
//! ```text
//!   notarization   [ round: epoch, view ][ parent ][ payload ][ certificate ]
//!   finalization   [ round: epoch, view ][ parent ][ payload ][ certificate ]
//!   nullification  [ round: epoch, view ][ certificate ]
//!                            |
//!                            +--> Config::for_epoch(epoch) --> Era variant cfg
//! ```
//!
//! The generated `Scheme` intentionally does not implement
//! [`StaticCodecConfig`](certificate::StaticCodecConfig), so callers must obtain storage codec
//! configurations from the `Provider` rather than statically from the scheme type.

use crate::{
    simplex::{
        scheme::{bls12381_multisig, bls12381_threshold, ed25519, falcon, ml_dsa, secp256r1},
        types::Subject,
    },
    types::Epoch,
};
use bytes::BufMut;
use commonware_codec::{Buf, Error, FixedSize, Read, Write};
use commonware_cryptography::{
    Digest, PublicKey,
    bls12381::primitives::variant::Variant as BlsVariant,
    certificate,
};
use commonware_cryptography_falcon::Variant as FalconVariant;
use commonware_cryptography_ml_dsa::Variant as MlDsaVariant;
use commonware_utils::sync::RwLock;
use std::{collections::BTreeMap, fmt::Debug, sync::Arc};

/// Re-exports used by [`crate::impl_simplex_multi!`] so downstream crates need no extra imports.
#[doc(hidden)]
pub mod __private {
    pub use bytes::BufMut;
    pub use commonware_codec::{Buf, EncodeSize, Error, Read, Write};
    pub use commonware_cryptography::{
        Digest,
        certificate::{
            self, AssemblyError, Attestation, Membership, Scoped, Verification, Verifier,
        },
    };
    pub use commonware_parallel::Strategy;
    pub use commonware_utils::{N3f1, iter::NonEmpty, ordered::Set};
    pub use rand_core::CryptoRng;
    pub use std::sync::Arc;

    /// Read configuration of a verifier's certificate.
    pub type CfgOf<S> = <<S as Verifier>::Certificate as Read>::Cfg;
}

/// Dynamic mapping from [`Epoch`] to an era `E`, extended as epochs are decided.
///
/// Once an epoch is named, its era never changes:
///
/// ```text
///   epoch            0      1      2      3
///   Schedule::new()  -      -      -      -
///   set(0, Bls)      Bls    -      -      -
///   set(1, MlDsa)    Bls    MlDsa  -      -
///   set(2, Falcon)   Bls    MlDsa  Falcon -
/// ```
///
/// Clones share one schedule. On restart, repopulate every epoch whose certificates may be read
/// from storage before opening archives.
#[derive(Clone, Debug)]
pub struct Schedule<E>(Arc<RwLock<BTreeMap<Epoch, E>>>);

impl<E> Default for Schedule<E> {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(BTreeMap::new())))
    }
}

impl<E: Copy + Eq + Debug + Send + Sync + 'static> Schedule<E> {
    /// Returns an empty schedule that names no epoch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `epoch` uses `era`.
    ///
    /// # Panics
    ///
    /// Panics if `epoch` is already assigned a different era.
    pub fn set(&self, epoch: Epoch, era: E) {
        let existing = *self.0.write().entry(epoch).or_insert(era);
        assert_eq!(
            existing, era,
            "schedule must not change the era for epoch {epoch}"
        );
    }

    /// Returns the era recorded for `epoch`, or `None` if undecided.
    pub fn get(&self, epoch: Epoch) -> Option<E> {
        self.0.read().get(&epoch).copied()
    }
}

/// Names the era `E` in force for each [`Epoch`], without trait objects.
#[derive(Clone, Debug)]
pub enum Selector<E: Copy + Eq + Debug + Send + Sync + 'static> {
    /// Dynamic schedule extended as epochs are decided.
    Schedule(Schedule<E>),
    /// Stateless function mapping each epoch to its era.
    Fn(fn(Epoch) -> Option<E>),
}

impl<E: Copy + Eq + Debug + Send + Sync + 'static> Selector<E> {
    /// Returns the era for `epoch`, or `None` if not yet known.
    pub fn select(&self, epoch: Epoch) -> Option<E> {
        match self {
            Self::Schedule(schedule) => schedule.get(epoch),
            Self::Fn(f) => f(epoch),
        }
    }
}

impl<E: Copy + Eq + Debug + Send + Sync + 'static> From<Schedule<E>> for Selector<E> {
    fn from(schedule: Schedule<E>) -> Self {
        Self::Schedule(schedule)
    }
}

impl<E: Copy + Eq + Debug + Send + Sync + 'static> From<fn(Epoch) -> Option<E>> for Selector<E> {
    fn from(f: fn(Epoch) -> Option<E>) -> Self {
        Self::Fn(f)
    }
}

/// A scheme whose subject is [`Subject`] for every digest.
///
/// A [`simplex::scheme::Scheme`](crate::simplex::scheme::Scheme) binds its subject for one digest
/// type at a time. Multi-era schemes are generic over the digest in each verification call and
/// convert the subject through this trait.
pub trait Native: certificate::Scheme {
    /// Returns `subject` as the subject of this scheme.
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D>;
}

impl Native for ed25519::Scheme {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

impl<P: PublicKey> Native for secp256r1::Scheme<P> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

impl<P: PublicKey, V: BlsVariant> Native for bls12381_multisig::Scheme<P, V> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

impl<P: PublicKey, V: BlsVariant> Native for bls12381_threshold::standard::Scheme<P, V> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

impl<P: PublicKey, V: BlsVariant> Native for bls12381_threshold::vrf::Scheme<P, V> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

impl<P: PublicKey, V: MlDsaVariant> Native for ml_dsa::Scheme<P, V> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

impl<P: PublicKey, V: FalconVariant> Native for falcon::Scheme<P, V> {
    fn subject<'a, D: Digest>(subject: Subject<'a, D>) -> Self::Subject<'a, D> {
        subject
    }
}

/// Uninhabited signature type for verify-only multi-era schemes.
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
            "consensus::simplex::scheme::multi::Signature",
            "Scheme does not sign",
        ))
    }
}

/// Generates a flat, static-dispatch multi-era Simplex verifier scheme in the current module.
///
/// Each entry has the form `Variant => SchemeType`. All listed schemes must share the same
/// participant `PublicKey` type, use `N3f1` faults, and implement
/// [`Native`](crate::simplex::scheme::multi::Native).
///
/// Generates `Era`, `Scheme`, `Certificate`, `Config`, and `Provider`.
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
#[macro_export]
macro_rules! impl_simplex_multi {
    (
        $first_variant:ident => $first_scheme:ty
        $(, $variant:ident => $scheme:ty)* $(,)?
    ) => {
        /// Era selector for this multi-scheme verifier.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Era {
            /// First configured era.
            $first_variant,
            $(
                /// Configured era.
                $variant,
            )*
        }

        /// The active signing scheme of one epoch.
        #[derive(Debug)]
        pub enum Scheme {
            /// First configured era.
            $first_variant($crate::simplex::scheme::multi::__private::Arc<$first_scheme>),
            $(
                /// Configured era.
                $variant($crate::simplex::scheme::multi::__private::Arc<$scheme>),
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
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum Certificate {
            /// First configured era.
            $first_variant(<$first_scheme as $crate::simplex::scheme::multi::__private::Verifier>::Certificate),
            $(
                /// Configured era.
                $variant(<$scheme as $crate::simplex::scheme::multi::__private::Verifier>::Certificate),
            )*
        }

        impl $crate::simplex::scheme::multi::__private::Write for Certificate {
            fn write(&self, writer: &mut impl $crate::simplex::scheme::multi::__private::BufMut) {
                match self {
                    Self::$first_variant(cert) => cert.write(writer),
                    $(Self::$variant(cert) => cert.write(writer),)*
                }
            }
        }

        impl $crate::simplex::scheme::multi::__private::EncodeSize for Certificate {
            fn encode_size(&self) -> usize {
                match self {
                    Self::$first_variant(cert) => cert.encode_size(),
                    $(Self::$variant(cert) => cert.encode_size(),)*
                }
            }
        }

        /// Codec configuration for decoding [`Certificate`].
        #[derive(Clone, Debug)]
        pub enum Config {
            /// Decode under the first era's configuration.
            $first_variant($crate::simplex::scheme::multi::__private::CfgOf<$first_scheme>),
            $(
                /// Decode under this era's configuration.
                $variant($crate::simplex::scheme::multi::__private::CfgOf<$scheme>),
            )*
            /// Resolve the era from the epoch via [`Selector`]($crate::simplex::scheme::multi::Selector).
            Select(
                $crate::simplex::scheme::multi::Selector<Era>,
                $crate::simplex::scheme::multi::__private::CfgOf<$first_scheme>,
                $($crate::simplex::scheme::multi::__private::CfgOf<$scheme>,)*
            ),
        }

        impl $crate::simplex::scheme::EpochCfg for Config {
            fn for_epoch(
                &self,
                epoch: $crate::types::Epoch,
            ) -> ::core::result::Result<Self, $crate::simplex::scheme::multi::__private::Error> {
                #[allow(non_snake_case)]
                match self {
                    Self::$first_variant(cfg) => ::core::result::Result::Ok(
                        Self::$first_variant(
                            <$crate::simplex::scheme::multi::__private::CfgOf<$first_scheme> as $crate::simplex::scheme::EpochCfg>::for_epoch(cfg, epoch)?,
                        ),
                    ),
                    $(Self::$variant(cfg) => ::core::result::Result::Ok(
                        Self::$variant(
                            <$crate::simplex::scheme::multi::__private::CfgOf<$scheme> as $crate::simplex::scheme::EpochCfg>::for_epoch(cfg, epoch)?,
                        ),
                    ),)*
                    Self::Select(selector, $first_variant $(, $variant)*) => {
                        match selector.select(epoch) {
                            ::core::option::Option::Some(Era::$first_variant) => {
                                ::core::result::Result::Ok(Self::$first_variant(
                                    <$crate::simplex::scheme::multi::__private::CfgOf<$first_scheme> as $crate::simplex::scheme::EpochCfg>::for_epoch($first_variant, epoch)?,
                                ))
                            }
                            $(::core::option::Option::Some(Era::$variant) => {
                                ::core::result::Result::Ok(Self::$variant(
                                    <$crate::simplex::scheme::multi::__private::CfgOf<$scheme> as $crate::simplex::scheme::EpochCfg>::for_epoch($variant, epoch)?,
                                ))
                            })*
                            ::core::option::Option::None => ::core::result::Result::Err(
                                $crate::simplex::scheme::multi::__private::Error::Invalid(
                                    ::core::concat!(::core::module_path!(), "::Certificate"),
                                    "unknown epoch for multi-scheme certificate",
                                ),
                            ),
                        }
                    }
                }
            }
        }

        impl $crate::simplex::scheme::multi::__private::Read for Certificate {
            type Cfg = Config;

            fn read_cfg(
                reader: &mut impl $crate::simplex::scheme::multi::__private::Buf,
                cfg: &Self::Cfg,
            ) -> ::core::result::Result<Self, $crate::simplex::scheme::multi::__private::Error> {
                match cfg {
                    Config::$first_variant(cfg) => {
                        <<$first_scheme as $crate::simplex::scheme::multi::__private::Verifier>::Certificate as $crate::simplex::scheme::multi::__private::Read>::read_cfg(reader, cfg)
                            .map(Self::$first_variant)
                    }
                    $(Config::$variant(cfg) => {
                        <<$scheme as $crate::simplex::scheme::multi::__private::Verifier>::Certificate as $crate::simplex::scheme::multi::__private::Read>::read_cfg(reader, cfg)
                            .map(Self::$variant)
                    })*
                    Config::Select(..) => ::core::result::Result::Err(
                        $crate::simplex::scheme::multi::__private::Error::Invalid(
                            ::core::concat!(::core::module_path!(), "::Certificate"),
                            "scheme of the certificate is not resolved",
                        ),
                    ),
                }
            }
        }

        impl $crate::simplex::scheme::multi::__private::Verifier for Scheme {
            type Subject<'a, D: $crate::simplex::scheme::multi::__private::Digest> =
                $crate::simplex::types::Subject<'a, D>;
            type Faults = $crate::simplex::scheme::multi::__private::N3f1;
            type PublicKey = <$first_scheme as $crate::simplex::scheme::multi::__private::Verifier>::PublicKey;
            type Certificate = Certificate;

            fn verify_certificate<R, D>(
                &self,
                rng: &mut R,
                subject: Self::Subject<'_, D>,
                certificate: &Self::Certificate,
                strategy: &impl $crate::simplex::scheme::multi::__private::Strategy,
            ) -> bool
            where
                R: $crate::simplex::scheme::multi::__private::CryptoRng,
                D: $crate::simplex::scheme::multi::__private::Digest,
            {
                match (self, certificate) {
                    (Self::$first_variant(scheme), Certificate::$first_variant(cert)) => {
                        scheme.verify_certificate(
                            rng,
                            <$first_scheme as $crate::simplex::scheme::multi::Native>::subject(subject),
                            cert,
                            strategy,
                        )
                    }
                    $((Self::$variant(scheme), Certificate::$variant(cert)) => {
                        scheme.verify_certificate(
                            rng,
                            <$scheme as $crate::simplex::scheme::multi::Native>::subject(subject),
                            cert,
                            strategy,
                        )
                    })*
                    _ => false,
                }
            }

            fn verify_certificates<'a, R, D, I>(
                &self,
                rng: &mut R,
                certificates: $crate::simplex::scheme::multi::__private::NonEmpty<I>,
                strategy: &impl $crate::simplex::scheme::multi::__private::Strategy,
            ) -> bool
            where
                R: $crate::simplex::scheme::multi::__private::CryptoRng,
                D: $crate::simplex::scheme::multi::__private::Digest,
                I: ::core::iter::Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
            {
                match self {
                    Self::$first_variant(scheme) => {
                        let mut batch = ::std::vec::Vec::new();
                        for (subject, certificate) in certificates {
                            let Certificate::$first_variant(cert) = certificate else {
                                return false;
                            };
                            batch.push((
                                <$first_scheme as $crate::simplex::scheme::multi::Native>::subject(subject),
                                cert,
                            ));
                        }
                        let batch = $crate::simplex::scheme::multi::__private::NonEmpty::try_new(
                            batch.into_iter(),
                        )
                        .expect("certificate batch must not be empty");
                        scheme.verify_certificates(rng, batch, strategy)
                    }
                    $(Self::$variant(scheme) => {
                        let mut batch = ::std::vec::Vec::new();
                        for (subject, certificate) in certificates {
                            let Certificate::$variant(cert) = certificate else {
                                return false;
                            };
                            batch.push((
                                <$scheme as $crate::simplex::scheme::multi::Native>::subject(subject),
                                cert,
                            ));
                        }
                        let batch = $crate::simplex::scheme::multi::__private::NonEmpty::try_new(
                            batch.into_iter(),
                        )
                        .expect("certificate batch must not be empty");
                        scheme.verify_certificates(rng, batch, strategy)
                    })*
                }
            }

            fn is_batchable() -> bool {
                <$first_scheme as $crate::simplex::scheme::multi::__private::Verifier>::is_batchable()
                    $(&& <$scheme as $crate::simplex::scheme::multi::__private::Verifier>::is_batchable())*
            }

            fn max_certificate_size(participants: u32) -> usize {
                let mut max = <$first_scheme as $crate::simplex::scheme::multi::__private::Verifier>::max_certificate_size(participants);
                $(
                    max = max.max(<$scheme as $crate::simplex::scheme::multi::__private::Verifier>::max_certificate_size(participants));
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

        impl $crate::simplex::scheme::multi::__private::certificate::Scheme for Scheme {
            type Signature = $crate::simplex::scheme::multi::Signature;

            fn me(&self) -> ::core::option::Option<$crate::simplex::scheme::multi::__private::Membership> {
                match self {
                    Self::$first_variant(scheme) => scheme.me(),
                    $(Self::$variant(scheme) => scheme.me(),)*
                }
            }

            fn participants(
                &self,
            ) -> &$crate::simplex::scheme::multi::__private::Set<
                <Self as $crate::simplex::scheme::multi::__private::Verifier>::PublicKey,
            > {
                match self {
                    Self::$first_variant(scheme) => scheme.participants(),
                    $(Self::$variant(scheme) => scheme.participants(),)*
                }
            }

            fn sign<D: $crate::simplex::scheme::multi::__private::Digest>(
                &self,
                _: <Self as $crate::simplex::scheme::multi::__private::Verifier>::Subject<'_, D>,
            ) -> ::core::option::Option<$crate::simplex::scheme::multi::__private::Attestation<Self>> {
                ::core::option::Option::None
            }

            fn verify_attestation<R, D>(
                &self,
                _: &mut R,
                _: <Self as $crate::simplex::scheme::multi::__private::Verifier>::Subject<'_, D>,
                _: &$crate::simplex::scheme::multi::__private::Attestation<Self>,
                _: &impl $crate::simplex::scheme::multi::__private::Strategy,
            ) -> bool
            where
                R: $crate::simplex::scheme::multi::__private::CryptoRng,
                D: $crate::simplex::scheme::multi::__private::Digest,
            {
                false
            }

            fn optimistic_assemble<'a, R, D, I, J>(
                &self,
                _: &mut R,
                _: <Self as $crate::simplex::scheme::multi::__private::Verifier>::Subject<'_, D>,
                pending: I,
                _: J,
                _: &impl $crate::simplex::scheme::multi::__private::Strategy,
            ) -> ::core::result::Result<
                Certificate,
                $crate::simplex::scheme::multi::__private::Verification<Self>,
            >
            where
                R: $crate::simplex::scheme::multi::__private::CryptoRng,
                D: $crate::simplex::scheme::multi::__private::Digest,
                I: ::core::iter::IntoIterator<
                    Item = $crate::simplex::scheme::multi::__private::Attestation<Self>,
                >,
                I::IntoIter: ::core::iter::ExactSizeIterator + ::core::marker::Send,
                J: ::core::iter::IntoIterator<
                    Item = &'a $crate::simplex::scheme::multi::__private::Attestation<Self>,
                >,
                J::IntoIter: ::core::marker::Send,
            {
                let invalid = pending
                    .into_iter()
                    .map(|attestation| attestation.signer)
                    .collect();
                ::core::result::Result::Err(
                    $crate::simplex::scheme::multi::__private::Verification::new(
                        ::std::vec::Vec::new(),
                        invalid,
                    ),
                )
            }

            fn assemble<I>(
                &self,
                _: $crate::simplex::scheme::multi::__private::NonEmpty<I>,
                _: &impl $crate::simplex::scheme::multi::__private::Strategy,
            ) -> ::core::result::Result<
                Certificate,
                $crate::simplex::scheme::multi::__private::AssemblyError,
            >
            where
                I: ::core::iter::Iterator<
                        Item = $crate::simplex::scheme::multi::__private::Attestation<Self>,
                    > + ::core::marker::Send,
            {
                ::core::result::Result::Err(
                    $crate::simplex::scheme::multi::__private::AssemblyError::RecoveryFailed,
                )
            }

            fn is_attributable() -> bool {
                <$first_scheme as $crate::simplex::scheme::multi::__private::certificate::Scheme>::is_attributable()
                    $(&& <$scheme as $crate::simplex::scheme::multi::__private::certificate::Scheme>::is_attributable())*
            }
        }

        impl $crate::simplex::scheme::multi::Native for Scheme {
            fn subject<'a, D: $crate::simplex::scheme::multi::__private::Digest>(
                subject: $crate::simplex::types::Subject<'a, D>,
            ) -> $crate::simplex::types::Subject<'a, D> {
                subject
            }
        }

        /// Supplies each epoch's [`Scheme`] by delegating to the era provider selected for that
        /// epoch.
        #[derive(Clone, Debug)]
        pub struct Provider<$first_variant $(, $variant)*>(
            $crate::simplex::scheme::multi::Selector<Era>,
            $first_variant,
            $($variant,)*
        );

        impl<$first_variant $(, $variant)*> Provider<$first_variant $(, $variant)*> {
            /// Creates a provider backed by `selector` and one provider per era.
            #[allow(non_snake_case)]
            pub fn new(
                selector: impl ::core::convert::Into<$crate::simplex::scheme::multi::Selector<Era>>,
                $first_variant: $first_variant,
                $($variant: $variant,)*
            ) -> Self {
                Self(selector.into(), $first_variant, $($variant,)*)
            }
        }

        const _: () = {
            struct Schemes;
            trait EraSchemes {
                type $first_variant;
                $(type $variant;)*
            }

            impl EraSchemes for Schemes {
                type $first_variant = $first_scheme;
                $(type $variant = $scheme;)*
            }

            impl<$first_variant $(, $variant)*>
                $crate::simplex::scheme::multi::__private::certificate::Provider
                for Provider<$first_variant $(, $variant)*>
            where
                $first_variant: $crate::simplex::scheme::multi::__private::certificate::Provider<
                    Scope = $crate::types::Epoch,
                    Scheme = <Schemes as EraSchemes>::$first_variant,
                >,
                $($variant: $crate::simplex::scheme::multi::__private::certificate::Provider<
                    Scope = $crate::types::Epoch,
                    Scheme = <Schemes as EraSchemes>::$variant,
                >,)*
            {
                type Scope = $crate::types::Epoch;
                type Scheme = Scheme;

                fn scoped(
                    &self,
                    epoch: $crate::types::Epoch,
                ) -> ::core::option::Option<$crate::simplex::scheme::multi::__private::Scoped<Scheme>> {
                    #[allow(non_snake_case)]
                    let Self(selector, $first_variant $(, $variant)*) = self;
                    ::core::option::Option::Some(match selector.select(epoch)? {
                        Era::$first_variant => $first_variant.scoped(epoch)?.map(Scheme::$first_variant),
                        $(Era::$variant => $variant.scoped(epoch)?.map(Scheme::$variant),)*
                    })
                }

                fn scheme(
                    &self,
                    epoch: $crate::types::Epoch,
                ) -> ::core::option::Option<$crate::simplex::scheme::multi::__private::Arc<Scheme>> {
                    #[allow(non_snake_case)]
                    let Self(selector, $first_variant $(, $variant)*) = self;
                    ::core::option::Option::Some(
                        $crate::simplex::scheme::multi::__private::Arc::new(
                            match selector.select(epoch)? {
                                Era::$first_variant => Scheme::$first_variant($first_variant.scheme(epoch)?),
                                $(Era::$variant => Scheme::$variant($variant.scheme(epoch)?),)*
                            },
                        ),
                    )
                }

                fn certificate_codec_config_unbounded(&self) -> Config {
                    #[allow(non_snake_case)]
                    let Self(selector, $first_variant $(, $variant)*) = self;
                    Config::Select(
                        selector.clone(),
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
        simplex::{
            scheme::{
                bls12381_multisig, bls12381_threshold::vrf as bls12381_threshold_vrf, ed25519,
            },
            types::{
                Finalization, Finalize, Notarization, Notarize, Nullification, Nullify, Proposal,
                verify_certificates,
            },
        },
        types::{Round, View},
    };
    use bytes::Bytes;
    use commonware_codec::{Decode, DecodeExt, Encode};
    use commonware_cryptography::{
        Hasher as _, Sha256,
        bls12381::primitives::variant::MinPk,
        certificate::{
            ConstantProvider, Provider as _, Scheme as _, StaticCodecConfig, Verifier as _,
            mocks::Fixture,
        },
        ed25519::PublicKey,
        sha256::Digest as Sha256Digest,
    };
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, test_rng};

    mod three_era {
        use super::*;

        crate::impl_simplex_multi!(
            Ed25519 => ed25519::Scheme,
            Multisig => bls12381_multisig::Scheme<PublicKey, MinPk>,
            Threshold => bls12381_threshold_vrf::Scheme<PublicKey, MinPk>,
        );
    }

    type ThreeProvider = three_era::Provider<
        ConstantProvider<ed25519::Scheme, Epoch>,
        ConstantProvider<bls12381_multisig::Scheme<PublicKey, MinPk>, Epoch>,
        ConstantProvider<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>, Epoch>,
    >;

    fn finalization<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        epoch: u64,
        view: u64,
        payload: &[u8],
    ) -> Bytes {
        let proposal = Proposal::new(
            Round::new(Epoch::new(epoch), View::new(view)),
            View::new(0),
            Sha256::hash(&[payload]),
        );
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Finalize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Finalization::from_finalizes(&schemes[0], non_empty![@&votes], &Sequential)
            .unwrap()
            .encode()
    }

    fn notarization<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        epoch: u64,
        view: u64,
        payload: &[u8],
    ) -> Bytes {
        let proposal = Proposal::new(
            Round::new(Epoch::new(epoch), View::new(view)),
            View::new(0),
            Sha256::hash(&[payload]),
        );
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Notarize::sign(scheme, proposal.clone()).unwrap())
            .collect();
        Notarization::from_notarizes(&schemes[0], non_empty![@&votes], &Sequential)
            .unwrap()
            .encode()
    }

    fn nullification<S: crate::simplex::scheme::Scheme<Sha256Digest>>(
        schemes: &[S],
        epoch: u64,
        view: u64,
    ) -> Bytes {
        let round = Round::new(Epoch::new(epoch), View::new(view));
        let votes: Vec<_> = schemes
            .iter()
            .map(|scheme| Nullify::sign::<Sha256Digest>(scheme, round).unwrap())
            .collect();
        Nullification::from_nullifies(&schemes[0], non_empty![@&votes], &Sequential)
            .unwrap()
            .encode()
    }

    fn fixtures() -> (
        Fixture<ed25519::Scheme>,
        Fixture<bls12381_multisig::Scheme<PublicKey, MinPk>>,
        Fixture<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>>,
    ) {
        let mut rng = test_rng();
        (
            ed25519::fixture(&mut rng, b"multi-ed25519", 4),
            bls12381_multisig::fixture::<MinPk, _>(&mut rng, b"multi-multisig", 4),
            bls12381_threshold_vrf::fixture::<MinPk, _>(&mut rng, b"multi-threshold", 4),
        )
    }

    fn make_provider(
        selector: impl Into<Selector<three_era::Era>>,
        ed: &Fixture<ed25519::Scheme>,
        ms: &Fixture<bls12381_multisig::Scheme<PublicKey, MinPk>>,
        th: &Fixture<bls12381_threshold_vrf::Scheme<PublicKey, MinPk>>,
    ) -> ThreeProvider {
        three_era::Provider::new(
            selector,
            ConstantProvider::new(ed.verifier.clone()),
            ConstantProvider::new(ms.verifier.clone()),
            ConstantProvider::new(th.verifier.clone()),
        )
    }

    #[test]
    fn decodes_and_verifies_three_flat_eras_without_tag() {
        let (ed, ms, th) = fixtures();
        let schedule = Schedule::new();
        schedule.set(Epoch::new(0), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Multisig);
        schedule.set(Epoch::new(2), three_era::Era::Threshold);

        let provider = make_provider(schedule, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let bytes = [
            (0, finalization(&ed.schemes, 0, 1, b"a")),
            (1, finalization(&ms.schemes, 1, 2, b"b")),
            (2, finalization(&th.schemes, 2, 3, b"c")),
        ];

        let mut rng = test_rng();
        for (epoch, raw) in bytes {
            let decoded =
                Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw.clone(), &cfg)
                    .unwrap();
            assert_eq!(decoded.encode(), raw);

            let scoped = provider.scoped(Epoch::new(epoch)).unwrap();
            assert!(decoded.verify(&mut rng, &scoped, &Sequential));

            // Wrong era verifier must reject.
            let other = provider.scoped(Epoch::new((epoch + 1) % 3)).unwrap();
            assert!(!decoded.verify(&mut rng, &other, &Sequential));
        }

        // Notarization and nullification also decode by epoch.
        let n = notarization(&ms.schemes, 1, 4, b"n");
        let dn = Notarization::<three_era::Scheme, Sha256Digest>::decode_cfg(n.clone(), &cfg)
            .unwrap();
        assert_eq!(dn.encode(), n);
        assert!(dn.verify(&mut rng, &provider.scoped(Epoch::new(1)).unwrap(), &Sequential));

        let nu = nullification(&th.schemes, 2, 5);
        let dnu = Nullification::<three_era::Scheme>::decode_cfg(nu.clone(), &cfg).unwrap();
        assert_eq!(dnu.encode(), nu);
        assert!(dnu.verify::<_, Sha256Digest>(
            &mut rng,
            &provider.scoped(Epoch::new(2)).unwrap(),
            &Sequential,
        ));
    }

    #[test]
    fn stateless_fn_selector_works_without_schedule() {
        let (ed, ms, th) = fixtures();
        let select: fn(Epoch) -> Option<three_era::Era> = |e| match e.get() {
            0 => Some(three_era::Era::Ed25519),
            1 => Some(three_era::Era::Multisig),
            _ => Some(three_era::Era::Threshold),
        };
        let provider = make_provider(select, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let raw = finalization(&th.schemes, 7, 1, b"stateless");
        let decoded =
            Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw.clone(), &cfg).unwrap();
        assert_eq!(decoded.encode(), raw);
        let scoped = provider.scoped(Epoch::new(7)).unwrap();
        assert!(decoded.verify(&mut test_rng(), &scoped, &Sequential));
    }

    #[test]
    fn rejects_unknown_epoch_and_unresolved_raw_certificate() {
        let (ed, ms, th) = fixtures();
        let schedule = Schedule::new();
        let provider = make_provider(schedule.clone(), &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let raw = finalization(&ed.schemes, 0, 1, b"unknown");
        assert!(Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw.clone(), &cfg).is_err());

        // Decoding a bare Certificate directly with Config::Select fails.
        assert!(three_era::Certificate::decode_cfg(raw.clone(), &cfg).is_err());

        // Once the epoch is recorded, decoding succeeds.
        schedule.set(Epoch::new(0), three_era::Era::Ed25519);
        assert!(Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(raw, &cfg).is_ok());
    }

    #[test]
    fn batch_verify_checks_all_certificates_and_rejects_mismatched_era() {
        let (ed, ms, th) = fixtures();
        let schedule = Schedule::new();
        schedule.set(Epoch::new(0), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Multisig);
        let provider = make_provider(schedule, &ed, &ms, &th);
        let cfg = provider.certificate_codec_config_unbounded();

        let f0 = Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(
            finalization(&ed.schemes, 0, 1, b"0"),
            &cfg,
        )
        .unwrap();
        let f1 = Finalization::<three_era::Scheme, Sha256Digest>::decode_cfg(
            finalization(&ms.schemes, 1, 2, b"1"),
            &cfg,
        )
        .unwrap();
        let s0 = provider.scoped(Epoch::new(0)).unwrap();
        let batch = [&f0, &f1].map(|f| {
            (
                Subject::Finalize {
                    proposal: &f.proposal,
                },
                &f.certificate,
            )
        });
        assert_eq!(
            verify_certificates(&mut test_rng(), &s0, &batch, &Sequential),
            [true, false]
        );
    }

    #[test]
    #[should_panic(expected = "schedule must not change the era")]
    fn schedule_panics_on_conflicting_era() {
        let schedule = Schedule::new();
        schedule.set(Epoch::new(1), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Ed25519);
        schedule.set(Epoch::new(1), three_era::Era::Multisig);
    }

    #[test]
    fn static_properties_and_non_signing_contract() {
        assert_eq!(
            three_era::Scheme::is_batchable(),
            ed25519::Scheme::is_batchable()
                && bls12381_multisig::Scheme::<PublicKey, MinPk>::is_batchable()
                && bls12381_threshold_vrf::Scheme::<PublicKey, MinPk>::is_batchable()
        );
        assert!(!three_era::Scheme::is_attributable());
        assert_eq!(
            three_era::Scheme::max_certificate_size(10),
            ed25519::Scheme::max_certificate_size(10)
                .max(bls12381_multisig::Scheme::<PublicKey, MinPk>::max_certificate_size(10))
                .max(bls12381_threshold_vrf::Scheme::<PublicKey, MinPk>::max_certificate_size(10))
        );
        assert!(Signature::decode(Bytes::new()).is_err());

        // Single schemes implement StaticCodecConfig; multi-era schemes intentionally do not.
        let _ = <ed25519::Scheme as StaticCodecConfig>::certificate_codec_config_unbounded();
    }
}
