//! ML-KEM (FIPS 203) implementation of the [commonware_cryptography::Kem] trait, backed by aws-lc.
//!
//! [MlKem512], [MlKem768], and [MlKem1024] each implement [commonware_cryptography::Kem] for one
//! parameter set ([Variant]). Key generation and encapsulation draw their randomness from the
//! supplied RNG and pass it to aws-lc's derandomized FIPS 203 functions, so a deterministic RNG
//! reproduces every key, ciphertext, and shared secret. Sizes are in bytes:
//!
//! ```text
//!   KEM         NIST category   encapsulation key   decapsulation key   ciphertext
//!   ---------   -------------   -----------------   -----------------   ----------
//!   MlKem512                1                 800                1632          768
//!   MlKem768                3                1184                2400         1088
//!   MlKem1024               5                1568                3168         1568
//! ```
//!
//! Every parameter set draws a 64 byte key seed `d || z` and a 32 byte encapsulation seed `m` from
//! the RNG and zeroizes each after use. The decapsulation key is zeroized on drop, and the shared
//! secret is 32 bytes.
//!
//! Encapsulation rejects a key that fails the FIPS 203 modulus check. Decapsulation rejects
//! implicitly by yielding an unrelated shared secret for a well-formed but invalid ciphertext.
//!
//! # Example
//! ```rust
//! # #[cfg(all(
//! #     feature = "std",
//! #     any(target_arch = "x86_64", target_arch = "aarch64"),
//! #     not(any(
//! #         commonware_stability_BETA,
//! #         commonware_stability_GAMMA,
//! #         commonware_stability_DELTA,
//! #         commonware_stability_EPSILON,
//! #         commonware_stability_RESERVED
//! #     ))
//! # ))] // ALPHA
//! # {
//! use commonware_cryptography::Kem;
//! use commonware_cryptography_ml_kem::MlKem768;
//! use commonware_utils::test_rng;
//!
//! let mut rng = test_rng();
//!
//! // The initiator generates a key pair and sends the encapsulation key
//! let (dk, ek) = MlKem768::generate(&mut rng);
//!
//! // The responder encapsulates a fresh secret and sends the ciphertext
//! let (ct, sent) = MlKem768::encapsulate(&mut rng, &ek).unwrap();
//!
//! // The initiator decapsulates the same secret
//! let received = MlKem768::decapsulate(dk, &ct).unwrap();
//! sent.expose(|sent| received.expose(|received| assert_eq!(sent, received)));
//! # }
//! ```

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

commonware_macros::stability_scope!(ALPHA {
    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    mod inner {
        use aws_lc_sys::{
            EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params,
            EVP_PKEY_CTX_new, EVP_PKEY_CTX_new_id, EVP_PKEY_KEM, EVP_PKEY_decapsulate,
            EVP_PKEY_encapsulate_deterministic, EVP_PKEY_free, EVP_PKEY_get_raw_private_key,
            EVP_PKEY_get_raw_public_key, EVP_PKEY_kem_new_raw_public_key,
            EVP_PKEY_kem_new_raw_secret_key, EVP_PKEY_keygen_deterministic, EVP_PKEY_keygen_init,
            NID_MLKEM512, NID_MLKEM768, NID_MLKEM1024,
        };
        use commonware_codec::{DecodeExt as _, FixedSize};
        use commonware_cryptography::{Kem, Secret};
        use commonware_utils::{Array, sequence::FixedBytes};
        use core::{
            ffi::c_int,
            fmt::Debug,
            hash::Hash,
            marker::PhantomData,
            ptr::{self, NonNull},
        };
        use rand_core::CryptoRng;
        use zeroize::Zeroizing;

        const SHARED_SECRET_LENGTH: usize = 32;

        /// Length of the key generation seed `d || z`.
        const KEY_SEED_LENGTH: usize = 64;

        /// Length of the encapsulation seed `m`.
        const ENCAPSULATION_SEED_LENGTH: usize = 32;

        /// A FIPS 203 parameter set.
        ///
        /// The trait is sealed, so [MlKem512], [MlKem768], and [MlKem1024] are its only
        /// implementations. Each of them is the [Kem] of its parameter set.
        pub trait Variant:
            Kem<
                DecapsulationKey = DecapsulationKey<Self>,
                EncapsulationKey = <Self as Variant>::EncapsulationKey,
                Ciphertext = <Self as Variant>::Ciphertext,
                SharedSecret = [u8; SHARED_SECRET_LENGTH],
            > + Clone
            + Send
            + Sync
            + Hash
            + Eq
            + Debug
            + 'static
            + private::Sealed
        {
            /// Encapsulation key `ek`.
            type EncapsulationKey: Array;

            /// Ciphertext `c`.
            type Ciphertext: Array;
        }

        mod private {
            use super::c_int;

            /// Parameters of a [super::Variant] that only this crate uses.
            pub trait Sealed {
                /// aws-lc identifier of the parameter set.
                const NID: c_int;

                /// Length of the decapsulation key `dk`.
                const DECAPSULATION_KEY_LENGTH: usize;
            }
        }

        /// Encapsulation key of the parameter set `V`.
        pub type EncapsulationKey<V> = <V as Variant>::EncapsulationKey;

        /// Ciphertext of the parameter set `V`.
        pub type Ciphertext<V> = <V as Variant>::Ciphertext;

        /// Decapsulation key of the parameter set `V`, the FIPS 203 `dk` held on the heap.
        pub struct DecapsulationKey<V: Variant>(Zeroizing<Box<[u8]>>, PhantomData<V>);

        /// ML-KEM-512 as a key encapsulation mechanism, NIST security category 1.
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
        pub struct MlKem512;

        impl Variant for MlKem512 {
            type EncapsulationKey = FixedBytes<800>;
            type Ciphertext = FixedBytes<768>;
        }

        impl private::Sealed for MlKem512 {
            const NID: c_int = NID_MLKEM512;
            const DECAPSULATION_KEY_LENGTH: usize = 1632;
        }

        /// ML-KEM-768 as a key encapsulation mechanism, NIST security category 3.
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
        pub struct MlKem768;

        impl Variant for MlKem768 {
            type EncapsulationKey = FixedBytes<1184>;
            type Ciphertext = FixedBytes<1088>;
        }

        impl private::Sealed for MlKem768 {
            const NID: c_int = NID_MLKEM768;
            const DECAPSULATION_KEY_LENGTH: usize = 2400;
        }

        /// ML-KEM-1024 as a key encapsulation mechanism, NIST security category 5.
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
        pub struct MlKem1024;

        impl Variant for MlKem1024 {
            type EncapsulationKey = FixedBytes<1568>;
            type Ciphertext = FixedBytes<1568>;
        }

        impl private::Sealed for MlKem1024 {
            const NID: c_int = NID_MLKEM1024;
            const DECAPSULATION_KEY_LENGTH: usize = 3168;
        }

        fn decapsulate_inner<V: Variant>(
            dk: DecapsulationKey<V>,
            ct: &Ciphertext<V>,
        ) -> Option<Secret<[u8; SHARED_SECRET_LENGTH]>> {
            // Import the decapsulation key.
            // SAFETY: `dk` holds `dk.0.len()` readable bytes, and aws-lc copies them. The result
            // is an owned key or null.
            let raw =
                unsafe { EVP_PKEY_kem_new_raw_secret_key(V::NID, dk.0.as_ptr(), dk.0.len()) };
            let pkey = Pkey::new(raw)?;
            let ctx = pkey.context()?;

            // Decapsulate. A valid decapsulation key yields a secret for any well-sized
            // ciphertext.
            let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
            let mut shared_len = shared.len();
            // SAFETY: `ctx` is a live context for a decapsulation key, `shared` holds
            // `shared_len` writable bytes, and `ct` holds `ct.len()` readable bytes. aws-lc
            // keeps no pointer to either buffer.
            let ok = unsafe {
                EVP_PKEY_decapsulate(
                    ctx.as_ptr(),
                    shared.as_mut_ptr(),
                    &mut shared_len,
                    ct.as_ptr(),
                    ct.len(),
                )
            };
            if ok != 1 || shared_len != SHARED_SECRET_LENGTH {
                return None;
            }
            Some(Secret::new(*shared))
        }

        macro_rules! impl_kem {
            ($variant:ty) => {
                impl Kem for $variant {
                    type DecapsulationKey = DecapsulationKey<$variant>;
                    type EncapsulationKey = EncapsulationKey<$variant>;
                    type Ciphertext = Ciphertext<$variant>;
                    type SharedSecret = [u8; SHARED_SECRET_LENGTH];

                    fn generate(
                        mut rng: impl CryptoRng,
                    ) -> (DecapsulationKey<$variant>, EncapsulationKey<$variant>) {
                        let mut seed = Zeroizing::new([0u8; KEY_SEED_LENGTH]);
                        rng.fill_bytes(&mut *seed);
                        generate_from_seed::<$variant>(&seed)
                    }

                    fn encapsulate(
                        mut rng: impl CryptoRng,
                        ek: &EncapsulationKey<$variant>,
                    ) -> Option<(Ciphertext<$variant>, Secret<Self::SharedSecret>)> {
                        let mut seed = Zeroizing::new([0u8; ENCAPSULATION_SEED_LENGTH]);
                        rng.fill_bytes(&mut *seed);
                        encapsulate_from_seed::<$variant>(ek, &seed)
                    }

                    fn decapsulate(
                        dk: DecapsulationKey<$variant>,
                        ct: &Ciphertext<$variant>,
                    ) -> Option<Secret<Self::SharedSecret>> {
                        decapsulate_inner::<$variant>(dk, ct)
                    }
                }
            };
        }

        impl_kem!(MlKem512);
        impl_kem!(MlKem768);
        impl_kem!(MlKem1024);

        /// Derives the key pair of the parameter set `V` from the FIPS 203 seed `d || z`.
        fn generate_from_seed<V: Variant>(
            seed: &[u8; KEY_SEED_LENGTH],
        ) -> (DecapsulationKey<V>, EncapsulationKey<V>) {
            // Configure a context for key generation of the parameter set.
            // SAFETY: A null engine selects the built-in implementation. The result is an owned
            // context or null.
            let raw = unsafe { EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, ptr::null_mut()) };
            let ctx = PkeyCtx::new(raw).expect("aws-lc must allocate a KEM context");

            // SAFETY: `ctx` is a live KEM context.
            let configured = unsafe {
                EVP_PKEY_CTX_kem_set_params(ctx.as_ptr(), V::NID) == 1
                    && EVP_PKEY_keygen_init(ctx.as_ptr()) == 1
            };
            assert!(configured, "aws-lc must configure ML-KEM key generation");

            // Expand the seed into a key pair.
            let mut raw = ptr::null_mut();
            let mut seed_len = seed.len();
            // SAFETY: `ctx` is a live key generation context, `raw` is a null pointer that
            // receives an owned key, and `seed` holds `seed_len` readable bytes. aws-lc frees
            // the key and resets `raw` to null on failure.
            let ok = unsafe {
                EVP_PKEY_keygen_deterministic(
                    ctx.as_ptr(),
                    &mut raw,
                    seed.as_ptr(),
                    &mut seed_len,
                )
            };
            let pkey = Pkey::new(raw);
            assert_eq!(ok, 1, "aws-lc must derive an ML-KEM key pair");
            let pkey = pkey.expect("aws-lc must return the derived key pair");

            // Export both keys.
            let mut dk =
                Zeroizing::new(vec![0u8; V::DECAPSULATION_KEY_LENGTH].into_boxed_slice());
            let mut dk_len = dk.len();
            let mut ek = vec![0u8; EncapsulationKey::<V>::SIZE];
            let mut ek_len = ek.len();
            // SAFETY: `pkey` is a live key, and each buffer holds as many writable bytes as its
            // length says. aws-lc writes at most that many and keeps no pointer to either buffer.
            let exported = unsafe {
                EVP_PKEY_get_raw_private_key(pkey.as_ptr(), dk.as_mut_ptr(), &mut dk_len) == 1
                    && EVP_PKEY_get_raw_public_key(pkey.as_ptr(), ek.as_mut_ptr(), &mut ek_len)
                        == 1
            };
            assert!(
                exported && dk_len == V::DECAPSULATION_KEY_LENGTH && ek_len == ek.len(),
                "aws-lc must export an ML-KEM key pair of the parameter set's sizes"
            );
            let ek = EncapsulationKey::<V>::decode(ek)
                .expect("an encapsulation key of the parameter set's size must decode");
            (DecapsulationKey(dk, PhantomData), ek)
        }

        /// Encapsulates a shared secret to `ek` with the FIPS 203 seed `m`, or returns `None` if
        /// aws-lc rejects the key.
        fn encapsulate_from_seed<V: Variant>(
            ek: &EncapsulationKey<V>,
            seed: &[u8; ENCAPSULATION_SEED_LENGTH],
        ) -> Option<(Ciphertext<V>, Secret<[u8; SHARED_SECRET_LENGTH]>)> {
            // Import the encapsulation key.
            // SAFETY: `ek` holds `ek.len()` readable bytes, and aws-lc copies them. The result is
            // an owned key or null.
            let raw = unsafe { EVP_PKEY_kem_new_raw_public_key(V::NID, ek.as_ptr(), ek.len()) };
            let pkey = Pkey::new(raw)?;
            let ctx = pkey.context()?;

            // Encapsulate. aws-lc first applies the FIPS 203 modulus check to the key.
            let mut ct = vec![0u8; Ciphertext::<V>::SIZE];
            let mut ct_len = ct.len();
            let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LENGTH]);
            let mut shared_len = shared.len();
            let mut seed_len = seed.len();
            // SAFETY: `ctx` is a live context for an encapsulation key, `ct` and `shared` hold as
            // many writable bytes as their lengths say, and `seed` holds `seed_len` readable
            // bytes. aws-lc keeps no pointer to any buffer.
            let ok = unsafe {
                EVP_PKEY_encapsulate_deterministic(
                    ctx.as_ptr(),
                    ct.as_mut_ptr(),
                    &mut ct_len,
                    shared.as_mut_ptr(),
                    &mut shared_len,
                    seed.as_ptr(),
                    &mut seed_len,
                )
            };
            if ok != 1 || ct_len != ct.len() || shared_len != SHARED_SECRET_LENGTH {
                return None;
            }
            let ct = Ciphertext::<V>::decode(ct)
                .expect("a ciphertext of the parameter set's size must decode");
            Some((ct, Secret::new(*shared)))
        }

        /// Owned reference to an aws-lc key, released on drop.
        ///
        /// aws-lc reference counts keys, and freeing the last reference cleanses the key material.
        struct Pkey(NonNull<EVP_PKEY>);

        impl Pkey {
            /// Takes ownership of a key aws-lc returned, or returns `None` if it returned null.
            fn new(raw: *mut EVP_PKEY) -> Option<Self> {
                NonNull::new(raw).map(Self)
            }

            const fn as_ptr(&self) -> *mut EVP_PKEY {
                self.0.as_ptr()
            }

            /// Returns a context for operations with this key, or `None` if aws-lc fails to
            /// allocate one.
            fn context(&self) -> Option<PkeyCtx> {
                // SAFETY: `self` is a live key. The context takes its own reference to it, and the
                // result is an owned context or null.
                let raw = unsafe { EVP_PKEY_CTX_new(self.as_ptr(), ptr::null_mut()) };
                PkeyCtx::new(raw)
            }
        }

        impl Drop for Pkey {
            fn drop(&mut self) {
                // SAFETY: `self` owns one reference to a live key and nothing uses it after drop.
                unsafe { EVP_PKEY_free(self.as_ptr()) };
            }
        }

        /// Owned aws-lc key context, freed on drop along with its reference to its key.
        struct PkeyCtx(NonNull<EVP_PKEY_CTX>);

        impl PkeyCtx {
            /// Takes ownership of a context aws-lc returned, or returns `None` if it returned null.
            fn new(raw: *mut EVP_PKEY_CTX) -> Option<Self> {
                NonNull::new(raw).map(Self)
            }

            const fn as_ptr(&self) -> *mut EVP_PKEY_CTX {
                self.0.as_ptr()
            }
        }

        impl Drop for PkeyCtx {
            fn drop(&mut self) {
                // SAFETY: `self` owns a live context and nothing uses it after drop.
                unsafe { EVP_PKEY_CTX_free(self.as_ptr()) };
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;
            use commonware_codec::DecodeExt;
            use commonware_formatting::from_hex;
            use commonware_utils::{TestRng, test_rng};
            use rand_core::Rng as _;
            use rstest::rstest;

            /// NIST ACVP vectors of a parameter set.
            trait Vectors: Variant + Kem<DecapsulationKey = DecapsulationKey<Self>, EncapsulationKey = EncapsulationKey<Self>, Ciphertext = Ciphertext<Self>, SharedSecret = [u8; SHARED_SECRET_LENGTH]> {
                /// Key generation cases as `d:z:ek:dk`.
                const KEY_GEN: &'static str;

                /// Encapsulation cases as `ek:dk:m:c:k`.
                const ENCAPSULATE: &'static str;

                /// Decapsulation cases as `dk:c:k`, one valid and one with a modified ciphertext.
                const DECAPSULATE: &'static str;
            }

            impl Vectors for MlKem512 {
                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
                // ML-KEM-512 group (tgId 1), tcId 1 and 2.
                const KEY_GEN: &'static str = include_str!("test_vectors/512/key_gen.txt");

                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
                // ML-KEM-512 encapsulation group (tgId 1), tcId 1 and 2.
                const ENCAPSULATE: &'static str = include_str!("test_vectors/512/encapsulate.txt");

                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
                // ML-KEM-512 decapsulation group (tgId 4), tcId 76 (modified ciphertext) and 77 (valid).
                const DECAPSULATE: &'static str = include_str!("test_vectors/512/decapsulate.txt");
            }

            impl Vectors for MlKem768 {
                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
                // ML-KEM-768 group (tgId 2), tcId 26 and 27.
                const KEY_GEN: &'static str = include_str!("test_vectors/768/key_gen.txt");

                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
                // ML-KEM-768 encapsulation group (tgId 2), tcId 26 and 27.
                const ENCAPSULATE: &'static str = include_str!("test_vectors/768/encapsulate.txt");

                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
                // ML-KEM-768 decapsulation group (tgId 5), tcId 86 (valid) and 87 (modified ciphertext).
                const DECAPSULATE: &'static str = include_str!("test_vectors/768/decapsulate.txt");
            }

            impl Vectors for MlKem1024 {
                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
                // ML-KEM-1024 group (tgId 3), tcId 51 and 52.
                const KEY_GEN: &'static str = include_str!("test_vectors/1024/key_gen.txt");

                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
                // ML-KEM-1024 encapsulation group (tgId 3), tcId 51 and 52.
                const ENCAPSULATE: &'static str = include_str!("test_vectors/1024/encapsulate.txt");

                // Source: https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json
                // ML-KEM-1024 decapsulation group (tgId 6), tcId 96 (valid) and 97 (modified ciphertext).
                const DECAPSULATE: &'static str = include_str!("test_vectors/1024/decapsulate.txt");
            }

            /// Decodes the colon-separated hex fields of a vector line.
            fn fields<const N: usize>(line: &str) -> [Vec<u8>; N] {
                let fields: Vec<_> = line
                    .split(':')
                    .map(|field| from_hex(field).unwrap())
                    .collect();
                fields.try_into().unwrap()
            }

            /// Returns the decapsulation key of `bytes`.
            fn decapsulation_key<V: Variant>(bytes: Vec<u8>) -> DecapsulationKey<V> {
                DecapsulationKey(Zeroizing::new(bytes.into_boxed_slice()), PhantomData)
            }

            /// Runs one exchange of the parameter set `V` from the RNG stream `seed` and returns
            /// every output.
            fn exchange<V: Variant + Kem<DecapsulationKey = DecapsulationKey<V>, EncapsulationKey = EncapsulationKey<V>, Ciphertext = Ciphertext<V>, SharedSecret = [u8; SHARED_SECRET_LENGTH]>>(
                seed: u64,
            ) -> (
                Vec<u8>,
                EncapsulationKey<V>,
                Ciphertext<V>,
                [u8; SHARED_SECRET_LENGTH],
            ) {
                let mut rng = TestRng::new(seed);
                let (dk, ek) = V::generate(&mut rng);
                let (ct, shared) = V::encapsulate(&mut rng, &ek).unwrap();
                (dk.0.to_vec(), ek, ct, shared.expose(|shared| *shared))
            }

            /// Checks that decapsulation recovers the encapsulated secret.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn roundtrip<V: Variant + Kem<DecapsulationKey = DecapsulationKey<V>, EncapsulationKey = EncapsulationKey<V>, Ciphertext = Ciphertext<V>, SharedSecret = [u8; SHARED_SECRET_LENGTH]>>(#[case] _kem: V) {
                let mut rng = test_rng();
                let (dk, ek) = V::generate(&mut rng);
                let (ct, sent) = V::encapsulate(&mut rng, &ek).unwrap();
                let received = V::decapsulate(dk, &ct).unwrap();
                sent.expose(|sent| received.expose(|received| assert_eq!(sent, received)));
            }

            /// Checks that every output comes from the RNG alone. The same stream reproduces every
            /// byte, another stream changes every output, and the bytes drawn are `d || z`
            /// followed by `m`.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn deterministic<V: Variant + Kem<DecapsulationKey = DecapsulationKey<V>, EncapsulationKey = EncapsulationKey<V>, Ciphertext = Ciphertext<V>, SharedSecret = [u8; SHARED_SECRET_LENGTH]>>(#[case] _kem: V) {
                // The same stream reproduces the exchange.
                let first = exchange::<V>(1);
                assert_eq!(first, exchange::<V>(1));

                // Another stream changes every output.
                let other = exchange::<V>(2);
                assert_ne!(first.0, other.0);
                assert_ne!(first.1, other.1);
                assert_ne!(first.2, other.2);
                assert_ne!(first.3, other.3);

                // The stream supplies the FIPS 203 seeds in order.
                let mut rng = TestRng::new(1);
                let mut key_seed = [0u8; KEY_SEED_LENGTH];
                rng.fill_bytes(&mut key_seed);
                let mut encapsulation_seed = [0u8; ENCAPSULATION_SEED_LENGTH];
                rng.fill_bytes(&mut encapsulation_seed);
                let (dk, ek) = generate_from_seed::<V>(&key_seed);
                let (ct, shared) = encapsulate_from_seed::<V>(&ek, &encapsulation_seed).unwrap();
                assert_eq!(
                    (dk.0.to_vec(), ek, ct, shared.expose(|shared| *shared)),
                    first
                );
            }

            /// Checks that encapsulation rejects a key whose coefficients are not reduced modulo
            /// q, as the FIPS 203 modulus check requires. Every 12 bit coefficient of an all-ones
            /// key is 4095.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn rejects_unreduced_key<V: Variant + Kem<DecapsulationKey = DecapsulationKey<V>, EncapsulationKey = EncapsulationKey<V>, Ciphertext = Ciphertext<V>, SharedSecret = [u8; SHARED_SECRET_LENGTH]>>(#[case] _kem: V) {
                let bytes = vec![u8::MAX; EncapsulationKey::<V>::SIZE];
                let ek = EncapsulationKey::<V>::decode(bytes).unwrap();
                assert!(V::encapsulate(test_rng(), &ek).is_none());
            }

            /// Checks that decapsulation rejects a key whose stored hash of the encapsulation key
            /// is wrong, as the FIPS 203 hash check requires.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn rejects_corrupt_decapsulation_key<V: Variant + Kem<DecapsulationKey = DecapsulationKey<V>, EncapsulationKey = EncapsulationKey<V>, Ciphertext = Ciphertext<V>, SharedSecret = [u8; SHARED_SECRET_LENGTH]>>(#[case] _kem: V) {
                let mut rng = test_rng();
                let (dk, ek) = V::generate(&mut rng);
                let (ct, _) = V::encapsulate(&mut rng, &ek).unwrap();
                let mut bytes = dk.0.to_vec();
                bytes[V::DECAPSULATION_KEY_LENGTH - 64] ^= 1;
                assert!(V::decapsulate(decapsulation_key(bytes), &ct).is_none());
            }

            /// Checks key generation from `d || z` against NIST ACVP vectors.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn acvp_key_gen<V: Vectors>(#[case] _kem: V) {
                for line in V::KEY_GEN.lines() {
                    let [d, z, ek, dk] = fields(line);
                    let seed: [u8; KEY_SEED_LENGTH] = [d, z].concat().try_into().unwrap();
                    let (computed_dk, computed_ek) = generate_from_seed::<V>(&seed);
                    assert_eq!(computed_ek.as_ref(), ek.as_slice());
                    assert_eq!(&computed_dk.0[..], dk.as_slice());
                }
            }

            /// Checks encapsulation with `m` against NIST ACVP vectors, and that decapsulation
            /// recovers each secret.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn acvp_encapsulate<V: Vectors>(#[case] _kem: V) {
                for line in V::ENCAPSULATE.lines() {
                    let [ek, dk, m, c, k] = fields(line);

                    // Encapsulation yields the expected ciphertext and secret.
                    let ek = EncapsulationKey::<V>::decode(ek).unwrap();
                    let m = m.try_into().unwrap();
                    let (ct, shared) = encapsulate_from_seed::<V>(&ek, &m).unwrap();
                    assert_eq!(ct.as_ref(), c.as_slice());
                    shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));

                    // Decapsulation recovers the secret.
                    let shared = V::decapsulate(decapsulation_key(dk), &ct).unwrap();
                    shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));
                }
            }

            /// Checks decapsulation against NIST ACVP vectors, including the implicit rejection
            /// secret of a modified ciphertext.
            #[rstest]
            #[case::ml_kem_512(MlKem512)]
            #[case::ml_kem_768(MlKem768)]
            #[case::ml_kem_1024(MlKem1024)]
            fn acvp_decapsulate<V: Vectors>(#[case] _kem: V) {
                for line in V::DECAPSULATE.lines() {
                    let [dk, c, k] = fields(line);
                    let ct = Ciphertext::<V>::decode(c).unwrap();
                    let shared = V::decapsulate(decapsulation_key(dk), &ct).unwrap();
                    shared.expose(|shared| assert_eq!(shared.as_slice(), k.as_slice()));
                }
            }
        }
    }

    #[cfg(all(feature = "std", any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub use inner::{
        Ciphertext, DecapsulationKey, EncapsulationKey, MlKem512, MlKem768, MlKem1024, Variant,
    };

    #[cfg(all(
        test,
        feature = "arbitrary",
        feature = "std",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<EncapsulationKey<MlKem512>>,
            CodecConformance<Ciphertext<MlKem512>>,
            CodecConformance<EncapsulationKey<MlKem768>>,
            CodecConformance<Ciphertext<MlKem768>>,
            CodecConformance<EncapsulationKey<MlKem1024>>,
            CodecConformance<Ciphertext<MlKem1024>>,
        }
    }
});
