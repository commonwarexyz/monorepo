//! Shared interfaces for hashing, signatures, certificates, encryption and key exchange.
//!
//! # Randomness
//!
//! Cryptographic operations that accept an RNG require a cryptographically secure and
//! unpredictable source unless documented otherwise. A weak or predictable RNG may compromise
//! security.
//!
//! # Status
//!
//! Stability varies by primitive. See [README](https://github.com/commonwarexyz/monorepo#stability) for details.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

// Modules that export macros must be declared outside stability_scope!.
#[cfg(not(any(
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // BETA
pub mod certificate;
#[cfg(not(any(
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // BETA
mod digest;

commonware_macros::stability_scope!(ALPHA {
    #[cfg(feature = "fuzz")]
    pub mod fuzz;
    pub mod hash;
    pub mod strided;
    #[cfg(not(feature = "std"))]
    use alloc::vec;
});
commonware_macros::stability_scope!(BETA {
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    #[cfg(not(feature = "std"))]
    use alloc::{sync::Arc, vec::Vec};
    use commonware_codec::{BufsMut, CodecFixed, Encode, EncodeSize, ReadExt, Write};
    use commonware_math::algebra::Random;
    use commonware_parallel::Strategy;
    use commonware_utils::Array;
    use core::{fmt, future::Future, num::NonZeroUsize};
    use rand_chacha::ChaCha20Rng;
    use rand_core::{CryptoRng, SeedableRng as _};
    #[cfg(feature = "std")]
    use std::{sync::Arc, vec::Vec};

    /// Dependencies used by the digest macro in algorithm crates.
    #[doc(hidden)]
    pub mod __private {
        pub use bytes::BufMut;
        pub use commonware_math::algebra::Random;
        pub use commonware_utils::{Array, Span, sequence::FixedBytes};
        pub use rand_core::CryptoRng;
    }

    pub mod secret;
    pub use crate::secret::Secret;

    /// Produces [Signature]s over messages that can be verified with a corresponding [PublicKey].
    pub trait Signer: Random + Send + Sync + Clone + 'static {
        /// The type of [Signature] produced by this [Signer].
        type Signature: Signature;

        /// The corresponding [PublicKey] type.
        type PublicKey: PublicKey<Signature = Self::Signature>;

        /// Returns the [PublicKey] corresponding to this [Signer].
        fn public_key(&self) -> Self::PublicKey;

        /// Sign a message with the given namespace.
        ///
        /// The message should not be hashed prior to calling this function. If a particular scheme
        /// requires a payload to be hashed before it is signed, it will be done internally.
        ///
        /// A namespace must be used to prevent cross-domain attacks (where a signature can be reused
        /// in a different context). It must be prepended to the message so that a signature meant for
        /// one context cannot be used unexpectedly in another (i.e. signing a message on the network
        /// layer can't accidentally spend funds on the execution layer). See
        /// [commonware_utils::union_unique] for details.
        ///
        /// Signing must be deterministic. Repeated calls with the same key, namespace, and
        /// message must return the same [Signature] bytes.
        fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature;

        /// Create a [Signer] from a seed.
        ///
        /// # Warning
        ///
        /// This function is insecure and should only be used for examples
        /// and testing.
        fn from_seed(seed: u64) -> Self {
            Self::random(ChaCha20Rng::seed_from_u64(seed))
        }
    }

    /// A [Signer] that can be serialized/deserialized.
    pub trait PrivateKey: Signer + ReadExt + Encode {}

    /// Verifies [Signature]s over messages.
    pub trait Verifier {
        /// The type of [Signature] that this verifier can verify.
        type Signature: Signature;

        /// Verify that a [Signature] is a valid over a given message.
        ///
        /// The message should not be hashed prior to calling this function. If a particular
        /// scheme requires a payload to be hashed before it is signed, it will be done internally.
        ///
        /// Because namespace is prepended to message before signing, the namespace provided here must
        /// match the namespace provided during signing.
        fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool;
    }

    /// A [PublicKey], able to verify [Signature]s.
    pub trait PublicKey: Verifier + ReadExt + Array {}

    /// A [Signature] over a message.
    pub trait Signature: ReadExt + Array {}

    /// An extension of [Signature] that supports public key recovery.
    pub trait Recoverable: Signature {
        /// The type of [PublicKey] that can be recovered from this [Signature].
        type PublicKey: PublicKey<Signature = Self>;

        /// Recover the [PublicKey] of the signer that created this [Signature] over the given message.
        ///
        /// The message should not be hashed prior to calling this function. If a particular
        /// scheme requires a payload to be hashed before it is signed, it will be done internally.
        ///
        /// Like when verifying a signature, the namespace must match what was used during signing exactly.
        fn recover_signer(&self, namespace: &[u8], msg: &[u8]) -> Option<Self::PublicKey>;
    }

    /// A borrowed view of one signature and the message it authenticates.
    #[derive(Clone)]
    pub struct BatchEntry<'a, P: PublicKey> {
        /// The namespace used during signing.
        pub namespace: &'a [u8],
        /// The message used during signing.
        pub message: &'a [u8],
        /// The signer's public key.
        pub public_key: &'a P,
        /// The signature to verify.
        pub signature: &'a P::Signature,
    }

    impl<P: PublicKey> Copy for BatchEntry<'_, P> {}

    /// A [PublicKey] that supports batch verification of [Signature]s.
    pub trait BatchVerifier: PublicKey {
        /// Verify all signatures projected from a slice of items.
        ///
        /// The projection receives each item's original slice index. It must
        /// return the same entry for a given index and item.
        ///
        /// Messages should not be hashed before calling this function. Any hashing
        /// required by the signature scheme is performed internally.
        ///
        /// Each namespace must match the one used during signing exactly. Use distinct
        /// namespaces for distinct signing contexts to prevent replay attacks. For
        /// example, a signature on a message in the network layer must not authorize
        /// spending funds in the execution layer.
        ///
        /// Returns `false` if the slice is empty or any signature is invalid.
        ///
        /// # Examples
        ///
        /// ```
        /// use commonware_cryptography_traits::{BatchEntry, BatchVerifier, Signer};
        /// use commonware_parallel::Sequential;
        /// use commonware_utils::test_rng;
        ///
        /// fn check<K: Signer>(key: K)
        /// where
        ///     K::PublicKey: BatchVerifier,
        /// {
        ///     let public_key = key.public_key();
        ///     let namespace = b"example";
        ///     let records = [(b"message".as_slice(), key.sign(namespace, b"message"))];
        ///     assert!(K::PublicKey::verify_batch(
        ///         &mut test_rng(),
        ///         &records,
        ///         |_, (message, signature)| BatchEntry {
        ///             namespace,
        ///             message,
        ///             public_key: &public_key,
        ///             signature,
        ///         },
        ///         &Sequential,
        ///     ));
        /// }
        /// ```
        ///
        /// # Why Randomness?
        ///
        /// When performing batch verification, it is often important to add some randomness
        /// to prevent an attacker from constructing a malicious batch of signatures that pass
        /// batch verification but are invalid individually. Abstractly, think of this as
        /// there existing two valid signatures (`c_1` and `c_2`) and an attacker proposing
        /// (`c_1 + d` and `c_2 - d`).
        ///
        /// You can read more about this [here](https://ethresear.ch/t/security-of-bls-batch-verification/10748#the-importance-of-randomness-4).
        fn verify_batch<'a, R, T, F>(
            rng: &mut R,
            items: &'a [T],
            project: F,
            strategy: &impl Strategy,
        ) -> bool
        where
            R: CryptoRng,
            T: Sync,
            F: Fn(usize, &'a T) -> BatchEntry<'a, Self> + Sync;
    }

    /// Specializes the [commonware_utils::Array] trait with the Copy trait for cryptographic digests
    /// (which should be cheap to clone).
    ///
    /// # Warning
    ///
    /// This trait requires [`Random::random`], but generating a digest at random is
    /// typically reserved for testing, and not production use.
    pub trait Digest: Array + Copy + Random {
        /// An empty (all-zero) digest.
        const EMPTY: Self;
    }

    /// An object that can be uniquely represented as a [Digest].
    pub trait Digestible: Clone + Send + Sync + 'static {
        /// The type of digest produced by this object.
        type Digest: Digest;

        /// Returns a unique representation of the object as a [Digest].
        ///
        /// If many objects with [Digest]s are related (map to some higher-level
        /// group [Digest]), you should also implement [Committable].
        fn digest(&self) -> Self::Digest;

        /// Returns the object's digest, splitting any work in computing it across `strategy`.
        fn digest_across(&self, _strategy: &impl Strategy) -> Self::Digest {
            self.digest()
        }
    }

    impl<T: Digestible> Digestible for Arc<T> {
        type Digest = T::Digest;

        fn digest(&self) -> Self::Digest {
            self.as_ref().digest()
        }

        fn digest_across(&self, strategy: &impl Strategy) -> Self::Digest {
            self.as_ref().digest_across(strategy)
        }
    }

    /// A shared value paired with its [Digest].
    ///
    /// [`Digested::compute`] hashes the value as a job on a [Strategy], and
    /// [`Digested::precomputed`] pairs it with a digest a local source already computed from this
    /// exact value. Holders read the digest for free and never choose a strategy. The value must
    /// not change anything its digest covers while a carrier refers to it.
    ///
    /// Cloning shares the value. Two values are equal when their digests are equal, which the
    /// [Digestible] contract makes equivalent to the values being equal. The value encodes as the
    /// inner value does, and there is no decoding. A decoded value is paired with its digest by
    /// one of the constructors.
    pub struct Digested<T: Digestible> {
        inner: Arc<T>,
        digest: T::Digest,
    }

    impl<T: Digestible> Digested<T> {
        /// Computes the digest of `inner` as a job on `strategy`.
        #[track_caller]
        pub fn compute(
            inner: impl Into<Arc<T>>,
            strategy: &impl Strategy,
        ) -> impl Future<Output = Self> + Send + 'static
        where
            T: EncodeSize,
        {
            let inner: Arc<T> = inner.into();
            strategy.spawn(inner.encode_size(), move |strategy| {
                let digest = inner.digest_across(&strategy);
                Self { inner, digest }
            })
        }

        /// Pairs `inner` with a digest already computed from this exact value.
        ///
        /// `digest` must come from a local source bound to `inner`, such as the key the value was
        /// stored under, a commitment checked against its bytes, or an earlier [`Self::compute`].
        /// It says nothing about whether the value is valid or certified.
        pub fn precomputed(inner: impl Into<Arc<T>>, digest: T::Digest) -> Self {
            Self {
                inner: inner.into(),
                digest,
            }
        }

        /// Returns a reference to the value.
        pub fn inner(&self) -> &T {
            &self.inner
        }

        /// Returns a shared reference to the value.
        pub fn inner_shared(&self) -> Arc<T> {
            Arc::clone(&self.inner)
        }
    }

    impl<T: Digestible> Clone for Digested<T> {
        fn clone(&self) -> Self {
            Self {
                inner: Arc::clone(&self.inner),
                digest: self.digest,
            }
        }
    }

    impl<T: Digestible + fmt::Debug> fmt::Debug for Digested<T> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("Digested")
                .field("digest", &self.digest)
                .field("inner", &self.inner)
                .finish()
        }
    }

    impl<T: Digestible> PartialEq for Digested<T> {
        fn eq(&self, other: &Self) -> bool {
            self.digest == other.digest
        }
    }

    impl<T: Digestible> Eq for Digested<T> {}

    impl<T: Digestible> Digestible for Digested<T> {
        type Digest = T::Digest;

        fn digest(&self) -> Self::Digest {
            self.digest
        }
    }

    impl<T: Digestible + Write> Write for Digested<T> {
        fn write(&self, buf: &mut impl bytes::BufMut) {
            self.inner.write(buf);
        }

        fn write_bufs(&self, buf: &mut impl BufsMut) {
            self.inner.write_bufs(buf);
        }
    }

    impl<T: Digestible + EncodeSize> EncodeSize for Digested<T> {
        fn encode_size(&self) -> usize {
            self.inner.encode_size()
        }

        fn encode_inline_size(&self) -> usize {
            self.inner.encode_inline_size()
        }
    }

    impl<T: Digestible> From<Digested<T>> for Arc<T> {
        fn from(digested: Digested<T>) -> Self {
            digested.inner
        }
    }

    #[cfg(feature = "arbitrary")]
    impl<'a, T> arbitrary::Arbitrary<'a> for Digested<T>
    where
        T: Digestible + arbitrary::Arbitrary<'a>,
    {
        fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
            let inner = T::arbitrary(u)?;
            let digest = inner.digest();
            Ok(Self::precomputed(inner, digest))
        }
    }

    /// An object that can produce a commitment of itself.
    pub trait Committable: Clone + Send + Sync + 'static {
        /// The type of commitment produced by this object.
        type Commitment: Digest;

        /// Returns the unique commitment of the object as a [Digest].
        ///
        /// For simple objects (like a block), this is often just the digest of the object
        /// itself. For more complex objects, however, this may represent some root or base
        /// of a proof structure (where many unique objects map to the same commitment).
        ///
        /// # Warning
        ///
        /// It must not be possible for two objects with the same [Digest] to map
        /// to different commitments. Primitives assume there is a one-to-one
        /// relation between digest and commitment and a one-to-many relation
        /// between commitment and digest.
        fn commitment(&self) -> Self::Commitment;
    }

    pub type DigestOf<H> = <H as Hasher>::Digest;

    /// Interface that commonware crates rely on for hashing.
    ///
    /// Hash functions in commonware primitives are not typically hardcoded
    /// to a specific algorithm (e.g. SHA-256) because different hash functions
    /// may work better with different cryptographic schemes, may be more efficient
    /// to use in STARK/SNARK proofs, or provide different levels of security (with some
    /// performance/size penalty).
    ///
    /// Hashers are cheap to construct: callers that need a fresh hasher should
    /// create one with [`Default`] rather than duplicating an existing instance.
    pub trait Hasher: Default + Send + Sync + 'static {
        /// Digest generated by the hasher.
        type Digest: Digest;

        /// Hash the concatenation of `parts` in a single shot.
        ///
        /// This is the preferred entrypoint for hashing data that is fully
        /// available up-front. Implementations are free to specialize this for
        /// small, fixed-shape inputs (e.g. hashing a pair of digests) to avoid
        /// the overhead of the streaming machinery.
        fn hash(parts: &[&[u8]]) -> Self::Digest;

        /// Hash the concatenation of `parts` in a single shot, splitting the
        /// work across `strategy` when the hash function allows it.
        ///
        /// Returns the same digest as [`Hasher::hash`], which the default
        /// implementation calls.
        fn hash_across(parts: &[&[u8]], _strategy: &impl Strategy) -> Self::Digest {
            Self::hash(parts)
        }

        /// Hash two messages, each given as a concatenation of parts, in a
        /// single shot, splitting the work across `strategy` when the hash
        /// function allows it.
        ///
        /// Must be equivalent to hashing each message with [`Hasher::hash`].
        fn hash_pair(
            left: &[&[u8]],
            right: &[&[u8]],
            strategy: &impl Strategy,
        ) -> (Self::Digest, Self::Digest);

        /// Hash multiple independent byte slices, splitting them across
        /// `strategy`.
        ///
        /// Returns one digest per input in the same order. Inputs may be empty,
        /// differ in length, or overlap. Output position `i` is equivalent to
        /// `Self::hash(&[messages[i].as_ref()])`.
        fn hash_many<M: AsRef<[u8]> + Sync>(
            messages: &[M],
            strategy: &impl Strategy,
        ) -> Vec<Self::Digest> {
            hash_batches(messages, 1, strategy, |batch| {
                batch
                    .iter()
                    .map(|message| Self::hash_across(&[message.as_ref()], strategy))
                    .collect()
            })
        }

        /// The grouping of `len`-byte messages that [`Hasher::hash_strided`] is efficient with, or
        /// `None` when it gains nothing from hashing them together.
        ///
        /// A returned layout's stride is at least `len`, `min_width` is at most `width`, and
        /// `width * stride` is at most `isize::MAX`, so callers may allocate a group's buffer from
        /// it without checking. Callers with a faster way to hash single messages or pairs should
        /// keep it when this is `None` or when fewer than `min_width` messages are available.
        fn strided_layout(_len: usize) -> Option<StridedLayout> {
            None
        }

        /// The grouping of `len`-byte messages that [`Hasher::hash_strided`] is efficient with
        /// when the caller would otherwise hash them in pairs with [`Hasher::hash_pair`], or `None`
        /// when pairs are at least as fast.
        ///
        /// Follows the rules of [`Hasher::strided_layout`], with `min_width` the smallest group
        /// that hashes faster together than in pairs.
        fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
            Self::strided_layout(len)
        }

        /// Hash equal-length messages that the caller wrote in place, one per slot of `buffer`.
        ///
        /// ```text
        ///   slot 0                slot 1                    slot n - 1
        ///  +-----------+---------+-----------+---------+   +-----------+---------+
        ///  | message 0 | scratch | message 1 | scratch |...| message   | scratch |
        ///  +-----------+---------+-----------+---------+   +-----------+---------+
        ///  |<-- len -->|
        ///  |<----- stride ------>|
        /// ```
        ///
        /// `buffer` holds `out.len()` slots of `stride` bytes. The digest of message `i` is
        /// written to `out[i]` and equals `Self::hash(&[message])`. Messages are left unchanged.
        /// The hasher may overwrite the scratch bytes, and their contents afterwards are
        /// unspecified. Slots laid out as [`Hasher::strided_layout`] describes for `len` are the
        /// efficient case. The default implementation hashes every slot with [`Hasher::hash`].
        ///
        /// # Panics
        ///
        /// Panics if `len > stride` or `buffer.len() != out.len() * stride`.
        fn hash_strided(buffer: &mut [u8], stride: usize, len: usize, out: &mut [Self::Digest]) {
            check_strided(buffer.len(), stride, len, out.len());
            for (i, digest) in out.iter_mut().enumerate() {
                let start = i * stride;
                *digest = Self::hash(&[&buffer[start..start + len]]);
            }
        }

        /// Append `bytes` to the hasher's running state.
        fn update(&mut self, bytes: &[u8]) -> &mut Self;

        /// Consume the hasher, returning a freshly-reset hasher alongside the
        /// digest of everything written so far.
        fn finalize(self) -> (Self, Self::Digest);
    }

    /// A grouping of equal-length messages that [`Hasher::hash_strided`] is efficient with, as
    /// [`Hasher::strided_layout`] and [`Hasher::strided_pair_layout`] report it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StridedLayout {
        stride: usize,
        width: NonZeroUsize,
        min_width: NonZeroUsize,
    }

    impl StridedLayout {
        /// Create a layout for `width`-message groups of `stride`-byte slots, recommending strided
        /// hashing once at least `min_width` messages are available.
        ///
        /// # Panics
        ///
        /// Panics if `min_width > width` or `width * stride > isize::MAX`.
        #[inline]
        pub const fn new(stride: usize, width: NonZeroUsize, min_width: NonZeroUsize) -> Self {
            assert!(min_width.get() <= width.get(), "min_width exceeds width");
            assert!(
                match width.get().checked_mul(stride) {
                    Some(size) => size <= isize::MAX as usize,
                    None => false,
                },
                "width * stride exceeds isize::MAX"
            );
            Self {
                stride,
                width,
                min_width,
            }
        }

        /// Bytes per slot, including scratch space after the message.
        pub const fn stride(self) -> usize {
            self.stride
        }

        /// The number of messages in a full group.
        pub const fn width(self) -> NonZeroUsize {
            self.width
        }

        /// The smallest group worth hashing together. At most [Self::width].
        pub const fn min_width(self) -> NonZeroUsize {
            self.min_width
        }
    }

    /// Panic unless `count` slots of `stride` bytes, each starting with a `len`-byte message,
    /// exactly fill a buffer of `buffer_len` bytes.
    pub fn check_strided(buffer_len: usize, stride: usize, len: usize, count: usize) {
        assert!(len <= stride, "message length {len} exceeds stride {stride}");
        assert!(
            count.checked_mul(stride) == Some(buffer_len),
            "buffer of {buffer_len} bytes does not hold {count} slots of {stride} bytes"
        );
    }

    /// Hash `messages` in strategy-supplied batches of whole units of `lanes` (at least one)
    /// messages, so a kernel that hashes `lanes` messages at once finds every unit but the last
    /// one full.
    ///
    /// `hash` must return one digest per message of its batch, in order. The work estimate is
    /// the total length of the messages in bytes.
    pub fn hash_batches<D, M>(
        messages: &[M],
        lanes: usize,
        strategy: &impl Strategy,
        hash: impl Fn(&[M]) -> Vec<D> + Sync,
    ) -> Vec<D>
    where
        D: Clone + Send,
        M: AsRef<[u8]> + Sync,
    {
        if messages.is_empty() {
            return Vec::new();
        }
        let units = messages.len().div_ceil(lanes);
        let bytes = messages.iter().fold(0usize, |bytes, message| {
            bytes.saturating_add(message.as_ref().len())
        });
        strategy.run_batches(units, NonZeroUsize::MIN, bytes.div_ceil(units), |batches| {
            // A serial run hashes the whole input as one batch, whose digests need no copy.
            if batches.is_whole() {
                return hash(messages);
            }
            batches
                .map_collect_vec(
                    |ranges| {
                        ranges.into_iter().map(|range| {
                            let end = range.end.saturating_mul(lanes).min(messages.len());
                            &messages[range.start * lanes..end]
                        })
                    },
                    &hash,
                )
                .concat()
        })
    }

    /// Run a kernel that writes an array of digest bytes for each message in order.
    #[commonware_macros::stability(ALPHA)]
    pub fn hash_many_bytes<D, M, const BYTES: usize>(
        messages: &[M],
        lanes: usize,
        strategy: &impl Strategy,
        hash: impl Fn(&[M], &mut [[u8; BYTES]]) + Sync,
    ) -> Vec<D>
    where
        D: Clone + Send + From<[u8; BYTES]>,
        M: AsRef<[u8]> + Sync,
    {
        hash_batches(messages, lanes, strategy, |batch| {
            let mut out = vec![[0; BYTES]; batch.len()];
            hash(batch, &mut out);
            out.into_iter().map(Into::into).collect()
        })
    }

    /// A key encapsulation mechanism (KEM) for an authenticated key exchange.
    ///
    /// ```text
    /// Initiator                                     Responder
    ///   | (dk, ek) = generate()                        |
    ///   |-- ek --------------------------------------->|
    ///   |               (ct, secret) = encapsulate(ek) |
    ///   |<--------------------------------------- ct --|
    ///   | secret = decapsulate(dk, ct)                 |
    /// ```
    ///
    /// The enclosing protocol must authenticate `ek` and `ct` and must confirm the shared secret
    /// before using it. Methods return `None` for a rejected key or ciphertext. A mechanism with
    /// implicit rejection returns an unrelated secret for an invalid ciphertext, and only that
    /// confirmation detects it.
    ///
    /// The shared secret is raw key-exchange output, never a key by itself, and its bytes may not
    /// be uniformly random. Use it only as input to a key derivation that also binds the encodings
    /// of `ek` and `ct`.
    ///
    /// Implementations draw all randomness from the supplied RNG, so a deterministic RNG
    /// reproduces every output. Shared secrets zeroize on drop, and an implementation should
    /// zeroize its decapsulation keys on drop too.
    ///
    /// A mechanism holds no state. Its functions take no receiver, and a caller names the
    /// mechanism with a type parameter.
    pub trait Kem: Clone + fmt::Debug + Send + Sync + 'static {
        /// Secret key that decapsulates one exchange.
        type DecapsulationKey: Send + 'static;

        /// Public key sent by the initiator. Its encoding has a fixed size.
        type EncapsulationKey: Clone + fmt::Debug + Eq + Send + Sync + CodecFixed<Cfg = ()>;

        /// Encapsulated shared secret sent by the responder. Its encoding has a fixed size.
        type Ciphertext: Clone + fmt::Debug + Eq + Send + Sync + CodecFixed<Cfg = ()>;

        /// Shared secret bytes. The type must hold them inline without pointers so [Secret] can
        /// zeroize them.
        type SharedSecret: AsRef<[u8]> + Send + 'static;

        /// Generates a fresh decapsulation key and its public encapsulation key.
        fn generate(rng: impl CryptoRng) -> (Self::DecapsulationKey, Self::EncapsulationKey);

        /// Encapsulates a fresh shared secret for `ek`, or returns `None` if the key is rejected.
        fn encapsulate(
            rng: impl CryptoRng,
            ek: &Self::EncapsulationKey,
        ) -> Option<(Self::Ciphertext, Secret<Self::SharedSecret>)>;

        /// Consumes `dk` to decapsulate `ct`, or returns `None` if the ciphertext is rejected.
        fn decapsulate(
            dk: Self::DecapsulationKey,
            ct: &Self::Ciphertext,
        ) -> Option<Secret<Self::SharedSecret>>;
    }

    /// Authenticated encryption of an ordered sequence of messages.
    ///
    /// Every message is encrypted and authenticated with its associated data. The nth call to
    /// [Cipher::open] accepts only the nth message sealed under the same key, so replayed,
    /// reordered, or modified messages fail to open. A failed call consumes the cipher. At most
    /// one instance may seal under a given key.
    pub trait Cipher: Random + Sized + Send + Sync + 'static {
        /// Authentication tag produced for each message.
        type Tag: Array;

        /// Encrypts the next message in place, authenticated together with `aad`, and returns
        /// the cipher with the tag.
        ///
        /// Returns `None` if sealing fails, in which case the contents of `data` are unspecified.
        #[must_use = "the cipher is returned only if sealing succeeds"]
        fn seal(self, aad: &[u8], data: &mut [u8]) -> Option<(Self, Self::Tag)>;

        /// Decrypts the next message in place if `tag` authenticates it together with `aad`, and
        /// returns the cipher.
        ///
        /// Returns `None` if opening fails, in which case the contents of `data` are unspecified.
        #[must_use = "data is authentic only if opening succeeds"]
        fn open(self, aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> Option<Self>;
    }
});
