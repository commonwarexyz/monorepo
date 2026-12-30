//! Commit to a sequence of packets and derive labeled randomness from it.
//!
//! Choose a [Hasher] and a framing [Version] for the protocol. [Transcript::new] starts a
//! transcript and [Transcript::resume] starts one from a [Summary]. The summary stores only the
//! 32 digest bytes, so both operations need the protocol's choice of hasher and framing.
//!
//! The type [Transcript] defaults to BLAKE3. When Rust cannot infer the hasher, specify it on the
//! constructor, as in `Transcript::<Blake3>::new`. Other built-in hashers include [crate::Sha3_256]
//! and [crate::Keccak256].

use crate::{
    Blake3, Secret, Signer, Verifier,
    secret::{Scrub, Stack, scrubbed, updates},
};
use commonware_codec::{
    Buf, EncodeSize, FixedArray, FixedSize, Read, ReadExt, Write,
    varint::{MAX_U64_VARINT_SIZE, UInt},
};
use commonware_math::algebra::Random;
#[commonware_macros::stability(ALPHA)]
use commonware_utils::NZU64;
use commonware_utils::{Array, Span, Widen};
#[commonware_macros::stability(ALPHA)]
use core::num::NonZeroU64;
use core::{convert::Infallible, fmt::Display, mem::needs_drop, ops::Deref};
use ctutils::CtEq;
use rand_core::{CryptoRng, TryCryptoRng, TryRng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A streaming [crate::Hasher] that can link transcripts and derive randomness.
///
/// A new transcript absorbs a one-byte tag and the framed namespace. Resume, fork and noise
/// each bind a distinct tag and the parent summary.
///
/// Clones start with the same state. Updating or clearing one must leave the other unchanged.
///
/// Implementations must wipe temporary hashers after deriving noise.
///
/// Dropping a [Transcript] wipes the storage of its hasher. Before that, it calls
/// [Zeroize::zeroize] if the hasher has a destructor. A hasher that keeps state outside its storage
/// therefore needs one.
pub trait Hasher: crate::SecretHasher<Digest: FixedArray<32>> + Clone {
    /// Start a derived state bound to the operation tag and parent summary.
    ///
    /// The default feeds `tag` and then `parent` to `update`. If `update` can panic after
    /// absorbing a secret parent, the hasher must clear the partial state on unwind.
    ///
    /// This must not use more stack than [SecretHasher::stack](crate::SecretHasher::stack) returns
    /// for the 33 bytes of both.
    fn derive(_scrub: Scrub<'_>, tag: u8, parent: &[u8; 32]) -> Self {
        let mut hasher = Self::default();
        hasher.update(&[tag]).update(parent);
        hasher
    }

    /// Derive a deterministic byte stream from the tag, parent summary and label. The
    /// label slices hold the payload and its encoded length, in that order.
    ///
    /// The stream must be unpredictable for a secret, random parent summary. Integer
    /// draws consume the next four or eight bytes in little-endian order.
    ///
    /// Implementations must split the label with [updates]. The scrub must clear what
    /// [Self::label_stack] returns.
    ///
    /// The stream holds its state in place and wipes it on drop. Let it end inside the scrub or
    /// move it into a [Secret] there, because any other move leaves a copy.
    fn noise(
        scrub: Scrub<'_>,
        tag: u8,
        parent: &[u8; 32],
        label: [&[u8]; 2],
    ) -> impl CryptoRng + ZeroizeOnDrop + Send + Sync + use<Self>;

    /// Returns the stack that a fork or a noise stream with a label of `len` bytes may use.
    ///
    /// The size must also cover the summary of the parent, whose open packet may end at any point,
    /// and a read of any length from the stream. Measure it as
    /// [SecretHasher::stack](crate::SecretHasher::stack) describes.
    fn label_stack(len: usize) -> Stack;
}

/// The packet bytes are already hashed. Append the encoded byte count to close the packet.
fn flush(hasher: &mut impl crate::Hasher, pending: u64, version: Version) {
    let mut buf = [0; MAX_U64_VARINT_SIZE];
    hasher.update(version.encode_length(pending, &mut buf));
}

/// Domain-separates transcript construction operations.
#[repr(u8)]
#[derive(Clone, Copy)]
enum StartTag {
    New = 0,
    Resume = 1,
    Fork = 2,
    Noise = 3,
}

/// The packet framing used by a [`Transcript`].
///
/// The version is an immutable part of a protocol's definition.
/// [`Version::V0`] uses schema-dependent framing and requires the protocol's complete
/// packet-history language to be uniquely decodable. [`Version::V1`] provides injective framing
/// for arbitrary byte packets.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Version {
    /// Use schema-dependent suffix-length framing.
    ///
    /// V0 commits `data || varint(length(data))`. This suffix is ambiguous for unrestricted
    /// packet histories because packet data can imitate an earlier packet's length.
    ///
    /// # Safety
    ///
    /// A protocol may use V0 only when its complete set of accepted histories is uniquely
    /// decodable. One sufficient condition is:
    ///
    /// - the namespace is one fixed value;
    /// - every history has a fixed packet count and order; and
    /// - the payload language accepted at each position is prefix-free, such as one fixed-size
    ///   value or a canonical self-delimiting encoding.
    ///
    /// A history containing only one arbitrary packet is also unambiguous because
    /// `n + varint_size(n)` is strictly increasing. This is why a one-packet namespace may be
    /// summarized before a fixed-schema protocol continues from the resulting summary.
    ///
    /// The proof applies to the complete packet schema, not to each payload in isolation.
    /// Fixed-size encodings alone do not make optional, repeated, or reordered packets safe.
    /// Changing a packet's encoding, when it may appear, or how often it may repeat requires
    /// checking unique decodability for the full set of accepted histories again.
    ///
    /// This fixed schema is safe: every accepted history contains the same namespace, one 8-byte
    /// round, and one 32-byte public key.
    ///
    /// ```
    /// # use commonware_cryptography::{Blake3, transcript::{Summary, Transcript, Version}};
    /// fn summarize(round: u64, public_key: [u8; 32]) -> Summary {
    ///     let round = round.to_be_bytes();
    ///     let namespace = b"_COMMONWARE_CRYPTOGRAPHY_TRANSCRIPT_V0_FIXED";
    ///     Transcript::<Blake3>::new(namespace, Version::V0)
    ///         .commit(round.as_slice())
    ///         .commit(public_key.as_slice())
    ///         .summarize()
    /// }
    /// assert_ne!(summarize(7, [1; 32]), summarize(8, [1; 32]));
    /// ```
    ///
    /// By contrast, unrestricted packet boundaries are unsafe. These distinct V0 histories commit
    /// the same bytes.
    ///
    /// ```
    /// # use commonware_cryptography::{Blake3, transcript::{Transcript, Version}};
    /// let zeros = [0u8; 127];
    /// let split = Transcript::<Blake3>::new(b"", Version::V0)
    ///     .commit(zeros.as_slice())
    ///     .commit([0x80].as_slice())
    ///     .summarize();
    ///
    /// let mut merged = zeros.to_vec();
    /// merged.push(0x7f);
    /// let merged = Transcript::<Blake3>::new(b"", Version::V0)
    ///     .commit(merged.as_slice())
    ///     .summarize();
    ///
    /// assert_eq!(split, merged);
    /// ```
    V0,
    /// Use injective packet framing for arbitrary packet contents.
    ///
    /// V1 commits `data || reverse(varint(length(data)))`. Canonical varints are prefix-free, so
    /// their reversals are suffix-free. Starting at the end of a history, the final length and then
    /// its exact payload can be recovered repeatedly. Packet data cannot alter those boundaries.
    /// Empty packets remain distinct from no packet, and [`Transcript::append`] retains constant
    /// framing memory because only the pending length is stored.
    ///
    /// # Safety
    ///
    /// V1 is safe for arbitrary byte packets, variable packet lengths, optional or repeated
    /// packets, and schemas that evolve to include them. It binds byte packets and their
    /// boundaries; it cannot repair a non-injective application encoding where two semantic values
    /// already produce the same packet bytes.
    ///
    /// The V0 collision above is separated under V1:
    ///
    /// ```
    /// # use commonware_cryptography::{Blake3, transcript::{Transcript, Version}};
    /// let zeros = [0u8; 127];
    /// let split = Transcript::<Blake3>::new(b"", Version::V1)
    ///     .commit(zeros.as_slice())
    ///     .commit([0x80].as_slice())
    ///     .summarize();
    ///
    /// let mut merged = zeros.to_vec();
    /// merged.push(0x7f);
    /// let merged = Transcript::<Blake3>::new(b"", Version::V1)
    ///     .commit(merged.as_slice())
    ///     .summarize();
    ///
    /// assert_ne!(split, merged);
    /// ```
    V1,
}

impl Version {
    /// Encode the suffix shared by transcript packets and noise labels.
    fn encode_length(self, len: u64, buf: &mut [u8; MAX_U64_VARINT_SIZE]) -> &[u8] {
        let len = UInt(len);
        len.write(&mut &mut buf[..]);
        let length = &mut buf[..len.encode_size()];
        match self {
            Self::V0 => {}
            Self::V1 => length.reverse(),
        }
        length
    }
}

/// A sequence of framed packets hashed with `H`. The default hasher is [Blake3].
///
/// Distinct tags separate new transcripts, resumptions, forks and noise streams. Dropping
/// a transcript or noise reader clears its running state.
///
/// A transcript is always treated as secret. Every operation clears the stack that it used, with
/// two exceptions that a caller repeats for each piece of data:
///
/// - [Transcript::commit] and [Transcript::append]
/// - reads from the stream that [Transcript::noise] returns
///
/// To commit a secret packet of `len` bytes, wrap the call in [scrubbed]. Pass
/// [SecretHasher::stack](crate::SecretHasher::stack) the length plus [MAX_U64_VARINT_SIZE], because
/// a packet also absorbs its length. Append a packet of more than
/// [MAX_UPDATE](crate::secret::MAX_UPDATE) bytes in pieces of at most that size.
///
/// To read a secret from a noise stream, wrap the read in [scrubbed] with [Hasher::label_stack] of
/// 0, which covers a read of any length.
pub struct Transcript<H: Hasher = Blake3> {
    hasher: Secret<H>,
    pending: u64,
    version: Version,
}

impl<H: Hasher> Drop for Transcript<H> {
    fn drop(&mut self) {
        // Clear the count first, because the hasher can unwind.
        self.pending.zeroize();

        // Only the hasher can clear memory outside its storage. Without a destructor it owns none,
        // and the wipe of the storage is enough.
        if needs_drop::<H>() {
            self.hasher.expose_mut_unscrubbed(Zeroize::zeroize);
        }
    }
}

impl<H: Hasher> ZeroizeOnDrop for Transcript<H> {}

impl<H: Hasher> Transcript<H> {
    /// Start a transcript in the application's namespace.
    ///
    /// The namespace separates protocols even when they commit the same packets.
    ///
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// let mut first: Transcript = Transcript::new(b"n1", Version::V1);
    /// let mut second: Transcript = Transcript::new(b"n2", Version::V1);
    /// first.commit(b"A".as_slice());
    /// second.commit(b"A".as_slice());
    /// assert_ne!(first.summarize(), second.summarize());
    /// ```
    pub fn new(namespace: &[u8], version: Version) -> Self {
        let len = namespace.len().saturating_add(1 + MAX_U64_VARINT_SIZE);
        scrubbed(H::stack(len), |scrub| {
            let mut out = Self {
                hasher: Secret::init(scrub, H::default),
                pending: 0,
                version,
            };
            out.hasher.expose_mut(scrub, |hasher| {
                hasher.update(&[StartTag::New as u8]);
            });
            out.commit_pieces(scrub, namespace);
            out
        })
    }

    /// Start a new transcript from a summary using the same hasher and framing.
    ///
    /// Resuming binds the new transcript to the summary. Continuing the original transcript
    /// produces a different history.
    ///
    /// ```
    /// # use commonware_cryptography::{Blake3, transcript::{Transcript, Version}};
    /// let mut original = Transcript::<Blake3>::new(b"test", Version::V1);
    /// original.commit(b"A".as_slice());
    /// let summary = original.summarize();
    /// let resumed = Transcript::<Blake3>::resume(&summary, Version::V1);
    /// assert_ne!(summary, resumed.summarize());
    /// ```
    pub fn resume(summary: &Summary, version: Version) -> Self {
        scrubbed(H::stack(1 + Summary::SIZE), |scrub| {
            Self::derive(scrub, StartTag::Resume, summary, version)
        })
    }

    /// Start at a packet boundary. The tag distinguishes resuming from forking the same summary.
    fn derive(scrub: Scrub<'_>, tag: StartTag, summary: &Summary, version: Version) -> Self {
        scrub.covers(H::stack(1 + Summary::SIZE));
        Self {
            hasher: Secret::new(scrub, H::derive(scrub, tag as u8, &summary.hash)),
            pending: 0,
            version,
        }
    }

    /// Close the current packet, even if empty, and reset the byte count for the next one.
    fn flush(&mut self) {
        self.hasher
            .expose_mut_unscrubbed(|hasher| flush(hasher, self.pending, self.version));
        self.pending = 0;
    }

    /// Commits the first packet in updates of a bounded size.
    fn commit_pieces(&mut self, scrub: Scrub<'_>, data: &[u8]) {
        let len = Widen::widen(data.len());
        self.hasher.expose_mut(scrub, |hasher| {
            for piece in updates(&[data]) {
                hasher.update(piece);
            }
            flush(hasher, len, self.version);
        });
    }

    /// Append `data` and close the current packet, even if it is empty.
    ///
    /// Each call commits a separate packet. Use [Self::append] to supply one packet in parts.
    ///
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// let mut split: Transcript = Transcript::new(b"test", Version::V1);
    /// split.commit(b"A".as_slice()).commit(b"B".as_slice());
    /// let mut whole: Transcript = Transcript::new(b"test", Version::V1);
    /// whole.commit(b"AB".as_slice());
    /// assert_ne!(split.summarize(), whole.summarize());
    ///
    /// let before = whole.summarize();
    /// whole.commit(b"".as_slice());
    /// assert_ne!(before, whole.summarize());
    /// ```
    pub fn commit(&mut self, data: impl bytes::Buf) -> &mut Self {
        self.append(data);
        self.flush();
        self
    }

    /// Add bytes to the current packet. The next [Self::commit] closes it.
    ///
    /// A summary, fork or noise stream includes a nonempty open packet as if it ended at
    /// that point. The packet stays open for subsequent appends.
    ///
    /// # Panics
    ///
    /// Panics before changing the transcript if the packet would exceed `u64::MAX` bytes.
    ///
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// let mut parts: Transcript = Transcript::new(b"test", Version::V1);
    /// parts.append(b"A".as_slice()).commit(b"B".as_slice());
    /// let mut whole: Transcript = Transcript::new(b"test", Version::V1);
    /// whole.commit(b"AB".as_slice());
    /// assert_eq!(parts.summarize(), whole.summarize());
    /// ```
    pub fn append(&mut self, mut data: impl bytes::Buf) -> &mut Self {
        let length: u64 = Widen::widen(data.remaining());
        let pending = self
            .pending
            .checked_add(length)
            .expect("transcript packet exceeds u64::MAX bytes");

        while data.has_remaining() {
            let chunk = data.chunk();
            self.hasher.expose_mut_unscrubbed(|hasher| {
                hasher.update(chunk);
            });
            data.advance(chunk.len());
        }
        self.pending = pending;
        self
    }

    /// Wipe the parent summary before the fork absorbs its label.
    #[inline(never)]
    fn start_fork(&self, scrub: Scrub<'_>) -> Self {
        Self::derive(scrub, StartTag::Fork, &self.parent(scrub), self.version)
    }

    /// Start a branch from the current summary and commit `label` as its first packet.
    ///
    /// The label separates the branch's summaries and noise from other branches.
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// let t: Transcript = Transcript::new(b"test", Version::V1);
    /// assert_ne!(t.summarize(), t.fork(b"A").summarize());
    /// assert_ne!(t.fork(b"A").summarize(), t.fork(b"B").summarize());
    /// ```
    pub fn fork(&self, label: &'static [u8]) -> Self {
        scrubbed(H::label_stack(label.len()), |scrub| {
            let mut out = self.start_fork(scrub);
            out.commit_pieces(scrub, label);
            out
        })
    }

    /// Derive a deterministic byte stream from the current history and label.
    ///
    /// Anyone with the summary, label and protocol parameters can reproduce the stream.
    /// Deriving secret keys requires a secret, unpredictable summary.
    pub fn noise(&self, label: &'static [u8]) -> impl CryptoRng + use<H> {
        scrubbed(H::label_stack(label.len()), |scrub| {
            Noise(Secret::new(scrub, self.stream(scrub, label)))
        })
    }

    /// Starts a noise stream, which must not leave the scrub.
    fn stream(&self, scrub: Scrub<'_>, label: &'static [u8]) -> impl CryptoRng + use<H> {
        scrub.covers(H::label_stack(label.len()));
        let mut buf = [0; MAX_U64_VARINT_SIZE];
        let length = self
            .version
            .encode_length(Widen::widen(label.len()), &mut buf);
        let parent = self.parent(scrub);
        H::noise(scrub, StartTag::Noise as u8, &parent.hash, [label, length])
    }

    /// Fork and noise can use the summary as key material. Wipe it even if the provider panics.
    fn parent(&self, scrub: Scrub<'_>) -> Zeroizing<Summary> {
        Zeroizing::new(self.summary(scrub))
    }

    /// Shuffle a slice deterministically, based on this transcript.
    ///
    /// The permutation will depend on all of the messages committed to the
    /// transcript so far. This is a Fisher-Yates shuffle over [Transcript::noise].
    ///
    /// The label will also affect the permutation. Changing the label will
    /// change the resulting order:
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// let t: Transcript = Transcript::new(b"test", Version::V1);
    /// let mut a = [0u32, 1, 2, 3, 4, 5, 6, 7];
    /// let mut b = a;
    /// t.shuffle(b"A", &mut a);
    /// t.shuffle(b"B", &mut b);
    /// assert_ne!(a, b);
    /// ```
    #[commonware_macros::stability(ALPHA)]
    pub fn shuffle<T>(&self, label: &'static [u8], items: &mut [T]) {
        scrubbed(H::label_stack(label.len()), |scrub| {
            let mut rng = self.stream(scrub, label);
            for i in (1..items.len()).rev() {
                let j = sample(&mut rng, NZU64!(i as u64 + 1));
                items.swap(i, j as usize);
            }
        });
    }

    /// Sample a uniform value in `0..bound`, based on this transcript.
    ///
    /// The value is unbiased, and will depend on all of the messages committed
    /// to the transcript so far. The label will also affect the value:
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// # use commonware_utils::NZU64;
    /// let t: Transcript = Transcript::new(b"test", Version::V1);
    /// assert_eq!(t.sample(b"A", NZU64!(100)), t.sample(b"A", NZU64!(100)));
    /// assert!(t.sample(b"A", NZU64!(100)) < 100);
    /// ```
    #[commonware_macros::stability(ALPHA)]
    pub fn sample(&self, label: &'static [u8], bound: NonZeroU64) -> u64 {
        scrubbed(H::label_stack(label.len()), |scrub| {
            sample(&mut self.stream(scrub, label), bound)
        })
    }

    /// Return a commitment to the history so far without closing the current packet.
    ///
    /// ```
    /// # use commonware_cryptography::transcript::{Transcript, Version};
    /// let mut open: Transcript = Transcript::new(b"test", Version::V1);
    /// let mut closed: Transcript = Transcript::new(b"test", Version::V1);
    /// open.append(b"DATA".as_slice());
    /// closed.commit(b"DATA".as_slice());
    /// assert_eq!(open.summarize(), closed.summarize());
    /// open.commit(b"!".as_slice());
    /// closed.commit(b"!".as_slice());
    /// assert_ne!(open.summarize(), closed.summarize());
    /// ```
    pub fn summarize(&self) -> Summary {
        scrubbed(self.summary_stack(), |scrub| self.summary(scrub))
    }

    /// Returns the stack that [Self::summary] may use.
    fn summary_stack(&self) -> Stack {
        // Closing an open packet absorbs its length, which can complete a block.
        H::stack(if self.pending == 0 {
            0
        } else {
            MAX_U64_VARINT_SIZE
        })
    }

    /// Computes the summary.
    fn summary(&self, scrub: Scrub<'_>) -> Summary {
        scrub.covers(self.summary_stack());
        self.hasher.expose(scrub, |hasher| {
            let hash = if self.pending == 0 {
                hasher.snapshot(scrub)
            } else {
                // Frame the open packet on a copy so the caller can keep appending.
                let mut hasher = Zeroizing::new(hasher.clone());
                flush(&mut *hasher, self.pending, self.version);
                hasher.snapshot(scrub)
            };
            Summary { hash: hash.into() }
        })
    }

    /// Use a signer to create a signature over this transcript.
    ///
    /// Conceptually, this is the same as:
    /// - signing the operations that have been performed on the transcript,
    /// - or, equivalently, signing randomness or a summary extracted from the transcript.
    ///
    /// This clears the stack that the transcript used. The signer is responsible for its own.
    pub fn sign<S: Signer>(&self, s: &S) -> <S as Signer>::Signature {
        scrubbed(self.summary_stack(), |scrub| self.summary(scrub).sign(s))
    }

    /// Verify a signature produced by [Transcript::sign].
    ///
    /// This clears the stack that the transcript used. The verifier is responsible for its own.
    pub fn verify<V: Verifier>(&self, v: &V, sig: &<V as Verifier>::Signature) -> bool {
        scrubbed(self.summary_stack(), |scrub| {
            self.summary(scrub).verify(v, sig)
        })
    }
}

/// A noise stream that its user can move.
struct Noise<R>(Secret<R>);

impl<R: CryptoRng> TryRng for Noise<R> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.expose_mut_unscrubbed(|stream| stream.next_u32()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.expose_mut_unscrubbed(|stream| stream.next_u64()))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0
            .expose_mut_unscrubbed(|stream| stream.fill_bytes(dest));
        Ok(())
    }
}

impl<R: CryptoRng> TryCryptoRng for Noise<R> {}

/// Sample a uniform value in `0..bound` from an infallible RNG.
#[commonware_macros::stability(ALPHA)]
fn sample(rng: &mut impl CryptoRng, bound: NonZeroU64) -> u64 {
    let bound = bound.get();

    // Accept only draws below the largest multiple of `bound`, so that the
    // modulo is unbiased. Fewer than two draws are needed on average.
    let zone = bound * (u64::MAX / bound);
    loop {
        let v = rng.next_u64();
        if v < zone {
            return v % bound;
        }
    }
}

impl Summary {
    /// Use a signer to create a signature over this summary.
    pub fn sign<S: Signer>(&self, s: &S) -> <S as Signer>::Signature {
        // Note: We pass an empty namespace here, since the namespace may be included
        // within the transcript summary already via `Transcript::new`.
        s.sign(b"", self.as_ref())
    }

    /// Verify a signature produced by [Summary::sign].
    pub fn verify<V: Verifier>(&self, v: &V, sig: &<V as Verifier>::Signature) -> bool {
        // Note: We pass an empty namespace here, since the namespace may be included
        // within the transcript summary already via `Transcript::new`.
        v.verify(b"", self.as_ref(), sig)
    }
}

/// A 32-byte commitment to a transcript. The protocol fixes the hasher and framing.
#[derive(Debug, Clone, Copy, Eq, Hash, FixedArray, Zeroize)]
#[allow(clippy::derived_hash_with_manual_eq)]
pub struct Summary {
    hash: [u8; 32],
}

impl PartialEq for Summary {
    fn eq(&self, other: &Self) -> bool {
        // Handshakes compare summaries derived from shared secrets.
        self.hash.ct_eq(&other.hash).into()
    }
}

impl FixedSize for Summary {
    const SIZE: usize = 32;
}

impl Write for Summary {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.hash.write(buf)
    }
}

impl Read for Summary {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _cfg: &Self::Cfg) -> Result<Self, commonware_codec::Error> {
        Ok(Self {
            hash: ReadExt::read(buf)?,
        })
    }
}

impl AsRef<[u8]> for Summary {
    fn as_ref(&self) -> &[u8] {
        &self.hash
    }
}

impl Deref for Summary {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_ref()
    }
}

impl PartialOrd for Summary {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Summary {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_ref().cmp(other.as_ref())
    }
}

impl Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", commonware_formatting::Hex(self.as_ref()))
    }
}

impl Span for Summary {}

impl Array for Summary {}

impl crate::Digest for Summary {
    const EMPTY: Self = Self { hash: [0; 32] };
}

impl Random for Summary {
    fn random(rng: &mut impl CryptoRng) -> Self {
        let mut hash = [0; 32];
        rng.fill_bytes(&mut hash);
        Self { hash }
    }
}

#[cfg(any(test, feature = "arbitrary"))]
impl arbitrary::Arbitrary<'_> for Summary {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            hash: u.arbitrary()?,
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        BatchEntry, BatchVerifier, SecretHasher as _,
        ed25519::{PrivateKey, PublicKey},
    };
    use blake3::BLOCK_LEN;
    use bytes::Buf as _;
    use commonware_codec::{DecodeExt as _, Encode};
    use commonware_parallel::Sequential;
    use commonware_utils::test_rng;
    use rand_core::Rng;

    const V0_VERSION: Version = Version::V0;

    fn v0(namespace: &[u8]) -> Transcript {
        Transcript::new(namespace, V0_VERSION)
    }

    fn v1(namespace: &[u8]) -> Transcript {
        Transcript::new(namespace, Version::V1)
    }

    #[test]
    fn test_namespace_affects_summary() {
        let s1 = v0(b"Test-A").summarize();
        let s2 = v0(b"Test-B").summarize();
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_namespace_doesnt_leak_into_data() {
        let s1 = v0(b"Test-A").summarize();
        let s2 = v0(b"Test-").commit(b"".as_slice()).summarize();
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_commit_separates_data() {
        let s1 = v0(b"").commit(b"AB".as_slice()).summarize();
        let s2 = v0(b"")
            .commit(b"A".as_slice())
            .commit(b"B".as_slice())
            .summarize();
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_v1_separates_adversarial_data() {
        let zeros = [0u8; 127];
        let split_v0 = v0(b"")
            .commit(zeros.as_slice())
            .commit([0x80].as_slice())
            .summarize();

        let mut merged = zeros.to_vec();
        merged.push(0x7f);
        let merged_v0 = v0(b"").commit(merged.as_slice()).summarize();
        assert_eq!(split_v0, merged_v0);

        let split_v1 = v1(b"")
            .commit(zeros.as_slice())
            .commit([0x80].as_slice())
            .summarize();
        let merged_v1 = v1(b"").commit(merged.as_slice()).summarize();

        assert_ne!(split_v1, merged_v1);
    }

    /// The maximum packet length uses all ten bytes of a u64 varint.
    #[rstest::rstest]
    // V0 writes low groups first.
    #[case::v0(Version::V0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1])]
    // V1 reverses the length to make it suffix-free.
    #[case::v1(Version::V1, [1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])]
    fn test_flush_supports_maximum_packet_length(
        #[case] version: Version,
        #[case] length: [u8; MAX_U64_VARINT_SIZE],
    ) {
        let mut actual = Blake3::default();
        flush(&mut actual, u64::MAX, version);
        let digest = scrubbed(Blake3::stack(0), |scrub| actual.snapshot(scrub));
        assert_eq!(digest.as_ref(), blake3::hash(&length).as_bytes());
    }

    #[test]
    fn test_start_tags() {
        for (tag, expected) in [
            (StartTag::New, 0),
            (StartTag::Resume, 1),
            (StartTag::Fork, 2),
            (StartTag::Noise, 3),
        ] {
            assert_eq!(tag as u8, expected);
        }
    }

    #[test]
    fn test_versions_match_for_single_byte_lengths() {
        let v0 = v0(b"test");
        let v1 = v1(b"test");
        assert_eq!(v0.summarize(), v1.summarize());
        assert_eq!(v0.fork(b"fork").summarize(), v1.fork(b"fork").summarize());

        let summary = v0.summarize();
        let resumed_v0 = Transcript::<Blake3>::resume(&summary, Version::V0)
            .commit(b"x".as_slice())
            .summarize();
        let resumed_v1 = Transcript::<Blake3>::resume(&summary, Version::V1)
            .commit(b"x".as_slice())
            .summarize();
        assert_eq!(resumed_v0, resumed_v1);

        let mut noise_v0 = [0u8; 32];
        let mut noise_v1 = [0u8; 32];
        v0.noise(b"noise").fill_bytes(&mut noise_v0);
        v1.noise(b"noise").fill_bytes(&mut noise_v1);
        assert_eq!(noise_v0, noise_v1);
    }

    #[test]
    fn test_version_frames_derived_labels() {
        const LONG_LABEL: &[u8] = &[0; 128];

        let v0 = v0(b"test");
        let v1 = v1(b"test");
        assert_ne!(
            v0.fork(LONG_LABEL).summarize(),
            v1.fork(LONG_LABEL).summarize()
        );

        let mut noise_v0 = [0u8; 32];
        let mut noise_v1 = [0u8; 32];
        v0.noise(LONG_LABEL).fill_bytes(&mut noise_v0);
        v1.noise(LONG_LABEL).fill_bytes(&mut noise_v1);
        assert_ne!(noise_v0, noise_v1);
    }

    #[test]
    fn test_append_overflow_does_not_hash() {
        let mut transcript = v1(b"test");
        transcript.pending = u64::MAX - 1;
        let snapshot = |transcript: &Transcript| {
            scrubbed(Blake3::stack(0), |scrub| {
                transcript
                    .hasher
                    .expose(scrub, |hasher| hasher.snapshot(scrub))
            })
        };
        let before = snapshot(&transcript);

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            transcript.append(b"A".as_slice().chain(b"B".as_slice()));
        }));

        assert!(result.is_err());
        assert_eq!(transcript.pending, u64::MAX - 1);
        assert_eq!(snapshot(&transcript), before);
    }

    #[test]
    fn test_append_commit_works() {
        let s1 = v0(b"")
            .append(b"A".as_slice())
            .commit(b"B".as_slice())
            .summarize();
        let s2 = v0(b"").commit(b"AB".as_slice()).summarize();
        assert_eq!(s1, s2);
    }

    #[test]
    fn test_fork_returns_different_result() {
        let t1 = v0(b"");
        let t2 = t1.fork(b"");
        assert_ne!(t1.summarize(), t2.summarize());
    }

    #[test]
    fn test_fork_label_matters() {
        let t1 = v0(b"");
        let t2 = t1.fork(b"A");
        let t3 = t2.fork(b"B");
        assert_ne!(t2.summarize(), t3.summarize());
    }

    #[test]
    fn test_noise_and_summarize_are_different() {
        let t1 = v0(b"");
        let mut s1_bytes = [0u8; 32];
        t1.noise(b"foo").fill_bytes(&mut s1_bytes[..]);
        let s1 = Summary { hash: s1_bytes };
        let s2 = t1.summarize();
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_noise_stream_chunking_doesnt_matter() {
        let mut s = [0u8; 2 * BLOCK_LEN];
        v0(b"test").noise(b"NOISE").fill_bytes(&mut s[..]);
        // Split up the bytes into two chunks
        for i in 0..s.len() {
            let mut s_prime = [0u8; 2 * BLOCK_LEN];
            let mut noise = v0(b"test").noise(b"NOISE");
            noise.fill_bytes(&mut s_prime[..i]);
            noise.fill_bytes(&mut s_prime[i..]);
            assert_eq!(s, s_prime);
        }
    }

    #[test]
    fn test_noise_label_matters() {
        let mut s1 = [0u8; 32];
        let mut s2 = [0u8; 32];
        let t1 = v0(b"test");
        t1.noise(b"A").fill_bytes(&mut s1);
        t1.noise(b"B").fill_bytes(&mut s2);
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_summarize_resume_is_different_than_new() {
        let s = v0(b"test").summarize();
        let s1 = v0(s.as_ref()).summarize();
        let s2 = Transcript::<Blake3>::resume(&s, V0_VERSION).summarize();
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_summary_encode_roundtrip() {
        let s = v0(b"test").summarize();
        assert_eq!(&s, &Summary::decode(s.encode()).unwrap());
    }

    #[test]
    fn test_summary_sign_verify_matches_transcript() {
        let sk = PrivateKey::from_seed(7);
        let pk = sk.public_key();
        let mut transcript = v0(b"test");
        transcript.commit(b"DATA".as_slice());
        let summary = transcript.summarize();

        let sig = summary.sign(&sk);
        assert_eq!(sig, transcript.sign(&sk));
        assert!(summary.verify(&pk, &sig));
        assert!(transcript.verify(&pk, &sig));
    }

    #[test]
    fn test_summary_batch_verify_matches_transcript() {
        // Sign a transcript that commits to both a namespace and message data.
        let sk = PrivateKey::from_seed(7);
        let pk = sk.public_key();
        let mut transcript = v0(b"test");
        transcript.commit(b"DATA".as_slice());
        let summary = transcript.summarize();
        let sig = transcript.sign(&sk);

        // Exercise both saved and freshly computed summaries. The summary already
        // commits to the namespace, so each batch uses an empty outer namespace.
        let summary_batch = [BatchEntry {
            namespace: b"",
            message: summary.as_ref(),
            public_key: &pk,
            signature: &sig,
        }];
        let transcript_summary = transcript.summarize();
        let transcript_batch = [BatchEntry {
            namespace: b"",
            message: transcript_summary.as_ref(),
            public_key: &pk,
            signature: &sig,
        }];

        // Both batches must verify the same transcript signature.
        assert!(PublicKey::verify_batch(
            &mut test_rng(),
            &summary_batch,
            |_, entry| *entry,
            &Sequential,
        ));
        assert!(PublicKey::verify_batch(
            &mut test_rng(),
            &transcript_batch,
            |_, entry| *entry,
            &Sequential,
        ));
    }

    #[test]
    fn test_shuffle_is_permutation() {
        let t = v0(b"test");
        let mut items: Vec<u32> = (0..1000).collect();
        t.shuffle(b"shuffle", &mut items);
        assert_ne!(items, (0..1000).collect::<Vec<_>>());
        items.sort_unstable();
        assert_eq!(items, (0..1000).collect::<Vec<_>>());
    }

    #[test]
    fn test_shuffle_is_deterministic() {
        let mut t = v0(b"test");
        t.commit(b"DATA".as_slice());
        let mut s1: Vec<u32> = (0..100).collect();
        let mut s2 = s1.clone();
        t.shuffle(b"shuffle", &mut s1);
        t.shuffle(b"shuffle", &mut s2);
        assert_eq!(s1, s2);
    }

    #[test]
    fn test_shuffle_label_and_history_matter() {
        let t1 = v0(b"test");
        let mut t2 = v0(b"test");
        t2.commit(b"DATA".as_slice());
        let mut base: Vec<u32> = (0..100).collect();
        let (mut a, mut b, mut c) = (base.clone(), base.clone(), base.clone());
        t1.shuffle(b"A", &mut a);
        t1.shuffle(b"B", &mut b);
        t2.shuffle(b"A", &mut c);
        base.clear();
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_sample_within_bound() {
        let t = v0(b"test");
        let mut rng = t.noise(b"sample");
        for bound in [1, 2, 3, 7, 100, 1 << 40, u64::MAX] {
            assert!(sample(&mut rng, NZU64!(bound)) < bound);
        }
        assert_eq!(t.sample(b"sample", NZU64!(1)), 0);
        assert_eq!(
            t.sample(b"one shot", NZU64!(1000)),
            sample(&mut t.noise(b"one shot"), NZU64!(1000))
        );
    }

    #[test]
    fn test_missing_append() {
        let s1 = v0(b"foo").append(b"AB".as_slice()).summarize();
        let s2 = v0(b"foo")
            .append(b"A".as_slice())
            .commit(b"B".as_slice())
            .summarize();
        assert_eq!(s1, s2)
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use crate::{Keccak256, Sha3_256};
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::Conformance;
        use core::marker::PhantomData;

        fn transcript_ops<H: Hasher>(seed: u64, version: Version) -> Vec<u8> {
            let seed_bytes = seed.to_le_bytes();
            let namespace = seed_bytes[..(seed as usize % seed_bytes.len()) + 1].to_vec();
            let data: Vec<_> = (0..seed as usize % 256)
                .map(|i| (seed as u8).wrapping_add((3 * i) as u8))
                .collect();
            let split = data.len() / 2;

            let mut transcript = Transcript::<H>::new(&namespace, version);
            transcript.append(&data[..split]);
            transcript.commit(&data[split..]);

            let mut log = transcript.summarize().encode().to_vec();
            log.extend(
                Transcript::<H>::new(&namespace, version)
                    .commit(&data[..split])
                    .commit(&data[split..])
                    .summarize()
                    .encode(),
            );
            log.extend(
                Transcript::<H>::new(&namespace, version)
                    .append(data.as_slice())
                    .commit([].as_slice())
                    .summarize()
                    .encode(),
            );
            let resumed = Transcript::<H>::resume(&transcript.summarize(), version);
            log.extend(resumed.summarize().encode());
            log.extend(transcript.fork(b"left").summarize().encode());
            log.extend(transcript.fork(b"right").summarize().encode());

            let mut noise = [0u8; 80];
            let mut rng = transcript.noise(b"noise");
            log.extend(rng.next_u32().encode());
            log.extend(rng.next_u64().encode());
            rng.fill_bytes(&mut noise[..31]);
            rng.fill_bytes(&mut noise[31..]);
            log.extend(noise);

            let mut indices: Vec<u32> = (0..(seed % 100) as u32).collect();
            transcript.shuffle(b"shuffle", &mut indices);
            for index in &indices {
                log.extend(index.encode());
            }
            log.extend(transcript.sample(b"sample", NZU64!(seed | 1)).encode());

            let private_key = PrivateKey::from_seed(seed);
            let public_key = private_key.public_key();
            let summary = transcript.summarize();
            let summary_sig = summary.sign(&private_key);
            let transcript_sig = transcript.sign(&private_key);
            log.extend(summary_sig.encode());
            log.extend(transcript_sig.encode());
            log.extend(summary.verify(&public_key, &summary_sig).encode());
            log.extend(transcript.verify(&public_key, &transcript_sig).encode());

            // Record summary batch verification with the fixed `true` prefix
            // required by the conformance log format.
            let summary_batch = [BatchEntry {
                namespace: b"",
                message: summary.as_ref(),
                public_key: &public_key,
                signature: &summary_sig,
            }];
            log.extend(true.encode());
            log.extend(
                PublicKey::verify_batch(
                    &mut transcript.noise(b"summary batch"),
                    &summary_batch,
                    |_, entry| *entry,
                    &Sequential,
                )
                .encode(),
            );

            // Record transcript batch verification with its fixed `true` prefix.
            let transcript_summary = transcript.summarize();
            let transcript_batch = [BatchEntry {
                namespace: b"",
                message: transcript_summary.as_ref(),
                public_key: &public_key,
                signature: &transcript_sig,
            }];
            log.extend(true.encode());
            log.extend(
                PublicKey::verify_batch(
                    &mut transcript.noise(b"transcript batch"),
                    &transcript_batch,
                    |_, entry| *entry,
                    &Sequential,
                )
                .encode(),
            );

            let mut pending = Transcript::<H>::new(&namespace, version);
            pending.append(data.as_slice());
            let pending_summary = pending.summarize();
            log.extend(pending_summary.encode());
            log.extend(pending.fork(b"pending fork").summarize().encode());

            let mut pending_noise = [0u8; 37];
            pending
                .noise(b"pending noise")
                .fill_bytes(&mut pending_noise);
            log.extend(pending_noise);

            let pending_sig = pending.sign(&private_key);
            log.extend(pending_sig.encode());
            log.extend(pending.verify(&public_key, &pending_sig).encode());

            log
        }

        struct TranscriptV0Ops<H = Blake3>(PhantomData<H>);

        impl<H: Hasher> Conformance for TranscriptV0Ops<H> {
            async fn commit(seed: u64) -> Vec<u8> {
                transcript_ops::<H>(seed, V0_VERSION)
            }
        }

        struct TranscriptV1Ops<H = Blake3>(PhantomData<H>);

        impl<H: Hasher> Conformance for TranscriptV1Ops<H> {
            async fn commit(seed: u64) -> Vec<u8> {
                transcript_ops::<H>(seed, Version::V1)
            }
        }

        commonware_conformance::conformance_tests! {
            TranscriptV0Ops => 4096,
            TranscriptV0Ops<Sha3_256> => 4096,
            TranscriptV0Ops<Keccak256> => 4096,
            TranscriptV1Ops => 4096,
            TranscriptV1Ops<Sha3_256> => 4096,
            TranscriptV1Ops<Keccak256> => 4096,
            CodecConformance<Summary>,
        }
    }
}
