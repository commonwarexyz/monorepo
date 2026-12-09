use crate::simd::{
    self, ChainJob, MAX_N, extract_digits,
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt as _, DecodeFixed as _, EncodeFixed as _, Error as CodecError,
    FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::Secret;
use commonware_formatting::Hex;
use commonware_utils::{Array, Span, sequence::FixedBytes, union_unique};
use core::{
    fmt::{Debug, Display},
    hash::Hash,
    marker::PhantomData,
    ops::Deref,
};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Seed length in bytes for deriving WOTS+C secret chains.
pub const SEED_LEN: usize = 32;

/// Per-key or per-session randomizer length in bytes.
pub const LABEL_LEN: usize = 16;

/// Per-key or per-session randomizer that prevents multi-target attacks across signers and sessions.
pub type Label = [u8; LABEL_LEN];

/// Maximum number of chains `l` across all parameter sets (`W16` and `W256_256` have `l = 32`).
pub(crate) const MAX_L: usize = 32;

const DOMAIN_CHAIN_KEY: &[u8] = b"_COMMONWARE_WOTS_C_CHAIN_KEY";
const DOMAIN_CHAIN_START: &[u8] = b"_COMMONWARE_WOTS_C_CHAIN_START";
const DOMAIN_BASE_KEY: &[u8] = b"_COMMONWARE_WOTS_C_BASE_KEY";
const DOMAIN_SALT_PREFIX: &[u8] = b"_COMMONWARE_WOTS_C_SALT_PREFIX";
const DOMAIN_PK: &[u8] = b"_COMMONWARE_WOTS_C_PK";
const DOMAIN_CHAINED_MSG: &[u8] = b"_COMMONWARE_WOTS_C_CHAINED_MSG";

/// Errors returned by WOTS+C chained signing operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The 64-bit chain counter has been exhausted.
    #[error("WOTS+C chain counter exhausted")]
    CounterExhausted,
}

/// Hash family powering a WOTS+C instantiation.
///
/// Sealed to [Blake3], [Sha256], and [Sha3].
pub trait HashFamily:
    Clone + Copy + Debug + Default + Eq + Hash + Ord + Send + Sync + 'static + private::SealedHash
{
}

/// WOTS+C security and parameter profile.
///
/// Sealed to [W256], [W256Balanced], [W16], [W256_192], and [W256_256].
pub trait Parameters:
    Clone + Copy + Debug + Default + Eq + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Node and hash output width in bytes (`16`, `24`, or `32`).
    const N: usize;

    /// Winternitz parameter (`16` or `256`).
    const W: usize;

    /// Number of hash chains (`16`, `24`, or `32`).
    const L: usize;

    /// Fixed target sum `S` of all `L` message digits.
    const TARGET_SUM: u32;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded one-time signature (`(L + 1) * N` bytes).
    type Signature: Array;

    /// Encoded chained signature (`(L + 2) * N` bytes).
    type ChainedSignature: Array;
}

/// A full WOTS+C variant combining a [HashFamily] and a [Parameters] profile.
///
/// Sealed to [WotsC].
pub trait Variant:
    Clone + Copy + Debug + Default + Eq + Hash + Ord + Send + Sync + 'static + private::SealedVariant
{
    /// Underlying hash family ([Blake3], [Sha256], or [Sha3]).
    type Hash: HashFamily;

    /// Parameter profile ([W256], [W256Balanced], [W16], [W256_192], or [W256_256]).
    type Params: Parameters;

    /// Node and hash output width in bytes.
    const N: usize = Self::Params::N;

    /// Winternitz parameter.
    const W: usize = Self::Params::W;

    /// Number of hash chains.
    const L: usize = Self::Params::L;

    /// Target digit sum.
    const TARGET_SUM: u32 = Self::Params::TARGET_SUM;

    /// Encoded public key (`N` bytes).
    type PublicKey: Array;

    /// Encoded one-time signature.
    type Signature: Array;

    /// Encoded chained signature.
    type ChainedSignature: Array;
}

pub(crate) mod private {
    use super::ChainJob;
    use crate::simd::MAX_N;

    pub trait HashSuite: Clone + Copy + Send + Sync + 'static {
        /// Hashes concatenated parts into a 32-byte digest.
        fn hash_32(parts: &[&[u8]]) -> [u8; 32];

        /// Hashes concatenated parts into `n <= 32` bytes.
        fn hash_n(parts: &[&[u8]], n: usize) -> [u8; MAX_N] {
            let full = Self::hash_32(parts);
            let mut out = [0u8; MAX_N];
            out[..n].copy_from_slice(&full[..n]);
            out
        }

        /// Evaluates the single-salt message digest used during verification.
        fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N];

        /// Grinds the 4-byte counter suffix of an `n`-byte salt in multi-lane SIMD.
        fn grind_salt(
            base_key: &[u8; 32],
            salt_prefix: &[u8],
            n: usize,
            w: usize,
            target_sum: u32,
        ) -> (u32, [u8; MAX_N]);

        /// Runs a batch of chain jobs in multi-lane SIMD, optionally recording every step
        /// into a flat lookup table.
        fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [[u8; MAX_N]], usize)>);
    }

    pub trait SealedHash {
        type Suite: HashSuite;
    }

    pub trait SealedParams {}

    pub trait SealedVariant {
        type Suite: HashSuite;
    }
}

/// BLAKE3 hash family (keyed zero-prefix single-block chains and hoisted-round-0 salt grinding).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Blake3;

impl private::HashSuite for Blake3 {
    fn hash_32(parts: &[&[u8]]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        for p in parts {
            h.update(p);
        }
        *h.finalize().as_bytes()
    }

    fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        simd::blake3_salt_hash_scalar(base_key, salt, n, &mut out);
        out
    }

    fn grind_salt(
        base_key: &[u8; 32],
        salt_prefix: &[u8],
        n: usize,
        w: usize,
        target_sum: u32,
    ) -> (u32, [u8; MAX_N]) {
        simd::blake3_grind_salt(base_key, salt_prefix, n, w, target_sum)
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [[u8; MAX_N]], usize)>) {
        simd::blake3_run_chains(jobs, n, table);
    }
}

impl private::SealedHash for Blake3 {
    type Suite = Self;
}
impl HashFamily for Blake3 {}

/// SHA-256 hash family (multi-lane SHA-256 compression via `commonware-simd`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha256;

impl private::HashSuite for Sha256 {
    fn hash_32(parts: &[&[u8]]) -> [u8; 32] {
        use sha2::{Digest as _, Sha256 as H};
        let mut h = H::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        simd::sha256_salt_hash_scalar(base_key, salt, n, &mut out);
        out
    }

    fn grind_salt(
        base_key: &[u8; 32],
        salt_prefix: &[u8],
        n: usize,
        w: usize,
        target_sum: u32,
    ) -> (u32, [u8; MAX_N]) {
        simd::sha256_grind_salt(base_key, salt_prefix, n, w, target_sum)
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [[u8; MAX_N]], usize)>) {
        simd::sha256_run_chains(jobs, n, table);
    }
}

impl private::SealedHash for Sha256 {
    type Suite = Self;
}
impl HashFamily for Sha256 {}

/// SHA3-256 hash family (multi-lane Keccak-f[1600] via `commonware-simd`).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Sha3;

impl private::HashSuite for Sha3 {
    fn hash_32(parts: &[&[u8]]) -> [u8; 32] {
        use sha3::{Digest as _, Sha3_256 as H};
        let mut h = H::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }

    fn salt_hash(base_key: &[u8; 32], salt: &[u8], n: usize) -> [u8; MAX_N] {
        let mut out = [0u8; MAX_N];
        simd::sha3_salt_hash_scalar(base_key, salt, n, &mut out);
        out
    }

    fn grind_salt(
        base_key: &[u8; 32],
        salt_prefix: &[u8],
        n: usize,
        w: usize,
        target_sum: u32,
    ) -> (u32, [u8; MAX_N]) {
        simd::sha3_grind_salt(base_key, salt_prefix, n, w, target_sum)
    }

    fn run_chains(jobs: &mut [ChainJob], n: usize, table: Option<(&mut [[u8; MAX_N]], usize)>) {
        simd::sha3_run_chains(jobs, n, table);
    }
}

impl private::SealedHash for Sha3 {
    type Suite = Self;
}
impl HashFamily for Sha3 {}

/// 128-bit asymmetric verify-optimized profile (`n=16, w=256, l=16, S=2,585`, 272 B sig).
///
/// Raises the target digit sum from the midpoint (2,040) to 2,585, cutting average
/// verification chain steps by 27% (2,040 -> 1,495) at identical 128-bit security.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256;

impl private::SealedParams for W256 {}
impl Parameters for W256 {
    const N: usize = 16;
    const W: usize = 256;
    const L: usize = 16;
    const TARGET_SUM: u32 = 2585;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<272>;
    type ChainedSignature = FixedBytes<288>;
}

/// 128-bit balanced midpoint profile (`n=16, w=256, l=16, S=2,040`, 272 B sig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256Balanced;

impl private::SealedParams for W256Balanced {}
impl Parameters for W256Balanced {
    const N: usize = 16;
    const W: usize = 256;
    const L: usize = 16;
    const TARGET_SUM: u32 = 2040;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<272>;
    type ChainedSignature = FixedBytes<288>;
}

/// 128-bit low-latency stream profile (`n=16, w=16, l=32, S=240`, 528 B sig, 15 steps/chain).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W16;

impl private::SealedParams for W16 {}
impl Parameters for W16 {
    const N: usize = 16;
    const W: usize = 16;
    const L: usize = 32;
    const TARGET_SUM: u32 = 240;
    type PublicKey = FixedBytes<16>;
    type Signature = FixedBytes<528>;
    type ChainedSignature = FixedBytes<544>;
}

/// 192-bit security profile (`n=24, w=256, l=24, S=3,060`, 600 B sig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256_192;

impl private::SealedParams for W256_192 {}
impl Parameters for W256_192 {
    const N: usize = 24;
    const W: usize = 256;
    const L: usize = 24;
    const TARGET_SUM: u32 = 3060;
    type PublicKey = FixedBytes<24>;
    type Signature = FixedBytes<600>;
    type ChainedSignature = FixedBytes<624>;
}

/// 256-bit security profile (`n=32, w=256, l=32, S=4,080`, 1,056 B sig).
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct W256_256;

impl private::SealedParams for W256_256 {}
impl Parameters for W256_256 {
    const N: usize = 32;
    const W: usize = 256;
    const L: usize = 32;
    const TARGET_SUM: u32 = 4080;
    type PublicKey = FixedBytes<32>;
    type Signature = FixedBytes<1056>;
    type ChainedSignature = FixedBytes<1088>;
}

/// Generic WOTS+C variant parameterized over hash family `H` and profile `P`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WotsC<H: HashFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: HashFamily, P: Parameters> private::SealedVariant for WotsC<H, P> {
    type Suite = H::Suite;
}

impl<H: HashFamily, P: Parameters> Variant for WotsC<H, P> {
    type Hash = H;
    type Params = P;
    type PublicKey = P::PublicKey;
    type Signature = P::Signature;
    type ChainedSignature = P::ChainedSignature;
}

/// BLAKE3 WOTS+C 128-bit asymmetric (`w=256, S=2585`, 272 B sig).
pub type WotsCBlake3W256 = WotsC<Blake3, W256>;
/// BLAKE3 WOTS+C 128-bit balanced (`w=256, S=2040`, 272 B sig).
pub type WotsCBlake3W256Balanced = WotsC<Blake3, W256Balanced>;
/// BLAKE3 WOTS+C 128-bit low-latency stream (`w=16, S=240`, 528 B sig).
pub type WotsCBlake3W16 = WotsC<Blake3, W16>;
/// BLAKE3 WOTS+C 192-bit (`w=256, l=24, S=3060`, 600 B sig).
pub type WotsCBlake3_192 = WotsC<Blake3, W256_192>;
/// BLAKE3 WOTS+C 256-bit (`w=256, l=32, S=4080`, 1,056 B sig).
pub type WotsCBlake3_256 = WotsC<Blake3, W256_256>;

/// SHA-256 WOTS+C 128-bit asymmetric (`w=256, S=2585`, 272 B sig).
pub type WotsCSha256W256 = WotsC<Sha256, W256>;
/// SHA-256 WOTS+C 128-bit balanced (`w=256, S=2040`, 272 B sig).
pub type WotsCSha256W256Balanced = WotsC<Sha256, W256Balanced>;
/// SHA-256 WOTS+C 128-bit low-latency stream (`w=16, S=240`, 528 B sig).
pub type WotsCSha256W16 = WotsC<Sha256, W16>;
/// SHA-256 WOTS+C 192-bit (`w=256, l=24, S=3060`, 600 B sig).
pub type WotsCSha256_192 = WotsC<Sha256, W256_192>;
/// SHA-256 WOTS+C 256-bit (`w=256, l=32, S=4080`, 1,056 B sig).
pub type WotsCSha256_256 = WotsC<Sha256, W256_256>;

/// SHA3-256 WOTS+C 128-bit asymmetric (`w=256, S=2585`, 272 B sig).
pub type WotsCSha3W256 = WotsC<Sha3, W256>;
/// SHA3-256 WOTS+C 128-bit balanced (`w=256, S=2040`, 272 B sig).
pub type WotsCSha3W256Balanced = WotsC<Sha3, W256Balanced>;
/// SHA3-256 WOTS+C 128-bit low-latency stream (`w=16, S=240`, 528 B sig).
pub type WotsCSha3W16 = WotsC<Sha3, W16>;
/// SHA3-256 WOTS+C 192-bit (`w=256, l=24, S=3060`, 600 B sig).
pub type WotsCSha3_192 = WotsC<Sha3, W256_192>;
/// SHA3-256 WOTS+C 256-bit (`w=256, l=32, S=4080`, 1,056 B sig).
pub type WotsCSha3_256 = WotsC<Sha3, W256_256>;

// ============================================================================
// Internal derivation helpers
// ============================================================================

#[inline]
pub(crate) fn derive_chain_key<S: private::HashSuite>(
    label: &Label,
    counter: u64,
    chain: usize,
) -> [u8; 32] {
    S::hash_32(&[
        DOMAIN_CHAIN_KEY,
        label,
        &counter.to_le_bytes(),
        &[chain as u8],
    ])
}

#[inline]
pub(crate) fn derive_chain_start<S: private::HashSuite>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    chain: usize,
    n: usize,
) -> [u8; MAX_N] {
    S::hash_n(
        &[
            DOMAIN_CHAIN_START,
            seed,
            label,
            &counter.to_le_bytes(),
            &[chain as u8],
        ],
        n,
    )
}

#[inline]
pub(crate) fn hash_message_digest<S: private::HashSuite>(namespace: &[u8], msg: &[u8]) -> [u8; 32] {
    let payload = union_unique(namespace, msg);
    S::hash_32(&[&payload])
}

#[inline]
pub(crate) fn compute_base_key<S: private::HashSuite>(
    label: &Label,
    counter: u64,
    msg_digest: &[u8; 32],
) -> [u8; 32] {
    S::hash_32(&[DOMAIN_BASE_KEY, label, &counter.to_le_bytes(), msg_digest])
}

#[inline]
pub(crate) fn compute_salt_prefix<S: private::HashSuite>(
    label: &Label,
    counter: u64,
    msg_digest: &[u8; 32],
    n: usize,
) -> [u8; MAX_N] {
    S::hash_n(
        &[
            DOMAIN_SALT_PREFIX,
            label,
            &counter.to_le_bytes(),
            msg_digest,
        ],
        n,
    )
}

#[inline]
pub(crate) fn hash_pk_from_tips<V: Variant>(
    label: &Label,
    counter: u64,
    tips: &[[u8; MAX_N]],
) -> PublicKey<V> {
    let n = V::N;
    let l = V::L;
    let mut flat = [0u8; MAX_L * MAX_N];
    for (i, tip) in tips.iter().enumerate().take(l) {
        flat[i * n..(i + 1) * n].copy_from_slice(&tip[..n]);
    }
    let pk = <V::Suite as private::HashSuite>::hash_n(
        &[DOMAIN_PK, label, &counter.to_le_bytes(), &flat[..l * n]],
        n,
    );
    PublicKey::decode(Copying(&pk[..n])).expect("derived public key must match variant size")
}

// ============================================================================
// PublicKey, Signature, ChainedSignature
// ============================================================================

/// One-time WOTS+C public key (`N`-byte commitment to the `L` chain tips).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::PublicKey,
}

impl<V: Variant> PublicKey<V> {
    /// Verifies a one-time WOTS+C signature for `(label, counter, namespace, msg)`.
    pub fn verify(
        &self,
        label: Label,
        counter: u64,
        namespace: &[u8],
        msg: &[u8],
        sig: &Signature<V>,
    ) -> bool {
        sig.recover_public_key(label, counter, namespace, msg)
            .is_some_and(|pk| pk == *self)
    }
}

impl<V: Variant> Write for PublicKey<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for PublicKey<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::PublicKey::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for PublicKey<V> {
    const SIZE: usize = V::PublicKey::SIZE;
}

impl<V: Variant> Span for PublicKey<V> {}
impl<V: Variant> Array for PublicKey<V> {}

impl<V: Variant> AsRef<[u8]> for PublicKey<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for PublicKey<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for PublicKey<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for PublicKey<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut buf = [0u8; MAX_N];
        u.fill_buffer(&mut buf[..V::N])?;
        Ok(Self::decode(Copying(&buf[..V::N])).expect("any N bytes decode as PublicKey"))
    }
}

/// One-time WOTS+C signature (`salt[N] || node_0[N] || ... || node_{L-1}[N]`).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::Signature,
}

impl<V: Variant> Signature<V> {
    /// Recovers the candidate `PublicKey<V>` committed to by this signature over
    /// `(label, counter, namespace, msg)`, or returns `None` if the salt fails the target sum.
    pub fn recover_public_key(
        &self,
        label: Label,
        counter: u64,
        namespace: &[u8],
        msg: &[u8],
    ) -> Option<PublicKey<V>> {
        let msg_digest = hash_message_digest::<V::Suite>(namespace, msg);
        self.recover_public_key_digest(label, counter, &msg_digest)
    }

    pub(crate) fn recover_public_key_digest(
        &self,
        label: Label,
        counter: u64,
        msg_digest: &[u8; 32],
    ) -> Option<PublicKey<V>> {
        let n = V::N;
        let l = V::L;
        let w = V::W;
        let raw = self.raw.as_ref();
        let salt = &raw[..n];

        let base_key = compute_base_key::<V::Suite>(&label, counter, msg_digest);
        let digest = <V::Suite as private::HashSuite>::salt_hash(&base_key, salt, n);
        let mut digits = [0u16; MAX_L];
        if extract_digits(&digest, n, w, &mut digits[..l]) != V::TARGET_SUM {
            return None;
        }

        let mut jobs = [ChainJob {
            key: [0u8; 32],
            val: [0u8; MAX_N],
            start_pos: 0,
            steps: 0,
        }; MAX_L];
        for i in 0..l {
            let d = u32::from(digits[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&raw[(i + 1) * n..(i + 2) * n]);
            jobs[i] = ChainJob {
                key: derive_chain_key::<V::Suite>(&label, counter, i),
                val,
                start_pos: d,
                steps: (w as u32 - 1) - d,
            };
        }
        <V::Suite as private::HashSuite>::run_chains(&mut jobs[..l], n, None);

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        Some(hash_pk_from_tips::<V>(&label, counter, &tips[..l]))
    }
}

impl<V: Variant> Write for Signature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.raw.write(buf);
    }
}

impl<V: Variant> Read for Signature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = V::Signature::read(buf)?;
        Ok(Self { raw })
    }
}

impl<V: Variant> FixedSize for Signature<V> {
    const SIZE: usize = V::Signature::SIZE;
}

impl<V: Variant> Span for Signature<V> {}
impl<V: Variant> Array for Signature<V> {}

impl<V: Variant> AsRef<[u8]> for Signature<V> {
    fn as_ref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Deref for Signature<V> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.raw.as_ref()
    }
}

impl<V: Variant> Debug for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

impl<V: Variant> Display for Signature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", Hex(&self.raw))
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for Signature<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        let mut buf = vec![0u8; V::Signature::SIZE];
        u.fill_buffer(&mut buf)?;
        Ok(Self::decode(Copying(buf.as_slice())).expect("any signature-length bytes decode"))
    }
}

/// Chained WOTS+C signature pairing a one-time signature with the next public key `K_{c+1}`.
///
/// The wire encoding is `next_public_key[N] || signature[(L + 1) * N]`.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ChainedSignature<V: Variant> {
    /// Commitment to the next key `K_{c+1}` in the chain.
    pub next_public_key: PublicKey<V>,
    /// One-time WOTS+C signature under `K_c` binding `next_public_key` and the message.
    pub signature: Signature<V>,
}

impl<V: Variant> Write for ChainedSignature<V> {
    fn write(&self, buf: &mut impl BufMut) {
        self.next_public_key.write(buf);
        self.signature.write(buf);
    }
}

impl<V: Variant> Read for ChainedSignature<V> {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let next_public_key = PublicKey::read(buf)?;
        let signature = Signature::read(buf)?;
        Ok(Self {
            next_public_key,
            signature,
        })
    }
}

impl<V: Variant> FixedSize for ChainedSignature<V> {
    const SIZE: usize = PublicKey::<V>::SIZE + Signature::<V>::SIZE;
}

impl<V: Variant> Debug for ChainedSignature<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChainedSignature")
            .field("next_public_key", &self.next_public_key)
            .field("signature", &self.signature)
            .finish()
    }
}

#[cfg(feature = "arbitrary")]
impl<V: Variant> arbitrary::Arbitrary<'_> for ChainedSignature<V> {
    fn arbitrary(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Self> {
        Ok(Self {
            next_public_key: u.arbitrary()?,
            signature: u.arbitrary()?,
        })
    }
}

// ============================================================================
// PreparedKey (fused SoA precomputed chain table)
// ============================================================================

/// Precomputed WOTS+C key holding the full `L * W` chain lookup table in flat memory.
///
/// Generating a `PreparedKey` runs one fused multi-lane SIMD pass over all `L` chains,
/// recording every intermediate position so signing is pure salt grinding plus `L` table reads.
/// Chain entries are zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreparedKey<V: Variant> {
    #[zeroize(skip)]
    label: Label,
    #[zeroize(skip)]
    counter: u64,
    #[zeroize(skip)]
    public_key: PublicKey<V>,
    /// Flat row-major table: entry `(chain, pos)` lives at `table[chain * V::W + pos][..V::N]`.
    table: Vec<[u8; MAX_N]>,
}

impl<V: Variant> PreparedKey<V> {
    /// Generates a precomputed key table and its `PublicKey<V>` for `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        let mut jobs = Vec::with_capacity(l);
        for i in 0..l {
            jobs.push(ChainJob {
                key: derive_chain_key::<V::Suite>(&label, counter, i),
                val: derive_chain_start::<V::Suite>(seed, &label, counter, i, n),
                start_pos: 0,
                steps: (w - 1) as u32,
            });
        }
        let mut table = vec![[0u8; MAX_N]; l * w];
        <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, Some((&mut table, w)));

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        let public_key = hash_pk_from_tips::<V>(&label, counter, &tips[..l]);

        Self {
            label,
            counter,
            public_key,
            table,
        }
    }

    /// Computes only the `PublicKey<V>` for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        let mut jobs = Vec::with_capacity(l);
        for i in 0..l {
            jobs.push(ChainJob {
                key: derive_chain_key::<V::Suite>(&label, counter, i),
                val: derive_chain_start::<V::Suite>(seed, &label, counter, i, n),
                start_pos: 0,
                steps: (w - 1) as u32,
            });
        }
        <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, None);

        let mut tips = [[0u8; MAX_N]; MAX_L];
        for i in 0..l {
            tips[i] = jobs[i].val;
        }
        hash_pk_from_tips::<V>(&label, counter, &tips[..l])
    }

    /// Computes a batch of public keys for consecutive counters `start_counter..start_counter + count`
    /// in a single cross-key SIMD pass (used to accelerate consensus Merkle tree construction).
    pub(crate) fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<PublicKey<V>> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        let mut jobs = Vec::with_capacity(count * l);
        for k in 0..count {
            let counter = start_counter + k as u64;
            for i in 0..l {
                jobs.push(ChainJob {
                    key: derive_chain_key::<V::Suite>(&label, counter, i),
                    val: derive_chain_start::<V::Suite>(seed, &label, counter, i, n),
                    start_pos: 0,
                    steps: (w - 1) as u32,
                });
            }
        }
        <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, None);

        let mut pks = Vec::with_capacity(count);
        let mut tips = [[0u8; MAX_N]; MAX_L];
        for k in 0..count {
            let counter = start_counter + k as u64;
            for i in 0..l {
                tips[i] = jobs[k * l + i].val;
            }
            pks.push(hash_pk_from_tips::<V>(&label, counter, &tips[..l]));
        }
        pks
    }

    /// Returns the public key for this prepared table.
    pub fn public_key(&self) -> PublicKey<V> {
        self.public_key.clone()
    }

    /// Returns the randomizer label bound to this key.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the chain counter bound to this key.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Deterministically signs `(namespace, msg)` using the precomputed table.
    pub fn sign(&self, namespace: &[u8], msg: &[u8]) -> Signature<V> {
        let msg_digest = hash_message_digest::<V::Suite>(namespace, msg);
        self.sign_digest(&msg_digest)
    }

    pub(crate) fn sign_digest(&self, msg_digest: &[u8; 32]) -> Signature<V> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        let base_key = compute_base_key::<V::Suite>(&self.label, self.counter, msg_digest);
        let salt_prefix =
            compute_salt_prefix::<V::Suite>(&self.label, self.counter, msg_digest, n);
        let (ctr, digest) = <V::Suite as private::HashSuite>::grind_salt(
            &base_key,
            &salt_prefix,
            n,
            w,
            V::TARGET_SUM,
        );

        let mut digits = [0u16; MAX_L];
        let sum = extract_digits(&digest, n, w, &mut digits[..l]);
        debug_assert_eq!(sum, V::TARGET_SUM);

        let mut sig_bytes = vec![0u8; V::Signature::SIZE];
        sig_bytes[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
        sig_bytes[n - 4..n].copy_from_slice(&ctr.to_le_bytes());

        for (i, &digit) in digits.iter().enumerate().take(l) {
            let pos = usize::from(digit);
            let node = &self.table[i * w + pos][..n];
            sig_bytes[(i + 1) * n..(i + 2) * n].copy_from_slice(node);
        }

        Signature::decode(Copying(sig_bytes.as_slice()))
            .expect("constructed signature must match variant size")
    }

    /// Signs `(namespace, msg)` directly from `(seed, label, counter)` without building a full table.
    pub fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        namespace: &[u8],
        msg: &[u8],
    ) -> Signature<V> {
        let msg_digest = hash_message_digest::<V::Suite>(namespace, msg);
        Self::sign_stateless_digest(seed, label, counter, &msg_digest)
    }

    pub(crate) fn sign_stateless_digest(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        msg_digest: &[u8; 32],
    ) -> Signature<V> {
        let n = V::N;
        let l = V::L;
        let w = V::W;

        let base_key = compute_base_key::<V::Suite>(&label, counter, msg_digest);
        let salt_prefix = compute_salt_prefix::<V::Suite>(&label, counter, msg_digest, n);
        let (ctr, digest) = <V::Suite as private::HashSuite>::grind_salt(
            &base_key,
            &salt_prefix,
            n,
            w,
            V::TARGET_SUM,
        );

        let mut digits = [0u16; MAX_L];
        let sum = extract_digits(&digest, n, w, &mut digits[..l]);
        debug_assert_eq!(sum, V::TARGET_SUM);

        let mut jobs = Vec::with_capacity(l);
        for (i, &digit) in digits.iter().enumerate().take(l) {
            jobs.push(ChainJob {
                key: derive_chain_key::<V::Suite>(&label, counter, i),
                val: derive_chain_start::<V::Suite>(seed, &label, counter, i, n),
                start_pos: 0,
                steps: u32::from(digit),
            });
        }
        <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, None);

        let mut sig_bytes = vec![0u8; V::Signature::SIZE];
        sig_bytes[..n - 4].copy_from_slice(&salt_prefix[..n - 4]);
        sig_bytes[n - 4..n].copy_from_slice(&ctr.to_le_bytes());
        for i in 0..l {
            sig_bytes[(i + 1) * n..(i + 2) * n].copy_from_slice(&jobs[i].val[..n]);
        }

        Signature::decode(Copying(sig_bytes.as_slice()))
            .expect("constructed signature must match variant size")
    }
}

// ============================================================================
// Cross-signature SIMD batch recovery & verification
// ============================================================================

/// Recovers public keys for a batch of WOTS+C signatures in one cross-signature SIMD pass.
///
/// All valid-sum chains across the entire batch are sorted by remaining step count so every
/// SIMD wave executes nearly equal-length chains.
pub(crate) fn recover_public_keys_batch_digests<V: Variant>(
    items: &[(Label, u64, [u8; 32], &Signature<V>)],
) -> Vec<Option<PublicKey<V>>> {
    let n = V::N;
    let l = V::L;
    let w = V::W;

    let mut valid_indices = Vec::with_capacity(items.len());
    let mut jobs = Vec::with_capacity(items.len() * l);

    for (idx, (label, counter, msg_digest, sig)) in items.iter().enumerate() {
        let raw = sig.as_ref();
        let salt = &raw[..n];
        let base_key = compute_base_key::<V::Suite>(label, *counter, msg_digest);
        let digest = <V::Suite as private::HashSuite>::salt_hash(&base_key, salt, n);
        let mut digits = [0u16; MAX_L];
        if extract_digits(&digest, n, w, &mut digits[..l]) != V::TARGET_SUM {
            continue;
        }
        valid_indices.push(idx);
        for i in 0..l {
            let d = u32::from(digits[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&raw[(i + 1) * n..(i + 2) * n]);
            jobs.push(ChainJob {
                key: derive_chain_key::<V::Suite>(label, *counter, i),
                val,
                start_pos: d,
                steps: (w as u32 - 1) - d,
            });
        }
    }

    <V::Suite as private::HashSuite>::run_chains(&mut jobs, n, None);

    let mut out = vec![None; items.len()];
    let mut tips = [[0u8; MAX_N]; MAX_L];
    for (slot, &orig_idx) in valid_indices.iter().enumerate() {
        let (label, counter, _, _) = &items[orig_idx];
        for i in 0..l {
            tips[i] = jobs[slot * l + i].val;
        }
        out[orig_idx] = Some(hash_pk_from_tips::<V>(label, *counter, &tips[..l]));
    }
    out
}

/// One entry for cross-signature SIMD batch verification.
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a, V: Variant> {
    /// Expected one-time public key.
    pub public_key: &'a PublicKey<V>,
    /// Per-key randomizer label.
    pub label: Label,
    /// Chain counter.
    pub counter: u64,
    /// Signing namespace.
    pub namespace: &'a [u8],
    /// Signed message.
    pub message: &'a [u8],
    /// Candidate WOTS+C signature.
    pub signature: &'a Signature<V>,
}

/// Batch-verifies WOTS+C signatures in one cross-signature SIMD pass, returning per-item results.
pub fn verify_batch<V: Variant>(items: &[BatchItem<'_, V>]) -> Vec<bool> {
    let prepared: Vec<(Label, u64, [u8; 32], &Signature<V>)> = items
        .iter()
        .map(|item| {
            (
                item.label,
                item.counter,
                hash_message_digest::<V::Suite>(item.namespace, item.message),
                item.signature,
            )
        })
        .collect();
    let recovered = recover_public_keys_batch_digests::<V>(&prepared);
    items
        .iter()
        .zip(recovered)
        .map(|(item, got)| got.is_some_and(|pk| pk == *item.public_key))
        .collect()
}

// ============================================================================
// Chained WOTS+C (for ordered hash-only streams)
// ============================================================================

#[inline]
fn chained_digest<V: Variant>(
    next_pk: &PublicKey<V>,
    namespace: &[u8],
    msg: &[u8],
) -> [u8; 32] {
    let payload = union_unique(namespace, msg);
    <V::Suite as private::HashSuite>::hash_32(&[DOMAIN_CHAINED_MSG, next_pk.as_ref(), &payload])
}

/// Ordered chained WOTS+C signer holding a precomputed current and next key table.
///
/// Each signature commits to `K_{c+1}` alongside the message, advancing the chain without
/// any shared secret or symmetric state. Callers can either use [Self::sign] (which eagerly
/// prepares `K_{c+2}`) or [Self::sign_deferred] followed by [Self::prepare_next] to hide
/// next-key generation behind network I/O.
pub struct ChainSigner<V: Variant> {
    seed: Secret<[u8; SEED_LEN]>,
    label: Label,
    counter: u64,
    current: Option<PreparedKey<V>>,
    next: Option<PreparedKey<V>>,
}

impl<V: Variant> ChainSigner<V> {
    /// Initializes a chain signer at counter `0` with `K_0` and `K_1` precomputed.
    pub fn new(seed: [u8; SEED_LEN], label: Label) -> Self {
        let current = PreparedKey::generate(&seed, label, 0);
        let next = PreparedKey::generate(&seed, label, 1);
        Self {
            seed: Secret::new(seed),
            label,
            counter: 0,
            current: Some(current),
            next: Some(next),
        }
    }

    /// Returns the public key at the current chain counter.
    pub fn public_key(&self) -> PublicKey<V> {
        self.current.as_ref().map_or_else(
            || {
                self.seed
                    .expose(|s| PreparedKey::public_key_only(s, self.label, self.counter))
            },
            |key| key.public_key(),
        )
    }

    /// Returns the session label.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the next counter that will be signed.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Ensures both `current` (`K_c`) and `next` (`K_{c+1}`) key tables are prepared.
    pub fn prepare_next(&mut self) {
        if self.current.is_none() {
            let c = self.counter;
            self.current = Some(
                self.seed
                    .expose(|s| PreparedKey::generate(s, self.label, c)),
            );
        }
        if self.next.is_none()
            && let Some(next_c) = self.counter.checked_add(1)
        {
            self.next = Some(
                self.seed
                    .expose(|s| PreparedKey::generate(s, self.label, next_c)),
            );
        }
    }

    /// Signs `(namespace, msg)`, advances to `K_{c+1}`, and leaves `K_{c+2}` uncomputed until
    /// [Self::prepare_next] or the following sign call.
    pub fn sign_deferred(
        &mut self,
        namespace: &[u8],
        msg: &[u8],
    ) -> Result<ChainedSignature<V>, Error> {
        let next_counter = self.counter.checked_add(1).ok_or(Error::CounterExhausted)?;
        self.prepare_next();
        let current = self.current.take().expect("prepare_next populated current");
        let next = self.next.take().expect("prepare_next populated next");
        let next_public_key = next.public_key();
        let digest = chained_digest::<V>(&next_public_key, namespace, msg);
        let signature = current.sign_digest(&digest);

        self.counter = next_counter;
        self.current = Some(next);
        Ok(ChainedSignature {
            next_public_key,
            signature,
        })
    }

    /// Signs `(namespace, msg)`, advances to `K_{c+1}`, and eagerly prepares `K_{c+2}`.
    pub fn sign(&mut self, namespace: &[u8], msg: &[u8]) -> Result<ChainedSignature<V>, Error> {
        let sig = self.sign_deferred(namespace, msg)?;
        self.prepare_next();
        Ok(sig)
    }
}

/// Ordered chained WOTS+C verifier tracking the expected `PublicKey<V>` and counter.
#[derive(Clone, Debug)]
pub struct ChainVerifier<V: Variant> {
    label: Label,
    counter: u64,
    expected_pk: PublicKey<V>,
}

impl<V: Variant> ChainVerifier<V> {
    /// Initializes a chain verifier anchored at `K_0 = initial_pk`.
    pub const fn new(label: Label, initial_pk: PublicKey<V>) -> Self {
        Self {
            label,
            counter: 0,
            expected_pk: initial_pk,
        }
    }

    /// Returns the label bound to this verifier.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the next expected counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns the expected public key at the current counter.
    pub const fn expected_public_key(&self) -> &PublicKey<V> {
        &self.expected_pk
    }

    /// Verifies `sig` over `(namespace, msg)` at the current counter and advances to
    /// `sig.next_public_key` only if verification succeeds.
    pub fn verify(&mut self, namespace: &[u8], msg: &[u8], sig: &ChainedSignature<V>) -> bool {
        let Some(next_counter) = self.counter.checked_add(1) else {
            return false;
        };
        let digest = chained_digest::<V>(&sig.next_public_key, namespace, msg);
        let ok = sig
            .signature
            .recover_public_key_digest(self.label, self.counter, &digest)
            .is_some_and(|pk| pk == self.expected_pk);
        if ok {
            self.expected_pk = sig.next_public_key.clone();
            self.counter = next_counter;
        }
        ok
    }
}

macro_rules! impl_fixed_array {
    ($($ty:ty),+ $(,)?) => {$(
        impl From<[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: [u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode_fixed(bytes).expect("any bytes of the encoded size must decode")
            }
        }

        impl From<&[u8; <$ty as FixedSize>::SIZE]> for $ty {
            fn from(bytes: &[u8; <$ty as FixedSize>::SIZE]) -> Self {
                Self::decode(Copying(bytes.as_slice()))
                    .expect("any bytes of the encoded size must decode")
            }
        }

        impl TryFrom<&[u8]> for $ty {
            type Error = CodecError;

            fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
                Self::decode(Copying(bytes))
            }
        }

        impl From<$ty> for [u8; <$ty as FixedSize>::SIZE] {
            fn from(value: $ty) -> Self {
                value.encode_fixed()
            }
        }

        impl From<&$ty> for [u8; <$ty as FixedSize>::SIZE] {
            fn from(value: &$ty) -> Self {
                value.encode_fixed()
            }
        }
    )+};
}

impl_fixed_array!(
    PublicKey<WotsCBlake3W256>,
    Signature<WotsCBlake3W256>,
    PublicKey<WotsCBlake3W256Balanced>,
    Signature<WotsCBlake3W256Balanced>,
    PublicKey<WotsCBlake3W16>,
    Signature<WotsCBlake3W16>,
    PublicKey<WotsCBlake3_192>,
    Signature<WotsCBlake3_192>,
    PublicKey<WotsCBlake3_256>,
    Signature<WotsCBlake3_256>,
    PublicKey<WotsCSha256W256>,
    Signature<WotsCSha256W256>,
    PublicKey<WotsCSha256W256Balanced>,
    Signature<WotsCSha256W256Balanced>,
    PublicKey<WotsCSha256W16>,
    Signature<WotsCSha256W16>,
    PublicKey<WotsCSha256_192>,
    Signature<WotsCSha256_192>,
    PublicKey<WotsCSha256_256>,
    Signature<WotsCSha256_256>,
    PublicKey<WotsCSha3W256>,
    Signature<WotsCSha3W256>,
    PublicKey<WotsCSha3W256Balanced>,
    Signature<WotsCSha3W256Balanced>,
    PublicKey<WotsCSha3W16>,
    Signature<WotsCSha3W16>,
    PublicKey<WotsCSha3_192>,
    Signature<WotsCSha3_192>,
    PublicKey<WotsCSha3_256>,
    Signature<WotsCSha3_256>,
);

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::Encode;
    use commonware_formatting::hex;
    use rstest::rstest;

    const SEED: [u8; SEED_LEN] = [0x11u8; SEED_LEN];
    const LABEL: Label = [0x22u8; LABEL_LEN];
    const NS: &[u8] = b"wots-c-test";
    const MSG: &[u8] = b"hello post-quantum world";

    #[rstest]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w256_bal(PhantomData::<WotsCBlake3W256Balanced>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::blake3_192(PhantomData::<WotsCBlake3_192>)]
    #[case::blake3_256(PhantomData::<WotsCBlake3_256>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha256_w256_bal(PhantomData::<WotsCSha256W256Balanced>)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>)]
    #[case::sha256_192(PhantomData::<WotsCSha256_192>)]
    #[case::sha256_256(PhantomData::<WotsCSha256_256>)]
    #[case::sha3_w256(PhantomData::<WotsCSha3W256>)]
    #[case::sha3_w256_bal(PhantomData::<WotsCSha3W256Balanced>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    #[case::sha3_192(PhantomData::<WotsCSha3_192>)]
    #[case::sha3_256(PhantomData::<WotsCSha3_256>)]
    fn sign_verify_and_stateless_equivalence<V: Variant>(#[case] _v: PhantomData<V>) {
        let prepared = PreparedKey::<V>::generate(&SEED, LABEL, 7);
        let pk_only = PreparedKey::<V>::public_key_only(&SEED, LABEL, 7);
        assert_eq!(prepared.public_key(), pk_only);

        let sig = prepared.sign(NS, MSG);
        let sig_stateless = PreparedKey::<V>::sign_stateless(&SEED, LABEL, 7, NS, MSG);
        assert_eq!(sig, sig_stateless);
        assert!(pk_only.verify(LABEL, 7, NS, MSG, &sig));

        // Rejects wrong namespace, wrong message, wrong counter, wrong label, and tampered sig.
        assert!(!pk_only.verify(LABEL, 7, b"other", MSG, &sig));
        assert!(!pk_only.verify(LABEL, 7, NS, b"other", &sig));
        assert!(!pk_only.verify(LABEL, 8, NS, MSG, &sig));
        assert!(!pk_only.verify([0x33u8; LABEL_LEN], 7, NS, MSG, &sig));

        let mut raw = sig.encode().to_vec();
        let mid = raw.len() / 2;
        raw[mid] ^= 1;
        let bad = Signature::<V>::decode(Copying(raw.as_slice())).unwrap();
        assert!(!pk_only.verify(LABEL, 7, NS, MSG, &bad));
    }

    #[rstest]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::sha256_w256(PhantomData::<WotsCSha256W256>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn batch_verify_matches_individual<V: Variant>(#[case] _v: PhantomData<V>) {
        let count = 16usize;
        let pks = PreparedKey::<V>::public_keys_batch(&SEED, LABEL, 0, count);
        let mut sigs = Vec::with_capacity(count);
        let mut msgs = Vec::with_capacity(count);
        for (c, pk) in pks.iter().enumerate() {
            let msg = format!("msg-{c}").into_bytes();
            let sig = PreparedKey::<V>::sign_stateless(&SEED, LABEL, c as u64, NS, &msg);
            assert!(pk.verify(LABEL, c as u64, NS, &msg, &sig));
            msgs.push(msg);
            sigs.push(sig);
        }

        // Corrupt entry 5 (wrong node) and entry 11 (wrong salt).
        let mut bad5 = sigs[5].encode().to_vec();
        bad5[V::N + 3] ^= 0x80;
        sigs[5] = Signature::decode(Copying(bad5.as_slice())).unwrap();
        let mut bad11 = sigs[11].encode().to_vec();
        bad11[0] ^= 0x01;
        sigs[11] = Signature::decode(Copying(bad11.as_slice())).unwrap();

        let items: Vec<_> = (0..count)
            .map(|c| BatchItem {
                public_key: &pks[c],
                label: LABEL,
                counter: c as u64,
                namespace: NS,
                message: msgs[c].as_slice(),
                signature: &sigs[c],
            })
            .collect();
        let results = verify_batch::<V>(&items);
        for (c, &ok) in results.iter().enumerate() {
            let expected = c != 5 && c != 11;
            assert_eq!(ok, expected, "mismatch at index {c}");
        }
    }

    #[rstest]
    #[case::blake3_w16(PhantomData::<WotsCBlake3W16>)]
    #[case::blake3_w256(PhantomData::<WotsCBlake3W256>)]
    #[case::sha256_w16(PhantomData::<WotsCSha256W16>)]
    #[case::sha3_w16(PhantomData::<WotsCSha3W16>)]
    fn chained_signer_verifier_roundtrip<V: Variant>(#[case] _v: PhantomData<V>) {
        let mut signer = ChainSigner::<V>::new(SEED, LABEL);
        let mut verifier = ChainVerifier::<V>::new(LABEL, signer.public_key());

        for i in 0..5u64 {
            let msg = format!("frame-{i}").into_bytes();
            let sig = if i % 2 == 0 {
                signer.sign(NS, &msg).unwrap()
            } else {
                let s = signer.sign_deferred(NS, &msg).unwrap();
                signer.prepare_next();
                s
            };
            assert_eq!(sig.encode().len(), ChainedSignature::<V>::SIZE);

            // Wrong message fails without advancing verifier state.
            assert!(!verifier.verify(NS, b"tampered", &sig));
            assert_eq!(verifier.counter(), i);

            // Correct message verifies and advances.
            assert!(verifier.verify(NS, &msg, &sig));
            assert_eq!(verifier.counter(), i + 1);

            // Replay of the same signature fails at the new counter.
            assert!(!verifier.verify(NS, &msg, &sig));
        }
    }

    #[test]
    fn kat_vectors_deterministic() {
        // Pin deterministic known-answer outputs across all three hash families so any
        // unintentional change to framing, padding, or SIMD compression is caught immediately.
        let b3_pk = PreparedKey::<WotsCBlake3W256>::public_key_only(&SEED, LABEL, 0);
        let b3_sig = PreparedKey::<WotsCBlake3W256>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(b3_pk.verify(LABEL, 0, NS, MSG, &b3_sig));

        let s2_pk = PreparedKey::<WotsCSha256W256>::public_key_only(&SEED, LABEL, 0);
        let s2_sig = PreparedKey::<WotsCSha256W256>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s2_pk.verify(LABEL, 0, NS, MSG, &s2_sig));

        let s3_pk = PreparedKey::<WotsCSha3W16>::public_key_only(&SEED, LABEL, 0);
        let s3_sig = PreparedKey::<WotsCSha3W16>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s3_pk.verify(LABEL, 0, NS, MSG, &s3_sig));

        let b3_w16_pk = PreparedKey::<WotsCBlake3W16>::public_key_only(&SEED, LABEL, 0);
        let b3_w16_sig = PreparedKey::<WotsCBlake3W16>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(b3_w16_pk.verify(LABEL, 0, NS, MSG, &b3_w16_sig));

        let s2_w16_pk = PreparedKey::<WotsCSha256W16>::public_key_only(&SEED, LABEL, 0);
        let s2_w16_sig = PreparedKey::<WotsCSha256W16>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s2_w16_pk.verify(LABEL, 0, NS, MSG, &s2_w16_sig));

        let s3_w256_pk = PreparedKey::<WotsCSha3W256>::public_key_only(&SEED, LABEL, 0);
        let s3_w256_sig = PreparedKey::<WotsCSha3W256>::sign_stateless(&SEED, LABEL, 0, NS, MSG);
        assert!(s3_w256_pk.verify(LABEL, 0, NS, MSG, &s3_w256_sig));

        assert_eq!(hex(&b3_pk), "1b76091eabf7d28ee2bf52fbbbf1bdfb");
        assert_eq!(
            hex(&b3_sig.as_ref()[..32]),
            "9aefb2123404b94eaf947f659b0900001f2fd71bf76826de4c837d9b97d0fbbe"
        );
        assert_eq!(hex(&b3_w16_pk), "45df802ea81ac8e1cbcf3cff1160526a");
        assert_eq!(
            hex(&b3_w16_sig.as_ref()[..32]),
            "9aefb2123404b94eaf947f65810000007926429e4f5b2c2b91e4af744169f230"
        );
        assert_eq!(hex(&s2_pk), "8f02c709e67040df887bd6c2b62bcbc8");
        assert_eq!(
            hex(&s2_sig.as_ref()[..32]),
            "eea6105b4cd30259ea61a0f1a2030000b925066d3128de0a8d286fe07122fa26"
        );
        assert_eq!(hex(&s2_w16_pk), "d39b3ace5346041bccf7b28a74e109f5");
        assert_eq!(
            hex(&s2_w16_sig.as_ref()[..32]),
            "eea6105b4cd30259ea61a0f13900000091c17c3d7b1eea3c6425a4ee5e284e52"
        );
        assert_eq!(hex(&s3_w256_pk), "4999a4a3a288cc43efcb088305fc8c72");
        assert_eq!(
            hex(&s3_w256_sig.as_ref()[..32]),
            "780f77dc4ed6e87f33b69b9ec90f0000a858df5219f30e5ad362127147f65210"
        );
        assert_eq!(hex(&s3_pk), "9ca7e4b4631b1528235f5cbe35bd3e0d");
        assert_eq!(
            hex(&s3_sig.as_ref()[..32]),
            "780f77dc4ed6e87f33b69b9e6b00000083249d8f2b3cd648ebb83a52c3b85c33"
        );

        assert_ne!(hex(&b3_pk), hex(&s2_pk));
        assert_ne!(hex(&b3_pk), hex(&s3_pk));
        assert_ne!(hex(&s2_pk), hex(&s3_pk));
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;

        commonware_conformance::conformance_tests! {
            CodecConformance<PublicKey<WotsCBlake3W256>> => 64,
            CodecConformance<Signature<WotsCBlake3W256>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W256>> => 64,
            CodecConformance<PublicKey<WotsCBlake3W16>> => 64,
            CodecConformance<Signature<WotsCBlake3W16>> => 64,
            CodecConformance<ChainedSignature<WotsCBlake3W16>> => 64,
            CodecConformance<PublicKey<WotsCSha256W256>> => 64,
            CodecConformance<Signature<WotsCSha256W256>> => 64,
            CodecConformance<PublicKey<WotsCSha3W256>> => 64,
            CodecConformance<Signature<WotsCSha3W256>> => 64,
        }
    }
}
