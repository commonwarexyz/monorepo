//! Keys, signatures and batch operations for Deterministic QUASI (QOTS).

use crate::{
    Blake3, HashFamily, Label, QuorumVariant, SEED_LEN, Sha3, Sha256,
    consensus::EpochConfig,
    engine::{self, Chains, Domains, NodeBytes, impl_array_newtype, private as engine_private},
    rs::{self, DIGEST_LEN},
};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(feature = "arbitrary")]
use arbitrary::{Arbitrary, Result as ArbitraryResult, Unstructured};
use bytes::BufMut;
use commonware_codec::{
    Buf, Copying, DecodeExt, Error as CodecError, FixedArray, FixedSize, Read, ReadExt, Write,
};
use commonware_cryptography::{Hasher, secret::WipeOnDrop};
use commonware_cryptography_wots_c::{
    chains::{self, Job, MAX_N, Nodes, Visibility, tweak},
    merkle::SuperTreeDomains,
};
use commonware_formatting::Hex;
use commonware_utils::{Array, Span, Widen, sequence::FixedBytes};
use core::{
    fmt::{self, Debug, Display, Formatter},
    hash::Hash,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroUsize},
    ops::Deref,
};
#[cfg(feature = "std")]
use std::vec::Vec;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum number of codeword symbols per signer (`Q16`).
const MAX_D: usize = 16;

/// Maximum number of hash chains across all supported profiles (`Q16`: 16 data + 2 checksum).
const MAX_L: usize = 18;

/// Derives the public tweak shared by the chains of one one-time key.
const DOMAIN_CHAIN_KEY: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CHAIN_KEY";

/// Expands the secret seed into initial chain nodes.
const DOMAIN_CHAIN_START: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CHAIN_START";

/// Commits the chain tips to a public key.
const DOMAIN_PK: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_PK";

/// Consensus domain separators for Deterministic QUASI epoch trees and light-client proofs.
const CONSENSUS_DOMAINS: Domains = Domains {
    node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_NODE",
    registration: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_REGISTRATION",
    vote: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_VOTE",
    empty_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_EMPTY_ROOT",
    super_tree: SuperTreeDomains {
        signer_meta: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_SIGNER_META",
        chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_CHUNK_LEAF",
        empty_chunk_leaf: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_EMPTY_CHUNK_LEAF",
        chunk_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_CHUNK_NODE",
        super_node: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_SUPER_NODE",
        super_root: b"_COMMONWARE_CRYPTOGRAPHY_QUASI_CONSENSUS_SUPER_ROOT",
    },
};

/// QOTS symbol count and chain layout profile.
///
/// Sealed to [Q1], [Q2], [Q3], [Q4], [Q6], [Q8] and [Q16].
pub trait Parameters:
    Copy + Debug + Default + Hash + Ord + Send + Sync + 'static + private::SealedParams
{
    /// Chain node and public-key width in bytes (`16`).
    const N: usize;

    /// Number of GF(2^8) Reed-Solomon codeword symbols authenticated per signer (`1..=16`).
    const D: usize;

    /// Number of hash chains (`2`, `3`, or `D + 2`).
    const L: usize;

    /// Maximum number of positions in any chain (`max_pos + 1`: `256` or `511`).
    const MAX_CHAIN_LEN: usize;

    /// Fixed-width codeword symbol vector (`[u8; D]`).
    type Symbols: AsRef<[u8]>
        + AsMut<[u8]>
        + Copy
        + Debug
        + Default
        + Hash
        + Ord
        + Send
        + Sync
        + 'static;

    /// Encoded public key (`N` bytes).
    type RawPublicKey: Array;

    /// Encoded QOTS signature (`L * N` bytes, no salt).
    type RawSignature: Array;
}

/// A full QUASI variant combining a [HashFamily] and a [Parameters] profile.
///
/// Sealed to [Quasi].
pub trait Variant: QuorumVariant + private::SealedVariant {
    /// Parameter profile ([Q1] through [Q16]).
    type Params: Parameters;

    /// Chain node and public-key width in bytes (`16`).
    const N: usize = Self::Params::N;

    /// Number of GF(2^8) codeword symbols per signer.
    const D: usize = Self::Params::D;

    /// Number of hash chains per one-time key.
    const L: usize = Self::Params::L;

    /// Maximum positions per chain (`max_pos + 1`).
    const MAX_CHAIN_LEN: usize = Self::Params::MAX_CHAIN_LEN;

    /// Fixed-width codeword symbol vector (`[u8; D]`).
    type Symbols: AsRef<[u8]>
        + AsMut<[u8]>
        + Copy
        + Debug
        + Default
        + Hash
        + Ord
        + Send
        + Sync
        + 'static;

    /// Encoded public key (`N` bytes).
    type RawPublicKey: Array;

    /// Encoded signature (`L * N` bytes).
    type RawSignature: Array;

    /// Returns the tip position (number of steps from start) of chain `chain < Self::L`.
    #[inline(always)]
    fn max_pos(chain: usize) -> u32 {
        chain_max_pos(Self::D, chain)
    }
}

/// Returns the tip position of `chain` for symbol count `d >= 1`.
#[inline(always)]
const fn chain_max_pos(d: usize, chain: usize) -> u32 {
    match d {
        1 => 255,
        2 => {
            if chain == 2 {
                510
            } else {
                255
            }
        }
        _ => {
            if chain == d + 1 {
                ((255 * d) / 256) as u32
            } else {
                255
            }
        }
    }
}

/// Maps `d >= 1` codeword bytes to `L` signing positions in `out[0..L]`.
///
/// No two distinct inputs map to comparable positions, so advancing the chains of one signature
/// never yields a signature on other symbols.
#[inline]
fn encode_positions(d: usize, symbols: &[u8], out: &mut [u16]) {
    debug_assert!((1..=MAX_D).contains(&d));
    debug_assert_eq!(symbols.len(), d);
    match d {
        // The two chains move in opposite directions.
        1 => {
            let v0 = u16::from(symbols[0]);
            out[0] = v0;
            out[1] = 255 - v0;
        }

        // One checksum chain holds the whole sum of distances to the data tips.
        2 => {
            let v0 = u16::from(symbols[0]);
            let v1 = u16::from(symbols[1]);
            out[0] = v0;
            out[1] = v1;
            out[2] = 510 - v0 - v1;
        }

        // Two base-256 checksum chains hold the sum of distances to the data tips.
        _ => {
            let mut checksum = 0u32;
            for (i, &v) in symbols.iter().enumerate() {
                out[i] = u16::from(v);
                checksum += 255 - u32::from(v);
            }
            out[d] = (checksum & 0xff) as u16;
            out[d + 1] = (checksum >> 8) as u16;
        }
    }
}

mod private {
    pub trait SealedParams {}
    pub trait SealedVariant {}
}

/// Declares a Deterministic QUASI [Parameters] profile marker type.
macro_rules! define_profile {
    ($doc:literal, $name:ident, $d:expr, $l:expr, $max_len:expr, $sig_bytes:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name;

        // Check profile bounds and encoded signature width at compile time.
        const _: () = {
            assert!($d >= 1 && $d <= MAX_D);
            assert!($l >= 2 && $l <= MAX_L);
            assert!($max_len >= 256);
            assert!($sig_bytes == $l * 16);
        };

        impl private::SealedParams for $name {}

        impl Parameters for $name {
            const N: usize = 16;
            const D: usize = $d;
            const L: usize = $l;
            const MAX_CHAIN_LEN: usize = $max_len;
            type Symbols = [u8; $d];
            type RawPublicKey = FixedBytes<16>;
            type RawSignature = FixedBytes<$sig_bytes>;
        }
    };
}

define_profile!(
    "One symbol per signer over 2 complementary chains of max position 255. \
    Signatures are 32 bytes, take 255 verify steps and are sound for n >= 92.",
    Q1,
    1,
    2,
    256,
    32
);
define_profile!(
    "Two symbols per signer over 2 data chains (max position 255) and 1 checksum chain (max \
    position 510). Signatures are 48 bytes, take 510 verify steps and are sound for n >= 44.",
    Q2,
    2,
    3,
    511,
    48
);
define_profile!(
    "Three symbols per signer over 3 data chains and 2 base-256 checksum chains. Signatures are \
    80 bytes and sound for n >= 29.",
    Q3,
    3,
    5,
    256,
    80
);
define_profile!(
    "Four symbols per signer over 4 data chains and 2 base-256 checksum chains. Signatures are \
    96 bytes and sound for n >= 20.",
    Q4,
    4,
    6,
    256,
    96
);
define_profile!(
    "Six symbols per signer over 6 data chains and 2 base-256 checksum chains. Signatures are \
    128 bytes and sound for n >= 14.",
    Q6,
    6,
    8,
    256,
    128
);
define_profile!(
    "Eight symbols per signer over 8 data chains and 2 base-256 checksum chains. Signatures are \
    160 bytes and sound for n >= 8.",
    Q8,
    8,
    10,
    256,
    160
);
define_profile!(
    "Sixteen symbols per signer over 16 data chains and 2 base-256 checksum chains. Signatures \
    are 288 bytes and sound for n >= 2.",
    Q16,
    16,
    18,
    256,
    288
);

/// Encodes Deterministic QUASI parameters and tree dimensions in little-endian order.
const fn encode_parameters<V: Variant, E: EpochConfig>() -> [u8; 12] {
    assert!(V::N <= u8::MAX as usize);
    assert!(V::D <= u8::MAX as usize);
    assert!(V::L <= u8::MAX as usize);
    assert!(E::SLOTS <= u32::MAX as usize);
    assert!(E::NUM_ROOTS <= u32::MAX as usize);
    let slots = (E::SLOTS as u32).to_le_bytes();
    let roots = (E::NUM_ROOTS as u32).to_le_bytes();
    [
        V::N as u8,
        V::D as u8,
        V::L as u8,
        0,
        slots[0],
        slots[1],
        slots[2],
        slots[3],
        roots[0],
        roots[1],
        roots[2],
        roots[3],
    ]
}

/// Pairs a [HashFamily] `H` with a [Parameters] profile `P` into a concrete QUASI [Variant].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Quasi<H: HashFamily, P: Parameters>(PhantomData<(H, P)>);

impl<H: HashFamily, P: Parameters> private::SealedVariant for Quasi<H, P> {}

impl<H: HashFamily, P: Parameters> engine_private::Sealed for Quasi<H, P> {
    type Engine = Self;
}

impl<H: HashFamily, P: Parameters> QuorumVariant for Quasi<H, P> {
    type Hash = H;
    type Digest = <H::Hasher as Hasher>::Digest;
    type Hasher = H::Hasher;
    type PublicKey = PublicKey<Self>;
    type Signature = Signature<Self>;

    #[inline(always)]
    fn supports_committee(participants: NonZeroU32, _slots: NonZeroUsize) -> bool {
        rs::is_sound(
            participants,
            const { NonZeroUsize::new(P::D).expect("symbol count must be non-zero") },
        )
    }
}

impl<H: HashFamily, P: Parameters> Variant for Quasi<H, P> {
    type Params = P;
    type Symbols = P::Symbols;
    type RawPublicKey = P::RawPublicKey;
    type RawSignature = P::RawSignature;
}

impl<H: HashFamily, P: Parameters> engine_private::Engine for Quasi<H, P> {
    type PreparedSubject = rs::Codeword;

    const DOMAINS: Domains = CONSENSUS_DOMAINS;

    /// Q1 and Q2 have a constant step count. Larger profiles average about 128 steps on each of
    /// their D + 1 full-length chains.
    const VERIFY_WORK_PER_VOTE: usize = match P::D {
        1 => 255,
        2 => 510,
        _ => 128 * (P::D + 1),
    };

    const MIN_VERIFY_BATCH: NonZeroUsize = NonZeroUsize::new(16usize.div_ceil(P::L)).unwrap();

    type Parameters = [u8; 12];

    #[inline]
    fn parameters<E: EpochConfig>() -> [u8; 12] {
        const { encode_parameters::<Self, E>() }
    }

    #[inline]
    fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<Self::PublicKey> {
        PreparedKey::<Self>::public_keys_batch(seed, label, start_counter, count)
    }

    #[inline]
    fn single_vote_payload(
        digest: &[u8; DIGEST_LEN],
        participants: NonZeroU32,
        participant: u32,
    ) -> [u8; DIGEST_LEN] {
        let mut symbols = [0u8; DIGEST_LEN];
        let d = const { NonZeroUsize::new(P::D).expect("symbol count must be non-zero") };
        rs::encode_participant(digest, participants, participant, d, &mut symbols[..P::D]);
        symbols
    }

    #[inline]
    fn prepare_subject(
        digest: &[u8; DIGEST_LEN],
        participants: NonZeroU32,
    ) -> Self::PreparedSubject {
        let d = const { NonZeroUsize::new(P::D).expect("symbol count must be non-zero") };
        rs::Codeword::encode(digest, participants, d)
    }

    #[inline]
    fn vote_payload(subject: &Self::PreparedSubject, participant: u32) -> [u8; DIGEST_LEN] {
        let mut symbols = [0u8; DIGEST_LEN];
        subject.copy_participant(participant, &mut symbols[..P::D]);
        symbols
    }

    #[inline]
    fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
    ) -> Self::Signature {
        let mut symbols = P::Symbols::default();
        symbols.as_mut().copy_from_slice(&payload[..P::D]);
        PreparedKey::<Self>::sign_stateless(seed, label, counter, &symbols)
    }

    #[inline]
    fn recover_key(
        label: Label,
        counter: u64,
        payload: &[u8; DIGEST_LEN],
        sig: &Self::Signature,
    ) -> Self::PublicKey {
        let mut symbols = P::Symbols::default();
        symbols.as_mut().copy_from_slice(&payload[..P::D]);
        recover_public_key::<Self>(label, counter, &symbols, sig)
    }

    #[inline]
    fn recover_keys_batch(
        items: &[(Label, u64, [u8; DIGEST_LEN], &Self::Signature)],
    ) -> Vec<Self::PublicKey> {
        recover_keys_impl::<Self>(
            items
                .iter()
                .map(|&(label, counter, ref symbols, sig)| (label, counter, &symbols[..P::D], sig)),
        )
    }
}

/// BLAKE3 with `Q1` profile (32-byte signature, `n >= 92`).
pub type QuasiBlake3Q1 = Quasi<Blake3, Q1>;

/// BLAKE3 with `Q2` profile (48-byte signature, `n >= 44`).
pub type QuasiBlake3Q2 = Quasi<Blake3, Q2>;

/// BLAKE3 with `Q3` profile (80-byte signature, `n >= 29`).
pub type QuasiBlake3Q3 = Quasi<Blake3, Q3>;

/// BLAKE3 with `Q4` profile (96-byte signature, `n >= 20`).
pub type QuasiBlake3Q4 = Quasi<Blake3, Q4>;

/// BLAKE3 with `Q6` profile (128-byte signature, `n >= 14`).
pub type QuasiBlake3Q6 = Quasi<Blake3, Q6>;

/// BLAKE3 with `Q8` profile (160-byte signature, `n >= 8`).
pub type QuasiBlake3Q8 = Quasi<Blake3, Q8>;

/// BLAKE3 with `Q16` profile (288-byte signature, `n >= 2`).
pub type QuasiBlake3Q16 = Quasi<Blake3, Q16>;

/// SHA-256 with `Q1` profile (32-byte signature, `n >= 92`).
pub type QuasiSha256Q1 = Quasi<Sha256, Q1>;

/// SHA-256 with `Q2` profile (48-byte signature, `n >= 44`).
pub type QuasiSha256Q2 = Quasi<Sha256, Q2>;

/// SHA-256 with `Q3` profile (80-byte signature, `n >= 29`).
pub type QuasiSha256Q3 = Quasi<Sha256, Q3>;

/// SHA-256 with `Q4` profile (96-byte signature, `n >= 20`).
pub type QuasiSha256Q4 = Quasi<Sha256, Q4>;

/// SHA-256 with `Q6` profile (128-byte signature, `n >= 14`).
pub type QuasiSha256Q6 = Quasi<Sha256, Q6>;

/// SHA-256 with `Q8` profile (160-byte signature, `n >= 8`).
pub type QuasiSha256Q8 = Quasi<Sha256, Q8>;

/// SHA-256 with `Q16` profile (288-byte signature, `n >= 2`).
pub type QuasiSha256Q16 = Quasi<Sha256, Q16>;

/// SHA3-256 with `Q1` profile (32-byte signature, `n >= 92`).
pub type QuasiSha3Q1 = Quasi<Sha3, Q1>;

/// SHA3-256 with `Q2` profile (48-byte signature, `n >= 44`).
pub type QuasiSha3Q2 = Quasi<Sha3, Q2>;

/// SHA3-256 with `Q3` profile (80-byte signature, `n >= 29`).
pub type QuasiSha3Q3 = Quasi<Sha3, Q3>;

/// SHA3-256 with `Q4` profile (96-byte signature, `n >= 20`).
pub type QuasiSha3Q4 = Quasi<Sha3, Q4>;

/// SHA3-256 with `Q6` profile (128-byte signature, `n >= 14`).
pub type QuasiSha3Q6 = Quasi<Sha3, Q6>;

/// SHA3-256 with `Q8` profile (160-byte signature, `n >= 8`).
pub type QuasiSha3Q8 = Quasi<Sha3, Q8>;

/// SHA3-256 with `Q16` profile (288-byte signature, `n >= 2`).
pub type QuasiSha3Q16 = Quasi<Sha3, Q16>;

/// Derives the per-key tweak for Deterministic QUASI chains.
#[inline]
fn derive_key_tweak<H: Hasher<Digest: FixedArray<32>>>(label: &Label, counter: u64) -> [u8; 32] {
    engine::derive_key_tweak::<H>(DOMAIN_CHAIN_KEY, label, counter)
}

/// Sets `jobs` to the chains of one Deterministic QUASI key at position zero. Each takes the steps
/// that `steps` returns for its index.
///
/// The starting nodes go through `buffer`. The caller wipes both.
#[inline]
fn start_chains<V: Variant>(
    seed: &[u8; SEED_LEN],
    label: &Label,
    counter: u64,
    steps: impl Fn(usize) -> u32,
    buffer: &mut NodeBytes<MAX_L>,
    jobs: &mut [Job],
) {
    engine::start_chains::<V::Hash, MAX_L>(
        derive_key_tweak::<V::Hasher>(label, counter),
        &[DOMAIN_CHAIN_START, seed, label, &counter.to_le_bytes()],
        V::N,
        steps,
        buffer,
        &mut jobs[..V::L],
    );
}

/// Returns the public key that commits to the nodes of `jobs`, which must be the tips of all
/// chains.
///
/// The tips go through `buffer`, which the caller wipes if they are secret.
#[inline]
fn hash_pk_from_tips<V: Variant>(
    label: &Label,
    counter: u64,
    jobs: &[Job],
    buffer: &mut NodeBytes<MAX_L>,
    visibility: Visibility,
) -> PublicKey<V> {
    let tips = engine::concat_nodes(&jobs[..V::L], V::N, buffer);
    engine::hash_public_key::<V::Hasher, _>(
        &[DOMAIN_PK, label, &counter.to_le_bytes(), tips],
        visibility,
    )
}

/// One-time QOTS public key (`N`-byte commitment to the `L` chain tips).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PublicKey<V: Variant> {
    raw: V::RawPublicKey,
}

impl<V: Variant> PublicKey<V> {
    /// Verifies a QOTS signature over `symbols` for `(label, counter)`.
    pub fn verify(
        &self,
        label: Label,
        counter: u64,
        symbols: &V::Symbols,
        sig: &Signature<V>,
    ) -> bool {
        recover_public_key::<V>(label, counter, symbols, sig) == *self
    }
}

impl_array_newtype!(PublicKey, Variant, RawPublicKey);

/// One-time QOTS signature (`node_0[N] || ... || node_{L-1}[N]`, no salt).
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Signature<V: Variant> {
    raw: V::RawSignature,
}

impl<V: Variant> Signature<V> {
    /// Recovers the candidate public key for `(label, counter, symbols)`.
    pub fn recover_public_key(
        &self,
        label: Label,
        counter: u64,
        symbols: &V::Symbols,
    ) -> PublicKey<V> {
        recover_public_key::<V>(label, counter, symbols, self)
    }
}

impl_array_newtype!(Signature, Variant, RawSignature);

/// A one-time QOTS key with all chain positions precomputed.
///
/// Signing copies nodes from the table without hashing and consumes the key. The table is wiped on
/// drop.
pub struct PreparedKey<V: Variant> {
    /// Public per-epoch randomizer label bound to this key.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    label: Label,

    /// One-time key counter bound to this key.
    counter: u64,

    /// Public key derived from the chain tips.
    #[cfg_attr(dylint_lib = "unwiped_field", allow(unwiped_field))]
    public_key: PublicKey<V>,

    /// Row-major precomputed words: `table[(pos * (V::N / 4) + word) * V::L + chain]`.
    table: Nodes<u32>,
}

impl<V: Variant> Zeroize for PreparedKey<V> {
    fn zeroize(&mut self) {
        // The old table wipes itself.
        self.table = Nodes::default();
    }
}

impl<V: Variant> ZeroizeOnDrop for PreparedKey<V> {}

impl<V: Variant> PreparedKey<V> {
    /// Walks every chain of one key from its secret start to its tip, optionally recording all
    /// intermediate nodes in `table`. Wipes `chains` on return and unwind.
    fn walk_chains(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        table: Option<&mut [u32]>,
        chains: &mut Chains<MAX_L>,
    ) -> PublicKey<V> {
        let mut chains = WipeOnDrop::new(chains);
        let Chains { nodes, jobs } = &mut *chains;

        // Walk every chain from its secret start to its tip.
        start_chains::<V>(seed, &label, counter, V::max_pos, nodes, jobs);
        let active = &mut jobs[..V::L];
        match table {
            Some(table) => chains::fill_table::<V::Hash>(active, V::N, table, V::L),
            None => engine::run_chains::<V::Hash>(active, V::N, Visibility::Secret),
        }

        // Commit the finished chain tips to the one-time public key.
        hash_pk_from_tips::<V>(&label, counter, jobs, nodes, Visibility::Secret)
    }

    /// Generates a precomputed key table and its [PublicKey] for `(seed, label, counter)`.
    pub fn generate(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> Self {
        let mut table = Nodes::zero(V::MAX_CHAIN_LEN * (V::N / 4) * V::L);
        let mut chains = Chains::ZERO;
        let public_key = Self::walk_chains(seed, label, counter, Some(&mut table), &mut chains);
        Self {
            label,
            counter,
            public_key,
            table,
        }
    }

    /// Computes only the [PublicKey] for `(seed, label, counter)` without retaining the table.
    pub fn public_key_only(seed: &[u8; SEED_LEN], label: Label, counter: u64) -> PublicKey<V> {
        let mut chains = Chains::ZERO;
        Self::walk_chains(seed, label, counter, None, &mut chains)
    }

    /// Computes `count` consecutive public keys starting at `start_counter` in one batch.
    ///
    /// # Panics
    ///
    /// Panics if `start_counter + count - 1` overflows `u64` or `count * V::L` overflows `usize`.
    pub fn public_keys_batch(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
    ) -> Vec<PublicKey<V>> {
        let mut nodes = NodeBytes::ZERO;
        Self::public_keys_with(seed, label, start_counter, count, &mut nodes)
    }

    /// Works like [Self::public_keys_batch] and wipes `nodes` on return and unwind.
    fn public_keys_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        start_counter: u64,
        count: usize,
        nodes: &mut NodeBytes<MAX_L>,
    ) -> Vec<PublicKey<V>> {
        if count == 0 {
            return Vec::new();
        }
        start_counter
            .checked_add(Widen::widen(count - 1))
            .expect("the last key counter must fit in u64");
        let total_jobs = count
            .checked_mul(V::L)
            .expect("the batch chain count must fit in usize");
        let mut nodes = WipeOnDrop::new(nodes);
        let mut jobs = Nodes::zero(total_jobs);

        // Queue every chain of every key so all of them share one SIMD batch.
        for (k, jobs) in jobs.chunks_exact_mut(V::L).enumerate() {
            let offset: u64 = Widen::widen(k);
            let counter = start_counter + offset;
            start_chains::<V>(seed, &label, counter, V::max_pos, &mut nodes, jobs);
        }
        engine::run_chains::<V::Hash>(&mut jobs, V::N, Visibility::Secret);

        // Commit each key to its own run of chain tips.
        let mut out = Vec::with_capacity(count);
        for (k, jobs) in jobs.chunks_exact(V::L).enumerate() {
            let offset: u64 = Widen::widen(k);
            let counter = start_counter + offset;
            let visibility = Visibility::Secret;
            out.push(hash_pk_from_tips::<V>(
                &label, counter, jobs, &mut nodes, visibility,
            ));
        }
        out
    }

    /// Signs `symbols` directly from `(seed, label, counter)`.
    ///
    /// Use each `(seed, label, counter)` for only one symbol vector.
    pub fn sign_stateless(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        symbols: &V::Symbols,
    ) -> Signature<V> {
        let mut chains = Chains::ZERO;
        Self::sign_stateless_with(seed, label, counter, symbols, &mut chains)
    }

    /// Works like [Self::sign_stateless] and wipes `chains` on return and unwind.
    fn sign_stateless_with(
        seed: &[u8; SEED_LEN],
        label: Label,
        counter: u64,
        symbols: &V::Symbols,
        chains: &mut Chains<MAX_L>,
    ) -> Signature<V> {
        let mut chains = WipeOnDrop::new(chains);
        let Chains { nodes, jobs } = &mut *chains;

        // Walk each chain from its secret start to its signing position.
        let mut positions = [0u16; MAX_L];
        encode_positions(V::D, symbols.as_ref(), &mut positions[..V::L]);
        let steps = |chain: usize| u32::from(positions[chain]);
        start_chains::<V>(seed, &label, counter, steps, nodes, jobs);
        let active = &mut jobs[..V::L];
        engine::run_chains::<V::Hash>(active, V::N, Visibility::Secret);

        // The signature is the nodes at these positions.
        Signature::decode(Copying(engine::concat_nodes(active, V::N, nodes)))
            .expect("encoded QOTS signature must match variant size")
    }

    /// Returns the public key committed to by this prepared key.
    pub fn public_key(&self) -> PublicKey<V> {
        self.public_key.clone()
    }

    /// Returns the per-epoch label.
    pub const fn label(&self) -> Label {
        self.label
    }

    /// Returns the key counter.
    pub const fn counter(&self) -> u64 {
        self.counter
    }

    /// Consumes this one-time key and signs `symbols` from the precomputed table.
    pub fn sign(self, symbols: &V::Symbols) -> Signature<V> {
        // Map the target symbols to one signing position per chain.
        let n = V::N;
        let l = V::L;
        let words = n / 4;
        let mut positions = [0u16; MAX_L];
        encode_positions(V::D, symbols.as_ref(), &mut positions[..l]);

        // Copy each chain's node at its signing position out of the table.
        let mut raw = [0u8; MAX_L * MAX_N];
        for i in 0..l {
            let pos = usize::from(positions[i]);
            for w in 0..words {
                let word = self.table[(pos * words + w) * l + i];
                raw[i * n + w * 4..i * n + (w + 1) * 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        Signature::decode(Copying(&raw[..l * n]))
            .expect("encoded QOTS signature must match variant size")
    }
}

/// One verification entry for [verify_batch].
#[derive(Clone, Copy, Debug)]
pub struct BatchItem<'a, V: Variant> {
    /// Expected one-time public key.
    pub public_key: &'a PublicKey<V>,
    /// Signer's per-epoch randomizer label.
    pub label: Label,
    /// One-time key counter.
    pub counter: u64,
    /// Target codeword symbols.
    pub symbols: &'a V::Symbols,
    /// Candidate signature.
    pub signature: &'a Signature<V>,
}

/// Recovers the candidate [PublicKey] from a single QOTS signature.
pub fn recover_public_key<V: Variant>(
    label: Label,
    counter: u64,
    symbols: &V::Symbols,
    signature: &Signature<V>,
) -> PublicKey<V> {
    // Map the target symbols to the chain positions revealed by the signature.
    let n = V::N;
    let l = V::L;
    let mut positions = [0u16; MAX_L];
    encode_positions(V::D, symbols.as_ref(), &mut positions[..l]);

    // Finish each chain from its revealed node to its tip.
    let key = derive_key_tweak::<V::Hasher>(&label, counter);
    let sig_bytes = signature.as_ref();
    let mut jobs = [Job::default(); MAX_L];
    for i in 0..l {
        let pos = u32::from(positions[i]);
        let mut val = [0u8; MAX_N];
        val[..n].copy_from_slice(&sig_bytes[i * n..(i + 1) * n]);
        jobs[i] = Job {
            key,
            val,
            start_pos: tweak(i, pos),
            steps: V::max_pos(i) - pos,
        };
    }
    engine::run_chains::<V::Hash>(&mut jobs[..l], n, Visibility::Public);

    // Commit the recovered chain tips to a candidate public key.
    let mut nodes = NodeBytes::ZERO;
    hash_pk_from_tips::<V>(&label, counter, &jobs, &mut nodes, Visibility::Public)
}

/// Recovers one candidate key per item in input order. Every symbol slice must have length `V::D`.
fn recover_keys_impl<'a, V: Variant>(
    items: impl ExactSizeIterator<Item = (Label, u64, &'a [u8], &'a Signature<V>)> + Clone,
) -> Vec<PublicKey<V>> {
    let n = V::N;
    let l = V::L;
    let mut jobs = Vec::with_capacity(items.len() * l);
    let mut positions = [0u16; MAX_L];

    // Queue the unfinished part of every chain so all signatures share one SIMD batch.
    for (label, counter, symbols, sig) in items.clone() {
        encode_positions(V::D, symbols, &mut positions[..l]);
        let key = derive_key_tweak::<V::Hasher>(&label, counter);
        let sig_bytes = sig.as_ref();
        for i in 0..l {
            let pos = u32::from(positions[i]);
            let mut val = [0u8; MAX_N];
            val[..n].copy_from_slice(&sig_bytes[i * n..(i + 1) * n]);
            jobs.push(Job {
                key,
                val,
                start_pos: tweak(i, pos),
                steps: V::max_pos(i) - pos,
            });
        }
    }

    engine::run_chains::<V::Hash>(&mut jobs, n, Visibility::Public);

    // Commit each signature's run of recovered tips to a candidate key.
    let mut out = Vec::with_capacity(items.len());
    let mut nodes = NodeBytes::ZERO;
    for ((label, counter, _, _), jobs) in items.zip(jobs.chunks_exact(l)) {
        let visibility = Visibility::Public;
        out.push(hash_pk_from_tips::<V>(
            &label, counter, jobs, &mut nodes, visibility,
        ));
    }
    out
}

/// Recovers candidate public keys for a batch of QOTS signatures in input order.
pub fn recover_public_keys_batch<V: Variant>(
    items: &[(Label, u64, &V::Symbols, &Signature<V>)],
) -> Vec<PublicKey<V>> {
    recover_keys_impl::<V>(
        items
            .iter()
            .map(|&(label, counter, symbols, sig)| (label, counter, symbols.as_ref(), sig)),
    )
}

/// Verifies a batch of QOTS signatures and returns one verdict per item in input order.
pub fn verify_batch<V: Variant>(items: &[BatchItem<'_, V>]) -> Vec<bool> {
    let rec_inputs: Vec<_> = items
        .iter()
        .map(|item| (item.label, item.counter, item.symbols, item.signature))
        .collect();
    let recovered = recover_public_keys_batch::<V>(&rec_inputs);
    items
        .iter()
        .zip(recovered)
        .map(|(item, pk)| pk == *item.public_key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LABEL_LEN;
    use commonware_codec::Encode as _;
    use commonware_utils::TestRng;
    use rand_core::Rng as _;
    use rstest::rstest;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// Checks that table, stateless and batch paths agree for each variant and that tampering
    /// fails.
    #[rstest]
    // BLAKE3 with 1 symbol per signer (32-byte signature).
    #[case::b3_q1(PhantomData::<QuasiBlake3Q1>, 32usize)]
    // BLAKE3 with 2 symbols per signer (48-byte signature).
    #[case::b3_q2(PhantomData::<QuasiBlake3Q2>, 48usize)]
    // BLAKE3 with 3 symbols per signer (80-byte signature).
    #[case::b3_q3(PhantomData::<QuasiBlake3Q3>, 80usize)]
    // BLAKE3 with 4 symbols per signer (96-byte signature).
    #[case::b3_q4(PhantomData::<QuasiBlake3Q4>, 96usize)]
    // BLAKE3 with 6 symbols per signer (128-byte signature).
    #[case::b3_q6(PhantomData::<QuasiBlake3Q6>, 128usize)]
    // BLAKE3 with 8 symbols per signer (160-byte signature).
    #[case::b3_q8(PhantomData::<QuasiBlake3Q8>, 160usize)]
    // BLAKE3 with 16 symbols per signer (288-byte signature).
    #[case::b3_q16(PhantomData::<QuasiBlake3Q16>, 288usize)]
    // SHA-256 with 1 symbol per signer (32-byte signature).
    #[case::sha256_q1(PhantomData::<QuasiSha256Q1>, 32usize)]
    // SHA-256 with 2 symbols per signer (48-byte signature).
    #[case::sha256_q2(PhantomData::<QuasiSha256Q2>, 48usize)]
    // SHA-256 with 3 symbols per signer (80-byte signature).
    #[case::sha256_q3(PhantomData::<QuasiSha256Q3>, 80usize)]
    // SHA-256 with 16 symbols per signer (288-byte signature).
    #[case::sha256_q16(PhantomData::<QuasiSha256Q16>, 288usize)]
    // SHA3-256 with 1 symbol per signer (32-byte signature).
    #[case::sha3_q1(PhantomData::<QuasiSha3Q1>, 32usize)]
    // SHA3-256 with 2 symbols per signer (48-byte signature).
    #[case::sha3_q2(PhantomData::<QuasiSha3Q2>, 48usize)]
    // SHA3-256 with 8 symbols per signer (160-byte signature).
    #[case::sha3_q8(PhantomData::<QuasiSha3Q8>, 160usize)]
    fn sign_verify_stateless_and_batch_equivalence<V: Variant>(
        #[case] _variant: PhantomData<V>,
        #[case] expected_sig_size: usize,
    ) {
        // Check encoded widths and sample deterministic key material.
        assert_eq!(PublicKey::<V>::SIZE, 16);
        assert_eq!(Signature::<V>::SIZE, expected_sig_size);
        let mut rng = TestRng::new(4242);
        let mut seed = [0u8; SEED_LEN];
        let mut label = [0u8; LABEL_LEN];
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut label);

        // Cover both extreme symbol values and a random vector.
        let zero_syms = V::Symbols::default();
        let mut max_syms = V::Symbols::default();
        max_syms.as_mut().fill(0xff);
        let mut rand_syms = V::Symbols::default();
        rng.fill_bytes(rand_syms.as_mut());
        let symbol_cases = [zero_syms, max_syms, rand_syms];

        // All key generation and signing paths must agree.
        let batch_pks = PreparedKey::<V>::public_keys_batch(&seed, label, 10, symbol_cases.len());
        let mut sigs = Vec::with_capacity(symbol_cases.len());
        for (idx, syms) in symbol_cases.iter().enumerate() {
            let offset: u64 = Widen::widen(idx);
            let counter = 10 + offset;
            let prepared = PreparedKey::<V>::generate(&seed, label, counter);
            let pk_only = PreparedKey::<V>::public_key_only(&seed, label, counter);
            assert_eq!(prepared.public_key(), pk_only);
            assert_eq!(prepared.public_key(), batch_pks[idx]);
            assert_eq!(prepared.label(), label);
            assert_eq!(prepared.counter(), counter);

            let sig_table = prepared.sign(syms);
            let sig_stateless = PreparedKey::<V>::sign_stateless(&seed, label, counter, syms);
            assert_eq!(sig_table, sig_stateless);
            assert_eq!(sig_table.encode().len(), expected_sig_size);
            assert_eq!(
                Signature::<V>::decode(sig_table.encode()).unwrap(),
                sig_table
            );
            assert!(pk_only.verify(label, counter, syms, &sig_table));
            assert_eq!(sig_table.recover_public_key(label, counter, syms), pk_only);

            // A wrong counter, label or signature byte must fail.
            assert!(!pk_only.verify(label, counter + 1, syms, &sig_table));
            let mut bad_label = label;
            bad_label[0] ^= 1;
            assert!(!pk_only.verify(bad_label, counter, syms, &sig_table));
            let mut bad_sig_bytes = sig_table.as_ref().to_vec();
            bad_sig_bytes[0] ^= 1;
            let bad_sig = Signature::<V>::decode(Copying(bad_sig_bytes.as_slice())).unwrap();
            assert!(!pk_only.verify(label, counter, syms, &bad_sig));

            // Wrapping single-byte changes on the first or last symbol must fail.
            let mut flipped = *syms;
            flipped.as_mut()[0] = flipped.as_ref()[0].wrapping_add(1);
            assert!(!pk_only.verify(label, counter, &flipped, &sig_table));
            let mut flipped_dec = *syms;
            flipped_dec.as_mut()[V::D - 1] = flipped_dec.as_ref()[V::D - 1].wrapping_sub(1);
            assert!(!pk_only.verify(label, counter, &flipped_dec, &sig_table));
            sigs.push(sig_table);
        }

        // Batch verification must accept each valid item and reject only the corrupted one.
        let mut bad_sig_bytes = sigs[0].as_ref().to_vec();
        bad_sig_bytes[expected_sig_size - 1] ^= 0x80;
        let bad_sig = Signature::<V>::decode(Copying(bad_sig_bytes.as_slice())).unwrap();
        let mut items: Vec<BatchItem<'_, V>> = symbol_cases
            .iter()
            .enumerate()
            .map(|(i, syms)| {
                let offset: u64 = Widen::widen(i);
                BatchItem {
                    public_key: &batch_pks[i],
                    label,
                    counter: 10 + offset,
                    symbols: syms,
                    signature: &sigs[i],
                }
            })
            .collect();
        items.push(BatchItem {
            public_key: &batch_pks[0],
            label,
            counter: 10,
            symbols: &symbol_cases[0],
            signature: &bad_sig,
        });
        assert_eq!(verify_batch(&items), vec![true, true, true, false]);
    }

    /// Checks for every profile that the tested symbol changes always lower at least one position.
    #[test]
    fn antichain_rejects_distinct_symbols() {
        let mut rng = TestRng::new(1337);
        for &(d, l) in &[
            (1usize, 2usize),
            (2, 3),
            (3, 5),
            (4, 6),
            (6, 8),
            (8, 10),
            (16, 18),
        ] {
            let mut base = vec![0u8; d];
            let mut pos_a = [0u16; MAX_L];
            let mut pos_b = [0u16; MAX_L];

            // Check boundary vectors and random symbol vectors across every profile.
            for trial in 0..64 {
                match trial {
                    0 => base.fill(0),
                    1 => base.fill(255),
                    2 => {
                        // Put the checksum at 255, where a decrement of any nonzero symbol carries.
                        base.fill(255);
                        base[0] = 0;
                    }
                    _ => rng.fill_bytes(&mut base),
                }
                encode_positions(d, &base, &mut pos_a[..l]);
                for (j, &pos) in pos_a.iter().enumerate().take(l) {
                    assert!(u32::from(pos) <= chain_max_pos(d, j));
                }

                // Try wrapping single-byte steps in both directions and a random vector.
                let mut candidates = Vec::new();
                for idx in 0..d {
                    let mut inc = base.clone();
                    inc[idx] = inc[idx].wrapping_add(1);
                    candidates.push(inc);
                    let mut dec = base.clone();
                    dec[idx] = dec[idx].wrapping_sub(1);
                    candidates.push(dec);
                }
                let mut rand_other = vec![0u8; d];
                rng.fill_bytes(&mut rand_other);
                if rand_other != base {
                    candidates.push(rand_other);
                }

                // Every distinct neighbor or random vector must move at least one chain backward.
                for other in candidates {
                    if other == base {
                        continue;
                    }
                    encode_positions(d, &other, &mut pos_b[..l]);
                    let all_ge = (0..l).all(|j| pos_b[j] >= pos_a[j]);
                    assert!(
                        !all_ge,
                        "d={d}: moving {base:?} -> {other:?} must lower a position"
                    );
                }
            }
        }
    }

    /// Every operation wipes its chains on return, and on unwind from a table that is too small.
    #[rstest]
    #[case::blake3_q1(PhantomData::<QuasiBlake3Q1>)]
    #[case::blake3_q16(PhantomData::<QuasiBlake3Q16>)]
    #[case::sha256_q1(PhantomData::<QuasiSha256Q1>)]
    #[case::sha256_q16(PhantomData::<QuasiSha256Q16>)]
    #[case::sha3_q1(PhantomData::<QuasiSha3Q1>)]
    #[case::sha3_q16(PhantomData::<QuasiSha3Q16>)]
    fn operations_wipe_their_chains<V: Variant>(#[case] _variant: PhantomData<V>) {
        const SEED: [u8; SEED_LEN] = [0x22; SEED_LEN];
        const LABEL: Label = [0x33; LABEL_LEN];

        let mut chains = Chains::ZERO;
        let public_key = PreparedKey::<V>::walk_chains(&SEED, LABEL, 1, None, &mut chains);
        assert!(chains.is_zero());

        let nodes = &mut chains.nodes;
        let public_keys = PreparedKey::<V>::public_keys_with(&SEED, LABEL, 0, 2, nodes);
        assert_eq!(public_keys[1], public_key);
        assert!(chains.is_zero());

        let symbols = V::Symbols::default();
        let signature =
            PreparedKey::<V>::sign_stateless_with(&SEED, LABEL, 1, &symbols, &mut chains);
        assert!(public_key.verify(LABEL, 1, &symbols, &signature));
        assert!(chains.is_zero());

        let table = &mut vec![0; V::MAX_CHAIN_LEN * (V::N / 4) * V::L][..];
        let filled = PreparedKey::<V>::walk_chains(&SEED, LABEL, 1, Some(table), &mut chains);
        assert_eq!(filled, public_key);
        assert!(chains.is_zero());

        let result = catch_unwind(AssertUnwindSafe(|| {
            PreparedKey::<V>::walk_chains(&SEED, LABEL, 1, Some(&mut []), &mut chains)
        }));
        assert!(result.is_err());
        assert!(chains.is_zero());
    }

    #[test]
    fn prepared_key_wipes_its_table() {
        let mut key = PreparedKey::<QuasiBlake3Q1>::generate(&[0x22; 32], [0x33; 16], 0);
        assert!(key.table.iter().any(|&word| word != 0));
        key.zeroize();
        assert!(key.table.is_empty());
    }

    /// Checks empty batches and batches that end exactly at the last counter.
    #[test]
    fn public_keys_batch_counter_bounds() {
        let seed = [0x22u8; SEED_LEN];
        let label = [0x33u8; LABEL_LEN];

        // An empty batch at u64::MAX returns no keys.
        assert!(
            PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX, 0).is_empty()
        );

        // One-key and two-key batches ending at u64::MAX match single-key derivation.
        assert_eq!(
            PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX, 1),
            vec![PreparedKey::<QuasiBlake3Q1>::public_key_only(
                &seed,
                label,
                u64::MAX
            )]
        );
        assert_eq!(
            PreparedKey::<QuasiBlake3Q1>::public_keys_batch(&seed, label, u64::MAX - 1, 2),
            vec![
                PreparedKey::<QuasiBlake3Q1>::public_key_only(&seed, label, u64::MAX - 1),
                PreparedKey::<QuasiBlake3Q1>::public_key_only(&seed, label, u64::MAX),
            ]
        );
    }

    /// Checks that a batch extending past `u64::MAX` panics.
    #[test]
    #[should_panic(expected = "the last key counter must fit in u64")]
    fn public_keys_batch_panics_on_counter_overflow() {
        let _ = PreparedKey::<QuasiBlake3Q1>::public_keys_batch(
            &[0x22u8; SEED_LEN],
            [0x33u8; LABEL_LEN],
            u64::MAX,
            2,
        );
    }

    #[cfg(feature = "arbitrary")]
    mod conformance {
        use super::*;
        use commonware_codec::conformance::CodecConformance;
        use commonware_conformance::conformance_tests;

        conformance_tests! {
            CodecConformance<PublicKey<QuasiBlake3Q1>> => 64,
            CodecConformance<Signature<QuasiBlake3Q1>> => 64,
            CodecConformance<Signature<QuasiBlake3Q2>> => 64,
            CodecConformance<Signature<QuasiBlake3Q8>> => 64,
            CodecConformance<Signature<QuasiBlake3Q16>> => 64,
            CodecConformance<Signature<QuasiSha256Q1>> => 64,
            CodecConformance<Signature<QuasiSha3Q1>> => 64,
        }
    }
}
