//! Deterministic QUASI and Salted Sugar-QUASI quorum one-time signatures.
//!
//! A Deterministic QUASI [Variant] pairs a [HashFamily] ([Blake3], [Sha256] or [Sha3]) with a
//! [Parameters] profile (`Q0` through `Q32`). Instead of authenticating a full 256-bit message
//! digest per signer, Deterministic QUASI Reed-Solomon encodes the 32-byte statement digest over
//! `GF(2^8) = GF(2)[X] / (X^8 + X^4 + X^3 + X + 1)` across the committee's evaluation points.
//! Each validator authenticates only `D` codeword bytes with a tweaked hash-chain Quasi One-Time
//! Signature (QOTS) requiring no salt grinding.
//!
//! Salted Sugar-QUASI ([sugar]) pairs counter-free constant-sum unranking with root-committed
//! secret salts and optional shared proposal-digest stretching for quorum-signed notarizations
//! when honest quorum overlap `g = n - 3f >= 2`.
//!
//! ```text
//!   profile   D (symbols)   L (chains)   max pos        sig bytes   n >= (N3f1)
//!   -------   -----------   ----------   ------------   ---------   -----------
//!   Q0                  0            1   [1]                   16   fixed-stmt
//!   Q1                  1            2   [255, 255]            32            92
//!   Q2                  2            3   [255,255,510]         48            44
//!   Q3                  3            5   [255;4, 2]            80            29
//!   Q4                  4            6   [255;5, 3]            96            20
//!   Q6                  6            8   [255;7, 5]           128            14
//!   Q8                  8           10   [255;9, 7]           160             8
//!   Q16                16           18   [255;17, 15]         288             2
//!   Q32                32           34   [255;33, 31]         544             1
//! ```
//!
//! The `n >=` column gives the smallest uninterrupted committee threshold. Because `f = (n - 1) / 3`
//! steps at `3k + 1`, a few smaller non-square sizes (such as `n = 90` for `Q1`) are also sound.
//! Call [Variant::supports_committee] for an exact check. Consensus constructors require `D >= 1`.
//!
//! Under `N3f1` (`f = (n - 1) / 3`), any quorum of `n - f` signers contains at least `h = n - 2f`
//! honest signers spanning at least `c_min(n) = ceil(h / ceil(n / min(n, 256)))` distinct
//! evaluation coordinates. A profile with `D >= 1` symbols is sound for committee size `n`
//! whenever `ceil(32 / D) <= c_min(n)`, guaranteeing that any two distinct 32-byte digests
//! disagree on at least one honest signer's symbols. Individual QOTS shares are quorum-only
//! (not attributable on their own).
//!
//! `commonware-simd` accelerates both GF(2^8) Reed-Solomon evaluation (GFNI `VGF2P8MULB` on
//! x86v4c and nibble lookup tables on AVX2, NEON and Armv9) and multi-lane hash-chain execution
//! across BLAKE3, SHA-256 and SHA3-256.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(all(
    not(feature = "std"),
    not(any(
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
))]
extern crate alloc;

// Gate the module directly so its exported macro remains accessible by absolute path.
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
pub mod consensus;
commonware_macros::stability_mod!(ALPHA, mod engine);
commonware_macros::stability_mod!(ALPHA, pub mod rs);
commonware_macros::stability_mod!(ALPHA, mod scheme);
commonware_macros::stability_mod!(ALPHA, mod simd);
commonware_macros::stability_mod!(ALPHA, pub mod sugar);

commonware_macros::stability_scope!(ALPHA {
    /// A forest of `ROOTS` complete binary Merkle trees, each `HEIGHT` edges tall.
    ///
    /// Setting `HEIGHT = 0` gives a pure slot-major layout with zero per-signer Merkle path bytes,
    /// where every one-time public key is published directly as a subtree root and light-client
    /// proofs open active slots through the chunk-major [consensus::EpochSuperTree].
    ///
    /// ```
    /// use commonware_cryptography_quasi::TreeLayout;
    ///
    /// type SlotMajor = TreeLayout<4096, 0>;
    /// assert_eq!(SlotMajor::SLOTS, 4096);
    ///
    /// type Subtree = TreeLayout<4096, 5>;
    /// assert_eq!(Subtree::SLOTS, 131_072);
    /// ```
    #[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
    pub struct TreeLayout<const ROOTS: usize, const HEIGHT: usize>;

    impl<const ROOTS: usize, const HEIGHT: usize> TreeLayout<ROOTS, HEIGHT> {
        /// Number of one-time keys across all roots.
        pub const SLOTS: usize = {
            assert!(ROOTS.is_power_of_two());
            assert!(HEIGHT < u32::BITS as usize && ROOTS <= (u32::MAX as usize >> HEIGHT));

            // Each packed subtree and the tree above the roots must fit in a single allocation.
            assert!((1usize << HEIGHT) <= isize::MAX as usize / (2 * simd::chains::MAX_N));
            assert!(ROOTS <= isize::MAX as usize / (2 * 32));
            ROOTS << HEIGHT
        };
    }

    pub use engine::QuorumVariant;
    pub use scheme::{
        BatchItem, Blake3, Error, HashFamily, LABEL_LEN, Label, Parameters, PreparedKey,
        PublicKey, Q0, Q1, Q2, Q3, Q4, Q6, Q8, Q16, Q32, Quasi, QuasiBlake3Q0, QuasiBlake3Q1,
        QuasiBlake3Q2, QuasiBlake3Q3, QuasiBlake3Q4, QuasiBlake3Q6, QuasiBlake3Q8, QuasiBlake3Q16,
        QuasiBlake3Q32, QuasiSha3Q0, QuasiSha3Q1, QuasiSha3Q2, QuasiSha3Q3, QuasiSha3Q4,
        QuasiSha3Q6, QuasiSha3Q8, QuasiSha3Q16, QuasiSha3Q32, QuasiSha256Q0, QuasiSha256Q1,
        QuasiSha256Q2, QuasiSha256Q3, QuasiSha256Q4, QuasiSha256Q6, QuasiSha256Q8,
        QuasiSha256Q16, QuasiSha256Q32, SEED_LEN, Sha3, Sha256, Signature, Variant,
        recover_public_key, recover_public_keys_batch, verify_batch,
    };
});
