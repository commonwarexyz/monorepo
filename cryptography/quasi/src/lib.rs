//! Deterministic QUASI and Salted Sugar-QUASI quorum one-time signatures.
//!
//! - Top-level [Quasi] provides Deterministic QUASI for statements that honest signers validate and
//!   agree on before signing.
//! - [sugar] provides Salted Sugar-QUASI for unvalidated or conflicting proposals signed in the
//!   same slot.
//!
//! Call [QuorumVariant::supports_committee] to check that a variant is sound for a
//! committee size and slot count.
//!
//! A Deterministic QUASI [Variant] pairs a [HashFamily] ([Blake3], [Sha256] or [Sha3]) with a
//! [Parameters] profile (`Q1` through `Q16`). The 32-byte statement digest is Reed-Solomon encoded
//! over `GF(2^8) = GF(2)[X] / (X^8 + X^4 + X^3 + X + 1)` across the committee's evaluation points.
//! Each validator authenticates `D` codeword bytes with an unsalted, tweaked hash-chain Quasi
//! One-Time Signature (QOTS).
//!
//! ```text
//!   profile   D (symbols)   L (chains)   max pos          sig bytes   n >= (N3f1)
//!   -------   -----------   ----------   --------------   ---------   -----------
//!   Q1                  1            2   [255, 255]              32            92
//!   Q2                  2            3   [255, 255, 510]         48            44
//!   Q3                  3            5   [4 x 255, 2]            80            29
//!   Q4                  4            6   [5 x 255, 3]            96            20
//!   Q6                  6            8   [7 x 255, 5]           128            14
//!   Q8                  8           10   [9 x 255, 7]           160             8
//!   Q16                16           18   [17 x 255, 15]         288             2
//! ```
//!
//! Every committee at least as large as the `n >=` column is sound. Because `f = (n - 1) / 3` steps
//! at `3k + 1`, a few smaller sizes (such as `n = 90` for `Q1`) are also sound. Call
//! [QuorumVariant::supports_committee] or [rs::is_sound] for an exact check.
//!
//! Under `N3f1`, any quorum of `n - f` signers contains at least `h = n - 2f` honest signers
//! spanning at least `c_min(n) = ceil(h / ceil(n / min(n, 256)))` distinct evaluation coordinates.
//! A profile with `D >= 1` symbols is sound for committee size `n` when `ceil(32 / D) <= c_min(n)`.
//! Any two distinct 32-byte digests then disagree on at least one honest signer's symbols.
//!
//! Unforgeability holds for a quorum of QOTS shares. An individual share is not attributable to its
//! signer.
//!
//! # Zeroization
//!
//! An epoch tree and its signer keep the seed in a [commonware_cryptography::Secret] block. A
//! prepared key keeps its chain table in a vector and the salt of [sugar] in such a block. All of
//! them are wiped on drop, and moving their owner copies pointers. Key generation and signing wipe
//! the buffers that hold the seed, chain nodes or a salt from one step to the next. Verification
//! handles only public nodes and wipes nothing.
//!
//! Not wiped are registers, copies that the compiler makes on the stack, and the input and the
//! output of a single chain step. Codewords, stretched digests and chain positions follow from the
//! statement and the signature, so they count as public.
//!
//! Every function borrows the seed. The caller wipes its own copy.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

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
    #[cfg(not(feature = "std"))]
    extern crate alloc;

    pub use commonware_cryptography_wots_c::{
        Blake3, HashFamily, LABEL_LEN, Label, SEED_LEN, Sha3, Sha256, TreeLayout,
    };

    pub use engine::QuorumVariant;
    pub use scheme::{
        BatchItem, Parameters, PreparedKey, PublicKey, Q1, Q2, Q3, Q4, Q6, Q8, Q16, Quasi,
        QuasiBlake3Q1, QuasiBlake3Q2, QuasiBlake3Q3, QuasiBlake3Q4, QuasiBlake3Q6, QuasiBlake3Q8,
        QuasiBlake3Q16, QuasiSha3Q1, QuasiSha3Q2, QuasiSha3Q3, QuasiSha3Q4, QuasiSha3Q6,
        QuasiSha3Q8, QuasiSha3Q16, QuasiSha256Q1, QuasiSha256Q2, QuasiSha256Q3, QuasiSha256Q4,
        QuasiSha256Q6, QuasiSha256Q8, QuasiSha256Q16, Signature, Variant, recover_public_key,
        recover_public_keys_batch, verify_batch,
    };
    pub use sugar::{
        S2W1024, S2W1024Compact, S3W512Compact, S3W512K1Compact, S3W1024, S3W1024K1, S3W2048,
        S3W2048Compact, Sugar, SugarBlake3S2W1024, SugarBlake3S2W1024Compact,
        SugarBlake3S3W512Compact, SugarBlake3S3W512K1Compact, SugarBlake3S3W1024,
        SugarBlake3S3W1024K1, SugarBlake3S3W2048, SugarBlake3S3W2048Compact, SugarSha3S2W1024,
        SugarSha3S2W1024Compact, SugarSha3S3W512Compact, SugarSha3S3W512K1Compact,
        SugarSha3S3W1024, SugarSha3S3W1024K1, SugarSha3S3W2048, SugarSha3S3W2048Compact,
        SugarSha256S2W1024, SugarSha256S2W1024Compact, SugarSha256S3W512Compact,
        SugarSha256S3W512K1Compact, SugarSha256S3W1024, SugarSha256S3W1024K1,
        SugarSha256S3W2048, SugarSha256S3W2048Compact,
    };
});
