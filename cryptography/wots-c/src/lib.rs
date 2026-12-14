//! WOTS+C one-time signatures for individual messages, ordered streams and consensus votes.
//!
//! A [Variant] pairs a [HashFamily] ([Blake3], [Sha256] or [Sha3]) with a [Parameters] profile. The
//! profile sets the node width `n` in bytes, radix `w`, chain count `l` and target digit sum.
//!
//! ```text
//!   profile        chain bits    n     w    l    target sum   sig bytes   chained sig
//!   ------------   ----------   --   ---   --   -----------   ---------   -----------
//!   W512                  128   16   512   14         4,900         240           244
//!   W256                  128   16   256   16         2,585         272           276
//!   W256Balanced          128   16   256   16         2,040         272           276
//!   W16                   128   16    16   32           240         528           532
//!   W256_192              192   24   256   24         3,060         600           604
//!   W256_256              256   32   256   32         4,080       1,056         1,060
//! ```
//!
//! The chain nodes have `8 * n` bits. All profiles use a 256-bit message prehash, so classical
//! collision resistance is at most 128 bits.
//!
//! Use each `(seed, label, counter)` with one variant and sign at most once.
//!
//! `commonware-simd` selects AVX-512, AVX2, Armv9, NEON or scalar code for chain evaluation, salt
//! search and batch verification.
//!
//! - [PreparedKey] stores the chain tables for one [PublicKey] and [Signature].
//! - [ChainSigner] and [ChainVerifier] advance one key per [ChainedSignature].
//! - [consensus] and [impl_certificate_wots_c!] authenticate vote keys with epoch Merkle trees.
//! - With `std`, `stream` authenticates ordered records with chained signatures.

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(test)]
mod backends;

// Gate the module directly so its exported macro remains accessible by absolute path.
#[cfg(not(any(
    commonware_stability_BETA,
    commonware_stability_GAMMA,
    commonware_stability_DELTA,
    commonware_stability_EPSILON,
    commonware_stability_RESERVED
)))] // ALPHA
pub mod consensus;
commonware_macros::stability_mod!(ALPHA, mod scheme);
commonware_macros::stability_mod!(ALPHA, mod simd);
#[cfg(feature = "std")]
commonware_macros::stability_mod!(ALPHA, pub mod stream);

commonware_macros::stability_scope!(ALPHA {
    pub use scheme::{
        BatchItem, Blake3, ChainSigner, ChainVerifier, ChainedSignature, Error, HashFamily, LABEL_LEN, Label,
        Parameters, PreparedKey, PublicKey, SEED_LEN, Sha3, Sha256, Signature, Variant, W16, W256,
        W256_192, W256_256, W256Balanced, W512, WotsC, WotsCBlake3_192, WotsCBlake3_256,
        WotsCBlake3W16, WotsCBlake3W256, WotsCBlake3W256Balanced, WotsCBlake3W512, WotsCSha3_192,
        WotsCSha3_256, WotsCSha3W16, WotsCSha3W256, WotsCSha3W256Balanced, WotsCSha3W512,
        WotsCSha256_192, WotsCSha256_256, WotsCSha256W16, WotsCSha256W256, WotsCSha256W256Balanced,
        WotsCSha256W512, verify_batch,
    };
});
