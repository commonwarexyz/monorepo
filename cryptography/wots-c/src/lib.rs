//! Hash-generic WOTS+C one-time, chained, and consensus Merkle-tree signatures.
//!
//! Every type takes its instantiation as a [Variant], parameterized over a [HashFamily]
//! ([Blake3], [Sha256], or [Sha3]) and a [Parameters] profile ([W512], [W256], [W256Balanced],
//! [W16], [W256_192], or [W256_256]):
//!
//! ```text
//!   profile        bits    n     w    l    target sum   sig bytes   chained sig
//!   ------------   ----   --   ---   --   -----------   ---------   -----------
//!   W512            128   16   512   14         4,900         240           256
//!   W256            128   16   256   16         2,585         272           288
//!   W256Balanced    128   16   256   16         2,040         272           288
//!   W16             128   16    16   32           240         528           544
//!   W256_192        192   24   256   24         3,060         600           624
//!   W256_256        256   32   256   32         4,080       1,056         1,088
//! ```
//!
//! Multi-lane chain advancement, salt grinding, and cross-signature batch verification run
//! through `commonware-simd` across AVX-512, AVX2, Armv9 SVE2, NEON, and scalar targets with
//! zero `unsafe` code.
//!
//! - Core one-time keys and precomputed chain tables: [PreparedKey], [PublicKey], [Signature].
//! - Chained keys for ordered hash-only streams: [ChainSigner], [ChainVerifier],
//!   [ChainedSignature].
//! - Epoch-registered Merkle vote trees for consensus: [consensus] and
//!   [impl_certificate_wots_c!].

#![doc(
    html_logo_url = "https://commonware.xyz/imgs/rustdoc_logo.svg",
    html_favicon_url = "https://commonware.xyz/favicon.ico"
)]
#![cfg_attr(not(any(feature = "std", test)), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

// Modules containing #[macro_export] macros must use verbose cfg.
// See rust-lang/rust#52234: macro-expanded macro_export macros cannot be referenced by absolute paths.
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
