//! Salted Sugar-QUASI quorum one-time signatures with counter-free constant-sum unranking,
//! root-committed secret salts and optional shared proposal digest stretching.
//!
//! Unlike Deterministic QUASI (which requires honest voters to agree on a pre-validated statement
//! before signing), Salted Sugar-QUASI supports arbitrary adversarial proposals such as Simplex
//! `Notarize`. Honest overlap `g = n - 3f >= 2` (`n = 3f + 2` or `n = 3f + 3`, including `n = 63`
//! and `n = 96`) is necessary, and [Variant::supports_committee] checks the full profile and view
//! horizon predicate.
//!
//! Profiles suffixed with `Compact` enforce a `2^-40` multi-view split margin at `Q = 2^64`
//! quantum queries, while unsuffixed profiles enforce a flat `2^-64` quantum split margin. All
//! profiles keep classical single-stage break cost `>= 2^128`, and every 2-stage split either
//! costs `>= 2^128` classically or is horizon-capped per epoch (`V * C(H, l) <= 2^(l * b)`).
//!
//! ```text
//!   profile                    g_min  split    K      L     W   Vsteps   b   sig bytes
//!   -------------------------  -----  ------  ------  --  ----  ------  --   ---------
//!   S3W1024                        3  2^-64   16,384   8  1024   1,731  63         144
//!   S3W2048                        3  2^-64   16,384   7  2048   4,478  63         128
//!   S3W512Compact                  3  2^-40   16,384   7   512   1,704  53         128
//!   S3W2048Compact                 3  2^-40   16,384   6  2048   4,253  53         112
//!   S3W512UnstretchedCompact       3  2^-40        1   8   512   1,344  60         144
//!   S3W1024Unstretched             3  2^-64        1   9  1024   1,929  72         160
//!   S2W1024                        2  2^-64        1  10  1024   3,259  86         176
//!   S2W1024Compact                 2  2^-40   16,384   8  1024   1,731  63         144
//! ```

mod scheme;
pub mod soundness;
mod stretch;
pub mod unrank;

pub use scheme::{
    BatchItem, Parameters, PreparedKey, PublicKey, S2W1024, S2W1024Compact, S3W512Compact,
    S3W512UnstretchedCompact, S3W1024, S3W1024Unstretched, S3W2048, S3W2048Compact, Signature,
    Sugar, SugarBlake3S2W1024, SugarBlake3S2W1024Compact, SugarBlake3S3W512Compact,
    SugarBlake3S3W512UnstretchedCompact, SugarBlake3S3W1024, SugarBlake3S3W1024Unstretched,
    SugarBlake3S3W2048, SugarBlake3S3W2048Compact, SugarSha3S2W1024, SugarSha3S2W1024Compact,
    SugarSha3S3W512Compact, SugarSha3S3W512UnstretchedCompact, SugarSha3S3W1024,
    SugarSha3S3W1024Unstretched, SugarSha3S3W2048, SugarSha3S3W2048Compact, SugarSha256S2W1024,
    SugarSha256S2W1024Compact, SugarSha256S3W512Compact, SugarSha256S3W512UnstretchedCompact,
    SugarSha256S3W1024, SugarSha256S3W1024Unstretched, SugarSha256S3W2048,
    SugarSha256S3W2048Compact, Variant, parameters, recover_public_key, recover_public_keys_batch,
    stretch_digest, verify_batch,
};
pub use soundness::{honest_overlap, is_sound};
pub use stretch::StretchFamily;
