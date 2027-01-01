//! Salted Sugar-QUASI quorum one-time signatures with constant-sum unranking, root-committed secret
//! salts and optional shared proposal digest stretching.
//!
//! Deterministic QUASI requires honest signers to agree on a validated statement before signing.
//! Salted Sugar-QUASI supports unvalidated or conflicting proposals in the same slot. It requires
//! an honest overlap `g = n - 3f >= 2`, so `n` must be `3f + 2` or `3f + 3`. Check the committee
//! size and slot count with [crate::QuorumVariant::supports_committee].
//!
//! At `2^64` quantum queries, profiles suffixed with `Compact` bound the multi-view split
//! probability by `2^-40` and the other profiles bound it by `2^-64`. [soundness::is_sound] defines
//! this bound and the classical cost bounds that every profile must also meet.
//!
//! ```text
//!   profile                    g_min  split    K      L     W   Vsteps   b   sig bytes
//!   -------------------------  -----  ------  ------  --  ----  ------  --   ---------
//!   S3W1024                        3  2^-64   16,384   8  1024   1,731  63         144
//!   S3W2048                        3  2^-64   16,384   7  2048   4,478  63         128
//!   S3W512Compact                  3  2^-40   16,384   7   512   1,704  53         128
//!   S3W2048Compact                 3  2^-40   16,384   6  2048   4,253  53         112
//!   S3W512K1Compact                3  2^-40        1   8   512   1,344  60         144
//!   S3W1024K1                      3  2^-64        1   9  1024   1,929  72         160
//!   S2W1024                        2  2^-64        1  10  1024   3,259  86         176
//!   S2W1024Compact                 2  2^-40   16,384   8  1024   1,731  63         144
//! ```

mod scheme;
pub mod soundness;
mod stretch;
pub mod unrank;

pub use scheme::{
    BatchItem, Parameters, PreparedKey, PublicKey, S2W1024, S2W1024Compact, S3W512Compact,
    S3W512K1Compact, S3W1024, S3W1024K1, S3W2048, S3W2048Compact, Signature, Sugar,
    SugarBlake3S2W1024, SugarBlake3S2W1024Compact, SugarBlake3S3W512Compact,
    SugarBlake3S3W512K1Compact, SugarBlake3S3W1024, SugarBlake3S3W1024K1, SugarBlake3S3W2048,
    SugarBlake3S3W2048Compact, SugarSha3S2W1024, SugarSha3S2W1024Compact, SugarSha3S3W512Compact,
    SugarSha3S3W512K1Compact, SugarSha3S3W1024, SugarSha3S3W1024K1, SugarSha3S3W2048,
    SugarSha3S3W2048Compact, SugarSha256S2W1024, SugarSha256S2W1024Compact,
    SugarSha256S3W512Compact, SugarSha256S3W512K1Compact, SugarSha256S3W1024, SugarSha256S3W1024K1,
    SugarSha256S3W2048, SugarSha256S3W2048Compact, Variant, recover_public_key,
    recover_public_keys_batch, stretch, verify_batch,
};
pub use soundness::{honest_overlap, is_sound};
pub use stretch::StretchFamily;
