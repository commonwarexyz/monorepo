//! What each claim quantifies over, apart from production's tables, which every claim builds
//! itself.
//!
//! One struct per claim, named for it. Each field is a value the claim holds for every choice of,
//! and the claim's doc comment names it in backticks.

use super::super::super::engine::{GfElement, SHARD_CHUNK_BYTES};

/// The input of [`mul_is_polynomial_mul`](super::mul_is_polynomial_mul).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct MulIsPolynomialMul {
    /// The element multiplied.
    pub a: GfElement,
    /// The logarithm of the multiplier.
    pub log_m: GfElement,
}

/// The input of [`chunk_mul_is_elementwise`](super::chunk_mul_is_elementwise).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChunkMulIsElementwise {
    /// The chunk multiplied.
    pub chunk: [u8; SHARD_CHUNK_BYTES],
    /// The logarithm of the multiplier.
    pub log_m: GfElement,
    /// The element of the chunk checked.
    pub i: usize,
}

/// The input of [`chunk_mul_add_is_elementwise`](super::chunk_mul_add_is_elementwise).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ChunkMulAddIsElementwise {
    /// The chunk added to.
    pub x: [u8; SHARD_CHUNK_BYTES],
    /// The chunk multiplied.
    pub y: [u8; SHARD_CHUNK_BYTES],
    /// The logarithm of the multiplier.
    pub log_m: GfElement,
    /// The element of the chunks checked.
    pub i: usize,
}

/// The input of [`encode_high_evaluates_codeword_polynomial`](super::encode_high_evaluates_codeword_polynomial).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EncodeHighEvaluatesCodewordPolynomial {
    /// The encoder's work buffer.
    pub work: Vec<GfElement>,
    /// The number of original shards.
    pub original_count: usize,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The codeword polynomial, in the novel basis.
    pub coefficients: Vec<GfElement>,
    /// The recovery shard checked.
    pub i: usize,
}

/// The input of [`encode_high_is_linear`](super::encode_high_is_linear).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EncodeHighIsLinear {
    /// The first work buffer.
    pub a: Vec<GfElement>,
    /// The second work buffer.
    pub b: Vec<GfElement>,
    /// The number of original shards.
    pub original_count: usize,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The recovery shard checked.
    pub i: usize,
}

/// The input of [`decode_high_restores_erasures`](super::decode_high_restores_erasures).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct DecodeHighRestoresErasures {
    /// The encoder's work buffer.
    pub work: Vec<GfElement>,
    /// The number of original shards.
    pub original_count: usize,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// Which positions of the decoder's work buffer hold a received shard.
    pub received: Vec<bool>,
    /// The decoder's work buffer before the received shards are put in.
    pub shards: Vec<GfElement>,
    /// Whether the decoder restores the missing recovery shards.
    pub compute_recovery: bool,
    /// The position checked.
    pub i: usize,
}

/// The input of [`encode_low_evaluates_codeword_polynomial`](super::encode_low_evaluates_codeword_polynomial).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EncodeLowEvaluatesCodewordPolynomial {
    /// The encoder's work buffer.
    pub work: Vec<GfElement>,
    /// The number of original shards.
    pub original_count: usize,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The codeword polynomial, in the novel basis.
    pub coefficients: Vec<GfElement>,
    /// The recovery shard checked.
    pub i: usize,
}

/// The input of [`encode_low_is_linear`](super::encode_low_is_linear).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct EncodeLowIsLinear {
    /// The first work buffer.
    pub a: Vec<GfElement>,
    /// The second work buffer.
    pub b: Vec<GfElement>,
    /// The number of original shards.
    pub original_count: usize,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The recovery shard checked.
    pub i: usize,
}

/// The input of [`decode_low_restores_erasures`](super::decode_low_restores_erasures).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct DecodeLowRestoresErasures {
    /// The encoder's work buffer.
    pub work: Vec<GfElement>,
    /// The number of original shards.
    pub original_count: usize,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// Which positions of the decoder's work buffer hold a received shard.
    pub received: Vec<bool>,
    /// The decoder's work buffer before the received shards are put in.
    pub shards: Vec<GfElement>,
    /// Whether the decoder restores the missing recovery shards.
    pub compute_recovery: bool,
    /// The position checked.
    pub i: usize,
}

/// The input of [`high_rate_encoder_matches_schedule`](super::high_rate_encoder_matches_schedule).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct HighRateEncoderMatchesSchedule {
    /// The original shards.
    pub originals: Vec<Vec<u8>>,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The number of bytes of a shard.
    pub shard_bytes: usize,
    /// The recovery shard checked.
    pub i: usize,
    /// The element of the recovery shard checked.
    pub k: usize,
}

/// The input of [`high_rate_restores_originals`](super::high_rate_restores_originals).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct HighRateRestoresOriginals {
    /// The original shards.
    pub originals: Vec<Vec<u8>>,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The number of bytes of a shard.
    pub shard_bytes: usize,
    /// Whether the decoder receives each shard: the originals, then the recovery shards.
    pub received: Vec<bool>,
    /// Whether the decoder also restores the missing recovery shards.
    pub compute_recovery: bool,
    /// The original checked.
    pub i: usize,
}

/// The input of [`low_rate_encoder_matches_schedule`](super::low_rate_encoder_matches_schedule).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct LowRateEncoderMatchesSchedule {
    /// The original shards.
    pub originals: Vec<Vec<u8>>,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The number of bytes of a shard.
    pub shard_bytes: usize,
    /// The recovery shard checked.
    pub i: usize,
    /// The element of the recovery shard checked.
    pub k: usize,
}

/// The input of [`low_rate_restores_originals`](super::low_rate_restores_originals).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct LowRateRestoresOriginals {
    /// The original shards.
    pub originals: Vec<Vec<u8>>,
    /// The number of recovery shards.
    pub recovery_count: usize,
    /// The number of bytes of a shard.
    pub shard_bytes: usize,
    /// Whether the decoder receives each shard: the originals, then the recovery shards.
    pub received: Vec<bool>,
    /// Whether the decoder also restores the missing recovery shards.
    pub compute_recovery: bool,
    /// The original checked.
    pub i: usize,
}

/// The input of [`scalar_mul_is_elementwise`](super::scalar_mul_is_elementwise).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ScalarMulIsElementwise {
    /// The chunks multiplied.
    pub chunks: Vec<[u8; SHARD_CHUNK_BYTES]>,
    /// The logarithm of the multiplier.
    pub log_m: GfElement,
    /// The chunk checked.
    pub c: usize,
    /// The element of the chunk checked.
    pub i: usize,
}
