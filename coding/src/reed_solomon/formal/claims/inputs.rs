//! The inputs of the claims, one struct per claim (`TwoDecodes` serves the two claims that
//! compare two decodes), holding everything the claim quantifies over except the model it runs
//! on.

use super::{
    super::environment::{harness::CheckedShard, model::Digest, rules::Chunk},
    attacker::{Codeword, Shards},
};

/// A configuration: `total` shards, of which any `min` suffice.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct Params {
    /// The number of shards.
    pub(crate) total: u16,
    /// The number of shards that suffice to decode.
    pub(crate) min: u16,
}

/// The input of [`encoded_shards_check`](super::encoded_shards_check).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct EncodedShardsCheck {
    /// The configuration.
    pub(crate) params: Params,
    /// The data encoded.
    pub(crate) data: Vec<u8>,
}

/// The input of [`encoded_shards_decode`](super::encoded_shards_decode).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct EncodedShardsDecode {
    /// The configuration.
    pub(crate) params: Params,
    /// The data encoded.
    pub(crate) data: Vec<u8>,
    /// The indices of the shards checked and decoded, in the order given.
    pub(crate) indices: Vec<u16>,
}

/// The input of [`decodes_agree`](super::decodes_agree) and
/// [`decoding_is_all_or_nothing`](super::decoding_is_all_or_nothing): two sets of shards
/// checked against one commitment.
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct TwoDecodes<P> {
    /// The configuration.
    pub(crate) params: Params,
    /// The commitment both sets are checked against.
    pub(crate) root: Digest,
    /// The first set.
    pub(crate) a: Shards<P>,
    /// The second set.
    pub(crate) b: Shards<P>,
}

/// The input of [`decode_commits_canonically`](super::decode_commits_canonically).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct DecodeCommitsCanonically<P> {
    /// The configuration.
    pub(crate) params: Params,
    /// The commitment the shards are checked against.
    pub(crate) root: Digest,
    /// The shards.
    pub(crate) chunks: Shards<P>,
}

/// The input of [`forged_codeword_fails`](super::forged_codeword_fails).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct ForgedCodewordFails {
    /// The configuration.
    pub(crate) params: Params,
    /// The values the encoder commits to.
    pub(crate) values: Codeword,
    /// The indices of the values opened, checked and decoded.
    pub(crate) indices: Vec<u16>,
}

/// The input of [`decode_rejects_other_commitments`](super::decode_rejects_other_commitments).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct DecodeRejectsOtherCommitments {
    /// The configuration.
    pub(crate) params: Params,
    /// The commitment decoded under.
    pub(crate) root: Digest,
    /// Any checked shards, each with the commitment it was checked against.
    pub(crate) chunks: Vec<CheckedShard>,
}

/// The input of [`check_binds`](super::check_binds).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct CheckBinds<P> {
    /// The number of shards.
    pub(crate) total: u16,
    /// The commitment both shards are checked against.
    pub(crate) root: Digest,
    /// The index both shards are checked at.
    pub(crate) index: u16,
    /// The first shard.
    pub(crate) a: Chunk<Vec<u8>, P>,
    /// The second shard.
    pub(crate) b: Chunk<Vec<u8>, P>,
}

/// The input of [`decode_ignores_order`](super::decode_ignores_order).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct DecodeIgnoresOrder {
    /// The configuration.
    pub(crate) params: Params,
    /// The commitment decoded under.
    pub(crate) root: Digest,
    /// Any checked shards.
    pub(crate) chunks: Vec<CheckedShard>,
    /// The position of one shard exchanged for the second decode.
    pub(crate) i: usize,
    /// The position of the shard it is exchanged with.
    pub(crate) j: usize,
}

/// The input of [`decode_rejects_duplicates`](super::decode_rejects_duplicates).
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub(crate) struct DecodeRejectsDuplicates {
    /// The configuration.
    pub(crate) params: Params,
    /// The commitment decoded under.
    pub(crate) root: Digest,
    /// Any checked shards.
    pub(crate) chunks: Vec<CheckedShard>,
    /// The position of one shard of a repeated index.
    pub(crate) i: usize,
    /// The position of another shard of that index.
    pub(crate) j: usize,
}

/// The input of [`check_matches_rules`](super::check_matches_rules): a configuration, and a
/// chunk an adversary hands out with the commitment and the index it is checked at.
#[cfg_attr(
    feature = "arbitrary",
    derive(arbitrary::Arbitrary),
    arbitrary(bound = "D: commonware_cryptography::Digest + for<'a> arbitrary::Arbitrary<'a>")
)]
pub(crate) struct CheckMatchesRules<D: commonware_cryptography::Digest> {
    /// The configuration.
    pub(crate) config: crate::Config,
    /// The commitment checked against.
    pub(crate) commitment: D,
    /// The index the chunk is requested at.
    pub(crate) index: u16,
    /// The chunk.
    pub(crate) chunk: super::super::super::Chunk<D>,
}
