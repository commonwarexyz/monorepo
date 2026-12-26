//! Runs the claims under a fuzzer on production's hash (SHA-256), commitment (the BMT) and codec
//! (tables of Reed-Solomon codewords), and compares the model's decode with production's.
//!
//! [`fuzz`] builds an honest encoding and a forged one from the fuzzer's bytes, runs every claim
//! on inputs built from them through [`check`], and compares the model's decode with
//! production's. With the `arbitrary` feature it also runs [`check`] on an arbitrary [`Claim`].

use super::{
    super::{CheckedChunk, Chunk as ProductionChunk, decode as production_decode},
    claims::{self, inputs},
    environment::{
        harness::{CheckedShard, check_all},
        model::{Commitment, Digest, Model, code::mds},
        rules::{self, Chunk},
    },
};
use crate::formal_hash::Hash;
use arbitrary::Unstructured;
use commonware_cryptography::{
    Hasher as _, Sha256,
    reed_solomon::{Decoder, Encoder},
    sha256::Digest as Sha256Digest,
};
use commonware_parallel::Sequential;
use commonware_storage::bmt::{self, Builder};

/// SHA-256 over a shard.
pub struct Sha;

impl Hash<Vec<u8>> for Sha {
    type Digest = Digest;

    fn hash(&self, shard: &Vec<u8>) -> Digest {
        Sha256::hash(&[shard.as_slice()]).0
    }
}

/// Production's BMT over SHA-256.
pub struct Bmt;

impl Commitment for Bmt {
    type Tree = bmt::Tree<Sha256Digest>;
    type Proof = Proof;

    fn build(&self, digests: &[Digest]) -> Self::Tree {
        let mut builder = Builder::<Sha256>::new(digests.len());
        for digest in digests {
            builder.add(&Sha256Digest(*digest));
        }
        builder.build()
    }

    fn root(&self, tree: &Self::Tree) -> Digest {
        tree.root().0
    }

    fn prove(&self, tree: &Self::Tree, index: u32) -> Option<Self::Proof> {
        tree.proof(index).ok()
    }

    fn leaves(&self, proof: &Self::Proof) -> u32 {
        proof.leaf_count
    }

    fn verify(&self, proof: &Self::Proof, index: u32, digest: &Digest, root: &Digest) -> bool {
        proof
            .verify_element_inclusion::<Sha256>(index, &Sha256Digest(*digest), &Sha256Digest(*root))
            .is_ok()
    }
}

/// An opening of production's BMT.
pub type Proof = bmt::Proof<Sha256Digest>;

/// The model on production's hash and commitment, over a table of production's codewords.
pub type ProductionModel = Model<Sha, Bmt>;

/// A shard with its opening in production's BMT.
pub(crate) type ProductionShard = Chunk<Vec<u8>, Proof>;

#[cfg(feature = "arbitrary")]
impl<'a, P: arbitrary::Arbitrary<'a>> arbitrary::Arbitrary<'a> for Chunk<Vec<u8>, P> {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            shard: u.arbitrary()?,
            index: u.arbitrary()?,
            proof: u.arbitrary()?,
        })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for CheckedShard {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            root: u.arbitrary()?,
            shard: u.arbitrary()?,
            index: u.arbitrary()?,
            digest: u.arbitrary()?,
        })
    }
}

/// A claim with its input, one variant per input of [`inputs`].
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub enum Claim {
    /// [`claims::encoded_shards_check`].
    EncodedShardsCheck(inputs::EncodedShardsCheck),
    /// [`claims::encoded_shards_decode`].
    EncodedShardsDecode(inputs::EncodedShardsDecode),
    /// [`claims::decodes_agree`] and [`claims::decoding_is_all_or_nothing`].
    TwoDecodes(inputs::TwoDecodes<Proof>),
    /// [`claims::decode_commits_canonically`].
    DecodeCommitsCanonically(inputs::DecodeCommitsCanonically<Proof>),
    /// [`claims::forged_codeword_fails`].
    ForgedCodewordFails(inputs::ForgedCodewordFails),
    /// [`claims::decode_rejects_other_commitments`].
    DecodeRejectsOtherCommitments(inputs::DecodeRejectsOtherCommitments),
    /// [`claims::check_binds`].
    CheckBinds(inputs::CheckBinds<Proof>),
    /// [`claims::decode_ignores_order`].
    DecodeIgnoresOrder(inputs::DecodeIgnoresOrder),
    /// [`claims::decode_rejects_duplicates`].
    DecodeRejectsDuplicates(inputs::DecodeRejectsDuplicates),
    /// [`claims::check_matches_rules`].
    CheckMatchesRules(inputs::CheckMatchesRules<Sha256Digest>),
}

/// Whether the claims of `claim` hold on `model`.
pub fn check(model: &ProductionModel, claim: &Claim) -> bool {
    match claim {
        Claim::EncodedShardsCheck(input) => claims::encoded_shards_check(model, input),
        Claim::EncodedShardsDecode(input) => claims::encoded_shards_decode(model, input),
        Claim::TwoDecodes(input) => {
            claims::decodes_agree(model, input) && claims::decoding_is_all_or_nothing(model, input)
        }
        Claim::DecodeCommitsCanonically(input) => claims::decode_commits_canonically(model, input),
        Claim::ForgedCodewordFails(input) => claims::forged_codeword_fails(model, input),
        Claim::DecodeRejectsOtherCommitments(input) => {
            claims::decode_rejects_other_commitments(model, input)
        }
        Claim::CheckBinds(input) => claims::check_binds(model, input),
        Claim::DecodeIgnoresOrder(input) => claims::decode_ignores_order(model, input),
        Claim::DecodeRejectsDuplicates(input) => claims::decode_rejects_duplicates(model, input),
        Claim::CheckMatchesRules(input) => claims::check_matches_rules::<Sha256>(input),
    }
}

/// The configurations `(total, min)` the fuzzer and the tests encode with.
pub(crate) const CONFIGS: [(u16, u16); 5] = [(2, 1), (4, 2), (5, 3), (6, 2), (7, 4)];

/// The configuration of `total` shards, any `min` of which suffice.
pub(crate) const fn params(total: u16, min: u16) -> inputs::Params {
    inputs::Params { total, min }
}

/// The recovery shards production's codec gives `originals`.
fn recovery(m: usize, originals: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut encoder = Encoder::new(originals.len(), m, originals[0].len()).unwrap();
    for original in originals {
        encoder.add_original_shard(original).unwrap();
    }
    let result = encoder.encode().unwrap();
    result.recovery_iter().map(<[u8]>::to_vec).collect()
}

/// The canonical codeword of `data`, computed by production's codec.
pub(crate) fn codeword(total: u16, min: u16, data: &[u8]) -> Vec<Vec<u8>> {
    let (k, m) = (usize::from(min), usize::from(total - min));
    let shard_len = rules::canonical_shard_len(data.len(), k);
    let padded = rules::prepare_data(data, k, shard_len);
    let originals = padded.chunks_exact(shard_len).collect::<Vec<_>>();
    let recoveries = recovery(m, &originals);
    originals
        .into_iter()
        .map(<[u8]>::to_vec)
        .chain(recoveries)
        .collect()
}

/// The codeword production's codec recovers from the positions of `values` in `subset`.
fn interpolate(values: &[Vec<u8>], k: usize, subset: &[usize]) -> Vec<Vec<u8>> {
    let m = values.len() - k;
    let mut decoder = Decoder::new(k, m, values[0].len()).unwrap();
    let mut originals = vec![None; k];
    for &i in subset {
        if i < k {
            decoder.add_original_shard(i, &values[i]).unwrap();
            originals[i] = Some(values[i].clone());
        } else {
            decoder.add_recovery_shard(i - k, &values[i]).unwrap();
        }
    }
    if let Some(result) = decoder.decode().unwrap() {
        for (i, shard) in result.original_iter() {
            originals[i] = Some(shard.to_vec());
        }
    }
    let originals = originals
        .into_iter()
        .map(Option::unwrap)
        .collect::<Vec<_>>();
    let recoveries = recovery(m, &originals.iter().map(Vec::as_slice).collect::<Vec<_>>());
    originals.into_iter().chain(recoveries).collect()
}

/// Every subset of `0..n` of size `size`, in increasing order.
pub(crate) fn subsets(n: usize, size: usize) -> Vec<Vec<usize>> {
    (0u32..1 << n)
        .filter(|mask| mask.count_ones() as usize == size)
        .map(|mask| (0..n).filter(|i| mask & (1 << i) != 0).collect())
        .collect()
}

/// A table of every codeword production recovers from `k` positions of one of `words`.
pub(crate) fn table(words: &[Vec<Vec<u8>>], k: usize) -> ProductionModel {
    let mut all = Vec::new();
    for word in words {
        for subset in subsets(word.len(), k) {
            let interpolated = interpolate(word, k, &subset);
            if !all.contains(&interpolated) {
                all.push(interpolated);
            }
        }
    }
    Model {
        words: all,
        hasher: Sha,
        commitment: Bmt,
    }
}

/// The commitment to `values` and their chunks.
pub(crate) fn commit(values: &[Vec<u8>]) -> (Digest, Vec<ProductionShard>) {
    let digests = values
        .iter()
        .map(|value| Sha.hash(value))
        .collect::<Vec<_>>();
    let tree = Bmt.build(&digests);
    let chunks = values
        .iter()
        .enumerate()
        .map(|(i, value)| Chunk {
            shard: value.clone(),
            index: i as u16,
            proof: Bmt.prove(&tree, i as u32).unwrap(),
        })
        .collect();
    (Bmt.root(&tree), chunks)
}

/// The chunks of `chunks` at `indices`, in that order.
pub(crate) fn select(chunks: &[ProductionShard], indices: &[usize]) -> Vec<ProductionShard> {
    indices
        .iter()
        .map(|&i| Chunk {
            shard: chunks[i].shard.clone(),
            index: chunks[i].index,
            proof: chunks[i].proof.clone(),
        })
        .collect()
}

/// `chunks`, each checked against `root` at its own index.
pub(crate) fn checked(
    model: &ProductionModel,
    total: u16,
    root: &Digest,
    chunks: &[ProductionShard],
) -> Vec<CheckedShard> {
    check_all(model, total, root, chunks).expect("chunks must check")
}

/// Production's decode of `indices` of `values`, committed with production's BMT.
pub(crate) fn decode_with_production(
    total: u16,
    min: u16,
    values: &[Vec<u8>],
    indices: &[usize],
) -> Option<Vec<u8>> {
    let (root, chunks) = commit(values);
    let checked = indices
        .iter()
        .map(|&i| {
            let chunk = &chunks[i];
            let chunk =
                ProductionChunk::new(chunk.shard.clone().into(), chunk.index, chunk.proof.clone());
            <crate::ReedSolomon<Sha256> as crate::Scheme>::check(
                &crate::Config {
                    minimum_shards: min.try_into().unwrap(),
                    extra_shards: (total - min).try_into().unwrap(),
                },
                &Sha256Digest(root),
                i as u16,
                &chunk,
                &Sequential,
            )
            .unwrap()
        })
        .collect::<Vec<CheckedChunk<Sha256>>>();
    let config = crate::Config {
        minimum_shards: min.try_into().unwrap(),
        extra_shards: (total - min).try_into().unwrap(),
    };
    production_decode::<Sha256, _>(&config, &Sha256Digest(root), checked.iter(), &Sequential).ok()
}

/// `values` with the first byte at `position` flipped.
pub(crate) fn tamper(values: &[Vec<u8>], position: usize) -> Vec<Vec<u8>> {
    let mut values = values.to_vec();
    values[position][0] ^= 1;
    values
}

/// The input of every claim, built from the encoding of `data`, from `forged` (that encoding or
/// a tampered copy of it), and from the shards of `forged` at `set`, at least `min` distinct
/// positions.
pub(crate) fn honest_claims(
    model: &ProductionModel,
    total: u16,
    min: u16,
    data: &[u8],
    forged: &[Vec<u8>],
    set: &[usize],
) -> Vec<Claim> {
    let k = usize::from(min);
    let indices = set.iter().map(|&i| i as u16).collect::<Vec<_>>();
    let (root, chunks) = commit(forged);
    let mut claims = vec![
        Claim::EncodedShardsCheck(inputs::EncodedShardsCheck {
            params: params(total, min),
            data: data.to_vec(),
        }),
        Claim::EncodedShardsDecode(inputs::EncodedShardsDecode {
            params: params(total, min),
            data: data.to_vec(),
            indices: indices.clone(),
        }),
        Claim::ForgedCodewordFails(inputs::ForgedCodewordFails {
            params: params(total, min),
            values: forged.to_vec(),
            indices,
        }),
        Claim::DecodeCommitsCanonically(inputs::DecodeCommitsCanonically {
            params: params(total, min),
            root,
            chunks: select(&chunks, set),
        }),
        Claim::TwoDecodes(inputs::TwoDecodes {
            params: params(total, min),
            root,
            a: select(&chunks, set),
            b: select(&chunks, &set[..k]),
        }),
        Claim::CheckBinds(inputs::CheckBinds {
            total,
            root,
            index: chunks[set[0]].index,
            a: select(&chunks, &set[..1]).remove(0),
            b: select(&chunks, &set[set.len() - 1..]).remove(0),
        }),
    ];

    // The checked shards with the first replaced by a shard of another encoding, checked against
    // its own commitment.
    let mut other = data.to_vec();
    other.push(0);
    let (other_root, other_chunks) = commit(&codeword(total, min, &other));
    let mut mixed = checked(model, total, &root, &select(&chunks, set));
    mixed[0] = checked(model, total, &other_root, &select(&other_chunks, &set[..1])).remove(0);
    claims.push(Claim::DecodeRejectsOtherCommitments(
        inputs::DecodeRejectsOtherCommitments {
            params: params(total, min),
            root,
            chunks: mixed,
        },
    ));

    // The checked shards, with the first and last exchanged and with one repeated.
    let checked = checked(model, total, &root, &select(&chunks, set));
    claims.push(Claim::DecodeIgnoresOrder(inputs::DecodeIgnoresOrder {
        params: params(total, min),
        root,
        chunks: checked.clone(),
        i: 0,
        j: checked.len() - 1,
    }));
    let mut repeated = checked.clone();
    repeated.push(checked[0].clone());
    claims.push(Claim::DecodeRejectsDuplicates(
        inputs::DecodeRejectsDuplicates {
            params: params(total, min),
            root,
            j: repeated.len() - 1,
            chunks: repeated,
            i: 0,
        },
    ));

    // Each committed shard checked at every index.
    for chunk in &chunks {
        for index in 0..=total {
            claims.push(Claim::CheckMatchesRules(inputs::CheckMatchesRules {
                config: crate::Config {
                    minimum_shards: min.try_into().unwrap(),
                    extra_shards: (total - min).try_into().unwrap(),
                },
                commitment: Sha256Digest(root),
                index,
                chunk: ProductionChunk::new(
                    chunk.shard.clone().into(),
                    chunk.index,
                    chunk.proof.clone(),
                ),
            }));
        }
    }
    claims
}

/// The inputs of the claims that do not need an MDS code, built from the commitment to `values`
/// and its shards at `set`.
pub(crate) fn decode_claims(total: u16, min: u16, values: &[Vec<u8>], set: &[usize]) -> [Claim; 3] {
    let (root, chunks) = commit(values);
    [
        Claim::TwoDecodes(inputs::TwoDecodes {
            params: params(total, min),
            root,
            a: select(&chunks, set),
            b: select(&chunks, &set[..usize::from(min)]),
        }),
        Claim::DecodeCommitsCanonically(inputs::DecodeCommitsCanonically {
            params: params(total, min),
            root,
            chunks: select(&chunks, set),
        }),
        Claim::ForgedCodewordFails(inputs::ForgedCodewordFails {
            params: params(total, min),
            values: values.to_vec(),
            indices: set.iter().map(|&i| i as u16).collect(),
        }),
    ]
}

/// Runs every claim on an honest encoding and a forged one drawn from `u`, and compares the
/// model's decode of the forged shards with production's. Then runs the claims that do not need an
/// MDS code on a table of words that mix the shards of two encodings. With the `arbitrary` feature,
/// also runs an arbitrary `Claim` on the first model. Panics if a claim fails or the decodes
/// differ.
pub fn fuzz(u: &mut Unstructured<'_>) -> arbitrary::Result<()> {
    let (total, min) = CONFIGS[u.choose_index(CONFIGS.len())?];
    let (n, k) = (usize::from(total), usize::from(min));
    let len = u.int_in_range(0..=64)?;
    let data = u.bytes(len)?.to_vec();
    let honest = codeword(total, min, &data);
    let position = u.choose_index(n)?;
    let forged = if u.arbitrary()? {
        tamper(&honest, position)
    } else {
        honest.clone()
    };
    let model = table(&[honest.clone(), forged.clone()], k);
    let mut set = (0..n).collect::<Vec<_>>();
    let size = u.int_in_range(k..=n)?;
    for i in 0..size {
        let j = i + u.choose_index(n - i)?;
        set.swap(i, j);
    }
    set.truncate(size);
    assert!(mds(&model.words, n, k));
    for claim in honest_claims(&model, total, min, &data, &forged, &set) {
        assert!(check(&model, &claim));
    }

    // The model decodes the forged shards as production does.
    let (root, chunks) = commit(&forged);
    let checked = checked(&model, total, &root, &select(&chunks, &set));
    assert_eq!(
        rules::decode(&model, total, min, &root, &checked).ok(),
        decode_with_production(total, min, &forged, &set),
    );

    // Words of two encodings of one width, mixed position by position, are rarely an MDS code.
    let inverted = data.iter().map(|byte| !byte).collect::<Vec<_>>();
    let other = codeword(total, min, &inverted);
    let mut words = vec![honest.clone()];
    for _ in 0..2 {
        let mut word = honest.clone();
        for (shard, replacement) in word.iter_mut().zip(&other) {
            if u.arbitrary()? {
                shard.clone_from(replacement);
            }
        }
        words.push(word);
    }
    let mixed = Model {
        words,
        hasher: Sha,
        commitment: Bmt,
    };
    for values in &mixed.words {
        for claim in decode_claims(total, min, values, &set) {
            assert!(check(&mixed, &claim));
        }
    }

    #[cfg(feature = "arbitrary")]
    {
        let claim: Claim = u.arbitrary()?;
        assert!(check(&model, &claim));
    }
    Ok(())
}
