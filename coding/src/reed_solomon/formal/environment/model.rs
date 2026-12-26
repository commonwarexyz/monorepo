//! The instance of [`Backend`] that the claims run on.
//!
//! These are the assumptions the claims rest on, so an auditor reads all of this file.
//!
//! - Hashing is any [`Hash`] of the shared hash model `crate::formal_hash`, from shards to a
//!   32-byte [`Digest`]. It is not assumed collision resistant: a claim that needs two shards
//!   with one digest to be equal says so, and holds whenever the two shards it names do not
//!   collide.
//! - The commitment is any vector commitment [`Commitment`] over digests (production's BMT is
//!   one). Nothing is assumed about it: a claim that needs an opening to verify, or a root to
//!   bind its digests, says so and names the opening or the two digest vectors that would break
//!   it.
//! - The erasure code is a table of codewords, [`Model::words`], read as the set of codewords of
//!   a code over `n` shards. A word counts only if it has `n` shards; production checks their
//!   widths. Encoding the originals of a codeword returns its recovery shards, and recovering
//!   from `k` shards returns the first codeword through them; both fail when the table has no
//!   such codeword. The claims that promise that decoding succeeds assume the table is
//!   maximum distance separable ([`mds`](code::mds)): two codewords that agree on `k` positions
//!   agree everywhere. Those about a decode that succeeded assume less, that two codewords with the
//!   same originals agree everywhere ([`systematic`](code::systematic)). A table without that is not
//!   the graph of an encoder: encoding picks one of the two codewords, and recovery may return the
//!   other.
//!
//! Reed-Solomon over `GF(2^16)^(w/2)` is such a code for every shard width `w`: `k` positions
//! determine a codeword, and every `k` values lie on one, so every run of production's codec is
//! a run on the table of the codewords it touches. That this holds for
//! `commonware_cryptography::reed_solomon` is the algebraic assumption of these claims, and the tests
//! compare the table with production's codec. The formal module of that codec proves it for the
//! coders of both rates with the `Scalar` engine, not for the `Encoder` and `Decoder` that the
//! scheme uses.

use super::{super::super::Error, rules::Backend};
use crate::formal_hash::Hash;
use code::{passes_through, starts_with};

#[path = "model/code.rs"]
pub(crate) mod code;

/// A digest.
pub(crate) type Digest = [u8; 32];

/// A vector commitment over digests. Nothing is assumed about it.
pub(crate) trait Commitment {
    /// The structure built over a vector of digests.
    type Tree;
    /// An opening of one position.
    type Proof;

    /// The structure over `digests`.
    fn build(&self, digests: &[Digest]) -> Self::Tree;

    /// The commitment of `tree`.
    fn root(&self, tree: &Self::Tree) -> Digest;

    /// The opening of position `index` of `tree`, if any.
    fn prove(&self, tree: &Self::Tree, index: u32) -> Option<Self::Proof>;

    /// The number of positions `proof` claims.
    fn leaves(&self, proof: &Self::Proof) -> u32;

    /// Whether `proof` opens position `index` of `root` to `digest`.
    fn verify(&self, proof: &Self::Proof, index: u32, digest: &Digest, root: &Digest) -> bool;
}

/// The erasure code as a table of codewords, with a hash function and a vector commitment.
pub(crate) struct Model<H, C> {
    /// The codewords, each a vector of shards.
    pub(crate) words: Vec<Vec<Vec<u8>>>,
    pub(crate) hasher: H,
    pub(crate) commitment: C,
}

impl<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment> Backend for Model<H, C> {
    type Shard = Vec<u8>;
    type Digest = Digest;
    type Tree = C::Tree;
    type Proof = C::Proof;

    fn bytes<'a>(&self, shard: &'a Vec<u8>) -> &'a [u8] {
        shard
    }

    fn supports(&self, _k: usize, _m: usize) -> bool {
        true
    }

    fn split(&self, padded: Vec<u8>, k: usize, shard_len: usize) -> Vec<Vec<u8>> {
        let mut shards = Vec::new();
        let mut i = 0;
        while i < k {
            shards.push(padded[i * shard_len..(i + 1) * shard_len].to_vec());
            i += 1;
        }
        shards
    }

    fn encode(&self, k: usize, m: usize, originals: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, Error> {
        if originals.len() != k {
            return Err(Error::Inconsistent);
        }
        let mut w = 0;
        while w < self.words.len() {
            if self.words[w].len() == k + m && starts_with(&self.words[w], originals) {
                return Ok(self.words[w][k..].to_vec());
            }
            w += 1;
        }
        Err(Error::Inconsistent)
    }

    fn recover(
        &self,
        k: usize,
        m: usize,
        originals: &[(usize, Vec<u8>)],
        recoveries: &[(usize, Vec<u8>)],
    ) -> Result<Vec<Vec<u8>>, Error> {
        let mut w = 0;
        while w < self.words.len() {
            if self.words[w].len() == k + m
                && passes_through(&self.words[w], 0, originals)
                && passes_through(&self.words[w], k, recoveries)
            {
                return Ok(self.words[w].clone());
            }
            w += 1;
        }
        Err(Error::Inconsistent)
    }

    fn hash(&self, shard: &Vec<u8>) -> Digest {
        self.hasher.hash(shard)
    }

    fn hash_many(&self, shards: &[Vec<u8>]) -> Vec<Digest> {
        let mut digests = Vec::new();
        let mut i = 0;
        while i < shards.len() {
            digests.push(self.hasher.hash(&shards[i]));
            i += 1;
        }
        digests
    }

    fn same(&self, a: &Digest, b: &Digest) -> bool {
        a == b
    }

    fn build(&self, digests: &[Digest]) -> C::Tree {
        self.commitment.build(digests)
    }

    fn root(&self, tree: &C::Tree) -> Digest {
        self.commitment.root(tree)
    }

    fn prove(&self, tree: &C::Tree, index: u32) -> Option<C::Proof> {
        self.commitment.prove(tree, index)
    }

    fn leaves(&self, proof: &C::Proof) -> u32 {
        self.commitment.leaves(proof)
    }

    fn verify(&self, proof: &C::Proof, index: u32, digest: &Digest, root: &Digest) -> bool {
        self.commitment.verify(proof, index, digest, root)
    }
}
