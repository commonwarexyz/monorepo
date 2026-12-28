//! Production's hasher and vector commitment as a [`Backend`], on which [`rules::check`] states
//! what production's `check` does (`check_matches_rules`). It adds no assumption.
//!
//! [`rules::check`]: super::rules::check

use super::{super::super::Error, rules::Backend};
use bytes::Bytes;
use commonware_cryptography::{Digest as _, Hasher};
use commonware_parallel::Sequential;
use commonware_storage::bmt;
use core::marker::PhantomData;

/// Production's hasher `H` and binary Merkle tree. Checking a shard uses no erasure code and
/// builds no tree, so those operations fail.
pub(crate) struct Checker<H>(PhantomData<H>);

impl<H> Checker<H> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<H: Hasher> Backend for Checker<H> {
    type Shard = Bytes;
    type Digest = H::Digest;
    type Tree = ();
    type Proof = bmt::Proof<H::Digest>;

    fn bytes<'a>(&self, shard: &'a Bytes) -> &'a [u8] {
        shard
    }

    fn supports(&self, _: usize, _: usize) -> bool {
        false
    }

    fn split(&self, _: Vec<u8>, _: usize, _: usize) -> Vec<Bytes> {
        Vec::new()
    }

    fn encode(&self, _: usize, _: usize, _: &[Bytes]) -> Result<Vec<Bytes>, Error> {
        Err(Error::Inconsistent)
    }

    fn recover(
        &self,
        _: usize,
        _: usize,
        _: &[(usize, Bytes)],
        _: &[(usize, Bytes)],
    ) -> Result<Vec<Bytes>, Error> {
        Err(Error::Inconsistent)
    }

    fn hash(&self, shard: &Bytes) -> H::Digest {
        H::hash_across(&[shard], &Sequential)
    }

    fn hash_many(&self, _: &[Bytes]) -> Vec<H::Digest> {
        Vec::new()
    }

    fn same(&self, a: &H::Digest, b: &H::Digest) -> bool {
        a == b
    }

    fn build(&self, _: &[H::Digest]) {}

    fn root(&self, _: &()) -> H::Digest {
        H::Digest::EMPTY
    }

    fn prove(&self, _: &(), _: u32) -> Option<bmt::Proof<H::Digest>> {
        None
    }

    fn leaves(&self, proof: &bmt::Proof<H::Digest>) -> u32 {
        proof.leaf_count
    }

    fn verify(
        &self,
        proof: &bmt::Proof<H::Digest>,
        index: u32,
        digest: &H::Digest,
        root: &H::Digest,
    ) -> bool {
        proof
            .verify_element_inclusion::<H>(index, digest, root)
            .is_ok()
    }
}
