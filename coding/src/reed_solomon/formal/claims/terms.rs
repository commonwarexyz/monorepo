//! What the claims are stated in.

use super::super::{
    super::Error,
    environment::{
        harness::{CheckedShard, shards_of},
        model::{Commitment, Digest, Model},
        rules::{Backend, Chunk, MAX_DATA, check, codeword_fits, encode},
    },
};
use crate::formal_hash::{Hash, collides};
use commonware_cryptography::reed_solomon::Error as RsError;

/// Whether `0 < min < total`, which every configuration satisfies.
pub(crate) const fn valid(total: u16, min: u16) -> bool {
    min > 0 && total > min
}

/// Two different shards with one digest.
pub(crate) fn hash_collision<H: Hash<Vec<u8>, Digest = Digest>, C>(
    model: &Model<H, C>,
    a: &Vec<u8>,
    b: &Vec<u8>,
) -> bool {
    a != b && collides(&model.hasher, a, b)
}

/// Whether `chunk`'s opening claims `total` positions and opens its index of `root` to the
/// digest of its shard.
pub(crate) fn opens<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    root: &Digest,
    chunk: &Chunk<Vec<u8>, C::Proof>,
) -> bool {
    model.commitment.leaves(&chunk.proof) == total as u32
        && model.commitment.verify(
            &chunk.proof,
            chunk.index as u32,
            &model.hasher.hash(&chunk.shard),
            root,
        )
}

/// Whether each of `chunks` is at its own index and, if the commitment accepts the opening it
/// carries ([`opens`]), passes `check` there with its own bytes, digest, commitment and index.
pub(crate) fn each_checks<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    root: &Digest,
    chunks: &[Chunk<Vec<u8>, C::Proof>],
) -> bool {
    let mut i = 0;
    while i < chunks.len() {
        if !checks_at(model, total, root, i, &chunks[i]) {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `chunk` is at index `i` and, if the commitment accepts its opening, passes
/// `check` there with its own bytes, digest, commitment and index.
fn checks_at<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    root: &Digest,
    i: usize,
    chunk: &Chunk<Vec<u8>, C::Proof>,
) -> bool {
    if chunk.index as usize != i {
        return false;
    }
    if !opens(model, total, root, chunk) {
        return true;
    }
    match check(
        model,
        total,
        root,
        i as u16,
        &chunk.shard,
        chunk.index,
        &chunk.proof,
    ) {
        Ok(checked) => {
            checked.shard == chunk.shard
                && checked.digest == model.hasher.hash(&chunk.shard)
                && checked.root == *root
                && checked.index == chunk.index
        }
        Err(_) => false,
    }
}

/// Whether encoding `data` fails because the commitment has no opening for one of its
/// positions.
pub(crate) fn unopened<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    min: u16,
    data: &[u8],
) -> bool {
    match encode(model, total, min, data) {
        Err(Error::InvalidProof) => true,
        _ => false,
    }
}

/// Two different digest vectors with one commitment.
pub(crate) fn root_collision<H, C: Commitment>(
    model: &Model<H, C>,
    a: &[Digest],
    b: &[Digest],
) -> bool {
    a != b
        && model.commitment.root(&model.commitment.build(a))
            == model.commitment.root(&model.commitment.build(b))
}

/// A position at which `a` and `b` hold two different shards with one digest.
pub(crate) fn shards_collide<H: Hash<Vec<u8>, Digest = Digest>, C>(
    model: &Model<H, C>,
    a: &[Vec<u8>],
    b: &[Vec<u8>],
) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len() {
        if hash_collision(model, &a[i], &b[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether the shards of the encoding of `data` are `values`, or collide with them: the
/// digest vectors differ but have one commitment, or a position holds two different shards
/// with one digest. Also holds when the encoding is [`unopened`].
pub(crate) fn collide_with<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    min: u16,
    data: &[u8],
    values: &[Vec<u8>],
) -> bool {
    match encode(model, total, min, data) {
        Ok((_, chunks)) => {
            let shards = shards_of(&chunks);
            shards[..] == values[..]
                || root_collision(model, &model.hash_many(&shards), &model.hash_many(values))
                || shards_collide(model, &shards, values)
        }
        Err(Error::InvalidProof) => true,
        Err(_) => false,
    }
}

/// Whether the encodings of `x` and `y` are equal or collide: their digest vectors differ but
/// have one commitment, or a position holds two different shards with one digest. Also holds
/// when either encoding is [`unopened`].
pub(crate) fn collide<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    min: u16,
    x: &[u8],
    y: &[u8],
) -> bool {
    if unopened(model, total, min, x) {
        return true;
    }
    match encode(model, total, min, y) {
        Ok((_, chunks)) => collide_with(model, total, min, x, &shards_of(&chunks)),
        Err(Error::InvalidProof) => true,
        Err(_) => false,
    }
}

/// Whether one of `chunks` breaks the binding of `root` to the encoding of `data`: `root` is
/// the commitment to that encoding's digests and the chunk's opening verifies for another
/// digest at its index, or the chunk's shard differs from that encoding's but has its
/// digest. Also holds when the encoding is [`unopened`].
pub(crate) fn binding_broken<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    total: u16,
    min: u16,
    root: &Digest,
    data: &[u8],
    chunks: &[Chunk<Vec<u8>, C::Proof>],
) -> bool {
    let shards = match encode(model, total, min, data) {
        Ok((_, encoded)) => shards_of(&encoded),
        Err(Error::InvalidProof) => return true,
        Err(_) => return false,
    };
    let digests = model.hash_many(&shards);
    let committed = model.commitment.root(&model.commitment.build(&digests)) == *root;
    let mut i = 0;
    while i < chunks.len() {
        if breaks(model, root, committed, &shards, &digests, &chunks[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether `chunk` opens `root`, the commitment to `digests` if `committed`, to another
/// digest than `digests` has at its index, or its shard differs from `shards`' there but
/// has its digest.
fn breaks<H: Hash<Vec<u8>, Digest = Digest>, C: Commitment>(
    model: &Model<H, C>,
    root: &Digest,
    committed: bool,
    shards: &[Vec<u8>],
    digests: &[Digest],
    chunk: &Chunk<Vec<u8>, C::Proof>,
) -> bool {
    let index = chunk.index as usize;
    if index >= shards.len() || index >= digests.len() {
        return false;
    }
    let digest = model.hasher.hash(&chunk.shard);
    if digest != digests[index] {
        committed
            && model
                .commitment
                .verify(&chunk.proof, index as u32, &digest, root)
    } else {
        chunk.shard != shards[index]
    }
}

/// The number of `chunks` checked against a commitment that `env` does not judge the same as
/// `root`.
pub(crate) fn foreign<B: Backend<Shard = Vec<u8>, Digest = Digest>>(
    env: &B,
    root: &Digest,
    chunks: &[CheckedShard],
) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i < chunks.len() {
        if !env.same(&chunks[i].root, root) {
            count += 1;
        }
        i += 1;
    }
    count
}

/// Whether decode rejects `chunks` before it indexes them by position: the first is wider
/// than any encoding produces, or one was checked against another commitment, has another
/// width than the first, or has an index out of range, each as `env` judges it.
pub(crate) fn rejects_before_slots<B: Backend<Shard = Vec<u8>, Digest = Digest>>(
    env: &B,
    total: u16,
    root: &Digest,
    chunks: &[CheckedShard],
) -> bool {
    if chunks.is_empty() {
        return true;
    }
    let width = env.bytes(&chunks[0].shard).len();
    if width > MAX_DATA || !codeword_fits(total as usize, width) {
        return true;
    }
    let mut i = 0;
    while i < chunks.len() {
        if rejected(env, total, root, width, &chunks[i]) {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether `chunk` was checked against a commitment `env` does not judge the same as `root`,
/// its bytes are not `width` long, or its index is out of range.
fn rejected<B: Backend<Shard = Vec<u8>, Digest = Digest>>(
    env: &B,
    total: u16,
    root: &Digest,
    width: usize,
    chunk: &CheckedShard,
) -> bool {
    !env.same(&chunk.root, root) || env.bytes(&chunk.shard).len() != width || chunk.index >= total
}

/// Whether `a` and `b` are the same reason to reject a shard.
pub(crate) const fn same_rejection(a: &Error, b: &Error) -> bool {
    match (a, b) {
        (Error::InvalidIndex(a), Error::InvalidIndex(b)) => *a == *b,
        (
            Error::ReedSolomon(RsError::InvalidShardSize { shard_bytes: a }),
            Error::ReedSolomon(RsError::InvalidShardSize { shard_bytes: b }),
        ) => *a == *b,
        (Error::InvalidProof, Error::InvalidProof) => true,
        _ => false,
    }
}

/// Whether two digests have the same bytes. It does not use the digest's own equality, which an
/// arbitrary implementation of the trait may define in any way.
pub(crate) fn same_digest<D: commonware_cryptography::Digest>(a: &D, b: &D) -> bool {
    let (a, b): (&[u8], &[u8]) = (a.as_ref(), b.as_ref());
    a == b
}
