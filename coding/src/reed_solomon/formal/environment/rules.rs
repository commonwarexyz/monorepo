//! Encoding, checking and decoding of the Reed-Solomon scheme, over an abstract erasure code and
//! vector commitment.
//!
//! The functions here fix the payload layout, which shards a decode trusts, recomputes or
//! compares, and what it checks against the commitment, and in which order.
//!
//! This is a model of production's `reed_solomon.rs`, which does not call it. The claim
//! `check_matches_rules` proves that production's `check` does what [`check`] does. The tests and
//! the fuzzer compare [`encode`] and [`decode`] with production's, which is not proved.

// Explicit loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::collapsible_if,
    clippy::manual_is_multiple_of,
    clippy::missing_const_for_fn,
    clippy::type_complexity
)]

use super::super::super::Error;
use bytes::Buf;
use commonware_cryptography::reed_solomon::Error as RsError;
use commonware_utils::MAX_ALLOCATION_BYTES;

/// Bytes of the big-endian length prefix that precedes the payload.
pub(crate) const PREFIX: usize = 4;

/// Largest payload length, and largest shard width, that encoding accepts.
pub(crate) const MAX_DATA: usize = u32::MAX as usize;

/// The erasure code and the vector commitment the scheme runs on.
pub(crate) trait Backend {
    /// A shard of a codeword.
    type Shard: Clone;
    /// A shard digest, and a commitment to a vector of them.
    type Digest: Copy;
    /// A commitment structure built over a vector of digests.
    type Tree;
    /// An opening of one position of a commitment.
    type Proof;

    /// The bytes of `shard`.
    fn bytes<'a>(&self, shard: &'a Self::Shard) -> &'a [u8];

    /// Whether the code supports `k` original and `m` recovery shards.
    fn supports(&self, k: usize, m: usize) -> bool;

    /// Split `padded`, `k` shards of `shard_len` bytes each, into its `k` shards.
    fn split(&self, padded: Vec<u8>, k: usize, shard_len: usize) -> Vec<Self::Shard>;

    /// The `m` recovery shards of the codeword whose `k` original shards are `originals`.
    fn encode(
        &self,
        k: usize,
        m: usize,
        originals: &[Self::Shard],
    ) -> Result<Vec<Self::Shard>, Error>;

    /// The `k + m` shards of the codeword through exactly `k` shards: `originals` at original
    /// positions and `recoveries` at recovery positions, each with its position in its group.
    fn recover(
        &self,
        k: usize,
        m: usize,
        originals: &[(usize, Self::Shard)],
        recoveries: &[(usize, Self::Shard)],
    ) -> Result<Vec<Self::Shard>, Error>;

    /// The digest of `shard`.
    fn hash(&self, shard: &Self::Shard) -> Self::Digest;

    /// The digest of each of `shards`, in order.
    fn hash_many(&self, shards: &[Self::Shard]) -> Vec<Self::Digest>;

    /// Whether two digests are equal.
    fn same(&self, a: &Self::Digest, b: &Self::Digest) -> bool;

    /// The commitment structure over `digests`.
    fn build(&self, digests: &[Self::Digest]) -> Self::Tree;

    /// The commitment of `tree`.
    fn root(&self, tree: &Self::Tree) -> Self::Digest;

    /// The opening of position `index` of `tree`, if it has one.
    fn prove(&self, tree: &Self::Tree, index: u32) -> Option<Self::Proof>;

    /// The number of positions `proof` claims its commitment has.
    fn leaves(&self, proof: &Self::Proof) -> u32;

    /// Whether `proof` opens position `index` of `root` to `digest`.
    fn verify(
        &self,
        proof: &Self::Proof,
        index: u32,
        digest: &Self::Digest,
        root: &Self::Digest,
    ) -> bool;
}

/// A shard with its index and its opening against the commitment.
pub(crate) struct Chunk<S, P> {
    pub(crate) shard: S,
    pub(crate) index: u16,
    pub(crate) proof: P,
}

/// A shard that has been checked against `root`, with the digest the check computed.
#[derive(Clone)]
pub(crate) struct Checked<D, S> {
    pub(crate) root: D,
    pub(crate) shard: S,
    pub(crate) index: u16,
    pub(crate) digest: D,
}

/// The canonical shard width for a payload of `data_len` bytes over `k` original shards.
///
/// Encoding prefixes the payload with its length, splits the result across `k` original shards,
/// and rounds up to an even width, as the Reed-Solomon implementation requires. Decode uses the
/// same calculation to reject commitments that decode to the same payload with another width.
pub(crate) const fn canonical_shard_len(data_len: usize, k: usize) -> usize {
    let prefixed = if data_len > usize::MAX - PREFIX {
        usize::MAX
    } else {
        data_len + PREFIX
    };
    let mut shard_len = prefixed / k;
    if prefixed % k != 0 {
        shard_len += 1;
    }
    if shard_len % 2 != 0 && shard_len < usize::MAX {
        shard_len += 1;
    }
    shard_len
}

/// Whether `n` shards of `shard_len` bytes fit in one allocation.
pub(crate) const fn codeword_fits(n: usize, shard_len: usize) -> bool {
    shard_len == 0 || n <= MAX_ALLOCATION_BYTES / shard_len
}

/// Validate the requested shard index, embedded index, proof leaf count, and shard width before
/// hashing.
///
/// Every codeword has a positive, even shard width. Decode relies on this for checked shards.
pub(crate) fn check_metadata<B: Backend>(
    env: &B,
    total: u16,
    index: u16,
    shard: &B::Shard,
    shard_index: u16,
    proof: &B::Proof,
) -> Result<(), Error> {
    if index >= total {
        return Err(Error::InvalidIndex(index));
    }
    let width = env.bytes(shard).len();
    if width == 0 || width % 2 != 0 {
        return Err(Error::ReedSolomon(RsError::InvalidShardSize {
            shard_bytes: width,
        }));
    }
    if env.leaves(proof) != total as u32 {
        return Err(Error::InvalidProof);
    }
    if shard_index != index {
        return Err(Error::InvalidIndex(shard_index));
    }
    Ok(())
}

/// Authenticate a shard whose metadata [`check_metadata`] accepted, given its digest, at its
/// requested position.
pub(crate) fn check_digest<B: Backend>(
    env: &B,
    commitment: &B::Digest,
    index: u16,
    shard: &B::Shard,
    proof: &B::Proof,
    digest: B::Digest,
) -> Result<Checked<B::Digest, B::Shard>, Error> {
    if !env.verify(proof, index as u32, &digest, commitment) {
        return Err(Error::InvalidProof);
    }
    Ok(Checked {
        root: *commitment,
        shard: shard.clone(),
        index,
        digest,
    })
}

/// Authenticate a shard at its requested position against `commitment`. The shard is hashed
/// only after its metadata is valid.
pub(crate) fn check<B: Backend>(
    env: &B,
    total: u16,
    commitment: &B::Digest,
    index: u16,
    shard: &B::Shard,
    shard_index: u16,
    proof: &B::Proof,
) -> Result<Checked<B::Digest, B::Shard>, Error> {
    check_metadata(env, total, index, shard, shard_index, proof)?;
    let digest = env.hash(shard);
    check_digest(env, commitment, index, shard, proof, digest)
}

/// `k` shards of `shard_len` bytes: the length prefix, the payload, and zero padding.
pub(crate) fn prepare_data<P: Buf>(mut data: P, k: usize, shard_len: usize) -> Vec<u8> {
    let data_len = data.remaining();
    let mut padded = vec![0u8; k * shard_len];
    padded[..PREFIX].copy_from_slice(&(data_len as u32).to_be_bytes());
    data.copy_to_slice(&mut padded[PREFIX..PREFIX + data_len]);
    padded
}

/// Encode `data` into `total` shards, any `min` of which recover it, and commit to them.
///
/// Returns the commitment and every shard with its opening.
///
/// # Panics
///
/// Panics unless `0 < min < total`.
#[allow(clippy::type_complexity)]
pub(crate) fn encode<B: Backend, P: Buf>(
    env: &B,
    total: u16,
    min: u16,
    data: P,
) -> Result<(B::Digest, Vec<Chunk<B::Shard, B::Proof>>), Error> {
    assert!(total > min);
    assert!(min > 0);
    let n = total as usize;
    let k = min as usize;
    let m = n - k;
    let data_len = data.remaining();
    if data_len > MAX_DATA {
        return Err(Error::InvalidDataLength(data_len));
    }

    // Reject unsupported shard counts before allocating any buffer. The buffers below are then
    // bounded by the shard counts and `data_len`.
    if !env.supports(k, m) {
        return Err(Error::ReedSolomon(RsError::UnsupportedShardCount {
            original_count: k,
            recovery_count: m,
        }));
    }

    // The shard width is the length prefix of every chunk on the wire, and the codeword is
    // `n` shards of that width, so both must be representable before anything is allocated.
    let shard_len = canonical_shard_len(data_len, k);
    if shard_len > MAX_DATA || !codeword_fits(n, shard_len) {
        return Err(Error::InvalidDataLength(data_len));
    }
    let padded = prepare_data(data, k, shard_len);
    let mut shards = env.split(padded, k, shard_len);
    if shards.len() != k {
        return Err(Error::Inconsistent);
    }
    let recoveries = env.encode(k, m, &shards)?;
    if recoveries.len() != m {
        return Err(Error::Inconsistent);
    }
    let mut j = 0;
    while j < m {
        shards.push(recoveries[j].clone());
        j += 1;
    }
    if !widths_are(env, &shards, n, shard_len) {
        return Err(Error::Inconsistent);
    }

    let digests = env.hash_many(&shards);
    if digests.len() != n {
        return Err(Error::Inconsistent);
    }
    let tree = env.build(&digests);
    let root = env.root(&tree);
    let mut chunks = Vec::new();
    let mut i = 0;
    while i < n {
        let proof = env.prove(&tree, i as u32).ok_or(Error::InvalidProof)?;
        chunks.push(Chunk {
            shard: shards[i].clone(),
            index: i as u16,
            proof,
        });
        i += 1;
    }
    Ok((root, chunks))
}

/// The byte at `position` of the concatenation of `shards`, each `shard_len` bytes wide.
fn byte_at<B: Backend>(env: &B, shards: &[B::Shard], shard_len: usize, position: usize) -> u8 {
    env.bytes(&shards[position / shard_len])[position % shard_len]
}

/// Whether every byte of `shard` from `from` on is zero.
fn zero_from(shard: &[u8], from: usize) -> bool {
    let mut p = from;
    while p < shard.len() {
        if shard[p] != 0 {
            return false;
        }
        p += 1;
    }
    true
}

/// Whether each of the first `k` shards of `word` is `shard_len` bytes wide.
fn widths_are<B: Backend>(env: &B, word: &[B::Shard], k: usize, shard_len: usize) -> bool {
    let mut i = 0;
    while i < k {
        if env.bytes(&word[i]).len() != shard_len {
            return false;
        }
        i += 1;
    }
    true
}

/// Copy bytes `PREFIX..end` of the concatenation of the first `k` shards of `word`, each
/// `shard_len` bytes wide, if every byte after them is zero.
fn copy_payload<B: Backend>(
    env: &B,
    word: &[B::Shard],
    k: usize,
    shard_len: usize,
    end: usize,
) -> Option<Vec<u8>> {
    let mut data = Vec::with_capacity(end - PREFIX);
    let mut i = 0;
    while i < k {
        let shard = env.bytes(&word[i]);
        let start = i * shard_len;
        let from = if start >= PREFIX {
            0
        } else if PREFIX - start < shard_len {
            PREFIX - start
        } else {
            shard_len
        };
        let to = if start >= end {
            0
        } else if end - start < shard_len {
            end - start
        } else {
            shard_len
        };
        if !zero_from(shard, to) {
            return None;
        }
        data.extend_from_slice(&shard[from..to]);
        i += 1;
    }
    Some(data)
}

/// Validate that every shard of `word` is `shard_len` bytes wide, and the length prefix, zero
/// padding, and canonical width of its first `k` shards, and copy out their payload.
///
/// Requires `k * shard_len` not to overflow, which decode ensures with [`codeword_fits`].
pub(crate) fn extract_data<B: Backend>(
    env: &B,
    word: &[B::Shard],
    k: usize,
    shard_len: usize,
) -> Result<Vec<u8>, Error> {
    if !widths_are(env, word, word.len(), shard_len) {
        return Err(Error::Inconsistent);
    }
    let total_len = k * shard_len;
    if total_len < PREFIX {
        return Err(Error::Inconsistent);
    }

    // Read the length prefix, which may span shards.
    let data_len = u32::from_be_bytes([
        byte_at(env, word, shard_len, 0),
        byte_at(env, word, shard_len, 1),
        byte_at(env, word, shard_len, 2),
        byte_at(env, word, shard_len, 3),
    ]) as usize;
    if data_len > total_len - PREFIX {
        return Err(Error::Inconsistent);
    }
    if canonical_shard_len(data_len, k) != shard_len {
        return Err(Error::Inconsistent);
    }
    copy_payload(env, word, k, shard_len, PREFIX + data_len).ok_or(Error::Inconsistent)
}

/// For each position, which of `chunks` holds its shard. Rejects a shard checked against another
/// commitment, of another width, out of range, or at a position already taken.
fn collect<B: Backend>(
    env: &B,
    total: u16,
    root: &B::Digest,
    shard_len: usize,
    chunks: &[Checked<B::Digest, B::Shard>],
) -> Result<Vec<Option<usize>>, Error> {
    let mut slots = Vec::new();
    let mut i = 0;
    while i < total as usize {
        slots.push(None);
        i += 1;
    }
    let mut j = 0;
    while j < chunks.len() {
        let chunk = &chunks[j];
        if !env.same(&chunk.root, root) {
            return Err(Error::CommitmentMismatch);
        }

        // Every shard must share the first shard's width.
        if env.bytes(&chunk.shard).len() != shard_len {
            return Err(Error::Inconsistent);
        }
        if chunk.index >= total {
            return Err(Error::InvalidIndex(chunk.index));
        }
        let index = chunk.index as usize;
        match slots[index] {
            Some(_) => return Err(Error::DuplicateIndex(chunk.index)),
            None => slots[index] = Some(j),
        }
        j += 1;
    }
    Ok(slots)
}

/// With every original present: re-encode the recovery shards and compare the provided ones.
///
/// Returns the codeword and the digests already known for its positions.
#[allow(clippy::type_complexity)]
fn reencode<B: Backend>(
    env: &B,
    k: usize,
    m: usize,
    chunks: &[Checked<B::Digest, B::Shard>],
    slots: &[Option<usize>],
    provided: &[(usize, B::Shard)],
) -> Result<(Vec<B::Shard>, Vec<Option<B::Digest>>), Error> {
    let mut word = Vec::new();
    let mut i = 0;
    while i < k {
        word.push(provided[i].1.clone());
        i += 1;
    }
    let recoveries = env.encode(k, m, &word)?;
    if recoveries.len() != m {
        return Err(Error::Inconsistent);
    }

    // A provided recovery shard must be the canonical one before its digest is trusted.
    let mut j = 0;
    while j < m {
        let slot = slots[k + j];
        if let Some(c) = slot {
            if env.bytes(&chunks[c].shard) != env.bytes(&recoveries[j]) {
                return Err(Error::Inconsistent);
            }
        }
        word.push(recoveries[j].clone());
        j += 1;
    }
    let mut known = Vec::new();
    let mut i = 0;
    while i < k + m {
        let slot = slots[i];
        if let Some(c) = slot {
            known.push(Some(chunks[c].digest));
        } else {
            known.push(None);
        }
        i += 1;
    }
    Ok((word, known))
}

/// With an original missing: recover the codeword from the provided originals and the
/// lowest-indexed provided recovery shards, exactly `k` shards in all.
///
/// Surplus recovery shards are dropped with their digests, so the codeword rebuilds those
/// positions and the commitment check binds them. Returns the codeword and the digests already
/// known for its positions.
#[allow(clippy::type_complexity)]
fn reconstruct<B: Backend>(
    env: &B,
    k: usize,
    m: usize,
    chunks: &[Checked<B::Digest, B::Shard>],
    slots: &[Option<usize>],
    provided: &[(usize, B::Shard)],
) -> Result<(Vec<B::Shard>, Vec<Option<B::Digest>>), Error> {
    let keep = k - provided.len();
    let mut known = Vec::new();
    let mut i = 0;
    while i < k {
        let slot = slots[i];
        if let Some(c) = slot {
            known.push(Some(chunks[c].digest));
        } else {
            known.push(None);
        }
        i += 1;
    }
    let mut recoveries = Vec::new();
    let mut j = 0;
    while j < m {
        let slot = slots[k + j];
        if let Some(c) = slot {
            if recoveries.len() < keep {
                recoveries.push((j, chunks[c].shard.clone()));
                known.push(Some(chunks[c].digest));
            } else {
                known.push(None);
            }
        } else {
            known.push(None);
        }
        j += 1;
    }
    let word = env.recover(k, m, provided, &recoveries)?;
    if word.len() != k + m {
        return Err(Error::Inconsistent);
    }
    Ok((word, known))
}

/// Hash the positions of `word` whose digest is not `known` and check that the commitment over
/// every digest is `root`.
fn verify_commitment<B: Backend>(
    env: &B,
    root: &B::Digest,
    word: &[B::Shard],
    known: &[Option<B::Digest>],
) -> Result<(), Error> {
    let mut missing = Vec::new();
    let mut i = 0;
    while i < known.len() {
        if known[i].is_none() {
            missing.push(word[i].clone());
        }
        i += 1;
    }
    let hashed = env.hash_many(&missing);
    if hashed.len() != missing.len() {
        return Err(Error::Inconsistent);
    }
    let mut digests = Vec::new();
    let mut next = 0;
    let mut i = 0;
    while i < known.len() {
        match &known[i] {
            Some(digest) => digests.push(*digest),
            None => {
                digests.push(hashed[next]);
                next += 1;
            }
        }
        i += 1;
    }
    let tree = env.build(&digests);
    if !env.same(&env.root(&tree), root) {
        return Err(Error::Inconsistent);
    }
    Ok(())
}

/// Decode the payload from shards checked against `root`, any `min` of the `total` positions.
///
/// Decoding succeeds only if the codeword through the shards is the canonical encoding of the
/// returned payload and `root` commits to it, so every set of at least `min` shards checked
/// against `root` decodes to the same payload or fails. The result depends only on the set of
/// shards, not their order.
///
/// # Panics
///
/// Panics unless `0 < min < total`.
pub(crate) fn decode<B: Backend>(
    env: &B,
    total: u16,
    min: u16,
    root: &B::Digest,
    chunks: &[Checked<B::Digest, B::Shard>],
) -> Result<Vec<u8>, Error> {
    assert!(total > min);
    assert!(min > 0);
    let n = total as usize;
    let k = min as usize;
    let m = n - k;

    // Reject unsupported shard counts before allocating any buffer.
    if !env.supports(k, m) {
        return Err(Error::ReedSolomon(RsError::UnsupportedShardCount {
            original_count: k,
            recovery_count: m,
        }));
    }
    if chunks.is_empty() {
        return Err(Error::NotEnoughChunks);
    }

    // Every checked shard has the width of the first, which encoding bounds like this.
    let shard_len = env.bytes(&chunks[0].shard).len();
    if shard_len > MAX_DATA || !codeword_fits(n, shard_len) {
        return Err(Error::ReedSolomon(RsError::InvalidShardSize {
            shard_bytes: shard_len,
        }));
    }
    let slots = collect(env, total, root, shard_len, chunks)?;
    if chunks.len() < k {
        return Err(Error::NotEnoughChunks);
    }

    let mut provided = Vec::new();
    let mut i = 0;
    while i < k {
        let slot = slots[i];
        if let Some(c) = slot {
            provided.push((i, chunks[c].shard.clone()));
        }
        i += 1;
    }
    let (word, known) = if provided.len() == k {
        reencode(env, k, m, chunks, &slots, &provided)?
    } else {
        reconstruct(env, k, m, chunks, &slots, &provided)?
    };
    let data = extract_data(env, &word, k, shard_len)?;
    verify_commitment(env, root, &word, &known)?;
    Ok(data)
}
