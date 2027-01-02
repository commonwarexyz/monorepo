//! Keccak-256 commitments for Reed-Solomon shards and their inclusion tree.

use commonware_cryptography::{Hasher, keccak256::Digest};
use commonware_cryptography_keccak::Keccak256;
use commonware_parallel::{Sequential, Strategy};

const DOMAIN: &[u8] = b"_COMMONWARE_EVM_SHARD_HASH_V1";
const CHUNK: usize = 16 * 1024;

/// Hash the ordered chunk digests and total byte length under a dedicated domain.
/// Chunk boundaries are fixed independently of worker count and input segmentation.
///
/// ```text
/// [16 KiB] [16 KiB] ... [tail]
///    |        |           |
///    v        v           v
///   K(C0)    K(C1) ...   K(Cn)
///    |        |           |
///    +--------+-----------+
///             v
/// K(domain || digests || length_be128)
/// ```
#[derive(Clone, Debug)]
pub struct ShardHash {
    root: Keccak256,
    leaf: Keccak256,
    bytes: u128,
}

impl Default for ShardHash {
    fn default() -> Self {
        let mut root = Keccak256::default();
        root.update(DOMAIN);
        Self {
            root,
            leaf: Keccak256::default(),
            bytes: 0,
        }
    }
}

impl ShardHash {
    fn close_chunk(&mut self) {
        let (next, digest) = core::mem::take(&mut self.leaf).finalize();
        self.leaf = next;
        self.root.update(&digest);
    }

    fn finish(mut self) -> Digest {
        self.root.update(&self.bytes.to_be_bytes());
        self.root.finalize().1
    }
}

impl Hasher for ShardHash {
    type Digest = Digest;

    fn hash(parts: &[&[u8]]) -> Digest {
        Self::hash_across(parts, &Sequential)
    }

    fn hash_across(parts: &[&[u8]], strategy: &impl Strategy) -> Digest {
        let mut state = Self::default();
        for mut part in parts.iter().copied() {
            // Finish a chunk spanning two buffers before batching whole chunks.
            let used = (state.bytes % CHUNK as u128) as usize;
            if used > 0 {
                let (prefix, rest) = part.split_at(part.len().min(CHUNK - used));
                state.update(prefix);
                part = rest;
            }
            let (chunks, rest) = part.as_chunks::<CHUNK>();
            for digest in Keccak256::hash_many(chunks, strategy) {
                state.root.update(&digest);
            }
            state.bytes += (part.len() - rest.len()) as u128;
            state.update(rest);
        }
        state.finalize().1
    }

    fn hash_pair(left: &[&[u8]], right: &[&[u8]], strategy: &impl Strategy) -> (Digest, Digest) {
        strategy.join(
            || Self::hash_across(left, strategy),
            || Self::hash_across(right, strategy),
        )
    }

    fn update(&mut self, mut bytes: &[u8]) -> &mut Self {
        while !bytes.is_empty() {
            let room = CHUNK - (self.bytes % CHUNK as u128) as usize;
            let n = room.min(bytes.len());
            let (next, rest) = bytes.split_at(n);
            self.leaf.update(next);
            self.bytes += n as u128;
            if n == room {
                self.close_chunk();
            }
            bytes = rest;
        }
        self
    }

    fn finalize(mut self) -> (Self, Digest) {
        if !self.bytes.is_multiple_of(CHUNK as u128) {
            self.close_chunk();
        }
        (Self::default(), self.finish())
    }
}
