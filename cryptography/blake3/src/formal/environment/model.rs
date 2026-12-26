//! BLAKE3, written for reading: the definition of section 2 of the BLAKE3 paper, one block, one
//! chunk and one tree node at a time.
//!
//! <https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf>
//!
//! It shares no code or constant with production, so that a mistake in either is a difference.

/// Bytes in a block, the input of one compression.
const BLOCK: usize = 64;

/// Bytes in a chunk, a leaf of the tree.
pub(crate) const CHUNK: usize = 1024;

/// The initial value (table 1).
pub(crate) const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Where each word of the message moves between two rounds (table 2).
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

// The flags (table 3).
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
pub(crate) const ROOT: u32 = 8;
pub(crate) const KEYED_HASH: u32 = 16;
pub(crate) const DERIVE_KEY_CONTEXT: u32 = 32;
pub(crate) const DERIVE_KEY_MATERIAL: u32 = 64;

/// The quarter round `G`: mixes two words of the message into a column or a diagonal.
#[allow(clippy::many_single_char_names)]
const fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// One round: the four columns, then the four diagonals.
const fn round(v: &mut [u32; 16], m: &[u32; 16]) {
    g(v, 0, 4, 8, 12, m[0], m[1]);
    g(v, 1, 5, 9, 13, m[2], m[3]);
    g(v, 2, 6, 10, 14, m[4], m[5]);
    g(v, 3, 7, 11, 15, m[6], m[7]);
    g(v, 0, 5, 10, 15, m[8], m[9]);
    g(v, 1, 6, 11, 12, m[10], m[11]);
    g(v, 2, 7, 8, 13, m[12], m[13]);
    g(v, 3, 4, 9, 14, m[14], m[15]);
}

/// The message of the next round.
const fn permute(m: &[u32; 16]) -> [u32; 16] {
    let mut next = [0; 16];
    let mut i = 0;
    while i < 16 {
        next[i] = m[PERMUTATION[i]];
        i += 1;
    }
    next
}

/// The little-endian words of a block, whose missing bytes are zero.
const fn words(bytes: &[u8]) -> [u32; 16] {
    let mut block = [0; BLOCK];
    let mut i = 0;
    while i < bytes.len() {
        block[i] = bytes[i];
        i += 1;
    }
    let mut words = [0; 16];
    let mut i = 0;
    while i < 16 {
        words[i] = u32::from_le_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
        i += 1;
    }
    words
}

/// The compression function, truncated to the eight words of a chaining value (section 2.2).
const fn compress(cv: &[u32; 8], block: &[u8], counter: u64, flags: u32) -> [u32; 8] {
    let mut m = words(block);
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block.len() as u32,
        flags,
    ];
    round(&mut v, &m);
    let mut i = 1;
    while i < 7 {
        m = permute(&m);
        round(&mut v, &m);
        i += 1;
    }
    [
        v[0] ^ v[8],
        v[1] ^ v[9],
        v[2] ^ v[10],
        v[3] ^ v[11],
        v[4] ^ v[12],
        v[5] ^ v[13],
        v[6] ^ v[14],
        v[7] ^ v[15],
    ]
}

/// The little-endian bytes of a chaining value.
const fn cv_bytes(cv: &[u32; 8]) -> [u8; 32] {
    let mut bytes = [0; 32];
    let mut i = 0;
    while i < 8 {
        let word = cv[i].to_le_bytes();
        bytes[4 * i] = word[0];
        bytes[4 * i + 1] = word[1];
        bytes[4 * i + 2] = word[2];
        bytes[4 * i + 3] = word[3];
        i += 1;
    }
    bytes
}

/// The eight little-endian words of a key.
pub(crate) const fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let words = words(key);
    [
        words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7],
    ]
}

/// A leaf (section 2.4): compresses the blocks of a chunk in sequence, all but the last full.
fn chunk(key: &[u32; 8], input: &[u8], counter: u64, flags: u32, root: u32) -> [u8; 32] {
    let mut cv = *key;
    let mut at = 0;
    let mut start = CHUNK_START;
    while input.len() - at > BLOCK {
        cv = compress(&cv, &input[at..at + BLOCK], counter, flags | start);
        at += BLOCK;
        start = 0;
    }
    cv_bytes(&compress(
        &cv,
        &input[at..],
        counter,
        flags | start | CHUNK_END | root,
    ))
}

/// An inner node (section 2.5): compresses the chaining values of its children.
pub(crate) const fn parent(
    key: &[u32; 8],
    left: &[u8; 32],
    right: &[u8; 32],
    flags: u32,
    root: u32,
) -> [u8; 32] {
    let mut block = [0; BLOCK];
    let mut i = 0;
    while i < 32 {
        block[i] = left[i];
        block[32 + i] = right[i];
        i += 1;
    }
    cv_bytes(&compress(key, &block, 0, flags | PARENT | root))
}

/// Bytes in the left subtree of `len > CHUNK` bytes: the largest power of two of chunks that
/// leaves at least one byte for the right (section 2.1).
pub(crate) const fn left_len(len: usize) -> usize {
    let mut left = CHUNK;
    while left < len - left {
        left *= 2;
    }
    left
}

/// The tree over `input`, whose first chunk is chunk number `counter` of the message.
///
/// `flags` selects the mode. `root` is [`ROOT`] for the whole message and zero for a subtree.
pub(crate) fn tree(
    key: &[u32; 8],
    input: &[u8],
    counter: u64,
    flags: u32,
    root: u32,
) -> [u8; 32] {
    if input.len() <= CHUNK {
        return chunk(key, input, counter, flags, root);
    }
    let left = left_len(input.len());
    let l = tree(key, &input[..left], counter, flags, 0);
    let r = tree(
        key,
        &input[left..],
        counter + (left / CHUNK) as u64,
        flags,
        0,
    );
    parent(key, &l, &r, flags, root)
}

/// The `hash` mode (section 2.3).
pub(crate) fn hash(input: &[u8]) -> [u8; 32] {
    tree(&IV, input, 0, 0, ROOT)
}

/// The `keyed_hash` mode.
pub(crate) fn keyed_hash(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    tree(&key_words(key), input, 0, KEYED_HASH, ROOT)
}

/// The `derive_key` mode: hashes the context to a key, then the material under it.
pub(crate) fn derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    let key = tree(&IV, context, 0, DERIVE_KEY_CONTEXT, ROOT);
    tree(&key_words(&key), material, 0, DERIVE_KEY_MATERIAL, ROOT)
}
