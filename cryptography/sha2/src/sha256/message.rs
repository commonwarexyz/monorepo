//! Keep chaining words in the selected instruction layout for the life of a message.

use super::{IV, check_length, compress, stream::hash_general};
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};
#[cfg(test)]
use core::array;

pub(super) type State<S> = [<S as Simd>::U32x4; 2];
pub(super) type Block<S> = [<S as Simd>::U32x4; 4];

/// Chaining state in the active backend's SHA-256 register order.
#[derive(Clone, Copy)]
pub(super) struct Entered<S: Simd>(State<S>);

struct Enter<S: Simd>(State<S>);

impl<S: Simd> Operation<S> for Enter<S> {
    type Output = Entered<S>;

    #[inline(always)]
    fn portable(self, _: S) -> Entered<S> {
        Entered(self.0)
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Entered<S>
    where
        S: X86V4C,
    {
        Entered(compress::sha_ni_load(simd, self.0))
    }
}

struct Leave<S: Simd>(Entered<S>);

impl<S: Simd> Operation<S> for Leave<S> {
    type Output = State<S>;

    #[inline(always)]
    fn portable(self, _: S) -> State<S> {
        self.0.0
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> State<S>
    where
        S: X86V4C,
    {
        compress::sha_ni_store(simd, self.0.0)
    }
}

/// `FIXED` selects the padding schedule for a 64-byte message.
/// `REPEATED` marks the loop over full blocks for Arm register allocation.
struct Compress<'a, S: Simd, const L: usize, const FIXED: bool, const REPEATED: bool = false>(
    &'a [Entered<S>; L],
    [Block<S>; L],
);

impl<S: Simd, const L: usize, const FIXED: bool, const REPEATED: bool> Operation<S>
    for Compress<'_, S, L, FIXED, REPEATED>
{
    type Output = [Entered<S>; L];

    #[inline(always)]
    fn portable(self, simd: S) -> [Entered<S>; L] {
        let mut out = *self.0;
        for i in 0..L {
            let mut state_words = [0u32; 8];
            simd.u32x4_store(self.0[i].0[0], &mut state_words[..4]);
            simd.u32x4_store(self.0[i].0[1], &mut state_words[4..]);
            let mut block_words = [0u32; 16];
            for g in 0..4 {
                simd.u32x4_store(self.1[i][g], &mut block_words[4 * g..]);
            }
            let words = compress::compress_scalar(state_words, block_words);
            out[i] = Entered([simd.u32x4_load(&words[..4]), simd.u32x4_load(&words[4..])]);
        }
        out
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [Entered<S>; L]
    where
        S: X86V4C,
    {
        let mut raw = [self.0[0].0; L];
        for (dst, s) in raw.iter_mut().zip(self.0) {
            *dst = s.0;
        }
        let next = compress::intel_rounds::<_, L, FIXED>(simd, &raw, self.1);
        let mut out = *self.0;
        for (dst, s) in out.iter_mut().zip(next) {
            *dst = Entered(s);
        }
        out
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [Entered<S>; L]
    where
        S: Neon,
    {
        let mut raw = [self.0[0].0; L];
        for (dst, s) in raw.iter_mut().zip(self.0) {
            *dst = s.0;
        }
        let next = compress::arm_rounds::<_, L, FIXED, REPEATED>(simd, &raw, self.1);
        let mut out = *self.0;
        for (dst, s) in out.iter_mut().zip(next) {
            *dst = Entered(s);
        }
        out
    }
}

#[inline(always)]
pub(super) fn init<S: Simd>(simd: S, state: &[u32; 8]) -> Entered<S> {
    simd.execute(Enter([
        simd.u32x4_load(state),
        simd.u32x4_load(&state[4..]),
    ]))
}

#[inline(always)]
pub(super) fn leave<S: Simd>(simd: S, state: Entered<S>) -> State<S> {
    simd.execute(Leave(state))
}

#[inline(always)]
pub(super) fn compress_blocks<S: Simd, const L: usize, const FIXED: bool>(
    simd: S,
    state: &[Entered<S>; L],
    blocks: [Block<S>; L],
) -> [Entered<S>; L] {
    simd.execute(Compress::<_, L, FIXED>(state, blocks))
}

#[inline(always)]
fn digest<S: Simd>(simd: S, state: Entered<S>) -> [u8; 32] {
    let [abcd, efgh] = leave(simd, state);
    let mut out = [0; 32];
    simd.u32x4_store_be(abcd, &mut out);
    simd.u32x4_store_be(efgh, &mut out[16..]);
    out
}

#[inline(always)]
fn digests<S: Simd, const L: usize>(simd: S, state: [Entered<S>; L]) -> [[u8; 32]; L] {
    let mut out = [[0; 32]; L];
    for (dst, s) in out.iter_mut().zip(state) {
        *dst = digest(simd, s);
    }
    out
}

#[inline(always)]
pub(super) fn load<S: Simd>(simd: S, bytes: &[u8; 64]) -> Block<S> {
    [
        simd.u32x4_load_be(bytes),
        simd.u32x4_load_be(&bytes[16..]),
        simd.u32x4_load_be(&bytes[32..]),
        simd.u32x4_load_be(&bytes[48..]),
    ]
}

#[inline(always)]
fn end<S: Simd>(simd: S, bits: u64) -> S::U32x4 {
    simd.u32x4_load(&[0, 0, (bits >> 32) as u32, bits as u32])
}

/// A block-aligned message ends with a block determined entirely by its length.
#[inline(always)]
fn padding<S: Simd>(simd: S, len: usize) -> Block<S> {
    let zero = simd.u32x4_load(&[0; 4]);
    [
        simd.u32x4_load(&[0x8000_0000, 0, 0, 0]),
        zero,
        zero,
        end(simd, (len as u64) << 3),
    ]
}

/// Keep loads in the target-feature scope even when the round loop is fully unrolled.
#[inline(always)]
fn blocks<S: Simd, const L: usize>(simd: S, load: impl Fn(usize) -> Block<S>) -> [Block<S>; L] {
    let mut out = [[simd.u32x4_load(&[0; 4]); 4]; L];
    for (i, block) in out.iter_mut().enumerate() {
        *block = load(i);
    }
    out
}

/// Interleave `L` independent messages of equal length.
#[inline(always)]
pub(super) fn equal<S: Simd, const L: usize>(simd: S, inputs: [&[u8]; L]) -> [[u8; 32]; L] {
    let len = inputs[0].len();
    let mut state = [init(simd, &IV); L];

    // A 32-byte digest fills two registers. A 64-byte parent has a fixed second block.
    if len == 32 {
        let input = blocks(
            simd,
            #[inline(always)]
            |j| {
                [
                    simd.u32x4_load_be(inputs[j]),
                    simd.u32x4_load_be(&inputs[j][16..]),
                    simd.u32x4_load(&[0x8000_0000, 0, 0, 0]),
                    end(simd, 256),
                ]
            },
        );
        state = compress_blocks::<_, L, false>(simd, &state, input);
    } else if len == 64 {
        state = compress_blocks::<_, L, false>(
            simd,
            &state,
            blocks(
                simd,
                #[inline(always)]
                |j| load(simd, inputs[j].try_into().expect("equal 64-byte messages")),
            ),
        );
        state = compress_blocks::<_, L, true>(simd, &state, [padding(simd, 64); L]);
    } else {
        return finish_inputs::<_, L>(simd, state, inputs, len);
    }
    digests::<_, L>(simd, state)
}

#[inline(always)]
fn finish_inputs<S: Simd, const L: usize>(
    simd: S,
    mut state: [Entered<S>; L],
    inputs: [&[u8]; L],
    total: usize,
) -> [[u8; 32]; L] {
    check_length(total as u64);
    let len = inputs[0].len();

    // Compress complete blocks directly from the original slices.
    let full = len / 64;
    let mut aligned: [&[[u8; 64]]; L] = [&[]; L];
    for (dst, m) in aligned.iter_mut().zip(inputs) {
        *dst = m.as_chunks::<64>().0;
    }
    #[expect(
        clippy::needless_range_loop,
        reason = "Each block index advances all streams together. The inner loop selects the stream."
    )]
    for i in 0..full {
        let blocks = blocks(
            simd,
            #[inline(always)]
            |j| load(simd, &aligned[j][i]),
        );
        state = simd.execute(Compress::<_, L, false, true>(&state, blocks));
    }

    // Keep padding-only rounds separate so SHA-NI can fold the constant
    // words. A single Arm stream benefits from sharing the final round
    // with the variable tail.
    let rem = len % 64;
    let mut tail = [padding(simd, total); L];
    if rem == 0 && (L > 1 || cfg!(target_arch = "x86_64")) {
        let state = compress_blocks::<_, L, false>(simd, &state, tail);
        return digests::<_, L>(simd, state);
    }

    // A delimiter at byte 56 or later leaves no room for the eight-byte length.
    if rem != 0 {
        let bits = (total as u64) << 3;
        tail = blocks(
            simd,
            #[inline(always)]
            |j| padded_tail(simd, &inputs[j][full * 64..len], bits),
        );
        if rem >= 56 {
            state = compress_blocks::<_, L, false>(simd, &state, tail);
            let zero = simd.u32x4_load(&[0; 4]);
            tail = [[zero, zero, zero, end(simd, bits)]; L];
        }
    }
    state = compress_blocks::<_, L, false>(simd, &state, tail);
    digests::<_, L>(simd, state)
}

/// Packs up to seven bytes and a delimiter into a big-endian word.
#[inline(always)]
fn delimiter_word(mut data: &[u8]) -> u64 {
    let len = data.len();
    debug_assert!(len < 8);

    // Read only the bytes left before the delimiter. The first byte goes in the low
    // bits so the same shift works for every length.
    let mut bits = 0u64;
    let mut shift = 0;
    if let Some((word, rest)) = data.split_first_chunk::<4>() {
        bits = u32::from_le_bytes(*word).into();
        shift = 32;
        data = rest;
    }
    if let Some((word, rest)) = data.split_first_chunk::<2>() {
        bits |= u64::from(u16::from_le_bytes(*word)) << shift;
        shift += 16;
        data = rest;
    }
    if let [byte] = data {
        bits |= u64::from(*byte) << shift;
    }
    (bits | (0x80 << (8 * len))).swap_bytes()
}

/// Loads complete vectors directly and packs the vector containing the delimiter.
#[inline(always)]
fn padded_tail<S: Simd>(simd: S, data: &[u8], bits: u64) -> Block<S> {
    // The delimiter always falls within the current block.
    let (vectors, partial) = data.as_chunks::<16>();
    let n = vectors.len();

    // Replacing the fourth vector can move the bit length into the next block.
    //
    //   tail bytes    vector 3, bytes 48..56    vector 3, bytes 56..64
    //     48..=55     data | 80 | zeros         bit length
    //     56..=63     data                      data | 80 | zeros
    let (first, second) = if let Some((word, rest)) = partial.split_first_chunk::<8>() {
        (u64::from_be_bytes(*word), delimiter_word(rest))
    } else {
        (delimiter_word(partial), if n == 3 { bits } else { 0 })
    };
    let padded = simd.u32x4_load(&[
        (first >> 32) as u32,
        first as u32,
        (second >> 32) as u32,
        second as u32,
    ]);

    // Give each vector a fixed slot so the compiler can keep the block in registers.
    let zero = simd.u32x4_load(&[0; 4]);
    let end = end(simd, bits);
    let load = |bytes: &[u8; 16]| simd.u32x4_load_be(bytes);
    match vectors {
        [] => [padded, zero, zero, end],
        [a] => [load(a), padded, zero, end],
        [a, b] => [load(a), load(b), padded, end],
        [a, b, c] => [load(a), load(b), load(c), padded],
        _ => unreachable!("a tail contains fewer than 64 bytes"),
    }
}

struct Bytes<'a>(&'a [u8]);

impl<S: Simd> Operation<S> for Bytes<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        equal::<_, 1>(simd, [self.0])[0]
    }

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> Self::Output
    where
        S: X86V4C,
    {
        let result = self.portable(simd);
        simd.zero_upper();
        result
    }
}

struct Leaf<'a>(&'a [u8], &'a [u8; 32]);

impl<S: Simd> Operation<S> for Leaf<'_> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        // Splice the position and digest directly into the padded block.
        //
        //   4-byte prefix    [p abc] [defg] [h 80 0 0] [0 0 0 288]
        //   8-byte prefix    [pq ab] [cdef] [gh 80 0 ] [0 0 0 320]
        let Self(pos, data) = self;
        let block = if let [a, b, c, d] = *pos {
            let prefix = simd.u32x4_load(&[0, 0, 0, u32::from_be_bytes([a, b, c, d])]);
            let lo = simd.u32x4_load_be(data);
            let hi = simd.u32x4_load_be(&data[16..]);
            let pad = simd.u32x4_load(&[0x8000_0000, 0, 0, 0]);
            [
                simd.u32x4_align::<3>(prefix, lo),
                simd.u32x4_align::<3>(lo, hi),
                simd.u32x4_align::<3>(hi, pad),
                end(simd, 288),
            ]
        } else {
            [
                join(simd, pos, data),
                simd.u32x4_load_be(&data[8..]),
                last_eight(simd, data),
                end(simd, 320),
            ]
        };
        let state = compress_blocks::<_, 1, false>(simd, &[init(simd, &IV)], [block]);
        digest(simd, state[0])
    }
}

#[inline(always)]
fn join<S: Simd>(simd: S, a: &[u8], b: &[u8]) -> S::U32x4 {
    simd.u32x4_zip64_lo(simd.u32x4_load_be2(a), simd.u32x4_load_be2(b))
}

#[inline(always)]
fn last_eight<S: Simd>(simd: S, data: &[u8; 32]) -> S::U32x4 {
    simd.u32x4_add(
        simd.u32x4_load_be2(&data[24..]),
        simd.u32x4_load(&[0, 0, 0x8000_0000, 0]),
    )
}

/// A QMDB position fills the first eight bytes of the block. Complete the block
/// directly from the operation, then continue from byte 56 of the operation.
struct Positioned<'a, M: ?Sized>(&'a [u8; 8], &'a M);

impl<S: Simd, M: AsRef<[u8]> + ?Sized> Operation<S> for Positioned<'_, M> {
    type Output = [u8; 32];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; 32] {
        let Self(pos, op) = self;
        let op = op.as_ref();

        // Pack the position and the first 56 bytes of the operation.
        let first = [
            join(simd, pos, op),
            simd.u32x4_load_be(&op[8..]),
            simd.u32x4_load_be(&op[24..]),
            simd.u32x4_load_be(&op[40..]),
        ];
        let mid = compress_blocks::<_, 1, false>(simd, &[init(simd, &IV)], [first]);

        // Only the bytes after the first block remain. The suffix counts the position too.
        finish_inputs::<_, 1>(simd, mid, [&op[56..]], op.len() + 8)[0]
    }
}

struct Node<'a, const P: usize> {
    pos: &'a [u8; P],
    left: &'a [u8; 32],
    right: &'a [u8; 32],
}

impl<'a, const P: usize> Node<'a, P> {
    #[inline]
    fn parse(parts: &[&'a [u8]]) -> Option<Self> {
        let (pos, left, right) = match (P, parts) {
            (0, [a, b]) => ([].as_slice(), *a, *b),
            (8, [p, a, b]) => (*p, *a, *b),
            _ => return None,
        };
        Some(Self {
            pos: pos.try_into().ok()?,
            left: left.try_into().ok()?,
            right: right.try_into().ok()?,
        })
    }
}

struct Nodes<'a, const L: usize, const P: usize>([Node<'a, P>; L]);

impl<S: Simd, const L: usize, const P: usize> Operation<S> for Nodes<'_, L, P> {
    type Output = [[u8; 32]; L];

    #[inline(always)]
    fn portable(self, simd: S) -> [[u8; 32]; L] {
        let nodes = self.0;
        let iv = [init(simd, &IV); L];

        // A position moves the final eight bytes of the right child into the second block.
        //
        //   MMR   [pos | left | right[..24]] [right[24..] | pad | 576]
        //   BMT   [left | right           ] [pad               | 512]
        let state = if P == 8 {
            let first = blocks(
                simd,
                #[inline(always)]
                |i| {
                    let n = &nodes[i];
                    [
                        join(simd, n.pos, n.left),
                        simd.u32x4_load_be(&n.left[8..]),
                        join(simd, &n.left[24..], n.right),
                        simd.u32x4_load_be(&n.right[8..]),
                    ]
                },
            );
            let mid = compress_blocks::<_, L, false>(simd, &iv, first);
            let zero = simd.u32x4_load(&[0; 4]);
            let tail = blocks(
                simd,
                #[inline(always)]
                |i| [last_eight(simd, nodes[i].right), zero, zero, end(simd, 576)],
            );
            compress_blocks::<_, L, false>(simd, &mid, tail)
        } else {
            let first = blocks(
                simd,
                #[inline(always)]
                |i| {
                    let n = &nodes[i];
                    [
                        simd.u32x4_load_be(n.left),
                        simd.u32x4_load_be(&n.left[16..]),
                        simd.u32x4_load_be(n.right),
                        simd.u32x4_load_be(&n.right[16..]),
                    ]
                },
            );
            let mid = compress_blocks::<_, L, false>(simd, &iv, first);
            compress_blocks::<_, L, true>(simd, &mid, [padding(simd, 64); L])
        };
        digests::<_, L>(simd, state)
    }
}

/// Hashes one contiguous byte slice.
#[inline]
pub fn hash(message: &[u8]) -> [u8; 32] {
    dispatch(Bytes(message))
}

/// Hashes the concatenation of the parts, including empty or unaligned slices.
#[inline(always)]
pub fn hash_parts(parts: &[&[u8]]) -> [u8; 32] {
    // A single slice needs no fragment assembly.
    if let [message] = parts {
        return hash(message);
    }

    // A short position and a single digest form one padded leaf.
    if let [pos, data] = parts
        && matches!(pos.len(), 4 | 8)
        && let Ok(data) = (*data).try_into()
    {
        return dispatch(Leaf(pos, data));
    }

    // A position and a longer operation share the first block.
    if let [pos, op] = parts
        && op.len() >= 56
        && let Ok(pos) = (*pos).try_into()
    {
        // The tag, key and value take 65 bytes. Ordered updates append a 32-byte
        // next key. These fixed lengths let the compiler pack the last block directly.
        if let Ok(data) = (*op).try_into() {
            return dispatch(Positioned::<[u8; 65]>(pos, data));
        }
        if let Ok(data) = (*op).try_into() {
            return dispatch(Positioned::<[u8; 97]>(pos, data));
        }
        return dispatch(Positioned(pos, *op));
    }

    // Parent nodes have two children and an optional position.
    if let Some(node) = Node::<0>::parse(parts) {
        return dispatch(Nodes([node]))[0];
    }
    if let Some(node) = Node::<8>::parse(parts) {
        return dispatch(Nodes([node]))[0];
    }

    hash_general(parts)
}

/// Hashes two independent multipart messages. Matching Merkle parents share the round loop.
#[inline(always)]
pub fn hash_pair_parts(a: &[&[u8]], b: &[&[u8]]) -> ([u8; 32], [u8; 32]) {
    // Interleave only parents with the same padding layout.
    if let Some(left) = Node::<0>::parse(a)
        && let Some(right) = Node::<0>::parse(b)
    {
        let [x, y] = dispatch(Nodes([left, right]));
        return (x, y);
    }
    if let Some(left) = Node::<8>::parse(a)
        && let Some(right) = Node::<8>::parse(b)
    {
        let [x, y] = dispatch(Nodes([left, right]));
        return (x, y);
    }

    // Other shapes can still use their individual fast paths.
    (hash_parts(a), hash_parts(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::Hasher;
    use commonware_cryptography::{Hasher as _, Sha256};
    use commonware_formatting::hex;
    use commonware_simd::{check_consistent, test_dispatch};

    fn reference(bytes: &[u8]) -> [u8; 32] {
        test_dispatch(Bytes(bytes))
    }

    #[test]
    fn published_vectors() {
        // NIST CAVP byte-oriented SHA256ShortMsg.rsp and SHA256LongMsg.rsp.
        // https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
        let cases: &[(&[u8], [u8; 32])] = &[
            (
                &[],
                hex!("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ),
            (
                &hex!(
                    "3ebfb06db8c38d5ba037f1363e118550aad94606e26835a01af05078533cc25f"
                    "2f39573c04b632f62f68c294ab31f2a3e2a1a0d8c2be51"
                ),
                hex!("6595a2ef537a69ba8583dfbf7f5bec0ab1f93ce4c8ee1916eff44a93af5749c4"),
            ),
            (
                &hex!(
                    "2d52447d1244d2ebc28650e7b05654bad35b3a68eedc7f8515306b496d75f3e7"
                    "3385dd1b002625024b81a02f2fd6dffb6e6d561cb7d0bd7a"
                ),
                hex!("cfb88d6faf2de3a69d36195acec2e255e2af2b7d933997f348e09f6ce5758360"),
            ),
            (
                &hex!(
                    "5a86b737eaea8ee976a0a24da63e7ed7eefad18a101c1211e2b3650c5187c2a8"
                    "a650547208251f6d4237e661c7bf4c77f335390394c37fa1a9f9be836ac28509"
                ),
                hex!("42e61e174fbb3897d6dd6cef3dd2802fe67b331953b06114a65c772859dfc1aa"),
            ),
            (
                &hex!(
                    "451101250ec6f26652249d59dc974b7361d571a8101cdfd36aba3b5854d3ae08"
                    "6b5fdd4597721b66e3c0dc5d8c606d9657d0e323283a5217d1f53f2f284f57b8"
                    "5c8a61ac8924711f895c5ed90ef17745ed2d728abd22a5f7a13479a462d71b56"
                    "c19a74a40b655c58edfe0a188ad2cf46cbf30524f65d423c837dd1ff2bf462ac"
                    "4198007345bb44dbb7b1c861298cdf61982a833afc728fae1eda2f87aa2c9480"
                    "858bec"
                ),
                hex!("3c593aa539fdcdae516cdf2f15000f6634185c88f505b39775fb9ab137a10aa2"),
            ),
        ];

        // Check the scalar recurrence and the selected backend against the same digests.
        for &(input, expected) in cases {
            assert_eq!(reference(input), expected);
            assert_eq!(hash(input), expected);
        }
    }

    #[test]
    fn padding_and_stream_boundaries() {
        // Vary the alignment and exercise both sides of every padding boundary.
        let bytes: [u8; 4098] = array::from_fn(|i| (i % 251) as u8);
        for len in (0..=193).chain([255, 256, 511, 1024, 4096, 4097]) {
            let input = &bytes[1..=len];
            let expected = Sha256::hash(&[input]).0;
            assert_eq!(check_consistent(|| Bytes(input)), expected);
            assert_eq!(hash(input), expected);

            // Digest snapshots leave an unfinished block available for further updates.
            let mut h = Hasher::new();
            for (i, chunk) in input.chunks(37).enumerate() {
                h.update(chunk).update(&[]);
                assert_eq!(h.finalize(), reference(&input[..len.min((i + 1) * 37)]));
            }
            assert_eq!(h.finalize(), expected);
            assert_eq!(h.reset().update(input).finalize(), expected);
            assert_eq!(h.reset().finalize(), reference(&[]));

            // Empty fragments and different split points have no framing effect.
            let cut = len.min(8);
            assert_eq!(hash_parts(&[&input[..cut], &[], &input[cut..]]), expected);
            assert_eq!(hash_parts(&[&input[..cut], &input[cut..]]), expected);
        }
        assert_eq!(hash_parts(&[]), reference(&[]));
    }

    fn check_parents<const P: usize>(left: &[&[u8]], right: &[&[u8]]) {
        // Exercise the same part boundaries on every backend.
        let node = || Node::<P>::parse(left).unwrap();
        check_consistent(|| Nodes([node()]));
        check_consistent(|| Nodes([node(), Node::<P>::parse(right).unwrap()]));

        // Compare with independent hashes of the concatenations.
        let expected = (reference(&left.concat()), reference(&right.concat()));
        assert_eq!(hash_parts(left), expected.0);
        assert_eq!(hash_pair_parts(left, right), expected);
    }

    #[test]
    fn merkle_shapes_and_mixed_pairs() {
        // Distinct inputs catch lane swaps and overlapping reads at the part boundaries.
        let bytes: [u8; 160] = array::from_fn(|i| (3 * i + 19) as u8);
        let data = &bytes[9..41];
        for n in [4, 8] {
            let pos = &bytes[9 - n..9];
            check_consistent(|| Leaf(pos, data.try_into().unwrap()));
            assert_eq!(hash_parts(&[pos, data]), reference(&bytes[9 - n..41]));
        }

        // Both the single and interleaved kernels must commit the position when present.
        let parent = |i: usize| {
            [
                &bytes[i..i + 8],
                &bytes[i + 8..i + 40],
                &bytes[i + 40..i + 72],
            ]
        };
        let a = parent(1);
        let b = parent(74);
        check_parents::<8>(&a, &b);
        check_parents::<0>(&a[1..], &b[1..]);

        // Check the fixed updates and the generic position path independently.
        let pos = <&[u8; 8]>::try_from(&bytes[1..9]).unwrap();
        check_consistent(|| Positioned::<[u8; 65]>(pos, bytes[9..74].try_into().unwrap()));
        check_consistent(|| Positioned::<[u8; 97]>(pos, bytes[9..106].try_into().unwrap()));
        for n in [56, 65, 97, 111, 112, 119, 120, 121] {
            check_consistent(|| Positioned(pos, &bytes[9..9 + n]));
        }

        // A single operation and a parent with a different shape take separate paths.
        for n in [55, 56, 64, 65, 66, 96, 97, 98, 111, 112, 119, 120, 121] {
            let parts = [&bytes[1..9], &bytes[9..9 + n]];
            assert_eq!(
                hash_pair_parts(&parts, &b),
                (reference(&bytes[1..9 + n]), reference(&b.concat()))
            );
        }
        assert_eq!(
            hash_pair_parts(&a, &b[1..]),
            (reference(&a.concat()), reference(&b[1..].concat()))
        );
    }
}
