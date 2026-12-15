//! SHA-256 kernels for merkle node pairs and independent message batches.
//!
//! Modern SHA extensions (aarch64 SHA2, x86_64 SHA-NI) execute several
//! rounds per instruction but with multi-cycle latency, so a single message
//! leaves the SHA unit idle between dependent instructions. Interleaving two
//! independent messages fills those latency slots, making progress on both
//! digests at close to the unit's throughput limit.
//!
//! The kernels specialize the two merkle node shapes used across the
//! Merkle-family primitives in this workspace: `position || left || right`
//! (72 bytes, used by the MMR family) and `left || right` (64 bytes, used by
//! the BMT). Both need one full block plus a fixed-layout padding block
//! each. Callers passing one of these shapes as its exact constituent
//! parts (a position and two digests, or two digests) load directly from
//! those parts into vector registers, with no intermediate buffer. Any other
//! shape, or the same shape split into a different part decomposition, falls
//! back to serial hashing.
//!
//! On x86_64, single-message kernels also load one message from its exact
//! parts. They take both node shapes and the two leaf shapes,
//! `position || digest` with an 8-byte MMR or 4-byte BMT position (40 and 36
//! bytes, one block each).
//!
//! AVX-512 hashes batches of 16 equal-length contiguous messages in independent
//! SIMD lanes, producing the ordinary SHA-256 digest of each message. It also
//! hashes groups of up to 16 equal-length messages that the caller wrote in
//! place with room for their padding, which it writes into that room and
//! compresses with no copy.

#[cfg(target_arch = "x86_64")]
use super::BLOCK_LENGTH;
use super::{DIGEST_LENGTH, Digest};
#[cfg(target_arch = "x86_64")]
use crate::StridedLayout;
#[cfg(target_arch = "x86_64")]
use core::num::NonZeroUsize;

#[cfg(all(target_arch = "aarch64", any(target_feature = "sha2", feature = "std")))]
mod aarch64;
#[cfg(all(
    target_arch = "x86_64",
    any(
        all(
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx512vl",
        ),
        all(
            target_feature = "sha",
            target_feature = "avx2",
            target_feature = "ssse3",
            target_feature = "sse4.1",
        ),
        feature = "std",
    ),
))]
mod x86_64;

/// The MMR node's position prefix length (an 8-byte big-endian position).
const POSITION_LEN: usize = 8;

/// The MMR node message length: an 8-byte position and two 32-byte digests.
const MMR_NODE_LEN: usize = POSITION_LEN + 2 * DIGEST_LENGTH;
const _: () = assert!(MMR_NODE_LEN == 72);

/// The BMT node message length: two 32-byte digests (no position).
const BMT_NODE_LEN: usize = 2 * DIGEST_LENGTH;
const _: () = assert!(BMT_NODE_LEN == 64);

/// The MMR leaf message length: an 8-byte position and one 32-byte digest.
#[cfg(target_arch = "x86_64")]
const MMR_LEAF_LEN: usize = POSITION_LEN + DIGEST_LENGTH;
#[cfg(target_arch = "x86_64")]
const _: () = assert!(MMR_LEAF_LEN == 40);

/// The BMT leaf's position prefix length.
#[cfg(target_arch = "x86_64")]
const BMT_POSITION_LEN: usize = 4;

/// The BMT leaf message length: a 4-byte position and one 32-byte digest.
#[cfg(target_arch = "x86_64")]
const BMT_LEAF_LEN: usize = BMT_POSITION_LEN + DIGEST_LENGTH;
#[cfg(target_arch = "x86_64")]
const _: () = assert!(BMT_LEAF_LEN == 36);

/// Independent 32-bit message lanes in a 512-bit vector.
#[cfg(target_arch = "x86_64")]
pub(super) const X16_LANES: usize = 16;

/// Return whether AVX-512 software SHA-256 is available for 16 messages.
#[cfg(target_arch = "x86_64")]
#[inline]
fn supports_hash_x16() -> bool {
    cfg_if::cfg_if! {
        if #[cfg(all(
            target_feature = "avx512f",
            target_feature = "avx512bw",
            target_feature = "avx512vl",
        ))] {
            true
        } else if #[cfg(feature = "std")] {
            std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
                && std::arch::is_x86_feature_detected!("avx512vl")
        } else {
            false
        }
    }
}

/// Return whether the SHA extensions (SHA-NI) are available.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) fn supports_sha_ni() -> bool {
    cfg_if::cfg_if! {
        if #[cfg(feature = "std")] {
            std::arch::is_x86_feature_detected!("sha")
        } else {
            cfg!(target_feature = "sha")
        }
    }
}

/// Return whether every target feature the SHA-NI kernels require is
/// available.
#[cfg(all(
    target_arch = "x86_64",
    any(
        feature = "std",
        all(
            target_feature = "sha",
            target_feature = "avx2",
            target_feature = "ssse3",
            target_feature = "sse4.1",
        ),
    ),
))]
#[inline(always)]
fn supports_sha_ni_kernels() -> bool {
    cfg_if::cfg_if! {
        if #[cfg(all(
            target_feature = "sha",
            target_feature = "avx2",
            target_feature = "ssse3",
            target_feature = "sse4.1",
        ))] {
            true
        } else {
            std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("ssse3")
                && std::arch::is_x86_feature_detected!("sse4.1")
        }
    }
}

/// Minimum active lanes for an available x16 kernel given CPU capabilities.
#[cfg(target_arch = "x86_64")]
#[inline]
const fn minimum_x16_batch_len_for(has_x16: bool, has_sha_ni: bool) -> Option<usize> {
    if !has_x16 {
        return None;
    }
    Some(if has_sha_ni { 7 } else { 2 })
}

/// Minimum active lanes for an available x16 kernel.
///
/// Uses [ISA-L's shortage cutoffs]: keep up to six messages on SHA-NI, or one
/// message on the software fallback. These are initial tuning choices for the
/// local batch.
///
/// [ISA-L's shortage cutoffs]: https://github.com/intel/isa-l_crypto/blob/f22c49aef162d7632bde4f22dc7491b22f0a7fc2/sha256_mb/sha256_job.asm#L38-L46
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) fn minimum_x16_batch_len() -> Option<usize> {
    if !supports_hash_x16() {
        return None;
    }
    minimum_x16_batch_len_for(true, supports_sha_ni())
}

/// Hash 16 equal-length contiguous messages with AVX-512 software SHA-256.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) fn hash_x16(messages: [&[u8]; X16_LANES]) -> Option<[Digest; X16_LANES]> {
    let len = messages[0].len();
    if !supports_hash_x16() || !messages[1..].iter().all(|message| message.len() == len) {
        return None;
    }

    cfg_if::cfg_if! {
        if #[cfg(any(
            feature = "std",
            all(
                target_feature = "avx512f",
                target_feature = "avx512bw",
                target_feature = "avx512vl",
            ),
        ))] {
            // SAFETY: `supports_hash_x16` established every required target
            // feature and equal lengths were established above.
            let digests = unsafe { x86_64::hash_x16_equal(messages) };
            Some(digests)
        } else {
            None
        }
    }
}

/// The length of a `len`-byte message once SHA-256 pads it: the message, a
/// 0x80 byte, and its length in bits as a big-endian `u64`, rounded up to whole
/// blocks. `None` if that length is not representable.
#[cfg(target_arch = "x86_64")]
#[inline]
fn padded_len(len: usize) -> Option<usize> {
    len.checked_add(9)?
        .div_ceil(BLOCK_LENGTH)
        .checked_mul(BLOCK_LENGTH)
}

/// The layout in which [hash_strided] hashes `len`-byte messages with the
/// AVX-512 kernel for the given CPU capabilities.
#[cfg(target_arch = "x86_64")]
#[inline]
fn strided_layout_for(len: usize, has_x16: bool, has_sha_ni: bool) -> Option<StridedLayout> {
    let min_width = minimum_x16_batch_len_for(has_x16, has_sha_ni)?;
    let stride = padded_len(len)?;
    stride
        .checked_mul(X16_LANES)
        .filter(|&size| size <= isize::MAX as usize)?;
    Some(StridedLayout::new(
        stride,
        NonZeroUsize::new(X16_LANES).expect("lane count is nonzero"),
        NonZeroUsize::new(min_width).expect("minimum batch length is nonzero"),
    ))
}

/// The layout in which [hash_strided] hashes `len`-byte messages with the
/// AVX-512 kernel, or `None` when it hashes them one at a time.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) fn strided_layout(len: usize) -> Option<StridedLayout> {
    if !supports_hash_x16() {
        return None;
    }
    strided_layout_for(len, true, supports_sha_ni())
}

/// The [`strided_layout`] of `len`-byte messages when the alternative is
/// hashing them in pairs, for the given CPU capabilities.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) fn strided_pair_layout_for(
    len: usize,
    has_x16: bool,
    has_sha_ni: bool,
    splits_512: bool,
) -> Option<StridedLayout> {
    let layout = strided_layout_for(len, has_x16, has_sha_ni)?;
    if !has_sha_ni || (len != MMR_NODE_LEN && len != BMT_NODE_LEN) {
        return Some(layout);
    }
    if splits_512 {
        return None;
    }
    let min_width = (2 * layout.min_width.get()).min(layout.width.get());
    Some(StridedLayout::new(
        layout.stride,
        layout.width,
        NonZeroUsize::new(min_width).expect("minimum batch length is nonzero"),
    ))
}

/// The [`strided_layout`] of `len`-byte messages when the alternative is
/// hashing them in pairs, or `None` when the SHA-NI pair kernel is at least as
/// fast.
///
/// A 16-lane call costs about as much as hashing 10 to 13 messages in pairs,
/// so a group needs twice the single-message minimum. Processors that execute
/// 512-bit instructions as two 256-bit halves hash pairs faster than full
/// groups.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
    if !supports_hash_x16() {
        return None;
    }
    let has_sha_ni = supports_sha_ni();
    let splits_512 =
        has_sha_ni && (len == MMR_NODE_LEN || len == BMT_NODE_LEN) && splits_512_bit_ops();
    strided_pair_layout_for(len, true, has_sha_ni, splits_512)
}

/// Return whether this is an AMD family 19h processor (Zen 3 and Zen 4). Those
/// with AVX-512 execute 512-bit instructions as two 256-bit halves.
#[cfg(all(target_arch = "x86_64", feature = "std"))]
#[inline]
fn splits_512_bit_ops() -> bool {
    static SPLITS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SPLITS.get_or_init(|| {
        let vendor = core::arch::x86_64::__cpuid(0);
        let signature = core::arch::x86_64::__cpuid(1).eax;
        let amd = [vendor.ebx, vendor.edx, vendor.ecx]
            == [
                u32::from_le_bytes(*b"Auth"),
                u32::from_le_bytes(*b"enti"),
                u32::from_le_bytes(*b"cAMD"),
            ];
        let family = ((signature >> 8) & 0xF) + ((signature >> 20) & 0xFF);
        amd && family == 0x19
    })
}

/// Without runtime detection, assume full-width 512-bit execution.
#[cfg(all(target_arch = "x86_64", not(feature = "std")))]
const fn splits_512_bit_ops() -> bool {
    false
}

/// Hash the messages from the start of `buffer` with the AVX-512 kernel, 16
/// slots at a time, and return how many messages it hashed. Message `i` is the
/// first `len` bytes of the `stride`-byte slot `i`, and its digest goes to
/// `out[i]`. A last group of fewer than 16 messages takes the kernel only if
/// it holds at least [minimum_x16_batch_len] of them.
///
/// The padding of each message is written into its slot after it, ending
/// with the message's length in bits as a big-endian `u64`:
///
/// ```text
///   |<--------- padded_len(len) ---------->|
///   +---------+------+--------+------------+--------+
///   | message | 0x80 | 0x00.. | bit length | unused |
///   +---------+------+--------+------------+--------+
///   |<------------------ stride ------------------->|
/// ```
///
/// Hashes nothing when the kernel is unavailable or `stride` leaves no room
/// for the padding. The caller must have checked that `buffer` holds exactly
/// `out.len()` slots and `len <= stride`.
#[cfg(target_arch = "x86_64")]
pub(super) fn hash_strided(
    buffer: &mut [u8],
    stride: usize,
    len: usize,
    out: &mut [Digest],
) -> usize {
    let Some(minimum) = minimum_x16_batch_len() else {
        return 0;
    };
    let Some(padded) = padded_len(len).filter(|&padded| padded <= stride) else {
        return 0;
    };

    cfg_if::cfg_if! {
        if #[cfg(any(
            feature = "std",
            all(
                target_feature = "avx512f",
                target_feature = "avx512bw",
                target_feature = "avx512vl",
            ),
        ))] {
            let bit_len = (len as u64).wrapping_mul(8).to_be_bytes();
            let mut hashed = 0;
            for digests in out.chunks_mut(X16_LANES) {
                let count = digests.len();
                if count < minimum {
                    break;
                }
                let slots = &mut buffer[hashed * stride..(hashed + count) * stride];
                for slot in slots.chunks_exact_mut(stride) {
                    slot[len] = 0x80;
                    slot[len + 1..padded - 8].fill(0);
                    slot[padded - 8..padded].copy_from_slice(&bit_len);
                }

                // Spare lanes repeat the first slot, and only active lanes contribute output.
                let messages: [&[u8]; X16_LANES] = core::array::from_fn(|lane| {
                    let start = if lane < count { lane * stride } else { 0 };
                    &slots[start..start + padded]
                });
                // SAFETY: `minimum_x16_batch_len` established every required target feature.
                unsafe { x86_64::hash_x16_padded(messages, digests) };
                hashed += count;
            }
            hashed
        } else {
            let _ = (buffer, out, padded, minimum);
            0
        }
    }
}

/// Hash two node-length messages, each given as parts, with the pair-hashing
/// kernel for the current CPU.
///
/// Returns `None` when the kernel cannot be used: the required CPU features
/// are unavailable, or the messages don't match one of the known node shapes
/// (a position and two digests, or two digests) as their exact constituent
/// parts.
///
/// Inlined aggressively so the shape matching constant-folds at call sites
/// with fixed-shape inputs (e.g. merkle nodes).
#[inline(always)]
pub(super) fn hash_pair(left: &[&[u8]], right: &[&[u8]]) -> Option<(Digest, Digest)> {
    match (left, right) {
        ([left_pos, left_left, left_right], [right_pos, right_left, right_right]) => dispatch_mmr(
            (*left_pos).try_into().ok()?,
            (*left_left).try_into().ok()?,
            (*left_right).try_into().ok()?,
            (*right_pos).try_into().ok()?,
            (*right_left).try_into().ok()?,
            (*right_right).try_into().ok()?,
        ),
        ([left_a, left_b], [right_a, right_b]) => dispatch_bmt(
            (*left_a).try_into().ok()?,
            (*left_b).try_into().ok()?,
            (*right_a).try_into().ok()?,
            (*right_b).try_into().ok()?,
        ),
        _ => None,
    }
}

/// Dispatch two node-length messages, given as their constituent parts, to
/// the available kernel.
///
/// `aarch64_kernel`/`x86_64_kernel` name the arch-specific kernel functions
/// to invoke once the required CPU features are confirmed. `args` lists the
/// parts each kernel takes.
macro_rules! define_dispatch {
    ($name:ident, $aarch64_kernel:ident, $x86_64_kernel:ident, ($($arg:ident: $ty:ty),+ $(,)?)) => {
        #[inline(always)]
        fn $name($($arg: $ty),+) -> Option<(Digest, Digest)> {
            cfg_if::cfg_if! {
                if #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))] {
                    // SAFETY: The sha2 target feature is statically enabled.
                    Some(unsafe { aarch64::$aarch64_kernel($($arg),+) })
                } else if #[cfg(all(target_arch = "aarch64", feature = "std"))] {
                    if std::arch::is_aarch64_feature_detected!("sha2") {
                        // SAFETY: The sha2 target feature was just detected.
                        return Some(unsafe { aarch64::$aarch64_kernel($($arg),+) });
                    }
                    None
                } else if #[cfg(all(
                    target_arch = "x86_64",
                    any(
                        feature = "std",
                        all(
                            target_feature = "sha",
                            target_feature = "avx2",
                            target_feature = "ssse3",
                            target_feature = "sse4.1",
                        ),
                    ),
                ))] {
                    if supports_sha_ni_kernels() {
                        // SAFETY: `supports_sha_ni_kernels` established every
                        // required target feature.
                        return Some(unsafe { x86_64::$x86_64_kernel($($arg),+) });
                    }
                    None
                } else {
                    let _ = ($($arg),+);
                    None
                }
            }
        }
    };
}

define_dispatch!(
    dispatch_mmr,
    hash_pair_72,
    hash_pair_72,
    (
        left_pos: &[u8; POSITION_LEN],
        left_left: &[u8; DIGEST_LENGTH],
        left_right: &[u8; DIGEST_LENGTH],
        right_pos: &[u8; POSITION_LEN],
        right_left: &[u8; DIGEST_LENGTH],
        right_right: &[u8; DIGEST_LENGTH],
    )
);
define_dispatch!(
    dispatch_bmt,
    hash_pair_64,
    hash_pair_64,
    (
        left_a: &[u8; DIGEST_LENGTH],
        left_b: &[u8; DIGEST_LENGTH],
        right_a: &[u8; DIGEST_LENGTH],
        right_b: &[u8; DIGEST_LENGTH],
    )
);

/// Hash one merkle-shaped message, given as parts, with the single-message
/// kernel for the current CPU.
///
/// Returns `None` when the required CPU features are unavailable or `parts`
/// is not exactly a position and two digests, two digests, or a position and
/// one digest.
///
/// Inlined so the shape match constant-folds at call sites with fixed-shape
/// inputs.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(super) fn hash_single(parts: &[&[u8]]) -> Option<Digest> {
    match parts {
        [pos, left, right] => dispatch_mmr_node(
            (*pos).try_into().ok()?,
            (*left).try_into().ok()?,
            (*right).try_into().ok()?,
        ),
        [first, digest] => {
            let digest = (*digest).try_into().ok()?;
            match first.len() {
                DIGEST_LENGTH => dispatch_bmt_node((*first).try_into().ok()?, digest),
                POSITION_LEN => dispatch_mmr_leaf((*first).try_into().ok()?, digest),
                BMT_POSITION_LEN => dispatch_bmt_leaf((*first).try_into().ok()?, digest),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Dispatch one merkle-shaped message, given as its constituent parts, to
/// its single-message kernel.
///
/// `kernel` names the x86_64 kernel function to invoke once the required
/// CPU features are confirmed. `args` lists the parts the kernel takes.
#[cfg(target_arch = "x86_64")]
macro_rules! define_single_dispatch {
    ($name:ident, $kernel:ident, ($($arg:ident: $ty:ty),+ $(,)?)) => {
        #[inline(always)]
        fn $name($($arg: $ty),+) -> Option<Digest> {
            cfg_if::cfg_if! {
                if #[cfg(any(
                    feature = "std",
                    all(
                        target_feature = "sha",
                        target_feature = "avx2",
                        target_feature = "ssse3",
                        target_feature = "sse4.1",
                    ),
                ))] {
                    if supports_sha_ni_kernels() {
                        // SAFETY: `supports_sha_ni_kernels` established every
                        // required target feature.
                        return Some(unsafe { x86_64::$kernel($($arg),+) });
                    }
                    None
                } else {
                    let _ = ($($arg),+);
                    None
                }
            }
        }
    };
}

#[cfg(target_arch = "x86_64")]
define_single_dispatch!(
    dispatch_mmr_node,
    hash_72,
    (
        pos: &[u8; POSITION_LEN],
        left: &[u8; DIGEST_LENGTH],
        right: &[u8; DIGEST_LENGTH],
    )
);
#[cfg(target_arch = "x86_64")]
define_single_dispatch!(
    dispatch_bmt_node,
    hash_64,
    (left: &[u8; DIGEST_LENGTH], right: &[u8; DIGEST_LENGTH])
);
#[cfg(target_arch = "x86_64")]
define_single_dispatch!(
    dispatch_mmr_leaf,
    hash_40,
    (pos: &[u8; POSITION_LEN], digest: &[u8; DIGEST_LENGTH])
);
#[cfg(target_arch = "x86_64")]
define_single_dispatch!(
    dispatch_bmt_leaf,
    hash_36,
    (pos: &[u8; BMT_POSITION_LEN], digest: &[u8; DIGEST_LENGTH])
);
