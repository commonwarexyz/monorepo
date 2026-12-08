//! MAC tags, exact tag-length sizing, and bit-packed tag sequences.

use bytes::{Buf as _, BufMut};
use commonware_codec::{
    Buf, EncodeSize, Error, RangeCfg, Read, Write, varint::MAX_U32_VARINT_SIZE,
};
use commonware_consensus::types::Epoch;
use commonware_cryptography::sha256::Digest as Sha256Digest;
use commonware_utils::{Faults, N5f1, Participant};
use num_bigint::BigUint;
use std::fmt;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default security parameter in bits: beyond primitive advantages, forgery probability is at most `2^-SECURITY_BITS`.
pub const SECURITY_BITS: u32 = 128;

/// Default base-2 logarithm of the transaction budget `Q`.
pub const LOG2_TRANSACTIONS: u32 = 60;

/// Maximum tag length in bits (the full keyed BLAKE3 output).
pub const MAX_TAG_BITS: u32 = 256;

const TAG_BYTES: usize = (MAX_TAG_BITS / 8) as usize;

/// Tag input binding mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Binding {
    /// Algorithm 1: tag covers the epoch and transaction digest only.
    #[default]
    None,
    /// Section 4 optimization: tag also covers the proposer's participant index.
    Proposer,
}

/// Errors returned when deriving a tag length with [`tag_bits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TagBitsError {
    /// Committee size `n` is below 6 (tolerates zero faults under `N5f1`).
    #[error("committee size {0} is below the minimum of 6")]
    CommitteeTooSmall(u32),
    /// No tag length up to 256 bits satisfies the requested security bound.
    #[error("no tag length up to {MAX_TAG_BITS} bits satisfies the security bound")]
    ExceedsMaxBits,
}

/// Computes the smallest tag length `t` in `1..=256` satisfying the paper's exact binomial tail
/// bound for `n` validators under `N5f1`.
///
/// ```text
/// m = n - f,  f = N5f1::max_faults(n)  (requires n >= 6 so f >= 1)
/// None:      a = f,  mult = 2^log2_transactions          (requires f <= 2^t)
/// Proposer:  a = 1,  mult = f * 2^log2_transactions
/// smallest t with  mult * sum_{i=f+1..=m} C(m,i) * a^i * (2^t - a)^(m-i) <= 2^(t*m - security)
/// ```
///
/// Uses exact arbitrary-precision integer arithmetic so every node derives the same length.
pub fn tag_bits(
    n: u32,
    security_bits: u32,
    log2_transactions: u32,
    binding: Binding,
) -> Result<u32, TagBitsError> {
    if n < 6 {
        return Err(TagBitsError::CommitteeTooSmall(n));
    }
    let f = N5f1::max_faults(n);
    let m = n - f;
    let a = match binding {
        Binding::None => f,
        Binding::Proposer => 1,
    };

    // Precompute C(m, i) * a^i for i = f+1..=m once, independent of t.
    let mut weighted = Vec::with_capacity((m - f) as usize);
    let mut c = BigUint::from(1u32);
    let a_big = BigUint::from(a);
    let mut a_pow = if a == 1 {
        BigUint::from(1u32)
    } else {
        a_big.pow(f + 1)
    };
    for i in 1..=m {
        c = (c * (m - i + 1)) / i;
        if i > f {
            if a == 1 {
                weighted.push(c.clone());
            } else {
                weighted.push(&c * &a_pow);
                a_pow *= &a_big;
            }
        }
    }

    let shift = u64::from(security_bits) + u64::from(log2_transactions);
    let satisfies = |t: u32| -> bool {
        let exp = u64::from(t) * u64::from(m);
        if exp < shift {
            return false;
        }
        let two_t = BigUint::from(1u32) << t;
        if two_t < a_big {
            return false;
        }
        let b = two_t - &a_big;

        // Evaluate sum_{i=f+1..=m} weighted[i] * b^(m-i) from i = m down to f+1.
        let mut sum = BigUint::ZERO;
        let mut b_pow = BigUint::from(1u32);
        for w in weighted.iter().rev() {
            sum += w * &b_pow;
            b_pow *= &b;
        }
        if matches!(binding, Binding::Proposer) {
            sum *= BigUint::from(f);
        }
        let rhs = BigUint::from(1u32) << (exp - shift);
        sum <= rhs
    };

    // The binomial tail is strictly decreasing in t, so binary search finds the minimum.
    let mut lo = if a <= 1 {
        1
    } else {
        32 - (a - 1).leading_zeros()
    };
    let mut hi = MAX_TAG_BITS;
    if lo > hi || !satisfies(hi) {
        return Err(TagBitsError::ExceedsMaxBits);
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if satisfies(mid) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Ok(lo)
}

/// First `t` bits of a keyed BLAKE3 output, stored MSB-first with trailing bits zeroed.
#[derive(Clone, Copy, Debug)]
pub struct Tag([u8; TAG_BYTES]);

impl Tag {
    /// Returns the all-zero tag.
    pub const fn zero() -> Self {
        Self([0u8; TAG_BYTES])
    }

    /// Returns the raw 32-byte representation (bits past the tag length are zero).
    pub const fn as_bytes(&self) -> &[u8; TAG_BYTES] {
        &self.0
    }

    /// Keeps the first `bits` bits (MSB-first) of `output` and clears the rest.
    fn truncate(mut output: [u8; TAG_BYTES], bits: u32) -> Self {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        let whole = (bits / 8) as usize;
        if whole < TAG_BYTES {
            output[whole] &= !(0xffu8 >> (bits % 8));
            output[whole + 1..].fill(0);
        }
        Self(output)
    }
}

impl PartialEq for Tag {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for Tag {}

/// Secret 32-byte MAC key shared between one user and one validator for one epoch.
///
/// Zeroizes on drop and omits key material from `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TagKey([u8; 32]);

impl TagKey {
    /// Wraps raw 32-byte key material.
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    /// Returns the underlying key bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Computes a `bits`-bit MAC tag for `digest` under `binding` and `epoch`.
    ///
    /// `proposer` is included in the MAC input only under [`Binding::Proposer`].
    ///
    /// # Panics
    ///
    /// Panics if `bits` is not in `1..=256`.
    pub fn tag(
        &self,
        binding: Binding,
        epoch: Epoch,
        proposer: Participant,
        digest: &Sha256Digest,
        bits: u32,
    ) -> Tag {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        let mut msg = [0u8; 1 + 8 + 4 + 32];
        let len = match binding {
            Binding::None => {
                msg[0] = 0x00;
                msg[1..9].copy_from_slice(&epoch.get().to_be_bytes());
                msg[9..41].copy_from_slice(digest.as_ref());
                41
            }
            Binding::Proposer => {
                msg[0] = 0x01;
                msg[1..9].copy_from_slice(&epoch.get().to_be_bytes());
                msg[9..13].copy_from_slice(&proposer.get().to_be_bytes());
                msg[13..45].copy_from_slice(digest.as_ref());
                45
            }
        };
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        hasher.update(&msg[..len]);
        let output = *hasher.finalize().as_bytes();
        hasher.zeroize();
        Tag::truncate(output, bits)
    }
}

impl fmt::Debug for TagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TagKey([redacted])")
    }
}

/// A sequence of fixed-length `bits`-bit tags packed MSB-first without inter-tag padding.
///
/// Unused bits in the last byte are zero on encode and enforced to be zero on decode.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Tags {
    bits: u32,
    len: usize,
    data: Vec<u8>,
}

impl Tags {
    /// Creates an empty sequence for tags of `bits` bits.
    ///
    /// # Panics
    ///
    /// Panics if `bits` is not in `1..=256`.
    pub const fn new(bits: u32) -> Self {
        assert!(
            bits >= 1 && bits <= MAX_TAG_BITS,
            "tag length must be in 1..=256"
        );
        Self {
            bits,
            len: 0,
            data: Vec::new(),
        }
    }

    /// Creates an empty sequence pre-allocated for `capacity` tags of `bits` bits.
    pub fn with_capacity(bits: u32, capacity: usize) -> Self {
        let mut tags = Self::new(bits);
        tags.data.reserve(packed_bytes(bits, capacity));
        tags
    }

    /// Returns the length of each tag in bits.
    pub const fn bits(&self) -> u32 {
        self.bits
    }

    /// Returns the number of tags stored.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the sequence contains no tags.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Builds a packed tag sequence from an exact-size iterator without intermediate
    /// reallocations.
    pub fn from_tags(bits: u32, tags: impl ExactSizeIterator<Item = Tag>) -> Self {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        let len = tags.len();
        let mut data = vec![0u8; packed_bytes(bits, len)];
        let bits_usize = bits as usize;
        if bits <= 32 {
            let mask = if bits == 32 {
                u32::MAX
            } else {
                !((1u32 << (32 - bits)) - 1)
            };
            for (i, tag) in tags.take(len).enumerate() {
                let raw = u32::from_be_bytes([tag.0[0], tag.0[1], tag.0[2], tag.0[3]]);
                let val = u64::from(raw & mask) << 32;
                let start = i * bits_usize;
                let byte_pos = start / 8;
                let bit_off = start % 8;
                let shifted = (val >> bit_off).to_be_bytes();
                let write_len = (bit_off + bits_usize).div_ceil(8);
                let end = (byte_pos + write_len).min(data.len());
                for (k, dst) in data[byte_pos..end].iter_mut().enumerate() {
                    *dst |= shifted[k];
                }
            }
        } else {
            for (i, tag) in tags.take(len).enumerate() {
                write_tag_into(&mut data, bits, i, &tag);
            }
        }
        Self { bits, len, data }
    }

    /// Appends every tag from `other` in order.
    ///
    /// # Panics
    ///
    /// Panics if `other.bits() != self.bits()`.
    pub(crate) fn extend_from_tags(&mut self, other: &Self) {
        assert_eq!(self.bits, other.bits, "tag bit widths must match");
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            self.len = other.len;
            self.data.extend_from_slice(&other.data);
            return;
        }
        let old_bits = self.len * self.bits as usize;
        let new_len = self.len + other.len;
        let new_bytes = packed_bytes(self.bits, new_len);
        let shift = old_bits % 8;
        if shift == 0 {
            self.data.extend_from_slice(&other.data);
            debug_assert_eq!(self.data.len(), new_bytes);
        } else {
            let start_byte = old_bits / 8;
            self.data.resize(new_bytes, 0);
            for (i, &byte) in other.data.iter().enumerate() {
                let dst = start_byte + i;
                self.data[dst] |= byte >> shift;
                if dst + 1 < new_bytes {
                    self.data[dst + 1] |= byte << (8 - shift);
                }
            }
        }
        self.len = new_len;
    }

    /// Returns a new [`Tags`] containing `self` followed by `other` in a single allocation.
    ///
    /// # Panics
    ///
    /// Panics if `other.bits() != self.bits()`.
    pub(crate) fn concat(&self, other: &Self) -> Self {
        assert_eq!(self.bits, other.bits, "tag bit widths must match");
        let new_len = self.len + other.len;
        let mut data = Vec::with_capacity(packed_bytes(self.bits, new_len));
        data.extend_from_slice(&self.data);
        let mut combined = Self {
            bits: self.bits,
            len: self.len,
            data,
        };
        combined.extend_from_tags(other);
        combined
    }

    /// Appends `tag`, keeping its first `self.bits()` bits.
    pub fn push(&mut self, tag: &Tag) {
        let tag = Tag::truncate(tag.0, self.bits);
        let start = self.len * self.bits as usize;
        self.len += 1;
        self.data.resize(packed_bytes(self.bits, self.len), 0);

        let shift = start % 8;
        let bytes = (self.bits as usize).div_ceil(8);
        for (offset, byte) in tag.0[..bytes].iter().enumerate() {
            let position = start / 8 + offset;
            self.data[position] |= byte >> shift;
            if shift != 0 && position + 1 < self.data.len() {
                self.data[position + 1] |= byte << (8 - shift);
            }
        }
    }

    /// Returns the tag at `index`, or `None` if out of bounds.
    pub fn get(&self, index: usize) -> Option<Tag> {
        if index >= self.len {
            return None;
        }
        let start = index * self.bits as usize;
        let shift = start % 8;
        let bytes = (self.bits as usize).div_ceil(8);
        let mut output = [0u8; TAG_BYTES];
        for (offset, byte) in output[..bytes].iter_mut().enumerate() {
            let position = start / 8 + offset;
            *byte = self.data[position] << shift;
            if shift != 0 && position + 1 < self.data.len() {
                *byte |= self.data[position + 1] >> (8 - shift);
            }
        }
        Some(Tag::truncate(output, self.bits))
    }

    /// Iterates over the stored tags in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = Tag> + '_ {
        (0..self.len).map(|i| self.get(i).expect("index in bounds"))
    }

    /// Returns the packed tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the packed byte width for `len` tags of `bits` bits.
    pub const fn packed_len(bits: u32, len: usize) -> usize {
        packed_bytes(bits, len)
    }

    /// Wraps pre-packed column bytes whose trailing slack bits are already zeroed.
    ///
    /// # Panics
    ///
    /// Panics if `bits` is outside `1..=256`, `data.len()` does not match `packed_len(bits, len)`,
    /// or any trailing padding bit is non-zero.
    pub(crate) fn from_packed_bytes(bits: u32, len: usize, data: Vec<u8>) -> Self {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        assert_eq!(
            data.len(),
            packed_bytes(bits, len),
            "packed tag byte length mismatch"
        );
        let rem = (len * bits as usize) % 8;
        assert!(
            rem == 0
                || data
                    .last()
                    .is_none_or(|&b| b & ((1u8 << (8 - rem)) - 1) == 0),
            "packed tag bytes must have zeroed trailing padding bits"
        );
        Self { bits, len, data }
    }

    /// Builds a column of `count` tags by extracting `col_idx` from a contiguous `flat` matrix
    /// of `count` rows, each `row_bytes` bytes wide.
    ///
    /// Uses word-sized reads and a `u64` bit accumulator when `bits <= 56`.
    pub fn from_flat_column(
        bits: u32,
        col_idx: usize,
        count: usize,
        row_bytes: usize,
        flat: &[u8],
    ) -> Self {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        let total_bytes = packed_bytes(bits, count);
        let mut data = vec![0u8; total_bytes];
        if count == 0 || row_bytes == 0 {
            return Self {
                bits,
                len: count,
                data,
            };
        }
        let bits_usize = bits as usize;
        let src_bit = col_idx * bits_usize;
        let src_byte = src_bit / 8;
        let src_shift = src_bit % 8;
        if bits_usize <= 56 && src_byte < row_bytes {
            let src_need = (src_shift + bits_usize).div_ceil(8);
            let mask = (1u64 << bits_usize) - 1;
            let shift_right_8 = 64 - src_shift - bits_usize;
            let shift_right_n = src_need * 8 - src_shift - bits_usize;
            let mut acc: u64 = 0;
            let mut acc_bits: usize = 0;
            let mut out_pos: usize = 0;
            let fast_8 = src_byte + 8 <= row_bytes;
            for r in 0..count {
                let base = r * row_bytes + src_byte;
                let val = if fast_8 {
                    let word = u64::from_be_bytes(
                        flat[base..base + 8].try_into().expect("8 bytes in row"),
                    );
                    (word >> shift_right_8) & mask
                } else {
                    let avail = (row_bytes - src_byte).min(src_need);
                    let mut raw = 0u64;
                    for b in 0..avail {
                        raw = (raw << 8) | u64::from(flat[base + b]);
                    }
                    raw <<= (src_need - avail) * 8;
                    (raw >> shift_right_n) & mask
                };
                acc = (acc << bits_usize) | val;
                acc_bits += bits_usize;
                while acc_bits >= 8 {
                    acc_bits -= 8;
                    data[out_pos] = (acc >> acc_bits) as u8;
                    out_pos += 1;
                }
            }
            if acc_bits > 0 {
                data[out_pos] = (acc << (8 - acc_bits)) as u8;
            }
        } else {
            let row_tags = row_bytes * 8 / bits_usize;
            for r in 0..count {
                let row_slice = &flat[r * row_bytes..(r + 1) * row_bytes];
                if col_idx < row_tags {
                    let tmp = Self {
                        bits,
                        len: row_tags,
                        data: row_slice.to_vec(),
                    };
                    if let Some(tag) = tmp.get(col_idx) {
                        write_tag_into(&mut data, bits, r, &tag);
                    }
                }
            }
        }
        Self {
            bits,
            len: count,
            data,
        }
    }

    /// Builds one validator's column of `count` tags at `col_idx` from `rows` in one
    /// pre-sized buffer without repeated reallocations.
    pub fn from_column_iter<'a>(
        bits: u32,
        col_idx: usize,
        count: usize,
        rows: impl Iterator<Item = &'a Self>,
    ) -> Self {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        let mut data = vec![0u8; packed_bytes(bits, count)];
        let bits_usize = bits as usize;
        if bits <= 56 {
            let mask = (1u64 << bits) - 1;
            let src_bit = col_idx * bits_usize;
            let src_byte = src_bit / 8;
            let src_shift = src_bit % 8;
            let src_need = (src_shift + bits_usize).div_ceil(8);
            for (dst_idx, row) in rows.take(count).enumerate() {
                if col_idx >= row.len || row.bits != bits {
                    if let Some(tag) = row.get(col_idx) {
                        write_tag_into(&mut data, bits, dst_idx, &tag);
                    }
                    continue;
                }
                let mut raw = 0u64;
                let avail = row.data.len().saturating_sub(src_byte).min(src_need);
                for b in 0..avail {
                    raw = (raw << 8) | u64::from(row.data[src_byte + b]);
                }
                raw <<= (src_need - avail) * 8;
                let val = (raw >> (src_need * 8 - src_shift - bits_usize)) & mask;
                let dst_bit = dst_idx * bits_usize;
                let dst_byte = dst_bit / 8;
                let dst_shift = dst_bit % 8;
                let dst_need = (dst_shift + bits_usize).div_ceil(8);
                let shifted = val << (dst_need * 8 - dst_shift - bits_usize);
                for b in 0..dst_need {
                    data[dst_byte + b] |= ((shifted >> ((dst_need - 1 - b) * 8)) & 0xff) as u8;
                }
            }
        } else {
            for (dst_idx, row) in rows.take(count).enumerate() {
                let tag = row.get(col_idx).unwrap_or_else(Tag::zero);
                write_tag_into(&mut data, bits, dst_idx, &tag);
            }
        }
        Self {
            bits,
            len: count,
            data,
        }
    }

    /// Returns an upper bound on the encoded size of at most `max_len` tags of `bits` bits.
    pub fn max_encode_size(bits: u32, max_len: usize) -> usize {
        assert!(
            (1..=MAX_TAG_BITS).contains(&bits),
            "tag length must be in 1..={MAX_TAG_BITS}"
        );
        u32::try_from(max_len).expect("max_len must fit u32");
        MAX_U32_VARINT_SIZE + packed_bytes(bits, max_len)
    }
}

const fn packed_bytes(bits: u32, len: usize) -> usize {
    (len * bits as usize).div_ceil(8)
}

fn write_tag_into(data: &mut [u8], bits: u32, index: usize, tag: &Tag) {
    let tag = Tag::truncate(tag.0, bits);
    let start = index * bits as usize;
    let shift = start % 8;
    let bytes = (bits as usize).div_ceil(8);
    for (offset, byte) in tag.0[..bytes].iter().enumerate() {
        let position = start / 8 + offset;
        data[position] |= byte >> shift;
        if shift != 0 && position + 1 < data.len() {
            data[position + 1] |= byte << (8 - shift);
        }
    }
}

impl Write for Tags {
    fn write(&self, buf: &mut impl BufMut) {
        self.len.write(buf);
        buf.put_slice(&self.data);
    }
}

impl EncodeSize for Tags {
    fn encode_size(&self) -> usize {
        self.len.encode_size() + self.data.len()
    }
}

impl Read for Tags {
    /// `(tag_bits, count_range)`: tag length in bits and allowed tag count range.
    type Cfg = (u32, RangeCfg<usize>);

    fn read_cfg(buf: &mut impl Buf, (bits, range): &Self::Cfg) -> Result<Self, Error> {
        if *bits == 0 || *bits > MAX_TAG_BITS {
            return Err(Error::Invalid("Tags", "tag length out of range"));
        }
        let len = usize::read_cfg(buf, range)?;
        let total_bits = len
            .checked_mul(*bits as usize)
            .ok_or(Error::Invalid("Tags", "length overflow"))?;
        let bytes = total_bits.div_ceil(8);
        if buf.remaining() < bytes {
            return Err(Error::EndOfBuffer);
        }
        let mut data = vec![0u8; bytes];
        buf.copy_to_slice(&mut data);

        // Enforce canonical encoding: unused bits in the final byte must be zero.
        let used = total_bits % 8;
        if used != 0 && data[bytes - 1] & (0xffu8 >> used) != 0 {
            return Err(Error::Invalid("Tags", "non-zero padding"));
        }
        Ok(Self {
            bits: *bits,
            len,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{Copying, Decode, Encode};
    use commonware_utils::test_rng;
    use rand::RngExt as _;

    #[test]
    fn tag_bits_table_1_and_q40() {
        // Paper Table 1: security = 128, log2 Q = 60.
        for (n, none, proposer) in [
            (6, 96, 96),
            (51, 24, 21),
            (256, 13, 7),
            (501, 12, 5),
            (1001, 12, 4),
        ] {
            assert_eq!(
                tag_bits(n, SECURITY_BITS, LOG2_TRANSACTIONS, Binding::None),
                Ok(none),
                "Table 1 None mismatch at n={n}"
            );
            assert_eq!(
                tag_bits(n, SECURITY_BITS, LOG2_TRANSACTIONS, Binding::Proposer),
                Ok(proposer),
                "Table 1 Proposer mismatch at n={n}"
            );
        }

        // Exact check at security = 128, log2 Q = 40.
        for (n, none, proposer) in [(6, 86, 86), (11, 60, 59), (16, 46, 45), (50, 23, 21)] {
            assert_eq!(
                tag_bits(n, 128, 40, Binding::None),
                Ok(none),
                "Q=2^40 None mismatch at n={n}"
            );
            assert_eq!(
                tag_bits(n, 128, 40, Binding::Proposer),
                Ok(proposer),
                "Q=2^40 Proposer mismatch at n={n}"
            );
        }
    }

    #[test]
    fn tag_bits_errors_on_small_committee_or_unreachable_bound() {
        for n in 0..6 {
            for binding in [Binding::None, Binding::Proposer] {
                assert_eq!(
                    tag_bits(n, 128, 60, binding),
                    Err(TagBitsError::CommitteeTooSmall(n)),
                );
            }
        }

        for binding in [Binding::None, Binding::Proposer] {
            assert_eq!(
                tag_bits(6, 512, 60, binding),
                Err(TagBitsError::ExceedsMaxBits),
            );
        }
    }

    #[test]
    fn tag_input_sensitivity_and_proposer_binding() {
        let key_a = TagKey::new([0x11; 32]);
        let key_b = TagKey::new([0x22; 32]);
        let digest_a = Sha256Digest::from([0xaa; 32]);
        let digest_b = Sha256Digest::from([0xbb; 32]);
        let epoch_a = Epoch::new(1);
        let epoch_b = Epoch::new(2);
        let proposer_a = Participant::new(0);
        let proposer_b = Participant::new(1);

        let base = key_a.tag(Binding::Proposer, epoch_a, proposer_a, &digest_a, 128);
        assert_eq!(
            base,
            key_a.tag(Binding::Proposer, epoch_a, proposer_a, &digest_a, 128)
        );
        assert_ne!(
            base,
            key_b.tag(Binding::Proposer, epoch_a, proposer_a, &digest_a, 128)
        );
        assert_ne!(
            base,
            key_a.tag(Binding::None, epoch_a, proposer_a, &digest_a, 128)
        );
        assert_ne!(
            base,
            key_a.tag(Binding::Proposer, epoch_b, proposer_a, &digest_a, 128)
        );
        assert_ne!(
            base,
            key_a.tag(Binding::Proposer, epoch_a, proposer_b, &digest_a, 128)
        );
        assert_ne!(
            base,
            key_a.tag(Binding::Proposer, epoch_a, proposer_a, &digest_b, 128)
        );

        // Under Binding::None, the proposer index is ignored while key, epoch, and digest matter.
        let none_base = key_a.tag(Binding::None, epoch_a, proposer_a, &digest_a, 128);
        assert_eq!(
            none_base,
            key_a.tag(Binding::None, epoch_a, proposer_b, &digest_a, 128)
        );
        assert_ne!(
            none_base,
            key_b.tag(Binding::None, epoch_a, proposer_a, &digest_a, 128)
        );
        assert_ne!(
            none_base,
            key_a.tag(Binding::None, epoch_b, proposer_a, &digest_a, 128)
        );
        assert_ne!(
            none_base,
            key_a.tag(Binding::None, epoch_a, proposer_a, &digest_b, 128)
        );

        // Exact PRF input framing and prefix truncation for both bindings.
        let mut none_input = Vec::with_capacity(41);
        none_input.push(0x00);
        none_input.extend_from_slice(&epoch_a.get().to_be_bytes());
        none_input.extend_from_slice(digest_a.as_ref());
        let expected_none = *blake3::keyed_hash(key_a.as_bytes(), &none_input).as_bytes();

        let mut prop_input = Vec::with_capacity(45);
        prop_input.push(0x01);
        prop_input.extend_from_slice(&epoch_a.get().to_be_bytes());
        prop_input.extend_from_slice(&proposer_a.get().to_be_bytes());
        prop_input.extend_from_slice(digest_a.as_ref());
        let expected_prop = *blake3::keyed_hash(key_a.as_bytes(), &prop_input).as_bytes();

        for bits in [1, 7, 8, 9, 13, 64, 128, 255, MAX_TAG_BITS] {
            assert_eq!(
                key_a.tag(Binding::None, epoch_a, proposer_a, &digest_a, bits),
                Tag::truncate(expected_none, bits)
            );
            assert_eq!(
                key_a.tag(Binding::Proposer, epoch_a, proposer_a, &digest_a, bits),
                Tag::truncate(expected_prop, bits)
            );
        }
    }

    #[test]
    fn tag_key_debug_omits_key_bytes() {
        let key = TagKey::new([0xab; 32]);
        assert_eq!(format!("{key:?}"), "TagKey([redacted])");
    }

    #[test]
    fn tags_from_tags_and_columns_match_push_across_bit_lengths() {
        let mut rng = test_rng();
        for bits in [
            1u32, 5, 7, 8, 9, 13, 21, 24, 31, 32, 33, 55, 56, 57, 64, 96, 128, 255, 256,
        ] {
            let rows_count = 11usize;
            let cols_count = 9usize;
            let mut rows = Vec::with_capacity(rows_count);
            for _ in 0..rows_count {
                let mut items = Vec::with_capacity(cols_count);
                let mut pushed = Tags::with_capacity(bits, cols_count);
                for _ in 0..cols_count {
                    let mut raw = [0u8; TAG_BYTES];
                    rng.fill(&mut raw);
                    let tag = Tag(raw);
                    pushed.push(&tag);
                    items.push(tag);
                }
                let bulk = Tags::from_tags(bits, items.into_iter());
                assert_eq!(bulk, pushed, "from_tags mismatch at bits={bits}");
                rows.push(bulk);
            }

            let row_bytes = Tags::packed_len(bits, cols_count);
            let mut flat = vec![0u8; rows_count * row_bytes];
            for (r, row) in rows.iter().enumerate() {
                flat[r * row_bytes..(r + 1) * row_bytes].copy_from_slice(row.as_bytes());
            }
            for col in 0..cols_count {
                let mut expected = Tags::with_capacity(bits, rows_count);
                for row in &rows {
                    expected.push(&row.get(col).unwrap());
                }
                let from_flat = Tags::from_flat_column(bits, col, rows_count, row_bytes, &flat);
                let from_iter = Tags::from_column_iter(bits, col, rows_count, rows.iter());
                assert_eq!(
                    from_flat, expected,
                    "from_flat_column mismatch bits={bits} col={col}"
                );
                assert_eq!(
                    from_iter, expected,
                    "from_column_iter mismatch bits={bits} col={col}"
                );
            }
        }
    }

    #[test]
    fn tags_roundtrip_all_bit_lengths() {
        let mut rng = test_rng();
        for bits in 1..=MAX_TAG_BITS {
            for count in [0usize, 1, 2, 3, 7, 8, 9, 17] {
                let mut expected = Vec::with_capacity(count);
                let mut tags = Tags::with_capacity(bits, count);
                for _ in 0..count {
                    let mut raw = [0u8; TAG_BYTES];
                    rng.fill(&mut raw);
                    let tag = Tag::truncate(raw, bits);
                    tags.push(&tag);
                    expected.push(tag);
                }

                assert_eq!(tags.bits(), bits);
                assert_eq!(tags.len(), count);
                assert_eq!(tags.is_empty(), count == 0);
                for (i, want) in expected.iter().enumerate() {
                    assert_eq!(tags.get(i), Some(*want));
                }
                assert_eq!(tags.get(count), None);

                let encoded = tags.encode();
                assert_eq!(encoded.len(), tags.encode_size());
                assert!(encoded.len() <= Tags::max_encode_size(bits, count));

                let decoded = Tags::decode_cfg(encoded, &(bits, RangeCfg::from(..=count))).unwrap();
                assert_eq!(decoded, tags);
                assert_eq!(decoded.iter().collect::<Vec<_>>(), expected);
            }
        }
    }

    #[test]
    fn tags_decode_rejects_malformed_inputs() {
        // Non-zero trailing padding bits must be refused.
        let mut tags = Tags::new(5);
        tags.push(&Tag::truncate([0xff; 32], 5));
        let mut bad_pad = tags.encode().to_vec();
        *bad_pad.last_mut().unwrap() |= 0x01;
        assert!(Tags::decode_cfg(Copying(&bad_pad), &(5, RangeCfg::from(..=4))).is_err());

        // Count outside RangeCfg must be refused (above max and below min).
        let mut three = Tags::new(13);
        for b in [0x11, 0x22, 0x33] {
            three.push(&Tag::truncate([b; 32], 13));
        }
        let encoded = three.encode();
        assert!(Tags::decode_cfg(encoded.clone(), &(13, RangeCfg::from(..=2))).is_err());
        assert!(Tags::decode_cfg(encoded.clone(), &(13, RangeCfg::from(4..=10))).is_err());
        assert!(Tags::decode_cfg(encoded.clone(), &(13, RangeCfg::from(3..=3))).is_ok());

        // Every truncated prefix fails to decode.
        for cut in 0..encoded.len() {
            assert!(
                Tags::decode_cfg(Copying(&encoded[..cut]), &(13, RangeCfg::from(..=10))).is_err()
            );
        }

        // Invalid bit widths fail to decode.
        assert!(Tags::decode_cfg(encoded.clone(), &(0, RangeCfg::from(..=10))).is_err());
        assert!(Tags::decode_cfg(encoded, &(MAX_TAG_BITS + 1, RangeCfg::from(..=10))).is_err());
    }

    #[test]
    fn from_tags_caps_at_declared_exact_size_len() {
        // An adversarial safe ExactSizeIterator that yields more elements than its declared len
        // must not index past the allocated buffer.
        struct LyingIter {
            reported: usize,
            remaining: usize,
        }
        impl Iterator for LyingIter {
            type Item = Tag;
            fn next(&mut self) -> Option<Tag> {
                if self.remaining == 0 {
                    return None;
                }
                self.remaining -= 1;
                Some(Tag([0xa5; 32]))
            }
            fn size_hint(&self) -> (usize, Option<usize>) {
                (self.reported, Some(self.reported))
            }
        }
        impl ExactSizeIterator for LyingIter {}

        for bits in [25u32, 64u32] {
            let tags = Tags::from_tags(
                bits,
                LyingIter {
                    reported: 2,
                    remaining: 5,
                },
            );
            assert_eq!(tags.len(), 2);
            assert_eq!(tags.get(0), Some(Tag::truncate([0xa5; 32], bits)));
            assert_eq!(tags.get(1), Some(Tag::truncate([0xa5; 32], bits)));
            assert_eq!(tags.get(2), None);
        }
    }

    #[test]
    fn tags_extend_from_tags_matches_concatenation() {
        let mut rng = test_rng();
        for bits in [1u32, 4, 5, 7, 8, 13, 23, 25, 32, 64, 129, 256] {
            for len_a in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 17] {
                for len_b in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 17] {
                    let mut raw_a = Vec::with_capacity(len_a);
                    for _ in 0..len_a {
                        let mut raw = [0u8; TAG_BYTES];
                        rng.fill(&mut raw);
                        raw_a.push(Tag::truncate(raw, bits));
                    }
                    let mut raw_b = Vec::with_capacity(len_b);
                    for _ in 0..len_b {
                        let mut raw = [0u8; TAG_BYTES];
                        rng.fill(&mut raw);
                        raw_b.push(Tag::truncate(raw, bits));
                    }

                    let mut combined = Tags::from_tags(bits, raw_a.iter().copied());
                    let suffix = Tags::from_tags(bits, raw_b.iter().copied());
                    combined.extend_from_tags(&suffix);

                    let expected_vec: Vec<Tag> = raw_a.into_iter().chain(raw_b).collect();
                    let expected = Tags::from_tags(bits, expected_vec.into_iter());
                    assert_eq!(
                        combined, expected,
                        "mismatch for bits={bits}, len_a={len_a}, len_b={len_b}"
                    );
                    let encoded = combined.encode();
                    let decoded =
                        Tags::decode_cfg(encoded, &(bits, RangeCfg::from(..=(len_a + len_b))))
                            .expect("extended tags must have zero trailing padding");
                    assert_eq!(decoded, expected);
                }
            }
        }
    }

    #[test]
    fn from_packed_bytes_enforces_invariants() {
        // Valid inputs across aligned and unaligned bit widths round-trip identically.
        for (bits, count) in [(1u32, 0usize), (1, 5), (13, 7), (25, 11), (64, 4)] {
            let mut tags = Tags::new(bits);
            for i in 0..count {
                let raw = [(i as u8).wrapping_mul(37).wrapping_add(1); TAG_BYTES];
                tags.push(&Tag::truncate(raw, bits));
            }
            let wrapped = Tags::from_packed_bytes(bits, count, tags.as_bytes().to_vec());
            assert_eq!(wrapped, tags);
        }

        // Wrong byte length panics.
        assert!(
            std::panic::catch_unwind(|| {
                Tags::from_packed_bytes(25, 2, vec![0u8; 6]);
            })
            .is_err()
        );

        // Non-zero trailing padding bits panic (25 * 1 = 25 bits -> 4 bytes, low 7 bits must be 0).
        assert!(
            std::panic::catch_unwind(|| {
                Tags::from_packed_bytes(25, 1, vec![0u8, 0, 0, 0x01]);
            })
            .is_err()
        );

        // Out-of-range bit width panics.
        assert!(
            std::panic::catch_unwind(|| {
                Tags::from_packed_bytes(0, 0, Vec::new());
            })
            .is_err()
        );
    }
}
