//! Sequential proposal-digest stretching for Salted Sugar-QUASI.

use crate::{Blake3, HashFamily, Sha3, Sha256, rs::DIGEST_LEN};
use commonware_cryptography::Hasher as _;
use commonware_cryptography_blake3::keyed_hash as blake3_keyed_hash;
use commonware_cryptography_keccak::{Permute as KeccakPermute, WORDS as KECCAK_WORDS};
use commonware_cryptography_sha2::sha256;
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};

/// Domain-separates sequential proposal-digest stretching steps for Salted Sugar-QUASI.
const DOMAIN_STRETCH: &[u8] = b"_COMMONWARE_CRYPTOGRAPHY_QUASI_SUGAR_STRETCH";

pub(crate) mod private {
    pub trait SealedStretch {}
}

/// Hash family supporting sequential proposal-digest stretching for Salted Sugar-QUASI.
///
/// Sealed to [Blake3], [Sha256] and [Sha3].
pub trait StretchFamily: HashFamily + private::SealedStretch {
    /// Applies `steps` sequential domain-separated stretching steps to `digest`.
    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN];
}

impl private::SealedStretch for Blake3 {}
impl StretchFamily for Blake3 {
    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN] {
        if steps <= 1 {
            return *digest;
        }
        let key: [u8; 32] = <Self as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, digest]).into();
        let mut state = *digest;
        let mut block = [0u8; 36];
        for step in 1..steps {
            block[..4].copy_from_slice(&step.to_le_bytes());
            block[4..].copy_from_slice(&state);
            state = *blake3_keyed_hash(&key, &block).as_bytes();
        }
        state
    }
}

impl private::SealedStretch for Sha256 {}
impl StretchFamily for Sha256 {
    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN] {
        if steps <= 1 {
            return *digest;
        }
        let key: [u8; 32] = <Self as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, digest]).into();
        dispatch(Sha256StretchOp {
            key,
            digest: *digest,
            steps,
        })
    }
}

impl private::SealedStretch for Sha3 {}
impl StretchFamily for Sha3 {
    fn stretch_digest(digest: &[u8; DIGEST_LEN], steps: u32) -> [u8; DIGEST_LEN] {
        if steps <= 1 {
            return *digest;
        }
        let key: [u8; 32] = <Self as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, digest]).into();
        dispatch(Sha3StretchOp {
            key,
            digest: *digest,
            steps,
        })
    }
}

#[derive(Clone, Copy)]
struct Sha256StretchOp {
    key: [u8; 32],
    digest: [u8; DIGEST_LEN],
    steps: u32,
}

impl Sha256StretchOp {
    #[inline(always)]
    fn run_hw<S: Simd>(
        self,
        simd: S,
        compress: impl Fn(&[[S::U32x4; 2]; 1], [[S::U32x4; 4]; 1]) -> [[S::U32x4; 2]; 1],
    ) -> [u8; DIGEST_LEN] {
        // Compress the 64-byte key block once so each step runs a single compression.
        let iv = [
            simd.u32x4_load(&sha256::IV),
            simd.u32x4_load(&sha256::IV[4..]),
        ];
        let zero = simd.u32x4_load(&[0; 4]);
        let key_block = [
            simd.u32x4_load_be(&self.key),
            simd.u32x4_load_be(&self.key[16..]),
            zero,
            zero,
        ];
        let mid = compress(&[iv], [key_block])[0];

        // Keep the state in 128-bit lanes so the SHA-NI loop stays free of upper-YMM dirt.
        let mut abcd = simd.u32x4_load_be(&self.digest);
        let mut efgh = simd.u32x4_load_be(&self.digest[16..]);
        let pad = simd.u32x4_load(&[0x8000_0000, 0, 0, 0]);
        let len = simd.u32x4_load(&[0, 0, 0, ((64 + 36) * 8) as u32]);

        for step in 1..self.steps {
            let step_tail = simd.u32x4_load(&[0, 0, 0, step.swap_bytes()]);
            let input = [
                simd.u32x4_align::<3>(step_tail, abcd),
                simd.u32x4_align::<3>(abcd, efgh),
                simd.u32x4_align::<3>(efgh, pad),
                len,
            ];
            [abcd, efgh] = compress(&[mid], [input])[0];
        }

        let mut out = [0u8; DIGEST_LEN];
        simd.u32x4_store_be(abcd, &mut out);
        simd.u32x4_store_be(efgh, &mut out[16..]);
        out
    }
}

impl<S: Simd> Operation<S> for Sha256StretchOp {
    type Output = [u8; DIGEST_LEN];

    #[inline(always)]
    fn x86_v4c(self, simd: S) -> [u8; DIGEST_LEN]
    where
        S: X86V4C,
    {
        simd.zero_upper();
        self.run_hw(
            simd,
            #[inline(always)]
            |m, b| sha256::compress_sha_ni(simd, m, b),
        )
    }

    #[inline(always)]
    fn neon(self, simd: S) -> [u8; DIGEST_LEN]
    where
        S: Neon,
    {
        self.run_hw(
            simd,
            #[inline(always)]
            |m, b| sha256::compress_neon(simd, m, b),
        )
    }

    #[inline(always)]
    fn portable(self, _simd: S) -> [u8; DIGEST_LEN] {
        let mut key_block = [0u32; 16];
        for (dst, bytes) in key_block[..8].iter_mut().zip(self.key.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*bytes);
        }
        let mid = sha256::compress_scalar(sha256::IV, key_block);

        let mut state = [0u32; 8];
        for (dst, bytes) in state.iter_mut().zip(self.digest.as_chunks::<4>().0) {
            *dst = u32::from_be_bytes(*bytes);
        }
        let mut block = [0u32; 16];
        block[9] = 0x8000_0000;
        block[15] = ((64 + 36) * 8) as u32;

        for step in 1..self.steps {
            block[0] = step.swap_bytes();
            block[1..9].copy_from_slice(&state);
            state = sha256::compress_scalar(mid, block);
        }

        let mut out = [0u8; DIGEST_LEN];
        for (dst, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&state) {
            *dst = word.to_be_bytes();
        }
        out
    }
}

#[derive(Clone, Copy)]
struct Sha3StretchOp {
    key: [u8; 32],
    digest: [u8; DIGEST_LEN],
    steps: u32,
}

impl<S: Simd> Operation<S> for Sha3StretchOp {
    type Output = [u8; DIGEST_LEN];

    #[inline(always)]
    fn portable(self, simd: S) -> [u8; DIGEST_LEN] {
        let mut k = [0u64; 4];
        for (dst, bytes) in k.iter_mut().zip(self.key.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*bytes);
        }
        let mut s = [0u64; 4];
        for (dst, bytes) in s.iter_mut().zip(self.digest.as_chunks::<8>().0) {
            *dst = u64::from_le_bytes(*bytes);
        }

        // Each step absorbs key (32 B) || step_le (4 B) || state (32 B) into a 136-byte rate block.
        for step in 1..self.steps {
            let mut a = [0u64; KECCAK_WORDS];
            a[0..4].copy_from_slice(&k);
            a[4] = u64::from(step) | (s[0] << 32);
            a[5] = (s[0] >> 32) | (s[1] << 32);
            a[6] = (s[1] >> 32) | (s[2] << 32);
            a[7] = (s[2] >> 32) | (s[3] << 32);
            a[8] = (s[3] >> 32) | (0x06u64 << 32);
            a[16] = 1u64 << 63;
            simd.execute(KeccakPermute(&mut a));
            s = [a[0], a[1], a[2], a[3]];
        }

        let mut out = [0u8; DIGEST_LEN];
        for (dst, &word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&s) {
            *dst = word.to_le_bytes();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_simd::check_dispatch;

    #[test]
    fn stretch_digest_matches_reference_across_all_backends() {
        let digest = [0x5Au8; DIGEST_LEN];
        let steps = 37u32;

        // SHA-256 reference: absorb 64-byte padded key block, then hash step_le || state.
        let sha256_key: [u8; 32] =
            <Sha256 as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, &digest]).into();
        let mut base = sha256::Hasher::new();
        base.update(&sha256_key);
        base.update(&[0u8; 32]);
        let mut expected_sha256 = digest;
        let mut block = [0u8; 36];
        for step in 1..steps {
            block[..4].copy_from_slice(&step.to_le_bytes());
            block[4..].copy_from_slice(&expected_sha256);
            let mut h = base.clone();
            h.update(&block);
            expected_sha256 = h.finalize();
        }
        let got_sha256 = check_dispatch(Sha256StretchOp {
            key: sha256_key,
            digest,
            steps,
        });
        assert_eq!(got_sha256, expected_sha256);
        assert_eq!(Sha256::stretch_digest(&digest, steps), expected_sha256);
        assert_eq!(Sha256::stretch_digest(&digest, 1), digest);

        // SHA3-256 reference: hash(key || step_le || state).
        let sha3_key: [u8; 32] =
            <Sha3 as HashFamily>::Hasher::hash(&[DOMAIN_STRETCH, &digest]).into();
        let mut expected_sha3 = digest;
        for step in 1..steps {
            block[..4].copy_from_slice(&step.to_le_bytes());
            block[4..].copy_from_slice(&expected_sha3);
            expected_sha3 = <Sha3 as HashFamily>::Hasher::hash(&[&sha3_key, &block]).into();
        }
        let got_sha3 = check_dispatch(Sha3StretchOp {
            key: sha3_key,
            digest,
            steps,
        });
        assert_eq!(got_sha3, expected_sha3);
        assert_eq!(Sha3::stretch_digest(&digest, steps), expected_sha3);
        assert_eq!(Sha3::stretch_digest(&digest, 1), digest);
    }
}
