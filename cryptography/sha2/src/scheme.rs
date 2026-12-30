use crate::{sha256, sha512};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography::{
    Hasher, SecretHasher, StridedLayout, hash::hash_many_bytes, sha256::Digest, strided,
};
use commonware_parallel::Strategy;
use commonware_simd::{ArmV9, Neon, Operation, Simd, X86V4C, dispatch};
use core::num::NonZeroUsize;
use zeroize::{Zeroize, Zeroizing};

/// The SIMD backend determines which equal-length batches can share the compression work.
enum Layout {
    Sha256(usize),
    Sha256Pairs(usize),
    Sha512(usize),
}

impl<S: Simd> Operation<S> for Layout {
    type Output = Option<StridedLayout>;

    #[inline(always)]
    fn portable(self, _: S) -> Self::Output {
        None
    }

    #[inline(always)]
    fn x86_v4c(self, _: S) -> Self::Output
    where
        S: X86V4C,
    {
        match self {
            // Bind four-byte positions directly for binary Merkle tree leaves.
            Self::Sha256Pairs(36) => None,
            Self::Sha256(len) | Self::Sha256Pairs(len) => {
                strided::layout(len, S::U32_LANES, sha256::x86_v4c_min_width(len))
            }
            Self::Sha512(len) => strided::layout(len, S::U64_LANES, 2),
        }
    }

    #[inline(always)]
    fn neon(self, _: S) -> Self::Output
    where
        S: Neon,
    {
        match self {
            // Direct leaf and parent hashes avoid packing a four-message buffer.
            Self::Sha256Pairs(36 | 40 | 64 | 72) => None,
            Self::Sha256(len) | Self::Sha256Pairs(len) => strided::layout(len, 4, 4),
            Self::Sha512(_) => None,
        }
    }

    #[inline(always)]
    fn arm_v9(self, simd: S) -> Self::Output
    where
        S: ArmV9,
    {
        // SHA-256 uses the NEON quads. Only SHA-512 gains a pair kernel on Armv9.
        match self {
            Self::Sha256(_) | Self::Sha256Pairs(_) => self.neon(simd),
            Self::Sha512(len) => strided::layout(len, 2, 2),
        }
    }
}

macro_rules! impl_hasher {
    ($name:ident, $algorithm:literal, $module:ident, $bytes:literal, $lanes:literal, $unit:literal, $pairs:ident, $group:ident) => {
        #[doc = concat!("Commonware ", $algorithm, " with independent-message batching.")]
        #[derive(Debug, Default)]
        pub struct $name($module::Hasher);

        impl Hasher for $name {
            type Digest = commonware_cryptography::$module::Digest;

            fn hash(parts: &[&[u8]]) -> Self::Digest {
                commonware_cryptography::$module::Digest($module::hash_parts(parts))
            }

            fn hash_pair(
                left: &[&[u8]],
                right: &[&[u8]],
                _: &impl Strategy,
            ) -> (Self::Digest, Self::Digest) {
                let (a, b) = $module::hash_pair_parts(left, right);
                (
                    commonware_cryptography::$module::Digest(a),
                    commonware_cryptography::$module::Digest(b),
                )
            }

            fn hash_many<M: AsRef<[u8]> + Sync>(
                messages: &[M],
                strategy: &impl Strategy,
            ) -> Vec<Self::Digest> {
                hash_many_bytes(
                    messages,
                    const { NonZeroUsize::new($unit).unwrap() },
                    strategy,
                    $module::hash_many,
                )
            }

            fn strided_layout(len: usize) -> Option<StridedLayout> {
                dispatch(Layout::$name(len))
            }

            fn strided_pair_layout(len: usize) -> Option<StridedLayout> {
                dispatch(Layout::$pairs(len))
            }

            fn hash_strided(buf: &mut [u8], stride: usize, len: usize, out: &mut [Self::Digest]) {
                strided::hash_bytes::<Self, $lanes, $bytes>(buf, stride, len, out, $module::$group);
            }

            fn update(&mut self, bytes: &[u8]) -> &mut Self {
                self.0.update(bytes);
                self
            }

            fn finalize(self) -> (Self, Self::Digest) {
                (
                    Self::default(),
                    commonware_cryptography::$module::Digest(self.0.finalize()),
                )
            }
        }
    };
}

// SHA-256 can split at any message. Workers can use SHA instructions for
// short groups and still fill wide batches when enough messages remain.
// SHA-512 keeps whole batches because its wide kernel pays for every lane.
impl_hasher!(
    Sha256,
    "SHA-256",
    sha256,
    32,
    16,
    1,
    Sha256Pairs,
    hash_group
);
impl_hasher!(Sha512, "SHA-512", sha512, 64, 8, 8, Sha512, hash_many);

impl Zeroize for Sha256 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl SecretHasher for Sha256 {
    fn snapshot(&self) -> Self::Digest {
        let mut tail = Zeroizing::new([[0; 64]; 2]);
        Digest(self.0.finalize_in(&mut tail))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::test;
    use commonware_simd::emulated::{
        EmulatedArmV9, EmulatedNeon, EmulatedScalar, EmulatedX86V3, EmulatedX86V4C,
    };

    #[test]
    fn strided_layouts() {
        // The threshold for replacing SHA-NI pairs changes at 64 bytes.
        for (len, minimum) in [(64, 11), (65, 9)] {
            test::strided_layout(
                EmulatedX86V4C.execute(Layout::Sha256(len)),
                len,
                16,
                minimum,
            );
        }
        test::strided_layout(EmulatedX86V4C.execute(Layout::Sha512(136)), 136, 8, 2);

        // NEON alone supports SHA-256 quads, while SHA-512 pairs require Armv9.
        test::strided_layout(EmulatedNeon.execute(Layout::Sha256(72)), 72, 4, 4);
        test::strided_layout(EmulatedArmV9.execute(Layout::Sha256(72)), 72, 4, 4);
        assert_eq!(EmulatedNeon.execute(Layout::Sha512(136)), None);
        test::strided_layout(EmulatedArmV9.execute(Layout::Sha512(136)), 136, 2, 2);

        // Positions occupy four or eight bytes before a 32-byte digest.
        assert_eq!(EmulatedX86V4C.execute(Layout::Sha256Pairs(36)), None);
        for len in [36, 40, 64, 72] {
            assert_eq!(EmulatedNeon.execute(Layout::Sha256Pairs(len)), None);
            assert_eq!(EmulatedArmV9.execute(Layout::Sha256Pairs(len)), None);
        }
        for len in [40, 64, 72] {
            assert_eq!(
                EmulatedX86V4C.execute(Layout::Sha256Pairs(len)),
                EmulatedX86V4C.execute(Layout::Sha256(len))
            );
        }

        // Portable kernels do not advertise a batch layout.
        for layout in [Layout::Sha256, Layout::Sha256Pairs, Layout::Sha512] {
            assert_eq!(EmulatedScalar.execute(layout(72)), None);
            assert_eq!(EmulatedX86V3.execute(layout(72)), None);
        }
    }

    #[test]
    fn sha256_matches_reference() {
        test::same_digest::<Sha256, commonware_cryptography::Sha256>();
        test::secret_hasher::<Sha256>();
        test::hash_strided::<Sha256>();

        // A 36-byte leaf distinguishes the pair and batch hints on both AVX-512 and Arm.
        assert_eq!(Sha256::strided_pair_layout(36), None);
        assert_eq!(
            Sha256::strided_pair_layout(72),
            dispatch(Layout::Sha256Pairs(72))
        );
    }

    #[test]
    fn sha512_matches_reference() {
        test::same_digest::<Sha512, commonware_cryptography::Sha512>();
        assert_eq!(
            Sha512::strided_pair_layout(136),
            dispatch(Layout::Sha512(136))
        );
        test::hash_strided::<Sha512>();
    }
}
