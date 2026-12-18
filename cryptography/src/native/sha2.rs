use super::hash_many_bytes;
use crate::{Hasher, StridedLayout, strided};
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
use commonware_cryptography_sha2::{sha256, sha512};
use commonware_parallel::Strategy;
use commonware_simd::{Neon, Operation, Simd, X86V4C, dispatch};

/// The SIMD backend determines which equal-length batches can share the compression work.
struct Sha256Layout(usize);

impl<S: Simd> Operation<S> for Sha256Layout {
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
        strided::layout(self.0, 16, sha256::x86_v4c_min_width(self.0))
    }

    #[inline(always)]
    fn neon(self, _: S) -> Self::Output
    where
        S: Neon,
    {
        strided::layout(self.0, 4, 4)
    }
}

macro_rules! impl_hasher {
    (
        $name:ident, $algorithm:literal, $module:ident, $bytes:literal, $lanes:literal,
        $len:ident => $layout:expr
    ) => {
        #[doc = concat!("Commonware ", $algorithm, " with independent-message batching.")]
        #[derive(Debug, Default)]
        pub struct $name($module::Hasher);

        impl Hasher for $name {
            type Digest = crate::$module::Digest;

            fn hash(parts: &[&[u8]]) -> Self::Digest {
                crate::$module::Digest($module::hash_parts(parts))
            }

            fn hash_pair(
                left: &[&[u8]],
                right: &[&[u8]],
                _: &impl Strategy,
            ) -> (Self::Digest, Self::Digest) {
                let (a, b) = $module::hash_pair_parts(left, right);
                (crate::$module::Digest(a), crate::$module::Digest(b))
            }

            fn hash_many<M: AsRef<[u8]> + Sync>(
                messages: &[M],
                strategy: &impl Strategy,
            ) -> Vec<Self::Digest> {
                hash_many_bytes(messages, $lanes, strategy, $module::hash_many)
            }

            fn strided_layout($len: usize) -> Option<StridedLayout> {
                $layout
            }

            fn hash_strided(buf: &mut [u8], stride: usize, len: usize, out: &mut [Self::Digest]) {
                strided::hash_bytes::<Self, $lanes, $bytes>(
                    buf,
                    stride,
                    len,
                    out,
                    $module::hash_many,
                );
            }

            fn update(&mut self, bytes: &[u8]) -> &mut Self {
                self.0.update(bytes);
                self
            }

            fn finalize(self) -> (Self, Self::Digest) {
                (Self::default(), crate::$module::Digest(self.0.finalize()))
            }
        }
    };
}

impl_hasher!(Sha256, "SHA-256", sha256, 32, 16, len => dispatch(Sha256Layout(len)));
impl_hasher!(
    Sha512, "SHA-512", sha512, 64, 8,
    len => strided::Width { x86_v4c: 8, arm_v9: 2 }.layout(len, 2)
);
