//! `commonware-simd` FN-DSA verifying keys.

use super::mq::{mqpoly_ext_to_mont_u32, mqpoly_verify_poly};
use crate::fn_dsa::{
    DomainContext, HashIdentifier, PointHash, codec, compute_mu, hash_to_point,
    hashed_vrfykey_from_vrfykey, mq::SQBETA, signature_size, vrfy::VerifyingKey, vrfy_key_size,
};
use commonware_simd::{Operation, Simd, dispatch};

struct DecodeVkOp<'a> {
    logn: u32,
    src: &'a [u16],
    dst: &'a mut [u32],
}

impl<S: Simd> Operation<S> for DecodeVkOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        mqpoly_ext_to_mont_u32(simd, self.logn, self.src, self.dst);
    }
}

struct VerifyPolyOp<'a> {
    logn: u32,
    s2i: &'a [i16],
    c_ext: &'a [u16],
    h_mont: &'a [u32],
    t2: &'a mut [u16],
}

impl<S: Simd> Operation<S> for VerifyPolyOp<'_> {
    type Output = (u32, u32);

    #[inline(always)]
    fn portable(self, simd: S) -> Self::Output {
        mqpoly_verify_poly(simd, self.logn, self.s2i, self.c_ext, self.h_mont, self.t2)
    }
}

macro_rules! vrfy_key_impl {
    ($typename:ident, $logn:literal) => {
        #[derive(Copy, Clone, Debug)]
        pub struct $typename {
            h_mont: [u32; 1 << $logn],
            hashed_key: [u8; 64],
        }

        impl VerifyingKey for $typename {
            fn decode(src: &[u8]) -> Option<Self> {
                // Check the degree and decode the coefficients before preparing the key for
                // multiplication.
                if src.len() != vrfy_key_size($logn) || src[0] != ($logn as u8) {
                    return None;
                }
                let n = 1usize << $logn;
                let mut h_ext = [0u16; 1 << $logn];
                codec::modq_decode(&src[1..], &mut h_ext[..n])?;
                let mut h_mont = [0u32; 1 << $logn];
                dispatch(DecodeVkOp {
                    logn: $logn,
                    src: &h_ext,
                    dst: &mut h_mont,
                });
                let hashed_key = hashed_vrfykey_from_vrfykey(src);
                Some(Self { h_mont, hashed_key })
            }

            fn hashed_key(&self) -> &[u8; 64] {
                &self.hashed_key
            }

            fn verify(
                &self,
                sig: &[u8],
                ctx: &DomainContext<'_>,
                id: &HashIdentifier<'_>,
                hv: &[u8],
            ) -> bool {
                if sig.len() != signature_size($logn) || sig[0] != (0x30 + $logn) as u8 {
                    // Reject an incorrect size, degree or noncanonical second component before
                    // polynomial arithmetic.
                    return false;
                }
                let n = 1usize << $logn;
                let mut s2i = [0i16; 1 << $logn];
                if !codec::comp_decode(&sig[41..], &mut s2i[..n]) {
                    return false;
                }

                // Use the external message representative if supplied. Otherwise hash the message
                // with the key and context.
                let mu = if id.0.len() == 1 && id.0[0] == 0xFE {
                    assert!(hv.len() == 64);
                    let mut mubuf = [0u8; 64];
                    mubuf.copy_from_slice(hv);
                    mubuf
                } else {
                    compute_mu(&self.hashed_key, ctx, id, hv)
                };

                // Recover the target from the nonce and compute the two squared norms.
                let mut c_ext = [0u16; 1 << $logn];
                hash_to_point(&mut PointHash::blank(), &sig[1..41], &mu, &mut c_ext[..n]);

                let mut t2 = [0u16; 1 << $logn];
                let (norm1, norm2) = dispatch(VerifyPolyOp {
                    logn: $logn,
                    s2i: &s2i[..n],
                    c_ext: &c_ext[..n],
                    h_mont: &self.h_mont[..n],
                    t2: &mut t2[..n],
                });

                // Reject an overflowing sum before comparing it with the bound for this degree.
                norm1 < norm2.wrapping_neg() && (norm1 + norm2) <= SQBETA[$logn]
            }
        }
    };
}

vrfy_key_impl!(VerifyingKey512, 9);
vrfy_key_impl!(VerifyingKey1024, 10);
