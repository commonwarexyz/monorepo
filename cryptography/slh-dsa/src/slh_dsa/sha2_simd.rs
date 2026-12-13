//! Multi-lane single-block SHA-256 compression built on `commonware-simd` for FIPS 205
//! SHA-2 internal `PRF` and `F` calls.
//!
//! Every FIPS 205 SHA-2 `PRF` and `F` call hashes `PK.seed || 0^{64-n} || ADRS^c (22 B) || M (n B)`.
//! After absorbing the fixed first 64-byte block `PK.seed || 0^{64-n}` into a midstate `h_mid`,
//! the remaining `22 + n <= 54` bytes always fit inside one padded 64-byte SHA-256 block.

use super::{ADRS_COMPRESSED_LEN, Adrs, MAX_N};
use commonware_simd::{Operation, Simd, dispatch};

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const MAX_LANES: usize = 16;

/// Scalar single-block SHA-256 compression, used once per key to compute the `PK.seed || pad`
/// midstate.
pub(super) fn sha256_midstate(pk_seed: &[u8], n: usize) -> [u32; 8] {
    let mut block = [0u8; 64];
    block[..n].copy_from_slice(&pk_seed[..n]);
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut h = SHA256_IV;
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    let delta = [a, b, c, d, e, f, g, hh];
    for i in 0..8 {
        h[i] = h[i].wrapping_add(delta[i]);
    }
    h
}

#[inline(always)]
fn compress_lanes<S: Simd>(simd: S, mid: &[u32; 8], w_in: &[S::U32; 16]) -> [S::U32; 8] {
    let mut w = *w_in;
    let mut a = simd.u32_splat(mid[0]);
    let mut b = simd.u32_splat(mid[1]);
    let mut c = simd.u32_splat(mid[2]);
    let mut d = simd.u32_splat(mid[3]);
    let mut e = simd.u32_splat(mid[4]);
    let mut f = simd.u32_splat(mid[5]);
    let mut g = simd.u32_splat(mid[6]);
    let mut h = simd.u32_splat(mid[7]);

    for round in 0..64 {
        let wi = if round < 16 {
            w[round]
        } else {
            let w15 = w[(round + 1) & 15];
            let w2 = w[(round + 14) & 15];
            let s0 = simd.u32_xor(
                simd.u32_xor(
                    simd.u32_rotate_right::<7>(w15),
                    simd.u32_rotate_right::<18>(w15),
                ),
                simd.u32_shr::<3>(w15),
            );
            let s1 = simd.u32_xor(
                simd.u32_xor(
                    simd.u32_rotate_right::<17>(w2),
                    simd.u32_rotate_right::<19>(w2),
                ),
                simd.u32_shr::<10>(w2),
            );
            let nw = simd.u32_add(
                simd.u32_add(w[round & 15], s0),
                simd.u32_add(w[(round + 9) & 15], s1),
            );
            w[round & 15] = nw;
            nw
        };

        let s1 = simd.u32_xor(
            simd.u32_xor(
                simd.u32_rotate_right::<6>(e),
                simd.u32_rotate_right::<11>(e),
            ),
            simd.u32_rotate_right::<25>(e),
        );
        let ch = simd.u32_select(e, f, g);
        let t1 = simd.u32_add(
            simd.u32_add(simd.u32_add(h, s1), ch),
            simd.u32_add(simd.u32_splat(SHA256_K[round]), wi),
        );

        let s0 = simd.u32_xor(
            simd.u32_xor(
                simd.u32_rotate_right::<2>(a),
                simd.u32_rotate_right::<13>(a),
            ),
            simd.u32_rotate_right::<22>(a),
        );
        let maj = simd.u32_or(simd.u32_and(a, b), simd.u32_and(c, simd.u32_or(a, b)));
        let t2 = simd.u32_add(s0, maj);

        h = g;
        g = f;
        f = e;
        e = simd.u32_add(d, t1);
        d = c;
        c = b;
        b = a;
        a = simd.u32_add(t1, t2);
    }

    [
        simd.u32_add(a, simd.u32_splat(mid[0])),
        simd.u32_add(b, simd.u32_splat(mid[1])),
        simd.u32_add(c, simd.u32_splat(mid[2])),
        simd.u32_add(d, simd.u32_splat(mid[3])),
        simd.u32_add(e, simd.u32_splat(mid[4])),
        simd.u32_add(f, simd.u32_splat(mid[5])),
        simd.u32_add(g, simd.u32_splat(mid[6])),
        simd.u32_add(h, simd.u32_splat(mid[7])),
    ]
}

struct Sha256BatchOp<'a> {
    mid: &'a [u32; 8],
    blocks: &'a [[u8; 64]; 16],
    count: usize,
    n: usize,
    outputs: &'a mut [[u8; MAX_N]; 16],
}

impl<S: Simd> Operation<S> for Sha256BatchOp<'_> {
    type Output = ();

    #[inline(always)]
    fn portable(self, simd: S) {
        let lanes = S::U32_LANES;
        let out_words_n = self.n / 4;
        let mut base = 0;
        while base < self.count {
            let active = lanes.min(self.count - base);
            let mut mw = [[0u32; MAX_LANES]; 16];
            for lane in 0..active {
                let blk = &self.blocks[base + lane];
                for w in 0..16 {
                    mw[w][lane] = u32::from_be_bytes(blk[w * 4..w * 4 + 4].try_into().unwrap());
                }
            }
            let mut w_vec = [simd.u32_splat(0); 16];
            for w in 0..16 {
                w_vec[w] = simd.u32_load(&mw[w]);
            }
            let state = compress_lanes(simd, self.mid, &w_vec);

            let mut ow = [[0u32; MAX_LANES]; 8];
            for w in 0..out_words_n {
                simd.u32_store(state[w], &mut ow[w]);
            }
            for lane in 0..active {
                for w in 0..out_words_n {
                    self.outputs[base + lane][w * 4..w * 4 + 4]
                        .copy_from_slice(&ow[w][lane].to_be_bytes());
                }
            }
            base += lanes;
        }
    }
}

/// Evaluates `SHA-256(PK.seed || pad || ADRS^c || M)[..n]` on `count <= 16` lanes in parallel.
#[inline]
pub(super) fn hash_batch(
    mid: &[u32; 8],
    adrs_list: &[Adrs; 16],
    count: usize,
    inputs: &[[u8; MAX_N]; 16],
    n: usize,
    outputs: &mut [[u8; MAX_N]; 16],
) {
    if count == 0 {
        return;
    }
    let msg_len = ADRS_COMPRESSED_LEN + n;
    let total_bits = ((64 + msg_len) as u64) * 8;
    let len_be = total_bits.to_be_bytes();

    let mut blocks = [[0u8; 64]; 16];
    for lane in 0..count {
        blocks[lane][..ADRS_COMPRESSED_LEN].copy_from_slice(&adrs_list[lane].compressed());
        blocks[lane][ADRS_COMPRESSED_LEN..msg_len].copy_from_slice(&inputs[lane][..n]);
        blocks[lane][msg_len] = 0x80;
        blocks[lane][56..64].copy_from_slice(&len_be);
    }

    dispatch(Sha256BatchOp {
        mid,
        blocks: &blocks,
        count,
        n,
        outputs,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends;
    use commonware_invariants::minifuzz;
    use sha2::{Digest as _, Sha256};

    struct RunSha256Batch<'a> {
        mid: &'a [u32; 8],
        blocks: &'a [[u8; 64]; 16],
        count: usize,
        n: usize,
    }

    impl<S: Simd> Operation<S> for &RunSha256Batch<'_> {
        type Output = [[u8; MAX_N]; 16];

        fn portable(self, simd: S) -> Self::Output {
            let mut outputs = [[0u8; MAX_N]; 16];
            simd.execute(Sha256BatchOp {
                mid: self.mid,
                blocks: self.blocks,
                count: self.count,
                n: self.n,
                outputs: &mut outputs,
            });
            outputs
        }
    }

    #[test]
    fn sha256_batch_matches_scalar_and_all_simd_profiles() {
        for n in [16usize, 24, 32] {
            let pk_seed = [0x42u8; 32];
            let mid = sha256_midstate(&pk_seed, n);
            let mut adrs_list = [Adrs::default(); 16];
            let mut inputs = [[0u8; MAX_N]; 16];
            for lane in 0..16 {
                adrs_list[lane].set_chain_address(lane as u32);
                adrs_list[lane].set_hash_address(lane as u32 + 3);
                for (j, byte) in inputs[lane].iter_mut().enumerate().take(n) {
                    *byte = ((lane * 29 + j * 7 + n) & 0xff) as u8;
                }
            }

            let msg_len = ADRS_COMPRESSED_LEN + n;
            let len_be = (((64 + msg_len) as u64) * 8).to_be_bytes();
            let mut blocks = [[0u8; 64]; 16];
            for lane in 0..16 {
                blocks[lane][..ADRS_COMPRESSED_LEN].copy_from_slice(&adrs_list[lane].compressed());
                blocks[lane][ADRS_COMPRESSED_LEN..msg_len].copy_from_slice(&inputs[lane][..n]);
                blocks[lane][msg_len] = 0x80;
                blocks[lane][56..64].copy_from_slice(&len_be);
            }

            let outputs = backends::run!(&RunSha256Batch {
                mid: &mid,
                blocks: &blocks,
                count: 16,
                n,
            });

            let mut api_out = [[0u8; MAX_N]; 16];
            hash_batch(&mid, &adrs_list, 16, &inputs, n, &mut api_out);
            assert_eq!(outputs, api_out);

            for lane in 0..16 {
                let mut h = Sha256::new();
                let mut pad = [0u8; 64];
                pad[..n].copy_from_slice(&pk_seed[..n]);
                h.update(pad);
                h.update(adrs_list[lane].compressed());
                h.update(&inputs[lane][..n]);
                let expected = h.finalize();
                assert_eq!(&outputs[lane][..n], &expected[..n]);
            }
        }
    }

    #[test]
    fn minifuzz_sha256_batch() {
        minifuzz::Builder::default()
            .with_seed(0)
            .with_search_limit(64)
            .test(|u| {
                let n = *u.choose(&[16usize, 24, 32])?;
                let count = u.int_in_range(1usize..=16)?;
                let mut pk_seed = [0u8; 32];
                u.fill_buffer(&mut pk_seed[..n])?;
                let mid = sha256_midstate(&pk_seed, n);
                let mut adrs_list = [Adrs::default(); 16];
                let mut inputs = [[0u8; MAX_N]; 16];
                let msg_len = ADRS_COMPRESSED_LEN + n;
                let len_be = (((64 + msg_len) as u64) * 8).to_be_bytes();
                let mut blocks = [[0u8; 64]; 16];
                for lane in 0..count {
                    adrs_list[lane].set_chain_address(u.int_in_range(0u32..=63)?);
                    adrs_list[lane].set_hash_address(u.int_in_range(0u32..=15)?);
                    u.fill_buffer(&mut inputs[lane][..n])?;
                    blocks[lane][..ADRS_COMPRESSED_LEN]
                        .copy_from_slice(&adrs_list[lane].compressed());
                    blocks[lane][ADRS_COMPRESSED_LEN..msg_len].copy_from_slice(&inputs[lane][..n]);
                    blocks[lane][msg_len] = 0x80;
                    blocks[lane][56..64].copy_from_slice(&len_be);
                }
                let got = backends::run!(&RunSha256Batch {
                    mid: &mid,
                    blocks: &blocks,
                    count,
                    n,
                });
                for lane in 0..count {
                    let mut h = Sha256::new();
                    let mut pad = [0u8; 64];
                    pad[..n].copy_from_slice(&pk_seed[..n]);
                    h.update(pad);
                    h.update(adrs_list[lane].compressed());
                    h.update(&inputs[lane][..n]);
                    assert_eq!(&got[lane][..n], &h.finalize()[..n]);
                }
                Ok(())
            });
    }
}
