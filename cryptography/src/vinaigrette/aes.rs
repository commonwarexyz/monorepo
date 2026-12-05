//! Pure-Rust AES-128-CTR stream expansion for MAYO public key matrices.
//!
//! In MAYO, AES-128-CTR operates solely on the public seed `seed_pk` to expand
//! the public quadratic map matrices `P1` and `P2`. T-table rounds are safe
//! here because key, counter, and output are all public.

/// Standard AES S-box.
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u32; 10] = [
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
    0x8000_0000,
    0x1b00_0000,
    0x3600_0000,
];

const fn xtime(x: u8) -> u8 {
    let shifted = x << 1;
    if (x & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

const fn build_te0() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        let s2 = xtime(s);
        let s3 = s2 ^ s;
        table[i] = ((s2 as u32) << 24) | ((s as u32) << 16) | ((s as u32) << 8) | (s3 as u32);
        i += 1;
    }
    table
}

const fn build_te_rot(shift: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = TE0[i].rotate_right(shift);
        i += 1;
    }
    table
}

const TE0: [u32; 256] = build_te0();
const TE1: [u32; 256] = build_te_rot(8);
const TE2: [u32; 256] = build_te_rot(16);
const TE3: [u32; 256] = build_te_rot(24);

/// Expanded AES-128 round keys (11 rounds x 4 words).
#[derive(Clone, Copy)]
pub struct Aes128 {
    rk: [u32; 44],
}

impl Aes128 {
    /// Expand a 16-byte AES-128 key into 44 round-key words.
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [0u32; 44];
        rk[0] = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
        rk[1] = u32::from_be_bytes([key[4], key[5], key[6], key[7]]);
        rk[2] = u32::from_be_bytes([key[8], key[9], key[10], key[11]]);
        rk[3] = u32::from_be_bytes([key[12], key[13], key[14], key[15]]);

        for round in 0..10 {
            let prev = rk[round * 4 + 3];
            let sub_rot = ((SBOX[((prev >> 16) & 0xff) as usize] as u32) << 24)
                | ((SBOX[((prev >> 8) & 0xff) as usize] as u32) << 16)
                | ((SBOX[(prev & 0xff) as usize] as u32) << 8)
                | (SBOX[((prev >> 24) & 0xff) as usize] as u32);
            let base = (round + 1) * 4;
            rk[base] = rk[base - 4] ^ sub_rot ^ RCON[round];
            rk[base + 1] = rk[base - 3] ^ rk[base];
            rk[base + 2] = rk[base - 2] ^ rk[base + 1];
            rk[base + 3] = rk[base - 1] ^ rk[base + 2];
        }
        Self { rk }
    }

    /// Encrypt a single 16-byte block in place.
    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let rk = &self.rk;
        let mut s0 = u32::from_be_bytes([block[0], block[1], block[2], block[3]]) ^ rk[0];
        let mut s1 = u32::from_be_bytes([block[4], block[5], block[6], block[7]]) ^ rk[1];
        let mut s2 = u32::from_be_bytes([block[8], block[9], block[10], block[11]]) ^ rk[2];
        let mut s3 = u32::from_be_bytes([block[12], block[13], block[14], block[15]]) ^ rk[3];

        for r in 1..10 {
            let base = r * 4;
            let t0 = TE0[(s0 >> 24) as usize]
                ^ TE1[((s1 >> 16) & 0xff) as usize]
                ^ TE2[((s2 >> 8) & 0xff) as usize]
                ^ TE3[(s3 & 0xff) as usize]
                ^ rk[base];
            let t1 = TE0[(s1 >> 24) as usize]
                ^ TE1[((s2 >> 16) & 0xff) as usize]
                ^ TE2[((s3 >> 8) & 0xff) as usize]
                ^ TE3[(s0 & 0xff) as usize]
                ^ rk[base + 1];
            let t2 = TE0[(s2 >> 24) as usize]
                ^ TE1[((s3 >> 16) & 0xff) as usize]
                ^ TE2[((s0 >> 8) & 0xff) as usize]
                ^ TE3[(s1 & 0xff) as usize]
                ^ rk[base + 2];
            let t3 = TE0[(s3 >> 24) as usize]
                ^ TE1[((s0 >> 16) & 0xff) as usize]
                ^ TE2[((s1 >> 8) & 0xff) as usize]
                ^ TE3[(s2 & 0xff) as usize]
                ^ rk[base + 3];
            s0 = t0;
            s1 = t1;
            s2 = t2;
            s3 = t3;
        }

        let o0 = (((SBOX[(s0 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s1 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s2 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s3 & 0xff) as usize] as u32))
            ^ rk[40];
        let o1 = (((SBOX[(s1 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s2 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s3 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s0 & 0xff) as usize] as u32))
            ^ rk[41];
        let o2 = (((SBOX[(s2 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s3 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s0 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s1 & 0xff) as usize] as u32))
            ^ rk[42];
        let o3 = (((SBOX[(s3 >> 24) as usize] as u32) << 24)
            | ((SBOX[((s0 >> 16) & 0xff) as usize] as u32) << 16)
            | ((SBOX[((s1 >> 8) & 0xff) as usize] as u32) << 8)
            | (SBOX[(s2 & 0xff) as usize] as u32))
            ^ rk[43];

        block[0..4].copy_from_slice(&o0.to_be_bytes());
        block[4..8].copy_from_slice(&o1.to_be_bytes());
        block[8..12].copy_from_slice(&o2.to_be_bytes());
        block[12..16].copy_from_slice(&o3.to_be_bytes());
    }

    /// Fill `out` with AES-128-CTR keystream blocks starting at big-endian counter `start_ctr`.
    ///
    /// Processes 4 blocks at a time in registers to exploit instruction-level parallelism.
    pub fn fill_ctr_from(&self, start_ctr: u32, out: &mut [u8]) {
        let mut ctr = start_ctr;
        let (chunks, rem) = out.as_chunks_mut::<64>();
        for chunk in chunks {
            self.encrypt_ctr4(ctr, chunk);
            ctr = ctr.wrapping_add(4);
        }
        let (rem_chunks, tail) = rem.as_chunks_mut::<16>();
        for chunk in rem_chunks {
            let mut block = [0u8; 16];
            block[12..16].copy_from_slice(&ctr.to_be_bytes());
            self.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            ctr = ctr.wrapping_add(1);
        }
        if !tail.is_empty() {
            let mut block = [0u8; 16];
            block[12..16].copy_from_slice(&ctr.to_be_bytes());
            self.encrypt_block(&mut block);
            tail.copy_from_slice(&block[..tail.len()]);
        }
    }

    /// Encrypt 4 consecutive counter blocks `ctr..ctr+4` interleaved for ILP.
    #[inline]
    fn encrypt_ctr4(&self, ctr: u32, out: &mut [u8]) {
        let rk = &self.rk;
        let k0 = rk[0];
        let k1 = rk[1];
        let k2 = rk[2];
        let k3 = rk[3];

        // Initial states: [0, 0, 0, ctr + lane] ^ rk[0..4]
        let mut a0 = k0;
        let mut a1 = k1;
        let mut a2 = k2;
        let mut a3 = k3 ^ ctr;
        let mut b0 = k0;
        let mut b1 = k1;
        let mut b2 = k2;
        let mut b3 = k3 ^ ctr.wrapping_add(1);
        let mut c0 = k0;
        let mut c1 = k1;
        let mut c2 = k2;
        let mut c3 = k3 ^ ctr.wrapping_add(2);
        let mut d0 = k0;
        let mut d1 = k1;
        let mut d2 = k2;
        let mut d3 = k3 ^ ctr.wrapping_add(3);

        for r in 1..10 {
            let base = r * 4;
            let r0 = rk[base];
            let r1 = rk[base + 1];
            let r2 = rk[base + 2];
            let r3 = rk[base + 3];

            macro_rules! step {
                ($s0:ident, $s1:ident, $s2:ident, $s3:ident) => {{
                    let t0 = TE0[($s0 >> 24) as usize]
                        ^ TE1[(($s1 >> 16) & 0xff) as usize]
                        ^ TE2[(($s2 >> 8) & 0xff) as usize]
                        ^ TE3[($s3 & 0xff) as usize]
                        ^ r0;
                    let t1 = TE0[($s1 >> 24) as usize]
                        ^ TE1[(($s2 >> 16) & 0xff) as usize]
                        ^ TE2[(($s3 >> 8) & 0xff) as usize]
                        ^ TE3[($s0 & 0xff) as usize]
                        ^ r1;
                    let t2 = TE0[($s2 >> 24) as usize]
                        ^ TE1[(($s3 >> 16) & 0xff) as usize]
                        ^ TE2[(($s0 >> 8) & 0xff) as usize]
                        ^ TE3[($s1 & 0xff) as usize]
                        ^ r2;
                    let t3 = TE0[($s3 >> 24) as usize]
                        ^ TE1[(($s0 >> 16) & 0xff) as usize]
                        ^ TE2[(($s1 >> 8) & 0xff) as usize]
                        ^ TE3[($s2 & 0xff) as usize]
                        ^ r3;
                    $s0 = t0;
                    $s1 = t1;
                    $s2 = t2;
                    $s3 = t3;
                }};
            }

            step!(a0, a1, a2, a3);
            step!(b0, b1, b2, b3);
            step!(c0, c1, c2, c3);
            step!(d0, d1, d2, d3);
        }

        macro_rules! finish {
            ($s0:ident, $s1:ident, $s2:ident, $s3:ident, $dst:expr) => {{
                let o0 = (((SBOX[($s0 >> 24) as usize] as u32) << 24)
                    | ((SBOX[(($s1 >> 16) & 0xff) as usize] as u32) << 16)
                    | ((SBOX[(($s2 >> 8) & 0xff) as usize] as u32) << 8)
                    | (SBOX[($s3 & 0xff) as usize] as u32))
                    ^ rk[40];
                let o1 = (((SBOX[($s1 >> 24) as usize] as u32) << 24)
                    | ((SBOX[(($s2 >> 16) & 0xff) as usize] as u32) << 16)
                    | ((SBOX[(($s3 >> 8) & 0xff) as usize] as u32) << 8)
                    | (SBOX[($s0 & 0xff) as usize] as u32))
                    ^ rk[41];
                let o2 = (((SBOX[($s2 >> 24) as usize] as u32) << 24)
                    | ((SBOX[(($s3 >> 16) & 0xff) as usize] as u32) << 16)
                    | ((SBOX[(($s0 >> 8) & 0xff) as usize] as u32) << 8)
                    | (SBOX[($s1 & 0xff) as usize] as u32))
                    ^ rk[42];
                let o3 = (((SBOX[($s3 >> 24) as usize] as u32) << 24)
                    | ((SBOX[(($s0 >> 16) & 0xff) as usize] as u32) << 16)
                    | ((SBOX[(($s1 >> 8) & 0xff) as usize] as u32) << 8)
                    | (SBOX[($s2 & 0xff) as usize] as u32))
                    ^ rk[43];
                let dst: &mut [u8] = $dst;
                dst[0..4].copy_from_slice(&o0.to_be_bytes());
                dst[4..8].copy_from_slice(&o1.to_be_bytes());
                dst[8..12].copy_from_slice(&o2.to_be_bytes());
                dst[12..16].copy_from_slice(&o3.to_be_bytes());
            }};
        }

        finish!(a0, a1, a2, a3, &mut out[0..16]);
        finish!(b0, b1, b2, b3, &mut out[16..32]);
        finish!(c0, c1, c2, c3, &mut out[32..48]);
        finish!(d0, d1, d2, d3, &mut out[48..64]);
    }
}

/// Expand `out.len()` bytes using AES-128-CTR with counter starting at 0.
pub fn aes128_ctr_expand(seed: &[u8; 16], out: &mut [u8]) {
    let aes = Aes128::new(seed);
    aes.fill_ctr_from(0, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_nist_fips197_vector() {
        // FIPS 197 Appendix B test vector
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut block = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(block, expected);
    }

    #[test]
    fn aes128_ctr_4block_matches_single() {
        let key = [0x42u8; 16];
        let aes = Aes128::new(&key);
        let mut out = [0u8; 115];
        aes.fill_ctr_from(0, &mut out);

        for ctr in 0u32..8 {
            let mut blk = [0u8; 16];
            blk[12..16].copy_from_slice(&ctr.to_be_bytes());
            aes.encrypt_block(&mut blk);
            let start = (ctr as usize) * 16;
            let end = (start + 16).min(out.len());
            assert_eq!(&out[start..end], &blk[..end - start]);
        }
    }
}
