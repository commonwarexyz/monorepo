//! FAEST v3.0 degree-7 meet-in-the-middle QuickSilver prover and verifier for AES / EM OWFs.

use super::{
    fields::{Bf128, Bf192, Bf256, BinaryField, ClmulBackend, ScalarClmul, V4cClmul, get_bit},
    params::{D_ZK, Params},
    vole_hash::{ZkHash, ZkHash7},
};
use alloc::vec;
use commonware_cryptography_aes::{
    Aes128, RCON,
    rijndael::{Rijndael192, Rijndael256},
};
use zeroize::Zeroize;

const MAX_N_ST: usize = 8;
const MAX_BLOCK_BYTES: usize = MAX_N_ST * 4;
const MAX_BETA: usize = 2;
const MAX_ROUNDS: usize = 14;
const MAX_RKEYS_BYTES: usize = (MAX_ROUNDS + 1) * MAX_BLOCK_BYTES;

#[inline(always)]
fn expand_em_round_keys(owf_in: &[u8], lambda: usize, dst: &mut [u8]) {
    let mut pos = 0usize;
    match lambda {
        128 => {
            let cipher = Aes128::new(owf_in[..16].try_into().unwrap());
            for rk in cipher.round_keys() {
                for word in rk {
                    dst[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
                    pos += 4;
                }
            }
        }
        192 => {
            let cipher = Rijndael192::new(owf_in[..24].try_into().unwrap());
            for rk in cipher.round_keys() {
                for word in rk {
                    dst[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
                    pos += 4;
                }
            }
        }
        256 => {
            let cipher = Rijndael256::new(owf_in[..32].try_into().unwrap());
            for rk in cipher.round_keys() {
                for word in rk {
                    dst[pos..pos + 4].copy_from_slice(&word.to_le_bytes());
                    pos += 4;
                }
            }
        }
        _ => unreachable!(),
    }
}

#[inline(always)]
fn add_round_key_verifier<Bf: BinaryField>(
    out_key: &mut [Bf],
    in_key: &[Bf],
    k_key: &[Bf],
    n_st: usize,
) {
    for i in 0..(n_st * 32) {
        out_key[i] = in_key[i].add(k_key[i]);
    }
}

#[inline(always)]
fn add_round_key_prover<Bf: BinaryField>(
    out: &mut [u8],
    out_tag: &mut [Bf],
    inp: &[u8],
    in_tag: &[Bf],
    k: &[u8],
    k_tag: &[Bf],
    n_st: usize,
) {
    let n_st_bytes = n_st * 4;
    for i in 0..n_st_bytes {
        out[i] = inp[i] ^ k[i];
    }
    add_round_key_verifier(out_tag, in_tag, k_tag, n_st);
}

#[inline(always)]
fn f256_conjugates_byte_1<Bf: BinaryField>(state: u8) -> [Bf; 8] {
    let mut y = [Bf::zero(); 8];
    y[0] = Bf::byte_combine_bits(state);
    for j in 1..8 {
        y[j] = y[j - 1].square();
    }
    y
}

#[inline(always)]
fn f256_conjugates_byte<Bf: BinaryField, E: ClmulBackend>(state: &[Bf], eng: E) -> [Bf; 8] {
    let mut y = [Bf::zero(); 8];
    y[0] = Bf::byte_combine(state, eng);
    let mut x = Bf::sq_bit(state);
    for yj in &mut y[1..7] {
        *yj = Bf::byte_combine(&x, eng);
        Bf::sq_bit_inplace(&mut x);
    }
    y[7] = Bf::byte_combine(&x, eng);
    y
}

#[inline(always)]
fn state_to_bytes_verifier<Bf: BinaryField, E: ClmulBackend>(
    out_key: &mut [Bf],
    k_key: &[Bf],
    n_st: usize,
    eng: E,
) {
    for i in 0..(n_st * 4) {
        out_key[i] = Bf::byte_combine(&k_key[i * 8..i * 8 + 8], eng);
    }
}

#[inline(always)]
fn state_to_bytes_prover<Bf: BinaryField, E: ClmulBackend>(
    out_deg: &mut [[Bf; 2]],
    k: &[u8],
    k_tag: &[Bf],
    n_st: usize,
    eng: E,
) {
    for i in 0..(n_st * 4) {
        out_deg[i][1] = Bf::byte_combine_bits(k[i]);
        out_deg[i][0] = Bf::byte_combine(&k_tag[i * 8..i * 8 + 8], eng);
    }
}

#[inline(always)]
fn sbox_eval_prover<Bf: BinaryField, E: ClmulBackend>(
    state_deg7: &mut [[Bf; 8]],
    state_bits: &[u8],
    state_bits_tag: &[Bf],
    n_st: usize,
    eng: E,
) {
    let n_st_bytes = n_st * 4;
    for j in 0..n_st_bytes {
        let state_conj = f256_conjugates_byte_1::<Bf>(state_bits[j]);
        let state_conj_tag = f256_conjugates_byte(&state_bits_tag[j * 8..j * 8 + 8], eng);

        state_deg7[j] = [Bf::zero(); 8];
        state_deg7[j][7] = Bf::SBOX_C[8];

        let mut p2_deg = [[Bf::zero(); 5]; 2];
        let mut f2_deg = [[Bf::zero(); 4]; 2];

        for i in 0..2 {
            let mut p1_deg = [[Bf::zero(); 3]; 2];
            let mut f1_deg = [[Bf::zero(); 2]; 2];
            for k in 0..2 {
                let idx = 4 * i + 2 * k;
                p1_deg[k][0] = state_conj_tag[idx].mul(state_conj_tag[idx + 1], eng);
                p1_deg[k][1] = state_conj_tag[idx]
                    .mul(state_conj[idx + 1], eng)
                    .add(state_conj[idx].mul(state_conj_tag[idx + 1], eng));
                p1_deg[k][2] = state_conj[idx].mul(state_conj[idx + 1], eng);

                let c0 = Bf::SBOX_C[idx];
                let c1 = Bf::SBOX_C[idx + 1];
                f1_deg[k][0] = c0
                    .mul(state_conj_tag[idx + 1], eng)
                    .add(c1.mul(state_conj_tag[idx], eng));
                f1_deg[k][1] = c0
                    .mul(state_conj[idx + 1], eng)
                    .add(c1.mul(state_conj[idx], eng));
            }

            for m in 0..3 {
                for n in 0..3 {
                    p2_deg[i][m + n].add_assign(p1_deg[0][m].mul(p1_deg[1][n], eng));
                }
            }
            for m in 0..2 {
                for n in 0..3 {
                    f2_deg[i][m + n].add_assign(f1_deg[0][m].mul(p1_deg[1][n], eng));
                    f2_deg[i][m + n].add_assign(f1_deg[1][m].mul(p1_deg[0][n], eng));
                }
            }
        }

        for m in 0..4 {
            for n in 0..5 {
                state_deg7[j][m + n].add_assign(f2_deg[0][m].mul(p2_deg[1][n], eng));
                state_deg7[j][m + n].add_assign(f2_deg[1][m].mul(p2_deg[0][n], eng));
            }
        }
    }
}

#[inline(always)]
fn sbox_eval_verifier<Bf: BinaryField, E: ClmulBackend>(
    state_key: &mut [Bf],
    state_bits_key: &[Bf],
    delta_i: &[Bf; D_ZK],
    n_st: usize,
    eng: E,
) {
    let n_st_bytes = n_st * 4;
    let zeta_delta = Bf::SBOX_C[8].mul(delta_i[6], eng);

    for j in 0..n_st_bytes {
        let conj = f256_conjugates_byte(&state_bits_key[j * 8..j * 8 + 8], eng);
        let mut p1 = [Bf::zero(); 4];
        let mut f1 = [Bf::zero(); 4];
        for i in 0..4 {
            p1[i] = conj[2 * i].mul(conj[2 * i + 1], eng);
            f1[i] = Bf::SBOX_C[2 * i]
                .mul(conj[2 * i + 1], eng)
                .add(Bf::SBOX_C[2 * i + 1].mul(conj[2 * i], eng));
        }

        let mut p2 = [Bf::zero(); 2];
        let mut f2 = [Bf::zero(); 2];
        for i in 0..2 {
            p2[i] = p1[2 * i].mul(p1[2 * i + 1], eng);
            f2[i] = f1[2 * i]
                .mul(p1[2 * i + 1], eng)
                .add(f1[2 * i + 1].mul(p1[2 * i], eng));
        }

        state_key[j] = f2[0]
            .mul(p2[1], eng)
            .add(f2[1].mul(p2[0], eng))
            .add(zeta_delta);
    }
}

#[inline(always)]
fn shiftrows_prover<Bf: BinaryField>(out_deg: &mut [[Bf; 8]], in_deg: &[[Bf; 8]], n_st: usize) {
    for r in 0..4 {
        for c in 0..n_st {
            let src = if n_st != 8 || r <= 1 {
                4 * ((c + r) % n_st) + r
            } else {
                4 * ((c + r + 1) % n_st) + r
            };
            out_deg[4 * c + r] = in_deg[src];
        }
    }
}

#[inline(always)]
fn shiftrows_verifier<Bf: BinaryField>(out_key: &mut [Bf], in_key: &[Bf], n_st: usize) {
    for r in 0..4 {
        for c in 0..n_st {
            let src = if n_st != 8 || r <= 1 {
                4 * ((c + r) % n_st) + r
            } else {
                4 * ((c + r + 1) % n_st) + r
            };
            out_key[4 * c + r] = in_key[src];
        }
    }
}

#[inline(always)]
fn mix_columns_prover<Bf: BinaryField, E: ClmulBackend>(
    out_deg: &mut [[Bf; 8]],
    in_deg: &[[Bf; 8]],
    n_st: usize,
    eng: E,
) {
    for c in 0..n_st {
        let base = 4 * c;
        for m in 0..8 {
            let s0 = in_deg[base][m];
            let s1 = in_deg[base + 1][m];
            let s2 = in_deg[base + 2][m];
            let s3 = in_deg[base + 3][m];
            let sum = s0.add(s1).add(s2).add(s3);
            let col = [s0, s1, s2, s3];
            for r in 0..4 {
                let adj = col[r].add(col[(r + 1) % 4]);
                out_deg[base + r][m] = col[r].add(sum).add(Bf::BC_2.mul(adj, eng));
            }
        }
    }
}

#[inline(always)]
fn mix_columns_verifier<Bf: BinaryField, E: ClmulBackend>(
    out_key: &mut [Bf],
    in_key: &[Bf],
    n_st: usize,
    eng: E,
) {
    for c in 0..n_st {
        let base = 4 * c;
        let col = [
            in_key[base],
            in_key[base + 1],
            in_key[base + 2],
            in_key[base + 3],
        ];
        let sum = col[0].add(col[1]).add(col[2]).add(col[3]);
        for r in 0..4 {
            let adj = col[r].add(col[(r + 1) % 4]);
            out_key[base + r] = col[r].add(sum).add(Bf::BC_2.mul(adj, eng));
        }
    }
}

#[inline(always)]
fn add_round_key_bytes_prover_deg7<Bf: BinaryField>(
    out_deg: &mut [[Bf; 8]],
    in_deg: &[[Bf; 8]],
    k_deg: &[[Bf; 2]],
    n_st: usize,
) {
    for i in 0..(n_st * 4) {
        out_deg[i][..6].copy_from_slice(&in_deg[i][..6]);
        out_deg[i][6] = in_deg[i][6].add(k_deg[i][0]);
        out_deg[i][7] = in_deg[i][7].add(k_deg[i][1]);
    }
}

#[inline(always)]
fn add_round_key_bytes_verifier<Bf: BinaryField, E: ClmulBackend>(
    out_key: &mut [Bf],
    in_key: &[Bf],
    k_key: &[Bf],
    delta_i: &[Bf; D_ZK],
    n_st: usize,
    eng: E,
) {
    for i in 0..(n_st * 4) {
        out_key[i] = in_key[i].add(k_key[i].mul(delta_i[5], eng));
    }
}

#[inline(always)]
fn inverse_shiftrows_prover<Bf: BinaryField>(
    out: &mut [u8],
    out_tag: &mut [Bf],
    inp: &[u8],
    in_tag: &[Bf],
    n_st: usize,
) {
    for r in 0..4 {
        for c in 0..n_st {
            let src = if n_st != 8 || r <= 1 {
                4 * ((c + n_st - r) % n_st) + r
            } else {
                4 * ((c + n_st - r - 1) % n_st) + r
            };
            let dst = 4 * c + r;
            out[dst] = inp[src];
            out_tag[8 * dst..8 * dst + 8].copy_from_slice(&in_tag[8 * src..8 * src + 8]);
        }
    }
}

#[inline(always)]
fn inverse_shiftrows_verifier<Bf: BinaryField>(out_key: &mut [Bf], in_key: &[Bf], n_st: usize) {
    for r in 0..4 {
        for c in 0..n_st {
            let src = if n_st != 8 || r <= 1 {
                4 * ((c + n_st - r) % n_st) + r
            } else {
                4 * ((c + n_st - r - 1) % n_st) + r
            };
            let dst = 4 * c + r;
            out_key[8 * dst..8 * dst + 8].copy_from_slice(&in_key[8 * src..8 * src + 8]);
        }
    }
}

#[inline(always)]
fn bitwise_mix_column_tags<Bf: BinaryField>(out: &mut [Bf], a: &[Bf], b: &[Bf]) {
    for bit in 0..8 {
        let col_sum = a[bit].add(a[8 + bit]).add(a[16 + bit]).add(a[24 + bit]);
        for r in 0..4 {
            out[8 * r + bit] = a[8 * r + bit]
                .add(col_sum)
                .add(b[8 * r + bit])
                .add(b[8 * ((r + 1) % 4) + bit]);
        }
    }
}

#[inline(always)]
fn bitwise_mix_column_prover<Bf: BinaryField>(
    out: &mut [u8],
    out_tag: &mut [Bf],
    s: &[u8],
    s_tag: &[Bf],
    n_st: usize,
) {
    for c in 0..n_st {
        let a_bits = &s[4 * c..4 * c + 4];
        let a_tag = &s_tag[32 * c..32 * c + 32];
        let mut b_bits = [0u8; 4];
        let mut b_tag = [Bf::zero(); 32];
        for r in 0..4 {
            let hi_mask = 0u8.wrapping_sub(a_bits[r] >> 7);
            b_bits[r] = (a_bits[r] << 1) ^ (hi_mask & 0x1b);
            let base = 8 * r;
            b_tag[base] = a_tag[base + 7];
            b_tag[base + 1] = a_tag[base].add(a_tag[base + 7]);
            b_tag[base + 2] = a_tag[base + 1];
            b_tag[base + 3] = a_tag[base + 2].add(a_tag[base + 7]);
            b_tag[base + 4] = a_tag[base + 3].add(a_tag[base + 7]);
            b_tag[base + 5..base + 8].copy_from_slice(&a_tag[base + 4..base + 7]);
        }
        let col_sum = a_bits[0] ^ a_bits[1] ^ a_bits[2] ^ a_bits[3];
        for r in 0..4 {
            out[4 * c + r] = a_bits[r] ^ col_sum ^ b_bits[r] ^ b_bits[(r + 1) % 4];
        }
        bitwise_mix_column_tags(&mut out_tag[32 * c..32 * c + 32], a_tag, &b_tag);
        b_bits.zeroize();
        b_tag.zeroize();
    }
}

#[inline(always)]
fn bitwise_mix_column_verifier<Bf: BinaryField>(out_key: &mut [Bf], s_key: &[Bf], n_st: usize) {
    for c in 0..n_st {
        let a_key = &s_key[32 * c..32 * c + 32];
        let mut b_key = [Bf::zero(); 32];
        for r in 0..4 {
            let base = 8 * r;
            b_key[base] = a_key[base + 7];
            b_key[base + 1] = a_key[base].add(a_key[base + 7]);
            b_key[base + 2] = a_key[base + 1];
            b_key[base + 3] = a_key[base + 2].add(a_key[base + 7]);
            b_key[base + 4] = a_key[base + 3].add(a_key[base + 7]);
            b_key[base + 5..base + 8].copy_from_slice(&a_key[base + 4..base + 7]);
        }
        bitwise_mix_column_tags(&mut out_key[32 * c..32 * c + 32], a_key, &b_key);
    }
}

#[inline(always)]
fn constant_to_vole_verifier<Bf: BinaryField>(
    key: &mut [Bf],
    val: &[u8],
    delta: Bf,
    n_bits: usize,
) {
    let full = n_bits & !7;
    for i in (0..full).step_by(8) {
        let bits = delta.mul_bit_8(val[i / 8]);
        key[i..i + 8].copy_from_slice(&bits);
    }
    for (offset, dst) in key[full..n_bits].iter_mut().enumerate() {
        *dst = delta.mul_bit(get_bit(val, full + offset));
    }
}

#[inline(always)]
fn inverse_affine_byte_prover<Bf: BinaryField>(x_bits: u8, x_tag: &[Bf]) -> (u8, [Bf; 8]) {
    let y = x_bits.rotate_right(7) ^ x_bits.rotate_right(5) ^ x_bits.rotate_right(2) ^ 0x05;
    let mut y_tag = [Bf::zero(); 8];
    for b in 0..8 {
        y_tag[b] = x_tag[(b + 7) % 8]
            .add(x_tag[(b + 5) % 8])
            .add(x_tag[(b + 2) % 8]);
    }
    (y, y_tag)
}

#[inline(always)]
fn inverse_affine_byte_verifier<Bf: BinaryField>(x_key: &[Bf], delta: Bf) -> [Bf; 8] {
    let mut y_key = [Bf::zero(); 8];
    for b in 0..8 {
        y_key[b] = x_key[(b + 7) % 8]
            .add(x_key[(b + 5) % 8])
            .add(x_key[(b + 2) % 8]);
    }
    y_key[0].add_assign(delta);
    y_key[2].add_assign(delta);
    y_key
}

#[inline(always)]
fn inverse_sbox_eval_prover<Bf: BinaryField, E: ClmulBackend>(
    b_deg: &mut [[Bf; 8]],
    s_dd: &[u8],
    s_dd_tag: &[Bf],
    n_st: usize,
    eng: E,
) {
    for j in 0..(n_st * 4) {
        let (s, s_tag) = inverse_affine_byte_prover(s_dd[j], &s_dd_tag[j * 8..j * 8 + 8]);
        let conj = f256_conjugates_byte_1::<Bf>(s);
        let conj_tag = f256_conjugates_byte(&s_tag, eng);
        b_deg[j][0] = conj_tag[1];
        b_deg[j][1] = conj[1];
        for i in 2..8 {
            let t = conj_tag[i];
            let v = conj[i];
            b_deg[j][i] = b_deg[j][i - 1].mul(v, eng);
            for m in (1..i).rev() {
                b_deg[j][m] = b_deg[j][m].mul(t, eng).add(b_deg[j][m - 1].mul(v, eng));
            }
            b_deg[j][0] = b_deg[j][0].mul(t, eng);
        }
    }
}

#[inline(always)]
fn inverse_sbox_eval_verifier<Bf: BinaryField, E: ClmulBackend>(
    b_key: &mut [Bf],
    s_dd_key: &[Bf],
    delta_i: &[Bf; D_ZK],
    n_st: usize,
    eng: E,
) {
    for j in 0..(n_st * 4) {
        let s_tag = inverse_affine_byte_verifier(&s_dd_key[j * 8..j * 8 + 8], delta_i[0]);
        let conj_tag = f256_conjugates_byte(&s_tag, eng);
        let mut acc = conj_tag[1];
        for &ct in &conj_tag[2..8] {
            acc = acc.mul(ct, eng);
        }
        b_key[j] = acc;
    }
}

#[inline(always)]
fn keyexp_forward_prover<Bf: BinaryField>(
    y: &mut [u8],
    y_tag: &mut [Bf],
    w: &[u8],
    w_tag: &[Bf],
    rounds: usize,
) {
    let lb = Bf::NUM_BYTES;
    let nk = Bf::NK;
    y[..lb].copy_from_slice(&w[..lb]);
    y_tag[..Bf::LAMBDA].copy_from_slice(&w_tag[..Bf::LAMBDA]);

    let mut i_wd = Bf::LAMBDA;
    for j in nk..(4 * (rounds + 1)) {
        if j % nk == 0 || (nk > 6 && j % nk == 4) {
            y[4 * j..4 * j + 4].copy_from_slice(&w[i_wd / 8..i_wd / 8 + 4]);
            y_tag[32 * j..32 * j + 32].copy_from_slice(&w_tag[i_wd..i_wd + 32]);
            i_wd += 32;
        } else {
            for b in 0..4 {
                y[4 * j + b] = y[4 * (j - nk) + b] ^ y[4 * (j - 1) + b];
            }
            for bit in 0..32 {
                y_tag[32 * j + bit] = y_tag[32 * (j - nk) + bit].add(y_tag[32 * (j - 1) + bit]);
            }
        }
    }
}

#[inline(always)]
fn keyexp_forward_verifier<Bf: BinaryField>(y_key: &mut [Bf], w_key: &[Bf], rounds: usize) {
    let nk = Bf::NK;
    y_key[..Bf::LAMBDA].copy_from_slice(&w_key[..Bf::LAMBDA]);

    let mut i_wd = Bf::LAMBDA;
    for j in nk..(4 * (rounds + 1)) {
        if j % nk == 0 || (nk > 6 && j % nk == 4) {
            y_key[32 * j..32 * j + 32].copy_from_slice(&w_key[i_wd..i_wd + 32]);
            i_wd += 32;
        } else {
            for bit in 0..32 {
                y_key[32 * j + bit] = y_key[32 * (j - nk) + bit].add(y_key[32 * (j - 1) + bit]);
            }
        }
    }
}

#[inline(always)]
fn keyexp_constraints_prover<Bf: BinaryField, E: ClmulBackend>(
    hasher: &mut ZkHash7<Bf>,
    k: &mut [u8],
    k_tag: &mut [Bf],
    w: &[u8],
    w_tag: &[Bf],
    params: &Params,
    eng: E,
) {
    keyexp_forward_prover(k, k_tag, w, w_tag, params.r);
    let x = &w[Bf::NUM_BYTES..];
    let x_tag = &w_tag[Bf::LAMBDA..];

    let mut iwd = 32 * (Bf::NK - 1);
    for j in (0..params.s_ke).step_by(4) {
        for r in 0..4 {
            let jr = j + r;
            let key_offset = (jr / 4) * Bf::IWD_INC + (jr % 4) * 8;
            let mut x_tilde = x[jr] ^ k[key_offset / 8];
            let mut x_tilde_tag = [Bf::zero(); 8];
            for bit in 0..8 {
                x_tilde_tag[bit] = x_tag[jr * 8 + bit].add(k_tag[key_offset + bit]);
            }
            if jr % Bf::RCON_EVERY == 0 {
                x_tilde ^= RCON[jr / Bf::RCON_EVERY];
            }
            let (w_flat, w_flat_tag) = inverse_affine_byte_prover(x_tilde, &x_tilde_tag);

            let r_prime = if Bf::LAMBDA == 256 && j % 8 != 0 {
                r
            } else {
                (r + 1) % 4
            };
            let k_off = iwd + 8 * r_prime;
            let k_hat = Bf::byte_combine_bits(k[k_off / 8]);
            let k_hat_sq = k_hat.square();
            let w_hat = Bf::byte_combine_bits(w_flat);
            let w_hat_sq = w_hat.square();

            let k_hat_tag = Bf::byte_combine(&k_tag[k_off..k_off + 8], eng);
            let k_hat_tag_sq = Bf::byte_combine_sq(&k_tag[k_off..k_off + 8], eng);
            let w_hat_tag = Bf::byte_combine(&w_flat_tag, eng);
            let w_hat_tag_sq = Bf::byte_combine_sq(&w_flat_tag, eng);

            let v1 = k_hat_sq
                .mul(w_hat_tag, eng)
                .add(k_hat_tag_sq.mul(w_hat, eng))
                .add(k_hat_tag);
            let v0 = k_hat_tag_sq.mul(w_hat_tag, eng);
            hasher.raise_and_update(v0, v1, eng);

            let v1 = k_hat
                .mul(w_hat_tag_sq, eng)
                .add(k_hat_tag.mul(w_hat_sq, eng))
                .add(w_hat_tag);
            let v0 = k_hat_tag.mul(w_hat_tag_sq, eng);
            hasher.raise_and_update(v0, v1, eng);
        }
        iwd += Bf::IWD_INC;
    }
}

#[inline(always)]
fn keyexp_constraints_verifier<Bf: BinaryField, E: ClmulBackend>(
    hasher: &mut ZkHash<Bf>,
    k_key: &mut [Bf],
    w_key: &[Bf],
    delta_i: &[Bf; D_ZK],
    params: &Params,
    eng: E,
) {
    keyexp_forward_verifier(k_key, w_key, params.r);
    let x_key = &w_key[Bf::LAMBDA..];

    let mut iwd = 32 * (Bf::NK - 1);
    for j in (0..params.s_ke).step_by(4) {
        for r in 0..4 {
            let jr = j + r;
            let key_offset = (jr / 4) * Bf::IWD_INC + (jr % 4) * 8;
            let mut x_tilde_key = [Bf::zero(); 8];
            for bit in 0..8 {
                let mut v = x_key[jr * 8 + bit].add(k_key[key_offset + bit]);
                if jr % Bf::RCON_EVERY == 0 {
                    let c = (RCON[jr / Bf::RCON_EVERY] >> bit) & 1;
                    v.add_assign(delta_i[0].mul_bit(c));
                }
                x_tilde_key[bit] = v;
            }
            let w_flat_key = inverse_affine_byte_verifier(&x_tilde_key, delta_i[0]);

            let r_prime = if Bf::LAMBDA == 256 && j % 8 != 0 {
                r
            } else {
                (r + 1) % 4
            };
            let k_off = iwd + 8 * r_prime;
            let k_hat_key = Bf::byte_combine(&k_key[k_off..k_off + 8], eng);
            let k_hat_key_sq = Bf::byte_combine_sq(&k_key[k_off..k_off + 8], eng);
            let w_hat_key = Bf::byte_combine(&w_flat_key, eng);
            let w_hat_key_sq = Bf::byte_combine_sq(&w_flat_key, eng);

            let v = k_hat_key_sq
                .mul(w_hat_key, eng)
                .add(delta_i[0].mul(k_hat_key, eng))
                .mul(delta_i[4], eng);
            hasher.update(v, eng);

            let v = k_hat_key
                .mul(w_hat_key_sq, eng)
                .add(delta_i[0].mul(w_hat_key, eng))
                .mul(delta_i[4], eng);
            hasher.update(v, eng);
        }
        iwd += Bf::IWD_INC;
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn enc_constraints_prover<Bf: BinaryField, E: ClmulBackend>(
    hasher: &mut ZkHash7<Bf>,
    owf_in: &[u8],
    owf_in_tag: &[Bf],
    owf_out: &[u8],
    owf_out_tag: &[Bf],
    w: &[u8],
    w_tag: &[Bf],
    k: &[u8],
    k_tag: &[Bf],
    enc_tags: &mut [Bf],
    deg7_scratch: &mut [[Bf; 8]],
    k_deg: &mut [[Bf; 2]],
    n_st: usize,
    rounds: usize,
    eng: E,
) {
    let n_st_bits = 32 * n_st;
    let n_st_bytes = n_st * 4;

    let mut state_bits_buf = [0u8; MAX_BLOCK_BYTES];
    let mut s_tilde_buf = [0u8; MAX_BLOCK_BYTES];
    let mut s_dd_buf = [0u8; MAX_BLOCK_BYTES];
    let mut s_tmp_buf = [0u8; MAX_BLOCK_BYTES];

    let state_bits = &mut state_bits_buf[..n_st_bytes];
    let s_tilde = &mut s_tilde_buf[..n_st_bytes];
    let s_dd = &mut s_dd_buf[..n_st_bytes];
    let s_tmp = &mut s_tmp_buf[..n_st_bytes];

    let (state_bits_tag, rest) = enc_tags.split_at_mut(n_st_bits);
    let (s_tilde_tag, rest) = rest.split_at_mut(n_st_bits);
    let (s_dd_tag, s_tmp_tag) = rest.split_at_mut(n_st_bits);
    let (state_deg7, state_deg7_tmp) = deg7_scratch.split_at_mut(n_st_bytes);

    add_round_key_prover(
        state_bits,
        state_bits_tag,
        owf_in,
        owf_in_tag,
        k,
        k_tag,
        n_st,
    );

    // Advance through the odd round of each pair using the forward S-box.
    for r in 0..(rounds / 2) {
        sbox_eval_prover(state_deg7, state_bits, state_bits_tag, n_st, eng);
        shiftrows_prover(state_deg7_tmp, state_deg7, n_st);
        mix_columns_prover(state_deg7, state_deg7_tmp, n_st, eng);

        state_to_bytes_prover(
            k_deg,
            &k[(2 * r + 1) * n_st_bytes..],
            &k_tag[(2 * r + 1) * n_st_bits..],
            n_st,
            eng,
        );
        add_round_key_bytes_prover_deg7(state_deg7_tmp, state_deg7, k_deg, n_st);

        // Work back from the recorded even-round state. The last pair uses the output and final
        // round key because the witness omits that state.
        if r == rounds / 2 - 1 {
            add_round_key_prover(
                s_tilde,
                s_tilde_tag,
                owf_out,
                owf_out_tag,
                &k[rounds * n_st_bytes..],
                &k_tag[rounds * n_st_bits..],
                n_st,
            );
        } else {
            s_tilde.copy_from_slice(&w[r * n_st_bytes..(r + 1) * n_st_bytes]);
            s_tilde_tag.copy_from_slice(&w_tag[r * n_st_bits..(r + 1) * n_st_bits]);
        }

        inverse_shiftrows_prover(s_dd, s_dd_tag, s_tilde, s_tilde_tag, n_st);
        inverse_sbox_eval_prover(state_deg7, s_dd, s_dd_tag, n_st, eng);

        // The forward and backward states must agree byte by byte at the meeting point.
        for byte_i in 0..n_st_bytes {
            let mut z = [Bf::zero(); D_ZK];
            for m in 0..D_ZK {
                z[m] = state_deg7[byte_i][m].add(state_deg7_tmp[byte_i][m]);
            }
            hasher.update(&z, eng);
        }

        // Finish the even round only if another pair follows.
        if r != rounds / 2 - 1 {
            bitwise_mix_column_prover(s_tmp, s_tmp_tag, s_tilde, s_tilde_tag, n_st);
            add_round_key_prover(
                state_bits,
                state_bits_tag,
                s_tmp,
                s_tmp_tag,
                &k[(2 * r + 2) * n_st_bytes..],
                &k_tag[(2 * r + 2) * n_st_bits..],
                n_st,
            );
        }
    }

    state_bits.zeroize();
    s_tilde.zeroize();
    s_dd.zeroize();
    s_tmp.zeroize();
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn enc_constraints_verifier<Bf: BinaryField, E: ClmulBackend>(
    hasher: &mut ZkHash<Bf>,
    owf_in_key: &[Bf],
    owf_out_key: &[Bf],
    w_key: &[Bf],
    rkeys_key: &[Bf],
    enc_scratch: &mut [Bf],
    delta_i: &[Bf; D_ZK],
    n_st: usize,
    rounds: usize,
    eng: E,
) {
    let n_st_bits = 32 * n_st;
    let n_st_bytes = n_st * 4;

    let (state_bits_key, rest) = enc_scratch.split_at_mut(n_st_bits);
    let (s_tilde_key, rest) = rest.split_at_mut(n_st_bits);
    let (s_dd_key, rest) = rest.split_at_mut(n_st_bits);
    let (s_tmp_key, rest) = rest.split_at_mut(n_st_bits);
    let (state_key, rest) = rest.split_at_mut(n_st_bytes);
    let (state_key_tmp, k_key_bytes) = rest.split_at_mut(n_st_bytes);

    add_round_key_verifier(state_bits_key, owf_in_key, rkeys_key, n_st);

    // Evaluate the forward side of each round pair at the challenge.
    for r in 0..(rounds / 2) {
        sbox_eval_verifier(state_key, state_bits_key, delta_i, n_st, eng);
        shiftrows_verifier(state_key_tmp, state_key, n_st);
        mix_columns_verifier(state_key, state_key_tmp, n_st, eng);

        state_to_bytes_verifier(
            k_key_bytes,
            &rkeys_key[(2 * r + 1) * n_st_bits..],
            n_st,
            eng,
        );
        add_round_key_bytes_verifier(state_key_tmp, state_key, k_key_bytes, delta_i, n_st, eng);

        // Recover the backward side from the witness or the final output.
        if r == rounds / 2 - 1 {
            add_round_key_verifier(
                s_tilde_key,
                owf_out_key,
                &rkeys_key[rounds * n_st_bits..],
                n_st,
            );
        } else {
            s_tilde_key.copy_from_slice(&w_key[r * n_st_bits..(r + 1) * n_st_bits]);
        }

        inverse_shiftrows_verifier(s_dd_key, s_tilde_key, n_st);
        inverse_sbox_eval_verifier(state_key, s_dd_key, delta_i, n_st, eng);

        // Hash the differences in the same byte order as the prover.
        for byte_i in 0..n_st_bytes {
            hasher.update(state_key[byte_i].add(state_key_tmp[byte_i]), eng);
        }

        // Prepare the next pair with MixColumns and the even round key.
        if r != rounds / 2 - 1 {
            bitwise_mix_column_verifier(s_tmp_key, s_tilde_key, n_st);
            add_round_key_verifier(
                state_bits_key,
                s_tmp_key,
                &rkeys_key[(2 * r + 2) * n_st_bits..],
                n_st,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn aes_prover_generic<Bf: BinaryField, E: ClmulBackend>(
    a0_tilde: &mut [u8],
    a1toi_tilde: &mut [u8],
    w: &[u8],
    v_row: &[u8],
    u_bar: &[u8],
    v_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    bf_scratch: &mut [Bf],
    deg7_scratch: &mut [[Bf; 8]],
    k_deg: &mut [[Bf; 2]],
    params: &Params,
    eng: E,
) {
    let ell = params.ell;
    let nb = Bf::NUM_BYTES;
    let n_st = params.n_st;
    let block_bits = 32 * n_st;
    let block_bytes = block_bits / 8;
    let beta = params.beta;
    let r = params.r;

    let (w_tag, rest) = bf_scratch.split_at_mut(ell);
    let (rkeys_tag, rest) = rest.split_at_mut((r + 1) * block_bits);
    let (in_tag, rest) = rest.split_at_mut(block_bits);
    let (out_tag, enc_tags) = rest.split_at_mut(beta * block_bits);

    // Associate each witness bit with its VOLE tag.
    for (row, tag) in w_tag.iter_mut().enumerate() {
        *tag = Bf::load(&v_row[row * nb..(row + 1) * nb]);
    }

    let mut hasher = ZkHash7::<Bf>::new(chall_2);

    // Enforce `w * (1 - w) = 0` for every witness bit. In characteristic two the linear coefficient
    // of `(v + wX)(v + (w + 1)X)` is `v`, the bit tag.
    for tag in &*w_tag {
        hasher.raise_and_update(tag.square(), *tag, eng);
    }

    // The first two key bits cannot both be set.
    let v1 = w_tag[0]
        .mul_bit(get_bit(w, 1))
        .add(w_tag[1].mul_bit(get_bit(w, 0)));
    let v0 = w_tag[0].mul(w_tag[1], eng);
    hasher.raise_and_update(v0, v1, eng);

    let mut inp_buf = [0u8; MAX_BLOCK_BYTES];
    let mut out_buf = [0u8; MAX_BETA * MAX_BLOCK_BYTES];
    let mut rkeys_buf = [0u8; MAX_RKEYS_BYTES];

    let inp = &mut inp_buf[..block_bytes];
    let out = &mut out_buf[..beta * block_bytes];
    let rkeys = &mut rkeys_buf[..(r + 1) * block_bytes];

    // Even-Mansour expands a public key schedule. Standard AES must prove its secret key expansion.
    if params.is_em {
        expand_em_round_keys(owf_in, Bf::LAMBDA, rkeys);
        inp.copy_from_slice(&w[..block_bytes]);
        in_tag.copy_from_slice(&w_tag[..block_bits]);
        for i in 0..block_bytes {
            out[i] = w[i] ^ owf_out[i];
        }
        out_tag.copy_from_slice(&w_tag[..block_bits]);
    } else {
        inp.copy_from_slice(&owf_in[..block_bytes]);
        out.copy_from_slice(&owf_out[..beta * block_bytes]);
        keyexp_constraints_prover(&mut hasher, rkeys, rkeys_tag, w, w_tag, params, eng);
    }

    // Check each encrypted block against its own witness segment.
    for b in 0..beta {
        if b == 1 {
            inp[0] ^= 0x01;
        }
        let w_bit_off = params.l_ke + b * params.l_enc;
        enc_constraints_prover(
            &mut hasher,
            inp,
            in_tag,
            &out[b * block_bytes..(b + 1) * block_bytes],
            &out_tag[b * block_bits..(b + 1) * block_bits],
            &w[w_bit_off / 8..],
            &w_tag[w_bit_off..],
            rkeys,
            rkeys_tag,
            enc_tags,
            deg7_scratch,
            k_deg,
            n_st,
            r,
            eng,
        );
    }

    // Mask the seven coefficient streams before deriving the proof.
    let mut x1_sum = [Bf::zero(); D_ZK];
    x1_sum[0] = Bf::load(&v_bar[..nb]);
    for j in 1..(D_ZK - 1) {
        x1_sum[j] =
            Bf::load(&u_bar[(j - 1) * nb..j * nb]).add(Bf::load(&v_bar[j * nb..(j + 1) * nb]));
    }
    x1_sum[D_ZK - 1] = Bf::load(&u_bar[(D_ZK - 2) * nb..(D_ZK - 1) * nb]);

    hasher.finalize(a0_tilde, a1toi_tilde, &x1_sum, eng);
    x1_sum.zeroize();
    inp.zeroize();
    out.zeroize();
    rkeys.zeroize();
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn aes_verifier_generic<Bf: BinaryField, E: ClmulBackend>(
    a0_tilde: &mut [u8],
    d: &[u8],
    q_row: &[u8],
    q_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    delta: &[u8],
    a1toi_tilde: &[u8],
    bf_scratch: &mut [Bf],
    params: &Params,
    eng: E,
) {
    let ell = params.ell;
    let nb = Bf::NUM_BYTES;
    let n_st = params.n_st;
    let block_bits = 32 * n_st;
    let block_bytes = block_bits / 8;
    let beta = params.beta;
    let r = params.r;

    let (q_key, rest) = bf_scratch.split_at_mut(ell);
    let (rkeys_key, rest) = rest.split_at_mut((r + 1) * block_bits);
    let (in_key, rest) = rest.split_at_mut(block_bits);
    let (out_key, enc_scratch) = rest.split_at_mut(beta * block_bits);

    for (row, key) in q_key.iter_mut().enumerate() {
        *key = Bf::load(&q_row[row * nb..(row + 1) * nb]);
    }

    let mut b_ctx = ZkHash::<Bf>::new(chall_2);

    // Reuse the first seven powers of the challenge across constraints.
    let mut delta_i = [Bf::zero(); D_ZK];
    delta_i[0] = Bf::load(&delta[..nb]);
    delta_i[1] = delta_i[0].square();
    delta_i[2] = delta_i[1].mul(delta_i[0], eng);
    delta_i[3] = delta_i[1].square();
    delta_i[4] = delta_i[3].mul(delta_i[0], eng);
    delta_i[5] = delta_i[2].square();
    delta_i[6] = delta_i[5].mul(delta_i[0], eng);

    // Correct the VOLE keys with the masked witness, eight bits at a time.
    let full_bits = ell & !7;
    for i in (0..full_bits).step_by(8) {
        let bits = delta_i[0].mul_bit_8(d[i / 8]);
        for j in 0..8 {
            q_key[i + j].add_assign(bits[j]);
        }
    }
    for (offset, dst) in q_key[full_bits..ell].iter_mut().enumerate() {
        dst.add_assign(delta_i[0].mul_bit(get_bit(d, full_bits + offset)));
    }

    // Evaluate the bit constraints at the challenge.
    for &qk in &*q_key {
        let u = qk.add(delta_i[0]).mul(qk, eng).mul(delta_i[4], eng);
        b_ctx.update(u, eng);
    }

    // Check the product of the first two key bits at the same challenge.
    let v = q_key[0].mul(q_key[1], eng).mul(delta_i[4], eng);
    b_ctx.update(v, eng);

    // Build the public Even-Mansour schedule or evaluate the AES key constraints.
    if params.is_em {
        let mut rkeys_buf = [0u8; MAX_RKEYS_BYTES];
        let rkeys = &mut rkeys_buf[..(r + 1) * block_bytes];
        expand_em_round_keys(owf_in, Bf::LAMBDA, rkeys);
        constant_to_vole_verifier(rkeys_key, rkeys, delta_i[0], (r + 1) * block_bits);
        in_key.copy_from_slice(&q_key[..block_bits]);
        for i in (0..block_bits).step_by(8) {
            let bits = delta_i[0].mul_bit_8(owf_out[i / 8]);
            for j in 0..8 {
                out_key[i + j] = bits[j].add(q_key[i + j]);
            }
        }
    } else {
        constant_to_vole_verifier(in_key, owf_in, delta_i[0], block_bits);
        constant_to_vole_verifier(out_key, owf_out, delta_i[0], beta * block_bits);
        keyexp_constraints_verifier(&mut b_ctx, rkeys_key, q_key, &delta_i, params, eng);
    }

    // Evaluate the encryption constraints in block order.
    for b in 0..beta {
        if b == 1 {
            in_key[0].add_assign(delta_i[0]);
        }
        let w_bit_off = params.l_ke + b * params.l_enc;
        enc_constraints_verifier(
            &mut b_ctx,
            in_key,
            &out_key[b * block_bits..(b + 1) * block_bits],
            &q_key[w_bit_off..],
            rkeys_key,
            enc_scratch,
            &delta_i,
            n_st,
            r,
            eng,
        );
    }

    // Combine the masked evaluation with the supplied coefficients to recover the constant term.
    let mut q_star = Bf::load(&q_bar[..nb]);
    for j in 1..(D_ZK - 1) {
        q_star.add_assign(Bf::load(&q_bar[j * nb..(j + 1) * nb]).mul(delta_i[j - 1], eng));
    }
    let q_tilde = b_ctx.finalize(q_star, eng);

    let mut acc = Bf::load(&a1toi_tilde[..nb])
        .mul(delta_i[0], eng)
        .add(q_tilde);
    for j in 1..(D_ZK - 1) {
        acc.add_assign(Bf::load(&a1toi_tilde[j * nb..(j + 1) * nb]).mul(delta_i[j], eng));
    }
    acc.store(&mut a0_tilde[..nb]);
}

#[allow(clippy::too_many_arguments)]
fn prove_for_field<Bf: BinaryField>(
    a0_tilde: &mut [u8],
    a1toi_tilde: &mut [u8],
    w: &[u8],
    v_row: &[u8],
    u_bar: &[u8],
    v_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    params: &Params,
) {
    struct ProveOp<'a, Bf: BinaryField> {
        a0_tilde: &'a mut [u8],
        a1toi_tilde: &'a mut [u8],
        w: &'a [u8],
        v_row: &'a [u8],
        u_bar: &'a [u8],
        v_bar: &'a [u8],
        owf_in: &'a [u8],
        owf_out: &'a [u8],
        chall_2: &'a [u8],
        bf_scratch: &'a mut [Bf],
        deg7_scratch: &'a mut [[Bf; 8]],
        k_deg: &'a mut [[Bf; 2]],
        params: &'a Params,
    }

    impl<Bf: BinaryField> ProveOp<'_, Bf> {
        #[inline(always)]
        fn run<E: ClmulBackend>(self, eng: E) {
            aes_prover_generic::<Bf, E>(
                self.a0_tilde,
                self.a1toi_tilde,
                self.w,
                self.v_row,
                self.u_bar,
                self.v_bar,
                self.owf_in,
                self.owf_out,
                self.chall_2,
                self.bf_scratch,
                self.deg7_scratch,
                self.k_deg,
                self.params,
                eng,
            );
        }
    }

    impl<S: commonware_simd::Simd, Bf: BinaryField> commonware_simd::Operation<S> for ProveOp<'_, Bf> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            self.run(ScalarClmul(simd));
        }

        #[inline(always)]
        fn x86_v4c(self, simd: S)
        where
            S: commonware_simd::X86V4C,
        {
            self.run(V4cClmul(simd));
        }
    }

    let block_bits = 32 * params.n_st;
    let block_bytes = 4 * params.n_st;
    let mut bf_scratch = vec![Bf::zero(); params.ell + (params.r + 6 + params.beta) * block_bits];
    let mut deg7_scratch = vec![[Bf::zero(); 8]; 2 * block_bytes];
    let mut k_deg = vec![[Bf::zero(); 2]; block_bytes];
    commonware_simd::dispatch(ProveOp {
        a0_tilde,
        a1toi_tilde,
        w,
        v_row,
        u_bar,
        v_bar,
        owf_in,
        owf_out,
        chall_2,
        bf_scratch: &mut bf_scratch,
        deg7_scratch: &mut deg7_scratch,
        k_deg: &mut k_deg,
        params,
    });
    bf_scratch.zeroize();
    deg7_scratch.zeroize();
    k_deg.zeroize();
}

/// Runs the FAEST v3.0 QuickSilver AES/EM prover inside a single SIMD dispatch.
#[allow(clippy::too_many_arguments)]
pub(crate) fn aes_prove(
    a0_tilde: &mut [u8],
    a1toi_tilde: &mut [u8],
    w: &[u8],
    v_row: &[u8],
    u_bar: &[u8],
    v_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    params: &Params,
) {
    match params.lambda {
        128 => prove_for_field::<Bf128>(
            a0_tilde,
            a1toi_tilde,
            w,
            v_row,
            u_bar,
            v_bar,
            owf_in,
            owf_out,
            chall_2,
            params,
        ),
        192 => prove_for_field::<Bf192>(
            a0_tilde,
            a1toi_tilde,
            w,
            v_row,
            u_bar,
            v_bar,
            owf_in,
            owf_out,
            chall_2,
            params,
        ),
        256 => prove_for_field::<Bf256>(
            a0_tilde,
            a1toi_tilde,
            w,
            v_row,
            u_bar,
            v_bar,
            owf_in,
            owf_out,
            chall_2,
            params,
        ),
        _ => unreachable!(),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_for_field<Bf: BinaryField>(
    a0_tilde: &mut [u8],
    d: &[u8],
    q_row: &[u8],
    q_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    delta: &[u8],
    a1toi_tilde: &[u8],
    params: &Params,
) {
    struct VerifyOp<'a, Bf: BinaryField> {
        a0_tilde: &'a mut [u8],
        d: &'a [u8],
        q_row: &'a [u8],
        q_bar: &'a [u8],
        owf_in: &'a [u8],
        owf_out: &'a [u8],
        chall_2: &'a [u8],
        delta: &'a [u8],
        a1toi_tilde: &'a [u8],
        bf_scratch: &'a mut [Bf],
        params: &'a Params,
    }

    impl<Bf: BinaryField> VerifyOp<'_, Bf> {
        #[inline(always)]
        fn run<E: ClmulBackend>(self, eng: E) {
            aes_verifier_generic::<Bf, E>(
                self.a0_tilde,
                self.d,
                self.q_row,
                self.q_bar,
                self.owf_in,
                self.owf_out,
                self.chall_2,
                self.delta,
                self.a1toi_tilde,
                self.bf_scratch,
                self.params,
                eng,
            );
        }
    }

    impl<S: commonware_simd::Simd, Bf: BinaryField> commonware_simd::Operation<S> for VerifyOp<'_, Bf> {
        type Output = ();

        #[inline(always)]
        fn portable(self, simd: S) {
            self.run(ScalarClmul(simd));
        }

        #[inline(always)]
        fn x86_v4c(self, simd: S)
        where
            S: commonware_simd::X86V4C,
        {
            self.run(V4cClmul(simd));
        }
    }

    let block_bits = 32 * params.n_st;
    let block_bytes = 4 * params.n_st;
    let mut bf_scratch =
        vec![Bf::zero(); params.ell + (params.r + 6 + params.beta) * block_bits + 3 * block_bytes];
    commonware_simd::dispatch(VerifyOp {
        a0_tilde,
        d,
        q_row,
        q_bar,
        owf_in,
        owf_out,
        chall_2,
        delta,
        a1toi_tilde,
        bf_scratch: &mut bf_scratch,
        params,
    });
}

/// Runs the FAEST v3.0 QuickSilver AES/EM verifier inside a single SIMD dispatch.
#[allow(clippy::too_many_arguments)]
pub(crate) fn aes_verify(
    a0_tilde: &mut [u8],
    d: &[u8],
    q_row: &[u8],
    q_bar: &[u8],
    owf_in: &[u8],
    owf_out: &[u8],
    chall_2: &[u8],
    delta: &[u8],
    a1toi_tilde: &[u8],
    params: &Params,
) {
    match params.lambda {
        128 => verify_for_field::<Bf128>(
            a0_tilde,
            d,
            q_row,
            q_bar,
            owf_in,
            owf_out,
            chall_2,
            delta,
            a1toi_tilde,
            params,
        ),
        192 => verify_for_field::<Bf192>(
            a0_tilde,
            d,
            q_row,
            q_bar,
            owf_in,
            owf_out,
            chall_2,
            delta,
            a1toi_tilde,
            params,
        ),
        256 => verify_for_field::<Bf256>(
            a0_tilde,
            d,
            q_row,
            q_bar,
            owf_in,
            owf_out,
            chall_2,
            delta,
            a1toi_tilde,
            params,
        ),
        _ => unreachable!(),
    }
}
