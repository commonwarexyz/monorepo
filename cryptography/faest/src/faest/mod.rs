//! FAEST v3.0 key expansion, signing and verification.
//!
//! # Expanding the seed tree
//!
//! Each parent seed serves as an AES key. Its node index tweaks the counter stream that produces
//! both child seeds. Parents at the same depth are independent, so one batch can fill the next
//! level directly in heap order. With 16-byte seeds, each parent needs two AES blocks.
//!
//! ```text
//!                            seed 0
//!                      +-------+-------+
//!                      |               |
//! batch inputs       seed 1          seed 2
//!                   tweak 1         tweak 2
//!                  +---+---+       +---+---+
//!                  |       |       |       |
//! next level    [seed 3|seed 4] [seed 5|seed 6]
//! ```
//!
//! The commitment groups the leaves into trees. Trees of equal depth have the same number of leaf
//! commitments, so their hashes can share a SHAKE batch. The final hash absorbs one digest per tree
//! in tree order, independent of the batch width.
//!
//! # Searching for an opening
//!
//! The last challenge determines which leaves stay hidden. The signer tries consecutive counters
//! until the challenge has the required trailing zero bits and the opening fits the signature. For
//! FAEST-128, the fixed input fills one 168-byte SHAKE128 block exactly.
//!
//! ```text
//! [56-byte second challenge | 7 proof values of 16 bytes]
//!                           |
//!                      permute once
//!                           |
//!              [add domain and padding]
//!                           |
//!             +-------------+-------------+
//!             |             |             |
//!          XOR 0         XOR 1         XOR 2       ...
//!             |             |             |
//!          permute       permute       permute
//!             |             |             |
//!        candidate 0   candidate 1   candidate 2
//! ```
//!
//! Each lane XORs a four-byte counter into its copy of the padded state. The signer checks
//! candidates in counter order. It tries to open the tree only after the bit check passes. If an
//! opening needs too many sibling seeds, the signer can try the next candidate without repeating
//! the batch.

pub(crate) mod bavc;
pub(crate) mod fields;
pub(crate) mod owf;
pub(crate) mod params;
pub(crate) mod quicksilver;
pub(crate) mod ro;
pub(crate) mod tables;
pub(crate) mod vole;
pub(crate) mod vole_hash;

use alloc::vec;
use bavc::bavc_open;
use commonware_cryptography_aes::{
    TweakedCtr, ctr_le32_tweaked_batch_128, ctr_le32_tweaked_batch_192, ctr_le32_tweaked_batch_256,
};
use params::{D_ZK, IV_SIZE, MAX_LAMBDA_BYTES, MAX_TAU, N_MASK, Params};
use quicksilver::{aes_prove, aes_verify};
use ro::{DOMAIN_H2_0, DOMAIN_H2_1, DOMAIN_H2_2, DOMAIN_H2_3, GrindCtx, ShakeCtx, h4};
use vole::{decode_all_chall_3, transpose_matrix, vole_commit, vole_reconstruct, xor_slice};
use vole_hash::{vole_hash, vole_hash_verifier};
use zeroize::Zeroize;

/// Runs a batch of tweaked AES-CTR PRG calls via `commonware-cryptography-aes`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn prg_batch(
    keys: &[u8],
    key_stride: usize,
    iv: &[u8; IV_SIZE],
    base_tweak: u32,
    tweak_step: u32,
    outs: &mut [u8],
    out_stride: usize,
    count: usize,
    lambda: usize,
) {
    let ctr = TweakedCtr {
        iv: *iv,
        base_tweak,
        tweak_step,
    };
    match lambda {
        128 => ctr_le32_tweaked_batch_128(keys, key_stride, ctr, outs, out_stride, count),
        192 => ctr_le32_tweaked_batch_192(keys, key_stride, ctr, outs, out_stride, count),
        256 => ctr_le32_tweaked_batch_256(keys, key_stride, ctr, outs, out_stride, count),
        _ => unreachable!(),
    }
}

/// Validates that a serialized FAEST private key satisfies the `w[0] * w[1] == 0` constraint.
#[inline]
pub(crate) const fn validate_sk(sk: &[u8], params: &Params) -> bool {
    sk.len() == params.sk_size && (sk[params.owf_input_size] & 0x03) != 0x03
}

/// Derives the public key and the extended witness from a valid private key.
pub(crate) fn expand_sk(sk: &[u8], pk: &mut [u8], witness: &mut [u8], params: &Params) {
    let in_len = params.owf_input_size;
    let out_len = params.owf_output_size;
    let owf_in = &sk[..in_len];
    let owf_key = &sk[in_len..];
    pk[..in_len].copy_from_slice(owf_in);
    owf::expand(
        owf_key,
        owf_in,
        &mut pk[in_len..in_len + out_len],
        witness,
        params,
    );
}

fn hash_mu(
    owf_input: &[u8],
    owf_output: &[u8],
    msg: &[u8],
    lambda: usize,
) -> [u8; MAX_LAMBDA_BYTES * 2] {
    let mut ctx = ShakeCtx::new(lambda);
    ctx.update(owf_input);
    ctx.update(owf_output);
    ctx.update(msg);
    let mut mu = [0u8; MAX_LAMBDA_BYTES * 2];
    ctx.finalize_domain(DOMAIN_H2_0, &mut mu[..lambda / 4]);
    mu
}

struct SigOffsets {
    c_start: usize,
    c_mult_start: usize,
    u_tilde_start: usize,
    d_start: usize,
    a1toi_start: usize,
    decom_start: usize,
    chall_3_start: usize,
    iv_pre_start: usize,
    ctr_start: usize,
}

impl SigOffsets {
    const fn new(params: &Params) -> Self {
        let lb = params.lambda_bytes();
        let ell_bytes = params.ell_bytes();
        let c_mult_bytes = params.c_mult_bytes();
        let u_tilde_bytes = lb * 4;
        let c_start = 0;
        let c_mult_start = (params.tau - 1) * ell_bytes;
        let u_tilde_start = c_mult_start + c_mult_bytes;
        let d_start = u_tilde_start + u_tilde_bytes;
        let a1toi_start = d_start + ell_bytes;
        let decom_start = a1toi_start + (D_ZK - 1) * lb;
        let ctr_start = params.sig_size - 4;
        let iv_pre_start = ctr_start - IV_SIZE;
        let chall_3_start = iv_pre_start - lb;
        Self {
            c_start,
            c_mult_start,
            u_tilde_start,
            d_start,
            a1toi_start,
            decom_start,
            chall_3_start,
            iv_pre_start,
            ctr_start,
        }
    }
}

/// Signs with the supplied `rho` input to `H3`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_with_randomness(
    sig: &mut [u8],
    msg: &[u8],
    owf_key: &[u8],
    owf_input: &[u8],
    owf_output: &[u8],
    witness: &[u8],
    rho: &[u8],
    params: &Params,
) {
    let ell = params.ell;
    let ell_bytes = params.ell_bytes();
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let c_mult_bytes = params.c_mult_bytes();
    let off = SigOffsets::new(params);

    // Derive the tree seed and IV from the key, message digest and supplied rho.
    let mu = hash_mu(owf_input, owf_output, msg, lambda);

    let mut root_key = [0u8; MAX_LAMBDA_BYTES];
    let mut iv_pre = [0u8; IV_SIZE];
    {
        let mut h3 = ShakeCtx::new(lambda);
        h3.update(&owf_key[..lb]);
        h3.update(&mu[..2 * lb]);
        h3.update(rho);
        h3.finalize_h3(&mut root_key[..lb], &mut iv_pre);
    }
    sig[off.iv_pre_start..off.iv_pre_start + IV_SIZE].copy_from_slice(&iv_pre);
    let iv = h4(&iv_pre, &mu[..2 * lb], lambda);

    // Commit to the VOLE correlations before deriving the first challenge.
    let mut u = vec![0u8; ell_bytes];
    let mut v_row = vec![0u8; (ell + 2 * N_MASK) * lb];
    let mut v_col = vec![0u8; lambda * ell_bytes];

    let (v_row_main, rest) = v_row.split_at_mut(ell * lb);
    let (v_bar, u_bar) = rest.split_at_mut(N_MASK * lb);

    let (sig_c, sig_rest) = sig[off.c_start..].split_at_mut(off.c_mult_start);
    let (sig_c_mult, _) = sig_rest.split_at_mut(c_mult_bytes);

    let bavc = vole_commit(
        &root_key[..lb],
        &iv,
        params,
        sig_c,
        sig_c_mult,
        &mut u,
        &mut v_col,
        ell_bytes,
        u_bar,
        v_bar,
    );
    root_key.zeroize();

    transpose_matrix(&v_col, ell_bytes, v_row_main, lb, lambda, ell);
    v_col.zeroize();

    // Bind the message, commitment, corrections and IV input in the first challenge.
    let mut chall_1 = [0u8; 8 * MAX_LAMBDA_BYTES + 8];
    let chall_1_len = 8 * lb + 8;
    {
        let mut h2 = ShakeCtx::new(lambda);
        h2.update(&mu[..2 * lb]);
        h2.update(&bavc.h[..2 * lb]);
        h2.update(&sig[off.c_start..off.c_mult_start]);
        h2.update(&sig[off.c_mult_start..off.c_mult_start + c_mult_bytes]);
        h2.update(&iv_pre);
        h2.finalize_domain(DOMAIN_H2_1, &mut chall_1[..chall_1_len]);
    }

    // Expand each bit of u into a field element before hashing it with the extra mask rows.
    let uh_0_bytes = lb * (ell + D_ZK - 1);
    let mut uh = vec![0u8; uh_0_bytes + 4 * lb];
    for bit_idx in 0..ell {
        uh[bit_idx * lb] = (u[bit_idx >> 3] >> (bit_idx & 7)) & 1;
    }
    uh[ell * lb..].copy_from_slice(&v_row[(ell + N_MASK) * lb..(ell + N_MASK + D_ZK - 1 + 4) * lb]);
    vole_hash(
        &mut sig[off.u_tilde_start..off.u_tilde_start + 4 * lb],
        &chall_1[..chall_1_len],
        &uh,
        ell,
        lambda,
    );
    uh.zeroize();

    // Bind both VOLE hashes and the masked witness in the second challenge.
    let mut h2_chall2 = ShakeCtx::new(lambda);
    h2_chall2.update(&chall_1[..chall_1_len]);
    h2_chall2.update(&sig[off.u_tilde_start..off.u_tilde_start + 4 * lb]);
    {
        let mut v_tilde = [0u8; MAX_LAMBDA_BYTES * 4];
        vole_hash(
            &mut v_tilde[..4 * lb],
            &chall_1[..chall_1_len],
            &v_row,
            ell,
            lambda,
        );
        h2_chall2.update(&v_tilde[..4 * lb]);
    }

    xor_slice(&mut sig[off.d_start..off.d_start + ell_bytes], witness, &u);
    h2_chall2.update(&sig[off.d_start..off.d_start + ell_bytes]);

    let mut chall_2 = [0u8; 3 * MAX_LAMBDA_BYTES + 8];
    let chall_2_len = 3 * lb + 8;
    h2_chall2.finalize_domain(DOMAIN_H2_2, &mut chall_2[..chall_2_len]);

    // Prove the cipher constraints against the second challenge.
    let mut a0_tilde = [0u8; MAX_LAMBDA_BYTES];
    aes_prove(
        &mut a0_tilde[..lb],
        &mut sig[off.a1toi_start..off.a1toi_start + (D_ZK - 1) * lb],
        witness,
        &v_row[..ell * lb],
        &v_row[(ell + N_MASK) * lb..(ell + 2 * N_MASK) * lb],
        &v_row[ell * lb..(ell + N_MASK) * lb],
        owf_input,
        owf_output,
        &chall_2[..chall_2_len],
        params,
    );
    v_row.zeroize();
    u.zeroize();

    // All counters share this prefix. Only the final SHAKE block varies.
    let mut prefix = [0u8; 10 * MAX_LAMBDA_BYTES + 8];
    let a1_len = (D_ZK - 1) * lb;
    prefix[..chall_2_len].copy_from_slice(&chall_2[..chall_2_len]);
    prefix[chall_2_len..chall_2_len + lb].copy_from_slice(&a0_tilde[..lb]);
    prefix[chall_2_len + lb..chall_2_len + lb + a1_len]
        .copy_from_slice(&sig[off.a1toi_start..off.a1toi_start + a1_len]);
    let grind = GrindCtx::new(&prefix[..chall_2_len + lb + a1_len], lambda);

    // Use the first counter that satisfies both the grinding bits and the opening size limit. The
    // result must be independent of the number of lanes.
    let mut decoded = [0u16; MAX_TAU];
    let decom_len = params.com_size() * params.tau + params.t_open * lb;
    let (ctr, challenge) = grind.find_opening(lambda - params.w_grind, |candidate| {
        decode_all_chall_3(&mut decoded, candidate, params);
        bavc_open(
            &mut sig[off.decom_start..off.decom_start + decom_len],
            &bavc,
            &decoded[..params.tau],
            params,
        )
    });

    // Commit the counter and challenge that produced this opening.
    sig[off.chall_3_start..off.chall_3_start + lb].copy_from_slice(&challenge[..lb]);
    sig[off.ctr_start..off.ctr_start + 4].copy_from_slice(&ctr.to_le_bytes());
}

/// Verifies a FAEST v3.0 signature against `owf_input` and `owf_output`.
pub(crate) fn verify(
    msg: &[u8],
    sig: &[u8],
    owf_input: &[u8],
    owf_output: &[u8],
    params: &Params,
) -> bool {
    // Check the fixed layout and grinding bits before reconstructing the commitment.
    if sig.len() != params.sig_size {
        return false;
    }
    let ell = params.ell;
    let ell_bytes = params.ell_bytes();
    let lambda = params.lambda;
    let lb = params.lambda_bytes();
    let c_mult_bytes = params.c_mult_bytes();
    let off = SigOffsets::new(params);

    let sig_chall_3 = &sig[off.chall_3_start..off.chall_3_start + lb];
    if !ro::check_trailing_zero_bits(sig_chall_3, lambda - params.w_grind, lb) {
        return false;
    }

    // Recover the IV and the verifier correlations for the challenged opening.
    let mu = hash_mu(owf_input, owf_output, msg, lambda);
    let iv_pre: [u8; IV_SIZE] = sig[off.iv_pre_start..off.iv_pre_start + IV_SIZE]
        .try_into()
        .unwrap();
    let iv = h4(&iv_pre, &mu[..2 * lb], lambda);

    let mut q_col = vec![0u8; lambda * ell_bytes];
    let mut q_row = vec![0u8; (ell + N_MASK) * lb];
    let (q_row_main, q_bar) = q_row.split_at_mut(ell * lb);

    let mut delta = [0u8; MAX_LAMBDA_BYTES];
    let decom_len = params.com_size() * params.tau + params.t_open * lb;
    let Some(hcom) = vole_reconstruct(
        &mut q_col,
        ell_bytes,
        &iv,
        sig_chall_3,
        &sig[off.decom_start..off.decom_start + decom_len],
        &sig[off.c_start..off.c_mult_start],
        &sig[off.c_mult_start..off.c_mult_start + c_mult_bytes],
        q_bar,
        &mut delta[..lb],
        params,
    ) else {
        return false;
    };

    transpose_matrix(&q_col, ell_bytes, q_row_main, lb, lambda, ell);

    // Replay the first challenge using the reconstructed commitment.
    let mut chall_1 = [0u8; 8 * MAX_LAMBDA_BYTES + 8];
    let chall_1_len = 8 * lb + 8;
    {
        let mut h2 = ShakeCtx::new(lambda);
        h2.update(&mu[..2 * lb]);
        h2.update(&hcom[..2 * lb]);
        h2.update(&sig[off.c_start..off.c_mult_start]);
        h2.update(&sig[off.c_mult_start..off.c_mult_start + c_mult_bytes]);
        h2.update(&iv_pre);
        h2.finalize_domain(DOMAIN_H2_1, &mut chall_1[..chall_1_len]);
    }

    // Recreate the second challenge from the corrected rows and masked witness.
    let sig_u_tilde = &sig[off.u_tilde_start..off.u_tilde_start + 4 * lb];
    let mut h2_chall2 = ShakeCtx::new(lambda);
    h2_chall2.update(&chall_1[..chall_1_len]);
    h2_chall2.update(sig_u_tilde);
    {
        let mut v_tilde = [0u8; MAX_LAMBDA_BYTES * 4];
        vole_hash_verifier(
            &mut v_tilde[..4 * lb],
            &chall_1[..chall_1_len],
            &q_row,
            &delta[..lb],
            sig_u_tilde,
            ell,
            lambda,
        );
        h2_chall2.update(&v_tilde[..4 * lb]);
    }
    let sig_d = &sig[off.d_start..off.d_start + ell_bytes];
    h2_chall2.update(sig_d);

    let mut chall_2 = [0u8; 3 * MAX_LAMBDA_BYTES + 8];
    let chall_2_len = 3 * lb + 8;
    h2_chall2.finalize_domain(DOMAIN_H2_2, &mut chall_2[..chall_2_len]);

    // Recover the missing constant term of the QuickSilver proof.
    let sig_a1toi = &sig[off.a1toi_start..off.a1toi_start + (D_ZK - 1) * lb];
    let mut a0_tilde = [0u8; MAX_LAMBDA_BYTES];
    aes_verify(
        &mut a0_tilde[..lb],
        sig_d,
        &q_row[..ell * lb],
        &q_row[ell * lb..(ell + N_MASK) * lb],
        owf_input,
        owf_output,
        &chall_2[..chall_2_len],
        &delta[..lb],
        sig_a1toi,
        params,
    );

    // Bind the proof and the encoded counter to the third challenge.
    let mut recomputed_chall_3 = [0u8; MAX_LAMBDA_BYTES];
    {
        let mut h2 = ShakeCtx::new(lambda);
        h2.update(&chall_2[..chall_2_len]);
        h2.update(&a0_tilde[..lb]);
        h2.update(sig_a1toi);
        h2.update(&sig[off.ctr_start..off.ctr_start + 4]);
        h2.finalize_domain(DOMAIN_H2_3, &mut recomputed_chall_3[..lb]);
    }

    recomputed_chall_3[..lb] == *sig_chall_3
}
