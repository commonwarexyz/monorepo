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
mod buffer;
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
pub(crate) use buffer::Buffer;
use commonware_cryptography::secret::WipeOnDrop;
use commonware_cryptography_aes::{
    TweakedCtr, ctr_le32_tweaked_batch_128, ctr_le32_tweaked_batch_192, ctr_le32_tweaked_batch_256,
};
use params::{D_ZK, IV_SIZE, MAX_LAMBDA_BYTES, MAX_TAU, N_MASK, Params};
use quicksilver::{aes_prove, aes_verify};
use ro::{
    DOMAIN_H2_0, DOMAIN_H2_1, DOMAIN_H2_2, DOMAIN_H2_3, GrindCtx, GrindScratch, ShakeCtx, h4,
};
use vole::{
    CommitScratch, decode_all_chall_3, transpose_matrix, vole_commit, vole_reconstruct, xor_slice,
};
use vole_hash::{vole_hash, vole_hash_verifier};
use zeroize::{Zeroize, optimization_barrier};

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

/// Hashes the public key and the parts of a message into `mu` with a new `ctx`.
///
/// A message can be secret, so the parts are not joined and a signer wipes both values.
fn hash_mu(ctx: &mut ShakeCtx, mu: &mut [u8], owf_input: &[u8], owf_output: &[u8], msg: &[&[u8]]) {
    ctx.update(owf_input);
    ctx.update(owf_output);
    for part in msg {
        ctx.update(part);
    }
    ctx.finalize_domain(DOMAIN_H2_0, mu);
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

/// Working values of a signature that are not in a [Buffer].
#[cfg_attr(test, derive(PartialEq))]
pub(crate) struct SignScratch {
    /// State of each hash in turn.
    hash: ShakeCtx,
    mu: [u8; MAX_LAMBDA_BYTES * 2],
    root_key: [u8; MAX_LAMBDA_BYTES],
    commit: CommitScratch,
    /// Last block of a transposition.
    block: [u64; 64],
    /// First challenge.
    chall_1: [u8; 8 * MAX_LAMBDA_BYTES + 8],
    /// Hash of the VOLE rows. The signature binds it and does not contain it.
    v_tilde: [u8; MAX_LAMBDA_BYTES * 4],
    /// Input of the last challenge up to the counter.
    prefix: [u8; 10 * MAX_LAMBDA_BYTES + 8],
    grind: GrindScratch,
}

impl SignScratch {
    pub(crate) const fn blank() -> Self {
        Self {
            hash: ShakeCtx::new(128),
            mu: [0; MAX_LAMBDA_BYTES * 2],
            root_key: [0; MAX_LAMBDA_BYTES],
            commit: CommitScratch::blank(),
            block: [0; 64],
            chall_1: [0; 8 * MAX_LAMBDA_BYTES + 8],
            v_tilde: [0; MAX_LAMBDA_BYTES * 4],
            prefix: [0; 10 * MAX_LAMBDA_BYTES + 8],
            grind: GrindScratch::blank(),
        }
    }
}

impl Zeroize for SignScratch {
    fn zeroize(&mut self) {
        *self = Self::blank();
        optimization_barrier(self);
    }
}

/// Signs the parts of a message with the supplied `rho` input to `H3`, and wipes `scratch` on
/// return and unwind.
///
/// ```text
///     on the stack   SignScratch     hash state, mu, root key, words of the commitment,
///                                    challenges, grinding state
///                    ProverScratch   state of the QuickSilver prover
///     on the heap    Buffer          seed tree, VOLE correlations, field elements
///                    sig             holds masks until this returns
/// ```
///
/// The caller publishes `sig` only after this returns, and wipes it if this unwinds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_with_randomness(
    scratch: &mut SignScratch,
    sig: &mut [u8],
    msg: &[&[u8]],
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
    let mut scratch = WipeOnDrop::new(scratch);
    let SignScratch {
        hash,
        mu,
        root_key,
        commit,
        block,
        chall_1,
        v_tilde,
        prefix,
        grind,
    } = &mut *scratch;
    let mu = &mut mu[..2 * lb];
    *hash = ShakeCtx::new(lambda);
    hash_mu(hash, mu, owf_input, owf_output, msg);

    let mut iv_pre = [0u8; IV_SIZE];
    *hash = ShakeCtx::new(lambda);
    hash.update(&owf_key[..lb]);
    hash.update(mu);
    hash.update(rho);
    hash.finalize_h3(&mut root_key[..lb], &mut iv_pre);
    sig[off.iv_pre_start..off.iv_pre_start + IV_SIZE].copy_from_slice(&iv_pre);
    *hash = ShakeCtx::new(lambda);
    let iv = h4(hash, &iv_pre, mu);

    // Commit to the VOLE correlations before deriving the first challenge.
    let mut u = Buffer::new(ell_bytes);
    let mut v_row = Buffer::new((ell + 2 * N_MASK) * lb);
    let mut v_col = Buffer::new(lambda * ell_bytes);

    let (v_row_main, rest) = v_row.split_at_mut(ell * lb);
    let (v_bar, u_bar) = rest.split_at_mut(N_MASK * lb);

    let (sig_c, sig_rest) = sig[off.c_start..].split_at_mut(off.c_mult_start);
    let (sig_c_mult, _) = sig_rest.split_at_mut(c_mult_bytes);

    let bavc = vole_commit(
        commit,
        block,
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
    transpose_matrix(block, &v_col, ell_bytes, v_row_main, lb, lambda, ell);
    drop(v_col);

    // Bind the message, commitment, corrections and IV input in the first challenge.
    let chall_1 = &mut chall_1[..8 * lb + 8];
    *hash = ShakeCtx::new(lambda);
    hash.update(mu);
    hash.update(&bavc.h[..2 * lb]);
    hash.update(&sig[off.c_start..off.c_mult_start]);
    hash.update(&sig[off.c_mult_start..off.c_mult_start + c_mult_bytes]);
    hash.update(&iv_pre);
    hash.finalize_domain(DOMAIN_H2_1, chall_1);

    // Expand each bit of u into a field element before hashing it with the extra mask rows.
    let uh_0_bytes = lb * (ell + D_ZK - 1);
    let mut uh = Buffer::new(uh_0_bytes + 4 * lb);
    for bit_idx in 0..ell {
        uh[bit_idx * lb] = (u[bit_idx >> 3] >> (bit_idx & 7)) & 1;
    }
    uh[ell * lb..].copy_from_slice(&v_row[(ell + N_MASK) * lb..(ell + N_MASK + D_ZK - 1 + 4) * lb]);
    vole_hash(
        &mut sig[off.u_tilde_start..off.u_tilde_start + 4 * lb],
        chall_1,
        &uh,
        ell,
        lambda,
    );
    drop(uh);

    // Bind both VOLE hashes and the masked witness in the second challenge.
    *hash = ShakeCtx::new(lambda);
    hash.update(chall_1);
    hash.update(&sig[off.u_tilde_start..off.u_tilde_start + 4 * lb]);
    vole_hash(&mut v_tilde[..4 * lb], chall_1, &v_row, ell, lambda);
    hash.update(&v_tilde[..4 * lb]);

    xor_slice(&mut sig[off.d_start..off.d_start + ell_bytes], witness, &u);
    hash.update(&sig[off.d_start..off.d_start + ell_bytes]);

    // The second challenge and the proof follow each other in the input of the last challenge.
    //
    //     prefix   [chall_2 (3 lb + 8) | a0_tilde (lb) | a1toi_tilde (6 lb)]
    let a1_len = (D_ZK - 1) * lb;
    let prefix = &mut prefix[..3 * lb + 8 + lb + a1_len];
    let (chall_2, rest) = prefix.split_at_mut(3 * lb + 8);
    let (a0_tilde, a1toi_tilde) = rest.split_at_mut(lb);
    hash.finalize_domain(DOMAIN_H2_2, chall_2);

    // Prove the cipher constraints against the second challenge.
    aes_prove(
        a0_tilde,
        &mut sig[off.a1toi_start..off.a1toi_start + a1_len],
        witness,
        &v_row[..ell * lb],
        &v_row[(ell + N_MASK) * lb..(ell + 2 * N_MASK) * lb],
        &v_row[ell * lb..(ell + N_MASK) * lb],
        owf_input,
        owf_output,
        chall_2,
        params,
    );
    drop(v_row);
    drop(u);
    a1toi_tilde.copy_from_slice(&sig[off.a1toi_start..off.a1toi_start + a1_len]);

    // All counters share the prefix. Only the final SHAKE block varies.
    let grind = GrindCtx::new(grind, prefix, lambda);

    // Use the first counter that satisfies both the grinding bits and the opening size limit. The
    // result must be independent of the number of lanes.
    let mut decoded = [0u16; MAX_TAU];
    let mut path = Buffer::new((2 * params.l - 1).div_ceil(8));
    let decom_len = params.com_size() * params.tau + params.t_open * lb;
    let (ctr, challenge) = grind.find_opening(lambda - params.w_grind, |candidate| {
        decode_all_chall_3(&mut decoded, candidate, params);
        bavc_open(
            &mut sig[off.decom_start..off.decom_start + decom_len],
            &bavc,
            &decoded[..params.tau],
            &mut path,
            params,
        )
    });

    // Commit the counter and challenge that produced this opening.
    sig[off.chall_3_start..off.chall_3_start + lb].copy_from_slice(&challenge[..lb]);
    sig[off.ctr_start..off.ctr_start + 4].copy_from_slice(&ctr.to_le_bytes());
}

/// Verifies a FAEST v3.0 signature against `owf_input` and `owf_output`.
pub(crate) fn verify(
    msg: &[&[u8]],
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
    let mut mu = [0u8; MAX_LAMBDA_BYTES * 2];
    let mu = &mut mu[..2 * lb];
    hash_mu(&mut ShakeCtx::new(lambda), mu, owf_input, owf_output, msg);
    let iv_pre: [u8; IV_SIZE] = sig[off.iv_pre_start..off.iv_pre_start + IV_SIZE]
        .try_into()
        .unwrap();
    let iv = h4(&mut ShakeCtx::new(lambda), &iv_pre, mu);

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

    transpose_matrix(&mut [0; 64], &q_col, ell_bytes, q_row_main, lb, lambda, ell);

    // Replay the first challenge using the reconstructed commitment.
    let mut chall_1 = [0u8; 8 * MAX_LAMBDA_BYTES + 8];
    let chall_1_len = 8 * lb + 8;
    {
        let mut h2 = ShakeCtx::new(lambda);
        h2.update(mu);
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

#[cfg(test)]
mod tests {
    use super::{buffer::tests::dropped, params::*, tables::Tables, *};
    use alloc::boxed::Box;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    /// One parameter set for each field and each one-way function.
    const PARAMS: [Params; 6] = [
        FAEST_128F,
        FAEST_EM_128F,
        FAEST_192F,
        FAEST_EM_192F,
        FAEST_256F,
        FAEST_EM_256F,
    ];

    /// Signs with a fixed key and returns whether it panicked, with the sizes of the buffers that
    /// it dropped. The signature is one of them. The stack and every buffer must be blank in both
    /// cases.
    fn sign(keys: &Params, params: &Params) -> (bool, Vec<usize>) {
        let sk = vec![0x11; keys.sk_size];
        let mut pk = vec![0; keys.pk_size];
        let mut witness = vec![0; keys.ell_bytes()];
        expand_sk(&sk, &mut pk, &mut witness, keys);

        let mut scratch = SignScratch::blank();
        let mut panicked = false;
        let sizes = dropped(|| {
            let result = catch_unwind(AssertUnwindSafe(|| {
                sign_with_randomness(
                    &mut scratch,
                    &mut Buffer::new(keys.sig_size),
                    &[b"message"],
                    &witness,
                    &pk[..keys.owf_input_size],
                    &pk[keys.owf_input_size..],
                    &witness,
                    &[1; 16],
                    params,
                );
            }));
            panicked = result.is_err();
        });
        assert!(scratch == SignScratch::blank());
        (panicked, sizes)
    }

    #[test]
    fn signing_wipes_its_working_values() {
        for params in PARAMS {
            assert!(!sign(&params, &params).0);
        }
    }

    /// The seed tree holds the root seed when the key expansion meets a length that it does not
    /// know.
    #[test]
    fn interrupted_commitment_wipes_its_working_values() {
        for keys in PARAMS {
            let params = Params {
                lambda: 160,
                ..keys
            };
            let (panicked, sizes) = sign(&keys, &params);
            assert!(panicked);
            assert!(sizes.contains(&((2 * keys.l - 1) * 20)));
        }
    }

    /// A missing matrix stops the signer after it computed the masks.
    #[test]
    fn interrupted_masks_wipe_their_working_values() {
        for keys in PARAMS {
            let tables = Box::leak(Box::new(Tables {
                w_tree: &[],
                ..*keys.tables
            }));
            let params = Params { tables, ..keys };
            let (panicked, sizes) = sign(&keys, &params);
            assert!(panicked);

            // The signature already holds masks. The commitment holds the seeds of all nodes and of
            // the leaves, and the commitments.
            let lb = keys.lambda_bytes();
            for size in [
                keys.sig_size,
                (2 * keys.l - 1) * lb,
                keys.l * lb,
                keys.l * keys.com_size(),
                keys.lambda * keys.ell_hat_bytes(),
            ] {
                assert!(sizes.contains(&size), "{size}");
            }
        }
    }
}
