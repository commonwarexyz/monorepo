//! Vinaigrette 4-round oblivious linear system solver (`Pi_Solve`, Aranha-Borin-Celi-Niot TCHES 2026).
//!
//! Supports:
//! - Standard `solve` and `solve-inv` with optional Remark 6 oil-space fusion (`S' = diag_k(O) * S`).
//! - Remark 7 structured solver for the Depth-Reduced parity-check system (Toggle B ON).

use crate::vinaigrette::{
    Error,
    field::Gf128,
    mpc::{MacCheckBuffer, ProtocolStats, SharedMatrix, beaver_matmul, transpose_u8},
    simd_ops::gf16_right_inverse_and_kernel,
};
#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, vec};
use commonware_parallel::Strategy;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::boxed::Box;
#[cfg(feature = "std")]
use std::vec;

/// Output of `Pi_Solve` when `T = R * A * S` has full rank `s`.
pub struct SolveOutput {
    /// Secret-shared random solution `[[x]]` of shape `r x 1` satisfying `A * x = b`.
    pub x: SharedMatrix,
    /// Optional secret-shared right-inverse `[[A^{-1}]]` of shape `r x s` (when `solve_inv = true`).
    pub a_inv: Option<SharedMatrix>,
    /// Optional fused oil-space solution `[[x'_y]] = diag_k(O) * [[x]]` (Remark 6).
    pub x_oil: Option<SharedMatrix>,
    /// Optional fused oil-space inverse `[[B]] = diag_k(O) * [[A^{-1}]]` (Remark 6).
    pub b_oil: Option<SharedMatrix>,
}

/// Outcome of one oblivious solve attempt.
pub enum SolveOutcome {
    /// Full rank achieved; solution (and optional inverse) returned.
    Solved(Box<SolveOutput>),
    /// `T = R * A * S` was rank-deficient with observed rank `rank < s`; caller retries.
    RankDeficient(usize),
}

/// Multiply a block-diagonal `diag_k([[O]])` (where `O` is `v x o`) on the left of a shared
/// matrix `M` of shape `(k * o) x cols`, producing a `(k * v) x cols` shared matrix in 1 round
/// using `k` parallel block multiplications (Remark 6).
#[allow(clippy::too_many_arguments)]
pub fn mul_block_diag_o<R: CryptoRng>(
    rng: &mut R,
    o_shared: &SharedMatrix,
    m_shared: &SharedMatrix,
    k_blocks: usize,
    delta_shares: Option<&[Gf128]>,
    mac_buf: &mut MacCheckBuffer,
    stats: &mut ProtocolStats,
    strategy: &impl Strategy,
) -> SharedMatrix {
    let v = o_shared.rows;
    let o = o_shared.cols;
    let cols = m_shared.cols;
    let parties = o_shared.parties();
    debug_assert_eq!(m_shared.rows, k_blocks * o);

    // Stack all k blocks of M horizontally into one `o x (k * cols)` matrix so O is opened ONCE!
    let mut m_stacked = SharedMatrix::zeros(o, k_blocks * cols, parties, o_shared.macs.is_some());
    for blk in 0..k_blocks {
        for p in 0..parties {
            for r in 0..o {
                let src = &m_shared.shares[p][(blk * o + r) * cols..(blk * o + r + 1) * cols];
                let dst = &mut m_stacked.shares[p]
                    [r * (k_blocks * cols) + blk * cols..r * (k_blocks * cols) + (blk + 1) * cols];
                dst.copy_from_slice(src);
            }
        }
        if let (Some(src_m), Some(dst_m)) = (&m_shared.macs, &mut m_stacked.macs) {
            for p in 0..parties {
                for r in 0..o {
                    let src = &src_m[p][(blk * o + r) * cols..(blk * o + r + 1) * cols];
                    let dst = &mut dst_m[p][r * (k_blocks * cols) + blk * cols
                        ..r * (k_blocks * cols) + (blk + 1) * cols];
                    dst.copy_from_slice(src);
                }
            }
        }
    }

    let prod = beaver_matmul(
        rng,
        o_shared,
        &m_stacked,
        delta_shares,
        mac_buf,
        stats,
        strategy,
    );

    // Unstack `v x (k * cols)` back to `(k * v) x cols`.
    let mut out = SharedMatrix::zeros(k_blocks * v, cols, parties, prod.macs.is_some());
    for blk in 0..k_blocks {
        for p in 0..parties {
            for r in 0..v {
                let src = &prod.shares[p]
                    [r * (k_blocks * cols) + blk * cols..r * (k_blocks * cols) + (blk + 1) * cols];
                let dst = &mut out.shares[p][(blk * v + r) * cols..(blk * v + r + 1) * cols];
                dst.copy_from_slice(src);
            }
        }
        if let (Some(src_m), Some(dst_m)) = (&prod.macs, &mut out.macs) {
            for p in 0..parties {
                for r in 0..v {
                    let src = &src_m[p][r * (k_blocks * cols) + blk * cols
                        ..r * (k_blocks * cols) + (blk + 1) * cols];
                    let dst = &mut dst_m[p][(blk * v + r) * cols..(blk * v + r + 1) * cols];
                    dst.copy_from_slice(src);
                }
            }
        }
    }
    out
}

/// Execute Vinaigrette 4-round oblivious linear system solver `Pi_Solve` on `([[A]], [[b]])`.
///
/// - `a`: `s x r` (`s <= r`) secret-shared matrix.
/// - `b`: `s x 1` secret-shared right-hand side.
/// - `solve_inv`: if `true`, also returns `[[A^{-1}]]` (`r x s`).
/// - `oil_fusion`: optional `([[O]], k)` enabling Remark 6 fused computation of
///   `[[x'_y]] = diag_k(O) * [[x]]` and `[[B]] = diag_k(O) * [[A^{-1}]]` in the SAME 4 rounds.
#[allow(clippy::too_many_arguments)]
pub fn solve_oblivious<R: CryptoRng>(
    rng: &mut R,
    a: &SharedMatrix,
    b: &SharedMatrix,
    solve_inv: bool,
    oil_fusion: Option<(&SharedMatrix, usize)>,
    delta_shares: Option<&[Gf128]>,
    mac_buf: &mut MacCheckBuffer,
    stats: &mut ProtocolStats,
    strategy: &impl Strategy,
) -> Result<SolveOutcome, Error> {
    let s = a.rows;
    let r = a.cols;
    let parties = a.parties();
    let active = delta_shares.is_some();
    debug_assert!(s <= r);
    debug_assert_eq!(b.rows, s);
    debug_assert_eq!(b.cols, 1);

    // Step 1: Sample random masking matrices [[R]] (s x s) and [[S]] (r x r).
    let r_mat = SharedMatrix::random(rng, s, s, parties, delta_shares);
    let s_mat = SharedMatrix::random(rng, r, r, parties, delta_shares);

    // Round 1 (parallel): [[R * [A | b]]] = [[R]] * [[A | b]] and optionally [[S']] = diag_k([[O]]) * [[S]].
    let ab = a.hstack(b);
    let rab = beaver_matmul(rng, &r_mat, &ab, delta_shares, mac_buf, stats, strategy);
    let ra = rab.slice_cols(0, r);
    let h = rab.slice_cols(r, r + 1);
    let s_prime = oil_fusion.map(|(o_shared, k_blocks)| {
        mul_block_diag_o(
            rng,
            o_shared,
            &s_mat,
            k_blocks,
            delta_shares,
            mac_buf,
            stats,
            strategy,
        )
    });
    stats.rounds += 1;

    // Round 2: [[T]] = [[RA]] * [[S]].
    let t_shared = beaver_matmul(rng, &ra, &s_mat, delta_shares, mac_buf, stats, strategy);
    stats.rounds += 1;

    // Round 3: Open T and verify MACs BEFORE inspecting rank.
    let t_pub = t_shared.open_and_record(mac_buf, stats);
    stats.rounds += 1;
    mac_buf.verify_and_clear(delta_shares, stats, strategy)?;

    // Local Step 6: Compute rank(T), right-inverse T_inv (r x s), and right kernel basis.
    let decomp = gf16_right_inverse_and_kernel(&t_pub, s, r);
    if decomp.rank < s {
        return Ok(SolveOutcome::RankDeficient(decomp.rank));
    }

    // Local Steps 7-9: Sample [[z]] uniformly in ker(T), compute [[rhs]] = T_inv * [[h]] + [[z]].
    let ker_dim = r - s;
    let mut rhs = h.left_mul_public(&decomp.right_inv, r, strategy);
    if ker_dim > 0 {
        let z_coeffs = SharedMatrix::random(rng, ker_dim, 1, parties, delta_shares);
        let ker_t = transpose_u8(&decomp.kernel, ker_dim, r);
        let z = z_coeffs.left_mul_public(&ker_t, r, strategy);
        rhs = rhs.add(&z);
    }

    // Prepare batched RHS for Round 4: [rhs] or [rhs | T_inv * R]
    let r4_rhs = if solve_inv {
        let t_inv_r = r_mat.left_mul_public(&decomp.right_inv, r, strategy);
        rhs.hstack(&t_inv_r)
    } else {
        rhs
    };

    // Round 4 (parallel): [[S]] * r4_rhs and optionally [[S']] * r4_rhs.
    let sx_all = beaver_matmul(rng, &s_mat, &r4_rhs, delta_shares, mac_buf, stats, strategy);
    let x = sx_all.slice_cols(0, 1);
    let a_inv = solve_inv.then(|| sx_all.slice_cols(1, 1 + s));

    let (x_oil, b_oil) = s_prime.as_ref().map_or((None, None), |sp| {
        let sp_all = beaver_matmul(rng, sp, &r4_rhs, delta_shares, mac_buf, stats, strategy);
        let xo = sp_all.slice_cols(0, 1);
        let bo = solve_inv.then(|| sp_all.slice_cols(1, 1 + s));
        (Some(xo), bo)
    });
    stats.rounds += 1;
    if active {
        mac_buf.verify_and_clear(delta_shares, stats, strategy)?;
    }

    Ok(SolveOutcome::Solved(Box::new(SolveOutput {
        x,
        a_inv,
        x_oil,
        b_oil,
    })))
}

/// Output of the structured Depth-Reduced solver (Toggle B ON, Remark 7).
pub struct DepthReducedSolveOutput {
    /// Precomputed solution `[[x_y]]` (`kn x 1`) for the vinegar-only target `(0, y_part)`.
    pub x_y: SharedMatrix,
    /// Rightmost `m` columns of `[[A'^{-1}]]` (`kn x m`), mapping message target `t` directly to `u`.
    pub a_inv_bot: SharedMatrix,
}

/// Outcome of one Depth-Reduced solve attempt.
pub enum DepthReducedOutcome {
    Solved(DepthReducedSolveOutput),
    RankDeficient(usize),
}

/// Remark 7 structured 4-round oblivious solver for the Depth-Reduced parity-check system:
///
/// `A' = [[I_{kv}, diag_k(O)], [A1, A2]]` of shape `(kv + m) x kn`,
/// `b' = [0_{kv}, y_part]` of shape `(kv + m) x 1`.
///
/// Exploits the identity block `I_{kv}` via structured left-mask `R' = [[I_{kv}, 0], [R1, R2]]`.
#[allow(clippy::too_many_arguments)]
pub fn solve_depth_reduced<R: CryptoRng>(
    rng: &mut R,
    o_shared: &SharedMatrix,
    a1: &SharedMatrix,
    a2: &SharedMatrix,
    y_part: &SharedMatrix,
    k_blocks: usize,
    delta_shares: Option<&[Gf128]>,
    mac_buf: &mut MacCheckBuffer,
    stats: &mut ProtocolStats,
    strategy: &impl Strategy,
) -> Result<DepthReducedOutcome, Error> {
    let v = o_shared.rows;
    let o = o_shared.cols;
    let kv = k_blocks * v;
    let ko = k_blocks * o;
    let kn = kv + ko;
    let m = a1.rows;
    let total_rows = kv + m;
    let parties = o_shared.parties();
    let active = delta_shares.is_some();

    // Structured R' = [[I_{kv}, 0], [R1, R2]] and uniform S (kn x kn).
    let r1 = SharedMatrix::random(rng, m, kv, parties, delta_shares);
    let r2 = SharedMatrix::random(rng, m, m, parties, delta_shares);
    let s_mat = SharedMatrix::random(rng, kn, kn, parties, delta_shares);

    // Round 1 (parallel):
    // - [[R2 * [A1 | A2 | y_part]]] (m x (kn + 1))
    // - [[R1 * diag_k(O)]] (m x ko) via transposed block-diag multiplication
    // - Top block of T: [[T_top]] = [[S_top]] + diag_k([[O]]) * [[S_bot]] (kv x kn)
    let a12y = a1.hstack(a2).hstack(y_part);
    let r2_a12y = beaver_matmul(rng, &r2, &a12y, delta_shares, mac_buf, stats, strategy);
    let r2_a1 = r2_a12y.slice_cols(0, kv);
    let r2_a2 = r2_a12y.slice_cols(kv, kn);
    let h_bot = r2_a12y.slice_cols(kn, kn + 1);

    // Compute R1 * diag_k(O): split R1 into k horizontal blocks of size m x v, multiply each by O.
    // Equivalently, stack the k blocks of R1 vertically into (k*m) x v and multiply by O (v x o) ONCE!
    let mut r1_vstacked = SharedMatrix::zeros(k_blocks * m, v, parties, active);
    for blk in 0..k_blocks {
        for p in 0..parties {
            for row in 0..m {
                let src = &r1.shares[p][row * kv + blk * v..row * kv + (blk + 1) * v];
                let dst = &mut r1_vstacked.shares[p][(blk * m + row) * v..(blk * m + row + 1) * v];
                dst.copy_from_slice(src);
            }
        }
        if let (Some(sm), Some(dm)) = (&r1.macs, &mut r1_vstacked.macs) {
            for p in 0..parties {
                for row in 0..m {
                    let src = &sm[p][row * kv + blk * v..row * kv + (blk + 1) * v];
                    let dst = &mut dm[p][(blk * m + row) * v..(blk * m + row + 1) * v];
                    dst.copy_from_slice(src);
                }
            }
        }
    }
    let r1_o_vstacked = beaver_matmul(
        rng,
        &r1_vstacked,
        o_shared,
        delta_shares,
        mac_buf,
        stats,
        strategy,
    );
    let mut r1_diag_o = SharedMatrix::zeros(m, ko, parties, active);
    for blk in 0..k_blocks {
        for p in 0..parties {
            for row in 0..m {
                let src = &r1_o_vstacked.shares[p][(blk * m + row) * o..(blk * m + row + 1) * o];
                let dst = &mut r1_diag_o.shares[p][row * ko + blk * o..row * ko + (blk + 1) * o];
                dst.copy_from_slice(src);
            }
        }
        if let (Some(sm), Some(dm)) = (&r1_o_vstacked.macs, &mut r1_diag_o.macs) {
            for p in 0..parties {
                for row in 0..m {
                    let src = &sm[p][(blk * m + row) * o..(blk * m + row + 1) * o];
                    let dst = &mut dm[p][row * ko + blk * o..row * ko + (blk + 1) * o];
                    dst.copy_from_slice(src);
                }
            }
        }
    }

    // Compute T_top = S[:kv, :] + diag_k(O) * S[kv:, :] in the same Round 1!
    let s_top = slice_rows(&s_mat, 0, kv);
    let s_bot = slice_rows(&s_mat, kv, kn);
    let o_s_bot = mul_block_diag_o(
        rng,
        o_shared,
        &s_bot,
        k_blocks,
        delta_shares,
        mac_buf,
        stats,
        strategy,
    );
    let t_top = s_top.add(&o_s_bot);
    stats.rounds += 1;

    // Round 2: Compute T_bot = [R1 + R2*A1 | R1*diag_k(O) + R2*A2] * S (m x kn).
    let ra_bot_left = r1.add(&r2_a1);
    let ra_bot_right = r1_diag_o.add(&r2_a2);
    let ra_bot = ra_bot_left.hstack(&ra_bot_right);
    let t_bot = beaver_matmul(rng, &ra_bot, &s_mat, delta_shares, mac_buf, stats, strategy);
    stats.rounds += 1;

    // Round 3: Open T = [T_top; T_bot] and verify MACs.
    let mut t_pub = t_top.open_and_record(mac_buf, stats);
    t_pub.extend_from_slice(&t_bot.open_and_record(mac_buf, stats));
    stats.rounds += 1;
    mac_buf.verify_and_clear(delta_shares, stats, strategy)?;

    // Local: Compute rank(T), T_inv (kn x (kv+m)), and kernel basis.
    let decomp = gf16_right_inverse_and_kernel(&t_pub, total_rows, kn);
    if decomp.rank < total_rows {
        return Ok(DepthReducedOutcome::RankDeficient(decomp.rank));
    }

    // Extract rightmost m columns of T_inv: t_inv_bot (kn x m)
    let mut t_inv_bot = vec![0u8; kn * m];
    for row in 0..kn {
        t_inv_bot[row * m..(row + 1) * m]
            .copy_from_slice(&decomp.right_inv[row * total_rows + kv..(row + 1) * total_rows]);
    }

    let ker_dim = kn - total_rows;
    let mut rhs = h_bot.left_mul_public(&t_inv_bot, kn, strategy);
    if ker_dim > 0 {
        let z_coeffs = SharedMatrix::random(rng, ker_dim, 1, parties, delta_shares);
        let ker_t = transpose_u8(&decomp.kernel, ker_dim, kn);
        let z = z_coeffs.left_mul_public(&ker_t, kn, strategy);
        rhs = rhs.add(&z);
    }
    let t_inv_r2 = r2.left_mul_public(&t_inv_bot, kn, strategy);
    let r4_rhs = rhs.hstack(&t_inv_r2);

    // Round 4: [[S]] * [rhs | T_inv_bot * R2] -> ([[x_y]], [[a_inv_bot]])
    let out_all = beaver_matmul(rng, &s_mat, &r4_rhs, delta_shares, mac_buf, stats, strategy);
    stats.rounds += 1;
    if active {
        mac_buf.verify_and_clear(delta_shares, stats, strategy)?;
    }

    Ok(DepthReducedOutcome::Solved(DepthReducedSolveOutput {
        x_y: out_all.slice_cols(0, 1),
        a_inv_bot: out_all.slice_cols(1, 1 + m),
    }))
}

fn slice_rows(mat: &SharedMatrix, row_start: usize, row_end: usize) -> SharedMatrix {
    let new_rows = row_end - row_start;
    let cols = mat.cols;
    let shares = mat
        .shares
        .iter()
        .map(|s| s[row_start * cols..row_end * cols].to_vec())
        .collect();
    let macs = mat.macs.as_ref().map(|ms| {
        ms.iter()
            .map(|m| m[row_start * cols..row_end * cols].to_vec())
            .collect()
    });
    SharedMatrix {
        rows: new_rows,
        cols,
        shares,
        macs,
    }
}
