//! Pure sans-I/O Distributed Key Generation (DKG) and proactive epoch resharing
//! state machines for Classic UOV Vinaigrette.
//!
//! Mirrors the separation used by `bls12381::dkg`: this module holds all cryptographic
//! business logic (quorum-intersection parameter validation parameterized over
//! `commonware_utils::Faults`, local UOV linear/quadratic key-share derivation with
//! mandatory degree-`2f` zero-sharing masks, zero-knowledge blinded old-dealer
//! consistency checks, and single-epoch committee dealing) with zero networking or
//! runtime dependencies. Network-attached ceremonies and epoch orchestration live in
//! `commonware-glue`.

use super::{
    Error,
    distributed::{
        DistributedKeyShare, RsCode, eval_point, lagrange_weights_at, local_f2_from_o_share,
        local_l_from_o_share, rlc_gf256_128, shamir_deal_gf256, verifier_alpha_pows_bytes,
    },
    field::Gf256,
    params::Params,
    simd_ops::{gf256_linear_comb_slices, xor_bytes_in_place},
    threshold::{MacKeySize, VerifierMacKey},
    uov::{ExpandedPublicKey, compute_p3_from_f2, expand_p1_p2},
};
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use commonware_utils::Faults;
use core::marker::PhantomData;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};
use zeroize::Zeroize;

/// Validates committee parameters under fault model `M` (`N3f1` or `N5f1`) and returns
/// `(degree, signing_threshold)`.
///
/// Uses `M::max_faults(n)` for the MPC Shamir polynomial degree `f` and `M::quorum(n)` for
/// the online quorum `q = n - f`, then selects the minimum signing polynomial threshold
/// `t = (n + f) / 2 + 1` required for quorum-intersection safety (`2 * (t - f) > n - f`):
///
/// - Under `N3f1` (`n >= 3f + 1`): `t = 2f + 1` for `3f + 1` (e.g., `n = 4 => (1, 3)`),
///   `t = 2f + 2` for `3f + 2` (e.g., `n = 50 => (16, 34)`).
/// - Under `N5f1` (`n >= 5f + 1`): `t = 3f + 1` for `5f + 1` (e.g., `n = 51 => (10, 31)`),
///   leaving `(q + b) - t >= f + b >= 2b` Reed-Solomon parity points for exact zero-MAC
///   Berlekamp-Welch online blame for any `b <= f` corrupted partial signatures.
pub fn validate_committee<M: Faults>(n: usize) -> Result<(usize, usize), Error> {
    if !(4..=255).contains(&n) {
        return Err(Error::InvalidThreshold { t: 0, n });
    }
    let f = M::max_faults(n) as usize;
    let q = M::quorum(n) as usize;
    let t = (n + f) / 2 + 1;
    if f == 0 || t > q || t <= 2 * f || 2 * (t - f) <= n - f {
        return Err(Error::InvalidThreshold { t, n });
    }
    Ok((f, t))
}

/// Validates that a list of zero-based evaluation indices has no duplicates and fits in `GF(256)^*`.
fn validate_unique_ids(ids: &[usize]) -> Result<(), Error> {
    let mut seen = [false; 255];
    for &id in ids {
        if id >= 255 {
            return Err(Error::InvalidParticipant(id));
        }
        if seen[id] {
            return Err(Error::DuplicateParticipant(id));
        }
        seen[id] = true;
    }
    Ok(())
}

/// Sans-I/O cryptographic state machine for a Vinaigrette DKG participant.
pub struct DkgParticipant<P: Params> {
    _marker: PhantomData<P>,
}

impl<P: Params> DkgParticipant<P> {
    /// Derives local linear shares `(l_share, masked_p3_share)` from the joint public
    /// `seed_pk`, the participant's degree-`f` secret share `o_share`, and a mandatory
    /// degree-`2f` zero-sharing mask `z_p3`.
    ///
    /// Masking `p3_share = Upper(O^T (P1 O + P2)) ^ z_p3` is enforced here by construction so
    /// opening `P3` at `x = 0` reveals zero bits of `O` through higher-degree coefficients
    /// over characteristic-2 `GF(256)`.
    pub fn derive_masked_shares(
        seed_pk: &[u8; 16],
        o_share: &[u8],
        z_p3: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if o_share.len() != P::V * P::O || z_p3.len() != P::P3_BYTES {
            return Err(Error::InconsistentShares);
        }
        let (p1, p2) = expand_p1_p2::<P>(seed_pk);
        let mut f2_share = local_f2_from_o_share::<P>(&p1, Some(&p2), o_share);
        let l_share = local_l_from_o_share::<P>(&p1, &p2, o_share);
        let mut p3_share = compute_p3_from_f2::<P>(o_share, &f2_share);
        f2_share.zeroize();
        xor_bytes_in_place(&mut p3_share, z_p3);
        Ok((l_share, p3_share))
    }

    /// Assembles the compact public key `cpk = seed_pk || p3_pub`, expands it, and builds the
    /// finalized [`DistributedKeyShare`].
    #[allow(clippy::too_many_arguments)]
    pub fn finalize(
        n: usize,
        degree: usize,
        signing_threshold: usize,
        index: usize,
        seed_pk: &[u8; 16],
        p3_pub: &[u8],
        o_share: Vec<u8>,
        l_share: Vec<u8>,
        verifier_mac_key: VerifierMacKey<P>,
        mac_key_size: MacKeySize,
        verifier_alpha_shares: Vec<Vec<u8>>,
        pair_seeds: Vec<[u8; 16]>,
    ) -> Result<DistributedKeyShare<P>, Error> {
        if n == 0 || n > 255 || degree == 0 || signing_threshold <= degree || signing_threshold > n
        {
            return Err(Error::InvalidThreshold {
                t: signing_threshold,
                n,
            });
        }
        if index >= n {
            return Err(Error::InvalidParticipant(index));
        }
        if p3_pub.len() != P::P3_BYTES {
            return Err(Error::InvalidPublicKey);
        }
        if o_share.len() != P::V * P::O
            || l_share.len() != P::P2_BYTES
            || verifier_alpha_shares.len() != n
            || pair_seeds.len() != n
        {
            return Err(Error::InconsistentShares);
        }
        let mut cpk = Vec::with_capacity(P::CPK_BYTES);
        cpk.extend_from_slice(seed_pk);
        cpk.extend_from_slice(p3_pub);
        let epk = ExpandedPublicKey::<P>::from_compact(&cpk).ok_or(Error::InvalidPublicKey)?;
        Ok(DistributedKeyShare {
            n,
            degree,
            signing_threshold,
            index,
            cpk,
            epk,
            o_share,
            l_share,
            verifier_mac_key,
            mac_key_size,
            verifier_alpha_shares,
            pair_seeds,
        })
    }
}

/// Sans-I/O cryptographic helper for an old-committee dealer in proactive epoch resharing.
pub struct ReshareDealer<P: Params> {
    _marker: PhantomData<P>,
}

impl<P: Params> ReshareDealer<P> {
    /// Reshares the old dealer's `o_share` at degree `new_deg` across `new_local_ids`.
    pub fn deal_o_share<R: CryptoRng>(
        rng: &mut R,
        old_o_share: &[u8],
        new_deg: usize,
        new_local_ids: &[usize],
    ) -> Result<Vec<Vec<u8>>, Error> {
        if old_o_share.len() != P::V * P::O {
            return Err(Error::InconsistentShares);
        }
        if new_local_ids.len() <= new_deg {
            return Err(Error::InvalidThreshold {
                t: new_deg + 1,
                n: new_local_ids.len(),
            });
        }
        validate_unique_ids(new_local_ids)?;
        Ok(shamir_deal_gf256(rng, old_o_share, new_deg, new_local_ids))
    }
}

/// Result of verifying old-committee dealers via blinded Reed-Solomon Berlekamp-Welch decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReshareDealerVerification {
    /// Local indices of old dealers whose shares lie on the honest old-committee polynomial.
    pub honest_local_ids: Vec<usize>,
    /// Local indices of old dealers cryptographically proved to have dealt inconsistent shares.
    pub cheater_local_ids: Vec<usize>,
}

/// Sans-I/O cryptographic state machine for a new-committee player in proactive epoch resharing.
pub struct ResharePlayer<P: Params> {
    _marker: PhantomData<P>,
}

impl<P: Params> ResharePlayer<P> {
    /// Computes this player's blinded 16-byte RLC share for each valid old dealer:
    /// `[y_d]_{new_f} = rlc(chal, [O_d]_{new_f}) ^ eval(mask_poly_share, omega_d)`.
    ///
    /// Because `mask_poly_share` is a fresh uniform degree-`old_deg` polynomial shared among
    /// the new committee, opening `y_d` leaks zero bits of `O`.
    pub fn compute_blinded_dealer_rlcs(
        chal: &[u8; 32],
        old_shares: &[(usize, &[u8])],
        old_deg: usize,
        mask_poly_share: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if mask_poly_share.len() != (old_deg + 1) * 16 {
            return Err(Error::InconsistentShares);
        }
        let mut out = Vec::with_capacity(old_shares.len() * 16);
        for &(old_local_id, share) in old_shares {
            if old_local_id >= 255 {
                return Err(Error::InvalidParticipant(old_local_id));
            }
            if share.len() != P::V * P::O {
                return Err(Error::InconsistentShares);
            }
            let mut r = rlc_gf256_128(chal, share);
            let x = eval_point(old_local_id);
            let mut xp = 1u8;
            for c in 0..=old_deg {
                let coeff = &mask_poly_share[c * 16..(c + 1) * 16];
                for (dst, &b) in r.iter_mut().zip(coeff.iter()) {
                    *dst ^= (Gf256(b) * Gf256(xp)).0;
                }
                xp = (Gf256(xp) * Gf256(x)).0;
            }
            out.extend_from_slice(&r);
        }
        Ok(out)
    }

    /// Runs Berlekamp-Welch over the opened blinded RLCs `opened_y` at evaluation points
    /// `old_local_ids` to separate honest old dealers from cheating old dealers.
    pub fn verify_old_dealers(
        old_local_ids: &[usize],
        old_deg: usize,
        opened_y: &[Vec<u8>],
    ) -> Result<ReshareDealerVerification, Error> {
        if old_local_ids.len() != opened_y.len() || old_local_ids.len() <= old_deg {
            return Err(Error::InconsistentShares);
        }
        validate_unique_ids(old_local_ids)?;
        if opened_y.iter().any(|y| y.len() != 16) {
            return Err(Error::InconsistentShares);
        }
        let code_old = RsCode::new(old_local_ids, old_deg)?;
        let y_refs: Vec<&[u8]> = opened_y.iter().map(Vec::as_slice).collect();
        let dec = code_old.decode_with_blame(&y_refs, code_old.max_correctable_errors())?;
        let mut honest_local_ids = Vec::with_capacity(old_local_ids.len());
        let mut cheater_local_ids = Vec::new();
        for &id in old_local_ids {
            if dec.cheaters.contains(&id) {
                cheater_local_ids.push(id);
            } else {
                honest_local_ids.push(id);
            }
        }
        Ok(ReshareDealerVerification {
            honest_local_ids,
            cheater_local_ids,
        })
    }

    /// Interpolates the new committee's degree-`new_deg` share `[O_new]` at `x = 0` from
    /// `old_deg + 1` honest old-dealer shares.
    pub fn interpolate_o_share(
        honest_old: &[(usize, &[u8])],
        old_deg: usize,
    ) -> Result<Vec<u8>, Error> {
        let required = old_deg + 1;
        if honest_old.len() < required {
            return Err(Error::InvalidQuorumSize {
                expected: required,
                actual: honest_old.len(),
            });
        }
        let chosen = &honest_old[..required];
        let chosen_ids: Vec<usize> = chosen.iter().map(|&(id, _)| id).collect();
        validate_unique_ids(&chosen_ids)?;
        if chosen.iter().any(|&(_, s)| s.len() != P::V * P::O) {
            return Err(Error::InconsistentShares);
        }
        let old_xs: Vec<u8> = chosen.iter().map(|&(id, _)| eval_point(id)).collect();
        let weights = lagrange_weights_at(&old_xs, 0);
        let refs: Vec<&[u8]> = chosen.iter().map(|&(_, s)| s).collect();
        Ok(gf256_linear_comb_slices(&weights, &refs, P::V * P::O))
    }

    /// Derives `(l_share, masked_p3_share)` for the reshared `o_share` under the constant
    /// epoch `epk`, enforcing the mandatory degree-`2 * new_deg` zero-sharing mask `z_p3`.
    pub fn derive_masked_p3_share(
        epk: &ExpandedPublicKey<P>,
        o_share: &[u8],
        z_p3: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        if o_share.len() != P::V * P::O || z_p3.len() != P::P3_BYTES {
            return Err(Error::InconsistentShares);
        }
        let mut f2_share =
            local_f2_from_o_share::<P>(epk.p1_bytes(), Some(epk.p2_bytes()), o_share);
        let l_share = local_l_from_o_share::<P>(epk.p1_bytes(), epk.p2_bytes(), o_share);
        let mut p3_share = compute_p3_from_f2::<P>(o_share, &f2_share);
        f2_share.zeroize();
        xor_bytes_in_place(&mut p3_share, z_p3);
        Ok((l_share, p3_share))
    }

    /// Verifies that the opened `p3_pub` matches the constant compact public key `cpk`
    /// bit-for-bit and returns the finalized new-epoch [`DistributedKeyShare`].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_finalize(
        n_new: usize,
        new_deg: usize,
        new_t: usize,
        my_new_idx: usize,
        cpk: &[u8],
        epk: ExpandedPublicKey<P>,
        p3_pub: &[u8],
        o_share: Vec<u8>,
        l_share: Vec<u8>,
        verifier_mac_key: VerifierMacKey<P>,
        mac_key_size: MacKeySize,
        verifier_alpha_shares: Vec<Vec<u8>>,
        pair_seeds: Vec<[u8; 16]>,
    ) -> Result<DistributedKeyShare<P>, Error> {
        if n_new == 0 || n_new > 255 || new_deg == 0 || new_t <= new_deg || new_t > n_new {
            return Err(Error::InvalidThreshold { t: new_t, n: n_new });
        }
        if my_new_idx >= n_new {
            return Err(Error::InvalidParticipant(my_new_idx));
        }
        if cpk.len() != P::CPK_BYTES
            || p3_pub.len() != P::P3_BYTES
            || p3_pub != &cpk[16..P::CPK_BYTES]
        {
            return Err(Error::InvalidPublicKey);
        }
        if o_share.len() != P::V * P::O
            || l_share.len() != P::P2_BYTES
            || verifier_alpha_shares.len() != n_new
            || pair_seeds.len() != n_new
        {
            return Err(Error::InconsistentShares);
        }
        Ok(DistributedKeyShare {
            n: n_new,
            degree: new_deg,
            signing_threshold: new_t,
            index: my_new_idx,
            cpk: cpk.to_vec(),
            epk,
            o_share,
            l_share,
            verifier_mac_key,
            mac_key_size,
            verifier_alpha_shares,
            pair_seeds,
        })
    }
}

/// Deals a complete single-epoch committee of [`DistributedKeyShare`]s locally (sans-I/O)
/// under fault model `M` (`N3f1` or `N5f1`) for genesis setup or single-epoch testing
/// without running a networked DKG ceremony.
pub fn deal_distributed_committee<P: Params, M: Faults, R: CryptoRng>(
    rng: &mut R,
    n: usize,
    mac_key_size: MacKeySize,
) -> Result<Vec<DistributedKeyShare<P>>, Error> {
    let (degree, signing_threshold) = validate_committee::<M>(n)?;
    let ids: Vec<usize> = (0..n).collect();

    let mut seed_pk = [0u8; 16];
    rng.fill_bytes(&mut seed_pk);
    let (p1, p2) = expand_p1_p2::<P>(&seed_pk);

    let mut o_secret = vec![0u8; P::V * P::O];
    rng.fill_bytes(&mut o_secret);
    let mut f2_secret = local_f2_from_o_share::<P>(&p1, Some(&p2), &o_secret);
    let p3_pub = compute_p3_from_f2::<P>(&o_secret, &f2_secret);

    let mut cpk = Vec::with_capacity(P::CPK_BYTES);
    cpk.extend_from_slice(&seed_pk);
    cpk.extend_from_slice(&p3_pub);
    let epk = ExpandedPublicKey::<P>::from_compact(&cpk).ok_or(Error::InvalidPublicKey)?;

    let o_shares = shamir_deal_gf256(rng, &o_secret, degree, &ids);
    o_secret.zeroize();
    f2_secret.zeroize();

    let mut mac_keys = Vec::with_capacity(n);
    let mut alpha_by_verifier = Vec::with_capacity(n);
    for _ in 0..n {
        let mk = VerifierMacKey::<P>::random(rng);
        let pows = verifier_alpha_pows_bytes::<P>(&mk, mac_key_size);
        alpha_by_verifier.push(shamir_deal_gf256(rng, &pows, degree, &ids));
        mac_keys.push(mk);
    }

    // Symmetric pairwise PRG seeds: pair_seeds[i][j] == pair_seeds[j][i].
    let mut all_pair_seeds = vec![vec![[0u8; 16]; n]; n];
    for i in 0..n {
        rng.fill_bytes(&mut all_pair_seeds[i][i]);
        for j in (i + 1)..n {
            let mut s = [0u8; 16];
            rng.fill_bytes(&mut s);
            all_pair_seeds[i][j] = s;
            all_pair_seeds[j][i] = s;
        }
    }

    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let l_share = local_l_from_o_share::<P>(&p1, &p2, &o_shares[i]);
        let verifier_alpha_shares: Vec<Vec<u8>> =
            (0..n).map(|v| alpha_by_verifier[v][i].clone()).collect();
        out.push(DistributedKeyShare {
            n,
            degree,
            signing_threshold,
            index: i,
            cpk: cpk.clone(),
            epk: epk.clone(),
            o_share: o_shares[i].clone(),
            l_share,
            verifier_mac_key: mac_keys[i].clone(),
            mac_key_size,
            verifier_alpha_shares,
            pair_seeds: all_pair_seeds[i].clone(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vinaigrette::{
        UovIII, UovIp,
        simd_ops::{gf256_matmul, gf256_solve_square, uov_vinegar_quad_eval, uov_vinegar_times_l},
        uov::{compute_l_from_o, compute_target},
    };
    use commonware_utils::{N3f1, N5f1, test_rng};
    use rand_core::Rng;

    /// Helper: reconstructs secret `O` from `degree + 1` shares, signs `msg`, and verifies
    /// under the committee's `epk` (proving `o_shares` correspond to `cpk`).
    fn assert_shares_sign_under_cpk<P: Params>(
        rng: &mut impl CryptoRng,
        shares: &[DistributedKeyShare<P>],
        expected_cpk: &[u8],
        msg: &[u8],
    ) {
        let deg = shares[0].degree;
        let ids: Vec<usize> = shares[..=deg].iter().map(|s| s.index).collect();
        let code = RsCode::new(&ids, deg).expect("valid RS code");
        let refs: Vec<&[u8]> = shares[..=deg]
            .iter()
            .map(|s| s.o_share.as_slice())
            .collect();
        let o_rec = code
            .check_and_interpolate(&refs)
            .expect("honest o_shares must lie on degree-f polynomial");

        // Verify all shares match expected_cpk and lie on the same polynomial.
        let all_ids: Vec<usize> = shares.iter().map(|s| s.index).collect();
        let all_code = RsCode::new(&all_ids, deg).expect("valid RS code");
        let all_refs: Vec<&[u8]> = shares.iter().map(|s| s.o_share.as_slice()).collect();
        let o_all = all_code
            .check_and_interpolate(&all_refs)
            .expect("all committee o_shares must be degree-f consistent");
        assert_eq!(o_rec, o_all);

        for s in shares {
            assert_eq!(s.cpk.as_slice(), expected_cpk);
            // Verify l_share matches local linear map of o_share.
            let expected_l =
                local_l_from_o_share::<P>(s.epk.p1_bytes(), s.epk.p2_bytes(), &s.o_share);
            assert_eq!(s.l_share, expected_l);
        }

        // Reconstruct UOV linear map L from seed_pk + O, produce a real UOV signature,
        // and verify it under the committee's constant expanded public key!
        let seed_pk: [u8; 16] = expected_cpk[..16].try_into().unwrap();
        let (p1, p2) = expand_p1_p2::<P>(&seed_pk);
        let f2 = local_f2_from_o_share::<P>(&p1, Some(&p2), &o_rec);
        let p3 = compute_p3_from_f2::<P>(&o_rec, &f2);
        assert_eq!(p3.as_slice(), &expected_cpk[16..P::CPK_BYTES]);

        let l_mat = compute_l_from_o::<P>(&p1, &p2, &o_rec);
        let mut salt = [0u8; 16];
        rng.fill_bytes(&mut salt);
        let target = compute_target::<P>(msg, &salt);
        let sig = loop {
            let mut v = vec![0u8; P::V];
            rng.fill_bytes(&mut v);
            let y = uov_vinegar_quad_eval(&p1, P::V, P::M, &v);
            let a_mat = uov_vinegar_times_l(&v, &l_mat, P::V, P::O, P::M);
            let mut rhs = target.clone();
            xor_bytes_in_place(&mut rhs, &y);
            if let Some(x) = gf256_solve_square(&a_mat, &rhs, P::O) {
                let ox = gf256_matmul(&o_rec, P::V, P::O, &x, 1);
                let mut s = Vec::with_capacity(P::SIG_BYTES);
                for i in 0..P::V {
                    s.push(v[i] ^ ox[i]);
                }
                s.extend_from_slice(&x);
                s.extend_from_slice(&salt);
                break s;
            }
        };
        assert!(shares[0].epk.verify_raw(msg, &sig));
    }

    /// Helper: executes a full sans-I/O reshare from `old_keys` to `n_new` players under `MNew`,
    /// injecting `corrupted_dealers` (who add 0xA5 to their `o_share`) and omitting
    /// `offline_dealers`.
    fn run_sans_io_reshare<P: Params, MNew: Faults>(
        rng: &mut impl CryptoRng,
        old_keys: &[DistributedKeyShare<P>],
        n_new: usize,
        corrupted_dealers: &[usize],
        offline_dealers: &[usize],
    ) -> (Vec<DistributedKeyShare<P>>, ReshareDealerVerification) {
        let old_deg = old_keys[0].degree;
        let cpk = old_keys[0].cpk.clone();
        let epk = old_keys[0].epk.clone();
        let (new_deg, new_t) = validate_committee::<MNew>(n_new).expect("valid new committee");
        let new_ids: Vec<usize> = (0..n_new).collect();

        let mut online_old_ids = Vec::new();
        let mut dealt_by_old: Vec<Vec<Vec<u8>>> = Vec::new();
        for (d, sk) in old_keys.iter().enumerate() {
            if offline_dealers.contains(&d) {
                continue;
            }
            let mut o = sk.o_share.clone();
            if corrupted_dealers.contains(&d) {
                let pos = d % o.len();
                o[pos] ^= 0xA5;
            }
            online_old_ids.push(d);
            dealt_by_old.push(
                ReshareDealer::<P>::deal_o_share(rng, &o, new_deg, &new_ids)
                    .expect("deal_o_share must succeed"),
            );
        }

        // Blinded RLC verification of online old dealers.
        let mut chal = [0u8; 32];
        rng.fill_bytes(&mut chal);
        let mut mask_poly = vec![0u8; (old_deg + 1) * 16];
        rng.fill_bytes(&mut mask_poly);
        let mask_shares = shamir_deal_gf256(rng, &mask_poly, new_deg, &new_ids);
        let code_new_f = RsCode::new(&new_ids, new_deg).expect("valid code_new_f");

        let all_blinded: Vec<Vec<u8>> = (0..n_new)
            .map(|p| {
                let shares: Vec<(usize, &[u8])> = online_old_ids
                    .iter()
                    .enumerate()
                    .map(|(pos, &old_id)| (old_id, dealt_by_old[pos][p].as_slice()))
                    .collect();
                ResharePlayer::<P>::compute_blinded_dealer_rlcs(
                    &chal,
                    &shares,
                    old_deg,
                    &mask_shares[p],
                )
                .expect("blinded RLCs must succeed")
            })
            .collect();

        let mut opened_y = Vec::with_capacity(online_old_ids.len());
        for pos in 0..online_old_ids.len() {
            let refs: Vec<&[u8]> = all_blinded
                .iter()
                .map(|m| &m[pos * 16..(pos + 1) * 16])
                .collect();
            opened_y.push(
                code_new_f
                    .check_and_interpolate(&refs)
                    .expect("new-committee blinded RLC shares must be degree-new_f"),
            );
        }
        let ver = ResharePlayer::<P>::verify_old_dealers(&online_old_ids, old_deg, &opened_y)
            .expect("verify_old_dealers must succeed");

        // Fresh degree-(2 * new_deg) zero-sharing for masked P3 opening.
        let zero_p3 = vec![0u8; P::P3_BYTES];
        let z_p3_shares = shamir_deal_gf256(rng, &zero_p3, 2 * new_deg, &new_ids);

        let mut o_new_shares = Vec::with_capacity(n_new);
        let mut l_new_shares = Vec::with_capacity(n_new);
        let mut masked_p3_shares = Vec::with_capacity(n_new);
        for p in 0..n_new {
            let honest_old: Vec<(usize, &[u8])> = ver
                .honest_local_ids
                .iter()
                .map(|&old_id| {
                    let pos = online_old_ids.iter().position(|&id| id == old_id).unwrap();
                    (old_id, dealt_by_old[pos][p].as_slice())
                })
                .collect();
            let o_new = ResharePlayer::<P>::interpolate_o_share(&honest_old, old_deg)
                .expect("interpolate_o_share must succeed");
            let (l_new, masked_p3) =
                ResharePlayer::<P>::derive_masked_p3_share(&epk, &o_new, &z_p3_shares[p])
                    .expect("derive_masked_p3_share must succeed");
            o_new_shares.push(o_new);
            l_new_shares.push(l_new);
            masked_p3_shares.push(masked_p3);
        }

        let code_new_2f = RsCode::new(&new_ids, 2 * new_deg).expect("valid code_new_2f");
        let p3_refs: Vec<&[u8]> = masked_p3_shares.iter().map(Vec::as_slice).collect();
        let p3_pub = code_new_2f
            .check_and_interpolate(&p3_refs)
            .expect("masked P3 shares must interpolate cleanly");

        // Deal fresh per-epoch MAC keys & pairwise seeds for the new committee.
        let mac_key_size = old_keys[0].mac_key_size;
        let mut mac_keys = Vec::with_capacity(n_new);
        let mut alpha_by_v = Vec::with_capacity(n_new);
        for _ in 0..n_new {
            let mk = VerifierMacKey::<P>::random(rng);
            let pows = verifier_alpha_pows_bytes::<P>(&mk, mac_key_size);
            alpha_by_v.push(shamir_deal_gf256(rng, &pows, new_deg, &new_ids));
            mac_keys.push(mk);
        }
        let mut pair_seeds = vec![vec![[0u8; 16]; n_new]; n_new];
        for i in 0..n_new {
            rng.fill_bytes(&mut pair_seeds[i][i]);
            for j in (i + 1)..n_new {
                let mut s = [0u8; 16];
                rng.fill_bytes(&mut s);
                pair_seeds[i][j] = s;
                pair_seeds[j][i] = s;
            }
        }

        let mut new_keys = Vec::with_capacity(n_new);
        for p in 0..n_new {
            let alpha_shares: Vec<Vec<u8>> = (0..n_new).map(|v| alpha_by_v[v][p].clone()).collect();
            let ks = ResharePlayer::<P>::verify_and_finalize(
                n_new,
                new_deg,
                new_t,
                p,
                &cpk,
                epk.clone(),
                &p3_pub,
                o_new_shares[p].clone(),
                l_new_shares[p].clone(),
                mac_keys[p].clone(),
                mac_key_size,
                alpha_shares,
                pair_seeds[p].clone(),
            )
            .expect("verify_and_finalize must succeed");
            new_keys.push(ks);
        }
        (new_keys, ver)
    }

    #[test]
    fn validate_committee_n3f1_and_n5f1_all_valid_and_invalid_sizes() {
        for n in 0usize..=3 {
            assert!(matches!(
                validate_committee::<N3f1>(n),
                Err(Error::InvalidThreshold { .. })
            ));
        }
        for n in 0usize..=5 {
            assert!(matches!(
                validate_committee::<N5f1>(n),
                Err(Error::InvalidThreshold { .. })
            ));
        }
        assert!(validate_committee::<N3f1>(256).is_err());
        assert!(validate_committee::<N5f1>(256).is_err());

        for n in 4usize..=255 {
            let (f, t) = validate_committee::<N3f1>(n).unwrap();
            assert_eq!(f, N3f1::max_faults(n) as usize);
            assert!(2 * (t - f) > n - f);
            assert!(t <= N3f1::quorum(n) as usize);
            assert!(t > 2 * f);
        }
        for n in 6usize..=255 {
            let (f, t) = validate_committee::<N5f1>(n).unwrap();
            let q = N5f1::quorum(n) as usize;
            assert_eq!(f, N5f1::max_faults(n) as usize);
            assert!(2 * (t - f) > n - f);
            assert!(t <= q);
            assert!(t > 2 * f);
            for b in 0..=f {
                assert!((q + b) - t >= 2 * b);
            }
        }
        assert_eq!(validate_committee::<N3f1>(4).unwrap(), (1, 3));
        assert_eq!(validate_committee::<N3f1>(5).unwrap(), (1, 4));
        assert_eq!(validate_committee::<N3f1>(7).unwrap(), (2, 5));
        assert_eq!(validate_committee::<N3f1>(50).unwrap(), (16, 34));
        assert_eq!(validate_committee::<N5f1>(6).unwrap(), (1, 4));
        assert_eq!(validate_committee::<N5f1>(11).unwrap(), (2, 7));
        assert_eq!(validate_committee::<N5f1>(51).unwrap(), (10, 31));
    }

    #[test]
    fn deal_distributed_committee_invariants_and_signing_n3f1_and_n5f1() {
        let mut rng = test_rng();
        for n in [4usize, 5, 7] {
            let keys =
                deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, n, MacKeySize::Bits64)
                    .unwrap();
            assert_eq!(keys.len(), n);
            let (f, t) = validate_committee::<N3f1>(n).unwrap();
            for (i, k) in keys.iter().enumerate() {
                assert_eq!(k.index, i);
                assert_eq!(k.n, n);
                assert_eq!(k.degree, f);
                assert_eq!(k.signing_threshold, t);
                for j in 0..n {
                    assert_eq!(k.pair_seeds[j], keys[j].pair_seeds[i]);
                }
            }
            assert_shares_sign_under_cpk(&mut rng, &keys, &keys[0].cpk.clone(), b"n3f1-msg");
        }
        for n in [6usize, 11] {
            let keys =
                deal_distributed_committee::<UovIp, N5f1, _>(&mut rng, n, MacKeySize::Bits32)
                    .unwrap();
            assert_eq!(keys.len(), n);
            let (f, t) = validate_committee::<N5f1>(n).unwrap();
            assert_eq!(keys[0].degree, f);
            assert_eq!(keys[0].signing_threshold, t);
            assert_shares_sign_under_cpk(&mut rng, &keys, &keys[0].cpk.clone(), b"n5f1-msg");
        }
        // Verify UovIII (NIST Level 3) as well.
        let keys_iii =
            deal_distributed_committee::<UovIII, N3f1, _>(&mut rng, 4, MacKeySize::Bits128)
                .unwrap();
        assert_shares_sign_under_cpk(&mut rng, &keys_iii, &keys_iii[0].cpk.clone(), b"uov-iii");
    }

    #[test]
    fn dkg_participant_derive_masked_shares_and_finalize_happy_path() {
        let mut rng = test_rng();
        let n = 7usize;
        let (f, t) = validate_committee::<N3f1>(n).unwrap();
        let ids: Vec<usize> = (0..n).collect();

        let mut seed_pk = [0u8; 16];
        rng.fill_bytes(&mut seed_pk);
        let mut o_secret = vec![0u8; UovIp::V * UovIp::O];
        rng.fill_bytes(&mut o_secret);
        let o_shares = shamir_deal_gf256(&mut rng, &o_secret, f, &ids);
        let zero_p3 = vec![0u8; UovIp::P3_BYTES];
        let z_p3_shares = shamir_deal_gf256(&mut rng, &zero_p3, 2 * f, &ids);

        let mut l_shares = Vec::with_capacity(n);
        let mut masked_p3s = Vec::with_capacity(n);
        for i in 0..n {
            let (l, mp3) = DkgParticipant::<UovIp>::derive_masked_shares(
                &seed_pk,
                &o_shares[i],
                &z_p3_shares[i],
            )
            .unwrap();
            l_shares.push(l);
            masked_p3s.push(mp3);
        }

        let code_2f = RsCode::new(&ids, 2 * f).unwrap();
        let p3_refs: Vec<&[u8]> = masked_p3s.iter().map(Vec::as_slice).collect();
        let p3_pub = code_2f.check_and_interpolate(&p3_refs).unwrap();

        let mut finalized = Vec::with_capacity(n);
        for i in 0..n {
            let mk = VerifierMacKey::<UovIp>::random(&mut rng);
            let ks = DkgParticipant::<UovIp>::finalize(
                n,
                f,
                t,
                i,
                &seed_pk,
                &p3_pub,
                o_shares[i].clone(),
                l_shares[i].clone(),
                mk,
                MacKeySize::Bits64,
                vec![vec![0u8; 8]; n],
                vec![[0u8; 16]; n],
            )
            .unwrap();
            finalized.push(ks);
        }
        let cpk = finalized[0].cpk.clone();
        assert_shares_sign_under_cpk(&mut rng, &finalized, &cpk, b"dkg-finalized");
    }

    #[test]
    fn dkg_participant_rejects_malformed_inputs() {
        let mut rng = test_rng();
        let seed_pk = [7u8; 16];
        let o_ok = vec![1u8; UovIp::V * UovIp::O];
        let z_ok = vec![2u8; UovIp::P3_BYTES];
        let l_ok = vec![3u8; UovIp::P2_BYTES];
        let p3_ok = vec![4u8; UovIp::P3_BYTES];
        let mk = VerifierMacKey::<UovIp>::random(&mut rng);

        assert!(matches!(
            DkgParticipant::<UovIp>::derive_masked_shares(&seed_pk, &o_ok[..10], &z_ok),
            Err(Error::InconsistentShares)
        ));
        assert!(matches!(
            DkgParticipant::<UovIp>::derive_masked_shares(&seed_pk, &o_ok, &z_ok[..10]),
            Err(Error::InconsistentShares)
        ));
        // Out-of-bounds participant index
        assert!(matches!(
            DkgParticipant::<UovIp>::finalize(
                4,
                1,
                3,
                4,
                &seed_pk,
                &p3_ok,
                o_ok.clone(),
                l_ok.clone(),
                mk.clone(),
                MacKeySize::Bits64,
                vec![vec![]; 4],
                vec![[0u8; 16]; 4],
            ),
            Err(Error::InvalidParticipant(4))
        ));
        // Invalid threshold (t <= degree)
        assert!(matches!(
            DkgParticipant::<UovIp>::finalize(
                4,
                2,
                2,
                0,
                &seed_pk,
                &p3_ok,
                o_ok.clone(),
                l_ok.clone(),
                mk.clone(),
                MacKeySize::Bits64,
                vec![vec![]; 4],
                vec![[0u8; 16]; 4],
            ),
            Err(Error::InvalidThreshold { t: 2, n: 4 })
        ));
        // Wrong p3_pub length
        assert!(matches!(
            DkgParticipant::<UovIp>::finalize(
                4,
                1,
                3,
                0,
                &seed_pk,
                &p3_ok[..8],
                o_ok.clone(),
                l_ok.clone(),
                mk.clone(),
                MacKeySize::Bits64,
                vec![vec![]; 4],
                vec![[0u8; 16]; 4],
            ),
            Err(Error::InvalidPublicKey)
        ));
        // Wrong o_share / l_share / alpha_shares / pair_seeds length
        assert!(matches!(
            DkgParticipant::<UovIp>::finalize(
                4,
                1,
                3,
                0,
                &seed_pk,
                &p3_ok,
                vec![0u8; 5],
                l_ok.clone(),
                mk.clone(),
                MacKeySize::Bits64,
                vec![vec![]; 4],
                vec![[0u8; 16]; 4],
            ),
            Err(Error::InconsistentShares)
        ));
        assert!(matches!(
            DkgParticipant::<UovIp>::finalize(
                4,
                1,
                3,
                0,
                &seed_pk,
                &p3_ok,
                o_ok,
                l_ok,
                mk,
                MacKeySize::Bits64,
                vec![vec![]; 3],
                vec![[0u8; 16]; 4],
            ),
            Err(Error::InconsistentShares)
        ));
    }

    #[test]
    fn reshare_dealer_rejects_invalid_inputs() {
        let mut rng = test_rng();
        let o_ok = vec![1u8; UovIp::V * UovIp::O];
        assert!(matches!(
            ReshareDealer::<UovIp>::deal_o_share(&mut rng, &o_ok[..4], 1, &[0, 1, 2, 3]),
            Err(Error::InconsistentShares)
        ));
        assert!(matches!(
            ReshareDealer::<UovIp>::deal_o_share(&mut rng, &o_ok, 2, &[0, 1]),
            Err(Error::InvalidThreshold { t: 3, n: 2 })
        ));
        assert!(matches!(
            ReshareDealer::<UovIp>::deal_o_share(&mut rng, &o_ok, 1, &[0, 1, 1, 2]),
            Err(Error::DuplicateParticipant(1))
        ));
        assert!(matches!(
            ReshareDealer::<UovIp>::deal_o_share(&mut rng, &o_ok, 1, &[0, 1, 255]),
            Err(Error::InvalidParticipant(255))
        ));
    }

    #[test]
    fn reshare_growing_committee_with_byzantine_old_dealer_n3f1() {
        let mut rng = test_rng();
        let old_keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64).unwrap();
        let cpk = old_keys[0].cpk.clone();

        let (new_keys, ver) = run_sans_io_reshare::<UovIp, N3f1>(&mut rng, &old_keys, 7, &[0], &[]);
        assert_eq!(ver.cheater_local_ids, vec![0]);
        assert_eq!(ver.honest_local_ids, vec![1, 2, 3]);
        assert_eq!(new_keys[0].n, 7);
        assert_eq!(new_keys[0].degree, 2);
        assert_eq!(new_keys[0].signing_threshold, 5);
        assert_shares_sign_under_cpk(&mut rng, &new_keys, &cpk, b"grow-4-to-7");
    }

    #[test]
    fn reshare_shrinking_committee_with_multiple_byzantine_old_dealers() {
        let mut rng = test_rng();
        let old_keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 7, MacKeySize::Bits64).unwrap();
        let cpk = old_keys[0].cpk.clone();

        // Both f_old = 2 Byzantine old dealers cheat simultaneously.
        let (new_keys, ver) =
            run_sans_io_reshare::<UovIp, N3f1>(&mut rng, &old_keys, 4, &[1, 5], &[]);
        assert_eq!(ver.cheater_local_ids, vec![1, 5]);
        assert_eq!(ver.honest_local_ids, vec![0, 2, 3, 4, 6]);
        assert_eq!(new_keys[0].n, 4);
        assert_eq!(new_keys[0].degree, 1);
        assert_eq!(new_keys[0].signing_threshold, 3);
        assert_shares_sign_under_cpk(&mut rng, &new_keys, &cpk, b"shrink-7-to-4");
    }

    #[test]
    fn reshare_with_offline_and_mixed_fault_old_dealers() {
        let mut rng = test_rng();
        let old_keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 7, MacKeySize::Bits64).unwrap();
        let cpk = old_keys[0].cpk.clone();

        // Case A: f_old = 2 offline old dealers (5 online, 0 Byzantine).
        let (keys_a, ver_a) =
            run_sans_io_reshare::<UovIp, N3f1>(&mut rng, &old_keys, 7, &[], &[0, 6]);
        assert!(ver_a.cheater_local_ids.is_empty());
        assert_eq!(ver_a.honest_local_ids, vec![1, 2, 3, 4, 5]);
        assert_shares_sign_under_cpk(&mut rng, &keys_a, &cpk, b"offline-2");

        // Case B: 1 offline + 1 Byzantine old dealer (total 2 <= f_old).
        // 6 online old dealers with old_deg = 2 => max_correctable_errors = (6 - 3)/2 = 1.
        let (keys_b, ver_b) =
            run_sans_io_reshare::<UovIp, N3f1>(&mut rng, &old_keys, 5, &[3], &[6]);
        assert_eq!(ver_b.cheater_local_ids, vec![3]);
        assert_eq!(ver_b.honest_local_ids, vec![0, 1, 2, 4, 5]);
        assert_shares_sign_under_cpk(&mut rng, &keys_b, &cpk, b"mixed-1-offline-1-byz");
    }

    #[test]
    fn reshare_n5f1_committee_transition() {
        let mut rng = test_rng();
        let old_keys =
            deal_distributed_committee::<UovIp, N5f1, _>(&mut rng, 6, MacKeySize::Bits32).unwrap();
        let cpk = old_keys[0].cpk.clone();

        let (new_keys, ver) =
            run_sans_io_reshare::<UovIp, N5f1>(&mut rng, &old_keys, 11, &[2], &[]);
        assert_eq!(ver.cheater_local_ids, vec![2]);
        assert_eq!(new_keys[0].degree, 2);
        assert_eq!(new_keys[0].signing_threshold, 7);
        assert_shares_sign_under_cpk(&mut rng, &new_keys, &cpk, b"n5f1-6-to-11");
    }

    #[test]
    fn reshare_multi_epoch_chain_preserves_cpk_and_signing() {
        let mut rng = test_rng();
        // Epoch 0: N3f1 (n=4, f=1, t=3)
        let e0 =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64).unwrap();
        let genesis_cpk = e0[0].cpk.clone();
        assert_shares_sign_under_cpk(&mut rng, &e0, &genesis_cpk, b"epoch-0");

        // Epoch 1: N3f1 (n=7, f=2, t=5), 1 Byzantine old dealer
        let (e1, ver1) = run_sans_io_reshare::<UovIp, N3f1>(&mut rng, &e0, 7, &[0], &[]);
        assert_eq!(ver1.cheater_local_ids, vec![0]);
        assert_shares_sign_under_cpk(&mut rng, &e1, &genesis_cpk, b"epoch-1");

        // Epoch 2: N5f1 (n=6, f=1, t=4), 2 Byzantine old dealers
        let (e2, ver2) = run_sans_io_reshare::<UovIp, N5f1>(&mut rng, &e1, 6, &[1, 6], &[]);
        assert_eq!(ver2.cheater_local_ids, vec![1, 6]);
        assert_shares_sign_under_cpk(&mut rng, &e2, &genesis_cpk, b"epoch-2");

        // Epoch 3: N3f1 (n=5, f=1, t=4), 1 Byzantine old dealer
        let (e3, ver3) = run_sans_io_reshare::<UovIp, N3f1>(&mut rng, &e2, 5, &[4], &[]);
        assert_eq!(ver3.cheater_local_ids, vec![4]);
        assert_shares_sign_under_cpk(&mut rng, &e3, &genesis_cpk, b"epoch-3");
    }

    #[test]
    fn reshare_masked_p3_prevents_char2_odd_degree_key_recovery() {
        // Regression test for Critical #1: over GF(256) (characteristic 2), unmasked
        // P3(x) = Upper(O(x)^T (P1 O(x) + P2)) has deterministic odd-degree coefficients
        // linear in O's leading term. Mandatory degree-(2f) zero-sharing z_p3 masks every
        // non-constant coefficient uniformly while preserving P3(0) == cpk.
        let mut rng = test_rng();
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 7, MacKeySize::Bits64).unwrap();
        let epk = &keys[0].epk;
        let ids: Vec<usize> = (0..7).collect();
        let f = 2usize;

        let zero = vec![0u8; UovIp::P3_BYTES];
        let z1 = shamir_deal_gf256(&mut rng, &zero, 2 * f, &ids);
        let z2 = shamir_deal_gf256(&mut rng, &zero, 2 * f, &ids);

        let mut masked1 = Vec::new();
        let mut masked2 = Vec::new();
        let mut unmasked = Vec::new();
        for p in 0..7 {
            let (_, m1) =
                ResharePlayer::<UovIp>::derive_masked_p3_share(epk, &keys[p].o_share, &z1[p])
                    .unwrap();
            let (_, m2) =
                ResharePlayer::<UovIp>::derive_masked_p3_share(epk, &keys[p].o_share, &z2[p])
                    .unwrap();
            let (_, raw) =
                ResharePlayer::<UovIp>::derive_masked_p3_share(epk, &keys[p].o_share, &zero)
                    .unwrap();
            assert_ne!(m1, raw);
            assert_ne!(m1, m2);
            masked1.push(m1);
            masked2.push(m2);
            unmasked.push(raw);
        }

        // Interpolate the degree-2f polynomials at x=0 (must all equal cpk P3) and at a fresh
        // point x != 0 (where masked1 and masked2 must differ from unmasked and from each other).
        let code_2f = RsCode::new(&ids, 2 * f).unwrap();
        let p3_0 = code_2f
            .check_and_interpolate(&unmasked.iter().map(Vec::as_slice).collect::<Vec<_>>())
            .unwrap();
        let p3_1 = code_2f
            .check_and_interpolate(&masked1.iter().map(Vec::as_slice).collect::<Vec<_>>())
            .unwrap();
        let p3_2 = code_2f
            .check_and_interpolate(&masked2.iter().map(Vec::as_slice).collect::<Vec<_>>())
            .unwrap();
        assert_eq!(p3_0, p3_1);
        assert_eq!(p3_0, p3_2);
        assert_eq!(p3_0.as_slice(), &keys[0].cpk[16..UovIp::CPK_BYTES]);

        let xs: Vec<u8> = ids[..=(2 * f)].iter().map(|&i| eval_point(i)).collect();
        let eval_at_fresh = |shares: &[Vec<u8>]| {
            let w = lagrange_weights_at(&xs, eval_point(99));
            let refs: Vec<&[u8]> = shares[..=(2 * f)].iter().map(Vec::as_slice).collect();
            gf256_linear_comb_slices(&w, &refs, UovIp::P3_BYTES)
        };
        let e_raw = eval_at_fresh(&unmasked);
        let e_m1 = eval_at_fresh(&masked1);
        let e_m2 = eval_at_fresh(&masked2);
        assert_ne!(e_m1, e_raw);
        assert_ne!(e_m2, e_raw);
        assert_ne!(e_m1, e_m2);
    }

    #[test]
    fn reshare_blinded_rlcs_are_zero_knowledge_masked() {
        let mut rng = test_rng();
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64).unwrap();
        let chal = [0x42u8; 32];
        let old_shares: Vec<(usize, &[u8])> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (i, k.o_share.as_slice()))
            .collect();
        let mask_zero = vec![0u8; 2 * 16];
        let mut mask_rand = vec![0u8; 2 * 16];
        rng.fill_bytes(&mut mask_rand);

        let r_unmasked =
            ResharePlayer::<UovIp>::compute_blinded_dealer_rlcs(&chal, &old_shares, 1, &mask_zero)
                .unwrap();
        let r_masked =
            ResharePlayer::<UovIp>::compute_blinded_dealer_rlcs(&chal, &old_shares, 1, &mask_rand)
                .unwrap();
        assert_ne!(r_unmasked, r_masked);

        // Both sets of 16-byte evaluations still lie on a degree-1 polynomial across old_ids.
        let opened_masked: Vec<Vec<u8>> = r_masked
            .as_chunks::<16>()
            .0
            .iter()
            .map(|c| c.to_vec())
            .collect();
        let ver =
            ResharePlayer::<UovIp>::verify_old_dealers(&[0, 1, 2, 3], 1, &opened_masked).unwrap();
        assert!(ver.cheater_local_ids.is_empty());
        assert_eq!(ver.honest_local_ids, vec![0, 1, 2, 3]);
    }

    #[test]
    fn reshare_player_rejects_malformed_and_mismatched_inputs() {
        let mut rng = test_rng();
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64).unwrap();
        let chal = [0x11u8; 32];
        let o_ok = keys[0].o_share.as_slice();

        // Wrong mask_poly_share length
        assert!(matches!(
            ResharePlayer::<UovIp>::compute_blinded_dealer_rlcs(&chal, &[(0, o_ok)], 1, &[0u8; 16]),
            Err(Error::InconsistentShares)
        ));
        // Wrong share length in compute_blinded_dealer_rlcs
        assert!(matches!(
            ResharePlayer::<UovIp>::compute_blinded_dealer_rlcs(
                &chal,
                &[(0, &o_ok[..8])],
                1,
                &[0u8; 32]
            ),
            Err(Error::InconsistentShares)
        ));
        // Insufficient old dealers in verify_old_dealers
        assert!(matches!(
            ResharePlayer::<UovIp>::verify_old_dealers(&[0], 1, &[vec![0u8; 16]]),
            Err(Error::InconsistentShares)
        ));
        // Wrong opened_y length
        assert!(matches!(
            ResharePlayer::<UovIp>::verify_old_dealers(
                &[0, 1, 2],
                1,
                &[vec![0u8; 8], vec![0u8; 16], vec![0u8; 16]]
            ),
            Err(Error::InconsistentShares)
        ));
        // Insufficient honest old dealers in interpolate_o_share
        assert!(matches!(
            ResharePlayer::<UovIp>::interpolate_o_share(&[(0, o_ok)], 1),
            Err(Error::InvalidQuorumSize {
                expected: 2,
                actual: 1
            })
        ));
        // Duplicate old dealer IDs in interpolate_o_share
        assert!(matches!(
            ResharePlayer::<UovIp>::interpolate_o_share(&[(0, o_ok), (0, o_ok)], 1),
            Err(Error::DuplicateParticipant(0))
        ));
        // Mismatched p3_pub vs cpk in verify_and_finalize
        let mut bad_p3 = keys[0].cpk[16..UovIp::CPK_BYTES].to_vec();
        bad_p3[0] ^= 0xFF;
        assert!(matches!(
            ResharePlayer::<UovIp>::verify_and_finalize(
                4,
                1,
                3,
                0,
                &keys[0].cpk,
                keys[0].epk.clone(),
                &bad_p3,
                keys[0].o_share.clone(),
                keys[0].l_share.clone(),
                keys[0].verifier_mac_key.clone(),
                keys[0].mac_key_size,
                keys[0].verifier_alpha_shares.clone(),
                keys[0].pair_seeds.clone(),
            ),
            Err(Error::InvalidPublicKey)
        ));
    }
}
