//! Pure sans-I/O Distributed Key Generation (DKG) and proactive epoch resharing
//! state machines for Classic UOV Vinaigrette.
//!
//! Mirrors the separation used by `bls12381::dkg`: this module holds all cryptographic
//! business logic (quorum-intersection parameter validation, local UOV linear/quadratic
//! key-share derivation with mandatory degree-`2f` zero-sharing masks, zero-knowledge
//! blinded old-dealer consistency checks, and single-epoch committee dealing) with zero
//! networking or runtime dependencies. Network-attached ceremonies and epoch orchestration
//! live in `commonware-glue`.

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
use core::marker::PhantomData;
use rand_core::CryptoRng;
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

/// Fault-tolerance model selecting the MPC Shamir polynomial degree `f`.
///
/// Both models assume strictly `<= f` Byzantine faults (exceeding `f` is undefined behavior):
/// - [`FaultModel::N3f1`]: `n >= 3f + 1` (33% fault tolerance), `f = (n - 1) / 3`, signing
///   polynomial threshold `t = (n + f) / 2 + 1` (`2f + 1` for `3f + 1`, `2f + 2` for `3f + 2`).
/// - [`FaultModel::N5f1`]: `n >= 5f + 1` (20% fault tolerance), `f = (n - 1) / 5`, signing
///   polynomial threshold `t = (n + f) / 2 + 1` (`3f + 1` for `5f + 1`), leaving
///   `(n - f + b) - t >= f + b >= 2b` Reed-Solomon parity points for exact zero-MAC
///   Berlekamp-Welch online blame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultModel {
    /// Classical 33% BFT (`n >= 3f + 1`, `f = (n - 1) / 3`).
    #[default]
    N3f1,
    /// 20% BFT (`n >= 5f + 1`, `f = (n - 1) / 5`) enabling zero-MAC Reed-Solomon online blame.
    N5f1,
}

/// Validates committee parameters for `fault_model` and returns `(degree, signing_threshold)`.
///
/// Always selects the minimum signing polynomial threshold `t = (n + f) / 2 + 1` required for
/// quorum-intersection safety (`2 * (t - f) > n - f`), preventing `f` Byzantine validators from
/// combining with two disjoint partitions of the `n - f` honest validators to forge conflicting
/// UOV certificates.
pub const fn validate_committee(
    n: usize,
    fault_model: FaultModel,
) -> Result<(usize, usize), Error> {
    let (min_n, denom) = match fault_model {
        FaultModel::N3f1 => (4usize, 3usize),
        FaultModel::N5f1 => (6usize, 5usize),
    };
    if n < min_n || n > 255 {
        return Err(Error::InvalidThreshold { t: 0, n });
    }
    let f = (n - 1) / denom;
    let t = (n + f) / 2 + 1;
    if f == 0 || n < denom * f + 1 {
        return Err(Error::InvalidThreshold { t, n });
    }
    Ok((f, t))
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
        let f2_share = local_f2_from_o_share::<P>(&p1, Some(&p2), o_share);
        let l_share = local_l_from_o_share::<P>(&p1, &p2, o_share);
        let mut p3_share = compute_p3_from_f2::<P>(o_share, &f2_share);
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
        if p3_pub.len() != P::P3_BYTES || index >= n {
            return Err(Error::InvalidPublicKey);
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
        let f2_share = local_f2_from_o_share::<P>(epk.p1_bytes(), Some(epk.p2_bytes()), o_share);
        let l_share = local_l_from_o_share::<P>(epk.p1_bytes(), epk.p2_bytes(), o_share);
        let mut p3_share = compute_p3_from_f2::<P>(o_share, &f2_share);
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
        if cpk.len() != P::CPK_BYTES
            || p3_pub.len() != P::P3_BYTES
            || p3_pub != &cpk[16..P::CPK_BYTES]
        {
            return Err(Error::InvalidPublicKey);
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
/// for genesis setup or single-epoch testing without running a networked DKG ceremony.
pub fn deal_distributed_committee<P: Params, R: CryptoRng>(
    rng: &mut R,
    n: usize,
    fault_model: FaultModel,
    mac_key_size: MacKeySize,
) -> Result<Vec<DistributedKeyShare<P>>, Error> {
    let (degree, signing_threshold) = validate_committee(n, fault_model)?;
    let ids: Vec<usize> = (0..n).collect();

    let mut seed_pk = [0u8; 16];
    rng.fill_bytes(&mut seed_pk);
    let (p1, p2) = expand_p1_p2::<P>(&seed_pk);

    let mut o_secret = vec![0u8; P::V * P::O];
    rng.fill_bytes(&mut o_secret);
    let f2_secret = local_f2_from_o_share::<P>(&p1, Some(&p2), &o_secret);
    let p3_pub = compute_p3_from_f2::<P>(&o_secret, &f2_secret);

    let mut cpk = Vec::with_capacity(P::CPK_BYTES);
    cpk.extend_from_slice(&seed_pk);
    cpk.extend_from_slice(&p3_pub);
    let epk = ExpandedPublicKey::<P>::from_compact(&cpk).ok_or(Error::InvalidPublicKey)?;

    let o_shares = shamir_deal_gf256(rng, &o_secret, degree, &ids);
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
    use crate::vinaigrette::UovIp;
    use commonware_utils::test_rng;

    #[test]
    fn validate_committee_quorum_intersection_all_sizes() {
        for n in 4usize..=255 {
            let (f, t) = validate_committee(n, FaultModel::N3f1).unwrap();
            assert_eq!(f, (n - 1) / 3);
            assert!(2 * (t - f) > n - f);
            assert!(t <= n - f);
            assert!(t > 2 * f);
        }
        assert!(validate_committee(5, FaultModel::N5f1).is_err());
        for n in 6usize..=255 {
            let (f, t) = validate_committee(n, FaultModel::N5f1).unwrap();
            assert_eq!(f, (n - 1) / 5);
            assert!(2 * (t - f) > n - f);
            assert!(t <= n - f);
            assert!(t > 2 * f);
            for b in 0..=f {
                assert!((n - f + b) - t >= 2 * b);
            }
        }
        assert_eq!(validate_committee(50, FaultModel::N3f1).unwrap(), (16, 34));
        assert_eq!(validate_committee(51, FaultModel::N5f1).unwrap(), (10, 31));
    }

    #[test]
    fn sans_io_dkg_and_masked_reshare_preserve_constant_cpk() {
        let mut rng = test_rng();
        let old_keys = deal_distributed_committee::<UovIp, _>(
            &mut rng,
            4,
            FaultModel::N3f1,
            MacKeySize::Bits64,
        )
        .unwrap();
        let cpk = old_keys[0].cpk.clone();
        let epk = old_keys[0].epk.clone();

        // Reshare from old committee (n=4, f=1) to new committee (n=7, f=2) with 1 cheating old dealer!
        let n_new = 7usize;
        let (new_deg, new_t) = validate_committee(n_new, FaultModel::N3f1).unwrap();
        let new_ids: Vec<usize> = (0..n_new).collect();
        let old_ids: Vec<usize> = (0..4).collect();

        let mut dealt_by_old: Vec<Vec<Vec<u8>>> = Vec::new();
        for (d, sk) in old_keys.iter().enumerate() {
            let mut o = sk.o_share.clone();
            if d == 0 {
                o[0] ^= 0xA5; // Byzantine old dealer 0
            }
            dealt_by_old.push(
                ReshareDealer::<UovIp>::deal_o_share(&mut rng, &o, new_deg, &new_ids).unwrap(),
            );
        }

        // Blinded RLC check catches old dealer 0!
        let mut chal = [0u8; 32];
        rand_core::Rng::fill_bytes(&mut rng, &mut chal);
        let mut mask_poly = vec![0u8; 2 * 16];
        rand_core::Rng::fill_bytes(&mut rng, &mut mask_poly);
        let mask_shares = shamir_deal_gf256(&mut rng, &mask_poly, new_deg, &new_ids);
        let code_new_f = RsCode::new(&new_ids, new_deg).unwrap();

        let all_blinded: Vec<Vec<u8>> = (0..n_new)
            .map(|p| {
                let shares: Vec<(usize, &[u8])> = (0..4)
                    .map(|d| (old_ids[d], dealt_by_old[d][p].as_slice()))
                    .collect();
                ResharePlayer::<UovIp>::compute_blinded_dealer_rlcs(
                    &chal,
                    &shares,
                    1,
                    &mask_shares[p],
                )
                .unwrap()
            })
            .collect();
        let mut opened_y = Vec::new();
        for d in 0..4 {
            let refs: Vec<&[u8]> = all_blinded
                .iter()
                .map(|m| &m[d * 16..(d + 1) * 16])
                .collect();
            opened_y.push(code_new_f.check_and_interpolate(&refs).unwrap());
        }
        let ver = ResharePlayer::<UovIp>::verify_old_dealers(&old_ids, 1, &opened_y).unwrap();
        assert_eq!(ver.cheater_local_ids, vec![0]);
        assert_eq!(ver.honest_local_ids, vec![1, 2, 3]);

        // Derive masked P3 shares with a degree-(2*new_deg) zero-sharing and verify cpk matches!
        let zero_p3 = vec![0u8; UovIp::P3_BYTES];
        let z_p3_shares = shamir_deal_gf256(&mut rng, &zero_p3, 2 * new_deg, &new_ids);
        let mut p3_shares = Vec::new();
        for p in 0..n_new {
            let honest_old: Vec<(usize, &[u8])> = ver
                .honest_local_ids
                .iter()
                .map(|&d| (d, dealt_by_old[d][p].as_slice()))
                .collect();
            let o_new = ResharePlayer::<UovIp>::interpolate_o_share(&honest_old, 1).unwrap();
            let (_, masked_p3) =
                ResharePlayer::<UovIp>::derive_masked_p3_share(&epk, &o_new, &z_p3_shares[p])
                    .unwrap();
            // Confirm z_p3 actually masked p3_share!
            let raw_f2 =
                local_f2_from_o_share::<UovIp>(epk.p1_bytes(), Some(epk.p2_bytes()), &o_new);
            let raw_p3 = compute_p3_from_f2::<UovIp>(&o_new, &raw_f2);
            assert_ne!(masked_p3, raw_p3);
            p3_shares.push(masked_p3);
        }
        let code_new_2f = RsCode::new(&new_ids, 2 * new_deg).unwrap();
        let p3_refs: Vec<&[u8]> = p3_shares.iter().map(Vec::as_slice).collect();
        let p3_pub = code_new_2f.check_and_interpolate(&p3_refs).unwrap();
        assert_eq!(p3_pub.as_slice(), &cpk[16..UovIp::CPK_BYTES]);
        assert_eq!(new_t, 5);
    }
}
