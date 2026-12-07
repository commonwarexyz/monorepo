//! Fused Round 1 PRG-seeded Vandermonde dealing, extraction, and unhappy-path per-dealer
//! RLC attribution (BGW conflict graph).

#[cfg(test)]
use super::super::TestFaultConfig;
use super::super::{
    AUDIT_CHAL_DOMAIN, MacMode, PRG_DBL_HI_DOMAIN, PRG_DBL_LO_DOMAIN, PRG_RAND_DOMAIN,
    PRG_SIG_ZERO_DOMAIN, PRG_ZERO_DOMAIN, ROUND_TIMEOUT, RoundFault, SALT_COMMIT_DOMAIN,
    audit::audit_seed_commit, hash32, transport::P2pTransport, wipe_bytes, wipe_vecs,
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::{
        Params,
        distributed::{
            DistributedKeyShare, RsCode, prg_double_share_deal_gf256, prg_expand,
            prg_shamir_deal_random_gf256, prg_shamir_deal_zero_gf256, rlc_gf256_128,
            vandermonde_extract_gf256,
        },
        simd_ops::xor_bytes_in_place,
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use rand_core::CryptoRng;
use std::collections::BTreeSet;

/// Byte-stride and batch-size layout for a single preprocessing attempt.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BatchLayout {
    pub mask_slot_len: usize,
    pub m_sig_len: usize,
    pub dbl_slot_len: usize,
    pub t_zero_len: usize,
    pub sig_zero_len: usize,
    pub m: usize,
    pub degree: usize,
    pub deg_hi: usize,
    pub d_sign: usize,
    pub per_batch: usize,
    pub num_batches: usize,
    pub try_b: usize,
    pub my_pos: usize,
}

impl BatchLayout {
    pub(crate) fn new<P: Params>(
        mac_mode: MacMode,
        m: usize,
        degree: usize,
        d_sign: usize,
        try_b: usize,
        my_pos: usize,
    ) -> Self {
        let sizes = commonware_cryptography::vinaigrette::presign::PresignSizes::for_params::<P>();
        let mask_slot_len = sizes.mask_slot_len;
        let s1_slot_len = sizes.s1_slot_len;
        let s2_slot_len = sizes.s2_slot_len;
        let m_sig_len = sizes.m_sig_len;
        let dbl_slot_len = match mac_mode {
            MacMode::OptimisticNoMac => s1_slot_len + s2_slot_len,
            MacMode::PerVerifier(_) => s1_slot_len + s2_slot_len + m_sig_len,
        };
        let t_zero_len = sizes.t_zero_len;
        let sig_zero_len = match mac_mode {
            MacMode::OptimisticNoMac => m_sig_len,
            MacMode::PerVerifier(_) => 0,
        };
        let deg_hi = 2 * degree;
        debug_assert!(d_sign >= deg_hi && d_sign < m);
        let per_batch = (m - deg_hi).max(1);
        let num_batches = try_b.div_ceil(per_batch);
        Self {
            mask_slot_len,
            m_sig_len,
            dbl_slot_len,
            t_zero_len,
            sig_zero_len,
            m,
            degree,
            deg_hi,
            d_sign,
            per_batch,
            num_batches,
            try_b,
            my_pos,
        }
    }

    pub(crate) const fn zsig_blind_bytes(&self) -> usize {
        if self.sig_zero_len > 0 { 16 } else { 0 }
    }

    pub(crate) const fn r1_header_for(&self, pos: usize) -> usize {
        if pos < self.degree {
            64
        } else if pos < self.deg_hi {
            64 + 16
        } else if pos < self.d_sign {
            64 + 32
        } else {
            64 + 32 + self.zsig_blind_bytes()
        }
    }

    pub(crate) const fn r1_len_for(&self, pos: usize) -> usize {
        let hdr = self.r1_header_for(pos);
        if pos < self.degree {
            hdr
        } else if pos < self.deg_hi {
            hdr + self.num_batches * (self.mask_slot_len + self.dbl_slot_len)
        } else if pos < self.d_sign {
            hdr + self.num_batches * (self.mask_slot_len + 2 * self.dbl_slot_len + self.t_zero_len)
        } else {
            hdr + self.num_batches
                * (self.mask_slot_len + 2 * self.dbl_slot_len + self.t_zero_len + self.sig_zero_len)
        }
    }
}

/// BGW per-dealer conflict graph persisted across attempts within one batch session.
///
/// An honest receiver conflicts with at most `f` Byzantine dealers, and an honest dealer
/// conflicts with at most `f` Byzantine receivers, so `> f` conflicts is a sound proof of
/// Byzantine behavior without ever framing an honest recipient of a poisoned wire share.
pub(crate) struct ConflictGraph {
    accused_by: Vec<BTreeSet<usize>>,
    accusers_of: Vec<BTreeSet<usize>>,
    pub(crate) temp_excluded_dealers: BTreeSet<usize>,
}

impl ConflictGraph {
    pub(crate) fn new(n: usize) -> Self {
        Self {
            accused_by: vec![BTreeSet::new(); n],
            accusers_of: vec![BTreeSet::new(); n],
            temp_excluded_dealers: BTreeSet::new(),
        }
    }

    pub(crate) fn record_conflict(&mut self, dealer_id: usize, receiver_id: usize) {
        self.accused_by[receiver_id].insert(dealer_id);
        self.accusers_of[dealer_id].insert(receiver_id);
    }

    pub(crate) fn collect_proven_cheaters(&self, degree: usize, out: &mut BTreeSet<usize>) {
        for id in 0..self.accused_by.len() {
            if self.accused_by[id].len() > degree || self.accusers_of[id].len() > degree {
                out.insert(id);
            }
        }
    }
}

/// Output of Fused Round 1. Secret buffers are automatically zeroized on drop.
pub(crate) struct Round1Output {
    pub my_salt_seed: [u8; 16],
    pub salt_commits: Vec<[u8; 32]>,
    pub my_audit_seed: [u8; 16],
    pub audit_commits: Vec<[u8; 32]>,
    pub audit_blind_16: Vec<u8>,
    pub z2f_blind_16: Vec<u8>,
    pub zsig_blind_16: Vec<u8>,
    pub audit_dealers: Vec<Vec<u8>>,
    pub z2f_blind_dealers: Vec<Vec<u8>>,
    pub zsig_blind_dealers: Vec<Vec<u8>>,
    pub recv_r1: Vec<Vec<u8>>,
    pub masks: Vec<Vec<u8>>,
    pub dbl_lo: Vec<Vec<u8>>,
    pub dbl_hi: Vec<Vec<u8>>,
    pub zeros_2f: Vec<Vec<u8>>,
    pub zeros_sig: Vec<Vec<u8>>,
    pub rand_salt_base: u64,
    pub dbl_salt_base: u64,
    pub zero_salt_base: u64,
    pub sig_zero_salt_base: u64,
}

impl Drop for Round1Output {
    fn drop(&mut self) {
        wipe_bytes(&mut self.my_salt_seed);
        wipe_bytes(&mut self.my_audit_seed);
        wipe_bytes(&mut self.audit_blind_16);
        wipe_bytes(&mut self.z2f_blind_16);
        wipe_bytes(&mut self.zsig_blind_16);
        wipe_vecs(&mut self.audit_dealers);
        wipe_vecs(&mut self.z2f_blind_dealers);
        wipe_vecs(&mut self.zsig_blind_dealers);
        wipe_vecs(&mut self.recv_r1);
        wipe_vecs(&mut self.masks);
        wipe_vecs(&mut self.dbl_lo);
        wipe_vecs(&mut self.dbl_hi);
        wipe_vecs(&mut self.zeros_2f);
        wipe_vecs(&mut self.zeros_sig);
    }
}

/// Executes Fused Round 1 (1 network hop): exchanges salt commitment + PRG-seeded Vandermonde
/// masks, double-sharings, zero-sharings, and audit blinds, then extracts all local shares.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_round1<E, Pk, P, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    rbase: u32,
    salt_ns: u64,
    layout: &BatchLayout,
    active_ids: &[usize],
    key_share: &DistributedKeyShare<P>,
    #[cfg(test)] fault: TestFaultConfig,
) -> Result<Round1Output, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let my_idx = key_share.index;
    let active_seeds: Vec<[u8; 16]> = active_ids
        .iter()
        .map(|&id| key_share.pair_seeds[id])
        .collect();

    let mut my_salt_seed = [0u8; 16];
    context.fill_bytes(&mut my_salt_seed);
    let my_salt_commit = hash32(
        SALT_COMMIT_DOMAIN,
        &[&(my_idx as u32).to_le_bytes(), &my_salt_seed],
    );
    // Separate audit-seed commitment revealed ONLY after Step 3 so Kings 1-3 cannot predict
    // the 128-bit RLC challenge vectors when choosing their broadcasts.
    let mut my_audit_seed = [0u8; 16];
    context.fill_bytes(&mut my_audit_seed);
    let my_audit_commit = audit_seed_commit(my_idx, &my_audit_seed);

    let mut send_r1: Vec<Vec<u8>> = (0..layout.m)
        .map(|p_pos| {
            let mut buf = Vec::with_capacity(layout.r1_len_for(p_pos));
            buf.extend_from_slice(&my_salt_commit);
            buf.extend_from_slice(&my_audit_commit);
            buf
        })
        .collect();

    // Pack 16-byte audit blinds (degree-f, degree-2f zero, optional degree-d_sign zero).
    let audit_salt = salt_ns ^ 0xA0;
    let z2f_blind_salt = salt_ns ^ 0xA1;
    let zsig_blind_salt = salt_ns ^ 0xA2;
    pack_round1_blinds(
        context,
        layout,
        active_ids,
        &active_seeds,
        audit_salt,
        z2f_blind_salt,
        zsig_blind_salt,
        &mut send_r1,
    );

    // Pack PRG masks, double-sharings, degree-2f zeros, and optional degree-d_sign zeros.
    let rand_salt_base = salt_ns ^ 1;
    let dbl_salt_base = salt_ns ^ 2;
    let zero_salt_base = salt_ns ^ 3;
    let sig_zero_salt_base = salt_ns ^ 5;
    pack_round1_batches(
        context,
        layout,
        active_ids,
        &active_seeds,
        rand_salt_base,
        dbl_salt_base,
        zero_salt_base,
        sig_zero_salt_base,
        &mut send_r1,
        #[cfg(test)]
        fault,
    );

    let mut recv_r1 = chan
        .p2p_exchange_timed(context, rbase, 20, &send_r1, active_ids, ROUND_TIMEOUT)
        .await?;
    wipe_vecs(&mut send_r1);

    let expected_my_len = layout.r1_len_for(layout.my_pos);
    let mut bad_r1 = Vec::new();
    for (&d_id, msg) in active_ids.iter().zip(&recv_r1) {
        if msg.len() != expected_my_len {
            bad_r1.push(d_id);
        }
    }
    if !bad_r1.is_empty() {
        wipe_vecs(&mut recv_r1);
        return Err(RoundFault::Blamed(bad_r1));
    }

    let salt_commits: Vec<[u8; 32]> = recv_r1
        .iter()
        .map(|msg| msg[..32].try_into().expect("32 bytes"))
        .collect();
    let audit_commits: Vec<[u8; 32]> = recv_r1
        .iter()
        .map(|msg| msg[32..64].try_into().expect("32 bytes"))
        .collect();

    let (
        audit_dealers,
        z2f_blind_dealers,
        zsig_blind_dealers,
        audit_blind_16,
        z2f_blind_16,
        zsig_blind_16,
    ) = extract_round1_blinds(
        layout,
        active_ids,
        key_share,
        &recv_r1,
        audit_salt,
        z2f_blind_salt,
        zsig_blind_salt,
    );

    let (masks, dbl_lo, dbl_hi, zeros_2f, zeros_sig) = extract_round1_batches(
        layout,
        active_ids,
        key_share,
        &recv_r1,
        rand_salt_base,
        dbl_salt_base,
        zero_salt_base,
        sig_zero_salt_base,
    );

    Ok(Round1Output {
        my_salt_seed,
        salt_commits,
        my_audit_seed,
        audit_commits,
        audit_blind_16,
        z2f_blind_16,
        zsig_blind_16,
        audit_dealers,
        z2f_blind_dealers,
        zsig_blind_dealers,
        recv_r1,
        masks,
        dbl_lo,
        dbl_hi,
        zeros_2f,
        zeros_sig,
        rand_salt_base,
        dbl_salt_base,
        zero_salt_base,
        sig_zero_salt_base,
    })
}

#[allow(clippy::too_many_arguments)]
fn pack_round1_blinds<E: CryptoRng>(
    context: &mut E,
    layout: &BatchLayout,
    active_ids: &[usize],
    active_seeds: &[[u8; 16]],
    audit_salt: u64,
    z2f_blind_salt: u64,
    zsig_blind_salt: u64,
    send_r1: &mut [Vec<u8>],
) {
    let mut sec_seed = [0u8; 16];
    context.fill_bytes(&mut sec_seed);
    let (_, wire_audit) = prg_shamir_deal_random_gf256(
        PRG_RAND_DOMAIN,
        &sec_seed,
        active_seeds,
        audit_salt,
        16,
        layout.degree,
        active_ids,
    );
    let (_, wire_z2f_blind) = prg_shamir_deal_zero_gf256(
        PRG_ZERO_DOMAIN,
        active_seeds,
        z2f_blind_salt,
        16,
        layout.deg_hi,
        active_ids,
    );
    let wire_zsig_blind = if layout.sig_zero_len > 0 {
        Some(
            prg_shamir_deal_zero_gf256(
                PRG_SIG_ZERO_DOMAIN,
                active_seeds,
                zsig_blind_salt,
                16,
                layout.d_sign,
                active_ids,
            )
            .1,
        )
    } else {
        None
    };
    for p_pos in layout.degree..layout.m {
        send_r1[p_pos].extend_from_slice(&wire_audit[p_pos]);
        if p_pos >= layout.deg_hi {
            send_r1[p_pos].extend_from_slice(&wire_z2f_blind[p_pos]);
        }
        if p_pos >= layout.d_sign
            && let Some(ref wzb) = wire_zsig_blind
        {
            send_r1[p_pos].extend_from_slice(&wzb[p_pos]);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pack_round1_batches<E: CryptoRng>(
    context: &mut E,
    layout: &BatchLayout,
    active_ids: &[usize],
    active_seeds: &[[u8; 16]],
    rand_salt_base: u64,
    dbl_salt_base: u64,
    zero_salt_base: u64,
    sig_zero_salt_base: u64,
    send_r1: &mut [Vec<u8>],
    #[cfg(test)] fault: TestFaultConfig,
) {
    for b in 0..layout.num_batches {
        let mut sec_r = [0u8; 16];
        let mut sec_d = [0u8; 16];
        context.fill_bytes(&mut sec_r);
        context.fill_bytes(&mut sec_d);
        let (_, wire_r) = prg_shamir_deal_random_gf256(
            PRG_RAND_DOMAIN,
            &sec_r,
            active_seeds,
            rand_salt_base + b as u64,
            layout.mask_slot_len,
            layout.degree,
            active_ids,
        );
        #[allow(unused_mut)]
        let (wire_dlo, mut wire_dhi) = prg_double_share_deal_gf256(
            PRG_DBL_LO_DOMAIN,
            PRG_DBL_HI_DOMAIN,
            &sec_d,
            active_seeds,
            dbl_salt_base + b as u64,
            layout.dbl_slot_len,
            layout.degree,
            layout.deg_hi,
            active_ids,
        );
        #[cfg(test)]
        if fault.corrupt_dbl_hi_secret && b == 0 {
            let mut alt_sec_d = sec_d;
            alt_sec_d[0] ^= 0x5A;
            let (_, bad_dhi) = prg_double_share_deal_gf256(
                PRG_DBL_LO_DOMAIN,
                PRG_DBL_HI_DOMAIN,
                &alt_sec_d,
                active_seeds,
                dbl_salt_base + b as u64,
                layout.dbl_slot_len,
                layout.degree,
                layout.deg_hi,
                active_ids,
            );
            wire_dhi = bad_dhi;
        }
        let (_, wire_z) = prg_shamir_deal_zero_gf256(
            PRG_ZERO_DOMAIN,
            active_seeds,
            zero_salt_base + b as u64,
            layout.t_zero_len,
            layout.deg_hi,
            active_ids,
        );
        #[allow(unused_mut)]
        let mut wire_zsig = if layout.sig_zero_len > 0 {
            Some(
                prg_shamir_deal_zero_gf256(
                    PRG_SIG_ZERO_DOMAIN,
                    active_seeds,
                    sig_zero_salt_base + b as u64,
                    layout.sig_zero_len,
                    layout.d_sign,
                    active_ids,
                )
                .1,
            )
        } else {
            None
        };
        #[cfg(test)]
        if fault.corrupt_zeros_sig_for_last
            && b == 0
            && let Some(ref mut wz) = wire_zsig
            && layout.m > layout.d_sign
            && !wz[layout.m - 1].is_empty()
        {
            wz[layout.m - 1][0] ^= 0x77;
        }
        for p_pos in layout.degree..layout.m {
            send_r1[p_pos].extend_from_slice(&wire_r[p_pos]);
            send_r1[p_pos].extend_from_slice(&wire_dlo[p_pos]);
            if p_pos >= layout.deg_hi {
                send_r1[p_pos].extend_from_slice(&wire_dhi[p_pos]);
                send_r1[p_pos].extend_from_slice(&wire_z[p_pos]);
            }
            if p_pos >= layout.d_sign
                && let Some(ref wz) = wire_zsig
            {
                send_r1[p_pos].extend_from_slice(&wz[p_pos]);
            }
        }
    }
}

type ExtractedBlinds = (
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
);

fn extract_round1_blinds<P: Params>(
    layout: &BatchLayout,
    active_ids: &[usize],
    key_share: &DistributedKeyShare<P>,
    recv_r1: &[Vec<u8>],
    audit_salt: u64,
    z2f_blind_salt: u64,
    zsig_blind_salt: u64,
) -> ExtractedBlinds {
    let mut audit_dealers = Vec::with_capacity(layout.m);
    let mut z2f_blind_dealers = Vec::with_capacity(layout.m);
    let mut zsig_blind_dealers =
        Vec::with_capacity(if layout.sig_zero_len > 0 { layout.m } else { 0 });
    for (d_pos, &d_id) in active_ids.iter().enumerate() {
        if layout.my_pos < layout.degree {
            audit_dealers.push(prg_expand(
                PRG_RAND_DOMAIN,
                &key_share.pair_seeds[d_id],
                audit_salt,
                16,
            ));
        } else {
            audit_dealers.push(recv_r1[d_pos][64..80].to_vec());
        }
        if layout.my_pos < layout.deg_hi {
            z2f_blind_dealers.push(prg_expand(
                PRG_ZERO_DOMAIN,
                &key_share.pair_seeds[d_id],
                z2f_blind_salt,
                16,
            ));
        } else {
            z2f_blind_dealers.push(recv_r1[d_pos][80..96].to_vec());
        }
        if layout.sig_zero_len > 0 {
            if layout.my_pos < layout.d_sign {
                zsig_blind_dealers.push(prg_expand(
                    PRG_SIG_ZERO_DOMAIN,
                    &key_share.pair_seeds[d_id],
                    zsig_blind_salt,
                    16,
                ));
            } else {
                zsig_blind_dealers.push(recv_r1[d_pos][96..112].to_vec());
            }
        }
    }
    let audit_refs: Vec<&[u8]> = audit_dealers.iter().map(Vec::as_slice).collect();
    let audit_blind_16 = vandermonde_extract_gf256(&audit_refs, 1).pop().unwrap();
    let z2f_refs: Vec<&[u8]> = z2f_blind_dealers.iter().map(Vec::as_slice).collect();
    let z2f_blind_16 = vandermonde_extract_gf256(&z2f_refs, 1).pop().unwrap();
    let zsig_blind_16 = if layout.sig_zero_len > 0 {
        let zsig_refs: Vec<&[u8]> = zsig_blind_dealers.iter().map(Vec::as_slice).collect();
        vandermonde_extract_gf256(&zsig_refs, 1).pop().unwrap()
    } else {
        Vec::new()
    };
    (
        audit_dealers,
        z2f_blind_dealers,
        zsig_blind_dealers,
        audit_blind_16,
        z2f_blind_16,
        zsig_blind_16,
    )
}

type ExtractedBatches = (
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
    Vec<Vec<u8>>,
);

/// Reads dealer `d_pos`'s four Round-1 slices `(r, dbl_lo, dbl_hi, zero_2f)` for batch `b`.
#[allow(clippy::too_many_arguments)]
fn read_dealer_batch_shares<P: Params>(
    layout: &BatchLayout,
    d_pos: usize,
    d_id: usize,
    b: usize,
    key_share: &DistributedKeyShare<P>,
    recv_r1: &[Vec<u8>],
    rand_salt_base: u64,
    dbl_salt_base: u64,
    zero_salt_base: u64,
) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let my_hdr = layout.r1_header_for(layout.my_pos);
    let per_b_stride_mid = layout.mask_slot_len + layout.dbl_slot_len;
    let per_b_stride_hi = layout.mask_slot_len + 2 * layout.dbl_slot_len + layout.t_zero_len;
    let per_b_stride_sig = per_b_stride_hi + layout.sig_zero_len;

    if layout.my_pos < layout.degree {
        (
            prg_expand(
                PRG_RAND_DOMAIN,
                &key_share.pair_seeds[d_id],
                rand_salt_base + b as u64,
                layout.mask_slot_len,
            ),
            prg_expand(
                PRG_DBL_LO_DOMAIN,
                &key_share.pair_seeds[d_id],
                dbl_salt_base + b as u64,
                layout.dbl_slot_len,
            ),
            prg_expand(
                PRG_DBL_HI_DOMAIN,
                &key_share.pair_seeds[d_id],
                dbl_salt_base + b as u64,
                layout.dbl_slot_len,
            ),
            prg_expand(
                PRG_ZERO_DOMAIN,
                &key_share.pair_seeds[d_id],
                zero_salt_base + b as u64,
                layout.t_zero_len,
            ),
        )
    } else if layout.my_pos < layout.deg_hi {
        let base = my_hdr + b * per_b_stride_mid;
        (
            recv_r1[d_pos][base..base + layout.mask_slot_len].to_vec(),
            recv_r1[d_pos][base + layout.mask_slot_len..base + per_b_stride_mid].to_vec(),
            prg_expand(
                PRG_DBL_HI_DOMAIN,
                &key_share.pair_seeds[d_id],
                dbl_salt_base + b as u64,
                layout.dbl_slot_len,
            ),
            prg_expand(
                PRG_ZERO_DOMAIN,
                &key_share.pair_seeds[d_id],
                zero_salt_base + b as u64,
                layout.t_zero_len,
            ),
        )
    } else {
        let stride = if layout.my_pos < layout.d_sign {
            per_b_stride_hi
        } else {
            per_b_stride_sig
        };
        let base = my_hdr + b * stride;
        let o1 = base + layout.mask_slot_len;
        let o2 = o1 + layout.dbl_slot_len;
        let o3 = o2 + layout.dbl_slot_len;
        (
            recv_r1[d_pos][base..o1].to_vec(),
            recv_r1[d_pos][o1..o2].to_vec(),
            recv_r1[d_pos][o2..o3].to_vec(),
            recv_r1[d_pos][o3..o3 + layout.t_zero_len].to_vec(),
        )
    }
}

fn read_dealer_zsig_share<P: Params>(
    layout: &BatchLayout,
    d_pos: usize,
    d_id: usize,
    b: usize,
    key_share: &DistributedKeyShare<P>,
    recv_r1: &[Vec<u8>],
    sig_zero_salt_base: u64,
) -> Vec<u8> {
    if layout.my_pos < layout.d_sign {
        prg_expand(
            PRG_SIG_ZERO_DOMAIN,
            &key_share.pair_seeds[d_id],
            sig_zero_salt_base + b as u64,
            layout.sig_zero_len,
        )
    } else {
        let my_hdr = layout.r1_header_for(layout.my_pos);
        let per_b_stride_hi = layout.mask_slot_len + 2 * layout.dbl_slot_len + layout.t_zero_len;
        let per_b_stride_sig = per_b_stride_hi + layout.sig_zero_len;
        let base = my_hdr + b * per_b_stride_sig + per_b_stride_hi;
        recv_r1[d_pos][base..base + layout.sig_zero_len].to_vec()
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_round1_batches<P: Params>(
    layout: &BatchLayout,
    active_ids: &[usize],
    key_share: &DistributedKeyShare<P>,
    recv_r1: &[Vec<u8>],
    rand_salt_base: u64,
    dbl_salt_base: u64,
    zero_salt_base: u64,
    sig_zero_salt_base: u64,
) -> ExtractedBatches {
    let mut masks = Vec::with_capacity(layout.try_b);
    let mut dbl_lo = Vec::with_capacity(layout.try_b);
    let mut dbl_hi = Vec::with_capacity(layout.try_b);
    let mut zeros_2f = Vec::with_capacity(layout.try_b);
    let mut zeros_sig = Vec::with_capacity(if layout.sig_zero_len > 0 {
        layout.try_b
    } else {
        0
    });
    for b in 0..layout.num_batches {
        let need = (layout.try_b - masks.len()).min(layout.per_batch);
        let mut r_dealers = Vec::with_capacity(layout.m);
        let mut dlo_dealers = Vec::with_capacity(layout.m);
        let mut dhi_dealers = Vec::with_capacity(layout.m);
        let mut z_dealers = Vec::with_capacity(layout.m);
        let mut zsig_dealers =
            Vec::with_capacity(if layout.sig_zero_len > 0 { layout.m } else { 0 });
        for (d_pos, &d_id) in active_ids.iter().enumerate() {
            let (rb, dlob, dhib, zb) = read_dealer_batch_shares(
                layout,
                d_pos,
                d_id,
                b,
                key_share,
                recv_r1,
                rand_salt_base,
                dbl_salt_base,
                zero_salt_base,
            );
            r_dealers.push(rb);
            dlo_dealers.push(dlob);
            dhi_dealers.push(dhib);
            z_dealers.push(zb);
            if layout.sig_zero_len > 0 {
                zsig_dealers.push(read_dealer_zsig_share(
                    layout,
                    d_pos,
                    d_id,
                    b,
                    key_share,
                    recv_r1,
                    sig_zero_salt_base,
                ));
            }
        }
        let r_refs: Vec<&[u8]> = r_dealers.iter().map(Vec::as_slice).collect();
        let dlo_refs: Vec<&[u8]> = dlo_dealers.iter().map(Vec::as_slice).collect();
        let dhi_refs: Vec<&[u8]> = dhi_dealers.iter().map(Vec::as_slice).collect();
        let z_refs: Vec<&[u8]> = z_dealers.iter().map(Vec::as_slice).collect();
        masks.extend(vandermonde_extract_gf256(&r_refs, need));
        dbl_lo.extend(vandermonde_extract_gf256(&dlo_refs, need));
        dbl_hi.extend(vandermonde_extract_gf256(&dhi_refs, need));
        zeros_2f.extend(vandermonde_extract_gf256(&z_refs, need));
        if layout.sig_zero_len > 0 {
            let zsig_refs: Vec<&[u8]> = zsig_dealers.iter().map(Vec::as_slice).collect();
            zeros_sig.extend(vandermonde_extract_gf256(&zsig_refs, need));
        }
    }
    (masks, dbl_lo, dbl_hi, zeros_2f, zeros_sig)
}

/// Unhappy-path 1-round per-dealer RLC attribution over aborted ephemeral Round 1 shares.
///
/// Pinpoints cheating dealers (nonzero double-sharing difference, nonzero zero-sharing, or
/// inconsistent polynomial) while recording single-recipient wire disagreements in
/// `conflicts` without ever framing an honest recipient.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn attribute_round1_dealers<E, Pk, P, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    attempt: usize,
    batch_salt_seed: &[u8; 16],
    layout: &BatchLayout,
    active_ids: &[usize],
    code_f: &RsCode,
    code_2f: &RsCode,
    code_sign: &RsCode,
    key_share: &DistributedKeyShare<P>,
    r1: &Round1Output,
    conflicts: &mut ConflictGraph,
) -> RoundFault
where
    E: Clock,
    Pk: PublicKey,
    P: Params,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let chal_d_base = hash32(
        AUDIT_CHAL_DOMAIN,
        &[
            b"r1_dealers",
            batch_salt_seed,
            &(attempt as u64).to_le_bytes(),
        ],
    );
    let chal_df = hash32(AUDIT_CHAL_DOMAIN, &[b"df", &chal_d_base]);
    let chal_dz2f = hash32(AUDIT_CHAL_DOMAIN, &[b"dz2f", &chal_d_base]);
    let chal_dzsig = hash32(AUDIT_CHAL_DOMAIN, &[b"dzsig", &chal_d_base]);
    let per_d_bytes = 32 + if layout.sig_zero_len > 0 { 16 } else { 0 };
    let mut my_dealer_rlcs = Vec::with_capacity(layout.m * per_d_bytes);

    for (d_pos, &d_id) in active_ids.iter().enumerate() {
        let mut d_f_buf = Vec::with_capacity(
            16 + layout.num_batches * (layout.mask_slot_len + layout.dbl_slot_len),
        );
        let mut d_z2f_buf =
            Vec::with_capacity(16 + layout.num_batches * (layout.dbl_slot_len + layout.t_zero_len));
        let mut d_zsig_buf = Vec::with_capacity(if layout.sig_zero_len > 0 {
            16 + layout.num_batches * layout.sig_zero_len
        } else {
            0
        });
        d_f_buf.extend_from_slice(&r1.audit_dealers[d_pos]);
        d_z2f_buf.extend_from_slice(&r1.z2f_blind_dealers[d_pos]);
        if layout.sig_zero_len > 0 {
            d_zsig_buf.extend_from_slice(&r1.zsig_blind_dealers[d_pos]);
        }
        for b in 0..layout.num_batches {
            let (rb, dlob, dhib, zb) = read_dealer_batch_shares(
                layout,
                d_pos,
                d_id,
                b,
                key_share,
                &r1.recv_r1,
                r1.rand_salt_base,
                r1.dbl_salt_base,
                r1.zero_salt_base,
            );
            d_f_buf.extend_from_slice(&rb);
            d_f_buf.extend_from_slice(&dlob);
            let mut diff = dlob;
            xor_bytes_in_place(&mut diff, &dhib);
            d_z2f_buf.extend_from_slice(&diff);
            d_z2f_buf.extend_from_slice(&zb);
            if layout.sig_zero_len > 0 {
                let zsb = read_dealer_zsig_share(
                    layout,
                    d_pos,
                    d_id,
                    b,
                    key_share,
                    &r1.recv_r1,
                    r1.sig_zero_salt_base,
                );
                d_zsig_buf.extend_from_slice(&zsb);
            }
        }
        my_dealer_rlcs.extend_from_slice(&rlc_gf256_128(&chal_df, &d_f_buf));
        my_dealer_rlcs.extend_from_slice(&rlc_gf256_128(&chal_dz2f, &d_z2f_buf));
        if layout.sig_zero_len > 0 {
            my_dealer_rlcs.extend_from_slice(&rlc_gf256_128(&chal_dzsig, &d_zsig_buf));
        }
    }

    let all_d_rlcs = match chan
        .p2p_broadcast_timed(clock, round, 93, &my_dealer_rlcs, active_ids, ROUND_TIMEOUT)
        .await
    {
        Ok(v) => v,
        Err(fault) => return fault,
    };

    let mut bad_len = Vec::new();
    for (&id, msg) in active_ids.iter().zip(&all_d_rlcs) {
        if msg.len() != my_dealer_rlcs.len() {
            bad_len.push(id);
        }
    }
    if !bad_len.is_empty() {
        return RoundFault::Blamed(bad_len);
    }

    let mut proven_cheaters = BTreeSet::new();
    let mut round_disputed_dealers = BTreeSet::new();
    for (d_pos, &d_id) in active_ids.iter().enumerate() {
        let d_off = d_pos * per_d_bytes;
        let df_refs: Vec<&[u8]> = all_d_rlcs.iter().map(|m| &m[d_off..d_off + 16]).collect();
        match code_f.decode_with_blame(&df_refs, code_f.max_correctable_errors()) {
            Ok(dec) => {
                for p in dec.cheaters {
                    conflicts.record_conflict(d_id, p);
                    round_disputed_dealers.insert(d_id);
                }
            }
            Err(_) => {
                proven_cheaters.insert(d_id);
            }
        }

        let dz2f_refs: Vec<&[u8]> = all_d_rlcs
            .iter()
            .map(|m| &m[d_off + 16..d_off + 32])
            .collect();
        match code_2f.check_and_interpolate(&dz2f_refs) {
            Ok(val) if val.as_slice() == [0u8; 16] => {}
            Ok(_) => {
                proven_cheaters.insert(d_id);
            }
            Err(_) => {
                // Only decode/blame degree-2f errors when m > 4*degree (N5f1); in N3f1
                // (m <= 4*degree), never blindly mark all dealers as disputed, or 1 Byzantine
                // receiver lying on all dealers would evict the entire honest committee.
                if layout.m > 4 * layout.degree {
                    if let Ok(dec) = code_2f.decode_with_blame(&dz2f_refs, layout.degree) {
                        if dec.secret.as_slice() != [0u8; 16] {
                            proven_cheaters.insert(d_id);
                        } else {
                            for p in dec.cheaters {
                                conflicts.record_conflict(d_id, p);
                                round_disputed_dealers.insert(d_id);
                            }
                        }
                    } else {
                        proven_cheaters.insert(d_id);
                    }
                }
            }
        }

        if layout.sig_zero_len > 0 {
            let dzs_refs: Vec<&[u8]> = all_d_rlcs
                .iter()
                .map(|m| &m[d_off + 32..d_off + 48])
                .collect();
            attribute_zsig_dealer(
                layout,
                active_ids,
                code_sign,
                d_id,
                &dzs_refs,
                conflicts,
                &mut proven_cheaters,
                &mut round_disputed_dealers,
            );
        }
    }

    conflicts.collect_proven_cheaters(layout.degree, &mut proven_cheaters);
    if !proven_cheaters.is_empty() {
        RoundFault::Blamed(proven_cheaters.into_iter().collect())
    } else if !round_disputed_dealers.is_empty()
        && round_disputed_dealers.len() <= layout.degree
        && !round_disputed_dealers.contains(&key_share.index)
        && active_ids
            .len()
            .saturating_sub(round_disputed_dealers.len())
            >= key_share.signing_threshold
    {
        for &d in &round_disputed_dealers {
            conflicts.temp_excluded_dealers.insert(d);
        }
        RoundFault::TimedOut(round_disputed_dealers.into_iter().collect())
    } else {
        RoundFault::Retry
    }
}

#[allow(clippy::too_many_arguments)]
fn attribute_zsig_dealer(
    layout: &BatchLayout,
    active_ids: &[usize],
    code_sign: &RsCode,
    d_id: usize,
    dzs_refs: &[&[u8]],
    conflicts: &mut ConflictGraph,
    proven_cheaters: &mut BTreeSet<usize>,
    round_disputed_dealers: &mut BTreeSet<usize>,
) {
    match code_sign.check_and_interpolate(dzs_refs) {
        Ok(val) if val.as_slice() == [0u8; 16] => {}
        Ok(_) => {
            proven_cheaters.insert(d_id);
        }
        Err(_) => {
            let max_e = code_sign.max_correctable_errors();
            if max_e >= layout.degree {
                // N5f1: code_sign has >= 2*f parity symbols so Berlekamp-Welch uniquely
                // decodes up to f simultaneous Byzantine receivers at ANY position 0..m.
                match code_sign.decode_with_blame(dzs_refs, max_e) {
                    Ok(dec) => {
                        if dec.secret.as_slice() != [0u8; 16] {
                            proven_cheaters.insert(d_id);
                        } else {
                            for p in dec.cheaters {
                                conflicts.record_conflict(d_id, p);
                                round_disputed_dealers.insert(d_id);
                            }
                        }
                    }
                    Err(_) => {
                        proven_cheaters.insert(d_id);
                    }
                }
            } else if layout.m > layout.d_sign + 1 {
                // Single-outlier fallback across ALL positions 0..m (including pos < d_sign).
                for skip in 0..layout.m {
                    let sub_ids: Vec<usize> = active_ids
                        .iter()
                        .enumerate()
                        .filter(|&(idx, _)| idx != skip)
                        .map(|(_, &id)| id)
                        .collect();
                    let sub_refs: Vec<&[u8]> = dzs_refs
                        .iter()
                        .enumerate()
                        .filter(|&(idx, _)| idx != skip)
                        .map(|(_, &r)| r)
                        .collect();
                    if let Ok(sub_code) = RsCode::new(&sub_ids, layout.d_sign)
                        && let Ok(val) = sub_code.check_and_interpolate(&sub_refs)
                    {
                        if val.as_slice() != [0u8; 16] {
                            proven_cheaters.insert(d_id);
                        } else {
                            conflicts.record_conflict(d_id, active_ids[skip]);
                            round_disputed_dealers.insert(d_id);
                        }
                        break;
                    }
                }
            }
        }
    }
}
