//! PRG-seeded Shamir + Vandermonde extraction, pairwise PRG seed setup, and commit-reveal
//! helpers over [`P2pTransport`].

use super::{
    PRG_RAND_DOMAIN, PRG_ZERO_DOMAIN, ROUND_TIMEOUT, RoundFault, hash32, transport::P2pTransport,
};
use commonware_cryptography::{
    PublicKey,
    vinaigrette::distributed::{
        prg_expand, prg_shamir_deal_random_gf256, prg_shamir_deal_zero_gf256,
        vandermonde_extract_gf256,
    },
};
use commonware_p2p::{Blocker, Receiver, Sender};
use commonware_runtime::Clock;
use rand_core::CryptoRng;

/// Generates `count` uniform independent degree-`degree` sharings of length `len` using
/// PRG-seeded Shamir + Vandermonde extraction (`O(1)` per validator in `n`).
///
/// Uses separate `transport_ids` (global P2P participant indices) and `eval_ids` (Shamir
/// evaluation-point indices, which also index `pair_seeds`).
#[allow(clippy::too_many_arguments)]
pub async fn p2p_prg_random_batch_mapped<E, Pk, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    salt_base: u64,
    my_pos: usize,
    pair_seeds: &[[u8; 16]],
    transport_ids: &[usize],
    eval_ids: &[usize],
    degree: usize,
    len: usize,
    count: usize,
) -> Result<Vec<Vec<u8>>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    if count == 0 || len == 0 {
        return Ok(vec![Vec::new(); count]);
    }
    let m = transport_ids.len();
    let per_batch = (m - 2 * degree).max(1);
    let num_batches = count.div_ceil(per_batch);

    let active_seeds: Vec<[u8; 16]> = eval_ids.iter().map(|&id| pair_seeds[id]).collect();
    let mut send_to: Vec<(usize, Vec<u8>)> = transport_ids[degree..]
        .iter()
        .map(|&id| (id, Vec::with_capacity(num_batches * len)))
        .collect();

    for b in 0..num_batches {
        let mut sec_seed = [0u8; 16];
        context.fill_bytes(&mut sec_seed);
        let (_, wire) = prg_shamir_deal_random_gf256(
            PRG_RAND_DOMAIN,
            &sec_seed,
            &active_seeds,
            salt_base + b as u64,
            len,
            degree,
            eval_ids,
        );
        for (dst, w) in send_to.iter_mut().zip(&wire[degree..]) {
            dst.1.extend_from_slice(w);
        }
    }

    let expect_from: &[usize] = if my_pos < degree { &[] } else { transport_ids };
    let received = chan
        .p2p_sparse_exchange_timed(context, round, tag, &send_to, expect_from, ROUND_TIMEOUT)
        .await?;
    let expected_len = num_batches * len;
    if my_pos >= degree {
        let mut bad = Vec::new();
        for (&t_id, msg) in transport_ids.iter().zip(&received) {
            if msg.len() != expected_len {
                bad.push(t_id);
            }
        }
        if !bad.is_empty() {
            return Err(RoundFault::Blamed(bad));
        }
    }

    let mut out = Vec::with_capacity(count);
    for b in 0..num_batches {
        let need = (count - out.len()).min(per_batch);
        let mut dealer_shares = Vec::with_capacity(m);
        for (d_pos, &e_id) in eval_ids.iter().enumerate() {
            if my_pos < degree {
                dealer_shares.push(prg_expand(
                    PRG_RAND_DOMAIN,
                    &pair_seeds[e_id],
                    salt_base + b as u64,
                    len,
                ));
            } else {
                let off = b * len;
                dealer_shares.push(received[d_pos][off..off + len].to_vec());
            }
        }
        let refs: Vec<&[u8]> = dealer_shares.iter().map(Vec::as_slice).collect();
        out.extend(vandermonde_extract_gf256(&refs, need));
    }
    Ok(out)
}

/// Generates `count` uniform independent `[0]_{2f}` zero-sharings of length `len` via
/// PRG-seeded Shamir + Vandermonde extraction (`O(1)` per validator in `n`).
#[allow(clippy::too_many_arguments)]
pub async fn p2p_prg_zero_share_batch_mapped<E, Pk, S, R, B>(
    clock: &E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    salt_base: u64,
    my_pos: usize,
    pair_seeds: &[[u8; 16]],
    transport_ids: &[usize],
    eval_ids: &[usize],
    degree: usize,
    len: usize,
    count: usize,
) -> Result<Vec<Vec<u8>>, RoundFault>
where
    E: Clock,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    if count == 0 || len == 0 {
        return Ok(vec![Vec::new(); count]);
    }
    let m = transport_ids.len();
    let deg_hi = 2 * degree;
    let per_batch = (m - deg_hi).max(1);
    let num_batches = count.div_ceil(per_batch);

    let active_seeds: Vec<[u8; 16]> = eval_ids.iter().map(|&id| pair_seeds[id]).collect();
    let mut send_to: Vec<(usize, Vec<u8>)> = transport_ids[deg_hi..]
        .iter()
        .map(|&id| (id, Vec::with_capacity(num_batches * len)))
        .collect();

    for b in 0..num_batches {
        let (_, wire) = prg_shamir_deal_zero_gf256(
            PRG_ZERO_DOMAIN,
            &active_seeds,
            salt_base + b as u64,
            len,
            deg_hi,
            eval_ids,
        );
        for (dst, w) in send_to.iter_mut().zip(&wire[deg_hi..]) {
            dst.1.extend_from_slice(w);
        }
    }

    let expect_from: &[usize] = if my_pos < deg_hi { &[] } else { transport_ids };
    let received = chan
        .p2p_sparse_exchange_timed(clock, round, tag, &send_to, expect_from, ROUND_TIMEOUT)
        .await?;
    let expected_len = num_batches * len;
    if my_pos >= deg_hi {
        let mut bad = Vec::new();
        for (&t_id, msg) in transport_ids.iter().zip(&received) {
            if msg.len() != expected_len {
                bad.push(t_id);
            }
        }
        if !bad.is_empty() {
            return Err(RoundFault::Blamed(bad));
        }
    }

    let mut out = Vec::with_capacity(count);
    for b in 0..num_batches {
        let need = (count - out.len()).min(per_batch);
        let mut dealer_shares = Vec::with_capacity(m);
        for (d_pos, &e_id) in eval_ids.iter().enumerate() {
            if my_pos < deg_hi {
                dealer_shares.push(prg_expand(
                    PRG_ZERO_DOMAIN,
                    &pair_seeds[e_id],
                    salt_base + b as u64,
                    len,
                ));
            } else {
                let off = b * len;
                dealer_shares.push(received[d_pos][off..off + len].to_vec());
            }
        }
        let refs: Vec<&[u8]> = dealer_shares.iter().map(Vec::as_slice).collect();
        out.extend(vandermonde_extract_gf256(&refs, need));
    }
    Ok(out)
}

/// Pairwise symmetric 16-byte PRG seed setup over authenticated P2P channels.
#[allow(clippy::too_many_arguments)]
pub async fn p2p_setup_pair_seeds<E, Pk, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round: u32,
    tag: u8,
    n: usize,
    my_id: usize,
    active_ids: &[usize],
) -> Result<Vec<[u8; 16]>, RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut seeds = vec![[0u8; 16]; n];
    context.fill_bytes(&mut seeds[my_id]);
    let mut send_to = Vec::new();
    let mut expect_from = Vec::new();
    for &peer in active_ids {
        if peer > my_id {
            let mut s = [0u8; 16];
            context.fill_bytes(&mut s);
            seeds[peer] = s;
            send_to.push((peer, s.to_vec()));
        } else if peer < my_id {
            expect_from.push(peer);
        }
    }
    let received = chan
        .p2p_sparse_exchange_timed(context, round, tag, &send_to, &expect_from, ROUND_TIMEOUT)
        .await?;
    let mut bad = Vec::new();
    for (&peer, msg) in expect_from.iter().zip(received) {
        if msg.len() == 16 {
            seeds[peer].copy_from_slice(&msg);
        } else {
            bad.push(peer);
        }
    }
    if !bad.is_empty() {
        return Err(RoundFault::Blamed(bad));
    }
    Ok(seeds)
}

/// Commit-reveal a 16-byte joint public seed across `active_ids`.
#[allow(clippy::too_many_arguments)]
pub async fn p2p_commit_reveal_seed16<E, Pk, S, R, B>(
    context: &mut E,
    chan: &mut P2pTransport<Pk, S, R, B>,
    round_base: u32,
    tag_base: u8,
    domain: &[u8],
    my_id: usize,
    active_ids: &[usize],
) -> Result<[u8; 16], RoundFault>
where
    E: Clock + CryptoRng,
    Pk: PublicKey,
    S: Sender<PublicKey = Pk>,
    R: Receiver<PublicKey = Pk>,
    B: Blocker<PublicKey = Pk>,
{
    let mut my_seed = [0u8; 16];
    context.fill_bytes(&mut my_seed);
    let my_commit = hash32(domain, &[&(my_id as u32).to_le_bytes(), &my_seed]);
    let commits = chan
        .p2p_broadcast_timed(
            context,
            round_base,
            tag_base,
            &my_commit,
            active_ids,
            ROUND_TIMEOUT,
        )
        .await?;
    let reveals = chan
        .p2p_broadcast_timed(
            context,
            round_base + 1,
            tag_base + 1,
            &my_seed,
            active_ids,
            ROUND_TIMEOUT,
        )
        .await?;
    let mut bad = Vec::new();
    let mut combined = [0u8; 16];
    for ((&id, c), r) in active_ids.iter().zip(&commits).zip(&reveals) {
        if r.len() != 16 || c.len() != 32 {
            bad.push(id);
            continue;
        }
        let expected = hash32(domain, &[&(id as u32).to_le_bytes(), r]);
        if expected.as_slice() != c.as_slice() {
            bad.push(id);
            continue;
        }
        for (dst, &b) in combined.iter_mut().zip(r.iter()) {
            *dst ^= b;
        }
    }
    if !bad.is_empty() {
        return Err(RoundFault::Blamed(bad));
    }
    Ok(combined)
}
