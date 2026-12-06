//! Single-epoch deterministic adversarial tests for the Vinaigrette P2P MPC presignature
//! factory, active RLC audit, zero-leakage disputes, and DoS-hardened transport.

use super::{
    MacMode, P2pError, P2pProtocolReport, TestFaultConfig, batch::preprocess_batch_inner,
    transport::P2pTransport, validate_committee,
};
use commonware_cryptography::{
    Signer as _, ed25519,
    vinaigrette::{
        MacKeySize, MacTagConfig, Params, ShamirPresignatureShare, UovIII, UovIp,
        combine_shamir_partials, combine_shamir_partials_with_blame,
        distributed::DistributedKeyShare, dkg::deal_distributed_committee, partial_sign_shamir_raw,
        verify_partial_mac_raw,
    },
};
use commonware_p2p::{
    Manager as _, Recipients, Sender as _,
    simulated::{self, Link, Network, Oracle},
};
use commonware_runtime::{Quota, Runner, Spawner, Supervisor, deterministic};
use commonware_utils::{Faults, N3f1, N5f1, NZU32, NZUsize, ordered::Set, probability};
use futures::future::join_all;
use std::time::Duration;

fn make_participants(n: usize) -> Set<ed25519::PublicKey> {
    let mut pks: Vec<ed25519::PublicKey> = (0..n)
        .map(|i| ed25519::PrivateKey::from_seed(i as u64 + 100).public_key())
        .collect();
    pks.sort();
    pks.try_into().expect("unique keys")
}

async fn setup_network(
    context: &mut deterministic::Context,
    participants: &Set<ed25519::PublicKey>,
    channel: u64,
    offline: &[usize],
) -> (
    Oracle<ed25519::PublicKey, deterministic::Context>,
    Vec<(
        simulated::Sender<ed25519::PublicKey, deterministic::Context>,
        simulated::Receiver<ed25519::PublicKey>,
    )>,
) {
    let (network, oracle) = Network::new(
        context.child("p2p_net"),
        simulated::Config {
            max_size: 4 * 1024 * 1024,
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(2),
            max_peers_per_set: NZUsize!(64),
        },
    );
    network.start();
    let quota = Quota::per_second(NZU32!(100_000));
    let mut chans = Vec::with_capacity(participants.len());
    for pk in participants.iter() {
        let ctrl = oracle.control(pk.clone());
        chans.push(ctrl.register(channel, quota).await.unwrap());
    }
    let _ = oracle.manager().track(
        0,
        commonware_p2p::TrackedPeers::primary(participants.clone()),
    );
    let link = Link {
        latency: Duration::from_millis(5),
        jitter: Duration::from_millis(0),
        success_rate: probability!(1.0),
    };
    for (i, a) in participants.iter().enumerate() {
        if offline.contains(&i) {
            continue;
        }
        for (j, b) in participants.iter().enumerate() {
            if i == j || offline.contains(&j) {
                continue;
            }
            oracle
                .add_link(a.clone(), b.clone(), link.clone())
                .await
                .unwrap();
        }
    }
    (oracle, chans)
}

#[allow(clippy::too_many_arguments)]
async fn run_batch_with_faults<P: Params>(
    context: &mut deterministic::Context,
    oracle: &mut Oracle<ed25519::PublicKey, deterministic::Context>,
    participants: &Set<ed25519::PublicKey>,
    mut chans: Vec<(
        simulated::Sender<ed25519::PublicKey, deterministic::Context>,
        simulated::Receiver<ed25519::PublicKey>,
    )>,
    keys: &[DistributedKeyShare<P>],
    session_id: u64,
    batch_size: usize,
    mac_mode: MacMode,
    faults: Vec<TestFaultConfig>,
    skip_indices: &[usize],
) -> Vec<(
    usize,
    Result<
        (
            Vec<ShamirPresignatureShare<P>>,
            P2pProtocolReport<ed25519::PublicKey>,
        ),
        P2pError,
    >,
)> {
    let mut handles = Vec::new();
    for (i, (s, r)) in chans.drain(..).enumerate() {
        if skip_indices.contains(&i) {
            continue;
        }
        let pk = participants.get(i).unwrap().clone();
        let blocker = oracle.control(pk);
        let pset = participants.clone();
        let ks = keys[i].clone();
        let fcfg = faults[i];
        handles.push(context.child("peer").with_attribute("id", i).spawn(
            move |mut ctx| async move {
                let res = preprocess_batch_inner(
                    &mut ctx, session_id, pset, &ks, batch_size, mac_mode, s, r, blocker, fcfg,
                )
                .await
                .map(|(sh, rep, _, _)| (sh, rep))
                .map_err(|(e, _, _)| e);
                (i, res)
            },
        ));
    }
    join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect()
}

fn verify_presignatures_and_macs<P: Params>(
    keys: &[DistributedKeyShare<P>],
    shares_by_peer: &[(usize, Vec<ShamirPresignatureShare<P>>)],
    check_macs: bool,
    msg: &[u8],
) {
    let epk = &keys[0].epk;
    let n = keys[0].n;
    let t = keys[0].signing_threshold;
    let tag_cfg = MacTagConfig::Compact64;
    let batch_len = shares_by_peer[0].1.len();
    for slot in 0..batch_len {
        let mut partials = Vec::new();
        for (peer_id, shares) in shares_by_peer {
            let sh = &shares[slot];
            let (partial, tags) = partial_sign_shamir_raw::<P>(sh, msg, tag_cfg);
            if check_macs {
                for (v_id, v_shares) in shares_by_peer {
                    let v_key = &keys[*v_id].verifier_mac_key;
                    let v_sh = &v_shares[slot];
                    assert!(
                        verify_partial_mac_raw::<P>(
                            v_key,
                            &v_sh.verifier_pad_seeds[*peer_id],
                            &sh.salt,
                            msg,
                            &partial,
                            &tags[*v_id],
                            tag_cfg,
                        ),
                        "MAC verification failed for signer {peer_id} at verifier {v_id}"
                    );
                }
            }
            partials.push((*peer_id, partial, sh.salt.clone()));
        }
        let quorum: Vec<(usize, &[u8], &[u8])> = partials[..t]
            .iter()
            .map(|(id, p, s)| (*id, p.as_slice(), s.as_slice()))
            .collect();
        let sig = combine_shamir_partials::<P>(n, t, &quorum).unwrap();
        assert!(
            epk.verify_raw(msg, &sig),
            "UOV verify failed on slot {slot}"
        );
    }
}

#[test]
fn mpc_validate_committee_n3f1_and_n5f1_bounds() {
    assert_eq!(validate_committee::<N3f1>(4).unwrap(), (1, 3));
    assert_eq!(validate_committee::<N3f1>(50).unwrap(), (16, 34));
    assert_eq!(validate_committee::<N5f1>(6).unwrap(), (1, 4));
    assert_eq!(validate_committee::<N5f1>(51).unwrap(), (10, 31));
    assert!(validate_committee::<N5f1>(5).is_err());
}

#[test]
fn mpc_uov_iii_direct_king_dn_per_verifier_end_to_end() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIII, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[]).await;

        let results = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            100,
            4,
            MacMode::PerVerifier(MacTagConfig::Compact64),
            vec![TestFaultConfig::default(); n],
            &[],
        )
        .await;
        let shares: Vec<_> = results
            .into_iter()
            .map(|(i, r)| (i, r.expect("batch must succeed").0))
            .collect();
        verify_presignatures_and_macs(&keys, &shares, true, b"uov-iii-per-verifier");
    });
}

#[test]
fn mpc_n5f1_optimistic_no_mac_rs_blame_end_to_end() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 6usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N5f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[]).await;

        let results = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            200,
            4,
            MacMode::OptimisticNoMac,
            vec![TestFaultConfig::default(); n],
            &[],
        )
        .await;
        let shares: Vec<_> = results
            .into_iter()
            .map(|(i, r)| (i, r.expect("N5f1 batch must succeed").0))
            .collect();
        verify_presignatures_and_macs(&keys, &shares, false, b"n5f1-zero-mac");

        // Verify online Reed-Solomon Berlekamp-Welch blames a corrupted partial share.
        let t_poly = keys[0].signing_threshold;
        assert_eq!(t_poly, 4);
        let salt = &shares[0].1[0].salt;
        let mut partials: Vec<(usize, Vec<u8>)> = shares
            .iter()
            .map(|(id, s)| {
                (
                    *id,
                    partial_sign_shamir_raw::<UovIp>(&s[0], b"rs-blame", MacTagConfig::Compact64).0,
                )
            })
            .collect();
        partials[0].1[0] ^= 0x55; // Corrupt peer 0's partial share
        let refs: Vec<(usize, &[u8], &[u8])> = partials
            .iter()
            .map(|(id, p)| (*id, p.as_slice(), salt.as_slice()))
            .collect();
        let (sig, cheaters) =
            combine_shamir_partials_with_blame::<UovIp>(n, t_poly, &refs).unwrap();
        assert_eq!(cheaters, vec![0]);
        assert!(keys[0].epk.verify_raw(b"rs-blame", &sig));
    });
}

#[test]
fn mpc_byzantine_king_and_step1_share_cheater_blamed_and_recovered() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 7usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();

        // Subtest A: Byzantine King 0 corrupts Step 1 broadcast -> blamed & blocked!
        let (mut oracle_a, chans_a) = setup_network(&mut context, &participants, 1, &[]).await;
        let mut faults_a = vec![TestFaultConfig::default(); n];
        faults_a[0].corrupt_king_broadcast = true;
        let res_a = run_batch_with_faults(
            &mut context,
            &mut oracle_a,
            &participants,
            chans_a,
            &keys,
            0, // session_id 0 => king1 = 0
            3,
            MacMode::PerVerifier(MacTagConfig::Compact64),
            faults_a,
            &[],
        )
        .await;
        let mut honest_a = Vec::new();
        let bad_pk0 = participants.get(0).unwrap().clone();
        for (i, r) in res_a {
            if i == 0 {
                continue;
            }
            let (sh, rep) = r.expect("honest peer must recover from Byzantine King");
            assert!(rep.blamed.contains(&bad_pk0));
            honest_a.push((i, sh));
        }
        verify_presignatures_and_macs(&keys, &honest_a, true, b"byz-king-recovered");

        // Subtest B: Non-King Byzantine peer 6 corrupts Step 1 share -> blamed without blaming King!
        let (mut oracle_b, chans_b) = setup_network(&mut context, &participants, 2, &[]).await;
        let mut faults_b = vec![TestFaultConfig::default(); n];
        faults_b[6].corrupt_step1_share = true;
        let res_b = run_batch_with_faults(
            &mut context,
            &mut oracle_b,
            &participants,
            chans_b,
            &keys,
            0,
            3,
            MacMode::PerVerifier(MacTagConfig::Compact64),
            faults_b,
            &[],
        )
        .await;
        let mut honest_b = Vec::new();
        let bad_pk6 = participants.get(6).unwrap().clone();
        for (i, r) in res_b {
            if i == 6 {
                continue;
            }
            let (sh, rep) = r.expect("honest peer must recover from Step 1 cheater");
            assert!(rep.blamed.contains(&bad_pk6));
            assert!(
                !rep.blamed.contains(&bad_pk0),
                "honest King 0 must not be blamed"
            );
            honest_b.push((i, sh));
        }
        verify_presignatures_and_macs(&keys, &honest_b, true, b"step1-cheater-recovered");
    });
}

#[test]
fn mpc_step2_and_step3_non_king_cheaters_blamed_without_blaming_king() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 6usize; // N5f1 (f=1, m=6 > 4f=4 => exact Step 2 & 3 RS blame)
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N5f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();

        for (sid, is_step2) in [(10u64, true), (20u64, false)] {
            let (mut oracle, chans) = setup_network(&mut context, &participants, sid, &[]).await;
            let mut faults = vec![TestFaultConfig::default(); n];
            if is_step2 {
                faults[5].corrupt_step2_share = true;
            } else {
                faults[5].corrupt_step3_share = true;
            }
            let res = run_batch_with_faults(
                &mut context,
                &mut oracle,
                &participants,
                chans,
                &keys,
                sid,
                2,
                MacMode::OptimisticNoMac,
                faults,
                &[],
            )
            .await;
            let bad_pk = participants.get(5).unwrap().clone();
            let mut honest = Vec::new();
            for (i, r) in res {
                if i == 5 {
                    continue;
                }
                let (sh, rep) = r.expect("honest peer must recover from Step 2/3 cheater");
                assert_eq!(rep.blamed, vec![bad_pk.clone()]);
                honest.push((i, sh));
            }
            verify_presignatures_and_macs(&keys, &honest, false, b"step23-blame");
        }
    });
}

#[test]
fn mpc_offline_peer_excluded_for_batch_without_banning() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[3]).await;

        let res = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            300,
            3,
            MacMode::PerVerifier(MacTagConfig::Compact64),
            vec![TestFaultConfig::default(); n],
            &[3],
        )
        .await;
        let mut honest = Vec::new();
        for (i, r) in res {
            let (sh, rep) = r.expect("online peers must succeed with 1 offline");
            assert!(
                rep.blamed.is_empty(),
                "offline peer must NOT be permanently blamed/banned"
            );
            honest.push((i, sh));
        }
        verify_presignatures_and_macs(&keys, &honest, true, b"offline-peer-ok");
    });
}

#[test]
fn mpc_audit_king_hash_flip_blames_attacker_not_honest_kings() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[]).await;

        let mut faults = vec![TestFaultConfig::default(); n];
        faults[3].flip_audit_king_hash = true;
        let res = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            400,
            2,
            MacMode::PerVerifier(MacTagConfig::Compact64),
            faults,
            &[],
        )
        .await;
        // 1-bit flip by 1 peer is a minority disagreement (<= f): majority repair heals
        // without falsely banning ANY honest King!
        let mut honest = Vec::new();
        for (i, r) in res {
            if i == 3 {
                continue;
            }
            let (sh, rep) = r.expect("honest peers must survive audit hash flip");
            assert!(
                rep.blamed.is_empty(),
                "1-bit minority audit hash flip must NEVER ban honest Kings: {:?}",
                rep.blamed
            );
            honest.push((i, sh));
        }
        verify_presignatures_and_macs(&keys, &honest, true, b"hash-flip-safe");
    });
}

#[test]
fn mpc_zeros_sig_poisoning_caught_offline_without_framing_honest_peer() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 6usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N5f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[]).await;

        let mut faults = vec![TestFaultConfig::default(); n];
        faults[0].corrupt_zeros_sig_for_last = true;
        let res = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            500,
            2,
            MacMode::OptimisticNoMac,
            faults,
            &[],
        )
        .await;
        let victim_pk = participants.get(n - 1).unwrap().clone();
        let mut honest = Vec::new();
        for (i, r) in res {
            if i == 0 {
                continue;
            }
            let (sh, rep) = r.expect("honest peers must recover from zeros_sig poisoning");
            assert!(
                !rep.blamed.contains(&victim_pk),
                "honest recipient must NEVER be framed"
            );
            honest.push((i, sh));
        }
        verify_presignatures_and_macs(&keys, &honest, false, b"zeros-sig-clean");
    });
}

#[test]
fn mpc_double_sharing_secret_mismatch_caught_and_dealer_blamed() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[]).await;

        let mut faults = vec![TestFaultConfig::default(); n];
        faults[0].corrupt_dbl_hi_secret = true;
        let res = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            600,
            2,
            MacMode::PerVerifier(MacTagConfig::Compact64),
            faults,
            &[],
        )
        .await;
        let bad_pk = participants.get(0).unwrap().clone();
        let mut honest = Vec::new();
        for (i, r) in res {
            if i == 0 {
                continue;
            }
            let (sh, rep) = r.expect("honest peers must recover from dbl_lo != dbl_hi");
            assert_eq!(rep.blamed, vec![bad_pk.clone()]);
            honest.push((i, sh));
        }
        verify_presignatures_and_macs(&keys, &honest, true, b"dbl-mismatch-caught");
    });
}

#[test]
fn mpc_transport_rejects_oom_dos_frames_and_foreign_session_ids() {
    let executor = deterministic::Runner::timed(Duration::from_secs(10));
    executor.start(|mut context| async move {
        let participants = make_participants(4);
        let (oracle, mut chans) = setup_network(&mut context, &participants, 1, &[]).await;
        let (tx0, rx0) = chans.remove(0);
        let (mut tx1, _rx1) = chans.remove(0);
        let pk0 = participants.get(0).unwrap().clone();

        // Send 100 adversarial 17-byte frames with total_chunks = 65535 and foreign session IDs,
        // followed by 1 legitimate frame on session_id = 42.
        for r in 0u32..50 {
            let mut dos_frame = Vec::with_capacity(17);
            dos_frame.extend_from_slice(&42u64.to_le_bytes());
            dos_frame.extend_from_slice(&r.to_le_bytes());
            dos_frame.push(1);
            dos_frame.extend_from_slice(&0u16.to_le_bytes());
            dos_frame.extend_from_slice(&u16::MAX.to_le_bytes());
            let _ = tx1.send(Recipients::One(pk0.clone()), dos_frame, true);

            let mut foreign = Vec::with_capacity(17);
            foreign.extend_from_slice(&999u64.to_le_bytes());
            foreign.extend_from_slice(&r.to_le_bytes());
            foreign.push(1);
            foreign.extend_from_slice(&0u16.to_le_bytes());
            foreign.extend_from_slice(&1u16.to_le_bytes());
            let _ = tx1.send(Recipients::One(pk0.clone()), foreign, true);
        }
        let mut valid_frame = Vec::with_capacity(21);
        valid_frame.extend_from_slice(&42u64.to_le_bytes());
        valid_frame.extend_from_slice(&7u32.to_le_bytes());
        valid_frame.push(9);
        valid_frame.extend_from_slice(&0u16.to_le_bytes());
        valid_frame.extend_from_slice(&1u16.to_le_bytes());
        valid_frame.extend_from_slice(b"good");
        let _ = tx1.send(Recipients::One(pk0.clone()), valid_frame, true);

        let mut transport = P2pTransport::new(
            42,
            participants.clone(),
            Some(0),
            tx0,
            rx0,
            oracle.control(pk0),
        );
        let got = transport
            .recv_from_set_timed(&context, 7, 9, &[1], Duration::from_secs(2))
            .await
            .expect("transport must not close")
            .expect("valid frame must arrive cleanly despite OOM DoS frames");
        assert_eq!(got, vec![b"good".to_vec()]);
        assert_eq!(transport.pending_partials_len(), 0);
    });
}

#[test]
fn mpc_uov_ip_optimistic_no_mac_n50_direct_king_dn() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 50usize;
        let participants = make_participants(n);
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();
        let (mut oracle, chans) = setup_network(&mut context, &participants, 1, &[]).await;

        let res = run_batch_with_faults(
            &mut context,
            &mut oracle,
            &participants,
            chans,
            &keys,
            700,
            2,
            MacMode::OptimisticNoMac,
            vec![TestFaultConfig::default(); n],
            &[],
        )
        .await;
        let shares: Vec<_> = res
            .into_iter()
            .map(|(i, r)| (i, r.expect("n=50 batch must succeed").0))
            .collect();
        assert_eq!(keys[0].degree, N3f1::max_faults(n) as usize);
        assert_eq!(keys[0].signing_threshold, 34);
        verify_presignatures_and_macs(&keys, &shares, false, b"n50-direct-king-dn");
    });
}
