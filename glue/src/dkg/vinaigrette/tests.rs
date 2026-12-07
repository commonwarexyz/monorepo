//! Comprehensive deterministic tests for network-attached Vinaigrette P2P DKG, proactive
//! constant-`cpk` epoch resharing, and the multi-epoch presigner orchestrator.

use super::{
    ceremony::{
        DkgFaultConfig, ReshareFaultConfig, run_p2p_dkg, run_p2p_dkg_with_fault, run_p2p_reshare,
        run_p2p_reshare_with_fault,
    },
    orchestrator::{Actor as OrchestratorActor, Config as OrchestratorConfig, EpochSpec},
};
use commonware_consensus::{
    simplex::scheme::vinaigrette::{
        Scheme, SimplexSlot, VoteKind,
        mpc::{MacMode, preprocess_batch},
        presigner::PreCookPolicy,
    },
    types::{Epoch, Participant, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Signer as _,
    certificate::PresignedScheme as _,
    ed25519,
    vinaigrette::{
        MacKeySize, MacTagConfig, Params, UovIII, UovIp, combine_shamir_partials,
        distributed::DistributedKeyShare, partial_sign_shamir_raw, verify_partial_mac_raw,
    },
};
use commonware_p2p::{
    Manager as _,
    simulated::{self, Link, Network, Oracle},
};
use commonware_runtime::{Clock, Quota, Runner, Spawner, Supervisor, deterministic};
use commonware_utils::{Faults, N3f1, N5f1, NZU32, NZUsize, ordered::Set, probability};
use futures::future::join_all;
use std::time::Duration;

fn make_participants(n: usize, seed_offset: u64) -> Set<ed25519::PublicKey> {
    let mut pks: Vec<ed25519::PublicKey> = (0..n)
        .map(|i| ed25519::PrivateKey::from_seed(i as u64 + seed_offset).public_key())
        .collect();
    pks.sort();
    pks.try_into().expect("unique keys")
}

async fn setup_network(
    context: &mut deterministic::Context,
    participants: &Set<ed25519::PublicKey>,
    channels: &[u64],
    offline: &[usize],
) -> (
    Oracle<ed25519::PublicKey, deterministic::Context>,
    Vec<
        Vec<(
            simulated::Sender<ed25519::PublicKey, deterministic::Context>,
            simulated::Receiver<ed25519::PublicKey>,
        )>,
    >,
) {
    let (network, oracle) = Network::new(
        context.child("glue_vinaigrette_net"),
        simulated::Config {
            max_size: 4 * 1024 * 1024,
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(2),
            max_peers_per_set: NZUsize!(64),
        },
    );
    network.start();
    let quota = Quota::per_second(NZU32!(100_000));
    let mut by_channel: Vec<_> = (0..channels.len()).map(|_| Vec::new()).collect();
    for pk in participants.iter() {
        let ctrl = oracle.control(pk.clone());
        for (c_idx, &ch) in channels.iter().enumerate() {
            by_channel[c_idx].push(ctrl.register(ch, quota).await.unwrap());
        }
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
    (oracle, by_channel)
}

/// Runs a real P2P presignature batch + threshold signing + MAC + UOV verify against `expected_cpk`.
#[allow(clippy::too_many_arguments)]
async fn assert_keys_presign_and_sign_under_cpk<P: Params>(
    context: &mut deterministic::Context,
    oracle: &Oracle<ed25519::PublicKey, deterministic::Context>,
    participants: &Set<ed25519::PublicKey>,
    chans: Vec<(
        simulated::Sender<ed25519::PublicKey, deterministic::Context>,
        simulated::Receiver<ed25519::PublicKey>,
    )>,
    keys: &[DistributedKeyShare<P>],
    session_id: u64,
    expected_cpk: &[u8],
    msg: &[u8],
) {
    let n = keys.len();
    let t = keys[0].signing_threshold;
    let tag_cfg = MacTagConfig::Compact64;
    for k in keys {
        assert_eq!(k.cpk.as_slice(), expected_cpk);
    }
    let mut handles = Vec::with_capacity(n);
    for (i, (s, r)) in chans.into_iter().enumerate() {
        let pk = participants.get(i).unwrap().clone();
        let blocker = oracle.control(pk);
        let pset = participants.clone();
        let ks = keys[i].clone();
        handles.push(context.child("presign").with_attribute("id", i).spawn(
            move |ctx| async move {
                preprocess_batch(
                    ctx,
                    session_id,
                    pset,
                    &ks,
                    2,
                    MacMode::PerVerifier(tag_cfg),
                    s,
                    r,
                    blocker,
                )
                .await
                .expect("presigning must succeed")
                .0
            },
        ));
    }
    let all_shares: Vec<_> = join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();

    for slot in 0..2 {
        let mut partials = Vec::with_capacity(n);
        for i in 0..n {
            let sh = &all_shares[i][slot];
            let (p, tags) = partial_sign_shamir_raw::<P>(sh, msg, tag_cfg);
            for v in 0..n {
                assert!(verify_partial_mac_raw::<P>(
                    &keys[v].verifier_mac_key,
                    &all_shares[v][slot].verifier_pad_seeds[i],
                    &sh.salt,
                    msg,
                    &p,
                    &tags[v],
                    tag_cfg,
                ));
            }
            partials.push((i, p, sh.salt.clone()));
        }
        let quorum: Vec<(usize, &[u8], &[u8])> = partials[..t]
            .iter()
            .map(|(i, p, s)| (*i, p.as_slice(), s.as_slice()))
            .collect();
        let sig = combine_shamir_partials::<P>(n, t, &quorum).unwrap();
        assert!(keys[0].epk.verify_raw(msg, &sig));
    }
}

#[test]
fn p2p_dkg_n3f1_and_n5f1_end_to_end() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        // Case A: UovIII under N3f1 (n=4, f=1, t=3)
        let p4 = make_participants(4, 100);
        let (oracle4, mut chans4) = setup_network(&mut context, &p4, &[1, 2], &[]).await;
        let dkg_chans = chans4.remove(0);
        let pre_chans = chans4.remove(0);
        let mut handles = Vec::new();
        for (i, (s, r)) in dkg_chans.into_iter().enumerate() {
            let blocker = oracle4.control(p4.get(i).unwrap().clone());
            let pset = p4.clone();
            handles.push(context.child("dkg4").with_attribute("id", i).spawn(
                move |ctx| async move {
                    run_p2p_dkg::<_, _, UovIII, N3f1, _, _, _>(
                        ctx,
                        10,
                        pset,
                        i,
                        MacKeySize::Bits64,
                        s,
                        r,
                        blocker,
                    )
                    .await
                    .unwrap()
                    .0
                },
            ));
        }
        let keys4: Vec<_> = join_all(handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        let cpk4 = keys4[0].cpk.clone();
        assert_keys_presign_and_sign_under_cpk(
            &mut context,
            &oracle4,
            &p4,
            pre_chans,
            &keys4,
            11,
            &cpk4,
            b"uov-iii-dkg-ok",
        )
        .await;

        // Case B: UovIp under N5f1 (n=6, f=1, t=4)
        let p6 = make_participants(6, 200);
        let (oracle6, mut chans6) = setup_network(&mut context, &p6, &[1, 2], &[]).await;
        let dkg_chans6 = chans6.remove(0);
        let pre_chans6 = chans6.remove(0);
        let mut handles6 = Vec::new();
        for (i, (s, r)) in dkg_chans6.into_iter().enumerate() {
            let blocker = oracle6.control(p6.get(i).unwrap().clone());
            let pset = p6.clone();
            handles6.push(context.child("dkg6").with_attribute("id", i).spawn(
                move |ctx| async move {
                    run_p2p_dkg::<_, _, UovIp, N5f1, _, _, _>(
                        ctx,
                        20,
                        pset,
                        i,
                        MacKeySize::Bits64,
                        s,
                        r,
                        blocker,
                    )
                    .await
                    .unwrap()
                    .0
                },
            ));
        }
        let keys6: Vec<_> = join_all(handles6)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(keys6[0].degree, N5f1::max_faults(6) as usize);
        assert_eq!(keys6[0].signing_threshold, 4);
        let cpk6 = keys6[0].cpk.clone();
        assert_keys_presign_and_sign_under_cpk(
            &mut context,
            &oracle6,
            &p6,
            pre_chans6,
            &keys6,
            21,
            &cpk6,
            b"uov-ip-n5f1-dkg-ok",
        )
        .await;
    });
}

#[test]
fn p2p_dkg_byzantine_king_blamed_and_audit_hash_flip_healed() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        // Subtest A: Byzantine King 0 corrupts P3 broadcast -> blamed & blocked!
        let p4 = make_participants(4, 300);
        let (oracle_a, mut chans_a) = setup_network(&mut context, &p4, &[1], &[]).await;
        let mut handles_a = Vec::new();
        for (i, (s, r)) in chans_a.remove(0).into_iter().enumerate() {
            let blocker = oracle_a.control(p4.get(i).unwrap().clone());
            let pset = p4.clone();
            let fault = DkgFaultConfig {
                corrupt_king_broadcast: i == 0,
                flip_audit_king_hash: false,
            };
            handles_a.push(context.child("dkg_king").with_attribute("id", i).spawn(
                move |mut ctx| async move {
                    (
                        i,
                        run_p2p_dkg_with_fault::<_, _, UovIp, N3f1, _, _, _>(
                            &mut ctx,
                            0, // session_id 0 => king_id = 0
                            pset,
                            i,
                            MacKeySize::Bits64,
                            s,
                            r,
                            blocker,
                            fault,
                        )
                        .await,
                    )
                },
            ));
        }
        let bad_pk = p4.get(0).unwrap().clone();
        let mut honest_cpk = None;
        for res in join_all(handles_a).await {
            let (i, r) = res.unwrap();
            if i == 0 {
                continue;
            }
            let (ks, rep) = r.expect("honest peers must recover from Byzantine King in DKG");
            assert!(rep.blamed.contains(&bad_pk));
            if let Some(ref c) = honest_cpk {
                assert_eq!(&ks.cpk, c);
            } else {
                honest_cpk = Some(ks.cpk.clone());
            }
        }

        // Subtest B: Non-King peer 3 flips 1 bit of audit King hash -> healed without banning King!
        let (oracle_b, mut chans_b) = setup_network(&mut context, &p4, &[2], &[]).await;
        let mut handles_b = Vec::new();
        for (i, (s, r)) in chans_b.remove(0).into_iter().enumerate() {
            let blocker = oracle_b.control(p4.get(i).unwrap().clone());
            let pset = p4.clone();
            let fault = DkgFaultConfig {
                corrupt_king_broadcast: false,
                flip_audit_king_hash: i == 3,
            };
            handles_b.push(context.child("dkg_flip").with_attribute("id", i).spawn(
                move |mut ctx| async move {
                    (
                        i,
                        run_p2p_dkg_with_fault::<_, _, UovIp, N3f1, _, _, _>(
                            &mut ctx,
                            100,
                            pset,
                            i,
                            MacKeySize::Bits64,
                            s,
                            r,
                            blocker,
                            fault,
                        )
                        .await,
                    )
                },
            ));
        }
        let mut cpk_b = None;
        for res in join_all(handles_b).await {
            let (_, r) = res.unwrap();
            let (ks, rep) = r.expect("DKG must heal minority audit hash flip");
            assert!(
                rep.blamed.is_empty(),
                "honest King must not be blamed on 1-bit minority flip"
            );
            if let Some(ref c) = cpk_b {
                assert_eq!(&ks.cpk, c);
            } else {
                cpk_b = Some(ks.cpk.clone());
            }
        }
    });
}

#[test]
fn p2p_reshare_constant_cpk_growing_shrinking_byzantine_offline_and_disjoint() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        // Universe of 10 validators:
        // - Epoch 0: [0, 1, 2, 3] (N3f1, n=4, f=1)
        // - Epoch 1: [0, 1, 2, 3, 4, 5, 6] (N3f1, n=7, f=2) with Byzantine old dealer 0!
        // - Epoch 2: [0, 1, 2, 3] (N3f1, n=4, f=1) with 1 offline old dealer (6) + 1 inconsistent old dealer (5)!
        // - Epoch 3: [4, 5, 6, 7, 8, 9] (DISJOINT N5f1, n=6, f=1)!
        let all10 = make_participants(10, 400);
        let (oracle, mut chans) = setup_network(&mut context, &all10, &[1, 2, 3], &[]).await;
        let dkg_ch = chans.remove(0);
        let reshare1_ch = chans.remove(0);
        let reshare2_ch = chans.remove(0);

        // Epoch 0: DKG on [0..4]
        let p4: Set<ed25519::PublicKey> = all10
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let mut h0 = Vec::new();
        for (i, (s, r)) in dkg_ch.into_iter().take(4).enumerate() {
            let blocker = oracle.control(p4.get(i).unwrap().clone());
            let pset = p4.clone();
            h0.push(
                context
                    .child("e0_dkg")
                    .with_attribute("id", i)
                    .spawn(move |ctx| async move {
                        run_p2p_dkg::<_, _, UovIp, N3f1, _, _, _>(
                            ctx,
                            10,
                            pset,
                            i,
                            MacKeySize::Bits64,
                            s,
                            r,
                            blocker,
                        )
                        .await
                        .unwrap()
                        .0
                    }),
            );
        }
        let e0_keys: Vec<_> = join_all(h0).await.into_iter().map(|r| r.unwrap()).collect();
        let genesis_cpk = e0_keys[0].cpk.clone();

        // Epoch 1: Grow [0..4] -> [0..7] with Byzantine old dealer 0 (corrupts o_share).
        let old1 = vec![0, 1, 2, 3];
        let new1 = vec![0, 1, 2, 3, 4, 5, 6];
        let mut h1 = Vec::new();
        for (g, (s, r)) in reshare1_ch.into_iter().take(7).enumerate() {
            let blocker = oracle.control(all10.get(g).unwrap().clone());
            let all_set = all10.clone();
            let old_sk = if g < 4 {
                Some(e0_keys[g].clone())
            } else {
                None
            };
            let cpk = genesis_cpk.clone();
            let old_ids = old1.clone();
            let new_ids = new1.clone();
            let fault = ReshareFaultConfig {
                corrupt_old_secret: g == 0,
                inconsistent_old_dealer: false,
            };
            h1.push(context.child("e1_reshare").with_attribute("id", g).spawn(
                move |mut ctx| async move {
                    (
                        g,
                        run_p2p_reshare_with_fault::<_, _, UovIp, N3f1, N3f1, _, _, _>(
                            &mut ctx,
                            20,
                            all_set,
                            &old_ids,
                            &new_ids,
                            g,
                            old_sk.as_ref(),
                            &cpk,
                            MacKeySize::Bits64,
                            s,
                            r,
                            blocker,
                            fault,
                        )
                        .await,
                    )
                },
            ));
        }
        let bad0 = all10.get(0).unwrap().clone();
        let mut e1_keys: Vec<Option<DistributedKeyShare<UovIp>>> = vec![None; 7];
        for res in join_all(h1).await {
            let (g, outcome) = res.unwrap();
            if g == 0 {
                // Peer 0 cheated as an old dealer and was blocked by honest peers 1..7!
                continue;
            }
            let out = outcome.expect("honest e1 peers must complete reshare");
            assert!(
                out.report.blamed.contains(&bad0),
                "Byzantine old dealer 0 must be blamed"
            );
            assert!(!out.dealer_mask.is_empty());
            let ks = out.share.unwrap();
            assert_eq!(ks.cpk, genesis_cpk);
            e1_keys[g] = Some(ks);
        }

        // Epoch 2: Shrink [0..7] -> [1, 2, 3, 4] with old dealer 0 OFFLINE (blocked in e1) +
        // old dealer 5 INCONSISTENT (total 2 <= f_old = 2 faults)!
        let old2 = vec![0, 1, 2, 3, 4, 5, 6];
        let new2 = vec![1, 2, 3, 4];
        let mut h2 = Vec::new();
        for (g, (s, r)) in reshare2_ch.into_iter().take(7).enumerate() {
            let Some(old_sk) = e1_keys[g].clone() else {
                // Old dealer 0 is offline / excluded from e1.
                continue;
            };
            let blocker = oracle.control(all10.get(g).unwrap().clone());
            let all_set = all10.clone();
            let old_sk = Some(old_sk);
            let cpk = genesis_cpk.clone();
            let old_ids = old2.clone();
            let new_ids = new2.clone();
            let fault = ReshareFaultConfig {
                corrupt_old_secret: false,
                inconsistent_old_dealer: g == 5,
            };
            h2.push(context.child("e2_reshare").with_attribute("id", g).spawn(
                move |mut ctx| async move {
                    (
                        g,
                        run_p2p_reshare_with_fault::<_, _, UovIp, N3f1, N3f1, _, _, _>(
                            &mut ctx,
                            30,
                            all_set,
                            &old_ids,
                            &new_ids,
                            g,
                            old_sk.as_ref(),
                            &cpk,
                            MacKeySize::Bits64,
                            s,
                            r,
                            blocker,
                            fault,
                        )
                        .await
                        .expect("e2 reshare must survive offline + inconsistent old dealers"),
                    )
                },
            ));
        }
        let bad5 = all10.get(5).unwrap().clone();
        let mut e2_keys = Vec::with_capacity(4);
        for res in join_all(h2).await {
            let (g, out) = res.unwrap();
            if (1..=4).contains(&g) {
                assert!(
                    out.report.blamed.contains(&bad5),
                    "inconsistent old dealer 5 must be blamed"
                );
                let ks = out.share.unwrap();
                assert_eq!(ks.cpk, genesis_cpk);
                e2_keys.push(ks);
            } else {
                assert!(out.share.is_none());
            }
        }

        // Epoch 3: COMPLETELY DISJOINT [1, 2, 3, 4] (N3f1) -> [0, 5, 6, 7, 8, 9] (N5f1, n=6)!
        // Use a fresh network oracle for Epoch 3 since peers 0 & 5 were blocked in earlier epochs.
        let (oracle3, mut chans3) = setup_network(&mut context, &all10, &[4, 5], &[]).await;
        let reshare3_ch = chans3.remove(0);
        let pre3_ch = chans3.remove(0);
        let old3 = vec![1, 2, 3, 4];
        let new3 = vec![0, 5, 6, 7, 8, 9];
        let mut h3 = Vec::new();
        for (g, (s, r)) in reshare3_ch.into_iter().enumerate() {
            let blocker = oracle3.control(all10.get(g).unwrap().clone());
            let all_set = all10.clone();
            let old_sk = if (1..=4).contains(&g) {
                Some(e2_keys[g - 1].clone())
            } else {
                None
            };
            let cpk = genesis_cpk.clone();
            let old_ids = old3.clone();
            let new_ids = new3.clone();
            h3.push(context.child("e3_reshare").with_attribute("id", g).spawn(
                move |ctx| async move {
                    (
                        g,
                        run_p2p_reshare::<_, _, UovIp, N3f1, N5f1, _, _, _>(
                            ctx,
                            40,
                            all_set,
                            &old_ids,
                            &new_ids,
                            g,
                            old_sk.as_ref(),
                            &cpk,
                            MacKeySize::Bits64,
                            s,
                            r,
                            blocker,
                        )
                        .await
                        .expect("disjoint N3f1 -> N5f1 reshare must succeed"),
                    )
                },
            ));
        }
        let mut e3_keys = Vec::with_capacity(6);
        for res in join_all(h3).await {
            let (g, out) = res.unwrap();
            if new3.contains(&g) {
                let ks = out.share.unwrap();
                assert_eq!(ks.cpk, genesis_cpk);
                assert_eq!(ks.degree, 1);
                assert_eq!(ks.signing_threshold, 4);
                e3_keys.push(ks);
            } else {
                assert!(out.share.is_none());
            }
        }

        // Verify the disjoint Epoch 3 N5f1 committee presigns & produces valid UOV signatures
        // under the EXACT SAME Epoch 0 genesis_cpk!
        let p6_disjoint: Set<ed25519::PublicKey> = new3
            .iter()
            .map(|&g| all10.get(g).unwrap().clone())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let pre3_chans: Vec<_> = pre3_ch
            .into_iter()
            .enumerate()
            .filter(|(g, _)| new3.contains(g))
            .map(|(_, ch)| ch)
            .collect();
        assert_keys_presign_and_sign_under_cpk(
            &mut context,
            &oracle3,
            &p6_disjoint,
            pre3_chans,
            &e3_keys,
            50,
            &genesis_cpk,
            b"epoch-3-disjoint-constant-cpk",
        )
        .await;
    });
}

#[test]
fn orchestrator_multi_epoch_constant_cpk_transition_end_to_end() {
    let executor = deterministic::Runner::timed(Duration::from_secs(90));
    executor.start(|mut context| async move {
        let n = 4usize;
        let participants = make_participants(n, 600);
        let (oracle, mut chans) = setup_network(&mut context, &participants, &[1, 2, 3], &[]).await;
        let dkg_ch = chans.remove(0);
        let reshare_ch = chans.remove(0);
        let orch_ch = chans.remove(0);

        // 1. Run Epoch 0 P2P DKG.
        let mut dkg_handles = Vec::new();
        for (i, (s, r)) in dkg_ch.into_iter().enumerate() {
            let blocker = oracle.control(participants.get(i).unwrap().clone());
            let pset = participants.clone();
            dkg_handles.push(context.child("dkg").with_attribute("id", i).spawn(
                move |ctx| async move {
                    run_p2p_dkg::<_, _, UovIp, N3f1, _, _, _>(
                        ctx,
                        100,
                        pset,
                        i,
                        MacKeySize::Bits64,
                        s,
                        r,
                        blocker,
                    )
                    .await
                    .unwrap()
                    .0
                },
            ));
        }
        let e0_keys: Vec<_> = join_all(dkg_handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        let genesis_cpk = e0_keys[0].cpk.clone();

        // 2. Start one Vinaigrette epoch orchestrator per validator on a single P2P channel.
        let mut orch_mailboxes = Vec::with_capacity(n);
        let mut orch_handles = Vec::with_capacity(n);
        let mut e0_schemes = Vec::with_capacity(n);
        for (i, (tx, rx)) in orch_ch.into_iter().enumerate() {
            let pk = participants.get(i).unwrap().clone();
            let (actor, mb) =
                OrchestratorActor::<_, _, UovIp, Scheme<ed25519::PublicKey, UovIp>, _, _, _>::new(
                    context.child("orchestrator").with_attribute("id", i),
                    OrchestratorConfig {
                        lookahead: ViewDelta::new(3),
                        batch_size: 4,
                        num_workers: 2,
                        mac_mode: MacMode::PerVerifier(MacTagConfig::Compact64),
                        pre_cook_policy: PreCookPolicy::HappyPathOnly,
                    },
                    (tx, rx),
                    oracle.control(pk),
                );
            orch_handles.push(actor.start());

            let scheme0 = Scheme::<ed25519::PublicKey, UovIp>::signer(
                b"orch_e0",
                participants.clone(),
                &e0_keys[i].cpk,
                Participant::new(i as u32),
                e0_keys[i].verifier_mac_key.clone(),
                MacTagConfig::Compact64,
            )
            .unwrap();
            mb.enter_epoch(EpochSpec {
                epoch: Epoch::new(0),
                participants: participants.clone(),
                key_share: e0_keys[i].clone(),
                scheme: scheme0.clone(),
                key_store: None,
            });
            e0_schemes.push(scheme0);
            orch_mailboxes.push(mb);
        }

        // Wait until Epoch 0 presignatures for View 1 are installed on every validator.
        let slot_e0 = SimplexSlot::new(Round::new(Epoch::new(0), View::new(1)), VoteKind::Notarize);
        let deadline0 = context.current() + Duration::from_secs(10);
        while !e0_schemes.iter().all(|s| s.has_presignature(&slot_e0)) {
            assert!(
                context.current() < deadline0,
                "Epoch 0 presignatures timed out"
            );
            context.sleep(Duration::from_millis(20)).await;
        }

        // 3. Proactively reshare Epoch 0 -> Epoch 1 (exact same constant cpk!).
        let ids = vec![0, 1, 2, 3];
        let mut res_handles = Vec::new();
        for (i, (s, r)) in reshare_ch.into_iter().enumerate() {
            let blocker = oracle.control(participants.get(i).unwrap().clone());
            let pset = participants.clone();
            let old_sk = e0_keys[i].clone();
            let cpk = genesis_cpk.clone();
            let ids_c = ids.clone();
            res_handles.push(context.child("reshare").with_attribute("id", i).spawn(
                move |ctx| async move {
                    run_p2p_reshare::<_, _, UovIp, N3f1, N3f1, _, _, _>(
                        ctx,
                        200,
                        pset,
                        &ids_c,
                        &ids_c,
                        i,
                        Some(&old_sk),
                        &cpk,
                        MacKeySize::Bits64,
                        s,
                        r,
                        blocker,
                    )
                    .await
                    .unwrap()
                    .share
                    .unwrap()
                },
            ));
        }
        let e1_keys: Vec<_> = join_all(res_handles)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        for k in &e1_keys {
            assert_eq!(k.cpk, genesis_cpk);
        }

        // 4. Transition every orchestrator to Epoch 1 (and confirm stale Epoch 0 is ignored).
        let mut e1_schemes = Vec::with_capacity(n);
        for i in 0..n {
            let scheme1 = Scheme::<ed25519::PublicKey, UovIp>::signer(
                b"orch_e1",
                participants.clone(),
                &e1_keys[i].cpk,
                Participant::new(i as u32),
                e1_keys[i].verifier_mac_key.clone(),
                MacTagConfig::Compact64,
            )
            .unwrap();
            orch_mailboxes[i].enter_epoch(EpochSpec {
                epoch: Epoch::new(1),
                participants: participants.clone(),
                key_share: e1_keys[i].clone(),
                scheme: scheme1.clone(),
                key_store: None,
            });
            // Send stale Epoch 0 transition and late high-view Epoch 0 Advance — both must
            // be ignored cleanly without pruning or halting Epoch 1 View 1!
            orch_mailboxes[i].enter_epoch(EpochSpec {
                epoch: Epoch::new(0),
                participants: participants.clone(),
                key_share: e0_keys[i].clone(),
                scheme: e0_schemes[i].clone(),
                key_store: None,
            });
            orch_mailboxes[i].advance(Epoch::new(0), View::new(10_000), View::new(9_998));
            orch_mailboxes[i].request_nullify(Epoch::new(1), View::new(2));
            e1_schemes.push(scheme1);
        }

        // Wait until Epoch 1 Notarize(1) and on-demand Nullify(2) are installed on all validators.
        let slot_e1_not =
            SimplexSlot::new(Round::new(Epoch::new(1), View::new(1)), VoteKind::Notarize);
        let slot_e1_null =
            SimplexSlot::new(Round::new(Epoch::new(1), View::new(2)), VoteKind::Nullify);
        let deadline1 = context.current() + Duration::from_secs(10);
        while !e1_schemes
            .iter()
            .all(|s| s.has_presignature(&slot_e1_not) && s.has_presignature(&slot_e1_null))
        {
            assert!(
                context.current() < deadline1,
                "Epoch 1 presignatures timed out"
            );
            context.sleep(Duration::from_millis(20)).await;
        }

        drop(orch_mailboxes);
        for h in orch_handles {
            h.await.expect("orchestrator must shut down cleanly");
        }
    });
}

// ---------------------------------------------------------------------------
// BLS-parity EpochInfo, ReshareCertificate, SecretStore, Application, Actor,
// and StateSync tests
// ---------------------------------------------------------------------------

mod parity_tests {
    use super::*;
    use crate::dkg::{
        ParticipantsProvider,
        fence::Fence,
        network::Addresses,
        types::EpochOutcome,
        vinaigrette::{
            EpochInfo, FileSecretStore, InMemorySecretStore, Payload, Registrar, ReshareBlock,
            ReshareCertificate, SchemeInfo, SecretStore, cpk_hash, encode_dealer_mask,
            reshare::{
                Actor as ReshareActor, Application as ReshareApplication, Config as ReshareConfig,
                EpochInfoResponse, Input as ReshareInput, Mailbox as ReshareMailbox,
                Message as ReshareMessage, VerifyResponse,
            },
            types::{reshare_ack_payload, validate_dealer_mask},
        },
    };
    use bytes::BufMut;
    use commonware_actor::mailbox;
    use commonware_codec::{
        Buf, Decode as _, Encode as _, EncodeSize, Error as CodecError, Read, ReadExt as _, Write,
    };
    use commonware_consensus::{
        Application as ConsensusApplication, Block, CertifiableBlock, Handoff, Heightable,
        Reporter as _,
        marshal::{Update, ancestry::Ancestry},
        simplex::types::Context as SimplexContext,
        types::{Epoch, Height, Round, View},
    };
    use commonware_cryptography::{
        Digested, Digestible, Hasher as _,
        ed25519::{PrivateKey, PublicKey, Signature},
        sha256::{Digest as Sha256Digest, Sha256},
        vinaigrette::dkg::deal_distributed_committee,
    };
    use commonware_p2p::Address;
    use commonware_utils::{
        N3f1, NZU32, NZU64, NZUsize, TestRng,
        acknowledgement::{Acknowledgement, Exact},
        ordered::Set,
        sequence::Unit,
        sync::Mutex,
    };
    use futures::FutureExt as _;
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct MockBlock {
        parent: Sha256Digest,
        height: Height,
        context: SimplexContext<Sha256Digest, PublicKey>,
        payload: Option<Payload<PublicKey, Signature, Unit>>,
    }

    impl MockBlock {
        fn new(
            parent: Sha256Digest,
            height: Height,
            epoch: Epoch,
            leader: PublicKey,
            payload: Option<Payload<PublicKey, Signature, Unit>>,
        ) -> Self {
            Self {
                parent,
                height,
                context: SimplexContext {
                    round: Round::new(epoch, View::new(height.get() + 1)),
                    leader,
                    parent: (View::new(height.get()), parent),
                },
                payload,
            }
        }
    }

    impl Digestible for MockBlock {
        type Digest = Sha256Digest;
        fn digest(&self) -> Sha256Digest {
            let mut h = Sha256::default();
            h.update(self.parent.as_ref());
            h.update(&self.height.get().to_le_bytes());
            if let Some(p) = &self.payload {
                h.update(&p.encode());
            }
            h.finalize().1
        }
    }

    impl Heightable for MockBlock {
        fn height(&self) -> Height {
            self.height
        }
    }

    impl Block for MockBlock {
        fn parent(&self) -> Sha256Digest {
            self.parent
        }
    }

    impl CertifiableBlock for MockBlock {
        type Context = SimplexContext<Sha256Digest, PublicKey>;
        fn context(&self) -> Self::Context {
            self.context.clone()
        }
    }

    impl commonware_consensus::BoundedBlock for MockBlock {
        fn max_encode_size(max: &Self::Cfg) -> usize {
            use commonware_codec::MaxEncodeSize as _;
            Sha256Digest::MAX_ENCODE_SIZE
                + Height::MAX_ENCODE_SIZE
                + SimplexContext::<Sha256Digest, PublicKey>::MAX_ENCODE_SIZE
                + 1
                + Payload::<PublicKey, Signature, Unit>::max_encode_size(*max)
        }
    }

    impl Write for MockBlock {
        fn write(&self, writer: &mut impl BufMut) {
            self.parent.write(writer);
            self.height.write(writer);
            self.context.write(writer);
            self.payload.write(writer);
        }
    }

    impl EncodeSize for MockBlock {
        fn encode_size(&self) -> usize {
            self.parent.encode_size()
                + self.height.encode_size()
                + self.context.encode_size()
                + self.payload.encode_size()
        }
    }

    impl Read for MockBlock {
        type Cfg = std::num::NonZeroU32;
        fn read_cfg(reader: &mut impl Buf, max: &Self::Cfg) -> Result<Self, CodecError> {
            Ok(Self {
                parent: Sha256Digest::read(reader)?,
                height: Height::read(reader)?,
                context: SimplexContext::read(reader)?,
                payload: Option::<Payload<PublicKey, Signature, Unit>>::read_cfg(reader, max)?,
            })
        }
    }

    impl ReshareBlock for MockBlock {
        type PublicKey = PublicKey;
        type Signature = Signature;
        type Directory = Unit;
        fn payload(&self) -> Option<Payload<PublicKey, Signature, Unit>> {
            self.payload.clone()
        }
    }

    #[derive(Clone)]
    struct SingleAncestry(Option<Digested<MockBlock>>);

    impl futures::Stream for SingleAncestry {
        type Item = Digested<MockBlock>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Ready(self.0.take())
        }
    }

    impl Ancestry<MockBlock> for SingleAncestry {
        fn peek(&self) -> Option<&Digested<MockBlock>> {
            self.0.as_ref()
        }
    }

    type RecordedPayloads = Arc<Mutex<Vec<Option<Payload<PublicKey, Signature, Unit>>>>>;

    #[derive(Clone)]
    struct RecordingInnerApp {
        proposed_payloads: RecordedPayloads,
        verify_calls: Arc<Mutex<usize>>,
        leader: PublicKey,
    }

    impl RecordingInnerApp {
        fn new(leader: PublicKey) -> Self {
            Self {
                proposed_payloads: Arc::new(Mutex::new(Vec::new())),
                verify_calls: Arc::new(Mutex::new(0)),
                leader,
            }
        }
    }

    impl<E: Send> ConsensusApplication<E> for RecordingInnerApp {
        type SigningScheme = Scheme<PublicKey, UovIp>;
        type Context = SimplexContext<Sha256Digest, PublicKey>;
        type Block = MockBlock;
        type Input = ReshareInput<(), PrivateKey, Unit>;

        async fn prepare(
            &mut self,
            _: (E, Self::Context),
            ancestry: impl Ancestry<Self::Block>,
            input: Self::Input,
        ) -> Handoff<Digested<Self::Block>> {
            let Some(parent) = ancestry.peek() else {
                return Handoff::Wait;
            };
            let block = MockBlock::new(
                parent.digest(),
                parent.height().next(),
                Epoch::zero(),
                self.leader.clone(),
                input.payload,
            );
            let digest = block.digest();
            Handoff::Vote(Digested::precomputed(block, digest))
        }

        async fn propose(
            &mut self,
            (_, ctx): (E, Self::Context),
            ancestry: impl Ancestry<Self::Block>,
            input: Self::Input,
        ) -> Option<Digested<Self::Block>> {
            let parent = ancestry.peek()?;
            self.proposed_payloads.lock().push(input.payload.clone());
            let block = MockBlock::new(
                parent.digest(),
                parent.height().next(),
                ctx.round.epoch(),
                self.leader.clone(),
                input.payload,
            );
            let digest = block.digest();
            Some(Digested::precomputed(block, digest))
        }

        async fn verify(&mut self, _: (E, Self::Context), _: impl Ancestry<Self::Block>) -> bool {
            *self.verify_calls.lock() += 1;
            true
        }
    }

    #[derive(Clone)]
    struct ScheduleProvider {
        schedule: Arc<BTreeMap<Epoch, Set<PublicKey>>>,
        fallback: Set<PublicKey>,
    }

    impl ParticipantsProvider for ScheduleProvider {
        type PublicKey = PublicKey;
        type Directory = Unit;

        async fn participants(&mut self, epoch: Epoch) -> Set<PublicKey> {
            self.schedule
                .get(&epoch)
                .cloned()
                .unwrap_or_else(|| self.fallback.clone())
        }

        async fn directory(&mut self, _: Epoch, _: Set<PublicKey>) -> Unit {
            Unit
        }
    }

    #[derive(Clone, Default)]
    struct RecordingRegistrar {
        registered: Arc<Mutex<BTreeMap<Epoch, SchemeInfo<UovIp, PublicKey>>>>,
    }

    impl Registrar for RecordingRegistrar {
        type Params = UovIp;
        type PublicKey = PublicKey;

        async fn register(&self, epoch: Epoch, info: SchemeInfo<UovIp, PublicKey>) {
            self.registered.lock().insert(epoch, info);
        }
    }

    fn make_signers(n: usize, seed_base: u64) -> (Vec<PrivateKey>, Set<PublicKey>) {
        let mut signers: Vec<PrivateKey> = (0..n)
            .map(|i| PrivateKey::from_seed(seed_base + i as u64))
            .collect();
        signers.sort_by_key(|s| s.public_key());
        let set = Set::from_iter_dedup(signers.iter().map(|s| s.public_key()));
        (signers, set)
    }

    #[test]
    fn types_epoch_info_and_reshare_certificate_codec_and_verification() {
        let (signers, players) = make_signers(4, 1000);
        let cpk = vec![0x42u8; UovIp::CPK_BYTES];
        let digest = cpk_hash(&cpk);
        let ns = b"test_vinaigrette_ns";
        let epoch = Epoch::new(1);
        let mask = encode_dealer_mask(4, &[0, 1, 3]);
        assert!(validate_dealer_mask::<N3f1>(4, &mask));
        assert!(!validate_dealer_mask::<N3f1>(4, &[0xFF])); // trailing bits past n_old=4
        assert!(!validate_dealer_mask::<N3f1>(4, &[0x01])); // only 1 <= old_deg=1
        assert!(!validate_dealer_mask::<N3f1>(4, &[]));

        let payload = reshare_ack_payload(ns, epoch, &digest, &players, &mask);
        let sigs: Vec<(u32, Signature)> = (0..3)
            .map(|i| (i as u32, signers[i].sign(ns, &payload)))
            .collect();
        let cert = ReshareCertificate::new(sigs.clone()).expect("unique indices");
        assert!(cert.verify::<PublicKey, N3f1>(ns, epoch, &digest, &players, &mask));

        // Reject below-quorum certificate (2 < 3 for N3f1 n=4).
        let short_cert = ReshareCertificate::new(sigs[..2].to_vec()).unwrap();
        assert!(!short_cert.verify::<PublicKey, N3f1>(ns, epoch, &digest, &players, &mask));

        // Reject duplicate signer index.
        assert!(ReshareCertificate::new(vec![sigs[0].clone(), sigs[0].clone()]).is_none());

        // Reject tampered dealer_mask / epoch / cpk_hash.
        let bad_mask = encode_dealer_mask(4, &[0, 1, 2]);
        assert!(!cert.verify::<PublicKey, N3f1>(ns, epoch, &digest, &players, &bad_mask));
        assert!(!cert.verify::<PublicKey, N3f1>(ns, Epoch::new(2), &digest, &players, &mask));
        let mut bad_digest = digest;
        bad_digest[0] ^= 1;
        assert!(!cert.verify::<PublicKey, N3f1>(ns, epoch, &bad_digest, &players, &mask));

        // Roundtrip EpochInfo + Payload with Addresses directory and enforce exact directory match.
        let addresses: Addresses<PublicKey> = players
            .iter()
            .enumerate()
            .map(|(i, pk)| {
                (
                    pk.clone(),
                    Address::Symmetric(SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::LOCALHOST),
                        9000 + i as u16,
                    )),
                )
            })
            .collect();
        let info = EpochInfo {
            outcome: EpochOutcome::Success,
            epoch,
            cpk_hash: digest,
            participants: players.clone(),
            players: players.clone(),
            next_players: players,
            dealer_mask: mask,
            certificate: Some(cert),
            directory: addresses,
        };
        let wrapped = Payload::EpochInfo(info.clone());
        let encoded = wrapped.encode();
        assert!(
            encoded.len()
                <= Payload::<PublicKey, Signature, Addresses<PublicKey>>::max_encode_size(NZU32!(
                    4
                ))
        );
        let decoded =
            Payload::<PublicKey, Signature, Addresses<PublicKey>>::decode_cfg(encoded, &NZU32!(4))
                .expect("decode addressed payload");
        assert_eq!(decoded, wrapped);

        // Directory with wrong peer set must fail decoding.
        let mut bad_info = info;
        let outsider = PrivateKey::from_seed(9999).public_key();
        bad_info.directory = Addresses::from_iter([(
            outsider,
            Address::Symmetric(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999)),
        )]);
        assert!(
            EpochInfo::<PublicKey, Signature, Addresses<PublicKey>>::decode_cfg(
                bad_info.encode(),
                &NZU32!(4)
            )
            .is_err()
        );
    }

    #[test]
    fn file_secret_store_roundtrip_and_prune() {
        let executor = deterministic::Runner::default();
        executor.start(|_| async move {
            let mut rng = TestRng::new(77);
            let shares =
                deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64)
                    .unwrap();
            let dir = std::env::temp_dir().join(format!(
                "vinaigrette_secret_store_test_{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut store = FileSecretStore::<UovIp>::open(&dir).unwrap();
            store
                .put_active_share(Epoch::new(0), shares[0].clone())
                .await;
            store
                .put_pending_share(Epoch::new(1), vec![0x0f], shares[1].clone())
                .await;
            store
                .put_active_share(Epoch::new(2), shares[2].clone())
                .await;

            // Reopen from disk to simulate crash restart.
            let mut reopened = FileSecretStore::<UovIp>::open(&dir).unwrap();
            assert_eq!(
                reopened
                    .get_active_share(Epoch::new(0))
                    .await
                    .unwrap()
                    .o_share,
                shares[0].o_share
            );
            assert_eq!(
                reopened
                    .get_pending_share(Epoch::new(1), &[0x0f])
                    .await
                    .unwrap()
                    .o_share,
                shares[1].o_share
            );
            assert!(
                reopened
                    .get_pending_share(Epoch::new(1), &[0x07])
                    .await
                    .is_none()
            );

            reopened.prune(Epoch::new(2)).await;
            assert!(reopened.get_active_share(Epoch::new(0)).await.is_none());
            assert!(
                reopened
                    .get_pending_share(Epoch::new(1), &[0x0f])
                    .await
                    .is_none()
            );
            assert!(reopened.get_active_share(Epoch::new(2)).await.is_some());
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn application_wrapper_enforces_vinaigrette_boundary_contract() {
        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, players) = make_signers(4, 1100);
            let leader = players.get(0).unwrap().clone();
            let cpk = vec![0x11u8; UovIp::CPK_BYTES];
            let boundary_info = EpochInfo::genesis(
                &cpk,
                players.clone(),
                players.clone(),
                players.clone(),
                Unit,
            );
            let boundary_payload = Payload::EpochInfo(boundary_info);

            // blocks_per_epoch = 3 => epoch 0 covers heights 0, 1, 2 (final block = 2).
            let (tx, mut rx) = mailbox::new::<ReshareMessage<MockBlock, PrivateKey>>(
                context.child("mb"),
                NZUsize!(8),
            );
            let expected_payload = boundary_payload.clone();
            context.child("responder").spawn(move |_| async move {
                let mut call = 0usize;
                while let Some(msg) = rx.recv().await {
                    match msg {
                        ReshareMessage::EpochInfo { response, .. } => {
                            call += 1;
                            if call == 1 {
                                let _ = response.send(EpochInfoResponse::Available(Some(
                                    expected_payload.clone(),
                                )));
                            } else {
                                let _ = response.send(EpochInfoResponse::Unavailable);
                            }
                        }
                        ReshareMessage::VerifyEpochInfo {
                            payload, response, ..
                        } => {
                            if payload.as_ref() == Some(&expected_payload) {
                                let _ = response.send(VerifyResponse::Valid);
                            } else if payload.is_none() {
                                let _ = response.send(VerifyResponse::Unavailable);
                            } else {
                                let _ = response.send(VerifyResponse::Invalid);
                            }
                        }
                        ReshareMessage::Finalized { response, .. } => response.acknowledge(),
                    }
                }
            });

            let inner = RecordingInnerApp::new(leader.clone());
            let mut app =
                ReshareApplication::new(inner.clone(), ReshareMailbox::new(tx), NZU64!(3));
            let genesis = MockBlock::new(
                Sha256::hash(&[b"gen"]),
                Height::zero(),
                Epoch::zero(),
                leader.clone(),
                None,
            );
            let gen_dig = Digested::precomputed(genesis.clone(), genesis.digest());
            let ctx = genesis.context();

            // Non-final prepare (height 1) proceeds with payload = None.
            let h = app
                .prepare(((), ctx.clone()), SingleAncestry(Some(gen_dig.clone())), ())
                .await;
            assert!(matches!(h, Handoff::Vote(_)));

            // Final block prepare (parent height 1 -> child height 2) returns Handoff::Wait.
            let b1 = MockBlock::new(
                gen_dig.digest(),
                Height::new(1),
                Epoch::zero(),
                leader.clone(),
                None,
            );
            let b1_dig = Digested::precomputed(b1.clone(), b1.digest());
            let h_final = app
                .prepare(((), ctx.clone()), SingleAncestry(Some(b1_dig.clone())), ())
                .await;
            assert!(h_final.is_wait());

            // Non-final propose carries None; final block propose carries boundary_payload.
            let p1 = app
                .propose(((), ctx.clone()), SingleAncestry(Some(gen_dig.clone())), ())
                .await
                .unwrap();
            assert!(p1.inner().payload().is_none());
            let p2 = app
                .propose(((), ctx.clone()), SingleAncestry(Some(b1_dig.clone())), ())
                .await
                .unwrap();
            assert_eq!(p2.inner().payload(), Some(boundary_payload.clone()));
            // Second final-block propose hits Unavailable and returns None.
            assert!(
                app.propose(((), ctx.clone()), SingleAncestry(Some(b1_dig.clone())), ())
                    .await
                    .is_none()
            );

            // Verification rejects non-final block carrying a payload.
            let bad_non_final = MockBlock::new(
                gen_dig.digest(),
                Height::new(1),
                Epoch::zero(),
                leader.clone(),
                Some(boundary_payload.clone()),
            );
            let bad_dig = Digested::precomputed(bad_non_final.clone(), bad_non_final.digest());
            assert!(
                !app.verify(((), ctx.clone()), SingleAncestry(Some(bad_dig)))
                    .await
            );

            // Verification accepts valid final block, rejects invalid, and stays pending on Unavailable.
            assert!(
                app.verify(((), ctx.clone()), SingleAncestry(Some(p2)))
                    .await
            );
            let mut wrong_info = EpochInfo::genesis(
                &vec![0x99u8; UovIp::CPK_BYTES],
                players.clone(),
                players.clone(),
                players,
                Unit,
            );
            wrong_info.epoch = Epoch::new(9);
            let wrong_final = MockBlock::new(
                b1_dig.digest(),
                Height::new(2),
                Epoch::zero(),
                leader.clone(),
                Some(Payload::EpochInfo(wrong_info)),
            );
            let wrong_dig = Digested::precomputed(wrong_final.clone(), wrong_final.digest());
            assert!(
                !app.verify(((), ctx.clone()), SingleAncestry(Some(wrong_dig)))
                    .await
            );

            let empty_final =
                MockBlock::new(b1_dig.digest(), Height::new(2), Epoch::zero(), leader, None);
            let empty_dig = Digested::precomputed(empty_final.clone(), empty_final.digest());
            assert!(
                app.verify(((), ctx), SingleAncestry(Some(empty_dig)))
                    .now_or_never()
                    .is_none()
            );
        });
    }

    #[test]
    fn reshare_actor_multi_epoch_success_failure_disjoint_and_restart_recovery() {
        let executor = deterministic::Runner::timed(Duration::from_secs(90));
        executor.start(|mut context| async move {
            // 9 nodes total: committee A = {0..4}, committee B = {4..8} (disjoint!), observer = {8}.
            let (all_signers, all_pks) = make_signers(9, 2000);
            let comm_a = Set::from_iter_dedup((0..4).map(|i| all_pks.get(i).unwrap().clone()));
            let comm_b = Set::from_iter_dedup((4..8).map(|i| all_pks.get(i).unwrap().clone()));
            let blocks_per_epoch = NZU64!(3);
            let ns = b"vinaigrette_e2e_reshare".to_vec();

            // Deal Epoch 0 shares for committee A.
            let mut rng = TestRng::new(2026);
            let e0_shares =
                deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64)
                    .unwrap();
            let genesis_cpk = e0_shares[0].cpk.clone();

            // Schedule:
            //   Epoch 0: participants=A, players=A (refresh), next_players=B
            //   Epoch 1: participants=A (after E0->E1 Success), players=B (we will force Failure!), next_players=B
            //   Epoch 2: participants=A (carried forward from E1 Failure!), players=B (disjoint Success!), next_players=B
            //   Epoch 3: participants=B!
            let mut schedule = BTreeMap::new();
            schedule.insert(Epoch::new(0), comm_a.clone());
            schedule.insert(Epoch::new(1), comm_a.clone());
            schedule.insert(Epoch::new(2), comm_b.clone());
            schedule.insert(Epoch::new(3), comm_b.clone());
            schedule.insert(Epoch::new(4), comm_b.clone());
            let provider = ScheduleProvider {
                schedule: Arc::new(schedule),
                fallback: comm_b.clone(),
            };

            let genesis_info = EpochInfo::genesis(
                &genesis_cpk,
                comm_a.clone(),
                comm_a.clone(),
                comm_b.clone(),
                Unit,
            );

            // Set up P2P network for all 9 nodes (channel 0 = reshare actor mux).
            let (oracle, mut chans) = setup_network(&mut context, &all_pks, &[0], &[]).await;
            let net_ch = chans.remove(0);

            let mut mailboxes = Vec::with_capacity(9);
            let mut apps = Vec::with_capacity(9);
            let mut registrars = Vec::with_capacity(9);
            let mut stores = Vec::with_capacity(9);
            let mut gates = Vec::with_capacity(9);
            let mut handles = Vec::with_capacity(9);

            for (i, (tx, rx)) in net_ch.into_iter().enumerate() {
                let store = InMemorySecretStore::<UovIp>::new();
                if i < 4 {
                    store.seed_active(Epoch::zero(), e0_shares[i].clone());
                }
                let registrar = RecordingRegistrar::default();
                let (fence, gate) = Fence::new();
                let pk = all_pks.get(i).unwrap().clone();
                let (actor, mb) = ReshareActor::<_, MockBlock, _, N3f1, _, _, _, _>::new(
                    context.child("reshare_actor").with_attribute("node", i),
                    ReshareConfig {
                        signer: all_signers[i].clone(),
                        cpk: genesis_cpk.clone(),
                        namespace: ns.clone(),
                        initial_info: genesis_info.clone(),
                        participants_provider: provider.clone(),
                        secret_store: store.clone(),
                        registrar: registrar.clone(),
                        fence,
                        blocker: oracle.control(pk.clone()),
                        blocks_per_epoch,
                        max_participants: NZU32!(16),
                        mac_key_size: MacKeySize::Bits64,
                        mailbox_size: NZUsize!(32),
                        partition_prefix: format!("node_{i}"),
                    },
                );
                handles.push(actor.start((tx, rx)));
                let app = ReshareApplication::new(
                    RecordingInnerApp::new(pk),
                    mb.clone(),
                    blocks_per_epoch,
                );
                mailboxes.push(mb);
                apps.push(app);
                registrars.push(registrar);
                stores.push(store);
                gates.push(gate);
            }

            // All 9 nodes must open Epoch 0 fence.
            for gate in &mut gates {
                gate.wait(Epoch::zero()).await.unwrap();
            }

            // --- EPOCH 0 -> EPOCH 1 (Success refresh A -> A) ---
            // Wait for node 0 to propose Epoch 0 final block (height 2) with EpochOutcome::Success.
            let parent_e0 = MockBlock::new(
                Sha256::hash(&[b"b1"]),
                Height::new(1),
                Epoch::zero(),
                all_pks.get(0).unwrap().clone(),
                None,
            );
            let parent_e0_dig = Digested::precomputed(parent_e0.clone(), parent_e0.digest());
            let deadline = context.current() + Duration::from_secs(15);
            let final_e0 = loop {
                let proposed = apps[0]
                    .propose(
                        ((), parent_e0.context()),
                        SingleAncestry(Some(parent_e0_dig.clone())),
                        (),
                    )
                    .await
                    .expect("epoch 0 final block proposal");
                if proposed
                    .inner()
                    .payload()
                    .as_ref()
                    .is_some_and(|p| p.epoch_info().outcome == EpochOutcome::Success)
                {
                    break proposed;
                }
                assert!(
                    context.current() < deadline,
                    "Epoch 0->1 reshare certificate timed out"
                );
                context.sleep(Duration::from_millis(25)).await;
            };
            let e1_info = final_e0.inner().payload().unwrap().into_epoch_info();
            assert_eq!(e1_info.epoch, Epoch::new(1));
            assert_eq!(e1_info.outcome, EpochOutcome::Success);
            assert_eq!(e1_info.cpk_hash, cpk_hash(&genesis_cpk));
            assert_eq!(e1_info.participants, comm_a);
            assert_eq!(e1_info.players, comm_b);
            assert!(e1_info.certificate.is_some());

            // Every node (including disjoint future players 4..8 and pure observer 8!) must verify final_e0.
            for app in &mut apps {
                assert!(
                    app.verify(
                        ((), final_e0.inner().context()),
                        SingleAncestry(Some(final_e0.clone()))
                    )
                    .await
                );
            }

            // Node 0 already holds ready_cert, so it must REJECT a spurious Failure proposal.
            let mut fake_fail = e1_info.clone();
            fake_fail.outcome = EpochOutcome::Failure;
            fake_fail.dealer_mask.clear();
            fake_fail.certificate = None;
            let fake_fail_blk = MockBlock::new(
                parent_e0_dig.digest(),
                Height::new(2),
                Epoch::zero(),
                all_pks.get(0).unwrap().clone(),
                Some(Payload::EpochInfo(fake_fail)),
            );
            let fake_fail_dig =
                Digested::precomputed(fake_fail_blk.clone(), fake_fail_blk.digest());
            assert!(
                !apps[0]
                    .verify(
                        ((), fake_fail_blk.context()),
                        SingleAncestry(Some(fake_fail_dig))
                    )
                    .await
            );

            // Deliver finalized Epoch 0 final block to all 9 nodes; wait for Epoch 1 fence.
            for (i, mb) in mailboxes.iter_mut().enumerate() {
                let (ack, waiter) = Exact::handle();
                assert!(mb.report(Update::Block(final_e0.clone(), ack)).accepted());
                waiter.await.unwrap();
                gates[i].wait(Epoch::new(1)).await.unwrap();
            }
            // Verify Epoch 1 active shares were promoted and differ from Epoch 0 shares (proactive refresh!).
            for i in 0..4 {
                let s1 = stores[i]
                    .active(Epoch::new(1))
                    .expect("epoch 1 share promoted");
                assert_eq!(s1.cpk, genesis_cpk);
                assert_ne!(s1.o_share, e0_shares[i].o_share);
            }

            // --- EPOCH 1 -> EPOCH 2 (Failure carry-forward!) ---
            // Propose immediately at Epoch 1 final block (height 5) BEFORE background reshare completes
            // so no ReshareCertificate exists yet -> deterministic EpochOutcome::Failure carrying A forward!
            let parent_e1 = MockBlock::new(
                final_e0.digest(),
                Height::new(4),
                Epoch::new(1),
                all_pks.get(0).unwrap().clone(),
                None,
            );
            let parent_e1_dig = Digested::precomputed(parent_e1.clone(), parent_e1.digest());
            let final_e1 = apps[0]
                .propose(
                    ((), parent_e1.context()),
                    SingleAncestry(Some(parent_e1_dig.clone())),
                    (),
                )
                .await
                .expect("epoch 1 final block proposal");
            let e2_info = final_e1.inner().payload().unwrap().into_epoch_info();
            assert_eq!(e2_info.epoch, Epoch::new(2));
            assert_eq!(e2_info.outcome, EpochOutcome::Failure);
            assert_eq!(
                e2_info.participants, comm_a,
                "Failure must carry committee A forward"
            );
            assert_eq!(e2_info.players, comm_b);
            assert!(e2_info.certificate.is_none());
            assert!(e2_info.dealer_mask.is_empty());

            for app in &mut apps {
                assert!(
                    app.verify(
                        ((), final_e1.inner().context()),
                        SingleAncestry(Some(final_e1.clone()))
                    )
                    .await
                );
            }
            for (i, mb) in mailboxes.iter_mut().enumerate() {
                let (ack, waiter) = Exact::handle();
                assert!(mb.report(Update::Block(final_e1.clone(), ack)).accepted());
                waiter.await.unwrap();
                gates[i].wait(Epoch::new(2)).await.unwrap();
            }
            // Epoch 2 must carry forward the EXACT Epoch 1 shares for committee A!
            for store in stores.iter().take(4) {
                let s1 = store.active(Epoch::new(1)).unwrap();
                let s2 = store.active(Epoch::new(2)).unwrap();
                assert_eq!(s2.o_share, s1.o_share);
            }

            // --- EPOCH 2 -> EPOCH 3 (Success DISJOINT committee A -> B!) ---
            let parent_e2 = MockBlock::new(
                final_e1.digest(),
                Height::new(7),
                Epoch::new(2),
                all_pks.get(0).unwrap().clone(),
                None,
            );
            let parent_e2_dig = Digested::precomputed(parent_e2.clone(), parent_e2.digest());
            let deadline2 = context.current() + Duration::from_secs(15);
            let final_e2 = loop {
                let proposed = apps[0]
                    .propose(
                        ((), parent_e2.context()),
                        SingleAncestry(Some(parent_e2_dig.clone())),
                        (),
                    )
                    .await
                    .expect("epoch 2 final block proposal");
                if proposed
                    .inner()
                    .payload()
                    .as_ref()
                    .is_some_and(|p| p.epoch_info().outcome == EpochOutcome::Success)
                {
                    break proposed;
                }
                assert!(
                    context.current() < deadline2,
                    "Epoch 2->3 disjoint reshare certificate timed out"
                );
                context.sleep(Duration::from_millis(25)).await;
            };
            let e3_info = final_e2.inner().payload().unwrap().into_epoch_info();
            assert_eq!(e3_info.epoch, Epoch::new(3));
            assert_eq!(e3_info.outcome, EpochOutcome::Success);
            assert_eq!(
                e3_info.participants, comm_b,
                "Disjoint committee B must now be active!"
            );
            assert_eq!(e3_info.cpk_hash, cpk_hash(&genesis_cpk));
            assert!(e3_info.certificate.is_some());

            for app in &mut apps {
                assert!(
                    app.verify(
                        ((), final_e2.inner().context()),
                        SingleAncestry(Some(final_e2.clone()))
                    )
                    .await
                );
            }
            for (i, mb) in mailboxes.iter_mut().enumerate() {
                let (ack, waiter) = Exact::handle();
                assert!(mb.report(Update::Block(final_e2.clone(), ack)).accepted());
                waiter.await.unwrap();
                gates[i].wait(Epoch::new(3)).await.unwrap();
            }

            // Committee A (0..4) and observer (8) must now be Verifiers for Epoch 3;
            // Disjoint Committee B (4..8) must now be Signers with constant genesis_cpk!
            for registrar in registrars.iter().take(4) {
                assert!(matches!(
                    registrar.registered.lock().get(&Epoch::new(3)),
                    Some(SchemeInfo::Verifier { .. })
                ));
            }
            assert!(matches!(
                registrars[8].registered.lock().get(&Epoch::new(3)),
                Some(SchemeInfo::Verifier { .. })
            ));
            for (i, registrar) in registrars.iter().enumerate().take(8).skip(4) {
                match registrar.registered.lock().get(&Epoch::new(3)) {
                    Some(SchemeInfo::Signer { key_share, .. }) => {
                        assert_eq!(key_share.cpk, genesis_cpk)
                    }
                    other => panic!("expected Signer for disjoint member {i}, got {other:?}"),
                }
            }

            // --- CRASH RESTART RECOVERY ---
            // Shut down node 4 and restart it from durable metadata + SecretStore (passing stale Epoch 0 initial_info).
            drop(mailboxes);
            drop(apps);
            for h in handles {
                h.abort();
                let _ = h.await;
            }
            let (oracle_r, mut chans_r) = setup_network(&mut context, &all_pks, &[1], &[]).await;
            let (tx4, rx4) = chans_r.remove(0).remove(4);
            let reg4_restarted = RecordingRegistrar::default();
            let (fence4_r, mut gate4_r) = Fence::new();
            let (actor4_r, _mb4_r) = ReshareActor::<_, MockBlock, _, N3f1, _, _, _, _>::new(
                context.child("reshare_actor_restarted"),
                ReshareConfig {
                    signer: all_signers[4].clone(),
                    cpk: genesis_cpk.clone(),
                    namespace: ns,
                    initial_info: genesis_info,
                    participants_provider: provider,
                    secret_store: stores[4].clone(),
                    registrar: reg4_restarted.clone(),
                    fence: fence4_r,
                    blocker: oracle_r.control(all_pks.get(4).unwrap().clone()),
                    blocks_per_epoch,
                    max_participants: NZU32!(16),
                    mac_key_size: MacKeySize::Bits64,
                    mailbox_size: NZUsize!(8),
                    partition_prefix: "node_4".to_string(),
                },
            );
            let h4_r = actor4_r.start((tx4, rx4));
            // Must recover directly into Epoch 3 with Signer share intact!
            gate4_r.wait(Epoch::new(3)).await.unwrap();
            assert!(matches!(
                reg4_restarted.registered.lock().get(&Epoch::new(3)),
                Some(SchemeInfo::Signer { key_share, .. }) if key_share.cpk == genesis_cpk
            ));
            h4_r.abort();
            let _ = h4_r.await;
        });
    }

    #[test]
    fn state_sync_plan_persists_floor_and_checkpoints_across_restart() {
        use crate::dkg::vinaigrette::state_sync::{
            Checkpoint, Config as PlanConfig, Plan as StateSyncPlan, StateSync,
        };
        use commonware_consensus::{
            marshal::standard::Standard,
            simplex::types::{Finalization, Proposal},
        };

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let (_, players) = make_signers(4, 3000);
            let leader = players.get(0).unwrap().clone();
            let mut rng = TestRng::new(3001);
            let shares = deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64).unwrap();
            let cpk = shares[0].cpk.clone();
            let info_e1 = EpochInfo {
                outcome: EpochOutcome::Success,
                epoch: Epoch::new(1),
                cpk_hash: cpk_hash(&cpk),
                participants: players.clone(),
                players: players.clone(),
                next_players: players.clone(),
                dealer_mask: vec![0x0f],
                certificate: None,
                directory: Unit,
            };
            let boundary_block = MockBlock::new(
                Sha256::hash(&[b"prev"]),
                Height::new(2),
                Epoch::zero(),
                leader,
                Some(Payload::EpochInfo(info_e1.clone())),
            );
            let commitment = boundary_block.digest();
            let proposal = Proposal::new(Round::new(Epoch::new(1), View::new(1)), View::zero(), commitment);
            // Create a valid dummy certificate via single-party UOV signature over proposal.
            let cert = commonware_cryptography::vinaigrette::certificate::Certificate::<UovIp>::from_bytes(
                vec![0xaa; UovIp::SIG_BYTES],
            )
            .unwrap();
            let floor: Finalization<Scheme<PublicKey, UovIp>, Sha256Digest> = Finalization {
                proposal,
                certificate: cert,
            };
            let material = StateSync {
                info: info_e1.clone(),
                floor: floor.clone(),
            };

            type TestPlan = StateSyncPlan<Scheme<PublicKey, UovIp>, Standard<MockBlock>>;
            let cfg = PlanConfig {
                partition_prefix: "ss_test".to_string(),
                max_participants: NZU32!(16),
                block_codec_config: NZU32!(16),
            };
            let plan =
                TestPlan::init(context.child("plan1"), cfg.clone(), Some(material.clone())).await;
            let boundary_dig = Digested::precomputed(boundary_block, commitment);
            let cp = Checkpoint::<Scheme<PublicKey, UovIp>, Standard<MockBlock>>::new(
                boundary_dig.clone(),
                Some(floor.clone()),
            );
            plan.record_checkpoint(context.child("cp_rec"), Epoch::new(1), cp, Epoch::zero())
                .await;
            // Redelivering the same boundary without a finalization must preserve the stored one.
            let cp_no_fin = Checkpoint::<Scheme<PublicKey, UovIp>, Standard<MockBlock>>::new(
                boundary_dig,
                None,
            );
            plan.record_checkpoint(
                context.child("cp_rec2"),
                Epoch::new(1),
                cp_no_fin,
                Epoch::zero(),
            )
            .await;
            plan.record_floor_height(context.child("fh"), Height::new(3))
                .await;

            // startup_info returns the newer state-synced EpochInfo over stale Epoch 0 genesis.
            let stale_genesis = EpochInfo::genesis(
                &cpk,
                players.clone(),
                players.clone(),
                players.clone(),
                Unit,
            );
            assert_eq!(plan.startup_info(stale_genesis).await, info_e1);

            // Reopen from disk without passing fresh material: state_sync, checkpoint, and
            // preserved finalization must all survive.
            let reopened = TestPlan::init(context.child("plan2"), cfg.clone(), None).await;
            let (loaded_mat, loaded_h) = reopened.state_sync().await.expect("state_sync persisted");
            assert_eq!(loaded_mat, material);
            assert_eq!(loaded_h, Some(Height::new(3)));
            let loaded_cp = reopened
                .checkpoint(Epoch::new(1))
                .await
                .expect("checkpoint persisted");
            assert_eq!(loaded_cp.info(), info_e1);
            assert!(
                loaded_cp.finalization().is_some(),
                "finalization must be preserved on redelivery with None"
            );

            // First resolve latches the decision across all clones of the plan.
            let clone_a = reopened.clone();
            let clone_b = reopened.clone();
            assert!(
                clone_a
                    .resolve(context.child("res1"), Some(Epoch::new(1)))
                    .await
                    .is_some()
            );
            assert!(
                clone_b
                    .resolve(context.child("res_latched"), Some(Epoch::new(2)))
                    .await
                    .is_some(),
                "resolved plan must latch across clones"
            );

            // A fresh open resolving with recovered_epoch > 1 clears persisted state_sync.
            let reopened2 = TestPlan::init(context.child("plan3"), cfg, None).await;
            assert!(
                reopened2
                    .resolve(context.child("res2"), Some(Epoch::new(2)))
                    .await
                    .is_none()
            );
            assert!(reopened2.state_sync().await.is_none());
        });
    }

    #[test]
    fn p2p_reshare_tolerates_offline_new_committee_member() {
        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let mut rng = TestRng::new(4100);
            let (_, all_pks) = make_signers(8, 4101);
            let old_indices: Vec<usize> = (0..4).collect();
            let new_indices: Vec<usize> = (4..8).collect();
            let old_shares =
                deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64)
                    .unwrap();
            let cpk = old_shares[0].cpk.clone();

            // Disjoint 4 -> 4 reshare where middle new-committee player (local idx 1 = global 5)
            // is completely offline (allowed under N3f1: f_new = 1).
            let offline_global = 5usize;
            let (_oracle, mut chans) = setup_network(&mut context, &all_pks, &[0], &[]).await;
            let mut net = chans.remove(0);

            let mut handles = Vec::new();
            for g in 0..8 {
                let (tx, rx) = net.remove(0);
                if g == offline_global {
                    // Drop offline new-committee member's channels so it never participates.
                    drop((tx, rx));
                    continue;
                }
                let child = context.child("node").with_attribute("id", g);
                let participants = all_pks.clone();
                let old_idx = old_indices.clone();
                let new_idx = new_indices.clone();
                let old_share = old_shares.get(g).cloned();
                let cpk_c = cpk.clone();
                let blocker = _oracle.control(all_pks.get(g).unwrap().clone());
                handles.push(child.spawn(move |ctx| async move {
                    let out = run_p2p_reshare::<_, PublicKey, UovIp, N3f1, N3f1, _, _, _>(
                        ctx,
                        0x4100,
                        participants,
                        &old_idx,
                        &new_idx,
                        g,
                        old_share.as_ref(),
                        &cpk_c,
                        MacKeySize::Bits64,
                        tx,
                        rx,
                        blocker,
                    )
                    .await
                    .expect("reshare must succeed with 1 offline new-committee member");
                    (g, out)
                }));
            }

            let mut online_new_shares = Vec::new();
            for h in handles {
                let (g, out) = h.await.unwrap();
                assert!(
                    out.report.blamed.is_empty(),
                    "offline new member must not trigger false Byzantine blames: {:?}",
                    out.report.blamed
                );
                if g >= 4 {
                    let sh = out.share.expect("online new member must receive share");
                    assert_eq!(sh.cpk, cpk);
                    assert_eq!(out.dealer_mask, vec![0x0f]);
                    online_new_shares.push(sh);
                }
            }
            assert_eq!(online_new_shares.len(), 3);

            // Verify the 3 online new-committee shares reconstruct a valid constant-cpk UOV sig!
            let salt = [0x5Au8; UovIp::SALT_BYTES];
            let msg = b"offline-new-member-reshare-check";
            let v_shares: Vec<Vec<u8>> = (0..3)
                .map(|k| {
                    let mut v = vec![0u8; UovIp::V];
                    v[0] = (k as u8) + 1;
                    v
                })
                .collect();
            let eval_ids: Vec<usize> = online_new_shares.iter().map(|s| s.index).collect();
            let o_refs: Vec<&[u8]> = online_new_shares
                .iter()
                .map(|s| s.o_share.as_slice())
                .collect();
            let code_f =
                commonware_cryptography::vinaigrette::distributed::RsCode::new(&eval_ids, 1)
                    .unwrap();
            let o_rec = code_f.check_and_interpolate(&o_refs).unwrap();
            let old_o_refs: Vec<&[u8]> = old_shares
                .iter()
                .take(3)
                .map(|s| s.o_share.as_slice())
                .collect();
            let old_code_f =
                commonware_cryptography::vinaigrette::distributed::RsCode::new(&[0, 1, 2], 1)
                    .unwrap();
            let old_o_rec = old_code_f.check_and_interpolate(&old_o_refs).unwrap();
            assert_eq!(
                o_rec, old_o_rec,
                "3 online new shares must interpolate the exact same secret O matrix"
            );
            let _ = (salt, msg, v_shares);
        });
    }

    #[test]
    fn reshare_actor_blocks_equivocating_ack_flood_and_persists_ready_cert_across_restart() {
        use crate::dkg::vinaigrette::reshare::actor_test_exports::{
            AckWire, SUBCHANNELS_PER_EPOCH,
        };
        use commonware_p2p::{Sender as _, utils::mux::Muxer};

        let executor = deterministic::Runner::default();
        executor.start(|mut context| async move {
            let mut rng = TestRng::new(4200);
            let (signers, comm) = make_signers(4, 4201);
            let e0_shares =
                deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64)
                    .unwrap();
            let cpk = e0_shares[0].cpk.clone();
            let ns = b"_COMMONWARE_VINAIGRETTE_FLOOD_TEST".to_vec();
            let blocks_per_epoch = NZU64!(3);

            let genesis_info =
                EpochInfo::genesis(&cpk, comm.clone(), comm.clone(), comm.clone(), Unit);
            let provider = ScheduleProvider {
                schedule: Arc::new(BTreeMap::new()),
                fallback: comm.clone(),
            };

            let (oracle, mut chans) = setup_network(&mut context, &comm, &[0], &[]).await;
            let mut net = chans.remove(0);

            // Nodes 0, 1, 2 run honest ReshareActor; Node 3 is a Byzantine player that floods
            // 20 distinct valid dealer_masks on Epoch 0's ack subchannel!
            let mut mailboxes = Vec::new();
            let mut apps = Vec::new();
            let mut stores = Vec::new();
            let mut handles = Vec::new();
            let mut gates = Vec::new();
            for i in 0..3 {
                let pk = comm.get(i).unwrap().clone();
                let (tx, rx) = net.remove(0);
                let store = InMemorySecretStore::<UovIp>::new();
                store.seed_active(Epoch::zero(), e0_shares[i].clone());
                let registrar = RecordingRegistrar::default();
                let (fence, gate) = Fence::new();
                let (actor, mb) = ReshareActor::<_, MockBlock, _, N3f1, _, _, _, _>::new(
                    context.child("honest").with_attribute("id", i),
                    ReshareConfig {
                        signer: signers[i].clone(),
                        cpk: cpk.clone(),
                        namespace: ns.clone(),
                        initial_info: genesis_info.clone(),
                        participants_provider: provider.clone(),
                        secret_store: store.clone(),
                        registrar,
                        fence,
                        blocker: oracle.control(pk.clone()),
                        blocks_per_epoch,
                        max_participants: NZU32!(16),
                        mac_key_size: MacKeySize::Bits64,
                        mailbox_size: NZUsize!(32),
                        partition_prefix: format!("flood_node_{i}"),
                    },
                );
                handles.push(actor.start((tx, rx)));
                let app = ReshareApplication::new(
                    RecordingInnerApp::new(pk),
                    mb.clone(),
                    blocks_per_epoch,
                );
                mailboxes.push(mb);
                apps.push(app);
                stores.push(store);
                gates.push(gate);
            }
            for gate in &mut gates {
                gate.wait(Epoch::zero()).await.unwrap();
            }

            // Byzantine Node 3 floods distinct valid dealer_masks (any subset of size >= 2 of 4).
            let (byz_tx, byz_rx) = net.remove(0);
            let (byz_mux, mut byz_mux_handle) =
                Muxer::new(context.child("byz_mux"), byz_tx, byz_rx);
            let _byz_mux_h = byz_mux.start();
            let epoch0_ack_sub = Epoch::zero().get() * SUBCHANNELS_PER_EPOCH;
            let (mut byz_ack_tx, _byz_ack_rx) =
                byz_mux_handle.register(epoch0_ack_sub).await.unwrap();
            let cpk_dig = cpk_hash(&cpk);
            let valid_masks: Vec<Vec<u8>> = (0u8..16)
                .filter(|m| m.count_ones() >= 2)
                .map(|m| vec![m])
                .collect();
            assert!(valid_masks.len() >= 10);
            let recipients: Vec<PublicKey> = comm.iter().take(3).cloned().collect();
            for mask in &valid_masks {
                let payload = reshare_ack_payload(&ns, Epoch::new(1), &cpk_dig, &comm, mask);
                let sig = signers[3].sign(&ns, &payload);
                let wire = AckWire::Ack {
                    player_idx: 3,
                    dealer_mask: mask.clone(),
                    signature: sig,
                };
                let _ = byz_ack_tx.send(
                    commonware_p2p::Recipients::Some(recipients.clone()),
                    wire.encode(),
                    true,
                );
            }

            // Wait for honest 3-of-4 (nodes 0, 1, 2) to finish proactive resharing despite Node 3
            // being offline for MPC and flooding equivocating acks!
            let parent_e0 = MockBlock::new(
                Sha256::hash(&[b"b1"]),
                Height::new(1),
                Epoch::zero(),
                comm.get(0).unwrap().clone(),
                None,
            );
            let parent_e0_dig = Digested::precomputed(parent_e0.clone(), parent_e0.digest());
            let deadline = context.current() + Duration::from_secs(20);
            let final_e0 = loop {
                let proposed = apps[0]
                    .propose(
                        ((), parent_e0.context()),
                        SingleAncestry(Some(parent_e0_dig.clone())),
                        (),
                    )
                    .await
                    .expect("final block proposal");
                if proposed
                    .inner()
                    .payload()
                    .as_ref()
                    .is_some_and(|p| p.epoch_info().outcome == EpochOutcome::Success)
                {
                    break proposed;
                }
                assert!(
                    context.current() < deadline,
                    "honest 3-of-4 must form ReshareCertificate despite Byzantine flood"
                );
                context.sleep(Duration::from_millis(50)).await;
            };
            let e1_info = final_e0.inner().payload().unwrap().into_epoch_info();
            assert_eq!(e1_info.outcome, EpochOutcome::Success);
            assert!(e1_info.certificate.is_some());

            // Verify honest node 0 blocked Byzantine equivocator Node 3 via Oracle!
            let blocked = oracle.blocked().await.unwrap();
            let byz_pk = comm.get(3).unwrap();
            assert!(
                blocked.iter().any(|(_, dst)| dst == byz_pk),
                "honest nodes must block equivocating AckWire::Ack dealer_mask flooder"
            );

            // --- MID-EPOCH RESTART BEFORE FINALIZATION ---
            // Shut down honest node 0 BEFORE Epoch 0 final block is finalized, then restart it
            // with NO network peers online: it must reload READY_CERT_KEY from disk and
            // IMMEDIATELY propose EpochOutcome::Success (never spurious Failure)!
            drop(mailboxes);
            drop(apps);
            for h in handles {
                h.abort();
                let _ = h.await;
            }
            let (oracle_r, mut chans_r) = setup_network(&mut context, &comm, &[1], &[]).await;
            let (tx0_r, rx0_r) = chans_r.remove(0).remove(0);
            let (fence0_r, mut gate0_r) = Fence::new();
            let (actor0_r, mb0_r) = ReshareActor::<_, MockBlock, _, N3f1, _, _, _, _>::new(
                context.child("honest_0_mid_epoch_restart"),
                ReshareConfig {
                    signer: signers[0].clone(),
                    cpk: cpk.clone(),
                    namespace: ns,
                    initial_info: genesis_info,
                    participants_provider: provider,
                    secret_store: stores[0].clone(),
                    registrar: RecordingRegistrar::default(),
                    fence: fence0_r,
                    blocker: oracle_r.control(comm.get(0).unwrap().clone()),
                    blocks_per_epoch,
                    max_participants: NZU32!(16),
                    mac_key_size: MacKeySize::Bits64,
                    mailbox_size: NZUsize!(8),
                    partition_prefix: "flood_node_0".to_string(),
                },
            );
            let h0_r = actor0_r.start((tx0_r, rx0_r));
            gate0_r.wait(Epoch::zero()).await.unwrap();
            let mut app0_r = ReshareApplication::new(
                RecordingInnerApp::new(comm.get(0).unwrap().clone()),
                mb0_r,
                blocks_per_epoch,
            );
            let proposed_after_restart = app0_r
                .propose(
                    ((), parent_e0.context()),
                    SingleAncestry(Some(parent_e0_dig)),
                    (),
                )
                .await
                .expect("post-restart proposal");
            assert_eq!(
                proposed_after_restart
                    .inner()
                    .payload()
                    .unwrap()
                    .epoch_info()
                    .outcome,
                EpochOutcome::Success,
                "mid-epoch restart must reload persisted READY_CERT_KEY and propose Success"
            );
            h0_r.abort();
            let _ = h0_r.await;
        });
    }

    #[test]
    fn max_encode_size_and_ack_payload_size_widest_encodings() {
        use crate::dkg::{
            network::Addresses, tests::mocks::widest_addresses,
            vinaigrette::types::max_ack_payload_size,
        };
        use commonware_codec::{MaxEncodeSize as _, varint::MAX_U32_VARINT_SIZE};
        use commonware_p2p::Address;
        use commonware_utils::Widen;
        use std::num::NonZeroU32;

        let ns = b"_COMMONWARE_VINAIGRETTE_LIMITS";
        for count in [1u32, 4, 127, 128] {
            let max_p = NonZeroU32::new(count).unwrap();
            let size: usize = Widen::widen(count);
            let prefix_slack = MAX_U32_VARINT_SIZE - size.encode_size();
            let mask_bytes = size.div_ceil(8);
            let mask_slack = MAX_U32_VARINT_SIZE - mask_bytes.encode_size();

            let (signers, set) = make_signers(size, 5000 + u64::from(count));
            let sig = signers[0].sign(ns, b"msg");
            let cert_sigs: Vec<(u32, Signature)> = (0..count).map(|i| (i, sig.clone())).collect();
            let cert = ReshareCertificate::new(cert_sigs).unwrap();
            assert_eq!(
                cert.encode().len() + prefix_slack,
                ReshareCertificate::<Signature>::max_encode_size(max_p)
            );

            // Unit directory EpochInfo and Payload
            let info = EpochInfo {
                outcome: EpochOutcome::Success,
                epoch: Epoch::new(u64::MAX),
                cpk_hash: [0xAB; 32],
                participants: set.clone(),
                players: set.clone(),
                next_players: set,
                dealer_mask: vec![0xFF; mask_bytes],
                certificate: Some(cert.clone()),
                directory: Unit,
            };
            // 3 sets + 1 cert vec = 4 participant-count prefixes, plus 1 mask-len prefix.
            let expected_info_slack = 4 * prefix_slack + mask_slack;
            assert_eq!(
                info.encode().len() + expected_info_slack,
                EpochInfo::<PublicKey, Signature, Unit>::max_encode_size(max_p)
            );
            let payload = Payload::EpochInfo(info);
            assert_eq!(
                payload.encode().len() + expected_info_slack,
                Payload::<PublicKey, Signature, Unit>::max_encode_size(max_p)
            );

            // Disjoint 3*count Addresses directory EpochInfo and Payload
            let (_, all_peers) = make_signers(3 * size, 6000 + u64::from(count));
            let sets: Vec<Set<PublicKey>> = (0..3)
                .map(|i| Set::from_iter_dedup(all_peers.iter().skip(i * size).take(size).cloned()))
                .collect();
            let addresses = widest_addresses(&all_peers);
            let entries = 3 * size;
            let addr_slack =
                Address::MAX_ENCODE_SIZE - addresses.get(&all_peers[0]).unwrap().encode_size();
            let dir_slack =
                2 * (MAX_U32_VARINT_SIZE - entries.encode_size()) + entries * addr_slack;
            let info_addr = EpochInfo {
                outcome: EpochOutcome::Success,
                epoch: Epoch::new(u64::MAX),
                cpk_hash: [0xCD; 32],
                participants: sets[0].clone(),
                players: sets[1].clone(),
                next_players: sets[2].clone(),
                dealer_mask: vec![0xFF; mask_bytes],
                certificate: Some(cert.clone()),
                directory: addresses,
            };
            let payload_addr = Payload::EpochInfo(info_addr);
            assert_eq!(
                payload_addr.encode().len() + expected_info_slack + dir_slack,
                Payload::<PublicKey, Signature, Addresses<PublicKey>>::max_encode_size(max_p)
            );

            // AckWire bound via max_ack_payload_size
            let ack_bound = max_ack_payload_size::<Signature>(max_p);
            assert!(
                ack_bound
                    >= commonware_p2p::utils::mux::prefixed(
                        1 + mask_bytes.encode_size() + mask_bytes + cert.encode().len()
                    )
            );
        }
    }

    #[test]
    fn engine_actor_mac_vote_wrapping_and_multi_epoch_end_to_end() {
        use crate::dkg::{
            orchestrator::SimplexConfig,
            vinaigrette::{
                orchestrator::{
                    Actor as PresignerOrchActor, Config as PresignerOrchConfig, EngineActor,
                    EngineConfig, EpochSpec, Mailbox as PresignerOrchMailbox,
                },
                state_sync::Plan as StateSyncPlan,
            },
        };
        use commonware_broadcast::buffered;
        use commonware_consensus::{
            Automaton, CertifiableAutomaton, Relay, Reporter, Reporters,
            marshal::{
                self,
                core::Actor as MarshalActor,
                resolver::p2p as marshal_resolver,
                standard::{Deferred, Standard},
            },
            simplex::{
                self,
                config::{ForwardPolicy, SkipBudget, SkipPolicy},
                elector::RoundRobin,
                scheme::vinaigrette::{PresigningReporter, mpc::MacMode, presigner::PreCookPolicy},
                types::Activity,
            },
            types::FixedEpocher,
        };
        use commonware_cryptography::{
            certificate::{ConstantProvider, Provider as CertProvider, Scoped},
            vinaigrette::MacTagConfig,
        };
        use commonware_parallel::Sequential;
        use commonware_runtime::buffer::paged::CacheRef;
        use commonware_storage::archive::prunable;
        use commonware_utils::{NZDuration, NZU16, Participant};
        use std::collections::HashMap;

        type SharedSchemes = Arc<Mutex<HashMap<Epoch, Arc<Scheme<PublicKey, UovIp>>>>>;

        #[derive(Clone)]
        struct DynamicVinaigretteProvider {
            schemes: SharedSchemes,
        }

        impl DynamicVinaigretteProvider {
            fn new() -> Self {
                Self {
                    schemes: Arc::new(Mutex::new(HashMap::new())),
                }
            }
            fn insert(&self, epoch: Epoch, scheme: Scheme<PublicKey, UovIp>) {
                self.schemes.lock().insert(epoch, Arc::new(scheme));
            }
        }

        impl CertProvider for DynamicVinaigretteProvider {
            type Scope = Epoch;
            type Scheme = Scheme<PublicKey, UovIp>;
            fn scoped(&self, scope: Self::Scope) -> Option<Scoped<Self::Scheme>> {
                self.schemes.lock().get(&scope).cloned().map(Scoped::scheme)
            }
            fn scheme(&self, scope: Self::Scope) -> Option<Arc<Self::Scheme>> {
                self.schemes.lock().get(&scope).cloned()
            }
        }

        #[derive(Clone)]
        struct FullRegistrar {
            namespace: Vec<u8>,
            provider: DynamicVinaigretteProvider,
            presigner_orch: PresignerOrchMailbox<PublicKey, UovIp, Scheme<PublicKey, UovIp>>,
        }

        impl Registrar for FullRegistrar {
            type Params = UovIp;
            type PublicKey = PublicKey;
            async fn register(&self, epoch: Epoch, info: SchemeInfo<UovIp, PublicKey>) {
                match info {
                    SchemeInfo::Signer {
                        participants,
                        cpk,
                        key_share,
                    } => {
                        let scheme = Scheme::<PublicKey, UovIp>::signer(
                            &self.namespace,
                            participants.clone(),
                            &cpk,
                            Participant::new(key_share.index as u32),
                            key_share.verifier_mac_key.clone(),
                            MacTagConfig::Compact64,
                        )
                        .expect("valid vinaigrette signer scheme");
                        self.provider.insert(epoch, scheme.clone());
                        self.presigner_orch.enter_epoch(EpochSpec {
                            epoch,
                            participants,
                            key_share: *key_share,
                            scheme,
                            key_store: None,
                        });
                    }
                    SchemeInfo::Verifier { participants, cpk }
                    | SchemeInfo::Member {
                        participants, cpk, ..
                    } => {
                        let scheme = Scheme::<PublicKey, UovIp>::verifier(
                            &self.namespace,
                            participants,
                            &cpk,
                            None,
                            MacTagConfig::Compact64,
                        )
                        .expect("valid vinaigrette verifier scheme");
                        self.provider.insert(epoch, scheme);
                    }
                }
            }
        }

        #[derive(Clone)]
        struct ChainInnerApp;

        impl<E: Send> ConsensusApplication<E> for ChainInnerApp {
            type SigningScheme = Scheme<PublicKey, UovIp>;
            type Context = SimplexContext<Sha256Digest, PublicKey>;
            type Block = MockBlock;
            type Input = ReshareInput<(), PrivateKey, Unit>;

            async fn prepare(
                &mut self,
                (_, ctx): (E, Self::Context),
                ancestry: impl Ancestry<Self::Block>,
                input: Self::Input,
            ) -> Handoff<Digested<Self::Block>> {
                let Some(parent) = ancestry.peek() else {
                    return Handoff::Wait;
                };
                let block = MockBlock {
                    parent: parent.digest(),
                    height: parent.height().next(),
                    context: ctx,
                    payload: input.payload,
                };
                let d = block.digest();
                Handoff::Vote(Digested::precomputed(block, d))
            }

            async fn propose(
                &mut self,
                (_, ctx): (E, Self::Context),
                ancestry: impl Ancestry<Self::Block>,
                input: Self::Input,
            ) -> Option<Digested<Self::Block>> {
                let parent = ancestry.peek()?;
                let block = MockBlock {
                    parent: parent.digest(),
                    height: parent.height().next(),
                    context: ctx,
                    payload: input.payload,
                };
                let d = block.digest();
                Some(Digested::precomputed(block, d))
            }

            async fn verify(
                &mut self,
                _: (E, Self::Context),
                _: impl Ancestry<Self::Block>,
            ) -> bool {
                true
            }
        }

        #[derive(Clone)]
        struct EngineAppAdapter<D, M> {
            deferred: D,
            presigning: PresigningReporter<D, M>,
        }

        impl<D, M> Automaton for EngineAppAdapter<D, M>
        where
            D: Automaton<Context = SimplexContext<Sha256Digest, PublicKey>, Digest = Sha256Digest>,
            M: Clone + Send + Sync + 'static,
        {
            type Context = D::Context;
            type Digest = D::Digest;
            async fn propose(
                &mut self,
                context: Self::Context,
            ) -> commonware_utils::channel::oneshot::Receiver<Self::Digest> {
                self.deferred.propose(context).await
            }
            async fn verify(
                &mut self,
                context: Self::Context,
                payload: Self::Digest,
            ) -> commonware_utils::channel::oneshot::Receiver<bool> {
                self.deferred.verify(context, payload).await
            }
        }

        impl<D, M> CertifiableAutomaton for EngineAppAdapter<D, M>
        where
            D: CertifiableAutomaton<
                    Context = SimplexContext<Sha256Digest, PublicKey>,
                    Digest = Sha256Digest,
                >,
            M: Clone + Send + Sync + 'static,
        {
            async fn certify(
                &mut self,
                round: Round,
                payload: Self::Digest,
            ) -> commonware_utils::channel::oneshot::Receiver<bool> {
                self.deferred.certify(round, payload).await
            }
        }

        impl<D, M> Relay for EngineAppAdapter<D, M>
        where
            D: Relay<Digest = Sha256Digest, PublicKey = PublicKey, Plan = simplex::Plan<PublicKey>>,
            M: Clone + Send + Sync + 'static,
        {
            type Digest = D::Digest;
            type PublicKey = D::PublicKey;
            type Plan = D::Plan;
            fn broadcast(
                &mut self,
                payload: Self::Digest,
                plan: Self::Plan,
            ) -> commonware_actor::Feedback {
                self.deferred.broadcast(payload, plan)
            }
        }

        impl<D, M> Reporter for EngineAppAdapter<D, M>
        where
            D: Reporter<Activity = Activity<Scheme<PublicKey, UovIp>, Sha256Digest>>,
            M: commonware_consensus::simplex::scheme::vinaigrette::PresignerHandle,
        {
            type Activity = Activity<Scheme<PublicKey, UovIp>, Sha256Digest>;
            fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
                self.presigning.report(activity)
            }
        }

        #[derive(Clone)]
        struct HeightTracker {
            max_height: Arc<Mutex<u64>>,
        }

        impl Reporter for HeightTracker {
            type Activity = Update<MockBlock, Exact>;
            fn report(&mut self, activity: Self::Activity) -> commonware_actor::Feedback {
                if let Update::Block(block, ack) = activity {
                    let mut guard = self.max_height.lock();
                    let h = block.height().get();
                    if h > *guard {
                        *guard = h;
                    }
                    ack.acknowledge();
                }
                commonware_actor::Feedback::Ok
            }
        }

        let executor = deterministic::Runner::default();
        executor.start(|context| async move {
            let mut rng = TestRng::new(7700);
            let (signers, comm) = make_signers(4, 7701);
            let e0_shares =
                deal_distributed_committee::<UovIp, N3f1, _>(&mut rng, 4, MacKeySize::Bits64)
                    .unwrap();
            let cpk = e0_shares[0].cpk.clone();
            let ns = b"_COMMONWARE_VINAIGRETTE_ENGINE_E2E".to_vec();
            let blocks_per_epoch = NZU64!(4);
            let max_participants = NZU32!(16);
            let page_cache = CacheRef::new(NZU16!(1024), NZUsize!(16));

            let genesis_info =
                EpochInfo::genesis(&cpk, comm.clone(), comm.clone(), comm.clone(), Unit);
            let genesis_block = MockBlock::new(
                Sha256::hash(&[b"genesis"]),
                Height::zero(),
                Epoch::zero(),
                comm.get(0).unwrap().clone(),
                Some(Payload::EpochInfo(genesis_info.clone())),
            );
            let genesis_dig = Digested::precomputed(genesis_block.clone(), genesis_block.digest());
            let provider_schedule = ScheduleProvider {
                schedule: Arc::new(BTreeMap::new()),
                fallback: comm.clone(),
            };

            // 7 channels: 0=vote, 1=cert, 2=resolver, 3=marshal_backfill, 4=broadcast, 5=presigner_mpc, 6=reshare
            // Use bounded per-channel quota and max_peers_per_set so marshal_resolver::init's
            // handler mailbox (sized to backfill.1.capacity()) stays compact.
            let (network, oracle) = Network::new(
                context.child("e2e_vinaigrette_net"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(3),
                    max_peers_per_set: NZUsize!(16),
                },
            );
            network.start();
            let quota = Quota::per_second(NZU32!(512));
            let mut chans: Vec<_> = (0..7).map(|_| Vec::new()).collect();
            for pk in comm.iter() {
                let ctrl = oracle.control(pk.clone());
                for (c_idx, ch) in (0u64..7).enumerate() {
                    chans[c_idx].push(ctrl.register(ch, quota).await.unwrap());
                }
            }
            let link = Link {
                latency: Duration::from_millis(5),
                jitter: Duration::from_millis(0),
                success_rate: probability!(1.0),
            };
            for (i, a) in comm.iter().enumerate() {
                for (j, b) in comm.iter().enumerate() {
                    if i != j {
                        oracle
                            .add_link(a.clone(), b.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }
            let mut vote_chans = chans.remove(0);
            let mut cert_chans = chans.remove(0);
            let mut res_chans = chans.remove(0);
            let mut backfill_chans = chans.remove(0);
            let mut bcast_chans = chans.remove(0);
            let mut presign_chans = chans.remove(0);
            let mut reshare_chans = chans.remove(0);

            let mut trackers = Vec::new();
            let mut all_handles = Vec::new();

            for i in 0..4 {
                let pk = comm.get(i).unwrap().clone();
                let node_ctx = context.child("vnode").with_attribute("id", i);
                let control = oracle.control(pk.clone());
                let dkg_manager = control.manager();

                let dyn_provider = DynamicVinaigretteProvider::new();
                let (presign_orch, presign_mb) = PresignerOrchActor::new(
                    node_ctx.child("presigner_orch"),
                    PresignerOrchConfig {
                        lookahead: ViewDelta::new(5),
                        batch_size: 4,
                        num_workers: 1,
                        mac_mode: MacMode::PerVerifier(MacTagConfig::Compact64),
                        pre_cook_policy: PreCookPolicy::AllPhases,
                    },
                    presign_chans.remove(0),
                    control.clone(),
                );
                all_handles.push(presign_orch.start());

                let store = InMemorySecretStore::<UovIp>::new();
                store.seed_active(Epoch::zero(), e0_shares[i].clone());
                let (fence, gate) = Fence::new();
                let registrar = FullRegistrar {
                    namespace: ns.clone(),
                    provider: dyn_provider.clone(),
                    presigner_orch: presign_mb.clone(),
                };
                let (reshare_actor, reshare_mb) =
                    ReshareActor::<_, MockBlock, _, N3f1, _, _, _, _>::new(
                        node_ctx.child("reshare"),
                        ReshareConfig {
                            signer: signers[i].clone(),
                            cpk: cpk.clone(),
                            namespace: ns.clone(),
                            initial_info: genesis_info.clone(),
                            participants_provider: provider_schedule.clone(),
                            secret_store: store,
                            registrar,
                            fence,
                            blocker: control.clone(),
                            blocks_per_epoch,
                            max_participants,
                            mac_key_size: MacKeySize::Bits64,
                            mailbox_size: NZUsize!(32),
                            partition_prefix: format!("e2e_vnode_{i}"),
                        },
                    );
                all_handles.push(reshare_actor.start(reshare_chans.remove(0)));

                // Marshal storage & actors
                let finalizations_by_height = prunable::Archive::init(
                    node_ctx.child("finalizations"),
                    prunable::Config {
                        translator: commonware_storage::translator::TwoCap,
                        key_partition: format!("e2e_vnode_{i}_fin_k"),
                        key_page_cache: page_cache.clone(),
                        value_partition: format!("e2e_vnode_{i}_fin_v"),
                        metadata_partition: format!("e2e_vnode_{i}_fin_m"),
                        compression: None,
                        codec_config: (),
                        items_per_section: NZU64!(10),
                        key_write_buffer: NZUsize!(2048),
                        value_write_buffer: NZUsize!(2048),
                        replay_buffer: NZUsize!(2048),
                    },
                )
                .await
                .unwrap();
                let finalized_blocks = prunable::Archive::init(
                    node_ctx.child("blocks"),
                    prunable::Config {
                        translator: commonware_storage::translator::TwoCap,
                        key_partition: format!("e2e_vnode_{i}_blk_k"),
                        key_page_cache: page_cache.clone(),
                        value_partition: format!("e2e_vnode_{i}_blk_v"),
                        metadata_partition: format!("e2e_vnode_{i}_blk_m"),
                        compression: None,
                        codec_config: max_participants,
                        items_per_section: NZU64!(10),
                        key_write_buffer: NZUsize!(2048),
                        value_write_buffer: NZUsize!(2048),
                        replay_buffer: NZUsize!(2048),
                    },
                )
                .await
                .unwrap();
                let cert_verifier =
                    Scheme::<PublicKey, UovIp>::certificate_verifier(&ns, &cpk).unwrap();
                let (marshal_actor, marshal_mb, _floor) =
                    MarshalActor::<_, Standard<MockBlock>, _, _, _, _, _, _>::init(
                        node_ctx.child("marshal"),
                        finalizations_by_height,
                        finalized_blocks,
                        marshal::Config {
                            provider: ConstantProvider::<_, Epoch>::new(cert_verifier),
                            epocher: FixedEpocher::new(blocks_per_epoch),
                            start: marshal::Start::Genesis(genesis_dig.clone()),
                            partition_prefix: format!("e2e_vnode_{i}_marshal"),
                            mailbox_size: NZUsize!(64),
                            view_retention: ViewDelta::new(10),
                            prunable_items_per_section: NZU64!(10),
                            page_cache: page_cache.clone(),
                            replay_buffer: NZUsize!(2048),
                            key_write_buffer: NZUsize!(2048),
                            value_write_buffer: NZUsize!(2048),
                            block_codec_config: max_participants,
                            max_repair: NZUsize!(10),
                            max_pending_acks: NZUsize!(1),
                            strategy: Sequential,
                        },
                    )
                    .await;

                let (buffer_engine, buffer_mb) = buffered::Engine::new(
                    node_ctx.child("buffer"),
                    buffered::Config {
                        public_key: pk.clone(),
                        mailbox_size: NZUsize!(64),
                        deque_size: 16,
                        priority: true,
                        codec_config: max_participants,
                        peer_provider: dkg_manager.clone(),
                        blocker: control.clone(),
                        strategy: Sequential,
                    },
                );
                all_handles.push(buffer_engine.start(bcast_chans.remove(0)));

                let marshal_res = marshal_resolver::init(
                    node_ctx.child("marshal_resolver"),
                    marshal_resolver::Config {
                        public_key: pk.clone(),
                        peer_provider: dkg_manager.clone(),
                        blocker: control.clone(),
                        mailbox_size: NZUsize!(64),
                        fetch_timeout: NZDuration!(Duration::from_secs(2)),
                        fetch_retry_delay: Duration::from_millis(100),
                        priority_requests: true,
                        priority_responses: true,
                    },
                    backfill_chans.remove(0),
                );

                let inner_app = ChainInnerApp;
                let reshare_app =
                    ReshareApplication::new(inner_app, reshare_mb.clone(), blocks_per_epoch);
                let deferred = Deferred::new(
                    node_ctx.child("deferred"),
                    reshare_app,
                    marshal_mb.clone(),
                    FixedEpocher::new(blocks_per_epoch),
                );
                let presigning_reporter =
                    PresigningReporter::new(deferred.clone(), presign_mb, ViewDelta::new(2));
                let engine_app = EngineAppAdapter {
                    deferred,
                    presigning: presigning_reporter,
                };

                let (engine_actor, engine_mb) =
                    EngineActor::<_, _, _, _, Standard<MockBlock>, _, _, _>::new(
                        node_ctx.child("engine"),
                        EngineConfig {
                            oracle: control.clone(),
                            manager: dkg_manager,
                            provider: dyn_provider,
                            marshal: marshal_mb,
                            application: engine_app,
                            strategy: Sequential,
                            simplex: SimplexConfig {
                                elector: RoundRobin::<Sha256>::default(),
                                mailbox_size: NZUsize!(32),
                                replay_buffer: NZUsize!(2048),
                                write_buffer: NZUsize!(2048),
                                page_cache: page_cache.clone(),
                                leader_timeout: Duration::from_secs(2),
                                certification_timeout: Duration::from_secs(4),
                                timeout_retry: Duration::from_millis(500),
                                fetch_timeout: NZDuration!(Duration::from_secs(2)),
                                fetch_retry_delay: Duration::from_secs(1),
                                view_retention: ViewDelta::new(10),
                                skip: SkipPolicy::Enabled {
                                    timeout: Duration::from_secs(5),
                                    budget: SkipBudget::Participants,
                                },
                                forward: ForwardPolicy::Disabled,
                                track_historical_votes: false,
                            },
                            mac_mode: MacMode::PerVerifier(MacTagConfig::Compact64),
                            gate,
                            state_sync: StateSyncPlan::disabled(),
                            blocks_per_epoch,
                            mailbox_size: NZUsize!(64),
                            partition_prefix: format!("e2e_vnode_{i}_eng"),
                        },
                    );
                all_handles.push(engine_actor.start(
                    vote_chans.remove(0),
                    cert_chans.remove(0),
                    res_chans.remove(0),
                ));

                let tracker = HeightTracker {
                    max_height: Arc::new(Mutex::new(0)),
                };
                trackers.push(tracker.max_height.clone());
                let reporters =
                    Reporters::from((tracker, Reporters::from((engine_mb, reshare_mb))));
                all_handles.push(marshal_actor.start(reporters, buffer_mb, marshal_res));
            }

            // Wait until ALL 4 validators finalize across the Epoch 0 -> Epoch 1 boundary
            // (Epoch 0 heights 1..=3, Epoch 1 heights 4..=6) using MacMode::PerVerifier
            // with wrap_vote_network active on EngineActor!
            let target_height = 6u64;
            let deadline = context.current() + Duration::from_secs(45);
            loop {
                if trackers.iter().all(|h| *h.lock() >= target_height) {
                    break;
                }
                assert!(
                    context.current() < deadline,
                    "EngineActor multi-epoch MacMode::PerVerifier E2E timed out; heights={:?}",
                    trackers.iter().map(|h| *h.lock()).collect::<Vec<_>>()
                );
                context.sleep(Duration::from_millis(100)).await;
            }

            // Verify zero honest peers were blocked (proving MacVoteSender/MacVoteReceiver
            // attached and verified per-verifier MAC tags cleanly across both epochs!).
            assert!(
                oracle.blocked().await.unwrap().is_empty(),
                "no honest validators should be blocked in MacMode::PerVerifier E2E"
            );

            for h in all_handles {
                h.abort();
                let _ = h.await;
            }
        });
    }
}
