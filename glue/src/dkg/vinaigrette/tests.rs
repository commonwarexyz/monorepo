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
            let (opt_ks, rep) = outcome.expect("honest e1 peers must complete reshare");
            assert!(
                rep.blamed.contains(&bad0),
                "Byzantine old dealer 0 must be blamed"
            );
            let ks = opt_ks.unwrap();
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
            let (g, (opt_ks, rep)) = res.unwrap();
            if (1..=4).contains(&g) {
                assert!(
                    rep.blamed.contains(&bad5),
                    "inconsistent old dealer 5 must be blamed"
                );
                let ks = opt_ks.unwrap();
                assert_eq!(ks.cpk, genesis_cpk);
                e2_keys.push(ks);
            } else {
                assert!(opt_ks.is_none());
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
            let (g, (opt_ks, _)) = res.unwrap();
            if new3.contains(&g) {
                let ks = opt_ks.unwrap();
                assert_eq!(ks.cpk, genesis_cpk);
                assert_eq!(ks.degree, 1);
                assert_eq!(ks.signing_threshold, 4);
                e3_keys.push(ks);
            } else {
                assert!(opt_ks.is_none());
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
                    .0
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
