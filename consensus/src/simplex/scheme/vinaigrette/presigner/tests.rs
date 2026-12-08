//! Deterministic tests for the multiplexed single-epoch Vinaigrette presigner actor.

use super::{Actor, Config, PreCookPolicy};
use crate::{
    simplex::scheme::vinaigrette::{Scheme, SimplexSlot, VoteKind, mpc::MacMode},
    types::{Epoch, Participant, Round, View, ViewDelta},
};
use commonware_cryptography::{
    Signer as _,
    certificate::PresignedScheme as _,
    ed25519,
    vinaigrette::{FileKeyStore, MacKeySize, MacTagConfig, UovIp, dkg::deal_distributed_committee},
};
use commonware_p2p::{
    Manager as _,
    simulated::{self, Link, Network},
};
use commonware_runtime::{Clock, Quota, Runner, Supervisor, deterministic};
use commonware_utils::{N3f1, NZU32, NZUsize, ordered::Set, probability};
use std::time::Duration;

#[test]
fn presigner_multi_worker_pipelined_actor_and_key_store_end_to_end() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let mut pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|i| ed25519::PrivateKey::from_seed(i as u64 + 500).public_key())
            .collect();
        pks.sort();
        let participants: Set<ed25519::PublicKey> = pks.try_into().unwrap();
        let keys =
            deal_distributed_committee::<UovIp, N3f1, _>(&mut context, n, MacKeySize::Bits64)
                .unwrap();

        let (network, oracle) = Network::new(
            context.child("net"),
            simulated::Config {
                max_size: 4 * 1024 * 1024,
                disconnect_on_block: true,
                tracked_peer_sets: NZUsize!(2),
                max_peers_per_set: NZUsize!(16),
            },
        );
        network.start();
        let quota = Quota::per_second(NZU32!(100_000));
        let mut chans = Vec::with_capacity(n);
        for pk in participants.iter() {
            chans.push(oracle.control(pk.clone()).register(1, quota).await.unwrap());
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
        for a in participants.iter() {
            for b in participants.iter() {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let tmp_dir =
            std::env::temp_dir().join(format!("vinaigrette_presigner_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_dir);

        let epoch = Epoch::new(3);
        let mut schemes = Vec::with_capacity(n);
        let mut mailboxes = Vec::with_capacity(n);
        let mut handles = Vec::with_capacity(n);

        for (i, (tx, rx)) in chans.into_iter().enumerate() {
            let pk = participants.get(i).unwrap().clone();
            let scheme = Scheme::<ed25519::PublicKey, UovIp>::signer(
                b"presigner_actor_test",
                participants.clone(),
                &keys[i].cpk,
                Participant::new(i as u32),
                keys[i].verifier_mac_key.clone(),
                MacTagConfig::Compact64,
            )
            .unwrap();
            let key_path = tmp_dir.join(format!("key_{i}.bin"));
            let _ = std::fs::remove_file(&key_path);
            let (actor, mb) = Actor::new(
                context.child("presigner").with_attribute("peer", i),
                Config {
                    epoch,
                    base_session_id: 2000,
                    participants: participants.clone(),
                    key_share: keys[i].clone(),
                    scheme: scheme.clone(),
                    lookahead: ViewDelta::new(5),
                    batch_size: 4,
                    num_workers: 2,
                    mac_mode: MacMode::PerVerifier(MacTagConfig::Compact64),
                    pre_cook_policy: PreCookPolicy::HappyPathOnly,
                    key_store: Some(FileKeyStore::new(&key_path)),
                },
                (tx, rx),
                oracle.control(pk),
            );
            handles.push(actor.start());
            schemes.push(scheme);
            mailboxes.push(mb);
        }

        // Advance with asymmetric burst coalescing: peers 0,1 see Advance(1) then Advance(2),
        // while peers 2,3 see both queued immediately (must still produce identical chunk mapping!).
        for (i, mb) in mailboxes.iter().enumerate() {
            mb.advance(epoch, View::new(1), View::zero());
            if i >= 2 {
                mb.advance(epoch, View::new(2), View::zero());
            }
        }
        context.sleep(Duration::from_millis(20)).await;
        for mb in &mailboxes[..2] {
            mb.advance(epoch, View::new(2), View::zero());
        }
        // Also request an on-demand Nullify slot for view 3!
        for mb in &mailboxes {
            mb.request_nullify(epoch, View::new(3));
        }

        // Wait until all peers have installed Notarize/Finalize for views 1..=6 and Nullify(3).
        let deadline = context.current() + Duration::from_secs(10);
        loop {
            let all_ready = schemes.iter().all(|s| {
                let happy = (1..=6).all(|v| {
                    let r = Round::new(epoch, View::new(v));
                    s.has_presignature(&SimplexSlot::new(r, VoteKind::Notarize))
                        && s.has_presignature(&SimplexSlot::new(r, VoteKind::Finalize))
                });
                let null3 = s.has_presignature(&SimplexSlot::new(
                    Round::new(epoch, View::new(3)),
                    VoteKind::Nullify,
                ));
                happy && null3
            });
            if all_ready {
                break;
            }
            assert!(
                context.current() < deadline,
                "presigner actors did not finish installing slots in time"
            );
            context.sleep(Duration::from_millis(25)).await;
        }

        // Confirm FileKeyStore persisted epoch key state and dropping mailboxes shuts actors down cleanly.
        let loaded = FileKeyStore::<UovIp>::new(tmp_dir.join("key_0.bin"))
            .load()
            .unwrap()
            .expect("key store must persist epoch state");
        assert_eq!(loaded.epoch, epoch.get());
        assert_eq!(loaded.key_share.cpk, keys[0].cpk);

        drop(mailboxes);
        for h in handles {
            h.await.expect("actor must shut down cleanly");
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    });
}
