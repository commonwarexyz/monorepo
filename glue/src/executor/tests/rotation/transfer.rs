use super::{BASE, Committee, Ed25519, Input, PROOF_LIMIT, THROUGH, Total};
use bytes::Bytes;
use commonware_codec::{Decode as _, DecodeExt as _, Encode as _, Error, RangeCfg};
use commonware_p2p::{
    Receiver as _, Recipients, Sender as _,
    simulated::{Config, Link, Network},
};
use commonware_runtime::{Quota, Spawner as _, Supervisor as _, deterministic};
use commonware_utils::{NZU32, NZUsize, probability};
use std::time::Duration;

type Transfer = ((Total, Bytes), Bytes, Vec<Input>);

pub(super) async fn acquire(
    context: &mut deterministic::Context,
    old: &Committee<Ed25519>,
    next: &Committee<Ed25519>,
    offer: (Total, Bytes),
    closing: Bytes,
    inputs: Vec<Input>,
) -> Transfer {
    const CHANNEL: u64 = 0;
    const QUOTA: Quota = Quota::per_second(NZU32!(2));
    const LINK: Link = Link {
        latency: Duration::from_millis(2),
        jitter: Duration::ZERO,
        success_rate: probability!(1.0),
    };

    assert!(
        old.identities
            .iter()
            .all(|id| !next.identities.contains(id))
    );
    let peers = old.identities.iter().chain(&next.identities).cloned();
    let (network, oracle) = Network::new_with_peers(
        context.child("transfer_network"),
        Config {
            max_size: 2 * PROOF_LIMIT as u32 + 1024,
            max_peers_per_set: NZUsize!(old.identities.len() + next.identities.len()),
            disconnect_on_block: true,
            tracked_peer_sets: NZUsize!(1),
        },
        peers,
    )
    .await;
    let network = network.start();

    let local = &next.identities[0];
    let (mut requests, mut replies) = oracle
        .control(local.clone())
        .register(CHANNEL, QUOTA)
        .await
        .unwrap();
    let expected = BASE.get() + 1..=THROUGH.get();
    let count = (THROUGH.get() - BASE.get()) as usize;
    assert_eq!(inputs.len(), count);
    let incomplete = inputs[..count - 1].to_vec();
    let responses = [
        (offer.clone(), closing.clone(), incomplete),
        (offer, closing, inputs),
    ];
    let proof_bound = RangeCfg::from(1..=PROOF_LIMIT);
    let bounds = (((), proof_bound), proof_bound, (RangeCfg::exact(count), ()));

    let mut acquired = None;
    for (attempt, (peer, response)) in old.identities[..2].iter().zip(responses).enumerate() {
        let (mut sender, mut receiver) = oracle
            .control(peer.clone())
            .register(CHANNEL, QUOTA)
            .await
            .unwrap();
        oracle
            .add_link(local.clone(), peer.clone(), LINK)
            .await
            .unwrap();
        oracle
            .add_link(peer.clone(), local.clone(), LINK)
            .await
            .unwrap();
        let successor = local.clone();
        let source = context.child("source").spawn(|_| async move {
            let (requester, request) = receiver.recv().await.unwrap();
            assert_eq!(requester, successor);
            assert_eq!(u64::decode(request).unwrap(), THROUGH.get());
            assert_eq!(
                sender.send(Recipients::One(requester.clone()), response.encode(), false),
                vec![requester]
            );
        });
        assert_eq!(
            requests.send(Recipients::One(peer.clone()), THROUGH.get().encode(), false),
            vec![peer.clone()]
        );
        let (sender, message) = replies.recv().await.unwrap();
        assert_eq!(&sender, peer);

        source.await.unwrap();
        oracle
            .remove_link(local.clone(), peer.clone())
            .await
            .unwrap();
        oracle
            .remove_link(peer.clone(), local.clone())
            .await
            .unwrap();

        // Reject the short reply before using any of its contents.
        match Transfer::decode_cfg(message, &bounds) {
            Err(Error::InvalidLength(length)) if attempt == 0 => assert_eq!(length, count - 1),
            Ok(transfer) if attempt == 1 => {
                assert!(
                    transfer
                        .2
                        .iter()
                        .map(|input| input.height.get())
                        .eq(expected.clone())
                );
                acquired = Some(transfer);
            }
            result => panic!("unexpected transfer reply on attempt {attempt}: {result:?}"),
        }
    }

    network.abort();
    let _ = network.await;
    acquired.unwrap()
}
